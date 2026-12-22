// Copyright (C) 2019-2026 Algorand Foundation Ltd.
// Modifications Copyright (C) 2026 Algod DAO
// This file is part of algod-rust, a modified work based on go-algorand
// (https://github.com/algorand/go-algorand).
//
// algod-rust is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// algod-rust is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with algod-rust.  If not, see <https://www.gnu.org/licenses/>.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Replays `fixtures/addr_oracle.jsonl`, written by go v5.1.1's real
//! `network/addr` `ParseHostOrURL` / `ParseHostOrURLOrMultiaddr` /
//! `IsMultiaddr` built with Go 1.27.4 (`tools/network-oracle`, issue #2554),
//! against `algo_p2p::addr`. Go 1.27's `net/url` rejects an unbracketed
//! multi-colon host, which v5.1.1's `TestParseHostOrURL` now pins
//! (`::11.22.33.44:123` is a "missing protocol scheme" error).

use std::io::{BufRead, BufReader};

use algo_p2p::addr::{is_multiaddr, parse_host_or_url, parse_host_or_url_or_multiaddr};

#[test]
fn addr_parsing_matches_go_rows() {
    let rows = include_str!("fixtures/addr_oracle.jsonl");
    let mut bad = Vec::new();
    let mut n = 0;
    for line in rows.lines() {
        let row: serde_json::Value = serde_json::from_str(line).unwrap();
        let addr = row["addr"].as_str().unwrap();
        n += 1;
        if is_multiaddr(addr) != row["is_multiaddr"].as_bool().unwrap() {
            bad.push(format!("{addr:?}: is_multiaddr"));
        }
        if row["ok"].as_bool().unwrap() {
            match parse_host_or_url(addr) {
                Ok(u) if u.scheme == row["scheme"] && u.host() == row["host"] => {}
                other => bad.push(format!("{addr:?}: url {other:?} want {row}")),
            }
        } else {
            // the error text agrees byte for byte
            match parse_host_or_url(addr) {
                Ok(_) => bad.push(format!("{addr:?}: go rejects, rust parses")),
                Err(e) if e.to_string() == row["err"].as_str().unwrap() => {}
                Err(e) => bad.push(format!("{addr:?}: err {e:?} want {}", row["err"])),
            }
        }
        let got = parse_host_or_url_or_multiaddr(addr);
        let go_ok = row["multi_ok"].as_bool().unwrap();
        match (&got, go_ok) {
            (Ok(h), true) => {
                if h != row["multi"].as_str().unwrap() {
                    bad.push(format!("{addr:?}: host {h:?} want {:?}", row["multi"]));
                }
            }
            (Err(e), false) => {
                let want = row["multi_err"].as_str().unwrap();
                if e.to_string() != want {
                    bad.push(format!("{addr:?}: err {e} want {want}"));
                }
            }
            _ => bad.push(format!("{addr:?}: go ok={go_ok}, rust {got:?}")),
        }
    }
    assert_eq!(n, 135);
    assert!(
        bad.is_empty(),
        "{} mismatches:
{}",
        bad.len(),
        bad.join(
            "
"
        )
    );
}

/// Every address go accepts becomes the libp2p address with the same bytes,
/// except with these protocols, which this libp2p has no type for (or, for
/// `http-path`, another idea of the value). No transport dials them.
#[test]
fn addresses_become_the_libp2p_address_with_gos_bytes() {
    const UNKNOWN: [&str; 4] = ["ipcidr", "memory", "plaintextv2", "http-path"];
    let gz = include_bytes!("../../../core/algo-types/tests/fixtures/multiaddr_go.jsonl.gz");
    let lines = BufReader::new(flate2::read::GzDecoder::new(&gz[..])).lines();
    let mut held = 0;
    for line in lines {
        let row: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();
        let addr = row["a"].as_str().unwrap();
        match (algo_p2p::parse_multiaddr(addr), row["b"].as_str()) {
            (Ok(got), Some(bytes)) => {
                assert_eq!(hex::encode(got.to_vec()), bytes, "{addr}");
                held += 1;
            }
            (Err(e), Some(_)) => {
                assert!(e.contains("cannot be dialled"), "{addr}: {e}");
                assert!(addr.split('/').any(|p| UNKNOWN.contains(&p)), "{addr}: {e}");
            }
            (Err(e), None) => assert_eq!(e, row["e"], "{addr}"),
            (Ok(_), None) => panic!("{addr}: go refuses"),
        }
    }
    assert!(held > 1000, "{held}");
}
