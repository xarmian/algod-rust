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

//! Replays `fixtures/multiaddr_go.jsonl.gz`, written by the
//! `multiaddr.NewMultiaddr` of go-algorand v5.1.2-stable
//! (`tools/address-oracle`), against `algo_types::go_multiaddr`.

use std::io::{BufRead, BufReader};

#[test]
fn every_address_has_gos_bytes_or_error() {
    let gz = include_bytes!("fixtures/multiaddr_go.jsonl.gz");
    let (mut bad, mut good, mut refused) = (Vec::new(), 0, 0);
    for line in BufReader::new(flate2::read::GzDecoder::new(&gz[..])).lines() {
        let row: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();
        let want = match row["e"].as_str() {
            Some(e) => {
                refused += 1;
                Err(e.to_string())
            }
            None => {
                good += 1;
                Ok(row["b"].as_str().unwrap().to_string())
            }
        };
        let got = algo_types::go_multiaddr::parse(row["a"].as_str().unwrap()).map(hex::encode);
        if got != want {
            bad.push(format!("{}\n  go:   {want:?}\n  rust: {got:?}", row["a"]));
        }
    }
    assert!(good > 1000 && refused > 12000, "{good} {refused}");
    let first = &bad[..bad.len().min(12)];
    assert!(
        bad.is_empty(),
        "{} differ:\n{}",
        bad.len(),
        first.join("\n")
    );
}
