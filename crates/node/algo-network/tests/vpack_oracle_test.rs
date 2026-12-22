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

//! go's vote compression (`network/vpack`), v5.1.2-stable, against ours: the
//! outputs and error texts of both codecs over odd and damaged votes, and
//! streams through the stateful one that go on after an error (issue #2875).
//! The rows are from `tools/vpack-oracle`, which describes them.

use std::io::Read;

use algo_network::vpack::{
    compress_vote, decompress_vote, StatefulDecoder, StatefulEncoder, VpackError,
};

#[derive(serde::Deserialize)]
struct Row {
    k: String,
    #[serde(default)]
    i: String,
    #[serde(default)]
    o: String,
    #[serde(default)]
    e: String,
    #[serde(default)]
    n: u32,
    #[serde(default)]
    s: Vec<[String; 3]>,
    #[serde(default)]
    r: Vec<[String; 3]>,
}

#[test]
fn votes_are_compressed_as_in_go() {
    let gz = include_bytes!("fixtures/vpack_go.jsonl.gz");
    let mut rows = String::new();
    flate2::read::GzDecoder::new(&gz[..])
        .read_to_string(&mut rows)
        .unwrap();

    let (mut checked, mut wrong) = (0, Vec::new());
    let mut check = |what: String, got: Result<Vec<u8>, VpackError>, out: &str, err: &str| {
        let got = match got {
            Ok(b) => (hex::encode(b), String::new()),
            Err(e) => (String::new(), e.to_string()),
        };
        checked += 1;
        if (got.0.as_str(), got.1.as_str()) != (out, err) {
            wrong.push(format!(
                "{what}\n  go   {out} {err}\n  rust {} {}",
                got.0, got.1
            ));
        }
    };
    let bytes = |s: &str| hex::decode(s).unwrap();
    for (line, row) in rows.lines().enumerate() {
        let row: Row = serde_json::from_str(row).unwrap();
        let at = format!("row {line} {}", row.k);
        match row.k.as_str() {
            "c" => check(at, compress_vote(&bytes(&row.i)), &row.o, &row.e),
            "d" => check(at, decompress_vote(&bytes(&row.i)), &row.o, &row.e),
            "n" => check(at, StatefulEncoder::new(row.n).map(|_| vec![]), "", &row.e),
            "s" => {
                let mut enc = StatefulEncoder::new(row.n).unwrap();
                for (i, [input, out, err]) in row.s.iter().enumerate() {
                    check(format!("{at} {i}"), enc.compress(&bytes(input)), out, err);
                }
                let mut dec = StatefulDecoder::new(row.n).unwrap();
                for (i, [input, out, err]) in row.r.iter().enumerate() {
                    let got = dec.decompress(&bytes(input));
                    check(format!("{at} back {i}"), got, out, err);
                }
            }
            k => panic!("{k}"),
        }
    }
    assert!(checked > 9_000, "{checked}");
    assert!(
        wrong.is_empty(),
        "{} of {checked} differ from go:\n{}",
        wrong.len(),
        wrong[..wrong.len().min(20)].join("\n")
    );
}
