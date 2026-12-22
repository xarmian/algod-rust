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

//! go-codec's reflection decoder on `account.StateProofKeys` against
//! `decode_state_proof_keys`, on the bodies of `tools/crypto-msgp-oracle`
//! (issue #2875): value and error text.

use std::io::Read;

use algo_ledger::participation::decode_state_proof_keys;

#[derive(serde::Deserialize)]
struct Row {
    #[serde(rename = "in")]
    body: String,
    #[serde(default)]
    keys: Vec<(u64, Option<String>)>,
    err: Option<String>,
}

#[test]
fn state_proof_keys_decode_matches_go() {
    let gz = include_bytes!("fixtures/state_proof_keys_decode.jsonl.gz");
    let mut text = String::new();
    flate2::read::GzDecoder::new(&gz[..])
        .read_to_string(&mut text)
        .unwrap();
    let mut rows = 0;
    for line in text.lines() {
        rows += 1;
        let row: Row = serde_json::from_str(line).unwrap();
        let got = decode_state_proof_keys(&hex::decode(&row.body).unwrap());
        match (got, row.err) {
            (Err(e), Some(want)) => assert_eq!(e.to_string(), want, "{:.300}", row.body),
            (Ok(keys), None) => {
                let got: Vec<_> = keys
                    .iter()
                    .map(|(round, key)| (*round, key.as_ref().map(|k| hex::encode(k.to_msgpack()))))
                    .collect();
                assert_eq!(got, row.keys, "{:.300}", row.body);
            }
            (got, want) => panic!("{:.300}: go {want:?}, rust ok={}", row.body, got.is_ok()),
        }
    }
    assert!(rows > 1_300, "{rows} rows");
}
