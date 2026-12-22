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

//! go-codec's msgpack decode of `GET /v2/transactions/pending?format=msgpack`
//! (`goal node pendingtxns`), body by body against go (issue #2875).
//!
//! The expected results are go's own: `tools/go-codec-msgpack-oracle` decodes
//! each body with `protocol.DecodeReflect` into a `libgoal.PendingTransactions`
//! and prints the error text, or the total and every transaction encoded again
//! with `protocol.EncodeReflect`. The bodies are the 5,100 distinct ones of
//! `raw_submit_texts.jsonl` (whole, cut, corrupted and retyped transactions,
//! each put into an answer) and answers whose own shape varies.

use std::collections::HashMap;
use std::io::Read;

use algo_codec::go_codec_msgpack::{encode, Decoder, GoVal};
use algo_rest_api::simulate_request_schema::TRANSACTIONS_SIGNEDTXN;
use base64::Engine as _;
use goal_rust::go_codec_json::PENDING_TRANSACTIONS;

const GO: &[u8] = include_bytes!("fixtures/go_codec_msgpack_decode.jsonl.gz");
const BODIES: &str =
    include_str!("../../../node/algo-rest-api/tests/fixtures/raw_submit_texts.jsonl");

/// The answer `{"top-transactions": [txn], "total-transactions": 1}`.
fn wrap(txn: &[u8]) -> Vec<u8> {
    [
        b"\x82\xb0top-transactions\x91",
        txn,
        b"\xb2total-transactions\x01",
    ]
    .concat()
}

/// The total and the transactions, or the error text, as the oracle has them.
type Outcome = Result<(u64, Vec<String>), Vec<u8>>;

fn ours(body: &[u8]) -> Outcome {
    let value = Decoder::new(body)
        .decode(&PENDING_TRANSACTIONS)
        .map_err(|e| e.to_bytes())?;
    let GoVal::Struct(fields) = value else {
        panic!("not a struct: {value:?}");
    };
    let [GoVal::Slice(top), GoVal::Uint(total)] = &fields[..] else {
        panic!("not a PendingTransactions: {fields:?}");
    };
    let txns = top
        .elems()
        .iter()
        .map(|txn| {
            let mut out = Vec::new();
            encode(txn, &TRANSACTIONS_SIGNEDTXN, &mut out);
            hex::encode(out)
        })
        .collect();
    Ok((*total, txns))
}

fn go(row: &serde_json::Value) -> Outcome {
    if let Some(err) = row["err"].as_str() {
        return Err(err.as_bytes().to_vec());
    }
    if let Some(err) = row["err_b64"].as_str() {
        return Err(base64::engine::general_purpose::STANDARD
            .decode(err)
            .expect("base64"));
    }
    let txns = row["txns"].as_array().into_iter().flatten();
    Ok((
        row["total"].as_u64().unwrap_or(0),
        txns.map(|t| t.as_str().expect("hex").to_string()).collect(),
    ))
}

#[test]
fn pending_transactions_decode_like_go() {
    let bodies: HashMap<String, Vec<u8>> = BODIES
        .lines()
        .map(|line| {
            let row: serde_json::Value = serde_json::from_str(line).expect("fixture line");
            (
                row["name"].as_str().expect("name").to_string(),
                hex::decode(row["body_hex"].as_str().expect("body_hex")).expect("hex"),
            )
        })
        .collect();
    let mut text = String::new();
    flate2::read::GzDecoder::new(GO)
        .read_to_string(&mut text)
        .expect("gzip");

    let mut wrong = Vec::new();
    for line in text.lines() {
        let row: serde_json::Value = serde_json::from_str(line).expect("oracle line");
        let name = row["name"].as_str().expect("name");
        let body = match row["body"].as_str() {
            Some(body) => hex::decode(body).expect("hex"),
            None => wrap(&bodies[name]),
        };
        let (ours, go) = (ours(&body), go(&row));
        if ours != go {
            let show = |o: &Outcome| match o {
                Ok(v) => format!("{v:?}"),
                Err(e) => String::from_utf8_lossy(e).into_owned(),
            };
            wrong.push(format!("{name}: {}\n  go: {}", show(&ours), show(&go)));
        }
    }
    let count = text.lines().count();
    assert!(count > 5_700, "only {count} bodies");
    assert!(
        wrong.is_empty(),
        "{} of {count} bodies differ from go:\n{}",
        wrong.len(),
        wrong[..wrong.len().min(40)].join("\n")
    );
}
