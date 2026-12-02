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

//! `json_ref` against go-algorand v5.1.1-stable (issues #2672, #2674).
//!
//! `tests/fixtures/json_ref_go.jsonl` holds one `json_ref` call per row
//! (JSON text, key, return type) with go's answer: the error text, or the
//! pushed bytes / uint64. It is written by `tools/json-ref-oracle` (go's
//! `parseJSON` and `opJSONRef` body, built with go1.27.4, whose
//! encoding/json names `json.RawMessage` `jsontext.Value`), and the
//! `json-ref-oracle` workflow keeps it current. A text, key, result or
//! error that is not valid UTF-8 is carried hex-encoded (`json_hex`,
//! `key_hex`, `bytes_hex`, `err_hex`).
//!
//! The rows are every case of go's `TestOpJSONRef` (multi-step programs split
//! into their single calls), every value kind against every return type, and
//! probes of go-codec's leniency (#2674): trailing bytes, leading
//! whitespace/BOM/NUL, top-level non-objects, duplicate keys and `null`
//! overwrites, non-string keys, nested containers skipped and read, loose
//! numbers read and skipped, uint64 edges, escapes/surrogates/invalid UTF-8
//! in keys and values, control characters, go-codec's depth limit, empty
//! keys, every prefix of a truncated text, literals, large inputs, NUL
//! tokens, and seeded random mutations. Every row must match go exactly.

use algo_avm::{parse, AvmMachine, AvmValue, ExecMode, NullContext};
use serde_json::Value;

const FIXTURE: &str = include_str!("fixtures/json_ref_go.jsonl");

fn varuint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            return out;
        }
    }
}

fn pushbytes(code: &mut Vec<u8>, data: &[u8]) {
    code.push(0x80);
    code.extend(varuint(data.len() as u64));
    code.extend_from_slice(data);
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Err(Vec<u8>),
    Bytes(Vec<u8>),
    Uint(u64),
}

/// Run `pushbytes <json>; pushbytes <key>; json_ref <type>` and report what
/// it left (the program stops right after `json_ref`).
fn run_json_ref(json: &[u8], key: &[u8], ty: &str) -> Outcome {
    let imm = match ty {
        "JSONString" => 0u8,
        "JSONUint64" => 1,
        "JSONObject" => 2,
        other => panic!("unknown json_ref type {other}"),
    };
    let mut code = vec![8u8]; // version 8
    pushbytes(&mut code, json);
    pushbytes(&mut code, key);
    code.extend([0x5f, imm]); // json_ref
    let program = parse(&code).expect("program parses");
    let mut m = AvmMachine::new(program, ExecMode::LogicSig, 1_000_000);
    for _ in 0..3 {
        if let Err(e) = m.step(&mut NullContext) {
            return match e {
                algo_error::AlgoError::Avm { message } => Outcome::Err(message.into_bytes()),
                other => panic!("non-AVM error {other:?}"),
            };
        }
    }
    match m.stack.last() {
        Some(AvmValue::Bytes(b)) => Outcome::Bytes(b.clone()),
        Some(AvmValue::Uint64(u)) => Outcome::Uint(*u),
        None => panic!("json_ref left nothing"),
    }
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The `field` string of a row, or its hex-encoded `field_hex` twin.
fn row_bytes(row: &Value, field: &str) -> Option<Vec<u8>> {
    if let Some(h) = row[format!("{field}_hex")].as_str() {
        return Some(unhex(h));
    }
    row[field].as_str().map(|s| s.as_bytes().to_vec())
}

fn go_outcome(row: &Value) -> Outcome {
    if let Some(e) = row_bytes(row, "err") {
        return Outcome::Err(e);
    }
    if let Some(b) = row_bytes(row, "bytes") {
        return Outcome::Bytes(b);
    }
    Outcome::Uint(row["uint"].as_u64().expect("row has an answer"))
}

#[test]
fn json_ref_matches_go_oracle() {
    let mut rows = 0;
    let mut mismatches = Vec::new();
    for line in FIXTURE.lines().filter(|l| !l.trim().is_empty()) {
        let row: Value = serde_json::from_str(line).expect("fixture row is JSON");
        let json = row_bytes(&row, "json").expect("json");
        let key = row_bytes(&row, "key").expect("key");
        let ty = row["type"].as_str().unwrap();
        rows += 1;
        let want = go_outcome(&row);
        let got = run_json_ref(&json, &key, ty);
        if got != want {
            mismatches.push(format!(
                "json={:?} key={:?} type={ty}\n  go:   {want:?}\n  rust: {got:?}",
                String::from_utf8_lossy(&json),
                String::from_utf8_lossy(&key),
            ));
        }
    }
    assert!(rows >= 2000, "fixture has {rows} rows");
    assert!(
        mismatches.is_empty(),
        "json_ref differs from go on {} of {rows} rows:\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
}
