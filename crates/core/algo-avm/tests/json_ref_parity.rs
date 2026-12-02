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

//! `json_ref` against go-algorand v5.1.1-stable (issue #2672).
//!
//! `tests/fixtures/json_ref_go.jsonl` holds one `json_ref` call per row
//! (JSON text, key, return type) with go's answer: the error text, or the
//! pushed bytes / uint64. It is written by `tools/json-ref-oracle` (go's
//! `parseJSON` and `opJSONRef` body, built with go1.27.4, whose
//! encoding/json names `json.RawMessage` `jsontext.Value`), and the
//! `json-ref-oracle` workflow keeps it current. The rows are every case of
//! go's `TestOpJSONRef` (multi-step programs split into their single calls)
//! plus every value kind against every return type, and parse-level edge
//! cases.

use algo_avm::{parse, AvmMachine, AvmValue, ExecMode, NullContext};
use serde_json::Value;

const FIXTURE: &str = include_str!("fixtures/json_ref_go.jsonl");

/// Rows where algod-rust still disagrees with go: go-codec's JSON parser is
/// more lenient than algod-rust's strict pre-validation (trailing bytes after
/// the object, loose number literals, raw control characters in strings), so
/// go parses these texts and fails or succeeds later, on the value. Issue
/// #2674 ports go-codec's parser and empties this list. Each entry is
/// (JSON text, key, return type).
const KNOWN_DIVERGENT: &[(&str, &str, &str)] = &[
    ("{\"a\":1} x", "a", "JSONString"),
    ("{\"a\":1}{", "a", "JSONString"),
    ("{\"a\": 01}", "a", "JSONString"),
    ("{\"a\": 1.}", "a", "JSONString"),
    ("{\"a\": .5}", "a", "JSONString"),
    ("{\"a\": +1}", "a", "JSONString"),
    ("{\"a\": -}", "a", "JSONString"),
    ("{\"a\": \"x\ty\"}", "a", "JSONString"),
    ("{\"a\":-01}", "a", "JSONString"),
    ("{\"a\":1}//c", "a", "JSONString"),
    ("{\"a\":\"x\"} trailing", "a", "JSONString"),
    ("{\"a\":1}}", "a", "JSONString"),
    ("{\"a\":00}", "a", "JSONString"),
    ("{\"a\": 01}", "a", "JSONUint64"),
    ("{\"a\": 01}", "a", "JSONObject"),
    ("{\"a\": 1.}", "a", "JSONUint64"),
    ("{\"a\": 1.}", "a", "JSONObject"),
    ("{\"a\": -}", "a", "JSONUint64"),
    ("{\"a\": -}", "a", "JSONObject"),
    ("{\"a\":00}", "a", "JSONUint64"),
    ("{\"a\":00}", "a", "JSONObject"),
    ("{\"a\":-01}", "a", "JSONUint64"),
    ("{\"a\":-01}", "a", "JSONObject"),
    ("{\"a\": \"x\ty\"}", "a", "JSONUint64"),
    ("{\"a\": \"x\ty\"}", "a", "JSONObject"),
    ("{\"k\": \"\t\"}", "k", "JSONString"),
    ("{\"k\": \"\t\"}", "k", "JSONUint64"),
    ("{\"k\": \"\t\"}", "k", "JSONObject"),
];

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
    Err(String),
    Bytes(Vec<u8>),
    Uint(u64),
}

/// Run `pushbytes <json>; pushbytes <key>; json_ref <type>` and report what
/// it left (the program stops right after `json_ref`).
fn run_json_ref(json: &str, key: &str, ty: &str) -> Outcome {
    let imm = match ty {
        "JSONString" => 0u8,
        "JSONUint64" => 1,
        "JSONObject" => 2,
        other => panic!("unknown json_ref type {other}"),
    };
    let mut code = vec![8u8]; // version 8
    pushbytes(&mut code, json.as_bytes());
    pushbytes(&mut code, key.as_bytes());
    code.extend([0x5f, imm]); // json_ref
    let program = parse(&code).expect("program parses");
    let mut m = AvmMachine::new(program, ExecMode::LogicSig, 1_000_000);
    for _ in 0..3 {
        if let Err(e) = m.step(&mut NullContext) {
            return match e {
                algo_error::AlgoError::Avm { message } => Outcome::Err(message),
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

fn go_outcome(row: &Value) -> Outcome {
    if let Some(e) = row["err"].as_str() {
        return Outcome::Err(e.to_string());
    }
    if let Some(b) = row["bytes"].as_str() {
        return Outcome::Bytes(b.as_bytes().to_vec());
    }
    Outcome::Uint(row["uint"].as_u64().expect("row has an answer"))
}

#[test]
fn json_ref_matches_go_oracle() {
    let mut rows = 0;
    let mut mismatches = Vec::new();
    for line in FIXTURE.lines().filter(|l| !l.trim().is_empty()) {
        let row: Value = serde_json::from_str(line).expect("fixture row is JSON");
        let (json, key, ty) = (
            row["json"].as_str().unwrap(),
            row["key"].as_str().unwrap(),
            row["type"].as_str().unwrap(),
        );
        rows += 1;
        let want = go_outcome(&row);
        let got = run_json_ref(json, key, ty);
        if got != want {
            mismatches.push((json.to_string(), key.to_string(), ty.to_string(), want, got));
        }
    }
    assert!(rows >= 200, "fixture has {rows} rows");

    let unexpected: Vec<_> = mismatches
        .iter()
        .filter(|(j, k, t, _, _)| !KNOWN_DIVERGENT.contains(&(j.as_str(), k.as_str(), t.as_str())))
        .collect();
    let fixed: Vec<_> = KNOWN_DIVERGENT
        .iter()
        .filter(|&&(j, k, t)| {
            !mismatches
                .iter()
                .any(|(mj, mk, mt, _, _)| (mj.as_str(), mk.as_str(), mt.as_str()) == (j, k, t))
        })
        .collect();
    assert!(
        unexpected.is_empty() && fixed.is_empty(),
        "json_ref differs from go on {} unlisted rows:\n{:#?}\nKNOWN_DIVERGENT rows that now match go (remove them): {fixed:?}",
        unexpected.len(),
        unexpected
    );
}
