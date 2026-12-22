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

//! `algo_codec::go_codec_json` against go-codec, for a field of every kind and
//! both of go-codec's readers. `tools/go-codec-json-oracle` (argument
//! `types`) writes the fixture; its header has the build steps.

use algo_codec::go_codec_json::{decode, decode_slice, Field, Ty};
use base64::Engine as _;
use serde_json::Value;

const FIXTURE: &str = include_str!("fixtures/go_codec_json_types.jsonl");

const PAIR: Ty = Ty::Struct(&[Field("a", Ty::U8), Field("b", Ty::ByteArray(2))]);
/// The oracle's `every`.
const EVERY: Ty = Ty::Struct(&[
    Field("s", Ty::Str),
    Field("n", Ty::U64),
    Field("w", Ty::U32),
    Field("h", Ty::U16),
    Field("c", Ty::U8),
    Field("i", Ty::I64),
    Field("t", Ty::Bool),
    Field("bs", Ty::Bytes),
    Field("d", Ty::ByteArray(4)),
    Field("ad", Ty::Address),
    Field("ss", Ty::Strings),
    Field("us", Ty::FastSlice(&Ty::U64)),
    Field("mu", Ty::Map(&Ty::U64, &PAIR)),
    Field("mb", Ty::Map(&Ty::Bool, &Ty::U64)),
    Field("p", Ty::Ptr(&Ty::U64)),
    Field("l", Ty::Slice(&PAIR, "[]main.pair")),
    Field("r", Ty::Raw),
    Field("x", Ty::Any),
]);

/// `encoding/json` prints each invalid byte of a string as U+FFFD; the
/// `io.Reader` decode keeps it (`raw_text`).
fn printed(v: Value) -> Value {
    match v {
        Value::String(s) => Value::String(algo_types::raw_text::go_lossy(
            &algo_types::raw_text::decode(&s),
        )),
        Value::Array(a) => a.into_iter().map(printed).collect(),
        Value::Object(m) => m.into_iter().map(|(k, v)| (k, printed(v))).collect(),
        other => other,
    }
}

#[test]
fn every_type_decodes_as_in_go() {
    let mut mismatches = Vec::new();
    for line in FIXTURE.lines() {
        let row: Value = serde_json::from_str(line).unwrap();
        let mut body = base64::engine::general_purpose::STANDARD
            .decode(row["body"].as_str().unwrap())
            .unwrap();
        if let Some(pad) = row["pad"].as_u64() {
            let at = body.len() - 5;
            body.splice(at..at, vec![b'a'; pad as usize]);
        }
        let ty = match row["ty"].as_str() {
            None => &EVERY,
            Some("u64") => &Ty::U64,
            Some("i64") => &Ty::I64,
            Some("bool") => &Ty::Bool,
            Some("str") => &Ty::Str,
            Some(other) => panic!("{other}"),
        };
        let io = row["io"] == true;
        let decode = if io { decode } else { decode_slice };
        let got = decode(&body, ty).map(printed).map_err(|e| e.to_string());
        let want = match row["err"].as_str() {
            Some(err) => Err(err.to_string()),
            None => {
                let mut want = decode(b"null", ty).unwrap();
                match (&mut want, &row["value"]) {
                    (Value::Object(all), Value::Object(set)) => all.extend(set.clone()),
                    (want, value) => *want = value.clone(),
                }
                Ok(want)
            }
        };
        if got != want {
            mismatches.push(format!(
                "io={io} {}: go {want:?}, got {got:?}",
                String::from_utf8_lossy(&body[..body.len().min(200)])
            ));
        }
    }
    assert!(
        mismatches.is_empty(),
        "{} rows differ:\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
}
