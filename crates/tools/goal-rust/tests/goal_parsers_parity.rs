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

//! goal-rust's own parsers, body by body against go (issue #2875): the
//! genesis file, `consensus.json`, `ledger block`'s transcoder, the account
//! data of `account dump`, the application model of `app read`, the answer of
//! `clerk simulate` and the certificate checks of `https://` addresses.
//!
//! `tools/goal-parsers-oracle` made the bodies and wrote down what go's own
//! functions did with each; its header has the fixture's format.

use std::io::Read;

use algo_types::raw_text;
use base64::Engine as _;
use goal_rust::balance_record::{self, AppState};
use goal_rust::{consensus_json, go_values, transcode, x509_chain, x509_leaf};
use serde_json::Value;
use sha2::Digest as _;

const GO: &[u8] = include_bytes!("fixtures/goal_parsers.jsonl.gz");

type Outcome = Result<Vec<u8>, String>;

fn bytes(v: &Value) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(v.as_str().unwrap_or(""))
        .expect("base64")
}

/// Compare what `ours` makes of every body of `kind` with go's answers.
fn compare(kind: &str, ours: impl Fn(&[u8]) -> Vec<Outcome>) {
    let mut text = String::new();
    flate2::read::GzDecoder::new(GO)
        .read_to_string(&mut text)
        .expect("gzip");
    let mut whole = std::collections::HashMap::new();
    let mut wrong = Vec::new();
    let mut count = 0;
    let prefix = format!("{{\"k\":\"{kind}\",");
    for (i, line) in text
        .lines()
        .enumerate()
        .filter(|(_, l)| l.starts_with(&prefix))
    {
        let row: Value = serde_json::from_str(line).expect("oracle line");
        let put = bytes(&row["in"]);
        let body = match row["b"].as_u64() {
            None => {
                whole.insert(i, put.clone());
                put
            }
            Some(b) => {
                let base: &Vec<u8> = &whole[&(b as usize)];
                let at = row["at"].as_u64().unwrap_or(0) as usize;
                let end = at + row["del"].as_u64().unwrap_or(0) as usize;
                [&base[..at], &put, &base[end..]].concat()
            }
        };
        let answers = ours(&body);
        count += 1;
        for (n, got) in answers.iter().enumerate() {
            let more = &row["more"][n.wrapping_sub(1)];
            let go = match more.as_object() {
                Some(o) if !o.is_empty() => more,
                _ => &row,
            };
            if go["any"] == true {
                continue;
            }
            let same = match got {
                Err(e) => !go["err"].is_null() && bytes(&go["err"]) == raw_text::decode(e).as_ref(),
                Ok(_) if !go["err"].is_null() => false,
                Ok(out) if !go["sha"].is_null() => {
                    bytes(&go["sha"]) == sha2::Sha256::digest(out).as_slice()
                }
                Ok(out) => &bytes(&go["out"]) == out,
            };
            if !same {
                let show = |b: &[u8]| {
                    String::from_utf8_lossy(b)
                        .chars()
                        .take(600)
                        .collect::<String>()
                };
                wrong.push(format!(
                    "line {} #{n}: {}\n  ours: {}\n  go:   {}",
                    i + 1,
                    if kind == "genesis" || kind == "consensus" {
                        show(&body)
                    } else {
                        hex::encode(&body[..body.len().min(300)])
                    },
                    match got {
                        Ok(o) => format!("Ok {}", show(o)),
                        Err(e) => format!("Err {e}"),
                    },
                    if go["err"].is_null() {
                        format!(
                            "Ok {}{}",
                            show(&bytes(&go["out"])),
                            if go["sha"].is_null() { "" } else { "(long)" }
                        )
                    } else {
                        format!("Err {}", show(&bytes(&go["err"])))
                    }
                ));
            }
        }
    }
    assert!(count > 400, "only {count} bodies of {kind}");
    assert!(
        wrong.is_empty(),
        "{} of {count} answers differ from go:\n{}",
        wrong.len(),
        wrong[..wrong.len().min(60)].join("\n")
    );
}

#[test]
fn genesis_id_like_go() {
    compare("genesis", |b| {
        vec![goal_rust::go_codec_json::decode_genesis_id(b)
            .map(|id| raw_text::decode(&id).into_owned())]
    });
}

#[test]
fn consensus_json_like_go() {
    compare("consensus", |b| {
        vec![consensus_json::decode(b).map(|()| Vec::new())]
    });
}

#[test]
fn transcode_like_go() {
    compare("transcode", |b| {
        [(false, false), (false, true), (true, false), (true, true)]
            .map(|(base32, strict)| transcode::msgpack_to_json(b, base32, strict))
            .to_vec()
    });
}

#[test]
fn balance_record_like_go() {
    let mut addr = [0; 32];
    addr[..3].copy_from_slice(&[1, 2, 3]);
    compare("balance", |b| {
        [false, true]
            .map(|as_msgpack| balance_record::dump(&addr, b, as_msgpack))
            .to_vec()
    });
}

#[test]
fn application_model_like_go() {
    compare("appmodel", |b| {
        [AppState::Local, AppState::Global]
            .map(|state| {
                let json = balance_record::application_state(b, state, false)?;
                Ok(json.unwrap_or(b"absent".to_vec()))
            })
            .to_vec()
    });
}

#[test]
fn simulate_response_like_go() {
    compare("simulate", |b| vec![go_values::simulate_response_json(b)]);
}

/// The checks of `go_http` for a server certificate that is an authority.
fn verify(case: &Value) -> Outcome {
    let leaf = bytes(&case["leaf"]);
    let host = case["host"].as_str().expect("host");
    let now = case["now"].as_i64().expect("now");
    let list = |k: &str| -> Vec<Vec<u8>> {
        case[k]
            .as_array()
            .into_iter()
            .flatten()
            .map(bytes)
            .collect()
    };
    let (inters, roots) = (list("inters"), list("roots"));
    let parsed = x509_leaf::Cert::parse(&leaf).expect("a certificate");
    if let Some(e) = parsed.leaf_error(host, now) {
        return Err(e);
    }
    x509_chain::verify_ca_leaf(
        &leaf,
        &inters.iter().map(Vec::as_slice).collect::<Vec<_>>(),
        &roots.iter().map(Vec::as_slice).collect::<Vec<_>>(),
        now,
    )
    .map(|()| Vec::new())
}

#[test]
fn certificates_like_go() {
    // the oracle ran in this zone
    std::env::set_var("TZ", "UTC");
    compare("x509", |b| {
        vec![verify(&serde_json::from_slice(b).expect("case"))]
    });
}

/// A type of `bytes`, the text before its 0 byte, and what is after that.
fn abi_input(bytes: &[u8]) -> (Result<algo_abi::AbiType, String>, &[u8]) {
    let end = bytes.iter().position(|b| *b == 0).expect("0 byte");
    (
        algo_abi::type_of(&raw_text::encode(&bytes[..end])),
        &bytes[end + 1..],
    )
}

fn abi_json(value: &algo_abi::AbiValue) -> Vec<u8> {
    algo_abi::value_to_json_string(value).into_bytes()
}

#[test]
fn abi_values_like_go() {
    compare("abi", |b| {
        let (ty, json) = abi_input(b);
        let encoded = ty.and_then(|ty| {
            let value = algo_abi::unmarshal_from_json(&ty, &raw_text::encode(json))?;
            Ok((algo_abi::encode(&value)?, ty))
        });
        let back = encoded
            .clone()
            .and_then(|(bytes, ty)| Ok(abi_json(&algo_abi::decode(&ty, &bytes)?)));
        vec![encoded.map(|(bytes, _)| bytes), back]
    });
}

#[test]
fn abi_decode_like_go() {
    compare("abidecode", |b| {
        let (ty, bytes) = abi_input(b);
        vec![ty.and_then(|ty| Ok(abi_json(&algo_abi::decode(&ty, bytes)?)))]
    });
}

#[test]
fn abi_method_signatures_like_go() {
    compare("abimethod", |b| {
        let text = raw_text::encode(b);
        vec![
            algo_abi::parse_method_signature(&text).map(|(name, args, returns)| {
                let parts = [&[name], &args[..], &[returns]].concat();
                raw_text::decode(&parts.join("\n")).into_owned()
            }),
        ]
    });
}
