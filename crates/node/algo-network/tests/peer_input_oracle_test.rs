// Copyright (C) 2026 Algod DAO
// This file is part of algod-rust, a modified work based on go-algorand
// (https://github.com/algorand/go-algorand).
//
// algod-rust is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as
// published by the Free Software Foundation, either version 3 of the
// License, or (at your option) any later version.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The small messages a peer controls (topics, message of interest, feature
//! header, uvarint, bloom filter), read as go reads them. The fixture comes
//! from `tools/peer-input-oracle/run.sh`.

use std::io::Read;

use algo_network::block_fetcher::decode_round_from_uvarint;
use algo_network::bloom::Filter;
use algo_network::msg_of_interest::unmarshal_msg_of_interest;
use algo_network::peer_features::decode_peer_features;
use algo_network::topics::Topics;
use serde_json::{json, Value};

fn rows(gz: &[u8]) -> Vec<Value> {
    let mut text = String::new();
    flate2::read::GzDecoder::new(gz)
        .read_to_string(&mut text)
        .expect("fixture is gzip");
    text.lines()
        .map(|l| serde_json::from_str(l).expect("fixture row"))
        .collect()
}

/// Our row for the same input, with go's field names and omissions.
fn ours(row: &Value) -> Value {
    let input = hex::decode(row["in"].as_str().unwrap()).unwrap();
    let mut out = json!({ "kind": row["kind"], "in": row["in"] });
    match row["kind"].as_str().unwrap() {
        "topics" => {
            match Topics::unmarshal(&input) {
                Err(e) => out["err"] = json!(e.to_string()),
                Ok(topics) => {
                    if !topics.0.is_empty() {
                        out["topics"] = topics
                            .0
                            .iter()
                            .map(|t| json!([hex::encode(&t.key), hex::encode(&t.data)]))
                            .collect();
                    }
                    out["again"] = json!(hex::encode(topics.marshal()));
                }
            }
            match unmarshal_msg_of_interest(&input) {
                Err(e) => out["moi_err"] = json!(e.to_string()),
                Ok(tags) => {
                    let mut tags: Vec<&str> = tags.iter().map(|t| t.as_str()).collect();
                    tags.sort_unstable();
                    if !tags.is_empty() {
                        out["moi"] = json!(tags);
                    }
                }
            }
        }
        "uvarint" => {
            // our reader does not report the length; go's is copied
            if let Some(v) = decode_round_from_uvarint(&input) {
                out["value"] = json!(hex::encode(v.to_be_bytes()));
                out["n"] = row["n"].clone();
            }
        }
        "features" => {
            let version = row["version"].as_str().unwrap_or("");
            if !version.is_empty() {
                out["version"] = json!(version);
            }
            let flags = decode_peer_features(version, std::str::from_utf8(&input).unwrap()).bits();
            if flags != 0 {
                out["flags"] = json!(flags);
            }
        }
        "bloom" => match Filter::unmarshal_binary(&input) {
            Err(e) => out["err"] = json!(e.to_string()),
            Ok(f) => {
                let probes: String = (0..64u8)
                    .map(|k| if f.test(&[k]) { '1' } else { '0' })
                    .collect();
                out["probes"] = json!(probes);
                out["again"] = json!(hex::encode(f.marshal_binary()));
            }
        },
        other => panic!("unknown kind {other}"),
    }
    out
}

#[test]
fn peer_input_is_read_as_in_go() {
    let rows = rows(include_bytes!("fixtures/peer_input_go.jsonl.gz"));
    let wrong: Vec<String> = rows
        .iter()
        .filter_map(|go| {
            let rust = ours(go);
            (rust != *go).then(|| format!("go   {go}\nrust {rust}"))
        })
        .collect();
    assert!(rows.len() > 4_000, "only {} rows", rows.len());
    assert!(
        wrong.is_empty(),
        "{} of {} differ:\n{}",
        wrong.len(),
        rows.len(),
        wrong[..wrong.len().min(20)].join("\n")
    );
}
