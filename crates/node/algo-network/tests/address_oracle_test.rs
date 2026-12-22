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

//! What go makes of a peer's address and of a `DNSBootstrapID`. The fixtures
//! come from `tools/address-oracle/run.sh`.

use std::io::Read;

use algo_network::connect::build_gossip_url;
use algo_network::dns_bootstrap::parse_dns_bootstrap;
use algo_types::go_url::{http_peer_url, parse_host_or_url};
use serde_json::{json, Value};

/// Rows that differ only because `regex` is not go's `regexp` (#2897).
const REGEXP_DIALECT_ROWS: usize = 238;

fn is_regexp_dialect(go: &Value, rust: &Value) -> bool {
    [go, rust].iter().any(|row| {
        let err = row["err"].as_str().unwrap_or("");
        err.starts_with("dedup regex does not compile")
    })
}

/// Runs `ours` on every row and compares; empty texts are left out, as go does.
fn replay(gz: &[u8], at_least: usize, dialect: usize, ours: impl Fn(&Value) -> Value) {
    let mut text = String::new();
    flate2::read::GzDecoder::new(gz)
        .read_to_string(&mut text)
        .expect("fixture is gzip");
    let mut n = 0;
    let mut tolerated = 0;
    let mut wrong = Vec::new();
    for line in text.lines() {
        n += 1;
        let go: Value = serde_json::from_str(line).expect("fixture row");
        let mut rust = ours(&go);
        rust.as_object_mut()
            .unwrap()
            .retain(|k, v| v != "" || go.get(k).is_some());
        if rust == go {
            continue;
        }
        if is_regexp_dialect(&go, &rust) {
            tolerated += 1;
        } else {
            wrong.push(format!("go   {go}\nrust {rust}"));
        }
    }
    assert!(n >= at_least, "only {n} rows");
    assert!(
        wrong.is_empty(),
        "{} of {n} differ:\n{}",
        wrong.len(),
        wrong[..wrong.len().min(25)].join("\n")
    );
    assert_eq!(tolerated, dialect);
}

#[test]
fn addresses_are_used_as_in_go() {
    replay(
        include_bytes!("fixtures/address_go.jsonl.gz"),
        3_000,
        0,
        |go| {
            let addr = go["addr"].as_str().unwrap();
            match parse_host_or_url(addr) {
                Err(e) => json!({ "addr": addr, "err": e.to_string() }),
                Ok(url) => json!({
                    "addr": addr,
                    "url": url.to_string(),
                    "hostname": url.hostname(),
                    "gossip": build_gossip_url(addr, "test-v1").unwrap(),
                    "http": http_peer_url(addr, "/v1/test-v1/block/1a").unwrap(),
                }),
            }
        },
    );
}

#[test]
fn dns_bootstrap_is_read_as_in_go() {
    replay(
        include_bytes!("fixtures/dns_bootstrap_go.jsonl.gz"),
        2_000,
        REGEXP_DIALECT_ROWS,
        |go| {
            let mut rust = json!({
                "id": go["id"], "network": go["network"], "overridden": go["overridden"]
            });
            match parse_dns_bootstrap(
                go["id"].as_str().unwrap(),
                go["network"].as_str().unwrap(),
                go["overridden"].as_bool().unwrap(),
            ) {
                Err(e) => rust["err"] = json!(e.to_string()),
                Ok(b) => {
                    rust["primary"] = json!(b.primary_srv_bootstrap);
                    rust["backup"] = json!(b.backup_srv_bootstrap);
                    if let Some(d) = b.dedup_exp {
                        rust["dedup"] = json!(d.as_str());
                    }
                }
            }
            rust
        },
    );
}
