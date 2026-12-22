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
use algo_network::go_regexp::GoRegexp;
use algo_types::go_url::{http_peer_url, parse_host_or_url};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};

/// Runs `ours` on every row and compares; empty texts are left out, as go does.
fn replay(gz: &[u8], at_least: usize, ours: impl Fn(&Value) -> Value) {
    let mut text = String::new();
    flate2::read::GzDecoder::new(gz)
        .read_to_string(&mut text)
        .expect("fixture is gzip");
    let mut n = 0;
    let mut wrong = Vec::new();
    for line in text.lines() {
        n += 1;
        let go: Value = serde_json::from_str(line).expect("fixture row");
        let mut rust = ours(&go);
        rust.as_object_mut()
            .unwrap()
            .retain(|k, v| v != "" || go.get(k).is_some());
        if rust != go {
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
}

#[test]
fn addresses_are_used_as_in_go() {
    replay(
        include_bytes!("fixtures/address_go.jsonl.gz"),
        3_000,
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

#[test]
fn expressions_are_compiled_and_matched_as_in_go() {
    let mut text = String::new();
    flate2::read::GzDecoder::new(&include_bytes!("fixtures/regexp_go.jsonl.gz")[..])
        .read_to_string(&mut text)
        .expect("fixture is gzip");
    let mut lines = text.lines();
    let texts: Vec<String> = serde_json::from_str(lines.next().unwrap()).unwrap();
    let mut n = 0;
    let mut refused = 0;
    let mut wrong = Vec::new();
    for line in lines {
        n += 1;
        let go: Value = serde_json::from_str(line).expect("fixture row");
        let expr = STANDARD.decode(go["expr"].as_str().unwrap()).unwrap();
        let mut rust = json!({ "expr": go["expr"] });
        match GoRegexp::compile(&expr) {
            Err(e) => {
                refused += 1;
                rust["err"] = json!(e);
            }
            Ok(re) => {
                if !expr.is_empty() {
                    rust["str"] = json!(re.as_str());
                }
                let left: Vec<_> = texts.iter().map(|t| re.remove_all(t)).collect();
                rust["left"] = json!(left);
            }
        }
        if rust != go {
            let show = |v: &Value| v.to_string().chars().take(900).collect::<String>();
            let expr: String = String::from_utf8_lossy(&expr).chars().take(200).collect();
            wrong.push(format!(
                "{expr:?}\n  go   {}\n  rust {}",
                show(&go),
                show(&rust)
            ));
        }
    }
    assert!(n > 17_000 && refused > 4_000, "{n} rows, {refused} refused");
    assert!(
        wrong.is_empty(),
        "{} of {n} rows differ:\n{}",
        wrong.len(),
        wrong[..wrong.len().min(15)].join("\n")
    );
}
