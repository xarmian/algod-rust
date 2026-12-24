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

//! Acceptance test for `algod-rust node start` (TASK-263 / PLAN-262).
//!
//! Spawns the real binary against a fresh data dir with an inline genesis,
//! then verifies the read-serving REST API: it writes the discovery files,
//! seeds genesis state, serves `/v2/status` / `/genesis` / `/v2/accounts`, and
//! authorizes with EITHER the public or the admin token (the go-algorand rule
//! that lets `goal` — which prefers the admin token — drive the node).

#![cfg(unix)]

use std::path::Path;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use algo_types::Address;

const FUNDED_AMOUNT: u64 = 5_000_000;

fn sigterm(pid: u32) {
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    unsafe {
        kill(pid as i32, 15);
    }
}

struct NodeGuard(Child);
impl Drop for NodeGuard {
    fn drop(&mut self) {
        sigterm(self.0.id());
        let _ = self.0.wait();
    }
}

/// A self-contained genesis: one funded account + valid fee-sink / rewards-pool
/// addresses, `proto: "future"` (a recognized consensus version).
fn write_genesis(dir: &Path, funded: &str) {
    let fees = Address([0xFE; 32]).to_algorand_string();
    let rwd = Address([0xFD; 32]).to_algorand_string();
    let genesis = format!(
        r#"{{"id":"v1","network":"localnet","proto":"future","fees":"{fees}","rwd":"{rwd}","timestamp":0,"alloc":[{{"addr":"{rwd}","comment":"RewardsPool","state":{{"algo":100000,"onl":2}}}},{{"addr":"{funded}","comment":"Wallet1","state":{{"algo":{FUNDED_AMOUNT},"onl":0}}}}]}}"#
    );
    std::fs::write(dir.join("genesis.json"), genesis).unwrap();
}

fn spawn_node(dir: &Path, args: &[&str]) -> NodeGuard {
    let bin = env!("CARGO_BIN_EXE_algod-rust");
    let child = Command::new(bin)
        .args(["node", "start", "-d"])
        .arg(dir)
        .args(["--listen", "127.0.0.1:0"])
        .args(args)
        .spawn()
        .expect("spawn algod-rust node start");
    NodeGuard(child)
}

/// Poll for the server-written `algod.net`; return (base_url, api_token, admin_token).
fn wait_ready(dir: &Path) -> (String, String, String) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(30) {
        if let Ok(net) = std::fs::read_to_string(dir.join("algod.net")) {
            let net = net.trim();
            if !net.is_empty() {
                let api = std::fs::read_to_string(dir.join("algod.token")).unwrap_or_default();
                let admin =
                    std::fs::read_to_string(dir.join("algod.admin.token")).unwrap_or_default();
                if !api.trim().is_empty() && !admin.trim().is_empty() {
                    return (
                        format!("http://{net}"),
                        api.trim().to_string(),
                        admin.trim().to_string(),
                    );
                }
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("node did not write algod.net/algod.token within 30s");
}

async fn get(client: &reqwest::Client, url: &str, token: &str) -> reqwest::Response {
    client
        .get(url)
        .header("X-Algo-API-Token", token)
        .send()
        .await
        .expect("request")
}

#[tokio::test]
async fn node_start_serves_reads_and_accepts_both_tokens() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path();
    let funded = Address([0x11; 32]).to_algorand_string();
    write_genesis(dir, &funded);

    let _node = spawn_node(dir, &[]);
    let (base, api_token, admin_token) = wait_ready(dir);
    let client = reqwest::Client::new();

    // /v2/status authorizes with the PUBLIC token...
    let r = get(&client, &format!("{base}/v2/status"), &api_token).await;
    assert_eq!(r.status(), 200, "status with api token");
    let status: serde_json::Value = r.json().await.unwrap();
    assert_eq!(status["last-round"], 0, "fresh genesis is at round 0");

    // ...and ALSO with the ADMIN token (the go rule that lets `goal` drive it).
    let r = get(&client, &format!("{base}/v2/status"), &admin_token).await;
    assert_eq!(r.status(), 200, "status with admin token must be accepted");

    // ...and a wrong token is rejected.
    let r = get(&client, &format!("{base}/v2/status"), "deadbeef").await;
    assert_eq!(r.status(), 401, "bogus token must be 401");

    // /genesis is public (no token) and carries the funded address.
    let r = client
        .get(format!("{base}/genesis"))
        .send()
        .await
        .expect("genesis request");
    assert_eq!(r.status(), 200);
    assert!(
        r.text().await.unwrap().contains(&funded),
        "/genesis must echo the configured allocation"
    );

    // /v2/blocks/0 serves the genesis block (TASK-270) — previously 500'd
    // because no round-0 block existed.
    let r = get(
        &client,
        &format!("{base}/v2/blocks/0?format=json"),
        &api_token,
    )
    .await;
    assert_eq!(r.status(), 200, "genesis block must serve");
    let blk: serde_json::Value = r.json().await.unwrap();
    assert_eq!(
        blk["block"]["gen"], "localnet-v1",
        "genesis block carries the genesis id"
    );

    // /v2/accounts/{addr} returns the genesis-funded balance.
    let r = get(
        &client,
        &format!("{base}/v2/accounts/{funded}"),
        &admin_token,
    )
    .await;
    assert_eq!(r.status(), 200, "account lookup");
    let acct: serde_json::Value = r.json().await.unwrap();
    assert_eq!(
        acct["amount"], FUNDED_AMOUNT,
        "account amount must match the genesis allocation"
    );
}

#[tokio::test]
async fn node_start_reopens_existing_ledger_without_reseeding() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path();
    let funded = Address([0x22; 32]).to_algorand_string();
    write_genesis(dir, &funded);

    // First boot seeds genesis; drop it, then boot again on the same data dir.
    {
        let _node = spawn_node(dir, &[]);
        let (base, api_token, _admin) = wait_ready(dir);
        let client = reqwest::Client::new();
        let r = get(&client, &format!("{base}/v2/accounts/{funded}"), &api_token).await;
        assert_eq!(r.status(), 200);
    }
    // Clear the first boot's discovery file so `wait_ready` blocks on the
    // second node's fresh (OS-picked) port rather than racing on the stale one.
    std::fs::remove_file(dir.join("algod.net")).ok();

    // Second boot must reopen (not re-seed / not error) and still serve.
    let _node = spawn_node(dir, &[]);
    let (base, api_token, _admin) = wait_ready(dir);
    let client = reqwest::Client::new();
    let r = get(&client, &format!("{base}/v2/accounts/{funded}"), &api_token).await;
    assert_eq!(
        r.status(),
        200,
        "second boot must reopen the existing ledger"
    );
    let acct: serde_json::Value = r.json().await.unwrap();
    assert_eq!(acct["amount"], FUNDED_AMOUNT);
}

fn loadgen(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_algod-rust"))
        .arg("loadgen")
        .args(args)
        .output()
        .expect("run loadgen")
}

/// Eight accounts, in the file `keys`.
fn make_accounts(keys: &str) -> Vec<String> {
    let args = [
        "gen-accounts",
        "--count",
        "8",
        "--deterministic",
        "-o",
        keys,
    ];
    let made = loadgen(&args);
    assert!(made.status.success(), "{made:?}");
    let file: serde_json::Value = serde_json::from_slice(&std::fs::read(keys).unwrap()).unwrap();
    let accounts = file["accounts"].as_array().unwrap().iter();
    let addresses: Vec<_> = accounts
        .map(|a| a["address"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(addresses.len(), 8);
    addresses
}

fn write_dev_genesis(dir: &Path, addresses: &[String]) {
    write_genesis(dir, &addresses[0]);
    let file = dir.join("genesis.json");
    let mut genesis: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    genesis["devmode"] = true.into();
    let alloc = genesis["alloc"].as_array_mut().unwrap();
    alloc.truncate(1);
    for address in addresses {
        alloc.push(serde_json::json!({
            "addr": address, "comment": "load", "state": {"algo": 1_000_000_000, "onl": 0},
        }));
    }
    std::fs::write(file, genesis.to_string()).unwrap();
}

/// go `TestTxnGroupDeltasDevMode`: a dev node with `EnableTxnEvalTracer` has
/// the delta of a transaction, by its id and by its round. One without the
/// setting answers 501.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dev_node_with_the_tracer_answers_the_group_delta_endpoints() {
    for tracer in [true, false] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = |name: &str| tmp.path().join(name).to_str().unwrap().to_string();
        let (keys, txids) = (path("keys.json"), path("txids"));
        let dir = tmp.path().join("node");
        std::fs::create_dir(&dir).unwrap();
        write_dev_genesis(&dir, &make_accounts(&keys));
        if tracer {
            std::fs::write(dir.join("config.json"), r#"{"EnableTxnEvalTracer": true}"#).unwrap();
        }
        let _node = spawn_node(&dir, &[]);
        let (url, token, _) = wait_ready(&dir);
        let args = [
            ["run", "--algod-urls", &url, "--token"],
            [&token, "--keys", &keys, "--output"],
            [&path("report.json"), "--fixed-count", "1", "--group-size"],
            ["1", "--duration-secs", "30", "--txids-out"],
        ];
        let sent = loadgen(&[&args.concat()[..], &[&txids]].concat());
        assert!(sent.status.success(), "{sent:?}");
        let txid = std::fs::read_to_string(&txids).unwrap().trim().to_string();

        let client = reqwest::Client::new();
        let by_id = format!("{url}/v2/deltas/txn/group/{txid}");
        let by_round = format!("{url}/v2/deltas/1/txn/group");
        let by_id = get(&client, &by_id, &token).await;
        let by_round = get(&client, &by_round, &token).await;
        if !tracer {
            assert_eq!([&by_id, &by_round].map(|r| r.status().as_u16()), [501; 2]);
            continue;
        }
        assert_eq!([&by_id, &by_round].map(|r| r.status().as_u16()), [200; 2]);
        let by_id: serde_json::Value = by_id.json().await.unwrap();
        let by_round: serde_json::Value = by_round.json().await.unwrap();
        let round = get(&client, &format!("{url}/v2/deltas/1"), &token).await;
        let round: serde_json::Value = round.json().await.unwrap();
        assert_eq!(round["Txids"], by_id["Txids"]);
        assert!(round["Hdr"].get("seed").is_none(), "{round}");
        let groups = by_round["Deltas"].as_array().unwrap();
        assert_eq!(groups.len(), 1, "{by_round}");
        assert_eq!(groups[0]["Ids"], serde_json::json!([txid]));
        assert_eq!(by_id["Txids"].as_object().unwrap().len(), 1, "{by_id}");
        assert!(by_id["Txleases"].is_null());
        // Of the pool: go does not trace the commit of the block.
        assert!(by_id["Hdr"].get("seed").is_none(), "{by_id}");
        assert_eq!(groups[0]["Delta"], by_id);
    }
}

/// `loadgen` against a dev node: every transaction it counts is in a block, and
/// a second node that follows the first ends with the same accounts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loadgen_drives_a_dev_node_and_a_follower_reaches_its_state() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = |name: &str| tmp.path().join(name).to_str().unwrap().to_string();
    let keys = path("keys.json");
    let addresses = make_accounts(&keys);

    let (leader, follower) = (tmp.path().join("leader"), tmp.path().join("follower"));
    for dir in [&leader, &follower] {
        std::fs::create_dir(dir).unwrap();
        write_dev_genesis(dir, &addresses);
    }
    let _leader = spawn_node(&leader, &[]);
    let (url, token, _) = wait_ready(&leader);

    let (report, txids) = (path("fixed.json"), path("txids"));
    let common = ["--algod-urls", &url, "--token", &token, "--keys", &keys];
    let run = |args: &[&str], report: &str| {
        let out = loadgen(&[&["run"], &common[..], &["--output", report], args].concat());
        assert!(out.status.success(), "{out:?}");
        let text = std::fs::read(report).unwrap();
        serde_json::from_slice::<serde_json::Value>(&text).unwrap()
    };
    let fixed = [
        "--fixed-count",
        "12",
        "--group-size",
        "2",
        "--txids-out",
        &txids,
        "--duration-secs",
        "60",
    ];
    let fixed = run(&fixed, &report)["fixed"].clone();
    assert_eq!(fixed["expected_txns"], 24);
    assert_eq!(fixed["submitted_txns"], 24);
    assert_eq!(fixed["confirmed_txns"], 24);
    assert_eq!(
        fixed["submitted_txid_set_sha256"],
        fixed["confirmed_txid_set_sha256"]
    );

    // The same transactions are in the blocks.
    let client = reqwest::Client::new();
    let json = |url: String, token: String| {
        let client = client.clone();
        async move {
            let answer = get(&client, &url, &token).await;
            assert_eq!(answer.status(), 200, "{url}");
            answer.json::<serde_json::Value>().await.unwrap()
        }
    };
    let mut in_blocks = Vec::new();
    for round in 1..=fixed["last_confirmed_round"].as_u64().unwrap() {
        let ids = json(format!("{url}/v2/blocks/{round}/txids"), token.clone()).await;
        let ids = ids["blockTxids"].as_array().unwrap();
        in_blocks.extend(ids.iter().map(|id| id.as_str().unwrap().to_string()));
    }
    in_blocks.sort();
    let listed = std::fs::read_to_string(&txids).unwrap();
    assert_eq!(listed.lines().collect::<Vec<_>>(), in_blocks);

    let timed = [
        "--target-tps",
        "40",
        "--duration-secs",
        "3",
        "--ramp-secs",
        "1",
        "--confirm-sample",
        "5",
    ];
    let timed = run(&timed, &path("timed.json"));
    let submission = &timed["submission"];
    let accepted = submission["accepted_txns"].as_u64().unwrap();
    assert!(accepted > 0, "{timed}");
    assert_eq!(submission["failed_groups"], 0, "{timed}");
    assert!(timed["confirmation"]["samples"].as_u64().unwrap() > 0);
    let status = json(format!("{url}/v2/status"), token.clone()).await;
    // A dev node makes one block for each group.
    assert_eq!(status["last-round"], 12 + accepted);

    let config = r#"{"EnableTxnEvalTracer": true}"#;
    std::fs::write(follower.join("config.json"), config).unwrap();
    let _follower = spawn_node(&follower, &["--follow", &url, "--follow-token", &token]);
    let (own_url, own_token, _) = wait_ready(&follower);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let own = json(format!("{own_url}/v2/status"), own_token.clone()).await;
        if own["last-round"] == status["last-round"] {
            break;
        }
        assert!(Instant::now() < deadline, "{own} is behind {status}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for address in &addresses {
        let account = |url: &str, token: &str| {
            json(format!("{url}/v2/accounts/{address}"), token.to_string())
        };
        assert_eq!(
            account(&url, &token).await,
            account(&own_url, &own_token).await
        );
    }

    // The follower keeps the delta of the group in the last block.
    let last = &status["last-round"];
    let ids = json(format!("{url}/v2/blocks/{last}/txids"), token.clone()).await;
    let deltas = format!("{own_url}/v2/deltas/{last}/txn/group");
    let deltas = json(deltas, own_token.clone()).await;
    assert_eq!(deltas["Deltas"].as_array().unwrap().len(), 1, "{deltas}");
    assert_eq!(deltas["Deltas"][0]["Ids"], ids["blockTxids"]);
    assert!(deltas["Deltas"][0]["Delta"]["Hdr"]["seed"].is_string());
}

#[test]
fn loadgen_refuses_a_key_file_it_cannot_sign_with() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let keys = tmp.path().join("keys.json");
    let address = Address([0x11; 32]).to_algorand_string();
    for (accounts, want) in [
        (serde_json::json!([]), "key file contains no accounts"),
        (
            serde_json::json!([{"address": address, "seed": "00".repeat(32)}]),
            "does not match its seed",
        ),
        (
            serde_json::json!([{"address": address, "seed": "00"}]),
            "seed must be 32 bytes, got 1",
        ),
    ] {
        let file = serde_json::json!({ "accounts": accounts });
        std::fs::write(&keys, file.to_string()).unwrap();
        let keys = keys.to_str().unwrap();
        let out = loadgen(&["run", "--algod-urls", "http://127.0.0.1:1", "--keys", keys]);
        let text = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && text.contains(want), "{text}");
    }
}
