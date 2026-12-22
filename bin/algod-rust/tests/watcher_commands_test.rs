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

//! The commands that watch a running node or network (`follow`,
//! `health-monitor`, `observe`, `capture-wire`), each run as a process (issue
//! #2875). The node they watch answers with the committed bench corpus: 2,000
//! blocks made by go-algorand.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use algo_network::{GossipNode, Phonebook, Tag, WebsocketNetwork, WebsocketNetworkConfig};
use algo_types::Block;
use axum::extract::Path as UrlPath;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use tempfile::TempDir;

mod common;

type Blocks = BTreeMap<u64, Vec<u8>>;

fn read_blocks(corpus: &str) -> Blocks {
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../benchmarks/corpus")
        .join(corpus)
        .join("blocks.bin");
    let bytes = std::fs::read(file).expect("blocks.bin");
    algo_bench::corpus::parse_blocks(&bytes)
        .expect("blocks.bin")
        .into_iter()
        .map(|r| (r.round, r.payload.to_vec()))
        .collect()
}

fn blocks() -> &'static Blocks {
    static BLOCKS: OnceLock<Blocks> = OnceLock::new();
    BLOCKS.get_or_init(|| read_blocks("small"))
}

/// The first rounds of the public testnet, with their certificates.
fn testnet() -> &'static Blocks {
    static BLOCKS: OnceLock<Blocks> = OnceLock::new();
    BLOCKS.get_or_init(|| read_blocks("testnet-prefix50"))
}

fn block(chain: &Blocks, round: u64) -> Block {
    algo_codec::decode_block_response(&chain[&round])
        .expect("block")
        .block
}

/// A node at `first` that moves on by `step` rounds each time it is asked to
/// wait, or for its status when `on_status`, up to `last`; a wait there fails.
/// It has the blocks up to its round, or `blocks_to`.
fn moving_node(
    chain: &'static Blocks,
    first: u64,
    last: u64,
    step: u64,
    on_status: bool,
    blocks_to: u64,
) -> String {
    let tip = Arc::new(AtomicU64::new(first));
    let at = |round: u64| {
        axum::Json(serde_json::json!({
            "last-round": round,
            "last-version": "",
            "next-version": "",
            "next-version-round": round + 1,
            "next-version-supported": true,
            "time-since-last-round": 0,
            "catchup-time": 0,
            "stopped-at-unsupported-round": false,
        }))
    };
    let advance = move |tip: &AtomicU64| {
        let next = (tip.load(Ordering::SeqCst) + step).min(last);
        tip.store(next, Ordering::SeqCst);
        next
    };
    let (of_status, of_wait, of_block) = (tip.clone(), tip.clone(), tip);
    let status = move || {
        let round = of_status.load(Ordering::SeqCst);
        if on_status {
            advance(&of_status);
        }
        async move { at(round) }
    };
    let wait = move |UrlPath(after): UrlPath<u64>| {
        let answer = if after >= last {
            StatusCode::BAD_REQUEST.into_response()
        } else {
            at(advance(&of_wait)).into_response()
        };
        async move { answer }
    };
    let block = move |UrlPath(round): UrlPath<u64>| {
        let answer = match chain.get(&round) {
            Some(body) if round <= of_block.load(Ordering::SeqCst).max(blocks_to) => {
                ([("content-type", "application/msgpack")], body.clone()).into_response()
            }
            _ => StatusCode::NOT_FOUND.into_response(),
        };
        async move { answer }
    };
    let router = axum::Router::new()
        .route("/v2/status", get(status))
        .route("/v2/status/wait-for-block-after/{round}", get(wait))
        .route("/v2/blocks/{round}", get(block));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("listen");
    listener.set_nonblocking(true).expect("nonblocking");
    let url = format!("http://{}", listener.local_addr().expect("address"));
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(async {
                let listener = tokio::net::TcpListener::from_std(listener).expect("listener");
                axum::serve(listener, router).await.expect("serve");
            });
    });
    url
}

/// `algod-rust <args>` running in `dir`, with its output in a file.
struct Process {
    child: Child,
    log: PathBuf,
}

impl Process {
    fn start(dir: &Path, args: &[&str]) -> Self {
        let log = dir.join("log");
        let file = std::fs::File::create(&log).expect("log");
        let child = Command::new(env!("CARGO_BIN_EXE_algod-rust"))
            .args(args)
            .current_dir(dir)
            .env("RUST_LOG", "info")
            .env("NO_COLOR", "1")
            .stdout(file.try_clone().expect("log"))
            .stderr(Stdio::from(file))
            .spawn()
            .expect("start algod-rust");
        Self { child, log }
    }

    fn text(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    #[track_caller]
    fn wait_until(&self, what: &str, done: impl Fn(&str) -> bool) -> String {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let text = self.text();
            if done(&text) {
                return text;
            }
            assert!(Instant::now() < deadline, "no {what} in:\n{text}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Wait for the process to end by itself; gives its success and output.
    #[track_caller]
    fn finish(mut self) -> (bool, String) {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = self.child.try_wait().expect("status") {
                return (status.success(), self.text());
            }
            assert!(Instant::now() < deadline, "still running:\n{}", self.text());
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            common::stop_node(&mut self.child);
        }
    }
}

/// `follow` compares each block that go's node reaches, also the ones it moved
/// past between two answers, and writes a report for every 100.
#[test]
fn follow_compares_every_new_block_of_go() {
    let dir = TempDir::new().expect("tempdir");
    let url = moving_node(blocks(), 700, 920, 55, false, 0);
    let args = ["follow", "--algod-url", &url, "--report-dir", "reports"];
    let (ok, text) = Process::start(dir.path(), &args).finish();
    // It only ends when the node does not answer any more.
    assert!(!ok, "{text}");

    let mut rounds = 0;
    for last in [810, 920] {
        let file = dir
            .path()
            .join("reports")
            .join(format!("conformance-{last}.json"));
        let report: serde_json::Value =
            serde_json::from_slice(&std::fs::read(file).expect("report")).expect("report");
        assert_eq!(report["failed"], 0, "{report}");
        assert_eq!(report["passed"], report["total_rounds"]);
        rounds += report["total_rounds"].as_u64().expect("rounds");
    }
    assert_eq!(rounds, 220);
}

/// The statistics of go's `algoh` for the blocks `start + 1..=end` of `chain`.
/// The hash go gave a block is in the header of the next one.
#[track_caller]
fn check_health_monitor(chain: &'static Blocks, start: u64, end: u64) {
    let dir = TempDir::new().expect("tempdir");
    let url = moving_node(chain, start - 5, start, 1, true, end);
    let args = ["health-monitor", "--algod-url", &url];
    let times = ["--poll-interval-ms", "20", "--stall-detect-ms", "300"];
    let mut monitor = Process::start(dir.path(), &[&args[..], &times].concat());
    // It starts when the round stops changing, at `start`, and says nothing
    // about that block: go needs the one before it for the times.
    let last = format!("round={end} ");
    let text = monitor.wait_until("last round", |t| t.contains(&last));
    let stats: Vec<&str> = text.lines().filter(|l| l.contains("block stats")).collect();
    assert_eq!(stats.len() as u64, end - start, "{text}");
    for (line, round) in stats.iter().zip(start + 1..) {
        let response = algo_codec::decode_block_response(&chain[&round]).expect("block");
        let field = |map: &rmpv::Value, key: &str| {
            let mut entries = map.as_map().expect("map").iter();
            let entry = entries.find(|(k, _)| k.as_str() == Some(key))?;
            Some(entry.1.clone())
        };
        let cert = response.cert.as_ref();
        // A DevMode block has a certificate without a proposal.
        let proposer = match cert.and_then(|cert| field(cert, "prop")) {
            Some(prop) => {
                let account = field(&prop, "oprop").expect("oprop");
                algo_types::Address(account.as_slice().unwrap().try_into().unwrap())
            }
            None => Default::default(),
        };
        let payset = response.block.payset;
        let users: HashSet<_> = payset.iter().map(|t| t.txn.sender).collect();
        let hash = algo_types::Digest(block(chain, round + 1).branch);
        for want in [
            format!("round={round} "),
            format!("hash=blk-{hash} "),
            format!("original_proposer={} ", proposer.to_algorand_string()),
            format!("transactions={} ", payset.len()),
            format!("active_users={} ", users.len()),
            "network_downtime_ms=0".to_string(),
        ] {
            assert!(line.contains(&want), "no {want:?} in {line}");
        }
    }
    #[cfg(unix)]
    // SAFETY: `kill` takes no pointers and the child has not been waited for.
    unsafe {
        libc::kill(monitor.child.id() as libc::pid_t, libc::SIGINT);
    }
    #[cfg(not(unix))]
    monitor.child.kill().expect("kill");
    let _ = monitor.child.wait();
    if cfg!(unix) {
        let text = monitor.text();
        assert!(text.contains("health-monitor: exiting"), "{text}");
    }
}

#[test]
fn health_monitor_reports_the_blocks_of_go() {
    check_health_monitor(blocks(), 712, 720);
}

/// Before consensus v40 only the certificate names the proposer.
#[test]
fn health_monitor_takes_the_proposer_from_the_certificate() {
    check_health_monitor(testnet(), 10, 20);
}

/// A relay in this process, and its address.
async fn relay(genesis_id: &str) -> (Arc<WebsocketNetwork>, String) {
    let config = WebsocketNetworkConfig {
        genesis_id: genesis_id.to_string(),
        network_id: "testnet".to_string(),
        net_address: Some("127.0.0.1:0".to_string()),
        relay_messages: true,
        ..Default::default()
    };
    let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
    let network = Arc::new(WebsocketNetwork::new(config, phonebook));
    network.clone().start_arc().await.expect("start the relay");
    let (address, listening) = network.address();
    assert!(listening);
    let address = address.trim_start_matches("http://").to_string();
    (network, address)
}

/// What a relay sends on is what `observe` prints and `capture-wire` saves.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn observe_and_capture_wire_see_what_a_relay_sends() {
    let (network, address) = relay("testnet-v1.0").await;
    let (seen, saved) = (TempDir::new().unwrap(), TempDir::new().unwrap());
    let observe = Process::start(
        seen.path(),
        &["observe", "--network", "testnet", "--relay-addr", &address],
    );
    let capture = Process::start(
        saved.path(),
        &[
            "capture-wire",
            "--relay-addr",
            &address,
            "--genesis-id",
            "testnet-v1.0",
            "--output-dir",
            "wire",
            "--count",
            "6",
        ],
    );

    // Different payloads each time: a peer does not get the same one twice.
    let mut sent = HashSet::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    let sees = |tag: &str| observe.text().contains(&format!(r#""tag":"{tag}""#));
    let mut round = 1;
    while !(sees("PP") && sees("VB") && saved.path().join("wire/manifest.json").exists()) {
        assert!(Instant::now() < deadline, "{}", observe.text());
        for tag in [Tag::ProposalPayload, Tag::VoteBundle] {
            let data = blocks()[&round].clone();
            round += 1;
            sent.insert(data.clone());
            network.broadcast(tag, data, true, None).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let (ok, text) = tokio::task::block_in_place(|| capture.finish());
    assert!(ok, "{text}");
    let wire = saved.path().join("wire");
    let manifest: serde_json::Value =
        serde_json::from_slice(&std::fs::read(wire.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["genesis_id"], "testnet-v1.0");
    let messages = manifest["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 6);
    assert_eq!(manifest["message_count"], 6);
    for message in messages {
        let data = std::fs::read(wire.join(message["filename"].as_str().unwrap())).unwrap();
        assert_eq!(message["size"], data.len());
        assert!(sent.contains(&data), "{message}");
    }

    let sizes: HashSet<u64> = sent.iter().map(|d| d.len() as u64).collect();
    let lines: Vec<serde_json::Value> = observe
        .text()
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    for line in &lines {
        assert!(sizes.contains(&line["size"].as_u64().unwrap()), "{line}");
    }
    drop(observe);
    network.stop().await;
}

#[test]
fn a_network_without_a_genesis_id_is_refused() {
    let dir = TempDir::new().expect("tempdir");
    let (ok, text) = Process::start(dir.path(), &["observe", "--network", "nowhere"]).finish();
    assert!(!ok);
    assert!(text.contains("unknown network 'nowhere'"), "{text}");
}
