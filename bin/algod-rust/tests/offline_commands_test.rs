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
//! The commands that read blocks from another node (`sync`, `replay`,
//! `catchpoint`, `validate`, `capture`, `bench`), each run as a process against
//! an HTTP server that answers with go's own data (issue #2875).
//!
//! The data is the committed bench corpus: 2,000 blocks made by go-algorand,
//! the state go was left with after them (`corpus.json`) and a catchpoint file
//! go wrote on the way with its label. Everything asserted about the ledger
//! comes from there.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use algo_bench::corpus;
use algo_bench::replay_state::{compare_with_corpus, compute_final_state, KnownSet};
use algo_ledger::store_trait::LedgerStore;
use algo_ledger::SqliteLedger;
use algo_types::AccountStatus;
use axum::extract::Path as UrlPath;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use tempfile::TempDir;

mod common;

/// The last round of the corpus.
const LAST: u64 = 2000;
/// Rounds between a catchpoint's balances and its label (`CatchpointLookback`).
const CATCHPOINT_LOOKBACK: u64 = 320;

fn corpus_dir(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../benchmarks/corpus")
        .join(name)
}

fn corpus_json(name: &str) -> serde_json::Value {
    let text = std::fs::read(corpus_dir(name).join("corpus.json")).expect("corpus.json");
    serde_json::from_slice(&text).expect("corpus.json")
}

type Blocks = BTreeMap<u64, Vec<u8>>;

/// `/v2/blocks/{round}?format=msgpack` of go, by round.
fn read_blocks(corpus: &str) -> Blocks {
    let bytes = std::fs::read(corpus_dir(corpus).join("blocks.bin")).expect("blocks.bin");
    corpus::parse_blocks(&bytes)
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

/// go's catchpoint label and the digest of the block it names.
fn go_catchpoint() -> (String, u64, String) {
    let start = &corpus_json("small-catchpoint")["start"];
    let label = start["catchpoint"].as_str().expect("label").to_string();
    let round = start["round"].as_u64().expect("round");
    let block = algo_codec::decode_block_response(&blocks()[&round])
        .expect("block")
        .block;
    let digest = hex::encode(algo_codec::compute_block_digest(&block).0);
    (label, round, digest)
}

/// Serve the corpus as a node at `tip` would, with `replaced` blocks swapped
/// in; returns the base URL. The server lives as long as the test process.
fn node(tip: u64, replaced: &[(u64, Vec<u8>)]) -> String {
    node_on(blocks(), tip, replaced)
}

fn node_on(chain: &'static Blocks, tip: u64, replaced: &[(u64, Vec<u8>)]) -> String {
    let replaced: Arc<Blocks> = Arc::new(replaced.iter().cloned().collect());
    let of_chain = replaced.clone();
    // go's block service, for other nodes: the round is in base 36.
    let peer_block = move |UrlPath((_, round)): UrlPath<(String, String)>| {
        let round = u64::from_str_radix(&round, 36).expect("a base 36 round");
        let body = of_chain.get(&round).or_else(|| chain.get(&round));
        let answer = match body {
            Some(body) if round <= tip => with_certificate(body).into_response(),
            _ => StatusCode::NOT_FOUND.into_response(),
        };
        async move { answer }
    };
    let block = move |UrlPath(round): UrlPath<u64>| {
        let body = replaced.get(&round).or_else(|| chain.get(&round));
        let answer = match body {
            Some(body) if round <= tip => (
                StatusCode::OK,
                [("content-type", "application/msgpack")],
                body.clone(),
            )
                .into_response(),
            _ => (
                StatusCode::NOT_FOUND,
                r#"{"message":"failed to retrieve information from the ledger"}"#,
            )
                .into_response(),
        };
        async move { answer }
    };
    let status = move || async move {
        axum::Json(serde_json::json!({
            "last-round": tip,
            "last-version": "",
            "next-version": "",
            "next-version-round": tip + 1,
            "next-version-supported": true,
            "time-since-last-round": 0,
            "catchup-time": 0,
            "stopped-at-unsupported-round": false,
            "last-catchpoint": go_catchpoint().0,
        }))
    };
    let genesis = std::fs::read(corpus_dir("small").join("genesis.json")).expect("genesis.json");
    let catchpoint =
        std::fs::read(corpus_dir("small-catchpoint").join("catchpoint.tar")).expect("catchpoint");
    // go serves the ledger file under the round in base 36: 1500 is "15o".
    let ledger = move |UrlPath((_, round)): UrlPath<(String, String)>| {
        let answer = if round == "15o" {
            (
                [("content-type", algo_network::LEDGER_RESPONSE_CONTENT_TYPE)],
                catchpoint.clone(),
            )
                .into_response()
        } else {
            StatusCode::NOT_FOUND.into_response()
        };
        async move { answer }
    };
    let router = axum::Router::new()
        .route("/v2/blocks/{round}", get(block))
        .route("/v2/status", get(status))
        .route("/genesis", get(move || async move { genesis }))
        .route("/v1/{genesis}/block/{round}", get(peer_block))
        .route("/v1/{genesis}/ledger/{round}", get(ledger));

    serve(router)
}

/// Serve `router` for as long as the test process lives; returns the base URL.
fn serve(router: axum::Router) -> String {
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

/// The REST API leaves out the certificate a DevMode block does not have; the
/// block service sends the empty one.
fn with_certificate(body: &[u8]) -> Vec<u8> {
    let mut body = body.to_vec();
    if body[0] == 0x81 {
        body[0] = 0x82;
        body.extend_from_slice(b"\xa4cert\x80");
    }
    body
}

struct Run {
    ok: bool,
    text: String,
}

/// Run `algod-rust <args>` in `dir`.
fn algod_rust(dir: &Path, args: &[&str]) -> Run {
    let Output {
        status,
        stdout,
        stderr,
    } = Command::new(env!("CARGO_BIN_EXE_algod-rust"))
        .args(args)
        .current_dir(dir)
        .env("RUST_LOG", "info")
        .output()
        .expect("run algod-rust");
    Run {
        ok: status.success(),
        text: format!(
            "{}{}",
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr)
        ),
    }
}

impl Run {
    #[track_caller]
    fn succeeds(self) -> String {
        assert!(self.ok, "failed:\n{}", self.text);
        self.text
    }

    #[track_caller]
    fn fails_with(self, want: &str) {
        assert!(!self.ok, "succeeded:\n{}", self.text);
        assert!(self.text.contains(want), "no {want:?} in:\n{}", self.text);
    }
}

fn genesis_path() -> String {
    genesis_path_of("small")
}

fn genesis_path_of(corpus: &str) -> String {
    let path = corpus_dir(corpus).join("genesis.json");
    path.to_str().expect("utf-8").to_string()
}

/// The ledger `<dir>/ledger` holds the state go had after its last block, as
/// `corpus` recorded it.
#[track_caller]
fn assert_final_state_of_go(dir: &Path, corpus: &str) {
    let genesis = std::fs::read_to_string(genesis_path()).expect("genesis.json");
    let genesis = algo_ledger::parse_genesis_json(&genesis).expect("genesis.json");
    let mut known = KnownSet::new(&genesis).expect("genesis accounts");
    let first = corpus_json(corpus)["rounds"]["first"]
        .as_u64()
        .expect("first");
    for (_, body) in blocks().range(first.max(1)..) {
        known.add_block(
            &algo_codec::decode_block_response(body)
                .expect("block")
                .block,
        );
    }
    let ledger = SqliteLedger::open(&dir.join("ledger")).expect("open the ledger");
    let state = compute_final_state(
        &ledger,
        &dir.join("ledger.tracker.sqlite"),
        known.addresses(),
        None,
    )
    .expect("final state");
    let wrong = compare_with_corpus(&state, &corpus_json(corpus)["final_state"]);
    assert!(wrong.is_empty(), "{wrong:#?}");
}

fn report(dir: &Path, name: &str) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(dir.join(name)).expect("report")).expect("report")
}

/// The first block from `round` on with a payment, its amount changed after go
/// signed and hashed it.
fn tampered_from(round: u64) -> (u64, Vec<u8>) {
    let key = b"\xa3amt";
    let (round, body) = blocks()
        .range(round..)
        .find(|(_, body)| body.windows(4).any(|w| w == key))
        .expect("a payment");
    let mut body = body.clone();
    let amount = body.windows(4).position(|w| w == key).expect("a payment") + 4;
    // The last byte of the amount, whatever its width.
    let width = match body[amount] {
        0xcc => 1,
        0xcd => 2,
        0xce => 4,
        0xcf => 8,
        _ => 0,
    };
    body[amount + width] ^= 1;
    (*round, body)
}

#[test]
fn sync_from_genesis_reaches_the_state_of_go() {
    let dir = TempDir::new().expect("tempdir");
    let url = node(LAST, &[]);
    let genesis = genesis_path();
    let sync = |extra: &[&str]| {
        let args = [
            &[
                "sync",
                "--algod-url",
                &url,
                "--db",
                "ledger",
                "--genesis",
                &genesis,
            ],
            extra,
        ]
        .concat();
        algod_rust(dir.path(), &args)
    };
    let text = sync(&["--end", "700"]).succeeds();
    assert!(text.contains("Rounds:           1 - 700"), "{text}");
    // Resumes after the last round it has, and takes the end from the node.
    let text = sync(&[]).succeeds();
    assert!(text.contains("Rounds:           701 - 2000"), "{text}");
    assert_final_state_of_go(dir.path(), "small");
    let text = sync(&[]).succeeds();
    assert!(text.contains("already past target round"), "{text}");
}

/// Replays to the balances round of go's catchpoint and exports it. The label
/// is a hash over every account, box, online account and state proof context.
#[test]
fn a_catchpoint_exported_after_a_replay_has_the_label_of_go() {
    let dir = TempDir::new().expect("tempdir");
    let url = node(LAST, &[]);
    let (label, round, digest) = go_catchpoint();
    let balances = (round - CATCHPOINT_LOOKBACK).to_string();
    let text = algod_rust(
        dir.path(),
        &[
            "replay",
            "--stateful",
            "--trie",
            "--avm-execute",
            "--algod-url",
            &url,
            "--db",
            "ledger",
            "--genesis",
            &genesis_path(),
            "--start",
            "1",
            "--end",
            &balances,
            "--report",
            "out/report.json",
        ],
    )
    .succeeds();
    assert!(text.contains("Trie enabled:     yes"), "{text}");
    // Every program gave the effects go recorded in the block.
    let report = report(dir.path(), "out/report.json");
    let avm = &report["avm_stats"];
    assert!(avm["app_calls_total"].as_u64() > Some(1000), "{avm}");
    assert_eq!(avm["app_calls_matching"], avm["app_calls_total"]);
    assert_eq!(report["failures"], serde_json::json!([]));

    let text = algod_rust(
        dir.path(),
        &[
            "catchpoint",
            "export",
            "--db",
            "ledger",
            "--output",
            "out.tar",
            "--no-gzip",
            "--blocks-round",
            &round.to_string(),
            "--block-digest",
            &digest,
        ],
    )
    .succeeds();
    assert!(text.contains(&label), "no {label} in:\n{text}");
}

#[test]
fn catchpoint_file_of_go_imports_and_verifies() {
    let dir = TempDir::new().expect("tempdir");
    let url = node(LAST, &[]);
    let (label, round, _) = go_catchpoint();
    algod_rust(
        dir.path(),
        &[
            "catchpoint",
            "download",
            "--url",
            &url,
            "--genesis-id",
            "benchcorpus-v1",
            "--round",
            &round.to_string(),
            "--output",
            "go.tar",
        ],
    )
    .succeeds();
    assert_eq!(
        std::fs::read(dir.path().join("go.tar")).expect("downloaded file"),
        std::fs::read(corpus_dir("small-catchpoint").join("catchpoint.tar")).expect("file"),
    );
    let import = [
        "catchpoint",
        "import",
        "--file",
        "go.tar",
        "--db",
        "ledger",
        "--label",
    ];
    algod_rust(dir.path(), &[&import[..], &["1500#AAAA"]].concat()).fails_with("label");
    let text = algod_rust(dir.path(), &[&import[..], &[&label]].concat()).succeeds();
    assert!(text.contains("Verification PASSED"), "{text}");
    let verify = ["catchpoint", "verify", "--db", "ledger"];
    let text = algod_rust(dir.path(), &[&verify[..], &["--file", "go.tar"]].concat()).succeeds();
    assert!(text.contains(&format!("Label:    {label}")), "{text}");
    algod_rust(dir.path(), &verify).fails_with("--file is required");
    algod_rust(
        dir.path(),
        &[
            "catchpoint",
            "download",
            "--url",
            &url,
            "--genesis-id",
            "benchcorpus-v1",
            "--round",
            "1501",
            "--output",
            "none.tar",
        ],
    )
    .fails_with("not found");
}

#[test]
fn sync_from_a_catchpoint_reaches_the_state_of_go() {
    let dir = TempDir::new().expect("tempdir");
    let url = node(LAST, &[]);
    let (label, ..) = go_catchpoint();
    let text = algod_rust(
        dir.path(),
        &[
            "sync",
            "--algod-url",
            &url,
            "--db",
            "ledger",
            "--catchpoint",
            &label,
            "--genesis",
            &genesis_path(),
        ],
    )
    .succeeds();
    assert!(text.contains("2000"), "{text}");
    assert_final_state_of_go(dir.path(), "small-catchpoint");
}

#[test]
fn stateless_replay_accepts_every_block_of_go() {
    let url = node(LAST, &[]);
    let reports = std::thread::scope(|scope| {
        let quarter = LAST / 4;
        let runs: Vec<_> = (0..4)
            .map(|i| {
                let (start, end) = (i * quarter + 1, (i + 1) * quarter);
                let url = &url;
                scope.spawn(move || {
                    let dir = TempDir::new().expect("tempdir");
                    let (start, end) = (start.to_string(), end.to_string());
                    algod_rust(
                        dir.path(),
                        &[
                            "replay",
                            "--algod-url",
                            url,
                            "--start",
                            &start,
                            "--end",
                            &end,
                            "--report",
                            "report.json",
                        ],
                    )
                    .succeeds();
                    report(dir.path(), "report.json")
                })
            })
            .collect();
        runs.into_iter()
            .map(|run| run.join().expect("replay"))
            .collect::<Vec<_>>()
    });
    let sum = |field: &str| -> u64 {
        let counts = reports.iter().map(|r| r[field].as_u64().expect("count"));
        counts.sum()
    };
    let corpus = corpus_json("small");
    assert_eq!(sum("blocks_passed"), LAST);
    assert_eq!(sum("blocks_failed"), 0);
    assert_eq!(sum("total_txns"), corpus["txns"]);
    let mut types = BTreeMap::<String, u64>::new();
    for report in &reports {
        for (name, count) in report["txn_type_counts"].as_object().expect("types") {
            *types.entry(name.clone()).or_default() += count.as_u64().expect("count");
        }
    }
    assert_eq!(serde_json::json!(types), corpus["histogram"]["types"]);
}

#[test]
fn a_tampered_block_fails_every_command() {
    let (round, block) = tampered_from(40);
    let url = node(60, &[(round, block)]);
    let genesis = genesis_path();
    for args in [
        &["replay", "--start", "30", "--end", "60"][..],
        &["replay", "--start", "30", "--end", "60", "--fail-fast"],
        &["validate", "--start", "30"],
        &["validate", "--start", "30", "--fail-fast"],
    ] {
        let dir = TempDir::new().expect("tempdir");
        let args = [args, &["--algod-url", &url, "--report", "report.json"]].concat();
        algod_rust(dir.path(), &args).fails_with("1 ");
        let text = report(dir.path(), "report.json").to_string();
        assert!(
            text.contains(&format!("\"round\":{round}")),
            "{args:?}: {text}"
        );
    }
    // Rounds the node does not have.
    let dir = TempDir::new().expect("tempdir");
    algod_rust(
        dir.path(),
        &[
            "replay",
            "--algod-url",
            &url,
            "--start",
            "58",
            "--end",
            "61",
        ],
    )
    .fails_with("1 blocks failed validation");
    algod_rust(
        dir.path(),
        &[
            "sync",
            "--algod-url",
            &url,
            "--genesis",
            &genesis,
            "--end",
            "61",
        ],
    )
    .fails_with("block fetch pipeline failed");
}

/// `sync` into `<dir>/ledger` from `url`.
fn sync(dir: &Path, url: &str, extra: &[&str]) -> Run {
    let genesis = genesis_path();
    let args = ["sync", "--algod-url", url, "--db", "ledger"];
    algod_rust(dir, &[&args[..], &["--genesis", &genesis], extra].concat())
}

/// Leaves only the headers of the blocks after `keep` in `<dir>/ledger`, as a
/// catchpoint import does.
fn drop_blocks_after(dir: &Path, keep: i64) {
    rusqlite::Connection::open(dir.join("ledger.block.sqlite"))
        .expect("the block file")
        .execute("UPDATE blocks SET blkdata = x'' WHERE rnd > ?1", [keep])
        .expect("update");
}

#[test]
fn sync_reports_a_block_that_does_not_apply() {
    // Round 20 is answered with the block of round 21.
    let url = node(22, &[(20, blocks()[&21].clone())]);
    for (extra, failed) in [(&[][..], 3), (&["--fail-fast"], 1), (&["--avm-execute"], 3)] {
        let dir = TempDir::new().expect("tempdir");
        let run = sync(dir.path(), &url, extra);
        assert!(!run.ok, "{}", run.text);
        assert!(run.text.contains("(19 passed, "), "{}", run.text);
        assert!(
            run.text.contains(&format!(", {failed} failed)")),
            "{}",
            run.text
        );
        let ledger = SqliteLedger::open(&dir.path().join("ledger")).expect("open the ledger");
        assert_eq!(ledger.current_round().0, 19);
    }
    let url = node(30, &[]);
    let dir = TempDir::new().expect("tempdir");
    let text = sync(
        dir.path(),
        &url,
        &["--end", "20", "--trie", "--avm-execute"],
    )
    .succeeds();
    assert!(text.contains("Trie enabled:     yes"), "{text}");
    drop_blocks_after(dir.path(), 19);
    sync(dir.path(), &url, &[]).fails_with("tracker at round 20 but blockdb.blocks max is 19");
}

/// Without a relay that serves blocks, `sync --gossip` takes them from REST. It
/// asks the node for the genesis id of a network that it does not know.
#[test]
fn sync_over_gossip_falls_back_to_rest() {
    let url = node(30, &[]);
    for relay in [&["--relay-addr", "127.0.0.1:1"][..], &[]] {
        let dir = TempDir::new().expect("tempdir");
        let text = sync(dir.path(), &url, &[&["--gossip"], relay].concat()).succeeds();
        assert!(
            text.contains("fetched genesis ID from REST endpoint"),
            "{text}"
        );
        assert!(text.contains("(30 passed, 0 failed)"), "{text}");
    }
}

/// go's catchpoint file, imported without the blocks before it: `sync` takes
/// the chain from there to the state of go. A changed file is not verified,
/// and its accounts do not stay in the ledger.
#[test]
fn an_imported_catchpoint_is_synced_from_and_a_changed_one_is_refused() {
    let url = node(LAST, &[]);
    let go = std::fs::read(corpus_dir("small-catchpoint").join("catchpoint.tar")).expect("file");
    let (label, ..) = go_catchpoint();
    let import = |dir: &Path, file: &[u8], extra: &[&str]| {
        std::fs::write(dir.join("go.tar"), file).expect("file");
        let args = ["catchpoint", "import", "--file", "go.tar", "--db", "ledger"];
        algod_rust(dir, &[&args[..], extra].concat())
    };
    let dir = TempDir::new().expect("tempdir");
    let text = import(dir.path(), &go, &["--no-verify"]).succeeds();
    assert!(!text.contains("Verification"), "{text}");
    let text = sync(dir.path(), &url, &[]).succeeds();
    assert!(
        text.contains("the ledger has a catchpoint and no blocks"),
        "{text}"
    );
    assert_final_state_of_go(dir.path(), "small-catchpoint");
    assert!(stored_accounts(dir.path()) > 0);

    let key = b"\xb1blockHeaderDigest\xc4\x20";
    let mut tar = Vec::new();
    flate2::read::GzDecoder::new(go.as_slice())
        .read_to_end(&mut tar)
        .expect("go's file is gzip");
    let digest = tar
        .windows(key.len())
        .position(|w| w == key)
        .expect("a digest");
    tar[digest + key.len()] ^= 1;
    let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    packed.write_all(&tar).expect("write");
    let changed = packed.finish().expect("gzip");
    let dir = TempDir::new().expect("tempdir");
    let run = import(dir.path(), &changed, &[]);
    assert!(
        run.text.contains(&format!("Expected: {label}")),
        "{}",
        run.text
    );
    run.fails_with("catchpoint verification failed");
    assert_eq!(stored_accounts(dir.path()), 0);
}

/// The accounts in a ledger's tracker file, 0 when it has no such table.
fn stored_accounts(dir: &Path) -> i64 {
    let tracker = rusqlite::Connection::open_with_flags(
        dir.join("ledger.tracker.sqlite"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .expect("the tracker file");
    if !tracker.table_exists(None, "accountbase").expect("tables") {
        return 0;
    }
    tracker
        .query_row("SELECT count(*) FROM accountbase", [], |row| row.get(0))
        .expect("count")
}

/// The account answers of a node, by address; 404 for others.
fn accounts_node(accounts: BTreeMap<String, serde_json::Value>) -> String {
    let account = move |UrlPath(address): UrlPath<String>| {
        let answer = accounts.get(&address).cloned();
        async move { answer.map(axum::Json).ok_or(StatusCode::NOT_FOUND) }
    };
    serve(axum::Router::new().route("/v2/accounts/{address}", get(account)))
}

/// A replay resumes, and compares the accounts of a block with a node.
#[test]
fn a_stateful_replay_resumes_and_compares_accounts() {
    const END: u64 = 150;
    let dir = TempDir::new().expect("tempdir");
    let (url, genesis) = (node(END, &[]), genesis_path());
    let replay = |db: &str, end: u64, extra: &[&str]| {
        let end = end.to_string();
        let args = [
            &["replay", "--stateful", "--start", "1", "--end", &end][..],
            &["--algod-url", &url, "--db", db, "--genesis", &genesis],
            extra,
        ]
        .concat();
        algod_rust(dir.path(), &args)
    };
    replay("all", END, &["--avm-execute"]).succeeds();
    let mut touched = 0;
    let ledger = SqliteLedger::open(&dir.path().join("all")).expect("open the ledger");
    let genesis_accounts = std::fs::read_to_string(&genesis).expect("genesis.json");
    let mut known =
        KnownSet::new(&algo_ledger::parse_genesis_json(&genesis_accounts).expect("genesis.json"))
            .expect("genesis accounts");
    for body in blocks().range(1..=END).map(|(_, body)| body) {
        let block = algo_codec::decode_block_response(body)
            .expect("block")
            .block;
        touched = block.payset.len();
        known.add_block(&block);
    }
    assert!(touched > 0, "the compared block has transactions");
    let accounts: BTreeMap<_, _> = known
        .addresses()
        .iter()
        .map(|address| {
            let account = ledger.get_or_default_account(address);
            let status = match account.status {
                AccountStatus::Offline => "Offline",
                AccountStatus::Online => "Online",
                AccountStatus::NotParticipating => "Not Participating",
            };
            let answer = serde_json::json!({
                "address": address.to_algorand_string(),
                "amount": account.micro_algos,
                "amount-without-pending-rewards": account.micro_algos,
                "pending-rewards": 0,
                "rewards": 0,
                "min-balance": 0,
                "round": END,
                "status": status,
                "total-assets-opted-in": account.total_assets_opted_in,
                "total-created-assets": account.total_created_assets,
                "total-apps-opted-in": account.total_apps_opted_in,
                "total-created-apps": account.total_created_apps,
            });
            (address.to_algorand_string(), answer)
        })
        .collect();
    drop(ledger);

    let wrong: BTreeMap<_, _> = accounts
        .iter()
        .map(|(address, answer)| {
            let mut answer = answer.clone();
            for (_, value) in answer.as_object_mut().expect("an object") {
                if let Some(n) = value.as_u64() {
                    *value = (n + 1).into();
                }
            }
            answer["status"] = "Unknown".into();
            (address.clone(), answer)
        })
        .collect();
    // Only the last round is compared.
    let sample = END.to_string();
    let compare = |db: &str, answers: BTreeMap<_, _>| {
        let node = accounts_node(answers);
        replay(db, END - 1, &[]).succeeds();
        let text = [
            &["--compare", "--compare-url", &node][..],
            &["--sample-rate", &sample],
        ];
        let run = replay(db, END, &text.concat());
        assert!(run.text.contains(&format!("{END} - {END}")), "{}", run.text);
        run
    };
    let text = compare("same", accounts).succeeds();
    assert!(text.contains("State mismatches: 0"), "{text}");
    assert!(replay("same", END, &[])
        .succeeds()
        .contains("already past end round"));
    let run = compare("wrong", wrong);
    for field in [
        "amount_without_pending_rewards",
        "status",
        "total_assets_opted_in",
        "total_created_assets",
        "total_apps_opted_in",
        "total_created_apps",
    ] {
        assert!(run.text.contains(field), "no {field} in:\n{}", run.text);
    }
    run.fails_with("state mismatches found during conformance comparison");
    compare("none", BTreeMap::new()).fails_with("accounts could not be compared");
}

/// Blocks that cannot be had, read or applied end a stateful replay, and every
/// one after them fails too; `--fail-fast` ends it at the first. A ledger
/// without the blocks it has applied is refused.
#[test]
fn a_stateful_replay_reports_the_blocks_that_fail() {
    let genesis = genesis_path();
    let other = blocks()[&21].clone();
    // (what the node has at round 20, blocks it has, what the report says)
    for (body, tip, stateless, want) in [
        (Some(vec![0x81]), 22, true, "decode error"),
        (None, 19, true, "fetch error"),
        (Some(other), 22, false, "apply_block error"),
    ] {
        let replaced: Vec<_> = body.map(|b| (20, b)).into_iter().collect();
        let url = node(tip, &replaced);
        for (kind, fail_fast, failed) in [
            ("--stateful", false, 3),
            ("--stateful", true, 1),
            ("--fail-fast", false, 1),
        ] {
            let dir = TempDir::new().expect("tempdir");
            let mut args = vec!["replay", "--start", "1", "--end", "22", kind];
            args.extend(["--algod-url", &url, "--report", "report.json"]);
            if kind == "--stateful" {
                args.extend(["--genesis", &genesis, "--db", "ledger"]);
            } else if !stateless {
                continue;
            }
            if fail_fast {
                args.push("--fail-fast");
            }
            algod_rust(dir.path(), &args).fails_with(&format!("{failed} blocks failed"));
            let report = report(dir.path(), "report.json");
            assert_eq!(report["blocks_passed"], 19, "{want}");
            let failures = report["failures"].as_array().expect("failures");
            assert_eq!(failures.len(), failed, "{want}");
            assert_eq!(failures[0]["round"], 20);
            let text = failures[0]["errors"][0].as_str().expect("a text");
            assert!(text.starts_with(want), "{text}");
        }
    }

    let url = node(30, &[]);
    for (keep, want) in [
        (19, "tracker at round 20 but blockdb.blocks max is 19"),
        (-1, "the ledger is catchpoint-only at round 20"),
    ] {
        let dir = TempDir::new().expect("tempdir");
        let replay = |end: &str| {
            let args = ["replay", "--stateful", "--start", "1", "--end", end];
            let of = ["--algod-url", &url, "--genesis", &genesis, "--db", "ledger"];
            algod_rust(dir.path(), &[&args[..], &of].concat())
        };
        replay("20").succeeds();
        drop_blocks_after(dir.path(), keep);
        replay("30").fails_with(want);
    }
}

#[test]
fn validate_capture_and_bench_read_the_blocks_of_go() {
    let dir = TempDir::new().expect("tempdir");
    let url = node(60, &[]);
    let run =
        |args: &[&str]| algod_rust(dir.path(), &[args, &["--algod-url", &url]].concat()).succeeds();
    run(&["validate", "--start", "1", "--report", "report.json"]);
    let validated = report(dir.path(), "report.json");
    assert_eq!(validated["total_rounds"], 60);
    assert_eq!(validated["failed"], 0);

    run(&["capture", "--start", "1", "--end", "3", "--out", "fixtures"]);
    for round in 1..=3 {
        let name = format!("block_{round}.msgpack");
        assert_eq!(
            std::fs::read(dir.path().join("fixtures").join(&name)).expect("fixture"),
            blocks()[&round],
            "{name}"
        );
    }

    run(&[
        "bench",
        "replay",
        "--start-round",
        "2",
        "--count",
        "9",
        "--output",
        "replay.json",
    ]);
    run(&[
        "bench",
        "decode",
        "--start-round",
        "1",
        "--count",
        "9",
        "--output",
        "decode.json",
    ]);
    assert_eq!(
        report(dir.path(), "replay.json")["config"]["block_count"],
        9
    );
    assert_eq!(report(dir.path(), "decode.json")["scenario"], "decode");
}

#[test]
fn a_ledger_that_cannot_be_started_from_is_refused() {
    let dir = TempDir::new().expect("tempdir");
    let url = node(60, &[]);
    let run = |args: &[&str]| algod_rust(dir.path(), &[args, &["--algod-url", &url]].concat());
    run(&["sync", "--db", "a"]).fails_with("--genesis is required");
    run(&["sync", "--db", "b", "--start", "5"]).fails_with("cannot start sync at round 5");
    run(&["replay", "--start", "9", "--end", "8"]).fails_with("invalid range");
    run(&[
        "replay",
        "--stateful",
        "--db",
        "c",
        "--start",
        "9",
        "--end",
        "8",
    ])
    .fails_with("invalid range");
}

fn http_get(url: &str) -> reqwest::Result<Vec<u8>> {
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    runtime.block_on(async {
        let response = reqwest::get(url).await?.error_for_status()?;
        Ok(response.bytes().await?.to_vec())
    })
}

/// A running `algod-rust relay`.
struct Relay {
    child: Child,
    address: String,
    log: PathBuf,
}

impl Relay {
    /// Start on `chain` = (network, genesis id).
    fn start(dir: &Path, chain: (&str, &str), args: &[&str]) -> Self {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("a free port")
            .port();
        let address = format!("127.0.0.1:{port}");
        let log = dir.join("relay.log");
        let file = std::fs::File::create(&log).expect("log");
        let child = Command::new(env!("CARGO_BIN_EXE_algod-rust"))
            .args(["relay", "--network", chain.0, "--genesis-id", chain.1])
            .args(["--bind-address", &address, "--ledger-path", "ledger"])
            .args(args)
            .current_dir(dir)
            .env("RUST_LOG", "info")
            .env("NO_COLOR", "1")
            .stdout(file.try_clone().expect("log"))
            .stderr(Stdio::from(file))
            .spawn()
            .expect("start the relay");
        Self {
            child,
            address,
            log,
        }
    }

    /// Wait until the relay serves `path` and return the answer.
    #[track_caller]
    fn wait_for(&mut self, path: &str) -> Vec<u8> {
        let deadline = Instant::now() + Duration::from_secs(120);
        let url = format!("http://{}{path}", self.address);
        loop {
            let body = http_get(&url);
            match body {
                Ok(body) => return body,
                Err(e) => {
                    let exited = self.child.try_wait().expect("relay status");
                    assert!(
                        exited.is_none() && Instant::now() < deadline,
                        "{url}: {e}, exited: {exited:?}\n{}",
                        std::fs::read_to_string(&self.log).unwrap_or_default()
                    );
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }
}

impl Relay {
    #[track_caller]
    fn wait_for_log(&self, line: &str) {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let log = std::fs::read_to_string(&self.log).unwrap_or_default();
            if log.contains(line) {
                return;
            }
            assert!(Instant::now() < deadline, "no {line:?} in:\n{log}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        common::stop_node(&mut self.child);
    }
}

/// `block` of a block response: go's block service and its REST API both answer
/// `{"block": ..., "cert": ...}`.
fn block_of(response: &[u8]) -> algo_types::Block {
    algo_codec::decode_block_response(response)
        .expect("block response")
        .block
}

const CORPUS_CHAIN: (&str, &str) = ("custom", "benchcorpus-v1");
const TESTNET: (&str, &str) = ("testnet", "testnet-v1.0");

/// A relay on testnet that follows `peer`, a node's URL.
fn testnet_relay(dir: &Path, peer: &str) -> Relay {
    let args = [
        "--genesis-json",
        &genesis_path_of("testnet-prefix50"),
        "--data-dir",
        ".",
        "--peers",
        peer.trim_start_matches("http://"),
    ];
    Relay::start(dir, TESTNET, &args)
}

/// A relay takes the chain from its peer, checks every certificate against the
/// stake it computed itself, and serves it on; `sync --gossip` then gets every
/// block from the relay alone, since the node it asks has only block 0.
#[test]
fn sync_over_gossip_from_a_relay() {
    let relay_dir = TempDir::new().expect("tempdir");
    let mut relay = testnet_relay(relay_dir.path(), &node_on(testnet(), 20, &[]));
    // Round 20 in base 36, as in go's block service.
    let served = relay.wait_for("/v1/testnet-v1.0/block/k");
    assert_eq!(served, testnet()[&20], "served as go serves it");

    let dir = TempDir::new().expect("tempdir");
    let url = node_on(testnet(), 0, &[]);
    let sync = |relay: &str, network: &str, genesis: &str, end: &str| {
        let args = [
            "sync",
            "--gossip",
            "--relay-addr",
            relay,
            "--network",
            network,
            "--algod-url",
            &url,
            "--db",
            "ledger",
            "--genesis",
            genesis,
            "--end",
            end,
        ];
        algod_rust(dir.path(), &args)
    };
    let text = sync(
        &relay.address,
        "testnet",
        &genesis_path_of("testnet-prefix50"),
        "20",
    )
    .succeeds();
    assert!(text.contains("Rounds:           1 - 20"), "{text}");
}

/// go's `fetchAndWrite` writes no block whose certificate is not for it: not
/// with a changed block, nor with the certificate of another round.
#[test]
fn a_relay_refuses_a_block_its_certificate_is_not_for() {
    // A block is `{"block": .., "cert": ..}`, in this order.
    let cert_at = |body: &[u8]| {
        body.windows(6)
            .rposition(|w| w[..5] == *b"\xa4cert" && w[5] & 0xf0 == 0x80)
            .expect("a certificate")
    };
    let good = &testnet()[&3];
    let mut changed = good.clone();
    let seed = good
        .windows(5)
        .position(|w| w == b"\xa4seed")
        .expect("a seed");
    changed[seed + 7] ^= 1;
    let other = &testnet()[&4];
    let mut swapped = good[..cert_at(good)].to_vec();
    swapped.extend_from_slice(&other[cert_at(other)..]);

    let run = |bad: Vec<u8>| {
        let dir = TempDir::new().expect("tempdir");
        let mut relay = testnet_relay(dir.path(), &node_on(testnet(), 20, &[(3, bad)]));
        relay.wait_for("/v1/testnet-v1.0/block/2");
        relay.wait_for_log("failed to store block round=3 error=certificate ");
        let refused = http_get(&format!("http://{}/v1/testnet-v1.0/block/3", relay.address));
        assert!(refused.is_err(), "round 3 was stored");
    };
    std::thread::scope(|s| {
        s.spawn(|| run(changed));
        s.spawn(|| run(swapped));
    });
}

/// A relay started from go's genesis follows a node and makes its own
/// catchpoint on the way, which has the label go made for the same chain
/// (`benchmarks/go-replay/testdata`, checked there against go's ledger).
#[test]
fn a_relay_following_the_chain_makes_the_catchpoint_of_go() {
    let peer = node(1010, &[]);
    let dir = TempDir::new().expect("tempdir");
    std::fs::create_dir(dir.path().join("catchpoints")).expect("catchpoints");
    common::write_local_config(
        dir.path(),
        r#"{"Archival": true, "CatchpointInterval": 500, "CatchpointTracking": 2,
            "CatchpointDir": "catchpoints", "EnableLedgerService": true}"#,
    );
    let mut second = Relay::start(
        dir.path(),
        CORPUS_CHAIN,
        &[
            "--genesis-json",
            &genesis_path(),
            "--data-dir",
            ".",
            "--peers",
            peer.trim_start_matches("http://"),
        ],
    );
    let zero = second.wait_for("/v1/benchcorpus-v1/block/0");
    assert_eq!(block_of(&zero), block_of(&blocks()[&0]));
    // Round 1000 in base 36.
    let file = second.wait_for("/v1/benchcorpus-v1/ledger/rs");
    std::fs::write(dir.path().join("1000.catchpoint"), file).expect("write");
    let go = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../benchmarks/go-replay/testdata/small-catchpoint-1000.label");
    let label = std::fs::read_to_string(go).expect("label");
    let text = algod_rust(
        dir.path(),
        &[
            "catchpoint",
            "import",
            "--file",
            "1000.catchpoint",
            "--db",
            "imported",
            "--label",
            label.trim(),
        ],
    )
    .succeeds();
    assert!(text.contains("Verification PASSED"), "{text}");
}
