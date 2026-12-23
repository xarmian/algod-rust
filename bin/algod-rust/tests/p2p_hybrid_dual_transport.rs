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

//! go's `TestNodeHybridP2PGossipSend` (`node/node_test.go`) with processes: a
//! node in hybrid mode is the only link between one that has only the websocket
//! transport and one that has only P2P.
//!
//! ```text
//!        websocket               P2P
//!   o_ws -----------> h <----------------- o_p2p
//! ```
//!
//! With all the stake at `o_ws`, a payment that is sent to `o_p2p` can only be in
//! a block if `h` passes the transaction on from P2P to the websocket peers, and
//! `o_p2p` only has that block if it gets it from `h`.
//!
//! With half the stake at each end, as in go's `TestNodeHybridTopology`, there is
//! no block at all unless `h` passes on the votes and proposals of both.
//!
//! `#[ignore]` as the other tests here that run real processes:
//!
//! ```bash
//! cargo test -p algod-rust --test p2p_hybrid_dual_transport -- --ignored
//! ```

mod common;

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use algo_ledger::participation::{Participation, ParticipationStore};
use algo_p2p::{get_or_create_keypair, IdentityConfig};
use algo_types::{Address, Round};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use libp2p::multiaddr::Protocol;
use libp2p::{Multiaddr, PeerId};
use tempfile::TempDir;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const GENESIS_ID: &str = "v1";
const NETWORK_NAME: &str = "algod-rust-hybrid-dual-transport-test";
/// Same fixed fee-sink / rewards-pool addresses the sibling harnesses use.
const FEE_SINK_ADDR: &str = "AOVDCP4FEMVDRM6XDX6ERJDHLY6TDW42MRKCVLX2PAZZQZICS7M2EZWWAU";
const REWARDS_POOL_ADDR: &str = "TJD47PJE4JPJV6W2RNS47KXA2IID52Y2S5OPUSXKJZLWSEWMNJ4R2GIOFM";
const STAKE_ACCOUNT_ALGOS: u64 = 10_000_000_000_000;
const REWARDS_POOL_ALGOS: u64 = 100_000_000_000;

// ---------------------------------------------------------------------------
// Genesis + participation-key construction (pure Rust, no go-algorand)
// ---------------------------------------------------------------------------

/// An account that is online in the genesis block.
struct Staked {
    address: Address,
    key: ed25519_dalek::SigningKey,
    participation: Participation,
}

impl Staked {
    fn generate() -> Self {
        let mut seed = [0u8; 32];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut seed);
        let key = ed25519_dalek::SigningKey::from_bytes(&seed);
        let address = Address(key.verifying_key().to_bytes());
        let participation = Participation::generate(
            address,
            Round(0),
            Round(10_000),
            /* key_dilution */ 0,
            /* key_lifetime */ 0,
        )
        .expect("generate online participation key");
        Self {
            address,
            key,
            participation,
        }
    }

    fn alloc(&self) -> serde_json::Value {
        let part = &self.participation;
        serde_json::json!({
            "addr": self.address.to_string(),
            "comment": "stake",
            "state": {
                "algo": STAKE_ACCOUNT_ALGOS,
                "onl": 1,
                "sel": BASE64_STANDARD.encode(part.vrf_pubkey().0),
                "vote": BASE64_STANDARD.encode(part.voting.verifier()),
                "voteKD": part.key_dilution,
                "voteFst": 0,
                "voteLst": 10_000,
            }
        })
    }
}

/// A genesis file in which `staked` have all the online stake, in equal parts.
fn build_genesis(staked: &[Staked]) -> String {
    let mut alloc: Vec<_> = staked.iter().map(Staked::alloc).collect();
    alloc.extend([
        serde_json::json!({
            "addr": FEE_SINK_ADDR,
            "comment": "FeeSink",
            "state": { "algo": 0, "onl": 0 }
        }),
        serde_json::json!({
            "addr": REWARDS_POOL_ADDR,
            "comment": "RewardsPool",
            "state": { "algo": REWARDS_POOL_ALGOS, "onl": 0 }
        }),
    ]);
    let genesis = serde_json::json!({
        "network": NETWORK_NAME,
        "id": GENESIS_ID,
        "proto": algo_types::consensus::CONSENSUS_V41,
        "fees": FEE_SINK_ADDR,
        "rwd": REWARDS_POOL_ADDR,
        "alloc": alloc,
    });
    serde_json::to_string_pretty(&genesis).expect("encode genesis.json")
}

// ---------------------------------------------------------------------------
// Port allocation
// ---------------------------------------------------------------------------

/// Bind a loopback socket on port 0, capture the OS-assigned port, and
/// release it. Small race window where another process could take it,
/// acceptable for an ignored integration test — same approach every sibling
/// harness in this directory uses.
fn alloc_loopback_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind on loopback");
    listener.local_addr().expect("local_addr").port()
}

// ---------------------------------------------------------------------------
// P2P identity pre-generation
// ---------------------------------------------------------------------------

/// Pre-generate a libp2p identity and persist it to `<data_dir>/
/// peerIDPrivKey.key` so this test knows `h`'s `PeerId` before it ever
/// starts — needed to build `o_p2p`'s `--p2p-bootstrap-peers` multiaddr.
fn pregenerate_p2p_identity(data_dir: &Path) -> PeerId {
    let cfg = IdentityConfig {
        private_key_path: None,
        data_dir: Some(data_dir.to_path_buf()),
        persist_peer_id: true,
    };
    let keypair = get_or_create_keypair(&cfg).expect("generate + persist P2P identity");
    keypair.public().to_peer_id()
}

fn p2p_multiaddr(port: u16, peer_id: PeerId) -> Multiaddr {
    let mut addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/{port}")
        .parse()
        .expect("valid multiaddr");
    addr.push(Protocol::P2p(peer_id));
    addr
}

// ---------------------------------------------------------------------------
// Child process lifecycle
// ---------------------------------------------------------------------------

struct NodeProcess {
    child: Child,
    _data_dir: Option<TempDir>,
    rest_addr: String,
    data_dir_path: PathBuf,
}

impl NodeProcess {
    fn shutdown(&mut self) {
        common::stop_node(&mut self.child);
    }
}

impl Drop for NodeProcess {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// What kind of node to spawn — which transport it runs and how it
/// reaches `h`, the hybrid relay. `h` itself is spawned by
/// [`spawn_hybrid_relay_with_identity`] instead, since its P2P identity
/// must be pre-generated and reused (see that function's doc comment).
enum Role {
    /// `o_ws`: WS-gossip only, dials `h` at this address.
    WsOnly(String),
    /// `o_p2p`: libp2p P2P only, dials `h` at this address.
    P2pOnly(Multiaddr),
}

/// Spawn one `algod-rust participate` child process per [`Role`]. See this
/// file's module doc comment for the overall topology.
fn spawn_node(
    rest_port: u16,
    genesis_json: &str,
    role: Role,
    staked: Option<&Staked>,
) -> NodeProcess {
    let data_dir = tempfile::Builder::new()
        .prefix("algod-rust-hybrid-node-")
        .tempdir()
        .expect("tempdir");
    let data_dir_path = data_dir.path().to_path_buf();

    let genesis_path = data_dir_path.join("genesis.json");
    std::fs::write(&genesis_path, genesis_json).expect("write genesis.json");
    common::write_local_config(&data_dir_path, "{}");

    let ledger_path = data_dir_path.join("ledger.sqlite");
    let partkey_path = data_dir_path.join("partkey.sqlite");

    let rest_addr = format!("127.0.0.1:{rest_port}");

    let bin = env!("CARGO_BIN_EXE_algod-rust");
    let mut cmd = Command::new(bin);
    cmd.arg("participate")
        .arg("--ledger-path")
        .arg(&ledger_path)
        .arg("--partkey-path")
        .arg(&partkey_path)
        .arg("--genesis-id")
        .arg(GENESIS_ID)
        .arg("--network")
        .arg("custom")
        .arg("--genesis-json")
        .arg(&genesis_path)
        .arg("--genesis-path")
        .arg(&genesis_path)
        .arg("--rest-listen")
        .arg(&rest_addr)
        .arg("--data-dir")
        .arg(&data_dir_path);

    let store = ParticipationStore::open(&partkey_path).expect("open partkey store");
    if let Some(staked) = staked {
        store.insert(&staked.participation).expect("insert the key");
    }
    drop(store);
    match role {
        Role::WsOnly(peer) => cmd.arg("--peers").arg(peer),
        Role::P2pOnly(peer) => cmd
            .arg("--enable-p2p")
            .arg("--p2p-persist-peer-id")
            .arg("--p2p-bootstrap-peers")
            .arg(peer.to_string()),
    };

    cmd.env(
        "RUST_LOG",
        std::env::var("MULTINODE_RUST_LOG").unwrap_or_else(|_| "warn".to_string()),
    );

    let log_path = data_dir_path.join("algod.stderr.log");
    let log_file = std::fs::File::create(&log_path).expect("create log file");
    let log_file_dup = log_file.try_clone().expect("clone log fd");
    cmd.stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_file_dup));

    let child = cmd.spawn().expect("spawn algod-rust participate");

    let keep_dirs = std::env::var("P2P_TEST_KEEP_DIRS").is_ok();
    let owned_dir = if keep_dirs {
        let _ = data_dir.keep();
        None
    } else {
        Some(data_dir)
    };

    NodeProcess {
        child,
        _data_dir: owned_dir,
        rest_addr,
        data_dir_path,
    }
}

// ---------------------------------------------------------------------------
// REST client helpers (same shape as the sibling harnesses)
// ---------------------------------------------------------------------------

fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("build reqwest client")
}

async fn wait_for_rest_ready(client: &reqwest::Client, rest_addr: &str, deadline: Instant) {
    let url = format!("http://{rest_addr}/health");
    let mut last_err: Option<String> = None;
    while Instant::now() < deadline {
        match client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => return,
            Ok(resp) => last_err = Some(format!("HTTP {}", resp.status())),
            Err(e) => last_err = Some(e.to_string()),
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    panic!(
        "REST API at {rest_addr} did not become ready before deadline; last error: {last_err:?}"
    );
}

async fn read_api_token(data_dir: &Path, deadline: Instant) -> String {
    let path = data_dir.join("algod.token");
    loop {
        if let Ok(buf) = tokio::fs::read_to_string(&path).await {
            let trimmed = buf.trim().to_string();
            if !trimmed.is_empty() {
                return trimmed;
            }
        }
        if Instant::now() >= deadline {
            panic!("failed to read {} before deadline", path.display());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_for_round(
    client: &reqwest::Client,
    rest_addr: &str,
    token: &str,
    min_round: u64,
    deadline: Instant,
    label: &str,
) -> u64 {
    let url = format!("http://{rest_addr}/v2/status");
    let mut last_round = None;
    while Instant::now() < deadline {
        if let Ok(resp) = client
            .get(&url)
            .header("X-Algo-API-Token", token)
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(body) = resp.json::<serde_json::Value>().await {
                    if let Some(r) = body.get("last-round").and_then(|v| v.as_u64()) {
                        last_round = Some(r);
                        if r >= min_round {
                            return r;
                        }
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!(
        "{label}: last-round did not reach {min_round} before deadline (last observed: {last_round:?})"
    );
}

async fn get_block_hash(
    client: &reqwest::Client,
    rest_addr: &str,
    token: &str,
    round: u64,
) -> String {
    let url = format!("http://{rest_addr}/v2/blocks/{round}/hash");
    let resp = client
        .get(&url)
        .header("X-Algo-API-Token", token)
        .send()
        .await
        .unwrap_or_else(|e| panic!("GET {url} failed: {e}"));
    let status = resp.status();
    let body: serde_json::Value = resp
        .json()
        .await
        .unwrap_or_else(|e| panic!("GET {url} returned {status} with non-JSON body: {e}"));
    assert!(status.is_success(), "GET {url} returned {status}: {body}");
    body.get("blockHash")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("GET {url} response missing blockHash: {body}"))
        .to_string()
}

/// Panics unless each of these counters is above zero at the `/metrics` of the
/// node.
async fn assert_counted(client: &reqwest::Client, node: &NodeProcess, names: &[&str]) {
    let url = format!("http://{}/metrics", node.rest_addr);
    let response = client.get(&url).send().await.expect("GET /metrics");
    let text = response.text().await.expect("the metrics");
    for name in names {
        let value = text
            .lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '));
        let value = value.and_then(|v| v.parse::<u64>().ok());
        assert!(value > Some(0), "{name} at {url}: {value:?}");
    }
}

/// Posts a payment of nothing to a node, as go's `TestNodeHybridP2PGossipSend`
/// does, and returns its ID.
async fn post_payment(
    client: &reqwest::Client,
    node: &NodeProcess,
    token: &str,
    from: &Staked,
    note: &str,
) -> String {
    use ed25519_dalek::Signer as _;
    let url = format!("http://{}/v2/transactions/params", node.rest_addr);
    let get = client.get(&url).header("X-Algo-API-Token", token);
    let params: serde_json::Value = get.send().await.unwrap().json().await.unwrap();
    let last_round = params["last-round"].as_u64().unwrap();
    let genesis_hash = params["genesis-hash"].as_str().unwrap();
    let txn = algo_types::Transaction {
        txn_type: "pay".into(),
        sender: from.address,
        receiver: from.address,
        fee: 1000,
        first_valid: Round(last_round),
        last_valid: Round(last_round + 500),
        genesis_id: params["genesis-id"].as_str().unwrap().into(),
        genesis_hash: BASE64_STANDARD
            .decode(genesis_hash)
            .unwrap()
            .try_into()
            .unwrap(),
        note: note.as_bytes().to_vec().into(),
        ..Default::default()
    };
    let bytes = [&b"TX"[..], &algo_codec::canonical_encode_transaction(&txn)].concat();
    let signed = algo_types::SignedTransaction {
        sig: from.key.sign(&bytes).to_bytes(),
        txn,
        ..Default::default()
    };
    let response = client
        .post(format!("http://{}/v2/transactions", node.rest_addr))
        .header("X-Algo-API-Token", token)
        .header("Content-Type", "application/x-binary")
        .body(algo_codec::canonical_encode_signed_transaction(&signed))
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body: serde_json::Value = response.json().await.unwrap();
    assert!(status.is_success(), "{status}: {body}");
    body["txId"].as_str().unwrap().to_string()
}

/// The round of the block up to `last` of `node` that has a transaction with
/// this note.
async fn round_with_note(
    client: &reqwest::Client,
    node: &NodeProcess,
    token: &str,
    note: &str,
    last: u64,
    deadline: Instant,
    label: &str,
) -> Option<u64> {
    let note = serde_json::Value::from(BASE64_STANDARD.encode(note));
    for round in 1..=last {
        wait_for_round(client, &node.rest_addr, token, round, deadline, label).await;
        let url = format!("http://{}/v2/blocks/{round}", node.rest_addr);
        let get = client.get(&url).header("X-Algo-API-Token", token);
        let block: serde_json::Value = get.send().await.unwrap().json().await.unwrap();
        let txns = block["block"]["txns"].as_array();
        if txns.is_some_and(|txns| txns.iter().any(|t| t["txn"]["note"] == note)) {
            return Some(round);
        }
    }
    None
}

fn dump_node_logs(node: &NodeProcess, label: &str) {
    let log_path = node.data_dir_path.join("algod.stderr.log");
    let contents = std::fs::read_to_string(&log_path).unwrap_or_default();
    let lines: Vec<&str> = contents.lines().collect();
    let start = lines.len().saturating_sub(150);
    eprintln!(
        "=== hybrid-topology node {label} log tail ({} lines @ {}) ===\n{}",
        lines.len() - start,
        log_path.display(),
        lines[start..].join("\n"),
    );
}

// ---------------------------------------------------------------------------
// Test
// ---------------------------------------------------------------------------

/// `o_ws`, `h` and `o_p2p`, all in round 3 or later.
struct Network {
    client: reqwest::Client,
    deadline: Instant,
    nodes: Vec<(NodeProcess, &'static str)>,
    tokens: Vec<String>,
}

impl Network {
    /// The stake of `o_ws` and of `o_p2p`.
    async fn start(genesis_json: &str, ws: Option<&Staked>, p2p: Option<&Staked>) -> Self {
        let ws_port_h = alloc_loopback_port();
        let p2p_port_h = alloc_loopback_port();
        let rest_h = alloc_loopback_port();
        let rest_ws = alloc_loopback_port();
        let rest_p2p = alloc_loopback_port();

        // `o_p2p` dials `h` by a multiaddr with its peer ID, so that has to be
        // known before `h` starts.
        let identity_dir = tempfile::Builder::new()
            .prefix("algod-rust-hybrid-h-identity-")
            .tempdir()
            .expect("tempdir for h's pre-generated identity");
        let peer_id_h = pregenerate_p2p_identity(identity_dir.path());
        let multiaddr_h = p2p_multiaddr(p2p_port_h, peer_id_h);

        let client = http_client();
        let deadline = Instant::now() + Duration::from_secs(150);
        let h = spawn_hybrid_relay_with_identity(
            rest_h,
            genesis_json,
            ws_port_h,
            p2p_port_h,
            identity_dir,
        );
        wait_for_rest_ready(&client, &h.rest_addr, deadline).await;
        let ws_role = Role::WsOnly(format!("127.0.0.1:{ws_port_h}"));
        let o_ws = spawn_node(rest_ws, genesis_json, ws_role, ws);
        let o_p2p = spawn_node(rest_p2p, genesis_json, Role::P2pOnly(multiaddr_h), p2p);

        let mut network = Self {
            client,
            deadline,
            nodes: vec![(o_ws, "o_ws"), (h, "h"), (o_p2p, "o_p2p")],
            tokens: Vec::new(),
        };
        for (node, _) in &network.nodes {
            wait_for_rest_ready(&network.client, &node.rest_addr, deadline).await;
            let token = read_api_token(&node.data_dir_path, deadline).await;
            network.tokens.push(token);
        }
        for i in 0..3 {
            network.wait_for_round(i, 3).await;
        }
        network
    }

    /// Waits for a round of the node and returns the one it is in.
    async fn wait_for_round(&self, i: usize, round: u64) -> u64 {
        let (node, label) = &self.nodes[i];
        let (addr, token) = (&node.rest_addr, &self.tokens[i]);
        wait_for_round(&self.client, addr, token, round, self.deadline, label).await
    }

    fn stop(&mut self, dump: bool) {
        for (node, label) in &mut self.nodes {
            if dump {
                dump_node_logs(node, label);
            }
            node.shutdown();
        }
    }
}

/// go's `TestNodeHybridP2PGossipSend`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns three real algod-rust processes (one in hybrid WS+P2P mode) and runs \
            real BFT agreement; run with --ignored"]
async fn a_payment_crosses_a_hybrid_relay_from_p2p_to_ws() {
    let staked = [Staked::generate()];
    let mut net = Network::start(&build_genesis(&staked), Some(&staked[0]), None).await;

    const NOTE: &str = "sent over P2P";
    // As in go: ten rounds, in which no transaction sync comes to help.
    let last = net.wait_for_round(0, 1).await + 10;
    let o_p2p = &net.nodes[2].0;
    let txid = post_payment(&net.client, o_p2p, &net.tokens[2], &staked[0], NOTE).await;
    let mut found = Vec::new();
    for ((node, label), token) in net.nodes.iter().zip(&net.tokens) {
        let (client, deadline) = (&net.client, net.deadline);
        let round = round_with_note(client, node, token, NOTE, last, deadline, label).await;
        let hash = match round {
            Some(round) => get_block_hash(client, &node.rest_addr, token, round).await,
            None => String::new(),
        };
        found.push((round, hash));
    }
    let failed = found[0].0.is_none() || found.iter().any(|f| *f != found[0]);
    if !failed {
        // go's counters of both transports show the way that it took
        for (i, names) in [
            &["algod_network_received_bytes_TX"][..],
            &[
                "algod_network_p2p_received_bytes_TX",
                "algod_transaction_messages_p2p_delivered",
                "algod_network_sent_bytes_TX",
            ],
            &[
                "algod_network_p2p_message_received_total",
                "algod_transaction_messages_p2p_delivered",
            ],
        ]
        .into_iter()
        .enumerate()
        {
            assert_counted(&net.client, &net.nodes[i].0, names).await;
        }
    }
    net.stop(failed);
    assert!(found[0].0.is_some(), "{txid} is in no block");
    assert_eq!(found, vec![found[0].clone(); 3]);
}

/// The stake of go's `TestNodeHybridTopology`: half with each of two nodes, so
/// each block needs votes of both, and here they only meet through the relay.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "spawns three real algod-rust processes (one in hybrid WS+P2P mode) and runs \
            real BFT agreement; run with --ignored"]
async fn votes_cross_a_hybrid_relay_both_ways() {
    let staked = [Staked::generate(), Staked::generate()];
    let (ws, p2p) = (Some(&staked[0]), Some(&staked[1]));
    let mut net = Network::start(&build_genesis(&staked), ws, p2p).await;

    let target = net.wait_for_round(0, 1).await + 10;
    let mut hashes = Vec::new();
    for i in 0..3 {
        net.wait_for_round(i, target).await;
        let addr = &net.nodes[i].0.rest_addr;
        hashes.push(get_block_hash(&net.client, addr, &net.tokens[i], target).await);
    }
    net.stop(hashes.iter().any(|h| *h != hashes[0]));
    assert_eq!(hashes, vec![hashes[0].clone(); 3]);
}

/// Spawns `h` (the hybrid relay) reusing a data dir that already has a
/// pre-generated `peerIDPrivKey.key` in it, so this test's own
/// `pregenerate_p2p_identity` call and the child process end up agreeing on
/// the same `PeerId` (needed so `o_p2p`'s bootstrap multiaddr is valid
/// *before* `h` ever starts).
fn spawn_hybrid_relay_with_identity(
    rest_port: u16,
    genesis_json: &str,
    ws_listen_port: u16,
    p2p_listen_port: u16,
    identity_dir: TempDir,
) -> NodeProcess {
    let data_dir_path = identity_dir.path().to_path_buf();

    let genesis_path = data_dir_path.join("genesis.json");
    std::fs::write(&genesis_path, genesis_json).expect("write genesis.json");

    // `EnableP2PHybridMode` requires a non-empty `PublicAddress`
    // (`algo_config::validate_p2p_hybrid_config`, go:
    // `ValidateP2PHybridConfig`) -- there is no CLI flag for it, only
    // `config.json`. Mirrors go's own `TestNodeHybridTopology`
    // `cfg.PublicAddress = ni.wsNetAddr()`.
    common::write_local_config(
        &data_dir_path,
        &format!(r#"{{"PublicAddress": "127.0.0.1:{ws_listen_port}"}}"#),
    );

    let ledger_path = data_dir_path.join("ledger.sqlite");
    let partkey_path = data_dir_path.join("partkey.sqlite");
    std::fs::File::create(&partkey_path).expect("create empty partkey file");

    let rest_addr = format!("127.0.0.1:{rest_port}");

    let bin = env!("CARGO_BIN_EXE_algod-rust");
    let mut cmd = Command::new(bin);
    cmd.arg("participate")
        .arg("--ledger-path")
        .arg(&ledger_path)
        .arg("--partkey-path")
        .arg(&partkey_path)
        .arg("--genesis-id")
        .arg(GENESIS_ID)
        .arg("--network")
        .arg("custom")
        .arg("--genesis-json")
        .arg(&genesis_path)
        .arg("--genesis-path")
        .arg(&genesis_path)
        .arg("--rest-listen")
        .arg(&rest_addr)
        .arg("--data-dir")
        .arg(&data_dir_path)
        .arg("--listen-address")
        .arg(format!("127.0.0.1:{ws_listen_port}"))
        .arg("--relay-messages")
        .arg("--enable-p2p")
        .arg("--enable-p2p-hybrid-mode")
        .arg("--p2p-persist-peer-id")
        .arg("--p2p-listen-address")
        .arg(format!("/ip4/127.0.0.1/tcp/{p2p_listen_port}"));

    cmd.env(
        "RUST_LOG",
        std::env::var("MULTINODE_RUST_LOG").unwrap_or_else(|_| "warn".to_string()),
    );

    let log_path = data_dir_path.join("algod.stderr.log");
    let log_file = std::fs::File::create(&log_path).expect("create log file");
    let log_file_dup = log_file.try_clone().expect("clone log fd");
    cmd.stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_file_dup));

    let child = cmd.spawn().expect("spawn algod-rust participate");

    let keep_dirs = std::env::var("P2P_TEST_KEEP_DIRS").is_ok();
    let owned_dir = if keep_dirs {
        let _ = identity_dir.keep();
        None
    } else {
        Some(identity_dir)
    };

    NodeProcess {
        child,
        _data_dir: owned_dir,
        rest_addr,
        data_dir_path,
    }
}
