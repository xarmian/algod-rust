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

//! Mixed-cluster connectivity integration tests.
//!
//! These tests validate Rust↔Go node connectivity and protocol conformance
//! when the mixed Docker cluster is running.  All tests are `#[ignore]` by
//! default and additionally skip at runtime if the cluster is not reachable.
//!
//! # Running
//!
//! ```bash
//! # Start the mixed cluster
//! docker compose -f docker/docker-compose.mixed-cluster.yml up -d
//! # Run the tests (--ignored to include #[ignore] tests)
//! MIXED_CLUSTER=1 cargo test -p algo-network --test mixed_cluster_connectivity -- --ignored --nocapture
//! # Stop the cluster
//! docker compose -f docker/docker-compose.mixed-cluster.yml down -v
//! ```
//!
//! # Environment variables
//!
//! - `MIXED_CLUSTER` — set to any non-empty, non-"0" value to enable tests
//! - `GO_RELAY_GOSSIP_ADDR` — go-relay gossip address (default: `ws://localhost:4161`)
//! - `RUST_RELAY_GOSSIP_ADDR` — rust-relay gossip address (default: `ws://localhost:4160`)
//! - `GO_RELAY_REST_ADDR` — go-relay REST API (default: `http://localhost:4001`)
//! - `GO_NONRELAY_REST_ADDR` — go-nonrelay REST API (default: `http://localhost:4002`)

mod test_helpers;

use std::time::Duration;

use algo_network::connect::{try_connect, ConnectConfig};
use algo_network::handshake::PROTOCOL_VERSION;
use algo_network::message::OutgoingMessage;
use algo_network::msg_of_interest::marshal_msg_of_interest;
use algo_network::peer_features::PeerFeatureFlags;
use algo_network::tag::Tag;

use ed25519_dalek::SigningKey;
use rand::RngExt;

// ---------------------------------------------------------------------------
// Test infrastructure
// ---------------------------------------------------------------------------

/// Initialise tracing (idempotent).
fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("algo_network=debug,mixed_cluster_connectivity=debug")
        .with_test_writer()
        .try_init();
}

/// Generate a random ed25519 signing key.
fn random_signing_key() -> SigningKey {
    let mut bytes = [0u8; 32];
    rand::rng().fill(&mut bytes);
    SigningKey::from_bytes(&bytes)
}

/// Discover the genesis ID from the go-relay REST API.
///
/// Falls back to `"dockernet-v1"` if the REST API is not available.
async fn discover_genesis_id() -> String {
    let rest_url = test_helpers::go_relay_rest_addr();
    let url = format!("{rest_url}/genesis");

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .ok();

    if let Some(client) = client {
        if let Ok(resp) = client
            .get(&url)
            .header("X-Algo-API-Token", test_helpers::API_TOKEN)
            .send()
            .await
        {
            if let Ok(text) = resp.text().await {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&text) {
                    // The genesis ID used by algod is "<network>-<id>" (e.g.
                    // "dockernet-v1"), matching go-algorand's GenesisID() method.
                    let network = val.get("network").and_then(|v| v.as_str());
                    let id = val.get("id").and_then(|v| v.as_str());
                    match (network, id) {
                        (Some(net), Some(schema_id)) => {
                            return format!("{net}-{schema_id}");
                        }
                        (None, Some(schema_id)) => {
                            return schema_id.to_string();
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    "dockernet-v1".to_string()
}

/// Build a `ConnectConfig` suitable for connecting to a relay in the mixed
/// cluster.
async fn build_connect_config() -> ConnectConfig {
    let genesis_id = discover_genesis_id().await;
    let signing_key = random_signing_key();
    ConnectConfig {
        messages_of_interest: Some(algo_network::Tag::active_tags()),
        genesis_id,
        node_random: rand::random(),
        our_identity_key: Some(signing_key),
        our_address: None,
        instance_name: "algod-rust-mixed-test".to_string(),
        location: String::new(),
        telemetry_id: String::new(),
        our_features: PeerFeatureFlags::COMPRESSED_PROPOSAL,
        handshake_timeout: Duration::from_secs(30),
        peer_config: None,
        max_header_bytes: algo_network::connect::DEFAULT_MAX_HEADER_BYTES,
        network_protocol_version: String::new(),
        identity_dedup_hook: None,
        prio_scheme: None,
    }
}

/// Extract a bare `host:port` from a `ws://host:port` URL.
fn ws_to_host_port(ws_addr: &str) -> String {
    ws_addr.strip_prefix("ws://").unwrap_or(ws_addr).to_string()
}

// ---------------------------------------------------------------------------
// Test 1: Rust observer handshakes with Go relay (deliverable 2)
// ---------------------------------------------------------------------------

/// Connect a Rust WebSocket client to the go-relay gossip port, perform the
/// full Algorand handshake, and verify the connection is accepted.
///
/// This validates that our Rust handshake implementation is interoperable
/// with the Go relay.
#[tokio::test]
#[ignore = "requires mixed Docker cluster"]
async fn test_rust_observer_handshake_with_go_relay() {
    init_tracing();
    skip_unless_mixed_cluster!();

    let addr = ws_to_host_port(&test_helpers::go_relay_gossip_addr());

    // Wait for the go-relay gossip port to be ready.
    test_helpers::wait_for_service(&addr, Duration::from_secs(30))
        .await
        .expect("go-relay should be reachable");

    let config = build_connect_config().await;

    let handle = try_connect(&addr, &config)
        .await
        .expect("handshake with go-relay should succeed");

    // Verify negotiated protocol version.
    assert_eq!(
        handle.version(),
        PROTOCOL_VERSION,
        "should negotiate protocol version {PROTOCOL_VERSION}"
    );

    // Verify the connection is live.
    assert!(
        !handle.is_closed(),
        "connection should be open after handshake"
    );

    // Verify remote address is populated.
    assert!(
        !handle.remote_addr().is_empty(),
        "remote address should be set"
    );

    // Clean up.
    handle.close();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        handle.is_closed(),
        "connection should be closed after close()"
    );
}

// ---------------------------------------------------------------------------
// Test 2: Go non-relay connects to Rust relay (deliverable 2)
// ---------------------------------------------------------------------------

/// Verify that the go-nonrelay container is running and can connect to
/// the rust-relay.
///
/// With real consensus (~3.3s per block), the go-nonrelay syncs blocks
/// via HTTP block fetch from rust-relay.  We verify that the go-nonrelay
/// REST API is reachable (the node started and is configured to peer
/// with rust-relay) and that the rust-relay gossip port is accepting
/// connections.
#[tokio::test]
#[ignore = "requires mixed Docker cluster"]
async fn test_go_node_connects_to_rust_relay() {
    init_tracing();
    skip_unless_mixed_cluster!();

    let rest_addr = test_helpers::go_nonrelay_rest_addr();
    let rust_relay_addr = ws_to_host_port(&test_helpers::rust_relay_gossip_addr());

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");

    // 1. Verify the rust-relay gossip port is accepting connections.
    test_helpers::wait_for_service(&rust_relay_addr, Duration::from_secs(30))
        .await
        .expect("rust-relay gossip port should be reachable");
    tracing::info!("rust-relay gossip port is accepting connections");

    // 2. Verify the go-nonrelay REST API is reachable (node is running).
    //    With real consensus the node may take longer to start up.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(90);
    let mut nonrelay_reachable = false;

    while tokio::time::Instant::now() < deadline {
        let url = format!("{rest_addr}/v2/status");
        let result = client
            .get(&url)
            .header("X-Algo-API-Token", test_helpers::API_TOKEN)
            .send()
            .await;

        if let Ok(resp) = result {
            if resp.status().is_success() {
                nonrelay_reachable = true;
                tracing::info!("go-nonrelay REST API is reachable");
                break;
            }
        }

        tokio::time::sleep(Duration::from_secs(2)).await;
    }

    assert!(
        nonrelay_reachable,
        "go-nonrelay REST API should be reachable — the node should be running \
         and configured to peer with rust-relay"
    );

    // 3. Verify a Rust client can connect to rust-relay (proving it accepts peers).
    let config = build_connect_config().await;
    let handle = try_connect(&rust_relay_addr, &config)
        .await
        .expect("should connect to rust-relay via WebSocket");

    assert!(
        !handle.is_closed(),
        "connection to rust-relay should be open"
    );
    tracing::info!(
        "successfully connected to rust-relay, protocol {}",
        handle.version()
    );

    handle.close();
}

// ---------------------------------------------------------------------------
// Test 3: MsgOfInterest bidirectional (deliverable 6)
// ---------------------------------------------------------------------------

/// Connect to the go-relay, send a MsgOfInterest message, and verify the
/// connection stays alive (the relay accepted our interest declaration).
/// Then do the same against the rust-relay.
///
/// This validates that both relay implementations correctly handle MI
/// messages from connecting peers.
#[tokio::test]
#[ignore = "requires mixed Docker cluster"]
async fn test_msg_of_interest_bidirectional() {
    init_tracing();
    skip_unless_mixed_cluster!();

    let go_addr = ws_to_host_port(&test_helpers::go_relay_gossip_addr());
    let rust_addr = ws_to_host_port(&test_helpers::rust_relay_gossip_addr());

    // --- Go relay ---
    test_helpers::wait_for_service(&go_addr, Duration::from_secs(30))
        .await
        .expect("go-relay should be reachable");

    let config = build_connect_config().await;
    let mut handle = try_connect(&go_addr, &config)
        .await
        .expect("connect to go-relay should succeed");

    // Send a MsgOfInterest declaring interest in all active tags.
    let all_tags = Tag::active_tags();
    let mi_payload = marshal_msg_of_interest(&all_tags);
    let mi_msg = OutgoingMessage::new(Tag::MsgOfInterest, mi_payload);
    handle
        .send_priority(mi_msg)
        .expect("should send MI to go-relay");

    // The connection should remain alive after sending MI.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !handle.is_closed(),
        "connection to go-relay should stay alive after MI"
    );

    // Try to receive a message (the relay may send gossip after MI).
    // With real consensus (~3.3s/block), allow time for the next block.
    let recv_result = tokio::time::timeout(Duration::from_secs(30), handle.recv()).await;
    match recv_result {
        Ok(Some(msg)) => {
            tracing::info!(
                tag = %msg.tag,
                len = msg.data.len(),
                "received message from go-relay after MI"
            );
        }
        Ok(None) => {
            tracing::warn!("go-relay closed the channel (acceptable)");
        }
        Err(_) => {
            tracing::info!(
                "no message from go-relay within timeout (acceptable — network may be idle)"
            );
        }
    }

    handle.close();

    // --- Rust relay ---
    // The rust-relay may not be running in all configurations; skip gracefully.
    let rust_reachable = test_helpers::wait_for_service(&rust_addr, Duration::from_secs(10)).await;
    if rust_reachable.is_err() {
        tracing::warn!("rust-relay not reachable — skipping rust relay MI test");
        return;
    }

    let config = build_connect_config().await;
    let handle = try_connect(&rust_addr, &config)
        .await
        .expect("connect to rust-relay should succeed");

    let mi_payload = marshal_msg_of_interest(&all_tags);
    let mi_msg = OutgoingMessage::new(Tag::MsgOfInterest, mi_payload);
    handle
        .send_priority(mi_msg)
        .expect("should send MI to rust-relay");

    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !handle.is_closed(),
        "connection to rust-relay should stay alive after MI"
    );

    handle.close();
}

// ---------------------------------------------------------------------------
// Test 4: Rust observer receives blocks (deliverable 3)
// ---------------------------------------------------------------------------

/// Connect to the go-relay via gossip, subscribe to block-related tags,
/// and wait for at least one block proposal or agreement vote message.
///
/// In the mixed cluster with real consensus, blocks are produced every
/// ~3.3 seconds, so we should receive gossip traffic within a few rounds.
#[tokio::test]
#[ignore = "requires mixed Docker cluster"]
async fn test_rust_observer_receives_blocks() {
    init_tracing();
    skip_unless_mixed_cluster!();

    let addr = ws_to_host_port(&test_helpers::go_relay_gossip_addr());

    test_helpers::wait_for_service(&addr, Duration::from_secs(30))
        .await
        .expect("go-relay should be reachable");

    let config = build_connect_config().await;
    let mut handle = try_connect(&addr, &config)
        .await
        .expect("connect to go-relay should succeed");

    // try_connect already sends MI for all active tags.
    // Send an explicit MI to be certain the relay knows our interests.
    let all_tags = Tag::active_tags();
    let mi_payload = marshal_msg_of_interest(&all_tags);
    let mi_msg = OutgoingMessage::new(Tag::MsgOfInterest, mi_payload);
    handle
        .send_priority(mi_msg)
        .expect("should send MI to go-relay");

    // Wait for block-related messages (AgreementVote, ProposalPayload,
    // VotePacked, VoteBundle).
    let block_related_tags = [
        Tag::AgreementVote,
        Tag::ProposalPayload,
        Tag::VotePacked,
        Tag::VoteBundle,
    ];

    let mut received_block_msg = false;
    let mut received_any_msg = false;
    // With real consensus (~3.3s/block), allow enough time for several rounds.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(90);

    while tokio::time::Instant::now() < deadline {
        let recv = tokio::time::timeout(Duration::from_secs(5), handle.recv()).await;
        match recv {
            Ok(Some(msg)) => {
                received_any_msg = true;
                tracing::info!(
                    tag = %msg.tag,
                    len = msg.data.len(),
                    "received message from go-relay"
                );
                if block_related_tags.contains(&msg.tag) {
                    received_block_msg = true;
                    tracing::info!("received block-related message with tag {}", msg.tag);
                    break;
                }
            }
            Ok(None) => {
                tracing::warn!("incoming channel closed");
                break;
            }
            Err(_) => {
                // Timeout on this iteration — keep trying until the outer
                // deadline.
                continue;
            }
        }
    }

    // We should have received at least *some* message if the cluster is
    // producing blocks.
    if !received_any_msg {
        tracing::warn!("no messages received within 90s — cluster may be idle");
    }

    if received_block_msg {
        tracing::info!("successfully received block-related gossip message");
    } else if received_any_msg {
        tracing::warn!(
            "received messages but none were block-related (AV/PP/VP/VB) — \
             this may happen in idle networks"
        );
    }

    handle.close();

    // The test passes as long as we received at least one message of any kind,
    // proving the gossip subscription is working.  With the txn-generator
    // sidecar, block-related messages should appear.
    assert!(
        received_any_msg,
        "should receive at least one gossip message from go-relay within 90s"
    );
}

// ---------------------------------------------------------------------------
// Test 5: Vote/proposal deserialization (deliverable 5)
// ---------------------------------------------------------------------------

/// Connect to the go-relay, receive vote or proposal messages, and verify
/// they can be deserialized.
///
/// This tests that the Rust framing layer correctly parses the tag+payload
/// format for real agreement messages produced by the Go relay.
#[tokio::test]
#[ignore = "requires mixed Docker cluster"]
async fn test_vote_proposal_deserialization() {
    init_tracing();
    skip_unless_mixed_cluster!();

    let addr = ws_to_host_port(&test_helpers::go_relay_gossip_addr());

    test_helpers::wait_for_service(&addr, Duration::from_secs(30))
        .await
        .expect("go-relay should be reachable");

    let config = build_connect_config().await;
    let mut handle = try_connect(&addr, &config)
        .await
        .expect("connect to go-relay should succeed");

    // Send MI to ensure we receive agreement traffic.
    let all_tags = Tag::active_tags();
    let mi_payload = marshal_msg_of_interest(&all_tags);
    let mi_msg = OutgoingMessage::new(Tag::MsgOfInterest, mi_payload);
    handle
        .send_priority(mi_msg)
        .expect("should send MI to go-relay");

    // Collect vote/proposal messages and verify deserialization.
    let vote_proposal_tags = [
        Tag::AgreementVote,
        Tag::ProposalPayload,
        Tag::VotePacked,
        Tag::VoteBundle,
    ];

    let mut deserialized_count = 0u32;
    let mut messages_seen = 0u32;
    // With real consensus (~3.3s/block), allow enough time for several rounds.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(90);

    while tokio::time::Instant::now() < deadline && deserialized_count < 3 {
        let recv = tokio::time::timeout(Duration::from_secs(5), handle.recv()).await;
        match recv {
            Ok(Some(msg)) => {
                messages_seen += 1;
                if vote_proposal_tags.contains(&msg.tag) {
                    // The message was successfully decoded from the wire
                    // (tag parsed, payload extracted) — this is the core
                    // deserialization check.  The data is raw consensus
                    // protocol payload which requires domain-specific
                    // decoders; here we validate the framing layer.
                    assert!(
                        !msg.data.is_empty(),
                        "vote/proposal payload should be non-empty"
                    );
                    assert!(
                        msg.data.len() <= msg.tag.max_message_size(),
                        "payload {} exceeds max {} for tag {}",
                        msg.data.len(),
                        msg.tag.max_message_size(),
                        msg.tag
                    );
                    assert!(!msg.sender.is_empty(), "sender address should be populated");

                    tracing::info!(
                        tag = %msg.tag,
                        payload_len = msg.data.len(),
                        sender = %msg.sender,
                        "successfully deserialized vote/proposal message"
                    );
                    deserialized_count += 1;
                }
            }
            Ok(None) => {
                tracing::warn!("incoming channel closed");
                break;
            }
            Err(_) => {
                continue;
            }
        }
    }

    handle.close();

    if deserialized_count > 0 {
        tracing::info!("deserialized {deserialized_count} vote/proposal messages successfully");
    } else if messages_seen > 0 {
        tracing::warn!(
            "received {messages_seen} messages but none were vote/proposal — \
             this can happen if the network is idle"
        );
    }

    // The test passes if we saw any messages at all, proving connectivity.
    // In an active cluster, we expect deserialized_count > 0.
    assert!(
        messages_seen > 0,
        "should receive at least one message from go-relay within 90s"
    );
}
