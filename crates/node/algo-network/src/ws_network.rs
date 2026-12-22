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

//! WebSocket network coordinator.
//!
//! `WebsocketNetwork` manages multiple [`WsPeer`] connections and implements
//! the [`GossipNode`] trait, providing broadcast/relay message delivery,
//! peer lifecycle management, and background mesh maintenance.
//!
//! This is the Rust equivalent of Go's `WebsocketNetwork` in
//! `go-algorand/network/wsNetwork.go`.
//!
//! # Architecture
//!
//! The network maintains a thread-safe registry of active peers (keyed by
//! remote address).  Background tasks handle:
//!
//! - **Mesh maintenance** — delegated to [`MeshThread`] which periodically
//!   connects to new peers from the phonebook to maintain target connectivity
//!   (gossip fanout), with exponential backoff and deduplication.
//! - **Peer monitoring** — detects idle/disconnected peers and removes them.
//!   Also drains any deferred disconnects that could not be processed
//!   synchronously due to lock contention.
//! - **Receive dispatch** — for each peer added via [`add_peer`], a tokio task
//!   reads incoming messages and dispatches them to the [`Multiplexer`].
//!
//! Shutdown is coordinated via a [`CancellationToken`]; calling [`stop`]
//! cancels all background tasks and disconnects all peers.
//!
//! [`stop`]: WebsocketNetwork::stop
//! [`add_peer`]: WebsocketNetwork::add_peer

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::ws::WebSocket;
use axum::extract::{ConnectInfo, Path, State, WebSocketUpgrade};
use axum::response::IntoResponse;
use axum::Router;
use ed25519_dalek::SigningKey;
use http::{HeaderMap, HeaderName, StatusCode};
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::broadcast::{BroadcastHandle, BroadcastPeer, BroadcastThread};
use crate::conn_perf_monitor::{ConnectionPerformanceMonitor, NetworkAdvanceMonitor};
use crate::connect::{try_connect_with_phonebook, ConnectConfig};
use crate::forwarding_policy::ForwardingPolicy;
use crate::gossip_node::{GossipNode, Peer, PeerOption};
use crate::handler::{Multiplexer, TaggedMessageHandler, TaggedMessageValidatorHandler};
use crate::handshake::{check_protocol_version_match, effective_protocol_versions, VersionMatch};
use crate::health_service::health_router;
use crate::identity::{attach_response_header, verify_challenge_and_respond, IdentityDedupHook};
use crate::mesh::{ConnectFn, MeshRequest, MeshThread, PeerCounter};
use crate::message::OutgoingMessage;
use crate::message_filter::{
    dedup_safe_tag, digest_filtered_tag, generate_message_digest, MessageFilter,
    MESSAGE_FILTER_SIZE,
};
use crate::msg_of_interest::marshal_msg_of_interest;
use crate::net_prio::{
    NetPrioScheme, PeerPrio, PrioRegistration, PrioTracker, PRIORITY_CHALLENGE_HEADER,
};
use crate::peer_role::{ARCHIVAL_ROLE, RELAY_ROLE};
use crate::phonebook::Phonebook;
use crate::request_tracker::{
    Admission, ConnectionTracker, ConnectionTrackerConfig, GuardedIo, TrackedConnection,
};
use crate::tag::Tag;
use crate::topics::Topics;
use crate::ws_peer::{default_send_message_tags, InboundIdentityPending, PeerHandle};

// ---------------------------------------------------------------------------
// Constants (matching go-algorand defaults)
// ---------------------------------------------------------------------------

/// Default gossip fanout — target number of outgoing peer connections.
///
/// Matches Go's `GossipFanout` default of 4.
const DEFAULT_GOSSIP_FANOUT: usize = 4;

/// Default interval between mesh maintenance cycles.
///
/// Matches Go's `meshThreadInterval` of 1 minute.
const DEFAULT_MESH_INTERVAL: Duration = Duration::from_secs(60);

/// How often the priority weights of the peers are looked up again.
///
/// Matches Go's `prioWeightRefreshTime`.
const PRIO_WEIGHT_REFRESH_TIME: Duration = Duration::from_secs(60);

/// Default maximum peer inactivity before disconnection.
///
/// Matches Go's `maxPeerInactivityDuration` of 5 minutes.
const DEFAULT_MAX_PEER_INACTIVITY: Duration = Duration::from_secs(5 * 60);

/// Default slow-write threshold (how long a message can sit in the send queue).
///
/// Matches Go's `maxMessageQueueDuration` of 25 seconds.
const DEFAULT_SLOW_WRITE_THRESHOLD: Duration = Duration::from_secs(25);

/// How long the network must go without an agreement-protocol advance
/// before the clique-resolution fallback disconnects a random outgoing
/// peer (issue #1101). Matches go's `cliqueResolveInterval`
/// (`network/wsNetwork.go`).
const CLIQUE_RESOLVE_INTERVAL: Duration = Duration::from_secs(5 * 60);

/// Reserve one slot from a capacity-limited "throttled outgoing connection"
/// counter, mirroring go's decrement-and-restore-on-failure pattern
/// (`wn.throttledOutgoingConnections.Add(int32(-1)) >= 0`,
/// `network/wsNetwork.go:2166-2170`): decrement first, and if that leaves
/// the counter negative, immediately give the slot back and report failure
/// rather than leaving the counter permanently over-drawn.
fn reserve_throttled_slot(counter: &AtomicI32) -> bool {
    if counter.fetch_sub(1, Ordering::SeqCst) > 0 {
        true
    } else {
        counter.fetch_add(1, Ordering::SeqCst);
        false
    }
}

/// Return a peer's throttled-connection slot to the counter when that
/// connection closes, if (and only if) it held one — mirrors go's
/// `if peer.throttledOutgoingConnection { wn.throttledOutgoingConnections.Add(1) }`
/// (`network/wsNetwork.go:2381-2382`).
fn release_throttled_slot(counter: &AtomicI32, entry: &PeerEntry) {
    release_throttled_slot_if_held(counter, entry.throttled_outgoing_connection);
}

/// Give back everything a peer leaving the registry holds: its throttle slot
/// and its identity claim (go v5.1.1 `unregisterPeerLocked`). Call it
/// **after** the peer's connection was closed (`PeerHandle::close`): the
/// inbound read loop re-checks `closing` after it claimed an identity (see
/// `ws_peer.rs`), so with close-then-release exactly one of the two sides
/// releases a claim that races with the removal. `IdentityDedupHook::release`
/// is idempotent for the owning connection.
fn release_peer_claims(
    counter: &AtomicI32,
    hook: &std::sync::Mutex<Option<Arc<dyn IdentityDedupHook>>>,
    addr: &str,
    entry: &PeerEntry,
) {
    release_throttled_slot(counter, entry);
    release_identity_claim(hook, addr, &entry.handle);
}

/// Give back the identity claim a connection made when it was verified (in
/// `try_connect` for a dialed peer), including for a peer that was never
/// registered. Call it after the connection was closed.
fn release_identity_claim(
    hook: &std::sync::Mutex<Option<Arc<dyn IdentityDedupHook>>>,
    addr: &str,
    handle: &PeerHandle,
) {
    if handle.identity_verified() {
        if let Some(identity) = handle.identity() {
            let hook = hook
                .lock()
                .expect("identity_dedup_hook mutex poisoned")
                .clone();
            if let Some(hook) = hook {
                hook.release(addr, &identity);
            }
        }
    }
}

/// The pure counter-side logic behind [`release_throttled_slot`], split out
/// so it can be unit-tested without constructing a full [`PeerEntry`]
/// (which needs a live [`PeerHandle`]).
fn release_throttled_slot_if_held(counter: &AtomicI32, held_a_slot: bool) {
    if held_a_slot {
        counter.fetch_add(1, Ordering::SeqCst);
    }
}

// ---------------------------------------------------------------------------
// wantTXGossip role-transition narrowing (issue #1156)
// ---------------------------------------------------------------------------

/// Reports the node-role facts that drive dynamic transaction-gossip
/// narrowing/widening.
///
/// Mirrors go's `NodeInfo` interface (`network/wsNetwork.go`) — narrowed
/// here to only the one method [`WebsocketNetwork`] actually consults.
/// When no implementation is registered via
/// [`WebsocketNetwork::set_node_info`], the network behaves like go's
/// `nopeNodeInfo` fallback: never participating.
pub trait NodeInfo: Send + Sync {
    /// Returns `true` if this node holds live participation keys and may
    /// vote on blocks or propose blocks — i.e. it needs the transaction
    /// pool populated via gossip even though it isn't a relay.
    fn is_participating(&self) -> bool;

    /// `false` while the oracle has not yet been able to decide (e.g. its
    /// first read of the participation registry failed). The transports then
    /// leave `wantTXGossip` untouched instead of treating "unknown" as "not
    /// participating" and dropping TX interest. go's oracle always answers,
    /// hence the default.
    fn participation_known(&self) -> bool {
        true
    }
}

/// `wantTXGossip` has not yet been decided — the initial state for a
/// non-relay, non-force-fetch node before its first role-transition
/// refresh. Matches go's `wantTXGossipUnk`.
pub const WANT_TX_GOSSIP_UNK: u8 = 0;
/// This node currently wants (and has registered interest in) `TX` gossip.
/// Matches go's `wantTXGossipYes`.
pub const WANT_TX_GOSSIP_YES: u8 = 1;
/// This node currently does not want `TX` gossip and has deregistered
/// interest in it. Matches go's `wantTXGossipNo`.
pub const WANT_TX_GOSSIP_NO: u8 = 2;

/// Returns the current time as nanoseconds since the Unix epoch, matching
/// the clock [`crate::message::IncomingMessage::received_at`] is stamped
/// with (see `ws_peer.rs`'s `now_ns` construction sites) — the same epoch
/// [`ConnectionPerformanceMonitor`] expects for `reset`/`notify`.
fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as i64
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Configuration for a [`WebsocketNetwork`].
///
/// Provides sensible defaults matching go-algorand's `config.Local` defaults.
#[derive(Debug, Clone)]
pub struct WebsocketNetworkConfig {
    /// Target number of outgoing peer connections (default: 4).
    pub gossip_fanout: usize,

    /// Interval between mesh maintenance cycles (default: 1 min).
    pub mesh_interval: Duration,

    /// Maximum peer inactivity before disconnection (default: 5 min).
    pub max_peer_inactivity: Duration,

    /// How long a peer has to deliver the rest of a message once it has
    /// started (go v5.1.1 `maxMessageReadDuration`, default 50 s; issue
    /// #2612). A test knob: nothing configures it in `config.json`.
    pub max_message_read_duration: Duration,

    /// How long a message can sit in the send queue before considering
    /// the peer slow (default: 25s).
    pub slow_write_threshold: Duration,

    /// Genesis ID of the network (e.g. "mainnet-v1.0").
    pub genesis_id: String,

    /// Network identifier for phonebook/discovery (e.g. "mainnet").
    pub network_id: String,

    // -------------------------------------------------------------------
    // Relay / listener configuration (Epic 34)
    // -------------------------------------------------------------------
    /// Bind address for relay mode (e.g. `:4160`).  `None` means the node
    /// does not listen for inbound connections.
    ///
    /// Matches Go's `NetAddress` (default `""`).
    pub net_address: Option<String>,

    /// Maximum number of simultaneous inbound connections (default: 2400).
    ///
    /// Matches Go's `IncomingConnectionsLimit`.
    pub incoming_connections_limit: u32,

    /// Whether this node should forward (relay) messages to other peers
    /// (default: `false`).
    ///
    /// Matches Go's `ForceRelayMessages`.
    pub relay_messages: bool,

    /// Maximum connections allowed from a single IP address (default: 8).
    ///
    /// Matches Go's `MaxConnectionsPerIP`.
    pub max_connections_per_ip: u32,

    /// Connection-rate limit: maximum new connections per window (default: 60).
    ///
    /// Matches Go's `ConnectionsRateLimitingCount`.
    pub connections_rate_limiting_count: u32,

    /// The time in which `connections_rate_limiting_count` connections are
    /// allowed (go `ConnectionsRateLimitingWindowSeconds`).
    pub connections_rate_limiting_window: Duration,

    /// Maximum number of peers a single broadcast is delivered to (default:
    /// [`UNBOUNDED_BROADCAST_CONNECTIONS_LIMIT`], i.e. unbounded).
    ///
    /// Matches Go's `BroadcastConnectionsLimit`, whose real default is `-1`
    /// (unbounded) — go's config type is a signed `int` so it can hold that
    /// sentinel directly; this field stays `u32` for the broadcast hot path
    /// (peer counts never approach `u32::MAX`), so callers translate a
    /// negative `config.json`/CLI value to
    /// [`UNBOUNDED_BROADCAST_CONNECTIONS_LIMIT`] before constructing this
    /// config (see `algo_config::Local::broadcast_connections_limit` and its
    /// callers in `bin/algod-rust`). Issue #748 fixed algod-rust's prior
    /// hardcoded default of `35`, which diverged from go's real
    /// unbounded-by-default behavior.
    pub broadcast_connections_limit: u32,

    /// Disables the `gossip_fanout`/relay-mode-derived
    /// `throttled_outgoing_connections` seed, forcing it to `0` (default:
    /// `false`).
    ///
    /// Matches Go's `DisableOutgoingConnectionThrottling`: `Start()`
    /// (`network/wsNetwork.go:711-713`) seeds the counter from
    /// `GossipFanout`/relay-mode exactly like [`Self::gossip_fanout`]/
    /// [`Self::relay_messages`] already drive here (issue #1105), then
    /// unconditionally zeroes it when this flag is set — opting a node out
    /// of the performance-based "disconnect the worst throttled outgoing
    /// peer" mesh-maintenance behavior entirely. Issue #1316 fixed this
    /// field being round-tripped from config.json with no consuming code
    /// path at all.
    pub disable_outgoing_connection_throttling: bool,

    /// Path to TLS certificate file.  `None` means plain HTTP/WS.
    ///
    /// Matches Go's `TLSCertFile`.
    pub tls_cert_file: Option<String>,

    /// Path to TLS private-key file.  `None` means plain HTTP/WS.
    ///
    /// Matches Go's `TLSKeyFile`.
    pub tls_key_file: Option<String>,

    /// Memory cap for the block service cache in bytes (default:
    /// 500,000,000 — see [`DEFAULT_BLOCK_SERVICE_MEM_CAP`]).
    ///
    /// Matches Go's `BlockServiceMemCap` exactly (issue #748 fixed a prior
    /// divergence: this used to default to `500 * 1024 * 1024`
    /// (524,288,000), a binary-MiB approximation rather than go's literal
    /// decimal byte count).
    pub block_service_mem_cap: u64,

    // -------------------------------------------------------------------
    // Message-hash dedup filter sizing (issue #768)
    // -------------------------------------------------------------------
    /// Whether an incoming-message dedup filter is constructed at all
    /// (default: `false`, matching go's `EnableIncomingMessageFilter`).
    pub enable_incoming_message_filter: bool,

    /// Number of ring buckets for the incoming-message filter (default: 5).
    ///
    /// Matches Go's `IncomingMessageFilterBucketCount`.
    pub incoming_message_filter_bucket_count: usize,

    /// Maximum entries per incoming-filter bucket (default: 512).
    ///
    /// Matches Go's `IncomingMessageFilterBucketSize`.
    pub incoming_message_filter_bucket_size: usize,

    /// Whether an outgoing-message dedup filter is constructed at all
    /// (default: `true`, matching go's
    /// `EnableOutgoingNetworkMessageFiltering`).
    pub enable_outgoing_network_message_filtering: bool,

    /// Number of ring buckets for the outgoing-message filter (default: 3).
    ///
    /// Matches Go's `OutgoingMessageFilterBucketCount`.
    pub outgoing_message_filter_bucket_count: usize,

    /// Maximum entries per outgoing-filter bucket (default: 128).
    ///
    /// Matches Go's `OutgoingMessageFilterBucketSize`.
    pub outgoing_message_filter_bucket_size: usize,

    /// Whether inbound connections from loopback addresses are exempted
    /// from the per-IP connection-rate limiter (default: `true`, matching
    /// go's `DisableLocalhostConnectionRateLimit`).
    pub disable_localhost_connection_rate_limit: bool,

    /// Whether the relay router logs every incoming HTTP request (default:
    /// `false`, matching go's `EnableRequestLogger`). See
    /// [`crate::request_logger`] for what gets logged and why.
    pub enable_request_logger: bool,

    /// Force this node to keep subscribing to transaction gossip
    /// (`TX`) even though it is neither a relay nor participating
    /// (default: `false`).
    ///
    /// Matches Go's `ForceFetchTransactions`. Setting this pins
    /// `wantTXGossip` to "yes" at startup and disables the dynamic
    /// role-transition narrowing entirely (`OnNetworkAdvance` never wakes
    /// the refresh loop while this is set — see
    /// [`WebsocketNetwork::on_network_advance`]), the same way go's
    /// `postMessagesOfInterestThread` gates on
    /// `!wn.relayMessages && !wn.config.ForceFetchTransactions`
    /// (`network/wsNetwork.go`).
    pub force_fetch_transactions: bool,

    /// HTTP header field name to trust for the client's real IP address
    /// when this node runs behind a reverse proxy / load balancer (default:
    /// `""`, disabled).
    ///
    /// Matches Go's `UseXForwardedForAddressField`. When non-empty, inbound
    /// connection tracking/rate-limiting (per-IP connection count and
    /// connection-rate window) key on the address extracted from this
    /// header via [`crate::request_tracker::get_forwarded_connection_address`]
    /// instead of the raw socket address, mirroring go's
    /// `RequestTracker.remoteHostProxyFix` (`network/requestTracker.go`).
    pub use_x_forwarded_for_address_field: String,

    /// Whether this node advertises/negotiates stateless+stateful vpack
    /// vote compression at all (default: `true`, matching go's
    /// `EnableVoteCompression`). When `false`, [`advertise_vote_compression`]
    /// is called with `enabled = false` on every handshake this node
    /// participates in, so it negotiates down to the uncompressed
    /// `AgreementVote` wire format — mirroring go's
    /// `network/wsNetwork.go` `setHeaders` gating on
    /// `cfg.EnableVoteCompression`. Issue #1239: previously always `true`
    /// with no config knob (`algo_config::Local::enable_vote_compression`
    /// did not exist).
    pub enable_vote_compression: bool,

    /// go's `StatefulVoteCompressionTableSize` (default: 2048): the largest table
    /// this node offers for stateful vote compression; 0 turns it off. The size
    /// used with a peer is the smaller of the two sides'.
    pub vote_compression_table_size: u32,

    /// `config.Local.NetworkProtocolVersion` override (default: `""`, no
    /// override). When non-empty, pins both outgoing dial headers and
    /// incoming/outgoing version matching to exactly this one protocol
    /// version instead of the full built-in
    /// [`crate::handshake::SUPPORTED_PROTOCOL_VERSIONS`] list — matching
    /// go's `network/wsNetwork.go:665-669`/`network/p2pNetwork.go:289-290`
    /// override. Issue #1320: previously round-tripped from `config.json`
    /// with no consuming code path at all. See
    /// [`crate::handshake::effective_protocol_versions`].
    pub network_protocol_version: String,

    /// go `EnableGossipService`: whether the listener serves gossip
    /// connections.
    pub enable_gossip_service: bool,
}

/// Default block-service memory cap: 500,000,000 bytes.
///
/// Matches Go's `BlockServiceMemCap` literal `"500000000"`
/// (`config/localTemplate.go:616`) exactly. Issue #748 fixed a prior
/// divergence here: this constant used to be `500 * 1024 * 1024`
/// (524,288,000 — a binary-MiB approximation), about 5% larger than go's
/// real decimal byte count.
const DEFAULT_BLOCK_SERVICE_MEM_CAP: u64 = 500_000_000;

/// Sentinel meaning "no cap" for [`WebsocketNetworkConfig::broadcast_connections_limit`].
/// Translates go's `-1` (unbounded) `BroadcastConnectionsLimit` default —
/// see that field's doc comment.
pub const UNBOUNDED_BROADCAST_CONNECTIONS_LIMIT: u32 = u32::MAX;

impl Default for WebsocketNetworkConfig {
    fn default() -> Self {
        Self {
            gossip_fanout: DEFAULT_GOSSIP_FANOUT,
            mesh_interval: DEFAULT_MESH_INTERVAL,
            max_peer_inactivity: DEFAULT_MAX_PEER_INACTIVITY,
            max_message_read_duration: crate::read_progress::MAX_MESSAGE_READ_DURATION,
            slow_write_threshold: DEFAULT_SLOW_WRITE_THRESHOLD,
            genesis_id: String::new(),
            network_id: String::new(),
            net_address: None,
            incoming_connections_limit: 2400,
            relay_messages: false,
            max_connections_per_ip: 8,
            connections_rate_limiting_count: 60,
            connections_rate_limiting_window: Duration::from_secs(1),
            broadcast_connections_limit: UNBOUNDED_BROADCAST_CONNECTIONS_LIMIT,
            disable_outgoing_connection_throttling: false,
            tls_cert_file: None,
            tls_key_file: None,
            block_service_mem_cap: DEFAULT_BLOCK_SERVICE_MEM_CAP,
            enable_incoming_message_filter: false,
            incoming_message_filter_bucket_count: 5,
            incoming_message_filter_bucket_size: 512,
            enable_outgoing_network_message_filtering: true,
            outgoing_message_filter_bucket_count: 3,
            outgoing_message_filter_bucket_size: 128,
            disable_localhost_connection_rate_limit: true,
            enable_request_logger: false,
            force_fetch_transactions: false,
            use_x_forwarded_for_address_field: String::new(),
            enable_vote_compression: true,
            vote_compression_table_size: 2048,
            network_protocol_version: String::new(),
            enable_gossip_service: true,
        }
    }
}

/// Builds a fresh outgoing-message filter for one new peer connection, or
/// `None` when outgoing filtering is disabled.
///
/// Deliberately a plain function (not cached state): every call site that
/// establishes a real connection — the inbound accept path
/// (`handle_gossip_websocket`) and both outbound-dial paths
/// (`WebsocketNetwork::mesh_connect`, `NetworkConnectFn::try_dial`) — must
/// call this itself to get its *own* instance rather than cloning an `Arc`
/// built once and shared network-wide. See
/// [`WebsocketNetwork::new_outgoing_message_filter`]'s docs for why (issue
/// #803).
fn build_outgoing_message_filter(
    enabled: bool,
    bucket_count: usize,
    bucket_size: usize,
) -> Option<Arc<MessageFilter>> {
    enabled.then(|| Arc::new(MessageFilter::new(bucket_count, bucket_size)))
}

// ---------------------------------------------------------------------------
// Direction tracking
// ---------------------------------------------------------------------------

/// Whether a peer connection was dialed outbound or accepted inbound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerDirection {
    /// We dialed this peer.
    Outbound,
    /// This peer connected to us.
    Inbound,
}

/// The accepted connections, per remote host, that passed the connection limits
/// and are not registered as peers yet (go `incomingPending`,
/// `incomingPendingTotal`).
#[derive(Debug, Default, PartialEq, Eq)]
struct IncomingPending {
    by_host: HashMap<String, usize>,
    total: usize,
}

impl IncomingPending {
    fn add(&mut self, host: &str) {
        *self.by_host.entry(host.to_string()).or_default() += 1;
        self.total += 1;
    }

    /// Does nothing if `host` has no pending connection.
    fn release(&mut self, host: &str) {
        let Some(count) = self.by_host.get_mut(host) else {
            return;
        };
        *count -= 1;
        if *count == 0 {
            self.by_host.remove(host);
        }
        self.total -= 1;
    }
}

/// The place of one accepted connection in [`IncomingPending`], given back on
/// drop unless `add_peer` has registered the peer.
struct PendingConnection {
    pending: Arc<std::sync::Mutex<IncomingPending>>,
    host: String,
    registered: bool,
}

impl Drop for PendingConnection {
    fn drop(&mut self) {
        if !self.registered {
            self.pending
                .lock()
                .expect("incoming_pending lock poisoned")
                .release(&self.host);
        }
    }
}

/// The limit that [`WebsocketNetwork::reserve_incoming_connection`] found
/// reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IncomingLimit {
    /// `IncomingConnectionsLimit`
    Total,
    /// `MaxConnectionsPerIP`
    PerIp,
}

/// go's `maybeSendMessagesOfInterest`: tell a peer which tags to send, over the
/// high-priority queue. A peer without stateful vote compression is not told
/// about `VP`: go v4.3 and older disconnect on a tag they do not know.
fn send_messages_of_interest(handle: &PeerHandle, tags: &HashSet<Tag>) {
    let tags = tags_for_peer(handle.features(), tags);
    let msg = OutgoingMessage::new(Tag::MsgOfInterest, marshal_msg_of_interest(&tags));
    if let Err(e) = handle.send_priority(msg) {
        tracing::debug!(error = %e, "failed to send messages-of-interest to peer");
    }
}

fn tags_for_peer(
    features: crate::peer_features::PeerFeatureFlags,
    tags: &HashSet<Tag>,
) -> Vec<Tag> {
    tags.iter()
        .copied()
        .filter(|tag| features.has_stateful_vpack() || *tag != Tag::VotePacked)
        .collect()
}

/// Metadata we track for each active peer alongside the handle.
struct PeerEntry {
    /// The peer handle for sending messages and controlling lifecycle.
    handle: PeerHandle,
    /// Direction of the connection.
    direction: PeerDirection,
    /// This connection's own outgoing-message filter, if outgoing filtering
    /// is enabled — a fresh, independently-owned instance per connection
    /// (issue #803), not shared with any other peer. Kept here (rather than
    /// only inside the connection's read/write tasks) so
    /// [`WebsocketNetwork::peer_outgoing_message_filter`] can expose a
    /// single connection's dedup state for diagnostics/tests without
    /// affecting any other peer's.
    outgoing_filter: Option<Arc<MessageFilter>>,
    /// Whether this connection holds a slot from
    /// [`WebsocketNetwork::throttled_outgoing_connections`], assigned once
    /// at connect time. Mirrors go's `wsPeer.throttledOutgoingConnection`
    /// (`network/wsPeer.go`) — always `false` for inbound connections, since
    /// go only ever assigns this on the outgoing-dial path
    /// (`network/wsNetwork.go:2166-2181`). Only a peer with this flag set is
    /// eligible for a performance-based disconnect in
    /// [`WebsocketNetwork::check_existing_connections_need_disconnecting`]
    /// (issue #1105).
    throttled_outgoing_connection: bool,
    /// This peer's place in the network's [`PrioTracker`]; its weight orders
    /// broadcasts (go `wsPeer.prioWeight`). `0` until the peer proves an
    /// account with stake.
    prio: PrioRegistration,
}

// ---------------------------------------------------------------------------
// WebsocketNetwork
// ---------------------------------------------------------------------------

/// Central networking coordinator that manages WebSocket peer connections.
///
/// Implements [`GossipNode`] to provide broadcast, relay, handler dispatch,
/// and mesh maintenance.  Equivalent to Go's `WebsocketNetwork`.
pub struct WebsocketNetwork {
    /// Configuration.
    config: WebsocketNetworkConfig,

    /// Thread-safe registry of active peers, keyed by remote address.
    /// Wrapped in `Arc` so spawned receive tasks can access the map.
    peers: Arc<RwLock<HashMap<String, PeerEntry>>>,

    /// Addresses currently being connected to (prevents duplicate dials).
    connecting: Mutex<HashSet<String>>,

    /// Shared phonebook for peer address management.
    phonebook: Arc<Phonebook>,

    /// Message handler dispatch.
    multiplexer: Arc<Multiplexer>,

    /// Deduplication filter for incoming messages. `None` when
    /// `enable_incoming_message_filter` is off (go's default). This one
    /// *is* correctly shared network-wide — mirroring go's
    /// `wn.incomingMsgFilter` (`network/wsNetwork.go:660`), a single
    /// instance copied by reference into every `wsPeer`.
    incoming_message_filter: Option<Arc<MessageFilter>>,

    /// Cancellation token for coordinated shutdown.
    cancel: CancellationToken,

    /// Sender for on-demand mesh refresh requests (e.g. from `on_network_advance`).
    /// Lazily initialized when `start_arc()` spawns the `MeshThread`.
    mesh_update_tx: Mutex<Option<mpsc::Sender<MeshRequest>>>,

    /// Addresses whose disconnect was deferred due to lock contention.
    /// The monitor task drains this on each cycle.
    pending_disconnects: Arc<std::sync::Mutex<Vec<String>>>,
    /// Set by [`GossipNode::stop`] under the `peers` write lock (go's
    /// `peersClosed`): once set, `add_peer` registers nothing. Like `cancel`,
    /// it is single-use: a stopped network is not restarted.
    peers_closed: Arc<AtomicBool>,

    /// Background task handles, stored so they are not dropped prematurely.
    tasks: Mutex<Vec<JoinHandle<()>>>,

    // -------------------------------------------------------------------
    // Relay / inbound server state (Epic 34)
    // -------------------------------------------------------------------
    /// Per-node random identifier used for self-loop detection.
    ///
    /// Generated once at construction time.  Sent as
    /// `X-Algorand-NodeRandom` on outgoing connections and checked
    /// against the same header on incoming ones.
    node_random: String,

    /// The connections and requests of each remote host.
    connection_tracker: Arc<ConnectionTracker>,

    /// The accepted connections that are not in `peers` yet. Lock `peers`
    /// first.
    incoming_pending: Arc<std::sync::Mutex<IncomingPending>>,

    /// The local listening address of the relay server once started.
    /// `None` when not in relay mode or before `start` completes.
    listen_addr: std::sync::Mutex<Option<SocketAddr>>,

    /// HTTP handlers registered via [`GossipNode::register_http_handler`]
    /// before the server starts.  Collected here and merged into the axum
    /// `Router` at start time.
    registered_handlers: std::sync::Mutex<Vec<(String, Router)>>,

    // -------------------------------------------------------------------
    // Broadcast thread (priority queues, stale dropping)
    // -------------------------------------------------------------------
    /// Background broadcast thread for relay message forwarding.
    ///
    /// Initialized when the network starts in relay mode (`start_arc`).
    /// `None` when relay mode is disabled or the network hasn't started yet.
    /// Background broadcast thread for relay message forwarding.
    ///
    /// Wrapped in `Arc` so it can be shared with the mesh connect adapter
    /// (which needs to relay messages from outbound peers to inbound peers).
    broadcast_thread: Arc<std::sync::Mutex<Option<BroadcastThread>>>,

    // -------------------------------------------------------------------
    // Outgoing-connection performance monitoring (issue #1101, wiring
    // #1088's standalone `conn_perf_monitor` module into a live decision)
    // -------------------------------------------------------------------
    /// Watches outgoing peers' relative `AgreementVote` delivery timing to
    /// find the consistently-slowest one. Mirrors go's
    /// `wn.connPerfMonitor` (`network/wsNetwork.go`), fed by every outgoing
    /// peer's receive loop and consulted by
    /// [`WebsocketNetwork::check_existing_connections_need_disconnecting`].
    conn_perf_monitor: Arc<std::sync::Mutex<ConnectionPerformanceMonitor>>,

    /// Watchdog for detecting that the agreement protocol has stalled
    /// (possible network clique). Mirrors go's
    /// `outgoingConnsCloser.netAdvMonitor`.
    network_advance_monitor: Arc<std::sync::Mutex<NetworkAdvanceMonitor>>,

    /// Capacity-limited counter of outgoing-connection slots still eligible
    /// to be marked `throttled_outgoing_connection` at connect time. Mirrors
    /// go's `wn.throttledOutgoingConnections` (`network/wsNetwork.go:242`),
    /// seeded in [`Self::new`] from `gossip_fanout` and relay-mode exactly
    /// like go's `Start()` (`wsNetwork.go:704-712`): half of `gossip_fanout`
    /// for a relay, all of it for a non-relay. Only a bounded fraction of
    /// outgoing peers can ever be eligible for a performance-based
    /// disconnect (issue #1105) — this is what enforces that bound.
    throttled_outgoing_connections: Arc<AtomicI32>,

    // -------------------------------------------------------------------
    // wantTXGossip role-transition narrowing (issue #1156)
    // -------------------------------------------------------------------
    /// Node-role oracle consulted by the MOI refresh loop. `None` behaves
    /// like go's `nopeNodeInfo` (never participating). Set via
    /// [`Self::set_node_info`].
    node_info: Arc<std::sync::Mutex<Option<Arc<dyn NodeInfo>>>>,

    /// Current transaction-gossip subscription state (one of
    /// [`WANT_TX_GOSSIP_UNK`]/[`WANT_TX_GOSSIP_YES`]/[`WANT_TX_GOSSIP_NO`]).
    /// Mirrors go's `wn.wantTXGossip`.
    want_tx_gossip: Arc<AtomicU8>,

    /// This node's own advertised message-of-interest tag set, sent to
    /// peers whenever it is customized. `None` means "never customized" —
    /// mirrors go's nullable `wn.messagesOfInterest` map, which stays `nil`
    /// (and so nothing gets pushed to peers) until the first
    /// `register_message_interest`/`deregister_message_interest` call.
    messages_of_interest: Arc<RwLock<Option<HashSet<Tag>>>>,

    /// Sender for on-demand MOI-refresh requests (mirrors go's
    /// `wn.messagesOfInterestRefresh`), woken by
    /// [`Self::on_network_advance`]. Lazily initialized when
    /// [`Self::start_arc`] spawns the refresh loop.
    messages_of_interest_refresh_tx: Mutex<Option<mpsc::Sender<()>>>,

    /// Shared per-wire-tag byte/message traffic counters (issue #1425),
    /// mirroring go's process-global `network.TagCounter` vars
    /// (`networkSentBytesByTag` etc., `network/metrics.go`). One instance is
    /// shared across every peer this network accepts or dials, so counts
    /// aggregate node-wide traffic exactly like go's package-level vars.
    network_metrics: Arc<crate::metrics::NetworkTagMetrics>,

    // -------------------------------------------------------------------
    // Cross-connection/cross-transport identity (issue #1445)
    // -------------------------------------------------------------------
    /// This node's netidentity signing key, set via [`Self::set_identity`].
    /// `None` (the default) means identity exchange never runs on this
    /// leg's live connections — matches go's non-participating default.
    /// Set post-construction (rather than threaded through
    /// [`WebsocketNetworkConfig`]) because in `Hybrid` mode the key is the
    /// P2P transport's own identity key, only known once that transport is
    /// constructed — see `dual_gossip_node.rs`'s module doc comment.
    /// `Arc`-wrapped so [`NetworkConnectFn`] (built once, at
    /// [`Self::start_arc`] time) can share the same live cell rather than
    /// snapshotting a stale value if `set_identity` is called afterward.
    identity_signing_key: Arc<std::sync::Mutex<Option<SigningKey>>>,
    /// Cross-connection/cross-transport duplicate-identity hook, set
    /// alongside `identity_signing_key` via [`Self::set_identity`]. `None`
    /// skips the dedup check entirely (identity exchange, if configured,
    /// still runs and is reflected on the resulting peer, it's just never
    /// claimed against a shared tracker).
    identity_dedup_hook: Arc<std::sync::Mutex<Option<Arc<dyn IdentityDedupHook>>>>,
    /// go's identity dedup names (`NetIdentityDedupNames(PublicAddress)`,
    /// issue #2704): when set via [`Self::set_identity_addresses`], an
    /// inbound identity challenge is answered only if the address it claims
    /// to have dialed is one of these, as go's
    /// `VerifyRequestAndAttachResponse`; empty keeps [`Self::own_addresses`]'
    /// configured/bound addresses.
    identity_addresses: std::sync::Mutex<Vec<String>>,
    /// The priority scheme, set via [`Self::set_prio_scheme`], and the
    /// priority of every registered peer (issue #2838).
    prio_tracker: Arc<PrioTracker>,
}

impl WebsocketNetwork {
    /// Create a new `WebsocketNetwork` with the given configuration and
    /// shared phonebook.
    pub fn new(config: WebsocketNetworkConfig, phonebook: Arc<Phonebook>) -> Self {
        let node_random: u64 = rand::random();
        let incoming_message_filter = config.enable_incoming_message_filter.then(|| {
            Arc::new(MessageFilter::new(
                config.incoming_message_filter_bucket_count,
                config.incoming_message_filter_bucket_size,
            ))
        });
        // Mirrors go's `Start()` seeding of `wn.throttledOutgoingConnections`
        // (`network/wsNetwork.go:704-712`): half of `GossipFanout` for a
        // relay (`net_address` set and `relay_messages` on — go's
        // `wn.relayMessages`, computed the same way as
        // `effective_relay_messages()` below), all of it for a non-relay.
        let effective_relay_messages = config.net_address.is_some() || config.relay_messages;
        let mut throttled_outgoing_connections_seed = if effective_relay_messages {
            (config.gossip_fanout / 2) as i32
        } else {
            config.gossip_fanout as i32
        };
        // Mirrors go's `Start()`: `if wn.config.DisableOutgoingConnectionThrottling
        // { wn.throttledOutgoingConnections.Store(0) }` (`network/wsNetwork.go:711-713`),
        // applied as a post-seed override exactly like go's own two-step
        // structure (issue #1316).
        if config.disable_outgoing_connection_throttling {
            throttled_outgoing_connections_seed = 0;
        }
        // Mirrors go's `setup()`: `if wn.relayMessages || wn.config.ForceFetchTransactions
        // { wn.wantTXGossip.Store(wantTXGossipYes) }` (`network/wsNetwork.go:601-604`).
        // A plain non-relay, non-force node starts "undecided" — its first
        // `OnNetworkAdvance`-triggered refresh decides based on
        // `is_participating()`.
        let want_tx_gossip_seed = if effective_relay_messages || config.force_fetch_transactions {
            WANT_TX_GOSSIP_YES
        } else {
            WANT_TX_GOSSIP_UNK
        };
        // go's `setup()`: a relay asks its peers for state proof signatures,
        // which no peer sends by default.
        let messages_of_interest_seed = effective_relay_messages.then(|| {
            let mut tags = default_send_message_tags();
            tags.insert(Tag::StateProofSig);
            tags
        });
        let connection_tracker = Arc::new(ConnectionTracker::new(ConnectionTrackerConfig {
            connections_rate_limiting_count: config.connections_rate_limiting_count,
            connections_rate_limiting_window: config.connections_rate_limiting_window,
            disable_localhost_connection_rate_limit: config.disable_localhost_connection_rate_limit,
            use_x_forwarded_for_address_field: config.use_x_forwarded_for_address_field.clone(),
            incoming_connections_limit: config.incoming_connections_limit,
        }));
        let network_metrics = Arc::new(crate::metrics::NetworkTagMetrics::new());
        Self {
            config,
            peers: Arc::new(RwLock::new(HashMap::new())),
            connecting: Mutex::new(HashSet::new()),
            phonebook,
            // agreement traffic a peer replays at connect time arrives before
            // the agreement service has registered its handlers (issue #1987)
            multiplexer: Arc::new(Multiplexer::with_agreement_early_hold()),
            incoming_message_filter,
            cancel: CancellationToken::new(),
            mesh_update_tx: Mutex::new(None),
            pending_disconnects: Arc::new(std::sync::Mutex::new(Vec::new())),
            peers_closed: Arc::new(AtomicBool::new(false)),
            tasks: Mutex::new(Vec::new()),
            node_random: node_random.to_string(),
            connection_tracker,
            incoming_pending: Arc::default(),
            listen_addr: std::sync::Mutex::new(None),
            registered_handlers: std::sync::Mutex::new(Vec::new()),
            broadcast_thread: Arc::new(std::sync::Mutex::new(None)),
            conn_perf_monitor: Arc::new(std::sync::Mutex::new(ConnectionPerformanceMonitor::new(
                &[Tag::AgreementVote],
            ))),
            network_advance_monitor: Arc::new(std::sync::Mutex::new(NetworkAdvanceMonitor::new())),
            throttled_outgoing_connections: Arc::new(AtomicI32::new(
                throttled_outgoing_connections_seed,
            )),
            node_info: Arc::new(std::sync::Mutex::new(None)),
            want_tx_gossip: Arc::new(AtomicU8::new(want_tx_gossip_seed)),
            messages_of_interest: Arc::new(RwLock::new(messages_of_interest_seed)),
            messages_of_interest_refresh_tx: Mutex::new(None),
            prio_tracker: Arc::new(PrioTracker::new(Arc::clone(&network_metrics))),
            network_metrics,
            identity_signing_key: Arc::new(std::sync::Mutex::new(None)),
            identity_dedup_hook: Arc::new(std::sync::Mutex::new(None)),
            identity_addresses: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// Configure this node's netidentity signing key and
    /// cross-connection/cross-transport duplicate-identity hook (issue
    /// #1445), enabling identity exchange on every subsequent live
    /// connection this network accepts or dials — both the inbound accept
    /// path ([`gossip_upgrade_handler`]) and the outbound dial paths
    /// ([`Self::mesh_connect_with_target`]/[`NetworkConnectFn::try_dial`]).
    ///
    /// Callable post-construction (rather than via [`WebsocketNetworkConfig`])
    /// because in `Hybrid` mode `signing_key` is the P2P transport's own
    /// identity key and `hook` is the shared cross-transport coordinator,
    /// both of which only exist once that transport is constructed — see
    /// `dual_gossip_node.rs`'s module doc comment and
    /// `bin/algod-rust/src/commands/participate.rs`'s `Hybrid`-mode wiring.
    pub fn set_identity(&self, signing_key: SigningKey, hook: Arc<dyn IdentityDedupHook>) {
        *self
            .identity_signing_key
            .lock()
            .expect("identity_signing_key mutex poisoned") = Some(signing_key);
        *self
            .identity_dedup_hook
            .lock()
            .expect("identity_dedup_hook mutex poisoned") = Some(hook);
    }

    /// Challenge the peers that connect to this node for their stake, and
    /// answer the challenges of the peers it connects to (go
    /// `SetPrioScheme`). Without a scheme neither happens.
    pub fn set_prio_scheme(&self, scheme: Arc<dyn NetPrioScheme>) {
        self.prio_tracker.set_scheme(scheme);
    }

    /// Set go's identity dedup names (issue #2704): a WS node with a
    /// `PublicAddress` answers an identity challenge only when the address
    /// the dialer claims is that `PublicAddress` (go `wsNetwork.setup`'s
    /// `NewIdentityChallengeScheme(NetIdentityDedupNames(PublicAddress))`),
    /// not its listen address. Empty restores [`Self::own_addresses`]'
    /// configured/bound addresses.
    pub fn set_identity_addresses(&self, addresses: Vec<String>) {
        *self
            .identity_addresses
            .lock()
            .expect("identity_addresses mutex poisoned") = addresses;
    }

    /// Free outgoing throttle slots (go's `wn.throttledOutgoingConnections`,
    /// read under `peersLock` by go's test helper `availableThrottleSlots`).
    pub fn available_throttle_slots(&self) -> i32 {
        self.throttled_outgoing_connections.load(Ordering::SeqCst)
    }

    /// This node's own configured public address(es), for the identity
    /// challenge-response's address-match check (go's
    /// `identityChallengePublicKeyScheme.VerifyRequestAndAttachResponse`
    /// checking the initiator's claimed target address against ours). Both
    /// the statically configured [`WebsocketNetworkConfig::net_address`]
    /// and the actual bound [`Self::listen_addr`] are included since a
    /// `net_address` of `"host:0"` (ephemeral port, common in tests) never
    /// matches what a real dialer used to reach us.
    fn own_addresses(&self) -> Vec<String> {
        let names = self
            .identity_addresses
            .lock()
            .expect("identity_addresses mutex poisoned")
            .clone();
        if !names.is_empty() {
            return names;
        }
        let mut addrs = Vec::new();
        if let Some(a) = &self.config.net_address {
            addrs.push(a.clone());
        }
        if let Some(a) = *self.listen_addr.lock().expect("listen_addr mutex poisoned") {
            addrs.push(a.to_string());
        }
        addrs
    }

    /// Shared per-wire-tag byte/message traffic counters (issue #1425).
    ///
    /// Aggregates traffic across every peer this network accepts or dials —
    /// mirrors go's process-global `network.TagCounter` vars. Use this to
    /// expose `to_prometheus_text()` via a `/metrics` endpoint, or to read
    /// individual counts for diagnostics/tests.
    pub fn network_metrics(&self) -> &Arc<crate::metrics::NetworkTagMetrics> {
        &self.network_metrics
    }

    /// Create a `WebsocketNetwork` with default configuration.
    pub fn with_defaults(genesis_id: &str, network_id: &str) -> Self {
        let config = WebsocketNetworkConfig {
            genesis_id: genesis_id.to_string(),
            network_id: network_id.to_string(),
            ..Default::default()
        };
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        Self::new(config, phonebook)
    }

    /// Returns a reference to the shared phonebook.
    pub fn phonebook(&self) -> &Arc<Phonebook> {
        &self.phonebook
    }

    /// Returns a reference to the multiplexer.
    pub fn multiplexer(&self) -> &Arc<Multiplexer> {
        &self.multiplexer
    }

    /// Returns the incoming-message dedup filter, if
    /// `enable_incoming_message_filter` is on (go's default is off).
    pub fn incoming_message_filter(&self) -> Option<&Arc<MessageFilter>> {
        self.incoming_message_filter.as_ref()
    }

    /// Constructs a fresh, independently-owned outgoing-message filter for a
    /// new peer connection, sized from this network's config
    /// (`enable_outgoing_network_message_filtering` /
    /// `outgoing_message_filter_bucket_count` / `_bucket_size`). Returns
    /// `None` when filtering is disabled.
    ///
    /// Every call returns a *new* [`MessageFilter`] instance — deliberately.
    /// Go's `outgoingMsgFilter` is a per-`wsPeer` field, constructed fresh
    /// in `wsPeer.init()` for each connection object
    /// (`network/wsPeer.go:213`, `network/wsPeer.go:469`), populated only by
    /// `MsgDigestSkip` messages *that specific peer* sends, and consulted
    /// only when deciding whether to send *to that specific peer*
    /// (`network/wsPeer.go:932`). Sharing one instance across connections
    /// (this network's behaviour before issue #803) means one peer's
    /// `MsgDigestSkip` claim wrongly suppresses sends to every other peer
    /// too — never clone one call's result into more than one connection's
    /// [`crate::ws_peer::WsPeerConfig::outgoing_filter`].
    pub fn new_outgoing_message_filter(&self) -> Option<Arc<MessageFilter>> {
        build_outgoing_message_filter(
            self.config.enable_outgoing_network_message_filtering,
            self.config.outgoing_message_filter_bucket_count,
            self.config.outgoing_message_filter_bucket_size,
        )
    }

    /// Returns the outgoing-message filter belonging to one specific
    /// connected peer (looked up by remote address), if outgoing filtering
    /// is enabled and that peer is currently connected.
    ///
    /// Each connection owns its own filter instance (issue #803): this is a
    /// per-*connection* view, not a network-wide one. Mainly useful for
    /// diagnostics/tests that need to observe a single connection's dedup
    /// state without that state being (or appearing to be) shared with any
    /// other peer.
    pub async fn peer_outgoing_message_filter(&self, addr: &str) -> Option<Arc<MessageFilter>> {
        let peers = self.peers.read().await;
        peers.get(addr).and_then(|e| e.outgoing_filter.clone())
    }

    /// Registers the [`NodeInfo`] oracle consulted by the `wantTXGossip`
    /// role-transition refresh loop (issue #1156). Mirrors go's
    /// `WebsocketNetwork.nodeInfo` field, normally wired to the node's
    /// participation-key registry. Not calling this leaves the network
    /// behaving like go's `nopeNodeInfo` fallback (never participating).
    pub fn set_node_info(&self, node_info: Arc<dyn NodeInfo>) {
        *self.node_info.lock().expect("node_info lock poisoned") = Some(node_info);
    }

    /// Whether this node currently holds live participation keys, per the
    /// registered [`NodeInfo`] oracle (`false` if none is registered).
    /// Mirrors go's `wn.nodeInfo.IsParticipating()`.
    fn is_participating(&self) -> bool {
        self.node_info
            .lock()
            .expect("node_info lock poisoned")
            .as_ref()
            .is_some_and(|info| info.is_participating())
    }

    /// Whether the registered oracle (if any) can currently answer; see
    /// [`NodeInfo::participation_known`]. `true` without an oracle (go's
    /// `nopeNodeInfo` answers "not participating").
    fn participation_known(&self) -> bool {
        self.node_info
            .lock()
            .expect("node_info lock poisoned")
            .as_ref()
            .is_none_or(|info| info.participation_known())
    }

    /// Current `wantTXGossip` state — one of [`WANT_TX_GOSSIP_UNK`]/
    /// [`WANT_TX_GOSSIP_YES`]/[`WANT_TX_GOSSIP_NO`]. Exposed mainly for
    /// tests; mirrors go's `wn.wantTXGossip.Load()`.
    pub fn want_tx_gossip(&self) -> u8 {
        self.want_tx_gossip.load(Ordering::SeqCst)
    }

    /// Adds `tag` to this node's advertised message-of-interest set and
    /// pushes the updated set to every currently-connected peer. Mirrors
    /// go's `registerMessageInterest` (`network/wsNetwork.go`).
    ///
    /// The first call on a network that has never customized its interest
    /// set seeds it from [`default_send_message_tags`] first (go's
    /// `maps.Copy(wn.messagesOfInterest, defaultSendMessageTags)`).
    async fn register_message_interest(&self, tag: Tag) {
        let tags = {
            let mut moi = self.messages_of_interest.write().await;
            let set = moi.get_or_insert_with(default_send_message_tags);
            set.insert(tag);
            set.clone()
        };
        self.push_message_of_interest_update(&tags).await;
    }

    /// Removes `tag` from this node's advertised message-of-interest set
    /// and pushes the updated set to every currently-connected peer.
    /// Mirrors go's `DeregisterMessageInterest`.
    async fn deregister_message_interest(&self, tag: Tag) {
        let tags = {
            let mut moi = self.messages_of_interest.write().await;
            let set = moi.get_or_insert_with(default_send_message_tags);
            set.remove(&tag);
            set.clone()
        };
        self.push_message_of_interest_update(&tags).await;
    }

    /// Sends `tags` as an `MI` message to every currently-connected peer
    /// (go's `updateMessagesOfInterestEnc`).
    async fn push_message_of_interest_update(&self, tags: &HashSet<Tag>) {
        let peers = self.peers.read().await;
        for entry in peers.values() {
            send_messages_of_interest(&entry.handle, tags);
        }
    }

    /// Runs one `wantTXGossip` role-transition decision — the body of go's
    /// `postMessagesOfInterestThread` loop iteration
    /// (`network/wsNetwork.go`): if this node is now participating and
    /// wasn't already subscribed to `TX` gossip, register interest in it;
    /// if it is no longer participating and was subscribed, deregister it.
    /// A no-op if the state hasn't changed since the last refresh.
    async fn refresh_want_tx_gossip(&self) {
        if !self.participation_known() {
            return;
        }
        let participating = self.is_participating();
        let current = self.want_tx_gossip.load(Ordering::SeqCst);
        if participating && current != WANT_TX_GOSSIP_YES {
            self.register_message_interest(Tag::Transaction).await;
            self.want_tx_gossip
                .store(WANT_TX_GOSSIP_YES, Ordering::SeqCst);
        } else if !participating && current != WANT_TX_GOSSIP_NO {
            self.deregister_message_interest(Tag::Transaction).await;
            self.want_tx_gossip
                .store(WANT_TX_GOSSIP_NO, Ordering::SeqCst);
        }
    }

    /// Wakes the `wantTXGossip` refresh loop without reporting a network
    /// advance, for a node that might narrow/widen its TX-gossip
    /// subscription. A relay or force-fetch node pinned `wantTXGossip` to
    /// "yes" at startup and never re-evaluates it (go's exact gate in
    /// `OnNetworkAdvance`, `!wn.relayMessages && !wn.config.ForceFetchTransactions`).
    /// A no-op before [`GossipNode::start_arc`] has spawned the loop.
    ///
    /// Call it right after [`Self::set_node_info`] so a node that already
    /// holds live participation keys subscribes at once instead of waiting
    /// for the first `on_network_advance` (issue #2150).
    pub fn request_want_tx_gossip_refresh(&self) {
        if !self.effective_relay_messages() && !self.config.force_fetch_transactions {
            if let Ok(guard) = self.messages_of_interest_refresh_tx.try_lock() {
                if let Some(tx) = guard.as_ref() {
                    let _ = tx.try_send(());
                }
            }
        }
    }

    /// Returns a reference to the connection tracker.
    pub fn connection_tracker(&self) -> &Arc<ConnectionTracker> {
        &self.connection_tracker
    }

    /// Returns the node's random identifier (for self-loop detection).
    pub fn node_random(&self) -> &str {
        &self.node_random
    }

    /// Returns `true` if this network is configured as a relay (has a
    /// listen address and relay_messages is enabled).
    pub fn is_relay(&self) -> bool {
        self.config.net_address.is_some() && self.config.relay_messages
    }

    /// Whether this node should forward (relay) gossip messages to its
    /// peers right now — go's
    /// `wn.relayMessages = wn.config.IsListenServer() || wn.config.ForceRelayMessages`
    /// (`network/wsNetwork.go:601`). Note the `||`: a node that is
    /// listening for inbound connections always forwards, regardless of
    /// `ForceRelayMessages`/`relay_messages`; that config field's only
    /// independent effect is letting a *non-listening* node forward too.
    /// This is deliberately different from [`Self::is_relay`] (which is an
    /// `&&`-based "is this a full listen+relay peer" diagnostic predicate,
    /// unrelated to whether messages actually get forwarded) — see issue
    /// #748, which found the two had been conflated.
    fn effective_relay_messages(&self) -> bool {
        self.config.net_address.is_some() || self.config.relay_messages
    }

    /// Returns the number of currently connected peers.
    pub async fn peer_count(&self) -> usize {
        let peers = self.peers.read().await;
        peers.len()
    }

    /// Returns the remote addresses of all currently connected peers
    /// (both inbound and outbound), in unspecified order.
    ///
    /// Mainly useful for diagnostics/tests that need to enumerate peer keys
    /// without knowing them in advance (e.g. an accepted inbound
    /// connection's remote address is assigned by the OS, not chosen by
    /// either side).
    pub async fn peer_addresses(&self) -> Vec<String> {
        let peers = self.peers.read().await;
        peers.keys().cloned().collect()
    }

    /// Returns lightweight [`UnicastPeer`] references for all connected
    /// outbound peers.
    ///
    /// These references share the underlying send channels and request
    /// trackers with the real peer handles, so unicast request/response
    /// (e.g. block fetching) works without creating additional TCP
    /// connections.
    pub async fn get_unicast_peers(&self) -> Vec<Arc<dyn crate::gossip_node::UnicastPeer>> {
        let peers = self.peers.read().await;
        peers
            .values()
            .filter(|e| e.direction == PeerDirection::Outbound && !e.handle.is_closed())
            .map(|e| Arc::new(e.handle.unicast_ref()) as Arc<dyn crate::gossip_node::UnicastPeer>)
            .collect()
    }

    /// Returns lightweight [`UnicastPeer`] references for the peers that
    /// connected to us: go's `GetPeers(PeersConnectedIn)`
    /// (`network/wsNetwork.go:564-570`), whose `wsPeer`s can make requests
    /// like the outgoing ones (`wsPeer.Request`, `network/wspeer.go`). The
    /// catchup pass asks them as its `ConnectedIn` class
    /// (`catchup/service.go:950-955`, issue #2727).
    pub async fn get_unicast_peers_in(&self) -> Vec<Arc<dyn crate::gossip_node::UnicastPeer>> {
        let peers = self.peers.read().await;
        peers
            .values()
            .filter(|e| e.direction == PeerDirection::Inbound && !e.handle.is_closed())
            .map(|e| Arc::new(e.handle.unicast_ref()) as Arc<dyn crate::gossip_node::UnicastPeer>)
            .collect()
    }

    /// Add a peer to the registry.
    ///
    /// Takes the incoming message receiver from the peer handle and spawns
    /// a receive/dispatch loop that reads messages, dispatches them to the
    /// multiplexer, and removes the peer on disconnect or error.  The
    /// receive task respects the network's [`CancellationToken`].
    ///
    /// `outgoing_filter` is the filter this specific connection's
    /// [`WsPeerConfig`](crate::ws_peer::WsPeerConfig) was already
    /// constructed with (see [`Self::new_outgoing_message_filter`]) — it is
    /// recorded here only so [`Self::peer_outgoing_message_filter`] can
    /// expose this one connection's dedup state; it must be a fresh
    /// instance per call, never one shared with another peer (issue #803).
    ///
    /// Returns whether the peer was registered.
    pub async fn add_peer(
        &self,
        handle: PeerHandle,
        direction: PeerDirection,
        outgoing_filter: Option<Arc<MessageFilter>>,
    ) -> bool {
        self.add_challenged_peer(handle, direction, outgoing_filter, String::new())
            .await
    }

    /// [`Self::add_peer`] for a peer that was sent `prio_challenge` in the
    /// handshake (empty: none was sent).
    async fn add_challenged_peer(
        &self,
        mut handle: PeerHandle,
        direction: PeerDirection,
        outgoing_filter: Option<Arc<MessageFilter>>,
        prio_challenge: String,
    ) -> bool {
        let addr = handle.remote_addr().to_string();

        // Take the incoming receiver before storing the handle.
        let incoming_rx = handle.take_incoming();

        // Clone the peer sender before moving the handle — needed for
        // sending Respond messages back (e.g. UniEnsBlockReq responses).
        let peer_sender = handle.sender();
        let respond_to: Arc<dyn crate::gossip_node::UnicastPeer> = Arc::new(handle.unicast_ref());
        let prio = Arc::new(PeerPrio::new(prio_challenge));

        // Store the peer entry.
        {
            let mut peers = self.peers.write().await;
            // go v5.1.1 `addPeer`: a stopped network registers nothing, and the
            // throttle slot is claimed only together with the registration (a
            // slot claimed earlier leaks when the peer is rejected).
            if self.peers_closed.load(Ordering::SeqCst) {
                drop(peers);
                tracing::debug!(addr = %addr, "network is stopping, dropping peer");
                handle.close();
                release_identity_claim(&self.identity_dedup_hook, &addr, &handle);
                return false;
            }
            if direction == PeerDirection::Inbound {
                // `peers` counts the connection from here on
                if let Some(host) = handle.origin_address() {
                    self.incoming_pending
                        .lock()
                        .expect("incoming_pending lock poisoned")
                        .release(host);
                }
            }
            // Issue #1105: only outgoing connections are ever eligible to hold a
            // throttled-connection slot (go only assigns
            // `throttledOutgoingConnection` on the outgoing-dial path).
            let throttled_outgoing_connection = direction == PeerDirection::Outbound
                && reserve_throttled_slot(&self.throttled_outgoing_connections);
            peers.insert(
                addr.clone(),
                PeerEntry {
                    handle,
                    direction,
                    outgoing_filter,
                    throttled_outgoing_connection,
                    prio: self.prio_tracker.register(Arc::clone(&prio)),
                },
            );
            if let (Some(tags), Some(entry)) = (
                self.messages_of_interest.read().await.as_ref(),
                peers.get(&addr),
            ) {
                send_messages_of_interest(&entry.handle, tags);
            }
        }

        tracing::info!(addr = %addr, direction = ?direction, "peer added to network");

        // Spawn a receive/dispatch loop for this peer.
        if let Some(mut rx) = incoming_rx {
            let multiplexer = Arc::clone(&self.multiplexer);
            let cancel = self.cancel.clone();
            let peers = Arc::clone(&self.peers);
            let peer_addr = addr;
            // Whether *any* outgoing filtering is enabled network-wide —
            // this only gates whether we bother computing a digest and
            // notifying other peers below; it is not any one connection's
            // filter instance (each connection has its own, see
            // `PeerEntry::outgoing_filter` / issue #803).
            let outgoing_filtering_enabled = self.config.enable_outgoing_network_message_filtering;
            let broadcast_handle: Option<BroadcastHandle> = {
                let guard = self
                    .broadcast_thread
                    .lock()
                    .expect("broadcast_thread lock poisoned");
                guard.as_ref().map(|bt| bt.handle())
            };
            // Issue #1101: go only feeds `connPerfMonitor.Notify` from
            // *outgoing* peers (`network/wsPeer.go`'s `connMonitor` field is
            // only set on outbound `wsPeer`s) — `add_peer` handles both
            // directions (the inbound accept path and `mesh_connect`'s
            // outbound dial), so only clone the monitor handle when this
            // connection is outbound.
            let conn_perf_monitor =
                (direction == PeerDirection::Outbound).then(|| Arc::clone(&self.conn_perf_monitor));
            // Issue #1105: needed on every removal path below to release
            // this connection's throttled-connection slot, if it holds one.
            let throttled_outgoing_connections = Arc::clone(&self.throttled_outgoing_connections);
            let identity_hook_for_release = Arc::clone(&self.identity_dedup_hook);
            let prio_tracker = Arc::clone(&self.prio_tracker);

            let recv_task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                    _ = cancel.cancelled() => {
                        tracing::debug!(addr = %peer_addr, "receive loop cancelled");
                        break;
                    }
                    msg = rx.recv() => {
                        match msg {
                            Some(incoming) => {
                                let incoming = incoming.with_respond_to(respond_to.clone());
                                let tag = incoming.tag;
                                if let Some(ref mon) = conn_perf_monitor {
                                    mon.lock()
                                        .expect("conn_perf_monitor lock poisoned")
                                        .notify(&incoming);
                                }
                                if tag == Tag::NetPrioResponse {
                                    if let Some(scheme) = prio_tracker.accept_first_response(&prio)
                                    {
                                        // reads the ledger and verifies a signature,
                                        // once per connection
                                        let prio_tracker = Arc::clone(&prio_tracker);
                                        let prio = Arc::clone(&prio);
                                        let addr = peer_addr.clone();
                                        tokio::task::spawn_blocking(move || {
                                            prio_tracker.verify_response(
                                                &*scheme,
                                                &prio,
                                                &addr,
                                                &incoming.data,
                                            )
                                        });
                                    }
                                    continue;
                                }
                                // Save request data for Respond (hash_topics
                                // needs the original payload).
                                let request_data = incoming.data.clone();
                                // Only clone data and sender when relay mode is
                                // active (broadcast_handle is Some), avoiding the
                                // allocation on non-relay nodes.
                                let relay_data = if broadcast_handle.is_some() {
                                    Some((request_data.clone(), incoming.sender.clone()))
                                } else {
                                    None
                                };
                                // Issue #798: tell every *other* connected peer
                                // "I already have this, don't re-send it" before
                                // dispatching — mirrors go's messageHandlerThread,
                                // which calls sendFilterMessage() unconditionally
                                // for any large dedup-safe message *before*
                                // wn.Handle() decides what to do with it
                                // (network/wsNetwork.go:1249-1251).
                                if outgoing_filtering_enabled
                                    && filter_message_on_arrival(&tag)
                                    && request_data.len() >= MESSAGE_FILTER_SIZE
                                {
                                    let digest =
                                        generate_message_digest(&tag, &request_data);
                                    send_digest_skip_notification(&peers, digest, &peer_addr)
                                        .await;
                                }
                                // Dispatch to the multiplexer.
                                let out = multiplexer.handle(incoming).await;
                                // Act on forwarding policy.
                                match out.action {
                                    ForwardingPolicy::Broadcast => {
                                        if let (Some(ref bh), Some((data, sender))) =
                                            (&broadcast_handle, relay_data)
                                        {
                                            if let Err(e) = bh.enqueue(tag, data, Some(sender)) {
                                                tracing::debug!(
                                                    error = %e,
                                                    "failed to enqueue relay message"
                                                );
                                            }
                                        }
                                    }
                                    ForwardingPolicy::Respond => {
                                        let topics = out.topics.unwrap_or_else(Topics::new);
                                        if let Err(e) = peer_sender.respond(&request_data, topics) {
                                            tracing::debug!(
                                                addr = %peer_addr,
                                                error = %e,
                                                "failed to send Respond message"
                                            );
                                        }
                                    }
                                    ForwardingPolicy::Disconnect => {
                                        tracing::info!(addr = %peer_addr, "handler requested disconnect");
                                        let mut guard = peers.write().await;
                                        if let Some(entry) = guard.remove(&peer_addr) {
                                            entry.handle.close();
                                            release_peer_claims(
                                                &throttled_outgoing_connections,
                                                &identity_hook_for_release,
                                                &peer_addr,
                                                &entry,
                                            );
                                        }
                                        break;
                                    }
                                    _ => { /* Ignore, Accept — no relay action */ }
                                }
                            }
                            None => {
                                // Channel closed — peer disconnected.
                                tracing::info!(addr = %peer_addr, "peer incoming channel closed, removing");
                                let mut guard = peers.write().await;
                                if let Some(entry) = guard.remove(&peer_addr) {
                                    entry.handle.close();
                                    release_peer_claims(
                                        &throttled_outgoing_connections,
                                        &identity_hook_for_release,
                                        &peer_addr,
                                        &entry,
                                    );
                                }
                                break;
                            }
                        }
                    }
                                   }
                }
            });

            let mut tasks = self.tasks.lock().await;
            tasks.push(recv_task);
        }
        true
    }

    /// Count the incoming connections, in total and from `host`, both
    /// registered and pending. If they are below `IncomingConnectionsLimit` and
    /// `MaxConnectionsPerIP`, this connection becomes a pending one. Counting
    /// and adding under one lock keeps concurrent handshakes from all passing
    /// the limits.
    async fn reserve_incoming_connection(
        &self,
        host: String,
    ) -> Result<PendingConnection, IncomingLimit> {
        let peers = self.peers.write().await;
        let mut pending = self
            .incoming_pending
            .lock()
            .expect("incoming_pending lock poisoned");
        let mut total = pending.total;
        let mut from_host = pending.by_host.get(&host).copied().unwrap_or(0);
        for peer in peers.values() {
            if peer.direction == PeerDirection::Inbound {
                total += 1;
                if peer.handle.origin_address() == Some(&host) {
                    from_host += 1;
                }
            }
        }
        if total >= self.config.incoming_connections_limit as usize {
            return Err(IncomingLimit::Total);
        }
        if from_host >= self.config.max_connections_per_ip as usize {
            return Err(IncomingLimit::PerIp);
        }
        pending.add(&host);
        Ok(PendingConnection {
            pending: self.incoming_pending.clone(),
            host,
            registered: false,
        })
    }

    /// Remove a peer from the registry by address and close its connection.
    ///
    /// Returns `true` if the peer was found and removed.
    pub async fn remove_peer(&self, addr: &str) -> bool {
        let entry = {
            let mut peers = self.peers.write().await;
            peers.remove(addr)
        };

        if let Some(entry) = entry {
            // Issue #1445: give back the throttle slot and the identity claim
            // so a future connection — e.g. this same peer reconnecting, or on
            // the other transport leg in `Hybrid` mode — can claim it again.
            entry.handle.close();
            release_peer_claims(
                &self.throttled_outgoing_connections,
                &self.identity_dedup_hook,
                addr,
                &entry,
            );
            tracing::info!(addr = %addr, "peer removed from network");
            true
        } else {
            false
        }
    }

    /// Send a message to all connected peers, optionally excluding one.
    ///
    /// Note: the `_wait` parameter is accepted for API compatibility with Go's
    /// `Broadcast(tag, data, wait, except)` but is not yet used. When
    /// implemented, `wait=true` would block until all peers have acknowledged
    /// receipt.
    // TODO: implement `wait` semantics (block until peers acknowledge)
    async fn broadcast_inner(
        &self,
        tag: Tag,
        data: Vec<u8>,
        except: Option<&str>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // Wire-level capture point (issue #497 debugging): enable with
        // `RUST_LOG=algo_network::wire=trace` to dump every outgoing gossip
        // message's tag and raw payload hex for offline decoding/diffing
        // against go-algorand's encoder.
        tracing::trace!(
            target: "algo_network::wire",
            dir = "send",
            tag = %tag,
            except = except.unwrap_or(""),
            len = data.len(),
            hex = %crate::handler::hex_dump(&data),
            "wire message"
        );
        // Issue #1565: register this node's own dedup-safe (AV/TX) broadcast
        // in its own incoming-message filter before fanning it out. Pure
        // flood-fill relay (each hop excludes only the peer it heard the
        // message from, per `except`/`exclude_peer` above) gives no hard
        // guarantee that a message can't reach the origin back around a
        // long way — e.g. a restricted-connectivity ring topology, where
        // the two counter-rotating flood waves both eventually try to
        // route past the origin's immediate neighbors. In a normal,
        // richly-connected relay mesh the direct one-hop copies always
        // populate every neighbor's own filter long before any multi-hop
        // copy could arrive, so this returns nothing to the origin; on a
        // bare, low-degree topology (or under scheduling jitter that
        // delays the direct hop) that ordering isn't guaranteed. Without
        // this, an echoed copy looks brand new to the origin's own
        // `incoming_filter` (which a purely local `broadcast()` never
        // touches) and gets handed back to the local handler as if it
        // were freshly received. Registering the digest here closes that
        // gap locally without changing wire behavior for any peer.
        if dedup_safe_tag(&tag) && !data.is_empty() {
            if let Some(ref filter) = self.incoming_message_filter {
                filter.check_incoming_message(&tag, &data, true, true);
            }
        }

        // go sends its own and relayed messages alike (`msgBroadcaster`): the
        // peers with the highest priority first, up to the limit.
        let peers = broadcast_peers(&*self.peers.read().await);
        crate::broadcast::inner_broadcast(
            crate::broadcast::BroadcastRequest {
                msg: OutgoingMessage::new(tag, data),
                enqueued: std::time::Instant::now(),
                exclude_peer: except.map(str::to_string),
            },
            &peers,
            self.config.broadcast_connections_limit,
        );
        Ok(())
    }

    /// Attempt to connect to peers from the phonebook to reach the gossip
    /// fanout target.
    ///
    /// This is the fallback mesh maintenance logic used by
    /// [`GossipNode::start`] when background tasks are not available.
    /// When `start_arc()` is used, mesh maintenance is delegated to
    /// [`MeshThread`] which provides backoff and deduplication.
    async fn mesh_connect(&self) {
        self.mesh_connect_with_target(self.config.gossip_fanout)
            .await;
    }

    /// [`Self::mesh_connect`] generalized to an arbitrary target outgoing
    /// connection count rather than the fixed `self.config.gossip_fanout`.
    ///
    /// This is the hook [`GossipNode::mesh_cycle`] uses: go's
    /// `meshThreadInner(targetConnCount int)` takes the target as a
    /// parameter precisely so `hybridRelayMeshCreator.meshFn`
    /// (`network/mesh.go`) can pass it a WS-specific target that's
    /// sometimes less than the overall hybrid target (when the P2P leg
    /// already covered part of it last cycle) — `mesh_connect` alone
    /// (always `gossip_fanout`) can't express that.
    async fn mesh_connect_with_target(&self, target_conn_count: usize) -> usize {
        let current_out = {
            let peers = self.peers.read().await;
            peers
                .values()
                .filter(|e| e.direction == PeerDirection::Outbound)
                .count()
        };

        if current_out >= target_conn_count {
            return current_out;
        }

        let needed = target_conn_count - current_out;
        let addresses = self.phonebook.get_addresses(needed, RELAY_ROLE);

        for addr in addresses {
            // Skip if already connected or connecting.
            {
                let peers = self.peers.read().await;
                if peers.contains_key(&addr) {
                    continue;
                }
            }

            {
                let mut connecting = self.connecting.lock().await;
                if connecting.contains(&addr) {
                    continue;
                }
                connecting.insert(addr.clone());
            }

            // Issue #789: thread this network's constructed incoming/outgoing
            // MessageFilters into this dial path too. `mesh_connect` is a
            // second, independent outbound-dial code path from
            // `NetworkConnectFn::try_dial` (that one backs the periodic
            // `MeshThread`; this one backs explicit
            // `request_connect_outgoing` calls) — both establish real peer
            // connections, so both must attach the filters or dedup only
            // works depending on which path happened to dial.
            //
            // Issue #803: `outgoing_filter` must be a *fresh* instance per
            // connection, not the (removed) network-wide shared Arc — a
            // `MsgDigestSkip` from one peer must never suppress sends to a
            // different one.
            let outgoing_filter = self.new_outgoing_message_filter();
            // Issue #1445: thread this network's identity signing key (if
            // configured via `set_identity`) and dedup hook into this dial
            // path too — mirrors the filters above, and matches
            // `NetworkConnectFn::try_dial`'s identical wiring.
            let our_identity_key = self
                .identity_signing_key
                .lock()
                .expect("identity_signing_key mutex poisoned")
                .clone();
            let identity_dedup_hook = self
                .identity_dedup_hook
                .lock()
                .expect("identity_dedup_hook mutex poisoned")
                .clone();
            let connect_config = ConnectConfig {
                genesis_id: self.config.genesis_id.clone(),
                our_features: crate::peer_features::advertise_vote_compression(
                    self.config.enable_vote_compression,
                    self.config.vote_compression_table_size,
                ),
                peer_config: Some(crate::ws_peer::WsPeerConfig {
                    incoming_filter: self.incoming_message_filter.clone(),
                    outgoing_filter: outgoing_filter.clone(),
                    // Issue #1425: share this network's single counter
                    // instance, matching the inbound path.
                    network_metrics: Some(self.network_metrics.clone()),
                    max_message_read_duration: Some(self.config.max_message_read_duration),
                    ..crate::ws_peer::WsPeerConfig::default()
                }),
                network_protocol_version: self.config.network_protocol_version.clone(),
                our_identity_key,
                identity_dedup_hook,
                prio_scheme: self.prio_tracker.scheme(),
                messages_of_interest: None,
                ..ConnectConfig::default()
            };

            let addr_clone = addr.clone();
            // Issue #1101: route this real dial through the phonebook's
            // rate limiter too (this is the second real outbound dial path,
            // used by `GossipNode::start()`/`request_connect_outgoing`
            // rather than the periodic `MeshThread`).
            match try_connect_with_phonebook(&addr_clone, &connect_config, &self.phonebook).await {
                Ok(handle) => {
                    self.add_peer(handle, PeerDirection::Outbound, outgoing_filter)
                        .await;
                    tracing::info!(addr = %addr_clone, "outbound connection established");
                }
                Err(e) => {
                    tracing::warn!(
                        addr = %addr_clone,
                        error = %e,
                        "failed to connect to peer"
                    );
                }
            }

            {
                let mut connecting = self.connecting.lock().await;
                connecting.remove(&addr);
            }
        }

        let peers = self.peers.read().await;
        peers
            .values()
            .filter(|e| e.direction == PeerDirection::Outbound)
            .count()
    }

    /// Checks whether an existing outgoing connection should be dropped for
    /// being consistently the slowest, or (failing that) whether the
    /// network looks "stuck" and a clique-resolution disconnect is due.
    ///
    /// Mirrors go's `outgoingConnsCloser.checkExistingConnectionsNeedDisconnecting`
    /// (`network/connPerfMon.go`), wiring #1088's standalone
    /// [`ConnectionPerformanceMonitor`] into a real decision (issue #1101),
    /// gated by the `throttled_outgoing_connection` eligibility flag
    /// assigned at connect time from [`Self::throttled_outgoing_connections`]
    /// (issue #1105). Returns `true` if a peer was disconnected.
    ///
    /// Only a peer marked `throttled_outgoing_connection` is eligible for a
    /// performance-based drop — mirroring go's
    /// `if wsPeer.throttledOutgoingConnection && leastPerformingPeer == nil`
    /// loop exactly: `peer_statistics` is sorted worst-first, and the first
    /// *eligible* entry in that order is picked (which is not necessarily
    /// the single worst peer overall, if a worse-but-ineligible peer sorts
    /// ahead of it). Since only a bounded fraction of outgoing slots are
    /// ever throttle-eligible (half of `gossip_fanout` for a relay, all of
    /// it for a non-relay), the node can never shed *every* outgoing peer
    /// this way — falling back to [`Self::check_network_advance_disconnect`]
    /// when no eligible peer is found.
    fn check_existing_connections_need_disconnecting(&self, target_conn_count: usize) -> bool {
        let outgoing_peers = self.get_peers(&[PeerOption::PeersConnectedOut]);

        if outgoing_peers.len() < target_conn_count {
            // Not yet at target — reset monitoring and fall back to the
            // clique-resolution check (go: `cc.connPerfMonitor.Reset(nil)`).
            self.conn_perf_monitor
                .lock()
                .expect("conn_perf_monitor lock poisoned")
                .reset(&[], now_ns());
            return self.check_network_advance_disconnect(&outgoing_peers, CLIQUE_RESOLVE_INTERVAL);
        }

        let addrs: Vec<String> = outgoing_peers
            .iter()
            .map(|p| p.get_address().to_string())
            .collect();

        let stats = {
            let mut mon = self
                .conn_perf_monitor
                .lock()
                .expect("conn_perf_monitor lock poisoned");
            if !mon.compare_peers(&addrs) {
                // Different set of peers than last cycle — restart monitoring.
                mon.reset(&addrs, now_ns());
            }
            mon.get_peers_statistics()
        };

        let stats = match stats {
            Some(s) => s,
            None => {
                // Performance metrics are not yet ready.
                return self
                    .check_network_advance_disconnect(&outgoing_peers, CLIQUE_RESOLVE_INTERVAL);
            }
        };

        // Issue #1105: only a peer holding a throttled-connection slot is
        // eligible for a performance-based disconnect (go:
        // `wsPeer.throttledOutgoingConnection`).
        let throttled_addrs: HashSet<String> = match self.peers.try_read() {
            Ok(peers) => peers
                .iter()
                .filter(|(_, entry)| {
                    entry.direction == PeerDirection::Outbound
                        && entry.throttled_outgoing_connection
                })
                .map(|(addr, _)| addr.clone())
                .collect(),
            Err(_) => HashSet::new(),
        };

        // `peer_statistics` is sorted descending by delay (worst first);
        // pick the first *eligible* entry in that order, matching go's
        // `if wsPeer.throttledOutgoingConnection && leastPerformingPeer == nil`
        // loop.
        let worst = match stats
            .peer_statistics
            .iter()
            .find(|w| w.peer_delay > 0 && throttled_addrs.contains(&w.peer))
        {
            Some(w) => w,
            None => {
                return self
                    .check_network_advance_disconnect(&outgoing_peers, CLIQUE_RESOLVE_INTERVAL)
            }
        };

        match outgoing_peers
            .iter()
            .find(|p| p.get_address() == worst.peer)
        {
            Some(peer) => {
                tracing::info!(
                    addr = %worst.peer,
                    delay_ns = worst.peer_delay,
                    first_message_pct = (worst.peer_first_message * 100.0) as i32,
                    "network performance monitor: disconnecting slowest outgoing peer"
                );
                self.disconnect(Arc::clone(peer));
                self.conn_perf_monitor
                    .lock()
                    .expect("conn_perf_monitor lock poisoned")
                    .reset(&[], now_ns());
                true
            }
            None => false,
        }
    }

    /// Clique-resolution fallback: if the agreement protocol hasn't
    /// advanced within `clique_resolve_interval`, disconnect a randomly
    /// chosen outgoing peer to try to escape a possible network clique.
    ///
    /// Mirrors go's `outgoingConnsCloser.checkNetworkAdvanceDisconnect`. The
    /// interval is a parameter (production always passes
    /// [`CLIQUE_RESOLVE_INTERVAL`] via
    /// [`Self::check_existing_connections_need_disconnecting`]) purely so
    /// tests can exercise this path without a real 5-minute wait.
    fn check_network_advance_disconnect(
        &self,
        outgoing_peers: &[Arc<dyn Peer>],
        clique_resolve_interval: Duration,
    ) -> bool {
        {
            let adv = self
                .network_advance_monitor
                .lock()
                .expect("network_advance_monitor lock poisoned");
            if adv.last_advanced_within(clique_resolve_interval) {
                return false;
            }
        }

        if outgoing_peers.is_empty() {
            return false;
        }

        // Mirrors go's `numOutgoingPending() > 0` guard — don't disconnect
        // while we're already trying to extend the outgoing set.
        if let Ok(connecting) = self.connecting.try_lock() {
            if !connecting.is_empty() {
                return false;
            }
        }

        let idx = (rand::random::<u64>() % outgoing_peers.len() as u64) as usize;
        let victim = &outgoing_peers[idx];
        tracing::info!(
            addr = %victim.get_address(),
            "clique resolution: disconnecting random outgoing peer (no recent network advance)"
        );
        self.disconnect(Arc::clone(victim));
        self.conn_perf_monitor
            .lock()
            .expect("conn_perf_monitor lock poisoned")
            .reset(&[], now_ns());
        // Mirrors go's `cc.net.OnNetworkAdvance()` at the end of
        // `checkNetworkAdvanceDisconnect` — resets the watchdog clock so a
        // single clique-resolution disconnect doesn't immediately repeat
        // next cycle.
        self.on_network_advance();
        true
    }

    /// Build the axum router for relay mode.
    ///
    /// Includes the gossip WebSocket upgrade endpoint, the health service,
    /// and any routes registered via [`GossipNode::register_http_handler`].
    fn build_relay_router(self: &Arc<Self>) -> Router {
        let gossip_path = "/v1/{genesis_id}/gossip";

        let mut app = Router::new()
            .route(gossip_path, axum::routing::any(gossip_upgrade_handler))
            .with_state(Arc::clone(self));

        // Merge health service.
        app = app.merge(health_router());

        // Merge any externally registered handlers.
        let handlers = {
            let mut guard = self
                .registered_handlers
                .lock()
                .expect("registered_handlers lock poisoned");
            std::mem::take(&mut *guard)
        };
        for (path, handler) in handlers {
            // axum 0.8 rejects `nest("/", ..)`; a root mount is a merge.
            app = if path == "/" || path.is_empty() {
                app.merge(handler)
            } else {
                app.nest(&path, handler)
            };
        }

        // go's `RequestTracker` handles every request before the router does.
        app = app.layer(axum::middleware::from_fn_with_state(
            self.connection_tracker.clone(),
            track_request,
        ));

        // Issue #1088 / go's `EnableRequestLogger`: log every incoming HTTP
        // request (method, URI, status, client, instance name, user agent)
        // when explicitly enabled. Applied last so it wraps the whole
        // router, matching go's placement ("place it at the bottom of the
        // http processing" — `network/requestLogger.go`'s doc comment).
        if self.config.enable_request_logger {
            app = app.layer(axum::middleware::from_fn(
                crate::request_logger::request_logger_middleware,
            ));
        }

        app
    }

    /// Build a [`tokio_rustls::TlsAcceptor`] from the configured cert and
    /// key files, if both are present.
    ///
    /// Returns `None` when TLS is not configured.
    fn build_tls_acceptor(
        &self,
    ) -> Result<Option<tokio_rustls::TlsAcceptor>, Box<dyn std::error::Error + Send + Sync>> {
        let (cert_path, key_path) = match (&self.config.tls_cert_file, &self.config.tls_key_file) {
            (Some(c), Some(k)) => (c.clone(), k.clone()),
            _ => return Ok(None),
        };

        let cert_file = &mut std::io::BufReader::new(std::fs::File::open(&cert_path)?);
        let key_file = &mut std::io::BufReader::new(std::fs::File::open(&key_path)?);

        // `rustls-pemfile` is unmaintained (RUSTSEC-2025-0134); rustls-pki-types'
        // `PemObject` is its upstream replacement.
        use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_reader_iter(cert_file).collect::<Result<_, _>>()?;
        let key = PrivateKeyDer::from_pem_reader(key_file)
            .map_err(|e| format!("no usable private key found in TLS key file: {e}"))?;

        let server_config = tokio_rustls::rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)?;

        Ok(Some(tokio_rustls::TlsAcceptor::from(Arc::new(
            server_config,
        ))))
    }

    /// Start the relay HTTP server (listener + axum).
    ///
    /// Binds a TCP listener to `config.net_address`, wraps it with
    /// [`RejectingLimitListener`] to enforce the connection limit, and
    /// spawns a manual accept loop that serves each connection via hyper.
    /// When `tls_cert_file` and `tls_key_file` are both set, each accepted
    /// connection is wrapped with TLS before being handed to the HTTP layer.
    /// The task is cancelled when `self.cancel` fires.
    async fn start_relay_server(
        self: &Arc<Self>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        use crate::http_server::{
            serve_connection, RequestBody, READ_HEADER_TIMEOUT, READ_TIMEOUT,
        };
        use crate::listener::RejectingLimitListener;
        use crate::read_progress::ProgressIo;
        use tower_service::Service;

        let bind_addr = match &self.config.net_address {
            Some(addr) => addr.clone(),
            None => return Ok(()),
        };

        // NOTE: whether to *bind the listener* depends only on
        // `net_address` being set — matching go's `IsListenServer()`
        // (`NetAddress != ""`), which gates `wsNetwork.go`'s HTTP server
        // startup independent of `ForceRelayMessages`. `relay_messages`
        // (this config's mirror of `ForceRelayMessages`) instead gates
        // *outbound* message forwarding (see `relay()` and the broadcast
        // thread startup below), matching go's
        // `wn.relayMessages = wn.config.IsListenServer() || wn.config.ForceRelayMessages`
        // (`network/wsNetwork.go:601`) — note the `||`, not `&&`: a
        // listening node always forwards, regardless of
        // `ForceRelayMessages`, and `ForceRelayMessages` lets a
        // *non-listening* node forward too. Previously this function also
        // required `relay_messages` to bind at all, which meant a node
        // with a listen address configured but `--relay-messages` unset
        // silently accepted no inbound connections — a real conformance
        // gap (issue #748).
        //
        // Separately, go's `Start()` also skips binding the listener
        // entirely when `IncomingConnectionsLimit == 0`
        // (`wn.relayMessages && wn.config.IncomingConnectionsLimit != 0` —
        // `network/wsNetwork.go:692`, pinned by
        // `TestWebsocketNetworkStartZeroIncomingDoesNotListen`,
        // `network/wsNetwork_test.go:287`): a node configured to accept
        // zero incoming connections doesn't open a listening socket at
        // all, so `Address()` reports not-connected. Mirror that here —
        // this only gates the listener bind, not outbound dialing (see
        // `mesh_connect`/`request_connect_outgoing`, which don't call this
        // function at all) — issue #1155.
        if self.config.incoming_connections_limit == 0 {
            tracing::debug!(
                addr = %bind_addr,
                "incoming_connections_limit is 0; not binding relay listener"
            );
            return Ok(());
        }

        // Build optional TLS acceptor from config.
        let tls_acceptor = self.build_tls_acceptor()?;

        let tcp_listener = tokio::net::TcpListener::bind(&bind_addr).await?;
        let local_addr = tcp_listener.local_addr()?;

        if tls_acceptor.is_some() {
            tracing::info!(
                addr = %local_addr,
                limit = self.config.incoming_connections_limit,
                "relay server listening with TLS (with connection limit)"
            );
        } else {
            tracing::info!(
                addr = %local_addr,
                limit = self.config.incoming_connections_limit,
                "relay server listening (with connection limit)"
            );
        }

        // Store the bound address so `address()` returns it.
        {
            let mut guard = self.listen_addr.lock().expect("listen_addr lock poisoned");
            *guard = Some(local_addr);
        }

        // Wrap the TCP listener with a connection limiter.
        let limit_listener =
            RejectingLimitListener::new(tcp_listener, self.config.incoming_connections_limit);

        let app = self.build_relay_router();
        let mut make_service = app.into_make_service_with_connect_info::<SocketAddr>();
        let cancel = self.cancel.clone();
        let max_message_read_duration = self.config.max_message_read_duration;
        let tracker = self.connection_tracker.clone();

        let server_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => {
                        tracing::debug!("relay server shutting down");
                        break;
                    }
                    result = limit_listener.accept() => {
                        match result {
                            Ok((stream, remote_addr, conn_guard)) => {
                                let connection = match tracker.admit_connection(remote_addr.ip()) {
                                    Admission::Accepted(connection) => connection,
                                    Admission::Blocked => {
                                        let tracker = tracker.clone();
                                        tokio::spawn(async move {
                                            tracker.block(stream).await;
                                            drop(conn_guard);
                                        });
                                        continue;
                                    }
                                    Admission::Closed => continue,
                                };
                                let tracked = TrackedRequest(connection.clone());
                                // The connection counts until its socket is closed, also
                                // after it was upgraded.
                                let stream = GuardedIo::new(stream, (conn_guard, connection));
                                // Create a per-connection service from the MakeService.
                                // Connected<SocketAddr> is implemented for SocketAddr.
                                let svc = match make_service.call(remote_addr).await {
                                    Ok(svc) => svc,
                                    Err(e) => match e {},
                                };

                                // Issue #2612: the connection's frames are followed (plain
                                // or inside TLS) so the websocket read loop can bound a
                                // message that started and stalled; the handle reaches the
                                // upgrade handler through the request extensions.
                                let (read_tap, progress) = crate::read_progress::ProgressTap::new(
                                    max_message_read_duration,
                                    false,
                                );
                                let read_progress = InboundReadProgress(Some(progress));
                                let inner_svc =
                                    hyper_util::service::TowerToHyperService::new(svc);
                                let svc = hyper::service::service_fn(
                                    move |mut req: hyper::Request<RequestBody>| {
                                        req.extensions_mut().insert(read_progress.clone());
                                        req.extensions_mut().insert(tracked.clone());
                                        hyper::service::Service::call(&inner_svc, req)
                                    },
                                );

                                // Spawn a task to serve this connection.
                                let tls = tls_acceptor.clone();
                                tokio::spawn(async move {
                                    let served = if let Some(acceptor) = tls {
                                        // go's `net/http` allows the handshake the time
                                        // of the request headers
                                        let handshake = tokio::time::timeout(
                                            READ_HEADER_TIMEOUT,
                                            acceptor.accept(stream),
                                        );
                                        match handshake.await.unwrap_or_else(|e| Err(e.into())) {
                                            Ok(stream) => {
                                                let io = ProgressIo::with_tap(stream, read_tap);
                                                serve_connection(io, svc, READ_TIMEOUT).await
                                            }
                                            Err(e) => {
                                                tracing::debug!(
                                                    addr = %remote_addr,
                                                    error = %e,
                                                    "TLS handshake failed"
                                                );
                                                Ok(())
                                            }
                                        }
                                    } else {
                                        let io = ProgressIo::with_tap(stream, read_tap);
                                        serve_connection(io, svc, READ_TIMEOUT).await
                                    };
                                    if let Err(e) = served {
                                        tracing::debug!(
                                            addr = %remote_addr,
                                            error = %e,
                                            "connection error"
                                        );
                                    }
                                });
                            }
                            Err(e) => {
                                tracing::error!(error = %e, "accept error");
                                break;
                            }
                        }
                    }
                }
            }
        });

        let mut tasks = self.tasks.lock().await;
        tasks.push(server_task);

        Ok(())
    }

    /// Spawn the peer monitoring background task.
    ///
    /// Periodically checks all peers for closed connections and removes them.
    /// Also drains any pending disconnects that were deferred due to lock
    /// contention in the synchronous `disconnect()` method.
    fn spawn_monitor_task(self: &Arc<Self>) -> JoinHandle<()> {
        let network = Arc::clone(self);
        // Check every 3 minutes, matching Go's connectionActivityMonitorInterval.
        let check_interval = Duration::from_secs(3 * 60);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = network.cancel.cancelled() => {
                        tracing::debug!("peer monitor task shutting down");
                        break;
                    }
                    _ = tokio::time::sleep(check_interval) => {
                        // Drain pending disconnects first.
                        let pending: Vec<String> = {
                            let mut guard = network.pending_disconnects.lock()
                                .expect("pending_disconnects lock poisoned");
                            guard.drain(..).collect()
                        };
                        for addr in &pending {
                            network.remove_peer(addr).await;
                        }

                        // Collect addresses of closed peers.
                        let to_remove: Vec<String> = {
                            let peers = network.peers.read().await;
                            peers
                                .iter()
                                .filter(|(_, entry)| entry.handle.is_closed())
                                .map(|(addr, _)| addr.clone())
                                .collect()
                        };

                        for addr in to_remove {
                            network.remove_peer(&addr).await;
                        }
                    }
                }
            }
        })
    }

    /// Spawn the outgoing-connection-performance disconnect-check task.
    ///
    /// Periodically calls [`Self::check_existing_connections_need_disconnecting`]
    /// on the same cadence as mesh maintenance (`mesh_interval`), mirroring
    /// go's `meshThreadInner` calling `checkExistingConnectionsNeedDisconnecting`
    /// on every mesh cycle (issue #1101).
    fn spawn_disconnect_check_task(self: &Arc<Self>) -> JoinHandle<()> {
        let network = Arc::clone(self);
        let interval = network.config.mesh_interval;
        let target_conn_count = network.config.gossip_fanout;

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = network.cancel.cancelled() => {
                        tracing::debug!("disconnect-check task shutting down");
                        break;
                    }
                    _ = tokio::time::sleep(interval) => {
                        network.check_existing_connections_need_disconnecting(target_conn_count);
                    }
                }
            }
        })
    }

    /// Look up the priority weights of the peers again every minute (go
    /// `prioWeightRefresh`): stake moves while a connection lives.
    fn spawn_prio_weight_refresh_task(&self) -> JoinHandle<()> {
        let tracker = Arc::clone(&self.prio_tracker);
        let cancel = self.cancel.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(PRIO_WEIGHT_REFRESH_TIME) => {
                        let tracker = Arc::clone(&tracker);
                        let refresh = tokio::task::spawn_blocking(move || tracker.refresh_weights());
                        if let Err(error) = refresh.await {
                            tracing::warn!(%error, "refreshing the peer priorities failed");
                        }
                    }
                }
            }
        })
    }
}

/// The open connections to send a broadcast to, with their priority.
fn broadcast_peers(peers: &HashMap<String, PeerEntry>) -> Vec<BroadcastPeer> {
    peers
        .iter()
        .filter(|(_, entry)| !entry.handle.is_closed())
        .map(|(addr, entry)| BroadcastPeer {
            addr: addr.clone(),
            handle: Arc::new(entry.handle.sender()),
            prio_weight: entry.prio.weight(),
        })
        .collect()
}

/// go v5.1.1 `messageHandlerThread`: a filter message is sent as every large
/// broadcast message arrives, except a proposal payload, whose filter message
/// `Relay` sends over the uncompressed data (the payload is compressed on
/// arrival in go; see [`WebsocketNetwork::relay`]). Not restricted to the tags
/// the incoming filter dedups (`AV`/`TX`, go's `dedupSafeTag`).
fn filter_message_on_arrival(tag: &Tag) -> bool {
    *tag != Tag::ProposalPayload && digest_filtered_tag(tag)
}

/// Broadcast a `MsgDigestSkip` notification (a 32-byte digest) to every
/// connected peer except `except`, telling them "I already have this exact
/// message, don't bother re-sending it to me".
///
/// Mirrors go's `msgHandler.sendFilterMessage()` (`network/wsNetwork.go:1326`),
/// which is invoked from `messageHandlerThread` right after a large
/// (`>= messageFilterSize`) message is pulled off the read buffer —
/// `net.Broadcast(ctx, protocol.MsgDigestSkipTag, digest[:], false, msg.Sender)`.
/// Called from the real peer receive-dispatch loops
/// ([`WebsocketNetwork::add_peer`]'s recv task, covering both the inbound
/// accept path and `mesh_connect`'s outbound dial path, and
/// `NetworkConnectFn::try_dial`'s recv task, covering `MeshThread`'s
/// periodic outbound dial) rather than duplicating the peer-iteration
/// logic in each.
async fn send_digest_skip_notification(
    peers: &Arc<RwLock<HashMap<String, PeerEntry>>>,
    digest: [u8; 32],
    except: &str,
) {
    let msg = OutgoingMessage::new(Tag::MsgDigestSkip, digest.to_vec());
    let peers_guard = peers.read().await;
    for (addr, entry) in peers_guard.iter() {
        if addr == except {
            continue;
        }
        if let Err(e) = entry.handle.send(msg.clone()) {
            tracing::debug!(
                addr = %addr,
                error = %e,
                "failed to enqueue MsgDigestSkip notification"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// GossipNode trait implementation
// ---------------------------------------------------------------------------

#[async_trait]
impl GossipNode for WebsocketNetwork {
    fn address(&self) -> (String, bool) {
        let guard = self.listen_addr.lock().expect("listen_addr lock poisoned");
        match *guard {
            Some(addr) => (addr.to_string(), true),
            None => (String::new(), false),
        }
    }

    async fn broadcast(
        &self,
        tag: Tag,
        data: Vec<u8>,
        _wait: bool,
        except: Option<Arc<dyn Peer>>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // TODO: honour `_wait` parameter — see broadcast_inner doc comment
        let except_addr = except.as_ref().map(|p| p.get_address().to_string());
        self.broadcast_inner(tag, data, except_addr.as_deref())
            .await
    }

    async fn relay(
        &self,
        tag: Tag,
        data: Vec<u8>,
        _wait: bool,
        except: Option<Arc<dyn Peer>>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // go v5.1.1 `Relay` (`network/wsNetwork.go`): the filter message of a
        // proposal payload is sent here, over the uncompressed data, because
        // `messageHandlerThread` skips PP on receipt. It is sent even when this
        // node does not relay messages.
        if tag == Tag::ProposalPayload
            && self.config.enable_outgoing_network_message_filtering
            && data.len() >= MESSAGE_FILTER_SIZE
        {
            let except_addr = except.as_ref().map(|p| p.get_address().to_string());
            send_digest_skip_notification(
                &self.peers,
                generate_message_digest(&tag, &data),
                except_addr.as_deref().unwrap_or(""),
            )
            .await;
        }

        if !self.effective_relay_messages() {
            return Ok(());
        }

        // Try to enqueue via the broadcast thread (lock is held briefly,
        // never across an await point).
        let enqueue_result = {
            let guard = self
                .broadcast_thread
                .lock()
                .expect("broadcast_thread lock poisoned");
            if let Some(ref bt) = *guard {
                let exclude = except.as_ref().map(|p| p.get_address().to_string());
                Some(bt.enqueue(tag, data.clone(), exclude))
            } else {
                None
            }
        };

        match enqueue_result {
            Some(result) => {
                result.map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)
            }
            None => {
                // Fallback: direct broadcast (no priority queues).
                let except_addr = except.as_ref().map(|p| p.get_address().to_string());
                self.broadcast_inner(tag, data, except_addr.as_deref())
                    .await
            }
        }
    }

    fn disconnect(&self, peer: Arc<dyn Peer>) {
        let addr = peer.get_address().to_string();
        let peers = self.peers.try_write();
        if let Ok(mut peers) = peers {
            if let Some(entry) = peers.remove(&addr) {
                entry.handle.close();
                release_peer_claims(
                    &self.throttled_outgoing_connections,
                    &self.identity_dedup_hook,
                    &addr,
                    &entry,
                );
                tracing::info!(addr = %addr, "peer disconnected");
            }
        } else {
            // Lock contention — queue for the monitor task to drain.
            let mut pending = self
                .pending_disconnects
                .lock()
                .expect("pending_disconnects lock poisoned");
            pending.push(addr.clone());
            tracing::debug!(addr = %addr, "disconnect deferred to monitor task (lock contention)");
        }
    }

    fn disconnect_peers(&self) {
        if let Ok(mut peers) = self.peers.try_write() {
            for (addr, entry) in peers.drain() {
                entry.handle.close();
                release_peer_claims(
                    &self.throttled_outgoing_connections,
                    &self.identity_dedup_hook,
                    &addr,
                    &entry,
                );
                tracing::debug!(addr = %addr, "peer disconnected (disconnect_peers)");
            }
        } else {
            // Lock contention — queue all current peer addresses for removal.
            if let Ok(peers) = self.peers.try_read() {
                let mut pending = self
                    .pending_disconnects
                    .lock()
                    .expect("pending_disconnects lock poisoned");
                for addr in peers.keys() {
                    pending.push(addr.clone());
                }
                tracing::debug!(
                    count = pending.len(),
                    "disconnect_peers deferred to monitor task (lock contention)"
                );
            }
        }
    }

    /// go `WebsocketNetwork.RequestConnectOutgoing`
    /// (`network/wsNetwork.go:511-527`): one mesh pass, returning once it is
    /// done. go's `meshRequest` has no `replace` (`:1677-1679`), so `replace`
    /// keeps the current connections, as in go (issue #2724).
    async fn request_connect_outgoing(&self, _replace: bool) {
        self.mesh_connect().await;
    }

    async fn mesh_cycle(&self, target_conn_count: usize) -> usize {
        self.mesh_connect_with_target(target_conn_count).await
    }

    fn get_peers(&self, options: &[PeerOption]) -> Vec<Arc<dyn Peer>> {
        let peers = match self.peers.try_read() {
            Ok(p) => p,
            Err(_) => return vec![],
        };

        let mut result: Vec<Arc<dyn Peer>> = Vec::new();

        for option in options {
            match option {
                PeerOption::PeersConnectedOut => {
                    for (addr, entry) in peers.iter() {
                        if entry.direction == PeerDirection::Outbound && !entry.handle.is_closed() {
                            result.push(Arc::new(PeerRef { addr: addr.clone() }));
                        }
                    }
                }
                PeerOption::PeersConnectedIn => {
                    for (addr, entry) in peers.iter() {
                        if entry.direction == PeerDirection::Inbound && !entry.handle.is_closed() {
                            result.push(Arc::new(PeerRef { addr: addr.clone() }));
                        }
                    }
                }
                PeerOption::PeersPhonebookRelays => {
                    let addrs = self.phonebook.get_addresses(usize::MAX, RELAY_ROLE);
                    for addr in addrs {
                        result.push(Arc::new(PeerRef { addr }));
                    }
                }
                PeerOption::PeersPhonebookArchivalNodes => {
                    let addrs = self.phonebook.get_addresses(usize::MAX, ARCHIVAL_ROLE);
                    for addr in addrs {
                        result.push(Arc::new(PeerRef { addr }));
                    }
                }
            }
        }

        result
    }

    async fn start(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        tracing::info!(
            genesis_id = %self.config.genesis_id,
            network_id = %self.config.network_id,
            fanout = self.config.gossip_fanout,
            "WebsocketNetwork starting"
        );

        // Note: mesh and monitor tasks are spawned via `start_arc()` which
        // requires an Arc<Self>.  The GossipNode trait's `start(&self)` does
        // not provide Arc access, so callers that need background tasks should
        // use `start_arc()` instead.  This `start` implementation performs
        // an initial mesh connect only.
        self.mesh_connect().await;

        Ok(())
    }

    async fn stop(&self) {
        tracing::info!("WebsocketNetwork stopping");

        // Cancel all background tasks.
        self.cancel.cancel();

        // Stop the broadcast thread if running.
        {
            let mut guard = self
                .broadcast_thread
                .lock()
                .expect("broadcast_thread lock poisoned");
            if let Some(ref mut _bt) = *guard {
                // Cancel is already signalled above; dropping the
                // BroadcastThread closes its channels so the background
                // task will exit on the next iteration.
            }
            *guard = None;
        }

        // Wait for tasks to finish.
        let mut tasks = self.tasks.lock().await;
        for task in tasks.drain(..) {
            let _ = task.await;
        }

        // Disconnect all peers. `peers_closed` is set under the same lock as the
        // drain, so a peer added afterwards is rejected by `add_peer` instead of
        // being registered with nothing left to close it (go `innerStop`).
        let entries: Vec<(String, PeerEntry)> = {
            let mut peers = self.peers.write().await;
            self.peers_closed.store(true, Ordering::SeqCst);
            peers.drain().collect()
        };

        for (addr, entry) in entries {
            entry.handle.close();
            release_peer_claims(
                &self.throttled_outgoing_connections,
                &self.identity_dedup_hook,
                &addr,
                &entry,
            );
            tracing::debug!(addr = %addr, "peer closed during stop");
        }
    }

    fn register_handlers(&self, dispatch: Vec<TaggedMessageHandler>) {
        self.multiplexer.register_handlers(dispatch);
    }

    fn clear_handlers(&self) {
        self.multiplexer.clear_handlers(&[]);
    }

    fn register_validator_handlers(&self, dispatch: Vec<TaggedMessageValidatorHandler>) {
        self.multiplexer.register_validator_handlers(dispatch);
    }

    fn clear_validator_handlers(&self) {
        self.multiplexer.clear_validator_handlers(&[]);
    }

    fn on_network_advance(&self) {
        // Issue #1101: record the advance on the watchdog that
        // `check_existing_connections_need_disconnecting`'s clique-resolution
        // fallback consults, mirroring go's
        // `outgoingConnsCloser.updateLastAdvance()`.
        self.network_advance_monitor
            .lock()
            .expect("network_advance_monitor lock poisoned")
            .update_last_advance();

        // Forward the notification to the MeshThread if it has been spawned.
        let guard = self.mesh_update_tx.try_lock();
        if let Ok(ref opt_tx) = guard {
            if let Some(tx) = opt_tx.as_ref() {
                let _ = tx.try_send(MeshRequest { done: None });
            }
        }

        // Issue #1156: wake the `wantTXGossip` refresh loop — but only for a
        // node that might actually need to narrow/widen its TX-gossip
        // subscription. Mirrors go's exact gate,
        // `!wn.relayMessages && !wn.config.ForceFetchTransactions`
        // (`network/wsNetwork.go`'s `OnNetworkAdvance`): a relay or a
        // force-fetch node already pinned `wantTXGossip` to "yes" at
        // startup and never re-evaluates it.
        self.request_want_tx_gossip_refresh();
    }

    fn get_genesis_id(&self) -> &str {
        &self.config.genesis_id
    }

    fn register_http_handler(&self, path: &str, handler: Router) {
        let mut guard = self
            .registered_handlers
            .lock()
            .expect("registered_handlers lock poisoned");
        guard.push((path.to_string(), handler));
    }
}

// ---------------------------------------------------------------------------
// ConnectFn / PeerCounter adapters for MeshThread integration
// ---------------------------------------------------------------------------

/// Adapter that implements [`ConnectFn`] by delegating to
/// [`WebsocketNetwork`]'s connection and peer-registration logic.
struct NetworkConnectFn {
    peers: Arc<RwLock<HashMap<String, PeerEntry>>>,
    /// Shared with [`WebsocketNetwork::messages_of_interest`].
    messages_of_interest: Arc<RwLock<Option<HashSet<Tag>>>>,
    multiplexer: Arc<Multiplexer>,
    cancel: CancellationToken,
    tasks: Arc<Mutex<Vec<JoinHandle<()>>>>,
    genesis_id: String,
    broadcast_thread: Arc<std::sync::Mutex<Option<BroadcastThread>>>,
    /// Issue #789: the network's constructed incoming `MessageFilter`,
    /// threaded into every real outbound (mesh-dial) connection's
    /// `WsPeerConfig` so dedup actually runs on the wire — previously
    /// `try_dial` always built `WsPeerConfig::default()`, so this filter
    /// (config-driven since #768) had zero live effect. This one is
    /// legitimately shared network-wide, mirroring go's `wn.incomingMsgFilter`
    /// (see [`WebsocketNetwork`]'s field doc).
    incoming_message_filter: Option<Arc<MessageFilter>>,
    /// Config needed to build a *fresh* outgoing-message filter for each
    /// dial (issue #803): unlike the incoming filter above, go's
    /// `outgoingMsgFilter` is a per-connection instance
    /// (`network/wsPeer.go:213,469`), so this cannot be a single shared
    /// `Arc` — every `try_dial` call must build its own via
    /// [`build_outgoing_message_filter`].
    outgoing_message_filter_enabled: bool,
    outgoing_message_filter_bucket_count: usize,
    outgoing_message_filter_bucket_size: usize,
    /// Issue #1239: whether this node advertises/negotiates vote
    /// compression at all — see
    /// [`WebsocketNetworkConfig::enable_vote_compression`]'s doc comment.
    enable_vote_compression: bool,
    vote_compression_table_size: u32,
    /// Issue #1320: `config.Local.NetworkProtocolVersion` override, threaded
    /// into this dial path's `ConnectConfig` the same way
    /// `enable_vote_compression` is above.
    network_protocol_version: String,
    /// Issue #1101: shared phonebook, threaded into the real dial so it can
    /// go through [`try_connect_with_phonebook`]'s `rate_limited_call`
    /// wrapping — mirroring go's `wn.dialer` (a `limitcaller.Dialer`
    /// wrapping the phonebook's rate limiter) rather than dialing the
    /// socket directly.
    phonebook: Arc<Phonebook>,
    /// Issue #1101: the network's outgoing-connection performance monitor,
    /// fed every `AgreementVote` this dial's peer receives (mirroring go's
    /// `connMonitor` field on outbound `wsPeer`s).
    conn_perf_monitor: Arc<std::sync::Mutex<ConnectionPerformanceMonitor>>,
    /// Issue #1105: the network's shared throttled-outgoing-connection slot
    /// counter (mirrors go's `wn.throttledOutgoingConnections`) — every mesh
    /// dial is an outgoing connection, so `try_dial` reserves a slot for it
    /// on connect and releases it on every removal path below.
    throttled_outgoing_connections: Arc<AtomicI32>,
    /// Shared with [`WebsocketNetwork::peers_closed`].
    peers_closed: Arc<AtomicBool>,
    /// Issue #1425: the network's shared per-wire-tag traffic-counter
    /// instance, threaded into every mesh-dialed peer's `WsPeerConfig` so
    /// mesh-dial traffic is counted alongside directly-dialed and inbound
    /// peers' — matching go's process-global counters.
    network_metrics: Arc<crate::metrics::NetworkTagMetrics>,
    /// Issue #1445: shared with [`WebsocketNetwork::identity_signing_key`] —
    /// see that field's doc comment.
    identity_signing_key: Arc<std::sync::Mutex<Option<SigningKey>>>,
    /// Issue #1445: shared with [`WebsocketNetwork::identity_dedup_hook`].
    identity_dedup_hook: Arc<std::sync::Mutex<Option<Arc<dyn IdentityDedupHook>>>>,
    /// Shared with [`WebsocketNetwork::prio_tracker`].
    prio_tracker: Arc<PrioTracker>,
}

impl ConnectFn for NetworkConnectFn {
    fn try_dial(&self, addr: String) -> Pin<Box<dyn Future<Output = bool> + Send + 'static>> {
        let peers = Arc::clone(&self.peers);
        let messages_of_interest = Arc::clone(&self.messages_of_interest);
        let multiplexer = Arc::clone(&self.multiplexer);
        let cancel = self.cancel.clone();
        let tasks = Arc::clone(&self.tasks);
        let genesis_id = self.genesis_id.clone();
        let broadcast_thread = Arc::clone(&self.broadcast_thread);
        let incoming_message_filter = self.incoming_message_filter.clone();
        let phonebook = Arc::clone(&self.phonebook);
        let conn_perf_monitor = Arc::clone(&self.conn_perf_monitor);
        let throttled_outgoing_connections = Arc::clone(&self.throttled_outgoing_connections);
        let peers_closed = Arc::clone(&self.peers_closed);
        let recv_identity_hook_slot = Arc::clone(&self.identity_dedup_hook);
        let prio_tracker = Arc::clone(&self.prio_tracker);
        let enable_vote_compression = self.enable_vote_compression;
        let vote_compression_table_size = self.vote_compression_table_size;
        let network_protocol_version = self.network_protocol_version.clone();
        let network_metrics = Arc::clone(&self.network_metrics);
        let our_identity_key = self
            .identity_signing_key
            .lock()
            .expect("identity_signing_key mutex poisoned")
            .clone();
        let identity_dedup_hook = self
            .identity_dedup_hook
            .lock()
            .expect("identity_dedup_hook mutex poisoned")
            .clone();
        // Issue #803: build a fresh outgoing filter for *this* connection —
        // never reuse an instance across dials, or one peer's
        // `MsgDigestSkip` would suppress sends to a different peer.
        let outgoing_message_filter = build_outgoing_message_filter(
            self.outgoing_message_filter_enabled,
            self.outgoing_message_filter_bucket_count,
            self.outgoing_message_filter_bucket_size,
        );

        Box::pin(async move {
            use crate::ws_peer::WsPeerConfig;

            let recv_outgoing_message_filter = outgoing_message_filter.clone();
            let connect_config = ConnectConfig {
                genesis_id,
                our_features: crate::peer_features::advertise_vote_compression(
                    enable_vote_compression,
                    vote_compression_table_size,
                ),
                peer_config: Some(WsPeerConfig {
                    request_timeout: Some(Duration::from_secs(5)),
                    incoming_filter: incoming_message_filter,
                    outgoing_filter: outgoing_message_filter.clone(),
                    network_metrics: Some(network_metrics.clone()),
                    ..WsPeerConfig::default()
                }),
                network_protocol_version: network_protocol_version.clone(),
                our_identity_key,
                identity_dedup_hook,
                prio_scheme: prio_tracker.scheme(),
                messages_of_interest: None,
                ..ConnectConfig::default()
            };

            // Issue #1101: route the real dial through the phonebook's rate
            // limiter, mirroring go's `wn.dialer` (`limitcaller.Dialer`).
            match try_connect_with_phonebook(&addr, &connect_config, &phonebook).await {
                Ok(mut handle) => {
                    let peer_addr = handle.remote_addr().to_string();
                    let incoming_rx = handle.take_incoming();
                    let respond_to: Arc<dyn crate::gossip_node::UnicastPeer> =
                        Arc::new(handle.unicast_ref());

                    // Store the peer entry.
                    {
                        let mut guard = peers.write().await;
                        // go v5.1.1 `addPeer`: nothing is registered once the
                        // network stopped, and the slot is claimed with the
                        // registration.
                        if peers_closed.load(Ordering::SeqCst) {
                            drop(guard);
                            handle.close();
                            release_identity_claim(&recv_identity_hook_slot, &peer_addr, &handle);
                            return false;
                        }
                        // Issue #1105: this dial path is always outbound, so
                        // it's always eligible to reserve a throttled slot.
                        let throttled_outgoing_connection =
                            reserve_throttled_slot(&throttled_outgoing_connections);
                        guard.insert(
                            peer_addr.clone(),
                            PeerEntry {
                                handle,
                                direction: PeerDirection::Outbound,
                                outgoing_filter: outgoing_message_filter,
                                throttled_outgoing_connection,
                                // a server is not challenged
                                prio: prio_tracker.register(Arc::new(PeerPrio::new(String::new()))),
                            },
                        );
                        if let (Some(tags), Some(entry)) = (
                            messages_of_interest.read().await.as_ref(),
                            guard.get(&peer_addr),
                        ) {
                            send_messages_of_interest(&entry.handle, tags);
                        }
                    }

                    tracing::info!(addr = %peer_addr, "outbound connection established (mesh)");

                    // Spawn receive/dispatch loop — must relay Broadcast
                    // messages through the BroadcastThread so gossip from
                    // outbound peers reaches inbound peers (e.g. go-relay →
                    // rust-relay → go-nonrelay).
                    if let Some(mut rx) = incoming_rx {
                        let recv_multiplexer = Arc::clone(&multiplexer);
                        let recv_cancel = cancel.clone();
                        let recv_peers = Arc::clone(&peers);
                        let recv_addr = peer_addr;
                        let recv_throttled_outgoing_connections =
                            Arc::clone(&throttled_outgoing_connections);
                        let recv_identity_hook = Arc::clone(&recv_identity_hook_slot);
                        let broadcast_handle: Option<BroadcastHandle> = {
                            let guard = broadcast_thread
                                .lock()
                                .expect("broadcast_thread lock poisoned");
                            guard.as_ref().map(|bt| bt.handle())
                        };

                        let recv_task = tokio::spawn(async move {
                            loop {
                                tokio::select! {
                                _ = recv_cancel.cancelled() => {
                                    tracing::debug!(addr = %recv_addr, "receive loop cancelled");
                                    break;
                                }
                                msg = rx.recv() => {
                                    match msg {
                                        Some(incoming) => {
                                            let incoming =
                                                incoming.with_respond_to(respond_to.clone());
                                            let tag = incoming.tag;
                                            // Issue #1101: this dial path is always
                                            // outbound, so feed every message to the
                                            // performance monitor unconditionally
                                            // (mirrors go's `connMonitor` on outbound
                                            // `wsPeer`s).
                                            conn_perf_monitor
                                                .lock()
                                                .expect("conn_perf_monitor lock poisoned")
                                                .notify(&incoming);
                                            let request_data = incoming.data.clone();
                                            let relay_data = if broadcast_handle.is_some() {
                                                Some((request_data.clone(), incoming.sender.clone()))
                                            } else {
                                                None
                                            };
                                            // Issue #798: broadcast a
                                            // MsgDigestSkip to every other
                                            // connected peer before
                                            // dispatching — see the
                                            // matching comment in
                                            // `add_peer`'s recv task.
                                            if recv_outgoing_message_filter.is_some()
                                                && filter_message_on_arrival(&tag)
                                                && request_data.len() >= MESSAGE_FILTER_SIZE
                                            {
                                                let digest = generate_message_digest(
                                                    &tag,
                                                    &request_data,
                                                );
                                                send_digest_skip_notification(
                                                    &recv_peers,
                                                    digest,
                                                    &recv_addr,
                                                )
                                                .await;
                                            }
                                            let out = recv_multiplexer.handle(incoming).await;
                                            match out.action {
                                                ForwardingPolicy::Broadcast => {
                                                    if let (Some(ref bh), Some((data, sender))) =
                                                        (&broadcast_handle, relay_data)
                                                    {
                                                        if let Err(e) = bh.enqueue(tag, data, Some(sender)) {
                                                            tracing::debug!(
                                                                error = %e,
                                                                "failed to enqueue relay message (mesh)"
                                                            );
                                                        }
                                                    }
                                                }
                                                ForwardingPolicy::Disconnect => {
                                                    tracing::info!(addr = %recv_addr, "handler requested disconnect (mesh)");
                                                    let mut guard = recv_peers.write().await;
                                                    if let Some(entry) = guard.remove(&recv_addr) {
                                                        entry.handle.close();
                                                        release_peer_claims(
                                                            &recv_throttled_outgoing_connections,
                                                            &recv_identity_hook,
                                                            &recv_addr,
                                                            &entry,
                                                        );
                                                    }
                                                    break;
                                                }
                                                _ => {}
                                            }
                                        }
                                        None => {
                                            tracing::info!(addr = %recv_addr, "peer incoming channel closed, removing");
                                            let mut guard = recv_peers.write().await;
                                            if let Some(entry) = guard.remove(&recv_addr) {
                                                entry.handle.close();
                                                release_peer_claims(
                                                    &recv_throttled_outgoing_connections,
                                                    &recv_identity_hook,
                                                    &recv_addr,
                                                    &entry,
                                                );
                                            }
                                            break;
                                        }
                                    }
                                }
                                                           }
                            }
                        });

                        let mut task_guard = tasks.lock().await;
                        task_guard.push(recv_task);
                    }

                    true
                }
                Err(e) => {
                    tracing::warn!(addr = %addr, error = %e, "failed to connect to peer (mesh)");
                    false
                }
            }
        })
    }
}

/// Adapter that implements [`PeerCounter`] by reading from the shared peer
/// registry.
struct NetworkPeerCounter {
    peers: Arc<RwLock<HashMap<String, PeerEntry>>>,
}

impl PeerCounter for NetworkPeerCounter {
    fn outgoing_peer_info(&self) -> (usize, HashSet<String>) {
        // Use try_read to avoid blocking the mesh thread.
        match self.peers.try_read() {
            Ok(peers) => {
                let mut count = 0;
                let mut addrs = HashSet::new();
                for (addr, entry) in peers.iter() {
                    if entry.direction == PeerDirection::Outbound && !entry.handle.is_closed() {
                        count += 1;
                        addrs.insert(addr.clone());
                    }
                }
                (count, addrs)
            }
            Err(_) => (0, HashSet::new()),
        }
    }
}

impl WebsocketNetwork {
    /// Start the network with background tasks.
    ///
    /// This is the preferred way to start the network when you have an
    /// `Arc<WebsocketNetwork>`.  Unlike the [`GossipNode::start`] trait method,
    /// this spawns the [`MeshThread`] (with backoff and deduplication) and
    /// a peer monitoring task.
    pub async fn start_arc(
        self: &Arc<Self>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        tracing::info!(
            genesis_id = %self.config.genesis_id,
            network_id = %self.config.network_id,
            fanout = self.config.gossip_fanout,
            "WebsocketNetwork starting (with background tasks)"
        );

        // Create mesh update channel.
        let (mesh_tx, mesh_rx) = mpsc::channel::<MeshRequest>(8);
        {
            let mut guard = self.mesh_update_tx.lock().await;
            *guard = Some(mesh_tx);
        }

        // Issue #1156: create the `wantTXGossip` refresh channel and spawn
        // its consumer loop, unconditionally — mirrors go's `Start()`
        // (`wn.messagesOfInterestRefresh = make(chan struct{}, 2)` +
        // `go wn.postMessagesOfInterestThread()`, `network/wsNetwork.go`),
        // which always launches the goroutine regardless of relay/force-fetch
        // config; `on_network_advance`'s gate is what makes it a no-op for
        // those roles, not skipping the spawn itself.
        let (moi_tx, mut moi_rx) = mpsc::channel::<()>(2);
        {
            let mut guard = self.messages_of_interest_refresh_tx.lock().await;
            *guard = Some(moi_tx);
        }
        let moi_task = {
            let network = Arc::clone(self);
            let cancel = self.cancel.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        received = moi_rx.recv() => {
                            match received {
                                Some(()) => network.refresh_want_tx_gossip().await,
                                None => break,
                            }
                        }
                    }
                }
            })
        };
        {
            let mut tasks = self.tasks.lock().await;
            tasks.push(moi_task);
        }

        // Build ConnectFn and PeerCounter adapters.
        let connect_fn = NetworkConnectFn {
            peers: Arc::clone(&self.peers),
            messages_of_interest: Arc::clone(&self.messages_of_interest),
            multiplexer: Arc::clone(&self.multiplexer),
            cancel: self.cancel.clone(),
            tasks: Arc::new(Mutex::new(Vec::new())),
            genesis_id: self.config.genesis_id.clone(),
            broadcast_thread: Arc::clone(&self.broadcast_thread),
            incoming_message_filter: self.incoming_message_filter.clone(),
            outgoing_message_filter_enabled: self.config.enable_outgoing_network_message_filtering,
            outgoing_message_filter_bucket_count: self.config.outgoing_message_filter_bucket_count,
            outgoing_message_filter_bucket_size: self.config.outgoing_message_filter_bucket_size,
            enable_vote_compression: self.config.enable_vote_compression,
            vote_compression_table_size: self.config.vote_compression_table_size,
            network_protocol_version: self.config.network_protocol_version.clone(),
            phonebook: Arc::clone(&self.phonebook),
            conn_perf_monitor: Arc::clone(&self.conn_perf_monitor),
            throttled_outgoing_connections: Arc::clone(&self.throttled_outgoing_connections),
            peers_closed: Arc::clone(&self.peers_closed),
            network_metrics: Arc::clone(&self.network_metrics),
            // Issue #1445: share the live cells (not a snapshot) so a
            // `set_identity` call after `start_arc()` still takes effect on
            // this dial path.
            identity_signing_key: Arc::clone(&self.identity_signing_key),
            identity_dedup_hook: Arc::clone(&self.identity_dedup_hook),
            prio_tracker: Arc::clone(&self.prio_tracker),
        };

        let peer_counter = NetworkPeerCounter {
            peers: Arc::clone(&self.peers),
        };

        // Spawn the MeshThread.
        let mesh_thread = MeshThread::new(
            self.config.gossip_fanout,
            self.config.mesh_interval,
            self.cancel.clone(),
            mesh_rx,
            Arc::clone(&self.phonebook),
            connect_fn,
            peer_counter,
        );
        let mesh_task = tokio::spawn(mesh_thread.run());

        // Spawn the monitor task.
        let monitor_task = self.spawn_monitor_task();
        let disconnect_check_task = self.spawn_disconnect_check_task();
        let prio_refresh_task = self.spawn_prio_weight_refresh_task();

        {
            let mut tasks = self.tasks.lock().await;
            tasks.push(mesh_task);
            tasks.push(monitor_task);
            tasks.push(disconnect_check_task);
            tasks.push(prio_refresh_task);
        }

        // Start the broadcast thread if relay mode is active.
        if self.effective_relay_messages() {
            let peers_ref = Arc::clone(&self.peers);
            let peers_fn = move || {
                // Use try_read to avoid blocking the broadcast thread.
                match peers_ref.try_read() {
                    Ok(peers) => broadcast_peers(&peers),
                    Err(_) => Vec::new(),
                }
            };

            let bt = BroadcastThread::start(
                peers_fn,
                self.config.broadcast_connections_limit,
                self.cancel.clone(),
            );

            {
                let mut guard = self
                    .broadcast_thread
                    .lock()
                    .expect("broadcast_thread lock poisoned");
                *guard = Some(bt);
            }

            tracing::info!(
                limit = self.config.broadcast_connections_limit,
                "broadcast thread started (relay mode)"
            );
        }

        // Start the relay server if configured.
        self.start_relay_server().await?;

        // Perform initial mesh connect (immediate, before the first MeshThread
        // timer fires).
        self.mesh_connect().await;

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// PeerRef — lightweight Peer implementation for get_peers results
// ---------------------------------------------------------------------------

/// A lightweight [`Peer`] reference returned by [`WebsocketNetwork::get_peers`].
///
/// This carries only the address string and is used to satisfy the `Peer` trait
/// without requiring a full `PeerHandle`.
struct PeerRef {
    addr: String,
}

impl Peer for PeerRef {
    fn get_address(&self) -> &str {
        &self.addr
    }

    fn get_connection_latency(&self) -> Duration {
        Duration::ZERO
    }

    fn routing_addr(&self) -> &[u8] {
        &[]
    }
}

// ---------------------------------------------------------------------------
// Shared state for the axum gossip handler
// ---------------------------------------------------------------------------

/// Axum handler state, aliased for readability.
type NetworkState = Arc<WebsocketNetwork>;

// ---------------------------------------------------------------------------
// Incoming connection validation
// ---------------------------------------------------------------------------

/// Validation result for an incoming gossip connection.
enum ValidationResult {
    /// Validation passed, with the negotiated protocol version.
    Ok {
        matched_version: String,
        pending: PendingConnection,
    },
    /// Validation failed — return this response to the client.
    Rejected(axum::response::Response),
}

/// The connection that a request came over, put in the request extensions by the
/// accept loop.
#[derive(Clone)]
struct TrackedRequest(Arc<TrackedConnection>);

/// The host that a request counts for (go `TrackerRequest.remoteHost`), put in
/// the request extensions by [`track_request`].
#[derive(Clone, Copy)]
struct RemoteHost(std::net::IpAddr);

/// Apply the request limits of [`ConnectionTracker`].
async fn track_request(
    State(tracker): State<Arc<ConnectionTracker>>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    mut request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let connection = request.extensions_mut().remove::<TrackedRequest>();
    let admitted = tracker.admit_request(
        connection.as_ref().map(|c| &*c.0),
        remote_addr.ip(),
        request.uri().path(),
        request.headers(),
    );
    match admitted {
        Ok(host) => {
            request.extensions_mut().insert(RemoteHost(host));
            next.run(request).await
        }
        Err(refused) => refused.into_response(),
    }
}

/// Validate an incoming gossip WebSocket connection with the checks of go's
/// `WebsocketNetwork.ServeHTTP` in its order: the connection limits, the
/// protocol version, the genesis ID, and the random ID that tells a connection
/// to itself.
async fn validate_incoming_connection(
    network: &WebsocketNetwork,
    genesis_id_from_path: &str,
    headers: &HeaderMap,
    tracking_ip: std::net::IpAddr,
) -> ValidationResult {
    let reject =
        |status, message: String| ValidationResult::Rejected((status, message).into_response());

    if !network.config.enable_gossip_service {
        return ValidationResult::Rejected(StatusCode::NOT_FOUND.into_response());
    }

    let pending = match network
        .reserve_incoming_connection(tracking_ip.to_string())
        .await
    {
        Ok(pending) => pending,
        Err(limit) => {
            tracing::warn!(ip = %tracking_ip, ?limit, "incoming connection: limit reached");
            return ValidationResult::Rejected(StatusCode::SERVICE_UNAVAILABLE.into_response());
        }
    };

    // Honors `NetworkProtocolVersion`'s override (issue #1320): a non-empty
    // override pins matching to exactly that one version instead of the full
    // built-in list.
    let our_versions = effective_protocol_versions(&network.config.network_protocol_version);
    let matched_version = match check_protocol_version_match(headers, &our_versions) {
        VersionMatch::Matched(v) => v,
        VersionMatch::NoMatch { other_version } => {
            tracing::info!(
                remote_version = %other_version,
                "incoming connection: protocol version mismatch"
            );
            return reject(
                StatusCode::PRECONDITION_FAILED,
                format!(
                    "unsupported protocol version (server supports [{}])",
                    our_versions.join(" ")
                ),
            );
        }
    };

    if genesis_id_from_path != network.config.genesis_id {
        tracing::warn!(
            expected = %network.config.genesis_id,
            got = %genesis_id_from_path,
            "incoming connection: genesis ID mismatch"
        );
        return reject(
            StatusCode::PRECONDITION_FAILED,
            "mismatching genesis ID".into(),
        );
    }

    let other_random = headers
        .get(HeaderName::from_static("x-algorand-noderandom"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if other_random.is_empty() {
        tracing::warn!("incoming connection: missing NodeRandom header");
        return reject(
            StatusCode::PRECONDITION_FAILED,
            "Request was missing a X-Algorand-NodeRandom header".into(),
        );
    }
    if other_random == network.node_random {
        tracing::debug!("incoming connection: self-loop detected");
        return reject(
            StatusCode::LOOP_DETECTED,
            format!("Request included matching X-Algorand-NodeRandom={other_random} header"),
        );
    }

    ValidationResult::Ok {
        matched_version,
        pending,
    }
}

/// Resolves the effective peer address used as an accepted inbound peer's
/// `rootURL` (the key it is stored/re-dialed under), mirroring go's
/// `TrackerRequest.remoteAddress()` (`network/requestTracker.go:94-115`):
/// prefer the peer-reported public address from the `X-Algorand-Location`
/// header only if its hostname matches the (possibly proxy-derived)
/// `tracking_ip`; otherwise fall back to the raw socket address (or the
/// tracking host itself, when it disagrees with the socket address —
/// signalling it came from a trusted proxy). Issue #1421.
fn resolve_incoming_peer_address(
    remote_addr: SocketAddr,
    tracking_ip: std::net::IpAddr,
    headers: &HeaderMap,
) -> String {
    let other_public_addr = headers
        .get(HeaderName::from_static("x-algorand-location"))
        .and_then(|v| v.to_str().ok());
    crate::request_tracker::remote_address(
        &remote_addr.to_string(),
        &tracking_ip.to_string(),
        other_public_addr,
    )
}

// ---------------------------------------------------------------------------
// Gossip WebSocket upgrade handler (axum)
// ---------------------------------------------------------------------------

/// The handle on an accepted connection's frame follower, put in the request
/// extensions by the accept loop (#2612).
#[derive(Clone)]
struct InboundReadProgress(Option<crate::read_progress::ReadProgress>);

/// Axum handler for `GET /v1/:genesis_id/gossip`.
///
/// Validates the incoming connection, then upgrades to WebSocket.  On
/// successful upgrade, creates an inbound `WsPeer` and registers it in
/// the peer registry.
///
/// Mirrors Go's `WebsocketNetwork.ServeHTTP`.
async fn gossip_upgrade_handler(
    State(network): State<NetworkState>,
    Path(genesis_id): Path<String>,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
    ConnectInfo(remote_addr): ConnectInfo<SocketAddr>,
    axum::Extension(RemoteHost(tracking_ip)): axum::Extension<RemoteHost>,
    read_progress: Option<axum::Extension<InboundReadProgress>>,
    headers: HeaderMap,
) -> axum::response::Response {
    let read_progress = read_progress.and_then(|axum::Extension(p)| p.0);

    // Validate the incoming connection.
    let (matched_version, pending) =
        match validate_incoming_connection(&network, &genesis_id, &headers, tracking_ip).await {
            ValidationResult::Ok {
                matched_version,
                pending,
            } => (matched_version, pending),
            ValidationResult::Rejected(response) => return response,
        };
    let ws = match ws {
        Ok(ws) => ws,
        // As go's websocket upgrader replies to a request that is not one.
        Err(rejection) => {
            let status = match rejection {
                WebSocketUpgradeRejection::MethodNotGet(_) => StatusCode::METHOD_NOT_ALLOWED,
                _ => StatusCode::BAD_REQUEST,
            };
            let reason = status.canonical_reason().unwrap_or_default();
            return (
                status,
                [("sec-websocket-version", "13")],
                format!("{reason}\n"),
            )
                .into_response();
        }
    };

    // Resolve the effective peer address used as this peer's rootURL — see
    // `resolve_incoming_peer_address`'s doc comment (issue #1421).
    let resolved_addr = resolve_incoming_peer_address(remote_addr, tracking_ip, &headers);

    // Build response headers (matching Go's setHeaders for server responses).
    let mut response_headers = HeaderMap::new();
    response_headers.insert(
        HeaderName::from_static("x-algorand-version"),
        matched_version.parse().expect("valid header value"),
    );
    for v in effective_protocol_versions(&network.config.network_protocol_version) {
        response_headers.append(
            HeaderName::from_static("x-algorand-accept-version"),
            v.parse().expect("valid header value"),
        );
    }
    response_headers.insert(
        HeaderName::from_static("x-algorand-genesis"),
        network
            .config
            .genesis_id
            .parse()
            .expect("valid header value"),
    );
    response_headers.insert(
        HeaderName::from_static("x-algorand-noderandom"),
        network.node_random.parse().expect("valid header value"),
    );

    // go: the challenge is sent only by a node that has a priority scheme.
    let prio_challenge = match network.prio_tracker.scheme() {
        Some(scheme) => {
            let challenge = scheme.new_prio_challenge();
            response_headers.insert(
                HeaderName::from_static(PRIORITY_CHALLENGE_HEADER),
                challenge.parse().expect("valid header value"),
            );
            challenge
        }
        None => String::new(),
    };

    // vpack vote compression negotiation (issue #817's inbound-path wiring).
    //
    // Mirrors go-algorand's server-side flow (`network/wsNetwork.go`
    // `ServeHTTP`): decode the client's request `X-Algorand-Peer-Features`
    // header against the just-matched protocol version, and always send
    // back our own full advertised feature set on the response header
    // (`setHeaders(responseHeader, matchingVersion, wn)`), regardless of
    // what the client sent.
    //
    let our_features = crate::peer_features::advertise_vote_compression(
        network.config.enable_vote_compression,
        network.config.vote_compression_table_size,
    );
    let client_features_header = headers
        .get(HeaderName::from_static("x-algorand-peer-features"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let client_features =
        crate::peer_features::decode_peer_features(&matched_version, client_features_header);
    let negotiated_features = our_features.negotiate(client_features);
    tracing::debug!(
        addr = %remote_addr,
        features_raw = %client_features_header,
        features_client = ?client_features,
        features_negotiated = ?negotiated_features,
        "inbound: negotiated peer features"
    );
    response_headers.insert(
        HeaderName::from_static("x-algorand-peer-features"),
        crate::peer_features::encode_peer_features(&our_features)
            .parse()
            .expect("valid header value"),
    );

    // Identity challenge/response (issue #1445, message 1/2 of go's
    // netidentity exchange — `network/netidentity.go`). Only runs when this
    // node has a signing key configured (via `set_identity`, e.g. the
    // `Hybrid`-mode wiring in `dual_gossip_node.rs`) *and* the client sent a
    // signed `X-Algorand-IdentityChallenge` header — otherwise identity
    // exchange is skipped entirely, exactly like a client with no identity
    // key (`client_without_identity_key_connects_without_error`). Message 3
    // (verifying the client actually holds the claimed key) is handled
    // asynchronously by the inbound read loop once the connection is
    // upgraded — see `PeerHandle::new_inbound`'s doc comment.
    let identity_pending = network
        .identity_signing_key
        .lock()
        .expect("identity_signing_key mutex poisoned")
        .clone()
        .and_then(|signing_key| {
            let challenge_header = headers
                .get(HeaderName::from_static("x-algorand-identitychallenge"))
                .and_then(|v| v.to_str().ok())?;
            let our_addresses = network.own_addresses();
            let our_addresses_refs: Vec<&str> =
                our_addresses.iter().map(String::as_str).collect();
            match verify_challenge_and_respond(challenge_header, &signing_key, &our_addresses_refs)
            {
                Ok((response_signed, response_challenge, peer_public_key)) => {
                    // Same header name as the request side
                    // (`x-algorand-identitychallenge`) — request and
                    // response headers are different namespaces, so go
                    // reuses one constant for both directions (see
                    // `connect.rs::extract_and_verify_identity`, the
                    // existing, already-tested outbound counterpart of
                    // this lookup).
                    response_headers.insert(
                        HeaderName::from_static("x-algorand-identitychallenge"),
                        attach_response_header(&response_signed)
                            .parse()
                            .expect("valid header value"),
                    );
                    let dedup_hook = network
                        .identity_dedup_hook
                        .lock()
                        .expect("identity_dedup_hook mutex poisoned")
                        .clone();
                    Some(InboundIdentityPending {
                        expected_challenge: response_challenge,
                        peer_public_key,
                        dedup_hook,
                    })
                }
                Err(e) => {
                    tracing::debug!(
                        addr = %remote_addr,
                        error = %e,
                        "inbound: identity challenge present but not verified; skipping identity exchange"
                    );
                    None
                }
            }
        });

    // Perform the WebSocket upgrade and attach the response headers
    // to the 101 Switching Protocols response.
    let network_clone = Arc::clone(&network);
    let version_clone = matched_version;
    let addr_str = resolved_addr;

    // Bound the accepted WebSocket connection's message/frame size to the
    // largest legitimate per-tag limit (`Tag::max_message_size()`'s max,
    // currently 6MiB for `VoteBundle`/`TopicMsgResp`, i.e.
    // `tag::MAX_MESSAGE_LENGTH`) rather than relying on axum/tungstenite's
    // own much larger default. Without this, an oversized message is
    // fully buffered by the WS library before `framing::decode_frame`'s
    // per-tag check ever runs (issue #1102) — the memory for it is
    // already spent by the time the application-level check rejects it.
    // Go's `wsPeer.go` readLoop enforces the equivalent bound
    // incrementally via `LimitedReaderSlurper`.
    // The request is validated and everything the peer may send before our 101
    // response has been read: from here the bytes on this connection are
    // websocket frames (#2612). A client that pipelines frames behind its upgrade
    // request, against the protocol, misaligns only its own tracking.
    if let Some(progress) = &read_progress {
        progress.arm();
    }

    let ws = ws
        .max_message_size(crate::tag::MAX_MESSAGE_LENGTH)
        .max_frame_size(crate::tag::MAX_MESSAGE_LENGTH);

    let mut response = ws
        .on_upgrade(move |socket| {
            handle_gossip_websocket(
                network_clone,
                socket,
                addr_str,
                version_clone,
                pending,
                negotiated_features,
                // Issue #1453: `tracking_ip` is go's `TrackerRequest.remoteHost`
                // — the value `makePeerCore` passes as `originAddress` for
                // incoming connections (`network/wsNetwork.go:1171`). It is
                // deliberately *not* `addr_str`/`resolved_addr`, which also
                // folds in the (untrusted) `X-Algorand-Location` header value
                // per `resolve_incoming_peer_address`'s doc comment above.
                Some(tracking_ip.to_string()),
                identity_pending,
                read_progress,
                prio_challenge,
            )
        })
        .into_response();

    // Inject the Algorand handshake headers into the 101 response.
    let headers_mut = response.headers_mut();
    for (key, value) in response_headers.iter() {
        headers_mut.insert(key, value.clone());
    }

    response
}

/// Post-upgrade WebSocket handler.
///
/// Creates an inbound [`PeerHandle`] via [`PeerHandle::new_inbound`],
/// registers it in the network peer map (so broadcasts/relays reach
/// inbound peers). On disconnect, the peer is removed from the peer map.
#[allow(clippy::too_many_arguments)]
async fn handle_gossip_websocket(
    network: Arc<WebsocketNetwork>,
    socket: WebSocket,
    remote_addr: String,
    version: String,
    mut pending: PendingConnection,
    features: crate::peer_features::PeerFeatureFlags,
    // Issue #1453: this connection's claimed origin address, threaded into
    // `PeerHandle::new_inbound`'s `RoutingAddr()` normalization — see
    // `resolve_incoming_peer_address`'s caller for what this is.
    origin_address: Option<String>,
    // Issue #1445: message 1/2 result, if identity exchange started — see
    // `gossip_upgrade_handler`'s doc comment on this variable.
    identity_pending: Option<InboundIdentityPending>,
    // Issue #2612: follows the frames read from this connection.
    read_progress: Option<crate::read_progress::ReadProgress>,
    // The priority challenge in our handshake response, empty for none.
    prio_challenge: String,
) {
    tracing::info!(
        addr = %remote_addr,
        version = %version,
        "inbound WebSocket connection accepted"
    );

    // Create a proper inbound PeerHandle that wraps the axum WebSocket
    // with read/write loops, so this peer is visible to broadcasts.
    //
    // Issue #789: thread the network's constructed incoming/outgoing
    // MessageFilters into the real inbound connection, matching the
    // outbound-dial path's `WsPeerConfig`. Without this, `WebsocketNetwork`
    // constructs the filters (config-driven since #768) but no accepted
    // connection ever consulted them, so gossip dedup had zero effect.
    //
    // Issue #803: `new_outgoing_message_filter()` builds a *fresh* filter
    // for this one connection — it must never be the same instance handed
    // to any other accepted or dialed peer, or one peer's `MsgDigestSkip`
    // would wrongly suppress sends to a completely different peer.
    let outgoing_filter = network.new_outgoing_message_filter();
    let handle = PeerHandle::new_inbound(
        socket,
        remote_addr.clone(),
        version,
        network.cancel.child_token(),
        network.incoming_message_filter().cloned(),
        outgoing_filter.clone(),
        features,
        // Issue #1425: share this network's single traffic-counter
        // instance so inbound peers' traffic is counted alongside
        // outbound peers', matching go's process-global counters.
        Some(network.network_metrics().clone()),
        // Issue #1453: this connection's claimed origin address, for
        // `RoutingAddr()` normalization.
        origin_address,
        identity_pending,
        read_progress,
    );

    // Register the inbound peer in the peer map via add_peer, which
    // also spawns the receive/dispatch loop for multiplexer integration.
    if !network
        .add_challenged_peer(
            handle,
            PeerDirection::Inbound,
            outgoing_filter,
            prio_challenge,
        )
        .await
    {
        return;
    }
    pending.registered = true;

    // Wait for the peer to disconnect (watch for removal from the peer map
    // or cancellation).
    let cancel = network.cancel.clone();
    let cleanup_network = Arc::clone(&network);
    let cleanup_addr = remote_addr;
    tokio::spawn(async move {
        // Poll until the peer is removed or the network shuts down.
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_secs(5)) => {
                    let peers = cleanup_network.peers.read().await;
                    if !peers.contains_key(&cleanup_addr) {
                        break;
                    }
                    // Check if the peer's handle has been closed.
                    if let Some(entry) = peers.get(&cleanup_addr) {
                        if entry.handle.is_closed() {
                            drop(peers);
                            cleanup_network.remove_peer(&cleanup_addr).await;
                            break;
                        }
                    }
                }
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // WebsocketNetworkConfig
    // -----------------------------------------------------------------------

    #[test]
    fn config_default_values() {
        let config = WebsocketNetworkConfig::default();
        assert_eq!(config.gossip_fanout, 4);
        assert_eq!(config.mesh_interval, Duration::from_secs(60));
        assert_eq!(config.max_peer_inactivity, Duration::from_secs(300));
        assert_eq!(config.slow_write_threshold, Duration::from_secs(25));
        assert!(config.genesis_id.is_empty());
        assert!(config.network_id.is_empty());
    }

    #[test]
    fn config_custom_values() {
        let config = WebsocketNetworkConfig {
            gossip_fanout: 8,
            mesh_interval: Duration::from_secs(30),
            max_peer_inactivity: Duration::from_secs(120),
            slow_write_threshold: Duration::from_secs(10),
            genesis_id: "testnet-v1.0".to_string(),
            network_id: "testnet".to_string(),
            ..Default::default()
        };
        assert_eq!(config.gossip_fanout, 8);
        assert_eq!(config.genesis_id, "testnet-v1.0");
    }

    // -----------------------------------------------------------------------
    // WebsocketNetwork creation
    // -----------------------------------------------------------------------

    #[test]
    fn create_with_defaults() {
        let net = WebsocketNetwork::with_defaults("mainnet-v1.0", "mainnet");
        assert_eq!(net.get_genesis_id(), "mainnet-v1.0");
        assert_eq!(net.config.network_id, "mainnet");
        assert_eq!(net.config.gossip_fanout, DEFAULT_GOSSIP_FANOUT);
    }

    #[test]
    fn create_with_custom_config() {
        let config = WebsocketNetworkConfig {
            gossip_fanout: 6,
            genesis_id: "betanet-v1.0".to_string(),
            network_id: "betanet".to_string(),
            ..Default::default()
        };
        let phonebook = Arc::new(Phonebook::new(5, Duration::from_secs(30)));
        let net = WebsocketNetwork::new(config, phonebook.clone());

        assert_eq!(net.get_genesis_id(), "betanet-v1.0");
        assert_eq!(net.config.gossip_fanout, 6);
        assert!(Arc::ptr_eq(&net.phonebook, &phonebook));
    }

    // -----------------------------------------------------------------------
    // Peer registry
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn peer_count_initially_zero() {
        let net = WebsocketNetwork::with_defaults("test", "test");
        assert_eq!(net.peer_count().await, 0);
    }

    #[tokio::test]
    async fn remove_nonexistent_peer_returns_false() {
        let net = WebsocketNetwork::with_defaults("test", "test");
        assert!(!net.remove_peer("1.2.3.4:4160").await);
    }

    // -----------------------------------------------------------------------
    // GossipNode trait satisfaction
    // -----------------------------------------------------------------------

    #[test]
    fn gossip_node_trait_object_safety() {
        let net = WebsocketNetwork::with_defaults("testnet-v1.0", "testnet");
        // Verify the trait can be used as a trait object.
        let node: &dyn GossipNode = &net;
        assert_eq!(node.get_genesis_id(), "testnet-v1.0");
    }

    #[test]
    fn address_returns_not_listening() {
        let net = WebsocketNetwork::with_defaults("test", "test");
        let (addr, listening) = net.address();
        assert!(addr.is_empty());
        assert!(!listening);
    }

    #[test]
    fn get_peers_empty_network() {
        let net = WebsocketNetwork::with_defaults("test", "test");
        let peers = net.get_peers(&[PeerOption::PeersConnectedOut]);
        assert!(peers.is_empty());
    }

    #[test]
    fn get_peers_phonebook_relays() {
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        phonebook.replace_peer_list(
            &["relay1:4161".to_string(), "relay2:4161".to_string()],
            "default",
            RELAY_ROLE,
        );

        let config = WebsocketNetworkConfig {
            genesis_id: "test".to_string(),
            ..Default::default()
        };
        let net = WebsocketNetwork::new(config, phonebook);

        let peers = net.get_peers(&[PeerOption::PeersPhonebookRelays]);
        assert_eq!(peers.len(), 2);

        let addrs: HashSet<String> = peers.iter().map(|p| p.get_address().to_string()).collect();
        assert!(addrs.contains("relay1:4161"));
        assert!(addrs.contains("relay2:4161"));
    }

    #[test]
    fn on_network_advance_does_not_panic() {
        let net = WebsocketNetwork::with_defaults("test", "test");
        net.on_network_advance();
    }

    #[test]
    fn register_and_clear_handlers() {
        let net = WebsocketNetwork::with_defaults("test", "test");
        net.register_handlers(vec![]);
        net.clear_handlers();
        net.register_validator_handlers(vec![]);
        net.clear_validator_handlers();
    }

    #[test]
    fn disconnect_peers_on_empty_network() {
        let net = WebsocketNetwork::with_defaults("test", "test");
        // Should not panic.
        net.disconnect_peers();
    }

    #[tokio::test]
    async fn stop_on_empty_network() {
        let net = WebsocketNetwork::with_defaults("test", "test");
        net.stop().await;
        // After stop, the cancel token should be cancelled.
        assert!(net.cancel.is_cancelled());
    }

    #[tokio::test]
    async fn broadcast_on_empty_network() {
        let net = WebsocketNetwork::with_defaults("test", "test");
        let result = net
            .broadcast(Tag::Transaction, vec![1, 2, 3], false, None)
            .await;
        assert!(result.is_ok());
    }

    /// Issue #1565: `ring_relay_propagates_agreement_votes_around_a_five_node_ring`
    /// (`crates/node/algo-network/tests/relay_integration.rs`) flaked in CI's
    /// `--release` Coverage run with "origin node 0 should never receive its
    /// own broadcast back". Root cause: pure flood-fill relay (each hop
    /// excludes only the peer it heard the message from) gives no hard
    /// guarantee that a message can never route back to its origin — on a
    /// restricted-connectivity ring, the two counter-rotating flood waves
    /// both eventually try to route past the origin's immediate neighbors,
    /// and whichever copy reaches a neighbor first determines which
    /// direction actually gets forwarded onward. `broadcast()` never touched
    /// the node's own `incoming_filter`, so an echoed copy looked brand new
    /// to the origin and got handed back to the local handler as if freshly
    /// received. This test proves the fix directly and deterministically
    /// (no ring, no timing dependency): a node's own dedup-safe broadcast
    /// must already be present in its own incoming filter immediately after
    /// `broadcast()` returns.
    #[tokio::test]
    async fn broadcast_registers_dedup_safe_message_in_own_incoming_filter() {
        let config = WebsocketNetworkConfig {
            genesis_id: "test".to_string(),
            enable_incoming_message_filter: true,
            ..Default::default()
        };
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        let net = WebsocketNetwork::new(config, phonebook);

        let payload = b"self-originated-vote".to_vec();
        net.broadcast(Tag::AgreementVote, payload.clone(), false, None)
            .await
            .expect("broadcast should succeed even with no peers connected");

        let filter = net
            .incoming_message_filter()
            .expect("incoming filter should be constructed when enabled");
        // `add=false, promote=false` so this check is read-only -- it must
        // already report the message as seen from the `broadcast()` call
        // above, not from this check inserting it.
        assert!(
            filter.check_incoming_message(&Tag::AgreementVote, &payload, false, false),
            "a node's own broadcast of a dedup-safe (AV/TX) message must be \
             pre-registered in its own incoming filter, so that if flood-fill \
             relay ever routes it back around to this node, the read loop \
             recognizes the echo as an already-seen duplicate and drops it"
        );
    }

    /// Non-dedup-safe tags (e.g. `ProposalPayload`) are never deduplicated at
    /// all (`dedup_safe_tag`), so `broadcast()` must not touch the incoming
    /// filter for them -- confirms the fix above is scoped to AV/TX only,
    /// matching `dedup_safe_tag`'s existing contract used everywhere else in
    /// this module.
    #[tokio::test]
    async fn broadcast_does_not_register_non_dedup_safe_tag() {
        let config = WebsocketNetworkConfig {
            genesis_id: "test".to_string(),
            enable_incoming_message_filter: true,
            ..Default::default()
        };
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        let net = WebsocketNetwork::new(config, phonebook);

        let payload = b"a-proposal-payload".to_vec();
        net.broadcast(Tag::ProposalPayload, payload.clone(), false, None)
            .await
            .expect("broadcast should succeed even with no peers connected");

        let filter = net
            .incoming_message_filter()
            .expect("incoming filter should be constructed when enabled");
        assert!(
            !filter.check_incoming_message(&Tag::ProposalPayload, &payload, false, false),
            "non-dedup-safe tags must not be inserted into the incoming filter"
        );
    }

    #[tokio::test]
    async fn relay_on_empty_network() {
        let net = WebsocketNetwork::with_defaults("test", "test");
        let result = net.relay(Tag::AgreementVote, vec![4, 5], true, None).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn start_on_empty_phonebook() {
        let net = WebsocketNetwork::with_defaults("test", "test");
        let result = net.start().await;
        assert!(result.is_ok());
    }

    // -----------------------------------------------------------------------
    // PeerRef
    // -----------------------------------------------------------------------

    #[test]
    fn peer_ref_implements_peer() {
        let peer_ref = PeerRef {
            addr: "10.0.0.1:4160".to_string(),
        };
        let peer: &dyn Peer = &peer_ref;
        assert_eq!(peer.get_address(), "10.0.0.1:4160");
        assert_eq!(peer.get_connection_latency(), Duration::ZERO);
        assert!(peer.routing_addr().is_empty());
    }

    // -----------------------------------------------------------------------
    // Accessors
    // -----------------------------------------------------------------------

    #[test]
    fn accessors_return_shared_state() {
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        let config = WebsocketNetworkConfig {
            genesis_id: "test".to_string(),
            ..Default::default()
        };
        let net = WebsocketNetwork::new(config, phonebook.clone());

        // Phonebook should be the same Arc.
        assert!(Arc::ptr_eq(net.phonebook(), &phonebook));

        // Multiplexer and message filters should be accessible. The
        // outgoing filter is constructed by default (go's
        // `EnableOutgoingNetworkMessageFiltering` defaults `true`); the
        // incoming filter is not (go's `EnableIncomingMessageFilter`
        // defaults `false`).
        let _mux = net.multiplexer();
        assert!(net.new_outgoing_message_filter().is_some());
        assert!(net.incoming_message_filter().is_none());
    }

    /// Issue #803: unlike `incoming_message_filter()` (one shared instance,
    /// intentionally), `new_outgoing_message_filter()` must hand back a
    /// *different* `MessageFilter` object on every call — that's exactly
    /// what makes each new peer connection's outgoing filter independent of
    /// every other connection's.
    #[test]
    fn new_outgoing_message_filter_returns_independent_instances() {
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        let config = WebsocketNetworkConfig {
            genesis_id: "test".to_string(),
            enable_outgoing_network_message_filtering: true,
            ..Default::default()
        };
        let net = WebsocketNetwork::new(config, phonebook);

        let first = net
            .new_outgoing_message_filter()
            .expect("enabled outgoing filter is constructed");
        let second = net
            .new_outgoing_message_filter()
            .expect("enabled outgoing filter is constructed");
        assert!(
            !Arc::ptr_eq(&first, &second),
            "each connection must get its own MessageFilter instance, not a shared one"
        );

        // Recording a digest in one connection's filter must never be
        // visible through a different connection's filter.
        let digest = crate::message_filter::generate_message_digest(&Tag::Transaction, b"m1");
        first.check_digest(&digest, true, true);
        assert!(first.check_digest(&digest, false, false));
        assert!(!second.check_digest(&digest, false, false));
    }

    #[test]
    fn message_filters_sized_from_config() {
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        let config = WebsocketNetworkConfig {
            genesis_id: "test".to_string(),
            enable_incoming_message_filter: true,
            incoming_message_filter_bucket_count: 7,
            incoming_message_filter_bucket_size: 3,
            enable_outgoing_network_message_filtering: true,
            outgoing_message_filter_bucket_count: 2,
            outgoing_message_filter_bucket_size: 2,
            ..Default::default()
        };
        let net = WebsocketNetwork::new(config, phonebook);

        let incoming = net
            .incoming_message_filter()
            .expect("enabled incoming filter is constructed");
        let outgoing = net
            .new_outgoing_message_filter()
            .expect("enabled outgoing filter is constructed");

        // Exercise the configured (small) bucket size: inserting 3 distinct
        // digests into a bucket capped at 2 must trigger at least one
        // auto-rotation, evidenced by the first digest still being found
        // (ring-preserved) while the filter keeps functioning.
        let d1 = crate::message_filter::generate_message_digest(&Tag::Transaction, b"m1");
        let d2 = crate::message_filter::generate_message_digest(&Tag::Transaction, b"m2");
        assert!(!outgoing.check_digest(&d1, true, false));
        assert!(!outgoing.check_digest(&d2, true, false));
        assert!(outgoing.check_digest(&d1, false, false));

        assert!(!incoming.check_digest(&d1, true, false));
        assert!(incoming.check_digest(&d1, false, false));
    }

    #[test]
    fn message_filter_disabled_by_default_config_off() {
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        let config = WebsocketNetworkConfig {
            genesis_id: "test".to_string(),
            enable_outgoing_network_message_filtering: false,
            ..Default::default()
        };
        let net = WebsocketNetwork::new(config, phonebook);
        assert!(net.incoming_message_filter().is_none());
        assert!(net.new_outgoing_message_filter().is_none());
    }

    // -----------------------------------------------------------------------
    // Pending disconnects
    // -----------------------------------------------------------------------

    #[test]
    fn pending_disconnects_initially_empty() {
        let net = WebsocketNetwork::with_defaults("test", "test");
        let guard = net
            .pending_disconnects
            .lock()
            .expect("pending_disconnects lock poisoned");
        assert!(guard.is_empty());
    }

    // -----------------------------------------------------------------------
    // Relay mode tests (Epic 34 — Wave 2)
    // -----------------------------------------------------------------------

    #[test]
    fn is_relay_false_by_default() {
        let net = WebsocketNetwork::with_defaults("test", "test");
        assert!(!net.is_relay());
    }

    #[test]
    fn is_relay_requires_both_net_address_and_relay_messages() {
        // net_address only — not a relay
        let config = WebsocketNetworkConfig {
            net_address: Some("127.0.0.1:0".to_string()),
            relay_messages: false,
            genesis_id: "test".to_string(),
            ..Default::default()
        };
        let net = WebsocketNetwork::new(
            config,
            Arc::new(Phonebook::new(10, Duration::from_secs(60))),
        );
        assert!(!net.is_relay());

        // relay_messages only — not a relay
        let config2 = WebsocketNetworkConfig {
            net_address: None,
            relay_messages: true,
            genesis_id: "test".to_string(),
            ..Default::default()
        };
        let net2 = WebsocketNetwork::new(
            config2,
            Arc::new(Phonebook::new(10, Duration::from_secs(60))),
        );
        assert!(!net2.is_relay());

        // Both — is a relay
        let config3 = WebsocketNetworkConfig {
            net_address: Some("127.0.0.1:0".to_string()),
            relay_messages: true,
            genesis_id: "test".to_string(),
            ..Default::default()
        };
        let net3 = WebsocketNetwork::new(
            config3,
            Arc::new(Phonebook::new(10, Duration::from_secs(60))),
        );
        assert!(net3.is_relay());
    }

    #[test]
    fn node_random_is_nonempty() {
        let net = WebsocketNetwork::with_defaults("test", "test");
        assert!(!net.node_random().is_empty());
    }

    #[test]
    fn node_random_differs_between_instances() {
        let net1 = WebsocketNetwork::with_defaults("test", "test");
        let net2 = WebsocketNetwork::with_defaults("test", "test");
        // Very unlikely (1 in 2^64) to collide
        assert_ne!(net1.node_random(), net2.node_random());
    }

    #[test]
    fn register_http_handler_stores_handlers() {
        let net = WebsocketNetwork::with_defaults("test", "test");
        let router = axum::Router::new();
        net.register_http_handler("/blocks", router);

        let guard = net.registered_handlers.lock().unwrap();
        assert_eq!(guard.len(), 1);
        assert_eq!(guard[0].0, "/blocks");
    }

    #[test]
    fn address_returns_empty_when_not_relay() {
        let net = WebsocketNetwork::with_defaults("test", "test");
        let (addr, listening) = net.address();
        assert!(addr.is_empty());
        assert!(!listening);
    }

    // -----------------------------------------------------------------------
    // Connection validation tests
    // -----------------------------------------------------------------------

    fn make_relay_network(genesis_id: &str) -> WebsocketNetwork {
        let config = WebsocketNetworkConfig {
            genesis_id: genesis_id.to_string(),
            net_address: Some("127.0.0.1:0".to_string()),
            relay_messages: true,
            max_connections_per_ip: 3,
            connections_rate_limiting_count: 10,
            ..Default::default()
        };
        WebsocketNetwork::new(
            config,
            Arc::new(Phonebook::new(10, Duration::from_secs(60))),
        )
    }

    fn valid_incoming_headers(node_random: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            HeaderName::from_static("x-algorand-version"),
            "2.2".parse().unwrap(),
        );
        h.append(
            HeaderName::from_static("x-algorand-accept-version"),
            "2.2".parse().unwrap(),
        );
        h.insert(
            HeaderName::from_static("x-algorand-noderandom"),
            node_random.parse().unwrap(),
        );
        h.insert(
            HeaderName::from_static("x-algorand-genesis"),
            "testnet-v1.0".parse().unwrap(),
        );
        h
    }

    #[tokio::test]
    async fn validate_incoming_genesis_mismatch() {
        let net = make_relay_network("testnet-v1.0");
        let headers = valid_incoming_headers("some-random");
        let ip: std::net::IpAddr = "10.0.0.1".parse().unwrap();

        // Correct genesis
        let result = validate_incoming_connection(&net, "testnet-v1.0", &headers, ip).await;
        assert!(matches!(result, ValidationResult::Ok { .. }));

        // Wrong genesis
        let result = validate_incoming_connection(&net, "mainnet-v1.0", &headers, ip).await;
        assert!(matches!(result, ValidationResult::Rejected(_)));
    }

    #[tokio::test]
    async fn validate_incoming_protocol_version_mismatch() {
        let net = make_relay_network("testnet-v1.0");
        let ip: std::net::IpAddr = "10.0.0.2".parse().unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-algorand-version"),
            "1.0".parse().unwrap(),
        );
        headers.insert(
            HeaderName::from_static("x-algorand-noderandom"),
            "peer-random".parse().unwrap(),
        );

        let result = validate_incoming_connection(&net, "testnet-v1.0", &headers, ip).await;
        assert!(matches!(result, ValidationResult::Rejected(_)));
    }

    #[tokio::test]
    async fn validate_incoming_self_loop_rejected() {
        let net = make_relay_network("testnet-v1.0");
        let ip: std::net::IpAddr = "10.0.0.3".parse().unwrap();

        // Use the network's own node_random
        let headers = valid_incoming_headers(net.node_random());

        let result = validate_incoming_connection(&net, "testnet-v1.0", &headers, ip).await;
        assert!(matches!(result, ValidationResult::Rejected(_)));
    }

    #[tokio::test]
    async fn validate_incoming_missing_node_random_rejected() {
        let net = make_relay_network("testnet-v1.0");
        let ip: std::net::IpAddr = "10.0.0.4".parse().unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-algorand-version"),
            "2.2".parse().unwrap(),
        );
        // No x-algorand-noderandom header

        let result = validate_incoming_connection(&net, "testnet-v1.0", &headers, ip).await;
        assert!(matches!(result, ValidationResult::Rejected(_)));
    }

    #[tokio::test]
    async fn validate_incoming_per_ip_connection_limit() {
        let net = make_relay_network("testnet-v1.0");
        let ip: std::net::IpAddr = "10.0.0.5".parse().unwrap();
        let headers = valid_incoming_headers("peer-random-42");

        // max_connections_per_ip is 3
        let mut admitted = Vec::new();
        for _ in 0..3 {
            let result = validate_incoming_connection(&net, "testnet-v1.0", &headers, ip).await;
            assert!(matches!(result, ValidationResult::Ok { .. }));
            admitted.push(result);
        }
        let result = validate_incoming_connection(&net, "testnet-v1.0", &headers, ip).await;
        let ValidationResult::Rejected(response) = result else {
            panic!("a fourth connection must be rejected");
        };
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);

        admitted.pop();
        let result = validate_incoming_connection(&net, "testnet-v1.0", &headers, ip).await;
        assert!(matches!(result, ValidationResult::Ok { .. }));
    }

    /// The hosts with pending connections.
    fn pending_hosts(net: &WebsocketNetwork) -> HashMap<String, usize> {
        let pending = net.incoming_pending.lock().unwrap();
        assert_eq!(pending.total, pending.by_host.values().sum::<usize>());
        pending.by_host.clone()
    }

    /// go `TestIncomingConnectionLimitsCountPending`.
    #[tokio::test]
    async fn incoming_connection_limits_count_pending() {
        let config = WebsocketNetworkConfig {
            max_connections_per_ip: 2,
            incoming_connections_limit: 3,
            ..Default::default()
        };
        let net = WebsocketNetwork::new(
            config,
            Arc::new(Phonebook::new(10, Duration::from_secs(60))),
        );
        let check = |host: &str| net.reserve_incoming_connection(host.to_string());
        let limit = |result: Result<PendingConnection, IncomingLimit>| result.err();
        let hosts = |hosts: &[(&str, usize)]| {
            hosts
                .iter()
                .map(|(host, n)| (host.to_string(), *n))
                .collect::<HashMap<_, _>>()
        };
        let add_peer = |addr: &'static str, host: Option<&'static str>| {
            let direction = match host {
                Some(_) => PeerDirection::Inbound,
                None => PeerDirection::Outbound,
            };
            net.add_peer(PeerHandle::idle_for_test(addr, host), direction, None)
        };

        let mut first = check("10.0.0.1").await.ok().unwrap();
        let second = check("10.0.0.1").await.ok().unwrap();
        assert_eq!(limit(check("10.0.0.1").await), Some(IncomingLimit::PerIp));
        let third = check("10.0.0.2").await.ok().unwrap();
        assert_eq!(limit(check("10.0.0.3").await), Some(IncomingLimit::Total));
        assert_eq!(
            pending_hosts(&net),
            hosts(&[("10.0.0.1", 2), ("10.0.0.2", 1)])
        );

        // add_peer moves a connection from the pending ones to the peers
        assert!(add_peer("a", Some("10.0.0.1")).await);
        first.registered = true;
        drop(first);
        assert_eq!(
            pending_hosts(&net),
            hosts(&[("10.0.0.1", 1), ("10.0.0.2", 1)])
        );
        assert!(check("10.0.0.1").await.is_err());
        assert!(check("10.0.0.3").await.is_err());

        // a released connection no longer counts
        drop(third);
        let fourth = check("10.0.0.3").await.ok().unwrap();
        drop(second);
        drop(fourth);
        assert_eq!(pending_hosts(&net), hosts(&[]));

        // releasing a host with nothing pending changes nothing
        assert!(add_peer("b", Some("10.0.0.4")).await);
        assert_eq!(pending_hosts(&net), hosts(&[]));

        // outgoing peers do not count against IncomingConnectionsLimit
        assert!(add_peer("c", None).await);
        let _fifth = check("10.0.0.5").await.ok().unwrap();
        assert_eq!(limit(check("10.0.0.6").await), Some(IncomingLimit::Total));
    }

    /// A connection rejected after the connection limits, or whose handshake
    /// ends early, gives its place back.
    #[tokio::test]
    async fn a_rejected_connection_gives_its_place_back() {
        let net = make_relay_network("testnet-v1.0");
        let ip: std::net::IpAddr = "10.0.0.8".parse().unwrap();
        let headers = valid_incoming_headers("other");
        for (genesis, name, value) in [
            ("testnet-v1.0", "x-algorand-noderandom", ""),
            ("testnet-v1.0", "x-algorand-noderandom", net.node_random()),
            ("testnet-v1.0", "x-algorand-accept-version", "1.0"),
            ("other", "x-algorand-noderandom", "other"),
        ] {
            let mut headers = headers.clone();
            if name == "x-algorand-accept-version" {
                headers.remove("x-algorand-version");
            }
            headers.insert(name, value.parse().unwrap());
            let result = validate_incoming_connection(&net, genesis, &headers, ip).await;
            assert!(matches!(result, ValidationResult::Rejected(_)), "{value}");
            assert!(pending_hosts(&net).is_empty());
        }
        let result = validate_incoming_connection(&net, "testnet-v1.0", &headers, ip).await;
        assert_eq!(
            pending_hosts(&net).into_keys().collect::<Vec<_>>(),
            ["10.0.0.8"]
        );
        drop(result);
        assert!(pending_hosts(&net).is_empty());
    }

    /// The replies of go's `ServeHTTP` to a request that gets no peer, in the
    /// order of its checks (`TestWebsocketNetworkHTTPClient` has the version
    /// message).
    #[tokio::test]
    async fn a_request_that_gets_no_peer_is_answered_as_go_does() {
        const OTHER_VERSION: &str = "unsupported protocol version (server supports [2.2])";
        let mut net = make_relay_network("testnet-v1.0");
        net.config.max_connections_per_ip = 1;
        let net = Arc::new(net);
        let reply = |net: &Arc<WebsocketNetwork>, genesis: &str, headers: HeaderMap| {
            let app = net.build_relay_router();
            let mut request = http::Request::get(format!("/v1/{genesis}/gossip"))
                .extension(ConnectInfo(SocketAddr::from(([10, 0, 0, 9], 1))))
                .body(axum::body::Body::empty())
                .unwrap();
            *request.headers_mut() = headers;
            async move {
                let response = tower::ServiceExt::oneshot(app, request).await.unwrap();
                let status = response.status().as_u16();
                let body = axum::body::to_bytes(response.into_body(), 1000).await;
                (status, String::from_utf8(body.unwrap().to_vec()).unwrap())
            }
        };
        let other_version = |status: u16| (status, OTHER_VERSION.to_string());
        let mut headers = HeaderMap::new();
        assert_eq!(reply(&net, "x", headers.clone()).await, other_version(412));
        headers.insert("x-algorand-version", "unknown-peer".parse().unwrap());
        assert_eq!(reply(&net, "x", headers.clone()).await, other_version(412));
        headers.insert("x-algorand-version", "2.2".parse().unwrap());
        assert_eq!(
            reply(&net, "x", headers.clone()).await,
            (412, "mismatching genesis ID".into())
        );
        assert_eq!(
            reply(&net, "testnet-v1.0", headers.clone()).await,
            (
                412,
                "Request was missing a X-Algorand-NodeRandom header".into()
            )
        );
        let own = net.node_random().to_string();
        headers.insert("x-algorand-noderandom", own.parse().unwrap());
        assert_eq!(
            reply(&net, "testnet-v1.0", headers.clone()).await,
            (
                508,
                format!("Request included matching X-Algorand-NodeRandom={own} header")
            )
        );
        headers.insert("x-algorand-noderandom", "other".parse().unwrap());
        assert_eq!(
            reply(&net, "testnet-v1.0", headers.clone()).await,
            (400, "Bad Request\n".into())
        );
        let _held = net.reserve_incoming_connection("10.0.0.9".into()).await;
        assert_eq!(reply(&net, "x", HeaderMap::new()).await, (503, "".into()));

        let mut off = make_relay_network("testnet-v1.0");
        off.config.enable_gossip_service = false;
        let off = Arc::new(off);
        assert_eq!(reply(&off, "testnet-v1.0", headers).await, (404, "".into()));
    }

    // -- resolve_incoming_peer_address (issue #1421: X-Algorand-Location
    // header consumed on the incoming-accept path, matching go's
    // TrackerRequest.remoteAddress() precedence) -----------------------

    #[test]
    fn resolve_incoming_peer_address_no_header_uses_socket_addr() {
        let remote_addr: SocketAddr = "127.0.0.1:4444".parse().unwrap();
        let tracking_ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let headers = HeaderMap::new();

        assert_eq!(
            resolve_incoming_peer_address(remote_addr, tracking_ip, &headers),
            "127.0.0.1:4444"
        );
    }

    #[test]
    fn resolve_incoming_peer_address_header_used_when_hostname_matches() {
        // The peer's self-reported public address (with its real listening
        // port) is used because its hostname matches the observed remote.
        let remote_addr: SocketAddr = "10.0.0.1:55555".parse().unwrap();
        let tracking_ip: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-algorand-location"),
            "10.0.0.1:4160".parse().unwrap(),
        );

        assert_eq!(
            resolve_incoming_peer_address(remote_addr, tracking_ip, &headers),
            "10.0.0.1:4160"
        );
    }

    #[test]
    fn resolve_incoming_peer_address_header_ignored_when_hostname_mismatches() {
        // A peer can claim any X-Algorand-Location it likes; it's only
        // trusted when its hostname matches the address it actually
        // connected from.
        let remote_addr: SocketAddr = "10.0.0.1:55555".parse().unwrap();
        let tracking_ip: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("x-algorand-location"),
            "203.0.113.5:4160".parse().unwrap(),
        );

        assert_eq!(
            resolve_incoming_peer_address(remote_addr, tracking_ip, &headers),
            "10.0.0.1:55555"
        );
    }

    #[test]
    fn resolve_incoming_peer_address_proxy_tracking_ip_used_when_it_disagrees() {
        // No X-Algorand-Location header, but the tracking IP (resolved via
        // X-Forwarded-For upstream) disagrees with the raw socket address —
        // it came from a trusted proxy, so it's preferred over the socket
        // address (without a port, matching go's `remoteHost` fallback).
        let remote_addr: SocketAddr = "127.0.0.1:4444".parse().unwrap();
        let tracking_ip: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        let headers = HeaderMap::new();

        assert_eq!(
            resolve_incoming_peer_address(remote_addr, tracking_ip, &headers),
            "203.0.113.9"
        );
    }

    #[tokio::test]
    async fn validate_incoming_valid_connection_passes() {
        let net = make_relay_network("testnet-v1.0");
        let ip: std::net::IpAddr = "10.0.0.7".parse().unwrap();
        let headers = valid_incoming_headers("different-random");

        let result = validate_incoming_connection(&net, "testnet-v1.0", &headers, ip).await;
        match result {
            ValidationResult::Ok {
                matched_version, ..
            } => {
                assert_eq!(matched_version, "2.2");
            }
            ValidationResult::Rejected(_) => {
                panic!("expected Ok, got Rejected");
            }
        }
    }

    // -----------------------------------------------------------------------
    // HTTP server routing tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn relay_server_starts_and_address_updates() {
        let config = WebsocketNetworkConfig {
            genesis_id: "testnet-v1.0".to_string(),
            network_id: "testnet".to_string(),
            net_address: Some("127.0.0.1:0".to_string()),
            relay_messages: true,
            ..Default::default()
        };
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        let net = Arc::new(WebsocketNetwork::new(config, phonebook));

        // Before starting, address should be empty.
        let (addr, listening) = net.address();
        assert!(addr.is_empty());
        assert!(!listening);

        // Start the relay server.
        net.start_relay_server().await.unwrap();

        // After starting, address should be populated.
        let (addr, listening) = net.address();
        assert!(listening);
        assert!(addr.contains("127.0.0.1:"));
        // The port should not be 0 (OS-assigned a real port).
        let port: u16 = addr.split(':').next_back().unwrap().parse().unwrap();
        assert_ne!(port, 0);

        // Cleanup.
        net.stop().await;
    }

    #[tokio::test]
    async fn relay_server_health_endpoint_responds() {
        let config = WebsocketNetworkConfig {
            genesis_id: "testnet-v1.0".to_string(),
            network_id: "testnet".to_string(),
            net_address: Some("127.0.0.1:0".to_string()),
            relay_messages: true,
            ..Default::default()
        };
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        let net = Arc::new(WebsocketNetwork::new(config, phonebook));
        net.start_relay_server().await.unwrap();

        let (addr, _) = net.address();

        // Hit the /status endpoint.
        let url = format!("http://{}/status", addr);
        let resp = reqwest::get(&url).await.unwrap();
        assert_eq!(resp.status(), 200);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["status"], "ok");

        net.stop().await;
    }

    #[tokio::test]
    async fn relay_server_unknown_path_returns_404() {
        let config = WebsocketNetworkConfig {
            genesis_id: "testnet-v1.0".to_string(),
            network_id: "testnet".to_string(),
            net_address: Some("127.0.0.1:0".to_string()),
            relay_messages: true,
            ..Default::default()
        };
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        let net = Arc::new(WebsocketNetwork::new(config, phonebook));
        net.start_relay_server().await.unwrap();

        let (addr, _) = net.address();

        // Hit an unknown path.
        let url = format!("http://{}/nonexistent", addr);
        let resp = reqwest::get(&url).await.unwrap();
        assert_eq!(resp.status(), 404);

        net.stop().await;
    }

    #[tokio::test]
    async fn relay_server_gossip_path_without_upgrade_rejected() {
        let config = WebsocketNetworkConfig {
            genesis_id: "testnet-v1.0".to_string(),
            network_id: "testnet".to_string(),
            net_address: Some("127.0.0.1:0".to_string()),
            relay_messages: true,
            ..Default::default()
        };
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        let net = Arc::new(WebsocketNetwork::new(config, phonebook));
        net.start_relay_server().await.unwrap();

        let (addr, _) = net.address();

        // Hit the gossip path without WebSocket upgrade headers.
        // Axum's WebSocket extractor will reject with a 400-level error.
        let url = format!("http://{}/v1/testnet-v1.0/gossip", addr);
        let resp = reqwest::get(&url).await.unwrap();
        // Without proper upgrade headers, axum will return an error.
        assert_ne!(resp.status(), 200);

        net.stop().await;
    }

    #[tokio::test]
    async fn non_relay_start_does_not_listen() {
        let config = WebsocketNetworkConfig {
            genesis_id: "testnet-v1.0".to_string(),
            network_id: "testnet".to_string(),
            net_address: None,
            relay_messages: false,
            ..Default::default()
        };
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        let net = Arc::new(WebsocketNetwork::new(config, phonebook));
        net.start_relay_server().await.unwrap();

        let (addr, listening) = net.address();
        assert!(addr.is_empty());
        assert!(!listening);

        net.stop().await;
    }

    /// Issue #748: a listen address alone must open the listener, matching
    /// go's `IsListenServer()`-only gating (`NetAddress != ""`) — the
    /// listener bind must NOT also require `relay_messages`/
    /// `ForceRelayMessages`. Before the fix, `start_relay_server` silently
    /// refused to bind whenever `relay_messages` was `false`, even with a
    /// listen address configured.
    #[tokio::test]
    async fn net_address_alone_opens_the_listener_without_relay_messages() {
        let config = WebsocketNetworkConfig {
            genesis_id: "testnet-v1.0".to_string(),
            network_id: "testnet".to_string(),
            net_address: Some("127.0.0.1:0".to_string()),
            relay_messages: false,
            ..Default::default()
        };
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        let net = Arc::new(WebsocketNetwork::new(config, phonebook));
        net.start_relay_server().await.unwrap();

        let (addr, listening) = net.address();
        assert!(
            listening,
            "a configured listen address must open a listener"
        );
        assert!(!addr.is_empty());

        net.stop().await;
    }

    /// Issue #748: go's `relayMessages = IsListenServer() || ForceRelayMessages`
    /// (`network/wsNetwork.go:601`) is an OR, not an AND — a listening node
    /// forwards messages regardless of `ForceRelayMessages`. Verified here
    /// via the `relay()` trait method, which previously dropped messages
    /// silently whenever the (misnamed-in-effect) `relay_messages` config
    /// field was `false`, even for a listening node.
    #[tokio::test]
    async fn listening_node_forwards_messages_even_without_force_relay_messages() {
        let config = WebsocketNetworkConfig {
            genesis_id: "testnet-v1.0".to_string(),
            network_id: "testnet".to_string(),
            net_address: Some("127.0.0.1:0".to_string()),
            relay_messages: false,
            ..Default::default()
        };
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        let net = Arc::new(WebsocketNetwork::new(config, phonebook));
        assert!(
            net.effective_relay_messages(),
            "a listening node must forward regardless of relay_messages"
        );
        net.stop().await;
    }

    /// A non-listening node with `relay_messages: false` (go's
    /// `ForceRelayMessages: false`) must NOT forward — this is the
    /// "peer, not relay" default participation-node case, unaffected by
    /// issue #748's fix.
    #[tokio::test]
    async fn non_listening_node_without_force_relay_messages_does_not_forward() {
        let config = WebsocketNetworkConfig {
            genesis_id: "testnet-v1.0".to_string(),
            network_id: "testnet".to_string(),
            net_address: None,
            relay_messages: false,
            ..Default::default()
        };
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        let net = Arc::new(WebsocketNetwork::new(config, phonebook));
        assert!(!net.effective_relay_messages());
        net.stop().await;
    }

    /// A non-listening node with `ForceRelayMessages: true` must still
    /// forward — the other half of go's OR semantics.
    #[tokio::test]
    async fn non_listening_node_with_force_relay_messages_still_forwards() {
        let config = WebsocketNetworkConfig {
            genesis_id: "testnet-v1.0".to_string(),
            network_id: "testnet".to_string(),
            net_address: None,
            relay_messages: true,
            ..Default::default()
        };
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        let net = Arc::new(WebsocketNetwork::new(config, phonebook));
        assert!(net.effective_relay_messages());
        net.stop().await;
    }

    /// Issue #748: go's `BroadcastConnectionsLimit` default is `-1`
    /// (unbounded), not algod-rust's old hardcoded `35`.
    #[test]
    fn default_broadcast_connections_limit_is_unbounded() {
        let config = WebsocketNetworkConfig::default();
        assert_eq!(
            config.broadcast_connections_limit,
            UNBOUNDED_BROADCAST_CONNECTIONS_LIMIT
        );
    }

    /// Issue #748: go's `BlockServiceMemCap` default is the literal byte
    /// count `500000000`, not a binary-MiB approximation
    /// (`500 * 1024 * 1024 = 524288000`).
    #[test]
    fn default_block_service_mem_cap_matches_go_byte_count_exactly() {
        let config = WebsocketNetworkConfig::default();
        assert_eq!(config.block_service_mem_cap, 500_000_000);
    }

    // -----------------------------------------------------------------------
    // Issue #817: vpack vote compression on the inbound (axum) path.
    //
    // These tests exercise a *real* accepted connection end-to-end: a real
    // `WebsocketNetwork` relay server (the new inbound path under test) is
    // dialed by a real outbound client via `connect.rs::try_connect` (the
    // already-verified PR #915 outbound path). Because both sides are real,
    // independently-implemented read/write loops, a vote surviving the round
    // trip byte-for-byte is only possible if the inbound side's negotiation
    // and (de)compression genuinely work — it cannot pass by accident the
    // way a "does the raw payload still arrive" test could (an uncompressed
    // passthrough would also satisfy that weaker check).
    // -----------------------------------------------------------------------

    use crate::connect::try_connect;
    use crate::handler::MessageHandler;
    use crate::message::IncomingMessage;
    use crate::peer_features::{advertise_vote_compression, PeerFeatureFlags};

    /// Builds a realistic, deterministic `UnauthenticatedVote` msgpack
    /// payload for compression round-trip tests. Mirrors `ws_peer.rs`'s
    /// private `sample_vote_msgpack` test helper (not reusable across
    /// modules), but a `round` argument keeps successive stateful votes
    /// distinct.
    fn sample_vote_msgpack(round: u64) -> Vec<u8> {
        use algo_agreement::{
            Period, ProposalValue, RawVote, Step, UnauthenticatedCredential, UnauthenticatedVote,
        };
        use algo_consensus_crypto::OneTimeSignature;
        use algo_types::{Address, Digest, Round};

        let vote = UnauthenticatedVote {
            raw_vote: RawVote {
                sender: Address([0x11; 32]),
                round: Round(round),
                period: Period(0),
                step: Step(1),
                proposal: ProposalValue {
                    original_period: Period(0),
                    original_proposer: Address([0u8; 32]),
                    block_digest: Digest([0x22; 32]),
                    encoding_digest: Digest([0u8; 32]),
                },
            },
            cred: UnauthenticatedCredential::new([0x33; 80]),
            sig: OneTimeSignature {
                sig: [0x44; 64],
                pk: [0x55; 32],
                pk_sig_old: [0u8; 64],
                pk2: [0x66; 32],
                pk1_sig: [0x77; 64],
                pk2_sig: [0x88; 64],
            },
        };
        algo_agreement::codec::encode_vote(&vote)
    }

    /// Test message handler that forwards every received payload onto an
    /// mpsc channel for the test to assert on, and takes no further action
    /// (`ForwardingPolicy::Ignore`) — this is what lets a test observe
    /// exactly what the inbound read loop decoded from the wire.
    struct CaptureHandler {
        tx: mpsc::Sender<Vec<u8>>,
    }

    #[async_trait]
    impl MessageHandler for CaptureHandler {
        async fn handle(&self, msg: IncomingMessage) -> OutgoingMessage {
            let _ = self.tx.try_send(msg.data.clone());
            OutgoingMessage {
                action: ForwardingPolicy::Ignore,
                tag: msg.tag,
                payload: Vec::new(),
                topics: None,
            }
        }
    }

    /// Spins up a relay `WebsocketNetwork` (server) listening on
    /// `127.0.0.1:0`, registers a [`CaptureHandler`] for `AgreementVote` so
    /// the test can observe what the inbound read loop decoded, and returns
    /// the network plus the capture channel's receiver.
    async fn start_capturing_relay(
        genesis_id: &str,
    ) -> (Arc<WebsocketNetwork>, mpsc::Receiver<Vec<u8>>) {
        let config = WebsocketNetworkConfig {
            genesis_id: genesis_id.to_string(),
            network_id: "testnet".to_string(),
            net_address: Some("127.0.0.1:0".to_string()),
            relay_messages: true,
            ..Default::default()
        };
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        let net = Arc::new(WebsocketNetwork::new(config, phonebook));

        let (tx, rx) = mpsc::channel(8);
        net.register_handlers(vec![TaggedMessageHandler {
            tag: Tag::AgreementVote,
            handler: Arc::new(CaptureHandler { tx }),
        }]);

        net.start_relay_server().await.expect("relay server starts");
        (net, rx)
    }

    /// Full bidirectional round trip with stateful vote compression
    /// negotiated on both sides (client advertises `avvpack`+`avvpack2048`,
    /// matching the server's own default).
    ///
    /// - **Read direction** (client → server, exercising the new inbound
    ///   read loop): the client's already-verified outbound `write_loop`
    ///   (PR #915) stateful-compresses the vote to a `VP` frame; only a
    ///   correct inbound `decompress_incoming_vote` wiring can recover the
    ///   original bytes for the `CaptureHandler` to observe.
    /// - **Write direction** (server → client, exercising the new inbound
    ///   write loop): `net.broadcast` sends the vote to the inbound peer's
    ///   send channel; only a correct inbound `compress_outgoing_vote`
    ///   wiring produces a `VP` frame the client's already-verified
    ///   outbound `read_loop` can decompress back to the original bytes.
    #[tokio::test]
    async fn inbound_peer_negotiates_and_round_trips_stateful_vote_compression() {
        let (server_net, mut captured) = start_capturing_relay("testnet-v1.0").await;
        let (addr, _) = server_net.address();

        let connect_config = ConnectConfig {
            genesis_id: "testnet-v1.0".to_string(),
            our_features: advertise_vote_compression(true, 2048),
            ..ConnectConfig::default()
        };
        let client_handle = try_connect(&addr, &connect_config)
            .await
            .expect("client connects to inbound relay");

        // The response header wiring (this issue's core fix) must have
        // negotiated the full stateful tier, since both sides advertise
        // the same (2048) table size.
        let features = client_handle.features();
        assert!(
            features.contains(PeerFeatureFlags::COMPRESSED_VOTE_VPACK),
            "stateless vpack must be negotiated: {features:?}"
        );
        assert!(
            features.contains(PeerFeatureFlags::COMPRESSED_VOTE_VPACK_STATEFUL_2048),
            "stateful vpack (2048) must be negotiated: {features:?}"
        );

        // --- Read direction: client -> server ---
        let vote_to_server = sample_vote_msgpack(1000);
        client_handle
            .send(OutgoingMessage::new(
                Tag::AgreementVote,
                vote_to_server.clone(),
            ))
            .expect("send from client");

        let received = tokio::time::timeout(Duration::from_secs(5), captured.recv())
            .await
            .expect("server captured a vote before timeout")
            .expect("capture channel open");
        assert_eq!(
            received, vote_to_server,
            "inbound read loop must decompress the client's stateful (VP) vote exactly"
        );

        // --- Write direction: server -> client ---
        let vote_to_client = sample_vote_msgpack(2000);
        server_net
            .broadcast(Tag::AgreementVote, vote_to_client.clone(), false, None)
            .await
            .expect("server broadcast succeeds");

        let mut client_handle = client_handle;
        let incoming = tokio::time::timeout(Duration::from_secs(5), client_handle.recv())
            .await
            .expect("client received a message before timeout")
            .expect("client incoming channel open");
        assert_eq!(incoming.tag, Tag::AgreementVote);
        assert_eq!(
            incoming.data, vote_to_client,
            "outbound (client) read loop must decompress the server's stateful (VP) vote exactly"
        );

        client_handle.close();
        server_net.stop().await;
    }

    /// Same round trip, but the client advertises only the stateless
    /// (`avvpack`) feature, not any stateful tier — the negotiated table
    /// size must be `0` and votes must travel as plain `AV` frames (still
    /// vpack-stateless-compressed, but never re-tagged to `VP`). Verifies
    /// the inbound path's negotiation correctly falls back to
    /// stateless-only, not just the "everything advertised" happy path.
    #[tokio::test]
    async fn inbound_peer_negotiates_stateless_only_when_client_omits_stateful_tier() {
        let (server_net, mut captured) = start_capturing_relay("testnet-v1.0").await;
        let (addr, _) = server_net.address();

        let connect_config = ConnectConfig {
            genesis_id: "testnet-v1.0".to_string(),
            // table_size = 0 -> advertise_vote_compression sets only the
            // stateless COMPRESSED_VOTE_VPACK bit, no stateful tier.
            our_features: advertise_vote_compression(true, 0),
            ..ConnectConfig::default()
        };
        let client_handle = try_connect(&addr, &connect_config)
            .await
            .expect("client connects to inbound relay");

        let features = client_handle.features();
        assert!(features.contains(PeerFeatureFlags::COMPRESSED_VOTE_VPACK));
        assert!(
            !features.has_stateful_vpack(),
            "no stateful tier should be negotiated: {features:?}"
        );

        let vote_to_server = sample_vote_msgpack(3000);
        client_handle
            .send(OutgoingMessage::new(
                Tag::AgreementVote,
                vote_to_server.clone(),
            ))
            .expect("send from client");

        let received = tokio::time::timeout(Duration::from_secs(5), captured.recv())
            .await
            .expect("server captured a vote before timeout")
            .expect("capture channel open");
        assert_eq!(received, vote_to_server);

        server_net.stop().await;
    }

    /// The server's 101 response must always carry the server's own full
    /// advertised feature set on `X-Algorand-Peer-Features`, regardless of
    /// what the client requested — mirrors go-algorand's `ServeHTTP`
    /// (`setHeaders(responseHeader, matchingVersion, wn)`), which is
    /// unconditional on the client's own header. Performs the raw WebSocket
    /// handshake directly (rather than via `try_connect`, which only
    /// exposes the already-intersected feature set) so the response
    /// header's raw content can be inspected.
    #[tokio::test]
    async fn inbound_response_always_advertises_full_server_feature_set() {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        let (server_net, _captured) = start_capturing_relay("testnet-v1.0").await;
        let (addr, _) = server_net.address();

        // Client advertises nothing (no `X-Algorand-Peer-Features` header
        // at all) — the server's response must still advertise its own
        // full set unconditionally.
        let url = crate::connect::build_gossip_url(&addr, "testnet-v1.0").unwrap();
        let mut request = url.into_client_request().expect("valid request");
        request.headers_mut().insert(
            HeaderName::from_static("x-algorand-version"),
            "2.2".parse().unwrap(),
        );
        request.headers_mut().insert(
            HeaderName::from_static("x-algorand-noderandom"),
            "12345".parse().unwrap(),
        );
        request.headers_mut().insert(
            HeaderName::from_static("x-algorand-genesis"),
            "testnet-v1.0".parse().unwrap(),
        );

        let (_ws_stream, response) = tokio_tungstenite::connect_async(request)
            .await
            .expect("raw handshake succeeds");

        let features_header = response
            .headers()
            .get(HeaderName::from_static("x-algorand-peer-features"))
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let expected =
            crate::peer_features::encode_peer_features(&advertise_vote_compression(true, 2048));
        assert_eq!(
            features_header, expected,
            "server response must advertise its own full feature set unconditionally"
        );

        server_net.stop().await;
    }

    // -----------------------------------------------------------------------
    // Issue #1102: explicit WebSocket max_message_size/max_frame_size on
    // the server accept path, matching go's per-tag limits.
    //
    // Before this fix, the axum `WebSocketUpgrade` accepted the connection
    // with tungstenite's own (much larger) default message/frame size
    // ceiling, so an oversized message was fully buffered in memory before
    // `framing::decode_frame`'s per-tag check ever ran. This test proves
    // rejection now happens at the WS layer itself: the raw client
    // (configured with a *larger* ceiling than the server, so it is not
    // the one enforcing the limit) sends a single message over
    // `tag::MAX_MESSAGE_LENGTH`, and the server closes the connection
    // before any application-level frame decoding occurs — a
    // `CaptureHandler` registered for the message's own tag never
    // observes it, and the connection is unusable afterwards.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn oversized_message_is_rejected_at_the_ws_layer_not_just_decode_frame() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use tokio_tungstenite::tungstenite::protocol::{Message, WebSocketConfig};

        let (server_net, mut captured) = start_capturing_relay("testnet-v1.0").await;
        let (addr, _) = server_net.address();

        let url = crate::connect::build_gossip_url(&addr, "testnet-v1.0").unwrap();
        let mut request = url.into_client_request().expect("valid request");
        request.headers_mut().insert(
            HeaderName::from_static("x-algorand-version"),
            "2.2".parse().unwrap(),
        );
        request.headers_mut().insert(
            HeaderName::from_static("x-algorand-noderandom"),
            "12345".parse().unwrap(),
        );
        request.headers_mut().insert(
            HeaderName::from_static("x-algorand-genesis"),
            "testnet-v1.0".parse().unwrap(),
        );

        // The client itself must NOT be the one enforcing the limit, so it
        // is deliberately configured with a ceiling well above the
        // server's — proving any rejection observed is the server's doing.
        let client_config = WebSocketConfig::default()
            .max_message_size(Some(crate::tag::MAX_MESSAGE_LENGTH * 4))
            .max_frame_size(Some(crate::tag::MAX_MESSAGE_LENGTH * 4));
        let (mut ws_stream, _response) =
            tokio_tungstenite::connect_async_with_config(request, Some(client_config), false)
                .await
                .expect("raw handshake succeeds");

        // Build a single oversized message: a valid "AV" tag followed by
        // enough filler to push the *whole message* just over
        // `MAX_MESSAGE_LENGTH`. (AgreementVote's own per-tag limit is far
        // smaller than this, but that is irrelevant here — the point is
        // that the WS layer must never hand this message to
        // `decode_frame` in the first place.)
        let oversized_len = crate::tag::MAX_MESSAGE_LENGTH + 1024;
        let mut oversized = Vec::with_capacity(oversized_len);
        oversized.extend_from_slice(Tag::AgreementVote.as_bytes().as_slice());
        oversized.resize(oversized_len, 0u8);

        // Sending may itself fail immediately (the client's write erroring
        // out as the server resets the connection), or it may succeed and
        // only the subsequent read observes the rejection — either is
        // consistent with WS-layer enforcement, so only fail the test if
        // the send succeeds *and* is followed by a normally-open
        // connection.
        let send_result = ws_stream.send(Message::Binary(oversized.into())).await;

        if send_result.is_ok() {
            // The connection must close (Close frame or a hard error) --
            // it must NOT stay open and simply swallow the oversized
            // message while continuing to serve the peer.
            let next = tokio::time::timeout(Duration::from_secs(5), ws_stream.next())
                .await
                .expect("server responds (with a close/error) before timeout");
            match next {
                None => {}                        // connection closed cleanly
                Some(Err(_)) => {}                // protocol error
                Some(Ok(Message::Close(_))) => {} // explicit close frame
                Some(Ok(other)) => panic!(
                    "expected the server to reject the oversized message at the WS layer, \
                     but the connection stayed open and returned: {other:?}"
                ),
            }
        }

        // Regardless of how the rejection surfaced, the oversized message
        // must never have reached the application-level `CaptureHandler`
        // -- proving it was dropped by the WS layer, not merely accepted
        // and then discarded after `decode_frame`.
        let captured_anything = tokio::time::timeout(Duration::from_millis(500), captured.recv())
            .await
            .ok()
            .flatten();
        assert!(
            captured_anything.is_none(),
            "oversized message must never reach the application-level handler"
        );

        server_net.stop().await;
    }

    // -----------------------------------------------------------------------
    // Issue #1101: wiring `rate_limited_call` into the real outbound dial,
    // and `ConnectionPerformanceMonitor`/`NetworkAdvanceMonitor` into a real
    // disconnect decision.
    // -----------------------------------------------------------------------

    use crate::connect::try_connect_with_phonebook;

    /// `try_connect_with_phonebook` must actually consult the phonebook's
    /// rate limiter before dialing — not just accept a `Phonebook` argument
    /// it ignores. A capacity-1 phonebook window forces the second dial to
    /// the same address to measurably wait, exactly like
    /// `limitcaller::rate_limited_call`'s own
    /// `waits_out_the_rate_limit_window_before_calling` unit test, but
    /// exercised through the *real* `connect.rs` dial call site (a bare TCP
    /// port bound with no listener would prove nothing about wiring — this
    /// dials a real, already-verified relay server end to end).
    #[tokio::test]
    async fn try_connect_with_phonebook_applies_rate_limiting_at_the_real_dial_site() {
        let (server_net, _captured) = start_capturing_relay("testnet-v1.0").await;
        let (addr, _) = server_net.address();

        let window = Duration::from_millis(200);
        let phonebook = Phonebook::new(1, window);
        phonebook.replace_peer_list(std::slice::from_ref(&addr), "default", RELAY_ROLE);

        let connect_config = ConnectConfig {
            genesis_id: "testnet-v1.0".to_string(),
            ..ConnectConfig::default()
        };

        let first = try_connect_with_phonebook(&addr, &connect_config, &phonebook)
            .await
            .expect("first dial succeeds immediately");
        drop(first);

        let start = std::time::Instant::now();
        let second = try_connect_with_phonebook(&addr, &connect_config, &phonebook)
            .await
            .expect("second dial eventually succeeds");
        let elapsed = start.elapsed();
        drop(second);

        assert!(
            elapsed >= window / 2,
            "second dial to a rate-limited address must actually wait, got {elapsed:?}"
        );

        server_net.stop().await;
    }

    /// go's `tryConnect` on `429 Too Many Requests`: the `Retry-After` seconds
    /// (an unsigned 32-bit number, anything else is ignored) keep the address
    /// out of the phonebook's selection.
    #[tokio::test]
    async fn a_relay_that_answers_429_is_not_dialed_again_before_retry_after() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for (header, kept_out) in [
            ("Retry-After: 3600\r\n", true),
            ("Retry-After: 0\r\n", false),
            ("Retry-After: +3600\r\n", false),
            ("Retry-After: 4294967296\r\n", false),
            ("", false),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let server = tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let _ = socket.read(&mut [0u8; 4096]).await.unwrap();
                let reply =
                    format!("HTTP/1.1 429 Too Many Requests\r\n{header}Content-Length: 0\r\n\r\n");
                socket.write_all(reply.as_bytes()).await.unwrap();
            });
            let phonebook = Phonebook::new(10, Duration::from_secs(60));
            phonebook.replace_peer_list(std::slice::from_ref(&addr), "default", RELAY_ROLE);
            let config = ConnectConfig {
                genesis_id: "testnet-v1.0".to_string(),
                ..ConnectConfig::default()
            };
            assert!(try_connect_with_phonebook(&addr, &config, &phonebook)
                .await
                .is_err());
            server.await.unwrap();
            assert_eq!(
                phonebook.get_addresses(10, RELAY_ROLE).is_empty(),
                kept_out,
                "{header:?}"
            );
        }
    }

    /// Real integration test for
    /// [`WebsocketNetwork::check_existing_connections_need_disconnecting`]:
    /// four real outbound connections (to four independent relay servers)
    /// are registered as this network's outgoing peers, the performance
    /// monitor is driven (via its real `notify`/presync-penalty path, not a
    /// mocked field) to a `Stopped` conclusion in which exactly one peer
    /// never delivered a message during presync, and the disconnect
    /// decision must remove precisely that peer from the live peer map.
    #[tokio::test]
    async fn check_existing_connections_need_disconnecting_drops_the_slowest_peer() {
        let config = WebsocketNetworkConfig {
            genesis_id: "testnet-v1.0".to_string(),
            network_id: "testnet".to_string(),
            gossip_fanout: 4,
            ..Default::default()
        };
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        let client_net = Arc::new(WebsocketNetwork::new(config, phonebook));

        // Four independent relay servers so each outbound connection has a
        // distinct remote address (the peer map is keyed by address).
        let mut servers = Vec::new();
        let mut addrs = Vec::new();
        for _ in 0..4 {
            let (server, _captured) = start_capturing_relay("testnet-v1.0").await;
            let (addr, _) = server.address();
            addrs.push(addr);
            servers.push(server);
        }

        for addr in &addrs {
            let connect_config = ConnectConfig {
                genesis_id: "testnet-v1.0".to_string(),
                ..ConnectConfig::default()
            };
            let handle = try_connect(addr, &connect_config)
                .await
                .expect("client connects to relay");
            client_net
                .add_peer(handle, PeerDirection::Outbound, None)
                .await;
        }

        // Drive the monitor's presync-penalty path directly: with 4 peers,
        // `no_msg_peers.len() < len/2` (1 < 2) takes the immediate
        // Stopped-with-penalty branch rather than restarting the timer (see
        // `conn_perf_monitor.rs`'s `notify_presync`). `addrs[3]` never sends
        // a message, so it alone gets the undelivered-message penalty and
        // must be the peer picked for disconnection.
        let silent_peer = addrs[3].clone();
        {
            let mut mon = client_net.conn_perf_monitor.lock().unwrap();
            mon.reset(&addrs, 0);
            mon.notify(&IncomingMessage::new(
                Tag::AgreementVote,
                vec![1],
                addrs[0].clone(),
                1_000_000,
            ));
            mon.notify(&IncomingMessage::new(
                Tag::AgreementVote,
                vec![2],
                addrs[1].clone(),
                2_000_000,
            ));
            mon.notify(&IncomingMessage::new(
                Tag::AgreementVote,
                vec![3],
                addrs[2].clone(),
                3_000_000,
            ));
            // This message both crosses the presync deadline (10s in ns)
            // and is itself from an already-seen peer, so `addrs[3]` is the
            // only address whose `last_msg_time` never advanced.
            mon.notify(&IncomingMessage::new(
                Tag::AgreementVote,
                vec![4],
                addrs[0].clone(),
                10_000_000_000,
            ));
            assert_eq!(
                mon.stage(),
                crate::conn_perf_monitor::PmStage::Stopped,
                "synthetic message sequence must reach Stopped"
            );
        }

        let disconnected = client_net.check_existing_connections_need_disconnecting(4);
        assert!(disconnected, "the slowest peer must be disconnected");

        let peers = client_net.peers.read().await;
        assert!(
            !peers.contains_key(&silent_peer),
            "the peer that never sent a message during presync must be removed"
        );
        assert_eq!(
            peers.len(),
            3,
            "exactly one peer should have been disconnected"
        );
        drop(peers);

        for server in servers {
            server.stop().await;
        }
    }

    /// Below `target_conn_count`, the disconnect check must not drop any
    /// peer for performance reasons — it resets the monitor and falls back
    /// to the clique-resolution check, which (with a freshly-created
    /// network-advance monitor) declines to disconnect.
    #[tokio::test]
    async fn check_existing_connections_need_disconnecting_below_target_does_not_drop_peers() {
        let net = WebsocketNetwork::with_defaults("test", "test");
        // No peers at all, but target is the default gossip fanout (4).
        let disconnected = net.check_existing_connections_need_disconnecting(4);
        assert!(!disconnected);
    }

    /// Issue #1105: `check_existing_connections_need_disconnecting` must
    /// only ever disconnect a peer marked `throttled_outgoing_connection`
    /// — mirroring go's
    /// `if wsPeer.throttledOutgoingConnection && leastPerformingPeer == nil`
    /// loop, which walks `peer_statistics` worst-first and picks the first
    /// *eligible* entry, not necessarily the single worst peer overall.
    ///
    /// `gossip_fanout: 2` on a non-relay node seeds
    /// `throttled_outgoing_connections` to 2 (go:
    /// `wsNetwork.go:704-712`), so only the first two of four connected
    /// peers are eligible. [`ConnectionPerformanceMonitor::force_stopped_with_delays`]
    /// deterministically assigns `addrs[3]` (connected 4th, ineligible) the
    /// single worst delay and `addrs[1]` (connected 2nd, eligible) the
    /// second-worst — a real `notify`/presync run can only ever produce one
    /// nonzero delay per cycle, so it can't build this two-distinct-delays
    /// scenario (see
    /// `check_existing_connections_need_disconnecting_drops_the_slowest_peer`
    /// for that simpler, single-delay case).
    #[tokio::test]
    async fn check_existing_connections_need_disconnecting_skips_ineligible_worst_peer() {
        let config = WebsocketNetworkConfig {
            genesis_id: "testnet-v1.0".to_string(),
            network_id: "testnet".to_string(),
            gossip_fanout: 2,
            ..Default::default()
        };
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        let client_net = Arc::new(WebsocketNetwork::new(config, phonebook));

        let mut servers = Vec::new();
        let mut addrs = Vec::new();
        for _ in 0..4 {
            let (server, _captured) = start_capturing_relay("testnet-v1.0").await;
            let (addr, _) = server.address();
            addrs.push(addr);
            servers.push(server);
        }

        for addr in &addrs {
            let connect_config = ConnectConfig {
                genesis_id: "testnet-v1.0".to_string(),
                ..ConnectConfig::default()
            };
            let handle = try_connect(addr, &connect_config)
                .await
                .expect("client connects to relay");
            client_net
                .add_peer(handle, PeerDirection::Outbound, None)
                .await;
        }

        // Sanity-check the eligibility assignment itself before exercising
        // the disconnect decision: only the first two connections reserved
        // a throttled slot.
        {
            let peers = client_net.peers.read().await;
            assert!(peers[&addrs[0]].throttled_outgoing_connection);
            assert!(peers[&addrs[1]].throttled_outgoing_connection);
            assert!(!peers[&addrs[2]].throttled_outgoing_connection);
            assert!(!peers[&addrs[3]].throttled_outgoing_connection);
        }

        let worst_ineligible = addrs[3].clone();
        let second_worst_eligible = addrs[1].clone();
        {
            let mut mon = client_net.conn_perf_monitor.lock().unwrap();
            mon.force_stopped_with_delays(&[
                (addrs[0].clone(), 0),
                (second_worst_eligible.clone(), 5_000_000_000),
                (addrs[2].clone(), 0),
                (worst_ineligible.clone(), 10_000_000_000),
            ]);
        }

        let disconnected = client_net.check_existing_connections_need_disconnecting(4);
        assert!(
            disconnected,
            "an eligible peer must still be disconnected even though the worst \
             overall peer is ineligible"
        );

        let peers = client_net.peers.read().await;
        assert!(
            !peers.contains_key(&second_worst_eligible),
            "the worst *eligible* peer must be the one disconnected"
        );
        assert!(
            peers.contains_key(&worst_ineligible),
            "the worst peer overall must survive — it never held a throttled slot"
        );
        assert_eq!(peers.len(), 3);
        drop(peers);

        for server in servers {
            server.stop().await;
        }
    }

    /// Issue #1105: when *no* outgoing peer is eligible (none hold a
    /// throttled slot), the performance-based disconnect must not fire at
    /// all — even though a peer with a nonzero delay exists — and must fall
    /// back to [`WebsocketNetwork::check_network_advance_disconnect`]
    /// (which itself declines, since the network-advance monitor was just
    /// created).
    #[tokio::test]
    async fn check_existing_connections_need_disconnecting_drops_nobody_when_none_eligible() {
        let config = WebsocketNetworkConfig {
            genesis_id: "testnet-v1.0".to_string(),
            network_id: "testnet".to_string(),
            gossip_fanout: 0,
            ..Default::default()
        };
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        let client_net = Arc::new(WebsocketNetwork::new(config, phonebook));

        let mut servers = Vec::new();
        let mut addrs = Vec::new();
        for _ in 0..2 {
            let (server, _captured) = start_capturing_relay("testnet-v1.0").await;
            let (addr, _) = server.address();
            addrs.push(addr);
            servers.push(server);
        }

        for addr in &addrs {
            let connect_config = ConnectConfig {
                genesis_id: "testnet-v1.0".to_string(),
                ..ConnectConfig::default()
            };
            let handle = try_connect(addr, &connect_config)
                .await
                .expect("client connects to relay");
            client_net
                .add_peer(handle, PeerDirection::Outbound, None)
                .await;
        }

        {
            let peers = client_net.peers.read().await;
            assert!(
                !peers[&addrs[0]].throttled_outgoing_connection,
                "gossip_fanout: 0 must seed zero throttled slots"
            );
            assert!(!peers[&addrs[1]].throttled_outgoing_connection);
        }

        {
            let mut mon = client_net.conn_perf_monitor.lock().unwrap();
            mon.force_stopped_with_delays(&[
                (addrs[0].clone(), 10_000_000_000),
                (addrs[1].clone(), 0),
            ]);
        }

        let disconnected = client_net.check_existing_connections_need_disconnecting(2);
        assert!(
            !disconnected,
            "no peer is eligible, so nothing should be disconnected"
        );

        let peers = client_net.peers.read().await;
        assert_eq!(peers.len(), 2, "both peers must remain connected");
        drop(peers);

        for server in servers {
            server.stop().await;
        }
    }

    /// Issue #1105: the throttled-slot counter itself must mirror go's
    /// decrement-and-restore-on-failure semantics
    /// (`wn.throttledOutgoingConnections.Add(int32(-1)) >= 0`) — reserving
    /// beyond capacity must not leave the counter permanently negative, and
    /// releasing a slot (peer close) must give it back so a later
    /// connection can reserve it again.
    #[test]
    fn throttled_slot_reserve_and_release_mirrors_go_counter_semantics() {
        let counter = AtomicI32::new(1);

        // First reservation succeeds (counter: 1 -> 0).
        assert!(reserve_throttled_slot(&counter));
        assert_eq!(counter.load(Ordering::SeqCst), 0);

        // Second reservation fails and restores the counter rather than
        // leaving it at -1 (go: `wn.throttledOutgoingConnections.Add(1)` in
        // the `else` branch).
        assert!(!reserve_throttled_slot(&counter));
        assert_eq!(counter.load(Ordering::SeqCst), 0);

        // Releasing a slot that *was* held gives it back.
        release_throttled_slot_if_held(&counter, true);
        assert_eq!(counter.load(Ordering::SeqCst), 1);

        // Releasing a slot that was *not* held is a no-op.
        release_throttled_slot_if_held(&counter, false);
        assert_eq!(counter.load(Ordering::SeqCst), 1);
    }

    /// Issue #1316: `DisableOutgoingConnectionThrottling` overrides the
    /// `gossip_fanout`/relay-mode seed to `0` regardless of its value,
    /// exactly like go's `Start()` (`network/wsNetwork.go:711-713`):
    /// `if wn.config.DisableOutgoingConnectionThrottling {
    /// wn.throttledOutgoingConnections.Store(0) }`, applied *after* the
    /// seeding this same test area's
    /// `throttled_outgoing_connections_seeded_from_gossip_fanout_and_relay_mode`
    /// pins.
    #[test]
    fn disable_outgoing_connection_throttling_forces_seed_to_zero() {
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));

        let non_relay = WebsocketNetwork::new(
            WebsocketNetworkConfig {
                gossip_fanout: 5,
                relay_messages: false,
                net_address: None,
                disable_outgoing_connection_throttling: true,
                ..Default::default()
            },
            Arc::clone(&phonebook),
        );
        assert_eq!(
            non_relay
                .throttled_outgoing_connections
                .load(Ordering::SeqCst),
            0,
            "DisableOutgoingConnectionThrottling must force the seed to 0 even though \
             gossip_fanout alone would seed 5"
        );

        let relay = WebsocketNetwork::new(
            WebsocketNetworkConfig {
                gossip_fanout: 5,
                relay_messages: true,
                net_address: Some("127.0.0.1:0".to_string()),
                disable_outgoing_connection_throttling: true,
                ..Default::default()
            },
            Arc::clone(&phonebook),
        );
        assert_eq!(
            relay.throttled_outgoing_connections.load(Ordering::SeqCst),
            0,
            "DisableOutgoingConnectionThrottling must force the seed to 0 for relays too"
        );
    }

    /// Issue #1105: `throttled_outgoing_connections` must be seeded from
    /// `gossip_fanout` and relay-mode exactly like go's `Start()`
    /// (`network/wsNetwork.go:704-712`): half of `gossip_fanout` (rounded
    /// down) for a relay, all of it for a non-relay.
    #[test]
    fn throttled_outgoing_connections_seeded_from_gossip_fanout_and_relay_mode() {
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));

        let non_relay = WebsocketNetwork::new(
            WebsocketNetworkConfig {
                gossip_fanout: 5,
                relay_messages: false,
                net_address: None,
                ..Default::default()
            },
            Arc::clone(&phonebook),
        );
        assert_eq!(
            non_relay
                .throttled_outgoing_connections
                .load(Ordering::SeqCst),
            5
        );

        let relay = WebsocketNetwork::new(
            WebsocketNetworkConfig {
                gossip_fanout: 5,
                relay_messages: true,
                net_address: Some("127.0.0.1:0".to_string()),
                ..Default::default()
            },
            Arc::clone(&phonebook),
        );
        assert_eq!(
            relay.throttled_outgoing_connections.load(Ordering::SeqCst),
            2,
            "relay seeding must floor-divide gossip_fanout by 2"
        );
    }

    #[test]
    fn check_network_advance_disconnect_no_peers_returns_false() {
        let net = WebsocketNetwork::with_defaults("test", "test");
        let disconnected = net.check_network_advance_disconnect(&[], Duration::from_millis(1));
        assert!(!disconnected);
    }

    #[test]
    fn check_network_advance_disconnect_within_interval_does_not_disconnect() {
        let net = WebsocketNetwork::with_defaults("test", "test");
        let peer: Arc<dyn Peer> = Arc::new(PeerRef {
            addr: "10.0.0.1:4160".to_string(),
        });
        // Freshly constructed NetworkAdvanceMonitor's clock starts "now", so
        // a generous interval must decline to disconnect.
        let disconnected = net.check_network_advance_disconnect(&[peer], Duration::from_secs(300));
        assert!(!disconnected);
    }

    #[tokio::test]
    async fn check_network_advance_disconnect_disconnects_after_interval_elapses() {
        let net = WebsocketNetwork::with_defaults("test", "test");
        let peer_addr = "10.0.0.1:4160".to_string();
        let peer: Arc<dyn Peer> = Arc::new(PeerRef {
            addr: peer_addr.clone(),
        });

        tokio::time::sleep(Duration::from_millis(5)).await;

        let disconnected = net.check_network_advance_disconnect(
            std::slice::from_ref(&peer),
            Duration::from_millis(1),
        );
        assert!(
            disconnected,
            "a tiny interval that has already elapsed must trigger clique resolution"
        );

        // Mirrors go's `cc.net.OnNetworkAdvance()` at the end of the real
        // function — the watchdog clock must be reset so an immediate
        // second call (interval not yet elapsed again) does not repeat.
        let disconnected_again = net.check_network_advance_disconnect(
            std::slice::from_ref(&peer),
            Duration::from_millis(1),
        );
        assert!(!disconnected_again);
    }

    // -----------------------------------------------------------------------
    // Phase 17 (issue #830) missing-test sweep, batch 4 — network/p2p parity.
    // -----------------------------------------------------------------------

    /// Go: `TestIdentityChallengeNoErrorWhenNotParticipating`
    /// (`network/netidentity_test.go`) — a scheme built with a blank
    /// deduplication name is a permanent no-op: attaching/verifying a
    /// challenge, or handling a malformed response, never errors and never
    /// produces a value.
    ///
    /// algod-rust has no separate "scheme" object with an enable/disable
    /// flag — `ConnectConfig::our_identity_key: Option<SigningKey>` plays
    /// that role structurally: `None` means "not participating" and the
    /// entire netidentity challenge/response/verify exchange
    /// (`connect.rs::try_connect_inner`, steps 2 and 10) is skipped
    /// unconditionally. This is the behavioral port of go's invariant: a
    /// client with no identity key must connect to a real relay (which,
    /// same as go's default `wsNetwork`, does not require identity
    /// participation either) without ever raising an identity-related
    /// error, and the resulting peer must report no identity exchange.
    #[tokio::test]
    async fn client_without_identity_key_connects_without_error() {
        let (server_net, _captured) = start_capturing_relay("testnet-v1.0").await;
        let (addr, _) = server_net.address();

        let connect_config = ConnectConfig {
            genesis_id: "testnet-v1.0".to_string(),
            our_identity_key: None,
            ..ConnectConfig::default()
        };

        let handle = try_connect(&addr, &connect_config)
            .await
            .expect("connecting without an identity key must never error");
        assert!(
            !handle.identity_verified(),
            "no identity key means no identity exchange took place"
        );

        handle.close();
        server_net.stop().await;
    }

    /// Go: `TestPeeringSenderIdentityChallengeOnly` (`network/wsNetwork_test.go:1598`)
    /// — "if only the Sender uses Identity, no identity exchange happens in
    /// the connection." go's test gives the dialing side (`netA`) a
    /// `PublicAddress` (enabling identity) while the accepting side (`netB`)
    /// has none, connects them, and asserts neither side's identity map was
    /// ever populated (`getSetCount() == 0` for both).
    ///
    /// This crate's relay/accept path (`WebsocketNetwork::start_relay_server`,
    /// exercised here via `start_capturing_relay`) has no server-side
    /// identity wiring at all (see `client_without_identity_key_connects_without_error`'s
    /// doc comment above and issue #1133's `DualGossipNode` follow-up note in
    /// `docs/phase17/parity_network.md`), so it structurally never responds
    /// to an identity challenge header — the direct counterpart of go's
    /// "receiver does not participate" half. Driving a real dial with
    /// `our_identity_key: Some(..)` (the "sender-only" half) against that
    /// real relay and asserting `identity_verified() == false` reproduces
    /// go's actual observable outcome: a client that is willing to do
    /// identity but whose peer never answers ends up with no identity
    /// exchange, exactly as go's `getSetCount() == 0` proves no identity was
    /// ever recorded.
    #[tokio::test]
    async fn sender_only_identity_key_yields_no_identity_exchange() {
        let (server_net, _captured) = start_capturing_relay("testnet-v1.0").await;
        let (addr, _) = server_net.address();

        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let connect_config = ConnectConfig {
            genesis_id: "testnet-v1.0".to_string(),
            our_identity_key: Some(signing_key),
            ..ConnectConfig::default()
        };

        let handle = try_connect(&addr, &connect_config)
            .await
            .expect("a relay that ignores the identity challenge must not fail the handshake");
        assert!(
            !handle.identity_verified(),
            "sender-only identity (relay never answers the challenge) must not yield a \
             verified identity, mirroring go's getSetCount() == 0 on both sides"
        );
        assert!(handle.identity().is_none());

        handle.close();
        server_net.stop().await;
    }

    /// A minimal counting [`IdentityDedupHook`], mirroring go's
    /// `mockIdentityTracker.getSetCount()` — used by the two tests below to
    /// prove a relay's identity claim table was (or, in these "no identity
    /// exchange" scenarios, was *not*) ever consulted.
    #[derive(Default)]
    struct CountingDedupHook {
        claim_calls: std::sync::atomic::AtomicUsize,
    }

    impl CountingDedupHook {
        fn claim_count(&self) -> usize {
            self.claim_calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl IdentityDedupHook for CountingDedupHook {
        fn claim(&self, _conn: &str, _identity: ed25519_dalek::VerifyingKey) -> bool {
            self.claim_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            true
        }

        fn release(&self, _conn: &str, _identity: &ed25519_dalek::VerifyingKey) {}
    }

    /// Go: `TestPeeringReceiverIdentityChallengeOnly` (`network/wsNetwork_test.go:1669`)
    /// — "if only the Receiver Uses Identity, no identity exchange happens
    /// in the connection." Complements `sender_only_identity_key_yields_no_identity_exchange`
    /// above (the opposite direction, where the *dialer* has identity but
    /// the relay never wires up any accept-side identity handling at all):
    /// here the relay DOES have identity wired via [`WebsocketNetwork::set_identity`]
    /// (issue #1445's `gossip_upgrade_handler`/`handle_gossip_websocket`),
    /// but the dialer never attaches an `X-Algorand-IdentityChallenge`
    /// header (`ConnectConfig::our_identity_key` left `None`) — go's
    /// dial-side `identityScheme.AttachChallenge` never runs when the
    /// dialer's own `PublicAddress` is empty, mirrored here by simply not
    /// configuring `our_identity_key`. `gossip_upgrade_handler`'s
    /// `headers.get(...IDENTITYCHALLENGE...)?` lookup (`ws_network.rs`)
    /// short-circuits to `None` when that header is absent, so
    /// `identity_pending` is never populated and the dedup hook is never
    /// consulted — matching go's `getSetCount() == 0` on both sides.
    #[tokio::test]
    async fn receiver_only_identity_key_yields_no_identity_exchange() {
        use crate::connect::try_connect;

        let (server_net, _captured) = start_capturing_relay("testnet-v1.0").await;
        let (addr, _) = server_net.address();

        let relay_signing_key = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let hook = Arc::new(CountingDedupHook::default());
        server_net.set_identity(relay_signing_key, hook.clone());

        // Dialer has no identity key at all -- mirrors go's netA with an
        // empty `PublicAddress` (so `identityScheme` is nil and
        // `AttachChallenge` never runs).
        let connect_config = ConnectConfig {
            genesis_id: "testnet-v1.0".to_string(),
            ..ConnectConfig::default()
        };

        let handle = try_connect(&addr, &connect_config).await.expect(
            "a relay with identity configured must still accept a dialer that sends no \
             identity challenge",
        );
        assert!(
            !handle.identity_verified(),
            "receiver-only identity (dialer never attaches a challenge) must not yield a \
             verified identity, mirroring go's getSetCount() == 0 on both sides"
        );
        assert!(handle.identity().is_none());

        // Give the relay's inbound accept/read path a moment to run --
        // identity handling happens inside `gossip_upgrade_handler` before
        // the 101 response is even sent, so this is generous, not required
        // for correctness.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            hook.claim_count(),
            0,
            "the relay's dedup hook must never be consulted when the dialer never attaches \
             an identity challenge header"
        );
        assert_eq!(
            server_net.peer_count().await,
            1,
            "peering must still succeed even though no identity exchange happened"
        );

        handle.close();
        server_net.stop().await;
    }

    /// Issue #2704: with dedup names set (go `NetIdentityDedupNames(
    /// PublicAddress)`), a challenge naming one of them is answered even
    /// though it is not the bound address, and one naming only the bound
    /// address is not (go matches the dedup names alone).
    #[tokio::test]
    async fn identity_addresses_replace_the_bound_address_for_the_match() {
        use crate::connect::try_connect;

        let (server_net, _captured) = start_capturing_relay("testnet-v1.0").await;
        let (addr, _) = server_net.address();
        let port = addr.rsplit(':').next().expect("port").to_string();
        let public = format!("localhost:{port}");
        server_net.set_identity(
            ed25519_dalek::SigningKey::from_bytes(&[21u8; 32]),
            Arc::new(CountingDedupHook::default()),
        );
        server_net.set_identity_addresses(vec![public.clone()]);
        let dial = |seed: u8| ConnectConfig {
            genesis_id: "testnet-v1.0".to_string(),
            our_identity_key: Some(ed25519_dalek::SigningKey::from_bytes(&[seed; 32])),
            ..ConnectConfig::default()
        };

        let by_public = try_connect(&public, &dial(22)).await.expect("peering");
        assert!(
            by_public.identity_verified(),
            "a challenge naming the PublicAddress must be answered"
        );
        let by_bound = try_connect(&addr, &dial(23)).await.expect("peering");
        assert!(
            !by_bound.identity_verified(),
            "with a PublicAddress, the bound address is not a dedup name"
        );
        by_public.close();
        by_bound.close();
        server_net.stop().await;
    }

    /// Issue #2705: a peer dialed by host name is routed by the IP of its
    /// connection (go `wsPeer.ipAddr()`), and the messages read from it carry
    /// that routing address.
    #[tokio::test]
    async fn a_peer_dialed_by_name_is_routed_by_its_connection_ip() {
        use crate::connect::try_connect;

        let (server_net, _captured) = start_capturing_relay("testnet-v1.0").await;
        let (addr, _) = server_net.address();
        let port = addr.rsplit(':').next().expect("port");
        let handle = try_connect(
            &format!("localhost:{port}"),
            &ConnectConfig {
                genesis_id: "testnet-v1.0".to_string(),
                ..ConnectConfig::default()
            },
        )
        .await
        .expect("peering");
        let routing = Peer::routing_addr(&handle).to_vec();
        // localhost is 127.0.0.1 or ::1 (go: the low 4 bytes, 0.0.0.1)
        assert!(
            routing == vec![127, 0, 0, 1] || routing == vec![0, 0, 0, 1],
            "routed by the connection's IP, not the name: {routing:?}"
        );
        assert_eq!(handle.sender().routing_addr(), routing.as_slice());
        let msg = crate::message::IncomingMessage::with_peer(
            Tag::ProposalPayload,
            vec![1],
            "localhost".to_string(),
            0,
            Arc::new(handle.sender()),
        );
        assert_eq!(msg.sender_routing_addr, Some(routing));
        handle.close();
        server_net.stop().await;
    }

    /// Go: `TestPeeringIncorrectDeduplicationName` (`network/wsNetwork_test.go:1755`)
    /// — "if the receiver can't match the Address in the challenge to its
    /// PublicAddress, identities aren't exchanged, but peering continues."
    /// go constructs this by giving the *receiving* side a `PublicAddress`
    /// that doesn't match the address the dialer actually used to reach it
    /// (`"no:3333"` vs. its real bound address), so
    /// `identityChallengePublicKeyScheme.VerifyRequestAndAttachResponse`'s
    /// address-consistency check fails and the receiver skips attaching a
    /// response, even though it does have identity wired up.
    ///
    /// This crate's equivalent check lives in
    /// `identity::verify_challenge_and_respond` (called from
    /// `gossip_upgrade_handler`): it verifies the challenge's embedded
    /// `public_address` (the address the *dialer* claims it dialed) against
    /// [`WebsocketNetwork::own_addresses`] (the relay's configured
    /// `net_address` plus its actual bound `listen_addr`) and returns
    /// `IdentityError::AddressNotMatched` on a mismatch — which
    /// `gossip_upgrade_handler` treats as "skip identity, but let the
    /// connection through" (its `Err(e) => { ...; None }` arm), exactly
    /// mirroring go's "peering continues" outcome.
    ///
    /// Reproduced here with a real dialer that has identity configured but
    /// reaches the relay through a hostname alias (`localhost:<port>`)
    /// instead of the relay's actual bound address (`127.0.0.1:<port>`) —
    /// a real, live "the name the dialer claims doesn't match who actually
    /// answered" mismatch, the same shape as go's inconsistent
    /// `PublicAddress`, without needing this crate to support a
    /// `PublicAddress`-style config override just to construct it.
    #[tokio::test]
    async fn incorrect_dedup_name_skips_identity_but_peering_continues() {
        use crate::connect::try_connect;

        let (server_net, _captured) = start_capturing_relay("testnet-v1.0").await;
        let (addr, _) = server_net.address();

        let relay_signing_key = ed25519_dalek::SigningKey::from_bytes(&[13u8; 32]);
        let hook = Arc::new(CountingDedupHook::default());
        server_net.set_identity(relay_signing_key, hook.clone());

        // Dial through a hostname alias for the same loopback address --
        // resolves to the same relay over TCP, but its string form
        // ("localhost:<port>") is not in `own_addresses()`
        // ("127.0.0.1:0" configured + the real "127.0.0.1:<port>" bound
        // address), reproducing go's "claimed address doesn't match my
        // PublicAddress" mismatch on a live connection.
        let port = addr
            .rsplit(':')
            .next()
            .expect("relay address must have a port");
        let alias_addr = format!("localhost:{port}");

        let dialer_signing_key = ed25519_dalek::SigningKey::from_bytes(&[14u8; 32]);
        let connect_config = ConnectConfig {
            genesis_id: "testnet-v1.0".to_string(),
            our_identity_key: Some(dialer_signing_key),
            ..ConnectConfig::default()
        };

        let handle = try_connect(&alias_addr, &connect_config).await.expect(
            "an address-mismatched identity challenge must not fail the handshake -- \
             peering must continue",
        );
        assert!(
            !handle.identity_verified(),
            "a challenge whose claimed address doesn't match the relay's own_addresses() \
             must not yield a verified identity"
        );
        assert!(handle.identity().is_none());

        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            hook.claim_count(),
            0,
            "the relay's dedup hook must never be consulted when the challenge's address \
             doesn't match the relay's own address"
        );
        assert_eq!(
            server_net.peer_count().await,
            1,
            "peering must still succeed despite the address mismatch"
        );

        handle.close();
        server_net.stop().await;
    }

    /// Go: `TestMaxHeaderSize` (`network/wsNetwork_test.go:4077`) —
    /// `ConnectConfig::max_header_bytes` caps the HTTP upgrade response
    /// header size on the outbound dial (issue #1158). Ported as three
    /// phases against a real relay, exactly like go's test: the default cap
    /// connects fine, a too-small cap rejects the same connection, and `0`
    /// disables the check again.
    #[tokio::test]
    async fn max_header_size_caps_outbound_dial_header_bytes() {
        let (server_net, _captured) = start_capturing_relay("testnet-v1.0").await;
        let (addr, _) = server_net.address();

        // Phase 1: the default cap (matching go's real default) connects
        // normally — a real relay's handshake response headers are far
        // smaller than 4096 bytes.
        let default_config = ConnectConfig {
            genesis_id: "testnet-v1.0".to_string(),
            ..ConnectConfig::default()
        };
        let handle = try_connect(&addr, &default_config)
            .await
            .expect("default max_header_bytes must not reject a normal handshake");
        handle.close();

        // Phase 2: a cap far smaller than any real handshake response's
        // headers must reject the connection (go: `netA.wsMaxHeaderBytes =
        // 128`).
        // Even a bare `HTTP/1.1 101 Switching Protocols\r\n` status line
        // alone is 35 bytes, well before any of the mandatory `Upgrade`/
        // `Connection`/`Sec-WebSocket-Accept` headers or algod-rust's own
        // Algorand handshake headers (genesis ID, node random, peer
        // features, ...) are even counted — so 16 bytes is well below what
        // any real relay response can possibly fit under, unlike go's test
        // (128 bytes), which only needs to beat gorilla's default response
        // shape.
        let tiny_cap_config = ConnectConfig {
            genesis_id: "testnet-v1.0".to_string(),
            max_header_bytes: 16,
            ..ConnectConfig::default()
        };
        let result = try_connect(&addr, &tiny_cap_config).await;
        match result {
            Err(crate::errors::WsConnectError::HeaderTooLarge { max: 16 }) => {}
            Err(e) => panic!("expected HeaderTooLarge {{ max: 16 }}, got a different error: {e}"),
            Ok(handle) => {
                handle.close();
                panic!(
                    "a 16-byte cap must reject a real relay's handshake headers, but it connected"
                )
            }
        }

        // Phase 3: `max_header_bytes = 0` disables the check again (go:
        // `netA.wsMaxHeaderBytes = 0`), so the same relay connects fine.
        let disabled_config = ConnectConfig {
            genesis_id: "testnet-v1.0".to_string(),
            max_header_bytes: 0,
            ..ConnectConfig::default()
        };
        let handle = try_connect(&addr, &disabled_config)
            .await
            .expect("max_header_bytes = 0 must disable the cap");
        handle.close();

        server_net.stop().await;
    }

    /// Go: `TestGetPeersFiltersSelf` (`network/p2pNetwork_test.go`) — a
    /// node's own address, even if present in its peer store, must never
    /// come back out of `GetPeers`.
    ///
    /// algod-rust's `WebsocketNetwork` enforces this earlier and more
    /// strongly than go's phonebook-level filter: a connection whose
    /// advertised `NodeRandom` matches our own is rejected outright at the
    /// handshake (`WsConnectError::SelfLoop`, HTTP 508 — already unit
    /// tested for the header-validation layer by
    /// `validate_incoming_self_loop_rejected`), so a self-dial can never
    /// reach the point of being registered as a peer in the first place.
    /// This test proves that end-to-end: dialing a relay using that same
    /// relay's own `node_random` is rejected, and `get_peers` for every
    /// connected-peer option stays empty afterward — self can never appear
    /// in the result, matching go's guarantee via a different mechanism.
    #[tokio::test]
    async fn self_dial_is_rejected_and_never_appears_in_get_peers() {
        let (server_net, _captured) = start_capturing_relay("testnet-v1.0").await;
        let (addr, _) = server_net.address();

        let self_node_random: u64 = server_net
            .node_random()
            .parse()
            .expect("node_random is always a valid u64 string");

        let connect_config = ConnectConfig {
            genesis_id: "testnet-v1.0".to_string(),
            node_random: self_node_random,
            ..ConnectConfig::default()
        };

        let result = try_connect(&addr, &connect_config).await;
        assert!(
            matches!(result, Err(crate::errors::WsConnectError::SelfLoop)),
            "a self-dial (matching NodeRandom) must be rejected as a loop, got: {:?}",
            result.is_ok()
        );

        for option in [PeerOption::PeersConnectedIn, PeerOption::PeersConnectedOut] {
            let peers = server_net.get_peers(&[option]);
            assert!(
                peers.is_empty(),
                "self must never appear among {option:?}, got {} entries",
                peers.len()
            );
        }

        server_net.stop().await;
    }

    /// Go: `TestNumOutgoingPending` (`network/wsNetwork_test.go`) — the
    /// `tryConnectAddrs` reservation map dedupes concurrent outbound dial
    /// attempts to the same address: a second reservation for an address
    /// already being dialed fails, and `numOutgoingPending()` only counts
    /// distinct in-flight addresses.
    ///
    /// algod-rust's `mesh_connect` (`ws_network.rs`) uses the equivalent
    /// `connecting: Mutex<HashSet<String>>` guard directly (see the "Skip
    /// if already connected or connecting" check just above where
    /// addresses are reserved for dialing) rather than exposing a separate
    /// reserve/release API, so this test exercises the underlying
    /// `HashSet` invariant it relies on: inserting the same address twice
    /// is a no-op (the second `insert` call reports "already present"),
    /// and removing it makes room for a fresh reservation again — the same
    /// dedup guarantee go's paired map entries provide.
    #[tokio::test]
    async fn connecting_set_dedupes_pending_outgoing_reservations() {
        let net = WebsocketNetwork::with_defaults("test", "test");

        {
            let mut connecting = net.connecting.lock().await;
            assert!(connecting.is_empty());

            assert!(
                connecting.insert("127.0.0.1:4161".to_string()),
                "first reservation for an address must succeed"
            );
            assert_eq!(connecting.len(), 1);

            assert!(
                connecting.insert("127.0.0.1:4162".to_string()),
                "reservation for a distinct address must succeed independently"
            );
            assert_eq!(connecting.len(), 2);

            // Re-reserving an address already being dialed must fail --
            // `HashSet::insert` returns false without inserting a duplicate.
            assert!(
                !connecting.insert("127.0.0.1:4161".to_string()),
                "re-reserving an address already being dialed must not succeed"
            );
            assert_eq!(
                connecting.len(),
                2,
                "count must not change after a failed reservation"
            );
        }

        {
            let mut connecting = net.connecting.lock().await;
            assert!(connecting.remove("127.0.0.1:4161"));
            assert_eq!(connecting.len(), 1);
            assert!(connecting.remove("127.0.0.1:4162"));
            assert!(
                connecting.is_empty(),
                "map must be empty after all releases"
            );
        }
    }

    /// Go: `TestWebsocketNetworkStartZeroIncomingDoesNotListen`
    /// (`network/wsNetwork_test.go:287`) — with `IncomingConnectionsLimit
    /// == 0`, go's `wsNetwork.Start()` never binds a TCP listener at all
    /// (`netA.listener` stays `nil`, `Address()` reports `connected ==
    /// false`).
    ///
    /// Previously (issue #1155) `start_relay_server` bound the listener
    /// whenever `net_address` was set, independent of
    /// `incoming_connections_limit`, so a node configured for zero
    /// incoming connections still opened and reported a listening socket
    /// — a real divergence from go's exact behavior. Now the listener
    /// bind is additionally gated on `incoming_connections_limit != 0`,
    /// matching `wn.relayMessages && wn.config.IncomingConnectionsLimit !=
    /// 0` (`network/wsNetwork.go:692`).
    #[tokio::test]
    async fn zero_incoming_connections_limit_does_not_bind_listener() {
        let config = WebsocketNetworkConfig {
            genesis_id: "test".to_string(),
            network_id: "testnet".to_string(),
            net_address: Some("127.0.0.1:0".to_string()),
            relay_messages: true,
            incoming_connections_limit: 0,
            ..Default::default()
        };
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        let net = Arc::new(WebsocketNetwork::new(config, phonebook));
        net.start_relay_server().await.expect("relay server starts");

        // Matching go: no listener bound, so `Address()` reports
        // not-connected.
        let (_addr, connected) = net.address();
        assert!(
            !connected,
            "algod-rust must not bind a listener when incoming_connections_limit == 0, matching go"
        );

        net.stop().await;
    }

    /// Companion to the test above (issue #1155 acceptance criteria):
    /// `incoming_connections_limit == 0` gates the *listener* only —
    /// outbound dialing must still work normally. `start_relay_server`
    /// returning early doesn't touch `mesh_connect`/
    /// `request_connect_outgoing`, which are the outbound-dial path and
    /// don't call `start_relay_server` at all; this test just pins that a
    /// zero-limit, listen-configured network still reports itself ready to
    /// dial out (no listener needed for outbound connections) and that
    /// `net_address` alone doesn't get cleared by the early return.
    #[tokio::test]
    async fn zero_incoming_connections_limit_leaves_outbound_dialing_unaffected() {
        let config = WebsocketNetworkConfig {
            genesis_id: "test".to_string(),
            network_id: "testnet".to_string(),
            net_address: Some("127.0.0.1:0".to_string()),
            relay_messages: true,
            incoming_connections_limit: 0,
            ..Default::default()
        };
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        let net = Arc::new(WebsocketNetwork::new(config, phonebook));
        net.start_relay_server().await.expect("relay server starts");

        // No listener bound...
        let (_addr, connected) = net.address();
        assert!(!connected);

        // ...but the config driving outbound dialing (mesh_connect) is
        // untouched: relay_messages / incoming_connections_limit are still
        // exactly what the caller configured, and the network is not in
        // any error/stopped state that would block `mesh_connect`.
        assert!(net.effective_relay_messages());
        assert_eq!(net.config.incoming_connections_limit, 0);

        net.stop().await;
    }

    // -----------------------------------------------------------------------
    // wantTXGossip role-transition narrowing (issue #1156)
    //
    // Ports go's TestWebsocketNetworkTXMessageOfInterestForceTx/_NPN/_PN
    // (network/wsNetwork_test.go:3286,3369,3474). netA is a plain listening
    // node that broadcasts a handful of AV/PP/TX/VB messages; netB is the
    // dialing side under test, whose TX-gossip subscription this issue's fix
    // narrows/widens based on role. Verified via netB's *own* received
    // message counts, mirroring go's approach of counting what actually
    // arrived rather than inspecting internal filter state directly.
    // -----------------------------------------------------------------------
    mod want_tx_gossip_tests {
        use super::*;
        use crate::connect::try_connect_with_phonebook;
        use crate::handler::MessageHandler;
        use crate::message::IncomingMessage;
        use std::collections::HashMap as StdHashMap;
        use std::sync::atomic::AtomicU32;
        use std::sync::Mutex as StdMutex;

        /// Counts arrivals per tag and notifies `done` once `expected_total`
        /// messages have arrived (any tag) — mirrors go's `msgCounters` map
        /// + `messageArriveWg` pairing.
        struct CountingHandler {
            counts: Arc<StdMutex<StdHashMap<Tag, u32>>>,
            remaining: Arc<AtomicU32>,
            done: Arc<tokio::sync::Notify>,
        }

        #[async_trait]
        impl MessageHandler for CountingHandler {
            async fn handle(&self, msg: IncomingMessage) -> OutgoingMessage {
                {
                    let mut counts = self.counts.lock().expect("counts lock poisoned");
                    *counts.entry(msg.tag).or_insert(0) += 1;
                }
                if self.remaining.fetch_sub(1, Ordering::SeqCst) == 1 {
                    self.done.notify_one();
                }
                OutgoingMessage {
                    action: ForwardingPolicy::Ignore,
                    tag: msg.tag,
                    payload: Vec::new(),
                    topics: None,
                }
            }
        }

        /// Starts a plain listening `WebsocketNetwork` that netB will dial
        /// into — matches go's `netA := makeTestWebsocketNode(t)`.
        async fn start_net_a(genesis_id: &str) -> Arc<WebsocketNetwork> {
            let config = WebsocketNetworkConfig {
                genesis_id: genesis_id.to_string(),
                network_id: "testnet".to_string(),
                net_address: Some("127.0.0.1:0".to_string()),
                ..Default::default()
            };
            let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
            let net = Arc::new(WebsocketNetwork::new(config, phonebook));
            net.start_relay_server()
                .await
                .expect("netA relay server starts");
            net
        }

        /// Connects `net_b` out to `addr_a` and registers the resulting
        /// peer in `net_b`'s own peer table — the dialing side of go's
        /// `netB.Start()` (whose mesh thread would otherwise perform this
        /// dial), done explicitly so the test doesn't depend on mesh-thread
        /// timing.
        async fn connect_b_to_a(net_b: &Arc<WebsocketNetwork>, addr_a: &str) {
            let connect_config = ConnectConfig {
                genesis_id: net_b.config.genesis_id.clone(),
                messages_of_interest: None,
                ..ConnectConfig::default()
            };
            let handle = try_connect_with_phonebook(addr_a, &connect_config, net_b.phonebook())
                .await
                .expect("netB connects to netA");
            net_b.add_peer(handle, PeerDirection::Outbound, None).await;
        }

        /// Registers a [`CountingHandler`] on `net` for every default
        /// send-message tag (mirrors go's
        /// `for tag := range defaultSendMessageTags { ... }`), returning
        /// the shared counts map and a `Notify` fired once
        /// `expected_total` messages have arrived.
        fn register_counting_handlers(
            net: &Arc<WebsocketNetwork>,
            expected_total: u32,
        ) -> (
            Arc<StdMutex<StdHashMap<Tag, u32>>>,
            Arc<tokio::sync::Notify>,
        ) {
            let counts = Arc::new(StdMutex::new(StdHashMap::new()));
            let done = Arc::new(tokio::sync::Notify::new());
            let remaining = Arc::new(AtomicU32::new(expected_total));
            let dispatch: Vec<TaggedMessageHandler> = Tag::active_tags()
                .into_iter()
                .map(|tag| TaggedMessageHandler {
                    tag,
                    handler: Arc::new(CountingHandler {
                        counts: Arc::clone(&counts),
                        remaining: Arc::clone(&remaining),
                        done: Arc::clone(&done),
                    }),
                })
                .collect();
            net.register_handlers(dispatch);
            (counts, done)
        }

        /// Notifies once, on the first message it handles — used as a
        /// one-shot arrival fence.
        struct NotifyHandler {
            notify: Arc<tokio::sync::Notify>,
        }

        #[async_trait]
        impl MessageHandler for NotifyHandler {
            async fn handle(&self, msg: IncomingMessage) -> OutgoingMessage {
                self.notify.notify_one();
                OutgoingMessage {
                    action: ForwardingPolicy::Ignore,
                    tag: msg.tag,
                    payload: Vec::new(),
                    topics: None,
                }
            }
        }

        /// Fences on netA having actually applied netB's latest
        /// message-of-interest update, mirroring go's own synchronization
        /// idiom in these tests (`netB.Broadcast(AgreementVoteTag, ...)`
        /// then `messageFilterArriveWg.Wait()`, `network/wsNetwork_test.go`):
        /// `register_message_interest`/`deregister_message_interest` push
        /// the `MI` update on netB's *high-priority* send queue, and the
        /// write loop always drains high-priority before bulk — so an
        /// `AgreementVote` marker broadcast queued (bulk) *after* the MI
        /// update is guaranteed to leave netB, and be processed by netA's
        /// single-threaded read loop, strictly after that update. Once
        /// netA's handler observes the marker, its per-peer
        /// `send_message_tags` for netB is already up to date.
        async fn wait_for_moi_propagation(
            net_a: &Arc<WebsocketNetwork>,
            net_b: &Arc<WebsocketNetwork>,
        ) {
            let notify = Arc::new(tokio::sync::Notify::new());
            net_a.register_handlers(vec![TaggedMessageHandler {
                tag: Tag::AgreementVote,
                handler: Arc::new(NotifyHandler {
                    notify: Arc::clone(&notify),
                }),
            }]);
            net_b
                .broadcast(Tag::AgreementVote, vec![9, 9, 9, 9, 9], false, None)
                .await
                .expect("netB can broadcast the fence marker");
            tokio::time::timeout(Duration::from_secs(5), notify.notified())
                .await
                .expect("netA observed the MOI-fence marker");
        }

        /// Broadcasts `tag` from `net_a` and yields briefly afterward.
        ///
        /// This crate's inbound read loop drains incoming frames into a
        /// per-peer channel ([`crate::ws_peer::MSGS_IN_READ_BUFFER_PER_PEER`]
        /// is private but this mirrors its size) and drops on backpressure
        /// rather than blocking — a deliberate bounded-buffer choice. That
        /// buffer used to be only 10 slots (a literal, semantically
        /// mismatched copy of Go's per-peer *fairness* limit, not a real
        /// capacity — see the constant's doc comment) and a tight loop of
        /// 20 unpaced broadcasts could fill it faster than the consumer
        /// task drains it; that undersizing is exactly what issue #1616
        /// diagnosed as the root cause of a real mainnet consensus halt
        /// (agreement-vote traffic silently dropped under burst load), and
        /// the buffer is now sized with real headroom. Sends here stay
        /// paced regardless, since that keeps this test about
        /// `wantTXGossip` narrowing rather than buffer sizing either way.
        async fn broadcast_paced(net_a: &Arc<WebsocketNetwork>, tag: Tag) {
            net_a
                .broadcast(tag, vec![0, 1, 2, 3, 4], false, None)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        /// Waits (bounded) for `net`'s peer count to reach at least
        /// `expected` — `handle_gossip_websocket` registers an accepted
        /// inbound peer asynchronously (spawned off the axum handshake
        /// task), so a broadcast issued right after the dialing side's
        /// `try_connect` returns can otherwise race ahead of netA's own
        /// peer-table update.
        async fn wait_for_peer_count(net: &Arc<WebsocketNetwork>, expected: usize) {
            for _ in 0..100 {
                if net.peer_count().await >= expected {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("peer count did not reach {expected} in time");
        }

        /// Waits (bounded) for `net`'s `want_tx_gossip()` to reach
        /// `expected`, mirroring go's 100x10ms poll loop in the NPN/PN
        /// tests.
        async fn wait_for_want_tx_gossip(net: &Arc<WebsocketNetwork>, expected: u8) {
            for _ in 0..100 {
                if net.want_tx_gossip() == expected {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!(
                "want_tx_gossip did not reach {expected} in time (last seen {})",
                net.want_tx_gossip()
            );
        }

        /// A [`NodeInfo`] stub that always reports participating — mirrors
        /// go's `participatingNodeInfo`.
        struct ParticipatingNodeInfo;
        impl NodeInfo for ParticipatingNodeInfo {
            fn is_participating(&self) -> bool {
                true
            }
        }

        /// Hands out [`crate::gossip_node::UnicastPeer::closed`] of each sender.
        struct SenderClosed(tokio::sync::mpsc::UnboundedSender<CancellationToken>);

        #[async_trait]
        impl MessageHandler for SenderClosed {
            async fn handle(&self, msg: IncomingMessage) -> OutgoingMessage {
                let sender = msg.respond_to.as_ref().expect("a message has a sender");
                let _ = self.0.send(sender.closed());
                OutgoingMessage {
                    action: ForwardingPolicy::Ignore,
                    tag: msg.tag,
                    payload: Vec::new(),
                    topics: None,
                }
            }
        }

        /// A message has its sender on both ends of a connection that the mesh
        /// thread made, and both senders tell when it is closed.
        #[tokio::test]
        async fn senders_tell_when_their_connection_is_closed() {
            let net_a = start_net_a("testnet-v1.0").await;
            let phonebook_b = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
            phonebook_b.replace_peer_list(&[net_a.address().0], "default", RELAY_ROLE);
            let config_b = WebsocketNetworkConfig {
                genesis_id: "testnet-v1.0".to_string(),
                network_id: "testnet".to_string(),
                ..Default::default()
            };
            let net_b = Arc::new(WebsocketNetwork::new(config_b, phonebook_b));
            let (tx, mut senders) = tokio::sync::mpsc::unbounded_channel();
            for net in [&net_a, &net_b] {
                net.register_handlers(vec![TaggedMessageHandler {
                    tag: Tag::AgreementVote,
                    handler: Arc::new(SenderClosed(tx.clone())),
                }]);
            }
            net_b.start_arc().await.expect("netB starts");
            wait_for_peer_count(&net_a, 1).await;
            wait_for_peer_count(&net_b, 1).await;

            let mut senders_closed = Vec::new();
            let limit = Duration::from_secs(10);
            for net in [&net_a, &net_b] {
                broadcast_paced(net, Tag::AgreementVote).await;
                let closed = tokio::time::timeout(limit, senders.recv())
                    .await
                    .expect("the vote arrived")
                    .unwrap();
                assert!(!closed.is_cancelled());
                senders_closed.push(closed);
            }
            net_b.stop().await;
            for closed in senders_closed {
                tokio::time::timeout(limit, closed.cancelled())
                    .await
                    .expect("the connection was closed");
            }
        }

        /// go: `TestWebsocketNetworkTXMessageOfInterestForceTx`
        /// (`network/wsNetwork_test.go:3286`). `ForceFetchTransactions`
        /// pins `wantTXGossip` to "yes" at startup and disables the
        /// refresh loop entirely — netB must receive every broadcast tag,
        /// TX included, and `OnNetworkAdvance` must not change that.
        #[tokio::test]
        async fn force_fetch_transactions_always_receives_tx() {
            let net_a = start_net_a("testnet-v1.0").await;
            let (addr_a, listening) = net_a.address();
            assert!(listening);

            let config_b = WebsocketNetworkConfig {
                genesis_id: "testnet-v1.0".to_string(),
                network_id: "testnet".to_string(),
                force_fetch_transactions: true,
                ..Default::default()
            };
            let phonebook_b = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
            let net_b = Arc::new(WebsocketNetwork::new(config_b, phonebook_b));
            net_b.start_arc().await.expect("netB starts");
            assert_eq!(net_b.want_tx_gossip(), WANT_TX_GOSSIP_YES);

            connect_b_to_a(&net_b, &addr_a).await;
            wait_for_peer_count(&net_a, 1).await;

            let (counts, done) = register_counting_handlers(&net_b, 5 * 4);

            // OnNetworkAdvance is a no-op for a force-fetch node (the
            // refresh gate excludes it) — call it anyway to prove that.
            net_b.on_network_advance();
            assert_eq!(net_b.want_tx_gossip(), WANT_TX_GOSSIP_YES);

            for _ in 0..5 {
                broadcast_paced(&net_a, Tag::AgreementVote).await;
                broadcast_paced(&net_a, Tag::Transaction).await;
                broadcast_paced(&net_a, Tag::ProposalPayload).await;
                broadcast_paced(&net_a, Tag::VoteBundle).await;
            }

            tokio::time::timeout(Duration::from_secs(5), done.notified())
                .await
                .expect("all 20 messages arrived at netB");

            {
                let counts = counts.lock().expect("counts lock poisoned");
                assert_eq!(counts.len(), 4, "{counts:?}");
                for count in counts.values() {
                    assert_eq!(*count, 5);
                }
            }

            net_a.stop().await;
            net_b.stop().await;
        }

        /// go: `TestWebsocketNetworkTXMessageOfInterestRelay`
        /// (`network/wsNetwork_test.go:3202`). netB is a non-listening
        /// node with `ForceRelayMessages: true` (go's `bConfig.NetAddress =
        /// ""`, `bConfig.ForceRelayMessages = true`) — `relay_messages`
        /// alone (independent of `IsListenServer()`/`net_address`) must
        /// seed `wantTXGossip` to "yes" at startup and `OnNetworkAdvance`
        /// must not narrow it, so netB receives every broadcast tag,
        /// TX included. Closes the Phase 17 parity gap: previously only
        /// `want_tx_gossip_seeded_yes_for_relay` (a unit-level, no-sockets
        /// check of the seed value alone) existed for the relay case —
        /// this proves it end-to-end against live delivery counts exactly
        /// as go's test does.
        #[tokio::test]
        async fn force_relay_messages_always_receives_tx() {
            let net_a = start_net_a("testnet-v1.0").await;
            let (addr_a, listening) = net_a.address();
            assert!(listening);

            let config_b = WebsocketNetworkConfig {
                genesis_id: "testnet-v1.0".to_string(),
                network_id: "testnet".to_string(),
                net_address: None,
                relay_messages: true,
                ..Default::default()
            };
            let phonebook_b = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
            let net_b = Arc::new(WebsocketNetwork::new(config_b, phonebook_b));
            net_b.start_arc().await.expect("netB starts");
            assert!(net_b.effective_relay_messages());
            assert_eq!(net_b.want_tx_gossip(), WANT_TX_GOSSIP_YES);

            connect_b_to_a(&net_b, &addr_a).await;
            wait_for_peer_count(&net_a, 1).await;

            let (counts, done) = register_counting_handlers(&net_b, 5 * 4);

            // OnNetworkAdvance must not narrow a force-relay node's TX
            // interest away — mirrors go's assertion that A->B still
            // follows MOI with all 4 tags after this call.
            net_b.on_network_advance();
            assert_eq!(net_b.want_tx_gossip(), WANT_TX_GOSSIP_YES);

            for _ in 0..5 {
                broadcast_paced(&net_a, Tag::AgreementVote).await;
                broadcast_paced(&net_a, Tag::Transaction).await;
                broadcast_paced(&net_a, Tag::ProposalPayload).await;
                broadcast_paced(&net_a, Tag::VoteBundle).await;
            }

            tokio::time::timeout(Duration::from_secs(5), done.notified())
                .await
                .expect("all 20 messages arrived at netB");

            {
                let counts = counts.lock().expect("counts lock poisoned");
                assert_eq!(counts.len(), 4, "{counts:?}");
                for count in counts.values() {
                    assert_eq!(*count, 5);
                }
            }

            net_a.stop().await;
            net_b.stop().await;
        }

        /// go: `TestMaybeSendMessagesOfInterestLegacyPeer`
        /// (`network/wsNetwork_test.go:5037`): `VP` only goes to a peer with
        /// stateful vote compression.
        #[test]
        fn a_peer_without_stateful_compression_is_not_asked_for_vp() {
            use crate::peer_features::PeerFeatureFlags as Flags;
            let legacy = Flags::COMPRESSED_PROPOSAL.union(Flags::COMPRESSED_VOTE_VPACK);
            let stateful = legacy.union(Flags::COMPRESSED_VOTE_VPACK_STATEFUL_256);
            let both = HashSet::from([Tag::AgreementVote, Tag::VotePacked]);
            assert_eq!(tags_for_peer(legacy, &both), [Tag::AgreementVote]);
            assert_eq!(
                tags_for_peer(stateful, &both)
                    .into_iter()
                    .collect::<HashSet<_>>(),
                both
            );
            assert_eq!(
                tags_for_peer(legacy, &HashSet::from([Tag::AgreementVote])),
                [Tag::AgreementVote]
            );
        }

        /// go's `setup()`: a relay registers interest in state proof
        /// signatures, and tells every peer, whichever side dialed
        /// (`network/wsNetwork.go:710`, `:1239`, `:2304`). A node that does
        /// not relay says nothing, and its peers send it none.
        #[tokio::test]
        async fn only_a_relay_is_sent_state_proof_signatures() {
            let relay = start_net_a("testnet-v1.0").await;
            let (relay_addr, listening) = relay.address();
            assert!(listening && relay.effective_relay_messages());

            let plain = Arc::new(WebsocketNetwork::new(
                WebsocketNetworkConfig {
                    genesis_id: "testnet-v1.0".to_string(),
                    network_id: "testnet".to_string(),
                    ..Default::default()
                },
                Arc::new(Phonebook::new(10, Duration::from_secs(60))),
            ));
            plain.start_arc().await.expect("the plain node starts");
            let (at_relay, relay_done) = register_counting_handlers(&relay, 1);
            let (at_plain, fence) = register_counting_handlers(&plain, 1);
            connect_b_to_a(&plain, &relay_addr).await;
            wait_for_peer_count(&relay, 1).await;

            // The relay's interest message arrives before its vote.
            broadcast_paced(&relay, Tag::AgreementVote).await;
            tokio::time::timeout(Duration::from_secs(5), fence.notified())
                .await
                .expect("the plain node gets the vote");
            broadcast_paced(&relay, Tag::StateProofSig).await;
            broadcast_paced(&plain, Tag::StateProofSig).await;
            tokio::time::timeout(Duration::from_secs(5), relay_done.notified())
                .await
                .expect("the relay gets the signature");
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(
                *at_relay.lock().unwrap(),
                HashMap::from([(Tag::StateProofSig, 1)])
            );
            assert_eq!(
                *at_plain.lock().unwrap(),
                HashMap::from([(Tag::AgreementVote, 1)])
            );
            plain.stop().await;
            relay.stop().await;
        }

        /// go: `TestWebsocketNetworkTXMessageOfInterestNPN`
        /// (`network/wsNetwork_test.go:3369`). A plain non-relay,
        /// non-force-fetch, non-participating node must deregister TX
        /// interest once `OnNetworkAdvance` triggers the first refresh —
        /// `TX` broadcasts from netA must be dropped, every other default
        /// tag must still arrive.
        #[tokio::test]
        async fn npn_narrows_and_drops_tx() {
            let net_a = start_net_a("testnet-v1.0").await;
            let (addr_a, listening) = net_a.address();
            assert!(listening);

            let config_b = WebsocketNetworkConfig {
                genesis_id: "testnet-v1.0".to_string(),
                network_id: "testnet".to_string(),
                ..Default::default()
            };
            let phonebook_b = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
            let net_b = Arc::new(WebsocketNetwork::new(config_b, phonebook_b));
            net_b.start_arc().await.expect("netB starts");
            assert!(!net_b.effective_relay_messages());
            assert_eq!(net_b.want_tx_gossip(), WANT_TX_GOSSIP_UNK);

            connect_b_to_a(&net_b, &addr_a).await;
            wait_for_peer_count(&net_a, 1).await;

            let (counts, done) = register_counting_handlers(&net_b, 5 * 3);

            net_b.on_network_advance();
            wait_for_want_tx_gossip(&net_b, WANT_TX_GOSSIP_NO).await;
            wait_for_moi_propagation(&net_a, &net_b).await;

            for _ in 0..5 {
                broadcast_paced(&net_a, Tag::AgreementVote).await;
                broadcast_paced(&net_a, Tag::Transaction).await; // dropped
                broadcast_paced(&net_a, Tag::ProposalPayload).await;
                broadcast_paced(&net_a, Tag::VoteBundle).await;
            }

            tokio::time::timeout(Duration::from_secs(5), done.notified())
                .await
                .expect("all 15 non-TX messages arrived at netB");

            // Give any stray TX delivery a moment to show up before asserting.
            tokio::time::sleep(Duration::from_millis(100)).await;

            {
                let counts = counts.lock().expect("counts lock poisoned");
                assert_eq!(counts.len(), 3, "{counts:?}");
                assert!(
                    !counts.contains_key(&Tag::Transaction),
                    "TX must be dropped: {counts:?}"
                );
                for count in counts.values() {
                    assert_eq!(*count, 5);
                }
            }

            net_a.stop().await;
            net_b.stop().await;
        }

        /// go: `TestWebsocketNetworkTXMessageOfInterestPN`
        /// (`network/wsNetwork_test.go:3474`). A non-relay,
        /// non-force-fetch node whose [`NodeInfo`] reports participating
        /// must (re)register TX interest on the first refresh —
        /// `wantTXGossip` transitions Unk -> Yes and every default tag,
        /// TX included, arrives.
        #[tokio::test]
        async fn pn_participating_receives_tx() {
            let net_a = start_net_a("testnet-v1.0").await;
            let (addr_a, listening) = net_a.address();
            assert!(listening);

            let config_b = WebsocketNetworkConfig {
                genesis_id: "testnet-v1.0".to_string(),
                network_id: "testnet".to_string(),
                ..Default::default()
            };
            let phonebook_b = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
            let net_b = Arc::new(WebsocketNetwork::new(config_b, phonebook_b));
            net_b.set_node_info(Arc::new(ParticipatingNodeInfo));
            net_b.start_arc().await.expect("netB starts");
            assert!(!net_b.effective_relay_messages());
            assert_eq!(net_b.want_tx_gossip(), WANT_TX_GOSSIP_UNK);

            connect_b_to_a(&net_b, &addr_a).await;
            wait_for_peer_count(&net_a, 1).await;

            let (counts, done) = register_counting_handlers(&net_b, 5 * 4);

            net_b.on_network_advance();
            wait_for_want_tx_gossip(&net_b, WANT_TX_GOSSIP_YES).await;
            wait_for_moi_propagation(&net_a, &net_b).await;

            for _ in 0..5 {
                broadcast_paced(&net_a, Tag::AgreementVote).await;
                broadcast_paced(&net_a, Tag::Transaction).await;
                broadcast_paced(&net_a, Tag::ProposalPayload).await;
                broadcast_paced(&net_a, Tag::VoteBundle).await;
            }

            tokio::time::timeout(Duration::from_secs(5), done.notified())
                .await
                .expect("all 20 messages arrived at netB");

            {
                let counts = counts.lock().expect("counts lock poisoned");
                assert_eq!(counts.len(), 4, "{counts:?}");
                for count in counts.values() {
                    assert_eq!(*count, 5);
                }
            }

            net_a.stop().await;
            net_b.stop().await;
        }

        // -------------------------------------------------------------
        // Startup seeding / NodeInfo plumbing (unit-level, no sockets)
        // -------------------------------------------------------------

        #[test]
        fn want_tx_gossip_seeded_yes_for_relay() {
            let config = WebsocketNetworkConfig {
                genesis_id: "test".to_string(),
                net_address: Some("127.0.0.1:0".to_string()),
                ..Default::default()
            };
            let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
            let net = WebsocketNetwork::new(config, phonebook);
            assert_eq!(net.want_tx_gossip(), WANT_TX_GOSSIP_YES);
        }

        #[test]
        fn want_tx_gossip_seeded_yes_for_force_fetch_transactions() {
            let config = WebsocketNetworkConfig {
                genesis_id: "test".to_string(),
                force_fetch_transactions: true,
                ..Default::default()
            };
            let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
            let net = WebsocketNetwork::new(config, phonebook);
            assert_eq!(net.want_tx_gossip(), WANT_TX_GOSSIP_YES);
        }

        #[test]
        fn want_tx_gossip_seeded_unk_for_plain_non_relay() {
            let config = WebsocketNetworkConfig {
                genesis_id: "test".to_string(),
                ..Default::default()
            };
            let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
            let net = WebsocketNetwork::new(config, phonebook);
            assert_eq!(net.want_tx_gossip(), WANT_TX_GOSSIP_UNK);
        }

        #[test]
        fn is_participating_false_without_node_info() {
            let net = WebsocketNetwork::with_defaults("test", "test");
            assert!(!net.is_participating());
        }

        #[test]
        fn is_participating_true_with_registered_node_info() {
            let net = WebsocketNetwork::with_defaults("test", "test");
            net.set_node_info(Arc::new(ParticipatingNodeInfo));
            assert!(net.is_participating());
        }
    }

    // -----------------------------------------------------------------------
    // Priority challenge and response over real connections (issue #2838)
    // -----------------------------------------------------------------------
    mod prio_tests {
        use super::*;
        use crate::gossip_node::UnicastPeer;
        use crate::net_prio::tests::StubScheme;
        use crate::net_prio::NetPrioScheme;
        use algo_types::Address;

        async fn start_node(
            scheme: Option<&Arc<StubScheme>>,
            relays: &[&str],
            config: WebsocketNetworkConfig,
        ) -> (Arc<WebsocketNetwork>, String) {
            let phonebook = Arc::new(Phonebook::new(1000, Duration::from_secs(60)));
            let relays: Vec<String> = relays.iter().map(|relay| relay.to_string()).collect();
            phonebook.replace_peer_list(&relays, "default", RELAY_ROLE);
            let config = WebsocketNetworkConfig {
                genesis_id: "prio-test".to_string(),
                network_id: "prio-test".to_string(),
                gossip_fanout: 1,
                ..config
            };
            let net = Arc::new(WebsocketNetwork::new(config, phonebook));
            if let Some(scheme) = scheme {
                net.set_prio_scheme(scheme.clone());
            }
            net.start_arc().await.expect("start");
            let address = net.address().0;
            (net, address)
        }

        fn relay_config() -> WebsocketNetworkConfig {
            WebsocketNetworkConfig {
                net_address: Some("127.0.0.1:0".to_string()),
                ..Default::default()
            }
        }

        /// The verified weight of every registered peer of `net`, sorted.
        async fn weights(net: &WebsocketNetwork) -> Vec<u64> {
            let peers = net.peers.read().await;
            let mut weights: Vec<u64> = peers.values().map(|peer| peer.prio.weight()).collect();
            weights.sort();
            weights
        }

        async fn wait_for_weights(net: &WebsocketNetwork, want: &[u64]) {
            for _ in 0..1000 {
                if weights(net).await == want {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("weights are {:?}, not {want:?}", weights(net).await);
        }

        /// Ports go `TestWebsocketNetworkPrio`.
        #[tokio::test]
        async fn a_dialing_node_proves_its_priority_to_the_relay() {
            let relay_scheme = StubScheme::new(1, 1);
            let (relay, addr) = start_node(Some(&relay_scheme), &[], relay_config()).await;
            let node_scheme = StubScheme::new(2, 777);
            let (node, _) = start_node(
                Some(&node_scheme),
                &[&addr],
                WebsocketNetworkConfig::default(),
            )
            .await;

            wait_for_weights(&relay, &[777]).await;
            assert_eq!(relay_scheme.get_prio_weight(&Address([2; 32])), 777);
            assert_eq!(relay_scheme.verified.load(Ordering::SeqCst), 1);
            // only the side that was dialed asks
            assert_eq!(weights(&node).await, [0]);
            assert_eq!(node_scheme.verified.load(Ordering::SeqCst), 0);
            node.stop().await;
            relay.stop().await;
            assert!(weights(&relay).await.is_empty());
        }

        /// A node without a scheme sends no challenge and answers none.
        #[tokio::test]
        async fn nothing_is_exchanged_without_a_scheme_on_both_sides() {
            let scheme = StubScheme::new(1, 1);
            for (relay_scheme, node_scheme) in [(None, Some(&scheme)), (Some(&scheme), None)] {
                let (relay, addr) = start_node(relay_scheme, &[], relay_config()).await;
                let (node, _) =
                    start_node(node_scheme, &[&addr], WebsocketNetworkConfig::default()).await;
                wait_for_weights(&relay, &[0]).await;
                // an NP message would have been sent before this one
                node.broadcast(Tag::Transaction, vec![1], false, None)
                    .await
                    .unwrap();
                for _ in 0..1000 {
                    if relay.network_metrics().messages_received(Tag::Transaction) > 0 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                let metrics = relay.network_metrics();
                assert_eq!(metrics.messages_received(Tag::Transaction), 1);
                assert_eq!(metrics.messages_received(Tag::NetPrioResponse), 0);
                node.stop().await;
                relay.stop().await;
            }
            assert_eq!(scheme.verified.load(Ordering::SeqCst), 0);
        }

        /// Ports go `TestWebsocketNetworkPrioLimit`.
        #[tokio::test]
        async fn a_limited_broadcast_goes_to_the_peer_with_the_most_stake() {
            for heavy_first in [true, false] {
                let relay_scheme = StubScheme::new(1, 1);
                let config = WebsocketNetworkConfig {
                    broadcast_connections_limit: 1,
                    ..relay_config()
                };
                let (relay, addr) = start_node(Some(&relay_scheme), &[], config).await;
                let (heavy, light) = (StubScheme::new(2, 100), StubScheme::new(3, 10));
                let order = if heavy_first {
                    [&heavy, &light]
                } else {
                    [&light, &heavy]
                };
                let config = WebsocketNetworkConfig::default;
                let (first, _) = start_node(Some(order[0]), &[&addr], config()).await;
                let (second, _) = start_node(Some(order[1]), &[&addr], config()).await;
                wait_for_weights(&relay, &[10, 100]).await;
                let (heavy, light) = if heavy_first {
                    (first, second)
                } else {
                    (second, first)
                };

                const MESSAGES: u64 = 20;
                for i in 0..MESSAGES {
                    relay
                        .broadcast(Tag::Transaction, vec![i as u8], false, None)
                        .await
                        .unwrap();
                }
                let received = |net: &WebsocketNetwork| {
                    net.network_metrics().messages_received(Tag::Transaction)
                };
                for _ in 0..1000 {
                    if received(&heavy) == MESSAGES {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                assert_eq!(received(&heavy), MESSAGES);
                assert_eq!(received(&light), 0);
                stop_all([heavy, light, relay]).await;
            }
        }

        async fn stop_all(nets: [Arc<WebsocketNetwork>; 3]) {
            for net in nets {
                net.stop().await;
            }
        }

        /// Ports go `TestPrioResponseReplay`: 20000 copies of the response on
        /// one connection are all ignored and the connection stays.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn copies_of_the_response_are_not_verified_again() {
            const COPIES: u64 = 20_000;
            let relay_scheme = StubScheme::new(1, 1);
            let (relay, addr) = start_node(Some(&relay_scheme), &[], relay_config()).await;
            let node_scheme = StubScheme::new(2, 777);
            let (node, _) = start_node(
                Some(&node_scheme),
                &[&addr],
                WebsocketNetworkConfig::default(),
            )
            .await;
            wait_for_weights(&relay, &[777]).await;

            let (sender, closed) = {
                let peers = node.peers.read().await;
                let handle = &peers.values().next().unwrap().handle;
                (handle.sender(), handle.unicast_ref().closed())
            };
            // the relay's first challenge
            let response = node_scheme.make_prio_response("challenge-0").unwrap();
            for _ in 0..COPIES {
                let copy = || OutgoingMessage::new(Tag::NetPrioResponse, response.clone());
                while sender.send_priority(copy()).is_err() {
                    assert!(!closed.is_cancelled(), "the relay closed the connection");
                    tokio::time::sleep(Duration::from_micros(50)).await;
                }
            }
            for _ in 0..3000 {
                if relay.network_metrics().prio_responses_repeated() == COPIES {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(relay.network_metrics().prio_responses_repeated(), COPIES);
            assert_eq!(relay_scheme.verified.load(Ordering::SeqCst), 1);
            assert_eq!(weights(&relay).await, [777]);
            assert_eq!(node.peer_count().await, 1);
            assert!(relay
                .network_metrics()
                .to_prometheus_text()
                .contains("\nalgod_network_prio_response_repeated_total 20000\n"));
            node.stop().await;
            relay.stop().await;
        }
    }
}
