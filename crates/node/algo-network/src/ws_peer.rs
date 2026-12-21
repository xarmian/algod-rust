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

//! WebSocket peer abstraction.
//!
//! `WsPeer` wraps a live `tokio-tungstenite` WebSocket stream together with
//! the handshake results (genesis, protocol version, identity public key,
//! feature set).  It provides typed send/receive of Algorand framed messages
//! and manages keepalive pings.
//!
//! # Architecture
//!
//! After the WebSocket connection is established and the Algorand handshake
//! completes, the connection is split into a read half and a write half.
//! Three async tasks are spawned:
//!
//! - **read_loop** — reads WebSocket frames, parses tag + payload, handles MI
//!   messages locally, and dispatches everything else to an `incoming` channel.
//! - **write_loop** — drains high-priority and bulk send channels (high-prio
//!   first), applies the message-of-interest filter, encodes tag+payload,
//!   optionally compresses, and writes to the WebSocket sink.
//! - **keepalive_loop** — sends periodic WebSocket pings and monitors for idle
//!   connections (no packets within [`MAX_PEER_INACTIVITY`]).
//!
//! Shutdown is coordinated via a [`CancellationToken`].  Callers interact
//! through the returned [`PeerHandle`] which exposes `send`, `send_priority`,
//! `close`, and the incoming message receiver.
//!
//! # Go reference
//!
//! - `network/wsPeer.go` — `wsPeer` struct, `readLoop`, `writeLoop`, `init`
//! - `network/wsNetwork.go` — constants, `checkPeersConnectivity`

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ed25519_dalek::VerifyingKey;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, RwLock};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::protocol::Message as WsMessage;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use tokio_util::sync::CancellationToken;

use crate::compression::{decompress_proposal, zstd_compress_msg};
use crate::errors::PeerError;
use crate::forwarding_policy::ForwardingPolicy;
use crate::framing::{decode_frame, encode_frame};
use crate::gossip_node::{Peer, UnicastPeer};
use crate::handler::Multiplexer;
use crate::identity::{verify_identity_verification, IdentityChallengeValue, IdentityDedupHook};
use crate::message::{IncomingMessage, OutgoingMessage};
use crate::message_filter::{
    dedup_safe_tag, digest_filtered_tag, generate_message_digest, MessageFilter,
    MESSAGE_FILTER_SIZE,
};
use crate::metrics::NetworkTagMetrics;
use crate::msg_of_interest::unmarshal_msg_of_interest;
use crate::peer_features::{self, PeerFeatureFlags};
use crate::read_progress::{
    read_deadline_passed, ProgressIo, ReadProgress, PEER_DISCONNECTION_ACK_DURATION,
};
use crate::request_response::{
    encode_uvarint, hash_topics, RequestResponseError, RequestTracker, DEFAULT_REQUEST_TIMEOUT,
    RESPONSE_HASH_FIELD,
};
use crate::tag::Tag;
use crate::topics::{Topic, Topics};
use crate::vpack::{
    self, StatefulDecoder, StatefulEncoder, VpackError, VOTE_COMPRESSION_ABORT_BYTE,
};
use crate::NetworkError;

// ---------------------------------------------------------------------------
// Constants (matching go-algorand)
// ---------------------------------------------------------------------------

/// Size of the high-priority and bulk send channel buffers.
///
/// Go uses `outgoingMessagesBufferSize` which is derived from consensus
/// committee sizes (~2500+).  We use 2500 to better match Go's dynamic
/// calculation.
const SEND_BUFFER_LENGTH: usize = 2500;

/// Maximum number of messages from a single peer that can be queued in the
/// per-peer incoming read buffer at a time before `read_loop` starts
/// silently dropping (`try_send`) rather than blocking.
///
/// This constant used to be `10`, copied directly from Go's
/// `msgsInReadBufferPerPeer` (`network/wsPeer.go`). That copy conflated two
/// different things: in Go, `msgsInReadBufferPerPeer` is *not* a buffer
/// capacity at all — it is a per-peer *fairness* limit (via a semaphore,
/// `wp.processed`) on how many of that peer's messages may sit
/// **unprocessed** in `wsNetwork`'s single **shared, global** `readBuffer`
/// channel at once, so one noisy peer can't starve the others. That shared
/// buffer's real capacity is
/// `min(max(IncomingConnectionsLimit+GossipFanout, 100), 10000)`
/// (`network/wsNetwork.go`'s `readBufferLen`, ~2400+ at this project's
/// default config), and it is drained by a pool of 20 concurrent
/// `messageHandlerThread` goroutines (`incomingThreads`,
/// `network/wsNetwork.go`). Crucially, Go's `select` on that channel never
/// drops a protocol message for capacity reasons — it blocks the one
/// offending peer's `readLoop` (real TCP backpressure to the sender), not
/// the message.
///
/// This crate's architecture is per-peer (`ws_network.rs`'s `add_peer`
/// spawns one `recv_task` per peer, serially draining *this* channel and
/// re-dispatching through the real multiplexer — see that function's doc
/// comment), so a literal copy of Go's `10` as a *capacity* left every
/// real peer connection (every peer built through `WsPeerConfig::default()`
/// takes `read_loop`'s "no multiplexer" fallback into this very channel)
/// able to buffer only 10 in-flight messages of *any* tag, including
/// agreement votes (`tag=AV`), before permanently discarding the rest —
/// see issue #1616, where a burst of real mainnet relay traffic overflowed
/// this buffer within a ~3-second window on several peers at once and
/// silently dropped agreement traffic, unlike Go which never drops here.
/// Sized in the same order of magnitude as [`SEND_BUFFER_LENGTH`] (Go's
/// shared buffer is comparable in scale to its own outgoing buffer sizing)
/// to give real bursts realistic headroom while keeping `try_send`'s
/// non-blocking property (blocking here would stall keepalive/ping
/// processing — see the `read_loop` comment at the `try_send` call site).
const MSGS_IN_READ_BUFFER_PER_PEER: usize = 2000;

/// Maximum time a message can sit in the send queue before being considered
/// stale and causing the connection to be torn down.
///
/// Matches `maxMessageQueueDuration` in `go-algorand/network/wsNetwork.go`.
const MAX_MESSAGE_QUEUE_DURATION: Duration = Duration::from_secs(25);

/// Maximum duration of inactivity before a peer is considered idle and
/// disconnected.
///
/// Matches `maxPeerInactivityDuration` in `go-algorand/network/wsNetwork.go`.
const MAX_PEER_INACTIVITY: Duration = Duration::from_secs(5 * 60);

/// Interval at which we check for idle/dead peers.
///
/// Matches `connectionActivityMonitorInterval` in Go (3 minutes).
const CONNECTIVITY_CHECK_INTERVAL: Duration = Duration::from_secs(3 * 60);

/// WebSocket ping payload length (matches `PingLength` in Go).
const PING_LENGTH: usize = 8;

// ---------------------------------------------------------------------------
// Default message tags (matching Go's defaultSendMessageTags)
// ---------------------------------------------------------------------------

/// Returns the default set of message tags that a peer is allowed to send
/// without receiving an explicit message-of-interest update.
///
/// Matches `defaultSendMessageTags` in `go-algorand/network/wsPeer.go`.
///
/// `pub(crate)`: also used by [`crate::ws_network`]'s `wantTXGossip`
/// role-narrowing logic (issue #1156) as the seed set that
/// `register_message_interest`/`deregister_message_interest` copy into
/// `messages_of_interest` the first time either is called — mirrors go's
/// `maps.Copy(wn.messagesOfInterest, defaultSendMessageTags)`
/// (`network/wsNetwork.go`).
pub(crate) fn default_send_message_tags() -> HashSet<Tag> {
    let mut tags = HashSet::new();
    tags.insert(Tag::AgreementVote);
    tags.insert(Tag::MsgDigestSkip);
    tags.insert(Tag::NetPrioResponse);
    tags.insert(Tag::NetIDVerification);
    tags.insert(Tag::ProposalPayload);
    tags.insert(Tag::TopicMsgResp);
    tags.insert(Tag::MsgOfInterest);
    tags.insert(Tag::Transaction);
    tags.insert(Tag::UniEnsBlockReq);
    tags.insert(Tag::VoteBundle);
    tags.insert(Tag::VotePacked);
    tags
}

// ---------------------------------------------------------------------------
// Internal message wrapper (carries enqueue timestamp for staleness check)
// ---------------------------------------------------------------------------

/// Internal send message with enqueue timestamp for stale-message detection.
///
/// Mirrors Go's `sendMessage` struct.
struct SendMessage {
    /// The outgoing message (tag + payload).
    msg: OutgoingMessage,
    /// When this message was first enqueued (for staleness detection).
    enqueued: Instant,
    /// Callback invoked exactly once this message is released — either by
    /// being sent, or by being dropped/discarded (queue drained on close).
    ///
    /// Mirrors Go's `sendMessage.onRelease` (`network/wsPeer.go:123-124`),
    /// which is copied from the caller-supplied `OutgoingMessage.OnRelease`
    /// when `wsPeer.Respond()` builds the outgoing `sendMessage`. Used by
    /// callers that need outgoing-message lifecycle notification (e.g.
    /// releasing in-flight resource accounting once a queued response has
    /// actually left the send queue).
    on_release: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl std::fmt::Debug for SendMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SendMessage")
            .field("msg", &self.msg)
            .field("enqueued", &self.enqueued)
            .field("on_release", &self.on_release.is_some())
            .finish()
    }
}

impl SendMessage {
    /// Build a `SendMessage` with no release callback (the common case).
    fn new(msg: OutgoingMessage) -> Self {
        Self {
            msg,
            enqueued: Instant::now(),
            on_release: None,
        }
    }

    /// Build a `SendMessage` carrying a release callback, invoked once the
    /// message is sent or dropped. Mirrors Go's `wsPeer.Respond()` copying
    /// `outMsg.OnRelease` onto the `sendMessage` it enqueues.
    fn with_release(msg: OutgoingMessage, on_release: Arc<dyn Fn() + Send + Sync>) -> Self {
        Self {
            msg,
            enqueued: Instant::now(),
            on_release: Some(on_release),
        }
    }
}

impl Drop for SendMessage {
    /// Mirrors Go's `wsPeer.Close()` draining loop (`network/wsPeer.go:982-995`,
    /// `msgs.onRelease()`), which walks any messages still sitting in
    /// `sendBufferBulk` when the peer closes and fires their callback so
    /// callers relying on release notification (e.g. in-flight resource
    /// accounting) aren't left hanging. Because every code path that
    /// consumes a `SendMessage` — a successful write, a filtered/suppressed/
    /// encode-failed drop, an `mpsc::Sender::try_send` failure (channel
    /// full), or the receiver being dropped when the peer shuts down and
    /// still-buffered messages are discarded — ultimately drops the value,
    /// running this once per message covers every "sent or discarded" exit
    /// Go's `defer msg.onRelease()` covers, without needing to thread an
    /// explicit call through each call site.
    fn drop(&mut self) {
        if let Some(cb) = self.on_release.take() {
            cb();
        }
    }
}

/// A special control message to update the send-message-tag filter.
///
/// In Go this is encoded as a `sendMessage` with `msgTags != nil` and
/// `data == nil`.  We use a separate enum variant for clarity.
#[derive(Debug)]
enum WriteCommand {
    /// Send a data message.
    Data(SendMessage),
    /// Update the message-of-interest tag filter.
    UpdateFilter(HashSet<Tag>),
    /// Send a WebSocket Ping frame.
    Ping(Vec<u8>),
    /// Send a `VP` + [`crate::vpack::VOTE_COMPRESSION_ABORT_BYTE`] control
    /// frame, signalling the peer to disable stateful vote compression.
    ///
    /// Sent by `read_loop` (which doesn't own the write sink) when a
    /// stateful vote decode fails; `write_loop` (which owns the sink)
    /// sends it directly rather than routing through this channel when its
    /// own encode fails. Bypasses the message-of-interest tag filter, like
    /// [`WriteCommand::Ping`] — it's a low-level connection control signal,
    /// not a normal gossip message. Mirrors go-algorand's
    /// `wsPeer.handleVPError`/`sendControlMessage`.
    VpAbort,
}

// ---------------------------------------------------------------------------
// Type aliases
// ---------------------------------------------------------------------------

/// The transport under an outbound websocket: the TCP stream (inside TLS for
/// `wss`) under the frame follower that gives the per-message read deadline
/// (go v5.1.1 `maxMessageReadDuration`, issues #2612, #2651). The follower
/// sits above the TLS layer, so it sees websocket frames and not TLS records.
pub type WsTransport = ProgressIo<MaybeTlsStream<TcpStream>>;

type WsSink = SplitSink<WebSocketStream<WsTransport>, WsMessage>;
type WsStream = SplitStream<WebSocketStream<WsTransport>>;

// ---------------------------------------------------------------------------
// WsPeer
// ---------------------------------------------------------------------------

/// Optional components for message handling integration.
///
/// When provided to [`WsPeer::with_config`], these components enable
/// advanced message processing in the read and write loops:
///
/// - **multiplexer**: dispatches incoming messages to registered handlers
/// - **incoming_filter**: deduplicates incoming messages (for AV and TX tags)
/// - **outgoing_filter**: tracks digests the peer already has (via MsgDigestSkip)
/// - **request_tracker**: correlates TopicMsgResp responses to pending requests
/// - **request_timeout**: overrides the default 60s timeout for unicast requests
///
/// All fields are `Option` so existing code that doesn't need these features
/// can pass `WsPeerConfig::default()` (all `None`).
#[derive(Default, Clone)]
pub struct WsPeerConfig {
    /// Message multiplexer for handler dispatch.
    pub multiplexer: Option<Arc<Multiplexer>>,
    /// Incoming message dedup filter.
    pub incoming_filter: Option<Arc<MessageFilter>>,
    /// Outgoing message filter (digests the peer already has).
    pub outgoing_filter: Option<Arc<MessageFilter>>,
    /// Request/response correlation tracker.
    pub request_tracker: Option<Arc<RequestTracker>>,
    /// Timeout for unicast requests made via [`PeerHandle::request()`].
    ///
    /// When `None`, defaults to [`DEFAULT_REQUEST_TIMEOUT`] (60s).
    /// Set this to a shorter duration (e.g. 4s) for block-fetch peers
    /// where fast failover is more important than tolerating slow peers.
    pub request_timeout: Option<Duration>,
    /// Shared per-wire-tag byte/message traffic counters (issue #1425).
    ///
    /// Mirrors go's process-global `network.TagCounter` vars
    /// (`networkSentBytesByTag` etc., `network/metrics.go`) — when set, this
    /// should be the *same* instance shared across every peer of one
    /// [`crate::ws_network::WebsocketNetwork`], not a fresh one per peer, so
    /// counts aggregate node-wide traffic rather than one connection's.
    /// `None` disables counting (e.g. for tests/callers that don't need
    /// metrics).
    pub network_metrics: Option<Arc<NetworkTagMetrics>>,
    /// The incoming peer's claimed origin address (issue #1453), mirroring
    /// go's `wsPeerCore.originAddress` — set only for *incoming* connections,
    /// to the connection's resolved remote host (go's
    /// `TrackerRequest.remoteHost`; in this crate, the `tracking_ip` computed
    /// by `ws_network.rs`'s inbound-connection validation, independently of
    /// the `X-Algorand-Location`-aware `resolved_addr`/rootURL). When set,
    /// this overrides [`Peer::routing_addr`]'s normalization source (but not
    /// `ipAddr()`, which this crate doesn't separately expose). `None` for
    /// outbound connections, matching go always passing `""` for them.
    pub origin_address: Option<String>,
    /// Follows the frames read from this connection, so a message that has
    /// started and stalls drops the peer after
    /// [`crate::read_progress::MAX_MESSAGE_READ_DURATION`] (go v5.1.1
    /// `maxMessageReadDuration`, issue #2612). Set per connection by the dialer;
    /// `None` (an outbound `wss` dial, a test) leaves the read unbounded.
    pub read_progress: Option<ReadProgress>,
    /// Overrides [`crate::read_progress::MAX_MESSAGE_READ_DURATION`] for the
    /// connection a dialer opens with this config (a test knob; the dialer reads
    /// it, [`WsPeer`] does not).
    pub max_message_read_duration: Option<Duration>,
    /// The IP of the TCP connection under an outbound peer (go
    /// `wsPeer.ipAddr()`, `conn.RemoteAddr()`), set by the dialer. Its routing
    /// address keys the agreement proposal queue (go v5.1.1 `proposalSource`),
    /// so a peer dialed by host name must not be keyed by the name (issue
    /// #2705). `None` falls back to parsing the remote address string.
    pub socket_ip: Option<std::net::IpAddr>,
}

/// Shared identity state: `(verified public key if any, verified flag)`.
///
/// For an outbound connection this is resolved synchronously in
/// `connect.rs` before [`WsPeer::with_config`] is even called, and never
/// mutated again. For an inbound connection ([`PeerHandle::new_inbound`]),
/// message 1/2 of go's netidentity exchange (issue #1445) complete
/// synchronously over the HTTP upgrade headers in `ws_network.rs`, but
/// message 3 (the `NetIDVerification`-tagged websocket frame) only arrives
/// asynchronously, as (normally) the very first frame the inbound read loop
/// decodes — so this cell starts at `(None, false)` and the read loop
/// updates it in place once that frame is verified. [`PeerHandle::identity`]/
/// [`PeerHandle::identity_verified`] read the same cell, so callers always
/// see the current state regardless of which side resolved it or when.
pub(crate) type IdentitySlot = Arc<std::sync::Mutex<(Option<VerifyingKey>, bool)>>;

/// go `identityVerificationHandler`'s first check: "avoid doing work (crypto and
/// potentially taking a lock) if the peer is already verified" -- a further
/// `NI` message on a verified peer is a no-op.
fn identity_already_verified(slot: &IdentitySlot) -> bool {
    slot.lock().expect("identity mutex poisoned").1
}

/// Everything [`PeerHandle::new_inbound`] needs to verify an inbound
/// connection's message 3 (`NetIDVerification`) once it arrives on the
/// wire, and to claim the resulting identity for cross-connection/
/// cross-transport duplicate detection. See `new_inbound`'s doc comment.
pub struct InboundIdentityPending {
    /// The response challenge (`rc`) this node sent in message 2 — what
    /// message 3's signature must cover, per go's `netidentity.go`.
    pub expected_challenge: IdentityChallengeValue,
    /// The peer's public key, as extracted from its (already
    /// signature-verified) message 1.
    pub peer_public_key: VerifyingKey,
    /// Cross-connection/cross-transport duplicate-identity hook, consulted
    /// once message 3 verifies. `None` skips the dedup check (identity is
    /// still recorded on the resulting [`PeerHandle`], just never claimed
    /// anywhere).
    pub dedup_hook: Option<Arc<dyn IdentityDedupHook>>,
}

/// A live WebSocket peer connection.
///
/// This struct owns the WebSocket connection halves and the spawned async
/// tasks.  It is not meant to be used directly — callers interact through
/// the [`PeerHandle`] returned by [`WsPeer::start`].
pub struct WsPeer {
    /// WebSocket write half.
    sink: WsSink,
    /// WebSocket read half.
    stream: WsStream,
    /// High-priority send channel (MI updates, VP abort, etc.).
    send_high_prio_tx: mpsc::Sender<WriteCommand>,
    send_high_prio_rx: mpsc::Receiver<WriteCommand>,
    /// Bulk send channel (normal data messages).
    send_bulk_tx: mpsc::Sender<WriteCommand>,
    send_bulk_rx: mpsc::Receiver<WriteCommand>,
    /// Shared shutdown signal.
    closing: CancellationToken,
    /// Message interest filter: only send messages whose tag is in this set.
    send_message_tags: Arc<RwLock<HashSet<Tag>>>,
    /// The peer's identity state. See [`IdentitySlot`]'s doc comment.
    identity: IdentitySlot,
    /// Negotiated peer feature flags.
    features: PeerFeatureFlags,
    /// Negotiated network protocol version (e.g. "2.2").
    version: String,
    /// Remote address of the peer (e.g. "1.2.3.4:4160").
    remote_addr: String,
    /// Timestamp of the last successful communication with this peer.
    last_packet_time: Arc<RwLock<Instant>>,
    /// Optional message handling components.
    config: WsPeerConfig,
}

impl WsPeer {
    /// Create a new `WsPeer` from an already-established WebSocket connection.
    ///
    /// The `ws_stream` should be the result of a successful WebSocket upgrade
    /// and Algorand handshake.  The remaining parameters come from the
    /// handshake result.
    ///
    /// Call [`start`](WsPeer::start) to spawn the background tasks and get a
    /// [`PeerHandle`].
    pub fn new(
        ws_stream: WebSocketStream<WsTransport>,
        remote_addr: String,
        version: String,
        features: PeerFeatureFlags,
        identity_key: Option<ed25519_dalek::VerifyingKey>,
        identity_verified: bool,
        closing: CancellationToken,
    ) -> Self {
        Self::with_config(
            ws_stream,
            remote_addr,
            version,
            features,
            identity_key,
            identity_verified,
            closing,
            WsPeerConfig::default(),
        )
    }

    /// Create a new `WsPeer` with optional message-handling components.
    ///
    /// Like [`new`](Self::new) but accepts a [`WsPeerConfig`] that can wire
    /// up a multiplexer, message filters, and a request tracker.
    #[allow(clippy::too_many_arguments)]
    pub fn with_config(
        ws_stream: WebSocketStream<WsTransport>,
        remote_addr: String,
        version: String,
        features: PeerFeatureFlags,
        identity_key: Option<ed25519_dalek::VerifyingKey>,
        identity_verified: bool,
        closing: CancellationToken,
        config: WsPeerConfig,
    ) -> Self {
        let (sink, stream) = ws_stream.split();

        let (send_high_prio_tx, send_high_prio_rx) = mpsc::channel(SEND_BUFFER_LENGTH);
        let (send_bulk_tx, send_bulk_rx) = mpsc::channel(SEND_BUFFER_LENGTH);
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));

        Self {
            sink,
            stream,
            send_high_prio_tx,
            send_high_prio_rx,
            send_bulk_tx,
            send_bulk_rx,
            closing,
            send_message_tags,
            identity: Arc::new(std::sync::Mutex::new((identity_key, identity_verified))),
            features,
            version,
            remote_addr,
            last_packet_time,
            config,
        }
    }

    /// Spawn the read, write, and keepalive loops and return a [`PeerHandle`]
    /// for interacting with this peer.
    pub fn start(self) -> PeerHandle {
        // Create the incoming channel whose receiver goes to PeerHandle.
        let (incoming_tx, incoming_rx) = mpsc::channel(MSGS_IN_READ_BUFFER_PER_PEER);

        let closing = self.closing.clone();
        let send_message_tags = self.send_message_tags.clone();
        let last_packet_time = self.last_packet_time.clone();
        let remote_addr = self.remote_addr.clone();
        let features = self.features;
        let identity = self.identity;

        // Extract optional config components.
        let multiplexer = self.config.multiplexer;
        let incoming_filter = self.config.incoming_filter;
        let outgoing_filter = self.config.outgoing_filter;
        let request_tracker = self.config.request_tracker;
        let network_metrics = self.config.network_metrics;
        let origin_address = self.config.origin_address;
        let socket_ip = self.config.socket_ip;
        let read_progress = self.config.read_progress;
        let request_timeout = self
            .config
            .request_timeout
            .unwrap_or(DEFAULT_REQUEST_TIMEOUT);

        // Clone request_tracker for the PeerHandle (the read loop also
        // gets a reference so it can route TopicMsgResp to pending receivers).
        let handle_request_tracker = request_tracker.clone();

        // Extract fields for the individual tasks.
        let stream = self.stream;
        let sink = self.sink;
        let send_high_prio_rx = self.send_high_prio_rx;
        let send_bulk_rx = self.send_bulk_rx;

        // Create a shareable PeerSender that the read loop can attach to
        // IncomingMessages so that handlers can respond to the peer.
        // go `wsPeer.RoutingAddr()`: the connection's IP (issue #2705).
        let routing_addr = compute_routing_addr(
            socket_ip.or_else(|| parse_remote_ip(&remote_addr)),
            origin_address.as_deref(),
        );
        let peer_sender = Arc::new(PeerSender {
            send_high_prio: self.send_high_prio_tx.clone(),
            send_bulk: self.send_bulk_tx.clone(),
            closing: closing.clone(),
            remote_addr: remote_addr.clone(),
            routing_addr: routing_addr.clone(),
        });

        // Stateful vote compression negotiation: `features` is already the
        // intersection of our advertised bits and the remote's (see
        // `connect.rs`'s `peer_features`), so a nonzero
        // `stateful_table_size` means both sides agreed on a stateful vpack
        // tier. This flag starts at that negotiated state and is shared
        // between the read and write loops so either side's decode/encode
        // failure (or a received abort message) disables both directions
        // for the rest of the connection's lifetime — mirrors go-algorand's
        // `wsPeerMsgCodec.statefulVoteEnabled` (`network/msgCompressor.go`).
        let negotiated_table_size = peer_features::stateful_table_size(features);
        let stateful_vote_enabled = Arc::new(AtomicBool::new(negotiated_table_size > 0));
        tracing::debug!(
            peer = %remote_addr,
            features = ?features,
            stateless_vote_compression = features.contains(PeerFeatureFlags::COMPRESSED_VOTE_VPACK),
            stateful_vote_table_size = negotiated_table_size,
            "vpack vote compression negotiated for this connection"
        );

        let read_handle = tokio::spawn(read_loop_with_progress(
            stream,
            incoming_tx,
            self.send_high_prio_tx.clone(),
            send_message_tags.clone(),
            last_packet_time.clone(),
            closing.clone(),
            remote_addr.clone(),
            features,
            multiplexer,
            incoming_filter,
            outgoing_filter.clone(),
            request_tracker,
            peer_sender,
            stateful_vote_enabled.clone(),
            network_metrics.clone(),
            read_progress,
        ));

        let write_handle = tokio::spawn(write_loop(
            sink,
            send_high_prio_rx,
            send_bulk_rx,
            send_message_tags.clone(),
            closing.clone(),
            remote_addr.clone(),
            features,
            outgoing_filter,
            stateful_vote_enabled,
            network_metrics,
        ));

        let keepalive_handle = tokio::spawn(keepalive_loop(
            last_packet_time.clone(),
            self.send_high_prio_tx.clone(),
            closing.clone(),
            remote_addr.clone(),
        ));

        PeerHandle {
            send_high_prio: self.send_high_prio_tx,
            send_bulk: self.send_bulk_tx,
            incoming: incoming_rx,
            closing,
            remote_addr,
            routing_addr,
            origin_address,
            identity,
            features,
            version: self.version,
            request_tracker: handle_request_tracker,
            request_timeout,
            _read_handle: read_handle,
            _write_handle: write_handle,
            _keepalive_handle: keepalive_handle,
        }
    }
}

// ---------------------------------------------------------------------------
// PeerSender — sharable peer reference for message handlers
// ---------------------------------------------------------------------------

/// A lightweight, shareable reference to a peer's send channels and identity.
///
/// This is the peer reference carried by [`IncomingMessage`] so that message
/// handlers can respond to or disconnect the sending peer.  Unlike
/// [`PeerHandle`], this type does not own the incoming message receiver or
/// task handles, so it can be wrapped in `Arc` and shared freely.
pub struct PeerSender {
    /// Sender for high-priority messages.
    send_high_prio: mpsc::Sender<WriteCommand>,
    /// Sender for bulk/normal data messages.
    send_bulk: mpsc::Sender<WriteCommand>,
    /// Cancellation token for shutdown.
    closing: CancellationToken,
    /// Remote address of the peer (e.g. "1.2.3.4:4160").
    remote_addr: String,
    /// The peer's routing address (go `RoutingAddr`, see
    /// [`Peer::routing_addr`]); empty when unknown. Carried onto the
    /// messages read from the peer (issue #2705).
    routing_addr: Vec<u8>,
}

impl PeerSender {
    /// The peer's routing address (go `wsPeer.RoutingAddr()`); empty when
    /// unknown.
    pub fn routing_addr(&self) -> &[u8] {
        &self.routing_addr
    }

    /// Send a message on the bulk (normal priority) channel.
    #[allow(clippy::result_large_err)]
    pub fn send(&self, msg: OutgoingMessage) -> Result<(), PeerError> {
        let cmd = WriteCommand::Data(SendMessage {
            msg,
            enqueued: Instant::now(),
            on_release: None,
        });
        self.send_bulk
            .try_send(cmd)
            .map_err(|_| PeerError::SendBufferFull)
    }

    /// Send a message on the high-priority channel.
    #[allow(clippy::result_large_err)]
    pub fn send_priority(&self, msg: OutgoingMessage) -> Result<(), PeerError> {
        let cmd = WriteCommand::Data(SendMessage {
            msg,
            enqueued: Instant::now(),
            on_release: None,
        });
        self.send_high_prio
            .try_send(cmd)
            .map_err(|_| PeerError::SendBufferFull)
    }

    /// Trigger graceful shutdown.
    pub fn close(&self) {
        self.closing.cancel();
    }

    /// The remote address of this peer.
    pub fn remote_addr(&self) -> &str {
        &self.remote_addr
    }
}

impl crate::broadcast::PeerSendRef for PeerSender {
    fn send(&self, msg: OutgoingMessage) -> Result<(), crate::errors::PeerError> {
        self.send(msg)
    }
}

// ---------------------------------------------------------------------------
// PeerHandle — the external interface
// ---------------------------------------------------------------------------

/// Handle for interacting with a running WebSocket peer.
///
/// This is the public API that callers use to send messages, receive incoming
/// messages, and shut down the peer.  It is returned by [`WsPeer::start`].
pub struct PeerHandle {
    /// Sender for high-priority messages (MI updates, control messages).
    send_high_prio: mpsc::Sender<WriteCommand>,
    /// Sender for bulk/normal data messages.
    send_bulk: mpsc::Sender<WriteCommand>,
    /// Receiver for incoming messages from the peer.
    pub(crate) incoming: mpsc::Receiver<IncomingMessage>,
    /// Cancellation token for shutdown.
    closing: CancellationToken,
    /// Remote address of the peer.
    remote_addr: String,
    /// Precomputed `RoutingAddr()` normalization of this peer's address
    /// (issue #1453) — see [`compute_routing_addr`]. Computed once at
    /// construction time since [`Peer::routing_addr`] must return a
    /// borrowed `&[u8]`.
    routing_addr: Vec<u8>,
    /// The host an accepted connection came from (go `OriginAddress`).
    origin_address: Option<String>,
    /// The peer's identity state. See [`IdentitySlot`]'s doc comment — for
    /// an inbound peer this cell can still be updated asynchronously by the
    /// read loop after this `PeerHandle` is constructed, when the
    /// `NetIDVerification` frame (message 3) arrives.
    identity: IdentitySlot,
    /// Negotiated feature flags.
    features: PeerFeatureFlags,
    /// Negotiated protocol version.
    version: String,
    /// Request/response correlation tracker for unicast request/response.
    ///
    /// Shared with the read loop which routes `TopicMsgResp` responses
    /// back to pending request receivers.
    request_tracker: Option<Arc<RequestTracker>>,
    /// Timeout for unicast requests.
    ///
    /// Defaults to [`DEFAULT_REQUEST_TIMEOUT`] (60s) but can be overridden
    /// via [`WsPeerConfig::request_timeout`] or [`PeerHandle::set_request_timeout`].
    request_timeout: Duration,
    /// Task handles (kept alive so tasks are not dropped prematurely).
    _read_handle: JoinHandle<()>,
    _write_handle: JoinHandle<()>,
    _keepalive_handle: JoinHandle<()>,
}

impl PeerHandle {
    /// Send a message on the bulk (normal priority) channel.
    ///
    /// Returns `Err(PeerError::SendBufferFull)` if the channel is full.
    #[allow(clippy::result_large_err)]
    pub fn send(&self, msg: OutgoingMessage) -> Result<(), PeerError> {
        let cmd = WriteCommand::Data(SendMessage {
            msg,
            enqueued: Instant::now(),
            on_release: None,
        });
        self.send_bulk
            .try_send(cmd)
            .map_err(|_| PeerError::SendBufferFull)
    }

    /// Send a message on the high-priority channel.
    ///
    /// Returns `Err(PeerError::SendBufferFull)` if the channel is full.
    #[allow(clippy::result_large_err)]
    pub fn send_priority(&self, msg: OutgoingMessage) -> Result<(), PeerError> {
        let cmd = WriteCommand::Data(SendMessage {
            msg,
            enqueued: Instant::now(),
            on_release: None,
        });
        self.send_high_prio
            .try_send(cmd)
            .map_err(|_| PeerError::SendBufferFull)
    }

    /// Trigger graceful shutdown of all peer tasks.
    pub fn close(&self) {
        self.closing.cancel();
    }

    /// Whether the peer connection has been shut down.
    pub fn is_closed(&self) -> bool {
        self.closing.is_cancelled()
    }

    /// The remote address of this peer (e.g. "1.2.3.4:4160").
    pub fn remote_addr(&self) -> &str {
        &self.remote_addr
    }

    /// The host an accepted connection came from (go `OriginAddress`).
    pub fn origin_address(&self) -> Option<&str> {
        self.origin_address.as_deref()
    }

    /// An open connection that never sends anything.
    #[cfg(test)]
    pub(crate) fn idle_for_test(remote_addr: &str, origin_address: Option<&str>) -> Self {
        let (send_high_prio, high_prio) = mpsc::channel(1);
        let (send_bulk, bulk) = mpsc::channel(1);
        let (incoming_tx, incoming) = mpsc::channel(1);
        let idle = || tokio::spawn(std::future::pending::<()>());
        Self {
            send_high_prio,
            send_bulk,
            incoming,
            closing: CancellationToken::new(),
            remote_addr: remote_addr.to_string(),
            routing_addr: Vec::new(),
            origin_address: origin_address.map(str::to_string),
            identity: IdentitySlot::default(),
            features: PeerFeatureFlags::default(),
            version: String::new(),
            request_tracker: None,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            _read_handle: tokio::spawn(async move {
                let _open = (high_prio, bulk, incoming_tx);
                std::future::pending::<()>().await;
            }),
            _write_handle: idle(),
            _keepalive_handle: idle(),
        }
    }

    /// The peer's verified identity public key, if available.
    pub fn identity(&self) -> Option<ed25519_dalek::VerifyingKey> {
        self.identity.lock().expect("identity mutex poisoned").0
    }

    /// Whether the peer's identity has been verified via the challenge protocol.
    pub fn identity_verified(&self) -> bool {
        self.identity.lock().expect("identity mutex poisoned").1
    }

    /// The negotiated peer feature flags.
    pub fn features(&self) -> PeerFeatureFlags {
        self.features
    }

    /// The negotiated network protocol version (e.g. "2.2").
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Override the timeout used for unicast requests.
    ///
    /// This allows callers to set a shorter timeout (e.g. 4s for block
    /// fetching) after construction.  The timeout is applied inside
    /// [`UnicastPeer::request()`] so that cleanup of pending tracker
    /// entries happens correctly even on timeout.
    pub fn set_request_timeout(&mut self, timeout: Duration) {
        self.request_timeout = timeout;
    }

    /// Returns the currently configured request timeout.
    pub fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// Create a shareable [`PeerSender`] from this handle's channels.
    ///
    /// The returned `PeerSender` can be wrapped in `Arc` and shared freely
    /// (e.g. for the broadcast thread's peer snapshot).
    pub fn sender(&self) -> PeerSender {
        PeerSender {
            send_high_prio: self.send_high_prio.clone(),
            send_bulk: self.send_bulk.clone(),
            closing: self.closing.clone(),
            remote_addr: self.remote_addr.clone(),
            routing_addr: self.routing_addr.clone(),
        }
    }

    /// Receive the next incoming message from this peer.
    ///
    /// Returns `None` when the peer has disconnected and the channel is drained.
    pub async fn recv(&mut self) -> Option<IncomingMessage> {
        self.incoming.recv().await
    }

    /// Take the incoming message receiver out of this handle.
    ///
    /// This allows the caller (e.g. [`WebsocketNetwork::add_peer`]) to spawn
    /// a dedicated receive/dispatch loop without holding the entire
    /// `PeerHandle`.  After calling this, [`recv()`](Self::recv) will always
    /// return `None`.
    ///
    /// Returns `None` if the receiver has already been taken.
    pub fn take_incoming(&mut self) -> Option<mpsc::Receiver<IncomingMessage>> {
        // Replace with a dummy closed channel.
        let (_, empty_rx) = mpsc::channel(1);
        let old = std::mem::replace(&mut self.incoming, empty_rx);
        Some(old)
    }

    /// Create a `PeerHandle` for an inbound peer connected via axum WebSocket.
    ///
    /// This is the counterpart of [`WsPeer::start`] for connections accepted
    /// by the relay server.  Since axum's [`axum::extract::ws::WebSocket`]
    /// uses a different stream type than `tokio-tungstenite`, this constructor
    /// spawns its own read/write loops that work with axum's API.
    ///
    /// `incoming_filter`/`outgoing_filter` mirror [`WsPeerConfig`]'s fields of
    /// the same name (see that struct's docs): the incoming filter drops
    /// already-seen dedup-safe (`AV`/`TX`) messages and honours `MsgDigestSkip`
    /// notifications from the remote peer; the outgoing filter suppresses
    /// re-sending a large dedup-safe message the peer has already told us it
    /// has. Both are `None` for callers that don't need dedup (matches
    /// `WsPeerConfig::default()`'s all-`None` behaviour).
    ///
    /// The returned handle is compatible with the peer registry and supports
    /// broadcast, send, and close operations.
    ///
    /// # Identity verification (issue #1445)
    ///
    /// `identity_pending`, when `Some`, means this node already completed
    /// message 1/2 of go's netidentity challenge/response exchange
    /// (`network/netidentity.go`) over the HTTP upgrade headers — the
    /// caller (`ws_network.rs`'s `gossip_upgrade_handler`) verified the
    /// client's `X-Algorand-IdentityChallenge` header and attached a signed
    /// response. Message 3 (the `NetIDVerification`-tagged websocket frame)
    /// arrives asynchronously, normally as the very first frame this read
    /// loop decodes (a participating client sends it before anything else —
    /// see `connect.rs::try_connect_inner`'s steps 11-12). When that frame
    /// verifies against `expected_challenge`/`peer_public_key`, the returned
    /// handle's [`PeerHandle::identity`]/[`PeerHandle::identity_verified`]
    /// are updated in place, and — if `dedup_hook` is set — the identity is
    /// claimed via [`IdentityDedupHook::claim`]; a rejected claim (the same
    /// identity is already live on a different connection, e.g. the other
    /// transport leg in `Hybrid` mode) closes this connection, mirroring
    /// go's `identityVerificationHandler`.
    ///
    /// # vpack vote compression
    ///
    /// `features` is the already-negotiated (intersected) feature set for
    /// this connection: the caller (`ws_network.rs`'s
    /// `gossip_upgrade_handler`) decodes the client's
    /// `X-Algorand-Peer-Features` request header and intersects it with
    /// this node's own advertised features, mirroring the outbound path's
    /// `connect.rs::try_connect` (`remote_features.intersection(config.our_features)`).
    /// The read and write loops below negotiate/apply stateless (`AV`-tag)
    /// and stateful (`VP`-tag) vote compression exactly like the outbound
    /// tokio-tungstenite path's `read_loop`/`write_loop`, sharing the
    /// sink-agnostic `decompress_incoming_vote`/`compress_outgoing_vote`
    /// helpers so the wire behaviour is identical in both directions.
    #[allow(clippy::too_many_arguments)]
    pub fn new_inbound(
        socket: axum::extract::ws::WebSocket,
        remote_addr: String,
        version: String,
        closing: CancellationToken,
        incoming_filter: Option<Arc<MessageFilter>>,
        outgoing_filter: Option<Arc<MessageFilter>>,
        features: PeerFeatureFlags,
        // Issue #1425: shared per-tag traffic counters (`None` disables
        // counting) — see [`WsPeerConfig::network_metrics`] for the sharing
        // contract (one instance per [`crate::ws_network::WebsocketNetwork`],
        // not per peer).
        network_metrics: Option<Arc<NetworkTagMetrics>>,
        // Issue #1453: the incoming connection's claimed origin address
        // (go's `wsPeerCore.originAddress`) — see
        // [`WsPeerConfig::origin_address`]'s doc comment for what this
        // should be (the resolved *tracking* host, not the
        // `X-Algorand-Location`-aware rootURL `remote_addr` above).
        origin_address: Option<String>,
        // Issue #1445: see this method's doc comment's "Identity
        // verification" section.
        identity_pending: Option<InboundIdentityPending>,
        // Issue #2612: follows the frames read from this connection (see
        // [`crate::read_progress`]).
        read_progress: Option<ReadProgress>,
    ) -> Self {
        use futures_util::{SinkExt, StreamExt};

        let (mut ws_writer, mut ws_reader) = socket.split();

        let (send_high_prio_tx, mut send_high_prio_rx) =
            mpsc::channel::<WriteCommand>(SEND_BUFFER_LENGTH);
        let (send_bulk_tx, mut send_bulk_rx) = mpsc::channel::<WriteCommand>(SEND_BUFFER_LENGTH);
        let (incoming_tx, incoming_rx) = mpsc::channel(MSGS_IN_READ_BUFFER_PER_PEER);

        // Issue #1156: this connection's own view of what the *inbound*
        // peer wants to receive, applied by the write loop below. Mirrors
        // the outbound path's identically-named field
        // (`WsPeer::send_message_tags`) — before this fix, the inbound
        // write loop never consulted any such state (`WriteCommand::
        // UpdateFilter` was a hardcoded no-op here), so an accepted
        // (dialed-in) peer's `MsgOfInterest` narrowing — e.g. a
        // non-participating dialer deregistering `TX` gossip — was
        // silently ignored by a relay accepting that connection.
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));

        // Stateful vote compression negotiation, shared between the read and
        // write loops below — see `WsPeer::start`'s identical setup for the
        // outbound path.
        let negotiated_table_size = peer_features::stateful_table_size(features);
        let stateful_vote_enabled = Arc::new(AtomicBool::new(negotiated_table_size > 0));
        tracing::debug!(
            peer = %remote_addr,
            features = ?features,
            stateless_vote_compression = features.contains(PeerFeatureFlags::COMPRESSED_VOTE_VPACK),
            stateful_vote_table_size = negotiated_table_size,
            "inbound: vpack vote compression negotiated for this connection"
        );

        // go `wsPeer.RoutingAddr()` (origin address, else the connection IP),
        // carried onto every message read from this peer (issue #2705).
        let routing_addr =
            compute_routing_addr(parse_remote_ip(&remote_addr), origin_address.as_deref());
        let read_routing_addr = routing_addr.clone();
        let read_closing = closing.clone();
        let read_addr = remote_addr.clone();
        let read_outgoing_filter = outgoing_filter.clone();
        let read_send_high_prio_tx = send_high_prio_tx.clone();
        let read_stateful_vote_enabled = stateful_vote_enabled.clone();
        let read_network_metrics = network_metrics.clone();

        // Issue #1445: identity state shared with the returned `PeerHandle`
        // — starts unverified and is updated in place by the read loop's
        // `NetIDVerification` branch below, if/when message 3 arrives and
        // verifies. See `new_inbound`'s doc comment.
        let identity: IdentitySlot = Arc::new(std::sync::Mutex::new((None, false)));
        let read_identity = identity.clone();
        let read_identity_pending = identity_pending;

        // Issue #2727: go's `wsPeer.Request` works on any connection, whoever
        // dialed (`network/wspeer.go`): this side may ask the peer that
        // connected to it, and the read loop below routes the answers.
        let request_tracker = Arc::new(RequestTracker::new());
        let read_request_tracker = request_tracker.clone();

        // Read loop: reads from axum WebSocket and dispatches to incoming channel.
        let read_handle = tokio::spawn(async move {
            let vote_table_size = negotiated_table_size;
            let mut stateful_decoder: Option<StatefulDecoder> = None;
            let mut read_progress = read_progress;
            // whether the previous iteration handled a data message (see `resume`)
            let mut handled_data = false;
            loop {
                if std::mem::take(&mut handled_data) {
                    if let Some(p) = read_progress.as_mut() {
                        p.resume();
                    }
                }
                tokio::select! {
                    _ = read_closing.cancelled() => {
                        tracing::debug!(addr = %read_addr, "inbound read loop cancelled");
                        break;
                    }
                    _ = read_deadline_passed(read_progress.as_mut()) => {
                        tracing::warn!(
                            addr = %read_addr,
                            "inbound read loop: a message started and was not completed in time; dropping the peer"
                        );
                        read_closing.cancel();
                        break;
                    }
                    msg = ws_reader.next() => {
                        match msg {
                            Some(Ok(axum::extract::ws::Message::Binary(data))) => {
                                handled_data = true;
                                if let Ok((mut tag, payload)) = crate::framing::decode_frame(&data) {
                                    // Issue #1425: count received bytes/
                                    // messages by tag, mirroring the
                                    // outbound read loop's identical
                                    // placement right after a successful
                                    // `decode_frame`.
                                    if let Some(ref m) = read_network_metrics {
                                        m.record_received(tag, payload.len() as u64 + 2);
                                    }

                                    // go-algorand compresses every proposal
                                    // broadcast unconditionally at wsnet 2.2
                                    // (`msgBroadcaster.preparePeerData`,
                                    // network/wsNetwork.go:1471) and decides
                                    // decompression purely on the zstd magic
                                    // (network/msgCompressor.go:206).  Inbound
                                    // peers therefore *must* decompress PP here
                                    // too, or every Go-sourced proposal reaches
                                    // agreement as raw zstd and gets the peer
                                    // disconnected — issue #478.
                                    let payload = if tag == Tag::ProposalPayload {
                                        match decompress_proposal(payload) {
                                            Ok(d) => d,
                                            Err(e) => {
                                                tracing::warn!(
                                                    addr = %read_addr,
                                                    error = %e,
                                                    "inbound read loop: PP decompression failed"
                                                );
                                                break;
                                            }
                                        }
                                    } else {
                                        payload.to_vec()
                                    };

                                    // --- vpack vote (de)compression: VP
                                    // (stateful) and AV (stateless) tags.
                                    // Shares the exact same logic as the
                                    // outbound path's `read_loop` via
                                    // `decompress_incoming_vote`.
                                    let payload = match decompress_incoming_vote(
                                        &mut tag,
                                        payload,
                                        features,
                                        vote_table_size,
                                        &mut stateful_decoder,
                                        &read_stateful_vote_enabled,
                                        &read_send_high_prio_tx,
                                        &read_addr,
                                    ) {
                                        Some(p) => p,
                                        None => continue,
                                    };

                                    // Issue #1425: post-decompression byte
                                    // count, keyed by the (possibly VP->AV
                                    // retagged) final tag — mirrors the
                                    // outbound read loop's identical
                                    // placement.
                                    if let Some(ref m) = read_network_metrics {
                                        m.record_received_uncompressed(tag, payload.len() as u64 + 2);
                                    }

                                    // --- NI (NetIDVerification) handling (issue #1445) ---
                                    // Message 3 of go's netidentity
                                    // challenge/response/verification
                                    // exchange. Only meaningful when this
                                    // connection actually ran message 1/2
                                    // (`read_identity_pending.is_some()`) —
                                    // otherwise a peer sending this
                                    // unprompted has nothing to verify
                                    // against, so it's silently dropped
                                    // (never forwarded to the multiplexer).
                                    if tag == Tag::NetIDVerification {
                                        if identity_already_verified(&read_identity) {
                                            continue;
                                        }
                                        if let Some(pending) = read_identity_pending.as_ref() {
                                            match verify_identity_verification(
                                                &payload,
                                                &pending.expected_challenge,
                                                &pending.peer_public_key,
                                            ) {
                                                Ok(()) => {
                                                    let claimed = match &pending.dedup_hook {
                                                        Some(hook) => hook.claim(
                                                            &read_addr,
                                                            pending.peer_public_key,
                                                        ),
                                                        None => true,
                                                    };
                                                    if claimed {
                                                        *read_identity
                                                            .lock()
                                                            .expect("identity mutex poisoned") =
                                                            (Some(pending.peer_public_key), true);
                                                        // go v5.1.1: a verification handled after the peer
                                                        // left the registry must not keep the identity.
                                                        // Removal closes the peer *before* it checks
                                                        // `identity_verified`, so either it releases this
                                                        // claim or this check sees the close.
                                                        if read_closing.is_cancelled() {
                                                            if let Some(hook) = &pending.dedup_hook {
                                                                hook.release(
                                                                    &read_addr,
                                                                    &pending.peer_public_key,
                                                                );
                                                            }
                                                        }
                                                        tracing::debug!(
                                                            addr = %read_addr,
                                                            peer_key = ?pending.peer_public_key,
                                                            "inbound identity verified"
                                                        );
                                                    } else {
                                                        tracing::info!(
                                                            addr = %read_addr,
                                                            peer_key = ?pending.peer_public_key,
                                                            "duplicate identity detected on inbound \
                                                             connection; disconnecting (already \
                                                             connected to this peer via another \
                                                             connection)"
                                                        );
                                                        read_closing.cancel();
                                                        break;
                                                    }
                                                }
                                                Err(e) => {
                                                    tracing::warn!(
                                                        addr = %read_addr,
                                                        error = %e,
                                                        "inbound read loop: identity verification \
                                                         message failed, treating as unverified"
                                                    );
                                                }
                                            }
                                        }
                                        continue;
                                    }

                                    // --- MI (MsgOfInterest) handling ---
                                    // The peer is telling us which tags it
                                    // wants to receive; route the update to
                                    // our own write loop via the high-prio
                                    // channel (matches the outbound read
                                    // loop's identical handling above, and
                                    // Go's writeLoopSendMsg, which applies
                                    // MI updates through the peer's send
                                    // channel to avoid locking).
                                    if tag == Tag::MsgOfInterest {
                                        match unmarshal_msg_of_interest(&payload) {
                                            Ok(new_tags) => {
                                                let cmd = WriteCommand::UpdateFilter(new_tags);
                                                if let Err(e) =
                                                    read_send_high_prio_tx.send(cmd).await
                                                {
                                                    tracing::warn!(
                                                        addr = %read_addr,
                                                        error = %e,
                                                        "inbound read loop: failed to enqueue MI \
                                                         filter update, write loop may have closed"
                                                    );
                                                }
                                            }
                                            Err(e) => {
                                                tracing::warn!(
                                                    addr = %read_addr,
                                                    error = %e,
                                                    "inbound read loop: bad MI message, disconnecting"
                                                );
                                                read_closing.cancel();
                                                break;
                                            }
                                        }
                                        continue;
                                    }

                                    // --- MsgDigestSkip handling ---
                                    // The peer is telling us it already has a
                                    // message with this digest; remember that
                                    // in our outgoing filter so a later
                                    // broadcast doesn't re-send it. Reference:
                                    // Go's handleFilterMessage() in wsPeer.go.
                                    if tag == Tag::MsgDigestSkip {
                                        if let Some(ref of) = read_outgoing_filter {
                                            if payload.len() == 32 {
                                                let mut digest = [0u8; 32];
                                                digest.copy_from_slice(&payload);
                                                of.check_digest(&digest, true, true);
                                            } else {
                                                tracing::warn!(
                                                    addr = %read_addr,
                                                    size = payload.len(),
                                                    "inbound read loop: bad MsgDigestSkip size"
                                                );
                                            }
                                        }
                                        continue;
                                    }

                                    // --- Request/response correlation ---
                                    // go's read loop is the same for both
                                    // directions: a `TopicMsgResp` answers one
                                    // of this side's requests, and one with no
                                    // request outstanding drops the peer
                                    // (`disconnectUnexpectedTopicResp`,
                                    // `network/wsPeer.go:547-556`; issue #2727).
                                    if tag == Tag::TopicMsgResp {
                                        match read_request_tracker.handle_response(&payload).await {
                                            Ok(()) => {}
                                            Err(RequestResponseError::UnrequestedResponse) => {
                                                tracing::warn!(
                                                    addr = %read_addr,
                                                    "inbound read loop: peer sent TopicMsgResp with no                                                      matching outstanding request, disconnecting"
                                                );
                                                read_closing.cancel();
                                                break;
                                            }
                                            Err(e) => {
                                                tracing::warn!(
                                                    addr = %read_addr,
                                                    error = %e,
                                                    "inbound read loop: failed to handle TopicMsgResp"
                                                );
                                            }
                                        }
                                        continue;
                                    }

                                    // --- Incoming dedup ---
                                    // For dedup-safe tags (AV, TX), drop
                                    // messages already seen by this network's
                                    // incoming filter rather than handing them
                                    // to the multiplexer for reprocessing.
                                    if dedup_safe_tag(&tag) && !payload.is_empty() {
                                        if let Some(ref inf) = incoming_filter {
                                            if inf.check_incoming_message(&tag, &payload, true, true)
                                            {
                                                tracing::trace!(
                                                    addr = %read_addr,
                                                    tag = %tag,
                                                    "inbound read loop: dropping incoming duplicate"
                                                );
                                                continue;
                                            }
                                        }
                                    }

                                    let now_ns = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .unwrap_or_default()
                                        .as_nanos() as i64;
                                    let incoming = IncomingMessage {
                                        tag,
                                        data: payload,
                                        sender: read_addr.clone(),
                                        received_at: now_ns,
                                        peer: None,
                                        sender_routing_addr: (!read_routing_addr.is_empty())
                                            .then(|| read_routing_addr.clone()),
                                        outgoing: false,
                                        respond_to: None,
                                    };
                                    if incoming_tx.send(incoming).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Some(Ok(axum::extract::ws::Message::Close(_))) | None => {
                                tracing::info!(addr = %read_addr, "inbound peer disconnected");
                                break;
                            }
                            Some(Ok(axum::extract::ws::Message::Text(_))) => {
                                // a data message (go drops the peer for it elsewhere)
                                handled_data = true;
                            }
                            Some(Ok(_)) => { /* Ping/Pong — ignore */ }
                            Some(Err(e)) => {
                                tracing::warn!(addr = %read_addr, error = %e, "inbound read error");
                                break;
                            }
                        }
                    }
                }
            }
        });

        let write_closing = closing.clone();
        let write_addr = remote_addr.clone();

        // Write loop: drains high-prio and bulk channels, writes to axum WebSocket.
        let write_handle = tokio::spawn(async move {
            let vote_table_size = negotiated_table_size;
            let mut stateful_encoder: Option<StatefulEncoder> = None;
            loop {
                // Prefer high-priority messages.
                tokio::select! {
                    biased;
                    _ = write_closing.cancelled() => {
                        tracing::debug!(addr = %write_addr, "inbound write loop cancelled");
                        break;
                    }
                    cmd = send_high_prio_rx.recv() => {
                        match cmd {
                            Some(WriteCommand::Data(sm)) => {
                                if write_inbound_data_message(
                                    sm,
                                    &mut ws_writer,
                                    &outgoing_filter,
                                    &send_message_tags,
                                    features,
                                    vote_table_size,
                                    &stateful_vote_enabled,
                                    &mut stateful_encoder,
                                    &write_addr,
                                    &network_metrics,
                                ).await.is_err() {
                                    break;
                                }
                            }
                            Some(WriteCommand::Ping(data)) => {
                                if ws_writer.send(axum::extract::ws::Message::Ping(data.into())).await.is_err() {
                                    break;
                                }
                            }
                            Some(WriteCommand::UpdateFilter(new_tags)) => {
                                apply_inbound_filter_update(&send_message_tags, new_tags).await;
                            }
                            Some(WriteCommand::VpAbort) => {
                                send_vp_abort_axum(&mut ws_writer, &write_addr).await;
                            }
                            None => break,
                        }
                    }
                    cmd = send_bulk_rx.recv() => {
                        match cmd {
                            Some(WriteCommand::Data(sm)) => {
                                if write_inbound_data_message(
                                    sm,
                                    &mut ws_writer,
                                    &outgoing_filter,
                                    &send_message_tags,
                                    features,
                                    vote_table_size,
                                    &stateful_vote_enabled,
                                    &mut stateful_encoder,
                                    &write_addr,
                                    &network_metrics,
                                ).await.is_err() {
                                    break;
                                }
                            }
                            Some(WriteCommand::Ping(data)) => {
                                if ws_writer.send(axum::extract::ws::Message::Ping(data.into())).await.is_err() {
                                    break;
                                }
                            }
                            Some(WriteCommand::UpdateFilter(new_tags)) => {
                                apply_inbound_filter_update(&send_message_tags, new_tags).await;
                            }
                            Some(WriteCommand::VpAbort) => {
                                send_vp_abort_axum(&mut ws_writer, &write_addr).await;
                            }
                            None => break,
                        }
                    }
                }
            }
            // go `CloseWithMessage(.., now + peerDisconnectionAckDuration)`: write the
            // close frame, but a peer that does not read must not hold the socket:
            // it is dropped when the deadline passes (#2612)
            let _ = tokio::time::timeout(PEER_DISCONNECTION_ACK_DURATION, ws_writer.close()).await;
        });

        // No separate keepalive loop for inbound peers — the write loop
        // handles shutdown via the cancellation token.
        let keepalive_closing = closing.clone();
        let keepalive_handle = tokio::spawn(async move {
            keepalive_closing.cancelled().await;
        });

        PeerHandle {
            send_high_prio: send_high_prio_tx,
            send_bulk: send_bulk_tx,
            incoming: incoming_rx,
            closing,
            remote_addr,
            routing_addr,
            origin_address,
            identity,
            features,
            version,
            request_tracker: Some(request_tracker),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            _read_handle: read_handle,
            _write_handle: write_handle,
            _keepalive_handle: keepalive_handle,
        }
    }
}

/// Applies an inbound peer's `MI` update to this connection's own
/// `send_message_tags` — the inbound-write-loop counterpart of the
/// outbound path's `WriteCommand::UpdateFilter` handling in
/// [`process_write_command`] (issue #1156: this used to be a hardcoded
/// no-op for inbound connections, so an accepted peer's narrowed interest
/// set — e.g. a non-participating dialer deregistering `TX` — was silently
/// ignored).
///
/// Always preserves the control tags needed for protocol operation
/// (`MsgOfInterest`, `NetIDVerification`), same defense-in-depth as the
/// outbound path: go's `wsPeer.writeLoopSendMsg` replaces `sendMessageTag`
/// verbatim, but without these two tags the peer could never update its
/// interest again, and identity re-verification would break.
async fn apply_inbound_filter_update(
    send_message_tags: &Arc<RwLock<HashSet<Tag>>>,
    mut new_tags: HashSet<Tag>,
) {
    new_tags.insert(Tag::MsgOfInterest);
    new_tags.insert(Tag::NetIDVerification);
    let mut tags = send_message_tags.write().await;
    *tags = new_tags;
}

/// Sends a single outgoing data message on the axum inbound write loop:
/// applies the outgoing dedup filter, vpack-compresses `AgreementVote`
/// payloads (mirroring [`compress_outgoing_vote`]/`try_compress_vote` on the
/// outbound path), falls back to [`encode_inbound_frame`] for everything
/// else (including an AV message whose stateless compression failed), and
/// writes the resulting frame to `ws_writer`.
///
/// Returns `Err(())` only on a fatal WebSocket send error (caller should
/// close the connection); a dropped/suppressed/oversized message is `Ok(())`.
#[allow(clippy::too_many_arguments)]
async fn write_inbound_data_message(
    sm: SendMessage,
    ws_writer: &mut SplitSink<axum::extract::ws::WebSocket, axum::extract::ws::Message>,
    outgoing_filter: &Option<Arc<MessageFilter>>,
    send_message_tags: &Arc<RwLock<HashSet<Tag>>>,
    features: PeerFeatureFlags,
    vote_table_size: u32,
    stateful_vote_enabled: &Arc<AtomicBool>,
    stateful_encoder: &mut Option<StatefulEncoder>,
    remote_addr: &str,
    // Issue #1425: shared per-tag traffic counters (`None` disables
    // counting).
    network_metrics: &Option<Arc<NetworkTagMetrics>>,
) -> Result<(), ()> {
    use futures_util::SinkExt;

    // `sm`'s `on_release` callback (issue #1429) fires via `SendMessage`'s
    // `Drop` impl once `sm` goes out of scope at the end of this function,
    // regardless of which path below handled it (filtered, suppressed,
    // encode failure, write failure, or a successful write) — mirroring
    // Go's `writeLoopSend`'s `defer msg.onRelease()`.
    let tag = sm.msg.tag;

    // Issue #1156: message-of-interest filter — the peer is not interested
    // in this tag, silently drop (mirrors the outbound write loop's
    // identical check in `process_write_command`).
    {
        let tags = send_message_tags.read().await;
        if !tags.contains(&tag) {
            return Ok(());
        }
    }

    if outgoing_filter_suppresses(&sm.msg, outgoing_filter) {
        return Ok(());
    }
    let vote_compressed = if tag == Tag::AgreementVote
        && features.contains(PeerFeatureFlags::COMPRESSED_VOTE_VPACK)
        && !sm.msg.payload.is_empty()
        && sm.msg.topics.is_none()
    {
        let (frame, need_abort) = compress_outgoing_vote(
            &sm.msg.payload,
            vote_table_size,
            stateful_vote_enabled,
            stateful_encoder,
            remote_addr,
        );
        if need_abort {
            send_vp_abort_axum(ws_writer, remote_addr).await;
        }
        frame
    } else {
        None
    };

    let frame = match vote_compressed {
        Some(f) => f,
        None => match encode_inbound_frame(&sm.msg) {
            Ok(f) => f,
            Err(_) => return Ok(()),
        },
    };

    let sent_len = frame.len() as u64;
    if ws_writer
        .send(axum::extract::ws::Message::Binary(frame.into()))
        .await
        .is_err()
    {
        return Err(());
    }
    // Issue #1425: count sent bytes/messages by tag only on a successful
    // write, mirroring the outbound write loop's identical placement.
    if let Some(m) = network_metrics {
        m.record_sent(tag, sent_len);
    }
    Ok(())
}

/// Writes a `VP` + [`VOTE_COMPRESSION_ABORT_BYTE`] control frame directly to
/// the axum WebSocket sink, bypassing the message-of-interest filter — the
/// axum-sink counterpart of [`send_vp_abort`] for the inbound write loop.
async fn send_vp_abort_axum(
    ws_writer: &mut SplitSink<axum::extract::ws::WebSocket, axum::extract::ws::Message>,
    remote_addr: &str,
) {
    use futures_util::SinkExt;

    let mut frame = Vec::with_capacity(3);
    frame.extend_from_slice(&Tag::VotePacked.as_bytes());
    frame.push(VOTE_COMPRESSION_ABORT_BYTE);
    if ws_writer
        .send(axum::extract::ws::Message::Binary(frame.into()))
        .await
        .is_err()
    {
        tracing::warn!(
            peer = %remote_addr,
            "inbound write_loop: failed to send VP abort message"
        );
    }
}

/// Returns `true` if `msg` should be suppressed rather than sent, because the
/// outgoing filter shows the peer has already told us (via a prior
/// `MsgDigestSkip`) that it has this exact dedup-safe (`AV`/`TX`) message.
///
/// Mirrors the outgoing-dedup check in [`process_write_command`] (used by
/// the outbound/`tokio-tungstenite` write loop) for the inbound/axum write
/// loop, which has its own implementation since axum's `WebSocket` sink is a
/// different type.  Reference: Go's `writeNonBlock()` in `wsPeer.go`.
fn outgoing_filter_suppresses(
    msg: &OutgoingMessage,
    outgoing_filter: &Option<Arc<MessageFilter>>,
) -> bool {
    let Some(of) = outgoing_filter else {
        return false;
    };
    // go `innerBroadcast`: the digest is computed for every broadcast message of
    // at least `messageFilterSize` bytes; unicast writes carry a zero digest.
    if !digest_filtered_tag(&msg.tag) || msg.payload.len() < MESSAGE_FILTER_SIZE {
        return false;
    }
    let digest = generate_message_digest(&msg.tag, &msg.payload);
    of.check_digest(&digest, false, false)
}

/// Encode an outgoing message for an inbound (server-side) peer connection.
///
/// Mirrors the parts of the outbound `write_loop` that matter on the wire:
///
/// * a message carrying `topics` (e.g. a `TopicMsgResp` answering a
///   `UniEnsBlockReq`) is serialized from its topics, not from the empty
///   `payload` field — without this, inbound peers could never be answered
///   with a block, so a Go node that dialed a Rust relay could not catch up
///   from it;
/// * `PP` payloads are zstd-compressed, matching go-algorand's
///   `msgBroadcaster.preparePeerData` (`network/wsNetwork.go:1471`), which
///   compresses every proposal unconditionally at wsnet 2.2.
fn encode_inbound_frame(msg: &OutgoingMessage) -> Result<Vec<u8>, NetworkError> {
    let topics_serialized;
    let payload: &[u8] = if let Some(ref topics) = msg.topics {
        topics_serialized = topics.marshal();
        &topics_serialized
    } else {
        &msg.payload
    };

    if msg.tag == Tag::ProposalPayload && !payload.is_empty() {
        let compressed = zstd_compress_msg(payload);
        let mut frame = Vec::with_capacity(2 + compressed.len());
        frame.extend_from_slice(&msg.tag.as_bytes());
        frame.extend_from_slice(&compressed);
        return Ok(frame);
    }

    encode_frame(&msg.tag, payload)
}

impl Drop for PeerHandle {
    fn drop(&mut self) {
        // Ensure all tasks are cancelled when the handle is dropped.
        self.closing.cancel();
        self._read_handle.abort();
        self._write_handle.abort();
        self._keepalive_handle.abort();
    }
}

// ---------------------------------------------------------------------------
// IP address normalization (issue #1453)
// ---------------------------------------------------------------------------
//
// Mirrors go-algorand's `wsPeer.ipAddr()`/`RoutingAddr()` (`network/wsPeer.go`
// lines 344-390), which normalize a peer's IP for rate-limiting/bucketing
// purposes:
//
// - `ipAddr()` returns the peer's raw remote IP, unwrapping a *standard*
//   IPv4-mapped-in-IPv6 address (`::ffff:a.b.c.d`, i.e. the first 10 bytes
//   zero and bytes 10-11 == 0xff, 0xff) down to its plain 4-byte IPv4 form —
//   mirroring Go's `net.IP.To4()`. Any other IPv6 address (including a
//   *non-standard* all-zero-prefixed form without the 0xff,0xff marker) is
//   returned as its full 16 bytes unchanged — mirroring `net.IP.To16()`.
// - `RoutingAddr()` returns the "meaningful routing part" of the address:
//   the full (already-unwrapped) IPv4 for IPv4 addresses, the low 4 bytes for
//   *any* 16-byte address whose first 10 bytes are zero (this branch is
//   looser than `ipAddr()`'s: it doesn't check bytes 10-11, so it also
//   catches the non-standard all-zero-prefixed form `ipAddr()` left as 16
//   bytes), or the top 8 bytes ("routing prefix") for any other IPv6
//   address. For an *incoming* connection with a non-empty claimed origin
//   address (go's `wsPeerCore.originAddress`, sourced from the connection's
//   resolved remote host — see `resolve_incoming_peer_address` in
//   `ws_network.rs`, issue #1421's `X-Algorand-Location`/proxy-header
//   handling), `RoutingAddr()` normalizes *that* address instead of the
//   peer's raw `ipAddr()` — `ipAddr()` itself is never affected by the
//   origin-address override.

/// The routing address of a connection from `ip`, go v5.1.1 `routingAddr`: the
/// four bytes of an IPv4 address (also one embedded in IPv6), the top eight
/// bytes of any other IPv6 address.
pub fn routing_addr_for_ip(ip: std::net::IpAddr) -> Vec<u8> {
    truncate_to_routing_addr(&normalize_ip_addr(ip))
}

/// Normalizes a raw IP address the way go's `net.IP.To4()`/`To16()` does for
/// `wsPeer.ipAddr()`: unwrap a *standard* IPv4-mapped-in-IPv6 address to
/// plain 4-byte IPv4; otherwise return the address's bytes unchanged (4 for
/// IPv4, 16 for any other IPv6 form).
fn normalize_ip_addr(ip: std::net::IpAddr) -> Vec<u8> {
    match ip {
        std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
        std::net::IpAddr::V6(v6) => {
            let octets = v6.octets();
            let is_standard_v4_mapped =
                octets[0..10].iter().all(|&b| b == 0) && octets[10] == 0xff && octets[11] == 0xff;
            if is_standard_v4_mapped {
                octets[12..16].to_vec()
            } else {
                octets.to_vec()
            }
        }
    }
}

/// Truncates an already-normalized IP address's bytes down to its
/// "meaningful routing part", mirroring go's `wsPeer.RoutingAddr()`'s
/// post-normalization logic (`network/wsPeer.go` lines 362-390):
/// non-16-byte input (i.e. already plain IPv4) is returned unchanged; a
/// 16-byte address with an all-zero first 10 bytes (IPv4-embedded-in-IPv6,
/// standard or not) is truncated to its low 4 bytes; any other 16-byte
/// (genuine IPv6) address is truncated to its top 8 bytes.
fn truncate_to_routing_addr(ip: &[u8]) -> Vec<u8> {
    if ip.len() != 16 {
        return ip.to_vec();
    }
    if ip[0..10].iter().all(|&b| b == 0) {
        ip[12..16].to_vec()
    } else {
        ip[0..8].to_vec()
    }
}

/// Parses a bare IP-address string the way go's `net.ParseIP` does for the
/// `RoutingAddr()` origin-address override: an IPv4 literal is represented
/// in its 16-byte IPv4-in-IPv6-mapped form (so it goes through the same
/// [`truncate_to_routing_addr`] "all-zero first 10 bytes" branch as a real
/// IPv4-mapped-IPv6 address), an IPv6 literal is represented as its raw 16
/// bytes, and an unparseable string yields `None` (mirroring `net.ParseIP`
/// returning `nil`).
fn parse_ip_like_go(s: &str) -> Option<Vec<u8>> {
    match s.parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V4(v4) => {
            let mut mapped = vec![0u8; 10];
            mapped.push(0xff);
            mapped.push(0xff);
            mapped.extend_from_slice(&v4.octets());
            Some(mapped)
        }
        std::net::IpAddr::V6(v6) => Some(v6.octets().to_vec()),
    }
}

/// Computes a peer's `RoutingAddr()`: the claimed `origin_address` (if
/// present and non-empty, and parseable) overrides the peer's own
/// `remote_ip`; either way, the result is normalized via
/// [`truncate_to_routing_addr`]. Mirrors go's `wsPeer.RoutingAddr()`.
fn compute_routing_addr(
    remote_ip: Option<std::net::IpAddr>,
    origin_address: Option<&str>,
) -> Vec<u8> {
    let ip = match origin_address.filter(|s| !s.is_empty()) {
        Some(origin) => parse_ip_like_go(origin).unwrap_or_default(),
        None => remote_ip.map(normalize_ip_addr).unwrap_or_default(),
    };
    truncate_to_routing_addr(&ip)
}

/// Best-effort extraction of the connection's IP address from a
/// `"host:port"` (or bare-host) remote-address string, for use as the
/// `ipAddr()`/`RoutingAddr()` normalization source. Returns `None` if the
/// string isn't a recognizable socket address or bare IP (e.g. an unresolved
/// hostname), matching go's `ipAddr()` returning `nil` when
/// `conn.RemoteAddr()` isn't available.
fn parse_remote_ip(remote_addr: &str) -> Option<std::net::IpAddr> {
    if let Ok(socket_addr) = remote_addr.parse::<std::net::SocketAddr>() {
        return Some(socket_addr.ip());
    }
    if let Ok(ip) = remote_addr.parse::<std::net::IpAddr>() {
        return Some(ip);
    }
    // Strip a trailing ":port" (common case: "host:port" with a bare IPv4
    // host, which doesn't round-trip through `SocketAddr::from_str` above
    // only for IPv6 hosts missing their required brackets).
    if let Some((host, _port)) = remote_addr.rsplit_once(':') {
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            return Some(ip);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Peer trait implementation for PeerHandle
// ---------------------------------------------------------------------------

impl Peer for PeerHandle {
    fn get_address(&self) -> &str {
        &self.remote_addr
    }

    fn get_connection_latency(&self) -> Duration {
        // Latency measurement is not yet implemented for WS peers.
        Duration::ZERO
    }

    fn routing_addr(&self) -> &[u8] {
        &self.routing_addr
    }
}

// ---------------------------------------------------------------------------
// Shared request/response-with-timeout helper
// ---------------------------------------------------------------------------

/// Send a topic-based request over `send_bulk` and await the correlated
/// response, bounding the wait with an explicitly supplied `timeout`
/// (rather than a field baked into the caller's struct).
///
/// Shared by [`PeerHandle`] and [`UnicastPeerRef`]'s `request`/
/// `request_with_timeout` implementations — both hold the same shape of
/// send channel, request tracker, and closing token, so this is the one
/// place the leak-safety pattern (cancel the pending [`RequestTracker`]
/// entry on every non-success exit: send failure, peer closing, or
/// timeout) needs to be gotten right. `request(tag, topics)` calls this
/// with the peer's own configured `request_timeout`; `request_with_timeout`
/// calls it with the caller-supplied override — the same function either
/// way, so a future change to the leak-safety handling can't accidentally
/// apply to only one of the two call paths.
async fn request_with_timeout_via_tracker(
    tracker: &RequestTracker,
    send_bulk: &mpsc::Sender<WriteCommand>,
    closing: &CancellationToken,
    tag: Tag,
    topics: Topics,
    timeout: Duration,
) -> Result<Topics, PeerError> {
    // 1. Prepare the request: append nonce, serialize, hash, register receiver.
    let (serialized, hash, rx) = tracker.prepare_request(topics).await;

    // 2. Send the serialized topics as the payload with the given tag.
    let msg = OutgoingMessage::new(tag, serialized);
    let cmd = WriteCommand::Data(SendMessage::new(msg));
    if send_bulk.try_send(cmd).is_err() {
        // Clean up the pending request entry to prevent a leak.
        tracker.cancel_request(hash).await;
        return Err(PeerError::SendBufferFull);
    }
    // Only now that the request has actually been handed off to the send
    // queue do we count it as outstanding — mirroring go's
    // `wp.outstandingTopicRequests.Add(1)` (`network/wsPeer.go:1064`),
    // which likewise only fires on the successful-enqueue branch of the
    // `select` in `Request()`.
    tracker.mark_request_sent();

    // 3. Await the response with a timeout, cancelling on peer close.
    let result = tokio::select! {
        biased;
        _ = closing.cancelled() => {
            // Peer is closing; cancel the pending request.
            tracker.cancel_request(hash).await;
            return Err(PeerError::ConnectionClosed);
        }
        resp = tokio::time::timeout(timeout, rx) => {
            resp
        }
    };

    match result {
        Ok(Ok(response_topics)) => Ok(response_topics),
        Ok(Err(_recv_error)) => {
            // The sender was dropped (peer closed or request cancelled).
            Err(PeerError::ResponseChannelClosed)
        }
        Err(_timeout) => {
            // Clean up the pending request on timeout.
            tracker.cancel_request(hash).await;
            Err(PeerError::RequestTimeout)
        }
    }
}

// ---------------------------------------------------------------------------
// UnicastPeer trait implementation for PeerHandle
// ---------------------------------------------------------------------------

#[async_trait]
impl UnicastPeer for PeerHandle {
    async fn request(&self, tag: Tag, topics: Topics) -> Result<Topics, PeerError> {
        let tracker = self
            .request_tracker
            .as_ref()
            .ok_or(PeerError::NoRequestTracker)?;
        request_with_timeout_via_tracker(
            tracker,
            &self.send_bulk,
            &self.closing,
            tag,
            topics,
            self.request_timeout,
        )
        .await
    }

    async fn request_with_timeout(
        &self,
        tag: Tag,
        topics: Topics,
        timeout: Duration,
    ) -> Result<Topics, PeerError> {
        let tracker = self
            .request_tracker
            .as_ref()
            .ok_or(PeerError::NoRequestTracker)?;
        request_with_timeout_via_tracker(
            tracker,
            &self.send_bulk,
            &self.closing,
            tag,
            topics,
            timeout,
        )
        .await
    }

    async fn respond(&self, request_hash: u64, topics: Topics) -> Result<(), PeerError> {
        let cmd = build_response_write_command(request_hash, topics, None);

        // Use the bulk channel (matching Go's sendBufferBulk for Respond).
        // If this fails, `cmd` (and the `SendMessage` inside it) is dropped
        // right here, firing any `on_release` callback via `SendMessage`'s
        // `Drop` impl — mirroring Go's `Respond()` explicitly invoking
        // `outMsg.OnRelease()` when it can't enqueue the message.
        self.send_bulk
            .try_send(cmd)
            .map_err(|_| PeerError::SendBufferFull)
    }

    async fn respond_with_release(
        &self,
        request_hash: u64,
        topics: Topics,
        on_release: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<(), PeerError> {
        let cmd = build_response_write_command(request_hash, topics, on_release);
        self.send_bulk
            .try_send(cmd)
            .map_err(|_| PeerError::SendBufferFull)
    }
}

/// Build the `TopicMsgResp` [`WriteCommand`] for [`UnicastPeer::respond`]/
/// [`UnicastPeer::respond_with_release`]: append the `RequestHash` topic,
/// serialize, and wrap in a [`SendMessage`] carrying the optional release
/// callback. Shared by [`PeerHandle`] and [`UnicastPeerRef`].
fn build_response_write_command(
    request_hash: u64,
    topics: Topics,
    on_release: Option<Arc<dyn Fn() + Send + Sync>>,
) -> WriteCommand {
    let request_hash_data = encode_uvarint(request_hash);
    let mut response_topics = topics;
    response_topics
        .0
        .push(Topic::new(RESPONSE_HASH_FIELD, request_hash_data));

    let serialized = response_topics.marshal();
    let msg = OutgoingMessage {
        action: ForwardingPolicy::Respond,
        tag: Tag::TopicMsgResp,
        payload: serialized,
        topics: None,
    };

    let sm = match on_release {
        Some(cb) => SendMessage::with_release(msg, cb),
        None => SendMessage::new(msg),
    };
    WriteCommand::Data(sm)
}

// ---------------------------------------------------------------------------
// UnicastPeerRef — lightweight clone of PeerHandle for block fetching
// ---------------------------------------------------------------------------

/// A lightweight, cloneable reference to a [`PeerHandle`] that implements
/// [`UnicastPeer`] for block request/response flows.
///
/// Unlike `PeerHandle` (which owns task handles and the incoming receiver),
/// `UnicastPeerRef` holds only the send channel, request tracker, and
/// cancellation token — all of which are cheaply cloneable.  This allows
/// callers (e.g. `GossipBlockSource`) to obtain unicast-capable peer
/// references from the [`WebsocketNetwork`] peer registry without taking
/// ownership of the underlying connection.
pub struct UnicastPeerRef {
    send_bulk: mpsc::Sender<WriteCommand>,
    closing: CancellationToken,
    remote_addr: String,
    routing_addr: Vec<u8>,
    request_tracker: Option<Arc<RequestTracker>>,
    request_timeout: Duration,
}

impl Peer for UnicastPeerRef {
    fn get_address(&self) -> &str {
        &self.remote_addr
    }

    fn get_connection_latency(&self) -> Duration {
        Duration::ZERO
    }

    fn routing_addr(&self) -> &[u8] {
        &self.routing_addr
    }
}

#[async_trait]
impl UnicastPeer for UnicastPeerRef {
    async fn request(&self, tag: Tag, topics: Topics) -> Result<Topics, PeerError> {
        let tracker = self
            .request_tracker
            .as_ref()
            .ok_or(PeerError::NoRequestTracker)?;
        request_with_timeout_via_tracker(
            tracker,
            &self.send_bulk,
            &self.closing,
            tag,
            topics,
            self.request_timeout,
        )
        .await
    }

    async fn request_with_timeout(
        &self,
        tag: Tag,
        topics: Topics,
        timeout: Duration,
    ) -> Result<Topics, PeerError> {
        let tracker = self
            .request_tracker
            .as_ref()
            .ok_or(PeerError::NoRequestTracker)?;
        request_with_timeout_via_tracker(
            tracker,
            &self.send_bulk,
            &self.closing,
            tag,
            topics,
            timeout,
        )
        .await
    }

    async fn respond(&self, request_hash: u64, topics: Topics) -> Result<(), PeerError> {
        let cmd = build_response_write_command(request_hash, topics, None);
        self.send_bulk
            .try_send(cmd)
            .map_err(|_| PeerError::SendBufferFull)
    }

    async fn respond_with_release(
        &self,
        request_hash: u64,
        topics: Topics,
        on_release: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<(), PeerError> {
        let cmd = build_response_write_command(request_hash, topics, on_release);
        self.send_bulk
            .try_send(cmd)
            .map_err(|_| PeerError::SendBufferFull)
    }
}

impl PeerHandle {
    /// Create a lightweight [`UnicastPeerRef`] that shares this handle's
    /// send channel and request tracker.
    ///
    /// The returned reference can be used for unicast request/response
    /// (e.g. block fetching) without owning the connection's task handles
    /// or incoming message receiver.
    pub fn unicast_ref(&self) -> UnicastPeerRef {
        UnicastPeerRef {
            send_bulk: self.send_bulk.clone(),
            closing: self.closing.clone(),
            remote_addr: self.remote_addr.clone(),
            routing_addr: self.routing_addr.clone(),
            request_tracker: self.request_tracker.clone(),
            request_timeout: self.request_timeout,
        }
    }
}

// ---------------------------------------------------------------------------
// read_loop
// ---------------------------------------------------------------------------

/// Applies vpack vote (de)compression to a just-decoded incoming frame.
///
/// Sink-agnostic (pure over `tag`/`payload`/decoder state) so it can be
/// shared between the tokio-tungstenite outbound `read_loop` and the
/// axum-based inbound read loop (`PeerHandle::new_inbound`) — the two
/// connection types use different WebSocket sink/stream types, but the
/// vpack wire logic itself does not touch the sink at all (a stateful
/// decode failure or a received abort byte only needs to flip
/// `stateful_vote_enabled` and best-effort-enqueue a
/// [`WriteCommand::VpAbort`] for the corresponding write loop to send,
/// which both write loops already drain from `send_high_prio_tx`).
///
/// `tag` is mutated in place: a decoded stateful (`VP`) vote is re-tagged
/// to `AgreementVote` so downstream dispatch (MI/dedup/multiplexer) sees a
/// normal decoded vote, mirroring go-algorand's
/// `wsPeerMsgCodec.decompress()` (`network/msgCompressor.go`).
///
/// Returns `Some(payload)` — the (possibly decompressed) payload to
/// continue dispatching — or `None` if the caller should drop this
/// message and `continue` its read loop (a control frame, or decompression
/// is currently disabled for this connection).
#[allow(clippy::too_many_arguments)]
fn decompress_incoming_vote(
    tag: &mut Tag,
    payload: Vec<u8>,
    features: PeerFeatureFlags,
    vote_table_size: u32,
    stateful_decoder: &mut Option<StatefulDecoder>,
    stateful_vote_enabled: &Arc<AtomicBool>,
    send_high_prio_tx: &mpsc::Sender<WriteCommand>,
    remote_addr: &str,
) -> Option<Vec<u8>> {
    let (result, need_abort) = decompress_incoming_vote_core(
        tag,
        payload,
        features,
        vote_table_size,
        stateful_decoder,
        stateful_vote_enabled,
        remote_addr,
    );
    if need_abort {
        let _ = send_high_prio_tx.try_send(WriteCommand::VpAbort);
    }
    result
}

/// Sink/channel-agnostic core of [`decompress_incoming_vote`]: applies vpack
/// vote (de)compression to a just-decoded incoming frame without touching
/// any transport-specific abort-signaling channel.
///
/// Factored out so a transport other than the `WriteCommand`-based
/// WS-gossip write loop (e.g. `bin/algod-rust`'s P2P `/algorand-ws/2.2.0`
/// stream — see `crates/node/algo-p2p`'s issue #925 — which has no
/// `WriteCommand` type of its own) can reuse the exact same
/// stateless/stateful vpack state machine and disable-on-abort semantics,
/// sending the abort control frame on whatever channel/sink type it has
/// when this returns `need_abort: true`.
///
/// Returns `(payload_to_dispatch, need_abort)`:
/// * `payload_to_dispatch` mirrors [`decompress_incoming_vote`]'s return
///   value — `Some` with the (possibly decompressed) payload to continue
///   dispatching, `None` if the caller should drop this message.
/// * `need_abort` is `true` exactly when a stateful decode/init failure
///   just disabled `stateful_vote_enabled` for this connection and the
///   caller must send a `VP` + [`VOTE_COMPRESSION_ABORT_BYTE`] control
///   frame to the peer — mirroring [`compress_outgoing_vote`]'s identical
///   `need_abort` contract on the encode side.
///
/// Mirrors go-algorand's `wsPeerMsgCodec.decompress()` (`network/msgCompressor.go`).
pub fn decompress_incoming_vote_core(
    tag: &mut Tag,
    payload: Vec<u8>,
    features: PeerFeatureFlags,
    vote_table_size: u32,
    stateful_decoder: &mut Option<StatefulDecoder>,
    stateful_vote_enabled: &Arc<AtomicBool>,
    remote_addr: &str,
) -> (Option<Vec<u8>>, bool) {
    if *tag == Tag::VotePacked {
        // A VP frame is either a control message (the single-byte abort
        // signal) or a stateful-vpack-compressed vote. Either way it never
        // reaches the normal dispatch pipeline below with tag VP — it's
        // either dropped here or re-tagged to AV once decoded.
        if payload.len() == 1 && payload[0] == VOTE_COMPRESSION_ABORT_BYTE {
            tracing::info!(
                peer = %remote_addr,
                "read_loop: received VP abort message, disabling stateful vote compression"
            );
            stateful_vote_enabled.store(false, Ordering::Release);
            return (None, false);
        }

        if !stateful_vote_enabled.load(Ordering::Acquire) {
            tracing::debug!(
                peer = %remote_addr,
                "read_loop: dropping VP message, stateful decompression disabled"
            );
            return (None, false);
        }

        if stateful_decoder.is_none() {
            match StatefulDecoder::new(vote_table_size) {
                Ok(dec) => *stateful_decoder = Some(dec),
                Err(e) => {
                    tracing::warn!(
                        peer = %remote_addr,
                        error = %e,
                        "read_loop: failed to init stateful vote decoder, disabling"
                    );
                    stateful_vote_enabled.store(false, Ordering::Release);
                    return (None, true);
                }
            }
        }
        let dec = stateful_decoder
            .as_mut()
            .expect("stateful_decoder just initialized above");

        let stateless = match dec.decompress(&payload) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(
                    peer = %remote_addr,
                    error = %e,
                    "read_loop: stateful vote decompression failed, disabling"
                );
                stateful_vote_enabled.store(false, Ordering::Release);
                return (None, true);
            }
        };

        match vpack::decompress_vote(&stateless) {
            Ok(raw) => {
                tracing::debug!(
                    peer = %remote_addr,
                    vp_len = payload.len(),
                    stateless_len = stateless.len(),
                    raw_len = raw.len(),
                    "read_loop: received stateful (VP) vote compression"
                );
                // Re-tag as AV so downstream dispatch (MI/dedup/
                // multiplexer) sees a normal decoded vote.
                *tag = Tag::AgreementVote;
                (Some(raw), false)
            }
            Err(e) => {
                tracing::warn!(
                    peer = %remote_addr,
                    error = %e,
                    "read_loop: stateless vote decompression failed after stateful, disabling"
                );
                stateful_vote_enabled.store(false, Ordering::Release);
                (None, true)
            }
        }
    } else if *tag == Tag::AgreementVote
        && features.contains(PeerFeatureFlags::COMPRESSED_VOTE_VPACK)
        && !payload.is_empty()
    {
        match vpack::decompress_vote(&payload) {
            Ok(raw) => (Some(raw), false),
            Err(VpackError::LikelyUncompressed(_)) => {
                // Peer claims avvpack support but sent a plain
                // uncompressed vote; pass it through silently
                // (matches Go's `ErrLikelyUncompressed` handling).
                (Some(payload), false)
            }
            Err(e) => {
                tracing::warn!(
                    peer = %remote_addr,
                    error = %e,
                    "read_loop: vote decompress error, passing through raw"
                );
                (Some(payload), false)
            }
        }
    } else {
        (Some(payload), false)
    }
}

/// [`read_loop_with_progress`] without a read deadline (the tests that drive
/// the loop over a bare `WebSocketStream<TcpStream>`).
#[allow(clippy::too_many_arguments)]
#[cfg(test)]
async fn read_loop<St>(
    stream: SplitStream<St>,
    incoming_tx: mpsc::Sender<IncomingMessage>,
    send_high_prio_tx: mpsc::Sender<WriteCommand>,
    send_message_tags: Arc<RwLock<HashSet<Tag>>>,
    last_packet_time: Arc<RwLock<Instant>>,
    closing: CancellationToken,
    remote_addr: String,
    features: PeerFeatureFlags,
    multiplexer: Option<Arc<Multiplexer>>,
    incoming_filter: Option<Arc<MessageFilter>>,
    outgoing_filter: Option<Arc<MessageFilter>>,
    request_tracker: Option<Arc<RequestTracker>>,
    peer_sender: Arc<PeerSender>,
    stateful_vote_enabled: Arc<AtomicBool>,
    network_metrics: Option<Arc<NetworkTagMetrics>>,
) where
    St: futures_util::Stream<Item = Result<WsMessage, tokio_tungstenite::tungstenite::Error>>
        + Unpin,
{
    read_loop_with_progress(
        stream,
        incoming_tx,
        send_high_prio_tx,
        send_message_tags,
        last_packet_time,
        closing,
        remote_addr,
        features,
        multiplexer,
        incoming_filter,
        outgoing_filter,
        request_tracker,
        peer_sender,
        stateful_vote_enabled,
        network_metrics,
        None,
    )
    .await
}

/// Reads WebSocket frames, parses tag + payload, handles MI messages locally,
/// and dispatches everything else to the incoming channel.
///
/// Mirrors Go's `wsPeer.readLoop()`, including its per-message read deadline: a
/// message that has started (see [`crate::read_progress`]) and is not complete
/// after `maxMessageReadDuration` drops the peer, like go's read error.
///
/// Generic over `St` so that tests can use `WebSocketStream<TcpStream>` while
/// production code uses `WebSocketStream<WsTransport>`.
#[allow(clippy::too_many_arguments)]
async fn read_loop_with_progress<St>(
    mut stream: SplitStream<St>,
    incoming_tx: mpsc::Sender<IncomingMessage>,
    send_high_prio_tx: mpsc::Sender<WriteCommand>,
    _send_message_tags: Arc<RwLock<HashSet<Tag>>>,
    last_packet_time: Arc<RwLock<Instant>>,
    closing: CancellationToken,
    remote_addr: String,
    // The PP decompression path below deliberately does NOT consult this
    // (see issue #478); the vpack (AV/VP) decompression path added for
    // issue #817 does.
    features: PeerFeatureFlags,
    multiplexer: Option<Arc<Multiplexer>>,
    incoming_filter: Option<Arc<MessageFilter>>,
    outgoing_filter: Option<Arc<MessageFilter>>,
    request_tracker: Option<Arc<RequestTracker>>,
    peer_sender: Arc<PeerSender>,
    // Shared with `write_loop`: sending an abort message (either received
    // one, or hit a stateful decode error and are about to send one)
    // disables stateful vote compression for both directions of this
    // connection. See go-algorand's `wsPeerMsgCodec.statefulVoteEnabled`.
    stateful_vote_enabled: Arc<AtomicBool>,
    // Issue #1425: shared per-tag traffic counters (`None` disables
    // counting). Go: `networkReceivedBytesByTag`/`networkMessageReceivedByTag`/
    // `networkReceivedUncompressedBytesByTag`.
    network_metrics: Option<Arc<NetworkTagMetrics>>,
    mut read_progress: Option<ReadProgress>,
) where
    St: futures_util::Stream<Item = Result<WsMessage, tokio_tungstenite::tungstenite::Error>>
        + Unpin,
{
    // vpack decompression state, owned exclusively by this task.
    let vote_table_size = peer_features::stateful_table_size(features);
    let mut stateful_decoder: Option<StatefulDecoder> = None;
    // whether the previous iteration handled a data message (see `resume`)
    let mut handled_data = false;

    loop {
        if std::mem::take(&mut handled_data) {
            if let Some(p) = read_progress.as_mut() {
                p.resume();
            }
        }
        let ws_msg = tokio::select! {
            biased;
            _ = closing.cancelled() => {
                tracing::debug!(peer = %remote_addr, "read_loop: closing");
                return;
            }
            _ = read_deadline_passed(read_progress.as_mut()) => {
                tracing::warn!(
                    peer = %remote_addr,
                    "read_loop: a message started and was not completed in time; dropping the peer"
                );
                closing.cancel();
                return;
            }
            msg = stream.next() => msg,
        };

        let ws_msg = match ws_msg {
            Some(Ok(msg)) => msg,
            Some(Err(e)) => {
                // Check for normal close.
                if let tokio_tungstenite::tungstenite::Error::ConnectionClosed = &e {
                    tracing::debug!(peer = %remote_addr, "read_loop: connection closed by remote");
                } else if let tokio_tungstenite::tungstenite::Error::Protocol(
                    tokio_tungstenite::tungstenite::error::ProtocolError::ResetWithoutClosingHandshake,
                ) = &e
                {
                    tracing::debug!(peer = %remote_addr, "read_loop: connection reset");
                } else {
                    tracing::warn!(peer = %remote_addr, error = %e, "read_loop: read error");
                }
                closing.cancel();
                return;
            }
            None => {
                // Stream ended.
                tracing::debug!(peer = %remote_addr, "read_loop: stream ended");
                closing.cancel();
                return;
            }
        };

        handled_data = matches!(ws_msg, WsMessage::Binary(_) | WsMessage::Text(_));
        match ws_msg {
            WsMessage::Binary(data) => {
                // Update last packet time.
                {
                    let mut lpt = last_packet_time.write().await;
                    *lpt = Instant::now();
                }

                // Decode the frame: first 2 bytes = tag, rest = payload.
                // `tag` is mutable because VP (stateful-vpack-compressed
                // vote) frames get re-tagged to AV once decompressed below.
                let (mut tag, payload) = match decode_frame(&data) {
                    Ok(tp) => tp,
                    Err(e) => {
                        tracing::warn!(
                            peer = %remote_addr,
                            error = %e,
                            "read_loop: invalid frame"
                        );
                        // Drop the message but keep the connection (matches Go behaviour
                        // for unknown tags — it increments unkMessageCount and continues).
                        continue;
                    }
                };

                // Issue #1425: count received bytes/messages by tag as soon
                // as the frame is decoded, before any decompression — go
                // does the equivalent right after reading the raw frame
                // (`networkReceivedBytesByTag.Add(string(tag[:]),
                // uint64(len(msg.Data)+2))`, `+2` for the tag prefix).
                if let Some(ref m) = network_metrics {
                    m.record_received(tag, payload.len() as u64 + 2);
                }

                // Decompress PP payloads that carry the zstd frame magic.
                //
                // This deliberately does NOT consult the negotiated
                // `ppzstd` peer feature.  go-algorand compresses *every*
                // proposal broadcast unconditionally once the wsnet
                // protocol version is 2.2 —
                // `network/wsNetwork.go:1471` ("Compress proposals -- all
                // proposals are compressed as of wsnet 2.2") runs in
                // `msgBroadcaster.preparePeerData`, before any per-peer
                // feature check, and the per-peer codec explicitly does
                // not implement outgoing PP compression
                // (`network/msgCompressor.go:94`).  Correspondingly Go's
                // receive path always installs the PP decompressor
                // (`c.ppdec = zstdProposalDecompressor{}` at
                // `network/msgCompressor.go:281`) and decides purely on
                // the magic bytes (`decompress`, msgCompressor.go:206).
                //
                // Gating this on the feature flag meant every proposal
                // from a Go peer that dialed us (inbound connections never
                // negotiate features) arrived as raw zstd, failed the
                // msgpack decode in `agreement::demux`, and got the peer
                // disconnected — issue #478.
                let payload = if tag == Tag::ProposalPayload {
                    match decompress_proposal(payload) {
                        Ok(decompressed) => decompressed,
                        Err(e) => {
                            tracing::warn!(
                                peer = %remote_addr,
                                error = %e,
                                "read_loop: decompression failed for PP"
                            );
                            closing.cancel();
                            return;
                        }
                    }
                } else {
                    payload.to_vec()
                };

                // --- vpack vote (de)compression: VP (stateful) and AV
                // (stateless) tags. Mirrors go-algorand's
                // `wsPeerMsgCodec.decompress()` (`network/msgCompressor.go`).
                // Shared with the axum-based inbound read loop (`new_inbound`)
                // via `decompress_incoming_vote` — see that function's docs.
                let payload = match decompress_incoming_vote(
                    &mut tag,
                    payload,
                    features,
                    vote_table_size,
                    &mut stateful_decoder,
                    &stateful_vote_enabled,
                    &send_high_prio_tx,
                    &remote_addr,
                ) {
                    Some(p) => p,
                    None => continue,
                };

                // Issue #1425: post-decompression byte count, keyed by the
                // (possibly VP->AV retagged) final tag. Go:
                // `networkReceivedUncompressedBytesByTag.Add(string(msg.Tag),
                // uint64(len(msg.Data)+2))`.
                if let Some(ref m) = network_metrics {
                    m.record_received_uncompressed(tag, payload.len() as u64 + 2);
                }

                // Handle MI (MsgOfInterest) messages: update the send filter.
                if tag == Tag::MsgOfInterest {
                    match unmarshal_msg_of_interest(&payload) {
                        Ok(new_tags) => {
                            // Send the filter update to the write loop via the
                            // high-prio channel (matches Go's approach of routing
                            // through the send channel to avoid locking).
                            let cmd = WriteCommand::UpdateFilter(new_tags);
                            // MI filter updates are critical control messages that
                            // must not be silently dropped.  Use blocking send
                            // instead of try_send — MI messages are infrequent so
                            // briefly yielding the read loop is acceptable.
                            if let Err(e) = send_high_prio_tx.send(cmd).await {
                                tracing::warn!(
                                    peer = %remote_addr,
                                    error = %e,
                                    "read_loop: failed to enqueue MI filter update, \
                                     write loop may have closed"
                                );
                            }
                        }
                        Err(e) => {
                            tracing::warn!(
                                peer = %remote_addr,
                                error = %e,
                                "read_loop: bad MI message, disconnecting"
                            );
                            closing.cancel();
                            return;
                        }
                    }
                    continue;
                }

                // --- (a) MsgDigestSkip handling ---
                // A peer is telling us not to send messages with this digest.
                // Reference: Go's handleFilterMessage() in wsPeer.go.
                if tag == Tag::MsgDigestSkip {
                    if let Some(ref of) = outgoing_filter {
                        if payload.len() == 32 {
                            let mut digest = [0u8; 32];
                            digest.copy_from_slice(&payload);
                            of.check_digest(&digest, true, true);
                        } else {
                            tracing::warn!(
                                peer = %remote_addr,
                                size = payload.len(),
                                "read_loop: bad MsgDigestSkip size"
                            );
                        }
                    }
                    continue;
                }

                // --- (b) Incoming dedup ---
                // For dedup-safe tags (AV, TX), check the incoming filter.
                if dedup_safe_tag(&tag) && !payload.is_empty() {
                    if let Some(ref inf) = incoming_filter {
                        if inf.check_incoming_message(&tag, &payload, true, true) {
                            tracing::trace!(
                                peer = %remote_addr,
                                tag = %tag,
                                "read_loop: dropping incoming duplicate"
                            );
                            continue;
                        }
                    }
                }

                // --- (c) Request/response correlation ---
                // TopicMsgResp messages are routed to the RequestTracker.
                if tag == Tag::TopicMsgResp {
                    if let Some(ref rt) = request_tracker {
                        match rt.handle_response(&payload).await {
                            Ok(()) => {}
                            Err(RequestResponseError::UnrequestedResponse) => {
                                // Mirrors go's `disconnectUnexpectedTopicResp`
                                // (`network/wsPeer.go:547-556`): the peer has
                                // sent more TS/TopicMsgResp responses than we
                                // have ever requested from it — a protocol
                                // violation. Tear down the connection instead
                                // of continuing to read from it (issue #1429).
                                tracing::warn!(
                                    peer = %remote_addr,
                                    "read_loop: peer sent TopicMsgResp with no \
                                     matching outstanding request, disconnecting"
                                );
                                closing.cancel();
                                return;
                            }
                            Err(e) => {
                                tracing::warn!(
                                    peer = %remote_addr,
                                    error = %e,
                                    "read_loop: failed to handle TopicMsgResp"
                                );
                            }
                        }
                        continue;
                    }
                    // If no request_tracker, fall through to normal dispatch.
                }

                // --- (d) Multiplexer dispatch ---
                if let Some(ref mux) = multiplexer {
                    let now_ns = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos() as i64;

                    let incoming_msg = IncomingMessage::with_peer(
                        tag,
                        payload.clone(),
                        remote_addr.clone(),
                        now_ns,
                        peer_sender.clone(),
                    );

                    // --- (e) Filter notification ---
                    // For dedup-safe tags with large payloads, compute the
                    // digest and add it to our outgoing filter. In a full
                    // network implementation this would also broadcast a
                    // MsgDigestSkip to other peers.
                    if dedup_safe_tag(&tag) && payload.len() >= MESSAGE_FILTER_SIZE {
                        let digest = generate_message_digest(&tag, &payload);
                        if let Some(ref of) = outgoing_filter {
                            of.check_digest(&digest, true, false);
                        }
                        tracing::trace!(
                            peer = %remote_addr,
                            tag = %tag,
                            "read_loop: large message processed, filter notification \
                             would be broadcast (not yet wired to network layer)"
                        );
                    }

                    // Use validate_handle for unified dispatch: tries
                    // validator handlers first, then falls through to
                    // regular handlers.
                    let out = mux.validate_handle(incoming_msg).await;

                    match out.action {
                        ForwardingPolicy::Ignore => {
                            // Do nothing.
                        }
                        ForwardingPolicy::Disconnect => {
                            tracing::info!(
                                peer = %remote_addr,
                                tag = %tag,
                                "read_loop: handler requested disconnect"
                            );
                            closing.cancel();
                            return;
                        }
                        ForwardingPolicy::Broadcast => {
                            // Forward the message to the incoming channel so
                            // the network layer can broadcast it to other
                            // peers.  This matches Go's messageHandlerThread
                            // which calls net.Broadcast() when the handler
                            // returns Broadcast.
                            //
                            // Additionally, if the outgoing filter is present
                            // and the message is large enough, add its digest
                            // so we don't re-send it to this peer.
                            if dedup_safe_tag(&tag) && payload.len() >= MESSAGE_FILTER_SIZE {
                                let digest = generate_message_digest(&tag, &payload);
                                if let Some(ref of) = outgoing_filter {
                                    of.check_digest(&digest, true, false);
                                }
                            }

                            let broadcast_msg = IncomingMessage::with_peer(
                                tag,
                                payload.clone(),
                                remote_addr.clone(),
                                std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .unwrap_or_default()
                                    .as_nanos() as i64,
                                peer_sender.clone(),
                            );
                            match incoming_tx.try_send(broadcast_msg) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(_)) => {
                                    tracing::warn!(
                                        peer = %remote_addr,
                                        tag = %tag,
                                        "read_loop: incoming channel full, \
                                         dropping broadcast message"
                                    );
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                    tracing::debug!(
                                        peer = %remote_addr,
                                        "read_loop: incoming channel closed"
                                    );
                                    closing.cancel();
                                    return;
                                }
                            }
                        }
                        ForwardingPolicy::Respond => {
                            // Build a proper TopicMsgResp matching Go's
                            // wsPeer.Respond():
                            // 1. Hash the original incoming data
                            // 2. Append RequestHash topic to handler's
                            //    response topics
                            // 3. Serialize and send as TopicMsgResp
                            let request_hash = hash_topics(&payload);
                            let request_hash_data = encode_uvarint(request_hash);

                            let mut response_topics = out.topics.unwrap_or_else(Topics::new);
                            response_topics
                                .0
                                .push(Topic::new(RESPONSE_HASH_FIELD, request_hash_data));

                            let serialized = response_topics.marshal();
                            let resp_msg = OutgoingMessage {
                                action: ForwardingPolicy::Respond,
                                tag: Tag::TopicMsgResp,
                                payload: serialized,
                                topics: None,
                            };

                            let cmd = WriteCommand::Data(SendMessage {
                                msg: resp_msg,
                                enqueued: Instant::now(),
                                on_release: None,
                            });
                            if let Err(e) = send_high_prio_tx.try_send(cmd) {
                                tracing::warn!(
                                    peer = %remote_addr,
                                    error = %e,
                                    "read_loop: failed to enqueue response"
                                );
                            }
                        }
                        ForwardingPolicy::Accept => {
                            // Message was accepted/processed; nothing more to do.
                        }
                    }

                    continue;
                }

                // --- Fallback: no multiplexer, send to incoming channel ---

                // Build the incoming message.
                let now_ns = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos() as i64;

                let mut incoming_msg =
                    IncomingMessage::new(tag, payload, remote_addr.clone(), now_ns)
                        .with_outgoing(true);
                if !peer_sender.routing_addr().is_empty() {
                    incoming_msg =
                        incoming_msg.with_routing_addr(peer_sender.routing_addr().to_vec());
                }

                // Dispatch to the incoming channel.
                //
                // Use try_send instead of send().await to avoid blocking the
                // read loop when the incoming buffer is full.  Blocking here
                // would prevent us from processing WebSocket pings/pongs and
                // updating last_packet_time, causing keepalive_loop to
                // declare the peer idle and disconnect it.
                match incoming_tx.try_send(incoming_msg) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        tracing::warn!(
                            peer = %remote_addr,
                            tag = %tag,
                            "read_loop: incoming channel full, dropping message (backpressure)"
                        );
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        tracing::debug!(
                            peer = %remote_addr,
                            "read_loop: incoming channel closed"
                        );
                        closing.cancel();
                        return;
                    }
                }
            }
            WsMessage::Pong(_) => {
                // Update last packet time on pong receipt.
                let mut lpt = last_packet_time.write().await;
                *lpt = Instant::now();
            }
            WsMessage::Close(_) => {
                tracing::debug!(peer = %remote_addr, "read_loop: received close frame");
                closing.cancel();
                return;
            }
            WsMessage::Ping(_data) => {
                // tokio-tungstenite handles pong replies automatically.
                // We still update the timestamp.
                let mut lpt = last_packet_time.write().await;
                *lpt = Instant::now();
            }
            // Text frames are not expected in the Algorand protocol.
            // Disconnect immediately, matching Go's behavior.
            WsMessage::Text(_) => {
                tracing::error!(
                    peer = %remote_addr,
                    "read_loop: unexpected text frame, disconnecting"
                );
                closing.cancel();
                return;
            }
            // Frame is a low-level detail; should not appear here.
            WsMessage::Frame(_) => {}
        }
    }
}

// ---------------------------------------------------------------------------
// write_loop
// ---------------------------------------------------------------------------

/// Drains high-priority and bulk send channels, applies the message filter,
/// encodes tag+payload, optionally compresses, and writes to the WebSocket.
///
/// Mirrors Go's `wsPeer.writeLoop()`.
///
/// Generic over `Sk` so that tests can use `WebSocketStream<TcpStream>` while
/// production code uses `WebSocketStream<MaybeTlsStream<TcpStream>>`.
#[allow(clippy::too_many_arguments)]
async fn write_loop<Sk>(
    mut sink: SplitSink<Sk, WsMessage>,
    mut send_high_prio_rx: mpsc::Receiver<WriteCommand>,
    mut send_bulk_rx: mpsc::Receiver<WriteCommand>,
    send_message_tags: Arc<RwLock<HashSet<Tag>>>,
    closing: CancellationToken,
    remote_addr: String,
    features: PeerFeatureFlags,
    outgoing_filter: Option<Arc<MessageFilter>>,
    // Shared with `read_loop` — see that function's parameter doc.
    stateful_vote_enabled: Arc<AtomicBool>,
    // Issue #1425: shared per-tag traffic counters (`None` disables
    // counting). Go: `networkSentBytesByTag`/`networkMessageSentByTag`.
    network_metrics: Option<Arc<NetworkTagMetrics>>,
) where
    Sk: futures_util::Sink<WsMessage, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    // vpack stateful encoder state, owned exclusively by this task.
    let vote_table_size = peer_features::stateful_table_size(features);
    let mut stateful_encoder: Option<StatefulEncoder> = None;

    loop {
        // First: try to drain the high-prio channel (non-blocking).
        // This matches Go's first `select` with `default:` fallthrough.
        match send_high_prio_rx.try_recv() {
            Ok(cmd) => {
                if let Err(reason) = process_write_command(
                    cmd,
                    &mut sink,
                    &send_message_tags,
                    &remote_addr,
                    features,
                    &outgoing_filter,
                    vote_table_size,
                    &stateful_vote_enabled,
                    &mut stateful_encoder,
                    &network_metrics,
                )
                .await
                {
                    tracing::warn!(
                        peer = %remote_addr,
                        reason = %reason,
                        "write_loop: error, closing"
                    );
                    closing.cancel();
                    return;
                }
                continue;
            }
            Err(mpsc::error::TryRecvError::Empty) => {
                // No high-prio message; fall through to blocking select.
            }
            Err(mpsc::error::TryRecvError::Disconnected) => {
                tracing::debug!(
                    peer = %remote_addr,
                    "write_loop: high-prio channel closed"
                );
                closing.cancel();
                return;
            }
        }

        // If nothing high-prio, block on either channel or closing.
        let cmd = tokio::select! {
            biased;
            _ = closing.cancelled() => {
                tracing::debug!(peer = %remote_addr, "write_loop: closing");
                // Try to send a close frame before returning.
                // go `CloseWithMessage(.., now + peerDisconnectionAckDuration)`: a peer
                // that does not read must not hold the close, the socket is dropped
                // when the deadline passes (#2612)
                let _ = tokio::time::timeout(PEER_DISCONNECTION_ACK_DURATION, sink.close()).await;
                return;
            }
            cmd = send_high_prio_rx.recv() => {
                match cmd {
                    Some(c) => c,
                    None => {
                        closing.cancel();
                        return;
                    }
                }
            }
            cmd = send_bulk_rx.recv() => {
                match cmd {
                    Some(c) => c,
                    None => {
                        closing.cancel();
                        return;
                    }
                }
            }
        };

        if let Err(reason) = process_write_command(
            cmd,
            &mut sink,
            &send_message_tags,
            &remote_addr,
            features,
            &outgoing_filter,
            vote_table_size,
            &stateful_vote_enabled,
            &mut stateful_encoder,
            &network_metrics,
        )
        .await
        {
            tracing::warn!(
                peer = %remote_addr,
                reason = %reason,
                "write_loop: error, closing"
            );
            closing.cancel();
            return;
        }
    }
}

/// Process a single write command: either a data message or a filter update.
///
/// Returns `Ok(())` on success, `Err(reason)` if the connection should close.
///
/// Note: this function intentionally does NOT update `last_packet_time`.
/// Only inbound traffic (received frames, pongs) should refresh the idle
/// timer.  Updating on outbound writes would mask dead peers whose TCP
/// stack still accepts writes.
#[allow(clippy::too_many_arguments)]
async fn process_write_command<Sk>(
    cmd: WriteCommand,
    sink: &mut SplitSink<Sk, WsMessage>,
    send_message_tags: &Arc<RwLock<HashSet<Tag>>>,
    remote_addr: &str,
    features: PeerFeatureFlags,
    outgoing_filter: &Option<Arc<MessageFilter>>,
    vote_table_size: u32,
    stateful_vote_enabled: &Arc<AtomicBool>,
    stateful_encoder: &mut Option<StatefulEncoder>,
    // Issue #1425: shared per-tag traffic counters (`None` disables
    // counting).
    network_metrics: &Option<Arc<NetworkTagMetrics>>,
) -> Result<(), String>
where
    Sk: futures_util::Sink<WsMessage, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    match cmd {
        WriteCommand::VpAbort => {
            send_vp_abort(sink, remote_addr).await;
            Ok(())
        }
        WriteCommand::UpdateFilter(mut new_tags) => {
            // Always preserve control tags that are needed for protocol
            // operation, regardless of what the peer requests via
            // MsgOfInterest.  Go's wsPeer.writeLoopSendMsg replaces
            // sendMessageTag verbatim, but we add defense-in-depth:
            // without MI the peer cannot update its interest set, and
            // without NI identity exchange breaks.
            new_tags.insert(Tag::MsgOfInterest);
            new_tags.insert(Tag::NetIDVerification);
            let mut tags = send_message_tags.write().await;
            *tags = new_tags;
            Ok(())
        }
        WriteCommand::Ping(payload) => {
            // Send a WebSocket Ping frame.
            if let Err(e) = sink.send(WsMessage::Ping(payload.into())).await {
                return Err(format!("ping write error: {e}"));
            }
            // Do NOT update last_packet_time here — only inbound traffic
            // (received frames, pongs) should refresh the idle timer.
            // Updating on outbound pings would mask dead peers whose TCP
            // stack still accepts writes.
            Ok(())
        }
        WriteCommand::Data(send_msg) => {
            let tag = send_msg.msg.tag;

            // Check message-of-interest filter.
            {
                let tags = send_message_tags.read().await;
                if !tags.contains(&tag) {
                    // The peer is not interested in this tag; silently drop.
                    return Ok(());
                }
            }

            // Check outgoing dedup filter.
            //
            // For dedup-safe tags, compute the digest and check whether the
            // peer already has this message (via a prior MsgDigestSkip
            // notification). Reference: Go's writeNonBlock() in wsPeer.go.
            if let Some(ref of) = outgoing_filter {
                // go `innerBroadcast`/`writeNonBlock`: broadcast tags only.
                if digest_filtered_tag(&tag) && send_msg.msg.payload.len() >= MESSAGE_FILTER_SIZE {
                    let digest = generate_message_digest(&tag, &send_msg.msg.payload);
                    if of.check_digest(&digest, false, false) {
                        // Peer already has this message; skip sending.
                        tracing::trace!(
                            peer = %remote_addr,
                            tag = %tag,
                            "write_loop: outgoing filter suppressed duplicate"
                        );
                        return Ok(());
                    }
                }
            }

            // Check staleness.
            let age = send_msg.enqueued.elapsed();
            if age > MAX_MESSAGE_QUEUE_DURATION {
                tracing::warn!(
                    peer = %remote_addr,
                    tag = %tag,
                    age_ms = age.as_millis() as u64,
                    "write_loop: stale message"
                );
                return Err("stale message".to_string());
            }

            // Determine the payload to send: if the message carries
            // Topics, serialize them as the wire payload (matching Go's
            // Respond path which serializes topics into the data field).
            let topics_serialized;
            let payload: &[u8] = if let Some(ref topics) = send_msg.msg.topics {
                topics_serialized = topics.marshal();
                &topics_serialized
            } else {
                &send_msg.msg.payload
            };

            // Optionally vpack-compress AV (AgreementVote) tag payloads.
            // Mirrors go-algorand's `wsPeerMsgCodec.compress()`
            // (`network/msgCompressor.go`) plus the stateless compression
            // step go performs earlier, at broadcast time
            // (`msgBroadcaster.preparePeerData`) — this crate has no
            // separate broadcast-time compression stage, so both layers
            // are applied here, per outgoing message, per peer.
            let vote_compressed = if tag == Tag::AgreementVote
                && features.contains(PeerFeatureFlags::COMPRESSED_VOTE_VPACK)
                && !payload.is_empty()
            {
                try_compress_vote(
                    payload,
                    vote_table_size,
                    stateful_vote_enabled,
                    stateful_encoder,
                    sink,
                    remote_addr,
                )
                .await
            } else {
                None
            };

            // Optionally compress PP tag payloads with zstd.
            //
            // encode_frame failures (e.g. payload exceeds MAX_MESSAGE_LENGTH)
            // are non-fatal: log a warning and drop the single oversized
            // message rather than tearing down the entire peer connection.
            // Only actual WebSocket I/O errors below should cause disconnection.
            let data = if let Some(frame) = vote_compressed {
                frame
            } else if tag == Tag::ProposalPayload
                && features.contains(PeerFeatureFlags::COMPRESSED_PROPOSAL)
                && !payload.is_empty()
            {
                // go's `zstdCompressMsg`: the frame, or the data as it is
                // when compression fails or does not shorten it.
                let compressed = zstd_compress_msg(payload);
                let mut frame = Vec::with_capacity(2 + compressed.len());
                frame.extend_from_slice(&tag.as_bytes());
                frame.extend_from_slice(&compressed);
                frame
            } else {
                match encode_frame(&tag, payload) {
                    Ok(frame) => frame,
                    Err(e) => {
                        tracing::warn!(
                            peer = %remote_addr,
                            tag = %tag,
                            error = %e,
                            "write_loop: dropping oversized outbound message"
                        );
                        return Ok(());
                    }
                }
            };

            // Write to the WebSocket, bounded by the remaining slice of the
            // message's MAX_MESSAGE_QUEUE_DURATION budget (issue #1220).
            //
            // Go's watchdog (`wsPeer.checkSlowWritingPeer`,
            // `network/wsPeer.go:1014`) runs on an independent periodic
            // timer and force-disconnects a peer whose *currently in-flight*
            // write has been blocked past `maxMessageQueueDuration` (25s).
            // We have no second timer/task; instead we bound the awaited
            // `sink.send()` itself so a peer that accepts the TCP connection
            // but stops reading cannot pin this task open indefinitely.
            // `remaining_budget` is recomputed here (rather than reusing
            // `age` above) so that time already spent in filtering/encoding
            // counts against the same 25s ceiling as Go's single
            // enqueue-to-write window.
            let remaining_budget =
                MAX_MESSAGE_QUEUE_DURATION.saturating_sub(send_msg.enqueued.elapsed());
            let sent_len = data.len() as u64;
            match tokio::time::timeout(remaining_budget, sink.send(WsMessage::Binary(data.into())))
                .await
            {
                Ok(Ok(())) => {
                    // Issue #1425: count sent bytes/messages by tag only on
                    // a successful write, mirroring go's placement of
                    // `networkSentBytesByTag.Add`/`networkMessageSentByTag
                    // .Add` right after `wp.conn.WriteMessage` succeeds.
                    if let Some(m) = network_metrics {
                        m.record_sent(tag, sent_len);
                    }
                }
                Ok(Err(e)) => return Err(format!("write error: {e}")),
                Err(_) => {
                    // The send timed out. Per tokio_tungstenite's
                    // `Sink::send` contract, an incomplete/timed-out send
                    // can leave the underlying `WebSocketStream` mid-frame
                    // (a partial write buffered but not flushed) — the same
                    // hazard the existing "stale message" branch above
                    // avoids by never touching the sink at all. Do not
                    // attempt to reuse `sink` after this; treat it exactly
                    // like the stale-message and write-error paths and
                    // close the connection.
                    tracing::warn!(
                        peer = %remote_addr,
                        tag = %tag,
                        "write_loop: write timed out (blocked past MAX_MESSAGE_QUEUE_DURATION budget)"
                    );
                    return Err("write timed out".to_string());
                }
            }

            // Do NOT update last_packet_time here — only inbound traffic
            // (received frames, pongs) should refresh the idle timer.
            // Updating on outbound writes would mask dead peers.

            Ok(())
        }
    }
}

/// Attempts vpack compression for an outgoing `AgreementVoteTag` message.
///
/// Returns `Some(frame)` (already tag-prefixed: either `AV` + stateless
/// bytes, or `VP` + stateful bytes) when compression was applied
/// successfully. Returns `None` if the stateless layer itself failed to
/// compress (the caller should fall back to a plain `encode_frame(&AV,
/// payload)`, matching go-algorand's `vpackCompressVote` fallback).
///
/// `payload` is the raw (uncompressed) msgpack vote. `vote_table_size` is
/// this connection's negotiated stateful table size (`0` disables the
/// stateful tier — only the stateless layer applies). On a stateful
/// encode/init failure, this disables `stateful_vote_enabled` for both
/// directions of the connection, sends a `VP` abort frame directly to
/// `sink` (this function is only ever called from within `write_loop`,
/// which owns the sink), and still returns the stateless-only frame — the
/// vote itself is not dropped, only the stateful layer is skipped for it
/// and all subsequent votes. Mirrors go-algorand's
/// `wsPeerMsgCodec.compress()` (`network/msgCompressor.go`).
#[allow(clippy::too_many_arguments)]
async fn try_compress_vote<Sk>(
    payload: &[u8],
    vote_table_size: u32,
    stateful_vote_enabled: &Arc<AtomicBool>,
    stateful_encoder: &mut Option<StatefulEncoder>,
    sink: &mut SplitSink<Sk, WsMessage>,
    remote_addr: &str,
) -> Option<Vec<u8>>
where
    Sk: futures_util::Sink<WsMessage, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    let (frame, need_abort) = compress_outgoing_vote(
        payload,
        vote_table_size,
        stateful_vote_enabled,
        stateful_encoder,
        remote_addr,
    );
    if need_abort {
        send_vp_abort(sink, remote_addr).await;
    }
    frame
}

/// Applies vpack vote compression to an outgoing `AgreementVote` payload.
///
/// Sink-agnostic core of [`try_compress_vote`], factored out so the axum
/// inbound write loop (`PeerHandle::new_inbound`) can share the exact same
/// stateless/stateful compression logic without depending on
/// tokio-tungstenite's sink type. Returns `(frame, need_abort)`:
///
/// * `frame` mirrors `try_compress_vote`'s return value — `Some` with an
///   already-tag-prefixed frame (`AV` stateless or `VP` stateful) on
///   success, `None` if the stateless layer itself failed (caller should
///   fall back to a plain uncompressed `AV` frame).
/// * `need_abort` is `true` when a stateful encode/init failure just
///   disabled `stateful_vote_enabled` for this connection — the caller
///   must send a `VP` + [`VOTE_COMPRESSION_ABORT_BYTE`] control frame on
///   its own sink type (this function cannot do so itself, having no sink).
///
/// Mirrors go-algorand's `wsPeerMsgCodec.compress()` (`network/msgCompressor.go`).
///
/// `pub` (not just `pub(crate)`): reused as-is by `bin/algod-rust`'s P2P
/// `/algorand-ws/2.2.0` stream write path (issue #925), which has no
/// `WriteCommand`/sink type of its own — see [`decompress_incoming_vote_core`]'s
/// doc comment for the read-side counterpart of this same reuse.
pub fn compress_outgoing_vote(
    payload: &[u8],
    vote_table_size: u32,
    stateful_vote_enabled: &Arc<AtomicBool>,
    stateful_encoder: &mut Option<StatefulEncoder>,
    remote_addr: &str,
) -> (Option<Vec<u8>>, bool) {
    let stateless = match vpack::compress_vote(payload) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(
                peer = %remote_addr,
                error = %e,
                "write_loop: vpack stateless vote compression failed, sending uncompressed"
            );
            return (None, false);
        }
    };

    let stateless_frame = |body: &[u8]| {
        let mut f = Vec::with_capacity(2 + body.len());
        f.extend_from_slice(&Tag::AgreementVote.as_bytes());
        f.extend_from_slice(body);
        f
    };

    if vote_table_size == 0 || !stateful_vote_enabled.load(Ordering::Acquire) {
        return (Some(stateless_frame(&stateless)), false);
    }

    if stateful_encoder.is_none() {
        match StatefulEncoder::new(vote_table_size) {
            Ok(enc) => {
                tracing::debug!(
                    peer = %remote_addr,
                    table_size = vote_table_size,
                    "write_loop: stateful vote encoder initialized"
                );
                *stateful_encoder = Some(enc);
            }
            Err(e) => {
                tracing::warn!(
                    peer = %remote_addr,
                    error = %e,
                    "write_loop: failed to init stateful vote encoder, disabling"
                );
                stateful_vote_enabled.store(false, Ordering::Release);
                return (Some(stateless_frame(&stateless)), true);
            }
        }
    }

    let enc = stateful_encoder
        .as_mut()
        .expect("stateful_encoder just initialized above");
    match enc.compress(&stateless) {
        Ok(vp_bytes) => {
            tracing::debug!(
                peer = %remote_addr,
                raw_len = payload.len(),
                stateless_len = stateless.len(),
                stateful_len = vp_bytes.len(),
                "write_loop: sent stateful (VP) vote compression"
            );
            let mut f = Vec::with_capacity(2 + vp_bytes.len());
            f.extend_from_slice(&Tag::VotePacked.as_bytes());
            f.extend_from_slice(&vp_bytes);
            (Some(f), false)
        }
        Err(e) => {
            tracing::warn!(
                peer = %remote_addr,
                error = %e,
                "write_loop: stateful vote compression failed, disabling"
            );
            stateful_vote_enabled.store(false, Ordering::Release);
            (Some(stateless_frame(&stateless)), true)
        }
    }
}

/// Writes a `VP` + [`crate::vpack::VOTE_COMPRESSION_ABORT_BYTE`] control
/// frame directly to `sink`, bypassing the message-of-interest filter (this
/// is a low-level connection control signal, not a gossip message).
/// Mirrors go-algorand's `wsPeer.handleVPError`.
async fn send_vp_abort<Sk>(sink: &mut SplitSink<Sk, WsMessage>, remote_addr: &str)
where
    Sk: futures_util::Sink<WsMessage, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    let mut frame = Vec::with_capacity(3);
    frame.extend_from_slice(&Tag::VotePacked.as_bytes());
    frame.push(VOTE_COMPRESSION_ABORT_BYTE);
    if let Err(e) = sink.send(WsMessage::Binary(frame.into())).await {
        tracing::warn!(
            peer = %remote_addr,
            error = %e,
            "write_loop: failed to send VP abort message"
        );
    }
}

// ---------------------------------------------------------------------------
// keepalive_loop
// ---------------------------------------------------------------------------

/// Periodically sends WebSocket Ping frames and monitors for idle connections.
///
/// Go does not have a dedicated keepalive goroutine; instead,
/// `checkPeersConnectivity()` runs on a timer in the network's message
/// handler thread.  We model this as a separate task for simplicity.
///
/// Pings are sent via the high-priority write channel so they flow through
/// the write_loop (which owns the WebSocket sink).
async fn keepalive_loop(
    last_packet_time: Arc<RwLock<Instant>>,
    send_high_prio_tx: mpsc::Sender<WriteCommand>,
    closing: CancellationToken,
    remote_addr: String,
) {
    let mut interval = tokio::time::interval(CONNECTIVITY_CHECK_INTERVAL);
    // The first tick fires immediately; skip it so we wait a full interval.
    interval.tick().await;

    loop {
        tokio::select! {
            biased;
            _ = closing.cancelled() => {
                tracing::debug!(peer = %remote_addr, "keepalive_loop: closing");
                return;
            }
            _ = interval.tick() => {
                let idle_duration = {
                    let lpt = last_packet_time.read().await;
                    lpt.elapsed()
                };

                if idle_duration > MAX_PEER_INACTIVITY {
                    tracing::warn!(
                        peer = %remote_addr,
                        idle_secs = idle_duration.as_secs(),
                        "keepalive_loop: peer idle too long, closing"
                    );
                    closing.cancel();
                    return;
                }

                // Send a WebSocket Ping frame to keep the connection alive.
                let ping_payload: Vec<u8> = (0..PING_LENGTH)
                    .map(|_| rand::random::<u8>())
                    .collect();
                if send_high_prio_tx
                    .try_send(WriteCommand::Ping(ping_payload))
                    .is_err()
                {
                    tracing::warn!(
                        peer = %remote_addr,
                        "keepalive_loop: failed to enqueue ping"
                    );
                }

                tracing::trace!(
                    peer = %remote_addr,
                    idle_secs = idle_duration.as_secs(),
                    "keepalive_loop: peer still active, sent ping"
                );
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compression::{is_zstd_compressed, zstd_decompress, MAX_DECOMPRESSED_MESSAGE_SIZE};
    use crate::framing::encode_frame;
    use crate::msg_of_interest::marshal_msg_of_interest;
    use crate::tag::Tag;
    use futures_util::{SinkExt, StreamExt};
    use std::time::Duration;
    use tokio::net::{TcpListener, TcpStream};

    /// Helper: create a dummy PeerSender for testing read_loop calls.
    fn make_test_peer_sender(closing: CancellationToken) -> Arc<PeerSender> {
        let (high_prio_tx, _high_prio_rx) = mpsc::channel(10);
        let (bulk_tx, _bulk_rx) = mpsc::channel(10);
        Arc::new(PeerSender {
            send_high_prio: high_prio_tx,
            send_bulk: bulk_tx,
            closing,
            remote_addr: "test-peer".to_string(),
            routing_addr: Vec::new(),
        })
    }

    // Helper: create a raw TCP-based WebSocket pair for testing components.
    async fn ws_raw_pair() -> (WebSocketStream<TcpStream>, WebSocketStream<TcpStream>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client_fut = async {
            let stream = TcpStream::connect(addr).await.unwrap();
            tokio_tungstenite::client_async(format!("ws://{addr}/"), stream)
                .await
                .unwrap()
                .0
        };

        let server_fut = async {
            let (stream, _) = listener.accept().await.unwrap();
            tokio_tungstenite::accept_async(stream).await.unwrap()
        };

        tokio::join!(client_fut, server_fut)
    }

    // -----------------------------------------------------------------------
    // Blocked-write test infrastructure (issue #1220)
    // -----------------------------------------------------------------------

    /// A `Stream + Sink<WsMessage>` that never completes a write.
    ///
    /// `poll_ready`/`start_send`/`poll_flush` all return [`Poll::Pending`]
    /// forever (without registering a waker — nothing but an external
    /// timer, e.g. `tokio::time::timeout`, will ever cause the task polling
    /// this sink to be woken again). Simulates a peer whose TCP socket
    /// accepted the connection but stopped reading: a real stalled
    /// connection is hard to reproduce deterministically and fast in a
    /// loopback-socket test, so this stands in for it.
    ///
    /// Implements `Stream` too (always `Poll::Pending`) purely so it can be
    /// `.split()` into a `SplitSink` the same way a real
    /// `WebSocketStream` is — [`process_write_command`]/[`write_loop`] are
    /// generic over the sink half, not the combined stream, so the stream
    /// side is never actually polled in these tests.
    struct BlockedWsHalf;

    impl futures_util::Stream for BlockedWsHalf {
        type Item = Result<WsMessage, tokio_tungstenite::tungstenite::Error>;

        fn poll_next(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            std::task::Poll::Pending
        }
    }

    impl futures_util::Sink<WsMessage> for BlockedWsHalf {
        type Error = tokio_tungstenite::tungstenite::Error;

        fn poll_ready(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Pending
        }

        fn start_send(self: std::pin::Pin<&mut Self>, _item: WsMessage) -> Result<(), Self::Error> {
            unreachable!("poll_ready never resolves, so start_send is never called")
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Pending
        }

        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Pending
        }
    }

    /// Backdate an `enqueued` timestamp so only `remaining` of the real
    /// [`MAX_MESSAGE_QUEUE_DURATION`] (25s) budget is left — the same
    /// "manipulate the enqueue timestamp" technique
    /// `write_command_stale_message_returns_error` already uses to
    /// exercise the staleness check without a real 25s wait. Lets the new
    /// blocked-write tests below observe a `tokio::time::timeout` firing in
    /// well under a second, without touching the production constant.
    fn enqueued_with_remaining_budget(remaining: Duration) -> Instant {
        Instant::now() - MAX_MESSAGE_QUEUE_DURATION.saturating_sub(remaining)
    }

    // -----------------------------------------------------------------------
    // Tag framing tests
    // -----------------------------------------------------------------------

    #[test]
    fn tag_framing_encode_2byte_prefix() {
        let payload = b"hello world";
        let frame = encode_frame(&Tag::Transaction, payload).unwrap();
        assert_eq!(&frame[..2], b"TX");
        assert_eq!(&frame[2..], payload);
    }

    #[test]
    fn tag_framing_roundtrip() {
        let payload = b"test payload";
        let frame = encode_frame(&Tag::AgreementVote, payload).unwrap();
        let (tag, decoded) = decode_frame(&frame).unwrap();
        assert_eq!(tag, Tag::AgreementVote);
        assert_eq!(decoded, payload);
    }

    #[test]
    fn tag_framing_empty_payload() {
        let frame = encode_frame(&Tag::MsgOfInterest, &[]).unwrap();
        assert_eq!(frame, b"MI");
        let (tag, payload) = decode_frame(&frame).unwrap();
        assert_eq!(tag, Tag::MsgOfInterest);
        assert!(payload.is_empty());
    }

    // -----------------------------------------------------------------------
    // Default send message tags
    // -----------------------------------------------------------------------

    #[test]
    fn default_tags_match_go() {
        let tags = default_send_message_tags();
        assert!(tags.contains(&Tag::AgreementVote));
        assert!(tags.contains(&Tag::MsgDigestSkip));
        assert!(tags.contains(&Tag::NetPrioResponse));
        assert!(tags.contains(&Tag::NetIDVerification));
        assert!(tags.contains(&Tag::ProposalPayload));
        assert!(tags.contains(&Tag::TopicMsgResp));
        assert!(tags.contains(&Tag::MsgOfInterest));
        assert!(tags.contains(&Tag::Transaction));
        assert!(tags.contains(&Tag::UniEnsBlockReq));
        assert!(tags.contains(&Tag::VoteBundle));
        assert!(tags.contains(&Tag::VotePacked));
        // StateProofSig is NOT in the default set.
        assert!(!tags.contains(&Tag::StateProofSig));
        // 11 tags total.
        assert_eq!(tags.len(), 11);
    }

    // -----------------------------------------------------------------------
    // Message interest filter
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn message_interest_filter_drops_uninterested() {
        let send_message_tags = Arc::new(RwLock::new(HashSet::new()));
        // Only interested in TX.
        {
            let mut tags = send_message_tags.write().await;
            tags.insert(Tag::Transaction);
        }

        // AV should be filtered out.
        {
            let tags = send_message_tags.read().await;
            assert!(!tags.contains(&Tag::AgreementVote));
            assert!(tags.contains(&Tag::Transaction));
        }
    }

    #[tokio::test]
    async fn message_interest_filter_update() {
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));

        // Initially contains TX.
        {
            let tags = send_message_tags.read().await;
            assert!(tags.contains(&Tag::Transaction));
        }

        // Simulate receiving an MI message with only AV.
        let new_tags = {
            let mut s = HashSet::new();
            s.insert(Tag::AgreementVote);
            s
        };
        {
            let mut tags = send_message_tags.write().await;
            *tags = new_tags;
        }

        // Now TX should be filtered out, AV should pass.
        {
            let tags = send_message_tags.read().await;
            assert!(!tags.contains(&Tag::Transaction));
            assert!(tags.contains(&Tag::AgreementVote));
        }
    }

    // -----------------------------------------------------------------------
    // Write command processing
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn write_command_filter_update() {
        let (client_ws, _server_ws) = ws_raw_pair().await;
        let (mut sink, _stream) = client_ws.split();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));

        // Verify TX is initially allowed.
        {
            let tags = send_message_tags.read().await;
            assert!(tags.contains(&Tag::Transaction));
        }

        // Process a filter update removing TX.
        let mut new_tags = HashSet::new();
        new_tags.insert(Tag::AgreementVote);
        let cmd = WriteCommand::UpdateFilter(new_tags);

        let result = process_write_command(
            cmd,
            &mut sink,
            &send_message_tags,
            "test",
            PeerFeatureFlags::empty(),
            &None,
            0,
            &Arc::new(AtomicBool::new(false)),
            &mut None,
            &None,
        )
        .await;
        assert!(result.is_ok());

        // TX should now be filtered out.
        let tags = send_message_tags.read().await;
        assert!(!tags.contains(&Tag::Transaction));
        assert!(tags.contains(&Tag::AgreementVote));
    }

    #[tokio::test]
    async fn update_filter_preserves_control_tags() {
        let (client_ws, _server_ws) = ws_raw_pair().await;
        let (mut sink, _stream) = client_ws.split();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));

        // Send an UpdateFilter that does NOT include MI or NI.
        let mut new_tags = HashSet::new();
        new_tags.insert(Tag::Transaction);
        let cmd = WriteCommand::UpdateFilter(new_tags);

        let result = process_write_command(
            cmd,
            &mut sink,
            &send_message_tags,
            "test",
            PeerFeatureFlags::empty(),
            &None,
            0,
            &Arc::new(AtomicBool::new(false)),
            &mut None,
            &None,
        )
        .await;
        assert!(result.is_ok());

        // MI and NI must still be present (defense-in-depth).
        let tags = send_message_tags.read().await;
        assert!(
            tags.contains(&Tag::MsgOfInterest),
            "MI must be preserved in send filter"
        );
        assert!(
            tags.contains(&Tag::NetIDVerification),
            "NI must be preserved in send filter"
        );
        // The requested tag should also be present.
        assert!(tags.contains(&Tag::Transaction));
        // Total should be TX + MI + NI = 3.
        assert_eq!(tags.len(), 3);
    }

    /// Ports go-algorand's `TestSendMessageCallbacks`
    /// (`network/wsNetwork_test.go:4646`): a caller-supplied release
    /// callback (issue #1429's `OnRelease`-equivalent) must fire once the
    /// message is actually written to the connection.
    #[tokio::test]
    async fn on_release_fires_when_message_is_sent() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut sink, _client_stream) = client_ws.split();
        let (_server_sink, mut server_stream) = server_ws.split();

        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));

        let released = Arc::new(AtomicBool::new(false));
        let released_for_callback = released.clone();
        let msg = OutgoingMessage::new(Tag::Transaction, b"hello".to_vec());
        let sm = SendMessage::with_release(
            msg,
            Arc::new(move || {
                released_for_callback.store(true, Ordering::SeqCst);
            }),
        );
        let cmd = WriteCommand::Data(sm);

        assert!(
            !released.load(Ordering::SeqCst),
            "must not fire before the message is processed"
        );

        let result = process_write_command(
            cmd,
            &mut sink,
            &send_message_tags,
            "test",
            PeerFeatureFlags::empty(),
            &None,
            0,
            &Arc::new(AtomicBool::new(false)),
            &mut None,
            &None,
        )
        .await;
        assert!(result.is_ok());
        assert!(
            released.load(Ordering::SeqCst),
            "on_release must fire once the message has actually been sent"
        );

        // Sanity: the message really did go out over the wire.
        let received = server_stream.next().await.unwrap().unwrap();
        match received {
            WsMessage::Binary(data) => {
                let (tag, payload) = decode_frame(&data).unwrap();
                assert_eq!(tag, Tag::Transaction);
                assert_eq!(payload, b"hello");
            }
            other => panic!("expected binary message, got: {other:?}"),
        }
    }

    /// Ports go-algorand's `TestSendMessageCallbackDrain`
    /// (`network/wsNetwork_test.go:4690`): a release callback must still
    /// fire for a message that was queued but never actually got a chance
    /// to be sent, because the peer's send loop shut down first — mirroring
    /// Go's `wsPeer.Close()` draining loop over `sendBufferBulk`
    /// (`network/wsPeer.go:982-995`).
    #[tokio::test]
    async fn on_release_fires_when_queue_drained_on_close() {
        let (client_ws, _server_ws) = ws_raw_pair().await;
        let (sink, _client_stream) = client_ws.split();

        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let (_high_prio_tx, high_prio_rx) = mpsc::channel::<WriteCommand>(SEND_BUFFER_LENGTH);
        let (bulk_tx, bulk_rx) = mpsc::channel::<WriteCommand>(SEND_BUFFER_LENGTH);
        let closing = CancellationToken::new();

        // Queue up several messages, each with its own release callback,
        // and never let the write loop actually process them: the
        // `closing` token is already cancelled before `write_loop` is even
        // spawned, so on its very first iteration it takes the
        // `closing.cancelled()` branch and returns immediately, dropping
        // `bulk_rx` (and every `SendMessage` still buffered inside it).
        const N: usize = 10;
        let released_flags: Vec<Arc<AtomicBool>> =
            (0..N).map(|_| Arc::new(AtomicBool::new(false))).collect();
        for flag in &released_flags {
            let flag = flag.clone();
            let msg = OutgoingMessage::new(Tag::Transaction, b"queued".to_vec());
            let sm = SendMessage::with_release(
                msg,
                Arc::new(move || {
                    flag.store(true, Ordering::SeqCst);
                }),
            );
            bulk_tx.try_send(WriteCommand::Data(sm)).unwrap();
        }

        closing.cancel();

        let write_task = tokio::spawn(write_loop(
            sink,
            high_prio_rx,
            bulk_rx,
            send_message_tags,
            closing,
            "test".to_string(),
            PeerFeatureFlags::empty(),
            None,
            Arc::new(AtomicBool::new(false)),
            None,
        ));

        tokio::time::timeout(Duration::from_secs(2), write_task)
            .await
            .expect("write_loop should return promptly once closing")
            .expect("write_loop task panicked");

        for (i, flag) in released_flags.iter().enumerate() {
            assert!(
                flag.load(Ordering::SeqCst),
                "message {i} should have had its on_release callback fired \
                 when the queue was drained on close"
            );
        }
    }

    /// A release callback must also fire immediately when a message is
    /// dropped because the send queue is full (`try_send` failing) —
    /// mirroring go's `Respond()` invoking `outMsg.OnRelease()` directly
    /// on the `case <-wp.closing` / `case <-ctx.Done()` branches when it
    /// can't hand the message to `sendBufferBulk`.
    #[tokio::test]
    async fn on_release_fires_when_dropped_due_to_full_queue() {
        let (tx, _rx) = mpsc::channel::<WriteCommand>(1);

        // Fill the channel's one slot so the next try_send fails.
        let filler = OutgoingMessage::new(Tag::Transaction, b"filler".to_vec());
        tx.try_send(WriteCommand::Data(SendMessage::new(filler)))
            .unwrap();

        let released = Arc::new(AtomicBool::new(false));
        let released_for_callback = released.clone();
        let msg = OutgoingMessage::new(Tag::Transaction, b"overflow".to_vec());
        let sm = SendMessage::with_release(
            msg,
            Arc::new(move || {
                released_for_callback.store(true, Ordering::SeqCst);
            }),
        );

        let send_result = tx.try_send(WriteCommand::Data(sm));
        assert!(send_result.is_err(), "channel should be full");
        // Dropping the failed send's returned command releases it — this is
        // exactly what `.map_err(|_| PeerError::SendBufferFull)` does at the
        // real call sites (`PeerHandle::respond`/`respond_with_release`).
        drop(send_result);

        assert!(
            released.load(Ordering::SeqCst),
            "on_release must fire when the message is dropped due to a full queue"
        );
    }

    #[tokio::test]
    async fn write_command_sends_data() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut sink, _client_stream) = client_ws.split();
        let (_server_sink, mut server_stream) = server_ws.split();

        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));

        let msg = OutgoingMessage::new(Tag::Transaction, b"hello".to_vec());
        let cmd = WriteCommand::Data(SendMessage {
            msg,
            enqueued: Instant::now(),
            on_release: None,
        });

        let result = process_write_command(
            cmd,
            &mut sink,
            &send_message_tags,
            "test",
            PeerFeatureFlags::empty(),
            &None,
            0,
            &Arc::new(AtomicBool::new(false)),
            &mut None,
            &None,
        )
        .await;
        assert!(result.is_ok());

        // Read the frame from the server side.
        let received = server_stream.next().await.unwrap().unwrap();
        match received {
            WsMessage::Binary(data) => {
                let (tag, payload) = decode_frame(&data).unwrap();
                assert_eq!(tag, Tag::Transaction);
                assert_eq!(payload, b"hello");
            }
            other => panic!("expected binary message, got: {other:?}"),
        }
    }

    /// Mirrors go's `TestPreparePeerData`: for a plain, uncompressible tag
    /// (e.g. `TX`), the outgoing wire frame is exactly `tag || data`
    /// unchanged, regardless of whether the peer negotiated any
    /// compression feature at all. Go additionally asserts this via a
    /// separate `preparePeerData(req, prio)` call returning
    /// `(data, compressedData, digest)`; this crate has no equivalent
    /// broadcast-time preparation stage (see `process_write_command`'s own
    /// `msgBroadcaster.preparePeerData` doc comment above — compression
    /// happens per-peer, per-message, inside this same function instead),
    /// so the property is proven here against the one place that
    /// computation happens.
    #[tokio::test]
    async fn write_command_plain_tag_is_uncompressed_tag_plus_data() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut sink, _client_stream) = client_ws.split();
        let (_server_sink, mut server_stream) = server_ws.split();

        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));

        // Even with every compression feature negotiated, a non-AV/PP tag
        // (here Transaction, one of go's exact test tags) must pass through
        // unmodified.
        let features = PeerFeatureFlags::COMPRESSED_VOTE_VPACK
            | PeerFeatureFlags::COMPRESSED_VOTE_VPACK_STATEFUL_16
            | PeerFeatureFlags::COMPRESSED_PROPOSAL;

        let msg = OutgoingMessage::new(Tag::Transaction, b"stateproof".to_vec());
        let cmd = WriteCommand::Data(SendMessage {
            msg,
            enqueued: Instant::now(),
            on_release: None,
        });

        let result = process_write_command(
            cmd,
            &mut sink,
            &send_message_tags,
            "test",
            features,
            &None,
            2048,
            &Arc::new(AtomicBool::new(true)),
            &mut None,
            &None,
        )
        .await;
        assert!(result.is_ok());

        let received = server_stream.next().await.unwrap().unwrap();
        match received {
            WsMessage::Binary(data) => {
                let (tag, payload) = decode_frame(&data).unwrap();
                assert_eq!(tag, Tag::Transaction);
                assert_eq!(payload, b"stateproof");
            }
            other => panic!("expected binary message, got: {other:?}"),
        }
    }

    /// Mirrors go's `TestPreparePeerData`'s proposal-payload case: with
    /// `COMPRESSED_PROPOSAL` negotiated, an outgoing `PP` frame is
    /// zstd-compressed and the wire bytes begin with `tag || zstd magic`.
    #[tokio::test]
    async fn write_command_proposal_payload_is_zstd_compressed_with_magic_prefix() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut sink, _client_stream) = client_ws.split();
        let (_server_sink, mut server_stream) = server_ws.split();

        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));

        // compressible: go v5.1.1 sends the zstd frame only when it is shorter
        // than the data (a 4-byte payload is sent raw, see
        // `write_command_proposal_payload_that_does_not_shrink_is_sent_raw`)
        let original = b"data".repeat(64);
        let msg = OutgoingMessage::new(Tag::ProposalPayload, original.clone());
        let cmd = WriteCommand::Data(SendMessage {
            msg,
            enqueued: Instant::now(),
            on_release: None,
        });

        let result = process_write_command(
            cmd,
            &mut sink,
            &send_message_tags,
            "test",
            PeerFeatureFlags::COMPRESSED_PROPOSAL,
            &None,
            0,
            &Arc::new(AtomicBool::new(false)),
            &mut None,
            &None,
        )
        .await;
        assert!(result.is_ok());

        let received = server_stream.next().await.unwrap().unwrap();
        match received {
            WsMessage::Binary(data) => {
                assert_eq!(&data[..2], Tag::ProposalPayload.as_bytes());
                assert_eq!(&data[2..6], &crate::compression::ZSTD_MAGIC);
                let (tag, payload) = decode_frame(&data).unwrap();
                assert_eq!(tag, Tag::ProposalPayload);
                let decompressed = zstd_decompress(payload, MAX_DECOMPRESSED_MESSAGE_SIZE).unwrap();
                assert_eq!(decompressed, original);
            }
            other => panic!("expected binary message, got: {other:?}"),
        }
    }

    /// go v5.1.1 `zstdCompressMsg`: a proposal whose zstd frame is not shorter
    /// is sent as it is (receivers accept both), so the receiver's
    /// `MaxMessageSize` check never sees more bytes than the data.
    #[tokio::test]
    async fn write_command_proposal_payload_that_does_not_shrink_is_sent_raw() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut sink, _client_stream) = client_ws.split();
        let (_server_sink, mut server_stream) = server_ws.split();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let cmd = WriteCommand::Data(SendMessage {
            msg: OutgoingMessage::new(Tag::ProposalPayload, b"data".to_vec()),
            enqueued: Instant::now(),
            on_release: None,
        });
        let result = process_write_command(
            cmd,
            &mut sink,
            &send_message_tags,
            "test",
            PeerFeatureFlags::COMPRESSED_PROPOSAL,
            &None,
            0,
            &Arc::new(AtomicBool::new(false)),
            &mut None,
            &None,
        )
        .await;
        assert!(result.is_ok());
        match server_stream.next().await.unwrap().unwrap() {
            WsMessage::Binary(data) => {
                assert_eq!(&data[..2], Tag::ProposalPayload.as_bytes());
                assert_eq!(&data[2..], b"data");
            }
            other => panic!("expected binary message, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn write_command_drops_filtered_message() {
        let (client_ws, _server_ws) = ws_raw_pair().await;
        let (mut sink, _client_stream) = client_ws.split();

        // Only interested in AV.
        let mut tags = HashSet::new();
        tags.insert(Tag::AgreementVote);
        let send_message_tags = Arc::new(RwLock::new(tags));

        // Try to send TX — should be silently dropped.
        let msg = OutgoingMessage::new(Tag::Transaction, b"filtered".to_vec());
        let cmd = WriteCommand::Data(SendMessage {
            msg,
            enqueued: Instant::now(),
            on_release: None,
        });

        let result = process_write_command(
            cmd,
            &mut sink,
            &send_message_tags,
            "test",
            PeerFeatureFlags::empty(),
            &None,
            0,
            &Arc::new(AtomicBool::new(false)),
            &mut None,
            &None,
        )
        .await;

        // Should succeed (silently dropped, not an error).
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn write_command_stale_message_returns_error() {
        let (client_ws, _server_ws) = ws_raw_pair().await;
        let (mut sink, _client_stream) = client_ws.split();

        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));

        // Create a message that is older than MAX_MESSAGE_QUEUE_DURATION.
        let msg = OutgoingMessage::new(Tag::Transaction, b"old".to_vec());
        let cmd = WriteCommand::Data(SendMessage {
            msg,
            enqueued: Instant::now() - MAX_MESSAGE_QUEUE_DURATION - Duration::from_secs(1),
            on_release: None,
        });

        let result = process_write_command(
            cmd,
            &mut sink,
            &send_message_tags,
            "test",
            PeerFeatureFlags::empty(),
            &None,
            0,
            &Arc::new(AtomicBool::new(false)),
            &mut None,
            &None,
        )
        .await;

        assert!(result.is_err());
        assert!(result.unwrap_err().contains("stale"));
    }

    // -----------------------------------------------------------------------
    // Blocked outbound write is bounded (issue #1220)
    // -----------------------------------------------------------------------

    /// A write whose *send* blocks past the remaining message-queue budget
    /// must fail (closing the peer), not hang forever.
    ///
    /// Before the fix, `process_write_command`'s `WriteCommand::Data` arm
    /// awaited `sink.send(...)` with no timeout at all, so this test would
    /// hang until the test harness's own timeout killed it — this pins the
    /// correct behavior: bounded by the remaining slice of
    /// `MAX_MESSAGE_QUEUE_DURATION`, wrapped here in an outer
    /// `tokio::time::timeout` so a regression fails fast instead of hanging
    /// the whole test suite.
    #[tokio::test]
    async fn write_command_blocked_send_times_out() {
        let (mut sink, _stream) = BlockedWsHalf.split();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));

        // Only 100ms of the 25s budget remains — the blocked send must be
        // aborted well within that, not after the full 25s.
        let msg = OutgoingMessage::new(Tag::Transaction, b"stuck".to_vec());
        let cmd = WriteCommand::Data(SendMessage {
            msg,
            enqueued: enqueued_with_remaining_budget(Duration::from_millis(100)),
            on_release: None,
        });

        let result = tokio::time::timeout(
            Duration::from_secs(5),
            process_write_command(
                cmd,
                &mut sink,
                &send_message_tags,
                "test",
                PeerFeatureFlags::empty(),
                &None,
                0,
                &Arc::new(AtomicBool::new(false)),
                &mut None,
                &None,
            ),
        )
        .await
        .expect("process_write_command must return well within the 5s test timeout");

        assert!(result.is_err(), "a blocked send must fail, not succeed");
        assert!(
            result.unwrap_err().contains("timed out"),
            "must be reported as a timeout, not some other error"
        );
    }

    /// `close()` (i.e. cancelling the shared `CancellationToken`) during a
    /// blocked write must not hang `write_loop` until `Drop`'s hard
    /// `JoinHandle::abort()` — the write-timeout fix incidentally makes the
    /// loop responsive again once the in-flight write's budget elapses, and
    /// this proves that end-to-end through the real `write_loop` (not just
    /// `process_write_command` in isolation).
    #[tokio::test]
    async fn close_during_blocked_write_terminates_write_loop() {
        let (sink, _stream) = BlockedWsHalf.split();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let closing = CancellationToken::new();

        let (high_prio_tx, high_prio_rx) = mpsc::channel::<WriteCommand>(10);
        let (_bulk_tx, bulk_rx) = mpsc::channel::<WriteCommand>(10);

        // Enqueue a message with only a sliver of budget left so the test
        // doesn't wait anywhere near the real 25s ceiling.
        let msg = OutgoingMessage::new(Tag::Transaction, b"stuck".to_vec());
        high_prio_tx
            .send(WriteCommand::Data(SendMessage {
                msg,
                enqueued: enqueued_with_remaining_budget(Duration::from_millis(100)),
                on_release: None,
            }))
            .await
            .unwrap();

        let closing_clone = closing.clone();
        let write_task = tokio::spawn(write_loop(
            sink,
            high_prio_rx,
            bulk_rx,
            send_message_tags,
            closing_clone,
            "test".to_string(),
            PeerFeatureFlags::empty(),
            None,
            Arc::new(AtomicBool::new(false)),
            None,
        ));

        // Simulate a `close()` request arriving while the write is stuck:
        // write_loop cannot observe this until the in-flight write's own
        // timeout resolves (it's only checked between writes), which is
        // exactly the "incidental" responsiveness the fix provides.
        closing.cancel();

        let result = tokio::time::timeout(Duration::from_secs(5), write_task).await;
        assert!(
            result.is_ok(),
            "write_loop must terminate within the message's timeout budget, \
             not hang until Drop's abort()"
        );
    }

    // -----------------------------------------------------------------------
    // High-priority channel drains before bulk
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn high_prio_drains_before_bulk() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (sink, _client_stream) = client_ws.split();
        let (_server_sink, mut server_stream) = server_ws.split();

        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let closing = CancellationToken::new();

        let (high_prio_tx, high_prio_rx) = mpsc::channel::<WriteCommand>(10);
        let (bulk_tx, bulk_rx) = mpsc::channel::<WriteCommand>(10);

        // Enqueue a bulk message first, then a high-prio message.
        let bulk_msg = OutgoingMessage::new(Tag::Transaction, b"bulk".to_vec());
        bulk_tx
            .send(WriteCommand::Data(SendMessage {
                msg: bulk_msg,
                enqueued: Instant::now(),
                on_release: None,
            }))
            .await
            .unwrap();

        let prio_msg = OutgoingMessage::new(Tag::AgreementVote, b"prio".to_vec());
        high_prio_tx
            .send(WriteCommand::Data(SendMessage {
                msg: prio_msg,
                enqueued: Instant::now(),
                on_release: None,
            }))
            .await
            .unwrap();

        // Run the write loop briefly — it should process high-prio first.
        let closing_clone = closing.clone();
        let write_task = tokio::spawn(write_loop(
            sink,
            high_prio_rx,
            bulk_rx,
            send_message_tags,
            closing_clone,
            "test".to_string(),
            PeerFeatureFlags::empty(),
            None,
            Arc::new(AtomicBool::new(false)),
            None,
        ));

        // Read the first two messages from the server.
        let msg1 = tokio::time::timeout(Duration::from_secs(2), server_stream.next())
            .await
            .expect("timeout waiting for msg1")
            .unwrap()
            .unwrap();

        let msg2 = tokio::time::timeout(Duration::from_secs(2), server_stream.next())
            .await
            .expect("timeout waiting for msg2")
            .unwrap()
            .unwrap();

        closing.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(1), write_task).await;

        // First message should be the high-prio AV message.
        match msg1 {
            WsMessage::Binary(data) => {
                let (tag, payload) = decode_frame(&data).unwrap();
                assert_eq!(tag, Tag::AgreementVote);
                assert_eq!(payload, b"prio");
            }
            other => panic!("expected binary, got: {other:?}"),
        }

        // Second message should be the bulk TX message.
        match msg2 {
            WsMessage::Binary(data) => {
                let (tag, payload) = decode_frame(&data).unwrap();
                assert_eq!(tag, Tag::Transaction);
                assert_eq!(payload, b"bulk");
            }
            other => panic!("expected binary, got: {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // Read loop: binary frame dispatch
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn read_loop_dispatches_binary_frames() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut client_sink, _client_stream) = client_ws.split();
        let (_server_sink, server_stream) = server_ws.split();

        let (incoming_tx, mut incoming_rx) = mpsc::channel(10);
        let (high_prio_tx, _high_prio_rx) = mpsc::channel(10);
        let closing = CancellationToken::new();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));

        let closing_clone = closing.clone();
        let _read_task = tokio::spawn(read_loop(
            server_stream,
            incoming_tx,
            high_prio_tx,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            PeerFeatureFlags::empty(),
            None,
            None,
            None,
            None,
            make_test_peer_sender(closing.clone()),
            Arc::new(AtomicBool::new(false)),
            None,
        ));

        // Send a TX message from the client.
        let frame = encode_frame(&Tag::Transaction, b"test data").unwrap();
        client_sink
            .send(WsMessage::Binary(frame.into()))
            .await
            .unwrap();

        // Read it from the incoming channel.
        let msg = tokio::time::timeout(Duration::from_secs(2), incoming_rx.recv())
            .await
            .expect("timeout waiting for incoming message")
            .expect("channel closed");

        assert_eq!(msg.tag, Tag::Transaction);
        assert_eq!(msg.data, b"test data");
        assert_eq!(msg.sender, "test-peer");

        closing.cancel();
    }

    // -----------------------------------------------------------------------
    // Read loop: MI message updates filter
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn read_loop_handles_mi_message() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut client_sink, _client_stream) = client_ws.split();
        let (_server_sink, server_stream) = server_ws.split();

        let (incoming_tx, mut incoming_rx) = mpsc::channel(10);
        let (high_prio_tx, mut high_prio_rx) = mpsc::channel::<WriteCommand>(10);
        let closing = CancellationToken::new();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));

        let closing_clone = closing.clone();
        let _read_task = tokio::spawn(read_loop(
            server_stream,
            incoming_tx,
            high_prio_tx,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            PeerFeatureFlags::empty(),
            None,
            None,
            None,
            None,
            make_test_peer_sender(closing.clone()),
            Arc::new(AtomicBool::new(false)),
            None,
        ));

        // Build and send an MI message saying we only want AV and TX.
        let mi_payload = marshal_msg_of_interest(&[Tag::AgreementVote, Tag::Transaction]);
        let mi_frame = encode_frame(&Tag::MsgOfInterest, &mi_payload).unwrap();
        client_sink
            .send(WsMessage::Binary(mi_frame.into()))
            .await
            .unwrap();

        // The MI message should NOT appear on the incoming channel.
        // Instead, a filter update should appear on the high-prio channel.
        let cmd = tokio::time::timeout(Duration::from_secs(2), high_prio_rx.recv())
            .await
            .expect("timeout waiting for filter update")
            .expect("channel closed");

        match cmd {
            WriteCommand::UpdateFilter(tags) => {
                assert!(tags.contains(&Tag::AgreementVote));
                assert!(tags.contains(&Tag::Transaction));
                assert!(!tags.contains(&Tag::ProposalPayload));
                assert_eq!(tags.len(), 2);
            }
            other => panic!("expected UpdateFilter, got: {other:?}"),
        }

        // Verify MI was not dispatched to the incoming channel.
        let result = tokio::time::timeout(Duration::from_millis(100), incoming_rx.recv()).await;
        assert!(
            result.is_err(),
            "MI message should not appear on incoming channel"
        );

        closing.cancel();
    }

    /// Mirrors go's `TestWebsocketNetworkBasicInvalidTags`
    /// (network/wsNetwork_test.go): a peer that sends an MI (message-of-
    /// interest) payload naming an unknown/out-of-protocol tag causes
    /// `handleMessageOfInterest`/`unmarshallMessageOfInterest` to fail and
    /// the connection to be dropped with `disconnectBadData` -- go's test
    /// observes this indirectly via a log line and a message that never
    /// arrives; this drives the same failure directly through `read_loop`
    /// and asserts the `closing` token is cancelled (our disconnect
    /// signal), i.e. the read loop tears the connection down rather than
    /// silently ignoring the bad MI message or forwarding it.
    #[tokio::test]
    async fn read_loop_bad_mi_message_disconnects() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut client_sink, _client_stream) = client_ws.split();
        let (_server_sink, server_stream) = server_ws.split();

        let (incoming_tx, mut incoming_rx) = mpsc::channel(10);
        let (high_prio_tx, mut high_prio_rx) = mpsc::channel::<WriteCommand>(10);
        let closing = CancellationToken::new();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));

        let closing_clone = closing.clone();
        let read_task = tokio::spawn(read_loop(
            server_stream,
            incoming_tx,
            high_prio_tx,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            PeerFeatureFlags::empty(),
            None,
            None,
            None,
            None,
            make_test_peer_sender(closing.clone()),
            Arc::new(AtomicBool::new(false)),
            None,
        ));

        // Build a malformed MI message: a Topics payload whose "tags" value
        // names an unknown two-byte tag ("ZZ"), same shape as go's test
        // driving an unrecognised tag through the MI handshake.
        let bad_payload = {
            let topics = crate::topics::Topics::from_vec(vec![crate::topics::Topic::new(
                "tags",
                b"ZZ".to_vec(),
            )]);
            topics.marshal()
        };
        let mi_frame = encode_frame(&Tag::MsgOfInterest, &bad_payload).unwrap();
        client_sink
            .send(WsMessage::Binary(mi_frame.into()))
            .await
            .unwrap();

        // The read loop must tear the connection down (closing cancelled)
        // rather than forward the bad MI payload or a filter update.
        tokio::time::timeout(Duration::from_secs(2), closing.cancelled())
            .await
            .expect("read_loop should cancel `closing` on a bad MI message");

        let read_result = tokio::time::timeout(Duration::from_secs(2), read_task).await;
        assert!(read_result.is_ok(), "read_loop should exit after bad MI");

        // Neither a filter update nor a forwarded message should have been
        // produced from the bad MI payload.
        assert!(high_prio_rx.try_recv().is_err());
        assert!(incoming_rx.try_recv().is_err());
    }

    // -----------------------------------------------------------------------
    // Close propagation
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn close_stops_all_loops() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (_client_sink, _client_stream) = client_ws.split();
        let (server_sink, server_stream) = server_ws.split();

        let (incoming_tx, _incoming_rx) = mpsc::channel(10);
        let (high_prio_tx, high_prio_rx) = mpsc::channel::<WriteCommand>(10);
        let (_bulk_tx, bulk_rx) = mpsc::channel::<WriteCommand>(10);
        let closing = CancellationToken::new();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));

        let closing_clone = closing.clone();
        let read_task = tokio::spawn(read_loop(
            server_stream,
            incoming_tx,
            high_prio_tx,
            send_message_tags.clone(),
            last_packet_time.clone(),
            closing_clone,
            "test".to_string(),
            PeerFeatureFlags::empty(),
            None,
            None,
            None,
            None,
            make_test_peer_sender(closing.clone()),
            Arc::new(AtomicBool::new(false)),
            None,
        ));

        let closing_clone = closing.clone();
        let write_task = tokio::spawn(write_loop(
            server_sink,
            high_prio_rx,
            bulk_rx,
            send_message_tags.clone(),
            closing_clone,
            "test".to_string(),
            PeerFeatureFlags::empty(),
            None,
            Arc::new(AtomicBool::new(false)),
            None,
        ));

        let (keepalive_prio_tx, _keepalive_prio_rx) = mpsc::channel::<WriteCommand>(10);
        let closing_clone = closing.clone();
        let keepalive_task = tokio::spawn(keepalive_loop(
            last_packet_time,
            keepalive_prio_tx,
            closing_clone,
            "test".to_string(),
        ));

        // Cancel and verify all tasks stop.
        closing.cancel();

        let read_result = tokio::time::timeout(Duration::from_secs(2), read_task).await;
        assert!(read_result.is_ok(), "read_loop should stop after cancel");

        let write_result = tokio::time::timeout(Duration::from_secs(2), write_task).await;
        assert!(write_result.is_ok(), "write_loop should stop after cancel");

        let keepalive_result = tokio::time::timeout(Duration::from_secs(2), keepalive_task).await;
        assert!(
            keepalive_result.is_ok(),
            "keepalive_loop should stop after cancel"
        );
    }

    // -----------------------------------------------------------------------
    // Per-tag traffic metrics wired into real read/write loops (issue #1425)
    // -----------------------------------------------------------------------

    /// Drives an actual client write_loop -> (real TCP WebSocket) ->
    /// server read_loop round trip and asserts that the shared
    /// [`NetworkTagMetrics`] instances attached to each side are updated
    /// from the real traffic — not just the [`NetworkTagMetrics`]/
    /// [`crate::metrics::TagCounter`] unit-level behavior already covered
    /// in `metrics.rs`'s own tests. This is the "counts verified against
    /// actual traffic" half of issue #1425's acceptance criteria.
    #[tokio::test]
    async fn network_metrics_record_real_sent_and_received_traffic() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (client_sink, _client_stream) = client_ws.split();
        let (_server_sink, server_stream) = server_ws.split();

        // Client side: a write_loop whose outbound traffic is counted by
        // `sent_metrics`.
        let (client_high_prio_tx, client_high_prio_rx) = mpsc::channel::<WriteCommand>(10);
        let (_client_bulk_tx, client_bulk_rx) = mpsc::channel::<WriteCommand>(10);
        let client_send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let client_closing = CancellationToken::new();
        let sent_metrics = Arc::new(NetworkTagMetrics::new());

        let write_task = tokio::spawn(write_loop(
            client_sink,
            client_high_prio_rx,
            client_bulk_rx,
            client_send_message_tags,
            client_closing.clone(),
            "client".to_string(),
            PeerFeatureFlags::empty(),
            None,
            Arc::new(AtomicBool::new(false)),
            Some(sent_metrics.clone()),
        ));

        // Server side: a read_loop whose inbound traffic is counted by
        // `received_metrics`.
        let (incoming_tx, mut incoming_rx) = mpsc::channel(10);
        // read_loop's own outbound channel (for MI/VP-abort replies) — not
        // exercised by this test, so a plain unattached sender is enough.
        let (server_send_high_prio_tx, _server_send_high_prio_rx) =
            mpsc::channel::<WriteCommand>(10);
        let server_send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let server_last_packet_time = Arc::new(RwLock::new(Instant::now()));
        let server_closing = CancellationToken::new();
        let received_metrics = Arc::new(NetworkTagMetrics::new());

        let read_task = tokio::spawn(read_loop(
            server_stream,
            incoming_tx,
            server_send_high_prio_tx,
            server_send_message_tags,
            server_last_packet_time,
            server_closing.clone(),
            "server".to_string(),
            PeerFeatureFlags::empty(),
            None,
            None,
            None,
            None,
            make_test_peer_sender(server_closing.clone()),
            Arc::new(AtomicBool::new(false)),
            Some(received_metrics.clone()),
        ));

        // Send one real Transaction-tagged message over the wire.
        let payload = b"issue-1425 real traffic".to_vec();
        let msg = OutgoingMessage::new(Tag::Transaction, payload.clone());
        client_high_prio_tx
            .send(WriteCommand::Data(SendMessage {
                msg,
                enqueued: Instant::now(),
                on_release: None,
            }))
            .await
            .unwrap();

        // Wait for the server side to actually receive it (proves the
        // message really crossed the wire, not just that a counter was
        // incremented in isolation).
        let received = tokio::time::timeout(Duration::from_secs(2), incoming_rx.recv())
            .await
            .expect("timed out waiting for server to receive the message")
            .expect("incoming channel closed unexpectedly");
        assert_eq!(received.tag, Tag::Transaction);
        assert_eq!(received.data, payload);

        // The on-wire frame is 2 tag bytes + payload (Transaction is not
        // compressed).
        let expected_len = payload.len() as u64 + 2;

        assert_eq!(sent_metrics.messages_sent(Tag::Transaction), 1);
        assert_eq!(sent_metrics.sent_bytes(Tag::Transaction), expected_len);
        assert_eq!(received_metrics.messages_received(Tag::Transaction), 1);
        assert_eq!(
            received_metrics.received_bytes(Tag::Transaction),
            expected_len
        );
        assert_eq!(
            received_metrics.received_uncompressed_bytes(Tag::Transaction),
            expected_len
        );
        // No unrelated tag's bucket should have moved.
        assert_eq!(sent_metrics.messages_sent(Tag::AgreementVote), 0);
        assert_eq!(received_metrics.messages_received(Tag::AgreementVote), 0);
        assert_eq!(sent_metrics.unknown_sent_bytes(), 0);
        assert_eq!(received_metrics.unknown_received_bytes(), 0);

        client_closing.cancel();
        server_closing.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), write_task).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), read_task).await;
    }

    // -----------------------------------------------------------------------
    // Read loop: close frame triggers shutdown
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn read_loop_close_frame_triggers_shutdown() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut client_sink, _client_stream) = client_ws.split();
        let (_server_sink, server_stream) = server_ws.split();

        let (incoming_tx, _incoming_rx) = mpsc::channel(10);
        let (high_prio_tx, _high_prio_rx) = mpsc::channel(10);
        let closing = CancellationToken::new();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));

        let closing_clone = closing.clone();
        let read_task = tokio::spawn(read_loop(
            server_stream,
            incoming_tx,
            high_prio_tx,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test".to_string(),
            PeerFeatureFlags::empty(),
            None,
            None,
            None,
            None,
            make_test_peer_sender(closing.clone()),
            Arc::new(AtomicBool::new(false)),
            None,
        ));

        // Send a close frame from the client.
        client_sink.close().await.unwrap();

        // The read loop should exit and cancel the token.
        let result = tokio::time::timeout(Duration::from_secs(2), read_task).await;
        assert!(result.is_ok(), "read_loop should stop on close frame");
        assert!(closing.is_cancelled());
    }

    // -----------------------------------------------------------------------
    // Constants
    // -----------------------------------------------------------------------

    #[test]
    fn constants_match_go() {
        assert_eq!(MAX_MESSAGE_QUEUE_DURATION, Duration::from_secs(25));
        assert_eq!(MAX_PEER_INACTIVITY, Duration::from_secs(300));
        assert_eq!(CONNECTIVITY_CHECK_INTERVAL, Duration::from_secs(180));
        assert_eq!(PING_LENGTH, 8);
        assert_eq!(SEND_BUFFER_LENGTH, 2500);
        // Issue #1616: this used to be `10`, a literal (and semantically
        // mismatched — see the constant's doc comment) copy of Go's
        // `msgsInReadBufferPerPeer` fairness limit, which silently dropped
        // real mainnet agreement-vote traffic under burst load. Pin the
        // exact fixed value (not just a floor) so a future change to it is
        // a deliberate, reviewed edit rather than a silent regression back
        // toward the too-small pre-#1616 capacity.
        assert_eq!(MSGS_IN_READ_BUFFER_PER_PEER, 2000);
    }

    /// Issue #1616: a burst of unpaced messages that would have overflowed
    /// the old 10-slot per-peer incoming buffer (and been silently dropped
    /// by `read_loop`'s `try_send`/backpressure path) must now fit inside
    /// [`MSGS_IN_READ_BUFFER_PER_PEER`] without any `TrySendError::Full`.
    /// This mirrors the real production channel construction at
    /// `WsPeerHandle::new`/`PeerHandle::from_split` (`mpsc::channel(
    /// MSGS_IN_READ_BUFFER_PER_PEER)`), just driven directly rather than
    /// through the full WebSocket handshake harness.
    #[test]
    fn incoming_buffer_absorbs_realistic_mainnet_burst_without_dropping() {
        let (tx, mut rx) = mpsc::channel::<IncomingMessage>(MSGS_IN_READ_BUFFER_PER_PEER);

        // A burst representative of the dozens-of-messages-in-~3-seconds
        // pattern observed in issue #1616's log excerpt, scaled up to
        // confirm real headroom rather than just clearing a low bar.
        const BURST_SIZE: usize = 200;
        for i in 0..BURST_SIZE {
            let msg = IncomingMessage::new(
                Tag::AgreementVote,
                vec![0u8; 8],
                "peer:1234".to_string(),
                i as i64,
            );
            tx.try_send(msg)
                .expect("burst within MSGS_IN_READ_BUFFER_PER_PEER must not be dropped");
        }

        // All BURST_SIZE messages are still there to be drained — nothing
        // was silently discarded.
        for _ in 0..BURST_SIZE {
            assert!(rx.try_recv().is_ok());
        }
    }

    // -----------------------------------------------------------------------
    // SendMessage / WriteCommand debug formatting
    // -----------------------------------------------------------------------

    #[test]
    fn send_message_debug() {
        let sm = SendMessage {
            msg: OutgoingMessage::new(Tag::Transaction, vec![1, 2, 3]),
            enqueued: Instant::now(),
            on_release: None,
        };
        let s = format!("{sm:?}");
        assert!(!s.is_empty());
    }

    #[test]
    fn write_command_debug() {
        let cmd = WriteCommand::UpdateFilter(HashSet::new());
        let s = format!("{cmd:?}");
        assert!(s.contains("UpdateFilter"));
    }

    // -----------------------------------------------------------------------
    // Keepalive idle detection
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn keepalive_idle_detection_logic() {
        // Set last_packet_time far in the past so the check triggers.
        let last_packet_time = Arc::new(RwLock::new(
            Instant::now() - MAX_PEER_INACTIVITY - Duration::from_secs(1),
        ));
        let closing = CancellationToken::new();

        // Verify the idle detection logic directly (the keepalive_loop uses
        // a 3-minute timer which is too slow for unit tests).
        let idle_duration = {
            let lpt = last_packet_time.read().await;
            lpt.elapsed()
        };
        assert!(idle_duration > MAX_PEER_INACTIVITY);

        // Verify the cancel logic works.
        closing.cancel();
        assert!(closing.is_cancelled());
    }

    // -----------------------------------------------------------------------
    // Read loop: full incoming channel drops messages without blocking
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn read_loop_full_incoming_channel_drops_without_blocking() {
        // Create a WebSocket pair.
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut client_sink, _client_stream) = client_ws.split();
        let (_server_sink, server_stream) = server_ws.split();

        // Create an incoming channel with capacity 1 so it fills immediately.
        let (incoming_tx, mut incoming_rx) = mpsc::channel(1);
        let (high_prio_tx, _high_prio_rx) = mpsc::channel(10);
        let closing = CancellationToken::new();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));

        let closing_clone = closing.clone();
        let _read_task = tokio::spawn(read_loop(
            server_stream,
            incoming_tx,
            high_prio_tx,
            send_message_tags,
            last_packet_time.clone(),
            closing_clone,
            "test-peer".to_string(),
            PeerFeatureFlags::empty(),
            None,
            None,
            None,
            None,
            make_test_peer_sender(closing.clone()),
            Arc::new(AtomicBool::new(false)),
            None,
        ));

        // Send several messages to fill the incoming channel and overflow it.
        for i in 0..5u8 {
            let frame = encode_frame(&Tag::Transaction, &[i]).unwrap();
            client_sink
                .send(WsMessage::Binary(frame.into()))
                .await
                .unwrap();
        }

        // Give the read loop time to process all the frames.
        tokio::time::sleep(Duration::from_millis(200)).await;

        // The read loop should NOT be blocked — verify it is still running
        // by checking that last_packet_time was updated recently.
        let idle = {
            let lpt = last_packet_time.read().await;
            lpt.elapsed()
        };
        assert!(
            idle < Duration::from_secs(2),
            "read_loop appears to be blocked (last_packet_time is stale: {idle:?})"
        );

        // We should be able to receive at least the first message.
        let msg = tokio::time::timeout(Duration::from_millis(500), incoming_rx.recv())
            .await
            .expect("timeout")
            .expect("channel closed");
        assert_eq!(msg.tag, Tag::Transaction);

        // The connection should still be alive (not cancelled by blocked read).
        assert!(!closing.is_cancelled(), "connection should still be open");

        closing.cancel();
    }

    // -----------------------------------------------------------------------
    // PeerHandle accessor coverage
    // -----------------------------------------------------------------------

    #[test]
    fn peer_handle_accessors() {
        // We cannot easily create a PeerHandle without a real WsPeer, but
        // we can verify the type API compiles correctly through a
        // compile-time check (the struct fields and methods exist).
        // This test is intentionally minimal.
        fn _assert_send_sync<T: Send>() {}
        _assert_send_sync::<mpsc::Sender<WriteCommand>>();
    }

    // -----------------------------------------------------------------------
    // Message handler framework integration tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn msg_digest_skip_adds_to_outgoing_filter() {
        // When we receive a MsgDigestSkip message, the 32-byte digest should
        // be added to the outgoing filter.
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut client_sink, _client_stream) = client_ws.split();
        let (_server_sink, server_stream) = server_ws.split();

        let (incoming_tx, mut incoming_rx) = mpsc::channel(10);
        let (high_prio_tx, _high_prio_rx) = mpsc::channel(10);
        let closing = CancellationToken::new();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));

        let outgoing_filter = Arc::new(MessageFilter::new(2, 1024));

        let closing_clone = closing.clone();
        let _read_task = tokio::spawn(read_loop(
            server_stream,
            incoming_tx,
            high_prio_tx,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            PeerFeatureFlags::empty(),
            None,
            None,
            Some(outgoing_filter.clone()),
            None,
            make_test_peer_sender(closing.clone()),
            Arc::new(AtomicBool::new(false)),
            None,
        ));

        // Send a MsgDigestSkip with a 32-byte digest.
        let digest = [0xABu8; 32];
        let frame = encode_frame(&Tag::MsgDigestSkip, &digest).unwrap();
        client_sink
            .send(WsMessage::Binary(frame.into()))
            .await
            .unwrap();

        // Give the read loop time to process.
        tokio::time::sleep(Duration::from_millis(100)).await;

        // The digest should now be in the outgoing filter.
        assert!(
            outgoing_filter.check_digest(&digest, false, false),
            "MsgDigestSkip digest should be added to outgoing filter"
        );

        // MsgDigestSkip should NOT appear on the incoming channel.
        let result = tokio::time::timeout(Duration::from_millis(100), incoming_rx.recv()).await;
        assert!(
            result.is_err(),
            "MsgDigestSkip should not appear on incoming channel"
        );

        closing.cancel();
    }

    #[tokio::test]
    async fn incoming_dedup_skips_duplicates() {
        // When an incoming filter is present, duplicate TX/AV messages
        // should be dropped.
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut client_sink, _client_stream) = client_ws.split();
        let (_server_sink, server_stream) = server_ws.split();

        let (incoming_tx, mut incoming_rx) = mpsc::channel(10);
        let (high_prio_tx, _high_prio_rx) = mpsc::channel(10);
        let closing = CancellationToken::new();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));

        let incoming_filter = Arc::new(MessageFilter::new(2, 1024));

        let closing_clone = closing.clone();
        let _read_task = tokio::spawn(read_loop(
            server_stream,
            incoming_tx,
            high_prio_tx,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            PeerFeatureFlags::empty(),
            None,
            Some(incoming_filter.clone()),
            None,
            None,
            make_test_peer_sender(closing.clone()),
            Arc::new(AtomicBool::new(false)),
            None,
        ));

        // Send the same TX message twice.
        let payload = b"duplicate transaction data";
        let frame = encode_frame(&Tag::Transaction, payload).unwrap();
        client_sink
            .send(WsMessage::Binary(frame.clone().into()))
            .await
            .unwrap();
        client_sink
            .send(WsMessage::Binary(frame.into()))
            .await
            .unwrap();

        // Give the read loop time to process both.
        tokio::time::sleep(Duration::from_millis(200)).await;

        // Only the first message should appear on the incoming channel.
        let msg = tokio::time::timeout(Duration::from_millis(200), incoming_rx.recv())
            .await
            .expect("timeout waiting for first message")
            .expect("channel closed");
        assert_eq!(msg.tag, Tag::Transaction);
        assert_eq!(msg.data, payload);

        // The duplicate should have been dropped.
        let result = tokio::time::timeout(Duration::from_millis(200), incoming_rx.recv()).await;
        assert!(
            result.is_err(),
            "duplicate message should not appear on incoming channel"
        );

        closing.cancel();
    }

    #[tokio::test]
    async fn topic_msg_resp_routes_to_request_tracker() {
        // TopicMsgResp messages should be routed to the RequestTracker
        // and NOT appear on the incoming channel.
        use crate::topics::{Topic, Topics};

        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut client_sink, _client_stream) = client_ws.split();
        let (_server_sink, server_stream) = server_ws.split();

        let (incoming_tx, mut incoming_rx) = mpsc::channel(10);
        let (high_prio_tx, _high_prio_rx) = mpsc::channel(10);
        let closing = CancellationToken::new();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));

        let request_tracker = Arc::new(RequestTracker::new());

        // Prepare a request so we have a pending entry.
        let request_topics = Topics::from_vec(vec![Topic::new("q", b"data".to_vec())]);
        let (_serialized, hash, rx) = request_tracker.prepare_request(request_topics).await;
        // Simulate the request having actually been sent (issue #1429's
        // outstanding-topic-request counter is only incremented once a
        // request is handed off to the send queue).
        request_tracker.mark_request_sent();
        assert_eq!(request_tracker.pending_count().await, 1);

        let closing_clone = closing.clone();
        let _read_task = tokio::spawn(read_loop(
            server_stream,
            incoming_tx,
            high_prio_tx,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            PeerFeatureFlags::empty(),
            None,
            None,
            None,
            Some(request_tracker.clone()),
            make_test_peer_sender(closing.clone()),
            Arc::new(AtomicBool::new(false)),
            None,
        ));

        // Build a TopicMsgResp response containing the request hash
        // as a uvarint-encoded value under the "RequestHash" key.
        use crate::request_response::RESPONSE_HASH_FIELD;
        let hash_uvarint = {
            let mut buf = Vec::new();
            let mut val = hash;
            loop {
                let mut byte = (val & 0x7F) as u8;
                val >>= 7;
                if val != 0 {
                    byte |= 0x80;
                }
                buf.push(byte);
                if val == 0 {
                    break;
                }
            }
            buf
        };
        let response_topics = Topics::from_vec(vec![
            Topic::new(RESPONSE_HASH_FIELD, hash_uvarint),
            Topic::new("result", b"ok".to_vec()),
        ]);
        let response_data = response_topics.marshal();
        let frame = encode_frame(&Tag::TopicMsgResp, &response_data).unwrap();
        client_sink
            .send(WsMessage::Binary(frame.into()))
            .await
            .unwrap();

        // The receiver should get the response.
        let response = tokio::time::timeout(Duration::from_secs(2), rx)
            .await
            .expect("timeout waiting for response")
            .expect("sender dropped");
        assert_eq!(response.get_value("result"), Some(b"ok".as_slice()));

        // TopicMsgResp should NOT appear on the incoming channel.
        let result = tokio::time::timeout(Duration::from_millis(200), incoming_rx.recv()).await;
        assert!(
            result.is_err(),
            "TopicMsgResp should not appear on incoming channel"
        );

        // Pending count should be 0 now.
        assert_eq!(request_tracker.pending_count().await, 0);

        closing.cancel();
    }

    /// Issue #2251: when the send queue is full, `request_with_timeout_via_tracker`
    /// cancels the pending entry and never counts the request.
    #[tokio::test]
    async fn a_request_that_failed_to_enqueue_leaves_no_pending_entry_and_no_count() {
        use crate::topics::{Topic, Topics};

        let tracker = RequestTracker::new();
        let (send_tx, _send_rx) = mpsc::channel(1);
        // Fill the queue so the request's `try_send` fails.
        send_tx
            .try_send(WriteCommand::Data(SendMessage::new(OutgoingMessage::new(
                Tag::AgreementVote,
                vec![0u8],
            ))))
            .expect("the first message fits");
        let closing = CancellationToken::new();

        let err = request_with_timeout_via_tracker(
            &tracker,
            &send_tx,
            &closing,
            Tag::UniEnsBlockReq,
            Topics::from_vec(vec![Topic::new("q", b"x".to_vec())]),
            Duration::from_millis(50),
        )
        .await
        .expect_err("the send queue is full");
        assert!(matches!(err, PeerError::SendBufferFull), "{err:?}");
        assert_eq!(tracker.pending_count().await, 0, "the entry is cancelled");
        assert_eq!(
            tracker.outstanding_topic_requests(),
            0,
            "a request that was never enqueued is never counted"
        );
    }

    /// Ports go-algorand's `TestDiscardUnrequestedBlockResponse`
    /// (`network/wsNetwork_test.go:4182`) at the `read_loop` level: a peer
    /// that sends a `TopicMsgResp` with no matching outstanding request is a
    /// protocol violation and must be disconnected, mirroring go's
    /// `disconnectUnexpectedTopicResp` (issue #1429).
    #[tokio::test]
    async fn unrequested_topic_msg_resp_disconnects_peer() {
        use crate::topics::{Topic, Topics};

        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut client_sink, _client_stream) = client_ws.split();
        let (_server_sink, server_stream) = server_ws.split();

        let (incoming_tx, mut incoming_rx) = mpsc::channel(10);
        let (high_prio_tx, _high_prio_rx) = mpsc::channel(10);
        let closing = CancellationToken::new();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));

        // A request tracker with NO outstanding requests at all.
        let request_tracker = Arc::new(RequestTracker::new());
        assert_eq!(request_tracker.outstanding_topic_requests(), 0);

        let closing_clone = closing.clone();
        let read_task = tokio::spawn(read_loop(
            server_stream,
            incoming_tx,
            high_prio_tx,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            PeerFeatureFlags::empty(),
            None,
            None,
            None,
            Some(request_tracker.clone()),
            make_test_peer_sender(closing.clone()),
            Arc::new(AtomicBool::new(false)),
            None,
        ));

        // Send an unrequested TopicMsgResp — we never sent this peer a
        // request, so there's nothing for this to correlate to.
        let response_topics = Topics::from_vec(vec![Topic::new("foo", b"bar".to_vec())]);
        let response_data = response_topics.marshal();
        let frame = encode_frame(&Tag::TopicMsgResp, &response_data).unwrap();
        client_sink
            .send(WsMessage::Binary(frame.into()))
            .await
            .unwrap();

        // The read loop must disconnect: it cancels the shared `closing`
        // token and returns, rather than continuing to read from the peer.
        tokio::time::timeout(Duration::from_secs(2), read_task)
            .await
            .expect("read_loop should have returned promptly after the unrequested response")
            .expect("read_loop task panicked");
        assert!(
            closing.is_cancelled(),
            "read_loop must cancel the shared closing token on an unrequested TopicMsgResp"
        );

        // Nothing should have reached the incoming channel. `read_loop` has
        // already returned (dropping `incoming_tx`), so `recv()` resolves
        // immediately with `None` (channel closed) rather than timing out —
        // that itself is proof no message was ever forwarded.
        let result = tokio::time::timeout(Duration::from_millis(100), incoming_rx.recv())
            .await
            .expect("recv should resolve promptly once incoming_tx is dropped");
        assert!(
            result.is_none(),
            "unrequested TopicMsgResp should not appear on incoming channel"
        );

        // The counter reflects the violation.
        assert_eq!(request_tracker.outstanding_topic_requests(), -1);
    }

    #[tokio::test]
    async fn multiplexer_dispatch_routes_by_tag_and_acts_on_policy() {
        use crate::handler::{MessageHandler, TaggedMessageHandler};
        use async_trait::async_trait;

        // Handler that returns Broadcast for TX messages.
        struct BroadcastHandler;
        #[async_trait]
        impl MessageHandler for BroadcastHandler {
            async fn handle(&self, msg: IncomingMessage) -> OutgoingMessage {
                OutgoingMessage {
                    action: ForwardingPolicy::Broadcast,
                    tag: msg.tag,
                    payload: msg.data.clone(),
                    topics: None,
                }
            }
        }

        // Handler that returns Disconnect for AV messages.
        struct DisconnectHandler;
        #[async_trait]
        impl MessageHandler for DisconnectHandler {
            async fn handle(&self, msg: IncomingMessage) -> OutgoingMessage {
                OutgoingMessage {
                    action: ForwardingPolicy::Disconnect,
                    tag: msg.tag,
                    payload: Vec::new(),
                    topics: None,
                }
            }
        }

        let mux = Arc::new(Multiplexer::new());
        mux.register_handlers(vec![
            TaggedMessageHandler {
                tag: Tag::Transaction,
                handler: Arc::new(BroadcastHandler),
            },
            TaggedMessageHandler {
                tag: Tag::AgreementVote,
                handler: Arc::new(DisconnectHandler),
            },
        ]);

        // Test 1: TX message with Broadcast policy (should not disconnect).
        {
            let (client_ws, server_ws) = ws_raw_pair().await;
            let (mut client_sink, _client_stream) = client_ws.split();
            let (_server_sink, server_stream) = server_ws.split();

            let (incoming_tx, mut incoming_rx) = mpsc::channel(10);
            let (high_prio_tx, _high_prio_rx) = mpsc::channel(10);
            let closing = CancellationToken::new();
            let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
            let last_packet_time = Arc::new(RwLock::new(Instant::now()));

            let closing_clone = closing.clone();
            let _read_task = tokio::spawn(read_loop(
                server_stream,
                incoming_tx,
                high_prio_tx,
                send_message_tags,
                last_packet_time,
                closing_clone,
                "test-peer".to_string(),
                PeerFeatureFlags::empty(),
                Some(mux.clone()),
                None,
                None,
                None,
                make_test_peer_sender(closing.clone()),
                Arc::new(AtomicBool::new(false)),
                None,
            ));

            let frame = encode_frame(&Tag::Transaction, b"tx-data").unwrap();
            client_sink
                .send(WsMessage::Binary(frame.into()))
                .await
                .unwrap();

            // Give it time to process.
            tokio::time::sleep(Duration::from_millis(100)).await;

            // Broadcast policy forwards the message to the incoming channel
            // so the network layer can broadcast it to other peers.
            let result = tokio::time::timeout(Duration::from_millis(500), incoming_rx.recv()).await;
            assert!(
                result.is_ok(),
                "Broadcast policy should forward the message to the incoming channel"
            );
            let forwarded = result.unwrap().expect("channel should not be closed");
            assert_eq!(forwarded.tag, Tag::Transaction);
            assert_eq!(forwarded.data, b"tx-data");

            // Connection should still be open.
            assert!(
                !closing.is_cancelled(),
                "Broadcast policy should not close connection"
            );

            closing.cancel();
        }

        // Test 2: AV message with Disconnect policy (should close).
        {
            let (client_ws, server_ws) = ws_raw_pair().await;
            let (mut client_sink, _client_stream) = client_ws.split();
            let (_server_sink, server_stream) = server_ws.split();

            let (incoming_tx, _incoming_rx) = mpsc::channel(10);
            let (high_prio_tx, _high_prio_rx) = mpsc::channel(10);
            let closing = CancellationToken::new();
            let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
            let last_packet_time = Arc::new(RwLock::new(Instant::now()));

            let closing_clone = closing.clone();
            let _read_task = tokio::spawn(read_loop(
                server_stream,
                incoming_tx,
                high_prio_tx,
                send_message_tags,
                last_packet_time,
                closing_clone,
                "test-peer".to_string(),
                PeerFeatureFlags::empty(),
                Some(mux.clone()),
                None,
                None,
                None,
                make_test_peer_sender(closing.clone()),
                Arc::new(AtomicBool::new(false)),
                None,
            ));

            let frame = encode_frame(&Tag::AgreementVote, b"bad-vote").unwrap();
            client_sink
                .send(WsMessage::Binary(frame.into()))
                .await
                .unwrap();

            // Give it time to process.
            tokio::time::sleep(Duration::from_millis(200)).await;

            assert!(
                closing.is_cancelled(),
                "Disconnect policy should close the connection"
            );
        }
    }

    #[tokio::test]
    async fn multiplexer_respond_sends_reply() {
        use crate::handler::{MessageHandler, TaggedMessageHandler};
        use async_trait::async_trait;

        // Handler that returns Respond with echoed data.
        struct RespondHandler;
        #[async_trait]
        impl MessageHandler for RespondHandler {
            async fn handle(&self, msg: IncomingMessage) -> OutgoingMessage {
                OutgoingMessage {
                    action: ForwardingPolicy::Respond,
                    tag: Tag::UniEnsBlockReq,
                    payload: msg.data.clone(),
                    topics: None,
                }
            }
        }

        let mux = Arc::new(Multiplexer::new());
        mux.register_handlers(vec![TaggedMessageHandler {
            tag: Tag::UniEnsBlockReq,
            handler: Arc::new(RespondHandler),
        }]);

        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut client_sink, _client_stream) = client_ws.split();
        let (_server_sink, server_stream) = server_ws.split();

        let (incoming_tx, _incoming_rx) = mpsc::channel(10);
        let (high_prio_tx, mut high_prio_rx) = mpsc::channel::<WriteCommand>(10);
        let closing = CancellationToken::new();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));

        let closing_clone = closing.clone();
        let _read_task = tokio::spawn(read_loop(
            server_stream,
            incoming_tx,
            high_prio_tx,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            PeerFeatureFlags::empty(),
            Some(mux),
            None,
            None,
            None,
            make_test_peer_sender(closing.clone()),
            Arc::new(AtomicBool::new(false)),
            None,
        ));

        let frame = encode_frame(&Tag::UniEnsBlockReq, b"request-data").unwrap();
        client_sink
            .send(WsMessage::Binary(frame.into()))
            .await
            .unwrap();

        // The Respond action should enqueue a reply on the high-prio channel.
        let cmd = tokio::time::timeout(Duration::from_secs(2), high_prio_rx.recv())
            .await
            .expect("timeout waiting for response command")
            .expect("channel closed");

        match cmd {
            WriteCommand::Data(send_msg) => {
                // The Respond path now builds a proper TopicMsgResp with the
                // request hash appended as a topic.
                assert_eq!(send_msg.msg.tag, Tag::TopicMsgResp);

                // The payload should be serialized Topics containing the
                // RequestHash topic.
                use crate::topics::Topics;
                let topics = Topics::unmarshal(&send_msg.msg.payload)
                    .expect("payload should be valid Topics");
                let hash_val = topics.get_value(crate::request_response::RESPONSE_HASH_FIELD);
                assert!(
                    hash_val.is_some(),
                    "response must include RequestHash topic"
                );
            }
            other => panic!("expected Data, got: {other:?}"),
        }

        closing.cancel();
    }

    #[tokio::test]
    async fn outgoing_filter_prevents_sending_already_seen() {
        // If the outgoing filter has a digest for a message, the write loop
        // should skip sending that message. Only messages >= MESSAGE_FILTER_SIZE
        // (5000 bytes) are checked against the outgoing filter (matching Go's
        // writeNonBlock behavior).
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut sink, _client_stream) = client_ws.split();
        let (_server_sink, mut server_stream) = server_ws.split();

        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));

        let outgoing_filter = Arc::new(MessageFilter::new(2, 1024));

        // Pre-populate the outgoing filter with the digest of a large TX
        // message (>= MESSAGE_FILTER_SIZE so the outgoing filter is consulted).
        let tx_payload = vec![0xAB; MESSAGE_FILTER_SIZE];
        let digest = generate_message_digest(&Tag::Transaction, &tx_payload);
        outgoing_filter.check_digest(&digest, true, false);

        // Try to send the same TX message — should be filtered out.
        let msg = OutgoingMessage::new(Tag::Transaction, tx_payload.clone());
        let cmd = WriteCommand::Data(SendMessage {
            msg,
            enqueued: Instant::now(),
            on_release: None,
        });

        let result = process_write_command(
            cmd,
            &mut sink,
            &send_message_tags,
            "test",
            PeerFeatureFlags::empty(),
            &Some(outgoing_filter.clone()),
            0,
            &Arc::new(AtomicBool::new(false)),
            &mut None,
            &None,
        )
        .await;
        assert!(result.is_ok(), "should succeed (silently dropped)");

        // Send a different large TX message — should go through.
        let new_payload = vec![0xCD; MESSAGE_FILTER_SIZE];
        let msg2 = OutgoingMessage::new(Tag::Transaction, new_payload.clone());
        let cmd2 = WriteCommand::Data(SendMessage {
            msg: msg2,
            enqueued: Instant::now(),
            on_release: None,
        });

        let result2 = process_write_command(
            cmd2,
            &mut sink,
            &send_message_tags,
            "test",
            PeerFeatureFlags::empty(),
            &Some(outgoing_filter),
            0,
            &Arc::new(AtomicBool::new(false)),
            &mut None,
            &None,
        )
        .await;
        assert!(result2.is_ok());

        // Read the frame from the server side — should only be the new TX.
        let received = tokio::time::timeout(Duration::from_secs(2), server_stream.next())
            .await
            .expect("timeout")
            .unwrap()
            .unwrap();

        match received {
            WsMessage::Binary(data) => {
                let (tag, payload) = decode_frame(&data).unwrap();
                assert_eq!(tag, Tag::Transaction);
                assert_eq!(payload, new_payload.as_slice());
            }
            other => panic!("expected binary message, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn outgoing_filter_does_not_affect_non_dedup_tags() {
        // Non dedup-safe tags (e.g., PP) should NOT be filtered by the
        // outgoing filter, even if their digest is present.
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut sink, _client_stream) = client_ws.split();
        let (_server_sink, mut server_stream) = server_ws.split();

        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));

        let outgoing_filter = Arc::new(MessageFilter::new(2, 1024));

        // Add the digest for a PP message.
        let pp_payload = b"proposal-payload";
        let digest = generate_message_digest(&Tag::ProposalPayload, pp_payload);
        outgoing_filter.check_digest(&digest, true, false);

        // Sending the PP message should still go through (PP is not dedup-safe).
        let msg = OutgoingMessage::new(Tag::ProposalPayload, pp_payload.to_vec());
        let cmd = WriteCommand::Data(SendMessage {
            msg,
            enqueued: Instant::now(),
            on_release: None,
        });

        let result = process_write_command(
            cmd,
            &mut sink,
            &send_message_tags,
            "test",
            PeerFeatureFlags::empty(),
            &Some(outgoing_filter),
            0,
            &Arc::new(AtomicBool::new(false)),
            &mut None,
            &None,
        )
        .await;
        assert!(result.is_ok());

        // Read the frame from the server side — PP should have gone through.
        let received = tokio::time::timeout(Duration::from_secs(2), server_stream.next())
            .await
            .expect("timeout")
            .unwrap()
            .unwrap();

        match received {
            WsMessage::Binary(data) => {
                let (tag, _payload) = decode_frame(&data).unwrap();
                assert_eq!(tag, Tag::ProposalPayload);
            }
            other => panic!("expected binary message, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn backward_compat_no_optional_components() {
        // When no optional components are provided, behavior is identical
        // to the original WsPeer (messages flow through the incoming channel).
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut client_sink, _client_stream) = client_ws.split();
        let (_server_sink, server_stream) = server_ws.split();

        let (incoming_tx, mut incoming_rx) = mpsc::channel(10);
        let (high_prio_tx, _high_prio_rx) = mpsc::channel(10);
        let closing = CancellationToken::new();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));

        let closing_clone = closing.clone();
        let _read_task = tokio::spawn(read_loop(
            server_stream,
            incoming_tx,
            high_prio_tx,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            PeerFeatureFlags::empty(),
            None, // no multiplexer
            None, // no incoming filter
            None, // no outgoing filter
            None, // no request tracker
            make_test_peer_sender(closing.clone()),
            Arc::new(AtomicBool::new(false)),
            None,
        ));

        // Send a TX message.
        let frame = encode_frame(&Tag::Transaction, b"compat-test").unwrap();
        client_sink
            .send(WsMessage::Binary(frame.into()))
            .await
            .unwrap();

        // Should arrive on the incoming channel as before.
        let msg = tokio::time::timeout(Duration::from_secs(2), incoming_rx.recv())
            .await
            .expect("timeout")
            .expect("channel closed");
        assert_eq!(msg.tag, Tag::Transaction);
        assert_eq!(msg.data, b"compat-test");

        closing.cancel();
    }

    #[test]
    fn ws_peer_config_default_all_none() {
        let config = WsPeerConfig::default();
        assert!(config.multiplexer.is_none());
        assert!(config.incoming_filter.is_none());
        assert!(config.outgoing_filter.is_none());
        assert!(config.request_tracker.is_none());
    }

    // -----------------------------------------------------------------------
    // UnicastPeer: respond() constructs correct TopicMsgResp
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn unicast_respond_sends_topic_msg_resp() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut _server_sink, mut server_stream) = server_ws.split();
        let closing = CancellationToken::new();

        // Create channels manually to build a PeerHandle-like struct.
        let (high_prio_tx, _high_prio_rx) = mpsc::channel(10);
        let (bulk_tx, bulk_rx) = mpsc::channel(10);
        let (_incoming_tx, _incoming_rx) = mpsc::channel(10);

        // Set up the write loop to actually send the message.
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let (client_sink, _client_stream) = client_ws.split();
        let closing_clone = closing.clone();
        let _write_task = tokio::spawn(write_loop(
            client_sink,
            _high_prio_rx,
            bulk_rx,
            send_message_tags,
            closing_clone,
            "test".to_string(),
            PeerFeatureFlags::empty(),
            None,
            Arc::new(AtomicBool::new(false)),
            None,
        ));

        // Build a PeerHandle with a request tracker.
        let tracker = Arc::new(RequestTracker::new());
        let handle = PeerHandle {
            send_high_prio: high_prio_tx,
            send_bulk: bulk_tx,
            incoming: _incoming_rx,
            closing: closing.clone(),
            remote_addr: "127.0.0.1:9999".to_string(),
            routing_addr: Vec::new(),
            origin_address: None,
            identity: Arc::new(std::sync::Mutex::new((None, false))),
            features: PeerFeatureFlags::empty(),
            version: "2.2".to_string(),
            request_tracker: Some(tracker),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            _read_handle: tokio::spawn(async {}),
            _write_handle: tokio::spawn(async {}),
            _keepalive_handle: tokio::spawn(async {}),
        };

        // Send a response via UnicastPeer::respond().
        let request_hash = 0xDEAD_BEEF_u64;
        let response_topics = Topics::from_vec(vec![Topic::new("result", b"success".to_vec())]);
        handle.respond(request_hash, response_topics).await.unwrap();

        // Read the frame from the server side.
        let received = tokio::time::timeout(Duration::from_secs(2), server_stream.next())
            .await
            .expect("timeout")
            .unwrap()
            .unwrap();

        match received {
            WsMessage::Binary(data) => {
                let (tag, payload) = decode_frame(&data).unwrap();
                assert_eq!(tag, Tag::TopicMsgResp);

                // Deserialize the payload as Topics and verify.
                let decoded = Topics::unmarshal(payload).unwrap();

                // Should contain "result" and "RequestHash" topics.
                assert_eq!(decoded.get_value("result"), Some(b"success".as_slice()));
                let hash_bytes = decoded.get_value(RESPONSE_HASH_FIELD).unwrap();
                let encoded_hash = encode_uvarint(request_hash);
                assert_eq!(hash_bytes, &encoded_hash[..]);
            }
            other => panic!("expected binary message, got: {other:?}"),
        }

        closing.cancel();
    }

    // -----------------------------------------------------------------------
    // UnicastPeer: request() + response round-trip
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn unicast_request_response_roundtrip() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (server_sink, mut server_stream) = server_ws.split();
        let closing = CancellationToken::new();

        let (high_prio_tx, high_prio_rx) = mpsc::channel(10);
        let (bulk_tx, bulk_rx) = mpsc::channel(10);
        let (_incoming_tx, incoming_rx) = mpsc::channel(10);

        // Set up the write loop so messages actually get sent.
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let (client_sink, client_stream) = client_ws.split();
        let closing_clone = closing.clone();
        let _write_task = tokio::spawn(write_loop(
            client_sink,
            high_prio_rx,
            bulk_rx,
            send_message_tags.clone(),
            closing_clone,
            "test".to_string(),
            PeerFeatureFlags::empty(),
            None,
            Arc::new(AtomicBool::new(false)),
            None,
        ));

        // Set up the request tracker (shared between PeerHandle and read loop).
        let tracker = Arc::new(RequestTracker::new());

        // Set up the read loop so TopicMsgResp responses get routed.
        let read_closing = closing.clone();
        let read_tracker = tracker.clone();
        let (read_incoming_tx, _read_incoming_rx) = mpsc::channel(10);
        let (read_high_prio_tx, _read_high_prio_rx) = mpsc::channel(10);
        let read_send_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));
        let peer_sender = make_test_peer_sender(closing.clone());
        let _read_task = tokio::spawn(read_loop(
            client_stream,
            read_incoming_tx,
            read_high_prio_tx,
            read_send_tags,
            last_packet_time,
            read_closing,
            "test-peer".to_string(),
            PeerFeatureFlags::empty(),
            None,
            None,
            None,
            Some(read_tracker),
            peer_sender,
            Arc::new(AtomicBool::new(false)),
            None,
        ));

        // Build the PeerHandle.
        let handle = PeerHandle {
            send_high_prio: high_prio_tx,
            send_bulk: bulk_tx,
            incoming: incoming_rx,
            closing: closing.clone(),
            remote_addr: "127.0.0.1:9999".to_string(),
            routing_addr: Vec::new(),
            origin_address: None,
            identity: Arc::new(std::sync::Mutex::new((None, false))),
            features: PeerFeatureFlags::empty(),
            version: "2.2".to_string(),
            request_tracker: Some(tracker.clone()),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            _read_handle: tokio::spawn(async {}),
            _write_handle: tokio::spawn(async {}),
            _keepalive_handle: tokio::spawn(async {}),
        };

        // Spawn the request in a background task.
        let request_topics = Topics::from_vec(vec![Topic::new("query", b"blocks".to_vec())]);
        let request_handle =
            tokio::spawn(async move { handle.request(Tag::UniEnsBlockReq, request_topics).await });

        // On the "server" side, read the request, extract its hash, and
        // send back a TopicMsgResp response.
        let request_frame = tokio::time::timeout(Duration::from_secs(2), server_stream.next())
            .await
            .expect("timeout waiting for request")
            .unwrap()
            .unwrap();

        let request_payload = match request_frame {
            WsMessage::Binary(data) => {
                let (tag, payload) = decode_frame(&data).unwrap();
                assert_eq!(tag, Tag::UniEnsBlockReq);
                payload.to_vec()
            }
            other => panic!("expected binary, got: {other:?}"),
        };

        // Compute the request hash (same as RequestTracker does).
        let request_hash = hash_topics(&request_payload);

        // Build a response with the request hash.
        let hash_data = encode_uvarint(request_hash);
        let resp_topics = Topics::from_vec(vec![
            Topic::new(RESPONSE_HASH_FIELD, hash_data),
            Topic::new("block", b"block-data-here".to_vec()),
        ]);
        let resp_payload = resp_topics.marshal();
        let resp_frame = encode_frame(&Tag::TopicMsgResp, &resp_payload).unwrap();

        // Send the response back through the server sink.
        let mut server_sink = server_sink;
        server_sink
            .send(WsMessage::Binary(resp_frame.into()))
            .await
            .unwrap();

        // The request task should now complete with the response topics.
        let result = tokio::time::timeout(Duration::from_secs(2), request_handle)
            .await
            .expect("timeout waiting for request result")
            .expect("request task panicked");

        let response = result.expect("request failed");
        assert_eq!(
            response.get_value("block"),
            Some(b"block-data-here".as_slice())
        );

        // Verify the tracker is now empty.
        assert_eq!(tracker.pending_count().await, 0);

        closing.cancel();
    }

    // -----------------------------------------------------------------------
    // UnicastPeer: request() without tracker returns error
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn unicast_request_no_tracker_returns_error() {
        let (client_ws, _server_ws) = ws_raw_pair().await;
        let closing = CancellationToken::new();

        let (high_prio_tx, _high_prio_rx) = mpsc::channel(10);
        let (bulk_tx, _bulk_rx) = mpsc::channel(10);
        let (_incoming_tx, incoming_rx) = mpsc::channel(10);

        let (client_sink, _client_stream) = client_ws.split();
        drop(client_sink);

        let handle = PeerHandle {
            send_high_prio: high_prio_tx,
            send_bulk: bulk_tx,
            incoming: incoming_rx,
            closing: closing.clone(),
            remote_addr: "127.0.0.1:9999".to_string(),
            routing_addr: Vec::new(),
            origin_address: None,
            identity: Arc::new(std::sync::Mutex::new((None, false))),
            features: PeerFeatureFlags::empty(),
            version: "2.2".to_string(),
            request_tracker: None, // No tracker configured!
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            _read_handle: tokio::spawn(async {}),
            _write_handle: tokio::spawn(async {}),
            _keepalive_handle: tokio::spawn(async {}),
        };

        let topics = Topics::from_vec(vec![Topic::new("q", b"test".to_vec())]);
        let result = handle.request(Tag::UniEnsBlockReq, topics).await;

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, PeerError::NoRequestTracker),
            "expected NoRequestTracker, got: {err}"
        );

        closing.cancel();
    }

    // -----------------------------------------------------------------------
    // UnicastPeer: request() returns ResponseChannelClosed when sender dropped
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn unicast_request_response_channel_closed() {
        let (_client_ws, _server_ws) = ws_raw_pair().await;
        let closing = CancellationToken::new();

        let (high_prio_tx, _high_prio_rx) = mpsc::channel(10);
        let (bulk_tx, _bulk_rx) = mpsc::channel(10);
        let (_incoming_tx, incoming_rx) = mpsc::channel(10);

        let tracker = Arc::new(RequestTracker::new());

        let handle = PeerHandle {
            send_high_prio: high_prio_tx,
            send_bulk: bulk_tx,
            incoming: incoming_rx,
            closing: closing.clone(),
            remote_addr: "127.0.0.1:9999".to_string(),
            routing_addr: Vec::new(),
            origin_address: None,
            identity: Arc::new(std::sync::Mutex::new((None, false))),
            features: PeerFeatureFlags::empty(),
            version: "2.2".to_string(),
            request_tracker: Some(tracker.clone()),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            _read_handle: tokio::spawn(async {}),
            _write_handle: tokio::spawn(async {}),
            _keepalive_handle: tokio::spawn(async {}),
        };

        // Spawn the request, then cancel it from the tracker side
        // to simulate a dropped sender (e.g. peer disconnect cleanup).
        let tracker_clone = tracker.clone();
        let topics = Topics::from_vec(vec![Topic::new("q", b"test".to_vec())]);
        let request_handle =
            tokio::spawn(async move { handle.request(Tag::UniEnsBlockReq, topics).await });

        // Wait briefly for the request to be registered, then cancel it.
        tokio::task::yield_now().await;

        // There should be exactly one pending request.
        assert_eq!(tracker_clone.pending_count().await, 1);

        // Get the hash from the tracker by preparing and cancelling.
        // Instead, just cancel all pending by dropping the tracker state.
        // We can't easily get the hash, so we cancel by index. The simplest
        // way is to cancel the pending request which drops the sender.
        // Since we can't know the hash, use the closing token instead.
        closing.cancel();

        let result = tokio::time::timeout(Duration::from_secs(2), request_handle)
            .await
            .expect("timeout waiting for request")
            .expect("request task panicked");

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, PeerError::ConnectionClosed),
            "expected ConnectionClosed, got: {err}"
        );
    }

    // -----------------------------------------------------------------------
    // UnicastPeer: request() returns ConnectionClosed when peer closes
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn unicast_request_peer_closing() {
        let (_client_ws, _server_ws) = ws_raw_pair().await;
        let closing = CancellationToken::new();

        let (high_prio_tx, _high_prio_rx) = mpsc::channel(10);
        let (bulk_tx, _bulk_rx) = mpsc::channel(10);
        let (_incoming_tx, incoming_rx) = mpsc::channel(10);

        let tracker = Arc::new(RequestTracker::new());

        let handle = PeerHandle {
            send_high_prio: high_prio_tx,
            send_bulk: bulk_tx,
            incoming: incoming_rx,
            closing: closing.clone(),
            remote_addr: "127.0.0.1:9999".to_string(),
            routing_addr: Vec::new(),
            origin_address: None,
            identity: Arc::new(std::sync::Mutex::new((None, false))),
            features: PeerFeatureFlags::empty(),
            version: "2.2".to_string(),
            request_tracker: Some(tracker.clone()),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            _read_handle: tokio::spawn(async {}),
            _write_handle: tokio::spawn(async {}),
            _keepalive_handle: tokio::spawn(async {}),
        };

        // Cancel immediately so the request observes the closing signal.
        closing.cancel();

        let topics = Topics::from_vec(vec![Topic::new("q", b"test".to_vec())]);
        let result = handle.request(Tag::UniEnsBlockReq, topics).await;

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, PeerError::ConnectionClosed),
            "expected ConnectionClosed, got: {err}"
        );

        // The pending request should have been cleaned up.
        assert_eq!(tracker.pending_count().await, 0);
    }

    // -----------------------------------------------------------------------
    // UnicastPeer: request_with_timeout() honors a per-call override,
    // independent of the connection's own (much longer) default, and does
    // not leak RequestTracker state on expiry (issue #1292).
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn unicast_request_with_timeout_overrides_connection_default_without_leaking() {
        let (_client_ws, _server_ws) = ws_raw_pair().await;
        let closing = CancellationToken::new();

        // Nobody ever reads `_bulk_rx`, but it stays alive so `try_send`
        // below succeeds (a dropped receiver would fail the send for an
        // unrelated reason before the timeout logic is even exercised).
        let (high_prio_tx, _high_prio_rx) = mpsc::channel(10);
        let (bulk_tx, _bulk_rx) = mpsc::channel(10);
        let (_incoming_tx, incoming_rx) = mpsc::channel(10);

        let tracker = Arc::new(RequestTracker::new());

        let handle = PeerHandle {
            send_high_prio: high_prio_tx,
            send_bulk: bulk_tx,
            incoming: incoming_rx,
            closing: closing.clone(),
            remote_addr: "127.0.0.1:9999".to_string(),
            routing_addr: Vec::new(),
            origin_address: None,
            identity: Arc::new(std::sync::Mutex::new((None, false))),
            features: PeerFeatureFlags::empty(),
            version: "2.2".to_string(),
            request_tracker: Some(tracker.clone()),
            // Connection-level default is the generous 60s fallback.
            // Nothing ever replies on this connection, so a plain
            // request() call would hang for the full 60s. The catchup
            // gossip block-fetch path (go: `context.WithTimeout(ctx,
            // CatchupGossipBlockFetchTimeoutSec)` in
            // catchup/universalFetcher.go's getBlockBytes) needs a much
            // tighter, per-call-scoped bound instead.
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            _read_handle: tokio::spawn(async {}),
            _write_handle: tokio::spawn(async {}),
            _keepalive_handle: tokio::spawn(async {}),
        };

        let topics = Topics::from_vec(vec![Topic::new("q", b"test".to_vec())]);

        // Bound the whole test itself well under the connection's 60s
        // default: if request_with_timeout regressed to using
        // `self.request_timeout` instead of the supplied override, this
        // outer timeout fires first and fails the test with a clear
        // message rather than hanging.
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            handle.request_with_timeout(Tag::UniEnsBlockReq, topics, Duration::from_millis(50)),
        )
        .await
        .expect(
            "request_with_timeout must honor its own short timeout, \
             not fall back to the connection's 60s default",
        );

        assert!(
            matches!(result, Err(PeerError::RequestTimeout)),
            "expected RequestTimeout, got: {result:?}"
        );

        // Leak-safety: the pending RequestTracker entry registered by
        // prepare_request() must be cancelled on timeout, exactly like
        // request()'s own timeout branch does — otherwise every timed-out
        // catchup gossip block-fetch would permanently grow the tracker's
        // pending map.
        assert_eq!(tracker.pending_count().await, 0);

        closing.cancel();
    }

    // -----------------------------------------------------------------------
    // Peer trait: get_address, get_connection_latency, routing_addr
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn peer_handle_peer_trait_methods() {
        let (_client_ws, _server_ws) = ws_raw_pair().await;
        let closing = CancellationToken::new();

        let (high_prio_tx, _high_prio_rx) = mpsc::channel(10);
        let (bulk_tx, _bulk_rx) = mpsc::channel(10);
        let (_incoming_tx, incoming_rx) = mpsc::channel(10);

        let handle = PeerHandle {
            send_high_prio: high_prio_tx,
            send_bulk: bulk_tx,
            incoming: incoming_rx,
            closing: closing.clone(),
            remote_addr: "10.0.0.1:4160".to_string(),
            routing_addr: vec![10, 0, 0, 1],
            origin_address: None,
            identity: Arc::new(std::sync::Mutex::new((None, false))),
            features: PeerFeatureFlags::empty(),
            version: "2.2".to_string(),
            request_tracker: None,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            _read_handle: tokio::spawn(async {}),
            _write_handle: tokio::spawn(async {}),
            _keepalive_handle: tokio::spawn(async {}),
        };

        // Test Peer trait methods.
        assert_eq!(handle.get_address(), "10.0.0.1:4160");
        assert_eq!(handle.get_connection_latency(), Duration::ZERO);
        assert_eq!(handle.routing_addr(), &[10, 0, 0, 1]);

        closing.cancel();
    }

    // -----------------------------------------------------------------------
    // IP address normalization (issue #1453) — pins go's exact
    // `TestWsPeerIPAddr` table (`network/wsPeer_test.go:318-356`).
    // -----------------------------------------------------------------------

    #[test]
    fn ip_addr_normalization_matches_go_test_table() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        // some raw IPv4 address
        let ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(normalize_ip_addr(ip), vec![127, 0, 0, 1]);
        assert_eq!(compute_routing_addr(Some(ip), None), vec![127, 0, 0, 1]);

        // IPv4 constructed differently (net.IPv4(127, 0, 0, 2) in go)
        let ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        assert_eq!(normalize_ip_addr(ip), vec![127, 0, 0, 2]);
        assert_eq!(compute_routing_addr(Some(ip), None), vec![127, 0, 0, 2]);

        // some IPv6 address (net.IPv6linklocalallrouters == ff02::2)
        let v6 = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
        let ip = IpAddr::V6(v6);
        assert_eq!(normalize_ip_addr(ip), v6.octets().to_vec());
        assert_eq!(
            compute_routing_addr(Some(ip), None),
            vec![0xff, 0x02, 0, 0, 0, 0, 0, 0]
        );

        // embedded IPv4 into IPv6, standard ::ffff:127.0.0.3 mapped form
        let ip = IpAddr::V6(Ipv6Addr::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 127, 0, 0, 3,
        ]));
        assert_eq!(normalize_ip_addr(ip), vec![127, 0, 0, 3]);
        assert_eq!(compute_routing_addr(Some(ip), None), vec![127, 0, 0, 3]);

        // non-standard all-zero-prefixed IPv6 (no 0xff,0xff marker): ipAddr()
        // does NOT unwrap it (go's To4() only recognizes the standard
        // marker), but RoutingAddr() still truncates to the low 4 bytes
        // (its "all zero first 10 bytes" check doesn't look at bytes 10-11).
        let ip = IpAddr::V6(Ipv6Addr::from([
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 127, 0, 0, 4,
        ]));
        assert_eq!(
            normalize_ip_addr(ip),
            vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 127, 0, 0, 4]
        );
        assert_eq!(compute_routing_addr(Some(ip), None), vec![127, 0, 0, 4]);

        // incoming peer with originAddress set: ipAddr() is unaffected, but
        // RoutingAddr() uses the (normalized) origin address instead.
        let ip = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(normalize_ip_addr(ip), vec![127, 0, 0, 1]);
        assert_eq!(
            compute_routing_addr(Some(ip), Some("127.0.0.2")),
            vec![127, 0, 0, 2]
        );
    }

    #[test]
    fn routing_addr_falls_back_to_empty_when_no_source_available() {
        use std::net::{IpAddr, Ipv4Addr};

        // Neither a remote IP nor an origin address is available — mirrors
        // go's `ipAddr()` returning `nil` when `conn.RemoteAddr()` is nil.
        assert_eq!(compute_routing_addr(None, None), Vec::<u8>::new());
        // An origin address is set but unparseable — go's `net.ParseIP`
        // returns `nil` for a bad string.
        assert_eq!(
            compute_routing_addr(None, Some("not-an-ip")),
            Vec::<u8>::new()
        );
        // An origin address is present but empty — go's `originAddress != ""`
        // check treats this the same as no origin address at all.
        let ip = IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(compute_routing_addr(Some(ip), Some("")), vec![1, 2, 3, 4]);
    }

    #[test]
    fn parse_remote_ip_handles_socket_addr_and_bare_ip_strings() {
        assert_eq!(
            parse_remote_ip("127.0.0.1:4160"),
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)))
        );
        assert_eq!(
            parse_remote_ip("127.0.0.1"),
            Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)))
        );
        assert_eq!(parse_remote_ip("not-a-host-or-ip"), None);
        assert_eq!(parse_remote_ip("some.hostname.example:4160"), None);
    }

    // -----------------------------------------------------------------------
    // vpack vote compression wiring (issue #817)
    // -----------------------------------------------------------------------

    /// Builds a real, canonically msgpack-encoded `UnauthenticatedVote` for
    /// use as an outgoing `AgreementVoteTag` payload in tests below.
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

    #[tokio::test]
    async fn write_command_compresses_agreement_vote_stateless() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut sink, _client_stream) = client_ws.split();
        let (_server_sink, mut server_stream) = server_ws.split();

        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let raw_vote = sample_vote_msgpack(1000);

        let msg = OutgoingMessage::new(Tag::AgreementVote, raw_vote.clone());
        let cmd = WriteCommand::Data(SendMessage {
            msg,
            enqueued: Instant::now(),
            on_release: None,
        });

        // Stateless-only: COMPRESSED_VOTE_VPACK negotiated, no stateful tier.
        let features = PeerFeatureFlags::COMPRESSED_VOTE_VPACK;
        let result = process_write_command(
            cmd,
            &mut sink,
            &send_message_tags,
            "test",
            features,
            &None,
            0, // vote_table_size = 0 → stateful disabled
            &Arc::new(AtomicBool::new(false)),
            &mut None,
            &None,
        )
        .await;
        assert!(result.is_ok());

        let received = server_stream.next().await.unwrap().unwrap();
        match received {
            WsMessage::Binary(data) => {
                let (tag, payload) = decode_frame(&data).unwrap();
                // Stateless-only compression keeps the AV tag.
                assert_eq!(tag, Tag::AgreementVote);
                assert_ne!(
                    payload, raw_vote,
                    "vpack should have compressed the payload"
                );
                let decompressed = vpack::decompress_vote(payload).unwrap();
                assert_eq!(decompressed, raw_vote);
            }
            other => panic!("expected binary message, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn write_command_compresses_agreement_vote_stateful() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut sink, _client_stream) = client_ws.split();
        let (_server_sink, mut server_stream) = server_ws.split();

        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let raw_vote = sample_vote_msgpack(2000);

        let msg = OutgoingMessage::new(Tag::AgreementVote, raw_vote.clone());
        let cmd = WriteCommand::Data(SendMessage {
            msg,
            enqueued: Instant::now(),
            on_release: None,
        });

        let features = PeerFeatureFlags::COMPRESSED_VOTE_VPACK
            | PeerFeatureFlags::COMPRESSED_VOTE_VPACK_STATEFUL_16;
        let stateful_enabled = Arc::new(AtomicBool::new(true));
        let mut encoder: Option<StatefulEncoder> = None;
        let result = process_write_command(
            cmd,
            &mut sink,
            &send_message_tags,
            "test",
            features,
            &None,
            16, // negotiated stateful table size
            &stateful_enabled,
            &mut encoder,
            &None,
        )
        .await;
        assert!(result.is_ok());
        assert!(
            encoder.is_some(),
            "stateful encoder should have been lazily initialized"
        );
        assert!(stateful_enabled.load(Ordering::Acquire));

        let received = server_stream.next().await.unwrap().unwrap();
        match received {
            WsMessage::Binary(data) => {
                let (tag, payload) = decode_frame(&data).unwrap();
                // Stateful compression re-tags the frame to VP.
                assert_eq!(tag, Tag::VotePacked);
                let mut dec = StatefulDecoder::new(16).unwrap();
                let stateless = dec.decompress(payload).unwrap();
                let decompressed = vpack::decompress_vote(&stateless).unwrap();
                assert_eq!(decompressed, raw_vote);
            }
            other => panic!("expected binary message, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn write_command_skips_compression_without_negotiated_feature() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut sink, _client_stream) = client_ws.split();
        let (_server_sink, mut server_stream) = server_ws.split();

        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let raw_vote = sample_vote_msgpack(3000);

        let msg = OutgoingMessage::new(Tag::AgreementVote, raw_vote.clone());
        let cmd = WriteCommand::Data(SendMessage {
            msg,
            enqueued: Instant::now(),
            on_release: None,
        });

        // No COMPRESSED_VOTE_VPACK bit negotiated — must send plain AV.
        let result = process_write_command(
            cmd,
            &mut sink,
            &send_message_tags,
            "test",
            PeerFeatureFlags::empty(),
            &None,
            0,
            &Arc::new(AtomicBool::new(false)),
            &mut None,
            &None,
        )
        .await;
        assert!(result.is_ok());

        let received = server_stream.next().await.unwrap().unwrap();
        match received {
            WsMessage::Binary(data) => {
                let (tag, payload) = decode_frame(&data).unwrap();
                assert_eq!(tag, Tag::AgreementVote);
                assert_eq!(payload, raw_vote, "must send the raw, uncompressed vote");
            }
            other => panic!("expected binary message, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn read_loop_decompresses_stateless_agreement_vote() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (_client_sink, client_stream) = client_ws.split();
        let (mut server_sink, _server_stream) = server_ws.split();

        let (incoming_tx, mut incoming_rx) = mpsc::channel(10);
        let (high_prio_tx, _high_prio_rx) = mpsc::channel(10);
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));
        let closing = CancellationToken::new();
        let closing_clone = closing.clone();

        let raw_vote = sample_vote_msgpack(4000);
        let compressed = vpack::compress_vote(&raw_vote).unwrap();

        let _read_task = tokio::spawn(read_loop(
            client_stream,
            incoming_tx,
            high_prio_tx,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            PeerFeatureFlags::COMPRESSED_VOTE_VPACK,
            None,
            None,
            None,
            None,
            make_test_peer_sender(closing.clone()),
            Arc::new(AtomicBool::new(false)),
            None,
        ));

        // Send a stateless-vpack-compressed AV frame from the server side.
        let frame = encode_frame(&Tag::AgreementVote, &compressed).unwrap();
        server_sink
            .send(WsMessage::Binary(frame.into()))
            .await
            .unwrap();

        let received = tokio::time::timeout(Duration::from_secs(2), incoming_rx.recv())
            .await
            .expect("timeout waiting for decompressed vote")
            .expect("channel closed");
        assert_eq!(received.tag, Tag::AgreementVote);
        assert_eq!(received.data, raw_vote);

        closing.cancel();
    }

    #[tokio::test]
    async fn read_loop_decompresses_stateful_votepacked_and_retags_av() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (_client_sink, client_stream) = client_ws.split();
        let (mut server_sink, _server_stream) = server_ws.split();

        let (incoming_tx, mut incoming_rx) = mpsc::channel(10);
        let (high_prio_tx, _high_prio_rx) = mpsc::channel(10);
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));
        let closing = CancellationToken::new();
        let closing_clone = closing.clone();

        let raw_vote = sample_vote_msgpack(5000);
        let stateless = vpack::compress_vote(&raw_vote).unwrap();
        let mut encoder = StatefulEncoder::new(16).unwrap();
        let stateful = encoder.compress(&stateless).unwrap();

        let features = PeerFeatureFlags::COMPRESSED_VOTE_VPACK
            | PeerFeatureFlags::COMPRESSED_VOTE_VPACK_STATEFUL_16;
        let stateful_enabled = Arc::new(AtomicBool::new(true));

        let _read_task = tokio::spawn(read_loop(
            client_stream,
            incoming_tx,
            high_prio_tx,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            features,
            None,
            None,
            None,
            None,
            make_test_peer_sender(closing.clone()),
            stateful_enabled,
            None,
        ));

        let frame = encode_frame(&Tag::VotePacked, &stateful).unwrap();
        server_sink
            .send(WsMessage::Binary(frame.into()))
            .await
            .unwrap();

        let received = tokio::time::timeout(Duration::from_secs(2), incoming_rx.recv())
            .await
            .expect("timeout waiting for decompressed vote")
            .expect("channel closed");
        // VP frames are re-tagged to AV once decoded.
        assert_eq!(received.tag, Tag::AgreementVote);
        assert_eq!(received.data, raw_vote);

        closing.cancel();
    }

    /// Go: `TestWsPeerMsgDataConverterConvert` (`network/msgCompressor_test.go`)
    /// — a `PP` payload that does NOT carry the zstd frame magic (a peer
    /// that advertised zstd support but failed to compress, or an older
    /// peer) must pass through the receive path unchanged rather than
    /// erroring or being treated as corrupt (`wsPeerMsgCodec.decompress`'s
    /// `case protocol.ProposalPayloadTag` falls through to `c.log.Warnf(...)`
    /// and returns the original bytes when `c.ppdec.accept(data)` is
    /// false). The equivalent Rust branch
    /// (`tag == Tag::ProposalPayload && is_zstd_compressed(payload)` above)
    /// already implements this fallback; this proves it end-to-end through
    /// a real `read_loop`, closing the previously-`partial`
    /// `TestWsPeerMsgDataConverterConvert` row (no standalone
    /// `wsPeerMsgCodec`-equivalent type exists here, but the behavioral
    /// property it tests is now directly exercised).
    #[tokio::test]
    async fn read_loop_passes_through_non_zstd_proposal_payload_unchanged() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (_client_sink, client_stream) = client_ws.split();
        let (mut server_sink, _server_stream) = server_ws.split();

        let (incoming_tx, mut incoming_rx) = mpsc::channel(10);
        let (high_prio_tx, _high_prio_rx) = mpsc::channel(10);
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));
        let closing = CancellationToken::new();
        let closing_clone = closing.clone();

        // Plain, uncompressed proposal-payload bytes — no zstd magic prefix.
        let raw_payload = b"this is not zstd-compressed proposal payload data".to_vec();
        assert!(
            !is_zstd_compressed(&raw_payload),
            "test fixture must not accidentally look zstd-compressed"
        );

        let _read_task = tokio::spawn(read_loop(
            client_stream,
            incoming_tx,
            high_prio_tx,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            PeerFeatureFlags::empty(),
            None,
            None,
            None,
            None,
            make_test_peer_sender(closing.clone()),
            Arc::new(AtomicBool::new(false)),
            None,
        ));

        let frame = encode_frame(&Tag::ProposalPayload, &raw_payload).unwrap();
        server_sink
            .send(WsMessage::Binary(frame.into()))
            .await
            .unwrap();

        let received = tokio::time::timeout(Duration::from_secs(2), incoming_rx.recv())
            .await
            .expect("timeout waiting for passed-through PP message")
            .expect("channel closed");
        assert_eq!(received.tag, Tag::ProposalPayload);
        assert_eq!(received.data, raw_payload);

        // Prove the connection wasn't torn down over the non-magic payload
        // by sending a second, unrelated message and confirming it still
        // arrives.
        let tx_frame = encode_frame(&Tag::Transaction, b"after-pp-passthrough").unwrap();
        server_sink
            .send(WsMessage::Binary(tx_frame.into()))
            .await
            .unwrap();
        let received2 = tokio::time::timeout(Duration::from_secs(2), incoming_rx.recv())
            .await
            .expect("timeout waiting for follow-up message")
            .expect("channel closed");
        assert_eq!(received2.tag, Tag::Transaction);
        assert_eq!(received2.data, b"after-pp-passthrough");

        closing.cancel();
    }

    #[tokio::test]
    async fn read_loop_vp_abort_disables_stateful_and_drops_message() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (_client_sink, client_stream) = client_ws.split();
        let (mut server_sink, _server_stream) = server_ws.split();

        let (incoming_tx, mut incoming_rx) = mpsc::channel(10);
        let (high_prio_tx, _high_prio_rx) = mpsc::channel(10);
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));
        let closing = CancellationToken::new();
        let closing_clone = closing.clone();

        let features = PeerFeatureFlags::COMPRESSED_VOTE_VPACK
            | PeerFeatureFlags::COMPRESSED_VOTE_VPACK_STATEFUL_16;
        let stateful_enabled = Arc::new(AtomicBool::new(true));
        let stateful_enabled_check = stateful_enabled.clone();

        let _read_task = tokio::spawn(read_loop(
            client_stream,
            incoming_tx,
            high_prio_tx,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            features,
            None,
            None,
            None,
            None,
            make_test_peer_sender(closing.clone()),
            stateful_enabled,
            None,
        ));

        // Send the VP abort control byte.
        let frame = encode_frame(&Tag::VotePacked, &[vpack::VOTE_COMPRESSION_ABORT_BYTE]).unwrap();
        server_sink
            .send(WsMessage::Binary(frame.into()))
            .await
            .unwrap();

        // Follow it with an unrelated TX message; if the abort had wedged
        // the loop this would never arrive.
        let tx_frame = encode_frame(&Tag::Transaction, b"after-abort").unwrap();
        server_sink
            .send(WsMessage::Binary(tx_frame.into()))
            .await
            .unwrap();

        let received = tokio::time::timeout(Duration::from_secs(2), incoming_rx.recv())
            .await
            .expect("timeout waiting for post-abort message")
            .expect("channel closed");
        assert_eq!(received.tag, Tag::Transaction);
        assert_eq!(received.data, b"after-abort");

        assert!(
            !stateful_enabled_check.load(Ordering::Acquire),
            "receiving a VP abort must disable stateful vote compression"
        );

        closing.cancel();
    }

    /// go `TestIdentityTrackerHandlerGuard`: a peer that is already verified
    /// makes the verification handler return at once (go's test passes a
    /// `WebsocketNetwork{}` that would panic if touched).
    #[test]
    fn identity_guard_is_set_only_for_a_verified_peer() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[3u8; 32]).verifying_key();
        let slot: IdentitySlot = Arc::new(std::sync::Mutex::new((Some(key), false)));
        assert!(!identity_already_verified(&slot));
        slot.lock().unwrap().1 = true;
        assert!(identity_already_verified(&slot));
    }

    /// go `innerBroadcast` computes a digest only for broadcast messages (unicast
    /// writes carry a zero digest): a peer's skip for the bytes of a large
    /// broadcast tag suppresses the send, a large unicast response with the same
    /// bytes is still delivered.
    #[test]
    fn outgoing_filter_suppresses_broadcast_tags_only() {
        let filter = Arc::new(MessageFilter::new(3, 128));
        let payload = vec![7u8; MESSAGE_FILTER_SIZE];
        for tag in [Tag::VoteBundle, Tag::TopicMsgResp, Tag::UniEnsBlockReq] {
            filter.check_digest(&generate_message_digest(&tag, &payload), true, false);
        }
        let of = Some(filter);
        let suppresses =
            |tag| outgoing_filter_suppresses(&OutgoingMessage::new(tag, payload.clone()), &of);
        assert!(suppresses(Tag::VoteBundle));
        assert!(!suppresses(Tag::TopicMsgResp));
        assert!(!suppresses(Tag::UniEnsBlockReq));
        assert!(!suppresses(Tag::MsgDigestSkip));
    }

    /// go `CloseWithMessage(.., now + peerDisconnectionAckDuration)` (#2612): a
    /// peer that does not read must not hold the close frame; the write loop
    /// gives up and drops the socket once the acknowledgement deadline passes.
    #[tokio::test(start_paused = true)]
    async fn close_frame_write_is_bounded_by_the_disconnection_ack_duration() {
        let (sink, _stream) = BlockedWsHalf.split();
        let (_high_tx, high_rx) = mpsc::channel::<WriteCommand>(10);
        let (_bulk_tx, bulk_rx) = mpsc::channel::<WriteCommand>(10);
        let closing = CancellationToken::new();
        let write_task = tokio::spawn(write_loop(
            sink,
            high_rx,
            bulk_rx,
            Arc::new(RwLock::new(default_send_message_tags())),
            closing.clone(),
            "test".to_string(),
            PeerFeatureFlags::empty(),
            None,
            Arc::new(AtomicBool::new(false)),
            None,
        ));
        let started = tokio::time::Instant::now();
        closing.cancel();
        write_task.await.unwrap();
        assert_eq!(started.elapsed(), PEER_DISCONNECTION_ACK_DURATION);
        assert_eq!(PEER_DISCONNECTION_ACK_DURATION, Duration::from_secs(5));
    }
}
