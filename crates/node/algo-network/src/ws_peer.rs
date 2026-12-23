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
//! feature set).  It provides typed send/receive of Algorand framed messages.
//!
//! # Architecture
//!
//! After the WebSocket connection is established and the Algorand handshake
//! completes, the connection is split into a read half and a write half.
//! Three async tasks are spawned:
//!
//! - **read_loop** — reads WebSocket frames, parses tag + payload, handles MI
//!   messages locally, and dispatches everything else to an `incoming` channel.
//! - **[`FrameWriter`]** — writes the queued messages, high priority first.
//!   The streams of the libp2p transport have the same writer.
//! - **close_when_idle** — closes a connection that has had no message for
//!   [`MAX_PEER_INACTIVITY`].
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
use std::sync::atomic::AtomicBool;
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

use crate::errors::IdentityError;
use crate::errors::PeerError;
use crate::frame_reader::{Frame, FrameReader, Transport};
use crate::frame_writer::{
    Broadcast, FrameSink, FrameWriter, OnRelease, SendQueues, SEND_BUFFER_LENGTH,
};
use crate::gossip_node::{Peer, UnicastPeer};
use crate::identity::{verify_identity_verification, IdentityChallengeValue, IdentityDedupHook};
use crate::message::IncomingMessage;
use crate::message_filter::MessageFilter;
use crate::metrics::{Event, NetworkTagMetrics};
use crate::peer_features::{self, PeerFeatureFlags};
use crate::read_progress::{read_deadline_passed, ProgressIo, ReadProgress};
use crate::request_response::{RequestTracker, DEFAULT_REQUEST_TIMEOUT};
use crate::tag::Tag;
use crate::topics::Topics;

// ---------------------------------------------------------------------------
// Constants (matching go-algorand)
// ---------------------------------------------------------------------------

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
/// non-blocking property (blocking here would stall ping
/// processing — see the `read_loop` comment at the `try_send` call site).
const MSGS_IN_READ_BUFFER_PER_PEER: usize = 2000;

/// Maximum duration of inactivity before a peer is considered idle and
/// disconnected.
///
/// Matches `maxPeerInactivityDuration` in `go-algorand/network/wsNetwork.go`.
const MAX_PEER_INACTIVITY: Duration = Duration::from_secs(5 * 60);

/// Interval at which we check for idle/dead peers.
///
/// Matches `connectionActivityMonitorInterval` in Go (3 minutes).
const CONNECTIVITY_CHECK_INTERVAL: Duration = Duration::from_secs(3 * 60);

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
pub fn default_send_message_tags() -> HashSet<Tag> {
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
/// - **incoming_filter**: deduplicates incoming messages (for AV and TX tags)
/// - **outgoing_filter**: tracks digests the peer already has (via MsgDigestSkip)
/// - **request_tracker**: correlates TopicMsgResp responses to pending requests
/// - **request_timeout**: overrides the default 60s timeout for unicast requests
///
/// All fields are `Option` so existing code that doesn't need these features
/// can pass `WsPeerConfig::default()` (all `None`).
#[derive(Default, Clone)]
pub struct WsPeerConfig {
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
    /// Whether this node takes part in the identity exchange, and so handles
    /// `NI` messages (go registers `identityHandlers`). Set by the dialer.
    pub identity_exchange: bool,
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

/// What [`PeerHandle::new_inbound`] needs to handle an inbound connection's
/// message 3 (`NetIDVerification`), on a node that takes part in the identity
/// exchange. See `new_inbound`'s doc comment.
pub struct InboundIdentity {
    /// The response challenge (`rc`) this node sent in message 2, which message
    /// 3 must answer, and the peer's public key, as extracted from its (already
    /// signature-verified) message 1. `None` if the peer sent no challenge, or
    /// one for another node: then no message 3 can be right.
    pub exchange: Option<(IdentityChallengeValue, VerifyingKey)>,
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
    /// Shared shutdown signal.
    closing: CancellationToken,
    /// The peer's identity state. See [`IdentitySlot`]'s doc comment.
    identity: IdentitySlot,
    /// Negotiated peer feature flags.
    features: PeerFeatureFlags,
    /// Negotiated network protocol version (e.g. "2.2").
    version: String,
    /// Remote address of the peer (e.g. "1.2.3.4:4160").
    remote_addr: String,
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
    /// up message filters and a request tracker.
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

        Self {
            sink,
            stream,
            closing,
            identity: Arc::new(std::sync::Mutex::new((identity_key, identity_verified))),
            features,
            version,
            remote_addr,
            config,
        }
    }

    /// Spawn the read and write loops and the idle check and return a [`PeerHandle`]
    /// for interacting with this peer.
    pub fn start(self) -> PeerHandle {
        // Create the incoming channel whose receiver goes to PeerHandle.
        let (incoming_tx, incoming_rx) = mpsc::channel(MSGS_IN_READ_BUFFER_PER_PEER);

        let closing = self.closing.clone();
        let remote_addr = self.remote_addr.clone();
        let features = self.features;
        let identity = self.identity;

        // Extract optional config components.
        let incoming_filter = self.config.incoming_filter;
        let outgoing_filter = self.config.outgoing_filter;
        let request_tracker = self.config.request_tracker;
        let network_metrics = self.config.network_metrics;
        let origin_address = self.config.origin_address;
        let socket_ip = self.config.socket_ip;
        let read_progress = self.config.read_progress;
        let refuse_identity_messages =
            self.config.identity_exchange && !identity_already_verified(&identity);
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

        // go `wsPeer.RoutingAddr()`: the connection's IP (issue #2705).
        let routing_addr = compute_routing_addr(
            socket_ip.or_else(|| parse_remote_ip(&remote_addr)),
            origin_address.as_deref(),
        );

        let connection = Connection::new(
            &remote_addr,
            features,
            outgoing_filter.clone(),
            network_metrics.clone(),
        );

        let read_handle = tokio::spawn(read_loop_with_progress(
            stream,
            incoming_tx,
            connection.queues.clone(),
            connection.send_message_tags.clone(),
            connection.last_packet_time.clone(),
            closing.clone(),
            remote_addr.clone(),
            features,
            incoming_filter,
            outgoing_filter,
            request_tracker,
            routing_addr.clone(),
            connection.stateful_vote_enabled.clone(),
            network_metrics,
            read_progress,
            refuse_identity_messages,
        ));

        let peer = UnicastPeerRef {
            queues: connection.queues.clone(),
            closing,
            remote_addr,
            routing_addr,
            request_tracker: handle_request_tracker,
            request_timeout,
        };
        let sink = WebSocketSink(sink, WsMessage::Binary);
        let (write_handle, idle_handle) = connection.write_to(sink, &peer);
        PeerHandle {
            peer,
            incoming: incoming_rx,
            origin_address,
            identity,
            features,
            version: self.version,
            _read_handle: read_handle,
            _write_handle: write_handle,
            _idle_handle: idle_handle,
        }
    }
}

/// The writing side of a connection, and what it has in common with the read
/// loop.
struct Connection {
    queues: SendQueues,
    messages: crate::frame_writer::QueuedMessages,
    features: PeerFeatureFlags,
    metrics: Option<Arc<NetworkTagMetrics>>,
    /// What the peer wants to receive, which its `MsgOfInterest` sets.
    send_message_tags: Arc<RwLock<HashSet<Tag>>>,
    /// See [`FrameReader::stateful_vote_enabled`].
    stateful_vote_enabled: Arc<AtomicBool>,
    last_packet_time: Arc<RwLock<Instant>>,
}

impl Connection {
    fn new(
        remote_addr: &str,
        features: PeerFeatureFlags,
        outgoing_filter: Option<Arc<MessageFilter>>,
        metrics: Option<Arc<NetworkTagMetrics>>,
    ) -> Self {
        let table_size = peer_features::stateful_table_size(features);
        tracing::debug!(
            peer = %remote_addr, ?features, table_size,
            "the compression of votes on this connection"
        );
        let (queues, messages) = SendQueues::new(
            SEND_BUFFER_LENGTH,
            features,
            outgoing_filter,
            metrics.clone(),
        );
        Self {
            queues,
            messages,
            features,
            metrics,
            send_message_tags: Arc::new(RwLock::new(default_send_message_tags())),
            stateful_vote_enabled: Arc::new(AtomicBool::new(table_size > 0)),
            last_packet_time: Arc::new(RwLock::new(Instant::now())),
        }
    }

    /// Starts the write loop and the idle check.
    fn write_to(
        self,
        sink: impl FrameSink + 'static,
        peer: &UnicastPeerRef,
    ) -> (JoinHandle<()>, JoinHandle<()>) {
        let idle = tokio::spawn(close_when_idle(
            Arc::clone(&self.last_packet_time),
            peer.closing.clone(),
            peer.remote_addr.clone(),
            self.metrics.clone(),
        ));
        let writer = FrameWriter {
            remote_addr: peer.remote_addr.clone(),
            transport: Transport::Ws,
            features: self.features,
            stateful_vote_enabled: self.stateful_vote_enabled,
            send_message_tags: self.send_message_tags,
            metrics: self.metrics,
            last_packet_time: self.last_packet_time,
            encoder: None,
        };
        let closing = peer.closing.clone();
        let write = tokio::spawn(async move {
            writer.run(sink, self.messages, closing).await;
        });
        (write, idle)
    }
}

/// The write half of a websocket of either library, and how a binary message is
/// made for it.
struct WebSocketSink<S, M>(S, fn(bytes::Bytes) -> M);

impl<S, M: Send> FrameSink for WebSocketSink<S, M>
where
    S: futures_util::Sink<M, Error: std::fmt::Display> + Unpin + Send,
{
    async fn write(&mut self, frame: bytes::Bytes) -> Result<(), String> {
        let message = (self.1)(frame);
        self.0
            .send(message)
            .await
            .map_err(|error| error.to_string())
    }

    async fn close(&mut self) {
        let _ = self.0.close().await;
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
    /// How to send to the peer.
    peer: UnicastPeerRef,
    /// Receiver for incoming messages from the peer.
    pub(crate) incoming: mpsc::Receiver<IncomingMessage>,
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
    /// Task handles (kept alive so tasks are not dropped prematurely).
    _read_handle: JoinHandle<()>,
    _write_handle: JoinHandle<()>,
    _idle_handle: JoinHandle<()>,
}

impl PeerHandle {
    /// Sends a message to the peer as [`crate::broadcast`] does.
    pub fn send(&self, tag: Tag, data: &[u8]) -> Result<(), PeerError> {
        match Broadcast::new(tag, data, Instant::now(), true) {
            Some(message) => self.peer.queues.broadcast(&message),
            None => Ok(()),
        }
    }

    /// Sends a message to the peer as it is, before the others.
    pub fn send_priority(&self, tag: Tag, data: &[u8]) -> Result<(), PeerError> {
        self.peer.queues.unicast(tag, data, true, Instant::now())
    }

    /// Trigger graceful shutdown of all peer tasks.
    pub fn close(&self) {
        self.peer.closing.cancel();
    }

    /// Whether the peer connection has been shut down.
    pub fn is_closed(&self) -> bool {
        self.peer.closing.is_cancelled()
    }

    /// The remote address of this peer (e.g. "1.2.3.4:4160").
    pub fn remote_addr(&self) -> &str {
        &self.peer.remote_addr
    }

    /// The host an accepted connection came from (go `OriginAddress`).
    pub fn origin_address(&self) -> Option<&str> {
        self.origin_address.as_deref()
    }

    /// An open connection that never sends anything.
    #[cfg(test)]
    pub(crate) fn idle_for_test(remote_addr: &str, origin_address: Option<&str>) -> Self {
        let (queues, messages) = SendQueues::new(1, PeerFeatureFlags::default(), None, None);
        let (incoming_tx, incoming) = mpsc::channel(1);
        let idle = || tokio::spawn(std::future::pending::<()>());
        Self {
            peer: UnicastPeerRef {
                queues,
                closing: CancellationToken::new(),
                remote_addr: remote_addr.to_string(),
                routing_addr: Vec::new(),
                request_tracker: None,
                request_timeout: DEFAULT_REQUEST_TIMEOUT,
            },
            incoming,
            origin_address: origin_address.map(str::to_string),
            identity: IdentitySlot::default(),
            features: PeerFeatureFlags::default(),
            version: String::new(),
            _read_handle: tokio::spawn(async move {
                let _open = (messages, incoming_tx);
                std::future::pending::<()>().await;
            }),
            _write_handle: idle(),
            _idle_handle: idle(),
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

    /// The queues of the peer, to share them.
    pub fn queues(&self) -> SendQueues {
        self.peer.queues.clone()
    }

    /// A reference to the peer that does not own the connection.
    pub fn unicast_ref(&self) -> UnicastPeerRef {
        self.peer.clone()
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
    /// `connect.rs::try_connect` ([`PeerFeatureFlags::negotiate`]).
    /// The connection is read and written as an outbound one, by [`FrameReader`]
    /// and [`FrameWriter`].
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
        identity_pending: Option<InboundIdentity>,
        // Issue #2612: follows the frames read from this connection (see
        // [`crate::read_progress`]).
        read_progress: Option<ReadProgress>,
    ) -> Self {
        let (ws_writer, mut ws_reader) = socket.split();

        let (incoming_tx, incoming_rx) = mpsc::channel(MSGS_IN_READ_BUFFER_PER_PEER);

        let connection = Connection::new(
            &remote_addr,
            features,
            outgoing_filter.clone(),
            network_metrics.clone(),
        );

        // go `wsPeer.RoutingAddr()` (origin address, else the connection IP),
        // carried onto every message read from this peer (issue #2705).
        let routing_addr =
            compute_routing_addr(parse_remote_ip(&remote_addr), origin_address.as_deref());
        let read_routing_addr = routing_addr.clone();
        let read_closing = closing.clone();
        let read_addr = remote_addr.clone();
        let read_queues = connection.queues.clone();
        let read_send_message_tags = Arc::clone(&connection.send_message_tags);
        let read_stateful_vote_enabled = Arc::clone(&connection.stateful_vote_enabled);
        let read_last_packet_time = Arc::clone(&connection.last_packet_time);
        let read_network_metrics = network_metrics;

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
            let mut frames = FrameReader {
                remote_addr: read_addr.clone(),
                transport: Transport::Ws,
                features,
                stateful_vote_enabled: read_stateful_vote_enabled,
                send_message_tags: read_send_message_tags,
                outgoing_filter,
                incoming_filter,
                request_tracker: Some(read_request_tracker),
                metrics: read_network_metrics.clone(),
                send_vote_abort: Box::new(move || {
                    read_queues.end_stateful_votes();
                }),
                decoder: None,
            };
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
                        frames.record_read_error(&read_closing);
                        read_closing.cancel();
                        break;
                    }
                    msg = ws_reader.next() => {
                        match msg {
                            Some(Ok(axum::extract::ws::Message::Binary(data))) => {
                                handled_data = true;
                                *read_last_packet_time.write().await = Instant::now();
                                let (tag, payload) = match frames.handle(&data).await {
                                    Frame::Deliver(tag, payload) => (tag, payload),
                                    Frame::Skip => continue,
                                    Frame::Disconnect => break,
                                };

                                    // --- NI (NetIDVerification) handling (issue #1445) ---
                                    // Message 3 of go's netidentity exchange
                                    // (`identityVerificationHandler`). A node
                                    // that takes no part in it ignores it, one
                                    // that does drops a peer whose message
                                    // does not prove the identity it claimed.
                                    if tag == Tag::NetIDVerification {
                                        let _handling = read_network_metrics
                                            .as_ref()
                                            .map(|m| m.handling(tag, now_ns()));
                                        let Some(ours) = read_identity_pending.as_ref() else {
                                            continue;
                                        };
                                        if identity_already_verified(&read_identity) {
                                            continue;
                                        }
                                        let proven = match &ours.exchange {
                                            Some((challenge, key)) => {
                                                verify_identity_verification(&payload, challenge, key)
                                                    .map(|()| *key)
                                            }
                                            None => Err(IdentityError::ChallengeMismatch),
                                        };
                                        let peer_key = match proven {
                                            Ok(key) => key,
                                            Err(e) => {
                                                if let Some(ref m) = read_network_metrics {
                                                    m.record_identity_error();
                                                }
                                                tracing::warn!(
                                                    addr = %read_addr,
                                                    error = %e,
                                                    "inbound read loop: bad identity \
                                                     verification, disconnecting"
                                                );
                                                read_closing.cancel();
                                                break;
                                            }
                                        };
                                        let claimed = ours
                                            .dedup_hook
                                            .as_ref()
                                            .is_none_or(|hook| hook.claim(&read_addr, peer_key));
                                        if !claimed {
                                            if let Some(ref m) = read_network_metrics {
                                                m.record_identity_duplicate();
                                            }
                                            tracing::info!(
                                                addr = %read_addr,
                                                ?peer_key,
                                                "duplicate identity detected on inbound \
                                                 connection; disconnecting (already connected \
                                                 to this peer via another connection)"
                                            );
                                            read_closing.cancel();
                                            break;
                                        }
                                        *read_identity.lock().expect("identity mutex poisoned") =
                                            (Some(peer_key), true);
                                        // go v5.1.1: a verification handled after the peer
                                        // left the registry must not keep the identity.
                                        // Removal closes the peer *before* it checks
                                        // `identity_verified`, so either it releases this
                                        // claim or this check sees the close.
                                        if read_closing.is_cancelled() {
                                            if let Some(hook) = &ours.dedup_hook {
                                                hook.release(&read_addr, &peer_key);
                                            }
                                        }
                                        tracing::debug!(
                                            addr = %read_addr,
                                            ?peer_key,
                                            "inbound identity verified"
                                        );
                                        continue;
                                    }

                                    let incoming = IncomingMessage {
                                        tag,
                                        data: payload,
                                        sender: read_addr.clone(),
                                        received_at: now_ns(),
                                        sender_routing_addr: (!read_routing_addr.is_empty())
                                            .then(|| read_routing_addr.clone()),
                                        outgoing: false,
                                        respond_to: None,
                                    };
                                    if !queue_incoming(&incoming_tx, &read_closing, incoming).await {
                                        break;
                                    }

                            }
                            Some(Ok(axum::extract::ws::Message::Close(close))) => {
                                tracing::info!(addr = %read_addr, "inbound peer disconnected");
                                if !is_deliberate_close(close.map(|c| c.code)) {
                                    frames.record_read_error(&read_closing);
                                }
                                break;
                            }
                            None => {
                                tracing::info!(addr = %read_addr, "inbound peer disconnected");
                                frames.record_read_error(&read_closing);
                                break;
                            }
                            Some(Ok(axum::extract::ws::Message::Text(_))) => {
                                tracing::error!(addr = %read_addr, "a text message, disconnecting");
                                frames.record_not_binary();
                                break;
                            }
                            Some(Ok(_)) => { /* Ping/Pong — ignore */ }
                            Some(Err(e)) => {
                                tracing::warn!(addr = %read_addr, error = %e, "inbound read error");
                                frames.record_read_error(&read_closing);
                                break;
                            }
                        }
                    }
                }
            }
            // go `readLoopCleanup`: the connection ends with its read loop
            read_closing.cancel();
        });

        let peer = UnicastPeerRef {
            queues: connection.queues.clone(),
            closing,
            remote_addr,
            routing_addr,
            request_tracker: Some(request_tracker),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        };
        let sink = WebSocketSink(ws_writer, axum::extract::ws::Message::Binary);
        let (write_handle, idle_handle) = connection.write_to(sink, &peer);
        PeerHandle {
            peer,
            incoming: incoming_rx,
            origin_address,
            identity,
            features,
            version,
            _read_handle: read_handle,
            _write_handle: write_handle,
            _idle_handle: idle_handle,
        }
    }
}

impl Drop for PeerHandle {
    fn drop(&mut self) {
        // Ensure all tasks are cancelled when the handle is dropped.
        self.peer.closing.cancel();
        self._read_handle.abort();
        self._write_handle.abort();
        self._idle_handle.abort();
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
// UnicastPeerRef
// ---------------------------------------------------------------------------

impl Peer for PeerHandle {
    fn get_address(&self) -> &str {
        self.peer.get_address()
    }

    fn get_connection_latency(&self) -> Duration {
        self.peer.get_connection_latency()
    }

    fn routing_addr(&self) -> &[u8] {
        self.peer.routing_addr()
    }
}

/// A connection of either transport, to ask the peer for something and to answer
/// it. It does not own the connection.
#[derive(Clone)]
pub struct UnicastPeerRef {
    /// Where the messages go.
    pub queues: SendQueues,
    /// Cancelled when the connection ends, or to end it.
    pub closing: CancellationToken,
    /// See [`Peer::get_address`].
    pub remote_addr: String,
    /// See [`Peer::routing_addr`].
    pub routing_addr: Vec<u8>,
    /// Shared with the read loop, which gives it the responses.
    pub request_tracker: Option<Arc<RequestTracker>>,
    /// How long [`UnicastPeer::request`] waits.
    pub request_timeout: Duration,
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
        self.request_with_timeout(tag, topics, self.request_timeout)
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
        self.queues
            .request(tracker, &self.closing, tag, topics, timeout)
            .await
    }

    async fn respond(&self, request_hash: u64, topics: Topics) -> Result<(), PeerError> {
        self.respond_with_release(request_hash, topics, None).await
    }

    fn closed(&self) -> CancellationToken {
        self.closing.clone()
    }

    async fn respond_with_release(
        &self,
        request_hash: u64,
        topics: Topics,
        on_release: Option<OnRelease>,
    ) -> Result<(), PeerError> {
        self.queues
            .respond(&self.closing, request_hash, topics, on_release)
    }
}

/// Whether the code of a close message says that the peer wanted to end the
/// connection. go takes any other, or none, as an error.
fn is_deliberate_close(code: Option<u16>) -> bool {
    matches!(code, Some(1000 | 1001))
}

/// Nanoseconds since 1970.
fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as i64
}

/// Queues a message of a peer, which waits for a place as in go: what the peer
/// sends meanwhile stays in the connection. `false` if the connection ends.
async fn queue_incoming(
    incoming_tx: &mpsc::Sender<IncomingMessage>,
    closing: &CancellationToken,
    msg: IncomingMessage,
) -> bool {
    tokio::select! {
        () = closing.cancelled() => false,
        sent = incoming_tx.send(msg) => sent.is_ok(),
    }
}

/// [`read_loop_with_progress`] without a read deadline (the tests that drive
/// the loop over a bare `WebSocketStream<TcpStream>`).
#[allow(clippy::too_many_arguments)]
#[cfg(test)]
async fn read_loop<St>(
    stream: SplitStream<St>,
    incoming_tx: mpsc::Sender<IncomingMessage>,
    queues: SendQueues,
    send_message_tags: Arc<RwLock<HashSet<Tag>>>,
    last_packet_time: Arc<RwLock<Instant>>,
    closing: CancellationToken,
    remote_addr: String,
    features: PeerFeatureFlags,
    incoming_filter: Option<Arc<MessageFilter>>,
    outgoing_filter: Option<Arc<MessageFilter>>,
    request_tracker: Option<Arc<RequestTracker>>,
    routing_addr: Vec<u8>,
    stateful_vote_enabled: Arc<AtomicBool>,
    network_metrics: Option<Arc<NetworkTagMetrics>>,
) where
    St: futures_util::Stream<Item = Result<WsMessage, tokio_tungstenite::tungstenite::Error>>
        + Unpin,
{
    read_loop_with_progress(
        stream,
        incoming_tx,
        queues,
        send_message_tags,
        last_packet_time,
        closing,
        remote_addr,
        features,
        incoming_filter,
        outgoing_filter,
        request_tracker,
        routing_addr,
        stateful_vote_enabled,
        network_metrics,
        None,
        false,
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
    queues: SendQueues,
    send_message_tags: Arc<RwLock<HashSet<Tag>>>,
    last_packet_time: Arc<RwLock<Instant>>,
    closing: CancellationToken,
    remote_addr: String,
    // The PP decompression path below deliberately does NOT consult this
    // (see issue #478); the vpack (AV/VP) decompression path added for
    // issue #817 does.
    features: PeerFeatureFlags,
    incoming_filter: Option<Arc<MessageFilter>>,
    outgoing_filter: Option<Arc<MessageFilter>>,
    request_tracker: Option<Arc<RequestTracker>>,
    routing_addr: Vec<u8>,
    // Shared with the `FrameWriter`: sending an abort message (either received
    // one, or hit a stateful decode error and are about to send one)
    // disables stateful vote compression for both directions of this
    // connection. See go-algorand's `wsPeerMsgCodec.statefulVoteEnabled`.
    stateful_vote_enabled: Arc<AtomicBool>,
    // Issue #1425: shared per-tag traffic counters (`None` disables
    // counting). Go: `networkReceivedBytesByTag`/`networkMessageReceivedByTag`/
    // `networkReceivedUncompressedBytesByTag`.
    network_metrics: Option<Arc<NetworkTagMetrics>>,
    mut read_progress: Option<ReadProgress>,
    // An outgoing peer proves its identity in its handshake response. Without
    // that, no `NI` message of it can be right (go `identityVerificationHandler`
    // compares it with a challenge that was never sent).
    refuse_identity_messages: bool,
) where
    St: futures_util::Stream<Item = Result<WsMessage, tokio_tungstenite::tungstenite::Error>>
        + Unpin,
{
    let mut frames = FrameReader {
        remote_addr: remote_addr.clone(),
        transport: Transport::Ws,
        features,
        stateful_vote_enabled,
        send_message_tags,
        outgoing_filter: outgoing_filter.clone(),
        incoming_filter,
        request_tracker,
        metrics: network_metrics.clone(),
        send_vote_abort: Box::new(move || {
            queues.end_stateful_votes();
        }),
        decoder: None,
    };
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
                frames.record_read_error(&closing);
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
                frames.record_read_error(&closing);
                closing.cancel();
                return;
            }
            None => {
                // Stream ended.
                tracing::debug!(peer = %remote_addr, "read_loop: stream ended");
                frames.record_read_error(&closing);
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

                let (tag, payload) = match frames.handle(&data).await {
                    Frame::Deliver(tag, payload) => (tag, payload),
                    Frame::Skip => continue,
                    Frame::Disconnect => {
                        closing.cancel();
                        return;
                    }
                };

                if tag == Tag::NetIDVerification {
                    let _handling = network_metrics.as_ref().map(|m| m.handling(tag, now_ns()));
                    if refuse_identity_messages {
                        if let Some(ref m) = network_metrics {
                            m.record_identity_error();
                        }
                        tracing::warn!(
                            peer = %remote_addr,
                            "read_loop: unexpected identity verification, disconnecting"
                        );
                        closing.cancel();
                        return;
                    }
                    continue;
                }

                // Build the incoming message.
                let mut incoming_msg =
                    IncomingMessage::new(tag, payload, remote_addr.clone(), now_ns())
                        .with_outgoing(true);
                if !routing_addr.is_empty() {
                    incoming_msg = incoming_msg.with_routing_addr(routing_addr.clone());
                }

                if !queue_incoming(&incoming_tx, &closing, incoming_msg).await {
                    closing.cancel();
                    return;
                }
            }
            WsMessage::Close(close) => {
                tracing::debug!(peer = %remote_addr, "read_loop: received close frame");
                if !is_deliberate_close(close.map(|c| c.code.into())) {
                    frames.record_read_error(&closing);
                }
                closing.cancel();
                return;
            }
            // answered by tungstenite; only messages keep a connection from
            // being idle
            WsMessage::Ping(_) | WsMessage::Pong(_) => {}
            // Text frames are not expected in the Algorand protocol.
            // Disconnect immediately, matching Go's behavior.
            WsMessage::Text(_) => {
                tracing::error!(
                    peer = %remote_addr,
                    "read_loop: unexpected text frame, disconnecting"
                );
                frames.record_not_binary();
                closing.cancel();
                return;
            }
            // Frame is a low-level detail; should not appear here.
            WsMessage::Frame(_) => {}
        }
    }
}

/// Ends a connection on which no message went either way for
/// [`MAX_PEER_INACTIVITY`] (go `checkPeersConnectivity`).
async fn close_when_idle(
    last_packet_time: Arc<RwLock<Instant>>,
    closing: CancellationToken,
    remote_addr: String,
    metrics: Option<Arc<NetworkTagMetrics>>,
) {
    let mut interval = tokio::time::interval(CONNECTIVITY_CHECK_INTERVAL);
    loop {
        tokio::select! {
            () = closing.cancelled() => return,
            _ = interval.tick() => {}
        }
        let idle = last_packet_time.read().await.elapsed();
        if idle > MAX_PEER_INACTIVITY {
            tracing::warn!(peer = %remote_addr, ?idle, "the connection is idle, closing");
            if let Some(metrics) = &metrics {
                metrics.count(Event::IdleDrops, 1);
            }
            closing.cancel();
            return;
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compression::is_zstd_compressed;
    use crate::framing::decode_frame;
    use crate::framing::encode_frame;
    use crate::msg_of_interest::marshal_msg_of_interest;
    use crate::tag::Tag;
    use crate::vpack::{self, StatefulEncoder};
    use futures_util::{SinkExt, StreamExt};
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    use tokio::net::{TcpListener, TcpStream};

    fn send_queues() -> (SendQueues, crate::frame_writer::QueuedMessages) {
        SendQueues::new(10, PeerFeatureFlags::empty(), None, None)
    }

    #[tokio::test(start_paused = true)]
    async fn only_an_idle_connection_is_closed() {
        for (idle, closed) in [(200, false), (301, true)] {
            let last = Instant::now() - Duration::from_secs(idle);
            let last = Arc::new(RwLock::new(last));
            let closing = CancellationToken::new();
            let metrics = Arc::new(NetworkTagMetrics::new());
            let check = close_when_idle(
                last,
                closing.clone(),
                "test".to_string(),
                Some(Arc::clone(&metrics)),
            );
            let _ = tokio::time::timeout(Duration::from_secs(1), check).await;
            assert_eq!(closing.is_cancelled(), closed, "idle for {idle} s");
            assert_eq!(metrics.events(Event::IdleDrops), closed as u64);
        }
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

    /// go's `readLoop` waits for a place in the queue: no message is lost, and
    /// a peer that is closed meanwhile does not hold the loop.
    #[tokio::test]
    async fn a_message_waits_for_a_place_in_the_queue() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut client_sink, _client_stream) = client_ws.split();
        let (_server_sink, server_stream) = server_ws.split();
        let (incoming_tx, mut incoming_rx) = mpsc::channel(1);
        let (queues, _messages) = send_queues();
        let closing = CancellationToken::new();
        let read_task = tokio::spawn(read_loop(
            server_stream,
            incoming_tx,
            queues,
            Arc::new(RwLock::new(default_send_message_tags())),
            Arc::new(RwLock::new(Instant::now())),
            closing.clone(),
            "test-peer".to_string(),
            PeerFeatureFlags::empty(),
            None,
            None,
            None,
            vec![1, 2, 3, 4],
            Arc::new(AtomicBool::new(false)),
            None,
        ));
        for i in 0..20 {
            let frame = encode_frame(&Tag::VoteBundle, &[i]).unwrap();
            client_sink
                .send(WsMessage::Binary(frame.into()))
                .await
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        for i in 0..10 {
            let msg = incoming_rx.recv().await.unwrap();
            assert_eq!(msg.data, [i]);
            assert_eq!(msg.sender_routing_addr, Some(vec![1, 2, 3, 4]));
        }
        // the queue is full again
        tokio::time::sleep(Duration::from_millis(100)).await;
        closing.cancel();
        tokio::time::timeout(Duration::from_secs(5), read_task)
            .await
            .expect("the read loop ends")
            .unwrap();
    }

    // -----------------------------------------------------------------------
    // Write command processing
    // -----------------------------------------------------------------------

    /// Port of go's `TestWsPeerMessageOfInterestFilter`: a filter is in force as
    /// soon as it is read, whatever waits in the send queues, and an invalid one
    /// closes the connection and changes nothing.
    #[tokio::test]
    async fn message_of_interest_replaces_the_filter_without_the_send_queue() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut client_sink, _client_stream) = client_ws.split();
        let (_server_sink, server_stream) = server_ws.split();
        let (incoming_tx, mut incoming_rx) = mpsc::channel(10);
        // Smaller than the number of filters; no write loop takes from it.
        let (queues, _messages) = send_queues();
        let closing = CancellationToken::new();
        let filter = Arc::new(RwLock::new(HashSet::from([Tag::Transaction])));
        let read_task = tokio::spawn(read_loop(
            server_stream,
            incoming_tx,
            queues,
            Arc::clone(&filter),
            Arc::new(RwLock::new(Instant::now())),
            closing.clone(),
            "test-peer".to_string(),
            PeerFeatureFlags::empty(),
            None,
            None,
            None,
            Vec::new(),
            Arc::new(AtomicBool::new(false)),
            None,
        ));
        let updates: [&[Tag]; 3] = [
            &[Tag::AgreementVote],
            &[Tag::Transaction, Tag::AgreementVote],
            &[Tag::ProposalPayload],
        ];
        for tags in updates {
            let frame = encode_frame(&Tag::MsgOfInterest, &marshal_msg_of_interest(tags)).unwrap();
            client_sink
                .send(WsMessage::Binary(frame.into()))
                .await
                .unwrap();
        }
        // An ordinary message shows that the filters before it were read.
        let frame = encode_frame(&Tag::Transaction, b"after").unwrap();
        client_sink
            .send(WsMessage::Binary(frame.into()))
            .await
            .unwrap();
        let next = tokio::time::timeout(Duration::from_secs(2), incoming_rx.recv())
            .await
            .expect("the read loop must not wait for room in the send queue")
            .unwrap();
        assert_eq!(next.tag, Tag::Transaction, "a filter is not dispatched");
        let last = HashSet::from([Tag::ProposalPayload]);
        assert_eq!(*filter.read().await, last);

        let frame = encode_frame(&Tag::MsgOfInterest, b"invalid").unwrap();
        client_sink
            .send(WsMessage::Binary(frame.into()))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), read_task)
            .await
            .expect("an invalid filter ends the connection")
            .unwrap();
        assert!(closing.is_cancelled());
        assert_eq!(*filter.read().await, last);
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
        let (queues, _messages) = send_queues();
        let closing = CancellationToken::new();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));

        let closing_clone = closing.clone();
        let _read_task = tokio::spawn(read_loop(
            server_stream,
            incoming_tx,
            queues,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            PeerFeatureFlags::empty(),
            None,
            None,
            None,
            Vec::new(),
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
        let (queues, _messages) = send_queues();
        let closing = CancellationToken::new();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));

        let closing_clone = closing.clone();
        let read_task = tokio::spawn(read_loop(
            server_stream,
            incoming_tx,
            queues,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            PeerFeatureFlags::empty(),
            None,
            None,
            None,
            Vec::new(),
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
        assert!(incoming_rx.try_recv().is_err());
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
        let (queues, _messages) = send_queues();
        let closing = CancellationToken::new();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));

        let closing_clone = closing.clone();
        let read_task = tokio::spawn(read_loop(
            server_stream,
            incoming_tx,
            queues,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test".to_string(),
            PeerFeatureFlags::empty(),
            None,
            None,
            None,
            Vec::new(),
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
        assert_eq!(MAX_PEER_INACTIVITY, Duration::from_secs(300));
        assert_eq!(CONNECTIVITY_CHECK_INTERVAL, Duration::from_secs(180));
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
        let (queues, _messages) = send_queues();
        let closing = CancellationToken::new();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));

        let outgoing_filter = Arc::new(MessageFilter::new(2, 1024));

        let closing_clone = closing.clone();
        let _read_task = tokio::spawn(read_loop(
            server_stream,
            incoming_tx,
            queues,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            PeerFeatureFlags::empty(),
            None,
            Some(outgoing_filter.clone()),
            None,
            Vec::new(),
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
        let (queues, _messages) = send_queues();
        let closing = CancellationToken::new();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));

        let incoming_filter = Arc::new(MessageFilter::new(2, 1024));

        let closing_clone = closing.clone();
        let _read_task = tokio::spawn(read_loop(
            server_stream,
            incoming_tx,
            queues,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            PeerFeatureFlags::empty(),
            Some(incoming_filter.clone()),
            None,
            None,
            Vec::new(),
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
        let (queues, _messages) = send_queues();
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
            queues,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            PeerFeatureFlags::empty(),
            None,
            None,
            Some(request_tracker.clone()),
            Vec::new(),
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
        let (queues, _messages) = send_queues();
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
            queues,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            PeerFeatureFlags::empty(),
            None,
            None,
            Some(request_tracker.clone()),
            Vec::new(),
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
    async fn backward_compat_no_optional_components() {
        // When no optional components are provided, behavior is identical
        // to the original WsPeer (messages flow through the incoming channel).
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (mut client_sink, _client_stream) = client_ws.split();
        let (_server_sink, server_stream) = server_ws.split();

        let (incoming_tx, mut incoming_rx) = mpsc::channel(10);
        let (queues, _messages) = send_queues();
        let closing = CancellationToken::new();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));

        let closing_clone = closing.clone();
        let _read_task = tokio::spawn(read_loop(
            server_stream,
            incoming_tx,
            queues,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            PeerFeatureFlags::empty(),
            None, // no incoming filter
            None, // no outgoing filter
            None, // no request tracker
            Vec::new(),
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
        assert!(config.incoming_filter.is_none());
        assert!(config.outgoing_filter.is_none());
        assert!(config.request_tracker.is_none());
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
    async fn read_loop_decompresses_stateless_agreement_vote() {
        let (client_ws, server_ws) = ws_raw_pair().await;
        let (_client_sink, client_stream) = client_ws.split();
        let (mut server_sink, _server_stream) = server_ws.split();

        let (incoming_tx, mut incoming_rx) = mpsc::channel(10);
        let (queues, _messages) = send_queues();
        let send_message_tags = Arc::new(RwLock::new(default_send_message_tags()));
        let last_packet_time = Arc::new(RwLock::new(Instant::now()));
        let closing = CancellationToken::new();
        let closing_clone = closing.clone();

        let raw_vote = sample_vote_msgpack(4000);
        let compressed = vpack::compress_vote(&raw_vote).unwrap();

        let _read_task = tokio::spawn(read_loop(
            client_stream,
            incoming_tx,
            queues,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            PeerFeatureFlags::COMPRESSED_VOTE_VPACK,
            None,
            None,
            None,
            Vec::new(),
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
        let (queues, _messages) = send_queues();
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
            queues,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            features,
            None,
            None,
            None,
            Vec::new(),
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
        let (queues, _messages) = send_queues();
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
            queues,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            PeerFeatureFlags::empty(),
            None,
            None,
            None,
            Vec::new(),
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
        let (queues, _messages) = send_queues();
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
            queues,
            send_message_tags,
            last_packet_time,
            closing_clone,
            "test-peer".to_string(),
            features,
            None,
            None,
            None,
            Vec::new(),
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
}
