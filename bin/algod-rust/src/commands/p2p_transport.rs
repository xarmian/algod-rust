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

//! P2P transport mode selection and the libp2p-backed transport actor that
//! node startup (`participate`) brings up alongside or instead of the
//! existing WS-gossip stack (`algo-network`).
//!
//! Mirrors go-algorand's `config.Local` P2P surface
//! (`../go-algorand/config/localTemplate.go`: `EnableP2P`,
//! `EnableP2PHybridMode`, `P2PPersistPeerID`) and `node/node.go`'s
//! mode-selection wiring (`recreateNetwork` in `newNode`, quoted in full in
//! issue #542): when `EnableP2PHybridMode` is set, both a WS network and a
//! P2P network are constructed; when only `EnableP2P` is set, only the P2P
//! network is constructed and no WS listener is ever opened; otherwise
//! (go's default) only the WS network is constructed.
//!
//! `algo-p2p`'s own `lib.rs` doc comment explicitly calls out that wiring
//! its pubsub/DHT stack into `algo-network`'s interfaces and node startup
//! is this issue's job ("a later, separate sub-issue of the P2P epic
//! (#544, see #542)").
//!
//! # Agreement traffic: gossipsub *and* the `/algorand-ws/2.2.0` stream (#560)
//!
//! Issue #560's investigation found that go-algorand v5.0.1-stable's own
//! `gossipSubTags` map wires gossipsub up for the `TX` tag **only** — a
//! real go-algorand P2P node never subscribes to (or publishes on) a
//! gossipsub topic for proposals/votes/vote-bundles. Instead it opens one
//! raw bidirectional libp2p stream per connected peer on the
//! `/algorand-ws/2.2.0` protocol (`algo_p2p::wsproto`'s doc comment has the
//! full go-source citation) and tunnels the same tag-prefixed message
//! framing algo-network's own WS-gossip transport uses.
//!
//! This module now drives that stream in addition to gossipsub for AV/PP/VB
//! (`Tag::AgreementVote`/`Tag::ProposalPayload`/`Tag::VoteBundle`):
//! [`P2pTransport::start`] opens an outbound stream to every peer it dials
//! and accepts inbound ones, and [`P2pTransport::publish`] fans a
//! non-`TX` frame out over both gossipsub *and* every open stream. Against a
//! real go-algorand peer, the gossipsub publish is a harmless no-op (go
//! never subscribed) and the stream frame is what actually gets received;
//! against another algod-rust `P2pTransport`, both paths deliver the same
//! message (redundant but harmless — existing rust-to-rust tests below only
//! ever consume one delivery per `recv`/`recv_timeout` call).

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use algo_network::gossip_node::UnicastPeer;
use algo_network::handler::{Multiplexer, TaggedMessageHandler, TaggedMessageValidatorHandler};
use algo_network::peer_features::{
    advertise_vote_compression, decode_peer_features, encode_peer_features, stateful_table_size,
    PeerFeatureFlags,
};
use algo_network::topics::{Topic, Topics};
use algo_network::vpack::{StatefulDecoder, StatefulEncoder, VOTE_COMPRESSION_ABORT_BYTE};
use algo_network::write_deadline::{DeadlineIo, WriteDeadline, HTTP_SERVER_WRITE_TIMEOUT};
use algo_network::ws_network::{
    NodeInfo, WANT_TX_GOSSIP_NO, WANT_TX_GOSSIP_UNK, WANT_TX_GOSSIP_YES,
};
use algo_network::ws_peer::{compress_outgoing_vote, decompress_incoming_vote_core};
use algo_network::{
    encode_uvarint, hash_topics, ForwardingPolicy, GossipNode, IdentityDedupHook, IncomingMessage,
    NetworkAdvanceMonitor, Peer, PeerError, PeerOption, RequestTracker, Router, Tag,
    DEFAULT_REQUEST_TIMEOUT, MAX_MESSAGE_QUEUE_DURATION, RESPONSE_HASH_FIELD, SEND_BUFFER_LENGTH,
};
use algo_p2p::{
    build_headers, handshake_inbound, handshake_outbound, handshake_v1_inbound,
    handshake_v1_outbound, libp2p_stream, read_frame, resolve_dht_mode, should_initiate_stream,
    write_frame, DispatchError, IdentityConfig, IdentityTracker, LogLevel, MessageValidationResult,
    P2pBehaviourEvent, P2pHost, P2pHostConfig, PeerMetaHeaders, StreamManager,
    ALGORAND_WS_PROTOCOL_V1, ALGORAND_WS_PROTOCOL_V22, LIBP2P_HTTP_PROTOCOL,
};
use async_trait::async_trait;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use libp2p::futures::{AsyncReadExt, StreamExt as _};
use libp2p::multiaddr::Protocol;
use libp2p::swarm::{ConnectionId, Stream as P2pRawStream, SwarmEvent};
use libp2p::{gossipsub, Multiaddr, PeerId};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio_util::compat::FuturesAsyncReadCompatExt;

use crate::config::P2pConfig;

/// go's own `SupportedProtocolVersions`/`ProtocolVersion` for the
/// `/algorand-ws/*` handshake (`algo_network::handshake::PROTOCOL_VERSION`
/// — kept as a literal here rather than a cross-crate import since
/// `algo-p2p` deliberately has no `algo-network` dependency; see
/// `algo_p2p::wsproto`'s doc comment).
const ALGORAND_WS_SUPPORTED_VERSIONS: &[&str] = &["2.2"];

/// Default stateful vpack vote-compression table size this P2P transport
/// advertises during the `/algorand-ws/2.2.0` handshake, alongside stateless
/// compression.
///
/// Matches go-algorand's `config.Local` `StatefulVoteCompressionTableSize:
/// 2048` default — the *same* hardcoded value `algo_network::ws_network`'s
/// `DEFAULT_VOTE_COMPRESSION_TABLE_SIZE` already uses for the classic
/// WS-gossip transport (issue #817); the table *size* stays hardcoded on
/// both transports. `EnableVoteCompression` (the enable/disable bit) is a
/// real per-node knob as of issue #1239 — see
/// [`P2pTransportConfig::enable_vote_compression`].
///
/// Go: `network/p2pNetwork.go` threads `cfg.EnableVoteCompression` into the
/// P2P transport's per-peer `wsPeer` construction exactly as it does for
/// the classic transport (`network/p2pNetwork.go:1014`'s
/// `enableVoteCompression`/`voteCompressionTableSize` fields on the `wsPeer`
/// literal at `baseWsStreamHandler`) — go's P2P transport reuses the
/// *identical* `wsPeer`/`wsPeerMsgCodec` compression machinery as the
/// classic transport, not a separate implementation (verified by reading
/// `network/p2pNetwork.go`'s `baseWsStreamHandler`, which wraps every
/// libp2p stream in a real `wsPeer{conn: &wsPeerConnP2P{stream: stream},
/// ...}`), which is why this module reuses `algo_network::ws_peer`'s
/// `compress_outgoing_vote`/`decompress_incoming_vote_core` verbatim below
/// rather than reimplementing the vpack state machine.
const DEFAULT_VOTE_COMPRESSION_TABLE_SIZE: u32 = 2048;

/// Mesh passes (issue #2742): go dials its phonebook relays, refreshes the
/// phonebook from the DHT and closes connections that never set up a gossip
/// stream only in `P2PNetwork.meshThreadInner`, run by `baseMesher.meshThread`
/// (`network/mesh.go`) every `meshThreadInterval` (1 min), after the
/// decorrelated-jitter backoff (2 s .. 1 min) when a pass ended without an
/// outgoing peer, at start and on `RequestConnectOutgoing`. A closed
/// connection triggers no dial. See [`algo_p2p::mesh`].
const MESH_THREAD_INTERVAL: Duration = algo_p2p::mesh::MESH_THREAD_INTERVAL;

/// Number of OS worker threads dedicated to [`p2p_critical_runtime`]. Kept
/// small (rather than defaulting to `num_cpus`, like the ambient
/// `#[tokio::main]` runtime does) since this pool exists purely to give the
/// P2P swarm-driving task and its accept-loops their own execution lane —
/// not to maximize throughput. A larger pool would also, on a
/// CPU-constrained CI runner (issue #1580's soak job runs 4 full
/// consensus-participant containers sharing 2-4 vCPUs), simply add more
/// total OS threads contending for the same scarce CPU, working against the
/// isolation this runtime exists to provide.
const P2P_CRITICAL_RUNTIME_WORKER_THREADS: usize = 2;

/// Issue #1580 ("real participation votes never register as `VoteAccepted`
/// by any go-algorand peer over the P2P transport"): dedicated multi-thread
/// tokio runtime whose OS worker threads exclusively drive the libp2p
/// `Swarm` event loop, [`P2pTransport`]'s accept-loops, and — critically —
/// the `host.gossipsub_publish` call inside that event loop that actually
/// puts an agreement vote/proposal/bundle frame on the wire.
///
/// # Why this exists
///
/// Before this fix, every one of those tasks was spawned with a bare
/// `tokio::spawn`, which schedules onto whatever runtime is "current" —
/// in production, the single ambient `#[tokio::main]` runtime
/// (`bin/algod-rust/src/main.rs`) this process *also* uses for the REST API
/// server, block-sync/catchup, the heartbeat service, and the state-proof
/// service. A live multi-node investigation (issue #1580, deep-dive
/// comment) directly measured go-algorand's own local quorum-closing
/// window at ~638µs on a 3-node cluster, and reproduced — with nothing
/// else changed except adding host CPU contention (a concurrent `cargo
/// build --release`) — 264 consecutive rounds of zero vote acceptance that
/// fully recovered within 90s of the build finishing. The per-peer
/// writer-queue-wait and reader-dispatch-latency hypotheses were directly
/// instrumented and refuted (both stayed under ~1ms throughout); the
/// remaining, previously-unconfirmed explanation was that this task's own
/// turn on a shared, small tokio worker pool was being delayed by
/// unrelated same-process work under contention, pushing total
/// cast-to-wire latency past go's sub-millisecond window on individual
/// rounds.
///
/// Giving this task pool its own OS threads, disjoint from the ambient
/// runtime's, removes that specific *same-process* source of scheduling
/// delay: the OS scheduler can now dispatch CPU time to the P2P-critical
/// threads without algod-rust's own REST/catchup/etc. tasks ever being
/// able to fill up the same worker queue ahead of them. It does **not**
/// (and cannot) fix contention from processes *outside* this one, such as
/// a neighboring container on a shared CI runner, or a concurrent build on
/// the same host — that remains a genuine, documented limit; see issue
/// #1580's disposition notes.
///
/// # Why a process-wide `OnceLock`, not a per-[`P2pTransport`] field
///
/// A `tokio::runtime::Runtime` (unlike a bare `Handle`) panics if it is
/// dropped from inside another runtime's async context — exactly what
/// happens if a `P2pTransport` (and so an owned `Runtime` field) is
/// dropped at the end of an `#[tokio::test]` async test function, which
/// this file has dozens of. Production only ever constructs one
/// `P2pTransport` for the lifetime of the process, so a single
/// process-wide runtime that is simply never dropped (mirroring how the
/// ambient `#[tokio::main]` runtime itself is never manually dropped
/// either) sidesteps that hazard entirely while still giving every
/// `P2pTransport` instance — including the several independent ones many
/// of this file's tests construct — the same isolation production gets.
fn p2p_critical_runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(P2P_CRITICAL_RUNTIME_WORKER_THREADS)
            .thread_name("algod-p2p-critical")
            .enable_all()
            .build()
            .expect("failed to build dedicated P2P-critical tokio runtime")
    })
}

/// Bound on the `/algorand-ws` application-level handshake
/// (`handshake_inbound`/`handshake_outbound`/`handshake_v1_inbound`/
/// `handshake_v1_outbound`, `algo_p2p::wsproto`), which otherwise reads off
/// the raw stream with no timeout at all. Issue #1570's live P2P soak
/// investigation found this: after a hard (`SIGKILL`) restart, go-node-1's
/// own log confirmed it opened a `/algorand-ws/2.2.0` stream to the
/// newly-reconnected rust-node-4 (multistream-select succeeded), but
/// rust-node-4 never logged another single P2P event afterward — no
/// handshake failure, no stream install, no redial (this transport's own
/// `SwarmEvent::ConnectionClosed` never fired either, so the raw libp2p
/// connection itself apparently stayed "established" from the Swarm's
/// point of view). A handshake stuck forever mid-read (the peer is slow,
/// or — go-node-1 was already 20+ rounds ahead and mid-soak-traffic at the
/// time — busy) previously left that connection in exactly this
/// unrecoverable "connected but silent forever" state: no stream ever
/// installs (so it can't be torn down by the normal stream-generation
/// cleanup either), and nothing ever calls `disconnect_peer`/
/// `close_connection` on it, so the mesh pass never sees it as needing a
/// redial. Bounding the handshake and
/// disconnecting the peer on timeout (see the `Err`/timeout arms of
/// `handle_inbound_ws_stream`/`handle_outbound_ws_stream`/
/// `handle_inbound_ws_v1_stream`/`handle_outbound_ws_v1_stream`) turns this
/// into an ordinary, redial-eligible disconnect instead.
///
/// 10 s like go v5.1.1's `p2pHandshakeTimeout` (`network/p2pNetwork.go`; it was
/// 30 s here), which bounds the V1 initial byte and the V22 metadata exchange.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Inbound gossip streams one peer may hold per protocol, go v5.1.1
/// `gossipStreamsInboundPerPeer` (`network/p2p/p2p.go`): one stream, plus one more
/// for a peer that opens a new stream before its old one has closed. A
/// handshake that never completes holds its slot for [`HANDSHAKE_TIMEOUT`].
const GOSSIP_STREAMS_INBOUND_PER_PEER: usize = 2;

/// How long a connection dialed for gossip may go without a gossip stream before
/// a mesh pass closes it and another peer takes its place, go v5.1.1
/// `streamSetupTimeout` (`network/p2p/streams.go`).
const STREAM_SETUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Inbound HTTP streams one peer may hold at once, go v5.1.1
/// `httpStreamsInboundPerPeer`: catchup fetches up to `CatchupParallelBlocks`
/// blocks at a time (16 by default), possibly all from one peer, and the same
/// peer may also request a catchpoint file or a transaction sync.
const HTTP_STREAMS_INBOUND_PER_PEER: usize = 32;

/// How long a peer has to deliver the head of its HTTP request on an inbound
/// stream, go v5.1.1 `httpServerReadTimeout` (it matches the websocket
/// network's `httpServerReadHeaderTimeout`).
const HTTP_SERVER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// A per-peer cap on concurrent holders of a resource (inbound HTTP streams).
#[derive(Clone, Default)]
struct PerPeerLimit {
    counts: Arc<Mutex<std::collections::HashMap<PeerId, usize>>>,
}

/// A slot of a [`PerPeerLimit`], given back on drop.
struct PerPeerSlot {
    limit: PerPeerLimit,
    peer: PeerId,
}

impl PerPeerLimit {
    /// Take a slot for `peer` unless it already holds `cap` of them.
    fn acquire(&self, peer: PeerId, cap: usize) -> Option<PerPeerSlot> {
        let mut counts = self.counts.lock().expect("per-peer limit mutex poisoned");
        let n = counts.entry(peer).or_insert(0);
        if *n >= cap {
            return None;
        }
        *n += 1;
        Some(PerPeerSlot {
            limit: self.clone(),
            peer,
        })
    }
}

impl Drop for PerPeerSlot {
    fn drop(&mut self) {
        let mut counts = self
            .limit
            .counts
            .lock()
            .expect("per-peer limit mutex poisoned");
        if let Some(n) = counts.get_mut(&self.peer) {
            *n -= 1;
            if *n == 0 {
                counts.remove(&self.peer);
            }
        }
    }
}

/// One outbound `(tag, payload)` pair queued for a stream peer's writer
/// task, plus the `Instant` it was enqueued at (issue #1220) — the P2P
/// stream's counterpart of `ws_peer.rs`'s `SendMessage::enqueued`, used to
/// bound the writer task's `write_frame` call to the remaining slice of
/// [`MAX_MESSAGE_QUEUE_DURATION`] so a stalled peer (TCP/stream accepts the
/// write but never drains it) cannot pin the writer task open indefinitely.
///
/// The queue holds [`SEND_BUFFER_LENGTH`] messages, as a WS peer's does. Dropping
/// the message releases the last field.
type P2pOutboundMsg = (Tag, Vec<u8>, Instant, Option<OnRelease>);

/// Calls the callback of [`UnicastPeer::respond_with_release`] when the message
/// it belongs to was written or dropped.
struct OnRelease(Arc<dyn Fn() + Send + Sync>);

impl Drop for OnRelease {
    fn drop(&mut self) {
        (self.0)();
    }
}

/// Everything [`P2pTransport`] tracks for one currently-established
/// `/algorand-ws/2.2.0` stream peer: the outgoing frame sender
/// [`P2pTransport::stream_broadcast`] fans agreement traffic out to, and
/// (issue #591) the [`RequestTracker`] that correlates this peer's
/// `TopicMsgResp` replies to our own outstanding `UniEnsBlockReq`
/// catch-up-fetch requests — mirroring `ws_peer.rs`'s per-peer
/// `request_tracker`, since a P2P `/algorand-ws` stream is a
/// request/response-capable channel exactly like a WS peer connection.
struct StreamPeerHandle {
    /// Sends an (unframed, uncompressed) `(tag, payload, enqueued)` triple
    /// to this peer's writer task. Framing (`algo_network::framing::encode_frame`)
    /// and, for `AgreementVote`, vpack compression now happen inside the
    /// writer task itself (issue #925) rather than at the call site, since
    /// vote compression state (the stateful encoder's LRU table) is
    /// per-peer — a single pre-framed/pre-compressed buffer can no longer
    /// be computed once and cloned out to every peer, mirroring
    /// `ws_peer.rs`'s `write_loop`, which frames+compresses per outgoing
    /// message, per peer. `enqueued` (issue #1220) is the timestamp this
    /// message was pushed onto the channel, used by `spawn_ws_peer`'s
    /// writer task to bound the outbound `write_frame` call to the
    /// remaining slice of `MAX_MESSAGE_QUEUE_DURATION`, mirroring
    /// `ws_peer.rs`'s `SendMessage::enqueued`.
    tx: mpsc::Sender<P2pOutboundMsg>,
    /// Correlates outbound unicast requests (see [`P2pTransport::unicast_peers`])
    /// to this peer's `TopicMsgResp` replies.
    request_tracker: Arc<RequestTracker>,
    /// Monotonically increasing id assigned when this handle is installed
    /// into the shared [`StreamManager`] (issue #952's live wiring) — lets a
    /// stream's own cleanup task (see `spawn_ws_peer`) tell whether it is
    /// still the currently-installed handle for its peer before removing
    /// the entry, so a *stale* task (one whose stream was already replaced
    /// by a newer successful dispatch — go's "Replacing old stream"
    /// scenario in `streamHandler`) can't race and evict the newer stream
    /// out from under it. `StreamManager` itself does not compare handle
    /// identity (its `S` is caller-defined), so this is the mechanism this
    /// caller supplies for that guarantee.
    generation: u64,
    /// This stream's negotiated vote-compression feature set (issue #925):
    /// the intersection of both peers' advertised `PeerFeatureFlags`,
    /// computed once from the `/algorand-ws/2.2.0` handshake's peer-meta
    /// headers — mirrors `algo_network::connect`'s
    /// `remote_features.intersection(config.our_features)`. Read-only after
    /// construction; exposed for tests via
    /// [`P2pTransport::stream_peer_vote_compression`]. `cfg(test)`-only:
    /// production code already gets the equivalent visibility from
    /// `spawn_ws_peer`'s own `tracing::debug!` at negotiation time, so this
    /// field would otherwise sit unused in a release build.
    #[cfg(test)]
    negotiated_features: PeerFeatureFlags,
    /// Whether *this* side opened the `/algorand-ws/2.2.0` stream (as
    /// opposed to accepting an inbound one) — i.e. whether
    /// [`should_initiate_stream`] decided this side should dial, mirroring
    /// go's `streamManager.Connected`'s `localPeer > remotePeer` ordering
    /// rule (issue #952). `cfg(test)`-only: proves the live wiring actually
    /// governs *which side* opens the stream (peer-ID order, not raw TCP
    /// dial direction), not just that a stream came up at all — see
    /// `p2p_stream_open_side_follows_peer_id_order_not_dial_direction`.
    #[cfg(test)]
    initiated_locally: bool,
}

/// Registry of currently-established `/algorand-ws/2.2.0` streams, keyed by
/// peer.
///
/// Backed by [`algo_p2p::StreamManager`] (issue #952's live wiring) rather
/// than a bare `HashMap`, so the already-tested dispatch-error/unprotect/
/// replace-on-success semantics that module encodes — see its own doc
/// comment — actually govern these real, live streams: [`spawn_ws_peer`]
/// installs a newly (successfully) handshaken stream via
/// [`StreamManager::set_stream`] (never before a successful handshake,
/// mirroring go's `streamHandler`'s "dispatch first, install only on
/// success"), and the swarm event loop below gates a fresh outbound dial on
/// [`StreamManager::should_skip_dial`]/[`StreamManager::begin_peer_attempt`]/
/// [`StreamManager::end_peer_attempt`] exactly as go's `handleConnected`
/// does.
type StreamPeers = Arc<Mutex<StreamManager<StreamPeerHandle>>>;

/// `write_frame`, bounded by `budget` (issue #1220).
///
/// go's watchdog (`wsPeer.checkSlowWritingPeer`, `network/wsPeer.go:1014`,
/// driven by `checkSlowWritingPeers`, `network/wsNetwork.go:1309`)
/// force-disconnects a peer whose currently in-flight write has blocked past
/// `maxMessageQueueDuration` (25s) — this stream had no equivalent at all
/// (unlike the classic WS-gossip transport's `ws_peer.rs`, whose
/// `process_write_command` at least checked *pre-write* staleness): a peer
/// that keeps this stream's underlying substream open but stops reading
/// could block the writer task's `write_frame` (`write_all`+`flush`)
/// indefinitely. Wrapping the call in `tokio::time::timeout` bounds it
/// without a second timer/task, matching the fix applied to
/// `ws_peer.rs::process_write_command`'s `WriteCommand::Data` arm.
///
/// On a timeout, the caller must treat the peer exactly like any other
/// `write_frame` error (tear the stream down, do not attempt to reuse
/// `write_half`) — a timed-out write can leave a partial length-prefixed
/// frame (or just the 4-byte length header) written but not the rest of the
/// body, and this connection has no framing-resync mechanism.
async fn timed_write_frame<S: libp2p::futures::AsyncWrite + Unpin>(
    stream: &mut S,
    body: &[u8],
    budget: Duration,
) -> Result<(), ()> {
    match tokio::time::timeout(budget, write_frame(stream, body)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(()),
        Err(_elapsed) => Err(()),
    }
}

/// Applies zstd compression to an outgoing `ProposalPayload` (PP) tag
/// payload, returning an already-tag-prefixed frame on success.
///
/// Returns `Ok(None)` when compression does not apply (a different tag, an
/// empty payload, or the peer never negotiated [`PeerFeatureFlags::COMPRESSED_PROPOSAL`])
/// — the caller falls back to a plain, uncompressed frame via
/// [`algo_network::framing::encode_frame`] in that case. Returns `Err` only
/// when `zstd_compress` itself fails, so the caller can log and fall back
/// the same way.
///
/// Mirrors go-algorand's `msgBroadcaster.preparePeerData`
/// (`network/wsNetwork.go`), which zstd-compresses every proposal
/// broadcast unconditionally once the wsnet protocol version is 2.2, and
/// `ws_peer.rs`'s `write_loop`, which applies the identical compression to
/// the classic WS-gossip transport's outgoing PP frames. Factored out (like
/// [`algo_network::ws_peer::compress_outgoing_vote`] is for vote
/// compression) so the exact production logic is directly unit-testable
/// without a live tokio stream — see
/// `p2p_outgoing_proposal_is_zstd_compressed` below.
fn compress_outgoing_proposal(
    tag: Tag,
    payload: &[u8],
    negotiated_features: PeerFeatureFlags,
) -> Result<Option<Vec<u8>>, algo_network::compression::CompressionError> {
    if tag != Tag::ProposalPayload
        || payload.is_empty()
        || !negotiated_features.contains(PeerFeatureFlags::COMPRESSED_PROPOSAL)
    {
        return Ok(None);
    }
    let compressed = algo_network::compression::zstd_compress_msg(payload);
    let mut frame = Vec::with_capacity(2 + compressed.len());
    frame.extend_from_slice(&Tag::ProposalPayload.as_bytes());
    frame.extend_from_slice(&compressed);
    Ok(Some(frame))
}

/// Run the post-handshake read/write loop for one peer's `/algorand-ws`
/// stream: registers a [`StreamPeerHandle`] in `stream_peers` (its sender is
/// what [`P2pTransport::stream_broadcast`] fans agreement traffic out to,
/// and what [`P2pTransport::unicast_peers`] hands to a
/// [`P2pUnicastPeer`] for request/response traffic), dispatches every
/// non-`TopicMsgResp` frame this peer sends into `mux` (the same
/// [`Multiplexer`] gossipsub messages are dispatched to), and — issue #591 —
/// actually writes back a `Respond`-action handler result as a `TopicMsgResp`
/// frame, and routes an incoming `TopicMsgResp` to this peer's own
/// `RequestTracker` instead of `mux` (mirroring `ws_peer.rs`'s read loop's
/// "(c) Request/response correlation" step, which this stream never had
/// before this issue — every P2P catch-up fetch attempt failed with
/// `NoPeersAvailable` because `mux.handle`'s `Respond` result was silently
/// dropped and no `TopicMsgResp` was ever written back).
fn spawn_ws_peer(
    peer_id: PeerId,
    stream: P2pRawStream,
    mux: Arc<Multiplexer>,
    stream_manager: StreamPeers,
    stream_generation: Arc<AtomicU64>,
    negotiated_features: PeerFeatureFlags,
    initiated_locally: bool,
) {
    #[cfg(not(test))]
    let _ = initiated_locally;
    let (tx, mut rx) = mpsc::channel::<P2pOutboundMsg>(SEND_BUFFER_LENGTH);
    let request_tracker = Arc::new(RequestTracker::new());
    // A clone of `tx` outlives the map insertion below so the reader half
    // (see the `Respond` handling further down, and the VP-abort send on a
    // stateful vpack decode failure) can still queue a message onto this
    // same peer's writer task.
    let reply_tx = tx.clone();
    // This handshake has already succeeded by the time `spawn_ws_peer` is
    // called (both `handle_inbound_ws_stream`/`handle_outbound_ws_stream`
    // only call it on `Ok(meta)`) — installing the handle here via
    // `StreamManager::set_stream` is therefore exactly go's `streamHandler`
    // "install only after a successful dispatch" rule, and any stream this
    // one displaces is a real "Replacing old stream" event (go:
    // `streamHandler`'s `if oldStream != nil { ... oldStream.Close() }`).
    // Dropping the displaced handle's `tx` below closes its writer loop
    // (`rx.recv()` returns `None`), which in turn ends its `tokio::select!`
    // and lets its own cleanup below run and no-op (its `generation` no
    // longer matches what's installed — see the cleanup comment below).
    let generation = stream_generation.fetch_add(1, AtomicOrdering::Relaxed);
    let mut guard = stream_manager.lock().expect("stream_peers mutex poisoned");
    let displaced = guard.set_stream(
        peer_id,
        StreamPeerHandle {
            tx,
            request_tracker: Arc::clone(&request_tracker),
            generation,
            #[cfg(test)]
            negotiated_features,
            #[cfg(test)]
            initiated_locally,
        },
    );
    // Go: `handleConnected`/`streamHandler` both call `endPeerAttempt` via
    // `defer` right after `dispatch` returns — a successful dispatch (this
    // function is only reached on one, see the doc comment above) still
    // ends the in-flight attempt that started it, but only *after*
    // `set_stream` above, so `end_peer_attempt`'s own `has_stream` check
    // observes the just-installed stream and correctly reports "do not
    // unprotect" (`ending_attempt_does_not_unprotect_while_stream_installed`
    // in `algo_p2p::streams`'s own tests pin this ordering).
    let should_unprotect = guard.end_peer_attempt(peer_id);
    drop(guard);
    drop(displaced);
    if should_unprotect {
        // `end_peer_attempt` has unprotected the peer (go
        // `ConnManager().Unprotect`, issue #2739).
        tracing::trace!(%peer_id, "P2P algorand-ws stream attempt settled with no in-flight/live stream remaining");
    }

    let stream_manager_for_routing = Arc::clone(&stream_manager);
    let respond_to: Arc<dyn UnicastPeer> = Arc::new(P2pUnicastPeer {
        routing: peer_id.to_bytes(),
        peer_id_str: peer_id.to_string(),
        tx: reply_tx.clone(),
        request_tracker: Arc::clone(&request_tracker),
        request_timeout: DEFAULT_REQUEST_TIMEOUT,
    });
    tokio::spawn(async move {
        let (mut read_half, mut write_half) = stream.split();
        let remote_addr = peer_id.to_string();

        // Vote-compression negotiation (issue #925): reuses
        // `algo_network::ws_peer`'s exact stateless/stateful vpack state
        // machine (see `DEFAULT_VOTE_COMPRESSION_TABLE_SIZE`'s doc comment
        // for why this stream reuses rather than reimplements it) — a
        // stateful tier is enabled only when both sides' advertised
        // feature bits intersected to a shared table-size tier, mirroring
        // go's `wsPeerMsgCodec.statefulVoteEnabled`. Shared between the
        // reader and writer tasks below so either side's decode/encode
        // failure (or a received abort) disables both directions for the
        // rest of this stream's lifetime.
        let vote_table_size = stateful_table_size(negotiated_features);
        let stateful_vote_enabled = Arc::new(AtomicBool::new(vote_table_size > 0));
        tracing::debug!(
            peer = %remote_addr,
            features = ?negotiated_features,
            stateless_vote_compression =
                negotiated_features.contains(PeerFeatureFlags::COMPRESSED_VOTE_VPACK),
            stateful_vote_table_size = vote_table_size,
            "P2P algorand-ws stream: vpack vote compression negotiated"
        );

        let writer = async {
            // vpack stateful encoder state, owned exclusively by this task
            // — mirrors `ws_peer.rs`'s `write_loop`.
            let mut stateful_encoder: Option<StatefulEncoder> = None;
            while let Some((tag, payload, enqueued, _on_release)) = rx.recv().await {
                // Optionally vpack-compress AV (AgreementVote) tag
                // payloads. Mirrors go-algorand's `wsPeerMsgCodec.compress()`
                // via the exact same shared core `ws_peer.rs` uses for the
                // classic transport.
                let vote_compressed = if tag == Tag::AgreementVote
                    && negotiated_features.contains(PeerFeatureFlags::COMPRESSED_VOTE_VPACK)
                    && !payload.is_empty()
                {
                    let (frame, need_abort) = compress_outgoing_vote(
                        &payload,
                        vote_table_size,
                        &stateful_vote_enabled,
                        &mut stateful_encoder,
                        &remote_addr,
                    );
                    if need_abort {
                        match algo_network::framing::encode_frame(
                            &Tag::VotePacked,
                            &[VOTE_COMPRESSION_ABORT_BYTE],
                        ) {
                            Ok(abort_frame) => {
                                // Not itself subject to queueing (generated
                                // synchronously here), so it gets the full
                                // budget — same reasoning as `ws_peer.rs`'s
                                // `send_vp_abort`, which is likewise
                                // unbounded on the classic transport (a
                                // vote-compression abort is rare control
                                // traffic, not a queued message).
                                if timed_write_frame(
                                    &mut write_half,
                                    &abort_frame,
                                    MAX_MESSAGE_QUEUE_DURATION,
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                            }
                            Err(e) => tracing::warn!(
                                %peer_id,
                                error = %e,
                                "P2P algorand-ws stream: failed to encode VP abort frame"
                            ),
                        }
                    }
                    frame
                } else {
                    None
                };

                // Optionally zstd-compress PP (ProposalPayload) tag
                // payloads — mirrors `ws_peer.rs`'s `write_loop` (issue
                // #478's fix for the classic transport) and go-algorand's
                // `msgBroadcaster.preparePeerData` (`network/wsNetwork.go`),
                // which compresses every proposal unconditionally once the
                // wsnet protocol version is 2.2. This stream's read side
                // already decompresses incoming zstd-compressed PP payloads
                // (see this file's read loop below), but until now nothing
                // compressed *outgoing* PP payloads before writing them —
                // found live while investigating issue #1580: a real
                // go-algorand peer logs `"peer %s supported zstd but sent
                // non-compressed data"` for every single proposal this
                // stream sends, and the resulting oversized, uncompressed
                // frames share this same per-peer write queue/task with
                // time-critical agreement votes, so a large uncompressed
                // proposal write can delay a vote queued right behind it.
                let proposal_compressed = match compress_outgoing_proposal(
                    tag,
                    &payload,
                    negotiated_features,
                ) {
                    Ok(frame) => frame,
                    Err(e) => {
                        tracing::warn!(
                            %peer_id,
                            error = %e,
                            "P2P algorand-ws stream: PP compression failed, sending uncompressed"
                        );
                        None
                    }
                };

                let frame = if let Some(frame) = vote_compressed {
                    frame
                } else if let Some(frame) = proposal_compressed {
                    frame
                } else {
                    match algo_network::framing::encode_frame(&tag, &payload) {
                        Ok(f) => f,
                        Err(e) => {
                            tracing::warn!(
                                %peer_id,
                                %tag,
                                error = %e,
                                "P2P algorand-ws stream: dropping oversized outbound message"
                            );
                            continue;
                        }
                    }
                };

                // Bound the write to the remaining slice of this message's
                // MAX_MESSAGE_QUEUE_DURATION budget (issue #1220) — mirrors
                // `ws_peer.rs`'s `process_write_command` fix for the classic
                // WS-gossip transport: this stream is raw `AsyncWrite`
                // (`write_frame` does `write_all`+`flush`), so a peer that
                // stops reading can otherwise block this task's underlying
                // `.await` indefinitely, just like an unguarded
                // `sink.send()` could on the tungstenite path.
                let remaining_budget =
                    MAX_MESSAGE_QUEUE_DURATION.saturating_sub(enqueued.elapsed());
                if timed_write_frame(&mut write_half, &frame, remaining_budget)
                    .await
                    .is_err()
                {
                    break;
                }
            }
        };
        let reader = async {
            // vpack decompression state, owned exclusively by this task —
            // mirrors `ws_peer.rs`'s `read_loop`.
            let mut stateful_decoder: Option<StatefulDecoder> = None;
            loop {
                let body = match read_frame(&mut read_half).await {
                    Ok(b) => b,
                    Err(_) => break,
                };
                if let Ok((mut tag, raw_payload)) = algo_network::framing::decode_frame(&body) {
                    // Request/response correlation (issue #591): a
                    // `TopicMsgResp` reply to one of *our* outbound unicast
                    // requests (see [`P2pUnicastPeer::request`]) is routed to
                    // this peer's `RequestTracker`, not dispatched into
                    // `mux` — mirrors `ws_peer.rs`'s read loop step "(c)
                    // Request/response correlation".
                    if tag == Tag::TopicMsgResp {
                        if let Err(e) = request_tracker.handle_response(raw_payload).await {
                            tracing::debug!(
                                %peer_id,
                                error = %e,
                                "P2P algorand-ws stream: failed to handle TopicMsgResp"
                            );
                        }
                        continue;
                    }

                    // vpack vote (de)compression (issue #925): AV
                    // (stateless) and VP (stateful) frames both go through
                    // the shared core, which also re-tags a decoded VP
                    // frame to AV in place. Mirrors go-algorand's
                    // `wsPeerMsgCodec.decompress()`.
                    let vpack_result = if tag == Tag::AgreementVote || tag == Tag::VotePacked {
                        let (result, need_abort) = decompress_incoming_vote_core(
                            &mut tag,
                            raw_payload.to_vec(),
                            negotiated_features,
                            vote_table_size,
                            &mut stateful_decoder,
                            &stateful_vote_enabled,
                            &remote_addr,
                        );
                        if need_abort {
                            let _ = reply_tx.try_send((
                                Tag::VotePacked,
                                vec![VOTE_COMPRESSION_ABORT_BYTE],
                                Instant::now(),
                                None,
                            ));
                        }
                        match result {
                            Some(p) => p,
                            None => continue,
                        }
                    } else {
                        raw_payload.to_vec()
                    };

                    // Decompress PP (proposal) payloads that carry the zstd
                    // frame magic — go-algorand compresses *every* proposal
                    // broadcast unconditionally once the wsnet protocol
                    // version is 2.2 (`network/wsNetwork.go`:
                    // "Compress proposals -- all proposals are compressed
                    // as of wsnet 2.2", in `msgBroadcaster.preparePeerData`,
                    // which runs before any per-peer feature negotiation),
                    // and this stream is negotiated at exactly that version
                    // (`ALGORAND_WS_SUPPORTED_VERSIONS = ["2.2"]` above).
                    // Without this, every proposal a real go-algorand peer
                    // sends over `/algorand-ws/2.2.0` arrives as raw zstd
                    // bytes, fails `algo_agreement::demux`'s msgpack decode,
                    // and the node can never validate/vote on a peer's
                    // proposal — issue #478 fixed the identical gap for the
                    // WS-gossip transport's `ws_peer.rs` read loop; this
                    // stream (added by #560/#590) never got the same fix,
                    // found live while proving out issue #589's
                    // stake-holding P2P consensus participant.
                    let payload = if tag == Tag::ProposalPayload
                        && algo_network::compression::is_zstd_compressed(&vpack_result)
                    {
                        match algo_network::compression::zstd_decompress(
                            &vpack_result,
                            algo_network::compression::MAX_DECOMPRESSED_MESSAGE_SIZE,
                        ) {
                            Ok(decompressed) => decompressed,
                            Err(e) => {
                                tracing::warn!(
                                    %peer_id,
                                    error = %e,
                                    "P2P algorand-ws stream: PP decompression failed"
                                );
                                continue;
                            }
                        }
                    } else {
                        vpack_result
                    };
                    // The response-hash correlation (below) is computed over
                    // the exact bytes the requester hashed on their side —
                    // the raw, pre-dispatch request payload — so capture it
                    // before `msg` (and thus `payload`) is moved into
                    // `mux.handle`.
                    let request_payload_for_hash = payload.clone();
                    let payload_len_for_trace = payload.len();
                    let msg = IncomingMessage::new(
                        tag,
                        payload,
                        peer_id.to_string(),
                        crate::timefmt::now_unix_nanos(),
                    )
                    .with_routing_addr(
                        stream_manager_for_routing
                            .lock()
                            .expect("stream_peers mutex poisoned")
                            .routing_addr(&peer_id),
                    )
                    .with_respond_to(respond_to.clone());
                    // Issue #1987 diagnostics: what arrived on the stream and what
                    // the handler did with it (agreement traffic only; votes/
                    // proposals/bundles are a handful of messages per round).
                    let trace_agreement = matches!(
                        tag,
                        Tag::AgreementVote | Tag::ProposalPayload | Tag::VoteBundle
                    );
                    let out = mux.handle(msg).await;
                    if trace_agreement {
                        tracing::debug!(
                            %peer_id,
                            %tag,
                            bytes = payload_len_for_trace,
                            action = ?out.action,
                            "P2P algorand-ws stream: inbound agreement message dispatched"
                        );
                    }

                    // Issue #591: a handler that answers with
                    // `ForwardingPolicy::Respond` (a block request is
                    // answered through `respond_to` instead)
                    // previously had its result silently
                    // dropped — this stream never wrote a `TopicMsgResp`
                    // back, so a P2P peer's catch-up fetch against this node
                    // always timed out. Mirrors `ws_peer.rs`'s read loop's
                    // `ForwardingPolicy::Respond` arm: hash the *request*
                    // payload, append it as the `RequestHash` topic, and
                    // send the result back as a `TopicMsgResp` frame over
                    // this same peer's stream.
                    if out.action == ForwardingPolicy::Respond {
                        let request_hash = hash_topics(&request_payload_for_hash);
                        let topics = out.topics.unwrap_or_else(Topics::new);
                        if let Err(error) = respond_to.respond(request_hash, topics).await {
                            tracing::debug!(%peer_id, %error, "P2P response dropped");
                        }
                    }
                }
            }
        };
        tokio::select! {
            _ = writer => {}
            _ = reader => {}
        }
        // Only remove the entry if it is still *this* task's own handle —
        // go's `Disconnected` always removes unconditionally because it
        // holds `streamsLock` around both the removal and
        // `streamHandler`'s replacement swap, so the two can never race.
        // This port instead lets a replacement install (`set_stream` above)
        // happen concurrently with an old stream's teardown, so a stale
        // task finishing late must check its `generation` before removing —
        // otherwise it could evict a *newer*, healthy stream that replaced
        // it in the meantime (see `StreamPeerHandle::generation`'s doc
        // comment).
        let mut guard = stream_manager.lock().expect("stream_peers mutex poisoned");
        if guard.get(&peer_id).map(|h| h.generation) == Some(generation) {
            guard.remove_stream(&peer_id);
        }
    });
}

/// Complete the accepted-substream side of the `/algorand-ws/2.2.0`
/// handshake and, on success, start this peer's read/write loop.
///
/// Issue #1570 (go-interop handshake deadlock, found via this issue's live
/// Tier-2 soak against a real go-algorand node): which handshake function
/// this calls — [`handshake_inbound`] (read first) or [`handshake_outbound`]
/// (write first) — is picked from `we_dialed_connection`, **not** simply
/// "inbound" because the caller accepted this substream. Go's own
/// `wsStreamHandlerV22`/`wsStreamHandlerV1` decide read-first-vs-write-first
/// purely from `stream.Conn().Stat().Direction` (did *this* side physically
/// dial the raw connection), completely independent of
/// [`should_initiate_stream`]'s peer-ID-ordering decision about which side
/// opens the `/algorand-ws` *substream* (`network/p2p/streams.go`'s
/// `Connected`'s `localPeer > remotePeer` gate vs `streamHandler`'s/
/// `handleConnected`'s `incoming := ... DirInbound` — two genuinely
/// independent checks in go, using different inputs). Those two decisions
/// coincide whenever the substream opener is also the physical dialer — the
/// common case, and the only one this file's own rust-vs-rust tests
/// exercise (`p2p_stream_open_side_follows_peer_id_order_not_dial_direction`
/// proves peer-ID ordering alone is *sufficient* for two rust nodes to
/// agree with each other, since both sides use the same rule) — but they
/// diverge whenever a peer's `PeerId` happens to be numerically lower than
/// ours despite *not* having dialed us: that peer opens the substream (per
/// peer-ID order) while go computes its handshake role from *its own*
/// physical dial direction, which is unrelated. Before this fix, this
/// function always called `handshake_inbound` for an accepted substream
/// (matching only the "coincide" case) — against a real go-algorand peer in
/// the divergent case, both sides ended up trying to read first: a
/// permanent handshake deadlock (the connection stays "established"
/// forever with no stream ever installing), live-reproduced in this
/// issue's Tier-2 soak.
#[allow(clippy::too_many_arguments)]
async fn handle_inbound_ws_stream(
    peer_id: PeerId,
    mut stream: P2pRawStream,
    our_headers: PeerMetaHeaders,
    our_features: PeerFeatureFlags,
    mux: Arc<Multiplexer>,
    stream_manager: StreamPeers,
    stream_generation: Arc<AtomicU64>,
    cmd_tx: mpsc::UnboundedSender<P2pCommand>,
    we_dialed_connection: bool,
) {
    // Issue #1570: bounded by `HANDSHAKE_TIMEOUT` (see its doc comment) —
    // a handshake that never completes previously left this connection
    // "established but silent forever", invisible to both the redial sweep
    // and `connected_peer_count()`.
    let handshake_result = if we_dialed_connection {
        tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            handshake_outbound(&mut stream, &our_headers, ALGORAND_WS_SUPPORTED_VERSIONS),
        )
        .await
    } else {
        tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            handshake_inbound(&mut stream, &our_headers, ALGORAND_WS_SUPPORTED_VERSIONS),
        )
        .await
    };
    match handshake_result {
        Ok(Ok(meta)) => {
            let negotiated =
                decode_peer_features(&meta.version, &meta.features).intersection(our_features);
            spawn_ws_peer(
                peer_id,
                stream,
                mux,
                stream_manager,
                stream_generation,
                negotiated,
                false,
            )
        }
        Ok(Err(e)) => {
            // A failed dispatch still ends the in-flight attempt
            // `begin_peer_attempt` (called by this handler's caller, the
            // accept-loop) started — go's `streamHandler` does the same via
            // `defer n.endPeerAttempt(remotePeer)`, unconditionally on
            // dispatch success *or* failure. Never installs a stream here
            // (mirrors go's "dispatch first, install only on success" — see
            // `spawn_ws_peer`'s doc comment), so an existing healthy stream
            // for this peer, if any, survives untouched.
            stream_manager
                .lock()
                .expect("stream_peers mutex poisoned")
                .end_peer_attempt(peer_id);
            // Go: `wsStreamHandlerV22`'s handshake failures are all
            // `logging.Warn`-level `p2p.StreamHandlerLoggedError`s (see
            // `p2pNetwork.go`'s `wsStreamHandlerV22`) — an inbound
            // handshake failure is routine (a peer speaking an
            // incompatible version, or dropping mid-handshake), not a
            // node-local bug, so it is logged at `Warn` via
            // `DispatchError`'s explicit-level constructor rather than the
            // `Error` level a bare error would default to (see
            // `algo_p2p::streams::DispatchError::log_level`'s doc comment).
            let dispatch_err =
                DispatchError::with_level(format!("inbound handshake failed: {e}"), LogLevel::Warn);
            log_dispatch_error(&peer_id, &dispatch_err);
        }
        Err(_elapsed) => {
            stream_manager
                .lock()
                .expect("stream_peers mutex poisoned")
                .end_peer_attempt(peer_id);
            let dispatch_err = DispatchError::with_level(
                format!("inbound handshake timed out after {HANDSHAKE_TIMEOUT:?}"),
                LogLevel::Warn,
            );
            log_dispatch_error(&peer_id, &dispatch_err);
            // Issue #1570: the raw libp2p connection otherwise stays
            // "established" forever with no stream ever installing on it —
            // tear it down so `SwarmEvent::ConnectionClosed` fires and this
            // peer becomes redial-eligible again.
            let _ = cmd_tx.send(P2pCommand::DisconnectPeer(peer_id));
        }
    }
}

/// Complete the self-opened-substream side of the `/algorand-ws/2.2.0`
/// handshake and, on success, start this peer's read/write loop. See
/// [`handle_inbound_ws_stream`]'s doc comment (issue #1570) for why
/// `we_dialed_connection` — not "this side opened the substream" — is what
/// picks [`handshake_outbound`] (write first) vs [`handshake_inbound`]
/// (read first).
#[allow(clippy::too_many_arguments)]
async fn handle_outbound_ws_stream(
    peer_id: PeerId,
    mut stream: P2pRawStream,
    our_headers: PeerMetaHeaders,
    our_features: PeerFeatureFlags,
    mux: Arc<Multiplexer>,
    stream_manager: StreamPeers,
    stream_generation: Arc<AtomicU64>,
    cmd_tx: mpsc::UnboundedSender<P2pCommand>,
    we_dialed_connection: bool,
) {
    // Issue #1570: see `handle_inbound_ws_stream`'s matching comment and
    // `HANDSHAKE_TIMEOUT`'s doc comment.
    let handshake_result = if we_dialed_connection {
        tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            handshake_outbound(&mut stream, &our_headers, ALGORAND_WS_SUPPORTED_VERSIONS),
        )
        .await
    } else {
        tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            handshake_inbound(&mut stream, &our_headers, ALGORAND_WS_SUPPORTED_VERSIONS),
        )
        .await
    };
    match handshake_result {
        Ok(Ok(meta)) => {
            let negotiated =
                decode_peer_features(&meta.version, &meta.features).intersection(our_features);
            spawn_ws_peer(
                peer_id,
                stream,
                mux,
                stream_manager,
                stream_generation,
                negotiated,
                true,
            )
        }
        Ok(Err(e)) => {
            // See `handle_inbound_ws_stream`'s matching comment: ends the
            // in-flight attempt `begin_peer_attempt` (called by this
            // handler's caller, the swarm event loop's outbound-dial arm)
            // started, without installing a stream.
            stream_manager
                .lock()
                .expect("stream_peers mutex poisoned")
                .end_peer_attempt(peer_id);
            let dispatch_err = DispatchError::with_level(
                format!("outbound handshake failed: {e}"),
                LogLevel::Warn,
            );
            log_dispatch_error(&peer_id, &dispatch_err);
        }
        Err(_elapsed) => {
            stream_manager
                .lock()
                .expect("stream_peers mutex poisoned")
                .end_peer_attempt(peer_id);
            let dispatch_err = DispatchError::with_level(
                format!("outbound handshake timed out after {HANDSHAKE_TIMEOUT:?}"),
                LogLevel::Warn,
            );
            log_dispatch_error(&peer_id, &dispatch_err);
            let _ = cmd_tx.send(P2pCommand::DisconnectPeer(peer_id));
        }
    }
}

/// Complete the inbound (listener) side of the legacy `/algorand-ws/1.0.0`
/// handshake (go: the `incoming` branch of `wsStreamHandlerV1`) and, on
/// success, start this peer's read/write loop exactly as
/// [`handle_inbound_ws_stream`] does for V22 — just with zero negotiated
/// features, since V1 never exchanges a peer-meta-headers/feature
/// advertisement at all (issue #1443).
async fn handle_inbound_ws_v1_stream(
    peer_id: PeerId,
    mut stream: P2pRawStream,
    mux: Arc<Multiplexer>,
    stream_manager: StreamPeers,
    stream_generation: Arc<AtomicU64>,
    cmd_tx: mpsc::UnboundedSender<P2pCommand>,
    we_dialed_connection: bool,
) {
    // Issue #1570: see `handle_inbound_ws_stream`'s matching comment and
    // `HANDSHAKE_TIMEOUT`'s doc comment.
    let handshake_result = if we_dialed_connection {
        tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake_v1_outbound(&mut stream)).await
    } else {
        tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake_v1_inbound(&mut stream)).await
    };
    match handshake_result {
        Ok(Ok(())) => spawn_ws_peer(
            peer_id,
            stream,
            mux,
            stream_manager,
            stream_generation,
            PeerFeatureFlags::empty(),
            false,
        ),
        Ok(Err(e)) => {
            // See `handle_inbound_ws_stream`'s matching comment: ends the
            // in-flight attempt the accept-loop caller started, without
            // installing a stream.
            stream_manager
                .lock()
                .expect("stream_peers mutex poisoned")
                .end_peer_attempt(peer_id);
            let dispatch_err = DispatchError::with_level(
                format!("inbound V1 handshake failed: {e}"),
                LogLevel::Warn,
            );
            log_dispatch_error(&peer_id, &dispatch_err);
        }
        Err(_elapsed) => {
            stream_manager
                .lock()
                .expect("stream_peers mutex poisoned")
                .end_peer_attempt(peer_id);
            let dispatch_err = DispatchError::with_level(
                format!("inbound V1 handshake timed out after {HANDSHAKE_TIMEOUT:?}"),
                LogLevel::Warn,
            );
            log_dispatch_error(&peer_id, &dispatch_err);
            let _ = cmd_tx.send(P2pCommand::DisconnectPeer(peer_id));
        }
    }
}

/// Complete the outbound (dialer) side of the legacy `/algorand-ws/1.0.0`
/// handshake (go: the `!incoming` branch of `wsStreamHandlerV1`) and, on
/// success, start this peer's read/write loop — the V1 counterpart of
/// [`handle_outbound_ws_stream`] (issue #1443).
async fn handle_outbound_ws_v1_stream(
    peer_id: PeerId,
    mut stream: P2pRawStream,
    mux: Arc<Multiplexer>,
    stream_manager: StreamPeers,
    stream_generation: Arc<AtomicU64>,
    cmd_tx: mpsc::UnboundedSender<P2pCommand>,
    we_dialed_connection: bool,
) {
    // Issue #1570: see `handle_inbound_ws_stream`'s matching comment and
    // `HANDSHAKE_TIMEOUT`'s doc comment.
    let handshake_result = if we_dialed_connection {
        tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake_v1_outbound(&mut stream)).await
    } else {
        tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake_v1_inbound(&mut stream)).await
    };
    match handshake_result {
        Ok(Ok(())) => spawn_ws_peer(
            peer_id,
            stream,
            mux,
            stream_manager,
            stream_generation,
            PeerFeatureFlags::empty(),
            true,
        ),
        Ok(Err(e)) => {
            stream_manager
                .lock()
                .expect("stream_peers mutex poisoned")
                .end_peer_attempt(peer_id);
            let dispatch_err = DispatchError::with_level(
                format!("outbound V1 handshake failed: {e}"),
                LogLevel::Warn,
            );
            log_dispatch_error(&peer_id, &dispatch_err);
        }
        Err(_elapsed) => {
            stream_manager
                .lock()
                .expect("stream_peers mutex poisoned")
                .end_peer_attempt(peer_id);
            let dispatch_err = DispatchError::with_level(
                format!("outbound V1 handshake timed out after {HANDSHAKE_TIMEOUT:?}"),
                LogLevel::Warn,
            );
            log_dispatch_error(&peer_id, &dispatch_err);
            let _ = cmd_tx.send(P2pCommand::DisconnectPeer(peer_id));
        }
    }
}

/// Open this side's `/algorand-ws` stream to `peer_id`, negotiating down to
/// the legacy V1 protocol when the peer doesn't support V22 (issue #1443).
///
/// Mirrors go's `streamManager.Connected` calling `n.host.NewStream(n.ctx,
/// remotePeer, protos...)` with an *ordered* protocol list (V22 first, V1
/// last) and letting libp2p's own multistream-select pick the
/// highest-priority protocol the remote peer actually has a handler
/// registered for (`network/p2p/streams.go`). `libp2p_stream::Control::
/// open_stream` (the rust-libp2p crate this transport is built on) only
/// takes a single protocol ID per call — unlike go's client, it has no
/// built-in multi-protocol negotiation — so this function reproduces the
/// same *outcome* one dial attempt at a time instead: try V22 first (unless
/// `disable_v22_protocol` — go's test-only `disableV22Protocol` equivalent,
/// issue #1443's `TestP2PMetainfoV1vsV22` parity case), and on exactly an
/// [`libp2p_stream::OpenStreamError::UnsupportedProtocol`] (the remote
/// genuinely never registered a V22 acceptor — as opposed to a transient
/// I/O error, which is not retried) fall back to V1 over the same
/// already-established connection.
#[allow(clippy::too_many_arguments)]
async fn dial_ws_stream(
    peer_id: PeerId,
    mut control: libp2p_stream::Control,
    disable_v22_protocol: bool,
    headers: PeerMetaHeaders,
    our_features: PeerFeatureFlags,
    mux: Arc<Multiplexer>,
    sp: StreamPeers,
    gen_counter: Arc<AtomicU64>,
    cmd_tx: mpsc::UnboundedSender<P2pCommand>,
    we_dialed_connection: bool,
) {
    if !disable_v22_protocol {
        match control.open_stream(peer_id, ALGORAND_WS_PROTOCOL_V22).await {
            Ok(stream) => {
                handle_outbound_ws_stream(
                    peer_id,
                    stream,
                    headers,
                    our_features,
                    mux,
                    sp,
                    gen_counter,
                    cmd_tx,
                    we_dialed_connection,
                )
                .await;
                return;
            }
            Err(libp2p_stream::OpenStreamError::UnsupportedProtocol(_)) => {
                tracing::debug!(
                    %peer_id,
                    "P2P: peer does not support algorand-ws V22, falling back to legacy V1"
                );
                // fall through to the V1 attempt below
            }
            Err(e) => {
                sp.lock()
                    .expect("stream_peers mutex poisoned")
                    .end_peer_attempt(peer_id);
                tracing::debug!(
                    %peer_id, error = %e,
                    "failed to open P2P algorand-ws stream"
                );
                return;
            }
        }
    }

    match control.open_stream(peer_id, ALGORAND_WS_PROTOCOL_V1).await {
        Ok(stream) => {
            handle_outbound_ws_v1_stream(
                peer_id,
                stream,
                mux,
                sp,
                gen_counter,
                cmd_tx,
                we_dialed_connection,
            )
            .await;
        }
        Err(e) => {
            sp.lock()
                .expect("stream_peers mutex poisoned")
                .end_peer_attempt(peer_id);
            tracing::debug!(
                %peer_id, error = %e,
                "failed to open P2P legacy algorand-ws V1 stream"
            );
        }
    }
}

/// Log a [`DispatchError`] at the severity it carries — the live-wiring
/// counterpart of go's `streamManager.logDispatchError` (issue #952):
/// `streams.rs`'s `DispatchError`/`LogLevel` types are ported and
/// unit-tested there, but nothing previously called `log_level()` from a
/// real code path. `tracing`'s macros can't take a runtime-selected level
/// directly, hence the explicit match.
fn log_dispatch_error(peer_id: &PeerId, err: &DispatchError) {
    match err.log_level() {
        LogLevel::Debug => {
            tracing::debug!(%peer_id, error = %err, "P2P algorand-ws stream dispatch")
        }
        LogLevel::Info => tracing::info!(%peer_id, error = %err, "P2P algorand-ws stream dispatch"),
        LogLevel::Warn => tracing::warn!(%peer_id, error = %err, "P2P algorand-ws stream dispatch"),
        LogLevel::Error => {
            tracing::error!(%peer_id, error = %err, "P2P algorand-ws stream dispatch")
        }
    }
}

/// Map an `algo-network` protocol [`Tag`] to the gossipsub topic name it
/// publishes/subscribes on, via `algo_p2p::pubsub`'s tag-code convention
/// (see that module's doc comment). Returns `None` for a tag this crate
/// does not carry over P2P (only TX/AV/PP/VB have a defined topic).
fn tag_to_topic(tag: Tag) -> Option<&'static str> {
    algo_p2p::topic_name_for_tag_code(tag.as_str())
}

/// Reverse of [`tag_to_topic`]: recover the `Tag` a received gossipsub
/// message's topic name corresponds to.
fn topic_to_tag(topic: &str) -> Option<Tag> {
    match topic {
        t if t == algo_p2p::TX_TOPIC => Some(Tag::Transaction),
        t if t == algo_p2p::AGREEMENT_VOTE_TOPIC => Some(Tag::AgreementVote),
        t if t == algo_p2p::PROPOSAL_PAYLOAD_TOPIC => Some(Tag::ProposalPayload),
        t if t == algo_p2p::VOTE_BUNDLE_TOPIC => Some(Tag::VoteBundle),
        _ => None,
    }
}

/// A lightweight [`Peer`] implementation wrapping a libp2p [`PeerId`]'s
/// string form. P2P peers are identified purely by `PeerId` (there is no
/// per-peer measured latency or IP routing address surfaced at this layer
/// yet), so [`Peer::get_connection_latency`] and [`Peer::routing_addr`]
/// return the same "unknown" defaults [`GossipNode`]'s doc comment allows.
struct P2pPeerRef {
    peer_id: String,
    routing: Vec<u8>,
}

impl Peer for P2pPeerRef {
    fn get_address(&self) -> &str {
        &self.peer_id
    }

    fn get_connection_latency(&self) -> Duration {
        Duration::ZERO
    }

    fn routing_addr(&self) -> &[u8] {
        &self.routing
    }
}

/// The routing address of the IP a connection to `addr` is made from (go
/// v5.1.1 `gsPeer.RoutingAddr`: `manet.ToIP` of the connection's remote
/// multiaddr, then `routingAddr`); `None` when the multiaddr has no IP part
/// (a DNS name), in which case the peer ID is used.
fn routing_addr_of_multiaddr(addr: &Multiaddr) -> Option<Vec<u8>> {
    addr.iter().find_map(|p| match p {
        libp2p::multiaddr::Protocol::Ip4(ip) => {
            Some(algo_network::routing_addr_for_ip(std::net::IpAddr::V4(ip)))
        }
        libp2p::multiaddr::Protocol::Ip6(ip) => {
            Some(algo_network::routing_addr_for_ip(std::net::IpAddr::V6(ip)))
        }
        _ => None,
    })
}

/// A [`UnicastPeer`] backed by one peer's `/algorand-ws/2.2.0` stream
/// (issue #591): request/response traffic (currently `UniEnsBlockReq`
/// catch-up block fetches) is sent as a normal tag+payload frame over the
/// same stream AV/PP/VB traffic already uses, correlated to its
/// `TopicMsgResp` reply via `request_tracker` — the same mechanism
/// `ws_peer.rs`'s `UnicastPeerRef` uses for the WS-gossip transport,
/// re-implemented here because the P2P stream's framing/dispatch lives in
/// this module (`algo-p2p` deliberately has no `algo-network` dependency —
/// see `algo_p2p::wsproto`'s doc comment).
struct P2pUnicastPeer {
    /// The routing address of the peer's connection, see
    /// [`routing_addr_of_multiaddr`].
    routing: Vec<u8>,
    /// `PeerId`'s string form, cached at construction since
    /// [`Peer::get_address`] returns `&str` and `PeerId::to_string()`
    /// allocates.
    peer_id_str: String,
    /// Sends an unframed `(tag, payload)` pair to this peer's writer task —
    /// the same channel [`P2pTransport::stream_broadcast`] uses. See
    /// [`StreamPeerHandle::tx`]'s doc comment for why framing/compression
    /// now happen in the writer task rather than at the call site.
    tx: mpsc::Sender<P2pOutboundMsg>,
    request_tracker: Arc<RequestTracker>,
    request_timeout: Duration,
}

impl Peer for P2pUnicastPeer {
    fn get_address(&self) -> &str {
        &self.peer_id_str
    }

    fn get_connection_latency(&self) -> Duration {
        Duration::ZERO
    }

    fn routing_addr(&self) -> &[u8] {
        &self.routing
    }
}

/// Send a `UniEnsBlockReq`-style request over `tx` and await the correlated
/// `TopicMsgResp`, bounding the wait with an explicitly supplied `timeout`.
///
/// Shared by [`P2pUnicastPeer`]'s `request`/`request_with_timeout`
/// implementations (mirroring `ws_peer.rs`'s
/// `request_with_timeout_via_tracker`, which plays the same role for
/// `PeerHandle`/`UnicastPeerRef`) so the `RequestTracker`-leak-safety
/// pattern — cancel the pending entry on every non-success exit — lives in
/// exactly one place rather than being duplicated (and potentially drifting)
/// across both call paths.
async fn p2p_request_with_timeout_via_tracker(
    tracker: &RequestTracker,
    tx: &mpsc::Sender<P2pOutboundMsg>,
    tag: Tag,
    topics: Topics,
    timeout: Duration,
) -> Result<Topics, PeerError> {
    let (serialized, hash, rx) = tracker.prepare_request(topics).await;

    if let Err(error) = tx.try_send((tag, serialized, Instant::now(), None)) {
        tracker.cancel_request(hash).await;
        return Err(match error {
            TrySendError::Full(_) => PeerError::SendBufferFull,
            TrySendError::Closed(_) => PeerError::ConnectionClosed,
        });
    }
    // Only now that the request has actually been handed off to the send
    // queue do we count it as outstanding — mirroring go's
    // `wp.outstandingTopicRequests.Add(1)` (`network/wsPeer.go:1064`) and
    // `ws_peer.rs`'s `request_with_timeout_via_tracker`. Without this,
    // `RequestTracker::handle_response`'s outstanding-counter decrement
    // (added for issue #1429's flow control) goes negative on the very
    // first reply, which makes it return `UnrequestedResponse` and bail out
    // *before* ever consulting the `pending` map — so the real response is
    // silently dropped and the waiting `request`/`request_with_timeout`
    // call always times out (issue: P2P unicast block fetch never
    // completes).
    tracker.mark_request_sent();

    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(response_topics)) => Ok(response_topics),
        Ok(Err(_recv_error)) => Err(PeerError::ResponseChannelClosed),
        Err(_timeout) => {
            tracker.cancel_request(hash).await;
            Err(PeerError::RequestTimeout)
        }
    }
}

#[async_trait]
impl UnicastPeer for P2pUnicastPeer {
    /// Send a `UniEnsBlockReq`-style request over this peer's
    /// `/algorand-ws` stream and await the correlated `TopicMsgResp`.
    /// Mirrors `ws_peer.rs`'s `UnicastPeerRef::request` exactly (same
    /// `RequestTracker` protocol), just framed onto this stream's own
    /// outgoing sender instead of a WS write-command channel.
    async fn request(&self, tag: Tag, topics: Topics) -> Result<Topics, PeerError> {
        p2p_request_with_timeout_via_tracker(
            &self.request_tracker,
            &self.tx,
            tag,
            topics,
            self.request_timeout,
        )
        .await
    }

    /// Same as `request`, but bounds the wait with a caller-supplied
    /// timeout rather than this peer's connection-level default — see
    /// [`UnicastPeer::request_with_timeout`]'s doc comment (issue #1292).
    async fn request_with_timeout(
        &self,
        tag: Tag,
        topics: Topics,
        timeout: Duration,
    ) -> Result<Topics, PeerError> {
        p2p_request_with_timeout_via_tracker(&self.request_tracker, &self.tx, tag, topics, timeout)
            .await
    }

    /// Send a response to a previously received request over this peer's
    /// stream: how a handler answers after it returned
    /// ([`IncomingMessage::respond_to`]).
    async fn respond(&self, request_hash: u64, topics: Topics) -> Result<(), PeerError> {
        self.respond_with_release(request_hash, topics, None).await
    }

    async fn respond_with_release(
        &self,
        request_hash: u64,
        topics: Topics,
        on_release: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Result<(), PeerError> {
        let on_release = on_release.map(OnRelease);
        let mut response_topics = topics;
        response_topics.0.push(Topic::new(
            RESPONSE_HASH_FIELD,
            encode_uvarint(request_hash),
        ));
        let serialized = response_topics.marshal();
        match self
            .tx
            .try_send((Tag::TopicMsgResp, serialized, Instant::now(), on_release))
        {
            // go `wsPeer.Respond`: a closed peer needs no answer.
            Ok(()) | Err(TrySendError::Closed(_)) => Ok(()),
            Err(TrySendError::Full(_)) => Err(PeerError::SendBufferFull),
        }
    }
}

/// Which transport(s) a node brings up. Mirrors go-algorand's precedence:
/// "When both EnableP2P and EnableP2PHybridMode are set,
/// EnableP2PHybridMode takes precedence" (`config/localTemplate.go`,
/// `EnableP2P`'s doc comment).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkMode {
    /// Only the WS-gossip stack (`algo-network`). Default — preserves
    /// pre-#542 behavior exactly.
    WsOnly,
    /// Only the libp2p P2P stack (`algo-p2p`). No WS-gossip listener is
    /// ever opened. Go: `EnableP2P && !EnableP2PHybridMode`.
    P2pOnly,
    /// Both stacks active simultaneously. Go: `EnableP2PHybridMode`.
    Hybrid,
}

impl NetworkMode {
    /// Resolve the effective mode from the two enable flags, matching
    /// go's precedence exactly (hybrid wins over plain P2P).
    pub fn resolve(enable_p2p: bool, enable_p2p_hybrid_mode: bool) -> Self {
        if enable_p2p_hybrid_mode {
            NetworkMode::Hybrid
        } else if enable_p2p {
            NetworkMode::P2pOnly
        } else {
            NetworkMode::WsOnly
        }
    }

    /// Whether the libp2p P2P stack should be brought up under this mode.
    pub fn p2p_active(self) -> bool {
        matches!(self, NetworkMode::P2pOnly | NetworkMode::Hybrid)
    }

    /// Whether the WS-gossip stack's inbound listener should be opened
    /// under this mode. `WsOnly` and `Hybrid` both run WS-gossip;
    /// `P2pOnly` must never open a WS listener — that is the "no leak"
    /// guarantee #542 requires.
    pub fn ws_listener_active(self) -> bool {
        matches!(self, NetworkMode::WsOnly | NetworkMode::Hybrid)
    }
}

/// Raw `participate` CLI flag values for P2P transport selection, plus the
/// parsed `[p2p]` TOML section. Mirrors [`RestOptions`]'s
/// CLI-overrides-file merge pattern
/// (`crate::commands::participate::RestOptions`).
#[derive(Debug, Clone, Default)]
pub struct P2pOptions {
    pub enable_p2p: bool,
    pub enable_p2p_hybrid_mode: bool,
    pub p2p_persist_peer_id: bool,
    pub p2p_bootstrap_peers: Vec<String>,
    pub p2p_listen_address: Option<String>,
    pub file_p2p: Option<P2pConfig>,
}

/// Fully-resolved P2P configuration, ready to hand to [`P2pTransport::start`].
#[derive(Debug, Clone)]
pub struct ResolvedP2p {
    pub mode: NetworkMode,
    pub persist_peer_id: bool,
    pub bootstrap_peers: Vec<String>,
    pub listen_address: Option<String>,
    /// The actual `enable_p2p`/`enable_p2p_hybrid_mode` values `mode` was
    /// derived from (CLI-flag/`[p2p]`-TOML precedence already applied).
    /// Exposed so call sites can feed `algo_config`'s canonical
    /// `is_listen_server`/`is_hybrid_server`/`validate_p2p_hybrid_config`
    /// derivations with the flags that actually drove this run's
    /// `NetworkMode`, rather than the possibly-stale `Local::enable_p2p`/
    /// `enable_p2p_hybrid_mode` loaded from `config.json` (issue #949) —
    /// `config.json`'s copies of these two flags are not currently part of
    /// this precedence chain at all (a pre-existing, separate gap; not
    /// closed here).
    pub enable_p2p: bool,
    pub enable_p2p_hybrid_mode: bool,
}

impl P2pOptions {
    /// Merge CLI flags with the `[p2p]` TOML section: a CLI bool flag
    /// enables a setting even if the file doesn't (`||`), and a CLI value
    /// for `Option`/`Vec` fields wins over the file's when both are set —
    /// same precedence [`RestOptions::resolve`] uses for REST settings.
    pub fn resolve(&self) -> ResolvedP2p {
        let file = self.file_p2p.as_ref();
        let enable_p2p = self.enable_p2p || file.is_some_and(|f| f.enable_p2p);
        let enable_p2p_hybrid_mode =
            self.enable_p2p_hybrid_mode || file.is_some_and(|f| f.enable_p2p_hybrid_mode);
        let persist_peer_id =
            self.p2p_persist_peer_id || file.is_some_and(|f| f.p2p_persist_peer_id);
        let bootstrap_peers = if !self.p2p_bootstrap_peers.is_empty() {
            self.p2p_bootstrap_peers.clone()
        } else {
            file.map(|f| f.p2p_bootstrap_peers.clone())
                .unwrap_or_default()
        };
        let listen_address = self
            .p2p_listen_address
            .clone()
            .or_else(|| file.and_then(|f| f.p2p_listen_address.clone()));

        ResolvedP2p {
            mode: NetworkMode::resolve(enable_p2p, enable_p2p_hybrid_mode),
            persist_peer_id,
            bootstrap_peers,
            listen_address,
            enable_p2p,
            enable_p2p_hybrid_mode,
        }
    }
}

/// Where the peer IDs and addresses of a network's relays are published as
/// `dnsaddr` records (go `DNSBootstrapID`).
#[derive(Clone)]
pub struct P2pDnsBootstrap {
    /// The domains to look up; a relay that several list has the address the
    /// last one gives it.
    pub domains: Vec<String>,
    pub resolver: Arc<dyn algo_p2p::DnsaddrResolver>,
}

impl std::fmt::Debug for P2pDnsBootstrap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("P2pDnsBootstrap")
            .field(&self.domains)
            .finish()
    }
}

impl P2pDnsBootstrap {
    /// go `dnsLookupBootstrapPeers`: the relays of all domains, with one address
    /// each. Records without a peer ID are ignored.
    async fn lookup(&self) -> Vec<(PeerId, Multiaddr)> {
        let mut relays = std::collections::BTreeMap::new();
        for domain in &self.domains {
            for addr in algo_p2p::resolve_multiaddrs(domain, &*self.resolver).await {
                if let (addr, Some(peer)) = split_peer_id(&addr) {
                    relays.insert(peer, addr);
                }
            }
        }
        relays.into_iter().collect()
    }
}

/// The relay list of a P2P node: the configured bootstrap (phonebook) peers and
/// the relays its DNS bootstrap records name. Peers found through the DHT are
/// not in it, since anyone can advertise there.
#[derive(Default)]
struct RelayList {
    phonebook: Vec<PeerId>,
    /// go `dnsRelayPeerIDs`, with the address to dial each at.
    dns: Mutex<Vec<(PeerId, Multiaddr)>>,
}

impl RelayList {
    fn dns(&self) -> Vec<(PeerId, Multiaddr)> {
        self.dns.lock().expect("dns relays mutex poisoned").clone()
    }

    /// go `setDNSRelayPeers`: a lookup's result replaces the earlier one.
    /// Returns whether that changed it.
    fn set_dns(&self, relays: Vec<(PeerId, Multiaddr)>) -> bool {
        let mut dns = self.dns.lock().expect("dns relays mutex poisoned");
        let changed = *dns != relays;
        *dns = relays;
        changed
    }

    /// go `isListedRelay`.
    fn contains(&self, peer: &PeerId) -> bool {
        self.phonebook.contains(peer)
            || self
                .dns
                .lock()
                .expect("dns relays mutex poisoned")
                .iter()
                .any(|(p, _)| p == peer)
    }

    /// The configured peers and the DNS relays.
    fn peers(&self) -> Vec<PeerId> {
        let mut peers = self.phonebook.clone();
        peers.extend(self.dns().iter().map(|(peer, _)| *peer));
        peers
    }
}

/// How many transactions received over pubsub are validated at once; more are
/// ignored. go-libp2p-pubsub's `defaultValidateConcurrency`, which go keeps for
/// its transaction topic.
const TX_VALIDATE_CONCURRENCY: usize = 1024;

/// Configuration for starting a [`P2pTransport`].
#[derive(Debug, Clone, Default)]
pub struct P2pTransportConfig {
    /// Algorand network ID, used to derive the DHT protocol name (see
    /// `algo_p2p::dht_protocol_name`).
    pub network_id: String,
    /// Listen multiaddr, if this node should accept inbound P2P dials.
    pub listen_multiaddr: Option<Multiaddr>,
    /// Bootstrap peer multiaddrs to dial at startup (may or may not carry
    /// a trailing `/p2p/<peer-id>` component).
    pub bootstrap_peers: Vec<Multiaddr>,
    /// Whether to persist the generated peer identity to disk.
    pub persist_peer_id: bool,
    /// Data directory the persisted identity key is written under.
    pub data_dir: Option<PathBuf>,
    /// Custom path to the P2P peer-ID private key file, overriding the
    /// `data_dir`-derived default location. Matches go's
    /// `P2PPrivateKeyLocation` (`config.Local`, issue #768) — an empty
    /// value (the default) means "use `data_dir`'s conventional location",
    /// the same as go's own empty-string default.
    pub private_key_path: Option<PathBuf>,
    /// Whether the DHT is used for peer discovery and capabilities
    /// advertisement at all. Matches go's `EnableDHTProviders`
    /// (`config.Local`, issue #768; go default `false`). When `false`,
    /// this host never seeds/bootstraps the DHT or advertises a mode —
    /// the underlying `kad::Behaviour` is still composed into the swarm
    /// (rust-libp2p has no cheaper way to omit a `NetworkBehaviour` field
    /// at runtime), but it is never given bootstrap peers, never
    /// bootstrapped, and never promoted out of its default client mode,
    /// so it neither advertises this node nor is queried for routing.
    pub enable_dht_providers: bool,
    /// DHT operation mode string. Matches go's `DHTMode` (`config.Local`,
    /// issue #768) — see [`resolve_dht_mode`]'s doc comment for the exact
    /// `""`/`"server"`/`"client"` semantics. Only consulted when
    /// `enable_dht_providers` is `true`.
    pub dht_mode: String,
    /// Matches go's `cfg.GossipFanout` — fed to
    /// [`algo_p2p::derive_conn_limits`]/[`algo_p2p::derive_algorand_gossipsub_params`]
    /// via [`P2pHostConfig`] (issue #952). `Default::default()` gives `0`,
    /// unlike [`P2pHostConfig::default`]'s go-config-matching `4` — a
    /// caller building a real node config should always set this from its
    /// actual `GossipFanout`, mirroring how every other field on this
    /// struct already requires an explicit value from the caller.
    pub gossip_fanout: i64,
    /// Matches go's `cfg.IncomingConnectionsLimit`. Only consulted when
    /// `is_listen_server` is `true` — see
    /// [`algo_p2p::derive_conn_limits`]'s doc comment.
    pub incoming_connections_limit: i64,
    /// Matches go's `cfg.IsListenServer()` — whether this node accepts
    /// inbound connections as a relay/listen server (as opposed to a pure
    /// client). The caller is expected to compute this itself (e.g. from
    /// `algo_config::Local::is_listen_server`), mirroring
    /// [`algo_p2p::derive_conn_limits`]'s own expectations.
    pub is_listen_server: bool,
    /// Matches go's `P2PNetwork.relayMessages` (`network/p2pNetwork.go:245`,
    /// `cfg.IsListenServer() || cfg.ForceRelayMessages`) — the caller is
    /// expected to compute this itself the same way `is_listen_server` above
    /// is, since it already has both inputs at hand (issue #1221). Drives
    /// [`P2pTransport`]'s `wantTXGossip` seeding/transitions exactly like
    /// `ws_network.rs`'s `WebsocketNetworkConfig::relay_messages` drives the
    /// WS transport's own `want_tx_gossip` (issue #1156's precedent): a
    /// relay always wants `TX` gossip and never re-evaluates it.
    pub relay_messages: bool,
    /// Matches go's `cfg.ForceFetchTransactions` — pins `wantTXGossip` to
    /// "yes" unconditionally, same as `relay_messages` above, mirroring
    /// `ws_network.rs`'s `WebsocketNetworkConfig::force_fetch_transactions`
    /// (issue #1191's precedent for the WS transport).
    pub force_fetch_transactions: bool,
    /// Matches go's `cfg.EnableVoteCompression` — whether this transport
    /// advertises/negotiates stateless+stateful vpack vote compression at
    /// all (issue #1239). Mirrors `ws_network.rs`'s
    /// `WebsocketNetworkConfig::enable_vote_compression` (its doc comment
    /// has the full explanation); `Default::default()` gives `false`
    /// (bool default), unlike go's real `true` default — a caller building
    /// a real node config should always set this explicitly from
    /// `algo_config::Local::enable_vote_compression`, same caveat as
    /// `gossip_fanout` above.
    pub enable_vote_compression: bool,
    /// Matches go's `cfg.EnableGossipService` (`config/localTemplate.go:407`,
    /// go default `true`). Go's `AlgorandFullNode.Capabilities()`
    /// (`node/node.go:449`) only appends `p2p.Gossip` when
    /// `EnableGossipService && IsListenServer()` — so this field gates
    /// whether the P2P host advertises the `Gossip` capability on the DHT,
    /// independent of `is_listen_server` (issue #1442). This is a separate
    /// knob from `WebsocketNetworkConfig::net_address` suppression (issue
    /// #748, wired in `participate.rs` before this struct is even built):
    /// that gates the legacy WS-gossip HTTP listener, this gates the P2P
    /// transport's DHT capability advertisement — go gates both off the
    /// same config field, but through separate mechanisms.
    /// `Default::default()` gives `false` (bool default), unlike go's real
    /// `true` default — same caveat as `enable_vote_compression` above, a
    /// caller building a real node config should always set this
    /// explicitly from `algo_config::Local::enable_gossip_service`.
    pub enable_gossip_service: bool,
    /// Test/interop-only escape hatch mirroring go's own `disableV22Protocol`
    /// package variable (`network/p2pNetwork.go`, `// TODO: remove after
    /// consensus v41 takes effect`): when `true`, this transport never
    /// registers a `/algorand-ws/2.2.0` acceptor and only ever dials the
    /// legacy `/algorand-ws/1.0.0` protocol, exactly as go's
    /// `TestP2PMetainfoV1vsV22` (`network/p2pNetwork_test.go`) forces one
    /// side of the pair down to V1-only to prove the other side's
    /// negotiate-down fallback actually works (issue #1443). Not a real
    /// user-facing config knob (no `config.json`/CLI surface, matching go's
    /// own test-only var) — `Default::default()`'s `false` is what every
    /// real node build uses.
    pub disable_v22_protocol: bool,
    /// The DNS records of the network's relays, looked up in every mesh pass.
    pub dns_bootstrap: Option<P2pDnsBootstrap>,
}

/// go `P2PNetwork.outgoingPeers()` (what `meshThreadInner` returns): the
/// peers this node dialed that have a gossip stream (issue #2742).
fn outgoing_peer_count(
    connected_peers: &Mutex<Vec<PeerId>>,
    connection_is_dialer: &Mutex<std::collections::HashMap<PeerId, bool>>,
    stream_peers: &StreamPeers,
) -> usize {
    let is_dialer = connection_is_dialer
        .lock()
        .expect("connection_is_dialer mutex poisoned");
    let streams = stream_peers.lock().expect("stream_peers mutex poisoned");
    connected_peers
        .lock()
        .expect("connected_peers mutex poisoned")
        .iter()
        .filter(|p| is_dialer.get(*p).copied().unwrap_or(false) && streams.has_stream(p))
        .count()
}

/// Split a multiaddr into its dialable transport address and an optional
/// trailing `/p2p/<peer-id>` component.
fn split_peer_id(addr: &Multiaddr) -> (Multiaddr, Option<PeerId>) {
    let mut base = Multiaddr::empty();
    let mut peer = None;
    for proto in addr.iter() {
        if let Protocol::P2p(p) = proto {
            peer = Some(p);
        } else {
            base.push(proto);
        }
    }
    (base, peer)
}

/// Recover the Ed25519 public key a `PeerId` was derived from (issue
/// #1445's cross-transport dedup: the WS leg's netidentity exchange deals
/// in [`ed25519_dalek::VerifyingKey`]s, so a P2P connection's identity must
/// be expressed the same way to compare against the WS leg's claim table).
///
/// This is possible without any extra protocol round-trip because of how
/// libp2p derives `PeerId`s: `PeerId::from_public_key` wraps the
/// protobuf-encoded public key in an *identity* multihash (code `0x00`,
/// i.e. the multihash's digest bytes ARE the encoded key verbatim) whenever
/// that encoding is small enough — `MAX_INLINE_KEY_LENGTH` (42 bytes), a
/// threshold every Ed25519 key's ~37-byte protobuf encoding is always under
/// (`libp2p_identity::peer_id`). Since [`algo_p2p::to_identity_signing_key`]
/// only ever produces Ed25519 P2P identities, every `PeerId` this crate
/// deals with satisfies that, so the public key is always recoverable
/// straight from the `PeerId` itself — no separate identify-protocol
/// exchange needed. `None` only for a `PeerId` that is somehow not an
/// inlined Ed25519 key (defensive — shouldn't happen given the above).
fn peer_id_to_verifying_key(peer_id: &PeerId) -> Option<ed25519_dalek::VerifyingKey> {
    use libp2p::identity::PublicKey;

    let multihash: &libp2p::multihash::Multihash<64> = peer_id.as_ref();
    if multihash.code() != 0x00 {
        return None;
    }
    let public_key = PublicKey::try_decode_protobuf(multihash.digest()).ok()?;
    let ed25519_public_key = public_key.try_into_ed25519().ok()?;
    ed25519_dalek::VerifyingKey::from_bytes(&ed25519_public_key.to_bytes()).ok()
}

/// A running libp2p P2P transport: owns a background task driving an
/// `algo_p2p::P2pHost`'s swarm event loop, subscribed to every
/// go-compatible-convention propagation topic this crate defines
/// (`algo_p2p::pubsub::ALL_TOPICS` — TX, AV, PP, VB) so transactions and
/// agreement (proposal/vote/bundle) traffic can propagate over P2P.
///
/// Implements [`GossipNode`] directly (see the trait impl below) so it can
/// be handed to [`algo_network::local_tx_broadcast::LocalTxBroadcaster`]
/// and [`algo_network::AgreementNetworkBridge`] exactly like the WS-gossip
/// node is — both already only depend on `Arc<dyn GossipNode>`, so no
/// per-transport special-casing is needed in those two consumers. `crate`'s
/// `dual_gossip_node` module composes this with the WS node for `Hybrid`
/// mode, where both transports must carry the same traffic.
pub struct P2pTransport {
    peer_id: PeerId,
    /// The relay list; its phonebook part is go's peerstore entries with
    /// `phonebook.RelayRole`: the configured bootstrap (phonebook) peers,
    /// which go adds with `AddPersistentPeers(..., phonebook.RelayRole)`
    /// (issue #2750).
    relay_list: Arc<RelayList>,
    /// The phonebook's DHT relays and archival nodes, refreshed by each mesh
    /// pass (go `refreshPeerStoreAddresses`, issue #2761).
    dht_phonebook: Arc<Mutex<algo_p2p::mesh::DhtPhonebook>>,
    /// The Ed25519 signing key underlying `peer_id` — see
    /// [`P2pTransport::identity_signing_key`]'s doc comment (issue #1133).
    identity_signing_key: ed25519_dalek::SigningKey,
    /// Reused as this transport's `GossipNode::get_genesis_id()` — P2P
    /// gossipsub topics are keyed by protocol tag, not genesis ID, so no
    /// consumer of this transport as a `GossipNode` actually depends on
    /// this being genesis-ID-precise; it exists only for trait-completeness
    /// parity with `WebsocketNetwork`.
    network_id: String,
    listen_addrs: Arc<Mutex<Vec<Multiaddr>>>,
    connected_peers: Arc<Mutex<Vec<PeerId>>>,
    multiplexer: Arc<Multiplexer>,
    cmd_tx: mpsc::UnboundedSender<P2pCommand>,
    /// Established `/algorand-ws/2.2.0` stream peers — see this module's
    /// doc comment on why AV/PP/VB traffic needs this in addition to
    /// gossipsub.
    stream_peers: StreamPeers,
    /// Connection-identity dedup (issue #952): tracks, per connected
    /// `PeerId`, which single [`ConnectionId`] currently "owns" that
    /// identity — mirrors go's `identityTracker`/`p2pNetwork.go`'s
    /// `baseWsStreamHandler` (`n.identityTracker.setIdentity(wsp)`), whose
    /// dedup key there is the peer's raw public key
    /// (`p2pPeer.ExtractPublicKey()`, `netIdentPeerID`) — already
    /// equivalent to `PeerId` itself in this transport, since libp2p's
    /// Noise handshake cryptographically binds every established
    /// connection's `PeerId` to its authenticated public key (unlike the
    /// classic WS transport, which needs `algo_network::identity`'s
    /// separate 3-message challenge/response exchange to establish that
    /// binding over a plain, unauthenticated TCP+HTTP-upgrade connection —
    /// see [`P2pTransport::start`]'s swarm-loop comment on
    /// `ConnectionEstablished` for the full reasoning). A second
    /// established connection to a `PeerId` already claimed by a different
    /// `ConnectionId` is therefore a genuine redundant connection (e.g. both
    /// sides dialed each other at once), deduped the same way go's
    /// `baseWsStreamHandler` does: keep the first, close the second.
    #[cfg_attr(not(test), allow(dead_code))]
    identity_tracker: Arc<Mutex<IdentityTracker<PeerId, ConnectionId>>>,
    /// Cross-transport duplicate-identity hook (issue #1445), consulted in
    /// addition to `identity_tracker` above whenever a *new* `PeerId`
    /// connection is established (i.e. `identity_tracker.set_identity`
    /// already returned `true` for it) — mirrors go's hybrid-mode
    /// `identityTracker` being shared between `wsNetwork` and
    /// `p2pNetwork`. `None` (the default) skips the check entirely, e.g.
    /// in `P2pOnly` mode where there is no other transport to dedup
    /// against. Set via [`Self::set_identity_dedup_hook`].
    identity_dedup_hook: Arc<Mutex<Option<Arc<dyn IdentityDedupHook>>>>,
    /// HTTP handlers registered via [`GossipNode::register_http_handler`],
    /// served over inbound `/http/1.1` streams (issue #1024, #2707: go's
    /// libp2phttp stream protocol; [`algo_p2p::ALGORAND_HTTP_PROTOCOL`] is
    /// only the name it is mounted under)
    /// go's `rpcs.LedgerService`/`rpcs.BlockService` register against via
    /// `HTTPServer.RegisterHTTPHandler` (`network/p2p/http.go`). Rebuilt
    /// (via [`Router::nest`]) on every `register_http_handler` call and
    /// snapshotted (a cheap `Router::clone` — internally `Arc`-backed) by
    /// the accept-loop each time a peer opens a new HTTP stream, so a
    /// handler registered after this transport starts is still picked up by
    /// the next inbound request.
    http_router: Arc<Mutex<Router>>,
    /// A [`libp2p_stream::Control`] handle kept around (in addition to the
    /// one consumed by the accept-loop above) so a caller can open an
    /// outbound `/algorand-http/1.0.0` stream to a peer — see
    /// [`P2pTransport::open_http_stream`]. Mirrors go's `p2pHTTPRoundTripper`
    /// opening a fresh stream per outbound HTTP request.
    ///
    /// Used by [`P2pHttpPeerTransport`] (issue #1127) to route
    /// `algo-rest-client`'s catchpoint HEAD-probe/download requests over
    /// this transport instead of plain-TCP `reqwest`.
    ///
    /// No production call site wires `P2pHttpPeerTransport` into node
    /// startup yet — threading a running `P2pTransport` into
    /// `catchpoint_sync.rs`'s `AlgodSyncBackend` (constructed from CLI
    /// flags today, with no P2P awareness at all) is a separate,
    /// structurally distinct integration left as a follow-up (see issue
    /// #1127's PR). Exercised end-to-end by this module's own tests in the
    /// meantime, exactly as `open_http_stream` already was before this
    /// issue.
    #[allow(dead_code)]
    http_stream_control: libp2p_stream::Control,
    /// Watchdog fed by [`GossipNode::on_network_advance`] — mirrors go's
    /// `outgoingConnsCloser.netAdvMonitor`/`NetworkAdvanceMonitor` (issue
    /// #1221, closing the pre-existing `TestNetworkAdvanceMonitor` "not
    /// wired" follow-up for this transport specifically; already wired for
    /// the WS transport, see `ws_network.rs`'s matching field).
    network_advance_monitor: Arc<std::sync::Mutex<NetworkAdvanceMonitor>>,
    /// This transport's own combined `relayMessages` value (go:
    /// `cfg.IsListenServer() || cfg.ForceRelayMessages`,
    /// `P2pTransportConfig::relay_messages`'s doc comment) — cached so
    /// [`Self::on_network_advance`] doesn't need to thread it through
    /// separately. Never changes after construction.
    relay_messages: bool,
    /// This transport's own `cfg.ForceFetchTransactions` value. Never
    /// changes after construction.
    force_fetch_transactions: bool,
    /// Node-role oracle consulted by `wantTXGossip` transitions — mirrors
    /// `ws_network.rs`'s `WebsocketNetwork::node_info` (issue #1156's
    /// precedent, reused rather than reinvented per issue #1221). `None`
    /// behaves like go's `nopeNodeInfo` (never participating). Set via
    /// [`Self::set_node_info`].
    node_info: Arc<std::sync::Mutex<Option<Arc<dyn NodeInfo>>>>,
    /// Current transaction-gossip subscription state — one of
    /// [`WANT_TX_GOSSIP_UNK`]/[`WANT_TX_GOSSIP_YES`]/[`WANT_TX_GOSSIP_NO`].
    /// Mirrors go's `P2PNetwork.wantTXGossip` and
    /// `ws_network.rs`'s `WebsocketNetwork::want_tx_gossip`.
    want_tx_gossip: Arc<AtomicU8>,
    /// Test-only introspection counter: phonebook dials issued by mesh
    /// passes — see [`Self::test_bootstrap_redial_attempts`].
    #[cfg_attr(not(test), allow(dead_code))]
    bootstrap_redial_attempts: Arc<AtomicUsize>,
    _task: tokio::task::JoinHandle<()>,
}

enum P2pCommand {
    Publish(&'static str, Vec<u8>),
    /// Subscribe (`true`) or unsubscribe (`false`) this host's gossipsub
    /// membership on `TX_TOPIC` — issued by [`P2pTransport::on_network_advance`]
    /// on a `want_tx_gossip` transition (issue #1221), since `host` (and so
    /// the actual `gossipsub_subscribe`/`gossipsub_unsubscribe` calls) is
    /// only reachable from inside this background task.
    SetTxGossip(bool),
    /// Test-only introspection: report whether `host`'s gossipsub
    /// `Behaviour` currently holds a live subscription to the given topic.
    /// Used to prove [`P2pCommand::SetTxGossip`] actually reached the real
    /// `gossipsub::Behaviour`, not just this transport's own bookkeeping
    /// flag.
    #[cfg(test)]
    QueryGossipsubSubscribed(&'static str, tokio::sync::oneshot::Sender<bool>),
    /// Issue #1580 test-only introspection: report the OS thread name this
    /// select loop is currently executing on. Proves the swarm-driving
    /// task actually landed on [`p2p_critical_runtime`]'s dedicated
    /// `"algod-p2p-critical"` worker pool rather than whatever runtime was
    /// "current" when `P2pTransport::start` was called — the concrete,
    /// deterministic mechanism the fix relies on, as opposed to a
    /// timing-based proxy for it (this file's own testing found tokio's
    /// scheduler already protects a freshly-woken reactive task from
    /// queueing behind heavy same-runtime work even under extreme
    /// synthetic contention, so a latency-threshold assertion here would
    /// not reliably discriminate fixed from unfixed placement).
    #[cfg(test)]
    QueryWorkerThreadName(tokio::sync::oneshot::Sender<Option<String>>),
    /// go `RequestConnectOutgoing`: a mesh pass now, or right after the
    /// running one (issue #2742) — [`GossipNode::request_connect_outgoing`].
    ReconnectBootstrapPeers,
    /// Force-close this transport's connection to a specific peer.
    /// Production use: a `/algorand-ws` handshake that hits
    /// [`HANDSHAKE_TIMEOUT`] sends this for the peer it was handshaking
    /// with — the raw libp2p connection otherwise stays "established"
    /// forever with a stream that will never install, which is invisible
    /// to both `connected_peer_count()` and the mesh pass (see [`HANDSHAKE_TIMEOUT`]'s
    /// doc comment for the live failure this was found from). Test use: a
    /// test can send this directly to simulate "handshake succeeded, then
    /// the connection was lost" without needing a real network-level drop
    /// — exercises the exact same `SwarmEvent::ConnectionClosed` path a
    /// genuine disconnect (or a handshake-timeout disconnect) would.
    DisconnectPeer(PeerId),
    /// What a mesh pass's DNS lookup of the relays found.
    DnsRelays(Vec<(PeerId, Multiaddr)>),
    /// The verdict on a pubsub message (go `txTopicValidator`'s result), which
    /// decides whether it is forwarded.
    Validated {
        message_id: gossipsub::MessageId,
        source: PeerId,
        action: ForwardingPolicy,
    },
    /// go `P2PNetwork.innerStop`: close every peer (their identities are
    /// released by the connection-closed handling), run no more mesh passes,
    /// and end the swarm task once the last connection is gone; the
    /// sender is told when that happened.
    Stop(tokio::sync::oneshot::Sender<()>),
}

impl P2pTransport {
    /// Build and start a P2P transport: creates the host, optionally
    /// listens, dials bootstrap peers, subscribes every propagation topic,
    /// and spawns the background swarm-driving task. Inbound gossipsub
    /// messages are dispatched to whatever handlers are registered on
    /// [`P2pTransport::multiplexer`] (via [`GossipNode::register_handlers`])
    /// — register handlers immediately after this returns, mirroring the
    /// WS-gossip node's own "register before traffic can arrive" ordering.
    #[cfg_attr(not(test), allow(dead_code))] // production starts with the hook (issue #2720)
    pub async fn start(cfg: P2pTransportConfig) -> Result<Self, anyhow::Error> {
        Self::start_with_identity_dedup_hook(cfg, None).await
    }

    /// [`Self::start`] with the cross-transport duplicate-identity hook in
    /// place before the transport listens or dials (issue #2720): go's
    /// `NewHybridP2PNetwork` creates the shared identity tracker first and
    /// hands it to `NewP2PNetwork` at construction
    /// (`identityOpts{tracker: identityTracker}`,
    /// `network/hybridNetwork.go:50`, `:66`), so no connection is ever
    /// established without it. [`Self::set_identity_dedup_hook`] after
    /// `start` leaves the first connections unclaimed.
    pub async fn start_with_identity_dedup_hook(
        cfg: P2pTransportConfig,
        identity_dedup_hook: Option<Arc<dyn IdentityDedupHook>>,
    ) -> Result<Self, anyhow::Error> {
        let identity_cfg = IdentityConfig {
            private_key_path: cfg.private_key_path.clone(),
            data_dir: cfg.data_dir.clone(),
            persist_peer_id: cfg.persist_peer_id,
        };
        // Go: the `needAddressFilter` local in `MakeHost` (`network/p2p/
        // p2p.go`) — enabled only when the configured listen address is
        // "all interfaces" (`0.0.0.0`/`::`), never for a caller-configured
        // specific bind address. Computed here (rather than inside
        // `P2pHost::new`) because `listen_multiaddr` is this crate's
        // already-parsed equivalent of go's `parsedListenAddr`, and
        // `P2pHost::listen` — the call that actually starts listening on it
        // — only happens after `P2pHost::new` returns; see
        // `algo_p2p::filtered_identify`'s doc comment (issue #1444).
        let filter_advertised_addresses = cfg
            .listen_multiaddr
            .as_ref()
            .is_some_and(algo_p2p::conn_limits::is_ip_unspecified);
        let host_cfg = P2pHostConfig {
            gossip_fanout: cfg.gossip_fanout,
            incoming_connections_limit: cfg.incoming_connections_limit,
            is_listen_server: cfg.is_listen_server,
            enable_dht_providers: cfg.enable_dht_providers,
            filter_advertised_addresses,
        };
        let mut host = P2pHost::new(&identity_cfg, &cfg.network_id, &host_cfg)
            .map_err(|e| anyhow::anyhow!("failed to build P2P host: {e}"))?;
        let peer_id = host.peer_id();
        // Same key `peer_id` is derived from — see
        // `P2pTransport::identity_signing_key`'s doc comment (issue #1133).
        let identity_signing_key = host.identity_signing_key().clone();

        // Mirrors go's `MakeHost` (`network/p2p/p2p.go:143-145`, issue
        // #1420): `if cfg.IncomingConnectionsLimit == 0 { listenAddr = "" }`
        // unconditionally suppresses listening regardless of whether a
        // listen address is otherwise configured — a node configured for
        // zero incoming connections (relay-disabled / outbound-only mode)
        // must never open a listening socket at all.
        if cfg.incoming_connections_limit != 0 {
            if let Some(addr) = &cfg.listen_multiaddr {
                host.listen(addr.clone())
                    .map_err(|e| anyhow::anyhow!("failed to listen on {addr}: {e}"))?;
            }
        }

        // `EnableDHTProviders`/`DHTMode` (issue #768): the DHT is only
        // seeded, bootstrapped, and mode-set when DHT-based peer
        // discovery/capabilities advertisement is enabled — go's
        // `EnableDHTProviders` gates the whole subsystem (`network/p2p/
        // capabilities.go`'s `CapabilitiesDiscovery`), not just its mode.
        // The gossip-mesh bootstrap dial below is unconditional either
        // way: it is plain P2P peer connectivity, not DHT routing.
        if cfg.enable_dht_providers {
            host.set_dht_mode(resolve_dht_mode(
                &cfg.dht_mode,
                cfg.listen_multiaddr.is_some(),
            ));
        }

        for addr in &cfg.bootstrap_peers {
            if cfg.enable_dht_providers {
                let (base, peer) = split_peer_id(addr);
                if let Some(peer) = peer {
                    host.add_bootstrap_peer(peer, base);
                }
            }
            // A bootstrap peer with a peer ID is a phonebook relay: the
            // first mesh pass, run as soon as the swarm task starts, dials it
            // (go `Start`: `meshUpdateRequests <- meshRequest{}`, issue
            // #2742). One without a peer ID cannot be matched to a peer, so it
            // is dialed once here.
            if split_peer_id(addr).1.is_some() {
                continue;
            }
            if let Err(e) = host.dial(addr.clone()) {
                tracing::warn!(addr = %addr, error = %e, "failed to dial P2P bootstrap peer");
            }
        }
        if cfg.enable_dht_providers && !cfg.bootstrap_peers.is_empty() {
            host.bootstrap_dht();
        }

        // Advertise this node's Gossip capability on the DHT (issue #1073)
        // so other nodes' periodic mesh-discovery tick (below) can find and
        // dial it purely via DHT capability lookup — mirrors go's
        // `node.Capabilities()`/`P2PNetwork.Start` (`network/p2pNetwork.go`:
        // `if caps := n.nodeInfo.Capabilities(); len(caps) > 0 && ... {
        // n.capabilitiesDiscovery.AdvertiseCapabilities(caps...) }`) and
        // `node.go`'s `AlgorandFullNode.Capabilities()`, which only includes
        // `p2p.Gossip` when `EnableGossipService && IsListenServer()`
        // (issue #1442: `EnableGossipService` is now wired through
        // `cfg.enable_gossip_service`).
        if cfg.enable_dht_providers && cfg.is_listen_server && cfg.enable_gossip_service {
            if let Err(e) = host
                .advertise_capability(algo_p2p::Capability::Gossip)
                .await
            {
                tracing::warn!(error = %e, "failed to advertise P2P Gossip capability on DHT");
            }
        }

        // wantTXGossip seeding (issue #1221, mirrors go's `Start()`:
        // `wantTXGossip := n.relayMessages || n.config.ForceFetchTransactions
        // || n.nodeInfo.IsParticipating()` — `nodeInfo` is never wired before
        // `start()` returns, so only the first two terms can seed the
        // initial value here; a later participation change flows through
        // `on_network_advance` instead, same split as `ws_network.rs`'s own
        // `want_tx_gossip_seed`). AV/PP/VB have no go equivalent to gate and
        // stay subscribed unconditionally, per this module's doc comment.
        let want_tx_gossip_seed = if cfg.relay_messages || cfg.force_fetch_transactions {
            WANT_TX_GOSSIP_YES
        } else {
            WANT_TX_GOSSIP_UNK
        };
        for topic in algo_p2p::ALL_TOPICS {
            if topic == algo_p2p::TX_TOPIC && want_tx_gossip_seed != WANT_TX_GOSSIP_YES {
                continue;
            }
            host.gossipsub_subscribe(topic)
                .map_err(|e| anyhow::anyhow!("failed to subscribe to {topic}: {e}"))?;
        }

        // `/algorand-ws/2.2.0` stream setup (issue #560): register an
        // acceptor for inbound streams now, before any peer can possibly
        // dial in. `stream_control` is cloned into the background task
        // below to open an outbound stream whenever *this* node dials out.
        // Skipped entirely when `disable_v22_protocol` is set (issue #1443,
        // mirroring go's test-only `disableV22Protocol` var) — such a
        // transport speaks V1 only, both for accepting and dialing.
        let mut stream_control = host.stream_control();
        let incoming_ws_streams = if cfg.disable_v22_protocol {
            None
        } else {
            Some(
                stream_control
                    .accept(ALGORAND_WS_PROTOCOL_V22)
                    .map_err(|e| {
                        anyhow::anyhow!("failed to register algorand-ws stream acceptor: {e}")
                    })?,
            )
        };

        // Legacy `/algorand-ws/1.0.0` stream setup (issue #1443): always
        // register an acceptor for this protocol too, alongside V22 above —
        // mirrors go's `p2pNetwork.go`'s `hm` always carrying the V1
        // `StreamHandlerPair` unconditionally (`network/p2pNetwork.go`:
        // "TODO: remove after consensus v41 takes effect") regardless of
        // whether V22 is also registered, so a peer that only supports the
        // legacy protocol (or dials it directly) can still connect instead
        // of the connection failing outright.
        let mut incoming_ws_v1_streams =
            stream_control
                .accept(ALGORAND_WS_PROTOCOL_V1)
                .map_err(|e| {
                    anyhow::anyhow!("failed to register legacy algorand-ws V1 stream acceptor: {e}")
                })?;

        // `/algorand-http/1.0.0` stream setup (issue #1024): register an
        // acceptor for inbound HTTP-over-libp2p-stream requests now, on the
        // same `Control` used above, before any peer can possibly dial in.
        // `http_stream_control` is a clone saved for outbound use (this
        // transport's `open_http_stream`, mirroring go's
        // `p2pHTTPRoundTripper`) — registering the acceptor on `stream_control`
        // itself (not a clone) first, exactly as the WS acceptor above does,
        // is what actually wires up the protocol handler on the shared swarm
        // behaviour.
        let mut incoming_http_streams =
            // go serves HTTP over libp2p on `/http/1.1` (libp2phttp), issue #2707.
            stream_control.accept(LIBP2P_HTTP_PROTOCOL).map_err(|e| {
                anyhow::anyhow!("failed to register algorand-http stream acceptor: {e}")
            })?;
        let http_stream_control = stream_control.clone();
        // Vote-compression advertisement (issue #925, config-gated by issue
        // #1239 via `cfg.enable_vote_compression`): offer stateless +
        // stateful (table size 2048) vpack compression, exactly as
        // `algo_network::ws_network`'s classic WS-gossip transport does
        // (see `DEFAULT_VOTE_COMPRESSION_TABLE_SIZE`'s doc comment — the
        // table *size* stays hardcoded, only the enable/disable bit is a
        // real per-node knob). `our_features` is threaded into both the
        // accept and dial loops below so each side's handshake can compute
        // the intersection with whatever the peer actually advertised
        // back.
        let our_features = advertise_vote_compression(
            cfg.enable_vote_compression,
            DEFAULT_VOTE_COMPRESSION_TABLE_SIZE,
        );
        let our_ws_headers = build_headers(
            &cfg.network_id,
            "",
            "algod-rust",
            &encode_peer_features(&our_features),
            ALGORAND_WS_SUPPORTED_VERSIONS,
        );

        let listen_addrs: Arc<Mutex<Vec<Multiaddr>>> = Arc::new(Mutex::new(Vec::new()));
        let connected_peers: Arc<Mutex<Vec<PeerId>>> = Arc::new(Mutex::new(Vec::new()));
        // Issue #1987: a go peer replays its current round's votes/proposal the
        // moment the stream opens, a few ms before the agreement service has
        // registered its handlers; hold them until it does.
        let multiplexer = Arc::new(Multiplexer::with_agreement_early_hold());
        let stream_peers: StreamPeers = Arc::new(Mutex::new(StreamManager::new()));
        // Monotonically increasing id handed to every `StreamPeerHandle`
        // installed via `spawn_ws_peer` — see `StreamPeerHandle::generation`'s
        // doc comment for why a stale, already-replaced task needs this to
        // avoid evicting a newer stream on cleanup.
        let stream_generation: Arc<AtomicU64> = Arc::new(AtomicU64::new(0));
        let identity_tracker: Arc<Mutex<IdentityTracker<PeerId, ConnectionId>>> =
            Arc::new(Mutex::new(IdentityTracker::new()));
        // Issue #1445: cross-transport dedup hook; a Hybrid node passes it
        // to `start_with_identity_dedup_hook` (issue #2720), `None` otherwise.
        let identity_dedup_hook: Arc<Mutex<Option<Arc<dyn IdentityDedupHook>>>> =
            Arc::new(Mutex::new(identity_dedup_hook));
        // `EnableGossipService` (issue #1442): peers whose libp2p connection
        // to us was inbound (they dialed us) while our own gossip service
        // is disabled — mirrors go's `streamManager.allowIncomingGossip`
        // gate (`network/p2p/streams.go`'s `Connected`/`streamHandler`).
        // Populated in the `ConnectionEstablished` arm below, consulted by
        // both that arm (to skip proactively opening our own outbound
        // `/algorand-ws/2.2.0` stream) and the inbound-stream accept loop
        // above (to reject a stream even if the peer opens one anyway).
        let blocked_inbound_gossip_peers: Arc<Mutex<std::collections::HashSet<PeerId>>> =
            Arc::new(Mutex::new(std::collections::HashSet::new()));
        // Issue #1570 (go-interop handshake deadlock): per-connected-peer
        // record of whether *we* physically dialed the raw libp2p
        // connection (`endpoint.is_dialer()`), consulted by the inbound
        // accept loops below to pick the correct `/algorand-ws` handshake
        // read/write order. See `handle_inbound_ws_stream`'s doc comment
        // for the full story — go's own `wsStreamHandlerV22`/`V1` decide
        // read-first-vs-write-first purely from
        // `stream.Conn().Stat().Direction` (raw connection direction),
        // *not* from which side opened the `/algorand-ws` substream (that
        // part — `should_initiate_stream`'s peer-ID ordering, mirroring
        // go's own `Connected`'s `localPeer > remotePeer` gate — stays
        // unchanged). The two decisions are independent in go and must be
        // independent here too, or a peer whose `PeerId` happens to be
        // numerically lower than ours despite *not* having dialed us ends
        // up opening the substream while both sides simultaneously wait to
        // read first — a permanent handshake deadlock, live-reproduced
        // against a real go-algorand node in this issue's Tier-2 soak.
        let connection_is_dialer: Arc<Mutex<std::collections::HashMap<PeerId, bool>>> =
            Arc::new(Mutex::new(std::collections::HashMap::new()));
        let http_router: Arc<Mutex<Router>> = Arc::new(Mutex::new(Router::new()));
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<P2pCommand>();
        let local_peer_id = host.peer_id();

        // The phonebook relays (issue #1570, #2742): each configured
        // bootstrap peer whose multiaddr carries a trailing `/p2p/<peer-id>`
        // (one without it cannot be matched to a peer), with the address the
        // mesh pass dials it at.
        let bootstrap_redial_targets: Vec<(Multiaddr, PeerId)> = cfg
            .bootstrap_peers
            .iter()
            .filter_map(|addr| {
                let (_, peer) = split_peer_id(addr);
                peer.map(|p| (addr.clone(), p))
            })
            .collect();
        let relay_list = Arc::new(RelayList {
            phonebook: bootstrap_redial_targets
                .iter()
                .map(|(_, peer)| *peer)
                .filter(|peer| *peer != local_peer_id)
                .collect(),
            dns: Mutex::default(),
        });
        // Test-only introspection counter (see
        // `P2pTransport::test_bootstrap_redial_attempts`): every phonebook
        // dial a mesh pass issues.
        let bootstrap_redial_attempts: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));

        // Accept-loop: every inbound `/algorand-ws/2.2.0` stream a peer
        // opens to us gets handshaken and, on success, joins `stream_peers`.
        // Go: `streamManager.streamHandler` brackets every accepted stream
        // (not just outbound dial attempts) with
        // `beginPeerAttempt`/`endPeerAttempt` — mirrored here by bumping the
        // in-flight counter before handing off to `handle_inbound_ws_stream`,
        // which itself ends the attempt on both the success path (inside
        // `spawn_ws_peer`, after the stream installs) and the failure path.
        // Issue #1580: every task spawned in this function from here on —
        // this accept-loop, the ones below it, and the big swarm-driving
        // task — runs on `p2p_critical_runtime()`'s own dedicated OS
        // threads rather than whatever runtime happens to be "current"
        // when `P2pTransport::start` is called. See that function's doc
        // comment for why. A bare `tokio::spawn` inside any of these
        // tasks' own bodies (e.g. `dial_ws_stream` below) still lands on
        // the same dedicated runtime, since tokio ties spawning to
        // whichever runtime is currently polling the calling task.
        let dedicated_rt_handle = p2p_critical_runtime().handle().clone();
        if let Some(mut incoming_ws_streams) = incoming_ws_streams {
            let mux = Arc::clone(&multiplexer);
            let sp = Arc::clone(&stream_peers);
            let gen_counter = Arc::clone(&stream_generation);
            let headers = our_ws_headers.clone();
            let blocked = Arc::clone(&blocked_inbound_gossip_peers);
            let inbound_limit = PerPeerLimit::default();
            let cmd_tx = cmd_tx.clone();
            let connection_is_dialer = Arc::clone(&connection_is_dialer);
            dedicated_rt_handle.spawn(async move {
                while let Some((peer_id, stream)) = incoming_ws_streams.next().await {
                    // `EnableGossipService` (issue #1442): mirrors go's
                    // `streamManager.streamHandler`'s own
                    // `stream.Conn().Stat().Direction == network.DirInbound
                    // && !n.allowIncomingGossip` check — a peer that dials
                    // *us* while our own gossip service is disabled gets its
                    // stream rejected outright, even if it still tries to
                    // open one despite our side never having offered to.
                    // The `ConnectionEstablished` arm below is what actually
                    // populates `blocked_inbound_gossip_peers`, mirroring
                    // go's parallel check in `streamManager.Connected`.
                    if blocked
                        .lock()
                        .expect("blocked_inbound_gossip_peers mutex poisoned")
                        .contains(&peer_id)
                    {
                        tracing::debug!(
                            %peer_id,
                            "P2P: rejecting algorand-ws stream from incoming connection — EnableGossipService is false"
                        );
                        drop(stream);
                        continue;
                    }
                    // go's resource manager bounds the inbound streams of one peer
                    // per gossip protocol: a live stream, plus one more being set up
                    // (a peer that opens a new stream before its old one has closed).
                    let live = usize::from(
                        sp.lock()
                            .expect("stream_peers mutex poisoned")
                            .get(&peer_id)
                            .is_some(),
                    );
                    let Some(slot) = inbound_limit
                        .acquire(peer_id, GOSSIP_STREAMS_INBOUND_PER_PEER.saturating_sub(live))
                    else {
                        tracing::debug!(
                            %peer_id,
                            "P2P: rejecting gossip stream — the peer holds its inbound stream limit"
                        );
                        drop(stream);
                        continue;
                    };
                    sp.lock()
                        .expect("stream_peers mutex poisoned")
                        .begin_peer_attempt(peer_id);
                    // Issue #1570: see `handle_inbound_ws_stream`'s doc
                    // comment — the accepted-substream loop alone doesn't
                    // know whether *we* physically dialed this peer's
                    // connection, so look it up from what the
                    // `ConnectionEstablished` arm recorded. `unwrap_or(false)`
                    // (defensive only: `ConnectionEstablished` always
                    // records an entry before any stream from that peer
                    // can arrive) matches go's own default — a peer with no
                    // recorded direction is treated as not-dialed-by-us,
                    // i.e. we read first.
                    let we_dialed_connection = connection_is_dialer
                        .lock()
                        .expect("connection_is_dialer mutex poisoned")
                        .get(&peer_id)
                        .copied()
                        .unwrap_or(false);
                    let handler = handle_inbound_ws_stream(
                        peer_id,
                        stream,
                        headers.clone(),
                        our_features,
                        Arc::clone(&mux),
                        Arc::clone(&sp),
                        Arc::clone(&gen_counter),
                        cmd_tx.clone(),
                        we_dialed_connection,
                    );
                    tokio::spawn(async move {
                        handler.await;
                        drop(slot);
                    });
                }
            });
        }

        // Accept-loop: every inbound legacy `/algorand-ws/1.0.0` stream a
        // peer opens to us — same `EnableGossipService` gating and
        // begin/end-attempt bracketing as the V22 loop above, just
        // dispatching to the V1 handshake (issue #1443).
        {
            let mux = Arc::clone(&multiplexer);
            let sp = Arc::clone(&stream_peers);
            let gen_counter = Arc::clone(&stream_generation);
            let blocked = Arc::clone(&blocked_inbound_gossip_peers);
            let inbound_limit = PerPeerLimit::default();
            let cmd_tx = cmd_tx.clone();
            let connection_is_dialer = Arc::clone(&connection_is_dialer);
            dedicated_rt_handle.spawn(async move {
                while let Some((peer_id, stream)) = incoming_ws_v1_streams.next().await {
                    if blocked
                        .lock()
                        .expect("blocked_inbound_gossip_peers mutex poisoned")
                        .contains(&peer_id)
                    {
                        tracing::debug!(
                            %peer_id,
                            "P2P: rejecting legacy algorand-ws V1 stream from incoming connection — EnableGossipService is false"
                        );
                        drop(stream);
                        continue;
                    }
                    // go's resource manager bounds the inbound streams of one peer
                    // per gossip protocol: a live stream, plus one more being set up
                    // (a peer that opens a new stream before its old one has closed).
                    let live = usize::from(
                        sp.lock()
                            .expect("stream_peers mutex poisoned")
                            .get(&peer_id)
                            .is_some(),
                    );
                    let Some(slot) = inbound_limit
                        .acquire(peer_id, GOSSIP_STREAMS_INBOUND_PER_PEER.saturating_sub(live))
                    else {
                        tracing::debug!(
                            %peer_id,
                            "P2P: rejecting gossip stream — the peer holds its inbound stream limit"
                        );
                        drop(stream);
                        continue;
                    };
                    sp.lock()
                        .expect("stream_peers mutex poisoned")
                        .begin_peer_attempt(peer_id);
                    // Issue #1570: see the matching V22 accept-loop comment
                    // above.
                    let we_dialed_connection = connection_is_dialer
                        .lock()
                        .expect("connection_is_dialer mutex poisoned")
                        .get(&peer_id)
                        .copied()
                        .unwrap_or(false);
                    let handler = handle_inbound_ws_v1_stream(
                        peer_id,
                        stream,
                        Arc::clone(&mux),
                        Arc::clone(&sp),
                        Arc::clone(&gen_counter),
                        cmd_tx.clone(),
                        we_dialed_connection,
                    );
                    tokio::spawn(async move {
                        handler.await;
                        drop(slot);
                    });
                }
            });
        }

        // Accept-loop: every inbound `/algorand-http/1.0.0` stream a peer
        // opens to us is served as a single HTTP/1.1 request/response
        // against whatever [`Router`] is currently registered (issue #1024)
        // — the P2P-transport equivalent of go's `HTTPServer`
        // (`network/p2p/http.go`) dispatching through its `gorilla/mux`
        // router. The router is snapshotted (a cheap, `Arc`-backed clone)
        // per accepted stream rather than once at startup, so a handler
        // registered via `register_http_handler` after this transport is
        // already running (the normal node-startup ordering — see
        // `GossipNode::register_http_handler`'s doc comment) is still
        // picked up by the next request.
        {
            let hr = Arc::clone(&http_router);
            let http_limit = PerPeerLimit::default();
            dedicated_rt_handle.spawn(async move {
                while let Some((peer_id, stream)) = incoming_http_streams.next().await {
                    let Some(slot) = http_limit.acquire(peer_id, HTTP_STREAMS_INBOUND_PER_PEER)
                    else {
                        tracing::debug!(%peer_id, "P2P: rejecting HTTP stream — the peer holds its inbound stream limit");
                        drop(stream);
                        continue;
                    };
                    let router = hr.lock().expect("http_router mutex poisoned").clone();
                    tokio::spawn(async move {
                        serve_p2p_http_stream(peer_id, stream, router).await;
                        drop(slot);
                    });
                }
            });
        }

        let la = Arc::clone(&listen_addrs);
        let cp = Arc::clone(&connected_peers);
        let mux = Arc::clone(&multiplexer);
        let sp_for_task = Arc::clone(&stream_peers);
        let gen_counter_for_task = Arc::clone(&stream_generation);
        let identity_tracker_for_task = Arc::clone(&identity_tracker);
        let identity_dedup_hook_for_task = Arc::clone(&identity_dedup_hook);
        let blocked_inbound_gossip_peers_for_task = Arc::clone(&blocked_inbound_gossip_peers);
        let connection_is_dialer_for_task = Arc::clone(&connection_is_dialer);
        // Issue #1570: bootstrap-peer redial state/counter, captured for
        // the task the same way as the other `_for_task` clones above.
        let bootstrap_redial_attempts_for_task = Arc::clone(&bootstrap_redial_attempts);
        // Issue #1570: cloned in so the outbound-dial arm below can hand a
        // sender to `dial_ws_stream` (which threads it into
        // `handle_outbound_ws_stream`/`handle_outbound_ws_v1_stream` for
        // `HANDSHAKE_TIMEOUT` handling) — the original `cmd_tx` itself is
        // still needed, unmoved, for `Self { cmd_tx, .. }` below.
        let cmd_tx_for_task = cmd_tx.clone();
        // Periodic DHT-driven mesh discovery (issue #1073): captured before
        // `cfg` is otherwise consumed below (`cfg.network_id` moves into
        // `Self` at the end of this function).
        let enable_dht_providers = cfg.enable_dht_providers;
        // go `withTargetConnCount(n.config.GossipFanout)`: the outgoing
        // connections a mesh pass dials up to (issue #2742).
        let mesh_target = usize::try_from(cfg.gossip_fanout).unwrap_or(0);
        let dht_phonebook: Arc<Mutex<algo_p2p::mesh::DhtPhonebook>> = Arc::default();
        let dht_phonebook_for_task = Arc::clone(&dht_phonebook);
        // `EnableGossipService` (issue #1442): captured the same way as
        // `enable_dht_providers` above — consulted in the
        // `ConnectionEstablished` arm below.
        let enable_gossip_service = cfg.enable_gossip_service;
        // Issue #1443: captured the same way, consulted by the outbound
        // dial arm below to decide whether V22 is even attempted before
        // falling back to legacy V1.
        let disable_v22_protocol = cfg.disable_v22_protocol;
        let dns_bootstrap = cfg.dns_bootstrap.map(Arc::new);
        let relay_list_for_task = Arc::clone(&relay_list);
        // Transactions are validated on the caller's runtime: the verdict waits
        // for the pool, and this task must not.
        let validation_rt = tokio::runtime::Handle::current();
        let validations = Arc::new(tokio::sync::Semaphore::new(TX_VALIDATE_CONCURRENCY));
        let task = dedicated_rt_handle.spawn(async move {
            let mut dns_lookup_running = false;
            // The next pass is the one that uses what the last lookup found.
            let mut dns_just_found = false;
            // go `baseMesher` (issue #2742): one mesh pass schedule, the first
            // pass at once (see `MESH_THREAD_INTERVAL`).
            let mut mesh = algo_p2p::mesh::MeshSchedule::new(
                Instant::now(),
                MESH_THREAD_INTERVAL,
                algo_p2p::mesh::MeshRng::from_clock(),
            );
            let mut mesh_rng = algo_p2p::mesh::MeshRng::from_clock();
            // `P2pCommand::Stop`: no more dials, and the acknowledgement owed
            // once the last connection has closed.
            let mut bootstrap_redial_targets = bootstrap_redial_targets;
            let mut stop_acks: Vec<tokio::sync::oneshot::Sender<()>> = Vec::new();
            // The peers this node dials for gossip are protected (go
            // `serviceImpl.dialNode` -> `ConnManager().Protect(peer, cnmgrTag)`):
            // its bootstrap peers, dialed by `P2pTransport::start`, and the
            // peers its DHT Gossip-capability lookups discover. A stream
            // attempt that ends without a stream unprotects the peer, and
            // `closeWithoutStream` only ever closes protected peers (issue
            // #2739).
            {
                let mut guard = sp_for_task.lock().expect("stream_peers mutex poisoned");
                for (_, peer) in &bootstrap_redial_targets {
                    guard.protect(*peer);
                }
            }
            // Tracks this task's own in-flight DHT queries so the
            // `event = host.next_event()` arm below can recognize their
            // results as they stream in, without ever blocking this select
            // loop on a whole query the way `P2pHost::find_peers_for_capability`/
            // `find_closest_peers`'s own internal polling loops would (issue
            // #1073: this loop must keep processing every *other* event —
            // `ConnectionEstablished`, gossipsub messages, inbound streams —
            // concurrently with mesh discovery, which those blocking
            // helpers can't do since they hold `&mut host` exclusively
            // until their own query resolves).
            let mut pending_capability_queries: std::collections::HashMap<
                libp2p::kad::QueryId,
                algo_p2p::Capability,
            > = std::collections::HashMap::new();
            let mut pending_address_queries: std::collections::HashMap<
                libp2p::kad::QueryId,
                (PeerId, algo_p2p::Capability),
            > = std::collections::HashMap::new();
            // go `PeersForCapability`'s `n`: `GossipFanout` relays,
            // `numArchivalPeersToFind` archival nodes.
            let record_dht_peer = |pb: &Mutex<algo_p2p::mesh::DhtPhonebook>, cap: algo_p2p::Capability, peer: PeerId| {
                let mut pb = pb.lock().expect("dht_phonebook mutex poisoned");
                match cap {
                    algo_p2p::Capability::Gossip => pb.found_relay(peer, mesh_target),
                    algo_p2p::Capability::Archival => pb.found_archival(peer),
                    algo_p2p::Capability::Catchpoints => {}
                }
            };
            loop {
                let (mesh_wake_at, mesh_wake) = mesh.wake_at();
                tokio::select! {
                    // go `meshThread` -> `P2PNetwork.meshThreadInner`
                    // (issue #2742): refresh the phonebook from the DHT, close
                    // the dialed connections that never set up a gossip
                    // stream, re-trigger stream setup on connected
                    // phonebook peers without one, and dial phonebook relays
                    // up to `GossipFanout` outgoing connections. Nothing else
                    // dials a phonebook peer.
                    _ = tokio::time::sleep_until(tokio::time::Instant::from_std(mesh_wake_at)), if stop_acks.is_empty() => {
                        let now = Instant::now();
                        if mesh_wake == algo_p2p::mesh::MeshWake::EndPass {
                            // go `dialTimeout`: the pass stops waiting on its dials
                            let outgoing = outgoing_peer_count(&cp, &connection_is_dialer_for_task, &sp_for_task);
                            mesh.pass_ended(now, outgoing);
                            continue;
                        }
                        // go `refreshPeerStoreAddresses`:
                        // `PeersForCapability(p2p.Gossip, GossipFanout)` and
                        // `PeersForCapability(p2p.Archival, numArchivalPeersToFind)`
                        // DHT lookups. Their results arrive through the
                        // `host.next_event()` arm below, which lists them in the
                        // phonebook (`ReplacePeerList`, issue #2761) and dials
                        // the relays; lookups still pending from the previous
                        // pass are superseded.
                        //
                        // go `dnsLookupBootstrapPeers`: also the relays in the DNS
                        // bootstrap records. If they changed, another pass follows
                        // the lookup and dials them.
                        if let Some(dns) = dns_bootstrap
                            .as_ref()
                            .filter(|_| !dns_lookup_running && !dns_just_found)
                        {
                            dns_lookup_running = true;
                            let dns = Arc::clone(dns);
                            let cmd_tx = cmd_tx_for_task.clone();
                            tokio::spawn(async move {
                                let _ = cmd_tx.send(P2pCommand::DnsRelays(dns.lookup().await));
                            });
                        }
                        dns_just_found = false;
                        if enable_dht_providers {
                            dht_phonebook_for_task
                                .lock()
                                .expect("dht_phonebook mutex poisoned")
                                .begin_pass();
                            pending_capability_queries.clear();
                            for cap in [algo_p2p::Capability::Gossip, algo_p2p::Capability::Archival] {
                                pending_capability_queries.insert(host.start_capability_discovery(cap), cap);
                            }
                        }
                        // go v5.1.1 `DialPeersUntilTargetCount` ->
                        // `closeWithoutStream`: a protected connection we dialed
                        // that has not set up a gossip stream in time gives its
                        // place to another peer.
                        let outbound: Vec<PeerId> = {
                            let is_dialer = connection_is_dialer_for_task
                                .lock()
                                .expect("connection_is_dialer mutex poisoned");
                            cp.lock()
                                .expect("connected_peers mutex poisoned")
                                .iter()
                                .filter(|p| is_dialer.get(*p).copied().unwrap_or(false))
                                .copied()
                                .collect()
                        };
                        // go `GetAddresses(.., RelayRole)`: the bootstrap peers
                        // (persistent), the DNS relays and the DHT relays
                        // (issue #2761).
                        let bootstrap = relay_list_for_task.peers();
                        let dns_relays = relay_list_for_task.dns();
                        let phonebook = algo_p2p::mesh::phonebook_relays(
                            &bootstrap,
                            dht_phonebook_for_task
                                .lock()
                                .expect("dht_phonebook mutex poisoned")
                                .relays(),
                            local_peer_id,
                            usize::MAX,
                        );
                        let (stale, retrigger, kept) = {
                            let mut guard = sp_for_task
                                .lock()
                                .expect("stream_peers mutex poisoned");
                            let dialed = guard.protected_of(&outbound);
                            let stale = guard.close_without_stream(&dialed, now, STREAM_SETUP_TIMEOUT);
                            // go: a phonebook peer already connected outbound but
                            // not protected (its stream attempt ended without a
                            // stream) is protected again and gets a new attempt
                            // (issue #2739); one closed in this pass is not.
                            let retrigger = guard.retrigger(&phonebook, &outbound, &stale);
                            for peer_id in &retrigger {
                                guard.begin_peer_attempt(*peer_id);
                            }
                            let kept = dialed.len() - stale.len();
                            (stale, retrigger, kept)
                        };
                        for peer_id in &stale {
                            tracing::info!(%peer_id, "P2P: no gossip stream after {STREAM_SETUP_TIMEOUT:?}, closing the connection");
                            host.disconnect_peer(*peer_id);
                        }
                        let num_outgoing = kept + retrigger.len();
                        for peer_id in retrigger {
                            tracing::debug!(%peer_id, "P2P: connected phonebook peer has no gossip stream, opening one");
                            tokio::spawn(dial_ws_stream(
                                peer_id,
                                stream_control.clone(),
                                disable_v22_protocol,
                                our_ws_headers.clone(),
                                our_features,
                                Arc::clone(&mux),
                                Arc::clone(&sp_for_task),
                                Arc::clone(&gen_counter_for_task),
                                cmd_tx_for_task.clone(),
                                true,
                            ));
                        }
                        // go `GetAddresses(GossipFanout, RelayRole)` and the dial
                        // loop: skip the peers closed in this pass and the ones
                        // already connected.
                        let selected = algo_p2p::mesh::shuffle_select(&phonebook, mesh_target, &mut mesh_rng);
                        let connected: Vec<PeerId> = cp
                            .lock()
                            .expect("connected_peers mutex poisoned")
                            .iter()
                            .filter(|p| !stale.contains(p))
                            .copied()
                            .collect();
                        let to_dial = algo_p2p::mesh::peers_to_dial(
                            &selected,
                            mesh_target,
                            num_outgoing,
                            &stale,
                            &connected,
                            local_peer_id,
                        );
                        let mut issued = Vec::new();
                        for peer_id in to_dial {
                            // go `serviceImpl.dialNode` protects the peer before
                            // dialing it (issue #2739) and unprotects it when the
                            // dial fails.
                            sp_for_task
                                .lock()
                                .expect("stream_peers mutex poisoned")
                                .protect(peer_id);
                            // a bootstrap peer at its configured address, a DHT
                            // relay at the addresses the DHT gave the swarm
                            let addr = bootstrap_redial_targets
                                .iter()
                                .find(|(_, p)| *p == peer_id)
                                .map(|(addr, _)| split_peer_id(addr).0)
                                .or_else(|| {
                                    let relay = dns_relays.iter().find(|(p, _)| *p == peer_id);
                                    relay.map(|(_, addr)| addr.clone())
                                });
                            let dialed = match addr {
                                Some(addr) => host.dial_known_peer(peer_id, addr),
                                None => host.dial_peer(peer_id),
                            };
                            match dialed {
                                Ok(()) => {
                                    tracing::debug!(%peer_id, "P2P: mesh pass dialing phonebook peer");
                                    bootstrap_redial_attempts_for_task.fetch_add(1, AtomicOrdering::Relaxed);
                                    issued.push(peer_id);
                                }
                                // already connected or being dialed (e.g. by the DHT)
                                Err(e) => tracing::debug!(%peer_id, error = %e, "P2P: mesh pass did not dial phonebook peer"),
                            }
                        }
                        if mesh.pass_started(now, issued) {
                            let outgoing = outgoing_peer_count(&cp, &connection_is_dialer_for_task, &sp_for_task);
                            mesh.pass_ended(now, outgoing);
                        }
                    }
                    event = host.next_event() => {
                        // Issue #1073: drive the non-blocking discover-then-dial
                        // pipeline off of whichever DHT query progress events
                        // this task itself started above — checked before the
                        // large per-event-type match below since neither of
                        // these query kinds needs any of that match's other
                        // handling (they're `Kad` events, disjoint from the
                        // `ConnectionEstablished`/gossipsub/etc. arms there).
                        if let SwarmEvent::Behaviour(P2pBehaviourEvent::Kad(libp2p::kad::Event::OutboundQueryProgressed {
                            id,
                            result: libp2p::kad::QueryResult::GetProviders(Ok(libp2p::kad::GetProvidersOk::FoundProviders { providers, .. })),
                            step,
                            ..
                        })) = &event
                        {
                            if let Some(cap) = pending_capability_queries.get(id).copied() {
                                for peer_id in providers {
                                    let peer_id = *peer_id;
                                    if peer_id == local_peer_id {
                                        continue;
                                    }
                                    if cp.lock().expect("connected_peers mutex poisoned").contains(&peer_id) {
                                        // connected, so its address is known
                                        record_dht_peer(&dht_phonebook_for_task, cap, peer_id);
                                    } else {
                                        // Resolve this discovered peer's dialable
                                        // address (a bare `GetProviders` result
                                        // carries no address, see
                                        // `P2pHost::find_peers_for_capability`'s doc
                                        // comment) via a follow-up closest-peers
                                        // lookup — its own progress event (below)
                                        // both registers the address (generically,
                                        // via `P2pHost::next_event`) and signals
                                        // when it's safe to dial.
                                        let query = host.start_closest_peers_lookup(peer_id);
                                        pending_address_queries.insert(query, (peer_id, cap));
                                    }
                                }
                                if step.last {
                                    pending_capability_queries.remove(id);
                                }
                            }
                        }
                        if let SwarmEvent::Behaviour(P2pBehaviourEvent::Kad(libp2p::kad::Event::OutboundQueryProgressed {
                            id,
                            result: libp2p::kad::QueryResult::GetClosestPeers(_),
                            step,
                            ..
                        })) = &event
                        {
                            if step.last {
                                let resolved = pending_address_queries.remove(id);
                                if let Some((peer_id, cap)) = resolved {
                                    record_dht_peer(&dht_phonebook_for_task, cap, peer_id);
                                }
                                // a relay is dialed as go's pass dials the
                                // refreshed `RelayRole` list, while the node has
                                // fewer than `GossipFanout` outgoing connections
                                // (`DialPeersUntilTargetCount`); an archival
                                // node is only listed
                                let outbound = {
                                    let is_dialer = connection_is_dialer_for_task
                                        .lock()
                                        .expect("connection_is_dialer mutex poisoned");
                                    cp.lock()
                                        .expect("connected_peers mutex poisoned")
                                        .iter()
                                        .filter(|p| is_dialer.get(*p).copied().unwrap_or(false))
                                        .count()
                                };
                                if let Some((peer_id, algo_p2p::Capability::Gossip)) =
                                    resolved.filter(|_| outbound < mesh_target)
                                {
                                    // `dial_peer`'s own default
                                    // `PeerCondition::DisconnectedAndNotDialing`
                                    // already skips a peer this host is already
                                    // connected to or mid-dialing (e.g. a
                                    // concurrent `bootstrap_dht` self-heal beat
                                    // this to it), so no extra bookkeeping is
                                    // needed here beyond that.
                                    match host.dial_peer(peer_id) {
                                        Ok(()) => {
                                            sp_for_task
                                                .lock()
                                                .expect("stream_peers mutex poisoned")
                                                .protect(peer_id);
                                            tracing::info!(%peer_id, "P2P: dialing peer discovered via DHT Gossip-capability lookup")
                                        }
                                        Err(e) => tracing::debug!(%peer_id, error = %e, "P2P: skipped dialing DHT-discovered peer"),
                                    }
                                }
                            }
                        }
                        match event {
                            SwarmEvent::NewListenAddr { address, .. } => {
                                la.lock().expect("listen_addrs mutex poisoned").push(address);
                            }
                            SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, .. } => {
                                // A mesh pass dial connected: go's blocking
                                // `dialNode` returns, and the pass ends once
                                // its last dial has (issue #2742).
                                if mesh.dial_resolved(&peer_id) {
                                    let outgoing = outgoing_peer_count(&cp, &connection_is_dialer_for_task, &sp_for_task);
                                    mesh.pass_ended(Instant::now(), outgoing);
                                }
                                // A stopping transport takes no new peers.
                                if !stop_acks.is_empty() {
                                    host.disconnect_peer(peer_id);
                                }
                                // go v5.1.1 `gsPeer.RoutingAddr`: the IP the peer
                                // is connected from (used to key the proposal
                                // queue's fairness); a connection without one
                                // keeps the peer-ID fallback.
                                match routing_addr_of_multiaddr(endpoint.get_remote_address()) {
                                    Some(routing) => sp_for_task
                                        .lock()
                                        .expect("stream_peers mutex poisoned")
                                        .set_routing_addr(peer_id, routing),
                                    None => sp_for_task
                                        .lock()
                                        .expect("stream_peers mutex poisoned")
                                        .clear_routing_addr(&peer_id),
                                }

                                // Connection-identity dedup (issue #952):
                                // go's `baseWsStreamHandler` runs
                                // `identityTracker.setIdentity(wsp)` keyed
                                // by the peer's own public key — already
                                // 1:1 with `PeerId` here (Noise
                                // cryptographically binds the two; see
                                // `identity_tracker`'s doc comment). A
                                // `false` result means a *different*,
                                // already-established `ConnectionId` for
                                // this same `PeerId` exists (e.g. both
                                // sides dialed each other at once) — close
                                // this redundant one immediately, mirroring
                                // go's `stream.Close()` on the loser, and
                                // skip opening a second `/algorand-ws`
                                // stream for it.
                                let is_new_identity = identity_tracker_for_task
                                    .lock()
                                    .expect("identity_tracker mutex poisoned")
                                    .set_identity(peer_id, connection_id);
                                if !is_new_identity {
                                    tracing::debug!(
                                        %peer_id, ?connection_id,
                                        "P2P: closing redundant connection — identity already claimed by another connection to this peer"
                                    );
                                    let _ = host.close_connection(connection_id);
                                    continue;
                                }

                                // Cross-transport duplicate-identity dedup
                                // (issue #1445): only reached once this is a
                                // genuinely *new* `PeerId` for this P2P leg
                                // (the intra-P2P check above passed). If a
                                // dedup hook is configured (`Hybrid` mode)
                                // and this peer's public key — recoverable
                                // directly from `PeerId` since libp2p's
                                // Noise handshake authenticates it and small
                                // (Ed25519) keys are inlined into the peer
                                // ID itself, see `peer_id_to_verifying_key` —
                                // is already claimed by a connection on the
                                // *other* transport leg (the WS leg, tagged
                                // `IdentityLeg::Ws`), this P2P connection is
                                // the redundant one: close it and don't open
                                // an `/algorand-ws` stream for it either.
                                if let Some(hook) = identity_dedup_hook_for_task
                                    .lock()
                                    .expect("identity_dedup_hook mutex poisoned")
                                    .clone()
                                {
                                    if let Some(verifying_key) = peer_id_to_verifying_key(&peer_id)
                                    {
                                        if !hook.claim(&peer_id.to_string(), verifying_key) {
                                            tracing::info!(
                                                %peer_id, ?connection_id,
                                                "P2P: closing connection — identity already \
                                                 claimed by another connection on a different \
                                                 transport leg"
                                            );
                                            identity_tracker_for_task
                                                .lock()
                                                .expect("identity_tracker mutex poisoned")
                                                .remove_identity(&peer_id, &connection_id);
                                            let _ = host.close_connection(connection_id);
                                            continue;
                                        }
                                    }
                                }

                                cp.lock().expect("connected_peers mutex poisoned").push(peer_id);
                                // Issue #1570: record purely for the
                                // `/algorand-ws` handshake role decision —
                                // see `connection_is_dialer`'s doc comment.
                                connection_is_dialer_for_task
                                    .lock()
                                    .expect("connection_is_dialer mutex poisoned")
                                    .insert(peer_id, endpoint.is_dialer());

                                // `EnableGossipService` (issue #1442): mirrors
                                // go's `streamManager.Connected`'s own
                                // `conn.Stat().Direction == network.DirInbound
                                // && !n.allowIncomingGossip` check — a
                                // connection this node did not dial (the
                                // remote peer dialed us) is never allowed to
                                // become an `/algorand-ws/2.2.0` peer while
                                // our gossip service is disabled, even though
                                // the raw libp2p connection itself (tracked
                                // in `connected_peers` above) still stands.
                                // The other direction (we dialed out) is
                                // unaffected — matches go's test names this
                                // mirrors (`TestP2PEnableGossipService_
                                // NodeDisable`/`_BothDisable`): a
                                // gossip-disabled node can still dial out and
                                // gossip normally, it just refuses unsolicited
                                // inbound gossip connections.
                                if !enable_gossip_service && !endpoint.is_dialer() {
                                    blocked_inbound_gossip_peers_for_task
                                        .lock()
                                        .expect("blocked_inbound_gossip_peers mutex poisoned")
                                        .insert(peer_id);
                                    tracing::debug!(
                                        %peer_id,
                                        "P2P: not opening algorand-ws stream on inbound connection — EnableGossipService is false"
                                    );
                                    continue;
                                }

                                // Which side opens the `/algorand-ws/2.2.0`
                                // stream is decided by peer-ID order, not by
                                // which side physically dialed the TCP
                                // connection — go: `streamManager.Connected`'s
                                // `if localPeer > remotePeer { ignore }`
                                // ("ensure that only one of the peers
                                // initiates the stream"). A libp2p stream
                                // can be opened over an already-established
                                // connection regardless of which side
                                // originally dialed it, so the numerically
                                // lower `PeerId` always opens it — even when
                                // that side is the one that *accepted* the
                                // inbound TCP connection.
                                if should_initiate_stream(&local_peer_id, &peer_id) {
                                    // Go: `handleConnected`'s pre-flight
                                    // guard — skip re-opening a stream to a
                                    // peer we already have a live one with
                                    // (e.g. a second `ConnectionEstablished`
                                    // for a peer whose first connection's
                                    // stream is still up).
                                    let should_skip = sp_for_task
                                        .lock()
                                        .expect("stream_peers mutex poisoned")
                                        .should_skip_dial(&peer_id);
                                    if should_skip {
                                        tracing::debug!(%peer_id, "P2P: already have a live algorand-ws stream, skipping dial");
                                    } else {
                                        sp_for_task
                                            .lock()
                                            .expect("stream_peers mutex poisoned")
                                            .begin_peer_attempt(peer_id);
                                        let control = stream_control.clone();
                                        let mux = Arc::clone(&mux);
                                        let sp = Arc::clone(&sp_for_task);
                                        let gen_counter = Arc::clone(&gen_counter_for_task);
                                        let headers = our_ws_headers.clone();
                                        let cmd_tx = cmd_tx_for_task.clone();
                                        // Issue #1570: whether *we* dialed
                                        // this raw connection — decides the
                                        // `/algorand-ws` handshake
                                        // read/write order, independent of
                                        // `should_initiate_stream`'s
                                        // peer-ID-based decision to open
                                        // this substream at all (see
                                        // `connection_is_dialer`'s doc
                                        // comment).
                                        let we_dialed_connection = endpoint.is_dialer();
                                        tokio::spawn(dial_ws_stream(
                                            peer_id,
                                            control,
                                            disable_v22_protocol,
                                            headers,
                                            our_features,
                                            mux,
                                            sp,
                                            gen_counter,
                                            cmd_tx,
                                            we_dialed_connection,
                                        ));
                                    }
                                }
                            }
                            SwarmEvent::ConnectionClosed { peer_id, connection_id, num_established, .. } => {
                                identity_tracker_for_task
                                    .lock()
                                    .expect("identity_tracker mutex poisoned")
                                    .remove_identity(&peer_id, &connection_id);
                                // Issue #1445: release this connection's
                                // cross-transport identity claim (if any),
                                // so a future connection (e.g. this peer
                                // reconnecting) can claim it again.
                                if let Some(hook) = identity_dedup_hook_for_task
                                    .lock()
                                    .expect("identity_dedup_hook mutex poisoned")
                                    .clone()
                                {
                                    if let Some(verifying_key) = peer_id_to_verifying_key(&peer_id)
                                    {
                                        hook.release(&peer_id.to_string(), &verifying_key);
                                    }
                                }
                                cp.lock()
                                    .expect("connected_peers mutex poisoned")
                                    .retain(|p| *p != peer_id);
                                sp_for_task
                                    .lock()
                                    .expect("stream_peers mutex poisoned")
                                    .remove_stream(&peer_id);
                                if num_established == 0 {
                                    sp_for_task
                                        .lock()
                                        .expect("stream_peers mutex poisoned")
                                        .clear_routing_addr(&peer_id);
                                }
                                // Issue #1442: drop any stale block entry so
                                // a later reconnect (e.g. after this peer
                                // starts dialing *us* instead, or after our
                                // own `EnableGossipService` is reconfigured
                                // across a restart) is re-evaluated fresh
                                // rather than permanently blocked from this
                                // one earlier inbound connection.
                                blocked_inbound_gossip_peers_for_task
                                    .lock()
                                    .expect("blocked_inbound_gossip_peers mutex poisoned")
                                    .remove(&peer_id);
                                connection_is_dialer_for_task
                                    .lock()
                                    .expect("connection_is_dialer mutex poisoned")
                                    .remove(&peer_id);
                                // go `removePeer` / `peerRemoteClose`: a
                                // closed connection triggers no dial; the next
                                // mesh pass dials a phonebook peer again
                                // (issue #2742).
                                if !stop_acks.is_empty()
                                    && cp.lock().expect("connected_peers mutex poisoned").is_empty()
                                {
                                    for ack in stop_acks.drain(..) {
                                        let _ = ack.send(());
                                    }
                                    break;
                                }
                            }
                            SwarmEvent::Behaviour(P2pBehaviourEvent::Gossipsub(
                                gossipsub::Event::Message {
                                    propagation_source,
                                    message_id,
                                    message,
                                },
                            )) => {
                                let tag = topic_to_tag(message.topic.as_str());
                                // go `txTopicValidator`: a transaction is
                                // forwarded only once the pool has it.
                                if tag == Some(Tag::Transaction) {
                                    let Ok(permit) = Arc::clone(&validations).try_acquire_owned() else {
                                        host.report_message_validation_result(
                                            &message_id,
                                            &propagation_source,
                                            MessageValidationResult::Ignore,
                                        );
                                        continue;
                                    };
                                    let (routing_addr, has_stream) = {
                                        let streams = sp_for_task.lock().expect("stream_peers mutex poisoned");
                                        (
                                            streams.routing_addr(&propagation_source),
                                            streams.has_stream(&propagation_source),
                                        )
                                    };
                                    let dialed = has_stream
                                        && connection_is_dialer_for_task
                                            .lock()
                                            .expect("connection_is_dialer mutex poisoned")
                                            .get(&propagation_source)
                                            .copied()
                                            .unwrap_or(false);
                                    let msg = IncomingMessage::new(
                                        Tag::Transaction,
                                        message.data,
                                        propagation_source.to_string(),
                                        crate::timefmt::now_unix_nanos(),
                                    )
                                    .with_routing_addr(routing_addr)
                                    // the node also dials peers it found through
                                    // the DHT, so a dialed peer counts as outgoing
                                    // only if it is in the relay list
                                    .with_outgoing(
                                        dialed && relay_list_for_task.contains(&propagation_source),
                                    );
                                    let mux = Arc::clone(&mux);
                                    let cmd_tx = cmd_tx_for_task.clone();
                                    validation_rt.spawn(async move {
                                        let action = mux.validate_handle(msg).await.action;
                                        let _ = cmd_tx.send(P2pCommand::Validated {
                                            message_id,
                                            source: propagation_source,
                                            action,
                                        });
                                        drop(permit);
                                    });
                                    continue;
                                }
                                // Agreement messages: accepted before they are
                                // handled. go does not carry them over pubsub.
                                host.report_message_validation_result(
                                    &message_id,
                                    &propagation_source,
                                    MessageValidationResult::Accept,
                                );
                                if let Some(tag) = tag {
                                    let msg = IncomingMessage::new(
                                        tag,
                                        message.data,
                                        propagation_source.to_string(),
                                        crate::timefmt::now_unix_nanos(),
                                    )
                                    .with_routing_addr(
                                        sp_for_task
                                            .lock()
                                            .expect("stream_peers mutex poisoned")
                                            .routing_addr(&propagation_source),
                                    );
                                    let out = mux.handle(msg).await;
                                    // Issue #1491: a registered handler may
                                    // return `ForwardingPolicy::Disconnect`,
                                    // handled as `wsPeer` does on the
                                    // WS-gossip transport.
                                    if out.action == ForwardingPolicy::Disconnect {
                                        tracing::info!(
                                            peer = %propagation_source,
                                            tag = %tag,
                                            "P2P gossipsub: handler requested disconnect"
                                        );
                                        host.disconnect_peer(propagation_source);
                                    }
                                }
                            }
                            // A failed dial (connection refused, timeout,
                            // no route) is logged, so a persistently failing
                            // phonebook dial is diagnosable (issue #1570).
                            SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                                tracing::debug!(
                                    peer_id = ?peer_id,
                                    error = %error,
                                    "P2P: outbound dial failed"
                                );
                                // A mesh pass dial failed: go `dialNode`
                                // unprotects the peer, and the pass ends once
                                // its last dial has (issue #2742).
                                if let Some(peer_id) = peer_id.filter(|p| mesh.awaits(p)) {
                                    if !cp.lock().expect("connected_peers mutex poisoned").contains(&peer_id) {
                                        sp_for_task
                                            .lock()
                                            .expect("stream_peers mutex poisoned")
                                            .unprotect(&peer_id);
                                    }
                                    if mesh.dial_resolved(&peer_id) {
                                        let outgoing = outgoing_peer_count(&cp, &connection_is_dialer_for_task, &sp_for_task);
                                        mesh.pass_ended(Instant::now(), outgoing);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    cmd = cmd_rx.recv() => {
                        match cmd {
                            Some(P2pCommand::Publish(topic, data)) => {
                                if let Err(e) = host.gossipsub_publish(topic, data) {
                                    tracing::debug!(topic, error = %e, "P2P publish failed");
                                }
                            }
                            Some(P2pCommand::SetTxGossip(want)) => {
                                // Issue #1221: the actual gossipsub
                                // subscribe/unsubscribe call — `host` only
                                // lives inside this task, so
                                // `on_network_advance` (sync, called from
                                // outside) can only get here via `cmd_tx`.
                                let result = if want {
                                    host.gossipsub_subscribe(algo_p2p::TX_TOPIC)
                                } else {
                                    host.gossipsub_unsubscribe(algo_p2p::TX_TOPIC)
                                };
                                if let Err(e) = result {
                                    tracing::warn!(
                                        want_tx_gossip = want,
                                        error = %e,
                                        "P2P: failed to update TX gossipsub subscription"
                                    );
                                }
                            }
                            #[cfg(test)]
                            Some(P2pCommand::QueryGossipsubSubscribed(topic, reply)) => {
                                let _ = reply.send(host.gossipsub_is_subscribed(topic));
                            }
                            #[cfg(test)]
                            Some(P2pCommand::QueryWorkerThreadName(reply)) => {
                                let _ = reply.send(
                                    std::thread::current().name().map(str::to_string),
                                );
                            }
                            Some(P2pCommand::ReconnectBootstrapPeers) => {
                                mesh.request(Instant::now());
                            }
                            Some(P2pCommand::DnsRelays(relays)) => {
                                dns_lookup_running = false;
                                // go keeps the earlier relays when a lookup finds none
                                if !relays.is_empty() && relay_list_for_task.set_dns(relays) {
                                    dns_just_found = true;
                                    mesh.request(Instant::now());
                                }
                            }
                            Some(P2pCommand::Validated { message_id, source, action }) => {
                                let verdict = match action {
                                    ForwardingPolicy::Accept => MessageValidationResult::Accept,
                                    ForwardingPolicy::Disconnect => MessageValidationResult::Reject,
                                    _ => MessageValidationResult::Ignore,
                                };
                                host.report_message_validation_result(&message_id, &source, verdict);
                                // Issue #1491: go lowers the peer's gossipsub score
                                // for a rejected message; without peer scores the
                                // peer is disconnected.
                                if action == ForwardingPolicy::Disconnect {
                                    tracing::info!(peer = %source, "P2P gossipsub: transaction rejected, disconnecting");
                                    host.disconnect_peer(source);
                                }
                            }
                            Some(P2pCommand::DisconnectPeer(peer_id)) => {
                                host.disconnect_peer(peer_id);
                            }
                            Some(P2pCommand::Stop(ack)) => {
                                bootstrap_redial_targets.clear();
                                validations.close();
                                let peers = cp
                                    .lock()
                                    .expect("connected_peers mutex poisoned")
                                    .clone();
                                if peers.is_empty() && stop_acks.is_empty() {
                                    let _ = ack.send(());
                                    break;
                                }
                                for peer_id in peers {
                                    host.disconnect_peer(peer_id);
                                }
                                stop_acks.push(ack);
                            }
                            None => break,
                        }
                    }
                }
            }
        });

        Ok(Self {
            peer_id,
            relay_list,
            dht_phonebook,
            identity_signing_key,
            network_id: cfg.network_id,
            listen_addrs,
            connected_peers,
            multiplexer,
            cmd_tx,
            stream_peers,
            identity_tracker,
            identity_dedup_hook,
            http_router,
            http_stream_control,
            network_advance_monitor: Arc::new(std::sync::Mutex::new(NetworkAdvanceMonitor::new())),
            relay_messages: cfg.relay_messages,
            force_fetch_transactions: cfg.force_fetch_transactions,
            node_info: Arc::new(std::sync::Mutex::new(None)),
            want_tx_gossip: Arc::new(AtomicU8::new(want_tx_gossip_seed)),
            bootstrap_redial_attempts,
            _task: task,
        })
    }

    /// This transport's libp2p `PeerId`.
    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Test-only introspection: the phonebook dials this transport's mesh
    /// passes have issued so far (issues #1570, #2742).
    #[cfg(test)]
    pub fn test_bootstrap_redial_attempts(&self) -> usize {
        self.bootstrap_redial_attempts
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Test-only: force-close this transport's connection to `peer`,
    /// simulating a real network-level disconnect (issue #1570) so a test
    /// can assert the redial path fires without needing an actual dropped
    /// TCP connection.
    #[cfg(test)]
    pub fn test_force_disconnect(&self, peer: PeerId) {
        let _ = self.cmd_tx.send(P2pCommand::DisconnectPeer(peer));
    }

    /// This transport's Ed25519 identity-signing key — the same key
    /// [`P2pTransport::peer_id`] is derived from
    /// (`algo_p2p::to_identity_signing_key`). Exposed so `Hybrid`-mode
    /// startup (`participate.rs`) can hand it to
    /// [`crate::commands::dual_gossip_node::DualGossipNode`], which drives
    /// `algo_network::identity`'s netidentity challenge/response/
    /// verification scheme with it on the WS leg — mirroring go's
    /// `NewHybridP2PNetwork`, which signs its WS network's identity
    /// challenges with `p2pnet.PeerIDSigner()` (`network/hybridNetwork.go:73`,
    /// issue #1133).
    pub fn identity_signing_key(&self) -> ed25519_dalek::SigningKey {
        self.identity_signing_key.clone()
    }

    /// Configure the cross-transport duplicate-identity hook (issue
    /// #1445), consulted on every new `PeerId` connection this transport
    /// establishes (after this leg's own intra-P2P `identity_tracker`
    /// dedup already accepted it). `participate.rs`'s `Hybrid`-mode
    /// construction wires this to the same
    /// `dual_gossip_node::HybridIdentityCoordinator` (via a
    /// `dual_gossip_node::LegIdentityDedupHook` tagged `IdentityLeg::P2p`)
    /// that `algo_network::WebsocketNetwork::set_identity` is wired to for
    /// the WS leg — both consulting the same shared claim table is what
    /// makes cross-transport dedup work at all.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn set_identity_dedup_hook(&self, hook: Arc<dyn IdentityDedupHook>) {
        *self
            .identity_dedup_hook
            .lock()
            .expect("identity_dedup_hook mutex poisoned") = Some(hook);
    }

    /// Addresses this host has confirmed it is listening on (populated as
    /// `NewListenAddr` events arrive from the background task — may be
    /// empty immediately after `start()` returns if no listen address was
    /// configured, or briefly while the first listen address is still
    /// being confirmed).
    pub fn listen_addrs(&self) -> Vec<Multiaddr> {
        self.listen_addrs
            .lock()
            .expect("listen_addrs mutex poisoned")
            .clone()
    }

    /// Whether this host has bound at least one listen address (i.e. it is
    /// dialable, not outbound-only).
    pub fn is_listening(&self) -> bool {
        !self.listen_addrs().is_empty()
    }

    /// Currently connected peer count. Exercised directly by this module's
    /// own tests; also reachable indirectly via `GossipNode::get_peers`.
    pub fn connected_peer_count(&self) -> usize {
        self.connected_peers
            .lock()
            .expect("connected_peers mutex poisoned")
            .len()
    }

    /// Number of peers with a currently-established `/algorand-ws/2.2.0`
    /// stream (issue #560) — exercised by this module's own tests and by
    /// the live go-algorand interop test
    /// (`bin/algod-rust/tests/p2p_go_algorand_interop.rs`) to observe that
    /// the handshake actually completed against a real peer, not just that
    /// the raw libp2p connection came up.
    pub fn stream_peer_count(&self) -> usize {
        self.stream_peers
            .lock()
            .expect("stream_peers mutex poisoned")
            .len()
    }

    /// Every currently-established `/algorand-ws/2.2.0` stream peer, as
    /// [`UnicastPeer`]s a [`algo_rest_client::GossipBlockSource`]-style
    /// catch-up fetcher can send `UniEnsBlockReq` requests to and await a
    /// correlated `TopicMsgResp` from (issue #591) — the P2P-transport
    /// equivalent of `WebsocketNetwork::get_unicast_peers()`. Empty until at
    /// least one peer's stream handshake completes.
    pub fn unicast_peers(&self) -> Vec<Arc<dyn UnicastPeer>> {
        let manager = self
            .stream_peers
            .lock()
            .expect("stream_peers mutex poisoned");
        manager
            .iter()
            .map(|(peer_id, handle)| {
                Arc::new(P2pUnicastPeer {
                    routing: manager.routing_addr(peer_id),
                    peer_id_str: peer_id.to_string(),
                    tx: handle.tx.clone(),
                    request_tracker: Arc::clone(&handle.request_tracker),
                    request_timeout: DEFAULT_REQUEST_TIMEOUT,
                }) as Arc<dyn UnicastPeer>
            })
            .collect()
    }

    /// go `P2PNetwork.GetPeers(PeersPhonebookRelays)`
    /// (`network/p2pNetwork.go:806-823`): the peerstore's relay-role peers
    /// other than this node, connected or not, as peer IDs. Their HTTP
    /// client runs over libp2p `/http/1.1` streams ([`P2pHttpPeerTransport`]),
    /// so the catchup service can fetch blocks from them without a gossip
    /// stream (issue #2750).
    ///
    /// The relays are the bootstrap peers, and the DNS relays and DHT `Gossip`
    /// peers the mesh passes found (issue #2761).
    pub fn phonebook_relay_peers(&self) -> Vec<String> {
        const MAX_NODES: usize = 100;
        let dht = self
            .dht_phonebook
            .lock()
            .expect("dht_phonebook mutex poisoned");
        algo_p2p::mesh::phonebook_relays(
            &self.relay_list.peers(),
            dht.relays(),
            self.peer_id,
            MAX_NODES,
        )
        .iter()
        .map(|peer| peer.to_string())
        .collect()
    }

    /// go `P2PNetwork.GetPeers(PeersPhonebookArchivalNodes)`
    /// (`network/p2pNetwork.go:824-841`): the DHT `Archival` peers the mesh
    /// passes found (`GetAddresses(numArchivalPeersToFind, ArchivalRole)`),
    /// other than this node, as peer IDs (issue #2761).
    pub fn phonebook_archival_peers(&self) -> Vec<String> {
        self.dht_phonebook
            .lock()
            .expect("dht_phonebook mutex poisoned")
            .archival()
            .iter()
            .filter(|peer| **peer != self.peer_id)
            .take(algo_p2p::mesh::NUM_ARCHIVAL_PEERS_TO_FIND)
            .map(|peer| peer.to_string())
            .collect()
    }

    /// Test-only: put `relays` and `archival` in the DHT part of the
    /// phonebook, as a mesh pass's lookups would.
    #[cfg(test)]
    pub fn test_set_dht_phonebook(&self, relays: &[PeerId], archival: &[PeerId]) {
        let mut pb = self
            .dht_phonebook
            .lock()
            .expect("dht_phonebook mutex poisoned");
        pb.begin_pass();
        for p in relays {
            pb.found_relay(*p, usize::MAX);
        }
        for p in archival {
            pb.found_archival(*p);
        }
    }

    /// go `P2PNetwork.IsUnlistedPeer`: whether `sender`, the sender of a
    /// message, is a P2P peer whose peer ID is in neither the configured
    /// phonebook nor the DNS bootstrap records. False for the address of a
    /// WebSocket peer.
    pub fn is_unlisted_peer(&self, sender: &str) -> bool {
        sender
            .parse::<PeerId>()
            .is_ok_and(|peer| !self.relay_list.contains(&peer))
    }

    /// `peer`'s routing address: the IP of its connection, else its peer ID
    /// bytes (go v5.1.1 `gsPeer.RoutingAddr`).
    pub fn routing_addr_of_peer(&self, peer: &PeerId) -> Vec<u8> {
        self.stream_peers
            .lock()
            .expect("stream_peers mutex poisoned")
            .routing_addr(peer)
    }

    /// The [`Multiplexer`] inbound gossipsub messages (for topics this
    /// transport subscribes to — TX/AV/PP/VB) are dispatched to. Callers
    /// register handlers here the same way they register on
    /// `WebsocketNetwork::multiplexer()`.
    pub fn multiplexer(&self) -> &Arc<Multiplexer> {
        &self.multiplexer
    }

    /// Open an outbound `/algorand-http/1.0.0` stream to `peer` (issue
    /// #1024) — the client-side counterpart of the HTTP-serving accept-loop
    /// [`P2pTransport::start`] spawns, for a caller that wants to speak the
    /// P2P-transport HTTP-over-libp2p-stream protocol directly: write a raw
    /// HTTP/1.1 request onto the returned stream and read a raw HTTP/1.1
    /// response back, exactly as go's `p2pHTTPRoundTripper`
    /// (`network/p2p/http.go`) does over its own per-request stream. Used by
    /// [`P2pHttpPeerTransport`] (issue #1127, catchpoint HEAD-probe/download
    /// over P2P) and this module's own tests; a future
    /// `BlockServiceCustomFallbackEndpoints`-style P2P redirect-follow
    /// client (noted as unblocked by issue #955/#1024) would use the same
    /// entry point.
    #[allow(dead_code)]
    pub async fn open_http_stream(&self, peer: PeerId) -> Result<P2pRawStream, anyhow::Error> {
        self.http_stream_control
            .clone()
            // go's client opens `/http/1.1` (`p2pHTTPRoundTripper`), issue #2707.
            .open_stream(peer, LIBP2P_HTTP_PROTOCOL)
            .await
            .map_err(|e| anyhow::anyhow!("failed to open P2P HTTP stream to {peer}: {e}"))
    }

    /// Registers the [`NodeInfo`] oracle consulted by the `wantTXGossip`
    /// role-transition refresh (issue #1221, reusing issue #1156's
    /// `ws_network.rs` precedent — see [`NodeInfo`]'s doc comment there).
    /// Not calling this leaves this transport behaving like go's
    /// `nopeNodeInfo` fallback (never participating).
    ///
    /// `participate` registers its participation-key oracle here (issue
    /// #2150); call [`Self::refresh_want_tx_gossip`] afterwards to apply it
    /// without waiting for the first `on_network_advance`.
    pub fn set_node_info(&self, node_info: Arc<dyn NodeInfo>) {
        *self.node_info.lock().expect("node_info lock poisoned") = Some(node_info);
    }

    /// Whether this node currently holds live participation keys, per the
    /// registered [`NodeInfo`] oracle (`false` if none is registered).
    /// Mirrors go's `n.nodeInfo.IsParticipating()`.
    fn is_participating(&self) -> bool {
        self.node_info
            .lock()
            .expect("node_info lock poisoned")
            .as_ref()
            .is_some_and(|info| info.is_participating())
    }

    /// Re-evaluates `wantTXGossip` from the registered [`NodeInfo`] and
    /// (un)subscribes the `TX` topic on a change. The role-transition half
    /// of [`GossipNode::on_network_advance`], also callable on its own.
    pub fn refresh_want_tx_gossip(&self) {
        if self.relay_messages || self.force_fetch_transactions {
            return;
        }
        // An undecided oracle must not move the transport to "not wanted".
        let known = self
            .node_info
            .lock()
            .expect("node_info lock poisoned")
            .as_ref()
            .is_none_or(|info| info.participation_known());
        if !known {
            return;
        }
        let participating = self.is_participating();
        let current = self.want_tx_gossip.load(AtomicOrdering::SeqCst);
        if participating && current != WANT_TX_GOSSIP_YES {
            self.want_tx_gossip
                .store(WANT_TX_GOSSIP_YES, AtomicOrdering::SeqCst);
            let _ = self.cmd_tx.send(P2pCommand::SetTxGossip(true));
        } else if !participating && current != WANT_TX_GOSSIP_NO {
            self.want_tx_gossip
                .store(WANT_TX_GOSSIP_NO, AtomicOrdering::SeqCst);
            let _ = self.cmd_tx.send(P2pCommand::SetTxGossip(false));
        }
    }

    /// Current `wantTXGossip` state — one of [`WANT_TX_GOSSIP_UNK`]/
    /// [`WANT_TX_GOSSIP_YES`]/[`WANT_TX_GOSSIP_NO`]. Exposed mainly for
    /// tests; mirrors `ws_network.rs`'s `WebsocketNetwork::want_tx_gossip`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn want_tx_gossip(&self) -> u8 {
        self.want_tx_gossip.load(AtomicOrdering::SeqCst)
    }

    /// Test-only introspection: whether `host`'s live `gossipsub::Behaviour`
    /// currently holds a subscription to `tag`'s topic (`false` if `tag` has
    /// no defined P2P topic). Round-trips through the background task via
    /// [`P2pCommand::QueryGossipsubSubscribed`] since `host` only lives
    /// there — proves [`Self::on_network_advance`]'s
    /// [`P2pCommand::SetTxGossip`] actually reached the real gossipsub
    /// subscription state, not just [`Self::want_tx_gossip`]'s bookkeeping
    /// flag.
    #[cfg(test)]
    pub async fn is_gossipsub_subscribed(&self, tag: Tag) -> bool {
        let Some(topic) = tag_to_topic(tag) else {
            return false;
        };
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        if self
            .cmd_tx
            .send(P2pCommand::QueryGossipsubSubscribed(topic, reply_tx))
            .is_err()
        {
            return false;
        }
        reply_rx.await.unwrap_or(false)
    }

    /// Issue #1580 test-only introspection: the OS thread name the
    /// swarm-driving task is currently executing on, round-tripped through
    /// [`P2pCommand::QueryWorkerThreadName`] the same way
    /// [`Self::is_gossipsub_subscribed`] round-trips
    /// [`P2pCommand::QueryGossipsubSubscribed`]. `None` if the background
    /// task has already stopped, or if the executing thread has no name
    /// (shouldn't happen for a `tokio::runtime::Builder`-named pool, but
    /// tokio does not guarantee it).
    #[cfg(test)]
    pub async fn swarm_task_thread_name(&self) -> Option<String> {
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(P2pCommand::QueryWorkerThreadName(reply_tx))
            .ok()?;
        reply_rx.await.ok().flatten()
    }

    /// Publish `data` on the gossipsub topic corresponding to `tag` and,
    /// for AV/PP/VB, also fan it out over every established
    /// `/algorand-ws/2.2.0` stream peer (see this module's doc comment on
    /// why both paths matter: a real go-algorand peer never gossips
    /// agreement traffic, only the stream carries it there).
    /// Fire-and-forget: the background task logs (rather than propagates)
    /// a publish failure, matching `GossipNode::broadcast`'s best-effort
    /// semantics for other transports. Returns an error only if `tag` has
    /// no defined P2P topic, or if the background task has already
    /// stopped.
    pub fn publish(&self, tag: Tag, data: Vec<u8>) -> Result<(), anyhow::Error> {
        let topic = tag_to_topic(tag)
            .ok_or_else(|| anyhow::anyhow!("no P2P gossipsub topic defined for tag {tag}"))?;

        if matches!(
            tag,
            Tag::AgreementVote | Tag::ProposalPayload | Tag::VoteBundle
        ) {
            self.stream_broadcast(tag, &data);
        }

        self.cmd_tx
            .send(P2pCommand::Publish(topic, data))
            .map_err(|_| anyhow::anyhow!("P2P transport task has stopped"))
    }

    /// Fan a `(tag, payload)` message out to every currently-established
    /// `/algorand-ws/2.2.0` stream peer. Best-effort: a peer whose queue is full
    /// or whose writer task has already exited does not get it.
    ///
    /// Framing and compression are applied per-peer, inside each peer's own
    /// writer task (see [`StreamPeerHandle::tx`]'s doc comment) — vote
    /// compression state is per-connection, so (unlike before issue #925) a
    /// single pre-framed buffer can no longer be computed once here and
    /// cloned out to every peer.
    fn stream_broadcast(&self, tag: Tag, data: &[u8]) {
        let enqueued = Instant::now();
        let peers = self
            .stream_peers
            .lock()
            .expect("stream_peers mutex poisoned");
        for (_, handle) in peers.iter() {
            let _ = handle.tx.try_send((tag, data.to_vec(), enqueued, None));
        }
    }

    /// Whether stateless/stateful vpack vote compression is currently
    /// negotiated with `peer_id`'s `/algorand-ws/2.2.0` stream (issue
    /// #925), and the negotiated stateful table size (`0` if only the
    /// stateless tier, or neither, negotiated). `None` if no stream is
    /// currently established with that peer.
    ///
    /// Exposed for tests — proves negotiation actually happened independent
    /// of (and prior to) any functional round-trip assertion. `cfg(test)`-
    /// only: see [`StreamPeerHandle::negotiated_features`]'s doc comment.
    #[cfg(test)]
    pub fn stream_peer_vote_compression(&self, peer_id: PeerId) -> Option<(bool, u32)> {
        self.stream_peers
            .lock()
            .expect("stream_peers mutex poisoned")
            .get(&peer_id)
            .map(|h| {
                (
                    h.negotiated_features
                        .contains(PeerFeatureFlags::COMPRESSED_VOTE_VPACK),
                    stateful_table_size(h.negotiated_features),
                )
            })
    }

    /// Whether *this* transport is the side that opened (dialed) the
    /// currently-established `/algorand-ws/2.2.0` stream to `peer_id`, as
    /// opposed to having accepted an inbound one — see
    /// [`StreamPeerHandle::initiated_locally`]'s doc comment. `None` if no
    /// stream is currently established with that peer. `cfg(test)`-only:
    /// proves the live `should_initiate_stream` wiring (issue #952) actually
    /// governs which side opens the stream.
    #[cfg(test)]
    pub fn stream_initiated_locally(&self, peer_id: PeerId) -> Option<bool> {
        self.stream_peers
            .lock()
            .expect("stream_peers mutex poisoned")
            .get(&peer_id)
            .map(|h| h.initiated_locally)
    }

    /// Number of distinct peer identities currently claimed in this
    /// transport's [`IdentityTracker`] (issue #952) — exposed for tests to
    /// confirm the connection-acceptance-level dedup wiring actually runs,
    /// independent of whether a `/algorand-ws` stream also came up for that
    /// peer.
    #[cfg(test)]
    pub fn identity_count(&self) -> usize {
        self.identity_tracker
            .lock()
            .expect("identity_tracker mutex poisoned")
            .len()
    }
}

// ---------------------------------------------------------------------------
// GossipNode — lets P2pTransport be used directly by LocalTxBroadcaster and
// AgreementNetworkBridge, both of which only depend on `Arc<dyn GossipNode>`.
// ---------------------------------------------------------------------------

#[async_trait]
impl GossipNode for P2pTransport {
    fn address(&self) -> (String, bool) {
        (self.peer_id.to_string(), self.is_listening())
    }

    async fn broadcast(
        &self,
        tag: Tag,
        data: Vec<u8>,
        _wait: bool,
        _except: Option<Arc<dyn Peer>>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.publish(tag, data)
            .map_err(|e| Box::<dyn std::error::Error + Send + Sync>::from(e.to_string()))
    }

    async fn relay(
        &self,
        tag: Tag,
        data: Vec<u8>,
        wait: bool,
        except: Option<Arc<dyn Peer>>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // go `P2PNetwork.Relay`: only a relay relays.
        if !self.relay_messages {
            return Ok(());
        }
        // Gossipsub has no per-publish "except this peer" concept — the
        // mesh already avoids echoing a message straight back to whichever
        // peer it arrived from. Any `except` the caller supplies (e.g.
        // `AgreementNetworkBridge::relay`'s sender-peer exclusion) can't be
        // honored at this layer; behave like `broadcast` otherwise.
        if except.is_some() {
            tracing::trace!(
                "P2P GossipNode::relay: 'except' peer cannot be honored over gossipsub"
            );
        }
        self.broadcast(tag, data, wait, None).await
    }

    fn disconnect(&self, peer: Arc<dyn Peer>) {
        // go `P2PNetwork.Disconnect`: close the peer's connection (an upper
        // layer drops a peer that sent bad data). The peer's address here is
        // its peer ID; the connection-closed event releases its identity.
        match peer.get_address().parse::<PeerId>() {
            Ok(peer_id) => {
                let _ = self.cmd_tx.send(P2pCommand::DisconnectPeer(peer_id));
            }
            Err(_) => tracing::debug!(
                address = peer.get_address(),
                "P2P disconnect: not a peer ID, ignoring"
            ),
        }
    }

    fn disconnect_peers(&self) {
        // go `P2PNetwork.DisconnectPeers`: close every connected peer.
        let peers = self
            .connected_peers
            .lock()
            .expect("connected_peers mutex poisoned")
            .clone();
        for peer_id in peers {
            let _ = self.cmd_tx.send(P2pCommand::DisconnectPeer(peer_id));
        }
    }

    async fn request_connect_outgoing(&self, _replace: bool) {
        // go `P2PNetwork.RequestConnectOutgoing`: a mesh pass now, or right
        // after the running one (`meshUpdateRequests`, issue #2742); go
        // ignores `replace` too.
        let _ = self.cmd_tx.send(P2pCommand::ReconnectBootstrapPeers);
    }

    /// Architectural divergence from go's `P2PNetwork.meshThreadInner`
    /// (`network/p2pNetwork.go`), documented rather than force-fit: go's
    /// version synchronously calls `service.DialPeersUntilTargetCount`,
    /// which blocks until libp2p has dialed enough DHT-discovered peers (or
    /// gives up), then returns the resulting outgoing peer count — a
    /// genuine "attempt N dials now, report M achieved" call.
    ///
    /// `P2pTransport`'s libp2p swarm/gossipsub/Kademlia stack has no
    /// equivalent synchronous entry point: peer discovery and mesh
    /// formation happen continuously on the swarm's own event loop and the
    /// mesh passes the swarm task runs (`MESH_THREAD_INTERVAL`, this file),
    /// driven by libp2p's own
    /// internal scheduling rather than a caller-supplied target count. This
    /// call therefore can't *initiate* additional dials the way the WS leg's
    /// [`mesh_cycle`](GossipNode::mesh_cycle) override can — it reports
    /// this transport's current connected-peer count (the same value
    /// `get_peers` would produce), which is exactly the number
    /// [`HybridMeshScheduler`](../commands/dual_gossip_node/struct.HybridMeshScheduler.html)
    /// needs to compute how much of the hybrid target the P2P leg is
    /// already covering, even though — unlike the WS leg — this call
    /// itself does not cause that number to grow.
    async fn mesh_cycle(&self, _target_conn_count: usize) -> usize {
        self.connected_peers
            .lock()
            .expect("connected_peers mutex poisoned")
            .len()
    }

    fn get_peers(&self, _options: &[PeerOption]) -> Vec<Arc<dyn Peer>> {
        // PeerOption filtering (connected-in vs connected-out vs
        // phonebook-relay) has no P2P-side equivalent yet — every
        // currently-connected peer is returned regardless of `_options`.
        self.connected_peers
            .lock()
            .expect("connected_peers mutex poisoned")
            .iter()
            .map(|p| {
                Arc::new(P2pPeerRef {
                    peer_id: p.to_string(),
                    routing: self.routing_addr_of_peer(p),
                }) as Arc<dyn Peer>
            })
            .collect()
    }

    async fn start(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // The swarm event loop, listener, and dial setup already happened
        // in `P2pTransport::start` (the associated constructor above) —
        // this trait method exists only for `GossipNode` interface
        // completeness.
        Ok(())
    }

    async fn stop(&self) {
        // go `P2PNetwork.innerStop`: close the peers (releasing their
        // identities) and end the swarm task. Bounded like go's
        // `peerDisconnectionAckDuration`.
        let (ack, done) = tokio::sync::oneshot::channel();
        if self.cmd_tx.send(P2pCommand::Stop(ack)).is_ok() {
            let _ = tokio::time::timeout(Duration::from_secs(5), done).await;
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
        // Issue #1221: `P2PNetwork.OnNetworkAdvance` (go:
        // `network/p2pNetwork.go:867-878`) does two things — this is *not*
        // the WS transport's mesh-cycling `OnNetworkAdvance` (libp2p
        // gossipsub manages its own mesh maintenance internally, so there is
        // genuinely no equivalent of that here), it is a distinct method on
        // go's P2P transport type with its own, different behavior.

        // (1) Feed the clique-resolution watchdog — mirrors go's
        // `n.outgoingConnsCloser.updateLastAdvance()`. This transport has no
        // `check_network_advance_disconnect`-style consumer yet (unlike
        // `ws_network.rs`), but wiring the watchdog itself closes the
        // pre-existing `TestNetworkAdvanceMonitor` "not wired for P2P" note.
        self.network_advance_monitor
            .lock()
            .expect("network_advance_monitor lock poisoned")
            .update_last_advance();

        // (2) Re-evaluate `wantTXGossip` — go:
        // `new := n.relayMessages || n.config.ForceFetchTransactions ||
        // n.nodeInfo.IsParticipating()`. A relay or force-fetch node already
        // pinned `want_tx_gossip` to YES at start and never re-evaluates it
        // (mirrors `ws_network.rs`'s identical short-circuit in its own
        // `on_network_advance`).
        self.refresh_want_tx_gossip();
    }

    fn get_genesis_id(&self) -> &str {
        &self.network_id
    }

    fn register_http_handler(&self, path: &str, handler: Router) {
        // Mirrors `WebsocketNetwork::register_http_handler`
        // (`ws_network.rs`) / go's `HTTPServer::RegisterHTTPHandler`
        // (`network/p2p/http.go`): nest the newly registered router under
        // `path` onto whatever was previously registered, so a caller like
        // `relay.rs`/`participate.rs` registering both `BlockService` and
        // `CatchpointService` at `/` ends up with both merged, not the
        // second overwriting the first.
        let mut guard = self.http_router.lock().expect("http_router mutex poisoned");
        let existing = std::mem::replace(&mut *guard, Router::new());
        // axum 0.8 rejects `nest("/", ..)`; a root mount is a merge.
        *guard = if path == "/" || path.is_empty() {
            existing.merge(handler)
        } else {
            existing.nest(path, handler)
        };
    }
}

/// Serve one inbound `/algorand-http/1.0.0` stream as a single HTTP/1.1
/// request/response dispatched into `router` (issue #1024) — the
/// libp2p-transport equivalent of go's `HTTPServer.RegisterHTTPHandler`
/// (`network/p2p/http.go`), which wraps a `libp2phttp.Host` around the same
/// registered `http.Handler` mux and lets `go-libp2p` translate the raw
/// HTTP/1.1 bytes on the wire. `CatchpointService`/`BlockService` need no
/// change to be served this way — they are already plain `axum::Router`s,
/// transport-agnostic by construction (see `catchpoint_service.rs`'s module
/// doc comment) — exactly the same `hyper::server::conn::http1` machinery
/// `algo_network::ws_network`'s classic-transport relay server already uses
/// to serve the identical `Router` over a raw TCP connection; here the "raw
/// connection" is a libp2p stream instead, adapted to `tokio`'s
/// `AsyncRead`/`AsyncWrite` via `tokio_util::compat`.
async fn serve_p2p_http_stream(peer_id: PeerId, stream: P2pRawStream, router: Router) {
    serve_http_io(
        peer_id,
        stream.compat(),
        router,
        HTTP_SERVER_READ_TIMEOUT,
        HTTP_SERVER_WRITE_TIMEOUT,
    )
    .await;
}

/// [`serve_p2p_http_stream`] over any byte stream, with the head of the request
/// bounded by `header_read_timeout` (go v5.1.1 gives an inbound stream a 10 s
/// read deadline counted from its opening, so a peer that opens a stream and
/// never sends a request cannot hold it, and its per-peer slot, forever).
///
/// The stream also gets go v5.1.1's write deadline (`write_timeout` from the
/// moment it is opened, `httpServerWriteTimeout`): a peer that reads the
/// response slower than that loses the stream. A handler that needs longer (the
/// catchpoint service) moves it through the [`WriteDeadline`] it finds in the
/// request extensions, like go's `http.ResponseController.SetWriteDeadline`
/// (#2618).
async fn serve_http_io<S>(
    peer_id: PeerId,
    io: S,
    router: Router,
    header_read_timeout: Duration,
    write_timeout: Duration,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let write_deadline = WriteDeadline::new(tokio::time::Instant::now() + write_timeout);
    let io = TokioIo::new(DeadlineIo::new(io, write_deadline.clone()));
    let hyper_svc = TowerToHyperService::new(
        router
            .layer(axum::Extension(write_deadline))
            // go's `http.Request.RemoteAddr` of a P2P stream
            .layer(axum::Extension(algo_network::RemoteAddr(
                peer_id.to_string(),
            ))),
    );
    if let Err(e) = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(header_read_timeout)
        // go-libp2p's client `CloseWrite`s the stream right after its request
        // (`streamRoundTripper.RoundTrip`); go's `net/http` server still
        // answers, so the read EOF must not abort the response (#2749).
        .half_close(true)
        .serve_connection(io, hyper_svc)
        .await
    {
        tracing::debug!(%peer_id, error = %e, "P2P HTTP stream connection error");
    }
}

/// [`algo_rest_client::http_over_stream::HttpPeerTransport`] implementation
/// wrapping a [`P2pTransport`] (issue #1127) — the client-side counterpart
/// of [`serve_p2p_http_stream`] above, and the piece that lets
/// `algo-rest-client`'s `CatchpointDownloader`/`RankedCatchpointSource`
/// (which cannot depend on `algo-p2p`/`libp2p` — see
/// `algo_rest_client::http_over_stream`'s module doc comment) route a
/// catchpoint HEAD probe / full download through this crate's real P2P
/// transport: `open_stream` opens a fresh `/algorand-http/1.0.0` stream via
/// [`P2pTransport::open_http_stream`] (mirroring go's
/// `p2pHTTPRoundTripper` opening one stream per request) and adapts it to
/// `tokio`'s `AsyncRead`/`AsyncWrite` via `tokio_util::compat`, exactly as
/// [`serve_p2p_http_stream`] already does for the server side.
///
/// No production call site constructs this yet — threading a live
/// `P2pTransport` into `catchpoint_sync.rs`'s `AlgodSyncBackend` (which is
/// constructed from CLI flags today, with no P2P awareness at all) is a
/// separate, structurally distinct integration left as a follow-up (see
/// issue #1127's PR). Exercised end-to-end by this module's own tests in
/// the meantime.
#[allow(dead_code)]
pub struct P2pHttpPeerTransport {
    transport: Arc<P2pTransport>,
}

impl P2pHttpPeerTransport {
    /// Wrap `transport` for use as an
    /// [`algo_rest_client::http_over_stream::HttpPeerTransport`].
    #[allow(dead_code)]
    pub fn new(transport: Arc<P2pTransport>) -> Self {
        Self { transport }
    }
}

#[async_trait]
impl algo_rest_client::http_over_stream::HttpPeerTransport for P2pHttpPeerTransport {
    async fn open_stream(
        &self,
        peer: &str,
    ) -> algo_error::Result<algo_rest_client::http_over_stream::BoxedDuplexStream> {
        let peer_id: PeerId = peer.parse().map_err(|e| algo_error::AlgoError::Network {
            message: format!("invalid P2P peer id {peer:?}: {e}"),
        })?;
        let stream = self
            .transport
            .open_http_stream(peer_id)
            .await
            .map_err(|e| algo_error::AlgoError::Network {
                message: format!("failed to open P2P HTTP stream to {peer}: {e}"),
            })?;
        Ok(Box::new(stream.compat()))
    }
}

#[cfg(test)]
mod tests {
    /// go v5.1.1 `p2pHandshakeTimeout`.
    /// go's `TestRespondSendQueueFull` and `TestRespondAfterClose` for a P2P
    /// peer, which has the same `wsPeer.Respond` there.
    #[tokio::test]
    async fn p2p_respond_drops_the_response_if_the_queue_is_full_or_closed() {
        let (tx, rx) = mpsc::channel(2);
        let peer = P2pUnicastPeer {
            routing: Vec::new(),
            peer_id_str: "test-peer".into(),
            tx,
            request_tracker: Arc::new(RequestTracker::new()),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        };
        let released = Arc::new(AtomicU64::new(0));
        let respond = || {
            let released = Arc::clone(&released);
            let on_release = Arc::new(move || {
                released.fetch_add(1, AtomicOrdering::SeqCst);
            });
            peer.respond_with_release(1, Topics::new(), Some(on_release))
        };
        respond().await.unwrap();
        respond().await.unwrap();
        assert_eq!(released.load(AtomicOrdering::SeqCst), 0);
        let error = respond().await.unwrap_err();
        assert!(matches!(error, PeerError::SendBufferFull), "{error:?}");
        assert_eq!(released.load(AtomicOrdering::SeqCst), 1);
        drop(rx);
        assert_eq!(released.load(AtomicOrdering::SeqCst), 3);
        respond().await.unwrap();
        assert_eq!(released.load(AtomicOrdering::SeqCst), 4);
    }

    #[test]
    fn handshake_timeout_matches_go() {
        assert_eq!(super::HANDSHAKE_TIMEOUT, std::time::Duration::from_secs(10));
    }

    use super::*;

    // -----------------------------------------------------------------------
    // NetworkMode resolution — parity with go's EnableP2P/EnableP2PHybridMode
    // precedence (`config/localTemplate.go`).
    // -----------------------------------------------------------------------

    #[test]
    fn default_mode_is_ws_only() {
        assert_eq!(NetworkMode::resolve(false, false), NetworkMode::WsOnly);
    }

    #[test]
    fn enable_p2p_alone_is_p2p_only() {
        assert_eq!(NetworkMode::resolve(true, false), NetworkMode::P2pOnly);
    }

    #[test]
    fn hybrid_flag_alone_is_hybrid() {
        assert_eq!(NetworkMode::resolve(false, true), NetworkMode::Hybrid);
    }

    #[test]
    fn hybrid_takes_precedence_when_both_set() {
        // Go: "When both EnableP2P and EnableP2PHybridMode are set,
        // EnableP2PHybridMode takes precedence."
        assert_eq!(NetworkMode::resolve(true, true), NetworkMode::Hybrid);
    }

    #[test]
    fn ws_only_runs_ws_listener_and_no_p2p() {
        let mode = NetworkMode::WsOnly;
        assert!(mode.ws_listener_active());
        assert!(!mode.p2p_active());
    }

    #[test]
    fn p2p_only_runs_no_ws_listener() {
        let mode = NetworkMode::P2pOnly;
        assert!(!mode.ws_listener_active());
        assert!(mode.p2p_active());
    }

    #[test]
    fn hybrid_runs_both() {
        let mode = NetworkMode::Hybrid;
        assert!(mode.ws_listener_active());
        assert!(mode.p2p_active());
    }

    // -----------------------------------------------------------------------
    // P2pOptions::resolve — CLI-overrides-file merge, mirroring
    // RestOptions::resolve's pattern.
    // -----------------------------------------------------------------------

    #[test]
    fn cli_flag_enables_even_when_file_does_not() {
        let opts = P2pOptions {
            enable_p2p: true,
            ..Default::default()
        };
        assert_eq!(opts.resolve().mode, NetworkMode::P2pOnly);
    }

    #[test]
    fn file_flag_enables_even_when_cli_does_not() {
        let opts = P2pOptions {
            file_p2p: Some(P2pConfig {
                enable_p2p: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(opts.resolve().mode, NetworkMode::P2pOnly);
    }

    #[test]
    fn cli_bootstrap_peers_override_file() {
        let opts = P2pOptions {
            p2p_bootstrap_peers: vec!["/ip4/9.9.9.9/tcp/1".to_string()],
            file_p2p: Some(P2pConfig {
                p2p_bootstrap_peers: vec!["/ip4/1.1.1.1/tcp/1".to_string()],
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            opts.resolve().bootstrap_peers,
            vec!["/ip4/9.9.9.9/tcp/1".to_string()]
        );
    }

    #[test]
    fn file_bootstrap_peers_used_when_cli_empty() {
        let opts = P2pOptions {
            file_p2p: Some(P2pConfig {
                p2p_bootstrap_peers: vec!["/ip4/1.1.1.1/tcp/1".to_string()],
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            opts.resolve().bootstrap_peers,
            vec!["/ip4/1.1.1.1/tcp/1".to_string()]
        );
    }

    /// Issue #949: `ResolvedP2p::enable_p2p`/`enable_p2p_hybrid_mode` must
    /// carry the same merged (CLI-wins-over-file) flags `mode` was actually
    /// derived from, since call sites feed these into `algo_config`'s
    /// canonical `is_listen_server`/`is_hybrid_server`/
    /// `validate_p2p_hybrid_config` derivations rather than re-deriving the
    /// booleans themselves.
    #[test]
    fn resolved_enable_flags_match_the_mode_they_produced() {
        let ws_only = P2pOptions::default().resolve();
        assert_eq!(ws_only.mode, NetworkMode::WsOnly);
        assert!(!ws_only.enable_p2p);
        assert!(!ws_only.enable_p2p_hybrid_mode);

        let p2p_only = P2pOptions {
            enable_p2p: true,
            ..Default::default()
        }
        .resolve();
        assert_eq!(p2p_only.mode, NetworkMode::P2pOnly);
        assert!(p2p_only.enable_p2p);
        assert!(!p2p_only.enable_p2p_hybrid_mode);

        let hybrid = P2pOptions {
            enable_p2p_hybrid_mode: true,
            file_p2p: Some(P2pConfig {
                enable_p2p: true,
                ..Default::default()
            }),
            ..Default::default()
        }
        .resolve();
        assert_eq!(hybrid.mode, NetworkMode::Hybrid);
        assert!(hybrid.enable_p2p);
        assert!(hybrid.enable_p2p_hybrid_mode);
    }

    // -----------------------------------------------------------------------
    // split_peer_id
    // -----------------------------------------------------------------------

    #[test]
    fn split_peer_id_extracts_trailing_p2p_component() {
        let peer_id = PeerId::random();
        let addr: Multiaddr = format!("/ip4/1.2.3.4/tcp/4190/p2p/{peer_id}")
            .parse()
            .unwrap();
        let (base, extracted) = split_peer_id(&addr);
        assert_eq!(extracted, Some(peer_id));
        assert_eq!(base, "/ip4/1.2.3.4/tcp/4190".parse::<Multiaddr>().unwrap());
    }

    #[test]
    fn split_peer_id_handles_addr_without_peer_id() {
        let addr: Multiaddr = "/ip4/1.2.3.4/tcp/4190".parse().unwrap();
        let (base, extracted) = split_peer_id(&addr);
        assert_eq!(extracted, None);
        assert_eq!(base, addr);
    }

    // -----------------------------------------------------------------------
    // P2pTransport — mode-selection TDD anchors for #542. Two independent
    // transports (each with its own generated identity) dial and observe
    // each other, proving the P2P stack this issue wires in via config
    // actually comes up and interoperates.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn p2p_only_style_transport_listens_and_has_no_ws_dependency() {
        // A transport started with a listen address and no bootstrap peers
        // is exactly what P2pOnly / Hybrid mode brings up — this test
        // proves the transport itself opens a real, connectable P2P
        // listener with zero involvement of `algo-network`'s WS stack.
        let transport = P2pTransport::start(P2pTransportConfig {
            network_id: "test-542".to_string(),
            listen_multiaddr: Some("/ip4/127.0.0.1/tcp/0".parse().unwrap()),
            bootstrap_peers: vec![],
            persist_peer_id: false,
            data_dir: None,
            private_key_path: None,
            enable_dht_providers: true,
            dht_mode: String::new(),
            gossip_fanout: 4,
            incoming_connections_limit: -1,
            is_listen_server: false,
            relay_messages: false,
            force_fetch_transactions: false,
            enable_vote_compression: true,
            enable_gossip_service: true,
            disable_v22_protocol: false,
            dns_bootstrap: None,
        })
        .await
        .expect("start p2p transport");

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while transport.listen_addrs().is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            transport.is_listening(),
            "P2pOnly/Hybrid-style transport should confirm a listen address"
        );
    }

    #[tokio::test]
    async fn no_listen_address_means_transport_never_binds() {
        // Mirrors what P2pOnly mode looks like for a node with no
        // `--p2p-listen-address` configured: outbound-only, no bound
        // listener at all.
        let transport = P2pTransport::start(P2pTransportConfig {
            network_id: "test-542".to_string(),
            listen_multiaddr: None,
            bootstrap_peers: vec![],
            persist_peer_id: false,
            data_dir: None,
            private_key_path: None,
            enable_dht_providers: true,
            dht_mode: String::new(),
            gossip_fanout: 4,
            incoming_connections_limit: -1,
            is_listen_server: false,
            relay_messages: false,
            force_fetch_transactions: false,
            enable_vote_compression: true,
            enable_gossip_service: true,
            disable_v22_protocol: false,
            dns_bootstrap: None,
        })
        .await
        .expect("start p2p transport");

        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!transport.is_listening());
    }

    #[tokio::test]
    async fn zero_incoming_connections_limit_means_transport_never_binds() {
        // Mirrors go's `TestP2PServiceStartZeroIncomingDoesNotListen`
        // (`network/p2p/p2p_test.go:253`) and `MakeHost`'s
        // `if cfg.IncomingConnectionsLimit == 0 { listenAddr = "" }`
        // (`network/p2p/p2p.go:143-145`, issue #1420): a node configured
        // with `IncomingConnectionsLimit == 0` (relay-disabled /
        // outbound-only mode) must never open a listening socket at all,
        // even when a listen multiaddr is otherwise configured.
        let transport = P2pTransport::start(P2pTransportConfig {
            network_id: "test-1420".to_string(),
            listen_multiaddr: Some("/ip4/127.0.0.1/tcp/0".parse().unwrap()),
            bootstrap_peers: vec![],
            persist_peer_id: false,
            data_dir: None,
            private_key_path: None,
            enable_dht_providers: true,
            dht_mode: String::new(),
            gossip_fanout: 4,
            incoming_connections_limit: 0,
            is_listen_server: false,
            relay_messages: false,
            force_fetch_transactions: false,
            enable_vote_compression: true,
            enable_gossip_service: true,
            disable_v22_protocol: false,
            dns_bootstrap: None,
        })
        .await
        .expect("start p2p transport");

        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            !transport.is_listening(),
            "incoming_connections_limit == 0 must suppress listening even with a configured listen_multiaddr"
        );
        assert!(transport.listen_addrs().is_empty());
    }

    /// Start two transports, dial `listener` from `dialer`, and wait until
    /// gossipsub has meshed both sides on every propagation topic. Returns
    /// once both report at least one connected peer, mirroring
    /// `algo_p2p::host`'s own tests: a freshly-subscribed peer is not
    /// immediately meshed, so callers publishing right after `dial()`
    /// reliably lose the message otherwise.
    async fn connected_pair() -> (P2pTransport, P2pTransport) {
        // `relay_messages: true` so `TX` gossip is subscribed unconditionally
        // at start, matching this helper's pre-issue-#1221 behavior — most
        // of its callers exercise TX/AV/PP/VB propagation mechanics, not
        // `wantTXGossip` gating itself (that has its own dedicated tests
        // below).
        let listener = P2pTransport::start(P2pTransportConfig {
            network_id: "test-559".to_string(),
            listen_multiaddr: Some("/ip4/127.0.0.1/tcp/0".parse().unwrap()),
            bootstrap_peers: vec![],
            persist_peer_id: false,
            data_dir: None,
            private_key_path: None,
            enable_dht_providers: true,
            dht_mode: String::new(),
            gossip_fanout: 4,
            incoming_connections_limit: -1,
            is_listen_server: false,
            relay_messages: true,
            force_fetch_transactions: false,
            enable_vote_compression: true,
            enable_gossip_service: true,
            disable_v22_protocol: false,
            dns_bootstrap: None,
        })
        .await
        .expect("start listener");

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while listener.listen_addrs().is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let listen_addr = listener
            .listen_addrs()
            .first()
            .cloned()
            .expect("listener bound an address");
        let dial_addr = listen_addr.with(Protocol::P2p(listener.peer_id()));

        let dialer = P2pTransport::start(P2pTransportConfig {
            network_id: "test-559".to_string(),
            listen_multiaddr: None,
            bootstrap_peers: vec![dial_addr],
            persist_peer_id: false,
            data_dir: None,
            private_key_path: None,
            enable_dht_providers: true,
            dht_mode: String::new(),
            gossip_fanout: 4,
            incoming_connections_limit: -1,
            is_listen_server: false,
            relay_messages: true,
            force_fetch_transactions: false,
            enable_vote_compression: true,
            enable_gossip_service: true,
            disable_v22_protocol: false,
            dns_bootstrap: None,
        })
        .await
        .expect("start dialer");

        let mesh_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while tokio::time::Instant::now() < mesh_deadline {
            if listener.connected_peer_count() > 0 && dialer.connected_peer_count() > 0 {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        (listener, dialer)
    }

    // -----------------------------------------------------------------------
    // wantTXGossip TX-topic gating + NetworkAdvanceMonitor wiring (#1221)
    // -----------------------------------------------------------------------

    /// A [`NodeInfo`] test double whose `is_participating()` answer is
    /// swapped at will, mirroring `ws_network.rs`'s own `TestNodeInfo`
    /// (issue #1156's precedent).
    struct TestNodeInfo {
        participating: std::sync::atomic::AtomicBool,
    }

    impl NodeInfo for TestNodeInfo {
        fn is_participating(&self) -> bool {
            self.participating.load(AtomicOrdering::SeqCst)
        }
    }

    fn plain_non_relay_config(network_id: &str) -> P2pTransportConfig {
        P2pTransportConfig {
            network_id: network_id.to_string(),
            listen_multiaddr: None,
            bootstrap_peers: vec![],
            persist_peer_id: false,
            data_dir: None,
            private_key_path: None,
            enable_dht_providers: false,
            dht_mode: String::new(),
            gossip_fanout: 4,
            incoming_connections_limit: -1,
            is_listen_server: false,
            relay_messages: false,
            force_fetch_transactions: false,
            enable_vote_compression: true,
            enable_gossip_service: true,
            disable_v22_protocol: false,
            dns_bootstrap: None,
        }
    }

    /// TDD anchor for issue #1221: a plain non-relay, non-participating,
    /// non-force-fetch P2P node must not subscribe to the `TX` gossipsub
    /// topic at start — mirroring go's `P2PNetwork.Start()`
    /// (`network/p2pNetwork.go:446-450`), which only calls
    /// `n.service.Subscribe(p2p.TXTopicName, ...)` when `wantTXGossip` is
    /// already true. Before this issue's fix, `P2pTransport::start`
    /// subscribed every topic in `ALL_TOPICS` (including TX) unconditionally,
    /// so this assertion fails against the old code.
    #[tokio::test]
    async fn plain_non_relay_node_does_not_subscribe_to_tx_topic_at_start() {
        let transport = P2pTransport::start(plain_non_relay_config("test-1221-a"))
            .await
            .expect("start transport");

        assert_eq!(
            transport.want_tx_gossip(),
            WANT_TX_GOSSIP_UNK,
            "a plain non-relay node's wantTXGossip starts undecided, matching ws_network.rs's own seeding"
        );
        assert!(
            !transport.is_gossipsub_subscribed(Tag::Transaction).await,
            "a plain non-relay, non-participating, non-force-fetch node must not join TX gossip at start"
        );
    }

    /// TDD anchor for issue #1221: `relay_messages` (go's combined
    /// `cfg.IsListenServer() || cfg.ForceRelayMessages`) pins `wantTXGossip`
    /// to "yes" and subscribes TX unconditionally at start, exactly like
    /// `ws_network.rs`'s `want_tx_gossip_seeded_yes_for_relay`.
    #[tokio::test]
    async fn relay_node_subscribes_to_tx_topic_at_start() {
        let transport = P2pTransport::start(P2pTransportConfig {
            relay_messages: true,
            ..plain_non_relay_config("test-1221-b")
        })
        .await
        .expect("start transport");

        assert_eq!(transport.want_tx_gossip(), WANT_TX_GOSSIP_YES);
        assert!(transport.is_gossipsub_subscribed(Tag::Transaction).await);
    }

    /// Issue #2150: `participate`'s wiring registers the participation oracle
    /// on the P2P transport and applies it at once -- the TX topic is
    /// subscribed without waiting for the first `on_network_advance`.
    #[tokio::test]
    async fn install_participation_node_info_subscribes_p2p_tx_topic_at_once() {
        use crate::commands::participate::{install_participation_node_info, LiveKeySource};

        struct Keys(bool);
        impl LiveKeySource for Keys {
            fn has_live_keys(&self, _from: u64, _to: u64) -> Result<bool, String> {
                Ok(self.0)
            }
        }

        for (live, want) in [(true, WANT_TX_GOSSIP_YES), (false, WANT_TX_GOSSIP_NO)] {
            let transport = Arc::new(
                P2pTransport::start(plain_non_relay_config("test-2150"))
                    .await
                    .expect("start transport"),
            );
            let ws = Arc::new(algo_network::WebsocketNetwork::new(
                algo_network::WebsocketNetworkConfig::default(),
                Arc::new(algo_network::Phonebook::new(
                    0,
                    std::time::Duration::from_secs(60),
                )),
            ));
            assert_eq!(transport.want_tx_gossip(), WANT_TX_GOSSIP_UNK);
            let _info =
                install_participation_node_info(Arc::new(Keys(live)), 0, &ws, Some(&transport));
            assert_eq!(transport.want_tx_gossip(), want);
            if live {
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
                while !transport.is_gossipsub_subscribed(Tag::Transaction).await
                    && tokio::time::Instant::now() < deadline
                {
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
                assert!(transport.is_gossipsub_subscribed(Tag::Transaction).await);
            } else {
                assert!(!transport.is_gossipsub_subscribed(Tag::Transaction).await);
            }
        }
    }

    /// TDD anchor for issue #1221: `on_network_advance` must subscribe the
    /// TX topic on a false→true participation transition, and unsubscribe on
    /// the reverse transition — mirroring go's `P2PNetwork.OnNetworkAdvance`
    /// (`network/p2pNetwork.go:867-878`) and `ws_network.rs`'s own
    /// `refresh_want_tx_gossip` (issue #1156's precedent, reused here rather
    /// than reinvented).
    #[tokio::test]
    async fn on_network_advance_subscribes_and_unsubscribes_tx_topic_on_participation_change() {
        let transport = P2pTransport::start(plain_non_relay_config("test-1221-c"))
            .await
            .expect("start transport");
        assert!(!transport.is_gossipsub_subscribed(Tag::Transaction).await);

        let node_info = Arc::new(TestNodeInfo {
            participating: std::sync::atomic::AtomicBool::new(false),
        });
        transport.set_node_info(node_info.clone());

        // Registering a non-participating NodeInfo and re-evaluating must
        // stay a no-op (UNK -> NO is still "not subscribed", but exercises
        // the transition path without a bug flipping it on by accident).
        transport.on_network_advance();
        assert_eq!(transport.want_tx_gossip(), WANT_TX_GOSSIP_NO);
        assert!(!transport.is_gossipsub_subscribed(Tag::Transaction).await);

        // false -> true: must subscribe.
        node_info.participating.store(true, AtomicOrdering::SeqCst);
        transport.on_network_advance();
        assert_eq!(transport.want_tx_gossip(), WANT_TX_GOSSIP_YES);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while !transport.is_gossipsub_subscribed(Tag::Transaction).await
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            transport.is_gossipsub_subscribed(Tag::Transaction).await,
            "expected TX topic to be subscribed after a false->true participation transition"
        );

        // true -> false: must unsubscribe.
        node_info.participating.store(false, AtomicOrdering::SeqCst);
        transport.on_network_advance();
        assert_eq!(transport.want_tx_gossip(), WANT_TX_GOSSIP_NO);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while transport.is_gossipsub_subscribed(Tag::Transaction).await
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            !transport.is_gossipsub_subscribed(Tag::Transaction).await,
            "expected TX topic to be unsubscribed after a true->false participation transition"
        );
    }

    /// A relay/force-fetch node's `wantTXGossip` is already pinned to "yes"
    /// at start and must never be re-evaluated — mirrors `ws_network.rs`'s
    /// identical short-circuit and go's `n.relayMessages ||
    /// n.config.ForceFetchTransactions || ...` OR-chain (the first two terms
    /// short-circuit `nodeInfo.IsParticipating()` entirely).
    #[tokio::test]
    async fn on_network_advance_does_not_touch_tx_gossip_for_a_relay_node() {
        let transport = P2pTransport::start(P2pTransportConfig {
            relay_messages: true,
            ..plain_non_relay_config("test-1221-d")
        })
        .await
        .expect("start transport");
        assert_eq!(transport.want_tx_gossip(), WANT_TX_GOSSIP_YES);

        // No NodeInfo registered at all (implicitly non-participating) —
        // if the relay short-circuit were missing, this would incorrectly
        // flip wantTXGossip to NO.
        transport.on_network_advance();
        assert_eq!(
            transport.want_tx_gossip(),
            WANT_TX_GOSSIP_YES,
            "a relay's wantTXGossip must stay pinned to YES regardless of participation status"
        );
        assert!(transport.is_gossipsub_subscribed(Tag::Transaction).await);
    }

    /// Issue #1221's other half: `on_network_advance` must feed the
    /// `NetworkAdvanceMonitor` watchdog (closing the pre-existing
    /// `TestNetworkAdvanceMonitor` "not wired for P2P" follow-up) — proven
    /// indirectly here via the same "does not panic when called repeatedly"
    /// smoke test `ws_network.rs`'s `on_network_advance_does_not_panic` uses,
    /// since this transport exposes no `check_network_advance_disconnect`-style
    /// consumer of the watchdog's state to assert against directly (this
    /// layer has no WS-style mesh-cycling/clique-resolution concept — see
    /// this module's `on_network_advance` doc comment).
    #[tokio::test]
    async fn on_network_advance_does_not_panic() {
        let transport = P2pTransport::start(plain_non_relay_config("test-1221-e"))
            .await
            .expect("start transport");
        transport.on_network_advance();
        transport.on_network_advance();
    }

    /// A `MessageHandler` that records every message it receives into an
    /// unbounded channel, so a test can `.recv()` what a `Multiplexer`
    /// dispatched to it.
    struct RecordingHandler {
        tx: mpsc::UnboundedSender<IncomingMessage>,
    }

    #[async_trait]
    impl algo_network::handler::MessageHandler for RecordingHandler {
        async fn handle(&self, msg: IncomingMessage) -> algo_network::OutgoingMessage {
            let _ = self.tx.send(msg);
            algo_network::OutgoingMessage {
                action: algo_network::ForwardingPolicy::Ignore,
                tag: Tag::Transaction,
                payload: Vec::new(),
                topics: None,
            }
        }
    }

    #[tokio::test]
    async fn two_transports_connect_and_propagate_a_transaction_over_p2p() {
        let (listener, dialer) = connected_pair().await;

        let (tx, mut rx_a) = mpsc::unbounded_channel();
        listener
            .multiplexer()
            .register_handlers(vec![TaggedMessageHandler {
                tag: Tag::Transaction,
                handler: Arc::new(RecordingHandler { tx }),
            }]);

        let payload = b"a signed txn's msgpack bytes".to_vec();
        dialer
            .publish(Tag::Transaction, payload.clone())
            .expect("publish");

        let received = tokio::time::timeout(std::time::Duration::from_secs(10), rx_a.recv())
            .await
            .expect("timed out waiting for the transaction to arrive over P2P")
            .expect("transport task closed its channel");
        assert_eq!(
            received.data, payload,
            "expected the listener to receive the dialer's exact tx payload via P2P gossipsub"
        );
        assert_eq!(received.tag, Tag::Transaction);
    }

    /// Issue #1446 (Phase 17 network parity, batch 7 / #1415): mirrors go's
    /// `TestP2PSubmitTXNoGossip` (`network/p2pNetwork_test.go:159`) exactly
    /// — a 3-node topology where a relay node (`netA`, force-fetch enabled)
    /// broadcasts transactions to a second relay node (`netB`, also
    /// force-fetch enabled) and a third, NPN-mode node (`netC`: no listen
    /// address, `relay_messages: false`, `force_fetch_transactions: false`,
    /// dialed via `netA`'s address exactly like go's `phoneBookAddresses`).
    /// go's assertion is two-sided: `netB` must receive every broadcast tx
    /// (`netBpeerStatsA.txReceived.Load() == 10`), while `netC` must never
    /// even get a `peerStats` entry for `netA` — i.e. it never processes an
    /// inbound tx message at all, because `wantTXGossip` (issue #1221) never
    /// subscribes an NPN node to the `TX` gossipsub topic in the first
    /// place. This is a genuinely different scenario from the existing
    /// 2-node `two_transports_connect_and_propagate_a_transaction_over_p2p`
    /// test above: that test only proves a subscribed pair propagates a tx;
    /// it says nothing about a third, deliberately-unsubscribed NPN peer
    /// connected to the same relay simultaneously receiving nothing, which
    /// is the actual property go's test is pinning down.
    #[tokio::test]
    async fn three_node_npn_topology_submitted_tx_reaches_relay_peer_but_not_npn_peer() {
        // netA: relay / force-fetch, listens — the node the tx is
        // submitted (broadcast) through, matching go's `netA`.
        let net_a = P2pTransport::start(P2pTransportConfig {
            network_id: "test-1446".to_string(),
            listen_multiaddr: Some("/ip4/127.0.0.1/tcp/0".parse().unwrap()),
            bootstrap_peers: vec![],
            persist_peer_id: false,
            data_dir: None,
            private_key_path: None,
            enable_dht_providers: false,
            dht_mode: String::new(),
            gossip_fanout: 4,
            incoming_connections_limit: -1,
            is_listen_server: true,
            relay_messages: false,
            force_fetch_transactions: true,
            enable_vote_compression: true,
            enable_gossip_service: true,
            disable_v22_protocol: false,
            dns_bootstrap: None,
        })
        .await
        .expect("start netA");

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while net_a.listen_addrs().is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let net_a_listen_addr = net_a
            .listen_addrs()
            .first()
            .cloned()
            .expect("netA bound an address");
        let net_a_dial_addr = net_a_listen_addr
            .clone()
            .with(Protocol::P2p(net_a.peer_id()));

        // netB: relay / force-fetch, dials netA — matching go's `netB`
        // (same `cfg` as netA: `ForceFetchTransactions = true`).
        let net_b = P2pTransport::start(P2pTransportConfig {
            network_id: "test-1446".to_string(),
            listen_multiaddr: Some("/ip4/127.0.0.1/tcp/0".parse().unwrap()),
            bootstrap_peers: vec![net_a_dial_addr.clone()],
            persist_peer_id: false,
            data_dir: None,
            private_key_path: None,
            enable_dht_providers: false,
            dht_mode: String::new(),
            gossip_fanout: 4,
            incoming_connections_limit: -1,
            is_listen_server: true,
            relay_messages: false,
            force_fetch_transactions: true,
            enable_vote_compression: true,
            enable_gossip_service: true,
            disable_v22_protocol: false,
            dns_bootstrap: None,
        })
        .await
        .expect("start netB");

        // netC: NPN mode — no listen address (mirrors go unsetting
        // `cfg.NetAddress` so `IsListenServer()` is false), and neither
        // `relay_messages` nor `force_fetch_transactions`, so `wantTXGossip`
        // stays undecided and the TX topic is never subscribed at start —
        // matching go's `netC` exactly.
        let net_c = P2pTransport::start(P2pTransportConfig {
            network_id: "test-1446".to_string(),
            listen_multiaddr: None,
            bootstrap_peers: vec![net_a_dial_addr],
            persist_peer_id: false,
            data_dir: None,
            private_key_path: None,
            enable_dht_providers: false,
            dht_mode: String::new(),
            gossip_fanout: 4,
            incoming_connections_limit: -1,
            is_listen_server: false,
            relay_messages: false,
            force_fetch_transactions: false,
            enable_vote_compression: true,
            enable_gossip_service: true,
            disable_v22_protocol: false,
            dns_bootstrap: None,
        })
        .await
        .expect("start netC");

        assert_eq!(
            net_c.want_tx_gossip(),
            WANT_TX_GOSSIP_UNK,
            "netC (NPN mode) must never seed wantTXGossip to yes, matching go's netC"
        );
        assert!(
            !net_c.is_gossipsub_subscribed(Tag::Transaction).await,
            "netC (NPN mode) must not join the TX gossipsub topic at all"
        );

        // Wait until all three nodes see at least one connected peer,
        // mirroring go's `netA.hasPeers() && netB.hasPeers() && netC.hasPeers()`.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while (net_a.connected_peer_count() == 0
            || net_b.connected_peer_count() == 0
            || net_c.connected_peer_count() == 0)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert!(net_a.connected_peer_count() > 0, "netA should have peers");
        assert!(net_b.connected_peer_count() > 0, "netB should have peers");
        assert!(net_c.connected_peer_count() > 0, "netC should have peers");

        // Give the gossipsub mesh time to actually form on the TX topic
        // between netA and netB (mirrors `connected_pair`'s post-connect
        // settle time, and go's own `time.Sleep(time.Second)`).
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;

        let (tx_b, mut rx_b) = mpsc::unbounded_channel();
        net_b
            .multiplexer()
            .register_handlers(vec![TaggedMessageHandler {
                tag: Tag::Transaction,
                handler: Arc::new(RecordingHandler { tx: tx_b }),
            }]);

        let (tx_c, mut rx_c) = mpsc::unbounded_channel();
        net_c
            .multiplexer()
            .register_handlers(vec![TaggedMessageHandler {
                tag: Tag::Transaction,
                handler: Arc::new(RecordingHandler { tx: tx_c }),
            }]);

        const NUM_TXNS: usize = 10;
        for i in 0..NUM_TXNS {
            net_a
                .publish(Tag::Transaction, format!("test {i}").into_bytes())
                .expect("publish");
        }

        // netB (relay peer) must receive every broadcast transaction.
        let mut received_by_b = 0usize;
        let recv_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
        while received_by_b < NUM_TXNS {
            let remaining = recv_deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                remaining > std::time::Duration::ZERO,
                "timed out waiting for netB to receive all {NUM_TXNS} transactions \
                 (received {received_by_b})"
            );
            match tokio::time::timeout(remaining, rx_b.recv()).await {
                Ok(Some(_msg)) => received_by_b += 1,
                Ok(None) => panic!("netB's transport task closed its channel"),
                Err(_) => panic!(
                    "timed out waiting for netB to receive all {NUM_TXNS} transactions \
                     (received {received_by_b})"
                ),
            }
        }
        assert_eq!(received_by_b, NUM_TXNS);

        // netC (NPN peer) must never receive any of them — give it a
        // generous window to prove absence, not just a first-message race.
        match tokio::time::timeout(std::time::Duration::from_secs(3), rx_c.recv()).await {
            Ok(Some(msg)) => panic!(
                "netC (NPN mode) must never receive TX gossip, but got a message with tag {:?} \
                 and {} bytes",
                msg.tag,
                msg.data.len()
            ),
            Ok(None) => panic!("netC's transport task closed its channel unexpectedly"),
            Err(_) => {
                // Timed out waiting for a message — exactly what go's test
                // proves via the absent `peerStats` entry for netA.
            }
        }
        assert!(
            !net_c.is_gossipsub_subscribed(Tag::Transaction).await,
            "netC must still not be subscribed to the TX topic after netA's broadcasts"
        );
    }

    // -----------------------------------------------------------------------
    // P2pTransport as a GossipNode — TDD anchors for #559: outbound local
    // tx propagation and agreement (proposal/vote/bundle) round-trip over
    // P2P, exercised through the exact same `LocalTxBroadcaster` /
    // `AgreementNetworkBridge` consumers `participate.rs` wires up in
    // P2pOnly mode.
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn local_tx_broadcaster_propagates_over_p2p_when_wired_to_a_p2p_gossip_node() {
        use algo_network::local_tx_broadcast::{LocalTxBroadcaster, PoolIngest};
        use algo_network::tx_syncer::SeenTxCache;

        struct AcceptingIngest;
        #[async_trait]
        impl PoolIngest for AcceptingIngest {
            async fn ingest(
                &self,
                _group: Vec<algo_types::SignedTransaction>,
            ) -> Result<(), algo_network::local_tx_broadcast::PoolIngestError> {
                Ok(())
            }
        }

        let (listener, dialer) = connected_pair().await;
        let listener = Arc::new(listener);
        let dialer = Arc::new(dialer);

        let (tx, mut rx_a) = mpsc::unbounded_channel();
        listener
            .multiplexer()
            .register_handlers(vec![TaggedMessageHandler {
                tag: Tag::Transaction,
                handler: Arc::new(RecordingHandler { tx }),
            }]);

        let broadcaster = LocalTxBroadcaster::new(
            Arc::new(AcceptingIngest),
            dialer.clone() as Arc<dyn GossipNode>,
            Arc::new(SeenTxCache::new(16)),
        );

        let group = vec![algo_types::SignedTransaction::default()];
        broadcaster
            .submit_group(group)
            .await
            .expect("local submit should succeed and broadcast over the P2P gossip node");

        let received = tokio::time::timeout(std::time::Duration::from_secs(10), rx_a.recv())
            .await
            .expect("timed out waiting for the locally-submitted tx to arrive over P2P")
            .expect("transport task closed its channel");
        assert_eq!(received.tag, Tag::Transaction);
        assert!(
            !received.data.is_empty(),
            "expected the encoded transaction group's bytes to arrive over P2P"
        );
    }

    /// Issue #560: dialing another `P2pTransport` must, in addition to the
    /// gossipsub mesh forming, also bring up an `/algorand-ws/2.2.0` stream
    /// between the two peers — the transport go-algorand actually uses for
    /// AV/PP/VB traffic (see this module's doc comment). Both sides should
    /// see the other as a stream peer: exactly one side opens the stream
    /// (decided by peer-ID order — see
    /// `p2p_stream_open_side_follows_peer_id_order_not_dial_direction` below
    /// for the issue #952 regression guard that it's peer-ID order, not raw
    /// TCP dial direction), the other accepts it.
    #[tokio::test]
    async fn connecting_peers_establish_an_algorand_ws_stream_in_both_directions() {
        let (listener, dialer) = connected_pair().await;

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while (listener.stream_peer_count() == 0 || dialer.stream_peer_count() == 0)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        assert_eq!(
            listener.stream_peer_count(),
            1,
            "listener should have exactly one algorand-ws stream to the dialer"
        );
        assert_eq!(
            dialer.stream_peer_count(),
            1,
            "dialer should have exactly one algorand-ws stream to the listener"
        );

        // Issue #952: identity-based connection dedup (see
        // `P2pTransport::identity_tracker`'s doc comment) claims exactly one
        // identity per connected peer — proves that live wiring runs on
        // every established connection, not just ones that also end up
        // carrying an algorand-ws stream.
        assert_eq!(listener.identity_count(), 1);
        assert_eq!(dialer.identity_count(), 1);
    }

    /// Issue #952: which side opens the `/algorand-ws/2.2.0` stream is
    /// decided by [`algo_p2p::should_initiate_stream`]'s peer-ID ordering
    /// rule (mirroring go's `streamManager.Connected`'s `localPeer >
    /// remotePeer` check), *not* by which side physically dialed the
    /// underlying TCP connection. Before this issue's live wiring, this
    /// transport used `endpoint.is_dialer()` instead — always correct in
    /// the common case, but wrong whenever the physical dialer's `PeerId`
    /// happens to be numerically higher than the physical listener's.
    ///
    /// Deterministically forces that exact scenario: generates keypairs
    /// until the physical dialer's `PeerId` is higher than the physical
    /// listener's, then asserts the *listener* (despite only having
    /// accepted an inbound TCP connection) is the side that actually
    /// dialed the libp2p-stream substream, and the dialer only accepted
    /// one — the reverse of what dial direction alone would predict.
    #[tokio::test]
    async fn p2p_stream_open_side_follows_peer_id_order_not_dial_direction() {
        use libp2p::identity::Keypair;

        // Persisted-key identities (via `private_key_path`) so each side's
        // `PeerId` is known and controllable before any connection is made —
        // `IdentityConfig`/`get_or_create_keypair` already support loading a
        // pre-written key file (go's PEM PKCS#8 format, issue #2740) from an
        // explicit path.
        fn write_keypair(dir: &std::path::Path, name: &str, keypair: &Keypair) -> PathBuf {
            let path = dir.join(name);
            algo_p2p::write_keypair_to_file(&path, keypair).unwrap();
            path
        }

        let dir = std::env::temp_dir().join(format!(
            "algo-p2p-stream-order-test-{}-{}",
            std::process::id(),
            crate::timefmt::now_unix_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // Generate keypairs until the *physical listener's* PeerId is lower
        // than the *physical dialer's* — guaranteed to terminate (each draw
        // succeeds independently with probability ~1/2).
        let (listener_kp, dialer_kp) = loop {
            let a = Keypair::generate_ed25519();
            let b = Keypair::generate_ed25519();
            if a.public().to_peer_id() < b.public().to_peer_id() {
                break (a, b);
            }
        };
        let listener_key_path = write_keypair(&dir, "listener.key", &listener_kp);
        let dialer_key_path = write_keypair(&dir, "dialer.key", &dialer_kp);

        let listener = P2pTransport::start(P2pTransportConfig {
            network_id: "test-952-order".to_string(),
            listen_multiaddr: Some("/ip4/127.0.0.1/tcp/0".parse().unwrap()),
            bootstrap_peers: vec![],
            persist_peer_id: false,
            data_dir: None,
            private_key_path: Some(listener_key_path),
            enable_dht_providers: false,
            dht_mode: String::new(),
            gossip_fanout: 4,
            incoming_connections_limit: -1,
            is_listen_server: false,
            relay_messages: false,
            force_fetch_transactions: false,
            enable_vote_compression: true,
            enable_gossip_service: true,
            disable_v22_protocol: false,
            dns_bootstrap: None,
        })
        .await
        .expect("start listener");
        assert_eq!(listener.peer_id(), listener_kp.public().to_peer_id());

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while listener.listen_addrs().is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let listen_addr = listener.listen_addrs().first().cloned().unwrap();
        let dial_addr = listen_addr.with(Protocol::P2p(listener.peer_id()));

        let dialer = P2pTransport::start(P2pTransportConfig {
            network_id: "test-952-order".to_string(),
            listen_multiaddr: None,
            bootstrap_peers: vec![dial_addr],
            persist_peer_id: false,
            data_dir: None,
            private_key_path: Some(dialer_key_path),
            enable_dht_providers: false,
            dht_mode: String::new(),
            gossip_fanout: 4,
            incoming_connections_limit: -1,
            is_listen_server: false,
            relay_messages: false,
            force_fetch_transactions: false,
            enable_vote_compression: true,
            enable_gossip_service: true,
            disable_v22_protocol: false,
            dns_bootstrap: None,
        })
        .await
        .expect("start dialer");
        assert_eq!(dialer.peer_id(), dialer_kp.public().to_peer_id());
        assert!(
            listener.peer_id() < dialer.peer_id(),
            "test setup sanity check: listener must have the lower PeerId"
        );

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while (listener.stream_peer_count() == 0 || dialer.stream_peer_count() == 0)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        assert_eq!(listener.stream_peer_count(), 1);
        assert_eq!(dialer.stream_peer_count(), 1);

        // The physical *listener* has the lower PeerId, so per
        // `should_initiate_stream` it must be the side that opened the
        // algorand-ws stream — the opposite of what `endpoint.is_dialer()`
        // (the pre-#952 logic) would have decided.
        assert_eq!(
            listener.stream_initiated_locally(dialer.peer_id()),
            Some(true),
            "the lower-PeerId side (the physical listener here) must have initiated the stream"
        );
        assert_eq!(
            dialer.stream_initiated_locally(listener.peer_id()),
            Some(false),
            "the higher-PeerId side (the physical dialer here) must have only accepted the stream"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    // -----------------------------------------------------------------------
    // P2P catch-up block/cert fetch (issue #591) — TDD anchor.
    //
    // Before this issue, `P2pTransport::unicast_peers()` did not exist and
    // this stream's read loop silently dropped every `ForwardingPolicy::Respond`
    // handler result (see `spawn_ws_peer`'s doc comment), so a `P2pOnly`-mode
    // node that missed a live-agreement round had no way to fetch the
    // missing block+cert from a P2P peer — every catch-up attempt failed
    // with `NoPeersAvailable` forever (`participate.rs`'s
    // `GossipBlockFetcher` is hardcoded to `WebsocketNetwork`, which has no
    // peers in `P2pOnly` mode).
    // -----------------------------------------------------------------------

    /// A [`LedgerForBlockService`] serving one fixed block+cert pair for a
    /// single round, mirroring `block_service.rs`'s own `MockLedger` test
    /// double.
    struct FixedRoundLedger {
        round: u64,
        block_data: Vec<u8>,
        cert_data: Vec<u8>,
    }

    impl algo_network::block_service::LedgerForBlockService for FixedRoundLedger {
        fn encoded_block_cert(
            &self,
            round: u64,
        ) -> Result<(Vec<u8>, Vec<u8>), algo_network::block_service::BlockServiceError> {
            if round == self.round {
                Ok((self.block_data.clone(), self.cert_data.clone()))
            } else {
                Err(
                    algo_network::block_service::BlockServiceError::BlockNotAvailable {
                        round,
                        latest_round: Some(self.round),
                    },
                )
            }
        }

        fn latest_round(&self) -> u64 {
            self.round
        }
    }

    /// TDD anchor for issue #591: without a P2P block-fetch protocol wired
    /// up, `dialer.unicast_peers()` doesn't exist / is always empty, so a
    /// `CatchupService::sync_cert`-style consumer has no way to fetch a
    /// missed block over the P2P transport. This pins the fix: once both
    /// sides' `/algorand-ws/2.2.0` streams are up, the dialer can send a
    /// `UniEnsBlockReq` to the listener over that stream (via
    /// `GossipBlockSource`, exactly as `participate.rs`'s `GossipBlockFetcher`
    /// does for the WS-gossip transport) and get back the exact block the
    /// listener's `BlockService` serves.
    #[tokio::test]
    async fn p2p_unicast_peer_fetches_a_block_via_uni_ens_block_req() {
        use algo_network::block_service::BlockService;
        use algo_types::{Block, Round};

        let (listener, dialer) = connected_pair().await;

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while (listener.stream_peer_count() == 0 || dialer.stream_peer_count() == 0)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(
            dialer.stream_peer_count(),
            1,
            "precondition: stream established"
        );

        // Build a minimal, canonically-encoded block for round 7 to serve.
        let block = Block {
            round: Round(7),
            current_protocol: "future".to_string(),
            ..Default::default()
        };
        let block_data = algo_codec::canonical_encode_block(&block);

        let ledger = Arc::new(FixedRoundLedger {
            round: 7,
            block_data,
            // `{"rnd": 7}`: go stores every block with its certificate, and
            // the fetcher checks its round (`errWrongCertFromPeer`).
            cert_data: vec![0x81, 0xa3, b'r', b'n', b'd', 0x07],
        });
        let block_service = Arc::new(BlockService::new(
            ledger,
            "test-591".to_string(),
            algo_network::DEFAULT_BLOCK_SERVICE_MEM_CAP,
        ));
        listener
            .multiplexer()
            .register_handlers(vec![TaggedMessageHandler {
                tag: Tag::UniEnsBlockReq,
                handler: algo_network::BlockRequestHandler::start(block_service, 1),
            }]);

        let peers = dialer.unicast_peers();
        assert_eq!(
            peers.len(),
            1,
            "dialer should see exactly one P2P unicast peer (the listener)"
        );

        let source = algo_rest_client::GossipBlockSource::new(peers);
        let (response, _raw) = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            source.get_block_with_raw_data(Round(7)),
        )
        .await
        .expect("fetch should not time out")
        .expect("fetch should succeed against a peer serving round 7");

        assert_eq!(
            response.block.round,
            Round(7),
            "fetched block should be exactly the round the listener served"
        );
    }

    // -----------------------------------------------------------------------
    // HTTP-over-P2P (issue #1024) — the P2P-transport counterpart of go's
    // `TestLedgerServiceP2P`: `CatchpointService::http_router()` (issue #955,
    // already transport-agnostic) registered on a P2P-only `GossipNode` and
    // fetched over a raw `/algorand-http/1.0.0` libp2p stream, exactly as
    // go's `p2pHTTPRoundTripper` fetches from `rpcs.LedgerService` registered
    // via `HTTPServer.RegisterHTTPHandler` (`network/p2p/http.go`).
    // -----------------------------------------------------------------------

    /// A fixed-round catchpoint tarball, mirroring `FixedRoundLedger` above
    /// but for [`algo_network::catchpoint_service::LedgerForCatchpointService`].
    struct FixedRoundCatchpoint {
        round: u64,
        gz_bytes: Vec<u8>,
    }

    impl algo_network::catchpoint_service::LedgerForCatchpointService for FixedRoundCatchpoint {
        fn catchpoint_file_bytes(
            &self,
            round: u64,
        ) -> Result<Vec<u8>, algo_network::catchpoint_service::CatchpointServiceError> {
            if round == self.round {
                Ok(self.gz_bytes.clone())
            } else {
                Err(algo_network::catchpoint_service::CatchpointServiceError::NotFound { round })
            }
        }
    }

    #[tokio::test]
    async fn p2p_client_fetches_a_p2p_registered_catchpoint_service_over_algorand_http() {
        use algo_network::catchpoint_service::CatchpointService;
        use libp2p::futures::AsyncWriteExt;
        use std::io::Write as _;

        let (listener, dialer) = connected_pair().await;

        // Gzip-compress a small fixed payload, matching what
        // `CatchpointService`'s ledger trait expects (raw catchpoint files
        // are gzip tarballs on disk).
        let plain = b"p2p catchpoint tarball bytes".to_vec();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&plain).expect("gzip write");
        let gz_bytes = encoder.finish().expect("gzip finish");

        let ledger = Arc::new(FixedRoundCatchpoint { round: 7, gz_bytes });
        let catchpoint_service = CatchpointService::new(ledger, "test-1024".to_string());

        // Register the transport-agnostic router onto the P2P `GossipNode`
        // exactly as `relay.rs`/`participate.rs` register it onto the
        // classic WS-gossip node.
        GossipNode::register_http_handler(&listener, "/", catchpoint_service.http_router());

        let listener_peer_id = listener.peer_id();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut stream = loop {
            match dialer.open_http_stream(listener_peer_id).await {
                Ok(stream) => break stream,
                Err(e) if tokio::time::Instant::now() < deadline => {
                    tracing::debug!(error = %e, "retrying P2P HTTP stream open");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) => panic!("failed to open P2P HTTP stream before deadline: {e}"),
            }
        };

        // Speak raw HTTP/1.1 directly onto the stream, matching go's
        // `p2pHTTPRoundTripper.RoundTrip` (`r.Write(s)` /
        // `http.ReadResponse(bufio.NewReader(s), r)`) — no additional
        // framing beyond what `hyper::server::conn::http1` on the listener
        // side already expects.
        let request =
            b"GET /v1/test-1024/ledger/7 HTTP/1.1\r\nHost: p2p\r\nConnection: close\r\n\r\n";
        stream.write_all(request).await.expect("write HTTP request");
        stream.flush().await.expect("flush HTTP request");

        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut response))
            .await
            .expect("reading the HTTP response should not time out")
            .expect("read HTTP response");

        let response_str = String::from_utf8_lossy(&response);
        assert!(
            response_str.starts_with("HTTP/1.1 200"),
            "expected a 200 response from the P2P-registered CatchpointService, got: {response_str}"
        );
        assert!(
            response_str.ends_with(std::str::from_utf8(&plain).unwrap()),
            "expected the decompressed catchpoint bytes as the response body, got: {response_str}"
        );
    }

    /// Mirrors go-algorand's `TestP2PHTTPHandlerAllInterfaces`
    /// (`network/p2pNetwork_test.go:909`, issue #1448): a node configured
    /// with a non-routable/private listen address (go's `NetAddress = ":0"`
    /// — an unspecified-host, ephemeral-port bind; here `127.0.0.1:0`, the
    /// same loopback-family scenario go's test title calls out) must still
    /// have its HTTP-over-libp2p-stream server reachable by a peer dialing
    /// it directly via peer ID, matching go's
    /// `httpClient, _ := p2p.MakeHTTPClient(&peerInfoA); resp, _ :=
    /// httpClient.Get("/test")` round trip against a `"hello"`-returning
    /// handler.
    ///
    /// This is deliberately distinct from
    /// `p2p_client_fetches_a_p2p_registered_catchpoint_service_over_algorand_http`
    /// above (issue #1024's `TestLedgerServiceP2P` counterpart, which proves
    /// the raw HTTP-over-stream wire protocol against a real
    /// `CatchpointService` router) and from issue #1444/PR #1447's
    /// `filter_advertised_addresses` fix (which only narrows what addresses
    /// are handed to peers via `identify`, not whether the HTTP-over-stream
    /// server itself binds/serves). algod-rust has no go-`libp2phttp.Host`
    /// counterpart that opens a *separate* all-interfaces TCP listener as a
    /// fallback for HTTP traffic (see `algo_p2p::httpproto`'s doc comment):
    /// HTTP-over-stream here is multiplexed entirely over the same libp2p
    /// swarm connection every other protocol on this transport uses, so
    /// reachability never depends on what `NetAddress`/`listen_multiaddr`
    /// advertises — only on whether the dialing peer can open a swarm
    /// connection to the target's `PeerId` at all (already proven possible
    /// via a directly-dialed loopback multiaddr, exactly as this test
    /// does). This test exists to pin that property distinctly, matching
    /// go's dedicated test, rather than leaving it only implied by the
    /// broader catchpoint-over-HTTP test above.
    #[tokio::test]
    async fn p2p_http_server_reachable_with_non_routable_net_address() {
        // (see also `http_is_served_on_go_libp2phttp_stream_protocol` below)
        use libp2p::futures::AsyncWriteExt;

        // Go: `cfg.NetAddress = ":0"` — no host, so go binds an
        // unspecified-address/all-interfaces listener; algod-rust's
        // `listen_multiaddr` equivalent of a non-routable `NetAddress` is a
        // loopback bind, which `connected_pair()`'s listener already uses
        // (`/ip4/127.0.0.1/tcp/0`) — loopback is exactly the
        // non-routable-address family go's test title targets.
        let (listener, dialer) = connected_pair().await;

        // Go: `h := &p2phttpHandler{t, "hello", nil}; netA.RegisterHTTPHandler("/test", h)`
        // — a trivial handler that always returns the fixed body `"hello"`.
        let handler_router = Router::new().route("/test", axum::routing::get(|| async { "hello" }));
        GossipNode::register_http_handler(&listener, "/", handler_router);

        let listener_peer_id = listener.peer_id();

        // Go: `httpClient, err := p2p.MakeHTTPClient(&peerInfoA)` — dials
        // the listener directly by its `AddrInfo` (peer-ID-addressed, not
        // depending on any advertised "routable" address). Here: open a raw
        // `/algorand-http/1.0.0` stream to the listener's `PeerId` over the
        // already-established swarm connection `connected_pair()` set up.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut stream = loop {
            match dialer.open_http_stream(listener_peer_id).await {
                Ok(stream) => break stream,
                Err(e) if tokio::time::Instant::now() < deadline => {
                    tracing::debug!(error = %e, "retrying P2P HTTP stream open");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) => panic!("failed to open P2P HTTP stream before deadline: {e}"),
            }
        };

        // Go: `resp, err := httpClient.Get("/test")` /
        // `body, err := io.ReadAll(resp.Body)` / `require.Equal(t, "hello", string(body))`.
        let request = b"GET /test HTTP/1.1\r\nHost: p2p\r\nConnection: close\r\n\r\n";
        stream.write_all(request).await.expect("write HTTP request");
        stream.flush().await.expect("flush HTTP request");

        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut response))
            .await
            .expect("reading the HTTP response should not time out")
            .expect("read HTTP response");

        let response_str = String::from_utf8_lossy(&response);
        assert!(
            response_str.starts_with("HTTP/1.1 200"),
            "expected a 200 response from the loopback-bound P2P HTTP server, got: {response_str}"
        );
        assert!(
            response_str.ends_with("hello"),
            "expected the handler's fixed \"hello\" body, got: {response_str}"
        );
    }

    /// Issue #2707: go's HTTP-over-libp2p client (`p2pHTTPRoundTripper`)
    /// opens a `/http/1.1` stream (go-libp2p `libp2phttp`) and writes the
    /// request onto it; algod-rust must serve that stream protocol.
    #[tokio::test]
    async fn http_is_served_on_go_libp2phttp_stream_protocol() {
        use libp2p::futures::AsyncWriteExt;

        let (listener, dialer) = connected_pair().await;
        let handler_router = Router::new().route("/test", axum::routing::get(|| async { "hello" }));
        GossipNode::register_http_handler(&listener, "/", handler_router);
        let listener_peer_id = listener.peer_id();

        let go_http = libp2p::StreamProtocol::new("/http/1.1");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut stream = loop {
            match dialer
                .http_stream_control
                .clone()
                .open_stream(listener_peer_id, go_http.clone())
                .await
            {
                Ok(stream) => break stream,
                Err(e) if tokio::time::Instant::now() < deadline => {
                    tracing::debug!(error = %e, "retrying /http/1.1 stream open");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) => panic!("algod-rust does not serve /http/1.1 streams: {e}"),
            }
        };
        let request = b"GET /test HTTP/1.1\r\nHost: p2p\r\nConnection: close\r\n\r\n";
        stream.write_all(request).await.expect("write HTTP request");
        stream.flush().await.expect("flush HTTP request");
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut response))
            .await
            .expect("reading the HTTP response should not time out")
            .expect("read HTTP response");
        let response_str = String::from_utf8_lossy(&response);
        assert!(
            response_str.starts_with("HTTP/1.1 200"),
            "got: {response_str}"
        );
        assert!(response_str.ends_with("hello"), "got: {response_str}");
    }

    /// End-to-end proof for issue #1127, mirroring go-algorand's
    /// `TestLedgerFetcherP2P` (`catchup/ledgerFetcher_test.go`): a real
    /// `algo-rest-client` `CatchpointDownloader` built with
    /// `with_p2p_transport`/[`P2pHttpPeerTransport`] must be able to both
    /// probe (`headLedger`-equivalent) and fully download
    /// (`downloadLedger`-equivalent) a catchpoint served over a real libp2p
    /// `/algorand-http/1.0.0` stream — the same
    /// `CatchpointService`-over-P2P setup the raw-stream test above proves
    /// works at the protocol level, exercised here through the actual
    /// production client code path instead of hand-written HTTP bytes.
    #[tokio::test]
    async fn catchpoint_downloader_probes_and_downloads_over_real_p2p_transport() {
        use algo_network::catchpoint_service::CatchpointService;
        use std::io::Write as _;

        let (listener, dialer) = connected_pair().await;

        let plain = b"real-p2p-catchpoint-tarball-bytes-0123456789".to_vec();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&plain).expect("gzip write");
        let gz_bytes = encoder.finish().expect("gzip finish");

        let ledger = Arc::new(FixedRoundCatchpoint {
            round: 11,
            gz_bytes: gz_bytes.clone(),
        });
        let catchpoint_service = CatchpointService::new(ledger, "test-1127".to_string());
        GossipNode::register_http_handler(&listener, "/", catchpoint_service.http_router());

        let listener_peer_id = listener.peer_id();
        let transport: Arc<dyn algo_rest_client::http_over_stream::HttpPeerTransport> =
            Arc::new(P2pHttpPeerTransport::new(Arc::new(dialer)));

        let downloader = algo_rest_client::CatchpointDownloader::with_p2p_transport(
            &listener_peer_id.to_string(),
            transport,
            algo_rest_client::CatchpointDownloadConfig {
                max_retries: 5,
                retry_delay: Duration::from_millis(50),
                min_bytes_per_second: 0,
                ..algo_rest_client::CatchpointDownloadConfig::default()
            },
        );

        // headLedger-equivalent: probe availability with a plain HEAD first
        // (retrying briefly — the P2P `/algorand-http/1.0.0` acceptor above
        // may not be registered on the listener's swarm loop yet the very
        // instant `connected_pair()` returns).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            match downloader.probe_availability("test-1127", 11).await {
                Ok(()) => break,
                Err(e) if tokio::time::Instant::now() < deadline => {
                    tracing::debug!(error = %e, "retrying P2P catchpoint probe");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) => panic!("probe_availability over real P2P transport failed: {e}"),
            }
        }

        // A round with no catchpoint must still classify as NotFound over
        // the real transport, exactly as the reqwest path does for a 404.
        let missing = downloader.probe_availability("test-1127", 999).await;
        assert!(
            matches!(missing, Err(algo_error::AlgoError::NotFound(_))),
            "expected NotFound for an unavailable round over P2P, got {missing:?}"
        );

        // downloadLedger-equivalent: the full transfer must land the exact
        // decompressed catchpoint bytes on disk.
        let tmp_dir = std::env::temp_dir().join(format!(
            "algod-rust-p2p-catchpoint-e2e-{}",
            std::process::id()
        ));
        let dest = tmp_dir.join("catchpoint.tar.gz");
        let result = downloader
            .download::<fn(algo_rest_client::DownloadProgress)>("test-1127", 11, &dest, None)
            .await;
        assert!(
            result.is_ok(),
            "download over real P2P transport failed: {:?}",
            result.err()
        );
        // `CatchpointDownloader` always sends `Accept-Encoding: gzip` (both
        // the `reqwest` and P2P paths), so — mirroring go's client, and
        // `catchpoint_service.rs`'s own `http_returns_raw_gzip_when_accept_encoding_gzip`
        // test — the server returns the still-compressed tarball bytes
        // unchanged rather than decompressing server-side; decompression is
        // the caller's job downstream. The downloaded file must therefore
        // match the original gzip bytes, not the plaintext.
        assert_eq!(
            std::fs::read(&dest).unwrap(),
            gz_bytes,
            "downloaded file must match the original gzip-compressed catchpoint bytes"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn agreement_network_bridge_round_trips_votes_over_p2p() {
        use algo_agreement::traits::{AgreementNetwork, Tag as AgreementTag, AGREEMENT_VOTE_TAG};
        use algo_network::AgreementNetworkBridge;

        let (listener, dialer) = connected_pair().await;
        let listener: Arc<dyn GossipNode> = Arc::new(listener);
        let dialer: Arc<dyn GossipNode> = Arc::new(dialer);

        let rt_handle = tokio::runtime::Handle::current();
        let receiver_bridge =
            AgreementNetworkBridge::with_defaults(listener.clone(), rt_handle.clone());
        receiver_bridge.start();
        let sender_bridge = AgreementNetworkBridge::with_defaults(dialer.clone(), rt_handle);

        let vote_rx = receiver_bridge.messages(&AgreementTag(AGREEMENT_VOTE_TAG));

        let payload = b"a vote's msgpack bytes".to_vec();
        tokio::task::spawn_blocking({
            let payload = payload.clone();
            move || {
                sender_bridge
                    .broadcast(&AgreementTag(AGREEMENT_VOTE_TAG), &payload)
                    .expect("broadcast a vote over the P2P gossip node")
            }
        })
        .await
        .expect("broadcast task join");

        let received = tokio::task::spawn_blocking(move || {
            vote_rx.recv_timeout(std::time::Duration::from_secs(10))
        })
        .await
        .expect("recv task join")
        .expect("timed out waiting for the vote to round-trip over P2P");
        assert_eq!(received.data, payload);
    }

    #[tokio::test]
    async fn agreement_network_bridge_round_trips_proposal_payloads_over_p2p() {
        use algo_agreement::traits::{AgreementNetwork, Tag as AgreementTag, PROPOSAL_PAYLOAD_TAG};
        use algo_network::AgreementNetworkBridge;

        let (listener, dialer) = connected_pair().await;
        let listener: Arc<dyn GossipNode> = Arc::new(listener);
        let dialer: Arc<dyn GossipNode> = Arc::new(dialer);

        let rt_handle = tokio::runtime::Handle::current();
        let receiver_bridge =
            AgreementNetworkBridge::with_defaults(listener.clone(), rt_handle.clone());
        receiver_bridge.start();
        let sender_bridge = AgreementNetworkBridge::with_defaults(dialer.clone(), rt_handle);

        let proposal_rx = receiver_bridge.messages(&AgreementTag(PROPOSAL_PAYLOAD_TAG));

        let payload = b"a block proposal payload's msgpack bytes".to_vec();
        tokio::task::spawn_blocking({
            let payload = payload.clone();
            move || {
                sender_bridge
                    .broadcast(&AgreementTag(PROPOSAL_PAYLOAD_TAG), &payload)
                    .expect("broadcast a proposal payload over the P2P gossip node")
            }
        })
        .await
        .expect("broadcast task join");

        let received = tokio::task::spawn_blocking(move || {
            proposal_rx.recv_timeout(std::time::Duration::from_secs(10))
        })
        .await
        .expect("recv task join")
        .expect("timed out waiting for the proposal payload to round-trip over P2P");
        assert_eq!(received.data, payload);
    }

    #[test]
    fn tag_topic_mapping_covers_all_gossipsub_tags() {
        assert_eq!(tag_to_topic(Tag::Transaction), Some(algo_p2p::TX_TOPIC));
        assert_eq!(
            tag_to_topic(Tag::AgreementVote),
            Some(algo_p2p::AGREEMENT_VOTE_TOPIC)
        );
        assert_eq!(
            tag_to_topic(Tag::ProposalPayload),
            Some(algo_p2p::PROPOSAL_PAYLOAD_TOPIC)
        );
        assert_eq!(
            tag_to_topic(Tag::VoteBundle),
            Some(algo_p2p::VOTE_BUNDLE_TOPIC)
        );
        assert_eq!(tag_to_topic(Tag::UniEnsBlockReq), None);

        assert_eq!(topic_to_tag(algo_p2p::TX_TOPIC), Some(Tag::Transaction));
        assert_eq!(
            topic_to_tag(algo_p2p::AGREEMENT_VOTE_TOPIC),
            Some(Tag::AgreementVote)
        );
        assert_eq!(
            topic_to_tag(algo_p2p::PROPOSAL_PAYLOAD_TOPIC),
            Some(Tag::ProposalPayload)
        );
        assert_eq!(
            topic_to_tag(algo_p2p::VOTE_BUNDLE_TOPIC),
            Some(Tag::VoteBundle)
        );
        assert_eq!(topic_to_tag("not-a-real-topic"), None);
    }

    #[tokio::test]
    async fn publish_with_unmapped_tag_returns_error() {
        let transport = P2pTransport::start(P2pTransportConfig {
            network_id: "test-559".to_string(),
            listen_multiaddr: None,
            bootstrap_peers: vec![],
            persist_peer_id: false,
            data_dir: None,
            private_key_path: None,
            enable_dht_providers: true,
            dht_mode: String::new(),
            gossip_fanout: 4,
            incoming_connections_limit: -1,
            is_listen_server: false,
            relay_messages: false,
            force_fetch_transactions: false,
            enable_vote_compression: true,
            enable_gossip_service: true,
            disable_v22_protocol: false,
            dns_bootstrap: None,
        })
        .await
        .expect("start transport");

        let err = transport
            .publish(Tag::UniEnsBlockReq, vec![1, 2, 3])
            .expect_err("UniEnsBlockReq has no P2P gossipsub topic");
        assert!(err.to_string().contains("no P2P gossipsub topic"));
    }

    // -----------------------------------------------------------------------
    // vpack vote-compression wiring (issue #925) — TDD anchors.
    //
    // go-algorand's P2P transport (`network/p2pNetwork.go`'s
    // `baseWsStreamHandler`) wraps every `/algorand-ws/2.2.0` libp2p stream
    // in a real `wsPeer{conn: &wsPeerConnP2P{...}, enableVoteCompression:
    // n.config.EnableVoteCompression, voteCompressionTableSize:
    // n.voteCompressionTableSize}` — the *identical* struct and
    // `wsPeerMsgCodec` compression machinery the classic WS-gossip
    // transport uses, not a separate implementation. These tests prove the
    // Rust side's equivalent wiring: (1) real `/algorand-ws/2.2.0` peers
    // negotiate vpack vote compression during the handshake, exactly as
    // `algo_network::connect`'s classic-transport negotiation does
    // (`remote_features.intersection(config.our_features)`), and (2) the
    // production write/read-loop code paths (`compress_outgoing_vote`/
    // `decompress_incoming_vote_core`, reused verbatim from
    // `algo_network::ws_peer` — see `DEFAULT_VOTE_COMPRESSION_TABLE_SIZE`'s
    // doc comment) actually apply that negotiated compression to the raw
    // bytes placed on the wire, not just that data eventually arrives
    // correctly (which could also happen if compression silently never
    // engaged, since `AgreementVote`-tag decompression tolerates a plain
    // uncompressed fallback — see `VpackError::LikelyUncompressed`).
    // -----------------------------------------------------------------------

    /// Builds a real, canonically msgpack-encoded `UnauthenticatedVote` for
    /// use as an outgoing `AgreementVoteTag` payload — mirrors
    /// `algo_network::ws_peer`'s own `sample_vote_msgpack` test helper
    /// (issue #817), reproduced here since `algo-network`'s test-only
    /// helpers aren't part of its public API surface.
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

    /// TDD anchor for #925, part 1: two real `P2pTransport`s (each backed
    /// by a real `algo_p2p::P2pHost`) dial over a genuine loopback TCP+Noise
    /// libp2p connection and complete the real `/algorand-ws/2.2.0`
    /// handshake. Both sides advertise stateless + stateful (table size
    /// 2048) vpack vote compression unconditionally
    /// (`DEFAULT_VOTE_COMPRESSION_TABLE_SIZE`), so both directions of the
    /// resulting stream must negotiate the full stateful tier — proven
    /// directly via [`P2pTransport::stream_peer_vote_compression`], not
    /// inferred from data eventually decoding correctly.
    #[tokio::test]
    async fn real_p2p_peers_negotiate_stateful_vote_compression_over_loopback() {
        let (listener, dialer) = connected_pair().await;

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while (listener.stream_peer_count() == 0 || dialer.stream_peer_count() == 0)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        let listener_view = listener
            .stream_peer_vote_compression(dialer.peer_id())
            .expect("listener should have an established stream to the dialer");
        let dialer_view = dialer
            .stream_peer_vote_compression(listener.peer_id())
            .expect("dialer should have an established stream to the listener");

        assert_eq!(
            listener_view,
            (true, 2048),
            "listener->dialer stream should negotiate stateless + stateful(2048) vpack"
        );
        assert_eq!(
            dialer_view,
            (true, 2048),
            "dialer->listener stream should negotiate stateless + stateful(2048) vpack"
        );
    }

    /// Issue #1443, TDD anchor + parity for go's `TestP2PMetainfoV1vsV22`
    /// (`network/p2pNetwork_test.go`): a peer that only ever offers/accepts
    /// the legacy `/algorand-ws/1.0.0` protocol (mirrors go's test-only
    /// `disableV22Protocol = true`) must still successfully connect to — and
    /// exchange metainfo with — a normal peer that supports both V1 and
    /// V22, instead of the connection failing outright. Before this issue's
    /// fix, `ALGORAND_WS_PROTOCOL_V1` was never registered as a libp2p
    /// stream protocol nor dialed anywhere, so a V1-only peer's dial would
    /// hit `OpenStreamError::UnsupportedProtocol` against `full`'s
    /// V22-registered acceptor and no stream (hence no
    /// `StreamPeerHandle`/vote-compression negotiation) would ever come up
    /// between the two.
    ///
    /// Go's assertion mirrors `peer.features&pfCompressedProposal != 0` /
    /// `vpackVoteCompressionSupported()` both being `false` even though
    /// both sides configured `EnableVoteCompression = true` — V1 never
    /// exchanges a peer-meta-headers/feature advertisement at all, so no
    /// compression can be negotiated regardless of each side's own config.
    /// This is reproduced here via [`P2pTransport::stream_peer_vote_compression`]
    /// returning `(false, 0)` on both sides once the V1 stream comes up.
    #[tokio::test]
    async fn v1_only_peer_still_connects_to_a_v22_capable_peer() {
        let full = P2pTransport::start(P2pTransportConfig {
            network_id: "test-1443".to_string(),
            listen_multiaddr: Some("/ip4/127.0.0.1/tcp/0".parse().unwrap()),
            bootstrap_peers: vec![],
            persist_peer_id: false,
            data_dir: None,
            private_key_path: None,
            enable_dht_providers: false,
            dht_mode: String::new(),
            gossip_fanout: 4,
            incoming_connections_limit: -1,
            is_listen_server: false,
            relay_messages: false,
            force_fetch_transactions: false,
            enable_vote_compression: true,
            enable_gossip_service: true,
            disable_v22_protocol: false,
            dns_bootstrap: None,
        })
        .await
        .expect("start V22-capable listener");

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while full.listen_addrs().is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let dial_addr = full
            .listen_addrs()
            .first()
            .cloned()
            .expect("listener bound an address")
            .with(Protocol::P2p(full.peer_id()));

        let v1_only = P2pTransport::start(P2pTransportConfig {
            network_id: "test-1443".to_string(),
            listen_multiaddr: None,
            bootstrap_peers: vec![dial_addr],
            persist_peer_id: false,
            data_dir: None,
            private_key_path: None,
            enable_dht_providers: false,
            dht_mode: String::new(),
            gossip_fanout: 4,
            incoming_connections_limit: -1,
            is_listen_server: false,
            relay_messages: false,
            force_fetch_transactions: false,
            enable_vote_compression: true,
            enable_gossip_service: true,
            disable_v22_protocol: true,
            dns_bootstrap: None,
        })
        .await
        .expect("start V1-only dialer");

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while (full.stream_peer_count() == 0 || v1_only.stream_peer_count() == 0)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        assert_eq!(
            full.stream_peer_count(),
            1,
            "the V22-capable peer must still establish a stream with the V1-only peer"
        );
        assert_eq!(
            v1_only.stream_peer_count(),
            1,
            "the V1-only peer must still establish a stream with the V22-capable peer"
        );

        assert_eq!(
            full.stream_peer_vote_compression(v1_only.peer_id()),
            Some((false, 0)),
            "V1 never exchanges peer-meta-headers, so no features negotiate \
             even though both sides enabled vote compression"
        );
        assert_eq!(
            v1_only.stream_peer_vote_compression(full.peer_id()),
            Some((false, 0)),
            "V1 never exchanges peer-meta-headers, so no features negotiate \
             even though both sides enabled vote compression"
        );
    }

    /// TDD anchor for #925, part 2: with real negotiation established (part
    /// 1), agreement votes broadcast over `P2pTransport::publish` actually
    /// round-trip correctly through the compressed `/algorand-ws/2.2.0`
    /// stream path for a sequence of distinct votes (stressing the stateful
    /// encoder/decoder's shared LRU reference table across multiple
    /// messages on the same connection, not just a single one).
    #[tokio::test]
    async fn agreement_votes_round_trip_correctly_over_compressed_p2p_stream() {
        use algo_agreement::traits::{AgreementNetwork, Tag as AgreementTag, AGREEMENT_VOTE_TAG};
        use algo_network::AgreementNetworkBridge;

        let (listener, dialer) = connected_pair().await;

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while (listener.stream_peer_count() == 0 || dialer.stream_peer_count() == 0)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(
            dialer.stream_peer_vote_compression(listener.peer_id()),
            Some((true, 2048)),
            "precondition: stateful vote compression negotiated"
        );

        let listener: Arc<dyn GossipNode> = Arc::new(listener);
        let dialer: Arc<dyn GossipNode> = Arc::new(dialer);

        let rt_handle = tokio::runtime::Handle::current();
        let receiver_bridge =
            AgreementNetworkBridge::with_defaults(listener.clone(), rt_handle.clone());
        receiver_bridge.start();
        let sender_bridge = Arc::new(AgreementNetworkBridge::with_defaults(
            dialer.clone(),
            rt_handle,
        ));

        let vote_rx = receiver_bridge.messages(&AgreementTag(AGREEMENT_VOTE_TAG));

        // Several distinct real votes on the same connection: the stateful
        // vpack encoder/decoder share an LRU reference table across
        // messages, so this exercises the table's cross-message state, not
        // just a single independent compress/decompress call.
        let votes: Vec<Vec<u8>> = (0..5).map(sample_vote_msgpack).collect();
        for vote in &votes {
            let vote = vote.clone();
            tokio::task::spawn_blocking({
                let sender_bridge = Arc::clone(&sender_bridge);
                move || {
                    sender_bridge
                        .broadcast(&AgreementTag(AGREEMENT_VOTE_TAG), &vote)
                        .expect("broadcast a vote over the compressed P2P stream")
                }
            })
            .await
            .expect("broadcast task join");
        }

        // `P2pTransport::publish` fans an AV-tagged message out over *both*
        // the compressed `/algorand-ws/2.2.0` stream and gossipsub (the
        // latter a harmless no-op against a real go-algorand peer, but a
        // real second delivery path between two algod-rust transports —
        // see this module's doc comment). So a given vote's *content* may
        // legitimately arrive twice; keep draining until every distinct
        // vote sent has been observed at least once (deduping by exact
        // byte content, which is itself part of what's being proven: each
        // delivery — via either path — decompresses back to the exact
        // original bytes), bounded by a generous receive-attempt ceiling
        // so a genuine wiring regression still fails fast rather than
        // hanging.
        let mut received: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();
        let mut attempts = 0;
        while received.len() < votes.len() && attempts < votes.len() * 4 {
            attempts += 1;
            let msg = tokio::task::spawn_blocking({
                let vote_rx = vote_rx.clone();
                move || vote_rx.recv_timeout(std::time::Duration::from_secs(10))
            })
            .await
            .expect("recv task join")
            .expect("timed out waiting for a vote to round-trip over the compressed P2P stream");
            received.insert(msg.data);
        }

        let sent: std::collections::HashSet<Vec<u8>> = votes.iter().cloned().collect();
        assert_eq!(
            received, sent,
            "every vote should round-trip byte-for-byte through the compressed P2P stream"
        );
    }

    /// TDD anchor for #925, part 3: exercises the *exact* production
    /// compression functions `spawn_ws_peer`'s writer/reader loops call
    /// (`algo_network::ws_peer::{compress_outgoing_vote,
    /// decompress_incoming_vote_core}`) directly over a real, genuinely
    /// async duplex byte stream — the same shape a raw libp2p `Stream`
    /// exposes (`futures::AsyncRead`/`AsyncWrite`) — to prove *byte-for-byte
    /// on the wire* that stateful vpack compression is actually applied,
    /// not merely that end-to-end delivery happens to still work (which
    /// would also pass if compression were silently a no-op, since AV-tag
    /// decompression tolerates an uncompressed fallback).
    ///
    /// This is the P2P-transport counterpart of
    /// `algo_network::ws_peer`'s own `write_command_compresses_agreement_vote_stateful`
    /// (issue #817) — same assertions (wire tag becomes `VP`, decompressing
    /// the captured wire bytes recovers the exact original vote), adapted
    /// to the P2P raw-stream framing (`algo_p2p::wsproto::{read_frame,
    /// write_frame}`) instead of a WebSocket sink/stream, since the two
    /// transports share the compression core but not the outer transport
    /// framing.
    #[tokio::test]
    async fn p2p_stream_wire_bytes_are_vpack_compressed_for_agreement_votes() {
        use std::sync::atomic::AtomicBool;
        use tokio_util::compat::TokioAsyncReadCompatExt;

        let (client_half, server_half) = tokio::io::duplex(64 * 1024);
        let (client_read, mut client_write) = client_half.compat().split();
        let (mut server_read, _server_write) = server_half.compat().split();

        // Both sides negotiated stateful (table size 2048), matching what
        // `real_p2p_peers_negotiate_stateful_vote_compression_over_loopback`
        // proves happens for a real handshake.
        let negotiated = advertise_vote_compression(true, DEFAULT_VOTE_COMPRESSION_TABLE_SIZE);
        let vote_table_size = stateful_table_size(negotiated);
        assert_eq!(vote_table_size, 2048);
        let stateful_vote_enabled = Arc::new(AtomicBool::new(true));
        let mut stateful_encoder: Option<StatefulEncoder> = None;

        let raw_vote = sample_vote_msgpack(42);

        // Exactly what `spawn_ws_peer`'s writer loop does for an
        // `AgreementVote`-tag message once vpack compression is negotiated.
        let (frame, need_abort) = compress_outgoing_vote(
            &raw_vote,
            vote_table_size,
            &stateful_vote_enabled,
            &mut stateful_encoder,
            "test-peer",
        );
        assert!(
            !need_abort,
            "compression must not fail against a fresh encoder"
        );
        let frame = frame.expect("stateless vpack compression should succeed for a real vote");
        write_frame(&mut client_write, &frame)
            .await
            .expect("write compressed frame to the duplex stream");

        let body = read_frame(&mut server_read)
            .await
            .expect("read the frame back off the wire");
        let (tag, wire_payload) =
            algo_network::framing::decode_frame(&body).expect("decode tag+payload");

        // The wire tag must be VP (stateful), not AV — proof the stateful
        // tier actually engaged for this outgoing vote, not just the
        // stateless layer.
        assert_eq!(
            tag,
            Tag::VotePacked,
            "first vote on a stateful-negotiated connection should already be sent as VP"
        );
        assert_ne!(
            wire_payload, raw_vote,
            "the bytes on the wire must not be the plain uncompressed vote"
        );

        // Decompress exactly what a real peer's reader loop would, via the
        // same production core function `spawn_ws_peer`'s reader uses.
        let mut stateful_decoder: Option<StatefulDecoder> = None;
        let mut decode_tag = tag;
        let (decoded, need_abort) = decompress_incoming_vote_core(
            &mut decode_tag,
            wire_payload.to_vec(),
            negotiated,
            vote_table_size,
            &mut stateful_decoder,
            &Arc::new(AtomicBool::new(true)),
            "test-peer",
        );
        assert!(!need_abort);
        assert_eq!(
            decoded.expect("VP frame should decode to a payload"),
            raw_vote,
            "decompressing the exact wire bytes must recover the original vote"
        );
        // decompress_incoming_vote_core re-tags a decoded VP frame to AV
        // for downstream dispatch, mirroring go's wsPeerMsgCodec.decompress().
        assert_eq!(decode_tag, Tag::AgreementVote);

        drop(client_read);
    }

    /// TDD anchor for issue #1580's investigation: pins that
    /// [`compress_outgoing_proposal`] — the function `spawn_ws_peer`'s
    /// writer loop now calls for every outgoing `ProposalPayload` (PP) tag
    /// message — actually zstd-compresses the payload and prefixes the PP
    /// tag, exactly like `ws_peer.rs`'s classic-transport write loop
    /// already does (`write_command_proposal_payload_is_zstd_compressed_with_magic_prefix`).
    ///
    /// Before this fix, this stream's writer task never compressed
    /// outgoing PP frames at all (only the *read* side decompressed
    /// incoming ones) — confirmed live against a real go-algorand P2P peer
    /// via `ops/mixed-cluster-p2p/`: every single proposal this stream
    /// sent logged go's `wsPeerMsgCodec.decompress()` warning `"peer %s
    /// supported zstd but sent non-compressed data"` (174 times in one
    /// ~10-minute run). This test fails against the pre-fix code (which
    /// had no `compress_outgoing_proposal` function at all — the writer
    /// loop fell straight through to `encode_frame`, producing raw,
    /// uncompressed bytes for every PP tag message) and passes now that
    /// the writer loop applies the same compression the classic WS-gossip
    /// transport already does.
    #[test]
    fn p2p_outgoing_proposal_is_zstd_compressed() {
        let negotiated = advertise_vote_compression(true, DEFAULT_VOTE_COMPRESSION_TABLE_SIZE);
        assert!(
            negotiated.contains(PeerFeatureFlags::COMPRESSED_PROPOSAL),
            "COMPRESSED_PROPOSAL is always advertised regardless of vote-compression config"
        );

        let payload = b"a genuine block proposal payload, repeated repeated repeated repeated repeated repeated repeated repeated repeated to be compressible".to_vec();

        let frame = compress_outgoing_proposal(Tag::ProposalPayload, &payload, negotiated)
            .expect("zstd compression must not fail for well-formed input")
            .expect("PP tag with negotiated COMPRESSED_PROPOSAL must produce a compressed frame");

        let (tag, wire_payload) =
            algo_network::framing::decode_frame(&frame).expect("decode tag+payload");
        assert_eq!(tag, Tag::ProposalPayload, "wire tag must stay PP");
        assert_ne!(
            wire_payload, payload,
            "the bytes on the wire must not be the plain uncompressed proposal"
        );
        assert!(
            algo_network::compression::is_zstd_compressed(wire_payload),
            "the compressed frame must carry the zstd magic prefix go's \
             wsPeerMsgCodec.ppdec.accept() checks for"
        );

        let decompressed = algo_network::compression::zstd_decompress(
            wire_payload,
            algo_network::compression::MAX_DECOMPRESSED_MESSAGE_SIZE,
        )
        .expect("a real peer must be able to zstd-decompress what this function produced");
        assert_eq!(
            decompressed, payload,
            "decompressing the wire bytes must recover the original proposal payload"
        );
    }

    /// A tag other than `ProposalPayload` (e.g. `AgreementVote`, handled by
    /// its own vpack path) must never be zstd-compressed by this function.
    #[test]
    fn p2p_outgoing_proposal_compression_only_applies_to_pp_tag() {
        let negotiated = advertise_vote_compression(true, DEFAULT_VOTE_COMPRESSION_TABLE_SIZE);
        let payload = b"not a proposal".to_vec();
        assert_eq!(
            compress_outgoing_proposal(Tag::AgreementVote, &payload, negotiated).unwrap(),
            None
        );
        assert_eq!(
            compress_outgoing_proposal(Tag::VoteBundle, &payload, negotiated).unwrap(),
            None
        );
    }

    /// An empty payload, or a peer that never negotiated
    /// `COMPRESSED_PROPOSAL`, must fall back to `None` (plain frame) rather
    /// than compressing.
    #[test]
    fn p2p_outgoing_proposal_compression_skipped_when_not_applicable() {
        let payload = b"a proposal payload".to_vec();

        // Empty payload: never compressed regardless of negotiation.
        let negotiated = advertise_vote_compression(true, DEFAULT_VOTE_COMPRESSION_TABLE_SIZE);
        assert_eq!(
            compress_outgoing_proposal(Tag::ProposalPayload, &[], negotiated).unwrap(),
            None
        );

        // Peer never advertised/negotiated COMPRESSED_PROPOSAL.
        let no_compression = PeerFeatureFlags::empty();
        assert_eq!(
            compress_outgoing_proposal(Tag::ProposalPayload, &payload, no_compression).unwrap(),
            None
        );
    }

    // -------------------------------------------------------------------
    // Blocked outbound write is bounded (issue #1220)
    // -------------------------------------------------------------------

    /// An `AsyncWrite` whose `poll_write`/`poll_flush` never resolve —
    /// simulates a `/algorand-ws` libp2p stream peer that keeps the
    /// substream open but stops reading, so `write_frame`'s underlying
    /// `write_all`/`flush` would otherwise block forever. Mirrors
    /// `algo_network::ws_peer`'s own `BlockedWsHalf` test double (used to
    /// pin the identical fix on the classic WS-gossip transport), adapted
    /// to `futures_util::AsyncWrite` since this transport's `write_frame`
    /// is raw-stream framing rather than a WebSocket sink.
    struct BlockedAsyncWrite;

    impl libp2p::futures::AsyncWrite for BlockedAsyncWrite {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Pending
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }

        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    /// `timed_write_frame` against a stream whose write blocks forever must
    /// fail within `budget`, not hang indefinitely — the P2P-stream
    /// counterpart of `algo_network::ws_peer`'s
    /// `write_command_blocked_send_times_out`, proving `spawn_ws_peer`'s
    /// writer task got the same fix as the classic WS-gossip transport
    /// (acceptance criterion: "same gap checked and addressed... in
    /// `p2p_transport.rs`'s `spawn_ws_peer`").
    #[tokio::test]
    async fn timed_write_frame_blocked_write_times_out() {
        let mut stream = BlockedAsyncWrite;
        let budget = Duration::from_millis(100);

        let result = tokio::time::timeout(
            Duration::from_secs(5),
            timed_write_frame(&mut stream, b"payload", budget),
        )
        .await
        .expect("timed_write_frame must return well within the 5s test timeout");

        assert!(
            result.is_err(),
            "a write that blocks past its budget must be reported as failed, not hang forever"
        );
    }

    /// TDD anchor for issue #1442: go's `AlgorandFullNode.Capabilities()`
    /// (`node/node.go:449`) only appends `p2p.Gossip` to the capabilities
    /// list advertised on the DHT when `EnableGossipService &&
    /// IsListenServer()` — mirroring go's `TestP2PEnableGossipService_
    /// NodeDisable` (`network/p2pNetwork_test.go`). Before this issue's
    /// fix, `P2pTransport::start`'s DHT-advertisement gate ignored
    /// `EnableGossipService` entirely (it wasn't even a field on
    /// `P2pTransportConfig`) and only checked `enable_dht_providers &&
    /// is_listen_server`, so a node with the gossip service explicitly
    /// disabled would still advertise itself as a Gossip-capable peer.
    ///
    /// `relay` is otherwise a fully qualifying listen-server DHT node
    /// (`enable_dht_providers: true`, `is_listen_server: true`) but sets
    /// `enable_gossip_service: false`; a bare `P2pHost` "seeker" dials it
    /// directly (so connectivity itself is never in question) and then
    /// looks it up purely via DHT capability lookup, which must come back
    /// empty.
    #[tokio::test]
    async fn enable_gossip_service_false_omits_gossip_capability_advertisement() {
        let relay = P2pTransport::start(P2pTransportConfig {
            network_id: "test-1442".to_string(),
            listen_multiaddr: Some("/ip4/127.0.0.1/tcp/0".parse().unwrap()),
            enable_dht_providers: true,
            is_listen_server: true,
            enable_gossip_service: false,
            disable_v22_protocol: false,
            dns_bootstrap: None,
            ..plain_non_relay_config("test-1442")
        })
        .await
        .expect("start relay");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while relay.listen_addrs().is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let listen_addr = relay
            .listen_addrs()
            .first()
            .cloned()
            .expect("relay bound an address");
        let dial_addr = listen_addr.with(Protocol::P2p(relay.peer_id()));

        // Give `relay`'s startup-time DHT-advertisement gate (evaluated
        // once inside `P2pTransport::start`, before this test can observe
        // anything) a moment to have already run one way or the other.
        tokio::time::sleep(Duration::from_millis(200)).await;

        let identity_cfg = IdentityConfig {
            private_key_path: None,
            data_dir: None,
            persist_peer_id: false,
        };
        let host_cfg = P2pHostConfig {
            gossip_fanout: 4,
            incoming_connections_limit: -1,
            is_listen_server: false,
            enable_dht_providers: true,
            filter_advertised_addresses: false,
        };
        let mut seeker =
            P2pHost::new(&identity_cfg, "test-1442", &host_cfg).expect("build seeker host");
        seeker.set_dht_mode(Some(libp2p::kad::Mode::Server));
        seeker
            .dial(dial_addr)
            .expect("seeker should be able to dial relay directly");

        let mut connected = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !connected && tokio::time::Instant::now() < deadline {
            tokio::select! {
                ev = seeker.next_event() => {
                    if let SwarmEvent::ConnectionEstablished { .. } = ev {
                        connected = true;
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {}
            }
        }
        assert!(
            connected,
            "seeker must establish a real connection to relay before looking it up"
        );

        let found = seeker
            .find_peers_for_capability(algo_p2p::Capability::Gossip, 5, Duration::from_secs(5))
            .await;

        assert!(
            !found.contains(&relay.peer_id()),
            "relay has enable_gossip_service=false and must not advertise the Gossip \
             capability on the DHT, but the seeker found it anyway: {found:?}"
        );
    }

    /// Start two real [`P2pTransport`]s directly dialed to each other (no
    /// DHT bootstrap involved — `listener` is dialed by `dialer` via a
    /// concrete loopback multiaddr, exactly like [`connected_pair`]), each
    /// built from its own `P2pTransportConfig` so tests can independently
    /// vary `enable_gossip_service` per side.
    async fn connected_pair_with_gossip_service(
        listener_enable_gossip_service: bool,
        dialer_enable_gossip_service: bool,
    ) -> (P2pTransport, P2pTransport) {
        let listener = P2pTransport::start(P2pTransportConfig {
            network_id: "test-1442-stream".to_string(),
            listen_multiaddr: Some("/ip4/127.0.0.1/tcp/0".parse().unwrap()),
            enable_gossip_service: listener_enable_gossip_service,
            disable_v22_protocol: false,
            dns_bootstrap: None,
            ..plain_non_relay_config("test-1442-stream")
        })
        .await
        .expect("start listener");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while listener.listen_addrs().is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let listen_addr = listener
            .listen_addrs()
            .first()
            .cloned()
            .expect("listener bound an address");
        let dial_addr = listen_addr.with(Protocol::P2p(listener.peer_id()));

        let dialer = P2pTransport::start(P2pTransportConfig {
            network_id: "test-1442-stream".to_string(),
            bootstrap_peers: vec![dial_addr],
            enable_gossip_service: dialer_enable_gossip_service,
            disable_v22_protocol: false,
            dns_bootstrap: None,
            ..plain_non_relay_config("test-1442-stream")
        })
        .await
        .expect("start dialer");

        (listener, dialer)
    }

    /// TDD anchor for issue #1442, go's `TestP2PEnableGossipService_
    /// BothDisable` (`network/p2pNetwork_test.go`): when *both* sides have
    /// `EnableGossipService = false`, the underlying libp2p connection
    /// still comes up (raw connectivity is unaffected — go's own test
    /// asserts `netAConnected`/`netBConnected` via a bare `Connected`
    /// notifiee), but neither side ever becomes an `/algorand-ws/2.2.0`
    /// peer (go: `require.False(t, netA.hasPeers())` /
    /// `require.False(t, netB.hasPeers())`).
    ///
    /// Before this issue's fix, `P2pTransport` never gated the inbound-
    /// connection side at all: `dialer` (numerically-ordered non-initiator
    /// or initiator depending on peer ID, but either way whichever side
    /// dialed in in connected_pair's constructed shape) would still
    /// establish a live algorand-ws stream against `listener` regardless of
    /// `enable_gossip_service`.
    #[tokio::test]
    async fn enable_gossip_service_false_on_both_sides_prevents_ws_stream_peering() {
        let (listener, dialer) = connected_pair_with_gossip_service(false, false).await;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while (listener.connected_peer_count() == 0 || dialer.connected_peer_count() == 0)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            listener.connected_peer_count() > 0 && dialer.connected_peer_count() > 0,
            "the raw libp2p connection must still come up even with EnableGossipService=false \
             on both sides — only the algorand-ws stream layer is gated"
        );

        // Give any (incorrectly) proactively-opened algorand-ws stream a
        // real chance to establish before asserting neither side has one.
        tokio::time::sleep(Duration::from_millis(500)).await;

        assert_eq!(
            listener.stream_peer_count(),
            0,
            "listener has EnableGossipService=false and must not have an algorand-ws peer"
        );
        assert_eq!(
            dialer.stream_peer_count(),
            0,
            "dialer has EnableGossipService=false and must not have an algorand-ws peer"
        );
    }

    /// TDD anchor for issue #1442, go's `TestP2PEnableGossipService_
    /// NodeDisable` (`network/p2pNetwork_test.go`): a node with
    /// `EnableGossipService = false` can still *dial out* and gossip
    /// normally — the gate only rejects gossip on connections it did not
    /// initiate itself. `dialer` disables its own gossip service but
    /// dials `listener` (which has it enabled); both sides must still end
    /// up with a live algorand-ws peer, exactly as go's test broadcasts 10
    /// messages each way and asserts both handler counts reach 10.
    #[tokio::test]
    async fn enable_gossip_service_false_on_dialer_only_still_allows_outbound_ws_stream_peering() {
        let (listener, dialer) = connected_pair_with_gossip_service(true, false).await;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while (listener.stream_peer_count() == 0 || dialer.stream_peer_count() == 0)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        assert_eq!(
            listener.stream_peer_count(),
            1,
            "listener has EnableGossipService=true and should peer normally"
        );
        assert_eq!(
            dialer.stream_peer_count(),
            1,
            "dialer disabling its own EnableGossipService must not stop it from dialing out \
             and gossiping normally — the gate only rejects connections it did not initiate"
        );
    }

    // -----------------------------------------------------------------------
    // Phonebook redial (issues #1570, #2742): go dials a phonebook peer only
    // in a mesh pass (`algo_p2p::mesh` has the schedule's own tests).
    // -----------------------------------------------------------------------

    /// A bootstrap peer whose connection closed is not redialed at once (go
    /// `removePeer` triggers no dial; the next pass, up to a minute later,
    /// does); `request_connect_outgoing` runs a pass now, which redials it.
    #[tokio::test]
    async fn a_closed_bootstrap_peer_waits_for_the_next_mesh_pass() {
        let (listener, dialer) = connected_pair().await;
        assert_eq!(dialer.connected_peer_count(), 1, "must start connected");
        let dials_at_start = dialer.test_bootstrap_redial_attempts();

        dialer.test_force_disconnect(listener.peer_id());
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while dialer.connected_peer_count() != 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(dialer.connected_peer_count(), 0, "the connection closed");
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(
            dialer.connected_peer_count(),
            0,
            "a closed connection triggers no dial before the next mesh pass"
        );
        assert_eq!(dialer.test_bootstrap_redial_attempts(), dials_at_start);

        GossipNode::request_connect_outgoing(&dialer, false).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        while dialer.connected_peer_count() == 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            dialer.connected_peer_count(),
            1,
            "the requested pass redials it"
        );
        assert_eq!(dialer.test_bootstrap_redial_attempts(), dials_at_start + 1);
    }

    /// Issue #1580 ("real participation votes never register as
    /// `VoteAccepted` by any go-algorand peer over the P2P transport"): a
    /// live multi-node investigation found that the swarm-driving task
    /// (which is what actually calls `host.gossipsub_publish` — the real
    /// vote/proposal broadcast path) used to share the ambient
    /// `#[tokio::main]` runtime with every other subsystem in the process
    /// (REST API, catchup, heartbeat, state-proof service), and flagged
    /// (unconfirmed) that this shared placement might be why that task's
    /// own scheduling turn was sometimes delayed enough, under host CPU
    /// contention, to lose the race against go-algorand's own
    /// sub-millisecond local quorum-closing window.
    ///
    /// `p2p_critical_runtime` moves that task (and this transport's
    /// accept-loops) onto their own dedicated OS worker threads, disjoint
    /// from whatever runtime the caller happens to be running on when
    /// `P2pTransport::start` is invoked. This test pins the concrete,
    /// deterministic mechanism the fix relies on — the task actually runs
    /// on that dedicated pool — rather than a timing-based proxy for it:
    /// this file's own investigation (see `p2p_critical_runtime`'s doc
    /// comment) found that even extreme synthetic same-runtime CPU
    /// contention (16 non-cooperative hog tasks on a single-worker-thread
    /// runtime) never reproduced observable added latency, because
    /// tokio's scheduler already prioritizes a freshly-woken reactive task
    /// (its "LIFO slot" optimization) over queued background work — so a
    /// latency-threshold assertion would not reliably distinguish fixed
    /// from unfixed placement, and is deliberately not used here.
    #[tokio::test]
    async fn swarm_task_runs_on_dedicated_p2p_critical_runtime() {
        let transport = P2pTransport::start(P2pTransportConfig {
            network_id: "test-1580-isolation".to_string(),
            listen_multiaddr: Some("/ip4/127.0.0.1/tcp/0".parse().unwrap()),
            bootstrap_peers: vec![],
            persist_peer_id: false,
            data_dir: None,
            private_key_path: None,
            enable_dht_providers: false,
            dht_mode: String::new(),
            gossip_fanout: 4,
            incoming_connections_limit: -1,
            is_listen_server: false,
            relay_messages: false,
            force_fetch_transactions: false,
            enable_vote_compression: true,
            enable_gossip_service: true,
            disable_v22_protocol: false,
            dns_bootstrap: None,
        })
        .await
        .expect("start p2p transport");

        let thread_name = transport
            .swarm_task_thread_name()
            .await
            .expect("swarm-driving task must report a thread name");
        assert_eq!(
            thread_name, "algod-p2p-critical",
            "the swarm-driving task (which calls host.gossipsub_publish — the real \
             vote/proposal broadcast path) is not running on p2p_critical_runtime's \
             dedicated worker pool; issue #1580's isolation fix is not wired up"
        );
    }

    // -----------------------------------------------------------------------
    // go v5.1.1 `TestP2PPeerRoutingAddr` (#2554): a P2P peer's routing address
    // is that of the IP it is connected from (like a websocket peer from that
    // IP), and the peer ID's bytes when it has no IP connection.
    // -----------------------------------------------------------------------

    #[test]
    fn routing_addr_of_multiaddr_is_the_connection_ips_routing_address() {
        let ma = |s: &str| s.parse::<Multiaddr>().unwrap();
        // IPv4: the four bytes
        assert_eq!(
            routing_addr_of_multiaddr(&ma("/ip4/127.0.0.1/tcp/4160")),
            Some(vec![127, 0, 0, 1])
        );
        // IPv6: the top 8 bytes (go `routingAddr`)
        assert_eq!(
            routing_addr_of_multiaddr(&ma("/ip6/2001:db8:1:2:3:4:5:6/tcp/4160")),
            Some(vec![0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2])
        );
        // IPv4 embedded in IPv6: the four bytes
        assert_eq!(
            routing_addr_of_multiaddr(&ma("/ip6/::ffff:1.2.3.4/tcp/1")),
            Some(vec![1, 2, 3, 4])
        );
        // no IP (a DNS name): nothing, the caller falls back to the peer ID
        assert_eq!(
            routing_addr_of_multiaddr(&ma("/dns4/relay.example.com/tcp/4160")),
            None
        );
    }

    #[tokio::test]
    async fn connected_p2p_peers_have_the_routing_address_of_their_ip() {
        let (listener, dialer) = connected_pair().await;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while (listener.stream_peer_count() == 0 || dialer.stream_peer_count() == 0)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        // an incoming peer on the listener, an outgoing one on the dialer
        for node in [&listener, &dialer] {
            let unicast = node.unicast_peers();
            assert_eq!(unicast.len(), 1);
            assert_eq!(unicast[0].routing_addr(), &[127, 0, 0, 1][..]);
            let peers = node.get_peers(&[]);
            assert_eq!(peers.len(), 1);
            assert_eq!(peers[0].routing_addr(), &[127, 0, 0, 1][..]);
        }
        // a peer that is not connected: its peer ID bytes
        let unknown = PeerId::random();
        assert_eq!(listener.routing_addr_of_peer(&unknown), unknown.to_bytes());
    }

    /// Counts the identity releases the connection-closed handling makes.
    #[derive(Default)]
    struct ReleaseCounter(std::sync::atomic::AtomicUsize);

    impl IdentityDedupHook for ReleaseCounter {
        fn claim(&self, _conn: &str, _identity: ed25519_dalek::VerifyingKey) -> bool {
            true
        }
        fn release(&self, _conn: &str, _identity: &ed25519_dalek::VerifyingKey) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    async fn wait_for_release(counter: &ReleaseCounter) -> usize {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while counter.0.load(std::sync::atomic::Ordering::SeqCst) == 0
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        counter.0.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// go v5.1.1 `TestP2PPeerSweep` (#6750, #2554): `DisconnectPeers` closes
    /// every peer and gives back its identity (`unregisterPeerLocked`). Before,
    /// `disconnect_peers` and `disconnect` were no-ops here, so a peer an
    /// upper layer asked to drop (agreement, tx handler) stayed connected.
    /// (The close is observed through the identity release, not through the
    /// peer count.)
    #[tokio::test]
    async fn disconnect_peers_closes_the_connections_and_releases_the_identities() {
        let (listener, dialer) = connected_pair().await;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while listener.connected_peer_count() == 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let counter = Arc::new(ReleaseCounter::default());
        listener.set_identity_dedup_hook(counter.clone());
        GossipNode::disconnect_peers(&listener);
        assert!(
            wait_for_release(&counter).await >= 1,
            "no connection was closed"
        );
        drop(dialer);
    }

    /// `Disconnect(peer)` (go: the agreement and tx handler drop a peer that
    /// sent bad data) closes that peer's connection.
    #[tokio::test]
    async fn disconnect_closes_that_peers_connection() {
        let (listener, dialer) = connected_pair().await;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while listener.connected_peer_count() == 0 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let counter = Arc::new(ReleaseCounter::default());
        listener.set_identity_dedup_hook(counter.clone());
        let peers = listener.get_peers(&[]);
        assert_eq!(peers.len(), 1);
        GossipNode::disconnect(&listener, peers[0].clone());
        assert!(
            wait_for_release(&counter).await >= 1,
            "no connection was closed"
        );
        drop(dialer);
    }

    /// go v5.1.1 `TestStream_CloseWaitsForHandlers` / `TestP2PPeerSweep`
    /// (#2554): `stop` closes the peers, gives back their identities and ends
    /// the swarm task before it returns. It used to do nothing: the transport
    /// kept its connections, claims and tasks after "stop".
    #[tokio::test]
    async fn stop_closes_the_peers_and_releases_the_identities_before_returning() {
        let (listener, dialer) = connected_pair().await;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while (listener.connected_peer_count() == 0 || listener.stream_peer_count() == 0)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let counter = Arc::new(ReleaseCounter::default());
        listener.set_identity_dedup_hook(counter.clone());
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            GossipNode::stop(&listener),
        )
        .await
        .expect("stop returns");
        assert_eq!(listener.connected_peer_count(), 0);
        assert_eq!(listener.stream_peer_count(), 0);
        assert!(counter.0.load(std::sync::atomic::Ordering::SeqCst) >= 1);
        // the swarm task has ended: a second stop returns at once
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            GossipNode::stop(&listener),
        )
        .await
        .expect("second stop returns at once");
        drop(dialer);
    }

    // go v5.1.1 stream limits (#2554): per-peer inbound caps and the HTTP
    // request read timeout.

    #[test]
    fn per_peer_limit_caps_one_peer_and_frees_slots_on_drop() {
        let limit = PerPeerLimit::default();
        let (a, b) = (PeerId::random(), PeerId::random());
        let held: Vec<_> = (0..HTTP_STREAMS_INBOUND_PER_PEER)
            .map(|_| {
                limit
                    .acquire(a, HTTP_STREAMS_INBOUND_PER_PEER)
                    .expect("slot")
            })
            .collect();
        assert!(limit.acquire(a, HTTP_STREAMS_INBOUND_PER_PEER).is_none());
        // another peer is not affected
        assert!(limit.acquire(b, HTTP_STREAMS_INBOUND_PER_PEER).is_some());
        drop(held);
        assert!(limit.acquire(a, HTTP_STREAMS_INBOUND_PER_PEER).is_some());
    }

    #[test]
    fn stream_limits_match_go() {
        assert_eq!(GOSSIP_STREAMS_INBOUND_PER_PEER, 2);
        assert_eq!(HTTP_STREAMS_INBOUND_PER_PEER, 32);
        assert_eq!(HTTP_SERVER_READ_TIMEOUT, Duration::from_secs(10));
        assert_eq!(HTTP_SERVER_WRITE_TIMEOUT, Duration::from_secs(60));
    }

    /// A peer that opens an HTTP stream and stalls in the middle of its request
    /// does not hold it: the stream is closed once the read timeout passes.
    #[tokio::test]
    async fn stalled_http_request_is_closed_after_the_read_timeout() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut client, server) = tokio::io::duplex(4096);
        let served = tokio::spawn(serve_http_io(
            PeerId::random(),
            server,
            Router::new(),
            Duration::from_millis(200),
            HTTP_SERVER_WRITE_TIMEOUT,
        ));
        client
            .write_all(b"GET /x HTTP/1.1\r\nHost: p")
            .await
            .unwrap();
        // no more bytes: the server must give up and close its side
        let mut buf = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut buf))
            .await
            .expect("the stalled stream was not closed");
        assert!(read.is_ok());
        tokio::time::timeout(Duration::from_secs(5), served)
            .await
            .expect("the serve task ended")
            .unwrap();
    }

    /// A big response body and a `GET` for it, to read as slowly as the test
    /// wants (#2618).
    const BODY_LEN: usize = 64 * 1024;

    fn big_body_router(extend_to: Option<Duration>) -> Router {
        Router::new().route(
            "/big",
            axum::routing::get(move |req: axum::extract::Request| async move {
                if let Some(extra) = extend_to {
                    // what the catchpoint service does (go: `SetWriteDeadline`)
                    req.extensions()
                        .get::<WriteDeadline>()
                        .expect("the stream's write deadline is in the request extensions")
                        .set(tokio::time::Instant::now() + extra);
                }
                vec![7u8; BODY_LEN]
            }),
        )
    }

    /// Reads the response `chunk` bytes every `pause` until the server closes
    /// the stream; returns what arrived.
    async fn read_slowly(
        client: &mut tokio::io::DuplexStream,
        chunk: usize,
        pause: Duration,
    ) -> Vec<u8> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        client
            .write_all(b"GET /big HTTP/1.1\r\nHost: p\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut got = Vec::new();
        let mut buf = vec![0u8; chunk];
        loop {
            tokio::time::sleep(pause).await;
            match client.read(&mut buf).await {
                Ok(0) | Err(_) => return got,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
    }

    /// go `deadlineHost` (#2618): a peer that reads the response too slowly
    /// loses the stream once the write deadline passes, and the stream is
    /// closed without the rest of the body being written.
    #[tokio::test(start_paused = true)]
    async fn stalled_response_reader_is_closed_after_the_write_timeout() {
        let (mut client, server) = tokio::io::duplex(4096);
        let started = tokio::time::Instant::now();
        let served = tokio::spawn(serve_http_io(
            PeerId::random(),
            server,
            big_body_router(None),
            Duration::from_secs(10),
            Duration::from_secs(60),
        ));
        // the first chunk after 10 s, the next one only after the deadline
        let got = read_slowly(&mut client, 4096, Duration::from_secs(61)).await;
        served.await.expect("the serve task ended");
        assert!(got.len() < BODY_LEN, "the response was cut off");
        assert!(started.elapsed() >= Duration::from_secs(60));
        assert!(started.elapsed() < Duration::from_secs(125));
    }

    /// A handler that moves the deadline (the catchpoint service) keeps a
    /// download that makes progress, however long it takes in total.
    #[tokio::test(start_paused = true)]
    async fn extended_write_deadline_keeps_a_progressing_download() {
        let (mut client, server) = tokio::io::duplex(4096);
        let served = tokio::spawn(serve_http_io(
            PeerId::random(),
            server,
            big_body_router(Some(Duration::from_secs(3600))),
            Duration::from_secs(10),
            Duration::from_secs(60),
        ));
        // 16+ chunks, 20 s apart: well past the first 60 s
        let got = read_slowly(&mut client, 4096, Duration::from_secs(20)).await;
        served.await.expect("the serve task ended");
        assert!(
            got.len() > BODY_LEN,
            "the whole body and its head arrived, got {}",
            got.len()
        );
        assert!(got.ends_with(&vec![7u8; 1024]));
    }

    /// go-libp2p's HTTP client (`streamRoundTripper.RoundTrip`,
    /// `p2p/http/libp2phttp.go`) writes the request and then `CloseWrite`s
    /// the stream before it reads the response. The server must still answer:
    /// go's `net/http` does, and a go node downloading a catchpoint from
    /// algod-rust got `unexpected EOF` when it did not (#2749).
    #[tokio::test]
    async fn a_request_followed_by_a_half_close_gets_its_response() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let served = tokio::spawn(serve_http_io(
            PeerId::random(),
            server,
            big_body_router(None),
            Duration::from_secs(10),
            HTTP_SERVER_WRITE_TIMEOUT,
        ));
        client
            .write_all(b"GET /big HTTP/1.1\r\nHost: p\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut got))
            .await
            .expect("the stream was closed")
            .unwrap();
        assert!(
            got.starts_with(b"HTTP/1.1 200"),
            "got {:?}",
            String::from_utf8_lossy(&got[..got.len().min(64)])
        );
        assert!(got.ends_with(&vec![7u8; 1024]));
        tokio::time::timeout(Duration::from_secs(5), served)
            .await
            .expect("the serve task ended")
            .unwrap();
    }

    /// Issue #2762: two peers each open 16 concurrent `/http/1.1` requests to
    /// one node (both under go's `httpStreamsInboundPerPeer` cap of 32), as the
    /// two catchpoint harness clients did against the algod-rust relay. go
    /// serves every one; algod-rust reset some (`writing HTTP request over P2P
    /// stream`, go: `unexpected EOF` / `stream reset`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_http_streams_from_two_peers_are_all_served() {
        use libp2p::futures::AsyncWriteExt;
        const PER_PEER: usize = 16;
        let (listener, dialer_a) = connected_pair().await;
        let router = Router::new().route("/test", axum::routing::get(|| async { "hello" }));
        GossipNode::register_http_handler(&listener, "/", router);
        let dial_addr = listener
            .listen_addrs()
            .first()
            .cloned()
            .expect("listener bound an address")
            .with(Protocol::P2p(listener.peer_id()));
        let dialer_b = P2pTransport::start(P2pTransportConfig {
            network_id: "test-559".to_string(),
            listen_multiaddr: None,
            bootstrap_peers: vec![dial_addr],
            persist_peer_id: false,
            data_dir: None,
            private_key_path: None,
            enable_dht_providers: false,
            dht_mode: String::new(),
            gossip_fanout: 4,
            incoming_connections_limit: -1,
            is_listen_server: false,
            relay_messages: true,
            force_fetch_transactions: false,
            enable_vote_compression: true,
            enable_gossip_service: true,
            disable_v22_protocol: false,
            dns_bootstrap: None,
        })
        .await
        .expect("start second dialer");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while (dialer_a.connected_peer_count() == 0 || dialer_b.connected_peer_count() == 0)
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            dialer_b.connected_peer_count() > 0,
            "second dialer connected"
        );

        let target = listener.peer_id();
        let mut tasks = Vec::new();
        for dialer in [Arc::new(dialer_a), Arc::new(dialer_b)] {
            for _ in 0..PER_PEER {
                let dialer = Arc::clone(&dialer);
                tasks.push(tokio::spawn(async move {
                    let mut stream = dialer
                        .open_http_stream(target)
                        .await
                        .map_err(|e| format!("open: {e}"))?;
                    stream
                        .write_all(
                            b"GET /test HTTP/1.1
Host: p2p
Connection: close

",
                        )
                        .await
                        .map_err(|e| format!("write: {e}"))?;
                    stream.flush().await.map_err(|e| format!("flush: {e}"))?;
                    let mut response = Vec::new();
                    tokio::time::timeout(
                        Duration::from_secs(10),
                        stream.read_to_end(&mut response),
                    )
                    .await
                    .map_err(|_| "read timed out".to_string())?
                    .map_err(|e| format!("read: {e}"))?;
                    let text = String::from_utf8_lossy(&response).into_owned();
                    if text.starts_with("HTTP/1.1 200") && text.ends_with("hello") {
                        Ok(())
                    } else {
                        Err(format!("response {text:?}"))
                    }
                }));
            }
        }
        let mut failures = Vec::new();
        for task in tasks {
            if let Err(e) = task.await.expect("request task") {
                failures.push(e);
            }
        }
        assert!(
            failures.is_empty(),
            "{} of {} concurrent requests failed: {failures:?}",
            failures.len(),
            2 * PER_PEER
        );
    }

    #[test]
    fn stream_setup_timeout_matches_go() {
        assert_eq!(STREAM_SETUP_TIMEOUT, Duration::from_secs(30));
    }

    // -----------------------------------------------------------------------
    // Relay list and pubsub verdicts (issue #2809)
    // -----------------------------------------------------------------------

    /// go's `TestP2PIsUnlistedPeer`.
    #[tokio::test]
    async fn is_unlisted_peer() {
        let [phonebook, dns, other] = [(); 3].map(|()| PeerId::random());
        let transport = P2pTransport::start(P2pTransportConfig {
            bootstrap_peers: vec![format!("/ip4/127.0.0.1/tcp/4190/p2p/{phonebook}")
                .parse()
                .unwrap()],
            ..plain_non_relay_config("test-2809-unlisted")
        })
        .await
        .expect("start transport");
        let addr: Multiaddr = "/ip4/127.0.0.1/tcp/4191".parse().unwrap();
        let unlisted = |peer: PeerId| transport.is_unlisted_peer(&peer.to_string());

        assert!(transport.relay_list.set_dns(vec![(dns, addr.clone())]));
        assert!(!unlisted(phonebook));
        assert!(!unlisted(dns));
        assert!(unlisted(other));

        // a later DNS result replaces the earlier one; the phonebook stays
        assert!(transport.relay_list.set_dns(vec![(other, addr.clone())]));
        assert!(unlisted(dns));
        assert!(!unlisted(other));
        assert!(!unlisted(phonebook));
        assert!(!transport.relay_list.set_dns(vec![(other, addr)]));

        // a WebSocket peer is not a peer of this network
        assert!(!transport.is_unlisted_peer("127.0.0.1:4160"));
        assert!(!transport.is_unlisted_peer(""));
        transport.stop().await;
    }

    /// `dnsaddr` records in memory; other domains do not exist.
    struct FixedDns(Vec<(&'static str, String)>);

    impl algo_p2p::DnsaddrResolver for FixedDns {
        fn resolve_txt(
            &self,
            domain: &str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Vec<String>, String>> + Send + '_>,
        > {
            let found: Vec<String> = self
                .0
                .iter()
                .filter(|(name, _)| *name == domain)
                .map(|(_, addr)| format!("dnsaddr={addr}"))
                .collect();
            Box::pin(async move {
                if found.is_empty() {
                    return Err("NXDOMAIN".to_string());
                }
                Ok(found)
            })
        }
    }

    /// go `dnsLookupBootstrapPeers` with its merge: every domain is looked up,
    /// one that fails is skipped, and each peer has one address.
    #[tokio::test]
    async fn dns_bootstrap_lookup_merges_the_domains() {
        let mut peers = [PeerId::random(), PeerId::random()];
        peers.sort();
        let [a, b] = peers;
        let dns = P2pDnsBootstrap {
            domains: ["primary", "missing", "backup"].map(String::from).to_vec(),
            resolver: Arc::new(FixedDns(vec![
                ("primary", format!("/ip4/1.1.1.1/tcp/4190/p2p/{a}")),
                ("primary", "/ip4/1.1.1.2/tcp/4190".to_string()),
                ("backup", format!("/ip4/1.1.1.3/tcp/4190/p2p/{a}")),
                ("backup", format!("/ip4/1.1.1.4/tcp/4190/p2p/{b}")),
            ])),
        };
        let want: Vec<(PeerId, Multiaddr)> = vec![
            (a, "/ip4/1.1.1.3/tcp/4190".parse().unwrap()),
            (b, "/ip4/1.1.1.4/tcp/4190".parse().unwrap()),
        ];
        assert_eq!(dns.lookup().await, want);
    }

    /// Wait up to 20 s until `ready` holds.
    async fn wait_until(what: &str, ready: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !ready() {
            assert!(Instant::now() < deadline, "timed out waiting for: {what}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn relay_and_its_addr(cfg: P2pTransportConfig) -> (P2pTransport, Multiaddr) {
        let relay = P2pTransport::start(P2pTransportConfig {
            listen_multiaddr: Some("/ip4/127.0.0.1/tcp/0".parse().unwrap()),
            relay_messages: true,
            ..cfg
        })
        .await
        .expect("start relay");
        wait_until("a listen address", || !relay.listen_addrs().is_empty()).await;
        let addr = relay.listen_addrs()[0]
            .clone()
            .with(Protocol::P2p(relay.peer_id()));
        (relay, addr)
    }

    /// A node with no configured peers dials the relays that its DNS bootstrap
    /// records name, and lists them.
    #[tokio::test]
    async fn relays_from_dns_are_listed_and_dialed() {
        let (relay, addr) = relay_and_its_addr(plain_non_relay_config("test-2809-dns")).await;
        let node = P2pTransport::start(P2pTransportConfig {
            dns_bootstrap: Some(P2pDnsBootstrap {
                domains: vec!["relays".to_string()],
                resolver: Arc::new(FixedDns(vec![("relays", addr.to_string())])),
            }),
            ..plain_non_relay_config("test-2809-dns")
        })
        .await
        .expect("start node");
        wait_until("a stream to the relay", || node.stream_peer_count() == 1).await;
        let relay_id = relay.peer_id().to_string();
        assert!(!node.is_unlisted_peer(&relay_id));
        assert_eq!(node.phonebook_relay_peers(), [relay_id]);
        node.stop().await;
        relay.stop().await;
    }

    /// Gives each transaction the verdict in its first byte, and records the
    /// message.
    struct VerdictHandler(mpsc::UnboundedSender<IncomingMessage>);

    #[async_trait]
    impl algo_network::handler::MessageValidatorHandler for VerdictHandler {
        async fn validate(
            &self,
            _msg: &IncomingMessage,
        ) -> Option<algo_network::handler::ValidatedMessage> {
            Some(algo_network::handler::ValidatedMessage(Box::new(())))
        }

        async fn handle(
            &self,
            msg: IncomingMessage,
            _validated: algo_network::handler::ValidatedMessage,
        ) -> algo_network::OutgoingMessage {
            let action = match msg.data[0] {
                b'a' => ForwardingPolicy::Accept,
                b'i' => ForwardingPolicy::Ignore,
                _ => ForwardingPolicy::Disconnect,
            };
            let _ = self.0.send(msg);
            algo_network::OutgoingMessage {
                action,
                tag: Tag::Transaction,
                payload: Vec::new(),
                topics: None,
            }
        }
    }

    fn install_verdicts(node: &P2pTransport) -> mpsc::UnboundedReceiver<IncomingMessage> {
        let (tx, rx) = mpsc::unbounded_channel();
        node.register_validator_handlers(vec![TaggedMessageValidatorHandler {
            tag: Tag::Transaction,
            handler: Arc::new(VerdictHandler(tx)),
        }]);
        rx
    }

    /// go `txTopicValidator`: pubsub forwards a transaction only once this
    /// node's handler has accepted it, and a peer whose transaction is refused
    /// outright is dropped. Line topology: `far` hears from `source` only
    /// through `middle`.
    #[tokio::test]
    async fn pubsub_forwards_only_accepted_transactions() {
        let cfg = || plain_non_relay_config("test-2809-verdict");
        let (middle, addr) = relay_and_its_addr(cfg()).await;
        let mut at_middle = install_verdicts(&middle);
        let dialer = || P2pTransportConfig {
            bootstrap_peers: vec![addr.clone()],
            relay_messages: true,
            ..cfg()
        };
        let source = P2pTransport::start(dialer()).await.expect("start source");
        let far = P2pTransport::start(dialer()).await.expect("start far");
        // `source` dials nobody else, and accepting everything here would hide a
        // direct path from it to `far`.
        let mut at_far = install_verdicts(&far);
        let _at_source = install_verdicts(&source);
        wait_until("both peers of the middle node", || {
            middle.stream_peer_count() == 2
        })
        .await;
        // let the gossipsub mesh form (its heartbeat is one second)
        tokio::time::sleep(Duration::from_secs(3)).await;

        let publish = |data: &[u8]| {
            source.publish(Tag::Transaction, data.to_vec()).unwrap();
        };
        publish(b"ignored");
        publish(b"accepted");
        let timeout = Duration::from_secs(10);
        for _ in 0..2 {
            let msg = tokio::time::timeout(timeout, at_middle.recv())
                .await
                .expect("the middle node gets both")
                .unwrap();
            assert_eq!(msg.sender, source.peer_id().to_string());
            // the middle node did not dial the sender
            assert!(!msg.outgoing);
        }
        let msg = tokio::time::timeout(timeout, at_far.recv())
            .await
            .expect("an accepted transaction is forwarded")
            .unwrap();
        assert_eq!(msg.data, b"accepted");
        // `far` dialed the middle node, which is in its phonebook
        assert_eq!(msg.sender, middle.peer_id().to_string());
        assert!(msg.outgoing);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(at_far.try_recv().is_err(), "an ignored one is not");

        publish(b"refused");
        wait_until("the peer is dropped", || middle.stream_peer_count() == 1).await;
        assert!(at_far.try_recv().is_err());
        for node in [source, far, middle] {
            node.stop().await;
        }
    }
}
