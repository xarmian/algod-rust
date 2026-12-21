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

//! Which peers get a gossip stream, and which peers the node holds on to: go's
//! `streamManager` (`network/p2p/streams.go`) and what a mesh pass decides
//! (`DialPeersUntilTargetCount` in `network/p2p/p2p.go`).
//!
//! go implements `network.Notifiee` and gets its calls from the libp2p host.
//! rust-libp2p reports connections as [`libp2p::swarm::SwarmEvent`]s, and
//! accepts and opens streams with a [`libp2p_stream::Control`]. So
//! [`StreamManager`] holds go's state and decisions, and the P2P transport of
//! `bin/algod-rust` does the I/O.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::time::{Duration, Instant};

use libp2p::swarm::ConnectionId;
use libp2p::PeerId;
use libp2p_stream::Connection;

pub use libp2p::StreamProtocol;

/// The log severity a dispatch error should be reported at, mirroring go's
/// `logging.Level` values `StreamHandlerLoggedError` can carry
/// (`Debug`/`Info`/`Warn`/`Error` — go's `logDispatchError` switches on
/// exactly these four).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

/// An error produced while dispatching a stream to its protocol handler.
///
/// Go: `StreamHandlerLoggedError` — an error with an associated log level,
/// so a handler can signal severity without the stream manager needing to
/// inspect the error's cause. A `level` of `None` mirrors a plain
/// (non-`StreamHandlerLoggedError`) error in go, which `logDispatchError`
/// always logs at [`LogLevel::Error`].
#[derive(Debug, Clone)]
pub struct DispatchError {
    message: String,
    level: Option<LogLevel>,
}

impl DispatchError {
    /// Construct a plain dispatch error with no explicit severity — logs at
    /// [`LogLevel::Error`], matching go's default for an unwrapped error.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            level: None,
        }
    }

    /// Construct a dispatch error carrying an explicit intended severity.
    /// Go: `&StreamHandlerLoggedError{Err: err, Level: level}`.
    pub fn with_level(message: impl Into<String>, level: LogLevel) -> Self {
        Self {
            message: message.into(),
            level: Some(level),
        }
    }

    /// Go: `dispatch`'s `"%s: no handler for protocol %s, peer %s"`.
    pub fn no_handler(local: PeerId, protocol: &StreamProtocol, remote: PeerId) -> Self {
        Self::new(format!(
            "{local}: no handler for protocol {protocol}, peer {remote}"
        ))
    }

    /// The log level this error should be reported at. Go: `logDispatchError`'s
    /// `errors.As(err, &le)` check, defaulting to `Error` when the error
    /// isn't a `StreamHandlerLoggedError`.
    pub fn log_level(&self) -> LogLevel {
        self.level.unwrap_or(LogLevel::Error)
    }
}

impl fmt::Display for DispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DispatchError {}

/// A single protocol-ID-to-handler registration. Go: one element of the
/// `StreamHandlers` slice `makeStreamManager` is constructed with.
#[derive(Clone)]
pub struct HandlerEntry<H> {
    pub protocol: StreamProtocol,
    pub handler: H,
}

/// The set of protocol handlers a [`StreamManager`] dispatches against. Go:
/// `StreamHandlers` (`[]struct{ ProtoID protocol.ID; Handler StreamHandler }`).
pub type StreamHandlers<H> = Vec<HandlerEntry<H>>;

/// First-match lookup of the handler registered for `protocol`.
///
/// Go: `streamManager.dispatch`'s handler-table scan (this function returns
/// the matched handler rather than invoking it, since a real handler
/// invocation is async I/O this transport-agnostic module deliberately
/// doesn't own — see this module's doc comment).
pub fn find_handler<'a, H>(
    handlers: &'a [HandlerEntry<H>],
    protocol: &StreamProtocol,
) -> Option<&'a H> {
    handlers
        .iter()
        .find(|entry| &entry.protocol == protocol)
        .map(|entry| &entry.handler)
}

/// Go: `streamManager.Connected`'s ordering rule — `if localPeer >
/// remotePeer { ignore }`. Of the two ends of a connection, only the
/// numerically lower `PeerId` opens the outbound stream that will carry the
/// negotiated protocol; the other side waits to receive it inbound. Since
/// both peers derive this from the same pair of (cryptographically fixed)
/// `PeerId`s, they agree on who initiates without any coordination message.
pub fn should_initiate_stream(local: &PeerId, remote: &PeerId) -> bool {
    local < remote
}

/// The open connections of the host (go `host.Network().Conns()`).
pub trait Connections: Send {
    fn open(&self) -> Vec<Connection>;
}

impl Connections for libp2p_stream::Control {
    fn open(&self) -> Vec<Connection> {
        self.connections()
    }
}

/// The gossip stream of a peer.
struct GossipStream<S> {
    conn: Connection,
    /// Whether this node opened it.
    opened_here: bool,
    handle: S,
}

/// A counted attempt to open a gossip stream on `conn`, which the caller ends
/// with [`StreamManager::end_setup`].
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamSetup {
    pub conn: Connection,
    /// Whether to open the stream. False if the peer has a gossip stream or
    /// another setup is under way (go `markOpeningLocked`).
    pub opening: bool,
}

/// What a mesh pass has to do (see [`StreamManager::mesh_pass`]).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct MeshPass {
    /// Connections to close, as they got no gossip stream in time.
    pub close: Vec<Connection>,
    /// Connections that get a gossip stream now.
    pub adopted: Vec<StreamSetup>,
    /// Peers to dial.
    pub dial: Vec<PeerId>,
}

/// Which gossip streams the node has, and which peers it holds on to: go's
/// `streamManager`, with the part of the libp2p connection manager it uses.
///
/// `S` is what the caller keeps for a stream. The methods are the parts of go's
/// functions that run under `streamsLock`, so the caller puts the manager in a
/// mutex and does no I/O while it holds it.
///
/// A peer keeps its protection while it has a counted attempt, or a gossip
/// stream and an outgoing connection. A protected peer has a counted attempt or
/// an outgoing connection.
pub struct StreamManager<S> {
    conns: Box<dyn Connections>,
    /// Whether peers that dialed this node get a gossip stream.
    allow_incoming_gossip: bool,
    streams: HashMap<PeerId, GossipStream<S>>,
    inflight: HashMap<PeerId, u32>,
    /// The peers with a counted attempt for which a setup on an open outgoing
    /// connection has ended.
    setup_ended: HashSet<PeerId>,
    /// The peers for which a [`StreamSetup`] opens a stream.
    opening: HashSet<PeerId>,
    /// The routing address (see `algo_network::routing_addr_for_ip`) of the IP
    /// each connected peer is connected from, recorded when its connection is
    /// established (go `gsPeer.RoutingAddr` asks the service for the peer's
    /// connections instead).
    routing: HashMap<PeerId, Vec<u8>>,
    /// When a mesh pass first saw each connection dialed for gossip without a
    /// gossip stream.
    no_stream_since: HashMap<ConnectionId, Instant>,
    /// The peers protected with go's `cnmgrTag`: this node dialed them for
    /// gossip, or adopted their connection.
    protected: HashSet<PeerId>,
}

impl<S> StreamManager<S> {
    pub fn new(conns: impl Connections + 'static, allow_incoming_gossip: bool) -> Self {
        Self {
            conns: Box::new(conns),
            allow_incoming_gossip,
            streams: HashMap::new(),
            inflight: HashMap::new(),
            setup_ended: HashSet::new(),
            opening: HashSet::new(),
            routing: HashMap::new(),
            no_stream_since: HashMap::new(),
            protected: HashSet::new(),
        }
    }

    /// go `ConnManager().IsProtected(peer, cnmgrTag)`.
    pub fn is_protected(&self, remote: &PeerId) -> bool {
        self.protected.contains(remote)
    }

    fn is_open(&self, conn: &Connection) -> bool {
        self.conns.open().contains(conn)
    }

    fn has_outgoing_conn(&self, remote: &PeerId) -> bool {
        let conns = self.conns.open();
        conns.iter().any(|c| c.outgoing && c.peer == *remote)
    }

    /// The connections this node dialed for gossip.
    pub fn dialed(&self) -> Vec<Connection> {
        let mut conns = self.conns.open();
        conns.retain(|c| c.outgoing && self.protected.contains(&c.peer));
        conns
    }

    // -- Attempts ----------------------------------------------------------

    /// Count a gossip setup attempt for `remote`.
    pub fn begin_peer_attempt(&mut self, remote: PeerId) {
        *self.inflight.entry(remote).or_default() += 1;
    }

    /// Count a dial of `remote` as an attempt, and protect the peer (go
    /// `beginProtectedAttempt`). End it with [`Self::end_dial`].
    pub fn begin_dial(&mut self, remote: PeerId) {
        self.begin_peer_attempt(remote);
        self.protected.insert(remote);
    }

    /// End an attempt on `conn`, and unprotect the peer if that leaves it idle
    /// (go `endConnAttempt`). If `conn` is outgoing and still open, a dial that
    /// is counted for the peer must not wait for a setup on it.
    pub fn end_conn_attempt(&mut self, conn: &Connection) {
        self.end_attempt(conn.peer, true);
        if self.inflight.contains_key(&conn.peer) && conn.outgoing && self.is_open(conn) {
            self.setup_ended.insert(conn.peer);
        }
    }

    /// End the attempt counted for a dial (go `endDialAttempt`). A dial that
    /// connected leaves the peer protected for the gossip setup that follows,
    /// unless a setup has already ended without a stream, or there is no
    /// outgoing connection to the peer left.
    pub fn end_dial(&mut self, remote: PeerId, connected: bool) {
        let unprotect =
            !connected || self.setup_ended.contains(&remote) || !self.has_outgoing_conn(&remote);
        self.end_attempt(remote, unprotect);
    }

    fn end_attempt(&mut self, remote: PeerId, unprotect: bool) {
        match self.inflight.get_mut(&remote) {
            Some(count) if *count > 1 => *count -= 1,
            _ => {
                self.inflight.remove(&remote);
                self.setup_ended.remove(&remote);
            }
        }
        if unprotect {
            self.unprotect_idle(&remote);
        }
    }

    /// Unprotect `remote` if it has no counted attempt, and no gossip stream or
    /// no outgoing connection.
    fn unprotect_idle(&mut self, remote: &PeerId) {
        let in_use = self.streams.contains_key(remote) && self.has_outgoing_conn(remote);
        if !self.inflight.contains_key(remote) && !in_use {
            self.protected.remove(remote);
        }
    }

    // -- Streams this node opens -------------------------------------------

    /// `conn` was established (go `Connected`). Returns the setup to run on it,
    /// if this node is the one to open the gossip stream.
    pub fn connected(&mut self, local: &PeerId, conn: Connection) -> Option<StreamSetup> {
        if !conn.outgoing && !self.allow_incoming_gossip {
            self.unprotect_idle(&conn.peer);
            return None;
        }
        // The peer opens the stream.
        if !should_initiate_stream(local, &conn.peer) {
            return None;
        }
        // The DHT or gossipsub dialed the peer.
        if conn.outgoing && !self.is_protected(&conn.peer) {
            return None;
        }
        Some(self.begin_setup(conn))
    }

    /// go `goHandleConnected`, which starts the setup in the same step.
    fn begin_setup(&mut self, conn: Connection) -> StreamSetup {
        self.begin_peer_attempt(conn.peer);
        let opening = !self.has_stream(&conn.peer) && self.opening.insert(conn.peer);
        StreamSetup { conn, opening }
    }

    /// `setup` is done, with or without a stream.
    pub fn end_setup(&mut self, setup: &StreamSetup) {
        if setup.opening {
            self.opening.remove(&setup.conn.peer);
        }
        self.end_conn_attempt(&setup.conn);
    }

    /// Register a stream this node opened on `conn`, once its handshake is done
    /// (go `setUpStream`). `Err` returns the handle of a stream to reset: the
    /// peer got another one in the meantime, or `conn` has closed.
    pub fn add_opened(&mut self, conn: Connection, handle: S) -> Result<(), S> {
        if self.has_stream(&conn.peer) || !self.is_open(&conn) {
            return Err(handle);
        }
        let stream = GossipStream {
            conn,
            opened_here: true,
            handle,
        };
        self.streams.insert(conn.peer, stream);
        Ok(())
    }

    // -- Streams of the peers ----------------------------------------------

    /// Whether to take the gossip stream that the peer opened on `conn` (go
    /// `streamHandler`). `Err` is the reason to reset it. The caller counts an
    /// attempt first, so that a protection seen here lasts.
    pub fn accept(&self, conn: &Connection) -> Result<(), &'static str> {
        if !conn.outgoing {
            return if self.allow_incoming_gossip {
                Ok(())
            } else {
                Err("the peer dialed and EnableGossipService is false")
            };
        }
        if !self.is_protected(&conn.peer) {
            return Err("this node did not dial the peer for gossip");
        }
        // Both nodes can open a stream on this connection at the same time:
        // the mesh does so whatever the peer IDs are.
        if self.opening.contains(&conn.peer) || self.opened_here(&conn.peer) == Some(true) {
            return Err("keeping the stream opened here");
        }
        Ok(())
    }

    /// Register a stream the peer opened on `conn`, once its handshake is done.
    /// `Ok` returns the handle of the stream it replaces, which the caller
    /// closes. `Err` returns the handle of a stream to reset, as `conn` has
    /// closed.
    pub fn add_accepted(&mut self, conn: Connection, handle: S) -> Result<Option<S>, S> {
        if !self.is_open(&conn) {
            return Err(handle);
        }
        let stream = GossipStream {
            conn,
            opened_here: false,
            handle,
        };
        let old = self.streams.insert(conn.peer, stream);
        Ok(old.map(|s| s.handle))
    }

    /// The gossip stream of `remote` has ended. The caller closes its
    /// connection.
    pub fn remove_stream(&mut self, remote: &PeerId) -> Option<S> {
        self.streams.remove(remote).map(|s| s.handle)
    }

    /// `conn` has closed (go `Disconnected`). Returns the peer's gossip stream
    /// if it ran over `conn`: one on another connection is still in use.
    pub fn disconnected(&mut self, conn: &Connection) -> Option<S> {
        let current = self.streams.get(&conn.peer);
        let stream = if current.is_some_and(|s| s.conn.id == conn.id) {
            self.remove_stream(&conn.peer)
        } else {
            None
        };
        // While the peer has another outgoing connection, the mesh decides.
        if !self.inflight.contains_key(&conn.peer) && !self.has_outgoing_conn(&conn.peer) {
            self.protected.remove(&conn.peer);
        }
        stream
    }

    // -- Mesh --------------------------------------------------------------

    /// One mesh pass over the `relays` picked from the phonebook, up to
    /// `target` outgoing connections (go `DialPeersUntilTargetCount`, which
    /// dials as it goes and counts only the dials that connected).
    ///
    /// A connected relay that is not protected was dialed by the DHT or
    /// gossipsub, or a setup with it ended without a stream: it is adopted.
    pub fn mesh_pass(
        &mut self,
        relays: &[PeerId],
        target: usize,
        local: &PeerId,
        now: Instant,
        timeout: Duration,
    ) -> MeshPass {
        let dialed = self.dialed();
        let close = self.close_without_stream(&dialed, now, timeout);
        let closed: HashSet<PeerId> = close.iter().map(|c| c.peer).collect();
        let kept = dialed.iter().filter(|c| !closed.contains(&c.peer));
        let mut num_outgoing = kept.count();
        let mut pass = MeshPass {
            close,
            ..MeshPass::default()
        };
        let open = self.conns.open();
        for relay in relays {
            if num_outgoing >= target {
                break;
            }
            if closed.contains(relay) || relay == local {
                continue;
            }
            let mut conns = open.iter().filter(|c| c.peer == *relay).peekable();
            if conns.peek().is_none() {
                pass.dial.push(*relay);
                num_outgoing += 1;
                continue;
            }
            if self.is_protected(relay) {
                continue;
            }
            if let Some(conn) = conns.find(|c| c.outgoing) {
                self.protected.insert(*relay);
                pass.adopted.push(self.begin_setup(*conn));
                num_outgoing += 1;
            }
        }
        pass
    }

    /// Of `dialed`, the connections whose peer has had no gossip stream since a
    /// call at least `timeout` earlier (go `closeWithoutStream`). The first call
    /// that sees a connection without a stream starts its clock; one that has a
    /// stream, or is not in `dialed`, is forgotten. An attempt still in flight
    /// does not keep a connection: negotiation and handshake are each bounded at
    /// about 10 seconds, so one that has no stream by then is not going to.
    fn close_without_stream(
        &mut self,
        dialed: &[Connection],
        now: Instant,
        timeout: Duration,
    ) -> Vec<Connection> {
        let mut close = Vec::new();
        let mut seen = HashMap::new();
        for conn in dialed {
            if self.has_stream(&conn.peer) {
                continue;
            }
            let since = self.no_stream_since.get(&conn.id).copied().unwrap_or(now);
            if now.saturating_duration_since(since) < timeout {
                seen.insert(conn.id, since);
                continue;
            }
            // A stream the peer opens from now on finds it unprotected.
            self.protected.remove(&conn.peer);
            close.push(*conn);
        }
        self.no_stream_since = seen;
        close
    }

    // -- Reading -----------------------------------------------------------

    /// Record the routing address of the IP `remote` is connected from.
    pub fn set_routing_addr(&mut self, remote: PeerId, routing: Vec<u8>) {
        self.routing.insert(remote, routing);
    }

    /// Forget `remote`'s routing address (its last connection closed).
    pub fn clear_routing_addr(&mut self, remote: &PeerId) {
        self.routing.remove(remote);
    }

    /// `remote`'s routing address: the IP of its connection, or the bytes of
    /// the peer ID when it has no connection with an IP address (go
    /// `gsPeer.RoutingAddr`).
    pub fn routing_addr(&self, remote: &PeerId) -> Vec<u8> {
        self.routing
            .get(remote)
            .cloned()
            .unwrap_or_else(|| remote.to_bytes())
    }

    /// Whether `remote` has a gossip stream.
    pub fn has_stream(&self, remote: &PeerId) -> bool {
        self.streams.contains_key(remote)
    }

    /// The gossip stream of `remote`.
    pub fn get(&self, remote: &PeerId) -> Option<&S> {
        self.streams.get(remote).map(|s| &s.handle)
    }

    /// Whether this node opened the gossip stream of `remote`.
    pub fn opened_here(&self, remote: &PeerId) -> Option<bool> {
        self.streams.get(remote).map(|s| s.opened_here)
    }

    /// Whether the gossip stream of `remote` runs over a connection that this
    /// node dialed (go `wsPeer.outgoing`).
    pub fn is_outgoing(&self, remote: &PeerId) -> bool {
        self.streams.get(remote).is_some_and(|s| s.conn.outgoing)
    }

    /// The number of peers with a gossip stream over a connection that this
    /// node dialed (go `P2PNetwork.outgoingPeers`).
    pub fn num_outgoing(&self) -> usize {
        self.streams.values().filter(|s| s.conn.outgoing).count()
    }

    /// The gossip streams and their peers.
    pub fn iter(&self) -> impl Iterator<Item = (&PeerId, &S)> {
        self.streams.iter().map(|(peer, s)| (peer, &s.handle))
    }

    /// The number of gossip streams.
    pub fn len(&self) -> usize {
        self.streams.len()
    }

    /// True if there is no gossip stream.
    pub fn is_empty(&self) -> bool {
        self.streams.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use super::*;

    fn peer(byte: u8) -> PeerId {
        // Deterministic PeerIds derived from a fixed Ed25519 seed byte, so
        // relative ordering between two calls is stable across test runs
        // without depending on `PeerId::random()`'s actual ordering.
        let mut seed = [0u8; 32];
        seed[0] = byte;
        let keypair = libp2p::identity::Keypair::ed25519_from_bytes(seed).expect("valid seed");
        keypair.public().to_peer_id()
    }

    // -----------------------------------------------------------------
    // find_handler / dispatch-by-protocol
    // -----------------------------------------------------------------

    #[test]
    fn find_handler_matches_registered_protocol() {
        let handlers: StreamHandlers<&str> = vec![
            HandlerEntry {
                protocol: StreamProtocol::new("/algorand-ws/1.0.0"),
                handler: "v1",
            },
            HandlerEntry {
                protocol: StreamProtocol::new("/algorand-ws/2.2.0"),
                handler: "v22",
            },
        ];
        let found = find_handler(&handlers, &StreamProtocol::new("/algorand-ws/2.2.0"));
        assert_eq!(found, Some(&"v22"));
    }

    #[test]
    fn find_handler_returns_none_for_unregistered_protocol() {
        let handlers: StreamHandlers<&str> = vec![HandlerEntry {
            protocol: StreamProtocol::new("/algorand-ws/1.0.0"),
            handler: "v1",
        }];
        assert!(find_handler(&handlers, &StreamProtocol::new("/other/1.0.0")).is_none());
    }

    #[test]
    fn no_handler_error_matches_go_message_shape() {
        let local = peer(1);
        let remote = peer(2);
        let proto = StreamProtocol::new("/algorand-ws/2.2.0");
        let err = DispatchError::no_handler(local, &proto, remote);
        let msg = err.to_string();
        assert!(msg.contains("no handler for protocol"));
        assert!(msg.contains(proto.as_ref()));
        assert_eq!(err.log_level(), LogLevel::Error);
    }

    // -----------------------------------------------------------------
    // logDispatchError level selection (TestLogDispatchErrorDebugLevel /
    // TestLogDispatchErrorErrorLevel)
    // -----------------------------------------------------------------

    #[test]
    fn logged_error_reports_its_own_level() {
        let err = DispatchError::with_level("some debug error", LogLevel::Debug);
        assert_eq!(err.log_level(), LogLevel::Debug);
        assert_eq!(err.to_string(), "some debug error");
    }

    #[test]
    fn plain_error_defaults_to_error_level() {
        let err = DispatchError::new("some plain error");
        assert_eq!(err.log_level(), LogLevel::Error);
    }

    // -----------------------------------------------------------------
    // should_initiate_stream ordering rule
    // -----------------------------------------------------------------

    #[test]
    fn lower_peer_id_initiates_the_stream() {
        // `PeerId` ordering is derived from the multihash of the public
        // key, not from the seed bytes used to generate it, so sort two
        // freshly generated ids rather than assume a seed-byte ordering.
        let a = peer(1);
        let b = peer(2);
        let (low, high) = if a < b { (a, b) } else { (b, a) };
        assert!(low < high);
        assert!(should_initiate_stream(&low, &high));
        assert!(!should_initiate_stream(&high, &low));
    }

    // -----------------------------------------------------------------
    // StreamManager
    // -----------------------------------------------------------------

    const TIMEOUT: Duration = Duration::from_secs(30);

    /// The connections of a mock host.
    #[derive(Clone, Default)]
    struct TestConns(Arc<Mutex<Vec<Connection>>>);

    impl TestConns {
        fn add(&self, peer: PeerId, outgoing: bool) -> Connection {
            static NEXT: AtomicUsize = AtomicUsize::new(1);
            let id = ConnectionId::new_unchecked(NEXT.fetch_add(1, Ordering::Relaxed));
            let conn = Connection { id, peer, outgoing };
            self.0.lock().unwrap().push(conn);
            conn
        }

        fn close(&self, conn: Connection) {
            self.0.lock().unwrap().retain(|c| *c != conn);
        }
    }

    impl Connections for TestConns {
        fn open(&self) -> Vec<Connection> {
            self.0.lock().unwrap().clone()
        }
    }

    fn manager(allow_incoming: bool) -> (StreamManager<&'static str>, TestConns) {
        let conns = TestConns::default();
        (StreamManager::new(conns.clone(), allow_incoming), conns)
    }

    /// Two peer IDs, the lower one first.
    fn low_high() -> (PeerId, PeerId) {
        let (a, b) = (peer(1), peer(2));
        (a.min(b), a.max(b))
    }

    /// The peer opened a stream on `conn`, and `handshake` tells whether it got
    /// through (go `streamHandler`).
    fn stream_handler(
        sm: &mut StreamManager<&'static str>,
        conn: Connection,
        handle: &'static str,
        handshake: bool,
    ) -> Result<(), &'static str> {
        sm.begin_peer_attempt(conn.peer);
        let accepted = sm.accept(&conn);
        if accepted.is_ok() && handshake {
            sm.add_accepted(conn, handle).expect("connection is open");
        }
        sm.end_conn_attempt(&conn);
        accepted
    }

    /// Port of go's `TestStream_OneSetupPerPeer`.
    #[test]
    fn one_setup_per_peer() {
        for first_fails in [false, true] {
            let (local, remote) = low_high();
            let (mut sm, conns) = manager(true);
            sm.begin_dial(remote);
            let dialed = conns.add(remote, true);
            let theirs = conns.add(remote, false);
            let first = sm.connected(&local, dialed).unwrap();
            assert!(first.opening);
            // the first setup is under way: one for the other connection opens
            // nothing
            let second = sm.connected(&local, theirs).unwrap();
            assert!(!second.opening);
            sm.end_setup(&second);
            assert!(sm.opening.contains(&remote), "still the first one's");
            if !first_fails {
                sm.add_opened(dialed, "first").unwrap();
            }
            sm.end_setup(&first);
            assert!(sm.opening.is_empty());
            assert_eq!(sm.has_stream(&remote), !first_fails);
            sm.end_dial(remote, true);
            assert!(sm.inflight.is_empty());

            // a later one opens a stream only if the peer has none
            let later = sm.connected(&local, theirs).unwrap();
            assert_eq!(later.opening, first_fails);
            if later.opening {
                sm.add_opened(theirs, "later").unwrap();
            }
            sm.end_setup(&later);
            assert!(sm.has_stream(&remote));
            assert!(sm.inflight.is_empty() && sm.opening.is_empty());
        }
    }

    /// Port of go's `TestStream_KeepsOwnStreamOnDialedConn`: this node has the
    /// greater ID, so the peer opens a stream too when the mesh adopts the
    /// connection.
    #[test]
    fn keeps_own_stream_on_a_dialed_connection() {
        let (remote, local) = low_high();
        let adopt = || {
            let (mut sm, conns) = manager(true);
            let dialed = conns.add(remote, true);
            assert_eq!(sm.connected(&local, dialed), None, "the peer opens it");
            let mut pass = sm.mesh_pass(&[remote], 4, &local, Instant::now(), TIMEOUT);
            assert!(sm.is_protected(&remote));
            (sm, conns, dialed, pass.adopted.remove(0))
        };

        // own setup under way, also before it has done anything
        let (mut sm, _conns, dialed, setup) = adopt();
        assert!(stream_handler(&mut sm, dialed, "theirs", true).is_err());
        sm.add_opened(dialed, "own").unwrap();
        sm.end_setup(&setup);
        assert_eq!(sm.get(&remote), Some(&"own"));
        // own stream registered
        assert!(stream_handler(&mut sm, dialed, "theirs", true).is_err());
        assert_eq!(sm.get(&remote), Some(&"own"));
        assert!(sm.inflight.is_empty());

        // The rule covers connections this node dialed only: a stream on one the
        // peer made is taken, and the own one is reset.
        let (mut sm, conns, dialed, setup) = adopt();
        let peers = conns.add(remote, false);
        assert_eq!(stream_handler(&mut sm, peers, "theirs", true), Ok(()));
        assert_eq!(sm.add_opened(dialed, "own"), Err("own"));
        sm.end_setup(&setup);
        assert_eq!(sm.get(&remote), Some(&"theirs"));
    }

    /// Port of go's `TestStream_HandleConnectedOpensOnItsConn`.
    #[test]
    fn a_setup_is_for_the_connection_that_was_established() {
        let (local, remote) = low_high();
        let (mut sm, conns) = manager(true);
        let _other = conns.add(remote, false);
        sm.begin_dial(remote);
        let conn = conns.add(remote, true);
        let setup = sm.connected(&local, conn).unwrap();
        assert_eq!(setup.conn, conn);
        sm.add_opened(setup.conn, "s").unwrap();
        assert!(sm.is_outgoing(&remote));
        assert_eq!(sm.streams[&remote].conn, conn);
        assert_eq!(sm.num_outgoing(), 1);
    }

    /// go `Connected`: no stream is opened to a peer this node did not dial for
    /// gossip, to a lower peer ID, or to a peer that dialed a node without the
    /// gossip service.
    #[test]
    fn connections_without_a_setup() {
        let (low, high) = low_high();
        let (mut sm, conns) = manager(true);
        assert_eq!(sm.connected(&low, conns.add(high, true)), None);
        assert_eq!(sm.connected(&high, conns.add(low, false)), None);
        assert!(sm.connected(&low, conns.add(high, false)).is_some());

        let (mut sm, conns) = manager(false);
        let theirs = conns.add(high, false);
        assert_eq!(sm.connected(&low, theirs), None);
        assert!(stream_handler(&mut sm, theirs, "s", true).is_err());
        sm.begin_dial(high);
        let dialed = conns.add(high, true);
        assert!(sm.connected(&low, dialed).is_some());
    }

    /// Port of go's `TestStreamNonDialedOutgoingConnection`: a stream on an
    /// outgoing connection that another component made is refused.
    #[test]
    fn a_stream_on_a_connection_not_dialed_for_gossip_is_refused() {
        let remote = peer(1);
        let (mut sm, conns) = manager(true);
        let conn = conns.add(remote, true);
        assert!(stream_handler(&mut sm, conn, "s", true).is_err());
        sm.begin_dial(remote);
        assert_eq!(stream_handler(&mut sm, conn, "s", true), Ok(()));
        assert!(sm.has_stream(&remote));
    }

    /// Port of go's
    /// `TestStream_ConcurrentProblemDoesNotUnprotectWhileAnotherAttemptInFlight`.
    #[test]
    fn does_not_unprotect_while_another_attempt_is_in_flight() {
        let remote = peer(1);
        let (mut sm, conns) = manager(true);
        sm.begin_dial(remote);
        let conn = conns.add(remote, true);
        sm.begin_peer_attempt(remote); // the one that succeeds
        sm.end_dial(remote, true);
        assert_eq!(stream_handler(&mut sm, conn, "bad", false), Ok(()));
        assert!(sm.is_protected(&remote));
        sm.add_accepted(conn, "good").unwrap();
        sm.end_conn_attempt(&conn);
        assert!(sm.is_protected(&remote), "it has a stream");
    }

    /// Port of go's `TestStream_ConcurrentBadAttemptsUnprotectOnce`.
    #[test]
    fn two_concurrent_bad_attempts_unprotect_when_the_last_one_ends() {
        let remote = peer(1);
        let (mut sm, conns) = manager(true);
        sm.begin_dial(remote);
        let conn = conns.add(remote, true);
        sm.end_dial(remote, true);
        sm.begin_peer_attempt(remote);
        sm.begin_peer_attempt(remote);
        sm.end_conn_attempt(&conn);
        assert!(sm.is_protected(&remote));
        sm.end_conn_attempt(&conn);
        assert!(!sm.is_protected(&remote));
        assert!(sm.setup_ended.is_empty());
    }

    /// Port of go's `TestStream_DialAttemptProtection`.
    #[test]
    fn a_dial_protects_the_peer_until_it_ends() {
        let remote = peer(1);
        // connected, and another attempt fails while the dial is pending
        let (mut sm, conns) = manager(true);
        sm.begin_dial(remote);
        let theirs = conns.add(remote, false);
        assert_eq!(stream_handler(&mut sm, theirs, "bad", false), Ok(()));
        assert!(sm.is_protected(&remote));
        conns.add(remote, true);
        sm.end_dial(remote, true);
        assert!(sm.is_protected(&remote));
        // failed
        let (mut sm, _conns) = manager(true);
        sm.begin_dial(remote);
        sm.end_dial(remote, false);
        assert!(!sm.is_protected(&remote));
        // connected, and the connection closed again
        let (mut sm, _conns) = manager(true);
        sm.begin_dial(remote);
        sm.end_dial(remote, true);
        assert!(!sm.is_protected(&remote));
    }

    /// go `endConnAttempt`: a setup that failed on the dialed connection before
    /// the dial has ended leaves nothing to wait for.
    #[test]
    fn a_dial_does_not_wait_for_a_setup_that_has_ended() {
        let (local, remote) = low_high();
        let (mut sm, conns) = manager(true);
        sm.begin_dial(remote);
        let setup = sm.connected(&local, conns.add(remote, true)).unwrap();
        sm.end_setup(&setup);
        assert!(sm.is_protected(&remote), "the dial is counted");
        sm.end_dial(remote, true);
        assert!(!sm.is_protected(&remote));
    }

    /// Port of go's `TestStream_DisconnectedUnprotectsWithoutOutgoingConn`.
    #[test]
    fn unprotected_when_the_last_outgoing_connection_closes() {
        let remote = peer(1);
        let (mut sm, conns) = manager(true);
        sm.begin_dial(remote);
        let (closed, other) = (conns.add(remote, true), conns.add(remote, true));
        sm.end_dial(remote, true);
        conns.close(closed);
        sm.disconnected(&closed);
        assert!(sm.is_protected(&remote));
        conns.close(other);
        sm.disconnected(&other);
        assert!(!sm.is_protected(&remote));
    }

    /// go `Disconnected`: a gossip stream on another connection stays.
    #[test]
    fn a_closed_connection_takes_only_its_own_stream() {
        let remote = peer(1);
        let (mut sm, conns) = manager(true);
        let (first, second) = (conns.add(remote, false), conns.add(remote, false));
        sm.add_accepted(first, "s").unwrap();
        conns.close(second);
        assert_eq!(sm.disconnected(&second), None);
        assert!(sm.has_stream(&remote));
        conns.close(first);
        assert_eq!(sm.disconnected(&first), Some("s"));
        assert!(sm.is_empty());
        // and a stream whose connection closed during the handshake is reset
        assert_eq!(sm.add_accepted(first, "late"), Err("late"));
        assert_eq!(sm.add_opened(first, "late"), Err("late"));
    }

    /// Port of go's `TestP2PRemovePeerKeepsOpenPeer`: with two streams of one
    /// peer, the end of either leaves the other in use and the peer protected.
    /// go registers a stream before it finds that it lost, and then restores the
    /// older one; here the one that lost is never registered.
    #[test]
    fn a_stream_that_lost_does_not_take_the_other_with_it() {
        let (local, remote) = low_high();
        let (mut sm, conns) = manager(true);
        sm.begin_dial(remote);
        let dialed = conns.add(remote, true);
        let setup = sm.connected(&local, dialed).unwrap();
        sm.end_dial(remote, true);
        let theirs = conns.add(remote, false);
        assert_eq!(stream_handler(&mut sm, theirs, "first", true), Ok(()));
        assert_eq!(sm.add_opened(dialed, "second"), Err("second"));
        sm.end_setup(&setup);
        assert_eq!(sm.get(&remote), Some(&"first"));
        assert!(sm.is_protected(&remote));
        // the other one closes: nothing is left
        conns.close(dialed);
        sm.disconnected(&dialed);
        assert!(sm.has_stream(&remote));
        conns.close(theirs);
        assert_eq!(sm.disconnected(&theirs), Some("first"));
        assert!(!sm.is_protected(&remote));
    }

    /// Port of go's `TestStream_HandlerKeepsOldStreamOnDispatchProblem` and
    /// `TestStream_HandlerDispatchesBeforeTouchingOldStream`.
    #[test]
    fn only_a_stream_that_got_through_replaces_the_old_one() {
        let remote = peer(1);
        let (mut sm, conns) = manager(true);
        let conn = conns.add(remote, false);
        assert_eq!(sm.add_accepted(conn, "old"), Ok(None));
        assert_eq!(stream_handler(&mut sm, conn, "bad", false), Ok(()));
        assert_eq!(sm.get(&remote), Some(&"old"));
        assert_eq!(sm.add_accepted(conn, "new"), Ok(Some("old")));
        assert_eq!(sm.get(&remote), Some(&"new"));
        assert_eq!(sm.opened_here(&remote), Some(false));
        assert_eq!(sm.iter().collect::<Vec<_>>(), [(&remote, &"new")]);
        assert_eq!(sm.len(), 1);
    }

    /// Dial `remote` and connect.
    fn dial(sm: &mut StreamManager<&'static str>, conns: &TestConns, remote: PeerId) -> Connection {
        sm.begin_dial(remote);
        let conn = conns.add(remote, true);
        sm.end_dial(remote, true);
        conn
    }

    /// go `closeWithoutStream`.
    #[test]
    fn a_dialed_connection_without_a_stream_is_closed_after_the_timeout() {
        let local = peer(9);
        let (a, b, c) = (peer(1), peer(2), peer(3));
        let (mut sm, conns) = manager(true);
        let conn_a = dial(&mut sm, &conns, a);
        let conn_b = dial(&mut sm, &conns, b);
        let conn_c = dial(&mut sm, &conns, c);
        sm.add_accepted(conn_b, "s").unwrap();
        // an attempt in flight does not keep the connection
        sm.begin_peer_attempt(c);
        let t0 = Instant::now();
        let mut pass = |now| sm.mesh_pass(&[a], 9, &local, now, TIMEOUT);
        assert_eq!(pass(t0), MeshPass::default());
        assert_eq!(pass(t0 + TIMEOUT / 2), MeshPass::default());
        let due = pass(t0 + TIMEOUT);
        assert_eq!(due.close, [conn_a, conn_c]);
        assert_eq!(due.dial, [], "not in the pass that closed it");
        assert!(!sm.is_protected(&a) && !sm.is_protected(&c));
        assert!(sm.is_protected(&b));

        // the clock of a new connection starts anew
        conns.close(conn_a);
        let conn_a = dial(&mut sm, &conns, a);
        let mut pass = |now| sm.mesh_pass(&[], 9, &local, now, TIMEOUT).close;
        assert_eq!(pass(t0 + 2 * TIMEOUT), []);
        assert_eq!(pass(t0 + 3 * TIMEOUT), [conn_a]);
    }

    /// go `DialPeersUntilTargetCount`.
    #[test]
    fn a_mesh_pass_adopts_and_dials_up_to_the_target() {
        let local = peer(9);
        let (adopted, theirs, kept, d, e) = (peer(1), peer(2), peer(3), peer(4), peer(5));
        let (mut sm, conns) = manager(true);
        let conn = conns.add(adopted, true);
        conns.add(theirs, false);
        dial(&mut sm, &conns, kept);
        let relays = [adopted, theirs, local, kept, d, e];
        let now = Instant::now();
        let mut pass = sm.mesh_pass(&relays, 3, &local, now, TIMEOUT);
        let setup = pass.adopted.pop().unwrap();
        assert_eq!((setup.conn, setup.opening), (conn, true));
        assert!(pass.adopted.is_empty() && pass.close.is_empty());
        assert_eq!(pass.dial, [d], "next to the kept and the adopted one");
        assert!(sm.is_protected(&adopted));
        assert!(!sm.is_protected(&theirs), "the peer made the connection");
        // the next pass leaves the adopted one alone
        let pass = sm.mesh_pass(&relays, 2, &local, now, TIMEOUT);
        assert_eq!(pass, MeshPass::default());
    }
}
