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

//! Background broadcast thread with priority queues.
//!
//! `BroadcastThread` manages two MPSC channels — one high-priority (for
//! agreement votes and proposal payloads) and one bulk (everything else).
//! A background tokio task drains the high-priority queue first (all pending
//! messages), then processes one bulk message, matching the priority-drain
//! semantics of Go's `broadcastThread` in `network/wsNetwork.go`.
//!
//! # Stale Message Dropping
//!
//! Each enqueued message is timestamped with [`Instant::now()`].  Before
//! sending, the broadcast loop checks whether the message has been queued
//! longer than [`MAX_MESSAGE_QUEUE_DURATION`] (25 seconds).  Stale messages
//! are dropped and logged at debug level.
//!
//! # BroadcastConnectionsLimit
//!
//! When broadcasting, at most `broadcast_connections_limit` peers receive
//! each message.  Peers are iterated in the order returned by the `peers_fn`
//! closure (matching Go's linear scan with early break).
//!
//! # Go reference
//!
//! - `network/wsNetwork.go` — `broadcastThread()` (lines 1315-1429)
//! - `network/wsNetwork.go` — `innerBroadcast()` (lines 1495-1536)
//! - `network/gossipNode.go` — `highPriorityTag()`, `Relay()`

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::frame_writer::{Broadcast, SendQueues, SEND_BUFFER_LENGTH};
use crate::message::OutgoingMessage;
use crate::metrics::{Event, NetworkTagMetrics};
use crate::tag::Tag;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Maximum time a message can sit in the broadcast queue before being
/// considered stale and dropped.
///
/// Matches `maxMessageQueueDuration` in `go-algorand/network/wsNetwork.go`.
pub const MAX_MESSAGE_QUEUE_DURATION: Duration = Duration::from_secs(25);

/// Channel buffer size for the high-priority broadcast queue.
///
/// As in go, that of a peer's queues.
const HIGH_PRIO_BUFFER: usize = SEND_BUFFER_LENGTH;

/// Channel buffer size for the bulk broadcast queue.
///
/// Matches Go's `broadcastQueueBulk` buffer of 100.
const BULK_BUFFER: usize = 100;

// ---------------------------------------------------------------------------
// Broadcast request
// ---------------------------------------------------------------------------

/// A message queued for broadcast, carrying enqueue timestamp and an
/// optional peer address to exclude from delivery.
#[derive(Debug)]
pub struct BroadcastRequest {
    /// The outgoing message (tag + payload).
    pub msg: OutgoingMessage,
    /// When the message was enqueued (for stale detection).
    pub enqueued: Instant,
    /// Remote address of the peer to exclude (the originator).
    pub exclude_peer: Option<String>,
}

// ---------------------------------------------------------------------------
// Priority classification
// ---------------------------------------------------------------------------

/// Returns `true` if the given tag should be routed to the high-priority
/// broadcast queue.
///
/// Matches Go's `highPriorityTag()` in `network/gossipNode.go`:
/// AgreementVote ("AV") and ProposalPayload ("PP") are high-priority.
pub fn is_high_priority_tag(tag: &Tag) -> bool {
    matches!(tag, Tag::AgreementVote | Tag::ProposalPayload)
}

// ---------------------------------------------------------------------------
// Peer provider trait
// ---------------------------------------------------------------------------

/// A snapshot of connected peers for broadcasting.
///
/// The broadcast thread calls this on each broadcast cycle to get the
/// current set of peers.  The implementor is expected to return a
/// lightweight list (address + send handle) that can be iterated.
#[derive(Clone)]
pub struct BroadcastPeer {
    /// Remote address of the peer.
    pub addr: String,
    /// Send handle for delivering messages.
    pub handle: Arc<dyn PeerSendRef>,
    /// Priority weight assigned via the `NetPrio` challenge/response
    /// protocol.
    ///
    /// Mirrors go's `wsPeer.prioWeight` (`network/wsPeer.go`), set by
    /// `prioTracker.setPriority` (`network/netprio.go`) from
    /// `NetPrioScheme.GetPrioWeight`'s stake lookup (`net_prio.rs`); `0` for
    /// a peer that proved no account.
    pub prio_weight: u64,
}

/// Trait-object-safe interface for sending a message to a peer.
pub trait PeerSendRef: Send + Sync {
    /// Queues the message for this peer.
    fn send(&self, message: &Broadcast) -> Result<(), crate::errors::PeerError>;
}

impl PeerSendRef for SendQueues {
    fn send(&self, message: &Broadcast) -> Result<(), crate::errors::PeerError> {
        self.broadcast(message)
    }
}

// ---------------------------------------------------------------------------
// BroadcastHandle — cloneable sender-side reference
// ---------------------------------------------------------------------------

/// A lightweight, cloneable handle for enqueuing broadcast messages.
///
/// Obtained via [`BroadcastThread::handle()`] and can be passed to tasks
/// that need to enqueue relay messages (e.g. the receive/dispatch loop).
#[derive(Clone)]
pub struct BroadcastHandle {
    /// Sender for the high-priority queue.
    tx_high: mpsc::Sender<BroadcastRequest>,
    /// Sender for the bulk queue.
    tx_bulk: mpsc::Sender<BroadcastRequest>,
    metrics: Arc<NetworkTagMetrics>,
}

impl BroadcastHandle {
    /// Enqueue a message for broadcast (routes by tag priority).
    pub fn enqueue(
        &self,
        tag: Tag,
        data: Vec<u8>,
        exclude_peer: Option<String>,
    ) -> Result<(), BroadcastError> {
        let request = BroadcastRequest {
            msg: OutgoingMessage::new(tag, data),
            enqueued: Instant::now(),
            exclude_peer,
        };
        let queue = match is_high_priority_tag(&tag) {
            true => &self.tx_high,
            false => &self.tx_bulk,
        };
        queue.try_send(request).map_err(|_| {
            self.metrics.count(Event::BroadcastQueueFull, 1);
            BroadcastError::QueueFull
        })
    }
}

// ---------------------------------------------------------------------------
// BroadcastThread
// ---------------------------------------------------------------------------

/// Background broadcast thread with priority queues.
///
/// Manages two MPSC channels (high-priority and bulk), drains them in
/// priority order, drops stale messages, and delivers each message to
/// at most `broadcast_connections_limit` connected peers.
pub struct BroadcastThread {
    handle: BroadcastHandle,
    /// Handle to the background task (for shutdown awaiting).
    task: Option<JoinHandle<()>>,
    /// Cancellation token for coordinated shutdown.
    cancel: CancellationToken,
}

impl BroadcastThread {
    /// Create and start a new `BroadcastThread`.
    ///
    /// # Arguments
    ///
    /// * `peers_fn` — closure called each broadcast cycle to obtain the
    ///   current list of connected peers.  Called from the background task.
    /// * `broadcaster` — sends each message to the peers.
    /// * `cancel` — cancellation token for coordinated shutdown.
    pub fn start<F>(peers_fn: F, broadcaster: Broadcaster, cancel: CancellationToken) -> Self
    where
        F: Fn() -> Vec<BroadcastPeer> + Send + 'static,
    {
        let (tx_high, rx_high) = mpsc::channel(HIGH_PRIO_BUFFER);
        let (tx_bulk, rx_bulk) = mpsc::channel(BULK_BUFFER);

        let handle = BroadcastHandle {
            tx_high,
            tx_bulk,
            metrics: Arc::clone(&broadcaster.metrics),
        };
        let inner_cancel = cancel.clone();
        let task = tokio::spawn(broadcast_loop(
            rx_high,
            rx_bulk,
            peers_fn,
            broadcaster,
            inner_cancel,
        ));

        Self {
            handle,
            task: Some(task),
            cancel,
        }
    }

    /// The handle to queue messages, which tasks can clone.
    pub fn handle(&self) -> &BroadcastHandle {
        &self.handle
    }

    /// Signal shutdown and await the background task.
    pub async fn stop(&mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors from the broadcast subsystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BroadcastError {
    /// The broadcast queue is full.
    QueueFull,
}

impl std::fmt::Display for BroadcastError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BroadcastError::QueueFull => write!(f, "broadcast queue full"),
        }
    }
}

impl std::error::Error for BroadcastError {}

// ---------------------------------------------------------------------------
// Background task
// ---------------------------------------------------------------------------

/// The main broadcast loop.
///
/// Priority drain semantics (matching Go's `broadcastThread`):
/// 1. Drain all pending high-priority messages (non-blocking).
/// 2. Try both queues non-blocking (high-prio first).
/// 3. If nothing available, block until a message arrives on either queue
///    or cancellation fires.
async fn broadcast_loop<F>(
    mut rx_high: mpsc::Receiver<BroadcastRequest>,
    mut rx_bulk: mpsc::Receiver<BroadcastRequest>,
    peers_fn: F,
    broadcaster: Broadcaster,
    cancel: CancellationToken,
) where
    F: Fn() -> Vec<BroadcastPeer> + Send + 'static,
{
    loop {
        // Phase 1: drain all pending high-priority messages.
        while let Ok(request) = rx_high.try_recv() {
            let peers = peers_fn();
            broadcaster.send(request, &peers);
        }

        // Phase 2: try both queues non-blocking.
        let mut got_message = false;
        if let Ok(request) = rx_high.try_recv() {
            let peers = peers_fn();
            broadcaster.send(request, &peers);
            got_message = true;
        }
        if !got_message {
            if let Ok(request) = rx_bulk.try_recv() {
                let peers = peers_fn();
                broadcaster.send(request, &peers);
                got_message = true;
            }
        }

        if got_message {
            continue;
        }

        // Phase 3: block until a message arrives or cancellation fires.
        tokio::select! {
            _ = cancel.cancelled() => {
                tracing::debug!("broadcast thread shutting down");
                return;
            }
            Some(request) = rx_high.recv() => {
                let peers = peers_fn();
                broadcaster.send(request, &peers);
            }
            Some(request) = rx_bulk.recv() => {
                let peers = peers_fn();
                broadcaster.send(request, &peers);
            }
        }
    }
}

/// Sends messages to the peers of a transport (go `msgBroadcaster`).
#[derive(Clone)]
pub struct Broadcaster {
    /// To how many peers a message goes (go `BroadcastConnectionsLimit`).
    pub connections_limit: u32,
    /// go `EnableVoteCompression`.
    pub vote_compression: bool,
    /// The counters of the node.
    pub metrics: Arc<NetworkTagMetrics>,
}

impl Broadcaster {
    /// Deliver a single broadcast request to peers.
    ///
    /// - Drops the message if it has been queued longer than
    ///   [`MAX_MESSAGE_QUEUE_DURATION`].
    /// - Skips the excluded peer (the originator).
    /// - Orders peers by descending [`BroadcastPeer::prio_weight`] before
    ///   applying the cap (mirrors go's `peersHeap`-ordered `wn.peers` —
    ///   `network/peersheap.go`'s `Less`, present since the original open-source
    ///   release — so `innerBroadcast`'s linear scan there already visits
    ///   higher-priority peers first; here the ordering is applied explicitly
    ///   since `peers` isn't necessarily kept pre-sorted between broadcasts). A
    ///   stable sort preserves the incoming relative order among peers with
    ///   equal weight (notably, the common case where every weight is `0`),
    ///   matching the current no-priority-tracking behavior exactly when no
    ///   priority has been set on any peer.
    /// - Sends to at most `connections_limit` peers.
    pub fn send(&self, request: BroadcastRequest, peers: &[BroadcastPeer]) {
        let metrics = &self.metrics;
        let queued = request.enqueued.elapsed().as_micros() as u64;
        metrics.count(Event::BroadcastQueueMicros, queued);
        let start = Instant::now();
        let (tag, data) = (request.msg.tag, &request.msg.payload);
        let message = Broadcast::new(tag, data, request.enqueued, self.vote_compression);
        let Some(message) = message else {
            tracing::debug!(%tag, "dropping a stale broadcast message");
            metrics.count(Event::BroadcastsDropped, 1);
            return;
        };
        if self.vote_compression && tag == Tag::AgreementVote {
            metrics.count(Event::VoteUncompressedBytes, data.len() as u64);
            let compressed = message.compressed_vote.as_ref().map_or(0, |v| v.len());
            metrics.count(Event::VoteCompressedBytes, compressed as u64);
        }

        let mut ordered: Vec<&BroadcastPeer> = peers.iter().collect();
        ordered.sort_by_key(|p| std::cmp::Reverse(p.prio_weight));
        let mut sent = 0;
        for peer in ordered {
            if sent >= self.connections_limit {
                break;
            }
            if request.exclude_peer.as_ref() == Some(&peer.addr) {
                continue;
            }
            match peer.handle.send(&message) {
                Ok(()) => sent += 1,
                Err(error) => {
                    tracing::debug!(addr = %peer.addr, %error, "a peer does not get a message");
                    metrics.count(Event::PeerBroadcastDropped, 1);
                }
            }
        }
        metrics.count(Event::Broadcasts, 1);
        let took = start.elapsed().as_micros() as u64;
        metrics.count(Event::BroadcastSendMicros, took);
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framing::decode_frame;
    use bytes::Bytes;
    use std::sync::{Arc, Mutex};

    // -----------------------------------------------------------------------
    // Mock peer sender
    // -----------------------------------------------------------------------

    fn broadcaster(connections_limit: u32) -> Broadcaster {
        Broadcaster {
            connections_limit,
            vote_compression: true,
            metrics: Arc::default(),
        }
    }

    /// What happens to a message for all peers is counted as in go.
    #[test]
    fn messages_for_all_peers_are_counted() {
        struct Full;
        impl PeerSendRef for Full {
            fn send(&self, _: &Broadcast) -> Result<(), crate::errors::PeerError> {
                Err(crate::errors::PeerError::SendBufferFull)
            }
        }
        let mut broadcaster = broadcaster(35);
        let (good, _sent) = make_mock_peer("good");
        let full = BroadcastPeer {
            addr: "full".into(),
            handle: Arc::new(Full),
            prio_weight: 0,
        };
        let peers = [good, full];
        let send = |broadcaster: &Broadcaster, age| {
            let request = BroadcastRequest {
                msg: OutgoingMessage::new(Tag::AgreementVote, b"no vote".to_vec()),
                enqueued: Instant::now() - Duration::from_secs(age),
                exclude_peer: None,
            };
            broadcaster.send(request, &peers);
        };
        let count = |event| broadcaster.metrics.events(event);
        send(&broadcaster, 2);
        send(&broadcaster, 26);
        assert_eq!(count(Event::Broadcasts), 1);
        assert_eq!(count(Event::BroadcastsDropped), 1);
        assert_eq!(count(Event::PeerBroadcastDropped), 1);
        let queued = count(Event::BroadcastQueueMicros) / 1_000_000;
        assert_eq!(queued, 28);
        assert_eq!(count(Event::VoteUncompressedBytes), 7);

        // nothing takes the messages out of the queue
        let (tx_high, _high) = mpsc::channel(1);
        let (tx_bulk, _bulk) = mpsc::channel(1);
        let handle = BroadcastHandle {
            tx_high,
            tx_bulk,
            metrics: Arc::clone(&broadcaster.metrics),
        };
        handle.enqueue(Tag::Transaction, vec![1], None).unwrap();
        assert_eq!(count(Event::BroadcastQueueFull), 0);
        handle.enqueue(Tag::Transaction, vec![1], None).unwrap_err();
        assert_eq!(count(Event::BroadcastQueueFull), 1);

        broadcaster.vote_compression = false;
        send(&broadcaster, 0);
        assert_eq!(broadcaster.metrics.events(Event::VoteUncompressedBytes), 7);
        assert_eq!(broadcaster.metrics.events(Event::Broadcasts), 2);
    }

    /// A mock peer sender that records all messages sent to it.
    #[derive(Default, Clone)]
    struct MockPeerSender {
        messages: Arc<Mutex<Vec<Bytes>>>,
    }

    impl PeerSendRef for MockPeerSender {
        fn send(&self, message: &Broadcast) -> Result<(), crate::errors::PeerError> {
            self.messages.lock().unwrap().push(message.frame.clone());
            Ok(())
        }
    }

    fn make_mock_peer(addr: &str) -> (BroadcastPeer, MockPeerSender) {
        make_mock_peer_with_priority(addr, 0)
    }

    fn make_mock_peer_with_priority(
        addr: &str,
        prio_weight: u64,
    ) -> (BroadcastPeer, MockPeerSender) {
        let sender = MockPeerSender::default();
        let peer = BroadcastPeer {
            addr: addr.to_string(),
            handle: Arc::new(sender.clone()),
            prio_weight,
        };
        (peer, sender)
    }

    // -----------------------------------------------------------------------
    // Priority tag classification
    // -----------------------------------------------------------------------

    #[test]
    fn high_priority_tags() {
        assert!(is_high_priority_tag(&Tag::AgreementVote));
        assert!(is_high_priority_tag(&Tag::ProposalPayload));
    }

    #[test]
    fn bulk_tags() {
        assert!(!is_high_priority_tag(&Tag::Transaction));
        assert!(!is_high_priority_tag(&Tag::MsgOfInterest));
        assert!(!is_high_priority_tag(&Tag::StateProofSig));
        assert!(!is_high_priority_tag(&Tag::VoteBundle));
        assert!(!is_high_priority_tag(&Tag::VotePacked));
    }

    // -----------------------------------------------------------------------
    // Enqueue routing: AV/PP go to high-priority, others to bulk
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn enqueue_routes_av_to_high_priority() {
        let cancel = CancellationToken::new();
        let (peer, sender) = make_mock_peer("10.0.0.1:4160");
        let peers = vec![peer];
        let peers_arc = Arc::new(Mutex::new(peers));

        let peers_fn = {
            let p = peers_arc.clone();
            move || p.lock().unwrap().clone()
        };

        let mut bt = BroadcastThread::start(peers_fn, broadcaster(35), cancel.clone());

        bt.handle()
            .enqueue(Tag::AgreementVote, vec![1, 2, 3], None)
            .unwrap();

        // Give the background task time to process.
        tokio::time::sleep(Duration::from_millis(50)).await;

        {
            let msgs = sender.messages.lock().unwrap();
            assert_eq!(msgs.len(), 1);
            assert_eq!(msgs[0], &b"AV\x01\x02\x03"[..]);
        }

        bt.stop().await;
    }

    #[tokio::test]
    async fn enqueue_routes_pp_to_high_priority() {
        let cancel = CancellationToken::new();
        let (peer, sender) = make_mock_peer("10.0.0.1:4160");
        let peers = vec![peer];
        let peers_arc = Arc::new(Mutex::new(peers));

        let peers_fn = {
            let p = peers_arc.clone();
            move || p.lock().unwrap().clone()
        };

        let mut bt = BroadcastThread::start(peers_fn, broadcaster(35), cancel.clone());

        bt.handle()
            .enqueue(Tag::ProposalPayload, vec![4, 5], None)
            .unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;

        {
            let msgs = sender.messages.lock().unwrap();
            assert_eq!(msgs.len(), 1);
            assert!(msgs[0].starts_with(b"PP"));
        }

        bt.stop().await;
    }

    #[tokio::test]
    async fn enqueue_routes_tx_to_bulk() {
        let cancel = CancellationToken::new();
        let (peer, sender) = make_mock_peer("10.0.0.1:4160");
        let peers = vec![peer];
        let peers_arc = Arc::new(Mutex::new(peers));

        let peers_fn = {
            let p = peers_arc.clone();
            move || p.lock().unwrap().clone()
        };

        let mut bt = BroadcastThread::start(peers_fn, broadcaster(35), cancel.clone());

        bt.handle()
            .enqueue(Tag::Transaction, vec![6, 7], None)
            .unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;

        {
            let msgs = sender.messages.lock().unwrap();
            assert_eq!(msgs.len(), 1);
            assert!(msgs[0].starts_with(b"TX"));
        }

        bt.stop().await;
    }

    // -----------------------------------------------------------------------
    // Priority ordering: AV/PP messages sent before bulk messages
    // -----------------------------------------------------------------------

    /// Log entry: (tag, payload).
    type BroadcastLogEntry = (Tag, Vec<u8>);

    #[tokio::test]
    async fn priority_messages_sent_before_bulk() {
        let cancel = CancellationToken::new();

        // We'll use an ordered log of (tag, payload) tuples.
        let log: Arc<Mutex<Vec<BroadcastLogEntry>>> = Arc::new(Mutex::new(Vec::new()));

        // Custom sender that logs to the shared log.
        #[derive(Clone)]
        struct LoggingSender {
            log: Arc<Mutex<Vec<BroadcastLogEntry>>>,
        }

        impl PeerSendRef for LoggingSender {
            fn send(&self, message: &Broadcast) -> Result<(), crate::errors::PeerError> {
                let (tag, data) = decode_frame(&message.frame).unwrap();
                self.log.lock().unwrap().push((tag, data.to_vec()));
                Ok(())
            }
        }

        let sender = LoggingSender { log: log.clone() };
        let peer = BroadcastPeer {
            addr: "10.0.0.1:4160".to_string(),
            handle: Arc::new(sender),
            prio_weight: 0,
        };
        let peers = vec![peer];
        let peers_arc = Arc::new(Mutex::new(peers));

        // Don't start the broadcast thread yet — enqueue messages first, then
        // start so they're all queued when the thread begins processing.
        let (tx_high, rx_high) = mpsc::channel(HIGH_PRIO_BUFFER);
        let (tx_bulk, rx_bulk) = mpsc::channel(BULK_BUFFER);

        // Enqueue a bulk message first, then two high-priority messages.
        tx_bulk
            .try_send(BroadcastRequest {
                msg: OutgoingMessage::new(Tag::Transaction, vec![1]),
                enqueued: Instant::now(),
                exclude_peer: None,
            })
            .unwrap();

        tx_high
            .try_send(BroadcastRequest {
                msg: OutgoingMessage::new(Tag::AgreementVote, vec![2]),
                enqueued: Instant::now(),
                exclude_peer: None,
            })
            .unwrap();

        tx_high
            .try_send(BroadcastRequest {
                msg: OutgoingMessage::new(Tag::ProposalPayload, vec![3]),
                enqueued: Instant::now(),
                exclude_peer: None,
            })
            .unwrap();

        let inner_cancel = cancel.clone();
        let peers_fn = {
            let p = peers_arc.clone();
            move || p.lock().unwrap().clone()
        };

        let task = tokio::spawn(broadcast_loop(
            rx_high,
            rx_bulk,
            peers_fn,
            broadcaster(35),
            inner_cancel,
        ));

        // Wait for processing.
        tokio::time::sleep(Duration::from_millis(100)).await;

        cancel.cancel();
        let _ = task.await;

        let entries = log.lock().unwrap();
        assert_eq!(
            entries.len(),
            3,
            "expected 3 messages, got {}",
            entries.len()
        );

        // Both high-priority messages should appear before the bulk message.
        // The first two should be AV and PP (order between them may vary
        // depending on channel scheduling, but both must precede TX).
        let high_prio_tags: Vec<Tag> = entries[..2].iter().map(|(t, _)| *t).collect();
        assert!(
            high_prio_tags.contains(&Tag::AgreementVote),
            "AV should be in first two"
        );
        assert!(
            high_prio_tags.contains(&Tag::ProposalPayload),
            "PP should be in first two"
        );
        assert_eq!(entries[2].0, Tag::Transaction, "TX should be last");
    }

    // -----------------------------------------------------------------------
    // Stale message dropping
    // -----------------------------------------------------------------------

    #[test]
    fn stale_message_is_dropped() {
        let (peer, sender) = make_mock_peer("10.0.0.1:4160");
        let peers = vec![peer];

        let stale_request = BroadcastRequest {
            msg: OutgoingMessage::new(Tag::Transaction, vec![99]),
            // Enqueued 30 seconds ago — older than 25s threshold.
            enqueued: Instant::now() - Duration::from_secs(30),
            exclude_peer: None,
        };

        broadcaster(35).send(stale_request, &peers);

        let msgs = sender.messages.lock().unwrap();
        assert!(msgs.is_empty(), "stale message should have been dropped");
    }

    #[test]
    fn fresh_message_is_not_dropped() {
        let (peer, sender) = make_mock_peer("10.0.0.1:4160");
        let peers = vec![peer];

        let fresh_request = BroadcastRequest {
            msg: OutgoingMessage::new(Tag::Transaction, vec![42]),
            enqueued: Instant::now(),
            exclude_peer: None,
        };

        broadcaster(35).send(fresh_request, &peers);

        let msgs = sender.messages.lock().unwrap();
        assert_eq!(msgs.len(), 1);
    }

    // -----------------------------------------------------------------------
    // BroadcastConnectionsLimit: only N peers receive each broadcast
    // -----------------------------------------------------------------------

    #[test]
    fn broadcast_connections_limit_caps_delivery() {
        let mut peers = Vec::new();
        let mut senders = Vec::new();
        for i in 0..5 {
            let (peer, sender) = make_mock_peer(&format!("10.0.0.{}:4160", i + 1));
            peers.push(peer);
            senders.push(sender);
        }

        let request = BroadcastRequest {
            msg: OutgoingMessage::new(Tag::Transaction, vec![1]),
            enqueued: Instant::now(),
            exclude_peer: None,
        };

        // Limit to 3 peers.
        broadcaster(3).send(request, &peers);

        let total_sent: usize = senders
            .iter()
            .map(|s| s.messages.lock().unwrap().len())
            .sum();
        assert_eq!(total_sent, 3, "should send to exactly 3 peers");
    }

    #[test]
    fn broadcast_connections_limit_zero_sends_to_none() {
        let (peer, sender) = make_mock_peer("10.0.0.1:4160");
        let peers = vec![peer];

        let request = BroadcastRequest {
            msg: OutgoingMessage::new(Tag::Transaction, vec![1]),
            enqueued: Instant::now(),
            exclude_peer: None,
        };

        // Limit of 0 — no peers should receive.
        // Note: Go checks `BroadcastConnectionsLimit >= 0 && sentMessageCount >= limit`,
        // but with u32 this is always >= 0, and sentCount 0 >= 0, so none are sent.
        // Actually Go: `if wn.config.BroadcastConnectionsLimit >= 0 && sentMessageCount >= wn.config.BroadcastConnectionsLimit`
        // With limit=0, 0 >= 0 is true, so break immediately.
        broadcaster(0).send(request, &peers);

        let msgs = sender.messages.lock().unwrap();
        assert!(msgs.is_empty(), "limit=0 should send to no peers");
    }

    // -----------------------------------------------------------------------
    // Priority-weighted peer ordering under BroadcastConnectionsLimit
    // (ports go's TestWebsocketNetworkPrioLimit, network/wsNetwork_test.go)
    // -----------------------------------------------------------------------

    #[test]
    fn broadcast_connections_limit_favors_higher_priority_peer() {
        // Mirrors go's TestWebsocketNetworkPrioLimit: netB has prio=100,
        // netC has prio=10, BroadcastConnectionsLimit=1 — only the
        // higher-priority peer (B) should receive the broadcast.
        let (peer_b, sender_b) = make_mock_peer_with_priority("B", 100);
        let (peer_c, sender_c) = make_mock_peer_with_priority("C", 10);
        // Insert the lower-priority peer first, so an implementation that
        // ignores priority and just takes the first `limit` peers in
        // insertion order would (wrongly) favor C.
        let peers = vec![peer_c, peer_b];

        let request = BroadcastRequest {
            msg: OutgoingMessage::new(Tag::Transaction, vec![1]),
            enqueued: Instant::now(),
            exclude_peer: None,
        };

        broadcaster(1).send(request, &peers);

        assert_eq!(
            sender_b.messages.lock().unwrap().len(),
            1,
            "higher-priority peer B (prio=100) should receive the broadcast"
        );
        assert!(
            sender_c.messages.lock().unwrap().is_empty(),
            "lower-priority peer C (prio=10) should NOT receive the broadcast"
        );
    }

    #[test]
    fn uncapped_broadcast_still_reaches_every_peer_regardless_of_priority() {
        // With no effective cap, priority ordering must not change *who*
        // receives the message — only the order peers are visited in.
        let (peer_low, sender_low) = make_mock_peer_with_priority("low", 1);
        let (peer_high, sender_high) = make_mock_peer_with_priority("high", 100);
        let (peer_zero, sender_zero) = make_mock_peer_with_priority("zero", 0);
        let peers = vec![peer_low, peer_high, peer_zero];

        let request = BroadcastRequest {
            msg: OutgoingMessage::new(Tag::Transaction, vec![1]),
            enqueued: Instant::now(),
            exclude_peer: None,
        };

        broadcaster(u32::MAX).send(request, &peers);

        assert_eq!(sender_low.messages.lock().unwrap().len(), 1);
        assert_eq!(sender_high.messages.lock().unwrap().len(), 1);
        assert_eq!(sender_zero.messages.lock().unwrap().len(), 1);
    }

    #[test]
    fn equal_priority_peers_preserve_relative_order() {
        // All-zero (or otherwise equal) priority weights is the common case
        // today (no priority ever set) — the sort must be stable so this
        // matches the pre-existing insertion-order behavior exactly.
        let mut peers = Vec::new();
        let mut senders = Vec::new();
        for i in 0..5 {
            let (peer, sender) = make_mock_peer(&format!("10.0.0.{}:4160", i + 1));
            peers.push(peer);
            senders.push(sender);
        }

        let request = BroadcastRequest {
            msg: OutgoingMessage::new(Tag::Transaction, vec![1]),
            enqueued: Instant::now(),
            exclude_peer: None,
        };

        broadcaster(3).send(request, &peers);

        // The first 3 peers in insertion order receive it, same as before
        // priority ordering existed.
        assert_eq!(senders[0].messages.lock().unwrap().len(), 1);
        assert_eq!(senders[1].messages.lock().unwrap().len(), 1);
        assert_eq!(senders[2].messages.lock().unwrap().len(), 1);
        assert_eq!(senders[3].messages.lock().unwrap().len(), 0);
        assert_eq!(senders[4].messages.lock().unwrap().len(), 0);
    }

    // -----------------------------------------------------------------------
    // Exclude peer: originating peer doesn't receive the relayed message
    // -----------------------------------------------------------------------

    #[test]
    fn exclude_peer_skips_originator() {
        let (peer1, sender1) = make_mock_peer("10.0.0.1:4160");
        let (peer2, sender2) = make_mock_peer("10.0.0.2:4160");
        let (peer3, sender3) = make_mock_peer("10.0.0.3:4160");
        let peers = vec![peer1, peer2, peer3];

        let request = BroadcastRequest {
            msg: OutgoingMessage::new(Tag::AgreementVote, vec![5]),
            enqueued: Instant::now(),
            exclude_peer: Some("10.0.0.2:4160".to_string()),
        };

        broadcaster(35).send(request, &peers);

        assert_eq!(
            sender1.messages.lock().unwrap().len(),
            1,
            "peer 1 should receive"
        );
        assert_eq!(
            sender2.messages.lock().unwrap().len(),
            0,
            "peer 2 (excluded) should NOT receive"
        );
        assert_eq!(
            sender3.messages.lock().unwrap().len(),
            1,
            "peer 3 should receive"
        );
    }

    #[test]
    fn exclude_peer_not_counted_against_limit() {
        // With 3 peers and limit=2, excluding one peer should still allow
        // 2 other peers to receive the message.
        let (peer1, sender1) = make_mock_peer("10.0.0.1:4160");
        let (peer2, sender2) = make_mock_peer("10.0.0.2:4160");
        let (peer3, sender3) = make_mock_peer("10.0.0.3:4160");
        let peers = vec![peer1, peer2, peer3];

        let request = BroadcastRequest {
            msg: OutgoingMessage::new(Tag::Transaction, vec![9]),
            enqueued: Instant::now(),
            exclude_peer: Some("10.0.0.2:4160".to_string()),
        };

        broadcaster(2).send(request, &peers);

        // Peer 2 is skipped, peers 1 and 3 receive (limit = 2).
        assert_eq!(sender1.messages.lock().unwrap().len(), 1);
        assert_eq!(sender2.messages.lock().unwrap().len(), 0);
        assert_eq!(sender3.messages.lock().unwrap().len(), 1);
    }

    // -----------------------------------------------------------------------
    // Start / stop lifecycle
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn start_and_stop() {
        let cancel = CancellationToken::new();
        let mut bt = BroadcastThread::start(Vec::new, broadcaster(35), cancel);
        bt.stop().await;
    }

    #[tokio::test]
    async fn enqueue_after_stop_returns_error() {
        let cancel = CancellationToken::new();
        let mut bt = BroadcastThread::start(Vec::new, broadcaster(35), cancel);
        bt.stop().await;

        // After stop, channels are closed, so enqueue should fail.
        // Actually tx channels are still alive since BroadcastThread owns them.
        // But the receiver is dropped, so try_send will fail.
        let result = bt.handle().enqueue(Tag::Transaction, vec![1], None);
        assert!(result.is_err());
    }

    // -----------------------------------------------------------------------
    // Edge case: broadcast with no peers
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn broadcast_with_no_peers() {
        let cancel = CancellationToken::new();
        let mut bt = BroadcastThread::start(Vec::new, broadcaster(35), cancel.clone());

        // Should not panic or hang.
        bt.handle()
            .enqueue(Tag::Transaction, vec![1], None)
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;

        bt.stop().await;
    }
}
