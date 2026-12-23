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

//! What is sent to a peer, whatever the transport: from a message to the frames
//! of the connection.
//!
//! go has one path for websocket connections and libp2p streams. A message for
//! all peers is made once ([`Broadcast`], go `preparePeerData`), put into one of
//! the two queues of each ([`SendQueues`], go `writeNonBlock`), and written by
//! one loop ([`FrameWriter`], go `writeLoop`). The transports only write bytes
//! ([`FrameSink`]). It is compared with go in `tests/write_loop_go_parity.rs`.

use std::collections::HashSet;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub use bytes::Bytes;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, RwLock};
use tokio_util::sync::CancellationToken;

use crate::broadcast::{is_high_priority_tag, MAX_MESSAGE_QUEUE_DURATION};
use crate::compression::zstd_compress_msg;
use crate::errors::PeerError;
use crate::frame_reader::Transport;
use crate::message_filter::{generate_message_digest, MessageFilter, MESSAGE_FILTER_SIZE};
use crate::metrics::{Event, NetworkTagMetrics};
use crate::peer_features::{stateful_table_size, PeerFeatureFlags};
use crate::read_progress::PEER_DISCONNECTION_ACK_DURATION;
use crate::request_response::{encode_uvarint, RequestTracker, RESPONSE_HASH_FIELD};
use crate::tag::Tag;
use crate::tag::MAX_MESSAGE_LENGTH;
use crate::topics::{Topic, Topics};
use crate::vpack::{self, StatefulEncoder, VOTE_COMPRESSION_ABORT_BYTE};

/// How many messages each queue of a peer holds (go
/// `outgoingMessagesBufferSize`): the votes of two steps, which are the next
/// votes and the down votes of the current protocol.
pub const SEND_BUFFER_LENGTH: usize = 5000 + 6000;

/// Why the write loop ended by itself (go `disconnectReason`).
const STALE_WRITE: &str = "DisconnectStaleWrite";
const WRITE_ERROR: &str = "WriteError";
const SLOW_CONNECTION: &str = "SlowConnection";

/// The tag of a message, followed by its data.
fn frame(tag: Tag, data: &[u8]) -> Bytes {
    [&tag.as_bytes()[..], data].concat().into()
}

/// A message for all peers.
pub struct Broadcast {
    pub(crate) frame: Bytes,
    /// The frame for the peers that take compressed votes.
    pub(crate) compressed_vote: Option<Bytes>,
    /// Zeros for a small message.
    digest: [u8; 32],
    high_priority: bool,
    enqueued: Instant,
}

impl Broadcast {
    /// `enqueued` is when the node wanted to send it. `None` if that is too long
    /// ago. The vote for the peers that take compressed ones is made only if this
    /// node does so too (`vote_compression`).
    pub fn new(tag: Tag, data: &[u8], enqueued: Instant, vote_compression: bool) -> Option<Self> {
        if enqueued.elapsed() > MAX_MESSAGE_QUEUE_DURATION {
            return None;
        }
        let compressed_vote = match tag {
            Tag::AgreementVote if vote_compression => vpack::compress_vote(data)
                .inspect_err(|error| tracing::warn!(%error, "a vote is sent uncompressed"))
                .ok(),
            _ => None,
        };
        Some(Self {
            frame: match tag {
                Tag::ProposalPayload => frame(tag, &zstd_compress_msg(data)),
                _ => frame(tag, data),
            },
            compressed_vote: compressed_vote.map(|vote| frame(tag, &vote)),
            digest: match tag {
                Tag::MsgDigestSkip => [0; 32],
                _ if data.len() < MESSAGE_FILTER_SIZE => [0; 32],
                _ => generate_message_digest(&tag, data),
            },
            high_priority: is_high_priority_tag(&tag),
            enqueued,
        })
    }
}

/// Called when the message of [`Queued`] was written or dropped.
pub type OnRelease = Arc<dyn Fn() + Send + Sync>;

/// A message in the queue of a peer (go `sendMessage`).
pub struct Queued {
    frame: Bytes,
    /// When the node wanted to send it, which decides whether it is stale.
    enqueued: Instant,
    /// When it came into the queue.
    peer_enqueued: Instant,
    on_release: Option<OnRelease>,
}

impl Drop for Queued {
    fn drop(&mut self) {
        if let Some(on_release) = self.on_release.take() {
            on_release();
        }
    }
}

/// The two queues of a peer, of which the write loop empties one first.
#[derive(Clone)]
pub struct SendQueues {
    high_priority: mpsc::Sender<Queued>,
    bulk: mpsc::Sender<Queued>,
    /// The messages that the peer has.
    outgoing_filter: Option<Arc<MessageFilter>>,
    /// Whether the peer takes compressed votes.
    compressed_votes: bool,
    metrics: Option<Arc<NetworkTagMetrics>>,
}

/// The other end of [`SendQueues`].
pub struct QueuedMessages {
    high_priority: mpsc::Receiver<Queued>,
    bulk: mpsc::Receiver<Queued>,
}

impl QueuedMessages {
    /// `None` if there are no more messages and no more senders.
    async fn next(&mut self) -> Option<Queued> {
        tokio::select! {
            biased;
            Some(message) = self.high_priority.recv() => Some(message),
            Some(message) = self.bulk.recv() => Some(message),
            else => None,
        }
    }
}

impl SendQueues {
    /// The queues of a peer, of `length` messages each.
    pub fn new(
        length: usize,
        features: PeerFeatureFlags,
        outgoing_filter: Option<Arc<MessageFilter>>,
        metrics: Option<Arc<NetworkTagMetrics>>,
    ) -> (Self, QueuedMessages) {
        let (high_priority, high_priority_messages) = mpsc::channel(length);
        let (bulk, bulk_messages) = mpsc::channel(length);
        let queues = Self {
            high_priority,
            bulk,
            outgoing_filter,
            compressed_votes: features.contains(PeerFeatureFlags::COMPRESSED_VOTE_VPACK),
            metrics,
        };
        let messages = QueuedMessages {
            high_priority: high_priority_messages,
            bulk: bulk_messages,
        };
        (queues, messages)
    }

    /// Queues a message for all peers.
    pub fn broadcast(&self, message: &Broadcast) -> Result<(), PeerError> {
        let compressed = message.compressed_vote.as_ref();
        let frame = compressed.filter(|_| self.compressed_votes);
        self.write_non_block(
            frame.unwrap_or(&message.frame).clone(),
            message.high_priority,
            &message.digest,
            message.enqueued,
        )
    }

    /// Queues a message for this peer only, as it is.
    pub fn unicast(
        &self,
        tag: Tag,
        data: &[u8],
        high_priority: bool,
        enqueued: Instant,
    ) -> Result<(), PeerError> {
        self.write_non_block(frame(tag, data), high_priority, &[0; 32], enqueued)
    }

    /// Queues a request or a response, which the peer gets in any case.
    /// `on_release` is called when it was written or dropped.
    pub fn unfiltered(
        &self,
        tag: Tag,
        data: &[u8],
        enqueued: Instant,
        on_release: Option<OnRelease>,
    ) -> Result<(), PeerError> {
        push(&self.bulk, frame(tag, data), enqueued, on_release)
    }

    /// go's `writeNonBlock`. The length is that of the frame, and a message
    /// without a digest has one of zeros, which a peer can say it has.
    fn write_non_block(
        &self,
        frame: Bytes,
        high_priority: bool,
        digest: &[u8; 32],
        enqueued: Instant,
    ) -> Result<(), PeerError> {
        if let Some(filter) = &self.outgoing_filter {
            if frame.len() > MESSAGE_FILTER_SIZE && filter.check_digest(digest, false, false) {
                if let Some(metrics) = &self.metrics {
                    metrics.record_filtered_out(frame.len() as u64);
                }
                return Ok(());
            }
        }
        let queue = match high_priority {
            true => &self.high_priority,
            false => &self.bulk,
        };
        push(queue, frame, enqueued, None)
    }

    /// Asks the peer to end the compression of votes with state.
    pub fn end_stateful_votes(&self) {
        let abort = || frame(Tag::VotePacked, &[VOTE_COMPRESSION_ABORT_BYTE]);
        if push(&self.high_priority, abort(), Instant::now(), None).is_err() {
            let _ = push(&self.bulk, abort(), Instant::now(), None);
        }
    }

    /// Sends a request and waits for the response, until the connection closes.
    pub async fn request(
        &self,
        tracker: &RequestTracker,
        closing: &CancellationToken,
        tag: Tag,
        topics: Topics,
        timeout: Duration,
    ) -> Result<Topics, PeerError> {
        let (request, hash, response) = tracker.prepare_request(topics).await;
        if let Err(error) = self.unfiltered(tag, &request, Instant::now(), None) {
            tracker.cancel_request(hash).await;
            return Err(error);
        }
        // counted once it is in the queue, as in go: a response to a request
        // that is not counted has the peer dropped
        tracker.mark_request_sent();
        let error = tokio::select! {
            biased;
            () = closing.cancelled() => PeerError::ConnectionClosed,
            response = tokio::time::timeout(timeout, response) => match response {
                Ok(Ok(topics)) => return Ok(topics),
                Ok(Err(_)) => return Err(PeerError::ResponseChannelClosed),
                Err(_) => PeerError::RequestTimeout,
            },
        };
        tracker.cancel_request(hash).await;
        Err(error)
    }

    /// Queues the response to the request with this hash (go `wsPeer.Respond`:
    /// a peer that is closing is no error). `on_release` is called when the
    /// response was written or dropped.
    pub fn respond(
        &self,
        closing: &CancellationToken,
        request_hash: u64,
        mut topics: Topics,
        on_release: Option<OnRelease>,
    ) -> Result<(), PeerError> {
        let hash = encode_uvarint(request_hash);
        topics.0.push(Topic::new(RESPONSE_HASH_FIELD, hash));
        let response = topics.marshal();
        if closing.is_cancelled() {
            if let Some(on_release) = on_release {
                on_release();
            }
            return Ok(());
        }
        match self.unfiltered(Tag::TopicMsgResp, &response, Instant::now(), on_release) {
            Err(PeerError::ConnectionClosed) => Ok(()),
            queued => queued,
        }
    }
}

fn push(
    queue: &mpsc::Sender<Queued>,
    frame: Bytes,
    enqueued: Instant,
    on_release: Option<OnRelease>,
) -> Result<(), PeerError> {
    let message = Queued {
        frame,
        enqueued,
        peer_enqueued: Instant::now(),
        on_release,
    };
    queue.try_send(message).map_err(|error| match error {
        TrySendError::Full(_) => PeerError::SendBufferFull,
        TrySendError::Closed(_) => PeerError::ConnectionClosed,
    })
}

/// The bytes of a connection.
pub trait FrameSink: Send {
    /// Writes a message.
    fn write(&mut self, frame: Bytes) -> impl Future<Output = Result<(), String>> + Send;
    /// Tells the peer that the connection ends.
    fn close(&mut self) -> impl Future<Output = ()> + Send;
}

/// Writes the messages of a peer (go `wsPeer.writeLoop`).
pub struct FrameWriter {
    /// The peer, for the log.
    pub remote_addr: String,
    /// The transport of the connection.
    pub transport: Transport,
    /// The features that both sides have.
    pub features: PeerFeatureFlags,
    /// See [`FrameReader`](crate::frame_reader::FrameReader).
    pub stateful_vote_enabled: Arc<AtomicBool>,
    /// The tags that the peer wants.
    pub send_message_tags: Arc<RwLock<HashSet<Tag>>>,
    /// The counters of the node.
    pub metrics: Option<Arc<NetworkTagMetrics>>,
    /// When something was last received from the peer, or written to it.
    pub last_packet_time: Arc<RwLock<Instant>>,
    /// Made with the first vote that is compressed with state.
    pub encoder: Option<StatefulEncoder>,
}

impl FrameWriter {
    /// Writes the messages until the connection closes, which a failure of this
    /// loop does. Returns the reason of that (go `disconnectReason`).
    pub async fn run(
        mut self,
        mut sink: impl FrameSink,
        mut messages: QueuedMessages,
        closing: CancellationToken,
    ) -> Option<&'static str> {
        let mut ended = None;
        loop {
            let message = tokio::select! {
                biased;
                () = closing.cancelled() => break,
                message = messages.next() => message,
            };
            let Some(message) = message else { break };
            if let Err(reason) = self.write(&mut sink, message, &closing).await {
                tracing::warn!(peer = %self.remote_addr, reason, "the write loop ends");
                ended = Some(reason);
                break;
            }
        }
        closing.cancel();
        // after a write that failed there is no place for another message, and a
        // peer that does not read must not hold the connection
        if !matches!(ended, Some(WRITE_ERROR | SLOW_CONNECTION)) {
            let _ = tokio::time::timeout(PEER_DISCONNECTION_ACK_DURATION, sink.close()).await;
        }
        ended
    }

    /// go's `writeLoopSendMsg`, with the limit that `checkSlowWritingPeer` sets
    /// on a websocket: a message must be written within 25 s of when it was to
    /// be sent. go waits for a libp2p stream as long as it is open.
    async fn write(
        &mut self,
        sink: &mut impl FrameSink,
        message: Queued,
        closing: &CancellationToken,
    ) -> Result<(), &'static str> {
        let len = message.frame.len();
        if len > MAX_MESSAGE_LENGTH {
            tracing::error!(peer = %self.remote_addr, len, "a message is too long to be sent");
            return Ok(());
        }
        let Some(tag) = message.frame.get(..2).and_then(Tag::from_bytes) else {
            return Ok(());
        };
        if !self.send_message_tags.read().await.contains(&tag) {
            return Ok(());
        }
        let (tag, frame) = match self.compress_vote(tag, &message.frame[2..]) {
            Ok(Some(vote)) => (Tag::VotePacked, frame(Tag::VotePacked, &vote)),
            Ok(None) => (tag, message.frame.clone()),
            Err(error) => {
                tracing::warn!(
                    peer = %self.remote_addr, %error,
                    "ending the compression of votes with state"
                );
                self.count(Event::VpackCompressionErrors, 1);
                self.count(Event::VpackAbortsSent, 1);
                self.stateful_vote_enabled.store(false, Ordering::Release);
                let abort = self::frame(Tag::VotePacked, &[VOTE_COMPRESSION_ABORT_BYTE]);
                let abort = self.write_in_time(sink, abort, MAX_MESSAGE_QUEUE_DURATION, closing);
                let _ = abort.await;
                (tag, message.frame.clone())
            }
        };

        let age = message.enqueued.elapsed();
        let Some(left) = MAX_MESSAGE_QUEUE_DURATION.checked_sub(age) else {
            tracing::warn!(peer = %self.remote_addr, %tag, ?age, "a message is stale");
            self.record_dropped("stale message");
            return Err(STALE_WRITE);
        };
        let len = frame.len() as u64;
        let written = self.write_in_time(sink, frame, left, closing).await;
        match written {
            Err(SLOW_CONNECTION) => self.count(Event::SlowDrops, 1),
            Err(_) if !closing.is_cancelled() => self.record_dropped("write err"),
            _ => {}
        }
        written?;
        *self.last_packet_time.write().await = Instant::now();
        if let Some(metrics) = &self.metrics {
            let traffic = match self.transport {
                Transport::Ws => &metrics.ws,
                Transport::P2p => &metrics.p2p,
            };
            traffic.record_sent(tag, len, message.peer_enqueued.elapsed());
        }
        Ok(())
    }

    /// go's `wsPeerMsgCodec.compress`: `None` if the message is sent as it is.
    fn compress_vote(
        &mut self,
        tag: Tag,
        data: &[u8],
    ) -> Result<Option<Vec<u8>>, vpack::VpackError> {
        if tag != Tag::AgreementVote
            || !self.stateful_vote_enabled.load(Ordering::Acquire)
            || vpack::is_likely_uncompressed_msgpack(data)
        {
            return Ok(None);
        }
        let encoder = match &mut self.encoder {
            Some(encoder) => encoder,
            none => none.insert(StatefulEncoder::new(stateful_table_size(self.features))?),
        };
        let vote = encoder.compress(data)?;
        self.count(Event::VpackUncompressedBytes, data.len() as u64);
        self.count(Event::VpackCompressedBytes, vote.len() as u64);
        Ok(Some(vote))
    }

    fn count(&self, event: Event, n: u64) {
        if let Some(metrics) = &self.metrics {
            metrics.count(event, n);
        }
    }

    fn record_dropped(&self, reason: &'static str) {
        if let Some(metrics) = &self.metrics {
            metrics.record_dropped(reason);
        }
    }

    /// Writes to a websocket within `limit`; when it closes, the write has as
    /// long as the close message. A stream is reset when it closes.
    async fn write_in_time(
        &self,
        sink: &mut impl FrameSink,
        frame: Bytes,
        limit: Duration,
        closing: &CancellationToken,
    ) -> Result<(), &'static str> {
        let (limit, at_close) = match self.transport {
            Transport::Ws => (limit, PEER_DISCONNECTION_ACK_DURATION),
            Transport::P2p => (Duration::MAX, Duration::ZERO),
        };
        let closed = async {
            closing.cancelled().await;
            tokio::time::sleep(at_close).await;
        };
        tokio::select! {
            biased;
            written = tokio::time::timeout(limit, sink.write(frame)) => match written {
                Ok(written) => written.map_err(|error| {
                    tracing::debug!(error, "a write failed");
                    WRITE_ERROR
                }),
                Err(_) => Err(SLOW_CONNECTION),
            },
            () = closed => Err(WRITE_ERROR),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// A peer that reads everything, or nothing.
    struct Peer {
        stalled: bool,
    }

    impl FrameSink for Peer {
        async fn write(&mut self, _: Bytes) -> Result<(), String> {
            match self.stalled {
                true => std::future::pending().await,
                false => Ok(()),
            }
        }

        async fn close(&mut self) {
            let _ = self.write(Bytes::new()).await;
        }
    }

    fn queues(length: usize) -> (SendQueues, QueuedMessages) {
        SendQueues::new(length, PeerFeatureFlags::empty(), None, None)
    }

    fn writer() -> FrameWriter {
        FrameWriter {
            remote_addr: "test".to_string(),
            transport: Transport::Ws,
            features: PeerFeatureFlags::empty(),
            stateful_vote_enabled: Arc::default(),
            send_message_tags: Arc::new(RwLock::new(Tag::ACTIVE_TAGS.iter().copied().collect())),
            metrics: None,
            last_packet_time: Arc::new(RwLock::new(Instant::now())),
            encoder: None,
        }
    }

    /// go `writeLoop` takes from `sendBufferHighPrio` before `sendBufferBulk`.
    /// Votes and proposals for all peers go there, go `highPriorityTag`.
    #[tokio::test]
    async fn votes_and_proposals_are_written_before_what_waits() {
        let (queues, mut messages) = queues(10);
        let now = Instant::now();
        for tag in [
            Tag::Transaction,
            Tag::AgreementVote,
            Tag::VoteBundle,
            Tag::ProposalPayload,
        ] {
            let message = Broadcast::new(tag, b"all", now, false).unwrap();
            queues.broadcast(&message).unwrap();
        }
        queues
            .unicast(Tag::TopicMsgResp, b"one", true, now)
            .unwrap();
        queues
            .unicast(Tag::AgreementVote, b"one", false, now)
            .unwrap();
        drop(queues);
        let mut order = Vec::new();
        while let Some(message) = messages.next().await {
            order.push(String::from_utf8(message.frame[..2].to_vec()).unwrap());
        }
        assert_eq!(order, ["AV", "PP", "TS", "TX", "VB", "AV"]);
    }

    /// Queues a response that counts its release.
    fn respond(
        queues: &SendQueues,
        closing: &CancellationToken,
        released: &Arc<AtomicUsize>,
    ) -> Result<(), PeerError> {
        let released = Arc::clone(released);
        let on_release: OnRelease = Arc::new(move || {
            released.fetch_add(1, Ordering::SeqCst);
        });
        queues.respond(closing, 1, Topics::new(), Some(on_release))
    }

    /// go `TestSendMessageCallbacks` and `TestSendMessageCallbackDrain`.
    #[tokio::test]
    async fn a_message_is_released_when_it_is_written_or_dropped() {
        for closed in [false, true] {
            let (queues, messages) = queues(50);
            let (closing, released) = (CancellationToken::new(), Arc::default());
            for _ in 0..50 {
                respond(&queues, &closing, &released).unwrap();
            }
            assert_eq!(released.load(Ordering::SeqCst), 0);
            if closed {
                closing.cancel();
            }
            drop(queues);
            let peer = Peer { stalled: false };
            assert_eq!(writer().run(peer, messages, closing.clone()).await, None);
            assert_eq!(released.load(Ordering::SeqCst), 50, "closed: {closed}");
            assert!(closing.is_cancelled());
        }
    }

    /// go `TestRespondSendQueueFull`.
    #[test]
    fn a_response_is_dropped_if_the_queue_is_full() {
        let (queues, messages) = queues(4);
        let (closing, released) = (CancellationToken::new(), Arc::default());
        for _ in 0..4 {
            respond(&queues, &closing, &released).unwrap();
        }
        assert_eq!(released.load(Ordering::SeqCst), 0);
        let error = respond(&queues, &closing, &released).unwrap_err();
        assert!(matches!(error, PeerError::SendBufferFull), "{error:?}");
        assert_eq!(released.load(Ordering::SeqCst), 1);
        assert_eq!(messages.bulk.len(), 4);
    }

    /// go `TestRespondAfterClose`: no error, whether or not the queue is still
    /// there or has a place.
    #[test]
    fn a_response_to_a_closed_peer_is_released() {
        for (length, gone) in [(100, false), (1, false), (1, true)] {
            let (queues, messages) = queues(length);
            let (closing, released) = (CancellationToken::new(), Arc::default());
            let messages = (!gone).then_some(messages);
            if !gone {
                closing.cancel();
            }
            for n in 1..=100 {
                respond(&queues, &closing, &released).unwrap();
                assert_eq!(released.load(Ordering::SeqCst), n);
            }
            assert!(messages.is_none_or(|m| m.bulk.is_empty()));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_without_a_response_leaves_nothing_behind() {
        let limit = Duration::from_secs(4);
        for (length, closed, gone, want, sent) in [
            (2, false, false, "request timed out", 1),
            (2, true, false, "connection closed", 1),
            (1, false, false, "send buffer full", 0),
            (2, false, true, "connection closed", 0),
        ] {
            let (queues, messages) = queues(length);
            let messages = (!gone).then_some(messages);
            let _ = queues.unicast(Tag::Transaction, b"first", false, Instant::now());
            let tracker = RequestTracker::new();
            let closing = CancellationToken::new();
            if closed {
                closing.cancel();
            }
            let started = tokio::time::Instant::now();
            let request = queues.request(
                &tracker,
                &closing,
                Tag::UniEnsBlockReq,
                Topics::new(),
                limit,
            );
            let error = request.await.unwrap_err();
            assert!(error.to_string().to_lowercase().contains(want), "{error}");
            let waited = if want.contains("timed out") {
                limit
            } else {
                Duration::ZERO
            };
            assert_eq!(started.elapsed(), waited);
            assert_eq!(tracker.pending_count().await, 0);
            assert_eq!(tracker.outstanding_topic_requests(), sent);
            drop(messages);
        }
    }

    /// go `TestCheckSlowWritingPeer` and `TestSlowPeerDisconnection`: the 25 s
    /// are counted from when the message was to be sent.
    #[tokio::test(start_paused = true)]
    async fn a_peer_that_does_not_read_is_dropped() {
        for age in [0, 20] {
            let (queues, messages) = queues(1);
            let enqueued = Instant::now() - Duration::from_secs(age);
            queues
                .unicast(Tag::Transaction, b"t", false, enqueued)
                .unwrap();
            let closing = CancellationToken::new();
            let started = tokio::time::Instant::now();
            let peer = Peer { stalled: true };
            let reason = writer().run(peer, messages, closing.clone()).await;
            assert_eq!(reason, Some(SLOW_CONNECTION));
            assert!(closing.is_cancelled());
            // the age is measured with the real clock
            let seconds = (started.elapsed().as_secs_f64() + 0.5) as u64;
            assert_eq!(seconds, 25 - age);
        }
    }

    /// The write and the close message have 5 s, go `CloseWithMessage`. A
    /// stream is waited for until it closes, and is then reset at once.
    #[tokio::test(start_paused = true)]
    async fn a_peer_that_does_not_read_does_not_hold_a_closing_connection() {
        for (transport, writing, closed_after, end) in [
            (Transport::Ws, false, 1, 1 + 5),
            (Transport::Ws, true, 1, 1 + 5),
            (Transport::P2p, true, 1000, 1000),
        ] {
            let (queues, messages) = queues(1);
            if writing {
                queues
                    .unicast(Tag::Transaction, b"t", false, Instant::now())
                    .unwrap();
            }
            let closing = CancellationToken::new();
            let started = tokio::time::Instant::now();
            let peer = Peer { stalled: true };
            let mut writer = writer();
            writer.transport = transport;
            let run = writer.run(peer, messages, closing.clone());
            let close = async {
                tokio::time::sleep(Duration::from_secs(closed_after)).await;
                closing.cancel();
            };
            tokio::join!(run, close);
            assert_eq!(started.elapsed().as_secs(), end, "{transport:?} {writing}");
        }
    }

    #[test]
    fn the_queues_are_as_long_as_in_go() {
        let p = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_CURRENT_VERSION,
        )
        .unwrap();
        let first = [
            p.num_proposers,
            p.soft_committee_size,
            p.cert_committee_size,
            p.next_committee_size,
        ];
        let second = [
            p.late_committee_size,
            p.redo_committee_size,
            p.down_committee_size,
        ];
        let length = first.iter().max().unwrap() + second.iter().max().unwrap();
        assert_eq!(SEND_BUFFER_LENGTH as u64, length);
    }
}
