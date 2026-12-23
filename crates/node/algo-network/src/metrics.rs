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

//! The network counters of go's `network/metrics.go`: the traffic of each
//! transport by tag and in total, and the events of gossipsub.
//!
//! go's `metrics.NewTagCounterFiltered` has a counter for each tag of
//! `protocol.TagList` and one, `UNK`, for all others, so a peer cannot make new
//! series (`TestTagCounterFiltering`). [`TagCounter`] is the same with a fixed
//! array, as [`Tag::ACTIVE_TAGS`] is known here.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::tag::Tag;

/// Number of tags in [`Tag::ACTIVE_TAGS`] — go's `protocol.TagList`/
/// `tagStringList` allowlist.
const NUM_ACTIVE_TAGS: usize = Tag::ACTIVE_TAGS.len();

/// A bounded-cardinality, per-[`Tag`] counter with a shared fallback bucket
/// for any tag not in [`Tag::ACTIVE_TAGS`].
///
/// Mirrors go's `metrics.TagCounter` as constructed by
/// `metrics.NewTagCounterFiltered(name, desc, tagStringList, "UNK")`:
/// `Add(tag, val)` increments `tag`'s own bucket if `tag` is on the
/// allowlist, otherwise increments the fallback ("UNK") bucket instead of
/// creating a new, unbounded series.
#[derive(Debug, Default)]
pub struct TagCounter {
    per_tag: [AtomicU64; NUM_ACTIVE_TAGS],
    /// Fallback bucket for any tag not in [`Tag::ACTIVE_TAGS`]. Go: the
    /// `"UNK"` bucket.
    unknown: AtomicU64,
}

impl TagCounter {
    /// A fresh, all-zero counter set.
    pub fn new() -> Self {
        Self::default()
    }

    fn index_of(tag: Tag) -> Option<usize> {
        Tag::ACTIVE_TAGS.iter().position(|&t| t == tag)
    }

    /// `t[tag] += val`. Go: `TagCounter.Add(tag, val)`.
    ///
    /// Increments `tag`'s own bucket if `tag` is in [`Tag::ACTIVE_TAGS`];
    /// otherwise increments the shared fallback ("UNK") bucket. A deprecated
    /// tag (`pi`/`pj`) is not in `ACTIVE_TAGS` and so folds into the
    /// fallback bucket, exactly as it would in go (`protocol.TagList` does
    /// not include `DeprecatedTagList`).
    pub fn add(&self, tag: Tag, val: u64) {
        match Self::index_of(tag) {
            Some(i) => {
                self.per_tag[i].fetch_add(val, Ordering::Relaxed);
            }
            None => {
                self.unknown.fetch_add(val, Ordering::Relaxed);
            }
        }
    }

    /// Current count for `tag`'s own bucket. Zero for a tag that has never
    /// had a value added, or that is not in [`Tag::ACTIVE_TAGS`] (use
    /// [`Self::unknown`] for the fallback bucket's count instead).
    pub fn count(&self, tag: Tag) -> u64 {
        Self::index_of(tag)
            .map(|i| self.per_tag[i].load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Current count in the shared fallback ("UNK") bucket.
    pub fn unknown(&self) -> u64 {
        self.unknown.load(Ordering::Relaxed)
    }

    /// Render as Prometheus text exposition format: one series per touched
    /// tag bucket (`{metric_prefix}_{TAG}`), plus `{metric_prefix}_UNK` for
    /// the fallback bucket if it is nonzero. Matches go's `metrics.TagCounter
    /// .WriteMetric`'s naming convention of substituting the tag into the
    /// metric name itself, not as a label.
    pub fn to_prometheus_text(&self, metric_prefix: &str, help: &str) -> String {
        let mut out = String::with_capacity(256);
        for (i, tag) in Tag::ACTIVE_TAGS.iter().enumerate() {
            let count = self.per_tag[i].load(Ordering::Relaxed);
            if count == 0 {
                continue;
            }
            let name = format!("{metric_prefix}_{tag}");
            out.push_str(&format!(
                "# HELP {name} {}\n# TYPE {name} counter\n{name} {count}\n",
                help.replace("{TAG}", tag.as_str())
            ));
        }
        let unk = self.unknown.load(Ordering::Relaxed);
        if unk != 0 {
            let name = format!("{metric_prefix}_UNK");
            out.push_str(&format!(
                "# HELP {name} {}\n# TYPE {name} counter\n{name} {unk}\n",
                help.replace("{TAG}", "UNK")
            ));
        }
        out
    }
}

/// The traffic of one transport: by tag, and the totals of go's `network/metrics.go`.
#[derive(Debug, Default)]
pub struct TrafficMetrics {
    sent_bytes: TagCounter,
    received_bytes: TagCounter,
    received_uncompressed_bytes: TagCounter,
    message_sent: TagCounter,
    message_received: TagCounter,
    sent_bytes_total: AtomicU64,
    received_bytes_total: AtomicU64,
    message_sent_total: AtomicU64,
    message_received_total: AtomicU64,
    /// The time that sent messages have been in the queue.
    queue_micros: AtomicU64,
}

fn add(counter: &AtomicU64, n: u64) {
    counter.fetch_add(n, Ordering::Relaxed);
}

impl TrafficMetrics {
    /// Counts a message of `len` bytes with its tag, after its successful
    /// write, that was `queued` for so long. `tag` is the one that is sent: a
    /// vote that is compressed statefully counts as `VP`.
    pub fn record_sent(&self, tag: Tag, len: u64, queued: Duration) {
        self.sent_bytes.add(tag, len);
        self.message_sent.add(tag, 1);
        add(&self.sent_bytes_total, len);
        add(&self.message_sent_total, 1);
        add(&self.queue_micros, queued.as_micros() as u64);
    }

    /// Counts a message of `len` bytes with its tag, as it was received.
    pub fn record_received(&self, tag: Tag, len: u64) {
        self.received_bytes.add(tag, len);
        self.message_received.add(tag, 1);
        add(&self.received_bytes_total, len);
        add(&self.message_received_total, 1);
    }

    /// Counts the size of a received message after decompression, with its
    /// tag. `tag` is the one that was received (`VP` for such a vote).
    pub fn record_received_uncompressed(&self, tag: Tag, len: u64) {
        self.received_uncompressed_bytes.add(tag, len);
    }

    /// Bytes sent with this tag.
    pub fn sent_bytes(&self, tag: Tag) -> u64 {
        self.sent_bytes.count(tag)
    }

    /// Bytes received with this tag.
    pub fn received_bytes(&self, tag: Tag) -> u64 {
        self.received_bytes.count(tag)
    }

    /// Bytes received with this tag, after decompression.
    pub fn received_uncompressed_bytes(&self, tag: Tag) -> u64 {
        self.received_uncompressed_bytes.count(tag)
    }

    /// Messages sent with this tag.
    pub fn messages_sent(&self, tag: Tag) -> u64 {
        self.message_sent.count(tag)
    }

    /// Messages received with this tag.
    pub fn messages_received(&self, tag: Tag) -> u64 {
        self.message_received.count(tag)
    }

    /// Writes the series `{prefix}_...`; `network` is the network in the help
    /// text of the totals.
    fn write(&self, out: &mut String, prefix: &str, network: &str) {
        for (counter, name, help) in [
            (
                &self.sent_bytes,
                "sent_bytes",
                "Number of bytes that were sent over the network for {TAG} messages",
            ),
            (
                &self.received_bytes,
                "received_bytes",
                "Number of bytes that were received from the network for {TAG} messages",
            ),
            (
                &self.received_uncompressed_bytes,
                "received_uncompressed_bytes",
                "Number of bytes after decompression that were received from the network for {TAG} messages",
            ),
            (
                &self.message_sent,
                "message_sent",
                "Number of complete messages that were sent to the network for {TAG} messages",
            ),
            (
                &self.message_received,
                "message_received",
                "Number of complete messages that were received from the network for {TAG} messages",
            ),
        ] {
            out.push_str(&counter.to_prometheus_text(&format!("{prefix}_{name}"), help));
        }
        for (counter, name, help) in [
            (
                &self.received_bytes_total,
                "received_bytes_total",
                "Total number of bytes that were received from the",
            ),
            (
                &self.message_sent_total,
                "message_sent_total",
                "Total number of complete messages that were sent to the",
            ),
            (
                &self.message_received_total,
                "message_received_total",
                "Total number of complete messages that were received from the",
            ),
        ] {
            write_counter(
                out,
                &format!("{prefix}_{name}"),
                &format!("{help} {network}"),
                counter,
            );
        }
    }
}

fn write_counter(out: &mut String, name: &str, help: &str, counter: &AtomicU64) {
    let value = counter.load(Ordering::Relaxed);
    out.push_str(&format!(
        "# HELP {name} {help}\n# TYPE {name} counter\n{name} {value}\n"
    ));
}

/// What go's `pubsubMetricsTracer` counts of the transactions in gossipsub.
///
/// libp2p does not say what it sends to each peer, or the size of an RPC. So
/// `algod_network_p2p_gs_{sent,received}_bytes_total` are not here, nor is
/// `algod_network_p2p_sent_bytes_total`, which would lack the transactions, and
/// `algod_network_p2p_{sent_bytes,message_sent}_TX` do not have those of
/// gossipsub. The messages that libp2p reports as not sent to a slow peer
/// include those that waited too long, which go does not have, so
/// `algod_peer_p2p_broadcast_dropped_total` is not here either. go's other
/// rejections are of queues that libp2p does not have.
#[derive(Debug, Default)]
struct GossipsubMetrics {
    delivered: AtomicU64,
    duplicate: AtomicU64,
    failed: AtomicU64,
    ignored: AtomicU64,
}

/// What is counted in one place of the code, whatever the transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// A message was too old to be sent to anyone.
    BroadcastsDropped,
    /// There was no place in the queue of messages for all peers.
    BroadcastQueueFull,
    /// The time that messages were in that queue.
    BroadcastQueueMicros,
    /// The time to put messages into the queues of the peers.
    BroadcastSendMicros,
    /// A message was put into the queues of the peers.
    Broadcasts,
    /// A peer said again that it has a message.
    DuplicateFilters,
    /// The size of the messages that were received before.
    DuplicateMessageBytes,
    /// A message was received before.
    DuplicateMessages,
    /// A connection was closed as nothing went over it.
    IdleDrops,
    /// The time from a message to its handler.
    RxBufferMicros,
    /// The time in the handlers.
    RxHandleMicros,
    /// A connection was closed as the peer does not read.
    SlowDrops,
    /// A message had an unknown tag.
    UnknownTags,
    /// The size of the votes for all peers, compressed.
    VoteCompressedBytes,
    /// The size of the votes for all peers.
    VoteUncompressedBytes,
    /// A peer ended the compression of votes with state.
    VpackAbortsReceived,
    /// This node ended it.
    VpackAbortsSent,
    /// The size of the votes compressed with state.
    VpackCompressedBytes,
    /// A vote could not be compressed with state.
    VpackCompressionErrors,
    /// A vote compressed with state could not be read.
    VpackDecompressionErrors,
    /// The size of the votes before the compression with state.
    VpackUncompressedBytes,
    /// A message for all peers found no place in the queue of one.
    PeerBroadcastDropped,
}

/// The events with the names and help texts of go, in the order of [`Event`].
const EVENTS: [(Event, &str, &str); 22] = [
    (
        Event::BroadcastsDropped,
        "algod_broadcasts_dropped_total",
        "number of broadcast messages not sent to any peer",
    ),
    (
        Event::BroadcastQueueFull,
        "algod_network_broadcast_queue_full_total",
        "number of messages that were drops due to full broadcast queue",
    ),
    (
        Event::BroadcastQueueMicros,
        "algod_network_broadcast_queue_micros_total",
        "microseconds broadcast requests sit on queue",
    ),
    (
        Event::BroadcastSendMicros,
        "algod_network_broadcast_send_micros_total",
        "microseconds spent broadcasting",
    ),
    (
        Event::Broadcasts,
        "algod_network_broadcasts_total",
        "number of broadcast operations",
    ),
    (
        Event::DuplicateFilters,
        "algod_network_duplicate_filter_received_total",
        "Total number of duplicate filter messages that were received from the network",
    ),
    (
        Event::DuplicateMessageBytes,
        "algod_network_duplicate_message_received_bytes_total",
        "The total number ,in bytes, of the duplicate messages that were received from the network",
    ),
    (
        Event::DuplicateMessages,
        "algod_network_duplicate_message_received_total",
        "Total number of duplicate messages that were received from the network",
    ),
    (
        Event::IdleDrops,
        "algod_network_idle_drops_total",
        "number of peers dropped due to idle connection",
    ),
    (
        Event::RxBufferMicros,
        "algod_network_rx_buffer_micros_total",
        "microseconds spent by incoming messages on the receive buffer",
    ),
    (
        Event::RxHandleMicros,
        "algod_network_rx_handle_micros_total",
        "microseconds spent by protocol handlers in the receive thread",
    ),
    (
        Event::SlowDrops,
        "algod_network_slow_drops_total",
        "number of peers dropped for being slow to send to",
    ),
    (
        Event::UnknownTags,
        "algod_network_unk_tag_messages_total",
        "Total number of unknown protocol tag messages received from the network",
    ),
    (
        Event::VoteCompressedBytes,
        "algod_network_vote_compressed_bytes_broadcast_total",
        "Total AV message bytes broadcast after applying stateless compression",
    ),
    (
        Event::VoteUncompressedBytes,
        "algod_network_vote_uncompressed_bytes_broadcast_total",
        "Total AV message bytes broadcast before applying stateless compression",
    ),
    (
        Event::VpackAbortsReceived,
        "algod_network_vpack_abort_messages_received_total",
        "Total number of vpack abort messages received from peers",
    ),
    (
        Event::VpackAbortsSent,
        "algod_network_vpack_abort_messages_sent_total",
        "Total number of vpack abort messages sent to peers",
    ),
    (
        Event::VpackCompressedBytes,
        "algod_network_vpack_compressed_bytes_sent_total",
        "Total VP message bytes sent, after compressing AV to VP messages",
    ),
    (
        Event::VpackCompressionErrors,
        "algod_network_vpack_compression_errors_total",
        "Total number of stateful vote compression errors",
    ),
    (
        Event::VpackDecompressionErrors,
        "algod_network_vpack_decompression_errors_total",
        "Total number of stateful vote decompression errors",
    ),
    (
        Event::VpackUncompressedBytes,
        "algod_network_vpack_uncompressed_bytes_sent_total",
        "Total VP message bytes sent, before compressing AV to VP messages",
    ),
    (
        Event::PeerBroadcastDropped,
        "algod_peer_broadcast_dropped_total",
        "number of broadcast messages not sent to some peer",
    ),
];

/// A peer in the gauges, for as long as this exists.
#[derive(Debug)]
pub struct CountedPeer {
    metrics: Arc<NetworkTagMetrics>,
    incoming: bool,
}

impl Drop for CountedPeer {
    fn drop(&mut self) {
        self.metrics
            .peers(self.incoming)
            .fetch_sub(1, Ordering::Relaxed);
    }
}

/// Counts the handling of a message when it is dropped, see
/// [`NetworkTagMetrics::handling`].
#[derive(Debug)]
pub struct Handling<'a> {
    metrics: &'a NetworkTagMetrics,
    tag: Tag,
    start: Instant,
}

impl Drop for Handling<'_> {
    fn drop(&mut self) {
        let micros = self.start.elapsed().as_micros() as u64;
        self.metrics.count(Event::RxHandleMicros, micros);
        self.metrics.handle_micros.add(self.tag, micros);
        self.metrics.handle_count.add(self.tag, 1);
    }
}

/// The counters of go's `network/metrics.go` that this node keeps.
///
/// One instance is shared (via `Arc`) by every peer of both transports, as go's
/// are global.
#[derive(Debug, Default)]
pub struct NetworkTagMetrics {
    /// The websocket transport.
    pub ws: TrafficMetrics,
    /// The libp2p transport: its streams, and the transactions received by
    /// gossipsub.
    pub p2p: TrafficMetrics,
    gossipsub: GossipsubMetrics,
    events: [AtomicU64; EVENTS.len()],
    /// go `networkConnectionsDroppedTotal`, by its `reason`.
    dropped: Mutex<BTreeMap<&'static str, u64>>,
    /// go `networkHandleCountByTag`.
    handle_count: TagCounter,
    /// go `networkHandleMicrosByTag`.
    handle_micros: TagCounter,
    incoming_peers: AtomicU64,
    outgoing_peers: AtomicU64,
    /// go `outgoingNetworkMessageFilteredOutTotal`.
    filtered_out: AtomicU64,
    /// go `outgoingNetworkMessageFilteredOutBytesTotal`.
    filtered_out_bytes: AtomicU64,
    /// go `networkPrioResponseRepeated`.
    prio_response_repeated: AtomicU64,
    /// go `networkPeerIdentityDisconnect`.
    identity_duplicate: AtomicU64,
    /// go `networkPeerIdentityError`.
    identity_error: AtomicU64,
}

impl NetworkTagMetrics {
    /// A fresh, all-zero metrics set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `n` to the counter of `event`.
    pub fn count(&self, event: Event, n: u64) {
        add(&self.events[event as usize], n);
    }

    /// The counter of `event`.
    pub fn events(&self, event: Event) -> u64 {
        self.events[event as usize].load(Ordering::Relaxed)
    }

    /// Counts a connection that ended, or was not made, for this reason of go.
    pub fn record_dropped(&self, reason: &'static str) {
        let mut dropped = self.dropped.lock().expect("dropped lock poisoned");
        *dropped.entry(reason).or_default() += 1;
    }

    /// Counts the handling of a message, received at `received_at` (ns since
    /// 1970), until the result is dropped.
    pub fn handling(&self, tag: Tag, received_at: i64) -> Handling<'_> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let waited = (now.as_nanos() as i64).saturating_sub(received_at).max(0) as u64;
        self.count(Event::RxBufferMicros, waited / 1000);
        Handling {
            metrics: self,
            tag,
            start: Instant::now(),
        }
    }

    fn peers(&self, incoming: bool) -> &AtomicU64 {
        match incoming {
            true => &self.incoming_peers,
            false => &self.outgoing_peers,
        }
    }

    /// Counts a websocket peer. go has no gauges of libp2p peers.
    pub fn count_peer(self: &Arc<Self>, incoming: bool) -> CountedPeer {
        add(self.peers(incoming), 1);
        CountedPeer {
            metrics: Arc::clone(self),
            incoming,
        }
    }

    /// Count a transaction of `len` bytes from gossipsub, new or not. As in go
    /// it is in the bytes of the transport, but not in its total of messages.
    pub fn record_gossip_received(&self, len: u64) {
        self.p2p.received_bytes.add(Tag::Transaction, len);
        self.p2p.message_received.add(Tag::Transaction, 1);
        add(&self.p2p.received_bytes_total, len);
    }

    /// Count a gossipsub transaction that was accepted, or is our own.
    pub fn record_gossip_delivered(&self) {
        add(&self.gossipsub.delivered, 1);
    }

    /// Count `n` gossipsub transactions that were already known.
    pub fn record_gossip_duplicates(&self, n: u64) {
        add(&self.gossipsub.duplicate, n);
    }

    /// Count a gossipsub transaction whose validation failed.
    pub fn record_gossip_failed(&self) {
        add(&self.gossipsub.failed, 1);
    }

    /// Count a gossipsub transaction that the validator ignored.
    pub fn record_gossip_ignored(&self) {
        add(&self.gossipsub.ignored, 1);
    }

    /// Count a message of `len` bytes, with its tag, that is not sent to a peer
    /// that has it.
    pub fn record_filtered_out(&self, len: u64) {
        add(&self.filtered_out, 1);
        add(&self.filtered_out_bytes, len);
    }

    /// Count an `NP` message that was ignored because its peer had already sent
    /// one. Go: `networkPrioResponseRepeated.Inc(nil)`.
    pub fn record_prio_response_repeated(&self) {
        add(&self.prio_response_repeated, 1);
    }

    /// The number of ignored repeated priority responses.
    pub fn prio_responses_repeated(&self) -> u64 {
        self.prio_response_repeated.load(Ordering::Relaxed)
    }

    /// Count a peer dropped because its identity is in use. Go:
    /// `networkPeerIdentityDisconnect.Inc(nil)`.
    pub fn record_identity_duplicate(&self) {
        add(&self.identity_duplicate, 1);
    }

    /// The number of peers dropped because their identity was in use.
    pub fn identity_duplicates(&self) -> u64 {
        self.identity_duplicate.load(Ordering::Relaxed)
    }

    /// Count an invalid message of the identity exchange. Go:
    /// `networkPeerIdentityError.Inc(nil)`.
    pub fn record_identity_error(&self) {
        add(&self.identity_error, 1);
    }

    /// The number of invalid messages of the identity exchange.
    pub fn identity_errors(&self) -> u64 {
        self.identity_error.load(Ordering::Relaxed)
    }

    /// Render the full family as Prometheus text exposition format.
    pub fn to_prometheus_text(&self) -> String {
        let mut out = String::with_capacity(4096);
        self.ws.write(&mut out, "algod_network", "network");
        self.p2p.write(&mut out, "algod_network_p2p", "p2p network");
        let gossipsub = &self.gossipsub;
        const REJECTED: &str = "Number of rejected p2p pubsub transaction messages";
        for (counter, name, help) in [
            (
                &self.ws.sent_bytes_total,
                "algod_network_sent_bytes_total",
                "Total number of bytes that were sent over the network",
            ),
            (
                &self.ws.queue_micros,
                "algod_network_message_sent_queue_micros_total",
                "Total microseconds message spent waiting in queue to be sent",
            ),
            (
                &self.p2p.queue_micros,
                "algod_network_p2p_message_sent_queue_micros_total",
                "Total microseconds p2p message spent waiting in queue to be sent",
            ),
            (
                &self.identity_duplicate,
                "algod_network_identity_duplicate",
                "number of times identity challenge cause us to disconnect a peer",
            ),
            (
                &self.identity_error,
                "algod_network_identity_error",
                "number of times an error occurs (besides expected) when processing identity challenges",
            ),
            (
                &self.prio_response_repeated,
                "algod_network_prio_response_repeated_total",
                "number of priority responses ignored because the peer had already sent one",
            ),
            (
                &self.filtered_out,
                "algod_outgoing_network_message_filtered_out_total",
                "Total number of messages that were not sent per peer request",
            ),
            (
                &self.filtered_out_bytes,
                "algod_outgoing_network_message_filtered_out_bytes_total",
                "Total number of bytes saved by not sending messages that were asked not to be sent by peer",
            ),
            (
                &gossipsub.delivered,
                "algod_transaction_messages_p2p_delivered",
                "Number of delivered p2p pubsub transaction messages",
            ),
            (
                &gossipsub.duplicate,
                "algod_transaction_messages_p2p_duplicate",
                "Number of duplicate p2p pubsub transaction messages",
            ),
        ] {
            write_counter(&mut out, name, help, counter);
        }
        for (event, name, help) in EVENTS {
            write_counter(&mut out, name, help, &self.events[event as usize]);
        }
        self.write_dropped(&mut out);
        self.write_peers(&mut out);
        for (counter, name, help) in [
            (
                &self.handle_count,
                "algod_network_rx_handle_countbytag",
                "count of handler calls in the receive thread for {TAG} messages",
            ),
            (
                &self.handle_micros,
                "algod_network_rx_handle_microsbytag",
                "microseconds spent by protocol handlers in the receive thread for {TAG} messages",
            ),
        ] {
            out.push_str(&counter.to_prometheus_text(name, help));
        }
        // go counts these by tag: none is there before its first message
        for (counter, name) in [
            (
                &gossipsub.failed,
                "algod_transaction_messages_p2p_reject_failed",
            ),
            (
                &gossipsub.ignored,
                "algod_transaction_messages_p2p_reject_ignored",
            ),
        ] {
            if counter.load(Ordering::Relaxed) != 0 {
                write_counter(&mut out, name, REJECTED, counter);
            }
        }
        out
    }

    fn write_dropped(&self, out: &mut String) {
        const NAME: &str = "algod_network_connections_dropped_total";
        out.push_str(&format!(
            "# HELP {NAME} Total number of connections that were dropped before a message\n\
             # TYPE {NAME} counter\n"
        ));
        let dropped = self.dropped.lock().expect("dropped lock poisoned");
        if dropped.is_empty() {
            out.push_str(&format!("{NAME} 0\n"));
        }
        for (reason, n) in dropped.iter() {
            out.push_str(&format!("{NAME}{{reason=\"{reason}\"}} {n}\n"));
        }
    }

    fn write_peers(&self, out: &mut String) {
        let count = |incoming| self.peers(incoming).load(Ordering::Relaxed);
        let (incoming, outgoing) = (count(true), count(false));
        for (name, help, n) in [
            ("peers", "Number of active peers.", incoming + outgoing),
            (
                "incoming_peers",
                "Number of active incoming peers.",
                incoming,
            ),
            (
                "outgoing_peers",
                "Number of active outgoing peers.",
                outgoing,
            ),
            (
                "incoming_connections",
                "Number of incoming connections",
                incoming,
            ),
            (
                "outgoing_connections",
                "Number of outgoing connections",
                outgoing,
            ),
        ] {
            out.push_str(&format!(
                "# HELP algod_network_{name} {help}\n# TYPE algod_network_{name} gauge\n\
                 algod_network_{name} {n}\n"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------
    // TagCounter — bounded-cardinality / fallback-bucket semantics
    // (ports go's `TestTagCounterFiltering`, `network/wsPeer_test.go`)
    // -----------------------------------------------------------------

    #[test]
    fn known_tag_increments_its_own_bucket() {
        let tc = TagCounter::new();
        tc.add(Tag::Transaction, 1);
        tc.add(Tag::Transaction, 41);
        assert_eq!(tc.count(Tag::Transaction), 42);
        assert_eq!(tc.unknown(), 0);
    }

    /// Go's `TestTagCounterFiltering` sends a value under an unrecognized
    /// tag ("TEST_TAG") and asserts the rendered metric text contains the
    /// `_UNK` series and never a series literally named after the
    /// unrecognized tag. This crate's `Tag` enum has no open-ended
    /// "unrecognized string" case for an *active* tag (every active tag is
    /// a closed enum variant), so the equivalent unrecognized-tag case is a
    /// deprecated tag (`pi`/`pj`) — present in the wire protocol's tag
    /// space but deliberately excluded from `Tag::ACTIVE_TAGS`/go's
    /// `protocol.TagList`, exactly like go's test tag being outside
    /// `tagStringList`.
    #[test]
    fn unrecognized_tag_increments_fallback_bucket_not_its_own() {
        let tc = TagCounter::new();
        tc.add(Tag::PingDeprecated, 7);

        assert_eq!(tc.unknown(), 7);
        // No bucket exists for a non-active tag; count() reports 0 for it
        // rather than aliasing onto the fallback bucket's value.
        assert_eq!(tc.count(Tag::PingDeprecated), 0);

        let text = tc.to_prometheus_text("algod_network_sent_bytes", "help {TAG}");
        assert!(text.contains("algod_network_sent_bytes_UNK 7"));
        assert!(!text.contains("algod_network_sent_bytes_pi"));
    }

    #[test]
    fn multiple_tags_and_fallback_are_independent() {
        let tc = TagCounter::new();
        tc.add(Tag::Transaction, 10);
        tc.add(Tag::AgreementVote, 20);
        tc.add(Tag::PingDeprecated, 5);
        tc.add(Tag::PingReplyDeprecated, 3);

        assert_eq!(tc.count(Tag::Transaction), 10);
        assert_eq!(tc.count(Tag::AgreementVote), 20);
        assert_eq!(tc.unknown(), 8);
    }

    #[test]
    fn prometheus_text_omits_untouched_tags() {
        let tc = TagCounter::new();
        tc.add(Tag::Transaction, 1);
        let text = tc.to_prometheus_text("m", "d {TAG}");
        assert!(text.contains("m_TX 1"));
        assert!(!text.contains("m_AV"));
        assert!(!text.contains("m_UNK"));
    }

    /// Every series is one that go has, with go's help and type
    /// (`tools/network-metrics-oracle`), and the ones of go that are not here
    /// are known.
    #[test]
    fn series_are_those_of_go() {
        // libp2p does not show these (see `GossipsubMetrics`).
        const NOT_IN_LIBP2P: [&str; 8] = [
            "algod_network_p2p_gs_received_bytes_total",
            "algod_network_p2p_gs_sent_bytes_total",
            "algod_network_p2p_sent_bytes_total",
            "algod_peer_p2p_broadcast_dropped_total",
            "algod_transaction_messages_p2p_reject_full",
            "algod_transaction_messages_p2p_reject_other",
            "algod_transaction_messages_p2p_reject_throttled",
            "algod_transaction_messages_p2p_undeliverable",
        ];
        let go: std::collections::BTreeSet<_> =
            include_str!("../tests/fixtures/network_metrics_go.txt")
                .lines()
                .collect();
        let unknown = Tag::PingDeprecated;
        let tags = Tag::ACTIVE_TAGS.iter().copied().chain([unknown]);
        let m = NetworkTagMetrics::new();
        for traffic in [&m.ws, &m.p2p] {
            for tag in tags.clone() {
                traffic.record_sent(tag, 1, Duration::ZERO);
                traffic.record_received(tag, 1);
                traffic.record_received_uncompressed(tag, 1);
            }
        }
        for tag in tags {
            drop(m.handling(tag, 0));
            // a time of zero has no series
            m.handle_micros.add(tag, 1);
        }
        m.record_gossip_failed();
        m.record_gossip_ignored();
        let text = m.to_prometheus_text();
        let mut missing = go.clone();
        for line in text.lines().filter(|l| l.starts_with('#')) {
            assert!(missing.remove(line), "not in go, or twice: {line}");
        }
        let missing: Vec<_> = missing
            .iter()
            .filter_map(|l| l.strip_prefix("# TYPE ")?.split(' ').next())
            .collect();
        assert_eq!(missing, NOT_IN_LIBP2P);
    }

    #[test]
    fn an_event_has_its_own_counter() {
        for (i, (event, name, _)) in EVENTS.into_iter().enumerate() {
            assert_eq!(event as usize, i, "{name}");
        }
    }

    #[test]
    fn traffic_is_counted_as_in_go() {
        let m = NetworkTagMetrics::new();
        m.ws.record_sent(Tag::VotePacked, 100, Duration::from_micros(7));
        m.ws.record_sent(Tag::VotePacked, 50, Duration::from_micros(5));
        m.ws.record_received(Tag::ProposalPayload, 20);
        m.ws.record_received_uncompressed(Tag::ProposalPayload, 500);
        m.p2p.record_received(Tag::PingDeprecated, 9);
        m.record_gossip_received(30);
        m.record_gossip_received(30);
        m.record_gossip_duplicates(1);
        m.record_gossip_delivered();
        m.record_gossip_ignored();
        m.record_identity_duplicate();
        let text = m.to_prometheus_text();
        let mut values: Vec<_> = text
            .lines()
            .filter(|l| !l.starts_with('#') && !l.ends_with(" 0"))
            .collect();
        values.sort_unstable();
        assert_eq!(
            values,
            [
                "algod_network_identity_duplicate 1",
                "algod_network_message_received_PP 1",
                "algod_network_message_received_total 1",
                "algod_network_message_sent_VP 2",
                "algod_network_message_sent_queue_micros_total 12",
                "algod_network_message_sent_total 2",
                "algod_network_p2p_message_received_TX 2",
                "algod_network_p2p_message_received_UNK 1",
                "algod_network_p2p_message_received_total 1",
                "algod_network_p2p_received_bytes_TX 60",
                "algod_network_p2p_received_bytes_UNK 9",
                "algod_network_p2p_received_bytes_total 69",
                "algod_network_received_bytes_PP 20",
                "algod_network_received_bytes_total 20",
                "algod_network_received_uncompressed_bytes_PP 500",
                "algod_network_sent_bytes_VP 150",
                "algod_network_sent_bytes_total 150",
                "algod_transaction_messages_p2p_delivered 1",
                "algod_transaction_messages_p2p_duplicate 1",
                "algod_transaction_messages_p2p_reject_ignored 1",
            ]
        );
    }
}
