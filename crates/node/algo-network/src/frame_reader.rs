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

//! What a peer's read loop does with a frame, whatever the transport.
//!
//! go runs one `readLoop` (`network/wsPeer.go`) over websocket connections and
//! libp2p streams. Here the connections have loops of their own to read frames
//! and to hand on messages; what is between, the part of `readLoop` from the
//! tag to the queue, is [`FrameReader::handle`]. It is compared with go in
//! `tests/read_loop_go_parity.rs`.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

use crate::compression::decompress_proposal;
use crate::message_filter::{dedup_safe_tag, MessageFilter};
use crate::metrics::{Event, NetworkTagMetrics, TrafficMetrics};
use crate::msg_of_interest::unmarshal_msg_of_interest;
use crate::peer_features::{stateful_table_size, PeerFeatureFlags};
use crate::request_response::RequestTracker;
use crate::tag::Tag;
use crate::vpack::{self, StatefulDecoder, VpackError, VOTE_COMPRESSION_ABORT_BYTE};

/// What the read loop has to do after a frame.
#[derive(Debug, PartialEq, Eq)]
pub enum Frame {
    /// Hand on this message.
    Deliver(Tag, Vec<u8>),
    /// Read the next frame.
    Skip,
    /// Close the connection.
    Disconnect,
}

/// The transport of a peer, which has its own traffic counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// A websocket.
    Ws,
    /// A libp2p stream.
    P2p,
}

/// The state of a connection that its frames change.
pub struct FrameReader {
    /// The peer, for the log.
    pub remote_addr: String,
    /// The transport of the connection.
    pub transport: Transport,
    /// The features that both sides have.
    pub features: PeerFeatureFlags,
    /// Shared with the write loop: whether votes are compressed with state.
    /// Either side ends that, for both directions (go
    /// `wsPeerMsgCodec.statefulVoteEnabled`).
    pub stateful_vote_enabled: Arc<AtomicBool>,
    /// Shared with the write loop: the tags that the peer wants.
    pub send_message_tags: Arc<RwLock<HashSet<Tag>>>,
    /// Shared with the write loop: the messages that the peer has.
    pub outgoing_filter: Option<Arc<MessageFilter>>,
    /// The messages that any peer sent. go has none over libp2p.
    pub incoming_filter: Option<Arc<MessageFilter>>,
    /// The requests to the peer. Without it a response is handed on.
    pub request_tracker: Option<Arc<RequestTracker>>,
    /// The counters of the node.
    pub metrics: Option<Arc<NetworkTagMetrics>>,
    /// Queues the message that ends the compression of votes with state.
    pub send_vote_abort: Box<dyn Fn() + Send + Sync>,
    /// Made with the first such vote.
    pub decoder: Option<StatefulDecoder>,
}

impl FrameReader {
    fn traffic(&self) -> Option<&TrafficMetrics> {
        let metrics = self.metrics.as_deref()?;
        Some(match self.transport {
            Transport::Ws => &metrics.ws,
            Transport::P2p => &metrics.p2p,
        })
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

    /// Counts a connection that cannot be read any more, if it was not already
    /// being closed (go `reportReadErr`).
    pub fn record_read_error(&self, closing: &CancellationToken) {
        if !closing.is_cancelled() {
            self.record_dropped("reader err");
        }
    }

    /// Counts a connection that ends for a message that is not binary.
    pub fn record_not_binary(&self) {
        self.record_dropped("protocol");
    }

    /// Handles a frame: the tag, and the data of the message.
    pub async fn handle(&mut self, frame: &[u8]) -> Frame {
        let Some((tag, data)) = frame.split_first_chunk::<2>() else {
            tracing::warn!(peer = %self.remote_addr, "a frame without a tag, disconnecting");
            self.record_dropped("reader err");
            return Frame::Disconnect;
        };
        // An unknown tag has no limit, and is counted and dropped, as the
        // deprecated ones are.
        let tag = Tag::from_bytes(tag).unwrap_or(Tag::PingDeprecated);
        let active = Tag::ACTIVE_TAGS.contains(&tag);

        if let (Tag::TopicMsgResp, Some(tracker)) = (tag, &self.request_tracker) {
            // before it is counted, as in go
            match tracker.discard_unawaited().await {
                Ok(false) => {}
                Ok(true) => {
                    tracing::warn!(peer = %self.remote_addr, "a response to a stale request");
                    return Frame::Skip;
                }
                Err(error) => {
                    tracing::warn!(peer = %self.remote_addr, %error, "disconnecting");
                    self.record_dropped("unrequestedTS");
                    return Frame::Disconnect;
                }
            }
        }
        if active && data.len() > tag.max_message_size() {
            tracing::warn!(
                peer = %self.remote_addr, %tag, len = data.len(),
                "a message is too large, disconnecting"
            );
            self.record_dropped("reader err");
            return Frame::Disconnect;
        }

        if let Some(traffic) = self.traffic() {
            traffic.record_received(tag, frame.len() as u64);
        }
        let Some(data) = self.decompress_vote(tag, data) else {
            return Frame::Skip;
        };
        if let Some(traffic) = self.traffic() {
            traffic.record_received_uncompressed(tag, data.len() as u64 + 2);
        }

        match tag {
            Tag::MsgOfInterest => match unmarshal_msg_of_interest(&data) {
                // The last one counts. go sets it here too, not in the queue.
                Ok(tags) => {
                    *self.send_message_tags.write().await = tags;
                    return Frame::Skip;
                }
                Err(error) => {
                    tracing::warn!(
                        peer = %self.remote_addr, %error,
                        "a bad message of interest, disconnecting"
                    );
                    self.record_dropped("protocol");
                    return Frame::Disconnect;
                }
            },
            Tag::TopicMsgResp => {
                if let Some(tracker) = &self.request_tracker {
                    if let Err(error) = tracker.deliver_response(&data).await {
                        tracing::warn!(peer = %self.remote_addr, %error, "a bad response");
                    }
                    return Frame::Skip;
                }
            }
            Tag::MsgDigestSkip => {
                if let Some(filter) = &self.outgoing_filter {
                    match data.as_slice().try_into() {
                        Ok(digest) => {
                            if filter.check_digest(&digest, true, true) {
                                self.count(Event::DuplicateFilters, 1);
                            }
                        }
                        Err(_) => tracing::warn!(
                            peer = %self.remote_addr, len = data.len(),
                            "bad filter message size"
                        ),
                    }
                }
                return Frame::Skip;
            }
            Tag::ProposalPayload => {
                // go does this in the handler of proposals, which has the peer
                // dropped if it fails; every proposal comes compressed.
                return match decompress_proposal(&data) {
                    Ok(data) => Frame::Deliver(tag, data),
                    Err(error) => {
                        tracing::warn!(
                            peer = %self.remote_addr, %error,
                            "a bad compressed proposal, disconnecting"
                        );
                        Frame::Disconnect
                    }
                };
            }
            _ if !active => {
                tracing::debug!(peer = %self.remote_addr, "a message with an unknown tag");
                self.count(Event::UnknownTags, 1);
                return Frame::Skip;
            }
            _ => {}
        }

        let tag = match tag {
            Tag::VotePacked => Tag::AgreementVote,
            tag => tag,
        };
        if let Some(filter) = &self.incoming_filter {
            if !data.is_empty()
                && dedup_safe_tag(&tag)
                && filter.check_incoming_message(&tag, &data, true, true)
            {
                tracing::trace!(peer = %self.remote_addr, %tag, "a message seen before");
                self.count(Event::DuplicateMessages, 1);
                self.count(Event::DuplicateMessageBytes, data.len() as u64 + 2);
                return Frame::Skip;
            }
        }
        Frame::Deliver(tag, data)
    }

    /// go's `wsPeerMsgCodec.decompress`: the data of a message, or `None` if it
    /// was only for the codec, or could not be read.
    fn decompress_vote(&mut self, tag: Tag, data: &[u8]) -> Option<Vec<u8>> {
        match tag {
            Tag::AgreementVote
                if self
                    .features
                    .contains(PeerFeatureFlags::COMPRESSED_VOTE_VPACK) =>
            {
                Some(vpack::decompress_vote(data).unwrap_or_else(|error| {
                    if !matches!(error, VpackError::LikelyUncompressed(_)) {
                        tracing::warn!(peer = %self.remote_addr, %error, "vote decompress error");
                    }
                    data.to_vec()
                }))
            }
            Tag::VotePacked => {
                if data == [VOTE_COMPRESSION_ABORT_BYTE] {
                    tracing::info!(
                        peer = %self.remote_addr,
                        "the peer ends the compression of votes with state"
                    );
                    self.count(Event::VpackAbortsReceived, 1);
                    self.stateful_vote_enabled.store(false, Ordering::Release);
                    return None;
                }
                if !self.stateful_vote_enabled.load(Ordering::Acquire) {
                    tracing::debug!(
                        peer = %self.remote_addr,
                        "dropping a vote compressed with state, which is not enabled"
                    );
                    return None;
                }
                match self.decompress_stateful(data) {
                    Ok(vote) => Some(vote),
                    Err(error) => {
                        tracing::warn!(
                            peer = %self.remote_addr, %error,
                            "ending the compression of votes with state"
                        );
                        self.count(Event::VpackDecompressionErrors, 1);
                        self.count(Event::VpackAbortsSent, 1);
                        self.stateful_vote_enabled.store(false, Ordering::Release);
                        (self.send_vote_abort)();
                        None
                    }
                }
            }
            _ => Some(data.to_vec()),
        }
    }

    fn decompress_stateful(&mut self, data: &[u8]) -> Result<Vec<u8>, VpackError> {
        let decoder = match &mut self.decoder {
            Some(decoder) => decoder,
            none => none.insert(StatefulDecoder::new(stateful_table_size(self.features))?),
        };
        vpack::decompress_vote(&decoder.decompress(data)?)
    }
}
