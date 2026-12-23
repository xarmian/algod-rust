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

//! [`Broadcast`], [`SendQueues`] and [`FrameWriter`] against go's
//! `innerBroadcast`, `writeNonBlock` and `writeLoop`:
//! `fixtures/write_loop_go.jsonl` (`tools/write-loop-oracle`) has what go writes
//! to a websocket and to a libp2p stream.

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use algo_network::broadcast::{BroadcastPeer, BroadcastRequest, Broadcaster};
use algo_network::frame_reader::Transport;
use algo_network::frame_writer::{FrameSink, FrameWriter, SendQueues, SEND_BUFFER_LENGTH};
use algo_network::message::OutgoingMessage;
use algo_network::message_filter::MessageFilter;
use algo_network::metrics::NetworkTagMetrics;
use algo_network::msg_of_interest::unmarshal_msg_of_interest;
use algo_network::peer_features::{stateful_table_size, PeerFeatureFlags};
use algo_network::tag::Tag;
use algo_network::ws_peer::default_send_message_tags;
use bytes::Bytes;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

#[derive(Deserialize)]
struct Op {
    op: String,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    hex: String,
    #[serde(default)]
    zero: usize,
    #[serde(default)]
    age_ms: u64,
}

#[derive(Deserialize, Debug, PartialEq)]
struct Written {
    tag: String,
    len: usize,
    sha256: String,
}

#[derive(Deserialize)]
struct Row {
    name: String,
    p2p: bool,
    features: u32,
    #[serde(default)]
    no_filter: bool,
    #[serde(default)]
    fail_at: usize,
    ops: Option<Vec<Op>>,
    written: Vec<Written>,
    reason: String,
    not_idle: bool,
    stateful: bool,
    metrics: BTreeMap<String, u64>,
}

/// A connection of which one write can fail.
#[derive(Clone, Default)]
struct Connection {
    fail_at: usize,
    writes: usize,
    written: Arc<Mutex<Vec<Written>>>,
}

impl FrameSink for Connection {
    async fn write(&mut self, frame: Bytes) -> Result<(), String> {
        self.writes += 1;
        if self.writes == self.fail_at {
            return Err("write failed".to_string());
        }
        self.written.lock().unwrap().push(Written {
            tag: String::from_utf8(frame[..2].to_vec()).unwrap(),
            len: frame.len(),
            sha256: hex::encode(Sha256::digest(&frame)),
        });
        Ok(())
    }

    async fn close(&mut self) {}
}

/// go's counters by name, without those that are zero and the time in queues.
fn counters(metrics: &NetworkTagMetrics) -> BTreeMap<String, u64> {
    let text = metrics.to_prometheus_text();
    text.lines()
        .filter(|line| !line.starts_with('#') && !line.contains("micros"))
        .map(|line| line.rsplit_once(' ').expect("a name and a value"))
        .map(|(name, value)| (name.to_string(), value.parse().expect("a number")))
        .filter(|(_, value)| *value != 0)
        .collect()
}

#[tokio::test]
async fn messages_are_written_as_go_writes_them() {
    let rows = include_str!("fixtures/write_loop_go.jsonl");
    let mut count = 0;
    for line in rows.lines() {
        let mut row: Row = serde_json::from_str(line).expect("a row");
        // not kept, see `GossipsubMetrics`
        row.metrics.remove("algod_network_p2p_sent_bytes_total");
        let at = format!("{}, p2p: {}", row.name, row.p2p);
        let features = [
            PeerFeatureFlags::COMPRESSED_PROPOSAL,
            PeerFeatureFlags::COMPRESSED_VOTE_VPACK,
            PeerFeatureFlags::COMPRESSED_VOTE_VPACK_STATEFUL_256,
        ]
        .into_iter()
        .filter(|flag| row.features & flag.bits() != 0)
        .fold(PeerFeatureFlags::empty(), PeerFeatureFlags::union);
        assert_eq!(features.bits(), row.features, "{at}");

        let has = Arc::new(MessageFilter::new(5, 512));
        let metrics = Arc::new(NetworkTagMetrics::new());
        let stateful = stateful_table_size(features) > 0
            && features.contains(PeerFeatureFlags::COMPRESSED_VOTE_VPACK);
        let enabled = Arc::new(AtomicBool::new(stateful));
        let mut interest: HashSet<Tag> = default_send_message_tags();
        let closing = CancellationToken::new();
        let (queues, messages) = SendQueues::new(
            SEND_BUFFER_LENGTH,
            features,
            (!row.no_filter).then(|| Arc::clone(&has)),
            Some(Arc::clone(&metrics)),
        );
        let broadcaster = Broadcaster {
            connections_limit: u32::MAX,
            vote_compression: true,
            metrics: Arc::clone(&metrics),
        };
        for op in row.ops.iter().flatten() {
            let data = [hex::decode(&op.hex).expect("hex"), vec![0; op.zero]].concat();
            let enqueued = Instant::now() - Duration::from_millis(op.age_ms);
            let tag = || Tag::from_bytes(op.tag.as_bytes()).expect("a tag");
            match op.op.as_str() {
                "broadcast" => {
                    let request = BroadcastRequest {
                        msg: OutgoingMessage::new(tag(), data),
                        enqueued,
                        exclude_peer: None,
                    };
                    let peer = BroadcastPeer {
                        addr: at.clone(),
                        handle: Arc::new(queues.clone()),
                        prio_weight: 0,
                    };
                    broadcaster.send(request, &[peer]);
                }
                "unicast" => queues.unicast(tag(), &data, false, enqueued).unwrap(),
                "respond" => queues.unfiltered(tag(), &data, enqueued, None).unwrap(),
                "abort" => {
                    queues.end_stateful_votes();
                    enabled.store(false, Ordering::Release);
                }
                "has" => {
                    has.check_digest(&data.try_into().unwrap(), true, true);
                }
                "interest" => {
                    // go ignores a message that is not valid
                    interest = unmarshal_msg_of_interest(&data).unwrap_or(interest);
                }
                other => panic!("{other}"),
            }
        }

        let connection = Connection {
            fail_at: row.fail_at,
            ..Connection::default()
        };
        let written = Arc::clone(&connection.written);
        let before = Instant::now();
        let last_packet_time = Arc::new(RwLock::new(before));
        let writer = FrameWriter {
            remote_addr: at.clone(),
            transport: if row.p2p {
                Transport::P2p
            } else {
                Transport::Ws
            },
            features,
            stateful_vote_enabled: Arc::clone(&enabled),
            send_message_tags: Arc::new(RwLock::new(interest)),
            metrics: Some(Arc::clone(&metrics)),
            last_packet_time: Arc::clone(&last_packet_time),
            encoder: None,
        };
        // without a sender the loop ends when it has sent everything
        drop(queues);
        let reason = writer.run(connection, messages, closing).await;

        assert_eq!(*written.lock().unwrap(), row.written, "{at}");
        assert_eq!(reason.unwrap_or_default(), row.reason, "{at}");
        assert_eq!(
            *last_packet_time.read().await > before,
            row.not_idle,
            "{at}"
        );
        assert_eq!(enabled.load(Ordering::Acquire), row.stateful, "{at}");
        assert_eq!(counters(&metrics), row.metrics, "{at}");
        count += 1;
    }
    assert_eq!(count, 322);
}
