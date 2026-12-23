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

//! [`FrameReader`] against go's `wsPeer.readLoop`: `fixtures/read_loop_go.jsonl`
//! (`tools/read-loop-oracle`) has what go does with sequences of frames on a
//! websocket and on a libp2p stream.

use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use algo_network::compression::decompress_proposal;
use algo_network::frame_reader::{Frame, FrameReader, Transport};
use algo_network::message_filter::MessageFilter;
use algo_network::metrics::NetworkTagMetrics;
use algo_network::peer_features::{stateful_table_size, PeerFeatureFlags};
use algo_network::request_response::RequestTracker;
use algo_network::tag::Tag;
use algo_network::topics::Topics;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;

#[derive(Deserialize)]
struct GoFrame {
    hex: String,
    #[serde(default)]
    zero: usize,
}

#[derive(Deserialize, Debug, PartialEq)]
struct Message {
    tag: String,
    len: usize,
    sha256: String,
}

impl Message {
    fn new(tag: &str, data: &[u8]) -> Self {
        Self {
            tag: tag.to_string(),
            len: data.len(),
            sha256: hex::encode(Sha256::digest(data)),
        }
    }
}

#[derive(Deserialize)]
struct Row {
    name: String,
    p2p: bool,
    features: u32,
    pending: bool,
    outstanding: i64,
    frames: Vec<GoFrame>,
    read: usize,
    closed: bool,
    delivered: Vec<Message>,
    sends: Vec<String>,
    interest: Option<Vec<String>>,
    skips: Vec<String>,
    metrics: BTreeMap<String, u64>,
}

/// go's counters by name, without those that are zero.
fn counters(metrics: &NetworkTagMetrics) -> BTreeMap<String, u64> {
    let text = metrics.to_prometheus_text();
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.rsplit_once(' ').expect("a name and a value"))
        .map(|(name, value)| (name.to_string(), value.parse().expect("a number")))
        .filter(|(_, value)| *value != 0)
        .collect()
}

#[tokio::test]
async fn frames_have_the_effects_they_have_in_go() {
    let rows = include_str!("fixtures/read_loop_go.jsonl");
    let mut count = 0;
    for line in rows.lines() {
        let row: Row = serde_json::from_str(line).expect("a row");
        let at = format!("{}, p2p: {}", row.name, row.p2p);
        let frames: Vec<Vec<u8>> = row
            .frames
            .iter()
            .map(|f| [hex::decode(&f.hex).expect("hex"), vec![0; f.zero]].concat())
            .collect();

        let features = [
            PeerFeatureFlags::COMPRESSED_VOTE_VPACK,
            PeerFeatureFlags::COMPRESSED_VOTE_VPACK_STATEFUL_256,
        ]
        .into_iter()
        .filter(|flag| row.features & flag.bits() != 0)
        .fold(PeerFeatureFlags::empty(), PeerFeatureFlags::union);
        assert_eq!(features.bits(), row.features, "{at}");
        let tracker = Arc::new(RequestTracker::new());
        let _response = match row.pending {
            true => Some(tracker.prepare_request(Topics::new()).await),
            false => None,
        };
        for _ in 0..row.outstanding {
            tracker.mark_request_sent();
        }
        let stateful = stateful_table_size(features) > 0
            && features.contains(PeerFeatureFlags::COMPRESSED_VOTE_VPACK);
        let enabled = Arc::new(AtomicBool::new(stateful));
        let interest = Arc::new(RwLock::new(HashSet::new()));
        let has = Arc::new(MessageFilter::new(5, 512));
        let metrics = Arc::new(NetworkTagMetrics::new());
        let aborts = Arc::new(Mutex::new(Vec::new()));
        let sent = Arc::clone(&aborts);
        let mut reader = FrameReader {
            remote_addr: at.clone(),
            transport: if row.p2p {
                Transport::P2p
            } else {
                Transport::Ws
            },
            features,
            stateful_vote_enabled: Arc::clone(&enabled),
            send_message_tags: Arc::clone(&interest),
            outgoing_filter: Some(Arc::clone(&has)),
            incoming_filter: (!row.p2p).then(|| Arc::new(MessageFilter::new(5, 512))),
            request_tracker: Some(tracker),
            metrics: Some(Arc::clone(&metrics)),
            send_vote_abort: Box::new(move || sent.lock().unwrap().push("5650ff".to_string())),
            decoder: None,
        };

        // go hands on a proposal as it came, and the handler decompresses it
        // and has the peer dropped if it cannot
        let mut from_go = row.delivered.iter();
        let mut dropped_by_handler = false;
        let (mut read, mut closed) = (0, false);
        for frame in &frames {
            read += 1;
            match reader.handle(frame).await {
                Frame::Deliver(tag, data) => {
                    let want = from_go.next().unwrap_or_else(|| panic!("{at}: {tag}"));
                    if tag == Tag::ProposalPayload {
                        assert_eq!(*want, Message::new("PP", &frame[2..]), "{at}");
                        assert_eq!(data, decompress_proposal(&frame[2..]).unwrap(), "{at}");
                    } else {
                        assert_eq!(*want, Message::new(tag.as_str(), &data), "{at}");
                    }
                }
                Frame::Skip => {}
                Frame::Disconnect => {
                    dropped_by_handler =
                        frame.starts_with(b"PP") && decompress_proposal(&frame[2..]).is_err();
                    closed = !dropped_by_handler;
                    break;
                }
            }
        }
        count += 1;
        if !closed {
            // go comes to the end of the frames, also when the handler has
            // the peer dropped
            reader.record_read_error(&CancellationToken::new());
        }
        if dropped_by_handler {
            assert_eq!(from_go.next(), Some(&Message::new("PP", &frames[0][2..])));
            assert!(!row.closed, "{at}");
            continue;
        }
        assert_eq!(from_go.next(), None, "{at}");
        assert_eq!((read, closed), (row.read, row.closed), "{at}");
        assert_eq!(*aborts.lock().unwrap(), row.sends, "{at}");
        assert!(row.sends.is_empty() || !enabled.load(Ordering::Acquire));
        let mut tags: Vec<_> = interest.read().await.iter().map(|t| t.as_str()).collect();
        tags.sort_unstable();
        assert_eq!(tags, row.interest.unwrap_or_default(), "{at}");
        for frame in frames
            .iter()
            .filter(|f| f.starts_with(b"MS") && f.len() == 34)
        {
            let digest: [u8; 32] = frame[2..].try_into().unwrap();
            let skipped = row.skips.contains(&hex::encode(digest));
            assert_eq!(has.check_digest(&digest, false, false), skipped, "{at}");
        }
        assert_eq!(counters(&metrics), row.metrics, "{at}");
    }
    assert_eq!(count, 192);
}
