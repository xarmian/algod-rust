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

//! What go's `pubsubMetricsTracer` (`network/metrics.go`) sees of gossipsub.
//!
//! libp2p's gossipsub has no tracer. Its data transform is called for each
//! message received, before gossipsub looks whether it is a duplicate, and an
//! event comes only for a new one. So [`Trace`] numbers the messages: those
//! between two events were duplicates. How often a message is sent to a peer
//! is not visible, and messages that gossipsub refuses unread are not counted.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use libp2p::gossipsub::{DataTransform, Message, RawMessage, TopicHash};

/// An event of gossipsub that go counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GossipEvent {
    /// A message with this many bytes of data was received, new or not.
    Received(usize),
    /// So many messages were known already.
    Duplicates(u64),
    /// A message was accepted, or is our own.
    Delivered,
    /// The validation of a message failed.
    Failed,
    /// The validator ignored a message.
    Ignored,
}

/// Gets the events of a host.
pub type GossipTracer = Box<dyn Fn(GossipEvent) + Send + Sync>;

/// The tracer of a host, if there is one, and the count of messages received.
#[derive(Clone, Default)]
pub struct Trace {
    tracer: Arc<OnceLock<GossipTracer>>,
    received: Arc<AtomicU64>,
}

impl Trace {
    /// Only the first tracer is used.
    pub(crate) fn set(&self, tracer: GossipTracer) {
        let _ = self.tracer.set(tracer);
    }

    pub(crate) fn event(&self, event: GossipEvent) {
        if let Some(tracer) = self.tracer.get() {
            tracer(event);
        }
    }
}

impl DataTransform for Trace {
    /// The number of the message goes where a signed one has its own. As in go
    /// only the topic of transactions counts; no other has events.
    fn inbound_transform(&self, raw: RawMessage) -> Result<Message, io::Error> {
        let sequence_number = (raw.topic.as_str() == crate::pubsub::TX_TOPIC).then(|| {
            self.event(GossipEvent::Received(raw.data.len()));
            self.received.fetch_add(1, Ordering::Relaxed) + 1
        });
        Ok(Message {
            source: raw.source,
            sequence_number,
            data: raw.data,
            topic: raw.topic,
        })
    }

    fn outbound_transform(&self, _: &TopicHash, data: Vec<u8>) -> Result<Vec<u8>, io::Error> {
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn only_the_topic_of_transactions_is_counted() {
        let trace = Trace::default();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let events = Arc::clone(&seen);
        trace.set(Box::new(move |event| events.lock().unwrap().push(event)));
        let numbers = ["algotx01", "algoav01", "algotx01"].map(|topic| {
            let raw = RawMessage {
                source: None,
                data: topic.as_bytes().to_vec(),
                sequence_number: None,
                topic: crate::pubsub::ident_topic(topic).hash(),
                signature: None,
                key: None,
                validated: false,
            };
            let message = trace.inbound_transform(raw).unwrap();
            assert_eq!(message.data, topic.as_bytes());
            message.sequence_number
        });
        assert_eq!(numbers, [Some(1), None, Some(2)]);
        assert_eq!(*seen.lock().unwrap(), [GossipEvent::Received(8); 2]);
    }
}
