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

//! Issue #2727: in go v5.1.1 every `wsPeer` can make a request, whichever
//! side dialed: `wsPeer.Request` (`network/wspeer.go`) registers a response
//! channel and the shared read loop routes the `TopicMsgResp` answer to it.
//! go's catchup asks such peers as its `PeersConnectedIn` class
//! (`network/wsNetwork.go:564-570`, `catchup/service.go:950-955`). An
//! algod-rust relay used to have no request tracker on the connections it
//! accepted, so a request on one failed with `NoRequestTracker`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use algo_network::peer_role::RELAY_ROLE;
use algo_network::phonebook::Phonebook;
use algo_network::tag::Tag;
use algo_network::topics::{Topic, Topics};
use algo_network::ws_network::{WebsocketNetwork, WebsocketNetworkConfig};
use algo_network::{
    ForwardingPolicy, GossipNode, IncomingMessage, MessageHandler, OutgoingMessage,
    TaggedMessageHandler,
};
use async_trait::async_trait;

fn build_node(relay: bool) -> Arc<WebsocketNetwork> {
    let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
    let config = WebsocketNetworkConfig {
        genesis_id: "test-v1.0".to_string(),
        network_id: "test".to_string(),
        net_address: relay.then(|| "127.0.0.1:0".to_string()),
        relay_messages: relay,
        gossip_fanout: 2,
        // Connectivity is driven by the test.
        mesh_interval: Duration::from_secs(3600),
        ..Default::default()
    };
    Arc::new(WebsocketNetwork::new(config, phonebook))
}

/// Answers every block request with one `answer` topic, as a block service
/// answers with its block and certificate topics.
struct AnsweringHandler;

#[async_trait]
impl MessageHandler for AnsweringHandler {
    async fn handle(&self, _msg: IncomingMessage) -> OutgoingMessage {
        OutgoingMessage {
            action: ForwardingPolicy::Respond,
            tag: Tag::TopicMsgResp,
            payload: Vec::new(),
            topics: Some(Topics::from_vec(vec![Topic::new(
                "answer",
                b"from the dialer".to_vec(),
            )])),
        }
    }
}

#[tokio::test]
async fn a_relay_requests_from_a_peer_that_dialed_it() {
    let relay = build_node(true);
    relay.start_arc().await.expect("relay start");
    let (relay_addr, listening) = relay.address();
    assert!(listening, "the relay listens");

    let node = build_node(false);
    node.multiplexer()
        .register_handlers(vec![TaggedMessageHandler {
            tag: Tag::UniEnsBlockReq,
            handler: Arc::new(AnsweringHandler),
        }]);
    node.phonebook()
        .replace_peer_list(std::slice::from_ref(&relay_addr), "test", RELAY_ROLE);
    node.start_arc().await.expect("node start");
    node.request_connect_outgoing(false).await;

    let deadline = Instant::now() + Duration::from_secs(5);
    while relay.get_unicast_peers_in().await.is_empty() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let incoming = relay.get_unicast_peers_in().await;
    assert_eq!(incoming.len(), 1, "the node dialed the relay");
    assert!(
        relay.get_unicast_peers().await.is_empty(),
        "the relay dialed no one"
    );

    let answer = incoming[0]
        .request_with_timeout(
            Tag::UniEnsBlockReq,
            Topics::from_vec(vec![Topic::new("roundKey", vec![5u8])]),
            Duration::from_secs(5),
        )
        .await
        .expect("the dialer answers the relay's request");
    assert_eq!(answer.get_value("answer"), Some(&b"from the dialer"[..]));

    node.stop().await;
    relay.stop().await;
}
