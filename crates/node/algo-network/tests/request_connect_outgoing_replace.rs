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

//! Issue #2724: go's `WebsocketNetwork.RequestConnectOutgoing(replace, quit)`
//! (`network/wsNetwork.go:511-527`) queues one mesh pass and waits for it;
//! its `meshRequest` carries no `replace` (`:1677-1679`), so a catchup
//! service that asks with `replace = true` after `CatchupFailurePeerRefreshRate`
//! stuck syncs (`catchup/service.go:720-724`) keeps the node's current
//! connections. algod-rust's WS network used to drop every peer first.

use std::sync::Arc;
use std::time::{Duration, Instant};

use algo_network::errors::PeerError;
use algo_network::gossip_node::UnicastPeer;
use algo_network::peer_role::RELAY_ROLE;
use algo_network::phonebook::Phonebook;
use algo_network::tag::Tag;
use algo_network::topics::Topics;
use algo_network::ws_network::{WebsocketNetwork, WebsocketNetworkConfig};
use algo_network::GossipNode;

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

#[tokio::test]
async fn replace_keeps_the_current_connections_as_go_does() {
    let relay = build_node(true);
    relay.start_arc().await.expect("relay start");
    let (relay_addr, listening) = relay.address();
    assert!(listening, "the relay listens");

    let node = build_node(false);
    node.phonebook()
        .replace_peer_list(&[relay_addr.to_string()], "test", RELAY_ROLE);
    node.start_arc().await.expect("node start");
    node.request_connect_outgoing(false).await;

    let deadline = Instant::now() + Duration::from_secs(5);
    while node.get_unicast_peers().await.is_empty() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let before = node.get_unicast_peers().await;
    assert_eq!(before.len(), 1, "the node is connected to the relay");
    let connection = before[0].clone();

    // The catchup service's stuck-ledger request.
    node.request_connect_outgoing(true).await;

    // The connection the node had is still open: a request on it is sent and
    // waits for an answer (the relay has no block service, so it times out),
    // where a dropped connection fails at once (`ConnectionClosed`, or
    // `SendBufferFull` once its writer is gone).
    let answer = connection
        .request_with_timeout(
            Tag::UniEnsBlockReq,
            Topics::default(),
            Duration::from_millis(500),
        )
        .await;
    assert!(
        matches!(answer, Ok(_) | Err(PeerError::RequestTimeout)),
        "replace must not drop the connection: {answer:?}"
    );
    assert_eq!(node.get_unicast_peers().await.len(), 1);

    node.stop().await;
    relay.stop().await;
}
