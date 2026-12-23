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

//! Issue #2924: whom a node dials, what it says of itself and how it serves
//! the peer, whether the mesh thread dials or a mesh pass (go `tryConnect`,
//! `checkNewConnectionsNeeded` and `setHeaders`, `network/wsNetwork.go`).

use std::collections::BTreeMap;
use std::io::BufRead;
use std::sync::Arc;
use std::time::Duration;

use algo_network::connect::{try_connect, ConnectConfig};
use algo_network::identity::IdentityDedupHook;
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
use ed25519_dalek::{SigningKey, VerifyingKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const GENESIS: &str = "go-test-network-genesis";

fn config(relay: bool) -> WebsocketNetworkConfig {
    WebsocketNetworkConfig {
        genesis_id: GENESIS.to_string(),
        network_id: "test".to_string(),
        net_address: relay.then(|| "127.0.0.1:0".to_string()),
        relay_messages: relay,
        gossip_fanout: 1,
        mesh_interval: Duration::from_millis(50),
        ..Default::default()
    }
}

fn node(config: WebsocketNetworkConfig, dials: &[String]) -> Arc<WebsocketNetwork> {
    let phonebook = Arc::new(Phonebook::new(100, Duration::from_secs(60)));
    phonebook.replace_peer_list(dials, "test", RELAY_ROLE);
    Arc::new(WebsocketNetwork::new(config, phonebook))
}

async fn relay() -> (Arc<WebsocketNetwork>, String) {
    let relay = node(config(true), &[]);
    relay.start_arc().await.expect("relay start");
    let addr = relay.address().0;
    (relay, addr)
}

/// Starts `node` before it knows `dials`: the mesh thread dials them.
async fn start_then_dial(node: &Arc<WebsocketNetwork>, dials: &[String]) {
    node.start_arc().await.expect("start");
    node.phonebook()
        .replace_peer_list(dials, "test", RELAY_ROLE);
}

async fn wait_for<F: std::future::Future<Output = bool>>(what: &str, is: impl Fn() -> F) {
    for _ in 0..200 {
        if is().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("{what}");
}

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
async fn a_peer_that_the_mesh_thread_dialed_is_answered() {
    let (relay, addr) = relay().await;
    let dialer = node(config(false), &[]);
    dialer.register_handlers(vec![TaggedMessageHandler {
        tag: Tag::UniEnsBlockReq,
        handler: Arc::new(AnsweringHandler),
    }]);
    start_then_dial(&dialer, &[addr]).await;
    wait_for("the mesh thread dials the relay", || async {
        !relay.get_unicast_peers_in().await.is_empty()
    })
    .await;
    let answer = relay.get_unicast_peers_in().await[0]
        .request_with_timeout(
            Tag::UniEnsBlockReq,
            Topics::from_vec(vec![Topic::new("roundKey", vec![5u8])]),
            Duration::from_secs(5),
        )
        .await
        .expect("the dialer answers the relay's request");
    assert_eq!(answer.get_value("answer"), Some(&b"from the dialer"[..]));
    dialer.stop().await;
    relay.stop().await;
}

/// The node's own address comes from DNS: it is refused by its random id.
#[tokio::test]
async fn a_node_is_not_its_own_peer() {
    let this = node(config(true), &[]);
    this.start_arc().await.expect("start");
    let own = this.address().0;
    this.phonebook()
        .replace_peer_list(std::slice::from_ref(&own), "test", RELAY_ROLE);
    // By a mesh pass, and by the mesh thread meanwhile.
    for _ in 0..5 {
        this.request_connect_outgoing(false).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(this.peer_count().await, 0);
    }
    this.stop().await;
}

/// go leaves its `PublicAddress` out of the addresses to dial.
#[tokio::test]
async fn the_public_address_is_not_dialed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    for (public_address, dialed) in [(addr.clone(), false), (String::new(), true)] {
        let this = node(
            WebsocketNetworkConfig {
                public_address,
                ..config(false)
            },
            &[],
        );
        start_then_dial(&this, std::slice::from_ref(&addr)).await;
        let pass = {
            let this = Arc::clone(&this);
            tokio::spawn(async move { this.request_connect_outgoing(false).await })
        };
        let accepted = tokio::time::timeout(Duration::from_millis(500), listener.accept()).await;
        assert_eq!(accepted.is_ok(), dialed);
        drop(accepted);
        this.stop().await;
        pass.abort();
    }
}

/// An address that is connected is no candidate, and does not take the place
/// of one: go asks for `target + outgoing` addresses.
#[tokio::test]
async fn a_pass_finds_the_relay_that_is_not_connected() {
    let ((one, first), (two, second)) = (relay().await, relay().await);
    for _ in 0..8 {
        let this = node(
            WebsocketNetworkConfig {
                mesh_interval: Duration::from_secs(3600),
                ..config(false)
            },
            std::slice::from_ref(&first),
        );
        this.start_arc().await.expect("start");
        assert_eq!(this.peer_count().await, 1);
        this.phonebook()
            .replace_peer_list(&[first.clone(), second.clone()], "test", RELAY_ROLE);
        assert_eq!(this.mesh_cycle(2).await, 2);
        this.stop().await;
    }
    one.stop().await;
    two.stop().await;
}

/// Two connections with a relay, one from each side, are two peers as in go,
/// and the end of one is not that of the other.
#[tokio::test]
async fn a_relay_that_is_dialed_and_dials_is_two_peers() {
    let (relay, addr) = relay().await;
    let this = node(config(true), std::slice::from_ref(&addr));
    this.start_arc().await.expect("start");
    let dialed = this.get_unicast_peers().await;
    assert_eq!((dialed.len(), this.peer_count().await), (1, 1));
    let named = ConnectConfig {
        genesis_id: GENESIS.to_string(),
        node_random: 7,
        location: addr.clone(),
        ..Default::default()
    };
    let other = try_connect(&this.address().0, &named).await.unwrap();
    wait_for("both are peers", || async { this.peer_count().await == 2 }).await;
    assert!(!relay.get_unicast_peers_in().await.is_empty());
    other.close();
    wait_for("the other one is gone", || async {
        this.peer_count().await == 1
    })
    .await;
    assert!(this.peer_addresses().await.contains(&addr));
    assert_eq!(relay.get_unicast_peers_in().await.len(), 1);
    this.stop().await;
    relay.stop().await;
}

/// The Algorand headers of an HTTP message, by lower-case name.
fn headers(text: &[u8], node: &WebsocketNetwork) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let listener = node.address().0;
    for line in std::str::from_utf8(text).unwrap().split("\r\n") {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.to_ascii_lowercase();
        if name.starts_with("x-algorand-") {
            if name == "x-algorand-identitychallenge" {
                out.insert(name, vec!["CHALLENGE".to_string()]);
                continue;
            }
            let value = value.trim_matches([' ', '\t']);
            let mut value = value.replace(node.node_random(), "RANDOM");
            if !listener.is_empty() {
                value = value.replace(&listener, "LISTENER");
            }
            out.entry(name).or_default().push(value);
        }
    }
    out
}

/// Reads up to the empty line after the headers.
async fn read_head(stream: &mut TcpStream) -> Vec<u8> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    head
}

#[derive(serde::Deserialize)]
struct GoHeaders {
    public_address: String,
    listens: bool,
    no_incoming: bool,
    vote_compression: bool,
    table_size: u32,
    protocol_version: String,
    request: BTreeMap<String, Vec<String>>,
    answer: Option<BTreeMap<String, Vec<String>>>,
}

struct AnyIdentity;

impl IdentityDedupHook for AnyIdentity {
    fn claim(&self, _conn: &str, _identity: VerifyingKey) -> bool {
        true
    }
    fn release(&self, _conn: &str, _identity: &VerifyingKey) {}
}

/// The headers of a dial, and of the answer to one, on the wire.
#[tokio::test]
async fn a_node_says_of_itself_what_go_says() {
    let rows = std::io::BufReader::new(&include_bytes!("fixtures/handshake_headers_go.jsonl")[..]);
    let mut n = 0;
    for row in rows.lines() {
        let go: GoHeaders = serde_json::from_str(&row.unwrap()).unwrap();
        n += 1;
        let mut config = config(go.listens);
        if go.no_incoming {
            config.incoming_connections_limit = 0;
        }
        // go does this in its `setup`, algod-rust in the command.
        let identity = !go.public_address.is_empty();
        let this = node(
            WebsocketNetworkConfig {
                public_address: go.public_address,
                enable_vote_compression: go.vote_compression,
                vote_compression_table_size: go.table_size,
                network_protocol_version: go.protocol_version,
                mesh_interval: Duration::from_secs(3600),
                ..config
            },
            &[],
        );
        if identity {
            this.set_identity(SigningKey::from_bytes(&[3; 32]), Arc::new(AnyIdentity));
        }
        this.start_arc().await.expect("start");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        this.phonebook()
            .replace_peer_list(&[addr], "test", RELAY_ROLE);
        let pass = {
            let this = Arc::clone(&this);
            tokio::spawn(async move { this.request_connect_outgoing(false).await })
        };
        // A server refuses a value with a control character (400), so that go
        // does not become a peer; there is no such request here.
        let refused = go.request.get("x-algorand-location");
        if refused.is_some_and(|l| l[0].contains('\0')) {
            pass.await.unwrap();
            assert_eq!(this.peer_count().await, 0);
        } else {
            let (mut dialed, _) = listener.accept().await.unwrap();
            assert_eq!(headers(&read_head(&mut dialed).await, &this), go.request);
            drop(dialed);
            pass.await.unwrap();
        }

        if let Some(answer) = go.answer {
            let mut to = TcpStream::connect(this.address().0).await.unwrap();
            let version = &answer["x-algorand-version"][0];
            let request = format!(
                "GET /v1/{GENESIS}/gossip HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\n\
                 Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                 X-Algorand-Accept-Version: {version}\r\nX-Algorand-NodeRandom: other\r\n\r\n"
            );
            to.write_all(request.as_bytes()).await.unwrap();
            assert_eq!(headers(&read_head(&mut to).await, &this), answer);
        }
        this.stop().await;
    }
    assert_eq!(n, 17);
}
