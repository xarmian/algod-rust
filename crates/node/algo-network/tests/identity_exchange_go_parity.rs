// Copyright (C) 2019-2026 Algorand Foundation Ltd.
// Modifications Copyright (C) 2026 Algod DAO
// This file is part of algod-rust, a modified work based on go-algorand
// (https://github.com/algorand/go-algorand).
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a node does with a peer whose identity exchange goes wrong, over real
//! connections: the tables of go's `TestPeeringWithBadIdentityChallenge`,
//! `TestPeeringWithBadIdentityChallengeResponse` and
//! `TestPeeringWithBadIdentityVerification` (`network/wsNetwork_test.go`).

use std::sync::Arc;
use std::time::{Duration, Instant};

use algo_network::connect::{try_connect, ConnectConfig};
use algo_network::handshake::{set_headers, OutgoingHeaderParams, IDENTITY_CHALLENGE_HEADER};
use algo_network::identity::{
    attach_challenge_header, attach_response_header, build_identity_verification,
    generate_challenge, verify_challenge_and_respond, verify_challenge_response, IdentityDedupHook,
};
use algo_network::ws_network::{WebsocketNetwork, WebsocketNetworkConfig};
use algo_network::ws_peer::WsPeerConfig;
use algo_network::{GossipNode, NetworkTagMetrics, Phonebook, WsConnectError};
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{SigningKey, VerifyingKey};
use futures_util::{SinkExt, StreamExt};
use http::{HeaderMap, HeaderValue};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::{Error, Message};

const GENESIS: &str = "test-v1.0";

struct Hook {
    occupied: bool,
}

impl IdentityDedupHook for Hook {
    fn claim(&self, _conn: &str, _identity: VerifyingKey) -> bool {
        !self.occupied
    }
    fn release(&self, _conn: &str, _identity: &VerifyingKey) {}
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn node_headers(node_random: &str) -> HeaderMap {
    set_headers(&OutgoingHeaderParams {
        protocol_version: "2.2",
        genesis_id: GENESIS,
        node_random,
        location: None,
        instance_name: "",
        telemetry_id: None,
        identity_challenge: None,
        peer_features: None,
        network_protocol_version: "",
    })
}

async fn relay(identity: Option<Hook>) -> (Arc<WebsocketNetwork>, String) {
    let config = WebsocketNetworkConfig {
        genesis_id: GENESIS.to_string(),
        network_id: "test".to_string(),
        net_address: Some("127.0.0.1:0".to_string()),
        relay_messages: true,
        mesh_interval: Duration::from_secs(3600),
        ..Default::default()
    };
    let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
    let relay = Arc::new(WebsocketNetwork::new(config, phonebook));
    if let Some(hook) = identity {
        relay.set_identity(key(21), Arc::new(hook));
    }
    relay.start_arc().await.expect("relay start");
    let (addr, _) = relay.address();
    (relay, addr)
}

type Client = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

/// Dials the relay with this identity challenge header. An error is the answer
/// to a request that was not upgraded.
async fn dial(
    addr: &str,
    challenge: Option<HeaderValue>,
) -> Result<(Client, HeaderMap), http::Response<Option<Vec<u8>>>> {
    let mut request = format!("ws://{addr}/v1/{GENESIS}/gossip")
        .into_client_request()
        .unwrap();
    request.headers_mut().extend(node_headers("dialer"));
    if let Some(challenge) = challenge {
        request
            .headers_mut()
            .insert(IDENTITY_CHALLENGE_HEADER, challenge);
    }
    match tokio_tungstenite::connect_async(request).await {
        Ok((client, response)) => Ok((client, response.headers().clone())),
        Err(Error::Http(response)) => Err(*response),
        Err(e) => panic!("{e}"),
    }
}

async fn peers_settle_at(relay: &WebsocketNetwork, count: usize) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while relay.peer_count().await != count {
        if Instant::now() > deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    true
}

#[tokio::test]
async fn a_bad_identity_challenge_ends_the_peering_as_in_go() {
    let (relay, addr) = relay(Some(Hook { occupied: false })).await;
    let signed = |address: &str| generate_challenge(&key(1), address).0;
    let text = |s: String| Some(HeaderValue::from_str(&s).unwrap());
    let mut bad_signature = signed(&addr);
    bad_signature.msg.challenge = vec![7; 32];
    let cases = [
        ("not included", None, true),
        ("empty", text(String::new()), true),
        ("malformed b64", text("this does not decode!".into()), false),
        (
            "not a string",
            Some(HeaderValue::from_bytes(b"\xff\xfe").unwrap()),
            false,
        ),
        (
            "not msgp decodable",
            text(STANDARD.encode("Bad!Data!")),
            false,
        ),
        (
            "incorrect address",
            text(attach_challenge_header(&signed("incorrect address!"))),
            true,
        ),
        (
            "no address",
            text(attach_challenge_header(&signed(""))),
            true,
        ),
        (
            "bad signature",
            text(attach_challenge_header(&bad_signature)),
            false,
        ),
    ];
    let mut errors = 0;
    for (name, challenge, peering) in cases {
        match dial(&addr, challenge).await {
            Ok((client, headers)) => {
                assert!(peering, "{name}");
                assert!(!headers.contains_key(IDENTITY_CHALLENGE_HEADER), "{name}");
                assert!(peers_settle_at(&relay, 1).await, "{name}");
                drop(client);
                assert!(peers_settle_at(&relay, 0).await, "{name}");
            }
            Err(answer) => {
                assert!(!peering, "{name}");
                // what net/http makes of a handler that writes nothing
                assert_eq!(answer.status(), 200, "{name}");
                assert_eq!(answer.body().as_deref().unwrap_or_default(), b"", "{name}");
                assert_eq!(relay.peer_count().await, 0, "{name}");
                errors += 1;
            }
        }
        assert_eq!(relay.network_metrics().identity_errors(), errors, "{name}");
    }
    assert_eq!(errors, 4);
    relay.stop().await;
}

/// A relay's side of the handshake, with the identity response that `respond`
/// makes of the challenge header.
async fn answering(
    respond: impl FnOnce(&str) -> Option<String> + Send + Unpin + 'static,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        #[allow(clippy::result_large_err)]
        let callback = |request: &Request, mut response: Response| {
            let challenge = request.headers()[IDENTITY_CHALLENGE_HEADER]
                .to_str()
                .unwrap();
            response.headers_mut().extend(node_headers("listener"));
            if let Some(answer) = respond(challenge) {
                let answer = HeaderValue::from_str(&answer).unwrap();
                response
                    .headers_mut()
                    .insert(IDENTITY_CHALLENGE_HEADER, answer);
            }
            Ok(response)
        };
        let mut ws = tokio_tungstenite::accept_hdr_async(stream, callback)
            .await
            .unwrap();
        while let Some(Ok(_)) = ws.next().await {}
    });
    addr
}

#[tokio::test]
async fn a_bad_identity_response_ends_the_peering_as_in_go() {
    type Respond = Box<dyn FnOnce(&str) -> Option<String> + Send>;
    // the challenge names the address that was dialed, whatever it is
    fn respond(
        challenge: &str,
        change: fn(&mut algo_network::identity::IdentityChallengeResponseSigned),
    ) -> Option<String> {
        let bytes = STANDARD.decode(challenge).unwrap();
        let signed = algo_network::identity::decode_identity_challenge_signed(&bytes).unwrap();
        let ours = String::from_utf8(signed.msg.public_address).unwrap();
        let (mut response, ..) =
            verify_challenge_and_respond(challenge, &key(31), &[&ours]).unwrap();
        change(&mut response);
        Some(attach_response_header(&response))
    }
    let cases: [(&str, Respond, bool); 6] = [
        ("not included", Box::new(|_| None), true),
        ("right", Box::new(|c| respond(c, |_| ())), true),
        (
            "malformed b64",
            Box::new(|_| Some("this does not decode!".into())),
            false,
        ),
        (
            "not msgp decodable",
            Box::new(|_| Some(STANDARD.encode("Bad!Data!"))),
            false,
        ),
        (
            "incorrect original challenge",
            Box::new(|c| respond(c, |r| r.msg.challenge = vec![7; 32])),
            false,
        ),
        (
            "bad signature",
            Box::new(|c| respond(c, |r| r.msg.response_challenge = vec![7; 32])),
            false,
        ),
    ];
    let metrics = Arc::new(NetworkTagMetrics::new());
    let mut errors = 0;
    for (name, respond, peering) in cases {
        let addr = answering(respond).await;
        let config = ConnectConfig {
            genesis_id: GENESIS.to_string(),
            our_identity_key: Some(key(1)),
            peer_config: Some(WsPeerConfig {
                network_metrics: Some(metrics.clone()),
                ..Default::default()
            }),
            ..ConnectConfig::default()
        };
        match try_connect(&addr, &config).await {
            Ok(peer) => {
                assert!(peering, "{name}");
                assert_eq!(peer.identity_verified(), name == "right");
                peer.close();
            }
            Err(WsConnectError::Identity(_)) => {
                assert!(!peering, "{name}");
                errors += 1;
            }
            Err(e) => panic!("{name}: {e}"),
        }
        assert_eq!(metrics.identity_errors(), errors, "{name}");
    }
    assert_eq!(errors, 4);
}

/// The message that proves the identity, from the headers of an exchange with
/// the relay.
fn verification(answer: &HeaderMap, challenge: &[u8; 32], signer: u8) -> Vec<u8> {
    let answer = &answer[IDENTITY_CHALLENGE_HEADER];
    let (_, signed) = verify_challenge_response(answer, challenge, &key(signer)).unwrap();
    build_identity_verification(&signed)
}

#[tokio::test]
async fn a_bad_identity_verification_ends_the_peering_as_in_go() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Sent {
        Nothing,
        Right,
        RightThenGarbage,
        Garbage,
        OtherKey,
        OtherChallenge,
    }
    use Sent::*;
    // (what is sent, with a challenge before it, identity in use, peering,
    // errors, duplicates)
    let cases = [
        (Nothing, true, false, true, 0, 0),
        (Right, true, false, true, 0, 0),
        (RightThenGarbage, true, false, true, 0, 0),
        (Garbage, true, false, false, 1, 0),
        (OtherKey, true, false, false, 1, 0),
        (OtherChallenge, true, false, false, 1, 0),
        (Right, true, true, false, 0, 1),
        // nothing to verify against
        (Garbage, false, false, false, 1, 0),
    ];
    for (send, with_challenge, occupied, peering, errors, duplicates) in cases {
        let name = format!("{send:?} {with_challenge} {occupied}");
        let (relay, addr) = relay(Some(Hook { occupied })).await;
        let (signed, challenge) = generate_challenge(&key(1), &addr);
        let header = with_challenge
            .then(|| HeaderValue::from_str(&attach_challenge_header(&signed)).unwrap());
        let (mut client, answer) = dial(&addr, header).await.expect("peering");
        let garbage = b"NIBad!Data!".to_vec();
        let messages = match send {
            Nothing => vec![],
            Right => vec![verification(&answer, &challenge, 1)],
            RightThenGarbage => vec![verification(&answer, &challenge, 1), garbage],
            Garbage => vec![garbage],
            OtherKey => vec![verification(&answer, &challenge, 2)],
            OtherChallenge => {
                let (_, mut signed) = verify_challenge_response(
                    &answer[IDENTITY_CHALLENGE_HEADER],
                    &challenge,
                    &key(1),
                )
                .unwrap();
                signed.msg.response_challenge = vec![7; 32];
                vec![build_identity_verification(&signed)]
            }
        };
        assert!(peers_settle_at(&relay, 1).await || !peering, "{name}");
        for message in messages {
            client.send(Message::Binary(message.into())).await.unwrap();
        }
        // the relay handles messages in order: after an answer to this one it
        // has seen them all
        let _ = client.send(Message::Ping(Vec::new().into())).await;
        let answered = loop {
            match tokio::time::timeout(Duration::from_secs(5), client.next()).await {
                Ok(Some(Ok(Message::Pong(_)))) => break true,
                Ok(Some(Ok(Message::Close(_)) | Err(_)) | None) => break false,
                Ok(Some(Ok(_))) => {}
                Err(_) => panic!("{name}: no answer"),
            }
        };
        assert_eq!(answered, peering, "{name}");
        assert!(
            peers_settle_at(&relay, usize::from(peering)).await,
            "{name}"
        );
        let metrics = relay.network_metrics();
        assert_eq!(metrics.identity_errors(), errors, "{name}");
        assert_eq!(metrics.identity_duplicates(), duplicates, "{name}");
        relay.stop().await;
    }
}

/// go registers the handler only on a node with a name to go by.
#[tokio::test]
async fn a_node_without_an_identity_ignores_identity_messages() {
    let (relay, addr) = relay(None).await;
    let (mut client, _) = dial(
        &addr,
        Some(HeaderValue::from_static("this does not decode!")),
    )
    .await
    .expect("peering");
    client
        .send(Message::Binary(b"NIBad!Data!".to_vec().into()))
        .await
        .unwrap();
    client.send(Message::Ping(Vec::new().into())).await.unwrap();
    loop {
        match tokio::time::timeout(Duration::from_secs(5), client.next()).await {
            Ok(Some(Ok(Message::Pong(_)))) => break,
            Ok(Some(Ok(m))) if !m.is_close() => {}
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(relay.network_metrics().identity_errors(), 0);
    relay.stop().await;
}

/// The dialed side has nothing to prove after its response.
#[tokio::test]
async fn an_identity_message_of_a_dialed_peer_is_an_error_unless_it_is_verified() {
    for (our_key, answers, stays) in [
        (true, false, false),
        (true, true, true),
        (false, false, true),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let ours = addr.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            #[allow(clippy::result_large_err)]
            let callback = |request: &Request, mut response: Response| {
                response.headers_mut().extend(node_headers("listener"));
                if answers {
                    let challenge = &request.headers()[IDENTITY_CHALLENGE_HEADER];
                    let (signed, ..) =
                        verify_challenge_and_respond(challenge, &key(31), &[&ours]).unwrap();
                    let answer = HeaderValue::from_str(&attach_response_header(&signed)).unwrap();
                    response
                        .headers_mut()
                        .insert(IDENTITY_CHALLENGE_HEADER, answer);
                }
                Ok(response)
            };
            let mut ws = tokio_tungstenite::accept_hdr_async(stream, callback)
                .await
                .unwrap();
            ws.send(Message::Binary(b"NIBad!Data!".to_vec().into()))
                .await
                .unwrap();
            let _ = ws.send(Message::Ping(Vec::new().into())).await;
            loop {
                match ws.next().await {
                    Some(Ok(Message::Pong(_))) => break true,
                    Some(Ok(Message::Close(_)) | Err(_)) | None => break false,
                    Some(Ok(_)) => {}
                }
            }
        });
        let metrics = Arc::new(NetworkTagMetrics::new());
        let config = ConnectConfig {
            genesis_id: GENESIS.to_string(),
            our_identity_key: our_key.then(|| key(1)),
            peer_config: Some(WsPeerConfig {
                network_metrics: Some(metrics.clone()),
                ..Default::default()
            }),
            ..ConnectConfig::default()
        };
        let peer = try_connect(&addr, &config).await.expect("peering");
        let stayed = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("an answer")
            .unwrap();
        assert_eq!(stayed, stays, "{our_key} {answers}");
        assert_eq!(metrics.identity_errors(), u64::from(!stays));
        peer.close();
    }
}
