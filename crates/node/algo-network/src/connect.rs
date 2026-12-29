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
//
// Third-party attribution: the checks of `dial` are those of
// `github.com/algorand/websocket` (`client.go`), Copyright 2013 The Gorilla
// WebSocket Authors, BSD-2-Clause licensed.

//! Outbound WebSocket connection establishment.
//!
//! Builds an HTTP upgrade request with the correct Algorand headers, opens a
//! `tokio-tungstenite` connection to the target relay, and drives the
//! handshake + identity exchange to completion.  Returns a fully negotiated
//! `WsPeer` on success.
//!
//! # Go reference
//!
//! - `network/wsNetwork.go` — `tryConnect`, `setHeaders`, `checkServerResponseVariables`
//! - `network/netidentity.go` — identity challenge exchange
//! - `network/wsPeer.go` — peer initialization after handshake

use std::sync::Arc;
use std::time::{Duration, Instant};

use algo_types::go_url::{go_to_lower, parse_host_or_url, AddrParseError};
use ed25519_dalek::SigningKey;
use http::header::HeaderName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::MaybeTlsStream;
use tokio_util::sync::CancellationToken;

use crate::errors::{HandshakeError, WsConnectError};
use crate::handshake::{
    check_server_response_variables, effective_protocol_versions, first_value, request_location,
    set_headers, OutgoingHeaderParams, GOSSIP_NETWORK_PATH, TOO_MANY_REQUESTS_RETRY_AFTER_HEADER,
};
use crate::http_response::{read_response_head, Headers};
use crate::identity::{
    attach_challenge_header, build_identity_verification, generate_challenge,
    verify_challenge_response, IdentityChallengeValue, IdentityDedupHook,
};
use crate::limitcaller::{rate_limited_call, RateLimitError, DEFAULT_QUEUEING_TIMEOUT};
use crate::msg_of_interest::marshal_msg_of_interest;
use crate::net_prio::{NetPrioScheme, PRIORITY_CHALLENGE_HEADER};
use crate::peer_features::{decode_peer_features, encode_peer_features, PeerFeatureFlags};
use crate::phonebook::Phonebook;
use crate::request_response::RequestTracker;
use crate::tag::{Tag, MAX_MESSAGE_LENGTH};
use crate::ws_peer::{PeerHandle, WsPeer, WsPeerConfig};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Default handshake timeout — matches Go's `websocket.Dialer.HandshakeTimeout`
/// of 45 seconds in `tryConnect`.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(45);

/// Default cap on the outbound dial's HTTP upgrade response header size —
/// matches Go's `wsMaxHeaderBytes` constant (`network/wsNetwork.go:115`).
/// `0` disables the check entirely, mirroring Go's `TestMaxHeaderSize`.
pub const DEFAULT_MAX_HEADER_BYTES: usize = 4096;

/// User-Agent header value identifying this client: the app name, the
/// go-algorand parity version this build targets (kept in sync with
/// `CLAUDE.md`'s "reference pin" — update it as part of the pin sweep, see
/// the `algod-version-upgrade` skill's Stage 5 hot-spot list; also update
/// `crates/node/algo-rest-client/src/http_block_fetcher.rs`'s
/// `USER_AGENT_VALUE`, which uses the same scheme), and the short git ref
/// this binary was built from (`ALGO_BUILD_GIT_TAG`, set by `build.rs`).
const USER_AGENT: &str = concat!("algod-rust/5.1.2 (", env!("ALGO_BUILD_GIT_TAG"), ")");

/// Sets the `User-Agent` header on `headers`. Mirrors go's
/// `SetUserAgentHeader` (`network/wsNetwork.go`), a small standalone helper
/// go's own test (`TestSetUserAgentHeader`) calls directly against a bare
/// `http.Header{}` and asserts adds exactly one header entry.
fn set_user_agent_header(headers: &mut http::HeaderMap) {
    headers.insert(
        HeaderName::from_static("user-agent"),
        USER_AGENT.parse().expect("valid header value"),
    );
}

// ---------------------------------------------------------------------------
// ConnectConfig
// ---------------------------------------------------------------------------

/// Configuration for an outbound WebSocket connection attempt.
///
/// Contains all the parameters needed to build the HTTP upgrade request,
/// run the identity challenge exchange, and initialize the resulting peer.
pub struct ConnectConfig {
    /// The tags to ask the peer for right after the handshake. The default is
    /// every tag, for tools that dial a node by themselves; [`crate::WebsocketNetwork`]
    /// passes `None` and sends its own set once the peer is registered.
    pub messages_of_interest: Option<Vec<Tag>>,

    /// Genesis ID of the network we are connecting to (e.g. "mainnet-v1.0").
    pub genesis_id: String,

    /// Per-node random value for self-loop detection.
    pub node_random: u64,

    /// Our ed25519 signing key for the identity challenge exchange.
    /// When `None`, identity challenge exchange is skipped.
    pub our_identity_key: Option<SigningKey>,

    /// Our public address (e.g. "relay.example.com:4160") for identity exchange.
    /// If `None`, the identity challenge will use an empty address.
    pub our_address: Option<String>,

    /// Instance name, used to distinguish multiple nodes on the same machine.
    pub instance_name: String,

    /// Our address for incoming connections (can be empty).
    pub location: String,

    /// Telemetry identifier for logging (can be empty).
    pub telemetry_id: String,

    /// Our advertised peer feature flags.
    pub our_features: PeerFeatureFlags,

    /// Maximum time allowed for the full connect + handshake sequence.
    /// Defaults to 45 seconds if not specified (matching Go).
    pub handshake_timeout: Duration,

    /// Optional per-peer configuration (filters, request timeout, etc.).
    /// When `None`, uses `WsPeerConfig::default()`.
    pub peer_config: Option<WsPeerConfig>,

    /// Cap, in bytes, on the outbound dial's HTTP upgrade response headers
    /// (status line + headers, up to and including the empty line) — Go's
    /// `wsMaxHeaderBytes`/`websocket.Dialer.MaxHeaderSize`
    /// (`network/wsNetwork.go`). `0` disables the check. Defaults to
    /// [`DEFAULT_MAX_HEADER_BYTES`] (4096, matching Go).
    pub max_header_bytes: usize,

    /// `config.Local.NetworkProtocolVersion` override (issue #1320). Empty
    /// (the default) means "no override" — the full built-in
    /// [`crate::handshake::SUPPORTED_PROTOCOL_VERSIONS`] list is advertised
    /// and accepted, matching go's `wsNetwork.go:665-669` fallback. See
    /// [`crate::handshake::effective_protocol_versions`].
    pub network_protocol_version: String,

    /// Cross-connection/cross-transport duplicate-identity hook (issue
    /// #1445), consulted once this outbound connection's identity has been
    /// verified (`our_identity_key` was set and the peer completed the
    /// challenge/response exchange). `None` (the default) skips the check
    /// entirely — matches go's non-participating default. See
    /// [`IdentityDedupHook`]'s doc comment.
    pub identity_dedup_hook: Option<Arc<dyn IdentityDedupHook>>,

    /// Answers the server's priority challenge (go `wn.prioScheme`). `None`:
    /// the challenge is ignored.
    pub prio_scheme: Option<Arc<dyn NetPrioScheme>>,
}

impl Default for ConnectConfig {
    fn default() -> Self {
        Self {
            messages_of_interest: Some(Tag::active_tags()),
            genesis_id: String::new(),
            node_random: 0,
            our_identity_key: None,
            our_address: None,
            instance_name: String::new(),
            location: String::new(),
            telemetry_id: String::new(),
            our_features: PeerFeatureFlags::COMPRESSED_PROPOSAL,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            peer_config: None,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            network_protocol_version: String::new(),
            identity_dedup_hook: None,
            prio_scheme: None,
        }
    }
}

// ---------------------------------------------------------------------------
// URL building
// ---------------------------------------------------------------------------

/// The websocket URL of a peer, such as
/// `ws://relay.example.com:4161/v1/mainnet-v1.0/gossip` (go
/// `addrToGossipAddr`): an `https` address gives `wss`, any other `ws`.
pub fn build_gossip_url(addr: &str, genesis_id: &str) -> Result<String, AddrParseError> {
    let mut url = parse_host_or_url(addr)?;
    url.scheme = if url.scheme == "https" { "wss" } else { "ws" }.to_string();
    url.join_path(GOSSIP_NETWORK_PATH, genesis_id);
    Ok(url.to_string())
}

// ---------------------------------------------------------------------------
// try_connect
// ---------------------------------------------------------------------------

/// Establish an outbound WebSocket connection to an Algorand relay peer.
///
/// This is the Rust equivalent of Go's `WebsocketNetwork.tryConnect`. It:
///
/// 1. Builds the gossip URL from the address and genesis ID
/// 2. Generates an identity challenge
/// 3. Sets all Algorand handshake headers
/// 4. Opens a WebSocket connection with a handshake timeout
/// 5. Validates the server's response headers
/// 6. Extracts peer features from the response
/// 7. Verifies the identity challenge response (if present)
/// 8. Creates and starts a `WsPeer`
/// 9. Sends the MsgOfInterest and identity verification messages
///
/// Returns a [`PeerHandle`] on success, or a [`WsConnectError`] on failure.
pub async fn try_connect(addr: &str, config: &ConnectConfig) -> Result<PeerHandle, WsConnectError> {
    try_connect_inner(addr, config, None).await
}

/// Same as [`try_connect`], but the actual dial (steps 5 & 6 below) is
/// wrapped in [`rate_limited_call`], consulting `phonebook`'s per-address
/// rate limiter before attempting the connection and recording the
/// connection time afterwards.
///
/// This is the Rust equivalent of go's outbound dial path in
/// `network/wsNetwork.go`, where every outgoing `tryConnect` goes through
/// `wn.dialer` — a `limitcaller.Dialer` wrapping `phonebook.GetConnectionWaitTime`/
/// `UpdateConnectionTime` — rather than dialing the socket directly. Real
/// call sites (the mesh-maintenance dial loop) should call this instead of
/// [`try_connect`] once they have a `Phonebook` reference available.
pub async fn try_connect_with_phonebook(
    addr: &str,
    config: &ConnectConfig,
    phonebook: &Phonebook,
) -> Result<PeerHandle, WsConnectError> {
    let result = try_connect_inner(addr, config, Some(phonebook)).await;
    if let Err(WsConnectError::TooManyRequests {
        retry_after_secs: Some(secs),
    }) = &result
    {
        // go's `tryConnect`: the address is not picked again before then.
        phonebook.update_retry_after(addr, Instant::now() + Duration::from_secs(*secs));
    }
    result
}

async fn try_connect_inner(
    addr: &str,
    config: &ConnectConfig,
    phonebook: Option<&Phonebook>,
) -> Result<PeerHandle, WsConnectError> {
    // Step 1: Build gossip URL
    let gossip_url = build_gossip_url(addr, &config.genesis_id)?;
    tracing::debug!(url = %gossip_url, "connecting to peer");

    // Step 2: Generate identity challenge (only if we have a signing key)
    let their_addr = go_to_lower(addr);
    let identity_data = config.our_identity_key.as_ref().map(|key| {
        let (challenge_signed, challenge_value) = generate_challenge(key, &their_addr);
        let challenge_header = attach_challenge_header(&challenge_signed);
        (challenge_header, challenge_value)
    });
    let challenge_header_str = identity_data.as_ref().map(|(h, _)| h.as_str());

    // Step 3: Build request headers
    let node_random_str = config.node_random.to_string();
    let features_str = encode_peer_features(&config.our_features);
    let params = OutgoingHeaderParams {
        protocol_version: crate::handshake::PROTOCOL_VERSION,
        genesis_id: &config.genesis_id,
        node_random: &node_random_str,
        location: request_location(&config.location)
            .map_err(|e| WsConnectError::UpgradeRejected(e.to_string()))?,
        instance_name: &config.instance_name,
        telemetry_id: Some(config.telemetry_id.as_str()),
        identity_challenge: challenge_header_str,
        peer_features: Some(&features_str),
        network_protocol_version: &config.network_protocol_version,
    };
    let headers = set_headers(&params);

    // Step 4: Build HTTP request
    let mut request = gossip_url
        .into_client_request()
        .map_err(|e| WsConnectError::UpgradeRejected(e.to_string()))?;

    // Copy all Algorand headers into the request
    for (name, value) in headers.iter() {
        request.headers_mut().append(name.clone(), value.clone());
    }

    // Set User-Agent header.
    set_user_agent_header(request.headers_mut());

    // Steps 5 & 6: Dial WebSocket with handshake timeout.
    //
    // When a `phonebook` is supplied, the dial itself is wrapped in
    // `rate_limited_call` (go: `limitcaller.Dialer`/`RateLimitingBoundTransport`),
    // which waits on the phonebook's per-address rate limiter before
    // attempting the connection and records the connection time on success.
    //
    // The dial passes an explicit `WebSocketConfig` bounding
    // `max_message_size`/`max_frame_size` to `MAX_MESSAGE_LENGTH` — the
    // largest legitimate per-tag limit (`Tag::max_message_size()`'s max,
    // currently 6MiB for `VoteBundle`/`TopicMsgResp`). Without this,
    // `tungstenite`'s own (much larger, tens-of-MiB) defaults apply, and a
    // peer sending an oversized message gets its full payload buffered by
    // the WS library before `framing::decode_frame`'s per-tag check ever
    // runs (issue #1102). Go's `wsPeer.go` readLoop enforces the
    // equivalent bound incrementally via `LimitedReaderSlurper`.
    let handshake_timeout = config.handshake_timeout;
    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(MAX_MESSAGE_LENGTH))
        .max_frame_size(Some(MAX_MESSAGE_LENGTH));
    let max_header_bytes = config.max_header_bytes;
    let max_message_read_duration = config
        .peer_config
        .as_ref()
        .and_then(|c| c.max_message_read_duration)
        .unwrap_or(crate::read_progress::MAX_MESSAGE_READ_DURATION);
    let dial = move || async move {
        dial(
            request,
            ws_config,
            max_header_bytes,
            max_message_read_duration,
            tokio::time::Instant::now() + handshake_timeout,
            None,
        )
        .await
    };

    let connect_result = match phonebook {
        Some(pb) => rate_limited_call(pb, addr, DEFAULT_QUEUEING_TIMEOUT, dial)
            .await
            .map_err(|e| match e {
                RateLimitError::QueueingTimeout => WsConnectError::RateLimited,
                RateLimitError::Inner(inner) => inner,
            }),
        None => dial().await,
    };

    let (ws_stream, response_headers) = connect_result?;
    let response_headers = &response_headers;

    tracing::debug!(addr = %addr, "WebSocket connection established");

    // Step 7: Validate server response headers
    let our_versions = effective_protocol_versions(&config.network_protocol_version);
    let server_info = match check_server_response_variables(
        response_headers,
        &our_versions,
        &node_random_str,
        &config.genesis_id,
    ) {
        Ok(info) => info,
        Err(e) => {
            close_early(ws_stream, "Unsupported headers").await;
            return Err(WsConnectError::Handshake(Box::new(e)));
        }
    };

    tracing::debug!(
        addr = %addr,
        version = %server_info.protocol_version,
        node_random = %server_info.node_random,
        "server response validated"
    );

    // Step 8: Extract peer features
    let peer_features_header = first_value(response_headers, "x-algorand-peer-features");
    let remote_features =
        decode_peer_features(&server_info.protocol_version, &peer_features_header);
    let peer_features = config.our_features.negotiate(remote_features);
    tracing::debug!(
        addr = %addr,
        features_raw = %peer_features_header,
        features_remote = ?remote_features,
        features_negotiated = ?peer_features,
        "negotiated peer features"
    );

    // Step 9: The server's priority challenge, answered in step 14
    let prio_challenge = first_value(response_headers, PRIORITY_CHALLENGE_HEADER).into_owned();

    // Step 10: Verify identity response (if present and we have a key)
    let network_metrics = config
        .peer_config
        .as_ref()
        .and_then(|c| c.network_metrics.as_ref());
    let (identity_key, id_verification_bytes) = if let (Some(key), Some((_, ref challenge_value))) =
        (&config.our_identity_key, &identity_data)
    {
        let identity_result = extract_and_verify_identity(response_headers, challenge_value, key);

        match identity_result {
            Ok((peer_key, verification_msg)) => {
                tracing::debug!(
                    addr = %addr,
                    peer_key = ?peer_key,
                    "identity challenge exchange succeeded"
                );
                (Some(peer_key), Some(verification_msg))
            }
            Err(ref e) if is_identity_exchange_skipped(e) => {
                // No identity challenge response from server — not an error
                tracing::debug!(
                    addr = %addr,
                    "identity exchange not performed (no response header)"
                );
                (None, None)
            }
            Err(e) => {
                if let Some(m) = network_metrics {
                    m.record_identity_error();
                }
                close_early(ws_stream, "Invalid identity response").await;
                return Err(WsConnectError::Identity(e));
            }
        }
    } else {
        tracing::debug!(
            addr = %addr,
            "identity exchange skipped (no signing key configured)"
        );
        (None, None)
    };

    let identity_verified = id_verification_bytes.is_some();

    // Step 10.5 (issue #1445): cross-connection/cross-transport duplicate
    // detection. If this connection's identity was verified and a dedup
    // hook is configured, claim it before spending any effort constructing
    // the `WsPeer` — a `false` result means a different, already-live
    // connection (possibly on the other transport leg, in `Hybrid` mode)
    // already holds this identity, so this connection is the redundant one
    // and must not be established at all. Mirrors go's
    // `identityVerificationHandler` closing the loser.
    if identity_verified {
        if let (Some(hook), Some(peer_key)) = (&config.identity_dedup_hook, identity_key) {
            if !hook.claim(addr, peer_key) {
                if let Some(m) = network_metrics {
                    m.record_identity_duplicate();
                }
                close_early(ws_stream, "Duplicate connection").await;
                return Err(WsConnectError::DuplicateIdentity);
            }
        }
    }

    // Step 11: Create and start WsPeer
    let closing = CancellationToken::new();
    let mut peer_cfg = config.peer_config.clone().unwrap_or_default();
    peer_cfg.identity_exchange = config.our_identity_key.is_some();
    // Issue #2612: the frame follower under this connection's websocket
    peer_cfg.read_progress = Some(ws_stream.get_ref().progress());
    // Issue #2705: the connection's IP is the peer's routing address (go
    // `wsPeer.ipAddr()`), whatever name it was dialed by.
    peer_cfg.socket_ip = socket_ip_of(ws_stream.get_ref().get_ref());
    if peer_cfg.request_tracker.is_none() {
        peer_cfg.request_tracker = Some(Arc::new(RequestTracker::new()));
    }
    let peer = WsPeer::with_config(
        ws_stream,
        addr.to_string(),
        server_info.protocol_version,
        peer_features,
        identity_key,
        identity_verified,
        closing,
        peer_cfg,
    );
    let handle = peer.start();

    // Step 12: Send identity verification (if exchange succeeded)
    // The identity protocol requires the NI verification message (Message 3)
    // to be sent before any gossip traffic. Go relays that enforce identity
    // flow ordering will drop the connection otherwise.
    if let Some(verification_bytes) = id_verification_bytes {
        if let Err(e) = handle.send_priority(Tag::NetIDVerification, &verification_bytes) {
            tracing::warn!(
                addr = %addr,
                error = %e,
                "could not send identity verification"
            );
        }
    }

    // Step 13: Send MsgOfInterest
    if let Some(tags) = &config.messages_of_interest {
        let tags = marshal_msg_of_interest(tags);
        if let Err(e) = handle.send_priority(Tag::MsgOfInterest, &tags) {
            tracing::warn!(
                addr = %addr,
                error = %e,
                "could not send MsgOfInterest"
            );
        }
    }

    // Step 14: Answer the priority challenge (go `tryConnect`). The answer
    // reads the ledger and signs.
    if let (false, Some(scheme)) = (prio_challenge.is_empty(), config.prio_scheme.clone()) {
        let response =
            tokio::task::spawn_blocking(move || scheme.make_prio_response(&prio_challenge))
                .await
                .unwrap_or_else(|error| {
                    tracing::warn!(addr = %addr, %error, "answering the priority challenge failed");
                    None
                });
        if let Some(response) = response {
            if let Err(e) = handle.send_priority(Tag::NetPrioResponse, &response) {
                tracing::warn!(addr = %addr, error = %e, "could not send the priority response");
            } else {
                tracing::debug!(addr = %addr, "answered the priority challenge");
            }
        }
    }

    tracing::info!(
        addr = %addr,
        version = %handle.version(),
        features = ?handle.features(),
        identity_verified = identity_verified,
        "outbound connection established"
    );

    // Step 15: Return PeerHandle
    Ok(handle)
}

// ---------------------------------------------------------------------------
// The dial
// ---------------------------------------------------------------------------

/// How long go waits for a close frame to be written
/// (`peerDisconnectionAckDuration`).
const CLOSE_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// How much of a refusal's body is read (algorand/websocket `client.go`).
const REFUSAL_BODY_BYTES: usize = 1024;

/// A dialed websocket.
type DialedStream = tokio_tungstenite::WebSocketStream<crate::ws_peer::WsTransport>;

/// Connect to `request`'s target and upgrade the connection, as go's
/// `websocket.Dialer.DialContext` (algorand/websocket `client.go`). The answer
/// is read by [`read_response_head`], from no more than `max_header_bytes`
/// bytes (`0`: any number), a refusal's body included.
///
/// `tls` is the connector of a `wss://` dial (`None`: the platform's); a test
/// gives one that trusts its self-signed server. The answer is read above the
/// TLS layer, and so are the frames that are followed (issue #2651).
async fn dial(
    request: tokio_tungstenite::tungstenite::handshake::client::Request,
    ws_config: WebSocketConfig,
    max_header_bytes: usize,
    max_message_read_duration: Duration,
    deadline: tokio::time::Instant,
    tls: Option<tokio_native_tls::TlsConnector>,
) -> Result<(DialedStream, http::HeaderMap), WsConnectError> {
    use tokio_tungstenite::tungstenite::handshake::{client::generate_request, derive_accept_key};

    let in_time = |_| WsConnectError::Timeout;
    let connect = connect_stream(request.uri(), tls);
    let mut stream = tokio::time::timeout_at(deadline, connect)
        .await
        .map_err(in_time)??;

    let (request, key) = generate_request(request).map_err(WsConnectError::Tungstenite)?;
    let limit = match max_header_bytes {
        0 => u64::MAX,
        max => max as u64,
    };
    let ask = async {
        stream.write_all(&request).await?;
        // a TLS stream may hold the request back until it is flushed
        stream.flush().await
    };
    tokio::time::timeout_at(deadline, ask)
        .await
        .map_err(in_time)??;
    let mut answer = (&mut stream).take(limit);
    let head = tokio::time::timeout_at(deadline, read_response_head(&mut answer))
        .await
        .map_err(in_time)??;

    let accepted = head.status == 101
        && equal_fold(head.headers.get("Upgrade"), "websocket")
        && equal_fold(head.headers.get("Connection"), "upgrade")
        && head.headers.get("Sec-WebSocket-Accept") == derive_accept_key(key.as_bytes());
    if !accepted {
        let (status, headers) = (head.status, head.headers.clone());
        let mut body = head.into_body(answer);
        let mut text = [0u8; REFUSAL_BODY_BYTES];
        let mut len = 0;
        while len < text.len() {
            match tokio::time::timeout_at(deadline, body.read(&mut text[len..])).await {
                Ok(Ok(n)) if n > 0 => len += n,
                _ => break,
            }
        }
        return Err(refusal(status, &headers, &text[..len]));
    }

    let headers = head.headers.to_header_map();
    let read_ahead = head.read_ahead;
    let ws_stream = tokio_tungstenite::WebSocketStream::from_partially_read(
        crate::read_progress::ProgressIo::new_after(stream, max_message_read_duration, &read_ahead),
        read_ahead,
        tokio_tungstenite::tungstenite::protocol::Role::Client,
        Some(ws_config),
    )
    .await;
    Ok((ws_stream, headers))
}

/// The TCP connection to `uri`'s host, with TLS on it for `wss://`.
async fn connect_stream(
    uri: &http::Uri,
    tls: Option<tokio_native_tls::TlsConnector>,
) -> Result<MaybeTlsStream<TcpStream>, WsConnectError> {
    let secure = uri.scheme_str() == Some("wss");
    let host = uri
        .host()
        .ok_or_else(|| WsConnectError::TcpFailure("request URL has no host".to_string()))?;
    // a URL's IPv6 literal is bracketed, `connect` takes it bare
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });

    let tcp = TcpStream::connect((host, port)).await?;
    if !secure {
        return Ok(MaybeTlsStream::Plain(tcp));
    }
    let failed = |e: native_tls::Error| WsConnectError::TlsFailure(e.to_string());
    let connector = match tls {
        Some(connector) => connector,
        None => native_tls::TlsConnector::new().map_err(failed)?.into(),
    };
    let stream = connector.connect(host, tcp).await.map_err(failed)?;
    Ok(MaybeTlsStream::NativeTls(stream))
}

/// go's `strings.EqualFold` with a word of small ASCII letters: two letters
/// outside ASCII fold to one of them.
fn equal_fold(text: &str, word: &str) -> bool {
    let fold = |c| match c {
        '\u{212a}' => 'k',
        '\u{17f}' => 's',
        c => c.to_ascii_lowercase(),
    };
    text.chars().map(fold).eq(word.chars())
}

/// End a connection whose upgrade was accepted before a peer is made of it, as
/// the `closeEarly` of go's `tryConnect`.
async fn close_early(mut ws_stream: DialedStream, reason: &'static str) {
    use tokio_tungstenite::tungstenite::protocol::{frame::coding::CloseCode, CloseFrame};

    let close = ws_stream.close(Some(CloseFrame {
        code: CloseCode::Protocol,
        reason: reason.into(),
    }));
    if let Ok(Err(error)) = tokio::time::timeout(CLOSE_WRITE_TIMEOUT, close).await {
        tracing::info!(%error, "failed to write CloseMessage to connection");
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Extract the identity challenge response header from the server's HTTP
/// response and verify it against our original challenge.
///
/// Returns the peer's public key and the serialized NI-tagged verification
/// message bytes to send back.
fn extract_and_verify_identity(
    response_headers: &http::HeaderMap,
    challenge_value: &IdentityChallengeValue,
    our_key: &SigningKey,
) -> Result<(ed25519_dalek::VerifyingKey, Vec<u8>), crate::errors::IdentityError> {
    let header_value = response_headers
        .get(HeaderName::from_static("x-algorand-identitychallenge"))
        .ok_or(crate::errors::IdentityError::HeaderMissing)?;

    if header_value.is_empty() {
        return Err(crate::errors::IdentityError::HeaderMissing);
    }

    let (peer_identity, verification_signed) =
        verify_challenge_response(header_value, challenge_value, our_key)?;

    // Build the wire bytes for the NI verification message
    // build_identity_verification already prepends the "NI" tag bytes
    let wire_bytes = build_identity_verification(&verification_signed);
    // Strip the tag prefix — the OutgoingMessage framing will re-add it
    let payload = wire_bytes[2..].to_vec();

    Ok((peer_identity.public_key, payload))
}

/// Returns `true` if the identity error indicates that the server simply
/// did not participate in the identity exchange (not a fatal error).
///
/// Only a genuinely missing or empty header is non-fatal.  Any other
/// identity error (bad signature, challenge mismatch, invalid key,
/// address not matched) means the server *attempted* the exchange but
/// the result is malformed — that must abort the connection.
fn is_identity_exchange_skipped(err: &crate::errors::IdentityError) -> bool {
    matches!(err, crate::errors::IdentityError::HeaderMissing)
}

/// What go's `tryConnect` makes of an answer that is no upgrade.
fn refusal(status: u16, headers: &Headers, body: &[u8]) -> WsConnectError {
    match status {
        412 => WsConnectError::GenesisMismatch(filter_ascii(body)),
        429 => {
            // go: `strconv.ParseUint(retryAfterHeader, 10, 32)`, which takes
            // no sign
            let after = headers.get(TOO_MANY_REQUESTS_RETRY_AFTER_HEADER);
            let after = after
                .parse::<u32>()
                .ok()
                .filter(|_| !after.starts_with('+'));
            WsConnectError::TooManyRequests {
                retry_after_secs: after.map(u64::from),
            }
        }
        508 => WsConnectError::SelfLoop,
        _ => WsConnectError::HttpStatus {
            status,
            headers: headers.go_syntax(),
            body: filter_ascii(body),
        },
    }
}

/// go's log line for a failed dial of `url`.
pub(crate) fn log_failed_dial(url: &str, error: &WsConnectError) {
    let (level, line) = failed_dial_line(url, error);
    match level {
        tracing::Level::DEBUG => tracing::debug!("{line}"),
        tracing::Level::INFO => tracing::info!("{line}"),
        _ => tracing::warn!("{line}"),
    }
}

fn failed_dial_line(url: &str, error: &WsConnectError) -> (tracing::Level, String) {
    use tracing::Level;

    let (level, what) = match error {
        WsConnectError::GenesisMismatch(body) => (
            Level::WARN,
            format!("fail - bad handshake, precondition failed : '{body}'"),
        ),
        WsConnectError::HttpStatus {
            status,
            headers,
            body,
        } => (
            Level::WARN,
            format!(
                "fail - bad handshake, Status code = {status}, Headers = {headers}, Body = {body}"
            ),
        ),
        WsConnectError::SelfLoop => (Level::INFO, "aborted due to connecting to self".into()),
        WsConnectError::TooManyRequests { .. } => (
            Level::INFO,
            "aborted due to connecting too frequently".into(),
        ),
        WsConnectError::Io(e) => (Level::WARN, format!("fail: {e}")),
        // These come after the upgrade. go adds the headers of the answer.
        WsConnectError::Handshake(e) => {
            let level = match **e {
                HandshakeError::VersionMismatch { .. } => Level::INFO,
                HandshakeError::SelfLoop => Level::DEBUG,
                _ => Level::WARN,
            };
            return (level, format!("new peer {url}: {e}"));
        }
        WsConnectError::Identity(e) => {
            let line = "supplied an invalid identity response, abandoning peering";
            return (Level::WARN, format!("peer {url} {line}: {e}"));
        }
        WsConnectError::DuplicateIdentity => {
            let line = "deduplicated before adding because the identity is already known";
            return (Level::WARN, format!("peer {url} {line}"));
        }
        e => (Level::WARN, format!("fail: {e}")),
    };
    (level, format!("ws connect({url}) {what}"))
}

/// The start of an answer for a log: the first 128 bytes with a glyph for
/// each character that is not printable ASCII (go `filterASCII`).
fn filter_ascii(body: &[u8]) -> String {
    let mut out = String::new();
    for chunk in body[..body.len().min(128)].utf8_chunks() {
        for c in chunk.valid().chars() {
            out.push(if matches!(c, ' '..='~') { c } else { '▯' });
        }
        out.extend(chunk.invalid().iter().map(|_| '▯'));
    }
    out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// The remote IP of the TCP connection under a dialed websocket (go
/// `conn.RemoteAddr()`); `None` for a TLS stream, whose socket this crate does
/// not reach (the address string is parsed instead).
fn socket_ip_of(stream: &MaybeTlsStream<TcpStream>) -> Option<std::net::IpAddr> {
    match stream {
        MaybeTlsStream::Plain(tcp) => tcp.peer_addr().ok().map(|a| a.ip()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // -----------------------------------------------------------------------
    // URL building tests
    // -----------------------------------------------------------------------

    /// go's answers over many addresses are in `tests/address_oracle_test.rs`.
    #[test]
    fn build_gossip_url_examples() {
        for (addr, want) in [
            (
                "relay.example.com:4161",
                "ws://relay.example.com:4161/v1/t/gossip",
            ),
            ("http://1.2.3.4:80/", "ws://1.2.3.4:80/v1/t/gossip"),
            ("https://a.b/base", "wss://a.b/base/v1/t/gossip"),
            ("[::1]:4161", "ws://[::1]:4161/v1/t/gossip"),
        ] {
            assert_eq!(build_gossip_url(addr, "t").unwrap(), want);
        }
        assert!(build_gossip_url("relay.example.com", "t").is_err());
    }

    // -----------------------------------------------------------------------
    // Answers to a dial (issue #2969)
    // -----------------------------------------------------------------------

    /// What go's `tryConnect` makes of the answers a server can give
    /// (`tools/dial-response-oracle`): the peer, the log line, whether the
    /// address is held back, and the close frame the server gets.
    #[tokio::test]
    async fn answers_to_a_dial_as_in_go() {
        let rows = &include_bytes!("../tests/fixtures/dial_response_go.jsonl.gz")[..];
        let mut text = String::new();
        std::io::Read::read_to_string(&mut flate2::read::GzDecoder::new(rows), &mut text).unwrap();
        let rows = text.lines().map(|l| serde_json::from_str(l).unwrap());
        let checked = futures_util::future::join_all(rows.map(check_dial)).await;
        assert!(checked.len() > 100);
        let wrong: Vec<_> = checked.iter().flatten().map(String::as_str).collect();
        assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
    }

    /// Dial a server that gives the answer of `row`; says what differs from go.
    async fn check_dial(row: serde_json::Value) -> Option<String> {
        const GENESIS: &str = "go-test-network-genesis";
        let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
        let closes = row["close"] == true;

        let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = relay.local_addr().unwrap().to_string();
        let phonebook = Phonebook::new(1, Duration::ZERO);
        let role = crate::peer_role::RELAY_ROLE;
        phonebook.replace_peer_list(std::slice::from_ref(&addr), "net", role);
        let config = ConnectConfig {
            genesis_id: GENESIS.to_string(),
            node_random: 7,
            our_identity_key: Some(SigningKey::from_bytes(&[7; 32])),
            our_address: Some("testing".to_string()),
            our_features: PeerFeatureFlags::COMPRESSED_PROPOSAL
                .union(PeerFeatureFlags::COMPRESSED_VOTE_VPACK),
            messages_of_interest: None,
            ..ConnectConfig::default()
        };

        let answer = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            text(&row["answer"]),
        )
        .unwrap();
        let head = row["head"].as_u64().unwrap_or(0) as usize;
        let serve = async {
            let (mut conn, _) = relay.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                conn.read_buf(&mut request).await.unwrap();
            }
            let request = String::from_utf8(request).unwrap();
            let mut lines = request.lines().filter_map(|l| l.split_once(": "));
            let key = lines.find(|(name, _)| name.eq_ignore_ascii_case("sec-websocket-key"));
            let accept = tokio_tungstenite::tungstenite::handshake::derive_accept_key(
                key.unwrap().1.as_bytes(),
            );
            let mut answer = replace(&answer, "{ACCEPT}", accept.as_bytes());
            answer = replace(&answer, "{RANDOM}", b"7");
            if head != 0 {
                let end = answer.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                answer = replace(&answer, "{PAD}", &vec![b'a'; head - end + "{PAD}".len()]);
            }
            conn.write_all(&answer).await.unwrap();
            // Dropped, the connection is closed.
            (accept, (!closes).then_some(conn))
        };
        let dial = try_connect_with_phonebook(&addr, &config, &phonebook);
        let dial = tokio::time::timeout(Duration::from_secs(20), dial);
        let ((accept, conn), dialed) = tokio::join!(serve, dial);
        let Ok(dialed) = dialed else {
            return Some(format!("{}: the dial hangs", row["name"]));
        };

        let mut wrong = Vec::new();
        let mut same = |what: &str, got: String, want: String| {
            if got != want {
                wrong.push(format!("{} {what}: {got}, go: {want}", row["name"]));
            }
        };
        let held_back = phonebook.get_addresses(1, role).is_empty();
        let go_held_back = row["held_back"] == true;
        same("held back", held_back.to_string(), go_held_back.to_string());
        let go_peer = &row["peer"];
        match dialed {
            Ok(mut handle) => {
                same(
                    "peer",
                    "yes".into(),
                    if go_peer.is_null() { "no" } else { "yes" }.into(),
                );
                same(
                    "version",
                    handle.version().into(),
                    text(&go_peer["version"]),
                );
                // The others only count with a table size of our own.
                let features = go_peer["features"].as_u64().unwrap_or(0) & 3;
                same(
                    "features",
                    handle.features().bits().to_string(),
                    features.to_string(),
                );
                let first = text(&go_peer["first"]);
                if !first.is_empty() {
                    let got = tokio::time::timeout(Duration::from_secs(5), handle.recv()).await;
                    let got = got.ok().flatten().map(|m| m.data).unwrap_or_default();
                    same("message", String::from_utf8_lossy(&got).into(), first);
                }
                handle.close();
            }
            Err(e) => {
                same(
                    "peer",
                    "no".into(),
                    if go_peer.is_null() { "no" } else { "yes" }.into(),
                );
                let url = build_gossip_url(&addr, GENESIS).unwrap();
                let (level, line) = failed_dial_line(&url, &e);
                let line = line.replace(&addr, "ADDR").replace(&accept, "{ACCEPT}");
                // go logs from the info level up here
                let go = text(&row["log"][0]);
                let (go_level, go_line) = go.split_once(": ").unwrap_or(("debug", ""));
                let level = match level.as_str() {
                    "WARN" => "warning".to_string(),
                    level => level.to_ascii_lowercase(),
                };
                same("level", level, go_level.to_string());
                if go_line.starts_with("ws connect(") {
                    same("log", line, go_line.to_string());
                }
                if let Some(mut conn) = conn {
                    let mut sent = Vec::new();
                    // What the dialer left unread makes this a reset.
                    let _ = conn.read_to_end(&mut sent).await;
                    same("close frame", close_frame(&sent), text(&row["closed"]));
                }
            }
        }
        (!wrong.is_empty()).then(|| wrong.join("\n"))
    }

    fn replace(text: &[u8], what: &str, with: &[u8]) -> Vec<u8> {
        match text.windows(what.len()).position(|w| w == what.as_bytes()) {
            Some(at) => [&text[..at], with, &text[at + what.len()..]].concat(),
            None => text.to_vec(),
        }
    }

    /// The code and text of a masked close frame.
    fn close_frame(sent: &[u8]) -> String {
        if sent.len() < 8 || sent[0] != 0x88 {
            return String::new();
        }
        let mask = sent[2..6].iter().cycle();
        let text: Vec<u8> = sent[6..].iter().zip(mask).map(|(b, m)| b ^ m).collect();
        let code = u16::from_be_bytes([text[0], text[1]]);
        format!("{code} {}", String::from_utf8_lossy(&text[2..]))
    }

    /// go's 45 seconds are for all of the dial: a server that says nothing, and
    /// one whose refusal has a body that never ends.
    #[tokio::test]
    async fn a_dial_ends_at_its_deadline() {
        for (answer, want) in [
            (
                "HTTP/1.1 101 Switching Protocols\r\n",
                "connection timed out",
            ),
            (
                "HTTP/1.1 412 Precondition Failed\r\nContent-Length: 50\r\n\r\nmismatch",
                "genesis mismatch (HTTP 412): mismatch",
            ),
        ] {
            let relay = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = relay.local_addr().unwrap().to_string();
            let config = ConnectConfig {
                genesis_id: "test".to_string(),
                handshake_timeout: Duration::from_millis(300),
                ..ConnectConfig::default()
            };
            let serve = async {
                let (mut conn, _) = relay.accept().await.unwrap();
                conn.write_all(answer.as_bytes()).await.unwrap();
                conn
            };
            let (_conn, dialed) = tokio::join!(serve, try_connect(&addr, &config));
            assert_eq!(dialed.err().unwrap().to_string(), want);
        }
    }

    // -----------------------------------------------------------------------
    // filter_ascii tests
    // -----------------------------------------------------------------------

    /// The table of go's `TestFilterASCII`, and what it does with bytes that are
    /// not UTF-8 or past the 128th.
    #[test]
    fn filter_ascii_as_in_go() {
        for (input, want) in [
            (&b"abc"[..], "abc"),
            ("אבג".as_bytes(), "▯▯▯"),
            (b"\x1b[31mABC\x1b[0m", "▯[31mABC▯[0m"),
            (b"ab\nc", "ab▯c"),
            (b"", ""),
            (b"a\xe2\x82 ~\x7f", "a▯▯ ~▯"),
        ] {
            assert_eq!(filter_ascii(input), want);
        }
        assert_eq!(filter_ascii(&[b'a'; 200]), "a".repeat(128));
    }

    // -----------------------------------------------------------------------
    // set_user_agent_header tests (go: TestSetUserAgentHeader)
    // -----------------------------------------------------------------------

    #[test]
    fn set_user_agent_header_adds_exactly_one_header() {
        let mut headers = http::HeaderMap::new();
        set_user_agent_header(&mut headers);
        assert_eq!(headers.len(), 1);
        assert_eq!(
            headers.get(HeaderName::from_static("user-agent")).unwrap(),
            USER_AGENT
        );
    }

    #[test]
    fn user_agent_has_app_version_and_build_ref() {
        // "algod-rust/<go-algorand parity version> (<short git ref>)" — same
        // scheme as algo-rest-client's USER_AGENT_VALUE.
        assert!(
            USER_AGENT.starts_with("algod-rust/5.1.2 ("),
            "unexpected USER_AGENT: {USER_AGENT}"
        );
        assert!(
            USER_AGENT.ends_with(')'),
            "unexpected USER_AGENT: {USER_AGENT}"
        );
        let git_ref = USER_AGENT
            .strip_prefix("algod-rust/5.1.2 (")
            .and_then(|s| s.strip_suffix(')'))
            .unwrap();
        assert!(!git_ref.is_empty(), "git ref must not be empty");
    }

    // -----------------------------------------------------------------------
    // ConnectConfig default test
    // -----------------------------------------------------------------------

    #[test]
    fn connect_config_default_timeout() {
        let config = ConnectConfig::default();
        assert_eq!(config.handshake_timeout, DEFAULT_HANDSHAKE_TIMEOUT);
        assert_eq!(config.handshake_timeout.as_secs(), 45);
    }

    #[test]
    fn connect_config_default_max_header_bytes_matches_go() {
        // Go: `wsMaxHeaderBytes = 4096` (network/wsNetwork.go).
        let config = ConnectConfig::default();
        assert_eq!(config.max_header_bytes, 4096);
        assert_eq!(config.max_header_bytes, DEFAULT_MAX_HEADER_BYTES);
    }

    /// Issue #2651: a `wss://` dial follows the websocket frames above the TLS
    /// layer, so a message that starts and stalls is seen as in flight and its
    /// read deadline passes (go `maxMessageReadDuration`); and an idle peer is
    /// not.
    #[tokio::test]
    async fn wss_dial_follows_frames_above_tls() {
        use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let server_config = crate::tls_relay::server_config_builder()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(
                    signing_key.serialize_der().into(),
                ),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut req = Vec::new();
            let mut chunk = [0u8; 1024];
            while !req.ends_with(b"\r\n\r\n") {
                let n = tls.read(&mut chunk).await.unwrap();
                assert!(n > 0, "client closed during the handshake");
                req.extend_from_slice(&chunk[..n]);
            }
            let req = String::from_utf8(req).unwrap();
            let key = req
                .lines()
                .find_map(|l| l.strip_prefix("sec-websocket-key: "))
                .or_else(|| {
                    req.lines()
                        .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
                })
                .unwrap()
                .trim()
                .to_string();
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                 Connection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                derive_accept_key(key.as_bytes())
            );
            tls.write_all(resp.as_bytes()).await.unwrap();
            // the first 12 bytes of a 256-byte binary frame, then silence
            let mut frame = vec![0x82, 126, 0x01, 0x00];
            frame.extend_from_slice(&[b'X'; 8]);
            tls.write_all(&frame).await.unwrap();
            tls.flush().await.unwrap();
            // keep the connection open until the client is done
            let mut sink = [0u8; 64];
            while tls.read(&mut sink).await.map(|n| n > 0).unwrap_or(false) {}
        });

        let connector = tokio_native_tls::TlsConnector::from(
            native_tls::TlsConnector::builder()
                .danger_accept_invalid_certs(true)
                .danger_accept_invalid_hostnames(true)
                .build()
                .unwrap(),
        );
        let request = format!("wss://localhost:{}/v1/test-v1.0/gossip", addr.port())
            .into_client_request()
            .unwrap();
        // the connection to `localhost` may resolve to ::1: dial the address
        let request = {
            let (mut parts, ()) = request.into_parts();
            parts.uri = format!("wss://127.0.0.1:{}/v1/test-v1.0/gossip", addr.port())
                .parse()
                .unwrap();
            tokio_tungstenite::tungstenite::handshake::client::Request::from_parts(parts, ())
        };
        let max = Duration::from_millis(600);
        let (ws, _) = tokio::time::timeout(
            Duration::from_secs(10),
            dial(
                request,
                WebSocketConfig::default(),
                4096,
                max,
                tokio::time::Instant::now() + DEFAULT_HANDSHAKE_TIMEOUT,
                Some(connector),
            ),
        )
        .await
        .expect("wss dial timed out")
        .expect("wss dial");
        let mut progress = ws.get_ref().progress();
        // the read loop: it consumes the first frame header and then waits for
        // the rest of the message, which never comes
        let (_sink, mut stream) = futures_util::StreamExt::split(ws);
        let reader = tokio::spawn(async move { futures_util::StreamExt::next(&mut stream).await });
        // the frame the server wrote arrives after the handshake: the message
        // is in flight, and its deadline passes
        let t0 = tokio::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(10), progress.deadline_passed())
            .await
            .expect("the stalled message's read deadline must pass over wss");
        assert!(t0.elapsed() >= max, "not before the read duration");
        reader.abort();
        server.abort();
    }

    // -----------------------------------------------------------------------
    // Identity exchange skip detection
    // -----------------------------------------------------------------------

    #[test]
    fn identity_exchange_skipped_on_header_missing() {
        assert!(is_identity_exchange_skipped(
            &crate::errors::IdentityError::HeaderMissing
        ));
    }

    #[test]
    fn identity_exchange_not_skipped_on_challenge_mismatch() {
        // ChallengeMismatch means the server sent a response but the echoed
        // challenge did not match — this is a malformed response, not a skip.
        assert!(!is_identity_exchange_skipped(
            &crate::errors::IdentityError::ChallengeMismatch
        ));
    }

    #[test]
    fn identity_exchange_not_skipped_on_address_not_matched() {
        // AddressNotMatched means the server responded but addresses don't
        // line up — this should abort the connection.
        assert!(!is_identity_exchange_skipped(
            &crate::errors::IdentityError::AddressNotMatched
        ));
    }

    #[test]
    fn identity_exchange_not_skipped_on_bad_signature() {
        assert!(!is_identity_exchange_skipped(
            &crate::errors::IdentityError::BadSignature
        ));
    }

    #[test]
    fn identity_exchange_not_skipped_on_invalid_public_key() {
        assert!(!is_identity_exchange_skipped(
            &crate::errors::IdentityError::InvalidPublicKey("bad key".into())
        ));
    }
}
