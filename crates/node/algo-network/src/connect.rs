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

use ed25519_dalek::SigningKey;
use http::header::HeaderName;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::MaybeTlsStream;
use tokio_util::sync::CancellationToken;

use crate::errors::WsConnectError;
use crate::handshake::{
    check_server_response_variables, effective_protocol_versions, gossip_path, set_headers,
    OutgoingHeaderParams, TOO_MANY_REQUESTS_RETRY_AFTER_HEADER,
};
use crate::identity::{
    attach_challenge_header, build_identity_verification, generate_challenge,
    verify_challenge_response, IdentityChallengeValue, IdentityDedupHook,
};
use crate::limitcaller::{rate_limited_call, RateLimitError, DEFAULT_QUEUEING_TIMEOUT};
use crate::message::OutgoingMessage;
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
    /// (status line + headers, up to and including the `\r\n\r\n`
    /// terminator) — Go's `wsMaxHeaderBytes`/`websocket.Dialer.MaxHeaderSize`
    /// (`network/wsNetwork.go`). `0` disables the check. Defaults to
    /// [`DEFAULT_MAX_HEADER_BYTES`] (4096, matching Go).
    ///
    /// Only enforced for plain (`ws://`) connections. Neither
    /// `tokio-tungstenite` nor `tungstenite` expose a way to bound just the
    /// handshake-response-reading phase of their own dial helpers without
    /// changing the resulting stream's type, so this cap is enforced by a
    /// small reimplementation of the wire exchange directly against the raw
    /// `TcpStream` (see `dial_with_header_cap`). A `wss://` response's
    /// header bytes are TLS ciphertext at the TCP layer, and capping those
    /// would require driving the TLS handshake through that same manual
    /// path too — out of scope here — so `wss://` connections fall back to
    /// the previous (uncapped beyond `tungstenite`'s own internal 64 KiB
    /// `AttackCheck`) behavior.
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

/// Build the full WebSocket gossip URL for a given address and genesis ID.
///
/// Returns a URL like `ws://relay.example.com:4161/v1/mainnet-v1.0/gossip`.
///
/// If the address already contains a scheme (`ws://` or `wss://`), it is used
/// as-is. Otherwise, `ws://` is prepended.
pub fn build_gossip_url(addr: &str, genesis_id: &str) -> String {
    let base = if addr.contains("://") {
        addr.to_string()
    } else {
        format!("ws://{}", addr)
    };

    let path = gossip_path(genesis_id);
    // Ensure no double slashes between base and path
    if base.ends_with('/') {
        format!("{}{}", base, &path[1..])
    } else {
        format!("{}{}", base, path)
    }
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
    let gossip_url = build_gossip_url(addr, &config.genesis_id);
    tracing::debug!(url = %gossip_url, "connecting to peer");

    // Step 2: Generate identity challenge (only if we have a signing key)
    // Strip the URL scheme from the address before using it for the identity
    // challenge — the peer advertises itself as "host:port" without a scheme.
    let their_addr = strip_scheme(addr).to_lowercase();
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
        genesis_id: &config.genesis_id,
        node_random: &node_random_str,
        location: if config.location.is_empty() {
            None
        } else {
            Some(config.location.as_str())
        },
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
        request.headers_mut().insert(name.clone(), value.clone());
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
    // Written as an explicit match (rather than `.map_err().and_then()`)
    // because clippy's `result_large_err` lint fires on a closure whose
    // `Result::Err` is `WsConnectError` (it carries a `tokio_tungstenite`
    // error variant) when constructed via combinators inside the closure
    // body; an explicit match avoids that false-positive-shaped closure
    // signature without boxing the error type just for this call site.
    let max_header_bytes = config.max_header_bytes;
    let max_message_read_duration = config
        .peer_config
        .as_ref()
        .and_then(|c| c.max_message_read_duration)
        .unwrap_or(crate::read_progress::MAX_MESSAGE_READ_DURATION);
    let dial = move || async move {
        match tokio::time::timeout(
            handshake_timeout,
            dial_with_header_cap(
                request,
                ws_config,
                max_header_bytes,
                max_message_read_duration,
            ),
        )
        .await
        {
            Ok(Ok(pair)) => Ok(pair),
            Ok(Err(e)) => Err(e),
            Err(_elapsed) => Err(WsConnectError::Timeout),
        }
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

    let (ws_stream, response) = match connect_result {
        Ok((stream, resp)) => (stream, resp),
        Err(WsConnectError::Timeout) => {
            tracing::warn!(addr = %addr, "connection timed out");
            return Err(WsConnectError::Timeout);
        }
        Err(e) => return Err(e),
    };

    tracing::debug!(
        addr = %addr,
        status = %response.status(),
        "WebSocket connection established"
    );

    // Step 7: Validate server response headers
    let response_headers = response.headers();
    let our_versions = effective_protocol_versions(&config.network_protocol_version);
    let server_info = check_server_response_variables(
        response_headers,
        &our_versions,
        &node_random_str,
        &config.genesis_id,
    )
    .map_err(|e| WsConnectError::Handshake(Box::new(e)))?;

    tracing::debug!(
        addr = %addr,
        version = %server_info.protocol_version,
        node_random = %server_info.node_random,
        "server response validated"
    );

    // Step 8: Extract peer features
    let peer_features_header = response_headers
        .get(HeaderName::from_static("x-algorand-peer-features"))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let remote_features = decode_peer_features(&server_info.protocol_version, peer_features_header);
    let peer_features = config.our_features.negotiate(remote_features);
    tracing::debug!(
        addr = %addr,
        features_raw = %peer_features_header,
        features_remote = ?remote_features,
        features_negotiated = ?peer_features,
        "negotiated peer features"
    );

    // Step 9: The server's priority challenge, answered in step 14
    let prio_challenge = response_headers
        .get(HeaderName::from_static(PRIORITY_CHALLENGE_HEADER))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();

    // Step 10: Verify identity response (if present and we have a key)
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
                tracing::warn!(
                    addr = %addr,
                    error = %e,
                    "identity verification failed, abandoning peering"
                );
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
                tracing::info!(
                    addr = %addr,
                    peer_key = ?peer_key,
                    "duplicate identity detected on outbound connection; abandoning \
                     (already connected to this peer via another connection)"
                );
                return Err(WsConnectError::DuplicateIdentity);
            }
        }
    }

    // Step 11: Create and start WsPeer
    let closing = CancellationToken::new();
    let mut peer_cfg = config.peer_config.clone().unwrap_or_default();
    // Issue #2612: the frame follower under this connection's websocket
    peer_cfg.read_progress = ws_stream.get_ref().progress();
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
        let ni_msg = OutgoingMessage::new(Tag::NetIDVerification, verification_bytes);
        if let Err(e) = handle.send_priority(ni_msg) {
            tracing::warn!(
                addr = %addr,
                error = %e,
                "could not send identity verification"
            );
        }
    }

    // Step 13: Send MsgOfInterest
    if let Some(tags) = &config.messages_of_interest {
        let mi_msg = OutgoingMessage::new(Tag::MsgOfInterest, marshal_msg_of_interest(tags));
        if let Err(e) = handle.send_priority(mi_msg) {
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
            let msg = OutgoingMessage::new(Tag::NetPrioResponse, response);
            if let Err(e) = handle.send_priority(msg) {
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
// Header-size-capped dial
// ---------------------------------------------------------------------------

/// Dial `request`'s target, applying [`ConnectConfig::max_header_bytes`] to
/// the HTTP upgrade response when the connection is plain (`ws://`).
///
/// This is the Rust equivalent of Go's outbound dial going through a
/// `websocket.Dialer` configured with `MaxHeaderSize: wn.wsMaxHeaderBytes`
/// (`network/wsNetwork.go`'s `tryConnect`). Neither `tokio-tungstenite` nor
/// `tungstenite` expose an equivalent knob (their handshake reader is capped
/// only by a hardcoded, much larger 64 KiB `AttackCheck`), and there is no
/// way to layer a byte-counting wrapper around just the handshake phase of
/// their own dial helpers: the returned stream type would no longer be the
/// bare `MaybeTlsStream<TcpStream>` that [`crate::ws_peer::WsPeer`] is built
/// against, and `tokio`'s `TcpStream` offers no supported way to peel such a
/// wrapper back off afterward.
///
/// So for the plain (`ws://`) case, this reimplements the handshake's wire
/// exchange directly against the raw `TcpStream` — using tungstenite's own
/// public building blocks ([`generate_request`], [`derive_accept_key`],
/// [`Response::try_parse`]) rather than reimplementing HTTP/WebSocket
/// framing — so the size cap can be enforced while accumulating the
/// response, and the same untouched `TcpStream` still ends up wrapped in a
/// plain `WebSocketStream<MaybeTlsStream<TcpStream>>` via
/// [`tokio_tungstenite::WebSocketStream::from_partially_read`] once the
/// header is known to fit.
///
/// Only plain (`ws://`) connections are covered: a `wss://` response's
/// header bytes are TLS ciphertext at the TCP layer, and correctly capping
/// them would require driving the TLS handshake through this same manual
/// path too — out of scope here (see [`ConnectConfig::max_header_bytes`]'s
/// doc comment) — so `wss://` falls back to the previous (uncapped beyond
/// `tungstenite`'s own internal 64 KiB bound) behavior.
///
/// [`generate_request`]: tokio_tungstenite::tungstenite::handshake::client::generate_request
/// [`derive_accept_key`]: tokio_tungstenite::tungstenite::handshake::derive_accept_key
/// [`Response::try_parse`]: tokio_tungstenite::tungstenite::handshake::machine::TryParse::try_parse
async fn dial_with_header_cap(
    request: tokio_tungstenite::tungstenite::handshake::client::Request,
    ws_config: WebSocketConfig,
    max_header_bytes: usize,
    max_message_read_duration: Duration,
) -> Result<
    (
        tokio_tungstenite::WebSocketStream<crate::ws_peer::WsTransport>,
        tokio_tungstenite::tungstenite::handshake::client::Response,
    ),
    WsConnectError,
> {
    dial_with_connector(
        request,
        ws_config,
        max_header_bytes,
        max_message_read_duration,
        None,
    )
    .await
}

/// [`dial_with_header_cap`] with the TLS connector of a `wss://` dial given
/// (`None`: the platform default, as tokio-tungstenite uses); a test gives one
/// that trusts its self-signed server.
///
/// A `wss://` dial does its TLS handshake here, and the handshake response is
/// read through the TLS stream like a `ws://` one, so the header cap covers it
/// and the frame follower sits above the TLS layer (issue #2651).
async fn dial_with_connector(
    request: tokio_tungstenite::tungstenite::handshake::client::Request,
    ws_config: WebSocketConfig,
    max_header_bytes: usize,
    max_message_read_duration: Duration,
    tls: Option<tokio_native_tls::TlsConnector>,
) -> Result<
    (
        tokio_tungstenite::WebSocketStream<crate::ws_peer::WsTransport>,
        tokio_tungstenite::tungstenite::handshake::client::Response,
    ),
    WsConnectError,
> {
    use tokio_tungstenite::tungstenite::{error::TlsError, Error as TungError};

    let scheme = request.uri().scheme_str().unwrap_or("ws").to_string();
    let host = request
        .uri()
        .host()
        .ok_or_else(|| WsConnectError::TcpFailure("request URL has no host".to_string()))?
        .to_string();
    let port = request
        .uri()
        .port_u16()
        .unwrap_or(if scheme == "wss" { 443 } else { 80 });
    // a URL's IPv6 literal is bracketed, `connect` takes it bare
    let bare_host = host.trim_start_matches('[').trim_end_matches(']');

    let tcp = TcpStream::connect((bare_host, port)).await.map_err(|e| {
        // the capped dial has always reported a connect failure as `Io`
        if max_header_bytes > 0 {
            WsConnectError::Io(e)
        } else {
            map_tungstenite_error(TungError::Io(e))
        }
    })?;
    let mut stream = if scheme == "wss" {
        let connector = match tls {
            Some(c) => c,
            None => tokio_native_tls::TlsConnector::from(native_tls::TlsConnector::new().map_err(
                |e| map_tungstenite_error(TungError::Tls(TlsError::Native(Box::new(e)))),
            )?),
        };
        let tls_stream = connector
            .connect(bare_host, tcp)
            .await
            .map_err(|e| map_tungstenite_error(TungError::Tls(TlsError::Native(Box::new(e)))))?;
        MaybeTlsStream::NativeTls(tls_stream)
    } else {
        MaybeTlsStream::Plain(tcp)
    };

    if max_header_bytes == 0 {
        // No header cap (a test setting): tungstenite reads its own handshake
        // through the stream, so the bytes it may read ahead of the frames are
        // not available to the follower and the connection is not followed.
        return tokio_tungstenite::client_async_with_config(
            request,
            crate::read_progress::ProgressIo::untracked(stream),
            Some(ws_config),
        )
        .await
        .map_err(map_tungstenite_error);
    }

    // `generate_request` validates the mandatory WS headers are present
    // (`into_client_request()` already set them — see `build_gossip_url`'s
    // caller in `try_connect_inner`) and serializes every remaining header
    // (including this crate's own X-Algorand-* ones) unchanged.
    let (raw_request, key) =
        tokio_tungstenite::tungstenite::handshake::client::generate_request(request)
            .map_err(WsConnectError::Tungstenite)?;
    let accept_key = tokio_tungstenite::tungstenite::handshake::derive_accept_key(key.as_bytes());

    tokio::io::AsyncWriteExt::write_all(&mut stream, &raw_request)
        .await
        .map_err(WsConnectError::Io)?;
    // a TLS stream may hold the request back until it is flushed
    tokio::io::AsyncWriteExt::flush(&mut stream)
        .await
        .map_err(WsConnectError::Io)?;

    let (response, leftover) = read_capped_response(&mut stream, max_header_bytes).await?;
    verify_handshake_response(&response, &accept_key)?;

    let ws_stream = tokio_tungstenite::WebSocketStream::from_partially_read(
        crate::read_progress::ProgressIo::new_after(stream, max_message_read_duration, &leftover),
        leftover,
        tokio_tungstenite::tungstenite::protocol::Role::Client,
        Some(ws_config),
    )
    .await;

    Ok((ws_stream, response))
}

/// Read from `tcp` until a complete HTTP response head has been parsed,
/// enforcing `max_header_bytes` as a hard cap on how many bytes may arrive
/// before that happens — the actual behavior being ported from go's
/// `wsMaxHeaderBytes`/`websocket.Dialer.MaxHeaderSize`
/// (`network/wsNetwork.go`), which bounds the `bufio.Reader` used to parse
/// the HTTP response during `tryConnect`'s dial.
///
/// Returns the parsed response and any bytes already read past the header
/// terminator (the start of the WebSocket frame stream, when the peer's
/// first TCP segment happens to carry both) — the `part` argument
/// [`tokio_tungstenite::WebSocketStream::from_partially_read`] needs so
/// those bytes aren't lost.
async fn read_capped_response<S: tokio::io::AsyncRead + Unpin>(
    tcp: &mut S,
    max_header_bytes: usize,
) -> Result<
    (
        tokio_tungstenite::tungstenite::handshake::client::Response,
        Vec<u8>,
    ),
    WsConnectError,
> {
    use tokio_tungstenite::tungstenite::handshake::client::Response;
    use tokio_tungstenite::tungstenite::handshake::machine::TryParse;

    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    loop {
        let n = tokio::io::AsyncReadExt::read(tcp, &mut chunk)
            .await
            .map_err(WsConnectError::Io)?;
        if n == 0 {
            return Err(WsConnectError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "peer closed the connection during the WebSocket handshake",
            )));
        }
        buf.extend_from_slice(&chunk[..n]);

        match Response::try_parse(&buf) {
            Ok(Some((consumed, response))) => {
                // `consumed` is exactly the header bytes (status line +
                // headers + terminator) tungstenite parsed off the front of
                // `buf` — checked here (rather than only in the `Ok(None)`
                // branch below) because a fast peer can deliver the entire
                // response in the very first `read()`, skipping the
                // incremental "still incomplete" path entirely. `buf.len()`
                // itself isn't the right thing to cap at this point: it may
                // already include leftover bytes read past the terminator
                // (the start of the first WS frame), which aren't header
                // bytes and shouldn't count against the cap.
                if consumed > max_header_bytes {
                    return Err(WsConnectError::HeaderTooLarge {
                        max: max_header_bytes,
                    });
                }
                let leftover = buf.split_off(consumed);
                return Ok((response, leftover));
            }
            Ok(None) => {
                if buf.len() > max_header_bytes {
                    return Err(WsConnectError::HeaderTooLarge {
                        max: max_header_bytes,
                    });
                }
            }
            Err(e) => return Err(WsConnectError::Tungstenite(e)),
        }
    }
}

/// Validate a raw-parsed handshake response the way
/// `tungstenite::handshake::client::VerifyData::verify_response` would
/// (that type is private to the `tungstenite` crate, so this reimplements
/// just the checks relevant here: RFC 6455 section 4.1's status/`Upgrade`/
/// `Connection`/`Sec-WebSocket-Accept` requirements). A non-101 status is
/// mapped through [`map_tungstenite_error`] so 412/429/508 responses are
/// still translated to [`WsConnectError::GenesisMismatch`]/
/// [`WsConnectError::TooManyRequests`]/[`WsConnectError::SelfLoop`] exactly
/// as they are on the `wss://`/uncapped path.
// `WsConnectError`'s `Tungstenite` variant carries a full tungstenite
// `Error`, which trips clippy's `result_large_err` — same false-positive
// shape as `try_connect_inner`'s `dial` closure (see its comment); this
// return type isn't performance-sensitive enough to warrant boxing the
// error just for this call site.
#[allow(clippy::result_large_err)]
fn verify_handshake_response(
    response: &tokio_tungstenite::tungstenite::handshake::client::Response,
    expected_accept_key: &str,
) -> Result<(), WsConnectError> {
    if response.status() != http::StatusCode::SWITCHING_PROTOCOLS {
        return Err(map_tungstenite_error(
            tokio_tungstenite::tungstenite::Error::Http(Box::new(response.clone())),
        ));
    }

    let headers = response.headers();
    let upgrade_ok = headers
        .get("Upgrade")
        .and_then(|h| h.to_str().ok())
        .is_some_and(|h| h.eq_ignore_ascii_case("websocket"));
    let connection_ok = headers
        .get("Connection")
        .and_then(|h| h.to_str().ok())
        .is_some_and(|h| h.eq_ignore_ascii_case("Upgrade"));
    let accept_ok = headers
        .get("Sec-WebSocket-Accept")
        .and_then(|h| h.to_str().ok())
        == Some(expected_accept_key);

    if !upgrade_ok || !connection_ok || !accept_ok {
        return Err(WsConnectError::UpgradeRejected(
            "response missing or mismatching Upgrade/Connection/Sec-WebSocket-Accept headers"
                .to_string(),
        ));
    }
    Ok(())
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
        .and_then(|v| v.to_str().ok())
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

/// Map a tungstenite error to our `WsConnectError`, handling HTTP status
/// codes from failed WebSocket upgrades.
fn map_tungstenite_error(err: tokio_tungstenite::tungstenite::Error) -> WsConnectError {
    use tokio_tungstenite::tungstenite::Error as TungError;

    match err {
        TungError::Http(response) => {
            let status = response.status().as_u16();
            let body = response
                .body()
                .as_ref()
                .map(|b| {
                    let s = String::from_utf8_lossy(b);
                    filter_ascii(&s, 128)
                })
                .unwrap_or_default();

            match status {
                412 => WsConnectError::GenesisMismatch,
                429 => {
                    let retry_after = response
                        .headers()
                        .get(TOO_MANY_REQUESTS_RETRY_AFTER_HEADER)
                        .and_then(|v| v.to_str().ok())
                        // go: `strconv.ParseUint(retryAfterHeader, 10, 32)`,
                        // which takes no sign
                        .filter(|s| !s.starts_with('+'))
                        .and_then(|s| s.parse::<u32>().ok())
                        .map(u64::from);
                    WsConnectError::TooManyRequests {
                        retry_after_secs: retry_after,
                    }
                }
                508 => WsConnectError::SelfLoop,
                _ => WsConnectError::HttpStatus { status, body },
            }
        }
        other => WsConnectError::Tungstenite(other),
    }
}

/// Strip a URL scheme prefix (`ws://`, `wss://`, `http://`, `https://`)
/// from an address string, returning just the `host:port` portion.
///
/// If no recognised scheme is present the input is returned unchanged.
/// This is used to normalise addresses before identity challenge signing,
/// because the peer advertises itself as `host:port` without a scheme.
fn strip_scheme(addr: &str) -> &str {
    for prefix in &["wss://", "ws://", "https://", "http://"] {
        if let Some(rest) = addr.strip_prefix(prefix) {
            return rest;
        }
    }
    addr
}

/// Filter a string to contain only printable ASCII characters, truncating
/// to `max_len`. Mirrors Go's `filterASCII` in `wsNetwork.go`.
fn filter_ascii(s: &str, max_len: usize) -> String {
    s.chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(max_len)
        .collect()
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // -----------------------------------------------------------------------
    // URL building tests
    // -----------------------------------------------------------------------

    #[test]
    fn build_gossip_url_basic() {
        let url = build_gossip_url("relay.example.com:4161", "testnet-v1.0");
        assert_eq!(url, "ws://relay.example.com:4161/v1/testnet-v1.0/gossip");
    }

    #[test]
    fn build_gossip_url_mainnet() {
        let url = build_gossip_url("1.2.3.4:4161", "mainnet-v1.0");
        assert_eq!(url, "ws://1.2.3.4:4161/v1/mainnet-v1.0/gossip");
    }

    #[test]
    fn build_gossip_url_with_scheme() {
        let url = build_gossip_url("ws://relay.example.com:4161", "testnet-v1.0");
        assert_eq!(url, "ws://relay.example.com:4161/v1/testnet-v1.0/gossip");
    }

    #[test]
    fn build_gossip_url_wss_scheme() {
        let url = build_gossip_url("wss://relay.example.com:4161", "testnet-v1.0");
        assert_eq!(url, "wss://relay.example.com:4161/v1/testnet-v1.0/gossip");
    }

    #[test]
    fn build_gossip_url_trailing_slash() {
        let url = build_gossip_url("relay.example.com:4161/", "testnet-v1.0");
        assert_eq!(url, "ws://relay.example.com:4161/v1/testnet-v1.0/gossip");
    }

    #[test]
    fn build_gossip_url_empty_genesis() {
        let url = build_gossip_url("relay.example.com:4161", "");
        assert_eq!(url, "ws://relay.example.com:4161/v1//gossip");
    }

    #[test]
    fn build_gossip_url_ipv6() {
        let url = build_gossip_url("[::1]:4161", "betanet-v1.0");
        assert_eq!(url, "ws://[::1]:4161/v1/betanet-v1.0/gossip");
    }

    // -----------------------------------------------------------------------
    // Error mapping tests
    // -----------------------------------------------------------------------

    #[test]
    fn map_http_412_to_genesis_mismatch() {
        use tokio_tungstenite::tungstenite::Error as TungError;

        let response = http::Response::builder()
            .status(412)
            .body(Some(b"genesis mismatch".to_vec()))
            .unwrap();
        let err = map_tungstenite_error(TungError::Http(Box::new(response)));
        assert!(matches!(err, WsConnectError::GenesisMismatch));
    }

    #[test]
    fn map_http_429_with_retry_after() {
        use tokio_tungstenite::tungstenite::Error as TungError;

        let response = http::Response::builder()
            .status(429)
            .header("Retry-After", "60")
            .body(Some(b"too many requests".to_vec()))
            .unwrap();
        let err = map_tungstenite_error(TungError::Http(Box::new(response)));
        match err {
            WsConnectError::TooManyRequests { retry_after_secs } => {
                assert_eq!(retry_after_secs, Some(60));
            }
            other => panic!("expected TooManyRequests, got: {other:?}"),
        }
    }

    #[test]
    fn map_http_429_without_retry_after() {
        use tokio_tungstenite::tungstenite::Error as TungError;

        let response = http::Response::builder()
            .status(429)
            .body(Some(b"too many requests".to_vec()))
            .unwrap();
        let err = map_tungstenite_error(TungError::Http(Box::new(response)));
        match err {
            WsConnectError::TooManyRequests { retry_after_secs } => {
                assert_eq!(retry_after_secs, None);
            }
            other => panic!("expected TooManyRequests, got: {other:?}"),
        }
    }

    #[test]
    fn map_http_508_to_self_loop() {
        use tokio_tungstenite::tungstenite::Error as TungError;

        let response = http::Response::builder()
            .status(508)
            .body(Some(b"loop detected".to_vec()))
            .unwrap();
        let err = map_tungstenite_error(TungError::Http(Box::new(response)));
        assert!(matches!(err, WsConnectError::SelfLoop));
    }

    #[test]
    fn map_http_500_to_http_status() {
        use tokio_tungstenite::tungstenite::Error as TungError;

        let response = http::Response::builder()
            .status(500)
            .body(Some(b"internal error".to_vec()))
            .unwrap();
        let err = map_tungstenite_error(TungError::Http(Box::new(response)));
        match err {
            WsConnectError::HttpStatus { status, body } => {
                assert_eq!(status, 500);
                assert!(body.contains("internal error"));
            }
            other => panic!("expected HttpStatus, got: {other:?}"),
        }
    }

    #[test]
    fn map_http_empty_body() {
        use tokio_tungstenite::tungstenite::Error as TungError;

        let response = http::Response::builder()
            .status(403)
            .body(None::<Vec<u8>>)
            .unwrap();
        let err = map_tungstenite_error(TungError::Http(Box::new(response)));
        match err {
            WsConnectError::HttpStatus { status, body } => {
                assert_eq!(status, 403);
                assert!(body.is_empty());
            }
            other => panic!("expected HttpStatus, got: {other:?}"),
        }
    }

    // -----------------------------------------------------------------------
    // filter_ascii tests
    // -----------------------------------------------------------------------

    #[test]
    fn filter_ascii_basic() {
        assert_eq!(filter_ascii("hello world", 128), "hello world");
    }

    #[test]
    fn filter_ascii_strips_non_printable() {
        assert_eq!(filter_ascii("hello\x00world\x01!", 128), "helloworld!");
    }

    #[test]
    fn filter_ascii_truncates() {
        let long = "a".repeat(200);
        let filtered = filter_ascii(&long, 128);
        assert_eq!(filtered.len(), 128);
    }

    #[test]
    fn filter_ascii_empty() {
        assert_eq!(filter_ascii("", 128), "");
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
    // strip_scheme tests
    // -----------------------------------------------------------------------

    #[test]
    fn strip_scheme_ws() {
        assert_eq!(
            strip_scheme("ws://relay.example.com:4161"),
            "relay.example.com:4161"
        );
    }

    #[test]
    fn strip_scheme_wss() {
        assert_eq!(
            strip_scheme("wss://relay.example.com:4161"),
            "relay.example.com:4161"
        );
    }

    #[test]
    fn strip_scheme_no_scheme() {
        assert_eq!(
            strip_scheme("relay.example.com:4161"),
            "relay.example.com:4161"
        );
    }

    #[test]
    fn strip_scheme_http() {
        assert_eq!(
            strip_scheme("http://relay.example.com"),
            "relay.example.com"
        );
    }

    #[test]
    fn strip_scheme_https() {
        assert_eq!(
            strip_scheme("https://relay.example.com"),
            "relay.example.com"
        );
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

    // -----------------------------------------------------------------------
    // read_capped_response tests (ported from go's `TestMaxHeaderSize`,
    // network/wsNetwork_test.go:4077 — adapted to exercise the raw-response
    // reader `dial_with_header_cap` uses directly, rather than an inner
    // `websocket.Dialer`'s own config knob, since neither
    // `tokio-tungstenite` nor `tungstenite` expose one)
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn read_capped_response_passes_when_response_fits_under_default_cap() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut server, _) = listener.accept().await.unwrap();
            server
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
                .await
                .unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let result = read_capped_response(&mut client, DEFAULT_MAX_HEADER_BYTES).await;
        match result {
            Ok((response, leftover)) => {
                assert_eq!(response.status(), http::StatusCode::SWITCHING_PROTOCOLS);
                assert!(leftover.is_empty());
            }
            Err(e) => panic!("expected cap check to pass: {e}"),
        }
    }

    #[tokio::test]
    async fn read_capped_response_fails_when_response_exceeds_a_small_cap() {
        // Mirrors go's `netA.wsMaxHeaderBytes = 128` case: a normal
        // handshake response is well over 128 bytes and has no header
        // terminator within that budget.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut server, _) = listener.accept().await.unwrap();
            let mut body = String::from("HTTP/1.1 101 Switching Protocols\r\n");
            for i in 0..20 {
                body.push_str(&format!("X-Padding-{i}: 0123456789abcdef\r\n"));
            }
            body.push_str("\r\n");
            server.write_all(body.as_bytes()).await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let result = read_capped_response(&mut client, 128).await;
        match result {
            Err(WsConnectError::HeaderTooLarge { max }) => assert_eq!(max, 128),
            other => panic!("expected HeaderTooLarge, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn read_capped_response_preserves_bytes_read_past_the_terminator() {
        // A single TCP segment commonly carries the handshake response
        // *and* the start of the first WS frame together; those extra
        // bytes must come back as `leftover`, not be silently dropped,
        // since `dial_with_header_cap` feeds them to
        // `WebSocketStream::from_partially_read` as the frame decoder's
        // initial buffer.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let (mut server, _) = listener.accept().await.unwrap();
            let mut body =
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n".to_vec();
            body.extend_from_slice(b"EXTRA-FRAME-BYTES");
            server.write_all(&body).await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let (_, leftover) = read_capped_response(&mut client, DEFAULT_MAX_HEADER_BYTES)
            .await
            .unwrap();
        assert_eq!(leftover, b"EXTRA-FRAME-BYTES");
    }

    /// Go: `TestTryConnectEarlyWrite` (`network/wsNetwork_test.go:4125`) —
    /// the exact off-by-one boundary go's test pins down: it computes the
    /// real handshake response's precise byte count (`minValidHeaderSize`),
    /// then asserts a cap one byte under that size rejects the connection
    /// while a cap of exactly that size accepts it and a subsequent message
    /// still flows. `read_capped_response`'s cap check
    /// (`consumed > max_header_bytes`) is exercised here against a
    /// byte-for-byte known response so the boundary is provable exactly,
    /// rather than only against a cap known to be "small" or "large" as the
    /// other tests in this group do — closing what the
    /// `TestTryConnectEarlyWrite` parity row was `partial` on.
    #[tokio::test]
    async fn read_capped_response_boundary_matches_go_off_by_one() {
        let response_head = b"HTTP/1.1 101 Switching Protocols\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Accept: dGhlIHNhbXBsZSBub25jZQ==\r\n\
\r\n"
            .to_vec();
        let exact_size = response_head.len();
        let trailing = b"POST-HANDSHAKE-MESSAGE-BYTES".to_vec();

        // One byte under the exact response size: must fail with
        // `HeaderTooLarge` reporting the configured cap, mirroring go's
        // `netA.wsMaxHeaderBytes = minValidHeaderSize - 1` case.
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let head = response_head.clone();
            let tail = trailing.clone();
            tokio::spawn(async move {
                let (mut server, _) = listener.accept().await.unwrap();
                let mut body = head;
                body.extend_from_slice(&tail);
                server.write_all(&body).await.unwrap();
            });

            let mut client = TcpStream::connect(addr).await.unwrap();
            let result = read_capped_response(&mut client, exact_size - 1).await;
            match result {
                Err(WsConnectError::HeaderTooLarge { max }) => assert_eq!(max, exact_size - 1),
                other => panic!(
                    "expected HeaderTooLarge at cap {} (one byte under the real response size), got: {other:?}",
                    exact_size - 1
                ),
            }
        }

        // Exactly the response size: must succeed, and the bytes that
        // immediately follow the header terminator (standing in for the
        // next real message, go's post-connect message-of-interest-count
        // assertion) must come back intact as `leftover`, proving the
        // connection is fully usable at the exact threshold rather than
        // merely "not rejected".
        {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let head = response_head.clone();
            let tail = trailing.clone();
            tokio::spawn(async move {
                let (mut server, _) = listener.accept().await.unwrap();
                let mut body = head;
                body.extend_from_slice(&tail);
                server.write_all(&body).await.unwrap();
            });

            let mut client = TcpStream::connect(addr).await.unwrap();
            let (response, leftover) = read_capped_response(&mut client, exact_size)
                .await
                .unwrap_or_else(|e| {
                    panic!("expected cap check to pass at exact size {exact_size}: {e}")
                });
            assert_eq!(response.status(), http::StatusCode::SWITCHING_PROTOCOLS);
            assert_eq!(
                leftover, trailing,
                "post-header bytes must flow through unmolested at the exact-size boundary"
            );
        }
    }

    /// A non-upgrade response, padded well past any small header cap. Used
    /// to distinguish "the size cap rejected this" (`HeaderTooLarge`) from
    /// "tungstenite rejected the handshake for an unrelated reason" (e.g.
    /// non-101 status) without needing to compute a valid
    /// `Sec-WebSocket-Accept` (which would need a `sha1` dependency this
    /// crate doesn't otherwise carry) for a genuinely successful handshake.
    fn oversized_non_upgrade_response() -> String {
        let mut resp = String::from("HTTP/1.1 400 Bad Request\r\n");
        for i in 0..20 {
            resp.push_str(&format!("X-Padding-{i}: 0123456789abcdef\r\n"));
        }
        resp.push_str("\r\n");
        resp
    }

    #[tokio::test]
    async fn header_size_cap_disabled_when_zero_lets_oversized_headers_through() {
        // Mirrors go's `netA.wsMaxHeaderBytes = 0` case: setting the cap to
        // 0 disables the check entirely, so a response whose headers would
        // otherwise blow a small budget must reach tungstenite's own
        // handshake parsing unmolested — driven through
        // `dial_with_header_cap` end-to-end (not just
        // `enforce_header_size_cap` in isolation) so the `max_header_bytes
        // == 0` short-circuit in `dial_with_header_cap` itself is what's
        // under test. The response is deliberately not a valid upgrade (a
        // real one needs a `Sec-WebSocket-Accept` this test has no way to
        // compute without a new dependency), so the dial still fails — the
        // assertion is that it fails for a *different* reason than
        // `HeaderTooLarge`, proving the cap itself was bypassed.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut server, _) = listener.accept().await.unwrap();
            let mut req_buf = [0u8; 4096];
            let _ = server.read(&mut req_buf).await.unwrap();
            server
                .write_all(oversized_non_upgrade_response().as_bytes())
                .await
                .unwrap();
        });

        let request = format!("ws://{addr}/v1/test-v1.0/gossip")
            .into_client_request()
            .unwrap();
        let ws_config = WebSocketConfig::default();
        let result = dial_with_header_cap(
            request,
            ws_config,
            0,
            crate::read_progress::MAX_MESSAGE_READ_DURATION,
        )
        .await;
        assert!(
            !matches!(result, Err(WsConnectError::HeaderTooLarge { .. })),
            "max_header_bytes = 0 must disable the size cap, got: {result:?}"
        );
        assert!(
            result.is_err(),
            "a non-upgrade 400 response should still fail the handshake for another reason"
        );
        server.await.unwrap();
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
        let server_config = tokio_rustls::rustls::ServerConfig::builder()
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
            dial_with_connector(
                request,
                WebSocketConfig::default(),
                4096,
                max,
                Some(connector),
            ),
        )
        .await
        .expect("wss dial timed out")
        .expect("wss dial");
        let mut progress = ws.get_ref().progress().expect("a wss dial is followed");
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
