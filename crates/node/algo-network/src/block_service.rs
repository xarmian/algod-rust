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

//! Block service — HTTP and WebSocket block serving with memory cap enforcement.
//!
//! Implements the server-side block service that responds to block requests
//! from peers, mirroring Go's `rpcs/blockService.go`.
//!
//! ## HTTP endpoint
//!
//! `GET /v{version}/{genesis_id}/block/{round}` where `round` is base-36
//! encoded.  Returns the block+cert as msgpack (`application/x-algorand-block-v1`).
//!
//! ## WebSocket handler
//!
//! A [`BlockRequestHandler`] queues the incoming `UniEnsBlockReq` messages, one
//! turn per host, and answers them one at a time: it parses the request topics
//! (roundKey + requestDataType), looks up the block via the ledger trait, and
//! sends a `TopicMsgResp` containing blockData + certData.
//!
//! ## Memory cap
//!
//! Both HTTP and WS responses count, from the ledger read until they are sent
//! or dropped, against a memory cap each (go `BlockServiceMemCap`). A request
//! that comes while more than that is in use gets 503 (HTTP) or an error topic
//! (WS). One host may have a fifth of the cap in HTTP responses.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use algo_types::go_url::{is_multiaddr, parse_host_or_url};
use async_trait::async_trait;
use axum::body::Body;
use axum::extract::{ConnectInfo, Path, State};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::Router;
use http::{Extensions, Method, StatusCode};
use http_body::Body as HttpBody;

use crate::agreement_network::message_source;
use crate::block_fetcher::decode_round_from_uvarint;
use crate::fair_queue::FairQueue;
use crate::forwarding_policy::ForwardingPolicy;
use crate::handler::MessageHandler;
use crate::message::{IncomingMessage, OutgoingMessage};
use crate::request_response::hash_topics;
use crate::topics::{
    Topic, Topics, BLOCK_AND_CERT_VALUE, BLOCK_DATA_KEY, CERT_DATA_KEY, ERROR_KEY,
    LATEST_ROUND_KEY, REQUEST_DATA_TYPE_KEY, ROUND_KEY,
};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// HTTP Content-Type for encoded block responses.
///
/// Matches Go's `BlockResponseContentType`.
pub const BLOCK_RESPONSE_CONTENT_TYPE: &str = "application/x-algorand-block-v1";

/// Cache-Control header when the block is available (immutable, 1 year).
const BLOCK_RESPONSE_HAS_BLOCK_CACHE_CONTROL: &str = "public, max-age=31536000, immutable";

/// Cache-Control header when the block is not available (revalidate after 1s).
const BLOCK_RESPONSE_MISSING_BLOCK_CACHE_CONTROL: &str = "public, max-age=1, must-revalidate";

/// Retry-After header value in seconds.
const BLOCK_RESPONSE_RETRY_AFTER: &str = "1";

/// Header returned when the requested block is not yet available.
/// Matches Go's `BlockResponseLatestRoundHeader`.
const BLOCK_RESPONSE_LATEST_ROUND_HEADER: &str = "X-Latest-Round";

/// Default block service memory cap: 500,000,000 bytes, matching go's
/// `BlockServiceMemCap` literal `"500000000"` exactly (issue #748 fixed a
/// prior divergence: this used to be `500 * 1024 * 1024` = 524,288,000, a
/// binary-MiB approximation rather than go's literal decimal byte count).
pub const DEFAULT_BLOCK_SERVICE_MEM_CAP: u64 = 500_000_000;

/// How many hosts' HTTP block responses fit in the memory cap (go
/// `httpHostMemoryShare`).
const HTTP_HOST_MEMORY_SHARE: u64 = 5;

/// go `blockServerCatchupRequestBufferSize`.
const CATCHUP_REQUEST_BUFFER_SIZE: u64 = 10;

// WS error messages matching Go constants.
const NO_ROUND_NUMBER_ERR_MSG: &str = "can't find the round number";
const NO_DATA_TYPE_ERR_MSG: &str = "can't find the data-type";
const ROUND_NUMBER_PARSE_ERR_MSG: &str = "unable to parse round number";
const BLOCK_NOT_AVAILABLE_ERR_MSG: &str = "requested block is not available";
const DATATYPE_UNSUPPORTED_ERR_MSG: &str = "requested data type is unsupported";
const MEMORY_AT_CAPACITY_ERR_MSG: &str = "block service memory over capacity";

// ---------------------------------------------------------------------------
// Fallback (redirect-to-archival-peer) endpoints
// ---------------------------------------------------------------------------
//
// Mirrors go's `rpcs/blockService.go` "Fast Catchup Backend"
// (`BlockServiceCustomFallbackEndpoints`, `fallbackEndpoints`,
// `redirectRequest`/`getNextCustomFallbackEndpoint`): when this node can't
// satisfy a block request itself (round not on disk yet, or over the
// in-flight memory cap), it 307-redirects the requester to the next
// configured fallback endpoint in round-robin order rather than answering
// 404/503 directly — issue #955.
//
// Each endpoint is an address as go's `ParseHostOrURL` reads it, kept as the
// URL it stands for, or a multiaddr. go redirects a request that comes to a
// multiaddr entry to the same path without a host; so does this.

/// Round-robin list of configured fallback (redirect target) endpoints.
struct FallbackEndpoints {
    endpoints: Vec<String>,
    next: AtomicUsize,
}

impl FallbackEndpoints {
    fn empty() -> Self {
        Self {
            endpoints: Vec::new(),
            next: AtomicUsize::new(0),
        }
    }

    /// Reads go's `BlockServiceCustomFallbackEndpoints` config string, a comma
    /// separated list (go `makeFallbackEndpoints`).
    fn parse(custom_fallback_endpoints: &str) -> Self {
        let mut fallback = Self::empty();
        if custom_fallback_endpoints.is_empty() {
            return fallback;
        }
        for endpoint in custom_fallback_endpoints.split(',') {
            if is_multiaddr(endpoint) {
                fallback.endpoints.push(endpoint.to_string());
                continue;
            }
            match parse_host_or_url(endpoint) {
                Ok(url) => fallback.endpoints.push(url.to_string()),
                Err(error) => {
                    tracing::warn!(endpoint, %error, "makeFallbackEndpoints: error parsing");
                }
            }
        }
        fallback
    }

    /// Returns the next endpoint in round-robin order, or `None` if no
    /// (valid) fallback endpoints are configured.
    fn next_endpoint(&self) -> Option<&str> {
        if self.endpoints.is_empty() {
            return None;
        }
        let idx = self.next.fetch_add(1, Ordering::Relaxed) % self.endpoints.len();
        Some(&self.endpoints[idx])
    }

    /// Where a request for `round` is redirected, at the next endpoint (go
    /// `redirectRequest`), or `None` without a usable one.
    fn redirect_location(&self, genesis_id: &str, round: u64) -> Option<String> {
        let endpoint = self.next_endpoint()?;
        let path = crate::block_fetcher::format_round_base36(round);
        let path = format!("/v1/{{genesisID}}/block/{path}");
        if is_multiaddr(endpoint) {
            return Some(path.replace("{genesisID}", genesis_id));
        }
        match parse_host_or_url(endpoint) {
            Ok(mut url) => {
                url.join_path(&path, genesis_id);
                Some(url.to_string())
            }
            Err(error) => {
                tracing::debug!(%error, "redirectRequest");
                None
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Error type
// ---------------------------------------------------------------------------

/// Errors returned by the block service.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BlockServiceError {
    /// The requested round is not available in the ledger.
    #[error("block not available for round {round}")]
    BlockNotAvailable {
        /// The round that was requested.
        round: u64,
        /// The latest round known to the ledger (if available).
        latest_round: Option<u64>,
    },

    /// Memory cap has been reached — too many concurrent requests.
    #[error("block service memory over capacity: {used} / {capacity}")]
    MemoryAtCapacity {
        /// Currently tracked bytes.
        used: u64,
        /// Configured cap.
        capacity: u64,
    },

    /// The request could not be parsed (bad round, missing fields, etc.).
    #[error("bad request: {0}")]
    BadRequest(String),

    /// Internal ledger error.
    #[error("internal error: {0}")]
    Internal(String),
}

// ---------------------------------------------------------------------------
// LedgerForBlockService trait
// ---------------------------------------------------------------------------

/// Trait for accessing block data from the ledger.
///
/// Defined in `algo-network` (not `algo-ledger`) so that callers provide
/// their own implementation.  Mirrors Go's `rpcs.LedgerForBlockService`.
pub trait LedgerForBlockService: Send + Sync + 'static {
    /// Returns the encoded block+certificate bytes for the given round.
    ///
    /// Returns separate raw msgpack blobs for the block and the certificate.
    /// On success the two byte vectors can be combined into an
    /// `EncodedBlockCert` msgpack payload for HTTP, or sent as separate
    /// topics for WS.
    fn encoded_block_cert(&self, round: u64) -> Result<(Vec<u8>, Vec<u8>), BlockServiceError>;

    /// Returns the latest available round.
    fn latest_round(&self) -> u64;
}

// ---------------------------------------------------------------------------
// BlockService
// ---------------------------------------------------------------------------

/// Block service providing HTTP and WebSocket block serving with memory cap.
///
/// Mirrors Go's `rpcs.BlockService`.
pub struct BlockService {
    /// The ledger implementation for fetching blocks.
    ledger: Arc<dyn LedgerForBlockService>,
    /// Genesis ID of this network (e.g. "mainnet-v1.0").
    genesis_id: String,
    /// The HTTP responses being written.
    http_memory: Arc<Mutex<HttpMemory>>,
    /// Total bytes of the WS responses being sent.
    ws_mem_used: Arc<AtomicU64>,
    /// go `memoryCap`: requests are refused while more bytes are in use.
    mem_cap: u64,
    /// go `hostMemoryCap`: the same for the HTTP responses to one host.
    host_mem_cap: u64,
    counters: Arc<BlockServiceCounters>,
    /// Configured redirect-to-archival-peer fallback endpoints (go's
    /// `BlockServiceCustomFallbackEndpoints`/"Fast Catchup Backend",
    /// issue #955). Empty by default — matches go's `""` default, under
    /// which `redirectRequest` always returns `false` and the service
    /// falls back to plain 404/503 responses.
    fallback: Arc<FallbackEndpoints>,
}

impl BlockService {
    /// Create a new block service.
    ///
    /// - `ledger` — implementation of [`LedgerForBlockService`]
    /// - `genesis_id` — genesis identifier for path validation
    /// - `mem_cap` — bytes in flight above which requests are refused
    pub fn new(ledger: Arc<dyn LedgerForBlockService>, genesis_id: String, mem_cap: u64) -> Self {
        Self {
            ledger,
            genesis_id,
            http_memory: Arc::default(),
            ws_mem_used: Arc::new(AtomicU64::new(0)),
            mem_cap,
            host_mem_cap: mem_cap / HTTP_HOST_MEMORY_SHARE,
            counters: Arc::default(),
            fallback: Arc::new(FallbackEndpoints::empty()),
        }
    }

    /// Let one host use the whole memory cap if requests arrive through a proxy
    /// (`UseXForwardedForAddressField`), and so all come from its address.
    pub fn with_proxy_field(mut self, use_x_forwarded_for_address_field: &str) -> Self {
        if !use_x_forwarded_for_address_field.is_empty() {
            self.host_mem_cap = self.mem_cap;
        }
        self
    }

    /// The requests and responses that this service dropped.
    pub fn counters(&self) -> Arc<BlockServiceCounters> {
        Arc::clone(&self.counters)
    }

    /// Configure redirect-to-archival-peer fallback endpoints from go's
    /// `BlockServiceCustomFallbackEndpoints` config string (a comma-delimited
    /// list of `host:port`/URL endpoints). When the HTTP block endpoint
    /// can't satisfy a request itself (block not available, or over the
    /// memory cap), it 307-redirects to the next endpoint in round-robin
    /// order instead of responding 404/503 directly — mirrors go's
    /// `redirectRequest`/`getNextCustomFallbackEndpoint`.
    ///
    /// A builder method (rather than an extra `new` parameter) so the many
    /// existing call sites that don't need redirect behavior are unaffected.
    pub fn with_custom_fallback_endpoints(mut self, custom_fallback_endpoints: &str) -> Self {
        self.fallback = Arc::new(FallbackEndpoints::parse(custom_fallback_endpoints));
        self
    }

    /// Build an [`axum::Router`] for the HTTP block endpoint.
    ///
    /// Registers `GET /v1/{genesis_id}/block/{round}` where `round` is
    /// base-36 encoded (go's `BlockServiceBlockPath`: only version 1).
    pub fn http_router(&self) -> Router {
        let state = BlockServiceState {
            ledger: Arc::clone(&self.ledger),
            genesis_id: self.genesis_id.clone(),
            memory: Arc::clone(&self.http_memory),
            mem_cap: self.mem_cap,
            host_mem_cap: self.host_mem_cap,
            counters: Arc::clone(&self.counters),
            fallback: Arc::clone(&self.fallback),
        };

        Router::new()
            .route("/v1/{genesis_id}/block/{round}", any(serve_block))
            .with_state(state)
    }

    /// Answer a WebSocket block request (`UniEnsBlockReq`), and count the memory
    /// of the response until it is sent or dropped (go `handleCatchupReq`).
    async fn answer(&self, msg: &IncomingMessage) {
        let Some(sender) = &msg.respond_to else {
            tracing::debug!(sender = %msg.sender, "block request without a peer to answer");
            return;
        };
        let (topics, size) = self.ws_response(&msg.data);
        let on_release = (size > 0).then(|| {
            self.ws_mem_used.fetch_add(size, Ordering::Relaxed);
            let used = Arc::clone(&self.ws_mem_used);
            Arc::new(move || {
                used.fetch_sub(size, Ordering::Relaxed);
            }) as Arc<dyn Fn() + Send + Sync>
        });
        let sent = sender
            .respond_with_release(hash_topics(&msg.data), topics, on_release)
            .await;
        if let Err(error) = sent {
            self.counters
                .ws_responses_dropped
                .fetch_add(1, Ordering::Relaxed);
            tracing::debug!(sender = %msg.sender, %error, "failed to answer a block request");
        }
    }

    /// The response to a block request, and the size of the block and cert in
    /// it.
    fn ws_response(&self, request_data: &[u8]) -> (Topics, u64) {
        let error = |text: &str| Topics::from_vec(vec![Topic::new(ERROR_KEY, text.as_bytes())]);
        let used = self.ws_mem_used.load(Ordering::Relaxed);
        if used > self.mem_cap {
            tracing::info!(
                used,
                capacity = self.mem_cap,
                "{MEMORY_AT_CAPACITY_ERR_MSG}"
            );
            self.counters
                .ws_requests_dropped
                .fetch_add(1, Ordering::Relaxed);
            return (error(MEMORY_AT_CAPACITY_ERR_MSG), 0);
        }
        let topics = match Topics::unmarshal(request_data) {
            Ok(t) => t,
            Err(e) => return (error(&e.to_string()), 0),
        };
        let Some(round_bytes) = topics.get_value(ROUND_KEY) else {
            return (error(NO_ROUND_NUMBER_ERR_MSG), 0);
        };
        let Some(request_type) = topics.get_value(REQUEST_DATA_TYPE_KEY) else {
            return (error(NO_DATA_TYPE_ERR_MSG), 0);
        };
        let Some(round) = decode_round_from_uvarint(round_bytes) else {
            return (error(ROUND_NUMBER_PARSE_ERR_MSG), 0);
        };

        // A round above the ledger's latest is not in the ledger: answer from
        // the in-memory latest round, no database read (go: `ledgercore.
        // ErrNoEntry` -> `BlockNotAvailable` with the `latest` topic).
        let latest = self.ledger.latest_round();
        let found = if round > latest {
            Err(BlockServiceError::BlockNotAvailable {
                round,
                latest_round: Some(latest),
            })
        } else {
            self.ledger.encoded_block_cert(round)
        };
        match found {
            Ok(_) if request_type != BLOCK_AND_CERT_VALUE.as_bytes() => {
                (error(DATATYPE_UNSUPPORTED_ERR_MSG), 0)
            }
            Ok((block_data, cert_data)) => {
                let cert_data = go_encoded_cert(cert_data);
                let size = (block_data.len() + cert_data.len()) as u64;
                (
                    Topics::from_vec(vec![
                        Topic::new(BLOCK_DATA_KEY, block_data),
                        Topic::new(CERT_DATA_KEY, cert_data),
                    ]),
                    size,
                )
            }
            Err(e) => {
                let mut resp = error(BLOCK_NOT_AVAILABLE_ERR_MSG);
                if let BlockServiceError::BlockNotAvailable {
                    latest_round: Some(latest),
                    ..
                } = e
                {
                    let latest = latest.to_be_bytes().to_vec();
                    resp.0.push(Topic::new(LATEST_ROUND_KEY, latest));
                }
                (resp, 0)
            }
        }
    }
}

/// The requests and responses that a [`BlockService`] dropped.
#[derive(Debug, Default)]
pub struct BlockServiceCounters {
    ws_requests_dropped: AtomicU64,
    http_requests_dropped: AtomicU64,
    ws_requests_queue_dropped: AtomicU64,
    ws_responses_dropped: AtomicU64,
}

impl BlockServiceCounters {
    /// The Prometheus text of the counters, under go's names.
    #[must_use]
    pub fn to_prometheus_text(&self) -> String {
        [
            (
                "ws_reqs_dropped",
                "websocket block requests dropped due to memory capacity",
                &self.ws_requests_dropped,
            ),
            (
                "http_reqs_dropped",
                "http block requests dropped due to memory capacity",
                &self.http_requests_dropped,
            ),
            (
                "ws_reqs_queue_dropped",
                "websocket block requests dropped because the request queue was full",
                &self.ws_requests_queue_dropped,
            ),
            (
                "ws_resps_dropped",
                "websocket block responses dropped because the peer's send queue was full",
                &self.ws_responses_dropped,
            ),
        ]
        .iter()
        .map(|(name, help, count)| {
            let name = format!("algod_rpcs_{name}");
            let count = count.load(Ordering::Relaxed);
            format!("# HELP {name} Number of {help}\n# TYPE {name} counter\n{name} {count}\n")
        })
        .collect()
    }
}

/// Queues the `UniEnsBlockReq` messages of all networks of a node, and answers
/// them one at a time, taking the hosts in turn (go `catchupReqs` and
/// `listenForCatchupReq`). If the queue is full, the host with the most requests
/// waiting loses its oldest.
pub struct BlockRequestHandler {
    requests: Arc<FairQueue<IncomingMessage>>,
    counters: Arc<BlockServiceCounters>,
}

impl BlockRequestHandler {
    fn new(service: &BlockService, catchup_parallel_blocks: u64) -> Self {
        let capacity = catchup_parallel_blocks.saturating_mul(CATCHUP_REQUEST_BUFFER_SIZE);
        Self {
            requests: Arc::new(FairQueue::new(capacity as usize)),
            counters: service.counters(),
        }
    }

    /// Answer the requests, on a thread that ends when the handler is dropped.
    /// Must be called within a tokio runtime.
    pub fn start(service: Arc<BlockService>, catchup_parallel_blocks: u64) -> Arc<Self> {
        let handler = Self::new(&service, catchup_parallel_blocks);
        let requests = Arc::clone(&handler.requests);
        let runtime = tokio::runtime::Handle::current();
        std::thread::Builder::new()
            .name("block-requests".into())
            .spawn(move || {
                while let Some(request) = requests.next() {
                    if requests.is_closed() {
                        return;
                    }
                    runtime.block_on(service.answer(&request));
                }
            })
            .expect("spawn the block request thread");
        Arc::new(handler)
    }
}

impl Drop for BlockRequestHandler {
    fn drop(&mut self) {
        self.requests.close();
    }
}

#[async_trait]
impl MessageHandler for BlockRequestHandler {
    async fn handle(&self, msg: IncomingMessage) -> OutgoingMessage {
        let tag = msg.tag;
        if self.requests.offer(&message_source(&msg), msg) {
            self.counters
                .ws_requests_queue_dropped
                .fetch_add(1, Ordering::Relaxed);
        }
        OutgoingMessage {
            action: ForwardingPolicy::Ignore,
            tag,
            payload: Vec::new(),
            topics: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Axum handler state
// ---------------------------------------------------------------------------

/// Shared state for the axum block-service handler.
#[derive(Clone)]
struct BlockServiceState {
    ledger: Arc<dyn LedgerForBlockService>,
    genesis_id: String,
    memory: Arc<Mutex<HttpMemory>>,
    mem_cap: u64,
    host_mem_cap: u64,
    counters: Arc<BlockServiceCounters>,
    fallback: Arc<FallbackEndpoints>,
}

impl BlockServiceState {
    /// The encoded block and cert of `round`, charged to `host` (go
    /// `rawBlockBytes`).
    fn raw_block_bytes(
        &self,
        round: u64,
        host: String,
    ) -> Result<(Vec<u8>, MemoryGuard), BlockServiceError> {
        let mut memory = self.memory.lock().expect("block memory lock poisoned");
        let host_used = memory.by_host.get(&host).copied().unwrap_or(0);
        for (used, capacity) in [(memory.used, self.mem_cap), (host_used, self.host_mem_cap)] {
            if used > capacity {
                return Err(BlockServiceError::MemoryAtCapacity { used, capacity });
            }
        }
        let latest = self.ledger.latest_round();
        if round > latest {
            return Err(BlockServiceError::BlockNotAvailable {
                round,
                latest_round: Some(latest),
            });
        }
        let (block_data, cert_data) = self.ledger.encoded_block_cert(round)?;
        let encoded = encode_pre_encoded_block_cert(&block_data, &go_encoded_cert(cert_data));
        let bytes = encoded.len() as u64;
        memory.used += bytes;
        memory.by_host.insert(host.clone(), host_used + bytes);
        drop(memory);
        let guard = MemoryGuard {
            memory: Arc::clone(&self.memory),
            host,
            bytes,
        };
        Ok((encoded, guard))
    }
}

// ---------------------------------------------------------------------------
// Memory of the HTTP responses
// ---------------------------------------------------------------------------

/// The bytes of the HTTP responses being written.
#[derive(Debug, Default)]
struct HttpMemory {
    /// go `memoryUsed`.
    used: u64,
    /// go `memoryUsedByHost`: `used`, split by [`http_request_host`].
    by_host: HashMap<String, u64>,
}

/// Releases the memory of one HTTP response when dropped.
#[derive(Debug)]
struct MemoryGuard {
    memory: Arc<Mutex<HttpMemory>>,
    host: String,
    bytes: u64,
}

impl Drop for MemoryGuard {
    fn drop(&mut self) {
        let mut memory = self.memory.lock().expect("block memory lock poisoned");
        memory.used -= self.bytes;
        if let Some(used) = memory.by_host.get_mut(&self.host) {
            *used -= self.bytes;
            if *used == 0 {
                memory.by_host.remove(&self.host);
            }
        }
    }
}

/// go's `http.Request.RemoteAddr` for a request that did not come over a TCP
/// connection: the peer ID, for a P2P stream. Put in the request extensions by
/// the transport.
#[derive(Debug, Clone)]
pub struct RemoteAddr(pub String);

/// The host that a request counts for: the client's IPv4 address or the /64
/// prefix of its IPv6 address, or its peer ID (go `httpRequestHost`).
pub(crate) fn http_request_host(extensions: &Extensions) -> String {
    if let Some(ConnectInfo(addr)) = extensions.get::<ConnectInfo<SocketAddr>>() {
        return match addr.ip().to_canonical() {
            IpAddr::V4(ip) => ip.to_string(),
            IpAddr::V6(ip) => Ipv6Addr::from(u128::from(ip) & (!0 << 64)).to_string(),
        };
    }
    extensions
        .get::<RemoteAddr>()
        .map(|addr| addr.0.clone())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// MemoryTrackingBody — wraps an axum Body with a MemoryGuard
// ---------------------------------------------------------------------------

/// A response body wrapper that holds a [`MemoryGuard`], releasing the
/// tracked memory only when the body is fully consumed or dropped.
///
/// This ensures the memory cap accurately tracks in-flight bytes until the
/// response body has been sent to the client.
struct MemoryTrackingBody {
    inner: Body,
    _guard: MemoryGuard,
}

impl HttpBody for MemoryTrackingBody {
    type Data = bytes::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        // SAFETY: we only project to `inner` which is Unpin (Body is Unpin).
        let this = unsafe { self.get_unchecked_mut() };
        Pin::new(&mut this.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

// ---------------------------------------------------------------------------
// Base-36 parsing
// ---------------------------------------------------------------------------

/// Parse a base-36 encoded round number, matching Go's
/// `strconv.ParseUint(s, 36, 64)`.
///
/// `pub(crate)` so [`crate::catchpoint_service`] (go's `LedgerService` uses
/// the same base-36 round encoding as `BlockService`) can reuse it rather
/// than duplicating the parser.
pub(crate) fn parse_round_base36(s: &str) -> Option<u64> {
    // from_str_radix allows a sign, go does not
    if s.starts_with('+') {
        return None;
    }
    u64::from_str_radix(s, 36).ok()
}

// ---------------------------------------------------------------------------
// HTTP handler
// ---------------------------------------------------------------------------

/// Axum handler for `/v1/{genesis_id}/block/{round}`, any method as in go.
async fn serve_block(
    method: Method,
    State(state): State<BlockServiceState>,
    Path((genesis_id, round_str)): Path<(String, String)>,
    extensions: Extensions,
) -> Response {
    // Validate genesis ID
    if genesis_id != state.genesis_id {
        return StatusCode::BAD_REQUEST.into_response();
    }

    // Parse round from base-36
    let round = match parse_round_base36(&round_str) {
        Some(r) => r,
        None => return StatusCode::BAD_REQUEST.into_response(),
    };

    let redirect = || state.fallback.redirect_location(&state.genesis_id, round);
    match state.raw_block_bytes(round, http_request_host(&extensions)) {
        Ok((encoded, guard)) => {
            let data_len = encoded.len();
            let body = MemoryTrackingBody {
                inner: Body::from(encoded),
                _guard: guard,
            };
            Response::builder()
                .status(StatusCode::OK)
                .header("Content-Type", BLOCK_RESPONSE_CONTENT_TYPE)
                .header("Content-Length", data_len.to_string())
                .header("Cache-Control", BLOCK_RESPONSE_HAS_BLOCK_CACHE_CONTROL)
                .body(body)
                .unwrap()
                .into_response()
        }
        // 404 and not 503: go's catchup then tries another peer at once.
        Err(BlockServiceError::BlockNotAvailable { latest_round, .. }) => {
            if let Some(location) = redirect() {
                return redirect_response(&method, &location);
            }
            let mut builder = Response::builder()
                .status(StatusCode::NOT_FOUND)
                .header("Cache-Control", BLOCK_RESPONSE_MISSING_BLOCK_CACHE_CONTROL);
            if let Some(latest) = latest_round {
                builder = builder.header(BLOCK_RESPONSE_LATEST_ROUND_HEADER, latest.to_string());
            }
            builder.body(Body::empty()).unwrap().into_response()
        }
        Err(error @ BlockServiceError::MemoryAtCapacity { .. }) => {
            state
                .counters
                .http_requests_dropped
                .fetch_add(1, Ordering::Relaxed);
            if let Some(location) = redirect() {
                return redirect_response(&method, &location);
            }
            tracing::debug!(%error, "block request refused");
            Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .header("Retry-After", BLOCK_RESPONSE_RETRY_AFTER)
                .body(Body::empty())
                .unwrap()
                .into_response()
        }
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// go's `http.Redirect` with `StatusTemporaryRedirect`.
fn redirect_response(method: &Method, location: &str) -> Response {
    // the header is ASCII: go escapes the other bytes, in lower case
    let mut header = String::with_capacity(location.len());
    for b in location.bytes() {
        if b.is_ascii() {
            header.push(char::from(b));
        } else {
            header.push_str(&format!("%{b:x}"));
        }
    }
    let mut response = Response::builder()
        .status(StatusCode::TEMPORARY_REDIRECT)
        .header("Location", header);
    if method == Method::GET || method == Method::HEAD {
        response = response.header("Content-Type", "text/html; charset=utf-8");
    }
    let body = if method == Method::GET {
        let href = location
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&#34;")
            .replace('\'', "&#39;");
        Body::from(format!("<a href=\"{href}\">Temporary Redirect</a>.\n\n"))
    } else {
        Body::empty()
    };
    response
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// go's encoding of `agreement.Certificate{}`: every field is `omitempty`, so
/// it is the empty map.
const EMPTY_CERT: &[u8] = &[0x80];

/// The cert as go serves it. go stores the genesis block with
/// `agreement.Certificate{}` (`ledger/store/blockdb/blockdb.go` `blockInit`),
/// so `EncodedBlockCert` never returns an empty cert. A ledger without a
/// stored cert for the round (algod-rust's genesis block) gets that empty
/// certificate; an empty value would not be msgpack (#2749).
fn go_encoded_cert(cert: Vec<u8>) -> Vec<u8> {
    if cert.is_empty() {
        EMPTY_CERT.to_vec()
    } else {
        cert
    }
}

/// Encode raw block and cert bytes into the PreEncodedBlockCert msgpack format.
///
/// Produces: `{"block": <raw_block>, "cert": <raw_cert>}` encoded as msgpack
/// with named fields, where the values are embedded as raw msgpack.
fn encode_pre_encoded_block_cert(block: &[u8], cert: &[u8]) -> Vec<u8> {
    // We build the msgpack by hand to embed raw bytes as-is (like Go's codec.Raw).
    // Format: fixmap(2) + "block" + raw_block + "cert" + raw_cert
    let mut buf = Vec::with_capacity(2 + 5 + block.len() + 4 + cert.len() + 16);

    // fixmap with 2 entries
    buf.push(0x82);

    // Key "block" (fixstr, length 5)
    buf.push(0xa5);
    buf.extend_from_slice(b"block");
    // Value: raw block bytes (already msgpack-encoded)
    buf.extend_from_slice(block);

    // Key "cert" (fixstr, length 4)
    buf.push(0xa4);
    buf.extend_from_slice(b"cert");
    // Value: raw cert bytes (already msgpack-encoded)
    buf.extend_from_slice(cert);

    buf
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_fetcher::{format_round_base36, make_block_request_topics};
    use crate::errors::PeerError;
    use crate::tag::Tag;
    use axum::body::Body;
    use http::Request;
    use std::sync::Mutex;
    use tower::ServiceExt; // for `oneshot`

    // -----------------------------------------------------------------------
    // Mock ledger
    // -----------------------------------------------------------------------

    /// Block data: (raw block bytes, raw cert bytes).
    type BlockEntry = (Vec<u8>, Vec<u8>);

    /// A simple mock ledger for testing.
    struct MockLedger {
        /// Blocks indexed by round.
        blocks: Mutex<std::collections::HashMap<u64, BlockEntry>>,
        /// Latest round.
        latest: Mutex<u64>,
    }

    impl MockLedger {
        fn new() -> Self {
            Self {
                blocks: Mutex::new(std::collections::HashMap::new()),
                latest: Mutex::new(0),
            }
        }

        fn add_block(&self, round: u64, block: Vec<u8>, cert: Vec<u8>) {
            self.blocks.lock().unwrap().insert(round, (block, cert));
            let mut latest = self.latest.lock().unwrap();
            if round > *latest {
                *latest = round;
            }
        }
    }

    impl LedgerForBlockService for MockLedger {
        fn encoded_block_cert(&self, round: u64) -> Result<(Vec<u8>, Vec<u8>), BlockServiceError> {
            let blocks = self.blocks.lock().unwrap();
            match blocks.get(&round) {
                Some((b, c)) => Ok((b.clone(), c.clone())),
                None => {
                    let latest = *self.latest.lock().unwrap();
                    Err(BlockServiceError::BlockNotAvailable {
                        round,
                        latest_round: Some(latest),
                    })
                }
            }
        }

        fn latest_round(&self) -> u64 {
            *self.latest.lock().unwrap()
        }
    }

    // -----------------------------------------------------------------------
    // Base-36 parsing tests
    // -----------------------------------------------------------------------

    #[test]
    fn parse_base36_zero() {
        assert_eq!(parse_round_base36("0"), Some(0));
    }

    #[test]
    fn parse_base36_single_digit() {
        assert_eq!(parse_round_base36("1"), Some(1));
        assert_eq!(parse_round_base36("9"), Some(9));
        assert_eq!(parse_round_base36("a"), Some(10));
        assert_eq!(parse_round_base36("z"), Some(35));
    }

    #[test]
    fn parse_base36_multi_digit() {
        assert_eq!(parse_round_base36("10"), Some(36));
        assert_eq!(parse_round_base36("rs"), Some(1000));
        assert_eq!(parse_round_base36("lfls"), Some(1_000_000));
    }

    #[test]
    fn parse_base36_round_trips_with_format() {
        let values = [0, 1, 35, 36, 100, 1000, 1_000_000, u64::MAX];
        for &v in &values {
            let s = format_round_base36(v);
            let parsed = parse_round_base36(&s).unwrap();
            assert_eq!(parsed, v, "round-trip failed for {v} (encoded: {s})");
        }
    }

    #[test]
    fn parse_base36_empty_returns_none() {
        assert_eq!(parse_round_base36(""), None);
    }

    #[test]
    fn parse_base36_accepts_both_cases() {
        assert_eq!(parse_round_base36("2S"), Some(100));
        assert_eq!(parse_round_base36("2s"), Some(100));
    }

    #[test]
    fn parse_base36_invalid_char_returns_none() {
        assert_eq!(parse_round_base36("+a"), None);
        assert_eq!(parse_round_base36("!"), None);
        assert_eq!(parse_round_base36("1-2"), None);
    }

    #[test]
    fn parse_base36_overflow_returns_none() {
        // This string is larger than u64::MAX in base-36
        assert_eq!(parse_round_base36("3w5e11264sgsg0"), None);
    }

    // -----------------------------------------------------------------------
    // HTTP handler tests
    // -----------------------------------------------------------------------

    fn make_test_service(ledger: Arc<MockLedger>) -> Router {
        let service = BlockService::new(
            ledger,
            "testnet-v1.0".to_string(),
            DEFAULT_BLOCK_SERVICE_MEM_CAP,
        );
        service.http_router()
    }

    #[tokio::test]
    async fn http_returns_block_for_valid_round() {
        let ledger = Arc::new(MockLedger::new());
        ledger.add_block(
            42,
            b"\x81\xa3foo\xa3bar".to_vec(), // some msgpack-ish block data
            b"\x80".to_vec(),               // some msgpack-ish cert data
        );
        let app = make_test_service(ledger);

        let round_b36 = format_round_base36(42); // "16"
        let uri = format!("/v1/testnet-v1.0/block/{round_b36}");
        let req = Request::builder().uri(&uri).body(Body::empty()).unwrap();
        let resp = app.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get("content-type")
                .unwrap()
                .to_str()
                .unwrap(),
            BLOCK_RESPONSE_CONTENT_TYPE,
        );

        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        // Should contain a msgpack map with "block" and "cert" keys
        assert!(!body.is_empty());
    }

    #[tokio::test]
    async fn http_returns_404_for_missing_round() {
        // Add round 10 so latest=10, then request round 5 which isn't in the map
        let ledger = Arc::new(MockLedger::new());
        ledger.add_block(10, b"\x80".to_vec(), b"\x80".to_vec());
        let app = make_test_service(ledger);

        let uri = format!("/v1/testnet-v1.0/block/{}", format_round_base36(5));
        let req = Request::builder().uri(&uri).body(Body::empty()).unwrap();
        let resp = app.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn http_returns_404_when_round_ahead_of_latest() {
        let ledger = Arc::new(MockLedger::new());
        ledger.add_block(5, b"\x80".to_vec(), b"\x80".to_vec());
        let app = make_test_service(ledger);

        // Request round 100, which is > latest (5)
        let uri = format!("/v1/testnet-v1.0/block/{}", format_round_base36(100));
        let req = Request::builder().uri(&uri).body(Body::empty()).unwrap();
        let resp = app.oneshot(req).await.unwrap();

        // Must return 404 (not 503) to match Go's behaviour.
        // Go's catchup treats 404 as "try another peer immediately"
        // but treats 503 as "server overloaded, back off aggressively."
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            resp.headers()
                .get(BLOCK_RESPONSE_LATEST_ROUND_HEADER)
                .unwrap()
                .to_str()
                .unwrap(),
            "5",
        );
    }

    #[tokio::test]
    async fn http_returns_503_when_mem_cap_exceeded() {
        let ledger = Arc::new(MockLedger::new());
        ledger.add_block(1, b"\x80".to_vec(), b"\x80".to_vec());
        // Create service with a tiny mem cap
        let service = BlockService::new(ledger, "testnet-v1.0".to_string(), 10);
        // Pre-load memory usage above cap
        service.http_memory.lock().unwrap().used = 100;
        let app = service.http_router();

        let uri = format!("/v1/testnet-v1.0/block/{}", format_round_base36(1));
        let req = Request::builder().uri(&uri).body(Body::empty()).unwrap();
        let resp = app.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            resp.headers().get("retry-after").unwrap().to_str().unwrap(),
            BLOCK_RESPONSE_RETRY_AFTER,
        );
    }

    /// go v5.1.1 registers only `/v1/{genesisID}/block/{round}` on its
    /// `http.ServeMux` (`BlockServiceBlockPath`, #2555,
    /// `TestServicePathsShareServeMux`): another version, or an empty round,
    /// is not routed (404), where gorilla/mux's `v{version}` answered 400.
    #[tokio::test]
    async fn http_does_not_route_other_versions() {
        let ledger = Arc::new(MockLedger::new());
        let app = make_test_service(ledger);

        for uri in ["/v2/testnet-v1.0/block/0", "/v1/testnet-v1.0/block/"] {
            let req = Request::builder().uri(uri).body(Body::empty()).unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{uri}");
        }
    }

    #[tokio::test]
    async fn http_returns_400_for_bad_genesis_id() {
        let ledger = Arc::new(MockLedger::new());
        let app = make_test_service(ledger);

        let req = Request::builder()
            .uri("/v1/wrong-genesis/block/0")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn http_returns_400_for_bad_round() {
        let ledger = Arc::new(MockLedger::new());
        let app = make_test_service(ledger);

        let req = Request::builder()
            .uri("/v1/testnet-v1.0/block/IN-VALID")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn http_404_includes_latest_round_header() {
        let ledger = Arc::new(MockLedger::new());
        ledger.add_block(10, b"\x80".to_vec(), b"\x80".to_vec());
        let app = make_test_service(ledger);

        // Request round 5 which is <= latest but not in the ledger
        let uri = format!("/v1/testnet-v1.0/block/{}", format_round_base36(5));
        let req = Request::builder().uri(&uri).body(Body::empty()).unwrap();
        let resp = app.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            resp.headers()
                .get("x-latest-round")
                .unwrap()
                .to_str()
                .unwrap(),
            "10",
        );
    }

    // -----------------------------------------------------------------------
    // Memory tracking tests
    // -----------------------------------------------------------------------

    // -----------------------------------------------------------------------
    // WS block request tests
    // -----------------------------------------------------------------------

    /// Issue #2352: a request for a round above the ledger's latest is
    /// answered from the in-memory latest round, without opening the ledger
    /// (go: `ledgercore.ErrNoEntry` -> "requested block is not available"
    /// plus the `latest` topic), so a catching-up peer polling the tip does
    /// not cost the relay a database read per request.
    #[test]
    fn ws_future_round_is_answered_without_a_ledger_read() {
        struct CountingLedger(std::sync::atomic::AtomicUsize);
        impl LedgerForBlockService for CountingLedger {
            fn encoded_block_cert(
                &self,
                round: u64,
            ) -> Result<(Vec<u8>, Vec<u8>), BlockServiceError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(BlockServiceError::BlockNotAvailable {
                    round,
                    latest_round: Some(10),
                })
            }
            fn latest_round(&self) -> u64 {
                10
            }
        }
        let ledger = Arc::new(CountingLedger(std::sync::atomic::AtomicUsize::new(0)));
        let service = BlockService::new(
            ledger.clone(),
            "test".to_string(),
            DEFAULT_BLOCK_SERVICE_MEM_CAP,
        );
        let (resp, size) = service.ws_response(&make_block_request_topics(11).marshal());
        assert_eq!(size, 0);
        assert_eq!(
            resp.get_value(ERROR_KEY),
            Some(BLOCK_NOT_AVAILABLE_ERR_MSG.as_bytes())
        );
        assert_eq!(
            resp.get_value(LATEST_ROUND_KEY),
            Some(10u64.to_be_bytes().as_slice())
        );
        assert_eq!(ledger.0.load(Ordering::SeqCst), 0, "no ledger read");

        // The latest round itself is still looked up.
        let _ = service.ws_response(&make_block_request_topics(10).marshal());
        assert_eq!(ledger.0.load(Ordering::SeqCst), 1);
    }

    /// go stores the genesis block with `agreement.Certificate{}`
    /// (`ledger/store/blockdb/blockdb.go` `blockInit`), whose encoding is the
    /// empty map `0x80`, so round 0 is served with that cert. A ledger that has
    /// no cert row for a round (algod-rust's genesis block) must not produce
    /// an empty value: that is not msgpack (#2749).
    #[tokio::test]
    async fn a_round_without_a_stored_cert_is_served_with_gos_empty_cert() {
        let ledger = Arc::new(MockLedger::new());
        ledger.add_block(0, b"\x81\xa3foo\xa3bar".to_vec(), Vec::new());
        let service = BlockService::new(
            ledger.clone(),
            "testnet-v1.0".to_string(),
            DEFAULT_BLOCK_SERVICE_MEM_CAP,
        );

        let req = Request::builder()
            .uri("/v1/testnet-v1.0/block/0")
            .body(Body::empty())
            .unwrap();
        let resp = service.http_router().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(
            body.as_ref(),
            b"\x82\xa5block\x81\xa3foo\xa3bar\xa4cert\x80".as_slice()
        );

        let (resp, _) = service.ws_response(&make_block_request_topics(0).marshal());
        assert_eq!(resp.get_value(CERT_DATA_KEY), Some(b"\x80".as_slice()));
    }

    #[test]
    fn ws_block_request_success() {
        let ledger = Arc::new(MockLedger::new());
        ledger.add_block(42, b"block-data-42".to_vec(), b"cert-data-42".to_vec());
        let service = BlockService::new(ledger, "test".to_string(), DEFAULT_BLOCK_SERVICE_MEM_CAP);

        let topics = make_block_request_topics(42);
        let request_data = topics.marshal();
        let (resp, _) = service.ws_response(&request_data);

        assert_eq!(
            resp.get_value(BLOCK_DATA_KEY),
            Some(b"block-data-42".as_slice())
        );
        assert_eq!(
            resp.get_value(CERT_DATA_KEY),
            Some(b"cert-data-42".as_slice())
        );
        assert!(resp.get_value(ERROR_KEY).is_none());
    }

    #[test]
    fn ws_block_request_not_available() {
        let ledger = Arc::new(MockLedger::new());
        ledger.add_block(10, b"\x80".to_vec(), b"\x80".to_vec());
        let service = BlockService::new(ledger, "test".to_string(), DEFAULT_BLOCK_SERVICE_MEM_CAP);

        let topics = make_block_request_topics(99);
        let request_data = topics.marshal();
        let (resp, size) = service.ws_response(&request_data);

        assert_eq!(size, 0);

        let error = resp.get_value(ERROR_KEY).unwrap();
        assert_eq!(error, BLOCK_NOT_AVAILABLE_ERR_MSG.as_bytes());

        // Should include latest round
        let latest = resp.get_value(LATEST_ROUND_KEY).unwrap();
        assert_eq!(latest.len(), 8);
        let latest_round = u64::from_be_bytes(latest.try_into().unwrap());
        assert_eq!(latest_round, 10);
    }

    /// go `TestHandleCatchupReqNegative`, with its words.
    #[test]
    fn ws_block_requests_without_a_round_or_type_are_answered_as_in_go() {
        let ledger = Arc::new(MockLedger::new());
        let service = BlockService::new(ledger, "test".to_string(), DEFAULT_BLOCK_SERVICE_MEM_CAP);
        let round = || Topic::new(ROUND_KEY, Vec::new());
        let block_and_cert = Topic::new(REQUEST_DATA_TYPE_KEY, BLOCK_AND_CERT_VALUE.as_bytes());
        for (request, error) in [
            (
                Vec::new(),
                "UnmarshallTopics: could not read the number of topics",
            ),
            (
                Topics::from_vec(vec![]).marshal(),
                "can't find the round number",
            ),
            (
                Topics::from_vec(vec![round()]).marshal(),
                "can't find the data-type",
            ),
            (
                Topics::from_vec(vec![round(), block_and_cert]).marshal(),
                "unable to parse round number",
            ),
        ] {
            let (response, size) = service.ws_response(&request);
            assert_eq!(response.get_value(ERROR_KEY), Some(error.as_bytes()));
            assert_eq!(size, 0);
        }
    }

    #[test]
    fn ws_block_request_missing_round_key() {
        let ledger = Arc::new(MockLedger::new());
        let service = BlockService::new(ledger, "test".to_string(), DEFAULT_BLOCK_SERVICE_MEM_CAP);

        // Construct topics without roundKey
        let topics = Topics::from_vec(vec![Topic::new(
            REQUEST_DATA_TYPE_KEY,
            BLOCK_AND_CERT_VALUE.as_bytes(),
        )]);
        let request_data = topics.marshal();
        let (resp, _) = service.ws_response(&request_data);

        let error = resp.get_value(ERROR_KEY).unwrap();
        assert_eq!(error, NO_ROUND_NUMBER_ERR_MSG.as_bytes());
    }

    #[test]
    fn ws_block_request_missing_data_type() {
        let ledger = Arc::new(MockLedger::new());
        let service = BlockService::new(ledger, "test".to_string(), DEFAULT_BLOCK_SERVICE_MEM_CAP);

        // Construct topics without requestDataType
        let topics = Topics::from_vec(vec![Topic::new(ROUND_KEY, vec![42u8])]);
        let request_data = topics.marshal();
        let (resp, _) = service.ws_response(&request_data);

        let error = resp.get_value(ERROR_KEY).unwrap();
        assert_eq!(error, NO_DATA_TYPE_ERR_MSG.as_bytes());
    }

    #[test]
    fn ws_block_request_unsupported_data_type() {
        let ledger = Arc::new(MockLedger::new());
        ledger.add_block(42, vec![0x80], vec![0x80]);
        let service = BlockService::new(ledger, "test".to_string(), DEFAULT_BLOCK_SERVICE_MEM_CAP);

        let topics = Topics::from_vec(vec![
            Topic::new(REQUEST_DATA_TYPE_KEY, b"blockOnly".to_vec()),
            Topic::new(ROUND_KEY, vec![42u8]),
        ]);
        let request_data = topics.marshal();
        let (resp, _) = service.ws_response(&request_data);

        let error = resp.get_value(ERROR_KEY).unwrap();
        assert_eq!(error, DATATYPE_UNSUPPORTED_ERR_MSG.as_bytes());
    }

    #[test]
    fn ws_block_request_memory_cap_exceeded() {
        let ledger = Arc::new(MockLedger::new());
        ledger.add_block(1, b"\x80".to_vec(), b"\x80".to_vec());
        let service = BlockService::new(ledger, "test".to_string(), 10);
        // Pre-load ws memory above cap
        service.ws_mem_used.store(100, Ordering::Relaxed);

        let topics = make_block_request_topics(1);
        let request_data = topics.marshal();
        let (resp, size) = service.ws_response(&request_data);

        assert_eq!(size, 0);
        let error = resp.get_value(ERROR_KEY).unwrap();
        assert_eq!(error, MEMORY_AT_CAPACITY_ERR_MSG.as_bytes());
    }

    // -----------------------------------------------------------------------
    // Limits
    // -----------------------------------------------------------------------

    fn one_block_service(mem_cap: u64) -> BlockService {
        let ledger = Arc::new(MockLedger::new());
        ledger.add_block(1, vec![0x80], vec![0x80]);
        BlockService::new(ledger, "g".to_string(), mem_cap)
    }

    async fn get_block(app: &Router, remote: &str) -> Response {
        let mut req = Request::get("/v1/g/block/1").body(Body::empty()).unwrap();
        let remote: SocketAddr = remote.parse().unwrap();
        req.extensions_mut().insert(ConnectInfo(remote));
        app.clone().oneshot(req).await.unwrap()
    }

    /// go `TestHTTPBlockMemoryPerHost`.
    #[tokio::test]
    async fn http_memory_is_limited_per_host() {
        let size = encode_pre_encoded_block_cert(&[0x80], &[0x80]).len() as u64;
        // a host may use two blocks' worth
        let service = one_block_service(2 * size * HTTP_HOST_MEMORY_SHARE);
        let app = service.http_router();
        let used = |service: &BlockService, host: &str| {
            let memory = service.http_memory.lock().unwrap();
            (memory.used, memory.by_host.get(host).copied())
        };

        // like the whole memory, a host's may go over its cap by the response
        // that crosses it
        let mut held = Vec::new();
        for i in 1..=3 {
            let resp = get_block(&app, "192.0.2.1:4160").await;
            assert_eq!(resp.status(), StatusCode::OK);
            held.push(resp);
            assert_eq!(used(&service, "192.0.2.1"), (i * size, Some(i * size)));
        }
        let refused = get_block(&app, "192.0.2.1:4161").await;
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(refused.headers()["retry-after"], BLOCK_RESPONSE_RETRY_AFTER);
        let resp = get_block(&app, "192.0.2.2:4160").await;
        assert_eq!(resp.status(), StatusCode::OK);

        // memory is given back when the response was written or dropped
        axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(used(&service, "192.0.2.2"), (3 * size, None));
        held.pop();
        let resp = get_block(&app, "192.0.2.1:4160").await;
        assert_eq!(resp.status(), StatusCode::OK);
        drop((held, resp));
        assert_eq!(used(&service, "192.0.2.1"), (0, None));
        assert!(service
            .counters()
            .to_prometheus_text()
            .contains("\nalgod_rpcs_http_reqs_dropped 1\n"));
    }

    /// Behind a proxy all requests come from one host, which may use the whole
    /// memory. A cap of zero allows one response at a time.
    #[tokio::test]
    async fn http_memory_of_a_proxy_is_limited_by_the_whole_cap_only() {
        for (cap, field, allowed) in [(20, "", 1), (20, "X-Forwarded-For", 2), (0, "", 1)] {
            let service = one_block_service(cap).with_proxy_field(field);
            let app = service.http_router();
            let mut held = Vec::new();
            loop {
                let resp = get_block(&app, "192.0.2.1:4160").await;
                if resp.status() != StatusCode::OK {
                    break;
                }
                held.push(resp);
            }
            assert_eq!(held.len(), allowed, "{cap} {field}");
        }
    }

    #[test]
    fn http_request_host_matches_go() {
        for (remote, host) in [
            ("[2001:db8::1]:4160", "2001:db8::"),
            ("[2001:db8::2:1]:4160", "2001:db8::"),
            ("[2001:db8:0:1::1]:4160", "2001:db8:0:1::"),
            ("[::ffff:192.0.2.1]:4160", "192.0.2.1"),
            ("192.0.2.1:4160", "192.0.2.1"),
        ] {
            let mut extensions = Extensions::new();
            extensions.insert(ConnectInfo(remote.parse::<SocketAddr>().unwrap()));
            assert_eq!(http_request_host(&extensions), host);
        }
        let mut extensions = Extensions::new();
        extensions.insert(RemoteAddr("QmPeerID".to_string()));
        assert_eq!(http_request_host(&extensions), "QmPeerID");
    }

    /// go `TestErrMemoryAtCapacity`.
    #[test]
    fn memory_at_capacity_error_text() {
        let error = BlockServiceError::MemoryAtCapacity {
            used: 110,
            capacity: 100,
        };
        assert_eq!(
            error.to_string(),
            "block service memory over capacity: 110 / 100"
        );
    }

    type OnRelease = Arc<dyn Fn() + Send + Sync>;

    /// A peer that hands the responses to it to the test, or refuses them.
    struct MockPeer(Option<tokio::sync::mpsc::UnboundedSender<(Topics, Option<OnRelease>)>>);

    impl crate::gossip_node::Peer for MockPeer {
        fn get_address(&self) -> &str {
            "mock"
        }
        fn get_connection_latency(&self) -> std::time::Duration {
            std::time::Duration::ZERO
        }
        fn routing_addr(&self) -> &[u8] {
            &[]
        }
    }

    #[async_trait]
    impl crate::gossip_node::UnicastPeer for MockPeer {
        async fn request(&self, _: Tag, _: Topics) -> Result<Topics, PeerError> {
            unimplemented!()
        }
        async fn respond(&self, _: u64, _: Topics) -> Result<(), PeerError> {
            unimplemented!()
        }
        async fn respond_with_release(
            &self,
            request_hash: u64,
            topics: Topics,
            on_release: Option<OnRelease>,
        ) -> Result<(), PeerError> {
            assert_eq!(request_hash, hash_topics(&block_request()));
            match &self.0 {
                Some(tx) => {
                    let _ = tx.send((topics, on_release));
                    Ok(())
                }
                None => {
                    if let Some(on_release) = on_release {
                        on_release();
                    }
                    Err(PeerError::SendBufferFull)
                }
            }
        }
    }

    fn block_request() -> Vec<u8> {
        make_block_request_topics(1).marshal()
    }

    fn request_from(host: u8, peer: MockPeer) -> IncomingMessage {
        IncomingMessage::new(Tag::UniEnsBlockReq, block_request(), String::new(), 0)
            .with_routing_addr(vec![192, 0, 2, host])
            .with_respond_to(Arc::new(peer))
    }

    /// go `TestWsBlockLimiting`: the memory of a response counts until the
    /// message to the peer is released.
    #[tokio::test]
    async fn ws_memory_is_limited_until_the_responses_are_released() {
        let service = Arc::new(one_block_service(1));
        let handler = BlockRequestHandler::start(Arc::clone(&service), 1);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let request = || request_from(1, MockPeer(Some(tx.clone())));

        let out = handler.handle(request()).await;
        assert_eq!(out.action, ForwardingPolicy::Ignore);
        let (topics, on_release) = rx.recv().await.unwrap();
        assert_eq!(topics.get_value(BLOCK_DATA_KEY), Some(&[0x80][..]));
        assert_eq!(topics.get_value(CERT_DATA_KEY), Some(&[0x80][..]));
        assert_eq!(service.ws_mem_used.load(Ordering::Relaxed), 2);

        handler.handle(request()).await;
        let (topics, none) = rx.recv().await.unwrap();
        assert_eq!(
            topics.get_value(ERROR_KEY),
            Some(MEMORY_AT_CAPACITY_ERR_MSG.as_bytes())
        );
        assert!(none.is_none());

        on_release.unwrap()();
        assert_eq!(service.ws_mem_used.load(Ordering::Relaxed), 0);
        handler.handle(request()).await;
        let (topics, on_release) = rx.recv().await.unwrap();
        assert!(topics.get_value(BLOCK_DATA_KEY).is_some());
        on_release.unwrap()();

        // a response that the peer does not take
        service.answer(&request_from(1, MockPeer(None))).await;
        assert_eq!(service.ws_mem_used.load(Ordering::Relaxed), 0);
        let counters = service.counters().to_prometheus_text();
        for (name, count) in [
            ("ws_reqs_dropped", 1),
            ("http_reqs_dropped", 0),
            ("ws_reqs_queue_dropped", 0),
            ("ws_resps_dropped", 1),
        ] {
            let line = format!("\nalgod_rpcs_{name} {count}\n");
            assert!(counters.contains(&line), "{line}{counters}");
        }
    }

    /// go `TestCatchupReqsServesHostsInTurn`.
    #[tokio::test]
    async fn block_requests_serve_hosts_in_turn() {
        let service = one_block_service(0);
        // nothing takes requests from the queue
        let handler = BlockRequestHandler::new(&service, 16);
        for _ in 0..320 {
            handler.handle(request_from(1, MockPeer(None))).await;
        }
        handler.handle(request_from(2, MockPeer(None))).await;
        assert!(service
            .counters()
            .to_prometheus_text()
            .contains("\nalgod_rpcs_ws_reqs_queue_dropped 161\n"));
        let served = [(); 2].map(|()| handler.requests.take().unwrap().sender_routing_addr);
        assert!(served.contains(&Some(vec![192, 0, 2, 2])));
    }

    /// A [`LedgerForBlockService`] that blocks inside `encoded_block_cert`
    /// until released, notifying a channel the instant it is entered.
    /// Lets a test deterministically observe "the handler is now in
    /// flight" before acting, instead of racing a fixed sleep against the
    /// real (near-instantaneous) in-process handler.
    struct SlowLedger {
        inner: MockLedger,
        entered_tx: std::sync::mpsc::Sender<()>,
        release_rx: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }

    impl LedgerForBlockService for SlowLedger {
        fn encoded_block_cert(&self, round: u64) -> Result<(Vec<u8>, Vec<u8>), BlockServiceError> {
            let _ = self.entered_tx.send(());
            // Blocking recv is fine here: the test runtime is multi-threaded
            // (see `#[tokio::test(flavor = "multi_thread", ...)]` below), so
            // stalling this handler's worker thread doesn't stall the
            // listener's accept loop or the shutdown-signal task.
            let _ = self.release_rx.lock().unwrap().recv();
            self.inner.encoded_block_cert(round)
        }

        fn latest_round(&self) -> u64 {
            self.inner.latest_round()
        }
    }

    /// Port of `TestBlockServiceShutdown` (`rpcs/blockService_test.go`):
    /// go's test starts the block service, fires off a block-fetch request
    /// on a background goroutine, immediately calls `bs1.Stop()` and
    /// `ledger1.Close()` while that request is in flight, then asserts the
    /// request's goroutine still completes (`<-requestDone`) rather than
    /// hanging forever.
    ///
    /// algod-rust has no separate `BlockService::Stop()` — the router it
    /// builds is served by the ambient `axum::serve` HTTP server, whose
    /// lifecycle (including graceful shutdown) is owned by the caller (see
    /// `algo-rest-api::server`). The equivalent guarantee here is that
    /// triggering that server's graceful-shutdown future while a
    /// block-fetch request is genuinely in flight (blocked inside the
    /// ledger lookup, confirmed via `entered_rx`) still lets that request
    /// complete and lets the server task exit promptly, instead of the
    /// client hanging or the server task never returning.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_server_graceful_shutdown_completes_inflight_request() {
        let inner = MockLedger::new();
        inner.add_block(1, b"\x81\xa3foo\xa3bar".to_vec(), b"\x80".to_vec());
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let ledger = Arc::new(SlowLedger {
            inner,
            entered_tx,
            release_rx: std::sync::Mutex::new(release_rx),
        });
        let service = BlockService::new(
            ledger,
            "testnet-v1.0".to_string(),
            DEFAULT_BLOCK_SERVICE_MEM_CAP,
        );
        let app = service.http_router();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let addr = listener.local_addr().unwrap();

        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = shutdown_rx.await;
                })
                .await
        });

        let uri = format!(
            "http://{addr}/v1/testnet-v1.0/block/{}",
            format_round_base36(1)
        );
        let client = reqwest::Client::new();
        // Fire off the request on a background task, mirroring go's
        // `go func() { ...; client.Do(request) }()`.
        let request = tokio::spawn(async move { client.get(uri).send().await });

        // Block until the handler has genuinely entered the ledger lookup
        // (i.e. the request is in flight, not merely dispatched), then
        // trigger graceful shutdown -- exactly as go's test calls
        // `bs1.Stop()` while the fetch goroutine is still running.
        tokio::task::spawn_blocking(move || entered_rx.recv())
            .await
            .expect("blocking wait task must not panic")
            .expect("handler must signal it has entered the lookup");
        let _ = shutdown_tx.send(());

        // Give the shutdown signal a moment to actually stop the accept
        // loop before releasing the in-flight handler, so the test proves
        // the *in-flight* request survives shutdown rather than merely
        // being a request that got lucky and finished first.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let _ = release_tx.send(());

        let resp = tokio::time::timeout(std::time::Duration::from_secs(5), request)
            .await
            .expect("request must not hang past graceful shutdown")
            .expect("request task must not panic")
            .expect("in-flight request should still succeed despite concurrent shutdown");
        assert_eq!(resp.status(), reqwest::StatusCode::OK);

        tokio::time::timeout(std::time::Duration::from_secs(5), server)
            .await
            .expect("server task must exit promptly after graceful shutdown")
            .expect("server task must not panic")
            .expect("server must shut down without error");
    }

    #[test]
    fn ws_block_request_bad_topics() {
        let ledger = Arc::new(MockLedger::new());
        let service = BlockService::new(ledger, "test".to_string(), DEFAULT_BLOCK_SERVICE_MEM_CAP);

        // Send garbage data
        let (resp, _) = service.ws_response(&[0xFF, 0xFF, 0xFF]);

        let error = resp.get_value(ERROR_KEY);
        assert!(error.is_some(), "should return error for bad topics");
    }

    // -----------------------------------------------------------------------
    // Pre-encoded block cert encoding test
    // -----------------------------------------------------------------------

    #[test]
    fn encode_pre_encoded_block_cert_format() {
        let block = b"\x80"; // empty msgpack map
        let cert = b"\x80"; // empty msgpack map
        let encoded = encode_pre_encoded_block_cert(block, cert);

        // Should be a 2-element map
        assert_eq!(encoded[0], 0x82, "should be fixmap(2)");

        // Decode with rmpv to validate structure
        let value: rmpv::Value = rmpv::decode::read_value(&mut &encoded[..]).unwrap();
        let map = value.as_map().expect("should be a map");
        assert_eq!(map.len(), 2);

        // Check keys
        let key0 = map[0].0.as_str().unwrap();
        let key1 = map[1].0.as_str().unwrap();
        assert_eq!(key0, "block");
        assert_eq!(key1, "cert");
    }

    // -----------------------------------------------------------------------
    // Redirect-to-archival-peer fallback (issue #955)
    //
    // Ports of go's `TestRedirectFallbackEndpoints`, `TestRedirectOnFullCapacity`,
    // `TestRedirectExceptions` and `TestBlockServiceRedirect`
    // (`rpcs/blockService_test.go`), and a replay of go's answers.
    // -----------------------------------------------------------------------

    /// What go's `makeFallbackEndpoints` and `redirectRequest` answer, written
    /// by `tools/address-oracle/run.sh`.
    #[tokio::test]
    async fn block_requests_are_redirected_as_in_go() {
        use std::io::Read;
        let mut text = String::new();
        flate2::read::GzDecoder::new(&include_bytes!("../tests/fixtures/redirect_go.jsonl.gz")[..])
            .read_to_string(&mut text)
            .unwrap();
        let mut replies = 0;
        for line in text.lines() {
            let row: serde_json::Value = serde_json::from_str(line).unwrap();
            let method: Method = row["method"].as_str().unwrap().parse().unwrap();
            let fallback = FallbackEndpoints::parse(row["endpoints"].as_str().unwrap());
            for (i, go) in row["replies"].as_array().unwrap().iter().enumerate() {
                let mut ours = serde_json::json!({ "redirected": false });
                if let Some(location) = fallback.redirect_location("test-v1", 100 + i as u64) {
                    let response = redirect_response(&method, &location);
                    let header = |name| {
                        let value = response.headers().get(name)?;
                        Some(value.to_str().unwrap().to_string())
                    };
                    ours = serde_json::json!({
                        "redirected": true,
                        "status": response.status().as_u16(),
                        "location": header("location").unwrap(),
                    });
                    if let Some(content_type) = header("content-type") {
                        ours["content_type"] = content_type.into();
                    }
                    let body = axum::body::to_bytes(response.into_body(), 10_000)
                        .await
                        .unwrap();
                    if !body.is_empty() {
                        ours["body"] = String::from_utf8(body.to_vec()).unwrap().into();
                    }
                }
                assert_eq!(&ours, go, "{line}");
                replies += 1;
            }
        }
        assert!(replies > 300, "only {replies} replies");
    }

    #[test]
    fn fallback_endpoints_empty_string_has_no_endpoints() {
        let fb = FallbackEndpoints::parse("");
        assert!(fb.next_endpoint().is_none());
    }

    #[test]
    fn fallback_endpoints_round_robin_cycles_through_all_entries() {
        let fb = FallbackEndpoints::parse("host-a:1111,host-b:2222,host-c:3333");
        let picked: Vec<String> = (0..6)
            .map(|_| fb.next_endpoint().unwrap().to_string())
            .collect();
        assert_eq!(
            picked,
            vec![
                "http://host-a:1111",
                "http://host-b:2222",
                "http://host-c:3333",
                "http://host-a:1111",
                "http://host-b:2222",
                "http://host-c:3333"
            ]
        );
    }

    #[test]
    fn redirect_location_builds_expected_url_and_path() {
        let fb = FallbackEndpoints::parse("archival.example.com:8080");
        let location = fb.redirect_location("test-genesis-ID", 10).unwrap();
        assert_eq!(
            location,
            format!(
                "http://archival.example.com:8080/v1/test-genesis-ID/block/{}",
                format_round_base36(10)
            )
        );
    }

    #[test]
    fn redirect_location_none_when_no_fallback_configured() {
        let fb = FallbackEndpoints::empty();
        assert!(fb.redirect_location("test-genesis-ID", 10).is_none());
    }

    /// Port of `TestRedirectFallbackEndpoints`: a block request for a round
    /// this node doesn't have yet redirects (307, with a `Location` header)
    /// to the configured fallback rather than answering 404 directly.
    #[tokio::test]
    async fn http_redirects_to_fallback_when_round_not_available() {
        let ledger = Arc::new(MockLedger::new());
        ledger.add_block(1, b"\x80".to_vec(), b"\x80".to_vec());
        let service = BlockService::new(
            ledger,
            "testnet-v1.0".to_string(),
            DEFAULT_BLOCK_SERVICE_MEM_CAP,
        )
        .with_custom_fallback_endpoints("archival.example.com:8080");
        let app = service.http_router();

        // Round 5 is ahead of latest (1) -- the "not available" branch.
        let uri = format!("/v1/testnet-v1.0/block/{}", format_round_base36(5));
        let req = Request::builder().uri(&uri).body(Body::empty()).unwrap();
        let resp = app.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        let location = resp.headers().get("location").unwrap().to_str().unwrap();
        assert!(location.starts_with("http://archival.example.com:8080/v1/testnet-v1.0/block/"));
    }

    /// Port of `TestRedirectOnFullCapacity`: over the memory cap, the
    /// service redirects rather than returning 503, when a fallback is
    /// configured.
    #[tokio::test]
    async fn http_redirects_to_fallback_when_over_memory_cap() {
        let ledger = Arc::new(MockLedger::new());
        ledger.add_block(1, b"\x80".to_vec(), b"\x80".to_vec());
        let service = BlockService::new(ledger, "testnet-v1.0".to_string(), 10)
            .with_custom_fallback_endpoints("archival.example.com:8080");
        service.http_memory.lock().unwrap().used = 100;
        let app = service.http_router();

        let uri = format!("/v1/testnet-v1.0/block/{}", format_round_base36(1));
        let req = Request::builder().uri(&uri).body(Body::empty()).unwrap();
        let resp = app.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::TEMPORARY_REDIRECT);
        assert!(resp.headers().get("location").is_some());
    }

    /// Port of `TestRedirectExceptions`'s "no valid fallback" half: with no
    /// fallback endpoints configured, an unavailable round still falls back
    /// to a plain 404 (unchanged pre-#955 behavior) rather than ever
    /// producing a redirect.
    #[tokio::test]
    async fn http_returns_404_when_round_ahead_of_latest_and_no_fallback_configured() {
        let ledger = Arc::new(MockLedger::new());
        ledger.add_block(5, b"\x80".to_vec(), b"\x80".to_vec());
        let app = make_test_service(ledger); // no fallback endpoints configured

        let uri = format!("/v1/testnet-v1.0/block/{}", format_round_base36(100));
        let req = Request::builder().uri(&uri).body(Body::empty()).unwrap();
        let resp = app.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    /// Port of `TestRedirectExceptions`'s other half: a real HTTP client
    /// following a genuine redirect *chain* eventually gives up. go's test
    /// configures a node's own fallback endpoint to point back at itself
    /// (`BlockServiceCustomFallbackEndpoints = nodeB.rootURL()`), so every
    /// block-not-available request redirects right back to the same node,
    /// forever -- and asserts the standard Go `net/http` client's default
    /// 10-redirect cap kicks in ("stopped after 10 redirects"). This spins
    /// up a real `axum::serve` server on an ephemeral port (unlike this
    /// file's other redirect tests, which drive the router directly via
    /// `oneshot` and so never exercise a real client's redirect-following
    /// behavior at all) whose own fallback endpoint is itself, and checks a
    /// real `reqwest::Client` (default redirect policy: also a 10-hop cap)
    /// gives up with a "too many redirects" error rather than looping
    /// forever.
    #[tokio::test]
    async fn http_client_gives_up_after_too_many_redirects_to_self() {
        let ledger = Arc::new(MockLedger::new());
        ledger.add_block(1, b"\x80".to_vec(), b"\x80".to_vec());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral port");
        let addr = listener.local_addr().unwrap();

        let service = BlockService::new(
            ledger,
            "testnet-v1.0".to_string(),
            DEFAULT_BLOCK_SERVICE_MEM_CAP,
        )
        .with_custom_fallback_endpoints(&addr.to_string());
        let app = service.http_router();

        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        // Round 5 doesn't exist -- every request redirects back to this
        // same server's fallback endpoint (itself), forever.
        let uri = format!(
            "http://{addr}/v1/testnet-v1.0/block/{}",
            format_round_base36(5)
        );
        let client = reqwest::Client::new();
        let result = client.get(&uri).send().await;

        server.abort();

        let err = result.expect_err(
            "a self-redirect loop must eventually give up, not loop forever or succeed",
        );
        assert!(
            err.is_redirect(),
            "expected a too-many-redirects error, got: {err}"
        );
    }

    /// Port of `TestBlockServiceRedirect`: a bare `host:port` fallback
    /// endpoint redirects to an `http://` URL built from it, at the go-shaped
    /// block-query path.
    #[test]
    fn test_block_service_redirect_host_colon_port() {
        let fb = FallbackEndpoints::parse("localhost:1234");
        let location = fb.redirect_location("test-genesis-ID", 10).unwrap();
        assert_eq!(
            location,
            format!(
                "http://localhost:1234/v1/test-genesis-ID/block/{}",
                format_round_base36(10)
            )
        );
    }
}
