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

//! GossipBlockSource: a [`BlockSource`] backed by WebSocket peer unicast.
//!
//! Implements the block-fetch side of Algorand's catchup protocol, requesting
//! blocks from peers via the `UniEnsBlockReq` (`UE`) tagged message flow.
//!
//! This is the Rust equivalent of Go's `universalBlockFetcher` from
//! `catchup/universalFetcher.go`, restricted to the WS unicast path.
//! HTTP-based block fetching can be layered on top via an optional fallback.
//!
//! ## Protocol summary
//!
//! 1. Build request topics with [`make_block_request_topics`] (round as uvarint).
//! 2. Send via [`UnicastPeer::request`] with tag `UniEnsBlockReq`.
//! 3. Parse the response topics with [`parse_block_response`] to get raw
//!    `blockData` + `certData` bytes.
//! 4. Decode each payload from msgpack into `Block` and cert `Value`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use algo_codec::decode_block;
use algo_error::{AlgoError, Result};
use algo_types::{BlockResponse, Round};
use async_trait::async_trait;
use tracing::{debug, warn};

use algo_network::block_fetcher::{
    make_block_request_topics, parse_block_response, BlockFetchError,
};
use algo_network::gossip_node::UnicastPeer;
use algo_network::peer_ranker::{
    create_peer_selector, ClassBasedPeerSelector, PeerClassKind, PeerSelector, PeerSelectorPeer,
    PeersRetriever, PEER_RANK_DOWNLOAD_FAILED, PEER_RANK_INVALID_DOWNLOAD,
    PEER_RANK_NO_BLOCK_FOR_ROUND,
};
use algo_network::tag::Tag;

use crate::{BlockSource, NodeStatus};

/// go: `blockNotAvailableErrMsg = "requested block is not available"`
/// (`rpcs/blockService.go:320` at v5.0.5-stable), the `Error` topic text a
/// block service answers with when it does not have the round. Matched with
/// `contains`, not equality, so a peer that wraps or extends the text still
/// classifies as "does not have the round".
const BLOCK_NOT_AVAILABLE_MSG: &str = "requested block is not available";

/// A failed attempt against one peer, with whether the peer actually
/// ANSWERED (as opposed to the request failing in transport/timeout).
struct PeerFetchFailure {
    error: AlgoError,
    answered: bool,
}

/// Classify a [`parse_block_response`] failure from one peer.
///
/// go's block service answers `blockNotAvailableErrMsg` when it genuinely
/// does not have the round (`rpcs/blockService.go`); that keeps its own
/// class (`NotFound`) so catchpoint replay can tell "peer cannot serve this
/// round" from a transport failure (issue #1725). Only a service error
/// counts as the peer having ANSWERED: a malformed or empty reply (missing
/// topics, bad `latest` encoding) is a garbled transport-level failure, not
/// an opinion about the round, so it must not veto a not-available verdict
/// reached by the other peers (issue #1755).
fn classify_parse_error(round: Round, peer: &str, e: BlockFetchError) -> PeerFetchFailure {
    let message = format!("failed to parse block response for round {round} from peer {peer}: {e}");
    match e {
        BlockFetchError::ServiceError {
            message: m,
            latest_round,
        } => PeerFetchFailure {
            // go's `wsFetcherClient.requestBlock` (`catchup/universalFetcher.go`,
            // go commit 7ebb9f475, v3.20.1-stable) reports `noBlockForRoundError`
            // only when the error response ALSO carries an 8-byte `latest`
            // topic; an error without it is an ordinary request failure.
            error: if latest_round.is_some() && m.contains(BLOCK_NOT_AVAILABLE_MSG) {
                AlgoError::NotFound(message)
            } else {
                AlgoError::Network { message }
            },
            answered: true,
        },
        _ => PeerFetchFailure {
            error: AlgoError::Network { message },
            answered: false,
        },
    }
}

/// Whether "the peers said the block is not available" is a verdict
/// (`NotFound`) rather than inconclusive evidence.
///
/// Rule: at least one peer answered not-available; NO peer answered with
/// anything else (a different service error, an undecodable or wrong block
/// is an answer that contradicts the claim); and the number of DISTINCT peers
/// that said not-available reaches `min(pool size, 2)` -- one peer's opinion
/// out of a pool of two or more is not enough, while a pool of one has only
/// that opinion to go on. Transport failures (timeouts, closed connections)
/// are not answers and do not veto a verdict reached by the others.
fn not_available_is_verdict(
    pool_size: usize,
    distinct_not_available: usize,
    other_answers: bool,
) -> bool {
    distinct_not_available > 0 && !other_answers && distinct_not_available >= pool_size.min(2)
}

// ---------------------------------------------------------------------------
// Peer-ranking wiring
// ---------------------------------------------------------------------------

/// Feeds [`GossipBlockSource`]'s live peer-address list into the
/// [`ClassBasedPeerSelector`] ranker.
///
/// All configured peers are reported under the `ConnectedOut` class (the
/// class go-algorand uses for a node's own outbound connections in
/// `catchup/service.go`'s `createPeerSelector`), since `GossipBlockSource`'s
/// flat `Arc<dyn UnicastPeer>` list carries no phonebook-relay/archival/
/// inbound distinction at this layer. Every other class always reports no
/// peers, so [`ClassBasedPeerSelector`] falls straight through to
/// `ConnectedOut` — the same class ordering `create_peer_selector` uses,
/// preserved here for topology parity with go's real wiring rather than
/// collapsing to a single flat [`PeerRanker`].
struct GossipPeersRetriever {
    addrs: StdMutex<Vec<String>>,
}

impl PeersRetriever for GossipPeersRetriever {
    fn get_peers(&self, class: PeerClassKind) -> Vec<String> {
        if class == PeerClassKind::ConnectedOut {
            self.addrs
                .lock()
                .expect("peer address list lock poisoned")
                .clone()
        } else {
            Vec::new()
        }
    }
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Configuration for [`GossipBlockSource`].
#[derive(Debug, Clone)]
pub struct GossipBlockSourceConfig {
    /// Timeout for a single WS block request (default: 4s, matching go's
    /// `CatchupGossipBlockFetchTimeoutSec` default).
    ///
    /// Applied per-call via [`UnicastPeer::request_with_timeout`]
    /// (issue #1292) rather than the peer's own connection-level
    /// `request_timeout` (set via [`WsPeerConfig::request_timeout`] at
    /// peer-construction time and shared by every request that peer ever
    /// sends) — mirroring go's `context.WithTimeout(ctx,
    /// CatchupGossipBlockFetchTimeoutSec)` scoping in
    /// `catchup/universalFetcher.go`'s `getBlockBytes`.
    /// `request_with_timeout` applies the timeout internally and properly
    /// cleans up `RequestTracker` state on expiry — avoiding the tracker
    /// leak that occurs when an outer `tokio::time::timeout` drops the
    /// request future.
    pub request_timeout: Duration,

    /// Maximum number of peers to try per round before giving up (default: 5).
    /// Raised to `min(peer count, 2)` when lower, so a not-available verdict
    /// stays reachable.
    pub max_peer_attempts: usize,

    /// Backoff between retry attempts when polling in `wait_for_round`
    /// (default: 500ms).
    pub poll_backoff: Duration,

    /// Maximum total wait time for `wait_for_round` (default: 5 minutes).
    pub max_wait: Duration,
}

impl GossipBlockSourceConfig {
    /// Worst-case wall time of one `get_block`: every attempt runs to
    /// `request_timeout` (peers are tried one after another). `get_block`
    /// raises the budget to at most two attempts so a not-available verdict
    /// is reachable (issue #1755), so that bound is used. Used to size how
    /// long a failing parallel block fetch drains in-flight rounds
    /// (issue #1725).
    pub fn worst_case_round_time(&self) -> Duration {
        self.request_timeout
            .saturating_mul(u32::try_from(self.max_peer_attempts.max(2)).unwrap_or(u32::MAX))
    }
}

impl Default for GossipBlockSourceConfig {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(4),
            max_peer_attempts: 5,
            poll_backoff: Duration::from_millis(500),
            max_wait: Duration::from_secs(300),
        }
    }
}

// ---------------------------------------------------------------------------
// GossipBlockSource
// ---------------------------------------------------------------------------

/// A [`BlockSource`] that fetches blocks from peers via WebSocket unicast.
///
/// Peer selection is delegated to a [`ClassBasedPeerSelector`] (issue #901),
/// so that a peer which has recently been slow or unreliable is
/// deprioritized in favor of a better-ranked one — mirroring go-algorand's
/// `catchup/service.go` `fetchAndWrite`, which calls
/// `peerSelector.getNextPeer()`/`rankPeer()` around each block fetch rather
/// than cycling peers in a fixed order. On failure, the next-ranked peer is
/// attempted up to [`GossipBlockSourceConfig::max_peer_attempts`] times.
pub struct GossipBlockSource {
    /// The set of unicast peers available for block requests.
    peers: Vec<Arc<dyn UnicastPeer>>,

    /// Ranks peers by historical download performance and picks the next
    /// peer to try. Guarded by a std `Mutex` since selection/ranking are
    /// synchronous, in-memory operations never held across an `.await`.
    peer_selector: StdMutex<ClassBasedPeerSelector>,

    /// The last round successfully fetched (used for `get_status`).
    last_fetched_round: AtomicU64,

    /// Configuration knobs.
    config: GossipBlockSourceConfig,
}

impl GossipBlockSource {
    /// Create a new `GossipBlockSource` with the given peers and default config.
    pub fn new(peers: Vec<Arc<dyn UnicastPeer>>) -> Self {
        Self::with_config(peers, GossipBlockSourceConfig::default())
    }

    /// Create a new `GossipBlockSource` with the given peers and custom config.
    pub fn with_config(peers: Vec<Arc<dyn UnicastPeer>>, config: GossipBlockSourceConfig) -> Self {
        let peer_addrs = Arc::new(GossipPeersRetriever {
            addrs: StdMutex::new(peers.iter().map(|p| p.get_address().to_string()).collect()),
        });
        let peer_selector = StdMutex::new(create_peer_selector(peer_addrs));
        Self {
            peers,
            peer_selector,
            last_fetched_round: AtomicU64::new(0),
            config,
        }
    }

    /// Returns the number of peers currently configured.
    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Fetch a block from a single peer via WS unicast, returning both the
    /// decoded [`BlockResponse`] and the raw block msgpack bytes (for payset
    /// blob extraction).
    ///
    /// Mirrors Go's `wsFetcherClient.getBlockBytes()`, which wraps each
    /// fetch in its own `context.WithTimeout(ctx,
    /// CatchupGossipBlockFetchTimeoutSec)` (`catchup/universalFetcher.go`) —
    /// a bound scoped to this one request, independent of whatever timeout
    /// policy governs the connection generally.
    ///
    /// This calls [`UnicastPeer::request_with_timeout`] with
    /// [`GossipBlockSourceConfig::request_timeout`] rather than
    /// [`UnicastPeer::request`] (which would instead apply the peer's own
    /// connection-level default, set once at peer-construction time and
    /// shared by every request that peer ever sends — issue #1292).
    /// `request_with_timeout` cleans up its `RequestTracker` entry on
    /// expiry itself; do not wrap this call in an outer
    /// `tokio::time::timeout`, which would leak tracker entries instead.
    async fn fetch_from_peer(
        &self,
        peer: &dyn UnicastPeer,
        round: Round,
    ) -> std::result::Result<(BlockResponse, Vec<u8>), PeerFetchFailure> {
        fetch_from_peer(peer, round, self.config.request_timeout).await
    }
}

/// [`GossipBlockSource::fetch_from_peer`] with an explicit per-request
/// timeout, shared with [`CatchupFetchPass`].
async fn fetch_from_peer(
    peer: &dyn UnicastPeer,
    round: Round,
    request_timeout: Duration,
) -> std::result::Result<(BlockResponse, Vec<u8>), PeerFetchFailure> {
    let topics = make_block_request_topics(round.0);

    // Send the request and await the response, bounded by this call's
    // own configured timeout (not the peer's connection-level
    // default). `request_with_timeout` handles cleanup of pending
    // tracker state on expiry.
    let response_topics = peer
        .request_with_timeout(Tag::UniEnsBlockReq, topics, request_timeout)
        .await
        .map_err(|e| PeerFetchFailure {
            error: AlgoError::Network {
                message: format!(
                    "WS block request failed for round {} from peer {}: {}",
                    round,
                    peer.get_address(),
                    e
                ),
            },
            answered: false,
        })?;

    // Parse the response topics to get raw block+cert bytes.
    let data = parse_block_response(&response_topics)
        .map_err(|e| classify_parse_error(round, peer.get_address(), e))?;

    // Decode block+cert from their raw msgpack bytes. decode_block_cert
    // borrows the data, so we can move block_data into the return tuple
    // afterward — avoiding a clone.
    let response =
        decode_block_cert(&data.block_data, &data.cert_data, round).map_err(|error| {
            PeerFetchFailure {
                error: cannot_decode_block(round, peer.get_address(), error),
                answered: true,
            }
        })?;
    Ok((response, data.block_data))
}

impl GossipBlockSource {
    /// Fetch a block with retry/failover across available peers, returning
    /// both the decoded [`BlockResponse`] and the raw block msgpack bytes.
    ///
    /// This is the shared retry engine used by both [`BlockSource::get_block`]
    /// and [`get_block_with_raw_data`]. The raw bytes can be fed to
    /// [`algo_codec::extract_raw_payset_blobs_from_block`] for payset
    /// commitment verification.
    async fn fetch_with_retry(&self, round: Round) -> Result<(BlockResponse, Vec<u8>)> {
        if self.peers.is_empty() {
            return Err(AlgoError::Network {
                message: "no peers available for block fetch".into(),
            });
        }

        // Unlike round-robin (where each attempt was guaranteed a distinct
        // peer, so capping attempts at `peers.len()` made sense), ranked
        // selection offers no such guarantee: the ranker can legitimately
        // return the same (currently best-ranked, or only-untried-enough)
        // peer more than once before a failing peer's rank has moved far
        // enough to fall behind a reliable one — e.g. two peers landing in
        // the same rank bucket and being tie-broken at random. Capping
        // attempts at the peer count risked exhausting the retry budget on
        // the same bad peer twice while a good one sat untried. Use the
        // full configured attempt budget instead, decoupled from peer
        // count — closer to go's `catchupRetryLimit`, which is likewise
        // independent of how many peers are available.
        // ... but never fewer than the distinct peers the not-available
        // verdict needs (`min(pool, 2)`), or it could never be reached
        // (issue #1755).
        let attempts = self.config.max_peer_attempts.max(self.peers.len().min(2));
        // A `NotFound` ("peers lack the round") is only reported when
        // `not_available_is_verdict` says so; otherwise the other failure
        // (or an explanation of the insufficient evidence) is reported.
        let mut last_not_found: Option<AlgoError> = None;
        let mut last_other: Option<AlgoError> = None;
        let mut not_available: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut other_answers = false;

        for attempt in 0..attempts {
            // Ask the ranker for the next peer to try (lowest-rank
            // non-empty pool, ties broken at random) rather than cycling
            // through `peers` in a fixed order.
            let psp = {
                let mut selector = self
                    .peer_selector
                    .lock()
                    .expect("peer selector lock poisoned");
                selector.get_next_peer()
            };
            let psp = match psp {
                Ok(psp) => psp,
                Err(_) => {
                    // No peer pools available at all (e.g. every peer has
                    // been dropped from the retriever's live list).
                    break;
                }
            };
            let peer = match self.peers.iter().find(|p| p.get_address() == psp.peer_id) {
                Some(p) => Arc::clone(p),
                None => {
                    // Stale entry (peer removed since the selector last
                    // refreshed its pools) — try the next-ranked peer.
                    continue;
                }
            };

            debug!(
                round = %round,
                peer = peer.get_address(),
                attempt = attempt + 1,
                max_attempts = attempts,
                "requesting block via WS unicast (ranked selection)"
            );

            let started = Instant::now();
            match self.fetch_from_peer(peer.as_ref(), round).await {
                Ok((response, raw_block_data)) => {
                    // Mirrors go's `peerSelector.peerDownloadDurationToRank`
                    // + `rankPeer` call in `fetchAndWrite` on success: feed
                    // the observed download duration back into the ranker
                    // so a consistently fast peer is preferred next time.
                    let elapsed = started.elapsed();
                    let mut selector = self
                        .peer_selector
                        .lock()
                        .expect("peer selector lock poisoned");
                    let rank = selector.peer_download_duration_to_rank(&psp, elapsed);
                    selector.rank_peer(&psp, rank);
                    drop(selector);

                    self.last_fetched_round
                        .fetch_max(round.0, Ordering::Relaxed);
                    return Ok((response, raw_block_data));
                }
                Err(PeerFetchFailure { error: e, answered }) => {
                    warn!(
                        round = %round,
                        peer = peer.get_address(),
                        attempt = attempt + 1,
                        error = %e,
                        "WS block fetch failed, ranking peer down and trying next"
                    );
                    // Mirrors go's `peerSelector.rankPeer(psp,
                    // peerRankDownloadFailed)` on a failed fetch.
                    let mut selector = self
                        .peer_selector
                        .lock()
                        .expect("peer selector lock poisoned");
                    selector.rank_peer(&psp, PEER_RANK_DOWNLOAD_FAILED);
                    drop(selector);
                    if matches!(e, AlgoError::NotFound(_)) {
                        not_available.insert(peer.get_address().to_string());
                        last_not_found = Some(e);
                    } else {
                        other_answers |= answered;
                        last_other = Some(e);
                    }
                }
            }
        }

        let verdict =
            not_available_is_verdict(self.peers.len(), not_available.len(), other_answers);
        let last_not_found = last_not_found.map(|e| {
            if verdict {
                e
            } else {
                AlgoError::Network {
                    message: format!(
                        "block {round} not available from {} of {} peers, which is not \
                         enough to conclude it is gone ({e})",
                        not_available.len(),
                        self.peers.len()
                    ),
                }
            }
        });
        // A verdict outranks transport failures; otherwise the other failure
        // wins over the (insufficient) not-available evidence.
        let (first, second) = if verdict {
            (last_not_found, last_other)
        } else {
            (last_other, last_not_found)
        };
        Err(first.or(second).unwrap_or_else(|| AlgoError::Network {
            message: format!("all {attempts} peers failed for round {round}"),
        }))
    }

    /// Fetch a block with retry/failover, returning both the decoded response
    /// and the raw block msgpack bytes (for payset blob extraction).
    ///
    /// The raw bytes can be fed to [`algo_codec::extract_raw_payset_blobs_from_block`]
    /// to obtain the original wire-format STIB blobs for payset commitment verification.
    pub async fn get_block_with_raw_data(&self, round: Round) -> Result<(BlockResponse, Vec<u8>)> {
        self.fetch_with_retry(round).await
    }
}

// ---------------------------------------------------------------------------
// CatchupFetchPass: one catchup pass's peer selector (issue #2710)
// ---------------------------------------------------------------------------

/// Why one [`CatchupFetchPass::fetch_block`] attempt failed.
#[derive(Debug)]
pub enum PassFetchError {
    /// The pass's peer selector has no peer left to ask (go's
    /// `errCatchupNoPeer`): the pass ends.
    NoPeer,
    /// The peer answered that it does not have the round (go's
    /// `noBlockForRoundError`).
    NoBlockForRound(AlgoError),
    /// Any other failure (transport, timeout, undecodable or wrong block).
    Failed(AlgoError),
}

/// What the answer of one attempt was worth, for [`CatchupFetchPass::report`]:
/// go's ranks of `fetchAndWrite` (`catchup/service.go`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassFetchOutcome {
    /// A good block: ranked by the duration of the download.
    Valid,
    /// `peerRankInvalidDownload`
    Invalid,
    /// `peerRankDownloadFailed`
    Failed,
    /// `peerRankNoBlockForRound`
    NoBlock,
}

/// The peers one [`CatchupFetchPass`] attempt may pick from, by go's peer
/// class: what `net.GetPeers(class)` returns on a WS node
/// (`network/wsNetwork.go:531-575`), re-read on every attempt.
#[derive(Default)]
pub struct PassPeers {
    /// go's `PeersConnectedOut`: outgoing connections, fetched over WS.
    pub outgoing: Vec<Arc<dyn UnicastPeer>>,
    /// go's `PeersConnectedIn`: incoming connections, fetched over WS.
    pub incoming: Vec<Arc<dyn UnicastPeer>>,
    /// go's `PeersPhonebookRelays`: the phonebook's relay addresses
    /// (`phonebook.GetAddresses(1000, RelayRole)`), fetched over HTTP.
    pub relays: Vec<String>,
    /// go's `PeersPhonebookArchivalNodes`: the phonebook's archival
    /// addresses, fetched over HTTP.
    pub archival: Vec<String>,
}

impl PassPeers {
    /// Every peer as an outgoing connection: a transport without go's WS
    /// classes (the P2P leg) and the tests that only need one class.
    pub fn outgoing(peers: Vec<Arc<dyn UnicastPeer>>) -> Self {
        Self {
            outgoing: peers,
            ..Self::default()
        }
    }
}

/// The current [`PassPeers`] addresses, by class, for the pass's selector.
#[derive(Default)]
struct PassPeersRetriever {
    by_class: StdMutex<[Vec<String>; 4]>,
}

fn class_index(class: PeerClassKind) -> usize {
    match class {
        PeerClassKind::ConnectedOut => 0,
        PeerClassKind::PhonebookRelays => 1,
        PeerClassKind::PhonebookArchivalNodes => 2,
        PeerClassKind::ConnectedIn => 3,
    }
}

impl PeersRetriever for PassPeersRetriever {
    fn get_peers(&self, class: PeerClassKind) -> Vec<String> {
        self.by_class.lock().expect("pass peer lists lock poisoned")[class_index(class)].clone()
    }
}

/// How a pass fetches a block from a phonebook peer: go's `HTTPFetcher`
/// (`catchup/universalFetcher.go:212-288`).
enum PassHttp {
    /// A WS network's phonebook: `http://` addresses.
    Client {
        client: reqwest::Client,
        genesis_id: String,
    },
    /// A P2P network's peerstore (go `P2PNetwork.GetPeers(PeersPhonebookRelays)`
    /// -> `addrInfoToWsPeerCore`): the peer's HTTP client runs over libp2p
    /// `/http/1.1` streams, so the address is the peer's ID (issue #2750).
    Stream {
        transport: Arc<dyn crate::http_over_stream::HttpPeerTransport>,
        genesis_id: String,
        timeout: Duration,
    },
}

/// The peer selector of one catchup pass, shared by every round the pass
/// fetches.
///
/// go's `pipelinedFetch` makes ONE selector per pass
/// (`ps := createPeerSelector(s.net)`, `catchup/service.go:535`) and hands it
/// to every `fetchAndWrite` of the pass (`:571`). Each `fetchAndWrite`
/// attempt asks it for one peer (`getNextPeer`, `:337`), makes one request
/// (`innerFetch`, `:346`) and ranks the peer by the outcome (`:356-376`,
/// `:427-428`). A failing peer therefore exhausts its class's tolerance
/// (`classBasedPeerSelector.go:61-67`, `:107`) and the selector moves to the
/// next class (`createPeerSelector`, `service.go:930-959`: connected out, the
/// phonebook relays over HTTP, archival nodes, connected in, issue #2723);
/// once no class has a peer `getNextPeer` fails, which ends the pass
/// (`errCatchupNoPeer`, `service.go:337-340`, `:584-587`) until the next one
/// (issue #2710). [`Self::fetch_block_from`] is one such attempt; a new pass
/// is a new `CatchupFetchPass`.
pub struct CatchupFetchPass {
    /// go's `net.GetPeers`, re-read on every attempt (`refreshAvailablePeers`).
    peer_addrs: Arc<PassPeersRetriever>,
    selector: StdMutex<ClassBasedPeerSelector>,
    /// go's `CatchupGossipBlockFetchTimeoutSec` (`universalFetcher.go:133`).
    request_timeout: Duration,
    /// `None`: no HTTP fetch (the phonebook classes are never fed).
    http: Option<PassHttp>,
    /// The peer of each round's last attempt and how long it took, until
    /// [`Self::report`] ranks it.
    asked: StdMutex<HashMap<Round, (PeerSelectorPeer, Duration)>>,
}

impl CatchupFetchPass {
    /// A fresh pass: go's `createPeerSelector` (`catchup/service.go:930-959`).
    pub fn new(request_timeout: Duration) -> Self {
        let peer_addrs = Arc::new(PassPeersRetriever::default());
        let selector = StdMutex::new(create_peer_selector(
            peer_addrs.clone() as Arc<dyn PeersRetriever>
        ));
        Self {
            peer_addrs,
            selector,
            request_timeout,
            http: None,
            asked: StdMutex::new(HashMap::new()),
        }
    }

    /// Fetch the phonebook classes' blocks over HTTP from `genesis_id`'s
    /// block service, each request bounded by `http_timeout`, go's
    /// `CatchupHTTPBlockFetchTimeoutSec` (`universalFetcher.go:233`).
    pub fn with_http(mut self, genesis_id: impl Into<String>, http_timeout: Duration) -> Self {
        // A client that cannot be built (no TLS backend) leaves the HTTP
        // classes empty, as a node without an HTTP client has none.
        self.http = reqwest::Client::builder()
            .timeout(http_timeout)
            .build()
            .ok()
            .map(|client| PassHttp::Client {
                client,
                genesis_id: genesis_id.into(),
            });
        self
    }

    /// [`Self::with_http`] for a P2P network: the phonebook classes' peers
    /// are libp2p peer IDs, and each request is one `/http/1.1` stream opened
    /// through `transport`, bounded by `http_timeout` (go's
    /// `CatchupHTTPBlockFetchTimeoutSec`, issue #2750).
    pub fn with_stream_http(
        mut self,
        transport: Arc<dyn crate::http_over_stream::HttpPeerTransport>,
        genesis_id: impl Into<String>,
        http_timeout: Duration,
    ) -> Self {
        self.http = Some(PassHttp::Stream {
            transport,
            genesis_id: genesis_id.into(),
            timeout: http_timeout,
        });
        self
    }

    /// [`Self::fetch_block_from`] with every peer an outgoing connection.
    pub async fn fetch_block(
        &self,
        peers: Vec<Arc<dyn UnicastPeer>>,
        round: Round,
    ) -> std::result::Result<(BlockResponse, Vec<u8>), PassFetchError> {
        self.fetch_block_from(PassPeers::outgoing(peers), round)
            .await
    }

    /// Rank the peer of the last attempt for `round`: go's
    /// `peerSelector.rankPeer(psp, ..)`. go ranks a good download only once
    /// the certificate has authenticated the block, which the caller knows
    /// (issue #2947). Without an attempt to rank it does nothing.
    pub fn report(&self, round: Round, outcome: PassFetchOutcome) {
        let asked = self
            .asked
            .lock()
            .expect("asked peers lock poisoned")
            .remove(&round);
        let Some((psp, elapsed)) = asked else {
            return;
        };
        let mut selector = self.selector.lock().expect("peer selector lock poisoned");
        let rank = match outcome {
            // go: `peerDownloadDurationToRank` + `rankPeer` (`service.go:427-428`)
            PassFetchOutcome::Valid => selector.peer_download_duration_to_rank(&psp, elapsed),
            PassFetchOutcome::Invalid => PEER_RANK_INVALID_DOWNLOAD,
            PassFetchOutcome::Failed => PEER_RANK_DOWNLOAD_FAILED,
            PassFetchOutcome::NoBlock => PEER_RANK_NO_BLOCK_FOR_ROUND,
        };
        selector.rank_peer(&psp, rank);
    }

    /// One attempt of go's `fetchAndWrite` loop for `round`: pick the
    /// best-ranked peer of the first class that has one and ask it once.
    /// [`Self::report`] ranks it.
    pub async fn fetch_block_from(
        &self,
        peers: PassPeers,
        round: Round,
    ) -> std::result::Result<(BlockResponse, Vec<u8>), PassFetchError> {
        self.fetch_block_from_peer(peers, round).await.0
    }

    /// [`Self::fetch_block_from`], also naming the peer that was asked: go's
    /// `psp.Peer`, the key of `fetchAndWrite`'s per-peer "no block" count
    /// (`catchup/service.go:301`, `:365-369`, issue #2729). A connected peer
    /// and the same address's HTTP block service are different peers in go
    /// (a `wsPeer` and an `HTTPPeer`), so the class is part of the name.
    /// `None` when no peer was picked.
    pub async fn fetch_block_from_peer(
        &self,
        peers: PassPeers,
        round: Round,
    ) -> (
        std::result::Result<(BlockResponse, Vec<u8>), PassFetchError>,
        Option<String>,
    ) {
        let mut asked = None;
        let result = self.attempt(peers, round, &mut asked).await;
        (result, asked)
    }

    async fn attempt(
        &self,
        peers: PassPeers,
        round: Round,
        asked: &mut Option<String>,
    ) -> std::result::Result<(BlockResponse, Vec<u8>), PassFetchError> {
        {
            let addrs = |list: &[Arc<dyn UnicastPeer>]| -> Vec<String> {
                list.iter().map(|p| p.get_address().to_string()).collect()
            };
            let http = self.http.is_some();
            let mut by_class = self
                .peer_addrs
                .by_class
                .lock()
                .expect("pass peer lists lock poisoned");
            by_class[class_index(PeerClassKind::ConnectedOut)] = addrs(&peers.outgoing);
            by_class[class_index(PeerClassKind::ConnectedIn)] = addrs(&peers.incoming);
            by_class[class_index(PeerClassKind::PhonebookRelays)] = if http {
                peers.relays.clone()
            } else {
                Vec::new()
            };
            by_class[class_index(PeerClassKind::PhonebookArchivalNodes)] = if http {
                peers.archival.clone()
            } else {
                Vec::new()
            };
        }
        // go: `psp, getPeerErr := peerSelector.getNextPeer()` (`service.go:337`)
        let psp = self
            .selector
            .lock()
            .expect("peer selector lock poisoned")
            .get_next_peer()
            .map_err(|_| PassFetchError::NoPeer)?;
        *asked = Some(format!("{:?} {}", psp.peer_class, psp.peer_id));
        let started = Instant::now();
        // go `universalBlockFetcher.fetchBlock` (`universalFetcher.go:55-97`):
        // a connected peer is asked over WS, a phonebook peer over HTTP.
        let result = match psp.peer_class {
            PeerClassKind::ConnectedOut | PeerClassKind::ConnectedIn => {
                let list = if psp.peer_class == PeerClassKind::ConnectedOut {
                    &peers.outgoing
                } else {
                    &peers.incoming
                };
                let Some(peer) = list.iter().find(|p| p.get_address() == psp.peer_id) else {
                    // The selector refreshed from this very list, so it only
                    // names a listed peer; treat the impossible case as go's
                    // no-peer.
                    return Err(PassFetchError::NoPeer);
                };
                fetch_from_peer(peer.as_ref(), round, self.request_timeout).await
            }
            PeerClassKind::PhonebookRelays | PeerClassKind::PhonebookArchivalNodes => {
                let Some(http) = &self.http else {
                    return Err(PassFetchError::NoPeer);
                };
                fetch_over_http(http, &psp.peer_id, round).await
            }
        };
        self.asked
            .lock()
            .expect("asked peers lock poisoned")
            .insert(round, (psp.clone(), started.elapsed()));
        result.map_err(|PeerFetchFailure { error, .. }| {
            if matches!(error, AlgoError::NotFound(_)) {
                debug!("peer {} has no block for round {round}", psp.peer_id);
                PassFetchError::NoBlockForRound(error)
            } else {
                warn!(
                    "catchup block fetch for round {round} from peer {} failed: {error}",
                    psp.peer_id
                );
                PassFetchError::Failed(error)
            }
        })
    }
}

/// The root URL of a phonebook address (go `HTTPPAddressBoundTransport`). One
/// that does not parse is left for the client to refuse.
fn http_root_url(addr: &str) -> String {
    algo_types::go_url::http_peer_url(addr, "").unwrap_or_else(|_| addr.to_string())
}

/// go's `HTTPFetcher.getBlockBytes` (`catchup/universalFetcher.go:225-288`)
/// followed by `processBlockBytes` (`:100-118`): a 404 is
/// `noBlockForRoundError` (`NotFound` here), any other failure is a failed
/// download, and the body is decoded as one `EncodedBlockCert` whose block
/// and certificate rounds must be the requested round.
async fn fetch_over_http(
    http: &PassHttp,
    addr: &str,
    round: Round,
) -> std::result::Result<(BlockResponse, Vec<u8>), PeerFetchFailure> {
    let (root, fetched) = match http {
        PassHttp::Client { client, genesis_id } => {
            let root = http_root_url(addr);
            let fetcher = crate::HttpBlockFetcher::with_client(client.clone(), &root, genesis_id);
            let fetched = fetcher.fetch_block(round.0).await;
            (root, fetched)
        }
        PassHttp::Stream {
            transport,
            genesis_id,
            timeout,
        } => {
            let fetched = crate::fetch_block_over_stream(
                transport.as_ref(),
                addr,
                genesis_id,
                round.0,
                *timeout,
            )
            .await;
            (addr.to_string(), fetched)
        }
    };
    let body = fetched.map_err(|e| match e {
        crate::HttpBlockFetchError::BlockNotAvailable { .. } => PeerFetchFailure {
            error: AlgoError::NotFound(format!(
                "no block available for round {round} from peer {root}"
            )),
            answered: true,
        },
        e => PeerFetchFailure {
            error: AlgoError::Network {
                message: format!(
                    "HTTP block request failed for round {round} from peer {root}: {e}"
                ),
            },
            answered: false,
        },
    })?;
    let response = decode_http_block_cert(&body, round).map_err(|error| PeerFetchFailure {
        error: cannot_decode_block(round, &root, error),
        answered: true,
    })?;
    let block_bytes = block_value_bytes(&body).unwrap_or_default();
    Ok((response, block_bytes))
}

/// go's `processBlockBytes` (`catchup/universalFetcher.go:100-118`) for one
/// HTTP body: `protocol.Decode` into `rpcs.EncodedBlockCert`, then the block
/// round, then the certificate round, which a missing certificate leaves 0.
fn decode_http_block_cert(body: &[u8], expected_round: Round) -> Result<BlockResponse> {
    let response = algo_codec::decode_block_response(body)?;
    if response.block.round != expected_round {
        return Err(AlgoError::WrongBlockFromPeer {
            expected: expected_round.0,
            got: response.block.round.0,
        });
    }
    let cert_round = response.cert.as_ref().map_or(0, cert_round_of);
    if cert_round != expected_round.0 {
        return Err(AlgoError::WrongCertFromPeer {
            expected: expected_round.0,
            got: cert_round,
        });
    }
    Ok(response)
}

/// The `rnd` of a certificate value, 0 when the key is absent (go omits a
/// zero round).
fn cert_round_of(cert: &rmpv::Value) -> u64 {
    cert.as_map()
        .and_then(|entries| {
            entries.iter().find_map(|(k, v)| {
                if k.as_str() == Some("rnd") {
                    v.as_u64()
                } else {
                    None
                }
            })
        })
        .unwrap_or(0)
}

/// The raw bytes of the `block` value of a `{"block", "cert"}` body, as a WS
/// block service sends them in their own topic.
fn block_value_bytes(body: &[u8]) -> Option<Vec<u8>> {
    // The map header: fixmap, map16 or map32.
    let (len, header) = match *body.first()? {
        m @ 0x80..=0x8f => (usize::from(m & 0x0f), 1),
        0xde => (
            usize::from(u16::from_be_bytes(body.get(1..3)?.try_into().ok()?)),
            3,
        ),
        0xdf => (
            u32::from_be_bytes(body.get(1..5)?.try_into().ok()?) as usize,
            5,
        ),
        _ => return None,
    };
    let mut cursor = std::io::Cursor::new(body);
    cursor.set_position(header);
    for _ in 0..len {
        let key = rmpv::decode::read_value(&mut cursor).ok()?;
        let start = cursor.position() as usize;
        rmpv::decode::read_value(&mut cursor).ok()?;
        if key.as_str() == Some("block") {
            return Some(body[start..cursor.position() as usize].to_vec());
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Conversion helpers
// ---------------------------------------------------------------------------

/// Frame a [`decode_block_cert`] failure for `round` from `peer` as go's
/// `processBlockBytes` does: a decode failure becomes
/// [`AlgoError::CannotDecodeBlock`] (go's `errCannotDecodeBlock`, whose text
/// keeps the decoder's detail); the wrong-round verdicts are go's own
/// `errWrongBlockFromPeer` / `errWrongCertFromPeer` and are returned as they
/// are.
pub fn cannot_decode_block(round: Round, peer: &str, error: AlgoError) -> AlgoError {
    match error {
        e @ (AlgoError::WrongBlockFromPeer { .. } | AlgoError::WrongCertFromPeer { .. }) => e,
        e => AlgoError::CannotDecodeBlock {
            round: round.0,
            peer: peer.to_string(),
            source: Box::new(e),
        },
    }
}

/// Decode separate block and certificate msgpack blobs into a [`BlockResponse`],
/// checking both against the round that was actually requested.
///
/// In the WS protocol the block and cert arrive as distinct topic values
/// (unlike the REST API which wraps them in a `{block: ..., cert: ...}`
/// envelope). This function decodes each independently and assembles the
/// response struct.
///
/// Mirrors go's `processBlockBytes(fetchedBuf, r, peerAddr)`
/// (`catchup/universalFetcher.go`): after decoding, the block's round is
/// checked against the requested round first (`errWrongBlockFromPeer` /
/// [`AlgoError::WrongBlockFromPeer`] on mismatch), then the certificate's
/// round (`errWrongCertFromPeer` / [`AlgoError::WrongCertFromPeer`]). A
/// wrong-round response here is caught at the fetch/decode layer with a
/// typed error, in addition to (not instead of) `sync_cert`'s later
/// digest-mismatch safety net in `algo_ledger::CatchupService`, which still
/// guards against a peer that answers with the *correct* round but the
/// *wrong* block content.
///
/// An empty `cert_data` decodes to `cert: None` with no round check, since
/// some callers (and the `decode_block_cert_empty_cert` test) intentionally
/// omit certificate data; go's `processBlockBytes` has no such no-cert path
/// because `EncodedBlockCert`'s `Certificate` field is always present.
pub fn decode_block_cert(
    block_data: &[u8],
    cert_data: &[u8],
    expected_round: Round,
) -> Result<BlockResponse> {
    // Decode the block.
    let block = decode_block(block_data)?;

    if block.round != expected_round {
        return Err(AlgoError::WrongBlockFromPeer {
            expected: expected_round.0,
            got: block.round.0,
        });
    }

    // Decode the certificate as an opaque msgpack Value (same representation
    // used by BlockResponse::cert from the REST path).
    let cert: Option<rmpv::Value> = if cert_data.is_empty() {
        None
    } else {
        let val = rmpv::decode::read_value(&mut &cert_data[..]).map_err(|e| AlgoError::Codec {
            source: Box::new(e),
            context: "failed to decode certificate from msgpack".into(),
        })?;
        Some(val)
    };

    if let Some(ref cert_val) = cert {
        // The certificate round is encoded under the "rnd" key (see
        // algo_network::Certificate's `#[serde(rename = "rnd", ...
        // skip_serializing_if = "is_default_round")]`), and — like the
        // block header's own round field — is omitted from the wire
        // encoding entirely when it is the default (round 0), so a missing
        // key means round 0, not "no round present to check".
        let cert_round = cert_val
            .as_map()
            .and_then(|entries| {
                entries.iter().find_map(|(k, v)| {
                    if k.as_str() == Some("rnd") {
                        v.as_u64()
                    } else {
                        None
                    }
                })
            })
            .unwrap_or(0);
        if cert_round != expected_round.0 {
            return Err(AlgoError::WrongCertFromPeer {
                expected: expected_round.0,
                got: cert_round,
            });
        }
    }

    Ok(BlockResponse { block, cert })
}

// ---------------------------------------------------------------------------
// BlockSource implementation
// ---------------------------------------------------------------------------

#[async_trait]
impl BlockSource for GossipBlockSource {
    async fn get_block_raw(&self, round: Round) -> Result<Vec<u8>> {
        // For the gossip path we don't have a single "raw" blob in the REST
        // envelope format. Instead, fetch the block and re-encode it. This is
        // less efficient than the REST path but satisfies the trait contract.
        let block_response = self.get_block(round).await?;
        algo_codec::to_vec_named_str_preserving(&block_response).map_err(|e| AlgoError::Codec {
            source: Box::new(e),
            context: format!("re-encoding block response for round {round}"),
        })
    }

    async fn get_block(&self, round: Round) -> Result<BlockResponse> {
        self.fetch_with_retry(round).await.map(|(resp, _)| resp)
    }

    async fn get_status(&self) -> Result<NodeStatus> {
        // For gossip-only mode we don't have a REST status endpoint.
        // Return a synthetic status based on the last successfully fetched round.
        let last_round = self.last_fetched_round.load(Ordering::Relaxed);
        Ok(NodeStatus {
            last_round,
            next_version_supported: true,
            ..NodeStatus::default()
        })
    }

    async fn wait_for_round(&self, round: Round) -> Result<NodeStatus> {
        // Poll with backoff until we can successfully fetch the target round.
        let deadline = tokio::time::Instant::now() + self.config.max_wait;

        loop {
            // Check if the round is already known from prior fetches.
            let current = self.last_fetched_round.load(Ordering::Relaxed);
            if current >= round.0 {
                return self.get_status().await;
            }

            // Try fetching the block at `round`.
            match self.get_block(round).await {
                Ok(_) => return self.get_status().await,
                Err(e) => {
                    if tokio::time::Instant::now() >= deadline {
                        return Err(AlgoError::Network {
                            message: format!(
                                "timed out waiting for round {} after {:?}: {}",
                                round, self.config.max_wait, e
                            ),
                        });
                    }
                    debug!(
                        round = %round,
                        error = %e,
                        backoff_ms = self.config.poll_backoff.as_millis() as u64,
                        "round not yet available, retrying"
                    );
                    tokio::time::sleep(self.config.poll_backoff).await;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use algo_network::errors::PeerError;
    use algo_network::topics::{
        Topic, Topics, BLOCK_DATA_KEY, CERT_DATA_KEY, ERROR_KEY, LATEST_ROUND_KEY,
    };
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;
    use std::time::Duration;

    // -- Mock UnicastPeer ---------------------------------------------------

    /// A configurable mock peer for testing.
    struct MockPeer {
        addr: String,
        /// Responses to serve, keyed by round. Each entry is consumed on use.
        responses: Mutex<std::collections::HashMap<u64, MockResponse>>,
        /// Number of times `request()` was invoked on this peer — used to
        /// assert which peer the ranked selector actually chose.
        request_count: AtomicUsize,
        /// If `true`, every request fails with `ConnectionClosed` regardless
        /// of `responses`, simulating a consistently unreliable peer.
        always_fail: bool,
        /// If set, every request is answered with these `(block, cert)`
        /// topic values, whatever the round (never consumed).
        always_answer: Option<(Vec<u8>, Vec<u8>)>,
    }

    enum MockResponse {
        /// Successful response with block + cert topic data.
        Success {
            block_data: Vec<u8>,
            cert_data: Vec<u8>,
        },
        /// Peer returns an error topic.
        ServiceError(String),
        /// Peer request itself fails (e.g. connection closed).
        RequestError(PeerError),
    }

    impl MockPeer {
        fn new(addr: &str) -> Self {
            Self {
                addr: addr.to_string(),
                responses: Mutex::new(std::collections::HashMap::new()),
                request_count: AtomicUsize::new(0),
                always_fail: false,
                always_answer: None,
            }
        }

        /// Answers every request with `block_data` / `cert_data`.
        fn always_answering(mut self, block_data: Vec<u8>, cert_data: Vec<u8>) -> Self {
            self.always_answer = Some((block_data, cert_data));
            self
        }

        fn with_success(self, round: u64, block_data: Vec<u8>, cert_data: Vec<u8>) -> Self {
            self.responses.lock().unwrap().insert(
                round,
                MockResponse::Success {
                    block_data,
                    cert_data,
                },
            );
            self
        }

        fn with_service_error(self, round: u64, msg: &str) -> Self {
            self.responses
                .lock()
                .unwrap()
                .insert(round, MockResponse::ServiceError(msg.to_string()));
            self
        }

        fn with_request_error(self, round: u64, err: PeerError) -> Self {
            self.responses
                .lock()
                .unwrap()
                .insert(round, MockResponse::RequestError(err));
            self
        }

        /// Marks this peer as consistently unreliable: every `request()`
        /// call fails, regardless of which round is requested or what's in
        /// `responses`.
        fn always_failing(mut self) -> Self {
            self.always_fail = true;
            self
        }

        fn request_count(&self) -> usize {
            self.request_count.load(Ordering::Relaxed)
        }
    }

    impl algo_network::gossip_node::Peer for MockPeer {
        fn get_address(&self) -> &str {
            &self.addr
        }

        fn get_connection_latency(&self) -> Duration {
            Duration::ZERO
        }

        fn routing_addr(&self) -> &[u8] {
            &[]
        }
    }

    #[async_trait]
    impl UnicastPeer for MockPeer {
        async fn request(
            &self,
            _tag: Tag,
            topics: Topics,
        ) -> std::result::Result<Topics, PeerError> {
            self.request_count.fetch_add(1, Ordering::Relaxed);

            if self.always_fail {
                return Err(PeerError::ConnectionClosed);
            }
            if let Some((block_data, cert_data)) = &self.always_answer {
                return Ok(Topics::from_vec(vec![
                    Topic::new(BLOCK_DATA_KEY, block_data.clone()),
                    Topic::new(CERT_DATA_KEY, cert_data.clone()),
                ]));
            }

            // Extract the round from the request topics.
            let round_bytes = topics
                .get_value("roundKey")
                .expect("request missing roundKey");
            let round =
                algo_network::block_fetcher::decode_round_from_uvarint(round_bytes).unwrap();

            let mut map = self.responses.lock().unwrap();
            let response = map.remove(&round);
            drop(map);

            match response {
                Some(MockResponse::Success {
                    block_data,
                    cert_data,
                }) => {
                    let resp = Topics::from_vec(vec![
                        Topic::new(BLOCK_DATA_KEY, block_data),
                        Topic::new(CERT_DATA_KEY, cert_data),
                    ]);
                    Ok(resp)
                }
                Some(MockResponse::ServiceError(msg)) => {
                    // A real service's not-available answer carries `latest`.
                    let mut topics = vec![Topic::new(ERROR_KEY, msg.clone().into_bytes())];
                    if msg.contains("requested block is not available") {
                        topics.push(Topic::new(LATEST_ROUND_KEY, 0u64.to_be_bytes().to_vec()));
                    }
                    Ok(Topics::from_vec(topics))
                }
                Some(MockResponse::RequestError(e)) => Err(e),
                None => {
                    // Default: return a service error for unknown rounds.
                    let resp = Topics::from_vec(vec![
                        Topic::new(ERROR_KEY, b"requested block is not available".to_vec()),
                        Topic::new(LATEST_ROUND_KEY, 0u64.to_be_bytes().to_vec()),
                    ]);
                    Ok(resp)
                }
            }
        }

        async fn respond(
            &self,
            _request_hash: u64,
            _topics: Topics,
        ) -> std::result::Result<(), PeerError> {
            Ok(())
        }
    }

    // -- Helper: create a minimal valid block msgpack -----------------------

    /// Create a minimal Block encoded as msgpack with the given round number.
    fn make_block_msgpack(round: u64) -> Vec<u8> {
        let json = serde_json::json!({
            "rnd": round
        });
        // Parse JSON into a Block then encode as msgpack.
        let block: algo_types::Block = serde_json::from_value(json).expect("mock block");
        rmp_serde::to_vec_named(&block).expect("msgpack encode")
    }

    /// Create a minimal Certificate for a specific round, encoded as
    /// msgpack. `round: 0` encodes to the same empty-map form as
    /// `Certificate::default()` (the "rnd" key is omitted when zero) —
    /// every call site must pass the round it will actually request, since
    /// [`decode_block_cert`] now checks the certificate's round against the
    /// requested round (issue #1504 row 5).
    fn make_cert_msgpack_for_round(round: u64) -> Vec<u8> {
        let cert = algo_network::Certificate {
            round: Round(round),
            ..Default::default()
        };
        rmp_serde::to_vec_named(&cert).expect("msgpack encode cert")
    }

    // -- decode_block_cert tests -------------------------------------------

    #[test]
    fn decode_block_cert_success() {
        let block_bytes = make_block_msgpack(42);
        let cert_bytes = make_cert_msgpack_for_round(42);

        let resp = decode_block_cert(&block_bytes, &cert_bytes, Round(42)).unwrap();
        assert_eq!(resp.block.round.0, 42);
        assert!(resp.cert.is_some());
    }

    #[test]
    fn decode_block_cert_empty_cert() {
        let block_bytes = make_block_msgpack(10);
        let cert_bytes = Vec::new();

        let resp = decode_block_cert(&block_bytes, &cert_bytes, Round(10)).unwrap();
        assert_eq!(resp.block.round.0, 10);
        assert!(resp.cert.is_none());
    }

    #[test]
    fn decode_block_cert_invalid_block() {
        let result = decode_block_cert(b"not-valid-msgpack", b"", Round(0));
        assert!(result.is_err());
    }

    /// Mirrors go's `TestProcessBlockBytesErrors`
    /// (`catchup/universalFetcher_test.go`): a block whose round matches the
    /// request but whose certificate round does not should fail with a
    /// typed `errWrongCertFromPeer`-equivalent, and a block whose own round
    /// does not match should fail with a typed `errWrongBlockFromPeer`-
    /// equivalent, distinguishable from each other and from a plain decode
    /// failure.
    #[test]
    fn decode_block_cert_wrong_cert_round() {
        // Block is for round 22 (matches the request); cert is for a
        // different round (5) — go's "Check for cert error" case.
        let block_bytes = make_block_msgpack(22);
        let cert_bytes = make_cert_msgpack_for_round(5);

        let err = decode_block_cert(&block_bytes, &cert_bytes, Round(22)).unwrap_err();
        match err {
            AlgoError::WrongCertFromPeer { expected, got } => {
                assert_eq!(expected, 22);
                assert_eq!(got, 5);
            }
            other => panic!("expected AlgoError::WrongCertFromPeer, got {other:?}"),
        }
    }

    #[test]
    fn decode_block_cert_wrong_block_round() {
        // Block is for round 22; the request was for round 20 — go's
        // "Check for round error" case.
        let block_bytes = make_block_msgpack(22);
        let cert_bytes = make_cert_msgpack_for_round(22);

        let err = decode_block_cert(&block_bytes, &cert_bytes, Round(20)).unwrap_err();
        match err {
            AlgoError::WrongBlockFromPeer { expected, got } => {
                assert_eq!(expected, 20);
                assert_eq!(got, 22);
            }
            other => panic!("expected AlgoError::WrongBlockFromPeer, got {other:?}"),
        }
    }

    // -- GossipBlockSource tests -------------------------------------------

    #[tokio::test]
    async fn no_peers_returns_error() {
        let src = GossipBlockSource::new(vec![]);
        let result = src.get_block(Round(1)).await;
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("no peers"),
            "expected 'no peers' error, got: {err_msg}"
        );
    }

    #[tokio::test]
    async fn successful_single_peer_fetch() {
        let block_bytes = make_block_msgpack(5);
        let cert_bytes = make_cert_msgpack_for_round(5);

        let peer =
            Arc::new(MockPeer::new("10.0.0.1:4160").with_success(5, block_bytes, cert_bytes));

        let src = GossipBlockSource::new(vec![peer as Arc<dyn UnicastPeer>]);
        let resp = src.get_block(Round(5)).await.unwrap();
        assert_eq!(resp.block.round.0, 5);
    }

    /// Split a `{"block", "cert"}` response body into the raw `block` and
    /// `cert` values, as a WS block service sends them in separate topics.
    fn split_block_cert(body: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let value = rmpv::decode::read_value(&mut &body[..]).expect("response map");
        let field = |name: &str| {
            let (_, v) = value
                .as_map()
                .expect("response map")
                .iter()
                .find(|(k, _)| k.as_str() == Some(name))
                .expect("response field");
            let mut out = Vec::new();
            rmpv::encode::write_value(&mut out, v).expect("re-encode");
            out
        };
        (field("block"), field("cert"))
    }

    /// Issue #2442: a block that fails to decode (aramidmain round 23132701,
    /// a payment note of 8535 bytes against the built-in `MaxTxnNoteBytes`
    /// bound 4096) must be reported like go's `errCannotDecodeBlock`
    /// (`catchup/universalFetcher.go`): `processBlockBytes: cannot decode
    /// block <r> from peer <p>: <decoder error>`, not just `codec error:
    /// rmp_decode`.
    #[tokio::test]
    async fn undecodable_block_error_names_round_peer_and_decoder_detail() {
        const ROUND: u64 = 23_132_701;
        let body = include_bytes!(
            "../../../core/algo-codec/tests/fixtures/aramidmain/block_23132701.msgpack"
        );
        let (block_bytes, cert_bytes) = split_block_cert(body);
        let peer: Arc<dyn UnicastPeer> =
            Arc::new(MockPeer::new("relay-a:4160").with_success(ROUND, block_bytes, cert_bytes));
        let src = GossipBlockSource::new(vec![peer]);

        let err = src.get_block(Round(ROUND)).await.unwrap_err().to_string();
        assert!(
            err.starts_with(
                "processBlockBytes: cannot decode block 23132701 from peer relay-a:4160: "
            ),
            "go's errCannotDecodeBlock shape: {err}"
        );
        assert!(
            err.contains("length 8535 exceeds the allocation bound 4096"),
            "the decoder's own detail is kept: {err}"
        );
    }

    /// Drive one go `fetchAndWrite` loop (`catchup/service.go:304-388`) for
    /// `round` through `pass`: attempt after attempt, up to
    /// `catchupRetryLimit` (500), until the pass's selector has no peer left.
    /// Returns the number of attempts that reached a peer and whether the
    /// loop ended on `NoPeer`.
    async fn drive_fetch_and_write(
        pass: &CatchupFetchPass,
        peers: &[Arc<dyn UnicastPeer>],
        round: u64,
    ) -> (usize, bool) {
        let mut attempts = 0;
        for _ in 0..500 {
            match pass.fetch_block(peers.to_vec(), Round(round)).await {
                Err(PassFetchError::NoPeer) => return (attempts, true),
                Err(PassFetchError::Failed(_)) => {
                    pass.report(Round(round), PassFetchOutcome::Failed);
                    attempts += 1
                }
                Err(PassFetchError::NoBlockForRound(_)) => {
                    pass.report(Round(round), PassFetchOutcome::NoBlock);
                    attempts += 1
                }
                Ok(_) => panic!("round {round} must not decode"),
            }
        }
        (attempts, false)
    }

    /// Issue #2710: a peer whose block answers never decode (the array form
    /// of the `block` struct) is asked at go's pace. go keeps ONE peer
    /// selector for the whole pass (`ps := createPeerSelector(s.net)`,
    /// `catchup/service.go:535`); each failed attempt ranks the peer
    /// `peerRankDownloadFailed` (`:356`, `:376`), which counts as a class
    /// failure (`classBasedPeerSelector.go:61-63`); the fourth failure exceeds
    /// the `PeersConnectedOut` tolerance 3 (`service.go:936`), so
    /// `getNextPeer` skips that class while the empty classes are not yet
    /// disabled and returns `errPeerSelectorNoPeerPoolsAvailable`
    /// (`classBasedPeerSelector.go:106-134`); `fetchAndWrite` returns
    /// `errCatchupNoPeer` (`service.go:337-340`) and the pass ends. algod-rust
    /// built a new selector (5 attempts) for every fetch and asked the peer
    /// about 170 times a second.
    #[tokio::test]
    async fn a_pass_stops_asking_an_undecodable_peer_at_the_class_tolerance() {
        // A msgpack array (fixarray of one) where go decodes a map.
        let array_block = vec![0x91, 0x01];
        let peer = Arc::new(
            MockPeer::new("phase6-afp-proxy:4161")
                .always_answering(array_block, make_cert_msgpack_for_round(1)),
        );
        let peers = vec![peer.clone() as Arc<dyn UnicastPeer>];

        let pass = CatchupFetchPass::new(Duration::from_secs(4));
        let (attempts, no_peer) = drive_fetch_and_write(&pass, &peers, 1).await;
        assert!(
            no_peer,
            "the pass must run out of peers, not retry {attempts} times"
        );
        assert_eq!(
            attempts, 4,
            "tolerance 3: the fourth failure disables the class"
        );
        assert_eq!(peer.request_count(), 4);

        // The other rounds of the same pass share the selector: no request.
        let (attempts, no_peer) = drive_fetch_and_write(&pass, &peers, 2).await;
        assert!(no_peer);
        assert_eq!(attempts, 0);
        assert_eq!(peer.request_count(), 4);

        // The next pass (go: the next `pipelinedFetch`) starts afresh.
        let next = CatchupFetchPass::new(Duration::from_secs(4));
        let (attempts, no_peer) = drive_fetch_and_write(&next, &peers, 1).await;
        assert!(no_peer);
        assert_eq!(attempts, 4);
        assert_eq!(peer.request_count(), 8);
    }

    /// Issue #2710: a "no such block" answer ranks the peer
    /// `peerRankNoBlockForRound` (`catchup/service.go:357-359`), which counts
    /// as a class failure as well (`rank >= peerRankNoBlockForRound`,
    /// `classBasedPeerSelector.go:61`), so a pass at the tip of a one-peer
    /// node also ends after four answers.
    #[tokio::test]
    async fn no_block_answers_also_end_the_pass_at_the_class_tolerance() {
        let peer = Arc::new(MockPeer::new("relay:4161"));
        let peers = vec![peer.clone() as Arc<dyn UnicastPeer>];
        let pass = CatchupFetchPass::new(Duration::from_secs(4));
        let first = pass.fetch_block(peers.clone(), Round(9)).await;
        assert!(
            matches!(first, Err(PassFetchError::NoBlockForRound(_))),
            "one peer's not-available answer is go's noBlockForRoundError: {first:?}"
        );
        pass.report(Round(9), PassFetchOutcome::NoBlock);
        let (attempts, no_peer) = drive_fetch_and_write(&pass, &peers, 9).await;
        assert!(no_peer);
        assert_eq!(attempts + 1, 4);
        assert_eq!(peer.request_count(), 4);
    }

    // -- Issue #2723: go's peer classes, the phonebook relays over HTTP -----

    /// A go block-service answer (`{"block", "cert"}`, `EncodedBlockCert`)
    /// and the round it carries.
    fn go_block_body() -> (Vec<u8>, u64) {
        let body =
            include_bytes!("../../../core/algo-codec/tests/fixtures/block_5.msgpack").to_vec();
        let round = algo_codec::decode_block_response(&body)
            .expect("fixture decodes")
            .block
            .round
            .0;
        (body, round)
    }

    /// A block service at `/v1/test-v1/block/{round base36}`, go's
    /// `rpcs.FormatBlockQuery`, answering `status` with `body`.
    async fn http_block_service(round: u64, status: u16, body: Vec<u8>) -> wiremock::MockServer {
        use wiremock::matchers::{method, path};
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(method("GET"))
            .and(path(format!(
                "/v1/test-v1/block/{}",
                algo_network::format_round_base36(round)
            )))
            .respond_with(
                wiremock::ResponseTemplate::new(status)
                    .insert_header("Content-Type", crate::BLOCK_RESPONSE_CONTENT_TYPE)
                    .set_body_bytes(body),
            )
            .mount(&server)
            .await;
        server
    }

    fn relay_addr(server: &wiremock::MockServer) -> String {
        server.address().to_string()
    }

    fn http_pass() -> CatchupFetchPass {
        CatchupFetchPass::new(Duration::from_secs(4)).with_http("test-v1", Duration::from_secs(4))
    }

    /// Issue #2723: a node with no connection yet still catches up. go's
    /// `createPeerSelector` (`catchup/service.go:930-959`) includes
    /// `PeersPhonebookRelays`, the phonebook's relay addresses
    /// (`network/wsNetwork.go:543-551`), and `universalBlockFetcher.fetchBlock`
    /// asks such a peer over HTTP (`catchup/universalFetcher.go:71-86`,
    /// `HTTPFetcher.getBlockBytes`, `:225-288`).
    #[tokio::test]
    async fn a_pass_without_connections_fetches_from_a_phonebook_relay_over_http() {
        let (body, round) = go_block_body();
        let server = http_block_service(round, 200, body.clone()).await;
        let pass = http_pass();
        let (response, block_bytes) = pass
            .fetch_block_from(
                PassPeers {
                    relays: vec![relay_addr(&server)],
                    ..PassPeers::default()
                },
                Round(round),
            )
            .await
            .expect("the relay serves the block over HTTP");
        assert_eq!(response.block.round.0, round);
        assert!(response.cert.is_some());
        assert_eq!(
            block_bytes,
            block_value_bytes(&body).expect("block value"),
            "the raw block bytes, as a WS block service sends them"
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    /// Issue #2723: go's class order. The outgoing connection is asked
    /// first; its fourth failure exceeds the class tolerance 3
    /// (`classBasedPeerSelector.go:61-67`, `:107`) and the next attempt goes
    /// to the phonebook relay over HTTP, as go did in
    /// consensus-cluster run 47445684775 (5 WS then 5 HTTP requests a pass).
    #[tokio::test]
    async fn a_pass_moves_to_the_phonebook_relays_after_the_ws_class_tolerance() {
        let (body, round) = go_block_body();
        let server = http_block_service(round, 200, body).await;
        let ws = Arc::new(
            MockPeer::new("relay:4161")
                .always_answering(vec![0x91, 0x01], make_cert_msgpack_for_round(round)),
        );
        let pass = http_pass();
        let peers = || PassPeers {
            outgoing: vec![ws.clone() as Arc<dyn UnicastPeer>],
            relays: vec![relay_addr(&server)],
            ..PassPeers::default()
        };
        for attempt in 1..=4 {
            assert!(
                matches!(
                    pass.fetch_block_from(peers(), Round(round)).await,
                    Err(PassFetchError::Failed(_))
                ),
                "attempt {attempt} goes to the WS peer"
            );
            pass.report(Round(round), PassFetchOutcome::Failed);
        }
        assert_eq!(ws.request_count(), 4);
        assert!(server.received_requests().await.unwrap().is_empty());
        let (response, _) = pass
            .fetch_block_from(peers(), Round(round))
            .await
            .expect("the fifth attempt goes to the relay over HTTP");
        assert_eq!(response.block.round.0, round);
        assert_eq!(ws.request_count(), 4);
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    /// Issue #2723: an incoming connection is go's `PeersConnectedIn`, the
    /// last class (`catchup/service.go:950-955`), not an outgoing one: it is
    /// asked only once the outgoing class is past its tolerance.
    #[tokio::test]
    async fn incoming_connections_are_the_last_class() {
        let (body, round) = go_block_body();
        let block = block_value_bytes(&body).unwrap();
        let cert = {
            let value = rmpv::decode::read_value(&mut &body[..]).unwrap();
            let (_, v) = value
                .as_map()
                .unwrap()
                .iter()
                .find(|(k, _)| k.as_str() == Some("cert"))
                .unwrap()
                .clone();
            let mut out = Vec::new();
            rmpv::encode::write_value(&mut out, &v).unwrap();
            out
        };
        let outgoing = Arc::new(
            MockPeer::new("out:4161")
                .always_answering(vec![0x91, 0x01], make_cert_msgpack_for_round(round)),
        );
        let incoming = Arc::new(MockPeer::new("in:4161").always_answering(block, cert));
        let pass = CatchupFetchPass::new(Duration::from_secs(4));
        let peers = || PassPeers {
            outgoing: vec![outgoing.clone() as Arc<dyn UnicastPeer>],
            incoming: vec![incoming.clone() as Arc<dyn UnicastPeer>],
            ..PassPeers::default()
        };
        for _ in 0..4 {
            assert!(pass.fetch_block_from(peers(), Round(round)).await.is_err());
            pass.report(Round(round), PassFetchOutcome::Failed);
        }
        assert_eq!(outgoing.request_count(), 4);
        assert_eq!(
            incoming.request_count(),
            0,
            "the incoming peer waits for its class"
        );
        let (response, _) = pass
            .fetch_block_from(peers(), Round(round))
            .await
            .expect("then the incoming connection is asked");
        assert_eq!(response.block.round.0, round);
        assert_eq!(incoming.request_count(), 1);
    }

    /// Issue #2723: an HTTP 404 is go's `noBlockForRoundError`
    /// (`catchup/universalFetcher.go:243-252`).
    #[tokio::test]
    async fn an_http_404_is_no_block_for_the_round() {
        let server = http_block_service(9, 404, Vec::new()).await;
        let got = http_pass()
            .fetch_block_from(
                PassPeers {
                    relays: vec![relay_addr(&server)],
                    ..PassPeers::default()
                },
                Round(9),
            )
            .await;
        assert!(
            matches!(got, Err(PassFetchError::NoBlockForRound(_))),
            "{got:?}"
        );
    }

    /// Issue #2723: go's `processBlockBytes` (`universalFetcher.go:100-118`)
    /// on an HTTP body: a block for another round is `errWrongBlockFromPeer`,
    /// a failed download.
    #[tokio::test]
    async fn an_http_block_for_another_round_is_a_failed_download() {
        let (body, round) = go_block_body();
        let server = http_block_service(round + 1, 200, body).await;
        let got = http_pass()
            .fetch_block_from(
                PassPeers {
                    relays: vec![relay_addr(&server)],
                    ..PassPeers::default()
                },
                Round(round + 1),
            )
            .await;
        match got {
            Err(PassFetchError::Failed(AlgoError::WrongBlockFromPeer { expected, got })) => {
                assert_eq!((expected, got), (round + 1, round));
            }
            other => panic!("expected errWrongBlockFromPeer, got {other:?}"),
        }
    }

    /// Issue #2723: without HTTP (the P2P leg) the phonebook classes stay
    /// empty, as before.
    #[tokio::test]
    async fn a_pass_without_http_never_asks_the_relays() {
        let (body, round) = go_block_body();
        let server = http_block_service(round, 200, body).await;
        let got = CatchupFetchPass::new(Duration::from_secs(4))
            .fetch_block_from(
                PassPeers {
                    relays: vec![relay_addr(&server)],
                    ..PassPeers::default()
                },
                Round(round),
            )
            .await;
        assert!(matches!(got, Err(PassFetchError::NoPeer)), "{got:?}");
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    /// Issue #2710: a successful download ranks the peer by its download
    /// time (`service.go:427-428`), which takes one failure off the class
    /// (`classBasedPeerSelector.go:64-67`), so a peer that serves blocks is
    /// never dropped from the pass by occasional failures.
    #[tokio::test]
    async fn a_success_takes_a_failure_off_the_class() {
        let mut peer = MockPeer::new("relay:4161").with_success(
            1,
            make_block_msgpack(1),
            make_cert_msgpack_for_round(1),
        );
        for r in 11..=15u64 {
            peer = peer.with_request_error(r, PeerError::ConnectionClosed);
        }
        let peer = Arc::new(peer);
        let peers = vec![peer.clone() as Arc<dyn UnicastPeer>];
        let pass = CatchupFetchPass::new(Duration::from_secs(4));
        let failed = |r: std::result::Result<(BlockResponse, Vec<u8>), PassFetchError>| {
            matches!(r, Err(PassFetchError::Failed(_)))
        };
        // three failures: the class is at its tolerance, still enabled
        for r in 11..=13u64 {
            assert!(failed(pass.fetch_block(peers.clone(), Round(r)).await));
            pass.report(Round(r), PassFetchOutcome::Failed);
        }
        // a success takes one off: two more failures fit before the fourth
        let (resp, _) = pass
            .fetch_block(peers.clone(), Round(1))
            .await
            .expect("served");
        assert_eq!(resp.block.round.0, 1);
        pass.report(Round(1), PassFetchOutcome::Valid);
        // reported twice: it is ranked once
        pass.report(Round(1), PassFetchOutcome::Valid);
        for r in 14..=15u64 {
            assert!(failed(pass.fetch_block(peers.clone(), Round(r)).await));
            pass.report(Round(r), PassFetchOutcome::Failed);
        }
        assert!(matches!(
            pass.fetch_block(peers.clone(), Round(16)).await,
            Err(PassFetchError::NoPeer)
        ));
        assert_eq!(peer.request_count(), 6);
    }

    /// Issue #2947: a block that decodes is no success yet. Refused by its
    /// contents or its certificate it counts against the class like a failed
    /// download (`peerRankInvalidDownload`).
    #[tokio::test]
    async fn invalid_blocks_end_the_pass_at_the_class_tolerance() {
        let peer = Arc::new(
            MockPeer::new("relay:4161")
                .always_answering(make_block_msgpack(1), make_cert_msgpack_for_round(1)),
        );
        let peers = vec![peer.clone() as Arc<dyn UnicastPeer>];
        let pass = CatchupFetchPass::new(Duration::from_secs(4));
        use PassFetchOutcome::{Invalid, Valid};
        for outcome in [Invalid, Invalid, Invalid, Valid, Invalid, Invalid] {
            pass.fetch_block(peers.clone(), Round(1))
                .await
                .expect("the class is within its tolerance");
            pass.report(Round(1), outcome);
        }
        assert!(matches!(
            pass.fetch_block(peers.clone(), Round(1)).await,
            Err(PassFetchError::NoPeer)
        ));
        assert_eq!(peer.request_count(), 6);
    }

    /// Direct port of go's `TestUGetBlockWs` (`catchup/universalFetcher_test.go`):
    /// a single peer serves the next round successfully, then the immediately
    /// following (not-yet-existent) round is requested and must fail with an
    /// error surfacing the peer's "not available" response — mirroring go's
    /// `noBlockForRoundError{round: next+1, latest: next}` assertion. Unlike
    /// the multi-peer failover tests above, this exercises exactly go's
    /// single-peer, two-call sequence end-to-end through the real
    /// `UnicastPeer::request` -> `make_block_request_topics` ->
    /// `parse_block_response` -> `decode_block_cert` pipeline.
    #[tokio::test]
    async fn single_peer_no_block_for_next_round_returns_error() {
        let next = 5u64;
        let block_bytes = make_block_msgpack(next);
        let cert_bytes = make_cert_msgpack_for_round(next);

        // Only round `next` is configured; the peer has no data for
        // `next + 1`, so MockPeer::request falls through to its default
        // "requested block is not available" service-error response —
        // the same shape go's block service returns for an unknown round.
        let peer: Arc<dyn UnicastPeer> =
            Arc::new(MockPeer::new("peer:4160").with_success(next, block_bytes, cert_bytes));

        let src = GossipBlockSource::new(vec![peer]);

        // First call: succeeds, matching go's `require.NoError` + block equality.
        let resp = src.get_block(Round(next)).await.unwrap();
        assert_eq!(resp.block.round.0, next);

        // Second call: the peer has nothing for `next + 1`, so the fetch must
        // fail with an error mentioning the peer's unavailability response.
        let err = src.get_block(Round(next + 1)).await.unwrap_err();
        let err_msg = err.to_string();
        assert!(
            err_msg.contains("not available"),
            "expected an error mentioning block unavailability, got: {err_msg}"
        );
    }

    #[tokio::test]
    async fn ranked_selection_fails_over_when_the_chosen_peer_lacks_the_round() {
        // Each peer only has one of the two rounds configured. Ranked
        // selection (unlike a fixed index order) may pick either peer
        // first, but with `max_peer_attempts >= 2` it must fail over to
        // the peer that actually has the requested round.
        let block1 = make_block_msgpack(1);
        let block2 = make_block_msgpack(2);
        let cert1 = make_cert_msgpack_for_round(1);
        let cert2 = make_cert_msgpack_for_round(2);

        let peer_a: Arc<dyn UnicastPeer> =
            Arc::new(MockPeer::new("peer-a:4160").with_success(1, block1.clone(), cert1));
        let peer_b: Arc<dyn UnicastPeer> =
            Arc::new(MockPeer::new("peer-b:4160").with_success(2, block2.clone(), cert2));

        let src = GossipBlockSource::new(vec![peer_a, peer_b]);

        let r1 = src.get_block(Round(1)).await.unwrap();
        assert_eq!(r1.block.round.0, 1);

        let r2 = src.get_block(Round(2)).await.unwrap();
        assert_eq!(r2.block.round.0, 2);
    }

    #[tokio::test]
    async fn ranked_selector_prefers_the_reliable_peer_after_the_unreliable_one_fails() {
        // TDD regression for issue #901: GossipBlockSource must route block
        // fetches through the peer_ranker's ClassBasedPeerSelector rather
        // than plain round-robin, and must feed fetch outcomes back into
        // it, so a peer that fails is deprioritized in favor of a
        // consistently reliable one for subsequent fetches.
        //
        // This must fail against the old round-robin `select_peer()`
        // (which alternates peers on a fixed index regardless of past
        // outcomes, so the unreliable peer would still be picked roughly
        // half the time) and pass once ranked selection with feedback is
        // wired in.
        let bad: Arc<MockPeer> = Arc::new(MockPeer::new("bad-peer:4160").always_failing());
        let good: Arc<MockPeer> = Arc::new(MockPeer::new("good-peer:4160"));

        // Configure the reliable peer to serve every round used below.
        const ROUNDS: u64 = 10;
        {
            let mut good_ref = good.responses.lock().unwrap();
            for round in 1..=ROUNDS {
                good_ref.insert(
                    round,
                    MockResponse::Success {
                        block_data: make_block_msgpack(round),
                        cert_data: make_cert_msgpack_for_round(round),
                    },
                );
            }
        }

        let src = GossipBlockSource::new(vec![
            bad.clone() as Arc<dyn UnicastPeer>,
            good.clone() as Arc<dyn UnicastPeer>,
        ]);

        for round in 1..=ROUNDS {
            let resp = src
                .get_block(Round(round))
                .await
                .unwrap_or_else(|e| panic!("round {round} fetch failed: {e}"));
            assert_eq!(resp.block.round.0, round);
        }

        // Both peers start tied, so the bad peer may unavoidably be tried
        // once (or, worst case, twice within a single round's two allowed
        // attempts) before the ranker learns it always fails. After that
        // it must be consistently deprioritized: across 10 rounds it
        // should be touched only in that initial settling window, while
        // the reliable peer should serve nearly every fetch.
        assert!(
            bad.request_count() <= 2,
            "unreliable peer should be deprioritized after failing, but was retried {} times",
            bad.request_count()
        );
        assert!(
            good.request_count() >= ROUNDS as usize - 2,
            "reliable peer should be preferred for almost every fetch, got {} of {ROUNDS} requests",
            good.request_count()
        );
    }

    #[tokio::test]
    async fn failover_to_next_peer() {
        let block = make_block_msgpack(10);
        let cert = make_cert_msgpack_for_round(10);

        // First peer always fails, second peer has the block.
        let bad_peer: Arc<dyn UnicastPeer> = Arc::new(
            MockPeer::new("bad-peer:4160").with_request_error(10, PeerError::ConnectionClosed),
        );
        let good_peer: Arc<dyn UnicastPeer> =
            Arc::new(MockPeer::new("good-peer:4160").with_success(10, block, cert));

        let src = GossipBlockSource::new(vec![bad_peer, good_peer]);
        let resp = src.get_block(Round(10)).await.unwrap();
        assert_eq!(resp.block.round.0, 10);
    }

    #[tokio::test]
    async fn service_error_triggers_failover() {
        let block = make_block_msgpack(7);
        let cert = make_cert_msgpack_for_round(7);

        let err_peer: Arc<dyn UnicastPeer> =
            Arc::new(MockPeer::new("err-peer:4160").with_service_error(7, "block not available"));
        let ok_peer: Arc<dyn UnicastPeer> =
            Arc::new(MockPeer::new("ok-peer:4160").with_success(7, block, cert));

        let src = GossipBlockSource::new(vec![err_peer, ok_peer]);
        let resp = src.get_block(Round(7)).await.unwrap();
        assert_eq!(resp.block.round.0, 7);
    }

    /// Issue #1725: a peer that answers go's `blockNotAvailableErrMsg`
    /// ("requested block is not available") genuinely lacks the round; that
    /// must surface as `NotFound` (so catchpoint replay can hand off) rather
    /// than be flattened into `Network` like a transport failure.
    #[tokio::test]
    async fn every_peer_lacking_the_round_is_not_found() {
        let a: Arc<dyn UnicastPeer> = Arc::new(MockPeer::new("a:4160"));
        let b: Arc<dyn UnicastPeer> = Arc::new(MockPeer::new("b:4160"));
        let src = GossipBlockSource::new(vec![a, b]);
        let err = src.get_block(Round(3)).await.unwrap_err();
        assert!(matches!(err, AlgoError::NotFound(_)), "{err:?}");
        assert!(err.to_string().contains("not available"), "{err}");
    }

    /// One peer lacking the round while another is unreachable is NOT proof
    /// that the round is unavailable: the transport failure wins.
    #[tokio::test]
    async fn a_transport_failure_among_not_available_answers_stays_network() {
        let lacks: Arc<dyn UnicastPeer> = Arc::new(MockPeer::new("a:4160"));
        let broken: Arc<dyn UnicastPeer> = Arc::new(MockPeer::new("b:4160").always_failing());
        let src = GossipBlockSource::new(vec![lacks, broken]);
        let err = src.get_block(Round(3)).await.unwrap_err();
        assert!(matches!(err, AlgoError::Network { .. }), "{err:?}");
    }

    /// The rule for `NotFound`: EVERY attempt said "not available" AND at
    /// least `min(peer count, 2)` distinct peers were asked. One peer's
    /// opinion out of a pool of two is not enough to call the round gone --
    /// and the attempt budget is raised to `min(peer count, 2)` so that bar
    /// is always reachable, even with `max_peer_attempts = 1` (issue #1755).
    #[tokio::test]
    async fn not_found_requires_min_of_peer_count_and_two_distinct_peers_asked() {
        let one_attempt = || GossipBlockSourceConfig {
            max_peer_attempts: 1,
            ..GossipBlockSourceConfig::default()
        };
        // Two peers, one configured attempt: the budget is raised to two so
        // both are asked and the verdict is reachable.
        let a: Arc<dyn UnicastPeer> = Arc::new(MockPeer::new("a:4160"));
        let b: Arc<dyn UnicastPeer> = Arc::new(MockPeer::new("b:4160"));
        let src = GossipBlockSource::with_config(vec![a, b], one_attempt());
        let err = src.get_block(Round(3)).await.unwrap_err();
        assert!(matches!(err, AlgoError::NotFound(_)), "{err:?}");

        // A pool of one peer: asking that peer is asking everyone.
        let only: Arc<dyn UnicastPeer> = Arc::new(MockPeer::new("only:4160"));
        let src = GossipBlockSource::with_config(vec![only], one_attempt());
        let err = src.get_block(Round(3)).await.unwrap_err();
        assert!(matches!(err, AlgoError::NotFound(_)), "{err:?}");

        // Three peers, two attempts: two distinct peers asked = min(3, 2).
        let peers: Vec<Arc<dyn UnicastPeer>> = ["a:4160", "b:4160", "c:4160"]
            .into_iter()
            .map(|n| Arc::new(MockPeer::new(n)) as Arc<dyn UnicastPeer>)
            .collect();
        let two_attempts = GossipBlockSourceConfig {
            max_peer_attempts: 2,
            ..GossipBlockSourceConfig::default()
        };
        let src = GossipBlockSource::with_config(peers, two_attempts);
        let err = src.get_block(Round(3)).await.unwrap_err();
        assert!(matches!(err, AlgoError::NotFound(_)), "{err:?}");
    }

    /// The verdict rule as a truth table.
    #[test]
    fn not_available_verdict_truth_table() {
        // (pool, distinct not-available, other answers) -> verdict
        for (pool, na, other, want) in [
            (1, 1, false, true),  // pool of one: that peer's word is all there is
            (1, 0, false, false), // nobody said it
            (2, 1, false, false), // one opinion out of two
            (2, 2, false, true),
            (3, 2, false, true), // min(3, 2) = 2 distinct peers
            (3, 1, false, false),
            (3, 3, false, true),
            (2, 2, true, false), // someone answered otherwise: contradiction
            (1, 1, true, false),
        ] {
            assert_eq!(
                not_available_is_verdict(pool, na, other),
                want,
                "pool={pool} na={na} other={other}"
            );
        }
    }

    /// A transport failure from a third peer does not veto two distinct
    /// peers saying not-available; a different ANSWER (service error) does.
    #[tokio::test]
    async fn transport_failure_does_not_veto_but_a_contradicting_answer_does() {
        let na_a: Arc<dyn UnicastPeer> = Arc::new(MockPeer::new("a:4160"));
        let na_b: Arc<dyn UnicastPeer> = Arc::new(MockPeer::new("b:4160"));
        let down: Arc<dyn UnicastPeer> = Arc::new(MockPeer::new("c:4160").always_failing());
        let src = GossipBlockSource::new(vec![na_a, na_b, down]);
        let err = src.get_block(Round(3)).await.unwrap_err();
        assert!(matches!(err, AlgoError::NotFound(_)), "{err:?}");

        let na_a: Arc<dyn UnicastPeer> = Arc::new(MockPeer::new("a:4160"));
        let na_b: Arc<dyn UnicastPeer> = Arc::new(MockPeer::new("b:4160"));
        let odd: Arc<dyn UnicastPeer> =
            Arc::new(MockPeer::new("c:4160").with_service_error(3, "memory at capacity"));
        let src = GossipBlockSource::new(vec![na_a, na_b, odd]);
        let err = src.get_block(Round(3)).await.unwrap_err();
        assert!(matches!(err, AlgoError::Network { .. }), "{err:?}");
    }

    #[test]
    fn worst_case_round_time_is_timeout_times_attempts() {
        let cfg = GossipBlockSourceConfig {
            request_timeout: Duration::from_secs(4),
            max_peer_attempts: 5,
            ..GossipBlockSourceConfig::default()
        };
        assert_eq!(cfg.worst_case_round_time(), Duration::from_secs(20));

        // One configured attempt is raised to two for the verdict (#1755).
        let one = GossipBlockSourceConfig {
            request_timeout: Duration::from_secs(4),
            max_peer_attempts: 1,
            ..GossipBlockSourceConfig::default()
        };
        assert_eq!(one.worst_case_round_time(), Duration::from_secs(8));
    }

    /// The "not available" text is matched structurally: a peer that wraps or
    /// extends it still says the block is not there.
    #[tokio::test]
    async fn not_available_text_is_matched_with_contains() {
        let peer: Arc<dyn UnicastPeer> = Arc::new(
            MockPeer::new("a:4160")
                .with_service_error(3, "error: requested block is not available (round 3)"),
        );
        let cfg = GossipBlockSourceConfig {
            max_peer_attempts: 1,
            ..GossipBlockSourceConfig::default()
        };
        let src = GossipBlockSource::with_config(vec![peer], cfg);
        let err = src.get_block(Round(3)).await.unwrap_err();
        assert!(matches!(err, AlgoError::NotFound(_)), "{err:?}");
    }

    /// Any other service error text is not a "peer lacks the block" claim.
    #[tokio::test]
    async fn other_service_errors_stay_network() {
        let peer: Arc<dyn UnicastPeer> =
            Arc::new(MockPeer::new("a:4160").with_service_error(3, "memory at capacity"));
        let cfg = GossipBlockSourceConfig {
            max_peer_attempts: 1,
            ..GossipBlockSourceConfig::default()
        };
        let src = GossipBlockSource::with_config(vec![peer], cfg);
        let err = src.get_block(Round(3)).await.unwrap_err();
        assert!(matches!(err, AlgoError::Network { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn all_peers_fail_returns_last_error() {
        let peer_a: Arc<dyn UnicastPeer> =
            Arc::new(MockPeer::new("a:4160").with_service_error(3, "not available"));
        let peer_b: Arc<dyn UnicastPeer> =
            Arc::new(MockPeer::new("b:4160").with_request_error(3, PeerError::ConnectionClosed));

        let src = GossipBlockSource::new(vec![peer_a, peer_b]);
        let result = src.get_block(Round(3)).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn get_status_reflects_last_fetched_round() {
        let block = make_block_msgpack(42);
        let cert = make_cert_msgpack_for_round(42);

        let peer: Arc<dyn UnicastPeer> =
            Arc::new(MockPeer::new("peer:4160").with_success(42, block, cert));

        let src = GossipBlockSource::new(vec![peer]);

        // Before any fetch, last_round is 0.
        let status = src.get_status().await.unwrap();
        assert_eq!(status.last_round, 0);

        // After fetching round 42, status should reflect it.
        let _ = src.get_block(Round(42)).await.unwrap();
        let status = src.get_status().await.unwrap();
        assert_eq!(status.last_round, 42);
    }

    #[tokio::test]
    async fn get_block_raw_returns_reencoded_msgpack() {
        let block = make_block_msgpack(99);
        let cert = make_cert_msgpack_for_round(99);

        let peer: Arc<dyn UnicastPeer> =
            Arc::new(MockPeer::new("peer:4160").with_success(99, block, cert));

        let src = GossipBlockSource::new(vec![peer]);
        let raw = src.get_block_raw(Round(99)).await.unwrap();

        // The raw bytes should be valid msgpack that decodes back to a BlockResponse.
        let decoded: BlockResponse = rmp_serde::from_slice(&raw).expect("decode re-encoded block");
        assert_eq!(decoded.block.round.0, 99);
    }

    #[test]
    fn peer_count() {
        let peer: Arc<dyn UnicastPeer> = Arc::new(MockPeer::new("a:4160"));
        let src = GossipBlockSource::new(vec![peer]);
        assert_eq!(src.peer_count(), 1);

        let empty = GossipBlockSource::new(vec![]);
        assert_eq!(empty.peer_count(), 0);
    }

    #[test]
    fn config_defaults() {
        let cfg = GossipBlockSourceConfig::default();
        assert_eq!(cfg.request_timeout, Duration::from_secs(4));
        assert_eq!(cfg.max_peer_attempts, 5);
        assert_eq!(cfg.poll_backoff, Duration::from_millis(500));
        assert_eq!(cfg.max_wait, Duration::from_secs(300));
    }

    // -- request_with_timeout wiring (issue #1292) ---------------------------

    /// A peer that records the `timeout` argument it was called with via
    /// [`UnicastPeer::request_with_timeout`], and panics if the
    /// connection-default [`UnicastPeer::request`] is called instead —
    /// pinning that `GossipBlockSource::fetch_from_peer` routes through the
    /// call-scoped method rather than the peer's connection-level default.
    struct TimeoutCapturingPeer {
        addr: String,
        captured_timeout: Mutex<Option<Duration>>,
    }

    impl algo_network::gossip_node::Peer for TimeoutCapturingPeer {
        fn get_address(&self) -> &str {
            &self.addr
        }

        fn get_connection_latency(&self) -> Duration {
            Duration::ZERO
        }

        fn routing_addr(&self) -> &[u8] {
            &[]
        }
    }

    #[async_trait]
    impl UnicastPeer for TimeoutCapturingPeer {
        async fn request(
            &self,
            _tag: Tag,
            _topics: Topics,
        ) -> std::result::Result<Topics, PeerError> {
            panic!(
                "fetch_from_peer must call request_with_timeout (the call-scoped \
                 method), not request() (the connection-default method)"
            );
        }

        async fn request_with_timeout(
            &self,
            _tag: Tag,
            _topics: Topics,
            timeout: Duration,
        ) -> std::result::Result<Topics, PeerError> {
            *self.captured_timeout.lock().unwrap() = Some(timeout);
            // The wiring under test is which method/timeout gets called,
            // not the fetch outcome — a request error is sufficient here
            // and keeps this test independent of block/cert decoding.
            Err(PeerError::RequestTimeout)
        }

        async fn respond(
            &self,
            _request_hash: u64,
            _topics: Topics,
        ) -> std::result::Result<(), PeerError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn fetch_from_peer_uses_configured_timeout_via_request_with_timeout() {
        // go: `catchup/universalFetcher.go`'s `wsFetcherClient.getBlockBytes`
        // wraps each fetch in `context.WithTimeout(ctx,
        // CatchupGossipBlockFetchTimeoutSec)` — a bound scoped to this one
        // request. This pins that `GossipBlockSourceConfig::request_timeout`
        // (sourced from `node_config.catchup_gossip_block_fetch_timeout_sec`
        // at production call sites) actually reaches the peer via
        // `request_with_timeout`, distinct from whatever the peer's own
        // connection-level default might be.
        let peer = Arc::new(TimeoutCapturingPeer {
            addr: "peer:4160".to_string(),
            captured_timeout: Mutex::new(None),
        });

        let configured_timeout = Duration::from_millis(777);
        let cfg = GossipBlockSourceConfig {
            request_timeout: configured_timeout,
            ..GossipBlockSourceConfig::default()
        };
        let src = GossipBlockSource::with_config(vec![peer.clone() as Arc<dyn UnicastPeer>], cfg);

        // The peer always errors, so the fetch fails — only the wiring
        // (which method, which timeout) is under test here.
        let _ = src.get_block(Round(1)).await;

        assert_eq!(
            *peer.captured_timeout.lock().unwrap(),
            Some(configured_timeout),
            "fetch_from_peer must pass GossipBlockSourceConfig::request_timeout \
             through to request_with_timeout's timeout argument"
        );
    }

    #[test]
    fn garbled_replies_are_not_answers_but_service_errors_are() {
        let svc = |m: &str| BlockFetchError::ServiceError {
            message: m.to_string(),
            latest_round: None,
        };
        let svc_latest = |m: &str| BlockFetchError::ServiceError {
            message: m.to_string(),
            latest_round: Some(5),
        };
        let f = classify_parse_error(
            Round(7),
            "p",
            svc_latest("requested block is not available"),
        );
        assert!(f.answered && matches!(f.error, AlgoError::NotFound(_)));
        // go: the error topic WITHOUT an 8-byte `latest` is a plain request
        // failure, not `noBlockForRoundError` (#2352).
        let f = classify_parse_error(Round(7), "p", svc("requested block is not available"));
        assert!(f.answered && matches!(f.error, AlgoError::Network { .. }));
        let f = classify_parse_error(Round(7), "p", svc("internal error"));
        assert!(f.answered && matches!(f.error, AlgoError::Network { .. }));
        for garbled in [
            BlockFetchError::MissingBlockData,
            BlockFetchError::MissingCertData,
            BlockFetchError::InvalidLatestRound(3),
        ] {
            let f = classify_parse_error(Round(7), "p", garbled);
            assert!(!f.answered, "garbled reply must not veto a verdict");
            assert!(matches!(f.error, AlgoError::Network { .. }));
        }
    }
}
