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

use std::path::PathBuf;
use std::sync::Arc;

use algo_codec::{
    canonical_encode_block, canonical_encode_block_header_from_block, decode_block_response,
};
use algo_error::AlgoError;
use algo_ledger::sync::{BatchFetch, SyncBackend, SyncConfig, SyncOrchestrator};
use algo_network::GossipNode;
use algo_rest_client::{
    AlgodClient, BlockSource, ClientConfig, GossipBlockSource, HttpBlockFetcher, HttpPeerTransport,
    ParallelBlockFetcher, RankedCatchpointSource, DEFAULT_DRAIN_TIMEOUT,
};
use algo_types::{Block, Round};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::commands::network_common::{preset, PRESETS};
use crate::commands::p2p_transport::{P2pHttpPeerTransport, P2pTransport};

// ---------------------------------------------------------------------------
// SyncTuning -- process-wide knobs resolved once at startup (issue #1725)
// ---------------------------------------------------------------------------

/// Environment variable overriding how long a parallel block fetch keeps
/// draining in-flight rounds after the first failure, in whole seconds.
pub(crate) const FETCH_DRAIN_TIMEOUT_SECS_ENV: &str = "ALGOD_RUST_FETCH_DRAIN_TIMEOUT_SECS";

/// Sync knobs with no go-algorand counterpart, read from the environment ONCE
/// by [`init_sync_tuning_from_env`] at binary entry (so a bad value is logged
/// once, not on every orchestrator construction) and handed to the code that
/// builds [`SyncConfig`]s and fetchers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SyncTuning {
    /// [`SyncConfig::handoff_min_lag_rounds`].
    pub handoff_min_lag_rounds: u64,
    /// Explicit drain budget; `None` derives it from the request timeout.
    pub fetch_drain_timeout: Option<std::time::Duration>,
}

impl Default for SyncTuning {
    fn default() -> Self {
        Self {
            handoff_min_lag_rounds: algo_ledger::sync::DEFAULT_HANDOFF_MIN_LAG_ROUNDS,
            fetch_drain_timeout: None,
        }
    }
}

impl SyncTuning {
    /// Interpret the raw values of
    /// [`algo_ledger::sync::HANDOFF_MIN_LAG_ROUNDS_ENV`] and
    /// [`FETCH_DRAIN_TIMEOUT_SECS_ENV`]. Unset, empty, unparseable or zero
    /// values use the defaults (an unparseable one is logged).
    pub(crate) fn from_env_values(lag: Option<&str>, drain_secs: Option<&str>) -> Self {
        let fetch_drain_timeout = match drain_secs.map(str::trim) {
            None | Some("") => None,
            Some(v) => match v.parse::<u64>() {
                Ok(secs) if secs > 0 => Some(std::time::Duration::from_secs(secs)),
                _ => {
                    warn!(
                        value = v,
                        "ignoring {FETCH_DRAIN_TIMEOUT_SECS_ENV}: expected a positive number of seconds"
                    );
                    None
                }
            },
        };
        Self {
            handoff_min_lag_rounds: algo_ledger::sync::parse_handoff_min_lag_rounds(lag),
            fetch_drain_timeout,
        }
    }

    /// The post-failure drain budget for a fetcher whose single-round fetch
    /// takes at most `worst_case_round_time` (all retries and peer attempts
    /// included; `ZERO` if unknown).
    ///
    /// What it guarantees: every round that was already in flight when the
    /// first failure happened has been running for some time already, so a
    /// round whose fetch finishes (success or its final error) within
    /// `worst_case_round_time` of when it STARTED reports before the budget
    /// expires; the drain therefore never cuts off a round that was behaving
    /// within its configured limits. The default is that worst case, but
    /// never below [`DEFAULT_DRAIN_TIMEOUT`]. What it costs: failure
    /// reporting can be delayed by up to the budget when a round hangs for
    /// its whole worst case. A round that exceeds the worst case (a hung
    /// socket the timeouts missed) is cut off and its outcome is unknown,
    /// which is reported as a retryable error, never as a hand-off. An
    /// explicit [`FETCH_DRAIN_TIMEOUT_SECS_ENV`] value overrides the budget.
    pub(crate) fn drain_budget(
        &self,
        worst_case_round_time: std::time::Duration,
    ) -> std::time::Duration {
        self.fetch_drain_timeout
            .unwrap_or_else(|| DEFAULT_DRAIN_TIMEOUT.max(worst_case_round_time))
    }
}

static SYNC_TUNING: std::sync::OnceLock<SyncTuning> = std::sync::OnceLock::new();

/// Resolve [`SyncTuning`] from the environment once; call at binary entry.
pub(crate) fn init_sync_tuning_from_env() {
    let tuning = SyncTuning::from_env_values(
        std::env::var(algo_ledger::sync::HANDOFF_MIN_LAG_ROUNDS_ENV)
            .ok()
            .as_deref(),
        std::env::var(FETCH_DRAIN_TIMEOUT_SECS_ENV).ok().as_deref(),
    );
    let _ = SYNC_TUNING.set(tuning);
}

/// The process-wide tuning (defaults until [`init_sync_tuning_from_env`] ran).
pub(crate) fn sync_tuning() -> SyncTuning {
    SYNC_TUNING.get().copied().unwrap_or_default()
}

/// Worst-case wall time to fetch ONE round through `policy`: gossip tries up
/// to `max_peer_attempts` peers one after another (each bounded by the
/// request timeout), and `GossipFirst` then falls back to one HTTP fetch.
fn worst_case_round_time(
    policy: BlockSourcePolicy,
    gossip: &algo_rest_client::GossipBlockSourceConfig,
    http_block_fetch_timeout: std::time::Duration,
) -> std::time::Duration {
    match policy {
        BlockSourcePolicy::HttpOnly => http_block_fetch_timeout,
        BlockSourcePolicy::GossipOnly => gossip.worst_case_round_time(),
        BlockSourcePolicy::GossipFirst => gossip
            .worst_case_round_time()
            .saturating_add(http_block_fetch_timeout),
    }
}

// ---------------------------------------------------------------------------
// AlgodSyncBackend — real SyncBackend using AlgodClient
// ---------------------------------------------------------------------------

/// Default per-request timeout for one block fetch against one candidate
/// peer (issue #2095). Short enough that a stalled relay is abandoned for the
/// next candidate within seconds; go's `CatchupHTTPBlockFetchTimeoutSec`
/// defaults to 4 s, and a Voi/Algorand block fits well within 10 s.
const DEFAULT_BLOCK_PEER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// go's `CatchupHTTPBlockFetchTimeoutSec` default (4 s), for a block fetched
/// over libp2p `/http/1.1` by a P2P-only backend (issue #2741).
const P2P_BLOCK_FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);

/// A real [`SyncBackend`] implementation backed by [`AlgodClient`] and a
/// [`RankedCatchpointSource`].
///
/// This bridges the gap between `algo-ledger` (which cannot depend on
/// `algo-rest-client`) and the actual network operations needed for sync.
///
/// Catchpoint downloads route through [`RankedCatchpointSource`] (issue
/// #901) rather than a single fixed [`CatchpointDownloader`): the primary
/// `algod_url` plus any additional `catchpoint_peer_urls` are all ranked by
/// historical download performance, mirroring go's
/// `CatchpointCatchupService.blocksDownloadPeerSelector`. With no extra
/// peers configured (the common case today) this is behaviorally identical
/// to the old single-source downloader — ranking with exactly one
/// candidate always selects that candidate.
struct AlgodSyncBackend {
    client: AlgodClient,
    catchpoint_source: RankedCatchpointSource,
    /// Runtime + cancellation token for the blocking calls (issue #2121).
    runtime: BlockingRuntime,
    /// The network preset name (e.g. "mainnet"), if recognized -- issue
    /// #1604. `None` for a custom/unrecognized network, in which case
    /// `discover_catchpoint` keeps its pre-#1604 behavior (peer
    /// `/v2/status` only, no static-index fallback -- there is no such
    /// index for a custom network).
    network: Option<String>,
    /// Block fetcher rotating across `algod_url` and the extra candidate
    /// peers (issue #2095); shared (`Arc`) with the parallel range fetcher.
    blocks: Arc<RotatingBlockSource>,
    /// `false` for a P2P-only backend ([`AlgodSyncBackend::p2p_only`], issue
    /// #2741): there is no REST peer, so the network round and catchpoint
    /// discovery are not available from it.
    rest: bool,
}

/// Builds the ranked catchpoint-download source shared by
/// [`AlgodSyncBackend`] and [`GossipSyncBackend`] (issues #901, #2076):
/// `algod_url` plus every `extra_catchpoint_peer_urls`, all with
/// `algod_token`.
fn ranked_catchpoint_source(
    algod_url: &str,
    algod_token: &str,
    extra_catchpoint_peer_urls: &[String],
    download_config: algo_rest_client::CatchpointDownloadConfig,
    ledger_download_retry_attempts: usize,
) -> RankedCatchpointSource {
    let mut peers = vec![(algod_url.to_string(), algod_token.to_string())];
    peers.extend(
        extra_catchpoint_peer_urls
            .iter()
            .map(|u| (u.clone(), algod_token.to_string())),
    );
    RankedCatchpointSource::new(&peers, download_config)
        .with_ledger_download_retry_attempts(ledger_download_retry_attempts)
}

impl AlgodSyncBackend {
    /// Enables the block-service fallback for block fetches (issue #1650)
    /// on every candidate peer. Best-effort: a fetcher that cannot be built
    /// leaves the REST-only behavior in place for that peer.
    fn with_http_block_fetcher(mut self, genesis_id: &str) -> Self {
        if !genesis_id.is_empty() {
            Arc::get_mut(&mut self.blocks)
                .expect("block source is not shared during construction")
                .enable_block_service(genesis_id);
        }
        self
    }

    /// Fetches the raw msgpack block(+cert) for `round`, rotating across the
    /// candidate peers (see [`RotatingBlockSource`]).
    async fn get_block_raw_bytes(&self, round: u64) -> Result<Vec<u8>, AlgoError> {
        self.blocks.fetch_raw(round).await
    }

    /// [`SyncBackend::fetch_block_raw`]'s request: `(proto, hdrdata, blkdata)`
    /// in the format `apply_block` uses (hdrdata = canonical block header
    /// encoding, for heartbeat validation and the block digest; blkdata =
    /// full block msgpack encoding, for block replay).
    async fn fetch_block_raw_async(
        &self,
        round: u64,
    ) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError> {
        let block = self.fetch_block_async(round).await?;
        let proto = block.current_protocol.clone();
        let hdrdata = canonical_encode_block_header_from_block(&block);
        let blkdata = canonical_encode_block(&block);
        Ok((proto, hdrdata, blkdata))
    }

    /// [`SyncBackend::fetch_block`]'s request: the decoded block.
    async fn fetch_block_async(&self, round: u64) -> Result<Block, AlgoError> {
        let raw = self.get_block_raw_bytes(round).await?;
        Ok(decode_block_response(&raw)?.block)
    }

    /// Ranks the catchpoint file download across `algod_url` plus
    /// `extra_catchpoint_peer_urls` instead of using `algod_url` alone
    /// (issue #901's peer-ranked catchpoint source selection).
    /// Block/status/certificate operations still go through `algod_url`
    /// only — only the catchpoint-file fetch benefits from multiple
    /// candidate peers today. An empty `extra_catchpoint_peer_urls` is
    /// behaviorally identical to the old single-source downloader: ranking
    /// with exactly one candidate always selects that candidate.
    ///
    /// `download_config`/`ledger_download_retry_attempts` are go's
    /// `MaxCatchpointDownloadDuration`/`MinCatchpointFileDownloadBytesPerSecond`/
    /// `CatchupLedgerDownloadRetryAttempts` (`config.Local`, issue #1289) —
    /// callers with a loaded `config.json` should pass real values sourced
    /// from it (see `run()` below) rather than defaults, mirroring the
    /// existing `catchpoint.rs` one-shot CLI download command's wiring.
    ///
    /// `cancel` is the orchestrator's token (issue #2121): every blocking
    /// call ends at once when it fires.
    fn with_catchpoint_peers(
        algod_url: &str,
        algod_token: &str,
        extra_catchpoint_peer_urls: &[String],
        download_config: algo_rest_client::CatchpointDownloadConfig,
        ledger_download_retry_attempts: usize,
        network: Option<&str>,
        cancel: CancellationToken,
    ) -> Self {
        let client = AlgodClient::new(algod_url, algod_token);
        let catchpoint_source = ranked_catchpoint_source(
            algod_url,
            algod_token,
            extra_catchpoint_peer_urls,
            download_config,
            ledger_download_retry_attempts,
        );
        Self {
            client,
            catchpoint_source,
            runtime: BlockingRuntime::current(cancel),
            network: network.map(str::to_string),
            blocks: Arc::new(RotatingBlockSource::new(
                algod_url,
                algod_token,
                extra_catchpoint_peer_urls,
                DEFAULT_BLOCK_PEER_TIMEOUT,
            )),
            rest: true,
        }
    }

    /// A backend with no REST peer (issue #2741): go's catchpoint catchup on a
    /// P2P network fetches the catchpoint file (`ledgerFetcher`) and the blocks
    /// (`universalBlockFetcher`, `HTTPPeer` branch) from the network's own
    /// peers (`makeCatchpointPeerSelector`: `PeersPhonebookRelays`, then
    /// `PeersPhonebookArchivalNodes`) over HTTP on libp2p `/http/1.1`. Here the
    /// candidates are the peers `p2p_transport` is connected to when the
    /// backend is built (a fresh backend is built for every catchup run, see
    /// [`Self::with_catchpoint_peers_and_p2p`]); a node's bootstrap relays are
    /// among them. The network round is not known (`get_current_round` is
    /// `NotFound`, so the orchestrator stops at the catchpoint round and the
    /// node's catchup service continues, as go's catchpoint service hands
    /// over after the catchpoint's blocks).
    fn p2p_only(
        p2p_transport: &Arc<P2pTransport>,
        genesis_id: &str,
        download_config: algo_rest_client::CatchpointDownloadConfig,
        ledger_download_retry_attempts: usize,
        network: Option<&str>,
        cancel: CancellationToken,
    ) -> Self {
        let catchpoint_source = RankedCatchpointSource::new(&[], download_config)
            .with_ledger_download_retry_attempts(ledger_download_retry_attempts);
        push_connected_p2p_peers(&catchpoint_source, p2p_transport);
        let http_transport: Arc<dyn HttpPeerTransport> =
            Arc::new(P2pHttpPeerTransport::new(Arc::clone(p2p_transport)));
        let peers: Vec<String> = p2p_transport
            .get_peers(&[])
            .iter()
            .map(|p| p.get_address().to_string())
            .collect();
        Self {
            client: AlgodClient::new("http://127.0.0.1:0", ""),
            catchpoint_source,
            runtime: BlockingRuntime::current(cancel),
            network: network.map(str::to_string),
            blocks: Arc::new(RotatingBlockSource::over_stream(
                &peers,
                http_transport,
                genesis_id,
                P2P_BLOCK_FETCH_TIMEOUT,
            )),
            rest: false,
        }
    }

    /// Overrides the per-peer, per-request block fetch timeout (issue #2095).
    #[cfg(test)]
    fn with_block_fetch_timeout(mut self, timeout: std::time::Duration) -> Self {
        Arc::get_mut(&mut self.blocks)
            .expect("block source is not shared during construction")
            .timeout = timeout;
        self
    }

    /// Extends [`Self::with_catchpoint_peers`] with every peer a live,
    /// running [`P2pTransport`] is currently connected to (issue #1130) —
    /// the production wiring issue #1127 built the building blocks for
    /// (`CatchpointDownloader::with_p2p_transport`/`HttpPeerTransport`,
    /// `RankedCatchpointSource::push_p2p_peer`, `P2pHttpPeerTransport`) but
    /// never called from a real node-startup path.
    ///
    /// Each connected peer is pushed into the same ranked candidate pool
    /// [`RankedCatchpointSource::new`]'s HTTP peers already occupy, routed
    /// through [`P2pHttpPeerTransport`] so its `CatchpointDownloader` speaks
    /// HTTP-over-`/algorand-http/1.0.0` to that peer instead of plain-TCP
    /// `reqwest` — mirroring issue #901's `create_peer_selector`
    /// topology-wiring for block fetch (`GossipBlockFetcher`/
    /// `P2pBlockFetcher` in `participate.rs`, which likewise reads
    /// `P2pTransport`'s live peer set at fetch-call time rather than a
    /// point-in-time snapshot).
    ///
    /// # Peer set: a snapshot taken once, at construction
    ///
    /// go's `CatchpointCatchupService.blocksDownloadPeerSelector`
    /// (`catchup/catchpointService.go`, built via
    /// `makeCatchpointPeerSelector(cs.net)`) re-queries `net.GetPeers(...)`
    /// fresh on every `getNextPeer()` call for the run's whole duration
    /// (`catchup/classBasedPeerSelector.go`'s `rankPooledPeerSelector` holds
    /// only the live `peersRetriever` interface, never a copied peer list) —
    /// so go's peer set really is continuously live for as long as one
    /// catchup run lasts, not just at its start.
    /// [`RankedCatchpointSource::push_p2p_peer`] (#1127) only supports
    /// *adding* candidates — it has no removal/refresh API — so this
    /// constructor instead takes a one-time snapshot of `p2p_transport`'s
    /// currently-connected peers when the backend is built. That is an
    /// acceptable approximation here (not a live-updating list *during* a
    /// single run) because a fresh [`AlgodSyncBackend`] — and thus a fresh
    /// snapshot — is built for every catchup attempt
    /// (`build_algod_sync_backend` is called anew by every
    /// `OrchestratorCatchupRunner::run`/standalone [`run`] invocation): a
    /// peer that connects mid-run is missed for *that* run but present on
    /// the next one. Making the peer set continuously live mid-run would
    /// require `RankedCatchpointSource` itself to grow a peer-removal/
    /// refresh API, a distinct change from this issue's node-startup wiring
    /// — left as a follow-up.
    #[allow(clippy::too_many_arguments)]
    fn with_catchpoint_peers_and_p2p(
        algod_url: &str,
        algod_token: &str,
        extra_catchpoint_peer_urls: &[String],
        p2p_transport: Option<&Arc<P2pTransport>>,
        download_config: algo_rest_client::CatchpointDownloadConfig,
        ledger_download_retry_attempts: usize,
        network: Option<&str>,
        cancel: CancellationToken,
    ) -> Self {
        let backend = Self::with_catchpoint_peers(
            algod_url,
            algod_token,
            extra_catchpoint_peer_urls,
            download_config,
            ledger_download_retry_attempts,
            network,
            cancel,
        );
        if let Some(transport) = p2p_transport {
            push_connected_p2p_peers(&backend.catchpoint_source, transport);
        }
        backend
    }
}

/// Push every peer `transport` is currently connected to into `source`'s
/// ranked candidate pool (issues #1130, #2079). Shared by
/// [`AlgodSyncBackend::with_catchpoint_peers_and_p2p`] and the `--gossip`
/// [`GossipSyncBackend`] so both rank P2P peers identically.
fn push_connected_p2p_peers(source: &RankedCatchpointSource, transport: &Arc<P2pTransport>) {
    let http_transport: Arc<dyn HttpPeerTransport> =
        Arc::new(P2pHttpPeerTransport::new(Arc::clone(transport)));
    let peers = transport.get_peers(&[]);
    let peer_count = peers.len();
    for peer in peers {
        source.push_p2p_peer(peer.get_address().to_string(), Arc::clone(&http_transport));
    }
    if peer_count > 0 {
        info!(
            peer_count,
            "wired connected P2P peer(s) into catchpoint download ranking"
        );
    }
}

/// One candidate peer for block fetching (see [`RotatingBlockSource`]).
struct BlockPeer {
    url: String,
    token: String,
    /// `/v1/{genesis}/block/{round}` block-service fetcher, used when the
    /// peer's REST `/v2/blocks` fails (issue #1650: a relay's gossip port has
    /// no `/v2/*` routes at all). `None` until
    /// [`RotatingBlockSource::enable_block_service`].
    http: Option<HttpBlockFetcher>,
    /// HTTP over libp2p `/http/1.1` to the peer `url` names (a peer ID) and
    /// the genesis ID of the block path (issue #2741). When set, the block is
    /// fetched only this way (go `HTTPFetcher` on a P2P `HTTPPeer`).
    stream: Option<(Arc<dyn HttpPeerTransport>, String)>,
}

/// A [`BlockSource`] that rotates across several candidate peers (issue
/// #2095): the peer that served the last block is tried first; if it is
/// unreachable, stalls past `timeout`, or answers "requested block is not
/// available" (pruned), the next candidate is tried and the first that
/// serves becomes preferred. With several peers each attempt is a single
/// request bounded by `timeout` (no client retry ladder), so a dead peer
/// costs one timeout. go's catchup service uses a ranked `peerSelector`
/// (`catchup/service.go`); this is a sticky-index rotation with no ranking.
struct RotatingBlockSource {
    /// Index 0 is the primary (`algod_url`).
    peers: Vec<BlockPeer>,
    timeout: std::time::Duration,
    preferred: std::sync::atomic::AtomicUsize,
}

impl RotatingBlockSource {
    fn new(
        primary_url: &str,
        token: &str,
        extra_urls: &[String],
        timeout: std::time::Duration,
    ) -> Self {
        let peers = std::iter::once(primary_url)
            .chain(extra_urls.iter().map(String::as_str))
            .map(|u| BlockPeer {
                url: u.to_string(),
                token: token.to_string(),
                http: None,
                stream: None,
            })
            .collect();
        Self {
            peers,
            timeout,
            preferred: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Peers reached by HTTP over a stream transport (libp2p `/http/1.1`,
    /// issue #2741), each named by its peer ID.
    fn over_stream(
        peer_ids: &[String],
        transport: Arc<dyn HttpPeerTransport>,
        genesis_id: &str,
        timeout: std::time::Duration,
    ) -> Self {
        let peers = peer_ids
            .iter()
            .map(|id| BlockPeer {
                url: id.clone(),
                token: String::new(),
                http: None,
                stream: Some((Arc::clone(&transport), genesis_id.to_string())),
            })
            .collect();
        Self {
            peers,
            timeout,
            preferred: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn enable_block_service(&mut self, genesis_id: &str) {
        for peer in &mut self.peers {
            peer.http = HttpBlockFetcher::with_timeout(&peer.url, genesis_id, self.timeout).ok();
        }
    }

    /// Worst-case wall time of one fetch, for sizing the parallel fetcher's
    /// drain: every peer runs to its timeout (REST then block service).
    fn worst_case_request_time(&self) -> std::time::Duration {
        if self.peers.len() == 1 {
            return ClientConfig::default()
                .worst_case_request_time()
                .saturating_add(self.timeout);
        }
        self.timeout
            .saturating_mul(2)
            .saturating_mul(self.peers.len() as u32)
    }

    /// One peer: REST `/v2/blocks/{round}` first, then the peer's `/v1`
    /// block service. Both return the `{block, cert}` msgpack wrapper
    /// `decode_block_response` accepts.
    async fn fetch_from(&self, idx: usize, retries: u32, round: u64) -> Result<Vec<u8>, AlgoError> {
        let peer = &self.peers[idx];
        if let Some((transport, genesis_id)) = &peer.stream {
            return algo_rest_client::fetch_block_over_stream(
                transport.as_ref(),
                &peer.url,
                genesis_id,
                round,
                self.timeout,
            )
            .await
            .map_err(|e| {
                let message = format!("block {round} over P2P /http/1.1 from {}: {e}", peer.url);
                if matches!(
                    e,
                    algo_rest_client::HttpBlockFetchError::BlockNotAvailable { .. }
                ) {
                    AlgoError::NotFound(message)
                } else {
                    AlgoError::Network { message }
                }
            });
        }
        let client = AlgodClient::with_config(
            &peer.url,
            &peer.token,
            ClientConfig {
                timeout: self.timeout,
                max_retries: retries,
                ..Default::default()
            },
        );
        match client.get_block_raw(Round(round)).await {
            Ok(raw) => Ok(raw),
            Err(rest_err) => match &peer.http {
                Some(fetcher) => fetcher.fetch_block(round).await.map_err(|http_err| {
                    let message = format!(
                        "block {round}: REST /v2/blocks failed ({rest_err}); \
                         /v1 block-service fallback failed ({http_err})"
                    );
                    // Both services say the round is absent: keep the class so
                    // range replay can tell "peer lacks the round" from a
                    // transport failure (`collect_block_range`).
                    if matches!(rest_err, AlgoError::NotFound(_))
                        && matches!(
                            http_err,
                            algo_rest_client::HttpBlockFetchError::BlockNotAvailable { .. }
                        )
                    {
                        AlgoError::NotFound(message)
                    } else {
                        AlgoError::Network { message }
                    }
                }),
                None => Err(rest_err),
            },
        }
    }

    async fn fetch_raw(&self, round: u64) -> Result<Vec<u8>, AlgoError> {
        use std::sync::atomic::Ordering;
        let total = self.peers.len();
        if total == 0 {
            return Err(AlgoError::Network {
                message: format!("block {round}: no peer to fetch it from"),
            });
        }
        let start = self.preferred.load(Ordering::Relaxed) % total;
        // With a single peer there is nobody to rotate to, so keep the
        // client's own retries; with several, one bounded attempt per peer.
        let retries = if total == 1 {
            ClientConfig::default().max_retries
        } else {
            0
        };
        let mut errors: Vec<String> = Vec::new();
        let mut last_err: Option<AlgoError> = None;
        let mut all_not_found = true;
        for step in 0..total {
            let idx = (start + step) % total;
            match self.fetch_from(idx, retries, round).await {
                Ok(raw) => {
                    self.preferred.store(idx, Ordering::Relaxed);
                    return Ok(raw);
                }
                Err(e) => {
                    if total > 1 {
                        warn!(round, peer = %self.peers[idx].url, error = %e,
                            "block fetch failed, rotating to the next peer");
                    }
                    all_not_found &= matches!(e, AlgoError::NotFound(_));
                    errors.push(format!("{}: {e}", self.peers[idx].url));
                    last_err = Some(e);
                }
            }
        }
        if let (1, Some(e)) = (total, last_err) {
            // Single peer: keep the original error class and text.
            return Err(e);
        }
        let message = format!(
            "block {round}: every candidate peer failed: {}",
            errors.join(" | ")
        );
        // Every peer says the round is absent: the range is exhausted, not
        // broken (keeps `collect_block_range`'s clean-shortfall hand-off).
        Err(if all_not_found {
            AlgoError::NotFound(message)
        } else {
            AlgoError::Network { message }
        })
    }
}

#[async_trait::async_trait]
impl BlockSource for RotatingBlockSource {
    async fn get_block_raw(&self, round: Round) -> algo_error::Result<Vec<u8>> {
        self.fetch_raw(round.0).await
    }

    async fn get_block(&self, round: Round) -> algo_error::Result<algo_types::BlockResponse> {
        decode_block_response(&self.fetch_raw(round.0).await?)
    }

    async fn get_status(&self) -> algo_error::Result<algo_rest_client::NodeStatus> {
        Err(AlgoError::Network {
            message: "RotatingBlockSource does not support get_status".into(),
        })
    }

    async fn wait_for_round(
        &self,
        _round: Round,
    ) -> algo_error::Result<algo_rest_client::NodeStatus> {
        Err(AlgoError::Network {
            message: "RotatingBlockSource does not support wait_for_round".into(),
        })
    }
}

impl SyncBackend for AlgodSyncBackend {
    fn is_noop(&self) -> bool {
        false
    }

    fn download_catchpoint(
        &self,
        genesis_id: &str,
        round: u64,
        dest_path: &std::path::Path,
    ) -> Result<(), AlgoError> {
        download_and_join_writers(
            &self.runtime,
            &self.catchpoint_source,
            genesis_id,
            round,
            dest_path,
        )
    }

    fn rank_last_catchpoint_peer_down(&self) {
        self.catchpoint_source.rank_last_peer_down();
    }

    fn fetch_block_raw(&self, round: u64) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError> {
        self.runtime.block_on(self.fetch_block_raw_async(round))
    }

    fn fetch_block(&self, round: u64) -> Result<Block, AlgoError> {
        self.runtime.block_on(self.fetch_block_async(round))
    }

    fn get_current_round(&self) -> Result<u64, AlgoError> {
        if !self.rest {
            // No REST peer (P2P-only, issue #2741): the orchestrator stops at
            // the catchpoint round on `NotFound` (issue #1654).
            return Err(AlgoError::NotFound(
                "P2P-only catchup: no peer reports the network round".to_string(),
            ));
        }
        self.runtime.block_on(async {
            let status = self.client.get_status().await?;
            Ok(status.last_round)
        })
    }

    fn discover_catchpoint(&self) -> Result<Option<String>, AlgoError> {
        if !self.rest {
            return Ok(None);
        }
        self.runtime.block_on(discover_catchpoint_with_fallback(
            &self.client,
            self.network.as_deref(),
        ))
    }

    fn fetch_block_range(
        &self,
        start: u64,
        end: u64,
        concurrency: usize,
        cancel: &CancellationToken,
    ) -> BatchFetch {
        if start > end {
            return BatchFetch::complete(Vec::new());
        }

        let cancel = cancel.clone();
        self.runtime.fetch_range(|backend_cancel| async move {
            // Rotate across the candidate peers like the single-block
            // path (issue #2095). Size the drain from the source's own
            // timeouts, not a separately constructed default (issue #1755).
            let drain = sync_tuning().drain_budget(self.blocks.worst_case_request_time());
            let source: Arc<dyn BlockSource> = Arc::clone(&self.blocks) as Arc<dyn BlockSource>;
            let fetcher = ParallelBlockFetcher::new(source, concurrency).with_drain_timeout(drain);
            collect_block_range_until(&fetcher, start, end, &cancel, &backend_cancel).await
        })
    }
}

/// The runtime a sync backend's blocking calls run their async requests on,
/// plus the orchestrator's cancellation token that ends them (issue #2121).
/// Shared by [`AlgodSyncBackend`] and [`GossipSyncBackend`]; the token is a
/// required constructor argument so no backend can be built that silently
/// ignores a shutdown.
struct BlockingRuntime {
    rt: tokio::runtime::Handle,
    cancel: CancellationToken,
}

impl BlockingRuntime {
    /// The current runtime, ended by `cancel`.
    fn current(cancel: CancellationToken) -> Self {
        Self {
            rt: tokio::runtime::Handle::current(),
            cancel,
        }
    }

    /// Run `fut` from the (blocking) sync thread, ending it with a
    /// cancellation error as soon as the backend's token fires.
    fn block_on<T>(
        &self,
        fut: impl std::future::Future<Output = Result<T, AlgoError>>,
    ) -> Result<T, AlgoError> {
        block_on_until_cancelled(&self.rt, &self.cancel, fut)
    }

    /// Run a range fetch (`SyncBackend::fetch_block_range`) to completion
    /// from the (blocking) sync thread. `fetch` gets the backend's token and
    /// races it, together with the caller's own, inside the fetch itself
    /// ([`collect_block_range_until`]), so that whichever fires, the fetch
    /// still returns the prefix served before it (issue #1725) instead of
    /// being dropped with nothing to show (issue #2121). No combined token or
    /// forwarding future is needed (issue #2144).
    fn fetch_range<F, Fut>(&self, fetch: F) -> BatchFetch
    where
        F: FnOnce(CancellationToken) -> Fut,
        Fut: std::future::Future<Output = BatchFetch>,
    {
        tokio::task::block_in_place(|| self.rt.block_on(fetch(self.cancel.clone())))
    }
}

/// How long to wait for the download's writer threads once the download has
/// ended (issue #2139). One file operation is in flight at most, so this is
/// only reached when the disk is stuck.
const WRITER_JOIN_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

/// `SyncBackend::download_catchpoint` for a [`RankedCatchpointSource`]: run
/// the download, and, however it ended (done, failed, or dropped because the
/// token fired), wait until its writer threads have exited before returning.
/// The orchestrator deletes the catchpoint files right after a cancelled
/// download returns, and no write or rename may land after that (issue
/// #2139).
fn download_and_join_writers(
    runtime: &BlockingRuntime,
    source: &RankedCatchpointSource,
    genesis_id: &str,
    round: u64,
    dest_path: &std::path::Path,
) -> Result<(), AlgoError> {
    let result = runtime.block_on(source.download(genesis_id, round, dest_path, None));
    if !source.wait_for_writers(WRITER_JOIN_BUDGET) {
        warn!(
            round,
            "a catchpoint writer thread did not exit within {WRITER_JOIN_BUDGET:?};              a leftover file is removed by the next run's sweep"
        );
    }
    result
}

/// Drive `fut` on `rt` from a blocking thread (the sync orchestrator's, or a
/// lookback prefetch worker), giving up with
/// [`algo_ledger::sync::cancelled_error`] as soon as `cancel` fires (issue
/// #2121). A node shutdown then ends an in-flight block request at once
/// instead of waiting out its per-peer timeouts while the runtime is
/// dropped under it, which is what made the request's timers panic with "A
/// Tokio 1.x context was found, but it is being shutdown".
fn block_on_until_cancelled<T>(
    rt: &tokio::runtime::Handle,
    cancel: &CancellationToken,
    fut: impl std::future::Future<Output = Result<T, AlgoError>>,
) -> Result<T, AlgoError> {
    tokio::task::block_in_place(|| {
        rt.block_on(async {
            tokio::select! {
                // Biased toward completion: work that already finished is kept
                // even when the token has fired too, not discarded as
                // cancelled (a download that completed is a download).
                biased;
                result = fut => result,
                _ = cancel.cancelled() => Err(algo_ledger::sync::cancelled_error()),
            }
        })
    })
}

/// [`collect_block_range_until`] for a caller with only its own token.
#[cfg(test)]
async fn collect_block_range(
    fetcher: &ParallelBlockFetcher,
    start: u64,
    end: u64,
    cancel: &CancellationToken,
) -> BatchFetch {
    collect_block_range_until(fetcher, start, end, cancel, &CancellationToken::new()).await
}

/// Fetch the inclusive range `[start, end]` through `fetcher`.
///
/// Returns a [`BatchFetch`] (see [`SyncBackend::fetch_block_range`]): the
/// in-order PREFIX of the range that arrived, plus the reason the range was
/// not completed, if any. The caller applies the prefix before acting on the
/// shortfall, so a retry never re-fetches it. Shared by the REST and gossip
/// [`SyncBackend`]s (issue #1719 unified their two identical copies).
///
/// When the pipeline closes early, the error recorded for the LOWEST failed
/// round (via [`ParallelBlockFetcher::fetch_range_tracked`]) decides, but only
/// if it is for the very next round the consumer needed (`start + prefix
/// length`); an earlier round with no recorded outcome (still slow, or
/// cancelled) means the real cause is unknown and is treated as a hard error:
/// - that error is [`AlgoError::NotFound`] (a genuine 404 / "round not
///   available"): a non-empty prefix is `error: None` (a clean "peer lacks
///   the next round" shortfall); an empty one keeps `Some(NotFound)` ("peer
///   cannot serve this range");
/// - any other error (transport, 401, 5xx, decode, ...) is returned with its
///   class unchanged and the fetched prefix preserved (issue #1725).
///
/// `cancel` is the CALLER's token (the orchestrator's, issue #1724): a child
/// token is derived for the fetcher, so cancelling the parent aborts the
/// in-flight fetch tasks promptly (reported as a "cancelled" error, never a
/// `NotFound` hand-off), while finishing or failing this call cancels only the
/// child, so no background fetch task outlives the call and the parent is
/// untouched.
///
/// An inverted range (`end < start`) is empty and `end == u64::MAX` is
/// rejected (the half-open fetch range cannot express it).
///
/// `backend_cancel` is the sync backend's own token (a node shutdown or an
/// abort): when it fires the call ends too, returning the prefix received so
/// far exactly like a cancelled `cancel` (issue #2144).
async fn collect_block_range_until(
    fetcher: &ParallelBlockFetcher,
    start: u64,
    end: u64,
    cancel: &CancellationToken,
    backend_cancel: &CancellationToken,
) -> BatchFetch {
    if end < start {
        return BatchFetch::complete(Vec::new());
    }
    if end == u64::MAX {
        return BatchFetch::failed(
            Vec::new(),
            AlgoError::Ledger {
                message: "block range end u64::MAX is not supported".to_string(),
            },
        );
    }
    let expected = end - start + 1;
    let child = cancel.child_token();
    let _stop_fetcher = child.clone().drop_guard();
    // fetch_range uses half-open [start, end), so add 1 to include `end`.
    let (mut rx, first_error) = fetcher.fetch_range_tracked(Round(start), Round(end + 1), child);
    let mut blocks = Vec::with_capacity(expected.min(4096) as usize);
    loop {
        let next = tokio::select! {
            // Biased toward blocks already received: they are part of the
            // prefix even when the backend's token has fired too.
            biased;
            next = rx.recv() => next,
            // Returning drops `_stop_fetcher`, which stops the fetch tasks.
            _ = backend_cancel.cancelled() => None,
        };
        let Some((round, block_resp)) = next else {
            break;
        };
        blocks.push((round.0, block_resp.block));
    }
    if blocks.len() as u64 == expected {
        return BatchFetch::complete(blocks);
    }
    if cancel.is_cancelled() || backend_cancel.is_cancelled() {
        return BatchFetch::cancelled(blocks, start, end);
    }
    let next_needed = start + blocks.len() as u64;
    let cause = first_error.lock().ok().and_then(|mut slot| slot.take());
    match cause {
        // The lowest failed round is exactly the one we are stuck on.
        Some((round, e)) if round.0 == next_needed => match e {
            AlgoError::NotFound(_) if !blocks.is_empty() => BatchFetch::complete(blocks),
            e => BatchFetch::failed(blocks, e),
        },
        // The round we need has no recorded outcome (a later round failed
        // first, or the pipeline was cancelled): the cause is unknown, so do
        // not classify it as "peer cannot serve".
        // The drain budget expired while a LOWER round (the one we need) had
        // not reported, but a higher round failed: surface that failure
        // instead of the generic "no recorded outcome". A 404 is not
        // trusted (we do not know what the needed round would have said), so
        // it must not turn into a hand-off.
        Some((round, e)) => {
            let note = format!(
                "round {next_needed} had not reported when the drain after the failure of \
                 round {round} expired"
            );
            warn!(note, error = %e, "block fetch failed");
            match e {
                AlgoError::NotFound(m) => BatchFetch::failed(
                    blocks,
                    AlgoError::Network {
                        message: format!("{note}: {m}"),
                    },
                ),
                e => BatchFetch::failed(blocks, e),
            }
        }
        _ => {
            let got = blocks.len();
            BatchFetch::failed(
                blocks,
                AlgoError::Ledger {
                    message: format!(
                        "parallel fetch incomplete: expected {expected} blocks, got {got} \
                         (round {next_needed} has no recorded outcome)"
                    ),
                },
            )
        }
    }
}

/// Build the same [`SyncBackend`] the standalone `algod-rust sync`
/// subcommand uses, for reuse by [`crate::live_catchup::OrchestratorCatchupRunner`]
/// (issue #937's live-toggle catchpoint catchup). Kept as a thin
/// `pub(crate)` wrapper rather than making [`AlgodSyncBackend`] itself
/// public, since its type is otherwise an internal implementation detail
/// of this module.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_algod_sync_backend(
    algod_url: &str,
    algod_token: &str,
    extra_catchpoint_peer_urls: &[String],
    p2p_transport: Option<&Arc<P2pTransport>>,
    download_config: algo_rest_client::CatchpointDownloadConfig,
    ledger_download_retry_attempts: usize,
    network: Option<&str>,
    genesis_id: &str,
    cancel: &CancellationToken,
) -> impl SyncBackend {
    // Issue #2741: no REST peer, only the P2P network (go catches up from its
    // P2P peers over `/http/1.1`).
    if algod_url.is_empty() {
        if let Some(transport) = p2p_transport {
            return AlgodSyncBackend::p2p_only(
                transport,
                genesis_id,
                download_config,
                ledger_download_retry_attempts,
                network,
                cancel.clone(),
            );
        }
    }
    AlgodSyncBackend::with_catchpoint_peers_and_p2p(
        algod_url,
        algod_token,
        extra_catchpoint_peer_urls,
        p2p_transport,
        download_config,
        ledger_download_retry_attempts,
        network,
        cancel.clone(),
    )
    .with_http_block_fetcher(genesis_id)
}

// ---------------------------------------------------------------------------
// GossipSyncBackend — SyncBackend using gossip-first with HTTP fallback
// ---------------------------------------------------------------------------

/// Source selection policy for block fetching.
///
/// Mirrors Go's catchup service approach: gossip (WebSocket unicast) is
/// preferred for live blocks because it is lower latency and leverages
/// the existing peer mesh. HTTP block fetch is used as a fallback when
/// gossip fails or for gap-fill / recovery scenarios.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockSourcePolicy {
    /// Try gossip first, fall back to HTTP on failure (default for live sync).
    GossipFirst,
    /// Use HTTP only (for recovery / gap-fill when no peers are available).
    HttpOnly,
    /// Use gossip only (when HTTP endpoint is not available).
    ///
    /// `build_catchpoint_backend` never selects this today — the CLI
    /// wiring only ever picks `GossipFirst` (peers connected) or `HttpOnly`
    /// (no peers), since the REST endpoint is always available on the
    /// `catchpoint-sync` path. Kept as a selectable policy (and exercised
    /// directly by `GossipSyncBackend`'s unit tests below) for callers that
    /// construct a `GossipSyncBackend` directly without an HTTP endpoint.
    #[allow(dead_code)]
    GossipOnly,
}

// ---------------------------------------------------------------------------
// HttpBlockFetcherSource — BlockSource adapter for HttpBlockFetcher
// ---------------------------------------------------------------------------

/// A [`BlockSource`] adapter that wraps [`HttpBlockFetcher`] so it can be used
/// with [`ParallelBlockFetcher`] and other `BlockSource`-based infrastructure.
///
/// This ensures batch fetches route through the same HTTP block fetcher that
/// single-block fetches use, rather than constructing ad-hoc `AlgodClient`
/// instances.
///
/// Rotates across several candidate peers' fetchers (issue #2095): the one
/// that served the last block is tried first, and an unreachable, stalled
/// (each fetcher carries its own request timeout) or pruned peer is skipped
/// for the next. If every peer answers 404 the result stays
/// [`AlgoError::NotFound`] so range replay's clean hand-off still works.
struct HttpBlockFetcherSource {
    /// Index 0 is the primary peer.
    fetchers: Vec<HttpBlockFetcher>,
    preferred: std::sync::atomic::AtomicUsize,
}

impl HttpBlockFetcherSource {
    fn new(primary: HttpBlockFetcher) -> Self {
        Self {
            fetchers: vec![primary],
            preferred: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Fetch the raw `{block, cert}` body for `round`, rotating across the
    /// peers, and return it with the base URL of the peer that served it.
    async fn fetch_raw_from_any(&self, round: Round) -> algo_error::Result<(Vec<u8>, &str)> {
        use std::sync::atomic::Ordering;
        let total = self.fetchers.len();
        let start = self.preferred.load(Ordering::Relaxed) % total;
        let mut last_err: Option<AlgoError> = None;
        let mut all_not_found = true;
        for step in 0..total {
            let idx = (start + step) % total;
            match self.fetchers[idx].fetch_block(round.0).await {
                Ok(raw) => {
                    self.preferred.store(idx, Ordering::Relaxed);
                    return Ok((raw, self.fetchers[idx].base_url()));
                }
                Err(e) => {
                    let err = match e {
                        // The peer answered 404: it does not have that round
                        // (e.g. a non-archival relay past its retention
                        // window). Keep that class so replay can tell it from
                        // a transport failure.
                        algo_rest_client::HttpBlockFetchError::BlockNotAvailable { .. } => {
                            AlgoError::NotFound(format!(
                                "HTTP block fetch for round {}: {e}",
                                round.0
                            ))
                        }
                        e => AlgoError::Network {
                            message: format!("HTTP block fetch failed for round {}: {e}", round.0),
                        },
                    };
                    if total > 1 {
                        debug!(round = round.0, peer = idx, error = %err,
                            "HTTP block fetch failed, rotating to the next peer");
                    }
                    all_not_found &= matches!(err, AlgoError::NotFound(_));
                    last_err = Some(err);
                }
            }
        }
        let err = last_err.expect("at least one HTTP block fetcher");
        if total == 1 {
            return Err(err);
        }
        let message = format!("all {total} HTTP block peers failed; last: {err}");
        Err(if all_not_found {
            AlgoError::NotFound(message)
        } else {
            AlgoError::Network { message }
        })
    }
}

#[async_trait::async_trait]
impl BlockSource for HttpBlockFetcherSource {
    async fn get_block_raw(&self, round: Round) -> algo_error::Result<Vec<u8>> {
        Ok(self.fetch_raw_from_any(round).await?.0)
    }

    /// A body that does not decode is reported like go's `processBlockBytes`
    /// (`errCannotDecodeBlock`: round, peer and the decoder's detail).
    async fn get_block(&self, round: Round) -> algo_error::Result<algo_types::BlockResponse> {
        let (raw, peer) = self.fetch_raw_from_any(round).await?;
        decode_block_response(&raw)
            .map_err(|e| algo_rest_client::cannot_decode_block(round, peer, e))
    }

    async fn get_status(&self) -> algo_error::Result<algo_rest_client::NodeStatus> {
        // HttpBlockFetcher does not support status queries; this adapter is
        // only used by ParallelBlockFetcher which never calls get_status.
        Err(AlgoError::Network {
            message: "HttpBlockFetcherSource does not support get_status".into(),
        })
    }

    async fn wait_for_round(
        &self,
        _round: Round,
    ) -> algo_error::Result<algo_rest_client::NodeStatus> {
        Err(AlgoError::Network {
            message: "HttpBlockFetcherSource does not support wait_for_round".into(),
        })
    }
}

// ---------------------------------------------------------------------------
// FallbackBlockSource — tries gossip, then HTTP
// ---------------------------------------------------------------------------

/// A [`BlockSource`] wrapper that tries gossip first, then falls back to HTTP.
///
/// This enables `ParallelBlockFetcher` to transparently retry failed gossip
/// fetches via HTTP, so that a single-round gossip failure does not cancel
/// the entire batch pipeline.
///
/// The HTTP fallback uses [`HttpBlockFetcherSource`] to ensure consistency
/// with the single-block fetch path (which routes through `HttpBlockFetcher`).
struct FallbackBlockSource {
    gossip: Arc<GossipBlockSource>,
    http: Arc<HttpBlockFetcherSource>,
}

#[async_trait::async_trait]
impl BlockSource for FallbackBlockSource {
    async fn get_block_raw(&self, round: Round) -> algo_error::Result<Vec<u8>> {
        match self.gossip.get_block_raw(round).await {
            Ok(raw) => Ok(raw),
            Err(_gossip_err) => {
                debug!(
                    round = round.0,
                    "gossip get_block_raw failed, falling back to HTTP"
                );
                self.http.get_block_raw(round).await
            }
        }
    }

    async fn get_block(&self, round: Round) -> algo_error::Result<algo_types::BlockResponse> {
        match self.gossip.get_block(round).await {
            Ok(block) => Ok(block),
            Err(_gossip_err) => {
                debug!(
                    round = round.0,
                    "gossip get_block failed, falling back to HTTP"
                );
                self.http.get_block(round).await
            }
        }
    }

    async fn get_status(&self) -> algo_error::Result<algo_rest_client::NodeStatus> {
        // Status queries are not supported via the HTTP block fetcher;
        // callers needing status should use the REST client directly.
        Err(AlgoError::Network {
            message: "FallbackBlockSource does not support get_status".into(),
        })
    }

    async fn wait_for_round(
        &self,
        _round: Round,
    ) -> algo_error::Result<algo_rest_client::NodeStatus> {
        Err(AlgoError::Network {
            message: "FallbackBlockSource does not support wait_for_round".into(),
        })
    }
}

/// A [`SyncBackend`] implementation that fetches blocks via gossip (WebSocket
/// unicast) with HTTP fallback, suitable for the live sync phase after an
/// initial catchpoint/REST bootstrap completes.
///
/// This is the gossip-aware counterpart to [`AlgodSyncBackend`], which uses
/// only the REST API. The source selection policy determines the priority
/// order for block fetching:
///
/// - **Live blocks**: gossip-first (`GossipBlockSource`), HTTP fallback
/// - **Gap fill / recovery**: HTTP (`HttpBlockFetcher`), gossip fallback
///
/// The `download_catchpoint` and `discover_catchpoint` operations delegate
/// to the REST client since those are inherently HTTP operations.
pub struct GossipSyncBackend {
    /// Gossip-based block source (WebSocket unicast to peers).
    gossip: Arc<GossipBlockSource>,
    /// HTTP block fetcher for fallback / gap-fill.
    http: Arc<HttpBlockFetcherSource>,
    /// REST client for operations that are inherently HTTP-only
    /// (catchpoint download, catchpoint discovery, status queries).
    rest_client: AlgodClient,
    /// Ranked catchpoint source for `download_catchpoint` (issue #2076):
    /// `algod_url` plus any `--catchpoint-peer-url` peers, as in
    /// [`AlgodSyncBackend`].
    catchpoint_source: RankedCatchpointSource,
    /// Runtime + cancellation token for the blocking calls (issue #2121).
    runtime: BlockingRuntime,
    /// Source selection policy.
    policy: BlockSourcePolicy,
    /// Concurrency for batch fetches.
    concurrency: usize,
    /// Worst-case wall time of fetching one round through the configured
    /// policy (gossip attempts across peers plus any HTTP fallback); `ZERO`
    /// if unknown. Feeds [`SyncTuning::drain_budget`].
    worst_case_round_time: std::time::Duration,
    /// The network preset name -- see `AlgodSyncBackend`'s `network` field
    /// doc comment (issue #1604).
    network: Option<String>,
}

impl GossipSyncBackend {
    /// Record the worst-case time to fetch one round so a failing parallel
    /// fetch drains in-flight rounds for at least that long.
    #[must_use]
    pub fn with_worst_case_round_time(mut self, worst_case: std::time::Duration) -> Self {
        self.worst_case_round_time = worst_case;
        self
    }

    /// Adds extra candidate peers' HTTP block fetchers (issue #2095): the
    /// HTTP fallback and range fetch rotate across them and the primary.
    #[must_use]
    pub fn with_extra_http_fetchers(mut self, extra: Vec<HttpBlockFetcher>) -> Self {
        Arc::get_mut(&mut self.http)
            .expect("HTTP block source is not shared during construction")
            .fetchers
            .extend(extra);
        self
    }

    /// Create a new `GossipSyncBackend`.
    ///
    /// # Arguments
    ///
    /// * `gossip` — The gossip block source (WebSocket unicast peers).
    /// * `http_fetcher` — HTTP block fetcher for fallback.
    /// * `algod_url` — REST API URL for status/catchpoint operations.
    /// * `algod_token` — REST API token.
    /// * `policy` — Source selection policy (default: `GossipFirst`).
    /// * `concurrency` — Number of concurrent fetches for batch operations.
    /// * `catchpoint_source` — ranked catchpoint-download source (algod_url
    ///   plus any `--catchpoint-peer-url` peers, issue #2076), built with
    ///   [`ranked_catchpoint_source`] from the `config.json` download
    ///   settings (issue #1289).
    /// * `network` — the network preset name (e.g. `"mainnet"`), if
    ///   recognized (issue #1604), for [`Self::discover_catchpoint`]'s
    ///   static-index fallback. `None` keeps the pre-#1604 REST-only
    ///   discovery behavior.
    /// * `cancel` — the orchestrator's token (issue #2121): every blocking
    ///   call ends at once when it fires.
    #[allow(clippy::too_many_arguments)]
    pub fn with_network(
        gossip: Arc<GossipBlockSource>,
        http_fetcher: HttpBlockFetcher,
        algod_url: &str,
        algod_token: &str,
        policy: BlockSourcePolicy,
        concurrency: usize,
        catchpoint_source: RankedCatchpointSource,
        network: Option<&str>,
        cancel: CancellationToken,
    ) -> Self {
        let rest_client = AlgodClient::new(algod_url, algod_token);
        Self {
            gossip,
            http: Arc::new(HttpBlockFetcherSource::new(http_fetcher)),
            rest_client,
            catchpoint_source,
            runtime: BlockingRuntime::current(cancel),
            policy,
            concurrency,
            worst_case_round_time: std::time::Duration::ZERO,
            network: network.map(str::to_string),
        }
    }

    /// Fetch a block via gossip, returning the decoded `Block`.
    async fn fetch_block_gossip(&self, round: u64) -> Result<Block, AlgoError> {
        let resp = self.gossip.get_block(Round(round)).await?;
        Ok(resp.block)
    }

    /// Fetch a block via HTTP, returning the decoded `Block`.
    async fn fetch_block_http(&self, round: u64) -> Result<Block, AlgoError> {
        Ok(self.http.get_block(Round(round)).await?.block)
    }

    /// Fetch a block using the configured source selection policy.
    async fn fetch_block_with_policy(&self, round: u64) -> Result<Block, AlgoError> {
        match self.policy {
            BlockSourcePolicy::GossipFirst => {
                // Try gossip first.
                match self.fetch_block_gossip(round).await {
                    Ok(block) => {
                        debug!(round, "block fetched via gossip");
                        Ok(block)
                    }
                    Err(gossip_err) => {
                        debug!(
                            round,
                            error = %gossip_err,
                            "gossip fetch failed, falling back to HTTP"
                        );
                        self.fetch_block_http(round)
                            .await
                            .map_err(|http_err| AlgoError::Network {
                                message: format!(
                                    "block fetch failed for round {round}: \
                                     gossip: {gossip_err}; HTTP: {http_err}"
                                ),
                            })
                    }
                }
            }
            BlockSourcePolicy::HttpOnly => self.fetch_block_http(round).await,
            BlockSourcePolicy::GossipOnly => self.fetch_block_gossip(round).await,
        }
    }

    /// Fetch raw block bytes using the configured source selection policy.
    ///
    /// Returns `(proto, header_data, block_data)` in the same format as
    /// `AlgodSyncBackend::fetch_block_raw`.
    async fn fetch_block_raw_with_policy(
        &self,
        round: u64,
    ) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError> {
        let block = self.fetch_block_with_policy(round).await?;
        let proto = block.current_protocol.clone();
        let hdrdata = canonical_encode_block_header_from_block(&block);
        let blkdata = canonical_encode_block(&block);
        Ok((proto, hdrdata, blkdata))
    }
}

impl SyncBackend for GossipSyncBackend {
    fn is_noop(&self) -> bool {
        false
    }

    fn download_catchpoint(
        &self,
        genesis_id: &str,
        round: u64,
        dest_path: &std::path::Path,
    ) -> Result<(), AlgoError> {
        // Catchpoint download is always via REST/HTTP, ranked across peers.
        download_and_join_writers(
            &self.runtime,
            &self.catchpoint_source,
            genesis_id,
            round,
            dest_path,
        )
    }

    fn rank_last_catchpoint_peer_down(&self) {
        self.catchpoint_source.rank_last_peer_down();
    }

    fn fetch_block_raw(&self, round: u64) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError> {
        self.runtime
            .block_on(self.fetch_block_raw_with_policy(round))
    }

    fn fetch_block(&self, round: u64) -> Result<Block, AlgoError> {
        self.runtime.block_on(self.fetch_block_with_policy(round))
    }

    fn get_current_round(&self) -> Result<u64, AlgoError> {
        self.runtime.block_on(async {
            match self.policy {
                BlockSourcePolicy::GossipOnly => {
                    // In GossipOnly mode, use the gossip source's synthetic
                    // status (based on last fetched round) instead of REST.
                    let status = self.gossip.get_status().await?;
                    Ok(status.last_round)
                }
                BlockSourcePolicy::GossipFirst | BlockSourcePolicy::HttpOnly => {
                    // Use REST for authoritative round info.
                    let status = self.rest_client.get_status().await?;
                    Ok(status.last_round)
                }
            }
        })
    }

    fn discover_catchpoint(&self) -> Result<Option<String>, AlgoError> {
        // Catchpoint discovery is always via REST.
        self.runtime.block_on(discover_catchpoint_with_fallback(
            &self.rest_client,
            self.network.as_deref(),
        ))
    }

    fn fetch_block_range(
        &self,
        start: u64,
        end: u64,
        concurrency: usize,
        cancel: &CancellationToken,
    ) -> BatchFetch {
        if start > end {
            return BatchFetch::complete(Vec::new());
        }

        // For batch fetches, use the gossip source wrapped as a BlockSource
        // via ParallelBlockFetcher when gossip is available. Fall back to
        // REST-based parallel fetch when in HttpOnly mode.
        let cancel = cancel.clone();
        self.runtime.fetch_range(|backend_cancel| async move {
            let source: Arc<dyn BlockSource> = match self.policy {
                BlockSourcePolicy::HttpOnly => {
                    // Use HttpBlockFetcherSource to route through the
                    // configured HttpBlockFetcher, matching the single-
                    // block fetch path.
                    Arc::clone(&self.http) as Arc<dyn BlockSource>
                }
                BlockSourcePolicy::GossipOnly => Arc::clone(&self.gossip) as Arc<dyn BlockSource>,
                BlockSourcePolicy::GossipFirst => {
                    // Wrap gossip + HTTP in a FallbackBlockSource so that
                    // per-round gossip failures fall back to HTTP instead
                    // of cancelling the entire batch pipeline.
                    Arc::new(FallbackBlockSource {
                        gossip: Arc::clone(&self.gossip),
                        http: Arc::clone(&self.http),
                    })
                }
            };

            let effective_concurrency = if concurrency > 0 {
                concurrency
            } else {
                self.concurrency
            };
            let fetcher = ParallelBlockFetcher::new(source, effective_concurrency)
                .with_drain_timeout(sync_tuning().drain_budget(self.worst_case_round_time));
            collect_block_range_until(&fetcher, start, end, &cancel, &backend_cancel).await
        })
    }
}

// ---------------------------------------------------------------------------
// CatchpointBackend — REST-only or gossip-first, selected once at startup
// ---------------------------------------------------------------------------

/// Dispatches every [`SyncBackend`] call to either the REST-only
/// [`AlgodSyncBackend`] or the gossip-first [`GossipSyncBackend`], picked
/// once by [`build_catchpoint_backend`] based on `--gossip`.
///
/// [`SyncOrchestrator::with_backend`] takes `impl SyncBackend + 'static`, a
/// single concrete (monomorphized) type — this enum is what lets `run()`
/// choose between the two concrete backend types at runtime while still
/// handing the orchestrator one static type. Using it for the *whole* sync
/// run (bootstrap phases and `--follow` alike), not just the live-follow
/// tail, mirrors go-algorand's own preference for the gossip/WS peer mesh
/// over REST polling for block fetch (see this module's `GossipSyncBackend`
/// doc comment) — `download_catchpoint`/`discover_catchpoint` still always
/// go through REST either way, since catchpoint files have no gossip path.
///
/// Before issue #1247, `GossipSyncBackend`/`BlockSourcePolicy` had no real
/// caller at all: `run()` always built a bare `AlgodSyncBackend`, so
/// `--gossip` was silently ignored on the `catchpoint-sync` CLI path and
/// `--follow` polled REST forever regardless of the flag.
enum CatchpointBackend {
    Rest(AlgodSyncBackend),
    Gossip(GossipSyncBackend),
}

impl SyncBackend for CatchpointBackend {
    fn is_noop(&self) -> bool {
        match self {
            Self::Rest(b) => b.is_noop(),
            Self::Gossip(b) => b.is_noop(),
        }
    }

    fn download_catchpoint(
        &self,
        genesis_id: &str,
        round: u64,
        dest_path: &std::path::Path,
    ) -> Result<(), AlgoError> {
        match self {
            Self::Rest(b) => b.download_catchpoint(genesis_id, round, dest_path),
            Self::Gossip(b) => b.download_catchpoint(genesis_id, round, dest_path),
        }
    }

    fn rank_last_catchpoint_peer_down(&self) {
        match self {
            Self::Rest(b) => b.rank_last_catchpoint_peer_down(),
            Self::Gossip(b) => b.rank_last_catchpoint_peer_down(),
        }
    }

    fn fetch_block_raw(&self, round: u64) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError> {
        match self {
            Self::Rest(b) => b.fetch_block_raw(round),
            Self::Gossip(b) => b.fetch_block_raw(round),
        }
    }

    fn fetch_block(&self, round: u64) -> Result<Block, AlgoError> {
        match self {
            Self::Rest(b) => b.fetch_block(round),
            Self::Gossip(b) => b.fetch_block(round),
        }
    }

    fn get_current_round(&self) -> Result<u64, AlgoError> {
        match self {
            Self::Rest(b) => b.get_current_round(),
            Self::Gossip(b) => b.get_current_round(),
        }
    }

    fn discover_catchpoint(&self) -> Result<Option<String>, AlgoError> {
        match self {
            Self::Rest(b) => b.discover_catchpoint(),
            Self::Gossip(b) => b.discover_catchpoint(),
        }
    }

    fn fetch_block_range(
        &self,
        start: u64,
        end: u64,
        concurrency: usize,
        cancel: &CancellationToken,
    ) -> BatchFetch {
        match self {
            Self::Rest(b) => b.fetch_block_range(start, end, concurrency, cancel),
            Self::Gossip(b) => b.fetch_block_range(start, end, concurrency, cancel),
        }
    }
}

/// Build the [`CatchpointBackend`] `run()` hands to [`SyncOrchestrator`].
///
/// `gossip_peers` is the caller's already-connected gossip peer snapshot
/// (from a live [`algo_network::WebsocketNetwork`] via `get_unicast_peers()`
/// in production; an empty `Vec` in tests that don't need a real socket).
/// Kept separate from the (unmockable, socket-opening) network setup in
/// [`crate::commands::sync::setup_gossip_network`] so the policy-selection
/// logic here — `gossip` on/off, and `GossipFirst` vs. `HttpOnly` depending
/// on whether any peers are connected — is unit-testable without a live
/// network (issue #1247's TDD requirement).
///
/// `p2p_transport`, when `Some`, pushes its currently-connected P2P peers
/// into the `--gossip` backend's ranked catchpoint source (issue #2079),
/// like [`AlgodSyncBackend::with_catchpoint_peers_and_p2p`].
#[allow(clippy::too_many_arguments)]
fn build_catchpoint_backend(
    gossip: bool,
    algod_url: &str,
    algod_token: &str,
    genesis_id: &str,
    gossip_peers: Vec<Arc<dyn algo_network::UnicastPeer>>,
    catchpoint_peer_urls: &[String],
    concurrency: usize,
    download_config: algo_rest_client::CatchpointDownloadConfig,
    ledger_download_retry_attempts: usize,
    http_block_fetch_timeout: std::time::Duration,
    catchup_gossip_block_fetch_timeout: std::time::Duration,
    p2p_transport: Option<&Arc<P2pTransport>>,
    cancel: CancellationToken,
) -> anyhow::Result<CatchpointBackend> {
    if !gossip {
        return Ok(CatchpointBackend::Rest(
            AlgodSyncBackend::with_catchpoint_peers(
                algod_url,
                algod_token,
                catchpoint_peer_urls,
                download_config,
                ledger_download_retry_attempts,
                network_name_for_genesis_id(genesis_id),
                cancel.clone(),
            ),
        ));
    }

    let peer_count = gossip_peers.len();
    let policy = if peer_count == 0 {
        warn!(
            "--gossip requested but no gossip peers are connected — \
             using HTTP-only mode for block fetch"
        );
        BlockSourcePolicy::HttpOnly
    } else {
        info!(
            peer_count,
            "gossip peers connected — using gossip-first source selection for block fetch"
        );
        BlockSourcePolicy::GossipFirst
    };

    // go: `CatchupGossipBlockFetchTimeoutSec` (`config.Local`, issue #1292)
    // bounds each gossip block-fetch request specifically, mirroring the
    // HTTP-fallback fetcher's `http_block_fetch_timeout` wiring just above
    // (issue #1291) rather than the 4s hardcoded default
    // `GossipBlockSource::new`/`GossipBlockSourceConfig::default()` would use.
    let gossip_config = algo_rest_client::GossipBlockSourceConfig {
        request_timeout: catchup_gossip_block_fetch_timeout,
        ..Default::default()
    };
    let gossip_source = Arc::new(GossipBlockSource::with_config(
        gossip_peers,
        gossip_config.clone(),
    ));
    // go: `CatchupHTTPBlockFetchTimeoutSec` (`config.Local`, issue #1291) —
    // previously this HTTP fallback fetcher always used a hardcoded 30s
    // client timeout regardless of `config.json`.
    let http_fetcher =
        HttpBlockFetcher::with_timeout(algod_url, genesis_id, http_block_fetch_timeout).map_err(
            |e| anyhow::anyhow!("failed to build HTTP block fetcher for gossip sync: {e}"),
        )?;

    let catchpoint_source = ranked_catchpoint_source(
        algod_url,
        algod_token,
        catchpoint_peer_urls,
        download_config,
        ledger_download_retry_attempts,
    );
    if let Some(transport) = p2p_transport {
        push_connected_p2p_peers(&catchpoint_source, transport);
    }

    // Issue #2095: the HTTP fallback / range fetch rotates across the
    // catchpoint candidate relays too, not only `algod_url`.
    let extra_http_fetchers: Vec<HttpBlockFetcher> = catchpoint_peer_urls
        .iter()
        .filter_map(|u| {
            HttpBlockFetcher::with_timeout(u, genesis_id, http_block_fetch_timeout).ok()
        })
        .collect();

    Ok(CatchpointBackend::Gossip(
        GossipSyncBackend::with_network(
            gossip_source,
            http_fetcher,
            algod_url,
            algod_token,
            policy,
            concurrency,
            catchpoint_source,
            network_name_for_genesis_id(genesis_id),
            cancel.clone(),
        )
        .with_extra_http_fetchers(extra_http_fetchers)
        .with_worst_case_round_time(worst_case_round_time(
            policy,
            &gossip_config,
            // every candidate peer may run to its timeout before one serves
            http_block_fetch_timeout.saturating_mul(
                1 + u32::try_from(catchpoint_peer_urls.len()).unwrap_or(u32::MAX - 1),
            ),
        )),
    ))
}

// ---------------------------------------------------------------------------
// Genesis info resolution
// ---------------------------------------------------------------------------

/// Known genesis IDs for well-known catchup networks. Unlike
/// `network_common::genesis_id_for` this excludes `devnet`, whose genesis id
/// varies per deployment (`fixed_genesis_id == false`).
fn genesis_id_for_network(network: &str) -> Option<&'static str> {
    preset(network)
        .filter(|p| p.fixed_genesis_id)
        .map(|p| p.genesis_id)
}

/// The reverse of [`genesis_id_for_network`] -- the network preset name a
/// resolved `genesis_id` corresponds to, or `None` for a custom genesis_id
/// with no known preset. Issue #1604: needed so
/// [`AlgodSyncBackend::discover_catchpoint`] knows which
/// `algorand-catchpoints.s3` channel to fall back to, at call sites that
/// only have `genesis_id` in hand (not the original `--network` string).
pub(crate) fn network_name_for_genesis_id(genesis_id: &str) -> Option<&'static str> {
    PRESETS
        .iter()
        .find(|p| p.fixed_genesis_id && p.genesis_id == genesis_id)
        .map(|p| p.name)
}

/// go-algorand's own static, Algorand-maintained catchpoint index
/// (`cmd/goal/node.go`'s `catchpointURL` template: `"https://algorand-
/// catchpoints.s3.us-east-2.amazonaws.com/channel/%s/latest.catchpoint"`)
/// -- what `goal node catchup NETWORK` (no explicit label) actually
/// fetches when auto-discovering. Issue #1604: `discover_catchpoint`'s
/// pre-existing behavior (reading `last-catchpoint` off `--algod-url`'s
/// own `/v2/status`) assumes that peer runs local catchpoint generation,
/// which a pure REST gateway (e.g. this repo's own documented mainnet
/// preset) does not -- confirmed live against
/// `https://mainnet-api.4160.nodely.dev`, whose `/v2/status` is healthy
/// but always reports an empty `last-catchpoint`.
///
/// `None` for presets without a static index (e.g. voimain, whose peers
/// advertise `last-catchpoint` instead; issue #2069).
fn static_catchpoint_index_url(network: &str) -> Option<&'static str> {
    preset(network).and_then(|p| p.catchpoint_index_url)
}

/// Validate (and trim) a catchpoint label fetched from the static index --
/// `<round>#<base32-no-pad, 32-byte hash>`, matching
/// `crates/node/algo-rest-api/src/handlers.rs`'s `parse_catchpoint` (the
/// same format the REST `/v2/catchup/{catchpoint}` endpoint itself
/// validates), so a malformed or unexpected response body is caught here
/// rather than surfacing as a confusing failure deeper in the sync
/// orchestrator.
fn validate_catchpoint_label(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (round_str, hash_str) = trimmed.split_once('#')?;
    if round_str.is_empty() || !round_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hash_bytes = data_encoding::BASE32_NOPAD
        .decode(hash_str.as_bytes())
        .ok()?;
    if hash_bytes.len() != 32 {
        return None;
    }
    Some(trimmed.to_string())
}

/// Shared implementation of catchpoint auto-discovery (issue #1604), used
/// by both [`AlgodSyncBackend::discover_catchpoint`] and
/// [`GossipSyncBackend::discover_catchpoint`]: prefer the peer's own
/// `/v2/status.last-catchpoint` (unchanged pre-#1604 behavior -- some
/// archival peers genuinely do run local catchpoint generation and this
/// is the more direct, single-round-trip source when they do), and fall
/// back to go's real `goal node catchup NETWORK` mechanism (the
/// Algorand-maintained static index) only when that's empty and the
/// network is a recognized preset. A fetch/parse failure on the fallback
/// is a real, surfaced error (`AlgoError::Network`) -- not silently
/// treated the same as "no catchpoint available anywhere", which would
/// hide a genuine connectivity/service problem behind a confusing
/// "nothing to auto-discover" message.
async fn discover_catchpoint_with_fallback(
    client: &AlgodClient,
    network: Option<&str>,
) -> Result<Option<String>, AlgoError> {
    let status = client.get_status().await?;
    if let Some(label) = status.last_catchpoint {
        if !label.is_empty() {
            return Ok(Some(label));
        }
    }
    let Some(network) = network else {
        return Ok(None);
    };
    let Some(url) = static_catchpoint_index_url(network) else {
        return Ok(None);
    };
    fetch_static_catchpoint_label(url).await
}

/// Fetch and validate a catchpoint label from a static-index URL (the tail
/// of [`discover_catchpoint_with_fallback`]'s fallback path, split out so it
/// can be tested directly against a mock server without redirecting
/// [`static_catchpoint_index_url`]'s hardcoded real Algorand-maintained
/// endpoint).
async fn fetch_static_catchpoint_label(url: &str) -> Result<Option<String>, AlgoError> {
    let response = reqwest::get(url).await.map_err(|e| AlgoError::Network {
        message: format!("fetching catchpoint index {url}: {e}"),
    })?;
    if !response.status().is_success() {
        return Err(AlgoError::Network {
            message: format!("catchpoint index {url} returned HTTP {}", response.status()),
        });
    }
    let body = response.text().await.map_err(|e| AlgoError::Network {
        message: format!("reading catchpoint index {url} response: {e}"),
    })?;
    validate_catchpoint_label(&body)
        .map(Some)
        .ok_or_else(|| AlgoError::Network {
            message: format!("catchpoint index {url} returned an unparseable label: {body:?}"),
        })
}

/// Resolve genesis_id and genesis_hash by fetching block info from the node.
///
/// If `network` is a known preset ("mainnet", "testnet"), the genesis_id is
/// set directly. The genesis_hash is always fetched from the node (by
/// requesting a recent block and reading its header).
async fn resolve_genesis_info(
    client: &AlgodClient,
    network: &str,
) -> anyhow::Result<(String, [u8; 32])> {
    // If the network has a known genesis_id, use it.
    // Either way, we need the genesis_hash from the node.
    let status = client.get_status().await?;
    let round = status.last_round;

    // Fetch a recent block to extract genesis info.
    let raw = client.get_block_raw(Round(round)).await?;
    let br = decode_block_response(&raw)?;

    let genesis_id = if let Some(known_id) = genesis_id_for_network(network) {
        known_id.to_string()
    } else {
        let id = br.block.genesis_id.clone();
        if id.is_empty() {
            anyhow::bail!(
                "could not determine genesis_id: block {round} has no genesis_id and \
                 --network is '{network}' (not a known preset)"
            );
        }
        id
    };

    let genesis_hash: [u8; 32] = br
        .block
        .genesis_hash
        .as_ref()
        .try_into()
        .map_err(|_| anyhow::anyhow!("genesis_hash from block {round} is not 32 bytes"))?;

    info!(
        genesis_id = %genesis_id,
        genesis_hash = hex::encode(genesis_hash),
        source_round = round,
        "resolved genesis info from node"
    );

    Ok((genesis_id, genesis_hash))
}

// Inline hex encoding since we may not have the `hex` crate.
mod hex {
    pub fn encode(bytes: impl AsRef<[u8]>) -> String {
        bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
    }
}

// ---------------------------------------------------------------------------
// Production catchpoint-download config wiring (issue #1289)
// ---------------------------------------------------------------------------

/// Build the [`algo_rest_client::CatchpointDownloadConfig`] the production
/// ranked-catchup path (`build_catchpoint_backend`/`AlgodSyncBackend`) uses,
/// from loaded `config.json` fields — go's `MaxCatchpointDownloadDuration`/
/// `MinCatchpointFileDownloadBytesPerSecond` (`config.Local`, issue #1289).
///
/// Extracted as a small pure function (rather than inlined in [`run`]) so
/// the field mapping is unit-testable without a live node or `config.json`
/// — mirroring the identical construction already used by the one-shot CLI
/// `algod-rust catchpoint download` command (`commands/catchpoint.rs`,
/// issue #749).
fn catchpoint_download_config_from_node_config(
    max_catchpoint_download_duration: i64,
    min_catchpoint_file_download_bytes_per_second: u64,
) -> algo_rest_client::CatchpointDownloadConfig {
    algo_rest_client::CatchpointDownloadConfig {
        timeout: std::time::Duration::from_nanos(max_catchpoint_download_duration.max(0) as u64),
        min_bytes_per_second: min_catchpoint_file_download_bytes_per_second,
        ..Default::default()
    }
}

/// Clamp a loaded `config.json`'s `CatchupLedgerDownloadRetryAttempts`
/// (`config.Local`, issue #1289) into the `usize` budget
/// [`algo_rest_client::RankedCatchpointSource::with_ledger_download_retry_attempts`]
/// takes. `Config.CatchupLedgerDownloadRetryAttempts` is `int` in go and
/// always non-negative in practice; a pathological negative override
/// clamps to `0` (no retries) rather than panicking on the `as usize` cast
/// — mirroring `catchup_block_download_retry_attempts`'s existing clamp
/// (issue #1287).
fn ledger_download_retry_attempts_from_node_config(
    catchup_ledger_download_retry_attempts: i64,
) -> usize {
    catchup_ledger_download_retry_attempts.max(0) as usize
}

/// Clamp a loaded `config.json`'s `CatchupHTTPBlockFetchTimeoutSec`
/// (`config.Local`, issue #1291) into the [`std::time::Duration`]
/// [`HttpBlockFetcher::with_timeout`] takes, on the `--gossip` HTTP-fallback
/// block-fetch path. `Config.CatchupHTTPBlockFetchTimeoutSec` is `int`
/// (seconds) in go and always non-negative in practice; a pathological
/// negative override clamps to a zero timeout rather than panicking on the
/// `as u64` cast.
fn http_block_fetch_timeout_from_node_config(
    catchup_http_block_fetch_timeout_sec: i64,
) -> std::time::Duration {
    std::time::Duration::from_secs(catchup_http_block_fetch_timeout_sec.max(0) as u64)
}

/// Clamp a loaded `config.json`'s `CatchupGossipBlockFetchTimeoutSec`
/// (`config.Local`, issue #1292) into the [`std::time::Duration`]
/// [`GossipBlockSourceConfig::request_timeout`] takes, on the `--gossip`
/// gossip-unicast block-fetch path — the sibling of
/// [`http_block_fetch_timeout_from_node_config`] for the HTTP-fallback
/// fetcher (issue #1291). `Config.CatchupGossipBlockFetchTimeoutSec` is
/// `int` (seconds) in go and always non-negative in practice; a
/// pathological negative override clamps to a zero timeout rather than
/// panicking on the `as u64` cast.
fn catchup_gossip_block_fetch_timeout_from_node_config(
    catchup_gossip_block_fetch_timeout_sec: i64,
) -> std::time::Duration {
    std::time::Duration::from_secs(catchup_gossip_block_fetch_timeout_sec.max(0) as u64)
}

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

/// Process exit status of a `catchpoint-sync` run that did not fail (issue
/// #1725): [`EXIT_CODE_STOPPED_SHORT`] when block replay ended before the
/// network tip because the peer could not serve the remaining blocks (the
/// ledger is consistent at `Stopped early`'s round, but the node is behind),
/// `0` when the run reached its target. Failures are errors (exit status 1).
///
/// A hand-off is a successful outcome, so it exits `0` unless the operator
/// opted into the distinct status with `--stopped-short-exit-status`
/// (`opt_in`): a non-zero status on success breaks `set -e` scripts and
/// systemd `Restart=on-failure` supervisors (issue #1755).
pub(crate) fn exit_code(result: &algo_ledger::sync::SyncResult, opt_in: bool) -> u8 {
    if opt_in && result.stopped_early.is_some() {
        EXIT_CODE_STOPPED_SHORT
    } else {
        0
    }
}

/// Exit status of a successful `catchpoint-sync` whose replay stopped short
/// of the tip (issue #1725): distinct from `0` (caught up) and `1` (failed)
/// so scripts can tell "applied the catchpoint but still far behind; run
/// `sync`/a normal catchup next" apart from both.
pub(crate) const EXIT_CODE_STOPPED_SHORT: u8 = 3;

/// The single place a stopped-short run is reported (summary line plus one
/// warning naming the exit status), issue #1755.
fn report_stopped_early(result: &algo_ledger::sync::SyncResult, opt_in: bool) {
    let Some(stop) = &result.stopped_early else {
        return;
    };
    println!("Stopped early:      {stop}");
    warn!(
        exit_code = exit_code(result, opt_in),
        "catchpoint applied but replay stopped short of the network tip: {stop}; hand off to a normal sync"
    );
}

/// Fetches the blocks up to `round` that the ledger at `db_path` lacks after
/// `catchpoint import`: the next block needs the header of `round` and the
/// transactions and leases of the last `MaxTxnLife` rounds.
pub(crate) fn download_lookback_after_import(
    algod_url: &str,
    algod_token: &str,
    db_path: &std::path::Path,
    round: u64,
    concurrency: usize,
) -> anyhow::Result<()> {
    let defaults = algo_config::Local::default();
    let backend = build_catchpoint_backend(
        false,
        algod_url,
        algod_token,
        "",
        Vec::new(),
        &[],
        concurrency,
        algo_rest_client::CatchpointDownloadConfig::default(),
        ledger_download_retry_attempts_from_node_config(
            defaults.catchup_ledger_download_retry_attempts,
        ),
        http_block_fetch_timeout_from_node_config(defaults.catchup_http_block_fetch_timeout_sec),
        catchup_gossip_block_fetch_timeout_from_node_config(
            defaults.catchup_gossip_block_fetch_timeout_sec,
        ),
        None,
        CancellationToken::new(),
    )?;
    let config = SyncConfig {
        catchpoint_label: None,
        algod_url: algod_url.to_string(),
        algod_token: algod_token.to_string(),
        genesis_id: String::new(),
        genesis_hash: [0; 32],
        db_path: db_path.to_path_buf(),
        concurrency,
        follow_after_sync: false,
        compare_mode: false,
        trie_path: None,
        avm_execute: false,
        fail_fast: true,
        end_round: None,
        accounts_rebuild_synchronous_mode: defaults.accounts_rebuild_synchronous_mode,
        catchup_block_download_retry_attempts: defaults.catchup_block_download_retry_attempts.max(0)
            as u64,
        handoff_min_lag_rounds: sync_tuning().handoff_min_lag_rounds,
        devmode_chain: false,
    };
    tokio::task::block_in_place(|| {
        SyncOrchestrator::with_backend(config, backend).download_lookback_after_import(round)
    })?;
    Ok(())
}

/// Run the catchpoint sync path: build a SyncConfig from CLI args, construct
/// a SyncOrchestrator, and drive it through all phases.
///
/// Sets up a progress callback for phase-transition logging and a Ctrl+C
/// handler for graceful shutdown with checkpoint persistence.
///
/// Returns the process exit status of a run that did not fail (issue #1725):
/// `0` when replay reached its target, [`EXIT_CODE_STOPPED_SHORT`] (`3`) when
/// it stopped short because the peer could not serve the remaining blocks
/// (the summary's `Stopped early` line says where). Failures are `Err`.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    network: &str,
    algod_url: &str,
    algod_token: &str,
    db_path: &std::path::Path,
    catchpoint_label: Option<&str>,
    catchpoint_auto: bool,
    concurrency: usize,
    follow: bool,
    compare: bool,
    trie_path: Option<&std::path::Path>,
    avm_execute: bool,
    fail_fast: bool,
    end: Option<u64>,
    accounts_rebuild_synchronous_mode: i64,
    catchup_block_download_retry_attempts: i64,
    catchpoint_peer_urls: &[String],
    gossip: bool,
    genesis_id_override: Option<&str>,
    relay_addrs: &[String],
    dns_bootstrap_override: Option<&str>,
    max_catchpoint_download_duration: i64,
    min_catchpoint_file_download_bytes_per_second: u64,
    catchup_ledger_download_retry_attempts: i64,
    catchup_http_block_fetch_timeout_sec: i64,
    catchup_gossip_block_fetch_timeout_sec: i64,
    stopped_short_exit_status: bool,
    genesis_path: Option<&std::path::Path>,
) -> anyhow::Result<u8> {
    // Determine the catchpoint label to use.
    let label = match (catchpoint_label, catchpoint_auto) {
        (Some(label), _) => {
            info!(catchpoint = label, "using explicit catchpoint label");
            Some(label.to_string())
        }
        (None, true) => {
            info!("auto-discovery mode: orchestrator will discover latest catchpoint");
            None
        }
        (None, false) => {
            // This shouldn't happen — main.rs guards against it — but be safe.
            anyhow::bail!(
                "catchpoint sync requires either --catchpoint <LABEL> or --catchpoint-auto"
            );
        }
    };

    // Resolve genesis info from network preset / node.
    let client = AlgodClient::new(algod_url, algod_token);
    let (genesis_id, genesis_hash) = resolve_genesis_info(&client, network).await?;

    // The catchpoint holds the state, but not whether the chain is a devmode one.
    let genesis_devmode = match genesis_path {
        Some(path) => {
            algo_ledger::parse_genesis_json(&algo_ledger::read_genesis_text(path)?)?.devmode
        }
        None => false,
    };

    let config = SyncConfig {
        catchpoint_label: label,
        algod_url: algod_url.to_string(),
        algod_token: algod_token.to_string(),
        genesis_id,
        genesis_hash,
        db_path: db_path.to_path_buf(),
        concurrency,
        follow_after_sync: follow,
        compare_mode: compare,
        trie_path: trie_path.map(PathBuf::from),
        avm_execute,
        fail_fast,
        end_round: end,
        accounts_rebuild_synchronous_mode,
        // `Config.CatchupBlockDownloadRetryAttempts` (issue #1287) is
        // `int` in go and always non-negative in practice (its default and
        // every documented value are positive); clamp a pathological
        // negative `config.json` override to 0 (no retries) rather than
        // panicking on the `as u64` cast.
        catchup_block_download_retry_attempts: catchup_block_download_retry_attempts.max(0) as u64,
        handoff_min_lag_rounds: sync_tuning().handoff_min_lag_rounds,
        devmode_chain: genesis_devmode,
    };

    info!(
        catchpoint = ?config.catchpoint_label,
        genesis_id = %config.genesis_id,
        algod_url,
        concurrency,
        follow,
        compare,
        avm_execute,
        fail_fast,
        db = %db_path.display(),
        "starting catchpoint sync"
    );

    // Set up cancellation token and Ctrl+C handler.
    let cancel = CancellationToken::new();
    let cancel_clone = cancel.clone();
    tokio::spawn(async move {
        tokio::signal::ctrl_c().await.ok();
        info!("Ctrl+C received — shutting down gracefully, saving checkpoint...");
        cancel_clone.cancel();
    });

    // Create the real backend and orchestrator. Extra catchpoint peer URLs
    // (issue #901) add ranked candidates for the catchpoint-file download
    // alongside the primary algod_url; block/status calls still use
    // algod_url only — unless `--gossip` is set, in which case block fetch
    // (bootstrap replay and `--follow` alike) prefers the gossip/WS peer
    // mesh over REST polling, mirroring go-algorand's post-catchup live
    // sync (issue #1247). With `--gossip` unset this is behaviorally
    // identical to the pre-#1247 REST-only path.
    let gossip_peers: Vec<Arc<dyn algo_network::UnicastPeer>> = if gossip {
        let ws_network = crate::commands::sync::setup_gossip_network(
            network,
            algod_url,
            algod_token,
            genesis_id_override,
            relay_addrs,
            dns_bootstrap_override,
        )
        .await?;
        ws_network.get_unicast_peers().await
    } else {
        Vec::new()
    };
    // go: `MaxCatchpointDownloadDuration`/`MinCatchpointFileDownloadBytesPerSecond`/
    // `CatchupLedgerDownloadRetryAttempts` (issue #1289) — previously these
    // three `config.json` fields never reached the production ranked-catchup
    // path at all (`CatchpointDownloadConfig::default()`/a hardcoded
    // retry-budget const were used unconditionally), unlike the one-shot CLI
    // `algod-rust catchpoint download` command, which already wired the
    // first two (issue #749).
    let download_config = catchpoint_download_config_from_node_config(
        max_catchpoint_download_duration,
        min_catchpoint_file_download_bytes_per_second,
    );
    let ledger_download_retry_attempts =
        ledger_download_retry_attempts_from_node_config(catchup_ledger_download_retry_attempts);
    let http_block_fetch_timeout =
        http_block_fetch_timeout_from_node_config(catchup_http_block_fetch_timeout_sec);
    let catchup_gossip_block_fetch_timeout =
        catchup_gossip_block_fetch_timeout_from_node_config(catchup_gossip_block_fetch_timeout_sec);
    let backend = build_catchpoint_backend(
        gossip,
        algod_url,
        algod_token,
        &config.genesis_id,
        gossip_peers,
        catchpoint_peer_urls,
        concurrency,
        download_config,
        ledger_download_retry_attempts,
        http_block_fetch_timeout,
        catchup_gossip_block_fetch_timeout,
        None,
        cancel.clone(),
    )?;
    let mut orchestrator = SyncOrchestrator::with_backend(config, backend);
    orchestrator.set_cancel(cancel);
    orchestrator.set_progress_callback(Box::new(|progress| {
        let pct = (progress.phase_progress * 100.0) as u32;
        let eta_str = match progress.eta {
            Some(eta) => format!(", ETA {:.0}s", eta.as_secs_f64()),
            None => String::new(),
        };
        info!(
            phase = %progress.state,
            progress_pct = pct,
            elapsed_secs = format!("{:.1}", progress.elapsed.as_secs_f64()),
            "{}{}",
            progress.phase_detail,
            eta_str,
        );
    }));

    let result = orchestrator.run().await?;

    info!(
        final_round = result.final_round,
        accounts_imported = result.accounts_imported,
        blocks_replayed = result.blocks_replayed,
        duration = ?result.duration,
        "catchpoint sync completed"
    );

    println!("=== Catchpoint Sync Summary ===");
    println!("Final round:        {}", result.final_round);
    println!("Accounts imported:  {}", result.accounts_imported);
    println!("Blocks replayed:    {}", result.blocks_replayed);
    println!("Duration:           {:.1}s", result.duration.as_secs_f64());
    report_stopped_early(&result, stopped_short_exit_status);

    Ok(exit_code(&result, stopped_short_exit_status))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The tests drive no shutdown: their backends get a token nobody fires.
    fn no_cancel() -> CancellationToken {
        CancellationToken::new()
    }

    // -- block_on_until_cancelled (issue #2121) -----------------------------

    /// An in-flight block request driven from a blocking thread (a lookback
    /// prefetch worker) ends as soon as the token fires, before the runtime
    /// it runs on is shut down, instead of waiting out its timeouts.
    #[test]
    fn block_on_until_cancelled_ends_an_in_flight_request_on_cancel() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let handle = rt.handle().clone();
        let cancel = CancellationToken::new();
        let worker = {
            let cancel = cancel.clone();
            std::thread::spawn(move || {
                let started = std::time::Instant::now();
                let result = block_on_until_cancelled(&handle, &cancel, async {
                    tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                    Ok::<_, AlgoError>(())
                });
                (result, started.elapsed())
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(100));
        cancel.cancel();
        let (result, elapsed) = worker.join().expect("the request panicked");
        rt.shutdown_timeout(std::time::Duration::from_secs(5));
        let err = result.expect_err("a cancelled request must not succeed");
        assert!(err.to_string().contains("cancelled"), "{err}");
        assert!(
            elapsed < std::time::Duration::from_secs(5),
            "the request outlived the cancellation: {elapsed:?}"
        );
        // An already-cancelled token ends a request that has not finished
        // at once, but keeps one that already has (biased toward completion).
        let rt = tokio::runtime::Runtime::new().unwrap();
        let pending = block_on_until_cancelled(rt.handle(), &cancel, async {
            std::future::pending::<()>().await;
            Ok::<_, AlgoError>(())
        });
        assert!(pending.is_err());
        let ready = block_on_until_cancelled(rt.handle(), &cancel, async { Ok::<_, AlgoError>(7) });
        assert_eq!(
            ready.unwrap(),
            7,
            "a finished request must not be discarded as cancelled"
        );
    }

    /// `BlockSource` serving rounds `< serve_below` at once and never
    /// answering for the rest: a peer that stalls mid-range.
    struct StallingSource {
        serve_below: u64,
    }

    #[async_trait::async_trait]
    impl BlockSource for StallingSource {
        async fn get_block_raw(&self, _round: Round) -> algo_error::Result<Vec<u8>> {
            unimplemented!()
        }
        async fn get_block(&self, round: Round) -> algo_error::Result<algo_types::BlockResponse> {
            if round.0 >= self.serve_below {
                std::future::pending::<()>().await;
            }
            Ok(serde_json::from_value(serde_json::json!({"block": {"rnd": round.0}})).unwrap())
        }
        async fn get_status(&self) -> algo_error::Result<algo_rest_client::NodeStatus> {
            unimplemented!()
        }
        async fn wait_for_round(
            &self,
            _round: Round,
        ) -> algo_error::Result<algo_rest_client::NodeStatus> {
            unimplemented!()
        }
    }

    /// Issue #2121 / #1725: a range fetch cancelled after k rounds were
    /// served returns those k rounds, whichever token fired (the caller's or
    /// the backend's), not an empty batch.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancelled_range_fetch_keeps_the_served_prefix() {
        for fire_backend in [false, true] {
            let caller = CancellationToken::new();
            let runtime = BlockingRuntime::current(CancellationToken::new());
            let to_fire = if fire_backend {
                runtime.cancel.clone()
            } else {
                caller.clone()
            };
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                to_fire.cancel();
            });
            let fetcher = ParallelBlockFetcher::new(Arc::new(StallingSource { serve_below: 4 }), 2);
            let caller = caller.clone();
            let fetch = runtime.fetch_range(|backend_cancel| async move {
                collect_block_range_until(&fetcher, 1, 10, &caller, &backend_cancel).await
            });
            let rounds: Vec<u64> = fetch.blocks.iter().map(|(r, _)| *r).collect();
            assert_eq!(rounds, vec![1, 2, 3], "fire_backend = {fire_backend}");
            let err = fetch.error.expect("a cancelled range is not complete");
            assert!(err.to_string().contains("cancelled"), "{err}");
        }
    }

    // -- collect_block_range (issue #1719) ----------------------------------

    /// `BlockSource` serving rounds `< serve_below`; everything else errors
    /// (which `ParallelBlockFetcher` turns into a closed channel).
    struct PartialSource {
        serve_below: u64,
        /// Error for rounds not served.
        fail_with: fn() -> AlgoError,
    }

    #[async_trait::async_trait]
    impl BlockSource for PartialSource {
        async fn get_block_raw(&self, _round: Round) -> algo_error::Result<Vec<u8>> {
            unimplemented!()
        }
        async fn get_block(&self, round: Round) -> algo_error::Result<algo_types::BlockResponse> {
            if round.0 >= self.serve_below {
                return Err((self.fail_with)());
            }
            Ok(serde_json::from_value(serde_json::json!({"block": {"rnd": round.0}})).unwrap())
        }
        async fn get_status(&self) -> algo_error::Result<algo_rest_client::NodeStatus> {
            unimplemented!()
        }
        async fn wait_for_round(
            &self,
            _round: Round,
        ) -> algo_error::Result<algo_rest_client::NodeStatus> {
            unimplemented!()
        }
    }

    fn past_retention() -> AlgoError {
        AlgoError::NotFound("GET block: 404 past retention".into())
    }

    fn partial_fetcher(serve_below: u64) -> ParallelBlockFetcher {
        failing_fetcher(serve_below, past_retention)
    }

    fn failing_fetcher(serve_below: u64, fail_with: fn() -> AlgoError) -> ParallelBlockFetcher {
        ParallelBlockFetcher::new(
            Arc::new(PartialSource {
                serve_below,
                fail_with,
            }),
            4,
        )
    }

    /// Only a genuine 404 may be reported as "peer cannot serve" (`NotFound`);
    /// transport and 401 failures on the first round keep their error class
    /// through the real `collect_block_range` mapping, not become a hand-off.
    #[tokio::test]
    async fn collect_block_range_maps_only_a_404_to_not_found() {
        fn transport() -> AlgoError {
            AlgoError::Network {
                message: "connection reset by peer".into(),
            }
        }
        fn unauthorized() -> AlgoError {
            AlgoError::Conformance {
                message: "GET /v2/blocks/10 returned 401 Unauthorized".into(),
            }
        }
        let err = collect_block_range(
            &failing_fetcher(0, past_retention),
            10,
            15,
            &CancellationToken::new(),
        )
        .await
        .error
        .unwrap();
        assert!(matches!(err, AlgoError::NotFound(_)), "404: {err:?}");
        let err = collect_block_range(
            &failing_fetcher(0, transport),
            10,
            15,
            &CancellationToken::new(),
        )
        .await
        .error
        .unwrap();
        assert!(
            matches!(err, AlgoError::Network { .. }),
            "transport: {err:?}"
        );
        let err = collect_block_range(
            &failing_fetcher(0, unauthorized),
            10,
            15,
            &CancellationToken::new(),
        )
        .await
        .error
        .unwrap();
        assert!(matches!(err, AlgoError::Conformance { .. }), "401: {err:?}");
    }

    #[tokio::test]
    async fn collect_block_range_returns_every_block_when_served() {
        let fetch = collect_block_range(
            &partial_fetcher(u64::MAX),
            10,
            15,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(fetch.blocks.len(), 6);
        assert!(fetch.error.is_none());
    }

    #[tokio::test]
    async fn collect_block_range_reports_not_found_when_nothing_is_served() {
        let fetch =
            collect_block_range(&partial_fetcher(0), 10, 25, &CancellationToken::new()).await;
        assert!(fetch.blocks.is_empty());
        assert!(
            matches!(fetch.error, Some(AlgoError::NotFound(_))),
            "{:?}",
            fetch.error
        );
    }

    /// Issue #1725: after a 404 the prefix is returned (clean shortfall); after
    /// any other error the prefix is STILL returned (so it is applied rather
    /// than re-fetched) and the error keeps its class instead of being
    /// flattened into `AlgoError::Ledger`.
    #[tokio::test]
    async fn collect_block_range_keeps_the_prefix_and_the_error_class() {
        let fetch =
            collect_block_range(&partial_fetcher(12), 10, 15, &CancellationToken::new()).await;
        assert_eq!(
            fetch.blocks.iter().map(|(r, _)| *r).collect::<Vec<_>>(),
            [10, 11]
        );
        assert!(fetch.error.is_none(), "{:?}", fetch.error);

        fn transport() -> AlgoError {
            AlgoError::Network {
                message: "connection reset".into(),
            }
        }
        let fetch = collect_block_range(
            &failing_fetcher(12, transport),
            10,
            15,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(
            fetch.blocks.iter().map(|(r, _)| *r).collect::<Vec<_>>(),
            [10, 11],
            "the fetched prefix must not be discarded"
        );
        assert!(
            matches!(fetch.error, Some(AlgoError::Network { .. })),
            "{:?}",
            fetch.error
        );
    }

    /// Both orderings (review of #1722): a fast 404 on a later round must not
    /// become a hand-off while the round we need is merely slow/transient, but
    /// a slow-yet-successful first round followed by a 404 yields its prefix.
    #[tokio::test]
    async fn collect_block_range_decides_on_the_lowest_failed_round_in_both_orderings() {
        let slow_transient_then_fast_404 = ParallelBlockFetcher::new(
            Arc::new(ScriptedSource(|r| match r {
                10 => (
                    80,
                    Some(AlgoError::Network {
                        message: "reset".into(),
                    }),
                ),
                11.. => (0, Some(AlgoError::NotFound("404".into()))),
                _ => (0, None),
            })),
            4,
        );
        let fetch = collect_block_range(
            &slow_transient_then_fast_404,
            10,
            15,
            &CancellationToken::new(),
        )
        .await;
        assert!(fetch.blocks.is_empty());
        assert!(
            matches!(fetch.error, Some(AlgoError::Network { .. })),
            "must not hand off: {:?}",
            fetch.error
        );

        let slow_ok_then_404 = ParallelBlockFetcher::new(
            Arc::new(ScriptedSource(|r| match r {
                10 => (60, None),
                _ => (0, Some(AlgoError::NotFound("404".into()))),
            })),
            4,
        );
        let fetch = collect_block_range(&slow_ok_then_404, 10, 15, &CancellationToken::new()).await;
        assert_eq!(fetch.blocks.len(), 1);
        assert!(fetch.error.is_none());
    }

    #[tokio::test]
    async fn collect_block_range_inverted_or_extreme_range_does_not_overflow() {
        let fetch = collect_block_range(&partial_fetcher(0), 9, 3, &CancellationToken::new()).await;
        assert!(fetch.blocks.is_empty() && fetch.error.is_none());
        // end == u64::MAX is rejected cleanly (no wrap of `end + 1`).
        let fetch = collect_block_range(
            &partial_fetcher(0),
            u64::MAX - 1,
            u64::MAX,
            &CancellationToken::new(),
        )
        .await;
        assert!(
            matches!(fetch.error, Some(AlgoError::Ledger { .. })),
            "{:?}",
            fetch.error
        );
    }

    /// When the drain budget expires with a LOWER round still unreported, the
    /// recorded failure of the lowest failed round is reported (not the
    /// generic "no recorded outcome" `Ledger` error). A 404 is never trusted
    /// then (the round we need is unknown, so it must not hand off) and
    /// becomes a retryable `Network` error carrying the explanation; other
    /// classes are kept as they are. Virtual time.
    #[tokio::test(start_paused = true)]
    async fn collect_block_range_reports_the_lowest_recorded_failure_when_the_drain_expires() {
        let drain = std::time::Duration::from_secs(5);
        let transient_higher = ParallelBlockFetcher::new(
            Arc::new(ScriptedSource(|r| match r {
                10 => (3_600_000, None),
                11 => (
                    0,
                    Some(AlgoError::Conformance {
                        message: "401 Unauthorized".into(),
                    }),
                ),
                _ => (0, None),
            })),
            4,
        )
        .with_drain_timeout(drain);
        let fetch = collect_block_range(&transient_higher, 10, 15, &CancellationToken::new()).await;
        assert!(fetch.blocks.is_empty());
        assert!(
            matches!(fetch.error, Some(AlgoError::Conformance { .. })),
            "the recorded failure keeps its class: {:?}",
            fetch.error
        );

        let not_found_higher = ParallelBlockFetcher::new(
            Arc::new(ScriptedSource(|r| match r {
                10 => (3_600_000, None),
                _ => (0, Some(AlgoError::NotFound("404".into()))),
            })),
            4,
        )
        .with_drain_timeout(drain);
        let fetch = collect_block_range(&not_found_higher, 10, 15, &CancellationToken::new()).await;
        let err = fetch.error.expect("must fail");
        assert!(
            matches!(&err, AlgoError::Network { message }
                if message.contains("10") && message.contains("drain")),
            "a 404 above an unreported round must not hand off: {err:?}"
        );
    }

    /// A [`BlockSource`] whose fetches never complete, recording how many
    /// in-flight fetches were dropped (aborted).
    struct HangingSource {
        aborted: Arc<std::sync::atomic::AtomicUsize>,
    }

    struct CountOnDrop(Arc<std::sync::atomic::AtomicUsize>);
    impl Drop for CountOnDrop {
        fn drop(&mut self) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[async_trait::async_trait]
    impl BlockSource for HangingSource {
        async fn get_block_raw(&self, _round: Round) -> algo_error::Result<Vec<u8>> {
            unimplemented!()
        }
        async fn get_block(&self, _round: Round) -> algo_error::Result<algo_types::BlockResponse> {
            let _count = CountOnDrop(Arc::clone(&self.aborted));
            std::future::pending().await
        }
        async fn get_status(&self) -> algo_error::Result<algo_rest_client::NodeStatus> {
            unimplemented!()
        }
        async fn wait_for_round(
            &self,
            _round: Round,
        ) -> algo_error::Result<algo_rest_client::NodeStatus> {
            unimplemented!()
        }
    }

    /// Issue #1724: cancelling the PARENT token (the orchestrator's) while a
    /// batch is mid-fetch against a source that never answers makes
    /// `collect_block_range` return promptly with a cancellation result --
    /// not a `NotFound` hand-off -- and aborts the background fetch tasks.
    /// Virtual time: without the wiring the call would hang for an hour.
    #[tokio::test(start_paused = true)]
    async fn collect_block_range_returns_promptly_when_the_parent_token_is_cancelled() {
        let aborted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fetcher = ParallelBlockFetcher::new(
            Arc::new(HangingSource {
                aborted: Arc::clone(&aborted),
            }),
            4,
        );
        let parent = CancellationToken::new();
        let canceller = parent.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            canceller.cancel();
        });
        let started = tokio::time::Instant::now();
        let fetch = tokio::time::timeout(
            std::time::Duration::from_secs(3600),
            collect_block_range(&fetcher, 10, 25, &parent),
        )
        .await
        .expect("a cancelled parent must abort the fetch, not wait for it");
        assert!(started.elapsed() < std::time::Duration::from_secs(60));
        assert!(fetch.blocks.is_empty());
        let err = fetch.error.expect("cancellation is reported as an error");
        assert!(
            matches!(&err, AlgoError::Ledger { message } if message.contains("cancelled")),
            "not a hand-off/NotFound: {err:?}"
        );
        // The in-flight fetch futures were dropped (aborted).
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        assert_eq!(aborted.load(std::sync::atomic::Ordering::SeqCst), 4);
    }

    /// The child token derived per call must not leak its cancellation to the
    /// parent: finishing one batch cannot cancel the orchestrator.
    #[tokio::test]
    async fn collect_block_range_does_not_cancel_the_parent_when_it_finishes() {
        let parent = CancellationToken::new();
        let fetch = collect_block_range(&partial_fetcher(u64::MAX), 10, 15, &parent).await;
        assert_eq!(fetch.blocks.len(), 6);
        assert!(!parent.is_cancelled());
        let fetch = collect_block_range(&partial_fetcher(0), 10, 15, &parent).await;
        assert!(fetch.error.is_some());
        assert!(!parent.is_cancelled());
    }

    /// `(delay_ms, error)` per round.
    struct ScriptedSource(fn(u64) -> (u64, Option<AlgoError>));

    #[async_trait::async_trait]
    impl BlockSource for ScriptedSource {
        async fn get_block_raw(&self, _round: Round) -> algo_error::Result<Vec<u8>> {
            unimplemented!()
        }
        async fn get_block(&self, round: Round) -> algo_error::Result<algo_types::BlockResponse> {
            let (delay, err) = (self.0)(round.0);
            tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            match err {
                Some(e) => Err(e),
                None => Ok(
                    serde_json::from_value(serde_json::json!({"block": {"rnd": round.0}})).unwrap(),
                ),
            }
        }
        async fn get_status(&self) -> algo_error::Result<algo_rest_client::NodeStatus> {
            unimplemented!()
        }
        async fn wait_for_round(
            &self,
            _round: Round,
        ) -> algo_error::Result<algo_rest_client::NodeStatus> {
            unimplemented!()
        }
    }

    /// Issue #1725: a hand-off after the catchpoint was applied must be
    /// distinguishable from a fully caught-up run by the exit status.
    #[test]
    fn exit_code_distinguishes_a_stopped_short_run() {
        use algo_ledger::sync::{ReplayStoppedEarly, SyncResult};
        let mut result = SyncResult {
            final_round: 1421,
            accounts_imported: 0,
            blocks_replayed: 101,
            duration: std::time::Duration::ZERO,
            stopped_early: None,
        };
        assert_eq!(exit_code(&result, true), 0);
        result.stopped_early = Some(ReplayStoppedEarly {
            stopped_at_round: 1320,
            target_round: 1421,
        });
        // A hand-off succeeded: 0 by default, the distinct status only on
        // request (issue #1755).
        assert_eq!(exit_code(&result, false), 0);
        assert_eq!(exit_code(&result, true), EXIT_CODE_STOPPED_SHORT);
        assert_eq!(EXIT_CODE_STOPPED_SHORT, 3);
    }

    #[test]
    fn sync_tuning_parses_env_values_and_derives_the_drain_budget() {
        use std::time::Duration;
        assert_eq!(
            SyncTuning::from_env_values(None, None),
            SyncTuning::default()
        );
        let t = SyncTuning::from_env_values(Some("128"), Some("20"));
        assert_eq!(t.handoff_min_lag_rounds, 128);
        assert_eq!(t.fetch_drain_timeout, Some(Duration::from_secs(20)));
        for bad in ["", "0", "-1", "soon"] {
            assert_eq!(
                SyncTuning::from_env_values(None, Some(bad)).fetch_drain_timeout,
                None,
                "{bad:?}"
            );
        }
        // Default budget: max(5 s, request timeout); an explicit value wins.
        let default = SyncTuning::default();
        assert_eq!(default.drain_budget(Duration::ZERO), DEFAULT_DRAIN_TIMEOUT);
        assert_eq!(
            default.drain_budget(Duration::from_secs(30)),
            Duration::from_secs(30)
        );
        assert_eq!(
            t.drain_budget(Duration::from_secs(30)),
            Duration::from_secs(20)
        );
    }

    #[test]
    fn worst_case_round_time_follows_the_block_source_policy() {
        use std::time::Duration;
        let gossip = algo_rest_client::GossipBlockSourceConfig {
            request_timeout: Duration::from_secs(4),
            max_peer_attempts: 5,
            ..Default::default()
        };
        let http = Duration::from_secs(30);
        assert_eq!(
            worst_case_round_time(BlockSourcePolicy::HttpOnly, &gossip, http),
            http
        );
        assert_eq!(
            worst_case_round_time(BlockSourcePolicy::GossipOnly, &gossip, http),
            Duration::from_secs(20)
        );
        assert_eq!(
            worst_case_round_time(BlockSourcePolicy::GossipFirst, &gossip, http),
            Duration::from_secs(50)
        );
    }

    /// Issue #1725: the drain budget is sized from the real worst-case round
    /// time, so a lower round that is slow but within its limits still
    /// reports (and a genuine 404 there is still recognised) after a higher
    /// round failed fast. With the bare 5 s default the same round would be
    /// cut off and the outcome unknown. Virtual time.
    #[tokio::test(start_paused = true)]
    async fn a_slow_lower_round_within_the_worst_case_still_reports_its_404() {
        use std::time::Duration;
        let script = |r: u64| match r {
            10 => (40_000, Some(AlgoError::NotFound("404".into()))),
            11 => (
                0,
                Some(AlgoError::Network {
                    message: "reset".into(),
                }),
            ),
            _ => (0, None),
        };
        let tuning = SyncTuning::default();
        let budget = tuning.drain_budget(Duration::from_secs(60));
        assert_eq!(budget, Duration::from_secs(60));
        let sized = ParallelBlockFetcher::new(Arc::new(ScriptedSource(script)), 4)
            .with_drain_timeout(budget);
        let fetch = collect_block_range(&sized, 10, 15, &CancellationToken::new()).await;
        assert!(
            matches!(fetch.error, Some(AlgoError::NotFound(_))),
            "the slow round 10 reported its own 404: {:?}",
            fetch.error
        );

        let bare = ParallelBlockFetcher::new(Arc::new(ScriptedSource(script)), 4)
            .with_drain_timeout(tuning.drain_budget(Duration::ZERO));
        let fetch = collect_block_range(&bare, 10, 15, &CancellationToken::new()).await;
        assert!(
            matches!(fetch.error, Some(AlgoError::Network { .. })),
            "cut off after 5 s: {:?}",
            fetch.error
        );
    }

    // -- Fake UnicastPeer (for gossip-peer-snapshot tests) -----------------

    /// A minimal fake [`algo_network::UnicastPeer`] with no real connection
    /// behind it — only its presence in a peer snapshot matters for the
    /// `build_catchpoint_backend` policy-selection tests below; nothing
    /// calls `request`/`respond` on it.
    struct FakeUnicastPeer {
        addr: String,
    }

    impl algo_network::gossip_node::Peer for FakeUnicastPeer {
        fn get_address(&self) -> &str {
            &self.addr
        }

        fn get_connection_latency(&self) -> std::time::Duration {
            std::time::Duration::ZERO
        }

        fn routing_addr(&self) -> &[u8] {
            &[]
        }
    }

    #[async_trait::async_trait]
    impl algo_network::UnicastPeer for FakeUnicastPeer {
        async fn request(
            &self,
            _tag: algo_network::Tag,
            _topics: algo_network::topics::Topics,
        ) -> Result<algo_network::topics::Topics, algo_network::errors::PeerError> {
            Err(algo_network::errors::PeerError::ConnectionClosed)
        }

        async fn respond(
            &self,
            _request_hash: u64,
            _topics: algo_network::topics::Topics,
        ) -> Result<(), algo_network::errors::PeerError> {
            Ok(())
        }
    }

    fn fake_unicast_peer(addr: &str) -> Arc<dyn algo_network::UnicastPeer> {
        Arc::new(FakeUnicastPeer {
            addr: addr.to_string(),
        })
    }

    // -- BlockSourcePolicy tests ------------------------------------------

    #[test]
    fn block_source_policy_debug() {
        // Verify Debug is implemented and variants are distinct.
        let gossip_first = BlockSourcePolicy::GossipFirst;
        let http_only = BlockSourcePolicy::HttpOnly;
        let gossip_only = BlockSourcePolicy::GossipOnly;

        assert_ne!(gossip_first, http_only);
        assert_ne!(gossip_first, gossip_only);
        assert_ne!(http_only, gossip_only);

        // Debug output should contain variant name.
        assert!(format!("{gossip_first:?}").contains("GossipFirst"));
        assert!(format!("{http_only:?}").contains("HttpOnly"));
        assert!(format!("{gossip_only:?}").contains("GossipOnly"));
    }

    #[test]
    fn block_source_policy_clone_and_copy() {
        let policy = BlockSourcePolicy::GossipFirst;
        let copied = policy; // Copy trait
        let copied2 = copied; // Copy again — original still valid
        assert_eq!(policy, copied);
        assert_eq!(policy, copied2);
    }

    fn test_catchpoint_source() -> RankedCatchpointSource {
        ranked_catchpoint_source(
            "http://localhost:4001",
            "",
            &[],
            algo_rest_client::CatchpointDownloadConfig::default(),
            RankedCatchpointSource::DEFAULT_LEDGER_DOWNLOAD_RETRY_ATTEMPTS,
        )
    }

    // -- GossipSyncBackend construction tests ----------------------------

    #[tokio::test]
    async fn gossip_sync_backend_is_not_noop() {
        // Create a GossipSyncBackend with no peers and verify it reports
        // is_noop() = false.
        let gossip = Arc::new(GossipBlockSource::new(vec![]));
        let http = HttpBlockFetcher::new("http://localhost:4001", "test-v1.0").unwrap();

        let backend = GossipSyncBackend::with_network(
            gossip,
            http,
            "http://localhost:4001",
            "",
            BlockSourcePolicy::GossipFirst,
            4,
            test_catchpoint_source(),
            None,
            no_cancel(),
        );

        assert!(!backend.is_noop());
    }

    #[tokio::test]
    async fn gossip_sync_backend_fetch_blocks_batch_empty_range() {
        use algo_ledger::sync::SyncBackendExt;
        // fetch_blocks_batch with start > end should return empty vec.
        let gossip = Arc::new(GossipBlockSource::new(vec![]));
        let http = HttpBlockFetcher::new("http://localhost:4001", "test-v1.0").unwrap();

        let backend = GossipSyncBackend::with_network(
            gossip,
            http,
            "http://localhost:4001",
            "",
            BlockSourcePolicy::GossipFirst,
            4,
            test_catchpoint_source(),
            None,
            no_cancel(),
        );

        let result = backend.fetch_blocks_batch(10, 5, 4, &no_cancel());
        assert!(result.is_ok());
        assert!(result.unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gossip_sync_backend_gossip_first_no_peers_fails() {
        // With no gossip peers and GossipFirst policy, fetch_block should
        // try gossip (which fails with no peers), then fall back to HTTP
        // (which also fails since there's no server).
        let gossip = Arc::new(GossipBlockSource::new(vec![]));
        let http = HttpBlockFetcher::new("http://localhost:19999", "test-v1.0").unwrap();

        let backend = GossipSyncBackend::with_network(
            gossip,
            http,
            "http://localhost:19999",
            "",
            BlockSourcePolicy::GossipFirst,
            4,
            test_catchpoint_source(),
            None,
            no_cancel(),
        );

        let result = backend.fetch_block(1);
        assert!(result.is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gossip_sync_backend_http_only_no_server_fails() {
        // With HttpOnly policy and no server, fetch_block should fail.
        let gossip = Arc::new(GossipBlockSource::new(vec![]));
        let http = HttpBlockFetcher::new("http://localhost:19999", "test-v1.0").unwrap();

        let backend = GossipSyncBackend::with_network(
            gossip,
            http,
            "http://localhost:19999",
            "",
            BlockSourcePolicy::HttpOnly,
            4,
            test_catchpoint_source(),
            None,
            no_cancel(),
        );

        let result = backend.fetch_block(1);
        assert!(result.is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gossip_sync_backend_gossip_only_no_peers_fails() {
        // With GossipOnly policy and no peers, fetch_block should fail.
        let gossip = Arc::new(GossipBlockSource::new(vec![]));
        let http = HttpBlockFetcher::new("http://localhost:19999", "test-v1.0").unwrap();

        let backend = GossipSyncBackend::with_network(
            gossip,
            http,
            "http://localhost:19999",
            "",
            BlockSourcePolicy::GossipOnly,
            4,
            test_catchpoint_source(),
            None,
            no_cancel(),
        );

        let result = backend.fetch_block(1);
        assert!(result.is_err());
    }

    // -- Source selection logic tests -------------------------------------

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn gossip_first_policy_tries_gossip_then_http() {
        // With GossipFirst and no peers, the error message should indicate
        // both gossip and HTTP were attempted.
        let gossip = Arc::new(GossipBlockSource::new(vec![]));
        let http = HttpBlockFetcher::new("http://localhost:19999", "test-v1.0").unwrap();

        let backend = GossipSyncBackend::with_network(
            gossip,
            http,
            "http://localhost:19999",
            "",
            BlockSourcePolicy::GossipFirst,
            4,
            test_catchpoint_source(),
            None,
            no_cancel(),
        );

        let err = backend.fetch_block(42).unwrap_err();
        let err_msg = err.to_string();
        // The error should mention both gossip and HTTP failures.
        assert!(
            err_msg.contains("gossip") || err_msg.contains("no peers") || err_msg.contains("HTTP"),
            "expected error mentioning gossip/HTTP, got: {err_msg}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fetch_block_raw_returns_proto_and_data() {
        // fetch_block_raw with no server should fail, but verify the
        // error path is clean.
        let gossip = Arc::new(GossipBlockSource::new(vec![]));
        let http = HttpBlockFetcher::new("http://localhost:19999", "test-v1.0").unwrap();

        let backend = GossipSyncBackend::with_network(
            gossip,
            http,
            "http://localhost:19999",
            "",
            BlockSourcePolicy::HttpOnly,
            4,
            test_catchpoint_source(),
            None,
            no_cancel(),
        );

        let result = backend.fetch_block_raw(1);
        assert!(result.is_err());
    }

    // -- Production catchpoint-download config wiring (issue #1289) -------
    //
    // Before this fix, `build_catchpoint_backend`/`AlgodSyncBackend`
    // always used `CatchpointDownloadConfig::default()` and a hardcoded
    // retry-budget const, regardless of `config.json`: the production
    // ranked-catchup path (`algod-rust sync --catchpoint`/live catchup)
    // silently ignored `MaxCatchpointDownloadDuration`/
    // `MinCatchpointFileDownloadBytesPerSecond`/
    // `CatchupLedgerDownloadRetryAttempts` overrides, unlike the one-shot
    // CLI `algod-rust catchpoint download` command, which already
    // consulted the first two (issue #749).

    #[test]
    fn catchpoint_download_config_reflects_configured_duration_and_speed() {
        // 3 hours in nanoseconds, and a 1 MiB/s floor — distinct from both
        // `CatchpointDownloadConfig::default()`'s values (12h / 20 KiB/s)
        // and go's own defaults, so this pins that the *configured* value
        // reaches the struct, not just a plausible-looking default.
        let three_hours_ns = 3 * 60 * 60 * 1_000_000_000i64;
        let one_mib_per_sec = 1024 * 1024u64;

        let cfg = catchpoint_download_config_from_node_config(three_hours_ns, one_mib_per_sec);

        assert_eq!(cfg.timeout, std::time::Duration::from_secs(3 * 60 * 60));
        assert_eq!(cfg.min_bytes_per_second, one_mib_per_sec);
    }

    #[test]
    fn catchpoint_download_config_clamps_negative_duration_to_zero() {
        // `MaxCatchpointDownloadDuration` is a `time.Duration` (`int64`) in
        // go; a pathological negative `config.json` override must clamp to
        // a zero timeout rather than panicking on the `as u64` cast.
        let cfg = catchpoint_download_config_from_node_config(-1, 0);
        assert_eq!(cfg.timeout, std::time::Duration::ZERO);
    }

    #[test]
    fn ledger_download_retry_attempts_reflects_configured_value() {
        assert_eq!(ledger_download_retry_attempts_from_node_config(7), 7);
    }

    #[test]
    fn ledger_download_retry_attempts_clamps_negative_to_zero() {
        assert_eq!(ledger_download_retry_attempts_from_node_config(-5), 0);
    }

    // -- Production HTTP block-fetch timeout wiring (issue #1291) ---------

    #[test]
    fn http_block_fetch_timeout_reflects_configured_value() {
        assert_eq!(
            http_block_fetch_timeout_from_node_config(9),
            std::time::Duration::from_secs(9)
        );
    }

    #[test]
    fn http_block_fetch_timeout_clamps_negative_to_zero() {
        assert_eq!(
            http_block_fetch_timeout_from_node_config(-3),
            std::time::Duration::ZERO
        );
    }

    // -- CatchpointBackend / CLI-gossip-wiring tests (issue #1247) --------
    //
    // Before this fix, `main.rs`'s catchpoint-sync CLI branch never forwarded
    // `--gossip` to `catchpoint_sync::run` at all (its signature had no
    // gossip/peer parameter), so `--catchpoint ... --follow --gossip` always
    // built a bare `AlgodSyncBackend` and polled REST forever — silently
    // ignoring the flag. `run()` now accepts the same gossip inputs
    // `commands::sync::run`'s gossip path uses and threads them into
    // `build_catchpoint_backend`, which is what these tests pin.

    #[tokio::test]
    async fn gossip_flag_selects_gossip_backend_not_rest_only() {
        // This is the core regression: with `gossip: true`, `run()`'s
        // backend-selection helper must pick `CatchpointBackend::Gossip`
        // (which prefers the gossip peer mesh for block fetch, falling back
        // to HTTP) rather than `CatchpointBackend::Rest` (pure REST
        // polling) — the bug this issue fixes was that the CLI path could
        // never reach `Gossip` at all, regardless of `--gossip`.
        let backend = build_catchpoint_backend(
            true,
            "http://localhost:19999",
            "",
            "test-genesis-v1.0",
            vec![],
            &[],
            4,
            algo_rest_client::CatchpointDownloadConfig::default(),
            algo_rest_client::RankedCatchpointSource::DEFAULT_LEDGER_DOWNLOAD_RETRY_ATTEMPTS,
            std::time::Duration::from_secs(4),
            std::time::Duration::from_secs(4),
            None,
            no_cancel(),
        )
        .expect("gossip backend construction should succeed with zero peers");
        assert!(
            matches!(backend, CatchpointBackend::Gossip(_)),
            "--gossip must route block fetch through CatchpointBackend::Gossip, not REST-only"
        );
    }

    /// Issue #2076: `--gossip` must rank `--catchpoint-peer-url` peers for the
    /// catchpoint download exactly like the non-gossip backend does.
    #[tokio::test]
    async fn gossip_backend_ranks_extra_catchpoint_peer_urls() {
        let backend = build_catchpoint_backend(
            true,
            "http://localhost:19999",
            "",
            "test-genesis-v1.0",
            vec![],
            &[
                "http://relay-a:5011".to_string(),
                "http://relay-b:5011".to_string(),
            ],
            4,
            algo_rest_client::CatchpointDownloadConfig::default(),
            algo_rest_client::RankedCatchpointSource::DEFAULT_LEDGER_DOWNLOAD_RETRY_ATTEMPTS,
            std::time::Duration::from_secs(4),
            std::time::Duration::from_secs(4),
            None,
            no_cancel(),
        )
        .expect("gossip backend construction should succeed");
        let CatchpointBackend::Gossip(b) = backend else {
            panic!("expected gossip backend");
        };
        assert_eq!(b.catchpoint_source.peer_count(), 3);
    }

    fn fast_download_config() -> algo_rest_client::CatchpointDownloadConfig {
        algo_rest_client::CatchpointDownloadConfig {
            timeout: std::time::Duration::from_secs(5),
            connect_timeout: std::time::Duration::from_secs(5),
            chunk_size: 16,
            max_retries: 0,
            retry_delay: std::time::Duration::from_millis(1),
            min_bytes_per_second: 0,
        }
    }

    fn gossip_backend_for(
        algod_url: &str,
        peers: &[String],
        retry_attempts: usize,
    ) -> GossipSyncBackend {
        let backend = build_catchpoint_backend(
            true,
            algod_url,
            "",
            "test-v1.0",
            vec![],
            peers,
            4,
            fast_download_config(),
            retry_attempts,
            std::time::Duration::from_secs(4),
            std::time::Duration::from_secs(4),
            None,
            no_cancel(),
        )
        .expect("gossip backend construction should succeed");
        let CatchpointBackend::Gossip(b) = backend else {
            panic!("expected gossip backend");
        };
        b
    }

    /// Issue #2076 (voimain shape): the REST gateway answers `HEAD` with 204
    /// but `GET` with 404, only the `--catchpoint-peer-url` relay serves the
    /// file. A `--gossip` download must fall back to the relay.
    #[tokio::test(flavor = "multi_thread")]
    async fn gossip_download_falls_back_to_extra_catchpoint_peer() {
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let gateway = MockServer::start().await;
        let relay = MockServer::start().await;
        let ledger_path = || path_regex(r"^/v1/test-v1\.0/ledger/.+$");
        for (server, get_status) in [(&gateway, 404u16), (&relay, 200u16)] {
            Mock::given(method("HEAD"))
                .and(ledger_path())
                .respond_with(ResponseTemplate::new(204))
                .mount(server)
                .await;
            let mut get = ResponseTemplate::new(get_status);
            if get_status == 200 {
                get = get
                    .insert_header("Content-Type", "application/x-algorand-ledger-v2.1")
                    .set_body_bytes(b"catchpoint-file-bytes-0123456789".to_vec());
            }
            Mock::given(method("GET"))
                .and(ledger_path())
                .respond_with(get)
                .mount(server)
                .await;
        }

        let backend = gossip_backend_for(
            &gateway.uri(),
            &[relay.uri()],
            algo_rest_client::RankedCatchpointSource::DEFAULT_LEDGER_DOWNLOAD_RETRY_ATTEMPTS,
        );
        let dest = std::env::temp_dir().join(format!(
            "algod-rust-gossip-catchpoint-fallback-{}/catchpoint.tar.gz",
            std::process::id()
        ));
        backend
            .download_catchpoint("test-v1.0", 1, &dest)
            .expect("download should fall back to the relay peer");
        assert_eq!(
            std::fs::read(&dest).expect("downloaded file"),
            b"catchpoint-file-bytes-0123456789"
        );
        let _ = std::fs::remove_dir_all(dest.parent().expect("parent"));
    }

    /// Issue #2442: an HTTP block body that does not decode (aramidmain round
    /// 23132701, an 8535-byte note against the built-in 4096 bound) is
    /// reported like go's `errCannotDecodeBlock`: round, serving peer and
    /// the decoder's detail.
    #[tokio::test]
    async fn http_source_undecodable_block_names_round_peer_and_decoder_detail() {
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let body = include_bytes!(
            "../../../../crates/core/algo-codec/tests/fixtures/aramidmain/block_23132701.msgpack"
        );
        Mock::given(method("GET"))
            // The round is base-36 in the path (go's `strconv.FormatUint(r, 36)`).
            .and(path_regex(r"^/v1/test-v1\.0/block/[0-9a-z]+$"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        "Content-Type",
                        algo_rest_client::BLOCK_RESPONSE_CONTENT_TYPE,
                    )
                    .set_body_bytes(body.to_vec()),
            )
            .mount(&server)
            .await;
        let source = HttpBlockFetcherSource::new(
            HttpBlockFetcher::new(server.uri(), "test-v1.0").expect("fetcher"),
        );
        let err = source
            .get_block(Round(23_132_701))
            .await
            .expect_err("4096-byte note bound")
            .to_string();
        let prefix = format!(
            "processBlockBytes: cannot decode block 23132701 from peer {}: ",
            server.uri()
        );
        assert!(
            err.starts_with(&prefix),
            "go's errCannotDecodeBlock shape: {err}"
        );
        assert!(
            err.contains("length 8535 exceeds the allocation bound 4096"),
            "the decoder's own detail is kept: {err}"
        );
    }

    /// The configured ledger-download retry budget reaches the gossip
    /// backend's ranked source: a permanently-404 sole candidate is probed
    /// exactly that many times.
    #[tokio::test(flavor = "multi_thread")]
    async fn gossip_backend_honors_ledger_download_retry_attempts() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let missing = MockServer::start().await;
        Mock::given(method("HEAD"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&missing)
            .await;
        let backend = gossip_backend_for(&missing.uri(), &[], 3);
        let dest = std::env::temp_dir().join(format!(
            "algod-rust-gossip-catchpoint-retry-{}.tar.gz",
            std::process::id()
        ));
        assert!(backend.download_catchpoint("test-v1.0", 1, &dest).is_err());
        let probes = missing
            .received_requests()
            .await
            .expect("request recording")
            .len();
        assert_eq!(probes, 3, "probe budget must equal the configured attempts");
    }

    /// Gossip-mode `discover_catchpoint` uses the same shared fallback
    /// logic as the REST backend (peer `/v2/status`, then the preset's
    /// static index), so the two modes cannot diverge (issue #2076).
    #[tokio::test(flavor = "multi_thread")]
    async fn gossip_backend_discovers_catchpoint_from_status() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let label = format!("999#{}", data_encoding::BASE32_NOPAD.encode(&[1u8; 32]));
        Mock::given(method("GET"))
            .and(path("/v2/status"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "last-round": 999,
                "last-catchpoint": label,
            })))
            .mount(&server)
            .await;
        let backend = gossip_backend_for(&server.uri(), &[], 3);
        assert_eq!(backend.discover_catchpoint().unwrap(), Some(label));
    }

    #[tokio::test]
    async fn no_gossip_flag_keeps_rest_only_backend() {
        // Without `--gossip`, behavior must stay exactly what it was before
        // this issue: a plain REST-only `AlgodSyncBackend`.
        let backend = build_catchpoint_backend(
            false,
            "http://localhost:19999",
            "",
            "test-genesis-v1.0",
            vec![],
            &[],
            4,
            algo_rest_client::CatchpointDownloadConfig::default(),
            algo_rest_client::RankedCatchpointSource::DEFAULT_LEDGER_DOWNLOAD_RETRY_ATTEMPTS,
            std::time::Duration::from_secs(4),
            std::time::Duration::from_secs(4),
            None,
            no_cancel(),
        )
        .expect("REST backend construction should succeed");
        assert!(matches!(backend, CatchpointBackend::Rest(_)));
    }

    #[tokio::test]
    async fn gossip_backend_uses_gossip_first_policy_when_peers_connected() {
        // A non-empty gossip peer snapshot (as `run()` would pass after a
        // real `setup_gossip_network` connects at least one peer) must
        // select `GossipFirst`, not `HttpOnly` — i.e. live post-bootstrap
        // block fetches actually prefer the gossip peer source, matching
        // go-algorand's post-catchup behavior, instead of silently staying
        // on REST/HTTP even when gossip peers are available.
        let backend = build_catchpoint_backend(
            true,
            "http://localhost:19999",
            "",
            "test-genesis-v1.0",
            vec![fake_unicast_peer("peer-a")],
            &[],
            4,
            algo_rest_client::CatchpointDownloadConfig::default(),
            algo_rest_client::RankedCatchpointSource::DEFAULT_LEDGER_DOWNLOAD_RETRY_ATTEMPTS,
            std::time::Duration::from_secs(4),
            std::time::Duration::from_secs(4),
            None,
            no_cancel(),
        )
        .expect("gossip backend construction should succeed with one peer");
        let CatchpointBackend::Gossip(gossip_backend) = backend else {
            panic!("expected CatchpointBackend::Gossip");
        };
        assert_eq!(gossip_backend.policy, BlockSourcePolicy::GossipFirst);
    }

    #[tokio::test]
    async fn gossip_backend_falls_back_to_http_only_with_no_connected_peers() {
        // Gossip requested but no peers connected (e.g. relay discovery
        // found nothing yet): the CLI-reachable path must not error out or
        // silently hang — it degrades to HttpOnly, same as the
        // now-deleted `handoff_to_gossip_sync`'s policy-selection logic did.
        let backend = build_catchpoint_backend(
            true,
            "http://localhost:19999",
            "",
            "test-genesis-v1.0",
            vec![],
            &[],
            4,
            algo_rest_client::CatchpointDownloadConfig::default(),
            algo_rest_client::RankedCatchpointSource::DEFAULT_LEDGER_DOWNLOAD_RETRY_ATTEMPTS,
            std::time::Duration::from_secs(4),
            std::time::Duration::from_secs(4),
            None,
            no_cancel(),
        )
        .expect("gossip backend construction should succeed with zero peers");
        let CatchpointBackend::Gossip(gossip_backend) = backend else {
            panic!("expected CatchpointBackend::Gossip");
        };
        assert_eq!(gossip_backend.policy, BlockSourcePolicy::HttpOnly);
    }

    #[test]
    fn genesis_id_for_known_networks() {
        assert_eq!(genesis_id_for_network("mainnet"), Some("mainnet-v1.0"));
        assert_eq!(genesis_id_for_network("testnet"), Some("testnet-v1.0"));
        assert_eq!(genesis_id_for_network("devnet"), None);
        assert_eq!(genesis_id_for_network("custom"), None);
    }

    // -- P2P wiring (issue #1130) ------------------------------------------

    /// Start two real libp2p [`P2pTransport`]s and connect `dialer` to
    /// `listener`, mirroring `p2p_transport.rs`'s own `connected_pair` test
    /// helper (kept private to that module, so duplicated here in miniature
    /// rather than exported cross-module for one test).
    pub(crate) async fn connected_p2p_pair() -> (P2pTransport, P2pTransport) {
        connected_p2p_pair_with_listener_gossip(true).await
    }

    /// [`connected_p2p_pair`], with the listener's `EnableGossipService`
    /// set to `listener_gossip`: `false` is a relay that serves HTTP only, so
    /// the dialer never gets a gossip stream from it (issue #2750).
    pub(crate) async fn connected_p2p_pair_with_listener_gossip(
        listener_gossip: bool,
    ) -> (P2pTransport, P2pTransport) {
        use crate::commands::p2p_transport::P2pTransportConfig;
        use libp2p::multiaddr::Protocol;

        let listener = P2pTransport::start(P2pTransportConfig {
            network_id: "test-1130".to_string(),
            listen_multiaddr: Some("/ip4/127.0.0.1/tcp/0".parse().unwrap()),
            bootstrap_peers: vec![],
            persist_peer_id: false,
            data_dir: None,
            private_key_path: None,
            enable_dht_providers: false,
            dht_mode: String::new(),
            gossip_fanout: 4,
            incoming_connections_limit: -1,
            is_listen_server: false,
            relay_messages: false,
            force_fetch_transactions: false,
            enable_vote_compression: true,
            vote_compression_table_size: 2048,
            enable_gossip_service: listener_gossip,
            disable_v22_protocol: false,
            dns_bootstrap: None,
            outgoing_message_filter: Some((3, 128)),
            broadcast_connections_limit: u32::MAX,
            max_message_read_duration: algo_network::read_progress::MAX_MESSAGE_READ_DURATION,
        })
        .await
        .expect("start listener");

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while listener.listen_addrs().is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let listen_addr = listener
            .listen_addrs()
            .first()
            .cloned()
            .expect("listener bound an address");
        let dial_addr = listen_addr.with(Protocol::P2p(listener.peer_id()));

        let dialer = P2pTransport::start(P2pTransportConfig {
            network_id: "test-1130".to_string(),
            listen_multiaddr: None,
            bootstrap_peers: vec![dial_addr],
            persist_peer_id: false,
            data_dir: None,
            private_key_path: None,
            enable_dht_providers: false,
            dht_mode: String::new(),
            gossip_fanout: 4,
            incoming_connections_limit: -1,
            is_listen_server: false,
            relay_messages: false,
            force_fetch_transactions: false,
            enable_vote_compression: true,
            vote_compression_table_size: 2048,
            enable_gossip_service: true,
            disable_v22_protocol: false,
            dns_bootstrap: None,
            outgoing_message_filter: Some((3, 128)),
            broadcast_connections_limit: u32::MAX,
            max_message_read_duration: algo_network::read_progress::MAX_MESSAGE_READ_DURATION,
        })
        .await
        .expect("start dialer");

        let mesh_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        while (listener.connected_peer_count() == 0 || dialer.connected_peer_count() == 0)
            && tokio::time::Instant::now() < mesh_deadline
        {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }

        (listener, dialer)
    }

    /// Issue #1130's core acceptance criterion: a real node-startup path
    /// handing `AlgodSyncBackend`/`RankedCatchpointSource` at least one P2P
    /// peer when the P2P transport is enabled and connected.
    ///
    /// Before this issue, `with_catchpoint_peers`/`build_algod_sync_backend`
    /// had no P2P awareness at all — `catchpoint_source.peer_count()` could
    /// only ever grow via `catchpoint_peer_urls`. This pins that a connected
    /// `P2pTransport`'s peer is now also added, via
    /// `with_catchpoint_peers_and_p2p`/`build_algod_sync_backend`'s new
    /// `p2p_transport` parameter.
    #[tokio::test]
    async fn gossip_backend_wires_in_connected_p2p_peers() {
        let (_listener, dialer) = connected_p2p_pair().await;
        let dialer = Arc::new(dialer);
        let build = |p2p: Option<&Arc<P2pTransport>>| {
            let backend = build_catchpoint_backend(
                true,
                "http://localhost:19999",
                "",
                "test-genesis-v1.0",
                vec![],
                &[],
                4,
                algo_rest_client::CatchpointDownloadConfig::default(),
                algo_rest_client::RankedCatchpointSource::DEFAULT_LEDGER_DOWNLOAD_RETRY_ATTEMPTS,
                std::time::Duration::from_secs(4),
                std::time::Duration::from_secs(4),
                p2p,
                no_cancel(),
            )
            .expect("gossip backend construction should succeed");
            let CatchpointBackend::Gossip(b) = backend else {
                panic!("expected gossip backend");
            };
            b
        };
        assert_eq!(build(None).catchpoint_source.peer_count(), 1);
        assert_eq!(
            build(Some(&dialer)).catchpoint_source.peer_count(),
            2,
            "expected the HTTP peer plus the one connected P2P peer"
        );
    }

    #[tokio::test]
    async fn build_algod_sync_backend_wires_in_connected_p2p_peers() {
        let (listener, dialer) = connected_p2p_pair().await;
        let dialer = Arc::new(dialer);

        // Baseline: no P2P transport -> exactly the one HTTP peer
        // (`algod_url` itself) `with_catchpoint_peers` always includes.
        let backend_no_p2p = AlgodSyncBackend::with_catchpoint_peers_and_p2p(
            "http://localhost:4001",
            "",
            &[],
            None,
            algo_rest_client::CatchpointDownloadConfig::default(),
            algo_rest_client::RankedCatchpointSource::DEFAULT_LEDGER_DOWNLOAD_RETRY_ATTEMPTS,
            None,
            no_cancel(),
        );
        assert_eq!(backend_no_p2p.catchpoint_source.peer_count(), 1);

        // With a connected P2P transport: the HTTP peer plus every
        // currently-connected P2P peer (here, exactly `listener`).
        let backend_with_p2p = AlgodSyncBackend::with_catchpoint_peers_and_p2p(
            "http://localhost:4001",
            "",
            &[],
            Some(&dialer),
            algo_rest_client::CatchpointDownloadConfig::default(),
            algo_rest_client::RankedCatchpointSource::DEFAULT_LEDGER_DOWNLOAD_RETRY_ATTEMPTS,
            None,
            no_cancel(),
        );
        assert_eq!(
            backend_with_p2p.catchpoint_source.peer_count(),
            2,
            "expected the HTTP peer plus the one connected P2P peer"
        );

        // WsOnly-mode parity check: `listener` was never given a P2P
        // transport reference by this test, so its own would-be backend
        // (not built here, but the code path `None` exercises above) stays
        // completely unaffected by anything `dialer`'s connection did.
        assert_eq!(listener.connected_peer_count(), 1);
    }

    /// Issue #2741: a P2P-only backend (no REST URL) fetches blocks from the
    /// connected P2P peers over HTTP on libp2p `/http/1.1`, at go's block path
    /// `/v1/{genesis}/block/{round_base36}`; a 404 there is `NotFound`; the
    /// network round is `NotFound` (stop at the catchpoint round) and there
    /// is no catchpoint discovery.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn p2p_only_backend_fetches_blocks_over_http_from_p2p_peers() {
        use algo_network::GossipNode;
        let (listener, dialer) = connected_p2p_pair().await;
        let dialer = Arc::new(dialer);
        let router = axum::Router::new().route(
            "/v1/test-genesis/block/{round}",
            axum::routing::get(
                |axum::extract::Path(round): axum::extract::Path<String>| async move {
                    if round == "z" {
                        (
                            axum::http::StatusCode::OK,
                            [(
                                "Content-Type",
                                algo_rest_client::BLOCK_RESPONSE_CONTENT_TYPE,
                            )],
                            vec![7u8, 8, 9],
                        )
                    } else {
                        (
                            axum::http::StatusCode::NOT_FOUND,
                            [("X-Latest-Round", "35")],
                            Vec::new(),
                        )
                    }
                },
            ),
        );
        GossipNode::register_http_handler(&listener, "/", router);

        let backend = AlgodSyncBackend::p2p_only(
            &dialer,
            "test-genesis",
            algo_rest_client::CatchpointDownloadConfig::default(),
            algo_rest_client::RankedCatchpointSource::DEFAULT_LEDGER_DOWNLOAD_RETRY_ATTEMPTS,
            None,
            no_cancel(),
        );
        assert_eq!(
            backend.catchpoint_source.peer_count(),
            1,
            "the connected P2P peer is the catchpoint candidate"
        );
        // round 35 is "z" in base 36
        assert_eq!(
            backend
                .get_block_raw_bytes(35)
                .await
                .expect("block over /http/1.1"),
            vec![7u8, 8, 9]
        );
        assert!(matches!(
            backend.get_block_raw_bytes(36).await,
            Err(AlgoError::NotFound(_))
        ));
        assert!(matches!(
            backend.get_current_round(),
            Err(AlgoError::NotFound(_))
        ));
        assert_eq!(backend.discover_catchpoint().unwrap(), None);

        // `build_algod_sync_backend` with no URL and a P2P transport is this
        // backend
        let built = build_algod_sync_backend(
            "",
            "",
            &[],
            Some(&dialer),
            algo_rest_client::CatchpointDownloadConfig::default(),
            algo_rest_client::RankedCatchpointSource::DEFAULT_LEDGER_DOWNLOAD_RETRY_ATTEMPTS,
            None,
            "test-genesis",
            &no_cancel(),
        );
        assert!(matches!(
            built.get_current_round(),
            Err(AlgoError::NotFound(_))
        ));
        assert_eq!(built.discover_catchpoint().unwrap(), None);
    }

    /// Issue #1650: the live catchup peer is commonly a relay's gossip port,
    /// which serves the catchpoint file and `/v1/{genesis}/block/{round}` but
    /// has no `/v2/*` REST routes ("404 page not found" for every round). The
    /// lookback phase must still be able to fetch blocks from it.
    #[tokio::test]
    async fn get_block_raw_bytes_falls_back_to_v1_block_service_when_rest_404s() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/blocks/1"))
            .respond_with(ResponseTemplate::new(404).set_body_string("404 page not found"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/test-genesis/block/1"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Content-Type", "application/x-algorand-block-v1")
                    .set_body_bytes(vec![1u8, 2, 3]),
            )
            .mount(&server)
            .await;

        let without_fallback = AlgodSyncBackend::with_catchpoint_peers_and_p2p(
            &server.uri(),
            "",
            &[],
            None,
            algo_rest_client::CatchpointDownloadConfig::default(),
            algo_rest_client::RankedCatchpointSource::DEFAULT_LEDGER_DOWNLOAD_RETRY_ATTEMPTS,
            None,
            no_cancel(),
        );
        assert!(
            without_fallback.get_block_raw_bytes(1).await.is_err(),
            "REST-only backend must fail against a peer with no /v2 routes (pins the bug)"
        );

        let with_fallback = AlgodSyncBackend::with_catchpoint_peers_and_p2p(
            &server.uri(),
            "",
            &[],
            None,
            algo_rest_client::CatchpointDownloadConfig::default(),
            algo_rest_client::RankedCatchpointSource::DEFAULT_LEDGER_DOWNLOAD_RETRY_ATTEMPTS,
            None,
            no_cancel(),
        )
        .with_http_block_fetcher("test-genesis");
        let raw = with_fallback
            .get_block_raw_bytes(1)
            .await
            .expect("v1 block-service fallback must serve the block");
        assert_eq!(raw, vec![1u8, 2, 3]);
    }

    // -- Issue #2095: lookback block fetch rotates across candidate peers --

    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    async fn mount_block(server: &wiremock::MockServer, round: u64, body: Vec<u8>) {
        Mock::given(method("GET"))
            .and(path(format!("/v2/blocks/{round}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Content-Type", "application/msgpack")
                    .set_body_bytes(body),
            )
            .mount(server)
            .await;
    }

    fn backend_with_peers(primary: &str, extra: &[String]) -> AlgodSyncBackend {
        AlgodSyncBackend::with_catchpoint_peers_and_p2p(
            primary,
            "",
            extra,
            None,
            algo_rest_client::CatchpointDownloadConfig::default(),
            algo_rest_client::RankedCatchpointSource::DEFAULT_LEDGER_DOWNLOAD_RETRY_ATTEMPTS,
            None,
            no_cancel(),
        )
        .with_block_fetch_timeout(std::time::Duration::from_millis(300))
        .with_http_block_fetcher("test-genesis")
    }

    /// Issue #2121: the backend's own token (the orchestrator's, fired by a
    /// node shutdown) ends a range fetch whose caller passed a different,
    /// never-fired token, instead of the fetch waiting out the stalled
    /// peer's timeouts (10 s per request here, per round).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_backend_token_ends_a_batch_fetch_whose_caller_token_never_fires() {
        use algo_ledger::sync::SyncBackendExt;
        let stalled = wiremock::MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(60)))
            .mount(&stalled)
            .await;
        let backend_token = CancellationToken::new();
        let backend = AlgodSyncBackend::with_catchpoint_peers_and_p2p(
            &stalled.uri(),
            "",
            &[],
            None,
            algo_rest_client::CatchpointDownloadConfig::default(),
            algo_rest_client::RankedCatchpointSource::DEFAULT_LEDGER_DOWNLOAD_RETRY_ATTEMPTS,
            None,
            backend_token.clone(),
        );
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            backend_token.cancel();
        });

        let started = std::time::Instant::now();
        // The caller's own token never fires.
        let result = backend.fetch_blocks_batch(1, 4, 2, &CancellationToken::new());
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "the batch fetch outlived the backend's cancellation: {:?}",
            started.elapsed()
        );
        let err = result.expect_err("a cancelled batch fetch must not succeed");
        assert!(err.to_string().contains("cancelled"), "{err}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn block_fetch_rotates_past_a_stalled_peer_within_a_bounded_time() {
        let stalled = wiremock::MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(20)))
            .mount(&stalled)
            .await;
        let good = wiremock::MockServer::start().await;
        mount_block(&good, 7, vec![7u8, 7, 7]).await;

        let backend = backend_with_peers(&stalled.uri(), &[good.uri()]);
        let started = std::time::Instant::now();
        let raw = backend
            .get_block_raw_bytes(7)
            .await
            .expect("must rotate to the second peer");
        assert_eq!(raw, vec![7u8, 7, 7]);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "stalled peer must be abandoned after the per-request timeout, took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn block_fetch_rotates_past_a_pruned_peer_and_stays_on_the_working_one() {
        let pruned = wiremock::MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(
                ResponseTemplate::new(404).set_body_string("requested block is not available"),
            )
            .mount(&pruned)
            .await;
        let good = wiremock::MockServer::start().await;
        mount_block(&good, 5, vec![5u8]).await;
        mount_block(&good, 6, vec![6u8]).await;

        let backend = backend_with_peers(&pruned.uri(), &[good.uri()]);
        assert_eq!(backend.get_block_raw_bytes(5).await.unwrap(), vec![5u8]);
        let pruned_hits_after_first = pruned.received_requests().await.unwrap().len();
        assert_eq!(backend.get_block_raw_bytes(6).await.unwrap(), vec![6u8]);
        assert_eq!(
            pruned.received_requests().await.unwrap().len(),
            pruned_hits_after_first,
            "the peer that served the last block is tried first"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn block_fetch_fails_boundedly_when_every_peer_fails() {
        let a = wiremock::MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(404))
            .mount(&a)
            .await;
        let b = wiremock::MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(20)))
            .mount(&b)
            .await;
        let backend = backend_with_peers(&a.uri(), &[b.uri()]);
        let started = std::time::Instant::now();
        assert!(backend.get_block_raw_bytes(9).await.is_err());
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    // -- Issue #2095 (remaining paths): range fetch and --gossip HTTP fallback --

    const BLOCK_1: &[u8] =
        include_bytes!("../../../../crates/core/algo-codec/tests/fixtures/block_1.msgpack");

    async fn stalled_server() -> wiremock::MockServer {
        let s = wiremock::MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(20)))
            .mount(&s)
            .await;
        s
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn fetch_block_range_rotates_past_a_stalled_peer() {
        let stalled = stalled_server().await;
        let good = wiremock::MockServer::start().await;
        mount_block(&good, 1, BLOCK_1.to_vec()).await;
        let backend = backend_with_peers(&stalled.uri(), &[good.uri()]);
        let started = std::time::Instant::now();
        let fetch = backend.fetch_block_range(1, 1, 2, &CancellationToken::new());
        assert!(fetch.error.is_none(), "{:?}", fetch.error);
        assert_eq!(fetch.blocks.len(), 1);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn fetch_block_range_all_peers_pruned_is_a_clean_not_found() {
        let a = wiremock::MockServer::start().await;
        let b = wiremock::MockServer::start().await;
        for s in [&a, &b] {
            Mock::given(wiremock::matchers::any())
                .respond_with(
                    ResponseTemplate::new(404).set_body_string("requested block is not available"),
                )
                .mount(s)
                .await;
        }
        let backend = backend_with_peers(&a.uri(), &[b.uri()]);
        let fetch = backend.fetch_block_range(1, 1, 2, &CancellationToken::new());
        assert!(fetch.blocks.is_empty());
        assert!(
            matches!(fetch.error, Some(AlgoError::NotFound(_))),
            "hand-off class must survive rotation: {:?}",
            fetch.error
        );
    }

    fn gossip_http_backend(primary: &str, extra: &[String]) -> GossipSyncBackend {
        let t = std::time::Duration::from_millis(300);
        let fetcher = |u: &str| HttpBlockFetcher::with_timeout(u, "test-genesis", t).unwrap();
        GossipSyncBackend::with_network(
            Arc::new(GossipBlockSource::new(vec![])),
            fetcher(primary),
            primary,
            "",
            BlockSourcePolicy::HttpOnly,
            2,
            test_catchpoint_source(),
            None,
            no_cancel(),
        )
        .with_extra_http_fetchers(extra.iter().map(|u| fetcher(u)).collect())
    }

    async fn mount_v1_block(server: &wiremock::MockServer, round: u64, body: Vec<u8>) {
        Mock::given(method("GET"))
            .and(path(format!("/v1/test-genesis/block/{round}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Content-Type", "application/x-algorand-block-v1")
                    .set_body_bytes(body),
            )
            .mount(server)
            .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn gossip_backend_http_fallback_rotates_past_a_stalled_peer() {
        let stalled = stalled_server().await;
        let good = wiremock::MockServer::start().await;
        mount_v1_block(&good, 1, BLOCK_1.to_vec()).await;
        let backend = gossip_http_backend(&stalled.uri(), &[good.uri()]);
        let started = std::time::Instant::now();
        backend.fetch_block(1).expect("single-block HTTP rotation");
        let fetch = backend.fetch_block_range(1, 1, 2, &CancellationToken::new());
        assert!(fetch.error.is_none(), "{:?}", fetch.error);
        assert_eq!(fetch.blocks.len(), 1);
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn gossip_backend_http_fallback_all_pruned_is_a_clean_not_found() {
        let a = wiremock::MockServer::start().await;
        let b = wiremock::MockServer::start().await;
        for s in [&a, &b] {
            Mock::given(wiremock::matchers::any())
                .respond_with(ResponseTemplate::new(404))
                .mount(s)
                .await;
        }
        let backend = gossip_http_backend(&a.uri(), &[b.uri()]);
        let fetch = backend.fetch_block_range(1, 1, 2, &CancellationToken::new());
        assert!(
            matches!(fetch.error, Some(AlgoError::NotFound(_))),
            "{:?}",
            fetch.error
        );
    }

    // -- Issue #1604: --catchpoint-auto discovery static-index fallback ----

    #[test]
    fn network_name_for_genesis_id_recognizes_known_presets() {
        assert_eq!(network_name_for_genesis_id("mainnet-v1.0"), Some("mainnet"));
        assert_eq!(network_name_for_genesis_id("testnet-v1.0"), Some("testnet"));
        assert_eq!(network_name_for_genesis_id("betanet-v1.0"), Some("betanet"));
    }

    #[test]
    fn network_name_for_genesis_id_returns_none_for_unrecognized_genesis_id() {
        assert_eq!(network_name_for_genesis_id("my-custom-network-v1"), None);
        assert_eq!(network_name_for_genesis_id(""), None);
    }

    #[test]
    fn static_catchpoint_index_url_matches_go_algorand_template() {
        // `cmd/goal/node.go`'s `catchpointURL` template.
        assert_eq!(
            static_catchpoint_index_url("mainnet"),
            Some("https://algorand-catchpoints.s3.us-east-2.amazonaws.com/channel/mainnet/latest.catchpoint")
        );
        assert_eq!(
            static_catchpoint_index_url("testnet"),
            Some("https://algorand-catchpoints.s3.us-east-2.amazonaws.com/channel/testnet/latest.catchpoint")
        );
        assert_eq!(
            static_catchpoint_index_url("betanet"),
            Some("https://algorand-catchpoints.s3.us-east-2.amazonaws.com/channel/betanet/latest.catchpoint")
        );
        // Issue #2069: voimain has no static index (and no wrong guess).
        assert_eq!(static_catchpoint_index_url("voimain"), None);
        assert_eq!(static_catchpoint_index_url("devnet"), None);
    }

    #[test]
    fn voimain_is_a_catchup_preset() {
        assert_eq!(genesis_id_for_network("voimain"), Some("voimain-v1.0"));
        assert_eq!(network_name_for_genesis_id("voimain-v1.0"), Some("voimain"));
    }

    #[test]
    fn validate_catchpoint_label_accepts_well_formed_label() {
        // 32-byte hash, base32-no-pad encoded (52 chars).
        let hash = data_encoding::BASE32_NOPAD.encode(&[7u8; 32]);
        let label = format!("12345#{hash}");
        assert_eq!(validate_catchpoint_label(&label), Some(label.clone()));
        // Trims surrounding whitespace (a trailing newline from an S3 object body).
        assert_eq!(
            validate_catchpoint_label(&format!("{label}\n")),
            Some(label)
        );
    }

    #[test]
    fn validate_catchpoint_label_rejects_malformed_input() {
        let hash = data_encoding::BASE32_NOPAD.encode(&[7u8; 32]);
        // No '#' delimiter.
        assert_eq!(validate_catchpoint_label(&hash), None);
        // Non-numeric round.
        assert_eq!(validate_catchpoint_label(&format!("abc#{hash}")), None);
        // Empty round.
        assert_eq!(validate_catchpoint_label(&format!("#{hash}")), None);
        // Hash isn't valid base32.
        assert_eq!(validate_catchpoint_label("12345#not-valid-base32!!!"), None);
        // Hash decodes to the wrong length.
        let short_hash = data_encoding::BASE32_NOPAD.encode(&[7u8; 16]);
        assert_eq!(
            validate_catchpoint_label(&format!("12345#{short_hash}")),
            None
        );
        // Empty body (e.g. an S3 404 rendered as an empty response).
        assert_eq!(validate_catchpoint_label(""), None);
    }

    /// Builds an [`AlgodClient`] pointed at `server`, matching the pattern
    /// `crates/node/algo-rest-client/tests/participation.rs` uses -- zero
    /// retries so a deliberate error-status test doesn't spend real wall
    /// time retrying against the mock server.
    fn algod_client_for(server: &wiremock::MockServer) -> AlgodClient {
        let cfg = algo_rest_client::ClientConfig {
            timeout: std::time::Duration::from_secs(5),
            long_poll_timeout: std::time::Duration::from_secs(5),
            max_retries: 0,
            initial_backoff: std::time::Duration::from_millis(1),
        };
        AlgodClient::with_config(server.uri(), "test-token", cfg)
    }

    #[tokio::test]
    async fn discover_catchpoint_with_fallback_prefers_peers_own_status() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let hash = data_encoding::BASE32_NOPAD.encode(&[1u8; 32]);
        let peer_label = format!("999#{hash}");
        Mock::given(method("GET"))
            .and(path("/v2/status"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "last-round": 999,
                "last-catchpoint": peer_label,
            })))
            .mount(&server)
            .await;
        let client = algod_client_for(&server);

        // A known network preset is passed, but since the peer's own
        // status already has a non-empty label, the static-index fallback
        // must never be consulted (there's no mock registered for it, so
        // a real attempt would fail this test with an unexpected-request
        // panic in strict wiremock configurations, or a real network call
        // in a loose one -- either way, this test only passes if the
        // fallback path is correctly skipped).
        let result = discover_catchpoint_with_fallback(&client, Some("mainnet"))
            .await
            .expect("peer status lookup should succeed");
        assert_eq!(result, Some(peer_label));
    }

    #[tokio::test]
    async fn discover_catchpoint_with_fallback_returns_none_without_a_network_preset() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/status"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "last-round": 100,
                "last-catchpoint": "",
            })))
            .mount(&server)
            .await;
        let client = algod_client_for(&server);

        // Peer's own status has no catchpoint, and no network preset was
        // given (custom/unrecognized network) -- there is no static index
        // to fall back to, so this must return `Ok(None)`, not an error.
        let result = discover_catchpoint_with_fallback(&client, None)
            .await
            .expect("should succeed with no catchpoint found");
        assert_eq!(result, None);
    }

    #[tokio::test]
    async fn fetch_static_catchpoint_label_returns_label_on_success() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let hash = data_encoding::BASE32_NOPAD.encode(&[2u8; 32]);
        let label = format!("55000#{hash}");
        Mock::given(method("GET"))
            .and(path("/channel/mainnet/latest.catchpoint"))
            .respond_with(ResponseTemplate::new(200).set_body_string(&label))
            .mount(&server)
            .await;

        let url = format!("{}/channel/mainnet/latest.catchpoint", server.uri());
        let result = fetch_static_catchpoint_label(&url)
            .await
            .expect("fetch should succeed");
        assert_eq!(result, Some(label));
    }

    /// Pins issue #1604's acceptance criteria: a genuine static-index
    /// fetch/parse failure must surface as a real `AlgoError::Network`, not
    /// be silently swallowed into `Ok(None)` (which would look
    /// indistinguishable from "no catchpoint available anywhere" and hide
    /// an actual connectivity/service problem).
    #[tokio::test]
    async fn fetch_static_catchpoint_label_errors_on_http_failure() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/channel/mainnet/latest.catchpoint"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let url = format!("{}/channel/mainnet/latest.catchpoint", server.uri());
        let err = fetch_static_catchpoint_label(&url)
            .await
            .expect_err("a 404 must be a hard error, not a silent Ok(None)");
        assert!(matches!(err, AlgoError::Network { .. }));
    }

    #[tokio::test]
    async fn fetch_static_catchpoint_label_errors_on_unparseable_body() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/channel/mainnet/latest.catchpoint"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("not a valid catchpoint label"),
            )
            .mount(&server)
            .await;

        let url = format!("{}/channel/mainnet/latest.catchpoint", server.uri());
        let err = fetch_static_catchpoint_label(&url)
            .await
            .expect_err("an unparseable body must be a hard error, not a silent Ok(None)");
        assert!(matches!(err, AlgoError::Network { .. }));
    }
}
