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

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use algo_agreement::{
    AsyncCryptoVerifier, BlockFactoryBridge, BlockValidatorBridge, EventsProcessingMonitor,
    LedgerReader, NetworkAdvancer, Parameters, RandomSource, Service, SystemClock,
};
use algo_avm::group::GroupBudget;
use algo_codec::{
    canonical_encode_block, canonical_encode_block_header_from_block,
    canonical_encode_signed_txn_in_block, canonical_encode_transaction,
};
use algo_ledger::catchpoint::{get_catchpoint_stream, CatchpointError};
use algo_ledger::participation::{restore_participation, ParticipationStore, RestoreError};
use algo_ledger::store_trait::LedgerStore;
use algo_ledger::LedgerValidator;
use algo_ledger::TracedEval;
use algo_ledger::{
    make_genesis_block, parse_genesis_json, populate_store, seed_account_totals_from_genesis,
    AgreementKeyManagerBridge, AgreementLedgerBridge, BlockFetcher, CatchupService, FetchError,
    FetchVerdict, FetchedBlockCert, SqliteLedger,
};
use algo_network::local_tx_broadcast::{LocalTxBroadcaster, PoolIngestAdapter};
use algo_network::ws_network::NodeInfo;
use algo_network::{
    AgreementNetworkBridge, BlockService, BlockServiceError, CatchpointService,
    CatchpointServiceError, GossipNode, LedgerForBlockService, LedgerForCatchpointService,
    Phonebook, WebsocketNetwork, WebsocketNetworkConfig, RELAY_ROLE,
};
use algo_pool::{PoolConfig, TransactionPool};
use algo_rest_api::node::BuildVersion;
use algo_rest_api::server::{ApiServer, ApiServerConfig};
use algo_rest_client::GossipBlockSource;
use algo_types::consensus::CONSENSUS_V41;
use algo_types::{AccountData, Address, BlockHeader, Digest, Round, TxnType};
use algo_validate::signature::verify_transaction_signature_with_tracer;
use rand::RngExt;
use sha2::{Digest as _, Sha512_256};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::commands::dual_gossip_node;
use crate::commands::network_common::{
    genesis_id_for, networking_active, resolve_account_updates_stats_config,
    resolve_automatic_catchpoint_config, resolve_fallback_dns_resolver, resolve_gossip_fanout,
    resolve_retention_config,
};
use crate::commands::p2p_transport::{
    NetworkMode, P2pDnsBootstrap, P2pOptions, P2pTransport, P2pTransportConfig, ResolvedP2p,
};
use crate::config::RestConfig;
use crate::live_catchup::NormalSyncControl;
use crate::node_interface_impl::{AlgodNodeInterface, NodeInterfaceConfig};

/// Upper bound on how long Ctrl-C is willing to wait for the REST
/// server's graceful shutdown to drain. The `wait_for_round` handler
/// already honours the shutdown token and should return promptly; this
/// cap is defence-in-depth for a hypothetical future handler that
/// forgets to. Short enough that operators aren't tempted to SIGKILL
/// the process, long enough that normal in-flight requests finish.
const REST_SHUTDOWN_HARD_CAP: Duration = Duration::from_secs(5);

/// How long shutdown waits for an in-flight automatic catchpoint export
/// (issue #770) to finish before giving up (issue #794). Bounded rather
/// than unconditional: `export_catchpoint_file` writes atomically (temp
/// file + rename, issue #794), so an abandoned wait can only lose the
/// newest catchpoint being written -- it can never leave a half-written
/// file at a path a restart or a peer's catchpoint download would treat
/// as valid.
const CATCHPOINT_EXPORT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);

/// A no-op `EventsProcessingMonitor` for production use.
///
/// Unlike `StubEventsProcessingMonitor` which stores all events in a Vec
/// (leaking memory), this implementation does nothing.
struct NoOpMonitor;

impl EventsProcessingMonitor for NoOpMonitor {
    fn update_events_queue(&self, _queue_name: &str, _queue_length: usize) {}
}

/// A `RandomSource` backed by the OS/thread-local CSPRNG.
///
/// Replaces `StubRandomSource::constant(42)` for production use.
struct RealRandomSource;

impl RandomSource for RealRandomSource {
    fn uint64(&self) -> u64 {
        rand::rng().random()
    }
}

/// The one question [`ParticipationNodeInfo`] asks the participation-key
/// registry; a trait so the error path is testable.
pub(crate) trait LiveKeySource: Send + Sync {
    /// go `registry.HasLiveKeys(from, to)`.
    fn has_live_keys(&self, from: u64, to: u64) -> Result<bool, String>;
}

impl LiveKeySource for Mutex<ParticipationStore> {
    fn has_live_keys(&self, from: u64, to: u64) -> Result<bool, String> {
        let store = self
            .lock()
            .map_err(|_| "participation store lock poisoned".to_string())?;
        store
            .has_live_keys(Round(from), Round(to))
            .map_err(|e| e.to_string())
    }
}

/// The accounts with a participation key valid for a round, for the
/// transaction pool (go `AlgorandFullNode.VotingAccountsForRound`, i.e.
/// `AccountManager.Keys(round)`): a superset of the eligible proposers.
struct PartkeyVotingAccounts(Mutex<ParticipationStore>);

impl algo_pool::traits::VotingAccountSupplier for PartkeyVotingAccounts {
    fn voting_accounts_for_round(&self, round: Round) -> Result<Vec<algo_types::Address>, String> {
        let store = self
            .0
            .lock()
            .map_err(|_| "participation store lock poisoned".to_string())?;
        let records = store.get_all().map_err(|e| e.to_string())?;
        Ok(records
            .into_iter()
            .filter(|r| r.first_valid <= round && round <= r.last_valid)
            .map(|r| r.account)
            .collect())
    }
}

/// [`ParticipationNodeInfo`] before its first successful registry read.
const PARTICIPATION_UNDECIDED: u8 = 0;
const PARTICIPATION_NO: u8 = 1;
const PARTICIPATION_YES: u8 = 2;

/// [`NodeInfo`] backed by this node's participation-key registry: go's
/// `AlgorandFullNode.IsParticipating` (`node/node.go`), i.e.
/// `HasLiveKeys(latest+1, latest+1+10)`.
///
/// The WS and P2P transports consult it from their `wantTXGossip` refresh
/// (go `postMessagesOfInterestThread`): a participating non-relay node
/// subscribes to `TX` gossip, any other non-relay node unsubscribes. Without
/// a registered oracle every non-relay node counts as "not participating",
/// so a participation node told its relay it wanted no transactions, and a
/// transaction accepted by another node's REST endpoint never reached its
/// pool (issue #2150: a fixed 200-txn set took ~18 rounds instead of ~1).
///
/// `is_participating` is called from a tokio worker (WS) and from the sync
/// `on_network_advance` (P2P), which block-apply paths also reach, so it
/// must neither block nor take the ledger lock: it only reads a cached
/// tri-state (undecided / no / yes). [`Self::refresh`] updates the cache from
/// the registry, at install and from the refresher thread; when the answer
/// changes it calls `on_change`, which re-evaluates the transports' `wantTXGossip`
/// so a role change does not wait for the next `on_network_advance`.
///
/// Until the first successful read the oracle is *undecided*
/// ([`NodeInfo::participation_known`] is `false`) and the transports leave
/// `wantTXGossip` alone; a failed read afterwards keeps the previous answer.
///
/// Lock order: `refresh` callers read the ledger round first (taking and
/// releasing the ledger lock), then call `refresh`, which takes only the
/// registry's own lock. The two locks are never held together.
pub(crate) struct ParticipationNodeInfo {
    source: Arc<dyn LiveKeySource>,
    state: std::sync::atomic::AtomicU8,
    on_change: Box<dyn Fn() + Send + Sync>,
}

impl ParticipationNodeInfo {
    pub(crate) fn new(
        source: Arc<dyn LiveKeySource>,
        on_change: Box<dyn Fn() + Send + Sync>,
    ) -> Self {
        Self {
            source,
            state: std::sync::atomic::AtomicU8::new(PARTICIPATION_UNDECIDED),
            on_change,
        }
    }

    /// Re-read the registry for `latest_round`'s window and, if the cached
    /// answer changed, run `on_change`.
    pub(crate) fn refresh(&self, latest_round: u64) {
        use std::sync::atomic::Ordering;
        let from = latest_round + 1;
        match self.source.has_live_keys(from, from + 10) {
            Ok(live) => {
                let new = if live {
                    PARTICIPATION_YES
                } else {
                    PARTICIPATION_NO
                };
                if self.state.swap(new, Ordering::SeqCst) != new {
                    (self.on_change)();
                }
            }
            Err(e) => warn!(
                error = %e,
                "participation registry read failed; keeping the previous participation state"
            ),
        }
    }
}

impl NodeInfo for ParticipationNodeInfo {
    fn is_participating(&self) -> bool {
        self.state.load(std::sync::atomic::Ordering::SeqCst) == PARTICIPATION_YES
    }

    fn participation_known(&self) -> bool {
        self.state.load(std::sync::atomic::Ordering::SeqCst) != PARTICIPATION_UNDECIDED
    }
}

/// Build the participation oracle, register it on every gossip transport the
/// node runs and apply it immediately (a node with live keys at startup must
/// not sit in `WANT_TX_GOSSIP_UNK` until the first `on_network_advance`). The
/// first registry read is retried a few times; if it still fails the oracle
/// stays undecided and the transports keep their state.
pub(crate) fn install_participation_node_info(
    source: Arc<dyn LiveKeySource>,
    latest_round: u64,
    ws: &Arc<WebsocketNetwork>,
    p2p: Option<&Arc<P2pTransport>>,
) -> Arc<ParticipationNodeInfo> {
    // Weak: the transports own the oracle, which must not keep them alive.
    let ws_weak = Arc::downgrade(ws);
    let p2p_weak = p2p.map(Arc::downgrade);
    let on_change = Box::new(move || {
        if let Some(ws) = ws_weak.upgrade() {
            ws.request_want_tx_gossip_refresh();
        }
        if let Some(p2p) = p2p_weak.as_ref().and_then(std::sync::Weak::upgrade) {
            p2p.refresh_want_tx_gossip();
        }
    });
    let info = Arc::new(ParticipationNodeInfo::new(source, on_change));
    ws.set_node_info(info.clone());
    if let Some(p2p) = p2p {
        p2p.set_node_info(info.clone());
    }
    info.refresh(latest_round);
    for _ in 0..3 {
        if info.participation_known() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
        info.refresh(latest_round);
    }
    info
}

/// Owns the refresher thread: dropping it stops and joins the thread, so
/// every exit path of `run` (including `?` early returns) stops it.
pub(crate) struct ParticipationRefresher {
    stop: Arc<std::sync::atomic::AtomicBool>,
    wake: Arc<std::sync::Condvar>,
    gate: Arc<Mutex<()>>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl Drop for ParticipationRefresher {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        // Taking the gate orders this notify after the thread either saw
        // `stop` in its wait predicate or is parked in the wait.
        drop(self.gate.lock());
        self.wake.notify_all();
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

/// Keep `info` current as rounds advance. `round_source` yields the ledger's
/// latest round (`None`: unreadable, e.g. a poisoned ledger lock -- the last
/// good round is reused and the loop keeps running). The thread waits on
/// `round_advanced` with a predicate that re-reads the round, so an advance
/// that lands between the refresh and the wait is seen at once instead of
/// waiting out `poll`.
pub(crate) fn spawn_participation_refresher(
    info: Arc<ParticipationNodeInfo>,
    mut round_source: Box<dyn FnMut() -> Option<u64> + Send>,
    round_advanced: Arc<std::sync::Condvar>,
    poll: Duration,
) -> ParticipationRefresher {
    use std::sync::atomic::Ordering;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let wake = Arc::clone(&round_advanced);
    let gate = Arc::new(Mutex::new(()));
    let thread_gate = Arc::clone(&gate);
    let join = std::thread::Builder::new()
        .name("participation-node-info".to_string())
        .spawn(move || {
            let mut last_good = 0u64;
            let mut warned = false;
            while !thread_stop.load(Ordering::SeqCst) {
                let round = match round_source() {
                    Some(r) => {
                        last_good = r;
                        warned = false;
                        r
                    }
                    None => {
                        if !warned {
                            error!(
                                "participation refresher cannot read the ledger round; \
                                 reusing the last good round"
                            );
                            warned = true;
                        }
                        last_good
                    }
                };
                info.refresh(round);
                let guard = thread_gate.lock().expect("wait_gate mutex poisoned");
                let _ = round_advanced.wait_timeout_while(guard, poll, |_| {
                    !thread_stop.load(Ordering::SeqCst) && round_source().is_none_or(|r| r == round)
                });
            }
        })
        .expect("failed to spawn participation-node-info thread");
    ParticipationRefresher {
        stop,
        wake,
        gate,
        join: Some(join),
    }
}

/// A concrete [`NetworkAdvancer`] that wraps the gossip node.
///
/// When the agreement service makes progress (e.g. a certificate arrives or a
/// block is committed), it calls `on_network_advance()`. This adapter
/// delegates to the `GossipNode::on_network_advance()` method, which triggers
/// mesh maintenance (e.g. clique-resolution peer cycling).
///
/// Mirrors Go's `agreementLedger.n.OnNetworkAdvance()` in `node/impls.go`.
struct GossipNetworkAdvancer {
    node: Arc<dyn GossipNode>,
}

impl NetworkAdvancer for GossipNetworkAdvancer {
    fn on_network_advance(&self) {
        self.node.on_network_advance();
    }
}

/// Fetch a block+cert for `round` from a set of [`UnicastPeer`]s via
/// [`GossipBlockSource`], shared by every [`BlockFetcher`] adapter in this
/// module regardless of which transport supplied the peer list — the
/// `UniEnsBlockReq`/`TopicMsgResp` wire protocol
/// ([`algo_network::block_fetcher`]) and its response decoding are
/// transport-agnostic (issue #591: this is what let the P2P transport reuse
/// the exact same fetch protocol the WS-gossip transport already had,
/// rather than inventing a parallel one).
///
/// Mirrors Go's `universalFetcher.fetchBlock` used in `catchup/service.go`,
/// which is likewise transport-agnostic over its `FetcherClient`
/// implementations.
async fn fetch_block_via_unicast_peers(
    peers: Vec<Arc<dyn algo_network::gossip_node::UnicastPeer>>,
    round: Round,
    catchup_gossip_block_fetch_timeout: Duration,
) -> Result<FetchedBlockCert, FetchError> {
    if peers.is_empty() {
        return Err(FetchError::NoPeersAvailable);
    }
    // go: `CatchupGossipBlockFetchTimeoutSec` (`config.Local`, issue #1292)
    // bounds each gossip block-fetch request specifically, sourced here
    // from `node_config` via `ParticipateAgreementControl` rather than the
    // 4s hardcoded default `GossipBlockSourceConfig::default()` would use.
    let source = GossipBlockSource::with_config(
        peers,
        algo_rest_client::GossipBlockSourceConfig {
            request_timeout: catchup_gossip_block_fetch_timeout,
            ..Default::default()
        },
    );
    let (response, raw_block_data) =
        source
            .get_block_with_raw_data(round)
            .await
            .map_err(|e| match e {
                // The peers answered "requested block is not available" (go's
                // `blockNotAvailableErrMsg`; `GossipBlockSource` only reports
                // `NotFound` once enough peers said so): go's
                // `wsFetcherClient.requestBlock` returns `noBlockForRoundError`
                // for exactly this answer, which `fetchAndWrite` counts per peer
                // against `errNoBlockForRoundThreshold` (issue #2729). As a
                // generic network error it was never counted (issue #2343).
                algo_error::AlgoError::NotFound(_) => FetchError::NoBlockForRound { round },
                e => FetchError::NetworkError(format!(
                    "block fetch failed for round {}: {}",
                    round, e
                )),
            })?;
    Ok(fetched_block_cert(round, response, raw_block_data))
}

/// Build the catchup service's [`FetchedBlockCert`] from a decoded gossip
/// block response and the raw block bytes it was decoded from.
fn fetched_block_cert(
    round: Round,
    response: algo_types::BlockResponse,
    raw_block_data: Vec<u8>,
) -> FetchedBlockCert {
    // Extract raw payset blobs from the wire-format block bytes.
    // These are used for payset commitment verification, avoiding
    // re-encoding from typed structs which may lose unknown fields.
    let raw_payset_blobs = match algo_codec::extract_raw_payset_blobs_from_block(&raw_block_data) {
        Ok(blobs) => Some(blobs),
        Err(e) => {
            tracing::warn!(
                round = %round,
                error = %e,
                "could not extract raw payset blobs, falling back to typed re-encoding"
            );
            None
        }
    };

    // Try to parse the gossip response's certificate data
    // (rmpv::Value) into a typed Certificate for fork detection.
    // If parsing fails, gracefully degrade to cert: None — the
    // catchup service already has the agreement cert and can
    // still commit blocks; fork detection just won't fire.
    //
    // The rmpv::Value preserves Go's codec tags ("rnd", "per",
    // "prop", etc.) as map keys. We re-encode to bytes and then
    // use the agreement codec's `decode_bundle` which understands
    // those tags, rather than rmp_serde which expects Rust field
    // names.
    let cert = fetched_certificate(round, response.cert);
    FetchedBlockCert {
        block: response.block,
        cert,
        raw_payset_blobs,
    }
}

/// Where a catchup pass gets its connected unicast peers: go's
/// `net.GetPeers`, re-read on every `getNextPeer`
/// (`catchup/peerSelector.go:457-511`).
#[derive(Clone)]
enum UnicastPeerSource {
    Ws(Arc<WebsocketNetwork>),
    P2p(Arc<P2pTransport>),
}

impl UnicastPeerSource {
    /// go's `net.GetPeers(class)` for every class of `createPeerSelector`
    /// (`catchup/service.go:930-959`). On WS (`network/wsNetwork.go:531-575`)
    /// the connections split by direction (issue #2727) and the phonebook's relay and
    /// archival addresses are fetched over HTTP (issue #2723). The P2P leg
    /// reports its connections as outgoing, as before.
    async fn peers(&self) -> algo_rest_client::PassPeers {
        match self {
            Self::Ws(ws) => {
                let addrs = |option: algo_network::gossip_node::PeerOption| -> Vec<String> {
                    ws.get_peers(&[option])
                        .iter()
                        .map(|p| p.get_address().to_string())
                        .collect()
                };
                // Issue #2727: the peers that dialed this node can be asked
                // too (go `GetPeers(PeersConnectedIn)`).
                algo_rest_client::PassPeers {
                    outgoing: ws.get_unicast_peers().await,
                    incoming: ws.get_unicast_peers_in().await,
                    relays: addrs(algo_network::gossip_node::PeerOption::PeersPhonebookRelays),
                    archival: addrs(
                        algo_network::gossip_node::PeerOption::PeersPhonebookArchivalNodes,
                    ),
                }
            }
            // go `P2PNetwork.GetPeers` (`network/p2pNetwork.go:790-850`): the
            // stream peers, and the peerstore's relays, whose HTTP client
            // runs over libp2p `/http/1.1` (issue #2750). A node whose relay
            // gives it no gossip stream still fetches its blocks from it.
            Self::P2p(p2p) => algo_rest_client::PassPeers {
                outgoing: p2p.unicast_peers(),
                relays: p2p.phonebook_relay_peers(),
                archival: p2p.phonebook_archival_peers(),
                ..Default::default()
            },
        }
    }
}

/// The fetcher of one periodic catchup pass ([`BlockFetcher::pass_fetcher`]):
/// every `fetch_block` is one request to the peer the pass's selector picks,
/// so a peer whose answers fail (an undecodable block included) is dropped
/// from the pass after its class's tolerance, and the pass ends with
/// [`FetchError::NoPeersAvailable`], go's `errCatchupNoPeer`
/// (`catchup/service.go:337-340`, issue #2710). Before this every
/// `fetch_block` built a new `GossipBlockSource`, and so a new selector,
/// and one undecodable peer was asked about 170 times a second.
struct UnicastPassFetcher {
    source: UnicastPeerSource,
    rt_handle: tokio::runtime::Handle,
    pass: algo_rest_client::CatchupFetchPass,
}

impl UnicastPassFetcher {
    /// `http`: the genesis ID and go's `CatchupHTTPBlockFetchTimeoutSec`
    /// for the phonebook classes (issue #2723); `None` leaves them empty.
    fn new(
        source: UnicastPeerSource,
        rt_handle: tokio::runtime::Handle,
        catchup_gossip_block_fetch_timeout: Duration,
        http: Option<(String, Duration)>,
    ) -> Self {
        let pass = algo_rest_client::CatchupFetchPass::new(catchup_gossip_block_fetch_timeout);
        let pass = match http {
            Some((genesis_id, timeout)) => pass.with_http(genesis_id, timeout),
            None => pass,
        };
        Self {
            source,
            rt_handle,
            pass,
        }
    }
}

/// One answer of a [`algo_rest_client::CatchupFetchPass`] for the catchup
/// service.
#[allow(clippy::type_complexity)] // the two calls' own types
fn pass_answer(
    round: Round,
    (result, peer): (
        Result<(algo_types::BlockResponse, Vec<u8>), algo_rest_client::PassFetchError>,
        Option<String>,
    ),
) -> (Result<FetchedBlockCert, FetchError>, Option<String>) {
    use algo_rest_client::PassFetchError;
    let result = match result {
        Ok((response, raw)) => Ok(fetched_block_cert(round, response, raw)),
        Err(PassFetchError::NoPeer) => Err(FetchError::NoPeersAvailable),
        // go: `noBlockForRoundError` (`universalFetcher.go:179-182`)
        Err(PassFetchError::NoBlockForRound(_)) => Err(FetchError::NoBlockForRound { round }),
        Err(PassFetchError::Failed(e)) => Err(FetchError::NetworkError(format!(
            "block fetch failed for round {round}: {e}"
        ))),
    };
    (result, peer)
}

/// Rank the peer of the last request for `round` by what its answer was worth.
fn report_to_pass(pass: &algo_rest_client::CatchupFetchPass, round: Round, verdict: FetchVerdict) {
    use algo_rest_client::PassFetchOutcome;
    let outcome = match verdict {
        FetchVerdict::Valid => PassFetchOutcome::Valid,
        FetchVerdict::Invalid => PassFetchOutcome::Invalid,
        FetchVerdict::Failed => PassFetchOutcome::Failed,
        FetchVerdict::NoBlock => PassFetchOutcome::NoBlock,
    };
    pass.report(round, outcome);
}

impl BlockFetcher for UnicastPassFetcher {
    fn fetch_block(&self, round: Round) -> Result<FetchedBlockCert, FetchError> {
        self.fetch_block_attempt(round).0
    }

    /// One request, and the peer it went to: the catchup pass counts "no
    /// block" answers per peer (go `fetchAndWrite`, `catchup/service.go:
    /// 365-369`, issue #2729).
    fn fetch_block_attempt(
        &self,
        round: Round,
    ) -> (Result<FetchedBlockCert, FetchError>, Option<String>) {
        // SAFETY: see `GossipBlockFetcher::fetch_block` — same
        // background-thread / `block_on` constraint applies here.
        self.rt_handle.block_on(async {
            let peers = self.source.peers().await;
            let (result, peer) = self.pass.fetch_block_from_peer(peers, round).await;
            pass_answer(round, (result, peer))
        })
    }

    fn report_fetched(&self, round: Round, verdict: FetchVerdict) {
        report_to_pass(&self.pass, round, verdict);
    }
}

/// Turn a fetched response's certificate (`rmpv::Value`, go codec tags)
/// into a typed [`algo_agreement::Certificate`], or `None` when it does not
/// parse. Shared by the gossip fetchers above and the offline corpus replay
/// (`bench replay-corpus`, issue #2105), so both hand the catchup service a
/// certificate built the same way.
pub(crate) fn fetched_certificate(
    round: Round,
    cert: Option<rmpv::Value>,
) -> Option<algo_agreement::Certificate> {
    cert.and_then(|val| {
        let mut bytes = Vec::new();
        rmpv::encode::write_value(&mut bytes, &val).ok()?;
        match algo_agreement::codec::decode_bundle(&bytes) {
            Ok(bundle) => Some(algo_agreement::Certificate::from_bundle(&bundle)),
            Err(e) => {
                tracing::debug!(
                    round = %round,
                    error = %e,
                    "could not parse fetched certificate, fork detection unavailable for this block"
                );
                None
            }
        }
    })
}

/// A concrete [`BlockFetcher`] that fetches blocks from peers via the gossip
/// network's WebSocket unicast protocol.
///
/// The catchup service runs on a dedicated background thread and calls
/// `fetch_block` synchronously. This adapter bridges the async
/// `GossipBlockSource` to the sync trait by using `tokio::runtime::Handle::block_on`.
///
/// Mirrors Go's `universalFetcher` used in `catchup/service.go`.
struct GossipBlockFetcher {
    ws_network: Arc<WebsocketNetwork>,
    rt_handle: tokio::runtime::Handle,
    catchup_gossip_block_fetch_timeout: Duration,
    /// The genesis ID of go's block-service path `/v1/{genesisID}/block/..`
    /// (`rpcs.FormatBlockQuery`), for the phonebook relays (issue #2723).
    genesis_id: String,
    /// go's `CatchupHTTPBlockFetchTimeoutSec` (`universalFetcher.go:233`).
    catchup_http_block_fetch_timeout: Duration,
}

impl BlockFetcher for GossipBlockFetcher {
    fn fetch_block(&self, round: Round) -> Result<FetchedBlockCert, FetchError> {
        // SAFETY: This is called from the CatchupService's background std::thread,
        // NOT from a tokio worker thread. Calling block_on from within the tokio
        // runtime would panic.
        self.rt_handle.block_on(async {
            let peers = self.ws_network.get_unicast_peers().await;
            fetch_block_via_unicast_peers(peers, round, self.catchup_gossip_block_fetch_timeout)
                .await
        })
    }

    fn pass_fetcher(&self) -> Option<Arc<dyn BlockFetcher>> {
        Some(Arc::new(UnicastPassFetcher::new(
            UnicastPeerSource::Ws(Arc::clone(&self.ws_network)),
            self.rt_handle.clone(),
            self.catchup_gossip_block_fetch_timeout,
            Some((
                self.genesis_id.clone(),
                self.catchup_http_block_fetch_timeout,
            )),
        )))
    }

    /// go `WebsocketNetwork.RequestConnectOutgoing` (issue #2724).
    fn request_connect_outgoing(&self, replace: bool) {
        // SAFETY: see `fetch_block` — called from the catchup thread.
        self.rt_handle
            .block_on(self.ws_network.request_connect_outgoing(replace));
    }
}

/// A concrete [`BlockFetcher`] that fetches blocks from peers via the P2P
/// transport's `/algorand-ws/2.2.0` stream (issue #591) — the P2P-transport
/// counterpart of [`GossipBlockFetcher`], using
/// [`crate::commands::p2p_transport::P2pTransport::unicast_peers`] instead
/// of `WebsocketNetwork::get_unicast_peers()`.
///
/// This is what `P2pOnly` mode was entirely missing before this issue: with
/// no WS-gossip listener and no WS-gossip peers by design, a single missed
/// live-agreement round previously had no recovery path at all — every
/// catch-up attempt failed with `FetchError::NoPeersAvailable` forever.
struct P2pBlockFetcher {
    p2p_transport: Arc<P2pTransport>,
    rt_handle: tokio::runtime::Handle,
    catchup_gossip_block_fetch_timeout: Duration,
    /// The phonebook classes' HTTP fetch: the genesis ID and go's
    /// `CatchupHTTPBlockFetchTimeoutSec` (issue #2750).
    genesis_id: String,
    catchup_http_block_fetch_timeout: Duration,
}

impl BlockFetcher for P2pBlockFetcher {
    fn fetch_block(&self, round: Round) -> Result<FetchedBlockCert, FetchError> {
        // SAFETY: see `GossipBlockFetcher::fetch_block` — same
        // background-thread / `block_on` constraint applies here.
        self.rt_handle.block_on(async {
            let peers = self.p2p_transport.unicast_peers();
            fetch_block_via_unicast_peers(peers, round, self.catchup_gossip_block_fetch_timeout)
                .await
        })
    }

    fn pass_fetcher(&self) -> Option<Arc<dyn BlockFetcher>> {
        let http: Arc<dyn algo_rest_client::http_over_stream::HttpPeerTransport> =
            Arc::new(crate::commands::p2p_transport::P2pHttpPeerTransport::new(
                Arc::clone(&self.p2p_transport),
            ));
        Some(Arc::new(UnicastPassFetcher {
            source: UnicastPeerSource::P2p(Arc::clone(&self.p2p_transport)),
            rt_handle: self.rt_handle.clone(),
            pass: algo_rest_client::CatchupFetchPass::new(self.catchup_gossip_block_fetch_timeout)
                .with_stream_http(
                    http,
                    self.genesis_id.clone(),
                    self.catchup_http_block_fetch_timeout,
                ),
        }))
    }

    /// go `P2PNetwork.RequestConnectOutgoing` (issue #2724).
    fn request_connect_outgoing(&self, replace: bool) {
        // SAFETY: see `GossipBlockFetcher::fetch_block`.
        self.rt_handle
            .block_on(self.p2p_transport.request_connect_outgoing(replace));
    }
}

/// Tries `primary`, falling back to `secondary` only if `primary` fails.
/// Used to wire `Hybrid` mode's [`CatchupService`] (issue #591's acceptance
/// criteria: "ideally Hybrid, falling back to WS-gossip only when P2P fetch
/// fails") — the P2P transport is preferred since it is the transport
/// `Hybrid` mode's agreement traffic actually flows over, but WS-gossip
/// stays available as a safety net exactly as it already was pre-#591.
struct FallbackBlockFetcher {
    primary: Arc<dyn BlockFetcher>,
    secondary: Arc<dyn BlockFetcher>,
}

impl BlockFetcher for FallbackBlockFetcher {
    fn fetch_block(&self, round: Round) -> Result<FetchedBlockCert, FetchError> {
        self.fetch_block_attempt(round).0
    }

    /// The peer named is the one whose answer is returned (issue #2729).
    fn fetch_block_attempt(
        &self,
        round: Round,
    ) -> (Result<FetchedBlockCert, FetchError>, Option<String>) {
        match self.primary.fetch_block_attempt(round) {
            (Ok(fetched), peer) => (Ok(fetched), peer),
            (Err(primary_err), _) => {
                debug!(
                    round = %round,
                    error = %primary_err,
                    "P2P block fetch failed, falling back to WS-gossip"
                );
                // This answer goes no further, so it is ranked here.
                self.primary.report_fetched(
                    round,
                    match primary_err {
                        FetchError::NoBlockForRound { .. } => FetchVerdict::NoBlock,
                        _ => FetchVerdict::Failed,
                    },
                );
                self.secondary.fetch_block_attempt(round)
            }
        }
    }

    /// The leg whose answer was returned is the only one with a peer left to
    /// rank for the round.
    fn report_fetched(&self, round: Round, verdict: FetchVerdict) {
        self.primary.report_fetched(round, verdict);
        self.secondary.report_fetched(round, verdict);
    }

    /// Each transport's pass fetcher, so both keep their peer ranking for the
    /// whole pass (issue #2710).
    fn pass_fetcher(&self) -> Option<Arc<dyn BlockFetcher>> {
        let pass = |f: &Arc<dyn BlockFetcher>| f.pass_fetcher().unwrap_or_else(|| Arc::clone(f));
        Some(Arc::new(FallbackBlockFetcher {
            primary: pass(&self.primary),
            secondary: pass(&self.secondary),
        }))
    }

    /// go `HybridP2PNetwork.RequestConnectOutgoing`
    /// (`network/hybridNetwork.go:192-197`): both legs at once, returning
    /// when both are done (issue #2724).
    fn request_connect_outgoing(&self, replace: bool) {
        std::thread::scope(|scope| {
            scope.spawn(|| self.primary.request_connect_outgoing(replace));
            self.secondary.request_connect_outgoing(replace);
        });
    }
}

// ---------------------------------------------------------------------------
// Live catchpoint-catchup: pause/resume the agreement Service (issue #940)
// ---------------------------------------------------------------------------

/// The agreement `Service` + `CatchupService` pair currently running, if any.
///
/// These are the *only* two writers to the participate ledger (the
/// agreement service via `ensure_block`/`ensure_digest`, the catchup
/// service via the certificates `ensure_digest` hands it) — see
/// [`ParticipateAgreementControl`]'s doc comment for why stopping exactly
/// this pair (and no other service) is what makes a live catchpoint catchup
/// safe against the ledger.
struct RunningAgreementCycle {
    handle: algo_agreement::service::ServiceHandle,
    catchup_service: CatchupService,
    /// `true` once `catchup_service`'s first sync has returned.
    initial_sync_rx: tokio::sync::watch::Receiver<bool>,
}

/// A [`crate::live_catchup::NormalSyncControl`] that pauses/resumes the live
/// agreement `Service` + `CatchupService` pair for `algod-rust participate`
/// (issue #940, follow-up to issue #937's `node start --follow` wiring).
///
/// # Why the agreement `Service` can't be paused in place
///
/// go-algorand's `SetCatchpointCatchupMode(true)` stops seven independent
/// node services before recreating the node context, then
/// `SetCatchpointCatchupMode(false)` restarts all of them
/// (`../go-algorand/node/node.go:1275-1317`): `net.ClearHandlers()`/
/// `ClearValidatorHandlers()`, `heartbeatService.Stop()`,
/// `stateProofWorker.Stop()`, `txHandler.Stop()`, `agreementService.Shutdown()`,
/// `catchupService.Stop()`, `txPoolSyncerService.Stop()`, `blockService.Stop()`,
/// `ledgerService.Stop()`.
///
/// algod-rust's `algo_agreement::service::Service` has no equivalent
/// in-place pause: `Service::start(self)` consumes `self` and
/// `ServiceHandle::shutdown(self)` consumes `self` too — there is
/// deliberately no "stop, then restart the exact same instance" API,
/// because the two loop threads it spawns own their bridge values
/// (network/ledger/key-manager/etc.) outright once started
/// (`service.rs`'s `Parameters { network, ledger, .. } = self.params;`
/// destructure). The only safe pattern is "shut this instance down
/// completely, then construct and start a brand new one from freshly-built
/// bridges" — [`Self::build_cycle`] does exactly that, and
/// `crates/core/algo-agreement/src/service.rs`'s
/// `service_survives_repeated_reconstruct_start_shutdown_cycles` test pins
/// that this construct/start/shutdown/reconstruct cycle is safe to repeat.
///
/// # Why only these two services are stopped (not go's other five)
///
/// Of go's seven, only `agreementService` and `catchupService` ever write
/// to the ledger in algod-rust's architecture — both through an
/// `AgreementLedgerBridge::ensure_block`/`ensure_digest` call. `txHandler`
/// (routes inbound transactions into the pool), `blockService`/
/// `ledgerService` (serve reads to peers), `txPoolSyncerService` (pool-only
/// sync), and `heartbeatService`/`stateProofWorker` (submit transactions
/// through the pool like any other local sender, never write the ledger
/// directly) are all downstream of the ledger, not writers to it. The
/// acceptance criterion this exists to satisfy — "must not race the live
/// agreement service's own block writes against the catchpoint-catchup
/// task's writes to the same ledger" — is fully satisfied by quiescing
/// exactly the two ledger writers; leaving the other five running (they
/// keep serving reads / relaying transactions through the pause) is a
/// deliberate, narrower deviation from go's exact service list, not an
/// oversight.
///
/// # What's captured once vs. rebuilt every cycle
///
/// Fields below fall into two groups:
/// - Stable for the node's whole lifetime, shared with services that are
///   *not* restarted here (the pool-block-follower, heartbeat, and
///   state-proof-worker threads spawned once in [`run`]): `ledger`,
///   `pool`, `round_advanced` (the condvar those threads block on via
///   `wait_for_round`/`round_notify` — see
///   `algo_ledger::AgreementLedgerBridge::new_with_catchup_and_condvar`'s
///   doc comment for why reusing the *same* `Arc<Condvar>` across rebuilds
///   is required, not optional).
/// - Rebuilt fresh every [`Self::resume`] call, mirroring what [`run`]
///   built exactly once before this issue: the `AgreementNetworkBridge`
///   (handler registration is last-write-wins per
///   `algo_network::handler::Multiplexer::register_handlers`, so a fresh
///   bridge's `start()` naturally supersedes the paused one's — no
///   explicit `clear_handlers` needed), a fresh `ParticipationStore`
///   handle + freshly-loaded signing secrets (participation keys can
///   change on disk while paused), a fresh `BlockValidatorBridge` (its
///   `prev_timestamp` is re-derived from whatever round the ledger is at
///   *after* the catchup, not the round it was at before), a fresh
///   `AsyncCryptoVerifier` (its worker threads are joined cleanly by its
///   `Drop` impl when the old one is dropped), and a fresh
///   `AgreementLedgerBridge`/`cert_rx`/`CatchupService` triple (the
///   certificate channel is 1:1 with one `AgreementLedgerBridge`
///   instance, so the pair must be rebuilt together).
struct ParticipateAgreementControl {
    ledger: Arc<Mutex<SqliteLedger>>,
    /// Given to every catchup service and read by the node's status.
    sync_timer: algo_ledger::SyncTimer,
    ledger_path: PathBuf,
    /// Resolved tracker/block/crash-DB paths and the loaded `config.json`
    /// storage settings, kept so [`Self::reload_ledger`] (issue #1616) can
    /// reopen `ledger` identically to how `run` opened it at startup.
    resolved_paths: ResolvedResourcePaths,
    node_config: algo_config::Local,
    /// Resolved crash-recovery DB path (issue #953) — see
    /// [`resolve_resource_paths`]. Computed once at startup from
    /// `ledger_path` and the loaded `config.json`'s `HotDataDir`/
    /// `CrashDBDir`, rather than re-derived from `ledger_path` on every
    /// `open_crash_db` call.
    crash_db_path: PathBuf,
    p2p_active_gossip_node: Arc<dyn GossipNode>,
    gossip_node: Arc<WebsocketNetwork>,
    rt_handle: tokio::runtime::Handle,
    agreement_network_config: algo_network::AgreementNetworkConfig,
    partkey_path: PathBuf,
    resolved_genesis_id: String,
    genesis_hash: [u8; 32],
    pool: Arc<TransactionPool>,
    /// The pool's verified-transaction cache, shared with the proposal
    /// validator so a proposal's already verified groups are not verified
    /// again (issue #2344).
    verified_txn_cache: Arc<algo_validate::VerifiedTransactionCache>,
    round_advanced: Arc<std::sync::Condvar>,
    participation_metrics: Arc<algo_agreement::ParticipationMetrics>,
    /// Per-message-type agreement handled/dropped counters (issue #1134).
    /// Held here (rather than solely inside `AgreementNetworkBridge`) so
    /// counts survive across `build_cycle` rebuilding the bridge.
    agreement_message_counters: Arc<algo_network::AgreementMessageCounters>,
    /// Block-apply stall tracker (issue #1677), shared by every ledger
    /// bridge rebuilt by `build_cycle` and the REST adapter.
    apply_stall_tracker: Arc<algo_ledger::ApplyStallTracker>,
    /// Every service gets this one, so that the cadaver goes on after a pause.
    agreement_tracer: algo_agreement::Tracer,
    network_mode: NetworkMode,
    p2p_transport: Option<Arc<P2pTransport>>,
    catchup_parallel_blocks: u64,
    /// go's `node.txPoolSyncerService`, stopped by `pause` and restarted by
    /// `resume` as `SetCatchpointCatchupMode` does (`node/node.go:1271-1320`,
    /// issue #2735).
    tx_syncer: Option<Arc<algo_network::TxSyncer>>,
    /// go: `CatchupGossipBlockFetchTimeoutSec` (`config.Local`, issue
    /// #1292) — bounds each catchup gossip/P2P block-fetch request
    /// specifically (via [`UnicastPeer::request_with_timeout`]), mirroring
    /// `catchup/universalFetcher.go`'s per-fetch `context.WithTimeout`.
    catchup_gossip_block_fetch_timeout: Duration,
    running: tokio::sync::Mutex<Option<RunningAgreementCycle>>,
    /// Issue #1683: true only while `reload_ledger()` is executing (scoped by
    /// a [`ReloadInFlight`] guard, so it can never stay set). A `resume()`
    /// that runs concurrently must leave the pool to `reload_ledger`, which
    /// unpauses it itself once the handle swap and WAL checkpoint are done.
    reload_in_flight: std::sync::atomic::AtomicBool,
}

impl ParticipateAgreementControl {
    /// Build and start a fresh agreement `Service` + `CatchupService` pair,
    /// exactly mirroring what [`run`] used to build inline exactly once
    /// (see the removed "4. Build agreement bridges" / "5. Build and start
    /// the catchup service" / "6. Build and start the agreement Service"
    /// steps this replaces). Synchronous and potentially blocking (SQLite
    /// opens, `Mutex::lock`s, and the two `Service::start`/
    /// `CatchupService::start_with_parallelism` calls, which themselves
    /// only spawn `std::thread`s and return promptly) — always called from
    /// inside `spawn_blocking` by [`Self::resume`].
    fn build_cycle(&self) -> anyhow::Result<RunningAgreementCycle> {
        let agreement_network = AgreementNetworkBridge::new(
            self.p2p_active_gossip_node.clone(),
            self.rt_handle.clone(),
            self.agreement_network_config.clone(),
        )
        // Issue #1134: share this control's counters across rebuilds so
        // handled/dropped-by-type counts don't reset every time
        // `build_cycle` reconstructs the bridge.
        .with_message_counters(self.agreement_message_counters.clone());

        let network_advancer: Arc<dyn NetworkAdvancer> = Arc::new(GossipNetworkAdvancer {
            node: self.p2p_active_gossip_node.clone(),
        });

        // Reuse the SAME `round_advanced` condvar across every rebuild — the
        // pool-block-follower/heartbeat/state-proof-worker threads (spawned
        // once and never restarted) are blocked waiting on this exact
        // `Arc<Condvar>` instance for the node's whole lifetime.
        let (agreement_ledger, cert_rx) = AgreementLedgerBridge::new_with_catchup_and_condvar(
            self.ledger.clone(),
            network_advancer.clone(),
            self.round_advanced.clone(),
        );
        let agreement_ledger =
            agreement_ledger.with_apply_stall_tracker(self.apply_stall_tracker.clone());

        let latest = {
            let l = self.ledger.lock().expect("ledger lock poisoned");
            l.current_round().0
        };
        let vote_round = Round(latest + 1);

        let part_store = ParticipationStore::open(&self.partkey_path).map_err(|e| {
            anyhow::anyhow!(
                "failed to (re)open participation key store at {}: {}",
                self.partkey_path.display(),
                e
            )
        })?;
        match part_store.get_for_voting_round(vote_round) {
            Ok(keys) if keys.is_empty() => warn!(
                vote_round = vote_round.0,
                "no participation key is valid for the next round; this node will not vote"
            ),
            Ok(keys) => info!(
                keys = keys.len(),
                vote_round = vote_round.0,
                "participation keys valid for the next round"
            ),
            Err(e) => warn!(error = %e, "failed to enumerate participation keys"),
        }
        // Issue #1238: give the key manager an on-chain lookup (go's
        // `node.ledger.LookupAgreement`) so `voting_keys` can detect and log
        // participation-key/on-chain-account mismatches, matching go's
        // `AlgorandFullNode.VotingKeys`. A fresh, lightweight bridge is
        // enough here -- this is a read-only lookup, no catchup/condvar
        // wiring needed.
        let key_manager_ledger: Arc<dyn LedgerReader + Send + Sync> =
            Arc::new(AgreementLedgerBridge::new(self.ledger.clone()));
        let key_manager = AgreementKeyManagerBridge::with_ledger(part_store, key_manager_ledger);
        let block_factory = BlockFactoryBridge::new(self.pool.clone());

        let prev_timestamp: Option<i64> = {
            let l = self.ledger.lock().expect("ledger lock poisoned");
            let current = l.current_round().0;
            if current > 0 {
                l.get_block_header_data(current)
                    .ok()
                    .flatten()
                    .and_then(|bytes| BlockHeader::decode_from_bytes(&bytes).ok())
                    .map(|hdr| hdr.timestamp)
            } else {
                None
            }
        };
        // Stateless validation plus go's `validateForPayouts` (issue #1798)
        // and `checkDup` (issue #2127) against the committed ledger: a peer
        // proposal's FeesCollected / Proposer / ProposerPayout, replayed or
        // repeated txids and live-lease conflicts are judged before this
        // node votes (go `Ledger.Validate`).
        let block_validator: Arc<LedgerValidator<BlockValidatorBridge>> =
            Arc::new(algo_ledger::agreement_block_validator_with_cache(
                self.resolved_genesis_id.clone(),
                self.genesis_hash,
                prev_timestamp,
                self.ledger.clone(),
                self.verified_txn_cache.clone(),
            ));

        let random_source = RealRandomSource;
        let monitor = NoOpMonitor;

        let crypto_ledger = Arc::new(AgreementLedgerBridge::new(self.ledger.clone()));
        let crypto =
            AsyncCryptoVerifier::new_with_validator(crypto_ledger, Arc::clone(&block_validator));

        let catchup_bridge = Arc::new(
            AgreementLedgerBridge::new_with_advancer_and_condvar(
                self.ledger.clone(),
                network_advancer,
                agreement_ledger.round_advanced_condvar(),
            )
            .with_apply_stall_tracker(self.apply_stall_tracker.clone()),
        );

        // go: `CatchupHTTPBlockFetchTimeoutSec` is an `int` of seconds; a
        // negative override is clamped like the gossip one.
        let catchup_http_block_fetch_timeout = Duration::from_secs(
            self.node_config.catchup_http_block_fetch_timeout_sec.max(0) as u64,
        );
        let ws_block_fetcher: Arc<dyn BlockFetcher> = Arc::new(GossipBlockFetcher {
            ws_network: self.gossip_node.clone(),
            rt_handle: self.rt_handle.clone(),
            catchup_gossip_block_fetch_timeout: self.catchup_gossip_block_fetch_timeout,
            genesis_id: self.resolved_genesis_id.clone(),
            // go: `CatchupHTTPBlockFetchTimeoutSec` is an `int` of seconds;
            // a negative override is clamped like the gossip one.
            catchup_http_block_fetch_timeout: Duration::from_secs(
                self.node_config.catchup_http_block_fetch_timeout_sec.max(0) as u64,
            ),
        });
        let block_fetcher: Arc<dyn BlockFetcher> = match (&self.network_mode, &self.p2p_transport) {
            (NetworkMode::P2pOnly, Some(p2p)) => Arc::new(P2pBlockFetcher {
                p2p_transport: Arc::clone(p2p),
                rt_handle: self.rt_handle.clone(),
                catchup_gossip_block_fetch_timeout: self.catchup_gossip_block_fetch_timeout,
                genesis_id: self.resolved_genesis_id.clone(),
                catchup_http_block_fetch_timeout,
            }),
            (NetworkMode::Hybrid, Some(p2p)) => Arc::new(FallbackBlockFetcher {
                primary: Arc::new(P2pBlockFetcher {
                    p2p_transport: Arc::clone(p2p),
                    rt_handle: self.rt_handle.clone(),
                    catchup_gossip_block_fetch_timeout: self.catchup_gossip_block_fetch_timeout,
                    genesis_id: self.resolved_genesis_id.clone(),
                    catchup_http_block_fetch_timeout,
                }),
                secondary: ws_block_fetcher,
            }),
            _ => ws_block_fetcher,
        };
        let catchup_ledger: Arc<dyn algo_ledger::CatchupLedger> = catchup_bridge;
        // go's `catchupService.InitialSyncDone`, made anew by every
        // `catchupService.Start` (issues #2732, #2735).
        let (initial_sync_done, initial_sync_rx) = tokio::sync::watch::channel(false);
        let catchup_service = CatchupService::start_with_initial_sync_hook(
            cert_rx,
            catchup_ledger,
            block_fetcher,
            algo_ledger::CatchupConfig {
                parallel_blocks: self.catchup_parallel_blocks,
                // go's `CatchupFailurePeerRefreshRate`
                // (`catchup/service.go:720`, issue #2724).
                failure_peer_refresh_rate: self.node_config.catchup_failure_peer_refresh_rate,
                // go's `DisableNetworking` gates (`catchup/service.go:657,
                // 685,708`, issue #2725).
                disable_networking: self.node_config.disable_networking,
                // go's `s.followLatest = s.cfg.EnableFollowMode`
                // (`catchup/service.go:148`, issue #2729).
                follow_latest: self.node_config.enable_follow_mode,
            },
            // go `node.txPoolSyncerService.Start(node.catchupService.InitialSyncDone)`
            // (`node/node.go:425`, issue #2732).
            Box::new(move || {
                initial_sync_done.send_replace(true);
            }),
            self.sync_timer.clone(),
        );
        info!("catchup service (re)started");

        let crash_db = open_crash_db(&self.crash_db_path)?;
        let params = Parameters {
            network: agreement_network,
            ledger: agreement_ledger,
            key_manager,
            block_factory,
            block_validator,
            random_source,
            monitor,
            crypto,
            clock: SystemClock::new(),
            crash_db: Some(crash_db),
            // the key manager supplies the secrets of each round
            signing_keys: HashMap::new(),
        };
        let service = Service::new(params)
            .with_metrics(self.participation_metrics.clone())
            .with_tracer(self.agreement_tracer.clone());
        let handle = service.start();
        info!(
            genesis_id = %self.resolved_genesis_id,
            latest_round = latest,
            "consensus participation (re)started"
        );

        Ok(RunningAgreementCycle {
            handle,
            catchup_service,
            initial_sync_rx,
        })
    }
}

#[async_trait::async_trait]
impl crate::live_catchup::NormalSyncControl for ParticipateAgreementControl {
    async fn pause(&self) {
        // Issue #1683: the pool's pending block evaluator keeps a ledger read
        // snapshot (an open SQLite read transaction) alive; across the
        // multi-minute catchpoint import that pins the tracker WAL and no
        // checkpoint can run. Pause the pool's evaluator FIRST -- a flag, not
        // a one-off drop, so a block the pool follower processes late (or the
        // wake-up `reload_ledger` sends) cannot rebuild it and re-pin the WAL
        // -- and also when no cycle was running: the evaluator outlives the
        // agreement cycle. `pause_evaluator` takes the pool's blocking
        // mutex (the follower holds it across a ledger read), so it runs on
        // the blocking pool, not on this async task.
        let pool = self.pool.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || pool.pause_evaluator()).await {
            warn!(error = %e, "pause: pool evaluator pause task panicked");
        }
        let mut guard = self.running.lock().await;
        if let Some(cycle) = guard.take() {
            // `ServiceHandle::shutdown`/`CatchupService::stop` join real OS
            // threads — run them on a blocking-pool thread so this doesn't
            // stall the tokio runtime the REST server and `LiveCatchupManager`
            // share.
            let joined = tokio::task::spawn_blocking(move || {
                let RunningAgreementCycle {
                    handle,
                    mut catchup_service,
                    initial_sync_rx: _,
                } = cycle;
                // Mirrors `run`'s original shutdown order: agreement service
                // before catchup service, so no new certificates are handed
                // to catchup after it stops.
                handle.shutdown();
                catchup_service.stop();
            })
            .await;
            if let Err(e) = joined {
                warn!(error = %e, "agreement pause: shutdown task panicked");
            }
            info!("consensus participation paused for live catchpoint catchup");
        }
        // go `SetCatchpointCatchupMode(true)`: `txPoolSyncerService.Stop()`
        // after `catchupService.Stop()` (`node/node.go:1298-1299`, issue
        // #2735).
        if let Some(tx_syncer) = &self.tx_syncer {
            tx_syncer.stop().await;
        }
    }

    async fn resume(&self) {
        // Issue #1683 safety net, deliberately BEFORE the already-running
        // early return: whatever path got us here (an aborted catchup, a
        // failed reload, a repeated resume) the pool must never stay paused,
        // or every admission would fail with `NodeCatchingUp` forever.
        //
        // Unpause and re-prime against the current handle -- unless a
        // reload is executing right now, in which case `reload_ledger`
        // unpauses the pool itself once the swap and checkpoint are done.
        if !self
            .reload_in_flight
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            self.unpause_pool(true, true).await;
        }
        let mut guard = self.running.lock().await;
        if guard.is_some() {
            return;
        }
        // `build_cycle` does blocking SQLite/mutex work; run it off the
        // tokio runtime like `pause`'s shutdown does.
        let this = self.clone_for_rebuild();
        let built = tokio::task::spawn_blocking(move || this.build_cycle()).await;
        match built {
            Ok(Ok(cycle)) => {
                let mut initial_sync_rx = cycle.initial_sync_rx.clone();
                *guard = Some(cycle);
                // go `txPoolSyncerService.Start(catchupService.InitialSyncDone)`
                // (`node/node.go:425`, `:1318`; issues #2732, #2735).
                if let Some(tx_syncer) = &self.tx_syncer {
                    tx_syncer.start_after(async move {
                        let _ = initial_sync_rx.wait_for(|done| *done).await;
                    });
                }
            }
            Ok(Err(e)) => {
                warn!(error = %e, "failed to resume consensus participation after live catchpoint catchup");
            }
            Err(e) => {
                warn!(error = %e, "agreement resume: build task panicked");
            }
        }
    }

    /// Reopen `self.ledger` in place after a live catchpoint catchup
    /// completes (issue #1616). See `NormalSyncControl::reload_ledger`'s
    /// doc comment for why a reopen -- not a partial in-place field patch
    /// -- is required: the catchup wrote through a separate connection, so
    /// every cache this `SqliteLedger` instance holds (current round,
    /// rewards state, account/trie/lease caches) is stale until it's
    /// rebuilt the same way `open_and_configure_participate_ledger` builds
    /// it at node startup.
    ///
    /// Called only while `pause()` already holds no running agreement
    /// cycle (`LiveCatchupManager::drive` always calls `reload_ledger`
    /// before `resume`, and `start_catchup` always calls `pause` before
    /// starting the run), so nothing else is reading through `self.ledger`
    /// concurrently with the swap below other than the pool-block-follower
    /// thread, which only ever calls the read-only `CommittedBlockSource`
    /// methods and tolerates a momentarily-locked ledger the same way it
    /// already tolerates lock contention from a normal `commit_block`.
    async fn reload_ledger(&self) {
        let _in_flight = ReloadInFlight::enter(&self.reload_in_flight);
        let ledger_path = self.ledger_path.clone();
        let resolved_paths = self.resolved_paths.clone();
        let node_config = self.node_config.clone();
        let reopened = tokio::task::spawn_blocking(move || {
            open_and_configure_participate_ledger(&ledger_path, &resolved_paths, &node_config)
        })
        .await;
        // Only a successful reopen makes the ledger handle current; a pool
        // evaluator must never be built against a stale one.
        let mut reloaded = false;
        match reopened {
            Ok(Ok(fresh)) => {
                let round = fresh.current_round().0;
                match self.ledger.lock() {
                    Ok(mut guard) => {
                        *guard = fresh;
                        reloaded = true;
                        info!(
                            round,
                            "reloaded ledger from disk after live catchpoint catchup"
                        );
                        // Wake the pool-block-follower (and anything else
                        // waiting on this condvar) immediately rather than
                        // leaving it to discover the new round on its next
                        // poll-interval timeout. The pool is still paused
                        // (issue #1683), so the wake-up cannot rebuild its
                        // evaluator and re-pin the WAL before the checkpoint
                        // below has run.
                        self.round_advanced.notify_all();
                    }
                    Err(e) => {
                        warn!(
                            error = %e,
                            "ledger reload: lock poisoned, could not install reopened ledger"
                        );
                    }
                }
            }
            Ok(Err(e)) => {
                warn!(error = %e, "failed to reload ledger after live catchpoint catchup");
            }
            Err(e) => {
                warn!(error = %e, "ledger reload: reopen task panicked");
            }
        }

        // Issue #1654: now that the pre-catchup ledger handle (whose old read
        // snapshot pinned a multi-GB WAL) has been replaced, fold the WAL back
        // into the database files over a private connection, *here* -- while
        // participation is still paused and without holding the ledger lock --
        // instead of inside the first block commit after the catchup, which
        // held the ledger lock (and so blocked REST, agreement and everything
        // else) for 2.5-3.5 minutes (thread dump: soak 36943905593).
        let tracker_path = self.resolved_paths.tracker_path.clone();
        let block_path = self.resolved_paths.block_path.clone();
        let _ = tokio::task::spawn_blocking(move || {
            algo_ledger::sync::SyncOrchestrator::checkpoint_wal_file(&tracker_path, "tracker");
            algo_ledger::sync::SyncOrchestrator::checkpoint_wal_file(&block_path, "block");
        })
        .await;

        // Issue #1683: leave the pool's paused state only now, after the
        // checkpoint. After a successful reload, rebuild the evaluator
        // against the fresh handle right away so admission works again
        // without waiting for the next block. After a failed reload the old
        // handle may already be cut over (stale), so just unpause: the first
        // block or admission rebuilds against whichever handle is current by
        // then, instead of priming on the stale one here.
        if !reloaded {
            warn!("ledger reload failed; leaving the pool unpaused but unprimed");
        }
        self.unpause_pool(false, reloaded).await;
    }
}

/// RAII marker for "`reload_ledger` is executing" (see
/// `ParticipateAgreementControl::reload_in_flight`): set on entry, cleared on
/// drop, including on panic or early return.
struct ReloadInFlight<'a>(&'a std::sync::atomic::AtomicBool);

impl<'a> ReloadInFlight<'a> {
    fn enter(flag: &'a std::sync::atomic::AtomicBool) -> Self {
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        Self(flag)
    }
}

impl Drop for ReloadInFlight<'_> {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

impl ParticipateAgreementControl {
    /// Leave the pool's catchup-paused state (issue #1683), optionally
    /// rebuilding its evaluator against the current ledger handle. With
    /// `only_if_paused` it is a no-op for a pool that is not paused. Runs on
    /// the blocking pool: the pool follower can hold the pool mutex across a
    /// ledger read.
    async fn unpause_pool(&self, only_if_paused: bool, prime: bool) {
        let pool = self.pool.clone();
        let done = tokio::task::spawn_blocking(move || {
            if !only_if_paused || pool.is_evaluator_paused() {
                pool.resume_evaluator(prime);
            }
        })
        .await;
        if let Err(e) = done {
            warn!(error = %e, "pool resume task panicked");
        }
    }

    /// A cheap `Arc`-cloning "clone" of the fields `build_cycle` needs, so
    /// `resume` can move a self-contained value into `spawn_blocking`
    /// without requiring `ParticipateAgreementControl` itself (which holds
    /// the non-`Clone` `running` mutex) to be `Clone`.
    fn clone_for_rebuild(&self) -> Self {
        Self {
            ledger: self.ledger.clone(),
            sync_timer: self.sync_timer.clone(),
            ledger_path: self.ledger_path.clone(),
            resolved_paths: self.resolved_paths.clone(),
            node_config: self.node_config.clone(),
            crash_db_path: self.crash_db_path.clone(),
            p2p_active_gossip_node: self.p2p_active_gossip_node.clone(),
            gossip_node: self.gossip_node.clone(),
            rt_handle: self.rt_handle.clone(),
            agreement_network_config: self.agreement_network_config.clone(),
            partkey_path: self.partkey_path.clone(),
            resolved_genesis_id: self.resolved_genesis_id.clone(),
            genesis_hash: self.genesis_hash,
            pool: self.pool.clone(),
            verified_txn_cache: self.verified_txn_cache.clone(),
            round_advanced: self.round_advanced.clone(),
            participation_metrics: self.participation_metrics.clone(),
            agreement_message_counters: self.agreement_message_counters.clone(),
            apply_stall_tracker: self.apply_stall_tracker.clone(),
            agreement_tracer: self.agreement_tracer.clone(),
            network_mode: self.network_mode,
            p2p_transport: self.p2p_transport.clone(),
            catchup_parallel_blocks: self.catchup_parallel_blocks,
            tx_syncer: self.tx_syncer.clone(),
            catchup_gossip_block_fetch_timeout: self.catchup_gossip_block_fetch_timeout,
            running: tokio::sync::Mutex::new(None),
            reload_in_flight: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

/// Domain separation prefix for transaction ID hashing (matches go-algorand).
const TX_PREFIX: &[u8] = b"TX";

/// Compute the transaction ID: SHA512/256("TX" || canonical_encode(txn)).
///
/// The transaction should have genesis fields restored before calling this,
/// since Go's `txn.ID()` is computed over the full transaction including
/// genesis_id and genesis_hash.
fn compute_txid(txn: &algo_types::Transaction) -> [u8; 32] {
    let canonical = canonical_encode_transaction(txn);
    let mut hasher = Sha512_256::new();
    hasher.update(TX_PREFIX);
    hasher.update(&canonical);
    hasher.finalize().into()
}

/// Compute the effective minimum balance for an account based on its
/// resource holdings and consensus parameters.
///
/// Mirrors Go's `MinBalance()` in `data/basics/userBalance.go`:
/// - Base min_balance
/// - Per asset opted-in: +min_balance each
/// - Per app created: +app_flat_params_min_balance each
/// - Per app opted-in: +app_flat_opt_in_min_balance each
/// - Per extra app page: +app_flat_params_min_balance each
/// - Schema entries: schema_min_balance_per_entry * num_entries
/// - Schema uints: schema_uint_min_balance * num_uint
/// - Schema bytes: schema_bytes_min_balance * num_byte_slice
/// - Per box: +box_flat_min_balance each
/// - Per box byte: +box_byte_min_balance each
fn effective_min_balance(account: &AccountData, params: &algo_types::ConsensusParams) -> u64 {
    let mut min: u64 = params.min_balance;

    // Per-asset holding cost
    min = min.saturating_add(
        params
            .min_balance
            .saturating_mul(account.total_assets_opted_in),
    );

    // Per-app created cost
    min = min.saturating_add(
        params
            .app_flat_params_min_balance
            .saturating_mul(account.total_created_apps),
    );

    // Per-app opted-in cost
    min = min.saturating_add(
        params
            .app_flat_opt_in_min_balance
            .saturating_mul(account.total_apps_opted_in),
    );

    // Schema cost: flat per entry + per-uint + per-bytes
    let schema = &account.total_app_schema;
    let num_entries = schema.num_uint.saturating_add(schema.num_byte_slice);
    min = min.saturating_add(
        params
            .schema_min_balance_per_entry
            .saturating_mul(num_entries),
    );
    min = min.saturating_add(
        params
            .schema_uint_min_balance
            .saturating_mul(schema.num_uint),
    );
    min = min.saturating_add(
        params
            .schema_bytes_min_balance
            .saturating_mul(schema.num_byte_slice),
    );

    // Per extra app page cost
    min = min.saturating_add(
        params
            .app_flat_params_min_balance
            .saturating_mul(account.total_extra_app_pages as u64),
    );

    // Per-box cost
    min = min.saturating_add(
        params
            .box_flat_min_balance
            .saturating_mul(account.total_boxes),
    );

    // Per box byte cost
    min = min.saturating_add(
        params
            .box_byte_min_balance
            .saturating_mul(account.total_box_bytes),
    );

    min
}

/// Apply a signed delta to an unsigned u64 value, clamping at 0.
/// Mirrors Go's `basics.AddSaturate` / `basics.SubSaturate` pattern.
fn apply_delta(base: u64, delta: i64) -> u64 {
    if delta >= 0 {
        base.saturating_add(delta as u64)
    } else {
        base.saturating_sub(delta.unsigned_abs())
    }
}

/// Apply a signed delta to an unsigned u32 value, clamping at 0.
fn apply_delta_u32(base: u32, delta: i64) -> u32 {
    if delta >= 0 {
        base.saturating_add(delta as u32)
    } else {
        base.saturating_sub(delta.unsigned_abs() as u32)
    }
}

/// Read-only snapshot of ledger state captured at evaluator creation.
///
/// Mirrors Go's `roundCowBase` pattern: snapshot the relevant state once at
/// the start of block evaluation, then release the ledger lock so agreement
/// and catchup can proceed concurrently.
///
/// Account reads use a dedicated read-only SQLite connection (via
/// [`algo_ledger::ReadSnapshot`]) that holds a deferred read transaction.
/// In WAL mode this provides true MVCC snapshot isolation — all account
/// reads see the database state as of snapshot creation, regardless of
/// concurrent writes by the main ledger connection (catchup, block commit).
/// The main ledger mutex is acquired only once during construction to
/// capture the lease table and open the snapshot connection; no further
/// locking is needed for individual account lookups.
///
/// For in-memory databases (tests), the `ReadSnapshot` is unavailable
/// because each in-memory connection is independent. In that case we fall
/// back to locking the ledger per account lookup with a round-consistency
/// guard that returns `None` if the ledger has advanced.
struct LedgerSnapshot {
    /// Cached account balances (sender address -> AccountData).
    /// Populated lazily on first access and cached for the block.
    accounts: HashMap<Address, Option<AccountData>>,
    /// The ledger's current round at snapshot creation time.
    /// Used to verify point-in-time consistency when falling back to the
    /// ledger mutex (in-memory DB path).
    snapshot_round: Round,
    /// Read-only snapshot connection for point-in-time account lookups.
    /// `Some` for file-backed databases (production), `None` for in-memory
    /// databases (tests) where a separate connection cannot share state.
    read_snapshot: Option<algo_ledger::ReadSnapshot>,
}

impl LedgerSnapshot {
    /// Create a new snapshot by briefly locking the ledger to open a
    /// read-only snapshot connection and record the current round (leases are
    /// not captured: `checkDup` reads the live lease table). The ledger lock is released before returning; subsequent
    /// account lookups go through the snapshot connection without locking.
    fn from_ledger(ledger: &Arc<Mutex<SqliteLedger>>) -> Self {
        let l = ledger.lock().expect("ledger lock for snapshot");
        // Capture the ledger's current round for consistency checks
        // (used only in the in-memory fallback path).
        let snapshot_round = l.current_round();
        // Open a read-only snapshot connection. In WAL mode this begins a
        // deferred read transaction that pins the reader to the current DB
        // state. For in-memory databases this returns None.
        let read_snapshot = l.open_read_snapshot();
        drop(l);
        LedgerSnapshot {
            accounts: HashMap::new(),
            snapshot_round,
            read_snapshot,
        }
    }

    /// Look up an account, checking the cache first, then the snapshot.
    ///
    /// When a `ReadSnapshot` is available (file-backed DB), account reads
    /// go directly through the snapshot connection — no mutex acquisition.
    /// For in-memory databases, falls back to locking the ledger with a
    /// round-consistency guard.
    fn get_account(
        &mut self,
        addr: &Address,
        ledger: &Arc<Mutex<SqliteLedger>>,
    ) -> Option<AccountData> {
        if let Some(cached) = self.accounts.get(addr) {
            return cached.clone();
        }
        let result = if let Some(ref snap) = self.read_snapshot {
            // Fast path: read from the snapshot connection (no mutex).
            snap.get_account(addr)
        } else {
            // Fallback for in-memory databases: acquire the ledger lock
            // and verify round consistency before reading.
            let l = ledger.lock().expect("ledger lock for account lookup");
            let current = l.current_round();
            if current != self.snapshot_round {
                warn!(
                    snapshot_round = self.snapshot_round.0,
                    current_round = current.0,
                    "ledger advanced during block evaluation; snapshot consistency violated"
                );
                return None;
            }
            l.get_account(addr)
        };
        self.accounts.insert(*addr, result.clone());
        result
    }
}

/// Per-address resource count deltas tracked in the COW overlay.
///
/// In Go, the cow layer stores modified `AccountData` records that include
/// updated `TotalAssets`, `TotalAppLocalStates`, `TotalAppParams`, etc.
/// We cannot store full `AccountData` because the block evaluator only
/// has snapshot access — so instead we track *deltas* that are merged with
/// snapshot data when computing effective min-balance.
///
/// Each field is a signed delta (i64) so it can represent both additions
/// (asset create, app opt-in) and removals (asset close-out, app delete).
#[derive(Debug, Clone, Default, PartialEq)]
struct ResourceCountDeltas {
    /// Delta for `total_assets_opted_in` (asset holdings).
    /// +1 on acfg create (creator auto-holds), +1 on axfer opt-in,
    /// -1 on axfer close-out.
    delta_total_assets_opted_in: i64,
    /// Delta for `total_created_assets` (asset params owned by creator).
    /// +1 on acfg create, -1 on acfg destroy.
    delta_total_created_assets: i64,
    /// Delta for `total_apps_opted_in` (app local states).
    /// +1 on appl opt-in, -1 on appl close-out / clear-state.
    delta_total_apps_opted_in: i64,
    /// Delta for `total_created_apps` (app params owned by creator).
    /// +1 on appl create, -1 on appl delete.
    delta_total_created_apps: i64,
    /// Delta for `total_extra_app_pages`.
    /// +extra_program_pages on appl create.
    delta_total_extra_app_pages: i64,
    /// Delta for `total_app_schema.num_uint`.
    delta_schema_num_uint: i64,
    /// Delta for `total_app_schema.num_byte_slice`.
    delta_schema_num_byte_slice: i64,
}

/// Copy-on-write overlay that accumulates mutations during block evaluation.
///
/// Mirrors Go's `roundCowState` pattern: reads check the overlay first, then
/// fall back to the snapshot/ledger. Writes go only to the overlay. The
/// overlay is discarded if the block is abandoned.
struct CowOverlay {
    /// Balance adjustments: maps address to remaining microAlgos.
    /// When a transaction is accepted, the sender's fee (and amount for
    /// payment txns) is deducted and the receiver's balance is credited.
    balance_deltas: HashMap<Address, u64>,
    /// Leases recorded within this block. Maps (sender, lease) to last_valid.
    ///
    /// This and `seen_txids` are the pool's own in-block `checkDup` copy. The
    /// ledger-side evaluation (`evaluate_group`) now keeps the pending block's
    /// txids and leases itself (issue #2131), but this copy stays: it is the
    /// ONLY in-block check when the real apply cannot run (`exec` incomplete,
    /// over its admission budget or stale) and it answers before the apply.
    leases: HashMap<(Address, [u8; 32]), u64>,
    /// Transaction IDs seen within this block, for duplicate detection.
    seen_txids: HashSet<[u8; 32]>,
    /// Auth-addr (rekey) overrides accumulated during block evaluation.
    /// Maps sender address to their new auth_addr after a RekeyTo transaction.
    /// `Some(addr)` means rekeyed to `addr`; `None` means rekeyed back to self
    /// (auth_addr cleared). Mirrors Go's `apply.Rekey()` which updates
    /// `acct.AuthAddr` in the cow state.
    auth_addr_deltas: HashMap<Address, Option<Address>>,
    /// Resource count deltas accumulated during block evaluation.
    /// Tracks changes to asset/app counts that affect min-balance computation.
    /// Mirrors Go's cow layer where modified AccountData includes updated
    /// TotalAssets, TotalAppLocalStates, TotalAppParams, etc.
    resource_deltas: HashMap<Address, ResourceCountDeltas>,
}

/// Lease key type used in the COW overlay: (sender, lease_bytes).
type LeaseKey = (Address, [u8; 32]);

/// An incremental checkpoint of `CowOverlay` state for tentative-apply rollback.
///
/// Instead of cloning all three collections (expensive near the 5000-txn limit),
/// we record only the keys that changed since the checkpoint was taken. On
/// rollback we iterate these small vecs and undo each change. On commit we
/// simply drop the checkpoint (clearing the tracking vecs).
///
/// This mirrors the conceptual pattern of Go's child-cow: only the delta
/// needs to be unwound, not the entire state.
struct CowCheckpoint {
    /// Balance keys modified since the checkpoint.
    /// Stores (address, Option<old_balance>). `None` means the key did not
    /// exist before the checkpoint — on rollback we remove it.
    balance_keys: Vec<(Address, Option<u64>)>,
    /// Lease keys added since the checkpoint.
    /// Stores (key, Option<old_last_valid>). `None` means the lease was new
    /// — on rollback we remove it.
    lease_keys: Vec<(LeaseKey, Option<u64>)>,
    /// Transaction IDs added since the checkpoint — on rollback we remove them.
    txid_keys: Vec<[u8; 32]>,
    /// Auth-addr keys modified since the checkpoint.
    /// Stores (address, Option<old_auth_addr>). The outer `Option` follows
    /// the same convention as balance_keys: `None` means the key did not
    /// exist before — on rollback we remove it.
    auth_addr_keys: Vec<(Address, Option<Option<Address>>)>,
    /// Resource delta keys modified since the checkpoint.
    /// Stores (address, Option<old_deltas>). `None` means the key did not
    /// exist before — on rollback we remove it.
    resource_delta_keys: Vec<(Address, Option<ResourceCountDeltas>)>,
}

impl CowOverlay {
    fn new() -> Self {
        CowOverlay {
            balance_deltas: HashMap::new(),
            leases: HashMap::new(),
            seen_txids: HashSet::new(),
            auth_addr_deltas: HashMap::new(),
            resource_deltas: HashMap::new(),
        }
    }

    /// Create an incremental checkpoint for rollback.
    ///
    /// This is O(1) — it just initialises empty tracking vecs. All
    /// subsequent mutations (via `set_balance_tracked`, `record_txid_tracked`,
    /// `record_lease_tracked`) will record the old value so we can undo them.
    fn checkpoint(&self) -> CowCheckpoint {
        CowCheckpoint {
            balance_keys: Vec::new(),
            lease_keys: Vec::new(),
            txid_keys: Vec::new(),
            auth_addr_keys: Vec::new(),
            resource_delta_keys: Vec::new(),
        }
    }

    /// Restore the overlay to a previous checkpoint by undoing only the
    /// mutations recorded since the checkpoint was taken.
    fn restore(&mut self, cp: CowCheckpoint) {
        // Undo balance changes.
        for (addr, old_val) in cp.balance_keys {
            match old_val {
                Some(v) => {
                    self.balance_deltas.insert(addr, v);
                }
                None => {
                    self.balance_deltas.remove(&addr);
                }
            }
        }
        // Undo lease changes.
        for (key, old_val) in cp.lease_keys {
            match old_val {
                Some(v) => {
                    self.leases.insert(key, v);
                }
                None => {
                    self.leases.remove(&key);
                }
            }
        }
        // Undo txid additions.
        for txid in cp.txid_keys {
            self.seen_txids.remove(&txid);
        }
        // Undo auth_addr changes.
        for (addr, old_val) in cp.auth_addr_keys {
            match old_val {
                Some(v) => {
                    self.auth_addr_deltas.insert(addr, v);
                }
                None => {
                    self.auth_addr_deltas.remove(&addr);
                }
            }
        }
        // Undo resource delta changes.
        for (addr, old_val) in cp.resource_delta_keys {
            match old_val {
                Some(v) => {
                    self.resource_deltas.insert(addr, v);
                }
                None => {
                    self.resource_deltas.remove(&addr);
                }
            }
        }
    }

    /// Set a balance in the overlay and record the old value in the checkpoint
    /// for potential rollback. If `cp` is `None`, behaves like `set_balance`.
    fn set_balance_tracked(&mut self, addr: &Address, balance: u64, cp: &mut CowCheckpoint) {
        let old = self.balance_deltas.insert(*addr, balance);
        cp.balance_keys.push((*addr, old));
    }

    /// Record a transaction ID and track it in the checkpoint for rollback.
    fn record_txid_tracked(&mut self, txid: [u8; 32], cp: &mut CowCheckpoint) {
        self.seen_txids.insert(txid);
        cp.txid_keys.push(txid);
    }

    /// Record a lease and track the old value in the checkpoint for rollback.
    fn record_lease_tracked(
        &mut self,
        sender: &Address,
        lease: &[u8; 32],
        last_valid: u64,
        cp: &mut CowCheckpoint,
    ) {
        if *lease == [0u8; 32] {
            return;
        }
        let key = (*sender, *lease);
        let old = self.leases.insert(key, last_valid);
        cp.lease_keys.push((key, old));
    }

    /// Record a rekey (auth_addr change) in the overlay with checkpoint tracking.
    ///
    /// Mirrors Go's `apply.Rekey()`: if `rekey_to == sender`, the auth_addr is
    /// cleared (set to `None`); otherwise it is set to the new address.
    fn set_auth_addr_tracked(
        &mut self,
        sender: &Address,
        rekey_to: &Address,
        cp: &mut CowCheckpoint,
    ) {
        let old = self.auth_addr_deltas.get(sender).cloned();
        // Special case: rekeying to self clears the auth_addr (Go sets it to Address{}).
        let new_auth = if rekey_to == sender {
            None
        } else {
            Some(*rekey_to)
        };
        self.auth_addr_deltas.insert(*sender, new_auth);
        cp.auth_addr_keys.push((*sender, old));
    }

    /// Apply a mutation to the resource count deltas for an address,
    /// recording the old value in the checkpoint for rollback.
    ///
    /// The `mutate` closure receives a mutable reference to the current
    /// `ResourceCountDeltas` for the address (initialised to the default
    /// zero-delta if no entry exists yet).
    fn mutate_resource_deltas_tracked(
        &mut self,
        addr: &Address,
        cp: &mut CowCheckpoint,
        mutate: impl FnOnce(&mut ResourceCountDeltas),
    ) {
        let old = self.resource_deltas.get(addr).cloned();
        let entry = self.resource_deltas.entry(*addr).or_default();
        mutate(entry);
        cp.resource_delta_keys.push((*addr, old));
    }

    /// Get the resource count deltas for an address from the overlay.
    /// Returns `None` if the overlay has no resource delta entry.
    fn get_resource_deltas(&self, addr: &Address) -> Option<&ResourceCountDeltas> {
        self.resource_deltas.get(addr)
    }

    /// Get the auth_addr override for an address from the overlay.
    /// Returns `Some(Some(addr))` if rekeyed to `addr`, `Some(None)` if
    /// rekeyed back to self (auth_addr cleared), `None` if the overlay has
    /// no entry (caller should fall back to the snapshot/ledger).
    fn get_auth_addr(&self, addr: &Address) -> Option<Option<Address>> {
        self.auth_addr_deltas.get(addr).cloned()
    }

    /// Check whether a lease conflicts with an already-included transaction
    /// in this block's overlay: go's block cow `LeaseInLedgerError` with
    /// `InBlockEvaluator` (issue #2127) for the transaction `txid`.
    fn check_lease_in_overlay(
        &self,
        sender: &Address,
        lease: &[u8; 32],
        round: u64,
        txid: &[u8; 32],
    ) -> Result<(), algo_error::AlgoError> {
        // All-zero lease is always allowed.
        if *lease == [0u8; 32] {
            return Ok(());
        }
        if let Some(&last_valid) = self.leases.get(&(*sender, *lease)) {
            if last_valid >= round {
                return Err(algo_ledger::check_dup::lease_in_ledger_error(
                    algo_types::Digest(*txid),
                    sender,
                    lease,
                    true,
                ));
            }
        }
        Ok(())
    }

    /// Record a lease in the overlay. No-op for zero leases.
    /// Used only in tests; production code uses `record_lease_tracked`.
    #[cfg(test)]
    fn record_lease(&mut self, sender: &Address, lease: &[u8; 32], last_valid: u64) {
        if *lease == [0u8; 32] {
            return;
        }
        self.leases.insert((*sender, *lease), last_valid);
    }

    /// Check whether a transaction ID has already been seen in this block:
    /// go's block cow `TransactionInLedgerError` with `InBlockEvaluator`
    /// (issue #2127).
    fn check_txid(&self, txid: &[u8; 32]) -> Result<(), algo_error::AlgoError> {
        if self.seen_txids.contains(txid) {
            return Err(algo_ledger::check_dup::transaction_in_ledger_error(
                algo_types::Digest(*txid),
                true,
            ));
        }
        Ok(())
    }

    /// Record a transaction ID in the overlay.
    /// Used only in tests; production code uses `record_txid_tracked`.
    #[cfg(test)]
    fn record_txid(&mut self, txid: [u8; 32]) {
        self.seen_txids.insert(txid);
    }

    /// Get the effective balance for an address from the overlay.
    /// Returns `None` if the overlay has no entry for this address (caller
    /// should fall back to the snapshot/ledger).
    fn get_balance(&self, addr: &Address) -> Option<u64> {
        self.balance_deltas.get(addr).copied()
    }

    /// Set the effective balance for an address in the overlay.
    /// Used only in tests; production code uses `set_balance_tracked`.
    #[cfg(test)]
    fn set_balance(&mut self, addr: &Address, balance: u64) {
        self.balance_deltas.insert(*addr, balance);
    }
}

/// A `BlockEvaluator` that validates transactions using stateless rules and
/// stateful checks (balance, lease, txid dedup) via a COW overlay.
///
/// Stateless validation covers: well-formedness (fees, round window, note/
/// lease/group size), group ID consistency, group fee pooling, and signature
/// verification. Stateful validation includes balance pre-checks, lease
/// uniqueness, and transaction ID duplicate detection using the COW overlay
/// on top of a ledger snapshot.
struct SimpleBlockEvaluator {
    hdr: algo_types::BlockHeader,
    /// Consensus parameters for the protocol version of this block.
    consensus_params: algo_types::ConsensusParams,
    /// Transactions included in the block so far.
    included_txns: Vec<algo_types::SignedTransaction>,
    /// Running total of serialized transaction bytes (for the per-block cap).
    txn_bytes: usize,
    /// Maximum transaction bytes allowed in this block. This is the minimum
    /// of the caller-provided limit and the consensus protocol limit.
    max_txn_bytes: usize,
    /// Handle to the shared ledger for snapshot reads.
    ledger: Arc<Mutex<SqliteLedger>>,
    /// Read-only snapshot of ledger state captured at evaluator creation.
    snapshot: LedgerSnapshot,
    /// COW overlay accumulating mutations from accepted transaction groups.
    overlay: CowOverlay,
    /// Running total of fees collected in this block.
    /// Mirrors Go's `eval.block.FeesCollected` used in v39+ headers.
    fees_collected: u64,
    /// Issue #1017: shared cache of recently-verified transaction groups,
    /// consulted before real signature verification and updated on success
    /// -- mirrors go's `verify.TxnGroup` using the node's shared
    /// `VerifiedTransactionCache` rather than a bare signature check.
    /// `None` in tests that don't exercise the cache-wiring behavior.
    verified_txn_cache: Option<Arc<algo_validate::VerifiedTransactionCache>>,
    /// Issue #1776: real-apply evaluation of every admitted group against the
    /// pending state (go's `pendingBlockEvaluator.TransactionGroup`), and the
    /// per-group results the proposed block is assembled from. `None` =
    /// stateless/overlay checks only (unit tests with a fake snapshot).
    exec: Option<ExecState>,
    /// Records the deltas of the groups, if the node keeps them.
    traced: Option<TracedEval>,
}

/// The text go reports for a failed apply, without algod-rust category
/// prefixes, mapped from the TYPED apply error (no message-prefix matching
/// except the AVM layer own `AVM: ` frame):
///
/// * `AppDoesNotExist`: go `ledger/apply/application.go` `ApplicationCall`,
///   `only ClearState is supported for an application (%d) that does not
///   exist`.
/// * `ApprovalRejected { reason: None }`: go
///   `ledgercore.ApprovalProgramRejectedError`, `transaction rejected by
///   ApprovalProgram`.
/// * `ApprovalRejected { reason: Some(err) }`: go `logic.EvalError.Error`
///   (`data/transactions/logic/eval.go`), `logic eval error: <err>.
///   Details: app=<id>, pc=<pc>`.
///
/// A typed [`algo_error::AlgoError::Rejected`] (go's `MinBalanceError`, from the
/// apply) keeps its text and class. The overspend text is built apart by
/// `algo_validate::overspend::overspend_message` (go prints a full
/// `AccountData` dump there); only the category prefix is removed here.
fn pool_reason(e: &algo_error::AlgoError) -> (String, algo_error::RejectClass) {
    let pc = e.avm_eval_detail().map(|d| d.pc).unwrap_or(0);
    reason_of(e, pc)
}

fn reason_of(e: &algo_error::AlgoError, pc: usize) -> (String, algo_error::RejectClass) {
    use algo_error::{AlgoError, RejectClass};
    match e {
        AlgoError::AppDoesNotExist { app_id } => (
            format!(
                "only ClearState is supported for an application ({app_id}) that does not exist"
            ),
            RejectClass::Other,
        ),
        AlgoError::ApprovalRejected { reason: None, .. } => (
            "transaction rejected by ApprovalProgram".to_string(),
            RejectClass::TealReject,
        ),
        AlgoError::ApprovalRejected {
            app_id,
            reason: Some(err),
            ..
        } => {
            // The AVM layer prints its own category frame in front of the
            // runtime error; go prints the bare reason.
            let err = err.strip_prefix("AVM: ").unwrap_or(err);
            (
                format!("logic eval error: {err}. Details: app={app_id}, pc={pc}"),
                RejectClass::TealErr,
            )
        }
        AlgoError::Rejected { message, class, .. } => (message.clone(), *class),
        AlgoError::AvmLogicSig {
            source, message, ..
        } => match source.downcast_ref::<AlgoError>() {
            Some(inner) => reason_of(inner, pc),
            None => (message.clone(), RejectClass::Other),
        },
        AlgoError::Ledger { message }
        | AlgoError::Avm { message }
        | AlgoError::AvmInnerTxn { message, .. }
        | AlgoError::Validation { message }
        | AlgoError::Eval { message } => (message.clone(), RejectClass::Other),
        other => (other.to_string(), RejectClass::Other),
    }
}

/// go `eval.TransactionGroup` error for `txid`: `transaction <txid>:
/// <reason>` (`ledger/eval/eval.go`), as the typed
/// [`algo_error::AlgoError::Rejected`] keeping the structured AVM diagnostics
/// reachable through its source.
/// The AVM version byte of a program; an absent or empty program is
/// "unknown", which callers treat as the newest version (may credit).
fn program_version(program: Option<&[u8]>) -> u8 {
    program.and_then(|p| p.first().copied()).unwrap_or(u8::MAX)
}

fn go_rejection(txid: &str, error: algo_error::AlgoError) -> algo_error::AlgoError {
    // go's `Alive` and `checkDup` errors reach the pool bare and typed
    // (`TxnDeadError` or a genesis mismatch, `TransactionInLedgerError`,
    // `LeaseInLedgerError`): the pool tags them from the type, and go adds no
    // `transaction <txid>:` frame to them. A rejection its producer already
    // framed as go frames it (`transaction <txid>: ...`: the authorizer check,
    // a min-balance failure) is typed `Framed` and is not framed twice. Both
    // are decided from the type, never from the message text (issue #2133).
    if let algo_error::AlgoError::Rejected {
        class:
            algo_error::RejectClass::Alive
            | algo_error::RejectClass::TxidInLedger { .. }
            | algo_error::RejectClass::LeaseInLedger { .. }
            | algo_error::RejectClass::Framed(_),
        ..
    } = &error
    {
        return error;
    }
    let (reason, class) = pool_reason(&error);
    // A framed rejection reached through a wrapper (`reason_of` looks through
    // an `AvmLogicSig`'s source) carries its own frame in `reason`: it is not
    // framed again, and keeps its (framed) class.
    if class.is_framed() {
        return algo_error::AlgoError::Rejected {
            message: reason,
            class,
            source: Some(Box::new(error)),
        };
    }
    algo_error::AlgoError::Rejected {
        message: format!("transaction {txid}: {reason}"),
        class,
        source: Some(Box::new(error)),
    }
}

/// The block skeleton for `hdr` (every header field, empty payset and
/// commitments): the template groups are applied under.
fn header_block(hdr: &algo_types::BlockHeader) -> algo_types::Block {
    algo_types::Block {
        round: hdr.round,
        branch: hdr.branch,
        seed: hdr.seed,
        timestamp: hdr.timestamp,
        genesis_id: hdr.genesis_id.clone(),
        genesis_hash: hdr.genesis_hash,
        proposer: hdr.proposer,
        fee_sink: hdr.fee_sink,
        rewards_pool: hdr.rewards_pool,
        rewards_level: hdr.rewards_level,
        rewards_rate: hdr.rewards_rate,
        rewards_residue: hdr.rewards_residue,
        rewards_recalculation_round: hdr.rewards_recalculation_round,
        current_protocol: hdr.current_protocol.clone(),
        next_protocol: hdr.next_protocol.clone(),
        next_protocol_approvals: hdr.next_protocol_approvals,
        next_protocol_switch_on: hdr.next_protocol_switch_on,
        next_protocol_vote_before: hdr.next_protocol_vote_before,
        txn_counter: hdr.txn_counter,
        bonus: hdr.bonus,
        proposer_payout: hdr.proposer_payout,
        prev512: hdr.prev512,
        state_proof_tracking: hdr.state_proof_tracking.clone(),
        upgrade_propose: hdr.upgrade_propose.clone(),
        upgrade_delay: hdr.upgrade_delay,
        upgrade_approve: hdr.upgrade_approve,
        congestion_tax: hdr.congestion_tax,
        ..algo_types::Block::default()
    }
}

/// Cumulative time one evaluator may spend in real-apply admission checks.
///
/// Admission cost is proportional to the group (the overlay, not the ledger,
/// carries earlier groups), so this only bounds a pathological re-evaluation
/// of an enormous pool right after a block. Once spent, further groups are
/// admitted on the cheap checks alone and are policed by the authoritative
/// pass in `generate_block`, which never proposes an un-applyable group.
const EXEC_ADMISSION_BUDGET: Duration = Duration::from_secs(10);

/// Evaluation time one evaluator may spend, in all, on reconciling a group
/// the cheap prechecks rejected (`reconcile_group`, issue #2130). Separate
/// from [`EXEC_ADMISSION_BUDGET`]: a stream of rejected groups cannot use up
/// the budget that admits the valid ones. Once spent, a precheck rejection
/// stands as it is.
///
/// The budget is a wall clock, so under load (or with adversarially slow
/// groups) it can run out earlier and the reported member and error fall back
/// to the precheck's verdict; the verdict itself (reject) is the same either
/// way. [`RECONCILE_MAX_RUNS`] bounds the work deterministically as well, so a
/// test, or a node on an idle machine, behaves reproducibly.
const RECONCILE_BUDGET: Duration = Duration::from_millis(250);

/// Dry runs one evaluator may spend on reconciliation (a count-based bound
/// next to the wall-clock [`RECONCILE_BUDGET`]).
const RECONCILE_MAX_RUNS: u32 = 256;

/// Distinct short senders one INCOMPLETE evaluator admits a creditable
/// shortfall for (issue #2187), with no real apply to confirm it. A sender
/// whose degraded admission is already pending does not spend another slot, and
/// a slot is spent only when the group is really admitted. The bound is
/// honest but weak: senders are free to invent, so spam from 32 fresh senders
/// uses it up for the rest of the round (evaluators are rebuilt every round)
/// and honest inner-funded groups are refused until then. What it bounds is
/// the number of groups block assembly will drop, not an open door.
const DEGRADED_SENDER_CAP: usize = 32;

/// Groups the real apply accepted after the admission precheck had refused
/// them (the precheck does not model what an application call does: an inner
/// transaction credit, an inner rekey, so it can over-reject): counted, and
/// logged at most once per [`OVER_REJECT_LOG_EVERY`]. Only the dry run counts
/// here; the degraded-mode admission of a balance shortfall (an incomplete
/// evaluator, no dry run) is not an over-reject it could confirm.
static PRECHECK_OVER_REJECTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static OVER_REJECTS_LOGGED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static OVER_REJECT_LAST_LOG_SECS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
const OVER_REJECT_LOG_EVERY: u64 = 10;

/// Record one over-reject; warn at most once per [`OVER_REJECT_LOG_EVERY`]
/// seconds, with the number of occurrences since the last warning.
fn note_precheck_over_reject() {
    use std::sync::atomic::Ordering::Relaxed;
    let total = PRECHECK_OVER_REJECTS.fetch_add(1, Relaxed) + 1;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let last = OVER_REJECT_LAST_LOG_SECS.load(Relaxed);
    if now.saturating_sub(last) >= OVER_REJECT_LOG_EVERY
        && OVER_REJECT_LAST_LOG_SECS
            .compare_exchange(last, now, Relaxed, Relaxed)
            .is_ok()
    {
        let since = total - OVER_REJECTS_LOGGED.swap(total, Relaxed);
        tracing::warn!(
            occurrences = since,
            total,
            "pool: the real apply accepted group(s) the admission precheck refused \
             (an application call's inner transactions change what a later member sees: \
             a credit, a rekey); admitted after the dry run, as go would"
        );
    }
}

/// What the evaluator recorded for one admitted group.
struct ExecGroup {
    /// Index of the group first transaction in `included_txns`.
    start: usize,
    len: usize,
    /// Fees the group contributed to `fees_collected`.
    fees: u64,
    /// The group's txids (as the txtail records them), hashed once by
    /// admission and handed to every later scratch pass (issue #2132). `None`
    /// when a group was added without them: the pass then hashes the payset.
    txids: Option<Vec<algo_types::Digest>>,
}

impl ExecGroup {
    /// The txids of `groups` in payset order, for one scratch pass; `None`
    /// when any group does not carry them (the pass hashes the payset then).
    fn flatten_txids(groups: &[ExecGroup]) -> Option<Vec<algo_types::Digest>> {
        let mut out = Vec::with_capacity(groups.iter().map(|g| g.len).sum());
        for g in groups {
            let txids = g.txids.as_deref().filter(|t| t.len() == g.len)?;
            out.extend_from_slice(txids);
        }
        Some(out)
    }
}

/// What `validate_group` decides about the Algo balance moves of one group on an
/// incomplete evaluator (issue #2217). A member is UNMODELLED when it was
/// admitted on a creditable shortfall, or is sent from an address whose balance
/// is unknown (one made unknown by an earlier group, or earlier in this group).
/// `transaction_group` still applies such a member's moves, then restores the
/// balances in [`Self::touched`], so the overlay never keeps a phantom balance.
#[derive(Default)]
struct DegradedMoves {
    /// Per member of the group: the addresses whose balance moves are not kept
    /// (sender, fee sink, receiver, close target); empty for a modelled member,
    /// and the whole list is empty when no member is unmodelled. The ONE source
    /// of both the restore and the unknown marks.
    touched: Vec<Vec<Address>>,
    /// Every address this group makes unknown (`touched` plus what an
    /// application call references), recorded on admission.
    unknown: Vec<Address>,
    /// The distinct senders of every shortfall admitted as creditable, each of
    /// which takes a [`DEGRADED_SENDER_CAP`] slot (not only the first one).
    credited_senders: Vec<Address>,
}

/// Real-apply state of one pending block evaluator.
struct ExecState {
    overlay: algo_ledger::pending_overlay::PendingOverlay,
    /// Next-round header skeleton (empty payset) the groups are applied under.
    template: algo_types::Block,
    groups: Vec<ExecGroup>,
    spent: Duration,
    /// Evaluation time spent on [`SimpleBlockEvaluator::reconcile_group`],
    /// bounded by [`RECONCILE_BUDGET`]; never charged to `spent`.
    reconcile_spent: Duration,
    /// Dry runs spent on reconciliation, bounded by [`RECONCILE_MAX_RUNS`].
    reconcile_runs: u32,
    /// Senders whose creditable shortfall was admitted without a real apply,
    /// bounded by [`DEGRADED_SENDER_CAP`].
    degraded_senders: HashSet<Address>,
    /// Addresses whose Algo balance the cheap checks no longer know (issue
    /// #2217): the overlay did not apply the moves of a member admitted on a
    /// creditable shortfall (its unmodelled inner credit is not in the
    /// overlay), nor of any member sent from an unknown address, and every
    /// destination of such a member (receiver, close target, fee sink, an
    /// application call's referenced accounts and applications) is unknown in
    /// turn. A later shortfall of an unknown sender is treated like a
    /// creditable one (recorded, admitted within the per-sender cap) instead
    /// of refused; block assembly re-runs the real apply and drops what
    /// fails, so this costs evaluation budget, never an invalid block. Only
    /// filled while the evaluator is incomplete; bounded by the block's size.
    ///
    /// What an application call REFERENCES is marked only when the call itself
    /// was admitted on a shortfall, or when the evaluator turned incomplete
    /// while the call's own group was admitted (issue #2246): a call from a
    /// merely unknown sender that can pay marks its touched balances (sender,
    /// fee sink, payment targets) and nothing it references. Payments by an
    /// unknown sender still mark their receivers transitively (their moves are
    /// not kept), which only weakens degraded admission verdicts, never block
    /// assembly.
    unknown_balances: Arc<HashSet<Address>>,
    /// Set once a group was admitted without being evaluated (stale base or
    /// spent budget): the overlay no longer matches the admitted set, so
    /// admission stops consulting it. Assembly is unaffected.
    incomplete: bool,
    /// Scratch passes the last `generate_block` ran (diagnostics, tests).
    last_passes: usize,
    /// The `StateProofNextRound` the final scratch apply produced for the
    /// payset `finalize_payset` kept (go `cow.GetStateProofNextRound()` at
    /// `endOfBlock`); `None` while no payset has been evaluated (issue #1791).
    final_state_proof_next: Option<u64>,
    /// The fee sink's available balance after the kept payset (go
    /// `proposerPayout()`); `None` while no payset has been evaluated.
    final_fee_sink_available: Option<u64>,
    /// The expired / absent lists over the state after the kept payset (go
    /// `endOfBlock`, issues #1795, #1885): computed once, after the exact
    /// size check, from the kept pass's modified accounts; `None` while no
    /// payset has been evaluated.
    final_knock_offline: Option<algo_ledger::apply::KnockOfflineLists>,
    /// Longest single hold of the ledger mutex by this evaluator's
    /// evaluations, and how many times it took the mutex (diagnostics, tests).
    lock_hold_max: std::cell::Cell<Duration>,
    lock_acquisitions: std::cell::Cell<u64>,
}

impl SimpleBlockEvaluator {
    /// Restore genesis fields on a signed transaction that may have had them
    /// stripped (STIB format). If `has_genesis_id` is set and genesis_id is
    /// empty, fill it from the block header. If genesis_hash is zero, fill
    /// it from the block header. This is needed for signature verification
    /// and txid computation.
    fn restore_genesis_fields(&self, stx: &mut algo_types::SignedTransaction) {
        // Single shared, protocol-aware rule (go's DecodeSignedTxn; #1704).
        self.genesis_rule().restore(stx);
    }

    /// This block's genesis strip/restore rule, from the evaluator's
    /// already-resolved consensus params (no protocol lookup) so the
    /// proposer's `EncodeSignedTxn` side agrees with the validator's
    /// `for_params` rule, pre-v11 included (issue #1727).
    fn genesis_rule(&self) -> algo_types::genesis_restore::GenesisRestoreRule<'_> {
        algo_types::genesis_restore::GenesisRestoreRule::with_params(
            &self.hdr.genesis_id,
            &self.hdr.genesis_hash,
            &self.consensus_params,
        )
    }

    /// go's `verify.TxnGroup` verdict as the pool must print it: bare (no
    /// `TransactionPool.Remember` / `ingest` frame), typed so the pool tags it
    /// as the same failure is tagged on the gossip test stage (issue #2193).
    /// A failure of one member (`member`) is framed as go frames it,
    /// `transaction <%+v of the SignedTxn> invalid : <reason>`, go's struct
    /// dump reproduced byte for byte (`algo_validate::frame_invalid_txn`, issue
    /// #2451). A group-level failure (`member` is `None`) is bare.
    fn verify_rejection(
        kind: algo_error::VerifyKind,
        member: Option<&algo_types::SignedTransaction>,
        e: algo_error::AlgoError,
    ) -> algo_error::AlgoError {
        let message = match (member, &e) {
            (Some(stx), e) => {
                algo_validate::frame_invalid_txn(stx, &algo_validate::verify_member_reason(stx, e))
            }
            (None, algo_error::AlgoError::Validation { message }) => message.clone(),
            (None, other) => other.to_string(),
        };
        match e {
            // Keep the structured AVM diagnostics (`avm_eval_detail` walks
            // the source chain).
            e @ algo_error::AlgoError::AvmLogicSig { .. } => algo_error::AlgoError::Rejected {
                source: Some(Box::new(e)),
                message,
                class: algo_error::RejectClass::Verify(kind),
            },
            algo_error::AlgoError::Validation { .. } => algo_error::AlgoError::Rejected {
                source: None,
                message,
                class: algo_error::RejectClass::Verify(kind),
            },
            other => other,
        }
    }

    /// The verifying (REST-path) stateless half of admission: no-in-block-flag
    /// guard, well-formedness, strict group ID, then signatures (go's
    /// `verify.TxnGroup` order, issue #1976). It does NOT check the validity
    /// window or any duplicate: `Alive` and `checkDup` are go's per-transaction
    /// checks and run, member by member, in `validate_group`. The gossip test
    /// stage (`validate_group_stateless`) does not call it: go runs
    /// `TestTransactionGroup` before any signature check (issue #2184).
    /// Returns the group with genesis fields restored, so the callers hash the
    /// txids and run the per-member checks without cloning the group again.
    /// Reads no ledger state, so it never takes the ledger mutex.
    ///
    /// A group that is already `verified` under a header like this block's
    /// (go's pool does not call `verifyForPendingBlock` for it, issue #2808)
    /// is only restored.
    fn validate_group_stateless_inner(
        &self,
        txgroup: &[algo_types::SignedTransaction],
        verified: bool,
    ) -> Result<Vec<algo_types::SignedTransaction>, algo_error::AlgoError> {
        if txgroup.is_empty() {
            return Err(algo_error::AlgoError::Validation {
                message: "empty transaction group".into(),
            });
        }

        // Client/pool transactions are go `SignedTxn`s, which carry no
        // `hgi`/`hgh` (`data/transactions/signedtxn.go`). Every ingress
        // boundary (REST, gossip, pool, simulate) rejects them at decode;
        // this evaluator is the sink they all funnel into, so it fails
        // closed with the same answer rather than silently normalising a
        // flagged group into something the submitter never signed (issue
        // #1745; supersedes the #1727 normalisation).
        algo_types::genesis_restore::reject_in_block_flags(txgroup).map_err(|e| {
            algo_error::AlgoError::Validation {
                message: e.to_string(),
            }
        })?;

        if verified {
            return Ok(self.restored_group(txgroup));
        }

        let params = &self.consensus_params;

        // 1. (formerly) blanket-reject state proof (stpf) transactions here.
        // Issue #814 live mixed-cluster verification: this guard's own
        // rationale -- "state-proof block assembly is unimplemented in this
        // binary" -- went stale the moment #918 implemented
        // `stateproof_service`'s `LocalTxBroadcaster::submit_group` path, and
        // the guard kept firing on it: the Rust node's own state-proof
        // worker submits its locally-built `StateProofTx` through this exact
        // `ingest`/`validate_group_stateless_inner` path, so the blanket
        // rejection silently discarded the node's own real proof before it
        // ever reached the pool. It also rejected a Go peer's legitimately
        // gossiped `StateProofTx` (observed live: `go-node-3` broadcasting
        // its own worker's proof, rejected here with this exact message).
        // go-algorand's own pool has no such rejection --
        // `data/pools/transactionPool.go` special-cases `StateProofTx` for
        // *acceptance* (pool-size overflow allowance, zero-fee exemption at
        // `checkPendingQueueSize`/fee summarization), never excludes it.
        // algod-rust's downstream checks are already stpf-aware and need no
        // help from this guard: `validate_transaction_wellformed` (below)
        // enforces stpf's own field shape (`Address::STATE_PROOF_SENDER`,
        // zero fee/note/group/lease/rekey — `rules.rs`'s dedicated
        // `txn_type == "stpf"` branch), `summarize_fees` prices it at zero
        // fee-usage, and `verify_transaction_signature` already special-cases
        // its zero-signature category (mirrors go's `verify/txn.go:344`).
        //
        // Heartbeat (hb) transactions went through the identical fix in
        // issue #820 for the identical reason: go's own heartbeat service
        // (`heartbeat/service.go`) submits via the same
        // `BroadcastInternalSignedTxGroup` path any locally-originated
        // transaction uses, with no pool-admission special case, and
        // rejecting it here meant algod-rust could never itself propose a
        // block containing a heartbeat -- even one its own heartbeat service
        // had submitted to the pool moments earlier. Heartbeat's own
        // correctness gates (proof verification, challenge eligibility,
        // free-fee eligibility) are enforced elsewhere: LogicSig signature
        // verification a few lines below (this account's accepting
        // program), the heartbeat proof check in the same signature stage
        // (`check_heartbeat_proofs`, issue #2218, shared with block
        // validation), and `apply::apply_heartbeat`'s challenge/vote-ID/seed
        // checks.

        // 2. Per-transaction well-formedness. go's `Transaction.WellFormed` has
        // no fee check at all (fee pooling is unconditional since v28): the fee
        // is judged for the whole submitted group by `CheckGroupFees` (step 7),
        // a singleton included, after the signatures and the validity window.
        // Passing `allow_fee_pooling = true` skips the legacy per-transaction
        // minimum, which fired first and with other wording (issue #1976).
        //
        // go's `verify.TxnGroup` reports the first not-well-formed member as
        // `transaction <%+v of the SignedTxn> invalid : <reason>`, bare, before
        // the pool is involved (issue #2193): see `verify_rejection`.
        // go's `verify.TxnGroup` hands `WellFormed` the header's special addresses
        // (`groupCtx.specAddrs`), so a sender that is the rewards pool, a payment
        // from the fee sink and a keyreg from the fee sink are refused here with
        // go's text (issue #2198). The evaluator holds the same header.
        let specials = algo_validate::SpecialAddresses {
            fee_sink: self.hdr.fee_sink,
            rewards_pool: self.hdr.rewards_pool,
        };
        for stx in txgroup {
            algo_validate::validate_transaction_wellformed(&stx.txn, true, params, Some(&specials))
                .map_err(|e| {
                    Self::verify_rejection(algo_error::VerifyKind::NotWell, Some(stx), e)
                })?;
        }

        // go's `txnGroupBatchPrep` runs `transactions.CheckTxnGroup` right after
        // every member is well formed and before the group ID is judged: the
        // group-wide rules (a heartbeat grouped with an application call or an
        // asset creation, unless AllowGroupedHeartbeats, and the state proof
        // payload rules; go v5.1 dropped the box-index, unknown-type and
        // missing-heartbeat-body checks from here). A failure is a
        // `TxGroupError` with the not-well-formed reason, returned bare (issue
        // #2196). The gossip test stage does not run it (go's
        // `TestTransactionGroup` does not).
        algo_validate::check_txn_group(txgroup, params.allow_grouped_heartbeats)
            .map_err(|e| Self::verify_rejection(algo_error::VerifyKind::NotWell, None, e))?;

        // 3. Group ID consistency. This is fresh-submission (pool-admission)
        // validation, not block-replay -- use the strict variant so a lone
        // submitted transaction whose `Group` field is non-zero (i.e. it
        // claims membership in a real multi-member atomic group that wasn't
        // submitted alongside it) is rejected, matching go-algorand's
        // `TxnGroup`/`TxnGroupWithTracer` (`data/transactions/verify/txn.go`)
        // and its `TestGroupTransactions` (see issue #1034).
        algo_validate::validate_transaction_group_strict(txgroup).map_err(|e| {
            let kind = if e.to_string().contains("validation error: group size ") {
                algo_error::VerifyKind::TooLarge
            } else {
                algo_error::VerifyKind::GroupId
            };
            Self::verify_rejection(kind, None, e)
        })?;

        // 5. Signature verification, over the group AS SUBMITTED (go's
        // `verify.TxnGroup`). Restoring genesis fields first, as the block
        // path does for stripped payset entries, would change the signed
        // bytes of a submission signed with an empty genesis hash on a
        // `RequireGenesisHash` protocol and report a signature failure where
        // go reports `required tx.GenesisHash is missing` (issue #1981). A
        // submission is flag-free, so the restore rule only ever fills a zero
        // genesis hash on such a protocol, which step 6 rejects: for every
        // accepted transaction the submitted and restored forms are identical.
        // Issue #1017: consult the shared `VerifiedTransactionCache` when one
        // is available -- this is the gossip/mempool-admission call site
        // (`TransactionPool::remember` -> `BlockEvaluator::transaction_group`
        // -> `validate_group` -> here): a transaction group already verified once (e.g. an
        // earlier gossip sighting, or inclusion in a previous block) skips
        // real signature verification, and a freshly-verified group is
        // recorded so a later sighting can skip it too. Mirrors go's
        // `verify.TxnGroup` using the node's shared cache rather than a bare
        // signature check.
        //
        // go's group-level LogicSig size check (`txnGroupBatchPrep` ->
        // `logicSigGroupSizeCheck`) comes first and is returned bare; the
        // cached verification below repeats it (cheap, O(group)) so a cache
        // hit can never skip it (issue #2054), and so every error it can
        // return after this point belongs to one member.
        algo_validate::logic_sig_group_size_check(txgroup, params)
            .map_err(|e| Self::verify_rejection(algo_error::VerifyKind::Other, None, e))?;
        // go returns each member's signature-format and LogicSig verdict
        // (`stxnCoreChecks`) behind the same `transaction ... invalid : ` frame
        // as well-formedness, and the batch verifier's failure bare; the
        // batch failure keeps its own mapping in the pool (issue #1969).
        //
        // go preps every member before it verifies the batch: a member's prep
        // failure (framed) is reported even when an earlier member's
        // signature is the one in the batch that fails. A delegated
        // LogicSig's signature is checked by its own batch inside the prep, so
        // its failure is framed too (`verify_failure_is_framed`, issue #2451).
        // LogicSigs read the headers of earlier blocks from the ledger (go's
        // `LedgerForSignature`).
        let headers = algo_ledger::LedgerHeaders(self.ledger.clone());
        let verify_member_signatures = || -> Result<(), algo_error::AlgoError> {
            // Create a per-group LogicSig budget for logicsig evaluation.
            let mut lsig_budget = GroupBudget::for_logicsig(txgroup.len());
            let mut batch_failure = None;
            for (intra_group_idx, stx) in txgroup.iter().enumerate() {
                if let Err(e) = verify_transaction_signature_with_tracer(
                    stx,
                    txgroup,
                    intra_group_idx,
                    &mut lsig_budget,
                    params,
                    None,
                    Some(&headers),
                ) {
                    if algo_validate::verify_failure_is_framed(stx, &e) {
                        return Err(Self::verify_rejection(
                            algo_error::VerifyKind::Other,
                            Some(stx),
                            e,
                        ));
                    }
                    batch_failure.get_or_insert(e);
                }
            }
            batch_failure.map_or(Ok(()), Err)
        };
        if let Some(cache) = &self.verified_txn_cache {
            let context = algo_validate::VerificationContext {
                spec_addrs: algo_validate::SpecialAddresses {
                    fee_sink: self.hdr.fee_sink,
                    rewards_pool: self.hdr.rewards_pool,
                },
                consensus_version: self.hdr.current_protocol.clone(),
            };
            if let Err(e) = algo_validate::verify_transaction_group_cached(
                txgroup,
                &context,
                params,
                cache,
                Some(&headers),
            ) {
                // The cached verification does not say which member failed,
                // nor whether a failed signature was a delegated LogicSig's:
                // find it by verifying the members one by one (the error path
                // only), so the error is framed like go's.
                return Err(verify_member_signatures().err().unwrap_or_else(|| {
                    if e.is_batch_sig_failure() {
                        e
                    } else {
                        Self::verify_rejection(algo_error::VerifyKind::Other, None, e)
                    }
                }));
            }
        } else {
            verify_member_signatures()?;
            // go's batch also holds every heartbeat's proof (issue #2218); the
            // cached path above checks it inside
            // `verify_transaction_group_cached`, the same place the gossip
            // `BatchVerifier` does.
            algo_validate::check_heartbeat_proofs(txgroup)?;
        }
        // 6. (moved) The validity window and the genesis ID / hash checks are
        // go's `BlockHeader.Alive`, which `BlockEvaluator.transaction` runs per
        // transaction, before that transaction's `checkDup`: see
        // `alive_member`, called from the per-member loops of
        // `test_transaction_group` and `validate_group` (issue #2130).
        // Signatures were checked above, so a group wrong in both ways is still
        // reported for its signature.

        // Signatures were verified over the submitted form; see step 5 for why
        // it and the restored form coincide for every accepted transaction.
        Ok(self.restored_group(txgroup))
    }

    /// `txgroup` (for txid computation, block assembly) with its genesis fields
    /// restored from the header: exactly what the block's stripped STIB form
    /// restores to (strip then restore sets `hgi`/`hgh` from scratch).
    fn restored_group(
        &self,
        txgroup: &[algo_types::SignedTransaction],
    ) -> Vec<algo_types::SignedTransaction> {
        let mut restored: Vec<algo_types::SignedTransaction> = txgroup.to_vec();
        debug_assert!(txgroup
            .iter()
            .all(|s| !s.has_genesis_id && !s.has_genesis_hash));
        for stx in &mut restored {
            self.restore_genesis_fields(stx);
        }
        restored
    }

    /// go's `BlockEvaluator.TestTransactionGroup`, for `test_transaction_group`
    /// (it takes `&self`), in go's order and with go's errors (issue #2184):
    /// the group size, then every member's well-formedness (with the
    /// evaluator's special addresses), then, per member in group order,
    /// `Alive` and `checkDup` against the unmodified state (go's
    /// `testTransaction`; the pool's pending block counts, a sibling does not)
    /// and that member's group-ID consistency, then the group's completeness.
    /// Evaluation stops at the first failing member, as go's does: nothing
    /// after it is hashed or looked up, and the ledger is read (once, for the
    /// members from the first one that gets as far as `checkDup`) only then.
    ///
    /// It checks NO signature and NO fee: go's gossip handler calls this
    /// (`txHandler.checkAlreadyCommitted` -> `txPool.Test`) before it verifies
    /// anything, so a duplicate is dropped without the cost of a signature
    /// check, and a group with several problems is reported for the first one
    /// in this order. Signatures are verified afterwards by the handler's
    /// batch verifier, and again, with the group's fees, by
    /// `transaction_group` (go's `verify.TxnGroup` / `Remember`). Nothing is
    /// recorded. In-block-only fields are rejected by the callers' decode
    /// boundary (`TransactionPool::test`).
    ///
    /// Every txid here (the `malformed` message and `checkDup`) is the one the
    /// block carries: the transaction with its genesis fields restored. The
    /// group-ID hashes are the one exception: they are over the group as
    /// submitted, which is what the submitter's group ID commits to
    /// ([`algo_validate::GroupIdChecker`], shared with the verifying path).
    fn validate_group_stateless(
        &self,
        txgroup: &[algo_types::SignedTransaction],
    ) -> Result<(), algo_error::AlgoError> {
        // go: "Nothing to do if there are no transactions".
        let Some(first) = txgroup.first() else {
            return Ok(());
        };
        let rejected =
            |class: algo_error::RejectClass, message: String| algo_error::AlgoError::Rejected {
                source: None,
                message,
                class,
            };
        let params = &self.consensus_params;
        let max = params.max_tx_group_size;
        if txgroup.len() > max {
            return Err(rejected(
                algo_error::RejectClass::TooLarge,
                format!("group size {} exceeds maximum {}", txgroup.len(), max),
            ));
        }
        // The txid of the transaction as the block carries it, hashed with the
        // header's genesis fields as overrides: no clone of the transaction.
        let rule = self.genesis_rule();
        let txid_of = |stx: &algo_types::SignedTransaction| -> [u8; 32] {
            let (genesis_id, genesis_hash) = rule.restored_genesis(stx);
            algo_codec::compute_txn_id_with_genesis(&stx.txn, genesis_id, genesis_hash).0
        };
        let specials = algo_validate::SpecialAddresses {
            fee_sink: self.hdr.fee_sink,
            rewards_pool: self.hdr.rewards_pool,
        };
        for stx in txgroup {
            algo_validate::validate_transaction_wellformed(&stx.txn, true, params, Some(&specials))
                .map_err(|e| {
                    // go's `TxnNotWellFormedError`.
                    let reason = match e {
                        algo_error::AlgoError::Validation { message } => message,
                        other => other.to_string(),
                    };
                    rejected(
                        algo_error::RejectClass::NotWell,
                        format!(
                            "transaction {}: malformed: {}",
                            algo_types::Digest(txid_of(stx)),
                            reason
                        ),
                    )
                })?;
        }

        // `checkDup`'s ledger half for members `from..`, read under one
        // acquisition of the ledger mutex, only once a member passed `Alive`.
        struct Lookups {
            from: usize,
            txids: Vec<[u8; 32]>,
            found: Vec<Option<LedgerDup>>,
        }
        let mut lookups: Option<Lookups> = None;
        let mut ids = algo_validate::GroupIdChecker::new(&first.txn, txgroup.len());
        for (member, stx) in txgroup.iter().enumerate() {
            self.alive_member(stx)?;
            if lookups.is_none() {
                let txids: Vec<[u8; 32]> = txgroup[member..].iter().map(&txid_of).collect();
                let found = self.ledger_dups(&txgroup[member..], &txids)?;
                lookups = Some(Lookups {
                    from: member,
                    txids,
                    found,
                });
            }
            let Some(l) = &lookups else {
                continue; // unreachable: set just above
            };
            let at = member - l.from;
            self.check_dup_member(stx, &l.txids[at], None, l.found[at])?;
            ids.check_member(member, &stx.txn)
                .map_err(|message| rejected(algo_error::RejectClass::GroupId, message))?;
        }
        ids.finish()
            .map_err(|message| rejected(algo_error::RejectClass::GroupId, message))
        // No fee check, as go's `TestTransactionGroup`.
    }

    /// go's `BlockHeader.Alive` for one transaction, as the validating
    /// evaluator runs it at the head of `BlockEvaluator.transaction` and of
    /// `testTransaction`. go runs `verify.TxnGroup` (well-formedness and
    /// signatures) first and only then lets the pool test the window, so a
    /// group wrong in both ways is reported for its signature; the error is
    /// `bookkeeping.TxnDeadError`, `txn dead: round R outside of F--L`, for a
    /// not-yet-valid and an expired transaction alike (issue #1974).
    /// `Alive` goes on, per transaction, to the genesis ID and the genesis
    /// hash; a mismatch is a plain `fmt.Errorf`, behind only the pool's
    /// `Remember` frame. (A transaction that omits the genesis ID or hash is
    /// accepted: they are restored from the header.)
    fn alive_member(
        &self,
        stx: &algo_types::SignedTransaction,
    ) -> Result<(), algo_error::AlgoError> {
        algo_validate::block_alive(
            self.hdr.round.0,
            &self.hdr.genesis_id,
            &self.hdr.genesis_hash,
            &self.consensus_params,
            &stx.txn,
        )
        .map_err(|message| algo_error::AlgoError::Rejected {
            source: None,
            message,
            class: algo_error::RejectClass::Alive,
        })
    }

    /// The ledger half of go's `checkDup` for every member of `group` (`txids`
    /// its txids), read under ONE acquisition of the ledger mutex: per member,
    /// `txTail.checkDup`'s lease (the live lease table, which holds every lease
    /// the evaluator's creation-time snapshot had and any committed since) and
    /// then its txid, as go reports them. A lease is looked at only under
    /// `SupportTransactionLeases`, as the block half does (`check_dup.rs`). A
    /// poisoned ledger lock cannot be read: the group is rejected rather than
    /// admitted unchecked.
    ///
    /// LOCK ORDER: takes the ledger mutex; never call it while holding it.
    fn ledger_dups(
        &self,
        group: &[algo_types::SignedTransaction],
        txids: &[[u8; 32]],
    ) -> Result<Vec<Option<LedgerDup>>, algo_error::AlgoError> {
        let ledger = self
            .ledger
            .lock()
            .map_err(|_| algo_error::AlgoError::Ledger {
                message: "checkDup: the ledger lock is poisoned".into(),
            })?;
        Ok(group
            .iter()
            .zip(txids)
            .map(|(stx, txid)| {
                let leased =
                    self.consensus_params.support_transaction_leases && stx.txn.lease != [0u8; 32];
                if leased
                    && ledger
                        .lease_table()
                        .check(&stx.txn.sender, &stx.txn.lease, self.hdr.round.0)
                        .is_err()
                {
                    Some(LedgerDup::Lease)
                } else if ledger.txtail_contains_txid(
                    &algo_types::Digest(*txid),
                    self.consensus_params.max_txn_life,
                ) {
                    Some(LedgerDup::Txid)
                } else {
                    None
                }
            })
            .collect())
    }

    /// go's `checkDup` for one transaction, in go's order: the group's own
    /// txids and leases (`group`, the members applied before this one; `None`
    /// at go's test stage, which judges each member against the unmodified
    /// state and cannot see a sibling), then the pending block (the overlay),
    /// then the ledger (`ledger`, from [`Self::ledger_dups`]: its lease, then
    /// its txid; `roundCowState.checkDup` -> `txTail.checkDup`). Typed as go
    /// types them, so the pool tags them `txid` / `lease` (ledger) or
    /// `txid_eval` / `lease_eval` (in block).
    fn check_dup_member(
        &self,
        stx: &algo_types::SignedTransaction,
        txid: &[u8; 32],
        group: Option<&GroupDups>,
        ledger: Option<LedgerDup>,
    ) -> Result<(), algo_error::AlgoError> {
        let digest = algo_types::Digest(*txid);
        let (sender, lease) = (stx.txn.sender, stx.txn.lease);
        let leased = self.consensus_params.support_transaction_leases && lease != [0u8; 32];
        let lease_error = |in_block| {
            algo_ledger::check_dup::lease_in_ledger_error(digest, &sender, &lease, in_block)
        };
        if let Some(group) = group {
            if group.txids.contains(txid) {
                return Err(algo_ledger::check_dup::transaction_in_ledger_error(
                    digest, true,
                ));
            }
            if leased && group.leases.contains(&(sender, lease)) {
                return Err(lease_error(true));
            }
        }
        self.overlay.check_txid(txid)?;
        if leased {
            self.overlay
                .check_lease_in_overlay(&sender, &lease, self.hdr.round.0, txid)?;
        }
        match ledger {
            Some(LedgerDup::Lease) => Err(lease_error(false)),
            Some(LedgerDup::Txid) => Err(algo_ledger::check_dup::transaction_in_ledger_error(
                digest, false,
            )),
            None => Ok(()),
        }
    }

    /// Go's `CheckGroupFees`/`SummarizeFees` (`ledger/eval/eval.go`) run
    /// unconditionally for every submitted group -- a size-1 submission
    /// included, which is where the pooled LogicSig-program surcharge is
    /// folded in (issue #703) -- and LAST: after signatures, the validity
    /// window, genesis, and (on the full path) every transaction's own
    /// application, where a short balance surfaces as `overspend` (issues
    /// #1976, #1979). The error is `TxGroupMalformedError`'s text, behind only
    /// the pool's `Remember` frame:
    /// `txgroup with 1uA fees is less than 1mA (usage=1.000000 * base=1mA)`.
    fn check_group_fees(
        &self,
        txgroup: &[algo_types::SignedTransaction],
    ) -> Result<(), algo_error::AlgoError> {
        let refs: Vec<&algo_types::SignedTransaction> = txgroup.iter().collect();
        algo_validate::fee::check_submitted_group_fees(&refs, &self.consensus_params).map_err(
            |message| algo_error::AlgoError::Rejected {
                source: None,
                message,
                class: algo_error::RejectClass::Other,
            },
        )
    }

    /// Validate a transaction group using both stateless and stateful checks.
    ///
    /// Stateful checks (txid dedup, lease uniqueness, balance precheck) require
    /// `&mut self` because the snapshot cache is populated lazily.
    ///
    /// Checks performed (in addition to stateless):
    /// 6. Transaction ID duplicate detection (in-block overlay + ledger)
    /// 7. Lease uniqueness check (in-block overlay + ledger snapshot)
    /// 8. Rekey/auth-addr validation (authorizer matches ledger's auth_addr)
    /// 9. Sender balance precheck (fee + amount against overlay/snapshot). A
    ///    shortfall is refused at once, except on an evaluator without a usable
    ///    real apply (`exec.incomplete` or no exec state, the degraded mode of
    ///    issue #2187) when an earlier member is an application call that may
    ///    have credited the sender ([`Self::app_call_may_credit`]: every call
    ///    except a creation of version 4 or older). The shortfall is then
    ///    RECORDED and not judged, every later member's checks and the group
    ///    fees still run, and the recorded one is returned last
    ///    (`GroupReject::creditable`) for `resolve_precheck_rejection` to admit
    ///    (within a per-sender cap) or refuse. Every such member, and every
    ///    member sent from an address left unknown by one, is NOT modelled
    ///    (`DegradedMoves`): `transaction_group` applies its moves and then
    ///    restores the balances it touched, and the addresses it touches become
    ///    unknown in turn (#2217, tests
    ///    `a_degraded_admission_*`); what a call references is marked only for
    ///    an actual shortfall or an evaluator that turns incomplete during the
    ///    group (#2246, see `ExecState::unknown_balances`). A known residual: a later member's
    ///    outright failure is reported instead of the deferred member's
    ///    overspend that go would name first.
    ///
    /// Returns the txids it checked (over the group with genesis fields
    /// restored), so `transaction_group` records the same txids and the
    /// real apply's `checkDup` reuses them instead of hashing the group
    /// again.
    fn validate_group(
        &mut self,
        txgroup: &[algo_types::SignedTransaction],
        verified: bool,
        moves: &mut DegradedMoves,
    ) -> Result<Vec<algo_types::Digest>, Box<GroupReject>> {
        // Run all stateless checks first; reuse the restored (genesis fields
        // populated) copies rather than cloning + restoring the group again.
        let restored = self
            .validate_group_stateless_inner(txgroup, verified)
            .map_err(|error| {
                Box::new(GroupReject {
                    error,
                    member: None,
                    after_apply: false,
                    creditable: None,
                    txids: Vec::new(),
                })
            })?;

        // go's `BlockEvaluator.transaction`, per member in group order (issue
        // #2130): `Alive`, `checkDup` (the group's and the pending block's
        // txid, then lease; then the ledger's lease and txid, with go's typed
        // errors and texts, issue #2127), the authorizer, then the apply (the
        // fee and amount moves, as far as this precheck models them), before
        // the next member is looked at. The FIRST failing member in group
        // order therefore decides the error and the pool tag, whichever stage
        // it failed at: a bad authorizer or an overspend on member 0 is
        // reported even though member 1 replays a committed txid. Always run:
        // the real apply's own `checkDup` (`exec_group`) may not run (stale
        // base, spent budget); it adds what this snapshot cannot see (a lease
        // committed after the snapshot).
        //
        // What this precheck does NOT model of go's apply, so a member that
        // passes it can still fail there: application calls (AVM, inner
        // transactions), asset and key-registration rules, the fee of a
        // non-payment transaction beyond the sender's balance of Algos (modelled
        // only as the fee), minimum balance of every touched account, the
        // closing rules. Those are judged by the real apply (`exec_group`) after
        // this precheck passes. A rejection by THIS precheck on member 0 is
        // final: go's member 0 fails at the same stage or earlier (its `Alive`,
        // `checkDup`, authorizer, then the fee move that opens its apply), and
        // nothing runs before it (`pool_order` scenarios `authorizer_before_apply`,
        // `lease_conflict_before_authorizer`, `non_payment_fee_overspend`). A
        // rejection on a LATER member may be outranked by an earlier member's
        // apply failure, which `first_failure_in_go_order` looks for.
        //
        // Authorizer, sequential within the group (issue #1919): go checks
        // each member against the state AFTER the earlier members applied
        // (`cow.lookup(sender).AuthAddr`), so a group `[rekey S->A, spend by
        // A, rekey A->S]` is valid. A member's own rekey takes effect for the
        // members after it (go `apply.Rekey`: `RekeyTo == Sender` clears the
        // auth address). `auth_addr` lives on the SignedTransaction as
        // submitted; genesis restoration does not touch it.
        //
        // Balance, sequential within the group (issue #1919): go applies the
        // members in order, so a credit from an earlier member (`[X pays F, F
        // pays R]`, F brand new) funds a later one. Track the in-group
        // balance movements per address: `credits` (received so far) and
        // `spent` (cumulative cost of the sender's members so far). Only
        // payment transactions include the `amount` in the Algo cost; the
        // other types cost the fee. Read-only: the balance mutation is
        // deferred to `transaction_group` on acceptance.
        // One hash per member, for the checks below and for the reconciliation
        // of a rejection (`first_failure_in_go_order`).
        let txids: Vec<algo_types::Digest> = restored
            .iter()
            .map(|r| algo_types::Digest(compute_txid(&r.txn)))
            .collect();
        let raw_txids: Vec<[u8; 32]> = txids.iter().map(|d| d.0).collect();
        // The ledger half of every member's `checkDup`, read under ONE lock
        // acquisition (the loop below takes the ledger lock again for the
        // snapshot reads, so it cannot hold it).
        let ledger_dups = self.ledger_dups(&restored, &raw_txids).map_err(|error| {
            Box::new(GroupReject {
                error,
                member: None,
                after_apply: false,
                creditable: None,
                txids: Vec::new(),
            })
        })?;
        let mut group_dups = GroupDups::default();
        let mut in_group_auth: HashMap<Address, Address> = HashMap::new();
        let mut credits: HashMap<Address, u64> = HashMap::new();
        let mut spent: HashMap<Address, u64> = HashMap::new();
        // Indices of the application calls that passed so far: the only
        // top-level members that can credit Algos in a way this precheck does
        // not model (inner payments, inner close-outs; issue #2187).
        let mut earlier_app_calls: Vec<usize> = Vec::new();
        // Only an evaluator without a usable real apply carries on past a
        // creditable shortfall; the first one is kept and returned at the end.
        // With no exec state at all (a legacy evaluator) nothing can run the real
        // apply either, which `resolve_precheck_rejection` treats the same way.
        let degraded = self.exec.as_ref().is_none_or(|exec| exec.incomplete);
        let mut deferred: Option<Box<GroupReject>> = None;
        // Issue #2217: balance tracking needs the exec state to keep the
        // unknown marks in. The only non-test constructor
        // (`PoolLedgerAdapter::make_evaluator`) always builds `exec:
        // Some(..)`, so an evaluator without it exists only in unit tests with a
        // fake snapshot; it keeps the pre-#2217 behaviour (moves applied).
        let tracked = degraded && self.exec.is_some();
        // The unknown addresses of earlier groups (a cheap `Arc` clone, not a
        // copy of the set) and this group's own delta.
        let known: Option<Arc<HashSet<Address>>> = match (tracked, self.exec.as_ref()) {
            (true, Some(exec)) => Some(Arc::clone(&exec.unknown_balances)),
            _ => None,
        };
        let mut marked: Vec<Address> = Vec::new();
        // Sized on the first unmodelled member only.
        let mut touched_members: Vec<Vec<Address>> = Vec::new();
        let mut credited_senders: Vec<Address> = Vec::new();
        for (member, (stx, restored_stx)) in txgroup.iter().zip(&restored).enumerate() {
            let fail = |error: algo_error::AlgoError| {
                Box::new(GroupReject {
                    error,
                    member: Some(member),
                    after_apply: false,
                    creditable: None,
                    txids: txids.clone(),
                })
            };
            self.alive_member(stx).map_err(fail)?;
            let txid = txids[member].0;
            self.check_dup_member(restored_stx, &txid, Some(&group_dups), ledger_dups[member])
                .map_err(fail)?;

            let sender = stx.txn.sender;
            let correct_authorizer = match in_group_auth.get(&sender) {
                Some(addr) => *addr,
                None => self.expected_authorizer(&sender),
            };
            // The transaction's claimed authorizer (go's txn.Authorizer()).
            let txn_authorizer = stx.auth_addr.unwrap_or(sender);
            if txn_authorizer != correct_authorizer {
                // go returns this text bare (`fmt.Errorf`, txid first), with no
                // algod-rust category prefix.
                return Err(fail(algo_error::authorizer_rejection(
                    algo_types::Digest(txid),
                    correct_authorizer,
                    txn_authorizer,
                )));
            }
            let is_pay = stx.txn.txn_type == TxnType::Pay;
            let fee = stx.txn.fee;
            let cost = if is_pay {
                fee.saturating_add(stx.txn.amount)
            } else {
                fee
            };
            // Overlay first for the cumulative effects of earlier groups,
            // then the ledger snapshot.
            let base = self.try_effective_balance(&sender).map_err(fail)?;
            let credited = credits.get(&sender).copied().unwrap_or(0);
            let already_spent = spent.get(&sender).copied().unwrap_or(0);
            let required = already_spent.saturating_add(cost);
            let available = base.saturating_add(credited);
            let unknown_sender = tracked
                && (known.as_ref().is_some_and(|k| k.contains(&sender))
                    || marked.contains(&sender));
            let mut shortfall_credited = false;
            if available < required {
                // Issue #2187: a shortfall after an application call that may
                // reach this sender is not provably go's overspend. Issue
                // #2217: nor is one of an address whose balance is unknown.
                let credit = degraded
                    && (earlier_app_calls
                        .iter()
                        .any(|&i| Self::app_call_may_credit(&txgroup[i].txn))
                        || unknown_sender);
                shortfall_credited = credit;
                // Every creditable sender takes a cap slot, also a second
                // short member that `deferred` does not keep.
                if credit && !credited_senders.contains(&sender) {
                    credited_senders.push(sender);
                }
                if !(credit && deferred.is_some()) {
                    // go's `eval.transaction` moves the fee first, then the amount;
                    // each failing `Move` is a `ledgercore.OverspendError` carrying
                    // the sender as the cow state stood before THAT move.
                    let balance_now = available.saturating_sub(already_spent);
                    let txid_text = algo_types::Digest(txid).to_string();
                    let (data_balance, tried, after_fee) = if balance_now < fee {
                        (balance_now, fee, false)
                    } else {
                        (balance_now - fee, stx.txn.amount, true)
                    };
                    let message = self.overspend_message(
                        &txid_text,
                        &sender,
                        tried,
                        OverspendContext {
                            data_balance,
                            after_fee,
                            balance_now,
                            earlier_in_group: already_spent > 0,
                        },
                    );
                    let mut reject = fail(algo_error::AlgoError::Rejected {
                        source: None,
                        message,
                        class: algo_error::RejectClass::Other,
                    });
                    reject.creditable = credit.then_some(sender);
                    if !credit {
                        return Err(reject);
                    }
                    // Verdict-only parity with go's member order: if a LATER
                    // member fails outright, its error is reported, while go
                    // would report this member's overspend when the credit
                    // does not cover it. An evaluator without a real apply
                    // cannot tell the two apart; both are rejections.
                    deferred = Some(reject);
                }
            }
            // Issue #2217: a member admitted on a creditable shortfall, or sent
            // from an unknown address, is not modelled: `transaction_group`
            // applies its moves as for any member, then restores the balances
            // it touched (`DegradedMoves::touched`), and those addresses (and
            // what an application call references) become unknown, so the
            // unknown set propagates through the rest of the group too.
            if tracked && (shortfall_credited || unknown_sender) {
                let mut touched: Vec<Address> = Vec::new();
                let mut moved = vec![sender];
                if fee > 0 {
                    moved.push(self.hdr.fee_sink);
                }
                if is_pay {
                    moved.push(stx.txn.receiver);
                    moved.push(stx.txn.close_remainder_to);
                }
                for addr in moved {
                    if !addr.is_zero() && !touched.contains(&addr) {
                        touched.push(addr);
                    }
                }
                // Issue #2246: what a call references is unknown only when the
                // call itself was admitted on a shortfall (its inner
                // transactions may be what funds it). A call from an address
                // that is merely unknown, and can pay, is an ordinary
                // degraded-mode call: its references keep their balances.
                let referenced = if shortfall_credited {
                    Self::app_call_references(&stx.txn)
                } else {
                    Vec::new()
                };
                for addr in touched.iter().chain(&referenced) {
                    if !addr.is_zero()
                        && !known.as_ref().is_some_and(|k| k.contains(addr))
                        && !marked.contains(addr)
                    {
                        marked.push(*addr);
                    }
                }
                if touched_members.is_empty() {
                    touched_members.resize(txgroup.len(), Vec::new());
                }
                touched_members[member] = touched;
            }
            // The members whose effects on Algo balances this precheck does
            // not model, recorded as soon as the member passed its own checks
            // (a member cannot fund itself: its fee move comes first).
            if stx.txn.txn_type == TxnType::Appl {
                earlier_app_calls.push(member);
            }
            spent.insert(sender, required);
            if is_pay {
                let receiver = stx.txn.receiver;
                let entry = credits.entry(receiver).or_insert(0);
                *entry = entry.saturating_add(stx.txn.amount);
                // A close-out sends everything that remains to the close
                // target (go `apply.Payment`): credit it and zero the sender.
                if stx.txn.close_remainder_to != Address::default() {
                    let remaining = available.saturating_sub(required);
                    let entry = credits.entry(stx.txn.close_remainder_to).or_insert(0);
                    *entry = entry.saturating_add(remaining);
                    // Everything the sender had is now gone: later members of
                    // the sender can only spend later credits.
                    spent.insert(sender, available);
                }
            }

            // The member passed every check: only now do its effects on the
            // group state take hold (a rekey for the members after it, go
            // `apply.Rekey`; its txid and lease for their `checkDup`, go's
            // `cow.addTx`).
            if let Some(rekey_to) = stx.txn.rekey_to {
                if rekey_to != Address::default() {
                    in_group_auth.insert(sender, rekey_to);
                }
            }
            group_dups.txids.insert(txid);
            if stx.txn.lease != [0u8; 32] {
                group_dups.leases.insert((sender, stx.txn.lease));
            }
        }

        // Group fees, after every transaction's own state checks (go).
        self.check_group_fees(txgroup).map_err(|error| {
            Box::new(GroupReject {
                error,
                member: None,
                after_apply: false,
                creditable: None,
                txids: Vec::new(),
            })
        })?;
        if !touched_members.is_empty() {
            moves.touched = touched_members;
            moves.unknown = marked;
        }
        moves.credited_senders = credited_senders;
        // The recorded shortfall decides last: every other check passed.
        if let Some(reject) = deferred {
            return Err(reject);
        }

        Ok(txids)
    }

    /// Every account and application account an application call can reach
    /// (the legacy `accounts` / `foreign_apps`, the V41 `access` list, the
    /// called application's own account): the addresses its inner
    /// transactions can pay, and so the ones whose balance a call admitted
    /// without the real apply leaves unknown (issues #2217, #2246).
    fn app_call_references(call: &algo_types::Transaction) -> Vec<Address> {
        let mut referenced: Vec<Address> = Vec::new();
        if call.txn_type != TxnType::Appl {
            return referenced;
        }
        let mut app_ids = vec![call.application_id];
        app_ids.extend(call.foreign_apps.iter().flatten().copied());
        referenced.extend(call.accounts.iter().flatten().copied());
        for r in call.access.iter().flatten() {
            referenced.push(r.address);
            app_ids.push(r.app);
        }
        referenced.extend(
            app_ids
                .into_iter()
                .filter(|&id| id != 0)
                .map(|id| Address(algo_ledger::avm_context::app_address(id))),
        );
        referenced
    }

    /// Could the application call `call` (an earlier member) have credited a
    /// later member's sender through an inner transaction (issue #2187)?
    /// `false` PROVES it could not; `true` means it may. The whole rule:
    /// - a CREATION whose approval program is version 4 or older: no (inner
    ///   transactions start at version 5, `itxn_begin`), the only group-local
    ///   fact that proves anything;
    /// - everything else: may. A call to an EXISTING application is not
    ///   looked up (an incomplete evaluator's overlay is stale and a read
    ///   would take the ledger lock), and from version 5 on the references
    ///   (`accounts`, `access`, foreign applications), sharing (version 9) and
    ///   inner-called callees make a narrower bound too easy to get wrong.
    fn app_call_may_credit(call: &algo_types::Transaction) -> bool {
        call.application_id != 0
            || program_version(call.approval_program.as_ref().map(|p| p.as_slice())) >= 5
    }

    /// go's `OverspendError` text for `sender` (see `algo_validate::overspend`).
    /// `data_balance` is the balance the error prints; `after_fee` selects the
    /// account state go prints for the amount move (pending rewards applied by
    /// the fee move that already happened) rather than the stored account the
    /// fee move saw; `balance_now` is the sender's balance before the failing
    /// transaction, pending rewards included.
    fn overspend_message(
        &mut self,
        txid: &str,
        sender: &Address,
        tried: u64,
        ctx: OverspendContext,
    ) -> String {
        let OverspendContext {
            data_balance,
            after_fee,
            balance_now,
            earlier_in_group,
        } = ctx;
        let mut data = self.get_account_data(sender).unwrap_or_default();
        // go's cow already holds the sender when an earlier transaction of this
        // group, or of an earlier group in the block, moved it: pending rewards
        // were applied then, and a rekey is visible.
        let touched = earlier_in_group || self.overlay.get_balance(sender).is_some();
        let auth = self.expected_authorizer(sender);
        data.auth_addr = if auth == *sender { None } else { Some(auth) };
        let rewards = if after_fee || touched {
            algo_ledger::apply_rewards(&mut data, self.hdr.rewards_level).map(|_| {
                data.micro_algos = data_balance;
            })
        } else {
            // the stored account: `balance_now` counts pending rewards the
            // fee move would only apply to its copy
            algo_ledger::compute_pending_rewards(&data, self.hdr.rewards_level).map(|pending| {
                data.micro_algos = balance_now.saturating_sub(pending);
            })
        };
        // The account go would print cannot be computed (go panics in
        // `WithUpdatedRewards` there): say why instead of printing stale
        // fields.
        if let Err(e) = rewards {
            return format!("transaction {txid}: {e}");
        }
        algo_validate::overspend::overspend_message(txid, sender, &data, tried)
    }
}

/// The transaction IDs and leases of the members of the group being checked
/// that already passed, which go's group cow holds for `checkDup`.
#[derive(Default)]
struct GroupDups {
    txids: HashSet<[u8; 32]>,
    leases: HashSet<(Address, [u8; 32])>,
}

/// What the ledger says of a member in `checkDup` ([`SimpleBlockEvaluator::ledger_dups`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LedgerDup {
    /// The (sender, lease) is live in the ledger.
    Lease,
    /// The txid is in the ledger's txtail.
    Txid,
}

/// What a dry run of the real apply concluded about a group the precheck refused.
enum Reconciled {
    /// The apply fails at this member, with go's error.
    FailedAt(usize, algo_error::AlgoError),
    /// The apply accepts the whole group.
    Accepted,
    /// The apply could not judge it (stale base, poisoned lock).
    Unknown,
}

/// A group [`SimpleBlockEvaluator::validate_group`] refused. `member` is the
/// index of the member whose per-transaction check failed (`Alive`,
/// `checkDup`, authorizer, balance), `None` for a group-level failure (the
/// stateless checks, the group fees).
struct GroupReject {
    error: algo_error::AlgoError,
    member: Option<usize>,
    /// The failing check is one go runs AFTER the member's apply
    /// (`checkMinBalance`), so a failure of that very member's real apply, or
    /// of an earlier member's, ranks first (the other per-member checks run
    /// before the apply: only an EARLIER member's apply failure ranks first).
    after_apply: bool,
    /// `Some(sender)`: the failing check is the balance shortfall of `sender`
    /// that an EARLIER application call of the group may have credited through
    /// an inner transaction (issue #2187, [`SimpleBlockEvaluator::app_call_may_credit`]).
    /// Recorded by `validate_group` on an incomplete evaluator (or one with no
    /// exec state) only, after every other check of the group passed. Without a
    /// real apply to settle it, `resolve_precheck_rejection` may admit it,
    /// within a per-sender cap.
    creditable: Option<Address>,
    /// The txids of the whole group (over the restored members), hashed once;
    /// empty for a failure of the stateless checks.
    txids: Vec<algo_types::Digest>,
}

/// What [`SimpleBlockEvaluator::overspend_message`] needs to print the sender
/// the way go's cow holds it (issue #1979).
struct OverspendContext {
    /// Balance the error prints.
    data_balance: u64,
    /// The failing move is the amount move (the fee move already happened).
    after_fee: bool,
    /// Sender balance before the failing transaction, pending rewards included.
    balance_now: u64,
    /// An earlier transaction of the same group already moved the sender.
    earlier_in_group: bool,
}

impl SimpleBlockEvaluator {
    /// Encoded payset size, ApplyData included (go counts the encoded
    /// `SignedTxnInBlock`).
    fn encoded_len(stx: &algo_types::SignedTransaction) -> usize {
        canonical_encode_signed_txn_in_block(stx).len()
    }

    /// Fill one transaction's ApplyData in, as it is encoded in the block.
    fn fill_apply_data(
        stx: &mut algo_types::SignedTransaction,
        ad: &algo_ledger::apply::ApplyData,
    ) {
        stx.closing_amount = ad.closing_amount;
        stx.asset_closing_amount = ad.asset_closing_amount;
        stx.sender_rewards = ad.sender_rewards;
        stx.receiver_rewards = ad.receiver_rewards;
        stx.close_rewards = ad.close_rewards;
        stx.apply_data_config_asset = ad.config_asset;
        stx.apply_data_application_id = ad.application_id;
        stx.eval_delta = ad.eval_delta.clone();
    }

    /// `payset` with each transaction's ApplyData filled in.
    fn with_apply_data(
        payset: &[algo_types::SignedTransaction],
        apply_data: &[algo_ledger::apply::ApplyData],
    ) -> Vec<algo_types::SignedTransaction> {
        let mut out = payset.to_vec();
        for (stx, ad) in out.iter_mut().zip(apply_data) {
            Self::fill_apply_data(stx, ad);
        }
        out
    }

    /// One scratch evaluation of `payset` (groups described by `groups`)
    /// under the ledger mutex. The candidate carries the fees and load of the
    /// payset it holds, so the block epilogue sees the same inputs as the
    /// block that is proposed. Participation lists stay empty: the
    /// epilogue's participation processing (expired / absent accounts) is not
    /// part of any transaction's ApplyData and is computed in
    /// `generate_block` after the payset is final.
    fn scratch_pass(
        &self,
        template: &algo_types::Block,
        payset: &[algo_types::SignedTransaction],
        groups: &[ExecGroup],
        own_addresses: Option<&std::sync::Arc<std::collections::HashSet<algo_types::Address>>>,
    ) -> Result<
        Result<
            algo_ledger::shadow_execute::ScratchPayset,
            algo_ledger::shadow_execute::ScratchFailure,
        >,
        algo_error::AlgoError,
    > {
        let mut candidate = template.clone();
        candidate.payset = payset.to_vec();
        // A scratch-pass input only: the header fees the epilogue would see.
        // The proposed `FeesCollected` comes from the pass's own
        // `final_fees_collected` (see `finalize_payset`).
        candidate.fees_collected = groups.iter().map(|g| g.fees).sum();
        // Measured here, outside the ledger lock, so nothing is encoded under
        // the mutex. Only when the load needs it.
        if self.consensus_params.load_tracking {
            let bytes: u64 = payset.iter().map(|t| Self::encoded_len(t) as u64).sum();
            candidate.load =
                algo_ledger::compute_load(bytes, self.consensus_params.max_txn_bytes_per_block);
        }
        // Only the pass the proposer keeps asks for the expired / absent
        // lists inputs (bisection probes do not). The pass itself only
        // captures the post-payset state of the modified accounts; the lists
        // are computed after the exact size check, on the committed ledger,
        // without re-executing the payset (issue #1885). The request (an
        // `Arc` share of the exclusion set) is built before the lock is taken.
        let request = own_addresses.map(|own| algo_ledger::apply::ListsRequest {
            own_addresses: own.clone(),
        });
        // Issue #1781: evaluate the payset on a fresh overlay that takes the
        // ledger mutex per read, so agreement commits and REST reads are not
        // blocked behind the whole AVM evaluation. A ledger that advanced
        // meanwhile is reported as `Stale` and the result is dropped.
        let base = algo_ledger::locked_base::LockedBase::new(
            &self.ledger,
            algo_types::Round(template.round.0.saturating_sub(1)),
        );
        // The groups' txids, hashed once at admission, in payset order; a
        // group table that does not carry them all (a group added without
        // them) leaves `checkDup` to hash the payset (issue #2132).
        let txids = ExecGroup::flatten_txids(groups).filter(|t| t.len() == payset.len());
        // What admission hashed must be what the txtail rebuilds through the
        // block's genesis rule (go's `TxTailRoundFromBlock`).
        debug_assert!(
            txids.as_ref().is_none_or(|t| *t
                == algo_codec::block_txids_with_rule(
                    &candidate,
                    &algo_types::genesis_restore::GenesisRestoreRule::for_block(&candidate),
                )),
            "the carried txids differ from a rehash of the assembled payset"
        );
        let r = algo_ledger::proposal_eval::evaluate_payset_with_txids(
            &base, &candidate, request, txids,
        );
        self.note_lock_use(&base);
        if base.is_poisoned() {
            return Err(algo_ledger::locked_base::LockedBase::poison_error());
        }
        Ok(r)
    }

    /// Fold one evaluation's ledger mutex usage into the process metrics and
    /// this evaluator's diagnostics (issue #1781).
    fn note_lock_use(&self, base: &algo_ledger::locked_base::LockedBase<'_>) {
        let st = base.stats();
        algo_ledger::proposal_eval::record_ledger_lock_wait(st.wait);
        algo_ledger::proposal_eval::record_ledger_lock_holds(st.acquisitions, st.hold, st.hold_max);
        if let Some(exec) = self.exec.as_ref() {
            exec.lock_hold_max
                .set(exec.lock_hold_max.get().max(st.hold_max));
            exec.lock_acquisitions
                .set(exec.lock_acquisitions.get() + st.acquisitions);
        }
    }

    /// The error for a proposal whose base ledger advanced while it was being
    /// evaluated: dropped, never built on the wrong parent (issue #1781).
    fn stale_proposal_error(&self) -> algo_error::AlgoError {
        algo_ledger::proposal_eval::count_stale_base();
        algo_error::AlgoError::Ledger {
            message: format!(
                "block assembly: the ledger advanced past round {} while the proposal was \
                 evaluated; proposal dropped",
                self.hdr.round.0.saturating_sub(1)
            ),
        }
    }

    /// Run the candidate payset through the real apply, drop any group that
    /// fails it, fill the surviving transactions ApplyData, and enforce the
    /// block byte limit on the payset as it will be encoded (ApplyData
    /// included). Returns the payset and the number of transactions to add
    /// to the header counter (top-level plus inner, go `TxnCounter`).
    ///
    /// Cost model (every pass is a full scratch execution under the ledger
    /// mutex, so passes are bounded):
    /// * oversize: ApplyData sizes are known after one pass, so the largest
    ///   fitting group prefix is kept in one step and verified by one pass;
    /// * a group that fails: dropped, one pass each; after
    ///   `MAX_FAILURE_PASSES` the failing group and everything after it are
    ///   dropped at once (their results may depend on it);
    /// * a failure no transaction owns (tip advanced, scratch journal busy):
    ///   retried once, then the longest group prefix that evaluates cleanly
    ///   is found by bisection (about log2(groups) passes); the proposal is
    ///   empty only if even the first group fails, counted in
    ///   `algod_rust_proposal_scratch_failures_total`.
    fn finalize_payset(
        &mut self,
        own_addresses: &std::sync::Arc<std::collections::HashSet<algo_types::Address>>,
    ) -> Result<(Vec<algo_types::SignedTransaction>, u64), algo_error::AlgoError> {
        use algo_ledger::shadow_execute::ScratchFailure;
        const MAX_FAILURE_PASSES: usize = 8;

        // Admitted transactions in payset form, with no ApplyData yet.
        let mut pristine = std::mem::take(&mut self.included_txns);
        let Some(exec) = self.exec.as_mut() else {
            // No evaluator state: nothing evaluated the payset, so
            // `self.fees_collected` is the admission-time TOP-LEVEL fee sum
            // and cannot see inner-transaction fees (issue #1908). Production
            // evaluators always carry exec state; this legacy path is only
            // correct for payment-only paysets.
            let n = pristine.len() as u64;
            return Ok((pristine, n));
        };
        // Reset first: an empty payset must not leave the previous call's
        // value behind for `generate_block` to read (issue #1791).
        exec.final_state_proof_next = None;
        exec.final_fee_sink_available = None;
        exec.final_knock_offline = None;
        if pristine.is_empty() {
            return Ok((pristine, 0));
        }
        let mut groups = std::mem::take(&mut exec.groups);
        let template = exec.template.clone();
        let mut passes = 0usize;
        let mut dropped = 0usize;
        let mut retried = false;
        let mut bisected = false;
        let mut final_state_proof_next = None;
        let mut final_fees_collected = None;
        let mut final_fee_sink_available = None;
        let mut final_knock_offline = None;
        let mut final_modified = None;
        let result = loop {
            passes += 1;
            let result = self.scratch_pass(&template, &pristine, &groups, Some(own_addresses))?;
            match result {
                Ok(done) => {
                    let payset = Self::with_apply_data(&pristine, &done.apply_data);
                    // The exact size, measured here outside the ledger lock.
                    // Per-transaction sizes are encoded once and reused by the
                    // oversize branch below (issue #1817).
                    let sizes: Vec<usize> = payset.iter().map(Self::encoded_len).collect();
                    let total: usize = sizes.iter().sum();
                    if total <= self.max_txn_bytes {
                        self.txn_bytes = total;
                        let counted = done.final_txn_counter.saturating_sub(self.hdr.txn_counter);
                        final_state_proof_next = done.final_state_proof_next;
                        final_fees_collected = Some(done.final_fees_collected);
                        final_fee_sink_available = done.final_fee_sink_available;
                        final_knock_offline = done.knock_offline_lists;
                        final_modified = done.knock_offline_modified;
                        break (payset, counted);
                    }
                    // Largest fitting prefix of groups, from the sizes just
                    // measured; one more pass verifies it.
                    let mut acc = 0usize;
                    let mut keep = 0usize;
                    for g in &groups {
                        let g_size: usize = sizes[g.start..g.start + g.len].iter().sum();
                        if acc + g_size > self.max_txn_bytes {
                            break;
                        }
                        acc += g_size;
                        keep += 1;
                    }
                    dropped += groups.len() - keep;
                    Self::truncate_groups(&mut groups, &mut pristine, keep);
                    if keep == 0 {
                        break self.empty_payset_parts();
                    }
                }
                Err(ScratchFailure::Txn { index, error }) => {
                    // The groups cover the payset.
                    let pos = groups.partition_point(|g| g.start + g.len <= index);
                    warn!(index, error = %error, "block assembly: dropping group that fails evaluation");
                    if passes >= MAX_FAILURE_PASSES {
                        dropped += groups.len() - pos;
                        Self::truncate_groups(&mut groups, &mut pristine, pos);
                    } else {
                        dropped += 1;
                        Self::remove_group(&mut groups, &mut pristine, pos);
                    }
                    if pristine.is_empty() {
                        break self.empty_payset_parts();
                    }
                }
                Err(ScratchFailure::Stale) => {
                    // Nothing was evaluated against a consistent base:
                    // retrying or bisecting cannot help. Put the admitted set
                    // back and drop the proposal.
                    self.included_txns = pristine;
                    if let Some(exec) = self.exec.as_mut() {
                        exec.groups = groups;
                    }
                    return Err(self.stale_proposal_error());
                }
                Err(failure) => {
                    let cause = match &failure {
                        ScratchFailure::Other(e) => e.to_string(),
                        _ => "ledger cannot run a scratch evaluation".to_string(),
                    };
                    if !retried {
                        retried = true;
                        debug!(cause = %cause, "block assembly: transient evaluation failure; retrying once");
                        continue;
                    }
                    warn!(cause = %cause, bisected, "block assembly: evaluation keeps failing; keeping the longest prefix that evaluates cleanly, once");
                    if !bisected
                        && self.bisect_prefix(&template, &mut pristine, &mut groups, &mut passes)?
                    {
                        bisected = true;
                        continue;
                    }
                    algo_ledger::proposal_eval::count_scratch_failure();
                    break self.empty_payset_parts();
                }
            }
        };
        // The kept pass captured the modified accounts; compute the lists now,
        // once, over the committed ledger (the scratch pass was rolled back),
        // with no second payset execution (issue #1885). A tip that is not
        // this block's parent says nothing about it: the generate_block
        // fallback then proposes empty lists.
        if let (None, Some(modified)) = (&final_knock_offline, &final_modified) {
            if !result.0.is_empty() {
                final_knock_offline = Some(
                    self.knock_offline_from_modified(own_addresses, modified)?
                        .ok_or_else(|| self.stale_proposal_error())?,
                );
            }
        }
        if dropped > 0 {
            warn!(
                dropped_groups = dropped,
                "block assembly dropped groups the evaluator rejected or that no longer fit"
            );
        }
        // The header's FeesCollected (and the payout derived from it) is what
        // the kept evaluation paid -- top-level AND inner-transaction fees, go
        // `eval.state.feesCollected` (issue #1908) -- not the sum of the
        // groups' top-level fees. The group sum is only the fallback when no
        // kept pass exists (the payset is empty then).
        self.fees_collected =
            final_fees_collected.unwrap_or_else(|| groups.iter().map(|g| g.fees).sum());
        if let Some(exec) = self.exec.as_mut() {
            exec.last_passes = passes;
            exec.final_state_proof_next = final_state_proof_next;
            exec.final_fee_sink_available = final_fee_sink_available;
            exec.final_knock_offline = final_knock_offline;
        }
        if result.0.is_empty() {
            self.txn_bytes = 0;
            self.fees_collected = 0;
        }
        Ok(result)
    }

    /// The expired / absent lists over the committed ledger with the kept
    /// payset's modified accounts overlaid (see `finalize_payset`); `None`
    /// when the ledger tip is not this block's parent.
    fn knock_offline_from_modified(
        &self,
        own_addresses: &std::sync::Arc<std::collections::HashSet<algo_types::Address>>,
        modified: &algo_ledger::apply::KnockOfflineModified,
    ) -> Result<Option<algo_ledger::apply::KnockOfflineLists>, algo_error::AlgoError> {
        // Issue #1895: the candidate scan runs in bounded chunks, re-taking
        // the ledger mutex between them so no single hold scales with the
        // online-set size. Every chunk re-checks the tip is still this block's
        // parent: a commit in between abandons the scan (stale), never mixing
        // states.
        algo_ledger::apply::knock_offline_lists_from_modified_chunked(
            self.hdr.round.0,
            &self.consensus_params,
            own_addresses,
            modified,
            algo_ledger::apply::KNOCK_SCAN_CHUNK_ROWS,
            || {
                let waited = std::time::Instant::now();
                let ledger = self
                    .ledger
                    .lock()
                    .map_err(|e| algo_error::AlgoError::Ledger {
                        message: format!("ledger lock poisoned: {e}"),
                    })?;
                algo_ledger::proposal_eval::record_ledger_lock_wait(waited.elapsed());
                if ledger.current_round().0.saturating_add(1) != self.hdr.round.0 {
                    return Ok(None);
                }
                Ok(Some(ledger))
            },
            algo_ledger::proposal_eval::record_ledger_lock_hold,
        )
    }

    fn empty_payset_parts(&self) -> (Vec<algo_types::SignedTransaction>, u64) {
        (Vec::new(), 0)
    }

    /// Keep only the first `keep` groups.
    fn truncate_groups(
        groups: &mut Vec<ExecGroup>,
        payset: &mut Vec<algo_types::SignedTransaction>,
        keep: usize,
    ) {
        let end = groups.get(keep).map(|g| g.start).unwrap_or(payset.len());
        groups.truncate(keep);
        payset.truncate(end);
    }

    /// Remove group `pos`, shifting the start of every later group.
    fn remove_group(
        groups: &mut Vec<ExecGroup>,
        payset: &mut Vec<algo_types::SignedTransaction>,
        pos: usize,
    ) {
        let g = groups.remove(pos);
        payset.drain(g.start..g.start + g.len);
        for later in groups.iter_mut().skip(pos) {
            later.start -= g.len;
        }
    }

    /// Shrink `payset` / `groups` to the longest group prefix whose scratch
    /// evaluation succeeds, by bisection. `true` when a non-empty prefix was
    /// kept (the caller verifies it with its next pass).
    fn bisect_prefix(
        &self,
        template: &algo_types::Block,
        payset: &mut Vec<algo_types::SignedTransaction>,
        groups: &mut Vec<ExecGroup>,
        passes: &mut usize,
    ) -> Result<bool, algo_error::AlgoError> {
        let (mut lo, mut hi) = (0usize, groups.len());
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            let end = groups[mid - 1].start + groups[mid - 1].len;
            *passes += 1;
            match self.scratch_pass(template, &payset[..end], &groups[..mid], None)? {
                Ok(_) => lo = mid,
                Err(algo_ledger::shadow_execute::ScratchFailure::Stale) => {
                    return Err(self.stale_proposal_error());
                }
                Err(_) => hi = mid - 1,
            }
        }
        if lo == 0 {
            return Ok(false);
        }
        Self::truncate_groups(groups, payset, lo);
        Ok(true)
    }

    /// What go reports for a group whose `reject` the cheap prechecks of
    /// [`Self::validate_group`] found (issue #2130). go applies the members one
    /// by one and stops at the first that fails, so when the precheck failure
    /// is on a LATER member (`reject.member` > 0), the prechecks may be wrong
    /// about it in two ways, both of which a dry run of the real apply
    /// ([`Self::reconcile_group`]) settles in go's order:
    ///
    /// - an EARLIER member fails go's apply (an application call that rejects,
    ///   an asset error, a minimum balance) which the prechecks do not model:
    ///   that failure is what go reports, `Err`;
    /// - the precheck over-rejects (it does not model inner-transaction
    ///   credits: `[app call funds F, F pays R]` is refused for F's empty
    ///   balance, yet go accepts it): the real apply accepts the group, so go
    ///   would admit it, and so does this: `Ok(txids)` continues the normal
    ///   admission (which runs the real apply once more, for real, charged to
    ///   the main admission budget; the dry run was charged to the
    ///   reconciliation budget, so nothing is charged twice to either).
    ///
    /// Without a usable real apply the dry run cannot be made. An incomplete
    /// evaluator then admits a shortfall that an earlier application call may
    /// have credited (`reject.creditable`, issue #2187; every other check of
    /// the group already passed) for at most [`DEGRADED_SENDER_CAP`] distinct senders; every
    /// other rejection, and any rejection of a complete evaluator whose
    /// reconciliation budget is spent, keeps the precheck's error.
    ///
    /// Otherwise the precheck's own error stands. The dry run never changes the
    /// pending state and never marks the evaluator incomplete, so a stream of
    /// rejected groups costs a bounded amount of separate budget and nothing
    /// else. The budget is wall clock plus a run count: under load the reported
    /// member and error can fall back to the precheck's, while the verdict
    /// (reject) stays the same.
    fn resolve_precheck_rejection(
        &mut self,
        txgroup: &[algo_types::SignedTransaction],
        reject: GroupReject,
        credited: &[Address],
    ) -> Result<(Vec<algo_types::Digest>, Option<Address>), algo_error::AlgoError> {
        // A first member cannot be funded by an earlier one, except when its
        // sender's balance is unknown after a degraded admission (#2217; only
        // then does `validate_group` mark a first member creditable).
        let Some(member) = reject
            .member
            .filter(|m| reject.after_apply || *m > 0 || reject.creditable.is_some())
        else {
            return Err(reject.error);
        };
        // Nothing to ask of an evaluator without a usable real apply.
        let runnable = self.can_reconcile();
        if reject.txids.len() != txgroup.len() {
            return Err(reject.error);
        }
        if !runnable {
            // Issue #2187: an evaluator whose real apply gave up admits every
            // group on the cheap checks alone (`exec_group`), so a shortfall
            // that an earlier application call may have credited is not
            // refused either: the precheck cannot prove go's `overspend`, and
            // the block assembly re-runs the real apply over the payset and
            // drops what fails. A COMPLETE evaluator whose reconciliation
            // budget is spent keeps the precheck's verdict instead: admitting
            // there would leave the group unevaluated and turn the evaluator
            // incomplete, which a stream of such groups could force.
            // `creditable` is only ever set by `validate_group` while the
            // evaluator has no usable real apply (incomplete, or no exec state).
            debug_assert!(
                reject.creditable.is_none()
                    || self.exec.as_ref().is_none_or(|exec| exec.incomplete),
                "a creditable shortfall implies an evaluator that gave up"
            );
            if let Some(sender) = reject.creditable {
                match self.exec.as_ref() {
                    // No exec state: nothing to cap, as before issue #2187.
                    None => return Ok((reject.txids, None)),
                    // Every creditable sender of the group (#2217: not only the
                    // first) takes a slot, new ones within the cap.
                    Some(exec)
                        if exec.incomplete
                            && exec.degraded_senders.len()
                                + std::iter::once(&sender)
                                    .chain(credited)
                                    .collect::<HashSet<_>>()
                                    .into_iter()
                                    .filter(|s| !exec.degraded_senders.contains(*s))
                                    .count()
                                <= DEGRADED_SENDER_CAP =>
                    {
                        // The slots are taken once the group is really admitted.
                        return Ok((reject.txids, Some(sender)));
                    }
                    Some(_) => {}
                }
            }
            return Err(reject.error);
        }
        let genesis_rule = self.genesis_rule();
        let stibs: Vec<algo_types::SignedTransaction> = txgroup
            .iter()
            .map(|stx| {
                let mut stib = stx.clone();
                genesis_rule.strip(&mut stib);
                stib
            })
            .collect();
        match self.reconcile_group(&stibs, reject.txids.clone()) {
            Reconciled::FailedAt(index, error)
                if index < member || (reject.after_apply && index == member) =>
            {
                Err(error)
            }
            Reconciled::Accepted => {
                note_precheck_over_reject();
                Ok((reject.txids, None))
            }
            Reconciled::FailedAt(..) | Reconciled::Unknown => Err(reject.error),
        }
    }

    /// Whether a dry run of the real apply can be made.
    fn can_reconcile(&self) -> bool {
        self.exec.as_ref().is_some_and(|exec| {
            !exec.incomplete
                && exec.spent < EXEC_ADMISSION_BUDGET
                && exec.reconcile_spent < RECONCILE_BUDGET
                && exec.reconcile_runs < RECONCILE_MAX_RUNS
        })
    }

    /// The failure of the real apply of `stibs`, if one of the members up to
    /// `last` is the first that fails.
    fn apply_failure_up_to(
        &mut self,
        last: usize,
        stibs: &[algo_types::SignedTransaction],
        txids: Vec<algo_types::Digest>,
    ) -> Option<algo_error::AlgoError> {
        if !self.can_reconcile() {
            return None;
        }
        match self.reconcile_group(stibs, txids) {
            Reconciled::FailedAt(index, error) if index <= last => Some(error),
            _ => None,
        }
    }

    /// Dry run of the real apply over `stibs` on top of the pending state. The
    /// overlay is left as it was whatever the outcome, and the time is charged
    /// to `reconcile_spent` (and the run to `reconcile_runs`), never to the
    /// admission budget.
    fn reconcile_group(
        &mut self,
        stibs: &[algo_types::SignedTransaction],
        txids: Vec<algo_types::Digest>,
    ) -> Reconciled {
        use algo_ledger::proposal_eval::GroupEvalError;

        let Some(exec) = self.exec.as_mut() else {
            return Reconciled::Unknown;
        };
        exec.reconcile_runs += 1;
        let base =
            algo_ledger::locked_base::LockedBase::new(&self.ledger, exec.overlay.base_round());
        let started = std::time::Instant::now();
        let outcome = algo_ledger::proposal_eval::evaluate_group_discarding(
            &base,
            &mut exec.overlay,
            &exec.template,
            stibs,
            Some(txids),
            None,
        );
        let st = base.stats();
        let poisoned = base.is_poisoned();
        algo_ledger::proposal_eval::record_ledger_lock_wait(st.wait);
        algo_ledger::proposal_eval::record_ledger_lock_holds(st.acquisitions, st.hold, st.hold_max);
        exec.lock_hold_max
            .set(exec.lock_hold_max.get().max(st.hold_max));
        exec.lock_acquisitions
            .set(exec.lock_acquisitions.get() + st.acquisitions);
        exec.reconcile_spent += started.elapsed().saturating_sub(st.wait);
        if poisoned {
            return Reconciled::Unknown;
        }
        let txid_of = |template: &algo_types::Block, i: usize| {
            let rule = algo_types::genesis_restore::GenesisRestoreRule::for_block(template);
            stibs
                .get(i)
                .map(|stx| {
                    let (gen, gh) = rule.restored_genesis(stx);
                    algo_codec::compute_txn_id_with_genesis(&stx.txn, gen, gh).to_string()
                })
                .unwrap_or_default()
        };
        match outcome {
            Err(GroupEvalError::Txn { index, error }) => {
                Reconciled::FailedAt(index, go_rejection(&txid_of(&exec.template, index), error))
            }
            Ok(_) => Reconciled::Accepted,
            Err(GroupEvalError::Stale) | Err(GroupEvalError::Other(_)) => Reconciled::Unknown,
        }
    }

    /// Run `stibs` (the group in payset form) through the real apply on top
    /// of the pending state. `restored` is the same group with genesis
    /// fields restored, used for txids in error text.
    ///
    /// The overlay and the admitted set must stay consistent: a group that
    /// is admitted without having been evaluated would leave its effects
    /// out of the overlay and later groups spending from it would be
    /// wrongly rejected. So when the check cannot run (stale base, time
    /// budget spent) the exec state is marked `incomplete` and every later
    /// group is admitted on the cheap checks alone; `generate_block` stays
    /// authoritative. A group whose evaluation fails for any other reason is
    /// rejected (evaluation already rolled its effects out of the overlay).
    ///
    /// Only the time spent evaluating with the ledger mutex held is charged
    /// to the admission budget; the wait for the mutex is recorded
    /// separately (`algod_rust_pool_eval_ledger_lock_wait_microseconds_total`).
    fn exec_group(
        &mut self,
        stibs: &[algo_types::SignedTransaction],
        txids: &[algo_types::Digest],
    ) -> Result<Option<u64>, algo_error::AlgoError> {
        use algo_ledger::proposal_eval::GroupEvalError;

        let Some(exec) = self.exec.as_mut() else {
            return Ok(None);
        };
        if exec.incomplete {
            return Ok(None);
        }
        if exec.spent >= EXEC_ADMISSION_BUDGET {
            exec.incomplete = true;
            return Ok(None);
        }
        // Issue #1781: the ledger mutex is taken per read, not across the AVM
        // evaluation of the group. Only the time spent evaluating is charged to
        // the admission budget; waits for the mutex are recorded separately.
        let base =
            algo_ledger::locked_base::LockedBase::new(&self.ledger, exec.overlay.base_round());
        let started = std::time::Instant::now();
        // `validate_group` already hashed the group: the apply's `checkDup`
        // takes its own copy (it owns its txid list); nothing is copied for a
        // group that is not evaluated (the early returns above).
        let outcome = algo_ledger::proposal_eval::evaluate_group_with_txids(
            &base,
            &mut exec.overlay,
            &exec.template,
            stibs,
            Some(txids.to_vec()),
            self.traced.as_mut(),
        );
        let st = base.stats();
        let poisoned = base.is_poisoned();
        let elapsed = started.elapsed();
        algo_ledger::proposal_eval::record_ledger_lock_wait(st.wait);
        algo_ledger::proposal_eval::record_ledger_lock_holds(st.acquisitions, st.hold, st.hold_max);
        exec.lock_hold_max
            .set(exec.lock_hold_max.get().max(st.hold_max));
        exec.lock_acquisitions
            .set(exec.lock_acquisitions.get() + st.acquisitions);
        exec.spent += elapsed.saturating_sub(st.wait);
        if poisoned {
            return Err(algo_ledger::locked_base::LockedBase::poison_error());
        }
        // Only a rejection needs a txid again: the failing member's, over
        // the genesis fields go restores (one hash, on the error path).
        let txid_of = |template: &algo_types::Block, i: usize| {
            let rule = algo_types::genesis_restore::GenesisRestoreRule::for_block(template);
            stibs
                .get(i)
                .map(|stx| {
                    let (gen, gh) = rule.restored_genesis(stx);
                    algo_codec::compute_txn_id_with_genesis(&stx.txn, gen, gh).to_string()
                })
                .unwrap_or_default()
        };
        match outcome {
            Ok(eval) => {
                debug_assert_eq!(eval.apply_data.len(), stibs.len());
                Ok(Some(eval.fees_collected))
            }
            Err(GroupEvalError::Txn { index, error }) => {
                Err(go_rejection(&txid_of(&exec.template, index), error))
            }
            Err(GroupEvalError::Stale) => {
                algo_ledger::proposal_eval::count_stale_base();
                exec.incomplete = true;
                Ok(None)
            }
            Err(GroupEvalError::Other(e)) => Err(go_rejection(&txid_of(&exec.template, 0), e)),
        }
    }

    /// Compute the reward-adjusted balance for an account.
    ///
    /// Mirrors Go's `WithUpdatedRewards()` in `data/basics/userBalance.go`:
    /// before any debit/credit, the raw `MicroAlgos` is adjusted by pending
    /// rewards that have accrued since the account's `RewardsBase` was last
    /// updated. `NotParticipating` accounts are excluded from rewards.
    ///
    /// Formula:
    ///   reward_units = micro_algos / consensus.reward_unit
    ///   rewards_delta = block.rewards_level - account.rewards_base
    ///   pending = reward_units * rewards_delta
    ///   adjusted = micro_algos + pending
    ///
    /// A rewards base above the level or an overflowing balance (go's
    /// `WithUpdatedRewards` panic) is an error that rejects the group being
    /// evaluated; it never panics block production.
    fn balance_with_rewards(&self, acct: &AccountData) -> Result<u64, algo_error::AlgoError> {
        algo_ledger::rewards::balance_with_rewards(acct, self.hdr.rewards_level)
    }

    /// Get the effective balance for an address, checking the overlay first
    /// then falling back to the snapshot/ledger.
    ///
    /// This is the single source of truth for balance lookups during
    /// evaluation, ensuring cross-group visibility of balance changes.
    ///
    /// When reading from the snapshot, the balance is adjusted for pending
    /// rewards using `balance_with_rewards()`, mirroring Go's
    /// `WithUpdatedRewards()` which is called in `Move()` and balance
    /// operations before any debit or credit.
    fn try_effective_balance(&mut self, addr: &Address) -> Result<u64, algo_error::AlgoError> {
        match self.overlay.get_balance(addr) {
            Some(bal) => Ok(bal),
            None => match self.snapshot.get_account(addr, &self.ledger) {
                Some(acct) => self.balance_with_rewards(&acct),
                None => Ok(0),
            },
        }
    }

    /// [`Self::try_effective_balance`] for tests, where the fixture
    /// guarantees a consistent rewards state.
    #[cfg(test)]
    fn effective_balance(&mut self, addr: &Address) -> u64 {
        self.try_effective_balance(addr)
            .expect("test fixture rewards state is consistent")
    }

    /// Get the AccountData for an address, merging snapshot data with any
    /// overlay resource-count deltas.
    ///
    /// Mirrors Go's `cow.lookup(addr)` which returns modified account data
    /// from the cow layer. Resource count fields (total_assets_opted_in,
    /// total_created_assets, total_apps_opted_in, total_created_apps,
    /// total_extra_app_pages, total_app_schema) are adjusted by the
    /// overlay deltas so that effective_min_balance sees the up-to-date
    /// resource counts.
    fn get_account_data(&mut self, addr: &Address) -> Option<AccountData> {
        let mut acct = self.snapshot.get_account(addr, &self.ledger)?;
        if let Some(deltas) = self.overlay.get_resource_deltas(addr) {
            acct.total_assets_opted_in = apply_delta(
                acct.total_assets_opted_in,
                deltas.delta_total_assets_opted_in,
            );
            acct.total_created_assets =
                apply_delta(acct.total_created_assets, deltas.delta_total_created_assets);
            acct.total_apps_opted_in =
                apply_delta(acct.total_apps_opted_in, deltas.delta_total_apps_opted_in);
            acct.total_created_apps =
                apply_delta(acct.total_created_apps, deltas.delta_total_created_apps);
            acct.total_extra_app_pages = apply_delta_u32(
                acct.total_extra_app_pages,
                deltas.delta_total_extra_app_pages,
            );
            acct.total_app_schema.num_uint =
                apply_delta(acct.total_app_schema.num_uint, deltas.delta_schema_num_uint);
            acct.total_app_schema.num_byte_slice = apply_delta(
                acct.total_app_schema.num_byte_slice,
                deltas.delta_schema_num_byte_slice,
            );
        }
        Some(acct)
    }

    /// Determine the expected authorizer for a sender address.
    ///
    /// Mirrors Go's rekey check in `transaction()` (eval.go:1183-1195):
    /// 1. Check the COW overlay for a rekey delta from an earlier transaction
    ///    in this block.
    /// 2. Fall back to the ledger snapshot's `auth_addr` field.
    /// 3. If the account has no auth_addr set, the sender itself is the
    ///    expected authorizer.
    ///
    /// Returns the address that must match `txn.Authorizer()` (i.e.,
    /// `stx.auth_addr` if set, else `stx.txn.sender`).
    fn expected_authorizer(&mut self, sender: &Address) -> Address {
        // 0. The pending groups as the real evaluator left them (issue
        // #1919): it applied every rekey, including those done by an
        // application's INNER transactions (a bot rekeys its account to an
        // app and the app rekeys it back in the same call), which the
        // top-level `rekey_to` tracking below cannot see. Only while the
        // evaluator is following this block (`incomplete` = it gave up).
        if let Some(exec) = self.exec.as_ref() {
            if !exec.incomplete {
                if let Some(auth) = exec.overlay.pending_account_auth(sender) {
                    return auth.unwrap_or(*sender);
                }
            }
        }
        // 1. Check overlay for rekey delta from earlier in this block.
        if let Some(overlay_auth) = self.overlay.get_auth_addr(sender) {
            return match overlay_auth {
                Some(addr) => addr,
                None => *sender, // rekeyed back to self
            };
        }
        // 2. Fall back to ledger snapshot.
        if let Some(acct) = self.snapshot.get_account(sender, &self.ledger) {
            if let Some(auth) = acct.auth_addr {
                if auth != Address::default() {
                    return auth;
                }
            }
        }
        // 3. Default: sender is its own authorizer.
        *sender
    }
}

#[cfg(test)]
impl SimpleBlockEvaluator {
    /// Put `group` into the pending payset as an already-admitted group,
    /// skipping every admission check: go's block evaluator has no `WellFormed`
    /// (admission refuses a fee-sink sender under go's special-address rules,
    /// issue #2198), so a test of the apply path alone needs a way in that does
    /// not go through `transaction_group`. The real apply still judges it when
    /// the block is generated (`finalize_payset` re-runs the whole payset, and
    /// `FeesCollected` / the proposer payout come from that apply, not from the
    /// numbers recorded here).
    ///
    /// It keeps the bookkeeping the payset, the group table and the size
    /// accounting need to stay in step (the same `fees_collected`, `txn_bytes`
    /// and `ExecGroup` `transaction_group` records), and it requires the exec
    /// state: without it the payset and the group table cannot be kept
    /// consistent, so that case panics. It does not record the group's txids or
    /// leases in the pending overlay: callers admit nothing after it that could
    /// duplicate them.
    pub(crate) fn admit_group_apply_path_only_for_test(
        &mut self,
        group: &[algo_types::SignedTransaction],
    ) {
        let genesis_rule = self.genesis_rule();
        let stibs: Vec<algo_types::SignedTransaction> = group
            .iter()
            .map(|stx| {
                let mut stib = stx.clone();
                genesis_rule.strip(&mut stib);
                stib
            })
            .collect();
        let fees = algo_ledger::block_header::payset_fees_collected(&stibs, &self.hdr.fee_sink);
        let bytes: usize = stibs.iter().map(Self::encoded_len).sum();
        assert!(
            self.txn_bytes + bytes <= self.max_txn_bytes,
            "the helper must not exceed the block size limit"
        );
        let txids = algo_codec::payset_txids_with_rule(&stibs, &genesis_rule);
        let exec = self
            .exec
            .as_mut()
            .expect("the apply-path helper needs the exec state");
        assert_eq!(
            exec.groups.iter().map(|g| g.len).sum::<usize>(),
            self.included_txns.len(),
            "the group table must cover the payset before the helper adds to it"
        );
        exec.groups.push(ExecGroup {
            start: self.included_txns.len(),
            len: stibs.len(),
            fees,
            txids: Some(txids),
        });
        self.fees_collected += fees;
        self.txn_bytes += bytes;
        self.included_txns.extend(stibs);
    }
}

impl SimpleBlockEvaluator {
    /// [`Self::admit_group`], where a node that keeps the deltas of groups also
    /// gets that of a group a check refused before the evaluation: go has no
    /// such checks.
    fn admit_traced(
        &mut self,
        txgroup: &[algo_types::SignedTransaction],
        verified: bool,
    ) -> Result<(), algo_error::AlgoError> {
        let before = self.traced.as_ref().map(TracedEval::groups);
        let admitted = self.admit_group(txgroup, verified);
        if admitted.is_err() && self.traced.as_ref().map(TracedEval::groups) == before {
            self.trace_refused(txgroup);
        }
        admitted
    }

    fn trace_refused(&mut self, txgroup: &[algo_types::SignedTransaction]) {
        let rule = self.genesis_rule();
        let mut stibs = txgroup.to_vec();
        stibs.iter_mut().for_each(|stib| rule.strip(stib));
        let (Some(exec), Some(traced)) = (self.exec.as_mut(), self.traced.as_mut()) else {
            return;
        };
        // go does not evaluate those that are of no group or too large.
        let max = self.consensus_params.max_tx_group_size;
        if txgroup.is_empty() || txgroup.len() > max || exec.incomplete {
            return;
        }
        let round = exec.overlay.base_round();
        let base = algo_ledger::locked_base::LockedBase::new(&self.ledger, round);
        // The verdict is there already.
        let _ = algo_ledger::proposal_eval::evaluate_group_discarding(
            &base,
            &mut exec.overlay,
            &exec.template,
            &stibs,
            None,
            Some(traced),
        );
    }

    /// Both forms of `transaction_group`: a `verified` group is not verified
    /// again (see [`Self::validate_group_stateless_inner`]).
    fn admit_group(
        &mut self,
        txgroup: &[algo_types::SignedTransaction],
        verified: bool,
    ) -> Result<(), algo_error::AlgoError> {
        // The sender whose degraded admission (issue #2187) this group is: its
        // slot is taken only once the group is really admitted, below.
        let mut degraded_sender: Option<Address> = None;
        // Issue #2217: the members whose balance moves are not applied.
        let mut moves = DegradedMoves::default();
        // Issue #2246: whether the evaluator already had no usable real apply
        // when the group was validated (`validate_group` reads it once).
        let was_incomplete = self.exec.as_ref().is_none_or(|exec| exec.incomplete);
        let txids = match self.validate_group(txgroup, verified, &mut moves) {
            Ok(txids) => txids,
            // `Ok`: the real apply accepts what the precheck refused, so the
            // group is admitted as go would admit it, below; or an evaluator
            // with no real apply admits a creditable shortfall.
            Err(reject) => {
                let (txids, sender) =
                    self.resolve_precheck_rejection(txgroup, *reject, &moves.credited_senders)?;
                degraded_sender = sender;
                txids
            }
        };

        // Convert each transaction to STIB (SignedTxnInBlock) format:
        // strip genesis fields and set has_genesis_id / has_genesis_hash flags.
        // This mirrors go-algorand's BlockHeader.EncodeSignedTxn(). A genesis ID
        // or hash that is not the header's was refused above (`alive_member`).
        let genesis_rule = self.genesis_rule();
        let stibs: Vec<algo_types::SignedTransaction> = txgroup
            .iter()
            .map(|stx| {
                let mut stib = stx.clone();
                genesis_rule.strip(&mut stib);
                stib
            })
            .collect();

        // Exact byte counting via canonical STIB encoding. This evaluator only
        // ever generates (pool admission, proposal assembly), so each
        // transaction must also decode back from what is encoded: go
        // `TransactionGroup` calls `GetEncodedLength(eval.generate)`
        // (v5.0.5-stable, issue #2309) and fails the group with `transaction
        // <id>: <decode error>`. Received blocks are validated elsewhere and
        // never take this check.
        let mut exact_bytes: usize = 0;
        for (member, stib) in stibs.iter().enumerate() {
            let error = match algo_codec::signed_txn_in_block_encoded_len(stib, true) {
                Ok(n) => {
                    exact_bytes += n;
                    if self.txn_bytes + exact_bytes <= self.max_txn_bytes {
                        continue;
                    }
                    // go's `ledgercore.ErrNoSpace`, verbatim: the pool answers
                    // it by starting another pending block and finishes the
                    // assembly of a full one (issue #2626).
                    algo_error::AlgoError::Ledger {
                        message: "block does not have space for transaction".to_string(),
                    }
                }
                Err(e) => {
                    // go's text for the bytes it cannot take back; the flags of
                    // the in-block form, which always decode, are left out.
                    let mut signed = stib.clone();
                    signed.has_genesis_id = false;
                    signed.has_genesis_hash = false;
                    let bytes = algo_codec::canonical_encode_signed_transaction(&signed);
                    let reason = algo_codec::decode_signed_txn_go(&bytes)
                        .map_or_else(|go| go.to_string(), |_| e.to_string());
                    algo_error::AlgoError::Validation {
                        message: format!("transaction {}: {reason}", txids[member]),
                    }
                }
            };
            // go encodes each member after it applied it: a failure of its
            // apply, or of an earlier member's, is what go reports.
            return Err(self
                .apply_failure_up_to(member, &stibs, txids)
                .unwrap_or(error));
        }

        // ── Tentative apply with rollback ────────────────────────────
        // Create an incremental checkpoint before making any mutations.
        // If the min-balance check (or any later check) fails, we restore
        // only the mutations tracked by the checkpoint, avoiding the cost
        // of cloning the entire overlay. This mirrors Go's child-cow
        // pattern where `cow.commitToParent()` is only called after all
        // checks pass.
        // Note: `included_txns` and `txn_bytes` do not need checkpointing —
        // they are only extended AFTER the min-balance check passes, so
        // rollback never needs to undo them.
        let mut checkpoint = self.overlay.checkpoint();
        let fees_collected_checkpoint = self.fees_collected;

        // The FeeSink address from the block header. Fees are credited
        // to this address in the overlay, mirroring Go's `takeFee()`
        // which calls `cow.Move(sender, FeeSink, fee)`.
        let fee_sink = self.hdr.fee_sink;
        // `FeesCollected` has ONE definition, shared with block validation
        // (go `takeFee`: fees paid by the sink itself are not collected).
        // Rolled back to the checkpoint on every failure path below.
        self.fees_collected = fees_collected_checkpoint.saturating_add(
            algo_ledger::block_header::payset_fees_collected(&stibs, &fee_sink),
        );

        // Record txids, leases, and balance deltas in the COW overlay.
        // This mirrors Go's cow.addTx() which records txids and leases,
        // and the balance mutations from applyTransaction().
        //
        // All mutations use the `_tracked` variants so the checkpoint
        // records what to undo on rollback.
        // The first member that leaves an account below its minimum balance
        // (go runs `checkMinBalance` AFTER each member's apply, so which error
        // the group reports is settled against the real apply below).
        let mut min_balance_violation: Option<(usize, algo_error::AlgoError)> = None;
        for (member, (stx, txid)) in txgroup.iter().zip(&txids).enumerate() {
            let txid = txid.0;
            // Record the transaction ID `validate_group` checked: computed
            // over the restored copy, i.e. what the block's STIB form
            // restores to (issue #1727).
            self.overlay.record_txid_tracked(txid, &mut checkpoint);

            // Record lease if non-zero.
            if stx.txn.lease != [0u8; 32] {
                self.overlay.record_lease_tracked(
                    &stx.txn.sender,
                    &stx.txn.lease,
                    stx.txn.last_valid.0,
                    &mut checkpoint,
                );
            }

            // Issue #2217: an unmodelled member (see `DegradedMoves`) applies
            // its moves below as any member would, then the balances it
            // touched are put back to what they were before it, so the
            // overlay never holds a phantom balance (the unknown addresses
            // are recorded on admission). The list is `validate_group`'s, the
            // same one the unknown marks come from.
            let restore: Vec<(Address, u64)> = match moves.touched.get(member) {
                Some(touched) if !touched.is_empty() => {
                    let mut before = Vec::with_capacity(touched.len());
                    for addr in touched {
                        match self.try_effective_balance(addr) {
                            Ok(balance) => before.push((*addr, balance)),
                            Err(error) => {
                                // The group's earlier mutations (and fees) are
                                // undone, like every other failure below.
                                self.overlay.restore(checkpoint);
                                self.fees_collected = fees_collected_checkpoint;
                                return Err(error);
                            }
                        }
                    }
                    before
                }
                _ => Vec::new(),
            };

            // Update balances in overlay following Go's apply.Payment() order:
            // 1. Debit fee from sender, credit fee to FeeSink (takeFee)
            // 2. Move amount from sender to receiver (cow.Move)
            // 3. If close_remainder_to is set, move remaining balance
            //    to close address and zero the sender (cow.CloseAccount)
            let sender = &stx.txn.sender;
            let sender_balance = self.try_effective_balance(sender)?;

            // Credit fee to FeeSink (mirrors Go's takeFee -> cow.Move).
            // Track fees_collected running total for the block header.
            //
            // Go's cow.Move(sender, FeeSink, fee) is a no-op when sender
            // IS the FeeSink (src == dst), so the fee neither leaves nor
            // arrives — the balance is unchanged. We mirror this by
            // skipping the fee debit/credit entirely when sender == fee_sink.
            //
            // When the sender IS the FeeSink, Go's takeFee does NOT add
            // the fee to feesCollected (eval.go:1253-1254) because there
            // are no net algos added to the Sink.
            let sender_after_fee = if sender == &fee_sink {
                // Self-transfer of fee: balance unchanged, no fees_collected bump.
                sender_balance
            } else {
                if stx.txn.fee > 0 {
                    let fee_sink_balance = self.try_effective_balance(&fee_sink)?;
                    self.overlay.set_balance_tracked(
                        &fee_sink,
                        fee_sink_balance.saturating_add(stx.txn.fee),
                        &mut checkpoint,
                    );
                }
                sender_balance.saturating_sub(stx.txn.fee)
            };

            // ── Transaction-type-specific balance mutations ────────
            // In Go, `applyTransaction()` (eval.go:1276) switches on the
            // transaction type after `takeFee()`. Only payment transactions
            // move Algos (amount + close_remainder_to). All other types
            // (keyreg, acfg, axfer, afrz, appl, stpf, hb) only pay the
            // fee — any type-specific side effects (asset units for axfer,
            // app state for appl, etc.) do not affect Algo balances.
            match stx.txn.txn_type {
                TxnType::Pay => {
                    // Credit receiver for payment transactions.
                    // This must happen BEFORE close-out so that when
                    // receiver == sender, the balance is correctly computed
                    // before zeroing. Mirrors Go's cow.Move(sender,
                    // receiver, amount).
                    if stx.txn.amount > 0 && !stx.txn.receiver.is_zero() {
                        let receiver = &stx.txn.receiver;
                        if receiver == sender {
                            // Self-payment: fee is debited but amount is a
                            // no-op (debit and credit cancel out). Just
                            // debit fee.
                            self.overlay.set_balance_tracked(
                                sender,
                                sender_after_fee,
                                &mut checkpoint,
                            );
                        } else {
                            let recv_balance = self.try_effective_balance(receiver)?;
                            self.overlay.set_balance_tracked(
                                receiver,
                                recv_balance.saturating_add(stx.txn.amount),
                                &mut checkpoint,
                            );
                            self.overlay.set_balance_tracked(
                                sender,
                                sender_after_fee.saturating_sub(stx.txn.amount),
                                &mut checkpoint,
                            );
                        }
                    } else {
                        self.overlay.set_balance_tracked(
                            sender,
                            sender_after_fee.saturating_sub(stx.txn.amount),
                            &mut checkpoint,
                        );
                    }

                    // Handle close_remainder_to: the sender's entire
                    // remaining balance (after fee + amount + receiver
                    // credit) goes to the close address and the sender's
                    // balance becomes 0. Closing an account to zero is
                    // valid (the account is deleted). Mirrors Go's
                    // apply.Payment() -> cow.CloseAccount().
                    if !stx.txn.close_remainder_to.is_zero() {
                        let close_addr = &stx.txn.close_remainder_to;
                        let remaining = self.try_effective_balance(sender)?;
                        if remaining > 0 && close_addr != sender {
                            let close_balance = self.try_effective_balance(close_addr)?;
                            self.overlay.set_balance_tracked(
                                close_addr,
                                close_balance.saturating_add(remaining),
                                &mut checkpoint,
                            );
                        }
                        // Sender balance goes to zero after close.
                        self.overlay.set_balance_tracked(sender, 0, &mut checkpoint);
                    }
                }
                // All non-payment transaction types: only the fee (already
                // deducted above) affects Algo balances. Asset transfers
                // move asset units (not Algos), and all other types have no
                // Algo balance side effects beyond the fee.
                _ => {
                    self.overlay
                        .set_balance_tracked(sender, sender_after_fee, &mut checkpoint);
                }
            }

            for (addr, balance) in &restore {
                self.overlay
                    .set_balance_tracked(addr, *balance, &mut checkpoint);
            }

            // Handle RekeyTo: update the sender's auth_addr in the overlay.
            // Mirrors Go's `apply.Rekey()` (apply.go:113-128) which is called
            // in `applyTransaction()` after `takeFee()`. If RekeyTo == sender,
            // the auth_addr is cleared (rekeyed back to self). Otherwise the
            // auth_addr is set to the RekeyTo address. This ensures subsequent
            // transactions from the same sender in this block see the updated
            // authorizer.
            if let Some(rekey_to) = &stx.txn.rekey_to {
                if *rekey_to != Address::default() {
                    self.overlay
                        .set_auth_addr_tracked(sender, rekey_to, &mut checkpoint);
                }
            }

            // ── Resource count delta tracking ────────────────────────
            // Track changes to resource counts that affect min-balance
            // computation. Mirrors Go's cow layer where apply.AssetConfig,
            // apply.AssetTransfer, and apply.ApplicationCall update
            // TotalAssets, TotalAppLocalStates, TotalAppParams, etc.
            match stx.txn.txn_type {
                TxnType::Acfg => {
                    if stx.txn.config_asset == 0 {
                        // Asset create: creator gets +1 total_created_assets
                        // and +1 total_assets_opted_in (auto-holding).
                        // Mirrors Go's asset.go:87-88.
                        self.overlay
                            .mutate_resource_deltas_tracked(sender, &mut checkpoint, |d| {
                                d.delta_total_created_assets += 1;
                                d.delta_total_assets_opted_in += 1;
                            });
                    } else if stx.txn.asset_params.is_none() {
                        // Asset destroy: creator gets -1 total_created_assets
                        // and -1 total_assets_opted_in (holding removed).
                        // Mirrors Go's asset.go:149-150.
                        self.overlay
                            .mutate_resource_deltas_tracked(sender, &mut checkpoint, |d| {
                                d.delta_total_created_assets -= 1;
                                d.delta_total_assets_opted_in -= 1;
                            });
                    }
                    // Reconfigure (config_asset != 0 && asset_params.is_some())
                    // does not change resource counts.
                }
                TxnType::Axfer => {
                    // Opt-in: sender == asset_receiver, amount == 0, no
                    // close-to. The sender is opting into the asset.
                    // Mirrors Go's asset.go:305 (TotalAssets += 1).
                    let asset_receiver = stx.txn.asset_receiver.unwrap_or_default();
                    if asset_receiver == *sender
                        && stx.txn.asset_amount == 0
                        && stx.txn.asset_close_to.is_none()
                    {
                        self.overlay
                            .mutate_resource_deltas_tracked(sender, &mut checkpoint, |d| {
                                d.delta_total_assets_opted_in += 1;
                            });
                    }
                    // Close-out: asset_close_to is set.
                    // Mirrors Go's asset.go:419 (TotalAssets -= 1).
                    if let Some(close_to) = &stx.txn.asset_close_to {
                        if !close_to.is_zero() {
                            // The source of the close-out is the sender
                            // (or asset_sender for clawback, but clawback
                            // close is rejected by Go).
                            self.overlay.mutate_resource_deltas_tracked(
                                sender,
                                &mut checkpoint,
                                |d| {
                                    d.delta_total_assets_opted_in -= 1;
                                },
                            );
                        }
                    }
                }
                TxnType::Appl => {
                    if stx.txn.application_id == 0 {
                        // App create: creator gets +1 total_created_apps,
                        // plus schema and extra pages.
                        // Mirrors Go's application.go:106-115.
                        let global_schema = stx
                            .txn
                            .global_state_schema
                            .as_ref()
                            .cloned()
                            .unwrap_or_default();
                        let extra_pages = stx.txn.extra_program_pages;
                        self.overlay
                            .mutate_resource_deltas_tracked(sender, &mut checkpoint, |d| {
                                d.delta_total_created_apps += 1;
                                d.delta_total_extra_app_pages += extra_pages as i64;
                                d.delta_schema_num_uint += global_schema.num_uint as i64;
                                d.delta_schema_num_byte_slice +=
                                    global_schema.num_byte_slice as i64;
                            });
                    } else {
                        match stx.txn.on_completion {
                            1 => {
                                // OptIn: sender gets +1 total_apps_opted_in
                                // plus local schema added to total_app_schema.
                                // Mirrors Go's application.go:301-306.
                                //
                                // NOTE: We don't have access to the app's
                                // local schema from the txn fields alone
                                // (it's stored in app params). For now we
                                // track the opt-in count; the local schema
                                // contribution would require looking up the
                                // app params which the block evaluator doesn't
                                // currently do.
                                self.overlay.mutate_resource_deltas_tracked(
                                    sender,
                                    &mut checkpoint,
                                    |d| {
                                        d.delta_total_apps_opted_in += 1;
                                    },
                                );
                            }
                            2 | 3 => {
                                // CloseOut (2) or ClearState (3): sender gets
                                // -1 total_apps_opted_in.
                                // Mirrors Go's application.go:354.
                                self.overlay.mutate_resource_deltas_tracked(
                                    sender,
                                    &mut checkpoint,
                                    |d| {
                                        d.delta_total_apps_opted_in -= 1;
                                    },
                                );
                            }
                            5 => {
                                // DeleteApplication: creator gets -1
                                // total_created_apps.
                                // Mirrors Go's application.go:150.
                                //
                                // NOTE: The schema and extra pages removal
                                // would require looking up the app params.
                                // For now we track the app count.
                                self.overlay.mutate_resource_deltas_tracked(
                                    sender,
                                    &mut checkpoint,
                                    |d| {
                                        d.delta_total_created_apps -= 1;
                                    },
                                );
                            }
                            _ => {
                                // NoOp (0), UpdateApplication (4): no
                                // resource count changes.
                            }
                        }
                    }
                }
                _ => {
                    // Pay, KeyReg, AssetFreeze, StateProof, Heartbeat:
                    // no resource count changes.
                }
            }

            // ── Min-balance check after this member's apply ──────────
            // go's `BlockEvaluator.transaction` runs `checkMinBalance(cow)`
            // after EACH transaction, over the accounts that transaction
            // MODIFIED (`cow.modifiedAccounts()`; `ledger/eval/eval.go`).
            // A closed account (zero) is allowed (`data.IsZero()`); FeeSink,
            // RewardsPool and StateProofSender are exempt. Only the first
            // violation is kept: it is reported behind go's `transaction
            // <txid>: ` frame, after the group's real apply had its say.
            if min_balance_violation.is_none() {
                // go's `Move` writes an account only when `!amt.IsZero() ||
                // RewardUnits > 0 || !UnfundedSenders`, so a zero-amount
                // payment leaves a receiver below its minimum untouched.
                let unfunded = self.consensus_params.unfunded_senders;
                let reward_unit = self.consensus_params.reward_unit.max(1);
                let is_pay = stx.txn.txn_type == TxnType::Pay;
                let sender_modified = !is_pay
                    || stx.txn.fee > 0
                    || stx.txn.amount > 0
                    || !stx.txn.close_remainder_to.is_zero()
                    || !unfunded
                    || sender_balance >= reward_unit;
                let mut modified: [Option<Address>; 3] = [None; 3];
                if sender_modified {
                    modified[0] = Some(stx.txn.sender);
                }
                if is_pay {
                    let receiver = stx.txn.receiver;
                    if !receiver.is_zero() {
                        let moved = stx.txn.amount > 0
                            || !unfunded
                            || self.try_effective_balance(&receiver)? >= reward_unit;
                        if moved {
                            modified[1] = Some(receiver);
                        }
                    }
                    if !stx.txn.close_remainder_to.is_zero() {
                        modified[2] = Some(stx.txn.close_remainder_to);
                    }
                }
                for addr in modified.iter().flatten() {
                    if *addr == self.hdr.fee_sink
                        || *addr == self.hdr.rewards_pool
                        || *addr == Address::STATE_PROOF_SENDER
                    {
                        continue;
                    }
                    // Issue #2217: the overlay balance of an address whose
                    // moves were restored (or that is unknown) is stale: its
                    // minimum is not judged, as the fee sink's is not.
                    if moves.unknown.contains(addr)
                        || self
                            .exec
                            .as_ref()
                            .is_some_and(|exec| exec.unknown_balances.contains(addr))
                    {
                        continue;
                    }
                    let balance = self.try_effective_balance(addr)?;
                    if balance == 0 {
                        continue;
                    }
                    // The effective min balance from the account's resource
                    // counts (assets, apps, schema, boxes).
                    let acct_data = self.get_account_data(addr);
                    let (min_bal, total_assets) = match &acct_data {
                        Some(acct) => (
                            effective_min_balance(acct, &self.consensus_params),
                            acct.total_assets_opted_in,
                        ),
                        // Unknown account with non-zero balance: use base min.
                        None => (self.consensus_params.min_balance, 0),
                    };
                    let max_min = self.consensus_params.maximum_minimum_balance;
                    let error = if balance < min_bal {
                        // go `ledgercore.MinBalanceError`
                        algo_error::min_balance_rejected(addr, balance, min_bal, total_assets)
                    } else if max_min > 0 && min_bal > max_min {
                        // `MaximumMinimumBalance` is 0 (no limit) from v32+.
                        // go frames it `transaction <txid>: ` (typed `Framed`).
                        algo_error::framed_rejection(
                            txids[member],
                            format!(
                                "account {} would use too much space after this transaction. \
                                 Minimum balance requirements would be {} (greater than max {})",
                                addr, min_bal, max_min,
                            ),
                        )
                    } else {
                        continue;
                    };
                    min_balance_violation = Some((member, error));
                    break;
                }
            }
        }

        if let Some((member, error)) = min_balance_violation {
            // go's `transaction <txid>: %w` frame.
            let txid = txids[member].to_string();
            let error = algo_error::frame_min_balance(error, || txid);
            // go applies each member fully (programs included) BEFORE its
            // `checkMinBalance`: an earlier member's apply failure, or this
            // member's own, is what go reports. Settle it with a dry run of
            // the real apply, like every other precheck failure.
            let reject = GroupReject {
                error,
                member: Some(member),
                after_apply: true,
                creditable: None,
                txids: txids.clone(),
            };
            if let Err(error) = self.resolve_precheck_rejection(txgroup, reject, &[]) {
                // Rollback overlay and fees (go's child cow is dropped).
                self.overlay.restore(checkpoint);
                self.fees_collected = fees_collected_checkpoint;
                return Err(error);
            }
            // `Ok`: the real apply accepts the group (the cheap overlay does
            // not model what made it dip), so it is admitted as go admits it.
        }

        // ── Real apply against the pending state (issue #1776) ───────
        // go's pool admits a group by running it through the pending block
        // evaluator (`ingest` -> `pendingBlockEvaluator.TransactionGroup`),
        // i.e. the real apply with AVM execution on top of every group
        // already pending. The cheap overlay checks above cannot see
        // "cannot close: outstanding assets", a call to a deleted app, a
        // failing inner transaction or a rejecting program; this can.
        // Evaluated once here; the result also feeds the ApplyData of the
        // proposed block.
        match self.exec_group(&stibs, &txids) {
            // The evaluated fees include inner-transaction fees (issue #1908).
            Ok(Some(fees)) => {
                self.fees_collected = fees_collected_checkpoint.saturating_add(fees);
            }
            Ok(None) => {
                // Issue #2246: the evaluator turned incomplete during THIS
                // group (stale base, spent budget): it was validated as a
                // complete one, so nothing is tracked yet, and its calls were
                // admitted without the real apply. What they reference may be
                // credited by inner transactions: unknown, as for any
                // unmodelled call.
                if !was_incomplete && self.exec.as_ref().is_some_and(|exec| exec.incomplete) {
                    for stx in txgroup {
                        moves.unknown.extend(Self::app_call_references(&stx.txn));
                    }
                }
            }
            Err(e) => {
                self.overlay.restore(checkpoint);
                self.fees_collected = fees_collected_checkpoint;
                return Err(e);
            }
        }
        let group_fees = self.fees_collected - fees_collected_checkpoint;
        if let Some(exec) = self.exec.as_mut() {
            exec.groups.push(ExecGroup {
                start: self.included_txns.len(),
                len: stibs.len(),
                fees: group_fees,
                txids: Some(txids),
            });
        }

        if let (Some(sender), Some(exec)) = (degraded_sender, self.exec.as_mut()) {
            exec.degraded_senders.insert(sender);
            exec.degraded_senders
                .extend(moves.credited_senders.iter().copied());
        }
        if let Some(exec) = self.exec.as_mut() {
            // `validate_group`'s `Arc` clone is gone, so this does not copy.
            Arc::make_mut(&mut exec.unknown_balances).extend(moves.unknown.drain(..));
        }

        // All checks passed — commit the STIB data and byte counts.
        self.txn_bytes += exact_bytes;
        self.included_txns.extend(stibs);

        Ok(())
    }
}

impl algo_pool::traits::BlockEvaluator for SimpleBlockEvaluator {
    fn round(&self) -> Round {
        self.hdr.round
    }

    fn pay_set_size(&self) -> usize {
        self.included_txns.len()
    }

    fn test_transaction_group(
        &self,
        txgroup: &[algo_types::SignedTransaction],
    ) -> Result<(), algo_error::AlgoError> {
        // go's `TestTransactionGroup` (issue #2184): the group size and every
        // member's well-formedness, then per member `Alive` and `checkDup`
        // against the unmodified state, which includes the pending block (the
        // overlay) and the LEDGER (its lease table and txtail, read live), and
        // that member's group-ID consistency. No signature and no fee is
        // checked: the gossip handler calls this before verifying anything.
        // It mutates nothing. The signatures, group fees, balance, authorizer
        // and apply checks run in `transaction_group` when the group is
        // actually admitted.
        //
        // LOCK ORDER: this takes the ledger mutex (once per group). Never call
        // it, or `transaction_group`, while holding the ledger mutex.
        self.validate_group_stateless(txgroup)
    }

    fn transaction_group(
        &mut self,
        txgroup: &[algo_types::SignedTransaction],
    ) -> Result<(), algo_error::AlgoError> {
        self.admit_traced(txgroup, false)
    }

    fn transaction_group_verified(
        &mut self,
        txgroup: &[algo_types::SignedTransaction],
    ) -> Result<(), algo_error::AlgoError> {
        self.admit_traced(txgroup, true)
    }

    fn verification_header(&self) -> algo_pool::traits::VerificationHeader {
        algo_pool::traits::VerificationHeader {
            current_protocol: self.hdr.current_protocol.clone(),
            fee_sink: self.hdr.fee_sink,
            rewards_pool: self.hdr.rewards_pool,
        }
    }

    fn generate_block(
        &mut self,
        voting_accounts: &[algo_types::Address],
    ) -> Result<algo_types::Block, algo_error::AlgoError> {
        // Authoritative evaluation of the candidate payset (issue #1776):
        // only groups the real apply accepts are proposed, and the payset
        // carries the ApplyData that apply produced (closing amounts,
        // rewards, created ids, eval deltas), exactly like go's
        // `GenerateBlock` output. Falls back to the legacy "included as
        // admitted" behavior only for an evaluator without exec state.
        // The proposer's own participating addresses are never listed as
        // expired or absent (go `partAddrs`).
        let own_addresses: std::sync::Arc<std::collections::HashSet<algo_types::Address>> =
            std::sync::Arc::new(voting_accounts.iter().copied().collect());
        let (payset, txn_count) = self.finalize_payset(&own_addresses)?;
        // The header's `StateProofTracking.NextRound` is what the payset's
        // state proof transactions leave behind, not the template's
        // (previous-round) value: go reads it from the cow at `endOfBlock`
        // (issue #1791). Taken from the scratch apply, not recomputed here.
        // `None` (unknown) keeps the template; `Some` replaces the type-0
        // entry's NextRound in place. Without exec state the value is derived
        // from the payset's state proof transactions.
        let next_round = match self.exec.as_ref() {
            Some(exec) => exec.final_state_proof_next,
            None => {
                // Production evaluators always carry exec state. Without it
                // nothing evaluated the payset, so a state proof cannot be
                // proposed (a second implementation of its effect here could
                // drift from `apply_state_proof`): fail closed.
                if payset.iter().any(|s| s.txn.txn_type == "stpf") {
                    return Err(algo_error::AlgoError::Ledger {
                        message: "cannot propose a state proof transaction without \
                                  evaluator state"
                            .to_string(),
                    });
                }
                None
            }
        };
        // `None` (no state proof applied) keeps the template; `Some` replaces
        // the type-0 entry's NextRound in place (zero handling lives in
        // `with_state_proof_next_round`).
        let state_proof_tracking = match next_round {
            Some(next) => algo_ledger::block_header::with_state_proof_next_round(
                &self.hdr.state_proof_tracking,
                next,
            ),
            None => self.hdr.state_proof_tracking.clone(),
        };

        // The proposer payout (go `endOfBlock` -> `proposerPayout()`, issue
        // #1794): `min(Percent% of FeesCollected + Bonus, fee sink available)`.
        // Agreement zeroes it in `finish_block` when the proposer turns out
        // ineligible. The sink's available balance is the post-payset value
        // the scratch apply saw; with nothing evaluated (empty payset, or no
        // exec state) it is read from the ledger tip plus the fees the payset
        // pays into the sink.
        let fee_sink_available = match self.exec.as_ref().and_then(|e| e.final_fee_sink_available) {
            Some(v) => v,
            None => {
                let ledger = self
                    .ledger
                    .lock()
                    .map_err(|e| algo_error::AlgoError::Ledger {
                        message: format!("ledger lock poisoned: {e}"),
                    })?;
                // The balances are only meaningful at the evaluator's base
                // round (`hdr.round - 1`). If the tip moved the proposal is
                // stale anyway; a lower payout is always accepted, so claim
                // nothing.
                let sink = self.hdr.fee_sink;
                let touches_sink = payset.iter().any(|stx| {
                    stx.txn.sender == sink
                        || stx.txn.receiver == sink
                        || stx.txn.close_remainder_to == sink
                });
                if ledger.current_round().0.saturating_add(1) != self.hdr.round.0 {
                    debug!(
                        tip = ledger.current_round().0,
                        round = self.hdr.round.0,
                        "ledger tip is not the evaluator base round; proposing payout 0"
                    );
                    0
                } else if touches_sink {
                    // Without exec state the sink's post-payset balance is
                    // unknown beyond the fees; a payset transaction that
                    // moves the sink (sender, receiver, close-to) makes the
                    // fees-only estimate wrong. Fail safe: payout 0.
                    debug!("payset touches the fee sink; proposing payout 0");
                    0
                } else {
                    algo_ledger::block_header::fee_sink_available(
                        &*ledger,
                        &sink,
                        self.fees_collected,
                    )
                }
            }
        };
        // go errors when `incentive + Bonus` overflows, failing block
        // generation outright (so the node does not propose this round). A
        // payout of 0 would not be a safe substitute: the node's own
        // validator (`validateForPayouts`) is the same function go runs.
        let proposer_payout = algo_ledger::block_header::proposer_payout(
            &self.consensus_params,
            self.fees_collected,
            self.hdr.bonus,
            fee_sink_available,
        )
        .map_err(|e| algo_error::AlgoError::Ledger {
            message: e.to_string(),
        })?;

        // The expired / absent participation lists (issues #526, #845, #1795).
        // Mirrors go's `generateKnockOfflineAccountsList`, which runs in
        // `endOfBlock` over the state AFTER the payset: the final scratch
        // apply computed them there. With no payset evaluated (empty payset,
        // or no exec state) the post-payset state is the ledger tip.
        // Without them a self-produced block never expires or suspends
        // anyone, and lists taken from the pre-block state can name an
        // account the payset closed, renewed or re-registered, which the
        // validating apply rejects. Nodes are free to propose any valid
        // subset; a lower or empty list is always accepted.
        //
        // A NON-empty payset with no scratch result (store cannot roll back,
        // transient failure, legacy path without exec state): the tip is not
        // the post-payset state, but accounts the payset does not touch (and
        // that are not the proposer's own) are unaffected by it, so the tip
        // lists filtered to those are valid. A payset whose effects cannot be
        // bounded (application calls: inner transactions) or a tip that is not
        // this block's parent gets empty lists, which are always valid.
        let lists = match self
            .exec
            .as_ref()
            .and_then(|e| e.final_knock_offline.clone())
        {
            Some(lists) => lists,
            None => {
                let touched = if payset.is_empty() {
                    Some(Vec::new())
                } else {
                    algo_ledger::apply::payset_touched_addresses_bounded(&payset)
                };
                match touched {
                    None => algo_ledger::apply::KnockOfflineLists::default(),
                    Some(touched) => {
                        let ledger =
                            self.ledger
                                .lock()
                                .map_err(|e| algo_error::AlgoError::Ledger {
                                    message: format!("ledger lock poisoned: {e}"),
                                })?;
                        if ledger.current_round().0.saturating_add(1) != self.hdr.round.0 {
                            algo_ledger::apply::KnockOfflineLists::default()
                        } else {
                            // Own addresses plus everything the payset touched,
                            // built once (borrowed as is when nothing was touched).
                            let extended;
                            let exclude: &std::collections::HashSet<algo_types::Address> =
                                if touched.is_empty() {
                                    &own_addresses
                                } else {
                                    let mut set = (*own_addresses).clone();
                                    set.extend(touched);
                                    extended = set;
                                    &extended
                                };
                            algo_ledger::apply::knock_offline_lists(
                                &*ledger,
                                self.hdr.round.0,
                                &self.consensus_params,
                                exclude,
                                &[],
                            )
                        }
                    }
                }
            }
        };
        let expired = (!lists.expired.is_empty()).then_some(lists.expired);
        let absent = (!lists.absent.is_empty()).then_some(lists.absent);

        // Build the block from `header_block(&self.hdr)` (ALL header fields),
        // then overriding the computed fields (txn_counter, commitments,
        // payset). This ensures fee_sink, rewards_pool, rewards_level,
        // rewards_rate, rewards_residue, rewards_recalculation_round,
        // proposer, and all other header fields are preserved.
        let mut block = algo_types::Block {
            txn_counter: self.hdr.txn_counter.saturating_add(txn_count),
            fees_collected: self.fees_collected,
            expired_participation_accounts: expired,
            absent_participation_accounts: absent,
            // CongestionTax was already advanced from prev round's Load/Tax by
            // make_next_block_header (go's MakeBlock → NextCongestionTax).
            // Load, however, depends on THIS round's own final payset size, so
            // it can only be computed now that self.txn_bytes reflects every
            // included transaction (with its ApplyData) — mirrors go's
            // `endOfBlock`: `if eval.proto.LoadTracking {
            // eval.block.BlockHeader.Load = ComputeLoad(eval.blockTxBytes,
            // eval.proto.MaxTxnBytesPerBlock) }`. Uses the raw consensus
            // MaxTxnBytesPerBlock (not the possibly smaller caller-provided
            // `self.max_txn_bytes`), matching go.
            load: if self.consensus_params.load_tracking {
                algo_ledger::compute_load(
                    self.txn_bytes as u64,
                    self.consensus_params.max_txn_bytes_per_block,
                )
            } else {
                0
            },
            payset,
            state_proof_tracking,
            proposer_payout,
            ..header_block(&self.hdr)
        };

        algo_validate::payset_commit(&block, None)
            .map_err(|message| algo_error::AlgoError::Eval { message })?
            .store(&mut block);
        if let Some(traced) = self.traced.as_mut() {
            traced.generated(&block);
        }
        Ok(block)
    }

    fn reset_txn_bytes(&mut self) -> usize {
        std::mem::take(&mut self.txn_bytes)
    }

    fn restore_txn_bytes(&mut self, txn_bytes: usize) {
        self.txn_bytes = txn_bytes;
    }

    /// `transaction_group` runs go's `checkDup` per member (issue #2130), also
    /// when the real apply gave up (`exec.incomplete`): the pending txids and
    /// leases live in the cheap overlay, which every admitted group updates, and
    /// a rebuilt evaluator gets them back when the pool re-feeds its pending
    /// groups (`a_pending_txid_is_still_a_duplicate_after_the_pool_recomputes`,
    /// `an_incomplete_evaluator_still_rejects_a_pending_duplicate`). So the
    /// pool's own duplicate pass has nothing to add, in any state.
    fn checks_duplicates(&self) -> bool {
        true
    }
}

/// Whether go serves the HTTP block route: `EnableBlockService` from
/// `config.json`, or a `NetAddress`, which go's `enrichNetworkingConfig`
/// (`config/config.go:170-172`) turns into `EnableBlockService = true`
/// (issue #2745). In P2P-only mode go's `NetAddress` is the P2P listen
/// address; otherwise it is the WS listen address.
fn go_enables_block_service(
    enable_block_service: bool,
    p2p_only: bool,
    ws_listen_address: Option<&str>,
    p2p_listen_address: Option<&str>,
) -> bool {
    let net_address = if p2p_only {
        p2p_listen_address
    } else {
        ws_listen_address
    };
    enable_block_service || net_address.is_some_and(|a| !a.is_empty())
}

/// The HTTP routers a P2P node serves over `/algorand-http/1.0.0`
/// (`/http/1.1`), as go's `node/node.go:300-302` registers them on the P2P
/// network (issue #2745): `MakeBlockService` adds `/v1/{genesisID}/block/
/// {round}` only when `EnableBlockService` is true (`rpcs/blockService.go:
/// 147`), `MakeLedgerService` adds the catchpoint path when it is enabled,
/// and `RegisterTxService` always adds the tx-sync path.
fn p2p_http_routers(
    enable_block_service: bool,
    block_service: &BlockService,
    catchpoint_service: Option<&CatchpointService>,
    tx_sync_service: &algo_network::TxSyncService,
) -> Vec<axum::Router> {
    let mut routers = Vec::with_capacity(3);
    if enable_block_service {
        routers.push(block_service.http_router());
    }
    if let Some(service) = catchpoint_service {
        routers.push(service.http_router());
    }
    routers.push(tx_sync_service.http_router());
    routers
}

/// A minimal `PoolLedger` that wraps `SqliteLedger` behind a `Mutex`.
///
/// The `TransactionPool` requires an `Arc<dyn PoolLedger>`, so we provide
/// this thin adapter that delegates to the same SQLite ledger used by the
/// agreement bridges. Reused by `node start --dev` (TASK-264) so its
/// consensus-critical `start_evaluator` (next-round header advance) is not
/// duplicated.
/// Adapter exposing the participation node's ledger to the gossip
/// [`BlockService`], so a Rust node that listens for inbound gossip can serve
/// `/v{n}/{genesisID}/block/{round}` and `UniEnsBlockReq` like a Go relay.
///
/// Before issue #478 only `algod-rust relay` registered a block service, so a
/// Rust node started with `participate --listen-address ... --relay-messages`
/// (the relay role in the #100 stress topology) answered every block request
/// with a 404 / request timeout: Go peers could not catch up from it, and
/// neither could other Rust nodes.
struct ParticipateBlockService {
    ledger: Arc<Mutex<SqliteLedger>>,
}

impl LedgerForBlockService for ParticipateBlockService {
    fn encoded_block_cert(&self, round: u64) -> Result<(Vec<u8>, Vec<u8>), BlockServiceError> {
        let ledger = self
            .ledger
            .lock()
            .map_err(|_| BlockServiceError::BlockNotAvailable {
                round,
                latest_round: None,
            })?;
        let latest = ledger.current_round().0;

        let block_data = ledger
            .get_block_data(round)
            .map_err(|_| BlockServiceError::BlockNotAvailable {
                round,
                latest_round: Some(latest),
            })?
            .ok_or(BlockServiceError::BlockNotAvailable {
                round,
                latest_round: Some(latest),
            })?;

        let cert_data = ledger
            .get_block_cert(round)
            .map_err(|_| BlockServiceError::BlockNotAvailable {
                round,
                latest_round: Some(latest),
            })?
            .unwrap_or_default();

        Ok((block_data, cert_data))
    }

    fn latest_round(&self) -> u64 {
        self.ledger.lock().map(|l| l.current_round().0).unwrap_or(0)
    }
}

/// Adapts a catchpoint directory on disk to [`LedgerForCatchpointService`]
/// (issue #955), mirroring `relay.rs`'s identical `CatchpointFileLedger`.
struct ParticipateCatchpointService {
    dir: std::path::PathBuf,
}

impl LedgerForCatchpointService for ParticipateCatchpointService {
    fn catchpoint_file_bytes(&self, round: u64) -> Result<Vec<u8>, CatchpointServiceError> {
        use std::io::Read;

        let mut stream = get_catchpoint_stream(&self.dir, round).map_err(|e| match e {
            CatchpointError::NotFound(round) => CatchpointServiceError::NotFound { round },
            other => CatchpointServiceError::Internal(other.to_string()),
        })?;
        let mut bytes = Vec::new();
        stream
            .read_to_end(&mut bytes)
            .map_err(|e| CatchpointServiceError::Internal(e.to_string()))?;
        Ok(bytes)
    }
}

pub(crate) struct PoolLedgerAdapter {
    ledger: Arc<Mutex<SqliteLedger>>,
    /// Single-entry header cache: `block_hdr`/`consensus_params` are
    /// called for the latest round on every pool ingest; a committed
    /// round's header is immutable, so caching the last one read is
    /// trivially coherent.
    hdr_cache: Mutex<Option<(u64, BlockHeader)>>,
    /// `MaxTxnLife` of the last protocol seen by `contains_confirmed_txid`,
    /// so the per-submission duplicate check never clones a
    /// `ConsensusParams` (issue #2125).
    max_txn_life_cache: Mutex<Option<(String, u64)>>,
    /// Issue #1017: cache of recently-verified transaction groups, shared
    /// across every `BlockEvaluator` this adapter creates via
    /// `start_evaluator` -- one node-wide cache, exactly like go's single
    /// `VerifiedTransactionCache` shared between the tx handler and the
    /// block evaluator (`node/node.go`'s `MakeFull`).
    verified_txn_cache: Arc<algo_validate::VerifiedTransactionCache>,
    /// `EnableDeveloperAPI`: go's pool then has a tracer of its own, and the
    /// ledger's does not see the pending block.
    developer_api: bool,
}

/// Cache sizing mirrors go's default (`config.go`'s
/// `TxPoolSize` * a small multiplier is roughly how go-algorand's node.go
/// wires it up); a few thousand entries comfortably covers a block's worth
/// of gossip traffic without unbounded growth. Real node-startup call
/// sites now size the cache from `config.json`'s
/// `VerifiedTranscationsCacheSize` (issue #1149) via
/// [`PoolLedgerAdapter::with_verified_txn_cache_size`] instead; this
/// constant remains [`PoolLedgerAdapter::new`]'s default for tests that
/// don't care about the exact capacity.
#[cfg(test)]
const VERIFIED_TXN_CACHE_SIZE: usize = 5000;

/// Builds a [`PoolConfig`] from `config.json`'s `TxPoolSize`,
/// `TxPoolExponentialIncreaseFactor`, and `ProposalAssemblyTime` (issue
/// #1149), leaving every other `PoolConfig` field at
/// [`PoolConfig::default`]'s value (no other field is `Local`-configurable
/// yet). Shared by `node start` and `participate` so both real-node
/// startup paths honor the same overrides.
pub(crate) fn pool_config_from_local(local: &algo_config::Local) -> PoolConfig {
    PoolConfig {
        pool_size: local.tx_pool_size.max(0) as usize,
        exponential_increase_factor: local.tx_pool_exponential_increase_factor,
        proposal_assembly_time: Duration::from_nanos(local.proposal_assembly_time.max(0) as u64),
        ..PoolConfig::default()
    }
}

/// The limiter settings that go refuses to start with (`MakeTxHandler`,
/// `data/txHandler.go`).
fn check_tx_backlog_limits(cfg: &algo_config::Local) -> anyhow::Result<()> {
    let app = cfg.enable_tx_backlog_app_rate_limiting;
    if !app && !cfg.enable_tx_backlog_rate_limiting {
        return Ok(());
    }
    for (name, pct) in [
        (
            "TxBacklogRateLimitingCongestionPct",
            cfg.tx_backlog_rate_limiting_congestion_pct,
        ),
        (
            "TxBacklogAppRateLimitingCongestionPct",
            cfg.tx_backlog_app_rate_limiting_congestion_pct,
        ),
    ] {
        if !(0..=100).contains(&pct) {
            anyhow::bail!("invalid value for {name}: {pct}");
        }
    }
    if app && cfg.tx_backlog_app_tx_rate_limiter_max_size == 0 {
        anyhow::bail!("invalid value for TxBacklogAppTxRateLimiterMaxSize: 0. App rate limiter enabled with zero size");
    }
    Ok(())
}

/// Computes the capacity passed to
/// [`algo_network::TxTagHandler::with_backlog_queue`] from `config.json`'s
/// `TxBacklogSize`/`TxBacklogReservedCapacityPerPeer`/
/// `EnableTxBacklogRateLimiting` (issue #1190), mirroring go-algorand's
/// `MakeTxHandler` exactly:
///
/// ```go
/// // data/txHandler.go:154-158
/// txBacklogSize := opts.Config.TxBacklogSize
/// if opts.Config.EnableTxBacklogRateLimiting {
///     txBacklogSize += (opts.Config.IncomingConnectionsLimit * opts.Config.TxBacklogReservedCapacityPerPeer)
/// }
/// ```
///
/// This ports the queue-*sizing* half of go's behavior: when
/// `EnableTxBacklogRateLimiting` is set, the base `TxBacklogSize` is
/// widened by `IncomingConnectionsLimit * TxBacklogReservedCapacityPerPeer`
/// extra room, exactly as go computes its own `backlogQueue` channel
/// capacity. The other half of what `EnableTxBacklogRateLimiting` gates in
/// go — `util.NewElasticRateLimiter`'s per-peer *reservation/fairness*
/// guarantee (`data/txHandler.go:189-199`) — is a separate mechanism, now
/// built as [`algo_network::TxBacklogPeerLimiter`] (issue #1195) and wired
/// alongside this capacity into the node's `TxTagHandler`, gated by the same
/// `enable_tx_backlog_rate_limiting` flag; see that struct's module doc for
/// the full design.
pub(crate) fn tx_backlog_queue_capacity_from_local(local: &algo_config::Local) -> usize {
    let mut capacity = local.tx_backlog_size.max(0) as usize;
    if local.enable_tx_backlog_rate_limiting {
        capacity = capacity.saturating_add(
            (local.incoming_connections_limit.max(0) as usize)
                .saturating_mul(local.tx_backlog_reserved_capacity_per_peer.max(0) as usize),
        );
    }
    capacity
}

/// Resolves `POST /v2/transactions/async`'s admission-window capacity
/// (issue #1190): `config.json`'s `TxBacklogSize` is the single source of
/// truth, with `[rest].async_backlog_size` (`RestConfig::async_backlog_size`)
/// as an explicit, REST-server-specific override layered on top when set.
pub(crate) fn resolve_async_backlog_size(
    rest_override: Option<usize>,
    local: &algo_config::Local,
) -> usize {
    rest_override.unwrap_or(local.tx_backlog_size.max(0) as usize)
}

impl PoolLedgerAdapter {
    /// Wrap a shared ledger as a pool ledger, at the built-in default
    /// verified-transaction-cache capacity. Real node-startup call sites
    /// use [`Self::with_verified_txn_cache_size`] directly so
    /// `config.json`'s `VerifiedTranscationsCacheSize` (issue #1149) can
    /// override it; this constructor remains for tests that don't care
    /// about the exact capacity.
    #[cfg(test)]
    pub(crate) fn new(ledger: Arc<Mutex<SqliteLedger>>) -> Self {
        Self::with_verified_txn_cache_size(ledger, VERIFIED_TXN_CACHE_SIZE)
    }

    /// Wrap a shared ledger as a pool ledger, using an explicit
    /// verified-transaction-cache capacity instead of the built-in
    /// [`VERIFIED_TXN_CACHE_SIZE`] default. Wired at node startup from
    /// `config.json`'s `VerifiedTranscationsCacheSize` (issue #1149) — see
    /// `algo_config::Local`'s `VERIFIED_TRANSCATIONS_CACHE_SIZE` doc
    /// comment.
    pub(crate) fn with_verified_txn_cache_size(
        ledger: Arc<Mutex<SqliteLedger>>,
        cache_size: usize,
    ) -> Self {
        Self {
            ledger,
            hdr_cache: Mutex::new(None),
            max_txn_life_cache: Mutex::new(None),
            verified_txn_cache: Arc::new(algo_validate::VerifiedTransactionCache::new(cache_size)),
            developer_api: false,
        }
    }

    /// The adapter of a node with this configuration.
    pub(crate) fn for_node(ledger: Arc<Mutex<SqliteLedger>>, cfg: &algo_config::Local) -> Self {
        let cache_size = cfg.verified_transcations_cache_size.max(0) as usize;
        Self {
            developer_api: cfg.enable_developer_api,
            ..Self::with_verified_txn_cache_size(ledger, cache_size)
        }
    }
}

impl algo_pool::traits::PoolLedger for PoolLedgerAdapter {
    fn pin_verified(&self, tx_group: &[algo_types::SignedTransaction]) {
        if let Err(e) = self.verified_txn_cache.pin(tx_group) {
            info!("unable to pin transaction: {e}");
        }
    }

    fn update_pinned_verified(&self, pending: &HashMap<Digest, algo_types::SignedTransaction>) {
        // go ignores the error: a group not in the cache is verified again.
        let _ = self.verified_txn_cache.update_pinned(pending);
    }

    fn latest(&self) -> Round {
        self.ledger
            .lock()
            .map(|l| l.current_round())
            .unwrap_or(Round(0))
    }

    fn block_hdr(&self, round: Round) -> Result<algo_types::BlockHeader, algo_error::AlgoError> {
        // Fast path: a committed round's header never changes, so the
        // last header read can be reused without touching SQLite. Mirrors
        // go's in-memory block-header caching in its ledger trackers
        // (`ledger/txtail.go` keeps `blockHeaderData` in memory for the
        // recent window and serves `BlockHdr` from it).
        if let Ok(cache) = self.hdr_cache.lock() {
            if let Some((cached_round, hdr)) = cache.as_ref() {
                if *cached_round == round.0 {
                    return Ok(hdr.clone());
                }
            }
        }
        let ledger = self
            .ledger
            .lock()
            .map_err(|e| algo_error::AlgoError::Ledger {
                message: format!("ledger lock poisoned: {e}"),
            })?;
        let hdr_data = ledger
            .get_block_header_data(round.0)
            .map_err(|e| algo_error::AlgoError::Ledger {
                message: format!("block_hdr({}) read error: {e}", round.0),
            })?
            .ok_or_else(|| algo_error::AlgoError::Ledger {
                message: format!("no block header data for round {}", round.0),
            })?;
        let hdr = BlockHeader::decode_from_bytes(&hdr_data).map_err(|e| {
            algo_error::AlgoError::Ledger {
                message: format!("block_hdr({}) decode error: {e}", round.0),
            }
        })?;
        if let Ok(mut cache) = self.hdr_cache.lock() {
            *cache = Some((round.0, hdr.clone()));
        }
        Ok(hdr)
    }

    fn consensus_params(
        &self,
        round: Round,
    ) -> Result<algo_types::ConsensusParams, algo_error::AlgoError> {
        let hdr = self.block_hdr(round)?;
        algo_types::consensus::consensus_params_for_version(&hdr.current_protocol).ok_or_else(
            || algo_error::AlgoError::Ledger {
                message: format!(
                    "unknown protocol version '{}' in block header for round {}",
                    hdr.current_protocol, round.0
                ),
            },
        )
    }

    fn contains_confirmed_txid(&self, txid: algo_types::Digest) -> bool {
        // Mirrors go's ledger txtail duplicate check (`ledger/txtail.go`'s
        // `checkDup`): consult the recent-history window (the active
        // protocol's `MaxTxnLife`) — a transaction older than that can never
        // be a live duplicate (its own `last_valid` would already have
        // expired).
        //
        // Like go's `txTail` tracker, the window lives in memory: the
        // ledger's own `TxTailDupCache` (`txtail_contains_txid`), shared
        // with simulate (issue #2125), loaded from the txtail rows once and
        // advanced incrementally as blocks commit. Re-reading and decoding
        // every txtail blob per submission (~1.9 ms/call at 100 rounds × 420
        // txns, measured) was the dominant CPU sink in the issue #100 stress
        // bench.
        let Ok(ledger) = self.ledger.lock() else {
            return false;
        };
        let max_txn_life = {
            let mut cached = self
                .max_txn_life_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match cached.as_ref() {
                Some((protocol, life)) if protocol == ledger.protocol() => *life,
                _ => {
                    let life =
                        algo_types::consensus::consensus_params_for_version(ledger.protocol())
                            .map_or(algo_ledger::txtail_cache::LOOKBACK_ROUNDS, |p| {
                                p.max_txn_life
                            });
                    *cached = Some((ledger.protocol().to_string(), life));
                    life
                }
            }
        };
        // Allocation-free on `SqliteLedger` (`TxTailDupCache::contains_within`).
        ledger.txtail_contains_txid(&txid, max_txn_life)
    }

    fn start_evaluator(
        &self,
        hdr: algo_types::BlockHeader,
        payset_hint: usize,
        max_txn_bytes_per_block: usize,
    ) -> Result<Box<dyn algo_pool::traits::BlockEvaluator>, algo_error::AlgoError> {
        self.start_simple_evaluator(hdr, payset_hint, max_txn_bytes_per_block)
            .map(|mut e| {
                if !self.developer_api {
                    self.trace(&mut e);
                }
                Box::new(e) as Box<dyn algo_pool::traits::BlockEvaluator>
            })
    }

    fn start_empty_evaluator(
        &self,
        hdr: algo_types::BlockHeader,
    ) -> Result<Box<dyn algo_pool::traits::BlockEvaluator>, algo_error::AlgoError> {
        let mut evaluator = self.start_simple_evaluator(hdr, 0, 0)?;
        self.trace(&mut evaluator);
        Ok(Box::new(evaluator))
    }

    fn state_proof_verification_context(
        &self,
        last_round_in_interval: Round,
    ) -> Option<(u64, u32)> {
        self.state_proof_verification_context_impl(last_round_in_interval)
    }
}

impl PoolLedgerAdapter {
    /// Lets the ledger's tracer of group deltas, if any, follow `evaluator`.
    fn trace(&self, evaluator: &mut SimpleBlockEvaluator) {
        let tracer = self.ledger.lock().ok();
        let Some(tracer) = tracer.and_then(|l| l.group_delta_tracer().cloned()) else {
            return;
        };
        // go's `MakeBlock`: the others are there once a block is made.
        let mut block = algo_types::Block {
            txn_counter: 0,
            state_proof_tracking: None,
            ..header_block(&evaluator.hdr)
        };
        if let Ok(commitments) = algo_validate::payset_commit(&block, None) {
            commitments.store(&mut block);
        }
        evaluator.traced = Some(TracedEval::of_pending(tracer, &block));
    }

    /// The concrete evaluator behind `PoolLedger::start_evaluator`.
    fn start_simple_evaluator(
        &self,
        hdr: algo_types::BlockHeader,
        _payset_hint: usize,
        max_txn_bytes_per_block: usize,
    ) -> Result<SimpleBlockEvaluator, algo_error::AlgoError> {
        // `hdr` is the PREVIOUS (committed) block header. go's
        // `StartEvaluator` evaluates the new block (its `NextRewardsState`,
        // the pool's `MinBalance`, every transaction) under
        // `config.Consensus[hdr.CurrentProtocol]` of the block `MakeBlock`
        // built, i.e. after the upgrade switch when one is due at this round
        // (issue #2118), and returns `protocol.Error` for an unknown version.
        let next_protocol = algo_ledger::next_block_protocol(&hdr)?;
        let consensus_params = algo_types::consensus::consensus_params_for_version(&next_protocol)
            .ok_or_else(|| algo_error::AlgoError::Ledger {
                message: format!("unknown protocol version '{next_protocol}' in block header"),
            })?;

        // Snapshot the committed state at the previous round — evaluation reads
        // balances as of the block we build on. This briefly acquires the mutex,
        // captures lease state, then releases.
        // The first account read below (the rewards-pool balance) is what
        // turns the snapshot's deferred `BEGIN` into a real WAL read mark, so
        // from here until this evaluator is dropped the tracker WAL cannot be
        // reset. `ParticipateAgreementControl::pause` therefore pauses the
        // pool (dropping its evaluator) for the length of a live catchup
        // (issue #1683).
        let mut snapshot = LedgerSnapshot::from_ledger(&self.ledger);

        // Advance the header to the next round, mirroring go's
        // eval.StartEvaluator: read the rewards-pool balance (with pending
        // rewards applied at the previous level) and the total reward units,
        // advance the rewards state, then build the next-round header skeleton.
        // Without this the evaluator would carry the previous header verbatim
        // (wrong round/branch and a stale rewards level).
        let next_round = hdr.round.0 + 1;
        let pool_balance = match snapshot.get_account(&hdr.rewards_pool, &self.ledger) {
            Some(acct) => algo_ledger::rewards::balance_with_rewards(&acct, hdr.rewards_level)?,
            None => 0,
        };
        let (total_reward_units, voters_tracking) = {
            let l = self
                .ledger
                .lock()
                .map_err(|e| algo_error::AlgoError::Ledger {
                    message: format!("ledger lock poisoned: {e}"),
                })?;
            // Issue #780: resolve the voters snapshot cache for the block
            // being built -- (voters_commitment, online_total_weight) for
            // the header's "spt" map, or (vec![], 0) when `next_round` isn't
            // a StateProofInterval multiple or no snapshot has been recorded
            // yet, exactly like go's `stateProofVotersAndTotal`.
            let voters_tracking = algo_ledger::voters_tracker::expected_voters_tracking(
                &*l,
                next_round,
                &consensus_params,
            )?;
            (l.total_reward_units()?, voters_tracking)
        };
        let prev_rewards = algo_ledger::RewardsState {
            rewards_level: hdr.rewards_level,
            rewards_rate: hdr.rewards_rate,
            rewards_residue: hdr.rewards_residue,
            rewards_recalculation_round: hdr.rewards_recalculation_round.0,
        };
        let rewards = algo_ledger::next_rewards_state(
            prev_rewards,
            next_round,
            &consensus_params,
            pool_balance,
            total_reward_units,
        );
        // Proposer wall-clock time (clamped inside make_next_block_header),
        // matching go's MakeBlock `time.Now()`. Falls back to the previous
        // timestamp if the system clock is before the Unix epoch.
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(hdr.timestamp);
        let next_hdr =
            algo_ledger::make_next_block_header(&hdr, timestamp, rewards, voters_tracking)?;

        // Use the caller-provided byte limit, or the consensus protocol
        // default if the caller passed 0. Take the minimum of the two when
        // both are non-zero, matching Go's behavior.
        let consensus_max = consensus_params.max_txn_bytes_per_block as usize;
        let max_txn_bytes = if max_txn_bytes_per_block == 0 {
            consensus_max
        } else {
            max_txn_bytes_per_block.min(consensus_max)
        };

        let exec = {
            let l = self
                .ledger
                .lock()
                .map_err(|e| algo_error::AlgoError::Ledger {
                    message: format!("ledger lock poisoned: {e}"),
                })?;
            ExecState {
                overlay: algo_ledger::pending_overlay::PendingOverlay::new(&*l),
                template: header_block(&next_hdr),
                groups: Vec::new(),
                spent: Duration::ZERO,
                reconcile_spent: Duration::ZERO,
                reconcile_runs: 0,
                degraded_senders: HashSet::new(),
                unknown_balances: Arc::new(HashSet::new()),
                incomplete: false,
                last_passes: 0,
                final_state_proof_next: None,
                final_fee_sink_available: None,
                final_knock_offline: None,
                lock_hold_max: std::cell::Cell::new(Duration::ZERO),
                lock_acquisitions: std::cell::Cell::new(0),
            }
        };

        Ok(SimpleBlockEvaluator {
            hdr: next_hdr,
            consensus_params,
            included_txns: Vec::new(),
            txn_bytes: 0,
            max_txn_bytes,
            ledger: self.ledger.clone(),
            snapshot,
            overlay: CowOverlay::new(),
            fees_collected: 0,
            verified_txn_cache: Some(self.verified_txn_cache.clone()),
            exec: Some(exec),
            traced: None,
        })
    }

    fn state_proof_verification_context_impl(
        &self,
        last_round_in_interval: Round,
    ) -> Option<(u64, u32)> {
        // Mirrors go's `pool.ledger.GetStateProofVerificationContext`
        // (`data/pools/transactionPool.go:825`): resolve the online total
        // weight and protocol version for the voting round behind
        // `last_round_in_interval`, then look up that version's
        // `StateProofWeightThreshold`. Used only for assemble-block
        // telemetry (`getStateProofStats`'s `ProvenWeight`); any failure
        // (poisoned lock, no tracked/header context, unknown protocol)
        // yields `None` so the caller falls back to omitting the stat,
        // same as go's `err != nil` early-return leaving `ProvenWeight: 0`.
        let ledger = self.ledger.lock().ok()?;
        let (online_total_weight, version) =
            algo_ledger::apply_stateproof::state_proof_verification_context_weight_and_version(
                &*ledger,
                last_round_in_interval.0,
            )
            .ok()?;
        let params = algo_types::consensus::consensus_params_for_version(&version)?;
        Some((online_total_weight, params.state_proof_weight_threshold))
    }
}

// ---------------------------------------------------------------------------
// Pool block follower.
// ---------------------------------------------------------------------------

/// Minimal read view over committed blocks, used by [`run_pool_block_follower`]
/// so its catch-up logic can be unit tested without a full `SqliteLedger` +
/// genesis setup.
///
/// `None` from either method means "not available right now" (block not yet
/// readable, or the underlying store is gone) — the follower must retry
/// rather than treat it as "nothing to do".
trait CommittedBlockSource: Send + Sync {
    /// The highest committed round, or `None` if the source is unavailable
    /// (e.g. a poisoned lock), in which case the follower should stop.
    fn current_round(&self) -> Option<u64>;

    /// The full block committed at `round`, or `None` if it isn't readable
    /// yet (including transient errors) — the caller must not advance past
    /// this round on `None`.
    fn get_block(&self, round: u64) -> Option<algo_types::Block>;
}

impl CommittedBlockSource for Arc<Mutex<SqliteLedger>> {
    fn current_round(&self) -> Option<u64> {
        self.lock().ok().map(|l| l.current_round().0)
    }

    fn get_block(&self, round: u64) -> Option<algo_types::Block> {
        let l = self.lock().ok()?;
        let bytes = match l.get_block_data(round) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => return None,
            Err(e) => {
                warn!(round, error = %e, "pool follower: could not read committed block");
                return None;
            }
        };
        drop(l);
        match algo_types::Block::decode_from_bytes(&bytes) {
            Ok(b) => Some(b),
            Err(e) => {
                warn!(round, error = %e, "pool follower: could not decode committed block");
                None
            }
        }
    }
}

/// Drive `pool.on_new_block()` for every block committed to the ledger.
///
/// Mirrors go-algorand's ledger block listener (`node.go`'s `blockListener`),
/// which `ledger.go`'s tracker-commit path invokes synchronously for *every*
/// committed round. Here the trigger is `round_advanced`, the same `Condvar`
/// that `AgreementLedgerBridge::ensure_block` notifies immediately after a
/// block commits (see `algo_ledger::agreement_bridge`) — so the pool's
/// pending-block evaluator is rebuilt right after each commit instead of
/// being discovered on a fixed polling cadence.
///
/// Issue #492: the original implementation unconditionally slept for the
/// full `poll_interval` at the *top* of every loop iteration before ever
/// checking the ledger. Under sustained load, round-commit cadence can run
/// faster than `poll_interval`, so by the time the sleep elapsed several
/// rounds had already committed; the drain loop below did catch all of them
/// up, but the *next* sleep started the same fixed-delay race over again
/// against an even busier ledger — so the gap between "ledger round" and
/// "evaluator round" never shrank back to its steady state, it grew with
/// throughput. Waiting on `round_advanced` instead (keeping `poll_interval`
/// only as a bounded fallback for missed/lost notifications, since
/// `ensure_block` notifies *after* releasing its lock) lets this thread
/// react within one wakeup of the commit, independent of round-commit rate.
///
/// This also fixes a silent round-skip in the original loop: it advanced
/// `last_seen` even when the block for that round could not be read back
/// (e.g. a transient decode error), permanently losing that round's
/// `on_new_block` call and leaving the evaluator stuck one round further
/// behind than it needed to be. Now a failed read stops the drain for this
/// tick without advancing `last_seen`, so the same round is retried on the
/// next wakeup.
///
/// `initial_round` (the last round already accounted for, typically the
/// round the pool's evaluator was primed against) is supplied by the
/// caller rather than read from `ledger` here: this function runs inside
/// the follower's own thread, which the OS may not schedule until some
/// arbitrary time after `std::thread::spawn` returns, so deriving it here
/// would race real commits made in that gap and silently treat them as
/// "already seen" without ever calling `on_new_block` for them.
fn run_pool_block_follower<S: CommittedBlockSource>(
    pool: &TransactionPool,
    ledger: &S,
    round_advanced: &std::sync::Condvar,
    stop: &std::sync::atomic::AtomicBool,
    poll_interval: Duration,
    initial_round: u64,
) {
    use std::sync::atomic::Ordering;

    // Paired only with `round_advanced` for `wait_timeout`'s API — it does
    // not, and need not, guard any shared state (see doc comment above on
    // why `ensure_block` can't hand us a mutex whose state transition is
    // safe to rendezvous on).
    let wait_gate = Mutex::new(());

    let mut last_seen = initial_round;

    while !stop.load(Ordering::Relaxed) {
        let latest = match ledger.current_round() {
            Some(r) => r,
            None => break,
        };

        while last_seen < latest {
            let round = last_seen + 1;
            let Some(block) = ledger.get_block(round) else {
                // `round` isn't readable. Two distinct situations produce
                // this: (a) `round` just hasn't been flushed to disk yet
                // (transient — normal steady-state follow, `round` is at or
                // just behind `latest`), or (b) `round`'s history was never
                // written at all because a live catchpoint catchup (issue
                // #1616) jumped the ledger straight from `last_seen` to a
                // much higher `latest` without ever committing the
                // intermediate blocks — a `SqliteLedger` only keeps recent
                // history plus the catchpoint round, so rounds strictly
                // between the old tip and the new one are permanently
                // absent, not just "not yet written".
                //
                // Stepping one round at a time can never recover from (b):
                // `get_block(round)` fails forever, `last_seen` never
                // advances, and the pool's evaluator stays pinned at its
                // pre-catchup round — exactly the observed symptom
                // (`"transaction round window [1, ...] does not cover
                // block round 1"` spamming long after the ledger itself
                // sits at round 65379680+). Distinguish the two cases by
                // checking whether the actual tip block *is* readable: if
                // it is and it's past `round`, this is case (b) — skip
                // straight to it, mirroring how the pool is first primed
                // at node startup (`pool.on_new_block` with a synthetic
                // block; `recompute_block_evaluator` reads
                // `ledger.latest()`/`block_hdr(latest)` directly and
                // ignores the passed block's own fields). If the tip is
                // also unreadable, this is genuinely case (a); keep the
                // original behavior of breaking and retrying next wakeup.
                match ledger.get_block(latest) {
                    Some(tip_block) if latest > round => {
                        let committed_txids = crate::dev_producer::block_txn_ids(&tip_block);
                        warn!(
                            gap_start = round,
                            latest,
                            "pool follower: history gap detected (likely a live \
                             catchpoint catchup) — skipping the pool evaluator \
                             directly to the ledger tip instead of stepping \
                             round by round"
                        );
                        pool.on_new_block(&tip_block, &committed_txids);
                        last_seen = latest;
                        continue;
                    }
                    _ => break,
                }
            };
            let committed_txids = crate::dev_producer::block_txn_ids(&block);
            pool.on_new_block(&block, &committed_txids);
            last_seen = round;
        }

        if stop.load(Ordering::Relaxed) {
            break;
        }

        let guard = wait_gate.lock().expect("wait_gate mutex poisoned");
        let _ = round_advanced.wait_timeout(guard, poll_interval);
    }
}

/// Parse a hex-encoded genesis hash into a 32-byte array.
fn parse_genesis_hash(hex_str: &str) -> anyhow::Result<[u8; 32]> {
    let hex_str = hex_str.trim();
    if hex_str.len() != 64 {
        anyhow::bail!(
            "genesis hash must be 64 hex characters (32 bytes), got {} chars",
            hex_str.len()
        );
    }
    let mut arr = [0u8; 32];
    for i in 0..32 {
        arr[i] = u8::from_str_radix(&hex_str[i * 2..i * 2 + 2], 16)
            .map_err(|e| anyhow::anyhow!("invalid hex in genesis hash at byte {}: {}", i, e))?;
    }
    Ok(arr)
}

/// Resolved on-disk paths for the tracker DB, block DB, and agreement
/// crash-recovery DB, after applying `algo_config::Local`'s per-resource
/// directory overrides (issue #953: `HotDataDir`/`ColdDataDir`/
/// `TrackerDBDir`/`BlockDBDir`/`CrashDBDir`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedResourcePaths {
    pub(crate) tracker_path: PathBuf,
    pub(crate) block_path: PathBuf,
    pub(crate) crash_path: PathBuf,
    /// go `ResolvedGenesisDirs.StateproofGenesisDir`: where the state-proof
    /// worker keeps `stateproof.sqlite` (issue #2681).
    pub(crate) stateproof_dir: PathBuf,
}

/// Resolve where the tracker DB, block DB, and agreement crash-recovery DB
/// should live, given the `--ledger-path` prefix and the loaded
/// `config.json` (`algo_config::Local`).
///
/// Mirrors go-algorand's `Local.EnsureAndResolveGenesisDirs`
/// (`../go-algorand/config/localTemplate.go:897-985`) fallback chain —
/// `TrackerDBDir` falls back to `HotDataDir`, `BlockDBDir` falls back to
/// `ColdDataDir`, `CrashDBDir` falls back to `HotDataDir`, and `HotDataDir`/
/// `ColdDataDir` each fall back to the ledger prefix's own directory —
/// adapted to algod-rust's `<prefix>.tracker.sqlite` /
/// `<prefix>.block.sqlite` / `crash.sqlite` filename layout
/// (`../go-algorand/ledger/ledger.go:327,336`, `node/node.go:305-323`)
/// instead of go's per-resource genesis-ID subdirectory layout: overriding
/// a resource's directory relocates its file but keeps the ledger prefix's
/// basename for the tracker/block pair, and `crash.sqlite`'s fixed name
/// (go's `config.CrashFilename`) for the crash DB.
///
/// Every directory empty (the default, and today's pre-#953 behavior)
/// resolves every path to exactly what `SqliteLedger::open`/the old
/// `open_crash_db` produced: `<ledger_path>.tracker.sqlite`,
/// `<ledger_path>.block.sqlite`, and `crash.sqlite` next to the ledger.
///
/// Pure function: it does not create directories or move files — the caller
/// must `create_dir_all` each resolved parent directory before opening, and
/// runs [`migrate_cold_data_files`] first for go's cold-to-hot move of the
/// crash and stateproof DB files (issue #2642). Other files an operator
/// relocates by reconfiguring stay where they are, as in go.
pub(crate) fn resolve_resource_paths(
    ledger_path: &Path,
    cfg: &algo_config::Local,
) -> ResolvedResourcePaths {
    let prefix = algo_ledger::sqlite::derive_ledger_prefix(ledger_path);
    let root_dir = prefix
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let basename = prefix.file_name().map(|n| n.to_owned());

    fn dir_or(cfg_val: &str, fallback: &Path) -> PathBuf {
        if cfg_val.is_empty() {
            fallback.to_path_buf()
        } else {
            PathBuf::from(cfg_val)
        }
    }

    let hot_dir = dir_or(&cfg.hot_data_dir, &root_dir);
    let cold_dir = dir_or(&cfg.cold_data_dir, &root_dir);
    let tracker_dir = dir_or(&cfg.tracker_db_dir, &hot_dir);
    let block_dir = dir_or(&cfg.block_db_dir, &cold_dir);
    let crash_dir = dir_or(&cfg.crash_db_dir, &hot_dir);
    // go: `StateproofDir`, else `HotDataDir` (`config/localTemplate.go:954-961`).
    let stateproof_dir = dir_or(&cfg.stateproof_dir, &hot_dir);

    let prefix_in = |dir: &Path| -> PathBuf {
        match &basename {
            Some(name) => dir.join(name),
            None => dir.to_path_buf(),
        }
    };

    ResolvedResourcePaths {
        tracker_path: algo_ledger::sqlite::tracker_path_for_prefix(&prefix_in(&tracker_dir)),
        block_path: algo_ledger::sqlite::block_path_for_prefix(&prefix_in(&block_dir)),
        crash_path: crash_dir.join("crash.sqlite"),
        stateproof_dir,
    }
}

/// go `config.CrashFilename` and its SQLite sidecars.
const CRASH_DB_FILES: [&str; 3] = ["crash.sqlite", "crash.sqlite-shm", "crash.sqlite-wal"];
/// go `config.StateProofFileName` and its SQLite sidecars: the state-proof
/// worker's signature database (issue #2681), opened in
/// [`ResolvedResourcePaths::stateproof_dir`].
const STATEPROOF_DB_FILES: [&str; 3] = [
    "stateproof.sqlite",
    "stateproof.sqlite-shm",
    "stateproof.sqlite-wal",
];

/// `filepath.Abs`: the absolute path with `.`/`..` removed lexically.
fn abs_clean(p: &Path) -> std::io::Result<PathBuf> {
    use std::path::Component;
    let abs = std::path::absolute(p)?;
    let mut out = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    Ok(out)
}

/// go `util.MoveFile`: rename, or when that fails (another filesystem) copy to
/// a temporary file next to the destination, rename that into place and remove
/// the source.
fn move_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    if std::fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    let src_meta = std::fs::symlink_metadata(src)?;
    if !src_meta.file_type().is_file() {
        return Err(std::io::Error::other(format!(
            "cannot move source file '{}': it is not a regular file",
            src.display()
        )));
    }
    if let Ok(dst_meta) = std::fs::symlink_metadata(dst) {
        if dst_meta.is_dir() {
            return Err(std::io::Error::other(format!(
                "cannot move source file '{}' to destination '{}': destination is a directory",
                src.display(),
                dst.display()
            )));
        }
    }
    let mut tmp = dst.as_os_str().to_owned();
    tmp.push(format!(".tmp-{}", std::process::id()));
    let tmp = PathBuf::from(tmp);
    let copied = std::fs::copy(src, &tmp).and_then(|_| std::fs::rename(&tmp, dst));
    if let Err(e) = copied {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::remove_file(src).map_err(|e| {
        std::io::Error::other(format!(
            "failed to remove source file '{}' after moving it to '{}': {e}",
            src.display(),
            dst.display()
        ))
    })
}

#[cfg(all(test, target_os = "linux"))]
mod move_file_tests {
    use super::move_file;
    use std::os::unix::fs::MetadataExt;

    /// `rename` fails between two filesystems, and the file is copied.
    #[test]
    fn a_file_is_moved_to_another_filesystem() {
        let here = tempfile::tempdir().expect("tempdir");
        let there = tempfile::tempdir_in("/dev/shm").expect("tempdir in memory");
        let device = |dir: &tempfile::TempDir| dir.path().metadata().expect("metadata").dev();
        assert_ne!(device(&here), device(&there), "two filesystems");
        let entries = || std::fs::read_dir(there.path()).expect("list").count();
        let src = here.path().join("crash.sqlite");
        let dst = there.path().join("crash.sqlite");

        let missing = move_file(&src, &dst).expect_err("no source");
        assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);

        std::fs::write(&src, b"votes").expect("write");
        std::fs::write(&dst, b"older and longer").expect("write");
        move_file(&src, &dst).expect("moved over the older file");
        assert_eq!(std::fs::read(&dst).expect("read"), b"votes");
        assert!(!src.exists());
        assert_eq!(entries(), 1, "no temporary file is left");

        let link = here.path().join("link");
        std::os::unix::fs::symlink(&dst, &link).expect("symlink");
        let error = move_file(&link, &dst).expect_err("a link").to_string();
        assert!(error.ends_with("it is not a regular file"), "{error}");

        std::fs::write(&src, b"votes").expect("write");
        let error = move_file(&src, there.path())
            .expect_err("a directory")
            .to_string();
        assert!(error.ends_with("destination is a directory"), "{error}");
        move_file(&src, &there.path().join("none").join("x")).expect_err("no directory");
        assert!(src.exists(), "the source stays when the copy fails");
        assert_eq!(entries(), 1);
    }
}

/// go `moveDirIfExists` (v5.1.1): move the `files` that exist in `srcdir` to
/// `dstdir`. No file in `srcdir` means there is nothing to migrate (the files
/// were moved by an earlier start); a file that already exists in `dstdir` is
/// an error and nothing is moved.
fn move_dir_if_exists(srcdir: &Path, dstdir: &Path, files: &[&str]) -> Result<(), String> {
    if !files
        .iter()
        .any(|f| std::fs::metadata(srcdir.join(f)).is_ok())
    {
        return Ok(());
    }
    for f in files {
        let dst = dstdir.join(f);
        if std::fs::metadata(&dst).is_ok() {
            return Err(format!(
                "destination file {} already exists, not overwriting",
                dst.display()
            ));
        }
    }
    for f in files {
        let src = srcdir.join(f);
        if std::fs::metadata(&src).is_ok() {
            move_file(&src, &dstdir.join(f)).map_err(|e| {
                format!(
                    "failed to move file {f} from {} to {}: {e}",
                    srcdir.display(),
                    dstdir.display()
                )
            })?;
            info!(
                file = %f,
                from = %srcdir.display(),
                to = %dstdir.display(),
                "Moved DB file from ColdDataDir to HotDataDir"
            );
        }
    }
    Ok(())
}

/// The migration half of go's `Local.EnsureAndResolveGenesisDirs`
/// (`config/localTemplate.go`, v5.1.1 #6732, issue #2642): with separate
/// `HotDataDir` and `ColdDataDir` and no `StateproofDir` / `CrashDBDir`, the
/// state proof and crash DB files move from the cold to the hot directory
/// (state proof first, as in go). Run before the ledger and the crash DB are
/// opened, by `node start` and `participate`. The directories are created, as
/// go's `ensureAbsGenesisDir` does. Like [`resolve_resource_paths`], it works on
/// the configured directories themselves, without go's `<dir>/<genesisID>`
/// subdirectory: algod-rust's flat layout, which the oracle rows mirror (go's
/// rows are generated with a genesis subdirectory and compared by file name).
pub(crate) fn migrate_cold_data_files(
    ledger_path: &Path,
    cfg: &algo_config::Local,
) -> anyhow::Result<()> {
    let prefix = algo_ledger::sqlite::derive_ledger_prefix(ledger_path);
    let root_dir = prefix
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let dir_or = |cfg_val: &str| -> PathBuf {
        if cfg_val.is_empty() {
            root_dir.clone()
        } else {
            PathBuf::from(cfg_val)
        }
    };
    let ensure = |p: PathBuf| -> anyhow::Result<PathBuf> {
        let abs = abs_clean(&p)?;
        std::fs::create_dir_all(&abs).map_err(|e| {
            anyhow::anyhow!(
                "failed to create resource directory {}: {}",
                abs.display(),
                e
            )
        })?;
        Ok(abs)
    };
    let hot = ensure(dir_or(&cfg.hot_data_dir))?;
    let cold = ensure(dir_or(&cfg.cold_data_dir))?;
    if hot == cold {
        return Ok(());
    }
    if cfg.stateproof_dir.is_empty() {
        move_dir_if_exists(&cold, &hot, &STATEPROOF_DB_FILES).map_err(|e| {
            anyhow::anyhow!(
                "error moving stateproof DB files from ColdDataDir {} to HotDataDir {}: {}",
                cold.display(),
                hot.display(),
                e
            )
        })?;
    }
    if cfg.crash_db_dir.is_empty() {
        move_dir_if_exists(&cold, &hot, &CRASH_DB_FILES).map_err(|e| {
            anyhow::anyhow!(
                "error moving crash DB files from ColdDataDir {} to HotDataDir {}: {}",
                cold.display(),
                hot.display(),
                e
            )
        })?;
    }
    Ok(())
}

/// go's `OpenLedger`: with `EnableTxnEvalTracer` the ledger has a tracer that
/// keeps the deltas of transaction groups for `MaxAcctLookback` rounds.
pub(crate) fn trace_group_deltas(ledger: &mut SqliteLedger, cfg: &algo_config::Local) {
    if cfg.enable_txn_eval_tracer {
        ledger.enable_group_delta_tracer(cfg.max_acct_lookback);
    }
}

/// Open the participate node's ledger and apply every `config.json`-driven
/// storage setting, exactly the way `run` does at startup. Factored out
/// (issue #1616) so [`ParticipateAgreementControl::reload_ledger`] can
/// reopen the SAME ledger identically after a live catchpoint catchup
/// completes, rather than duplicating (and risking drift from) this
/// sequence.
///
/// # Why a reopen, not an in-place field patch
///
/// A live catchpoint catchup (`LiveCatchupManager`/`SyncOrchestrator`)
/// imports into the ledger's on-disk tables through its **own** SQLite
/// connection (`algo_ledger::sqlite::initialize_meta_from_catchpoint`'s doc
/// comment: "the catchpoint flow opens a bare connection via
/// `open_ledger_connection`"), entirely separate from the long-lived
/// `SqliteLedger` this node's agreement/pool/pool-follower already share
/// via `Arc<Mutex<SqliteLedger>>`. `SqliteLedger::current_round` (and every
/// other chain-meta/account/trie cache) is an in-memory field populated
/// once at `open`/`open_split` time -- WAL mode lets the *other*
/// connection's committed writes be visible to a fresh query, but nothing
/// makes the already-open `SqliteLedger` instance re-read them on its own.
/// Patching just `current_round` back in would still leave every other
/// cache (accounts, merkle trie pages, delta-cache window, lease table)
/// pointed at pre-catchpoint state -- a correctness hazard for a
/// participation node signing votes, not just a liveness one. A full
/// close-and-reopen rebuilds every cache the same way node startup does,
/// which is the only way already proven not to leave stale state behind.
pub(crate) fn open_and_configure_participate_ledger(
    ledger_path: &Path,
    resolved_paths: &ResolvedResourcePaths,
    node_config: &algo_config::Local,
) -> anyhow::Result<SqliteLedger> {
    let mut sqlite_ledger = SqliteLedger::open_split(
        &resolved_paths.tracker_path,
        &resolved_paths.block_path,
        Some(algo_ledger::sqlite::derive_ledger_prefix(ledger_path)),
    )
    .map_err(|e| {
        anyhow::anyhow!(
            "failed to open ledger (tracker={}, block={}): {}",
            resolved_paths.tracker_path.display(),
            resolved_paths.block_path.display(),
            e
        )
    })?;
    // Explicit upgrade step (issue #1819): `open_split` no longer backfills
    // the legacy online-account history; agreement reads it before the first
    // block is applied.
    sqlite_ledger
        .upgrade_legacy_online_history()
        .map_err(|e| anyhow::anyhow!("upgrading legacy online-account history: {e}"))?;

    // Apply config-driven storage settings (issue #749):
    // `LedgerSynchronousMode` (SQLite `synchronous` pragma on the main
    // ledger connection) and `DisableLedgerLRUCache` (merkle trie page
    // cache eviction). `open` already applied
    // `algo_ledger::sqlite::DEFAULT_LEDGER_SYNCHRONOUS_MODE`, so this is a
    // no-op unless the operator's `config.json` overrides it.
    sqlite_ledger
        .set_synchronous_mode(node_config.ledger_synchronous_mode)
        .map_err(|e| anyhow::anyhow!("set ledger synchronous mode: {e}"))?;
    sqlite_ledger.set_lru_cache_disabled(node_config.disable_ledger_lru_cache);
    // `MaxAcctLookback` (issue #755): applied as a *floor* on top of
    // `algo_ledger::delta_cache::DEFAULT_WINDOW_SIZE` (320 rounds), never
    // below it -- go's own default (4) would be an unsafe ceiling for
    // algod-rust's hard-window `DeltaCache` (see `set_delta_cache_window`'s
    // doc comment), so this is a no-op at go's default and only extends
    // the window when the operator explicitly asks for more than 320.
    sqlite_ledger.set_delta_cache_window(node_config.max_acct_lookback as usize);
    // Issue #2697: go prunes the online-account history from its tracker
    // base `committedRound - MaxAcctLookback`, so it answers the balance
    // round of a slightly late proposal vote; keep the same horizon.
    sqlite_ledger.set_max_acct_lookback(node_config.max_acct_lookback);
    trace_group_deltas(&mut sqlite_ledger, node_config);

    // `OptimizeAccountsDatabaseOnStartup` (issue #749): run SQLite `VACUUM`
    // on the accounts DB once, mirroring go's
    // `Ledger.reloadLedger` -> `accountUpdates.vacuumDatabase`
    // (`../go-algorand/ledger/ledger.go:268-272`). Opt-in and potentially
    // slow on a large accounts DB, matching go's own "not a typical
    // operational use-case" framing.
    if node_config.optimize_accounts_database_on_startup {
        info!("OptimizeAccountsDatabaseOnStartup: vacuuming accounts database");
        sqlite_ledger
            .vacuum_accounts_database()
            .map_err(|e| anyhow::anyhow!("vacuum accounts database: {e}"))?;
    }

    // Issue #770: automatic interval-driven catchpoint generation, wired
    // into the live block-apply loop via `commit_block`. A no-op unless
    // `config.json` resolves `CatchpointTracking`/`CatchpointInterval`/
    // `CatchpointDir` to an enabled state (see
    // `resolve_automatic_catchpoint_config`).
    if let Some(auto_cfg) = resolve_automatic_catchpoint_config(node_config) {
        info!(
            interval = auto_cfg.interval,
            file_history_length = auto_cfg.file_history_length,
            dir = %auto_cfg.dir.display(),
            "automatic catchpoint generation enabled"
        );
        sqlite_ledger.configure_automatic_catchpoints(Some(auto_cfg));
    }

    // Issue #1187: periodic AccountUpdates telemetry-equivalent `tracing`
    // event, wired into the live block-apply loop via `commit_block`. A
    // no-op unless `config.json` resolves `EnableAccountUpdatesStats` to
    // `true` (see `resolve_account_updates_stats_config`).
    if let Some(stats_cfg) = resolve_account_updates_stats_config(node_config) {
        info!(
            interval = ?stats_cfg.interval,
            "AccountUpdates telemetry event enabled"
        );
        sqlite_ledger.configure_account_updates_stats(Some(stats_cfg));
    }

    // Issue #1354: node-level block/txtail retention overrides
    // (`MaxBlockHistoryLookback`/`Archival`/catchpoint-interval floor),
    // consulted by the live block-apply loop's per-block pruning
    // (`algo_ledger::apply`). A no-op (identical to pre-#1354 behavior)
    // when `config.json` leaves all three at their stock defaults.
    sqlite_ledger.configure_retention(resolve_retention_config(node_config));
    // Issue #2148: undo data of the last rounds, so simulate serves a past
    // `Request.Round` as go does back to its `dbRound`.
    sqlite_ledger.set_undo_window(algo_ledger::undo_journal::NODE_UNDO_WINDOW_ROUNDS);

    // Reject anything but a fully populated block archive before
    // booting agreement. Participating with a missing tail block — or
    // with the catchpoint-only "blockdb empty" shape — would risk
    // producing votes against state that the block archive can't
    // reproduce on the next restart.
    match sqlite_ledger.reconcile_cross_file().map_err(|e| {
        anyhow::anyhow!("reconcile cross-file consistency for participate ledger: {e}")
    })? {
        algo_ledger::CrossFileState::Empty | algo_ledger::CrossFileState::Consistent { .. } => {}
        algo_ledger::CrossFileState::CatchpointOnly { tracker_round } => {
            anyhow::bail!(
                "participate requires blocks on disk; the ledger is catchpoint-only at round \
                 {tracker_round}. Run `algod-rust sync` first to populate the block archive."
            );
        }
        algo_ledger::CrossFileState::BlockBehind {
            tracker_round,
            block_max_round,
        } => {
            anyhow::bail!(
                "ledger inconsistency: tracker at round {tracker_round} but blockdb.blocks max \
                 is {block_max_round}. Recover from a catchpoint or delete the DB."
            );
        }
    }

    // Issue #2210: archived rounds above the tracker round are replayed first.
    super::node::replay_archive_at_startup(&mut sqlite_ledger);

    Ok(sqlite_ledger)
}

/// Open (or create) the agreement crash recovery database at an explicit,
/// already-resolved path.
///
/// Mirrors go-algorand v4.6.0-stable `node/node.go:305-323`, which opens
/// `crash.sqlite` (`config.CrashFilename`) inside the resolved
/// `CrashDBDir`/`HotDataDir`/genesis directory and threads the resulting
/// accessor into `agreement.Parameters`. The caller resolves the path via
/// [`resolve_resource_paths`] (issue #953) so `HotDataDir`/`CrashDBDir`
/// overrides apply uniformly across every call site.
///
/// Without this connection, `Parameters.crash_db` is `None`, the agreement
/// service skips persistence entirely, and a node crash mid-round can lead to
/// equivocation (double-vote) on restart. See [[DOC-21]] §3.7.
fn open_crash_db(crash_db_path: &Path) -> anyhow::Result<rusqlite::Connection> {
    if let Some(dir) = crash_db_path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| {
            anyhow::anyhow!(
                "failed to create crash db directory {}: {}",
                dir.display(),
                e
            )
        })?;
    }
    let conn = rusqlite::Connection::open(crash_db_path).map_err(|e| {
        anyhow::anyhow!(
            "failed to open agreement crash db at {}: {}",
            crash_db_path.display(),
            e
        )
    })?;
    info!(
        path = %crash_db_path.display(),
        "opened agreement crash recovery database"
    );
    Ok(conn)
}

/// A REST peer to fetch catchpoint files and blocks from for a live
/// `POST /v2/catchup/:catchpoint` request (issue #940).
///
/// go-algorand's `CatchpointCatchupService` fetches over the same gossip
/// network `--peers` already connects to; algod-rust's catchup path
/// (`algo_ledger::sync::SyncOrchestrator`, shared with the standalone
/// `catchpoint_sync`/`sync` subcommand and `node start --follow`'s live
/// catchup wiring — issue #937) fetches over REST instead, so a
/// participating node — which otherwise has no REST peer configured at
/// all — needs one explicitly. `url: None` (the default) leaves
/// `start_catchup`/`abort_catchup` reporting `NotImplemented`, exactly as
/// before this issue.
#[derive(Debug, Default, Clone)]
pub struct CatchupPeerOptions {
    /// `--catchup-peer`.
    pub url: Option<String>,
    /// `--catchup-peer-token`.
    pub token: String,
}

/// go's `algod-listen.net` (`daemon/algod/server.go`): the gossip listener's
/// address, written once it is bound so that `goal network start` (go's
/// `netdeploy`) can hand a relay's address to the nodes that follow it.
const LISTEN_NET_FILE: &str = "algod-listen.net";

/// Opens the agreement cadaver the node's configuration asks for, in
/// `CadaverDirectory`, else `ColdDataDir`, else the data directory (go
/// `agreement.MakeService` and `cadaver.filename`).
fn open_cadaver(
    cfg: &algo_config::Local,
    data_dir: &Path,
) -> anyhow::Result<Option<Arc<Mutex<algo_agreement::trace::Cadaver>>>> {
    let dirs = [&cfg.cadaver_directory, &cfg.cold_data_dir];
    let dir = dirs.into_iter().find(|d| !d.is_empty());
    let cadaver = algo_agreement::trace::Cadaver::open(
        cfg.cadaver_size_target,
        dir.map_or(data_dir, Path::new),
        &BuildVersion::from_build_env().commit_hash,
    )
    .map_err(|e| anyhow::Error::new(e).context("unable to initialize agreement"))?;
    Ok(cadaver.map(|c| Arc::new(Mutex::new(c))))
}

/// Writes `<data_dir>/algod-listen.net` (`addr` and a newline, like go).
fn write_listen_net_file(data_dir: &Path, addr: &str) {
    let path = data_dir.join(LISTEN_NET_FILE);
    if let Err(e) = std::fs::write(
        &path,
        format!(
            "{addr}
"
        ),
    ) {
        warn!(file = %path.display(), err = %e, "failed to write algod-listen.net");
    }
}

/// go removes the file when the server stops (`os.Remove(s.netListenFile)`);
/// only if it still names this node's listener (a restarted node may have
/// written its own already).
fn remove_listen_net_file(data_dir: &Path, addr: &str) {
    let path = data_dir.join(LISTEN_NET_FILE);
    if std::fs::read_to_string(&path).is_ok_and(|text| text.trim() == addr) {
        let _ = std::fs::remove_file(&path);
    }
}

/// Removes `algod-listen.net` on every way out of `run` (early `?` returns
/// and panics included), not only at the end of a clean shutdown.
struct ListenNetFileGuard(Option<(PathBuf, String)>);

impl Drop for ListenNetFileGuard {
    fn drop(&mut self) {
        if let Some((dir, addr)) = &self.0 {
            remove_listen_net_file(dir, addr);
        }
    }
}

/// How many relay addresses from the phonebook are offered as catchpoint
/// sources when no `--catchup-peer` is given.
const DEFAULT_CATCHUP_PEER_CANDIDATES: usize = 8;

/// go's `CatchpointCatchupService` downloads over the gossip network from
/// whichever relays the node is connected to; algod-rust's catchup is
/// REST-based, but a relay serves the catchpoint files and blocks on its
/// gossip port over plain HTTP. Turns the phonebook's `host:port` relay
/// addresses into such URLs: the first becomes the catchup peer, the rest the
/// ranked extra catchpoint-file candidates (issue #2006). Addresses that are
/// already URLs are kept as given; blanks are dropped.
fn catchup_urls_from_relay_addresses(addresses: &[String]) -> Vec<String> {
    addresses
        .iter()
        .map(|a| a.trim())
        .filter(|a| !a.is_empty())
        .map(|a| {
            if a.starts_with("http://") || a.starts_with("https://") {
                a.to_string()
            } else {
                format!("http://{a}")
            }
        })
        .collect()
}

/// The live catchpoint catchup source: `(url, extra catchpoint-file URLs,
/// token)` (issues #2006, #2741).
///
/// - `--catchup-url`, with its token.
/// - Otherwise the WS phonebook's relays (`ws_relay_urls`, already turned into
///   URLs by [`catchup_urls_from_relay_addresses`]): the first is the catchup
///   peer, the rest extra catchpoint-file candidates; no token (the
///   `--catchup-peer-token` belongs to the peer the operator named).
/// - Otherwise, on a node with a P2P transport, an empty URL: catch up from the
///   P2P network's own peers over `/http/1.1`, as go's catchpoint service does
///   on a P2P network (`makeCatchpointPeerSelector` over the P2P phonebook).
/// - Otherwise none (no live catchup).
fn select_live_catchup_source(
    explicit_url: Option<String>,
    explicit_token: &str,
    mut ws_relay_urls: Vec<String>,
    p2p_active: bool,
) -> (Option<String>, Vec<String>, String) {
    if let Some(url) = explicit_url {
        return (Some(url), Vec::new(), explicit_token.to_string());
    }
    if !ws_relay_urls.is_empty() {
        let first = ws_relay_urls.remove(0);
        return (Some(first), ws_relay_urls, String::new());
    }
    if p2p_active {
        return (Some(String::new()), Vec::new(), String::new());
    }
    (None, Vec::new(), String::new())
}

/// CLI overrides for the networking `config.json` fields wired into
/// `algo-network` (issue #748). Each `None` means "not explicitly passed
/// on the CLI" — the loaded `algo_config::Local` value applies instead
/// (itself already `config.json`-overlaid onto go-matching built-in
/// defaults), closing the gap where these knobs previously existed only
/// on `relay`, not `participate`.
#[derive(Debug, Default, Clone)]
pub struct NetworkOptions {
    /// `--max-per-ip`. Go: `MaxConnectionsPerIP`.
    pub max_connections_per_ip: Option<i64>,
    /// `--incoming-limit`. Go: `IncomingConnectionsLimit`.
    pub incoming_connections_limit: Option<i64>,
    /// `--rate-limit`. Go: `ConnectionsRateLimitingCount`.
    pub connections_rate_limiting_count: Option<u64>,
    /// `--rate-limit-window-seconds`. Go: `ConnectionsRateLimitingWindowSeconds`.
    pub connections_rate_limiting_window_seconds: Option<u64>,
    /// `--broadcast-limit`. Go: `BroadcastConnectionsLimit`.
    pub broadcast_connections_limit: Option<i64>,
    /// `--tls-cert`. Go: `TLSCertFile`.
    pub tls_cert_file: Option<String>,
    /// `--tls-key`. Go: `TLSKeyFile`.
    pub tls_key_file: Option<String>,
}

/// Fully-resolved networking configuration, ready to fold into
/// [`WebsocketNetworkConfig`]. `pub(crate)` so `commands::relay` can reuse
/// the exact same CLI-overrides-`config.json` merge [`NetworkOptions`]
/// already implements for `participate` (issue #768 gives `relay` its own
/// `config.json` loading via the same mechanism).
#[derive(Debug, Clone)]
pub(crate) struct ResolvedNetwork {
    pub(crate) max_connections_per_ip: u32,
    pub(crate) incoming_connections_limit: u32,
    pub(crate) connections_rate_limiting_count: u32,
    pub(crate) broadcast_connections_limit: u32,
    pub(crate) tls_cert_file: Option<String>,
    pub(crate) tls_key_file: Option<String>,
}

use crate::commands::network_common::resolve_unsigned_limit;

/// Go's empty-string-means-unset convention (`TLSCertFile`/`TLSKeyFile`
/// both default to `""`) translated to `Option<String>`.
fn non_empty(s: &str) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s.to_string())
    }
}

impl NetworkOptions {
    /// Merge CLI overrides onto the loaded `config.json` (`Local`), which
    /// itself already carries go-matching built-in defaults for every
    /// field here.
    pub(crate) fn resolve(&self, local: &algo_config::Local) -> ResolvedNetwork {
        ResolvedNetwork {
            max_connections_per_ip: resolve_unsigned_limit(
                self.max_connections_per_ip
                    .unwrap_or(local.max_connections_per_ip),
            ),
            incoming_connections_limit: resolve_unsigned_limit(
                self.incoming_connections_limit
                    .unwrap_or(local.incoming_connections_limit),
            ),
            connections_rate_limiting_count: self
                .connections_rate_limiting_count
                .unwrap_or(local.connections_rate_limiting_count)
                .try_into()
                .unwrap_or(u32::MAX),
            broadcast_connections_limit: resolve_unsigned_limit(
                self.broadcast_connections_limit
                    .unwrap_or(local.broadcast_connections_limit),
            ),
            tls_cert_file: self
                .tls_cert_file
                .clone()
                .or_else(|| non_empty(&local.tls_cert_file)),
            tls_key_file: self
                .tls_key_file
                .clone()
                .or_else(|| non_empty(&local.tls_key_file)),
        }
    }
}

/// CLI + TOML inputs for the REST API server. CLI fields already
/// shadow the TOML fields at parse time; this struct keeps them
/// together so the resolver sees a single consistent bundle.
#[derive(Debug, Default, Clone)]
pub struct RestOptions {
    /// `--rest-listen` flag value. When `None`, the `[rest].listen`
    /// field from the loaded config file is consulted.
    pub listen: Option<String>,
    /// `--data-dir` flag value. Applied as the API server's data
    /// directory (where `algod.token`, `algod.admin.token`, and
    /// `algod.net` are read/written). Defaults to the `[rest].data_dir`
    /// field when unset.
    pub data_dir: Option<PathBuf>,
    /// `--genesis-path` flag value. Used to read `genesis.json`
    /// verbatim for the REST API's `/genesis` endpoint. Defaults to
    /// `[rest].genesis_path`, then `<data_dir>/genesis.json`.
    pub genesis_path: Option<PathBuf>,
    /// The parsed `[rest]` table, if any. Provides defaults for every
    /// CLI flag above; CLI flags always win when both are set.
    pub file_rest: Option<RestConfig>,
    /// `config.json`'s `DisableAPIAuth` (go: `config.Local.DisableAPIAuth`,
    /// issue #748). There is no CLI flag for this (matching go, which has
    /// none either) — `config.json` is the only source.
    pub disable_api_auth: bool,
    /// `config.json`'s `EndpointAddress` (issue #751) — the headline fix:
    /// go always defaults this to `"127.0.0.1:0"` and always starts REST.
    /// Consulted only when neither `--rest-listen` nor `[rest].listen` is
    /// set; an explicit empty string is treated as an algod-rust-only
    /// "disable REST" affordance (see [`ENDPOINT_ADDRESS`](algo_config)'s
    /// doc comment for the full decision record).
    pub endpoint_address: String,
    /// `config.json`'s `EnablePrivateNetworkAccessHeader` (issue #751).
    pub enable_private_network_access_header: bool,
    /// `config.json`'s `RestReadTimeoutSeconds` (issue #751).
    pub rest_read_timeout_seconds: i64,
    /// `config.json`'s `RestWriteTimeoutSeconds` (issue #751).
    pub rest_write_timeout_seconds: i64,
    /// `config.json`'s `RestConnectionsSoftLimit` (issue #751).
    pub rest_connections_soft_limit: u64,
    /// `config.json`'s `RestConnectionsHardLimit` (issue #751).
    pub rest_connections_hard_limit: u64,
}

/// Fully-resolved REST configuration, ready to hand to [`ApiServer`].
#[derive(Debug, Clone)]
struct ResolvedRest {
    listen: SocketAddr,
    data_dir: Option<PathBuf>,
    api_token: Option<String>,
    admin_token: Option<String>,
    genesis_path: Option<PathBuf>,
    async_backlog_size: Option<usize>,
    disable_api_auth: bool,
    enable_private_network_access_header: bool,
    rest_read_timeout_seconds: i64,
    rest_write_timeout_seconds: i64,
    rest_connections_soft_limit: u64,
    rest_connections_hard_limit: u64,
}

impl RestOptions {
    /// Merge CLI flags, `[rest]` TOML fields, and a sensible
    /// `data_dir` default so the caller gets a concrete socket
    /// address + auxiliary paths. Returns `Ok(None)` when REST is
    /// disabled: no `--rest-listen`, no `[rest].listen`, and either no
    /// `config.json` `EndpointAddress` override or an explicit empty one
    /// (issue #751 — go itself always defaults `EndpointAddress` to
    /// `"127.0.0.1:0"` and always starts REST; algod-rust aligns with that
    /// default while keeping an explicit empty string as its own opt-out).
    fn resolve(&self, default_data_dir: Option<&Path>) -> anyhow::Result<Option<ResolvedRest>> {
        let listen_str = self
            .listen
            .clone()
            .or_else(|| self.file_rest.as_ref().and_then(|r| r.listen.clone()))
            .or_else(|| Some(self.endpoint_address.clone()))
            .filter(|s| !s.is_empty());
        let Some(listen_str) = listen_str else {
            return Ok(None);
        };
        let listen: SocketAddr = listen_str
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid --rest-listen address {:?}: {e}", listen_str))?;

        let data_dir = self
            .data_dir
            .clone()
            .or_else(|| self.file_rest.as_ref().and_then(|r| r.data_dir.clone()))
            .or_else(|| default_data_dir.map(Path::to_path_buf));

        // Token overrides come only from the config file — we avoid a
        // CLI flag so operators aren't tempted to paste secrets on the
        // command line (process-listing leak). The API server defaults
        // to reading `algod.token` / `algod.admin.token` from
        // `data_dir`, so CLI-only setups work without any overrides.
        let (api_token, admin_token) = match self.file_rest.as_ref() {
            Some(rest) => (rest.api_token.clone(), rest.admin_token.clone()),
            None => (None, None),
        };

        let genesis_path = self
            .genesis_path
            .clone()
            .or_else(|| self.file_rest.as_ref().and_then(|r| r.genesis_path.clone()));

        let async_backlog_size = self.file_rest.as_ref().and_then(|r| r.async_backlog_size);

        Ok(Some(ResolvedRest {
            listen,
            data_dir,
            api_token,
            admin_token,
            genesis_path,
            async_backlog_size,
            disable_api_auth: self.disable_api_auth,
            enable_private_network_access_header: self.enable_private_network_access_header,
            rest_read_timeout_seconds: self.rest_read_timeout_seconds,
            rest_write_timeout_seconds: self.rest_write_timeout_seconds,
            rest_connections_soft_limit: self.rest_connections_soft_limit,
            rest_connections_hard_limit: self.rest_connections_hard_limit,
        }))
    }
}

/// Best-effort load of `genesis.json`. Tries the explicit
/// `genesis_path` first and, on `NotFound`, falls back to
/// `<data_dir>/genesis.json`. Returns `Ok(None)` only when *both*
/// candidates are absent (or neither candidate was provided); returns
/// `Err` on real I/O errors (permission denied, partial read, etc.)
/// so a missing file never blocks startup while a misconfigured one
/// does.
///
/// The fallback chain matters when an operator passes
/// `--genesis-path` pointing at a stale location: the documented
/// behaviour is "use the explicit path if present, otherwise try the
/// data-dir default". The prior short-circuit on explicit-NotFound
/// silently synthesized a stub, which could make `/genesis` serve
/// incorrect bytes when a real file was available under `data_dir`.
fn load_genesis_json(
    explicit: Option<&Path>,
    data_dir: Option<&Path>,
) -> anyhow::Result<Option<String>> {
    // Walk the candidate list in priority order. Each entry is
    // (path, origin-label); the label appears in log lines so
    // operators can see which candidate served the response.
    let mut candidates: Vec<(std::path::PathBuf, &'static str)> = Vec::new();
    if let Some(p) = explicit {
        candidates.push((p.to_path_buf(), "--genesis-path"));
    }
    if let Some(dir) = data_dir {
        let derived = dir.join("genesis.json");
        // Deduplicate — if `--genesis-path` already pointed at the
        // same file, we don't want a noisy second read attempt.
        if !candidates.iter().any(|(p, _)| p == &derived) {
            candidates.push((derived, "<data_dir>/genesis.json"));
        }
    }

    for (path, origin) in &candidates {
        match algo_ledger::read_genesis_text(path) {
            Ok(contents) => {
                info!(
                    path = %path.display(),
                    origin = origin,
                    bytes = contents.len(),
                    "loaded genesis.json"
                );
                return Ok(Some(contents));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Try the next candidate. Missing files are soft
                // failures so the synthesized stub remains available
                // as a last resort.
                continue;
            }
            Err(e) => {
                return Err(anyhow::anyhow!(
                    "failed to read genesis.json at {} ({}): {e}",
                    path.display(),
                    origin
                ));
            }
        }
    }
    Ok(None)
}

/// Build a stub genesis.json body for the REST `/genesis` endpoint
/// when no real file is available. Matches go-algorand's minimal
/// `bookkeeping.Genesis` JSON shape (network + id + proto + empty
/// alloc) so downstream clients that only read `network` / `id` work.
fn synthesize_genesis_json(genesis_id: &str, network: &str, proto: &str) -> String {
    // Strip the `network-` prefix from genesis_id to get the suffix
    // go-algorand stores in `id` (e.g. "mainnet-v1.0" → "v1.0").
    let id_suffix = genesis_id
        .strip_prefix(&format!("{network}-"))
        .unwrap_or(genesis_id);
    let value = serde_json::json!({
        "network": network,
        "id": id_suffix,
        "proto": proto,
        "alloc": [],
        "fees": "",
        "rwd": "",
    });
    serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_string())
}

/// Read a go-algorand `.partkey` file into a [`Participation`].
///
/// SQLite always opens a database read-write, and even a pure `SELECT` wants
/// to be able to create the journal/WAL sidecar next to the file. Partkeys
/// legitimately live on read-only media — in the stress-test compose the whole
/// `goal network create` tree is bind-mounted `:ro` so no container can
/// corrupt another's key material — so copy the bytes to a private temp file
/// and open *that*. This mirrors how
/// `AlgodNodeInterface::install_participation_key` handles the REST upload
/// path, which has the same constraint for a different reason (it starts from
/// bytes, not a path).
///
/// `None` is a file go's `loadParticipationKeys` (`node/node.go`) passes over:
/// one with an unsupported schema, an empty file included.
fn restore_partkey_file(
    path: &Path,
) -> anyhow::Result<Option<algo_ledger::participation::Participation>> {
    use std::io::Write as _;

    let bytes = std::fs::read(path)
        .map_err(|e| anyhow::anyhow!("reading partkey file {}: {}", path.display(), e))?;

    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut tmp = std::env::temp_dir();
    tmp.push(format!(
        "algod-rust-import-partkey.{}.{nonce}.sqlite",
        std::process::id()
    ));

    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        // Private-key material: 0600 where the platform supports it,
        // exclusive creation everywhere (never follow a pre-placed symlink).
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp)
            .map_err(|e| anyhow::anyhow!("creating temp partkey copy: {e}"))?;
        f.write_all(&bytes)
            .and_then(|()| f.flush())
            .map_err(|e| anyhow::anyhow!("writing temp partkey copy: {e}"))?;
    }

    let result = (|| {
        let db = algo_ledger::erasable_db::ErasableDb::open(&tmp)
            .map_err(|e| anyhow::anyhow!("opening partkey copy of {}: {}", path.display(), e))?;
        match restore_participation(&db) {
            Ok(part) => Ok(Some(part)),
            Err(RestoreError::UnsupportedSchema) => Ok(None),
            Err(e) => Err(anyhow::anyhow!(
                "restoring partkey {}: {}",
                path.display(),
                e
            )),
        }
    })();

    let _ = std::fs::remove_file(&tmp);
    result
}

/// A handle on the participation registry at `partkey_path` for the REST
/// `/v2/participation*` endpoints (issue #2698 item 7).
fn rest_participation_store(
    partkey_path: &Path,
) -> anyhow::Result<Arc<std::sync::Mutex<ParticipationStore>>> {
    let store = ParticipationStore::open(partkey_path).map_err(|e| {
        anyhow::anyhow!(
            "failed to open the participation key store for the REST API at {}: {}",
            partkey_path.display(),
            e
        )
    })?;
    Ok(Arc::new(std::sync::Mutex::new(store)))
}

/// Gives a WS-only node its part in go's netidentity exchange, if it has a
/// `PublicAddress`.
pub(crate) fn start_ws_only_identity(gossip_node: &WebsocketNetwork, public_address: &str) {
    if let Some((key, names)) = ws_only_identity(public_address) {
        let coordinator = Arc::new(dual_gossip_node::HybridIdentityCoordinator::new(
            key.clone(),
        ));
        gossip_node.set_identity(
            key,
            Arc::new(dual_gossip_node::LegIdentityDedupHook::new(
                coordinator,
                dual_gossip_node::IdentityLeg::Ws,
            )),
        );
        gossip_node.set_identity_addresses(names);
        info!(
            public_address,
            "netidentity exchange enabled (PublicAddress set)"
        );
    }
}

/// go `wsNetwork.setup` / `NewIdentityChallengeScheme` (issue #2704): a
/// non-empty `PublicAddress` gives a WS-only node a fresh random identity key
/// and that address as its only dedup name; an empty one gives no identity.
fn ws_only_identity(public_address: &str) -> Option<(ed25519_dalek::SigningKey, Vec<String>)> {
    if public_address.is_empty() {
        return None;
    }
    let seed: [u8; 32] = rand::random();
    Some((
        ed25519_dalek::SigningKey::from_bytes(&seed),
        vec![public_address.to_string()],
    ))
}

/// go `NetIdentityDedupNames(cfg.PublicAddress, p2pnet.PeerID().String())`
/// (`network/hybridNetwork.go:72`, `network/netidentity.go`): the names a
/// Hybrid node's WS leg answers identity challenges for, empty ones dropped.
fn hybrid_identity_names(public_address: &str, peer_id: &str) -> Vec<String> {
    [public_address, peer_id]
        .into_iter()
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect()
}

/// Start the WS gossip network (listener + mesh) and write go's
/// `algod-listen.net` when a listener is open; the returned guard removes
/// the file when the node stops.
async fn start_ws_gossip(
    gossip_node: &Arc<WebsocketNetwork>,
    data_dir: Option<PathBuf>,
) -> anyhow::Result<ListenNetFileGuard> {
    gossip_node
        .start_arc()
        .await
        .map_err(|e| anyhow::anyhow!("failed to start gossip network: {}", e))?;

    let (addr, listening) = gossip_node.address();
    // Issue #2002: go's `algod-listen.net`, only when a listener is open.
    let listen_net_file = if listening {
        data_dir.map(|dir| (dir, addr.clone()))
    } else {
        None
    };
    if let Some((dir, listen_addr)) = &listen_net_file {
        write_listen_net_file(dir, listen_addr);
    }
    if listening {
        info!(address = %addr, "gossip network listening");
    } else {
        info!("gossip network started (no listener)");
    }
    Ok(ListenNetFileGuard(listen_net_file))
}

/// The DNS bootstrap records of a P2P node's relays (go `DNSBootstrapArray`).
/// None on a private network, or if the operator named peers to connect to:
/// go's `-p` flag clears `DNSBootstrapID`.
fn p2p_dns_bootstrap(
    network: &str,
    ws_peers: &[String],
    p2p: &ResolvedP2p,
    dns_bootstrap_override: Option<&str>,
    node_config: &algo_config::Local,
) -> Option<P2pDnsBootstrap> {
    genesis_id_for(network)?;
    if !ws_peers.is_empty() || !p2p.bootstrap_peers.is_empty() {
        return None;
    }
    let (template, overridden) = crate::commands::network_common::effective_dns_bootstrap(
        network,
        dns_bootstrap_override,
        &node_config.dns_bootstrap_id,
    );
    let entries =
        match algo_network::dns_bootstrap::parse_dns_bootstrap_array(template, network, overridden)
        {
            Ok(entries) => entries,
            Err(e) => {
                warn!(error = %e, "invalid DNSBootstrapID; no P2P relays from DNS");
                return None;
            }
        };
    let domains: Vec<String> = entries
        .into_iter()
        .flat_map(|e| [e.primary_srv_bootstrap, e.backup_srv_bootstrap])
        .filter(|domain| !domain.is_empty())
        .collect();
    (!domains.is_empty()).then(|| P2pDnsBootstrap {
        domains,
        // go passes no fallback resolver here
        resolver: Arc::new(
            algo_p2p::HickoryDnsaddrResolver::new_with_dnssec_validation(
                None,
                node_config.dns_security_txt_enforced(),
            ),
        ),
    })
}

/// The WS leg of a Hybrid node, as go's `NewHybridP2PNetwork`
/// (`network/hybridNetwork.go:66-80`) builds it before `Start` (`:209`):
/// the identity scheme signs with the P2P key (`p2pnet.peerIDSigner()`),
/// answers for `NetIdentityDedupNames(PublicAddress, PeerID)` and shares the
/// identity tracker with the P2P leg. All of it is set BEFORE the WS
/// network starts, so its very first dials carry the netidentity challenge
/// (issue #2716; the WS-only twin was #2704).
async fn start_hybrid_ws_leg(
    gossip_node: &Arc<WebsocketNetwork>,
    p2p: &P2pTransport,
    coordinator: Arc<dual_gossip_node::HybridIdentityCoordinator>,
    public_address: &str,
    data_dir: Option<PathBuf>,
) -> anyhow::Result<ListenNetFileGuard> {
    gossip_node.set_identity(
        p2p.identity_signing_key(),
        Arc::new(dual_gossip_node::LegIdentityDedupHook::new(
            coordinator,
            dual_gossip_node::IdentityLeg::Ws,
        )),
    );
    gossip_node.set_identity_addresses(hybrid_identity_names(
        public_address,
        &p2p.peer_id().to_string(),
    ));
    start_ws_gossip(gossip_node, data_dir).await
}

/// Import go-algorand `.partkey` files (the single-account
/// `ParticipationAccount` schema written by `goal network create` /
/// `algokey part generate`) into the multi-key participation *registry*
/// that [`ParticipationStore`] — and therefore `--partkey-path` — reads.
///
/// The two schemas are not interchangeable: `restore_participation` reads
/// shape (1), `ParticipationStore::insert` writes shape (2). Without this
/// bridge the only way to get a Go-generated key into a Rust participation
/// node is the REST admin `POST /v2/participation` endpoint (served since
/// issue #2698, see [`rest_participation_store`]).
///
/// Re-importing an already-present key is a no-op rather than an error, so
/// a container that restarts against a persistent volume converges instead
/// of crash-looping on the `UNIQUE(participationID)` constraint.
///
/// Returns the number of keys newly inserted.
fn import_go_partkeys(store: &ParticipationStore, paths: &[PathBuf]) -> anyhow::Result<usize> {
    let mut inserted = 0usize;
    for path in paths {
        let Some(participation) = restore_partkey_file(path)? else {
            warn!(
                path = %path.display(),
                "skipping a participation key file with an unsupported schema"
            );
            continue;
        };
        match store.insert(&participation) {
            Ok(id) => {
                inserted += 1;
                info!(
                    path = %path.display(),
                    account = %participation.parent,
                    participation_id = %id,
                    first_valid = participation.first_valid.0,
                    last_valid = participation.last_valid.0,
                    "imported go-algorand participation key"
                );
            }
            Err(rusqlite::Error::SqliteFailure(ffi, _))
                if ffi.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                info!(
                    path = %path.display(),
                    account = %participation.parent,
                    "participation key already present in registry; skipping"
                );
            }
            Err(e) => {
                return Err(anyhow::anyhow!(
                    "inserting partkey {} into registry: {}",
                    path.display(),
                    e
                ));
            }
        }
    }
    Ok(inserted)
}

/// Rust port of go-algorand's `config.IsPartKeyFilename`
/// (`../go-algorand/config/keyfile.go:86-91` @ v4.6.0-stable).
///
/// Go builds partkey names with `fmt.Sprintf("%s.%d.%d.partkey", account,
/// firstValid, lastValid)` and recognises a name by *round-tripping* it:
/// `extractPartValidInterval` pulls the two numeric components, then the
/// name is accepted only if re-formatting them reproduces the original
/// string. That round-trip is why `Wallet1.01.1500.partkey` and
/// `Wallet1.+0.1500.partkey` are rejected even though both parse — and it
/// is the behaviour this port has to reproduce, because a name Go skips
/// must be skipped here too (otherwise a mixed cluster disagrees about
/// which files are key material).
///
/// It also means the SQLite sidecars `algod` leaves next to a live partkey
/// (`*.partkey-wal`, `*.partkey-shm`) fall out for free: their final
/// dot-component is not `partkey`.
fn is_partkey_filename(name: &str) -> bool {
    let parts: Vec<&str> = name.split('.').collect();
    let np = parts.len();
    // Go requires at least `<name>.<first>.<last>.partkey`.
    if np < 4 || parts[np - 1] != "partkey" {
        return false;
    }
    let (first_str, last_str) = (parts[np - 3], parts[np - 2]);
    let (Ok(first), Ok(last)) = (first_str.parse::<u64>(), last_str.parse::<u64>()) else {
        return false;
    };
    if first > last {
        return false;
    }
    // The `%d` round-trip: rejects leading zeros, `+` signs, and any other
    // spelling that wouldn't have been produced by `PartKeyFilename`.
    first_str == first.to_string() && last_str == last.to_string()
}

/// Discover go-algorand `.partkey` files in `dir`, mirroring
/// `AlgorandFullNode.loadParticipationKeys`
/// (`../go-algorand/node/node.go:1020-1088` @ v4.6.0-stable), which reads
/// the node's genesis directory and considers every entry whose name
/// satisfies `config.IsPartKeyFilename`.
///
/// Parity notes:
/// - An unreadable directory is a hard error, exactly as in Go
///   (`could not read directory %v`). A *missing* directory is the
///   caller's business — `run` only calls this for paths it has already
///   established exist, so a read failure here really is a broken node.
/// - Names that don't match are skipped silently, as in Go.
/// - Results are sorted so import order (and therefore the log
///   transcript) is deterministic; Go inherits `os.ReadDir`'s sort.
fn discover_partkey_files(dir: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let entries = std::fs::read_dir(dir).map_err(|e| {
        anyhow::anyhow!(
            "could not read participation key directory {}: {}",
            dir.display(),
            e
        )
    })?;
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| {
            anyhow::anyhow!(
                "could not read an entry of participation key directory {}: {}",
                dir.display(),
                e
            )
        })?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !is_partkey_filename(name) {
            continue;
        }
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        found.push(path);
    }
    found.sort();
    Ok(found)
}

/// Resolve the full set of `.partkey` files to bridge into the registry at
/// startup: the explicit `--import-partkey` paths, plus everything
/// auto-discovered under `--partkey-dir` and under the Go-style genesis
/// directory `<data_dir>/<genesis_id>`.
///
/// The genesis-directory scan is the parity path: it is where
/// `goal network create` drops each node's key
/// (`netroot/Node1/phase6net-v1/Wallet1.0.1500.partkey`) and where Go's
/// `loadParticipationKeys` looks. Pointing `--data-dir` at a
/// goal-generated node directory therefore needs no conversion step at
/// all, which is the acceptance bar for issue #468.
///
/// Duplicates are collapsed so a path named explicitly *and* found by a
/// scan is only imported once; `import_go_partkeys` tolerates re-imports
/// anyway, but a deduplicated list keeps the startup log honest.
fn resolve_partkey_imports(
    explicit: &[PathBuf],
    partkey_dirs: &[PathBuf],
    data_dir: Option<&Path>,
    genesis_id: &str,
) -> anyhow::Result<Vec<PathBuf>> {
    let mut dirs: Vec<PathBuf> = partkey_dirs.to_vec();
    // Go parity: algod always scans its genesis dir, no flag required.
    if let Some(data_dir) = data_dir {
        let genesis_dir = data_dir.join(genesis_id);
        if genesis_dir.is_dir() && !dirs.iter().any(|d| d == &genesis_dir) {
            info!(
                dir = %genesis_dir.display(),
                "scanning the genesis directory for participation keys (go-algorand parity)"
            );
            dirs.push(genesis_dir);
        }
    }

    let mut out: Vec<PathBuf> = Vec::new();
    let push_unique = |p: PathBuf, out: &mut Vec<PathBuf>| {
        if !out.iter().any(|existing| existing == &p) {
            out.push(p);
        }
    };
    for p in explicit {
        push_unique(p.clone(), &mut out);
    }
    for dir in &dirs {
        for path in discover_partkey_files(dir)? {
            info!(
                path = %path.display(),
                "discovered go-algorand participation key file"
            );
            push_unique(path, &mut out);
        }
    }
    Ok(out)
}

/// Resolve the genesis id/hash `BlockValidatorBridge` should treat as
/// "expected" for every proposal payload it validates, reconciling the
/// CLI-derived placeholder (`cli_genesis_id`/`cli_genesis_hash`, resolved
/// from `--genesis-id`/`--genesis-hash`/`--network` before the ledger is
/// even open) against what the ledger's own genesis actually is.
///
/// Issue #1066 root cause: prior to this reconciliation, `participate::run`
/// passed the raw CLI placeholder straight into `BlockValidatorBridge`
/// unconditionally. But the real genesis id baked into block 0's header
/// (and propagated to every later round via `prev.genesis_id.clone()`,
/// `algo_ledger::block_header`) is the *combined*
/// `format!("{network}-{id}", genesis.network, genesis.id)`
/// (`algo_ledger::genesis::make_genesis_block`) — not the bare
/// `--genesis-id` value, and not necessarily accompanied by a matching
/// `--genesis-hash` (most CLI invocations omit it, defaulting to
/// `[0u8; 32]`). Whenever those differ, `algo_validate::block::validate_block`'s
/// genesis-consistency check rejects every peer's proposal payload — a
/// proposal this node did not author and therefore cannot skip validating,
/// unlike its own. A lone, 100%-stake voter never exercises this path at
/// all (it never needs to validate anyone else's proposal), which is why
/// this stayed invisible in every single-voter multi-node test; it
/// surfaces the moment a second, independently-signing voter's proposal
/// must be validated to reach cert quorum. Confirmed live: instrumenting
/// `BlockValidatorBridge::validate` in a two-voter reproduction showed
/// exactly one call, for round 1 on the non-proposing side, with
/// `expected_genesis_id="v1" block_genesis_id="algod-rust-sync-test-v1"
/// genesis_hash_match=false`.
///
/// Once the ledger has a real genesis (freshly seeded, or already
/// persisted from a prior run), its own `genesis_id()`/`genesis_hash()`
/// are authoritative and must win. Only a brand-new ledger with no genesis
/// at all yet (pure catchup from peers, genesis still unknown) falls back
/// to the CLI-resolved placeholder.
fn resolve_effective_genesis_expectations(
    cli_genesis_id: String,
    cli_genesis_hash: [u8; 32],
    ledger_genesis_id: &str,
    ledger_genesis_hash: &[u8; 32],
) -> (String, [u8; 32]) {
    if ledger_genesis_id.is_empty() {
        (cli_genesis_id, cli_genesis_hash)
    } else {
        (ledger_genesis_id.to_string(), *ledger_genesis_hash)
    }
}

/// Seed `accountbase` + `accounttotals` from a `genesis.json` when the ledger
/// is brand new.
///
/// This is the same bootstrap `relay --genesis-json` performs (see
/// `commands/relay.rs`, PLAN-32 / TASK-95). A participation node needs it for
/// a *stricter* reason than a relay does: without genesis balances the node
/// has no online stake table, so it can neither run sortition for its own
/// keys nor validate anybody else's proposals — it would sit at round 0
/// forever on a fresh private network.
///
/// "Already seeded" is `accounttotals` row presence, not `online_stake > 0`,
/// so a restart against a populated volume is a no-op.
pub(crate) fn seed_ledger_from_genesis(
    ledger: &mut SqliteLedger,
    genesis_path: &Path,
    latest: u64,
) -> anyhow::Result<()> {
    let source = genesis_path.display().to_string();
    // The file is read lazily: an already-seeded ledger never touches it.
    seed_ledger_from_genesis_with(ledger, &source, latest, || {
        algo_ledger::read_genesis_text(genesis_path).map_err(|e| {
            anyhow::anyhow!(
                "failed to read genesis.json at {}: {}",
                genesis_path.display(),
                e
            )
        })
    })
}

/// [`seed_ledger_from_genesis`] on an in-memory genesis document (`source`
/// is only for logs). Used to seed a fresh ledger from a preset's vendored
/// genesis when no `--genesis-json` is given (issue #2069).
pub(crate) fn seed_ledger_from_genesis_str(
    ledger: &mut SqliteLedger,
    genesis_str: &str,
    source: &str,
    latest: u64,
) -> anyhow::Result<()> {
    seed_ledger_from_genesis_with(ledger, source, latest, || Ok(genesis_str.to_string()))
}

/// Shared seeding core: `load_genesis` runs only when the ledger actually
/// needs seeding.
fn seed_ledger_from_genesis_with(
    ledger: &mut SqliteLedger,
    source: &str,
    latest: u64,
    load_genesis: impl FnOnce() -> anyhow::Result<String>,
) -> anyhow::Result<()> {
    let already_seeded = ledger.has_account_totals().unwrap_or(false);
    if already_seeded {
        info!(
            latest_round = latest,
            "ledger already seeded (accounttotals row present); skipping genesis bootstrap"
        );
        return Ok(());
    }
    if latest > 0 {
        anyhow::bail!(
            "ledger at round {latest} has blocks but no accounttotals row — refusing to \
             re-seed genesis over accumulated history. Delete the ledger DB pair and restart."
        );
    }
    let genesis_str = load_genesis()?;
    let genesis = parse_genesis_json(&genesis_str)
        .map_err(|e| anyhow::anyhow!("failed to parse genesis.json: {}", e))?;
    ledger
        .begin_block()
        .map_err(|e| anyhow::anyhow!("begin_block during genesis seed: {}", e))?;
    populate_store(ledger, &genesis)
        .map_err(|e| anyhow::anyhow!("populate_store from genesis: {}", e))?;
    seed_account_totals_from_genesis(ledger, &genesis)
        .map_err(|e| anyhow::anyhow!("seed_account_totals_from_genesis: {}", e))?;
    // Store the round-0 genesis block, exactly as `algod-rust node` does.
    //
    // Without it the ledger has account state but no block-0 *header*, and
    // the block header is where the committee seed lives. Agreement's
    // `LedgerReader::seed(0)` (the lookback seed for round 1) then fails
    // with "seed not found in header for round 0", so the node cannot run
    // sortition for its own keys, cannot verify anybody else's round-1
    // votes, and cannot authenticate a fetched round-1 certificate during
    // catchup — it can never leave round 1. Issue #478.
    let genesis_block = make_genesis_block(&genesis)
        .map_err(|e| anyhow::anyhow!("building genesis block: {}", e))?;
    let blk_data = canonical_encode_block(&genesis_block);
    let hdr_data = canonical_encode_block_header_from_block(&genesis_block);
    ledger
        .put_block(0, &genesis_block.current_protocol, &hdr_data, &blk_data)
        .map_err(|e| anyhow::anyhow!("put_block(0) for genesis: {}", e))?;
    // Seed the running txn-counter from the genesis block header (1000 under
    // modern protocols); block 0 is never applied, so nothing else would.
    ledger.set_txn_counter(genesis_block.txn_counter);
    ledger
        .commit_block()
        .map_err(|e| anyhow::anyhow!("commit_block during genesis seed: {}", e))?;
    info!(
        genesis_path = %source,
        allocations = genesis.alloc.len(),
        online_stake = ledger.online_stake().unwrap_or(0),
        "seeded ledger from genesis (accountbase + accounttotals + block 0)"
    );
    Ok(())
}

/// Run the participate command: start the agreement protocol and participate
/// in consensus using the provided participation keys.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    ledger_path: &Path,
    genesis_id: Option<&str>,
    network: &str,
    peers: &[String],
    partkey_path: &Path,
    import_partkeys: &[PathBuf],
    partkey_dirs: &[PathBuf],
    genesis_json_path: Option<&Path>,
    listen_address: Option<&str>,
    relay_messages: bool,
    genesis_hash_hex: Option<&str>,
    rest_opts: RestOptions,
    p2p_opts: P2pOptions,
    network_opts: NetworkOptions,
    node_config: algo_config::Local,
    dns_bootstrap_override: Option<&str>,
    catchup_opts: CatchupPeerOptions,
) -> anyhow::Result<()> {
    // Load `<data_dir>/consensus.json` (if present) and merge it onto the
    // built-in consensus table, exactly like `node.rs`'s `run_node` already
    // does for `node start` (issue #750/#762). Found missing here during
    // issue #814's live mixed-cluster verification: `participate` --
    // the actual entry point a consensus-participating node runs, and the
    // one `ops/mixed-cluster/` uses -- never called this, so a
    // `consensus.json` override dropped into a participating node's data
    // dir was silently ignored while the very same file worked for
    // `node start`. Must happen before the ledger/participation/agreement
    // machinery below ever evaluates a transaction or block, matching
    // `node.rs`'s write-once/thread-safety contract (see
    // `install_consensus_overrides`'s doc comment).
    // One shared builder (`network_common::install_consensus`): dev-network
    // shortening, the preset's bundle (aramidmain, #2070) and the data-dir
    // file. `network` is the CLI `--network` value (the proxy for the genesis
    // network id, as `node.rs` reads it off `genesis.json`); the bundle also
    // needs any explicit `--genesis-id` / `--genesis-hash` to match the
    // preset, so a private net reusing the name gets none. A data dir means
    // the file is honoured for every network (#750/#762/#814); without one
    // only bundled chains install anything.
    {
        use crate::commands::network_common::{install_consensus, ChainId, InstallMode};
        let hash = genesis_hash_hex
            .map(parse_genesis_hash)
            .transpose()?
            .filter(|h| *h != [0u8; 32]);
        let chain = ChainId {
            network,
            genesis_id: genesis_id.filter(|id| !id.is_empty()),
            genesis_hash: hash,
        };
        let data_dir = rest_opts.data_dir.as_deref();
        let mode = if data_dir.is_some() {
            InstallMode::Always
        } else {
            InstallMode::OnlyWithBundle
        };
        install_consensus(&chain, data_dir, mode)?;
    }

    let resolved_p2p = p2p_opts.resolve();
    let network_mode = resolved_p2p.mode;
    // Go: `Local.ValidateP2PHybridConfig` (`config/localTemplate.go:801`,
    // issue #949) — reject a hybrid-mode configuration up front rather than
    // silently running with a half-configured hybrid mode (e.g. a WS
    // listen address but no P2P one, which would leave the net-identity
    // challenge dedup this validation exists for unable to work). Checked
    // against the addresses that will actually be used below
    // (`listen_address`/`resolved_p2p.listen_address`), not
    // `node_config.p2p_hybrid_net_address` (round-trip-only — see its doc
    // comment in `algo_config`).
    if let Err(e) = algo_config::validate_p2p_hybrid_config(
        resolved_p2p.enable_p2p_hybrid_mode,
        listen_address,
        resolved_p2p.listen_address.as_deref(),
        &node_config.public_address,
    ) {
        anyhow::bail!("invalid P2P hybrid configuration: {e}");
    }
    // Resolve genesis ID: use the provided value, or look it up by network name.
    //
    // This is only a placeholder until the ledger is opened below: it is
    // either the raw `--genesis-id` CLI value or a known-network lookup,
    // NEITHER of which is guaranteed to equal the real, combined genesis id
    // (`"{network}-{id}"`, `algo_ledger::genesis::make_genesis_block`) that
    // ends up in block 0's header and every descendant block thereafter
    // (`prev.genesis_id.clone()`, `algo_ledger::block_header`). See the
    // override right after the ledger is opened/seeded for why this
    // distinction is consensus-critical, not cosmetic.
    let mut resolved_genesis_id = match genesis_id {
        Some(id) if !id.is_empty() => id.to_string(),
        _ => genesis_id_for(network)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "unknown network '{}': use --genesis-id to specify the genesis ID",
                    network
                )
            })?
            .to_string(),
    };

    // Parse genesis hash (default to zeros if not provided). Same
    // placeholder caveat as `resolved_genesis_id` above: a fresh network
    // booted from `--genesis-json` almost never also passes a matching
    // `--genesis-hash`, so this defaults to all-zero here.
    let mut genesis_hash = match genesis_hash_hex {
        Some(hex_str) => parse_genesis_hash(hex_str)?,
        None => [0u8; 32],
    };

    info!(
        ledger = %ledger_path.display(),
        genesis_id = %resolved_genesis_id,
        network = network,
        peers = peers.len(),
        partkey = %partkey_path.display(),
        listen = listen_address.unwrap_or("none"),
        "starting consensus participation"
    );

    // -----------------------------------------------------------------------
    // 1. Open the SQLite ledger (shared between agreement and pool bridges).
    // -----------------------------------------------------------------------
    // Resolve per-resource directory overrides (issue #953:
    // `HotDataDir`/`ColdDataDir`/`TrackerDBDir`/`BlockDBDir`/`CrashDBDir`)
    // before opening anything, so the tracker DB, block DB, and crash DB
    // each land in their configured location.
    migrate_cold_data_files(ledger_path, &node_config)?;
    let resolved_paths = resolve_resource_paths(ledger_path, &node_config);
    for resolved_dir in [
        resolved_paths.tracker_path.parent(),
        resolved_paths.block_path.parent(),
        resolved_paths.crash_path.parent(),
        Some(resolved_paths.stateproof_dir.as_path()),
    ]
    .into_iter()
    .flatten()
    {
        std::fs::create_dir_all(resolved_dir).map_err(|e| {
            anyhow::anyhow!(
                "failed to create resource directory {}: {}",
                resolved_dir.display(),
                e
            )
        })?;
    }
    let mut sqlite_ledger =
        open_and_configure_participate_ledger(ledger_path, &resolved_paths, &node_config)?;

    let latest = sqlite_ledger.current_round().0;
    info!(path = %ledger_path.display(), latest_round = latest, "opened ledger database");

    // Optional: bootstrap genesis state when the ledger is fresh. Mirrors
    // `relay --genesis-json`; see `seed_ledger_from_genesis` for why a
    // participation node needs it even more than a relay does.
    if let Some(genesis_path) = genesis_json_path {
        seed_ledger_from_genesis(&mut sqlite_ledger, genesis_path, latest)?;
    } else if latest == 0 {
        // Issue #2069: a fresh ledger on a preset that vendors its genesis
        // (voimain) is seeded from the embedded document, so `--genesis-json`
        // is optional there. Only when the placeholder genesis id is the
        // preset's own; any other `--genesis-id` needs an explicit file.
        if let Some(g) =
            crate::commands::network_common::vendored_genesis_json(network, &resolved_genesis_id)
        {
            seed_ledger_from_genesis_str(&mut sqlite_ledger, g, "embedded preset genesis", latest)?;
        }
    }

    // Issue #1066: the CLI-derived placeholders resolved above must not be
    // trusted once the ledger has a real genesis on disk. See
    // `resolve_effective_genesis_expectations`'s doc comment for why.
    // Issue #1895: build the knock-offline candidate index now, before the
    // ledger is shared, rather than inside the first proposal's ledger-mutex
    // hold (a full online-set scan, ~0.2 s at 100k online accounts).
    {
        let started = std::time::Instant::now();
        let indexed = sqlite_ledger.warm_knock_index();
        info!(
            indexed,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "warmed the knock-offline candidate index"
        );
    }

    (resolved_genesis_id, genesis_hash) = resolve_effective_genesis_expectations(
        resolved_genesis_id,
        genesis_hash,
        sqlite_ledger.genesis_id(),
        sqlite_ledger.genesis_hash(),
    );

    let ledger = Arc::new(Mutex::new(sqlite_ledger));

    // Open (and immediately close) the agreement crash recovery database
    // alongside the ledger, purely to fail fast at startup if it can't be
    // opened (e.g. a permissions problem) rather than only discovering that
    // once the agreement service actually starts. Without a working crash
    // db, agreement state is never persisted before votes are broadcast, so
    // a crash-restart could cause equivocation. Mirrors Go's
    // `node/node.go:305-323`. See [[DOC-21]] §3.7.
    //
    // The real, long-lived connection used by the agreement service is
    // opened fresh on every `ParticipateAgreementControl::build_cycle` call
    // (issue #940) — a live catchpoint-catchup pause/resume tears the
    // agreement `Service` down and rebuilds it, and `Parameters::crash_db`
    // is consumed by `Service::start`, so each cycle needs its own handle.
    drop(open_crash_db(&resolved_paths.crash_path)?);

    // -----------------------------------------------------------------------
    // 2. Open the participation key store.
    // -----------------------------------------------------------------------
    let part_store = ParticipationStore::open(partkey_path).map_err(|e| {
        anyhow::anyhow!(
            "failed to open participation key store at {}: {}",
            partkey_path.display(),
            e
        )
    })?;

    // Bridge go-algorand `.partkey` files into the registry schema before
    // counting keys, so a node whose only key material comes from a
    // `goal network create` netroot still boots with live keys.
    let to_import = resolve_partkey_imports(
        import_partkeys,
        partkey_dirs,
        rest_opts.data_dir.as_deref(),
        &resolved_genesis_id,
    )?;
    if !to_import.is_empty() {
        let n = import_go_partkeys(&part_store, &to_import)?;
        info!(
            requested = to_import.len(),
            inserted = n,
            "imported go-algorand participation keys into the registry"
        );
    }

    let key_count = part_store.get_all().map(|v| v.len()).unwrap_or(0);
    info!(
        path = %partkey_path.display(),
        keys = key_count,
        "opened participation key store"
    );

    if key_count == 0 {
        warn!("No participation keys found — node will not produce valid proposals or votes");
    } else {
        // Check whether loaded keys have the required VRF/vote secrets.
        // Records missing vote_id or vrf_public_key will be filtered out by
        // the key manager and won't contribute to consensus.
        if let Ok(records) = part_store.get_all() {
            let missing: Vec<_> = records
                .iter()
                .filter(|r| r.vote_id.is_none() || r.vrf_public_key.is_none())
                .collect();
            for rec in &missing {
                warn!(
                    account = %rec.account,
                    participation_id = %rec.participation_id,
                    vote_id_present = rec.vote_id.is_some(),
                    vrf_key_present = rec.vrf_public_key.is_some(),
                    "participation key is missing vote_id or VRF key — it will not produce valid consensus messages"
                );
            }
        }
    }

    // A second connection to the same participation-key database, for the
    // autonomous heartbeat service (issue #820). `part_store` itself is
    // moved into `AgreementKeyManagerBridge` below, so the heartbeat
    // service -- which only ever reads (`get_for_voting_round`,
    // `get_for_round`), never writes -- gets its own handle rather than
    // sharing that one. Opened here (after the go-algorand `.partkey`
    // import above) so it sees the fully-migrated database.
    let heartbeat_part_store = ParticipationStore::open(partkey_path).map_err(|e| {
        anyhow::anyhow!(
            "failed to open a second participation key store handle (for the heartbeat \
             service) at {}: {}",
            partkey_path.display(),
            e
        )
    })?;

    // A third connection to the same participation-key database, for the
    // state proof worker.
    let stateproof_part_store = ParticipationStore::open(partkey_path).map_err(|e| {
        anyhow::anyhow!(
            "failed to open a third participation key store handle (for the state-proof \
             service) at {}: {}",
            partkey_path.display(),
            e
        )
    })?;

    // -----------------------------------------------------------------------
    // 3. Build the gossip network node.
    //
    // Mode selection (#542): mirrors go-algorand's `node.go` `newNode`
    // (`recreateNetwork`), which constructs exactly one of a WS network,
    // a P2P network, or a hybrid of both, keyed off
    // `cfg.EnableP2P`/`cfg.EnableP2PHybridMode`. `WsOnly` and `Hybrid`
    // both run the existing WS-gossip stack unchanged; `P2pOnly` must
    // open no WS-gossip listener and dial no WS peers at all — this is
    // the "no leak" guarantee the issue requires. `ws_active` below is a
    // direct, mechanical translation of `NetworkMode::ws_listener_active`,
    // whose per-mode semantics (including the "no leak" guarantee) are
    // unit-tested in `p2p_transport.rs`
    // (`ws_only_runs_ws_listener_and_no_p2p`, `p2p_only_runs_no_ws_listener`,
    // `hybrid_runs_both`).
    // -----------------------------------------------------------------------
    // Issue #1189: `DisableNetworking` always wins over an otherwise-active
    // mode — see `networking_active`'s doc comment.
    let ws_active = networking_active(
        network_mode.ws_listener_active(),
        node_config.disable_networking,
    );
    // Issue #2745: go's block route gate, from the addresses as configured
    // (before `EnableGossipService` drops the WS listener below: go's
    // `NetAddress` side effect does not depend on it).
    let serve_block_route = go_enables_block_service(
        node_config.enable_block_service,
        resolved_p2p.enable_p2p && !resolved_p2p.enable_p2p_hybrid_mode,
        listen_address,
        resolved_p2p.listen_address.as_deref(),
    );
    let effective_listen_address = if ws_active {
        listen_address.map(|s| s.to_string())
    } else {
        if listen_address.is_some() && !node_config.disable_networking {
            warn!(
                "P2P-only mode is active (--enable-p2p without --enable-p2p-hybrid-mode); \
                 ignoring --listen-address — no WS-gossip listener will be opened. Use \
                 --p2p-listen-address instead."
            );
        } else if listen_address.is_some() {
            warn!(
                "DisableNetworking is true in config.json; ignoring --listen-address — no \
                 WS-gossip listener will be opened and no peers will be dialed."
            );
        }
        None
    };

    // Resolve networking config.json fields (issue #748): CLI flags win
    // when explicitly passed, otherwise the loaded `config.json` (`Local`,
    // itself already carrying go-matching built-in defaults) applies.
    // This closes the prior `relay`-only gap for these knobs on
    // `participate`.
    let resolved_net = network_opts.resolve(&node_config);
    let rate_limit_window_secs = network_opts
        .connections_rate_limiting_window_seconds
        .unwrap_or(node_config.connections_rate_limiting_window_seconds);

    let phonebook = Arc::new(Phonebook::new(
        resolved_net.connections_rate_limiting_count as usize,
        Duration::from_secs(rate_limit_window_secs),
    ));
    // `phonebook.json`'s `Include` allow-list (issue #949, go:
    // `config.LoadPhonebook`) — an optional, legacy operator escape hatch
    // for pinning bootstrap peers independent of `--peers`/DNS discovery.
    // Loaded as persistent peers so `replace_peer_list`'s DNS-driven
    // refresh below never evicts them.
    if let Some(dir) = rest_opts.data_dir.as_deref() {
        match algo_network::phonebook_file::load_phonebook(dir) {
            Ok(entries) if !entries.is_empty() => {
                info!(count = entries.len(), "loaded phonebook.json include list");
                phonebook.add_persistent_peers(
                    &algo_network::phonebook::websocket_addresses(&entries),
                    "phonebook.json",
                    RELAY_ROLE,
                );
            }
            Ok(_) => {}
            Err(e) => {
                warn!(error = %e, "failed to load phonebook.json; continuing without it");
            }
        }
    }
    if ws_active && !peers.is_empty() {
        phonebook.replace_peer_list(
            &algo_network::phonebook::websocket_addresses(peers),
            "cli",
            RELAY_ROLE,
        );
        info!(count = peers.len(), "added initial peer addresses");
    } else if !ws_active && !peers.is_empty() {
        warn!(
            "P2P-only mode is active; ignoring --peers (WS-gossip peer list) — use \
             --p2p-bootstrap-peers instead."
        );
    } else if ws_active && peers.is_empty() {
        // No explicit --peers: fall back to DNS SRV discovery on known
        // networks, mirroring `sync --gossip`/`observe` (issue #748 — this
        // was previously entirely absent from `participate`, which had no
        // way to find peers besides an explicit --peers list).
        if let Some(network_name) = genesis_id_for(network).map(|_| network) {
            let (dns_template, dns_overridden) =
                crate::commands::network_common::effective_dns_bootstrap(
                    network_name,
                    dns_bootstrap_override,
                    &node_config.dns_bootstrap_id,
                );
            match algo_network::Discovery::new(
                phonebook.clone(),
                Box::new(
                    algo_network::HickorySrvResolver::new_with_dnssec_validation(
                        resolve_fallback_dns_resolver(&node_config.fallback_dns_resolver_address),
                        node_config.dns_security_srv_enforced(),
                    ),
                ),
                dns_template,
                network_name,
                dns_overridden,
            ) {
                Ok(discovery) => {
                    discovery.refresh_phonebook_addresses().await;
                    info!("DNS discovery complete");
                }
                Err(e) => {
                    warn!(error = %e, "DNS bootstrap discovery failed; continuing with no peers");
                }
            }
        } else {
            debug!(
                network = network,
                "no --peers and unrecognized network name; skipping DNS discovery"
            );
        }
    }

    // `EnableGossipService` (go: gates the gossip WS listener itself,
    // independent of whether a listen address is configured) — when
    // false, suppress listening entirely even if `--listen-address` was
    // given (issue #748).
    let effective_listen_address = if node_config.enable_gossip_service {
        effective_listen_address
    } else {
        if effective_listen_address.is_some() {
            warn!(
                "EnableGossipService is false in config.json; ignoring --listen-address — \
                 no WS-gossip listener will be opened"
            );
        }
        None
    };

    // Issue #788 (`enrichNetworkingConfig`'s `GossipFanout` bump,
    // `config/config.go:170-179`): once a node has a real listen address
    // (go's `NetAddress != ""` equivalent), its `GossipFanout` gets bumped
    // to go's relay default unless explicitly overridden. Computed before
    // `effective_listen_address` is moved into `net_address` below.
    //
    // Go: `Local.IsListenServer` (`config/localTemplate.go:779`, issue
    // #949) — the canonical derivation, replacing the prior ad hoc
    // `effective_listen_address.is_some()` (which only ever asked "is the
    // WS listener open", silently wrong for `P2pOnly` mode, where no WS
    // listener ever opens but the node can still be a P2P listen server).
    // `resolved_p2p.enable_p2p`/`enable_p2p_hybrid_mode` are passed rather
    // than `node_config.enable_p2p`/`enable_p2p_hybrid_mode` because those
    // are the flags that actually produced `network_mode` above (see
    // `ResolvedP2p`'s doc comment).
    let is_listen_server = algo_config::is_listen_server(
        resolved_p2p.enable_p2p,
        resolved_p2p.enable_p2p_hybrid_mode,
        effective_listen_address.as_deref(),
        resolved_p2p.listen_address.as_deref(),
    );

    let net_config = WebsocketNetworkConfig {
        genesis_id: resolved_genesis_id.clone(),
        network_id: network.to_string(),
        net_address: effective_listen_address,
        // Default participation nodes to "peer" (non-relay) mode;
        // `--relay-messages`/`ForceRelayMessages` let callers opt this
        // node into forwarding gossip even without a listen address.
        // `WebsocketNetwork` itself now derives the *effective* forwarding
        // decision as `net_address.is_some() || relay_messages` (go's
        // `IsListenServer() || ForceRelayMessages`) — see issue #748's fix
        // to `ws_network.rs`; this field is just go's `ForceRelayMessages`
        // input, OR'd from both the CLI flag and `config.json`. In
        // P2P-only mode `net_address` is forced to `None` above, so this
        // can never open a listener regardless.
        relay_messages: ws_active && (relay_messages || node_config.force_relay_messages),
        // No additional floor is applied on top of `resolve_gossip_fanout`
        // here (unlike the pre-#788 code, which unconditionally floored at
        // `DEFAULT_GOSSIP_FANOUT`): go's `GossipFanout` has no minimum, so
        // an operator who explicitly configures a small value gets exactly
        // that, floored only by `--peers`' own count — `relay.rs` was
        // fixed the same way for consistency between the two commands.
        gossip_fanout: resolve_gossip_fanout(&node_config, is_listen_server, peers.len()),
        max_connections_per_ip: resolved_net.max_connections_per_ip,
        incoming_connections_limit: resolved_net.incoming_connections_limit,
        enable_gossip_service: node_config.enable_gossip_service,
        public_address: node_config.public_address.clone(),
        connections_rate_limiting_count: resolved_net.connections_rate_limiting_count,
        connections_rate_limiting_window: Duration::from_secs(rate_limit_window_secs),
        broadcast_connections_limit: resolved_net.broadcast_connections_limit,
        tls_cert_file: resolved_net.tls_cert_file,
        tls_key_file: resolved_net.tls_key_file,
        block_service_mem_cap: node_config.block_service_mem_cap,
        // Message-hash dedup filter sizing + localhost rate-limit
        // exemption (issue #768).
        enable_incoming_message_filter: node_config.enable_incoming_message_filter,
        incoming_message_filter_bucket_count: node_config
            .incoming_message_filter_bucket_count
            .max(0) as usize,
        incoming_message_filter_bucket_size: node_config.incoming_message_filter_bucket_size.max(0)
            as usize,
        enable_outgoing_network_message_filtering: node_config
            .enable_outgoing_network_message_filtering,
        outgoing_message_filter_bucket_count: node_config
            .outgoing_message_filter_bucket_count
            .max(0) as usize,
        outgoing_message_filter_bucket_size: node_config.outgoing_message_filter_bucket_size.max(0)
            as usize,
        disable_localhost_connection_rate_limit: node_config
            .disable_localhost_connection_rate_limit,
        // Issue #1088: wires go's `EnableRequestLogger` through to the
        // relay's HTTP request-logging middleware (`request_logger.rs`).
        enable_request_logger: node_config.enable_request_logger,
        // Issue #1157: wires go's `UseXForwardedForAddressField` through to
        // inbound connection tracking (`request_tracker.rs`).
        use_x_forwarded_for_address_field: node_config.use_x_forwarded_for_address_field.clone(),
        // Issue #1191: wires go's `ForceFetchTransactions` through to
        // `wantTXGossip` seeding, matching `network/wsNetwork.go`'s
        // `wn.relayMessages || wn.config.ForceFetchTransactions` gate. This
        // is the field's real effect on a non-relay participation node: it
        // keeps a peer subscribed to `TX` gossip (and disables the dynamic
        // role-transition narrowing) even though it neither relays nor
        // participates, e.g. for an operator who wants full mempool
        // visibility for local tooling.
        force_fetch_transactions: node_config.force_fetch_transactions,
        // Issue #1239: wires go's `EnableVoteCompression` through to
        // `advertise_vote_compression`'s call sites in `ws_network.rs`.
        enable_vote_compression: node_config.enable_vote_compression,
        vote_compression_table_size: node_config.normalized_vote_compression_table_size(),
        // Issue #1316: wires go's `DisableOutgoingConnectionThrottling`
        // through to `throttled_outgoing_connections`'s post-seed override.
        disable_outgoing_connection_throttling: node_config.disable_outgoing_connection_throttling,
        // Issue #1320: wires go's `NetworkProtocolVersion` override through
        // to the handshake's supported-version list (both directions).
        network_protocol_version: node_config.network_protocol_version.clone(),
        ..Default::default()
    };

    // both transports filter alike
    let broadcast_connections_limit = net_config.broadcast_connections_limit;
    let outgoing_message_filter = net_config
        .enable_outgoing_network_message_filtering
        .then_some((
            net_config.outgoing_message_filter_bucket_count,
            net_config.outgoing_message_filter_bucket_size,
        ));
    let gossip_node = Arc::new(WebsocketNetwork::new(net_config, phonebook.clone()));

    // -------------------------------------------------------------------
    // Construct the transaction pool early and register the inbound TX
    // handler on the multiplexer **before** starting the listener. If
    // we start the gossip node first and register after, inbound TX
    // frames that arrive during the startup window fall through to
    // `Multiplexer::handle`'s Ignore fallback and are silently dropped
    // (PLAN-33 / TASK-69, gap G1 in DOC-23).
    // -------------------------------------------------------------------
    let pool_ledger_adapter = Arc::new(PoolLedgerAdapter::for_node(ledger.clone(), &node_config));
    // Issue #1043: the `BatchVerifier` verifies against the *same*
    // `VerifiedTransactionCache` instance `PoolLedgerAdapter::start_evaluator`
    // hands each `SimpleBlockEvaluator` -- cloning the concrete adapter's
    // field before it's erased to `Arc<dyn PoolLedger>` below is the only way
    // to get at it, since the trait object doesn't expose it. A group
    // verified here is therefore a cache *hit*, not redundant work, when
    // `pool.remember()`'s evaluator verifies it again.
    let verified_txn_cache = pool_ledger_adapter.verified_txn_cache.clone();
    // go v5.1.1 skips `GenerateBlock` for a round in which no local account
    // holds a participation key; the pool asks the registry for them.
    let mut pool = TransactionPool::new(
        pool_config_from_local(&node_config),
        pool_ledger_adapter as Arc<dyn algo_pool::traits::PoolLedger>,
    );
    match ParticipationStore::open(partkey_path) {
        Ok(store) => {
            pool = pool.with_voting_accounts(Arc::new(PartkeyVotingAccounts(Mutex::new(store))));
        }
        // Without the registry the pool generates a block every round, as
        // before go v5.1.1's skip.
        Err(e) => tracing::warn!(
            "cannot open the participation key store for the transaction pool at {}: {e}",
            partkey_path.display()
        ),
    }
    let pool = Arc::new(pool);
    // Issue #1134: inbound-gossip tx-handler per-tag `pool.remember()`
    // failure counters of the node's one `TxTagHandler`.
    let tx_pool_remember_counter = Arc::new(algo_network::TxPoolRememberCounter::new());
    // Issue #1251: inbound-gossip tx-handler per-tag `pool.test()`
    // (`checkAlreadyCommitted`-equivalent) rejection counters.
    let tx_pool_check_counter = Arc::new(algo_network::TxPoolCheckCounter::new());
    // StreamToBatch-equivalent async worker pool (issue #1017) wired into
    // the live gossip tx-admission path (issue #1043): every inbound TX-tag
    // group is routed through this shared pool for signature verification
    // *before* `pool.remember()`, mirroring go-algorand's `data/txHandler.go`
    // routing incoming groups through `StreamToBatch`
    // (`data/transactions/verify/txnBatch.go`) rather than verifying
    // synchronously inline per group. One node-wide instance, shared (same
    // `Arc`) across every `TxTagHandler` registered below (WS-gossip and,
    // if enabled, the libp2p P2P transport) -- mirrors the single
    // `VerifiedTransactionCache`/verifier pool go's `node.go` shares across
    // transports. Shut down alongside the rest of the network stack below
    // (see the `batch_verifier.cancel()` call in the shutdown sequence).
    let agreement_txn_cache = verified_txn_cache.clone();
    let batch_verifier = Arc::new(algo_validate::BatchVerifier::spawn(
        algo_validate::BatchVerifierConfig::default(),
        verified_txn_cache,
        Some(Arc::new(algo_ledger::LedgerHeaders(ledger.clone()))),
    ));
    // Issue #753: `TxSyncTimeoutSeconds`/`TxSyncIntervalSeconds`/
    // `TxSyncServeResponseSize` are threaded from `node_config` here rather
    // than left at `TxSyncerConfig::default()`.
    let tx_syncer_config = algo_network::TxSyncerConfig {
        sync_timeout: std::time::Duration::from_secs(
            node_config.tx_sync_timeout_seconds.max(0) as u64
        ),
        sync_interval: std::time::Duration::from_secs(
            node_config.tx_sync_interval_seconds.max(0) as u64
        ),
        server_response_size: node_config.tx_sync_serve_response_size.max(0) as usize,
    };
    // Application-call excessive-rate-limiter (ARL) (issue #821): protects
    // pool-admission resources from any single application generating
    // excessive gossip-pushed transaction volume or eval failures (go
    // `TxHandler.appLimiter`). See
    // `algo_pool::app_rate_limiter`'s module doc and
    // `algo_network::tx_tag_handler`'s module doc for the full design and
    // the go-algorand trace establishing this as the correct wiring point.
    check_tx_backlog_limits(&node_config)?;
    let app_rate_limiter = node_config.enable_tx_backlog_app_rate_limiting.then(|| {
        Arc::new(algo_pool::AppRateLimiter::new(
            node_config.tx_backlog_app_tx_rate_limiter_max_size.max(0) as usize,
            node_config.tx_backlog_app_tx_per_second_rate.max(0) as u64,
            std::time::Duration::from_secs(
                node_config.tx_backlog_service_rate_window_seconds.max(0) as u64,
            ),
        ))
    });
    // Serve blocks to peers, both over HTTP (`/v1/{genesisID}/block/{round}`)
    // and over gossip (`UniEnsBlockReq`). Registered before `start_arc()` so
    // the routes exist the moment the listener accepts its first connection.
    // Issue #478: without this a Rust node acting as a relay answered every
    // block request with 404 / timeout, so nothing could catch up from it.
    let block_service = Arc::new(
        BlockService::new(
            Arc::new(ParticipateBlockService {
                ledger: ledger.clone(),
            }) as Arc<dyn LedgerForBlockService>,
            resolved_genesis_id.clone(),
            node_config.block_service_mem_cap,
        )
        .with_proxy_field(&node_config.use_x_forwarded_for_address_field)
        .with_custom_fallback_endpoints(&node_config.block_service_custom_fallback_endpoints),
    );
    gossip_node.register_http_handler("/", block_service.http_router());

    // Issue #955: server-side catchpoint-tarball-serving endpoint (go's
    // `rpcs.LedgerService`) -- same gating as `relay.rs`'s identical wiring.
    //
    // Kept as an `Option<CatchpointService>` (rather than scoped to this
    // `if`) so the P2P-transport wiring below (issue #1024, the
    // `TestLedgerServiceP2P` half of the same upstream feature) can reuse
    // the exact same transport-agnostic router — `CatchpointService::new`
    // is cheap and stateless, but reusing one instance rather than building
    // a second keeps the "EnableLedgerService gates the whole endpoint"
    // logging/config story in one place, matching go's single
    // `MakeLedgerService` call shared across both of its transports
    // (`node/node.go`).
    let catchpoint_service: Option<CatchpointService> =
        if node_config.enable_ledger_service && !node_config.catchpoint_dir.is_empty() {
            let catchpoint_ledger = Arc::new(ParticipateCatchpointService {
                dir: std::path::PathBuf::from(&node_config.catchpoint_dir),
            });
            let service = CatchpointService::new(
                catchpoint_ledger as Arc<dyn LedgerForCatchpointService>,
                resolved_genesis_id.clone(),
            );
            gossip_node.register_http_handler("/", service.http_router());
            info!(
                dir = %node_config.catchpoint_dir,
                "catchpoint-serving endpoint enabled (EnableLedgerService)"
            );
            Some(service)
        } else {
            None
        };

    // Serve the TxSyncer pull protocol's HTTP endpoint (issue #774). Like
    // `block_service` above, this must be registered before `start_arc()`
    // so the route exists the moment the listener accepts its first
    // connection. `PoolPendingTxAggregate` is also reused below as the
    // `TxSyncer`'s own `PendingTxAggregate` — same pool, same snapshot
    // semantics.
    let tx_sync_pool_aggregate = Arc::new(algo_network::PoolPendingTxAggregate::new(pool.clone()));
    let tx_sync_service = algo_network::TxSyncService::new(
        tx_sync_pool_aggregate.clone(),
        resolved_genesis_id.clone(),
        tx_syncer_config.server_response_size,
    );
    gossip_node.register_http_handler("/", tx_sync_service.http_router());

    // `TxBacklogSize`/`TxBacklogReservedCapacityPerPeer`/
    // `EnableTxBacklogRateLimiting` (issue #1190): the bounded backlog
    // admission queue's real capacity, go's `TxHandler.backlogQueue`
    // capacity computed in `MakeTxHandler`.
    let tx_backlog_queue_capacity = tx_backlog_queue_capacity_from_local(&node_config);

    // Per-peer backlog-admission fairness gate (issue #1195), go's
    // `util.ElasticRateLimiter`/`erlClientMapper` analogue
    // (`data/txHandler.go:189-199`): guarantees a single flooding peer
    // cannot exhaust another peer's `TxBacklogReservedCapacityPerPeer`
    // reserved share of the shared backlog queue computed just above.
    // Shared (same `Arc`) across every `TxTagHandler` registered below
    // (WS-gossip and, if enabled, the libp2p P2P transport) so one
    // node-wide reservation pool sees traffic from both transports,
    // mirroring go's single `TxHandler.erl`. `TxBacklogServiceRateWindowSeconds`
    // is reused verbatim (not reimplemented) for the sliding window
    // `algo_pool::RedCongestionManager` uses once congestion control
    // engages, exactly as issue #821 already wired it for
    // `app_rate_limiter` above. See
    // `algo_network::TxBacklogPeerLimiter`.
    let tx_backlog_peer_limiter = node_config.enable_tx_backlog_rate_limiting.then(|| {
        Arc::new(
            algo_network::TxBacklogPeerLimiter::new(
                tx_backlog_queue_capacity,
                node_config.tx_backlog_reserved_capacity_per_peer.max(0) as usize,
                std::time::Duration::from_secs(
                    node_config.tx_backlog_service_rate_window_seconds.max(0) as u64,
                ),
            )
            .with_congestion_pct(node_config.tx_backlog_rate_limiting_congestion_pct),
        )
    });

    // go's node has one `TxHandler`: its caches, backlog and limiters see the
    // transactions of both transports.
    //
    // A group is relayed to this node's other peers once the pool has it (go
    // `TxHandler.net.Relay(...)`; `TestLineNetwork` row in
    // `docs/phase17/parity_network.md`). The P2P transport does not exist yet, so
    // with it active the relay target is set below, before its first message.
    let tx_dup_caches = algo_network::TxDupCaches::from_flags(
        node_config.tx_filter_raw_msg_enabled(),
        node_config.tx_filter_canonical_enabled(),
        node_config.tx_incoming_filter_max_size,
    );
    if let Some(cache) = &tx_dup_caches.raw {
        cache.rotate_every(algo_network::SALTED_CACHE_ROTATION);
    }
    let mut tx_tag_handler = algo_network::TxTagHandler::new(pool.clone())
        .with_dup_caches(tx_dup_caches)
        .with_batch_verifier(batch_verifier.clone())
        .with_remember_counter(tx_pool_remember_counter.clone())
        .with_check_counter(tx_pool_check_counter.clone());
    if let Some(limiter) = tx_backlog_peer_limiter {
        tx_tag_handler = tx_tag_handler.with_backlog_peer_limiter(limiter);
    }
    if let Some(limiter) = app_rate_limiter {
        tx_tag_handler = tx_tag_handler
            .with_app_rate_limiter(
                limiter,
                algo_network::AppLimiterThresholds::new(
                    node_config.tx_backlog_size.max(0) as usize,
                    node_config.tx_backlog_app_rate_limiting_congestion_pct,
                ),
            )
            .with_app_limiter_counting_peer_drops(
                node_config.tx_backlog_app_rate_limiting_count_erl_drops,
            );
    }
    let tx_relay = tx_tag_handler.relay_target();
    if !network_mode.p2p_active() {
        let _ = tx_relay.set(algo_network::TxRelay::Net(gossip_node.clone()));
    }
    let tx_tag_handler = Arc::new(tx_tag_handler.with_backlog_queue(tx_backlog_queue_capacity));
    let p2p_relay_counters = Arc::new(algo_network::P2pRelayCounters::default());
    let mut gossip_handlers = vec![algo_network::handler::TaggedMessageHandler {
        tag: algo_network::Tag::Transaction,
        handler: tx_tag_handler.clone(),
    }];
    // `EnableGossipBlockService` (go default: true, matching algod-rust's
    // prior always-on behavior) — gate the UniEnsBlockReq gossip-tag
    // handler so it can be turned off via config.json (issue #748).
    let block_request_handler = node_config.enable_gossip_block_service.then(|| {
        algo_network::BlockRequestHandler::start(
            Arc::clone(&block_service),
            node_config.catchup_parallel_blocks,
        )
    });
    if let Some(handler) = &block_request_handler {
        gossip_handlers.push(algo_network::handler::TaggedMessageHandler {
            tag: algo_network::Tag::UniEnsBlockReq,
            handler: handler.clone(),
        });
    }

    // The state proof worker, which go starts on every node (`node/node.go`).
    // As in go's `Worker.Start`, a `stateproof.sqlite` that cannot be opened
    // (not a database, a newer schema) is logged and the worker does not
    // start; the node still runs.
    let stateproof_sig_conn = match crate::commands::stateproof_service::open_sig_db(Some(
        &resolved_paths.stateproof_dir,
    )) {
        Ok(conn) => Some(Arc::new(std::sync::Mutex::new(conn))),
        Err(e) => {
            warn!(error = %e, "state-proof worker not started");
            None
        }
    };
    let stateproof_handler = stateproof_sig_conn.as_ref().map(|sig_conn| {
        let (handler, runtime) = crate::commands::stateproof_service::build_handler(
            ledger.clone(),
            Arc::clone(sig_conn),
        );
        (handler, runtime)
    });
    let (stateproof_handler, stateproof_runtime) = stateproof_handler.unzip();
    gossip_handlers.extend(stateproof_handler.clone());

    gossip_node.multiplexer().register_handlers(gossip_handlers);

    // -------------------------------------------------------------------
    // Bootstrap the pool's block evaluator from the current ledger tip
    // BEFORE starting the gossip network.
    //
    // Without this, submissions routed through `LocalTxBroadcaster`
    // (either in-process or via the REST `POST /v2/transactions` path)
    // fail with `PoolError::NoPendingBlockEvaluator` until agreement
    // commits its first block. The pool's `recompute_block_evaluator`
    // reads `ledger.latest()` + `block_hdr(latest)` to build the
    // evaluator, so the `Block` passed here is purely a trigger — its
    // fields are ignored. Mirrors go-algorand's `node.go:startNode`,
    // which calls `pool.OnNewBlock` during node initialization to
    // prime the pool.
    //
    // Bootstrapping before `start_arc()` closes the second startup
    // race noted in PLAN-33 / TASK-69 (gap G1 in DOC-23): inbound TX
    // frames that arrive immediately after the listener binds would
    // otherwise call `pool.remember()` on a pool with no evaluator
    // and surface as `NoPendingBlockEvaluator` errors.
    //
    // On a freshly-initialized ledger that lacks a tip block,
    // `recompute_block_evaluator` returns early and leaves the pool
    // without an evaluator, which is the pre-bootstrap behavior —
    // this call is strictly additive.
    // -------------------------------------------------------------------
    pool.on_new_block(&algo_types::Block::default(), &HashSet::new());

    // Issue #2704: a WS-only node with a `PublicAddress` takes part in go's
    // netidentity exchange (go `wsNetwork.setup`: a fresh random key,
    // `NetIdentityDedupNames(PublicAddress)` and one live peer per verified
    // identity); without one it stays out of it, as go. Before
    // `gossip_node.start_arc()`, so the very first dials carry it.
    if matches!(network_mode, NetworkMode::WsOnly) {
        // Issue #2838: go sets its priority scheme on this network only.
        gossip_node.set_prio_scheme(super::net_prio_scheme::NodePrioScheme::open(
            AgreementLedgerBridge::new(ledger.clone()),
            partkey_path,
            node_config.announce_participation_key,
        ));
        start_ws_only_identity(&gossip_node, &node_config.public_address);
    }

    // Issue #1189: `DisableNetworking` also gates the libp2p P2P transport,
    // not just the WS-gossip stack — same `networking_active` precedence as
    // `ws_active` above.
    let p2p_active = networking_active(network_mode.p2p_active(), node_config.disable_networking);
    // Issue #2716: a Hybrid node's WS leg signs its identity with the P2P
    // key, so it starts only once the P2P transport is up and the identity
    // is armed (`start_hybrid_ws_leg` below), as go's `NewHybridP2PNetwork`
    // configures it before `Start`.
    let hybrid_ws_leg = matches!(network_mode, NetworkMode::Hybrid) && p2p_active;
    // Issue #2720: go's `NewHybridP2PNetwork` creates the identity tracker
    // both legs share before either exists (`identityTracker :=
    // NewIdentityTracker()`, `network/hybridNetwork.go:50`) and gives it to
    // the P2P network at construction (`:66`) and to the WS network
    // (`:71-75`), all before `Start` (`:209`).
    let hybrid_identity =
        hybrid_ws_leg.then(|| Arc::new(dual_gossip_node::HybridIdentityCoordinator::new_tracker()));

    // Start the network (listener + mesh). TX-tag handler is already
    // wired AND the pool has its evaluator, so inbound transactions
    // cannot slip past during the startup window.
    let ws_listen_net_file_guard = if hybrid_ws_leg {
        None
    } else {
        Some(start_ws_gossip(&gossip_node, rest_opts.data_dir.clone()).await?)
    };

    // -----------------------------------------------------------------------
    // 3a-p2p. Bring up the libp2p P2P transport (#542), alongside
    // (`Hybrid`) or instead of (`P2pOnly`) the WS-gossip stack just
    // started above.
    //
    // `P2pTransport` implements `GossipNode` directly (#559), so inbound
    // transactions received over the P2P TX gossipsub topic are fed into
    // the very same `TxTagHandler` pipeline WS-received transactions use
    // (sharing `pool`) by registering that handler on
    // `transport.multiplexer()`, exactly as it's registered on
    // `gossip_node.multiplexer()` above. Outbound local-tx broadcast and
    // agreement (proposal/vote/bundle) traffic are routed over whichever
    // transport(s) `network_mode` has active via `p2p_active_gossip_node`
    // below (a `DualGossipNode` fan-out in `Hybrid` mode) — see
    // `crate::commands::dual_gossip_node`'s module doc comment.
    // -----------------------------------------------------------------------
    let p2p_transport: Option<Arc<P2pTransport>> = if p2p_active {
        let listen_multiaddr = resolved_p2p
            .listen_address
            .as_deref()
            .map(|s| {
                algo_p2p::parse_multiaddr(s)
                    .map_err(|e| anyhow::anyhow!("invalid --p2p-listen-address {s:?}: {e}"))
            })
            .transpose()?;
        let mut bootstrap_peers = Vec::with_capacity(resolved_p2p.bootstrap_peers.len());
        for addr in &resolved_p2p.bootstrap_peers {
            bootstrap_peers.push(algo_p2p::parse_multiaddr(addr).map_err(|e| {
                anyhow::anyhow!("invalid --p2p-bootstrap-peers entry {addr:?}: {e}")
            })?);
        }
        let has_listen_multiaddr = listen_multiaddr.is_some();
        let p2p_data_dir = rest_opts
            .data_dir
            .clone()
            .or_else(|| ledger_path.parent().map(Path::to_path_buf));

        let transport = Arc::new(
            P2pTransport::start_with_identity_dedup_hook(
                P2pTransportConfig {
                    network_id: network.to_string(),
                    listen_multiaddr,
                    bootstrap_peers,
                    persist_peer_id: resolved_p2p.persist_peer_id,
                    data_dir: p2p_data_dir,
                    // `config.json`'s `P2PPrivateKeyLocation` (issue #768): a
                    // custom path override for the P2P peer-ID private key file,
                    // alongside the existing `--p2p-persist-peer-id` flag. Empty
                    // (go's default) means "use the data-dir-derived default".
                    private_key_path: (!node_config.p2p_private_key_location.is_empty())
                        .then(|| PathBuf::from(&node_config.p2p_private_key_location)),
                    enable_dht_providers: node_config.enable_dht_providers,
                    dht_mode: node_config.dht_mode.clone(),
                    // Issue #952: fed to `algo_p2p::derive_conn_limits`/
                    // `derive_algorand_gossipsub_params` via `P2pHostConfig`,
                    // mirroring the exact same `GossipFanout`/
                    // `IsListenServer`/`IncomingConnectionsLimit` inputs go's
                    // `MakeHost`/`makePubSub` derive their own connection-manager/
                    // resource-manager/gossipsub-mesh tuning from — the same
                    // `resolve_gossip_fanout`/`is_listen_server` already computed
                    // above for `net_config` (go shares one `cfg.GossipFanout`
                    // across both the WS and P2P transports).
                    gossip_fanout: resolve_gossip_fanout(
                        &node_config,
                        is_listen_server,
                        peers.len(),
                    ) as i64,
                    incoming_connections_limit: resolved_net.incoming_connections_limit as i64,
                    is_listen_server,
                    // Issue #1221: mirrors go's `P2PNetwork`'s own
                    // `relayMessages := cfg.IsListenServer() || cfg.ForceRelayMessages`
                    // (`network/p2pNetwork.go:245`) — the same
                    // `is_listen_server`/`force_relay_messages` inputs already
                    // computed above for the WS transport's `net_config.relay_messages`
                    // (issue #748), just combined the way the P2P transport's
                    // own `wantTXGossip` seeding expects (unlike the WS field,
                    // never gated on `ws_active` — a P2P-only node's `relayMessages`
                    // doesn't depend on whether the WS stack is even running).
                    relay_messages: is_listen_server || node_config.force_relay_messages,
                    force_fetch_transactions: node_config.force_fetch_transactions,
                    // Issue #1239: wires go's `EnableVoteCompression` through to
                    // this transport's vote-compression feature negotiation —
                    // same `node_config` field `net_config.enable_vote_compression`
                    // below wires for the WS transport.
                    enable_vote_compression: node_config.enable_vote_compression,
                    vote_compression_table_size: node_config
                        .normalized_vote_compression_table_size(),
                    // Issue #1442: mirrors go's `node.Capabilities()`
                    // (`node/node.go:449`), which only advertises `p2p.Gossip`
                    // when `EnableGossipService` is true — gates this
                    // transport's own DHT Gossip-capability advertisement the
                    // same way, independent of `is_listen_server` above.
                    enable_gossip_service: node_config.enable_gossip_service,
                    // Issue #1443: never disabled for a real node — this
                    // production start path always offers V22 first, falling
                    // back to legacy V1 only when a peer doesn't support it.
                    // `disable_v22_protocol` exists purely as a
                    // `TestP2PMetainfoV1vsV22`-parity test hook (mirrors go's
                    // own test-only `disableV22Protocol` package var).
                    disable_v22_protocol: false,
                    dns_bootstrap: p2p_dns_bootstrap(
                        network,
                        peers,
                        &resolved_p2p,
                        dns_bootstrap_override,
                        &node_config,
                    ),
                    outgoing_message_filter,
                    broadcast_connections_limit,
                    max_message_read_duration:
                        algo_network::read_progress::MAX_MESSAGE_READ_DURATION,
                },
                hybrid_identity.as_ref().map(|identity| {
                    Arc::new(dual_gossip_node::LegIdentityDedupHook::new(
                        Arc::clone(identity),
                        dual_gossip_node::IdentityLeg::P2p,
                    )) as Arc<dyn algo_network::IdentityDedupHook>
                }),
                gossip_node.network_metrics().clone(),
            )
            .await
            .map_err(|e| anyhow::anyhow!("failed to start P2P transport: {e}"))?,
        );

        // Give the swarm a brief moment to confirm its listen address (if
        // any) before logging, so the "listening" log line is accurate
        // rather than always reporting "not yet confirmed".
        if has_listen_multiaddr {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        info!(
            peer_id = %transport.peer_id(),
            listening = transport.is_listening(),
            listen_addrs = ?transport.listen_addrs(),
            connected_peers = transport.connected_peer_count(),
            algorand_ws_stream_peers = transport.stream_peer_count(),
            "P2P transport started"
        );

        // Inbound TX routing: register the same
        // handler WS-gossip uses, before any P2P traffic can be dispatched.
        //
        // Also register the same `UniEnsBlockReq` handler WS-gossip uses
        // (issue #591): without this, a P2P peer that falls behind and
        // tries to catch up from *this* node gets no reply at all — the
        // P2P `/algorand-ws` stream now writes back a handler's `Respond`
        // result (see `p2p_transport.rs`'s `spawn_ws_peer`), but only if a
        // handler is actually registered here to produce one.
        //
        // Transactions that arrive over pubsub go through the validator, whose
        // verdict decides whether they are forwarded.
        let _ = tx_relay.set(if matches!(network_mode, NetworkMode::Hybrid) {
            algo_network::TxRelay::Hybrid {
                net: Arc::new(dual_gossip_node::HybridTxRelayer {
                    ws: gossip_node.clone(),
                    p2p: transport.clone(),
                }),
                // Without relaying there are no WebSocket peers to relay to, and
                // the node must keep forwarding over P2P.
                limiter: (is_listen_server || node_config.force_relay_messages)
                    .then(algo_pool::P2pBridgeLimiter::new),
                counters: p2p_relay_counters.clone(),
            }
        } else {
            algo_network::TxRelay::Net(transport.clone())
        });
        transport.register_validator_handlers(vec![
            algo_network::handler::TaggedMessageValidatorHandler {
                tag: algo_network::Tag::Transaction,
                handler: Arc::new(algo_network::TxTopicValidator(tx_tag_handler.clone())),
            },
        ]);
        let mut p2p_handlers = vec![algo_network::handler::TaggedMessageHandler {
            tag: algo_network::Tag::Transaction,
            handler: tx_tag_handler.clone(),
        }];
        // See the matching `enable_gossip_block_service` gate on the
        // WS-gossip registration above (issue #748).
        if let Some(handler) = &block_request_handler {
            p2p_handlers.push(algo_network::handler::TaggedMessageHandler {
                tag: algo_network::Tag::UniEnsBlockReq,
                handler: handler.clone(),
            });
        }
        p2p_handlers.extend(stateproof_handler);
        transport.multiplexer().register_handlers(p2p_handlers);

        // Issue #1024: wire the same transport-agnostic `CatchpointService`
        // router onto the P2P transport's `/algorand-http/1.0.0`
        // registration point, the P2P-transport half of issue #955's
        // catchpoint-serving endpoint (go's `TestLedgerService`/
        // `TestLedgerServiceP2P` both serve the identical `LedgerService`
        // over their respective transports). No new `CatchpointService`
        // construction here -- `register_http_handler` is transport-generic
        // (`GossipNode`), so this is exactly the same call the WS-gossip
        // registration above makes, just against `transport` instead of
        // `gossip_node`.
        //
        // Issue #2745: go registers the block service and the tx service on
        // the P2P network too (`node/node.go:300-302`), so a go P2P peer can
        // fetch blocks and pull transactions from this node over
        // `/http/1.1`.
        for router in p2p_http_routers(
            serve_block_route,
            &block_service,
            catchpoint_service.as_ref(),
            &tx_sync_service,
        ) {
            transport.register_http_handler("/", router);
        }

        Some(transport)
    } else {
        None
    };

    // The `GossipNode` traffic-routing traffic (outbound local tx,
    // agreement proposals/votes/bundles) should flow over: WS-gossip only
    // (`WsOnly`), the P2P transport only (`P2pOnly`), or both
    // (`Hybrid`, via `DualGossipNode`) — matching `network_mode` exactly.
    let p2p_active_gossip_node: Arc<dyn GossipNode> = match (&network_mode, &p2p_transport) {
        (NetworkMode::P2pOnly, Some(p2p)) => p2p.clone() as Arc<dyn GossipNode>,
        (NetworkMode::Hybrid, Some(p2p)) => {
            let dual = dual_gossip_node::DualGossipNode::with_identity(
                gossip_node.clone() as Arc<dyn GossipNode>,
                p2p.clone() as Arc<dyn GossipNode>,
                // The table the P2P leg already has (issue #2720); the WS
                // leg signs with the P2P key (issue #1133, go
                // `p2pnet.PeerIDSigner()`) in `start_hybrid_ws_leg`.
                Arc::clone(
                    hybrid_identity
                        .as_ref()
                        .expect("a Hybrid node with a P2P transport has an identity table"),
                ),
            )
            // Issue #1441: drive the WS-priority/P2P-fallback hybrid mesh
            // scheduler at go's own `GossipFanout` target — matching
            // `hybridRelayMeshCreator.create`'s
            // `withTargetConnCount(wsnet.config.GossipFanout)`. Recomputed
            // the same way the WS `WebsocketNetworkConfig::gossip_fanout`
            // field above was (`resolve_gossip_fanout`), since this
            // `Arc<dyn GossipNode>` construction only has `gossip_node`
            // (the already-built `WebsocketNetwork`) in scope, not its
            // config struct.
            .with_mesh_target_conn_count(resolve_gossip_fanout(
                &node_config,
                is_listen_server,
                peers.len(),
            ));

            // Issue #1445: wire `dual`'s `HybridIdentityCoordinator` into
            // the *live* WS accept/dial path and the *live* P2P
            // connection-establish path, tagged `IdentityLeg::Ws`/
            // `IdentityLeg::P2p` respectively but sharing one underlying
            // claim table — this is what actually makes a peer connecting
            // over both transports get deduped to one logical connection
            // (go's `TestHybridNetwork_DuplicateConn`), rather than the
            // coordinator only being exercised by `dual_gossip_node`'s own
            // unit tests. The P2P leg got it at start (issue #2720), the WS
            // leg gets it in `start_hybrid_ws_leg` below, before the WS
            // network starts (issue #2716).

            Arc::new(dual)
        }
        _ => gossip_node.clone() as Arc<dyn GossipNode>,
    };

    // Issue #2716: the Hybrid node's WS leg starts now, its identity armed.
    let ws_listen_net_file_guard = match (ws_listen_net_file_guard, &p2p_transport) {
        (Some(guard), _) => guard,
        (None, Some(p2p)) => {
            start_hybrid_ws_leg(
                &gossip_node,
                p2p,
                Arc::clone(
                    hybrid_identity
                        .as_ref()
                        .expect("a Hybrid node with a P2P transport has an identity table"),
                ),
                &node_config.public_address,
                rest_opts.data_dir.clone(),
            )
            .await?
        }
        (None, None) => unreachable!("the WS leg is deferred only with a P2P transport"),
    };
    let _listen_net_file_guard = ws_listen_net_file_guard;

    // Issue #2150: tell the transports whether this node participates, so a
    // participation node subscribes to `TX` gossip (go `IsParticipating`).
    // Shares the startup `part_store` handle (unused after the key listing
    // above) rather than opening another connection.
    let participation_node_info = install_participation_node_info(
        Arc::new(Mutex::new(part_store)) as Arc<dyn LiveKeySource>,
        ledger
            .lock()
            .expect("ledger lock poisoned")
            .current_round()
            .0,
        &gossip_node,
        p2p_transport.as_ref(),
    );

    // -----------------------------------------------------------------------
    // 3b. Construct the local tx broadcaster.
    //
    // Needed by the `AlgodNodeInterface::broadcast_signed_tx_group`
    // path (PLAN-74 TASK-77) — cheap to construct even when the REST
    // server is disabled so the adapter's shape stays stable. Broadcasts
    // over whichever transport(s) `network_mode` has active (#559).
    // -----------------------------------------------------------------------
    let broadcaster = Arc::new(LocalTxBroadcaster::new(
        Arc::new(PoolIngestAdapter::new(pool.clone())),
        p2p_active_gossip_node.clone(),
    ));

    // -----------------------------------------------------------------------
    // 3b-2. Start the transaction-sync pull loop (issue #774).
    //
    // go-algorand always runs `rpcs.TxSyncer` alongside gossip broadcast
    // (`node/node.go:342`, unconditional since the initial commit,
    // `v1.0.23-stable`): each tick, sample one peer, ask it (via Bloom
    // filter over HTTP) for transaction groups we're missing. Without
    // this, a node that missed a gossip broadcast — a dropped connection
    // mid-relay, a peer that joined the mesh just after the broadcast —
    // has no fallback recovery path; algod-rust had the full engine
    // (`TxSyncer`, `sync_round`, its three collaborator traits) built
    // (PLAN-33) but `TxSyncer::start` was never called anywhere in this
    // binary.
    //
    // `GossipTxSyncPeerSource` samples `gossip_node`'s phonebook relays
    // (`PeersPhonebookRelays`, as go's `HTTPTxSync.Sync`,
    // `rpcs/httpTxSync.go:107`), not its connections, so a round can run
    // before any WS connection is up (issue #2732), and pulls from the
    // sampled peer's `TxSyncService` endpoint (registered above). This
    // deliberately does not cover the
    // P2P transport: `P2pTransport`'s peers communicate over a libp2p
    // stream, not a dialable HTTP listener, so there is no HTTP peer
    // client to build for them. In `P2pOnly` mode `gossip_node` has no
    // WS peers at all (mirrors the same acknowledged gap noted elsewhere
    // in this file for other WS-specific affordances), so `sample_peer`
    // simply returns `None` and each round is a no-op — safe, not a
    // crash, but a real coverage gap tracked as a follow-up rather than
    // silently absorbed.
    // -----------------------------------------------------------------------
    // `ParticipateAgreementControl::resume` starts it on the catchup
    // service's `InitialSyncDone` and `pause` stops it, as go's node does
    // (`node/node.go:425`, `:1271-1320`; issues #2732, #2735).
    let tx_syncer = Arc::new(algo_network::TxSyncer::new(
        tx_syncer_config,
        tx_sync_pool_aggregate,
        Arc::new(algo_network::GossipTxSyncPeerSource::new(
            gossip_node.clone() as Arc<dyn GossipNode>,
            resolved_genesis_id.clone(),
            reqwest::Client::new(),
            node_config.tx_sync_serve_response_size.max(0) as usize,
        )),
        Arc::new(algo_network::PoolSolicitedTxHandler::new(Arc::new(
            PoolIngestAdapter::new(pool.clone()),
        ))),
    ));

    // -----------------------------------------------------------------------
    // 3c. Optional: start the REST API server.
    //
    // REST starts by default (issue #751 — matching go-algorand, which
    // always starts its REST API on `EndpointAddress`, defaulting to an
    // ephemeral `127.0.0.1:0`): `--rest-listen`, `[rest].listen` in
    // `algod-rust.toml`, and `config.json`'s `EndpointAddress` are
    // consulted in that priority order, and only an explicit empty string
    // from one of those sources disables it. When enabled, we build an
    // `AlgodNodeInterface` adapter around the ledger + pool + broadcaster
    // and hand it to `ApiServer::serve`. Shutdown is coordinated through a
    // shared `CancellationToken` that the Ctrl-C handler cancels (see step
    // 7 below).
    // -----------------------------------------------------------------------
    let shutdown_token = CancellationToken::new();

    // Consensus-participation metrics (issue #473). Created here, ahead of
    // both the REST server and the agreement service, because the REST
    // adapter is built first and must share the very same collector the
    // agreement service will later write to (`Service::with_metrics` below).
    let participation_metrics = Arc::new(algo_agreement::ParticipationMetrics::new());
    // Issue #1134: agreement per-message-type handled/dropped counters,
    // created alongside `participation_metrics` for the same reason -- the
    // REST adapter (built below) and the `ParticipateAgreementControl`
    // (which threads it into every `AgreementNetworkBridge` rebuild) must
    // share this exact collector.
    let agreement_message_counters = Arc::new(algo_network::AgreementMessageCounters::new());
    // Issue #1677: shared by the REST adapter (status/metrics) and every
    // ledger bridge the agreement control rebuilds.
    let apply_stall_tracker = Arc::new(algo_ledger::ApplyStallTracker::new());

    // -----------------------------------------------------------------------
    // 3d. Build the `ParticipateAgreementControl` (issue #940) — the
    //     pause/resume handle for the live agreement `Service` +
    //     `CatchupService` pair. Built here, before the REST adapter below,
    //     because `with_catchup_manager` (like `with_pool`/`with_broadcaster`
    //     etc.) has to be attached before the adapter is frozen into an
    //     `Arc` and handed to `ApiServer::serve`. The agreement/catchup pair
    //     itself isn't started yet — that happens via `resume()` once the
    //     REST server is up, in the same place `Service::start()` used to
    //     run inline.
    // -----------------------------------------------------------------------
    let rt_handle = tokio::runtime::Handle::current();
    let agreement_network_config = algo_network::AgreementNetworkConfig {
        vote_queue_len: node_config.agreement_incoming_votes_queue_length as usize,
        proposal_queue_len: node_config.agreement_incoming_proposals_queue_length as usize,
        bundle_queue_len: node_config.agreement_incoming_bundles_queue_length as usize,
    };
    // Stable for the node's whole lifetime — shared with the
    // pool-block-follower/heartbeat/state-proof-worker threads spawned
    // once below, which are never restarted by a pause/resume cycle. See
    // `ParticipateAgreementControl`'s doc comment.
    let round_advanced = Arc::new(std::sync::Condvar::new());
    let sync_timer = algo_ledger::SyncTimer::default();
    let data_dir = rest_opts.data_dir.as_deref();
    let data_dir = data_dir.or(ledger_path.parent()).unwrap_or(Path::new("."));
    let agreement_tracer = algo_agreement::Tracer::new(
        node_config.enable_agreement_reporting,
        node_config.enable_agreement_time_metrics,
    )
    .with_cadaver(open_cadaver(&node_config, data_dir)?);
    let agreement_control = Arc::new(ParticipateAgreementControl {
        ledger: ledger.clone(),
        sync_timer: sync_timer.clone(),
        ledger_path: ledger_path.to_path_buf(),
        resolved_paths: resolved_paths.clone(),
        node_config: node_config.clone(),
        crash_db_path: resolved_paths.crash_path.clone(),
        p2p_active_gossip_node: p2p_active_gossip_node.clone(),
        gossip_node: gossip_node.clone(),
        rt_handle: rt_handle.clone(),
        agreement_network_config,
        partkey_path: partkey_path.to_path_buf(),
        resolved_genesis_id: resolved_genesis_id.clone(),
        genesis_hash,
        pool: pool.clone(),
        verified_txn_cache: agreement_txn_cache,
        round_advanced: round_advanced.clone(),
        participation_metrics: participation_metrics.clone(),
        agreement_message_counters: agreement_message_counters.clone(),
        apply_stall_tracker: apply_stall_tracker.clone(),
        agreement_tracer,
        network_mode,
        p2p_transport: p2p_transport.clone(),
        catchup_parallel_blocks: node_config.catchup_parallel_blocks,
        tx_syncer: Some(tx_syncer.clone()),
        // go: `CatchupGossipBlockFetchTimeoutSec` (`config.Local`, issue
        // #1292) is `int` (seconds) and always non-negative in practice;
        // clamp a pathological negative `config.json` override to a zero
        // timeout rather than panicking on the `as u64` cast (mirrors
        // `catchpoint_sync.rs`'s `http_block_fetch_timeout_from_node_config`
        // for the sibling `CatchupHTTPBlockFetchTimeoutSec`, issue #1291).
        catchup_gossip_block_fetch_timeout: Duration::from_secs(
            node_config.catchup_gossip_block_fetch_timeout_sec.max(0) as u64,
        ),
        running: tokio::sync::Mutex::new(None),
        reload_in_flight: std::sync::atomic::AtomicBool::new(false),
    });

    // Live catchpoint-catchup mode (issue #940): needs a peer to fetch the
    // catchpoint/blocks from — see `CatchupPeerOptions`'s
    // doc comment for why `participate` needs this explicitly (unlike
    // `node start --follow`, which already has one). On a P2P node with no
    // such peer that is the P2P network itself, over `/http/1.1` (issue
    // #2741, `select_live_catchup_source`). Also skipped on an
    // archival node, mirroring go's own refusal
    // (`AlgorandFullNode.StartCatchup`) and `node.rs`'s `--follow` wiring.
    //
    // Issue #2006: without `--catchup-peer` the catchup source is taken from
    // the relays this node's phonebook knows (`--peers` or DNS discovery),
    // like go which catches up over its gossip connections, so
    // `POST /v2/catchup` (and the image's `FAST_CATCHUP=1`) works on every
    // node started by `algod -d`.
    let ws_relay_urls = if catchup_opts.url.is_none() && ws_active {
        catchup_urls_from_relay_addresses(
            &phonebook.get_addresses(DEFAULT_CATCHUP_PEER_CANDIDATES, RELAY_ROLE),
        )
    } else {
        Vec::new()
    };
    let (catchup_url, extra_catchup_urls, catchup_token) = select_live_catchup_source(
        catchup_opts.url.clone(),
        &catchup_opts.token,
        ws_relay_urls,
        p2p_transport.is_some(),
    );
    match catchup_url.as_deref() {
        Some("") => info!("catchup source: the P2P network's peers (no --catchup-url)"),
        Some(url) if catchup_opts.url.is_none() => {
            info!(peer = %url, extra = extra_catchup_urls.len(), "catchup source taken from the gossip phonebook")
        }
        _ => {}
    }
    let catchup_manager = match catchup_url.as_deref() {
        Some(url) if !node_config.archival => {
            let live_catchup_params = crate::live_catchup::LiveCatchupParams {
                algod_url: url.to_string(),
                algod_token: catchup_token,
                db_path: ledger_path.to_path_buf(),
                genesis_id: resolved_genesis_id.clone(),
                genesis_hash,
                concurrency: 8,
                catchpoint_peer_urls: extra_catchup_urls,
                // Issue #1130: hand the live catchup fetcher this node's
                // own running P2P transport (if P2P is enabled and
                // connected) so `AlgodSyncBackend`'s `RankedCatchpointSource`
                // gains every currently-connected P2P peer as a catchpoint
                // candidate alongside `catchup_opts.url`. `None` in
                // `WsOnly` mode (`p2p_transport` is `None` there) — the
                // existing HTTP-only wiring is completely unaffected.
                p2p_transport: p2p_transport.clone(),
            };
            let runner = Arc::new(crate::live_catchup::OrchestratorCatchupRunner::new(
                live_catchup_params,
            ));
            Some(crate::live_catchup::LiveCatchupManager::new(
                runner,
                agreement_control.clone() as Arc<dyn crate::live_catchup::NormalSyncControl>,
            ))
        }
        _ => None,
    };

    let default_data_dir = ledger_path.parent().map(Path::to_path_buf);
    let rest_cfg = rest_opts.resolve(default_data_dir.as_deref())?;
    let rest_server_handle = if let Some(cfg) = rest_cfg {
        let genesis_json = load_genesis_json(cfg.genesis_path.as_deref(), cfg.data_dir.as_deref())?
            .or_else(|| {
                // Presets that vendor their genesis (voimain, ...) serve the
                // byte-exact document rather than a stub.
                crate::commands::network_common::vendored_genesis_json(
                    network,
                    &resolved_genesis_id,
                )
                .map(str::to_string)
            })
            .unwrap_or_else(|| {
                warn!(
                    "no genesis.json found; synthesizing a minimal stub for the /genesis endpoint"
                );
                synthesize_genesis_json(&resolved_genesis_id, network, CONSENSUS_V41)
            });

        let iface_config = NodeInterfaceConfig {
            genesis_id: resolved_genesis_id.clone(),
            genesis_hash: Digest(genesis_hash),
            genesis_json,
            build_version: BuildVersion::from_build_env(),
            default_protocol: CONSENSUS_V41.into(),
        };

        let mut adapter = AlgodNodeInterface::new(ledger.clone(), iface_config)
            .with_pool(pool.clone())
            .with_sync_timer(sync_timer.clone())
            .with_broadcaster(broadcaster.clone())
            .with_shutdown_token(shutdown_token.clone())
            .with_participation_metrics(participation_metrics.clone())
            // Issue #1134: agreement handled/dropped-by-type and inbound-
            // gossip txpool remember-error counters, alongside the
            // participation metrics above.
            .with_agreement_message_counters(agreement_message_counters.clone())
            .with_apply_stall_tracker(apply_stall_tracker.clone())
            .with_tx_pool_remember_counter(tx_pool_remember_counter.clone())
            // Issue #1251: inbound-gossip pool.test() rejection counters.
            .with_tx_pool_check_counter(tx_pool_check_counter.clone())
            .with_p2p_relay_counters(p2p_relay_counters.clone())
            .with_network_metrics(gossip_node.network_metrics().clone())
            .with_block_service_counters(block_service.counters())
            // `GET /v2/node/peers` (issue #673): the WS gossip network is
            // always constructed (even in P2P-only mode it just reports no
            // connections — the "no leak" guarantee above), so it's always
            // safe to attach here.
            .with_ws_network(gossip_node.clone() as Arc<dyn algo_network::GossipNode>)
            // `config.json`'s `EnableDeveloperAPI`/`EnableExperimentalAPI`/
            // `MaxAPIResourcesPerAccount`/`MaxAPIBoxPerApplication` (issue
            // #751) — see `AlgodNodeInterface::enable_developer_api`'s doc
            // comment for the `dev_mode`-conflation fix these wire past.
            .with_enable_developer_api(node_config.enable_developer_api)
            .with_enable_experimental_api(node_config.enable_experimental_api)
            .with_max_api_resources_per_account(node_config.max_api_resources_per_account)
            .with_max_api_box_per_application(node_config.max_api_box_per_application)
            // `config.json`'s `EnableRuntimeMetrics`/`EnableNetDevMetrics`
            // (issue #776): process-wide `/metrics` counters, wired
            // independently of the participation-metrics collector above.
            .with_enable_runtime_metrics(node_config.enable_runtime_metrics)
            .with_enable_netdev_metrics(node_config.enable_netdev_metrics)
            // `config.json`'s `Archival` (issue #1318): rejects
            // `start_catchup` outright on an archival node, matching go's
            // `node.config.Archival` guard in `node/node.go`.
            .with_archival(node_config.archival);
        // Issue #2698 item 7: go's algod serves `/v2/participation*` (list,
        // get, install a key on the running node) on a participation node;
        // `participate` answered "not implemented". A handle on the same
        // registry the agreement reads each round, so an installed key is
        // used from the round its account's keyreg takes effect.
        adapter = adapter.with_participation_store(rest_participation_store(partkey_path)?);
        if let Some(p2p) = &p2p_transport {
            adapter = adapter.with_p2p_network(p2p.clone() as Arc<dyn algo_network::GossipNode>);
        }
        adapter = adapter.with_async_backlog_capacity(resolve_async_backlog_size(
            cfg.async_backlog_size,
            &node_config,
        ));
        if let Some(mgr) = &catchup_manager {
            adapter = adapter.with_catchup_manager(mgr.clone());
        }
        let node = Arc::new(adapter);

        let api_config = ApiServerConfig {
            listen_addr: cfg.listen,
            data_dir: cfg.data_dir.clone(),
            api_token: cfg.api_token.clone(),
            admin_token: cfg.admin_token.clone(),
            disable_api_auth: cfg.disable_api_auth,
            enable_private_network_access_header: cfg.enable_private_network_access_header,
            rest_read_timeout_seconds: cfg.rest_read_timeout_seconds,
            rest_write_timeout_seconds: cfg.rest_write_timeout_seconds,
            rest_connections_soft_limit: cfg.rest_connections_soft_limit,
            rest_connections_hard_limit: cfg.rest_connections_hard_limit,
        };

        info!(
            listen = %cfg.listen,
            data_dir = ?cfg.data_dir,
            "starting REST API server"
        );

        let shutdown_future = {
            let token = shutdown_token.clone();
            async move { token.cancelled().await }
        };
        let mut api_server = ApiServer::new(api_config);
        // Issue #827 theme 4 / #940: also expose the catchpoint-tarball
        // endpoint on the REST port, not just the gossip network's HTTP
        // listener -- see `ApiServer::with_extra_router`'s doc comment for
        // why this is required for `--catchup-peer <rest-url>` to ever
        // find a real catchpoint file.
        if let Some(service) = &catchpoint_service {
            api_server = api_server.with_extra_router(service.http_router());
        }
        let (bound_addr, join_handle) = api_server
            .serve(node, shutdown_future)
            .await
            .map_err(|e| anyhow::anyhow!("failed to bind REST API listener: {e}"))?;
        info!(address = %bound_addr, "REST API server bound");
        Some(join_handle)
    } else {
        None
    };

    // -----------------------------------------------------------------------
    // 4/5/6. Build and start the agreement `Service` + `CatchupService` pair
    // (issue #940). What used to be built inline exactly once here now
    // lives in `ParticipateAgreementControl::build_cycle` (called by
    // `resume()` below) so a live catchpoint catchup can later pause
    // (`ParticipateAgreementControl::pause`, called from
    // `LiveCatchupManager::start_catchup`) and resume the exact same pair
    // without restarting this whole function.
    // -----------------------------------------------------------------------
    agreement_control.resume().await;

    // -----------------------------------------------------------------------
    // Pool block follower.
    //
    // go-algorand drives `pool.OnNewBlock` from a ledger block listener that
    // fires for *every* committed round (`node.go`'s `blockListener` /
    // `ledger.Wait`). Here it was only ever called once, at startup, to prime
    // the evaluator — so the pool's evaluator stayed pinned at the node's
    // starting round forever. Every user-submitted transaction was then
    // rejected with "transaction round window [N, N+1000] does not cover
    // block round <startup round>", and committed transactions were never
    // dropped from the pool (issue #478).
    //
    // The follower is woken by `agreement_ledger`'s `round_advanced` condvar
    // (the same one `AgreementLedgerBridge::ensure_block` notifies right
    // after committing a block) rather than a fixed sleep — see
    // `run_pool_block_follower`'s doc comment for why the original
    // sleep-then-check polling fell behind under sustained load (issue #492).
    let pool_follower_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // Issue #940: this is the same `Arc<Condvar>` every agreement
    // pause/resume cycle's `AgreementLedgerBridge` reuses (see
    // `ParticipateAgreementControl::build_cycle`), so this thread keeps
    // waking correctly across a live catchpoint catchup's pause/resume.
    let pool_follower_round_advanced = round_advanced.clone();
    let pool_follower = {
        let pool = pool.clone();
        let ledger = ledger.clone();
        let stop = Arc::clone(&pool_follower_stop);
        let round_advanced = Arc::clone(&pool_follower_round_advanced);
        // Read the starting round here, in the spawning thread, not inside
        // the closure -- see `run_pool_block_follower`'s doc comment on
        // `initial_round` for why that distinction matters.
        let initial_round = {
            let l = ledger.lock().expect("ledger lock poisoned");
            l.current_round().0
        };
        std::thread::Builder::new()
            .name("pool-block-follower".to_string())
            .spawn(move || {
                run_pool_block_follower(
                    &pool,
                    &ledger,
                    &round_advanced,
                    &stop,
                    Duration::from_millis(200),
                    initial_round,
                );
            })
            .expect("failed to spawn pool-block-follower thread")
    };

    // Dropped (stopping and joining the thread) on every exit path of `run`.
    let participation_refresher = spawn_participation_refresher(
        participation_node_info,
        Box::new({
            let ledger = ledger.clone();
            move || ledger.lock().ok().map(|l| l.current_round().0)
        }),
        Arc::clone(&pool_follower_round_advanced),
        Duration::from_millis(500),
    );

    // -----------------------------------------------------------------------
    // 5b. Start the autonomous heartbeat service (issue #820).
    //
    // Mirrors go-algorand's `heartbeat.Service`: watches every locally-held
    // participation key each round and, if the account it participates for
    // is under an active challenge and hasn't been seen since before it,
    // proactively submits a fee-exempt `hb` transaction through the same
    // local-submission path (`broadcaster`) any other locally-originated
    // transaction uses. See `crate::commands::heartbeat_service` for the
    // decision logic and `algo_ledger::heartbeat`/`heartbeat_builder` for
    // the challenge-detection and transaction-construction primitives it's
    // built from.
    //
    // Reuses the same `round_advanced` condvar as the pool-block-follower
    // above (both are woken by `AgreementLedgerBridge::ensure_block`'s
    // `notify_all` after each committed block) and the same `rt_handle`
    // used elsewhere in this function for bridging sync ledger/participation
    // reads to the one async call this service needs
    // (`LocalTxBroadcaster::submit_group`).
    // -----------------------------------------------------------------------
    let (heartbeat_service_stop, heartbeat_service_join) =
        crate::commands::heartbeat_service::spawn(
            ledger.clone(),
            heartbeat_part_store,
            broadcaster.clone(),
            Arc::clone(&pool_follower_round_advanced),
            rt_handle.clone(),
            crate::commands::heartbeat_service::DEFAULT_POLL_INTERVAL,
        );
    info!("heartbeat service started");

    // -----------------------------------------------------------------------
    // 5c. Start the state proof worker, woken like the heartbeat service.
    // -----------------------------------------------------------------------
    let stateproof_service_handle = if let (Some(sig_conn), Some(runtime)) =
        (stateproof_sig_conn.clone(), stateproof_runtime.clone())
    {
        info!("state-proof worker started");
        Some(crate::commands::stateproof_service::spawn(
            ledger.clone(),
            stateproof_part_store,
            sig_conn,
            runtime,
            Arc::clone(&p2p_active_gossip_node),
            broadcaster.clone(),
            genesis_hash,
            Arc::clone(&pool_follower_round_advanced),
            rt_handle.clone(),
            crate::commands::stateproof_service::DEFAULT_POLL_INTERVAL,
        ))
    } else {
        None
    };

    info!(
        genesis_id = %resolved_genesis_id,
        "consensus participation active -- press Ctrl+C to stop"
    );

    // -----------------------------------------------------------------------
    // 7. Wait for a shutdown signal (Ctrl+C or SIGTERM).
    // -----------------------------------------------------------------------
    // Test hook (issue #2138, launcher tests): stall startup before the
    // shutdown wait, to prove a SIGTERM during a stuck startup still stops the
    // node. Unset in every real run.
    if let Some(ms) = std::env::var("ALGOD_RUST_TEST_STARTUP_STALL_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    {
        warn!(ms, "test hook: stalling startup before the shutdown wait");
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
    super::wait_for_shutdown_signal().await?;

    info!("shutting down consensus participation...");

    // Issue #2138: every step below draws on ONE overall deadline
    // (`shutdown::DEFAULT_SHUTDOWN_DEADLINE`, 7 s, or
    // `ALGOD_SHUTDOWN_DEADLINE_SECS`), so a wedged step cannot hold the process
    // past a container stop's grace period. The step order, the per-step caps
    // and which steps keep a reserved minimum are `shutdown::participate_plan`.
    // A step that overruns is abandoned and logged; the process still exits
    // because `run` returns (destructors run) and `main` then drops the
    // runtime with a short bound.
    let mut td = crate::shutdown::Teardown::new(
        crate::shutdown::deadline_from(
            std::env::var(crate::shutdown::SHUTDOWN_DEADLINE_SECS_ENV)
                .ok()
                .as_deref(),
        ),
        crate::shutdown::participate_plan(stateproof_service_handle.is_some()),
    );

    // Cancel the shared token first so the REST server's graceful
    // shutdown begins unblocking in-flight requests while we tear
    // down agreement + gossip. The server's own draining uses axum's
    // `with_graceful_shutdown`, so connections finish their current
    // request before the listener closes.
    shutdown_token.cancel();

    // Issue #2121: stop a live catchpoint catchup before anything else and
    // wait for it, like go's `node.Stop` stopping the catchpoint catchup
    // service. Its block fetches run on this runtime, so one still retrying
    // when `main` returns panics registering timers on a runtime that is
    // being shut down, and keeps the process alive past `docker stop`.
    // (Cap: `crate::live_catchup::LIVE_CATCHUP_SHUTDOWN_TIMEOUT`.)
    let catchup_stopped = match &catchup_manager {
        Some(mgr) => td
            .run("live_catchup", |budget| {
                mgr.shutdown(budget.min(crate::live_catchup::LIVE_CATCHUP_SHUTDOWN_TIMEOUT))
            })
            .await
            .unwrap_or(false),
        None => true,
    };

    // Order, against go's `AlgorandFullNode.Stop` (node/node.go): go stops
    // the network, then EITHER the catchpoint catchup service (when one is
    // running: agreement and the catchup service do not run then) OR, in
    // normal operation, agreement before the catchup service (so no new
    // certificates are sent after the catchup service shuts down). Here the
    // live catchup was stopped above, first (issue #2121), which is go's
    // first branch: while it runs, agreement is already paused by
    // `ParticipateAgreementControl` (issue #940). So the `pause()` below only
    // does real work in the normal-operation case, where it stops the
    // agreement service and then the catchup service in go's order (and is a
    // no-op if a live catchup already paused it).
    td.run("agreement", |_| agreement_control.pause()).await;
    // Issue #2138: set every independent stop flag first, then wait for the
    // joins concurrently under the shared budget, so one hung join (the pool
    // follower, say) does not eat the time of the others. Owned values with a
    // blocking destructor are moved onto helper threads NOW (`join_thread` /
    // `drop_in_thread` start them at once), so a step that is skipped can
    // never run that destructor on this async task.
    type StepFuture = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;
    pool_follower_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    heartbeat_service_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let mut joins: Vec<(&'static str, StepFuture)> = vec![(
        "pool_follower",
        Box::pin(crate::shutdown::join_thread(pool_follower)),
    )];
    if let Some((stateproof_service_stop, stateproof_service_join)) = stateproof_service_handle {
        stateproof_service_stop.store(true, std::sync::atomic::Ordering::Relaxed);
        joins.push((
            "state_proof_service",
            Box::pin(crate::shutdown::join_thread(stateproof_service_join)),
        ));
    }
    joins.push((
        "participation_refresher",
        Box::pin(crate::shutdown::drop_in_thread(move || {
            drop(participation_refresher)
        })),
    ));
    joins.push((
        "heartbeat_service",
        Box::pin(crate::shutdown::join_thread(heartbeat_service_join)),
    ));
    td.run_group(joins).await;
    // Stop the tx-sync pull loop before tearing down gossip — it samples
    // peers from `gossip_node`, so stopping it first avoids a
    // last-second round starting against a network that's mid-shutdown.
    td.run("tx_syncer", |_| tx_syncer.stop()).await;
    td.run("gossip", |_| gossip_node.stop()).await;

    // Issue #1043: stop the shared `BatchVerifier` after both transports
    // have stopped dispatching gossip messages -- by this point nothing
    // can still be calling `TxTagHandler::handle` (and therefore nothing
    // can still be submitting to the verifier), so `cancel()` (stop
    // accepting further work) is equivalent here to the fully graceful
    // `shutdown()` (drain-then-join) without requiring exclusive `Arc`
    // ownership, which this node-wide instance -- shared across the
    // WS-gossip and (if enabled) P2P `TxTagHandler`s constructed above --
    // does not have. `cancel()` takes `&self`, so it works through the
    // still-shared `Arc` cleanly; the dispatcher task itself is torn down
    // with the rest of the tokio runtime at process exit.
    batch_verifier.cancel();

    // Await the REST server last — its graceful shutdown depends on
    // axum finishing any in-flight requests, and by now gossip has
    // stopped serving fresh data so the responses are stable. The
    // adapter's `wait_for_round` honours `shutdown_token` so
    // long-poll `wait-for-block-after` handlers return 408 promptly
    // instead of hanging out their full 60s deadline; the plan's cap
    // (`REST_SHUTDOWN_HARD_CAP`, 5 s) and the overall deadline are the
    // defence-in-depth safety net in case a future handler forgets to.
    if let Some(join_handle) = rest_server_handle {
        match td
            .run("rest_server", |budget| {
                tokio::time::timeout(budget.min(REST_SHUTDOWN_HARD_CAP), join_handle)
            })
            .await
        {
            Some(Ok(Ok(()))) => info!("REST API server stopped"),
            Some(Ok(Err(e))) => warn!(err = %e, "REST API server task terminated unexpectedly"),
            Some(Err(_)) | None => warn!(
                cap = ?REST_SHUTDOWN_HARD_CAP,
                "REST API server did not drain within its shutdown budget; abandoning the join handle"
            ),
        }
    }

    // Issue #794: don't let the process exit while a background automatic
    // catchpoint export (issue #770) is still writing. `export_catchpoint_file`
    // now writes atomically (temp file + rename), so abandoning the wait
    // can never leave a corrupt file at a previously-published path -- but
    // waiting (bounded by what is left of the overall deadline, at most
    // `CATCHPOINT_EXPORT_SHUTDOWN_TIMEOUT`) still lets the newest catchpoint
    // actually land instead of being silently dropped on every restart.
    //
    // Issue #2121: skipped when a live catchpoint catchup is still running
    // (it did not stop within its shutdown timeout): that wait would overlap
    // an import replacing the very ledger being exported.
    if catchup_stopped {
        // The wait does not hold the ledger mutex (other teardown steps and an
        // abandoned wait never block on it), and its own timeout is a little
        // under the step's, so the outcome is the inner one, not a race.
        let waited = td
            .run("catchpoint_export", |budget| {
                let ledger = Arc::clone(&ledger);
                let timeout = budget
                    .min(CATCHPOINT_EXPORT_SHUTDOWN_TIMEOUT)
                    .saturating_sub(Duration::from_millis(100));
                async move {
                    tokio::task::spawn_blocking(move || {
                        algo_ledger::wait_for_pending_catchpoint_export_off_lock(&ledger, timeout)
                    })
                    .await
                }
            })
            .await;
        match waited {
            Some(Ok(true)) => {}
            Some(Ok(false)) | None => {
                warn!("shutting down with an automatic catchpoint export still in flight")
            }
            Some(Err(e)) => warn!(error = %e, "catchpoint-export shutdown wait task panicked"),
        }
    } else {
        td.skip(
            "catchpoint_export",
            "a live catchpoint catchup is still running",
        );
    }

    td.finish_and_publish();

    info!("consensus participation stopped");

    Ok(())
}

#[cfg(test)]
mod tests {
    // ── Issue #2745: block and tx-sync HTTP routes on the P2P transport ──

    /// What a P2P peer gets from a node that registered
    /// [`p2p_http_routers`] on its transport: the block fetch result for
    /// round 5 and the HTTP status of a tx-sync POST.
    async fn p2p_served_routes(
        enable_block_service: bool,
    ) -> (Result<Vec<u8>, algo_rest_client::HttpBlockFetchError>, u16) {
        use algo_rest_client::HttpPeerTransport as _;

        struct OneBlock;
        impl LedgerForBlockService for OneBlock {
            fn encoded_block_cert(
                &self,
                round: u64,
            ) -> Result<(Vec<u8>, Vec<u8>), BlockServiceError> {
                if round == 5 {
                    Ok((vec![0x80], vec![0x80]))
                } else {
                    Err(BlockServiceError::BlockNotAvailable {
                        round,
                        latest_round: Some(5),
                    })
                }
            }
            fn latest_round(&self) -> u64 {
                5
            }
        }
        struct NoTxs;
        impl algo_network::PendingTxGroupsSource for NoTxs {
            fn pending_tx_groups(&self) -> Vec<Vec<algo_types::SignedTransaction>> {
                Vec::new()
            }
        }

        let (listener, dialer) =
            crate::commands::catchpoint_sync::tests::connected_p2p_pair().await;
        let block_service = BlockService::new(
            Arc::new(OneBlock) as Arc<dyn LedgerForBlockService>,
            "test-genesis".to_string(),
            algo_network::DEFAULT_BLOCK_SERVICE_MEM_CAP,
        );
        let tx_sync_service =
            algo_network::TxSyncService::new(Arc::new(NoTxs), "test-genesis".to_string(), 1 << 20);
        for router in p2p_http_routers(enable_block_service, &block_service, None, &tx_sync_service)
        {
            GossipNode::register_http_handler(&listener, "/", router);
        }

        let peer = listener.peer_id().to_string();
        let http = crate::commands::p2p_transport::P2pHttpPeerTransport::new(Arc::new(dialer));
        let block = algo_rest_client::fetch_block_over_stream(
            &http,
            &peer,
            "test-genesis",
            5,
            Duration::from_secs(10),
        )
        .await;

        let filter = algo_network::bloom::Filter::new(64, 1, 0).marshal_binary();
        let filter = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE, filter);
        let form = format!("bf={}", filter.replace('=', "%3D"));
        let mut stream = http.open_stream(&peer).await.expect("open P2P HTTP stream");
        algo_rest_client::write_request(
            &mut stream,
            format!(
                "POST /v1/test-genesis/txsync HTTP/1.1\r\nHost: {peer}\r\n\
                 Content-Type: application/x-www-form-urlencoded\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{form}",
                form.len()
            )
            .as_bytes(),
        )
        .await
        .expect("write tx-sync request");
        let head = algo_rest_client::read_http_response_head(&mut stream)
            .await
            .expect("tx-sync response head");
        (block, head.status)
    }

    // ── Issue #2750: catchup from a P2P relay without a gossip stream ──

    /// go's catchup peer selector also asks the P2P peerstore's relays, over
    /// `/http/1.1` (`createPeerSelector`, `catchup/service.go:930-959`:
    /// `PeersPhonebookRelays`; `P2PNetwork.GetPeers`,
    /// `network/p2pNetwork.go:806-823`). A node whose only relay serves no
    /// gossip stream (`EnableGossipService` false) still fetches its blocks
    /// from it, as go-from-go did in the #2698 item 4 harness.
    /// go `GetPeers(PeersPhonebookRelays)` / `GetPeers(PeersPhonebookArchivalNodes)`
    /// on a P2P node: the bootstrap peers and the DHT relays the mesh passes
    /// found, and the DHT archival nodes (issue #2761). Before, the P2P
    /// catchup pass saw only the bootstrap peers and no archival node.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn p2p_catchup_pass_peers_carry_the_dht_relays_and_archival_nodes() {
        let (listener, dialer) =
            crate::commands::catchpoint_sync::tests::connected_p2p_pair_with_listener_gossip(false)
                .await;
        let dialer = Arc::new(dialer);
        let (relay, archival) = (libp2p::PeerId::random(), libp2p::PeerId::random());
        dialer.test_set_dht_phonebook(&[relay, dialer.peer_id()], &[archival]);
        let peers = UnicastPeerSource::P2p(Arc::clone(&dialer)).peers().await;
        assert_eq!(
            peers.relays,
            vec![listener.peer_id().to_string(), relay.to_string()],
            "the bootstrap peer, then the DHT relay; never the node itself"
        );
        assert_eq!(peers.archival, vec![archival.to_string()]);
    }

    /// go's `fetchRound`, recorded with its own peer selector for 148 scripts
    /// of answers of one peer: which requests are made for the block of a
    /// certificate, and when new connections are asked for (issue #2948). Run
    /// through the catchup service and the selector the node uses.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_block_of_a_certificate_is_fetched_as_in_go() {
        use algo_ledger::{CatchupConfig, CatchupLedger};
        use algo_network::topics::{Topic, Topics};
        use std::sync::Mutex;

        #[derive(Clone, serde::Deserialize)]
        struct Row {
            script: String,
            #[serde(default)]
            after: usize,
            events: String,
            #[serde(default)]
            fork: bool,
        }

        fn block() -> algo_types::Block {
            let mut block = algo_types::Block {
                round: Round(1),
                current_protocol: algo_types::consensus::CONSENSUS_CURRENT_VERSION.to_string(),
                ..Default::default()
            };
            use algo_validate::merkle::{compute_vector_commitment, HashAlgo};
            let vc256 = compute_vector_commitment(&block, HashAlgo::Sha256);
            let vc512 = compute_vector_commitment(&block, HashAlgo::Sha512);
            block.txn256.copy_from_slice(&vc256);
            block.txn512.copy_from_slice(&vc512);
            block
        }

        struct Peer {
            script: Vec<char>,
            at: Mutex<usize>,
            events: Arc<Mutex<String>>,
        }
        impl algo_network::gossip_node::Peer for Peer {
            fn get_address(&self) -> &str {
                "A"
            }
            fn get_connection_latency(&self) -> Duration {
                Duration::ZERO
            }
            fn routing_addr(&self) -> &[u8] {
                &[]
            }
        }
        #[async_trait::async_trait]
        impl algo_network::gossip_node::UnicastPeer for Peer {
            async fn request(
                &self,
                _tag: algo_network::Tag,
                _topics: Topics,
            ) -> Result<Topics, algo_network::errors::PeerError> {
                let kind = {
                    let mut at = self.at.lock().unwrap();
                    let kind = self.script[(*at).min(self.script.len() - 1)];
                    *at += 1;
                    kind
                };
                self.events.lock().unwrap().push(kind);
                let mut block = block();
                let mut cert_round = 1u8;
                match kind {
                    'e' => return Err(algo_network::errors::PeerError::ConnectionClosed),
                    'n' => {
                        return Ok(Topics::from_vec(vec![
                            Topic::new("Error", b"requested block is not available".to_vec()),
                            Topic::new("latest", 0u64.to_be_bytes().to_vec()),
                        ]))
                    }
                    'w' => block.timestamp = 5,
                    'u' => block.current_protocol = "unsupported".to_string(),
                    'r' => block.round = Round(2),
                    't' => cert_round = 2,
                    'c' => block.payset.push(Default::default()),
                    _ => {}
                }
                let digest = algo_codec::compute_block_digest(&block);
                let mut block_bytes = algo_codec::canonical_encode_block(&block);
                // {"prop": {"dig": ..}, "rnd": ..}
                let mut cert = vec![0x82, 0xa4];
                cert.extend(b"prop\x81\xa3dig\xc4\x20");
                cert.extend(digest.0);
                cert.extend([0xa3, b'r', b'n', b'd', cert_round]);
                match kind {
                    'D' => block_bytes = vec![0x91, 0xc0],
                    'd' => cert = b"\x82\xa3rnd\x01\xa4step\xa1x".to_vec(),
                    _ => {}
                }
                let mut answer = vec![Topic::new("blockData", block_bytes)];
                if kind != 'm' {
                    answer.push(Topic::new("certData", cert));
                }
                Ok(Topics::from_vec(answer))
            }
            async fn respond(
                &self,
                _request_hash: u64,
                _topics: Topics,
            ) -> Result<(), algo_network::errors::PeerError> {
                Ok(())
            }
        }

        /// The node's fetcher, with `peer` in place of a network.
        struct OnePeer {
            peer: Arc<Peer>,
            after: Arc<Mutex<usize>>,
            pass: algo_rest_client::CatchupFetchPass,
            rt: tokio::runtime::Handle,
        }
        impl OnePeer {
            fn again(&self) -> Self {
                Self {
                    peer: Arc::clone(&self.peer),
                    after: Arc::clone(&self.after),
                    pass: algo_rest_client::CatchupFetchPass::new(Duration::from_secs(4)),
                    rt: self.rt.clone(),
                }
            }
        }
        impl BlockFetcher for OnePeer {
            fn fetch_block(&self, round: Round) -> Result<FetchedBlockCert, FetchError> {
                self.fetch_block_attempt(round).0
            }
            fn fetch_block_attempt(
                &self,
                round: Round,
            ) -> (Result<FetchedBlockCert, FetchError>, Option<String>) {
                let mut peers = algo_rest_client::PassPeers::default();
                if *self.after.lock().unwrap() == 0 {
                    peers.outgoing.push(self.peer.clone());
                }
                let answer = self.pass.fetch_block_from_peer(peers, round);
                pass_answer(round, self.rt.block_on(answer))
            }
            fn report_fetched(&self, round: Round, verdict: FetchVerdict) {
                report_to_pass(&self.pass, round, verdict);
            }
            fn pass_fetcher(&self) -> Option<Arc<dyn BlockFetcher>> {
                Some(Arc::new(self.again()))
            }
            fn request_connect_outgoing(&self, replace: bool) {
                assert!(replace);
                self.peer.events.lock().unwrap().push('C');
                let mut after = self.after.lock().unwrap();
                *after = after.saturating_sub(1);
            }
        }

        struct OneRound(Mutex<Round>);
        impl CatchupLedger for OneRound {
            fn next_round(&self) -> Round {
                *self.0.lock().unwrap()
            }
            fn ensure_block(&self, block: &algo_types::Block, _: &algo_agreement::Certificate) {
                *self.0.lock().unwrap() = Round(block.round.0 + 1);
            }
            // `authenticate_block` refuses, as go does without votes.
        }

        let rows: Vec<Row> = include_str!("../../tests/fixtures/catchup_round_go.jsonl")
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(rows.len(), 148);
        let run = |row: Row, rt: tokio::runtime::Handle| {
            let events = Arc::new(Mutex::new(String::new()));
            let fetcher = OnePeer {
                peer: Arc::new(Peer {
                    script: row.script.chars().collect(),
                    at: Mutex::new(0),
                    events: Arc::clone(&events),
                }),
                after: Arc::new(Mutex::new(row.after)),
                pass: algo_rest_client::CatchupFetchPass::new(Duration::from_secs(4)),
                rt,
            };
            let ledger = Arc::new(OneRound(Mutex::new(Round(1))));
            let (tx, rx) = crossbeam_channel::bounded(1);
            let config = CatchupConfig {
                parallel_blocks: 0,
                ..CatchupConfig::default()
            };
            let mut service =
                CatchupService::start_with_config(rx, ledger.clone(), Arc::new(fetcher), config);
            let mut cert = algo_agreement::Certificate::for_test(Round(1));
            cert.proposal.block_digest = algo_codec::compute_block_digest(&block());
            tx.send(algo_agreement::PendingUnmatchedCertificate {
                cert,
                vote_verifier: algo_agreement::AsyncVoteVerifier::new(),
            })
            .unwrap();
            let started = std::time::Instant::now();
            while ledger.next_round() == Round(1) && started.elapsed() < Duration::from_secs(60) {
                std::thread::sleep(Duration::from_millis(5));
            }
            service.stop();
            let got = events.lock().unwrap().clone();
            let fork = service.fork_count() > 0;
            (got != row.events || fork != row.fork).then(|| {
                format!(
                    "{} after {}:\n   {got}\ngo {}",
                    row.script, row.after, row.events
                )
            })
        };
        let differ: Vec<String> = tokio::task::spawn_blocking(move || {
            let rt = tokio::runtime::Handle::current();
            rows.into_iter()
                .filter_map(|row| run(row, rt.clone()))
                .collect()
        })
        .await
        .unwrap();
        assert!(
            differ.is_empty(),
            "{} rows: {}",
            differ.len(),
            differ.join("\n")
        );
    }

    /// Hybrid mode asks P2P first and WS-gossip after a failure. The failed
    /// answer is ranked on its own leg, the verdict on the returned one goes
    /// to the leg that gave it (issue #2947).
    #[test]
    fn the_fallback_fetcher_ranks_each_answer_on_its_own_leg() {
        /// Answers with `error`, or a block; ranks like a pass: only an answer
        /// that is not ranked yet.
        struct Leg {
            error: Option<fn(Round) -> FetchError>,
            asked: std::sync::Mutex<bool>,
            verdicts: std::sync::Mutex<Vec<FetchVerdict>>,
        }
        impl BlockFetcher for Leg {
            fn fetch_block(&self, round: Round) -> Result<FetchedBlockCert, FetchError> {
                *self.asked.lock().unwrap() = true;
                match self.error {
                    Some(error) => Err(error(round)),
                    None => Ok(FetchedBlockCert {
                        block: Default::default(),
                        cert: None,
                        raw_payset_blobs: None,
                    }),
                }
            }
            fn report_fetched(&self, _round: Round, verdict: FetchVerdict) {
                if std::mem::take(&mut *self.asked.lock().unwrap()) {
                    self.verdicts.lock().unwrap().push(verdict);
                }
            }
        }
        let run = |error: Option<fn(Round) -> FetchError>| {
            let leg = |error| {
                Arc::new(Leg {
                    error,
                    asked: Default::default(),
                    verdicts: Default::default(),
                })
            };
            let (primary, secondary) = (leg(error), leg(None));
            let both = FallbackBlockFetcher {
                primary: primary.clone(),
                secondary: secondary.clone(),
            };
            both.fetch_block(Round(3)).expect("a leg has the block");
            both.report_fetched(Round(3), FetchVerdict::Invalid);
            let verdicts = |leg: &Leg| leg.verdicts.lock().unwrap().clone();
            (verdicts(&primary), verdicts(&secondary))
        };
        use FetchVerdict::{Failed, Invalid, NoBlock};
        assert_eq!(run(None), (vec![Invalid], vec![]));
        assert_eq!(
            run(Some(|_| FetchError::Timeout)),
            (vec![Failed], vec![Invalid])
        );
        assert_eq!(
            run(Some(|round| FetchError::NoBlockForRound { round })),
            (vec![NoBlock], vec![Invalid])
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn p2p_catchup_pass_fetches_from_a_relay_without_a_gossip_stream() {
        struct OneBlock {
            block: Vec<u8>,
        }
        impl LedgerForBlockService for OneBlock {
            fn encoded_block_cert(
                &self,
                round: u64,
            ) -> Result<(Vec<u8>, Vec<u8>), BlockServiceError> {
                if round == 5 {
                    // the cert `{"rnd": 5}`
                    Ok((self.block.clone(), vec![0x81, 0xa3, b'r', b'n', b'd', 0x05]))
                } else {
                    Err(BlockServiceError::BlockNotAvailable {
                        round,
                        latest_round: Some(5),
                    })
                }
            }
            fn latest_round(&self) -> u64 {
                5
            }
        }

        let (listener, dialer) =
            crate::commands::catchpoint_sync::tests::connected_p2p_pair_with_listener_gossip(false)
                .await;
        let block = algo_types::Block {
            round: Round(5),
            current_protocol: "future".to_string(),
            ..Default::default()
        };
        let block_service = BlockService::new(
            Arc::new(OneBlock {
                block: algo_codec::canonical_encode_block(&block),
            }) as Arc<dyn LedgerForBlockService>,
            "test-genesis".to_string(),
            algo_network::DEFAULT_BLOCK_SERVICE_MEM_CAP,
        );
        GossipNode::register_http_handler(&listener, "/", block_service.http_router());

        let dialer = Arc::new(dialer);
        assert_eq!(
            dialer.phonebook_relay_peers(),
            vec![listener.peer_id().to_string()],
            "the bootstrap peer is the phonebook relay"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            dialer.unicast_peers().is_empty(),
            "precondition: the relay gives no gossip stream"
        );

        let fetcher = P2pBlockFetcher {
            p2p_transport: Arc::clone(&dialer),
            rt_handle: tokio::runtime::Handle::current(),
            catchup_gossip_block_fetch_timeout: Duration::from_secs(4),
            genesis_id: "test-genesis".to_string(),
            catchup_http_block_fetch_timeout: Duration::from_secs(10),
        };
        let (result, peer) = tokio::task::spawn_blocking(move || {
            let pass = fetcher.pass_fetcher().expect("a pass fetcher");
            pass.fetch_block_attempt(Round(5))
        })
        .await
        .expect("the fetch thread ended");
        let fetched = result.expect("the block is fetched over /http/1.1");
        assert_eq!(fetched.block.round, Round(5));
        assert_eq!(
            peer.as_deref(),
            Some(format!("PhonebookRelays {}", listener.peer_id()).as_str())
        );
    }

    #[tokio::test]
    async fn p2p_transport_serves_blocks_when_enable_block_service_like_go_node_go_300() {
        let (block, tx_sync_status) = p2p_served_routes(true).await;
        assert!(
            block.is_ok(),
            "a go P2P peer fetches block 5 over /http/1.1: {block:?}"
        );
        assert_eq!(
            tx_sync_status, 200,
            "go's RegisterTxService serves /v1/{{genesis}}/txsync on the P2P network"
        );
    }

    #[tokio::test]
    async fn p2p_transport_has_no_block_route_without_enable_block_service() {
        let (block, tx_sync_status) = p2p_served_routes(false).await;
        assert!(
            matches!(
                block,
                Err(algo_rest_client::HttpBlockFetchError::BlockNotAvailable {
                    latest_round: None
                })
            ),
            "go's MakeBlockService registers no block route when EnableBlockService is false: {block:?}"
        );
        assert_eq!(
            tx_sync_status, 200,
            "the tx service is registered either way"
        );
    }

    #[test]
    fn block_route_follows_go_net_address_side_effect() {
        // config.json flag alone
        assert!(go_enables_block_service(true, true, None, None));
        // P2P-only: go's NetAddress is the P2P listen address
        assert!(go_enables_block_service(
            false,
            true,
            None,
            Some("/ip4/0.0.0.0/tcp/4160")
        ));
        assert!(!go_enables_block_service(
            false,
            true,
            Some("0.0.0.0:4160"),
            None
        ));
        // WS / hybrid: go's NetAddress is the WS listen address
        assert!(go_enables_block_service(
            false,
            false,
            Some("0.0.0.0:4160"),
            None
        ));
        assert!(!go_enables_block_service(
            false,
            false,
            None,
            Some("/ip4/0.0.0.0/tcp/4160")
        ));
        // no NetAddress, no flag
        assert!(!go_enables_block_service(false, true, None, Some("")));
        assert!(!go_enables_block_service(false, false, None, None));
    }

    // ── Issue #2006: catchup source from the gossip phonebook ───────────
    #[test]
    fn relay_addresses_become_http_catchup_urls_first_is_the_peer() {
        let urls = catchup_urls_from_relay_addresses(&[
            "r-aa.algorand-testnet.network:4160".to_string(),
            " ".to_string(),
            "https://relay.example:443".to_string(),
            "10.0.0.2:4161".to_string(),
        ]);
        assert_eq!(
            urls,
            vec![
                "http://r-aa.algorand-testnet.network:4160",
                "https://relay.example:443",
                "http://10.0.0.2:4161",
            ]
        );
        assert!(catchup_urls_from_relay_addresses(&[]).is_empty());
    }

    // ── Issue #2741: live catchup source on a P2P node ──────────────────
    #[test]
    fn explicit_catchup_url_wins_with_its_token() {
        assert_eq!(
            select_live_catchup_source(
                Some("http://peer:8080".into()),
                "tok",
                vec!["http://r1:4160".into()],
                true
            ),
            (
                Some("http://peer:8080".to_string()),
                Vec::new(),
                "tok".to_string()
            )
        );
    }

    #[test]
    fn ws_phonebook_relays_are_the_source_without_a_token() {
        assert_eq!(
            select_live_catchup_source(
                None,
                "tok",
                vec!["http://r1:4160".into(), "http://r2:4160".into()],
                true
            ),
            (
                Some("http://r1:4160".to_string()),
                vec!["http://r2:4160".to_string()],
                String::new()
            )
        );
    }

    /// go catches up from its P2P phonebook peers over `/http/1.1`
    /// (`makeCatchpointPeerSelector`), so a P2P node with no `--catchup-url`
    /// and no WS relay still has a live catchup source: the P2P network.
    #[test]
    fn a_p2p_node_without_catchup_url_catches_up_from_the_p2p_network() {
        assert_eq!(
            select_live_catchup_source(None, "tok", Vec::new(), true),
            (Some(String::new()), Vec::new(), String::new())
        );
    }

    #[test]
    fn a_ws_only_node_without_relays_has_no_live_catchup() {
        assert_eq!(
            select_live_catchup_source(None, "tok", Vec::new(), false),
            (None, Vec::new(), String::new())
        );
    }

    use super::*;

    // ── Issue #2002: algod-listen.net ────────────────────────────────────
    #[test]
    fn the_listen_net_guard_removes_the_file_on_any_exit() {
        let dir = tempfile::tempdir().unwrap();
        write_listen_net_file(dir.path(), "127.0.0.1:4161");
        {
            let _guard =
                ListenNetFileGuard(Some((dir.path().to_path_buf(), "127.0.0.1:4161".into())));
            assert!(dir.path().join("algod-listen.net").is_file());
        } // dropped as an early `?` return would drop it
        assert!(!dir.path().join("algod-listen.net").exists());
        drop(ListenNetFileGuard(None)); // no listener: nothing to do
    }

    #[test]
    fn listen_net_file_is_the_address_and_a_newline_and_is_removed_only_if_ours() {
        let dir = tempfile::tempdir().unwrap();
        write_listen_net_file(dir.path(), "127.0.0.1:4161");
        assert_eq!(
            std::fs::read_to_string(dir.path().join("algod-listen.net")).unwrap(),
            "127.0.0.1:4161
"
        );
        // a restarted node's own file is not ours to remove
        remove_listen_net_file(dir.path(), "127.0.0.1:9999");
        assert!(dir.path().join("algod-listen.net").is_file());
        remove_listen_net_file(dir.path(), "127.0.0.1:4161");
        assert!(!dir.path().join("algod-listen.net").exists());
        remove_listen_net_file(dir.path(), "127.0.0.1:4161"); // gone already: fine
    }
    use algo_pool::traits::BlockEvaluator;
    use algo_types::{
        consensus::consensus_params_for_version, Address, ConsensusParams, Round,
        SignedTransaction, Transaction, TxnType,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use serde_bytes::ByteBuf;
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    // ── Issue #1149: TxPoolSize/TxPoolExponentialIncreaseFactor/
    // ProposalAssemblyTime wired from config.json into PoolConfig ──────

    /// TDD anchor for issue #1149: `pool_config_from_local` must carry
    /// `config.json`'s `TxPoolSize`, `TxPoolExponentialIncreaseFactor`, and
    /// `ProposalAssemblyTime` through to `PoolConfig`'s matching fields,
    /// leaving every other `PoolConfig` field at its own default (no other
    /// field is `Local`-configurable yet).
    #[test]
    fn pool_config_from_local_wires_pool_size_factor_and_assembly_time() {
        let local = algo_config::Local {
            tx_pool_size: 1234,
            tx_pool_exponential_increase_factor: 7,
            proposal_assembly_time: 999_000_000, // 999ms
            ..algo_config::Local::default()
        };

        let cfg = pool_config_from_local(&local);
        assert_eq!(cfg.pool_size, 1234);
        assert_eq!(cfg.exponential_increase_factor, 7);
        assert_eq!(cfg.proposal_assembly_time, Duration::from_millis(999));
        // Every other field stays at PoolConfig::default().
        let default_cfg = PoolConfig::default();
        assert_eq!(cfg.expired_history, default_cfg.expired_history);
        assert_eq!(cfg.timeout_on_new_block, default_cfg.timeout_on_new_block);
    }

    /// TDD anchor for issue #1149: `Local::default()` (go's own defaults)
    /// must reproduce `PoolConfig::default()`'s pre-existing hardcoded
    /// values exactly, so wiring this field doesn't silently change
    /// behavior for operators who never override `config.json`.
    #[test]
    fn pool_config_from_local_default_matches_pool_config_default() {
        let cfg = pool_config_from_local(&algo_config::Local::default());
        let default_cfg = PoolConfig::default();
        assert_eq!(cfg.pool_size, default_cfg.pool_size);
        assert_eq!(
            cfg.exponential_increase_factor,
            default_cfg.exponential_increase_factor
        );
        assert_eq!(
            cfg.proposal_assembly_time,
            default_cfg.proposal_assembly_time
        );
    }

    /// go looks its relays up in DNS unless `-p` names peers (which clears
    /// `DNSBootstrapID`), also at the backup domain.
    #[test]
    fn p2p_dns_bootstrap_domains_come_from_the_bootstrap_id() {
        let config = algo_config::Local::default();
        let domains = |network: &str, ws_peers: &[String], bootstrap: &[&str], id: Option<&str>| {
            let p2p = P2pOptions {
                p2p_bootstrap_peers: bootstrap.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            };
            p2p_dns_bootstrap(network, ws_peers, &p2p.resolve(), id, &config).map(|d| d.domains)
        };
        assert_eq!(
            domains("mainnet", &[], &[], None).unwrap(),
            ["mainnet.algorand.network", "mainnet.algorand.net"]
        );
        assert_eq!(
            domains(
                "mainnet",
                &[],
                &[],
                Some("<network>.example.org;other.example")
            )
            .unwrap(),
            ["mainnet.example.org", "other.example"]
        );
        assert_eq!(domains("mainnet", &[], &[], Some("")), None);
        assert_eq!(
            domains("mainnet", &["1.2.3.4:4160".into()], &[], None),
            None
        );
        assert_eq!(domains("mainnet", &[], &["/ip4/1.2.3.4/tcp/1"], None), None);
        assert_eq!(domains("some-private-net", &[], &[], None), None);
    }

    // ── Issue #1190: TxBacklogSize/TxBacklogReservedCapacityPerPeer/
    // EnableTxBacklogRateLimiting wired into TxTagHandler::with_backlog_queue ──

    /// TDD anchor for issue #1190: with `EnableTxBacklogRateLimiting` off
    /// (go's pre-version-30 / an operator's explicit override), the queue
    /// capacity is exactly `TxBacklogSize` — no per-peer addition — mirroring
    /// go's `txBacklogSize := opts.Config.TxBacklogSize` with the `if
    /// EnableTxBacklogRateLimiting` branch skipped (`data/txHandler.go:154-158`).
    #[test]
    fn tx_backlog_queue_capacity_from_local_uses_base_size_when_rate_limiting_disabled() {
        let local = algo_config::Local {
            tx_backlog_size: 26_000,
            tx_backlog_reserved_capacity_per_peer: 20,
            enable_tx_backlog_rate_limiting: false,
            incoming_connections_limit: 2_400,
            ..algo_config::Local::default()
        };
        assert_eq!(tx_backlog_queue_capacity_from_local(&local), 26_000);
    }

    /// TDD anchor for issue #1190: with `EnableTxBacklogRateLimiting` on,
    /// the queue capacity is widened by `IncomingConnectionsLimit *
    /// TxBacklogReservedCapacityPerPeer`, mirroring go's
    /// `txBacklogSize += (opts.Config.IncomingConnectionsLimit *
    /// opts.Config.TxBacklogReservedCapacityPerPeer)` exactly.
    #[test]
    fn tx_backlog_queue_capacity_from_local_adds_reserved_capacity_when_rate_limiting_enabled() {
        let local = algo_config::Local {
            tx_backlog_size: 26_000,
            tx_backlog_reserved_capacity_per_peer: 20,
            enable_tx_backlog_rate_limiting: true,
            incoming_connections_limit: 2_400,
            ..algo_config::Local::default()
        };
        // 26_000 + (2_400 * 20) = 74_000
        assert_eq!(tx_backlog_queue_capacity_from_local(&local), 74_000);
    }

    /// A negative `IncomingConnectionsLimit` (go's pre-version-1 sentinel,
    /// `-1`, meaning "unlimited") must not underflow/panic the `usize`
    /// arithmetic — clamps to 0 via the same `.max(0)` pattern used
    /// throughout this module for other go `int`-typed fields.
    #[test]
    fn tx_backlog_queue_capacity_from_local_clamps_negative_incoming_connections_limit() {
        let local = algo_config::Local {
            tx_backlog_size: 100,
            tx_backlog_reserved_capacity_per_peer: 20,
            enable_tx_backlog_rate_limiting: true,
            incoming_connections_limit: -1,
            ..algo_config::Local::default()
        };
        assert_eq!(tx_backlog_queue_capacity_from_local(&local), 100);
    }

    /// go `MakeTxHandler`'s errors.
    #[test]
    fn invalid_backlog_limiter_settings_stop_the_start() {
        type Change = fn(&mut algo_config::Local);
        let error = |changes: &[Change]| {
            let mut cfg = algo_config::Local::default();
            changes.iter().for_each(|change| change(&mut cfg));
            check_tx_backlog_limits(&cfg).err().map(|e| e.to_string())
        };
        let no_app: Change = |c| c.enable_tx_backlog_app_rate_limiting = false;
        let no_peer: Change = |c| c.enable_tx_backlog_rate_limiting = false;
        assert_eq!(error(&[]), None);
        assert_eq!(
            error(&[|c| c.tx_backlog_rate_limiting_congestion_pct = 100]),
            None
        );
        assert_eq!(
            error(&[|c| c.tx_backlog_app_rate_limiting_congestion_pct = 0]),
            None
        );
        for pct in [-1, 101] {
            let mut cfg = algo_config::Local {
                tx_backlog_rate_limiting_congestion_pct: pct,
                ..Default::default()
            };
            let error = |cfg: &_| check_tx_backlog_limits(cfg).unwrap_err().to_string();
            let expected = format!("invalid value for TxBacklogRateLimitingCongestionPct: {pct}");
            assert_eq!(error(&cfg), expected);
            cfg.tx_backlog_rate_limiting_congestion_pct = 50;
            cfg.tx_backlog_app_rate_limiting_congestion_pct = pct;
            let expected =
                format!("invalid value for TxBacklogAppRateLimitingCongestionPct: {pct}");
            assert_eq!(error(&cfg), expected);
        }
        // one limiter alone checks both percentages, none checks neither
        let bad: Change = |c| c.tx_backlog_app_rate_limiting_congestion_pct = 101;
        assert!(error(&[bad, no_app]).is_some());
        assert!(error(&[bad, no_peer]).is_some());
        assert_eq!(error(&[bad, no_app, no_peer]), None);
        let zero: Change = |c| c.tx_backlog_app_tx_rate_limiter_max_size = 0;
        assert_eq!(
            error(&[zero]).as_deref(),
            Some("invalid value for TxBacklogAppTxRateLimiterMaxSize: 0. App rate limiter enabled with zero size")
        );
        assert_eq!(error(&[zero, no_app]), None);
    }

    /// `Local::default()` (go's own v30+ defaults: `TxBacklogSize` 26 000,
    /// `EnableTxBacklogRateLimiting` true, `TxBacklogReservedCapacityPerPeer`
    /// 20, `IncomingConnectionsLimit` 2 400) must reproduce
    /// `DEFAULT_ASYNC_BACKLOG_SIZE`-adjacent go behavior deterministically —
    /// pinned here as a regression guard on the real defaults, not just the
    /// arithmetic in isolation.
    #[test]
    fn tx_backlog_queue_capacity_from_local_default_matches_go_v30_plus_formula() {
        let local = algo_config::Local::default();
        assert!(local.enable_tx_backlog_rate_limiting);
        assert_eq!(local.tx_backlog_size, 26_000);
        assert_eq!(local.tx_backlog_reserved_capacity_per_peer, 20);
        assert_eq!(
            tx_backlog_queue_capacity_from_local(&local),
            26_000 + (local.incoming_connections_limit.max(0) as usize) * 20
        );
    }

    /// TDD anchor for issue #1190: with no `[rest].async_backlog_size`
    /// override, `config.json`'s `TxBacklogSize` is used directly.
    #[test]
    fn resolve_async_backlog_size_falls_back_to_tx_backlog_size_when_unset() {
        let local = algo_config::Local {
            tx_backlog_size: 12_345,
            ..algo_config::Local::default()
        };
        assert_eq!(resolve_async_backlog_size(None, &local), 12_345);
    }

    /// TDD anchor for issue #1190: an explicit `[rest].async_backlog_size`
    /// override always wins over `config.json`'s `TxBacklogSize`.
    #[test]
    fn resolve_async_backlog_size_prefers_explicit_rest_override() {
        let local = algo_config::Local {
            tx_backlog_size: 12_345,
            ..algo_config::Local::default()
        };
        assert_eq!(resolve_async_backlog_size(Some(42), &local), 42);
    }

    // ── Issue #1066: genesis-expectation reconciliation ─────────────

    /// TDD regression for issue #1066: a mismatched CLI placeholder (a bare
    /// `--genesis-id` with the all-zero default `--genesis-hash`) must be
    /// overridden by the ledger's own, authoritative genesis once one
    /// exists — otherwise `BlockValidatorBridge` rejects every peer's real
    /// proposal payload (see `resolve_effective_genesis_expectations`'s doc
    /// comment for the full mechanism). Before the fix this function did
    /// not exist and `participate::run` used the CLI placeholder
    /// unconditionally; this test pins the corrected behavior directly.
    #[test]
    fn resolve_effective_genesis_expectations_prefers_ledger_once_seeded() {
        let cli_genesis_id = "v1".to_string();
        let cli_genesis_hash = [0u8; 32];
        let ledger_genesis_id = "algod-rust-sync-test-v1";
        let ledger_genesis_hash = [0x42u8; 32];

        let (resolved_id, resolved_hash) = resolve_effective_genesis_expectations(
            cli_genesis_id,
            cli_genesis_hash,
            ledger_genesis_id,
            &ledger_genesis_hash,
        );

        assert_eq!(
            resolved_id, ledger_genesis_id,
            "must use the ledger's real combined genesis id, not the bare CLI placeholder"
        );
        assert_eq!(
            resolved_hash, ledger_genesis_hash,
            "must use the ledger's real genesis hash, not the CLI's all-zero default"
        );
    }

    /// A ledger with no genesis yet (pure catchup from peers, genesis still
    /// unknown) must fall back to the CLI-resolved placeholder rather than
    /// an empty id / all-zero hash it doesn't actually have.
    #[test]
    fn resolve_effective_genesis_expectations_falls_back_when_ledger_has_no_genesis_yet() {
        let cli_genesis_id = "testnet-v1.0".to_string();
        let cli_genesis_hash = [0x11u8; 32];

        let (resolved_id, resolved_hash) = resolve_effective_genesis_expectations(
            cli_genesis_id.clone(),
            cli_genesis_hash,
            "",
            &[0u8; 32],
        );

        assert_eq!(resolved_id, cli_genesis_id);
        assert_eq!(resolved_hash, cli_genesis_hash);
    }

    /// When the CLI placeholder already happens to match the ledger's real
    /// genesis (e.g. `--genesis-id` given as the already-combined
    /// `"{network}-{id}"` string), the ledger's value still wins and is
    /// identical, so this is a no-op in effect -- guards against a
    /// regression that special-cases "already equal" incorrectly.
    #[test]
    fn resolve_effective_genesis_expectations_is_noop_when_cli_already_matches_ledger() {
        let id = "mainnet-v1.0".to_string();
        let hash = [0x99u8; 32];

        let (resolved_id, resolved_hash) =
            resolve_effective_genesis_expectations(id.clone(), hash, &id, &hash);

        assert_eq!(resolved_id, id);
        assert_eq!(resolved_hash, hash);
    }

    // ── Helper: create an in-memory ledger ──────────────────────────
    fn test_ledger() -> Arc<Mutex<SqliteLedger>> {
        // Issue #2116: go's block-start rewards withdrawal needs the pool at
        // MinBalance: fund both the store's (zero-address) pool and the
        // `Address([2u8; 32])` pool these tests' headers name.
        let mut l = crate::commands::test_support::funded_sqlite_ledger();
        l.set_account(
            &Address([2u8; 32]),
            AccountData {
                micro_algos: crate::commands::test_support::TEST_POOL_MIN_BALANCE,
                status: algo_types::AccountStatus::NotParticipating,
                ..AccountData::default()
            },
        );
        Arc::new(Mutex::new(l))
    }

    // ── start_evaluator advances the header ─────────────────────────

    #[test]
    fn start_evaluator_advances_round_and_branch() {
        use algo_pool::traits::PoolLedger;

        // Empty in-memory ledger: no accounts, no totals seeded. The evaluator
        // must still advance the header off the supplied previous header.
        let adapter = PoolLedgerAdapter::new(test_ledger());

        let prev = BlockHeader {
            round: Round(5),
            current_protocol: algo_types::CONSENSUS_V41.to_string(),
            fee_sink: Address([1u8; 32]),
            rewards_pool: Address([2u8; 32]),
            genesis_id: "net-x".to_string(),
            timestamp: 1000,
            ..BlockHeader::default()
        };

        let mut eval = adapter
            .start_evaluator(prev.clone(), 0, 0)
            .expect("start_evaluator");
        let block = eval.generate_block(&[]).expect("generate_block");

        assert_eq!(
            block.round,
            Round(6),
            "evaluator advances to prev round + 1"
        );
        assert_eq!(
            block.branch,
            algo_codec::compute_block_header_digest(&prev).0,
            "branch = previous header digest (go's prev.Hash())",
        );
        assert_eq!(block.fee_sink, prev.fee_sink, "fee sink carried");
        assert_eq!(
            block.rewards_pool, prev.rewards_pool,
            "rewards pool carried"
        );
        // No reward units seeded (empty ledger) → rewards level carries unchanged.
        assert_eq!(block.rewards_level, prev.rewards_level);
        assert_eq!(
            block.seed, [0u8; 32],
            "seed left for the producer/agreement"
        );
    }

    /// Issue #2118: go's `StartEvaluator` runs the new block under
    /// `config.Consensus[hdr.CurrentProtocol]` of the block `MakeBlock`
    /// built, so at the upgrade switch round the next protocol's params (its
    /// `NextRewardsState`, `MinBalance`, transaction rules) apply, not the
    /// previous block's.
    #[test]
    fn start_evaluator_uses_the_protocol_after_an_upgrade_switch() {
        let adapter = PoolLedgerAdapter::new(test_ledger());
        let prev = |switch_on: u64| BlockHeader {
            round: Round(5),
            current_protocol: algo_types::CONSENSUS_V41.to_string(),
            next_protocol: algo_types::consensus::CONSENSUS_V42.to_string(),
            next_protocol_switch_on: Round(switch_on),
            timestamp: 1000,
            ..BlockHeader::default()
        };
        let v41 =
            algo_types::consensus::consensus_params_for_version(algo_types::CONSENSUS_V41).unwrap();
        let v42 = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V42,
        )
        .unwrap();
        assert_ne!(v41.logic_sig_version, v42.logic_sig_version);
        // The switch is due in the block being built (round 6).
        let eval = adapter
            .start_simple_evaluator(prev(6), 0, 0)
            .expect("start_evaluator");
        assert_eq!(
            eval.hdr.current_protocol,
            algo_types::consensus::CONSENSUS_V42
        );
        assert_eq!(
            eval.consensus_params.logic_sig_version,
            v42.logic_sig_version
        );
        // A round later: the block still runs the previous protocol.
        let eval = adapter
            .start_simple_evaluator(prev(7), 0, 0)
            .expect("start_evaluator");
        assert_eq!(
            eval.consensus_params.logic_sig_version,
            v41.logic_sig_version
        );
    }

    // ── dev-mode expired-participation-key sweep (issue #526) ───────

    #[test]
    fn dev_block_lists_and_sweeps_expired_online_account() {
        use algo_ledger::apply::apply_block;
        use algo_pool::traits::PoolLedger;
        use algo_types::AccountStatus;

        let ledger = test_ledger();
        // The ledger tip is the parent of the block being built.
        ledger
            .lock()
            .expect("ledger lock")
            .set_current_round(Round(5));

        // Seed an online account whose vote key expired before the round
        // about to be built (round 6): VoteLastValid = 3 < 6.
        let expired_addr = Address([9u8; 32]);
        {
            let mut l = ledger.lock().expect("ledger lock");
            l.set_account(
                &expired_addr,
                AccountData {
                    micro_algos: 5_000_000,
                    status: AccountStatus::Online,
                    vote_id: Some([1u8; 32]),
                    vote_last_valid: 3,
                    ..AccountData::default()
                },
            );
        }

        let adapter = PoolLedgerAdapter::new(ledger.clone());
        let prev = BlockHeader {
            round: Round(5),
            current_protocol: algo_types::CONSENSUS_V41.to_string(),
            fee_sink: Address([1u8; 32]),
            rewards_pool: Address([2u8; 32]),
            genesis_id: "net-x".to_string(),
            timestamp: 1000,
            ..BlockHeader::default()
        };

        let mut eval = adapter
            .start_evaluator(prev, 0, 0)
            .expect("start_evaluator");
        let block = eval.generate_block(&[]).expect("generate_block");

        // The self-produced block must carry the expired account, mirroring
        // go's generateKnockOfflineAccountsList populating
        // block.ParticipationUpdates.ExpiredParticipationAccounts at
        // proposal time -- without this, apply.rs's already-correct
        // reset_expired_online_accounts (the consumer side) never fires for
        // algod-rust's own self-produced blocks.
        assert_eq!(
            block.expired_participation_accounts.as_deref(),
            Some(&[expired_addr][..]),
            "dev-mode block must list the account with the expired participation key"
        );

        // Applying the block sweeps the account to Offline (apply.rs's
        // consumer side, already correct prior to this fix). apply_block_impl
        // expects to apply directly on top of the store's current round, so
        // advance the fresh in-memory ledger's current round to match the
        // (round 5) header the evaluator built on.
        let mut l = ledger.lock().expect("ledger lock");
        l.set_current_round(Round(5));
        apply_block(&mut *l, &block).expect("apply_block");
        let acct = l.get_account(&expired_addr).expect("account exists");
        assert_eq!(
            acct.status,
            AccountStatus::Offline,
            "expired account swept offline after applying the self-produced block"
        );
    }

    #[test]
    fn dev_block_omits_expired_list_when_no_accounts_expired() {
        use algo_pool::traits::PoolLedger;
        use algo_types::AccountStatus;

        let ledger = test_ledger();
        // The ledger tip is the parent of the block being built.
        ledger
            .lock()
            .expect("ledger lock")
            .set_current_round(Round(5));

        // Online account whose vote key is still valid at the round being
        // built (round 6): VoteLastValid = 100 >= 6.
        let online_addr = Address([9u8; 32]);
        {
            let mut l = ledger.lock().expect("ledger lock");
            l.set_account(
                &online_addr,
                AccountData {
                    micro_algos: 5_000_000,
                    status: AccountStatus::Online,
                    vote_id: Some([1u8; 32]),
                    vote_last_valid: 100,
                    ..AccountData::default()
                },
            );
        }

        let adapter = PoolLedgerAdapter::new(ledger.clone());
        let prev = BlockHeader {
            round: Round(5),
            current_protocol: algo_types::CONSENSUS_V41.to_string(),
            fee_sink: Address([1u8; 32]),
            rewards_pool: Address([2u8; 32]),
            genesis_id: "net-x".to_string(),
            timestamp: 1000,
            ..BlockHeader::default()
        };

        let mut eval = adapter
            .start_evaluator(prev, 0, 0)
            .expect("start_evaluator");
        let block = eval.generate_block(&[]).expect("generate_block");

        assert!(
            block.expired_participation_accounts.is_none(),
            "no account has expired -- the list must stay empty/omitted"
        );
    }

    // ── dev-mode absentee-account sweep (issue #845) ─────────────────

    #[test]
    fn dev_block_lists_and_suspends_absent_online_account() {
        use algo_ledger::apply::apply_block;
        use algo_pool::traits::PoolLedger;
        use algo_types::AccountStatus;

        let ledger = test_ledger();
        // The ledger tip is the parent of the block being built.
        ledger
            .lock()
            .expect("ledger lock")
            .set_current_round(Round(100));

        // Seed a single online, incentive-eligible account that hasn't
        // proposed or heartbeated since round 1. It was online at the
        // balance round (seeded history row) and the lookback total (seeded
        // supply snapshot) is its own stake, so is_absent's allowable_lag
        // collapses to exactly ABSENT_FACTOR (20): last_seen(1) + 20 = 21 <
        // 101 (the round being built), so this account must be listed absent.
        let absent_addr = Address([9u8; 32]);
        {
            let mut l = ledger.lock().expect("ledger lock");
            let acct = AccountData {
                micro_algos: 5_000_000,
                status: AccountStatus::Online,
                incentive_eligible: true,
                last_heartbeat: 1,
                vote_id: Some([1u8; 32]),
                vote_last_valid: 1_000_000,
                ..AccountData::default()
            };
            l.set_account(&absent_addr, acct.clone());
            // Online at the balance round (go's `LookupAgreement` history).
            l.put_online_account_at_round(&absent_addr, 0, &acct)
                .expect("seed online history");
            l.put_online_supply_at_round(0, 5_000_000)
                .expect("seed lookback supply");
            l.put_block_header_fixture(0, 0)
                .expect("seed balance-round header");
        }

        let adapter = PoolLedgerAdapter::new(ledger.clone());
        let prev = BlockHeader {
            round: Round(100),
            current_protocol: algo_types::CONSENSUS_V41.to_string(),
            fee_sink: Address([1u8; 32]),
            rewards_pool: Address([2u8; 32]),
            genesis_id: "net-x".to_string(),
            timestamp: 1000,
            ..BlockHeader::default()
        };

        let mut eval = adapter
            .start_evaluator(prev, 0, 0)
            .expect("start_evaluator");
        let block = eval.generate_block(&[]).expect("generate_block");

        // The self-produced block must carry the absent account, mirroring
        // go's generateKnockOfflineAccountsList populating
        // block.ParticipationUpdates.AbsentParticipationAccounts at
        // proposal time -- without this, the apply-side suspend sweep
        // (`algo_ledger::apply::suspend_absent_accounts`, the consumer
        // side, already correct) never fires for algod-rust's own
        // self-produced blocks.
        assert_eq!(
            block.absent_participation_accounts.as_deref(),
            Some(&[absent_addr][..]),
            "dev-mode block must list the genuinely-absent online account"
        );

        // Applying the block suspends the account (apply.rs's consumer
        // side, already correct prior to this fix).
        let mut l = ledger.lock().expect("ledger lock");
        l.set_current_round(Round(100));
        apply_block(&mut *l, &block).expect("apply_block");
        let acct = l.get_account(&absent_addr).expect("account exists");
        assert_eq!(
            acct.status,
            AccountStatus::Offline,
            "absent account suspended (Offline) after applying the self-produced block"
        );
        assert!(
            !acct.incentive_eligible,
            "absent account loses incentive eligibility once suspended"
        );
    }

    #[test]
    fn dev_block_omits_absent_list_when_no_accounts_absent() {
        use algo_pool::traits::PoolLedger;
        use algo_types::AccountStatus;

        let ledger = test_ledger();
        // The ledger tip is the parent of the block being built.
        ledger
            .lock()
            .expect("ledger lock")
            .set_current_round(Round(100));

        // Same single-online-account setup as the positive case, but with
        // a recent last_heartbeat: last_seen(100) + allowable_lag(20) =
        // 120, which is NOT < 101, so this account is not absent.
        let online_addr = Address([9u8; 32]);
        {
            let mut l = ledger.lock().expect("ledger lock");
            l.set_account(
                &online_addr,
                AccountData {
                    micro_algos: 5_000_000,
                    status: AccountStatus::Online,
                    incentive_eligible: true,
                    last_heartbeat: 100,
                    vote_id: Some([1u8; 32]),
                    vote_last_valid: 1_000_000,
                    ..AccountData::default()
                },
            );
            // The lag is judged against the balance-round lookback total
            // (go `onlineStake()`): this account's own stake.
            l.put_online_supply_at_round(0, 5_000_000)
                .expect("seed lookback supply");
            l.put_block_header_fixture(0, 0)
                .expect("seed balance-round header");
        }

        let adapter = PoolLedgerAdapter::new(ledger.clone());
        let prev = BlockHeader {
            round: Round(100),
            current_protocol: algo_types::CONSENSUS_V41.to_string(),
            fee_sink: Address([1u8; 32]),
            rewards_pool: Address([2u8; 32]),
            genesis_id: "net-x".to_string(),
            timestamp: 1000,
            ..BlockHeader::default()
        };

        let mut eval = adapter
            .start_evaluator(prev, 0, 0)
            .expect("start_evaluator");
        let block = eval.generate_block(&[]).expect("generate_block");

        assert!(
            block.absent_participation_accounts.is_none(),
            "no account is absent -- the list must stay empty/omitted"
        );
    }

    #[test]
    fn dev_block_excludes_not_incentive_eligible_account_from_absent_list() {
        use algo_pool::traits::PoolLedger;
        use algo_types::AccountStatus;

        let ledger = test_ledger();
        // The ledger tip is the parent of the block being built.
        ledger
            .lock()
            .expect("ledger lock")
            .set_current_round(Round(100));

        // An account that would otherwise trip is_absent (very stale
        // last_heartbeat), but is not IncentiveEligible -- go's
        // generateKnockOfflineAccountsList only considers
        // `Status == Online && IncentiveEligible` candidates for the
        // absentee check at all.
        let addr = Address([9u8; 32]);
        {
            let mut l = ledger.lock().expect("ledger lock");
            l.set_account(
                &addr,
                AccountData {
                    micro_algos: 5_000_000,
                    status: AccountStatus::Online,
                    incentive_eligible: false,
                    last_heartbeat: 1,
                    ..AccountData::default()
                },
            );
        }

        let adapter = PoolLedgerAdapter::new(ledger.clone());
        let prev = BlockHeader {
            round: Round(100),
            current_protocol: algo_types::CONSENSUS_V41.to_string(),
            fee_sink: Address([1u8; 32]),
            rewards_pool: Address([2u8; 32]),
            genesis_id: "net-x".to_string(),
            timestamp: 1000,
            ..BlockHeader::default()
        };

        let mut eval = adapter
            .start_evaluator(prev, 0, 0)
            .expect("start_evaluator");
        let block = eval.generate_block(&[]).expect("generate_block");

        assert!(
            block.absent_participation_accounts.is_none(),
            "a non-IncentiveEligible account must never be listed absent"
        );
    }

    #[test]
    fn dev_block_excludes_own_participating_account_from_absent_list() {
        use algo_pool::traits::PoolLedger;
        use algo_types::AccountStatus;

        let ledger = test_ledger();
        // The ledger tip is the parent of the block being built.
        ledger
            .lock()
            .expect("ledger lock")
            .set_current_round(Round(100));

        // Same stale-heartbeat setup that would otherwise trip is_absent,
        // but this address is passed as one of the node's own
        // `voting_accounts` -- go's generateKnockOfflineAccountsList never
        // proposes suspending an address the proposer itself holds keys
        // for ("This function is passed a list of participating addresses
        // so a node will not propose a block that suspends or expires
        // itself").
        let own_addr = Address([9u8; 32]);
        {
            let mut l = ledger.lock().expect("ledger lock");
            l.set_account(
                &own_addr,
                AccountData {
                    micro_algos: 5_000_000,
                    status: AccountStatus::Online,
                    incentive_eligible: true,
                    last_heartbeat: 1,
                    ..AccountData::default()
                },
            );
        }

        let adapter = PoolLedgerAdapter::new(ledger.clone());
        let prev = BlockHeader {
            round: Round(100),
            current_protocol: algo_types::CONSENSUS_V41.to_string(),
            fee_sink: Address([1u8; 32]),
            rewards_pool: Address([2u8; 32]),
            genesis_id: "net-x".to_string(),
            timestamp: 1000,
            ..BlockHeader::default()
        };

        let mut eval = adapter
            .start_evaluator(prev, 0, 0)
            .expect("start_evaluator");
        let block = eval.generate_block(&[own_addr]).expect("generate_block");

        assert!(
            block.absent_participation_accounts.is_none(),
            "the proposer's own participating address must never be self-suspended"
        );
    }

    // ── pool block follower (issue #492) ────────────────────────────

    /// Commit a block to `ledger` outside of full state application --
    /// mirrors the minimal round-0 commit `seed_ledger_from_genesis` does
    /// for the genesis block, without the accompanying account totals
    /// (unneeded: `start_evaluator_advances_round_and_branch` already shows
    /// the evaluator only needs a header to build off of).
    fn commit_block_for_test(ledger: &Arc<Mutex<SqliteLedger>>, block: &algo_types::Block) {
        let hdr_data = canonical_encode_block_header_from_block(block);
        let blk_data = canonical_encode_block(block);
        let mut l = ledger.lock().expect("ledger lock");
        l.begin_block().expect("begin_block");
        l.put_block(block.round.0, &block.current_protocol, &hdr_data, &blk_data)
            .expect("put_block");
        l.set_current_round(block.round);
        l.commit_block().expect("commit_block");
    }

    /// Evaluate and commit the next block on top of `prev_hdr`, returning
    /// the newly committed header (for chaining into the next call).
    fn commit_next_block_for_test(
        ledger: &Arc<Mutex<SqliteLedger>>,
        prev_hdr: BlockHeader,
    ) -> BlockHeader {
        use algo_pool::traits::PoolLedger;

        let adapter = PoolLedgerAdapter::new(ledger.clone());
        let mut eval = adapter
            .start_evaluator(prev_hdr, 0, 0)
            .expect("start_evaluator");
        let block = eval.generate_block(&[]).expect("generate_block");
        commit_block_for_test(ledger, &block);
        BlockHeader::decode_from_bytes(&canonical_encode_block_header_from_block(&block))
            .expect("decode committed header")
    }

    /// The fixed keypair used by [`window_pinned_txn`]'s probe transactions.
    fn probe_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    /// Genesis hash shared by the test ledger's genesis header and every
    /// probe transaction -- `require_genesis_hash` is on for V41, so probe
    /// txns need a hash matching the block header's, not just a non-zero one.
    const PROBE_GENESIS_HASH: [u8; 32] = [0xAA; 32];

    /// Fund the probe sender directly via `set_account`, bypassing full
    /// genesis population -- this test only needs the sender to be able to
    /// pay its own txn fee, not a fully seeded ledger.
    fn fund_probe_sender(ledger: &Arc<Mutex<SqliteLedger>>) {
        let sender = Address(probe_signing_key().verifying_key().to_bytes());
        let mut l = ledger.lock().expect("ledger lock");
        l.set_account(
            &sender,
            AccountData {
                micro_algos: 1_000_000_000,
                ..AccountData::default()
            },
        );
    }

    /// Build a minimal signed payment transaction whose round window is
    /// exactly `[round, round]`, matching the round-window check in
    /// `validate_group_stateless_inner` (~line 821) that surfaces the
    /// pending-evaluator's round to callers.
    fn window_pinned_txn(round: Round, genesis_id: &str) -> SignedTransaction {
        let signing_key = probe_signing_key();
        let sender = Address(signing_key.verifying_key().to_bytes());
        let txn = Transaction {
            txn_type: TxnType::Pay,
            sender,
            receiver: sender,
            fee: 1_000,
            first_valid: round,
            last_valid: round,
            genesis_id: genesis_id.to_string(),
            genesis_hash: PROBE_GENESIS_HASH,
            ..Transaction::default()
        };
        let canonical = canonical_encode_transaction(&txn);
        let mut msg = Vec::with_capacity(2 + canonical.len());
        msg.extend_from_slice(b"TX");
        msg.extend_from_slice(&canonical);
        let sig = signing_key.sign(&msg).to_bytes();
        SignedTransaction {
            txn,
            sig,
            ..SignedTransaction::default()
        }
    }

    /// Repeatedly try `pool.remember_one(txn)` until it succeeds or
    /// `deadline` passes. Returns `true` on success.
    ///
    /// The pending-block evaluator's round check (issue #492's symptom) is
    /// exactly what makes this fail while the evaluator lags: a txn with
    /// `first_valid == last_valid == round` is only accepted once the
    /// evaluator has caught up to that round.
    /// `round_advanced` is re-notified on every retry so the test doesn't
    /// depend on the follower thread having already reached its
    /// `wait_timeout` call by the time the burst below finishes committing.
    /// A plain `Condvar` has no memory of a notify sent while nobody was
    /// waiting, and under parallel `cargo test` CPU contention the follower
    /// thread's actual start can be delayed by an unpredictable amount --
    /// so a single post-burst notify is not reliable. Re-notifying every
    /// 5ms guarantees one lands soon after the follower does start waiting,
    /// without depending on precise timing.
    fn wait_for_acceptance(
        pool: &TransactionPool,
        txn: &SignedTransaction,
        round_advanced: &std::sync::Condvar,
        deadline: Instant,
    ) -> bool {
        loop {
            if pool.remember_one(txn.clone()).is_ok() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            round_advanced.notify_all();
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Reproduces issue #492: with a burst of rounds committed back-to-back
    /// (as happens under sustained load) and `round_advanced` notified right
    /// after each commit -- exactly like
    /// `AgreementLedgerBridge::ensure_block` -- the follower must catch the
    /// pending-block evaluator up promptly, not only after `poll_interval`
    /// elapses.
    ///
    /// `poll_interval` is set to a full 5 seconds specifically so this test
    /// cannot pass "by accident" via the fallback poll: the old
    /// sleep-then-check implementation unconditionally blocked for the
    /// *entire* `poll_interval` before ever looking at the ledger, so it
    /// would fail this test deterministically (a >=5s wait against a <2s
    /// deadline). The fixed, condvar-driven implementation wakes on notify
    /// regardless of `poll_interval` and passes in well under a second.
    #[test]
    fn pool_block_follower_catches_up_on_notify_not_poll_interval() {
        let ledger = test_ledger();

        let genesis_hdr = BlockHeader {
            round: Round(0),
            current_protocol: algo_types::CONSENSUS_V41.to_string(),
            fee_sink: Address([1u8; 32]),
            rewards_pool: Address([2u8; 32]),
            genesis_id: "net-x".to_string(),
            genesis_hash: PROBE_GENESIS_HASH,
            timestamp: 1_000,
            ..BlockHeader::default()
        };
        let genesis_block = algo_types::Block {
            round: genesis_hdr.round,
            current_protocol: genesis_hdr.current_protocol.clone(),
            fee_sink: genesis_hdr.fee_sink,
            rewards_pool: genesis_hdr.rewards_pool,
            genesis_id: genesis_hdr.genesis_id.clone(),
            genesis_hash: genesis_hdr.genesis_hash,
            timestamp: genesis_hdr.timestamp,
            ..algo_types::Block::default()
        };
        commit_block_for_test(&ledger, &genesis_block);
        fund_probe_sender(&ledger);

        let pool_ledger_adapter = Arc::new(PoolLedgerAdapter::new(ledger.clone()));
        let pool = Arc::new(TransactionPool::new(
            PoolConfig::default(),
            pool_ledger_adapter as Arc<dyn algo_pool::traits::PoolLedger>,
        ));
        pool.ensure_evaluator_primed();

        let round_advanced = Arc::new(std::sync::Condvar::new());
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let initial_round = ledger.lock().unwrap().current_round().0;
        let follower = {
            let pool = pool.clone();
            let ledger = ledger.clone();
            let round_advanced = round_advanced.clone();
            let stop = stop.clone();
            std::thread::spawn(move || {
                run_pool_block_follower(
                    &pool,
                    &ledger,
                    &round_advanced,
                    &stop,
                    Duration::from_secs(5),
                    initial_round,
                );
            })
        };

        // Give the follower a moment to reach its `wait_timeout` call before
        // starting the burst below -- in production it's spawned once at
        // node startup and is already parked waiting long before real load
        // hits, so a notify is never lost; a plain `Condvar` has no memory
        // of notifications sent while nobody was waiting, so without this
        // the test itself (not the fix) could race the burst ahead of the
        // follower's first wait and spuriously fail on the 5s poll fallback.
        std::thread::sleep(Duration::from_millis(50));

        // Commit a burst of rounds back-to-back, notifying after each --
        // mirrors several rounds committing faster than a fixed poll
        // interval under sustained load.
        const ROUNDS: u64 = 5;
        let mut prev_hdr = genesis_hdr.clone();
        for _ in 0..ROUNDS {
            prev_hdr = commit_next_block_for_test(&ledger, prev_hdr);
            round_advanced.notify_all();
        }

        // The evaluator's natural target after `ROUNDS` commits is
        // `ROUNDS + 1` (the next round to build on top of the committed
        // chain) -- pin the probe txn's window there so acceptance proves
        // the evaluator actually reached the tip, not merely "some round".
        let txn = window_pinned_txn(Round(ROUNDS + 1), &genesis_hdr.genesis_id);
        let deadline = Instant::now() + Duration::from_secs(2);
        let accepted = wait_for_acceptance(&pool, &txn, &round_advanced, deadline);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        round_advanced.notify_all();
        follower.join().expect("follower thread panicked");

        assert!(
            accepted,
            "pending-block evaluator did not catch up to round {ROUNDS} within 2s of \
             notify-driven commits -- it must be woken by round_advanced, not stuck \
             waiting out poll_interval"
        );
    }

    /// A block source that reports a transient read failure for one round
    /// exactly once, then serves it normally. Verifies the follower retries
    /// rather than silently skipping past a round it couldn't read.
    struct FlakyOnceBlockSource {
        inner: Arc<Mutex<SqliteLedger>>,
        fail_round: u64,
        already_failed: std::sync::atomic::AtomicBool,
    }

    impl CommittedBlockSource for FlakyOnceBlockSource {
        fn current_round(&self) -> Option<u64> {
            self.inner.current_round()
        }

        fn get_block(&self, round: u64) -> Option<algo_types::Block> {
            if round == self.fail_round
                && !self
                    .already_failed
                    .swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                return None;
            }
            self.inner.get_block(round)
        }
    }

    #[test]
    fn pool_block_follower_retries_round_after_transient_read_failure() {
        let ledger = test_ledger();

        let genesis_hdr = BlockHeader {
            round: Round(0),
            current_protocol: algo_types::CONSENSUS_V41.to_string(),
            fee_sink: Address([1u8; 32]),
            rewards_pool: Address([2u8; 32]),
            genesis_id: "net-x".to_string(),
            genesis_hash: PROBE_GENESIS_HASH,
            timestamp: 1_000,
            ..BlockHeader::default()
        };
        let genesis_block = algo_types::Block {
            round: genesis_hdr.round,
            current_protocol: genesis_hdr.current_protocol.clone(),
            fee_sink: genesis_hdr.fee_sink,
            rewards_pool: genesis_hdr.rewards_pool,
            genesis_id: genesis_hdr.genesis_id.clone(),
            genesis_hash: genesis_hdr.genesis_hash,
            timestamp: genesis_hdr.timestamp,
            ..algo_types::Block::default()
        };
        commit_block_for_test(&ledger, &genesis_block);
        fund_probe_sender(&ledger);

        let pool_ledger_adapter = Arc::new(PoolLedgerAdapter::new(ledger.clone()));
        let pool = Arc::new(TransactionPool::new(
            PoolConfig::default(),
            pool_ledger_adapter as Arc<dyn algo_pool::traits::PoolLedger>,
        ));
        pool.ensure_evaluator_primed();

        let round_advanced = Arc::new(std::sync::Condvar::new());
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));

        // Round 1 fails to read exactly once; a short poll_interval lets
        // the follower's fallback retry it promptly.
        let flaky_source = Arc::new(FlakyOnceBlockSource {
            inner: ledger.clone(),
            fail_round: 1,
            already_failed: std::sync::atomic::AtomicBool::new(false),
        });

        let initial_round = ledger.lock().unwrap().current_round().0;
        let follower = {
            let pool = pool.clone();
            let flaky_source = flaky_source.clone();
            let round_advanced = round_advanced.clone();
            let stop = stop.clone();
            std::thread::spawn(move || {
                run_pool_block_follower(
                    &pool,
                    &*flaky_source,
                    &round_advanced,
                    &stop,
                    Duration::from_millis(20),
                    initial_round,
                );
            })
        };

        let new_hdr = commit_next_block_for_test(&ledger, genesis_hdr.clone());
        round_advanced.notify_all();

        // The evaluator's target after this one commit is `new_hdr.round + 1`
        // (the next round to build on top of it).
        let txn = window_pinned_txn(new_hdr.round.next(), &genesis_hdr.genesis_id);
        let deadline = Instant::now() + Duration::from_secs(1);
        let accepted = wait_for_acceptance(&pool, &txn, &round_advanced, deadline);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        round_advanced.notify_all();
        follower.join().expect("follower thread panicked");

        assert!(
            accepted,
            "pool must retry round {} after a transient read failure instead of \
             silently skipping past it",
            new_hdr.round.0
        );
    }

    /// Pins the fix for issue #1616's transaction-pool clue: after a live
    /// catchpoint catchup jumps the ledger from a low round straight to a
    /// much higher tip (skipping every intermediate block), the pool's
    /// evaluator must catch up to the real tip instead of getting stuck
    /// forever re-requesting `last_seen + 1`, which never becomes readable.
    /// Before the fix this test hangs until the deadline and `accepted` is
    /// false — the follower spins on `get_block(2)` (always `None`) without
    /// ever advancing `last_seen` past genesis, reproducing the observed
    /// `"transaction round window [1, ...] does not cover block round 1"`
    /// log spam long after the real ledger sits at round 65379680+.
    #[test]
    fn pool_block_follower_skips_straight_to_tip_across_a_catchpoint_gap() {
        let ledger = test_ledger();

        let genesis_hdr = BlockHeader {
            round: Round(0),
            current_protocol: algo_types::CONSENSUS_V41.to_string(),
            fee_sink: Address([1u8; 32]),
            rewards_pool: Address([2u8; 32]),
            genesis_id: "net-x".to_string(),
            genesis_hash: PROBE_GENESIS_HASH,
            timestamp: 1_000,
            ..BlockHeader::default()
        };
        let genesis_block = algo_types::Block {
            round: genesis_hdr.round,
            current_protocol: genesis_hdr.current_protocol.clone(),
            fee_sink: genesis_hdr.fee_sink,
            rewards_pool: genesis_hdr.rewards_pool,
            genesis_id: genesis_hdr.genesis_id.clone(),
            genesis_hash: genesis_hdr.genesis_hash,
            timestamp: genesis_hdr.timestamp,
            ..algo_types::Block::default()
        };
        commit_block_for_test(&ledger, &genesis_block);
        fund_probe_sender(&ledger);

        let pool_ledger_adapter = Arc::new(PoolLedgerAdapter::new(ledger.clone()));
        let pool = Arc::new(TransactionPool::new(
            PoolConfig::default(),
            pool_ledger_adapter as Arc<dyn algo_pool::traits::PoolLedger>,
        ));
        pool.ensure_evaluator_primed();

        // `initial_round` is captured BEFORE the catchpoint-style jump below,
        // mirroring how production primes the follower from the pre-import
        // round.
        let initial_round = ledger.lock().unwrap().current_round().0;

        // Simulate a live catchpoint catchup jumping the REAL ledger
        // straight to round 65379680 (mirroring the exact round the live
        // soak halted at) via `commit_block_for_test`, which -- like a
        // catchpoint import -- writes only the tip round's block data and
        // advances `current_round`, without ever writing rounds 1..65379679.
        // Using the real ledger (not a fake `CommittedBlockSource`) matters:
        // `recompute_block_evaluator` reads `PoolLedger::latest()`/
        // `block_hdr(latest)` from the pool's own ledger handle, so the
        // real ledger's round must actually be at the tip for the fix to be
        // exercised faithfully, exactly as it is in production after a real
        // catchpoint import.
        const TIP_ROUND: u64 = 65_379_680;
        let tip_block = algo_types::Block {
            round: Round(TIP_ROUND),
            current_protocol: genesis_hdr.current_protocol.clone(),
            fee_sink: genesis_hdr.fee_sink,
            rewards_pool: genesis_hdr.rewards_pool,
            genesis_id: genesis_hdr.genesis_id.clone(),
            genesis_hash: genesis_hdr.genesis_hash,
            timestamp: genesis_hdr.timestamp + TIP_ROUND as i64,
            ..algo_types::Block::default()
        };
        commit_block_for_test(&ledger, &tip_block);

        let round_advanced = Arc::new(std::sync::Condvar::new());
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let follower = {
            let pool = pool.clone();
            let ledger = ledger.clone();
            let round_advanced = round_advanced.clone();
            let stop = stop.clone();
            std::thread::spawn(move || {
                run_pool_block_follower(
                    &pool,
                    &ledger,
                    &round_advanced,
                    &stop,
                    Duration::from_millis(50),
                    initial_round,
                );
            })
        };

        round_advanced.notify_all();

        // The evaluator's target after skipping to the tip is
        // `TIP_ROUND + 1` -- pin the probe txn's window there so acceptance
        // proves the evaluator actually reached the real tip, not merely
        // "some round" (e.g. still stuck at genesis+1).
        let txn = window_pinned_txn(Round(TIP_ROUND + 1), &genesis_hdr.genesis_id);
        let deadline = Instant::now() + Duration::from_secs(2);
        let accepted = wait_for_acceptance(&pool, &txn, &round_advanced, deadline);

        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        round_advanced.notify_all();
        follower.join().expect("follower thread panicked");

        assert!(
            accepted,
            "pool evaluator must skip straight to the ledger tip (round {TIP_ROUND}) \
             across a catchpoint-induced history gap instead of getting stuck \
             re-requesting unreadable intermediate rounds forever"
        );
    }

    // ── participation NodeInfo / wantTXGossip (issue #2150) ─────────

    /// Scripted registry: answers from a queue, counts calls, and can be told
    /// to panic if it is queried (to prove a code path never reads it).
    struct ScriptedKeys {
        answers: Mutex<std::collections::VecDeque<Result<bool, String>>>,
        calls: std::sync::atomic::AtomicUsize,
        forbid: std::sync::atomic::AtomicBool,
    }

    impl ScriptedKeys {
        fn new(answers: Vec<Result<bool, String>>) -> Arc<Self> {
            Arc::new(Self {
                answers: Mutex::new(answers.into()),
                calls: std::sync::atomic::AtomicUsize::new(0),
                forbid: std::sync::atomic::AtomicBool::new(false),
            })
        }
        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl LiveKeySource for ScriptedKeys {
        fn has_live_keys(&self, _from: u64, _to: u64) -> Result<bool, String> {
            assert!(
                !self.forbid.load(std::sync::atomic::Ordering::SeqCst),
                "the registry must not be queried on this path"
            );
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.answers
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Err("script exhausted".into()))
        }
    }

    fn noop_change() -> Box<dyn Fn() + Send + Sync> {
        Box::new(|| {})
    }

    /// Undecided until the first successful read; a later failed read keeps
    /// the previous answer instead of flipping to "not participating".
    #[test]
    fn participation_oracle_is_undecided_until_first_read_and_keeps_last_answer() {
        let keys = ScriptedKeys::new(vec![
            Err("busy".into()),
            Ok(true),
            Err("busy".into()),
            Ok(false),
        ]);
        let info = ParticipationNodeInfo::new(keys, noop_change());
        info.refresh(5);
        assert!(!info.participation_known(), "first read failed: undecided");
        assert!(!info.is_participating());
        info.refresh(6);
        assert!(info.participation_known() && info.is_participating());
        info.refresh(7);
        assert!(info.is_participating(), "error keeps the last good answer");
        info.refresh(8);
        assert!(info.participation_known() && !info.is_participating());
    }

    /// `on_change` runs when the answer is first decided and when it flips,
    /// not on a repeat of the same answer.
    #[test]
    fn participation_on_change_fires_only_on_change() {
        let fired = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let f = fired.clone();
        let keys = ScriptedKeys::new(vec![Ok(true), Ok(true), Ok(false), Ok(false)]);
        let info = ParticipationNodeInfo::new(
            keys,
            Box::new(move || {
                f.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }),
        );
        for round in 0..4 {
            info.refresh(round);
        }
        assert_eq!(fired.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// `is_participating` / `participation_known` read only the cache: with
    /// the registry forbidden (it panics when queried) they still answer, and
    /// the call counter stays put. The oracle holds no ledger, so the ledger
    /// lock cannot be taken either (the test holds it while calling).
    #[test]
    fn is_participating_never_queries_the_registry() {
        let ledger = test_ledger();
        let keys = ScriptedKeys::new(vec![Ok(true)]);
        let info = ParticipationNodeInfo::new(keys.clone(), noop_change());
        info.refresh(0);
        assert_eq!(keys.calls(), 1);
        keys.forbid.store(true, std::sync::atomic::Ordering::SeqCst);
        let held = ledger.lock().unwrap();
        for _ in 0..3 {
            assert!(info.is_participating());
            assert!(info.participation_known());
        }
        drop(held);
        assert_eq!(keys.calls(), 1);
    }

    /// Counts delivered `TX` messages.
    struct CountTx(Arc<std::sync::atomic::AtomicUsize>);

    #[async_trait::async_trait]
    impl algo_network::handler::MessageHandler for CountTx {
        async fn handle(
            &self,
            msg: algo_network::IncomingMessage,
        ) -> algo_network::OutgoingMessage {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            algo_network::OutgoingMessage {
                action: algo_network::forwarding_policy::ForwardingPolicy::Ignore,
                tag: msg.tag,
                payload: Vec::new(),
                topics: None,
            }
        }
    }

    /// Fires a `Notify` on every message: an arrival fence.
    struct NotifyOnMessage(Arc<tokio::sync::Notify>);

    #[async_trait::async_trait]
    impl algo_network::handler::MessageHandler for NotifyOnMessage {
        async fn handle(
            &self,
            msg: algo_network::IncomingMessage,
        ) -> algo_network::OutgoingMessage {
            self.0.notify_one();
            algo_network::OutgoingMessage {
                action: algo_network::forwarding_policy::ForwardingPolicy::Ignore,
                tag: msg.tag,
                payload: Vec::new(),
                topics: None,
            }
        }
    }

    async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if cond() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("timed out waiting for {what}");
    }

    async fn wait_notified(what: &str, notify: &tokio::sync::Notify) {
        tokio::time::timeout(Duration::from_secs(5), notify.notified())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
    }

    fn plain_ws() -> Arc<WebsocketNetwork> {
        Arc::new(WebsocketNetwork::new(
            WebsocketNetworkConfig::default(),
            Arc::new(Phonebook::new(0, Duration::from_secs(60))),
        ))
    }

    /// Issue #2716: go `NetIdentityDedupNames(PublicAddress, PeerID)`.
    #[test]
    fn hybrid_identity_names_are_public_address_and_peer_id() {
        assert_eq!(
            hybrid_identity_names("relay.example:4160", "12D3KooWPeer"),
            vec!["relay.example:4160".to_string(), "12D3KooWPeer".to_string()]
        );
        assert_eq!(
            hybrid_identity_names("", "12D3KooWPeer"),
            vec!["12D3KooWPeer".to_string()]
        );
    }

    /// Issue #2716: a Hybrid node's WS leg has its identity before it starts,
    /// as go's `NewHybridP2PNetwork` builds it before `Start`
    /// (`network/hybridNetwork.go:66-80`, `:209`). Its FIRST dial (made by
    /// the start itself; no `request_connect_outgoing`, no redial) carries
    /// the netidentity challenge, signed with the P2P key: the relay, which
    /// runs the exchange, verifies it and claims that key. In `run` the WS
    /// network started before the P2P transport and got its identity after
    /// both, so the first dials had none (#2711 fixed the WS-only twin).
    #[tokio::test]
    async fn hybrid_ws_leg_first_dial_carries_the_p2p_identity() {
        use crate::commands::p2p_transport::P2pTransportConfig;
        use dual_gossip_node::{HybridIdentityCoordinator, IdentityLeg, LegIdentityDedupHook};

        // The relay: WS with its own identity and dedup claim table.
        let relay = Arc::new(WebsocketNetwork::new(
            WebsocketNetworkConfig {
                genesis_id: "t-v1".into(),
                network_id: "t".into(),
                net_address: Some("127.0.0.1:0".into()),
                mesh_interval: Duration::from_secs(3600),
                ..Default::default()
            },
            Arc::new(Phonebook::new(0, Duration::from_secs(60))),
        ));
        let relay_key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let relay_claims = Arc::new(HybridIdentityCoordinator::new(relay_key.clone()));
        relay.set_identity(
            relay_key,
            Arc::new(LegIdentityDedupHook::new(
                relay_claims.clone(),
                IdentityLeg::Ws,
            )),
        );
        relay.start_arc().await.expect("relay start");
        let (relay_addr, listening) = relay.address();
        assert!(listening);

        // The Hybrid node: P2P transport up first, then its WS leg.
        let p2p = P2pTransport::start(P2pTransportConfig {
            network_id: "t".into(),
            listen_multiaddr: None,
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
            enable_gossip_service: true,
            disable_v22_protocol: false,
            dns_bootstrap: None,
            outgoing_message_filter: Some((3, 128)),
            broadcast_connections_limit: u32::MAX,
            max_message_read_duration: algo_network::read_progress::MAX_MESSAGE_READ_DURATION,
        })
        .await
        .expect("P2P transport starts");
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        phonebook.replace_peer_list(&[relay_addr], "t", RELAY_ROLE);
        let ws = Arc::new(WebsocketNetwork::new(
            WebsocketNetworkConfig {
                genesis_id: "t-v1".into(),
                network_id: "t".into(),
                gossip_fanout: 2,
                mesh_interval: Duration::from_secs(3600),
                ..Default::default()
            },
            phonebook,
        ));
        let coordinator = Arc::new(HybridIdentityCoordinator::new(p2p.identity_signing_key()));
        let _guard = start_hybrid_ws_leg(&ws, &p2p, coordinator, "", None)
            .await
            .expect("WS leg starts");

        let node_key = p2p.identity_signing_key().verifying_key();
        let deadline = Instant::now() + Duration::from_secs(10);
        while relay_claims.claimant(&node_key).is_none() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            relay_claims.claimant(&node_key).is_some(),
            "the relay never verified the Hybrid node's P2P key on its first WS dial \
             (relay peers: {})",
            relay.peer_count().await
        );
    }

    /// The production wiring registers the oracle on the WS transport and
    /// applies it at once (no `on_network_advance` anywhere in this test).
    /// End to end over two in-process nodes: the relay's `TX` broadcast
    /// reaches the participation node only after its messages-of-interest
    /// update says it wants `TX`, and stops once the keys lapse. Both
    /// negative checks wait on explicit arrival fences (go's own idiom,
    /// `wait_for_moi_propagation`): the high-priority MI update and bulk
    /// messages share one ordered path per peer, so a marker that arrives
    /// proves everything queued before it has been applied/delivered.
    #[tokio::test]
    async fn install_participation_node_info_ws_subscribes_tx_and_sends_mi() {
        use algo_network::handler::TaggedMessageHandler;
        use algo_network::ws_network::{WANT_TX_GOSSIP_NO, WANT_TX_GOSSIP_YES};
        use std::sync::atomic::{AtomicUsize, Ordering as O};

        let relay = Arc::new(WebsocketNetwork::new(
            WebsocketNetworkConfig {
                genesis_id: "t-v1".into(),
                network_id: "t".into(),
                net_address: Some("127.0.0.1:0".into()),
                relay_messages: true,
                mesh_interval: Duration::from_secs(3600),
                ..Default::default()
            },
            Arc::new(Phonebook::new(0, Duration::from_secs(60))),
        ));
        let relay_saw_marker = Arc::new(tokio::sync::Notify::new());
        relay
            .multiplexer()
            .register_handlers(vec![TaggedMessageHandler {
                tag: algo_network::Tag::AgreementVote,
                handler: Arc::new(NotifyOnMessage(relay_saw_marker.clone())),
            }]);
        relay.start_arc().await.expect("relay start");
        let (relay_addr, listening) = relay.address();
        assert!(listening);

        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        phonebook.replace_peer_list(&[relay_addr], "t", RELAY_ROLE);
        let node = Arc::new(WebsocketNetwork::new(
            WebsocketNetworkConfig {
                genesis_id: "t-v1".into(),
                network_id: "t".into(),
                gossip_fanout: 2,
                mesh_interval: Duration::from_secs(3600),
                ..Default::default()
            },
            phonebook,
        ));
        let got = Arc::new(AtomicUsize::new(0));
        let node_saw_marker = Arc::new(tokio::sync::Notify::new());
        node.multiplexer().register_handlers(vec![
            TaggedMessageHandler {
                tag: algo_network::Tag::Transaction,
                handler: Arc::new(CountTx(got.clone())),
            },
            TaggedMessageHandler {
                tag: algo_network::Tag::AgreementVote,
                handler: Arc::new(NotifyOnMessage(node_saw_marker.clone())),
            },
        ]);
        node.start_arc().await.expect("node start");
        node.request_connect_outgoing(false).await;
        let deadline = Instant::now() + Duration::from_secs(5);
        while relay.peer_count().await < 1 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(relay.peer_count().await >= 1, "node must connect to relay");

        let keys = ScriptedKeys::new(vec![Ok(true), Ok(false)]);
        let info = install_participation_node_info(keys, 0, &node, None);
        wait_until("want TX", || node.want_tx_gossip() == WANT_TX_GOSSIP_YES).await;

        // The MI update reached the relay: its TX broadcast is delivered.
        let deadline = Instant::now() + Duration::from_secs(5);
        while got.load(O::SeqCst) == 0 && Instant::now() < deadline {
            let _ = relay
                .broadcast(algo_network::Tag::Transaction, vec![1, 2, 3], false, None)
                .await;
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(got.load(O::SeqCst) > 0, "TX never delivered after MI");

        // Keys lapse: `refresh` alone (no on_network_advance) flips the
        // transport, because the changed answer re-runs the wantTXGossip decision.
        info.refresh(0);
        wait_until("want NO", || node.want_tx_gossip() == WANT_TX_GOSSIP_NO).await;
        // Fence 1: the relay has applied the node's NO update (the marker is
        // queued behind it).
        node.broadcast(algo_network::Tag::AgreementVote, vec![9; 5], false, None)
            .await
            .expect("marker from node");
        wait_notified("relay to see the node's marker", &relay_saw_marker).await;
        // Fence 2: everything the relay sent before the NO update has arrived.
        relay
            .broadcast(algo_network::Tag::AgreementVote, vec![8; 5], false, None)
            .await
            .expect("fence from relay");
        wait_notified("node to see the relay's first fence", &node_saw_marker).await;
        let settled = got.load(O::SeqCst);

        for i in 0..5u8 {
            let _ = relay
                .broadcast(
                    algo_network::Tag::Transaction,
                    vec![4, 5, 6, i],
                    false,
                    None,
                )
                .await;
        }
        relay
            .broadcast(algo_network::Tag::AgreementVote, vec![7; 5], false, None)
            .await
            .expect("second fence from relay");
        wait_notified("node to see the relay's second fence", &node_saw_marker).await;
        assert_eq!(got.load(O::SeqCst), settled, "TX still delivered after NO");

        node.stop().await;
        relay.stop().await;
    }

    /// Same wiring against a real registry store, without any
    /// `on_network_advance`: the install itself must apply the answer.
    #[tokio::test]
    async fn install_participation_node_info_with_real_store() {
        use algo_ledger::participation::Participation;
        use algo_network::ws_network::{WANT_TX_GOSSIP_NO, WANT_TX_GOSSIP_YES};

        async fn want(has_key: bool) -> u8 {
            let store = ParticipationStore::open_in_memory().expect("in-memory part store");
            if has_key {
                // Small dilution: the test does not need the production value.
                let part =
                    Participation::generate(Address([7u8; 32]), Round(0), Round(1000), 16, 0)
                        .expect("generate participation");
                store.insert(&part).expect("insert participation");
            }
            let net = plain_ws();
            net.start_arc().await.expect("start");
            let _info = install_participation_node_info(
                Arc::new(Mutex::new(store)) as Arc<dyn LiveKeySource>,
                0,
                &net,
                None,
            );
            wait_until("want decided", || {
                let w = net.want_tx_gossip();
                w == WANT_TX_GOSSIP_YES || w == WANT_TX_GOSSIP_NO
            })
            .await;
            let w = net.want_tx_gossip();
            net.stop().await;
            w
        }

        assert_eq!(want(true).await, WANT_TX_GOSSIP_YES);
        assert_eq!(want(false).await, WANT_TX_GOSSIP_NO);
    }

    /// A first read that fails once is retried by the install; one that keeps
    /// failing leaves the oracle undecided and the transport at UNK (it must
    /// not move to NO and drop TX gossip), until a read finally succeeds.
    #[tokio::test]
    async fn failing_first_registry_read_never_moves_the_transport_to_no() {
        use algo_network::ws_network::{WANT_TX_GOSSIP_UNK, WANT_TX_GOSSIP_YES};

        // Fails once, then answers: the install's retry decides it.
        let net = plain_ws();
        net.start_arc().await.expect("start");
        let keys = ScriptedKeys::new(vec![Err("busy".into()), Ok(true)]);
        let _info = install_participation_node_info(keys, 0, &net, None);
        wait_until("want YES after retry", || {
            net.want_tx_gossip() == WANT_TX_GOSSIP_YES
        })
        .await;
        net.stop().await;

        // Fails throughout the install's retries: undecided, transport stays UNK.
        let net = plain_ws();
        net.start_arc().await.expect("start");
        let keys = ScriptedKeys::new(vec![
            Err("busy".into()),
            Err("busy".into()),
            Err("busy".into()),
            Err("busy".into()),
            Ok(true),
        ]);
        let info = install_participation_node_info(keys, 0, &net, None);
        assert!(!info.participation_known());
        net.on_network_advance();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            net.want_tx_gossip(),
            WANT_TX_GOSSIP_UNK,
            "an undecided oracle must not drop TX interest"
        );
        // The first successful read decides it and re-runs the decision.
        info.refresh(0);
        wait_until("want YES once decided", || {
            net.want_tx_gossip() == WANT_TX_GOSSIP_YES
        })
        .await;
        net.stop().await;
    }

    /// W1: the refresher thread alone (no `on_network_advance`) applies a role
    /// change to the transport, because a changed answer re-runs the decision.
    #[tokio::test]
    async fn refresher_applies_a_key_going_live_without_on_network_advance() {
        use algo_network::ws_network::{WANT_TX_GOSSIP_NO, WANT_TX_GOSSIP_YES};

        let net = plain_ws();
        net.start_arc().await.expect("start");
        // Install sees "no live key"; the refresher's first read sees one.
        let keys = ScriptedKeys::new(vec![Ok(false), Ok(true)]);
        let info = install_participation_node_info(keys, 0, &net, None);
        wait_until("want NO", || net.want_tx_gossip() == WANT_TX_GOSSIP_NO).await;
        let _refresher = spawn_participation_refresher(
            info,
            Box::new(|| Some(0)),
            Arc::new(std::sync::Condvar::new()),
            Duration::from_secs(60),
        );
        wait_until("want YES from the refresher", || {
            net.want_tx_gossip() == WANT_TX_GOSSIP_YES
        })
        .await;
        net.stop().await;
    }

    /// W4: a round advance that lands between the refresher's read and its
    /// wait is seen at once: with a 60 s poll and no notify, two refreshes
    /// still happen quickly.
    #[test]
    fn refresher_does_not_lose_an_advance_between_read_and_wait() {
        let keys = ScriptedKeys::new(vec![Ok(true), Ok(true), Ok(true)]);
        let info = Arc::new(ParticipationNodeInfo::new(keys.clone(), noop_change()));
        // 1st call (the read) -> 5, 2nd (the wait predicate) -> 6, then steady.
        let mut calls = 0u64;
        let _refresher = spawn_participation_refresher(
            info,
            Box::new(move || {
                calls += 1;
                Some(if calls == 1 { 5 } else { 6 })
            }),
            Arc::new(std::sync::Condvar::new()),
            Duration::from_secs(60),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while keys.calls() < 2 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(keys.calls() >= 2, "advance between read and wait was lost");
    }

    /// W7: an unreadable ledger round (poisoned lock) does not kill the
    /// refresher: it keeps looping with the last good round.
    #[test]
    fn refresher_survives_an_unreadable_round() {
        let keys = ScriptedKeys::new(vec![Ok(true); 8]);
        let info = Arc::new(ParticipationNodeInfo::new(keys.clone(), noop_change()));
        let mut calls = 0u32;
        let _refresher = spawn_participation_refresher(
            info,
            Box::new(move || {
                calls += 1;
                if calls == 1 {
                    Some(3)
                } else {
                    None
                }
            }),
            Arc::new(std::sync::Condvar::new()),
            Duration::from_millis(30),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while keys.calls() < 3 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(keys.calls() >= 3, "refresher exited on an unreadable round");
    }

    /// W2: dropping the guard stops and joins the thread promptly, even with
    /// a long poll (every exit path of `run` drops it).
    #[test]
    fn dropping_the_refresher_guard_stops_the_thread() {
        let keys = ScriptedKeys::new(vec![Ok(true)]);
        let info = Arc::new(ParticipationNodeInfo::new(keys, noop_change()));
        let refresher = spawn_participation_refresher(
            info,
            Box::new(|| Some(1)),
            Arc::new(std::sync::Condvar::new()),
            Duration::from_secs(60),
        );
        let started = Instant::now();
        drop(refresher);
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "drop did not stop the refresher promptly"
        );
    }

    // ── Helpers: RestOptions / load_genesis_json ────────────────────
    //
    // These tests cover the CLI/TOML merge and genesis-file fallback
    // added in PLAN-74 TASK-79; they don't touch the agreement
    // protocol so no mock ledger / evaluator is needed.

    #[test]
    fn rest_options_disabled_when_no_listen_anywhere() {
        let opts = RestOptions::default();
        let resolved = opts.resolve(None).expect("resolve ok");
        assert!(resolved.is_none());
    }

    /// Issue #751, the headline fix: with no `--rest-listen`/`[rest].listen`
    /// but `config.json`'s real (go-matching) `EndpointAddress` default
    /// present, REST must resolve enabled on that ephemeral address —
    /// aligning with go-algorand's always-on-by-default REST server.
    #[test]
    fn rest_options_endpoint_address_enables_rest_by_default() {
        let opts = RestOptions {
            endpoint_address: "127.0.0.1:0".to_string(),
            ..RestOptions::default()
        };
        let resolved = opts
            .resolve(None)
            .expect("resolve ok")
            .expect("REST must be enabled by EndpointAddress alone");
        assert_eq!(resolved.listen.ip().to_string(), "127.0.0.1");
        assert_eq!(resolved.listen.port(), 0);
    }

    /// `--rest-listen` still wins over `config.json`'s `EndpointAddress`.
    #[test]
    fn rest_options_cli_listen_overrides_endpoint_address() {
        let opts = RestOptions {
            listen: Some("127.0.0.1:9999".to_string()),
            endpoint_address: "127.0.0.1:0".to_string(),
            ..RestOptions::default()
        };
        let resolved = opts.resolve(None).expect("resolve ok").expect("enabled");
        assert_eq!(resolved.listen.to_string(), "127.0.0.1:9999");
    }

    /// An explicit empty `EndpointAddress` is algod-rust's own "disable
    /// REST" affordance (go itself has no real off switch — its own
    /// empty-string fallback just binds port 80).
    #[test]
    fn rest_options_explicit_empty_endpoint_address_disables_rest() {
        let opts = RestOptions {
            endpoint_address: String::new(),
            ..RestOptions::default()
        };
        let resolved = opts.resolve(None).expect("resolve ok");
        assert!(resolved.is_none());
    }

    /// `RestReadTimeoutSeconds`/`RestWriteTimeoutSeconds`/
    /// `RestConnectionsSoftLimit`/`RestConnectionsHardLimit`/
    /// `EnablePrivateNetworkAccessHeader` all flow through to
    /// `ResolvedRest` unchanged.
    #[test]
    fn rest_options_new_751_fields_flow_through_resolve() {
        let opts = RestOptions {
            listen: Some("127.0.0.1:4001".into()),
            enable_private_network_access_header: true,
            rest_read_timeout_seconds: 5,
            rest_write_timeout_seconds: 10,
            rest_connections_soft_limit: 11,
            rest_connections_hard_limit: 22,
            ..RestOptions::default()
        };
        let resolved = opts.resolve(None).expect("resolve ok").expect("enabled");
        assert!(resolved.enable_private_network_access_header);
        assert_eq!(resolved.rest_read_timeout_seconds, 5);
        assert_eq!(resolved.rest_write_timeout_seconds, 10);
        assert_eq!(resolved.rest_connections_soft_limit, 11);
        assert_eq!(resolved.rest_connections_hard_limit, 22);
    }

    #[test]
    fn rest_options_cli_listen_overrides_toml_listen() {
        let opts = RestOptions {
            listen: Some("127.0.0.1:9999".to_string()),
            data_dir: None,
            genesis_path: None,
            file_rest: Some(RestConfig {
                listen: Some("127.0.0.1:1111".to_string()),
                ..RestConfig::default()
            }),
            disable_api_auth: false,
            ..RestOptions::default()
        };
        let resolved = opts
            .resolve(None)
            .expect("resolve ok")
            .expect("rest enabled");
        assert_eq!(resolved.listen.to_string(), "127.0.0.1:9999");
    }

    #[test]
    fn rest_options_falls_back_to_toml_listen() {
        let opts = RestOptions {
            file_rest: Some(RestConfig {
                listen: Some("0.0.0.0:8080".into()),
                ..RestConfig::default()
            }),
            ..RestOptions::default()
        };
        let resolved = opts.resolve(None).unwrap().expect("rest enabled");
        assert_eq!(resolved.listen.to_string(), "0.0.0.0:8080");
    }

    #[test]
    fn rest_options_invalid_listen_reports_error() {
        let opts = RestOptions {
            listen: Some("not-a-socket-addr".into()),
            ..RestOptions::default()
        };
        let err = opts.resolve(None).unwrap_err();
        assert!(
            err.to_string().contains("invalid --rest-listen"),
            "expected parse-error message, got {err}"
        );
    }

    #[test]
    fn rest_options_data_dir_defaults_to_ledger_parent() {
        let opts = RestOptions {
            listen: Some("127.0.0.1:4001".into()),
            data_dir: None,
            genesis_path: None,
            file_rest: None,
            disable_api_auth: false,
            ..RestOptions::default()
        };
        let ledger_parent = std::path::Path::new("/srv/algod");
        let resolved = opts.resolve(Some(ledger_parent)).unwrap().unwrap();
        assert_eq!(
            resolved.data_dir.as_deref(),
            Some(ledger_parent),
            "missing data_dir should default to the ledger's parent directory"
        );
    }

    #[test]
    fn rest_options_cli_data_dir_overrides_default() {
        let opts = RestOptions {
            listen: Some("127.0.0.1:4001".into()),
            data_dir: Some(PathBuf::from("/var/lib/algod")),
            genesis_path: None,
            file_rest: None,
            disable_api_auth: false,
            ..RestOptions::default()
        };
        let resolved = opts
            .resolve(Some(std::path::Path::new("/srv/algod")))
            .unwrap()
            .unwrap();
        assert_eq!(
            resolved.data_dir.as_deref(),
            Some(std::path::Path::new("/var/lib/algod"))
        );
    }

    #[test]
    fn rest_options_token_overrides_come_only_from_toml() {
        let opts = RestOptions {
            listen: Some("127.0.0.1:4001".into()),
            file_rest: Some(RestConfig {
                api_token: Some("from-toml-api".into()),
                admin_token: Some("from-toml-admin".into()),
                ..RestConfig::default()
            }),
            ..RestOptions::default()
        };
        let resolved = opts.resolve(None).unwrap().unwrap();
        assert_eq!(resolved.api_token.as_deref(), Some("from-toml-api"));
        assert_eq!(resolved.admin_token.as_deref(), Some("from-toml-admin"));
    }

    #[test]
    fn rest_options_async_backlog_plumbed_from_toml() {
        let opts = RestOptions {
            listen: Some("127.0.0.1:4001".into()),
            file_rest: Some(RestConfig {
                async_backlog_size: Some(42),
                ..RestConfig::default()
            }),
            ..RestOptions::default()
        };
        let resolved = opts.resolve(None).unwrap().unwrap();
        assert_eq!(resolved.async_backlog_size, Some(42));
    }

    /// Issue #748: `config.json`'s `DisableAPIAuth` must reach
    /// `ResolvedRest` (and from there `ApiServerConfig`/`TokenConfig`) —
    /// there is no CLI flag for it (matching go, which has none either),
    /// so `RestOptions::disable_api_auth` is the only path in.
    #[test]
    fn rest_options_disable_api_auth_plumbed_through_resolve() {
        let opts = RestOptions {
            listen: Some("127.0.0.1:4001".into()),
            disable_api_auth: true,
            ..RestOptions::default()
        };
        let resolved = opts.resolve(None).unwrap().unwrap();
        assert!(resolved.disable_api_auth);
    }

    // --- NetworkOptions::resolve (issue #768: now shared with `relay`) ----

    #[test]
    fn network_options_resolve_falls_back_to_config_json_when_no_cli_override() {
        let local = algo_config::Local {
            max_connections_per_ip: 4,
            incoming_connections_limit: 100,
            connections_rate_limiting_count: 20,
            broadcast_connections_limit: -1,
            tls_cert_file: "/etc/cert.pem".to_string(),
            tls_key_file: "/etc/key.pem".to_string(),
            ..algo_config::Local::default()
        };

        let opts = NetworkOptions::default();
        let resolved = opts.resolve(&local);

        assert_eq!(resolved.max_connections_per_ip, 4);
        assert_eq!(resolved.incoming_connections_limit, 100);
        assert_eq!(resolved.connections_rate_limiting_count, 20);
        assert_eq!(
            resolved.broadcast_connections_limit,
            algo_network::UNBOUNDED_BROADCAST_CONNECTIONS_LIMIT,
            "-1 (unbounded) must translate to the sentinel, not wrap to a huge u32"
        );
        assert_eq!(resolved.tls_cert_file.as_deref(), Some("/etc/cert.pem"));
        assert_eq!(resolved.tls_key_file.as_deref(), Some("/etc/key.pem"));
    }

    #[test]
    fn network_options_resolve_cli_override_wins_over_config_json() {
        let local = algo_config::Local {
            max_connections_per_ip: 4,
            tls_cert_file: "/etc/cert.pem".to_string(),
            ..algo_config::Local::default()
        };

        let opts = NetworkOptions {
            max_connections_per_ip: Some(99),
            tls_cert_file: Some("/opt/mycert.pem".to_string()),
            ..NetworkOptions::default()
        };
        let resolved = opts.resolve(&local);

        assert_eq!(resolved.max_connections_per_ip, 99);
        assert_eq!(resolved.tls_cert_file.as_deref(), Some("/opt/mycert.pem"));
    }

    #[test]
    fn network_options_resolve_empty_tls_paths_are_none() {
        // Go's own "" == unset convention: an untouched `config.json`
        // (empty TLSCertFile/TLSKeyFile) must resolve to `None`, not
        // `Some("")`.
        let local = algo_config::Local::default();
        let resolved = NetworkOptions::default().resolve(&local);
        assert_eq!(resolved.tls_cert_file, None);
        assert_eq!(resolved.tls_key_file, None);
    }

    #[test]
    fn rest_options_disable_api_auth_defaults_to_false() {
        let opts = RestOptions {
            listen: Some("127.0.0.1:4001".into()),
            ..RestOptions::default()
        };
        let resolved = opts.resolve(None).unwrap().unwrap();
        assert!(!resolved.disable_api_auth);
    }

    #[test]
    fn load_genesis_json_returns_none_when_paths_absent() {
        let got = load_genesis_json(None, None).expect("ok with no paths");
        assert!(got.is_none());
    }

    #[test]
    fn load_genesis_json_prefers_explicit_path_then_data_dir() {
        let tmp = std::env::temp_dir().join(format!(
            "algod-rust-test-genesis-{}.json",
            std::process::id()
        ));
        std::fs::write(&tmp, r#"{"network":"unit-test"}"#).unwrap();
        let got = load_genesis_json(Some(&tmp), None)
            .expect("ok")
            .expect("file present");
        assert_eq!(got, r#"{"network":"unit-test"}"#);
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn load_genesis_json_missing_explicit_falls_back_to_data_dir() {
        // When `--genesis-path` points at a missing file but
        // `<data_dir>/genesis.json` exists, the real file wins — we
        // must not silently synthesize a stub when a real file is
        // available under the data directory.
        let tmp_dir = std::env::temp_dir().join(format!(
            "algod-rust-test-dd-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let data_dir_genesis = tmp_dir.join("genesis.json");
        std::fs::write(&data_dir_genesis, r#"{"network":"fallback"}"#).unwrap();

        let got = load_genesis_json(
            Some(std::path::Path::new("/no/such/genesis.json")),
            Some(&tmp_dir),
        )
        .expect("ok — fallback succeeds")
        .expect("data_dir/genesis.json should serve the response");
        assert_eq!(got, r#"{"network":"fallback"}"#);

        let _ = std::fs::remove_file(&data_dir_genesis);
        let _ = std::fs::remove_dir(&tmp_dir);
    }

    #[test]
    fn load_genesis_json_all_candidates_absent_returns_none() {
        // When both the explicit path and the data_dir default are
        // missing, the function returns `Ok(None)` so startup can
        // synthesize a stub. This is the "no real genesis file
        // anywhere on disk" path, distinct from the fallback test
        // above.
        let tmp_dir = std::env::temp_dir().join(format!(
            "algod-rust-test-absent-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        // Intentionally do NOT create `genesis.json` in `tmp_dir`.

        let got = load_genesis_json(
            Some(std::path::Path::new("/no/such/genesis.json")),
            Some(&tmp_dir),
        )
        .expect("ok when both absent");
        assert!(got.is_none());

        let _ = std::fs::remove_dir(&tmp_dir);
    }

    #[test]
    fn load_genesis_json_deduplicates_when_explicit_equals_data_dir_derived() {
        // If `--genesis-path` resolves to the same file as
        // `<data_dir>/genesis.json`, the function must not attempt
        // two reads. The test exercises the dedup branch by pointing
        // both candidates at the same path.
        let tmp_dir = std::env::temp_dir().join(format!(
            "algod-rust-test-dedup-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let shared = tmp_dir.join("genesis.json");
        std::fs::write(&shared, r#"{"network":"shared"}"#).unwrap();

        let got = load_genesis_json(Some(&shared), Some(&tmp_dir))
            .expect("ok")
            .expect("shared file serves");
        assert_eq!(got, r#"{"network":"shared"}"#);

        let _ = std::fs::remove_file(&shared);
        let _ = std::fs::remove_dir(&tmp_dir);
    }

    #[test]
    fn synthesize_genesis_json_produces_minimal_valid_body() {
        let json = synthesize_genesis_json("mainnet-v1.0", "mainnet", "https://example.com/v41");
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["network"], "mainnet");
        assert_eq!(parsed["id"], "v1.0");
        assert_eq!(parsed["proto"], "https://example.com/v41");
        assert!(parsed["alloc"].is_array());
    }

    #[test]
    fn synthesize_genesis_json_passes_through_when_prefix_missing() {
        let json = synthesize_genesis_json("foo-bar-baz", "mainnet", "proto");
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["id"], "foo-bar-baz");
    }

    // ── Partkey auto-discovery (issue #468) ─────────────────────────
    //
    // The accept/reject table below is Go's, not ours: every case is
    // what `config.IsPartKeyFilename` returns at v4.6.0-stable. A name
    // Go skips must be skipped here, or a mixed cluster disagrees about
    // what counts as key material.

    #[test]
    fn is_partkey_filename_accepts_goal_network_create_names() {
        // Exactly what `goal network create` writes.
        assert!(is_partkey_filename("Wallet1.0.1500.partkey"));
        assert!(is_partkey_filename("Wallet4.0.30000.partkey"));
        // Account names may themselves contain dots — Go takes the
        // numeric fields from the *end* of the name.
        assert!(is_partkey_filename("my.wallet.name.1.100.partkey"));
        // first == last is a legal single-round window.
        assert!(is_partkey_filename("W.7.7.partkey"));
    }

    #[test]
    fn is_partkey_filename_rejects_non_partkey_names() {
        assert!(!is_partkey_filename("Wallet1.rootkey"));
        assert!(!is_partkey_filename("genesis.json"));
        assert!(!is_partkey_filename("partkey"));
        // Too few components: Go requires >= 4.
        assert!(!is_partkey_filename("0.1500.partkey"));
        // The SQLite sidecars a running node leaves behind. Importing a
        // `-wal` as if it were a database would be a hard error at open
        // time, so this exclusion is load-bearing.
        assert!(!is_partkey_filename("Wallet1.0.1500.partkey-wal"));
        assert!(!is_partkey_filename("Wallet1.0.1500.partkey-shm"));
        // Go renames unsupported-schema keys to `*.old` and must not
        // pick them back up on the next boot.
        assert!(!is_partkey_filename("Wallet1.0.1500.partkey.old"));
    }

    #[test]
    fn is_partkey_filename_rejects_non_roundtripping_numbers() {
        // `%d` never emits leading zeros, so Go's round-trip check
        // rejects these even though they parse fine.
        assert!(!is_partkey_filename("W.01.1500.partkey"));
        assert!(!is_partkey_filename("W.0.01500.partkey"));
        assert!(!is_partkey_filename("W.+0.1500.partkey"));
        assert!(!is_partkey_filename("W.-1.1500.partkey"));
        assert!(!is_partkey_filename("W.a.b.partkey"));
        // first > last is incoherent and rejected by
        // `extractPartValidInterval`.
        assert!(!is_partkey_filename("W.1500.0.partkey"));
    }

    #[test]
    fn discover_partkey_files_finds_only_partkeys_sorted() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            "Wallet2.0.1500.partkey",
            "Wallet1.0.1500.partkey",
            "Wallet1.rootkey",
            "genesis.json",
            "Wallet1.0.1500.partkey-wal",
        ] {
            std::fs::write(dir.path().join(name), b"x").unwrap();
        }
        // A directory whose *name* looks like a partkey must not be
        // returned — Go opens files, not directories.
        std::fs::create_dir(dir.path().join("Wallet9.0.1.partkey")).unwrap();

        let found = discover_partkey_files(dir.path()).expect("discover");
        let names: Vec<String> = found
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            vec!["Wallet1.0.1500.partkey", "Wallet2.0.1500.partkey"],
            "discovery must return only partkey files, in a deterministic order"
        );
    }

    #[test]
    fn discover_partkey_files_on_empty_dir_returns_nothing() {
        let dir = tempfile::tempdir().unwrap();
        assert!(discover_partkey_files(dir.path())
            .expect("discover")
            .is_empty());
    }

    #[test]
    fn discover_partkey_files_errors_on_unreadable_dir() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does-not-exist");
        let err = discover_partkey_files(&missing).expect_err("missing dir must error");
        assert!(
            err.to_string()
                .contains("could not read participation key directory"),
            "error should name the unreadable directory, got: {err}"
        );
    }

    /// The Go-parity path: `--data-dir <node>` alone must find the key
    /// `goal network create` wrote to `<node>/<genesis-id>/`, with no
    /// `--import-partkey` and no `--partkey-dir`.
    #[test]
    fn resolve_partkey_imports_scans_the_genesis_dir_like_go() {
        let dir = tempfile::tempdir().unwrap();
        let genesis_dir = dir.path().join("phase6net-v1");
        std::fs::create_dir(&genesis_dir).unwrap();
        std::fs::write(genesis_dir.join("Wallet1.0.1500.partkey"), b"x").unwrap();
        std::fs::write(genesis_dir.join("Wallet1.rootkey"), b"x").unwrap();

        let got =
            resolve_partkey_imports(&[], &[], Some(dir.path()), "phase6net-v1").expect("resolve");
        assert_eq!(got, vec![genesis_dir.join("Wallet1.0.1500.partkey")]);
    }

    /// A data dir with no genesis subdirectory (a plain Rust-only node)
    /// must not error — the scan is opportunistic.
    #[test]
    fn resolve_partkey_imports_tolerates_missing_genesis_dir() {
        let dir = tempfile::tempdir().unwrap();
        let got =
            resolve_partkey_imports(&[], &[], Some(dir.path()), "phase6net-v1").expect("resolve");
        assert!(got.is_empty());
    }

    /// Explicit paths come first and survive; a path that is both named
    /// explicitly and found by a scan appears once.
    #[test]
    fn resolve_partkey_imports_dedupes_explicit_and_discovered() {
        let dir = tempfile::tempdir().unwrap();
        let genesis_dir = dir.path().join("phase6net-v1");
        std::fs::create_dir(&genesis_dir).unwrap();
        let shared = genesis_dir.join("Wallet1.0.1500.partkey");
        std::fs::write(&shared, b"x").unwrap();

        let scan_dir = dir.path().join("extra");
        std::fs::create_dir(&scan_dir).unwrap();
        let extra = scan_dir.join("Wallet2.0.1500.partkey");
        std::fs::write(&extra, b"x").unwrap();

        let got = resolve_partkey_imports(
            std::slice::from_ref(&shared),
            std::slice::from_ref(&scan_dir),
            Some(dir.path()),
            "phase6net-v1",
        )
        .expect("resolve");
        assert_eq!(
            got,
            vec![shared, extra],
            "explicit paths lead, discovered paths follow, no duplicates"
        );
    }

    /// Without a data dir there is no genesis directory to guess at, so
    /// only what the operator named is imported.
    #[test]
    fn resolve_partkey_imports_without_data_dir_uses_explicit_only() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("Wallet1.0.1500.partkey");
        std::fs::write(&p, b"x").unwrap();
        let got = resolve_partkey_imports(std::slice::from_ref(&p), &[], None, "phase6net-v1")
            .expect("resolve");
        assert_eq!(got, vec![p]);
    }

    /// An explicitly requested `--partkey-dir` that doesn't exist is a
    /// configuration error and must fail loudly, unlike the
    /// opportunistic genesis-dir scan.
    #[test]
    fn resolve_partkey_imports_propagates_partkey_dir_errors() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope");
        let err = resolve_partkey_imports(&[], &[missing], None, "phase6net-v1")
            .expect_err("missing --partkey-dir must error");
        assert!(err
            .to_string()
            .contains("could not read participation key directory"));
    }

    /// End-to-end for issue #468 criterion 3, using the real
    /// `goal network create` artifact committed under
    /// `crates/core/algo-ledger/tests/fixtures/partkey/goal-network-create/`
    /// (capture procedure documented in
    /// `crates/core/algo-ledger/tests/goal_network_create_test.rs`).
    ///
    /// Lay the fixture out the way `goal` does — `<data-dir>/<genesis-id>/`
    /// — and drive the whole startup path: discover, restore, insert into
    /// the registry `--partkey-path` reads. No conversion step, no flags
    /// beyond `--data-dir`.
    #[test]
    fn goal_network_create_key_is_discovered_and_registered() {
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../crates/core/algo-ledger/tests/fixtures/partkey/goal-network-create")
            .join("Wallet1.0.1500.partkey");
        assert!(
            fixture.exists(),
            "goal-network-create fixture missing at {}",
            fixture.display()
        );

        let dir = tempfile::tempdir().unwrap();
        let genesis_dir = dir.path().join("phase6net-v1");
        std::fs::create_dir(&genesis_dir).unwrap();
        let staged = genesis_dir.join("Wallet1.0.1500.partkey");
        std::fs::copy(&fixture, &staged).unwrap();
        // Sidecars and the root key sit next to it in a real netroot.
        std::fs::write(genesis_dir.join("Wallet1.rootkey"), b"not a partkey").unwrap();

        let to_import = resolve_partkey_imports(&[], &[], Some(dir.path()), "phase6net-v1")
            .expect("resolve imports");
        assert_eq!(to_import, vec![staged]);

        let store = ParticipationStore::open_in_memory().expect("registry");
        let inserted = import_go_partkeys(&store, &to_import).expect("import");
        assert_eq!(inserted, 1);

        let records = store.get_all().expect("get_all");
        assert_eq!(records.len(), 1);
        let rec = &records[0];
        assert_eq!(
            rec.account.to_string(),
            "TO2V5UP4UGHPVJPY4BBIAVNDF2SYGHCSL6DH5VNLSVCUBZ42BJFJZFKXCE",
            "registered account must be the Wallet1 address from goal's genesis.json"
        );
        assert_eq!(rec.first_valid.0, 0);
        assert_eq!(rec.last_valid.0, 1500);
        assert_eq!(rec.key_dilution, 10_000);
        assert!(
            rec.vote_id.is_some() && rec.vrf_public_key.is_some(),
            "a key missing vote_id or the VRF key is filtered out of consensus"
        );

        // Restarting against the same registry volume must converge, not
        // crash on the UNIQUE(participationID) constraint.
        let again = import_go_partkeys(&store, &to_import).expect("re-import is a no-op");
        assert_eq!(again, 0);
        assert_eq!(store.get_all().expect("get_all").len(), 1);
    }

    /// Negative path: a truncated/garbage file whose *name* passes the
    /// discovery filter must fail the import with a message naming the
    /// file, not silently register nothing.
    #[test]
    fn import_go_partkeys_rejects_a_corrupt_file() {
        let dir = tempfile::tempdir().unwrap();
        let bogus = dir.path().join("Wallet1.0.1500.partkey");
        std::fs::write(&bogus, b"this is not a sqlite database").unwrap();

        let store = ParticipationStore::open_in_memory().expect("registry");
        let err = import_go_partkeys(&store, std::slice::from_ref(&bogus))
            .expect_err("corrupt file must fail");
        assert!(
            err.to_string().contains("Wallet1.0.1500.partkey"),
            "error should name the offending file, got: {err}"
        );
        assert!(store.get_all().expect("get_all").is_empty());
    }

    /// Issue #2698 item 7: a key installed through the REST handle is seen by
    /// the registry handle the agreement reads.
    #[test]
    fn rest_participation_store_shares_the_agreement_registry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("partkeys.sqlite");
        let agreement = ParticipationStore::open(&path).expect("agreement handle");
        let rest = rest_participation_store(&path).expect("rest handle");
        let mut db = algo_ledger::erasable_db::ErasableDb::open(dir.path().join("k.sqlite"))
            .expect("partkey db");
        algo_ledger::participation::fill_db_with_participation_keys(
            &mut db,
            Address([0x2a; 32]),
            Round(1),
            Round(100),
            10,
        )
        .expect("fill");
        let part = restore_participation(&db).expect("restore");
        rest.lock().unwrap().insert(&part).expect("install");
        let seen = agreement.get_for_voting_round(Round(50)).expect("query");
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].account, Address([0x2a; 32]));
    }

    /// Issue #2704: go's `NewIdentityChallengeScheme` only with a
    /// PublicAddress.
    #[test]
    fn ws_only_identity_follows_public_address() {
        assert!(ws_only_identity("").is_none());
        let (a, names) = ws_only_identity("relay.example:4160").expect("identity");
        assert_eq!(names, vec!["relay.example:4160".to_string()]);
        let (b, _) = ws_only_identity("relay.example:4160").expect("identity");
        assert_ne!(
            a.verifying_key(),
            b.verifying_key(),
            "a fresh random key each time, as go's NewIdentityChallengeScheme"
        );
    }

    /// go's `loadParticipationKeys` passes over a file with an unsupported
    /// schema (an empty one has none), loads the others, and takes a key
    /// whatever its parent is (issue #2906).
    #[test]
    fn import_go_partkeys_skips_an_unsupported_schema() {
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str, parent: u8, sql: &str| {
            let path = dir.path().join(name);
            let mut db = algo_ledger::erasable_db::ErasableDb::open(&path).unwrap();
            algo_ledger::participation::fill_db_with_participation_keys(
                &mut db,
                Address([parent; 32]),
                Round(1),
                Round(100),
                10,
            )
            .unwrap();
            db.conn().execute_batch(sql).unwrap();
            db.close().unwrap();
            path
        };
        let empty = dir.path().join("a.1.100.partkey");
        std::fs::write(&empty, b"").unwrap();
        let paths = [
            empty,
            file("b.1.100.partkey", 1, "UPDATE schema SET version = 4"),
            file("c.1.100.partkey", 2, "DROP TABLE schema"),
            file("d.1.100.partkey", 0, ""),
            file("e.1.100.partkey", 3, ""),
        ];

        let store = ParticipationStore::open_in_memory().expect("registry");
        assert_eq!(import_go_partkeys(&store, &paths).expect("import"), 2);
        let mut parents: Vec<_> = store
            .get_all()
            .unwrap()
            .iter()
            .map(|r| r.account.0[0])
            .collect();
        parents.sort_unstable();
        assert_eq!(parents, [0, 3]);
    }

    // ── Helper: V41 consensus params ────────────────────────────────
    fn v41_params() -> ConsensusParams {
        consensus_params_for_version(CONSENSUS_V41).unwrap()
    }

    // ── Helper: build an evaluator with pre-seeded account balances ─
    fn make_evaluator(
        ledger: &Arc<Mutex<SqliteLedger>>,
        params: &ConsensusParams,
        round: u64,
        accounts: &[(Address, u64)],
    ) -> SimpleBlockEvaluator {
        make_evaluator_with_accounts(ledger, params, round, accounts, &[])
    }

    /// Build an evaluator with full AccountData entries (for min-balance tests).
    fn make_evaluator_with_accounts(
        ledger: &Arc<Mutex<SqliteLedger>>,
        params: &ConsensusParams,
        round: u64,
        simple_accounts: &[(Address, u64)],
        full_accounts: &[(Address, AccountData)],
    ) -> SimpleBlockEvaluator {
        let mut snapshot = LedgerSnapshot {
            accounts: HashMap::new(),
            snapshot_round: Round(0),
            read_snapshot: None,
        };
        // Pre-populate the snapshot cache so tests don't need the ledger
        // to actually contain accounts.
        for (addr, balance) in simple_accounts {
            snapshot.accounts.insert(
                *addr,
                Some(algo_types::AccountData {
                    micro_algos: *balance,
                    ..Default::default()
                }),
            );
        }
        for (addr, acct) in full_accounts {
            snapshot.accounts.insert(*addr, Some(acct.clone()));
        }
        SimpleBlockEvaluator {
            hdr: BlockHeader {
                round: Round(round),
                genesis_id: "test-v1".to_string(),
                genesis_hash: [0xAA; 32],
                current_protocol: CONSENSUS_V41.to_string(),
                ..Default::default()
            },
            consensus_params: params.clone(),
            included_txns: Vec::new(),
            txn_bytes: 0,
            max_txn_bytes: params.max_txn_bytes_per_block as usize,
            ledger: ledger.clone(),
            snapshot,
            overlay: CowOverlay::new(),
            fees_collected: 0,
            verified_txn_cache: None,
            exec: None,
            traced: None,
        }
    }

    // ── Helper: ed25519 keypair → (Address, SigningKey) ─────────────
    fn test_keypair(seed: u8) -> (Address, SigningKey) {
        let secret = [seed; 32];
        let signing_key = SigningKey::from_bytes(&secret);
        let pk = signing_key.verifying_key().to_bytes();
        (Address(pk), signing_key)
    }

    // ── Helper: sign a transaction with ed25519 ─────────────────────
    fn sign_txn(txn: &Transaction, key: &SigningKey) -> [u8; 64] {
        let canonical = algo_codec::canonical_encode_transaction(txn);
        let mut msg = Vec::with_capacity(2 + canonical.len());
        msg.extend_from_slice(b"TX");
        msg.extend_from_slice(&canonical);
        let sig = key.sign(&msg);
        sig.to_bytes()
    }

    // ── Helper: build a signed payment txn for a given round ────────
    fn make_signed_pay(
        sender_key: &SigningKey,
        sender: &Address,
        receiver: &Address,
        amount: u64,
        fee: u64,
        round: u64,
    ) -> SignedTransaction {
        let txn = Transaction {
            txn_type: TxnType::Pay,
            sender: *sender,
            receiver: *receiver,
            amount,
            fee,
            first_valid: Round(round),
            last_valid: Round(round + 1000),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            ..Default::default()
        };
        let sig = sign_txn(&txn, sender_key);
        SignedTransaction {
            txn,
            sig,
            ..Default::default()
        }
    }

    // ── PoolLedgerAdapter duplicate detection ───────────────────────

    /// Serialize a TxTailRound holding the given txids for `round`.
    fn adapter_tail_bytes(round: u64, txids: &[[u8; 32]]) -> Vec<u8> {
        let tail = algo_types::TxTailRound {
            txn_ids: txids
                .iter()
                .map(|id| serde_bytes::ByteBuf::from(id.to_vec()))
                .collect(),
            last_valid: txids.iter().map(|_| round + 1000).collect(),
            leases: Vec::new(),
            hdr: BlockHeader {
                round: Round(round),
                ..BlockHeader::default()
            },
        };
        algo_codec::canonical_encode_txtail_round(&tail)
    }

    /// Pins the behavior of `contains_confirmed_txid` across the in-memory
    /// txtail cache: hits within the 1000-round window, misses outside it,
    /// and visibility of rounds committed *after* earlier queries (the
    /// incremental-sync path). Written against the pre-cache SQLite-scan
    /// semantics; the cached implementation must answer identically.
    #[test]
    fn adapter_contains_confirmed_txid_tracks_committed_rounds() {
        use algo_ledger::store_trait::LedgerStore;
        use algo_pool::traits::PoolLedger;

        let ledger = test_ledger();
        let confirmed_r1 = [0x11u8; 32];
        let confirmed_r2 = [0x22u8; 32];
        let never_confirmed = [0x33u8; 32];

        {
            let mut l = ledger.lock().unwrap();
            l.put_txtail(1, &adapter_tail_bytes(1, &[confirmed_r1]))
                .unwrap();
            l.set_current_round(Round(1));
        }

        let adapter = PoolLedgerAdapter::new(ledger.clone());
        assert!(adapter.contains_confirmed_txid(Digest(confirmed_r1)));
        assert!(!adapter.contains_confirmed_txid(Digest(never_confirmed)));
        // Not yet committed — must not be reported as confirmed.
        assert!(!adapter.contains_confirmed_txid(Digest(confirmed_r2)));

        // Commit round 2 through the same shared ledger handle (as the
        // participation loop does) — the adapter must pick it up.
        {
            let mut l = ledger.lock().unwrap();
            l.put_txtail(2, &adapter_tail_bytes(2, &[confirmed_r2]))
                .unwrap();
            l.set_current_round(Round(2));
        }
        assert!(adapter.contains_confirmed_txid(Digest(confirmed_r2)));
        assert!(adapter.contains_confirmed_txid(Digest(confirmed_r1)));

        // Advance beyond the 1000-round lookback window: round 1's txid
        // ages out (its own last_valid would have expired — go's
        // MaxTxnLife bound, ledger/txtail.go).
        {
            let mut l = ledger.lock().unwrap();
            l.set_current_round(Round(1002));
        }
        assert!(
            !adapter.contains_confirmed_txid(Digest(confirmed_r1)),
            "txid confirmed at round 1 must age out at round 1002"
        );
        assert!(
            adapter.contains_confirmed_txid(Digest(confirmed_r2)),
            "round 2 is still inside the window at round 1002"
        );
    }

    // ====================================================================
    // 1. CowOverlay unit tests
    // ====================================================================

    #[test]
    fn cow_overlay_txid_dedup() {
        let mut overlay = CowOverlay::new();
        let txid = [0x42; 32];
        assert!(overlay.check_txid(&txid).is_ok());
        overlay.record_txid(txid);
        let err = overlay.check_txid(&txid).unwrap_err();
        assert!(err.to_string().contains("transaction already in ledger"));
    }

    /// The pool's `CowOverlay` copy of `checkDup` and the ledger-side
    /// [`algo_ledger::check_dup::BlockDups`] must tag the same duplicate
    /// alike: which of the two answers (the copy before the apply, the ledger
    /// side in it) must not change the error text or the pool error tag
    /// (issue #2131).
    #[test]
    fn cow_overlay_and_ledger_side_dups_agree_on_text_and_tag() {
        use algo_error::AlgoError;
        let consensus =
            algo_types::consensus::consensus_params_for_version(algo_types::CONSENSUS_V41)
                .expect("v41");
        let sender = Address([1; 32]);
        let lease = [0xBB; 32];
        let gh = [0x6E; 32];
        let rule = algo_types::genesis_restore::GenesisRestoreRule::unstripped("", &gh);
        let state = algo_ledger::state::LedgerState::new();
        // Two transactions of one sender sharing a lease (different notes).
        let stx = |note: u8| {
            let mut s = algo_types::SignedTransaction::default();
            s.txn.sender = sender;
            s.txn.lease = lease;
            s.txn.first_valid = algo_types::Round(1);
            s.txn.last_valid = algo_types::Round(500);
            s.txn.genesis_hash = gh;
            s.txn.note = serde_bytes::ByteBuf::from(vec![note]);
            s
        };
        let (first, second) = (stx(1), stx(2));
        let id = |s: &algo_types::SignedTransaction| algo_codec::compute_txn_id(&s.txn);
        let (id1, id2) = (id(&first), id(&second));
        let class_of = |e: &AlgoError| match e {
            AlgoError::Rejected { class, message, .. } => (message.clone(), *class),
            other => panic!("unclassified {other:?}"),
        };

        let mut pool_copy = CowOverlay::new();
        pool_copy.record_txid(id1.0);
        pool_copy.record_lease(&sender, &lease, 500);

        // The ledger side through its public checker: `first` is admitted,
        // then the same transaction again (a txid duplicate), then `second`
        // (a lease conflict under another txid).
        let mut ledger_side = algo_ledger::check_dup::BlockCheckDup::new(100, vec![id1, id1, id2]);
        let check = |c: &mut algo_ledger::check_dup::BlockCheckDup,
                     s: &algo_types::SignedTransaction,
                     i: usize| c.check(&state, &consensus, &rule, s, i);
        check(&mut ledger_side, &first, 0).expect("the first is admitted");
        let ledger_txid_err = check(&mut ledger_side, &first, 1).unwrap_err();
        let ledger_lease_err = check(&mut ledger_side, &second, 2).unwrap_err();

        let pool_txid_err = pool_copy.check_txid(&id1.0).unwrap_err();
        assert_eq!(class_of(&pool_txid_err), class_of(&ledger_txid_err));
        let pool_lease_err = pool_copy
            .check_lease_in_overlay(&sender, &lease, 100, &id2.0)
            .unwrap_err();
        assert_eq!(class_of(&pool_lease_err), class_of(&ledger_lease_err));
    }

    #[test]
    fn cow_overlay_lease_dedup() {
        let mut overlay = CowOverlay::new();
        let sender = Address([1; 32]);
        let lease = [0xBB; 32];
        let round = 100;
        assert!(overlay
            .check_lease_in_overlay(&sender, &lease, round, &[0x42; 32])
            .is_ok());
        overlay.record_lease(&sender, &lease, round + 500);
        let err = overlay
            .check_lease_in_overlay(&sender, &lease, round, &[0x42; 32])
            .unwrap_err();
        assert!(err.to_string().contains("overlapping lease"));
    }

    #[test]
    fn cow_overlay_zero_lease_always_allowed() {
        let mut overlay = CowOverlay::new();
        let sender = Address([1; 32]);
        let zero_lease = [0u8; 32];
        overlay.record_lease(&sender, &zero_lease, 999);
        assert!(overlay
            .check_lease_in_overlay(&sender, &zero_lease, 100, &[0x42; 32])
            .is_ok());
    }

    #[test]
    fn cow_overlay_balance_tracking() {
        let mut overlay = CowOverlay::new();
        let addr = Address([5; 32]);
        assert!(overlay.get_balance(&addr).is_none());
        overlay.set_balance(&addr, 1_000_000);
        assert_eq!(overlay.get_balance(&addr), Some(1_000_000));
    }

    #[test]
    fn cow_checkpoint_and_rollback() {
        let mut overlay = CowOverlay::new();
        let addr = Address([7; 32]);
        overlay.set_balance(&addr, 500_000);
        let txid1 = [0x01; 32];
        overlay.record_txid(txid1);

        // Checkpoint (incremental — records nothing initially)
        let mut cp = overlay.checkpoint();

        // Mutate using tracked variants so changes are recorded in the
        // checkpoint for rollback.
        overlay.set_balance_tracked(&addr, 100, &mut cp);
        let txid2 = [0x02; 32];
        overlay.record_txid_tracked(txid2, &mut cp);
        assert_eq!(overlay.get_balance(&addr), Some(100));
        assert!(overlay.check_txid(&txid2).is_err());

        // Rollback — only the tracked mutations are undone.
        overlay.restore(cp);
        assert_eq!(overlay.get_balance(&addr), Some(500_000));
        // txid2 should no longer be seen
        assert!(overlay.check_txid(&txid2).is_ok());
        // txid1 should still be seen
        assert!(overlay.check_txid(&txid1).is_err());
    }

    // ====================================================================
    // 2. stpf rejection / heartbeat acceptance tests (issue #820, revised
    //    for issue #814: the pool no longer blanket-rejects every `stpf`
    //    transaction -- see `validate_group_stateless_inner`'s "1." comment)
    // ====================================================================

    /// A transaction of type `stpf` from an ordinary (non-state-proof-sender)
    /// account, carrying an ordinary payment shape and an ordinary ed25519
    /// signature, must still be rejected -- not because `stpf` is
    /// categorically banned from the pool anymore (issue #814 removed that
    /// blanket guard), but because it fails `stpf`'s own well-formedness
    /// check (`rules.rs`: sender must be `Address::STATE_PROOF_SENDER`).
    #[test]
    fn reject_stpf_from_wrong_sender() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(1);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        let mut stx = make_signed_pay(&key, &sender, &Address([2; 32]), 0, 1000, 100);
        stx.txn.txn_type = TxnType::Stpf;
        // Re-sign after mutation
        stx.sig = sign_txn(&stx.txn, &key);

        let err = eval.transaction_group(&[stx]).unwrap_err();
        assert!(
            err.to_string().contains("state-proof sender"),
            "expected a state-proof-sender well-formedness rejection, got: {err}"
        );
    }

    /// Issue #814 live mixed-cluster verification: a genuine, well-formed,
    /// zero-signature `stpf` transaction from `Address::STATE_PROOF_SENDER`
    /// must now be ADMITTED to the pool -- whether it is the node's own
    /// locally-built state proof (`stateproof_service`'s
    /// `LocalTxBroadcaster::submit_group`) or one gossiped in from a peer
    /// that built it first. Before this fix, `validate_group_stateless_inner`
    /// rejected every `stpf` transaction outright with "cannot be submitted
    /// via the pool" -- discovered live when a real go-algorand relay's own
    /// state-proof-worker output was rejected by the Rust node's pool, and
    /// confirmed that the Rust node's *own* state-proof worker would have
    /// hit the identical rejection trying to submit its own proof.
    #[test]
    fn accept_well_formed_state_proof_txn_from_pool() {
        let ledger = test_ledger();
        let params = v41_params();
        let mut eval = make_evaluator(&ledger, &params, 100, &[]);

        let stx = algo_types::SignedTransaction {
            txn: Transaction {
                txn_type: TxnType::Stpf,
                sender: Address::STATE_PROOF_SENDER,
                fee: 0,
                first_valid: Round(1),
                last_valid: Round(1000),
                genesis_hash: [0xAA; 32], // matches make_evaluator's block header
                // go's `checkStateProof` (issue #2196): a 64-byte commitment and
                // Sumhash-typed proofs.
                state_proof: Some(algo_types::StateProofBody {
                    sig_commit: serde_bytes::ByteBuf::from(vec![7u8; 64]),
                    sig_proofs: Some(algo_types::MerkleProof {
                        path: None,
                        hash_factory: Some(algo_types::HashFactory { hash_type: 1 }),
                        tree_depth: 0,
                    }),
                    part_proofs: Some(algo_types::MerkleProof {
                        path: None,
                        hash_factory: Some(algo_types::HashFactory { hash_type: 1 }),
                        tree_depth: 0,
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
            sig: [0u8; 64],
            ..Default::default()
        };

        eval.transaction_group(&[stx])
            .expect("a well-formed zero-signature stpf transaction must be admitted");
        assert_eq!(eval.pay_set_size(), 1);
    }

    /// Issue #820: a well-formed, fee-exempt heartbeat transaction (as the
    /// autonomous heartbeat service would construct via
    /// `algo_ledger::build_heartbeat_transaction`, signed with the
    /// accepting LogicSig) must be accepted by the block evaluator, NOT
    /// blanket-rejected by transaction type. Before this fix, `hb` was
    /// rejected here unconditionally (mirroring `stpf`'s rejection above),
    /// which meant a node's own heartbeat service could never get its
    /// heartbeat into a block it proposed itself -- see the doc comment on
    /// `validate_group_stateless_inner`'s type-rejection block for why
    /// `hb`, unlike `stpf`, is a genuine pool-eligible transaction in
    /// go-algorand.
    #[test]
    fn accept_heartbeat_from_pool() {
        let ledger = test_ledger();
        let params = v41_params();
        let mut eval = make_evaluator(&ledger, &params, 100, &[]);

        let first_id = algo_consensus_crypto::one_time_id_for_round(0, 10);
        let last_id = algo_consensus_crypto::one_time_id_for_round(2000, 10);
        let num_batches = last_id.batch - first_id.batch + 1;
        let voting =
            algo_consensus_crypto::OneTimeSignatureSecrets::generate(first_id.batch, num_batches);
        let vote_id = voting.verifier();

        let stx = algo_ledger::build_heartbeat_transaction(algo_ledger::HeartbeatParams {
            hb_address: Address([7u8; 32]),
            voting: &voting,
            vote_id,
            key_dilution: 10,
            genesis_hash: [0xAA; 32], // matches make_evaluator's block header
            latest_round: Round(90),
            latest_seed: [0x55u8; 32],
            challenge_discount: false, // pre-v42: zero fee alone signals the claim
        });

        eval.transaction_group(&[stx])
            .expect("a well-formed accepting-LogicSig heartbeat must be admitted");
        assert_eq!(eval.pay_set_size(), 1);
    }

    // ---- Issue #2218: the heartbeat proof is part of go's signature batch ----

    /// A heartbeat with a real, valid proof (built like the node's own heartbeat
    /// service does), and the same one with a bit of its leaf signature flipped.
    fn heartbeat_with_and_without_a_valid_proof() -> (SignedTransaction, SignedTransaction) {
        let first_id = algo_consensus_crypto::one_time_id_for_round(0, 10);
        let last_id = algo_consensus_crypto::one_time_id_for_round(2000, 10);
        let voting = algo_consensus_crypto::OneTimeSignatureSecrets::generate(
            first_id.batch,
            last_id.batch - first_id.batch + 1,
        );
        let vote_id = voting.verifier();
        let good = algo_ledger::build_heartbeat_transaction(algo_ledger::HeartbeatParams {
            hb_address: Address([7u8; 32]),
            voting: &voting,
            vote_id,
            key_dilution: 10,
            genesis_hash: [0xAA; 32],
            latest_round: Round(90),
            latest_seed: [0x55u8; 32],
            challenge_discount: false,
        });
        let mut bad = good.clone();
        bad.txn
            .heartbeat
            .as_mut()
            .and_then(|hb| hb.proof.as_mut())
            .expect("the builder sets a proof")
            .sig[0] ^= 1;
        (good, bad)
    }

    fn cache_context(eval: &SimpleBlockEvaluator) -> algo_validate::VerificationContext {
        algo_validate::VerificationContext {
            spec_addrs: algo_validate::SpecialAddresses {
                fee_sink: eval.hdr.fee_sink,
                rewards_pool: eval.hdr.rewards_pool,
            },
            consensus_version: eval.hdr.current_protocol.clone(),
        }
    }

    /// go's `txnBatchPrep` enqueues the proof's signatures into the batch, so a
    /// bad proof is the bare batch failure, like a bad signature; the same group
    /// with a valid proof is admitted (no cache).
    #[test]
    fn a_tampered_heartbeat_proof_is_the_batch_failure() {
        let ledger = test_ledger();
        let params = v41_params();
        let (good, bad) = heartbeat_with_and_without_a_valid_proof();
        let mut eval = make_evaluator(&ledger, &params, 100, &[]);
        let err = eval.transaction_group(&[bad]).unwrap_err();
        assert!(err.is_batch_sig_failure(), "{err}");
        let mut eval = make_evaluator(&ledger, &params, 100, &[]);
        eval.transaction_group(&[good])
            .expect("a valid proof is admitted");
    }

    /// The same through the verified-group cache (the gossip `BatchVerifier`'s
    /// path): a bad proof fails and is never cached; a valid one is admitted and
    /// cached; and a group the cache already vouches for (block validation caches
    /// a group without checking the proof) is still refused for its proof.
    #[test]
    fn a_tampered_heartbeat_proof_fails_through_the_verified_group_cache() {
        let ledger = test_ledger();
        let params = v41_params();
        let (good, bad) = heartbeat_with_and_without_a_valid_proof();
        let cache = Arc::new(algo_validate::VerifiedTransactionCache::new(16));
        let mut eval = make_evaluator(&ledger, &params, 100, &[]);
        eval.verified_txn_cache = Some(cache.clone());
        let context = cache_context(&eval);

        let err = eval
            .transaction_group(std::slice::from_ref(&bad))
            .unwrap_err();
        assert!(err.is_batch_sig_failure(), "{err}");
        assert!(
            !cache
                .get_unverified_transaction_groups(&[vec![bad.clone()]], &context)
                .is_empty(),
            "a group with a bad proof is never cached"
        );

        // A pre-existing cache entry for the bad group does not skip the proof.
        cache.add(Arc::new(algo_validate::GroupContext::new(
            context.clone(),
            vec![bad.clone()],
        )));
        let err = eval.transaction_group(&[bad]).unwrap_err();
        assert!(err.is_batch_sig_failure(), "cache hit: {err}");

        let mut eval = make_evaluator(&ledger, &params, 100, &[]);
        eval.verified_txn_cache = Some(cache.clone());
        eval.transaction_group(std::slice::from_ref(&good))
            .expect("a valid proof is admitted");
        assert!(
            cache
                .get_unverified_transaction_groups(&[vec![good]], &context)
                .is_empty(),
            "a verified group is cached"
        );
    }

    /// go's pool and gossip verify with the ledger at hand
    /// (`LedgerForSignature`): a LogicSig can read the earlier blocks, and one
    /// that reads another round is refused.
    #[test]
    fn a_logic_signature_reads_block_headers_in_the_pool() {
        let ledger = test_ledger();
        let hdr = BlockHeader {
            round: Round(98),
            timestamp: 1_700_000_321,
            current_protocol: algo_types::CONSENSUS_V41.to_string(),
            ..BlockHeader::default()
        };
        let program = algo_avm::assembler::assemble_string(
            "#pragma version 7\ntxn FirstValidTime\nint 1700000321\n==\n",
        )
        .unwrap()
        .program;
        let mut stx = make_escrow_with_arg(0, 0);
        stx.txn.sender = algo_validate::hash_program(&program);
        stx.txn.last_valid = Round(1000);
        stx.lsig.as_mut().unwrap().logic = serde_bytes::ByteBuf::from(program);
        {
            let mut l = ledger.lock().unwrap();
            let data = algo_codec::canonical_encode_block_header(&hdr);
            l.put_block(98, &hdr.current_protocol, &data, &[]).unwrap();
            let funds = AccountData {
                micro_algos: 1_000_000,
                ..AccountData::default()
            };
            l.set_account(&stx.txn.sender, funds);
        }
        let group = |first: u64| {
            let mut stx = stx.clone();
            stx.txn.first_valid = Round(first);
            [stx]
        };
        let params = v41_params();
        for cached in [false, true] {
            let mut eval = make_evaluator(&ledger, &params, 100, &[]);
            if cached {
                eval.verified_txn_cache =
                    Some(Arc::new(algo_validate::VerifiedTransactionCache::new(16)));
            }
            eval.transaction_group(&group(99)).unwrap();
            let err = eval.transaction_group(&group(100)).unwrap_err().to_string();
            assert!(err.contains("block header for round 99 not found"), "{err}");
        }
    }

    /// The gossip stage's own entry point (`verify_transaction_group_cached`,
    /// what the shared `BatchVerifier` runs): a bad proof is the batch failure
    /// and the group is not cached; a valid one is cached.
    #[test]
    fn the_gossip_batch_verifier_function_checks_the_heartbeat_proof() {
        let ledger = test_ledger();
        let params = v41_params();
        let (good, bad) = heartbeat_with_and_without_a_valid_proof();
        let eval = make_evaluator(&ledger, &params, 100, &[]);
        let context = cache_context(&eval);
        let cache = algo_validate::VerifiedTransactionCache::new(16);
        let err = algo_validate::verify_transaction_group_cached(
            std::slice::from_ref(&bad),
            &context,
            &params,
            &cache,
            None,
        )
        .unwrap_err();
        assert!(err.is_batch_sig_failure(), "{err}");
        assert!(!cache
            .get_unverified_transaction_groups(&[vec![bad]], &context)
            .is_empty());
        algo_validate::verify_transaction_group_cached(
            std::slice::from_ref(&good),
            &context,
            &params,
            &cache,
            None,
        )
        .expect("a valid proof verifies");
        assert!(cache
            .get_unverified_transaction_groups(&[vec![good]], &context)
            .is_empty());
    }

    /// A heartbeat whose LogicSig sets `RekeyTo` fails the accepting
    /// program's own check (`txn RekeyTo == global ZeroAddress`) --
    /// confirming that removing the blanket `hb` rejection does not mean
    /// "accept any heartbeat unconditionally"; ordinary signature
    /// verification (LogicSig execution) still gates admission.
    #[test]
    fn reject_heartbeat_with_rekey_from_pool() {
        let ledger = test_ledger();
        let params = v41_params();
        let mut eval = make_evaluator(&ledger, &params, 100, &[]);

        let first_id = algo_consensus_crypto::one_time_id_for_round(0, 10);
        let last_id = algo_consensus_crypto::one_time_id_for_round(2000, 10);
        let num_batches = last_id.batch - first_id.batch + 1;
        let voting =
            algo_consensus_crypto::OneTimeSignatureSecrets::generate(first_id.batch, num_batches);
        let vote_id = voting.verifier();

        let mut stx = algo_ledger::build_heartbeat_transaction(algo_ledger::HeartbeatParams {
            hb_address: Address([7u8; 32]),
            voting: &voting,
            vote_id,
            key_dilution: 10,
            genesis_hash: [0xAA; 32],
            latest_round: Round(90),
            latest_seed: [0x55u8; 32],
            challenge_discount: false,
        });
        stx.txn.rekey_to = Some(Address([9u8; 32]));

        let err = eval.transaction_group(&[stx]).unwrap_err();
        assert!(
            !err.to_string().contains("cannot be submitted via the pool"),
            "must not be rejected by blanket type check anymore, got: {err}"
        );
    }

    // ====================================================================
    // 3. Signature verification tests
    // ====================================================================

    #[test]
    fn valid_single_sig_accepted() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(10);
        let (receiver, _) = test_keypair(11);
        let mut eval = make_evaluator(
            &ledger,
            &params,
            100,
            &[(sender, 10_000_000), (receiver, 100_000)],
        );

        let stx = make_signed_pay(&key, &sender, &receiver, 1000, 1000, 100);
        assert!(eval.transaction_group(&[stx]).is_ok());
    }

    #[test]
    fn invalid_signature_rejected() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(20);
        let (receiver, _) = test_keypair(21);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        let mut stx = make_signed_pay(&key, &sender, &receiver, 1000, 1000, 100);
        // Corrupt signature
        stx.sig[0] ^= 0xFF;

        let err = eval.transaction_group(&[stx]).unwrap_err();
        assert!(
            err.to_string().contains("signature"),
            "expected signature error, got: {err}"
        );
    }

    /// Escrow LogicSig payment (`int 1` program, contract account sender)
    /// with one `arg_len`-byte argument; `salt` makes members unique.
    fn make_escrow_with_arg(salt: u8, arg_len: usize) -> SignedTransaction {
        // version 6: pushint 1; pop; pushint salt; pop; pushint 1
        let program = vec![6u8, 0x81, 0x01, 0x48, 0x81, salt, 0x48, 0x81, 0x01];
        let sender = algo_validate::hash_program(&program);
        let txn = Transaction {
            txn_type: TxnType::Pay,
            sender,
            receiver: sender,
            amount: 0,
            fee: 1000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            note: serde_bytes::ByteBuf::from(vec![salt]),
            ..Default::default()
        };
        SignedTransaction {
            txn,
            lsig: Some(algo_types::LogicSig {
                logic: serde_bytes::ByteBuf::from(program),
                args: (arg_len > 0)
                    .then(|| vec![Some(serde_bytes::ByteBuf::from(vec![7u8; arg_len]))]),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// Issue #2054 (FIND-ba9c86e5-01): pool admission must run go's
    /// `logicSigGroupSizeCheck`, both on the uncached path and (through
    /// `verify_transaction_group_cached`) on the cached path.
    #[test]
    fn pool_admission_enforces_logicsig_group_size_check() {
        let ledger = test_ledger();
        let v42 = consensus_params_for_version(algo_types::consensus::CONSENSUS_V42).unwrap();
        let v41 = v41_params();
        let want = "txgroup had 2000 bytes of LogicSig args, more than the available size pool of 1000 bytes";

        for cached in [false, true] {
            let mut eval = make_evaluator(&ledger, &v42, 100, &[]);
            if cached {
                eval.verified_txn_cache =
                    Some(Arc::new(algo_validate::VerifiedTransactionCache::new(100)));
            }
            let err = eval
                .validate_group_stateless_inner(&[make_escrow_with_arg(1, 2000)], false)
                .expect_err("2000 arg bytes exceed the 1000 byte pool");
            assert!(err.to_string().contains(want), "cached={cached}: {err}");

            // Orphan LogicSig content (args, no program) once size pricing is on.
            let mut orphan = make_escrow_with_arg(9, 10);
            orphan.lsig.as_mut().unwrap().logic = Default::default();
            orphan.txn.sender = Address([0x31; 32]);
            let err = eval
                .validate_group_stateless_inner(&[orphan], false)
                .expect_err("orphan LogicSig content must be rejected at v42");
            assert!(
                err.to_string()
                    .contains("LogicSig fields without LogicSig program"),
                "cached={cached}: {err}"
            );

            // Pooled across the group: 1500 arg bytes fit 2 * 1000. (Group-id
            // and fee checks run later/independently; only assert the size
            // check does not fire.)
            let mut group = [make_escrow_with_arg(2, 1500), make_escrow_with_arg(3, 0)];
            let txns: Vec<Transaction> = group.iter().map(|s| s.txn.clone()).collect();
            let gid = algo_validate::rules::compute_group_id(&txns).0;
            for s in &mut group {
                s.txn.group = gid;
            }
            // A fresh evaluator per iteration (above), a computed group id and
            // a sufficient fee make this group otherwise fully valid, so any
            // failure here is attributable.
            if let Err(e) = eval.validate_group_stateless_inner(&group, false) {
                assert!(
                    !e.to_string().contains("bytes of LogicSig"),
                    "cached={cached}: pooled args wrongly rejected by the size pool: {e}"
                );
                panic!("cached={cached}: pooled args must be admitted: {e}");
            }

            // Pre-v42: program + args are pooled (and pooled across a group).
            let mut eval41 = make_evaluator(&ledger, &v41, 100, &[]);
            if cached {
                eval41.verified_txn_cache =
                    Some(Arc::new(algo_validate::VerifiedTransactionCache::new(100)));
            }
            let mut group41 = [make_escrow_with_arg(5, 1500), make_escrow_with_arg(6, 0)];
            let txns: Vec<Transaction> = group41.iter().map(|s| s.txn.clone()).collect();
            let gid = algo_validate::rules::compute_group_id(&txns).0;
            for s in &mut group41 {
                s.txn.group = gid;
            }
            eval41
                .validate_group_stateless_inner(&group41, false)
                .expect("pre-v42 pooled size fits 2 * 1000");
            let err = eval41
                .validate_group_stateless_inner(&[make_escrow_with_arg(4, 1000)], false)
                .expect_err("program+args exceed the 1000 byte pool");
            assert!(
                err.to_string()
                    .contains("bytes of LogicSigs, more than the available pool of 1000 bytes"),
                "{err}"
            );
        }
    }

    /// Issue #1017: gossip/mempool-admission wiring. When a
    /// `VerifiedTransactionCache` is attached to the evaluator (as
    /// `PoolLedgerAdapter::start_evaluator` does in production), a second
    /// sighting of an already-verified group is a cache hit -- proven here
    /// via the cache's own state (the same lookup
    /// `validate_group_stateless_inner` performs) after a first successful
    /// `test_transaction_group` call, and by confirming a *different*
    /// signature over the same txids still goes through real verification
    /// and is rejected (i.e. the cache checks exact signature bytes, it
    /// doesn't blindly trust anything with a matching txid).
    #[test]
    fn cache_hit_skips_reverification_on_pool_admission() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(40);
        let (receiver, _) = test_keypair(41);
        let mut eval = make_evaluator(
            &ledger,
            &params,
            100,
            &[(sender, 10_000_000), (receiver, 100_000)],
        );
        let cache = Arc::new(algo_validate::VerifiedTransactionCache::new(100));
        eval.verified_txn_cache = Some(cache.clone());

        let stx = make_signed_pay(&key, &sender, &receiver, 1000, 1000, 100);

        // First sighting: real verification runs and populates the cache.
        eval.validate_group_stateless_inner(std::slice::from_ref(&stx), false)
            .expect("first sighting should verify for real and pass");

        // The exact same group (after genesis-field restoration, which is
        // what the cache actually indexes by) is now a cache hit.
        let mut restored = stx.clone();
        eval.restore_genesis_fields(&mut restored);
        let context = algo_validate::VerificationContext {
            spec_addrs: algo_validate::SpecialAddresses {
                fee_sink: eval.hdr.fee_sink,
                rewards_pool: eval.hdr.rewards_pool,
            },
            consensus_version: eval.hdr.current_protocol.clone(),
        };
        let unverified = cache
            .get_unverified_transaction_groups(std::slice::from_ref(&vec![restored]), &context);
        assert!(
            unverified.is_empty(),
            "group should be a cache hit after the first successful admission"
        );

        // A second, IDENTICAL sighting takes the skip path and still passes.
        eval.validate_group_stateless_inner(std::slice::from_ref(&stx), false)
            .expect("second identical sighting should hit the cache and pass");

        // A genuinely different signature over the same txn body is a
        // different sighting, not a repeat of the cached one -- real
        // verification runs again and correctly rejects it.
        let mut mutated = stx;
        mutated.sig[0] ^= 0xFF;
        let err = eval
            .validate_group_stateless_inner(&[mutated], false)
            .unwrap_err();
        assert!(
            err.to_string().contains("signature"),
            "a genuinely different signature must still be verified for real and rejected, \
             got: {err}"
        );
    }

    /// Issue #2184: go's gossip handler runs the pool's `Test`
    /// (`TestTransactionGroup`) BEFORE it verifies any signature
    /// (`txHandler.checkAlreadyCommitted` -> `processDecoded`), so a duplicate
    /// is dropped without paying for signature verification. Proven through
    /// the verified-transaction cache: a group whose signatures were verified
    /// is in it, and the duplicate's (valid) signature never gets there.
    #[test]
    fn gossip_test_stage_rejects_a_duplicate_without_verifying_signatures() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(42);
        let (receiver, _) = test_keypair(43);
        let mut eval = make_evaluator(
            &ledger,
            &params,
            100,
            &[(sender, 10_000_000), (receiver, 100_000)],
        );
        let stx = make_signed_pay(&key, &sender, &receiver, 1000, 1000, 100);
        // The pending block now holds `stx` (its own verification used no cache).
        eval.transaction_group(std::slice::from_ref(&stx))
            .expect("admit the first sighting");

        let cache = Arc::new(algo_validate::VerifiedTransactionCache::new(100));
        eval.verified_txn_cache = Some(cache.clone());
        let context = algo_validate::VerificationContext {
            spec_addrs: algo_validate::SpecialAddresses {
                fee_sink: eval.hdr.fee_sink,
                rewards_pool: eval.hdr.rewards_pool,
            },
            consensus_version: eval.hdr.current_protocol.clone(),
        };
        let unverified = |s: &SignedTransaction| {
            let mut restored = s.clone();
            eval.restore_genesis_fields(&mut restored);
            cache
                .get_unverified_transaction_groups(std::slice::from_ref(&vec![restored]), &context)
                .len()
        };
        let dup_text = format!(
            "transaction already in ledger: {}",
            algo_types::Digest(compute_txid(&stx.txn))
        );

        // The identical duplicate: rejected as one, signature never verified.
        let err = eval.test_transaction_group(std::slice::from_ref(&stx));
        assert_eq!(err.expect_err("duplicate").to_string(), dup_text);
        assert_eq!(
            unverified(&stx),
            1,
            "the duplicate's signature was verified"
        );

        // The same duplicate with a corrupted signature: still the duplicate
        // (go never looks at the signature), not a signature failure.
        let mut bad = stx.clone();
        bad.sig[0] ^= 0xFF;
        let err = eval.test_transaction_group(&[bad]);
        assert_eq!(err.expect_err("duplicate").to_string(), dup_text);

        // A fresh transaction passes the test stage WITHOUT being verified,
        // and the verifying stage then does verify (and cache) it.
        let fresh = make_signed_pay(&key, &sender, &receiver, 2000, 1000, 100);
        eval.test_transaction_group(std::slice::from_ref(&fresh))
            .expect("a fresh transaction passes go's Test");
        assert_eq!(unverified(&fresh), 1, "the test stage verified a signature");
        eval.validate_group_stateless_inner(std::slice::from_ref(&fresh), false)
            .expect("verifies");
        assert_eq!(unverified(&fresh), 0, "the verifying stage caches it");
    }

    /// Poison the ledger mutex, so any attempt to read the ledger fails with
    /// `checkDup: the ledger lock is poisoned`: a counting hook that needs no
    /// production code. A test stage that returns another verdict never looked.
    fn poison_ledger(ledger: &Arc<Mutex<SqliteLedger>>) {
        let ledger = ledger.clone();
        let panicked = std::thread::spawn(move || {
            let _held = ledger.lock().expect("lock");
            panic!("poison the ledger lock on purpose");
        })
        .join();
        assert!(panicked.is_err());
    }

    /// Issue #2184 review: go stops at the first failing member. A group whose
    /// first member is expired is reported for it without any ledger read (a
    /// poisoned ledger is never touched), and a group whose first member
    /// passes `Alive` does read it.
    #[test]
    fn gossip_test_stage_stops_at_the_first_failing_member_without_ledger_reads() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(44);
        let (receiver, _) = test_keypair(45);
        let eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);
        poison_ledger(&ledger);

        let expired = windowed_pay(&key, sender, receiver, 1, 50);
        let fine = windowed_pay(&key, sender, receiver, 100, 900);
        let err = eval
            .test_transaction_group(&[expired.clone(), fine.clone()])
            .expect_err("expired first member");
        assert_eq!(err.to_string(), "txn dead: round 100 outside of 1--50");

        // a passing first member DOES look (and the poisoned lock is the verdict)
        let err = eval
            .test_transaction_group(&[fine, expired])
            .expect_err("poisoned ledger");
        assert!(err.to_string().contains("poisoned"), "{err}");
    }

    /// Issue #2184 review: the production test stage keeps the shared parts of
    /// go's order and texts (the window, genesis and size errors), looks at no
    /// signature (a bad signature next to a window problem is the window
    /// problem, the reverse of the verifying stage) and no fee.
    #[test]
    fn gossip_test_stage_reports_window_genesis_and_size_like_go() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(46);
        let (receiver, _) = test_keypair(47);
        let eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        let early = windowed_pay(&key, sender, receiver, 500, 900);
        let err = eval.test_transaction_group(&[early]).unwrap_err();
        assert_eq!(err.to_string(), "txn dead: round 100 outside of 500--900");
        assert!(matches!(
            err,
            algo_error::AlgoError::Rejected {
                class: algo_error::RejectClass::Alive,
                ..
            }
        ));

        let mut wrong = pay_with_fee_and_window(&key, sender, receiver, 1_000, 1, 1000);
        wrong.txn.genesis_hash = [3u8; 32];
        wrong.sig = sign_txn(&wrong.txn, &key);
        let err = eval.test_transaction_group(&[wrong]).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "tx.GenesisHash <{}> does not match expected <{}>",
                algo_types::Digest([3u8; 32]),
                algo_types::Digest([0xAA; 32])
            )
        );
        let mut wrong = pay_with_fee_and_window(&key, sender, receiver, 1_000, 1, 1000);
        wrong.txn.genesis_id = "other-net".to_string();
        let err = eval.test_transaction_group(&[wrong]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "tx.GenesisID <other-net> does not match expected <test-v1>"
        );

        // a bad signature and a window problem: the window (go's Test runs
        // before any signature check)
        let mut both = windowed_pay(&key, sender, receiver, 500, 900);
        both.sig = [7u8; 64];
        let err = eval.test_transaction_group(&[both]).unwrap_err();
        assert!(err.to_string().starts_with("txn dead:"), "{err}");

        // a bad signature alone and a low fee alone pass go's Test
        let mut bad_sig = windowed_pay(&key, sender, receiver, 100, 900);
        bad_sig.sig = [7u8; 64];
        eval.test_transaction_group(&[bad_sig])
            .expect("no signature is checked");
        let low_fee = pay_with_fee_and_window(&key, sender, receiver, 1, 1, 1000);
        eval.test_transaction_group(&[low_fee])
            .expect("no fee is checked");

        // more members than MaxTxGroupSize
        let members: Vec<SignedTransaction> = (0..17u64)
            .map(|n| {
                let mut stx = windowed_pay(&key, sender, receiver, 100, 900);
                stx.txn.amount = n;
                stx
            })
            .collect();
        let err = eval.test_transaction_group(&members).unwrap_err();
        assert_eq!(err.to_string(), "group size 17 exceeds maximum 16");
        assert!(matches!(
            err,
            algo_error::AlgoError::Rejected {
                class: algo_error::RejectClass::TooLarge,
                ..
            }
        ));
    }

    /// Issue #2184 review: the test stage and the verifying stage share go's
    /// group-ID rules ([`algo_validate::GroupIdChecker`]) and so read alike
    /// for every group-ID failure.
    #[test]
    fn both_admission_stages_report_group_id_errors_with_the_same_text() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(48);
        let (receiver, _) = test_keypair(49);
        let eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);
        let member = |amount: u64, group: [u8; 32]| {
            let mut stx = windowed_pay(&key, sender, receiver, 100, 900);
            stx.txn.amount = amount;
            stx.txn.group = group;
            stx.sig = sign_txn(&stx.txn, &key);
            stx
        };
        let txns: Vec<Transaction> = (1..=2).map(|a| member(a, [0u8; 32]).txn).collect();
        let gid = algo_validate::compute_group_id(&txns).0;
        let (m1, m2) = (member(1, gid), member(2, gid));
        let groups: Vec<(&str, Vec<SignedTransaction>)> = vec![
            ("incomplete", vec![m1.clone()]),
            ("bogus", vec![member(1, [0xAB; 32]), member(2, [0xAB; 32])]),
            ("inconsistent", vec![m1.clone(), member(2, [0u8; 32])]),
            (
                "zero in a group",
                vec![member(1, [0u8; 32]), member(2, [0u8; 32])],
            ),
        ];
        for (name, group) in groups {
            let test = eval.test_transaction_group(&group).unwrap_err();
            let verifying = match eval
                .validate_group_stateless_inner(&group, false)
                .unwrap_err()
            {
                algo_error::AlgoError::Validation { message } => message,
                other => other.to_string(),
            };
            assert!(
                test.to_string().starts_with("transactionGroup: "),
                "{name}: {test}"
            );
            assert_eq!(test.to_string(), verifying, "{name}");
        }
        // and a complete group passes both
        eval.test_transaction_group(&[m1.clone(), m2.clone()])
            .expect("complete group");
        eval.validate_group_stateless_inner(&[m1, m2], false)
            .expect("complete group verifies");
    }

    /// Issue #2184 review: one txid, the one the block carries (genesis fields
    /// restored), in every message of the test stage. A submission signed with
    /// an empty genesis hash has it restored from the header (the protocol
    /// requires it), so the txid the `malformed` message names is the restored
    /// one, not the one hashed over the submitted bytes; the duplicate message
    /// is built by the same function.
    #[test]
    fn gossip_test_stage_names_the_restored_txid_in_every_message() {
        let ledger = test_ledger();
        let params = v41_params();
        assert!(params.require_genesis_hash);
        let (sender, key) = test_keypair(50);
        let (receiver, _) = test_keypair(51);
        let mut eval = make_evaluator(
            &ledger,
            &params,
            100,
            &[(sender, 10_000_000), (receiver, 100_000)],
        );

        // not well formed AND stripped of its genesis hash
        let mut stripped = make_signed_pay(&key, &sender, &receiver, 1000, 1000, 100);
        stripped.txn.last_valid = Round(100_000);
        stripped.txn.genesis_hash = [0u8; 32];
        stripped.sig = sign_txn(&stripped.txn, &key);
        let submitted = compute_txid(&stripped.txn);
        let mut restored = stripped.clone();
        eval.restore_genesis_fields(&mut restored);
        let restored_id = compute_txid(&restored.txn);
        assert_ne!(
            submitted, restored_id,
            "the genesis hash is part of the txid"
        );
        let err = eval.test_transaction_group(&[stripped]).unwrap_err();
        assert_eq!(
            err.to_string().split(": malformed: ").next(),
            Some(format!("transaction {}", algo_types::Digest(restored_id)).as_str()),
            "{err}"
        );

        // a duplicate names the txid the overlay holds (the same function)
        let stx = make_signed_pay(&key, &sender, &receiver, 1000, 1000, 100);
        eval.transaction_group(std::slice::from_ref(&stx))
            .expect("admit");
        let err = eval
            .test_transaction_group(std::slice::from_ref(&stx))
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "transaction already in ledger: {}",
                algo_types::Digest(compute_txid(&stx.txn))
            )
        );
    }

    /// A validly signed payment with the given validity window.
    fn windowed_pay(
        key: &SigningKey,
        sender: Address,
        receiver: Address,
        first_valid: u64,
        last_valid: u64,
    ) -> SignedTransaction {
        let txn = Transaction {
            txn_type: TxnType::Pay,
            sender,
            receiver,
            amount: 1000,
            fee: 1000,
            first_valid: Round(first_valid),
            last_valid: Round(last_valid),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            ..Default::default()
        };
        let sig = sign_txn(&txn, key);
        SignedTransaction {
            txn,
            sig,
            ..Default::default()
        }
    }

    /// Issue #1974: go reports a transaction outside its validity window as
    /// `txn dead: round R outside of F--L` (`bookkeeping.TxnDeadError`), for
    /// a not-yet-valid and an expired one alike, with only the pool's
    /// `Remember` frame in front of it (no `ingest` frame, no
    /// "validation error:" prefix). Captured from a go-algorand
    /// v5.0.5-stable node with validly signed transactions.
    #[test]
    fn a_transaction_outside_its_window_is_gos_txn_dead_error() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(60);
        let (receiver, _) = test_keypair(61);
        let eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        let early = windowed_pay(&key, sender, receiver, 500, 900);
        let err = eval.test_transaction_group(&[early]).unwrap_err();
        assert_eq!(err.to_string(), "txn dead: round 100 outside of 500--900");
        assert!(
            matches!(err, algo_error::AlgoError::Rejected { .. }),
            "typed, so the pool prints it bare: {err:?}"
        );

        let expired = windowed_pay(&key, sender, receiver, 1, 50);
        let err = eval.test_transaction_group(&[expired]).unwrap_err();
        assert_eq!(err.to_string(), "txn dead: round 100 outside of 1--50");
    }

    /// Issue #1974: go runs `verify.TxnGroup` (signatures) before the pool
    /// tests the window, so a group wrong in both ways is reported for its
    /// signature.
    #[test]
    fn a_bad_signature_is_reported_before_the_validity_window() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(62);
        let (receiver, _) = test_keypair(63);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        let mut both = windowed_pay(&key, sender, receiver, 500, 900);
        both.sig = [7u8; 64]; // does not verify
        let err = eval.transaction_group(&[both]).unwrap_err();
        assert!(err.is_batch_sig_failure(), "{err}");

        // window-only problem still gets the window error
        let only_window = windowed_pay(&key, sender, receiver, 500, 900);
        let err = eval.transaction_group(&[only_window]).unwrap_err();
        assert!(err.to_string().starts_with("txn dead:"), "{err}");
    }

    /// A validly signed payment with the given fee and validity window.
    fn pay_with_fee_and_window(
        key: &SigningKey,
        sender: Address,
        receiver: Address,
        fee: u64,
        first_valid: u64,
        last_valid: u64,
    ) -> SignedTransaction {
        let mut stx = windowed_pay(key, sender, receiver, first_valid, last_valid);
        stx.txn.fee = fee;
        stx.sig = sign_txn(&stx.txn, key);
        stx
    }

    /// Issue #1976: go checks, in this order, signatures, the validity window,
    /// then the group fees (`verify.TxnGroup`, `Alive`, `CheckGroupFees`).
    /// Captured live from go-algorand v5.0.5-stable with validly signed
    /// transactions of fee 1: a valid window gives
    /// `txgroup with 1uA fees is less than 1mA (usage=1.000000 * base=1mA)`,
    /// an out-of-window one `txn dead: ...` (the window wins).
    #[test]
    fn group_fees_are_checked_after_signatures_and_the_window() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(64);
        let (receiver, _) = test_keypair(65);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        // low fee, valid window: go's group-fee text, typed so the pool prints it bare
        let low = pay_with_fee_and_window(&key, sender, receiver, 1, 1, 1000);
        let err = eval.transaction_group(&[low]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "txgroup with 1uA fees is less than 1mA (usage=1.000000 * base=1mA)"
        );
        assert!(
            matches!(err, algo_error::AlgoError::Rejected { .. }),
            "{err:?}"
        );

        // low fee and out of window (early or expired): the window wins
        for (fv, lv) in [(500, 900), (1, 50)] {
            let low = pay_with_fee_and_window(&key, sender, receiver, 1, fv, lv);
            let err = eval.transaction_group(&[low]).unwrap_err();
            assert!(
                err.to_string().starts_with("txn dead:"),
                "{fv}--{lv}: {err}"
            );
        }

        // low fee and a bad signature: the signature wins
        let mut bad = pay_with_fee_and_window(&key, sender, receiver, 1, 1, 1000);
        bad.sig = [7u8; 64];
        let err = eval.transaction_group(&[bad]).unwrap_err();
        assert!(err.is_batch_sig_failure(), "{err}");

        // a fee-only problem stays a fee error, and a sufficient fee passes
        let mut ok = pay_with_fee_and_window(&key, sender, receiver, 1_000, 1, 1000);
        ok.txn.amount = 200_000; // a new account must end above the minimum balance
        ok.sig = sign_txn(&ok.txn, &key);
        assert!(eval.transaction_group(&[ok]).is_ok());
    }

    /// Issue #1976: after the validity window go's `BlockHeader.Alive` checks
    /// the genesis ID and hash (`tx.GenesisID <..> does not match expected
    /// <..>`, `tx.GenesisHash <..> does not match expected <..>`, captured
    /// live), before the group fees and after signatures. The pool path used
    /// to admit a validly signed transaction with the wrong genesis hash.
    #[test]
    fn a_wrong_genesis_id_or_hash_is_rejected_like_gos_alive_check() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(66);
        let (receiver, _) = test_keypair(67);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        // wrong genesis hash (the fixture's header hash is [0xAA; 32])
        let mut wrong = pay_with_fee_and_window(&key, sender, receiver, 1_000, 1, 1000);
        wrong.txn.genesis_hash = [3u8; 32];
        wrong.sig = sign_txn(&wrong.txn, &key);
        let err = eval.transaction_group(&[wrong]).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "tx.GenesisHash <{}> does not match expected <{}>",
                algo_types::Digest([3u8; 32]),
                algo_types::Digest([0xAA; 32])
            )
        );
        assert!(
            matches!(err, algo_error::AlgoError::Rejected { .. }),
            "{err:?}"
        );

        // wrong genesis ID
        let mut wrong = pay_with_fee_and_window(&key, sender, receiver, 1_000, 1, 1000);
        wrong.txn.genesis_id = "other-net".to_string();
        wrong.sig = sign_txn(&wrong.txn, &key);
        let err = eval.transaction_group(&[wrong]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "tx.GenesisID <other-net> does not match expected <test-v1>"
        );

        // order: signature, then window, then genesis, then fees
        let mut bad_sig = pay_with_fee_and_window(&key, sender, receiver, 1, 1, 1000);
        bad_sig.txn.genesis_hash = [3u8; 32];
        bad_sig.sig = [7u8; 64];
        assert!(eval
            .transaction_group(&[bad_sig])
            .unwrap_err()
            .is_batch_sig_failure());

        let mut dead = pay_with_fee_and_window(&key, sender, receiver, 1, 500, 900);
        dead.txn.genesis_hash = [3u8; 32];
        dead.sig = sign_txn(&dead.txn, &key);
        let err = eval.transaction_group(&[dead]).unwrap_err();
        assert!(err.to_string().starts_with("txn dead:"), "{err}");

        let mut low_fee = pay_with_fee_and_window(&key, sender, receiver, 1, 1, 1000);
        low_fee.txn.genesis_hash = [3u8; 32];
        low_fee.sig = sign_txn(&low_fee.txn, &key);
        let err = eval.transaction_group(&[low_fee]).unwrap_err();
        assert!(err.to_string().starts_with("tx.GenesisHash <"), "{err}");

        // an omitted genesis ID (the hash present and right) is accepted: go
        // verifies the signature over the transaction as submitted
        let mut omitted = pay_with_fee_and_window(&key, sender, receiver, 1_000, 1, 1000);
        omitted.txn.genesis_id = String::new();
        omitted.txn.amount = 200_000; // a new account must end above the minimum balance
        omitted.sig = sign_txn(&omitted.txn, &key);
        eval.transaction_group(&[omitted])
            .expect("a transaction signed without a genesis ID is accepted");
    }

    /// Issue #1981: a submission is verified over the transaction as submitted
    /// (go's `verify.TxnGroup`), so one signed with an empty genesis hash on a
    /// protocol that requires it is rejected for the missing hash
    /// (`required tx.GenesisHash is missing`, from `Alive`) and not for a
    /// signature failure caused by restoring the hash from the header first.
    #[test]
    fn a_submission_without_a_genesis_hash_is_judged_as_submitted() {
        let ledger = test_ledger();
        let params = v41_params();
        assert!(
            params.require_genesis_hash,
            "the fixture protocol requires the hash"
        );
        let (sender, key) = test_keypair(68);
        let (receiver, _) = test_keypair(69);
        // both the plain branch and the shared-cache branch (production)
        for with_cache in [false, true] {
            let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);
            if with_cache {
                eval.verified_txn_cache =
                    Some(Arc::new(algo_validate::VerifiedTransactionCache::new(64)));
            }

            let mut no_hash = pay_with_fee_and_window(&key, sender, receiver, 1_000, 1, 1000);
            no_hash.txn.genesis_hash = [0u8; 32];
            no_hash.sig = sign_txn(&no_hash.txn, &key);
            let err = eval.transaction_group(&[no_hash.clone()]).unwrap_err();
            assert_eq!(
                err.to_string(),
                "required tx.GenesisHash is missing",
                "cache={with_cache}"
            );

            // a genuinely bad signature on the same transaction is still reported first
            no_hash.sig = [7u8; 64];
            assert!(
                eval.transaction_group(&[no_hash])
                    .unwrap_err()
                    .is_batch_sig_failure(),
                "cache={with_cache}"
            );
        }
    }

    /// Issue #1979, against go-algorand v5.0.5-stable's captured behaviour:
    /// a transaction's own state checks (fee move, then the amount) come
    /// BEFORE the group-fee check, and a short balance is a
    /// `ledgercore.OverspendError` whose text prints the account.
    #[test]
    fn a_short_balance_is_gos_overspend_error_reported_before_the_group_fee() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(70);
        let (receiver, _) = test_keypair(71);
        let sender_text = sender.to_algorand_string();

        // funded 1.5 Algo, tries to pay 5 Algo with fee 1000: the AMOUNT move
        // overspends; the account is shown after the fee move (1.499 Algo)
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 1_500_000)]);
        let mut stx = pay_with_fee_and_window(&key, sender, receiver, 1_000, 1, 1000);
        stx.txn.amount = 5_000_000;
        stx.sig = sign_txn(&stx.txn, &key);
        let txid = algo_types::Digest(compute_txid(&stx.txn)).to_string();
        let err = eval.transaction_group(&[stx]).unwrap_err();
        let want_prefix = format!(
            "transaction {txid}: overspend (account {sender_text}, data {{AccountBaseData:{{Status:Offline MicroAlgos:1.499000A RewardsBase:0 RewardedMicroAlgos:0.0A "
        );
        assert!(err.to_string().starts_with(&want_prefix), "{err}");
        assert!(err.to_string().ends_with(", tried to spend 5A)"), "{err}");
        assert!(
            matches!(err, algo_error::AlgoError::Rejected { .. }),
            "{err:?}"
        );

        // unfunded, fee 1: the FEE move overspends with the stored (empty)
        // account, before the group fee (1uA < 1mA) is ever looked at
        let mut eval = make_evaluator(&ledger, &params, 100, &[]);
        let mut low = pay_with_fee_and_window(&key, sender, receiver, 1, 1, 1000);
        low.sig = sign_txn(&low.txn, &key);
        let err = eval.transaction_group(&[low]).unwrap_err();
        assert!(err.to_string().contains(": overspend (account "), "{err}");
        assert!(
            err.to_string().contains("MicroAlgos:0.0A RewardsBase:0"),
            "{err}"
        );
        assert!(err.to_string().ends_with(", tried to spend 1uA)"), "{err}");

        // funded, fee 1: the transaction applies, so the GROUP fee is what fails
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);
        let mut low = pay_with_fee_and_window(&key, sender, receiver, 1, 1, 1000);
        low.sig = sign_txn(&low.txn, &key);
        let err = eval.transaction_group(&[low]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "txgroup with 1uA fees is less than 1mA (usage=1.000000 * base=1mA)"
        );
    }

    #[test]
    fn missing_signature_rejected() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, _key) = test_keypair(30);
        let (receiver, _) = test_keypair(31);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        let stx = SignedTransaction {
            txn: Transaction {
                txn_type: TxnType::Pay,
                sender,
                receiver,
                amount: 1000,
                fee: 1000,
                first_valid: Round(100),
                last_valid: Round(1100),
                genesis_id: "test-v1".to_string(),
                genesis_hash: [0xAA; 32],
                ..Default::default()
            },
            sig: [0u8; 64], // no signature
            ..Default::default()
        };

        let err = eval.transaction_group(&[stx]).unwrap_err();
        assert!(
            err.to_string().contains("has no sig"),
            "expected no-signature error, got: {err}"
        );
    }

    // ====================================================================
    // 4. Lease uniqueness tests
    // ====================================================================

    #[test]
    fn duplicate_lease_in_block_rejected() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(40);
        let (receiver, _) = test_keypair(41);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        let lease = [0xCC; 32];

        // First txn with lease (amount=0 to avoid receiver min-balance issues)
        let mut stx1 = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        stx1.txn.lease = lease;
        stx1.sig = sign_txn(&stx1.txn, &key);
        assert!(eval.transaction_group(&[stx1]).is_ok());

        // Second txn with same lease but different note (so txid differs) — should be rejected
        let txn2 = Transaction {
            txn_type: TxnType::Pay,
            sender,
            receiver,
            amount: 0,
            fee: 1000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            lease,
            note: ByteBuf::from(vec![0x01]), // different note -> different txid
            ..Default::default()
        };
        let sig2 = sign_txn(&txn2, &key);
        let stx2 = SignedTransaction {
            txn: txn2,
            sig: sig2,
            ..Default::default()
        };
        let err = eval.transaction_group(&[stx2]).unwrap_err();
        assert!(
            err.to_string().contains("lease"),
            "expected lease error, got: {err}"
        );
    }

    #[test]
    fn different_leases_accepted() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(42);
        let (receiver, _) = test_keypair(43);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        let mut stx1 = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        stx1.txn.lease = [0xDD; 32];
        stx1.sig = sign_txn(&stx1.txn, &key);
        assert!(eval.transaction_group(&[stx1]).is_ok());

        let mut stx2 = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        stx2.txn.lease = [0xEE; 32];
        stx2.sig = sign_txn(&stx2.txn, &key);
        assert!(eval.transaction_group(&[stx2]).is_ok());
    }

    // ====================================================================
    // 5. TxID dedup tests
    // ====================================================================

    #[test]
    fn duplicate_txid_rejected() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(50);
        let (receiver, _) = test_keypair(51);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        let stx = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);

        // First submission succeeds
        assert!(eval.transaction_group(std::slice::from_ref(&stx)).is_ok());

        // Same exact transaction again — go's in-block
        // `TransactionInLedgerError` (issue #2127).
        let err = eval.transaction_group(&[stx]).unwrap_err();
        assert!(
            err.to_string().contains("transaction already in ledger"),
            "expected duplicate txid error, got: {err}"
        );
    }

    #[test]
    fn duplicate_txid_within_group_rejected() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(52);
        let (receiver, _) = test_keypair(53);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        // Build a single transaction and submit it twice in the same group.
        // Both copies are identical so they have the same txid. (A real group:
        // go rejects ungrouped transactions submitted together before any
        // duplicate is looked for.)
        let mut stx = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        stx.txn.group =
            algo_validate::rules::compute_group_id(&[stx.txn.clone(), stx.txn.clone()]).0;
        stx.sig = sign_txn(&stx.txn, &key);
        let err = eval.transaction_group(&[stx.clone(), stx]).unwrap_err();
        // go v5.1 `checkTxnGroupID` (verify.TxnGroup) refuses the repeat before
        // any per-member `checkDup` would find it in the group.
        assert!(
            err.to_string()
                .contains("transactionGroup: duplicate transaction: [1] repeats [0]"),
            "expected intra-group duplicate txid error, got: {err}"
        );
    }

    /// go's `TestTxnGroupRejectsDuplicateTxid` (verifiedTxnCache_test.go): a
    /// group repeating a transaction, whose group ID commits to both
    /// occurrences, is a `TxGroupMalformedError` for duplicates, and nothing
    /// from the failed group reaches the verified-group cache.
    #[test]
    fn a_duplicate_group_is_rejected_and_never_cached() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(56);
        let (receiver, _) = test_keypair(57);
        let cache = Arc::new(algo_validate::VerifiedTransactionCache::new(16));
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);
        eval.verified_txn_cache = Some(cache.clone());

        let mut stx = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        stx.txn.group =
            algo_validate::rules::compute_group_id(&[stx.txn.clone(), stx.txn.clone()]).0;
        stx.sig = sign_txn(&stx.txn, &key);
        let err = eval
            .transaction_group(&[stx.clone(), stx.clone()])
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("transactionGroup: duplicate transaction: [1] repeats [0]"),
            "{err}"
        );
        let context = cache_context(&eval);
        assert_eq!(
            cache
                .get_unverified_transaction_groups(&[vec![stx.clone(), stx]], &context)
                .len(),
            1,
            "nothing from the failed group may reach the cache"
        );
    }

    #[test]
    fn duplicate_lease_within_group_rejected() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(54);
        let (receiver, _) = test_keypair(55);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        let lease = [0xFF; 32];

        // Two transactions from the same sender with the same lease but
        // different notes (so they have different txids).
        let mut stx1 = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        stx1.txn.lease = lease;
        stx1.txn.note = ByteBuf::from(vec![0x01]);
        stx1.sig = sign_txn(&stx1.txn, &key);

        let mut stx2 = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        stx2.txn.lease = lease;
        stx2.txn.note = ByteBuf::from(vec![0x02]);
        let gid = algo_validate::rules::compute_group_id(&[stx1.txn.clone(), stx2.txn.clone()]).0;
        stx1.txn.group = gid;
        stx2.txn.group = gid;
        stx1.sig = sign_txn(&stx1.txn, &key);
        stx2.sig = sign_txn(&stx2.txn, &key);

        let err = eval.transaction_group(&[stx1, stx2]).unwrap_err();
        assert!(
            err.to_string().contains("using an overlapping lease"),
            "expected intra-group duplicate lease error, got: {err}"
        );
    }

    // ====================================================================
    // 6. Balance / min-balance tests
    // ====================================================================

    #[test]
    fn insufficient_balance_rejected() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(60);
        let (receiver, _) = test_keypair(61);
        // Sender only has 500 microAlgos — not enough for fee(1000) + amount(100)
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 500)]);

        let stx = make_signed_pay(&key, &sender, &receiver, 100, 1000, 100);
        let err = eval.transaction_group(&[stx]).unwrap_err();
        // go: `ledgercore.OverspendError` (issue #1979); the 500 microAlgos do
        // not even cover the 1000 fee, so the fee move is what overspends
        assert!(
            err.to_string().contains(": overspend (account ")
                && err.to_string().ends_with(", tried to spend 1mA)"),
            "expected overspend of the fee, got: {err}"
        );
    }

    #[test]
    fn sender_below_min_balance_rejected() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(62);
        let (receiver, _) = test_keypair(63);
        // Sender has exactly min_balance + fee + amount — after deduction they'd
        // have amount=0 left. Let's set them up so they'd have a few uAlgos left
        // but below min_balance.
        // fee=1000, amount=0 -> sender_after = balance - 1000
        // We want: 0 < sender_after < min_balance
        // So balance = 1000 + 50_000 = 51_000, sender_after = 50_000 < 100_000
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 51_000)]);

        let stx = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        let txid = algo_codec::compute_txn_id(&stx.txn);
        let err = eval.transaction_group(&[stx]).unwrap_err();
        // go: `ledgercore.MinBalanceError` behind the `transaction <txid>:` frame
        assert_eq!(
            err.to_string(),
            format!(
                "transaction {txid}: account {sender} balance 50000 below min 100000 (0 assets)"
            )
        );
        assert!(matches!(
            err,
            algo_error::AlgoError::Rejected {
                class: algo_error::RejectClass::Framed(algo_error::FramedKind::MinBalance),
                ..
            }
        ));
    }

    #[test]
    fn close_remainder_zeros_sender_and_credits_close_addr() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(64);
        let (receiver, _) = test_keypair(65);
        let (close_addr, _) = test_keypair(66);
        // Sender: 1_000_000, fee=1000, amount=200_000
        // After cost: 1_000_000 - 1000 - 200_000 = 799_000
        // Close: sender -> 0, close_addr gets 799_000
        let initial_close_balance = 500_000u64;
        let initial_receiver_balance = 100_000u64;
        let mut eval = make_evaluator(
            &ledger,
            &params,
            100,
            &[
                (sender, 1_000_000),
                (receiver, initial_receiver_balance),
                (close_addr, initial_close_balance),
            ],
        );

        let mut stx = make_signed_pay(&key, &sender, &receiver, 200_000, 1000, 100);
        stx.txn.close_remainder_to = close_addr;
        stx.sig = sign_txn(&stx.txn, &key);

        assert!(eval.transaction_group(&[stx]).is_ok());

        // Verify sender is zero (closed)
        assert_eq!(eval.effective_balance(&sender), 0);
        // Verify close_addr got the remainder
        // sender_after_cost = 1_000_000 - 1000 - 200_000 = 799_000
        // close_addr = 500_000 + 799_000 = 1_299_000
        assert_eq!(
            eval.effective_balance(&close_addr),
            initial_close_balance + (1_000_000 - 1000 - 200_000)
        );
        // Verify receiver got the amount
        assert_eq!(
            eval.effective_balance(&receiver),
            initial_receiver_balance + 200_000
        );
    }

    #[test]
    fn cross_group_receiver_can_spend() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender_a, key_a) = test_keypair(70);
        let (sender_b, key_b) = test_keypair(71);
        let (receiver, _) = test_keypair(72);
        // sender_a has 1M, sender_b has 0
        // Group 1: A sends 500_000 to B
        // Group 2: B sends 100_000 to receiver (needs balance from group 1)
        let mut eval = make_evaluator(
            &ledger,
            &params,
            100,
            &[
                (sender_a, 1_000_000),
                (sender_b, 200_000), // needs min balance + fee
            ],
        );

        // Group 1: A -> B for 500_000
        let stx1 = make_signed_pay(&key_a, &sender_a, &sender_b, 500_000, 1000, 100);
        assert!(eval.transaction_group(&[stx1]).is_ok());

        // Group 2: B -> receiver for 100_000 (B should have 200_000 + 500_000 = 700_000 now)
        let stx2 = make_signed_pay(&key_b, &sender_b, &receiver, 100_000, 1000, 100);
        assert!(
            eval.transaction_group(&[stx2]).is_ok(),
            "receiver from group 1 should be able to spend in group 2"
        );

        // B's balance: 700_000 - 100_000 - 1000 = 599_000
        assert_eq!(eval.effective_balance(&sender_b), 599_000);
    }

    // ====================================================================
    // 7. COW rollback test (rejected group doesn't corrupt overlay)
    // ====================================================================

    #[test]
    fn rejected_group_does_not_corrupt_overlay() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(80);
        let (receiver, _) = test_keypair(81);
        // Give sender enough for one group but the second would drop below min balance
        // after the first. The second group should fail min-balance check and
        // the overlay should be rolled back.
        //
        // Balance: 200_000. min_balance = 100_000.
        // Group 1: fee=1000, amount=0 -> sender=199_000 (ok, above min_balance)
        // Group 2 (will fail): fee=1000, amount=99_000 -> sender=99_000 (below min_balance!)
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 200_000)]);

        // Group 1 succeeds
        let stx1 = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        assert!(eval.transaction_group(&[stx1]).is_ok());
        assert_eq!(eval.effective_balance(&sender), 199_000);

        // Group 2 should fail (would put sender at 99_000 < 100_000)
        // Use a different note to avoid duplicate txid
        let stx2_txn = Transaction {
            txn_type: TxnType::Pay,
            sender,
            receiver,
            amount: 99_000,
            fee: 1000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            note: ByteBuf::from(vec![0x01]),
            ..Default::default()
        };
        let sig2 = sign_txn(&stx2_txn, &key);
        let stx2 = SignedTransaction {
            txn: stx2_txn,
            sig: sig2,
            ..Default::default()
        };
        let txid2 = algo_codec::compute_txn_id(&stx2.txn);
        let err = eval.transaction_group(&[stx2]).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "transaction {txid2}: account {sender} balance 99000 below min 100000 (0 assets)"
            )
        );

        // After rollback, sender balance should still be 199_000 (from group 1)
        assert_eq!(
            eval.effective_balance(&sender),
            199_000,
            "overlay should be rolled back after rejected group"
        );

        // And we should be able to do a valid group 3
        let stx3_txn = Transaction {
            txn_type: TxnType::Pay,
            sender,
            receiver,
            amount: 0,
            fee: 1000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            note: ByteBuf::from(vec![0x02]),
            ..Default::default()
        };
        let sig3 = sign_txn(&stx3_txn, &key);
        let stx3 = SignedTransaction {
            txn: stx3_txn,
            sig: sig3,
            ..Default::default()
        };
        assert!(eval.transaction_group(&[stx3]).is_ok());
        assert_eq!(eval.effective_balance(&sender), 198_000);
    }

    // ====================================================================
    // 8. Exact byte counting / block size limit tests
    // ====================================================================

    #[test]
    fn block_byte_limit_enforced() {
        let ledger = test_ledger();
        let mut params = v41_params();
        // Set a very small block byte limit to force rejection
        params.max_txn_bytes_per_block = 50;
        let (sender, key) = test_keypair(90);
        let (receiver, _) = test_keypair(91);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        // A normal pay txn will be >50 bytes in STIB encoding
        let stx = make_signed_pay(&key, &sender, &receiver, 100, 1000, 100);
        let err = eval.transaction_group(&[stx]).unwrap_err();
        assert!(
            err.to_string()
                .contains("block does not have space for transaction"),
            "expected go's ErrNoSpace, got: {err}"
        );
    }

    #[test]
    fn second_group_exceeds_byte_limit() {
        let ledger = test_ledger();
        let mut params = v41_params();
        let (sender, key) = test_keypair(92);
        let (receiver, _) = test_keypair(93);

        // First, figure out how big a single STIB is (amount=0 avoids receiver min-balance)
        let stx = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        let stib_size = algo_codec::canonical_encode_signed_txn_in_block(&stx).len();

        // Set limit so first txn fits but second doesn't
        params.max_txn_bytes_per_block = (stib_size + 10) as u64;
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        // First group fits
        let stx1 = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        assert!(eval.transaction_group(&[stx1]).is_ok());

        // Second group should exceed
        let stx2_txn = Transaction {
            txn_type: TxnType::Pay,
            sender,
            receiver,
            amount: 0,
            fee: 1000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            note: ByteBuf::from(vec![0x01]),
            ..Default::default()
        };
        let sig2 = sign_txn(&stx2_txn, &key);
        let stx2 = SignedTransaction {
            txn: stx2_txn,
            sig: sig2,
            ..Default::default()
        };
        let err = eval.transaction_group(&[stx2]).unwrap_err();
        assert!(
            err.to_string()
                .contains("block does not have space for transaction"),
            "expected go's ErrNoSpace, got: {err}"
        );
    }

    // ====================================================================
    // 9. Merkle commitment tests
    // ====================================================================

    #[test]
    fn generate_block_with_payset_computes_txn_commitment() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(100);
        let (receiver, _) = test_keypair(101);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        let stx = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        eval.transaction_group(&[stx]).unwrap();

        let block = eval.generate_block(&[]).unwrap();

        // Payset should be non-empty
        assert_eq!(block.payset.len(), 1);

        // txn_commitment should be non-zero (Merkle root of non-empty payset)
        assert_ne!(
            block.txn_commitment, [0u8; 32],
            "txn_commitment should be non-zero for non-empty payset"
        );

        // Verify it matches the independently computed Merkle root
        let expected = algo_validate::merkle::compute_payset_merkle_root(&block);
        assert_eq!(block.txn_commitment, expected);
    }

    #[test]
    fn generate_block_empty_payset_has_zero_commitment() {
        let ledger = test_ledger();
        let params = v41_params();
        let eval = make_evaluator(&ledger, &params, 100, &[]);

        // Cast to mutable for generate_block
        let mut eval = eval;
        let block = eval.generate_block(&[]).unwrap();

        assert!(block.payset.is_empty());
        assert_eq!(
            block.txn_commitment, [0u8; 32],
            "empty payset should have zero txn_commitment"
        );
    }

    #[test]
    fn generate_block_v41_computes_vector_commitments() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(102);
        let (receiver, _) = test_keypair(103);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        let stx = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        eval.transaction_group(&[stx]).unwrap();

        let block = eval.generate_block(&[]).unwrap();

        assert_ne!(
            block.txn256, [0u8; 32],
            "txn256 should be non-zero for V41 with non-empty payset"
        );
        assert_ne!(
            block.txn512, [0u8; 64],
            "txn512 should be non-zero for V41 with non-empty payset"
        );

        // Verify they match independently computed values
        let expected_256 = algo_validate::merkle::compute_vector_commitment(
            &block,
            algo_validate::merkle::HashAlgo::Sha256,
        );
        assert_eq!(block.txn256.as_slice(), expected_256.as_slice());

        let expected_512 = algo_validate::merkle::compute_vector_commitment(
            &block,
            algo_validate::merkle::HashAlgo::Sha512,
        );
        assert_eq!(block.txn512.as_slice(), expected_512.as_slice());
    }

    #[test]
    fn generate_block_old_protocol_skips_vector_commitments() {
        let ledger = test_ledger();
        // Use v30 params — no vector commitments
        let v30_proto = algo_types::consensus::CONSENSUS_V30;
        let params = consensus_params_for_version(v30_proto).unwrap();
        let (sender, key) = test_keypair(104);
        let (receiver, _) = test_keypair(105);

        let mut eval = SimpleBlockEvaluator {
            traced: None,
            hdr: BlockHeader {
                round: Round(100),
                genesis_id: "test-v1".to_string(),
                genesis_hash: [0xAA; 32],
                current_protocol: v30_proto.to_string(),
                ..Default::default()
            },
            consensus_params: params.clone(),
            included_txns: Vec::new(),
            txn_bytes: 0,
            max_txn_bytes: params.max_txn_bytes_per_block as usize,
            ledger: ledger.clone(),
            snapshot: LedgerSnapshot {
                accounts: {
                    let mut m = HashMap::new();
                    m.insert(
                        sender,
                        Some(algo_types::AccountData {
                            micro_algos: 10_000_000,
                            ..Default::default()
                        }),
                    );
                    m
                },
                snapshot_round: Round(0),
                read_snapshot: None,
            },
            overlay: CowOverlay::new(),
            fees_collected: 0,
            verified_txn_cache: None,
            exec: None,
        };

        let stx = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        eval.transaction_group(&[stx]).unwrap();

        let block = eval.generate_block(&[]).unwrap();

        assert_eq!(block.txn256, [0u8; 32], "v30 should not compute txn256");
        assert_eq!(block.txn512, [0u8; 64], "v30 should not compute txn512");
    }

    // ====================================================================
    // 10. Evaluator round and pay_set_size
    // ====================================================================

    #[test]
    fn evaluator_round_and_pay_set_size() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(110);
        let (receiver, _) = test_keypair(111);
        let mut eval = make_evaluator(&ledger, &params, 42, &[(sender, 10_000_000)]);

        assert_eq!(eval.round(), Round(42));
        assert_eq!(eval.pay_set_size(), 0);

        let stx = make_signed_pay(&key, &sender, &receiver, 0, 1000, 42);
        eval.transaction_group(&[stx]).unwrap();

        assert_eq!(eval.pay_set_size(), 1);
    }

    // ====================================================================
    // 11. STIB genesis field stripping
    // ====================================================================

    #[test]
    fn transaction_group_strips_genesis_fields() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(120);
        let (receiver, _) = test_keypair(121);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        let stx = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        // Pre-check: the txn has genesis fields set
        assert_eq!(stx.txn.genesis_id, "test-v1");
        assert_eq!(stx.txn.genesis_hash, [0xAA; 32]);

        eval.transaction_group(&[stx]).unwrap();

        // After inclusion, the included_txns should have genesis fields stripped
        // (STIB format). Generate the block to access them.
        let block = eval.generate_block(&[]).unwrap();
        let stib = &block.payset[0];
        assert!(
            stib.txn.genesis_id.is_empty(),
            "STIB should have genesis_id stripped"
        );
        assert_eq!(
            stib.txn.genesis_hash, [0u8; 32],
            "STIB should have genesis_hash zeroed"
        );
        assert!(stib.has_genesis_id, "STIB should set has_genesis_id flag");
    }

    /// Issue #1745 (supersedes the #1727 "reset leaked flags" tolerance): go's
    /// `SignedTxn` has no `hgi`/`hgh`, so a flagged group is not normalised
    /// and proposed -- the evaluator, the sink every admission path funnels
    /// through, fails closed with the same "Unknown field" answer the
    /// ingress boundaries give (`reject_in_block_flags`). Nothing flagged is
    /// ever admitted, so the proposed payset can never carry a leaked flag.
    #[test]
    fn evaluator_rejects_leaked_in_block_flags_instead_of_normalising() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(124);
        let (receiver, _) = test_keypair(125);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);
        for (hgi, hgh, field) in [
            (true, true, "hgh"),
            (true, false, "hgi"),
            (false, true, "hgh"),
        ] {
            let mut stx = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
            stx.has_genesis_id = hgi;
            stx.has_genesis_hash = hgh;
            let err = eval
                .transaction_group(std::slice::from_ref(&stx))
                .unwrap_err();
            assert!(
                err.to_string()
                    .contains(&format!("txn 0: Unknown field: {field}")),
                "{err}"
            );
            assert!(eval.validate_group_stateless_inner(&[stx], false).is_err());
            assert_eq!(eval.pay_set_size(), 0, "never reaches a proposal");
        }
        // The same txn without flags is fine and proposes a valid block.
        let stx = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        eval.transaction_group(&[stx]).unwrap();
        let block = eval.generate_block(&[]).unwrap();
        assert!(block.payset[0].has_genesis_id);
        assert!(!block.payset[0].has_genesis_hash);
        let result = validate_proposal(&block);
        assert!(result.is_valid, "{:?}", result.errors);
    }

    /// `validate_block` over a block this evaluator proposed, with the
    /// evaluator's own header genesis id/hash as the expected network.
    fn validate_proposal(block: &algo_types::Block) -> algo_validate::block::BlockValidationResult {
        algo_validate::block::validate_block(block, None, "test-v1", &[0xAA; 32], None)
    }

    /// Round-2 review of #1727: go's `SignedTxn` has no `hgi`/`hgh`
    /// (`data/transactions/signedtxn.go`: only `SignedTxnInBlock` carries
    /// them), so a client-supplied flag must be ignored at admission. A txn
    /// signed over gen="test-v1" but submitted with gen omitted and hgi=true
    /// must fail its signature check here, not get its gen restored from the
    /// header, admitted, and then proposed in a block whose stripped form
    /// (gen="", hgi=false) no longer verifies.
    #[test]
    fn admission_rejects_gen_omitted_with_leaked_hgi() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(128);
        let (receiver, _) = test_keypair(129);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);
        let mut stx = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        stx.txn.genesis_id = String::new();
        stx.has_genesis_id = true;
        assert!(eval
            .validate_group_stateless_inner(std::slice::from_ref(&stx), false)
            .is_err());
        assert!(eval.transaction_group(&[stx]).is_err());
        assert_eq!(eval.pay_set_size(), 0, "must never reach a proposal");
    }

    #[test]
    fn correct_submission_proposes_block_that_validates() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(130);
        let (receiver, _) = test_keypair(131);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);
        let stx = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        eval.transaction_group(&[stx]).unwrap();
        let block = eval.generate_block(&[]).unwrap();
        let result = validate_proposal(&block);
        assert!(result.is_valid, "{:?}", result.errors);
    }

    /// An empty-`gen` txn is proposed without `hgi` (an empty `gen` is a
    /// legitimate, distinct state), and the same txn carrying a leaked `hgi`
    /// is rejected at admission (issue #1745).
    #[test]
    fn empty_gen_txn_is_proposed_without_hgi_and_leaked_hgi_is_rejected() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(126);
        let (receiver, _) = test_keypair(127);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);
        let mut txn = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100).txn;
        txn.genesis_id = String::new();
        let sig = sign_txn(&txn, &key);
        let leaked = SignedTransaction {
            txn: txn.clone(),
            sig,
            has_genesis_id: true,
            ..Default::default()
        };
        assert!(eval.transaction_group(&[leaked]).is_err());
        let stx = SignedTransaction {
            txn,
            sig,
            ..Default::default()
        };
        eval.transaction_group(&[stx]).unwrap();
        let block = eval.generate_block(&[]).unwrap();
        assert!(!block.payset[0].has_genesis_id);
        let result = validate_proposal(&block);
        assert!(result.is_valid, "{:?}", result.errors);
    }

    /// The overlay records the txid the block will carry, so a second copy
    /// of the same txn is a duplicate across groups; a copy carrying a leaked
    /// flag is rejected before it can be mistaken for a distinct txn.
    #[test]
    fn duplicate_txn_is_rejected_across_groups_and_flagged_copy_is_unknown_field() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(132);
        let (receiver, _) = test_keypair(133);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);
        let mut txn = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100).txn;
        txn.genesis_id = String::new();
        let sig = sign_txn(&txn, &key);
        let stx = SignedTransaction {
            txn,
            sig,
            ..Default::default()
        };
        eval.transaction_group(std::slice::from_ref(&stx)).unwrap();
        let err = eval
            .transaction_group(std::slice::from_ref(&stx))
            .unwrap_err();
        assert!(
            err.to_string().contains("transaction already in ledger"),
            "{err}"
        );
        let flagged = SignedTransaction {
            has_genesis_id: true,
            ..stx
        };
        let err = eval.transaction_group(&[flagged]).unwrap_err();
        assert!(err.to_string().contains("Unknown field: hgi"), "{err}");
        assert_eq!(eval.pay_set_size(), 1);
    }

    /// Round-3 review of #1727: the proposer's strip rule is derived from the
    /// resolved consensus params, so on a pre-v11 protocol (no
    /// `SupportSignedTxnInBlock`) it copies the txn untouched like go's
    /// `EncodeSignedTxn`.
    #[test]
    fn proposer_does_not_strip_on_pre_v11_protocol() {
        let ledger = test_ledger();
        let params = consensus_params_for_version(algo_types::consensus::CONSENSUS_V10).unwrap();
        assert!(!params.support_signed_txn_in_block);
        let (sender, key) = test_keypair(134);
        let (receiver, _) = test_keypair(135);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);
        eval.hdr.current_protocol = algo_types::consensus::CONSENSUS_V10.to_string();
        let mut txn = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100).txn;
        txn.genesis_hash = [0u8; 32]; // v10: no genesis hash support
        let sig = sign_txn(&txn, &key);
        let stx = SignedTransaction {
            txn,
            sig,
            ..Default::default()
        };
        eval.transaction_group(&[stx]).unwrap();
        let stib = &eval.included_txns[0];
        assert_eq!(
            stib.txn.genesis_id, "test-v1",
            "pre-v11: txn copied untouched"
        );
        assert!(!stib.has_genesis_id);
        assert!(!stib.has_genesis_hash);
        // go has no commitment to a payset before v11, so no such block either.
        let err = eval.generate_block(&[]).unwrap_err();
        assert_eq!(err.to_string(), "unsupported payset commit type 0");
    }

    /// Mirrors go-algorand's `TestEncodeDecodeSignedTxn`
    /// (`data/bookkeeping/block_test.go`): a signed txn whose genesis_id and
    /// genesis_hash match the block header must round-trip byte-for-byte
    /// through the STIB strip (`transaction_group`/`generate_block`) and
    /// restore (`restore_genesis_fields`) cycle -- not just have the flag set
    /// (already covered by `transaction_group_strips_genesis_fields` above),
    /// but actually reconstruct the exact original `Transaction`.
    #[test]
    fn strip_and_restore_genesis_fields_round_trips_original_txn() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(122);
        let (receiver, _) = test_keypair(123);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        let stx = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        let original_txn = stx.txn.clone();
        let original_sig = stx.sig;

        eval.transaction_group(&[stx]).unwrap();
        let block = eval.generate_block(&[]).unwrap();

        // Sanity: the STIB really did strip the genesis fields (same
        // precondition `transaction_group_strips_genesis_fields` checks).
        let mut restored = block.payset[0].clone();
        assert!(restored.txn.genesis_id.is_empty());
        assert_eq!(restored.txn.genesis_hash, [0u8; 32]);

        eval.restore_genesis_fields(&mut restored);

        assert_eq!(
            restored.txn, original_txn,
            "restoring genesis fields from a STIB must reproduce the exact original \
             transaction, matching go's `require.Equal(t, tx, t2)`"
        );
        assert_eq!(
            restored.sig, original_sig,
            "restoring genesis fields must not disturb the signature"
        );
    }

    // ====================================================================
    // 12. Multi-transaction group test (T1)
    // ====================================================================

    #[test]
    fn multi_txn_group_accepted_and_included() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender_a, key_a) = test_keypair(130);
        let (sender_b, key_b) = test_keypair(131);
        let (receiver, _) = test_keypair(132);
        let mut eval = make_evaluator(
            &ledger,
            &params,
            100,
            &[
                (sender_a, 10_000_000),
                (sender_b, 10_000_000),
                (receiver, 100_000),
            ],
        );

        // Build two transactions that will form a group.
        let mut txn_a = Transaction {
            txn_type: TxnType::Pay,
            sender: sender_a,
            receiver,
            amount: 1_000,
            fee: 1_000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            ..Default::default()
        };
        let mut txn_b = Transaction {
            txn_type: TxnType::Pay,
            sender: sender_b,
            receiver,
            amount: 2_000,
            fee: 1_000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            ..Default::default()
        };

        // Compute group ID (compute_group_id zeroes the group field internally).
        let group_id = algo_validate::rules::compute_group_id(&[txn_a.clone(), txn_b.clone()]);
        txn_a.group = *group_id.as_bytes();
        txn_b.group = *group_id.as_bytes();

        // Sign both transactions (with group field set).
        let sig_a = sign_txn(&txn_a, &key_a);
        let sig_b = sign_txn(&txn_b, &key_b);
        let stx_a = SignedTransaction {
            txn: txn_a,
            sig: sig_a,
            ..Default::default()
        };
        let stx_b = SignedTransaction {
            txn: txn_b,
            sig: sig_b,
            ..Default::default()
        };

        // Submit as a single group of 2 transactions.
        assert!(
            eval.transaction_group(&[stx_a, stx_b]).is_ok(),
            "multi-txn group should be accepted"
        );

        // Both should appear in the block payset.
        let block = eval.generate_block(&[]).unwrap();
        assert_eq!(
            block.payset.len(),
            2,
            "block should contain both transactions from the group"
        );
    }

    /// Issue #1034 / parity with go-algorand's `TestGroupTransactions`
    /// (`test/e2e-go/features/transactions/group_test.go`): sign `txn_a` +
    /// `txn_b` as a genuine 2-member atomic group (`Group` field stamped
    /// with the hash over `[txn_a, txn_b]`), then submit `stx_a` **alone**
    /// through the same pool-admission path (`SimpleBlockEvaluator::
    /// transaction_group` -> `validate_group_stateless_inner`) that
    /// `POST /v2/transactions` (dev mode) uses. go-algorand rejects this
    /// with a group-ID mismatch -- the hash recomputed over the submitted
    /// slice `[stx_a]` alone doesn't match the stamped 2-element hash.
    /// Before the fix for #1034, `validate_group_stateless_inner`'s step 3
    /// used the lenient (block-replay) `validate_transaction_group`, which
    /// unconditionally skips validation for any submitted group with fewer
    /// than 2 members -- wrongly accepting this escaped single-member
    /// group.
    #[test]
    fn escaped_single_member_of_real_group_rejected_on_submission() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender_a, key_a) = test_keypair(140);
        let (sender_b, key_b) = test_keypair(141);
        let (receiver, _) = test_keypair(142);
        let mut eval = make_evaluator(
            &ledger,
            &params,
            100,
            &[
                (sender_a, 10_000_000),
                (sender_b, 10_000_000),
                (receiver, 100_000),
            ],
        );

        let mut txn_a = Transaction {
            txn_type: TxnType::Pay,
            sender: sender_a,
            receiver,
            amount: 1_000,
            fee: 1_000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            ..Default::default()
        };
        let mut txn_b = Transaction {
            txn_type: TxnType::Pay,
            sender: sender_b,
            receiver,
            amount: 2_000,
            fee: 1_000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            ..Default::default()
        };

        let group_id = algo_validate::rules::compute_group_id(&[txn_a.clone(), txn_b.clone()]);
        txn_a.group = *group_id.as_bytes();
        txn_b.group = *group_id.as_bytes();

        let sig_a = sign_txn(&txn_a, &key_a);
        let _sig_b = sign_txn(&txn_b, &key_b);
        let stx_a = SignedTransaction {
            txn: txn_a,
            sig: sig_a,
            ..Default::default()
        };

        // Submit stx_a ALONE -- its sibling txn_b was never submitted.
        let err = eval
            .transaction_group(&[stx_a])
            .expect_err("a lone member of a real 2-member atomic group must be rejected");
        assert!(
            err.to_string()
                .contains("transactionGroup: incomplete group: "),
            "expected go's incomplete-group rejection, got: {err}"
        );
    }

    // ====================================================================
    // 13. Header field propagation test (T3)
    // ====================================================================

    #[test]
    fn generate_block_propagates_all_header_fields() {
        let ledger = test_ledger();
        let params = v41_params();

        // Set distinctive values on the header fields that H2 was dropping.
        let fee_sink = Address([0x11; 32]);
        let rewards_pool = Address([0x22; 32]);
        let proposer = Address([0x33; 32]);
        // The ledger tip is the evaluator's base round (hdr.round - 1).
        ledger.lock().unwrap().set_current_round(Round(499));
        ledger.lock().unwrap().set_account(
            &fee_sink,
            AccountData {
                micro_algos: 1_000_000,
                ..Default::default()
            },
        );

        let mut eval = SimpleBlockEvaluator {
            traced: None,
            hdr: BlockHeader {
                round: Round(500),
                genesis_id: "test-v1".to_string(),
                genesis_hash: [0xAA; 32],
                current_protocol: CONSENSUS_V41.to_string(),
                fee_sink,
                rewards_pool,
                proposer,
                rewards_level: 42,
                rewards_rate: 100,
                rewards_residue: 7,
                rewards_recalculation_round: Round(1000),
                bonus: 99,
                proposer_payout: 6789,
                ..Default::default()
            },
            consensus_params: params.clone(),
            included_txns: Vec::new(),
            txn_bytes: 0,
            max_txn_bytes: params.max_txn_bytes_per_block as usize,
            ledger: ledger.clone(),
            snapshot: LedgerSnapshot {
                accounts: HashMap::new(),
                snapshot_round: Round(0),
                read_snapshot: None,
            },
            overlay: CowOverlay::new(),
            fees_collected: 12345,
            verified_txn_cache: None,
            exec: None,
        };

        let block = eval.generate_block(&[]).unwrap();

        // Verify all header fields were propagated to the generated block.
        assert_eq!(block.fee_sink, fee_sink, "fee_sink should be propagated");
        assert_eq!(
            block.rewards_pool, rewards_pool,
            "rewards_pool should be propagated"
        );
        assert_eq!(block.proposer, proposer, "proposer should be propagated");
        assert_eq!(
            block.rewards_level, 42,
            "rewards_level should be propagated"
        );
        assert_eq!(block.rewards_rate, 100, "rewards_rate should be propagated");
        assert_eq!(
            block.rewards_residue, 7,
            "rewards_residue should be propagated"
        );
        assert_eq!(
            block.rewards_recalculation_round,
            Round(1000),
            "rewards_recalculation_round should be propagated"
        );
        assert_eq!(block.bonus, 99, "bonus should be propagated");
        assert_eq!(
            block.fees_collected, 12345,
            "fees_collected should be propagated"
        );
        // Issue #1794: the payout is recomputed from the block (go
        // `proposerPayout()`), not copied from the template header:
        // floor(50% of 12345) + bonus 99, within the sink's available balance.
        assert_eq!(
            block.proposer_payout, 6_271,
            "proposer_payout is derived from fees_collected and bonus"
        );
    }

    // ====================================================================
    // 14. Effective min-balance tests
    // ====================================================================

    #[test]
    fn effective_min_balance_base_account() {
        let params = v41_params();
        let acct = AccountData::default();
        // Base account with no assets/apps should have just the base min_balance.
        assert_eq!(effective_min_balance(&acct, &params), params.min_balance);
    }

    #[test]
    fn effective_min_balance_with_assets() {
        let params = v41_params();
        let acct = AccountData {
            micro_algos: 1_000_000,
            total_assets_opted_in: 3,
            ..Default::default()
        };
        // base + 3 * min_balance for assets
        let expected = params.min_balance + 3 * params.min_balance;
        assert_eq!(effective_min_balance(&acct, &params), expected);
    }

    #[test]
    fn effective_min_balance_with_apps_and_schema() {
        let params = v41_params();
        let acct = AccountData {
            micro_algos: 10_000_000,
            total_created_apps: 2,
            total_apps_opted_in: 1,
            total_extra_app_pages: 3,
            total_app_schema: algo_types::StateSchema {
                num_uint: 4,
                num_byte_slice: 2,
            },
            ..Default::default()
        };
        // base
        let mut expected = params.min_balance;
        // created apps: 2 * app_flat_params_min_balance
        expected += 2 * params.app_flat_params_min_balance;
        // opted-in apps: 1 * app_flat_opt_in_min_balance
        expected += params.app_flat_opt_in_min_balance;
        // schema entries: (4+2) * schema_min_balance_per_entry
        expected += 6 * params.schema_min_balance_per_entry;
        // schema uints: 4 * schema_uint_min_balance
        expected += 4 * params.schema_uint_min_balance;
        // schema bytes: 2 * schema_bytes_min_balance
        expected += 2 * params.schema_bytes_min_balance;
        // extra pages: 3 * app_flat_params_min_balance
        expected += 3 * params.app_flat_params_min_balance;
        assert_eq!(effective_min_balance(&acct, &params), expected);
    }

    #[test]
    fn effective_min_balance_with_boxes() {
        let params = v41_params();
        let acct = AccountData {
            micro_algos: 10_000_000,
            total_boxes: 5,
            total_box_bytes: 1000,
            ..Default::default()
        };
        let expected = params.min_balance
            + 5 * params.box_flat_min_balance
            + 1000 * params.box_byte_min_balance;
        assert_eq!(effective_min_balance(&acct, &params), expected);
    }

    #[test]
    fn min_balance_check_uses_effective_min_balance() {
        // An account with 3 asset opt-ins has an effective min balance of
        // 100_000 + 3 * 100_000 = 400_000. A transaction that would leave
        // the account with 300_000 should be rejected even though 300_000
        // exceeds the base min_balance of 100_000.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(140);
        let (receiver, _) = test_keypair(141);

        let sender_acct = AccountData {
            micro_algos: 500_000,
            total_assets_opted_in: 3,
            ..Default::default()
        };

        let mut eval =
            make_evaluator_with_accounts(&ledger, &params, 100, &[], &[(sender, sender_acct)]);

        // fee=1000, amount=199_000 -> sender after = 500_000 - 200_000 = 300_000
        // effective min balance = 100_000 + 3*100_000 = 400_000
        // 300_000 < 400_000 -> should be rejected
        let stx = make_signed_pay(&key, &sender, &receiver, 199_000, 1000, 100);
        let txid = algo_codec::compute_txn_id(&stx.txn);
        let err = eval.transaction_group(&[stx]).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "transaction {txid}: account {sender} balance 300000 below min 400000 (3 assets)"
            )
        );
    }

    #[test]
    fn account_with_assets_above_effective_min_accepted() {
        // Same as above but leaving enough balance above effective min.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(142);
        let (receiver, _) = test_keypair(143);

        let sender_acct = AccountData {
            micro_algos: 1_000_000,
            total_assets_opted_in: 3,
            ..Default::default()
        };

        let mut eval =
            make_evaluator_with_accounts(&ledger, &params, 100, &[], &[(sender, sender_acct)]);

        // fee=1000, amount=0 -> sender after = 999_000
        // effective min balance = 100_000 + 3*100_000 = 400_000
        // 999_000 >= 400_000 -> should be accepted
        let stx = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        assert!(
            eval.transaction_group(&[stx]).is_ok(),
            "account with assets above effective min balance should be accepted"
        );
    }

    // ====================================================================
    // 15. FeeSink balance tracking tests
    // ====================================================================

    #[test]
    fn fee_sink_credited_after_transaction() {
        let ledger = test_ledger();
        let params = v41_params();
        let fee_sink = Address([0xFE; 32]);
        let (sender, key) = test_keypair(150);
        let (receiver, _) = test_keypair(151);

        let mut snapshot = LedgerSnapshot {
            accounts: HashMap::new(),
            snapshot_round: Round(0),
            read_snapshot: None,
        };
        snapshot.accounts.insert(
            sender,
            Some(AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            }),
        );
        // FeeSink starts with 1_000_000
        snapshot.accounts.insert(
            fee_sink,
            Some(AccountData {
                micro_algos: 1_000_000,
                ..Default::default()
            }),
        );

        let mut eval = SimpleBlockEvaluator {
            traced: None,
            hdr: BlockHeader {
                round: Round(100),
                genesis_id: "test-v1".to_string(),
                genesis_hash: [0xAA; 32],
                current_protocol: CONSENSUS_V41.to_string(),
                fee_sink,
                ..Default::default()
            },
            consensus_params: params.clone(),
            included_txns: Vec::new(),
            txn_bytes: 0,
            max_txn_bytes: params.max_txn_bytes_per_block as usize,
            ledger: ledger.clone(),
            snapshot,
            overlay: CowOverlay::new(),
            fees_collected: 0,
            verified_txn_cache: None,
            exec: None,
        };

        // Submit a transaction with fee=2000
        let stx = make_signed_pay(&key, &sender, &receiver, 0, 2000, 100);
        eval.transaction_group(&[stx]).unwrap();

        // FeeSink should have been credited: 1_000_000 + 2000 = 1_002_000
        assert_eq!(
            eval.effective_balance(&fee_sink),
            1_002_000,
            "FeeSink should be credited with the transaction fee"
        );
        assert_eq!(
            eval.fees_collected, 2000,
            "fees_collected should track the running total"
        );
    }

    #[test]
    fn fee_sink_accumulates_across_groups() {
        let ledger = test_ledger();
        let params = v41_params();
        let fee_sink = Address([0xFE; 32]);
        let (sender, key) = test_keypair(152);
        let (receiver, _) = test_keypair(153);

        let mut snapshot = LedgerSnapshot {
            accounts: HashMap::new(),
            snapshot_round: Round(0),
            read_snapshot: None,
        };
        snapshot.accounts.insert(
            sender,
            Some(AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            }),
        );
        snapshot.accounts.insert(
            fee_sink,
            Some(AccountData {
                micro_algos: 0,
                ..Default::default()
            }),
        );

        let mut eval = SimpleBlockEvaluator {
            traced: None,
            hdr: BlockHeader {
                round: Round(100),
                genesis_id: "test-v1".to_string(),
                genesis_hash: [0xAA; 32],
                current_protocol: CONSENSUS_V41.to_string(),
                fee_sink,
                ..Default::default()
            },
            consensus_params: params.clone(),
            included_txns: Vec::new(),
            txn_bytes: 0,
            max_txn_bytes: params.max_txn_bytes_per_block as usize,
            ledger: ledger.clone(),
            snapshot,
            overlay: CowOverlay::new(),
            fees_collected: 0,
            verified_txn_cache: None,
            exec: None,
        };

        // Group 1: fee=1000
        let stx1 = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        eval.transaction_group(&[stx1]).unwrap();

        // Group 2: fee=3000 (different note to get different txid)
        let txn2 = Transaction {
            txn_type: TxnType::Pay,
            sender,
            receiver,
            amount: 0,
            fee: 3000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            note: ByteBuf::from(vec![0x01]),
            ..Default::default()
        };
        let sig2 = sign_txn(&txn2, &key);
        let stx2 = SignedTransaction {
            txn: txn2,
            sig: sig2,
            ..Default::default()
        };
        eval.transaction_group(&[stx2]).unwrap();

        // FeeSink should have accumulated: 0 + 1000 + 3000 = 4000
        assert_eq!(
            eval.effective_balance(&fee_sink),
            4000,
            "FeeSink should accumulate fees across groups"
        );
        assert_eq!(
            eval.fees_collected, 4000,
            "fees_collected should accumulate across groups"
        );
    }

    #[test]
    fn fees_collected_in_generated_block() {
        let ledger = test_ledger();
        let params = v41_params();
        let fee_sink = Address([0xFE; 32]);
        let (sender, key) = test_keypair(154);
        let (receiver, _) = test_keypair(155);

        let mut snapshot = LedgerSnapshot {
            accounts: HashMap::new(),
            snapshot_round: Round(0),
            read_snapshot: None,
        };
        snapshot.accounts.insert(
            sender,
            Some(AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            }),
        );
        snapshot.accounts.insert(
            fee_sink,
            Some(AccountData {
                micro_algos: 0,
                ..Default::default()
            }),
        );

        let mut eval = SimpleBlockEvaluator {
            traced: None,
            hdr: BlockHeader {
                round: Round(100),
                genesis_id: "test-v1".to_string(),
                genesis_hash: [0xAA; 32],
                current_protocol: CONSENSUS_V41.to_string(),
                fee_sink,
                ..Default::default()
            },
            consensus_params: params.clone(),
            included_txns: Vec::new(),
            txn_bytes: 0,
            max_txn_bytes: params.max_txn_bytes_per_block as usize,
            ledger: ledger.clone(),
            snapshot,
            overlay: CowOverlay::new(),
            fees_collected: 0,
            verified_txn_cache: None,
            exec: None,
        };

        let stx = make_signed_pay(&key, &sender, &receiver, 0, 5000, 100);
        eval.transaction_group(&[stx]).unwrap();

        let block = eval.generate_block(&[]).unwrap();
        assert_eq!(
            block.fees_collected, 5000,
            "generated block should contain accumulated fees_collected"
        );
    }

    #[test]
    fn fee_sink_rollback_on_min_balance_violation() {
        // When a group is rejected due to min-balance violation,
        // the fees_collected should be rolled back too.
        let ledger = test_ledger();
        let params = v41_params();
        let fee_sink = Address([0xFE; 32]);
        let (sender, key) = test_keypair(156);
        let (receiver, _) = test_keypair(157);

        let mut snapshot = LedgerSnapshot {
            accounts: HashMap::new(),
            snapshot_round: Round(0),
            read_snapshot: None,
        };
        // Sender has 200_000, min_balance = 100_000
        snapshot.accounts.insert(
            sender,
            Some(AccountData {
                micro_algos: 200_000,
                ..Default::default()
            }),
        );
        snapshot.accounts.insert(
            fee_sink,
            Some(AccountData {
                micro_algos: 0,
                ..Default::default()
            }),
        );

        let mut eval = SimpleBlockEvaluator {
            traced: None,
            hdr: BlockHeader {
                round: Round(100),
                genesis_id: "test-v1".to_string(),
                genesis_hash: [0xAA; 32],
                current_protocol: CONSENSUS_V41.to_string(),
                fee_sink,
                ..Default::default()
            },
            consensus_params: params.clone(),
            included_txns: Vec::new(),
            txn_bytes: 0,
            max_txn_bytes: params.max_txn_bytes_per_block as usize,
            ledger: ledger.clone(),
            snapshot,
            overlay: CowOverlay::new(),
            fees_collected: 0,
            verified_txn_cache: None,
            exec: None,
        };

        // First: a valid group with fee=1000
        let stx1 = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        eval.transaction_group(&[stx1]).unwrap();
        assert_eq!(eval.fees_collected, 1000);

        // Second: a group that will fail min-balance (would leave 99_000 < 100_000)
        let txn2 = Transaction {
            txn_type: TxnType::Pay,
            sender,
            receiver,
            amount: 99_000,
            fee: 1000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            note: ByteBuf::from(vec![0x01]),
            ..Default::default()
        };
        let sig2 = sign_txn(&txn2, &key);
        let stx2 = SignedTransaction {
            txn: txn2,
            sig: sig2,
            ..Default::default()
        };
        assert!(eval.transaction_group(&[stx2]).is_err());

        // fees_collected should be rolled back to 1000 (from the first group only)
        assert_eq!(
            eval.fees_collected, 1000,
            "fees_collected should be rolled back on rejection"
        );
        // FeeSink balance should also be rolled back
        assert_eq!(
            eval.effective_balance(&fee_sink),
            1000,
            "FeeSink balance should be rolled back on rejection"
        );
    }

    // ====================================================================
    // F6. sender == close_remainder_to test
    // ====================================================================

    #[test]
    fn close_remainder_to_self_is_rejected() {
        // `PaymentTxnFields.wellFormed` (go-algorand
        // data/transactions/payment.go) rejects a payment whose
        // close_remainder_to equals its own sender ("transaction cannot
        // close account to its sender"); algod-rust enforces the same rule
        // in `validate_transaction_wellformed` (crates/core/algo-validate/
        // src/rules.rs, added in #837 — see also that crate's
        // `test_payment_close_to_self_rejected`). Such a transaction can
        // therefore never reach the balance-apply layer this test targets.
        //
        // This replaces the former `close_remainder_to_self_zeros_sender`
        // test, which predates #837 and expected the (now provably
        // unreachable) self-close to succeed and zero the sender's
        // balance. The apply-layer close-to-a-third-party path is already
        // covered by `close_remainder_zeros_sender_and_credits_close_addr`.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(200);
        let (receiver, _) = test_keypair(201);
        let mut eval = make_evaluator(
            &ledger,
            &params,
            100,
            &[(sender, 1_000_000), (receiver, 100_000)],
        );

        let mut stx = make_signed_pay(&key, &sender, &receiver, 100_000, 1000, 100);
        stx.txn.close_remainder_to = sender; // close to self: rejected
        stx.sig = sign_txn(&stx.txn, &key);

        let err = eval
            .transaction_group(&[stx])
            .expect_err("close_remainder_to == sender must be rejected");
        assert!(
            err.to_string()
                .contains("cannot close account to its sender"),
            "unexpected error: {err}"
        );
    }

    // ====================================================================
    // F7. sender == fee_sink: fees_collected NOT incremented
    // ====================================================================

    #[test]
    fn sender_is_fee_sink_no_fees_collected_increment() {
        let ledger = test_ledger();
        // The admission path refuses a fee-sink payment under go's special-address
        // rules (issue #2198): with payouts enabled the sink cannot spend at all.
        // Before payouts (v39) it may pay the rewards pool, which keeps this
        // accounting test (go `takeFee`) on a transaction go's WellFormed accepts.
        let params = consensus_params_for_version(algo_types::consensus::CONSENSUS_V39).unwrap();
        // Use a deterministic address as FeeSink. We need the sender to
        // BE the fee_sink address.
        let (fee_sink_addr, fee_sink_key) = test_keypair(210);
        let (receiver, _) = test_keypair(211);

        let mut snapshot = LedgerSnapshot {
            accounts: HashMap::new(),
            snapshot_round: Round(0),
            read_snapshot: None,
        };
        snapshot.accounts.insert(
            fee_sink_addr,
            Some(algo_types::AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            }),
        );
        snapshot.accounts.insert(
            receiver,
            Some(algo_types::AccountData {
                micro_algos: 100_000,
                ..Default::default()
            }),
        );

        let mut eval = SimpleBlockEvaluator {
            traced: None,
            hdr: BlockHeader {
                round: Round(100),
                genesis_id: "test-v1".to_string(),
                genesis_hash: [0xAA; 32],
                current_protocol: algo_types::consensus::CONSENSUS_V39.to_string(),
                fee_sink: fee_sink_addr, // FeeSink IS the sender
                rewards_pool: receiver,  // the one account the sink may pay
                ..Default::default()
            },
            consensus_params: params.clone(),
            included_txns: Vec::new(),
            txn_bytes: 0,
            max_txn_bytes: params.max_txn_bytes_per_block as usize,
            ledger: ledger.clone(),
            snapshot,
            overlay: CowOverlay::new(),
            fees_collected: 0,
            verified_txn_cache: None,
            exec: None,
        };

        // Send a transaction FROM the FeeSink address
        let stx = make_signed_pay(&fee_sink_key, &fee_sink_addr, &receiver, 1000, 1000, 100);
        assert!(
            eval.transaction_group(&[stx]).is_ok(),
            "transaction from FeeSink should succeed"
        );

        // fees_collected should NOT be incremented when sender == FeeSink
        assert_eq!(
            eval.fees_collected, 0,
            "fees_collected should not be incremented when sender is the FeeSink"
        );

        // The fee_sink balance should reflect only the amount debit (1000),
        // NOT the fee debit, because the fee is a self-transfer (no-op).
        // Original: 10_000_000, amount sent: 1000 => expected: 9_999_000
        assert_eq!(
            eval.effective_balance(&fee_sink_addr),
            10_000_000 - 1000, // amount only, fee is self-transfer
            "fee_sink balance should only be debited by the payment amount, not the fee"
        );
    }

    // ====================================================================
    // 16. Rekey / auth-addr validation tests
    // ====================================================================

    /// Helper: build a signed payment txn with a custom auth_addr field.
    /// The transaction is signed by `signer_key` and the `auth_addr` on
    /// the SignedTransaction is set to `auth_addr_opt`.
    fn make_signed_pay_with_auth(
        signer_key: &SigningKey,
        sender: &Address,
        receiver: &Address,
        amount: u64,
        fee: u64,
        round: u64,
        auth_addr_opt: Option<Address>,
    ) -> SignedTransaction {
        let txn = Transaction {
            txn_type: TxnType::Pay,
            sender: *sender,
            receiver: *receiver,
            amount,
            fee,
            first_valid: Round(round),
            last_valid: Round(round + 1000),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            ..Default::default()
        };
        let sig = sign_txn(&txn, signer_key);
        SignedTransaction {
            txn,
            sig,
            auth_addr: auth_addr_opt,
            ..Default::default()
        }
    }

    /// Helper: build a signed payment txn with rekey_to set.
    #[allow(clippy::too_many_arguments)]
    fn make_signed_pay_with_rekey(
        signer_key: &SigningKey,
        sender: &Address,
        receiver: &Address,
        amount: u64,
        fee: u64,
        round: u64,
        auth_addr_opt: Option<Address>,
        rekey_to: Address,
    ) -> SignedTransaction {
        let txn = Transaction {
            txn_type: TxnType::Pay,
            sender: *sender,
            receiver: *receiver,
            amount,
            fee,
            first_valid: Round(round),
            last_valid: Round(round + 1000),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            rekey_to: Some(rekey_to),
            ..Default::default()
        };
        let sig = sign_txn(&txn, signer_key);
        SignedTransaction {
            txn,
            sig,
            auth_addr: auth_addr_opt,
            ..Default::default()
        }
    }

    #[test]
    fn rekey_correct_auth_addr_passes() {
        // Account has been rekeyed in the ledger. Transaction with the
        // correct auth_addr should pass validation.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, _sender_key) = test_keypair(160);
        let (receiver, _) = test_keypair(161);
        let (auth, auth_key) = test_keypair(162);

        // Set up the sender's account with auth_addr pointing to the
        // auth key (simulating a prior rekey).
        let sender_acct = AccountData {
            micro_algos: 10_000_000,
            auth_addr: Some(auth),
            ..Default::default()
        };
        let mut eval =
            make_evaluator_with_accounts(&ledger, &params, 100, &[], &[(sender, sender_acct)]);

        // Transaction is signed by auth_key, auth_addr=Some(auth).
        let stx =
            make_signed_pay_with_auth(&auth_key, &sender, &receiver, 0, 1000, 100, Some(auth));

        assert!(
            eval.transaction_group(&[stx]).is_ok(),
            "rekeyed account with correct auth_addr should be accepted"
        );
    }

    #[test]
    fn rekey_wrong_auth_addr_rejected() {
        // Account has been rekeyed in the ledger. Transaction with the
        // wrong auth_addr (signed by original sender key) should fail.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, sender_key) = test_keypair(163);
        let (receiver, _) = test_keypair(164);
        let (auth, _auth_key) = test_keypair(165);

        // Sender has auth_addr = auth (rekeyed).
        let sender_acct = AccountData {
            micro_algos: 10_000_000,
            auth_addr: Some(auth),
            ..Default::default()
        };
        let mut eval =
            make_evaluator_with_accounts(&ledger, &params, 100, &[], &[(sender, sender_acct)]);

        // Transaction is signed by sender_key (wrong!) with no auth_addr.
        // The authorizer is sender, but the ledger expects auth.
        let stx = make_signed_pay_with_auth(&sender_key, &sender, &receiver, 0, 1000, 100, None);

        let err = eval.transaction_group(&[stx]).unwrap_err();
        assert!(
            err.to_string().contains("should have been authorized by"),
            "expected auth-addr mismatch error, got: {err}"
        );
    }

    #[test]
    fn rekey_missing_auth_addr_rejected() {
        // Account has been rekeyed but the transaction doesn't set
        // auth_addr at all (authorizer = sender, expected = auth).
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, sender_key) = test_keypair(166);
        let (receiver, _) = test_keypair(167);
        let (auth, _) = test_keypair(168);

        let sender_acct = AccountData {
            micro_algos: 10_000_000,
            auth_addr: Some(auth),
            ..Default::default()
        };
        let mut eval =
            make_evaluator_with_accounts(&ledger, &params, 100, &[], &[(sender, sender_acct)]);

        // No auth_addr on the transaction — authorizer defaults to sender.
        let stx = make_signed_pay_with_auth(&sender_key, &sender, &receiver, 0, 1000, 100, None);

        let err = eval.transaction_group(&[stx]).unwrap_err();
        assert!(
            err.to_string().contains("should have been authorized by"),
            "expected auth-addr mismatch error, got: {err}"
        );
    }

    #[test]
    fn non_rekeyed_account_with_auth_addr_rejected() {
        // Account has NOT been rekeyed (auth_addr is None/zero in ledger).
        // Transaction sets auth_addr to some other address — this should fail
        // because the expected authorizer is the sender itself.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, _sender_key) = test_keypair(169);
        let (receiver, _) = test_keypair(170);
        let (other, other_key) = test_keypair(171);

        // Sender has no auth_addr — not rekeyed.
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        // Transaction claims auth_addr = other (wrong!).
        let stx =
            make_signed_pay_with_auth(&other_key, &sender, &receiver, 0, 1000, 100, Some(other));

        let err = eval.transaction_group(&[stx]).unwrap_err();
        assert!(
            err.to_string().contains("should have been authorized by"),
            "expected auth-addr mismatch error, got: {err}"
        );
    }

    #[test]
    fn rekey_to_within_block_affects_subsequent_txn() {
        // Transaction 1: sender rekeys to auth via rekey_to.
        // Transaction 2: sender must now use auth as authorizer.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, sender_key) = test_keypair(172);
        let (receiver, _) = test_keypair(173);
        let (auth, auth_key) = test_keypair(174);

        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        // Txn 1: sender sends a payment and rekeys to auth.
        // Signed by sender_key (no auth_addr set), rekey_to = auth.
        let stx1 =
            make_signed_pay_with_rekey(&sender_key, &sender, &receiver, 0, 1000, 100, None, auth);
        assert!(
            eval.transaction_group(&[stx1]).is_ok(),
            "rekey transaction should succeed"
        );

        // Txn 2: sender sends another payment, now signed by auth_key
        // with auth_addr = auth. This should succeed because the overlay
        // tracks the rekey from txn 1.
        let stx2 =
            make_signed_pay_with_auth(&auth_key, &sender, &receiver, 0, 1000, 100, Some(auth));
        assert!(
            eval.transaction_group(&[stx2]).is_ok(),
            "post-rekey transaction with correct auth should succeed"
        );
    }

    #[test]
    fn rekey_to_within_block_old_key_rejected() {
        // Transaction 1: sender rekeys to auth.
        // Transaction 2: sender tries to use the old key — should fail.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, sender_key) = test_keypair(175);
        let (receiver, _) = test_keypair(176);
        let (auth, _auth_key) = test_keypair(177);

        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        // Txn 1: rekey to auth.
        let stx1 =
            make_signed_pay_with_rekey(&sender_key, &sender, &receiver, 0, 1000, 100, None, auth);
        assert!(
            eval.transaction_group(&[stx1]).is_ok(),
            "rekey transaction should succeed"
        );

        // Txn 2: try to use sender_key (old key, no auth_addr).
        let stx2 = make_signed_pay_with_auth(&sender_key, &sender, &receiver, 0, 1000, 100, None);
        let err = eval.transaction_group(&[stx2]).unwrap_err();
        assert!(
            err.to_string().contains("should have been authorized by"),
            "old key after rekey should be rejected, got: {err}"
        );
    }

    #[test]
    fn rekey_back_to_self_restores_original_key() {
        // Transaction 1: sender rekeys to auth.
        // Transaction 2: sender (signed by auth) rekeys back to self.
        // Transaction 3: sender uses original key — should succeed.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, sender_key) = test_keypair(178);
        let (receiver, _) = test_keypair(179);
        let (auth, auth_key) = test_keypair(180);

        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 10_000_000)]);

        // Txn 1: rekey sender -> auth.
        let stx1 =
            make_signed_pay_with_rekey(&sender_key, &sender, &receiver, 0, 1000, 100, None, auth);
        assert!(
            eval.transaction_group(&[stx1]).is_ok(),
            "rekey to auth should succeed"
        );

        // Txn 2: rekey sender -> sender (rekey back to self), signed by auth.
        let stx2 = make_signed_pay_with_rekey(
            &auth_key,
            &sender,
            &receiver,
            0,
            1000,
            100,
            Some(auth),
            sender,
        );
        assert!(
            eval.transaction_group(&[stx2]).is_ok(),
            "rekey back to self should succeed"
        );

        // Txn 3: sender uses original key (no auth_addr).
        let stx3 = make_signed_pay_with_auth(&sender_key, &sender, &receiver, 0, 1000, 100, None);
        assert!(
            eval.transaction_group(&[stx3]).is_ok(),
            "after rekeying back to self, original key should work"
        );
    }

    // ====================================================================
    // Issue #1919: rekeys and credits INSIDE a group apply to later members
    // ====================================================================

    /// One member of a hand-built group: a payment `from -> to` signed by
    /// `signer` (`auth` is the declared `auth_addr`), optionally rekeying.
    struct GroupMember<'a> {
        from: Address,
        to: Address,
        amount: u64,
        rekey_to: Option<Address>,
        signer: &'a SigningKey,
        auth: Option<Address>,
    }

    fn member<'a>(
        from: Address,
        to: Address,
        amount: u64,
        rekey_to: Option<Address>,
        signer: &'a SigningKey,
        auth: Option<Address>,
    ) -> GroupMember<'a> {
        GroupMember {
            from,
            to,
            amount,
            rekey_to,
            signer,
            auth,
        }
    }

    /// Stamp a group id over `members` and sign each one (go
    /// `transactions.Txgroup` semantics).
    fn make_group(members: &[GroupMember<'_>]) -> Vec<SignedTransaction> {
        let mut txns: Vec<Transaction> = members
            .iter()
            .map(|m| Transaction {
                txn_type: TxnType::Pay,
                sender: m.from,
                receiver: m.to,
                amount: m.amount,
                fee: 1000,
                first_valid: Round(100),
                last_valid: Round(1100),
                genesis_id: "test-v1".to_string(),
                genesis_hash: [0xAA; 32],
                rekey_to: m.rekey_to,
                ..Default::default()
            })
            .collect();
        let gid = algo_validate::rules::compute_group_id(&txns);
        for t in &mut txns {
            t.group = *gid.as_bytes();
        }
        txns.into_iter()
            .zip(members)
            .map(|(txn, m)| {
                let sig = sign_txn(&txn, m.signer);
                SignedTransaction {
                    txn,
                    sig,
                    auth_addr: m.auth,
                    ..Default::default()
                }
            })
            .collect()
    }

    /// go checks each member's authorizer against the state AFTER the earlier
    /// members of the group applied (`eval.transaction` per member): a group
    /// `[rekey S->A, spend by A]` is valid. The pool precheck judged every
    /// member against the pre-group state and rejected it ("should have been
    /// authorized by S but was actually authorized by A"): 51k+ gossip
    /// rejections in the nightly mainnet soak 38543123094.
    #[test]
    fn group_rekey_then_spend_by_the_new_key_is_admitted() {
        let ledger = test_ledger();
        let params = v41_params();
        let (s_addr, s_key) = test_keypair(190);
        let (r, _) = test_keypair(191);
        let (a, a_key) = test_keypair(192);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(s_addr, 10_000_000)]);
        let group = make_group(&[
            member(s_addr, r, 0, Some(a), &s_key, None),
            member(s_addr, r, 200_000, None, &a_key, Some(a)),
        ]);
        eval.transaction_group(&group)
            .expect("rekey then spend by the new key, in one group, is valid in go");
    }

    /// The full bot pattern: rekey out, act as the new key, rekey back.
    #[test]
    fn group_rekey_spend_rekey_back_is_admitted() {
        let ledger = test_ledger();
        let params = v41_params();
        let (s_addr, s_key) = test_keypair(193);
        let (r, _) = test_keypair(194);
        let (a, a_key) = test_keypair(195);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(s_addr, 10_000_000)]);
        let group = make_group(&[
            member(s_addr, r, 0, Some(a), &s_key, None),
            member(s_addr, r, 200_000, None, &a_key, Some(a)),
            member(s_addr, r, 0, Some(s_addr), &a_key, Some(a)),
        ]);
        eval.transaction_group(&group)
            .expect("rekey / spend / rekey back");
        // The sender is its own authorizer again afterwards.
        let after = make_signed_pay_with_auth(&s_key, &s_addr, &r, 0, 1000, 100, None);
        eval.transaction_group(&[after])
            .expect("rekeyed back to self");
    }

    /// The in-group rekey is sequential, not retroactive: using the NEW key
    /// BEFORE the rekey, or the OLD key AFTER it, is still rejected (as in go).
    #[test]
    fn group_wrong_signer_around_an_in_group_rekey_is_rejected() {
        let ledger = test_ledger();
        let params = v41_params();
        let (s_addr, s_key) = test_keypair(196);
        let (r, _) = test_keypair(197);
        let (a, a_key) = test_keypair(198);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(s_addr, 10_000_000)]);

        // New key before the rekey member.
        let early = make_group(&[
            member(s_addr, r, 200_000, None, &a_key, Some(a)),
            member(s_addr, r, 0, Some(a), &s_key, None),
        ]);
        let err = eval.transaction_group(&early).unwrap_err();
        assert!(
            err.to_string().contains("should have been authorized by"),
            "{err}"
        );

        // Old key after the rekey member.
        let late = make_group(&[
            member(s_addr, r, 0, Some(a), &s_key, None),
            member(s_addr, r, 200_000, None, &s_key, None),
        ]);
        let err = eval.transaction_group(&late).unwrap_err();
        assert!(
            err.to_string().contains("should have been authorized by"),
            "{err}"
        );
    }

    /// Credits earlier in the group fund later members (go applies them
    /// sequentially): `[X pays F, F pays R]` with F brand new is valid; the
    /// balance precheck must not judge F against its pre-group balance.
    #[test]
    fn group_member_funded_earlier_in_the_group_can_spend() {
        let ledger = test_ledger();
        let params = v41_params();
        let (x, x_key) = test_keypair(199);
        let (f, f_key) = test_keypair(200);
        let (r, _) = test_keypair(201);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(x, 10_000_000)]);
        let group = make_group(&[
            member(x, f, 500_000, None, &x_key, None),
            member(f, r, 100_000, None, &f_key, None),
        ]);
        eval.transaction_group(&group)
            .expect("a member funded by an earlier member can spend");
        // Still rejected when the earlier credit is too small.
        let (f2, f2_key) = test_keypair(202);
        let (x2, x2_key) = test_keypair(203);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(x2, 10_000_000)]);
        let poor = make_group(&[
            member(x2, f2, 100_000, None, &x2_key, None),
            member(f2, r, 100_000, None, &f2_key, None),
        ]);
        let err = eval.transaction_group(&poor).unwrap_err();
        assert!(err.to_string().contains(": overspend (account "), "{err}");
    }

    // ====================================================================
    // Reward-adjusted balance tests
    // ====================================================================

    /// Helper: build an evaluator with a non-zero rewards_level in the block
    /// header, allowing tests to exercise reward-adjusted balance logic.
    fn make_evaluator_with_rewards(
        ledger: &Arc<Mutex<SqliteLedger>>,
        params: &ConsensusParams,
        round: u64,
        rewards_level: u64,
        full_accounts: &[(Address, AccountData)],
    ) -> SimpleBlockEvaluator {
        let mut snapshot = LedgerSnapshot {
            accounts: HashMap::new(),
            snapshot_round: Round(0),
            read_snapshot: None,
        };
        for (addr, acct) in full_accounts {
            snapshot.accounts.insert(*addr, Some(acct.clone()));
        }
        SimpleBlockEvaluator {
            traced: None,
            hdr: BlockHeader {
                round: Round(round),
                genesis_id: "test-v1".to_string(),
                genesis_hash: [0xAA; 32],
                current_protocol: CONSENSUS_V41.to_string(),
                rewards_level,
                ..Default::default()
            },
            consensus_params: params.clone(),
            included_txns: Vec::new(),
            txn_bytes: 0,
            max_txn_bytes: params.max_txn_bytes_per_block as usize,
            ledger: ledger.clone(),
            snapshot,
            overlay: CowOverlay::new(),
            fees_collected: 0,
            verified_txn_cache: None,
            exec: None,
        }
    }

    #[test]
    fn reward_adjusted_effective_balance() {
        // An account with 2_000_000 microAlgos (2 reward units) and
        // rewards_base=10, with block rewards_level=20, should have
        // pending rewards = (20-10) * (2_000_000 / 1_000_000) = 20.
        // Effective balance = 2_000_000 + 20 = 2_000_020.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, _key) = test_keypair(1);
        let acct = AccountData {
            micro_algos: 2_000_000,
            rewards_base: 10,
            status: algo_types::AccountStatus::Online,
            ..Default::default()
        };
        let mut eval = make_evaluator_with_rewards(&ledger, &params, 100, 20, &[(sender, acct)]);

        assert_eq!(eval.effective_balance(&sender), 2_000_020);
    }

    #[test]
    fn reward_adjusted_balance_allows_transfer_above_raw() {
        // Sender has 1_000_000 raw microAlgos + pending rewards of 500_000.
        // This means the sender can afford a transfer of up to ~1_500_000.
        // Without reward adjustment, a 1_200_000 (amount + fee) transfer
        // would be rejected because raw balance is only 1_000_000.
        //
        // Setup: 1_000_000 microAlgos, rewards_base=0, rewards_level=500_000.
        // reward_units = 1_000_000 / 1_000_000 = 1
        // pending = (500_000 - 0) * 1 = 500_000
        // effective = 1_000_000 + 500_000 = 1_500_000
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(1);
        let (receiver, _) = test_keypair(2);
        let fee_sink = Address([0xFE; 32]);
        let acct = AccountData {
            micro_algos: 1_000_000,
            rewards_base: 0,
            status: algo_types::AccountStatus::Online,
            ..Default::default()
        };
        // Also seed the fee_sink so it exists.
        let fee_sink_acct = AccountData {
            micro_algos: 10_000_000,
            ..Default::default()
        };
        let mut eval = make_evaluator_with_rewards(
            &ledger,
            &params,
            100,
            500_000,
            &[(sender, acct), (fee_sink, fee_sink_acct)],
        );
        eval.hdr.fee_sink = fee_sink;

        // Send 1_199_000 + 1_000 fee = 1_200_000 total cost.
        // Raw balance = 1_000_000 would fail, but reward-adjusted = 1_500_000 passes.
        let stx = make_signed_pay(&key, &sender, &receiver, 1_199_000, 1_000, 100);
        assert!(
            eval.transaction_group(&[stx]).is_ok(),
            "transfer should succeed with reward-adjusted balance"
        );
    }

    /// Issue #2118: a sender whose rewards base is above the block's level
    /// (go's `WithUpdatedRewards` overflow panic) rejects its group with an
    /// error; it must never panic the proposer.
    #[test]
    fn rewards_base_above_the_level_rejects_the_group_without_panicking() {
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(1);
        let (receiver, _) = test_keypair(2);
        let fee_sink = Address([0xFE; 32]);
        let acct = AccountData {
            micro_algos: 5_000_000,
            rewards_base: 30,
            status: algo_types::AccountStatus::Online,
            ..Default::default()
        };
        let fee_sink_acct = AccountData {
            micro_algos: 10_000_000,
            ..Default::default()
        };
        let mut eval = make_evaluator_with_rewards(
            &ledger,
            &params,
            100,
            20,
            &[(sender, acct), (fee_sink, fee_sink_acct)],
        );
        eval.hdr.fee_sink = fee_sink;
        let stx = make_signed_pay(&key, &sender, &receiver, 200_000, 1_000, 100);
        let err = eval
            .transaction_group(&[stx])
            .expect_err("an inconsistent rewards base rejects the group");
        assert!(
            err.to_string()
                .contains("overflowed account balance when applying rewards"),
            "{err}"
        );
    }

    #[test]
    fn not_participating_gets_no_reward_adjustment() {
        // NotParticipating accounts do not receive rewards, so the
        // effective balance should equal the raw micro_algos.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, _key) = test_keypair(1);
        let acct = AccountData {
            micro_algos: 5_000_000,
            rewards_base: 0,
            status: algo_types::AccountStatus::NotParticipating,
            ..Default::default()
        };
        let mut eval = make_evaluator_with_rewards(&ledger, &params, 100, 100, &[(sender, acct)]);

        // Without reward adjustment, would be 5_000_000.
        // With reward adjustment for Online, would be 5_000_000 + (100 * 5) = 5_000_500.
        // But NotParticipating → no rewards → 5_000_000.
        assert_eq!(eval.effective_balance(&sender), 5_000_000);
    }

    #[test]
    fn reward_adjusted_balance_raw_below_threshold_but_adjusted_above() {
        // Sender's raw balance is below the amount needed, but after
        // reward adjustment the effective balance is sufficient.
        // raw = 900_000, reward units = 0 (below 1 Algo), so no adjustment.
        // This verifies sub-unit balances correctly get no reward boost.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, _key) = test_keypair(1);
        let acct = AccountData {
            micro_algos: 900_000,
            rewards_base: 0,
            status: algo_types::AccountStatus::Online,
            ..Default::default()
        };
        let mut eval = make_evaluator_with_rewards(&ledger, &params, 100, 1_000, &[(sender, acct)]);

        // reward_units = 900_000 / 1_000_000 = 0 (integer division)
        // pending = 1000 * 0 = 0
        // effective = 900_000
        assert_eq!(eval.effective_balance(&sender), 900_000);
    }

    #[test]
    fn reward_adjusted_balance_offline_still_gets_rewards() {
        // Offline accounts (not NotParticipating) still receive rewards,
        // matching Go's behavior where only NotParticipating is excluded.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, _key) = test_keypair(1);
        let acct = AccountData {
            micro_algos: 3_000_000,
            rewards_base: 5,
            status: algo_types::AccountStatus::Offline,
            ..Default::default()
        };
        let mut eval = make_evaluator_with_rewards(&ledger, &params, 100, 15, &[(sender, acct)]);

        // reward_units = 3_000_000 / 1_000_000 = 3
        // pending = (15 - 5) * 3 = 30
        // effective = 3_000_000 + 30 = 3_000_030
        assert_eq!(eval.effective_balance(&sender), 3_000_030);
    }

    // ====================================================================
    // 16. Non-payment transaction type balance handling tests
    // ====================================================================

    /// Helper: build a signed non-payment transaction (only fee deducted).
    fn make_signed_txn(
        sender_key: &SigningKey,
        sender: &Address,
        txn_type: TxnType,
        fee: u64,
        round: u64,
    ) -> SignedTransaction {
        let txn = Transaction {
            txn_type,
            sender: *sender,
            fee,
            first_valid: Round(round),
            last_valid: Round(round + 1000),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            ..Default::default()
        };
        let sig = sign_txn(&txn, sender_key);
        SignedTransaction {
            txn,
            sig,
            ..Default::default()
        }
    }

    #[test]
    fn keyreg_only_deducts_fee() {
        // Key registration transactions should only deduct the fee from the
        // sender's Algo balance — no amount or close-remainder-to handling.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(110);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 1_000_000)]);

        let stx = make_signed_txn(&key, &sender, TxnType::Keyreg, 1000, 100);
        assert!(
            eval.transaction_group(&[stx]).is_ok(),
            "keyreg transaction should be accepted"
        );
        // Only fee deducted: 1_000_000 - 1000 = 999_000
        assert_eq!(eval.effective_balance(&sender), 999_000);
    }

    #[test]
    fn acfg_only_deducts_fee() {
        // Asset config transactions should only deduct the fee.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(111);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 1_000_000)]);

        let stx = make_signed_txn(&key, &sender, TxnType::Acfg, 1000, 100);
        assert!(
            eval.transaction_group(&[stx]).is_ok(),
            "acfg transaction should be accepted"
        );
        assert_eq!(eval.effective_balance(&sender), 999_000);
    }

    #[test]
    fn afrz_only_deducts_fee() {
        // Asset freeze transactions should only deduct the fee.
        //
        // `AssetFreezeTxnFields.wellFormed` (go-algorand
        // data/transactions/asset.go) requires FreezeAsset != 0 and
        // FreezeAccount non-empty; algod-rust enforces the same in
        // `validate_transaction_wellformed` (crates/core/algo-validate/src/
        // rules.rs, added in #837). A bare-default afrz txn (freeze_asset=0,
        // freeze_account=None) is therefore correctly rejected, so this
        // fixture must set both fields to reach the balance-apply logic
        // under test.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(112);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 1_000_000)]);

        let mut stx = make_signed_txn(&key, &sender, TxnType::Afrz, 1000, 100);
        stx.txn.freeze_asset = 1;
        stx.txn.freeze_account = Some(sender);
        stx.sig = sign_txn(&stx.txn, &key);
        assert!(
            eval.transaction_group(&[stx]).is_ok(),
            "afrz transaction should be accepted"
        );
        assert_eq!(eval.effective_balance(&sender), 999_000);
    }

    #[test]
    fn appl_only_deducts_fee() {
        // Application call transactions should only deduct the fee from Algo
        // balance (inner transactions are handled separately).
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(113);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 1_000_000)]);

        // ApplicationID == 0 means this is a creation call, which (per
        // issue #701's `wellFormed` program-presence/version check) now
        // requires non-empty Approval/ClearState programs.
        let mut txn = Transaction {
            txn_type: TxnType::Appl,
            sender,
            fee: 1000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            ..Default::default()
        };
        txn.approval_program = Some(serde_bytes::ByteBuf::from(vec![6]));
        txn.clear_state_program = Some(serde_bytes::ByteBuf::from(vec![6]));
        let sig = sign_txn(&txn, &key);
        let stx = SignedTransaction {
            txn,
            sig,
            ..Default::default()
        };
        assert!(
            eval.transaction_group(&[stx]).is_ok(),
            "appl transaction should be accepted"
        );
        assert_eq!(eval.effective_balance(&sender), 999_000);
    }

    #[test]
    fn axfer_does_not_deduct_algo_amount() {
        // Asset transfer transactions move asset units (not Algos).
        // The `amount` field on Transaction is the payment-specific `amt`
        // field. For axfer, the asset amount is in `asset_amount` (`aamt`).
        // Only the fee should be deducted from the sender's Algo balance.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(114);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 1_000_000)]);

        let stx = make_signed_txn(&key, &sender, TxnType::Axfer, 1000, 100);
        assert!(
            eval.transaction_group(&[stx]).is_ok(),
            "axfer transaction should be accepted"
        );
        // Only fee deducted, asset_amount does not affect Algo balance.
        assert_eq!(eval.effective_balance(&sender), 999_000);
    }

    #[test]
    fn axfer_with_receiver_does_not_credit_algo_balance() {
        // Historically this test built an axfer with receiver/amount
        // (payment-only) fields set and asserted those fields were silently
        // ignored. Issue #1273's `check_txn_type_field_isolation`
        // (crates/core/algo-validate/src/rules.rs) now correctly mirrors
        // go-algorand's `Transaction.WellFormed`'s `nonZeroFields` check: a
        // transaction carrying non-zero fields belonging to a different
        // declared type than its own `txn_type` is rejected outright, not
        // silently ignored. This test now asserts that rejection directly
        // (issue #1468), which is the real, current behavior that the
        // original test's "ignored" premise predates.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(115);
        let (receiver, _) = test_keypair(116);
        let mut eval = make_evaluator(
            &ledger,
            &params,
            100,
            &[(sender, 1_000_000), (receiver, 500_000)],
        );

        // Build an axfer that has payment fields set — this is now rejected
        // by the type-field-isolation check rather than accepted with the
        // fields ignored.
        let txn = Transaction {
            txn_type: TxnType::Axfer,
            sender,
            fee: 1000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            // These are payment fields — non-zero and invalid for axfer:
            receiver,
            amount: 100_000,
            ..Default::default()
        };
        let sig = sign_txn(&txn, &key);
        let stx = SignedTransaction {
            txn,
            sig,
            ..Default::default()
        };

        let err = eval
            .transaction_group(&[stx])
            .expect_err("axfer with payment fields set should be rejected by field isolation");
        assert!(
            err.to_string().contains("has non-zero fields for type"),
            "unexpected error: {err}"
        );
        // Balances unchanged: the transaction never applied.
        assert_eq!(eval.effective_balance(&sender), 1_000_000);
        assert_eq!(eval.effective_balance(&receiver), 500_000);
    }

    #[test]
    fn non_payment_close_remainder_to_ignored() {
        // Historically this test built a keyreg with close_remainder_to (a
        // payment-only field) set and asserted the field was silently
        // ignored. Issue #1273's `check_txn_type_field_isolation`
        // (crates/core/algo-validate/src/rules.rs) now correctly mirrors
        // go-algorand's `Transaction.WellFormed`'s `nonZeroFields` check: a
        // transaction carrying non-zero fields belonging to a different
        // declared type than its own `txn_type` is rejected outright, not
        // silently ignored. This test now asserts that rejection directly
        // (issue #1468), which is the real, current behavior that the
        // original test's "ignored" premise predates.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(117);
        let (close_addr, _) = test_keypair(118);
        let mut eval = make_evaluator(
            &ledger,
            &params,
            100,
            &[(sender, 1_000_000), (close_addr, 500_000)],
        );

        // Build a keyreg with close_remainder_to set — this is now rejected
        // by the type-field-isolation check rather than accepted with the
        // field ignored.
        let txn = Transaction {
            txn_type: TxnType::Keyreg,
            sender,
            fee: 1000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            close_remainder_to: close_addr,
            ..Default::default()
        };
        let sig = sign_txn(&txn, &key);
        let stx = SignedTransaction {
            txn,
            sig,
            ..Default::default()
        };

        let err = eval
            .transaction_group(&[stx])
            .expect_err("keyreg with close_remainder_to set should be rejected by field isolation");
        assert!(
            err.to_string().contains("has non-zero fields for type"),
            "unexpected error: {err}"
        );
        // Balances unchanged: the transaction never applied.
        assert_eq!(eval.effective_balance(&sender), 1_000_000);
        assert_eq!(eval.effective_balance(&close_addr), 500_000);
    }

    #[test]
    fn non_payment_precheck_only_requires_fee() {
        // The balance precheck should only require fee (not fee+amount) for
        // non-payment transactions. A sender with just enough for the fee
        // plus min-balance should pass.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(119);
        // Sender has min_balance (100_000) + fee (1000) = 101_000.
        // For a payment with amount=50_000, this would fail the precheck.
        // For a keyreg (fee-only), this should succeed.
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 101_000)]);

        let stx = make_signed_txn(&key, &sender, TxnType::Keyreg, 1000, 100);
        assert!(
            eval.transaction_group(&[stx]).is_ok(),
            "keyreg with exact fee + min_balance should be accepted"
        );
        assert_eq!(eval.effective_balance(&sender), 100_000);
    }

    #[test]
    fn multiple_non_payment_txn_types_in_sequence() {
        // Multiple non-payment transactions from the same sender should
        // each only deduct their fee, not any amount field.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(120);
        let mut eval = make_evaluator(&ledger, &params, 100, &[(sender, 1_000_000)]);

        // Three different non-payment transaction types in sequence.
        // All use round=100 (the block round) but different fees/types
        // to produce unique txids.
        let stx1 = make_signed_txn(&key, &sender, TxnType::Keyreg, 1000, 100);
        let stx2 = make_signed_txn(&key, &sender, TxnType::Acfg, 2000, 100);
        // afrz well-formedness requires freeze_asset != 0 and a non-empty
        // freeze_account (go-algorand AssetFreezeTxnFields.wellFormed,
        // enforced since #837) — see afrz_only_deducts_fee above.
        let mut stx3 = make_signed_txn(&key, &sender, TxnType::Afrz, 1500, 100);
        stx3.txn.freeze_asset = 1;
        stx3.txn.freeze_account = Some(sender);
        stx3.sig = sign_txn(&stx3.txn, &key);

        eval.transaction_group(&[stx1])
            .expect("stx1 keyreg should succeed");
        eval.transaction_group(&[stx2])
            .expect("stx2 acfg should succeed");
        eval.transaction_group(&[stx3])
            .expect("stx3 afrz should succeed");

        // Total fees: 1000 + 2000 + 1500 = 4500
        assert_eq!(eval.effective_balance(&sender), 1_000_000 - 4500);
    }

    #[test]
    fn payment_still_deducts_amount_and_handles_close() {
        // Regression test: ensure payment transactions still correctly
        // deduct amount, credit receiver, and handle close_remainder_to
        // after the transaction-type gating was added.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(121);
        let (receiver, _) = test_keypair(122);
        let (close_addr, _) = test_keypair(123);
        let mut eval = make_evaluator(
            &ledger,
            &params,
            100,
            &[
                (sender, 2_000_000),
                (receiver, 100_000),
                (close_addr, 300_000),
            ],
        );

        let mut stx = make_signed_pay(&key, &sender, &receiver, 500_000, 1000, 100);
        stx.txn.close_remainder_to = close_addr;
        stx.sig = sign_txn(&stx.txn, &key);

        assert!(
            eval.transaction_group(&[stx]).is_ok(),
            "payment with close_remainder_to should be accepted"
        );
        // Sender: closed to 0
        assert_eq!(eval.effective_balance(&sender), 0);
        // Receiver: 100_000 + 500_000 = 600_000
        assert_eq!(eval.effective_balance(&receiver), 600_000);
        // Close addr: 300_000 + remainder (2_000_000 - 1000 - 500_000 = 1_499_000)
        assert_eq!(eval.effective_balance(&close_addr), 300_000 + 1_499_000);
    }

    // ====================================================================
    // Resource count delta tracking tests
    // ====================================================================

    #[test]
    fn acfg_create_raises_sender_min_balance() {
        // Creating an asset (acfg with config_asset=0) should raise the
        // sender's effective min-balance by 2 * min_balance: one for the
        // created asset (total_created_assets) counted via
        // total_assets_opted_in, plus a second for the auto-holding.
        // Go reference: asset.go:87-88 sets TotalAssets += 1 and
        // TotalAssetParams += 1. Our effective_min_balance uses
        // total_assets_opted_in (asset holdings) which maps to TotalAssets.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(200);

        // Sender has exactly enough for fee + base min_balance. After the
        // acfg create, the overlay should reflect +1 total_created_assets
        // and +1 total_assets_opted_in, raising effective min to:
        //   base (100_000) + 1*min_balance (assets) = 200_000
        // But we also need the created-asset cost. Total effective min:
        //   100_000 + 1*100_000 (opted-in asset) + 0 (created assets not
        //   counted separately by effective_min_balance) ... wait, let me
        //   check: effective_min_balance counts total_assets_opted_in and
        //   total_created_apps, not total_created_assets directly.
        //
        // Actually, checking the Go code: `MinBalance` uses `TotalAssets`
        // (which includes both holdings and created) for asset cost.
        // Our effective_min_balance uses `total_assets_opted_in` for asset
        // cost. On asset create, Go increments TotalAssets by 1 (for the
        // auto-holding). We do the same with delta_total_assets_opted_in.
        //
        // So effective min after create: base + 1*min_balance = 200_000.
        // Give sender 201_000 (fee=1000, so after fee = 200_000 = min_bal).
        let sender_acct = AccountData {
            micro_algos: 201_000,
            ..Default::default()
        };
        let mut eval =
            make_evaluator_with_accounts(&ledger, &params, 100, &[], &[(sender, sender_acct)]);

        // Build acfg create transaction (config_asset=0 means create).
        let txn = Transaction {
            txn_type: TxnType::Acfg,
            sender,
            fee: 1000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            config_asset: 0,
            asset_params: Some(algo_types::AssetParams::default()),
            ..Default::default()
        };
        let sig = sign_txn(&txn, &key);
        let stx = SignedTransaction {
            txn,
            sig,
            ..Default::default()
        };

        // After create: balance = 200_000, effective min = 200_000.
        // This should just barely pass.
        assert!(
            eval.transaction_group(&[stx]).is_ok(),
            "acfg create with exact min balance should be accepted"
        );

        // Verify resource deltas were applied.
        let acct_data = eval.get_account_data(&sender).unwrap();
        assert_eq!(
            acct_data.total_assets_opted_in, 1,
            "total_assets_opted_in should be 1 after asset create"
        );
        assert_eq!(
            acct_data.total_created_assets, 1,
            "total_created_assets should be 1 after asset create"
        );
    }

    #[test]
    fn acfg_create_rejected_when_min_balance_too_low() {
        // Creating an asset raises min-balance. If the sender doesn't have
        // enough balance to cover the new min-balance, the txn is rejected.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(201);

        // Sender has 150_000. After fee (1000): 149_000.
        // After acfg create: effective min = 100_000 + 1*100_000 = 200_000.
        // 149_000 < 200_000 -> should be rejected.
        let sender_acct = AccountData {
            micro_algos: 150_000,
            ..Default::default()
        };
        let mut eval =
            make_evaluator_with_accounts(&ledger, &params, 100, &[], &[(sender, sender_acct)]);

        let txn = Transaction {
            txn_type: TxnType::Acfg,
            sender,
            fee: 1000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            config_asset: 0,
            asset_params: Some(algo_types::AssetParams::default()),
            ..Default::default()
        };
        let sig = sign_txn(&txn, &key);
        let stx = SignedTransaction {
            txn,
            sig,
            ..Default::default()
        };

        let txid = algo_codec::compute_txn_id(&stx.txn);
        let err = eval.transaction_group(&[stx]).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "transaction {txid}: account {sender} balance 149000 below min 200000 (1 assets)"
            ),
            "acfg create is rejected when balance < new min"
        );
    }

    #[test]
    fn appl_optin_raises_sender_min_balance() {
        // Opting into an app (on_completion=1 with existing app_id) should
        // raise the sender's effective min-balance by app_flat_opt_in_min_balance.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(202);

        // After opt-in: effective min = base + 1*app_flat_opt_in_min_balance
        // = 100_000 + 100_000 = 200_000.
        // Give sender 201_000 (fee=1000, after fee=200_000).
        let sender_acct = AccountData {
            micro_algos: 201_000,
            ..Default::default()
        };
        let mut eval =
            make_evaluator_with_accounts(&ledger, &params, 100, &[], &[(sender, sender_acct)]);

        let txn = Transaction {
            txn_type: TxnType::Appl,
            sender,
            fee: 1000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            application_id: 42, // existing app
            on_completion: 1,   // OptIn
            ..Default::default()
        };
        let sig = sign_txn(&txn, &key);
        let stx = SignedTransaction {
            txn,
            sig,
            ..Default::default()
        };

        assert!(
            eval.transaction_group(&[stx]).is_ok(),
            "appl opt-in with exact min balance should be accepted"
        );

        let acct_data = eval.get_account_data(&sender).unwrap();
        assert_eq!(
            acct_data.total_apps_opted_in, 1,
            "total_apps_opted_in should be 1 after app opt-in"
        );
    }

    #[test]
    fn appl_optin_rejected_when_min_balance_too_low() {
        // Opting into an app raises min-balance. If the sender doesn't have
        // enough to cover it, the txn is rejected.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(203);

        // After fee (1000): 149_000. Effective min after opt-in: 200_000.
        // 149_000 < 200_000 -> rejected.
        let sender_acct = AccountData {
            micro_algos: 150_000,
            ..Default::default()
        };
        let mut eval =
            make_evaluator_with_accounts(&ledger, &params, 100, &[], &[(sender, sender_acct)]);

        let txn = Transaction {
            txn_type: TxnType::Appl,
            sender,
            fee: 1000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            application_id: 42,
            on_completion: 1, // OptIn
            ..Default::default()
        };
        let sig = sign_txn(&txn, &key);
        let stx = SignedTransaction {
            txn,
            sig,
            ..Default::default()
        };

        let txid = algo_codec::compute_txn_id(&stx.txn);
        let err = eval.transaction_group(&[stx]).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "transaction {txid}: account {sender} balance 149000 below min 200000 (0 assets)"
            ),
            "appl opt-in is rejected when balance < new min"
        );
    }

    #[test]
    fn resource_deltas_rolled_back_on_min_balance_violation() {
        // When a min-balance check fails, the resource count deltas
        // should be rolled back along with balance changes.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(204);

        // Sender has 150_000. After fee: 149_000.
        // acfg create raises min to 200_000 -> violation -> rollback.
        let sender_acct = AccountData {
            micro_algos: 150_000,
            ..Default::default()
        };
        let mut eval =
            make_evaluator_with_accounts(&ledger, &params, 100, &[], &[(sender, sender_acct)]);

        let txn = Transaction {
            txn_type: TxnType::Acfg,
            sender,
            fee: 1000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            config_asset: 0,
            asset_params: Some(algo_types::AssetParams::default()),
            ..Default::default()
        };
        let sig = sign_txn(&txn, &key);
        let stx = SignedTransaction {
            txn,
            sig,
            ..Default::default()
        };

        assert!(eval.transaction_group(&[stx]).is_err());

        // After rollback, resource deltas should be empty and
        // account data should show no changes.
        let acct_data = eval.get_account_data(&sender).unwrap();
        assert_eq!(
            acct_data.total_assets_opted_in, 0,
            "total_assets_opted_in should be 0 after rollback"
        );
        assert_eq!(
            acct_data.total_created_assets, 0,
            "total_created_assets should be 0 after rollback"
        );
        // Balance should also be unchanged (rollback).
        assert_eq!(
            eval.effective_balance(&sender),
            150_000,
            "balance should be restored after rollback"
        );
    }

    #[test]
    fn axfer_optin_raises_sender_min_balance() {
        // Asset opt-in via axfer (sender == asset_receiver, amount == 0)
        // should raise the sender's effective min-balance.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(205);

        // After opt-in: effective min = base + 1*min_balance = 200_000.
        // Give sender 201_000 (fee=1000, after fee=200_000).
        let sender_acct = AccountData {
            micro_algos: 201_000,
            ..Default::default()
        };
        let mut eval =
            make_evaluator_with_accounts(&ledger, &params, 100, &[], &[(sender, sender_acct)]);

        let txn = Transaction {
            txn_type: TxnType::Axfer,
            sender,
            fee: 1000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            xaid: 99,                     // existing asset
            asset_amount: 0,              // opt-in amount
            asset_receiver: Some(sender), // self-transfer = opt-in
            ..Default::default()
        };
        let sig = sign_txn(&txn, &key);
        let stx = SignedTransaction {
            txn,
            sig,
            ..Default::default()
        };

        assert!(
            eval.transaction_group(&[stx]).is_ok(),
            "axfer opt-in with exact min balance should be accepted"
        );

        let acct_data = eval.get_account_data(&sender).unwrap();
        assert_eq!(
            acct_data.total_assets_opted_in, 1,
            "total_assets_opted_in should be 1 after axfer opt-in"
        );
    }

    #[test]
    fn appl_create_raises_sender_min_balance() {
        // Creating an app (application_id=0) should raise the sender's
        // effective min-balance by app_flat_params_min_balance plus
        // schema costs and extra page costs.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(206);

        // App create with global schema: 2 uints, 1 byte-slice, 1 extra page.
        // Effective min after create:
        //   base: 100_000
        //   + 1 * app_flat_params_min_balance (created app): 100_000
        //   + 1 * app_flat_params_min_balance (extra page): 100_000
        //   + 3 * schema_min_balance_per_entry (2 uint + 1 byte): 75_000
        //   + 2 * schema_uint_min_balance: 7_000
        //   + 1 * schema_bytes_min_balance: 25_000
        //   = 407_000
        // Give sender 408_000 (fee=1000, after fee=407_000).
        let sender_acct = AccountData {
            micro_algos: 408_000,
            ..Default::default()
        };
        let mut eval =
            make_evaluator_with_accounts(&ledger, &params, 100, &[], &[(sender, sender_acct)]);

        let txn = Transaction {
            txn_type: TxnType::Appl,
            sender,
            fee: 1000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            application_id: 0, // create
            on_completion: 0,  // NoOp
            global_state_schema: Some(algo_types::StateSchema {
                num_uint: 2,
                num_byte_slice: 1,
            }),
            extra_program_pages: 1,
            approval_program: Some(serde_bytes::ByteBuf::from(vec![0x06, 0x81, 0x01])),
            clear_state_program: Some(serde_bytes::ByteBuf::from(vec![0x06, 0x81, 0x01])),
            ..Default::default()
        };
        let sig = sign_txn(&txn, &key);
        let stx = SignedTransaction {
            txn,
            sig,
            ..Default::default()
        };

        assert!(
            eval.transaction_group(&[stx]).is_ok(),
            "appl create with exact min balance should be accepted"
        );

        let acct_data = eval.get_account_data(&sender).unwrap();
        assert_eq!(
            acct_data.total_created_apps, 1,
            "total_created_apps should be 1 after app create"
        );
        assert_eq!(
            acct_data.total_extra_app_pages, 1,
            "total_extra_app_pages should be 1 after app create"
        );
        assert_eq!(
            acct_data.total_app_schema.num_uint, 2,
            "schema num_uint should be 2 after app create"
        );
        assert_eq!(
            acct_data.total_app_schema.num_byte_slice, 1,
            "schema num_byte_slice should be 1 after app create"
        );
    }

    #[test]
    fn multiple_acfg_creates_accumulate_resource_deltas() {
        // Two asset creates in sequence should accumulate resource deltas.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(207);

        // After 2 creates: effective min = base + 2*min_balance = 300_000.
        // Give sender enough for 2 fees + 300_000.
        let sender_acct = AccountData {
            micro_algos: 302_000,
            ..Default::default()
        };
        let mut eval =
            make_evaluator_with_accounts(&ledger, &params, 100, &[], &[(sender, sender_acct)]);

        for i in 0..2u64 {
            let txn = Transaction {
                txn_type: TxnType::Acfg,
                sender,
                fee: 1000,
                first_valid: Round(100),
                last_valid: Round(1100),
                genesis_id: "test-v1".to_string(),
                genesis_hash: [0xAA; 32],
                config_asset: 0,
                asset_params: Some(algo_types::AssetParams::default()),
                // Use note field to make txids unique.
                note: serde_bytes::ByteBuf::from(vec![i as u8]),
                ..Default::default()
            };
            let sig = sign_txn(&txn, &key);
            let stx = SignedTransaction {
                txn,
                sig,
                ..Default::default()
            };
            eval.transaction_group(&[stx])
                .unwrap_or_else(|e| panic!("acfg create {i} should succeed: {e}"));
        }

        let acct_data = eval.get_account_data(&sender).unwrap();
        assert_eq!(
            acct_data.total_assets_opted_in, 2,
            "total_assets_opted_in should be 2 after two asset creates"
        );
        assert_eq!(
            acct_data.total_created_assets, 2,
            "total_created_assets should be 2 after two asset creates"
        );
    }

    // ====================================================================
    // F9. receiver == close_remainder_to: credits accumulate
    // ====================================================================

    #[test]
    fn receiver_equals_close_remainder_to_accumulates_credits() {
        // When receiver and close_remainder_to are the SAME address, the
        // receiver should get both the payment amount AND the remaining
        // close-out balance. The sender should end at 0 (closed).
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(220);
        let (receiver, _) = test_keypair(221);

        let initial_receiver_balance = 100_000u64;
        let sender_balance = 1_000_000u64;
        let amount = 200_000u64;
        let fee = 1_000u64;

        let mut eval = make_evaluator(
            &ledger,
            &params,
            100,
            &[
                (sender, sender_balance),
                (receiver, initial_receiver_balance),
            ],
        );

        // Build payment where receiver == close_remainder_to
        let mut stx = make_signed_pay(&key, &sender, &receiver, amount, fee, 100);
        stx.txn.close_remainder_to = receiver; // same as receiver
        stx.sig = sign_txn(&stx.txn, &key);

        assert!(
            eval.transaction_group(&[stx]).is_ok(),
            "payment with receiver == close_remainder_to should be accepted"
        );

        // Sender should be zero (closed out)
        assert_eq!(
            eval.effective_balance(&sender),
            0,
            "sender should be zero after close"
        );

        // Receiver gets: amount + remainder
        // remainder = sender_balance - fee - amount = 1_000_000 - 1_000 - 200_000 = 799_000
        // total credit to receiver = amount + remainder = 200_000 + 799_000 = 999_000
        let remainder = sender_balance - fee - amount;
        assert_eq!(
            eval.effective_balance(&receiver),
            initial_receiver_balance + amount + remainder,
            "receiver should get both payment amount and close remainder"
        );
    }

    // ====================================================================
    // F10. Empty group rejection
    // ====================================================================

    #[test]
    fn empty_group_rejected() {
        // Calling transaction_group with an empty slice should return an
        // error mentioning the empty group.
        let ledger = test_ledger();
        let params = v41_params();
        let mut eval = make_evaluator(&ledger, &params, 100, &[]);

        let err = eval
            .transaction_group(&[])
            .expect_err("empty group should be rejected");
        assert!(
            err.to_string().contains("empty"),
            "expected error mentioning 'empty', got: {err}"
        );
    }

    // ====================================================================
    // F11. generate_block txn_counter increment
    // ====================================================================

    #[test]
    fn generate_block_txn_counter_incremented() {
        // After processing N transactions, generate_block() should produce
        // a block header whose txn_counter equals the original txn_counter + N.
        let ledger = test_ledger();
        let params = v41_params();
        let (sender, key) = test_keypair(230);
        let (receiver, _) = test_keypair(231);

        let starting_txn_counter = 42_000u64;

        let mut snapshot = LedgerSnapshot {
            accounts: HashMap::new(),
            snapshot_round: Round(0),
            read_snapshot: None,
        };
        snapshot.accounts.insert(
            sender,
            Some(AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            }),
        );

        let mut eval = SimpleBlockEvaluator {
            traced: None,
            hdr: BlockHeader {
                round: Round(100),
                genesis_id: "test-v1".to_string(),
                genesis_hash: [0xAA; 32],
                current_protocol: CONSENSUS_V41.to_string(),
                txn_counter: starting_txn_counter,
                ..Default::default()
            },
            consensus_params: params.clone(),
            included_txns: Vec::new(),
            txn_bytes: 0,
            max_txn_bytes: params.max_txn_bytes_per_block as usize,
            ledger: ledger.clone(),
            snapshot,
            overlay: CowOverlay::new(),
            fees_collected: 0,
            verified_txn_cache: None,
            exec: None,
        };

        // Submit 3 individual transaction groups (1 txn each)
        let stx1 = make_signed_pay(&key, &sender, &receiver, 0, 1000, 100);
        eval.transaction_group(&[stx1]).unwrap();

        let txn2 = Transaction {
            txn_type: TxnType::Pay,
            sender,
            receiver,
            amount: 0,
            fee: 1000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            note: ByteBuf::from(vec![0x01]),
            ..Default::default()
        };
        let sig2 = sign_txn(&txn2, &key);
        let stx2 = SignedTransaction {
            txn: txn2,
            sig: sig2,
            ..Default::default()
        };
        eval.transaction_group(&[stx2]).unwrap();

        let txn3 = Transaction {
            txn_type: TxnType::Pay,
            sender,
            receiver,
            amount: 0,
            fee: 1000,
            first_valid: Round(100),
            last_valid: Round(1100),
            genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            note: ByteBuf::from(vec![0x02]),
            ..Default::default()
        };
        let sig3 = sign_txn(&txn3, &key);
        let stx3 = SignedTransaction {
            txn: txn3,
            sig: sig3,
            ..Default::default()
        };
        eval.transaction_group(&[stx3]).unwrap();

        let block = eval.generate_block(&[]).unwrap();

        assert_eq!(
            block.txn_counter,
            starting_txn_counter + 3,
            "txn_counter should equal starting value + number of transactions"
        );
    }

    /// `open_crash_db` must create `crash.sqlite` next to the ledger and the
    /// resulting connection must round-trip persisted state through close +
    /// reopen — exercising the same restore path the agreement service uses
    /// on restart. Covers TASK-61 / [[DOC-21]] §3.7.
    #[test]
    fn test_open_crash_db_roundtrip() {
        use algo_agreement::persistence::{persist, restore};
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        // Use a unique tmp dir so parallel test runs don't collide.
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let tmp_dir = std::env::temp_dir().join(format!(
            "algod-rust-crashdb-test-{}-{}",
            std::process::id(),
            nonce,
        ));
        fs::create_dir_all(&tmp_dir).expect("create tmp dir");
        let crash_db_path = tmp_dir.join("crash.sqlite");

        let payload: Vec<u8> = b"persisted-agreement-state".to_vec();

        // Open the crash db, write a payload, then drop the connection to
        // simulate a node shutdown / crash.
        {
            let conn = super::open_crash_db(&crash_db_path).expect("open crash db");
            persist(&conn, &payload).expect("persist payload");
        }

        // The file must exist next to the ledger using the Go-compatible name.
        assert!(
            crash_db_path.exists(),
            "crash.sqlite was not created at {}",
            crash_db_path.display(),
        );

        // Reopen and restore — must return the exact bytes we wrote.
        let conn = super::open_crash_db(&crash_db_path).expect("reopen crash db");
        let restored = restore(&conn)
            .expect("restore must succeed")
            .expect("restored payload must be present");
        assert_eq!(
            restored, payload,
            "restored bytes do not match persisted bytes",
        );

        // Cleanup. Drop conn first so SQLite releases its file handles.
        drop(conn);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    // ── resolve_resource_paths (issue #953) ───────────────────────────

    /// TDD anchor for issue #953, mirroring go-algorand's
    /// `TestDefaultResourcePaths` (`node/node_test.go`): with no
    /// `HotDataDir`/`ColdDataDir`/`TrackerDBDir`/`BlockDBDir`/`CrashDBDir`
    /// configured, every resource resolves next to the ledger path —
    /// exactly the pre-#953 behavior, so existing deployments see no
    /// change.
    #[test]
    fn resolve_resource_paths_defaults_to_ledger_directory() {
        let cfg = algo_config::Local::default();
        let ledger_path = Path::new("/data/ledger");
        let resolved = super::resolve_resource_paths(ledger_path, &cfg);
        assert_eq!(
            resolved.tracker_path,
            PathBuf::from("/data/ledger.tracker.sqlite")
        );
        assert_eq!(
            resolved.block_path,
            PathBuf::from("/data/ledger.block.sqlite")
        );
        assert_eq!(resolved.crash_path, PathBuf::from("/data/crash.sqlite"));
        assert_eq!(resolved.stateproof_dir, PathBuf::from("/data"));
    }

    /// TDD anchor for issue #953, mirroring go-algorand's
    /// `TestConfiguredDataDirs`: with `HotDataDir`/`ColdDataDir` set but
    /// `TrackerDBDir`/`BlockDBDir`/`CrashDBDir` left empty, the tracker DB
    /// and crash DB fall back to `HotDataDir` and the block DB falls back
    /// to `ColdDataDir`.
    #[test]
    fn resolve_resource_paths_honors_hot_and_cold_data_dirs() {
        let cfg = algo_config::Local {
            hot_data_dir: "/data/hot".to_string(),
            cold_data_dir: "/data/cold".to_string(),
            ..Default::default()
        };
        let ledger_path = Path::new("/data/ledger");
        let resolved = super::resolve_resource_paths(ledger_path, &cfg);
        assert_eq!(
            resolved.tracker_path,
            PathBuf::from("/data/hot/ledger.tracker.sqlite"),
            "tracker DB must fall back to HotDataDir"
        );
        assert_eq!(
            resolved.block_path,
            PathBuf::from("/data/cold/ledger.block.sqlite"),
            "block DB must fall back to ColdDataDir"
        );
        assert_eq!(
            resolved.crash_path,
            PathBuf::from("/data/hot/crash.sqlite"),
            "crash DB must fall back to HotDataDir"
        );
        assert_eq!(
            resolved.stateproof_dir,
            PathBuf::from("/data/hot"),
            "stateproof.sqlite must fall back to HotDataDir"
        );
    }

    /// Issue #2681: `StateproofDir`, when set, is where `stateproof.sqlite`
    /// lives (go `StateproofGenesisDir`), whatever `HotDataDir` says.
    #[test]
    fn resolve_resource_paths_honors_stateproof_dir() {
        let cfg = algo_config::Local {
            hot_data_dir: "/data/hot".to_string(),
            cold_data_dir: "/data/cold".to_string(),
            stateproof_dir: "/data/sp".to_string(),
            ..Default::default()
        };
        let resolved = super::resolve_resource_paths(Path::new("/data/ledger"), &cfg);
        assert_eq!(resolved.stateproof_dir, PathBuf::from("/data/sp"));
    }

    /// Issue #2642: go v5.1.1's `EnsureAndResolveGenesisDirs` migration of the
    /// crash and stateproof DB files from `ColdDataDir` to `HotDataDir`
    /// (`moveDirIfExists`), on 5120 rows go generated
    /// (`tools/config-dirs-oracle`): every subset of the six files in the cold
    /// directory against every subset in the hot one (first run, restart, a
    /// file in both is an error and moves nothing, state proof before crash),
    /// and with `CrashDBDir` / `StateproofDir` set, one directory for both, and
    /// neither configured.
    #[test]
    fn config_dirs_oracle_rows_match_go() {
        use std::collections::BTreeMap;
        const NAMES: [&str; 6] = [
            "crash.sqlite",
            "crash.sqlite-shm",
            "crash.sqlite-wal",
            "stateproof.sqlite",
            "stateproof.sqlite-shm",
            "stateproof.sqlite-wal",
        ];
        let rows = include_str!("../../tests/fixtures/config_dirs_migrate.jsonl");
        let list = |dir: &Path| -> BTreeMap<String, String> {
            std::fs::read_dir(dir)
                .unwrap()
                .map(|e| {
                    let e = e.unwrap();
                    (
                        e.file_name().to_string_lossy().into_owned(),
                        std::fs::read_to_string(e.path()).unwrap(),
                    )
                })
                .collect()
        };
        let mut n = 0;
        for line in rows.lines() {
            let row: serde_json::Value = serde_json::from_str(line).unwrap();
            let mode = row["mode"].as_str().unwrap();
            let tmp = tempfile::tempdir().unwrap();
            let root = abs_clean(tmp.path()).unwrap();
            let mut cfg = algo_config::Local::default();
            let (mut cold, mut hot) = (root.join("cold"), root.join("hot"));
            match mode {
                "split" | "crash_dir" | "stateproof_dir" => {
                    cfg.hot_data_dir = hot.to_string_lossy().into_owned();
                    cfg.cold_data_dir = cold.to_string_lossy().into_owned();
                }
                "same_dir" => {
                    cfg.hot_data_dir = cold.to_string_lossy().into_owned();
                    cfg.cold_data_dir = cold.to_string_lossy().into_owned();
                    hot = cold.clone();
                }
                "root_only" => {
                    cold = root.clone();
                    hot = root.clone();
                }
                other => panic!("unknown mode {other}"),
            }
            if mode == "crash_dir" {
                cfg.crash_db_dir = root.join("crashdir").to_string_lossy().into_owned();
            }
            if mode == "stateproof_dir" {
                cfg.stateproof_dir = root.join("spdir").to_string_lossy().into_owned();
            }
            std::fs::create_dir_all(&cold).unwrap();
            std::fs::create_dir_all(&hot).unwrap();
            for (key, dir, tag) in [("cold_before", &cold, "c-"), ("hot_before", &hot, "h-")] {
                for name in row[key].as_array().unwrap() {
                    let name = name.as_str().unwrap();
                    assert!(NAMES.contains(&name));
                    std::fs::write(dir.join(name), format!("{tag}{name}")).unwrap();
                }
            }
            let ledger_path = root.join("ledger");
            let got = migrate_cold_data_files(&ledger_path, &cfg);
            let want_err = row["error"].as_str().unwrap();
            let got_err = match &got {
                Ok(()) => String::new(),
                Err(e) => e
                    .to_string()
                    .replace(&cold.to_string_lossy().into_owned(), "$COLD")
                    .replace(&hot.to_string_lossy().into_owned(), "$HOT")
                    .replace('\\', "/"),
            };
            assert_eq!(got_err, want_err, "row {line}");
            for (key, dir) in [("cold_after", &cold), ("hot_after", &hot)] {
                let want: BTreeMap<String, String> =
                    serde_json::from_value(row[key].clone()).unwrap();
                assert_eq!(list(dir), want, "{key} of row {line}");
            }
            n += 1;
        }
        assert_eq!(n, 5120);
    }

    /// go's `TestEnsureAndResolveGenesisDirs_migrateRestart` (#2543): once the
    /// crash DB lives in `HotDataDir`, resolving again (a node restart) finds it
    /// there. `resolve_resource_paths` is a pure path computation, so a second
    /// resolution is identical and points at `HotDataDir`; the migration's own
    /// restart case is a row of `config_dirs_oracle_rows_match_go`.
    #[test]
    fn resolving_again_after_a_restart_finds_the_crash_db_in_the_hot_dir() {
        let cfg = algo_config::Local {
            hot_data_dir: "/data/hot".to_string(),
            cold_data_dir: "/data/cold".to_string(),
            ..Default::default()
        };
        let ledger_path = Path::new("/data/ledger");
        let first = super::resolve_resource_paths(ledger_path, &cfg);
        let second = super::resolve_resource_paths(ledger_path, &cfg);
        assert_eq!(first.crash_path, second.crash_path);
        assert_eq!(second.crash_path, PathBuf::from("/data/hot/crash.sqlite"));
        assert_eq!(first.tracker_path, second.tracker_path);
    }

    /// TDD anchor for issue #953, mirroring go-algorand's
    /// `TestConfiguredResourcePaths`: explicit `TrackerDBDir`/`BlockDBDir`/
    /// `CrashDBDir` take precedence over `HotDataDir`/`ColdDataDir`, even
    /// when both are configured to different directories.
    #[test]
    fn resolve_resource_paths_honors_explicit_per_resource_overrides() {
        let cfg = algo_config::Local {
            hot_data_dir: "/data/hot".to_string(),
            cold_data_dir: "/data/cold".to_string(),
            tracker_db_dir: "/data/custom_tracker".to_string(),
            block_db_dir: "/data/custom_block".to_string(),
            crash_db_dir: "/data/custom_crash".to_string(),
            ..Default::default()
        };
        let ledger_path = Path::new("/data/ledger");
        let resolved = super::resolve_resource_paths(ledger_path, &cfg);
        assert_eq!(
            resolved.tracker_path,
            PathBuf::from("/data/custom_tracker/ledger.tracker.sqlite")
        );
        assert_eq!(
            resolved.block_path,
            PathBuf::from("/data/custom_block/ledger.block.sqlite")
        );
        assert_eq!(
            resolved.crash_path,
            PathBuf::from("/data/custom_crash/crash.sqlite")
        );
    }

    /// Confirms `resolve_resource_paths`'s output actually round-trips
    /// through `SqliteLedger::open_split`: opening the ledger at the
    /// resolved tracker/block paths must create real files at the
    /// configured `TrackerDBDir`/`BlockDBDir`, not the default ledger
    /// directory — closing the gap between the pure path-resolution logic
    /// above and go's `TestConfiguredResourcePaths`, which asserts against
    /// real files on disk.
    #[test]
    fn resolve_resource_paths_wires_into_a_real_open_split() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let tmp_dir = std::env::temp_dir().join(format!(
            "algod-rust-resource-paths-test-{}-{}",
            std::process::id(),
            nonce,
        ));
        let tracker_dir = tmp_dir.join("tracker_dir");
        let block_dir = tmp_dir.join("block_dir");
        std::fs::create_dir_all(&tracker_dir).expect("create tracker dir");
        std::fs::create_dir_all(&block_dir).expect("create block dir");

        let cfg = algo_config::Local {
            tracker_db_dir: tracker_dir.to_string_lossy().into_owned(),
            block_db_dir: block_dir.to_string_lossy().into_owned(),
            ..Default::default()
        };

        let ledger_path = tmp_dir.join("ledger");
        let resolved = super::resolve_resource_paths(&ledger_path, &cfg);

        let ledger = SqliteLedger::open_split(&resolved.tracker_path, &resolved.block_path, None)
            .expect("open ledger at resolved per-resource paths");
        drop(ledger);

        assert!(
            resolved.tracker_path.exists(),
            "tracker db must exist at the configured TrackerDBDir"
        );
        assert!(
            resolved.block_path.exists(),
            "block db must exist at the configured BlockDBDir"
        );
        // Not at the default (unconfigured) ledger directory.
        assert!(!tmp_dir.join("ledger.tracker.sqlite").exists());
        assert!(!tmp_dir.join("ledger.block.sqlite").exists());

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    // ── ParticipateAgreementControl (issue #940) ─────────────────────

    /// Builds a `ParticipateAgreementControl` wired against a real
    /// in-memory ledger, a real (never-started, so no network I/O)
    /// `WebsocketNetwork`, a real `TransactionPool`, and a fresh temp-file
    /// `ParticipationStore`/crash-db directory — everything
    /// `build_cycle`/`pause`/`resume` touch is real, matching production
    /// wiring, except the network stays offline (no listener bound, no
    /// peers dialed) since these tests only exercise the agreement
    /// `Service`'s own start/stop lifecycle, not wire traffic.
    pub(super) fn test_agreement_control() -> (ParticipateAgreementControl, PathBuf) {
        test_agreement_control_with(|_prefix| {
            let ledger = test_ledger();
            let pool = Arc::new(TransactionPool::new(
                PoolConfig::default(),
                Arc::new(PoolLedgerAdapter::new(ledger.clone()))
                    as Arc<dyn algo_pool::traits::PoolLedger>,
            ));
            (ledger, pool)
        })
    }

    /// [`test_agreement_control`] with the ledger and pool supplied by
    /// `make`, which receives the ledger prefix inside the temp directory.
    pub(super) fn test_agreement_control_with(
        make: impl FnOnce(&Path) -> (Arc<Mutex<SqliteLedger>>, Arc<TransactionPool>),
    ) -> (ParticipateAgreementControl, PathBuf) {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let tmp_dir = std::env::temp_dir().join(format!(
            "algod-rust-agreement-control-test-{}-{}-{}",
            std::process::id(),
            nonce,
            // Parallel tests can read the same clock tick (Windows clock
            // granularity), so add a process-wide sequence number.
            {
                static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            },
        ));
        std::fs::create_dir_all(&tmp_dir).expect("create tmp dir");
        let ledger_path = tmp_dir.join("ledger");
        let partkey_path = tmp_dir.join("partkeys.sqlite");

        let (ledger, pool) = make(&ledger_path);
        let phonebook = Arc::new(Phonebook::new(0, Duration::from_secs(60)));
        let gossip_node = Arc::new(WebsocketNetwork::new(
            WebsocketNetworkConfig::default(),
            phonebook,
        ));
        let part_store = ParticipationStore::open(&partkey_path).expect("open partkey store");
        drop(part_store);

        let tx_syncer = Arc::new(algo_network::TxSyncer::new(
            algo_network::TxSyncerConfig::default(),
            Arc::new(algo_network::PoolPendingTxAggregate::new(pool.clone())),
            Arc::new(algo_network::GossipTxSyncPeerSource::new(
                gossip_node.clone() as Arc<dyn GossipNode>,
                "test-v1".to_string(),
                reqwest::Client::new(),
                0,
            )),
            Arc::new(algo_network::NoOpSolicitedTxHandler),
        ));
        let control = ParticipateAgreementControl {
            ledger,
            sync_timer: algo_ledger::SyncTimer::default(),
            ledger_path: ledger_path.clone(),
            resolved_paths: ResolvedResourcePaths {
                tracker_path: algo_ledger::sqlite::tracker_path_for_prefix(&ledger_path),
                block_path: algo_ledger::sqlite::block_path_for_prefix(&ledger_path),
                crash_path: tmp_dir.join("crash.sqlite"),
                stateproof_dir: tmp_dir.clone(),
            },
            node_config: algo_config::Local::default(),
            crash_db_path: tmp_dir.join("crash.sqlite"),
            p2p_active_gossip_node: gossip_node.clone() as Arc<dyn GossipNode>,
            gossip_node,
            rt_handle: tokio::runtime::Handle::current(),
            agreement_network_config: algo_network::AgreementNetworkConfig::default(),
            partkey_path,
            resolved_genesis_id: "test-v1".to_string(),
            genesis_hash: [0xAA; 32],
            pool,
            verified_txn_cache: Arc::new(algo_validate::VerifiedTransactionCache::new(16)),
            round_advanced: Arc::new(std::sync::Condvar::new()),
            participation_metrics: Arc::new(algo_agreement::ParticipationMetrics::new()),
            agreement_message_counters: Arc::new(algo_network::AgreementMessageCounters::new()),
            apply_stall_tracker: Arc::new(algo_ledger::ApplyStallTracker::new()),
            agreement_tracer: algo_agreement::Tracer::default(),
            network_mode: NetworkMode::WsOnly,
            p2p_transport: None,
            catchup_parallel_blocks: 4,
            tx_syncer: Some(tx_syncer),
            catchup_gossip_block_fetch_timeout: Duration::from_secs(4),
            running: tokio::sync::Mutex::new(None),
            reload_in_flight: std::sync::atomic::AtomicBool::new(false),
        };
        (control, tmp_dir)
    }

    /// go falls back from `CadaverDirectory` to `ColdDataDir` to the data
    /// directory, and does not start with a size it refuses (issue #2907).
    #[test]
    fn cadaver_is_opened_where_go_opens_it() {
        let root = tempfile::tempdir().unwrap();
        let dir = |name: &str| {
            let dir = root.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            dir
        };
        let [data, cold, own] = ["data", "cold", "own"].map(dir);
        let mut cfg = algo_config::Local::default();
        assert!(open_cadaver(&cfg, &data).unwrap().is_none());
        cfg.cadaver_size_target = 1 << 20;
        for (expected, configure) in [(&data, None), (&cold, Some(0)), (&own, Some(1))] {
            match configure {
                Some(0) => cfg.cold_data_dir = cold.display().to_string(),
                Some(_) => cfg.cadaver_directory = own.display().to_string(),
                None => {}
            }
            assert!(!expected.join("agreement.cdv").exists());
            assert!(open_cadaver(&cfg, &data).unwrap().is_some());
            assert!(expected.join("agreement.cdv").exists());
        }
        cfg.cadaver_size_target = 1;
        let err = open_cadaver(&cfg, &data).unwrap_err();
        let text = "agreement: cadaver filesize too small: 1 < 102400";
        assert_eq!(err.root_cause().to_string(), text);
    }

    /// A pause and a restart of the service do not start the cadaver anew: go
    /// keeps its tracer (issue #2907).
    #[tokio::test]
    async fn cadaver_goes_on_after_a_pause() {
        use algo_agreement::trace::{Cadaver, CadaverReader, CadaverRecord};
        let (mut control, tmp_dir) = test_agreement_control();
        let cadaver = Cadaver::open(1 << 30, &tmp_dir, "").unwrap().unwrap();
        control.agreement_tracer =
            algo_agreement::Tracer::default().with_cadaver(Some(Arc::new(Mutex::new(cadaver))));
        for _ in 0..2 {
            control.resume().await;
            control.pause().await;
        }
        let file = std::fs::read(tmp_dir.join("agreement.cdv")).unwrap();
        let records = CadaverReader::new(&file[..]).read_all().unwrap();
        let metas = records
            .iter()
            .filter(|r| matches!(r, CadaverRecord::Meta(_) | CadaverRecord::EndOfSequence));
        assert_eq!(metas.count(), 1);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    /// TDD anchor for issue #940: `resume()` must actually start a live
    /// agreement `Service` + `CatchupService` pair (not silently do
    /// nothing), and `pause()` must cleanly stop it, leaving the control
    /// idle again — mirroring `LiveCatchupManager::start_catchup`/the
    /// `drive` cleanup path pausing/resuming a `NormalSyncControl`
    /// (`live_catchup.rs`).
    #[tokio::test]
    async fn resume_starts_a_cycle_and_pause_cleanly_stops_it() {
        let (control, tmp_dir) = test_agreement_control();

        assert!(control.running.lock().await.is_none(), "must start idle");

        control.resume().await;
        assert!(
            control.running.lock().await.is_some(),
            "resume() must start a running agreement cycle"
        );

        control.pause().await;
        assert!(
            control.running.lock().await.is_none(),
            "pause() must fully stop the cycle and clear the running state"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    /// Issue #2735: go's `SetCatchpointCatchupMode(true)` stops
    /// `txPoolSyncerService` with the other services and `(false)` starts it
    /// again on the new catchup service's `InitialSyncDone`
    /// (`node/node.go:1271-1320`).
    #[tokio::test]
    async fn pause_stops_the_tx_syncer_and_resume_restarts_it() {
        let (control, tmp_dir) = test_agreement_control();
        let syncer = control
            .tx_syncer
            .clone()
            .expect("test control has a tx syncer");

        control.resume().await;
        assert!(syncer.is_running(), "resume() starts the tx syncer");
        control.pause().await;
        assert!(!syncer.is_running(), "pause() stops the tx syncer");
        control.resume().await;
        assert!(syncer.is_running(), "a second resume() restarts it");
        control.pause().await;

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    /// `resume()` must be a no-op when a cycle is already running — mirrors
    /// `NormalSyncControl::resume`'s doc contract ("A no-op if it's already
    /// running") that `LiveCatchupManager` and `node.rs`'s
    /// `FollowLoopControl` both already rely on.
    #[tokio::test]
    async fn resume_is_a_no_op_when_already_running() {
        let (control, tmp_dir) = test_agreement_control();

        control.resume().await;
        assert!(control.running.lock().await.is_some());

        // A second resume() must not replace (or duplicate) the running
        // cycle.
        control.resume().await;
        assert!(control.running.lock().await.is_some());

        control.pause().await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    /// `pause()` must be a no-op (not panic) when nothing is running —
    /// mirrors `NormalSyncControl::pause`'s implicit contract and the
    /// shutdown path in `run()` calling `agreement_control.pause().await`
    /// unconditionally even when a live catchpoint catchup already paused
    /// it.
    #[tokio::test]
    async fn pause_is_a_no_op_when_nothing_is_running() {
        let (control, tmp_dir) = test_agreement_control();
        control.pause().await;
        assert!(control.running.lock().await.is_none());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    /// The full pause -> resume cycle must be safely repeatable multiple
    /// times in a row against the *same* control instance and the *same*
    /// underlying ledger — the exact shape a live catchpoint catchup drives
    /// it through repeatedly across a node's lifetime (`start_catchup`
    /// pauses, the catchup finishes or is aborted, `drive`'s cleanup
    /// resumes; a later `start_catchup` repeats this). Each `build_cycle`
    /// call constructs entirely fresh bridge/service instances (see
    /// `ParticipateAgreementControl`'s doc comment), so this is the
    /// regression guard that repeating that construct/destroy cycle never
    /// panics, hangs, or leaves the control wedged.
    #[tokio::test]
    async fn pause_resume_cycle_repeats_safely_multiple_times() {
        let (control, tmp_dir) = test_agreement_control();

        for _ in 0..3 {
            control.resume().await;
            assert!(control.running.lock().await.is_some());
            control.pause().await;
            assert!(control.running.lock().await.is_none());
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    // -- Issue #2343: "requested block is not available" is a tip answer ----

    /// A block-service peer that answers every request like go's
    /// `blockService` does for a round it does not have: an `Error` topic
    /// ("requested block is not available") plus the 8-byte `latest` round.
    struct NotAvailablePeer {
        addr: String,
        requests: std::sync::atomic::AtomicUsize,
    }

    impl algo_network::gossip_node::Peer for NotAvailablePeer {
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

    #[async_trait::async_trait]
    impl algo_network::UnicastPeer for NotAvailablePeer {
        async fn request(
            &self,
            _tag: algo_network::Tag,
            _topics: algo_network::topics::Topics,
        ) -> Result<algo_network::topics::Topics, algo_network::errors::PeerError> {
            self.requests
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(algo_network::topics::Topics::from_vec(vec![
                algo_network::topics::Topic::new(
                    algo_network::topics::ERROR_KEY,
                    b"requested block is not available".to_vec(),
                ),
                algo_network::topics::Topic::new(
                    algo_network::topics::LATEST_ROUND_KEY,
                    7u64.to_be_bytes().to_vec(),
                ),
            ]))
        }
        async fn respond(
            &self,
            _request_hash: u64,
            _topics: algo_network::topics::Topics,
        ) -> Result<(), algo_network::errors::PeerError> {
            Ok(())
        }
    }

    /// go's `wsFetcherClient.requestBlock` turns that answer into
    /// `noBlockForRoundError`, which `fetchAndWrite` counts per peer against
    /// `errNoBlockForRoundThreshold` (issue #2729).
    /// Flattening it into a generic network error made every fetch worker
    /// retry its future round at once (~550 requests/s per node at the tip).
    #[test]
    fn a_not_available_answer_is_a_no_block_for_round_not_a_network_error() {
        let peer = Arc::new(NotAvailablePeer {
            addr: "relay:4161".into(),
            requests: std::sync::atomic::AtomicUsize::new(0),
        });
        let peers: Vec<Arc<dyn algo_network::gossip_node::UnicastPeer>> = vec![peer.clone()];
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let err = rt
            .block_on(fetch_block_via_unicast_peers(
                peers,
                Round(8),
                Duration::from_secs(2),
            ))
            .expect_err("the peer has no such block");
        assert!(
            matches!(err, FetchError::NoBlockForRound { round } if round == Round(8)),
            "got {err:?}"
        );
    }

    /// Issue #2727: go's catchup pass asks the peers that dialed this node as
    /// its `PeersConnectedIn` class (`catchup/service.go:950-955`,
    /// `network/wsNetwork.go:564-570`). A relay with only an inbound peer
    /// must hand that peer to the pass as `incoming`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_ws_pass_peers_include_the_peers_that_dialed_this_node() {
        use algo_network::ws_network::{WebsocketNetwork, WebsocketNetworkConfig};
        let build = |relay: bool| {
            let phonebook = Arc::new(algo_network::phonebook::Phonebook::new(
                10,
                Duration::from_secs(60),
            ));
            Arc::new(WebsocketNetwork::new(
                WebsocketNetworkConfig {
                    genesis_id: "test-v1.0".to_string(),
                    network_id: "test".to_string(),
                    net_address: relay.then(|| "127.0.0.1:0".to_string()),
                    relay_messages: relay,
                    gossip_fanout: 2,
                    mesh_interval: Duration::from_secs(3600),
                    ..Default::default()
                },
                phonebook,
            ))
        };
        let relay = build(true);
        relay.start_arc().await.expect("relay start");
        let (relay_addr, listening) = relay.address();
        assert!(listening);
        let node = build(false);
        node.phonebook().replace_peer_list(
            std::slice::from_ref(&relay_addr),
            "test",
            algo_network::peer_role::RELAY_ROLE,
        );
        node.start_arc().await.expect("node start");
        node.request_connect_outgoing(false).await;

        let source = UnicastPeerSource::Ws(Arc::clone(&relay));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut peers = source.peers().await;
        while peers.incoming.is_empty() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
            peers = source.peers().await;
        }
        assert_eq!(peers.incoming.len(), 1, "the node that dialed the relay");
        assert!(peers.outgoing.is_empty(), "the relay dialed no one");

        node.stop().await;
        relay.stop().await;
    }
}

#[cfg(test)]
#[path = "participate_go_ledger_tests.rs"]
mod go_ledger_tests;

#[cfg(test)]
#[path = "participate_group_delta_tests.rs"]
mod group_delta_tests;

#[cfg(test)]
#[path = "participate_exec_tests.rs"]
mod exec_admission_tests;

#[cfg(test)]
#[path = "participate_wal_pin_tests.rs"]
mod wal_pin_tests;

#[cfg(test)]
mod preset_genesis_seed_tests {
    use super::*;

    /// Issue #2069: a fresh ledger is seeded from a preset's embedded genesis
    /// (no `--genesis-json`), and a second call is a no-op.
    #[test]
    fn fresh_ledger_seeds_from_embedded_voimain_genesis() {
        let g = crate::commands::network_common::vendored_genesis_json("voimain", "voimain-v1.0")
            .expect("voimain genesis");
        let mut l = SqliteLedger::open_in_memory().expect("ledger");
        assert!(!l.has_account_totals().unwrap());
        seed_ledger_from_genesis_str(&mut l, g, "test", 0).expect("seed");
        assert!(l.has_account_totals().unwrap());
        assert!(l.online_stake().unwrap() > 0);
        assert_eq!(l.current_round().0, 0);
        // Restart against the populated ledger: no-op, not an error.
        seed_ledger_from_genesis_str(&mut l, g, "test", 0).expect("re-seed no-op");
    }

    #[test]
    fn mismatched_genesis_id_gets_no_embedded_seed() {
        assert!(
            crate::commands::network_common::vendored_genesis_json("voimain", "other-v1").is_none()
        );
    }
}
