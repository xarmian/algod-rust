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

//! Production `NodeInterface` implementation for the `algod-rust` binary.
//!
//! Backs the REST API crate's [`NodeInterface`] trait with a live
//! [`SqliteLedger`] and cached genesis / build metadata. This file is the
//! *skeleton* established by PLAN-74 / TASK-75 — it covers the read-only
//! surface (status, genesis, block lookups, account state). PLAN-36
//! TASK-128 wired `get_state_delta_for_round` to the ledger's in-memory
//! `DeltaCache` rolling window.
//! Downstream tasks layer additional methods onto the same struct:
//!
//! - Pool methods (`TASK-76`) — `pending_transactions`, `get_pending_transaction`
//! - Broadcast methods (`TASK-77`) — `broadcast_signed_tx_group`,
//!   `async_broadcast_signed_tx_group`
//! - Simulation (`TASK-78`) — `simulate`, via `algo_ledger::simulation::Simulator`
//! - CLI wiring (`TASK-79`) — `commands/participate.rs` constructs
//!   [`AlgodNodeInterface`] when `--rest-listen` is provided and hands
//!   it to [`algo_rest_api::server::ApiServer`].
//!
//! Reference: `../go-algorand/daemon/algod/api/server/v2/handlers.go` @
//! `v4.6.0-stable` (the trait is modeled after `v2.NodeInterface`).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use algo_agreement::metrics::ParticipationMetrics;
use algo_codec::{
    canonical_encode_block_header, compute_block_digest, compute_txn_id, decode_block,
};
use algo_ledger::apply::ApplyData;
use algo_ledger::erasable_db::ErasableDb;
use algo_ledger::participation::{
    restore_participation, Participation, ParticipationID, ParticipationRecord, ParticipationStore,
    StateProofKeys,
};
use algo_ledger::simulation::{
    AppInitialState, AvmValueTrace, ExecTraceConfig, OpcodeTraceUnit, ProgramTrace,
    ResourcesInitialStates, ResultEvalOverrides, SimulationRequest, SimulationResult, Simulator,
    SimulatorError, StateChange, StateChangeKind, StateChangeOp, TransactionTrace, TxnGroupResult,
    TxnResult,
};
use algo_ledger::store_trait::LedgerStore;
use algo_ledger::{PoolRead, SqliteLedger, StateDelta, StateDeltaSubset};
use algo_network::gossip_node::{GossipNode, PeerOption};
use algo_network::local_tx_broadcast::{LocalTxBroadcaster, LocalTxError};
use algo_pool::TransactionPool;
use algo_rest_api::models::{
    ApplicationInitialStates, ApplicationKVStorage, ApplicationLocalReference,
    ApplicationStateOperation, AssetHoldingReference, AvmKeyValue, AvmValue, BoxReference,
    PreEncodedTxInfo, ScratchChange, SimulateInitialStates, SimulateRequest, SimulateResponse,
    SimulateTraceConfig, SimulateTransactionGroupResult, SimulateTransactionResult,
    SimulateUnnamedResourcesAccessed, SimulationEvalOverrides, SimulationOpcodeTraceUnit,
    SimulationTransactionExecTrace,
};
use algo_rest_api::node::{
    AccountLookup, AppResourceLookup, AppResourceWithIDs, ApplicationLookup, AssetLookup,
    AssetResourceLookup, AssetResourceWithIDs, BuildVersion, CatchupStartResult, NodeError,
    NodeInterface, NodeStatus, PeerInfo, PeerNetworkType, ProtocolSwitchInfo, SupplyInfo,
    TxnGroupDeltaWithIds, TxnWithStatus,
};
use algo_types::consensus::consensus_params_for_version;
use algo_types::{
    AccountData, Address, AppLocalState, AppParams, AssetHolding, AssetParams, AssetParamsRecord,
    Block, BlockHeader, ConsensusParams, Digest, Round, SignedTransaction,
};
use async_trait::async_trait;
use sha2::{Digest as _, Sha512_256};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::warn;

/// Default upgrade-vote window length (in rounds) for the current Algorand
/// mainnet protocol.
///
/// The Rust `ConsensusParams` struct does not yet surface `UpgradeVoteRounds`
/// (it lives in go-algorand's `config.ConsensusParams`, not `protocol`), so we
/// hard-code the v41 value here. When the field is ported into
/// `algo_types::ConsensusParams`, this constant should be removed and the
/// trait method should pull the value from [`Self::current_protocol`].
///
/// Reference: `../go-algorand/config/consensus.go` — `UpgradeVoteRounds` for
/// `v41` @ `v4.6.0-stable`.
const DEFAULT_UPGRADE_VOTE_ROUNDS: u64 = 10_000;

/// Default upgrade-approval threshold (number of yes-votes required) for the
/// current Algorand mainnet protocol.
///
/// See [`DEFAULT_UPGRADE_VOTE_ROUNDS`] for the rationale — same hard-coding
/// applies. Reference: `../go-algorand/config/consensus.go` —
/// `UpgradeThreshold` for `v41`.
const DEFAULT_UPGRADE_THRESHOLD: u64 = 9_000;

/// Polling interval used by [`AlgodNodeInterface::wait_for_round`] when no
/// asynchronous round-commit notification channel is available.
///
/// The REST handler already wraps `wait_for_round` in a `tokio::select!` with
/// a caller-supplied timeout, so a coarse poll is acceptable. Once the
/// adapter is wired into the live agreement-side block-commit path (TASK-79),
/// this should be replaced with a `tokio::sync::watch<u64>` receiver driven
/// by the commit loop.
const WAIT_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Default backlog size for the `async_broadcast_signed_tx_group` admission
/// semaphore, matching go-algorand's `TxBacklogSize = 26000` default in
/// `config/localTemplate.go` @ `v4.6.0-stable`. Under saturation the async
/// trait method returns an error rather than spawning unbounded tasks.
/// TASK-79 will wire this through `algod-rust.toml` so operators can tune
/// it from the node config.
const DEFAULT_ASYNC_BACKLOG_SIZE: usize = 26_000;

/// How many recent rounds `get_pending_transaction` scans for a committed
/// transaction when the pool no longer holds it. A dev node produces one block
/// per submission, so this window is rarely deep in practice; the cap bounds the
/// worst-case scan. Roughly the default transaction validity window.
const CONFIRM_LOOKBACK_ROUNDS: u64 = 1000;

/// Construction-time configuration for [`AlgodNodeInterface`].
///
/// All fields are cached on the adapter so per-call trait methods stay
/// branch-free. Callers (the `participate` subcommand today, a future `serve`
/// subcommand tomorrow) populate this from the genesis file, build-time
/// environment, and node configuration before constructing the adapter.
#[derive(Debug, Clone)]
pub struct NodeInterfaceConfig {
    /// Genesis ID string, e.g. `"mainnet-v1.0"`.
    pub genesis_id: String,
    /// Genesis block hash (32 bytes).
    pub genesis_hash: Digest,
    /// Full contents of the `genesis.json` file. Returned verbatim by the
    /// `/genesis` endpoint — must match the on-disk bytes exactly so clients
    /// that hash the response agree with nodes that read the file directly.
    pub genesis_json: String,
    /// Build-time version information (from [`BuildVersion::from_build_env`]
    /// or an equivalent source).
    pub build_version: BuildVersion,
    /// Fallback protocol version used before any blocks have been committed
    /// (i.e. when `SqliteLedger::protocol()` returns an empty string). This
    /// is typically the genesis protocol version.
    pub default_protocol: String,
}

/// Follower-node sync-round state (issue #951), mirroring go's
/// `catchup.Service.disableSyncRound` field as driven by
/// `AlgorandFollowerNode.SetSyncRound`/`GetSyncRound`/`UnsetSyncRound`
/// (`node/follower_node.go`).
///
/// Go stores the caller's requested round plus a `MaxAcctLookback` offset
/// (`disableSyncRound := rnd + MaxAcctLookback`) so the ledger's delta-cache
/// window never falls out from under an in-flight sync; `GetSyncRound`
/// subtracts the same offset back off (`basics.SubSaturate`). This struct
/// reproduces that arithmetic exactly, plus go's `SetDisableSyncRound`
/// validation (`rnd < ledger.LastRound()` is rejected) and the
/// `SetCatchpointCatchupMode(false)` reset (`SetSyncRound(ledger.LastRound
/// ())`) via [`crate::live_catchup::SyncRoundResetHook`].
///
/// Shared (via `Arc`) between the [`AlgodNodeInterface`] that exposes it
/// through the `NodeInterface` trait and — only when `node start --follow
/// <peer>` also attaches a live catchpoint-catchup toggle — the
/// [`crate::live_catchup::LiveCatchupManager`] that resets it on catchup
/// completion.
pub struct FollowerSyncRoundState {
    ledger: Arc<Mutex<SqliteLedger>>,
    /// `config.json`'s `MaxAcctLookback` (go default `4`).
    max_acct_lookback: u64,
    /// The raw `disableSyncRound` value (already offset by
    /// `max_acct_lookback`); `None` means "unset" (go's zero value).
    raw_disable_sync_round: Mutex<Option<u64>>,
}

impl FollowerSyncRoundState {
    /// Construct follower sync-round state, initializing it to the
    /// ledger's current round + 1 — mirroring go's `MakeFollower`:
    /// `node.SetSyncRound(node.Ledger().LatestTrackerCommitted() + 1)`, so
    /// nothing falls out of the delta-cache window before the first real
    /// sync-round request arrives.
    pub fn new(ledger: Arc<Mutex<SqliteLedger>>, max_acct_lookback: u64) -> Arc<Self> {
        let current_round = ledger.lock().map(|l| l.current_round().0).unwrap_or(0);
        let initial = current_round + 1 + max_acct_lookback;
        // Seed `earliest_round` (go's `dbRound`) to match the sync round
        // this state starts at, so a simulate request for a round behind it
        // is rejected from process start, not just after the first explicit
        // `SetSyncRound` call. See `LedgerStore::earliest_round`.
        if let Ok(mut l) = ledger.lock() {
            l.set_earliest_round(Round(current_round + 1));
        }
        Arc::new(Self {
            ledger,
            max_acct_lookback,
            raw_disable_sync_round: Mutex::new(Some(initial)),
        })
    }

    /// go's `AlgorandFollowerNode.GetSyncRound`: `0` when unset.
    fn get(&self) -> u64 {
        let raw = self
            .raw_disable_sync_round
            .lock()
            .ok()
            .and_then(|g| *g)
            .unwrap_or(0);
        raw.saturating_sub(self.max_acct_lookback)
    }

    /// go's `AlgorandFollowerNode.SetSyncRound` /
    /// `catchup.Service.SetDisableSyncRound`: rejects a round that would
    /// put the disable-sync-round boundary behind the ledger's current
    /// round (go: `ErrSyncRoundInvalid`).
    fn set(&self, round: u64) -> Result<(), String> {
        let disable_sync_round = round.saturating_add(self.max_acct_lookback);
        let last_round = self.ledger.lock().map(|l| l.current_round().0).unwrap_or(0);
        if disable_sync_round < last_round {
            return Err("sync round invalid".to_string());
        }
        if let Ok(mut guard) = self.raw_disable_sync_round.lock() {
            *guard = Some(disable_sync_round);
        }
        // Advance the ledger's `dbRound`-equivalent to this sync round: a
        // follower node has no tracked state before the round it was told
        // to sync to, so a simulate request behind it must fail the same
        // way go's accountupdates `RoundOffsetError` does. See
        // `LedgerStore::earliest_round`.
        if let Ok(mut l) = self.ledger.lock() {
            l.set_earliest_round(Round(round));
        }
        Ok(())
    }

    /// go's `AlgorandFollowerNode.UnsetSyncRound` /
    /// `catchup.Service.UnsetDisableSyncRound`.
    fn unset(&self) {
        if let Ok(mut guard) = self.raw_disable_sync_round.lock() {
            *guard = None;
        }
        // No sync-round restriction in effect: lift the earliest-round
        // floor back to genesis (no restriction).
        if let Ok(mut l) = self.ledger.lock() {
            l.set_earliest_round(Round(0));
        }
    }
}

#[async_trait]
impl crate::live_catchup::SyncRoundResetHook for FollowerSyncRoundState {
    /// go's `AlgorandFollowerNode.SetCatchpointCatchupMode(false)`:
    /// `node.SetSyncRound(node.ledger.LastRound())` before resuming normal
    /// sync. Swallows the (extremely unlikely) validation error the same
    /// way go does — the resume path doesn't handle `SetSyncRound`
    /// failing, it just logs a warning (`node/follower_node.go`).
    async fn reset_sync_round(&self) {
        let last_round = self.ledger.lock().map(|l| l.current_round().0).unwrap_or(0);
        if let Err(e) = self.set(last_round) {
            warn!(error = %e, "unable to set sync round while resuming fast catchup");
        }
    }
}

/// Production `NodeInterface` adapter backed by a live [`SqliteLedger`] and
/// (optionally) an in-memory [`TransactionPool`] + [`LocalTxBroadcaster`].
///
/// Cheap to clone-by-`Arc` and share across REST handlers. The adapter
/// exposes read-heavy methods plus pool lookups and tx broadcast; simulate
/// and participation-key installation are still added by downstream
/// PLAN-74 tasks. The pool and broadcaster are optional so tests and
/// subcommands that don't need write paths (e.g. read-only catchpoint
/// replay) can construct the adapter without them — the dependent trait
/// methods fall back to [`NodeError::NotImplemented`] when the collaborator
/// is absent.
pub struct AlgodNodeInterface {
    ledger: Arc<Mutex<SqliteLedger>>,
    pool: Option<Arc<TransactionPool>>,
    broadcaster: Option<Arc<LocalTxBroadcaster>>,
    /// Bounded admission semaphore for
    /// [`NodeInterface::async_broadcast_signed_tx_group`] — shed load
    /// instead of spawning unbounded `tokio::spawn` tasks. Mirrors
    /// go-algorand's `backlogQueue` in `data/txHandler.go`. Default
    /// capacity is [`DEFAULT_ASYNC_BACKLOG_SIZE`]; override via
    /// [`Self::with_async_backlog_capacity`].
    async_backlog_permits: Arc<Semaphore>,
    /// Optional shutdown signal. When the enclosing subcommand's
    /// cancellation token fires,
    /// [`NodeInterface::wait_for_round`] terminates its polling loop
    /// early with [`NodeError::Timeout`] so in-flight
    /// `wait-for-block-after` handlers don't hold the REST server's
    /// graceful-shutdown future open until their own 60s deadline
    /// expires. Also exposed via [`NodeInterface::shutdown_signal`] so
    /// the default `get_state_proof_transaction_for_round` scan
    /// (`crates/node/algo-rest-api/src/node.rs`) interrupts promptly on
    /// shutdown too (issue #1079). Unset for read-only / test contexts —
    /// the adapter still polls/scans until the caller-supplied timeout
    /// arrives.
    shutdown_token: Option<CancellationToken>,
    genesis_id: String,
    genesis_hash: Digest,
    genesis_json: String,
    build_version: BuildVersion,
    default_protocol: String,
    /// When set, `broadcast_signed_tx_group` ingests the group into the pool and
    /// immediately produces a single block (single-node, no agreement) — go's
    /// dev mode. Requires a pool; no broadcaster/gossip is used. See
    /// [`crate::dev_producer`].
    dev_mode: bool,
    /// Serializes dev-mode production so concurrent submissions don't assemble
    /// against the same round before each other's `on_new_block` drains the
    /// pool. Mirrors go's `node.mu.Lock()` in dev-mode `BroadcastSignedTxGroup`.
    dev_produce_lock: Arc<tokio::sync::Mutex<()>>,
    /// Optional participation-key store backing the `/v2/participation*`
    /// endpoints (list/get/install/remove/append/generate). Persisted to
    /// `<genesisDir>/partregistry.sqlite` by `node start`, mirroring go's
    /// `config.ParticipationRegistryFilename` at
    /// `../go-algorand/node/node.go:868`. Absent for read-only / test contexts
    /// — the participation trait methods then report
    /// [`NodeError::NotImplemented`]. Wrapped in a `Mutex` because the
    /// underlying rusqlite `Connection` is not `Sync`.
    part_store: Option<Arc<Mutex<ParticipationStore>>>,
    /// Dev-mode block-timestamp offset (`/v2/devmode/blocks/offset`). `None`
    /// until set; when `Some(offset)` each dev block's timestamp is fixed at
    /// `prev.timestamp + offset` instead of the proposer wall clock. Shared with
    /// the dev-production path. Get/set are dev-mode only (the trait methods
    /// error when `dev_mode` is false), mirroring go's
    /// `AlgorandFullNode.timestampOffset` at
    /// `../go-algorand/node/node.go:137,1505-1521`.
    timestamp_offset: Arc<Mutex<Option<i64>>>,
    /// Debug profiling rates `(mutex_rate, block_rate)` backing
    /// `GET/PUT /debug/settings/pprof`. go stores these as live runtime values
    /// via `runtime.SetMutexProfileFraction` / `SetBlockProfileRate`; the Rust
    /// node has no equivalent runtime profiler, so they are held here as plain
    /// settings so the round-trip the SDK/`goal` exercises (set, then get
    /// returns the same values) still works. See
    /// `../go-algorand/daemon/algod/api/server/v2/handlers.go:2109-2151`.
    debug_settings_prof: Arc<Mutex<(u64, u64)>>,
    /// Consensus-participation counters shared with the agreement service
    /// (issue #473). `Some` only for the `participate` command, which creates
    /// the collector before starting the REST server and hands the same handle
    /// to `Service::with_metrics`. `None` everywhere else (`serve`, dev mode,
    /// read-only inspection), which is what makes `/metrics` and
    /// `/v2/participation/status` answer 404 on a non-participating node.
    participation_metrics: Option<Arc<ParticipationMetrics>>,
    /// Per-message-type agreement handled/dropped counters (issue #1134).
    /// `Some` only for the `participate` command, mirroring
    /// `participation_metrics` — `None` everywhere else.
    agreement_message_counters: Option<Arc<algo_network::AgreementMessageCounters>>,
    /// Stalled-on-invalid-block tracker (issue #1677), shared with the
    /// ledger bridges that record block-apply failures. `Some` only for the
    /// `participate` command; `None` elsewhere (no stall is ever reported).
    apply_stall_tracker: Option<Arc<algo_ledger::ApplyStallTracker>>,
    /// Per-tag inbound-gossip `pool.remember()` failure counters (issue
    /// #1134). `Some` only when a [`Self::with_pool`]-attached node also
    /// registers a `TxTagHandler` for inbound TX traffic (the `participate`
    /// and `node start` commands) — `None` for read-only/test contexts.
    tx_pool_remember_counter: Option<Arc<algo_network::TxPoolRememberCounter>>,
    /// Per-tag inbound-gossip `pool.test()` (`checkAlreadyCommitted`-
    /// equivalent) rejection counters (issue #1251). `Some` only when a
    /// [`Self::with_pool`]-attached node also registers a `TxTagHandler`
    /// for inbound TX traffic — `None` for read-only/test contexts, same
    /// lifetime rules as `tx_pool_remember_counter`.
    tx_pool_check_counter: Option<Arc<algo_network::TxPoolCheckCounter>>,
    /// See [`Self::with_network_metrics`].
    network_metrics: Option<Arc<algo_network::metrics::NetworkTagMetrics>>,
    /// See [`Self::with_p2p_relay_counters`].
    p2p_relay_counters: Option<Arc<algo_network::P2pRelayCounters>>,
    /// See [`Self::with_block_service_counters`].
    block_service_counters: Option<Arc<algo_network::BlockServiceCounters>>,
    /// The WebSocket gossip network, if this node has one active
    /// (`NetworkMode::WsOnly`/`Hybrid`). Backs `GET /v2/node/peers`'
    /// `"ws"`-typed entries via [`GossipNode::get_peers`]. `None` for
    /// read-only/test contexts and `NetworkMode::P2pOnly` nodes.
    ws_network: Option<Arc<dyn GossipNode>>,
    /// The libp2p gossip transport, if this node has one active
    /// (`NetworkMode::P2pOnly`/`Hybrid`). Backs `GET /v2/node/peers`'
    /// `"p2p"`-typed entries. `None` for read-only/test contexts and
    /// `NetworkMode::WsOnly` nodes.
    p2p_network: Option<Arc<dyn GossipNode>>,
    /// `config.json`'s `EnableDeveloperAPI` (issue #751). Independent of
    /// `dev_mode` — see [`Self::enable_developer_api`]'s trait-method doc
    /// comment for the conflation bug this fixes and the OR-with-`dev_mode`
    /// convenience behavior preserved for `--dev`.
    enable_developer_api_cfg: bool,
    /// `config.json`'s `EnableExperimentalAPI` (issue #751). Previously a
    /// hardcoded trait-default `false` with no config wiring at all.
    enable_experimental_api_cfg: bool,
    /// `config.json`'s `MaxAPIResourcesPerAccount` (issue #751), replacing
    /// the prior hardcoded `100_000` trait-default-only value.
    max_api_resources_per_account_cfg: u64,
    /// `config.json`'s `MaxAPIBoxPerApplication` (issue #751), same fix as
    /// `max_api_resources_per_account_cfg`.
    max_api_box_per_application_cfg: u64,
    /// `config.json`'s `EnableRuntimeMetrics` (issue #776). Gates whether
    /// `GET /metrics` includes the Go-runtime-equivalent process counters
    /// from `algo_rest_api::process_metrics::RuntimeMetricsSnapshot`.
    enable_runtime_metrics_cfg: bool,
    /// `config.json`'s `EnableNetDevMetrics` (issue #776). Gates whether
    /// `GET /metrics` includes the network-interface byte counters from
    /// `algo_rest_api::process_metrics::NetDevMetricsSnapshot`.
    enable_netdev_metrics_cfg: bool,
    /// `config.json`'s `Archival` (issue #1318). Mirrors go's
    /// `node.config.Archival` guard in `node/node.go`'s `StartCatchup`:
    /// an archival node already retains full history, so starting a
    /// catchpoint (fast) catchup is rejected outright rather than delegated
    /// to `catchup_manager`.
    archival_cfg: bool,
    /// Live catchpoint-catchup mode toggle (issue #937). `Some` only for
    /// commands that construct a
    /// [`live_catchup::LiveCatchupManager`](crate::live_catchup::LiveCatchupManager)
    /// — today, `node start --follow <peer>` (see `commands/node.rs`).
    /// `None` everywhere else, in which case `start_catchup`/`abort_catchup`
    /// report [`NodeError::NotImplemented`], matching this trait's default.
    catchup_manager: Option<Arc<crate::live_catchup::LiveCatchupManager>>,
    /// The normal sync's timer, for `catchup-time` (issue #2905).
    sync_timer: algo_ledger::SyncTimer,
    /// Follower-node sync-round state (issue #951). `Some` only for a real
    /// in-process, ledger-owning follower node (`node start --follow
    /// <peer>`, see `commands/node.rs`) — `is_follower_mode()` returns
    /// `true` exactly when this is `Some`, matching go's
    /// `AlgorandFollowerNode` being a distinct node type from
    /// `AlgorandFullNode` rather than a runtime flag on one type.
    follower_sync_round: Option<Arc<FollowerSyncRoundState>>,
    /// Lock-free committed-state reads (issue #1764): `get_block`,
    /// `get_block_header`, `get_block_hash`, `get_block_raw_msgpack` and the
    /// account lookups are served from read-only connections so they never
    /// wait behind a block apply holding `ledger`. Resolves to `None` for
    /// in-memory ledgers, which keep the locked path.
    read_pool: algo_ledger::LazyReadPool,
}

impl AlgodNodeInterface {
    /// Construct a new adapter without a transaction pool or broadcaster
    /// — suitable for read-only ledger inspection. Pool- and
    /// broadcaster-dependent trait methods will report
    /// `NodeError::NotImplemented` until the collaborators are attached via
    /// [`Self::with_pool`] / [`Self::with_broadcaster`].
    pub fn new(ledger: Arc<Mutex<SqliteLedger>>, config: NodeInterfaceConfig) -> Self {
        Self {
            read_pool: algo_ledger::LazyReadPool::primed(&ledger),
            ledger,
            pool: None,
            broadcaster: None,
            async_backlog_permits: Arc::new(Semaphore::new(DEFAULT_ASYNC_BACKLOG_SIZE)),
            shutdown_token: None,
            genesis_id: config.genesis_id,
            genesis_hash: config.genesis_hash,
            genesis_json: config.genesis_json,
            build_version: config.build_version,
            default_protocol: config.default_protocol,
            dev_mode: false,
            dev_produce_lock: Arc::new(tokio::sync::Mutex::new(())),
            part_store: None,
            timestamp_offset: Arc::new(Mutex::new(None)),
            debug_settings_prof: Arc::new(Mutex::new((0, 0))),
            participation_metrics: None,
            agreement_message_counters: None,
            apply_stall_tracker: None,
            tx_pool_remember_counter: None,
            tx_pool_check_counter: None,
            network_metrics: None,
            p2p_relay_counters: None,
            block_service_counters: None,
            ws_network: None,
            p2p_network: None,
            enable_developer_api_cfg: false,
            enable_experimental_api_cfg: false,
            max_api_resources_per_account_cfg: 100_000,
            max_api_box_per_application_cfg: 100_000,
            enable_runtime_metrics_cfg: false,
            enable_netdev_metrics_cfg: false,
            archival_cfg: false,
            catchup_manager: None,
            sync_timer: algo_ledger::SyncTimer::default(),
            follower_sync_round: None,
        }
    }

    /// One committed read for an account lookup: `read(reader, rewards_level)`
    /// on a single read-pool snapshot, returning `(committed round, rewards
    /// level, result)`. The tip's rewards level is read FIRST, so a snapshot
    /// with no readable tip header is abandoned before any scan runs and the
    /// locked ledger answers (the same composition on the same SQL, the level
    /// from the same persisted header). ONLY snapshot-level failures fall
    /// back (no pool, a pool read error, an unreadable tip header); an `Err`
    /// from `read` itself (overflow, an internal error) is returned as is,
    /// with no second scan.
    fn committed_read<T>(
        &self,
        method: &'static str,
        path: ReadPath,
        read: impl Fn(&dyn algo_ledger::ResourceReads, u64) -> Result<T, NodeError>,
    ) -> Result<(u64, u64, T), NodeError> {
        use algo_ledger::ResourceReads as _;
        if path == ReadPath::Pool {
            let pooled = self.pooled_resources(|r| {
                let level = r.committed_rewards_level().ok()?;
                Some((level, read(r, level)))
            });
            match pooled {
                Some((round, Some((level, Ok(v))))) => return Ok((round, level, v)),
                Some((_, Some((_, Err(e))))) => return Err(e),
                // `Some((_, None))`: the snapshot worked but the tip's rewards
                // level cannot be read (DIV-009 in-flight row, bad header) --
                // deterministic, so no fresh retry, the locked ledger decides.
                _ => {}
            }
        }
        let ledger = self.lock_ledger(method)?;
        let round = Self::committed_round(&ledger, method)?;
        let level = ledger
            .committed_rewards_level()
            .map_err(|e| NodeError::Internal(format!("{method}: rewards level: {e}")))?;
        let v = Self::whole(&ledger, method, |ledger| read(ledger, level))??;
        Ok((round, level, v))
    }

    /// What `read` makes of `ledger`, unless a row it needed is unreadable.
    fn whole<T>(
        ledger: &SqliteLedger,
        method: &'static str,
        read: impl FnOnce(&SqliteLedger) -> T,
    ) -> Result<T, NodeError> {
        ledger.take_fault();
        let value = read(ledger);
        match ledger.take_fault() {
            Some(e) => Err(NodeError::Internal(format!("{method}: {e}"))),
            None => Ok(value),
        }
    }

    /// The committed round and what `read` makes of it, on one snapshot of the
    /// read pool or, if that cannot answer, on the locked ledger.
    fn resources<T>(
        &self,
        method: &'static str,
        read: impl Fn(&dyn algo_ledger::ResourceReads) -> T,
    ) -> Result<(u64, T), NodeError> {
        if let Some(found) = self.pooled_resources(|r| read(r)) {
            return Ok(found);
        }
        let ledger = self.lock_ledger(method)?;
        let round = Self::committed_round(&ledger, method)?;
        Ok((round, Self::whole(&ledger, method, |ledger| read(ledger))?))
    }

    /// `GET /v2/accounts/{addr}`'s lookup, go's `ledger.LookupAccount`: the
    /// account brought up to the committed tip's rewards level, with the
    /// amount from before the rewards as `amount-without-pending-rewards`.
    /// [`LookupKind::Basic`] is the `exclude=all` shape (no resource scans).
    ///
    /// Issue #2155: `AccountData` decoded from `accountbase` carries NO
    /// resources (they live in the `resources` table), so the held assets,
    /// created assets/apps and app local states are composed from the
    /// resource accessors, as go's `AccountDataToAccount` lists them. The
    /// pooled snapshot is tried first, then (issue #2171) one fresh read-only
    /// connection after a snapshot-level failure, both without the ledger
    /// mutex. Only an in-memory ledger (one connection, no pool) and a failure
    /// of both reach the locked fallback, which reads under the ledger mutex
    /// because the accessors need the ledger itself; its scans are bounded by
    /// `max_resources`.
    fn account_lookup(&self, addr: &Address, kind: LookupKind) -> Result<AccountLookup, NodeError> {
        self.account_lookup_via(addr, kind, ReadPath::Pool)
    }

    /// [`Self::account_lookup`] forced onto the locked ledger (tests compare it
    /// with the pool path).
    #[cfg(test)]
    fn account_lookup_locked(
        &self,
        addr: &Address,
        kind: LookupKind,
    ) -> Result<AccountLookup, NodeError> {
        self.account_lookup_via(addr, kind, ReadPath::Locked)
    }

    fn account_lookup_via(
        &self,
        addr: &Address,
        kind: LookupKind,
        path: ReadPath,
    ) -> Result<AccountLookup, NodeError> {
        let method = match kind {
            LookupKind::Full => "lookup_account",
            LookupKind::Basic => "lookup_account_basic",
        };
        let max = self.max_api_resources_per_account_cfg;
        let (last_round, _, (without, parts)) = self.committed_read(method, path, |r, level| {
            let mut parts = match kind {
                // An absent row is the empty account (as in go); an unreadable
                // one is an error, never a valid empty account.
                LookupKind::Basic => AccountResourceParts {
                    account_data: r
                        .account_row(addr)
                        .map_err(|e| NodeError::Internal(format!("{method}: {e}")))?
                        .unwrap_or_default(),
                    ..Default::default()
                },
                LookupKind::Full => account_resource_parts(r, addr, max)
                    .map_err(|e| NodeError::Internal(format!("{method}: {e}")))?,
            };
            let without = apply_pending_rewards(&mut parts.account_data, level, addr, method)?;
            Ok((without, parts))
        })?;
        Ok(AccountLookup {
            amount_without_pending_rewards: without,
            assets: parts.assets,
            created_assets: parts.created_assets,
            app_local_states: parts.app_local_states,
            created_apps: parts.created_apps,
            account_data: parts.account_data,
            last_round,
        })
    }

    /// Run `f` on one committed read snapshot without the ledger mutex (issue
    /// #1893), returning the committed round read in the same snapshot with
    /// `f`'s result: on a pooled read-only connection, and when that read
    /// fails with something other than contention, once more on a fresh
    /// read-only connection (issue #2171; `f` may run twice, it only reads).
    /// `None` (in-memory ledger, or both reads failed) means the caller must
    /// take the locked path. Every pooled resource lookup goes through here.
    fn pooled_resources<T>(
        &self,
        f: impl Fn(&algo_ledger::PoolReader<'_>) -> T,
    ) -> Option<(u64, T)> {
        self.read_pool()?.read_resources_or_fresh(f).ok()
    }

    /// The lock-free read pool, or `None` for an in-memory ledger.
    fn read_pool(&self) -> Option<&Arc<algo_ledger::LedgerReadPool>> {
        self.read_pool.get(&self.ledger)
    }

    /// Attach the agreement service's participation metrics so
    /// `GET /metrics` and `GET /v2/participation/status` report real counts
    /// (issue #473). Builder-style, matching the other collaborators.
    #[must_use]
    pub fn with_participation_metrics(mut self, metrics: Arc<ParticipationMetrics>) -> Self {
        self.participation_metrics = Some(metrics);
        self
    }

    /// Attach the agreement network bridge's per-message-type handled/
    /// dropped counters (issue #1134) so `GET /metrics` reports them.
    /// Builder-style, matching [`Self::with_participation_metrics`].
    #[must_use]
    pub fn with_agreement_message_counters(
        mut self,
        counters: Arc<algo_network::AgreementMessageCounters>,
    ) -> Self {
        self.agreement_message_counters = Some(counters);
        self
    }

    /// Drop a stall the ledger has already moved past by some other path.
    fn observe_ledger_round_for_stall(&self, tracker: &algo_ledger::ApplyStallTracker) {
        // Never block a status/metrics scrape on the ledger mutex (a long
        // commit holds it): when busy, skip the staleness lookup. The bridge
        // (`ensure_block` / `apply_stall_retry_in`) is the primary path that
        // drops a stale stall.
        if let Ok(l) = self.ledger.try_lock() {
            tracker.observe_ledger_round(l.current_round().0);
        }
    }

    /// Attach the block-apply stall tracker (issue #1677) so `/v2/status`
    /// and `/metrics` report a node stalled on an invalid block.
    #[must_use]
    pub fn with_apply_stall_tracker(
        mut self,
        tracker: Arc<algo_ledger::ApplyStallTracker>,
    ) -> Self {
        self.apply_stall_tracker = Some(tracker);
        self
    }

    /// Attach the inbound-gossip tx-handler's per-tag `pool.remember()`
    /// failure counters (issue #1134) so `GET /metrics` reports them.
    /// Builder-style, matching [`Self::with_participation_metrics`].
    #[must_use]
    pub fn with_tx_pool_remember_counter(
        mut self,
        counter: Arc<algo_network::TxPoolRememberCounter>,
    ) -> Self {
        self.tx_pool_remember_counter = Some(counter);
        self
    }

    /// Attach the inbound-gossip tx-handler's per-tag `pool.test()`
    /// (`checkAlreadyCommitted`-equivalent) rejection counters (issue
    /// #1251) so `GET /metrics` reports them. Builder-style, matching
    /// [`Self::with_tx_pool_remember_counter`].
    #[must_use]
    pub fn with_tx_pool_check_counter(
        mut self,
        counter: Arc<algo_network::TxPoolCheckCounter>,
    ) -> Self {
        self.tx_pool_check_counter = Some(counter);
        self
    }

    /// Attach the WebSocket network's traffic and priority response counters,
    /// so `GET /metrics` reports them.
    #[must_use]
    pub fn with_network_metrics(
        mut self,
        metrics: Arc<algo_network::metrics::NetworkTagMetrics>,
    ) -> Self {
        self.network_metrics = Some(metrics);
        self
    }

    /// Attach the counters of the P2P transaction messages that a hybrid
    /// node's relay limits counted, so `GET /metrics` reports them.
    #[must_use]
    pub fn with_p2p_relay_counters(
        mut self,
        counters: Arc<algo_network::P2pRelayCounters>,
    ) -> Self {
        self.p2p_relay_counters = Some(counters);
        self
    }

    /// Attach the counters of the block requests and responses that the block
    /// service dropped, so `GET /metrics` reports them.
    #[must_use]
    pub fn with_block_service_counters(
        mut self,
        counters: Arc<algo_network::BlockServiceCounters>,
    ) -> Self {
        self.block_service_counters = Some(counters);
        self
    }

    /// Attach a participation-key store so the `/v2/participation*` endpoints
    /// (list/get/install/remove/append/generate) operate against persisted
    /// keys. Builder-style, matching [`Self::with_pool`]. Without it those
    /// methods report [`NodeError::NotImplemented`] (mirroring go's behavior
    /// when no participation registry is configured).
    #[must_use]
    pub fn with_participation_store(mut self, store: Arc<Mutex<ParticipationStore>>) -> Self {
        self.part_store = Some(store);
        self
    }

    /// Enable dev mode: `broadcast_signed_tx_group` ingests directly into the
    /// pool and produces one block per group (single-node, no agreement). The
    /// caller must also attach a pool via [`Self::with_pool`]. Builder-style.
    #[must_use]
    pub fn with_dev_mode(mut self) -> Self {
        self.dev_mode = true;
        self
    }

    /// Attach a shared [`CancellationToken`] so
    /// [`NodeInterface::wait_for_round`] can break out of its polling
    /// loop when the node starts shutting down. See the
    /// [`AlgodNodeInterface::shutdown_token`] docstring for the
    /// rationale.
    #[must_use]
    pub fn with_shutdown_token(mut self, token: CancellationToken) -> Self {
        self.shutdown_token = Some(token);
        self
    }

    /// Override the async-broadcast backlog capacity. TASK-79 will call
    /// this from the node-config loader so operators can tune the
    /// `/v2/transactions/async` admission window.
    #[must_use]
    pub fn with_async_backlog_capacity(mut self, capacity: usize) -> Self {
        // `Semaphore::new(0)` is legal (immediately refuses everything)
        // but a zero capacity is almost certainly a misconfiguration, so
        // floor at 1 to keep at least one slot open. Matches the
        // `SeenTxCache::new` behavior.
        self.async_backlog_permits = Arc::new(Semaphore::new(capacity.max(1)));
        self
    }

    /// Attach a transaction pool to the adapter. Builder-style so a single
    /// `AlgodNodeInterface::new(...).with_pool(pool)` call covers the common
    /// "full-node" path in the binary wiring (TASK-79) while tests can
    /// continue constructing an adapter without a pool.
    #[must_use]
    pub fn with_pool(mut self, pool: Arc<TransactionPool>) -> Self {
        self.pool = Some(pool);
        self
    }

    /// Attach a [`LocalTxBroadcaster`] so `broadcast_signed_tx_group` and
    /// `async_broadcast_signed_tx_group` route submitted groups through the
    /// ingest → gossip path. Builder-style to match [`Self::with_pool`].
    #[must_use]
    pub fn with_broadcaster(mut self, broadcaster: Arc<LocalTxBroadcaster>) -> Self {
        self.broadcaster = Some(broadcaster);
        self
    }

    /// Attach the WebSocket gossip network so `GET /v2/node/peers` reports
    /// real `"ws"`-typed connected peers via `GossipNode::get_peers`.
    /// Builder-style, matching [`Self::with_pool`]. Without this (and
    /// without [`Self::with_p2p_network`]), `get_peers` reports
    /// [`NodeError::NotImplemented`] — issue #673 (this repo's network
    /// layer genuinely can enumerate connections; only read-only/test
    /// contexts that never construct a gossip network lack the data).
    #[must_use]
    pub fn with_ws_network(mut self, network: Arc<dyn GossipNode>) -> Self {
        self.ws_network = Some(network);
        self
    }

    /// Attach the libp2p gossip transport so `GET /v2/node/peers` reports
    /// real `"p2p"`-typed connected peers. Builder-style, matching
    /// [`Self::with_ws_network`].
    #[must_use]
    pub fn with_p2p_network(mut self, network: Arc<dyn GossipNode>) -> Self {
        self.p2p_network = Some(network);
        self
    }

    /// Set `config.json`'s `EnableDeveloperAPI` value (issue #751).
    /// Builder-style, matching the other collaborators. The effective
    /// value returned by [`NodeInterface::enable_developer_api`] is this
    /// value OR'd with `dev_mode`, so `--dev` keeps working as a
    /// convenience default-override without being the only way to enable
    /// the developer API.
    #[must_use]
    pub fn with_enable_developer_api(mut self, enabled: bool) -> Self {
        self.enable_developer_api_cfg = enabled;
        self
    }

    /// Set `config.json`'s `EnableExperimentalAPI` value (issue #751).
    #[must_use]
    pub fn with_enable_experimental_api(mut self, enabled: bool) -> Self {
        self.enable_experimental_api_cfg = enabled;
        self
    }

    /// Set `config.json`'s `MaxAPIResourcesPerAccount` value (issue #751).
    #[must_use]
    pub fn with_max_api_resources_per_account(mut self, max: u64) -> Self {
        self.max_api_resources_per_account_cfg = max;
        self
    }

    /// Set `config.json`'s `MaxAPIBoxPerApplication` value (issue #751).
    #[must_use]
    pub fn with_max_api_box_per_application(mut self, max: u64) -> Self {
        self.max_api_box_per_application_cfg = max;
        self
    }

    /// Set `config.json`'s `EnableRuntimeMetrics` value (issue #776).
    /// Builder-style, matching the other collaborators.
    #[must_use]
    pub fn with_enable_runtime_metrics(mut self, enabled: bool) -> Self {
        self.enable_runtime_metrics_cfg = enabled;
        self
    }

    /// Set `config.json`'s `EnableNetDevMetrics` value (issue #776).
    /// Builder-style, matching the other collaborators.
    #[must_use]
    pub fn with_enable_netdev_metrics(mut self, enabled: bool) -> Self {
        self.enable_netdev_metrics_cfg = enabled;
        self
    }

    /// Set `config.json`'s `Archival` value (issue #1318). Gates
    /// `start_catchup` — see [`Self::start_catchup`]'s doc comment.
    /// Builder-style, matching the other collaborators.
    #[must_use]
    pub fn with_archival(mut self, archival: bool) -> Self {
        self.archival_cfg = archival;
        self
    }

    /// Attach the timer the node's normal sync runs, reported as
    /// `catchup-time` (go's `catchupService.SynchronizingTime()`).
    #[must_use]
    pub fn with_sync_timer(mut self, timer: algo_ledger::SyncTimer) -> Self {
        self.sync_timer = timer;
        self
    }

    /// Attach a [`live_catchup::LiveCatchupManager`](crate::live_catchup::LiveCatchupManager)
    /// so `start_catchup`/`abort_catchup` (issue #937) actually toggle live
    /// catchpoint-catchup mode instead of reporting
    /// [`NodeError::NotImplemented`]. Builder-style, matching the other
    /// collaborators.
    #[must_use]
    pub fn with_catchup_manager(
        mut self,
        manager: Arc<crate::live_catchup::LiveCatchupManager>,
    ) -> Self {
        self.catchup_manager = Some(manager);
        self
    }

    /// Make this a real, ledger-owning follower node (issue #951): sets
    /// `is_follower_mode() == true` and backs `get_sync_round`/
    /// `set_sync_round`/`unset_sync_round` with `state`. Builder-style,
    /// matching the other collaborators.
    ///
    /// `state` is constructed once by the caller (`commands/node.rs`) so
    /// the same handle can also be registered with a
    /// [`crate::live_catchup::LiveCatchupManager`] via
    /// [`crate::live_catchup::LiveCatchupManager::set_sync_round_reset_hook`]
    /// — a real follower node's sync round and its live catchpoint-catchup
    /// toggle share one source of truth, matching go's single
    /// `AlgorandFollowerNode` owning both.
    #[must_use]
    pub fn with_follower_mode(mut self, state: Arc<FollowerSyncRoundState>) -> Self {
        self.follower_sync_round = Some(state);
        self
    }

    /// Return the attached pool or a [`NodeError::NotImplemented`] if none
    /// was set. Used by pool-backed trait methods as a single-site check so
    /// the error string is consistent.
    fn pool(&self, method: &'static str) -> Result<&TransactionPool, NodeError> {
        self.pool
            .as_deref()
            .ok_or(NodeError::NotImplemented(method))
    }

    /// Acquire the ledger `Mutex`, surfacing poison as
    /// [`NodeError::Internal`] so an earlier panic inside the simulator
    /// (or any other code path that held the lock) does not cascade into
    /// panics for every subsequent REST request. Must be used by every
    /// `Result`-returning lock site; non-`Result` methods
    /// ([`Self::min_txn_fee`], [`Self::suggested_fee`]) handle poison
    /// inline by recovering the guard from the poisoned lock.
    fn lock_ledger(
        &self,
        method: &'static str,
    ) -> Result<std::sync::MutexGuard<'_, SqliteLedger>, NodeError> {
        self.ledger.lock().map_err(|_| {
            NodeError::Internal(format!(
                "{method}: ledger lock poisoned — an earlier operation panicked \
                 while holding the lock; subsequent requests may return stale state \
                 until the node is restarted"
            ))
        })
    }

    /// Search recent committed blocks for `txid`, returning its confirmed-round
    /// status. Bounded to the most recent [`CONFIRM_LOOKBACK_ROUNDS`] rounds.
    /// Returns `Ok(None)` when the transaction isn't found in that window. The
    /// apply data (created ids, rewards, closing amounts, eval delta) is what
    /// the block records for the transaction.
    fn lookup_confirmed_txn(&self, txid: &Digest) -> Result<Option<TxnWithStatus>, NodeError> {
        let ledger = self.lock_ledger("get_pending_transaction")?;
        let current = ledger.current_round().0;
        let lo = current.saturating_sub(CONFIRM_LOOKBACK_ROUNDS).max(1);
        for round in (lo..=current).rev() {
            let Some(bytes) = ledger
                .get_block_data(round)
                .map_err(|e| NodeError::Internal(format!("get_block_data({round}): {e}")))?
            else {
                continue;
            };
            let block = decode_block(&bytes)
                .map_err(|e| NodeError::Internal(format!("decode_block({round}): {e}")))?;
            let rule = algo_types::genesis_restore::GenesisRestoreRule::try_for_block(&block)
                .map_err(|e| NodeError::Internal(format!("block {round}: {e}")))?;
            for stx in &block.payset {
                // Restore the genesis fields the block's STIB encoding strips so
                // the id matches the submitter's and the response carries the
                // transaction as signed.
                let restored = crate::dev_producer::restore_with_rule(stx, &rule);
                if compute_txn_id(&restored.txn) == *txid {
                    return Ok(Some(TxnWithStatus::new(restored, round, String::new())));
                }
            }
        }
        Ok(None)
    }

    /// Search recent committed blocks (the same [`CONFIRM_LOOKBACK_ROUNDS`]
    /// window [`Self::lookup_confirmed_txn`] uses) for `txid`, returning
    /// whether it has already been confirmed.
    ///
    /// Takes the ledger handle directly (rather than `&self`) so it can run
    /// from inside `broadcast_signed_tx_group`'s `spawn_blocking` closure,
    /// which only has the cloned `Arc<Mutex<SqliteLedger>>` in scope, not
    /// `self`. Used to reject resubmission of an already-confirmed
    /// transaction — matching go-algorand's `ledgercore.TransactionInLedgerError`
    /// (`"transaction already in ledger: %v"`, `ledger/ledgercore/error.go`),
    /// raised inside its block evaluator via `TxTail.checkDup`. algod-rust had
    /// no equivalent check at all before this: dev-mode's pool only tracks
    /// *pending* duplicates (`Pool::check_duplicate`), so once a transaction
    /// is confirmed and cleared from the pool, resubmitting the identical
    /// signed bytes was silently accepted and re-applied a second time — a
    /// real replay gap, found live against go-algorand v4.6.0-stable
    /// (issue #449).
    fn txn_confirmed_in_ledger(
        ledger: &Mutex<SqliteLedger>,
        txid: Digest,
    ) -> Result<bool, NodeError> {
        let ledger = ledger.lock().map_err(|_| {
            NodeError::Internal("txn_confirmed_in_ledger: ledger lock poisoned".into())
        })?;
        let current = ledger.current_round().0;
        let lo = current.saturating_sub(CONFIRM_LOOKBACK_ROUNDS).max(1);
        for round in (lo..=current).rev() {
            let Some(bytes) = ledger
                .get_block_data(round)
                .map_err(|e| NodeError::Internal(format!("get_block_data({round}): {e}")))?
            else {
                continue;
            };
            let block = decode_block(&bytes)
                .map_err(|e| NodeError::Internal(format!("decode_block({round}): {e}")))?;
            let rule = algo_types::genesis_restore::GenesisRestoreRule::try_for_block(&block)
                .map_err(|e| NodeError::Internal(format!("block {round}: {e}")))?;
            for stx in &block.payset {
                if compute_txn_id(&rule.restored_txn(stx)) == txid {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Lock the attached participation store, surfacing absence as
    /// [`NodeError::NotImplemented`] and lock poison as
    /// [`NodeError::Internal`]. Single call site so the error strings stay
    /// consistent across the participation methods.
    fn lock_part_store(
        &self,
        method: &'static str,
    ) -> Result<std::sync::MutexGuard<'_, ParticipationStore>, NodeError> {
        let store = self
            .part_store
            .as_ref()
            .ok_or(NodeError::NotImplemented(method))?;
        store.lock().map_err(|_| {
            NodeError::Internal(format!(
                "{method}: participation store lock poisoned — an earlier operation panicked \
                 while holding the lock"
            ))
        })
    }

    /// The refusal of go's `AlgorandFollowerNode`, which has no transaction
    /// pool, participation keys or dev mode.
    fn not_in_follower_mode(&self, what: &str) -> Result<(), NodeError> {
        if self.is_follower_mode() {
            return Err(NodeError::Internal(format!("{what} in follower mode")));
        }
        Ok(())
    }

    /// Return the attached broadcaster (or [`NodeError::NotImplemented`]
    /// when absent) plus an `Arc` clone suitable for spawning onto
    /// `tokio::spawn` for the fire-and-forget variant.
    fn broadcaster(&self, method: &'static str) -> Result<Arc<LocalTxBroadcaster>, NodeError> {
        self.broadcaster
            .as_ref()
            .map(Arc::clone)
            .ok_or(NodeError::NotImplemented(method))
    }

    /// Try to reserve a slot on the async-broadcast backlog semaphore.
    /// Returns an owned permit (moved into the background task so it's
    /// released when `submit_group` completes) or
    /// [`NodeError::Internal`] with a fixed `"broadcast: async backlog
    /// full"` prefix when all slots are in use. Extracted as a helper so
    /// the admission logic is unit-testable without standing up a live
    /// broadcaster.
    fn reserve_async_backlog_permit(
        permits: &Arc<Semaphore>,
    ) -> Result<OwnedSemaphorePermit, NodeError> {
        Arc::clone(permits)
            .try_acquire_owned()
            .map_err(|_| NodeError::Internal("broadcast: async backlog full".into()))
    }

    /// Convert a [`LocalTxError`] to the trait-level [`NodeError`].
    ///
    /// The `NodeInterface` trait only exposes the four variants
    /// (`NotFound`, `Timeout`, `NotImplemented`, `Internal`) — none of
    /// which map cleanly to a client-data rejection (invalid signature,
    /// bad fee, duplicate). For now every `LocalTxError` collapses to
    /// `Internal` with the category preserved in the message; handlers can
    /// key off the prefix if/when a richer trait error is added.
    fn local_tx_error_to_node_error(err: LocalTxError) -> NodeError {
        match err {
            LocalTxError::Empty => NodeError::Internal("broadcast: empty group".into()),
            // go: `BroadcastSignedTxGroup` returns the pool error as is and the
            // handler answers `400 {"message": err.Error()}`, i.e.
            // `TransactionPool.Remember: transaction <id>: <reason>` with no
            // adapter prefix (issue #1776).
            LocalTxError::Pool(msg) => NodeError::BadRequest(msg),
            // Issue #1683: paused for a live catchup -- transient, so 503.
            LocalTxError::CatchingUp(msg) => NodeError::Unavailable(msg),
            // Issue #1683: node-side pool fault, not a verdict on the group.
            LocalTxError::Internal(msg) => NodeError::PoolFault(msg),
            LocalTxError::Encode(msg) => {
                NodeError::Internal(format!("broadcast: encode failed: {msg}"))
            }
            LocalTxError::Broadcast(msg) => {
                NodeError::Internal(format!("broadcast: gossip failed: {msg}"))
            }
        }
    }

    /// Resolve the effective protocol string for a locked ledger guard,
    /// falling back to the configured `default_protocol` when the ledger has
    /// no committed blocks yet (empty `protocol()`).
    fn resolve_protocol(&self, ledger: &SqliteLedger) -> String {
        let live = ledger.protocol().to_string();
        if live.is_empty() {
            self.default_protocol.clone()
        } else {
            live
        }
    }

    /// Look up the consensus params for a given protocol string.
    fn resolve_consensus_params(proto: &str) -> Result<ConsensusParams, NodeError> {
        consensus_params_for_version(proto).ok_or_else(|| {
            NodeError::Internal(format!("unknown consensus protocol version: {proto}"))
        })
    }

    /// Snapshot of the ledger-visible status fields captured under a single
    /// `Mutex` acquisition — prevents tearing across an agreement commit that
    /// would otherwise leave the latest header and its commit time on different
    /// rounds (a real risk when agreement/catchup commits are concurrent).
    fn read_status_snapshot(&self) -> Result<StatusSnapshot, NodeError> {
        let ledger = self.lock_ledger("status")?;
        let last_round = ledger
            .last_committed_round()
            .map_err(|e| NodeError::Internal(format!("last_committed_round: {e}")))?
            .unwrap_or(0);
        let protocol = self.resolve_protocol(&ledger);
        let header = ledger
            .get_block_header(last_round)
            .map_err(|e| NodeError::Internal(format!("get_block_header({last_round}): {e}")))?
            // A ledger without its genesis block: go always has one.
            .unwrap_or_else(|| BlockHeader {
                round: algo_types::Round(last_round),
                current_protocol: protocol,
                ..BlockHeader::default()
            });
        // go: `ledger.GetLastCatchpointLabel()`, read unconditionally here
        // (not gated on whether a `LiveCatchupManager` is attached) —
        // `SqliteLedger::last_catchpoint_label` is the ledger's own
        // self-generated-catchpoint bookkeeping (issue #824 theme 6),
        // populated by the automatic-export path regardless of whether
        // this node also happens to consume catchpoints from a peer.
        let last_catchpoint_label = ledger
            .last_catchpoint_label()
            .map_err(|e| NodeError::Internal(format!("last_catchpoint_label: {e}")))?;
        Ok(StatusSnapshot {
            last_block: crate::live_catchup::LastBlock {
                header,
                committed_at: ledger.last_commit_wall_time(),
            },
            last_catchpoint_label,
        })
    }

    /// The status fields derived from a header, as both of go's status
    /// functions derive them; every other field is zero.
    fn block_status(header: &BlockHeader, committed_at: Option<std::time::Instant>) -> NodeStatus {
        let last_round = header.round.0;
        let (next_version, next_version_round, next_version_supported) = header.next_version_info();
        NodeStatus {
            last_round,
            // Issue #1592: the ledger stamped this at commit time (see
            // `SqliteLedger::last_commit_wall_time`'s doc comment), not at
            // whatever moment this status poll happens to land.
            time_since_last_round: nanos(time_since_last_round(committed_at)),
            last_version: header.current_protocol.clone(),
            next_version: next_version.to_string(),
            next_version_round: next_version_round.0,
            next_version_supported,
            stopped_at_unsupported_round: last_round.saturating_add(1) == next_version_round.0
                && !next_version_supported,
            ..NodeStatus::default()
        }
    }

    /// go `latestBlockStatus` (`node/node.go`).
    fn latest_block_status(&self) -> Result<NodeStatus, NodeError> {
        let snap = self.read_status_snapshot()?;
        let header = &snap.last_block.header;
        Ok(NodeStatus {
            last_catchpoint: snap.last_catchpoint_label,
            catchup_time: nanos(self.sync_timer.synchronizing_time()),
            upgrade_approve: header.upgrade_approve,
            upgrade_delay: header.upgrade_delay,
            next_protocol_vote_before: header.next_protocol_vote_before.0,
            next_protocol_approvals: header.next_protocol_approvals,
            ..Self::block_status(header, snap.last_block.committed_at)
        })
    }

    /// go `catchpointCatchupStatus` (`node/node.go`): served from the block
    /// the catchup started at, without the ledger. `last_catchpoint` and the
    /// upgrade vote fields stay zero, as go leaves them.
    fn catchpoint_catchup_status(
        catchup: crate::live_catchup::CatchupStatus,
        counters: crate::live_catchup::CatchpointCounters,
    ) -> NodeStatus {
        NodeStatus {
            catchpoint: catchup.catchpoint,
            catchup_time: nanos(catchup.started.elapsed()),
            catchpoint_total_accounts: counters.total_accounts,
            catchpoint_processed_accounts: counters.processed_accounts,
            catchpoint_verified_accounts: counters.verified_accounts,
            catchpoint_total_kvs: counters.total_kvs,
            catchpoint_processed_kvs: counters.processed_kvs,
            catchpoint_verified_kvs: counters.verified_kvs,
            catchpoint_total_blocks: counters.total_blocks,
            catchpoint_acquired_blocks: counters.acquired_blocks,
            ..Self::block_status(&catchup.last_block.header, catchup.last_block.committed_at)
        }
    }

    /// Return the last committed round for a lookup performed under an already
    /// held ledger lock, mapping the SQLite error into a `NodeError::Internal`
    /// tagged with the calling method. Returns `0` for an empty ledger
    /// (`last_committed_round` is `None`), matching `ledger.Latest()` on a
    /// freshly initialised ledger.
    fn committed_round(ledger: &SqliteLedger, method: &str) -> Result<u64, NodeError> {
        Ok(ledger
            .last_committed_round()
            .map_err(|e| NodeError::Internal(format!("{method}: last_committed_round: {e}")))?
            .unwrap_or(0))
    }

    /// Compute the block digest (SHA512/256 of `"BH" || canonical(header)`)
    /// directly from a header. Mirrors `algo_codec::compute_block_digest` but
    /// accepts a `BlockHeader` so callers can serve `/v2/blocks/{round}/hash`
    /// via the cheaper header-only path instead of decoding the full block.
    fn block_digest_from_header(header: &BlockHeader) -> Digest {
        let canonical = canonical_encode_block_header(header);
        let mut hasher = Sha512_256::new();
        hasher.update(b"BH");
        hasher.update(&canonical);
        Digest(hasher.finalize().into())
    }
}

/// Values captured by [`AlgodNodeInterface::read_status_snapshot`] under a
/// single lock — see that helper's docs for why.
struct StatusSnapshot {
    last_block: crate::live_catchup::LastBlock,
    last_catchpoint_label: String,
}

// ---- Resource lookup compositions (issue #1893) ----
//
// Generic over `ResourceReads` so the locked ledger and a lock-free pool
// snapshot run exactly the same logic over the same SQL.

fn app_params_of<R: algo_ledger::ResourceReads + ?Sized>(r: &R, app_id: u64) -> Option<AppParams> {
    r.get_app_params(app_id)
}

fn asset_params_of<R: algo_ledger::ResourceReads + ?Sized>(
    r: &R,
    asset_id: u64,
) -> Option<AssetParamsRecord> {
    r.get_asset_params(asset_id)
}

fn box_of<R: algo_ledger::ResourceReads + ?Sized>(
    r: &R,
    app_id: u64,
    key: &[u8],
) -> Option<Vec<u8>> {
    r.get_box(app_id, key)
}

fn box_page_of<R: algo_ledger::ResourceReads + ?Sized>(
    r: &R,
    app_id: u64,
    prefix: &[u8],
    cursor: Option<&[u8]>,
    limit: Option<u64>,
    include_values: bool,
) -> (algo_ledger::store_trait::BoxPage, bool) {
    r.box_keys_by_prefix_paginated(app_id, prefix, cursor, limit, include_values)
}

fn total_boxes_of<R: algo_ledger::ResourceReads + ?Sized>(r: &R, app_addr: &Address) -> u64 {
    r.get_account(app_addr).map(|a| a.total_boxes).unwrap_or(0)
}

/// `box_keys_for_app` filtered by `prefix` (the general LookupKeysByPrefix
/// contract; the handler passes an empty prefix to list all boxes,
/// handlers.go:1733 GetApplicationBoxes). The keys are already stripped of
/// the KV prefix.
fn box_keys_with_prefix<R: algo_ledger::ResourceReads + ?Sized>(
    r: &R,
    app_id: u64,
    prefix: &[u8],
) -> Vec<Vec<u8>> {
    let mut keys = r.box_keys_for_app(app_id);
    if !prefix.is_empty() {
        keys.retain(|k| k.starts_with(prefix));
    }
    keys
}

/// Holding is present iff the address has opted in; params are present only
/// when this address is the asset's creator (mirrors handlers.go:557
/// AccountAssetInformation).
fn asset_resource_parts<R: algo_ledger::ResourceReads + ?Sized>(
    r: &R,
    addr: &Address,
    asset_id: u64,
) -> (Option<AssetHolding>, Option<AssetParams>) {
    let asset_holding = r.get_asset_holding(addr, asset_id);
    let asset_params = r
        .get_asset_params(asset_id)
        .filter(|rec| &rec.creator == addr)
        .map(|rec| rec.params);
    (asset_holding, asset_params)
}

/// Local state is present iff opted in; params are present only when this
/// address created the app (handlers.go:605 AccountApplicationInformation).
fn app_resource_parts<R: algo_ledger::ResourceReads + ?Sized>(
    r: &R,
    addr: &Address,
    app_id: u64,
) -> (Option<AppLocalState>, Option<AppParams>) {
    let app_local_state = r.get_app_local_state(addr, app_id);
    let app_params = r
        .get_app_params(app_id)
        .filter(|params| &params.creator == addr);
    (app_local_state, app_params)
}

/// An account row with the resource maps go's `AccountDataToAccount` lists.
#[derive(Default)]
struct AccountResourceParts {
    account_data: AccountData,
    assets: std::collections::BTreeMap<u64, AssetHolding>,
    created_assets: std::collections::BTreeMap<u64, AssetParams>,
    app_local_states: std::collections::BTreeMap<u64, AppLocalState>,
    created_apps: std::collections::BTreeMap<u64, AppParams>,
}

/// Which account lookup shape: the full one or `exclude=all`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LookupKind {
    Full,
    Basic,
}

/// Where a committed read runs: the lock-free read pool (falling back to the
/// locked ledger on a snapshot-level failure) or the locked ledger directly.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ReadPath {
    Pool,
    /// Tests force the locked ledger to compare it with the pool.
    #[cfg(test)]
    Locked,
}

/// Accounts served as stored because their rewards base is above the tip's
/// rewards level (see [`apply_pending_rewards`]).
static BASE_ABOVE_LEVEL_TOTAL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static BASE_ABOVE_LEVEL_LAST_LOG: Mutex<Option<std::time::Instant>> = Mutex::new(None);
const BASE_ABOVE_LEVEL_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// Whether a rate-limited event may log at `now`: the first one, then at most
/// one per `interval`. Records `now` when it allows.
fn rate_limit_allows(
    last: &Mutex<Option<std::time::Instant>>,
    now: std::time::Instant,
    interval: Duration,
) -> bool {
    let mut g = last.lock().unwrap_or_else(|e| e.into_inner());
    match *g {
        Some(t) if now.saturating_duration_since(t) < interval => false,
        _ => {
            *g = Some(now);
            true
        }
    }
}

/// go's `ledger.LookupAccount`: bring `account` up to the committed tip's
/// rewards level (`basics.WithUpdatedRewards`) and return the amount BEFORE
/// the pending rewards (`amount-without-pending-rewards`). The REST layer then
/// reports `pending-rewards = amount - amount-without-pending-rewards`,
/// `rewards` and `reward-base` of the updated record (issue #2157).
///
/// A rewards base ABOVE the level (a catchpoint-restored or lagging ledger
/// whose level source trails the account rows) is not an error: go panics only
/// on arithmetic overflow, and the other lookups (`lookup_agreement_account`,
/// expired stake) guard `level >= base`. The account is served as stored, the
/// occurrence is counted ([`BASE_ABOVE_LEVEL_TOTAL`]) and a warning with the
/// address, base and level is logged at most once per minute. Only a true
/// overflow is an error here.
fn apply_pending_rewards(
    account: &mut AccountData,
    rewards_level: u64,
    addr: &Address,
    method: &str,
) -> Result<u64, NodeError> {
    let without = account.micro_algos;
    if account.status != algo_types::AccountStatus::NotParticipating
        && account.rewards_base > rewards_level
    {
        let total = BASE_ABOVE_LEVEL_TOTAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        if rate_limit_allows(
            &BASE_ABOVE_LEVEL_LAST_LOG,
            std::time::Instant::now(),
            BASE_ABOVE_LEVEL_LOG_INTERVAL,
        ) {
            warn!(
                "{method}: account {} has rewards base {} above the tip's rewards level \
                 {rewards_level}; serving it without pending rewards ({total} so far)",
                addr.to_algorand_string(),
                account.rewards_base,
            );
        }
        return Ok(without);
    }
    algo_ledger::rewards::apply_rewards(account, rewards_level)
        .map_err(|e| NodeError::Internal(format!("{method}: {e}")))?;
    Ok(without)
}

/// The account row plus its resource maps (held assets, created asset params,
/// app local states, created app params) read through [`ResourceReads`], so
/// the read-pool snapshot and the locked ledger answer identically (#2155).
///
/// The lists are built from the resource ROWS (go's `AccountDataToAccount`
/// ranges over the record's maps); the `total-*` counters stay the account
/// row's. Like go's `AccountInformation`, the limit is checked against the
/// account row's totals BEFORE any resource is loaded: an account over a
/// non-zero `max_resources` (or one with no account row at all) is returned
/// without scanning, and the REST handler turns the totals into the 400.
fn account_resource_parts<R: algo_ledger::ResourceReads + ?Sized>(
    r: &R,
    addr: &Address,
    max_resources: u64,
) -> Result<AccountResourceParts, algo_error::AlgoError> {
    let Some(account_data) = r.account_row(addr)? else {
        // No `accountbase` row: resource rows hang off it, so there are none.
        return Ok(AccountResourceParts::default());
    };
    let totals = account_data
        .total_assets_opted_in
        .saturating_add(account_data.total_created_assets)
        .saturating_add(account_data.total_apps_opted_in)
        .saturating_add(account_data.total_created_apps);
    if max_resources != 0 && totals > max_resources {
        return Ok(AccountResourceParts {
            account_data,
            ..Default::default()
        });
    }
    Ok(AccountResourceParts {
        assets: r.asset_holdings_for_addr(addr).into_iter().collect(),
        created_assets: r
            .created_assets_for_addr(addr)
            .into_iter()
            .map(|(id, rec)| (id, rec.params))
            .collect(),
        app_local_states: r.app_local_states_for_addr(addr).into_iter().collect(),
        created_apps: r.created_apps_for_addr(addr).into_iter().collect(),
        account_data,
    })
}

/// Mirrors handlers.go:1138 AccountAssetsInformation / ledger.LookupAssets:
/// the account's asset *holdings* with AssetID > `asset_id_gt`, ascending,
/// capped at `limit`. For each holding, Go's `LookupLimitedResources` LEFT
/// JOINs `assetcreators` and the creator's resource row, so the creator +
/// asset params are returned for ANY holder of a still-existing asset -- not
/// only when the queried address is itself the creator. When the asset has no
/// creator (e.g. deleted), creator stays zero and params are omitted.
/// Refs: `../go-algorand/ledger/store/trackerdb/sqlitedriver/sql.go:90`
/// (lookupLimitedResourcesStmt) + `:447` (LookupLimitedResources),
/// `ledger/acctupdates.go:1217` lookupAssetResources.
fn assets_page<R: algo_ledger::ResourceReads + ?Sized>(
    r: &R,
    addr: &Address,
    asset_id_gt: u64,
    limit: u64,
) -> Vec<AssetResourceWithIDs> {
    let mut holdings = r.asset_holdings_for_addr(addr);
    holdings.sort_unstable_by_key(|(aidx, _)| *aidx);
    let mut records = Vec::new();
    for (asset_id, holding) in holdings {
        if asset_id <= asset_id_gt {
            continue;
        }
        if records.len() as u64 >= limit {
            break;
        }
        // Resolve the asset's creator (via the assetcreators table) and its
        // params, independent of whether `addr` is the creator.
        let (creator, asset_params) = match r.get_asset_params(asset_id) {
            Some(rec) => (rec.creator, Some(rec.params)),
            None => (Address::default(), None),
        };
        records.push(AssetResourceWithIDs {
            asset_id,
            asset_holding: Some(holding),
            creator,
            asset_params,
        });
    }
    records
}

/// Mirrors handlers.go:1272 AccountApplicationsInformation /
/// ledger.LookupApplications: unlike asset holdings, an app resource row
/// surfaces for `addr` when it EITHER has local state (opted in) OR is the
/// app's creator (a "params-only" row remains after the creator closes out
/// its own local state; see `ledger/acctupdates.go:1369`
/// lookupApplicationResources). So the id set is the union of
/// `app_local_states_for_addr` (has_holding) and `created_apps_for_addr`
/// (has_ownership) -- each already gates on its own flag via
/// the flags of the row, so a row with neither flag can never surface.
fn applications_page<R: algo_ledger::ResourceReads + ?Sized>(
    r: &R,
    addr: &Address,
    app_id_gt: u64,
    limit: u64,
    include_params: bool,
) -> Vec<AppResourceWithIDs> {
    let local_states = r.app_local_states_for_addr(addr);
    let created = r.created_apps_for_addr(addr);
    let mut app_ids: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    app_ids.extend(local_states.iter().map(|(id, _)| *id));
    app_ids.extend(created.iter().map(|(id, _)| *id));
    let local_state_map: std::collections::HashMap<u64, _> = local_states.into_iter().collect();

    let mut records = Vec::new();
    for app_id in app_ids {
        if app_id <= app_id_gt {
            continue;
        }
        if records.len() as u64 >= limit {
            break;
        }
        // Resolve the app's true creator/params (via the assetcreators table,
        // independent of whether `addr` is the creator). A zero creator means
        // the app was deleted; the handler maps that to `deleted: true`.
        let (creator, app_params) = match r.get_app_params(app_id) {
            Some(params) if include_params => (params.creator, Some(params)),
            Some(params) => (params.creator, None),
            None => (Address::default(), None),
        };
        records.push(AppResourceWithIDs {
            app_id,
            app_local_state: local_state_map.get(&app_id).cloned(),
            creator,
            app_params,
        });
    }
    records
}

/// Port of go's `StatusReport.TimeSinceLastRound` (`node/node.go`):
/// "returns the time since the last block was approved (locally), or 0 if
/// no blocks seen". `None` (go's `LastRoundTimestamp.IsZero()`) reports
/// [`Duration::ZERO`]; otherwise the elapsed wall-clock time since the
/// timestamp (go's `time.Since`).
fn time_since_last_round(last_round_timestamp: Option<std::time::Instant>) -> Duration {
    match last_round_timestamp {
        None => Duration::ZERO,
        Some(ts) => std::time::Instant::now().saturating_duration_since(ts),
    }
}

/// A duration as go's `time.Duration` prints it on the wire.
fn nanos(d: Duration) -> i64 {
    d.as_nanos().try_into().unwrap_or(i64::MAX)
}

#[async_trait]
impl NodeInterface for AlgodNodeInterface {
    // ---- Genesis / build metadata (cached, branch-free) ----

    fn genesis_id(&self) -> &str {
        &self.genesis_id
    }

    fn genesis_hash(&self) -> &Digest {
        &self.genesis_hash
    }

    fn genesis_json(&self) -> &str {
        &self.genesis_json
    }

    fn build_version(&self) -> &BuildVersion {
        &self.build_version
    }

    // ---- Status / upgrade vote ----

    async fn status(&self) -> Result<NodeStatus, NodeError> {
        // go `Status()`: `catchpointCatchupStatus` while a catchup is in
        // flight, else `latestBlockStatus` (`node/node.go`).
        let catchup = match &self.catchup_manager {
            Some(mgr) => mgr.status().await.map(|c| (c, mgr.catchpoint_counters())),
            None => None,
        };
        Ok(match catchup {
            Some((catchup, counters)) => Self::catchpoint_catchup_status(catchup, counters),
            None => self.latest_block_status()?,
        })
    }

    async fn suggested_fee(&self) -> u64 {
        // go's `SuggestedFee()` (node/node.go) is `transactionPool.FeePerByte()`:
        // a fee PER BYTE (0 while the pool is idle), published verbatim as
        // `fee` by `TransactionParams`. Clients compute
        // `max(min-fee, fee * len(txn))`. Without a pool there is no
        // congestion state, which is the idle value 0.
        self.pool.as_ref().map_or(0, |p| p.fee_per_byte())
    }

    async fn min_txn_fee(&self) -> u64 {
        // The trait signature returns `u64` (no `Result`), so a poisoned
        // lock falls back to the protocol default (1000 microAlgos)
        // rather than panicking. Recovering the guard from poison here
        // is safe because this is a read-only lookup of the cached
        // protocol string — no write path depends on it.
        let proto = match self.ledger.lock() {
            Ok(g) => self.resolve_protocol(&g),
            Err(poisoned) => self.resolve_protocol(&poisoned.into_inner()),
        };
        consensus_params_for_version(&proto)
            .map(|p| p.min_txn_fee)
            .unwrap_or(1_000)
    }

    fn upgrade_vote_rounds(&self) -> u64 {
        DEFAULT_UPGRADE_VOTE_ROUNDS
    }

    fn upgrade_threshold(&self) -> u64 {
        DEFAULT_UPGRADE_THRESHOLD
    }

    fn shutdown_signal(&self) -> Option<&CancellationToken> {
        self.shutdown_token.as_ref()
    }

    async fn wait_for_round(&self, round: u64) -> Result<(), NodeError> {
        // Poll the ledger's last-committed round. The REST handler
        // wraps this future in a `tokio::select!` with the caller's
        // timeout, so this loop cannot leak if `round` never arrives.
        //
        // Two shutdown surfaces cause us to break out early:
        //   1. Lock poison — already handled by `lock_ledger`.
        //   2. Cancellation token — when the enclosing subcommand
        //      starts shutting down the agreement service, no new
        //      rounds will ever land. We surface
        //      [`NodeError::Timeout`] so the REST handler returns 408
        //      and the axum graceful-shutdown future isn't held open
        //      for the client's 60s deadline.
        //
        // Replacing the poll with a notification channel driven by the
        // block-commit path is a PLAN-34 refinement — see the comment
        // on [`WAIT_POLL_INTERVAL`].
        loop {
            let last = {
                let ledger = self.lock_ledger("wait_for_round")?;
                ledger
                    .last_committed_round()
                    .map_err(|e| NodeError::Internal(format!("last_committed_round: {e}")))?
                    .unwrap_or(0)
            };
            if last >= round {
                return Ok(());
            }
            match &self.shutdown_token {
                Some(token) => {
                    tokio::select! {
                        () = tokio::time::sleep(WAIT_POLL_INTERVAL) => {}
                        () = token.cancelled() => {
                            return Err(NodeError::Timeout(
                                "wait_for_round: node is shutting down".into(),
                            ));
                        }
                    }
                }
                None => tokio::time::sleep(WAIT_POLL_INTERVAL).await,
            }
        }
    }

    async fn latest_block_header_protocol_info(&self) -> Result<ProtocolSwitchInfo, NodeError> {
        let h = self.read_status_snapshot()?.last_block.header;
        Ok(ProtocolSwitchInfo {
            // An upgrade is pending iff `next_protocol` is non-empty. When
            // there's no pending upgrade we treat the current protocol as
            // fully supported.
            next_protocol_supported: h.next_protocol.is_empty()
                || consensus_params_for_version(&h.next_protocol).is_some(),
            next_protocol_switch_on: h.next_protocol_switch_on.0,
            next_protocol: h.next_protocol,
        })
    }

    // ---- Block lookup ----

    async fn get_block(&self, round: u64) -> Result<Block, NodeError> {
        let bytes = match self.read_pool().map(|p| p.block_data(round)) {
            Some(PoolRead::Found(b)) => Some(b),
            Some(PoolRead::NotFound) => None,
            Some(PoolRead::Fallback) | None => {
                let ledger = self.lock_ledger("get_block")?;
                ledger
                    .get_block_data(round)
                    .map_err(|e| NodeError::Internal(format!("get_block_data({round}): {e}")))?
            }
        }
        .ok_or_else(|| NodeError::NotFound(format!("block round {round} not found")))?;

        Block::decode_from_bytes(&bytes)
            .map_err(|e| NodeError::Internal(format!("decode block {round}: {e}")))
    }

    async fn get_block_header(&self, round: u64) -> Result<BlockHeader, NodeError> {
        // Same decode as `LedgerStore::get_block_header` over the stored
        // header bytes, served without the ledger mutex when committed.
        let header = match self.read_pool().map(|p| p.block_header_data(round)) {
            Some(PoolRead::Found(data)) => Some(
                BlockHeader::decode_from_reader(&mut data.as_slice())
                    .map_err(|e| NodeError::Internal(format!("get_block_header({round}): {e}")))?,
            ),
            Some(PoolRead::NotFound) => None,
            Some(PoolRead::Fallback) | None => {
                let ledger = self.lock_ledger("get_block_header")?;
                ledger
                    .get_block_header(round)
                    .map_err(|e| NodeError::Internal(format!("get_block_header({round}): {e}")))?
            }
        };
        header
            .ok_or_else(|| NodeError::NotFound(format!("block header for round {round} not found")))
    }

    async fn get_block_hash(&self, round: u64) -> Result<Option<Digest>, NodeError> {
        // Prefer the header-only path (SHA512/256("BH" || canonical(header)))
        // — it's cheaper and doesn't depend on full-block decoding. Fall
        // back to the full block when header bytes are missing or empty:
        // `bin/algod-rust/src/commands/relay.rs` stores blocks with
        // `put_block(round, "", &[], block_data)` — a valid persisted row
        // with empty `hdrdata`. The pre-refactor impl hashed via
        // `compute_block_digest(&block)`, which kept relay-populated rows
        // hashable; this fallback preserves that behavior.
        // Issue #1764: committed rows are read without the ledger mutex; a
        // half-found pair (one row visible, the other not) or any pool error
        // takes the locked path.
        let pooled = self.read_pool().and_then(|p| {
            match (p.block_header_data(round), p.block_data(round)) {
                (PoolRead::Found(h), PoolRead::Found(b)) => Some((Some(h), Some(b))),
                (PoolRead::NotFound, PoolRead::NotFound) => Some((None, None)),
                _ => None,
            }
        });
        let (hdr_bytes_opt, blk_bytes_opt) = match pooled {
            Some(pair) => pair,
            None => {
                let ledger = self.lock_ledger("get_block_hash")?;
                let h = ledger.get_block_header_data(round).map_err(|e| {
                    NodeError::Internal(format!("get_block_header_data({round}): {e}"))
                })?;
                let b = ledger
                    .get_block_data(round)
                    .map_err(|e| NodeError::Internal(format!("get_block_data({round}): {e}")))?;
                (h, b)
            }
        };

        // Row completely absent → Ok(None) (matches the trait's documented
        // semantic: not-yet-available rounds return None, not an error).
        let hdr_nonempty = hdr_bytes_opt
            .as_deref()
            .map(|b| !b.is_empty())
            .unwrap_or(false);
        let blk_nonempty = blk_bytes_opt
            .as_deref()
            .map(|b| !b.is_empty())
            .unwrap_or(false);
        if !hdr_nonempty && !blk_nonempty {
            return Ok(None);
        }

        // Header path — only used when `hdrdata` is present and non-empty.
        // A decode failure falls through to the blkdata path rather than
        // surfacing an Internal error; this mirrors the pre-refactor
        // behavior for rows with malformed headers but intact blocks.
        if hdr_nonempty {
            let hdr_bytes = hdr_bytes_opt
                .as_deref()
                .expect("hdr_nonempty checked above");
            if let Ok(header) = BlockHeader::decode_from_reader(&mut &*hdr_bytes) {
                return Ok(Some(Self::block_digest_from_header(&header)));
            }
        }

        // Fallback: decode the full block and hash via compute_block_digest.
        let blk_bytes = blk_bytes_opt
            .as_deref()
            .filter(|b| !b.is_empty())
            .ok_or_else(|| {
                NodeError::Internal(format!(
                    "block {round} has unusable hdrdata and no blkdata fallback"
                ))
            })?;
        let block = Block::decode_from_bytes(blk_bytes)
            .map_err(|e| NodeError::Internal(format!("decode block {round}: {e}")))?;
        Ok(Some(compute_block_digest(&block)))
    }

    async fn get_block_raw_msgpack(&self, round: u64) -> Result<Vec<u8>, NodeError> {
        // Mirrors go-algorand's `rpcs.RawBlockBytes(ledger, round)`: returns
        // the `{"block": block, "cert": cert}` envelope that the REST
        // endpoint serves with `X-Algorand-Struct: block-v1`.
        //
        // Pass the stored halves through *verbatim* by hand-building the
        // msgpack map. Decoding + re-encoding through a typed `BlockResponse`
        // would drop unknown fields (breaking forward compatibility) and
        // would omit the `cert` key entirely when absent due to
        // `#[serde(skip_serializing_if)]`. See also
        // `algo_network::block_service::encode_pre_encoded_block_cert` which
        // uses the same hand-rolled pattern for P2P block responses —
        // consolidating the two into a shared helper is a follow-up.
        // Issue #1764: served from committed rows without the ledger mutex
        // (block and certificate are one row, committed together).
        let pooled = match self.read_pool() {
            Some(p) => match p.block_data(round) {
                PoolRead::Found(blk) => match p.block_cert(round) {
                    PoolRead::Found(cert) => Some(Ok((blk, cert))),
                    _ => None,
                },
                PoolRead::NotFound => Some(Err(NodeError::NotFound(format!(
                    "no block for round {round}"
                )))),
                PoolRead::Fallback => None,
            },
            None => None,
        };
        let (block_bytes, cert_bytes_opt) = match pooled {
            Some(res) => res?,
            None => {
                let ledger = self.lock_ledger("get_block_raw_msgpack")?;
                let blk = ledger
                    .get_block_data(round)
                    .map_err(|e| NodeError::Internal(format!("get_block_data({round}): {e}")))?
                    .ok_or_else(|| NodeError::NotFound(format!("no block for round {round}")))?;
                let cert = ledger
                    .get_block_cert(round)
                    .map_err(|e| NodeError::Internal(format!("get_block_cert({round}): {e}")))?;
                (blk, cert)
            }
        };

        // go's `rpcs.EncodedBlockCert` (`Block bookkeeping.Block "codec:\"block\""`,
        // `Certificate agreement.Certificate "codec:\"cert\""`) carries no
        // `omitempty` on either field, so the `cert` key is *always* present
        // — even for a round with no stored certificate (e.g. round 0's
        // synthetic genesis block), where a zero-valued `Certificate`
        // canonically encodes to an empty map. Verified live against
        // go-algorand v4.6.0-stable (issue #448): omitting the key
        // entirely (as opposed to encoding it as `{}`) is a structural
        // mismatch a msgpack-consuming client would trip over.
        const EMPTY_MSGPACK_MAP: &[u8] = &[0x80];
        let cert_bytes: &[u8] = cert_bytes_opt.as_deref().unwrap_or(EMPTY_MSGPACK_MAP);
        let mut buf = Vec::with_capacity(block_bytes.len() + cert_bytes.len() + 32);

        // fixmap(2) — always "block" + "cert".
        buf.push(0x82);

        // "block" key (fixstr, length 5) + raw block bytes (already msgpack).
        buf.push(0xa5);
        buf.extend_from_slice(b"block");
        buf.extend_from_slice(&block_bytes);

        // "cert" key (fixstr, length 4) + raw or empty-map cert bytes.
        buf.push(0xa4);
        buf.extend_from_slice(b"cert");
        buf.extend_from_slice(cert_bytes);

        Ok(buf)
    }

    // ---- Ledger state delta ----

    /// Look up the ledger state delta for `round`.
    ///
    /// PLAN-36 / TASK-116 removed the Rust-only `state_deltas` SQLite table
    /// that previously backed this lookup; PLAN-36 TASK-128 wires the
    /// in-memory [`algo_ledger::DeltaCache`] (rolling 320-round window,
    /// populated by `SqliteLedger::apply_block_caching_delta` from the live
    /// sync driver) into this handler. Rounds inside the window return their
    /// captured delta; rounds outside the window (older than the cache's
    /// retention, or never applied through the caching path — e.g. a node
    /// serving REST while still in catchpoint-replay mode) return
    /// `NotFound`. Mirrors go-algorand's
    /// `daemon/algod/api/server/v2/handlers.go::GetLedgerStateDelta`, which
    /// also bounds its lookup window in-memory.
    async fn get_state_delta_for_round(&self, round: u64) -> Result<StateDelta, NodeError> {
        let ledger = self.lock_ledger("get_state_delta_for_round")?;
        ledger
            .get_cached_state_delta(round)
            .ok_or_else(|| NodeError::NotFound(format!("no state delta for round {round}")))
    }

    async fn get_txn_group_delta(&self, id: &Digest) -> Result<StateDeltaSubset, NodeError> {
        let ledger = self.lock_ledger("get_txn_group_delta")?;
        if !ledger.group_delta_tracer_enabled() {
            return Err(NodeError::NotImplemented("get_txn_group_delta"));
        }
        ledger
            .txn_group_delta_for_id(id)
            .ok_or_else(|| NodeError::NotFound(format!("no delta for transaction group {id}")))
    }

    async fn get_txn_group_deltas_for_round(
        &self,
        round: u64,
    ) -> Result<Vec<TxnGroupDeltaWithIds>, NodeError> {
        let ledger = self.lock_ledger("get_txn_group_deltas_for_round")?;
        if !ledger.group_delta_tracer_enabled() {
            return Err(NodeError::NotImplemented("get_txn_group_deltas_for_round"));
        }
        let groups = ledger
            .txn_group_deltas_for_round(round)
            .ok_or_else(|| NodeError::NotFound(format!("round {round} not found in tracer")))?;
        Ok(groups
            .into_iter()
            .map(|g| TxnGroupDeltaWithIds {
                ids: g.ids.iter().map(|d| d.to_string()).collect(),
                delta: g.delta,
            })
            .collect())
    }

    // ---- Account state ----

    async fn lookup_account(&self, addr: &Address) -> Result<AccountLookup, NodeError> {
        self.account_lookup(addr, LookupKind::Full)
    }

    async fn lookup_account_basic(&self, addr: &Address) -> Result<AccountLookup, NodeError> {
        self.account_lookup(addr, LookupKind::Basic)
    }

    // ---- Asset / app / box resource lookups (TASK-266) ----
    //
    // These back `goal account info` (held/created assets + apps + boxes) and
    // the `asset` / `app` command groups against the SqliteLedger. They mirror
    // go-algorand's resource lookups in
    // `../go-algorand/daemon/algod/api/server/v2/handlers.go` @ `v4.6.0-stable`:
    // AccountAssetInformation, AccountApplicationInformation, GetAssetByID,
    // GetApplicationByID, AccountAssetsInformation, GetApplicationBoxByName,
    // GetApplicationBoxes. State is read through the [`ResourceReads`]
    // accessors (`get_asset_holding`, `get_asset_params`, `get_app_local_state`,
    // `get_app_params`, `get_box`, `box_keys_for_app`, `asset_holdings_for_addr`),
    // which already resolve creators through the `assetcreators` table.
    //
    // Issue #1893: each lookup is a generic free function over
    // `ResourceReads`, run on ONE committed read snapshot of the lock-free read
    // pool (`pooled_resources`) and, when that cannot answer (in-memory
    // ledger, any SQL error), on the locked ledger -- the same composition on
    // the same SQL either way, so the answers are byte-identical.

    async fn lookup_asset_resource(
        &self,
        addr: &Address,
        asset_id: u64,
    ) -> Result<AssetResourceLookup, NodeError> {
        let (last_round, (asset_holding, asset_params)) = self
            .resources("lookup_asset_resource", |r| {
                asset_resource_parts(r, addr, asset_id)
            })?;
        Ok(AssetResourceLookup {
            asset_holding,
            asset_params,
            last_round,
        })
    }

    async fn lookup_app_resource(
        &self,
        addr: &Address,
        app_id: u64,
    ) -> Result<AppResourceLookup, NodeError> {
        let (last_round, (app_local_state, app_params)) = self
            .resources("lookup_app_resource", |r| {
                app_resource_parts(r, addr, app_id)
            })?;
        Ok(AppResourceLookup {
            app_local_state,
            app_params,
            last_round,
        })
    }

    async fn lookup_application(&self, app_id: u64) -> Result<ApplicationLookup, NodeError> {
        let (last_round, app_params) =
            self.resources("lookup_application", |r| app_params_of(r, app_id))?;
        // Mirrors handlers.go:1690 GetApplicationByID: resolve the creator,
        // then look up AppParams. `get_app_params` returns `None` (→
        // `app_params: None`, the handler maps that to 404) when the app does
        // not exist; otherwise it carries the resolved creator.
        let creator = app_params.as_ref().map(|p| p.creator).unwrap_or_default();
        Ok(ApplicationLookup {
            app_params,
            creator,
            last_round,
        })
    }

    async fn lookup_asset_by_id(&self, asset_id: u64) -> Result<AssetLookup, NodeError> {
        let (last_round, rec) =
            self.resources("lookup_asset_by_id", |r| asset_params_of(r, asset_id))?;
        // Mirrors handlers.go:1808 GetAssetByID: resolve the creator, then look
        // up AssetParams. `get_asset_params` returns `None` (→ 404 at the
        // handler) when the asset does not exist.
        let (asset_params, creator) = match rec {
            Some(rec) => (Some(rec.params), rec.creator),
            None => (None, Address::default()),
        };
        Ok(AssetLookup {
            asset_params,
            creator,
            last_round,
        })
    }

    async fn lookup_assets(
        &self,
        addr: &Address,
        asset_id_gt: u64,
        limit: u64,
    ) -> Result<(Vec<AssetResourceWithIDs>, u64), NodeError> {
        let (last_round, records) = self.resources("lookup_assets", |r| {
            assets_page(r, addr, asset_id_gt, limit)
        })?;
        Ok((records, last_round))
    }

    async fn lookup_applications(
        &self,
        addr: &Address,
        app_id_gt: u64,
        limit: u64,
        include_params: bool,
    ) -> Result<(Vec<AppResourceWithIDs>, u64), NodeError> {
        let (last_round, records) = self.resources("lookup_applications", |r| {
            applications_page(r, addr, app_id_gt, limit, include_params)
        })?;
        Ok((records, last_round))
    }

    async fn lookup_kv(
        &self,
        app_id: u64,
        key: &[u8],
    ) -> Result<(Option<Vec<u8>>, u64), NodeError> {
        // `get_box` constructs the full `bx:`-prefixed KV key internally
        // (sqlite.rs make_box_key), matching ledger.LookupKv + apps.MakeBoxKey
        // (handlers.go:1790 GetApplicationBoxByName). `key` is the raw box name.
        let (last_round, value) = self.resources("lookup_kv", |r| box_of(r, app_id, key))?;
        Ok((value, last_round))
    }

    async fn lookup_keys_by_prefix(
        &self,
        app_id: u64,
        prefix: &[u8],
    ) -> Result<(Vec<Vec<u8>>, u64), NodeError> {
        let (last_round, keys) = self.resources("lookup_keys_by_prefix", |r| {
            box_keys_with_prefix(r, app_id, prefix)
        })?;
        Ok((keys, last_round))
    }

    async fn lookup_kv_pairs_by_prefix(
        &self,
        app_id: u64,
        prefix: &[u8],
        cursor: Option<&[u8]>,
        limit: Option<u64>,
        include_values: bool,
    ) -> Result<(algo_ledger::store_trait::BoxPage, u64, bool), NodeError> {
        // `box_keys_by_prefix_paginated` returns box names already stripped
        // of the KV prefix (store_trait.rs), matching
        // ledger.LookupKvPairsByPrefix (ledger.go) + apps.MakeBoxKey
        // (handlers.go:GetApplicationBoxes pagination branch).
        let (last_round, (results, more_data)) = self
            .resources("lookup_kv_pairs_by_prefix", |r| {
                box_page_of(r, app_id, prefix, cursor, limit, include_values)
            })?;
        Ok((results, last_round, more_data))
    }

    async fn lookup_kv_pairs_by_prefix_at_round(
        &self,
        app_id: u64,
        round: u64,
        prefix: &[u8],
        cursor: Option<&[u8]>,
        limit: Option<u64>,
        include_values: bool,
    ) -> Result<Option<(algo_ledger::store_trait::BoxPage, bool)>, NodeError> {
        // Stays on the locked path: it reconstructs history from the
        // in-memory delta cache, which the pool cannot see.
        let ledger = self.lock_ledger("lookup_kv_pairs_by_prefix_at_round")?;
        // `None` here means "not reconstructable" (outside the retained
        // delta-cache window, or `round` isn't actually historical) --
        // the handler maps that to its existing 400 response (issue #570).
        Self::whole(&ledger, "lookup_kv_pairs_by_prefix_at_round", |ledger| {
            ledger.lookup_kv_pairs_by_prefix_at_round(
                app_id,
                round,
                prefix,
                cursor,
                limit,
                include_values,
            )
        })
    }

    async fn total_boxes(&self, app_id: u64) -> Result<(u64, u64), NodeError> {
        // Boxes are owned by the application *account* (its escrow address),
        // not the creator — the count lives on that account's record
        // (handlers.go:1742 looks up `applicationID.Address()` and reads
        // `record.TotalBoxes`). O(1) account-record read, no key scan.
        let app_addr = Address(algo_ledger::avm_context::app_address(app_id));
        let (last_round, total) =
            self.resources("total_boxes", |r| total_boxes_of(r, &app_addr))?;
        Ok((total, last_round))
    }

    async fn consensus_params(&self) -> Result<ConsensusParams, NodeError> {
        let proto = {
            let ledger = self.lock_ledger("consensus_params")?;
            self.resolve_protocol(&ledger)
        };
        Self::resolve_consensus_params(&proto)
    }

    // ---- Pool-backed methods (TASK-76) ----

    async fn get_pending_txns_from_pool(&self) -> Result<Vec<SignedTransaction>, NodeError> {
        if self.is_follower_mode() {
            return Ok(Vec::new());
        }
        let pool = self.pool("get_pending_txns_from_pool")?;
        // `pending_tx_groups` snapshots the pool's proposal-ordered groups.
        // Flatten into a single list — go-algorand's
        // `GetPendingTxnsFromPool` returns exactly this shape.
        let groups = pool.pending_tx_groups();
        let flat: Vec<SignedTransaction> = groups.into_iter().flatten().collect();
        Ok(flat)
    }

    async fn get_pending_transaction(
        &self,
        txid: &Digest,
    ) -> Result<Option<TxnWithStatus>, NodeError> {
        if self.is_follower_mode() {
            return Ok(None);
        }
        let pool = self.pool("get_pending_transaction")?;
        let (txn, pool_error, found) = pool.lookup(txid);
        if let Some(status) = Self::map_pool_lookup(txn, pool_error, found) {
            // Still pending, or evicted with an error: answer from the pool.
            if !status.pool_error.is_empty() || pool.is_pending(txid) {
                return Ok(Some(status));
            }
            // Only the status cache remembers it (go v5.1.1 keeps the
            // transaction there): a confirmed transaction takes precedence,
            // as in go's `GetPendingTransaction`; otherwise the pool's record
            // is the answer.
            return match self.lookup_confirmed_txn(txid)? {
                Some(confirmed) => Ok(Some(confirmed)),
                None => Ok(Some(status)),
            };
        }
        // Not in the pool: it may have been committed. Search recent blocks for
        // the txid and report its confirmed round. Mirrors go's
        // `GetPendingTransaction` ledger fallback.
        self.lookup_confirmed_txn(txid)
    }

    // ---- Broadcast methods (TASK-77) ----

    async fn broadcast_signed_tx_group(
        &self,
        tx_group: Vec<SignedTransaction>,
    ) -> Result<(), NodeError> {
        self.not_in_follower_mode("cannot broadcast txns")?;
        // Dev mode: ingest directly into the pool and produce one block
        // (single-node, no gossip/agreement), mirroring go's
        // `BroadcastSignedTxGroup` → `writeDevmodeBlock`. The pool `remember`
        // and the block commit are blocking work, so run them off the async
        // runtime.
        if self.dev_mode {
            let pool = self
                .pool
                .clone()
                .ok_or(NodeError::NotImplemented("broadcast_signed_tx_group (dev)"))?;
            let ledger = self.ledger.clone();
            // Snapshot the configured dev-mode timestamp offset for this block.
            let timestamp_offset: Option<i64> = *self.timestamp_offset.lock().map_err(|_| {
                NodeError::Internal(
                    "broadcast_signed_tx_group (dev): timestamp offset lock poisoned".into(),
                )
            })?;
            // Serialize production so concurrent submissions don't assemble
            // against the same round before each other's on_new_block drains the
            // pool (go holds node.mu across Remember + writeDevmodeBlock). Held
            // across the spawn_blocking below.
            let _produce_guard = self.dev_produce_lock.lock().await;
            return tokio::task::spawn_blocking(move || {
                // Reject resubmission of an already-confirmed transaction --
                // matching go's `TransactionInLedgerError` (issue #449). Must
                // run before `pool.remember`: the pending-pool duplicate check
                // alone can't catch this, since a confirmed txn has already
                // been cleared out of the pool by the time it's resubmitted.
                for stx in &tx_group {
                    let txid = compute_txn_id(&stx.txn);
                    if Self::txn_confirmed_in_ledger(&ledger, txid)? {
                        return Err(NodeError::BadRequest(format!(
                            "transaction already in ledger: {txid}"
                        )));
                    }
                }
                // Prime the evaluator before the first ingest (a fresh pool has
                // none until the first block); idempotent thereafter.
                pool.ensure_evaluator_primed();
                pool.remember(tx_group).map_err(|e| {
                    // go's dev mode runs the same `broadcastSignedTxGroup`
                    // and answers its error as is: no adapter prefix (the
                    // non-dev path's `local_tx_error_to_node_error`, issues
                    // #1776, #2451).
                    let message = e.to_string();
                    // Preserve structured pc/group-index/app-index/eval-states
                    // diagnostics from a rejected app-call or logicsig
                    // program (issue #1135), matching go's `returnError()`
                    // surfacing `basics.SError.Attrs` in `ErrorResponse.data`.
                    match e.avm_eval_detail() {
                        Some(detail) => NodeError::BadRequestWithDetail(message, detail.clone()),
                        None => NodeError::BadRequest(message),
                    }
                })?;
                match crate::dev_producer::produce_dev_block(&pool, &ledger, timestamp_offset) {
                    Ok(_) => Ok::<(), NodeError>(()),
                    Err(e) => {
                        // No block could be written (a group the commit rejects
                        // is dropped and the block written without it, like
                        // go's dev assembly). go's `BroadcastSignedTxGroup`
                        // returns `writeDevmodeBlock`'s error as is and the
                        // handler answers it bare (issue #2470). The pool is
                        // not reset: go never resets it.
                        Err(NodeError::BadRequest(e.to_string()))
                    }
                }
            })
            .await
            .map_err(|e| NodeError::Internal(format!("dev broadcast task join failed: {e}")))?;
        }

        let broadcaster = self.broadcaster("broadcast_signed_tx_group")?;
        // `submit_group` runs ingest → seen-cache → gossip broadcast and
        // returns the first txid on success. The NodeInterface contract
        // for this method returns `()`, so we discard the txid; handlers
        // that need it (e.g. `POST /v2/transactions`) re-derive it from
        // the submitted group.
        broadcaster
            .submit_group(tx_group)
            .await
            .map(|_first_txid| ())
            .map_err(Self::local_tx_error_to_node_error)
    }

    async fn async_broadcast_signed_tx_group(
        &self,
        tx_group: Vec<SignedTransaction>,
    ) -> Result<(), NodeError> {
        // Fire-and-forget: the caller gets Ok as soon as the group is
        // accepted for background processing. This matches go-algorand's
        // `Node.AsyncBroadcastSignedTxGroup`, which routes through
        // `txHandler.LocalTransaction` — a non-blocking backlog enqueue
        // that returns success once the group is queued and performs
        // validation + gossip later. See
        // `../go-algorand/node/node.go:596-600` and
        // `../go-algorand/data/txHandler.go:873-888` @ v4.6.0-stable.
        //
        // The three *synchronous* error surfaces this method preserves:
        //   1. No broadcaster attached       → NotImplemented
        //   2. Empty group                   → Internal("empty group")
        //   3. Async backlog is full         → Internal("async backlog full")
        //   4. Pool paused for catchup       → Unavailable (503)
        //
        // Pool-rejection / gossip failures after the spawn are not
        // surfaced through the return value. `LocalTxBroadcaster::submit_group`
        // logs Pool / Broadcast errors (see
        // `local_tx_broadcast.rs:200-222`); we add a dedicated `warn!`
        // for Encode because the broadcaster propagates that variant
        // without its own log (`local_tx_broadcast.rs:193`).
        // Callers that need synchronous rejection signals should use
        // `broadcast_signed_tx_group` instead.
        self.not_in_follower_mode("cannot broadcast txns")?;
        let broadcaster = self.broadcaster("async_broadcast_signed_tx_group")?;

        // Preflight the obviously-bad cases synchronously so clients see
        // immediate feedback rather than a silent drop.
        if tx_group.is_empty() {
            return Err(Self::local_tx_error_to_node_error(LocalTxError::Empty));
        }

        // Issue #1683: the pool is paused for a live catchpoint catchup, so
        // the background submission below would be dropped. Say so (503,
        // like go's `operation not available during catchup`) instead of
        // returning success for a group that is gone.
        if broadcaster.is_catching_up() {
            return Err(NodeError::Unavailable(
                "operation not available during catchup".into(),
            ));
        }

        // Admission control: mirror go-algorand's bounded backlog. Under
        // saturation we surface `backlog full` instead of spawning an
        // unbounded task per request. The permit is moved into the
        // spawned task so it's dropped when `submit_group` completes,
        // freeing the slot.
        let permit = Self::reserve_async_backlog_permit(&self.async_backlog_permits)?;

        // Spawn the full ingest + gossip path. `LocalTxBroadcaster`
        // already emits structured warnings for Pool and Broadcast
        // errors, so only Encode (which returns directly without
        // logging) gets an adapter-side log.
        tokio::spawn(async move {
            let _permit = permit; // release slot on completion
            if let Err(err) = broadcaster.submit_group(tx_group).await {
                if matches!(&err, LocalTxError::Encode(_)) {
                    warn!(
                        error = %err,
                        "async_broadcast_signed_tx_group: encode failed",
                    );
                }
            }
        });
        Ok(())
    }

    // ---- Simulation (TASK-78) ----

    async fn simulate(&self, request: SimulateRequest) -> Result<SimulateResponse, NodeError> {
        // The REST handler populates `decoded_txn_groups` from the raw
        // JSON/msgpack `txn_groups` before calling us. Direct trait callers
        // that bypass the handler must populate it themselves.
        let sim_req = Self::build_simulation_request(request);

        // Run the simulator under the ledger lock. `Simulator` takes
        // `&mut L: LedgerStore` and uses snapshot/restore to leave the
        // store unchanged on the `Ok` and `Err` paths, and on a panic too:
        // `Simulator::simulate` restores its snapshot before re-raising one
        // (issue #2118). A re-raised panic still poisons the
        // `std::sync::Mutex`, so we handle poison here rather than
        // `expect`-ing — an earlier panic does not cascade into the entire
        // REST surface dying on subsequent requests. Long AVM simulations still stall other
        // ledger access and block the current Tokio worker;
        // `spawn_blocking` (or migrating to `tokio::sync::Mutex`) is
        // tracked as a refinement under PLAN-34 alongside the rest of
        // the simulation-response fidelity work.
        let result = {
            let mut ledger = self.lock_ledger("simulate")?;
            // Honor the node's developer-API setting so trace-enabled
            // requests are gated exactly like go-algorand's
            // `MakeSimulator(ledger, developerAPI)`.
            let mut simulator = if self.enable_developer_api() {
                Simulator::new_with_developer_api(&mut *ledger)
            } else {
                Simulator::new(&mut *ledger)
            };
            simulator
                .simulate(sim_req)
                .map_err(Self::map_simulator_error)?
        };
        Ok(Self::build_simulate_response(result))
    }

    // ---- Participation key methods (TASK-265) ----
    //
    // Backed by the optional [`ParticipationStore`] attached via
    // [`Self::with_participation_store`]. These mirror go-algorand's
    // `AlgorandFullNode` participation methods in
    // `../go-algorand/node/node.go` (ListParticipationKeys:878,
    // GetParticipationKey:883, RemoveParticipationKey:894,
    // AppendParticipationKeys:927, InstallParticipationKey:965) and the
    // `generateKeyHandler` path at
    // `../go-algorand/daemon/algod/api/server/v2/handlers.go:261`.

    /// List all participation keys. Mirrors `Node.ListParticipationKeys`
    /// (`../go-algorand/node/node.go:878` → `Registry().GetAll()`).
    async fn list_participation_keys(&self) -> Result<Vec<ParticipationRecord>, NodeError> {
        if self.is_follower_mode() {
            return Ok(Vec::new());
        }
        let store = self.lock_part_store("list_participation_keys")?;
        store
            .get_all()
            .map_err(|e| NodeError::Internal(format!("list_participation_keys: {e}")))
    }

    /// Get a single participation key by ID. Mirrors `Node.GetParticipationKey`
    /// (`../go-algorand/node/node.go:883`): a zero/absent record surfaces as
    /// `account.ErrParticipationIDNotFound`. The REST handler maps the
    /// returned record's `is_zero()` to a 404, but we additionally map a
    /// genuine miss to [`NodeError::NotFound`] so direct trait callers get the
    /// same semantics.
    async fn get_participation_key(
        &self,
        id: &ParticipationID,
    ) -> Result<ParticipationRecord, NodeError> {
        self.not_in_follower_mode("cannot get participation key")?;
        let store = self.lock_part_store("get_participation_key")?;
        match store
            .get(id)
            .map_err(|e| NodeError::Internal(format!("get_participation_key: {e}")))?
        {
            Some(record) => Ok(record),
            None => Err(NodeError::NotFound("participation id not found".into())),
        }
    }

    /// Install a participation key from a raw partkey-DB binary blob. Mirrors
    /// `Node.InstallParticipationKey` (`../go-algorand/node/node.go:965`):
    /// write the bytes to a temporary erasable DB, `RestoreParticipation`,
    /// reject a zero parent, then register it (duplicates rejected). The temp
    /// file is removed before returning, matching go's `defer os.Remove`.
    async fn install_participation_key(&self, data: Vec<u8>) -> Result<ParticipationID, NodeError> {
        self.not_in_follower_mode("cannot install participation key")?;
        // Fail fast with NotImplemented when no store is configured, before
        // doing the (potentially slow) decode work — matches the behavior of
        // the other participation methods.
        if self.part_store.is_none() {
            return Err(NodeError::NotImplemented("install_participation_key"));
        }

        // Restore the Participation from the supplied partkey bytes by
        // round-tripping through a temporary on-disk sqlite DB (the partkey
        // schema reader operates on a file-backed connection). We do this
        // before taking the store lock so the (potentially slow) msgpack
        // decode doesn't serialize against other participation calls.
        let participation = Self::restore_from_partkey_bytes(&data)?;

        // Reject a missing (zero) parent address, matching go's explicit
        // check (`node.go:996`).
        if participation.parent == Address([0u8; 32]) {
            return Err(NodeError::Internal(
                "cannot install partkey with missing (zero) parent address".into(),
            ));
        }

        let store = self.lock_part_store("install_participation_key")?;
        store.insert(&participation).map_err(|e| {
            // The UNIQUE(participationID) constraint surfaces duplicates;
            // map them to the same message go returns from AddParticipation.
            if matches!(
                &e,
                rusqlite::Error::SqliteFailure(ffi, _)
                    if ffi.code == rusqlite::ErrorCode::ConstraintViolation
            ) {
                NodeError::Internal(
                    "ParticipationRegistry: cannot register duplicate participation key".into(),
                )
            } else {
                NodeError::Internal(format!("install_participation_key: {e}"))
            }
        })
    }

    /// Remove a participation key by ID. Mirrors `Node.RemoveParticipationKey`
    /// (`../go-algorand/node/node.go:894`): an unknown ID is
    /// `ErrParticipationIDNotFound` → [`NodeError::NotFound`]. (algod-rust
    /// stores keys in the registry DB only — there is no separate partkey file
    /// to unlink, unlike go's on-disk `.partkey` files.)
    async fn remove_participation_key(&self, id: &ParticipationID) -> Result<(), NodeError> {
        self.not_in_follower_mode("cannot remove participation key")?;
        let store = self.lock_part_store("remove_participation_key")?;
        let deleted = store
            .delete(id)
            .map_err(|e| NodeError::Internal(format!("remove_participation_key: {e}")))?;
        if deleted {
            Ok(())
        } else {
            Err(NodeError::NotFound("participation id not found".into()))
        }
    }

    /// Append state-proof keys to an existing participation key. Mirrors
    /// `Node.AppendParticipationKeys` (`../go-algorand/node/node.go:927` →
    /// `Registry().AppendKeys`): each key goes in with its explicit round, as
    /// go's `appendKeysOp.apply`
    /// (`../go-algorand/data/account/registeryDbOps.go:304`). An unknown ID is
    /// go's `ErrParticipationIDNotFound` (`Registry.AppendKeys`,
    /// `../go-algorand/data/account/participationRegistry.go:746`), which the
    /// handler answers with a 500 like every error of the node.
    async fn append_participation_keys(
        &self,
        id: &ParticipationID,
        keys: StateProofKeys,
    ) -> Result<(), NodeError> {
        self.not_in_follower_mode("cannot append participation keys")?;
        // go stores the pair without a look at the key, and its write thread
        // dies on the nil pointer
        let pairs = keys
            .into_iter()
            .map(|(round, key)| key.map(|key| (round, key)))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| NodeError::Internal("a key round pair has no key".into()))?;
        let store = self.lock_part_store("append_participation_keys")?;
        let appended = store
            .append_state_proof_keys_with_rounds(id, &pairs)
            .map_err(|e| NodeError::Internal(format!("append_participation_keys: {e}")))?;
        if appended {
            Ok(())
        } else {
            Err(NodeError::Internal(
                "the participation ID was not found".into(),
            ))
        }
    }

    /// Generate participation keys server-side and install them. Mirrors go's
    /// `generateKeyHandler` (`../go-algorand/daemon/algod/api/server/v2/handlers.go:261`),
    /// which calls `participation.GenParticipationKeysTo` then
    /// `InstallParticipationKey`. We generate the [`Participation`] directly
    /// (no intermediate partkey file) and persist it. The REST handler already
    /// runs this on a background task behind a single-permit semaphore, so it
    /// returns 200 immediately and logs the resulting id.
    async fn generate_participation_keys(
        &self,
        address: Address,
        first: u64,
        last: u64,
        dilution: Option<u64>,
    ) -> Result<ParticipationID, NodeError> {
        self.not_in_follower_mode("cannot install participation key")?;
        // Enforce the consensus `MaxKeyregValidPeriod` bound before generating,
        // matching go's `FillDBWithParticipationKeys`
        // (../go-algorand/data/account/participation.go:231), which reads the
        // limit from the current consensus params and rejects an over-long
        // validity window. `Participation::generate` only checks `last >= first`,
        // so without this the endpoint would generate (and persist) keys with
        // windows go rejects — a large CPU/RAM cost on an untrusted request.
        if last < first {
            return Err(NodeError::Internal(format!(
                "firstValid {first} is after lastValid {last}"
            )));
        }
        let proto = {
            let ledger = self.lock_ledger("generate_participation_keys")?;
            self.resolve_protocol(&ledger)
        };
        let params = Self::resolve_consensus_params(&proto)?;
        if params.max_keyreg_valid_period != 0
            && last.saturating_sub(first) > params.max_keyreg_valid_period
        {
            return Err(NodeError::Internal(format!(
                "the validity period for mss is too large: the limit is {}",
                params.max_keyreg_valid_period
            )));
        }

        // `dilution = 0` defers to the default in `Participation::generate`
        // (matching go's `nilToZero(params.Dilution)`).
        let key_dilution = dilution.unwrap_or(0);
        let participation = Participation::generate(
            address,
            Round(first),
            Round(last),
            key_dilution,
            algo_consensus_crypto::merklesig::KEY_LIFETIME_DEFAULT,
        )
        .map_err(NodeError::Internal)?;

        let store = self.lock_part_store("generate_participation_keys")?;
        store
            .insert(&participation)
            .map_err(|e| NodeError::Internal(format!("generate_participation_keys: {e}")))
    }

    // ---- Operational getters (TASK-267) ----

    /// Supply information: current round, total *participating* money,
    /// current-round online money, and lookback-round online stake.
    /// Mirrors go's `GetSupply` → `LedgerForAPI().LatestTotals()`:
    /// `total_money = totals.Participating()` (`Online.Money +
    /// Offline.Money`) and `online_money = totals.Online.Money`; plus (added
    /// in v4.6.0-stable, issue #508) `online_stake =
    /// LedgerForAPI().OnlineCirculation(agreement.BalanceRound(latest,
    /// params), latest)` -- the SAME lookback round agreement uses for
    /// sortition/committee sizing (`algo_agreement::balance_round`, from
    /// `algo-agreement/src/lookback.rs`), distinct from `online_money`'s
    /// current-round total.
    /// Reference: `../go-algorand/daemon/algod/api/server/v2/handlers.go`
    /// `GetSupply` and `ledger/ledgercore/totals.go` @ v4.6.0-stable.
    async fn get_supply(&self) -> Result<SupplyInfo, NodeError> {
        let ledger = self.lock_ledger("get_supply")?;
        let round = ledger.current_round().0;
        let total_money = ledger
            .participating_money()
            .map_err(|e| NodeError::Internal(format!("get_supply: {e}")))?;
        let online_money = ledger
            .online_stake()
            .map_err(|e| NodeError::Internal(format!("get_supply: {e}")))?;

        let proto = self.resolve_protocol(&ledger);
        let params = Self::resolve_consensus_params(&proto)?;
        let lookback_round = algo_agreement::balance_round(Round(round), &params);
        let online_stake = ledger
            .online_circulation_at_round(lookback_round.0, round)
            .map_err(|e| NodeError::Internal(format!("get_supply: {e}")))?;

        Ok(SupplyInfo {
            round,
            total_money,
            online_money,
            online_stake,
        })
    }

    /// Whether the node is running in dev mode. Gates the timestamp-offset
    /// get/set endpoints (`/v2/devmode/blocks/offset`).
    fn is_dev_mode(&self) -> bool {
        self.dev_mode
    }

    /// Whether this is a real, ledger-owning follower node (issue #951) —
    /// go's `AlgorandFollowerNode` as opposed to `AlgorandFullNode`. Gates
    /// `/v2/ledger/sync` route registration (`router.rs`) and several
    /// handler-level rejections (`raw_transaction`, participation-key
    /// mutation, etc. — `handlers.rs`).
    fn is_follower_mode(&self) -> bool {
        self.follower_sync_round.is_some()
    }

    /// go's `AlgorandFollowerNode.GetSyncRound` (`node/follower_node.go`).
    /// Only ever called when [`Self::is_follower_mode`] is true — the REST
    /// router doesn't register `/v2/ledger/sync` otherwise — but falls
    /// back to `0` (go's "unset" value) rather than an error if it somehow
    /// is.
    async fn get_sync_round(&self) -> Result<u64, NodeError> {
        Ok(self
            .follower_sync_round
            .as_ref()
            .map(|s| s.get())
            .unwrap_or(0))
    }

    /// go's `AlgorandFollowerNode.SetSyncRound` (`node/follower_node.go`).
    async fn set_sync_round(&self, round: u64) -> Result<(), NodeError> {
        match &self.follower_sync_round {
            Some(state) => state.set(round).map_err(NodeError::BadRequest),
            None => Err(NodeError::NotImplemented("set_sync_round")),
        }
    }

    /// go's `AlgorandFollowerNode.UnsetSyncRound` (`node/follower_node.go`).
    async fn unset_sync_round(&self) -> Result<(), NodeError> {
        match &self.follower_sync_round {
            Some(state) => {
                state.unset();
                Ok(())
            }
            None => Err(NodeError::NotImplemented("unset_sync_round")),
        }
    }

    /// Consensus-participation counters as JSON (issue #473).
    ///
    /// `None` — hence a 404 from `/v2/participation/status` — whenever no
    /// agreement service is attached, so a caller can distinguish a node that
    /// is not participating from one that is participating and has simply not
    /// voted yet (which reports 200 with zeroed counters).
    fn participation_status(&self) -> Option<serde_json::Value> {
        let metrics = self.participation_metrics.as_ref()?;
        serde_json::to_value(metrics.snapshot()).ok()
    }

    fn apply_stall(&self) -> Option<algo_ledger::ApplyStall> {
        let tracker = self.apply_stall_tracker.as_ref()?;
        self.observe_ledger_round_for_stall(tracker);
        tracker.stall()
    }

    /// The same participation counters, plus (issue #776) the Go-runtime-
    /// equivalent process counters and network-interface counters when
    /// their respective `config.json` flags are set, all in Prometheus text
    /// exposition format, served by `GET /metrics`. Rendered by
    /// `algo-agreement`/`algo_rest_api::process_metrics` so no `prometheus`
    /// crate dependency enters the workspace.
    ///
    /// The follow-path timing histograms and the process start time gauge
    /// are process-global and always present (issues #1678 and #1761), so
    /// this adapter never returns `None` and `/metrics` does not 404 on it;
    /// the 404 contract only applies to other `NodeInterface`
    /// implementations (the trait default, test doubles). A
    /// non-participating node with `EnableRuntimeMetrics`/
    /// `EnableNetDevMetrics` set still gets a 200 — those counters are
    /// process-wide, not consensus-participation-specific, matching
    /// go-algorand's own `/metrics` (its registrations are independent of
    /// whether the node holds a participation key).
    fn metrics_exposition(&self) -> Option<String> {
        let mut text = String::new();
        if let Some(metrics) = self.participation_metrics.as_ref() {
            text.push_str(&metrics.snapshot().to_prometheus_text());
        }
        // Issue #1134: agreement per-message-type handled/dropped counters,
        // txpool re-evaluation counters, and inbound-gossip remember-error
        // counters, alongside the existing participation/runtime/netdev
        // sections above.
        if let Some(counters) = self.agreement_message_counters.as_ref() {
            text.push_str(&counters.to_prometheus_text());
        }
        // Issue #1677: block-apply failure counter and stalled-on-invalid-
        // block gauges, so monitoring can alert without log parsing.
        if let Some(tracker) = self.apply_stall_tracker.as_ref() {
            self.observe_ledger_round_for_stall(tracker);
            text.push_str(&tracker.to_prometheus_text());
        }
        // Issue #1678: per-block follow-path timing histograms and counters.
        // They are process-global statics, so they are always exposed.
        text.push_str(&algo_ledger::follow_timing::follow_timing_prometheus_text());
        // Issue #1761: process start time, so a scraper detects restarts
        // even when the restarted node outgrew its earlier counters.
        text.push_str(&algo_ledger::follow_timing::process_start_time_prometheus_text());
        // Issue #1776: pool/proposer real-apply evaluation counters.
        text.push_str(&algo_ledger::proposal_eval::proposal_metrics_prometheus_text());
        if let Some(pool) = self.pool.as_ref() {
            text.push_str(&pool.reeval_counter().to_prometheus_text());
            // Issue #2151: go's `algod_tx_pool_count` gauge (`node/node.go`
            // `txPoolGauge`, `PendingCount()`), read at scrape time here
            // where go refreshes it every 10 s.
            text.push_str(&format!(
                "# HELP algod_tx_pool_count current number of available transactions in pool\n\
                 # TYPE algod_tx_pool_count gauge\n\
                 algod_tx_pool_count {}\n",
                pool.pending_count()
            ));
        }
        if let Some(counter) = self.tx_pool_remember_counter.as_ref() {
            text.push_str(&counter.to_prometheus_text());
        }
        // Issue #1251: inbound-gossip `pool.test()`
        // (`checkAlreadyCommitted`-equivalent) rejection counters.
        if let Some(counter) = self.tx_pool_check_counter.as_ref() {
            text.push_str(&counter.to_prometheus_text());
        }
        if let Some(metrics) = self.network_metrics.as_ref() {
            text.push_str(&metrics.to_prometheus_text());
        }
        if let Some(counters) = self.p2p_relay_counters.as_ref() {
            text.push_str(&counters.to_prometheus_text());
        }
        if let Some(counters) = self.block_service_counters.as_ref() {
            text.push_str(&counters.to_prometheus_text());
        }
        // Issue #1725: live catchpoint catchups that completed vs. stopped
        // short of their replay target (empty until one has finished).
        if let Some(manager) = self.catchup_manager.as_ref() {
            text.push_str(&manager.metrics_text());
        }
        if self.enable_runtime_metrics_cfg {
            text.push_str(
                &algo_rest_api::process_metrics::RuntimeMetricsSnapshot::capture()
                    .to_prometheus_text(),
            );
        }
        if self.enable_netdev_metrics_cfg {
            text.push_str(
                &algo_rest_api::process_metrics::NetDevMetricsSnapshot::capture()
                    .to_prometheus_text(),
            );
        }
        if text.is_empty() {
            None
        } else {
            Some(text)
        }
    }

    /// Whether the Developer API (`/v2/teal/compile`, `/v2/teal/disassemble`,
    /// `/v2/transactions/async`) is enabled.
    ///
    /// Independent `config.json` toggle (`EnableDeveloperAPI`, default
    /// `false`, matching go — issue #751), OR'd with `dev_mode` so `--dev`
    /// keeps its existing convenience behavior of enabling the developer
    /// API out of the box for `goal`/SDK clients against a localnet node —
    /// mirroring go-algorand's devmode networks, which ship
    /// `EnableDeveloperAPI: true` in their `config.json`
    /// (`../go-algorand/config/local_defaults.go:70`). Previously this
    /// returned `self.dev_mode` directly with no independent config value
    /// at all — a real conflation bug: a production relay/participation
    /// node could not enable the developer API without also being in dev
    /// mode (instant single-node block production), and vice versa. Now a
    /// production node can set `EnableDeveloperAPI: true` in `config.json`
    /// to get `/v2/teal/compile` etc. without dev mode, while `--dev`
    /// remains *a* way to turn it on, not the *only* way.
    fn enable_developer_api(&self) -> bool {
        self.enable_developer_api_cfg || self.dev_mode
    }

    /// Whether the Experimental API is enabled in the node configuration.
    ///
    /// `config.json`'s `EnableExperimentalAPI` (issue #751) — previously a
    /// hardcoded trait-default `false` with no config wiring at all.
    fn enable_experimental_api(&self) -> bool {
        self.enable_experimental_api_cfg
    }

    /// Maximum number of asset/app resources returned per account lookup.
    ///
    /// `config.json`'s `MaxAPIResourcesPerAccount` (issue #751), replacing
    /// a prior hardcoded `100_000` trait-default-only value with the same
    /// default now genuinely configurable.
    fn max_api_resources_per_account(&self) -> u64 {
        self.max_api_resources_per_account_cfg
    }

    /// Maximum number of boxes per application that the API will return.
    ///
    /// `config.json`'s `MaxAPIBoxPerApplication` (issue #751), same fix as
    /// `max_api_resources_per_account`.
    fn max_api_box_per_application(&self) -> u64 {
        self.max_api_box_per_application_cfg
    }

    /// Get the dev-mode block-timestamp offset. Returns `Err` (mapped by the
    /// handler to 400) when not in dev mode, `Ok(None)` when never set, and
    /// `Ok(Some(offset))` otherwise — matching go's
    /// `GetBlockTimeStampOffset` (`../go-algorand/node/node.go:1515-1521`),
    /// where the handler turns a nil pointer into a 404 and the not-dev-mode
    /// error into a 400. The trait exposes the offset as a `u64`; the stored
    /// value is always non-negative because `set_block_timestamp_offset` only
    /// accepts `offset >= 0` (the handler rejects values above `i64::MAX`).
    async fn get_block_timestamp_offset(&self) -> Result<Option<u64>, NodeError> {
        self.not_in_follower_mode("cannot get block timestamp offset")?;
        if !self.is_dev_mode() {
            return Err(NodeError::Internal(
                "cannot get block timestamp offset because we are not in dev mode".into(),
            ));
        }
        let offset = *self.timestamp_offset.lock().map_err(|_| {
            NodeError::Internal("get_block_timestamp_offset: timestamp offset lock poisoned".into())
        })?;
        Ok(offset.map(|v| v.max(0) as u64))
    }

    /// Set the dev-mode block-timestamp offset. Returns `Err` (mapped to 400)
    /// when not in dev mode, mirroring go's `SetBlockTimeStampOffset`
    /// (`../go-algorand/node/node.go:1505-1513`). The handler has already
    /// validated `0 <= offset <= i64::MAX` before calling. Once set, each
    /// dev block's timestamp is fixed at `prev.timestamp + offset` (see
    /// [`crate::dev_producer::produce_dev_block`]).
    async fn set_block_timestamp_offset(&self, offset: i64) -> Result<(), NodeError> {
        self.not_in_follower_mode("cannot set block timestamp offset")?;
        if !self.is_dev_mode() {
            return Err(NodeError::Internal(
                "cannot set block timestamp offset because we are not in dev mode".into(),
            ));
        }
        let mut slot = self.timestamp_offset.lock().map_err(|_| {
            NodeError::Internal("set_block_timestamp_offset: timestamp offset lock poisoned".into())
        })?;
        *slot = Some(offset);
        Ok(())
    }

    /// Return the node's effective configuration as JSON. Minimal until PLAN-43
    /// lands the full `config.Local` layer: go returns `v2.Node.Config()` (the
    /// merged defaults+overrides struct), but the Rust node does not model that
    /// struct yet. We expose the operationally-meaningful flags the node
    /// actually carries so `goal`/SDK clients that read this endpoint get a
    /// well-formed, truthful object. Reference:
    /// `../go-algorand/daemon/algod/api/server/v2/handlers.go:2123-2125`.
    async fn get_config_json(&self) -> Result<serde_json::Value, NodeError> {
        Ok(serde_json::json!({
            "Version": self.build_version.major,
            "GenesisID": self.genesis_id,
            "DevMode": self.dev_mode,
            "EnableDeveloperAPI": self.enable_developer_api(),
            "EnableExperimentalAPI": self.enable_experimental_api(),
        }))
    }

    /// Get debug profiling settings as `(mutex_rate, block_rate)`. The Rust node
    /// has no live runtime profiler (go reads `runtime.SetMutexProfileFraction`
    /// / a saved blocking rate), so these are held as plain settings: a fresh
    /// node reports `(0, 0)` and a prior `set_debug_settings_prof` round-trips.
    /// Reference: `../go-algorand/daemon/algod/api/server/v2/handlers.go:2109-2120`.
    async fn get_debug_settings_prof(&self) -> Result<(u64, u64), NodeError> {
        let settings = self.debug_settings_prof.lock().map_err(|_| {
            NodeError::Internal("get_debug_settings_prof: debug settings lock poisoned".into())
        })?;
        Ok(*settings)
    }

    /// Set debug profiling settings, returning the *old* values for whichever
    /// rates were provided (and `None` for the others), matching go's
    /// `PutDebugSettingsProf`
    /// (`../go-algorand/daemon/algod/api/server/v2/handlers.go:2127-2170`),
    /// which only reports the previous value of a rate it actually changed. The
    /// handler has already validated each provided rate is `<= i32::MAX`.
    async fn set_debug_settings_prof(
        &self,
        mutex_rate: Option<u64>,
        block_rate: Option<u64>,
    ) -> Result<(Option<u64>, Option<u64>), NodeError> {
        let mut settings = self.debug_settings_prof.lock().map_err(|_| {
            NodeError::Internal("set_debug_settings_prof: debug settings lock poisoned".into())
        })?;
        let (old_mutex, old_block) = *settings;
        let mut response = (None, None);
        if let Some(rate) = mutex_rate {
            response.0 = Some(old_mutex);
            settings.0 = rate;
        }
        if let Some(rate) = block_rate {
            response.1 = Some(old_block);
            settings.1 = rate;
        }
        Ok(response)
    }

    /// Latest committed round. Falls back to 0 on a poisoned lock.
    fn latest_round(&self) -> u64 {
        self.ledger.lock().map(|l| l.current_round().0).unwrap_or(0)
    }

    /// Start a live catchpoint catchup (issue #937), mirroring go's
    /// `Node.StartCatchup(catchpoint)` (`node/node.go`). Delegates to the
    /// attached [`crate::live_catchup::LiveCatchupManager`] if one was
    /// configured (see [`Self::with_catchup_manager`]); reports
    /// [`NodeError::NotImplemented`] otherwise — today that's every command
    /// except `node start --follow <peer>` (see `commands/node.rs`).
    /// `min_rounds`'s admission check has already run in the REST handler
    /// (`handlers.rs::start_catchup`) before this is called.
    ///
    /// Issue #1318: mirrors go's `node.config.Archival` guard, which runs
    /// *first* in `node.go`'s `StartCatchup` — an archival node already
    /// retains full history, so go rejects catching up via a catchpoint
    /// outright rather than checking whether a catchup service exists at
    /// all. The archival check below therefore takes priority over the
    /// `catchup_manager`-absent `NotImplemented` fallback.
    async fn start_catchup(
        &self,
        catchpoint: &str,
        _min_rounds: u64,
    ) -> Result<CatchupStartResult, NodeError> {
        if self.archival_cfg {
            return Err(NodeError::Internal(
                "catching up using a catchpoint is not supported on archive nodes".to_string(),
            ));
        }
        match &self.catchup_manager {
            Some(mgr) => {
                let last_block = self.read_status_snapshot()?.last_block;
                Ok(mgr.start_catchup(catchpoint, last_block).await)
            }
            None => Err(NodeError::NotImplemented("start_catchup")),
        }
    }

    /// Abort an in-progress live catchpoint catchup (issue #937), mirroring
    /// go's `Node.AbortCatchup(catchpoint)` (`node/node.go`). See
    /// [`Self::start_catchup`] for the `catchup_manager`-absent fallback.
    async fn abort_catchup(&self, catchpoint: &str) -> Result<(), NodeError> {
        match &self.catchup_manager {
            // go's own `abortCatchup` handler maps *any* `AbortCatchup`
            // error (including "wrong catchpoint") to a 500
            // (`internalError`, `handlers.go:1877-1879`) rather than 400 —
            // matched here via `NodeError::Internal` for exact parity.
            Some(mgr) => mgr
                .abort_catchup(catchpoint)
                .await
                .map_err(NodeError::Internal),
            None => Err(NodeError::NotImplemented("abort_catchup")),
        }
    }

    /// Connected peers, backing `GET /v2/node/peers` (issue #673). Queries
    /// whichever of the ws/p2p gossip networks are attached (see
    /// [`Self::with_ws_network`] / [`Self::with_p2p_network`]) for their
    /// inbound and outbound peer sets via `GossipNode::get_peers`, tagging
    /// each with the transport it came from. `NotImplemented` only when
    /// neither network is attached (read-only/test contexts that never
    /// construct a gossip network) — a real `serve`/`participate` node
    /// always has at least one attached, matching go-algorand's `Node`,
    /// which always has a live `GossipNode`.
    async fn get_peers(&self) -> Result<(Vec<PeerInfo>, Vec<PeerInfo>), NodeError> {
        if self.ws_network.is_none() && self.p2p_network.is_none() {
            return Err(NodeError::NotImplemented("get_peers"));
        }

        let mut inbound = Vec::new();
        let mut outbound = Vec::new();
        for (network, network_type) in [
            (&self.ws_network, PeerNetworkType::Ws),
            (&self.p2p_network, PeerNetworkType::P2p),
        ] {
            let Some(network) = network else { continue };
            inbound.extend(
                network
                    .get_peers(&[PeerOption::PeersConnectedIn])
                    .into_iter()
                    .map(|p| PeerInfo {
                        network_address: p.get_address().to_string(),
                        network_type,
                    }),
            );
            outbound.extend(
                network
                    .get_peers(&[PeerOption::PeersConnectedOut])
                    .into_iter()
                    .map(|p| PeerInfo {
                        network_address: p.get_address().to_string(),
                        network_type,
                    }),
            );
        }
        Ok((inbound, outbound))
    }
}

impl AlgodNodeInterface {
    /// Decode a partkey-DB binary blob into a [`Participation`] by writing it
    /// to a temporary on-disk sqlite file and reading it with
    /// [`restore_participation`]. The temp file is removed before returning.
    /// Mirrors go's `createTemporaryParticipationKey` then
    /// `MakeErasableAccessor` then `RestoreParticipationWithSecrets` in
    /// `../go-algorand/node/node.go:965`.
    fn restore_from_partkey_bytes(data: &[u8]) -> Result<Participation, NodeError> {
        if data.is_empty() {
            return Err(NodeError::Internal("cannot install empty partkey".into()));
        }

        use std::io::Write as _;

        // Create the temp file securely: on unix 0600 (private-key material),
        // exclusive creation (`O_CREAT|O_EXCL` — fails rather than following a
        // pre-placed symlink or clobbering an existing file), and a unique name
        // combining the pid, a high-resolution timestamp, and a process-global
        // counter so concurrent installs never collide. Go uses a
        // random-suffixed name in the genesis dir (node.go:936); we keep the
        // bytes off any shared path and lock down the mode the same way go's
        // umask-respecting participation files are expected to be protected.
        static TEMP_PARTKEY_COUNTER: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = TEMP_PARTKEY_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut path = std::env::temp_dir();
        path.push(format!(
            "algod-rust-partkey.{}.{nonce}.{seq}.bin",
            std::process::id()
        ));

        {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            // The 0600 mode is unix-only; on other platforms exclusive creation
            // in a private temp dir is the available protection.
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                opts.mode(0o600);
            }
            let mut file = opts
                .open(&path)
                .map_err(|e| NodeError::Internal(format!("creating temp partkey: {e}")))?;
            file.write_all(data)
                .and_then(|()| file.flush())
                .map_err(|e| {
                    let _ = std::fs::remove_file(&path);
                    NodeError::Internal(format!("writing temp partkey: {e}"))
                })?;
        }

        let result = (|| {
            let db = ErasableDb::open(&path)
                .map_err(|e| NodeError::Internal(format!("opening temp partkey db: {e}")))?;
            restore_participation(&db).map_err(|e| NodeError::Internal(e.to_string()))
        })();

        // Always remove the temp file, mirroring go's `defer os.Remove`.
        let _ = std::fs::remove_file(&path);

        result
    }
}

impl AlgodNodeInterface {
    // ---- Simulation conversion helpers (TASK-78) ----
    //
    // These pure functions translate between the REST-level model types
    // (`algo_rest_api::models::Simulate*`) and the ledger's internal
    // simulation types (`algo_ledger::simulation::Simulation*`). Keeping
    // them as associated functions lets each conversion branch be
    // exercised without standing up a live simulator.
    //
    // Response-shape fidelity gaps (`eval_overrides`, `initial_states`,
    // `exec-trace` contents, unnamed-resources-accessed, etc.) are
    // tracked in PLAN-34; this task only plumbs the call.

    /// Translate the REST `SimulateTraceConfig` into the ledger's
    /// [`ExecTraceConfig`], collapsing `Option<bool>` flags to `bool`.
    fn exec_trace_config_from_model(cfg: Option<SimulateTraceConfig>) -> ExecTraceConfig {
        let cfg = cfg.unwrap_or_default();
        ExecTraceConfig {
            enable: cfg.enable.unwrap_or(false),
            stack: cfg.stack_change.unwrap_or(false),
            scratch: cfg.scratch_change.unwrap_or(false),
            state: cfg.state_change.unwrap_or(false),
        }
    }

    /// Build the ledger's [`SimulationRequest`] from the REST
    /// [`SimulateRequest`]. Uses the handler-populated
    /// `decoded_txn_groups` field — callers that bypass the handler must
    /// populate it before calling this method.
    fn build_simulation_request(request: SimulateRequest) -> SimulationRequest {
        SimulationRequest {
            round: request.round.map(Round),
            txn_groups: request.decoded_txn_groups,
            allow_empty_signatures: request.allow_empty_signatures.unwrap_or(false),
            allow_more_logging: request.allow_more_logging.unwrap_or(false),
            allow_unnamed_resources: request.allow_unnamed_resources.unwrap_or(false),
            extra_opcode_budget: request.extra_opcode_budget.unwrap_or(0),
            trace_config: Self::exec_trace_config_from_model(request.exec_trace_config),
            fix_signers: request.fix_signers.unwrap_or(false),
        }
    }

    /// Collapse a zero counter to `None` so `skip_serializing_if` keeps
    /// the wire response tidy. Mirrors go-algorand's
    /// `omitempty`-on-uint behavior.
    fn opt_nonzero_u64(value: u64) -> Option<u64> {
        if value == 0 {
            None
        } else {
            Some(value)
        }
    }

    /// One ApplyData scalar as go's `ConvertInnerTxn` reports it: `None` when
    /// there is no ApplyData or the value is zero (go omits both: a codec
    /// `RecursiveEmptyCheck` on the pointer fields, `omitEmpty` on the ids).
    /// The same `Option` is skipped by the JSON and the msgpack encoders.
    fn apply_data_nonzero(ad: Option<&ApplyData>, field: fn(&ApplyData) -> u64) -> Option<u64> {
        Self::opt_nonzero_u64(ad.map_or(0, field))
    }

    /// Build the [`PreEncodedTxInfo`] of a simulation [`TxnResult`], mirroring
    /// go's `ConvertInnerTxn` (`daemon/algod/api/server/v2/utils.go`), which
    /// `convertTxnResult` uses for the result's `txn-result`: the scalar
    /// `ApplyData` fields (`closing-amount`, `asset-closing-amount`,
    /// `sender-rewards`, `receiver-rewards`, `close-rewards`, `asset-index`,
    /// `application-index`) are reported, and go's codec JSON handle omits one
    /// whose value is zero (`RecursiveEmptyCheck`, `omitempty` on a pointer).
    /// There is no `confirmed-round` for a simulated transaction. The state
    /// deltas, logs and inner transactions come from `ApplyData.EvalDelta`.
    fn pre_encoded_txinfo_from_txn_result(result: &TxnResult) -> PreEncodedTxInfo {
        let ad = result.apply_data.as_ref();
        let mut info = PreEncodedTxInfo {
            txn: result.txn.clone().unwrap_or_default(),
            pool_error: String::new(),
            confirmed_round: None,
            closing_amount: Self::apply_data_nonzero(ad, |a| a.closing_amount),
            asset_closing_amount: Self::apply_data_nonzero(ad, |a| a.asset_closing_amount),
            sender_rewards: Self::apply_data_nonzero(ad, |a| a.sender_rewards),
            receiver_rewards: Self::apply_data_nonzero(ad, |a| a.receiver_rewards),
            close_rewards: Self::apply_data_nonzero(ad, |a| a.close_rewards),
            asset_index: Self::apply_data_nonzero(ad, |a| a.config_asset),
            application_index: Self::apply_data_nonzero(ad, |a| a.application_id),
            global_state_delta: None,
            local_state_delta: None,
            logs: None,
            inner_txns: None,
        };
        // go reports these from `ApplyData.EvalDelta` too, which for a failed
        // approval program is the partial delta the simulator saved.
        if let Some(dt) = ad.and_then(|a| a.eval_delta.as_ref()) {
            let parts = algo_rest_api::handlers::eval_delta_parts(&info.txn, dt);
            info.global_state_delta = parts.global_state_delta;
            info.local_state_delta = parts.local_state_delta;
            info.logs = parts.logs;
            info.inner_txns = parts.inner_txns;
        }
        info
    }

    /// Convert a single simulation [`TxnResult`] into the REST shape.
    fn txn_result_to_model(result: TxnResult) -> SimulateTransactionResult {
        let txn_result = Self::pre_encoded_txinfo_from_txn_result(&result);
        SimulateTransactionResult {
            app_budget_consumed: Self::opt_nonzero_u64(result.app_budget_consumed),
            // Translate the captured execution trace: top-level opcode units
            // (TASK-248), logic-sig + inner-transaction traces and
            // spawned-inners wiring (TASK-249). Per-opcode state-changes are
            // TASK-259.
            exec_trace: result.trace.as_ref().map(Self::exec_trace_to_model),
            fees_paid: Self::opt_nonzero_u64(result.fees_paid),
            fixed_signer: result.fixed_signer.map(|a| a.to_string()),
            logic_sig_budget_consumed: Self::opt_nonzero_u64(result.logicsig_budget_consumed),
            txn_result,
            unnamed_resources_accessed: None,
        }
    }

    /// Convert the group-level unnamed-resources set into the REST shape.
    /// Every collection is omitted when empty, mirroring go-algorand's
    /// `convertUnnamedResourcesAccessed` omit-empty semantics.
    fn unnamed_resources_to_model(
        unnamed: &algo_ledger::simulation::UnnamedResourcesAccessed,
    ) -> SimulateUnnamedResourcesAccessed {
        fn non_empty<T>(v: Vec<T>) -> Option<Vec<T>> {
            if v.is_empty() {
                None
            } else {
                Some(v)
            }
        }
        SimulateUnnamedResourcesAccessed {
            accounts: non_empty(unnamed.accounts.iter().map(|a| a.to_string()).collect()),
            app_locals: non_empty(
                unnamed
                    .app_locals
                    .iter()
                    .map(|(addr, app)| ApplicationLocalReference {
                        account: addr.to_string(),
                        app: *app,
                    })
                    .collect(),
            ),
            apps: non_empty(unnamed.apps.iter().copied().collect()),
            asset_holdings: non_empty(
                unnamed
                    .asset_holdings
                    .iter()
                    .map(|(addr, asset)| AssetHoldingReference {
                        account: addr.to_string(),
                        asset: *asset,
                    })
                    .collect(),
            ),
            assets: non_empty(unnamed.assets.iter().copied().collect()),
            boxes: non_empty(
                unnamed
                    .boxes
                    .iter()
                    .map(|(app, name)| BoxReference {
                        app: *app,
                        name: name.clone(),
                    })
                    .collect(),
            ),
            // Mirrors go-algorand's `ResourceTracker.NumEmptyBoxRefs`
            // (`ledger/simulation/resources.go`): the number of additional
            // box refs suggested purely for I/O-budget/anonymous-access
            // reasons, distinct from the concrete `boxes` suggestions above.
            extra_box_refs: Self::opt_nonzero_u64(unnamed.num_empty_box_refs as u64),
        }
    }

    /// Convert a simulation [`TxnGroupResult`] into the REST shape.
    fn txn_group_result_to_model(group: TxnGroupResult) -> SimulateTransactionGroupResult {
        SimulateTransactionGroupResult {
            app_budget_added: Self::opt_nonzero_u64(group.app_budget_added),
            app_budget_consumed: Self::opt_nonzero_u64(group.app_budget_consumed),
            failed_at: group
                .failed_at
                .map(|path| path.into_iter().map(|i| i as u64).collect()),
            failure_message: group.failure_message,
            group_usage: Self::opt_nonzero_u64(group.group_usage),
            group_fees_paid: Self::opt_nonzero_u64(group.group_fees_paid),
            txn_results: group
                .txn_results
                .into_iter()
                .map(Self::txn_result_to_model)
                .collect(),
            unnamed_resources_accessed: group
                .unnamed_resources_accessed
                .as_ref()
                .map(Self::unnamed_resources_to_model),
        }
    }

    /// Build the top-level [`SimulateResponse`] from the simulator's
    /// [`SimulationResult`].
    ///
    /// `version` is the simulator format version (2). `eval_overrides`,
    /// `exec_trace_config`, and `initial_states` mirror go-algorand's
    /// `convertSimulationResult` (`utils.go`): each is present only when it
    /// carries non-default information.
    fn build_simulate_response(result: SimulationResult) -> SimulateResponse {
        let initial_states = result.initial_states.map(Self::initial_states_to_model);
        let eval_overrides = Self::eval_overrides_to_model(&result.eval_overrides);
        let exec_trace_config = Self::exec_trace_config_to_response(&result.trace_config);
        SimulateResponse {
            eval_overrides,
            exec_trace_config,
            initial_states,
            last_round: result.last_round.0,
            txn_groups: result
                .txn_groups
                .into_iter()
                .map(Self::txn_group_result_to_model)
                .collect(),
            version: result.version,
        }
    }

    /// Convert the simulator's applied [`ResultEvalOverrides`] into the REST
    /// [`SimulationEvalOverrides`]. Returns `None` when no overrides were
    /// applied, and omits individual fields at their zero value — matching
    /// go-algorand's `convertSimulationResult` / `omitEmpty` semantics.
    fn eval_overrides_to_model(ov: &ResultEvalOverrides) -> Option<SimulationEvalOverrides> {
        let is_default = !ov.allow_empty_signatures
            && !ov.allow_unnamed_resources
            && ov.extra_opcode_budget == 0
            && !ov.fix_signers
            && ov.max_log_calls.is_none()
            && ov.max_log_size.is_none();
        if is_default {
            return None;
        }
        Some(SimulationEvalOverrides {
            allow_empty_signatures: ov.allow_empty_signatures.then_some(true),
            allow_unnamed_resources: ov.allow_unnamed_resources.then_some(true),
            extra_opcode_budget: (ov.extra_opcode_budget != 0).then_some(ov.extra_opcode_budget),
            fix_signers: ov.fix_signers.then_some(true),
            max_log_calls: ov.max_log_calls,
            max_log_size: ov.max_log_size,
        })
    }

    /// Convert the simulator's [`ExecTraceConfig`] into the REST
    /// [`SimulateTraceConfig`] for the response. Returns `None` when no trace
    /// features were enabled (zero value), and omits individual `false` flags —
    /// matching go-algorand's `omitempty` codec tags on `ExecTraceConfig`.
    fn exec_trace_config_to_response(cfg: &ExecTraceConfig) -> Option<SimulateTraceConfig> {
        if !cfg.enable && !cfg.stack && !cfg.scratch && !cfg.state {
            return None;
        }
        Some(SimulateTraceConfig {
            enable: cfg.enable.then_some(true),
            scratch_change: cfg.scratch.then_some(true),
            stack_change: cfg.stack.then_some(true),
            state_change: cfg.state.then_some(true),
        })
    }

    /// Convert a captured [`AvmValueTrace`] into the REST [`AvmValue`].
    ///
    /// Uses go-algorand's TEAL value type tags: `1` = bytes, `2` = uint.
    fn avm_value_trace_to_model(value: &AvmValueTrace) -> AvmValue {
        match value {
            AvmValueTrace::Uint64(n) => AvmValue {
                bytes: None,
                value_type: 2,
                uint: Some(*n),
            },
            AvmValueTrace::Bytes(b) => AvmValue {
                bytes: Some(b.clone()),
                value_type: 1,
                uint: None,
            },
        }
    }

    /// Convert the captured top-level [`TransactionTrace`] into the REST
    /// [`SimulationTransactionExecTrace`]: approval/clear-state/logic-sig opcode
    /// units + program hashes (TASK-248), recursive inner-transaction traces
    /// with spawned-inners wiring and clear-state-rollback fields (TASK-249).
    /// Per-opcode state-changes are TASK-259. Field omission follows
    /// go-algorand's `convertTxnTrace` (`utils.go:455`): empty slices and
    /// zero/false scalars are omitted.
    fn exec_trace_to_model(trace: &TransactionTrace) -> SimulationTransactionExecTrace {
        let inner_trace = if trace.inner_traces.is_empty() {
            None
        } else {
            Some(
                trace
                    .inner_traces
                    .iter()
                    .map(Self::exec_trace_to_model)
                    .collect(),
            )
        };
        SimulationTransactionExecTrace {
            approval_program_hash: trace.approval_program_hash.map(|h| h.to_vec()),
            approval_program_trace: trace
                .approval_program_trace
                .as_ref()
                .map(Self::program_trace_to_units),
            clear_state_program_hash: trace.clear_state_program_hash.map(|h| h.to_vec()),
            clear_state_program_trace: trace
                .clear_state_program_trace
                .as_ref()
                .map(Self::program_trace_to_units),
            // omitEmpty: false → None, true → Some(true).
            clear_state_rollback: trace.clear_state_rollback.then_some(true),
            clear_state_rollback_error: trace.clear_state_rollback_error.clone(),
            inner_trace,
            logic_sig_hash: trace.logicsig_hash.map(|h| h.to_vec()),
            logic_sig_trace: trace
                .logicsig_trace
                .as_ref()
                .map(Self::program_trace_to_units),
        }
    }

    /// Convert a [`ProgramTrace`] into a list of REST opcode trace units.
    fn program_trace_to_units(trace: &ProgramTrace) -> Vec<SimulationOpcodeTraceUnit> {
        trace
            .opcodes
            .iter()
            .map(Self::opcode_unit_to_model)
            .collect()
    }

    /// Convert one captured [`OpcodeTraceUnit`] into the REST shape, omitting
    /// empty/zero fields to match go-algorand's `omitempty` codec tags.
    fn opcode_unit_to_model(unit: &OpcodeTraceUnit) -> SimulationOpcodeTraceUnit {
        let stack_additions = if unit.stack_additions.is_empty() {
            None
        } else {
            Some(
                unit.stack_additions
                    .iter()
                    .map(Self::avm_value_trace_to_model)
                    .collect(),
            )
        };
        let stack_pop_count = (unit.stack_pop_count != 0).then_some(unit.stack_pop_count as u64);
        let scratch_changes = if unit.scratch_changes.is_empty() {
            None
        } else {
            Some(
                unit.scratch_changes
                    .iter()
                    .map(|(slot, value)| ScratchChange {
                        slot: *slot as u64,
                        new_value: Self::avm_value_trace_to_model(value),
                    })
                    .collect(),
            )
        };
        let state_changes = if unit.state_changes.is_empty() {
            None
        } else {
            Some(
                unit.state_changes
                    .iter()
                    .map(Self::state_change_to_model)
                    .collect(),
            )
        };
        let spawned_inners = if unit.spawned_inners.is_empty() {
            None
        } else {
            Some(unit.spawned_inners.iter().map(|i| *i as u64).collect())
        };
        SimulationOpcodeTraceUnit {
            pc: unit.pc as u64,
            scratch_changes,
            spawned_inners,
            stack_additions,
            stack_pop_count,
            state_changes,
        }
    }

    /// Convert a captured [`StateChange`] (global/local/box write or delete)
    /// into the REST [`ApplicationStateOperation`]. Operation is `w` for a write
    /// and `d` for a delete (taken from the recorded op, not inferred from the
    /// new value — a box write whose opcode errored is still a `w` with no
    /// value), matching go-algorand's AppStateOpEnum encoding.
    fn state_change_to_model(change: &StateChange) -> ApplicationStateOperation {
        let app_state_type = match change.kind {
            StateChangeKind::GlobalState => "g",
            StateChangeKind::LocalState => "l",
            StateChangeKind::BoxState => "b",
        }
        .to_string();
        let operation = match change.op {
            StateChangeOp::Write => "w",
            StateChangeOp::Delete => "d",
        }
        .to_string();
        ApplicationStateOperation {
            account: change.account.map(|a| a.to_string()),
            app_state_type,
            key: change.key.clone(),
            new_value: change
                .new_value
                .as_ref()
                .map(Self::avm_value_trace_to_model),
            operation,
        }
    }

    /// Convert the ledger's [`ResourcesInitialStates`] into the REST
    /// [`SimulateInitialStates`]. Returns a present-but-possibly-empty value
    /// (the caller only calls this when state-change tracing was requested,
    /// mirroring go-algorand's non-nil `InitialStates`).
    fn initial_states_to_model(states: ResourcesInitialStates) -> SimulateInitialStates {
        let app_states: Vec<ApplicationInitialStates> = states
            .app_initial_states
            .into_iter()
            .map(|(id, app)| Self::app_initial_states_to_model(id, app))
            .collect();

        SimulateInitialStates {
            app_initial_states: if app_states.is_empty() {
                None
            } else {
                Some(app_states)
            },
        }
    }

    /// Convert a single app's captured [`AppInitialState`] into the REST
    /// [`ApplicationInitialStates`]. Empty state categories are omitted.
    fn app_initial_states_to_model(id: u64, app: AppInitialState) -> ApplicationInitialStates {
        let app_globals = (!app.global_state.is_empty()).then(|| ApplicationKVStorage {
            account: None,
            kvs: app
                .global_state
                .into_iter()
                .map(|(key, value)| AvmKeyValue {
                    key,
                    value: Self::avm_value_trace_to_model(&value),
                })
                .collect(),
        });

        let app_locals = (!app.local_states.is_empty()).then(|| {
            app.local_states
                .into_iter()
                .map(|(addr, kvs)| ApplicationKVStorage {
                    account: Some(addr.to_string()),
                    kvs: kvs
                        .into_iter()
                        .map(|(key, value)| AvmKeyValue {
                            key,
                            value: Self::avm_value_trace_to_model(&value),
                        })
                        .collect(),
                })
                .collect()
        });

        let app_boxes = (!app.boxes.is_empty()).then(|| ApplicationKVStorage {
            account: None,
            kvs: app
                .boxes
                .into_iter()
                .map(|(key, bytes)| AvmKeyValue {
                    key,
                    value: AvmValue {
                        bytes: Some(bytes),
                        value_type: 1,
                        uint: None,
                    },
                })
                .collect(),
        });

        ApplicationInitialStates {
            app_boxes,
            app_globals,
            app_locals,
            id,
        }
    }

    /// Map a [`SimulatorError`] to the trait-level [`NodeError`].
    ///
    /// - `InvalidRequest` → [`NodeError::BadRequest`] so REST clients
    ///   get 400s for bad input (conflicting `fix-signers` /
    ///   `allow-empty-signatures` flags, multi-group requests, empty
    ///   groups, etc.) instead of a collapsed 500.
    /// - `EvalFailure` → [`NodeError::Internal`]. In practice
    ///   `simulate()` carries eval failures inside the result
    ///   (`TxnGroupResult::failure_message` + `failed_at`) rather than
    ///   raising this variant, so this branch only fires for
    ///   pre-execution signature / well-formedness checks.
    /// - `Internal` → [`NodeError::Internal`].
    ///
    /// `InvalidRequest` is go's bare text; the other variants keep a
    /// `simulate: <category>: …` prefix so logs remain traceable to the
    /// underlying cause.
    fn map_simulator_error(err: SimulatorError) -> NodeError {
        match err {
            // go answers an `InvalidRequestError` with its own text and nothing
            // else (`badRequest(ctx, invalidTxErr, invalidTxErr.Error(), ..)`,
            // daemon/algod/api/server/v2/handlers.go `SimulateTransaction`):
            // the batch verifier's failure (issue #1969), a group-wide verify
            // error, a malformed request (issue #2451).
            SimulatorError::InvalidRequest(e) => NodeError::BadRequest(e.message),
            SimulatorError::EvalFailure(e) => {
                NodeError::Internal(format!("simulate: eval failure: {e}"))
            }
            SimulatorError::Internal(e) => NodeError::Internal(format!("simulate: internal: {e}")),
        }
    }

    /// Translate a raw `(txn, pool_error, found)` tuple from
    /// [`TransactionPool::lookup`] into the trait-level response.
    ///
    /// The pool's `lookup` distinguishes these states:
    ///
    /// | pool state                | tuple shape            | API response                          |
    /// |---------------------------|------------------------|---------------------------------------|
    /// | pending (live in pool)    | `(txn, "",  true)`     | `Some(TxnWithStatus { txn, ... })`    |
    /// | recently evicted          | `(txn, err, true)`     | `Some(TxnWithStatus { pool_error })`  |
    /// | recently committed        | `(txn, "",  true)`     | resolved by `get_pending_transaction` |
    /// | never seen / miss         | `(default, "", false)` | `None`                                |
    ///
    /// Since go v5.1.1 the status cache keeps the transaction, so a found
    /// record always carries it; whether an empty-error record is still pending
    /// or already committed is decided by the caller (`TransactionPool::is_pending`
    /// and the confirmed-block lookup), as go's `GetPendingTransaction` does.
    ///
    /// Extracted as an associated function so the branch logic can be
    /// unit-tested without staging real block commits through a live pool.
    fn map_pool_lookup(
        txn: SignedTransaction,
        pool_error: String,
        found: bool,
    ) -> Option<TxnWithStatus> {
        if !found {
            return None;
        }
        // a round of 0: only the block lookup confirms
        Some(TxnWithStatus::new(txn, 0, pool_error))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use algo_ledger::SqliteLedger;
    use algo_types::consensus::CONSENSUS_V41;

    fn build_version_fixture() -> BuildVersion {
        BuildVersion {
            major: 0,
            minor: 1,
            build_number: 0,
            commit_hash: "test".into(),
            branch: "main".into(),
            channel: "dev".into(),
        }
    }

    // ---- TimeSinceLastRound (issue #958 theme 6; go's
    // TestStatusReport_TimeSinceLastRound, node/node_test.go) ----

    #[test]
    fn time_since_last_round_reports_zero_for_unset_timestamp() {
        // go test1: a zero-valued `LastRoundTimestamp` reports `Duration(0)`.
        assert_eq!(time_since_last_round(None), Duration::ZERO);
    }

    #[test]
    fn time_since_last_round_reports_elapsed_for_set_timestamp() {
        // go test2: a `LastRoundTimestamp` set to "now" reports a nonzero
        // (however small) elapsed duration via `time.Since`.
        let ts = std::time::Instant::now();
        std::thread::sleep(Duration::from_millis(5));
        let elapsed = time_since_last_round(Some(ts));
        assert!(elapsed >= Duration::from_millis(5));
    }

    /// Issue #1592: `status()` must report elapsed time since the block's
    /// *actual commit*, not since some later poll noticed it. Two polls
    /// straddle a real commit here: the first (pre-commit) is zero, the
    /// second (post-commit, after a real sleep) must already reflect that
    /// sleep on its very first call -- the pre-#1592 poll-based tracker
    /// would instead report ~0 on this exact call, since it stamped
    /// `Instant::now()` at the moment *this* poll first noticed the round
    /// had advanced.
    #[tokio::test]
    async fn status_time_since_last_round_reflects_commit_time_not_poll_time() {
        let ledger = Arc::new(Mutex::new(
            crate::commands::test_support::funded_sqlite_ledger(),
        ));
        let adapter = make_adapter_with_ledger(ledger.clone());

        let before = adapter.status().await.unwrap();
        assert_eq!(
            before.time_since_last_round, 0,
            "no committed blocks yet -- matches go's zero-valued LastRoundTimestamp"
        );

        apply_one_trivial_block(&ledger, 1);
        std::thread::sleep(Duration::from_millis(50));

        let after = adapter.status().await.unwrap();
        assert_eq!(after.last_round, 1);
        assert!(
            after.time_since_last_round >= Duration::from_millis(50).as_nanos() as i64,
            "expected >= 50ms since the real commit, got {}ns (a poll-based tracker would report ~0 here)",
            after.time_since_last_round
        );
    }

    #[test]
    fn initial_states_to_model_maps_globals_locals_boxes() {
        let addr = Address([0xAB; 32]);
        let states = ResourcesInitialStates {
            app_initial_states: vec![(
                42,
                AppInitialState {
                    global_state: vec![(b"g".to_vec(), AvmValueTrace::Uint64(7))],
                    local_states: vec![(
                        addr,
                        vec![(b"l".to_vec(), AvmValueTrace::Bytes(b"v".to_vec()))],
                    )],
                    boxes: vec![(b"b".to_vec(), b"boxdata".to_vec())],
                },
            )],
        };

        let model = AlgodNodeInterface::initial_states_to_model(states);
        let apps = model
            .app_initial_states
            .expect("app-initial-states populated");
        assert_eq!(apps.len(), 1);
        let app = &apps[0];
        assert_eq!(app.id, 42);

        // Global: uint type tag (2), value 7.
        let globals = app.app_globals.as_ref().expect("globals present");
        assert_eq!(globals.kvs.len(), 1);
        assert_eq!(globals.kvs[0].key, b"g");
        assert_eq!(globals.kvs[0].value.value_type, 2);
        assert_eq!(globals.kvs[0].value.uint, Some(7));

        // Local: keyed by account address string, bytes type tag (1).
        let locals = app.app_locals.as_ref().expect("locals present");
        assert_eq!(locals.len(), 1);
        assert_eq!(locals[0].account, Some(addr.to_string()));
        assert_eq!(locals[0].kvs[0].value.value_type, 1);
        assert_eq!(locals[0].kvs[0].value.bytes, Some(b"v".to_vec()));

        // Box: bytes type tag (1), raw contents.
        let boxes = app.app_boxes.as_ref().expect("boxes present");
        assert_eq!(boxes.kvs[0].key, b"b");
        assert_eq!(boxes.kvs[0].value.value_type, 1);
        assert_eq!(boxes.kvs[0].value.bytes, Some(b"boxdata".to_vec()));
    }

    #[test]
    fn initial_states_to_model_empty_app_states_omitted() {
        let states = ResourcesInitialStates {
            app_initial_states: vec![],
        };
        let model = AlgodNodeInterface::initial_states_to_model(states);
        assert!(model.app_initial_states.is_none());
    }

    #[test]
    fn eval_overrides_default_is_none() {
        let ov = ResultEvalOverrides::default();
        assert!(AlgodNodeInterface::eval_overrides_to_model(&ov).is_none());
    }

    #[test]
    fn eval_overrides_populates_set_fields_and_omits_zero() {
        let ov = ResultEvalOverrides {
            allow_empty_signatures: true,
            allow_unnamed_resources: false,
            extra_opcode_budget: 200,
            fix_signers: false,
            max_log_calls: Some(40),
            max_log_size: None,
        };
        let model = AlgodNodeInterface::eval_overrides_to_model(&ov).expect("overrides present");
        assert_eq!(model.allow_empty_signatures, Some(true));
        // false flags are omitted, not Some(false).
        assert_eq!(model.allow_unnamed_resources, None);
        assert_eq!(model.fix_signers, None);
        assert_eq!(model.extra_opcode_budget, Some(200));
        assert_eq!(model.max_log_calls, Some(40));
        assert_eq!(model.max_log_size, None);
    }

    #[test]
    fn unnamed_resources_to_model_maps_and_omits_empty_collections() {
        use algo_ledger::simulation::UnnamedResourcesAccessed;

        let mut unnamed = UnnamedResourcesAccessed::default();
        let addr = algo_types::Address([0x11; 32]);
        unnamed.accounts.insert(addr);
        unnamed.assets.insert(77);
        unnamed.boxes.insert((5, b"bx".to_vec()));
        unnamed.app_locals.insert((addr, 9));

        let model = AlgodNodeInterface::unnamed_resources_to_model(&unnamed);
        assert_eq!(model.accounts, Some(vec![addr.to_string()]));
        assert_eq!(model.assets, Some(vec![77]));
        // Empty collections are omitted entirely.
        assert!(model.apps.is_none());
        assert!(model.asset_holdings.is_none());
        assert!(model.extra_box_refs.is_none());
        let boxes = model.boxes.expect("boxes present");
        assert_eq!(boxes.len(), 1);
        assert_eq!(boxes[0].app, 5);
        assert_eq!(boxes[0].name, b"bx".to_vec());
        let locals = model.app_locals.expect("app locals present");
        assert_eq!(locals[0].account, addr.to_string());
        assert_eq!(locals[0].app, 9);
    }

    /// Issue #970: `num_empty_box_refs` (go-algorand's
    /// `ResourceTracker.NumEmptyBoxRefs`) must surface as the REST model's
    /// `extra-box-refs` field, previously hardcoded to `None` regardless of
    /// the underlying simulation engine's tracked count.
    #[test]
    fn unnamed_resources_to_model_surfaces_extra_box_refs() {
        use algo_ledger::simulation::UnnamedResourcesAccessed;

        let unnamed = UnnamedResourcesAccessed {
            num_empty_box_refs: 3,
            ..Default::default()
        };
        let model = AlgodNodeInterface::unnamed_resources_to_model(&unnamed);
        assert_eq!(model.extra_box_refs, Some(3));
    }

    #[test]
    fn txn_group_result_to_model_carries_unnamed_resources() {
        use algo_ledger::simulation::UnnamedResourcesAccessed;

        let mut unnamed = UnnamedResourcesAccessed::default();
        unnamed.assets.insert(300);
        let group = TxnGroupResult {
            unnamed_resources_accessed: Some(unnamed),
            ..Default::default()
        };
        let model = AlgodNodeInterface::txn_group_result_to_model(group);
        let ur = model
            .unnamed_resources_accessed
            .expect("unnamed resources surfaced on the group");
        assert_eq!(ur.assets, Some(vec![300]));
    }

    #[test]
    fn exec_trace_to_model_maps_top_level_opcode_units() {
        use algo_ledger::simulation::{OpcodeTraceUnit, ProgramTrace, TransactionTrace};

        let trace = TransactionTrace {
            approval_program_trace: Some(ProgramTrace {
                opcodes: vec![
                    OpcodeTraceUnit {
                        pc: 0,
                        stack_additions: vec![AvmValueTrace::Uint64(1)],
                        ..Default::default()
                    },
                    OpcodeTraceUnit {
                        pc: 1,
                        stack_pop_count: 1,
                        scratch_changes: vec![(3, AvmValueTrace::Bytes(b"x".to_vec()))],
                        ..Default::default()
                    },
                ],
            }),
            approval_program_hash: Some([7u8; 32]),
            logicsig_trace: Some(ProgramTrace {
                opcodes: vec![OpcodeTraceUnit {
                    pc: 0,
                    ..Default::default()
                }],
            }),
            logicsig_hash: Some([9u8; 32]),
            ..Default::default()
        };

        let model = AlgodNodeInterface::exec_trace_to_model(&trace);
        assert_eq!(model.approval_program_hash, Some(vec![7u8; 32]));
        let units = model
            .approval_program_trace
            .expect("approval trace present");
        assert_eq!(units.len(), 2);

        // unit 0: one stack addition, pop count 0 omitted.
        assert_eq!(units[0].pc, 0);
        assert_eq!(units[0].stack_additions.as_ref().unwrap().len(), 1);
        assert_eq!(units[0].stack_pop_count, None);
        assert!(units[0].scratch_changes.is_none());

        // unit 1: pop count 1, empty stack additions omitted, one scratch change.
        assert_eq!(units[1].stack_pop_count, Some(1));
        assert!(units[1].stack_additions.is_none());
        let sc = units[1].scratch_changes.as_ref().unwrap();
        assert_eq!(sc[0].slot, 3);

        // Logic-sig trace + hash are translated (top-level).
        assert_eq!(model.logic_sig_hash, Some(vec![9u8; 32]));
        assert_eq!(model.logic_sig_trace.as_ref().unwrap().len(), 1);

        // No clear-state, no inners here.
        assert!(model.clear_state_program_trace.is_none());
        assert!(model.inner_trace.is_none());
        assert!(model.clear_state_rollback.is_none());
        assert!(model.clear_state_rollback_error.is_none());
    }

    #[test]
    fn exec_trace_to_model_recurses_inner_traces_and_spawned_inners() {
        use algo_ledger::simulation::{OpcodeTraceUnit, ProgramTrace, TransactionTrace};

        // Outer approval program with one opcode (itxn_submit) spawning inner 0.
        let trace = TransactionTrace {
            approval_program_trace: Some(ProgramTrace {
                opcodes: vec![
                    OpcodeTraceUnit {
                        pc: 0,
                        ..Default::default()
                    },
                    OpcodeTraceUnit {
                        pc: 1,
                        spawned_inners: vec![0],
                        ..Default::default()
                    },
                ],
            }),
            inner_traces: vec![TransactionTrace {
                approval_program_trace: Some(ProgramTrace {
                    opcodes: vec![OpcodeTraceUnit {
                        pc: 0,
                        ..Default::default()
                    }],
                }),
                approval_program_hash: Some([3u8; 32]),
                ..Default::default()
            }],
            ..Default::default()
        };

        let model = AlgodNodeInterface::exec_trace_to_model(&trace);

        // spawned-inners: empty omitted, populated carried through.
        let units = model.approval_program_trace.unwrap();
        assert!(units[0].spawned_inners.is_none());
        assert_eq!(units[1].spawned_inners, Some(vec![0]));

        // inner-trace recurses one level.
        let inner = model.inner_trace.expect("inner trace present");
        assert_eq!(inner.len(), 1);
        assert_eq!(inner[0].approval_program_hash, Some(vec![3u8; 32]));
        assert!(inner[0].inner_trace.is_none());
    }

    #[test]
    fn exec_trace_to_model_maps_clear_state_rollback() {
        use algo_ledger::simulation::TransactionTrace;

        // Errored clear-state: rollback true + error message.
        let errored = TransactionTrace {
            clear_state_rollback: true,
            clear_state_rollback_error: Some("assert failed".to_string()),
            ..Default::default()
        };
        let model = AlgodNodeInterface::exec_trace_to_model(&errored);
        assert_eq!(model.clear_state_rollback, Some(true));
        assert_eq!(
            model.clear_state_rollback_error.as_deref(),
            Some("assert failed")
        );

        // No rollback: false is omitted (not Some(false)).
        let ok = TransactionTrace::default();
        let model = AlgodNodeInterface::exec_trace_to_model(&ok);
        assert_eq!(model.clear_state_rollback, None);
        assert_eq!(model.clear_state_rollback_error, None);
    }

    #[test]
    fn state_change_to_model_write_and_delete() {
        let addr = Address([0xCD; 32]);

        let write = StateChange {
            kind: StateChangeKind::LocalState,
            op: StateChangeOp::Write,
            app_id: 5,
            key: b"k".to_vec(),
            new_value: Some(AvmValueTrace::Uint64(9)),
            account: Some(addr),
        };
        let m = AlgodNodeInterface::state_change_to_model(&write);
        assert_eq!(m.operation, "w");
        assert_eq!(m.app_state_type, "l");
        assert_eq!(m.key, b"k");
        assert_eq!(m.account, Some(addr.to_string()));
        assert_eq!(m.new_value.unwrap().uint, Some(9));

        let del = StateChange {
            kind: StateChangeKind::GlobalState,
            op: StateChangeOp::Delete,
            app_id: 5,
            key: b"k".to_vec(),
            new_value: None,
            account: None,
        };
        let m = AlgodNodeInterface::state_change_to_model(&del);
        assert_eq!(m.operation, "d");
        assert_eq!(m.app_state_type, "g");
        assert!(m.new_value.is_none());
        assert!(m.account.is_none());
    }

    #[test]
    fn exec_trace_config_disabled_is_none() {
        let cfg = ExecTraceConfig::default();
        assert!(AlgodNodeInterface::exec_trace_config_to_response(&cfg).is_none());
    }

    #[test]
    fn exec_trace_config_populates_enabled_flags() {
        let cfg = ExecTraceConfig {
            enable: true,
            stack: false,
            scratch: false,
            state: true,
        };
        let model =
            AlgodNodeInterface::exec_trace_config_to_response(&cfg).expect("config present");
        assert_eq!(model.enable, Some(true));
        assert_eq!(model.state_change, Some(true));
        assert_eq!(model.stack_change, None);
        assert_eq!(model.scratch_change, None);
    }

    fn make_adapter() -> AlgodNodeInterface {
        let ledger = Arc::new(Mutex::new(
            crate::commands::test_support::funded_sqlite_ledger(),
        ));
        make_adapter_with_ledger(ledger)
    }

    /// Same as [`make_adapter`], but against a caller-supplied ledger — used
    /// by tests that need to inspect/advance the ledger independently of
    /// the adapter (e.g. [`FollowerSyncRoundState`] tests).
    fn make_adapter_with_ledger(ledger: Arc<Mutex<SqliteLedger>>) -> AlgodNodeInterface {
        AlgodNodeInterface::new(
            ledger,
            NodeInterfaceConfig {
                genesis_id: "testnet-v1.0".into(),
                genesis_hash: Digest([0xAB; 32]),
                genesis_json: r#"{"network":"testnet"}"#.into(),
                build_version: build_version_fixture(),
                default_protocol: CONSENSUS_V41.into(),
            },
        )
    }

    // ── Participation metrics (issue #473) ──────────────────────────

    /// Without an attached collector both #473 endpoints must report
    /// "unavailable", which is what makes them 404 on a non-participating
    /// node (`serve`, dev mode, read-only inspection).
    #[test]
    fn participation_metrics_absent_reports_nothing() {
        let adapter = make_adapter();
        assert!(adapter.participation_status().is_none());
        // Nothing but the always-on follow-path timing series (issue #1678).
        let text = adapter.metrics_exposition().expect("follow timing series");
        assert!(text.contains("algod_rust_follow_block_apply_seconds_count "));
        assert!(!text.contains("algod_rust_agreement_votes_total"));
    }

    /// Issue #1678: the per-block follow-path timing histograms are part of
    /// the same `/metrics` exposition, in strictly valid text format.
    #[test]
    fn follow_block_timing_histograms_are_exposed() {
        let adapter = make_adapter();
        let text = adapter.metrics_exposition().expect("exposition");
        for name in [
            "apply",
            "apply_failed",
            "avm",
            "commit",
            "commit_failed",
            "wal_checkpoint",
            "ensure_block",
            "ensure_block_failed",
        ] {
            let family = format!("algod_rust_follow_block_{name}_seconds");
            assert!(
                text.contains(&format!("# TYPE {family} histogram\n")),
                "{family} missing"
            );
            assert!(text.contains(&format!("{family}_bucket{{le=\"+Inf\"}} ")));
            assert!(text.contains(&format!("{family}_sum ")));
            assert!(text.contains(&format!("{family}_count ")));
        }
        assert!(text.contains("# TYPE algod_rust_process_start_time_seconds gauge\n"));
        assert!(
            text.lines().all(|l| !l.starts_with(char::is_whitespace)),
            "no leading whitespace in the exposition"
        );
    }

    /// Issue #1677: a stall recorded on the shared tracker reaches both
    /// `apply_stall()` (status) and the Prometheus exposition.
    #[test]
    fn apply_stall_tracker_surfaces_in_status_and_metrics() {
        let tracker = Arc::new(algo_ledger::ApplyStallTracker::new());
        let adapter = make_adapter().with_apply_stall_tracker(tracker.clone());
        assert!(adapter.apply_stall().is_none());
        let idle = adapter.metrics_exposition().expect("exposition");
        assert!(idle.contains("algod_rust_sync_stalled_on_invalid_block 0"));

        tracker.record_failure(42, "bad block");
        tracker.record_failure(42, "bad block");
        let stall = adapter.apply_stall().expect("stalled");
        assert_eq!(stall.round, 42);
        let text = adapter.metrics_exposition().expect("exposition");
        assert!(text.contains("algod_rust_sync_stalled_on_invalid_block 1"));
        assert!(text.contains("algod_rust_sync_stalled_block_round 42"));
        assert!(text.contains("algod_rust_ledger_apply_failures_total 2"));
    }

    /// An attached but never-updated collector must still answer — with
    /// zeroed counters — so a scraper can tell "participating, no votes yet"
    /// apart from "not participating".
    #[test]
    fn participation_metrics_attached_but_idle_reports_zeroes() {
        let metrics = Arc::new(algo_agreement::ParticipationMetrics::new());
        let adapter = make_adapter().with_participation_metrics(metrics);

        let status = adapter.participation_status().expect("status available");
        assert_eq!(status["votes_cast_total"], 0);
        assert_eq!(status["blocks_committed"], 0);

        let text = adapter.metrics_exposition().expect("exposition available");
        assert!(text.contains("algod_rust_agreement_votes_total 0"));
    }

    /// The adapter must surface live counts from the *same* collector the
    /// agreement service writes to — this is the shared-handle contract that
    /// `participate` relies on.
    #[test]
    fn participation_metrics_reflect_live_agreement_events() {
        use algo_agreement::{Period, SOFT};

        let metrics = Arc::new(algo_agreement::ParticipationMetrics::new());
        let adapter = make_adapter().with_participation_metrics(metrics.clone());

        metrics.record_round_started(Round(11));
        metrics.record_votes_cast(Round(11), Period(0), SOFT, 2);
        metrics.record_round_committed(Round(11), Digest([0x7; 32]));

        let status = adapter.participation_status().expect("status available");
        assert_eq!(status["votes_cast_total"], 2);
        assert_eq!(status["votes_cast_by_step"]["soft"], 2);
        assert_eq!(status["last_committed_round"], 11);

        let text = adapter.metrics_exposition().expect("exposition available");
        assert!(text.contains("algod_rust_agreement_votes_cast_total{step=\"soft\"} 2"));
        assert!(text.contains("algod_rust_agreement_last_committed_round 11"));
    }

    // ── Runtime/netdev metrics config-gating (issue #776) ───────────────

    /// Neither flag set and no participation metrics attached: `/metrics`
    /// must still 404, matching the pre-#776 behavior exactly (a node with
    /// nothing enabled has nothing to report).
    #[test]
    fn runtime_and_netdev_metrics_absent_by_default() {
        let adapter = make_adapter();
        // Only the always-on follow-path timing series (issue #1678).
        let text = adapter.metrics_exposition().expect("follow timing series");
        assert!(!text.contains("algod_rust_runtime_"));
        assert!(!text.contains("algod_rust_netdev_"));
    }

    /// `EnableRuntimeMetrics` alone (no participation metrics attached) must
    /// still return `Some` — these are process-wide counters, not gated on
    /// consensus participation, matching go-algorand's own `/metrics`.
    #[test]
    fn enable_runtime_metrics_gate_adds_runtime_series_without_participation() {
        let adapter = make_adapter().with_enable_runtime_metrics(true);
        let text = adapter
            .metrics_exposition()
            .expect("runtime metrics alone must make /metrics available");
        assert!(text.contains("algod_rust_runtime_resident_memory_bytes"));
        assert!(!text.contains("algod_rust_netdev_"));
        assert!(!text.contains("algod_rust_agreement_"));
    }

    /// `EnableNetDevMetrics` alone (no participation metrics attached) must
    /// still return `Some`.
    #[test]
    fn enable_netdev_metrics_gate_adds_netdev_series_without_participation() {
        let adapter = make_adapter().with_enable_netdev_metrics(true);
        let text = adapter
            .metrics_exposition()
            .expect("netdev metrics alone must make /metrics available");
        assert!(text.contains("algod_rust_netdev_received_bytes"));
        assert!(text.contains("algod_rust_netdev_sent_bytes"));
        assert!(!text.contains("algod_rust_runtime_"));
    }

    /// With both gates off, attaching participation metrics keeps the
    /// pre-#776 shape: only the agreement series are present.
    #[test]
    fn both_metrics_gates_off_reports_only_participation_series() {
        let metrics = Arc::new(algo_agreement::ParticipationMetrics::new());
        let adapter = make_adapter().with_participation_metrics(metrics);
        let text = adapter.metrics_exposition().expect("exposition available");
        assert!(text.contains("algod_rust_agreement_"));
        assert!(!text.contains("algod_rust_runtime_"));
        assert!(!text.contains("algod_rust_netdev_"));
    }

    /// With both gates on and participation metrics attached, all three
    /// series families are present in one exposition.
    #[test]
    fn both_metrics_gates_on_combine_with_participation_series() {
        let metrics = Arc::new(algo_agreement::ParticipationMetrics::new());
        let adapter = make_adapter()
            .with_participation_metrics(metrics)
            .with_enable_runtime_metrics(true)
            .with_enable_netdev_metrics(true);
        let text = adapter.metrics_exposition().expect("exposition available");
        assert!(text.contains("algod_rust_agreement_"));
        assert!(text.contains("algod_rust_runtime_"));
        assert!(text.contains("algod_rust_netdev_"));
    }

    // ── Agreement/txpool per-tag operational metrics (issue #1134) ──────

    /// Attaching `AgreementMessageCounters` alone (no participation metrics,
    /// no pool) must add its series to `/metrics` and make it available.
    #[test]
    fn agreement_message_counters_alone_adds_series() {
        let counters = Arc::new(algo_network::AgreementMessageCounters::new());
        counters.record_handled("vote");
        counters.record_dropped("bundle");
        let adapter = make_adapter().with_agreement_message_counters(counters);
        let text = adapter
            .metrics_exposition()
            .expect("agreement message counters alone must make /metrics available");
        assert!(text.contains("algod_agreement_handled_vote 1"));
        assert!(text.contains("algod_agreement_dropped_bundle 1"));
    }

    /// A pool attached via `with_pool` (issue #1134) makes its re-evaluation
    /// counter series available on `/metrics`, even with every value at
    /// zero (matching go's `NewTagCounter` pre-registering every tag).
    #[test]
    fn pool_reeval_counter_series_present_when_pool_attached() {
        let adapter = adapter_with_pool();
        let text = adapter
            .metrics_exposition()
            .expect("pool reeval counter alone must make /metrics available");
        assert!(text.contains("algod_tx_pool_reeval_cap 0"));
        assert!(text.contains("algod_tx_pool_reeval_overspend 0"));
    }

    /// Attaching `TxPoolRememberCounter` alone adds its series to
    /// `/metrics`.
    #[test]
    fn tx_pool_remember_counter_alone_adds_series() {
        let counter = Arc::new(algo_network::TxPoolRememberCounter::new());
        counter.record(algo_pool::PoolErrorTag::TealReject);
        let adapter = make_adapter().with_tx_pool_remember_counter(counter);
        let text = adapter
            .metrics_exposition()
            .expect("remember counter alone must make /metrics available");
        assert!(text.contains("algod_transaction_messages_txpool_remember_err_teal_reject 1"));
    }

    /// Attaching `TxPoolCheckCounter` alone adds its series to `/metrics`
    /// (issue #1251).
    #[test]
    fn tx_pool_check_counter_alone_adds_series() {
        let counter = Arc::new(algo_network::TxPoolCheckCounter::new());
        counter.record(algo_pool::PoolErrorTag::TealReject);
        let adapter = make_adapter().with_tx_pool_check_counter(counter);
        let text = adapter
            .metrics_exposition()
            .expect("check counter alone must make /metrics available");
        assert!(text.contains("algod_transaction_messages_txpool_check_err_teal_reject 1"));
    }

    /// All families combine with the existing participation/runtime/netdev
    /// sections in one exposition.
    #[test]
    fn all_1134_metric_families_combine_with_existing_sections() {
        let participation = Arc::new(algo_agreement::ParticipationMetrics::new());
        let agreement_counters = Arc::new(algo_network::AgreementMessageCounters::new());
        let remember_counter = Arc::new(algo_network::TxPoolRememberCounter::new());
        let check_counter = Arc::new(algo_network::TxPoolCheckCounter::new());
        let pool = Arc::new(algo_pool::TransactionPool::new(
            algo_pool::PoolConfig::default(),
            Arc::new(PoolLedgerStub),
        ));
        let adapter = make_adapter()
            .with_participation_metrics(participation)
            .with_agreement_message_counters(agreement_counters)
            .with_tx_pool_remember_counter(remember_counter)
            .with_tx_pool_check_counter(check_counter)
            .with_p2p_relay_counters(Arc::default())
            .with_pool(pool);
        let text = adapter.metrics_exposition().expect("exposition available");
        assert!(text.contains("algod_rust_agreement_"));
        assert!(text.contains("algod_agreement_handled_vote"));
        assert!(text.contains("algod_tx_pool_reeval_"));
        assert!(text.contains("algod_transaction_messages_txpool_remember_err_"));
        assert!(text.contains("algod_transaction_messages_txpool_check_err_"));
        for name in [
            "within_relay_limits",
            "not_bridged_app_address",
            "not_bridged_sender",
        ] {
            let line = format!("\nalgod_transaction_messages_p2p_{name} 0\n");
            assert!(text.contains(&line), "{line}");
        }
    }

    /// Issue #2151: go exposes the pool size as the `algod_tx_pool_count`
    /// gauge (`node/node.go` `txPoolGauge`, set from `PendingCount()`); the
    /// localnet benchmark pairs it, so the same series is part of this node's
    /// exposition, current at scrape time, and absent without a pool.
    #[test]
    fn the_tx_pool_size_gauge_is_exposed_like_gos() {
        let adapter = make_adapter();
        let text = adapter.metrics_exposition().expect("exposition");
        assert!(!text.contains("algod_tx_pool_count"), "no pool, no gauge");

        let pool = Arc::new(algo_pool::TransactionPool::new(
            algo_pool::PoolConfig::default(),
            Arc::new(PoolLedgerStub),
        ));
        let adapter = make_adapter().with_pool(pool);
        let text = adapter.metrics_exposition().expect("exposition");
        assert!(
            text.contains(
                "# HELP algod_tx_pool_count current number of available transactions in pool\n\
                 # TYPE algod_tx_pool_count gauge\n\
                 algod_tx_pool_count 0\n"
            ),
            "{text}"
        );
    }

    /// Evaluator that holds one transaction group per "block" and then
    /// reports go's `ledgercore.ErrNoSpace` text, so the pool rolls into the
    /// next pending whole block (`numPendingWholeBlocks++`) like go's
    /// congested-pool tests.
    struct OneGroupEvaluator {
        used: bool,
    }

    impl algo_pool::traits::BlockEvaluator for OneGroupEvaluator {
        fn round(&self) -> algo_types::Round {
            algo_types::Round(1)
        }
        fn pay_set_size(&self) -> usize {
            0
        }
        fn test_transaction_group(
            &self,
            _g: &[algo_types::SignedTransaction],
        ) -> Result<(), algo_error::AlgoError> {
            Ok(())
        }
        fn transaction_group(
            &mut self,
            _g: &[algo_types::SignedTransaction],
        ) -> Result<(), algo_error::AlgoError> {
            if self.used {
                return Err(algo_error::AlgoError::Ledger {
                    message: "no space left in block".into(),
                });
            }
            self.used = true;
            Ok(())
        }
        fn generate_block(
            &mut self,
            _v: &[algo_types::Address],
        ) -> Result<algo_types::Block, algo_error::AlgoError> {
            Ok(algo_types::Block::default())
        }
        fn reset_txn_bytes(&mut self) -> usize {
            usize::from(std::mem::take(&mut self.used))
        }

        fn restore_txn_bytes(&mut self, txn_bytes: usize) {
            self.used = txn_bytes != 0;
        }
    }

    struct CongestedLedgerStub;

    impl algo_pool::traits::PoolLedger for CongestedLedgerStub {
        fn latest(&self) -> algo_types::Round {
            algo_types::Round(0)
        }
        fn block_hdr(
            &self,
            _r: algo_types::Round,
        ) -> Result<algo_types::BlockHeader, algo_error::AlgoError> {
            Ok(algo_types::BlockHeader::default())
        }
        fn consensus_params(
            &self,
            _r: algo_types::Round,
        ) -> Result<algo_types::ConsensusParams, algo_error::AlgoError> {
            Ok(algo_types::ConsensusParams::default())
        }
        fn start_evaluator(
            &self,
            _h: algo_types::BlockHeader,
            _hint: usize,
            _max: usize,
        ) -> Result<Box<dyn algo_pool::traits::BlockEvaluator>, algo_error::AlgoError> {
            Ok(Box::new(OneGroupEvaluator { used: false }))
        }
    }

    /// #2158: under congestion (several pending whole blocks) `suggested_fee`
    /// is the pool's non-zero `FeePerByte`, exactly what `/v2/transactions/params`
    /// publishes as `fee`.
    #[tokio::test]
    async fn suggested_fee_tracks_a_congested_pool_fee_per_byte() {
        let pool = Arc::new(algo_pool::TransactionPool::new(
            algo_pool::PoolConfig::default(),
            Arc::new(CongestedLedgerStub),
        ));
        pool.ensure_evaluator_primed();
        let adapter = make_adapter().with_pool(pool.clone());
        assert_eq!(adapter.suggested_fee().await, 0, "idle before any load");
        for note in 0..4u8 {
            let mut t = algo_types::SignedTransaction::default();
            t.txn.txn_type = algo_types::TxnType::Pay;
            t.txn.fee = 1_000_000;
            t.txn.first_valid = algo_types::Round(1);
            t.txn.last_valid = algo_types::Round(1000);
            t.txn.note = serde_bytes::ByteBuf::from(vec![note]);
            pool.remember(vec![t]).expect("remember");
        }
        let fpb = pool.fee_per_byte();
        assert!(fpb > 0, "congested pool must price per byte, got {fpb}");
        assert_eq!(adapter.suggested_fee().await, fpb);
        assert_ne!(adapter.suggested_fee().await, adapter.min_txn_fee().await);
    }

    /// #2158: no pool attached reports the idle value 0, never the min fee.
    #[tokio::test]
    async fn suggested_fee_without_a_pool_is_zero() {
        let adapter = make_adapter();
        assert_eq!(adapter.suggested_fee().await, 0);
        assert_eq!(adapter.min_txn_fee().await, 1_000);
    }

    /// #2158: with an idle pool attached, `suggested_fee` is the pool's
    /// `FeePerByte` (0), never the flat min fee (go's `SuggestedFee()`).
    #[tokio::test]
    async fn suggested_fee_is_idle_pool_fee_per_byte_not_min_fee() {
        let pool = Arc::new(algo_pool::TransactionPool::new(
            algo_pool::PoolConfig::default(),
            Arc::new(PoolLedgerStub),
        ));
        let adapter = make_adapter().with_pool(pool.clone());
        assert_eq!(pool.fee_per_byte(), 0);
        assert_eq!(adapter.suggested_fee().await, pool.fee_per_byte());
        assert_eq!(adapter.suggested_fee().await, 0);
        assert_eq!(adapter.min_txn_fee().await, 1_000);
    }

    #[test]
    fn cached_genesis_accessors_return_config_values() {
        let adapter = make_adapter();
        assert_eq!(adapter.genesis_id(), "testnet-v1.0");
        assert_eq!(adapter.genesis_hash().0, [0xAB; 32]);
        assert_eq!(adapter.genesis_json(), r#"{"network":"testnet"}"#);
        assert_eq!(adapter.build_version().branch, "main");
    }

    #[test]
    fn upgrade_vote_constants_match_defaults() {
        let adapter = make_adapter();
        assert_eq!(adapter.upgrade_vote_rounds(), DEFAULT_UPGRADE_VOTE_ROUNDS);
        assert_eq!(adapter.upgrade_threshold(), DEFAULT_UPGRADE_THRESHOLD);
    }

    #[tokio::test]
    async fn status_reports_zero_round_for_empty_ledger() {
        let adapter = make_adapter();
        let status = adapter.status().await.expect("status ok");
        assert_eq!(status.last_round, 0);
        // With no committed blocks, the default protocol is reported as
        // both current and next.
        assert_eq!(status.last_version, CONSENSUS_V41);
        assert_eq!(status.next_version, CONSENSUS_V41);
        assert!(status.next_version_supported);
        assert!(!status.stopped_at_unsupported_round);
        assert!(status.catchpoint.is_empty());
    }

    #[tokio::test]
    async fn min_txn_fee_pulls_from_consensus_params() {
        let adapter = make_adapter();
        assert_eq!(adapter.min_txn_fee().await, 1_000);
        // suggested_fee is the pool's fee PER BYTE (0 when idle), not the
        // min fee (#2158).
        assert_eq!(adapter.suggested_fee().await, 0);
    }

    #[tokio::test]
    async fn consensus_params_resolves_current_version() {
        let adapter = make_adapter();
        let params = adapter.consensus_params().await.expect("params ok");
        assert_eq!(params.min_txn_fee, 1_000);
    }

    #[tokio::test]
    async fn lookup_missing_account_returns_zero_data() {
        let adapter = make_adapter();
        // Not the zero address: that is the fixture's funded rewards pool.
        let addr = Address([0x5Au8; 32]);
        let lookup = adapter.lookup_account(&addr).await.expect("lookup ok");
        assert_eq!(lookup.account_data.micro_algos, 0);
        assert!(lookup.assets.is_empty());
        assert!(lookup.created_assets.is_empty());
        assert!(lookup.app_local_states.is_empty());
        assert!(lookup.created_apps.is_empty());
        assert_eq!(lookup.last_round, 0);

        let basic = adapter
            .lookup_account_basic(&addr)
            .await
            .expect("basic lookup ok");
        assert!(basic.assets.is_empty());
        assert!(basic.created_assets.is_empty());
    }

    #[tokio::test]
    async fn get_block_returns_not_found_for_empty_ledger() {
        let adapter = make_adapter();
        match adapter.get_block(1).await {
            Err(NodeError::NotFound(_)) => {}
            other => panic!("expected NotFound, got {other:?}"),
        }
        match adapter.get_block_header(1).await {
            Err(NodeError::NotFound(_)) => {}
            other => panic!("expected NotFound, got {other:?}"),
        }
        match adapter.get_state_delta_for_round(1).await {
            Err(NodeError::NotFound(_)) => {}
            other => panic!("expected NotFound, got {other:?}"),
        }
        assert!(matches!(adapter.get_block_hash(1).await, Ok(None)));
    }

    /// PLAN-36 TASK-128: `get_state_delta_for_round` returns the cached
    /// `StateDelta` for rounds inside the rolling window, and `NotFound`
    /// for rounds that fell out of the window via eviction. Seeds the
    /// cache directly via `SqliteLedger::cache_state_delta` so the test
    /// does not depend on a fully-wired block-apply driver.
    #[tokio::test]
    async fn get_state_delta_for_round_returns_cached_delta() {
        use algo_ledger::StateDelta;

        let ledger = Arc::new(Mutex::new(
            crate::commands::test_support::funded_sqlite_ledger(),
        ));
        // Seed two rounds with sentinel deltas. We can't assert on the
        // *contents* without re-importing the whole StateDelta surface here,
        // so we use `StateDelta::default()` and just assert presence vs.
        // NotFound — that's the contract the handler exposes.
        {
            let mut guard = ledger.lock().expect("ledger lock");
            guard.cache_state_delta(5, StateDelta::default());
            guard.cache_state_delta(7, StateDelta::default());
        }
        let adapter = adapter_with_ledger(ledger.clone());

        // Round inside the window → Ok.
        assert!(adapter.get_state_delta_for_round(5).await.is_ok());
        assert!(adapter.get_state_delta_for_round(7).await.is_ok());

        // Round inside the window but never cached → NotFound.
        match adapter.get_state_delta_for_round(6).await {
            Err(NodeError::NotFound(_)) => {}
            other => panic!("expected NotFound for uncached round, got {other:?}"),
        }

        // Round outside the window → NotFound. Drive enough inserts to
        // push round 5 below the default 320-round window.
        {
            let mut guard = ledger.lock().expect("ledger lock");
            // After this, min_round >= 5 + 1 = 6, so round 5 is evicted.
            guard.cache_state_delta(
                5 + algo_ledger::DEFAULT_WINDOW_SIZE as u64,
                StateDelta::default(),
            );
        }
        match adapter.get_state_delta_for_round(5).await {
            Err(NodeError::NotFound(_)) => {}
            other => panic!("expected NotFound after eviction, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn protocol_info_is_empty_for_empty_ledger() {
        let adapter = make_adapter();
        let info = adapter
            .latest_block_header_protocol_info()
            .await
            .expect("protocol info ok");
        assert!(info.next_protocol.is_empty());
        assert!(info.next_protocol_supported);
        assert_eq!(info.next_protocol_switch_on, 0);
    }

    /// Build an adapter that wraps a supplied ledger Arc (rather than the
    /// default in-memory one from `make_adapter`) so tests can seed blocks
    /// before constructing the adapter.
    fn adapter_with_ledger(ledger: Arc<Mutex<SqliteLedger>>) -> AlgodNodeInterface {
        AlgodNodeInterface::new(
            ledger,
            NodeInterfaceConfig {
                genesis_id: "testnet-v1.0".into(),
                genesis_hash: Digest([0xAB; 32]),
                genesis_json: r#"{"network":"testnet"}"#.into(),
                build_version: build_version_fixture(),
                default_protocol: CONSENSUS_V41.into(),
            },
        )
    }

    #[tokio::test]
    async fn get_block_raw_msgpack_embeds_stored_bytes_verbatim() {
        // `put_block` is a plain DB insert — we can seed arbitrary
        // msgpack-valid bytes to prove the envelope is a true pass-through.
        // Fields inside "block" that our typed Rust `Block` does not model
        // (e.g. `zzextra`) must survive the round trip.
        let ledger_arc = Arc::new(Mutex::new(
            crate::commands::test_support::funded_sqlite_ledger(),
        ));

        // fixmap(2) + "rnd":1 + "zzextra":"keep"
        let stored_block: Vec<u8> = vec![
            0x82, // fixmap(2)
            0xa3, b'r', b'n', b'd', // "rnd"
            0x01, // 1 (positive fixint)
            0xa7, b'z', b'z', b'e', b'x', b't', b'r', b'a', // "zzextra"
            0xa4, b'k', b'e', b'e', b'p', // "keep"
        ];
        let stored_hdr = stored_block.clone();
        // fixmap(1) + "sig":0
        let stored_cert: Vec<u8> = vec![0x81, 0xa3, b's', b'i', b'g', 0x00];

        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            ledger
                .put_block(7, CONSENSUS_V41, &stored_hdr, &stored_block)
                .expect("put_block ok");
            ledger
                .put_block_cert(7, &stored_cert)
                .expect("put_block_cert ok");
        }

        let adapter = adapter_with_ledger(Arc::clone(&ledger_arc));
        let raw = adapter
            .get_block_raw_msgpack(7)
            .await
            .expect("raw msgpack ok");

        let mut expected = Vec::new();
        expected.push(0x82); // fixmap(2)
        expected.push(0xa5); // fixstr(5)
        expected.extend_from_slice(b"block");
        expected.extend_from_slice(&stored_block);
        expected.push(0xa4); // fixstr(4)
        expected.extend_from_slice(b"cert");
        expected.extend_from_slice(&stored_cert);

        assert_eq!(raw, expected, "envelope must pass stored bytes verbatim");
    }

    #[tokio::test]
    async fn get_block_raw_msgpack_uses_empty_map_cert_when_missing() {
        // go's `rpcs.EncodedBlockCert` has no `omitempty` on `Certificate`,
        // so the "cert" key is always present -- a zero-valued Certificate
        // canonically encodes to an empty map, not an omitted key (verified
        // live against go-algorand v4.6.0-stable, issue #448).
        let ledger_arc = Arc::new(Mutex::new(
            crate::commands::test_support::funded_sqlite_ledger(),
        ));
        let stored_block: Vec<u8> = vec![0x81, 0xa3, b'r', b'n', b'd', 0x02]; // {rnd:2}
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            ledger
                .put_block(2, CONSENSUS_V41, &stored_block, &stored_block)
                .expect("put_block ok");
            // Intentionally no put_block_cert — mirrors catchpoint-backfilled
            // blocks that arrive without their original certificate, and
            // round 0's synthetic genesis block.
        }
        let adapter = adapter_with_ledger(ledger_arc);
        let raw = adapter
            .get_block_raw_msgpack(2)
            .await
            .expect("raw msgpack ok");

        // Expected: fixmap(2) + "block" + raw bytes + "cert" + empty map.
        let mut expected = vec![0x82, 0xa5];
        expected.extend_from_slice(b"block");
        expected.extend_from_slice(&stored_block);
        expected.push(0xa4);
        expected.extend_from_slice(b"cert");
        expected.push(0x80); // empty fixmap
        assert_eq!(raw, expected);
    }

    #[tokio::test]
    async fn get_block_hash_falls_back_to_blkdata_when_hdrdata_is_empty() {
        // Mirrors the relay writer in commands/relay.rs which calls
        // `put_block(round, "", &[], block_data)` — i.e. valid `blkdata`
        // but empty `hdrdata`. The adapter must still produce the correct
        // hash via the full-block path.
        use algo_codec::compute_block_digest;
        use algo_types::{Block, Round};

        let block = Block {
            round: Round(9),
            current_protocol: CONSENSUS_V41.into(),
            ..Block::default()
        };
        let blkdata = rmp_serde::to_vec_named(&block).expect("encode block");

        let ledger_arc = Arc::new(Mutex::new(
            crate::commands::test_support::funded_sqlite_ledger(),
        ));
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            // Empty proto + empty hdrdata, non-empty blkdata — matches relay.
            ledger
                .put_block(9, "", &[], &blkdata)
                .expect("put_block ok");
        }

        let adapter = adapter_with_ledger(ledger_arc);
        let hash = adapter
            .get_block_hash(9)
            .await
            .expect("get_block_hash ok")
            .expect("hash present");
        assert_eq!(hash, compute_block_digest(&block));
    }

    #[tokio::test]
    async fn get_block_hash_returns_none_when_row_is_absent() {
        // The adapter must distinguish "round not yet committed" (Ok(None))
        // from "round is present but corrupted" (Err). An absent row is the
        // former — `get_block_header_data` + `get_block_data` both return
        // None, so the method returns Ok(None).
        let adapter = make_adapter();
        assert!(matches!(adapter.get_block_hash(123).await, Ok(None)));
    }

    /// Minimal `PoolLedger` impl so tests can construct a real
    /// `TransactionPool` without pulling in the participate-subcommand
    /// plumbing. The pool methods under test (`pending_tx_groups`,
    /// `lookup`) do not exercise any `PoolLedger` method, so the stubs can
    /// return trivially.
    struct PoolLedgerStub;

    impl algo_pool::traits::PoolLedger for PoolLedgerStub {
        fn latest(&self) -> algo_types::Round {
            algo_types::Round(0)
        }

        fn block_hdr(
            &self,
            _round: algo_types::Round,
        ) -> Result<algo_types::BlockHeader, algo_error::AlgoError> {
            Ok(algo_types::BlockHeader::default())
        }

        fn consensus_params(
            &self,
            _round: algo_types::Round,
        ) -> Result<algo_types::ConsensusParams, algo_error::AlgoError> {
            Ok(algo_types::ConsensusParams::default())
        }

        fn start_evaluator(
            &self,
            _hdr: algo_types::BlockHeader,
            _payset_hint: usize,
            _max_txn_bytes_per_block: usize,
        ) -> Result<Box<dyn algo_pool::traits::BlockEvaluator>, algo_error::AlgoError> {
            // Not needed by the pool methods under test.
            Err(algo_error::AlgoError::Ledger {
                message: "PoolLedgerStub::start_evaluator intentionally unimplemented".into(),
            })
        }
    }

    fn adapter_with_pool() -> AlgodNodeInterface {
        let pool = Arc::new(algo_pool::TransactionPool::new(
            algo_pool::PoolConfig::default(),
            Arc::new(PoolLedgerStub),
        ));
        make_adapter().with_pool(pool)
    }

    /// Build a dev-mode adapter over an in-memory ledger seeded from a genesis
    /// that funds `sender` (proto "future"). Returns the adapter, the shared
    /// ledger, and the genesis hash. Mirrors `node start --dev` wiring.
    fn seed_dev_adapter(
        sender: Address,
        micro_algos: u64,
    ) -> (AlgodNodeInterface, Arc<Mutex<SqliteLedger>>, [u8; 32]) {
        use crate::commands::participate::PoolLedgerAdapter;
        use algo_codec::{canonical_encode_block_header_from_block, encode_block};
        use algo_ledger::genesis::genesis_hash;
        use algo_ledger::{
            make_genesis_block, parse_genesis_json, populate_store,
            seed_account_totals_from_genesis,
        };

        let fees = Address([0xFEu8; 32]).to_algorand_string();
        let rwd = Address([0xFDu8; 32]).to_algorand_string();
        let sender_b32 = sender.to_algorand_string();
        let genesis_json = format!(
            r#"{{"id":"v1","network":"localnet","proto":"future","fees":"{fees}","rwd":"{rwd}","timestamp":0,"alloc":[{{"addr":"{sender_b32}","comment":"w1","state":{{"algo":{micro_algos},"onl":0}}}},{{"addr":"{rwd}","comment":"pool","state":{{"algo":100000,"onl":2}}}}]}}"#
        );
        // Issue #2116: the rewards pool holds MinBalance, which go's
        // block-start withdrawal requires of every block.
        let genesis = parse_genesis_json(&genesis_json).expect("parse genesis");
        let gh = genesis_hash(&genesis);

        let mut l = crate::commands::test_support::funded_sqlite_ledger();
        l.begin_block().unwrap();
        populate_store(&mut l, &genesis).unwrap();
        seed_account_totals_from_genesis(&mut l, &genesis).unwrap();
        let gblk = make_genesis_block(&genesis).unwrap();
        let hdr = canonical_encode_block_header_from_block(&gblk);
        let blk = encode_block(&gblk).unwrap();
        l.put_block(0, &gblk.current_protocol, &hdr, &blk).unwrap();
        // Seed the running txn-counter from the genesis block (TASK-279) so
        // produced blocks generate ids from 1001, as `node start` does.
        l.set_txn_counter(gblk.txn_counter);
        l.commit_block().unwrap();
        let ledger = Arc::new(Mutex::new(l));

        let pool = Arc::new(TransactionPool::new(
            algo_pool::PoolConfig::default(),
            Arc::new(PoolLedgerAdapter::new(ledger.clone()))
                as Arc<dyn algo_pool::traits::PoolLedger>,
        ));
        let adapter = adapter_with_ledger(ledger.clone())
            .with_pool(pool)
            .with_dev_mode();
        (adapter, ledger, gh)
    }

    /// ed25519-sign a transaction (`SHA512/256("TX" || canonical(txn))`).
    fn sign_txn(
        txn: &algo_types::Transaction,
        key: &ed25519_dalek::SigningKey,
    ) -> SignedTransaction {
        use ed25519_dalek::Signer;
        let mut msg = b"TX".to_vec();
        msg.extend_from_slice(&algo_codec::canonical_encode_transaction(txn));
        SignedTransaction {
            txn: txn.clone(),
            sig: key.sign(&msg).to_bytes(),
            ..Default::default()
        }
    }

    /// End-to-end dev-mode submit→confirm (TASK-264): a signed payment, when
    /// broadcast to a dev-mode node, produces a block and is reported confirmed.
    #[tokio::test]
    async fn dev_mode_submit_produces_block_and_confirms() {
        use algo_types::{Round, Transaction, TxnType};
        use ed25519_dalek::SigningKey;

        let sender_key = SigningKey::from_bytes(&[0x11u8; 32]);
        let sender = Address(sender_key.verifying_key().to_bytes());
        let (adapter, ledger, gh) = seed_dev_adapter(sender, 10_000_000);

        // Signed payment valid from round 1 (the round the dev node will build).
        let txn = Transaction {
            txn_type: TxnType::Pay,
            sender,
            receiver: Address([0x22u8; 32]),
            amount: 1_000_000,
            fee: 1000,
            first_valid: Round(1),
            last_valid: Round(1000),
            genesis_hash: gh,
            ..Default::default()
        };
        let stx = sign_txn(&txn, &sender_key);
        let txid = compute_txn_id(&txn);

        adapter
            .broadcast_signed_tx_group(vec![stx])
            .await
            .expect("dev-mode broadcast should produce a block");

        assert_eq!(
            ledger.lock().unwrap().current_round().0,
            1,
            "one block should have been produced",
        );

        let status = adapter
            .get_pending_transaction(&txid)
            .await
            .expect("lookup ok")
            .expect("transaction should be found as confirmed");
        assert_eq!(status.confirmed_round, 1, "confirmed in round 1");
    }

    /// A dev-mode commit that rejects the submitted group drops that group
    /// with the rejection as its reason and still writes the block, as go's
    /// `AssembleDevModeBlock` drops a group its evaluator rejects and
    /// `writeDevmodeBlock` writes what remains (issue #2470): the submission
    /// succeeds, `pending/{txid}` reports the rejection (the pool is not
    /// reset), and the next submission produces the next block (issue #2127).
    #[tokio::test]
    async fn dev_mode_commit_rejection_is_reported_by_pending_lookup() {
        use algo_types::{Round, Transaction, TxnType};
        use ed25519_dalek::SigningKey;

        let sender_key = SigningKey::from_bytes(&[0x13u8; 32]);
        let sender = Address(sender_key.verifying_key().to_bytes());
        let (adapter, ledger, gh) = seed_dev_adapter(sender, 10_000_000);
        let pay = |note: &[u8]| {
            let txn = Transaction {
                txn_type: TxnType::Pay,
                sender,
                receiver: Address([0x24u8; 32]),
                amount: 1_000_000,
                fee: 1000,
                first_valid: Round(1),
                last_valid: Round(1000),
                genesis_hash: gh,
                note: serde_bytes::ByteBuf::from(note.to_vec()),
                ..Default::default()
            };
            (sign_txn(&txn, &sender_key), compute_txn_id(&txn))
        };

        let (rejected, rejected_id) = pay(crate::dev_producer::test_hooks::REJECT_NOTE);
        adapter
            .broadcast_signed_tx_group(vec![rejected])
            .await
            .expect("go answers the submission as accepted");
        assert_eq!(
            ledger.lock().unwrap().current_round().0,
            1,
            "the block is written without the rejected group"
        );
        assert!(
            adapter
                .get_block(1)
                .await
                .expect("block 1")
                .payset
                .is_empty(),
            "the rejected group is not in the block"
        );

        let status = adapter
            .get_pending_transaction(&rejected_id)
            .await
            .expect("lookup ok")
            .expect("the rejected transaction is reported");
        assert_eq!(status.confirmed_round, 0);
        assert!(
            status
                .pool_error
                .contains(crate::dev_producer::test_hooks::INJECTED_REJECTION),
            "pending/{{txid}} reports the rejection: {:?}",
            status.pool_error
        );

        let (ok, ok_id) = pay(b"after");
        adapter
            .broadcast_signed_tx_group(vec![ok])
            .await
            .expect("the next submission produces a block");
        assert_eq!(ledger.lock().unwrap().current_round().0, 2);
        let status = adapter
            .get_pending_transaction(&ok_id)
            .await
            .expect("lookup ok")
            .expect("confirmed");
        assert_eq!(status.confirmed_round, 2);
    }

    /// A rekey-authorizer failure submitted to a node (issue #2130): the
    /// visible error is a 400 (`NodeError::BadRequest`, which the REST layer
    /// maps to HTTP 400 with the message) carrying go's bare text behind
    /// `Remember`'s frame; the class is not an algod-rust `validation error`.
    #[tokio::test]
    async fn rekey_authorizer_failure_is_a_bad_request_with_go_text() {
        use algo_ledger::store_trait::LedgerStore;
        use algo_types::{Round, Transaction, TxnType};
        use ed25519_dalek::SigningKey;

        let sender_key = SigningKey::from_bytes(&[0x15u8; 32]);
        let sender = Address(sender_key.verifying_key().to_bytes());
        let (adapter, ledger, gh) = seed_dev_adapter(sender, 10_000_000);
        let new_auth = Address([0x4Du8; 32]);
        {
            let mut l = ledger.lock().unwrap();
            let mut acct = l.get_account(&sender).expect("sender");
            acct.auth_addr = Some(new_auth);
            l.set_account(&sender, acct);
        }
        let txn = Transaction {
            txn_type: TxnType::Pay,
            sender,
            receiver: Address([0x25u8; 32]),
            amount: 1_000_000,
            fee: 1000,
            first_valid: Round(1),
            last_valid: Round(1000),
            genesis_hash: gh,
            ..Default::default()
        };
        let stx = sign_txn(&txn, &sender_key);
        let txid = compute_txn_id(&txn);
        let err = adapter
            .broadcast_signed_tx_group(vec![stx])
            .await
            .expect_err("signed by the old key");
        match err {
            NodeError::BadRequest(message) => assert_eq!(
                message,
                format!(
                    "TransactionPool.Remember: transaction {txid}: should have been authorized by {new_auth} but was actually authorized by {sender}"
                )
            ),
            other => panic!("expected a 400, got {other:?}"),
        }
    }

    /// Issue #1703: the block a dev-mode node produces and stores must carry
    /// each payset transaction in go's `SignedTxnInBlock` form -- genesis
    /// id/hash stripped (`hgi` set), restored only transiently while
    /// evaluating -- and its `txn_commitment` payset commitment must match the one
    /// computed over that stripped form. Clients submit transactions with
    /// `gen`/`gh` set; go's block payset never stores them.
    #[tokio::test]
    async fn dev_mode_produced_block_payset_strips_genesis_fields() {
        use algo_types::{Round, Transaction, TxnType};
        use ed25519_dalek::SigningKey;

        let sender_key = SigningKey::from_bytes(&[0x55u8; 32]);
        let sender = Address(sender_key.verifying_key().to_bytes());
        let (adapter, ledger, gh) = seed_dev_adapter(sender, 10_000_000);
        // The network's genesis id, as recorded by the seeded genesis block.
        let genesis_id = ledger
            .lock()
            .unwrap()
            .get_block_header(0)
            .unwrap()
            .expect("genesis header")
            .genesis_id;
        assert!(!genesis_id.is_empty(), "seeded genesis has an id");

        let txn = Transaction {
            txn_type: TxnType::Pay,
            sender,
            receiver: Address([0x66u8; 32]),
            amount: 1_000_000,
            fee: 1000,
            first_valid: Round(1),
            last_valid: Round(1000),
            genesis_id: genesis_id.clone(),
            genesis_hash: gh,
            ..Default::default()
        };
        let stx = sign_txn(&txn, &sender_key);
        let txid = compute_txn_id(&txn);

        adapter
            .broadcast_signed_tx_group(vec![stx])
            .await
            .expect("dev-mode broadcast should produce a block");

        let raw = ledger
            .lock()
            .unwrap()
            .get_block_data(1)
            .unwrap()
            .expect("round 1 block stored");
        let block = algo_codec::decode_block(&raw).expect("decode stored block");
        assert_eq!(block.payset.len(), 1);
        let stib = &block.payset[0];
        assert!(
            stib.txn.genesis_id.is_empty(),
            "stored payset txn must not carry gen, got {:?}",
            stib.txn.genesis_id
        );
        assert_eq!(
            stib.txn.genesis_hash, [0u8; 32],
            "stored payset txn must not carry gh"
        );
        assert!(stib.has_genesis_id, "hgi must be set");
        // The protocol requires the genesis hash, so go leaves hgh unset.
        assert!(
            algo_types::consensus::consensus_params_for_version(&block.current_protocol)
                .expect("known protocol")
                .require_genesis_hash,
            "this test runs on a protocol that requires the genesis hash"
        );
        assert!(
            !stib.has_genesis_hash,
            "hgh must stay unset when the protocol requires the genesis hash"
        );

        // The commitment is over the full (restored) transaction ids, so it
        // must equal the root computed from the stripped stored form.
        assert_eq!(
            block.txn_commitment.as_slice(),
            algo_validate::merkle::compute_payset_merkle_root(&block).as_slice(),
            "txn_commitment must match the stripped-form payset commitment"
        );
        let restored = algo_validate::restore_payset_genesis_fields(&block).unwrap();
        assert_eq!(restored[0].txn.genesis_id, genesis_id);
        assert_eq!(compute_txn_id(&restored[0].txn), txid);
    }

    /// Issue #581: the dev-mode block producer's `StateDelta` cache (what
    /// `GET /v2/deltas/{round}` serves) must be populated from the same
    /// apply pass as the committed block, not just `KvMods`. A plain
    /// pay-only round has no box mutations at all, so `KvMods` is legitimately
    /// empty — but `Accts` must contain balance records for both the sender
    /// and the receiver, `Txids` must contain the payment's txid, and `Hdr`
    /// must be populated, exactly as go-algorand's dev-mode node reports.
    /// Before the fix, `produce_dev_block` cached
    /// `StateDelta { kv_mods, ..Default::default() }`, so all of these were
    /// left at their zero values regardless of round content.
    #[tokio::test]
    async fn dev_mode_produced_block_caches_populated_state_delta() {
        use algo_types::{Round, Transaction, TxnType};
        use ed25519_dalek::SigningKey;

        let sender_key = SigningKey::from_bytes(&[0x33u8; 32]);
        let sender = Address(sender_key.verifying_key().to_bytes());
        let receiver = Address([0x44u8; 32]);
        let (adapter, ledger, gh) = seed_dev_adapter(sender, 10_000_000);

        let txn = Transaction {
            txn_type: TxnType::Pay,
            sender,
            receiver,
            amount: 1_000_000,
            fee: 1000,
            first_valid: Round(1),
            last_valid: Round(1000),
            genesis_hash: gh,
            ..Default::default()
        };
        let stx = sign_txn(&txn, &sender_key);

        adapter
            .broadcast_signed_tx_group(vec![stx])
            .await
            .expect("dev-mode broadcast should produce a block");

        let delta = ledger
            .lock()
            .unwrap()
            .get_cached_state_delta(1)
            .expect("round 1's StateDelta must be cached");

        let addrs: std::collections::HashSet<Address> =
            delta.accts.accts.iter().map(|r| r.addr).collect();
        assert!(
            addrs.contains(&sender),
            "cached delta's Accts must include the sender; got {addrs:?}",
        );
        assert!(
            addrs.contains(&receiver),
            "cached delta's Accts must include the receiver; got {addrs:?}",
        );
        assert!(
            !delta.txids.is_empty(),
            "cached delta's Txids must include the payment's txid",
        );
        assert!(delta.hdr.is_some(), "cached delta's Hdr must be populated",);
    }

    /// Dev mode commits in Execute mode, so an app-create whose approval program
    /// rejects must fail the submission — not confirm an invalid app call — and
    /// must not wedge the pool (TASK-264 / Codex round 5).
    #[tokio::test]
    async fn dev_mode_rejects_failing_app_program() {
        use algo_types::{Round, Transaction, TxnType};
        use ed25519_dalek::SigningKey;
        use serde_bytes::ByteBuf;

        let sender_key = SigningKey::from_bytes(&[0x33u8; 32]);
        let sender = Address(sender_key.verifying_key().to_bytes());
        let (adapter, ledger, gh) = seed_dev_adapter(sender, 10_000_000);

        // App-create (application_id 0, NoOp) with a rejecting approval program
        // (`#pragma version 6; pushint 0`) and an approving clear-state program.
        let txn = Transaction {
            txn_type: TxnType::Appl,
            sender,
            application_id: 0,
            on_completion: 0,
            approval_program: Some(ByteBuf::from(vec![0x06u8, 0x81, 0x00])),
            clear_state_program: Some(ByteBuf::from(vec![0x06u8, 0x81, 0x01])),
            fee: 1000,
            first_valid: Round(1),
            last_valid: Round(1000),
            genesis_hash: gh,
            ..Default::default()
        };
        let stx = sign_txn(&txn, &sender_key);
        let txid = compute_txn_id(&txn);

        // Execute mode runs the rejecting program → submission errors (4xx).
        let err = adapter
            .broadcast_signed_tx_group(vec![stx])
            .await
            .expect_err("a rejecting app program must fail the submission");
        assert!(
            matches!(err, NodeError::BadRequest(_)),
            "expected BadRequest, got {err:?}",
        );

        // No block was produced, and the rejected txn is neither confirmed nor
        // left wedged in the pool.
        assert_eq!(
            ledger.lock().unwrap().current_round().0,
            0,
            "no block should be produced when the app program rejects",
        );
        assert!(
            adapter
                .get_pending_transaction(&txid)
                .await
                .expect("lookup ok")
                .is_none(),
            "rejected transaction must not be reported confirmed or pending",
        );
    }

    /// A passing app-create confirms and reports its created application id in
    /// the pending-transaction response (TASK-278 ApplyData surfacing).
    #[tokio::test]
    async fn dev_mode_app_create_reports_application_id() {
        use algo_types::{Round, Transaction, TxnType};
        use ed25519_dalek::SigningKey;
        use serde_bytes::ByteBuf;

        let sender_key = SigningKey::from_bytes(&[0x44u8; 32]);
        let sender = Address(sender_key.verifying_key().to_bytes());
        let (adapter, _ledger, gh) = seed_dev_adapter(sender, 10_000_000);

        // App-create with an APPROVING program (`#pragma version 6; pushint 1`).
        let txn = Transaction {
            txn_type: TxnType::Appl,
            sender,
            application_id: 0,
            on_completion: 0,
            approval_program: Some(ByteBuf::from(vec![0x06u8, 0x81, 0x01])),
            clear_state_program: Some(ByteBuf::from(vec![0x06u8, 0x81, 0x01])),
            fee: 1000,
            first_valid: Round(1),
            last_valid: Round(1000),
            genesis_hash: gh,
            ..Default::default()
        };
        let stx = sign_txn(&txn, &sender_key);
        let txid = compute_txn_id(&txn);

        adapter
            .broadcast_signed_tx_group(vec![stx])
            .await
            .expect("approving app-create should confirm");

        let status = adapter
            .get_pending_transaction(&txid)
            .await
            .expect("lookup ok")
            .expect("confirmed");
        assert_eq!(status.confirmed_round, 1, "confirmed in round 1");
        // First created app id is 1001: genesis seeds the running txn_counter at
        // 1000 (TASK-279), matching go's AppForbidLowResources convention.
        assert_eq!(
            status.application_index,
            Some(1001),
            "created application id reported from ApplyData",
        );
        assert_eq!(status.asset_index, None, "not an asset create");
    }

    /// An app whose program writes global state has its eval delta surfaced on
    /// confirmation (TASK-280 — Execute-mode ApplyData.eval_delta).
    #[tokio::test]
    async fn dev_mode_app_call_reports_eval_delta() {
        use algo_types::{Round, StateSchema, Transaction, TxnType};
        use ed25519_dalek::SigningKey;
        use serde_bytes::ByteBuf;

        let sender_key = SigningKey::from_bytes(&[0x55u8; 32]);
        let sender = Address(sender_key.verifying_key().to_bytes());
        let (adapter, _ledger, gh) = seed_dev_adapter(sender, 10_000_000);

        // v6 approval program: pushbytes "counter"; pushint 42; app_global_put;
        // pushint 1; return — writes one global-state entry, then approves.
        let approval = vec![
            0x06, 0x80, 0x07, b'c', b'o', b'u', b'n', b't', b'e', b'r', 0x81, 0x2A, 0x67, 0x81,
            0x01, 0x43,
        ];
        let txn = Transaction {
            txn_type: TxnType::Appl,
            sender,
            application_id: 0,
            on_completion: 0,
            approval_program: Some(ByteBuf::from(approval)),
            clear_state_program: Some(ByteBuf::from(vec![0x06u8, 0x81, 0x01])),
            // Global schema must allow the one uint the program writes.
            global_state_schema: Some(StateSchema {
                num_uint: 1,
                num_byte_slice: 0,
            }),
            fee: 1000,
            first_valid: Round(1),
            last_valid: Round(1000),
            genesis_hash: gh,
            ..Default::default()
        };
        let stx = sign_txn(&txn, &sender_key);
        let txid = compute_txn_id(&txn);

        adapter
            .broadcast_signed_tx_group(vec![stx])
            .await
            .expect("state-writing app-create should confirm");

        let status = adapter
            .get_pending_transaction(&txid)
            .await
            .expect("lookup ok")
            .expect("confirmed");
        assert_eq!(status.application_index, Some(1001));
        // The program wrote global state, so the AVM-produced eval delta is
        // surfaced (it carries the global "counter" change).
        assert!(
            status.eval_delta.is_some(),
            "eval delta from the app execution should be reported on confirmation",
        );
    }

    /// Outside dev mode too a confirmed transaction is reported with the apply
    /// data of its block (go: `node.GetPendingTransaction`, issue #2914).
    #[tokio::test]
    async fn confirmed_transaction_carries_the_apply_data_of_its_block() {
        use algo_types::{Round, SignedTransaction, Transaction, TxnType};

        let adapter = adapter_with_pool();
        assert!(!adapter.is_dev_mode());
        let eval_delta = rmpv::Value::Map(vec![(
            "lg".into(),
            rmpv::Value::Array(vec!["logged".into()]),
        )]);
        let stib = SignedTransaction {
            txn: Transaction {
                txn_type: TxnType::Appl,
                sender: Address([1; 32]),
                fee: 1000,
                first_valid: Round(1),
                last_valid: Round(1000),
                ..Default::default()
            },
            closing_amount: 11,
            asset_closing_amount: 12,
            sender_rewards: 13,
            receiver_rewards: 14,
            close_rewards: 15,
            apply_data_config_asset: 16,
            apply_data_application_id: 17,
            eval_delta: Some(eval_delta.clone()),
            ..Default::default()
        };
        let block = algo_types::Block {
            round: Round(1),
            current_protocol: CONSENSUS_V41.to_string(),
            payset: vec![stib.clone()],
            ..Default::default()
        };
        {
            let mut ledger = adapter.ledger.lock().unwrap();
            let header = algo_codec::canonical_encode_block_header_from_block(&block);
            let bytes = algo_codec::canonical_encode_block(&block);
            ledger.begin_block().unwrap();
            ledger
                .put_block(1, &block.current_protocol, &header, &bytes)
                .unwrap();
            ledger.set_current_round(Round(1));
            ledger.commit_block().unwrap();
        }

        let restored = crate::dev_producer::restore_with_rule(
            &stib,
            &algo_types::genesis_restore::GenesisRestoreRule::for_block(&block),
        );
        let status = adapter
            .get_pending_transaction(&compute_txn_id(&restored.txn))
            .await
            .unwrap()
            .expect("confirmed");
        assert_eq!(status.confirmed_round, 1);
        assert_eq!(status.closing_amount, 11);
        assert_eq!(status.asset_closing_amount, 12);
        assert_eq!(status.sender_rewards, 13);
        assert_eq!(status.receiver_rewards, 14);
        assert_eq!(status.close_rewards, 15);
        assert_eq!(status.asset_index, Some(16));
        assert_eq!(status.application_index, Some(17));
        assert_eq!(status.eval_delta, Some(eval_delta));
        // and the transaction itself is what was signed
        assert_eq!(status.txn.closing_amount, 0);
        assert!(status.txn.eval_delta.is_none());
    }

    #[tokio::test]
    async fn pool_methods_return_not_implemented_without_pool() {
        let adapter = make_adapter();
        let err = adapter
            .get_pending_txns_from_pool()
            .await
            .expect_err("should require pool");
        match err {
            NodeError::NotImplemented(name) => {
                assert_eq!(name, "get_pending_txns_from_pool");
            }
            other => panic!("expected NotImplemented, got {other:?}"),
        }
        let err = adapter
            .get_pending_transaction(&Digest([0u8; 32]))
            .await
            .expect_err("should require pool");
        match err {
            NodeError::NotImplemented(name) => {
                assert_eq!(name, "get_pending_transaction");
            }
            other => panic!("expected NotImplemented, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn get_pending_txns_from_pool_returns_empty_vec_when_pool_is_idle() {
        let adapter = adapter_with_pool();
        let txns = adapter
            .get_pending_txns_from_pool()
            .await
            .expect("empty pool ok");
        assert!(txns.is_empty());
    }

    #[tokio::test]
    async fn get_pending_transaction_returns_none_for_unknown_txid() {
        let adapter = adapter_with_pool();
        let got = adapter
            .get_pending_transaction(&Digest([0xFFu8; 32]))
            .await
            .expect("lookup ok");
        assert!(got.is_none());
    }

    #[test]
    fn map_pool_lookup_miss_returns_none() {
        let got =
            AlgodNodeInterface::map_pool_lookup(SignedTransaction::default(), String::new(), false);
        assert!(got.is_none());
    }

    #[test]
    fn map_pool_lookup_pending_hit_surfaces_txn_with_empty_error() {
        // A real pending txn: non-default (distinguishable by note), no
        // pool_error, found=true → Some with the txn echoed through.
        use algo_types::{Transaction, TxnType};
        use serde_bytes::ByteBuf;
        let base = Transaction {
            note: ByteBuf::from(b"pending-hit".to_vec()),
            txn_type: TxnType::Pay,
            ..Transaction::default()
        };
        let pending = SignedTransaction {
            txn: base,
            ..SignedTransaction::default()
        };
        let got = AlgodNodeInterface::map_pool_lookup(pending.clone(), String::new(), true)
            .expect("pending hit should produce Some");
        assert_eq!(got.txn, pending);
        assert_eq!(got.confirmed_round, 0);
        assert!(got.pool_error.is_empty());
    }

    #[test]
    fn map_pool_lookup_evicted_surfaces_pool_error() {
        // Evicted case: pool returns `(default, err, true)` when the txn
        // was removed from pending via the status cache with an error.
        let got = AlgodNodeInterface::map_pool_lookup(
            SignedTransaction::default(),
            "expired".to_string(),
            true,
        )
        .expect("eviction should produce Some");
        assert_eq!(got.txn, SignedTransaction::default());
        assert_eq!(got.pool_error, "expired");
        assert_eq!(got.confirmed_round, 0);
    }

    #[test]
    fn map_pool_lookup_status_cache_record_carries_the_cached_txn() {
        // A committed txn sits in the status cache with an empty error and,
        // since go v5.1.1, its transaction; `get_pending_transaction` decides
        // between pending and confirmed with `TransactionPool::is_pending`.
        let txn = SignedTransaction {
            txn: algo_types::Transaction {
                note: serde_bytes::ByteBuf::from(b"committed".to_vec()),
                ..Default::default()
            },
            ..Default::default()
        };
        let got = AlgodNodeInterface::map_pool_lookup(txn.clone(), String::new(), true)
            .expect("a found record maps to a status");
        assert_eq!(got.txn, txn);
        assert!(got.pool_error.is_empty());
    }

    // ---- Broadcast methods (TASK-77) ----

    #[tokio::test]
    async fn broadcast_methods_return_not_implemented_without_broadcaster() {
        let adapter = make_adapter();
        let tx_group = vec![SignedTransaction::default()];

        match adapter
            .broadcast_signed_tx_group(tx_group.clone())
            .await
            .expect_err("should require broadcaster")
        {
            NodeError::NotImplemented(name) => {
                assert_eq!(name, "broadcast_signed_tx_group");
            }
            other => panic!("expected NotImplemented, got {other:?}"),
        }

        match adapter
            .async_broadcast_signed_tx_group(tx_group)
            .await
            .expect_err("should require broadcaster")
        {
            NodeError::NotImplemented(name) => {
                assert_eq!(name, "async_broadcast_signed_tx_group");
            }
            other => panic!("expected NotImplemented, got {other:?}"),
        }
    }

    /// Issue #1683: the async endpoint reports a pool that is paused for a
    /// live catchup as `Unavailable` (503) instead of returning success for
    /// a group the background task would drop.
    #[tokio::test]
    async fn async_broadcast_reports_unavailable_while_the_pool_is_catching_up() {
        use algo_network::local_tx_broadcast::{PoolIngest, PoolIngestError};
        use algo_network::{Phonebook, WebsocketNetwork, WebsocketNetworkConfig};

        struct CatchingUp;
        #[async_trait::async_trait]
        impl PoolIngest for CatchingUp {
            async fn ingest(&self, _group: Vec<SignedTransaction>) -> Result<(), PoolIngestError> {
                Err(PoolIngestError::CatchingUp("node is catching up".into()))
            }
            fn is_catching_up(&self) -> bool {
                true
            }
        }
        let gossip = Arc::new(WebsocketNetwork::new(
            WebsocketNetworkConfig::default(),
            Arc::new(Phonebook::new(0, std::time::Duration::from_secs(60))),
        ));
        let broadcaster = Arc::new(LocalTxBroadcaster::new(
            Arc::new(CatchingUp),
            gossip,
            Arc::new(algo_network::tx_syncer::SeenTxCache::new(16)),
        ));
        let adapter = make_adapter().with_broadcaster(broadcaster);

        match adapter
            .async_broadcast_signed_tx_group(vec![SignedTransaction::default()])
            .await
            .expect_err("catching up must not report success")
        {
            NodeError::Unavailable(m) => assert!(m.contains("catchup"), "{m}"),
            other => panic!("expected Unavailable, got {other:?}"),
        }
    }

    #[test]
    fn reserve_async_backlog_permit_acquires_and_releases() {
        // Capacity = 1: the first acquire succeeds, the second fails
        // until the first permit is dropped.
        let permits = Arc::new(Semaphore::new(1));
        let first =
            AlgodNodeInterface::reserve_async_backlog_permit(&permits).expect("first permit");

        match AlgodNodeInterface::reserve_async_backlog_permit(&permits) {
            Err(NodeError::Internal(msg)) => {
                assert_eq!(msg, "broadcast: async backlog full");
            }
            other => panic!("expected backlog full, got {other:?}"),
        }

        drop(first);
        let _second_after_drop = AlgodNodeInterface::reserve_async_backlog_permit(&permits)
            .expect("permit available after drop");
    }

    #[test]
    fn with_async_backlog_capacity_replaces_the_semaphore() {
        // The builder must install a fresh semaphore — sanity-check by
        // constructing with a tiny capacity and asserting the first
        // acquire works, the second fails.
        let adapter = make_adapter().with_async_backlog_capacity(1);
        let first =
            AlgodNodeInterface::reserve_async_backlog_permit(&adapter.async_backlog_permits)
                .expect("first permit");
        assert!(matches!(
            AlgodNodeInterface::reserve_async_backlog_permit(&adapter.async_backlog_permits),
            Err(NodeError::Internal(_))
        ));
        drop(first);
    }

    #[test]
    fn with_async_backlog_capacity_floors_at_one() {
        // Capacity = 0 is a footgun (immediately refuses everything); the
        // builder silently raises it to 1 so the adapter still makes
        // forward progress.
        let adapter = make_adapter().with_async_backlog_capacity(0);
        assert!(
            AlgodNodeInterface::reserve_async_backlog_permit(&adapter.async_backlog_permits)
                .is_ok()
        );
    }

    #[tokio::test]
    async fn wait_for_round_returns_timeout_when_shutdown_token_fires() {
        // The ledger never advances past round 0, so without the
        // shutdown token `wait_for_round(1)` would poll forever. The
        // token gives us a bounded exit so REST's graceful shutdown
        // isn't held open by long-poll handlers when the node is
        // stopping.
        let token = CancellationToken::new();
        let adapter = make_adapter().with_shutdown_token(token.clone());

        let waiter = tokio::spawn(async move { adapter.wait_for_round(1).await });
        // Cancel the token. The waiter's inner `tokio::select!` sees
        // the cancellation on either the current poll's sleep or the
        // next one — no virtual-clock machinery needed.
        token.cancel();

        // Bound the test with a generous real-clock timeout; the
        // waiter should return well under this cap once the token
        // cancellation propagates (a handful of `WAIT_POLL_INTERVAL`s
        // at most).
        let result = tokio::time::timeout(Duration::from_secs(5), waiter)
            .await
            .expect("waiter did not return within 5s")
            .expect("task joined");
        match result {
            Err(NodeError::Timeout(msg)) => {
                assert!(
                    msg.contains("shutting down"),
                    "expected shutdown message, got {msg:?}"
                );
            }
            other => panic!("expected Timeout(shutdown), got {other:?}"),
        }
    }

    #[test]
    fn shutdown_signal_reflects_the_configured_token() {
        // `NodeInterface::shutdown_signal` is what
        // `get_state_proof_transaction_for_round`'s default scan
        // (`crates/node/algo-rest-api/src/node.rs`) polls to interrupt
        // promptly on shutdown (issue #1079). The real adapter must wire
        // it to the same `shutdown_token` that `wait_for_round` already
        // uses, not a separate/disconnected signal.
        let token = CancellationToken::new();
        let adapter = make_adapter().with_shutdown_token(token.clone());

        let signal = adapter
            .shutdown_signal()
            .expect("adapter configured with a shutdown token");
        assert!(!signal.is_cancelled());
        token.cancel();
        assert!(
            signal.is_cancelled(),
            "shutdown_signal() must observe the same token wait_for_round uses"
        );
    }

    #[test]
    fn shutdown_signal_is_none_without_a_configured_token() {
        let adapter = make_adapter();
        assert!(adapter.shutdown_signal().is_none());
    }

    #[tokio::test]
    async fn wait_for_round_without_shutdown_token_keeps_polling() {
        // When no token is attached, cancellation has no effect — the
        // poll loop continues until the round arrives. This test
        // proves the optional plumbing doesn't change pre-TASK-79
        // behaviour for adapters constructed without a token.
        let adapter = make_adapter();
        let result = tokio::time::timeout(WAIT_POLL_INTERVAL * 3, adapter.wait_for_round(1)).await;
        assert!(
            result.is_err(),
            "expected outer timeout (waiter kept polling), got {result:?}"
        );
    }

    #[test]
    fn local_tx_error_maps_to_node_error_internal_with_category_prefix() {
        // The NodeInterface trait only exposes Internal / NotFound /
        // Timeout / NotImplemented — none of which cleanly express a
        // client-data rejection. We collapse all four LocalTxError
        // variants to Internal but preserve the category in the message
        // so handlers can (later) key off the prefix to refine status
        // codes.
        fn msg(err: NodeError) -> String {
            match err {
                NodeError::Internal(m) => m,
                other => panic!("expected Internal, got {other:?}"),
            }
        }

        let empty = AlgodNodeInterface::local_tx_error_to_node_error(LocalTxError::Empty);
        assert_eq!(msg(empty), "broadcast: empty group");

        let pool =
            AlgodNodeInterface::local_tx_error_to_node_error(LocalTxError::Pool("bad fee".into()));
        // A pool rejection is a client error carrying go's text verbatim.
        match pool {
            NodeError::BadRequest(m) => assert_eq!(m, "bad fee"),
            other => panic!("expected BadRequest, got {other:?}"),
        }

        // Issue #1683: paused for a live catchup -- transient, 503.
        match AlgodNodeInterface::local_tx_error_to_node_error(LocalTxError::CatchingUp(
            "node is catching up".into(),
        )) {
            NodeError::Unavailable(m) => assert_eq!(m, "node is catching up"),
            other => panic!("expected Unavailable, got {other:?}"),
        }

        let encode = AlgodNodeInterface::local_tx_error_to_node_error(LocalTxError::Encode(
            "bad msgpack".into(),
        ));
        assert_eq!(msg(encode), "broadcast: encode failed: bad msgpack");

        let broadcast = AlgodNodeInterface::local_tx_error_to_node_error(LocalTxError::Broadcast(
            "no peers".into(),
        ));
        assert_eq!(msg(broadcast), "broadcast: gossip failed: no peers");
    }

    // ---- Simulation (TASK-78) ----

    #[test]
    fn exec_trace_config_from_model_collapses_optional_bools() {
        // Missing outer: all defaults false.
        let default = AlgodNodeInterface::exec_trace_config_from_model(None);
        assert!(!default.enable);
        assert!(!default.stack);
        assert!(!default.scratch);
        assert!(!default.state);

        // Fully-populated outer: individual flags propagate.
        let full = AlgodNodeInterface::exec_trace_config_from_model(Some(SimulateTraceConfig {
            enable: Some(true),
            stack_change: Some(true),
            scratch_change: Some(false),
            state_change: Some(true),
        }));
        assert!(full.enable);
        assert!(full.stack);
        assert!(!full.scratch);
        assert!(full.state);
    }

    #[test]
    fn build_simulation_request_maps_fields_and_uses_decoded_txn_groups() {
        let decoded = vec![vec![SignedTransaction::default()]];
        let request = SimulateRequest {
            allow_empty_signatures: Some(true),
            allow_more_logging: Some(true),
            allow_unnamed_resources: Some(false),
            exec_trace_config: Some(SimulateTraceConfig {
                enable: Some(true),
                stack_change: None,
                scratch_change: None,
                state_change: None,
            }),
            extra_opcode_budget: Some(2_000),
            fix_signers: Some(true),
            round: Some(42),
            txn_groups: Vec::new(), // handler uses decoded_txn_groups instead
            decoded_txn_groups: decoded.clone(),
        };

        let sim = AlgodNodeInterface::build_simulation_request(request);
        assert_eq!(sim.round, Some(Round(42)));
        assert_eq!(sim.txn_groups, decoded);
        assert!(sim.allow_empty_signatures);
        assert!(sim.allow_more_logging);
        assert!(!sim.allow_unnamed_resources);
        assert_eq!(sim.extra_opcode_budget, 2_000);
        assert!(sim.trace_config.enable);
        assert!(sim.fix_signers);
    }

    #[test]
    fn build_simulation_request_defaults_unset_options_to_false_and_zero() {
        let request = SimulateRequest {
            allow_empty_signatures: None,
            allow_more_logging: None,
            allow_unnamed_resources: None,
            exec_trace_config: None,
            extra_opcode_budget: None,
            fix_signers: None,
            round: None,
            txn_groups: Vec::new(),
            decoded_txn_groups: Vec::new(),
        };

        let sim = AlgodNodeInterface::build_simulation_request(request);
        assert!(sim.round.is_none());
        assert!(sim.txn_groups.is_empty());
        assert!(!sim.allow_empty_signatures);
        assert!(!sim.allow_more_logging);
        assert!(!sim.allow_unnamed_resources);
        assert_eq!(sim.extra_opcode_budget, 0);
        assert!(!sim.fix_signers);
        assert!(!sim.trace_config.enable);
    }

    #[test]
    fn opt_nonzero_u64_skips_zero_keeps_nonzero() {
        assert!(AlgodNodeInterface::opt_nonzero_u64(0).is_none());
        assert_eq!(AlgodNodeInterface::opt_nonzero_u64(1), Some(1));
        assert_eq!(
            AlgodNodeInterface::opt_nonzero_u64(u64::MAX),
            Some(u64::MAX)
        );
    }

    #[test]
    fn build_simulate_response_leaves_fidelity_fields_none() {
        // Build a minimal SimulationResult with one group + one txn and
        // confirm the REST response has the shape downstream tests
        // already check (version / last_round / txn_groups populated,
        // eval_overrides / initial_states / exec_trace_config None per
        // PLAN-34).
        let txn = SignedTransaction::default();
        let group = TxnGroupResult {
            txn_results: vec![TxnResult {
                txn: Some(txn.clone()),
                app_budget_consumed: 100,
                logicsig_budget_consumed: 0,
                ..Default::default()
            }],
            failure_message: None,
            failed_at: None,
            app_budget_added: 700,
            app_budget_consumed: 100,
            unnamed_resources_accessed: None,
            group_usage: 0,
            group_fees_paid: 0,
        };
        let result = SimulationResult {
            version: 2,
            last_round: Round(1000),
            txn_groups: vec![group],
            eval_overrides: Default::default(),
            trace_config: Default::default(),
            initial_states: None,
        };

        let response = AlgodNodeInterface::build_simulate_response(result);
        assert_eq!(response.version, 2);
        assert_eq!(response.last_round, 1000);
        assert!(response.eval_overrides.is_none());
        assert!(response.initial_states.is_none());
        assert!(response.exec_trace_config.is_none());
        assert_eq!(response.txn_groups.len(), 1);

        let group = &response.txn_groups[0];
        assert_eq!(group.app_budget_added, Some(700));
        assert_eq!(group.app_budget_consumed, Some(100));
        assert!(group.failure_message.is_none());
        assert!(group.failed_at.is_none());
        assert_eq!(group.txn_results.len(), 1);

        let txn_result = &group.txn_results[0];
        assert_eq!(txn_result.app_budget_consumed, Some(100));
        assert!(txn_result.logic_sig_budget_consumed.is_none()); // 0 → None
        assert!(txn_result.exec_trace.is_none());
        assert_eq!(txn_result.txn_result.txn, txn);
        assert!(txn_result.txn_result.pool_error.is_empty());
        // fees_paid was left at its zero default -> omitted (None).
        assert!(txn_result.fees_paid.is_none());
    }

    #[test]
    fn simulate_txn_result_carries_apply_data_like_go_convert_inner_txn() {
        // Issue #2161: go's `convertTxnResult` renders the result through
        // `ConvertInnerTxn`, which reports ApplyData (`sender-rewards`,
        // `receiver-rewards`, `close-rewards`, closing amounts, created ids).
        // go's codec JSON handle compares omitted pointers recursively, so a
        // zero value is dropped and a nonzero one is emitted.
        let result = TxnResult {
            txn: Some(SignedTransaction::default()),
            apply_data: Some(algo_ledger::apply::ApplyData {
                closing_amount: 11,
                asset_closing_amount: 12,
                sender_rewards: 990_852,
                receiver_rewards: 13,
                close_rewards: 0,
                config_asset: 77,
                application_id: 0,
                ..Default::default()
            }),
            ..Default::default()
        };
        let model = AlgodNodeInterface::txn_result_to_model(result).txn_result;
        assert_eq!(model.sender_rewards, Some(990_852));
        assert_eq!(model.receiver_rewards, Some(13));
        assert_eq!(model.close_rewards, None, "a zero reward is omitted");
        assert_eq!(model.closing_amount, Some(11));
        assert_eq!(model.asset_closing_amount, Some(12));
        assert_eq!(model.asset_index, Some(77));
        assert_eq!(model.application_index, None);
        assert_eq!(
            model.confirmed_round, None,
            "simulate has no confirmed round"
        );
        let json = serde_json::to_value(&model).unwrap();
        assert_eq!(json["sender-rewards"], 990_852);
        assert!(json.get("close-rewards").is_none());
    }

    fn mp_str(s: &str) -> rmpv::Value {
        rmpv::Value::String(s.into())
    }

    /// A go `basics.ValueDelta` map (`at`, then `bs` / `ui` only if nonzero).
    fn mp_value_delta(action: u64, bytes: &[u8], uint: u64) -> rmpv::Value {
        let mut m = vec![(mp_str("at"), rmpv::Value::from(action))];
        if !bytes.is_empty() {
            m.push((mp_str("bs"), rmpv::Value::Binary(bytes.to_vec())));
        }
        if uint != 0 {
            m.push((mp_str("ui"), rmpv::Value::from(uint)));
        }
        rmpv::Value::Map(m)
    }

    fn mp_roundtrip(stx: &SignedTransaction) -> rmpv::Value {
        let bytes = rmp_serde::to_vec_named(stx).unwrap();
        rmpv::decode::read_value(&mut &bytes[..]).unwrap()
    }

    /// Issue #2178: go's `ConvertInnerTxn` (`daemon/algod/api/server/v2/utils.go`)
    /// renders an app call's `global-state-delta`, `local-state-delta`, `logs`
    /// and (recursively, each with its own deltas) `inner-txns` from
    /// `ApplyData.EvalDelta`; the zero-valued parts are omitted.
    #[test]
    fn simulate_txn_result_carries_eval_delta_logs_deltas_and_nested_inner_txns() {
        use algo_types::TxnType;
        use base64::Engine as _;
        let b64 = |s: &[u8]| base64::engine::general_purpose::STANDARD.encode(s);

        let mut outer = SignedTransaction::default();
        outer.txn.txn_type = TxnType::Appl;
        outer.txn.sender = Address([1u8; 32]);
        outer.txn.accounts = Some(vec![Address([2u8; 32])]);

        // Innermost app call: logs and a global delta of its own.
        let mut grandchild = SignedTransaction::default();
        grandchild.txn.txn_type = TxnType::Appl;
        grandchild.txn.sender = Address([4u8; 32]);
        grandchild.eval_delta = Some(rmpv::Value::Map(vec![
            (
                mp_str("gd"),
                rmpv::Value::Map(vec![(mp_str("gk"), mp_value_delta(2, b"", 9))]),
            ),
            (
                mp_str("lg"),
                rmpv::Value::Array(vec![rmpv::Value::Binary(b"deep".to_vec())]),
            ),
        ]));

        // Inner app call: a local delta for its sender and the grandchild.
        let mut child = SignedTransaction::default();
        child.txn.txn_type = TxnType::Appl;
        child.txn.sender = Address([3u8; 32]);
        child.apply_data_application_id = 555;
        child.eval_delta = Some(rmpv::Value::Map(vec![
            (
                mp_str("ld"),
                rmpv::Value::Map(vec![(
                    rmpv::Value::from(0u64),
                    rmpv::Value::Map(vec![(mp_str("lk"), mp_value_delta(1, b"v", 0))]),
                )]),
            ),
            (
                mp_str("itx"),
                rmpv::Value::Array(vec![mp_roundtrip(&grandchild)]),
            ),
        ]));

        let eval_delta = rmpv::Value::Map(vec![
            (
                mp_str("gd"),
                rmpv::Value::Map(vec![
                    (mp_str("cnt"), mp_value_delta(2, b"", 42)),
                    (mp_str("gone"), mp_value_delta(3, b"", 0)),
                ]),
            ),
            (
                mp_str("ld"),
                rmpv::Value::Map(vec![(
                    rmpv::Value::from(1u64),
                    rmpv::Value::Map(vec![(mp_str("bal"), mp_value_delta(2, b"", 7))]),
                )]),
            ),
            (
                mp_str("lg"),
                rmpv::Value::Array(vec![
                    rmpv::Value::Binary(b"hello".to_vec()),
                    rmpv::Value::Binary(b"world".to_vec()),
                ]),
            ),
            (
                mp_str("itx"),
                rmpv::Value::Array(vec![mp_roundtrip(&child)]),
            ),
        ]);
        let result = TxnResult {
            txn: Some(outer),
            apply_data: Some(algo_ledger::apply::ApplyData {
                eval_delta: Some(eval_delta),
                ..Default::default()
            }),
            ..Default::default()
        };
        let json = serde_json::to_value(AlgodNodeInterface::txn_result_to_model(result).txn_result)
            .unwrap();

        assert_eq!(
            json["global-state-delta"],
            serde_json::json!([
                {"key": b64(b"cnt"), "value": {"action": 2, "uint": 42}},
                {"key": b64(b"gone"), "value": {"action": 3}},
            ])
        );
        assert_eq!(
            json["local-state-delta"],
            serde_json::json!([{
                "address": Address([2u8; 32]).to_string(),
                "delta": [{"key": b64(b"bal"), "value": {"action": 2, "uint": 7}}],
            }])
        );
        assert_eq!(
            json["logs"],
            serde_json::json!([b64(b"hello"), b64(b"world")])
        );
        let inner = &json["inner-txns"][0];
        assert_eq!(inner["application-index"], 555);
        assert_eq!(
            inner["local-state-delta"],
            serde_json::json!([{
                "address": Address([3u8; 32]).to_string(),
                "delta": [{"key": b64(b"lk"), "value": {"action": 1, "bytes": b64(b"v")}}],
            }])
        );
        assert!(inner.get("global-state-delta").is_none());
        let deep = &inner["inner-txns"][0];
        assert_eq!(deep["logs"], serde_json::json!([b64(b"deep")]));
        assert_eq!(
            deep["global-state-delta"],
            serde_json::json!([{"key": b64(b"gk"), "value": {"action": 2, "uint": 9}}])
        );
        assert!(deep.get("inner-txns").is_none());
    }

    /// The simulate JSON `txn-result` of one app call run by the real
    /// [`Simulator`] against an app whose approval AND clear-state programs are
    /// `program` (TEAL), plus the group's failure message. `clear_state` makes
    /// the call a ClearState from an opted-in account.
    fn simulate_app_call_json(program: &str, clear_state: bool) -> (serde_json::Value, bool) {
        use algo_ledger::apply::pool_fixtures::{funded_simulation_state, TEST_GENESIS_HASH};
        let sender = Address([0xAA; 32]);
        let mut state = funded_simulation_state();
        state.fee_sink = Address([0xFE; 32]);
        state.protocol = algo_types::consensus::CONSENSUS_V41.to_string();
        state.set_account(
            &sender,
            algo_types::AccountData {
                micro_algos: 10_000_000,
                total_apps_opted_in: u64::from(clear_state),
                ..Default::default()
            },
        );
        state.set_account(&Address([0xFE; 32]), algo_types::AccountData::default());
        let bytes = algo_avm::assembler::assemble_string(program)
            .expect("assemble")
            .program;
        state.set_app_params(
            100,
            algo_types::AppParams {
                creator: sender,
                approval_program: bytes.clone(),
                clear_state_program: bytes,
                global_state_schema: algo_types::StateSchema {
                    num_uint: 1,
                    num_byte_slice: 0,
                },
                ..Default::default()
            },
        );
        if clear_state {
            state.app_local_states.insert(
                (sender, 100),
                algo_types::AppLocalState {
                    schema: Default::default(),
                    key_value: Default::default(),
                },
            );
        }
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = algo_types::TxnType::Appl;
        stx.txn.sender = sender;
        stx.txn.fee = 1000;
        stx.txn.last_valid = Round(1000);
        stx.txn.application_id = 100;
        stx.txn.on_completion = if clear_state { 3 } else { 0 };
        stx.txn.genesis_hash = TEST_GENESIS_HASH;
        let result = Simulator::new(&mut state)
            .simulate(SimulationRequest {
                txn_groups: vec![vec![stx]],
                allow_empty_signatures: true,
                ..Default::default()
            })
            .expect("simulate");
        let failed = result.txn_groups[0].failure_message.is_some();
        let response = AlgodNodeInterface::build_simulate_response(result);
        let json = serde_json::to_value(&response).unwrap();
        (
            json["txn-groups"][0]["txn-results"][0]["txn-result"].clone(),
            failed,
        )
    }

    const LOG_PUT_THEN_ERR: &str = "#pragma version 8
byte \"lg\"
log
byte \"k\"
int 1
app_global_put
err
";

    /// A failing approval program reports the partial EvalDelta the simulator
    /// saved (go's `saveEvalDelta`): the log and global write made before `err`.
    #[test]
    fn simulate_failed_approval_program_reports_partial_eval_delta() {
        use base64::Engine as _;
        let (res, failed) = simulate_app_call_json(LOG_PUT_THEN_ERR, false);
        assert!(failed, "the approval program errors");
        let b64 = |s: &[u8]| base64::engine::general_purpose::STANDARD.encode(s);
        assert_eq!(res["logs"], serde_json::json!([b64(b"lg")]));
        assert_eq!(
            res["global-state-delta"],
            serde_json::json!([{"key": b64(b"k"), "value": {"action": 2, "uint": 1}}])
        );
    }

    /// CLAUDE.md "Simulation EvalDelta-on-Error Semantics": go swallows an
    /// erroring ClearState program, so its EvalDelta stays empty and the
    /// txn-result has no logs or deltas, unlike a failing approval program.
    #[test]
    fn simulate_erroring_clear_state_program_reports_no_eval_delta() {
        let (res, failed) = simulate_app_call_json(LOG_PUT_THEN_ERR, true);
        assert!(!failed, "a ClearState error never fails the group");
        for key in [
            "logs",
            "global-state-delta",
            "local-state-delta",
            "inner-txns",
        ] {
            assert!(res.get(key).is_none(), "{key} must be absent: {res}");
        }
    }

    /// Issue #2178 (msgpack): an inner transaction pays no fee of its own, and
    /// go's msgp encoder omits zero `fee`/`fv`/`lv`; the outer keeps its own.
    #[test]
    fn simulate_msgpack_inner_txn_omits_zero_fee_and_rounds() {
        let mut outer = SignedTransaction::default();
        outer.txn.txn_type = algo_types::TxnType::Appl;
        outer.txn.sender = Address([1u8; 32]);
        outer.txn.fee = 2000;
        outer.txn.first_valid = Round(5);
        outer.txn.last_valid = Round(1005);
        let mut inner = SignedTransaction::default();
        inner.txn.txn_type = algo_types::TxnType::Pay;
        inner.txn.sender = Address([2u8; 32]);
        let eval_delta = rmpv::Value::Map(vec![(
            mp_str("itx"),
            rmpv::Value::Array(vec![mp_roundtrip(&inner)]),
        )]);
        let result = TxnResult {
            txn: Some(outer),
            apply_data: Some(algo_ledger::apply::ApplyData {
                eval_delta: Some(eval_delta),
                ..Default::default()
            }),
            ..Default::default()
        };
        let model = AlgodNodeInterface::txn_result_to_model(result).txn_result;
        let bytes = algo_codec::to_vec_named_str_preserving(&model).expect("msgpack");
        let mp = rmpv::decode::read_value(&mut bytes.as_slice()).expect("decode");
        let outer_txn = mp_field(mp_field(&mp, "txn").unwrap(), "txn").unwrap();
        assert_eq!(
            mp_field(outer_txn, "fee").and_then(|v| v.as_u64()),
            Some(2000)
        );
        assert_eq!(mp_field(outer_txn, "fv").and_then(|v| v.as_u64()), Some(5));
        let inner_mp = &mp_field(&mp, "inner-txns").unwrap().as_array().unwrap()[0];
        let inner_txn = mp_field(mp_field(inner_mp, "txn").unwrap(), "txn").unwrap();
        for key in ["fee", "fv", "lv"] {
            assert!(
                mp_field(inner_txn, key).is_none(),
                "inner {key} must be omitted"
            );
        }
        assert!(mp_field(inner_txn, "snd").is_some());
    }

    #[test]
    fn simulate_txn_result_without_apply_data_or_with_zeros_omits_rewards() {
        let none = AlgodNodeInterface::txn_result_to_model(TxnResult::default()).txn_result;
        assert_eq!(none.sender_rewards, None);
        let zeros = AlgodNodeInterface::txn_result_to_model(TxnResult {
            apply_data: Some(Default::default()),
            ..Default::default()
        })
        .txn_result;
        assert_eq!(zeros.sender_rewards, None);
        assert_eq!(zeros.closing_amount, None);
    }

    /// The value under string key `key` of a msgpack map.
    fn mp_field<'a>(v: &'a rmpv::Value, key: &str) -> Option<&'a rmpv::Value> {
        v.as_map()?
            .iter()
            .find(|(k, _)| k.as_str() == Some(key))
            .map(|(_, val)| val)
    }

    /// Issue #2161, engine to wire: run the real [`Simulator`] on the ledger
    /// go simulated in `tools/simulate-rewards-oracle` (a nonzero rewards
    /// rate, so the senders have pending rewards) and check that the REST
    /// response carries go's `sender-rewards` / `receiver-rewards` /
    /// `close-rewards` / `closing-amount` / `application-index` for every
    /// transaction, in JSON and in msgpack, and omits go's zeros.
    #[test]
    fn simulate_response_reports_go_oracle_rewards_in_json_and_msgpack() {
        use base64::Engine as _;
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../crates/core/algo-ledger/tests/fixtures/simulate_rewards/oracle.json");
        let o: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).expect("oracle fixture"))
                .expect("oracle json");
        let b64 = |v: &serde_json::Value| {
            base64::engine::general_purpose::STANDARD
                .decode(v.as_str().expect("string"))
                .expect("base64")
        };
        let addr = |v: &serde_json::Value| Address(b64(v).try_into().expect("32 bytes"));
        let num = |v: &serde_json::Value| v.as_u64().expect("u64");

        let mut state = algo_ledger::LedgerState::new();
        let protocol = o["protocol"].as_str().unwrap().to_string();
        state.protocol = protocol.clone();
        state.genesis_id = o["genesis_id"].as_str().unwrap().to_string();
        state.genesis_hash = b64(&o["genesis_hash"]).try_into().expect("hash");
        state.current_round = num(&o["round"]).into();
        state.txn_counter = num(&o["txn_counter"]);
        state.fee_sink = addr(&o["fee_sink"]);
        state.rewards_pool = addr(&o["rewards_pool"]);
        let rs = &o["rewards_state"];
        state.rewards_level = num(&rs["rewards_level"]);
        state.rewards_rate = num(&rs["rewards_rate"]);
        state.rewards_residue = num(&rs["rewards_residue"]);
        state.rewards_recalculation_round = num(&rs["rewards_recalculation_round"]);
        state
            .put_block(num(&o["round"]), &protocol, &b64(&o["prev_header"]), &[])
            .expect("latest header");
        for a in o["accounts"].as_array().unwrap() {
            let status = match a["status"].as_str().unwrap() {
                "Online" => algo_types::AccountStatus::Online,
                "Offline" => algo_types::AccountStatus::Offline,
                _ => algo_types::AccountStatus::NotParticipating,
            };
            state.set_account(
                &addr(&a["addr"]),
                algo_types::AccountData {
                    status,
                    micro_algos: num(&a["micro_algos"]),
                    rewards_base: num(&a["rewards_base"]),
                    rewarded_micro_algos: num(&a["rewarded_micro_algos"]),
                    ..Default::default()
                },
            );
        }
        let group = algo_codec::decode_signed_txn_stream(&b64(&o["group_msgpack"])).expect("group");

        let result = Simulator::new(&mut state)
            .simulate(SimulationRequest {
                txn_groups: vec![group],
                allow_empty_signatures: true,
                ..Default::default()
            })
            .expect("simulate");
        let response = AlgodNodeInterface::build_simulate_response(result);
        let json = serde_json::to_value(&response).expect("json");
        let bytes = algo_codec::to_vec_named_str_preserving(&response).expect("msgpack");
        let mp = rmpv::decode::read_value(&mut bytes.as_slice()).expect("decode msgpack");

        let want = o["txns"].as_array().unwrap();
        let results = json["txn-groups"][0]["txn-results"].as_array().unwrap();
        assert_eq!(results.len(), want.len());
        let mp_group = &mp_field(&mp, "txn-groups").unwrap().as_array().unwrap()[0];
        let mp_results = mp_field(mp_group, "txn-results")
            .unwrap()
            .as_array()
            .unwrap();
        let mut saw_sender_rewards = false;
        for (i, w) in want.iter().enumerate() {
            let tr = &results[i]["txn-result"];
            let mtr = mp_field(&mp_results[i], "txn-result").unwrap();
            for (key, field) in [
                ("sender-rewards", "sender_rewards"),
                ("receiver-rewards", "receiver_rewards"),
                ("close-rewards", "close_rewards"),
                ("closing-amount", "closing_amount"),
                ("application-index", "application_id"),
            ] {
                let expected = num(&w[field]);
                if expected == 0 {
                    assert!(tr.get(key).is_none(), "txn {i} json {key} must be omitted");
                    assert!(
                        mp_field(mtr, key).is_none(),
                        "txn {i} msgpack {key} must be omitted"
                    );
                } else {
                    assert_eq!(tr[key], expected, "txn {i} json {key}");
                    let got = mp_field(mtr, key)
                        .unwrap_or_else(|| panic!("txn {i} msgpack {key} missing"));
                    assert_eq!(got.as_u64(), Some(expected), "txn {i} msgpack {key}");
                }
            }
            saw_sender_rewards |= num(&w["sender_rewards"]) != 0;
            assert!(tr.get("confirmed-round").is_none());
            assert!(mp_field(mtr, "confirmed-round").is_none());
        }
        assert!(
            saw_sender_rewards,
            "the oracle scenario has pending sender rewards"
        );
    }

    #[test]
    fn build_simulate_response_wires_fee_usage_reporting() {
        // Issue #671: per-txn `fees-paid` and per-group `group-usage`/
        // `group-fees-paid` must be threaded from the simulation engine's
        // trace fields into the REST response, and omitted only when zero.
        let txn = SignedTransaction::default();
        let group = TxnGroupResult {
            txn_results: vec![TxnResult {
                txn: Some(txn.clone()),
                fees_paid: 3000,
                ..Default::default()
            }],
            failure_message: None,
            failed_at: None,
            app_budget_added: 0,
            app_budget_consumed: 0,
            unnamed_resources_accessed: None,
            group_usage: 2_000_000,
            group_fees_paid: 3000,
        };
        let result = SimulationResult {
            version: 2,
            last_round: Round(1000),
            txn_groups: vec![group],
            eval_overrides: Default::default(),
            trace_config: Default::default(),
            initial_states: None,
        };

        let response = AlgodNodeInterface::build_simulate_response(result);
        let group = &response.txn_groups[0];
        assert_eq!(group.group_usage, Some(2_000_000));
        assert_eq!(group.group_fees_paid, Some(3000));
        assert_eq!(group.txn_results[0].fees_paid, Some(3000));
    }

    #[test]
    fn build_simulate_response_propagates_failure_message_and_path() {
        let result = SimulationResult {
            version: 2,
            last_round: Round(10),
            txn_groups: vec![TxnGroupResult {
                txn_results: vec![TxnResult {
                    txn: Some(SignedTransaction::default()),
                    ..Default::default()
                }],
                failure_message: Some("rejected: bad fee".into()),
                failed_at: Some(vec![0, 1]),
                app_budget_added: 0,
                app_budget_consumed: 0,
                unnamed_resources_accessed: None,
                group_usage: 0,
                group_fees_paid: 0,
            }],
            eval_overrides: Default::default(),
            trace_config: Default::default(),
            initial_states: None,
        };

        let response = AlgodNodeInterface::build_simulate_response(result);
        let group = &response.txn_groups[0];
        assert_eq!(group.failure_message.as_deref(), Some("rejected: bad fee"));
        assert_eq!(group.failed_at.as_deref(), Some(&[0u64, 1u64][..]));
        // Zero-valued budget counters collapse to None.
        assert!(group.app_budget_added.is_none());
        assert!(group.app_budget_consumed.is_none());
        assert!(group.group_usage.is_none());
        assert!(group.group_fees_paid.is_none());
    }

    #[test]
    fn map_simulator_error_routes_invalid_request_to_bad_request_and_others_to_internal() {
        use algo_ledger::simulation::{EvalFailureError, InvalidRequestError};

        // Invalid-request routes to BadRequest (→ 400) so the REST
        // handler surfaces client-side mistakes correctly.
        let invalid = AlgodNodeInterface::map_simulator_error(SimulatorError::InvalidRequest(
            InvalidRequestError {
                message: "no groups".into(),
            },
        ));
        match invalid {
            NodeError::BadRequest(m) => {
                assert_eq!(m, "no groups")
            }
            other => panic!("expected BadRequest, got {other:?}"),
        }

        // Issue #1969: go's batch verifier text is the whole message.
        let bad_sig = AlgodNodeInterface::map_simulator_error(SimulatorError::InvalidRequest(
            InvalidRequestError {
                message: algo_error::BATCH_HAS_FAILED_SIGS.into(),
            },
        ));
        match bad_sig {
            NodeError::BadRequest(m) => {
                assert_eq!(m, "At least one signature didn't pass verification")
            }
            other => panic!("expected BadRequest, got {other:?}"),
        }

        // Eval failures stay on Internal (→ 500); the simulator normally
        // carries eval failures inside the result rather than raising
        // this variant, so this branch is for pre-execution checks.
        let eval = AlgodNodeInterface::map_simulator_error(SimulatorError::EvalFailure(
            EvalFailureError {
                message: "budget exceeded".into(),
                failed_at: vec![0],
            },
        ));
        match eval {
            NodeError::Internal(m) => {
                assert!(m.starts_with("simulate: eval failure: "))
            }
            other => panic!("expected Internal, got {other:?}"),
        }

        // Internal errors (ledger read failures, etc.) stay on Internal.
        let internal = AlgodNodeInterface::map_simulator_error(SimulatorError::Internal(
            algo_error::AlgoError::Ledger {
                message: "disk oops".into(),
            },
        ));
        match internal {
            NodeError::Internal(m) => assert!(m.starts_with("simulate: internal: ")),
            other => panic!("expected Internal, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn lock_ledger_surfaces_poisoned_mutex_as_internal_error() {
        // Poison the ledger mutex by panicking while a guard is held,
        // then confirm every `Result`-returning adapter method surfaces
        // `NodeError::Internal` with the poison message instead of
        // propagating the panic into subsequent callers (which is what
        // `expect("ledger lock poisoned")` used to do).
        let ledger_arc = Arc::new(Mutex::new(
            crate::commands::test_support::funded_sqlite_ledger(),
        ));
        // Poison by panicking inside a lock scope. `catch_unwind` keeps
        // the panic from escaping into the test harness.
        let poison_target = Arc::clone(&ledger_arc);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _guard = poison_target.lock().expect("initial lock");
            panic!("simulated panic while holding ledger lock");
        }));
        assert!(
            ledger_arc.is_poisoned(),
            "test harness failed to poison the ledger mutex"
        );

        let adapter = AlgodNodeInterface::new(
            ledger_arc,
            NodeInterfaceConfig {
                genesis_id: "testnet-v1.0".into(),
                genesis_hash: Digest([0xAB; 32]),
                genesis_json: "{}".into(),
                build_version: build_version_fixture(),
                default_protocol: CONSENSUS_V41.into(),
            },
        );

        // Direct helper: poison surfaces as Internal, carrying the
        // method name so operators can trace which caller tripped the
        // cascade. `MutexGuard<SqliteLedger>` is not `Debug`, so we
        // destructure the error directly rather than printing the whole
        // `Result` in the panic message.
        let err = adapter
            .lock_ledger("probe")
            .err()
            .expect("poisoned lock should error");
        match err {
            NodeError::Internal(msg) => {
                assert!(
                    msg.starts_with("probe: ledger lock poisoned"),
                    "expected poison message, got {msg:?}"
                );
                assert!(
                    msg.contains("earlier operation panicked"),
                    "expected panic explanation, got {msg:?}"
                );
            }
            other => panic!("expected Internal(poisoned), got {other:?}"),
        }

        // Status preflight (the very path Codex flagged as cascading
        // into simulate) now returns Internal instead of panicking.
        match adapter.status().await {
            Err(NodeError::Internal(msg)) => {
                assert!(msg.starts_with("status: ledger lock poisoned"));
            }
            other => panic!("expected Internal from status(), got {other:?}"),
        }

        // simulate() itself surfaces the poison message without calling
        // into the simulator.
        let request = SimulateRequest {
            allow_empty_signatures: None,
            allow_more_logging: None,
            allow_unnamed_resources: None,
            exec_trace_config: None,
            extra_opcode_budget: None,
            fix_signers: None,
            round: None,
            txn_groups: Vec::new(),
            decoded_txn_groups: vec![vec![SignedTransaction::default()]],
        };
        match adapter.simulate(request).await {
            Err(NodeError::Internal(msg)) => {
                assert!(msg.starts_with("simulate: ledger lock poisoned"));
            }
            other => panic!("expected Internal from simulate(), got {other:?}"),
        }
    }

    #[tokio::test]
    async fn simulate_rejects_empty_txn_groups_as_bad_request() {
        // The simulator validates that the request contains at least one
        // transaction group. An empty request surfaces as
        // `SimulatorError::InvalidRequest`, which the adapter maps to
        // `NodeError::BadRequest` so the REST handler returns 400. This
        // exercises the full trait method without needing a populated
        // ledger.
        let adapter = make_adapter();
        let request = SimulateRequest {
            allow_empty_signatures: None,
            allow_more_logging: None,
            allow_unnamed_resources: None,
            exec_trace_config: None,
            extra_opcode_budget: None,
            fix_signers: None,
            round: None,
            txn_groups: Vec::new(),
            decoded_txn_groups: Vec::new(),
        };
        match adapter.simulate(request).await {
            Err(NodeError::BadRequest(msg)) => {
                // go's `Simulate` text, bare (issue #2451).
                assert_eq!(msg, "expected 1 transaction group, got 0");
            }
            other => panic!("expected BadRequest(invalid request), got {other:?}"),
        }
    }

    /// Issue #2470: every request-validation failure of `POST
    /// /v2/transactions/simulate` answers with go v5.1.1-stable's exact HTTP
    /// status and body. The expected responses come from go's own
    /// `Handlers.SimulateTransaction` over a real simulator
    /// (`tools/simulate-request-text-oracle`, re-checked in CI by
    /// `simulate-rewards-oracle.yml`); here the same request bytes go through
    /// the full REST router onto the real adapter and simulator.
    async fn simulate_request_responses_match_go(is_msgpack: bool, min_cases: usize) {
        use tower::ServiceExt;

        const FIXTURE: &str = include_str!(
            "../../../crates/node/algo-rest-api/tests/fixtures/simulate_request_texts.jsonl"
        );
        let router = algo_rest_api::router::build_router(
            Arc::new(make_adapter()),
            algo_rest_api::router::TokenConfig {
                api_token: "t".repeat(64),
                admin_token: "a".repeat(64),
                enable_experimental_api: false,
                disable_api_auth: true,
                enable_private_network_access_header: false,
            },
        );
        let mut cases = 0;
        let mut mismatches = Vec::new();
        for line in FIXTURE.lines().filter(|l| !l.trim().is_empty()) {
            let case: serde_json::Value = serde_json::from_str(line).expect("fixture line");
            let name = case["name"].as_str().expect("name");
            if name.starts_with("msgpack_") != is_msgpack {
                continue;
            }
            let mut body = hex::decode(case["body_hex"].as_str().expect("body_hex")).expect("hex");
            if let Some(pad_to) = case["pad_to"].as_u64() {
                body.resize(pad_to as usize, b' ');
            }
            let uri = match case["format"].as_str().unwrap_or_default() {
                "" => "/v2/transactions/simulate".to_string(),
                f => format!("/v2/transactions/simulate?format={f}"),
            };
            let request = axum::http::Request::builder()
                .method("POST")
                .uri(uri)
                .body(axum::body::Body::from(body))
                .expect("request");
            let response = router.clone().oneshot(request).await.expect("response");
            let status = response.status().as_u16();
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .expect("body");
            let got = (status, String::from_utf8_lossy(&bytes).into_owned());
            let want = (
                case["status"].as_u64().expect("status") as u16,
                case["response"].as_str().expect("response").to_string(),
            );
            if got != want {
                mismatches.push(format!("{name}: got {got:?}, go {want:?}"));
            }
            cases += 1;
        }
        assert!(cases >= min_cases, "fixture has {cases} cases");
        assert!(
            mismatches.is_empty(),
            "{} of {cases} cases differ from go:\n{}",
            mismatches.len(),
            mismatches.join("\n")
        );
    }

    /// The msgpack bodies (issue #2555): go v5.1.1 decodes them with the
    /// generated msgp decoder of `SimulateRequest`, texts and context path
    /// included, and checks the group count before any transaction.
    #[tokio::test]
    async fn simulate_msgpack_request_responses_match_go() {
        simulate_request_responses_match_go(true, 100).await;
    }

    /// The JSON bodies: go v5.1.1 decodes the request with each transaction
    /// as raw JSON first, checks the group count and size, then decodes each
    /// transaction on its own (positions relative to it).
    #[tokio::test]
    async fn simulate_json_request_responses_match_go() {
        simulate_request_responses_match_go(false, 400).await;
    }

    /// Build a simulate request with one dummy transaction and an
    /// exec-trace config asking for the basic trace.
    fn trace_simulate_request() -> SimulateRequest {
        SimulateRequest {
            allow_empty_signatures: Some(true),
            allow_more_logging: None,
            allow_unnamed_resources: None,
            exec_trace_config: Some(SimulateTraceConfig {
                enable: Some(true),
                stack_change: None,
                scratch_change: None,
                state_change: None,
            }),
            extra_opcode_budget: None,
            fix_signers: None,
            round: None,
            txn_groups: Vec::new(),
            decoded_txn_groups: vec![vec![algo_types::SignedTransaction::default()]],
        }
    }

    #[tokio::test]
    async fn simulate_trace_requires_developer_api() {
        // Without dev mode, `enable_developer_api()` is false, so the
        // simulator must reject a trace-enabled request with go's
        // `validateSimulateRequest` error, surfaced as a 400 by the
        // handler via `NodeError::BadRequest`.
        let adapter = make_adapter();
        match adapter.simulate(trace_simulate_request()).await {
            Err(NodeError::BadRequest(msg)) => {
                assert!(
                    msg.contains("EnableDeveloperAPI"),
                    "expected developer-API gating error, got {msg:?}"
                );
            }
            other => panic!("expected BadRequest(EnableDeveloperAPI ...), got {other:?}"),
        }
    }

    #[tokio::test]
    async fn simulate_trace_allowed_in_dev_mode() {
        // With dev mode on, `enable_developer_api()` is true and the
        // trace-enabled request must pass the developer-API gate. The
        // dummy transaction may still fail evaluation, but it must not
        // be rejected by the trace-config validation.
        let adapter = make_adapter().with_dev_mode();
        if let Err(NodeError::BadRequest(msg)) = adapter.simulate(trace_simulate_request()).await {
            assert!(
                !msg.contains("EnableDeveloperAPI"),
                "developer-API gate should be open in dev mode, got {msg:?}"
            );
        }
    }

    #[tokio::test]
    async fn get_block_hash_uses_header_path_and_matches_compute_block_digest() {
        // Round-trip: encode a Block's header both ways and confirm the
        // adapter's header-derived digest matches `algo_codec`'s
        // `compute_block_digest` (which hashes the canonical header encoded
        // from the full block). This guarantees the refactor from
        // "decode full block → compute_block_digest" to
        // "fetch header → block_digest_from_header" is hash-preserving.
        use algo_codec::{canonical_encode_block_header_from_block, compute_block_digest};
        use algo_types::{Block, Round};

        let block = Block {
            round: Round(5),
            current_protocol: CONSENSUS_V41.into(),
            ..Block::default()
        };

        // Populate the ledger with serde-encoded header/block bytes. We use
        // the codec's canonical header encoding for `hdrdata` because that's
        // what `SqliteLedger::get_block_header` decodes back. For `blkdata`
        // we use rmp_serde::to_vec_named, which Block::decode_from_reader
        // parses.
        let hdrdata = canonical_encode_block_header_from_block(&block);
        let blkdata = rmp_serde::to_vec_named(&block).expect("encode block");

        let ledger_arc = Arc::new(Mutex::new(
            crate::commands::test_support::funded_sqlite_ledger(),
        ));
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            ledger
                .put_block(5, CONSENSUS_V41, &hdrdata, &blkdata)
                .expect("put_block ok");
        }

        let adapter = adapter_with_ledger(ledger_arc);
        let hash = adapter
            .get_block_hash(5)
            .await
            .expect("get_block_hash ok")
            .expect("hash present for round 5");
        assert_eq!(hash, compute_block_digest(&block));
    }

    // ---- Participation key methods (TASK-265) ----

    /// Adapter with an in-memory participation store attached.
    fn adapter_with_part_store() -> AlgodNodeInterface {
        let store = ParticipationStore::open_in_memory().expect("in-memory part store");
        make_adapter().with_participation_store(Arc::new(Mutex::new(store)))
    }

    #[tokio::test]
    async fn participation_methods_not_implemented_without_store() {
        let adapter = make_adapter();
        // No store attached → every method reports NotImplemented (mirroring
        // go when no participation registry is configured).
        assert!(matches!(
            adapter.list_participation_keys().await,
            Err(NodeError::NotImplemented("list_participation_keys"))
        ));
        assert!(matches!(
            adapter.install_participation_key(vec![1, 2, 3]).await,
            Err(NodeError::NotImplemented("install_participation_key"))
        ));
        assert!(matches!(
            adapter
                .generate_participation_keys(Address([1u8; 32]), 1, 100, None)
                .await,
            Err(NodeError::NotImplemented("generate_participation_keys"))
        ));
    }

    #[tokio::test]
    async fn generate_list_get_remove_round_trip() {
        let adapter = adapter_with_part_store();
        let addr = Address([0x42; 32]);

        // Empty store lists nothing.
        assert!(adapter
            .list_participation_keys()
            .await
            .expect("list ok")
            .is_empty());

        // Generate installs a key and returns its id.
        let id = adapter
            .generate_participation_keys(addr, 1, 100, Some(10_000))
            .await
            .expect("generate ok");

        // List now returns exactly that key.
        let listed = adapter.list_participation_keys().await.expect("list ok");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].participation_id, id);
        assert_eq!(listed[0].account, addr);

        // Get by id returns the record.
        let got = adapter.get_participation_key(&id).await.expect("get ok");
        assert_eq!(got.participation_id, id);

        // Get on an unknown id is NotFound.
        let missing = ParticipationID([0xFF; 32]);
        assert!(matches!(
            adapter.get_participation_key(&missing).await,
            Err(NodeError::NotFound(_))
        ));

        // Remove deletes it; a second remove is NotFound.
        adapter
            .remove_participation_key(&id)
            .await
            .expect("remove ok");
        assert!(adapter
            .list_participation_keys()
            .await
            .expect("list ok")
            .is_empty());
        assert!(matches!(
            adapter.remove_participation_key(&id).await,
            Err(NodeError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn install_from_partkey_bytes_round_trip() {
        // Build a real partkey DB on disk, read its raw bytes, and install
        // them through the adapter (exercising the secure temp-file write +
        // restore_participation path).
        let addr = Address([0x5a; 32]);
        let dir = std::env::temp_dir().join(format!(
            "algod-rust-test-partkey.{}.{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let mut db = algo_ledger::erasable_db::ErasableDb::open(&dir).expect("open partkey db");
        let part = algo_ledger::participation::fill_db_with_participation_keys(
            &mut db,
            addr,
            Round(1),
            Round(100),
            10_000,
        )
        .expect("fill partkey db");
        let expected_id = part.id();
        db.close().expect("close db");
        let bytes = std::fs::read(&dir).expect("read partkey bytes");
        let _ = std::fs::remove_file(&dir);

        let adapter = adapter_with_part_store();
        let id = adapter
            .install_participation_key(bytes)
            .await
            .expect("install ok");
        assert_eq!(id, expected_id);

        let listed = adapter.list_participation_keys().await.expect("list ok");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].participation_id, id);
        assert_eq!(listed[0].account, addr);
    }

    #[tokio::test]
    async fn install_empty_partkey_is_rejected() {
        let adapter = adapter_with_part_store();
        let err = adapter
            .install_participation_key(Vec::new())
            .await
            .unwrap_err();
        assert!(matches!(err, NodeError::Internal(_)));
    }

    #[tokio::test]
    async fn generate_rejects_over_long_validity_window() {
        let adapter = adapter_with_part_store();
        // v41 MaxKeyregValidPeriod is 256*(1<<16)-1 = 16_777_215. A window
        // wider than that is rejected before any keygen (matches go's
        // FillDBWithParticipationKeys validity-period check).
        let err = adapter
            .generate_participation_keys(Address([0x09; 32]), 1, 1 + 16_777_216, None)
            .await
            .unwrap_err();
        match err {
            NodeError::Internal(msg) => assert!(
                msg.contains("the validity period for mss is too large"),
                "expected validity-period message, got {msg:?}"
            ),
            other => panic!("expected Internal(validity period), got {other:?}"),
        }
        // Nothing was persisted.
        assert!(adapter
            .list_participation_keys()
            .await
            .expect("list ok")
            .is_empty());
    }

    #[tokio::test]
    async fn duplicate_generate_is_rejected() {
        let adapter = adapter_with_part_store();
        let addr = Address([0x07; 32]);
        let store = adapter.part_store.clone().expect("store attached");

        // Generate one key, then re-insert the *same* participation directly
        // to force the UNIQUE(participationID) collision (regenerating would
        // produce fresh random keys with a different id).
        let part =
            Participation::generate(addr, Round(1), Round(100), 10_000, 256).expect("generate");
        let id = store.lock().expect("lock").insert(&part).expect("insert");
        assert_eq!(
            adapter
                .get_participation_key(&id)
                .await
                .expect("get")
                .participation_id,
            id
        );

        // Installing a partkey blob whose id already exists maps to the
        // duplicate-key error. Build a partkey DB for the same Participation.
        // (Covered indirectly: a second direct insert returns a constraint
        // error, which install maps to the duplicate message.)
        let err = store.lock().expect("lock").insert(&part).unwrap_err();
        assert!(matches!(
            &err,
            rusqlite::Error::SqliteFailure(ffi, _)
                if ffi.code == rusqlite::ErrorCode::ConstraintViolation
        ));
    }

    /// Parity with go-algorand's `TestCloseOnError`
    /// (`test/e2e-go/features/transactions/onlineStatusChange_test.go:154`):
    /// installing the identical partkey-DB blob a second time must fail
    /// with the exact message go's `Node.InstallParticipationKey` produces
    /// (`node/node.go:1014`, `"ParticipationRegistry: cannot register
    /// duplicate participation key"`) -- not merely surface *some* error, or
    /// crash, as the go test's comment ("check duplicate keys does not
    /// crash") specifically calls out.
    #[tokio::test]
    async fn install_participation_key_rejects_exact_duplicate() {
        let addr = Address([0x5b; 32]);
        let dir = std::env::temp_dir().join(format!(
            "algod-rust-test-partkey-dup.{}.{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let mut db = algo_ledger::erasable_db::ErasableDb::open(&dir).expect("open partkey db");
        algo_ledger::participation::fill_db_with_participation_keys(
            &mut db,
            addr,
            Round(1),
            Round(100),
            10_000,
        )
        .expect("fill partkey db");
        db.close().expect("close db");
        let bytes = std::fs::read(&dir).expect("read partkey bytes");
        let _ = std::fs::remove_file(&dir);

        let adapter = adapter_with_part_store();
        adapter
            .install_participation_key(bytes.clone())
            .await
            .expect("first install must succeed");

        let err = adapter
            .install_participation_key(bytes)
            .await
            .expect_err("re-installing the identical partkey must be rejected");
        match err {
            NodeError::Internal(msg) => assert!(
                msg.contains("cannot register duplicate participation key"),
                "expected go's exact duplicate-key wording, got {msg:?}"
            ),
            other => panic!("expected Internal(duplicate key), got {other:?}"),
        }

        // Exactly one copy is stored -- the duplicate attempt didn't crash
        // or corrupt the registry.
        assert_eq!(
            adapter
                .list_participation_keys()
                .await
                .expect("list ok")
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn append_participation_keys_refuses_unknown_id_and_missing_key() {
        let adapter = adapter_with_part_store();
        let id = ParticipationID([0x22; 32]);
        // One well-formed KeyRoundPair for an id that isn't installed: go's
        // public Registry.AppendKeys rejects it with ErrParticipationIDNotFound
        // (participationRegistry.go:750) and its handler answers 500.
        let mut signer = algo_consensus_crypto::merklesig::FalconSigner::default();
        signer.pk[0] = 0x01;
        let err = adapter
            .append_participation_keys(&id, vec![(256, Some(signer))])
            .await
            .unwrap_err();
        assert!(
            matches!(&err, NodeError::Internal(m) if m == "the participation ID was not found"),
            "{err:?}"
        );

        // go would take these: a pair of no key kills its write thread
        let err = adapter
            .append_participation_keys(&id, vec![(1, None)])
            .await
            .unwrap_err();
        assert!(matches!(err, NodeError::Internal(_)), "{err:?}");
    }

    // ---- Asset / app / box resource lookups (TASK-266) ----

    use algo_types::{
        AppLocalState, AppParams, AssetHolding, AssetParams, AssetParamsRecord, StateSchema,
    };

    /// Build an adapter over an in-memory ledger and hand back the shared
    /// ledger handle for direct state seeding via the `LedgerStore` setters.
    ///
    /// State is written through the store setters without driving a full
    /// apply/commit, so `acctrounds.acctbase` is never advanced and the
    /// lookups observe `last_round == 0` (the `unwrap_or(0)` empty-ledger
    /// path, mirroring `ledger.Latest()` on a freshly initialised ledger).
    /// The round plumbing through committed blocks is covered separately by
    /// the status/account-lookup tests.
    fn adapter_with_seedable_ledger() -> (AlgodNodeInterface, Arc<Mutex<SqliteLedger>>) {
        let ledger_arc = Arc::new(Mutex::new(
            crate::commands::test_support::funded_sqlite_ledger(),
        ));
        (adapter_with_ledger(Arc::clone(&ledger_arc)), ledger_arc)
    }

    fn asset_params_named(name: &str, total: u64) -> AssetParams {
        AssetParams {
            total,
            unit_name: name.as_bytes().to_vec(),
            ..AssetParams::default()
        }
    }

    fn app_params(creator: Address) -> AppParams {
        AppParams {
            creator,
            approval_program: vec![0x06],
            clear_state_program: vec![0x06],
            global_state: Default::default(),
            local_state_schema: StateSchema::default(),
            global_state_schema: StateSchema::default(),
            extra_program_pages: 0,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn lookup_asset_resource_reports_holding_and_creator_params() {
        let (adapter, ledger_arc) = adapter_with_seedable_ledger();
        let creator = Address([0x11; 32]);
        let holder = Address([0x22; 32]);
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            ledger.set_asset_params(
                7,
                AssetParamsRecord {
                    params: asset_params_named("AST", 1_000),
                    creator,
                },
            );
            // Creator opted into their own asset; a separate holder opted in too.
            ledger.set_asset_holding(
                &creator,
                7,
                AssetHolding {
                    amount: 400,
                    frozen: false,
                },
            );
            ledger.set_asset_holding(
                &holder,
                7,
                AssetHolding {
                    amount: 600,
                    frozen: true,
                },
            );
        }

        // Creator: holding + params present.
        let c = adapter
            .lookup_asset_resource(&creator, 7)
            .await
            .expect("creator lookup");
        assert_eq!(c.last_round, 0);
        assert_eq!(c.asset_holding.expect("holding").amount, 400);
        assert_eq!(c.asset_params.expect("params").total, 1_000);

        // Non-creator holder: holding present, params omitted.
        let h = adapter
            .lookup_asset_resource(&holder, 7)
            .await
            .expect("holder lookup");
        assert_eq!(h.asset_holding.expect("holding").amount, 600);
        assert!(h.asset_params.is_none());

        // Address with no holding: both None.
        let none = adapter
            .lookup_asset_resource(&Address([0x33; 32]), 7)
            .await
            .expect("absent lookup");
        assert!(none.asset_holding.is_none());
        assert!(none.asset_params.is_none());
    }

    #[tokio::test]
    async fn lookup_app_resource_reports_local_state_and_creator_params() {
        let (adapter, ledger_arc) = adapter_with_seedable_ledger();
        let creator = Address([0x44; 32]);
        let user = Address([0x55; 32]);
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            ledger.set_app_params(99, app_params(creator));
            ledger.set_app_local_state(
                &user,
                99,
                AppLocalState {
                    schema: StateSchema::default(),
                    key_value: Default::default(),
                },
            );
        }

        // Creator: params present, no local state (didn't opt in).
        let c = adapter
            .lookup_app_resource(&creator, 99)
            .await
            .expect("creator lookup");
        assert_eq!(c.last_round, 0);
        assert!(c.app_params.is_some());
        assert!(c.app_local_state.is_none());

        // Opted-in user: local state present, params omitted.
        let u = adapter
            .lookup_app_resource(&user, 99)
            .await
            .expect("user lookup");
        assert!(u.app_local_state.is_some());
        assert!(u.app_params.is_none());
    }

    #[tokio::test]
    async fn lookup_application_and_asset_by_id_resolve_creator() {
        let (adapter, ledger_arc) = adapter_with_seedable_ledger();
        let app_creator = Address([0x66; 32]);
        let asset_creator = Address([0x77; 32]);
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            ledger.set_app_params(123, app_params(app_creator));
            ledger.set_asset_params(
                456,
                AssetParamsRecord {
                    params: asset_params_named("ZZZ", 42),
                    creator: asset_creator,
                },
            );
        }

        let app = adapter.lookup_application(123).await.expect("app lookup");
        assert_eq!(app.creator, app_creator);
        assert!(app.app_params.is_some());
        assert_eq!(app.last_round, 0);

        let asset = adapter.lookup_asset_by_id(456).await.expect("asset lookup");
        assert_eq!(asset.creator, asset_creator);
        assert_eq!(asset.asset_params.expect("params").unit_name, b"ZZZ");

        // Missing app/asset → None params and zero-address creator (handler
        // maps that to 404).
        let missing_app = adapter.lookup_application(999).await.expect("missing app");
        assert!(missing_app.app_params.is_none());
        assert!(missing_app.creator.is_zero());
        let missing_asset = adapter
            .lookup_asset_by_id(999)
            .await
            .expect("missing asset");
        assert!(missing_asset.asset_params.is_none());
        assert!(missing_asset.creator.is_zero());
    }

    #[tokio::test]
    async fn lookup_assets_paginates_and_marks_creator() {
        let (adapter, ledger_arc) = adapter_with_seedable_ledger();
        let addr = Address([0x88; 32]);
        let other_creator = Address([0x99; 32]);
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            // Opt into assets 10, 20, 30. The account created asset 20; asset
            // 30 is created by someone else; asset 10 has no creator (deleted).
            for aid in [10u64, 20, 30] {
                ledger.set_asset_holding(
                    &addr,
                    aid,
                    AssetHolding {
                        amount: aid,
                        frozen: false,
                    },
                );
            }
            ledger.set_asset_params(
                20,
                AssetParamsRecord {
                    params: asset_params_named("MID", 20),
                    creator: addr,
                },
            );
            ledger.set_asset_params(
                30,
                AssetParamsRecord {
                    params: asset_params_named("OTH", 30),
                    creator: other_creator,
                },
            );
        }

        // Full listing, ascending by asset id.
        let (all, round) = adapter
            .lookup_assets(&addr, 0, 100)
            .await
            .expect("all assets");
        assert_eq!(round, 0);
        let ids: Vec<u64> = all.iter().map(|r| r.asset_id).collect();
        assert_eq!(ids, vec![10, 20, 30]);
        // Asset 20 (self-created): creator is self + params present.
        let mid = all.iter().find(|r| r.asset_id == 20).expect("asset 20");
        assert_eq!(mid.creator, addr);
        assert!(mid.asset_params.is_some());
        // Asset 30 (created by another account): a non-creator holder still
        // gets the resolved creator + params, matching go's LookupLimitedResources.
        let other = all.iter().find(|r| r.asset_id == 30).expect("asset 30");
        assert_eq!(other.creator, other_creator);
        assert_eq!(
            other.asset_params.as_ref().expect("params").unit_name,
            b"OTH"
        );
        // Asset 10 (no creator / deleted): zero creator, params omitted.
        let first = all.iter().find(|r| r.asset_id == 10).expect("asset 10");
        assert!(first.creator.is_zero());
        assert!(first.asset_params.is_none());

        // asset_id_gt filter: only ids strictly greater than 10.
        let (gt, _) = adapter.lookup_assets(&addr, 10, 100).await.expect("gt 10");
        assert_eq!(
            gt.iter().map(|r| r.asset_id).collect::<Vec<_>>(),
            vec![20, 30]
        );

        // limit cap: request 2 (handler asks for limit+1 to detect more).
        let (capped, _) = adapter.lookup_assets(&addr, 0, 2).await.expect("limit 2");
        assert_eq!(capped.len(), 2);
        assert_eq!(capped[0].asset_id, 10);
        assert_eq!(capped[1].asset_id, 20);
    }

    /// Issue #506: go-algorand v4.6.0-stable's `LookupAssets` merges a
    /// several-rounds-deep in-memory delta cache (`accountUpdates.deltas`)
    /// on top of the persisted SQLite state so a just-committed round is
    /// visible before that delta flushes to disk. algod-rust has no such
    /// staging layer: `apply_block_caching_delta` writes directly into the
    /// same SQLite connection inside the `begin_block`/`commit_block`
    /// transaction, and `lookup_assets` reads through the very same
    /// `Arc<Mutex<SqliteLedger>>` REST handlers and block application both
    /// lock — so a REST read can only ever observe either the pre-block or
    /// the fully-committed post-block state, never something in between,
    /// and there is no round of lag after `commit_block` returns. This
    /// pins that real-time-by-construction behavior: add, modify, and
    /// remove an asset holding across three separate committed blocks and
    /// assert each change is visible immediately after that block's
    /// `commit_block()`, with `lookup_assets`'s returned round tracking
    /// each commit exactly (no staleness, no extra round of delay).
    #[tokio::test]
    async fn lookup_assets_reflects_each_committed_block_immediately() {
        let (adapter, ledger_arc) = adapter_with_seedable_ledger();
        let addr = Address([0xAB; 32]);
        const ASSET_ID: u64 = 77;

        // Round 1: opt in / add a holding.
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            ledger.begin_block().expect("begin_block r1");
            ledger.set_asset_holding(
                &addr,
                ASSET_ID,
                AssetHolding {
                    amount: 100,
                    frozen: false,
                },
            );
            ledger.set_current_round(Round(1));
            ledger.commit_block().expect("commit_block r1");
        }
        let (after_add, round) = adapter
            .lookup_assets(&addr, 0, 100)
            .await
            .expect("lookup after add");
        assert_eq!(round, 1, "lookup round must track the just-committed round");
        assert_eq!(after_add.len(), 1);
        assert_eq!(
            after_add[0]
                .asset_holding
                .as_ref()
                .expect("holding present")
                .amount,
            100
        );

        // Round 2: modify the amount.
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            ledger.begin_block().expect("begin_block r2");
            ledger.set_asset_holding(
                &addr,
                ASSET_ID,
                AssetHolding {
                    amount: 55,
                    frozen: false,
                },
            );
            ledger.set_current_round(Round(2));
            ledger.commit_block().expect("commit_block r2");
        }
        let (after_modify, round) = adapter
            .lookup_assets(&addr, 0, 100)
            .await
            .expect("lookup after modify");
        assert_eq!(round, 2);
        assert_eq!(
            after_modify[0]
                .asset_holding
                .as_ref()
                .expect("holding present")
                .amount,
            55,
            "modified amount must be visible immediately after commit_block, not lagged"
        );

        // Round 3: close out / remove the holding entirely.
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            ledger.begin_block().expect("begin_block r3");
            ledger.remove_asset_holding(&addr, ASSET_ID);
            ledger.set_current_round(Round(3));
            ledger.commit_block().expect("commit_block r3");
        }
        let (after_remove, round) = adapter
            .lookup_assets(&addr, 0, 100)
            .await
            .expect("lookup after remove");
        assert_eq!(round, 3);
        assert!(
            after_remove.is_empty(),
            "removed holding must disappear immediately after commit_block, not lagged: {after_remove:?}"
        );
    }

    /// Issue #506 correctness rule 2 ("no phantom holdings"): an address
    /// that created an asset but has stripped its own holding (a
    /// params-only resource row — `has_ownership && !has_holding`) must
    /// never surface a synthesized/fabricated `AssetHolding` for that
    /// asset in its own `lookup_assets` listing. Mirrors go-algorand's
    /// `ledger/acctupdates.go` `lookupAssetResources`, whose handler
    /// (`daemon/algod/api/server/v2/handlers.go` `AccountAssetsInformation`)
    /// also drops any record with a nil `AssetHolding` — algod-rust's
    /// `asset_holdings_for_addr` (the sole source `lookup_assets` reads
    /// from) already gates on `meta.has_holding`, so a params-only row is
    /// structurally excluded rather than defaulted to a zero/fabricated
    /// holding. This test pins that behavior with a realistic sequence:
    /// create the asset (giving the creator an implicit holding, as
    /// go-algorand's ASA semantics do), then strip just the holding via
    /// `remove_asset_holding` (which correctly keeps the params-only row
    /// per its own "merge vs delete" branch), leaving a genuine
    /// "creator who never holds" row.
    #[tokio::test]
    async fn lookup_assets_never_synthesizes_a_holding_for_a_params_only_row() {
        let (adapter, ledger_arc) = adapter_with_seedable_ledger();
        let creator = Address([0xCD; 32]);
        const ASSET_ID: u64 = 88;
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            // Creator implicitly holds the asset at creation...
            ledger.set_asset_holding(
                &creator,
                ASSET_ID,
                AssetHolding {
                    amount: 1_000,
                    frozen: false,
                },
            );
            ledger.set_asset_params(
                ASSET_ID,
                AssetParamsRecord {
                    params: asset_params_named("PRM", 1_000),
                    creator,
                },
            );
            // ...then closes out its own holding (transfers the full
            // balance away), leaving a params-only resource row.
            ledger.remove_asset_holding(&creator, ASSET_ID);
        }

        let (records, _) = adapter
            .lookup_assets(&creator, 0, 100)
            .await
            .expect("lookup creator with no holding");
        assert!(
            records.is_empty(),
            "a params-only row must never appear as a synthesized holding: {records:?}"
        );

        // Sanity: the params-only row genuinely exists (via the
        // creator-resources accessor), confirming this isn't testing an
        // empty ledger — `lookup_assets` deliberately excludes it.
        let ledger = ledger_arc.lock().expect("ledger lock");
        let created = ledger.created_assets_for_addr(&creator);
        assert_eq!(created.len(), 1);
        assert_eq!(created[0].0, ASSET_ID);
    }

    /// Issue #506 correctness rule 1 ("deletion counting"): removing one
    /// account's holding must not create a gap or an off-by-one in
    /// another still-held asset's pagination. go-algorand's
    /// `lookupAssetResources` needs an explicit `numDeltaDeleted`
    /// over-fetch to compensate for deletions shrinking a DB page pulled
    /// from a stale delta-relative offset; algod-rust has no separate
    /// delta source to go stale against — `asset_holdings_for_addr` is
    /// queried fresh on every call — so this pins the *outcome* the go
    /// bugfix protects: a deleted holding is excluded and the surviving
    /// holdings paginate contiguously with a correct `next_token`,
    /// whether the deletion was a full row delete (holding only, no
    /// params) or a params-only-retaining strip (holding cleared, params
    /// kept — same accounting either way, since only the holding flag
    /// governs list membership).
    #[tokio::test]
    async fn lookup_assets_pagination_has_no_gap_after_a_deletion() {
        let (adapter, ledger_arc) = adapter_with_seedable_ledger();
        let addr = Address([0xEE; 32]);
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            for aid in [10u64, 20, 30, 40] {
                ledger.set_asset_holding(
                    &addr,
                    aid,
                    AssetHolding {
                        amount: aid,
                        frozen: false,
                    },
                );
            }
            // Full deletion (holding only, no params — the row is dropped
            // entirely by `remove_asset_holding`).
            ledger.remove_asset_holding(&addr, 20);
        }

        // A page of 2 starting from the top must be exactly the two
        // still-existing lowest ids, not [10, <gap>] or missing 30.
        let (page, _) = adapter
            .lookup_assets(&addr, 0, 2)
            .await
            .expect("page after deletion");
        assert_eq!(
            page.iter().map(|r| r.asset_id).collect::<Vec<_>>(),
            vec![10, 30],
            "deleted id 20 must not leave a short/gapped page: {page:?}"
        );

        // Full listing confirms no undercount: exactly the three
        // survivors, in order.
        let (all, _) = adapter
            .lookup_assets(&addr, 0, 100)
            .await
            .expect("full listing after deletion");
        assert_eq!(
            all.iter().map(|r| r.asset_id).collect::<Vec<_>>(),
            vec![10, 30, 40]
        );
    }

    /// Issue #506 correctness rule 3, mirroring go-algorand's
    /// `TestLookupAssetResourcesEmptyPageDoesNotError`
    /// (`../go-algorand/ledger/acctdeltas_test.go`): looking up an address
    /// with zero asset holdings on a freshly-initialized ledger (no
    /// committed round yet) must return a valid empty page at round 0,
    /// not an error.
    #[tokio::test]
    async fn lookup_assets_empty_page_on_fresh_ledger_does_not_error() {
        let (adapter, _ledger_arc) = adapter_with_seedable_ledger();
        let addr = Address([0x5A; 32]);

        let (records, round) = adapter
            .lookup_assets(&addr, 0, 100)
            .await
            .expect("empty page must not error");
        assert_eq!(round, 0);
        assert!(records.is_empty());
    }

    // ---- Application resource pagination (issue #505) ----

    /// Issue #505: mirrors #506's `lookup_assets_reflects_each_committed_
    /// block_immediately` for `lookup_applications` — algod-rust has no
    /// in-memory delta cache (see that test's doc comment for the full
    /// architectural rationale), so a REST read can only ever observe the
    /// pre-block or fully-committed post-block state. This pins that: opt
    /// in / modify / close-out an app's local state across three separate
    /// committed blocks and assert each change is visible immediately
    /// after that block's `commit_block()`, with the returned round
    /// tracking each commit exactly.
    #[tokio::test]
    async fn lookup_applications_reflects_each_committed_block_immediately() {
        let (adapter, ledger_arc) = adapter_with_seedable_ledger();
        let addr = Address([0xAB; 32]);
        const APP_ID: u64 = 77;

        // Round 1: opt in.
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            ledger.begin_block().expect("begin_block r1");
            ledger.set_app_local_state(
                &addr,
                APP_ID,
                AppLocalState {
                    schema: StateSchema::default(),
                    key_value: Default::default(),
                },
            );
            ledger.set_current_round(Round(1));
            ledger.commit_block().expect("commit_block r1");
        }
        let (after_add, round) = adapter
            .lookup_applications(&addr, 0, 100, true)
            .await
            .expect("lookup after add");
        assert_eq!(round, 1, "lookup round must track the just-committed round");
        assert_eq!(after_add.len(), 1);
        assert!(after_add[0].app_local_state.is_some());

        // Round 2: close out the local state entirely (no params row
        // remains, since `addr` never created this app).
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            ledger.begin_block().expect("begin_block r2");
            ledger.remove_app_local_state(&addr, APP_ID);
            ledger.set_current_round(Round(2));
            ledger.commit_block().expect("commit_block r2");
        }
        let (after_remove, round) = adapter
            .lookup_applications(&addr, 0, 100, true)
            .await
            .expect("lookup after remove");
        assert_eq!(round, 2);
        assert!(
            after_remove.is_empty(),
            "closed-out local state must disappear immediately after commit_block, not lagged: {after_remove:?}"
        );
    }

    /// Issue #505 correctness rule 2 ("no phantom local state"): an address
    /// that created an app but has closed out its own local state (a
    /// params-only resource row — `has_ownership && !has_holding`) must
    /// never surface a synthesized/fabricated `AppLocalState`. Unlike
    /// assets, the row itself is NOT excluded — go's handler intentionally
    /// includes params-only app rows (see `AppResourceWithIDs` doc comment)
    /// — but its `app_local_state` field must stay `None`, never defaulted
    /// to an empty/fabricated value.
    #[tokio::test]
    async fn lookup_applications_never_synthesizes_local_state_for_a_params_only_row() {
        let (adapter, ledger_arc) = adapter_with_seedable_ledger();
        let creator = Address([0xCD; 32]);
        const APP_ID: u64 = 88;
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            ledger.set_app_params(APP_ID, app_params(creator));
            // Creator opts in, then closes out — leaving a params-only row.
            ledger.set_app_local_state(
                &creator,
                APP_ID,
                AppLocalState {
                    schema: StateSchema::default(),
                    key_value: Default::default(),
                },
            );
            ledger.remove_app_local_state(&creator, APP_ID);
        }

        let (records, _) = adapter
            .lookup_applications(&creator, 0, 100, true)
            .await
            .expect("lookup creator with no local state");
        assert_eq!(records.len(), 1, "the params-only row must still appear");
        assert!(
            records[0].app_local_state.is_none(),
            "a params-only row must never surface a synthesized local state: {:?}",
            records[0]
        );
        assert!(
            records[0].app_params.is_some(),
            "params must still be present for the creator's own row"
        );
        assert_eq!(records[0].creator, creator);
    }

    /// Issue #505 correctness rule 1 ("deletion counting"): removing one
    /// app's local state must not create a gap or an off-by-one in another
    /// still-held app's pagination. algod-rust has no separate delta
    /// source to go stale against (see #506's analogous test), so this
    /// pins the *outcome* go's `numDeltaDeleted` accounting protects: a
    /// closed-out app is excluded and the surviving apps paginate
    /// contiguously with a correct `next_token`.
    #[tokio::test]
    async fn lookup_applications_pagination_has_no_gap_after_a_deletion() {
        let (adapter, ledger_arc) = adapter_with_seedable_ledger();
        let addr = Address([0xEE; 32]);
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            for aid in [10u64, 20, 30, 40] {
                ledger.set_app_local_state(
                    &addr,
                    aid,
                    AppLocalState {
                        schema: StateSchema::default(),
                        key_value: Default::default(),
                    },
                );
            }
            // `addr` never created any of these apps, so closing out id 20
            // deletes the row entirely (no params row survives).
            ledger.remove_app_local_state(&addr, 20);
        }

        let (page, _) = adapter
            .lookup_applications(&addr, 0, 2, true)
            .await
            .expect("page after deletion");
        assert_eq!(
            page.iter().map(|r| r.app_id).collect::<Vec<_>>(),
            vec![10, 30],
            "deleted id 20 must not leave a short/gapped page: {page:?}"
        );

        let (all, _) = adapter
            .lookup_applications(&addr, 0, 100, true)
            .await
            .expect("full listing after deletion");
        assert_eq!(
            all.iter().map(|r| r.app_id).collect::<Vec<_>>(),
            vec![10, 30, 40]
        );
    }

    /// Issue #824 theme 2, mirroring go-algorand's
    /// `TestLookupAppResourcesParamsOnlyDeletion`
    /// (`../go-algorand/ledger/acctdeltas_test.go`): go's incremental
    /// `lookupApplicationResources` pagination counts a "params-only"
    /// app (a creator who never opted into its own app, so the row has
    /// ownership but no local state) that later has its params deleted as a
    /// removed row that must not shrink the page below `limit` when other
    /// apps remain. algod-rust has no equivalent delta-count staging layer
    /// (see the note on `lookup_applications_pagination_has_no_gap_after_a_deletion`
    /// above) — `lookup_applications` recomputes the id set fresh each call
    /// from `created_apps_for_addr` UNION `app_local_states_for_addr`, and
    /// `remove_app_params` deletes a params-only row outright (sqlite.rs) —
    /// so the scenario cannot gap by construction. This pins that outcome:
    /// four apps created by one address (app 3000 params-only, apps
    /// 3001-3003 with both params and local state), then app 3000's params
    /// are deleted; a page with `limit=3` must still return exactly
    /// [3001, 3002, 3003], not a short page.
    #[tokio::test]
    async fn lookup_applications_params_only_deletion_does_not_shrink_page() {
        let (adapter, ledger_arc) = adapter_with_seedable_ledger();
        let creator = Address([0x30; 32]);
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            // 3000: params only, creator never opted in.
            ledger.set_app_params(3000, app_params(creator));
            // 3001-3003: params + local state (creator opted in).
            for app_id in 3001u64..=3003 {
                ledger.set_app_params(app_id, app_params(creator));
                ledger.set_app_local_state(
                    &creator,
                    app_id,
                    AppLocalState {
                        schema: StateSchema::default(),
                        key_value: Default::default(),
                    },
                );
            }
            // Delete app 3000's params (it has no local state, so this
            // removes the row entirely rather than merely stripping the
            // ownership flag).
            ledger.remove_app_params(3000);
        }

        let (page, _) = adapter
            .lookup_applications(&creator, 0, 3, true)
            .await
            .expect("page after params-only deletion");
        assert_eq!(
            page.iter().map(|r| r.app_id).collect::<Vec<_>>(),
            vec![3001, 3002, 3003],
            "params-only deletion must not cause a short page: {page:?}"
        );
    }

    /// Issue #505 correctness rule 3, mirroring go-algorand's
    /// `TestLookupApplicationResourcesEmptyPageDoesNotError`
    /// (`../go-algorand/ledger/acctdeltas_test.go`): looking up an address
    /// with zero application resources on a freshly-initialized ledger (no
    /// committed round yet) must return a valid empty page at round 0, not
    /// an error.
    #[tokio::test]
    async fn lookup_applications_empty_page_on_fresh_ledger_does_not_error() {
        let (adapter, _ledger_arc) = adapter_with_seedable_ledger();
        let addr = Address([0x5A; 32]);

        let (records, round) = adapter
            .lookup_applications(&addr, 0, 100, true)
            .await
            .expect("empty page must not error");
        assert_eq!(round, 0);
        assert!(records.is_empty());
    }

    /// `include_params=false` must still resolve `creator` (needed for the
    /// handler's `deleted` flag) but must not populate `app_params` —
    /// mirrors go's bandwidth-saving `includeParams` branch in
    /// `lookupApplicationResources`.
    #[tokio::test]
    async fn lookup_applications_respects_include_params_false() {
        let (adapter, ledger_arc) = adapter_with_seedable_ledger();
        let creator = Address([0x11; 32]);
        const APP_ID: u64 = 5;
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            ledger.set_app_params(APP_ID, app_params(creator));
        }

        let (records, _) = adapter
            .lookup_applications(&creator, 0, 100, false)
            .await
            .expect("lookup without params");
        assert_eq!(records.len(), 1);
        assert!(records[0].app_params.is_none());
        assert_eq!(
            records[0].creator, creator,
            "creator must still resolve even when params are excluded"
        );
    }

    /// Issue #535 (go-algorand v4.7.0-beta / PR #6588 "API: Deal with
    /// params that are in deltas"): go-algorand's `accountUpdates.deltas`
    /// batches many rounds of account/asset/app state in memory before
    /// flushing to trackerdb, so `lookupAssetResources`/
    /// `lookupApplicationResources` had to be taught to check that
    /// in-memory delta layer for `AssetParams`/`AppParams` before falling
    /// back to a possibly stale/missing DB row. algod-rust has no such
    /// staging layer (see #506's rationale on
    /// `lookup_assets_reflects_each_committed_block_immediately` above):
    /// `set_asset_params`/`set_app_params` write directly into the same
    /// SQLite connection that `lookup_assets`/`lookup_applications` read
    /// from, inside the open `begin_block`/`commit_block` transaction — so
    /// a freshly-created asset's or app's params are visible to a read on
    /// that very same connection even *before* `commit_block()` runs
    /// (SQLite's same-connection read-your-own-writes semantics), not only
    /// after. This pins that: create an asset and an app (with params)
    /// inside an open, uncommitted block transaction and assert
    /// `lookup_assets`/`lookup_applications` already return correct,
    /// non-stale params — never empty/stale — without calling
    /// `commit_block()` first.
    #[tokio::test]
    async fn lookup_asset_and_app_params_visible_before_commit_block() {
        let (adapter, ledger_arc) = adapter_with_seedable_ledger();
        let creator = Address([0x37; 32]);
        const ASSET_ID: u64 = 999;
        const APP_ID: u64 = 998;
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            ledger.begin_block().expect("begin_block");
            ledger.set_asset_holding(
                &creator,
                ASSET_ID,
                AssetHolding {
                    amount: 42,
                    frozen: false,
                },
            );
            ledger.set_asset_params(
                ASSET_ID,
                AssetParamsRecord {
                    params: asset_params_named("NEW", 42),
                    creator,
                },
            );
            ledger.set_app_params(APP_ID, app_params(creator));
            // Deliberately do NOT call commit_block() here — the write
            // still sits inside an open "BEGIN IMMEDIATE" transaction,
            // mirroring go-algorand's uncommitted `deltas` slice.
        }

        let (asset_records, _) = adapter
            .lookup_assets(&creator, 0, 100)
            .await
            .expect("lookup_assets before commit");
        assert_eq!(asset_records.len(), 1);
        assert_eq!(asset_records[0].creator, creator);
        assert_eq!(
            asset_records[0]
                .asset_params
                .as_ref()
                .expect("asset params must be present before commit_block")
                .unit_name,
            b"NEW",
            "asset params must be correct before commit_block, not empty/stale"
        );

        let (app_records, _) = adapter
            .lookup_applications(&creator, 0, 100, true)
            .await
            .expect("lookup_applications before commit");
        assert_eq!(app_records.len(), 1);
        assert_eq!(app_records[0].creator, creator);
        assert!(
            app_records[0].app_params.is_some(),
            "app params must be correct before commit_block, not empty/stale"
        );

        // Leave the ledger in a clean state (the open transaction would
        // otherwise be dropped uncommitted along with the struct, which is
        // harmless here, but rolling back explicitly documents intent).
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            let _ = ledger.rollback_block();
        }
    }

    #[tokio::test]
    async fn box_lookups_round_trip_through_kvstore() {
        let (adapter, ledger_arc) = adapter_with_seedable_ledger();
        let app_id = 555u64;
        let app_addr = Address(algo_ledger::avm_context::app_address(app_id));
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            ledger.set_box(app_id, b"alpha", b"one".to_vec());
            ledger.set_box(app_id, b"beta", b"two".to_vec());
            ledger.set_box(app_id, b"alpine", b"three".to_vec());
            // total_boxes reads the app account's record.
            ledger.set_account(
                &app_addr,
                AccountData {
                    total_boxes: 3,
                    ..AccountData::default()
                },
            );
        }

        // Single box by raw name.
        let (value, round) = adapter.lookup_kv(app_id, b"alpha").await.expect("kv alpha");
        assert_eq!(round, 0);
        assert_eq!(value.expect("alpha value"), b"one");
        let (missing, _) = adapter
            .lookup_kv(app_id, b"missing")
            .await
            .expect("kv missing");
        assert!(missing.is_none());

        // All box names (empty prefix), stripped of the KV prefix.
        let (mut all, _) = adapter
            .lookup_keys_by_prefix(app_id, &[])
            .await
            .expect("all keys");
        all.sort();
        assert_eq!(
            all,
            vec![b"alpha".to_vec(), b"alpine".to_vec(), b"beta".to_vec()]
        );

        // Prefix filter.
        let (mut alp, _) = adapter
            .lookup_keys_by_prefix(app_id, b"alp")
            .await
            .expect("alp keys");
        alp.sort();
        assert_eq!(alp, vec![b"alpha".to_vec(), b"alpine".to_vec()]);

        // total_boxes from the app account record.
        let (total, round) = adapter.total_boxes(app_id).await.expect("total boxes");
        assert_eq!(total, 3);
        assert_eq!(round, 0);
        // Unknown app → zero, not an error.
        let (zero, _) = adapter.total_boxes(777).await.expect("total boxes empty");
        assert_eq!(zero, 0);
    }

    /// Issue #824 theme 2, mirroring go-algorand's `TestBoxNamesByAppIDs`
    /// (`../go-algorand/ledger/acctupdates_test.go`): box names are
    /// arbitrary bytes, not text, and must round-trip through box storage
    /// and prefix lookup byte-exactly even when they look like SQL
    /// fragments, contain embedded NUL bytes, or are non-ASCII/non-UTF8-safe
    /// text. `make_box_key`/`box_keys_for_app` use parameterized rusqlite
    /// BLOB comparisons (sqlite.rs), so there is no SQL-injection vector to
    /// begin with, but the byte-exact round trip (including delete leaving
    /// no trace) is still worth pinning directly, as go's test does. Each
    /// name gets its own app ID (as go's test does) so a prefix lookup with
    /// an empty suffix isolates exactly one box per app.
    #[tokio::test]
    async fn box_names_with_special_characters_round_trip() {
        let (adapter, ledger_arc) = adapter_with_seedable_ledger();

        let box_names: Vec<&[u8]> = vec![
            b" ",
            b"     \t",
            b" % ",
            b" ? = % ;",
            b"; DROP *;",
            b"OR 1 = 1;",
            b"\"      ;  SELECT * FROM kvstore; DROP acctrounds; ",
            b"; SELECT key from kvstore WHERE key LIKE %;",
            b"?&%!=",
            b"b64:APj/AA==",
            b"str:123.3/aa\\\\0",
            &[0u8, 255, 254, 254],
            &[0u8, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE, 0xFF],
            &[b'%', b'a', b'b', b'c', 0, 0, b'%', b'a', b'!'],
            "\u{2122}\u{a3}\u{b4}\u{b4}\u{2202}\u{192}".as_bytes(),
            "背负青天而莫之夭阏者".as_bytes(),
        ];

        // Assign each box name its own app ID, insert it, and confirm a
        // full (empty-prefix) lookup finds exactly that one name back,
        // byte-for-byte.
        let app_ids: Vec<u64> = (9000..9000 + box_names.len() as u64).collect();
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            for (&app_id, &name) in app_ids.iter().zip(box_names.iter()) {
                ledger.set_box(app_id, name, b"v".to_vec());
            }
        }
        for (&app_id, &name) in app_ids.iter().zip(box_names.iter()) {
            let (found, _) = adapter
                .lookup_keys_by_prefix(app_id, &[])
                .await
                .unwrap_or_else(|e| panic!("lookup_keys_by_prefix for {name:?}: {e}"));
            assert_eq!(
                found,
                vec![name.to_vec()],
                "box name round trip mismatch for {name:?}"
            );

            let (value, _) = adapter
                .lookup_kv(app_id, name)
                .await
                .unwrap_or_else(|e| panic!("lookup_kv for {name:?}: {e}"));
            assert_eq!(
                value,
                Some(b"v".to_vec()),
                "kv lookup mismatch for {name:?}"
            );
        }

        // Delete every box and confirm no trace remains (both the raw KV
        // lookup and the prefix listing).
        {
            let mut ledger = ledger_arc.lock().expect("ledger lock");
            for (&app_id, &name) in app_ids.iter().zip(box_names.iter()) {
                assert!(
                    ledger.delete_box(app_id, name),
                    "delete_box must report an existing box removed for {name:?}"
                );
            }
        }
        for (&app_id, &name) in app_ids.iter().zip(box_names.iter()) {
            let (found, _) = adapter
                .lookup_keys_by_prefix(app_id, &[])
                .await
                .unwrap_or_else(|e| panic!("post-delete lookup_keys_by_prefix for {name:?}: {e}"));
            assert!(
                found.is_empty(),
                "deleted box name must not remain in prefix listing: {name:?}"
            );
        }
    }

    // ---- Operational getters (TASK-267) ----

    /// `get_supply` reports the genesis-seeded participating and online totals at
    /// the current round. The dev genesis funds the sender offline, so
    /// `total_money` is the funded amount and `online_money` is 0.
    #[tokio::test]
    async fn get_supply_reports_seeded_totals() {
        use ed25519_dalek::SigningKey;

        let sender_key = SigningKey::from_bytes(&[0x44u8; 32]);
        let sender = Address(sender_key.verifying_key().to_bytes());
        let (adapter, _ledger, _gh) = seed_dev_adapter(sender, 7_500_000);

        let supply = adapter.get_supply().await.expect("supply ok");
        assert_eq!(supply.round, 0, "no blocks beyond genesis produced yet");
        assert_eq!(
            supply.total_money, 7_500_000,
            "participating money = online + offline (offline-funded sender)",
        );
        assert_eq!(supply.online_money, 0, "no online stake in genesis alloc");
        assert_eq!(
            supply.online_stake, 0,
            "lookback round (0) has no per-round snapshot either, so online-stake \
             falls back to the same zero aggregate as online-money",
        );
    }

    /// `get_supply` on a ledger that never committed its genesis round has no
    /// online-round-params snapshot for the balance round, so it fails like go
    /// (issue #2701): `GetSupply` returns `internalError` when
    /// `OnlineCirculation(brnd, latest)` fails
    /// (`daemon/algod/api/server/v2/handlers.go` L1009-1012), and go's
    /// `onlineCirculation` fails with `RoundOffsetError` for a round outside
    /// the history (`ledger/acctonline.go` `roundParamsOffset`).
    #[tokio::test]
    async fn get_supply_errors_for_unseeded_ledger_like_go() {
        let adapter = make_adapter();
        let Err(err) = adapter.get_supply().await else {
            panic!("no round-0 snapshot -> OnlineCirculation error, as in go");
        };
        let msg = format!("{err:?}");
        assert!(
            msg.contains("Internal") && msg.contains("online circulation"),
            "expected an internal online-circulation error, got {msg}"
        );
    }

    /// `online-stake` (go-algorand v4.6.0-stable, issue #508) reports the
    /// LOOKBACK round's online circulation -- the same `BalanceRound` agreement
    /// uses for sortition/committee sizing -- while `online-money` reports the
    /// CURRENT round's online total. Seed a per-round snapshot at the lookback
    /// round (via `online_circulation_at_round`'s backing store) that differs
    /// from the ledger's current aggregate online stake, and confirm
    /// `get_supply` reports them as genuinely distinct values rather than both
    /// reading the current aggregate.
    ///
    /// Reference: `../go-algorand/daemon/algod/api/server/v2/handlers.go`
    /// `GetSupply` (`brnd := agreement.BalanceRound(latest, params);
    /// onlineCirculation, err := v2.Node.LedgerForAPI().OnlineCirculation(brnd,
    /// latest)`) @ v4.6.0-stable.
    #[tokio::test]
    async fn get_supply_online_stake_reflects_lookback_round_not_current() {
        use ed25519_dalek::SigningKey;

        let sender_key = SigningKey::from_bytes(&[0x55u8; 32]);
        let sender = Address(sender_key.verifying_key().to_bytes());
        let (adapter, ledger, _gh) = seed_dev_adapter(sender, 9_000_000);

        let current_round = {
            let mut l = ledger.lock().expect("ledger lock");
            // Force the CURRENT aggregate (online_money) to a known non-zero
            // value, distinct from the lookback snapshot seeded below.
            l.put_account_totals_seed(9_000_000, 0, 0, 0, 0, 0)
                .expect("seed accounttotals");
            l.current_round().0
        };
        let params = AlgodNodeInterface::resolve_consensus_params(algo_types::CONSENSUS_V41)
            .expect("v41 params");
        let lookback_round = algo_agreement::balance_round(Round(current_round), &params);

        // Seed a per-round online-supply snapshot at the lookback round that
        // differs from the current aggregate (9_000_000) seeded above.
        let lookback_online_supply = 1_234_000;
        {
            let l = ledger.lock().expect("ledger lock");
            l.put_online_supply_at_round(lookback_round.0, lookback_online_supply)
                .expect("seed onlineroundparamstail");
        }

        let supply = adapter.get_supply().await.expect("supply ok");
        assert_eq!(
            supply.online_money, 9_000_000,
            "online-money is the CURRENT round's aggregate online stake",
        );
        assert_eq!(
            supply.online_stake, lookback_online_supply,
            "online-stake is the LOOKBACK round's snapshot, not the current aggregate",
        );
        assert_ne!(
            supply.online_stake, supply.online_money,
            "online-stake and online-money must be able to diverge (the whole point of #508)",
        );
    }

    /// Outside dev mode the timestamp-offset get/set both error (the handler maps
    /// these to 400/404), matching go's "not in dev mode" guard.
    #[tokio::test]
    async fn timestamp_offset_requires_dev_mode() {
        let adapter = make_adapter();
        assert!(!adapter.is_dev_mode());
        for (what, refused) in [
            ("get", adapter.get_block_timestamp_offset().await.err()),
            ("set", adapter.set_block_timestamp_offset(5).await.err()),
        ] {
            let expected =
                format!("cannot {what} block timestamp offset because we are not in dev mode");
            assert!(
                matches!(&refused, Some(NodeError::Internal(text)) if *text == expected),
                "{refused:?}"
            );
        }
    }

    /// In dev mode the offset is `None` until set, then round-trips.
    #[tokio::test]
    async fn timestamp_offset_get_set_round_trip() {
        let adapter = adapter_with_pool().with_dev_mode();
        assert!(adapter.is_dev_mode());
        // Never set → Ok(None) (the handler turns this into a 404).
        assert_eq!(adapter.get_block_timestamp_offset().await.unwrap(), None);
        adapter
            .set_block_timestamp_offset(60)
            .await
            .expect("set offset");
        assert_eq!(
            adapter.get_block_timestamp_offset().await.unwrap(),
            Some(60)
        );
        // Overwrite.
        adapter
            .set_block_timestamp_offset(0)
            .await
            .expect("reset offset");
        assert_eq!(adapter.get_block_timestamp_offset().await.unwrap(), Some(0));
    }

    /// With a timestamp offset set, a produced dev block carries
    /// `prev.timestamp + offset` instead of the wall clock — go's
    /// `writeDevmodeBlock` behavior.
    #[tokio::test]
    async fn dev_block_uses_timestamp_offset() {
        use algo_types::{Round, Transaction, TxnType};
        use ed25519_dalek::SigningKey;

        let sender_key = SigningKey::from_bytes(&[0x55u8; 32]);
        let sender = Address(sender_key.verifying_key().to_bytes());
        let (adapter, ledger, gh) = seed_dev_adapter(sender, 10_000_000);

        // Genesis timestamp is 0 (see seed_dev_adapter's genesis), so the
        // produced block's timestamp should equal the offset exactly.
        adapter
            .set_block_timestamp_offset(123)
            .await
            .expect("set offset");

        let txn = Transaction {
            txn_type: TxnType::Pay,
            sender,
            receiver: Address([0x66u8; 32]),
            amount: 1_000_000,
            fee: 1000,
            first_valid: Round(1),
            last_valid: Round(1000),
            genesis_hash: gh,
            ..Default::default()
        };
        let stx = sign_txn(&txn, &sender_key);
        adapter
            .broadcast_signed_tx_group(vec![stx])
            .await
            .expect("dev broadcast");

        let bytes = ledger
            .lock()
            .unwrap()
            .get_block_data(1)
            .expect("read block")
            .expect("block present");
        let block = algo_codec::decode_block(&bytes).expect("decode block");
        assert_eq!(
            block.timestamp, 123,
            "dev block timestamp = prev(genesis=0) + offset(123)",
        );
    }

    /// go's `TestDevMode` (`../go-algorand/test/e2e-go/features/devmode/devmode_test.go`)
    /// sends two consecutive transactions after setting a timestamp offset and
    /// asserts each new block's timestamp equals the *previous* block's
    /// timestamp plus the offset — i.e. the offset accumulates across
    /// consecutive dev-mode rounds, not just relative to genesis.
    /// `dev_block_uses_timestamp_offset` above only proves the single-block
    /// case (prev == genesis == 0); this proves `produce_dev_block`'s
    /// `read_block_timestamp(ledger, prev_round)` correctly reads back the
    /// *offset-modified* timestamp of the immediately preceding block (not a
    /// stale/reset value) when producing the next one.
    #[tokio::test]
    async fn dev_block_uses_timestamp_offset_across_consecutive_blocks() {
        use algo_types::{Round, Transaction, TxnType};
        use ed25519_dalek::SigningKey;

        let sender_key = SigningKey::from_bytes(&[0x77u8; 32]);
        let sender = Address(sender_key.verifying_key().to_bytes());
        let (adapter, ledger, gh) = seed_dev_adapter(sender, 10_000_000);

        adapter
            .set_block_timestamp_offset(1_000_000)
            .await
            .expect("set offset");

        for note in [b"first".to_vec(), b"second".to_vec()] {
            let txn = Transaction {
                txn_type: TxnType::Pay,
                sender,
                receiver: Address([0x88u8; 32]),
                amount: 1_000_000,
                fee: 1000,
                first_valid: Round(1),
                last_valid: Round(1000),
                genesis_hash: gh,
                note: note.into(),
                ..Default::default()
            };
            let stx = sign_txn(&txn, &sender_key);
            adapter
                .broadcast_signed_tx_group(vec![stx])
                .await
                .expect("dev broadcast");
        }

        let block_at = |round: u64| {
            let bytes = ledger
                .lock()
                .unwrap()
                .get_block_data(round)
                .expect("read block")
                .expect("block present");
            algo_codec::decode_block(&bytes).expect("decode block")
        };

        let genesis_ts = block_at(0).timestamp;
        let round1_ts = block_at(1).timestamp;
        let round2_ts = block_at(2).timestamp;

        assert_eq!(
            round1_ts,
            genesis_ts + 1_000_000,
            "round 1 timestamp = genesis + offset",
        );
        assert_eq!(
            round2_ts,
            round1_ts + 1_000_000,
            "round 2 timestamp = round 1 timestamp + offset (accumulates, matching go's TestDevMode loop)",
        );
    }

    /// Issue #1794 regression (CI "Live parity", `block.pp: go=<missing>
    /// rust=1000` at round 1): a dev-mode block has no proposer, and go's
    /// `writeDevmodeBlock` zeroes `ProposerPayout` when the proposer is unset
    /// (`node/node.go`: "Zero out payouts if Proposer not set"). Fees are
    /// still collected, but the header must carry no payout.
    #[tokio::test]
    async fn dev_block_without_a_proposer_carries_no_proposer_payout() {
        use algo_types::{Round, Transaction, TxnType};
        use ed25519_dalek::SigningKey;

        let sender_key = SigningKey::from_bytes(&[0x78u8; 32]);
        let sender = Address(sender_key.verifying_key().to_bytes());
        let (adapter, ledger, gh) = seed_dev_adapter(sender, 10_000_000);
        // A funded fee sink, as on a real network, so a payout is possible.
        ledger.lock().unwrap().set_account(
            &Address([0xFEu8; 32]),
            algo_types::AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );
        let txn = Transaction {
            txn_type: TxnType::Pay,
            sender,
            receiver: Address([0x89u8; 32]),
            amount: 1_000_000,
            fee: 1000,
            first_valid: Round(1),
            last_valid: Round(1000),
            genesis_hash: gh,
            ..Default::default()
        };
        adapter
            .broadcast_signed_tx_group(vec![sign_txn(&txn, &sender_key)])
            .await
            .expect("dev broadcast");
        let bytes = ledger
            .lock()
            .unwrap()
            .get_block_data(1)
            .expect("read block")
            .expect("block present");
        let block = algo_codec::decode_block(&bytes).expect("decode block");
        assert_eq!(block.fees_collected, 1000);
        assert!(block.proposer.is_zero());
        assert_eq!(block.proposer_payout, 0);
    }

    /// Debug profiling settings start at `(0, 0)` and round-trip per provided
    /// rate, returning the previous value only for rates that were set — matching
    /// go's `PutDebugSettingsProf`.
    #[tokio::test]
    async fn debug_settings_prof_round_trip() {
        let adapter = make_adapter();
        assert_eq!(adapter.get_debug_settings_prof().await.unwrap(), (0, 0));

        // Set only the mutex rate: old mutex returned, block untouched/None.
        let (old_mutex, old_block) = adapter
            .set_debug_settings_prof(Some(7), None)
            .await
            .unwrap();
        assert_eq!(old_mutex, Some(0));
        assert_eq!(old_block, None);
        assert_eq!(adapter.get_debug_settings_prof().await.unwrap(), (7, 0));

        // Set both: previous values returned.
        let (old_mutex, old_block) = adapter
            .set_debug_settings_prof(Some(9), Some(3))
            .await
            .unwrap();
        assert_eq!(old_mutex, Some(7));
        assert_eq!(old_block, Some(0));
        assert_eq!(adapter.get_debug_settings_prof().await.unwrap(), (9, 3));
    }

    /// `get_config_json` returns a well-formed object carrying the node's
    /// effective flags (minimal until PLAN-43).
    #[tokio::test]
    async fn get_config_json_reports_effective_flags() {
        let adapter = adapter_with_pool().with_dev_mode();
        let cfg = adapter.get_config_json().await.expect("config ok");
        assert_eq!(cfg["DevMode"], serde_json::json!(true));
        assert_eq!(cfg["GenesisID"], serde_json::json!("testnet-v1.0"));
        // Dev mode enables the developer API (teal/compile), mirroring
        // go-algorand's devmode networks shipping `EnableDeveloperAPI: true`.
        assert_eq!(cfg["EnableDeveloperAPI"], serde_json::json!(true));
        assert!(cfg.get("Version").is_some());
    }

    /// A non-dev node keeps the developer API disabled (config default is
    /// `false`; the config-file layer that could flip it is PLAN-43).
    #[tokio::test]
    async fn get_config_json_dev_api_off_without_dev_mode() {
        let adapter = adapter_with_pool();
        let cfg = adapter.get_config_json().await.expect("config ok");
        assert_eq!(cfg["DevMode"], serde_json::json!(false));
        assert_eq!(cfg["EnableDeveloperAPI"], serde_json::json!(false));
    }

    /// Issue #751: `EnableDeveloperAPI` is a real independent config toggle,
    /// not conflated with `dev_mode` — a production (non-dev) node can turn
    /// on the developer API via `config.json` alone.
    #[tokio::test]
    async fn enable_developer_api_config_toggle_works_independently_of_dev_mode() {
        let adapter = adapter_with_pool().with_enable_developer_api(true);
        assert!(!adapter.is_dev_mode());
        assert!(
            adapter.enable_developer_api(),
            "config-set EnableDeveloperAPI must enable the developer API even without --dev"
        );
    }

    /// `--dev` remains a convenience default-override, not the only way to
    /// enable the developer API: dev mode alone (no config override) still
    /// enables it, matching the pre-#751 behavior operators rely on.
    #[tokio::test]
    async fn dev_mode_alone_still_enables_developer_api_as_convenience_default() {
        let adapter = adapter_with_pool().with_dev_mode();
        assert!(adapter.enable_developer_api());
    }

    /// Issue #751: `EnableExperimentalAPI` is now genuinely wired to
    /// `config.json` (previously a hardcoded `false` trait-default with no
    /// wiring at all).
    #[tokio::test]
    async fn enable_experimental_api_config_toggle() {
        let adapter = adapter_with_pool();
        assert!(!adapter.enable_experimental_api());
        let adapter = adapter_with_pool().with_enable_experimental_api(true);
        assert!(adapter.enable_experimental_api());
    }

    /// Issue #751: `MaxAPIResourcesPerAccount`/`MaxAPIBoxPerApplication` are
    /// now genuinely configurable (previously hardcoded `100_000`
    /// trait-default-only methods despite claiming to be "configurable" in
    /// their doc comments).
    #[tokio::test]
    async fn max_api_resources_and_box_limits_are_configurable() {
        let adapter = adapter_with_pool();
        assert_eq!(adapter.max_api_resources_per_account(), 100_000);
        assert_eq!(adapter.max_api_box_per_application(), 100_000);
        let adapter = adapter_with_pool()
            .with_max_api_resources_per_account(5)
            .with_max_api_box_per_application(7);
        assert_eq!(adapter.max_api_resources_per_account(), 5);
        assert_eq!(adapter.max_api_box_per_application(), 7);
    }

    /// `latest_round` tracks the ledger's current round.
    #[tokio::test]
    async fn latest_round_tracks_ledger() {
        use ed25519_dalek::SigningKey;

        let sender_key = SigningKey::from_bytes(&[0x77u8; 32]);
        let sender = Address(sender_key.verifying_key().to_bytes());
        let (adapter, _ledger, _gh) = seed_dev_adapter(sender, 10_000_000);
        // Genesis committed at round 0.
        assert_eq!(adapter.latest_round(), 0);
    }

    // ── Live catchpoint catchup (issue #937) ─────────────────────────

    /// A [`live_catchup::CatchupRunner`] fake that blocks until cancelled,
    /// mirroring `live_catchup.rs`'s own `BlockingRunner` test double —
    /// used here to prove the *trait-level* `start_catchup`/`abort_catchup`
    /// wiring (not just `LiveCatchupManager` in isolation) round-trips
    /// through `AlgodNodeInterface` and is reflected in `status()`.
    struct BlockingRunner {
        cancel_observed: Arc<std::sync::atomic::AtomicBool>,
    }

    #[async_trait::async_trait]
    impl crate::live_catchup::CatchupRunner for BlockingRunner {
        async fn run(
            &self,
            _catchpoint: &str,
            cancel: tokio_util::sync::CancellationToken,
            _abort: tokio_util::sync::CancellationToken,
            counters: Arc<Mutex<crate::live_catchup::CatchpointCounters>>,
        ) -> anyhow::Result<crate::live_catchup::CatchupOutcome> {
            // Publish a partial-progress snapshot before blocking, so
            // `start_and_abort_catchup_round_trip_through_status` can prove
            // `status()` surfaces live counters while catchup is in flight
            // (issue #941).
            if let Ok(mut c) = counters.lock() {
                *c = crate::live_catchup::CatchpointCounters {
                    total_accounts: 5000,
                    processed_accounts: 2000,
                    verified_accounts: 0,
                    total_kvs: 100,
                    processed_kvs: 40,
                    verified_kvs: 0,
                    total_blocks: 1001,
                    acquired_blocks: 250,
                };
            }
            cancel.cancelled().await;
            self.cancel_observed
                .store(true, std::sync::atomic::Ordering::SeqCst);
            Err(anyhow::anyhow!("sync cancelled by user"))
        }
    }

    /// Without an attached [`live_catchup::LiveCatchupManager`],
    /// `start_catchup`/`abort_catchup` must report `NotImplemented` — the
    /// pre-issue-#937 behavior, still correct for every command except
    /// `node start --follow <peer>`.
    #[tokio::test]
    async fn start_catchup_without_manager_is_not_implemented() {
        let adapter = make_adapter();
        assert!(matches!(
            adapter.start_catchup("1000#deadbeef", 0).await,
            Err(NodeError::NotImplemented("start_catchup"))
        ));
        assert!(matches!(
            adapter.abort_catchup("1000#deadbeef").await,
            Err(NodeError::NotImplemented("abort_catchup"))
        ));
    }

    /// Issue #1318: go-algorand's `node.AlgorandFullNode.StartCatchup`
    /// (`node/node.go`) rejects a catchpoint catchup outright on an archival
    /// node (`if node.config.Archival { return fmt.Errorf("catching up
    /// using a catchpoint is not supported on archive nodes") }`), before
    /// even checking whether a catchup is already in progress. `with_archival`
    /// must gate `start_catchup` the same way, and it must win even when a
    /// `catchup_manager` is attached (matching go's check ordering).
    #[tokio::test]
    async fn start_catchup_rejected_on_archival_node() {
        let cancel_observed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let runner = Arc::new(BlockingRunner { cancel_observed });
        let manager = crate::live_catchup::LiveCatchupManager::new(
            runner,
            Arc::new(crate::live_catchup::NoopSyncControl),
        );
        let adapter = make_adapter()
            .with_catchup_manager(manager)
            .with_archival(true);

        let err = adapter
            .start_catchup("1000#deadbeef", 0)
            .await
            .expect_err("archival node must reject start_catchup");
        assert!(matches!(err, NodeError::Internal(ref msg)
            if msg == "catching up using a catchpoint is not supported on archive nodes"));
    }

    /// A non-archival node (the default) must be unaffected by the new gate.
    #[tokio::test]
    async fn start_catchup_allowed_on_non_archival_node() {
        let cancel_observed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let runner = Arc::new(BlockingRunner { cancel_observed });
        let manager = crate::live_catchup::LiveCatchupManager::new(
            runner,
            Arc::new(crate::live_catchup::NoopSyncControl),
        );
        let adapter = make_adapter()
            .with_catchup_manager(manager)
            .with_archival(false);

        let started = adapter.start_catchup("1000#deadbeef", 0).await.unwrap();
        assert_eq!(started, CatchupStartResult::Created);
    }

    /// End-to-end through the `NodeInterface` trait methods: `start_catchup`
    /// returns `Created`, `status()` reports the in-flight catchpoint while
    /// running, and `abort_catchup` cancels it and clears the field again.
    #[tokio::test]
    async fn start_and_abort_catchup_round_trip_through_status() {
        let cancel_observed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let runner = Arc::new(BlockingRunner {
            cancel_observed: cancel_observed.clone(),
        });
        let manager = crate::live_catchup::LiveCatchupManager::new(
            runner,
            Arc::new(crate::live_catchup::NoopSyncControl),
        );
        let adapter = make_adapter().with_catchup_manager(manager.clone());

        let started = adapter.start_catchup("1000#deadbeef", 0).await.unwrap();
        assert_eq!(started, CatchupStartResult::Created);

        let status = adapter.status().await.unwrap();
        assert_eq!(status.catchpoint, "1000#deadbeef");
        assert_eq!(status.last_catchpoint, "");

        // `start_catchup` spawns the runner task and returns immediately —
        // `BlockingRunner` publishes its counters snapshot on that spawned
        // task before blocking on cancellation, so poll (bounded) until it
        // has actually run rather than racing it.
        let counters_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if manager.catchpoint_counters().total_accounts == 5000 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < counters_deadline,
                "BlockingRunner never published its counters snapshot"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let status = adapter.status().await.unwrap();
        // Granular catchpoint-catchup counters (issue #941): while a
        // catchup is in flight, `status()` must surface the live values
        // `BlockingRunner` published, not hardcoded zeros.
        assert_eq!(status.catchpoint_total_accounts, 5000);
        assert_eq!(status.catchpoint_processed_accounts, 2000);
        assert_eq!(status.catchpoint_total_kvs, 100);
        assert_eq!(status.catchpoint_processed_kvs, 40);
        assert_eq!(status.catchpoint_total_blocks, 1001);
        assert_eq!(status.catchpoint_acquired_blocks, 250);

        adapter.abort_catchup("1000#deadbeef").await.unwrap();

        // `abort_catchup` fires cancellation and returns immediately
        // (mirroring go's fire-and-forget `Abort()`); poll for the
        // manager to observe it and return to idle, bounded so a
        // regression can't hang the suite.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if manager.current_catchpoint().await.is_none() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "manager did not reach idle"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(cancel_observed.load(std::sync::atomic::Ordering::SeqCst));

        let status = adapter.status().await.unwrap();
        assert_eq!(status.catchpoint, "");
        // Once catchup is no longer running, go's `catchpointCatchupStatus`
        // is no longer on the reporting path at all — these fields must
        // revert to zero, not keep reporting the last run's counters.
        assert_eq!(status.catchpoint_total_accounts, 0);
        assert_eq!(status.catchpoint_acquired_blocks, 0);
    }

    /// `status()`'s `last_catchpoint` field must reflect the ledger's own
    /// self-generated-catchpoint bookkeeping (`SqliteLedger::last_catchpoint_label`,
    /// issue #824 theme 6) whenever no catchup is currently in flight --
    /// matching go's `latestBlockStatus` setting `s.LastCatchpoint =
    /// ledger.GetLastCatchpointLabel()` (`node/node.go`) -- regardless of
    /// whether a `LiveCatchupManager` happens to be attached at all (issue
    /// #827 theme 4: previously this field was hardcoded empty on any node
    /// without one, even though a `participate`/`relay` node can generate
    /// and persist real catchpoint labels entirely on its own).
    #[tokio::test]
    async fn status_last_catchpoint_reflects_the_ledgers_own_generated_label() {
        let ledger = Arc::new(Mutex::new(
            crate::commands::test_support::funded_sqlite_ledger(),
        ));
        ledger
            .lock()
            .unwrap()
            .set_last_catchpoint_label("2#REALLABEL")
            .expect("set last catchpoint label");
        let adapter = make_adapter_with_ledger(ledger);

        let status = adapter.status().await.unwrap();
        assert_eq!(status.catchpoint, "");
        assert_eq!(status.last_catchpoint, "2#REALLABEL");
    }

    /// The mirror image of the test above: go's `node.go` has two call
    /// sites for `LastCatchpoint` -- `catchpointCatchupStatus` (while a
    /// catchup is in flight) leaves it at its zero value (the
    /// `ledger.GetLastCatchpointLabel()` read there is commented out with a
    /// "once we refactor some of the ledger locking mechanisms" note) --
    /// so even a node that separately has a real self-generated label on
    /// its ledger must report `last_catchpoint` as empty while `catchpoint`
    /// (the in-flight one) is non-empty.
    #[tokio::test]
    async fn status_last_catchpoint_is_empty_while_a_catchup_is_in_flight() {
        let ledger = Arc::new(Mutex::new(
            crate::commands::test_support::funded_sqlite_ledger(),
        ));
        ledger
            .lock()
            .unwrap()
            .set_last_catchpoint_label("2#REALLABEL")
            .expect("set last catchpoint label");
        let manager = crate::live_catchup::LiveCatchupManager::new(
            Arc::new(BlockingRunner {
                cancel_observed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            }),
            Arc::new(crate::live_catchup::NoopSyncControl),
        );
        let adapter = make_adapter_with_ledger(ledger).with_catchup_manager(manager.clone());

        adapter.start_catchup("1000#deadbeef", 0).await.unwrap();
        let status = adapter.status().await.unwrap();
        assert_eq!(status.catchpoint, "1000#deadbeef");
        assert_eq!(
            status.last_catchpoint, "",
            "last_catchpoint must stay empty while a catchup is in flight, even though the \
             ledger has a real self-generated label recorded"
        );

        adapter.abort_catchup("1000#deadbeef").await.unwrap();
    }

    /// Aborting an unknown catchpoint when a *different* one is running
    /// must surface go's `AbortCatchup` error via `NodeError::Internal`
    /// (matching go's own `internalError` mapping for any `AbortCatchup`
    /// failure — `handlers.go:1877-1879`).
    #[tokio::test]
    async fn abort_catchup_wrong_label_returns_internal_error() {
        let cancel_observed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let runner = Arc::new(BlockingRunner { cancel_observed });
        let manager = crate::live_catchup::LiveCatchupManager::new(
            runner,
            Arc::new(crate::live_catchup::NoopSyncControl),
        );
        let adapter = make_adapter().with_catchup_manager(manager.clone());

        adapter.start_catchup("1000#aaaa", 0).await.unwrap();
        let result = adapter.abort_catchup("2000#bbbb").await;
        assert!(matches!(result, Err(NodeError::Internal(_))));

        // Clean up so the spawned task doesn't outlive the test.
        adapter.abort_catchup("1000#aaaa").await.unwrap();
    }

    // ── Real follower-node ledger ownership (issue #951) ─────────────

    /// Applies one trivial, empty-payset block to `ledger`, advancing its
    /// current round by one — mirrors `commands/node.rs`'s
    /// `follow_loop_tests` helper block construction, used here purely to
    /// advance [`LedgerStore::current_round`] for sync-round-validation
    /// tests (go's `ErrSyncRoundInvalid` is defined relative to
    /// `ledger.LastRound()`).
    fn apply_one_trivial_block(ledger: &Arc<Mutex<SqliteLedger>>, round: u64) {
        let block = algo_ledger::block_header::with_valid_payout_header(algo_types::Block {
            round: algo_types::Round(round),
            fee_sink: Address([3u8; 32]),
            current_protocol: CONSENSUS_V41.to_string(),
            ..algo_types::Block::default()
        });
        let mut l = ledger.lock().unwrap();
        l.begin_block().unwrap();
        l.apply_block_caching_delta(&block).unwrap();
        l.commit_block().unwrap();
    }

    // ── go's status fields (issue #2905) ─────────────────────────────

    /// A ledger whose latest block is round 1 with the given upgrade state
    /// and vote.
    fn ledger_with_upgrade_state(
        next_protocol: &str,
        vote_before: u64,
        switch_on: u64,
        approve: bool,
        delay: u64,
    ) -> Arc<Mutex<SqliteLedger>> {
        let ledger = Arc::new(Mutex::new(
            crate::commands::test_support::funded_sqlite_ledger(),
        ));
        let block = algo_ledger::block_header::with_valid_payout_header(algo_types::Block {
            round: algo_types::Round(1),
            fee_sink: Address([3u8; 32]),
            current_protocol: CONSENSUS_V41.to_string(),
            next_protocol: next_protocol.to_string(),
            next_protocol_approvals: 7,
            next_protocol_vote_before: algo_types::Round(vote_before),
            next_protocol_switch_on: algo_types::Round(switch_on),
            upgrade_approve: approve,
            upgrade_delay: delay,
            ..algo_types::Block::default()
        });
        {
            let mut l = ledger.lock().unwrap();
            l.begin_block().unwrap();
            l.apply_block_caching_delta(&block).unwrap();
            l.commit_block().unwrap();
        }
        ledger
    }

    /// go `NextVersionInfo`: a proposal still being voted on is not the next
    /// version yet.
    #[tokio::test]
    async fn status_reports_the_current_version_while_an_upgrade_is_voted_on() {
        let ledger = ledger_with_upgrade_state("unknown", 10, 20, false, 0);
        let status = make_adapter_with_ledger(ledger).status().await.unwrap();
        assert_eq!(status.last_version, CONSENSUS_V41);
        assert_eq!(status.next_version, CONSENSUS_V41);
        assert_eq!(status.next_version_round, 2);
        assert!(status.next_version_supported);
        assert!(!status.stopped_at_unsupported_round);
        assert_eq!(status.next_protocol_vote_before, 10);
        assert_eq!(status.next_protocol_approvals, 7);
    }

    /// go `latestBlockStatus`: `StoppedAtUnsupportedRound` is set at the last
    /// round before a switch to a version the node does not know.
    #[tokio::test]
    async fn status_reports_a_stop_before_an_unsupported_version() {
        for (switch_on, stopped) in [(2, true), (3, false)] {
            let ledger = ledger_with_upgrade_state("unknown", 1, switch_on, false, 0);
            let status = make_adapter_with_ledger(ledger).status().await.unwrap();
            assert_eq!(status.next_version, "unknown");
            assert_eq!(status.next_version_round, switch_on);
            assert!(!status.next_version_supported);
            assert_eq!(status.stopped_at_unsupported_round, stopped);
        }
    }

    /// The round and version fields of every go row, `stopped` included.
    #[test]
    fn version_fields_are_the_same_as_in_go() {
        use std::io::Read;
        let mut text = String::new();
        flate2::read::GzDecoder::new(
            &include_bytes!(
                "../../../crates/core/algo-types/tests/fixtures/next_version_go.jsonl.gz"
            )[..],
        )
        .read_to_string(&mut text)
        .unwrap();
        for line in text.lines() {
            let row: serde_json::Value = serde_json::from_str(line).unwrap();
            let status = AlgodNodeInterface::block_status(
                &BlockHeader {
                    round: algo_types::Round(row["round"].as_u64().unwrap()),
                    current_protocol: row["proto"].as_str().unwrap().into(),
                    next_protocol: row["next_proto"].as_str().unwrap().into(),
                    next_protocol_vote_before: algo_types::Round(
                        row["vote_before"].as_u64().unwrap(),
                    ),
                    next_protocol_switch_on: algo_types::Round(row["switch_on"].as_u64().unwrap()),
                    ..BlockHeader::default()
                },
                None,
            );
            assert_eq!(row["last_round"], status.last_round, "{line}");
            assert_eq!(row["last_version"], status.last_version, "{line}");
            assert_eq!(row["next_version"], status.next_version, "{line}");
            assert_eq!(row["next_round"], status.next_version_round, "{line}");
            assert_eq!(
                row["next_supported"], status.next_version_supported,
                "{line}"
            );
            assert_eq!(
                row["stopped"], status.stopped_at_unsupported_round,
                "{line}"
            );
        }
    }

    /// go `latestBlockStatus`: `CatchupTime` is the sync timer's, zero while
    /// no sync runs.
    #[tokio::test]
    async fn status_reports_how_long_the_running_sync_has_taken() {
        let timer = algo_ledger::SyncTimer::default();
        let adapter = make_adapter().with_sync_timer(timer.clone());
        assert_eq!(adapter.status().await.unwrap().catchup_time, 0);
        timer.start();
        std::thread::sleep(Duration::from_millis(2));
        assert!(adapter.status().await.unwrap().catchup_time >= 2_000_000);
        timer.clear();
        assert_eq!(adapter.status().await.unwrap().catchup_time, 0);
    }

    /// go `latestBlockStatus`: the vote reported is the latest header's.
    #[tokio::test]
    async fn status_reports_the_upgrade_vote_of_the_latest_header() {
        let ledger = ledger_with_upgrade_state("unknown", 10, 20, true, 9);
        let status = make_adapter_with_ledger(ledger).status().await.unwrap();
        assert!(status.upgrade_approve);
        assert_eq!(status.upgrade_delay, 9);
    }

    /// go `catchpointCatchupStatus`: the round and version fields are those of
    /// the block the catchup started from, `CatchupTime` counts from its start
    /// and the upgrade vote fields stay zero.
    #[tokio::test]
    async fn status_during_a_fast_catchup_reports_the_block_it_started_from() {
        let ledger = ledger_with_upgrade_state("unknown", 1, 20, true, 9);
        let manager = crate::live_catchup::LiveCatchupManager::new(
            Arc::new(BlockingRunner {
                cancel_observed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            }),
            Arc::new(crate::live_catchup::NoopSyncControl),
        );
        let adapter = make_adapter_with_ledger(ledger.clone()).with_catchup_manager(manager);
        adapter.start_catchup("1000#deadbeef", 0).await.unwrap();
        // The ledger moves underneath, as the catchup's own does.
        apply_one_trivial_block(&ledger, 2);

        let status = adapter.status().await.unwrap();
        assert_eq!(status.last_round, 1);
        assert_eq!(status.last_version, CONSENSUS_V41);
        assert_eq!(status.next_version, "unknown");
        assert_eq!(status.next_version_round, 20);
        assert!(!status.next_version_supported);
        assert!(status.catchup_time > 0);
        assert!(!status.upgrade_approve);
        assert_eq!(status.upgrade_delay, 0);
        assert_eq!(status.next_protocol_vote_before, 0);
        assert_eq!(status.next_protocol_approvals, 0);

        adapter.abort_catchup("1000#deadbeef").await.unwrap();
    }

    /// Mirrors go's `TestSyncRound` (`node/follower_node_test.go`): a fresh
    /// follower node's sync round initializes to `dbRound + 1`, a
    /// `SetSyncRound` call round-trips through `GetSyncRound`, and
    /// `UnsetSyncRound` resets it to `0`.
    #[tokio::test]
    async fn follower_sync_round_initializes_set_and_unset_round_trip() {
        let ledger = Arc::new(Mutex::new(
            crate::commands::test_support::funded_sqlite_ledger(),
        ));
        let state = FollowerSyncRoundState::new(ledger.clone(), 4);
        let adapter = AlgodNodeInterface::new(
            ledger.clone(),
            NodeInterfaceConfig {
                genesis_id: "testnet-v1.0".into(),
                genesis_hash: Digest([0xAB; 32]),
                genesis_json: r#"{"network":"testnet"}"#.into(),
                build_version: build_version_fixture(),
                default_protocol: CONSENSUS_V41.into(),
            },
        )
        .with_follower_mode(state);

        assert!(adapter.is_follower_mode());
        // dbRound (0) + 1.
        assert_eq!(adapter.get_sync_round().await.unwrap(), 1);

        adapter.set_sync_round(11).await.unwrap();
        assert_eq!(adapter.get_sync_round().await.unwrap(), 11);

        adapter.unset_sync_round().await.unwrap();
        assert_eq!(adapter.get_sync_round().await.unwrap(), 0);
    }

    /// `SetSyncRound`/`UnsetSyncRound` must advance the ledger's
    /// `dbRound`-equivalent (`LedgerStore::earliest_round`) exactly like the
    /// exposed sync round -- this is what lets a simulate request against a
    /// too-old round on a follower node fail with go's
    /// `"round %d before dbRound %d"` (`TestSimulateStartRound`, issue
    /// #950) instead of silently resolving.
    #[tokio::test]
    async fn follower_sync_round_advances_ledger_earliest_round() {
        let ledger = Arc::new(Mutex::new(
            crate::commands::test_support::funded_sqlite_ledger(),
        ));
        let state = FollowerSyncRoundState::new(ledger.clone(), 4);
        let adapter = make_adapter_with_ledger(ledger.clone()).with_follower_mode(state);

        // Freshly constructed: dbRound + 1 = 1 (matches `get_sync_round`).
        assert_eq!(ledger.lock().unwrap().earliest_round(), Round(1));

        adapter.set_sync_round(4).await.unwrap();
        assert_eq!(ledger.lock().unwrap().earliest_round(), Round(4));

        adapter.unset_sync_round().await.unwrap();
        assert_eq!(ledger.lock().unwrap().earliest_round(), Round(0));
    }

    /// A non-follower node must report `is_follower_mode() == false` and
    /// `NodeError::NotImplemented` for the sync-round setters (matching
    /// this trait's own default, and the pre-issue-#951 behavior for every
    /// command except `node start --follow <peer>`).
    #[tokio::test]
    async fn non_follower_adapter_has_no_sync_round_state() {
        let adapter = make_adapter();
        assert!(!adapter.is_follower_mode());
        assert_eq!(adapter.get_sync_round().await.unwrap(), 0);
        assert!(matches!(
            adapter.set_sync_round(10).await,
            Err(NodeError::NotImplemented("set_sync_round"))
        ));
        assert!(matches!(
            adapter.unset_sync_round().await,
            Err(NodeError::NotImplemented("unset_sync_round"))
        ));
    }

    /// go's `catchup.Service.SetDisableSyncRound` rejects a round that
    /// would put the disable-sync-round boundary behind the ledger's
    /// current round (`ErrSyncRoundInvalid`) — surfaced here as
    /// `NodeError::BadRequest`, which the handler answers with a 400.
    #[tokio::test]
    async fn set_sync_round_rejects_round_behind_ledger() {
        let ledger = Arc::new(Mutex::new(
            crate::commands::test_support::funded_sqlite_ledger(),
        ));
        apply_one_trivial_block(&ledger, 1);
        // max_acct_lookback = 0 so the offset doesn't mask the comparison.
        let state = FollowerSyncRoundState::new(ledger.clone(), 0);
        let adapter = make_adapter_with_ledger(ledger).with_follower_mode(state);

        let err = adapter.set_sync_round(0).await.unwrap_err();
        match err {
            NodeError::BadRequest(msg) => assert!(msg.contains("invalid")),
            other => panic!("expected NodeError::BadRequest, got {other:?}"),
        }
    }

    /// go's `AlgorandFollowerNode` (`node/follower_node.go`, `TestErrors`): no
    /// broadcast, participation key or timestamp offset, with go's texts; the
    /// key list and the pool are empty and a transaction is never found.
    #[tokio::test]
    async fn follower_refuses_what_gos_follower_node_refuses() {
        let ledger = Arc::new(Mutex::new(
            crate::commands::test_support::funded_sqlite_ledger(),
        ));
        let state = FollowerSyncRoundState::new(ledger.clone(), 0);
        let node = make_adapter_with_ledger(ledger).with_follower_mode(state);
        let id = ParticipationID([1; 32]);
        let text = |refused: Option<NodeError>| match refused {
            Some(NodeError::Internal(text)) => text,
            other => panic!("expected NodeError::Internal, got {other:?}"),
        };
        for (what, refused) in [
            (
                "cannot broadcast txns",
                node.broadcast_signed_tx_group(vec![]).await.err(),
            ),
            (
                "cannot broadcast txns",
                node.async_broadcast_signed_tx_group(vec![]).await.err(),
            ),
            (
                "cannot get participation key",
                node.get_participation_key(&id).await.err(),
            ),
            (
                "cannot install participation key",
                node.install_participation_key(vec![]).await.err(),
            ),
            (
                "cannot remove participation key",
                node.remove_participation_key(&id).await.err(),
            ),
            (
                "cannot append participation keys",
                node.append_participation_keys(&id, vec![]).await.err(),
            ),
            (
                "cannot install participation key",
                node.generate_participation_keys(Address([1; 32]), 1, 2, None)
                    .await
                    .err(),
            ),
            (
                "cannot get block timestamp offset",
                node.get_block_timestamp_offset().await.err(),
            ),
            (
                "cannot set block timestamp offset",
                node.set_block_timestamp_offset(1).await.err(),
            ),
        ] {
            assert_eq!(text(refused), format!("{what} in follower mode"));
        }
        assert!(node.list_participation_keys().await.unwrap().is_empty());
        assert!(node.get_pending_txns_from_pool().await.unwrap().is_empty());
        assert!(node
            .get_pending_transaction(&Digest([1; 32]))
            .await
            .unwrap()
            .is_none());
    }

    /// A minimal [`live_catchup::CatchupRunner`] fake that completes
    /// immediately, mirroring `live_catchup.rs`'s own `ImmediateRunner` —
    /// used here to prove the sync-round reset actually fires end-to-end
    /// through a real [`FollowerSyncRoundState`] + [`AlgodNodeInterface`],
    /// not just `LiveCatchupManager` in isolation.
    struct ImmediateRunner;

    #[async_trait::async_trait]
    impl crate::live_catchup::CatchupRunner for ImmediateRunner {
        async fn run(
            &self,
            _catchpoint: &str,
            _cancel: tokio_util::sync::CancellationToken,
            _abort: tokio_util::sync::CancellationToken,
            _counters: Arc<Mutex<crate::live_catchup::CatchpointCounters>>,
        ) -> anyhow::Result<crate::live_catchup::CatchupOutcome> {
            Ok(crate::live_catchup::CatchupOutcome::Complete)
        }
    }

    /// Mirrors go's `TestFastCatchupResume` (`node/follower_node_test.go`):
    /// after setting a far-future sync round, a live catchpoint catchup
    /// finishing must reset the sync round to the ledger's current round
    /// (`SetCatchpointCatchupMode(false)` calling
    /// `SetSyncRound(ledger.LastRound())`), end-to-end through the real
    /// `NodeInterface` trait methods.
    #[tokio::test]
    async fn fast_catchup_resume_resets_sync_round_to_ledger_round() {
        let ledger = Arc::new(Mutex::new(
            crate::commands::test_support::funded_sqlite_ledger(),
        ));
        let state = FollowerSyncRoundState::new(ledger.clone(), 0);
        let manager = crate::live_catchup::LiveCatchupManager::new(
            Arc::new(ImmediateRunner),
            Arc::new(crate::live_catchup::NoopSyncControl),
        );
        manager.set_sync_round_reset_hook(
            state.clone() as Arc<dyn crate::live_catchup::SyncRoundResetHook>
        );
        let adapter = make_adapter_with_ledger(ledger.clone())
            .with_follower_mode(state)
            .with_catchup_manager(manager.clone());

        // Initialize sync round to a future round, mirroring go's test.
        adapter.set_sync_round(10_000).await.unwrap();
        assert_eq!(adapter.get_sync_round().await.unwrap(), 10_000);

        adapter.start_catchup("1000#deadbeef", 0).await.unwrap();

        // `start_catchup` spawns the runner task; poll (bounded) for the
        // manager to return to idle, at which point the reset hook must
        // already have fired (it runs before `LiveCatchupManager::drive`
        // resumes normal operation).
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if manager.current_catchpoint().await.is_none() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "manager did not reach idle in time"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        // The ledger is still at round 0 (no blocks applied), so the sync
        // round must have been reset there — the assertion
        // `TestFastCatchupResume` itself makes (`assert.Zero(t,
        // node.GetSyncRound())`).
        assert_eq!(adapter.get_sync_round().await.unwrap(), 0);
    }

    /// Issue #1725: a finished live catchup shows up in `/metrics`; before
    /// any has finished the attached manager adds nothing.
    #[tokio::test]
    async fn finished_live_catchup_is_exposed_in_metrics() {
        let manager = crate::live_catchup::LiveCatchupManager::new(
            Arc::new(ImmediateRunner),
            Arc::new(crate::live_catchup::NoopSyncControl),
        );
        let adapter = make_adapter().with_catchup_manager(manager.clone());
        // Before any catchup finished the manager adds nothing.
        assert!(!adapter
            .metrics_exposition()
            .expect("follow timing series")
            .contains("algod_rust_catchpoint_catchup_completed_total"));

        adapter.start_catchup("1000#deadbeef", 0).await.unwrap();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while manager.current_catchpoint().await.is_some() {
            assert!(tokio::time::Instant::now() < deadline, "not idle in time");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let text = adapter
            .metrics_exposition()
            .expect("a finished catchup must be reported");
        assert!(text.contains("algod_rust_catchpoint_catchup_completed_total 1"));
    }

    // ── get_peers (issue #673) ───────────────────────────────────────

    /// Minimal `GossipNode` test double returning a fixed inbound/outbound
    /// address list, ignoring every method `get_peers` doesn't exercise.
    struct MockGossipNode {
        inbound: Vec<&'static str>,
        outbound: Vec<&'static str>,
    }

    struct MockPeer {
        addr: String,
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

    #[async_trait::async_trait]
    impl algo_network::gossip_node::GossipNode for MockGossipNode {
        fn address(&self) -> (String, bool) {
            (String::new(), false)
        }
        async fn broadcast(
            &self,
            _tag: algo_network::Tag,
            _data: Vec<u8>,
            _wait: bool,
            _except: Option<Arc<dyn algo_network::gossip_node::Peer>>,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            Ok(())
        }
        async fn relay(
            &self,
            _tag: algo_network::Tag,
            _data: Vec<u8>,
            _wait: bool,
            _except: Option<Arc<dyn algo_network::gossip_node::Peer>>,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            Ok(())
        }
        fn disconnect(&self, _peer: Arc<dyn algo_network::gossip_node::Peer>) {}
        fn disconnect_peers(&self) {}
        async fn request_connect_outgoing(&self, _replace: bool) {}
        fn get_peers(
            &self,
            options: &[algo_network::gossip_node::PeerOption],
        ) -> Vec<Arc<dyn algo_network::gossip_node::Peer>> {
            let addrs: &[&str] = if options == [PeerOption::PeersConnectedIn] {
                &self.inbound
            } else if options == [PeerOption::PeersConnectedOut] {
                &self.outbound
            } else {
                &[]
            };
            addrs
                .iter()
                .map(|a| {
                    Arc::new(MockPeer {
                        addr: (*a).to_string(),
                    }) as Arc<dyn algo_network::gossip_node::Peer>
                })
                .collect()
        }
        async fn start(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            Ok(())
        }
        async fn stop(&self) {}
        fn register_handlers(&self, _dispatch: Vec<algo_network::handler::TaggedMessageHandler>) {}
        fn clear_handlers(&self) {}
        fn register_validator_handlers(
            &self,
            _dispatch: Vec<algo_network::handler::TaggedMessageValidatorHandler>,
        ) {
        }
        fn clear_validator_handlers(&self) {}
        fn on_network_advance(&self) {}
        fn get_genesis_id(&self) -> &str {
            ""
        }
        fn register_http_handler(&self, _path: &str, _handler: algo_network::gossip_node::Router) {}
    }

    /// Without any network attached, `get_peers` reports `NotImplemented`
    /// rather than silently returning an empty list (issue #673's explicit
    /// requirement: this repo's network layer genuinely can enumerate
    /// connections, so a bare adapter must not pretend "zero peers").
    #[tokio::test]
    async fn get_peers_without_network_is_not_implemented() {
        let adapter = make_adapter();
        let err = adapter.get_peers().await.unwrap_err();
        assert!(matches!(err, NodeError::NotImplemented("get_peers")));
    }

    /// With only a WS network attached, `get_peers` reports its inbound and
    /// outbound peers tagged `Ws`, and no P2p-tagged entries.
    #[tokio::test]
    async fn get_peers_ws_only_tags_ws_and_splits_direction() {
        let ws = Arc::new(MockGossipNode {
            inbound: vec!["10.0.0.2:4160"],
            outbound: vec!["10.0.0.1:4160", "10.0.0.3:4160"],
        });
        let adapter =
            make_adapter().with_ws_network(ws as Arc<dyn algo_network::gossip_node::GossipNode>);

        let (inbound, outbound) = adapter.get_peers().await.expect("peers ok");
        assert_eq!(inbound.len(), 1);
        assert_eq!(inbound[0].network_address, "10.0.0.2:4160");
        assert_eq!(inbound[0].network_type, PeerNetworkType::Ws);
        assert_eq!(outbound.len(), 2);
        assert!(outbound
            .iter()
            .all(|p| p.network_type == PeerNetworkType::Ws));
    }

    /// With both ws and p2p networks attached, peers from each are tagged
    /// with their own transport and combined.
    #[tokio::test]
    async fn get_peers_combines_ws_and_p2p_with_correct_tags() {
        let ws = Arc::new(MockGossipNode {
            inbound: vec!["10.0.0.2:4160"],
            outbound: vec![],
        });
        let p2p = Arc::new(MockGossipNode {
            inbound: vec!["10.0.0.9:4166"],
            outbound: vec![],
        });
        let adapter = make_adapter()
            .with_ws_network(ws as Arc<dyn algo_network::gossip_node::GossipNode>)
            .with_p2p_network(p2p as Arc<dyn algo_network::gossip_node::GossipNode>);

        let (inbound, _outbound) = adapter.get_peers().await.expect("peers ok");
        assert_eq!(inbound.len(), 2);
        let ws_entry = inbound
            .iter()
            .find(|p| p.network_address == "10.0.0.2:4160")
            .expect("ws peer present");
        assert_eq!(ws_entry.network_type, PeerNetworkType::Ws);
        let p2p_entry = inbound
            .iter()
            .find(|p| p.network_address == "10.0.0.9:4166")
            .expect("p2p peer present");
        assert_eq!(p2p_entry.network_type, PeerNetworkType::P2p);
    }

    // -- Issue #1893: resource / box lookups through the read pool ---------

    /// A file-backed ledger with one committed block holding assets 1 (made
    /// by A, held by A and B) and 2 (made by B, held by A), apps 3 (made by
    /// A, B opted in) and 4 (made by B, A opted in) and three boxes of app 3.
    fn file_backed_ledger_with_resources() -> (
        tempfile::TempDir,
        Arc<Mutex<SqliteLedger>>,
        Address,
        Address,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let mut l = SqliteLedger::open_with_prefix(&dir.path().join("ledger")).unwrap();
        let (a, b) = (Address([0xA1; 32]), Address([0xB2; 32]));
        let asset = |name: &str, creator| AssetParamsRecord {
            params: asset_params_named(name, 1_000),
            creator,
        };
        let held = |amount| AssetHolding {
            amount,
            frozen: false,
        };
        let local = |v| AppLocalState {
            schema: StateSchema::default(),
            key_value: [(b"k".to_vec(), algo_types::TealValue::Uint(v))]
                .into_iter()
                .collect(),
        };
        l.begin_block().unwrap();
        l.set_current_round(Round(1));
        l.put_block(1, CONSENSUS_V41, b"hdr", b"blk").unwrap();
        l.set_asset_params(1, asset("one", a));
        l.set_asset_holding(&a, 1, held(10));
        l.set_asset_holding(&b, 1, held(20));
        l.set_asset_params(2, asset("two", b));
        l.set_asset_holding(&b, 2, held(30));
        l.set_asset_holding(&a, 2, held(40));
        l.set_app_params(3, app_params(a));
        l.set_app_local_state(&b, 3, local(1));
        l.set_app_params(4, app_params(b));
        l.set_app_local_state(&a, 4, local(2));
        for (name, v) in [
            (&b"alpha"[..], &b"1"[..]),
            (b"beta", b"2"),
            (b"gamma", b"3"),
        ] {
            l.set_box(3, name, v.to_vec());
        }
        let app_addr = Address(algo_ledger::avm_context::app_address(3));
        l.set_account(
            &app_addr,
            AccountData {
                micro_algos: 1,
                total_boxes: 3,
                ..Default::default()
            },
        );
        l.commit_block().unwrap();
        (dir, Arc::new(Mutex::new(l)), a, b)
    }

    /// Every resource / box lookup is answered without the ledger mutex (held
    /// by another thread, a slow apply) and equals the locked composition,
    /// pagination parameters included.
    // The guard is held across the lock-free adapter calls on purpose: they
    // must not need the mutex (a lock attempt here would deadlock the test).
    #[allow(clippy::await_holding_lock)]
    #[tokio::test]
    async fn resource_lookups_do_not_wait_for_a_held_ledger_mutex_and_equal_the_locked_path() {
        let (_dir, ledger, a, b) = file_backed_ledger_with_resources();
        let adapter = make_adapter_with_ledger(ledger.clone());
        let app_addr = Address(algo_ledger::avm_context::app_address(3));

        let elapsed = timed_while_ledger_locked(&ledger, async {
            let r = adapter.lookup_asset_resource(&a, 1).await.unwrap();
            assert_eq!(r.last_round, 1);
            assert_eq!(r.asset_holding.unwrap().amount, 10);
            assert!(r.asset_params.is_some(), "creator sees its params");
            let r = adapter.lookup_asset_resource(&b, 1).await.unwrap();
            assert!(r.asset_holding.is_some() && r.asset_params.is_none());

            let r = adapter.lookup_app_resource(&b, 3).await.unwrap();
            assert!(r.app_local_state.is_some() && r.app_params.is_none());
            let r = adapter.lookup_application(3).await.unwrap();
            assert_eq!((r.creator, r.last_round), (a, 1));
            let r = adapter.lookup_asset_by_id(2).await.unwrap();
            assert_eq!((r.creator, r.last_round), (b, 1));
            assert!(adapter
                .lookup_asset_by_id(99)
                .await
                .unwrap()
                .asset_params
                .is_none());

            let (page, round) = adapter.lookup_assets(&a, 0, 10).await.unwrap();
            assert_eq!((page.len(), round), (2, 1));
            let (page, _) = adapter.lookup_assets(&a, 1, 10).await.unwrap();
            assert_eq!(page.len(), 1);
            let (page, _) = adapter.lookup_applications(&a, 0, 1, true).await.unwrap();
            assert_eq!(page.len(), 1);

            let (v, round) = adapter.lookup_kv(3, b"beta").await.unwrap();
            assert_eq!((v, round), (Some(b"2".to_vec()), 1));
            let (keys, _) = adapter.lookup_keys_by_prefix(3, b"").await.unwrap();
            assert_eq!(keys.len(), 3);
            let (page, round, more) = adapter
                .lookup_kv_pairs_by_prefix(3, b"", None, Some(2), true)
                .await
                .unwrap();
            assert_eq!((page.len(), round, more), (2, 1, true));
            assert_eq!(adapter.total_boxes(3).await.unwrap(), (3, 1));
        })
        .await;
        assert!(
            elapsed < Duration::from_secs(2),
            "resource lookups waited behind the held ledger mutex: {elapsed:?}"
        );

        // Differential against the locked composition (same generic fns over
        // the locked ledger), across the pagination parameter grid.
        let g = ledger.lock().unwrap();
        for who in [&a, &b, &app_addr] {
            for id in 0..=4u64 {
                let r = adapter.lookup_asset_resource(who, id).await.unwrap();
                assert_eq!(
                    (r.asset_holding, r.asset_params),
                    asset_resource_parts(&*g, who, id)
                );
                let r = adapter.lookup_app_resource(who, id).await.unwrap();
                assert_eq!(
                    (r.app_local_state, r.app_params),
                    app_resource_parts(&*g, who, id)
                );
            }
            for gt in [0u64, 1, 2, 3, 4] {
                for limit in [0u64, 1, 2, 10] {
                    let (got, _) = adapter.lookup_assets(who, gt, limit).await.unwrap();
                    let want = assets_page(&*g, who, gt, limit);
                    assert_eq!(got.len(), want.len());
                    for (x, y) in got.iter().zip(&want) {
                        assert_eq!(
                            (x.asset_id, x.creator, &x.asset_holding, &x.asset_params),
                            (y.asset_id, y.creator, &y.asset_holding, &y.asset_params)
                        );
                    }
                    for include in [false, true] {
                        let (got, _) = adapter
                            .lookup_applications(who, gt, limit, include)
                            .await
                            .unwrap();
                        let want = applications_page(&*g, who, gt, limit, include);
                        assert_eq!(got.len(), want.len());
                        for (x, y) in got.iter().zip(&want) {
                            assert_eq!(
                                (x.app_id, x.creator, &x.app_local_state, &x.app_params),
                                (y.app_id, y.creator, &y.app_local_state, &y.app_params)
                            );
                        }
                    }
                }
            }
        }
        for prefix in [&b""[..], b"a", b"g", b"zz"] {
            let (keys, _) = adapter.lookup_keys_by_prefix(3, prefix).await.unwrap();
            assert_eq!(keys, box_keys_with_prefix(&*g, 3, prefix));
            for cursor in [None, Some(&b"alpha"[..]), Some(&b"beta"[..])] {
                for limit in [None, Some(1), Some(5)] {
                    for values in [false, true] {
                        let (page, _, more) = adapter
                            .lookup_kv_pairs_by_prefix(3, prefix, cursor, limit, values)
                            .await
                            .unwrap();
                        assert_eq!(
                            (page, more),
                            box_page_of(&*g, 3, prefix, cursor, limit, values)
                        );
                    }
                }
            }
        }
    }

    // -- Issue #1764: lock-free committed reads ---------------------------

    /// A file-backed ledger with rounds 1..=2 committed (real encoded block
    /// and header bytes) and an account written at round 2.
    fn file_backed_ledger_with_blocks() -> (tempfile::TempDir, Arc<Mutex<SqliteLedger>>, Address) {
        use algo_codec::{canonical_encode_block_header_from_block, encode_block};
        let dir = tempfile::tempdir().unwrap();
        let mut l = SqliteLedger::open_with_prefix(&dir.path().join("ledger")).unwrap();
        let who = Address([0x33; 32]);
        for r in 1..=2u64 {
            let block = Block {
                round: Round(r),
                current_protocol: CONSENSUS_V41.to_string(),
                ..Block::default()
            };
            l.begin_block().unwrap();
            l.set_current_round(Round(r));
            l.put_block(
                r,
                CONSENSUS_V41,
                &canonical_encode_block_header_from_block(&block),
                &encode_block(&block).unwrap(),
            )
            .unwrap();
            l.put_block_cert(r, &[0x80]).unwrap();
            if r == 2 {
                l.set_account(
                    &who,
                    AccountData {
                        micro_algos: 777,
                        ..Default::default()
                    },
                );
            }
            l.commit_block().unwrap();
        }
        (dir, Arc::new(Mutex::new(l)), who)
    }

    /// Hold the ledger mutex on another thread (a slow apply) while `f`'s
    /// future runs; returns how long it took.
    async fn timed_while_ledger_locked<F: std::future::Future<Output = ()>>(
        ledger: &Arc<Mutex<SqliteLedger>>,
        f: F,
    ) -> Duration {
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let holder = {
            let ledger = Arc::clone(ledger);
            std::thread::spawn(move || {
                let _g = ledger.lock().unwrap();
                locked_tx.send(()).unwrap();
                let _ = release_rx.recv_timeout(Duration::from_secs(20));
            })
        };
        locked_rx.recv().unwrap();
        let t = std::time::Instant::now();
        f.await;
        let elapsed = t.elapsed();
        release_tx.send(()).unwrap();
        holder.join().unwrap();
        elapsed
    }

    #[tokio::test]
    async fn block_and_account_reads_do_not_wait_for_a_held_ledger_mutex() {
        let (_dir, ledger, who) = file_backed_ledger_with_blocks();
        // Constructed while the mutex is free, as at node start.
        let adapter = make_adapter_with_ledger(ledger.clone());
        let elapsed = timed_while_ledger_locked(&ledger, async {
            assert_eq!(adapter.get_block(2).await.unwrap().round, Round(2));
            assert_eq!(adapter.get_block_header(1).await.unwrap().round, Round(1));
            assert!(adapter.get_block_hash(2).await.unwrap().is_some());
            assert_eq!(adapter.get_block_hash(9).await.unwrap(), None);
            assert!(!adapter.get_block_raw_msgpack(2).await.unwrap().is_empty());
            assert!(matches!(
                adapter.get_block(9).await,
                Err(NodeError::NotFound(_))
            ));
            assert!(matches!(
                adapter.get_block_header(9).await,
                Err(NodeError::NotFound(_))
            ));
            let acct = adapter.lookup_account(&who).await.unwrap();
            assert_eq!((acct.last_round, acct.account_data.micro_algos), (2, 777));
        })
        .await;
        assert!(
            elapsed < Duration::from_secs(2),
            "REST reads waited behind the held ledger mutex: {elapsed:?}"
        );
    }

    /// The lock-free REST answers are identical to the ledger's own.
    #[tokio::test]
    async fn lock_free_block_reads_equal_the_locked_accessors() {
        let (_dir, ledger, who) = file_backed_ledger_with_blocks();
        let adapter = make_adapter_with_ledger(ledger.clone());
        let (hdr1, blk2, cert2, acct) = {
            let l = ledger.lock().unwrap();
            (
                l.get_block_header(1).unwrap().unwrap(),
                l.get_block_data(2).unwrap().unwrap(),
                l.get_block_cert(2).unwrap().unwrap(),
                l.get_account(&who).unwrap(),
            )
        };
        assert_eq!(adapter.get_block_header(1).await.unwrap(), hdr1);
        assert_eq!(
            adapter.get_block(2).await.unwrap(),
            Block::decode_from_bytes(&blk2).unwrap()
        );
        let raw = adapter.get_block_raw_msgpack(2).await.unwrap();
        assert!(raw.windows(blk2.len()).any(|w| w == blk2.as_slice()));
        assert!(raw.ends_with(&cert2));
        assert_eq!(
            adapter.lookup_account(&who).await.unwrap().account_data,
            acct
        );
        // A rolled-back/open block is never visible through the lock-free path.
        {
            let mut l = ledger.lock().unwrap();
            l.begin_block().unwrap();
            l.set_current_round(Round(3));
            l.put_block(3, CONSENSUS_V41, b"x", b"y").unwrap();
            l.set_account(
                &who,
                AccountData {
                    micro_algos: 1,
                    ..Default::default()
                },
            );
        }
        // (the block above is open and the mutex is free here only because the
        // guard dropped; reads still see committed state)
        assert!(matches!(
            adapter.get_block(3).await,
            Err(NodeError::NotFound(_))
        ));
        assert_eq!(
            adapter
                .lookup_account(&who)
                .await
                .unwrap()
                .account_data
                .micro_algos,
            777
        );
        ledger.lock().unwrap().rollback_block().unwrap();
    }

    /// Issue #2155: seed `who` (an existing account) with one asset holding,
    /// one created asset, one created app and one app local state.
    fn seed_account_resources(l: &mut SqliteLedger, who: &Address) {
        let other = Address([0x44; 32]);
        l.set_account(
            who,
            AccountData {
                micro_algos: 777,
                total_assets_opted_in: 2,
                total_created_assets: 1,
                total_apps_opted_in: 1,
                total_created_apps: 1,
                ..Default::default()
            },
        );
        l.set_account(&other, AccountData::default());
        // Held (created by someone else), created asset, created app, local state.
        l.set_asset_params(
            7,
            AssetParamsRecord {
                params: asset_params_named("HELD", 5),
                creator: other,
            },
        );
        l.set_asset_holding(
            who,
            7,
            AssetHolding {
                amount: 3,
                frozen: true,
            },
        );
        l.set_asset_params(
            8,
            AssetParamsRecord {
                params: asset_params_named("MINE", 9),
                creator: *who,
            },
        );
        // The creator holds its own asset, as on a real chain.
        l.set_asset_holding(
            who,
            8,
            AssetHolding {
                amount: 9,
                frozen: false,
            },
        );
        l.set_app_params(9, app_params(*who));
        l.set_app_params(10, app_params(other));
        l.set_app_local_state(
            who,
            10,
            AppLocalState {
                schema: StateSchema::default(),
                key_value: Default::default(),
            },
        );
    }

    /// A file-backed ledger (so the adapter has a read pool) whose committed
    /// round 3 holds `seed_account_resources` for the returned address.
    fn file_backed_ledger_with_seeded_account(
    ) -> (tempfile::TempDir, Arc<Mutex<SqliteLedger>>, Address) {
        use algo_codec::{canonical_encode_block_header_from_block, encode_block};
        let (dir, ledger, who) = file_backed_ledger_with_blocks();
        {
            let mut l = ledger.lock().unwrap();
            let block = Block {
                round: Round(3),
                current_protocol: CONSENSUS_V41.to_string(),
                ..Block::default()
            };
            l.begin_block().unwrap();
            l.set_current_round(Round(3));
            l.put_block(
                3,
                CONSENSUS_V41,
                &canonical_encode_block_header_from_block(&block),
                &encode_block(&block).unwrap(),
            )
            .unwrap();
            l.put_block_cert(3, &[0x80]).unwrap();
            seed_account_resources(&mut l, &who);
            l.commit_block().unwrap();
        }
        (dir, ledger, who)
    }

    fn assert_account_lookup_has_resources(lookup: &AccountLookup) {
        assert_eq!(lookup.account_data.micro_algos, 777);
        assert_eq!(
            lookup
                .assets
                .iter()
                .map(|(k, v)| (*k, v.amount, v.frozen))
                .collect::<Vec<_>>(),
            vec![(7, 3, true), (8, 9, false)]
        );
        assert_eq!(
            lookup.created_assets.keys().copied().collect::<Vec<_>>(),
            vec![8]
        );
        assert_eq!(lookup.created_assets[&8].total, 9);
        assert_eq!(
            lookup.created_apps.keys().copied().collect::<Vec<_>>(),
            vec![9]
        );
        assert_eq!(
            lookup.app_local_states.keys().copied().collect::<Vec<_>>(),
            vec![10]
        );
    }

    /// Issue #2155 (lock-free read-pool path): `GET /v2/accounts/{a}`'s lookup
    /// lists the held assets, created assets, created apps and app local
    /// states, as go's `AccountDataToAccount` does.
    #[tokio::test]
    async fn lookup_account_lists_resources_on_the_read_pool_path() {
        let (_dir, ledger, who) = file_backed_ledger_with_seeded_account();
        let adapter = make_adapter_with_ledger(ledger);
        assert!(
            adapter.read_pool().is_some(),
            "file-backed ledger has a pool"
        );
        let lookup = adapter.lookup_account(&who).await.unwrap();
        assert_eq!(lookup.last_round, 3);
        assert_account_lookup_has_resources(&lookup);
        // `exclude=all` stays resource-free.
        let basic = adapter.lookup_account_basic(&who).await.unwrap();
        assert!(basic.assets.is_empty() && basic.created_apps.is_empty());
    }

    /// A row that cannot be read is an error for every lookup that needs it, as
    /// in go, not an account without it; the others go on.
    #[tokio::test]
    async fn lookups_that_need_a_damaged_row_fail() {
        let (dir, ledger, who) = file_backed_ledger_with_seeded_account();
        let adapter = make_adapter_with_ledger(ledger);
        let other = adapter.lookup_asset_by_id(7).await.unwrap().creator;
        let tracker = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|file| file.unwrap().path())
            .find(|path| path.to_string_lossy().ends_with(".tracker.sqlite"))
            .unwrap();
        let db = rusqlite::Connection::open(tracker).unwrap();
        db.execute_batch("UPDATE resources SET data = x'81a179' WHERE aidx IN (8, 9, 10)")
            .unwrap();

        let error = |e: NodeError| {
            let NodeError::Internal(e) = e else {
                panic!("{e:?}")
            };
            assert!(e.contains("decode resources data error"), "{e}");
        };
        error(adapter.lookup_account(&who).await.unwrap_err());
        error(adapter.lookup_asset_by_id(8).await.unwrap_err());
        error(adapter.lookup_asset_resource(&who, 8).await.unwrap_err());
        error(adapter.lookup_assets(&who, 0, 10).await.unwrap_err());
        error(adapter.lookup_application(9).await.unwrap_err());
        error(adapter.lookup_app_resource(&who, 10).await.unwrap_err());
        let pages = adapter.lookup_applications(&who, 0, 10, true).await;
        error(pages.unwrap_err());
        // One answer does not depend on the error of another.
        assert!(adapter.lookup_asset_by_id(7).await.is_ok());
        assert!(adapter.lookup_account_basic(&other).await.is_ok());
        assert!(adapter.lookup_account_basic(&who).await.is_ok());

        db.execute_batch("UPDATE accountbase SET data = x'81a179'")
            .unwrap();
        assert!(adapter.lookup_account_basic(&who).await.is_err());
        assert!(adapter.total_boxes(9).await.is_ok(), "it has no account");
    }

    /// Issue #2155 (locked path, in-memory ledger without a read pool): the
    /// same lookup, the same answer.
    #[tokio::test]
    async fn lookup_account_lists_resources_on_the_locked_path() {
        let (adapter, ledger) = adapter_with_seedable_ledger();
        assert!(adapter.read_pool().is_none());
        let who = Address([0x33; 32]);
        seed_account_resources(&mut ledger.lock().unwrap(), &who);
        assert_account_lookup_has_resources(&adapter.lookup_account(&who).await.unwrap());
    }

    /// The pool path never takes the ledger mutex, also for the resource
    /// scans: it answers while another thread holds it.
    #[tokio::test]
    async fn lookup_account_resource_scans_do_not_wait_for_a_held_ledger_mutex() {
        let (_dir, ledger, who) = file_backed_ledger_with_seeded_account();
        let adapter = make_adapter_with_ledger(ledger.clone());
        let elapsed = timed_while_ledger_locked(&ledger, async {
            let lookup = adapter.lookup_account(&who).await.unwrap();
            assert_account_lookup_has_resources(&lookup);
            let basic = adapter.lookup_account_basic(&who).await.unwrap();
            assert_eq!(basic.last_round, lookup.last_round);
        })
        .await;
        assert!(
            elapsed < Duration::from_secs(2),
            "account lookup waited behind the held ledger mutex: {elapsed:?}"
        );
    }

    /// Issue #2171: when the pooled read fails, the resource scans must NOT
    /// fall back to the locked ledger on a file-backed node: they run on a
    /// fresh read-only connection with the ledger mutex free (observed by
    /// taking the mutex from inside the scan closure), the fresh connection
    /// really served the answer (its read counter moved), and the answer is
    /// the committed round's.
    #[tokio::test]
    async fn the_account_scan_fallback_runs_without_the_ledger_mutex() {
        let (_dir, ledger, who) = file_backed_ledger_with_seeded_account();
        let adapter = make_adapter_with_ledger(ledger.clone());
        let pool = adapter.read_pool().expect("file-backed ledger has a pool");
        let committed = ledger
            .lock()
            .unwrap()
            .last_committed_round()
            .unwrap()
            .unwrap();
        let fresh_before = pool.fresh_resource_reads();
        pool.fail_next_pooled_resource_reads(1);
        let mutex_was_free = std::cell::Cell::new(None);
        let (round, _, _) = adapter
            .committed_read("test", ReadPath::Pool, |_, level| {
                mutex_was_free.set(Some(ledger.try_lock().is_ok()));
                Ok(level)
            })
            .unwrap();
        assert_eq!(round, committed);
        assert_eq!(
            mutex_was_free.get(),
            Some(true),
            "the fallback scan ran while holding the ledger mutex"
        );
        assert_eq!(
            pool.fresh_resource_reads(),
            fresh_before + 1,
            "the fresh connection did not serve the fallback read"
        );

        // Through the endpoint, with the mutex held elsewhere the whole time:
        // the pooled read fails once, the fresh connection answers.
        pool.fail_next_pooled_resource_reads(1);
        let elapsed = timed_while_ledger_locked(&ledger, async {
            let lookup = adapter.lookup_account(&who).await.unwrap();
            assert_account_lookup_has_resources(&lookup);
            assert_eq!(lookup.last_round, committed);
        })
        .await;
        assert_eq!(pool.fresh_resource_reads(), fresh_before + 2);
        assert!(
            elapsed < Duration::from_secs(2),
            "account lookup fallback waited behind the held ledger mutex: {elapsed:?}"
        );
    }

    /// Issue #2171 review: every pooled resource lookup gets the fresh retry,
    /// not only the account lookup (`pooled_resources` carries it).
    #[tokio::test]
    async fn the_other_resource_lookups_also_retry_on_a_fresh_connection() {
        let (_dir, ledger, who) = file_backed_ledger_with_seeded_account();
        let adapter = make_adapter_with_ledger(ledger.clone());
        let pool = adapter.read_pool().expect("pool");
        let want = adapter.lookup_asset_resource(&who, 1).await.unwrap();
        let before = pool.fresh_resource_reads();
        pool.fail_next_pooled_resource_reads(1);
        let elapsed = timed_while_ledger_locked(&ledger, async {
            let got = adapter.lookup_asset_resource(&who, 1).await.unwrap();
            assert_eq!(got.last_round, want.last_round);
            assert_eq!(got.asset_holding.is_some(), want.asset_holding.is_some());
        })
        .await;
        assert_eq!(pool.fresh_resource_reads(), before + 1);
        assert!(
            elapsed < Duration::from_secs(2),
            "asset resource lookup fallback waited behind the ledger mutex: {elapsed:?}"
        );
    }

    /// Issue #2171 review: contention (BUSY/LOCKED) on the pooled read is not
    /// retried on a fresh connection (it would wait as long again): straight
    /// to the locked ledger, no fresh read.
    #[tokio::test]
    async fn a_busy_pooled_read_goes_straight_to_the_locked_ledger() {
        let (_dir, ledger, _who) = file_backed_ledger_with_seeded_account();
        let adapter = make_adapter_with_ledger(ledger.clone());
        let pool = adapter.read_pool().expect("pool");
        let before = pool.fresh_resource_reads();
        pool.fail_next_pooled_resource_reads_busy(1);
        let mutex_was_free = std::cell::Cell::new(None);
        adapter
            .committed_read("test", ReadPath::Pool, |_, level| {
                mutex_was_free.set(Some(ledger.try_lock().is_ok()));
                Ok(level)
            })
            .unwrap();
        assert_eq!(
            pool.fresh_resource_reads(),
            before,
            "no fresh retry on BUSY"
        );
        assert_eq!(
            mutex_was_free.get(),
            Some(false),
            "the locked ledger answered (the scan ran under the mutex)"
        );
    }

    /// Rewards level of the committed tip in the issue #2157 fixtures.
    const REWARDS_TIP_LEVEL: u64 = 25;

    /// Issue #2157: a committed round 3 whose header carries a NONZERO rewards
    /// level (25), with an Online, an Offline and a NotParticipating account
    /// that all hold 5 Algos at a stale rewards base (10, 100 already earned).
    fn seed_rewards_accounts(l: &mut SqliteLedger) -> [Address; 3] {
        let who = [
            Address([0x51; 32]),
            Address([0x52; 32]),
            Address([0x53; 32]),
        ];
        let statuses = [
            algo_types::AccountStatus::Online,
            algo_types::AccountStatus::Offline,
            algo_types::AccountStatus::NotParticipating,
        ];
        for (addr, status) in who.iter().zip(statuses) {
            l.set_account(
                addr,
                AccountData {
                    status,
                    micro_algos: 5_000_000,
                    rewards_base: 10,
                    rewarded_micro_algos: 100,
                    ..Default::default()
                },
            );
        }
        who
    }

    fn file_backed_ledger_with_rewards_level(
    ) -> (tempfile::TempDir, Arc<Mutex<SqliteLedger>>, [Address; 3]) {
        use algo_codec::{canonical_encode_block_header_from_block, encode_block};
        let (dir, ledger, _) = file_backed_ledger_with_blocks();
        let who = {
            let mut l = ledger.lock().unwrap();
            let block = Block {
                round: Round(3),
                current_protocol: CONSENSUS_V41.to_string(),
                rewards_level: REWARDS_TIP_LEVEL,
                ..Block::default()
            };
            l.begin_block().unwrap();
            l.set_current_round(Round(3));
            l.put_block(
                3,
                CONSENSUS_V41,
                &canonical_encode_block_header_from_block(&block),
                &encode_block(&block).unwrap(),
            )
            .unwrap();
            l.put_block_cert(3, &[0x80]).unwrap();
            let who = seed_rewards_accounts(&mut l);
            l.commit_block().unwrap();
            who
        };
        (dir, ledger, who)
    }

    /// go's `LookupAccount` (`WithUpdatedRewards` at the tip's level): 5 whole
    /// Algos * (25 - 10) = 75 pending for Online/Offline, none for
    /// NotParticipating.
    fn assert_rewards_applied(lookups: [&AccountLookup; 3]) {
        for l in &lookups[..2] {
            assert_eq!(l.amount_without_pending_rewards, 5_000_000);
            assert_eq!(l.account_data.micro_algos, 5_000_075);
            assert_eq!(l.account_data.rewarded_micro_algos, 175);
            assert_eq!(l.account_data.rewards_base, REWARDS_TIP_LEVEL);
        }
        let np = lookups[2];
        assert_eq!(np.amount_without_pending_rewards, 5_000_000);
        assert_eq!(np.account_data.micro_algos, 5_000_000);
        assert_eq!(np.account_data.rewarded_micro_algos, 100);
        assert_eq!(np.account_data.rewards_base, 10);
    }

    /// Issue #2157 (read-pool path): full and `exclude=all` lookups bring the
    /// account up to the committed tip's rewards level, as go's
    /// `ledger.LookupAccount` does.
    #[tokio::test]
    async fn lookup_account_applies_pending_rewards_on_the_read_pool_path() {
        let (_dir, ledger, who) = file_backed_ledger_with_rewards_level();
        let adapter = make_adapter_with_ledger(ledger);
        assert!(adapter.read_pool().is_some());
        let full = [
            adapter.lookup_account(&who[0]).await.unwrap(),
            adapter.lookup_account(&who[1]).await.unwrap(),
            adapter.lookup_account(&who[2]).await.unwrap(),
        ];
        assert_rewards_applied([&full[0], &full[1], &full[2]]);
        let basic = [
            adapter.lookup_account_basic(&who[0]).await.unwrap(),
            adapter.lookup_account_basic(&who[1]).await.unwrap(),
            adapter.lookup_account_basic(&who[2]).await.unwrap(),
        ];
        assert_rewards_applied([&basic[0], &basic[1], &basic[2]]);
        assert_eq!(full[0].last_round, 3);
    }

    /// Issue #2157 (locked path, in-memory ledger): same answer, level taken
    /// from the ledger's current rewards level when no header is stored.
    #[tokio::test]
    async fn lookup_account_applies_pending_rewards_on_the_locked_path() {
        let (adapter, ledger) = adapter_with_seedable_ledger();
        assert!(adapter.read_pool().is_none());
        let who = {
            let mut l = ledger.lock().unwrap();
            l.set_rewards_level(REWARDS_TIP_LEVEL);
            seed_rewards_accounts(&mut l)
        };
        let full = [
            adapter.lookup_account(&who[0]).await.unwrap(),
            adapter.lookup_account(&who[1]).await.unwrap(),
            adapter.lookup_account(&who[2]).await.unwrap(),
        ];
        assert_rewards_applied([&full[0], &full[1], &full[2]]);
        let basic = [
            adapter.lookup_account_basic(&who[0]).await.unwrap(),
            adapter.lookup_account_basic(&who[1]).await.unwrap(),
            adapter.lookup_account_basic(&who[2]).await.unwrap(),
        ];
        assert_rewards_applied([&basic[0], &basic[1], &basic[2]]);
    }

    /// Issue #2157: the values go's `GET /v2/accounts/{a}` reported live for an
    /// Offline account of the bench corpus at round 2000 (rewards level 862):
    /// stored amount 990852362144 / rewards 852765144 / base 861 become
    /// amount 990853352996, pending 990852, rewards 853755996, base 862.
    #[test]
    fn apply_pending_rewards_matches_go_live_values() {
        let mut a = AccountData {
            micro_algos: 990_852_362_144,
            rewarded_micro_algos: 852_765_144,
            rewards_base: 861,
            ..Default::default()
        };
        let without = apply_pending_rewards(&mut a, 862, &Address([0; 32]), "t").unwrap();
        assert_eq!(without, 990_852_362_144);
        assert_eq!(a.micro_algos, 990_853_352_996);
        assert_eq!(a.micro_algos - without, 990_852);
        assert_eq!(a.rewarded_micro_algos, 853_755_996);
        assert_eq!(a.rewards_base, 862);
        // A rewards base above the level is served as stored (not a 500).
        let mut b = AccountData {
            micro_algos: 5_000_000,
            rewards_base: 30,
            ..Default::default()
        };
        assert_eq!(
            apply_pending_rewards(&mut b, 25, &Address([0; 32]), "t").unwrap(),
            5_000_000
        );
        assert_eq!((b.micro_algos, b.rewards_base), (5_000_000, 30));
        // True arithmetic overflow stays an error (go panics), as does no level.
        let mut c = AccountData {
            micro_algos: 5_000_000,
            ..Default::default()
        };
        assert!(apply_pending_rewards(&mut c, u64::MAX, &Address([0; 32]), "t").is_err());
    }

    /// Review item 9: for the same ledger state the read-pool path and the
    /// locked path report identical `amount`, `pending-rewards` (via
    /// `amount-without-pending-rewards`), `rewards`, `reward-base` and round,
    /// for every status, full and `exclude=all`.
    #[tokio::test]
    async fn pending_rewards_agree_between_the_pool_and_locked_paths() {
        let (_dir, ledger, who) = file_backed_ledger_with_rewards_level();
        let adapter = make_adapter_with_ledger(ledger);
        assert!(adapter.read_pool().is_some());
        let absent = Address([0x79; 32]);
        for addr in who.iter().chain([&absent]) {
            for basic in [false, true] {
                let kind = if basic {
                    LookupKind::Basic
                } else {
                    LookupKind::Full
                };
                let pooled = adapter.account_lookup(addr, kind).unwrap();
                let locked = adapter.account_lookup_locked(addr, kind).unwrap();
                assert_eq!(pooled.last_round, locked.last_round);
                assert_eq!(
                    pooled.amount_without_pending_rewards,
                    locked.amount_without_pending_rewards
                );
                assert_eq!(pooled.account_data, locked.account_data);
                assert_eq!(pooled.assets, locked.assets);
            }
        }
        // And both are the go values (Online account: +75 pending).
        let l = adapter
            .account_lookup_locked(&who[0], LookupKind::Full)
            .unwrap();
        assert_eq!(
            l.account_data.micro_algos - l.amount_without_pending_rewards,
            75
        );
    }

    /// Review item 3 / Z3: a snapshot with no readable tip header is abandoned
    /// BEFORE any scan, and the locked path (file-backed, so no in-memory
    /// guess) reports the missing level as an error: no scan runs at all.
    #[tokio::test]
    async fn an_unreadable_tip_header_is_an_error_before_any_scan() {
        let dir = tempfile::tempdir().unwrap();
        let mut l = SqliteLedger::open_with_prefix(&dir.path().join("ledger")).unwrap();
        l.begin_block().unwrap();
        l.set_current_round(Round(1));
        l.put_block(1, CONSENSUS_V41, b"junk", b"junk").unwrap();
        l.put_block_cert(1, &[0x80]).unwrap();
        l.commit_block().unwrap();
        let adapter = make_adapter_with_ledger(Arc::new(Mutex::new(l)));
        assert!(adapter.read_pool().is_some());
        let scans = std::cell::Cell::new(0u32);
        let res = adapter.committed_read("test", ReadPath::Pool, |_, _| {
            scans.set(scans.get() + 1);
            Ok(())
        });
        assert!(matches!(res, Err(NodeError::Internal(_))));
        assert_eq!(scans.get(), 0, "no scan may run without a readable level");
        // Issue #2171: the unreadable level is deterministic, so the fresh
        // connection is not tried either.
        assert_eq!(adapter.read_pool().unwrap().fresh_resource_reads(), 0);
    }

    /// Review Z2: only snapshot-level failures fall back to the locked path; a
    /// deterministic error from the read itself is returned after exactly one
    /// scan, not repeated on the locked ledger.
    #[tokio::test]
    async fn a_read_error_is_returned_after_exactly_one_scan() {
        let (_dir, ledger, _) = file_backed_ledger_with_rewards_level();
        let adapter = make_adapter_with_ledger(ledger);
        assert!(adapter.read_pool().is_some());
        let scans = std::cell::Cell::new(0u32);
        let res: Result<(u64, u64, ()), _> =
            adapter.committed_read("test", ReadPath::Pool, |_, _| {
                scans.set(scans.get() + 1);
                Err(NodeError::Internal("boom".to_string()))
            });
        match res {
            Err(NodeError::Internal(m)) => assert_eq!(m, "boom"),
            other => panic!("expected the closure's error, got {other:?}"),
        }
        assert_eq!(scans.get(), 1, "the failing scan must not be repeated");
        // A successful read still runs once, on the pool.
        scans.set(0);
        let (round, level, _) = adapter
            .committed_read("test", ReadPath::Pool, |_, level| {
                scans.set(scans.get() + 1);
                Ok(level)
            })
            .unwrap();
        assert_eq!((round, level, scans.get()), (3, REWARDS_TIP_LEVEL, 1));
    }

    /// Review Z4: the base-above-level warning is limited by TIME (first event
    /// logs, then at most one per interval) and every occurrence is counted.
    #[test]
    fn base_above_level_warning_is_time_rate_limited_and_counted() {
        let last = Mutex::new(None);
        let t0 = std::time::Instant::now();
        let every = Duration::from_secs(60);
        assert!(rate_limit_allows(&last, t0, every));
        assert!(!rate_limit_allows(
            &last,
            t0 + Duration::from_secs(30),
            every
        ));
        assert!(!rate_limit_allows(
            &last,
            t0 + Duration::from_secs(59),
            every
        ));
        assert!(rate_limit_allows(
            &last,
            t0 + Duration::from_secs(61),
            every
        ));
        assert!(!rate_limit_allows(
            &last,
            t0 + Duration::from_secs(62),
            every
        ));

        let before = BASE_ABOVE_LEVEL_TOTAL.load(std::sync::atomic::Ordering::Relaxed);
        let mut a = AccountData {
            micro_algos: 5_000_000,
            rewards_base: 30,
            ..Default::default()
        };
        apply_pending_rewards(&mut a, 25, &Address([9; 32]), "t").unwrap();
        assert!(BASE_ABOVE_LEVEL_TOTAL.load(std::sync::atomic::Ordering::Relaxed) > before);
    }

    /// Review item 1: a rewards base ABOVE the tip's level (a catchpoint-restored
    /// or lagging ledger) must not turn a working endpoint into a 500: the
    /// account is served as stored. Only true arithmetic overflow is an error.
    #[tokio::test]
    async fn lookup_account_serves_a_base_above_the_level_as_stored() {
        let (_dir, ledger, who) = file_backed_ledger_with_rewards_level();
        let ahead = Address([0x61; 32]);
        {
            let mut l = ledger.lock().unwrap();
            l.set_account(
                &ahead,
                AccountData {
                    status: algo_types::AccountStatus::Online,
                    micro_algos: 5_000_000,
                    rewards_base: REWARDS_TIP_LEVEL + 5,
                    rewarded_micro_algos: 100,
                    ..Default::default()
                },
            );
        }
        let _ = who;
        let adapter = make_adapter_with_ledger(ledger);
        for l in [
            adapter.lookup_account(&ahead).await.unwrap(),
            adapter.lookup_account_basic(&ahead).await.unwrap(),
        ] {
            assert_eq!(l.amount_without_pending_rewards, 5_000_000);
            assert_eq!(l.account_data.micro_algos, 5_000_000);
            assert_eq!(l.account_data.rewarded_micro_algos, 100);
            assert_eq!(l.account_data.rewards_base, REWARDS_TIP_LEVEL + 5);
        }
    }

    /// Review item 7: an unreadable account row is an error, not a valid empty
    /// account with a `reward-base` stamped on it (only an ABSENT row is empty).
    #[tokio::test]
    async fn lookup_account_basic_reports_an_undecodable_row_as_an_error() {
        let (dir, ledger, who) = file_backed_ledger_with_rewards_level();
        let w = rusqlite::Connection::open(algo_ledger::tracker_path_for_prefix(
            &dir.path().join("ledger"),
        ))
        .unwrap();
        w.execute(
            "UPDATE accountbase SET data = ?1 WHERE address = ?2",
            rusqlite::params![vec![0xc1u8], who[0].0.to_vec()],
        )
        .unwrap();
        drop(w);
        let adapter = make_adapter_with_ledger(ledger);
        assert!(matches!(
            adapter.lookup_account_basic(&who[0]).await,
            Err(NodeError::Internal(_))
        ));
        assert!(matches!(
            adapter.lookup_account(&who[0]).await,
            Err(NodeError::Internal(_))
        ));
        // An absent row is still the empty account, as in go.
        assert!(adapter
            .lookup_account_basic(&Address([0x78; 32]))
            .await
            .is_ok());
    }

    /// Issue #2157: go reports an absent account as the zero record updated to
    /// the tip's level (`reward-base` = level, everything else 0).
    #[tokio::test]
    async fn lookup_account_of_an_absent_account_reports_the_tip_rewards_base() {
        let (_dir, ledger, _) = file_backed_ledger_with_rewards_level();
        let adapter = make_adapter_with_ledger(ledger);
        let l = adapter.lookup_account(&Address([0x77; 32])).await.unwrap();
        assert_eq!(l.account_data.micro_algos, 0);
        assert_eq!(l.account_data.rewards_base, REWARDS_TIP_LEVEL);
        let b = adapter
            .lookup_account_basic(&Address([0x77; 32]))
            .await
            .unwrap();
        assert_eq!(b.account_data.rewards_base, REWARDS_TIP_LEVEL);
    }

    /// The round of the full, the `exclude=all` and the locked lookup agree
    /// for the same state (all come from the committed round).
    #[tokio::test]
    async fn lookup_account_rounds_agree_across_full_basic_and_locked_paths() {
        let (_dir, ledger, who) = file_backed_ledger_with_seeded_account();
        let adapter = make_adapter_with_ledger(ledger.clone());
        let full = adapter.lookup_account(&who).await.unwrap();
        let basic = adapter.lookup_account_basic(&who).await.unwrap();
        let (locked_round, locked) = {
            let l = ledger.lock().unwrap();
            (
                l.last_committed_round().unwrap().unwrap(),
                account_resource_parts(&*l, &who, 0).unwrap(),
            )
        };
        assert_eq!(full.last_round, 3);
        assert_eq!(basic.last_round, full.last_round);
        assert_eq!(locked_round, full.last_round);
        assert_eq!(basic.account_data, full.account_data);
        assert_eq!(locked.account_data, full.account_data);
        assert_eq!(locked.assets, full.assets);
        assert_eq!(locked.created_assets, full.created_assets);
        assert_eq!(locked.app_local_states, full.app_local_states);
        assert_eq!(locked.created_apps, full.created_apps);
    }

    /// A `ResourceReads` stub that counts the resource scans.
    struct ScanCounter {
        account: Option<AccountData>,
        scans: std::cell::Cell<u32>,
    }

    impl ScanCounter {
        fn new(account: Option<AccountData>) -> Self {
            Self {
                account,
                scans: std::cell::Cell::new(0),
            }
        }
        fn scan<T>(&self, v: Vec<T>) -> Vec<T> {
            self.scans.set(self.scans.get() + 1);
            v
        }
    }

    impl algo_ledger::ResourceReads for ScanCounter {
        fn account_row(&self, _: &Address) -> Result<Option<AccountData>, algo_error::AlgoError> {
            Ok(self.account.clone())
        }
        fn committed_rewards_level(&self) -> Result<u64, algo_error::AlgoError> {
            Ok(0)
        }
        fn get_account(&self, _: &Address) -> Option<AccountData> {
            self.account.clone()
        }
        fn get_asset_holding(&self, _: &Address, _: u64) -> Option<AssetHolding> {
            None
        }
        fn get_asset_params(&self, _: u64) -> Option<AssetParamsRecord> {
            None
        }
        fn get_app_params(&self, _: u64) -> Option<AppParams> {
            None
        }
        fn get_app_local_state(&self, _: &Address, _: u64) -> Option<AppLocalState> {
            None
        }
        fn app_local_states_for_addr(&self, _: &Address) -> Vec<(u64, AppLocalState)> {
            self.scan(vec![])
        }
        fn asset_holdings_for_addr(&self, _: &Address) -> Vec<(u64, AssetHolding)> {
            self.scan(vec![(
                1,
                AssetHolding {
                    amount: 1,
                    frozen: false,
                },
            )])
        }
        fn created_assets_for_addr(&self, _: &Address) -> Vec<(u64, AssetParamsRecord)> {
            self.scan(vec![])
        }
        fn created_apps_for_addr(&self, _: &Address) -> Vec<(u64, AppParams)> {
            self.scan(vec![])
        }
        fn get_box(&self, _: u64, _: &[u8]) -> Option<Vec<u8>> {
            None
        }
        fn box_keys_for_app(&self, _: u64) -> Vec<Vec<u8>> {
            vec![]
        }
        fn box_keys_by_prefix_paginated(
            &self,
            _: u64,
            _: &[u8],
            _: Option<&[u8]>,
            _: Option<u64>,
            _: bool,
        ) -> (Vec<(Vec<u8>, Option<Vec<u8>>)>, bool) {
            (vec![], false)
        }
    }

    fn account_with_totals(
        assets: u64,
        created_assets: u64,
        apps: u64,
        created: u64,
    ) -> AccountData {
        AccountData {
            micro_algos: 5,
            total_assets_opted_in: assets,
            total_created_assets: created_assets,
            total_apps_opted_in: apps,
            total_created_apps: created,
            ..Default::default()
        }
    }

    /// go's AccountInformation checks the account record's totals against
    /// MaxAPIResourcesPerAccount BEFORE loading any resource: an over-limit
    /// account is not scanned (the REST handler turns the totals into the 400).
    #[test]
    fn account_over_the_resource_limit_is_rejected_without_scanning() {
        let r = ScanCounter::new(Some(account_with_totals(3, 2, 2, 1)));
        let parts = account_resource_parts(&r, &Address([1; 32]), 7).unwrap();
        assert_eq!(
            r.scans.get(),
            0,
            "no resource scan for an over-limit account"
        );
        assert!(parts.assets.is_empty());
        assert_eq!(parts.account_data.total_assets_opted_in, 3);
        assert_eq!(parts.account_data.total_created_apps, 1);
    }

    /// At the limit (totals == limit) and with no limit (0) the scans run.
    #[test]
    fn account_at_the_resource_limit_or_unlimited_is_scanned() {
        for limit in [8u64, 0] {
            let r = ScanCounter::new(Some(account_with_totals(3, 2, 2, 1)));
            let parts = account_resource_parts(&r, &Address([1; 32]), limit).unwrap();
            assert_eq!(r.scans.get(), 4, "limit {limit}");
            assert_eq!(parts.assets.len(), 1);
        }
    }

    /// Resource rows hang off the `accountbase` row: an address without one is
    /// an empty account (go: LookupLatest of an unknown address), not scanned.
    #[test]
    fn address_without_an_account_row_has_no_resources_and_no_scans() {
        let r = ScanCounter::new(None);
        let parts = account_resource_parts(&r, &Address([1; 32]), 0).unwrap();
        assert_eq!(r.scans.get(), 0);
        assert_eq!(parts.account_data, AccountData::default());
        assert!(parts.assets.is_empty() && parts.created_apps.is_empty());
    }

    /// go's `AccountDataToAccount` lists the record's resource maps; the
    /// `total-*` counters are the account row's own. They may differ (the row
    /// here claims no assets): the list follows the rows, the totals stay.
    #[test]
    fn resource_lists_follow_the_rows_and_totals_follow_the_account_row() {
        let r = ScanCounter::new(Some(account_with_totals(0, 0, 0, 0)));
        let parts = account_resource_parts(&r, &Address([1; 32]), 1).unwrap();
        assert_eq!(r.scans.get(), 4);
        assert_eq!(parts.assets.len(), 1);
        assert_eq!(parts.account_data.total_assets_opted_in, 0);
    }
}
