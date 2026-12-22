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

//! Transaction pool — caches validated transaction groups and assembles blocks.
//!
//! Mirrors `go-algorand/data/pools/transactionPool.go`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex, RwLock};

use algo_codec::compute_txn_id;
use algo_error::AlgoError;
use algo_types::{Address, Block, Digest, Round, SignedTransaction, TxnType};

use crate::config::PoolConfig;
use crate::error::{classify_pool_error, PoolError, PoolErrorTag};
use crate::fee::check_sufficient_fee;
use crate::status_cache::StatusCache;
use crate::traits::{BlockEvaluator, PoolLedger, VerificationHeader};

// ── Helper types ─────────────────────────────────────────────────

/// Location of a single transaction within the pool's group storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxnLocation {
    /// Index into the `Vec<Vec<SignedTransaction>>` of groups.
    pub group_index: usize,
    /// Index within the group.
    pub intra_index: usize,
}

/// Why block assembly stopped, go's `telemetryspec.AssembleBlock*` stop
/// reasons (`logging/telemetryspec/metric.go`, issue #2626).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssembleStopReason {
    /// The assembly deadline passed while evaluating the pending groups.
    Timeout,
    /// `AssembleBlock` gave up after the deadline and returned an empty block.
    TimeoutEmpty,
    /// The block was full.
    Full,
    /// Every pending group fit: no more transactions.
    Empty,
    /// The pool was more than two rounds behind the request.
    PoolBehind,
    /// The assembled block was a round too old.
    EvalOld,
    /// The block generation was abandoned since it is not needed.
    Abandon,
    /// An empty block was assembled because the pending evaluator could not
    /// generate one.
    GenerationError,
    /// An empty block was assembled because no local account could propose in
    /// the round and `GenerateBlock` was skipped.
    NoProposers,
}

impl AssembleStopReason {
    /// go's constant value (`AssembleBlockFull` is `"block-full"`, ...).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::TimeoutEmpty => "timeout-empty",
            Self::Full => "block-full",
            Self::Empty => "pool-empty",
            Self::PoolBehind => "pool-behind",
            Self::EvalOld => "eval-old",
            Self::Abandon => "block-abandon",
            Self::GenerationError => "generation-error",
            Self::NoProposers => "no-proposers",
        }
    }
}

/// The part of go's `telemetryspec.AssembleBlockMetrics` the pool computes
/// while it re-evaluates its pending groups (issue #2626).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AssembleBlockStats {
    /// Why assembly stopped (go's `StopReason`; `None` is go's empty string).
    pub stop_reason: Option<AssembleStopReason>,
    /// Number of pending groups re-evaluated (`StartCount`).
    pub start_count: usize,
    /// Groups pending in the pool that an earlier block already included
    /// (`EarlyCommittedCount`).
    pub early_committed_count: u64,
}

/// Results of an asynchronous block-assembly attempt.
#[derive(Default)]
struct AssemblyResults {
    /// Stats of the assembly (go's `assemblyResults.stats`).
    stats: AssembleBlockStats,
    /// Whether assembly completed (or was abandoned).
    ok: bool,
    /// The generated block, if successful.
    block: Option<Block>,
    /// Error from assembly, if any.
    err: Option<AlgoError>,
    /// The round we started evaluating.
    round_started_evaluating: Round,
    /// Mirror of `ok` for lock-free inspection from the `on_new_block` path.
    assembly_completed_or_abandoned: bool,
    /// No local account could propose when recomputation started (go's
    /// `skipped`): `ok` is also set but `block` is `None`, so `assemble_block`
    /// must build an empty block.
    skipped: bool,
}

// ── Inner state (behind `mu`) ────────────────────────────────────

/// How many blocks' committed-txid sets a paused pool remembers (issue
/// #1683). Roughly `MaxTxnLife`-scale; older blocks' transactions have
/// expired from the pending set anyway.
const MAX_PAUSED_BLOCKS: usize = 1000;

/// Minimum spacing between failed on-demand evaluator rebuild attempts within
/// one ledger round (issue #1683).
const REPRIME_RETRY_INTERVAL: Duration = Duration::from_secs(1);

/// How long `recompute_block_evaluator` may spend evaluating pending groups
/// after the proposal is assembled: about half a round, long enough for a pool
/// that holds a few blocks of transactions, and short enough for the pool to
/// keep up with the ledger (go `defaultReevalTimeBudget`).
const DEFAULT_REEVAL_TIME_BUDGET: Duration = Duration::from_millis(1500);

/// One in this many transactions of the pool is kept for the groups without an
/// application call (go `appCallReservedPoolPart`).
const APP_CALL_RESERVED_POOL_PART: usize = 10;

/// State protected by the main mutex (`mu`).
///
/// Matches the fields that live behind `pool.mu` in go-algorand.
struct PoolInner {
    /// Transaction groups staged for the next block via `remember()`.
    /// Committed to `pending` via `remember_commit()`.
    remembered_tx_groups: Vec<Vec<SignedTransaction>>,

    /// Quick lookup of remembered transactions by ID.
    remembered_txids: HashMap<Digest, SignedTransaction>,

    /// The evaluator building the current pending block.
    evaluator: Option<Box<dyn BlockEvaluator>>,

    /// Issue #1683: while `true` the pool must not hold (or build) an
    /// evaluator, because the evaluator's ledger read snapshot would pin the
    /// tracker WAL for the length of a live catchpoint catchup. Every path
    /// that would build one (`on_new_block`, `ensure_evaluator_primed`,
    /// `recompute_block_evaluator`) is a no-op, and admission fails with
    /// [`PoolError::NodeCatchingUp`].
    evaluator_paused: bool,

    /// Set when the evaluator was paused and not yet rebuilt: `remember` and
    /// `test` then rebuild it on demand (once unpaused) instead of failing
    /// with `NoPendingBlockEvaluator` until some later block arrives. A pool
    /// that was never paused keeps go's behaviour (no evaluator until the
    /// first `on_new_block`).
    reprime_on_demand: bool,

    /// Committed-txid sets of the blocks that arrived while paused (bounded to
    /// [`MAX_PAUSED_BLOCKS`]), reduced to the txids matching a pending or
    /// remembered transaction; merged into the next recompute so groups those
    /// blocks confirmed are recorded as confirmed, not re-evaluated into an
    /// error.
    paused_committed: VecDeque<HashSet<Digest>>,

    /// Highest block round `on_new_block` has recorded while paused: a
    /// re-delivered older (or the same) block must not be recorded or counted
    /// toward the fee threshold twice.
    paused_last_round: Option<Round>,

    /// Ledger round and time of the last on-demand rebuild attempt, so a
    /// failing rebuild is retried at most once per
    /// [`REPRIME_RETRY_INTERVAL`] per round instead of inside every
    /// `remember()`/`test()` under the pool mutex.
    reprime_attempt: Option<(Round, Instant)>,

    /// Why the last evaluator rebuild failed (cleared on success), so an
    /// unpaused pool that cannot rebuild reports the real fault instead of a
    /// misleading "catching up".
    last_rebuild_error: Option<String>,

    /// The group being fed to the evaluator was already verified against the
    /// latest committed block (go `Remember`'s precondition), so a verification
    /// failure of the evaluator, which verifies against the header of the block
    /// being assembled, is go's `ErrTxPoolVerifyError` (issue #2624). Set around
    /// [`TransactionPool::remember_verified`] and the recompute loop.
    groups_pre_verified: bool,

    /// Stats of the recompute in progress (`Some` only inside
    /// `recompute_block_evaluator`'s loop, go's `recomputing` flag).
    recompute_stats: Option<AssembleBlockStats>,

    /// A panic of the evaluator was recovered and left it half-applied: it
    /// refuses further work until it is rebuilt (go `ErrEvaluatorCorruptedState`).
    evaluator_corrupted: bool,

    /// Number of "whole blocks" worth of transactions that have accumulated.
    /// Drives the exponential fee ramp.
    num_pending_whole_blocks: u64,

    /// Fee threshold multiplier — grows exponentially under load.
    fee_threshold_multiplier: u64,

    /// The time `recompute_block_evaluator` may spend evaluating pending
    /// groups, in nanoseconds. Signed, as go's `reevalTimeBudget` is: a test
    /// sets a negative one to have it spent from the start.
    reeval_time_budget: i64,

    /// Size of the pending groups that the last `recompute_block_evaluator`
    /// kept pending without evaluating them.
    deferred_bytes: usize,

    /// The size that each pending group took in a block when the evaluator, or
    /// one before it, last evaluated it, by the ID of its first transaction.
    group_block_bytes: HashMap<Digest, usize>,

    /// The header the pending groups were last verified under.
    pending_header: VerificationHeader,

    /// The protocol or a special address changed, so the pending groups must
    /// be verified again as they are re-evaluated: they passed under the old
    /// header.
    replay_needs_verify: bool,

    /// A replay with `replay_needs_verify` deferred groups. They were not
    /// verified under `pending_header`, so the next replay verifies again even
    /// if the header does not change.
    deferred_unverified: bool,

    /// Time spent generating blocks since the recompute began: adding a group
    /// also generates the proposal when a block fills up, and that is not
    /// evaluation of the group.
    block_generation: Duration,

    /// Status cache for recently evicted/committed transactions.
    status_cache: StatusCache,
}

// ── Pending state (behind `pending_mu`) ──────────────────────────

/// State protected by the pending read-write lock (`pending_mu`).
///
/// Readers can snapshot pending transaction groups and IDs without
/// blocking `remember()`.
struct PendingState {
    /// Transaction groups ready for proposal, in order.
    tx_groups: Vec<Vec<SignedTransaction>>,

    /// All pending transaction IDs mapped to their signed txn.
    txids: HashMap<Digest, SignedTransaction>,

    /// Whether a state-proof txn already overflowed the pool capacity.
    stateproof_overflowed: bool,
}

/// What a `recompute_block_evaluator` pass has deferred: kept pending, in its
/// place, without evaluating it.
#[derive(Default)]
struct Deferral {
    /// Why no further group is evaluated.
    reason: Option<&'static str>,
    count: usize,
    /// Size of the deferred groups.
    bytes: usize,
    /// The senders of the groups deferred while later groups are still
    /// evaluated. A later group of such a sender is deferred too: evaluated and
    /// proposed ahead of the deferred group, it could leave the sender unable
    /// to pay for that group, as a payment that closes the account does.
    ///
    /// The groups of other senders are not held back, although one of them can
    /// also change what a deferred group depends on. Such a deferred group
    /// fails once the proposal is committed, and is then dropped.
    senders: HashSet<Address>,
    /// The pool's `group_block_bytes` before this pass.
    last_group_block_bytes: HashMap<Digest, usize>,
}

/// Whether `txgroup` has an application call. Only such a group can be
/// expensive to evaluate (go `hasAppCall`).
fn has_app_call(txgroup: &[SignedTransaction]) -> bool {
    txgroup.iter().any(|t| t.txn.txn_type == TxnType::Appl)
}

/// go `checkLastValid`: the `bookkeeping.TxnDeadError{Early: false}` of a
/// transaction of `txgroup` that is no longer valid in `round`, whose text
/// `Remember` wraps with only its own frame (issue #1974).
fn check_last_valid(txgroup: &[SignedTransaction], round: Round) -> Result<(), PoolError> {
    match txgroup.iter().find(|t| t.txn.last_valid < round) {
        None => Ok(()),
        Some(t) => Err(PoolError::TxnRejected {
            message: format!(
                "txn dead: round {} outside of {}--{}",
                round.0, t.txn.first_valid.0, t.txn.last_valid.0
            ),
            class: algo_error::RejectClass::Other,
            detail: None,
        }),
    }
}

/// The size of the transactions in the block that `evaluator` is filling. It
/// has no getter for it, as go's does not.
fn evaluator_txn_bytes(evaluator: &mut Option<Box<dyn BlockEvaluator>>) -> usize {
    evaluator.as_mut().map_or(0, |e| {
        let txn_bytes = e.reset_txn_bytes();
        e.restore_txn_bytes(txn_bytes);
        txn_bytes
    })
}

/// go's `ledgercore.ErrEvaluatorCorruptedState`, as the assembly's error.
fn corrupted_evaluator_error() -> AlgoError {
    AlgoError::Ledger {
        message: PoolError::EvaluatorCorruptedState.to_string(),
    }
}

/// Whether an evaluator error is "the block is full": go's
/// `ledgercore.ErrNoSpace` (`block does not have space for transaction`), which
/// the pool answers by starting another pending block.
/// go `ledgercore.ErrNoSpace.Error()`.
const NO_SPACE_TEXT: &str = "block does not have space for transaction";

fn is_no_space_text(text: &str) -> bool {
    text.contains("does not have space for transaction")
        || text.contains("no space")
        || text.contains("NoSpace")
}

/// The [`PoolError`] for an evaluator's rejection `e` of a group. A lease
/// conflict is go's typed `LeaseInLedgerError` (`RejectClass::LeaseInLedger`,
/// whose `in_block` is go's `InBlockEvaluator` and picks the `lease` /
/// `lease_eval` tag); no evaluator reports one untyped (issue #2127).
fn pool_error_from_evaluator(e: &AlgoError) -> PoolError {
    // Capture structured pc/group-index/app-index/eval-states diagnostics
    // -- see `AlgoError::avm_eval_detail` (issue #1135), which walks `e`'s
    // source chain for an `AlgoError::AvmLogicSig`.
    if e.is_batch_sig_failure() {
        return PoolError::SignatureBatchFailed;
    }
    let detail = e.avm_eval_detail();
    let message = e.to_string();
    // go's `ledgercore.ErrNoSpace` reaches `Remember` unwrapped (issue #2698:
    // go `TransactionPool.Remember: block does not have space for
    // transaction`, algod-rust had `... TransactionPool.ingest: ledger error:
    // ...`).
    if !matches!(e, AlgoError::Rejected { .. }) && message.ends_with(NO_SPACE_TEXT) {
        return PoolError::NoSpace;
    }
    // The evaluator reports a refused transaction as the typed `Rejected`
    // (go's `transaction <txid>: ...` text, issue #1776; go's typed
    // `checkDup` errors, issue #2127): map the type, never the text.
    if let AlgoError::Rejected { class, .. } = e {
        PoolError::TxnRejected {
            message,
            class: *class,
            detail,
        }
    } else if let Some(detail) = detail {
        PoolError::EvaluatorWithDetail(message, detail)
    } else {
        PoolError::Evaluator(message)
    }
}

// ── Assembly state (behind `assembly_mu`) ────────────────────────

/// State related to the block-assembly handshake between
/// `on_new_block()` / `recompute_block_evaluator()` and `assemble_block()`.
struct AssemblyState {
    deadline: Option<Instant>,
    round: Round,
    results: AssemblyResults,
}

// ── TransactionPool ──────────────────────────────────────────────

/// A pool of validated transaction groups, mirroring go-algorand's
/// `TransactionPool`.
///
/// The pool prepares valid blocks for proposal and caches validated
/// transaction groups.  It enforces fee-priority ordering under load
/// using an exponential fee ramp.
pub struct TransactionPool {
    // ── immutable after construction ──
    config: PoolConfig,
    ledger: Arc<dyn PoolLedger>,

    // ── concurrency primitives ──
    /// Main lock protecting evaluator, remembered groups, fee state.
    mu: Mutex<PoolInner>,

    /// Read-write lock for pending groups/IDs — readers do not block
    /// `remember()` except during `remember_commit()`.
    pending_mu: RwLock<PendingState>,

    /// Lock for the assembly handshake.
    assembly_mu: Mutex<AssemblyState>,

    /// Condvar signalled when assembly results become available.
    assembly_cond: Condvar,

    /// The node's participation accounts (go's `pool.vac`). `None` (tools and
    /// tests that call `assemble_block` directly) generates a block every
    /// round.
    voting_accounts: Option<Arc<dyn crate::traits::VotingAccountSupplier>>,

    /// Condvar associated with `mu`, signalled by `on_new_block()` after
    /// rebuilding the evaluator. Mirrors Go's `pool.cond`.
    cond: Condvar,

    /// Atomic fee-per-byte for fast lock-free reads via `fee_per_byte()`.
    fee_per_byte: AtomicU64,

    /// Whether the pool is shutting down.
    shutdown: AtomicBool,

    /// Lock-free mirror of `PoolInner::evaluator_paused` (written under `mu`),
    /// so async callers can ask "is the node catching up?" without taking the
    /// blocking pool mutex on a tokio worker.
    paused_flag: AtomicBool,

    /// Per-tag counters for transaction groups evicted during
    /// re-evaluation (issue #1134), mirroring go's `txPoolReevalCounter`.
    reeval_counter: crate::metrics::TxPoolReevalCounter,
}

impl TransactionPool {
    /// Create a new transaction pool.
    ///
    /// Mirrors `MakeTransactionPool` in go-algorand.
    pub fn new(config: PoolConfig, ledger: Arc<dyn PoolLedger>) -> Self {
        let config = PoolConfig {
            exponential_increase_factor: config.exponential_increase_factor.max(1),
            ..config
        };

        let inner = PoolInner {
            remembered_tx_groups: Vec::new(),
            remembered_txids: HashMap::new(),
            evaluator: None,
            evaluator_paused: false,
            reprime_on_demand: false,
            paused_committed: VecDeque::new(),
            paused_last_round: None,
            reprime_attempt: None,
            last_rebuild_error: None,
            groups_pre_verified: false,
            recompute_stats: None,
            evaluator_corrupted: false,
            num_pending_whole_blocks: 0,
            fee_threshold_multiplier: 0,
            reeval_time_budget: DEFAULT_REEVAL_TIME_BUDGET
                .max(config.proposal_assembly_time)
                .as_nanos()
                .try_into()
                .unwrap_or(i64::MAX),
            deferred_bytes: 0,
            group_block_bytes: HashMap::new(),
            pending_header: VerificationHeader::default(),
            replay_needs_verify: false,
            deferred_unverified: false,
            block_generation: Duration::ZERO,
            status_cache: StatusCache::new(config.pool_size),
        };

        let pending = PendingState {
            tx_groups: Vec::new(),
            txids: HashMap::new(),
            stateproof_overflowed: false,
        };

        let assembly = AssemblyState {
            deadline: None,
            round: Round(0),
            results: AssemblyResults::default(),
        };

        TransactionPool {
            config,
            ledger,
            mu: Mutex::new(inner),
            pending_mu: RwLock::new(pending),
            assembly_mu: Mutex::new(assembly),
            assembly_cond: Condvar::new(),
            voting_accounts: None,
            cond: Condvar::new(),
            fee_per_byte: AtomicU64::new(0),
            shutdown: AtomicBool::new(false),
            paused_flag: AtomicBool::new(false),
            reeval_counter: crate::metrics::TxPoolReevalCounter::new(),
        }
    }

    /// Attach the supplier of the node's participation accounts (go's
    /// `MakeTransactionPool(..., vac)`).
    #[must_use]
    pub fn with_voting_accounts(
        mut self,
        supplier: Arc<dyn crate::traits::VotingAccountSupplier>,
    ) -> Self {
        self.voting_accounts = Some(supplier);
        self
    }

    /// go's `getVotingAccountsForRound`: empty without a supplier. `None` when
    /// the supplier could not read its registry (the round is then not
    /// treated as having no proposer).
    fn voting_accounts_for_round(&self, round: Round) -> Option<Vec<Address>> {
        let supplier = self.voting_accounts.as_ref()?;
        match supplier.voting_accounts_for_round(round) {
            Ok(accounts) => Some(accounts),
            Err(e) => {
                tracing::warn!(round = round.0, error = %e, "pool: cannot read the voting accounts");
                None
            }
        }
    }

    // ── Public query methods ─────────────────────────────────────

    /// Return the current minimum fee-per-byte required to enter the pool.
    pub fn fee_per_byte(&self) -> u64 {
        self.fee_per_byte.load(Ordering::Relaxed)
    }

    /// Per-tag counters for transaction groups evicted during
    /// re-evaluation (issue #1134). Go: `txPoolReevalCounter`. Exposed so
    /// `GET /metrics` can render it alongside the pool's other
    /// operational counters.
    pub fn reeval_counter(&self) -> &crate::metrics::TxPoolReevalCounter {
        &self.reeval_counter
    }

    /// Return the pool's backing [`PoolLedger`].
    ///
    /// Issue #1043: exposed so an inbound-transaction-admission caller
    /// (e.g. `algo_network::TxTagHandler`) can look up the current round's
    /// [`BlockHeader`]/[`ConsensusParams`] to build the
    /// `algo_validate::VerificationContext` a `BatchVerifier` submission
    /// needs, without duplicating the pool's own round-lookup logic.
    pub fn ledger(&self) -> &Arc<dyn PoolLedger> {
        &self.ledger
    }

    /// Number of individual pending transactions (not groups).
    pub fn pending_count(&self) -> usize {
        let pending = self.pending_mu.read();
        pending.tx_groups.iter().map(|g| g.len()).sum()
    }

    /// Whether `txid` is a transaction currently pending in the pool (as
    /// opposed to one only remembered in the status cache).
    pub fn is_pending(&self, txid: &Digest) -> bool {
        self.pending_mu.read().txids.contains_key(txid)
    }

    /// Return the IDs of all pending transactions.
    pub fn pending_tx_ids(&self) -> Vec<Digest> {
        let pending = self.pending_mu.read();
        pending.txids.keys().copied().collect()
    }

    /// Return a snapshot of the pending transaction groups, in proposal order.
    pub fn pending_tx_groups(&self) -> Vec<Vec<SignedTransaction>> {
        let pending = self.pending_mu.read();
        pending.tx_groups.clone()
    }

    /// Return all pending transactions sent by (or authorized by) `addr`.
    ///
    /// Matches transactions where `txn.sender == addr` or where
    /// `auth_addr == Some(addr)` (rekeyed accounts).
    ///
    /// Mirrors the address filter in Go's REST handler
    /// `getPendingTransactions` which calls `txn.Txn.MatchAddress`.
    pub fn pending_by_address(&self, addr: &Address) -> Vec<SignedTransaction> {
        let pending = self.pending_mu.read();
        let mut result = Vec::new();
        for group in &pending.tx_groups {
            for txn in group {
                if txn.txn.sender == *addr || txn.auth_addr.as_ref() == Some(addr) {
                    result.push(txn.clone());
                }
            }
        }
        result
    }

    // ── Capacity check ──────────────────────────────────────────

    /// Check whether the pool has room for `tx_group`.
    ///
    /// Mirrors `checkPendingQueueSize()` in go-algorand: the pool counts
    /// transactions, not groups. A group with an application call is held to a
    /// lower limit, which leaves one in [`APP_CALL_RESERVED_POOL_PART`] of the
    /// pool to the others: such groups can stay pending for long without being
    /// evaluated or dropped (`recompute_block_evaluator`), and would otherwise
    /// keep payments, key registrations and heartbeats out of a full pool.
    ///
    /// `Ok(true)`: the group is a state proof that is allowed to go over the
    /// limit, once. `ingest` records that it did, after it added the group.
    fn check_pending_queue_size(&self, tx_group: &[SignedTransaction]) -> Result<bool, PoolError> {
        let mut limit = self.config.pool_size;
        if has_app_call(tx_group) {
            limit -= limit / APP_CALL_RESERVED_POOL_PART;
        }
        let pending = self.pending_mu.read();
        if pending.txids.len() + tx_group.len() <= limit {
            return Ok(false);
        }
        let state_proof = tx_group.len() == 1 && tx_group[0].txn.txn_type == TxnType::Stpf;
        if state_proof && !pending.stateproof_overflowed {
            return Ok(true);
        }
        Err(PoolError::PendingQueueFull)
    }

    // ── Fee computation ─────────────────────────────────────────

    /// Recompute the fee-per-byte threshold and update the atomic counter.
    ///
    /// Mirrors `computeFeePerByte()` in go-algorand. Must be called
    /// with `mu` held.
    fn recompute_fee_per_byte(&self, inner: &PoolInner) -> u64 {
        // Baseline threshold fee per byte is 1.
        let mut fee = 1u64;

        // Scale by the fee threshold multiplier.
        fee = fee.saturating_mul(inner.fee_threshold_multiplier);

        // If multiplier is 0 but there's load, bump to 1 to make
        // the exponential growth valid.
        if fee == 0 && inner.num_pending_whole_blocks > 1 {
            fee = 1;
        }

        // Exponential growth for multiple pending blocks.
        for _ in 0..inner.num_pending_whole_blocks.saturating_sub(1) {
            fee = fee.saturating_mul(self.config.exponential_increase_factor);
        }

        self.fee_per_byte.store(fee, Ordering::Relaxed);
        fee
    }

    // ── Duplicate detection ─────────────────────────────────────

    /// go `checkPendingDuplicate`: a `TransactionInLedgerError` if `tx_group`
    /// is already pending, which the evaluator does not detect for a group that
    /// `recompute_block_evaluator` kept pending without evaluating it.
    ///
    /// Only the first transaction is looked up. Its ID covers its group ID, so
    /// it is pending exactly if the group is.
    fn check_pending_duplicate(&self, tx_group: &[SignedTransaction]) -> Result<(), PoolError> {
        let Some(first) = tx_group.first() else {
            return Ok(());
        };
        let txid = compute_txn_id(&first.txn);
        if !self.pending_mu.read().txids.contains_key(&txid) {
            return Ok(());
        }
        Err(PoolError::TxnRejected {
            message: format!("transaction already in ledger: {txid}"),
            class: algo_error::RejectClass::TxidInLedger { in_block: true },
            detail: None,
        })
    }

    /// Check if any transaction in the group is already known
    /// (in pending or remembered txid maps).
    ///
    /// This provides early rejection before hitting the evaluator.
    fn check_duplicate(
        &self,
        tx_group: &[SignedTransaction],
        inner: &PoolInner,
    ) -> Result<(), PoolError> {
        let pending = self.pending_mu.read();
        for txn in tx_group {
            let txid = compute_txn_id(&txn.txn);
            if pending.txids.contains_key(&txid) || inner.remembered_txids.contains_key(&txid) {
                return Err(PoolError::DuplicateTxn(txid));
            }
            // A transaction that already confirmed and cleared the pending
            // pool wouldn't be caught by the check above — go's evaluator
            // catches this via the ledger's txtail duplicate check
            // (`ledgercore.TransactionInLedgerError`); we don't route
            // through a real evaluator here, so ask the ledger directly.
            if self.ledger.contains_confirmed_txid(txid) {
                return Err(PoolError::AlreadyInLedger(txid));
            }
        }
        Ok(())
    }

    // ── Ingest ──────────────────────────────────────────────────

    /// Internal ingestion: validate and store a transaction group.
    ///
    /// The caller must pass in the `MutexGuard` for `mu` (not just the inner
    /// data) because the wait-for-`OnNewBlock` loop needs to temporarily
    /// release the lock via a condvar wait.
    ///
    /// Mirrors `ingest()` in go-algorand (non-recomputing path).
    fn ingest(
        &self,
        tx_group: &[SignedTransaction],
        guard: &mut parking_lot::MutexGuard<'_, PoolInner>,
    ) -> Result<(), PoolError> {
        if guard.evaluator_paused {
            return Err(PoolError::NodeCatchingUp);
        }
        self.maybe_reprime(guard);
        if guard.evaluator.is_none() {
            return Err(Self::no_evaluator_error(guard));
        }

        self.check_pending_duplicate(tx_group)?;

        // Wait for OnNewBlock to catch up to the ledger.
        //
        // Mirrors Go lines 435-450: if the evaluator's round is behind
        // ledger.Latest(), wait on pool.cond (which temporarily releases mu)
        // until OnNewBlock rebuilds the evaluator or the timeout expires.
        {
            let latest = self.ledger.latest();
            let wait_expires = Instant::now() + self.config.timeout_on_new_block;
            let mut waited = false;

            while guard
                .evaluator
                .as_ref()
                .is_some_and(|e| e.round() <= latest)
                && Instant::now() < wait_expires
            {
                let timeout = wait_expires.saturating_duration_since(Instant::now());
                self.cond.wait_for(guard, timeout);

                if guard.evaluator_paused {
                    return Err(PoolError::NodeCatchingUp);
                }
                if guard.evaluator.is_none() {
                    return Err(Self::no_evaluator_error(guard));
                }
                if self.is_shutdown() {
                    return Err(PoolError::PoolShutdown);
                }
                waited = true;
            }
            if waited {
                // The wait released `mu`, so the group may have become pending
                // in the meantime.
                self.check_pending_duplicate(tx_group)?;
            }
        }

        // `test()` and `remember()` check the queue size before they take
        // `mu`, so any number of callers can pass it for the same free space,
        // or for the one state proof allowed over the limit.
        let stateproof_overflow = self.check_pending_queue_size(tx_group)?;

        // Fee check: use the current fee-per-byte.
        let fee_per_byte = self.recompute_fee_per_byte(guard);
        let consensus = self
            .ledger
            .consensus_params(self.ledger.latest())
            .unwrap_or_default();

        let group_size = tx_group.len();
        for txn in tx_group {
            check_sufficient_fee(txn, fee_per_byte, &consensus, group_size)?;
        }

        // Duplicate check. go has no such pass: `checkDup` runs per
        // transaction inside the evaluator, between `Alive` and the
        // authorizer, so the first failing member of a group decides the
        // error. An evaluator that runs it itself (`checks_duplicates`) is
        // left to; the pool's pass stays for one that does not (issue #2130).
        if !guard
            .evaluator
            .as_ref()
            .is_some_and(|e| e.checks_duplicates())
        {
            self.check_duplicate(tx_group, guard)?;
        }

        self.evaluate_and_stage(tx_group, guard)?;
        if stateproof_overflow {
            self.pending_mu.write().stateproof_overflowed = true;
        }
        Ok(())
    }

    /// The end of go's `ingest()`, for a new group and for a pending one alike:
    /// feed the group to the evaluator (with "no space" handling), record the
    /// size it took and store it in the remembered collections.
    fn evaluate_and_stage(
        &self,
        tx_group: &[SignedTransaction],
        inner: &mut PoolInner,
    ) -> Result<(), PoolError> {
        let whole_blocks_before = inner.num_pending_whole_blocks;
        let bytes_before = evaluator_txn_bytes(&mut inner.evaluator);
        self.add_to_pending_block_evaluator(tx_group, inner)?;
        // A group that did not fit in the rest of a block is the first in the
        // next one.
        let mut group_bytes = evaluator_txn_bytes(&mut inner.evaluator);
        if inner.num_pending_whole_blocks == whole_blocks_before {
            group_bytes = group_bytes.saturating_sub(bytes_before);
        }
        let group_id = Self::stage(tx_group, inner);
        inner.group_block_bytes.insert(group_id, group_bytes);
        Ok(())
    }

    /// Store a group in the remembered collections and return the ID of its
    /// first transaction.
    fn stage(tx_group: &[SignedTransaction], inner: &mut PoolInner) -> Digest {
        inner.remembered_tx_groups.push(tx_group.to_vec());
        let mut group_id = None;
        for txn in tx_group {
            let txid = compute_txn_id(&txn.txn);
            group_id.get_or_insert(txid);
            inner.remembered_txids.insert(txid, txn.clone());
        }
        group_id.unwrap_or(Digest([0; 32]))
    }

    // ── Remember commit ─────────────────────────────────────────

    /// Flush remembered transactions to the pending collections.
    ///
    /// When `flush` is true, pending is replaced entirely by remembered
    /// (used during `recompute_block_evaluator`). When false, remembered
    /// is appended to pending (used after `Remember()`).
    ///
    /// Assumes `mu` is held. Acquires `pending_mu` for writing.
    fn remember_commit(&self, inner: &mut PoolInner, flush: bool) {
        let mut pending = self.pending_mu.write();

        if flush {
            pending.tx_groups = std::mem::take(&mut inner.remembered_tx_groups);
            pending.txids = std::mem::take(&mut inner.remembered_txids);
            pending.stateproof_overflowed = false;
            self.ledger.update_pinned_verified(&pending.txids);
        } else {
            pending.tx_groups.append(&mut inner.remembered_tx_groups);
            for (txid, txn) in inner.remembered_txids.drain() {
                pending.txids.insert(txid, txn);
            }
        }

        inner.remembered_tx_groups = Vec::new();
        inner.remembered_txids = HashMap::new();
    }

    // ── Block evaluator recomputation ────────────────────────────

    /// Rebuild the block evaluator from scratch and re-feed surviving
    /// pending transactions.
    ///
    /// Mirrors `recomputeBlockEvaluator()` in go-algorand:
    /// 1. Clear the current evaluator
    /// 2. Get the latest block header from the ledger
    /// 3. Create a new evaluator via `start_evaluator()`
    /// 4. Snapshot the current pending transaction groups
    /// 5. For each group:
    ///    - Skip if already committed (in `committed_txids`)
    ///    - Keep it pending without evaluating it (`defer_group`) once the time
    ///      budget is spent or the ledger has reached the round, while the
    ///      application calls are over their share of the proposal's time, or
    ///      behind a deferred group of the same sender
    ///    - Feed through the new evaluator via `add_to_block_evaluator()`
    ///    - If re-evaluation fails, record the error in the status cache,
    ///      unless a group ahead of it was deferred: then it is deferred too
    /// 6. Flush the surviving groups into pending (replacing old pending state)
    ///
    /// Assumes `mu` is held by the caller.
    ///
    /// `force_assembly` generates a block even without possible proposers
    /// (dev mode).
    fn recompute_block_evaluator(
        &self,
        inner: &mut PoolInner,
        committed_txids: &HashSet<Digest>,
        force_assembly: bool,
    ) {
        inner.evaluator = None;
        inner.evaluator_corrupted = false;
        inner.deferred_bytes = 0;
        if inner.evaluator_paused {
            // Issue #1683: paused for a live catchup -- build nothing. The
            // pending groups stay; `resume_evaluator` rebuilds from the
            // ledger's then-current tip.
            return;
        }

        // Blocks that committed while paused: their transactions count as
        // committed too (confirmed marker in the status cache, not a
        // re-evaluation error).
        let merged_committed: HashSet<Digest>;
        let committed_txids = if inner.paused_committed.is_empty() {
            committed_txids
        } else {
            // Cloned, not drained: if the rebuild below fails, the sets must
            // still be there for the next attempt.
            let mut all = committed_txids.clone();
            for set in &inner.paused_committed {
                all.extend(set.iter().copied());
            }
            merged_committed = all;
            &merged_committed
        };

        let latest = self.ledger.latest();
        let prev_hdr = match self.ledger.block_hdr(latest) {
            Ok(hdr) => hdr,
            Err(e) => {
                // Cannot proceed without the header.
                tracing::warn!(error = %e, "pool: cannot read the latest block header; no block evaluator");
                inner.last_rebuild_error = Some(format!("block header: {e}"));
                return;
            }
        };

        // Snapshot the current pending transaction groups (read lock).
        let txgroups: Vec<Vec<SignedTransaction>> = {
            let pending = self.pending_mu.read();
            pending.tx_groups.clone()
        };

        let eval_round = Round(latest.0 + 1);

        // Reset assembly results for this new round. Without a possible
        // proposer, go still evaluates the transactions but skips
        // `GenerateBlock`, and wakes an `AssembleBlock` already waiting.
        {
            let proposers = self.voting_accounts_for_round(eval_round);
            let mut asm = self.assembly_mu.lock();
            asm.results = AssemblyResults {
                round_started_evaluating: eval_round,
                ..Default::default()
            };
            if !force_assembly && proposers.as_ref().is_some_and(|p| p.is_empty()) {
                asm.results.skipped = true;
                asm.results.ok = true;
                asm.results.assembly_completed_or_abandoned = true;
                self.assembly_cond.notify_all();
            }
        }

        // Reset pending whole blocks count for the new evaluator.
        inner.num_pending_whole_blocks = 0;

        // Create a new evaluator for the next round.
        let pending_count = txgroups.iter().map(|g| g.len()).sum::<usize>();
        let hint = pending_count.saturating_sub(committed_txids.len());
        let new_eval = match self.ledger.start_evaluator(prev_hdr, hint, 0) {
            Ok(eval) => eval,
            Err(e) => {
                // Cannot start evaluator; leave the pool without one.
                tracing::warn!(error = %e, "pool: cannot start a block evaluator");
                inner.last_rebuild_error = Some(format!("start evaluator: {e}"));
                return;
            }
        };
        let header = new_eval.verification_header();
        inner.replay_needs_verify = inner.deferred_unverified || inner.pending_header != header;
        inner.pending_header = header;
        inner.evaluator = Some(new_eval);
        inner.reprime_on_demand = false;
        inner.reprime_attempt = None;
        inner.last_rebuild_error = None;
        inner.paused_committed.clear();

        // Clear remembered state -- we are rebuilding from scratch.
        inner.remembered_tx_groups = Vec::new();
        inner.remembered_txids = HashMap::new();

        // Re-feed surviving transactions through the new evaluator.
        inner.recompute_stats = Some(AssembleBlockStats {
            start_count: txgroups.len(),
            stop_reason: Some(AssembleStopReason::Empty),
            ..Default::default()
        });
        inner.block_generation = Duration::ZERO;
        let first_group_time = Instant::now();
        // The time spent evaluating groups, and the part of it spent on groups
        // with application calls.
        let mut eval_time = Duration::ZERO;
        let mut app_eval_time = Duration::ZERO;
        // Until the proposal is generated, groups with application calls get two
        // thirds of the proposal assembly time. Only such groups take long to
        // evaluate, and with all of it they would keep the groups behind them,
        // which take next to none of it each, out of the proposal. The groups
        // over that are deferred.
        let assembly_time = self.config.proposal_assembly_time;
        let app_call_share = assembly_time - assembly_time / 3;
        // `evaluate_and_stage` fills the sizes in again for the groups that are
        // evaluated; the ones that are deferred keep the size they had.
        let mut deferral = Deferral {
            last_group_block_bytes: std::mem::take(&mut inner.group_block_bytes),
            ..Default::default()
        };
        for txgroup in &txgroups {
            if txgroup.is_empty() {
                continue;
            }

            // Skip groups where the first transaction was already committed.
            // In Go, committed txids are checked by the first txn in the group.
            let first_txid = compute_txn_id(&txgroup[0].txn);
            if committed_txids.contains(&first_txid) {
                if let Some(stats) = inner.recompute_stats.as_mut() {
                    stats.early_committed_count += 1;
                }
                // Record committed transactions in the status cache
                // with an empty error string (meaning "confirmed").
                for txn in txgroup {
                    inner.status_cache.put(txn, String::new());
                }
                self.reeval_counter.record_committed();
                continue;
            }

            if deferral.reason.is_none() {
                if eval_time.as_nanos() as i128 > i128::from(inner.reeval_time_budget) {
                    // Evaluation here is not paid for: a group that fails is
                    // dropped without a fee, and a group that stays pending can
                    // cost far more to evaluate for this round than it did when
                    // it was admitted. So the time spent on either under `mu`
                    // is bounded.
                    deferral.reason = Some("reevalTimeBudget spent");
                    // No other group gets into the proposal, so `assemble_block`
                    // does not have to wait until the rest are deferred.
                    self.generate_proposal(inner);
                } else if self.ledger.latest() >= eval_round {
                    // Nothing evaluated from here on can be proposed, and the
                    // `on_new_block` for the newer block evaluates all pending
                    // groups again.
                    deferral.reason = Some("ledger reached the round");
                }
            }
            let app_call = has_app_call(txgroup);
            // Without a request from `assemble_block` the proposal is only
            // generated after the last group, so the share of the groups with
            // application calls also ends once the assembly time has passed.
            let over_app_call_share = app_call
                && app_eval_time > app_call_share
                && !self
                    .assembly_mu
                    .lock()
                    .results
                    .assembly_completed_or_abandoned
                && first_group_time.elapsed() < assembly_time;
            let behind_own_deferred = txgroup
                .iter()
                .any(|t| deferral.senders.contains(&t.txn.sender));

            let mut result = Ok(());
            let mut defer = deferral.reason.is_some() || over_app_call_share || behind_own_deferred;
            if !defer {
                // Try to re-evaluate the group through the new evaluator.
                let started = Instant::now();
                let generation_before = inner.block_generation;
                result = self.add_to_block_evaluator(txgroup, inner);
                let spent = started
                    .elapsed()
                    .saturating_sub(inner.block_generation - generation_before);
                eval_time += spent;
                if app_call {
                    app_eval_time += spent;
                }
                // The group was valid behind every group that was ahead of it
                // when it was admitted, and if one of those has not been
                // evaluated now, it may be what the group needs: the group is
                // not dropped for failing without it. A group that has expired,
                // or that is in the ledger already, is dropped whatever is
                // ahead of it.
                defer = deferral.count > 0
                    && result.as_ref().is_err_and(|e| {
                        !matches!(
                            classify_pool_error(e),
                            PoolErrorTag::TxnDead
                                | PoolErrorTag::TxnEarly
                                | PoolErrorTag::TxId
                                | PoolErrorTag::TxIdEval
                        )
                    });
            }
            if defer {
                result = self.defer_group(txgroup, eval_round, &mut deferral, inner);
                if result.is_ok() {
                    continue;
                }
            }
            if let Err(e) = result {
                // Per-tag re-evaluation counter (issue #1134), mirroring
                // go's `txPoolReevalCounter.Add(ClassifyTxPoolError(err), 1)`
                // (`data/pools/transactionPool.go`).
                self.reeval_counter
                    .record(crate::error::classify_pool_error(&e));

                // Record evicted transactions in the status cache.
                let err_str = e.to_string();
                for txn in txgroup {
                    inner.status_cache.put(txn, err_str.clone());
                }
            } else {
                self.reeval_counter.record_success();
            }
        }
        if deferral.count > 0 {
            self.reeval_counter.record_deferred(deferral.count as u64);
            tracing::info!(
                round = eval_round.0,
                deferred = deferral.count,
                pending = txgroups.len(),
                "pool: {} during re-evaluation; the deferred groups are left for the next recompute",
                deferral
                    .reason
                    .unwrap_or("application calls over their part of ProposalAssemblyTime")
            );
        }
        inner.deferred_bytes = deferral.bytes;
        inner.deferred_unverified = inner.replay_needs_verify && deferral.count > 0;

        // After re-feeding all txns, generate the block if assembly is
        // waiting for this round and a full block or the deadline has not
        // generated it already.  Mirrors Go lines 797-819.
        self.generate_proposal(inner);
        inner.recompute_stats = None;

        // No fee-per-byte store here: go only stores it in `computeFeePerByte`,
        // called from `checkSufficientFee` at admission time, so
        // `FeePerByte()` (REST `fee`) keeps its last admission-computed value
        // across block commits (#2158).

        // Flush remembered (surviving) groups into pending, replacing old state.
        self.remember_commit(inner, true);
    }

    /// Keep `txgroup` pending, in its place, without evaluating it, unless it
    /// has expired. `test` and `remember` then check a new group against the
    /// evaluator without it: a new group that conflicts with it is accepted,
    /// and a later recompute drops it, as it drops a group that a block made
    /// invalid. (go's `deferGroup` in `recomputeBlockEvaluator`.)
    fn defer_group(
        &self,
        txgroup: &[SignedTransaction],
        eval_round: Round,
        deferral: &mut Deferral,
        inner: &mut PoolInner,
    ) -> Result<(), PoolError> {
        // The blocks that the evaluated groups fill come first, as in
        // `add_to_pending_block_evaluator_once`.
        check_last_valid(
            txgroup,
            Round(eval_round.0 + inner.num_pending_whole_blocks),
        )?;
        let group_id = Self::stage(txgroup, inner);
        // The size is the one that the block evaluator counted when it last
        // evaluated the group, which includes what the evaluation added to its
        // transactions.
        let group_bytes = match deferral.last_group_block_bytes.get(&group_id) {
            Some(size) => {
                inner.group_block_bytes.insert(group_id, *size);
                *size
            }
            None => {
                // The size of every group is recorded before it becomes
                // pending, so this is not expected.
                let encoded = txgroup
                    .iter()
                    .map(|t| algo_codec::canonical_encode_signed_transaction(t).len())
                    .sum();
                tracing::error!(
                    group = %group_id,
                    round = eval_round.0,
                    encoded,
                    "pool: a pending group has no recorded size; counted with its encoded length"
                );
                encoded
            }
        };
        deferral.bytes += group_bytes;
        deferral.count += 1;
        if deferral.reason.is_none() {
            deferral
                .senders
                .extend(txgroup.iter().map(|t| t.txn.sender));
        }
        Ok(())
    }

    /// Generate the block that `assemble_block` returns from the groups
    /// evaluated so far, unless it has been generated or abandoned already.
    fn generate_proposal(&self, inner: &mut PoolInner) {
        let Some(evaluator) = inner.evaluator.as_mut() else {
            return;
        };
        let mut asm = self.assembly_mu.lock();
        let eval_rnd = evaluator.round();
        if asm.results.ok || asm.round > eval_rnd {
            return;
        }
        asm.results.ok = true;
        asm.results.assembly_completed_or_abandoned = true;
        // Looked up again, so a key installed while the transactions were
        // re-evaluated counts.
        let proposers = self.voting_accounts_for_round(eval_rnd).unwrap_or_default();
        let generated = if inner.evaluator_corrupted {
            Err(corrupted_evaluator_error())
        } else {
            evaluator.generate_block(&proposers)
        };
        match generated {
            Ok(block) => asm.results.block = Some(block),
            Err(e) => asm.results.err = Some(e),
        }
        asm.results.stats = inner.recompute_stats.clone().unwrap_or_default();
        self.assembly_cond.notify_all();
    }

    /// Whether the groups that the last recompute deferred fill the block that
    /// the evaluator is filling, together with the groups in it, which include
    /// those that `remember` added since. A group is not split across blocks.
    /// (go `deferredFillBlock`.)
    fn deferred_fill_block(inner: &mut PoolInner) -> bool {
        if inner.deferred_bytes == 0 || inner.evaluator.is_none() {
            return false;
        }
        let max_txn_bytes = algo_types::consensus::consensus_params_for_version(
            &inner.pending_header.current_protocol,
        )
        .map_or(0, |p| p.max_txn_bytes_per_block);
        let txn_bytes = evaluator_txn_bytes(&mut inner.evaluator) + inner.deferred_bytes;
        txn_bytes as u64 > max_txn_bytes
    }

    /// Remove from the pending groups those that are in `committed` (go
    /// `forgetCommitted`).
    fn forget_committed(&self, committed: &HashSet<Digest>, inner: &mut PoolInner) {
        let mut pending = self.pending_mu.write();
        if !committed.iter().any(|id| pending.txids.contains_key(id)) {
            return;
        }
        for txgroup in std::mem::take(&mut pending.tx_groups) {
            let first_id = txgroup.first().map(|t| compute_txn_id(&t.txn));
            let Some(first_id) = first_id.filter(|id| committed.contains(id)) else {
                pending.tx_groups.push(txgroup);
                continue;
            };
            // Only a group that was not evaluated can be both pending and
            // committed here.
            let size = inner.group_block_bytes.remove(&first_id).unwrap_or(0);
            inner.deferred_bytes = inner.deferred_bytes.saturating_sub(size);
            for txn in &txgroup {
                pending.txids.remove(&compute_txn_id(&txn.txn));
            }
            self.reeval_counter.record_committed();
        }
    }

    /// go `addToPendingBlockEvaluatorOnce`'s `recomputing` epilogue: after a
    /// group went through the evaluator, finish the assembly an `AssembleBlock`
    /// is waiting for as soon as the block is full (`no_space`) or the deadline
    /// is near (`TransactionPool.isAssemblyTimedOut`), generating the block from
    /// what the evaluator holds then, and drop it when the request is for a
    /// later round than the evaluator's (issue #2626). The groups that come
    /// after still go through the evaluator, for the pool's own state.
    fn assembly_checkpoint(&self, inner: &mut PoolInner, no_space: bool) {
        let (Some(evaluator), Some(stats)) =
            (inner.evaluator.as_mut(), inner.recompute_stats.as_mut())
        else {
            return;
        };
        let mut asm = self.assembly_mu.lock();
        if asm.results.assembly_completed_or_abandoned {
            return;
        }
        let eval_rnd = evaluator.round();
        if asm.round > eval_rnd {
            // The block being assembled is not the one AssembleBlock waits
            // for: finish the loop quickly, a block would not be used.
            asm.results.ok = true;
            asm.results.assembly_completed_or_abandoned = true;
            stats.stop_reason = Some(AssembleStopReason::Abandon);
            asm.results.stats = stats.clone();
            self.assembly_cond.notify_all();
            return;
        }
        let timed_out = !no_space
            && asm.deadline.is_some_and(|deadline| {
                Self::is_assembly_timed_out(
                    Instant::now(),
                    deadline,
                    self.config.generate_block_base_duration,
                    self.config.generate_block_transaction_duration,
                    evaluator.pay_set_size(),
                )
            });
        if !(no_space || timed_out) {
            return;
        }
        asm.results.ok = true;
        asm.results.assembly_completed_or_abandoned = true;
        stats.stop_reason = Some(if no_space {
            AssembleStopReason::Full
        } else {
            AssembleStopReason::Timeout
        });
        let generation_started = Instant::now();
        let proposers = self.voting_accounts_for_round(eval_rnd).unwrap_or_default();
        // go's `GenerateBlock` refuses a corrupted evaluator.
        let generated = if inner.evaluator_corrupted {
            Err(corrupted_evaluator_error())
        } else {
            evaluator.generate_block(&proposers)
        };
        match generated {
            Ok(block) => asm.results.block = Some(block),
            Err(e) => asm.results.err = Some(e),
        }
        inner.block_generation += generation_started.elapsed();
        asm.results.stats = stats.clone();
        self.assembly_cond.notify_all();
    }

    /// Feed a transaction group to the pending block evaluator, handling
    /// "no space" by rolling into the next pending block.
    ///
    /// Mirrors go-algorand's `addToPendingBlockEvaluator()`:
    /// - Calls `add_to_pending_block_evaluator_once()` (expiry check + evaluator call)
    /// - If the evaluator returns "no space", increments `num_pending_whole_blocks`,
    ///   resets txn bytes, and retries once; a failed retry undoes both
    ///
    /// This is used by both `ingest()` (normal Remember path) and
    /// `add_to_block_evaluator()` (recompute path). It does NOT store in
    /// remembered collections — the caller is responsible for that.
    fn add_to_pending_block_evaluator(
        &self,
        txgroup: &[SignedTransaction],
        inner: &mut PoolInner,
    ) -> Result<(), PoolError> {
        match self.add_to_pending_block_evaluator_once(txgroup, inner) {
            Ok(()) => Ok(()),
            Err(e) => {
                if is_no_space_text(&e.to_string()) {
                    inner.num_pending_whole_blocks += 1;
                    let txn_bytes = inner
                        .evaluator
                        .as_mut()
                        .map(|evaluator| evaluator.reset_txn_bytes());
                    let retry = self.add_to_pending_block_evaluator_once(txgroup, inner);
                    if retry.is_err() {
                        // The group was not added, so it did not start another
                        // block. Left in place, the count would raise the fee
                        // threshold for a group that is never in the pool, and
                        // the cleared byte count would understate how full the
                        // pending blocks are (go v5.1.1).
                        inner.num_pending_whole_blocks -= 1;
                        if let (Some(evaluator), Some(txn_bytes)) =
                            (inner.evaluator.as_mut(), txn_bytes)
                        {
                            evaluator.restore_txn_bytes(txn_bytes);
                        }
                    }
                    retry
                } else {
                    Err(e)
                }
            }
        }
    }

    /// Try to feed a transaction group to the evaluator once.
    ///
    /// Mirrors go-algorand's `addToPendingBlockEvaluatorOnce()`:
    /// - Checks if any transaction in the group has expired
    ///   (last_valid < evaluator_round + pending_blocks)
    /// - Feeds the group to the evaluator
    fn add_to_pending_block_evaluator_once(
        &self,
        txgroup: &[SignedTransaction],
        inner: &mut PoolInner,
    ) -> Result<(), PoolError> {
        // Check for expired transactions.
        let effective_round = match &inner.evaluator {
            Some(eval) => Round(eval.round().0 + inner.num_pending_whole_blocks),
            None => return Err(PoolError::NoPendingBlockEvaluator),
        };
        check_last_valid(txgroup, effective_round)?;

        // Feed to the evaluator.
        if inner.evaluator_corrupted {
            return Err(PoolError::EvaluatorCorruptedState);
        }
        let pre_verified = inner.groups_pre_verified;
        let Some(evaluator) = inner.evaluator.as_mut() else {
            return Err(PoolError::NoPendingBlockEvaluator);
        };
        let round = evaluator.round();
        let recomputing = inner.recompute_stats.is_some();
        let verify = !recomputing || inner.replay_needs_verify;
        // go's evaluator recovers a panic into `EvalPanicError` and refuses
        // further work afterwards (`ErrEvaluatorCorruptedState`).
        let fed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if verify {
                evaluator.transaction_group(txgroup)
            } else {
                evaluator.transaction_group_verified(txgroup)
            }
        }));
        if fed.is_err() {
            inner.evaluator_corrupted = true;
        }
        if recomputing {
            let no_space = matches!(&fed, Ok(Err(e)) if is_no_space_text(&e.to_string()));
            self.assembly_checkpoint(inner, no_space);
        }
        match fed {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                let err = pool_error_from_evaluator(&e);
                // go verifies the group under the header of the block being
                // assembled (`verifyForPendingBlock`) before the evaluator; the
                // group already passed verification against the latest block,
                // so a failure here is `ErrTxPoolVerifyError`.
                if pre_verified && err.is_verification_failure() {
                    Err(PoolError::VerifyForPendingBlock {
                        round: round.0,
                        err: Box::new(err),
                    })
                } else {
                    Err(err)
                }
            }
            Err(payload) => {
                tracing::error!(
                    round = round.0,
                    "pool: block evaluator panicked; refusing groups until it is rebuilt"
                );
                let cause = payload
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_string())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "unknown panic".to_string());
                Err(PoolError::EvalPanic {
                    round: round.0,
                    cause,
                })
            }
        }
    }

    /// Feed a transaction group to the block evaluator during re-evaluation.
    ///
    /// Mirrors go-algorand's `add()` which calls `ingest()` with `recomputing: true`.
    ///
    /// This bypasses fee checks (matching Go's `add()` which uses `recomputing: true`).
    fn add_to_block_evaluator(
        &self,
        txgroup: &[SignedTransaction],
        inner: &mut PoolInner,
    ) -> Result<(), PoolError> {
        // Pool groups were verified on arrival. They are verified again only
        // when the header of the block being assembled changed in what that
        // depends on (`replay_needs_verify`; issues #2624, #2808).
        let was_pre_verified = std::mem::replace(&mut inner.groups_pre_verified, true);
        let fed = self.evaluate_and_stage(txgroup, inner);
        inner.groups_pre_verified = was_pre_verified;
        fed
    }

    // ── Mutation methods ─────────────────────────────────────────

    /// Validate and remember a transaction group.
    ///
    /// The group must already be properly signed and well-formed.
    ///
    /// Mirrors `Remember()` in go-algorand:
    /// 1. Check pending queue capacity
    /// 2. Acquire mu
    /// 3. Check shutdown
    /// 4. Check fees
    /// 5. Check duplicates
    /// 6. Feed to evaluator
    /// 7. Store in remembered
    /// 8. Flush remembered to pending
    pub fn remember(&self, tx_group: Vec<SignedTransaction>) -> Result<(), PoolError> {
        self.remember_impl(tx_group, false)
    }

    /// [`Self::remember`] for a group the caller has verified against the latest
    /// committed block, as go's `Remember` requires of its caller (the
    /// transaction handler's batch verifier, `node.broadcastSignedTxGroup`). The
    /// evaluator verifies the group again under the header of the block being
    /// assembled; a failure of that is go's `ErrTxPoolVerifyError`
    /// ([`PoolError::VerifyForPendingBlock`], tag `verify`), not the bare
    /// verification error (issue #2624).
    pub fn remember_verified(&self, tx_group: Vec<SignedTransaction>) -> Result<(), PoolError> {
        self.remember_impl(tx_group, true)
    }

    fn remember_impl(
        &self,
        tx_group: Vec<SignedTransaction>,
        pre_verified: bool,
    ) -> Result<(), PoolError> {
        // Client txns are go `SignedTxn`s, which have no hgi/hgh: the single
        // internal choke point for the in-block-only flags (issue #1727).
        algo_types::genesis_restore::reject_in_block_flags(&tx_group)?;
        // Capacity check (before acquiring mu, matching Go).
        self.check_pending_queue_size(&tx_group)?;

        let mut guard = self.mu.lock();

        // Shutdown check.
        if self.is_shutdown() {
            return Err(PoolError::PoolShutdown);
        }

        // Ingest: wait-for-OnNewBlock, fee check, duplicate check,
        // evaluator validation, store.
        guard.groups_pre_verified = pre_verified;
        let result = self.ingest(&tx_group, &mut guard);
        guard.groups_pre_verified = false;
        if let Err(e) = result {
            // go's `verify.TxnGroup` (signatures, well-formedness, group ID)
            // runs before `Remember` and its error is returned unwrapped
            // (issues #1969, #2193).
            if matches!(
                e,
                PoolError::SignatureBatchFailed
                    | PoolError::TxnRejected {
                        class: algo_error::RejectClass::Verify(_),
                        ..
                    }
            ) {
                return Err(e);
            }
            return Err(PoolError::Remember(Box::new(e)));
        }

        // Flush remembered to pending (non-flush mode).
        self.remember_commit(&mut guard, false);
        drop(guard);
        self.ledger.pin_verified(&tx_group);
        Ok(())
    }

    /// Validate and remember a single transaction.
    ///
    /// Convenience wrapper around `remember()` that wraps the transaction
    /// in a singleton group.
    ///
    /// Mirrors `RememberOne()` in go-algorand.
    pub fn remember_one(&self, txn: SignedTransaction) -> Result<(), PoolError> {
        self.remember(vec![txn])
    }

    /// Validate a transaction group without storing it.
    ///
    /// Mirrors `Test()` in go-algorand: checks capacity, then uses the
    /// evaluator's `test_transaction_group` (go's `TestTransactionGroup`:
    /// group size, well-formedness, per member `Alive` + `checkDup` + group
    /// consistency). It verifies NO signature and checks NO fee, as go's
    /// gossip handler calls it before verifying anything (issue #2184).
    pub fn test(&self, tx_group: &[SignedTransaction]) -> Result<(), PoolError> {
        // Same in-block-only flag rejection as `remember` (issue #1727).
        algo_types::genesis_restore::reject_in_block_flags(tx_group)?;
        self.check_pending_queue_size(tx_group)?;

        let mut inner = self.mu.lock();

        if inner.evaluator_paused {
            return Err(PoolError::NodeCatchingUp);
        }
        self.maybe_reprime(&mut inner);
        if let Some(ref evaluator) = inner.evaluator {
            self.check_pending_duplicate(tx_group)?;
            evaluator
                .test_transaction_group(tx_group)
                .map_err(|e| match &e {
                    // go's `Test` returns the evaluator's typed error as is,
                    // with no pool frame, and the pool tags it by type. The
                    // test stage (`TestTransactionGroup`) produces exactly
                    // these classes; it checks no signature, so there is no
                    // batch-verification failure to map. The match has no
                    // wildcard over the class on purpose: a class added to
                    // `RejectClass` must be decided here. Any other class a
                    // future evaluator reports is still a typed
                    // `TxnRejected` (never silently admitted).
                    AlgoError::Rejected { class, .. } => match class.unframed() {
                        algo_error::RejectClass::Alive
                        | algo_error::RejectClass::TxidInLedger { .. }
                        | algo_error::RejectClass::LeaseInLedger { .. }
                        | algo_error::RejectClass::GroupId
                        | algo_error::RejectClass::TooLarge
                        | algo_error::RejectClass::NotWell
                        | algo_error::RejectClass::Verify(_)
                        | algo_error::RejectClass::TealReject
                        | algo_error::RejectClass::TealErr
                        | algo_error::RejectClass::MinBalance
                        | algo_error::RejectClass::Overspend
                        | algo_error::RejectClass::Other => pool_error_from_evaluator(&e),
                        // `unframed()` never returns `Framed`.
                        algo_error::RejectClass::Framed(_) => {
                            unreachable!("unframed() removed the framing")
                        }
                    },
                    // Not a verdict on the group (for example a poisoned
                    // ledger lock): a plain evaluator failure.
                    _ => PoolError::Evaluator(e.to_string()),
                })?;
            Ok(())
        } else {
            Err(Self::no_evaluator_error(&inner))
        }
    }

    /// Look up a transaction that is (or was) in the pool.
    ///
    /// Returns `(signed_txn, error_string, found)`.
    /// - If the transaction is still pending: `(txn, "", true)`
    /// - If it was evicted with an error: `(default, err, true)`
    /// - If no record exists: `(default, "", false)`
    pub fn lookup(&self, txid: &Digest) -> (SignedTransaction, String, bool) {
        let inner = self.mu.lock();
        let pending = self.pending_mu.read();

        // Check if it's still in pending.
        if let Some(txn) = pending.txids.get(txid) {
            return (txn.clone(), String::new(), true);
        }

        // Check the status cache for recently evicted transactions.
        if let Some(status) = inner.status_cache.check(txid) {
            return (status.tx, status.txn_err, true);
        }

        (SignedTransaction::default(), String::new(), false)
    }

    /// Process a newly committed block: evict included/expired transactions,
    /// adjust fee thresholds, and rebuild the block evaluator.
    ///
    /// Mirrors `OnNewBlock()` in go-algorand:
    /// 1. Compute the set of committed transaction IDs from the block's payset
    /// 2. Adjust the fee threshold multiplier based on pool load
    /// 3. Call `recompute_block_evaluator` to rebuild the evaluator and re-feed
    ///    surviving transactions
    ///
    /// The `committed_txids` parameter provides the set of transaction IDs that
    /// were included in the block. In go-algorand this comes from `delta.Txids`;
    /// here we accept it directly to avoid needing the full `StateDelta` type.
    pub fn on_new_block(&self, block: &Block, committed_txids: &HashSet<Digest>) {
        let mut inner = self.mu.lock();

        if self.is_shutdown() {
            return;
        }

        // Issue #1683: a block that commits while the node is paused for a
        // catchup must not rebuild the evaluator (that would re-pin the WAL).
        // Do the evaluator-free bookkeeping now and remember which
        // transactions the block confirmed, for the rebuild on resume.
        if inner.evaluator_paused {
            // Same staleness rule as the normal path: a re-delivered old (or
            // identical) block is neither recorded nor counted again.
            let fresh = inner
                .paused_last_round
                .is_none_or(|last| block.round > last);
            if fresh {
                inner.paused_last_round = Some(block.round);
                self.adjust_fee_threshold(&mut inner);
                inner.num_pending_whole_blocks = 0;
                if inner.paused_committed.len() >= MAX_PAUSED_BLOCKS {
                    inner.paused_committed.pop_front();
                    tracing::debug!(
                        cap = MAX_PAUSED_BLOCKS,
                        "paused pool: committed-txid buffer full, evicting the oldest block's set"
                    );
                }
                // Keep only txids that match a pending/remembered txn: those
                // are all the rebuild consults (issue #1793). Admission
                // rechecks `evaluator_paused` under `mu` (`ingest`, `test`),
                // so no group can enter pending meanwhile. Iterate whichever
                // side is smaller; the pending set is usually the small one.
                let relevant: HashSet<Digest> = {
                    let pending = self.pending_mu.read();
                    let n = pending.txids.len() + inner.remembered_txids.len();
                    if n < committed_txids.len() {
                        pending
                            .txids
                            .keys()
                            .chain(inner.remembered_txids.keys())
                            .filter(|id| committed_txids.contains(*id))
                            .copied()
                            .collect()
                    } else {
                        committed_txids
                            .iter()
                            .filter(|id| {
                                pending.txids.contains_key(*id)
                                    || inner.remembered_txids.contains_key(*id)
                            })
                            .copied()
                            .collect()
                    }
                };
                inner.paused_committed.push_back(relevant);
            }
            self.cond.notify_all();
            return;
        }

        // Only process if the block is at or ahead of our evaluator's round.
        let should_process = match &inner.evaluator {
            None => true,
            Some(eval) => block.round >= eval.round(),
        };

        if should_process {
            self.adjust_fee_threshold(&mut inner);

            // Recompute the pool by starting from the new latest block.
            // This has the side-effect of discarding transactions that
            // have been committed (or that are otherwise no longer valid).
            self.recompute_block_evaluator(&mut inner, committed_txids, false);
        } else {
            // The evaluator was started after the ledger got this block, so it
            // has rejected the groups that the block committed, except for
            // those that were kept pending without evaluating them.
            self.forget_committed(committed_txids, &mut inner);
        }

        // Wake any threads waiting in ingest() for the evaluator to catch up.
        // Mirrors Go's `defer pool.cond.Broadcast()` in OnNewBlock().
        self.cond.notify_all();
    }

    /// Adjust the pool fee threshold for one committed block (see the rules
    /// below); needs no evaluator, so it also runs while paused.
    fn adjust_fee_threshold(&self, inner: &mut PoolInner) {
        // The rules are:
        // - If there was less than one full block in the pool, reduce
        //   the multiplier by 2x. It will eventually go to 0, so that
        //   only the flat MinTxnFee matters if the pool is idle.
        // - If there were less than two full blocks in the pool, keep
        //   the multiplier as-is.
        // - If there were two or more full blocks in the pool, grow
        //   the multiplier by 2x (or increment by 1, if 0).
        // Blocks of groups that were not evaluated keep the multiplier from
        // going down, but do not make it grow: such groups may be invalid, and
        // then nobody pays for them.
        if inner.num_pending_whole_blocks >= 2 {
            inner.fee_threshold_multiplier = match inner.fee_threshold_multiplier {
                0 => 1,
                m => m.saturating_mul(self.config.exponential_increase_factor),
            };
        } else if inner.num_pending_whole_blocks == 0 && !Self::deferred_fill_block(inner) {
            inner.fee_threshold_multiplier /= self.config.exponential_increase_factor;
        }
    }

    /// Rebuild the evaluator on demand after a pause (see
    /// `PoolInner::reprime_on_demand`). No-op while paused, when an evaluator
    /// exists, or when the last failed attempt was in this same ledger round
    /// less than [`REPRIME_RETRY_INTERVAL`] ago (the rebuild is a full
    /// recompute under the pool mutex).
    fn maybe_reprime(&self, inner: &mut PoolInner) {
        if inner.evaluator.is_some() || !inner.reprime_on_demand || inner.evaluator_paused {
            return;
        }
        let latest = self.ledger.latest();
        if let Some((round, at)) = inner.reprime_attempt {
            if round == latest && at.elapsed() < REPRIME_RETRY_INTERVAL {
                return;
            }
        }
        inner.reprime_attempt = Some((latest, Instant::now()));
        self.recompute_block_evaluator(inner, &HashSet::new(), false);
    }

    /// The error for "no evaluator": while paused for a catchup it is the
    /// transient [`PoolError::NodeCatchingUp`]. Unpaused but waiting for a
    /// rebuild that keeps failing is a real, node-side fault
    /// ([`PoolError::EvaluatorRebuildFailed`], counted and 500-class). A pool
    /// that was never primed keeps go's `ErrNoPendingBlockEvaluator`.
    fn no_evaluator_error(inner: &PoolInner) -> PoolError {
        if inner.evaluator_paused {
            return PoolError::NodeCatchingUp;
        }
        if inner.reprime_on_demand {
            return match &inner.last_rebuild_error {
                Some(msg) => PoolError::EvaluatorRebuildFailed(msg.clone()),
                // Not yet attempted (throttle window without a recorded
                // failure): the rebuild is imminent, so stay retryable.
                None => PoolError::NodeCatchingUp,
            };
        }
        PoolError::NoPendingBlockEvaluator
    }

    /// Assemble a block for `round`, spending at most until `deadline`.
    ///
    /// Mirrors `AssembleBlock()` in go-algorand:
    /// 1. If the pool is more than two rounds behind, assemble an empty block
    /// 2. If the requested round is behind the pool's evaluator, return stale error
    /// 3. Set the assembly deadline and round, then wait for results
    /// 4. If the deadline expires, try assembling an empty block as fallback
    /// 5. Wait an additional `assembly_wait_eps` for the full block
    /// 6. Return whichever block is available
    ///
    /// When [`PoolConfig::enable_assemble_stats`] is set, emits an
    /// `assemble_block_stats` tracing event on success — mirroring go's
    /// `transactionPool.logAssembleStats`-gated `pool.log.Metrics(...,
    /// telemetryspec.AssembleBlockMetrics{...}, ...)` call in
    /// `AssembleBlock()` (`../go-algorand/data/pools/transactionPool.go:839`).
    pub fn assemble_block(&self, round: Round, deadline: Instant) -> Result<Block, PoolError> {
        let mut stop_reason = None;
        let result = self.assemble_block_inner(round, deadline, &mut stop_reason);
        // Reset the deadline on return so that a later round's recompute does
        // not see an expired deadline and cut its block short (go's
        // `defer func() { pool.assemblyDeadline = time.Time{} }()`).
        // Only the deadline this call set: a newer round's request may have
        // stored its own meanwhile.
        {
            let mut asm = self.assembly_mu.lock();
            if asm.deadline == Some(deadline) {
                asm.deadline = None;
            }
        }
        if self.config.enable_assemble_stats {
            if let Ok(ref block) = result {
                self.emit_assemble_block_stats(round, block, stop_reason);
            }
        }
        result
    }

    /// Compute and emit the `assemble_block_stats` tracing event for a
    /// successfully assembled block.
    ///
    /// Fields mirror the numeric core of go's `telemetryspec.AssembleBlockMetrics`
    /// (`IncludedCount`, `MinFee`/`MaxFee`/`AverageFee`,
    /// `MinLength`/`MaxLength`/`TotalLength`). For a state-proof
    /// transaction in the payset, also emits the `StateProofStats`
    /// sub-record fields go computes in `getStateProofStats`
    /// (`data/pools/transactionPool.go:816`): `state_proof_signed_weight`,
    /// `state_proof_num_reveals`, `state_proof_num_pos_to_reveal`, and
    /// `state_proof_proven_weight` (`Muldiv(OnlineTotalWeight,
    /// StateProofWeightThreshold, 1<<32)`, resolved via
    /// [`PoolLedger::state_proof_verification_context`]). Like go, only the
    /// *last* state-proof transaction encountered in the payset is
    /// reported (go's loop unconditionally overwrites
    /// `stats.StateProofStats` on every `StateProofTx` it sees). If no
    /// state-proof transaction is present, or the ledger can't resolve a
    /// verification context for it (mirroring go's `err != nil` early
    /// return leaving `ProvenWeight: 0`), only the coarser
    /// `state_proof_txn_count` is emitted.
    fn emit_assemble_block_stats(
        &self,
        round: Round,
        block: &Block,
        stop_reason: Option<AssembleStopReason>,
    ) {
        let stop_reason = stop_reason.map_or("", AssembleStopReason::as_str);
        let payset = &block.payset;
        if payset.is_empty() {
            tracing::info!(
                target: "algo_pool::assemble_block_stats",
                round = round.0,
                included_count = 0u64,
                stop_reason,
                "assemble_block_stats"
            );
            return;
        }

        let mut min_fee = u64::MAX;
        let mut max_fee = 0u64;
        let mut min_length = usize::MAX;
        let mut max_length = 0usize;
        let mut total_length: u64 = 0;
        let mut total_fees: u64 = 0;
        let mut state_proof_txn_count: u64 = 0;
        let mut state_proof_stats: Option<(u64, usize, usize, u64)> = None;

        for stxn in payset {
            let fee = stxn.txn.fee;
            let encoded_len = algo_codec::canonical_encode_signed_transaction(stxn).len();

            min_fee = min_fee.min(fee);
            max_fee = max_fee.max(fee);
            min_length = min_length.min(encoded_len);
            max_length = max_length.max(encoded_len);
            total_length += encoded_len as u64;
            total_fees += fee;

            if stxn.txn.txn_type == TxnType::Stpf {
                state_proof_txn_count += 1;

                let signed_weight = stxn
                    .txn
                    .state_proof
                    .as_ref()
                    .map(|sp| sp.signed_weight)
                    .unwrap_or(0);
                let num_reveals = stxn
                    .txn
                    .state_proof
                    .as_ref()
                    .and_then(|sp| sp.reveals.as_ref())
                    .map(|r| r.len())
                    .unwrap_or(0);
                let num_pos_to_reveal = stxn
                    .txn
                    .state_proof
                    .as_ref()
                    .and_then(|sp| sp.positions_to_reveal.as_ref())
                    .map(|p| p.len())
                    .unwrap_or(0);

                let proven_weight = stxn
                    .txn
                    .state_proof_message
                    .as_ref()
                    .and_then(|msg| {
                        self.ledger
                            .state_proof_verification_context(Round(msg.last_attested_round))
                    })
                    .map(|(online_total_weight, weight_threshold)| {
                        // Mirrors go's `basics.Muldiv(totalWeight,
                        // uint64(threshold), 1<<32)`.
                        ((online_total_weight as u128 * weight_threshold as u128) / (1u128 << 32))
                            as u64
                    })
                    .unwrap_or(0);

                state_proof_stats =
                    Some((signed_weight, num_reveals, num_pos_to_reveal, proven_weight));
            }
        }

        let included_count = payset.len() as u64;
        let average_fee = total_fees / included_count;

        if let Some((signed_weight, num_reveals, num_pos_to_reveal, proven_weight)) =
            state_proof_stats
        {
            tracing::info!(
                target: "algo_pool::assemble_block_stats",
                round = round.0,
                included_count,
                stop_reason,
                min_fee,
                max_fee,
                average_fee,
                min_length = min_length as u64,
                max_length = max_length as u64,
                total_length,
                state_proof_txn_count,
                state_proof_signed_weight = signed_weight,
                state_proof_num_reveals = num_reveals as u64,
                state_proof_num_pos_to_reveal = num_pos_to_reveal as u64,
                state_proof_proven_weight = proven_weight,
                "assemble_block_stats"
            );
            return;
        }

        tracing::info!(
            target: "algo_pool::assemble_block_stats",
            round = round.0,
            included_count,
            stop_reason,
            min_fee,
            max_fee,
            average_fee,
            min_length = min_length as u64,
            max_length = max_length as u64,
            total_length,
            state_proof_txn_count,
            "assemble_block_stats"
        );
    }

    /// `stop_reason` is go's `stats.StopReason` of this call (issue #2626).
    fn assemble_block_inner(
        &self,
        round: Round,
        deadline: Instant,
        stop_reason: &mut Option<AssembleStopReason>,
    ) -> Result<Block, PoolError> {
        {
            let mut asm = self.assembly_mu.lock();

            // If the pool is more than two rounds behind, assemble an empty block.
            if asm.results.round_started_evaluating <= round.sub_saturate(2) {
                drop(asm);
                *stop_reason = Some(AssembleStopReason::PoolBehind);
                return self.assemble_empty_block(round);
            }

            // If the requested round is behind the pool's evaluator round,
            // we've already moved past it — return a stale error.
            if asm.results.round_started_evaluating > round {
                return Err(PoolError::StaleBlockAssemblyRequest);
            }

            // Set the assembly deadline and round so that
            // `recompute_block_evaluator` (called from `on_new_block`) knows
            // what we are waiting for.
            asm.deadline = Some(deadline);
            asm.round = round;

            // Wait until results are ready or deadline passes.
            while Instant::now() < deadline
                && (!asm.results.ok || asm.results.round_started_evaluating != round)
            {
                let timeout = deadline.saturating_duration_since(Instant::now());
                self.assembly_cond.wait_for(&mut asm, timeout);
            }

            if !asm.results.ok {
                // Deadline expired. Prepare an empty block as fallback while
                // we wait the extra epsilon.
                drop(asm);
                let empty_result = self.assemble_empty_block(round);
                let mut asm = self.assembly_mu.lock();

                // Check if the pool advanced past our round while we were
                // assembling the empty block.
                if asm.results.round_started_evaluating > round {
                    return Err(PoolError::StaleBlockAssemblyRequest);
                }

                // Wait an additional assembly_wait_eps for the full block.
                let extended_deadline = deadline + self.config.assembly_wait_eps;
                while Instant::now() < extended_deadline
                    && (!asm.results.ok || asm.results.round_started_evaluating != round)
                {
                    let timeout = extended_deadline.saturating_duration_since(Instant::now());
                    self.assembly_cond.wait_for(&mut asm, timeout);
                }

                if !asm.results.ok {
                    // Still no full block — return the empty block.
                    asm.deadline = None;
                    *stop_reason = Some(AssembleStopReason::TimeoutEmpty);
                    return empty_result;
                }
                // Fall through — re-acquire the lock below to extract results.
            }
        }

        // Re-acquire the lock to extract results.
        let mut asm = self.assembly_mu.lock();

        // Clear the assembly deadline.
        asm.deadline = None;

        if let Some(ref e) = asm.results.err {
            // go: warn, then assemble an empty block instead.
            tracing::warn!(
                round = round.0,
                error = %e,
                "AssembleBlock: encountered error, assembling empty block instead"
            );
            drop(asm);
            *stop_reason = Some(AssembleStopReason::GenerationError);
            return self.assemble_empty_block(round);
        }

        if asm.results.round_started_evaluating > round {
            return Err(PoolError::StaleBlockAssemblyRequest);
        } else if asm.results.round_started_evaluating == round.sub_saturate(1) {
            // Assembled block didn't catch up to requested round.
            drop(asm);
            *stop_reason = Some(AssembleStopReason::EvalOld);
            return self.assemble_empty_block(round);
        } else if asm.results.round_started_evaluating < round {
            return Err(PoolError::Evaluator(format!(
                "AssembleBlock: assembled block round much behind requested round: {} != {}",
                asm.results.round_started_evaluating, round
            )));
        }

        if asm.results.skipped {
            // Agreement only calls AssembleBlock when it has voting keys for
            // this round, so this rare case only happens if a key was added
            // between the pool's recompute and agreement asking for keys.
            drop(asm);
            *stop_reason = Some(AssembleStopReason::NoProposers);
            return self.assemble_empty_block(round);
        }

        // Success — return the assembled block.
        *stop_reason = asm.results.stats.stop_reason;
        asm.results
            .block
            .clone()
            .ok_or_else(|| PoolError::Evaluator("AssembleBlock: no block produced".into()))
    }

    /// Assemble an empty block for `round` without feeding any transactions.
    ///
    /// Mirrors `assembleEmptyBlock()` in go-algorand:
    /// creates a fresh evaluator for the round and immediately calls
    /// `generate_block()`.
    pub fn assemble_empty_block(&self, round: Round) -> Result<Block, PoolError> {
        let prev_round = Round(round.0.saturating_sub(1));
        let prev_hdr = self.ledger.block_hdr(prev_round).map_err(|e| {
            PoolError::Evaluator(format!(
                "TransactionPool.assembleEmptyBlock: cannot get prev header for {}: {}",
                prev_round, e
            ))
        })?;

        let mut evaluator = self.ledger.start_evaluator(prev_hdr, 0, 0).map_err(|e| {
            PoolError::Evaluator(format!(
                "TransactionPool.assembleEmptyBlock: cannot start evaluator for {}: {}",
                round, e
            ))
        })?;

        let proposers = self.voting_accounts_for_round(round).unwrap_or_default();
        evaluator.generate_block(&proposers).map_err(|e| {
            PoolError::Evaluator(format!(
                "TransactionPool.assembleEmptyBlock: cannot generate block for {}: {}",
                round, e
            ))
        })
    }

    /// Check whether block assembly has timed out given projected durations.
    ///
    /// Mirrors `isAssemblyTimedOut()` in go-algorand. Returns `true` if the
    /// projected time to finish (base + per_txn * pending_count) would exceed
    /// the deadline.
    ///
    /// This is a pure function (no `&self`) so it can be used as a static helper.
    pub fn is_assembly_timed_out(
        started: Instant,
        deadline: Instant,
        base_duration: Duration,
        per_txn_duration: Duration,
        pending_count: usize,
    ) -> bool {
        let generate_block_duration =
            base_duration + per_txn_duration * (pending_count.min(u32::MAX as usize) as u32);
        // Check: now > deadline - generate_block_duration
        // Equivalent: deadline < now + generate_block_duration
        Instant::now()
            > deadline
                .checked_sub(generate_block_duration)
                .unwrap_or(started)
    }

    /// Ensure the pool has a block evaluator, building one for the next round if
    /// none exists. Idempotent — a no-op once primed.
    ///
    /// A freshly-constructed pool has no evaluator until the first
    /// `on_new_block`; go primes it via the ledger's `OnNewBlock` notification
    /// at startup. Until primed, `remember`/`ingest` fails with
    /// `NoPendingBlockEvaluator`. Dev mode calls this before the first ingest
    /// (subsequent rounds stay primed via `on_new_block`).
    pub fn ensure_evaluator_primed(&self) {
        let mut inner = self.mu.lock();
        if inner.evaluator.is_none() {
            self.recompute_block_evaluator(&mut inner, &HashSet::new(), false);
        }
    }

    /// Drop the pending group made of `txids` (every member's
    /// id: a group is evicted whole), with `error` as the reason, returning
    /// how many groups were dropped. The dev-mode producer evicts a group
    /// whose commit the ledger rejected, as go's `AssembleDevModeBlock` drops
    /// a group its evaluator rejects, so the dev chain keeps advancing
    /// (issue #2127). Like the re-evaluation eviction, it counts the
    /// rejection per tag and records it in the status cache, so
    /// `pending/{txid}` reports the pool-error text.
    pub fn evict_groups(&self, txids: &HashSet<Digest>, error: &AlgoError) -> usize {
        let mut inner = self.mu.lock();
        // `remember` and the evaluator rebuild fill the remembered
        // collections and flush them into pending (`remember_commit`) under
        // the same `mu` hold, so with `mu` held here they are empty: only
        // pending can hold the group.
        debug_assert!(inner.remembered_tx_groups.is_empty() && inner.remembered_txids.is_empty());
        let mut pending = self.pending_mu.write();
        // The txid-keyed map gives the members without hashing the pool. A
        // group is matched by its group id; an ungrouped transaction (the
        // only member of its group) by its txid, hashed only for pool
        // transactions from one of the evicted senders.
        let mut group_ids: HashSet<[u8; 32]> = HashSet::new();
        let mut senders: HashSet<Address> = HashSet::new();
        for id in txids {
            if let Some(stx) = pending.txids.get(id) {
                if stx.txn.group == [0u8; 32] {
                    senders.insert(stx.txn.sender);
                } else {
                    group_ids.insert(stx.txn.group);
                }
            }
        }
        if group_ids.is_empty() && senders.is_empty() {
            return 0;
        }
        let hit = |g: &Vec<SignedTransaction>| match g.first() {
            Some(first) if first.txn.group != [0u8; 32] => group_ids.contains(&first.txn.group),
            Some(first) => {
                g.len() == 1
                    && senders.contains(&first.txn.sender)
                    && txids.contains(&compute_txn_id(&first.txn))
            }
            None => false,
        };
        let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut pending.tx_groups)
            .into_iter()
            .partition(|g| hit(g));
        pending.tx_groups = kept;
        let dropped = gone.len();
        if dropped == 0 {
            // Nothing matched: the pool is left exactly as it was.
            return 0;
        }
        // Only the dropped groups' members leave the txid indexes.
        for stx in gone.iter().flatten() {
            pending.txids.remove(&compute_txn_id(&stx.txn));
        }
        drop(pending);

        let reason = pool_error_from_evaluator(error);
        // One count per dropped group, as go's `recomputeBlockEvaluator`
        // counts each group it drops (`txPoolReevalCounter.Add(tag, 1)`).
        // No dedicated dev-commit counter: go drops such a group in that
        // same re-evaluation (`AssembleDevModeBlock`), so it lands here too.
        let tag = crate::error::classify_pool_error(&reason);
        for _ in 0..dropped {
            self.reeval_counter.record(tag);
        }
        let text = reason.to_string();
        for stx in gone.iter().flatten() {
            inner.status_cache.put(stx, text.clone());
        }
        // The pending-block evaluator still holds the evicted group's
        // effects (its txids, leases and balance changes): rebuild it from
        // the surviving groups, so a corrected resubmission is judged
        // against the ledger, not against the group it replaces.
        if inner.evaluator.is_some() {
            self.recompute_block_evaluator(&mut inner, &HashSet::new(), false);
        }
        dropped
    }

    /// Assemble a block in dev mode: recompute the evaluator and immediately
    /// assemble a block from current pending transactions.
    ///
    /// Mirrors `AssembleDevModeBlock()` in go-algorand.
    pub fn assemble_dev_mode_block(&self) -> Result<Block, PoolError> {
        let mut inner = self.mu.lock();

        // Drop the current evaluator and rebuild from scratch, generating a
        // block even without possible proposers.
        self.recompute_block_evaluator(&mut inner, &HashSet::new(), true);

        // Read the evaluator round while we still have the lock.
        let eval_round =
            inner
                .evaluator
                .as_ref()
                .map(|e| e.round())
                .ok_or(if inner.evaluator_paused {
                    PoolError::NodeCatchingUp
                } else {
                    PoolError::NoPendingBlockEvaluator
                })?;

        drop(inner);

        // The recompute above already pre-generated the block, so
        // assemble_block should return immediately.
        let deadline = Instant::now() + self.config.proposal_assembly_time;
        self.assemble_block(eval_round, deadline)
    }

    /// Signal the pool to stop accepting new transactions.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }

    /// Return `true` if the pool has been shut down.
    pub fn is_shutdown(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    /// Reset the pool — discard all pending and remembered transactions
    /// and rebuild the block evaluator from scratch.
    pub fn reset(&self) {
        let mut inner = self.mu.lock();
        let mut pending = self.pending_mu.write();

        pending.txids.clear();
        pending.tx_groups.clear();
        inner.remembered_txids.clear();
        inner.remembered_tx_groups.clear();
        inner.num_pending_whole_blocks = 0;
        inner.fee_threshold_multiplier = 0;
        inner.evaluator = None;
        inner.paused_committed.clear();
        inner.deferred_bytes = 0;
        inner.group_block_bytes.clear();
        inner.deferred_unverified = false;
        pending.stateproof_overflowed = false;
        inner.status_cache.reset();

        self.fee_per_byte.store(0, Ordering::Relaxed);
    }

    /// Pause the pool's block evaluator (issue #1683).
    ///
    /// The evaluator owns a ledger read snapshot (an open SQLite read
    /// transaction) for as long as it lives. A live catchpoint catchup writes
    /// the ledger through its own connection for many minutes; an evaluator
    /// built against the pre-catchup ledger would pin the WAL for all of it.
    ///
    /// Drops the evaluator now (pending and remembered groups are kept) and
    /// makes every path that would build one a no-op until
    /// [`Self::resume_evaluator`] -- including a block the pool follower
    /// processes late, or the wake-up `reload_ledger` sends. Blocks that
    /// arrive meanwhile have their committed txids recorded (bounded) and
    /// applied on resume. Admission (`remember`/`test`) fails with
    /// [`PoolError::NodeCatchingUp`] meanwhile.
    ///
    /// Takes the pool's blocking mutex; call from `spawn_blocking` on async
    /// tasks (the pool follower can hold it across a ledger read).
    pub fn pause_evaluator(&self) {
        let mut inner = self.mu.lock();
        inner.evaluator_paused = true;
        self.paused_flag.store(true, Ordering::SeqCst);
        inner.evaluator = None;
        inner.reprime_on_demand = true;
        inner.paused_last_round = None;
        self.cond.notify_all();
    }

    /// Leave the paused state -- the single production operation for it.
    ///
    /// With `prime` the evaluator is rebuilt against the ledger's current tip
    /// in the same critical section (so no block can slip in between), using
    /// the committed txids recorded while paused. Without it nothing is built
    /// now: use that when the ledger handle may be stale (a failed reload), so
    /// the first block or admission rebuilds against whatever handle is
    /// current. Either way, if no evaluator exists afterwards, the next
    /// `remember()`/`test()` (at most one attempt per ledger round per second)
    /// or `on_new_block` rebuilds it; in between admission reports
    /// [`PoolError::EvaluatorRebuildFailed`] if the last rebuild failed, else
    /// the retryable [`PoolError::NodeCatchingUp`].
    pub fn resume_evaluator(&self, prime: bool) {
        let mut inner = self.mu.lock();
        inner.evaluator_paused = false;
        self.paused_flag.store(false, Ordering::SeqCst);
        inner.paused_last_round = None;
        if prime {
            inner.reprime_attempt = Some((self.ledger.latest(), Instant::now()));
            self.recompute_block_evaluator(&mut inner, &HashSet::new(), false);
        }
        self.cond.notify_all();
    }

    /// Whether the evaluator is currently paused (see
    /// [`Self::pause_evaluator`]).
    ///
    /// Lock-free: reads an atomic mirror kept in step with the flag under the
    /// pool mutex, so it is safe to call from async tasks.
    pub fn is_evaluator_paused(&self) -> bool {
        self.paused_flag.load(Ordering::SeqCst)
    }

    /// Whether the pool currently holds a pending block evaluator.
    pub fn has_evaluator(&self) -> bool {
        self.mu.lock().evaluator.is_some()
    }
}

// ── Tests ────────────────────────────────────────────────────────

#[cfg(test)]
#[path = "pool_recompute_tests.rs"]
mod recompute_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// The `AssembleBlock*` constants of go's logging/telemetryspec/metric.go.
    #[test]
    fn stop_reasons_are_the_constants_of_go() {
        use AssembleStopReason as R;
        for (reason, text) in [
            (R::Timeout, "timeout"),
            (R::TimeoutEmpty, "timeout-empty"),
            (R::Full, "block-full"),
            (R::Empty, "pool-empty"),
            (R::PoolBehind, "pool-behind"),
            (R::EvalOld, "eval-old"),
            (R::Abandon, "block-abandon"),
            (R::GenerationError, "generation-error"),
            (R::NoProposers, "no-proposers"),
        ] {
            assert_eq!(reason.as_str(), text);
        }
    }
    use crate::traits::{BlockEvaluator, PoolLedger};
    use algo_types::{
        Block, BlockHeader, ConsensusParams, Reveal, StateProofBody, StateProofMessage, TxnType,
    };

    /// Minimal stub ledger for unit tests.
    struct StubLedger {
        round: Round,
    }

    impl PoolLedger for StubLedger {
        fn latest(&self) -> Round {
            self.round
        }

        fn block_hdr(&self, _round: Round) -> Result<BlockHeader, AlgoError> {
            Ok(BlockHeader::default())
        }

        fn consensus_params(&self, _round: Round) -> Result<ConsensusParams, AlgoError> {
            Ok(ConsensusParams::default())
        }

        fn start_evaluator(
            &self,
            _hdr: BlockHeader,
            _payset_hint: usize,
            _max_txn_bytes_per_block: usize,
        ) -> Result<Box<dyn BlockEvaluator>, AlgoError> {
            Ok(Box::new(StubEvaluator {
                round: self.round.next(),
            }))
        }
    }

    /// Minimal stub evaluator for unit tests.
    struct StubEvaluator {
        round: Round,
    }

    impl BlockEvaluator for StubEvaluator {
        fn round(&self) -> Round {
            self.round
        }

        fn pay_set_size(&self) -> usize {
            0
        }

        fn test_transaction_group(&self, _txgroup: &[SignedTransaction]) -> Result<(), AlgoError> {
            Ok(())
        }

        fn transaction_group(&mut self, _txgroup: &[SignedTransaction]) -> Result<(), AlgoError> {
            Ok(())
        }

        fn generate_block(&mut self, _voting_accounts: &[Address]) -> Result<Block, AlgoError> {
            Ok(Block::default())
        }

        fn reset_txn_bytes(&mut self) -> usize {
            0
        }

        fn restore_txn_bytes(&mut self, _txn_bytes: usize) {}
    }

    /// Create a pool with an evaluator already installed.
    fn make_pool_with_evaluator(pool_size: usize) -> TransactionPool {
        let ledger = Arc::new(StubLedger { round: Round(1) });
        let config = PoolConfig {
            pool_size,
            ..Default::default()
        };
        let pool = TransactionPool::new(config, ledger.clone());

        // Install a stub evaluator so remember() can proceed.
        {
            let mut inner = pool.mu.lock();
            inner.evaluator = Some(Box::new(StubEvaluator { round: Round(2) }));
        }

        pool
    }

    /// Ledger whose `start_evaluator` can be made to fail and whose round can
    /// advance, counting evaluator starts (issue #1683 rebuild tests).
    struct FlakyLedger {
        round: std::sync::atomic::AtomicU64,
        fail_start: AtomicBool,
        starts: AtomicU64,
    }

    impl FlakyLedger {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                round: std::sync::atomic::AtomicU64::new(1),
                fail_start: AtomicBool::new(false),
                starts: AtomicU64::new(0),
            })
        }
    }

    impl PoolLedger for FlakyLedger {
        fn latest(&self) -> Round {
            Round(self.round.load(Ordering::SeqCst))
        }

        fn block_hdr(&self, _round: Round) -> Result<BlockHeader, AlgoError> {
            Ok(BlockHeader::default())
        }

        fn consensus_params(&self, _round: Round) -> Result<ConsensusParams, AlgoError> {
            Ok(ConsensusParams::default())
        }

        fn start_evaluator(
            &self,
            _hdr: BlockHeader,
            _payset_hint: usize,
            _max_txn_bytes_per_block: usize,
        ) -> Result<Box<dyn BlockEvaluator>, AlgoError> {
            self.starts.fetch_add(1, Ordering::SeqCst);
            if self.fail_start.load(Ordering::SeqCst) {
                return Err(AlgoError::Ledger {
                    message: "injected start_evaluator failure".into(),
                });
            }
            Ok(Box::new(StubEvaluator {
                round: self.latest().next(),
            }))
        }
    }

    fn block_at(round: u64) -> Block {
        Block {
            round: Round(round),
            ..Block::default()
        }
    }

    /// Issue #1683: pausing drops the evaluator (and its ledger read
    /// snapshot) but keeps pending groups; nothing rebuilds it while paused
    /// (not a late `on_new_block`, not `ensure_evaluator_primed`); admission
    /// reports the distinct retryable `NodeCatchingUp`.
    #[test]
    fn paused_pool_builds_no_evaluator_and_keeps_pending_groups() {
        let pool = make_pool_with_evaluator(10);
        pool.remember(vec![make_test_txn(3)]).unwrap();
        assert!(pool.has_evaluator());

        pool.pause_evaluator();
        assert!(pool.is_evaluator_paused());
        assert!(!pool.has_evaluator());
        assert_eq!(pool.pending_count(), 1, "pending groups survive");

        pool.on_new_block(&Block::default(), &HashSet::new());
        assert!(!pool.has_evaluator(), "late block must not rebuild");
        pool.ensure_evaluator_primed();
        assert!(!pool.has_evaluator(), "priming is a no-op while paused");

        assert!(pool
            .remember(vec![make_test_txn(4)])
            .unwrap_err()
            .is_catching_up());
        assert!(matches!(
            pool.test(&[make_test_txn(4)]),
            Err(PoolError::NodeCatchingUp)
        ));
        assert_eq!(pool.pending_count(), 1);
    }

    /// `resume_evaluator(true)` rebuilds at once; `resume_evaluator(false)`
    /// builds nothing now, but the next admission or block does, and
    /// admission reports the retryable error in between (never
    /// `NoPendingBlockEvaluator`).
    #[test]
    fn resume_primes_or_defers_and_remember_self_primes() {
        let ledger = FlakyLedger::new();
        let pool = TransactionPool::new(PoolConfig::default(), ledger.clone());
        pool.ensure_evaluator_primed();
        assert!(pool.has_evaluator());

        pool.pause_evaluator();
        pool.resume_evaluator(true);
        assert!(!pool.is_evaluator_paused());
        assert!(pool.has_evaluator(), "resume(true) primes immediately");

        pool.pause_evaluator();
        pool.resume_evaluator(false);
        assert!(!pool.is_evaluator_paused());
        assert!(!pool.has_evaluator(), "resume(false) builds nothing");
        pool.remember(vec![make_test_txn(5)])
            .expect("remember rebuilds the evaluator on demand");
        assert!(pool.has_evaluator());

        pool.pause_evaluator();
        pool.resume_evaluator(false);
        pool.test(&[make_test_txn(6)])
            .expect("test rebuilds the evaluator on demand");

        pool.pause_evaluator();
        pool.resume_evaluator(false);
        pool.on_new_block(&Block::default(), &HashSet::new());
        assert!(pool.has_evaluator(), "next block rebuilds");
    }

    /// A pool that was never paused keeps go's behaviour: no on-demand build.
    #[test]
    fn never_paused_pool_does_not_self_prime() {
        let ledger = Arc::new(StubLedger { round: Round(1) });
        let pool = TransactionPool::new(PoolConfig::default(), ledger);
        let err = pool.remember(vec![make_test_txn(1)]).unwrap_err();
        assert!(!err.is_catching_up());
        assert!(!pool.has_evaluator());
    }

    /// The on-demand rebuild is throttled: with a failing `start_evaluator`,
    /// repeated admissions in the same round make one attempt, and report the
    /// real rebuild fault (not "catching up": the pool is not paused) in
    /// between; a new round allows another attempt.
    #[test]
    fn failing_on_demand_rebuild_is_throttled_per_round() {
        let ledger = FlakyLedger::new();
        let pool = TransactionPool::new(PoolConfig::default(), ledger.clone());
        pool.ensure_evaluator_primed();
        ledger.fail_start.store(true, Ordering::SeqCst);

        pool.pause_evaluator();
        pool.resume_evaluator(true); // attempt 1 (fails); starts == 2 so far
        let before = ledger.starts.load(Ordering::SeqCst);
        for n in 0..5 {
            let err = pool.remember(vec![make_test_txn(10 + n)]).unwrap_err();
            assert!(
                !err.is_catching_up(),
                "unpaused, so not catching up: {err:?}"
            );
            assert!(
                err.to_string()
                    .contains("cannot rebuild the block evaluator"),
                "the real fault is reported: {err}"
            );
            assert_eq!(
                crate::error::classify_pool_error(&err),
                crate::error::PoolErrorTag::EvalGeneric,
                "counted"
            );
        }
        assert_eq!(
            ledger.starts.load(Ordering::SeqCst),
            before,
            "no further attempt within the same round and interval"
        );

        ledger.round.store(2, Ordering::SeqCst);
        ledger.fail_start.store(false, Ordering::SeqCst);
        pool.remember(vec![make_test_txn(20)])
            .expect("a new round allows a fresh attempt, which now succeeds");
        assert!(pool.has_evaluator());
    }

    /// Issue #1683: a transaction included in a block that commits while the
    /// pool is paused is reported confirmed (empty status string) after
    /// resume, not turned into a re-evaluation error.
    #[test]
    fn tx_confirmed_by_a_block_during_pause_reports_confirmed_after_resume() {
        let pool = make_pool_with_evaluator(10);
        let stx = make_test_txn(3);
        let txid = compute_txn_id(&stx.txn);
        pool.remember(vec![stx.clone()]).unwrap();

        pool.pause_evaluator();
        let committed: HashSet<Digest> = [txid].into_iter().collect();
        pool.on_new_block(&block_at(5), &committed);
        assert!(!pool.has_evaluator());

        pool.resume_evaluator(true);
        let (_, err, found) = pool.lookup(&txid);
        assert!(found, "the status cache remembers the txid");
        assert!(err.is_empty(), "confirmed marker, not an error: {err:?}");
        assert_eq!(pool.pending_count(), 0, "confirmed group left the pool");
    }

    /// Issue #1793: the paused buffer keeps only txids matching a pending
    /// transaction, so its size scales with pending groups, not block size.
    #[test]
    fn paused_buffer_keeps_only_txids_matching_pending() {
        let pool = make_pool_with_evaluator(10);
        let stx = make_test_txn(3);
        let txid = compute_txn_id(&stx.txn);
        pool.remember(vec![stx]).unwrap();

        pool.pause_evaluator();
        let mut committed: HashSet<Digest> = [txid].into_iter().collect();
        for i in 100..200u8 {
            committed.insert(compute_txn_id(&make_test_txn(i).txn));
        }
        pool.on_new_block(&block_at(5), &committed);
        let kept = pool.mu.lock().paused_committed.back().cloned().unwrap();
        assert_eq!(kept, [txid].into_iter().collect::<HashSet<_>>());

        pool.resume_evaluator(true);
        let (_, err, found) = pool.lookup(&txid);
        assert!(found && err.is_empty(), "still confirmed: {err:?}");
    }

    /// If the rebuild on resume fails, the recorded committed sets are kept
    /// for the next attempt (they used to be drained before the rebuild was
    /// known to succeed and were lost).
    #[test]
    fn failed_rebuild_keeps_the_paused_committed_sets() {
        let ledger = FlakyLedger::new();
        let pool = TransactionPool::new(PoolConfig::default(), ledger.clone());
        pool.ensure_evaluator_primed();
        let stx = make_test_txn(3);
        let txid = compute_txn_id(&stx.txn);
        pool.remember(vec![stx]).unwrap();

        pool.pause_evaluator();
        let committed: HashSet<Digest> = [txid].into_iter().collect();
        pool.on_new_block(&block_at(5), &committed);

        ledger.fail_start.store(true, Ordering::SeqCst);
        pool.resume_evaluator(true);
        assert!(!pool.has_evaluator(), "rebuild failed");
        assert_eq!(pool.mu.lock().paused_committed.len(), 1, "sets kept");

        ledger.fail_start.store(false, Ordering::SeqCst);
        pool.on_new_block(&block_at(6), &HashSet::new());
        assert!(pool.has_evaluator());
        let (_, err, found) = pool.lookup(&txid);
        assert!(found && err.is_empty(), "still confirmed: {err:?}");
        assert!(
            pool.mu.lock().paused_committed.is_empty(),
            "cleared on success"
        );
    }

    /// While paused, a re-delivered old or identical block is neither
    /// recorded nor counted toward the fee threshold again; the buffer is
    /// bounded.
    #[test]
    fn paused_blocks_are_deduplicated_by_round_and_the_buffer_is_bounded() {
        let pool = make_pool_with_evaluator(10);
        pool.pause_evaluator();
        pool.on_new_block(&block_at(7), &HashSet::new());
        pool.on_new_block(&block_at(7), &HashSet::new());
        pool.on_new_block(&block_at(6), &HashSet::new());
        assert_eq!(
            pool.mu.lock().paused_committed.len(),
            1,
            "stale deliveries ignored"
        );

        for r in 8..(8 + MAX_PAUSED_BLOCKS as u64 + 50) {
            pool.on_new_block(&block_at(r), &HashSet::new());
        }
        assert_eq!(pool.mu.lock().paused_committed.len(), MAX_PAUSED_BLOCKS);
    }

    /// Round-3 review of #1727: the pool is the single internal choke point
    /// for the in-block-only `hgi`/`hgh` flags (go's `SignedTxn` has none,
    /// `data/transactions/signedtxn.go`): a group carrying one is rejected,
    /// never admitted with the flag cleared.
    #[test]
    fn remember_rejects_in_block_only_flags() {
        let pool = make_pool_with_evaluator(10);
        for (hgi, hgh) in [(true, false), (false, true)] {
            let mut stx = make_test_txn(1);
            stx.has_genesis_id = hgi;
            stx.has_genesis_hash = hgh;
            let err = pool.remember(vec![make_test_txn(2), stx]).unwrap_err();
            assert!(
                matches!(err, PoolError::InBlockOnlyField { index: 1, .. }),
                "{err:?}"
            );
            assert_eq!(pool.pending_count(), 0);
        }
        pool.remember(vec![make_test_txn(3)]).unwrap();
        assert_eq!(pool.pending_count(), 1);
    }

    /// go's `Test()` and `Remember()` decode the same `SignedTxn`, so a
    /// flagged group gets the same "Unknown field" answer from both.
    #[test]
    fn test_and_remember_agree_on_in_block_only_flags() {
        let pool = make_pool_with_evaluator(10);
        let mut stx = make_test_txn(1);
        stx.has_genesis_hash = true;
        let group = vec![stx];
        let from_test = pool.test(&group).unwrap_err();
        let from_remember = pool.remember(group).unwrap_err();
        assert!(
            matches!(
                from_test,
                PoolError::InBlockOnlyField {
                    index: 0,
                    field: "hgh"
                }
            ),
            "{from_test:?}"
        );
        assert_eq!(from_test.to_string(), from_remember.to_string());
        assert_eq!(pool.pending_count(), 0);
    }

    /// Create a test transaction with a unique note (to produce distinct txn IDs).
    fn make_test_txn(note_byte: u8) -> SignedTransaction {
        let mut txn = SignedTransaction::default();
        txn.txn.txn_type = TxnType::Pay;
        // The status cache keeps the encoding, and a transaction without a
        // sender does not decode.
        txn.txn.sender = Address([0x77; 32]);
        txn.txn.fee = 1_000_000; // high fee to pass any fee check
        txn.txn.first_valid = Round(1);
        txn.txn.last_valid = Round(1000);
        txn.txn.note = serde_bytes::ByteBuf::from(vec![note_byte]);
        txn
    }

    // ── Construction tests ───────────────────────────────────────

    #[test]
    fn test_pool_construction() {
        let ledger = Arc::new(StubLedger { round: Round(42) });
        let pool = TransactionPool::new(PoolConfig::default(), ledger);

        assert_eq!(pool.pending_count(), 0);
        assert!(pool.pending_tx_ids().is_empty());
        assert!(pool.pending_tx_groups().is_empty());
        assert_eq!(pool.fee_per_byte(), 0);
        assert!(!pool.is_shutdown());
    }

    #[test]
    fn test_pool_shutdown() {
        let ledger = Arc::new(StubLedger { round: Round(1) });
        let pool = TransactionPool::new(PoolConfig::default(), ledger);

        assert!(!pool.is_shutdown());
        pool.shutdown();
        assert!(pool.is_shutdown());
    }

    #[test]
    fn test_pool_config_clamps_exp_fee_factor() {
        let config = PoolConfig {
            exponential_increase_factor: 0,
            ..Default::default()
        };
        let ledger = Arc::new(StubLedger { round: Round(1) });
        let pool = TransactionPool::new(config, ledger);

        // The pool should have clamped exp_fee_factor to 1 internally.
        // We verify indirectly: fee_per_byte starts at 0 (no load).
        assert_eq!(pool.fee_per_byte(), 0);
    }

    // ── Remember tests ──────────────────────────────────────────

    #[test]
    fn test_remember_single_txn() {
        let pool = make_pool_with_evaluator(1000);
        let txn = make_test_txn(1);

        let result = pool.remember_one(txn.clone());
        assert!(
            result.is_ok(),
            "remember_one should succeed: {:?}",
            result.err()
        );

        // After remember (which calls remember_commit), the txn should be in pending.
        assert_eq!(pool.pending_count(), 1);
        assert_eq!(pool.pending_tx_ids().len(), 1);
        assert_eq!(pool.pending_tx_groups().len(), 1);
    }

    #[test]
    fn test_remember_group() {
        let pool = make_pool_with_evaluator(1000);
        let txn1 = make_test_txn(1);
        let txn2 = make_test_txn(2);
        let txn3 = make_test_txn(3);

        let result = pool.remember(vec![txn1, txn2, txn3]);
        assert!(
            result.is_ok(),
            "remember group should succeed: {:?}",
            result.err()
        );

        // All 3 txn IDs should be tracked.
        assert_eq!(pool.pending_count(), 3);
        assert_eq!(pool.pending_tx_ids().len(), 3);
        // But only 1 group.
        assert_eq!(pool.pending_tx_groups().len(), 1);
    }

    #[test]
    fn test_remember_multiple_groups() {
        let pool = make_pool_with_evaluator(1000);

        pool.remember_one(make_test_txn(1)).unwrap();
        pool.remember_one(make_test_txn(2)).unwrap();
        pool.remember(vec![make_test_txn(3), make_test_txn(4)])
            .unwrap();

        assert_eq!(pool.pending_count(), 4);
        assert_eq!(pool.pending_tx_ids().len(), 4);
        assert_eq!(pool.pending_tx_groups().len(), 3);
    }

    // ── Duplicate detection ─────────────────────────────────────

    #[test]
    fn test_duplicate_detection() {
        let pool = make_pool_with_evaluator(1000);
        let txn = make_test_txn(42);

        // First remember should succeed.
        pool.remember_one(txn.clone()).unwrap();

        // Second remember of the same txn should fail.
        let result = pool.remember_one(txn);
        assert!(result.is_err(), "duplicate txn should be rejected");

        // go's `TransactionInLedgerError`, in the `Remember` frame.
        let err = result.unwrap_err();
        let err_str = err.to_string();
        assert!(
            err_str.starts_with("TransactionPool.Remember: transaction already in ledger: "),
            "error should mention duplicate: {}",
            err_str
        );
    }

    #[test]
    fn test_duplicate_in_group_rejected() {
        let pool = make_pool_with_evaluator(1000);
        let txn1 = make_test_txn(10);

        // Remember txn1.
        pool.remember_one(txn1.clone()).unwrap();

        // Try to remember a group containing txn1 — should fail.
        let txn2 = make_test_txn(11);
        let result = pool.remember(vec![txn2, txn1]);
        assert!(
            result.is_err(),
            "group with duplicate txn should be rejected"
        );
    }

    // ── Capacity tests ──────────────────────────────────────────

    #[test]
    fn test_capacity_limit() {
        let pool = make_pool_with_evaluator(3);

        pool.remember_one(make_test_txn(1)).unwrap();
        pool.remember_one(make_test_txn(2)).unwrap();
        pool.remember_one(make_test_txn(3)).unwrap();

        // Pool is now full (3 txns, capacity 3).
        let result = pool.remember_one(make_test_txn(4));
        assert!(result.is_err(), "should reject when pool is full");

        let err = result.unwrap_err();
        assert!(
            matches!(err, PoolError::PendingQueueFull),
            "expected PendingQueueFull, got: {:?}",
            err
        );
    }

    #[test]
    fn test_capacity_group_counts_individual_txns() {
        // Pool capacity is 2, but we try to add a group of 3 txns.
        let pool = make_pool_with_evaluator(2);

        let result = pool.remember(vec![make_test_txn(1), make_test_txn(2), make_test_txn(3)]);
        assert!(
            result.is_err(),
            "group exceeding capacity should be rejected"
        );
        assert!(
            matches!(result.unwrap_err(), PoolError::PendingQueueFull),
            "expected PendingQueueFull"
        );
    }

    // ── Shutdown tests ──────────────────────────────────────────

    #[test]
    fn test_remember_after_shutdown() {
        let pool = make_pool_with_evaluator(1000);
        pool.shutdown();

        let result = pool.remember_one(make_test_txn(1));
        assert!(result.is_err(), "should reject after shutdown");

        let err_str = result.unwrap_err().to_string();
        assert!(
            err_str.contains("shutting down"),
            "error should mention shutdown: {}",
            err_str
        );
    }

    // ── No evaluator tests ──────────────────────────────────────

    #[test]
    fn test_remember_without_evaluator() {
        let ledger = Arc::new(StubLedger { round: Round(1) });
        let pool = TransactionPool::new(PoolConfig::default(), ledger);
        // No evaluator installed.

        let result = pool.remember_one(make_test_txn(1));
        assert!(result.is_err(), "should fail without evaluator");

        let err_str = result.unwrap_err().to_string();
        assert!(
            err_str.contains("no pending block evaluator"),
            "error should mention no evaluator: {}",
            err_str
        );
    }

    // ── Test method ─────────────────────────────────────────────

    #[test]
    fn test_test_method() {
        let pool = make_pool_with_evaluator(1000);
        let txn = make_test_txn(1);

        // Test should succeed without storing.
        let result = pool.test(&[txn]);
        assert!(result.is_ok(), "test should succeed: {:?}", result.err());

        // Nothing should be in pending.
        assert_eq!(pool.pending_count(), 0);
    }

    #[test]
    fn test_test_without_evaluator() {
        let ledger = Arc::new(StubLedger { round: Round(1) });
        let pool = TransactionPool::new(PoolConfig::default(), ledger);

        let result = pool.test(&[make_test_txn(1)]);
        assert!(result.is_err());
        assert!(
            matches!(result.unwrap_err(), PoolError::NoPendingBlockEvaluator),
            "expected NoPendingBlockEvaluator"
        );
    }

    // ── Lookup tests ────────────────────────────────────────────

    #[test]
    fn test_lookup_pending_txn() {
        let pool = make_pool_with_evaluator(1000);
        let txn = make_test_txn(99);
        let txid = compute_txn_id(&txn.txn);

        pool.remember_one(txn.clone()).unwrap();

        let (found_txn, err_str, found) = pool.lookup(&txid);
        assert!(found, "should find pending txn");
        assert!(err_str.is_empty(), "pending txn should have no error");
        assert_eq!(found_txn.txn.note, txn.txn.note);
    }

    #[test]
    fn test_lookup_missing_txn() {
        let pool = make_pool_with_evaluator(1000);
        let txid = Digest([0u8; 32]);

        let (_txn, err_str, found) = pool.lookup(&txid);
        assert!(!found, "should not find unknown txn");
        assert!(err_str.is_empty());
    }

    // ── Reset test ──────────────────────────────────────────────

    #[test]
    fn test_reset_clears_pool() {
        let pool = make_pool_with_evaluator(1000);

        pool.remember_one(make_test_txn(1)).unwrap();
        pool.remember_one(make_test_txn(2)).unwrap();
        assert_eq!(pool.pending_count(), 2);

        pool.reset();

        assert_eq!(pool.pending_count(), 0);
        assert!(pool.pending_tx_ids().is_empty());
        assert!(pool.pending_tx_groups().is_empty());
    }

    // ── Fee check integration ───────────────────────────────────

    #[test]
    fn test_fee_threshold_under_load() {
        let pool = make_pool_with_evaluator(1000);

        // Simulate load by setting fee_threshold_multiplier and num_pending_whole_blocks.
        {
            let mut inner = pool.mu.lock();
            inner.fee_threshold_multiplier = 1;
            inner.num_pending_whole_blocks = 3;
        }

        // A transaction with very low fee should be rejected.
        let mut txn = make_test_txn(1);
        txn.txn.fee = 1; // very low fee

        let result = pool.remember_one(txn);
        assert!(result.is_err(), "low-fee txn should be rejected under load");

        let err_str = result.unwrap_err().to_string();
        assert!(
            err_str.contains("fee") && err_str.contains("below threshold"),
            "error should mention fee threshold: {}",
            err_str
        );
    }

    // ── pending_by_address tests ─────────────────────────────────

    /// Helper: create a test txn with a specific sender address.
    fn make_test_txn_from(note_byte: u8, sender: Address) -> SignedTransaction {
        let mut txn = make_test_txn(note_byte);
        txn.txn.sender = sender;
        txn
    }

    #[test]
    fn test_pending_by_address_single_match_by_sender() {
        let pool = make_pool_with_evaluator(1000);
        let addr = Address([1u8; 32]);
        let other = Address([2u8; 32]);

        let txn_match = make_test_txn_from(1, addr);
        let txn_other = make_test_txn_from(2, other);

        pool.remember_one(txn_match.clone()).unwrap();
        pool.remember_one(txn_other).unwrap();

        let result = pool.pending_by_address(&addr);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].txn.sender, addr);
        assert_eq!(result[0].txn.note, txn_match.txn.note);
    }

    #[test]
    fn test_pending_by_address_match_by_auth_addr() {
        let pool = make_pool_with_evaluator(1000);
        let addr = Address([3u8; 32]);
        let actual_sender = Address([4u8; 32]);

        // Rekeyed account: sender is different but auth_addr matches.
        let mut txn = make_test_txn_from(10, actual_sender);
        txn.auth_addr = Some(addr);

        pool.remember_one(txn.clone()).unwrap();

        let result = pool.pending_by_address(&addr);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].auth_addr, Some(addr));
        assert_eq!(result[0].txn.note, txn.txn.note);
    }

    #[test]
    fn test_pending_by_address_no_matches() {
        let pool = make_pool_with_evaluator(1000);
        let addr_a = Address([5u8; 32]);
        let addr_b = Address([6u8; 32]);
        let query_addr = Address([99u8; 32]);

        pool.remember_one(make_test_txn_from(1, addr_a)).unwrap();
        pool.remember_one(make_test_txn_from(2, addr_b)).unwrap();

        let result = pool.pending_by_address(&query_addr);
        assert!(
            result.is_empty(),
            "expected no matches for unrelated address"
        );
    }

    #[test]
    fn test_pending_by_address_multiple_matches_across_groups() {
        let pool = make_pool_with_evaluator(1000);
        let addr = Address([7u8; 32]);
        let other = Address([8u8; 32]);

        // Group 1: two txns from addr.
        let txn1 = make_test_txn_from(20, addr);
        let txn2 = make_test_txn_from(21, addr);
        pool.remember(vec![txn1, txn2]).unwrap();

        // Group 2: singleton from another address.
        pool.remember_one(make_test_txn_from(22, other)).unwrap();

        // Group 3: one from addr, one from other.
        let txn3 = make_test_txn_from(23, addr);
        let txn4 = make_test_txn_from(24, other);
        pool.remember(vec![txn3, txn4]).unwrap();

        let result = pool.pending_by_address(&addr);
        assert_eq!(
            result.len(),
            3,
            "should find 3 txns from addr across groups"
        );

        // Verify they are the right txns.
        for txn in &result {
            assert_eq!(txn.txn.sender, addr);
        }
    }

    #[test]
    fn test_pending_by_address_matches_sender_and_auth_addr() {
        let pool = make_pool_with_evaluator(1000);
        let addr = Address([9u8; 32]);
        let other_sender = Address([10u8; 32]);

        // Direct sender match.
        let txn_sender = make_test_txn_from(30, addr);
        pool.remember_one(txn_sender).unwrap();

        // Auth addr match (rekeyed).
        let mut txn_rekeyed = make_test_txn_from(31, other_sender);
        txn_rekeyed.auth_addr = Some(addr);
        pool.remember_one(txn_rekeyed).unwrap();

        let result = pool.pending_by_address(&addr);
        assert_eq!(result.len(), 2, "should match both sender and auth_addr");
    }

    // ── Query method correctness tests ───────────────────────────

    #[test]
    fn test_pending_tx_ids_returns_correct_ids() {
        let pool = make_pool_with_evaluator(1000);
        let txn1 = make_test_txn(50);
        let txn2 = make_test_txn(51);
        let id1 = compute_txn_id(&txn1.txn);
        let id2 = compute_txn_id(&txn2.txn);

        pool.remember_one(txn1).unwrap();
        pool.remember_one(txn2).unwrap();

        let ids = pool.pending_tx_ids();
        assert_eq!(ids.len(), 2);
        assert!(ids.contains(&id1));
        assert!(ids.contains(&id2));
    }

    #[test]
    fn test_pending_tx_groups_returns_correct_groups() {
        let pool = make_pool_with_evaluator(1000);

        // Add a singleton group.
        pool.remember_one(make_test_txn(60)).unwrap();
        // Add a two-txn group.
        pool.remember(vec![make_test_txn(61), make_test_txn(62)])
            .unwrap();

        let groups = pool.pending_tx_groups();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].len(), 1);
        assert_eq!(groups[1].len(), 2);
    }

    #[test]
    fn test_fee_per_byte_reflects_state() {
        let pool = make_pool_with_evaluator(1000);

        // Initially 0.
        assert_eq!(pool.fee_per_byte(), 0);

        // Manually set load state and recompute.
        {
            let mut inner = pool.mu.lock();
            inner.fee_threshold_multiplier = 5;
            inner.num_pending_whole_blocks = 1;
            pool.recompute_fee_per_byte(&inner);
        }

        assert_eq!(pool.fee_per_byte(), 5);
    }

    /// #2158: go stores `feePerByte` only inside `computeFeePerByte`, whose
    /// sole caller is `checkSufficientFee` (`data/pools/transactionPool.go`,
    /// admission time); `ProcessBlock` adjusts `feeThresholdMultiplier` but
    /// never the cached value. `FeePerByte()` (REST `fee`) must therefore
    /// stay at the last admission-computed value across a drained block.
    #[test]
    fn fee_per_byte_cache_only_changes_at_admission_not_on_block_commit() {
        let pool = make_pool_with_evaluator(1000);
        {
            let mut inner = pool.mu.lock();
            inner.fee_threshold_multiplier = 5;
            inner.num_pending_whole_blocks = 1;
        }
        // Admission check computes and caches 5.
        pool.remember_one(make_test_txn(1)).unwrap();
        assert_eq!(pool.fee_per_byte(), 5);

        // A block drains the pool (no whole blocks pending): the multiplier
        // halves to 2 but the cached value is untouched.
        {
            let mut inner = pool.mu.lock();
            inner.num_pending_whole_blocks = 0;
        }
        pool.on_new_block(&block_at(2), &HashSet::new());
        assert_eq!(pool.mu.lock().fee_threshold_multiplier, 2);
        assert_eq!(pool.fee_per_byte(), 5, "block commit must not store");

        // The next admission check recomputes it.
        pool.remember_one(make_test_txn(2)).unwrap();
        assert_eq!(pool.fee_per_byte(), 2);
    }

    // ── on_new_block tests ───────────────────────────────────────

    /// A ledger stub with an atomic round counter so on_new_block can
    /// see advancing rounds, and a configurable evaluator factory.
    struct AdvancingLedger {
        round: std::sync::atomic::AtomicU64,
        /// If set, the evaluator factory will produce evaluators that
        /// reject transactions matching these note bytes.
        reject_notes: parking_lot::Mutex<HashSet<u8>>,
    }

    impl AdvancingLedger {
        fn new(round: u64) -> Self {
            Self {
                round: std::sync::atomic::AtomicU64::new(round),
                reject_notes: parking_lot::Mutex::new(HashSet::new()),
            }
        }

        fn add_reject_note(&self, note: u8) {
            self.reject_notes.lock().insert(note);
        }
    }

    impl PoolLedger for AdvancingLedger {
        fn latest(&self) -> Round {
            Round(self.round.load(std::sync::atomic::Ordering::SeqCst))
        }

        fn block_hdr(&self, _round: Round) -> Result<BlockHeader, AlgoError> {
            Ok(BlockHeader::default())
        }

        fn consensus_params(&self, _round: Round) -> Result<ConsensusParams, AlgoError> {
            Ok(ConsensusParams::default())
        }

        fn start_evaluator(
            &self,
            _hdr: BlockHeader,
            _payset_hint: usize,
            _max_txn_bytes_per_block: usize,
        ) -> Result<Box<dyn BlockEvaluator>, AlgoError> {
            let reject_notes = self.reject_notes.lock().clone();
            Ok(Box::new(FilteringEvaluator {
                round: self.latest().next(),
                reject_notes,
            }))
        }
    }

    /// An evaluator that rejects transactions whose note byte is in
    /// the `reject_notes` set. Useful for testing re-evaluation eviction.
    struct FilteringEvaluator {
        round: Round,
        reject_notes: HashSet<u8>,
    }

    impl BlockEvaluator for FilteringEvaluator {
        fn round(&self) -> Round {
            self.round
        }

        fn pay_set_size(&self) -> usize {
            0
        }

        fn test_transaction_group(&self, _txgroup: &[SignedTransaction]) -> Result<(), AlgoError> {
            Ok(())
        }

        fn transaction_group(&mut self, txgroup: &[SignedTransaction]) -> Result<(), AlgoError> {
            for txn in txgroup {
                if !txn.txn.note.is_empty() {
                    let note_byte = txn.txn.note[0];
                    if self.reject_notes.contains(&note_byte) {
                        return Err(AlgoError::Validation {
                            message: format!("rejected txn with note byte {}", note_byte),
                        });
                    }
                }
            }
            Ok(())
        }

        fn generate_block(&mut self, _voting_accounts: &[Address]) -> Result<Block, AlgoError> {
            Ok(Block::default())
        }

        fn reset_txn_bytes(&mut self) -> usize {
            0
        }

        fn restore_txn_bytes(&mut self, _txn_bytes: usize) {}
    }

    /// Create a test transaction with specific `last_valid`.
    fn make_test_txn_with_last_valid(note_byte: u8, last_valid: Round) -> SignedTransaction {
        let mut txn = make_test_txn(note_byte);
        txn.txn.last_valid = last_valid;
        txn
    }

    /// Create a pool backed by an `AdvancingLedger` with an evaluator installed.
    fn make_pool_with_advancing_ledger(
        pool_size: usize,
        round: u64,
    ) -> (TransactionPool, Arc<AdvancingLedger>) {
        let ledger = Arc::new(AdvancingLedger::new(round));
        let config = PoolConfig {
            pool_size,
            ..Default::default()
        };
        let pool = TransactionPool::new(config, ledger.clone());

        // Install a filtering evaluator so remember() can proceed.
        {
            let mut inner = pool.mu.lock();
            inner.evaluator = Some(Box::new(FilteringEvaluator {
                round: Round(round + 1),
                reject_notes: HashSet::new(),
            }));
        }

        (pool, ledger)
    }

    #[test]
    fn test_on_new_block_removes_confirmed_txns() {
        let (pool, _ledger) = make_pool_with_advancing_ledger(1000, 1);

        let txn1 = make_test_txn(1);
        let txn2 = make_test_txn(2);
        let txn3 = make_test_txn(3);
        let txid1 = compute_txn_id(&txn1.txn);
        let txid2 = compute_txn_id(&txn2.txn);
        let txid3 = compute_txn_id(&txn3.txn);

        pool.remember_one(txn1).unwrap();
        pool.remember_one(txn2).unwrap();
        pool.remember_one(txn3).unwrap();
        assert_eq!(pool.pending_count(), 3);

        // Simulate a block that includes txn1 and txn2.
        let mut committed = HashSet::new();
        committed.insert(txid1);
        committed.insert(txid2);

        let block = Block {
            round: Round(2),
            ..Block::default()
        };

        pool.on_new_block(&block, &committed);

        // Only txn3 should remain.
        assert_eq!(pool.pending_count(), 1);
        let remaining_ids = pool.pending_tx_ids();
        assert!(!remaining_ids.contains(&txid1), "txn1 should be removed");
        assert!(!remaining_ids.contains(&txid2), "txn2 should be removed");
        assert!(remaining_ids.contains(&txid3), "txn3 should survive");
    }

    #[test]
    fn test_on_new_block_confirmed_txns_in_status_cache() {
        let (pool, _ledger) = make_pool_with_advancing_ledger(1000, 1);

        let txn1 = make_test_txn(1);
        let txid1 = compute_txn_id(&txn1.txn);

        pool.remember_one(txn1.clone()).unwrap();

        let mut committed = HashSet::new();
        committed.insert(txid1);

        let block = Block {
            round: Round(2),
            ..Block::default()
        };

        pool.on_new_block(&block, &committed);

        // txn1 should be in the status cache as confirmed (empty error).
        let (txn, err_str, found) = pool.lookup(&txid1);
        assert!(found, "confirmed txn should be in status cache");
        // go v5.1.1 keeps the encoded transaction and hands it back.
        assert_eq!(txn, txn1);
        assert!(
            err_str.is_empty(),
            "confirmed txn should have empty error string"
        );
    }

    #[test]
    fn test_on_new_block_evicts_expired_txns() {
        let (pool, ledger) = make_pool_with_advancing_ledger(1000, 1);
        // Initial evaluator is at round 2.

        // txn1: expires at round 1000 (will survive)
        let txn1 = make_test_txn_with_last_valid(1, Round(1000));
        let txid1 = compute_txn_id(&txn1.txn);

        // txn2: expires at round 2 (valid now with evaluator at round 2,
        // but will be evicted when on_new_block rebuilds the evaluator at round 3)
        let txn2 = make_test_txn_with_last_valid(2, Round(2));
        let txid2 = compute_txn_id(&txn2.txn);

        pool.remember_one(txn1).unwrap();
        pool.remember_one(txn2).unwrap();
        assert_eq!(pool.pending_count(), 2);

        // Advance the ledger round to simulate the block being applied.
        // This ensures recompute_block_evaluator creates a new evaluator at round 3.
        ledger.round.store(2, std::sync::atomic::Ordering::SeqCst);

        // Process a new block -- the new evaluator will be at round 3,
        // so txn2 (last_valid=2) should be evicted.
        let block = Block {
            round: Round(2),
            ..Block::default()
        };

        pool.on_new_block(&block, &HashSet::new());

        // Only txn1 should remain.
        assert_eq!(pool.pending_count(), 1);
        let remaining_ids = pool.pending_tx_ids();
        assert!(remaining_ids.contains(&txid1), "txn1 should survive");
        assert!(!remaining_ids.contains(&txid2), "txn2 should be evicted");

        // txn2 should be in the status cache with an error.
        let (_txn, err_str, found) = pool.lookup(&txid2);
        assert!(found, "evicted txn should be in status cache");
        assert!(
            !err_str.is_empty(),
            "evicted txn should have an error string"
        );
    }

    #[test]
    fn test_on_new_block_adjusts_fee_threshold_decrease() {
        let (pool, _ledger) = make_pool_with_advancing_ledger(1000, 1);

        // Simulate load: set multiplier to 4 and pending blocks to 0.
        // On new block with 0 pending blocks, multiplier should be divided by exp_factor (2).
        {
            let mut inner = pool.mu.lock();
            inner.fee_threshold_multiplier = 4;
            inner.num_pending_whole_blocks = 0;
        }

        let block = Block {
            round: Round(2),
            ..Block::default()
        };

        pool.on_new_block(&block, &HashSet::new());

        // The fee threshold multiplier should have been halved (4 / 2 = 2).
        let inner = pool.mu.lock();
        assert_eq!(
            inner.fee_threshold_multiplier, 2,
            "multiplier should be halved when no pending blocks"
        );
    }

    #[test]
    fn test_on_new_block_adjusts_fee_threshold_steady() {
        let (pool, _ledger) = make_pool_with_advancing_ledger(1000, 1);

        // With exactly 1 pending whole block, multiplier stays the same.
        {
            let mut inner = pool.mu.lock();
            inner.fee_threshold_multiplier = 4;
            inner.num_pending_whole_blocks = 1;
        }

        let block = Block {
            round: Round(2),
            ..Block::default()
        };

        pool.on_new_block(&block, &HashSet::new());

        let inner = pool.mu.lock();
        assert_eq!(
            inner.fee_threshold_multiplier, 4,
            "multiplier should stay the same with 1 pending block"
        );
    }

    #[test]
    fn test_on_new_block_adjusts_fee_threshold_increase() {
        let (pool, _ledger) = make_pool_with_advancing_ledger(1000, 1);

        // With 2+ pending whole blocks, multiplier should grow.
        {
            let mut inner = pool.mu.lock();
            inner.fee_threshold_multiplier = 4;
            inner.num_pending_whole_blocks = 3;
        }

        let block = Block {
            round: Round(2),
            ..Block::default()
        };

        pool.on_new_block(&block, &HashSet::new());

        let inner = pool.mu.lock();
        assert_eq!(
            inner.fee_threshold_multiplier, 8,
            "multiplier should double (4 * 2) with 3 pending blocks"
        );
    }

    #[test]
    fn test_on_new_block_adjusts_fee_threshold_increase_from_zero() {
        let (pool, _ledger) = make_pool_with_advancing_ledger(1000, 1);

        // With 2+ pending whole blocks and multiplier at 0, it should become 1.
        {
            let mut inner = pool.mu.lock();
            inner.fee_threshold_multiplier = 0;
            inner.num_pending_whole_blocks = 2;
        }

        let block = Block {
            round: Round(2),
            ..Block::default()
        };

        pool.on_new_block(&block, &HashSet::new());

        let inner = pool.mu.lock();
        assert_eq!(
            inner.fee_threshold_multiplier, 1,
            "multiplier should become 1 from 0 with 2+ pending blocks"
        );
    }

    #[test]
    fn test_on_new_block_surviving_txns_re_evaluated_and_kept() {
        let (pool, _ledger) = make_pool_with_advancing_ledger(1000, 1);

        let txn1 = make_test_txn(1);
        let txn2 = make_test_txn(2);
        let txid1 = compute_txn_id(&txn1.txn);
        let txid2 = compute_txn_id(&txn2.txn);

        pool.remember_one(txn1).unwrap();
        pool.remember_one(txn2).unwrap();
        assert_eq!(pool.pending_count(), 2);

        // No transactions committed.
        let block = Block {
            round: Round(2),
            ..Block::default()
        };

        pool.on_new_block(&block, &HashSet::new());

        // Both transactions should survive re-evaluation.
        assert_eq!(pool.pending_count(), 2);
        let ids = pool.pending_tx_ids();
        assert!(ids.contains(&txid1));
        assert!(ids.contains(&txid2));
    }

    #[test]
    fn test_on_new_block_txns_failing_re_evaluation_are_evicted() {
        let (pool, ledger) = make_pool_with_advancing_ledger(1000, 1);

        let txn1 = make_test_txn(1);
        let txn2 = make_test_txn(2);
        let txn3 = make_test_txn(3);
        let txid1 = compute_txn_id(&txn1.txn);
        let txid2 = compute_txn_id(&txn2.txn);
        let txid3 = compute_txn_id(&txn3.txn);

        pool.remember_one(txn1).unwrap();
        pool.remember_one(txn2).unwrap();
        pool.remember_one(txn3).unwrap();
        assert_eq!(pool.pending_count(), 3);

        // Configure the ledger so the new evaluator rejects note byte 2.
        ledger.add_reject_note(2);

        let block = Block {
            round: Round(2),
            ..Block::default()
        };

        pool.on_new_block(&block, &HashSet::new());

        // txn1 and txn3 should survive; txn2 should be evicted.
        assert_eq!(pool.pending_count(), 2);
        let ids = pool.pending_tx_ids();
        assert!(ids.contains(&txid1), "txn1 should survive");
        assert!(!ids.contains(&txid2), "txn2 should be evicted");
        assert!(ids.contains(&txid3), "txn3 should survive");

        // txn2 should be in the status cache with an error.
        let (_txn, err_str, found) = pool.lookup(&txid2);
        assert!(found, "evicted txn2 should be in status cache");
        assert!(
            err_str.contains("rejected"),
            "error should mention rejection: {}",
            err_str
        );

        // Issue #1134: the eviction must also increment the per-tag
        // re-evaluation counter (go: `txPoolReevalCounter`), classified the
        // same way the status-cache error string was derived — a generic
        // evaluator rejection message with no known substring match falls
        // into `EvalGeneric`.
        assert_eq!(
            pool.reeval_counter()
                .count(crate::error::PoolErrorTag::EvalGeneric),
            1,
            "reeval counter should record one EvalGeneric eviction"
        );
    }

    #[test]
    fn test_on_new_block_shutdown_is_noop() {
        let (pool, _ledger) = make_pool_with_advancing_ledger(1000, 1);

        let txn1 = make_test_txn(1);
        pool.remember_one(txn1).unwrap();
        assert_eq!(pool.pending_count(), 1);

        pool.shutdown();

        let block = Block {
            round: Round(2),
            ..Block::default()
        };

        pool.on_new_block(&block, &HashSet::new());

        // Pool should be unchanged (shutdown skips processing).
        assert_eq!(pool.pending_count(), 1);
    }

    #[test]
    fn test_on_new_block_group_eviction() {
        // Test that when a group has its first txn committed, the whole
        // group is removed.
        let (pool, _ledger) = make_pool_with_advancing_ledger(1000, 1);

        let txn1 = make_test_txn(1);
        let txn2 = make_test_txn(2);
        let txid1 = compute_txn_id(&txn1.txn);
        let txid2 = compute_txn_id(&txn2.txn);

        // Add as a group.
        pool.remember(vec![txn1, txn2]).unwrap();
        assert_eq!(pool.pending_count(), 2);

        // Commit only the first txn of the group.
        let mut committed = HashSet::new();
        committed.insert(txid1);

        let block = Block {
            round: Round(2),
            ..Block::default()
        };

        pool.on_new_block(&block, &committed);

        // The entire group should be removed (committed check uses first txn ID).
        assert_eq!(pool.pending_count(), 0);
        let ids = pool.pending_tx_ids();
        assert!(!ids.contains(&txid1));
        assert!(!ids.contains(&txid2));
    }

    #[test]
    fn test_on_new_block_evaluator_rebuilt() {
        let (pool, _ledger) = make_pool_with_advancing_ledger(1000, 1);

        let block = Block {
            round: Round(2),
            ..Block::default()
        };

        pool.on_new_block(&block, &HashSet::new());

        // After on_new_block, the evaluator should be rebuilt.
        // We can verify by successfully remembering a new transaction.
        let txn = make_test_txn(100);
        let result = pool.remember_one(txn);
        assert!(
            result.is_ok(),
            "should be able to remember after on_new_block: {:?}",
            result.err()
        );
        assert_eq!(pool.pending_count(), 1);
    }

    #[test]
    fn test_on_new_block_empty_pool() {
        let (pool, _ledger) = make_pool_with_advancing_ledger(1000, 1);

        // Empty pool should handle on_new_block gracefully.
        assert_eq!(pool.pending_count(), 0);

        let block = Block {
            round: Round(2),
            ..Block::default()
        };

        pool.on_new_block(&block, &HashSet::new());

        assert_eq!(pool.pending_count(), 0);
    }

    // ── Block assembly tests ────────────────────────────────────────

    #[test]
    fn test_assemble_empty_block_produces_block() {
        let ledger = Arc::new(StubLedger { round: Round(1) });
        let pool = TransactionPool::new(PoolConfig::default(), ledger);

        // Assemble an empty block for round 2 (previous round is 1).
        let result = pool.assemble_empty_block(Round(2));
        assert!(
            result.is_ok(),
            "assemble_empty_block should succeed: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_assemble_block_with_pending_txns() {
        let (pool, _ledger) = make_pool_with_advancing_ledger(1000, 1);

        // Add some transactions.
        pool.remember_one(make_test_txn(1)).unwrap();
        pool.remember_one(make_test_txn(2)).unwrap();
        assert_eq!(pool.pending_count(), 2);

        // Process on_new_block so the evaluator rebuilds and generates
        // assembly results for round 2.
        let block = Block {
            round: Round(2),
            ..Block::default()
        };
        pool.on_new_block(&block, &HashSet::new());

        // Now assemble_block for the evaluator's round should succeed.
        let eval_round = {
            let inner = pool.mu.lock();
            inner.evaluator.as_ref().unwrap().round()
        };
        let deadline = Instant::now() + Duration::from_secs(1);
        let result = pool.assemble_block(eval_round, deadline);
        assert!(
            result.is_ok(),
            "assemble_block should succeed: {:?}",
            result.err()
        );
    }

    /// Port of the telemetry-logging substance of go's `TestStateProofLogging`
    /// (`../go-algorand/data/pools/transactionPool_test.go#L1295`): with
    /// assembly-stats logging enabled (go's `logAssembleStats` /
    /// `EnableAssembleStats`, here [`PoolConfig::enable_assemble_stats`]),
    /// assembling a block with pending transactions must emit an
    /// `assemble_block_stats` telemetry event carrying real per-block
    /// aggregate numbers. Uses the tracing-capture pattern from
    /// `crates/core/algo-ledger/src/account_manager.rs`'s
    /// `state_proof_keys_nil_state_proof_participation_logs_nothing` test.
    ///
    /// Narrower than go's test: go's harness advances a real ledger/pool
    /// through 512 rounds up to a state-proof interval boundary and
    /// verifies `StateProofStats` (reveal/position counts, proven weight)
    /// resolved via `pool.ledger.GetStateProofVerificationContext` for an
    /// actual `StateProofTx` in the payset. algod-rust's pool has no ledger
    /// handle to resolve that verification context from at the
    /// `assemble_block` layer (see `emit_assemble_block_stats`'s doc
    /// comment), so this proves the general assembly-stats event fires with
    /// correct aggregate fields (included count, min/max/average fee,
    /// min/max/total length) rather than the state-proof-specific
    /// sub-stats, which remain unimplemented.
    #[test]
    fn test_assemble_block_stats_emits_tracing_event_when_enabled() {
        use tracing_subscriber::layer::SubscriberExt;

        /// An evaluator that actually accumulates accepted transaction
        /// groups into the block it generates, unlike `FilteringEvaluator`
        /// (which always returns `Block::default()`'s empty payset) —
        /// needed here because `emit_assemble_block_stats` reads the real
        /// assembled `block.payset`.
        struct PaysetTrackingEvaluator {
            round: Round,
            payset: Vec<SignedTransaction>,
        }

        impl BlockEvaluator for PaysetTrackingEvaluator {
            fn round(&self) -> Round {
                self.round
            }

            fn pay_set_size(&self) -> usize {
                self.payset.len()
            }

            fn test_transaction_group(
                &self,
                _txgroup: &[SignedTransaction],
            ) -> Result<(), AlgoError> {
                Ok(())
            }

            fn transaction_group(
                &mut self,
                txgroup: &[SignedTransaction],
            ) -> Result<(), AlgoError> {
                self.payset.extend_from_slice(txgroup);
                Ok(())
            }

            fn generate_block(&mut self, _voting_accounts: &[Address]) -> Result<Block, AlgoError> {
                Ok(Block {
                    round: self.round,
                    payset: self.payset.clone(),
                    ..Block::default()
                })
            }

            fn reset_txn_bytes(&mut self) -> usize {
                0
            }

            fn restore_txn_bytes(&mut self, _txn_bytes: usize) {}
        }

        /// A `PoolLedger` whose `start_evaluator` produces
        /// `PaysetTrackingEvaluator`s (unlike `AdvancingLedger`, which
        /// always produces payset-discarding `FilteringEvaluator`s) — so
        /// that `on_new_block`'s evaluator rebuild (`recompute_block_evaluator`)
        /// keeps producing an evaluator that actually accumulates the
        /// re-fed pending transactions into its generated block.
        struct PaysetTrackingLedger {
            round: std::sync::atomic::AtomicU64,
        }

        impl PoolLedger for PaysetTrackingLedger {
            fn latest(&self) -> Round {
                Round(self.round.load(std::sync::atomic::Ordering::SeqCst))
            }

            fn block_hdr(&self, _round: Round) -> Result<BlockHeader, AlgoError> {
                Ok(BlockHeader::default())
            }

            fn consensus_params(&self, _round: Round) -> Result<ConsensusParams, AlgoError> {
                Ok(ConsensusParams::default())
            }

            fn start_evaluator(
                &self,
                _hdr: BlockHeader,
                _payset_hint: usize,
                _max_txn_bytes_per_block: usize,
            ) -> Result<Box<dyn BlockEvaluator>, AlgoError> {
                Ok(Box::new(PaysetTrackingEvaluator {
                    round: self.latest().next(),
                    payset: Vec::new(),
                }))
            }
        }

        let ledger = Arc::new(PaysetTrackingLedger {
            round: std::sync::atomic::AtomicU64::new(1),
        });
        let config = PoolConfig {
            pool_size: 1000,
            enable_assemble_stats: true,
            ..Default::default()
        };
        let pool = TransactionPool::new(config, ledger.clone());
        {
            let mut inner = pool.mu.lock();
            inner.evaluator = Some(Box::new(PaysetTrackingEvaluator {
                round: Round(2),
                payset: Vec::new(),
            }));
        }

        pool.remember_one(make_test_txn(1)).unwrap();
        pool.remember_one(make_test_txn(2)).unwrap();

        let block = Block {
            round: Round(2),
            ..Block::default()
        };
        pool.on_new_block(&block, &HashSet::new());

        let eval_round = {
            let inner = pool.mu.lock();
            inner.evaluator.as_ref().unwrap().round()
        };
        let deadline = Instant::now() + Duration::from_secs(1);

        #[derive(Default, Clone)]
        struct CapturedFields {
            included_count: Option<u64>,
            min_fee: Option<u64>,
            max_fee: Option<u64>,
        }
        let captured = Arc::new(Mutex::new(Vec::<CapturedFields>::new()));

        struct CapturingLayer {
            captured: Arc<Mutex<Vec<CapturedFields>>>,
        }
        struct FieldVisitor(CapturedFields);
        impl tracing::field::Visit for FieldVisitor {
            fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
                match field.name() {
                    "included_count" => self.0.included_count = Some(value),
                    "min_fee" => self.0.min_fee = Some(value),
                    "max_fee" => self.0.max_fee = Some(value),
                    _ => {}
                }
            }
            fn record_debug(
                &mut self,
                _field: &tracing::field::Field,
                _value: &dyn std::fmt::Debug,
            ) {
            }
        }
        impl<S> tracing_subscriber::Layer<S> for CapturingLayer
        where
            S: tracing::Subscriber,
        {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _ctx: tracing_subscriber::layer::Context<'_, S>,
            ) {
                if event.metadata().target() == "algo_pool::assemble_block_stats" {
                    let mut visitor = FieldVisitor(CapturedFields::default());
                    event.record(&mut visitor);
                    self.captured.lock().push(visitor.0);
                }
            }
        }
        let layer = CapturingLayer {
            captured: captured.clone(),
        };
        let subscriber = tracing_subscriber::registry().with(layer);

        let result = tracing::subscriber::with_default(subscriber, || {
            pool.assemble_block(eval_round, deadline)
        });
        assert!(result.is_ok(), "assemble_block should succeed");

        let events = captured.lock();
        assert_eq!(
            events.len(),
            1,
            "expected exactly one assemble_block_stats event"
        );
        let fields = &events[0];
        assert_eq!(fields.included_count, Some(2), "both txns were included");
        assert_eq!(
            fields.min_fee,
            Some(1_000_000),
            "both test txns share the same fee"
        );
        assert_eq!(fields.max_fee, Some(1_000_000));
    }

    /// Ports the state-proof half of go's `TestStateProofLogging`
    /// (`data/pools/transactionPool_test.go:1295`): when the assembled
    /// payset carries a `StateProofTx` and the `PoolLedger` can resolve a
    /// verification context for it, `emit_assemble_block_stats` reports
    /// the `StateProofStats` sub-fields (`getStateProofStats`,
    /// `data/pools/transactionPool.go:816`) — signed weight, reveal/
    /// position-to-reveal counts, and `ProvenWeight` computed the same way
    /// go does (`Muldiv(OnlineTotalWeight, StateProofWeightThreshold,
    /// 1<<32)`). Calls `emit_assemble_block_stats` directly (bypassing full
    /// pool assembly, which doesn't validate/accept `Stpf`-type
    /// transactions through the normal txn-group path) since the ledger
    /// hookup is what this test targets, not assembly itself.
    #[test]
    fn test_assemble_block_stats_includes_state_proof_stats_when_ledger_resolves_context() {
        use tracing_subscriber::layer::SubscriberExt;

        struct SpLedger;
        impl PoolLedger for SpLedger {
            fn latest(&self) -> Round {
                Round(1)
            }
            fn block_hdr(&self, _round: Round) -> Result<BlockHeader, AlgoError> {
                Ok(BlockHeader::default())
            }
            fn consensus_params(&self, _round: Round) -> Result<ConsensusParams, AlgoError> {
                Ok(ConsensusParams::default())
            }
            fn start_evaluator(
                &self,
                _hdr: BlockHeader,
                _payset_hint: usize,
                _max_txn_bytes_per_block: usize,
            ) -> Result<Box<dyn BlockEvaluator>, AlgoError> {
                Err(AlgoError::Ledger {
                    message: "not used by this test".to_string(),
                })
            }
            fn state_proof_verification_context(
                &self,
                last_round_in_interval: Round,
            ) -> Option<(u64, u32)> {
                assert_eq!(last_round_in_interval, Round(1000));
                // online_total_weight = 1_000_000, threshold = 30% of 2^32
                // (matches v34+'s real StateProofWeightThreshold).
                Some((1_000_000, ((1u64 << 32) * 30 / 100) as u32))
            }
        }

        let ledger = Arc::new(SpLedger);
        let config = PoolConfig {
            enable_assemble_stats: true,
            ..Default::default()
        };
        let pool = TransactionPool::new(config, ledger);

        let mut stxn = make_test_txn(9);
        stxn.txn.txn_type = TxnType::Stpf;
        let mut reveals = std::collections::BTreeMap::new();
        reveals.insert(0u64, Reveal::default());
        reveals.insert(1u64, Reveal::default());
        stxn.txn.state_proof = Some(StateProofBody {
            signed_weight: 555,
            reveals: Some(reveals),
            positions_to_reveal: Some(vec![0, 1, 2]),
            ..StateProofBody::default()
        });
        stxn.txn.state_proof_message = Some(StateProofMessage {
            last_attested_round: 1000,
            ..StateProofMessage::default()
        });

        let block = Block {
            round: Round(1),
            payset: vec![stxn],
            ..Block::default()
        };

        #[derive(Default, Clone)]
        struct CapturedFields {
            state_proof_txn_count: Option<u64>,
            state_proof_signed_weight: Option<u64>,
            state_proof_num_reveals: Option<u64>,
            state_proof_num_pos_to_reveal: Option<u64>,
            state_proof_proven_weight: Option<u64>,
        }
        let captured = Arc::new(Mutex::new(Vec::<CapturedFields>::new()));

        struct CapturingLayer {
            captured: Arc<Mutex<Vec<CapturedFields>>>,
        }
        struct FieldVisitor(CapturedFields);
        impl tracing::field::Visit for FieldVisitor {
            fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
                match field.name() {
                    "state_proof_txn_count" => self.0.state_proof_txn_count = Some(value),
                    "state_proof_signed_weight" => self.0.state_proof_signed_weight = Some(value),
                    "state_proof_num_reveals" => self.0.state_proof_num_reveals = Some(value),
                    "state_proof_num_pos_to_reveal" => {
                        self.0.state_proof_num_pos_to_reveal = Some(value)
                    }
                    "state_proof_proven_weight" => self.0.state_proof_proven_weight = Some(value),
                    _ => {}
                }
            }
            fn record_debug(
                &mut self,
                _field: &tracing::field::Field,
                _value: &dyn std::fmt::Debug,
            ) {
            }
        }
        impl<S> tracing_subscriber::Layer<S> for CapturingLayer
        where
            S: tracing::Subscriber,
        {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _ctx: tracing_subscriber::layer::Context<'_, S>,
            ) {
                if event.metadata().target() == "algo_pool::assemble_block_stats" {
                    let mut visitor = FieldVisitor(CapturedFields::default());
                    event.record(&mut visitor);
                    self.captured.lock().push(visitor.0);
                }
            }
        }
        let layer = CapturingLayer {
            captured: captured.clone(),
        };
        let subscriber = tracing_subscriber::registry().with(layer);

        tracing::subscriber::with_default(subscriber, || {
            pool.emit_assemble_block_stats(Round(1), &block, None);
        });

        let events = captured.lock();
        assert_eq!(events.len(), 1, "expected exactly one tracing event");
        let fields = &events[0];
        assert_eq!(fields.state_proof_txn_count, Some(1));
        assert_eq!(fields.state_proof_signed_weight, Some(555));
        assert_eq!(fields.state_proof_num_reveals, Some(2));
        assert_eq!(fields.state_proof_num_pos_to_reveal, Some(3));
        // Muldiv(1_000_000, threshold, 1<<32) where threshold =
        // (1<<32)*30/100 = 1_288_490_188 (integer division truncates, so
        // this isn't exactly 30% of 1_000_000).
        assert_eq!(fields.state_proof_proven_weight, Some(299_999));
    }

    #[test]
    fn test_assemble_block_stale_round_returns_error() {
        let (pool, _ledger) = make_pool_with_advancing_ledger(1000, 1);

        // Process on_new_block so the pool is at round 2.
        let block = Block {
            round: Round(2),
            ..Block::default()
        };
        pool.on_new_block(&block, &HashSet::new());

        // Requesting assembly for round 1 (which is behind the pool)
        // should return StaleBlockAssemblyRequest.
        let deadline = Instant::now() + Duration::from_secs(1);
        let result = pool.assemble_block(Round(1), deadline);
        assert!(result.is_err(), "stale round should fail");
        assert!(
            matches!(result.unwrap_err(), PoolError::StaleBlockAssemblyRequest),
            "expected StaleBlockAssemblyRequest"
        );
    }

    #[test]
    fn test_assemble_block_pool_far_behind_returns_empty_block() {
        let (pool, _ledger) = make_pool_with_advancing_ledger(1000, 1);

        // The assembly results start at round_started_evaluating = 0.
        // Request round 10 which is far ahead — pool is more than 2 rounds behind.
        let deadline = Instant::now() + Duration::from_secs(1);
        let result = pool.assemble_block(Round(10), deadline);
        // Should fall back to assembling an empty block.
        assert!(
            result.is_ok(),
            "pool far behind should produce empty block: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_is_assembly_timed_out_not_timed_out() {
        let now = Instant::now();
        let deadline = now + Duration::from_secs(10);
        let base = Duration::from_millis(2);
        let per_txn = Duration::from_nanos(2155);

        // With 100 txns, projected time is ~2.2ms. Deadline is 10s away.
        assert!(
            !TransactionPool::is_assembly_timed_out(now, deadline, base, per_txn, 100),
            "should not be timed out with plenty of time"
        );
    }

    #[test]
    fn test_is_assembly_timed_out_timed_out() {
        let now = Instant::now();
        // Deadline is already in the past.
        let deadline = now.checked_sub(Duration::from_millis(1)).unwrap_or(now);
        let base = Duration::from_millis(2);
        let per_txn = Duration::from_nanos(2155);

        assert!(
            TransactionPool::is_assembly_timed_out(now, deadline, base, per_txn, 100),
            "should be timed out when deadline is in the past"
        );
    }

    #[test]
    fn test_is_assembly_timed_out_tight_deadline() {
        let now = Instant::now();
        // Deadline is 1ms away but base duration alone is 2ms.
        let deadline = now + Duration::from_millis(1);
        let base = Duration::from_millis(2);
        let per_txn = Duration::from_nanos(2155);

        assert!(
            TransactionPool::is_assembly_timed_out(now, deadline, base, per_txn, 0),
            "should be timed out when base duration exceeds remaining time"
        );
    }

    #[test]
    fn test_assemble_block_after_on_new_block() {
        let (pool, _ledger) = make_pool_with_advancing_ledger(1000, 1);

        // Add a transaction and process a block.
        pool.remember_one(make_test_txn(1)).unwrap();

        let block = Block {
            round: Round(2),
            ..Block::default()
        };
        pool.on_new_block(&block, &HashSet::new());

        // The evaluator should have been rebuilt for round 2.
        // Assemble block should work.
        let eval_round = {
            let inner = pool.mu.lock();
            inner.evaluator.as_ref().unwrap().round()
        };
        let deadline = Instant::now() + Duration::from_secs(1);
        let result = pool.assemble_block(eval_round, deadline);
        assert!(
            result.is_ok(),
            "assemble_block after on_new_block should succeed: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_assemble_dev_mode_block() {
        let (pool, _ledger) = make_pool_with_advancing_ledger(1000, 1);

        // Add some transactions.
        pool.remember_one(make_test_txn(1)).unwrap();
        pool.remember_one(make_test_txn(2)).unwrap();
        assert_eq!(pool.pending_count(), 2);

        // Dev mode assembly should work immediately.
        let result = pool.assemble_dev_mode_block();
        assert!(
            result.is_ok(),
            "assemble_dev_mode_block should succeed: {:?}",
            result.err()
        );
    }

    // ── Wait-for-OnNewBlock tests ──────────────────────────────────

    #[test]
    fn test_ingest_waits_for_on_new_block() {
        // Setup: evaluator round == ledger.latest(), so ingest() should
        // block until on_new_block() rebuilds the evaluator.
        let ledger = Arc::new(AdvancingLedger::new(2));
        let config = PoolConfig {
            pool_size: 1000,
            ..Default::default()
        };
        let pool = Arc::new(TransactionPool::new(config, ledger.clone()));

        // Install an evaluator at round 2 (same as ledger.latest()).
        // Condition: evaluator.round() <= latest() => 2 <= 2 => true => waits.
        {
            let mut inner = pool.mu.lock();
            inner.evaluator = Some(Box::new(FilteringEvaluator {
                round: Round(2),
                reject_notes: HashSet::new(),
            }));
        }

        let pool_clone = Arc::clone(&pool);
        let handle = std::thread::spawn(move || {
            // This should block in ingest()'s wait loop until on_new_block
            // rebuilds the evaluator past ledger.latest().
            pool_clone.remember_one(make_test_txn(1))
        });

        // Give the remember thread time to enter the wait loop.
        std::thread::sleep(Duration::from_millis(50));

        // Call on_new_block, which rebuilds the evaluator (round 3)
        // and notifies the condvar.
        let block = Block {
            round: Round(2),
            ..Block::default()
        };
        pool.on_new_block(&block, &HashSet::new());

        // The remember thread should unblock and succeed.
        let result = handle.join().expect("remember thread panicked");
        assert!(
            result.is_ok(),
            "remember should succeed after on_new_block: {:?}",
            result.err()
        );
        assert_eq!(pool.pending_count(), 1);
    }

    #[test]
    fn test_ingest_wait_times_out_gracefully() {
        // Setup: evaluator round == ledger.latest(), and nobody calls
        // on_new_block. The wait loop should time out (1 second default)
        // and proceed anyway.
        let ledger = Arc::new(AdvancingLedger::new(2));
        let config = PoolConfig {
            pool_size: 1000,
            // Use a short timeout so the test doesn't take too long.
            timeout_on_new_block: Duration::from_millis(50),
            ..Default::default()
        };
        let pool = TransactionPool::new(config, ledger);

        // Evaluator at round 2, ledger at round 2: condition is true,
        // but timeout will expire and ingest will proceed.
        {
            let mut inner = pool.mu.lock();
            inner.evaluator = Some(Box::new(FilteringEvaluator {
                round: Round(2),
                reject_notes: HashSet::new(),
            }));
        }

        let start = Instant::now();
        let result = pool.remember_one(make_test_txn(1));
        let elapsed = start.elapsed();

        // Should succeed (proceeds after timeout).
        assert!(
            result.is_ok(),
            "remember should succeed after timeout: {:?}",
            result.err()
        );

        // Should have waited at least close to the timeout.
        assert!(
            elapsed >= Duration::from_millis(40),
            "should have waited near timeout_on_new_block, elapsed: {:?}",
            elapsed
        );
    }

    #[test]
    fn test_ingest_no_wait_when_evaluator_ahead() {
        // When evaluator.round() > ledger.latest(), there is no wait.
        let ledger = Arc::new(AdvancingLedger::new(1));
        let config = PoolConfig {
            pool_size: 1000,
            timeout_on_new_block: Duration::from_millis(500),
            ..Default::default()
        };
        let pool = TransactionPool::new(config, ledger);

        // Evaluator at round 2, ledger at round 1: 2 <= 1 is false => no wait.
        {
            let mut inner = pool.mu.lock();
            inner.evaluator = Some(Box::new(FilteringEvaluator {
                round: Round(2),
                reject_notes: HashSet::new(),
            }));
        }

        let start = Instant::now();
        let result = pool.remember_one(make_test_txn(1));
        let elapsed = start.elapsed();

        assert!(
            result.is_ok(),
            "remember should succeed immediately: {:?}",
            result.err()
        );
        // Should not have waited at all (well under timeout).
        assert!(
            elapsed < Duration::from_millis(100),
            "should not wait when evaluator is ahead, elapsed: {:?}",
            elapsed
        );
    }

    #[test]
    fn test_ingest_wait_returns_shutdown_error() {
        // If the pool shuts down while waiting, ingest should return PoolShutdown.
        let ledger = Arc::new(AdvancingLedger::new(2));
        let config = PoolConfig {
            pool_size: 1000,
            timeout_on_new_block: Duration::from_secs(5),
            ..Default::default()
        };
        let pool = Arc::new(TransactionPool::new(config, ledger));

        // Evaluator at round 2, ledger at round 2: will wait.
        {
            let mut inner = pool.mu.lock();
            inner.evaluator = Some(Box::new(FilteringEvaluator {
                round: Round(2),
                reject_notes: HashSet::new(),
            }));
        }

        let pool_clone = Arc::clone(&pool);
        let handle = std::thread::spawn(move || pool_clone.remember_one(make_test_txn(1)));

        // Give the remember thread time to enter the wait loop.
        std::thread::sleep(Duration::from_millis(50));

        // Shutdown and wake the waiter.
        pool.shutdown.store(true, Ordering::SeqCst);
        pool.cond.notify_all();

        let result = handle.join().expect("remember thread panicked");
        assert!(result.is_err(), "should fail after shutdown");
        let err_str = result.unwrap_err().to_string();
        assert!(
            err_str.contains("shutting down"),
            "should mention shutdown: {}",
            err_str
        );
    }

    // ── Lease-conflict re-evaluation classification ────────────────

    /// An evaluator that always reports go's typed lease conflict
    /// (`ledgercore.LeaseInLedgerError`, as `algo-ledger`'s `checkDup`
    /// builds it), found in the block being evaluated or in the ledger.
    struct LeaseConflictEvaluator {
        round: Round,
        in_block: bool,
    }

    impl BlockEvaluator for LeaseConflictEvaluator {
        fn round(&self) -> Round {
            self.round
        }

        fn pay_set_size(&self) -> usize {
            0
        }

        fn test_transaction_group(&self, _txgroup: &[SignedTransaction]) -> Result<(), AlgoError> {
            Ok(())
        }

        fn transaction_group(&mut self, _txgroup: &[SignedTransaction]) -> Result<(), AlgoError> {
            Err(AlgoError::Rejected {
                source: None,
                message: "transaction X using an overlapping lease (sender, lease):(S, L)"
                    .to_string(),
                class: algo_error::RejectClass::LeaseInLedger {
                    in_block: self.in_block,
                },
            })
        }

        fn generate_block(&mut self, _voting_accounts: &[Address]) -> Result<Block, AlgoError> {
            Ok(Block::default())
        }

        fn reset_txn_bytes(&mut self) -> usize {
            0
        }

        fn restore_txn_bytes(&mut self, _txn_bytes: usize) {}
    }

    /// Port of go's `TestPoolLeaseReevalClassification` (`data/pools/
    /// transactionPool_test.go`), adapted to this crate's architecture.
    ///
    /// Go's test commits a leased txn in a block, forces the pool to
    /// re-evaluate against the new state (`OnNewBlock`), and asserts the
    /// resulting lease conflict's tag follows the `InBlockEvaluator` flag on
    /// `ledgercore.LeaseInLedgerError` (`data/pools/errors.go`'s
    /// `ClassifyTxPoolError`): `lease_eval` when the conflict was found in
    /// the block being evaluated, `lease` otherwise. The evaluator reports
    /// that flag on the typed error (`RejectClass::LeaseInLedger`), so the
    /// pool maps it as is (issue #2127).
    #[test]
    fn test_lease_conflict_classification_by_reevaluation_context() {
        let pool = make_pool_with_evaluator(1000);
        let mut guard = pool.mu.lock();
        let txgroup = vec![make_test_txn(9)];

        for (in_block, tag) in [
            (false, crate::error::PoolErrorTag::Lease),
            (true, crate::error::PoolErrorTag::LeaseEval),
        ] {
            guard.evaluator = Some(Box::new(LeaseConflictEvaluator {
                round: Round(2),
                in_block,
            }));
            let err = pool
                .add_to_pending_block_evaluator_once(&txgroup, &mut guard)
                .expect_err("evaluator always reports a lease conflict");
            assert!(
                matches!(
                    err,
                    PoolError::TxnRejected {
                        class: algo_error::RejectClass::LeaseInLedger { in_block: b },
                        ..
                    } if b == in_block
                ),
                "{err:?}"
            );
            assert_eq!(crate::error::classify_pool_error(&err), tag);
        }
    }

    /// Evaluator that fails every group with the error `make` builds.
    struct ErrEvaluator {
        round: Round,
        make: fn() -> AlgoError,
    }

    impl BlockEvaluator for ErrEvaluator {
        fn round(&self) -> Round {
            self.round
        }
        fn pay_set_size(&self) -> usize {
            0
        }
        fn test_transaction_group(&self, _txgroup: &[SignedTransaction]) -> Result<(), AlgoError> {
            Ok(())
        }
        fn transaction_group(&mut self, _txgroup: &[SignedTransaction]) -> Result<(), AlgoError> {
            Err((self.make)())
        }
        fn generate_block(&mut self, _voting_accounts: &[Address]) -> Result<Block, AlgoError> {
            Ok(Block::default())
        }
        fn reset_txn_bytes(&mut self) -> usize {
            0
        }

        fn restore_txn_bytes(&mut self, _txn_bytes: usize) {}
    }

    /// Evaluator that panics on every group.
    struct PanicEvaluator {
        round: Round,
    }

    impl BlockEvaluator for PanicEvaluator {
        fn round(&self) -> Round {
            self.round
        }
        fn pay_set_size(&self) -> usize {
            0
        }
        fn test_transaction_group(&self, _txgroup: &[SignedTransaction]) -> Result<(), AlgoError> {
            Ok(())
        }
        fn transaction_group(&mut self, _txgroup: &[SignedTransaction]) -> Result<(), AlgoError> {
            panic!("boom")
        }
        fn generate_block(&mut self, _voting_accounts: &[Address]) -> Result<Block, AlgoError> {
            Ok(Block::default())
        }
        fn reset_txn_bytes(&mut self) -> usize {
            0
        }

        fn restore_txn_bytes(&mut self, _txn_bytes: usize) {}
    }

    /// Issue #2624, go v5.1.1 `ErrTxPoolVerifyError`: a group that the caller
    /// verified against the latest block but that does not verify under the
    /// header of the block being assembled is `transaction group does not
    /// verify for round N: <err>` behind the `Remember` frame, tagged `verify`.
    /// A group nobody verified keeps the bare verification error.
    #[test]
    fn a_group_that_does_not_verify_for_the_pending_block_is_gos_verify_error() {
        let pool = make_pool_with_evaluator(1000);
        {
            let mut guard = pool.mu.lock();
            guard.evaluator = Some(Box::new(ErrEvaluator {
                round: Round(2),
                make: || AlgoError::Validation {
                    message: algo_error::BATCH_HAS_FAILED_SIGS.to_string(),
                },
            }));
        }
        let txgroup = vec![make_test_txn(9)];

        let err = pool
            .remember_verified(txgroup.clone())
            .expect_err("does not verify");
        assert_eq!(
            err.to_string(),
            "TransactionPool.Remember: transaction group does not verify for round 2: \
             At least one signature didn't pass verification"
        );
        assert!(err.is_verify_for_pending_block());
        assert_eq!(
            crate::error::classify_pool_error(&err),
            crate::error::PoolErrorTag::Verify
        );

        // not verified by the caller: the bare verification error, as before
        let err = pool.remember(txgroup).expect_err("bad signature");
        assert!(matches!(err, PoolError::SignatureBatchFailed), "{err:?}");
        assert!(!err.is_verify_for_pending_block());

        // a failure that is not a verification verdict is not a verify error
        {
            let mut guard = pool.mu.lock();
            guard.evaluator = Some(Box::new(ErrEvaluator {
                round: Round(2),
                make: || AlgoError::Ledger {
                    message: "something else".to_string(),
                },
            }));
        }
        let err = pool
            .remember_verified(vec![make_test_txn(9)])
            .expect_err("rejected");
        assert!(!err.is_verify_for_pending_block(), "{err:?}");
    }

    /// go v5.1.1: an evaluator panic is recovered into `EvalPanicError` (tag
    /// `panic`) and the evaluator then refuses further work with
    /// `ErrEvaluatorCorruptedState` (tag `panic`) until it is rebuilt.
    #[test]
    fn an_evaluator_panic_is_recovered_and_corrupts_the_evaluator() {
        let pool = make_pool_with_evaluator(1000);
        {
            let mut guard = pool.mu.lock();
            guard.evaluator = Some(Box::new(PanicEvaluator { round: Round(2) }));
        }
        let err = pool.remember(vec![make_test_txn(9)]).expect_err("panic");
        assert_eq!(
            err.to_string(),
            "TransactionPool.Remember: panic while evaluating block for round 2: boom"
        );
        assert_eq!(
            crate::error::classify_pool_error(&err),
            crate::error::PoolErrorTag::Panic
        );
        assert!(!err.is_evaluator_corrupted_state());

        let err = pool.remember(vec![make_test_txn(10)]).expect_err("refused");
        assert_eq!(
            err.to_string(),
            "TransactionPool.Remember: block evaluator state was corrupted by a previously recovered panic"
        );
        assert!(err.is_evaluator_corrupted_state());
        assert_eq!(
            crate::error::classify_pool_error(&err),
            crate::error::PoolErrorTag::Panic
        );
    }

    /// A framed rejection from the evaluator stays a typed `TxnRejected` with
    /// its class and text, and is tagged like its unframed class (issue #2133).
    #[test]
    fn framed_rejections_stay_typed_with_their_class_and_tag() {
        use algo_error::{FramedKind, RejectClass};
        for (class, message, tag) in [
            (
                RejectClass::Framed(FramedKind::MinBalance),
                "transaction X: account A balance 50 below min 100000 (0 assets)",
                crate::error::PoolErrorTag::MinBalance,
            ),
            (
                RejectClass::Framed(FramedKind::Other),
                "transaction X: should have been authorized by A but was actually authorized by B",
                crate::error::PoolErrorTag::EvalGeneric,
            ),
        ] {
            let pool = make_pool_with_evaluator(1000);
            let mut guard = pool.mu.lock();
            let txgroup = vec![make_test_txn(9)];
            guard.evaluator = Some(Box::new(ErrEvaluator {
                round: Round(2),
                make: match class {
                    RejectClass::Framed(FramedKind::MinBalance) => || AlgoError::Rejected {
                        source: None,
                        message: "transaction X: account A balance 50 below min 100000 (0 assets)"
                            .to_string(),
                        class: RejectClass::Framed(FramedKind::MinBalance),
                    },
                    _ => || {
                        AlgoError::Rejected {
                        source: None,
                        message:
                            "transaction X: should have been authorized by A but was actually authorized by B"
                                .to_string(),
                        class: RejectClass::Framed(FramedKind::Other),
                    }
                    },
                },
            }));
            let err = pool
                .add_to_pending_block_evaluator_once(&txgroup, &mut guard)
                .expect_err("rejected");
            match &err {
                PoolError::TxnRejected {
                    class: got,
                    message: got_message,
                    ..
                } => {
                    assert_eq!(*got, class);
                    assert_eq!(got_message, message);
                }
                other => panic!("expected a typed rejection, got {other:?}"),
            }
            assert_eq!(crate::error::classify_pool_error(&err), tag);
        }
    }

    /// Issue #1776: the pool maps the evaluator error TYPE. A typed
    /// `Rejected` stays a `TxnRejected` even when its text contains
    /// "duplicate lease"; an untyped error is never classified by its text:
    /// one that mentions a lease is a plain evaluator error (issue #2127).
    #[test]
    fn rejection_is_mapped_by_type_never_by_text() {
        let pool = make_pool_with_evaluator(1000);
        let mut guard = pool.mu.lock();
        let txgroup = vec![make_test_txn(9)];

        guard.evaluator = Some(Box::new(ErrEvaluator {
            round: Round(2),
            make: || AlgoError::Rejected {
                source: None,
                message: "transaction X: duplicate lease".to_string(),
                class: algo_error::RejectClass::TealReject,
            },
        }));
        let err = pool
            .add_to_pending_block_evaluator_once(&txgroup, &mut guard)
            .expect_err("rejected");
        assert!(
            matches!(
                err,
                PoolError::TxnRejected {
                    class: algo_error::RejectClass::TealReject,
                    ..
                }
            ),
            "{err:?}"
        );
        assert_eq!(
            crate::error::classify_pool_error(&err),
            crate::error::PoolErrorTag::TealReject
        );

        guard.evaluator = Some(Box::new(ErrEvaluator {
            round: Round(2),
            make: || AlgoError::Ledger {
                message: "transaction X: duplicate lease".to_string(),
            },
        }));
        let err = pool
            .add_to_pending_block_evaluator_once(&txgroup, &mut guard)
            .expect_err("rejected");
        assert!(matches!(err, PoolError::Evaluator(_)), "{err:?}");
    }

    /// Issue #1969: a signature that does not verify is go's batch verifier
    /// text, bare -- no `TransactionPool.Remember` / `TransactionPool.ingest`
    /// frames (go checks signatures before the pool sees the group) -- and is
    /// still classified as a generic evaluator rejection.
    #[test]
    fn a_failed_signature_is_gos_bare_batch_error_through_remember_and_test() {
        let pool = make_pool_with_evaluator(1000);
        let txgroup = vec![make_test_txn(9)];
        {
            let mut guard = pool.mu.lock();
            guard.evaluator = Some(Box::new(ErrEvaluator {
                round: Round(2),
                make: || AlgoError::Validation {
                    message: algo_error::BATCH_HAS_FAILED_SIGS.to_string(),
                },
            }));
        }
        let err = pool.remember(txgroup.clone()).expect_err("bad signature");
        assert!(matches!(err, PoolError::SignatureBatchFailed), "{err:?}");
        assert_eq!(
            err.to_string(),
            "At least one signature didn't pass verification"
        );
        assert_eq!(
            crate::error::classify_pool_error(&err),
            crate::error::PoolErrorTag::EvalGeneric
        );
    }

    #[test]
    fn other_validation_errors_keep_their_pool_frames() {
        let pool = make_pool_with_evaluator(1000);
        {
            let mut guard = pool.mu.lock();
            guard.evaluator = Some(Box::new(ErrEvaluator {
                round: Round(2),
                make: || AlgoError::Validation {
                    message: "transaction has too many foreign references".to_string(),
                },
            }));
        }
        let err = pool
            .remember(vec![make_test_txn(9)])
            .expect_err("validation");
        assert_eq!(
            err.to_string(),
            "TransactionPool.Remember: TransactionPool.ingest: validation error: transaction has too many foreign references"
        );
    }

    /// Issue #1974: the pool's own expiry pre-check is go's `TxnDeadError`
    /// (`data/pools/transactionPool.go:596`): `txn dead: round R outside of
    /// F--L` behind only the `Remember` frame, tagged `txn_dead`. Its text is
    /// what `classify_txn_dead` parses, so this pins the two together.
    #[test]
    fn an_expired_transaction_is_gos_txn_dead_error_and_tagged_txn_dead() {
        let pool = make_pool_with_evaluator(1000); // evaluator round 2
        let mut txn = make_test_txn(9);
        txn.txn.first_valid = Round(1);
        txn.txn.last_valid = Round(1); // < effective round 2
        let err = pool.remember(vec![txn]).expect_err("expired");
        assert_eq!(
            err.to_string(),
            "TransactionPool.Remember: txn dead: round 2 outside of 1--1"
        );
        assert_eq!(
            crate::error::classify_pool_error(&err),
            crate::error::PoolErrorTag::TxnDead
        );
    }

    /// An evaluator whose block is "full" (any group reports "no space") until
    /// `reset_txn_bytes` clears its byte count; a group whose note starts with
    /// `0xEE` is then rejected. `bytes` is shared so a test sees the restore.
    struct FullBlockEvaluator {
        bytes: Arc<AtomicU64>,
    }

    impl BlockEvaluator for FullBlockEvaluator {
        fn round(&self) -> Round {
            Round(2)
        }

        fn pay_set_size(&self) -> usize {
            0
        }

        fn test_transaction_group(&self, _txgroup: &[SignedTransaction]) -> Result<(), AlgoError> {
            Ok(())
        }

        fn transaction_group(&mut self, txgroup: &[SignedTransaction]) -> Result<(), AlgoError> {
            if self.bytes.load(Ordering::SeqCst) > 0 {
                return Err(AlgoError::Eval {
                    message: "no space in block".into(),
                });
            }
            if txgroup[0].txn.note.first() == Some(&0xEE) {
                return Err(AlgoError::Eval {
                    message: "rejected by the next block".into(),
                });
            }
            self.bytes.store(10, Ordering::SeqCst);
            Ok(())
        }

        fn generate_block(&mut self, _voting_accounts: &[Address]) -> Result<Block, AlgoError> {
            Ok(Block::default())
        }

        fn reset_txn_bytes(&mut self) -> usize {
            self.bytes.swap(0, Ordering::SeqCst) as usize
        }

        fn restore_txn_bytes(&mut self, txn_bytes: usize) {
            self.bytes.store(txn_bytes as u64, Ordering::SeqCst);
        }
    }

    /// go v5.1.1 `addToPendingBlockEvaluator`: a group that finds the block
    /// full starts another pending block only if it is added there. When the
    /// retry fails, the group is not in the pool, so the whole-block count
    /// goes back down (it would raise the fee threshold for a group that is
    /// never admitted) and the cleared byte count is restored (it would
    /// understate how full the pending blocks are).
    #[test]
    fn failed_retry_after_no_space_undoes_the_new_pending_block() {
        let pool = make_pool_with_evaluator(10);
        let bytes = Arc::new(AtomicU64::new(500));
        let mut inner = pool.mu.lock();
        inner.evaluator = Some(Box::new(FullBlockEvaluator {
            bytes: bytes.clone(),
        }));
        assert_eq!(inner.num_pending_whole_blocks, 0);

        // The retry is rejected: nothing changed.
        let err = pool
            .add_to_pending_block_evaluator(&[make_test_txn(0xEE)], &mut inner)
            .expect_err("the retry fails");
        assert!(
            err.to_string().contains("rejected by the next block"),
            "{err}"
        );
        assert_eq!(inner.num_pending_whole_blocks, 0);
        assert_eq!(bytes.load(Ordering::SeqCst), 500, "byte count restored");

        // Control: a retry that succeeds keeps the new pending block.
        pool.add_to_pending_block_evaluator(&[make_test_txn(1)], &mut inner)
            .expect("the retry succeeds");
        assert_eq!(inner.num_pending_whole_blocks, 1);
        assert_eq!(bytes.load(Ordering::SeqCst), 10, "the new block's bytes");
    }

    // ---- go v5.1.1 block generation without proposers (#2551) ------------

    /// Records every `generate_block` call (the addresses it got).
    #[derive(Default)]
    struct GenLog {
        calls: std::sync::Mutex<Vec<Vec<Address>>>,
    }

    struct GenEvaluator {
        round: Round,
        log: Arc<GenLog>,
        count: usize,
    }

    impl BlockEvaluator for GenEvaluator {
        fn round(&self) -> Round {
            self.round
        }
        fn pay_set_size(&self) -> usize {
            self.count
        }
        fn test_transaction_group(&self, _g: &[SignedTransaction]) -> Result<(), AlgoError> {
            Ok(())
        }
        fn transaction_group(&mut self, g: &[SignedTransaction]) -> Result<(), AlgoError> {
            self.count += g.len();
            Ok(())
        }
        fn generate_block(&mut self, voting_accounts: &[Address]) -> Result<Block, AlgoError> {
            self.log
                .calls
                .lock()
                .unwrap()
                .push(voting_accounts.to_vec());
            Ok(Block {
                round: self.round,
                ..Block::default()
            })
        }
        fn reset_txn_bytes(&mut self) -> usize {
            0
        }
        fn restore_txn_bytes(&mut self, _n: usize) {}
    }

    struct GenLedger {
        round: std::sync::atomic::AtomicU64,
        log: Arc<GenLog>,
    }

    impl PoolLedger for GenLedger {
        fn latest(&self) -> Round {
            Round(self.round.load(Ordering::SeqCst))
        }
        fn block_hdr(&self, _round: Round) -> Result<BlockHeader, AlgoError> {
            Ok(BlockHeader::default())
        }
        fn consensus_params(&self, _round: Round) -> Result<ConsensusParams, AlgoError> {
            Ok(ConsensusParams::default())
        }
        fn start_evaluator(
            &self,
            _hdr: BlockHeader,
            _hint: usize,
            _max: usize,
        ) -> Result<Box<dyn BlockEvaluator>, AlgoError> {
            Ok(Box::new(GenEvaluator {
                round: self.latest().next(),
                log: self.log.clone(),
                count: 0,
            }))
        }
    }

    /// Supplier that counts its calls and answers from a closure.
    struct CountingSupplier {
        queries: AtomicU64,
        accounts: Vec<Address>,
    }

    impl crate::traits::VotingAccountSupplier for CountingSupplier {
        fn voting_accounts_for_round(&self, _round: Round) -> Result<Vec<Address>, String> {
            self.queries.fetch_add(1, Ordering::SeqCst);
            Ok(self.accounts.clone())
        }
    }

    fn gen_pool(
        accounts: Option<Vec<Address>>,
    ) -> (
        TransactionPool,
        Arc<GenLog>,
        Option<Arc<CountingSupplier>>,
        Arc<GenLedger>,
    ) {
        let log = Arc::new(GenLog::default());
        let ledger = Arc::new(GenLedger {
            round: std::sync::atomic::AtomicU64::new(1),
            log: log.clone(),
        });
        let mut pool = TransactionPool::new(PoolConfig::default(), ledger.clone());
        let supplier = accounts.map(|accounts| {
            Arc::new(CountingSupplier {
                queries: AtomicU64::new(0),
                accounts,
            })
        });
        if let Some(s) = &supplier {
            pool = pool.with_voting_accounts(s.clone());
        }
        (pool, log, supplier, ledger)
    }

    fn recompute(pool: &TransactionPool, force: bool) {
        let mut inner = pool.mu.lock();
        pool.recompute_block_evaluator(&mut inner, &HashSet::new(), force);
    }

    /// go `TestPoolBlockGeneration` (the supplier variants): without a
    /// possible proposer the transactions are still evaluated but no block is
    /// generated; with one, the block is generated for that proposer; without
    /// a supplier a block is generated every round.
    #[test]
    fn recompute_skips_generation_without_proposers() {
        let proposer = Address([5; 32]);
        for (name, accounts) in [
            ("noKeys", Some(vec![])),
            ("voting", Some(vec![proposer])),
            ("unspecified", None),
        ] {
            let (pool, log, supplier, _l) = gen_pool(accounts);
            recompute(&pool, false);
            let skipped = pool.assembly_mu.lock().results.skipped;
            assert_eq!(skipped, name == "noKeys", "{name}");
            assert!(pool.has_evaluator(), "{name}: transactions are evaluated");

            // an AssembleBlock request is what triggers generation here
            let r = pool.assemble_block(Round(2), Instant::now() + Duration::from_secs(1));
            let blk = r.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(blk.round, Round(2));
            let calls = log.calls.lock().unwrap().clone();
            match name {
                // skipped: the empty block is built for whoever holds keys now
                "noKeys" => assert_eq!(calls.len(), 1, "{name}: only the empty block"),
                "voting" => {
                    assert_eq!(calls, vec![vec![proposer]], "{name}");
                    assert_eq!(supplier.unwrap().queries.load(Ordering::SeqCst), 2);
                }
                _ => assert_eq!(calls, vec![Vec::<Address>::new()], "{name}"),
            }
        }
    }

    // ---- go v5.1.1 stop reasons and small-block overflow (#2626) ----------

    /// Every `generate_block` call: the addresses it got and how many
    /// transactions the evaluator held then.
    #[derive(Default)]
    struct SizedLog {
        gens: std::sync::Mutex<Vec<(Vec<Address>, usize)>>,
    }

    /// An evaluator whose block holds `max_bytes` of encoded transactions: a
    /// group that does not fit gets go's `ErrNoSpace` and nothing is added, and
    /// `reset_txn_bytes` clears the count as go's `ResetTxnBytes` does, so the
    /// pool can keep feeding groups into the following pending blocks.
    struct SizedEvaluator {
        round: Round,
        log: Arc<SizedLog>,
        max_bytes: usize,
        bytes: usize,
        payset: usize,
        reset_payset: usize,
        total: usize,
    }

    impl BlockEvaluator for SizedEvaluator {
        fn round(&self) -> Round {
            self.round
        }
        fn pay_set_size(&self) -> usize {
            self.total
        }
        fn test_transaction_group(&self, _g: &[SignedTransaction]) -> Result<(), AlgoError> {
            Ok(())
        }
        fn transaction_group(&mut self, g: &[SignedTransaction]) -> Result<(), AlgoError> {
            let size: usize = g
                .iter()
                .map(|t| algo_codec::canonical_encode_signed_transaction(t).len())
                .sum();
            if self.bytes + size > self.max_bytes {
                return Err(AlgoError::Ledger {
                    message: "block does not have space for transaction".to_string(),
                });
            }
            self.bytes += size;
            self.payset += g.len();
            self.total += g.len();
            Ok(())
        }
        fn generate_block(&mut self, voting_accounts: &[Address]) -> Result<Block, AlgoError> {
            self.log
                .gens
                .lock()
                .unwrap()
                .push((voting_accounts.to_vec(), self.payset));
            Ok(Block {
                round: self.round,
                ..Block::default()
            })
        }
        fn reset_txn_bytes(&mut self) -> usize {
            // the groups that follow still count, but not in this block
            self.reset_payset = std::mem::take(&mut self.payset);
            std::mem::take(&mut self.bytes)
        }
        fn restore_txn_bytes(&mut self, n: usize) {
            self.bytes = n;
            self.payset = self.reset_payset;
        }
    }

    struct SizedLedger {
        log: Arc<SizedLog>,
        max_bytes: usize,
    }

    impl PoolLedger for SizedLedger {
        fn latest(&self) -> Round {
            Round(1)
        }
        fn block_hdr(&self, _round: Round) -> Result<BlockHeader, AlgoError> {
            Ok(BlockHeader::default())
        }
        fn consensus_params(&self, _round: Round) -> Result<ConsensusParams, AlgoError> {
            Ok(ConsensusParams::default())
        }
        fn start_evaluator(
            &self,
            _hdr: BlockHeader,
            _hint: usize,
            _max: usize,
        ) -> Result<Box<dyn BlockEvaluator>, AlgoError> {
            Ok(Box::new(SizedEvaluator {
                round: Round(2),
                log: self.log.clone(),
                max_bytes: self.max_bytes,
                bytes: 0,
                payset: 0,
                reset_payset: 0,
                total: 0,
            }))
        }
    }

    /// Issue #2698 (live, go v5.1.1 mixed cluster): a group larger than the
    /// block is refused with go's unwrapped `ErrNoSpace` text, after the
    /// pool's retry, and the refused retries leave the fee threshold alone.
    #[test]
    fn an_oversized_group_is_refused_with_go_no_space_text() {
        let unit = algo_codec::canonical_encode_signed_transaction(&make_test_txn(0)).len();
        let ledger = Arc::new(SizedLedger {
            log: Arc::new(SizedLog::default()),
            max_bytes: unit - 1,
        });
        let pool = TransactionPool::new(PoolConfig::default(), ledger);
        recompute(&pool, false);
        for i in 0..3u8 {
            let err = pool
                .remember(vec![make_test_txn(i)])
                .expect_err("larger than the block");
            assert_eq!(
                err.to_string(),
                "TransactionPool.Remember: block does not have space for transaction"
            );
            assert_eq!(
                crate::error::classify_pool_error(&err),
                crate::error::PoolErrorTag::NoSpace
            );
        }
        assert_eq!(pool.mu.lock().num_pending_whole_blocks, 0);
        assert_eq!(pool.fee_per_byte(), 0);
    }

    /// go `TestPoolBlockGeneration` (v5.1.1): over a block that holds ten of
    /// the pool's transactions, the scenarios `empty` (nothing pending),
    /// `partial` (two), `full` (thirty) and `timeout` (the deadline passed) with
    /// the three suppliers; every scenario's `AssembleBlockStats.StopReason`, the
    /// number of key lookups, the evaluator keeping every group and the pool's
    /// pending state unchanged are checked as in go.
    #[test]
    fn pool_block_generation_stop_reasons_over_a_small_block() {
        let proposer = Address([5; 32]);
        let unit = algo_codec::canonical_encode_signed_transaction(&make_test_txn(0)).len();
        for (name, count, timeout, reason) in [
            ("empty", 0usize, false, AssembleStopReason::Empty),
            ("partial", 2, false, AssembleStopReason::Empty),
            ("full", 30, false, AssembleStopReason::Full),
            ("timeout", 2, true, AssembleStopReason::Timeout),
        ] {
            for supplier in ["noKeys", "voting", "unspecified"] {
                let case = format!("{name}/{supplier}");
                let log = Arc::new(SizedLog::default());
                let ledger = Arc::new(SizedLedger {
                    log: log.clone(),
                    max_bytes: unit * 10 + 5,
                });
                let mut pool = TransactionPool::new(PoolConfig::default(), ledger);
                // the constructor does not generate a block without keys
                let none = Arc::new(CountingSupplier {
                    queries: AtomicU64::new(0),
                    accounts: vec![],
                });
                pool = pool.with_voting_accounts(none);
                recompute(&pool, false);
                assert!(pool.assembly_mu.lock().results.skipped, "{case}");
                for i in 0..count {
                    pool.remember(vec![make_test_txn(i as u8)])
                        .unwrap_or_else(|e| panic!("{case}: remember {i}: {e}"));
                }
                assert!(log.gens.lock().unwrap().is_empty(), "{case}");

                let counting = Arc::new(CountingSupplier {
                    queries: AtomicU64::new(0),
                    accounts: if supplier == "voting" {
                        vec![proposer]
                    } else {
                        vec![]
                    },
                });
                pool.voting_accounts = match supplier {
                    "unspecified" => None,
                    _ => Some(counting.clone()),
                };
                if timeout {
                    pool.assembly_mu.lock().deadline =
                        Some(Instant::now().checked_sub(Duration::from_secs(1)).unwrap());
                }
                let before = pool.pending_tx_ids();
                let fee = pool.fee_per_byte();
                recompute(&pool, false);
                let after = pool.pending_tx_ids();
                assert_eq!(
                    before.iter().collect::<HashSet<_>>(),
                    after.iter().collect::<HashSet<_>>(),
                    "{case}"
                );
                assert_eq!(fee, pool.fee_per_byte(), "{case}");
                {
                    let inner = pool.mu.lock();
                    assert_eq!(
                        inner.evaluator.as_ref().unwrap().pay_set_size(),
                        count,
                        "{case}: the evaluator keeps every group"
                    );
                    if name == "full" {
                        assert!(inner.num_pending_whole_blocks > 0, "{case}");
                    }
                }
                if supplier != "unspecified" {
                    // The prologue looks up keys to decide whether to skip.
                    // Generation looks them up again.
                    let expected = if supplier == "voting" { 2 } else { 1 };
                    assert_eq!(
                        counting.queries.load(Ordering::SeqCst),
                        expected,
                        "{case}: key lookups"
                    );
                }
                let gens = log.gens.lock().unwrap().clone();
                let asm = pool.assembly_mu.lock();
                if supplier == "noKeys" {
                    assert!(gens.is_empty(), "{case}: no block without keys");
                    assert!(asm.results.block.is_none(), "{case}");
                    continue;
                }
                assert_eq!(gens.len(), 1, "{case}: generated once");
                assert!(asm.results.err.is_none(), "{case}");
                assert!(asm.results.block.is_some(), "{case}");
                assert_eq!(asm.results.stats.stop_reason, Some(reason), "{case}");
                let in_block = gens[0].1;
                match name {
                    "full" => assert_eq!(in_block, 10, "{case}: a block's worth"),
                    "timeout" => assert_eq!(in_block, 1, "{case}: cut after the first group"),
                    _ => assert_eq!(in_block, count, "{case}"),
                }
                if supplier == "voting" {
                    assert_eq!(gens[0].0, vec![proposer], "{case}");
                }
            }
        }
    }

    /// go v5.1.1 `AssembleBlock` stop reasons (`stats.StopReason`): an
    /// assembly request more than two rounds ahead is `pool-behind`, one for a
    /// round whose block the pool evaluated one round late is `eval-old`, a
    /// skipped generation answered with an empty block is `no-proposers`, a
    /// block the evaluator could not generate is `generation-error` (an empty
    /// block is returned, not an error), and a request that outlives its
    /// deadline is `timeout-empty`.
    #[test]
    fn assemble_block_reports_go_stop_reasons() {
        fn reason(
            pool: &TransactionPool,
            round: u64,
            wait: Duration,
        ) -> (Result<Block, PoolError>, Option<AssembleStopReason>) {
            let mut stop = None;
            let r = pool.assemble_block_inner(Round(round), Instant::now() + wait, &mut stop);
            (r, stop)
        }
        let second = Duration::from_secs(1);

        // pool-behind
        let (pool, _log, _s, _l) = gen_pool(None);
        recompute(&pool, false); // evaluating round 2
        let (r, stop) = reason(&pool, 4, second);
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(stop, Some(AssembleStopReason::PoolBehind));

        // eval-old: the pool evaluated round 2, round 3 is requested
        let (pool, _log, _s, _l) = gen_pool(None);
        recompute(&pool, false);
        let (r, stop) = reason(&pool, 3, second);
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(stop, Some(AssembleStopReason::EvalOld));

        // no-proposers: skipped generation, answered with an empty block
        let (pool, _log, _s, _l) = gen_pool(Some(vec![]));
        recompute(&pool, false);
        let (r, stop) = reason(&pool, 2, second);
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(stop, Some(AssembleStopReason::NoProposers));

        // the assembled block's own reason
        let (pool, _log, _s, _l) = gen_pool(None);
        recompute(&pool, false);
        let (r, stop) = reason(&pool, 2, second);
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(stop, Some(AssembleStopReason::Empty));

        // generation-error: an empty block instead of an error
        let (pool, _log, _s, _l) = gen_pool(None);
        recompute(&pool, false);
        pool.assembly_mu.lock().results.err = Some(AlgoError::Ledger {
            message: "cannot generate".to_string(),
        });
        let (r, stop) = reason(&pool, 2, second);
        assert!(r.is_ok(), "an empty block, not an error: {r:?}");
        assert_eq!(stop, Some(AssembleStopReason::GenerationError));

        // timeout-empty: nothing finished the assembly before the deadline
        let (pool, _log, _s, _l) = gen_pool(None);
        recompute(&pool, false);
        {
            let mut asm = pool.assembly_mu.lock();
            asm.results.ok = false;
            asm.results.assembly_completed_or_abandoned = false;
            asm.results.block = None;
        }
        let (r, stop) = reason(&pool, 2, Duration::ZERO);
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(stop, Some(AssembleStopReason::TimeoutEmpty));
    }

    /// A panic of the evaluator while the pool re-evaluates leaves it corrupted:
    /// go's `GenerateBlock` then refuses it, so the assembly ends in an error
    /// (which `AssembleBlock` answers with an empty block) instead of a block
    /// built from half-applied state.
    #[test]
    fn a_panic_during_recompute_does_not_generate_from_the_evaluator() {
        struct FlagLedger {
            panic_now: Arc<AtomicBool>,
        }
        struct FlagEvaluator {
            panic_now: Arc<AtomicBool>,
        }
        impl BlockEvaluator for FlagEvaluator {
            fn round(&self) -> Round {
                Round(2)
            }
            fn pay_set_size(&self) -> usize {
                0
            }
            fn test_transaction_group(&self, _g: &[SignedTransaction]) -> Result<(), AlgoError> {
                Ok(())
            }
            fn transaction_group(&mut self, _g: &[SignedTransaction]) -> Result<(), AlgoError> {
                if self.panic_now.load(Ordering::SeqCst) {
                    panic!("half applied");
                }
                Ok(())
            }
            fn generate_block(&mut self, _v: &[Address]) -> Result<Block, AlgoError> {
                Ok(Block::default())
            }
            fn reset_txn_bytes(&mut self) -> usize {
                0
            }
            fn restore_txn_bytes(&mut self, _n: usize) {}
        }
        impl PoolLedger for FlagLedger {
            fn latest(&self) -> Round {
                Round(1)
            }
            fn block_hdr(&self, _round: Round) -> Result<BlockHeader, AlgoError> {
                Ok(BlockHeader::default())
            }
            fn consensus_params(&self, _round: Round) -> Result<ConsensusParams, AlgoError> {
                Ok(ConsensusParams::default())
            }
            fn start_evaluator(
                &self,
                _hdr: BlockHeader,
                _hint: usize,
                _max: usize,
            ) -> Result<Box<dyn BlockEvaluator>, AlgoError> {
                Ok(Box::new(FlagEvaluator {
                    panic_now: self.panic_now.clone(),
                }))
            }
        }
        let panic_now = Arc::new(AtomicBool::new(false));
        let pool = TransactionPool::new(
            PoolConfig::default(),
            Arc::new(FlagLedger {
                panic_now: panic_now.clone(),
            }),
        );
        recompute(&pool, false);
        pool.remember(vec![make_test_txn(1)]).expect("remembered");

        panic_now.store(true, Ordering::SeqCst);
        recompute(&pool, false);
        let asm = pool.assembly_mu.lock();
        assert!(asm.results.ok);
        assert!(
            asm.results.block.is_none(),
            "no block from a corrupted evaluator"
        );
        let err = asm.results.err.as_ref().expect("the assembly failed");
        assert!(err.to_string().contains("corrupted"), "{err}");
    }

    /// go `TestPoolDevModeForcesGeneration`: dev mode generates although
    /// nobody could propose, and the forcing does not persist.
    #[test]
    fn dev_mode_forces_generation_and_does_not_persist() {
        let (pool, log, _s, _l) = gen_pool(Some(vec![]));
        recompute(&pool, false);
        assert!(pool.assembly_mu.lock().results.skipped);
        let blk = pool.assemble_dev_mode_block().expect("dev block");
        assert_eq!(blk.round, Round(2));
        assert_eq!(log.calls.lock().unwrap().len(), 1);
        assert!(!pool.assembly_mu.lock().results.skipped);
        recompute(&pool, false);
        assert!(
            pool.assembly_mu.lock().results.skipped,
            "forcing dev-mode assembly must not persist"
        );
        assert_eq!(log.calls.lock().unwrap().len(), 1);
    }

    /// go `TestPoolSkippedAssemblyWakesWaiter`: an AssembleBlock already
    /// waiting for a round is woken when that round's recompute skips
    /// generation, and gets an empty block for the round.
    #[test]
    fn skipped_assembly_wakes_a_waiting_assemble_block() {
        let (pool, _log, _s, ledger) = gen_pool(Some(vec![]));
        let pool = Arc::new(pool);
        recompute(&pool, false); // evaluating round 2
        ledger.round.store(2, Ordering::SeqCst); // round 2 committed elsewhere
        let waiter = {
            let pool = pool.clone();
            std::thread::spawn(move || {
                pool.assemble_block(Round(3), Instant::now() + Duration::from_secs(10))
            })
        };
        // wait until the request is registered
        let start = Instant::now();
        while pool.assembly_mu.lock().round != Round(3) {
            assert!(start.elapsed() < Duration::from_secs(5), "request not seen");
            std::thread::sleep(Duration::from_millis(1));
        }
        pool.on_new_block(&block_at(2), &HashSet::new());
        let blk = waiter
            .join()
            .expect("no panic")
            .expect("skipping generation wakes the assembly request");
        assert_eq!(blk.round, Round(3));
        assert!(blk.payset.is_empty());
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    /// go `TestPoolAssemblyTimeoutClearsDeadline`: an AssembleBlock that
    /// times out leaves no deadline behind for a later round's recompute.
    #[test]
    fn assemble_block_clears_its_deadline_on_every_return() {
        let (pool, _log, _s, _l) = gen_pool(None);
        recompute(&pool, false);
        let r = pool.assemble_block(Round(2), Instant::now());
        assert!(r.is_ok(), "{r:?}");
        assert!(pool.assembly_mu.lock().deadline.is_none());
        // a stale request returns an error and also leaves no deadline
        let r = pool.assemble_block(Round(1), Instant::now() + Duration::from_secs(1));
        assert!(matches!(r, Err(PoolError::StaleBlockAssemblyRequest)));
        assert!(pool.assembly_mu.lock().deadline.is_none());
    }

    /// Supplier whose answer depends on the round (keys expire before round 3).
    struct ExpiringSupplier {
        proposer: Address,
    }

    impl crate::traits::VotingAccountSupplier for ExpiringSupplier {
        fn voting_accounts_for_round(&self, round: Round) -> Result<Vec<Address>, String> {
            Ok(if round.0 <= 2 {
                vec![self.proposer]
            } else {
                Vec::new()
            })
        }
    }

    /// go `TestPoolParticipationChanges` (the supplier-driven half): a round
    /// skipped for lack of keys still yields a usable block for the proposer
    /// whose key was installed meanwhile, and a round after the keys expire
    /// is skipped again.
    #[test]
    fn participation_changes_between_rounds() {
        let proposer = Address([6; 32]);
        let log = Arc::new(GenLog::default());
        let ledger = Arc::new(GenLedger {
            round: std::sync::atomic::AtomicU64::new(1),
            log: log.clone(),
        });
        let pool = TransactionPool::new(PoolConfig::default(), ledger.clone())
            .with_voting_accounts(Arc::new(CountingSupplier {
                queries: AtomicU64::new(0),
                accounts: Vec::new(),
            }));
        recompute(&pool, false);
        assert!(pool.assembly_mu.lock().results.skipped);

        // keys are installed after the round was skipped
        let pool = TransactionPool {
            voting_accounts: Some(Arc::new(ExpiringSupplier { proposer })),
            ..pool
        };
        let blk = pool
            .assemble_block(Round(2), Instant::now() + Duration::from_secs(1))
            .expect("an explicit request returns a usable block");
        assert_eq!(blk.round, Round(2));
        assert!(pool.assembly_mu.lock().deadline.is_none());
        assert_eq!(log.calls.lock().unwrap().clone(), vec![vec![proposer]]);

        // round 2 commits; the keys are gone for round 3, so the pool skips
        // it (but still evaluates)
        ledger.round.store(2, Ordering::SeqCst);
        pool.on_new_block(&block_at(2), &HashSet::new());
        assert!(pool.has_evaluator());
        assert!(pool.assembly_mu.lock().results.skipped);
        assert_eq!(log.calls.lock().unwrap().len(), 1, "nothing generated");
    }

    struct FailingSupplier;

    impl crate::traits::VotingAccountSupplier for FailingSupplier {
        fn voting_accounts_for_round(&self, _round: Round) -> Result<Vec<Address>, String> {
            Err("registry locked".into())
        }
    }

    /// A registry that cannot be read is not "no keys": the round is not
    /// skipped.
    #[test]
    fn an_unreadable_registry_does_not_skip_generation() {
        let log = Arc::new(GenLog::default());
        let ledger = Arc::new(GenLedger {
            round: std::sync::atomic::AtomicU64::new(1),
            log,
        });
        let pool = TransactionPool::new(PoolConfig::default(), ledger)
            .with_voting_accounts(Arc::new(FailingSupplier));
        recompute(&pool, false);
        assert!(!pool.assembly_mu.lock().results.skipped);
    }
}
