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

//! go-algorand's `checkDup`: the duplicate-transaction and lease checks
//! `BlockEvaluator.transaction` runs under `Validate: true`
//! (`ledger/eval/eval.go`), between `BlockHeader.Alive` and the authorizer
//! check.
//!
//! go asks the block being evaluated first (`roundCowState.checkDup`,
//! `ledger/eval/cow.go`: the txid, then the lease), then the ledger's txtail
//! (`txTail.checkDup`, `ledger/txtail.go`: the lease, then the txid).
//! [`check_dup`] keeps that order. It takes the block's own state as a
//! [`BlockDups`] and the ledger's as a [`LedgerDups`]: simulate uses it per
//! group (issue #2125), and validate-mode block evaluation per block through
//! [`BlockCheckDup`] (issue #2127).

use std::collections::{HashMap, HashSet};

use algo_error::{AlgoError, RejectClass};
use algo_types::consensus::ConsensusParams;
use algo_types::genesis_restore::GenesisRestoreRule;
use algo_types::{Address, Digest, Transaction};

use crate::store_trait::LedgerStore;

/// go `ledgercore.TransactionInLedgerError`, whose text go's simulate and
/// evaluator report bare. `in_block`: go `InBlockEvaluator`, the txid was
/// found among the block's own transactions; it only changes the pool tag.
pub fn transaction_in_ledger_error(txid: Digest, in_block: bool) -> AlgoError {
    typed(
        format!("transaction already in ledger: {txid}"),
        RejectClass::TxidInLedger { in_block },
    )
}

/// go `ledgercore.LeaseInLedgerError`, which prints the lease as an address
/// (`in_block` as in [`transaction_in_ledger_error`]).
pub fn lease_in_ledger_error(
    txid: Digest,
    sender: &Address,
    lease: &[u8; 32],
    in_block: bool,
) -> AlgoError {
    typed(
        format!(
            "transaction {txid} using an overlapping lease (sender, lease):({sender}, {})",
            Address(*lease)
        ),
        RejectClass::LeaseInLedger { in_block },
    )
}

fn rejected(message: String) -> AlgoError {
    typed(message, RejectClass::Other)
}

fn typed(message: String, class: RejectClass) -> AlgoError {
    AlgoError::Rejected {
        source: None,
        message,
        class,
    }
}

/// A [`BlockDups`] shared between the evaluations of one pending block.
///
/// Single-owner invariant: at any time ONE evaluation extends it, namely the
/// one holding `&mut PendingOverlay` (`evaluate_group_impl`). The shared
/// `checkDup` takes the mutex separately for the block-half check and for the
/// record (so it is never held across a ledger read), so the pair is not
/// atomic; it is correct only because nothing else records in between. A
/// debug build asserts it ([`BlockCheckDup::check`]).
pub type SharedBlockDups = std::sync::Arc<std::sync::Mutex<BlockDups>>;

/// Lock `dups`. The guard is only ever held for one short, store-free
/// operation (a block-half check, a [`BlockDups::record`], a mark or a
/// rollback), never across a ledger read or a callback, so a poisoned lock
/// means some thread panicked inside one of those few map operations (in
/// practice an allocation failure, which aborts instead). The set is then
/// still usable for `checkDup` (at worst it holds one record too few or too
/// many for a block that is being abandoned), so the poison is ignored
/// rather than turning every later admission into a panic.
pub fn lock_dups(dups: &SharedBlockDups) -> std::sync::MutexGuard<'_, BlockDups> {
    dups.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A point [`BlockDups::rollback_to`] can return to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DupMark {
    len: usize,
    /// [`BlockDups::commit`] count when the mark was taken: a mark from
    /// before a commit no longer names an undo-log position.
    generation: u64,
}

/// A lease's key: (sender, lease).
type LeaseKey = (Address, [u8; 32]);

/// The transactions already evaluated in the block (go `roundCowState`'s
/// `mods.Txids` / `mods.Txleases`).
#[derive(Debug, Default)]
pub struct BlockDups {
    txids: HashSet<Digest>,
    leases: HashMap<LeaseKey, u64>,
    /// Undo log of [`Self::record`], for [`Self::rollback_to`].
    journal: Vec<DupUndo>,
    /// How many times [`Self::commit`] dropped the undo log.
    generation: u64,
}

/// What one [`BlockDups::record`] changed.
#[derive(Debug)]
struct DupUndo {
    /// The txid, when it was not in the set before.
    txid: Option<Digest>,
    /// The lease key and its previous expiry, when a lease was recorded.
    lease: Option<(LeaseKey, Option<u64>)>,
}

impl BlockDups {
    /// An empty block.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a transaction that was evaluated successfully (go `addTx`).
    pub fn record(&mut self, txn: &Transaction, txid: Digest) {
        let undo = self.insert(txn, txid);
        self.journal.push(undo);
    }

    /// [`Self::record`] without the undo log, for a caller that never rolls
    /// back (the execution-free pre-pass, [`block_dups_prepass`]).
    fn insert(&mut self, txn: &Transaction, txid: Digest) -> DupUndo {
        let txid = self.txids.insert(txid).then_some(txid);
        let lease = (txn.lease != [0u8; 32]).then(|| {
            let key = (txn.sender, txn.lease);
            (key, self.leases.insert(key, txn.last_valid.0))
        });
        DupUndo { txid, lease }
    }

    /// The block half of go `roundCowState.checkDup` for `txn` evaluated in
    /// `round`: a txid, then a lease, an earlier transaction of this block
    /// already holds. Returns whether `txn` is subject to the lease checks
    /// (the protocol supports leases and the lease is set), so the ledger half
    /// gates on the same flag.
    fn check(
        &self,
        consensus: &ConsensusParams,
        txn: &Transaction,
        txid: Digest,
        round: u64,
    ) -> Result<bool, AlgoError> {
        if self.txids.contains(&txid) {
            return Err(transaction_in_ledger_error(txid, true));
        }
        let leased = consensus.support_transaction_leases && txn.lease != [0u8; 32];
        if leased
            && self
                .leases
                .get(&(txn.sender, txn.lease))
                .is_some_and(|&expires| round <= expires)
        {
            return Err(lease_in_ledger_error(txid, &txn.sender, &txn.lease, true));
        }
        Ok(leased)
    }

    /// A point [`Self::rollback_to`] can return to.
    #[must_use]
    pub fn mark(&self) -> DupMark {
        DupMark {
            len: self.journal.len(),
            generation: self.generation,
        }
    }

    /// Keep everything recorded so far for good: the undo log is dropped, so
    /// a long-lived pending block's does not grow with every admitted group.
    ///
    /// Contract: no [`DupMark`] taken before this call may be used again; a
    /// stale mark panics in debug builds in [`Self::rollback_to`] (in release
    /// builds the rollback is a no-op, never an undo of the wrong records).
    pub fn commit(&mut self) {
        self.journal.clear();
        self.generation += 1;
    }

    /// The number of distinct txids recorded (diagnostics and tests).
    #[must_use]
    pub fn txid_count(&self) -> usize {
        self.txids.len()
    }

    /// Undo every [`Self::record`] since `mark`: go applies a group to a
    /// child cow and drops it when a member fails, so a failed group's
    /// txids and leases never reach the block (go `addTx` runs only for an
    /// applied group). No caller continues an evaluation after a failed
    /// group today (each fails the whole block); this guards future ones.
    pub fn rollback_to(&mut self, mark: DupMark) {
        debug_assert_eq!(
            mark.generation, self.generation,
            "BlockDups mark used after a commit"
        );
        if mark.generation != self.generation {
            return;
        }
        while self.journal.len() > mark.len {
            let Some(undo) = self.journal.pop() else {
                break;
            };
            if let Some(txid) = undo.txid {
                self.txids.remove(&txid);
            }
            if let Some((key, previous)) = undo.lease {
                match previous {
                    Some(expiry) => self.leases.insert(key, expiry),
                    None => self.leases.remove(&key),
                };
            }
        }
    }
}

/// The ledger half of go `checkDup` for one group or block evaluated in
/// `round`, loaded lazily and at most once (issue #2125): which of its
/// `txids` the txtail already holds, and, for a past `round`, the leases in
/// force in go's window.
#[derive(Debug)]
pub struct LedgerDups {
    round: u64,
    txids: Vec<Digest>,
    confirmed: Option<HashSet<Digest>>,
    past_leases: Option<crate::lease::LeaseTable>,
}

impl LedgerDups {
    /// The ledger state for evaluating the transactions `txids` in `round`.
    #[must_use]
    pub fn new(round: u64, txids: Vec<Digest>) -> Self {
        Self {
            round,
            txids,
            confirmed: None,
            past_leases: None,
        }
    }

    /// The txids this was built for.
    #[must_use]
    pub fn txids(&self) -> &[Digest] {
        &self.txids
    }

    /// The round it was built for.
    #[must_use]
    pub fn round(&self) -> u64 {
        self.round
    }

    fn txid_in_ledger<L: LedgerStore + ?Sized>(
        &mut self,
        store: &L,
        consensus: &ConsensusParams,
        txid: &Digest,
    ) -> bool {
        self.confirmed
            .get_or_insert_with(|| {
                store.txtail_confirmed_txids(&self.txids, consensus.max_txn_life)
            })
            .contains(txid)
    }

    /// go `txTail.checkDup`'s lease half: a committed transaction with this
    /// (sender, lease) is still in force at `round`.
    ///
    /// go scans `recent[r]` for a lease that expires at or after `round`,
    /// over `[round - MaxTxnLife, round]` with `FixTransactionLeases` (v23
    /// on) and over the transaction's own `[FirstValid, LastValid]` before
    /// it; `recent` itself only keeps the rounds `[latest - MaxTxnLife,
    /// latest]` (`txTail.committedUpTo`).
    ///
    /// With the fix, at the next block that window is every committed
    /// round, so the store's lease table (the latest expiry per pair)
    /// answers it. For a past round (simulate's `round` parameter) the
    /// table also holds leases committed after `round`, so the window's
    /// txtail rows are read once per group into a table of their own.
    /// Without the fix the window depends on the transaction, so its rows
    /// are read for each leased transaction (protocols before v23 only).
    fn lease_in_ledger<L: LedgerStore + ?Sized>(
        &mut self,
        store: &L,
        consensus: &ConsensusParams,
        txn: &Transaction,
    ) -> bool {
        let round = self.round;
        let latest = store.current_round().0;
        let recent_lo = latest.saturating_sub(consensus.max_txn_life);
        if !consensus.fix_transaction_leases {
            let first = txn.first_valid.0.max(recent_lo);
            let last = txn.last_valid.0.min(latest);
            return window_leases(store, first, last, round)
                .check(&txn.sender, &txn.lease, round)
                .is_err();
        }
        if round > latest {
            return store.check_lease(&txn.sender, &txn.lease, round).is_err();
        }
        let first = round.saturating_sub(consensus.max_txn_life).max(recent_lo);
        self.past_leases
            .get_or_insert_with(|| window_leases(store, first, round, round))
            .check(&txn.sender, &txn.lease, round)
            .is_err()
    }
}

/// The leases in force at `active_at` that the txtail rows `[first, last]`
/// record, with `first` floored at round one
/// ([`crate::lease::LeaseTable::record_txtail_round`]). A missing,
/// unreadable or undecodable row adds no leases.
fn window_leases<L: LedgerStore + ?Sized>(
    store: &L,
    first: u64,
    last: u64,
    active_at: u64,
) -> crate::lease::LeaseTable {
    let mut table = crate::lease::LeaseTable::new();
    for r in first.max(1)..=last {
        let Some(bytes) = store.get_txtail(r).ok().flatten() else {
            continue;
        };
        if let Ok(tail) = rmp_serde::from_slice::<algo_types::TxTailRound>(&bytes) {
            table.record_txtail_round(&tail, active_at);
        }
    }
    table
}

/// go `checkDup` for `txn` (id `txid`) evaluated after the transactions in
/// `block`, with `ledger` the ledger half for its round.
///
/// Order, as in go: the block's own txid, then its leases
/// (`roundCowState.checkDup`); then the ledger's (`txTail.checkDup`): a
/// `LastValid` below its low-water mark, the lease, the txid.
pub fn check_dup<L: LedgerStore + ?Sized>(
    store: &L,
    consensus: &ConsensusParams,
    txn: &Transaction,
    txid: Digest,
    block: &BlockDups,
    ledger: &mut LedgerDups,
) -> Result<(), AlgoError> {
    let leased = block.check(consensus, txn, txid, ledger.round)?;
    check_dup_ledger_half(store, consensus, txn, txid, leased, ledger)
}

/// What [`check_dup`] runs after the block's own half: `leased` is that
/// half's verdict on whether the lease checks apply.
fn check_dup_ledger_half<L: LedgerStore + ?Sized>(
    store: &L,
    consensus: &ConsensusParams,
    txn: &Transaction,
    txid: Digest,
    leased: bool,
    ledger: &mut LedgerDups,
) -> Result<(), AlgoError> {
    // go's block cow: a lease an earlier group of the same pending block
    // holds (the pool's overlay) is an in-block conflict.
    if leased && store.pending_block_lease(&txn.sender, &txn.lease, ledger.round) {
        return Err(lease_in_ledger_error(txid, &txn.sender, &txn.lease, true));
    }
    // go `txTail.checkDup`: `lastValid < t.lowWaterMark`. The low-water mark
    // is the last round flushed to the block store; algod-rust commits each
    // block synchronously, so it is the latest round. Only a past simulate
    // round can reach this (`Alive` keeps `LastValid >= round` otherwise).
    if txn.last_valid.0 < store.current_round().0 {
        return Err(rejected(format!(
            "txTail: tried to check for dup in missing round {}",
            txn.last_valid.0
        )));
    }
    if leased && ledger.lease_in_ledger(store, consensus, txn) {
        return Err(lease_in_ledger_error(txid, &txn.sender, &txn.lease, false));
    }
    if ledger.txid_in_ledger(store, consensus, &txid) {
        return Err(transaction_in_ledger_error(txid, false));
    }
    Ok(())
}

/// The block half of [`BlockCheckDup`]: an owned set for a single block, or
/// the pool's [`SharedBlockDups`], which keeps ONE record across the groups of
/// its pending block like go's single block cow (issue #2131). Only the pool
/// pays for the `Arc<Mutex<_>>`.
#[derive(Debug)]
enum BlockHalf {
    Owned(BlockDups),
    Shared(SharedBlockDups),
}

impl BlockHalf {
    fn mark(&self) -> DupMark {
        match self {
            Self::Owned(block) => block.mark(),
            Self::Shared(shared) => lock_dups(shared).mark(),
        }
    }

    fn rollback_to(&mut self, mark: DupMark) {
        match self {
            Self::Owned(block) => block.rollback_to(mark),
            Self::Shared(shared) => lock_dups(shared).rollback_to(mark),
        }
    }
}

/// go `BlockEvaluator.transaction`'s checks under `Validate` across one
/// block (issue #2127): `BlockHeader.Alive`, then `checkDup` against the
/// block's own txids and leases so far ([`BlockDups`]) and the ledger
/// ([`LedgerDups`]), indexed by payset position. The authorizer check that
/// follows them in go needs the store mutably and stays with the caller.
///
/// The first failure is kept in [`Self::violation`], so a caller that
/// evaluates a block only for a verdict (the agreement proposal validator)
/// can tell such a rejection apart from any other evaluation error.
#[derive(Debug)]
pub struct BlockCheckDup {
    block: BlockHalf,
    ledger: LedgerDups,
    violation: Option<(usize, String)>,
}

impl BlockCheckDup {
    /// The checks for a block of round `round` whose payset has the ids
    /// `txids` (as the txtail records them).
    #[must_use]
    pub fn new(round: u64, txids: Vec<Digest>) -> Self {
        Self {
            block: BlockHalf::Owned(BlockDups::new()),
            ledger: LedgerDups::new(round, txids),
            violation: None,
        }
    }

    /// A checker for a block whose ledger half is already known (hashed txids,
    /// and the confirmed set when the execution that just ran loaded it): the
    /// block half starts empty (issue #2134).
    #[must_use]
    pub fn from_ledger_dups(ledger: LedgerDups) -> Self {
        Self {
            block: BlockHalf::Owned(BlockDups::new()),
            ledger,
            violation: None,
        }
    }

    /// Hand the ledger half (the payset's txids and whatever confirmed set it
    /// loaded) to a caller that continues with the same payset (issue #2134).
    /// The checker is spent afterwards: it keeps no txids, so a later
    /// [`Self::check`] fails loudly (`checkDup: no txid for payset index`)
    /// instead of passing.
    pub fn take_ledger_dups(&mut self) -> LedgerDups {
        let round = self.ledger.round;
        std::mem::replace(&mut self.ledger, LedgerDups::new(round, Vec::new()))
    }

    /// [`Self::new`] seeded with the txids and leases the earlier groups of
    /// the same pending block hold (`block`), which this evaluation extends
    /// as it admits transactions (go's one `roundCowState` per pending-block
    /// evaluator, issue #2131).
    #[must_use]
    pub fn with_block_dups(round: u64, txids: Vec<Digest>, block: SharedBlockDups) -> Self {
        Self {
            block: BlockHalf::Shared(block),
            ledger: LedgerDups::new(round, txids),
            violation: None,
        }
    }

    /// Record a rejection of payset transaction `index` that follows
    /// `checkDup` in go's prologue (the authorizer), so the proposal check
    /// renders it as a verdict too.
    pub fn record_violation(&mut self, index: usize, message: &str) {
        self.violation = Some((index, message.to_owned()));
    }

    /// A point [`Self::rollback_to`] can return to (taken before a group).
    #[must_use]
    pub fn mark(&self) -> DupMark {
        self.block.mark()
    }

    /// Forget the txids and leases recorded since `mark` (a failed group,
    /// see [`BlockDups::rollback_to`]). The recorded violation stays: it is
    /// the verdict of the evaluation that failed.
    pub fn rollback_to(&mut self, mark: DupMark) {
        self.block.rollback_to(mark);
    }

    /// The payset's txids, as the txtail records them.
    #[must_use]
    pub fn txids(&self) -> &[Digest] {
        self.ledger.txids()
    }

    /// go's `Alive` then `checkDup` for payset transaction `index`
    /// (`stx` in payset form: `rule`, the block header's genesis rule,
    /// restores its stripped genesis fields the way go's `DecodeSignedTxn`
    /// does), recording it in the block when it passes (go `addTx`: a block
    /// that fails is discarded whole, so recording before the transaction
    /// applies is equivalent).
    pub fn check<L: LedgerStore + ?Sized>(
        &mut self,
        store: &L,
        consensus: &ConsensusParams,
        rule: &GenesisRestoreRule<'_>,
        stx: &algo_types::SignedTransaction,
        index: usize,
    ) -> Result<(), AlgoError> {
        let Some(&txid) = self.ledger.txids().get(index) else {
            return Err(AlgoError::Ledger {
                message: format!("checkDup: no txid for payset index {index}"),
            });
        };
        if let Err(e) = alive(algo_types::Round(self.ledger.round), consensus, rule, stx) {
            self.violation = Some((index, e.to_string()));
            return Err(e);
        }
        let checked = match &mut self.block {
            // Sync replay, validation and proposal checks: a plain owned set.
            BlockHalf::Owned(block) => {
                check_dup(store, consensus, &stx.txn, txid, block, &mut self.ledger).map(|()| {
                    block.record(&stx.txn, txid);
                })
            }
            // The pool's pending block: the lock is held for the block-half
            // check and, separately, for the record, never across the ledger
            // reads of the ledger half.
            BlockHalf::Shared(shared) => {
                let (before, leased) = {
                    let block = lock_dups(shared);
                    (
                        block.mark(),
                        block.check(consensus, &stx.txn, txid, self.ledger.round),
                    )
                };
                leased
                    .and_then(|leased| {
                        check_dup_ledger_half(
                            store,
                            consensus,
                            &stx.txn,
                            txid,
                            leased,
                            &mut self.ledger,
                        )
                    })
                    .map(|()| {
                        let mut block = lock_dups(shared);
                        // The single-owner invariant ([`SharedBlockDups`]): no
                        // other record landed between the check and this one.
                        debug_assert_eq!(
                            block.mark(),
                            before,
                            "the shared BlockDups was extended during a check"
                        );
                        block.record(&stx.txn, txid);
                    })
            }
        };
        if let Err(e) = checked {
            self.violation = Some((index, e.to_string()));
            return Err(e);
        }
        Ok(())
    }

    /// The latest prologue rejection (`Alive`, `checkDup`, or the authorizer
    /// via [`Self::record_violation`]), if any: the payset index it rejected
    /// and go's text. A caller turns it into a verdict only when the
    /// evaluation failed on that same transaction (a rejection of a group
    /// that was rolled back says nothing about a later failure).
    #[must_use]
    pub fn violation(&self) -> Option<(usize, &str)> {
        self.violation.as_ref().map(|(i, m)| (*i, m.as_str()))
    }
}

/// go `BlockHeader.Alive` for `stx` (payset form: `rule`, the block header's
/// genesis rule, restores its stripped genesis fields) in `round`: the
/// validity window, then the genesis id and hash. go returns the rejection
/// bare ([`RejectClass::Alive`]).
pub fn alive(
    round: algo_types::Round,
    consensus: &ConsensusParams,
    rule: &GenesisRestoreRule<'_>,
    stx: &algo_types::SignedTransaction,
) -> Result<(), AlgoError> {
    let (txn_genesis_id, txn_genesis_hash) = rule.restored_genesis(stx);
    algo_validate::block_alive_with_genesis(
        round.0,
        rule.genesis_id(),
        rule.genesis_hash(),
        consensus,
        &stx.txn,
        txn_genesis_id,
        txn_genesis_hash,
    )
    .map_err(|message| typed(message, RejectClass::Alive))
}

/// What a pre-pass over a proposal's payset found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Prepass {
    /// The first transaction go's prologue rejects, with go's text.
    Violation(String),
    /// Every transaction passed the checks the pre-pass runs.
    Clean,
    /// The pre-pass could not judge the block (the reason): unlike
    /// [`Self::Clean`], this says nothing about the block.
    CouldNotRun(String),
}

impl Prepass {
    /// The rejection text, if the pre-pass found one.
    #[must_use]
    pub fn violation(self) -> Option<String> {
        match self {
            Self::Violation(message) => Some(message),
            Self::Clean | Self::CouldNotRun(_) => None,
        }
    }
}

/// go's `Alive` then `checkDup` over the WHOLE payset of `block` (stripped
/// form) against `store` at `block.round - 1`, without executing anything:
/// the first failing transaction in payset order, with go's text.
///
/// Neither check depends on what an earlier transaction did to the state
/// (only on the block's txids and leases and the ledger's txtail), so a
/// failure here means go's `Ledger.Validate` rejects the block whatever the
/// payset's execution would do. The proposal check falls back on it when the
/// execution could not reach a verdict (a transaction not evaluable here,
/// the ledger busy throughout the budget). [`Prepass::CouldNotRun`]: the
/// block's protocol is unknown or its payset is not in valid stripped form
/// (an evaluation error, not a `checkDup` verdict).
pub fn prologue_prepass<L: LedgerStore + ?Sized>(store: &L, block: &algo_types::Block) -> Prepass {
    prologue_prepass_reusing(store, block, None)
}

/// A cheap sanity check, not a proof, that the ledger half `ledger` handed to
/// [`prologue_prepass_reusing`] is the one of `block`: its round and length,
/// and (in every build) its first and last txid against a hash of the
/// payset's first and last transaction. A caller that hands over the state of
/// a payset that differs only in the middle passes it: the caller guarantees
/// the state comes from the apply of this very `block` (`probe.out.ledger_dups`
/// of the same evaluation), which is the only way the callers here get it.
/// Debug builds compare every id.
fn reuse_matches(
    ledger: &LedgerDups,
    block: &algo_types::Block,
    rule: &GenesisRestoreRule<'_>,
) -> bool {
    let hash = |stx: &algo_types::SignedTransaction| {
        let (gen, gh) = rule.restored_genesis(stx);
        algo_codec::compute_txn_id_with_genesis(&stx.txn, gen, gh)
    };
    let ids = ledger.txids();
    if ledger.round() != block.round.0 || ids.len() != block.payset.len() {
        return false;
    }
    let ends_match = match (
        ids.first().zip(block.payset.first()),
        ids.last().zip(block.payset.last()),
    ) {
        (Some((first_id, first)), Some((last_id, last))) => {
            *first_id == hash(first) && *last_id == hash(last)
        }
        _ => true,
    };
    // What the execution hashed is what a rehash gives (hashed one by one, so
    // the whole-payset hash counter stays honest).
    debug_assert!(
        !ends_match || ids.iter().copied().eq(block.payset.iter().map(hash)),
        "the reused txids differ from a rehash of the payset"
    );
    ends_match
}

/// [`prologue_prepass`] that starts from the ledger half of the execution
/// that just failed to reach a verdict (`reuse`, issue #2134): its txids (so
/// the payset is not hashed again) and the confirmed-txid set it loaded (so
/// the txtail is not queried again).
///
/// Preconditions the CALLER guarantees: `reuse` comes from the apply of this
/// very `block` (not another payset), run against `store`'s state, which did
/// not move since (the callers' stale checks). Only the round and length (and
/// the payset's first and last txid, see `reuse_matches`) are checked here; a
/// `reuse` that fails them is ignored and the ledger half is rebuilt.
pub fn prologue_prepass_reusing<L: LedgerStore + ?Sized>(
    store: &L,
    block: &algo_types::Block,
    reuse: Option<LedgerDups>,
) -> Prepass {
    let Some(consensus) =
        algo_types::consensus::consensus_params_for_version(&block.current_protocol)
    else {
        return Prepass::CouldNotRun(format!("unknown protocol {:?}", block.current_protocol));
    };
    let rule = GenesisRestoreRule::for_params(&consensus, block);
    if let Err(e) = rule.check_payset(&block.payset) {
        return Prepass::CouldNotRun(format!(
            "payset not in stripped form (transaction {}): {:?}",
            e.0, e.1
        ));
    }
    let mut check = match reuse {
        Some(ledger) if reuse_matches(&ledger, block, &rule) => {
            BlockCheckDup::from_ledger_dups(ledger)
        }
        _ => BlockCheckDup::new(
            block.round.0,
            algo_codec::block_txids_with_rule(block, &rule),
        ),
    };
    for (index, stx) in block.payset.iter().enumerate() {
        if let Err(e) = check.check(store, &consensus, &rule, stx, index) {
            return match check.violation() {
                Some((_, message)) => Prepass::Violation(message.to_owned()),
                None => Prepass::CouldNotRun(format!("checkDup failed to run: {e}")),
            };
        }
    }
    Prepass::Clean
}

/// The part of [`prologue_prepass`] that needs no ledger: go's `Alive`, then
/// the block half of `checkDup` (a txid or a lease an earlier transaction of
/// the SAME block holds, wherever its group is), over the whole payset, in
/// payset order, with go's text. Issue #2129: the proposal check's last
/// resort when the ledger-backed pre-pass could not run (the ledger busy
/// throughout the budget, behind the proposal, or poisoned), so a block that
/// repeats a (sender, lease) or a txid, inside a group or across groups, is
/// still rejected before the vote. A conflict with the committed ledger
/// needs the ledger and is not judged here ([`Prepass::Clean`] only means no
/// in-block duplicate). [`Prepass::CouldNotRun`]: the block's protocol is
/// unknown or its payset not in valid stripped form.
pub fn block_dups_prepass(block: &algo_types::Block) -> Prepass {
    let Some(consensus) =
        algo_types::consensus::consensus_params_for_version(&block.current_protocol)
    else {
        return Prepass::CouldNotRun(format!("unknown protocol {:?}", block.current_protocol));
    };
    let rule = GenesisRestoreRule::for_params(&consensus, block);
    if let Err(e) = rule.check_payset(&block.payset) {
        return Prepass::CouldNotRun(format!(
            "payset not in stripped form (transaction {}): {:?}",
            e.0, e.1
        ));
    }
    let txids = algo_codec::block_txids_with_rule(block, &rule);
    if txids.len() != block.payset.len() {
        return Prepass::CouldNotRun("payset txids do not match the payset".into());
    }
    let mut dups = BlockDups::new();
    for (stx, &txid) in block.payset.iter().zip(&txids) {
        let verdict = alive(block.round, &consensus, &rule, stx)
            .and_then(|()| dups.check(&consensus, &stx.txn, txid, block.round.0));
        if let Err(e) = verdict {
            return Prepass::Violation(e.to_string());
        }
        dups.insert(&stx.txn, txid);
    }
    Prepass::Clean
}

#[cfg(test)]
mod tests {
    use super::*;
    use algo_types::consensus::{consensus_params_for_version, CONSENSUS_V22, CONSENSUS_V23};
    use algo_types::{BlockHeader, Round, TxTailRound, TxTailRoundLease};

    const SENDER: Address = Address([7; 32]);
    const LEASE: [u8; 32] = [0x11; 32];

    /// A ledger at round 10 whose round-5 block holds a payment from
    /// `SENDER` with `LEASE`, valid until round 50.
    fn ledger_with_lease_in_round_5() -> crate::state::LedgerState {
        let mut state = crate::state::LedgerState::new();
        let tail = TxTailRound {
            txn_ids: vec![serde_bytes::ByteBuf::from(vec![0xAB; 32])],
            last_valid: vec![50],
            leases: vec![TxTailRoundLease {
                sender: SENDER,
                lease: serde_bytes::ByteBuf::from(LEASE.to_vec()),
                txn_idx: 0,
            }],
            hdr: BlockHeader {
                round: Round(5),
                ..Default::default()
            },
        };
        state
            .put_txtail(5, &algo_codec::canonical_encode_txtail_round(&tail))
            .expect("put txtail");
        state.record_lease(&SENDER, &LEASE, 50);
        state.set_current_round(Round(10));
        state
    }

    fn leased_txn(first_valid: u64, last_valid: u64) -> Transaction {
        Transaction {
            sender: SENDER,
            lease: LEASE,
            first_valid: Round(first_valid),
            last_valid: Round(last_valid),
            ..Default::default()
        }
    }

    /// A mark taken before a commit is a contract violation: it panics in
    /// debug builds instead of undoing the wrong records.
    // debug-assertions-ok: the guard is a debug_assert!, so the test only exists where it fires (release is a documented no-op).
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "mark used after a commit")]
    fn a_mark_from_before_a_commit_is_refused() {
        let mut dups = BlockDups::new();
        let stale = dups.mark();
        dups.record(&leased_txn(1, 50), Digest([1; 32]));
        dups.commit();
        dups.rollback_to(stale);
    }

    /// A committed prefix of a shared [`BlockDups`] survives a later rollback
    /// and the undo log does not keep growing (issue #2131).
    #[test]
    fn commit_keeps_the_records_and_drops_the_undo_log() {
        let mut dups = BlockDups::new();
        dups.record(&leased_txn(1, 50), Digest([1; 32]));
        dups.commit();
        let mark = dups.mark();
        let mut other = leased_txn(1, 60);
        other.sender = Address([9; 32]);
        dups.record(&other, Digest([2; 32]));
        dups.rollback_to(mark);
        let consensus = consensus_params_for_version(CONSENSUS_V23).expect("known protocol");
        // The committed record is still held, the rolled-back one is gone.
        assert!(dups
            .check(&consensus, &leased_txn(1, 50), Digest([1; 32]), 11)
            .is_err());
        assert!(dups.check(&consensus, &other, Digest([2; 32]), 11).is_ok());
    }

    fn check(protocol: &str, txn: &Transaction) -> Result<(), AlgoError> {
        let state = ledger_with_lease_in_round_5();
        let consensus = consensus_params_for_version(protocol).expect("known protocol");
        let txid = Digest([0xCD; 32]);
        let mut ledger = LedgerDups::new(11, vec![txid]);
        check_dup(
            &state,
            &consensus,
            txn,
            txid,
            &BlockDups::new(),
            &mut ledger,
        )
    }

    /// Before `FixTransactionLeases` (v18 to v22) go scans the
    /// transaction's own `[FirstValid, LastValid]`, so a lease committed
    /// before `FirstValid` is not seen; from v23 the window is
    /// `[round - MaxTxnLife, round]` (issue #2125).
    #[test]
    fn pre_v23_lease_window_is_the_transactions_validity_range() {
        let v22 = consensus_params_for_version(CONSENSUS_V22).expect("v22");
        assert!(v22.support_transaction_leases && !v22.fix_transaction_leases);
        // FirstValid 6: round 5 is outside the window.
        assert!(check(CONSENSUS_V22, &leased_txn(6, 20)).is_ok());
        // FirstValid 5: round 5 is inside it.
        let err = check(CONSENSUS_V22, &leased_txn(5, 20)).expect_err("lease in force");
        assert!(err.to_string().contains("overlapping lease"), "{err}");
        // v23 sees the lease either way.
        assert!(check(CONSENSUS_V23, &leased_txn(6, 20)).is_err());
        assert!(check(CONSENSUS_V23, &leased_txn(5, 20)).is_err());
    }

    /// A spent checker (its ledger half handed over) refuses further checks
    /// instead of passing them (issue #2134).
    #[test]
    fn a_checker_whose_ledger_half_was_taken_refuses_to_check() {
        let state = ledger_with_lease_in_round_5();
        let consensus = consensus_params_for_version(CONSENSUS_V23).expect("known protocol");
        let rule = algo_types::genesis_restore::GenesisRestoreRule::unstripped("", &[0; 32]);
        let mut check = BlockCheckDup::new(11, vec![Digest([1; 32])]);
        let taken = check.take_ledger_dups();
        assert_eq!(taken.txids(), [Digest([1; 32])]);
        let mut stx = algo_types::SignedTransaction::default();
        stx.txn.first_valid = Round(1);
        stx.txn.last_valid = Round(100);
        let err = check
            .check(&state, &consensus, &rule, &stx, 0)
            .expect_err("a spent checker must not pass");
        assert!(
            err.to_string().contains("no txid for payset index"),
            "{err}"
        );
    }

    /// The reuse guard compares the payset's ends in every build: a ledger
    /// half of another payset is not reused (issue #2134).
    #[test]
    fn a_reused_ledger_half_of_another_payset_is_rebuilt() {
        let rule = algo_types::genesis_restore::GenesisRestoreRule::unstripped("", &[0; 32]);
        let mut stx = algo_types::SignedTransaction::default();
        stx.txn.first_valid = Round(1);
        stx.txn.last_valid = Round(100);
        let block = algo_types::Block {
            round: Round(11),
            payset: vec![stx],
            ..Default::default()
        };
        let right = algo_codec::block_txids_with_rule(&block, &rule);
        assert!(reuse_matches(&LedgerDups::new(11, right), &block, &rule));
        assert!(!reuse_matches(
            &LedgerDups::new(11, vec![Digest([9; 32])]),
            &block,
            &rule
        ));
        assert!(!reuse_matches(
            &LedgerDups::new(12, Vec::new()),
            &block,
            &rule
        ));
    }
}
