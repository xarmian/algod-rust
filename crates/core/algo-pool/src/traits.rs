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

//! Traits defining what the transaction pool needs from the ledger and block evaluator.
//!
//! These correspond to the `BlockEvaluator` and ledger interfaces in
//! `go-algorand/data/pools/transactionPool.go`.  We keep them minimal:
//! only the methods the pool actually calls are included.

use std::collections::HashMap;

use algo_error::AlgoError;
use algo_types::{Address, Block, BlockHeader, ConsensusParams, Digest, Round, SignedTransaction};

// ── BlockEvaluator ───────────────────────────────────────────────

/// The fields of a block header that decide whether a transaction group
/// verifies: the protocol and the special addresses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerificationHeader {
    pub current_protocol: String,
    pub fee_sink: Address,
    pub rewards_pool: Address,
}

/// What the pool needs from a block evaluator.
///
/// Mirrors the Go `BlockEvaluator` interface declared next to
/// `TransactionPool`:
///
/// ```text
/// TestTransactionGroup(txgroup []SignedTxn) error
/// Round() basics.Round
/// PaySetSize() int
/// TransactionGroup(txads ...SignedTxnWithAD) error
/// GenerateBlock(addrs []Address) (*UnfinishedBlock, error)
/// ResetTxnBytes() int
/// RestoreTxnBytes(txnBytes int)
/// ```
pub trait BlockEvaluator: Send {
    /// The round this evaluator is building a block for.
    fn round(&self) -> Round;

    /// Number of transactions already added to this evaluator's block.
    fn pay_set_size(&self) -> usize;

    /// Validate a transaction group without committing it.
    fn test_transaction_group(&self, txgroup: &[SignedTransaction]) -> Result<(), AlgoError>;

    /// Add a transaction group to the block under construction.
    fn transaction_group(&mut self, txgroup: &[SignedTransaction]) -> Result<(), AlgoError>;

    /// [`Self::transaction_group`] for a group that was already verified (go
    /// `verifyForPendingBlock`) under a header with this block's
    /// [`Self::verification_header`]: the evaluator need not verify it again.
    /// An evaluator that verifies nothing has nothing to skip.
    fn transaction_group_verified(
        &mut self,
        txgroup: &[SignedTransaction],
    ) -> Result<(), AlgoError> {
        self.transaction_group(txgroup)
    }

    /// What the header of the block under construction holds that the
    /// verification of a transaction group depends on.
    fn verification_header(&self) -> VerificationHeader {
        VerificationHeader::default()
    }

    /// Finalize and return the assembled block.
    ///
    /// `voting_accounts` are the addresses eligible to vote in this round
    /// (used for proposer payout eligibility in consensus v39+).
    fn generate_block(&mut self, voting_accounts: &[Address]) -> Result<Block, AlgoError>;

    /// Reset the running transaction byte count to zero, allowing more
    /// transactions to be added after hitting the per-block byte limit, and
    /// return the count it had (go v5.1.1 `ResetTxnBytes() int`).
    fn reset_txn_bytes(&mut self) -> usize;

    /// Set the running transaction byte count back to a value returned by
    /// [`Self::reset_txn_bytes`], for when the group that made it start another
    /// block does not fit there either (go v5.1.1 `RestoreTxnBytes`).
    fn restore_txn_bytes(&mut self, txn_bytes: usize);

    /// Whether [`Self::transaction_group`] runs go's `checkDup` itself, per
    /// transaction (the pending block's txids and leases, the ledger's), as
    /// go's `BlockEvaluator.transaction` does between `Alive` and the
    /// authorizer. Such an evaluator decides which failure of a group is
    /// reported first, so the pool must not pre-empt it with its own
    /// duplicate pass (issue #2130). Defaults to `false`: an evaluator that
    /// does not check duplicates relies on the pool's pass.
    fn checks_duplicates(&self) -> bool {
        false
    }
}

// ── VotingAccountSupplier ────────────────────────────────────────

/// The accounts of this node that hold participation keys for a round (go's
/// `pools.VotingAccountSupplier`). If the list is empty, the pool does not
/// call `generate_block` for that round: nothing here could propose.
pub trait VotingAccountSupplier: Send + Sync {
    /// Addresses with a participation key valid for `round`.
    ///
    /// An `Err` means the registry could not be read: the pool then does not
    /// treat the round as having no proposer (it generates the block as if
    /// there were no supplier).
    fn voting_accounts_for_round(&self, round: Round) -> Result<Vec<Address>, String>;
}

// ── PoolLedger ───────────────────────────────────────────────────

/// What the pool needs from the ledger.
///
/// This is *not* the full ledger interface -- only the subset that
/// `TransactionPool` actually calls:
///
/// - `Latest()` / `BlockHdr(round)` -- track the chain tip.
/// - `StartEvaluator(...)` -- build new block proposals.
/// - `ConsensusParams(round)` -- fee / size checks.
pub trait PoolLedger: Send + Sync {
    /// The latest round committed to the ledger.
    fn latest(&self) -> Round;

    /// Return the block header for a given round.
    fn block_hdr(&self, round: Round) -> Result<BlockHeader, AlgoError>;

    /// Consensus parameters for the protocol version at `round`.
    fn consensus_params(&self, round: Round) -> Result<ConsensusParams, AlgoError>;

    /// Create a new `BlockEvaluator` for building a block on top of `hdr`.
    ///
    /// * `hdr` -- header of the block to build (its round = latest + 1).
    /// * `payset_hint` -- expected number of transactions (sizing hint).
    /// * `max_txn_bytes_per_block` -- 0 means "use the protocol default".
    fn start_evaluator(
        &self,
        hdr: BlockHeader,
        payset_hint: usize,
        max_txn_bytes_per_block: usize,
    ) -> Result<Box<dyn BlockEvaluator>, AlgoError>;

    /// The evaluator of an empty block on top of `hdr`: go starts it without
    /// the tracer that the pool may have for its pending block.
    fn start_empty_evaluator(
        &self,
        hdr: BlockHeader,
    ) -> Result<Box<dyn BlockEvaluator>, AlgoError> {
        self.start_evaluator(hdr, 0, 0)
    }

    /// Keep the verification of a group the pool has just taken: go's callers of
    /// `Remember` pin it in the ledger's `VerifiedTransactionCache`.
    fn pin_verified(&self, _tx_group: &[SignedTransaction]) {}

    /// Keep the verification of exactly the transactions still pending: go's
    /// `VerifiedTransactionCache().UpdatePinned` in `rememberCommit`.
    fn update_pinned_verified(&self, _pending: &HashMap<Digest, SignedTransaction>) {}

    /// Whether `txid` is already confirmed in a recently-committed block.
    ///
    /// Mirrors go's block evaluator rejecting a resubmission of an
    /// already-confirmed transaction via `ledgercore.TransactionInLedgerError`
    /// (`ledger/txtail.go`'s `checkDup`, called from `eval.go`'s
    /// `TestTransactionGroup`). The pool itself only tracks *pending*-pool
    /// duplicates (see `TransactionPool::check_duplicate`), so without this
    /// check a transaction that already confirmed and cleared the pool could
    /// be silently resubmitted and re-applied.
    ///
    /// Default implementation returns `false` (no ledger-confirmed dedup) —
    /// test doubles that don't model committed history can ignore this.
    fn contains_confirmed_txid(&self, _txid: Digest) -> bool {
        false
    }

    /// Resolve the state-proof verification context for a state proof
    /// attesting to `last_round_in_interval` — returns
    /// `(online_total_weight, state_proof_weight_threshold)` for the
    /// protocol version that governed that voting round.
    ///
    /// Mirrors go's `pool.ledger.GetStateProofVerificationContext`
    /// (`ledgercore.StateProofVerificationContext`), used by
    /// `data/pools/transactionPool.go`'s `getStateProofStats` to compute
    /// `ProvenWeight` (`Muldiv(OnlineTotalWeight, StateProofWeightThreshold,
    /// 1<<32)`) for the `StateProofStats` sub-record of assemble-block
    /// telemetry.
    ///
    /// Default implementation returns `None` (no state-proof telemetry
    /// data) — test doubles that don't model state-proof-verification
    /// tracking can ignore this.
    fn state_proof_verification_context(
        &self,
        _last_round_in_interval: Round,
    ) -> Option<(u64, u32)> {
        None
    }
}
