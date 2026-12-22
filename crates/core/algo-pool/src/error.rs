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

use std::fmt;

use algo_types::Digest;
use thiserror::Error;

/// Pool-level errors matching go-algorand's `data/pools/errors.go`.
///
/// Error messages are kept byte-identical to the Go implementation
/// so that conformance tests can compare strings directly.
#[derive(Debug, Error)]
pub enum PoolError {
    /// The transaction pool has reached its maximum capacity.
    ///
    /// Corresponds to `ErrPendingQueueReachedMaxCap` in Go.
    #[error("TransactionPool.checkPendingQueueSize: transaction pool have reached capacity")]
    PendingQueueFull,

    /// No pending block evaluator is available to accept transactions.
    ///
    /// Corresponds to `ErrNoPendingBlockEvaluator` in Go.
    #[error("TransactionPool.ingest: no pending block evaluator")]
    NoPendingBlockEvaluator,

    /// The node is paused for a live catchpoint catchup (issue #1683): the
    /// pool has deliberately released its block evaluator so no ledger read
    /// snapshot pins the WAL, and admits nothing until the catchup ends.
    ///
    /// Unlike [`PoolError::NoPendingBlockEvaluator`] this is transient and
    /// not the submitter's fault: REST answers it with 503 (like go's
    /// `operation not available during catchup`) and the gossip handler
    /// drops the group without penalising the peer.
    #[error("TransactionPool: node is catching up")]
    NodeCatchingUp,

    /// The pool is not paused but has no block evaluator and rebuilding one
    /// keeps failing (issue #1683): a node-side fault, not the submitter's.
    /// Carries the underlying rebuild failure.
    #[error("TransactionPool: cannot rebuild the block evaluator: {0}")]
    EvaluatorRebuildFailed(String),

    /// The requested block assembly round is older than the current pool round.
    ///
    /// Corresponds to `ErrStaleBlockAssemblyRequest` in Go.
    #[error("AssembleBlock: requested block assembly specified a round that is older than current transaction pool round")]
    StaleBlockAssemblyRequest,

    /// Transaction fee is below the pool's dynamic fee threshold.
    ///
    /// Corresponds to `ErrTxPoolFeeError` in Go.
    /// Format: `"fee {fee} below threshold {threshold} ({per_byte} per byte * {encoded_len} bytes)"`
    #[error("{}", FeeErrorDisplay { fee: *fee, fee_threshold: *fee_threshold, fee_per_byte: *fee_per_byte, encoded_len: *encoded_len })]
    FeeBelowThreshold {
        fee: u64,
        fee_threshold: u64,
        fee_per_byte: u64,
        encoded_len: u64,
    },

    /// The transaction pool is shutting down.
    ///
    /// Corresponds to `errPoolShutdown` in Go (unexported).
    #[error("transaction pool is shutting down")]
    PoolShutdown,

    /// A submitted transaction carried an in-block-only field (`hgi`/`hgh`).
    ///
    /// go has no pool-level counterpart: its `SignedTxn` decoder already
    /// rejected the unknown field (`msgp.ErrNoField`, "Unknown field: hgi"),
    /// so nothing flagged ever reaches `Remember`. The pool is algod-rust's
    /// single internal choke point for this (issue #1727).
    #[error("TransactionPool.Remember: txn {index}: Unknown field: {field}")]
    InBlockOnlyField { index: usize, field: &'static str },

    /// A transaction with the same ID is already in the pool.
    ///
    /// In go-algorand this is detected by the evaluator's `TransactionGroup`
    /// call, but we also check explicitly in the pool for early rejection.
    #[error("transaction already in the pool: {0}")]
    DuplicateTxn(Digest),

    /// A transaction with the same ID is already confirmed in a
    /// recently-committed block. Mirrors go's
    /// `ledgercore.TransactionInLedgerError` ("transaction already in
    /// ledger: %v"), raised by the evaluator's `TestTransactionGroup` via
    /// the ledger's txtail duplicate check (`ledger/txtail.go`'s
    /// `checkDup`).
    #[error("transaction already in ledger: {0}")]
    AlreadyInLedger(Digest),

    /// The block evaluator found no room for the group in the pending
    /// block, even after the pool started another one: go's
    /// `ledgercore.ErrNoSpace`, which `addToPendingBlockEvaluator` returns
    /// unwrapped (so `Remember` answers `TransactionPool.Remember: block does
    /// not have space for transaction`, issue #2698).
    #[error("block does not have space for transaction")]
    NoSpace,

    /// Wraps an inner error from the block evaluator.
    #[error("TransactionPool.ingest: {0}")]
    Evaluator(String),

    /// Same as [`PoolError::Evaluator`], but for a failure whose underlying
    /// `AlgoError` carried go-algorand-style structured AVM eval
    /// diagnostics (pc/group-index/app-index/eval-states, mirroring go's
    /// `basics.SError`/`EvalError` attributes -- see
    /// `AlgoError::avm_eval_detail`). Kept as a separate variant (rather
    /// than widening `Evaluator` itself) so the ~10 other call sites that
    /// construct a bare `Evaluator(String)` from a message with no
    /// underlying `AlgoError` don't all need a `None` placeholder. Callers
    /// that need the detail (the REST API's `ErrorResponse.data`, issue
    /// #1135) match on this variant explicitly; everything else (metrics
    /// classification, `Display`) treats it identically to `Evaluator`.
    #[error("TransactionPool.ingest: {0}")]
    EvaluatorWithDetail(String, algo_error::AvmErrorDetail),

    /// The block evaluator refused a transaction of the group
    /// ([`algo_error::AlgoError::Rejected`]). `message` is go's verbatim
    /// `eval.TransactionGroup` error (`transaction <txid>: <reason>`), which
    /// go's `Remember` wraps as `TransactionPool.Remember: transaction
    /// <txid>: <reason>` with no `TransactionPool.ingest` frame in between
    /// (issue #1776). `class` selects the error tag by type; `detail` carries
    /// structured AVM diagnostics when the program errored.
    #[error("{message}")]
    TxnRejected {
        message: String,
        class: algo_error::RejectClass,
        detail: Option<algo_error::AvmErrorDetail>,
    },

    /// A signature of the group does not verify. go checks signatures before
    /// the pool ever sees the group (`verify.TxnGroup` in
    /// `node.broadcastSignedTxGroup`) and returns the batch verifier's error
    /// as is, so it carries neither the `TransactionPool.Remember` nor the
    /// `TransactionPool.ingest` frame (issue #1969).
    #[error("{}", algo_error::BATCH_HAS_FAILED_SIGS)]
    SignatureBatchFailed,

    /// The group, verified against the latest committed block, does not verify
    /// under the header of the block being assembled, typically because that
    /// block is the first of a new consensus protocol. Corresponds to go's
    /// `ErrTxPoolVerifyError` (`data/pools/errors.go`), tag `verify`; the
    /// sender may not have reached the new protocol yet, so the transaction
    /// handler does not penalize it (issue #2624).
    #[error("transaction group does not verify for round {round}: {err}")]
    VerifyForPendingBlock { round: u64, err: Box<PoolError> },

    /// The block evaluator panicked and the panic was recovered: go's
    /// `ledgercore.EvalPanicError`, tag `panic`.
    #[error("panic while evaluating block for round {round}: {cause}")]
    EvalPanic { round: u64, cause: String },

    /// The block evaluator refuses further work after a recovered panic left its
    /// state half-applied: go's `ledgercore.ErrEvaluatorCorruptedState`, tag
    /// `panic`. The refused group was not at fault.
    #[error("block evaluator state was corrupted by a previously recovered panic")]
    EvaluatorCorruptedState,

    /// Wraps an inner error with `"TransactionPool.Remember: "` prefix,
    /// matching Go's `fmt.Errorf("TransactionPool.Remember: %w", err)`.
    #[error("TransactionPool.Remember: {0}")]
    Remember(Box<PoolError>),
}

impl From<algo_types::genesis_restore::InBlockOnlyFieldError> for PoolError {
    /// The decode-time rejection becomes the pool's own variant (not wrapped
    /// in [`PoolError::Remember`]: it is raised before ingest, like go's
    /// decoder error before `Remember`), so `?` replaces the field-by-field
    /// mapping at each entry point.
    fn from(e: algo_types::genesis_restore::InBlockOnlyFieldError) -> Self {
        PoolError::InBlockOnlyField {
            index: e.index,
            field: e.field,
        }
    }
}

impl PoolError {
    /// Whether this is a verification verdict on the group (a signature, well-
    /// formedness or group-ID failure the evaluator reports as go's
    /// `verify.TxnGroup` would).
    pub fn is_verification_failure(&self) -> bool {
        matches!(
            self,
            PoolError::SignatureBatchFailed
                | PoolError::TxnRejected {
                    class: algo_error::RejectClass::Verify(_),
                    ..
                }
        )
    }

    /// Whether this error, or one it wraps via `Remember`, is
    /// [`PoolError::VerifyForPendingBlock`] (go's `errors.As` down the chain).
    pub fn is_verify_for_pending_block(&self) -> bool {
        match self {
            PoolError::VerifyForPendingBlock { .. } => true,
            PoolError::Remember(inner) => inner.is_verify_for_pending_block(),
            _ => false,
        }
    }

    /// Whether this error, or one it wraps via `Remember`, is
    /// [`PoolError::EvaluatorCorruptedState`].
    pub fn is_evaluator_corrupted_state(&self) -> bool {
        match self {
            PoolError::EvaluatorCorruptedState => true,
            PoolError::Remember(inner) => inner.is_evaluator_corrupted_state(),
            _ => false,
        }
    }

    /// Whether this error (or the one it wraps via `Remember`) is the
    /// transient [`PoolError::NodeCatchingUp`] -- the pool is paused for a
    /// live catchpoint catchup and the group was never judged (issue #1683).
    pub fn is_catching_up(&self) -> bool {
        match self {
            PoolError::NodeCatchingUp => true,
            PoolError::Remember(inner) => inner.is_catching_up(),
            _ => false,
        }
    }

    /// Whether this error (or the one it wraps via `Remember`) is
    /// [`PoolError::EvaluatorRebuildFailed`]: a node-side fault (issue #1683).
    pub fn is_evaluator_rebuild_failed(&self) -> bool {
        match self {
            PoolError::EvaluatorRebuildFailed(_) => true,
            PoolError::Remember(inner) => inner.is_evaluator_rebuild_failed(),
            _ => false,
        }
    }

    /// Extract structured AVM eval diagnostics (pc/group-index/app-index/
    /// eval-states), if this error (or one it wraps via `Remember`)
    /// originated from an `AlgoError::AvmLogicSig`-carrying evaluator
    /// failure. Used by callers that need to surface go-algorand's
    /// `basics.SError`-equivalent attributes further up the stack (the
    /// REST API's `ErrorResponse.data`, issue #1135).
    pub fn avm_eval_detail(&self) -> Option<&algo_error::AvmErrorDetail> {
        match self {
            PoolError::EvaluatorWithDetail(_, detail) => Some(detail),
            PoolError::TxnRejected { detail, .. } => detail.as_ref(),
            PoolError::Remember(inner) => inner.avm_eval_detail(),
            _ => None,
        }
    }
}

/// Helper to format the fee error message identically to Go's
/// `fmt.Sprintf("fee %d below threshold %d (%d per byte * %d bytes)", ...)`.
struct FeeErrorDisplay {
    fee: u64,
    fee_threshold: u64,
    fee_per_byte: u64,
    encoded_len: u64,
}

impl fmt::Display for FeeErrorDisplay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "fee {} below threshold {} ({} per byte * {} bytes)",
            self.fee, self.fee_threshold, self.fee_per_byte, self.encoded_len
        )
    }
}

/// Error classification tags matching Go's `TxPoolErrTag*` constants.
///
/// Used for metrics and error categorization, mirroring `ClassifyTxPoolError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PoolErrorTag {
    Cap,
    PendingEval,
    NoSpace,
    Fee,
    Verify,
    TxnDead,
    TxnEarly,
    TooLarge,
    GroupId,
    TxId,
    Lease,
    TxIdEval,
    LeaseEval,
    NotWell,
    TealErr,
    TealReject,
    MinBalance,
    Overspend,
    AssetBalance,
    EvalGeneric,
    Panic,
}

impl PoolErrorTag {
    /// Returns the string tag matching Go's constant value.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Cap => "cap",
            Self::PendingEval => "pending_eval",
            Self::NoSpace => "no_space",
            Self::Fee => "fee",
            Self::Verify => "verify",
            Self::TxnDead => "txn_dead",
            Self::TxnEarly => "txn_early",
            Self::TooLarge => "too_large",
            Self::GroupId => "groupid",
            Self::TxId => "txid",
            Self::Lease => "lease",
            Self::TxIdEval => "txid_eval",
            Self::LeaseEval => "lease_eval",
            Self::NotWell => "not_well",
            Self::TealErr => "teal_err",
            Self::TealReject => "teal_reject",
            Self::MinBalance => "min_balance",
            Self::Overspend => "overspend",
            Self::AssetBalance => "asset_bal",
            Self::EvalGeneric => "eval",
            Self::Panic => "panic",
        }
    }

    /// All tag variants in the same order as Go's `TxPoolErrTags` slice.
    pub const ALL: &'static [PoolErrorTag] = &[
        Self::Cap,
        Self::PendingEval,
        Self::NoSpace,
        Self::Fee,
        Self::Verify,
        Self::TxnDead,
        Self::TxnEarly,
        Self::TooLarge,
        Self::GroupId,
        Self::TxId,
        Self::Lease,
        Self::TxIdEval,
        Self::LeaseEval,
        Self::NotWell,
        Self::TealErr,
        Self::TealReject,
        Self::MinBalance,
        Self::Overspend,
        Self::AssetBalance,
        Self::EvalGeneric,
        Self::Panic,
    ];
}

impl fmt::Display for PoolErrorTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Classify a `PoolError` into a `PoolErrorTag` for metrics.
///
/// This mirrors Go's `ClassifyTxPoolError`. Go dispatches on the concrete
/// Go error type returned by the block evaluator (`errors.As` down the
/// wrapped chain: `OverspendError`, `MinBalanceError`,
/// `AssetBalanceError`, `ApprovalProgramRejectedError`, `logic.EvalError`,
/// etc. — see `data/pools/errors.go`'s `ClassifyTxPoolError`). algod-rust's
/// pool abstracts the evaluator behind `BlockEvaluator::transaction_group`,
/// which returns only a message string (`PoolError::Evaluator`), so the
/// equivalent categories are recovered from the message text produced by
/// `algo-ledger`'s `apply.rs` (each pattern below is quoted verbatim from
/// its source location there).
pub fn classify_pool_error(err: &PoolError) -> PoolErrorTag {
    match err {
        PoolError::PendingQueueFull => PoolErrorTag::Cap,
        PoolError::NoPendingBlockEvaluator => PoolErrorTag::PendingEval,
        PoolError::NodeCatchingUp => PoolErrorTag::PendingEval,
        PoolError::EvaluatorRebuildFailed(_) => PoolErrorTag::EvalGeneric,
        PoolError::FeeBelowThreshold { .. } => PoolErrorTag::Fee,
        PoolError::StaleBlockAssemblyRequest => PoolErrorTag::EvalGeneric,
        PoolError::PoolShutdown => PoolErrorTag::EvalGeneric,
        PoolError::VerifyForPendingBlock { .. } => PoolErrorTag::Verify,
        PoolError::EvalPanic { .. } | PoolError::EvaluatorCorruptedState => PoolErrorTag::Panic,
        // go never sees this in the pool (its `SignedTxn` decoder already
        // failed the submission as malformed), so it classifies with the
        // other not-well-formed rejections.
        PoolError::InBlockOnlyField { .. } => PoolErrorTag::NotWell,
        PoolError::DuplicateTxn(_) => PoolErrorTag::TxId,
        PoolError::AlreadyInLedger(_) => PoolErrorTag::TxId,
        PoolError::NoSpace => PoolErrorTag::NoSpace,
        PoolError::Evaluator(msg) => classify_evaluator_message(msg),
        PoolError::EvaluatorWithDetail(msg, _) => classify_evaluator_message(msg),
        PoolError::TxnRejected { class, message, .. } => match class.unframed() {
            algo_error::RejectClass::TealReject => PoolErrorTag::TealReject,
            algo_error::RejectClass::TealErr => PoolErrorTag::TealErr,
            // go `ClassifyTxPoolError` on the typed checkDup errors (#2127).
            algo_error::RejectClass::TxidInLedger { in_block: true } => PoolErrorTag::TxIdEval,
            algo_error::RejectClass::TxidInLedger { in_block: false } => PoolErrorTag::TxId,
            algo_error::RejectClass::LeaseInLedger { in_block: true } => PoolErrorTag::LeaseEval,
            algo_error::RejectClass::LeaseInLedger { in_block: false } => PoolErrorTag::Lease,
            // go `ClassifyTxPoolError` on the typed `MinBalanceError`.
            algo_error::RejectClass::MinBalance => PoolErrorTag::MinBalance,
            // go `ClassifyTxPoolError` on the typed `OverspendError`.
            algo_error::RejectClass::Overspend => PoolErrorTag::Overspend,
            // go `ClassifyTxPoolError` on `TxGroupMalformedError` (every reason
            // but `ExceedMaxSize` is `groupid`) and `TxnNotWellFormedError`.
            algo_error::RejectClass::GroupId => PoolErrorTag::GroupId,
            algo_error::RejectClass::TooLarge => PoolErrorTag::TooLarge,
            algo_error::RejectClass::NotWell => PoolErrorTag::NotWell,
            // go's `verify.TxnGroup` runs before the pool (its error is bare);
            // the tag is the one the same failure gets on the gossip test stage.
            algo_error::RejectClass::Verify(kind) => match kind {
                algo_error::VerifyKind::NotWell => PoolErrorTag::NotWell,
                algo_error::VerifyKind::GroupId => PoolErrorTag::GroupId,
                algo_error::VerifyKind::TooLarge => PoolErrorTag::TooLarge,
                algo_error::VerifyKind::Other => PoolErrorTag::EvalGeneric,
            },
            algo_error::RejectClass::Alive | algo_error::RejectClass::Other => {
                classify_evaluator_message(message)
            }
            // `unframed()` never returns `Framed`.
            algo_error::RejectClass::Framed(_) => unreachable!("unframed() removed the framing"),
        },
        // Classified as before (a generic evaluator rejection), so the
        // metrics and the gossip handlers' peer handling do not change.
        PoolError::SignatureBatchFailed => PoolErrorTag::EvalGeneric,
        PoolError::Remember(inner) => classify_pool_error(inner),
    }
}

/// Sub-classify a block-evaluator failure message into a `PoolErrorTag`.
///
/// The substrings matched here come from `algo-ledger`'s `apply.rs`:
/// - `"...approval program rejected transaction: <err>"` (has a runtime
///   error appended) => `TealErr`, mirroring Go's `logic.EvalError` case.
/// - `"...approval program rejected transaction"` (no runtime error
///   appended — the program simply returned false) => `TealReject`,
///   mirroring Go's `ledgercore.ApprovalProgramRejectedError` case.
/// - `"underflow on subtracting <n> from sender amount <m>"` => `AssetBalance`,
///   mirroring Go's `ledgercore.AssetBalanceError` case.
/// - `"account <a> balance <n> below min <m> (<k> assets)"` => `MinBalance`,
///   mirroring Go's `ledgercore.MinBalanceError` case.
/// - `"...: overspend (account ..."` => `Overspend` (the typed
///   [`RejectClass::Overspend`] is what the evaluators report; this is the text
///   fallback),
///   mirroring Go's `ledgercore.OverspendError` case.
/// - `"block does not have space for transaction"` (Go's
///   `ledgercore.ErrNoSpace.Error()` verbatim) => `NoSpace`, mirroring Go's
///   `errors.Is(err, ledgercore.ErrNoSpace)` case. In practice this branch
///   is unreachable through `remember()` today: algod-rust's
///   `add_to_pending_block_evaluator` (`pool.rs`) intercepts a
///   evaluator "no space" condition *before* it is ever wrapped in a
///   `PoolError::Evaluator` and rolls straight into the next pending block,
///   rather than letting go's `ErrNoSpace` propagate out to
///   `ClassifyTxPoolError` the way it does upstream. The branch is kept
///   anyway — proving `PoolErrorTag::NoSpace`'s decode-shape genuinely
///   matches go's `ClassifyTxPoolError`'s `ErrNoSpace` text match, should a
///   future evaluator error surface this message through a different path.
fn classify_evaluator_message(msg: &str) -> PoolErrorTag {
    if let Some(tag) = classify_txn_dead(msg) {
        tag
    } else if msg.starts_with("transactionGroup: ") {
        // FALLBACK for a text-only evaluator (the typed path is
        // `RejectClass::GroupId`): go `TxGroupMalformedError`.
        PoolErrorTag::GroupId
    } else if msg.starts_with("group size ") && msg.contains(" exceeds maximum ") {
        // FALLBACK, as above: `RejectClass::TooLarge`.
        PoolErrorTag::TooLarge
    } else if msg.starts_with("transaction ") && msg.contains(": malformed: ") {
        // FALLBACK, as above: `RejectClass::NotWell`.
        PoolErrorTag::NotWell
    } else if msg.starts_with("txgroup with ") || msg == "txgroup required fee overflow" {
        // go: `TxGroupMalformedError` with `TxGroupErrorReasonInvalidFee`. Coupled
        // to `algo_validate::fee::check_submitted_group_fees`, whose test
        // `a_low_fee_group_reads_like_gos_check_group_fees` pins the text.
        PoolErrorTag::Fee
    } else if msg.contains("approval program rejected transaction:") {
        PoolErrorTag::TealErr
    } else if msg.contains("approval program rejected transaction") {
        PoolErrorTag::TealReject
    } else if msg.contains(": overspend (account ") {
        // go: `ledgercore.OverspendError` (the algo balance is short)
        PoolErrorTag::Overspend
    } else if msg.contains("underflow on subtracting ") {
        PoolErrorTag::AssetBalance
    } else if algo_error::is_min_balance_error_text(msg) {
        PoolErrorTag::MinBalance
    } else if msg.contains("insufficient balance") {
        PoolErrorTag::Overspend
    } else if msg.contains("does not have space for transaction") {
        PoolErrorTag::NoSpace
    } else {
        PoolErrorTag::EvalGeneric
    }
}

/// go's `bookkeeping.TxnDeadError` text, `txn dead: round R outside of F--L`,
/// is tagged by its `Early` flag, i.e. whether `R < F`.
///
/// Coupled to the two places that produce this text: the pool's expiry
/// pre-check (`pool.rs`, tested by
/// `an_expired_transaction_is_gos_txn_dead_error_and_tagged_txn_dead`) and the
/// evaluator's window check (`participate.rs`, tested by
/// `a_transaction_outside_its_window_is_gos_txn_dead_error`).
fn classify_txn_dead(msg: &str) -> Option<PoolErrorTag> {
    let rest = msg.strip_prefix("txn dead: round ")?;
    let (round, rest) = rest.split_once(" outside of ")?;
    let (first, _last) = rest.split_once("--")?;
    let (round, first): (u64, u64) = (round.parse().ok()?, first.parse().ok()?);
    Some(if round < first {
        PoolErrorTag::TxnEarly
    } else {
        PoolErrorTag::TxnDead
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Issue #1974: go tags a transaction outside its window `txn_early` /
    /// `txn_dead` by the `Early` flag of `bookkeeping.TxnDeadError`; the
    /// Rust message carries the same three numbers.
    #[test]
    fn txn_dead_messages_are_classified_early_or_dead() {
        let typed = |message: &str| PoolError::TxnRejected {
            message: message.to_string(),
            class: algo_error::RejectClass::Other,
            detail: None,
        };
        assert_eq!(
            classify_pool_error(&typed("txn dead: round 3 outside of 500--900")),
            PoolErrorTag::TxnEarly
        );
        assert_eq!(
            classify_pool_error(&typed("txn dead: round 9 outside of 1--2")),
            PoolErrorTag::TxnDead
        );
        assert_eq!(
            classify_pool_error(&PoolError::Evaluator(
                "txn dead: round 9 outside of 1--2".to_string()
            )),
            PoolErrorTag::TxnDead
        );
        // not a window message
        assert_eq!(
            classify_pool_error(&typed("transaction X: something else")),
            PoolErrorTag::EvalGeneric
        );
        // go tags an overspend `overspend`
        assert_eq!(
            classify_pool_error(&typed(
                "transaction T: overspend (account A, data {AccountBaseData:{}}, tried to spend 1uA)"
            )),
            PoolErrorTag::Overspend
        );
        // go tags an insufficient group fee `fee`
        assert_eq!(
            classify_pool_error(&typed(
                "txgroup with 1uA fees is less than 1mA (usage=1.000000 * base=1mA)"
            )),
            PoolErrorTag::Fee
        );
        assert_eq!(
            classify_pool_error(&typed("txgroup required fee overflow")),
            PoolErrorTag::Fee
        );
    }

    /// The tags of go's `ClassifyTxPoolError` (data/pools/errors.go) for the
    /// errors the pool types itself, alone and under the `Remember` frame.
    #[test]
    fn typed_errors_have_the_tags_of_go() {
        use algo_error::{RejectClass, VerifyKind};
        let rejected = |class| PoolError::TxnRejected {
            message: String::new(),
            class,
            detail: None,
        };
        for (err, tag) in [
            (PoolError::NodeCatchingUp, "pending_eval"),
            (
                PoolError::InBlockOnlyField {
                    index: 0,
                    field: "ca",
                },
                "not_well",
            ),
            (
                rejected(RejectClass::Verify(VerifyKind::NotWell)),
                "not_well",
            ),
            (
                rejected(RejectClass::Verify(VerifyKind::GroupId)),
                "groupid",
            ),
            (
                rejected(RejectClass::Verify(VerifyKind::TooLarge)),
                "too_large",
            ),
            (rejected(RejectClass::Verify(VerifyKind::Other)), "eval"),
            (PoolError::EvaluatorRebuildFailed("x".into()), "eval"),
        ] {
            let rebuild = matches!(err, PoolError::EvaluatorRebuildFailed(_));
            assert_eq!(classify_pool_error(&err).to_string(), tag, "{err:?}");
            let framed = PoolError::Remember(Box::new(err));
            assert_eq!(classify_pool_error(&framed).to_string(), tag, "{framed:?}");
            assert_eq!(framed.is_evaluator_rebuild_failed(), rebuild);
            assert!(framed.avm_eval_detail().is_none());
        }
    }

    #[test]
    fn error_string_pending_queue_full() {
        let err = PoolError::PendingQueueFull;
        assert_eq!(
            err.to_string(),
            "TransactionPool.checkPendingQueueSize: transaction pool have reached capacity"
        );
    }

    #[test]
    fn error_string_no_pending_block_evaluator() {
        let err = PoolError::NoPendingBlockEvaluator;
        assert_eq!(
            err.to_string(),
            "TransactionPool.ingest: no pending block evaluator"
        );
    }

    #[test]
    fn error_string_stale_block_assembly_request() {
        let err = PoolError::StaleBlockAssemblyRequest;
        assert_eq!(
            err.to_string(),
            "AssembleBlock: requested block assembly specified a round that is older than current transaction pool round"
        );
    }

    #[test]
    fn error_string_fee_below_threshold() {
        let err = PoolError::FeeBelowThreshold {
            fee: 100,
            fee_threshold: 200,
            fee_per_byte: 2,
            encoded_len: 100,
        };
        assert_eq!(
            err.to_string(),
            "fee 100 below threshold 200 (2 per byte * 100 bytes)"
        );
    }

    #[test]
    fn error_string_fee_matches_go_format() {
        // Mirrors Go: fmt.Sprintf("fee %d below threshold %d (%d per byte * %d bytes)", 500, 1000, 5, 200)
        let err = PoolError::FeeBelowThreshold {
            fee: 500,
            fee_threshold: 1000,
            fee_per_byte: 5,
            encoded_len: 200,
        };
        assert_eq!(
            err.to_string(),
            "fee 500 below threshold 1000 (5 per byte * 200 bytes)"
        );
    }

    #[test]
    fn error_string_pool_shutdown() {
        let err = PoolError::PoolShutdown;
        assert_eq!(err.to_string(), "transaction pool is shutting down");
    }

    #[test]
    fn error_string_remember_wraps_inner() {
        let inner = PoolError::NoPendingBlockEvaluator;
        let err = PoolError::Remember(Box::new(inner));
        assert_eq!(
            err.to_string(),
            "TransactionPool.Remember: TransactionPool.ingest: no pending block evaluator"
        );
    }

    #[test]
    fn error_string_remember_wraps_fee() {
        let inner = PoolError::FeeBelowThreshold {
            fee: 100,
            fee_threshold: 500,
            fee_per_byte: 5,
            encoded_len: 100,
        };
        let err = PoolError::Remember(Box::new(inner));
        assert_eq!(
            err.to_string(),
            "TransactionPool.Remember: fee 100 below threshold 500 (5 per byte * 100 bytes)"
        );
    }

    #[test]
    fn classify_pool_errors() {
        assert_eq!(
            classify_pool_error(&PoolError::PendingQueueFull),
            PoolErrorTag::Cap
        );
        assert_eq!(
            classify_pool_error(&PoolError::NoPendingBlockEvaluator),
            PoolErrorTag::PendingEval
        );
        assert_eq!(
            classify_pool_error(&PoolError::FeeBelowThreshold {
                fee: 0,
                fee_threshold: 0,
                fee_per_byte: 0,
                encoded_len: 0,
            }),
            PoolErrorTag::Fee
        );
    }

    /// go `TestClassifyTxPoolErrorGeneralCoverage` (v5.1.1): every tag of
    /// `TxPoolErrTags` is the classification of some error, bare and wrapped by
    /// `Remember`, and `ALL` stays in step with the table (go's `ElementsMatch`).
    #[test]
    fn classify_pool_error_covers_every_go_tag() {
        use algo_error::RejectClass as RC;
        let typed = |class: RC, message: &str| PoolError::TxnRejected {
            message: message.to_string(),
            class,
            detail: None,
        };
        let digest = Digest([7u8; 32]);
        let cases: Vec<(&str, PoolError, PoolErrorTag)> = vec![
            ("cap", PoolError::PendingQueueFull, PoolErrorTag::Cap),
            (
                "pending_eval",
                PoolError::NoPendingBlockEvaluator,
                PoolErrorTag::PendingEval,
            ),
            (
                "no_space",
                PoolError::Evaluator("block does not have space for transaction".to_string()),
                PoolErrorTag::NoSpace,
            ),
            (
                "fee_escalation",
                PoolError::FeeBelowThreshold {
                    fee: 0,
                    fee_threshold: 0,
                    fee_per_byte: 0,
                    encoded_len: 0,
                },
                PoolErrorTag::Fee,
            ),
            (
                "verify",
                PoolError::VerifyForPendingBlock {
                    round: 0,
                    err: Box::new(PoolError::Evaluator("rejected by logic".to_string())),
                },
                PoolErrorTag::Verify,
            ),
            (
                "txn_dead",
                typed(RC::Other, "txn dead: round 9 outside of 1--2"),
                PoolErrorTag::TxnDead,
            ),
            (
                "txn_early",
                typed(RC::Other, "txn dead: round 3 outside of 500--900"),
                PoolErrorTag::TxnEarly,
            ),
            (
                "txid_ledger",
                PoolError::AlreadyInLedger(digest),
                PoolErrorTag::TxId,
            ),
            (
                "txid_eval",
                typed(RC::TxidInLedger { in_block: true }, "txid"),
                PoolErrorTag::TxIdEval,
            ),
            (
                "lease_ledger",
                typed(RC::LeaseInLedger { in_block: false }, "lease"),
                PoolErrorTag::Lease,
            ),
            (
                "lease_eval",
                typed(RC::LeaseInLedger { in_block: true }, "lease"),
                PoolErrorTag::LeaseEval,
            ),
            (
                "group_too_large",
                typed(RC::TooLarge, "large"),
                PoolErrorTag::TooLarge,
            ),
            (
                "group_invalid_fee",
                typed(
                    RC::Other,
                    "txgroup with 1uA fees is less than 1mA (usage=1.000000 * base=1mA)",
                ),
                PoolErrorTag::Fee,
            ),
            (
                "group_other",
                typed(RC::GroupId, "group"),
                PoolErrorTag::GroupId,
            ),
            (
                "not_well",
                typed(RC::NotWell, "bad txn"),
                PoolErrorTag::NotWell,
            ),
            (
                "overspend",
                typed(RC::Overspend, "overspend"),
                PoolErrorTag::Overspend,
            ),
            (
                "min_balance",
                typed(RC::MinBalance, "min"),
                PoolErrorTag::MinBalance,
            ),
            (
                "asset_balance",
                PoolError::Evaluator(
                    "underflow on subtracting 10 from sender amount 0".to_string(),
                ),
                PoolErrorTag::AssetBalance,
            ),
            (
                "approval_reject",
                typed(RC::TealReject, "rejected"),
                PoolErrorTag::TealReject,
            ),
            (
                "logic_eval",
                typed(RC::TealErr, "logic"),
                PoolErrorTag::TealErr,
            ),
            (
                "eval_panic",
                PoolError::EvalPanic {
                    round: 5,
                    cause: "x".to_string(),
                },
                PoolErrorTag::Panic,
            ),
            (
                "evaluator_corrupted",
                PoolError::EvaluatorCorruptedState,
                PoolErrorTag::Panic,
            ),
            (
                "unknown_error",
                PoolError::Evaluator("unknown".to_string()),
                PoolErrorTag::EvalGeneric,
            ),
        ];
        let mut seen = std::collections::HashSet::new();
        for (name, err, tag) in cases {
            assert_eq!(classify_pool_error(&err), tag, "{name}");
            let wrapped = PoolError::Remember(Box::new(err));
            assert_eq!(classify_pool_error(&wrapped), tag, "{name} wrapped");
            seen.insert(tag);
        }
        let all: std::collections::HashSet<_> = PoolErrorTag::ALL.iter().copied().collect();
        assert_eq!(seen, all, "ALL and the table must stay in sync");
    }

    /// go's `ErrTxPoolVerifyError.Error()` and the recovered-panic errors.
    #[test]
    fn verify_and_panic_errors_display_go_text() {
        let verify = PoolError::VerifyForPendingBlock {
            round: 7,
            err: Box::new(PoolError::Evaluator("rejected by logic".to_string())),
        };
        assert_eq!(
            verify.to_string(),
            "transaction group does not verify for round 7: TransactionPool.ingest: rejected by logic"
        );
        assert_eq!(
            PoolError::EvalPanic {
                round: 5,
                cause: "x".to_string()
            }
            .to_string(),
            "panic while evaluating block for round 5: x"
        );
        assert_eq!(
            PoolError::EvaluatorCorruptedState.to_string(),
            "block evaluator state was corrupted by a previously recovered panic"
        );
    }

    /// Mirrors go's `TestClassifyTxPoolErrorGeneralCoverage`'s
    /// `"no_space"`/`"no_space_wrapped"` cases
    /// (`../go-algorand/data/pools/errors_test.go:51`): go's
    /// `ClassifyTxPoolError` maps `ledgercore.ErrNoSpace` (bare or
    /// `fmt.Errorf`-wrapped) to `TxPoolErrTagNoSpace`. algod-rust's
    /// `PoolError::Evaluator` carries only a message string, so this feeds
    /// `ledgercore.ErrNoSpace.Error()`'s exact text
    /// (`"block does not have space for transaction"`,
    /// `../go-algorand/ledger/ledgercore/error.go:28`) through
    /// `classify_evaluator_message` and confirms the decode path (not the
    /// production call site, which never reaches this branch — see
    /// `classify_evaluator_message`'s doc comment) produces
    /// `PoolErrorTag::NoSpace`, proving the tag's decode-shape genuinely
    /// matches go's rather than being unreachable dead code with no
    /// verified behavior at all.
    #[test]
    fn classify_pool_error_recognizes_no_space_message() {
        let err = PoolError::Evaluator("block does not have space for transaction".to_string());
        assert_eq!(classify_pool_error(&err), PoolErrorTag::NoSpace);

        // Wrapped, the way `fmt.Errorf("...: %w", ledgercore.ErrNoSpace)`
        // would render — substring matching still finds it.
        let wrapped = PoolError::Evaluator(
            "TransactionPool.ingest: block does not have space for transaction".to_string(),
        );
        assert_eq!(classify_pool_error(&wrapped), PoolErrorTag::NoSpace);
    }

    #[test]
    fn classify_remember_delegates_to_inner() {
        let inner = PoolError::PendingQueueFull;
        let err = PoolError::Remember(Box::new(inner));
        assert_eq!(classify_pool_error(&err), PoolErrorTag::Cap);
    }

    #[test]
    fn pool_error_tag_strings_match_go() {
        assert_eq!(PoolErrorTag::Cap.as_str(), "cap");
        assert_eq!(PoolErrorTag::PendingEval.as_str(), "pending_eval");
        assert_eq!(PoolErrorTag::NoSpace.as_str(), "no_space");
        assert_eq!(PoolErrorTag::Fee.as_str(), "fee");
        assert_eq!(PoolErrorTag::TxnDead.as_str(), "txn_dead");
        assert_eq!(PoolErrorTag::TxnEarly.as_str(), "txn_early");
        assert_eq!(PoolErrorTag::TooLarge.as_str(), "too_large");
        assert_eq!(PoolErrorTag::GroupId.as_str(), "groupid");
        assert_eq!(PoolErrorTag::TxId.as_str(), "txid");
        assert_eq!(PoolErrorTag::Lease.as_str(), "lease");
        assert_eq!(PoolErrorTag::TxIdEval.as_str(), "txid_eval");
        assert_eq!(PoolErrorTag::LeaseEval.as_str(), "lease_eval");
        assert_eq!(PoolErrorTag::NotWell.as_str(), "not_well");
        assert_eq!(PoolErrorTag::TealErr.as_str(), "teal_err");
        assert_eq!(PoolErrorTag::TealReject.as_str(), "teal_reject");
        assert_eq!(PoolErrorTag::MinBalance.as_str(), "min_balance");
        assert_eq!(PoolErrorTag::Overspend.as_str(), "overspend");
        assert_eq!(PoolErrorTag::AssetBalance.as_str(), "asset_bal");
        assert_eq!(PoolErrorTag::EvalGeneric.as_str(), "eval");
        assert_eq!(PoolErrorTag::Verify.as_str(), "verify");
        assert_eq!(PoolErrorTag::Panic.as_str(), "panic");
    }

    #[test]
    fn pool_error_tag_all_count() {
        // Go has 21 tags in TxPoolErrTags
        assert_eq!(PoolErrorTag::ALL.len(), 21);
    }

    /// go: `fmt.Errorf("TransactionPool.Remember: %w", err)` around the
    /// evaluator `transaction %v: %w` error, with nothing in between.
    #[test]
    fn remember_of_txn_rejection_displays_go_text_exactly() {
        let inner = PoolError::TxnRejected {
            message: "transaction H6YID47U5WQHWXIVEINCBNIXG7E6CMPKEVPSECLO76JMVYOOKSMQ: cannot close: 1 outstanding assets".to_string(),
            class: algo_error::RejectClass::Other,
            detail: None,
        };
        assert_eq!(
            PoolError::Remember(Box::new(inner)).to_string(),
            "TransactionPool.Remember: transaction H6YID47U5WQHWXIVEINCBNIXG7E6CMPKEVPSECLO76JMVYOOKSMQ: cannot close: 1 outstanding assets"
        );
    }

    /// go's `ClassifyTxPoolError` tags the typed `checkDup` errors by type
    /// and `InBlockEvaluator` (issue #2127).
    #[test]
    fn checkdup_rejections_are_tagged_like_go() {
        let rej = |class| PoolError::TxnRejected {
            message: "transaction X using an overlapping lease".into(),
            class,
            detail: None,
        };
        use algo_error::RejectClass::{LeaseInLedger, TxidInLedger};
        for (class, tag) in [
            (TxidInLedger { in_block: false }, PoolErrorTag::TxId),
            (TxidInLedger { in_block: true }, PoolErrorTag::TxIdEval),
            (LeaseInLedger { in_block: false }, PoolErrorTag::Lease),
            (LeaseInLedger { in_block: true }, PoolErrorTag::LeaseEval),
        ] {
            assert_eq!(classify_pool_error(&rej(class)), tag, "{class:?}");
        }
    }

    /// A framed rejection is tagged exactly as its unframed class: `Framed(
    /// MinBalance)` is `min_balance` whatever the text, `Framed(Other)` reads
    /// the text like `Other` (issue #2133).
    #[test]
    fn framed_rejections_are_tagged_like_their_unframed_class() {
        use algo_error::{FramedKind, RejectClass};
        let rej = |class, message: &str| PoolError::TxnRejected {
            message: message.into(),
            class,
            detail: None,
        };
        assert_eq!(
            classify_pool_error(&rej(
                RejectClass::Framed(FramedKind::MinBalance),
                "anything"
            )),
            PoolErrorTag::MinBalance
        );
        for class in [
            RejectClass::Overspend,
            RejectClass::Framed(FramedKind::Overspend),
        ] {
            assert_eq!(
                classify_pool_error(&rej(class, "anything")),
                PoolErrorTag::Overspend
            );
        }
        let overspend =
            "transaction T: overspend (account A, data {AccountBaseData:{}}, tried to spend 1uA)";
        let by_text = classify_pool_error(&rej(RejectClass::Other, overspend));
        assert_ne!(by_text, PoolErrorTag::EvalGeneric, "the text selects a tag");
        assert_eq!(
            classify_pool_error(&rej(RejectClass::Framed(FramedKind::Other), overspend)),
            by_text
        );
        for class in [
            RejectClass::Framed(FramedKind::MinBalance),
            RejectClass::Framed(FramedKind::Other),
        ] {
            assert!(class.is_framed());
            assert!(!class.unframed().is_framed());
        }
    }

    /// Classification follows the rejection type, not the message text.
    #[test]
    fn txn_rejection_is_classified_by_class_not_message() {
        let rej = |class| PoolError::TxnRejected {
            message: "transaction X: duplicate lease approval program rejected transaction".into(),
            class,
            detail: None,
        };
        assert_eq!(
            classify_pool_error(&rej(algo_error::RejectClass::TealReject)),
            PoolErrorTag::TealReject
        );
        assert_eq!(
            classify_pool_error(&rej(algo_error::RejectClass::TealErr)),
            PoolErrorTag::TealErr
        );
    }

    /// go tags a `MinBalanceError` `min_balance` by type; the text shape is
    /// only the fallback for an error that reaches the pool as a string.
    #[test]
    fn min_balance_is_tagged_by_class_and_by_go_text() {
        let rej = |class, message: &str| PoolError::TxnRejected {
            message: message.into(),
            class,
            detail: None,
        };
        // typed: the text does not matter
        assert_eq!(
            classify_pool_error(&rej(algo_error::RejectClass::MinBalance, "anything")),
            PoolErrorTag::MinBalance
        );
        // untyped: go's text, framed and with a suffix
        let text = "transaction X: account A balance 50 below min 100000 (0 assets), more";
        assert_eq!(
            classify_pool_error(&rej(algo_error::RejectClass::Other, text)),
            PoolErrorTag::MinBalance
        );
        assert_eq!(
            classify_pool_error(&PoolError::Evaluator(text.into())),
            PoolErrorTag::MinBalance
        );
        // the old algod-rust wording is no longer special
        assert_eq!(
            classify_pool_error(&PoolError::Evaluator(
                "account A balance 5 below minimum balance 100000".into()
            )),
            PoolErrorTag::EvalGeneric
        );
    }

    /// Issue #2184: the `TestTransactionGroup` errors are tagged by class, so
    /// rewording the text does not change the tag; the text shape is only the
    /// fallback for an evaluator that reports a plain string.
    #[test]
    fn test_stage_group_errors_are_tagged_by_class_not_text() {
        use algo_error::RejectClass;
        let rej = |class, message: &str| PoolError::TxnRejected {
            message: message.into(),
            class,
            detail: None,
        };
        for (class, tag) in [
            (RejectClass::GroupId, PoolErrorTag::GroupId),
            (RejectClass::TooLarge, PoolErrorTag::TooLarge),
            (RejectClass::NotWell, PoolErrorTag::NotWell),
        ] {
            assert_eq!(classify_pool_error(&rej(class, "reworded entirely")), tag);
        }
        // the class wins over a text that looks like another tag
        assert_eq!(
            classify_pool_error(&rej(
                RejectClass::GroupId,
                "group size 17 exceeds maximum 16"
            )),
            PoolErrorTag::GroupId
        );
        // untyped: go's text is the fallback
        for (text, tag) in [
            (
                "transactionGroup: [0] had zero Group but was submitted in a group of 2",
                PoolErrorTag::GroupId,
            ),
            ("group size 17 exceeds maximum 16", PoolErrorTag::TooLarge),
            (
                "transaction X: malformed: whatever the reason",
                PoolErrorTag::NotWell,
            ),
        ] {
            assert_eq!(
                classify_pool_error(&PoolError::Evaluator(text.into())),
                tag,
                "{text}"
            );
        }
    }
}
