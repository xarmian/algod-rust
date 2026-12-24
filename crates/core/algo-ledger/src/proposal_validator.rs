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

// The validation of a proposal, as go's `Ledger.Validate` does it: what needs
// no ledger (`algo_validate::validate_block`, behind `BlockValidatorBridge`),
// then the evaluation of the block against the committed ledger
// (`proposal_eval::evaluate_proposal_check`). A block that was not evaluated
// is never accepted: go rejects one that it cannot evaluate, and here a ledger
// that is busy, or not yet at the previous round, is waited for until nobody
// wants the answer any more.
//
// Lock use (issue #1895, follow-up of #1781): the ledger mutex is held only
// for the initial round probe and then once per read by the overlay evaluation
// (`LockedBase`), never across the AVM evaluation of the payset, so agreement
// commits and REST reads are not queued behind a peer proposal.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::Duration;

use algo_agreement::{AgreementError, BlockValidator, ValidatedBlock};
use algo_types::{Block, Round};

use crate::avm_context::LedgerHeaders;
use crate::locked_base::LockedBase;
use crate::proposal_eval::evaluate_proposal_check_cancellable;
use crate::shadow_execute::ProposalCheck;
use crate::sqlite::SqliteLedger;
use crate::store_trait::LedgerStore;
use crate::txn_group_delta_tracer::TracedEval;

const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// The block validator the participating node hands to agreement: the
/// stateless [`algo_agreement::BlockValidatorBridge`]
/// (`algo_validate::validate_block`) wrapped in [`LedgerValidator`] over the
/// committed ledger. This is the one production assembly (`participate.rs`), a
/// function so a test can exercise exactly what the node runs.
///
/// It shares the node's verified-transaction cache, so the transactions of a
/// proposal that the pool already verified are not verified again (go:
/// `ledger/eval` `GetUnverifiedTransactionGroups`, issue #2344).
pub fn agreement_block_validator_with_cache(
    genesis_id: String,
    genesis_hash: [u8; 32],
    prev_timestamp: Option<i64>,
    ledger: Arc<Mutex<SqliteLedger>>,
    verified_txn_cache: Arc<algo_validate::VerifiedTransactionCache>,
) -> LedgerValidator<algo_agreement::BlockValidatorBridge> {
    LedgerValidator::new(
        algo_agreement::BlockValidatorBridge::new(genesis_id, genesis_hash, prev_timestamp)
            .with_verified_txn_cache(verified_txn_cache)
            .with_headers(Arc::new(LedgerHeaders(ledger.clone()))),
        ledger,
    )
}

/// Wraps a stateless [`BlockValidator`] with the evaluation of the block
/// against the ledger.
pub struct LedgerValidator<V: BlockValidator> {
    inner: V,
    ledger: Arc<Mutex<SqliteLedger>>,
}

impl<V: BlockValidator> LedgerValidator<V> {
    pub fn new(inner: V, ledger: Arc<Mutex<SqliteLedger>>) -> Self {
        Self { inner, ledger }
    }

    fn keeps_group_deltas(&self) -> bool {
        let ledger = self.ledger.lock();
        ledger.is_ok_and(|ledger| ledger.group_delta_tracer().is_some())
    }

    /// The round before `round` once the ledger is there, `None` while it is
    /// busy or behind.
    fn previous(&self, round: u64) -> Option<Result<Round, String>> {
        let latest = match self.ledger.try_lock() {
            Ok(ledger) => ledger.current_round().0,
            Err(TryLockError::WouldBlock) => return None,
            Err(TryLockError::Poisoned(_)) => return Some(Err("ledger lock poisoned".into())),
        };
        if round <= latest {
            // go's `ErrNonSequentialBlockEval`.
            return Some(Err(format!(
                "block evaluation for round {round} requires sequential evaluation while the latest round is {latest}"
            )));
        }
        (round == latest + 1).then_some(Ok(Round(latest)))
    }

    /// go's verdict, or `None` while the ledger is busy or behind the block.
    fn attempt(&self, block: &Block, cancelled: &Arc<AtomicBool>) -> Option<Result<(), String>> {
        let round = block.round.0;
        let previous = match self.previous(round)? {
            Ok(previous) => previous,
            Err(e) => return Some(Err(e)),
        };
        let base = LockedBase::new(&self.ledger, previous);
        let tracer = self.ledger.try_lock().ok()?.group_delta_tracer().cloned();
        let mut traced = tracer.map(|tracer| TracedEval::of_block(tracer, block));
        let check = evaluate_proposal_check_cancellable(&base, block, cancelled, traced.as_mut());
        if base.is_poisoned() {
            return Some(Err("ledger lock poisoned".into()));
        }
        match check {
            ProposalCheck::Valid => Some(Ok(())),
            ProposalCheck::Violation(message) => {
                // A peer can send any number of such proposals: logged at
                // debug only, like agreement's own proposal rejections.
                tracing::debug!(round, %message, "proposal rejected by the ledger");
                Some(Err(message))
            }
            ProposalCheck::NoVerdict(_) => None,
        }
    }
}

/// Asks `poll` until it has an answer or nobody wants it any more.
fn wait_for<T>(
    cancelled: &AtomicBool,
    poll: impl Fn() -> Option<Result<T, String>>,
) -> Result<T, AgreementError> {
    loop {
        match poll() {
            Some(answer) => return answer.map_err(AgreementError::ValidationFailed),
            None if cancelled.load(Ordering::Acquire) => {
                return Err(AgreementError::Other("context canceled".into()))
            }
            None => std::thread::sleep(POLL_INTERVAL),
        }
    }
}

impl<V: BlockValidator> BlockValidator for LedgerValidator<V> {
    fn validate(&self, block: &Block) -> Result<Box<dyn ValidatedBlock>, AgreementError> {
        self.validate_cancellable(block, &Arc::default())
    }

    fn validate_cancellable(
        &self,
        block: &Block,
        cancelled: &Arc<AtomicBool>,
    ) -> Result<Box<dyn ValidatedBlock>, AgreementError> {
        // LogicSigs may read the previous block, so it has to be there first.
        wait_for(cancelled, || self.previous(block.round.0))?;
        let validated = self.inner.validate_cancellable(block, cancelled);
        if validated.is_err() && self.keeps_group_deltas() {
            // go finds most of that once it has evaluated the groups, whose
            // deltas it keeps then.
            let _ = wait_for(cancelled, || self.attempt(block, cancelled));
        }
        let validated = validated?;
        wait_for(cancelled, || self.attempt(block, cancelled))?;
        Ok(validated)
    }

    fn set_prev_timestamp(&self, ts: i64) {
        self.inner.set_prev_timestamp(ts);
    }
}
