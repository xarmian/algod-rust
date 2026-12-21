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

// State-aware proposal validation for the participating node (issue #1798).
//
// `algo_validate::validate_block` (behind `BlockValidatorBridge`) is
// stateless, so it cannot judge a peer proposal's `FeesCollected`,
// `Proposer` and `ProposerPayout` header fields: those depend on the fee
// sink and proposer balances after the payset. go validates every proposal
// through the ledger evaluator (`validateForPayouts` in `endOfBlock`) before
// voting for it. This wrapper adds that check, against the committed ledger
// state, after the stateless validation. The same evaluation runs go's
// `BlockEvaluator.transaction` prologue on every transaction (issue #2127):
// `Alive`, `checkDup` (a replayed committed txid, a txid repeated in the
// block, or a lease still in force) and the authorizer check.
//
// Liveness: only a genuine `validateForPayouts` or prologue verdict rejects
// a proposal. `Alive` and `checkDup` need no execution, so a pre-pass over
// the whole payset still judges them when the evaluation reaches no verdict.
// The block's own txid / lease duplicates (go's `cow.checkDup`) need not even
// the ledger, so they are judged in every no-verdict case (issue #2129).
// Anything that merely prevents the check from running (ledger busy or not
// yet at the previous round, no scratch rollback available, a payset
// transaction not evaluable here) is waited out within a small bounded
// budget where waiting can help, then falls back to the stateless verdict
// with a warning and a counter, so the new check can never cost the node a
// block go accepts.
//
// Failing open on "no verdict" is a deliberate liveness choice. The residual
// adversarial window it leaves (a proposal that makes the check unevaluable
// and carries a bad payout) is closed by #1803, the validating apply on the
// commit path.
//
// Lock use (issue #1895, follow-up of #1781): the ledger mutex is held only
// for the initial busy / round probe and then once per read by the overlay
// evaluation (`LockedBase`), never across the AVM evaluation of the payset,
// so agreement commits and REST reads are not queued behind a peer proposal.
// A commit that lands mid-evaluation makes the base stale and the check a
// transient no-verdict (retried against the new tip, which then reports the
// round as already final), exactly as the old busy-ledger case.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant};

use algo_agreement::{AgreementError, BlockValidator, ValidatedBlock};
use algo_types::{Block, Round};
use tracing::warn;

use crate::check_dup::Prepass;
use crate::locked_base::LockedBase;
use crate::proposal_eval::evaluate_proposal_check_cancellable;
use crate::shadow_execute::ProposalCheck;
use crate::sqlite::SqliteLedger;
use crate::store_trait::LedgerStore;

/// How long a proposal waits for the ledger (busy, or behind by a round)
/// before falling back to the stateless verdict. Well inside an agreement
/// step deadline.
pub const PAYOUT_CHECK_BUDGET: Duration = Duration::from_millis(1500);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

static FALLBACKS: AtomicU64 = AtomicU64::new(0);

/// Number of proposals accepted on the stateless verdict alone because the
/// proposal check (payouts, transaction validation) could not be evaluated.
/// A test and diagnostic counter only:
/// it is not exported to the node's metrics; the `warn!` emitted on every
/// fallback is the operator-facing signal.
pub fn payout_check_fallbacks() -> u64 {
    FALLBACKS.load(Ordering::Relaxed)
}

/// The block validator the participating node hands to agreement: the
/// stateless [`algo_agreement::BlockValidatorBridge`]
/// (`algo_validate::validate_block`) wrapped in [`PayoutCheckingValidator`]
/// over the committed ledger. This is the one production assembly
/// (`participate.rs`), a function so a test can exercise exactly what the node
/// runs: the stateless validation has no lease check of its own (go has none,
/// issue #2129), so an in-block lease or txid conflict is rejected here, by
/// go's `checkDup` (issue #2127, PR #2128), before the node votes.
pub fn agreement_block_validator(
    genesis_id: String,
    genesis_hash: [u8; 32],
    prev_timestamp: Option<i64>,
    ledger: Arc<Mutex<SqliteLedger>>,
) -> PayoutCheckingValidator<algo_agreement::BlockValidatorBridge> {
    PayoutCheckingValidator::new(
        algo_agreement::BlockValidatorBridge::new(genesis_id, genesis_hash, prev_timestamp),
        ledger,
    )
}

/// [`agreement_block_validator`] sharing the node's verified-transaction
/// cache, so the transactions of a proposal that the pool already verified
/// are not verified again (go: `ledger/eval` `GetUnverifiedTransactionGroups`,
/// issue #2344).
pub fn agreement_block_validator_with_cache(
    genesis_id: String,
    genesis_hash: [u8; 32],
    prev_timestamp: Option<i64>,
    ledger: Arc<Mutex<SqliteLedger>>,
    verified_txn_cache: Arc<algo_validate::VerifiedTransactionCache>,
) -> PayoutCheckingValidator<algo_agreement::BlockValidatorBridge> {
    PayoutCheckingValidator::new(
        algo_agreement::BlockValidatorBridge::new(genesis_id, genesis_hash, prev_timestamp)
            .with_verified_txn_cache(verified_txn_cache),
        ledger,
    )
}

/// Wraps a stateless [`BlockValidator`] with go's `validateForPayouts`
/// evaluated on a rolled-back scratch apply over the ledger.
pub struct PayoutCheckingValidator<V: BlockValidator> {
    inner: V,
    ledger: Arc<Mutex<SqliteLedger>>,
    budget: Duration,
    /// Proposals THIS validator accepted on the stateless verdict alone (the
    /// process-wide [`payout_check_fallbacks`] sums every validator's, so a
    /// test that asserts on a delta must read its own validator's counter).
    fallbacks: AtomicU64,
}

enum Attempt {
    /// A genuine verdict: `Err` carries the `validateForPayouts` message.
    Verdict(Result<(), String>),
    /// No verdict; `retry` says whether waiting may help.
    NoVerdict { reason: String, retry: bool },
}

impl<V: BlockValidator> PayoutCheckingValidator<V> {
    pub fn new(inner: V, ledger: Arc<Mutex<SqliteLedger>>) -> Self {
        Self::with_budget(inner, ledger, PAYOUT_CHECK_BUDGET)
    }

    pub fn with_budget(inner: V, ledger: Arc<Mutex<SqliteLedger>>, budget: Duration) -> Self {
        Self {
            inner,
            ledger,
            budget,
            fallbacks: AtomicU64::new(0),
        }
    }

    /// Number of proposals this validator accepted on the stateless verdict
    /// alone because the proposal check could not be evaluated.
    pub fn fallbacks(&self) -> u64 {
        self.fallbacks.load(Ordering::Relaxed)
    }

    fn attempt(&self, block: &Block, cancelled: &Arc<AtomicBool>) -> Attempt {
        let ledger = match self.ledger.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::WouldBlock) => {
                return Attempt::NoVerdict {
                    reason: "ledger busy".into(),
                    retry: true,
                }
            }
            Err(TryLockError::Poisoned(_)) => {
                return Attempt::NoVerdict {
                    reason: "ledger lock poisoned".into(),
                    retry: false,
                }
            }
        };
        let current = ledger.current_round().0;
        if block.round.0 <= current {
            // Already final: a round at or below the committed one is
            // settled (its certified block is in the ledger), so there is no
            // pre-block state left to judge this proposal against and
            // nothing it could still change.
            return Attempt::Verdict(Ok(()));
        }
        if block.round.0 > current + 1 {
            return Attempt::NoVerdict {
                reason: format!(
                    "ledger at round {current} is behind the proposal for round {}",
                    block.round.0
                ),
                retry: true,
            };
        }
        // Probe done: release the mutex, the evaluation takes it per read.
        drop(ledger);
        let base = LockedBase::new(&self.ledger, Round(block.round.0 - 1));
        let check = evaluate_proposal_check_cancellable(&base, block, cancelled);
        if base.is_poisoned() {
            return Attempt::NoVerdict {
                reason: "ledger lock poisoned".into(),
                retry: false,
            };
        }
        match check {
            ProposalCheck::Valid => Attempt::Verdict(Ok(())),
            ProposalCheck::Violation { kind, message } => {
                // A peer can send any number of such proposals: logged at
                // debug only, like agreement's own proposal rejections.
                tracing::debug!(
                    round = block.round.0,
                    %kind,
                    %message,
                    "proposal rejected by go's Ledger.Validate checks"
                );
                Attempt::Verdict(Err(message))
            }
            ProposalCheck::NoVerdict { reason, transient } => Attempt::NoVerdict {
                reason,
                retry: transient,
            },
        }
    }

    /// [`crate::check_dup::prologue_prepass`] against the ledger, when it is
    /// free right now and at the proposal's parent round. Never waits: the
    /// budget is spent, so a busy (or poisoned) ledger is
    /// [`Prepass::CouldNotRun`]. The pre-pass runs no AVM (txid hashing and
    /// txtail reads), so holding the mutex for it is short.
    fn prologue_prepass(&self, block: &Block) -> Prepass {
        let ledger = match self.ledger.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::WouldBlock) => return Prepass::CouldNotRun("ledger busy".into()),
            Err(TryLockError::Poisoned(_)) => {
                return Prepass::CouldNotRun("ledger lock poisoned".into())
            }
        };
        let current = ledger.current_round().0;
        if current.checked_add(1) != Some(block.round.0) {
            return Prepass::CouldNotRun(format!(
                "ledger at round {current} is not the parent of round {}",
                block.round.0
            ));
        }
        crate::check_dup::prologue_prepass(&*ledger, block)
    }

    /// The last resort before accepting on the stateless verdict: the
    /// ledger-backed pre-pass, and only when it could not run, the block-only
    /// one (the ledger-backed pre-pass already scans the block's own
    /// duplicates). `Some`: go's rejection. When neither could run the accept
    /// is logged at `warn` (rate-limited) with both reasons.
    fn last_resort_prepass(&self, block: &Block) -> Option<String> {
        let ledger_reason = match self.prologue_prepass(block) {
            Prepass::Violation(message) => return Some(message),
            Prepass::Clean => return None,
            Prepass::CouldNotRun(reason) => reason,
        };
        match crate::check_dup::block_dups_prepass(block) {
            Prepass::Violation(message) => Some(message),
            Prepass::Clean => None,
            Prepass::CouldNotRun(reason) => {
                warn_prepass_unavailable(block.round.0, &ledger_reason, &reason);
                None
            }
        }
    }
}

/// Minimum spacing of the "no pre-pass could run" warning (a peer can make
/// every proposal unevaluable).
const PREPASS_WARN_INTERVAL: Duration = Duration::from_secs(10);

static LAST_PREPASS_WARN: Mutex<Option<Instant>> = Mutex::new(None);

fn warn_prepass_unavailable(round: u64, ledger_reason: &str, block_reason: &str) {
    let now = Instant::now();
    let Ok(mut last) = LAST_PREPASS_WARN.lock() else {
        return;
    };
    if last.is_some_and(|at| now.duration_since(at) < PREPASS_WARN_INTERVAL) {
        return;
    }
    *last = Some(now);
    warn!(
        round,
        %ledger_reason,
        %block_reason,
        "no prologue pre-pass could run for the proposal (go's Alive / checkDup are not judged); accepting on the stateless verdict"
    );
}

impl<V: BlockValidator> BlockValidator for PayoutCheckingValidator<V> {
    fn validate(&self, block: &Block) -> Result<Box<dyn ValidatedBlock>, AgreementError> {
        self.validate_cancellable(block, &Arc::default())
    }

    fn validate_cancellable(
        &self,
        block: &Block,
        cancelled: &Arc<AtomicBool>,
    ) -> Result<Box<dyn ValidatedBlock>, AgreementError> {
        let validated = self.inner.validate_cancellable(block, cancelled)?;
        let deadline = Instant::now() + self.budget;
        loop {
            match self.attempt(block, cancelled) {
                Attempt::Verdict(Ok(())) => return Ok(validated),
                Attempt::Verdict(Err(violation)) => {
                    return Err(AgreementError::ValidationFailed(violation))
                }
                // Nobody wants the verdict any more: neither wait for the
                // ledger nor fall back.
                Attempt::NoVerdict { .. } if cancelled.load(Ordering::Acquire) => {
                    return Err(AgreementError::Other("context canceled".into()))
                }
                Attempt::NoVerdict { reason, retry } => {
                    if retry && Instant::now() < deadline {
                        std::thread::sleep(POLL_INTERVAL);
                        continue;
                    }
                    // Last resort before accepting: go's `Alive` / `checkDup`
                    // over the whole payset need no execution, so they still
                    // reach a verdict if the ledger is free now, without
                    // waiting for it.
                    // When the ledger itself is unavailable (busy, behind,
                    // poisoned) the block's own duplicates (a txid or a
                    // (sender, lease) repeated in the block, in a group or
                    // across groups) still need no ledger (issue #2129).
                    if let Some(violation) = self.last_resort_prepass(block) {
                        tracing::debug!(
                            round = block.round.0,
                            %violation,
                            "proposal rejected by go's Ledger.Validate checks (prologue pre-pass)"
                        );
                        return Err(AgreementError::ValidationFailed(violation));
                    }
                    self.fallbacks.fetch_add(1, Ordering::Relaxed);
                    FALLBACKS.fetch_add(1, Ordering::Relaxed);
                    warn!(
                        round = block.round.0,
                        %reason,
                        "proposal check (payouts, transaction validation) could not be evaluated; accepting on the stateless verdict"
                    );
                    return Ok(validated);
                }
            }
        }
    }

    fn set_prev_timestamp(&self, ts: i64) {
        self.inner.set_prev_timestamp(ts);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shadow_execute::scratch_proposal_check;
    use algo_agreement::StubBlockValidator;
    use algo_types::consensus::CONSENSUS_V41;
    use algo_types::{Address, Round};

    /// An empty V41 proposal for `round`: payouts enabled, no fees, no bonus,
    /// so the allowance is 0 and any payout is over it.
    fn proposal(round: u64, payout: u64) -> Block {
        Block {
            round: Round(round),
            current_protocol: CONSENSUS_V41.to_string(),
            proposer: Address([9u8; 32]),
            proposer_payout: payout,
            fee_sink: Address([3u8; 32]),
            ..Block::default()
        }
    }

    fn ledger_at(round: u64) -> Arc<Mutex<SqliteLedger>> {
        let mut l = crate::apply::pool_fixtures::funded_sqlite_ledger();
        l.set_current_round(Round(round));
        Arc::new(Mutex::new(l))
    }

    fn validator(
        ledger: &Arc<Mutex<SqliteLedger>>,
        budget: Duration,
    ) -> PayoutCheckingValidator<StubBlockValidator> {
        PayoutCheckingValidator::with_budget(
            StubBlockValidator::accepting(),
            ledger.clone(),
            budget,
        )
    }

    #[test]
    fn genuine_verdict_rejects_and_valid_payout_passes() {
        let ledger = ledger_at(0);
        let v = validator(&ledger, Duration::from_millis(200));
        let err = v.validate(&proposal(1, 5)).err().expect("over allowance");
        assert!(err.to_string().contains("5 payout, 0 is allowed"), "{err}");
        v.validate(&proposal(1, 0)).map(|_| ()).expect("payout 0");
    }

    /// go's `Ledger.Validate(ctx, ...)` returns `ctx.Err()` once the context is
    /// cancelled (issue #2806): a cancelled validation neither waits for a busy
    /// ledger nor accepts on the stateless verdict.
    #[test]
    fn a_cancelled_validation_stops_waiting_for_the_ledger() {
        let ledger = ledger_at(0);
        let v = validator(&ledger, Duration::from_secs(600));
        let cancelled = Arc::new(AtomicBool::new(false));
        let busy = ledger.lock().unwrap();
        std::thread::scope(|s| {
            let run = s.spawn(|| {
                v.validate_cancellable(&proposal(1, 0), &cancelled)
                    .map(|_| ())
            });
            std::thread::sleep(Duration::from_millis(50));
            assert!(!run.is_finished(), "it waits for the ledger");
            cancelled.store(true, Ordering::Release);
            let err = run.join().unwrap().unwrap_err();
            assert_eq!(err.to_string(), "context canceled");
        });
        drop(busy);
        assert_eq!(v.fallbacks(), 0);
    }

    /// go's `eval.Eval` checks its context between transaction groups.
    #[test]
    fn a_cancelled_evaluation_stops_before_the_next_group() {
        let ledger = ledger_at(0);
        let mut block = proposal(1, 0);
        block.payset = vec![Default::default()];
        let base = LockedBase::new(&ledger, Round(0));
        let run =
            |cancelled| evaluate_proposal_check_cancellable(&base, &block, &Arc::new(cancelled));
        let reason = |check| match check {
            ProposalCheck::NoVerdict { reason, .. } => reason,
            _ => String::new(),
        };
        let stopped = reason(run(AtomicBool::new(true)));
        assert!(stopped.contains("context canceled"), "{stopped}");
        let ran = reason(run(AtomicBool::new(false)));
        assert!(!ran.contains("context canceled"), "{ran}");
    }

    /// An open lease journal makes the locked scratch apply refuse to roll
    /// back (a `NoVerdict`, accepted on the stateless result). The overlay
    /// evaluation (issue #1895) never writes to the live connection, so it
    /// needs no rollback and still reaches the genuine verdict: a payout that
    /// is over the allowance is rejected, a valid one passes.
    #[test]
    fn open_lease_journal_does_not_stop_the_overlay_check() {
        let ledger = ledger_at(0);
        let _leaked = ledger.lock().unwrap().save_scratch_state().expect("open");
        let v = validator(&ledger, Duration::from_millis(100));
        let err = v.validate(&proposal(1, 5)).err().expect("over allowance");
        assert!(err.to_string().contains("5 payout, 0 is allowed"), "{err}");
        v.validate(&proposal(1, 0)).map(|_| ()).expect("payout 0");
        // This validator's own counter: the process-wide one moves whenever a
        // neighbouring test falls back (issue #2233).
        assert_eq!(v.fallbacks(), 0);
    }

    /// Issue #2233: a fallback in ANOTHER validator (here, deterministically
    /// between the two reads, as a parallel test would) moves neither this
    /// validator's counter nor an assertion on it.
    #[test]
    fn another_validators_fallback_does_not_move_this_validators_counter() {
        let ledger = ledger_at(0);
        let quiet = validator(&ledger, Duration::from_millis(100));
        let before = quiet.fallbacks();
        let other_ledger = ledger_at(0);
        let noisy = validator(&other_ledger, Duration::from_millis(60));
        noisy
            .validate(&proposal(5, 5))
            .map(|_| ())
            .expect("fallback");
        assert_eq!(noisy.fallbacks(), 1);
        assert_eq!(quiet.fallbacks(), before, "an instance counter is isolated");
        assert!(
            payout_check_fallbacks() >= 1,
            "the process-wide sum still counts it"
        );
    }

    /// A proposal for a round past the next one waits for the ledger to reach
    /// round - 1 and is then judged (and rejected here), rather than failing.
    #[test]
    fn lagging_ledger_is_waited_for_then_judged() {
        let ledger = ledger_at(0);
        let advancer = {
            let ledger = ledger.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                ledger.lock().unwrap().set_current_round(Round(1));
            })
        };
        let v = validator(&ledger, Duration::from_secs(5));
        let err = v
            .validate(&proposal(2, 5))
            .err()
            .expect("judged after wait");
        assert!(err.to_string().contains("is allowed"), "{err}");
        advancer.join().unwrap();
    }

    /// If the ledger never catches up within the budget the stateless verdict
    /// stands.
    #[test]
    fn ledger_that_never_catches_up_falls_back() {
        let ledger = ledger_at(0);
        let v = validator(&ledger, Duration::from_millis(60));
        v.validate(&proposal(5, 5)).map(|_| ()).expect("fallback");
        assert_eq!(v.fallbacks(), 1);
    }

    /// A round at or below the committed one is already final.
    #[test]
    fn already_committed_round_passes() {
        let ledger = ledger_at(3);
        let v = validator(&ledger, Duration::from_millis(60));
        v.validate(&proposal(3, 5)).map(|_| ()).expect("final");
    }

    /// A busy ledger is waited for within the budget.
    #[test]
    fn busy_ledger_is_waited_for() {
        let ledger = ledger_at(0);
        let holder = {
            let ledger = ledger.clone();
            std::thread::spawn(move || {
                let _g = ledger.lock().unwrap();
                std::thread::sleep(Duration::from_millis(150));
            })
        };
        std::thread::sleep(Duration::from_millis(30));
        let v = validator(&ledger, Duration::from_secs(5));
        let err = v
            .validate(&proposal(1, 5))
            .err()
            .expect("judged after wait");
        assert!(err.to_string().contains("is allowed"), "{err}");
        holder.join().unwrap();
    }

    /// go `WithProposer`: before payouts are enabled the proposer stays unset,
    /// so a block finished by agreement still passes `validateForPayouts`
    /// (which rejects a proposer when payouts are disabled).
    #[test]
    fn finished_block_on_a_pre_payouts_protocol_passes_validation() {
        use algo_agreement::{PoolUnfinishedBlock, Seed, UnfinishedBlock};
        let ledger = ledger_at(0);
        let v = validator(&ledger, Duration::from_millis(200));
        let template = Block {
            round: Round(1),
            current_protocol: algo_types::consensus::CONSENSUS_V38.to_string(),
            fee_sink: Address([3u8; 32]),
            ..Block::default()
        };
        let finished =
            PoolUnfinishedBlock::new(template).finish_block(Seed([7; 32]), Address([9; 32]), true);
        assert_eq!(finished.proposer, Address::ZERO);
        v.validate(&finished)
            .map(|_| ())
            .expect("pre-payouts finished block must validate");

        // With payouts enabled the proposer is set and the block validates.
        let template = Block {
            round: Round(1),
            current_protocol: CONSENSUS_V41.to_string(),
            fee_sink: Address([3u8; 32]),
            ..Block::default()
        };
        let finished =
            PoolUnfinishedBlock::new(template).finish_block(Seed([7; 32]), Address([9; 32]), true);
        assert_eq!(finished.proposer, Address([9; 32]));
        v.validate(&finished)
            .map(|_| ())
            .expect("payouts-enabled finished block must validate");
    }

    /// A payout verdict is a typed rejection, never a "no verdict" fallback.
    #[test]
    fn payout_violation_is_classified_as_a_verdict() {
        let ledger = ledger_at(0);
        let mut l = ledger.lock().unwrap();
        match scratch_proposal_check(&mut *l, &proposal(1, 5)) {
            ProposalCheck::Violation { kind, message: m } => {
                assert_eq!(kind, crate::shadow_execute::ViolationKind::Payouts);
                assert!(m.contains("is allowed"), "{m}")
            }
            other => panic!("expected a violation, got {other:?}"),
        }
    }
}
