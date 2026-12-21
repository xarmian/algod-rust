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

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use algo_avm::eval::{
    run_approval_program, run_approval_program_with_tracer, run_clear_state_program_pooled,
    run_clear_state_program_with_tracer_pooled,
};
use algo_avm::group::GroupBudget;
use algo_avm::tracer::EvalTracer;
use algo_error::AlgoError;
use algo_types::consensus::{consensus_params_for_version, ConsensusParams};
use algo_types::{
    AccountStatus, Address, AppLocalState, AppParams, AssetHolding, AssetParams, AssetParamsRecord,
    Block, Round, SignedTransaction, TealValue,
};
use sha2::{Digest, Sha512_256};

use crate::avm_context::LedgerAvmContext;
use crate::eval_compare::{
    compare_eval_delta, EvalDeltaMismatchDetail, EvalDeltaStats, MismatchCategory,
};
use crate::eval_delta::{apply_eval_delta, parse_eval_delta};
use crate::rewards::apply_rewards;

/// Box-modification deltas accumulated during a block apply, keyed by the
/// raw KV-store key bytes (`make_box_key`). See [`apply_block_with_delta_mode`]
/// and [`crate::state_delta::StateDelta::kv_mods`] (issue #570).
pub type KvModsMap = std::collections::HashMap<Vec<u8>, crate::state_delta::KvValueDelta>;

/// Results of applying a transaction, capturing all side-effect data.
///
/// Mirrors go-algorand's `transactions.ApplyData`. Returned from
/// `apply_transaction_inner` so callers (especially the simulation engine)
/// can capture execution results without re-reading state.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ApplyData {
    /// Closing amount for payment transactions.
    pub closing_amount: u64,
    /// Closing amount for asset transfer transactions.
    pub asset_closing_amount: u64,
    /// Rewards applied to sender.
    pub sender_rewards: u64,
    /// Rewards applied to receiver.
    pub receiver_rewards: u64,
    /// Rewards applied to close-to address.
    pub close_rewards: u64,
    /// Created/configured asset ID (from acfg creates).
    pub config_asset: u64,
    /// Created application ID (from appl creates).
    pub application_id: u64,
    /// The application ID the transaction counter derives for an `appl`
    /// create (`counter + 1`), independent of the block's recorded `apid`
    /// that [`Self::application_id`] prefers when replaying. Only set in
    /// [`ApplyMode::Execute`]; read by the shadow-execute diagnostic so a
    /// recorded-vs-derived disagreement is not hidden.
    pub derived_application_id: u64,
    /// Eval delta (opaque msgpack, contains state changes, logs, inner txns).
    pub eval_delta: Option<rmpv::Value>,
}

/// Determines whether the ledger replays recorded block data or actively
/// executes AVM programs to produce results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyMode {
    /// Use recorded EvalDelta from block data (backward compatible).
    Replay,
    /// Run AVM programs to produce results.
    Execute,
}

/// Context derived from the block header, passed to transaction application.
pub struct ApplyContext {
    pub rewards_level: u64,
    pub fee_sink: Address,
    pub round: u64,
    /// Controls whether EvalDeltas come from block data or AVM execution.
    pub mode: ApplyMode,
    /// Whether to run end-of-block participation validation checks.
    ///
    /// Mirrors go-algorand's `eval.validate`. When true, validates that
    /// expired/absent accounts in the block header are correct (duplicate
    /// checks, vote key checks, etc.). When false (replay/catchup), only
    /// the apply-side state transitions run.
    pub validate: bool,
    /// The caller tracks the block's leases itself (simulate's
    /// [`crate::check_dup::BlockDups`]): apply then does not record them in
    /// the store's lease table, which no snapshot restores, so a simulated
    /// lease would outlive the simulation. Apply never checks leases; go
    /// checks them only in `checkDup` ([`Self::checkdup`]).
    pub caller_tracks_leases: bool,
    /// go `BlockEvaluator.transaction`'s `Alive` and `checkDup` for a block
    /// evaluated with `Validate: true` (issue #2127): set by
    /// [`apply_block_impl_probe`] when the apply validates (or a probe asks
    /// for it: the proposal check, block generation), `None` otherwise. See
    /// [`txn_prologue`].
    pub checkdup: Option<RefCell<crate::check_dup::BlockCheckDup>>,
    /// Mirrors go `roundCowState.generate` (`ledger/eval/cow.go`): true while
    /// generating a block (pool admission, block assembly, simulation), false
    /// while validating one. Policies that must never affect validation
    /// consult it; see [`check_close_min_balance`].
    pub generate: bool,
    /// Latest confirmed timestamp (for AVM context).
    pub latest_timestamp: u64,
    /// Genesis hash (for AVM context).
    pub genesis_hash: [u8; 32],
    /// Running transaction counter for creatable ID generation.
    ///
    /// Mirrors go-algorand's `roundCowState.Counter()`. Starts at the
    /// previous block's `TxnCounter` and is incremented for each top-level
    /// and inner transaction. Used to seed `LedgerAvmContext::txn_counter`
    /// so that inner `acfg`/`appl` creates derive globally unique IDs.
    ///
    /// Uses `Cell` for interior mutability — the context is shared via `&`
    /// across all transactions in a block.
    pub txn_counter: Cell<u64>,
    /// Fees collected by this apply (issue #1908): go's
    /// `roundCowState.feesCollected`, which the header's `FeesCollected` must
    /// equal. Every paid fee adds to it -- top-level AND inner-transaction
    /// fees (`takeFee`, `ledger/eval/applications.go` `Perform`) -- except fees
    /// whose sender is the fee sink (no net algos reach the sink). A failed
    /// group / ClearState program discards what it added, as go drops the
    /// child cow.
    pub fees_collected: Cell<u64>,
    /// The ledger's `StateProofNextRound` as this block's transactions
    /// advance it (issue #1791).
    ///
    /// Mirrors go's `roundCowState.GetStateProofNextRound` /
    /// `SetStateProofNextRound` (`ledger/eval/cow.go`): an applied state
    /// proof transaction moves it to `lastAttestedRound + StateProofInterval`
    /// (`ledger/apply/stateproof.go:73`), and `endOfBlock` writes the final
    /// value into the header's `StateProofTracking`.
    ///
    /// Lazy, starts at `0` = "no state proof applied, nothing derived yet":
    /// the first applied state proof (or the end-of-block validation) seeds it
    /// from the previous header with go's `startEvaluator` initialization
    /// (`eval.go:766-782`), see [`expected_state_proof_next`]. A block without
    /// a state proof that is not being validated never touches the store for
    /// it, and a `0` after an Execute pass means "keep the template value".
    pub state_proof_next: Cell<u64>,
    /// The previous round's header, read at most once per context (state proof
    /// application and end-of-block validation share it). The outer `None` =
    /// not looked up yet; the inner `None` = the store has no such header.
    pub prev_header: RefCell<Option<Option<Rc<algo_types::BlockHeader>>>>,
    /// Fee credit available to inner transactions from outer group overpayment.
    ///
    /// Mirrors go-algorand's `EvalParams.FeeCredit`. Computed per group as
    /// `total_fees_paid - (MinTxnFee * num_non_stpf_txns)`. Inner transactions
    /// that set fee=0 draw from this credit; overpayment by inner txns adds
    /// back to it. Shared across all app calls in a group.
    pub fee_credit: Cell<u64>,
    /// Fractional microAlgo residue (1e-12 precision) left over from the
    /// group's fee round-ups so far but not yet consumed.
    ///
    /// Mirrors go-algorand's `EvalParams.feeResidue` (`data/transactions/
    /// logic/eval.go`, PR #6650): seeded per top-level group by
    /// `compute_group_fee_credit_and_residue` alongside `fee_credit`, then
    /// threaded into `LedgerAvmContext::fee_residue` for the group's app
    /// calls so nested inner-txn groups round their aggregate fee up only
    /// once, not once per group. Shared across all app calls in a group,
    /// same as `fee_credit`.
    pub fee_residue: Cell<u64>,
    /// Current transaction index within the block (for mismatch reporting).
    pub txn_index: Cell<usize>,
    /// Consensus parameters for the current protocol version.
    pub consensus: ConsensusParams,
    /// Simulation-only AVM evaluation overrides (log limits,
    /// unnamed-resource tracking). Defaults leave consensus behaviour
    /// unchanged.
    pub avm_overrides: AvmEvalOverrides,
    /// Side channel for the partial EvalDelta of a top-level `appl` call that
    /// was rejected or errored during execution.
    ///
    /// `apply_appl` sets this immediately before returning `Err` for a
    /// rejected/erroring approval program, carrying whatever global/local
    /// state, logs, and inner transactions the AVM had already accumulated
    /// (see `algo_avm::eval::run_approval_program`'s error-preservation, and
    /// go-algorand's `evalTracer.saveEvalDelta` — `tracer.go:263`). The
    /// transaction still fails and its state changes are rolled back
    /// (nothing here is ever applied to the ledger); this exists purely so
    /// callers that need failure visibility (the simulation engine) can
    /// surface the partial delta in `TxnResult.apply_data` instead of `None`.
    ///
    /// Uses `Cell` for the same reason as `fee_credit`/`txn_counter`: the
    /// context is shared via `&` across the call chain. Consumed with
    /// `.take()` by the caller so a stale value never leaks into an
    /// unrelated later transaction.
    pub failed_eval_delta: Cell<Option<rmpv::Value>>,
    /// Shared per-round box-modification recorder for `StateDelta.kv_mods`
    /// (issue #570). Only set (by [`apply_block_with_delta_mode`]) when the
    /// caller runs in [`ApplyMode::Execute`] and wants box deltas back —
    /// `Replay` mode never mutates box storage (box mutations only happen
    /// inside AVM execution), so there is nothing to record there.
    pub kv_mods_recorder: Option<crate::avm_context::KvModsRecorder>,
    /// This apply's own top-level AVM time accumulator (issue #1815). Both
    /// the approval and the ClearState call sites time into it through
    /// `follow_timing::AvmTimer`; the apply entry point publishes the total
    /// to the active `follow_timing::FollowScope` when the apply ends.
    pub avm_timing: crate::follow_timing::AvmTiming,
}

/// AVM evaluation overrides applied by the simulation engine.
///
/// Mirrors the effect of go-algorand's `ResultEvalOverrides.LogicEvalConstants()`
/// and the `UnnamedResources` policy on `logic.EvalParams`.
#[derive(Debug, Clone, Default)]
pub struct AvmEvalOverrides {
    /// Raised `log` call limit (simulation `allow_more_logging`).
    pub max_log_calls: Option<u64>,
    /// Raised total log size limit (simulation `allow_more_logging`).
    pub max_log_size: Option<u64>,
    /// Enable unnamed-resource tracking (simulation `allow_unnamed_resources`).
    /// Holds the group's named resources, shared across all transactions.
    pub unnamed_tracking: Option<std::sync::Arc<crate::avm_context::NamedGroupResources>>,
    /// Live capacity accounting for unnamed-resource reporting (see
    /// [`crate::avm_context::UnnamedCapacityTracker`]), shared across all
    /// transactions in the group. `Some` exactly when `unnamed_tracking` is
    /// `Some`.
    pub unnamed_capacity:
        Option<std::rc::Rc<std::cell::RefCell<crate::avm_context::UnnamedCapacityTracker>>>,
}

impl ApplyContext {
    /// Create a Replay-mode context with zero timestamp and genesis hash.
    /// Primarily for tests and backward compatibility.
    pub fn new_replay(rewards_level: u64, fee_sink: Address, round: u64) -> Self {
        Self {
            rewards_level,
            fee_sink,
            round,
            mode: ApplyMode::Replay,
            validate: false,
            caller_tracks_leases: false,
            checkdup: None,
            generate: false,
            latest_timestamp: 0,
            genesis_hash: [0u8; 32],
            txn_counter: Cell::new(0),
            fees_collected: Cell::new(0),
            state_proof_next: Cell::new(0),
            prev_header: RefCell::new(None),
            fee_credit: Cell::new(0),
            fee_residue: Cell::new(0),
            txn_index: Cell::new(0),
            consensus: ConsensusParams::default(),
            avm_overrides: AvmEvalOverrides::default(),
            failed_eval_delta: Cell::new(None),
            kv_mods_recorder: None,
            avm_timing: Default::default(),
        }
    }

    /// Apply this context's simulation AVM overrides to a freshly created
    /// `LedgerAvmContext`. A no-op for the default (consensus) overrides.
    pub(crate) fn configure_avm_ctx<L: crate::store_trait::LedgerStore>(
        &self,
        avm_ctx: &mut crate::avm_context::LedgerAvmContext<'_, L>,
    ) {
        if self.avm_overrides.max_log_calls.is_some() || self.avm_overrides.max_log_size.is_some() {
            avm_ctx.set_log_limits(
                self.avm_overrides
                    .max_log_calls
                    .unwrap_or(crate::avm_context::MAX_LOG_CALLS),
                self.avm_overrides
                    .max_log_size
                    .unwrap_or(crate::avm_context::MAX_LOG_SIZE),
            );
        }
        if let Some(named) = &self.avm_overrides.unnamed_tracking {
            avm_ctx.enable_unnamed_resource_tracking(named.clone());
        }
        if let Some(capacity) = &self.avm_overrides.unnamed_capacity {
            avm_ctx.enable_unnamed_capacity_tracking(capacity.clone());
        }
        if let Some(recorder) = &self.kv_mods_recorder {
            avm_ctx.kv_mods_recorder = Some(recorder.clone());
        }
    }
}

/// Apply a full block to the ledger state using the default Replay mode.
///
/// This is a convenience wrapper around [`apply_block_impl`] that uses
/// `ApplyMode::Replay` with `validate=false` for backward compatibility.
pub fn apply_block<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
) -> Result<(), AlgoError> {
    apply_block_impl(
        store,
        block,
        ApplyMode::Replay,
        false,
        None,
        None,
        None,
        None,
    )
}

/// Whether `block` contains any top-level `appl` transaction.
///
/// Box create/put/replace/resize/splice/delete -- and with them every app
/// account's `total_boxes`/`total_box_bytes` -- only ever change inside AVM
/// execution. go-algorand's `ApplyData`/`EvalDelta` carries no box field, so
/// a block applied purely from its recorded deltas ([`ApplyMode::Replay`])
/// can never observe them.
pub fn block_has_app_call(block: &Block) -> bool {
    block
        .payset
        .iter()
        .any(|stx| stx.txn.txn_type.as_str() == "appl")
}

/// Apply a committed block the way go-algorand's evaluator does for a block
/// received from the network: run the AVM for every block that contains an
/// application call ([`ApplyMode::Execute`]) so box storage and the owner
/// app account's box totals (the input of its minimum balance) stay in
/// step with go, and use the cheaper recorded-delta [`ApplyMode::Replay`]
/// path for blocks that cannot touch boxes (issue #1664).
///
/// Plain [`apply_block`] is `Replay`-only and silently freezes box state;
/// node follow/catch-up paths must use this instead.
pub fn apply_block_executing_app_calls<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
) -> Result<(), AlgoError> {
    apply_block_executing_app_calls_for(store, block, true)
}

/// [`apply_block_executing_app_calls`] with the payout check chosen by the
/// caller: the one entry point of every follow / sync / catchup apply.
///
/// `check_payouts` is `false` only for a ledger following a go `devmode`
/// chain (`SqliteLedger::is_devmode_chain`), whose blocks carry no proposer.
/// go: `validateForPayouts` runs only inside `endOfBlock`'s
/// `if eval.validate { ... }` (`ledger/eval/eval.go` L1551-L1571), and go's
/// catchup writes fetched blocks with `ledger.AddBlock`
/// (`catchup/service.go` L479, the default `CatchupBlockValidateMode` 0),
/// which evaluates with `validate = false`, so go never holds a fetched
/// devmode block to the payout rules (issues #1803, #2105).
///
/// With `ALGOD_SHADOW_EXECUTE` set, the shadow-execute paths run as before,
/// whatever `check_payouts` says (they apply with `validate = false`).
pub fn apply_block_executing_app_calls_for<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
    check_payouts: bool,
) -> Result<(), AlgoError> {
    apply_block_executing_app_calls_with(
        store,
        block,
        check_payouts,
        crate::shadow_execute::shadow_execute_enabled(),
    )
}

/// [`apply_block_executing_app_calls_for`] with the shadow-execute switch
/// passed in (tests drive both branches without the process-wide env flag).
pub(crate) fn apply_block_executing_app_calls_with<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
    check_payouts: bool,
    shadow: bool,
) -> Result<(), AlgoError> {
    let has_app_call = block_has_app_call(block);
    if shadow {
        return if has_app_call {
            crate::shadow_execute::apply_execute_block_with_apply_data_check(store, block)
        } else {
            crate::shadow_execute::apply_replay_block_with_shadow(store, block)
        };
    }
    let mode = if has_app_call {
        ApplyMode::Execute
    } else {
        ApplyMode::Replay
    };
    if check_payouts {
        apply_block_checking_payouts(store, block, mode)
    } else {
        apply_block_with_mode(store, block, mode)
    }
}

/// [`apply_block_with_delta_mode`] or
/// [`apply_block_with_delta_mode_checking_payouts`], by `check_payouts` (see
/// [`apply_block_executing_app_calls_for`] for when it is `false`). The
/// delta-producing follow path (`SqliteLedger::apply_block_caching_delta`);
/// the shadow-execute paths produce no delta, so there is none here.
pub fn apply_block_with_delta_mode_for<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
    mode: ApplyMode,
    check_payouts: bool,
) -> Result<crate::state_delta::StateDelta, AlgoError> {
    let (delta, _apply_data) = apply_block_with_delta_mode_and_apply_data(
        store,
        block,
        mode,
        DeltaApplyOptions {
            validate_payouts: check_payouts,
            ..DeltaApplyOptions::default()
        },
    )?;
    Ok(delta)
}

/// Apply a certified block received from the network (follow / catch-up).
///
/// go applies those through the validating evaluator, whose `endOfBlock`
/// runs `validateForPayouts`; this runs that one check (fees collected,
/// disabled-payout fields, proposer present / not closed, payout within the
/// allowance) without turning on the rest of `eval.validate`, which a
/// certificate already vouches for (issue #1803). A pre-payouts protocol
/// only checks that the payout fields are zero.
pub fn apply_block_checking_payouts<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
    mode: ApplyMode,
) -> Result<(), AlgoError> {
    let mut probe = ExecProbe {
        request: ProbeRequest {
            validate_payouts: true,
            ..ProbeRequest::default()
        },
        ..ExecProbe::default()
    };
    apply_block_impl_probe(
        store,
        block,
        mode,
        false,
        None,
        None,
        None,
        None,
        false,
        Some(&mut probe),
    )
}

/// Apply a full block to the ledger state with the specified mode.
///
/// Convenience wrapper with `validate=false` (replay/catchup behavior).
pub fn apply_block_with_mode<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
    mode: ApplyMode,
) -> Result<(), AlgoError> {
    apply_block_impl(store, block, mode, false, None, None, None, None)
}

/// Apply a full block to the ledger state with validation enabled.
///
/// Like [`apply_block`] but also runs end-of-block participation validation
/// (duplicate checks, vote key checks, online status checks) matching
/// Go's `eval.validate = true` code path.
pub fn apply_block_validating<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
) -> Result<(), AlgoError> {
    apply_block_impl(
        store,
        block,
        ApplyMode::Replay,
        true,
        None,
        None,
        None,
        None,
    )
}

/// Apply a full block (Execute mode) while capturing per-transaction-group
/// state deltas into `group_deltas`, for the `GET /v2/deltas/txn/group/...`
/// endpoints. The tracer records each group's delta indexed by every txn ID and
/// the group ID, within its rolling lookback window. Behaves like
/// [`apply_block_with_mode`] with [`ApplyMode::Execute`] otherwise.
pub fn apply_block_capturing_group_deltas<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
    group_deltas: &mut crate::txn_group_delta_tracer::TxnGroupDeltaTracer,
) -> Result<(), AlgoError> {
    apply_block_impl(
        store,
        block,
        ApplyMode::Execute,
        false,
        None,
        Some(group_deltas),
        None,
        None,
    )
}

/// Apply `block` in `mode`, returning the per-transaction [`ApplyData`] in
/// payset order (created asset/app ids, eval delta, rewards, closing amounts).
///
/// Used by the dev-mode producer to backfill the committed block's
/// `SignedTxnInBlock` apply-data fields so `/v2/transactions/pending/{txid}` can
/// report created ids and eval deltas. `Execute` mode runs the AVM (the deltas
/// reflect real execution); `Replay` mode returns the trusted-block apply data.
pub fn apply_block_capturing_apply_data<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
    mode: ApplyMode,
) -> Result<Vec<ApplyData>, AlgoError> {
    let mut out = Vec::with_capacity(block.payset.len());
    apply_block_impl(store, block, mode, false, None, None, Some(&mut out), None)?;
    Ok(out)
}

/// [`apply_block_capturing_apply_data`] plus the `StateProofNextRound` the
/// block's state proof transactions leave behind (go `cow.GetStateProofNextRound()`
/// at `endOfBlock`): `Some(n)` when a state proof was applied, `None` when none
/// was (the previous header's value carries over). The mainnet corpus asserts
/// the combination equals the header's value.
pub fn apply_block_capturing_state_proof_next<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
    mode: ApplyMode,
) -> Result<(Vec<ApplyData>, Option<u64>), AlgoError> {
    let (out, probe) = apply_block_capturing_probe_output(store, block, mode)?;
    Ok((out, probe.final_state_proof_next))
}

/// [`apply_block_capturing_apply_data`] plus everything the apply reports in
/// its [`ProbeOutput`] (final transaction counter, `StateProofNextRound`, and
/// the fees the payset paid -- top-level AND inner, go `feesCollected`, issue
/// #1908). The mainnet corpus asserts the latter equals the header's
/// `FeesCollected`.
pub fn apply_block_capturing_probe_output<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
    mode: ApplyMode,
) -> Result<(Vec<ApplyData>, ProbeOutput), AlgoError> {
    let mut out = Vec::with_capacity(block.payset.len());
    let mut probe = ExecProbe::default();
    apply_block_impl_probe(
        store,
        block,
        mode,
        false,
        None,
        None,
        Some(&mut out),
        None,
        false,
        Some(&mut probe),
    )?;
    Ok((out, probe.out))
}

/// Build a `StateDelta` balance record from an account's post-state, matching
/// the field mapping in [`apply_block_with_delta`] and the per-group capture in
/// [`apply_block_impl`].
fn balance_record_for(
    addr: &Address,
    ad: &algo_types::AccountData,
) -> crate::state_delta::BalanceRecord {
    use crate::state_delta::{AccountBaseData, BalanceRecord, LedgercoreAccountData, VotingData};
    let voting = VotingData {
        vote_id: ad.vote_id.unwrap_or([0u8; 32]),
        selection_id: ad.selection_id.unwrap_or([0u8; 32]),
        state_proof_id: ad.state_proof_id.unwrap_or([0u8; 64]),
        vote_first_valid: Round(ad.vote_first_valid),
        vote_last_valid: Round(ad.vote_last_valid),
        vote_key_dilution: ad.vote_key_dilution,
    };
    let base = AccountBaseData {
        status: ad.status as u64,
        micro_algos: ad.micro_algos,
        rewards_base: ad.rewards_base,
        rewarded_micro_algos: ad.rewarded_micro_algos,
        auth_addr: ad.auth_addr.unwrap_or(Address::ZERO),
        incentive_eligible: ad.incentive_eligible,
        total_app_schema: ad.total_app_schema.clone(),
        total_extra_app_pages: ad.total_extra_app_pages,
        total_app_params: ad.total_created_apps,
        total_app_local_states: ad.total_apps_opted_in,
        total_asset_params: ad.total_created_assets,
        total_assets: ad.total_assets_opted_in,
        total_boxes: ad.total_boxes,
        total_box_bytes: ad.total_box_bytes,
        last_proposed: Round(ad.last_proposed),
        last_heartbeat: Round(ad.last_heartbeat),
    };
    BalanceRecord {
        addr: *addr,
        account_data: LedgercoreAccountData { base, voting },
    }
}

/// Convert the ledger's `AssetParams` (asset-config transaction payload
/// shape) into the `StateDelta` wire record (`crate::state_delta::
/// AssetParamsRecord`, go's `basics.AssetParams`). Field-for-field copy;
/// the two types differ only in that the ledger type uses `Option<Address>`
/// for role addresses (matching itxn-field semantics, see `apply_acfg`)
/// while the wire record uses the plain zero-address per go's own
/// `basics.AssetParams` (issue #579).
fn asset_params_record(p: &AssetParams) -> crate::state_delta::AssetParamsRecord {
    crate::state_delta::AssetParamsRecord {
        total: p.total,
        decimals: p.decimals,
        default_frozen: p.default_frozen,
        unit_name: p.unit_name.clone(),
        asset_name: p.asset_name.clone(),
        url: p.url.clone(),
        metadata_hash: p.metadata_hash,
        manager: p.manager.unwrap_or(Address::ZERO),
        reserve: p.reserve.unwrap_or(Address::ZERO),
        freeze: p.freeze.unwrap_or(Address::ZERO),
        clawback: p.clawback.unwrap_or(Address::ZERO),
    }
}

/// Convert the ledger's `AssetHolding` into the `StateDelta` wire record.
fn asset_holding_record(h: &AssetHolding) -> crate::state_delta::AssetHoldingRecord {
    crate::state_delta::AssetHoldingRecord {
        amount: h.amount,
        frozen: h.frozen,
    }
}

/// Convert the ledger's `AppParams` into the `StateDelta` wire record
/// (`crate::state_delta::AppParamsRecord`, go's `basics.AppParams`).
///
/// Issue #602: `algo_types::AppParams` now tracks real `version`/
/// `size_sponsor` values (set at app-create/update apply time in
/// `create_application`/`apply_appl_on_completion`), so both are threaded
/// through here instead of being hard-coded to zero.
fn app_params_record(p: &AppParams) -> crate::state_delta::AppParamsRecord {
    crate::state_delta::AppParamsRecord {
        approval_program: p.approval_program.clone(),
        clear_state_program: p.clear_state_program.clone(),
        global_state: teal_kv_to_record_map(&p.global_state),
        local_state_schema: p.local_state_schema.clone(),
        global_state_schema: p.global_state_schema.clone(),
        extra_program_pages: p.extra_program_pages,
        version: p.version,
        size_sponsor: p.size_sponsor,
        foreign_box_reads: p.foreign_box_reads,
        family_box_access: p.family_box_access,
    }
}

/// Convert the ledger's `AppLocalState` into the `StateDelta` wire record.
fn app_local_state_record(s: &AppLocalState) -> crate::state_delta::AppLocalStateRecord {
    crate::state_delta::AppLocalStateRecord {
        schema: s.schema.clone(),
        key_value: teal_kv_to_record_map(&s.key_value),
    }
}

/// Convert a `TealValue` key-value map (global or local state) into the
/// `StateDelta` wire shape (`HashMap<String, TealValueRecord>`, `None` when
/// empty — go leaves an untouched `TealKeyValue` map nil).
///
/// Key encoding: go's `basics.TealKeyValue` is `map[string]TealValue` where
/// the "string" is a raw-byte state key reinterpreted as a Go string (Go
/// strings are byte sequences with no UTF-8 validity requirement). This
/// repo's msgpack encoder already tunnels genuinely non-UTF-8 keys through
/// safely for `KvMods` (see `state_delta::serialize_kv_mods`'s
/// `serde_raw_str` ext placeholder for the non-human-readable path); app/local state
/// keys go through ordinary (lossy) `String` conversion here instead,
/// matching this function's `HashMap<String, _>` value type and this PR's
/// scope (real state keys are overwhelmingly ASCII in practice) — a
/// byte-exact non-UTF-8 key round-trip for `AppResourceRecord`/
/// `AppParamsRecord` is a narrower gap than the one #586 set out to close
/// and is left for a follow-up if it proves to matter in practice.
fn teal_kv_to_record_map(
    kv: &std::collections::BTreeMap<Vec<u8>, algo_types::TealValue>,
) -> Option<std::collections::HashMap<String, crate::state_delta::TealValueRecord>> {
    if kv.is_empty() {
        return None;
    }
    Some(
        kv.iter()
            .map(|(k, v)| {
                let record = match v {
                    algo_types::TealValue::Bytes(b) => crate::state_delta::TealValueRecord {
                        value_type: 1,
                        bytes: String::from_utf8_lossy(b).into_owned(),
                        uint: 0,
                    },
                    algo_types::TealValue::Uint(u) => crate::state_delta::TealValueRecord {
                        value_type: 2,
                        bytes: String::new(),
                        uint: *u,
                    },
                };
                (String::from_utf8_lossy(k).into_owned(), record)
            })
            .collect(),
    )
}

/// Compute a transaction's ID: `SHA-512/256("TX" || canonical(txn))`.
fn transaction_id(txn: &algo_types::Transaction) -> algo_types::Digest {
    let canonical = algo_codec::canonical_encode_transaction(txn);
    let mut hasher = Sha512_256::new();
    hasher.update(b"TX");
    hasher.update(&canonical);
    let hash: [u8; 32] = hasher.finalize().into();
    algo_types::Digest(hash)
}

/// Apply a full block and return the resulting [`StateDelta`], using
/// `ApplyMode::Replay`. See [`apply_block_with_delta_mode`] for the
/// `Execute`-mode variant that can populate `kv_mods` with real box deltas
/// (issue #570).
pub fn apply_block_with_delta<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
) -> Result<crate::state_delta::StateDelta, AlgoError> {
    apply_block_with_delta_mode(store, block, ApplyMode::Replay)
}

/// Apply a full block and return the resulting [`StateDelta`].
///
/// Wraps [`apply_block_impl`]: snapshots pre-state for all addresses
/// referenced in the payset (and end-of-block participation lists), applies
/// the block, then diffs pre vs post state to build the delta.
///
/// `mode` controls how the block is applied. `Replay` (the historical
/// default, still what [`apply_block_with_delta`] uses) never runs the AVM,
/// so it can never observe box mutations — box create/put/replace/resize/
/// splice/delete only happen inside AVM execution
/// (`avm_context.rs`), and go-algorand's own `ApplyData`/`EvalDelta` (which
/// `Replay` mode replays from) carries no box-content field either, so a
/// block replayed from recorded `EvalDelta` alone genuinely cannot know
/// what changed in box storage — this is a go-algorand-shared limitation,
/// not something `Replay` mode is missing relative to the reference node.
/// `Execute` mode runs the AVM for real, so it *can* populate `kv_mods`
/// with real box deltas (issue #570); callers that want historical box-list
/// reconstruction (`SqliteLedger`'s `DeltaCache`) need an `Execute`-mode
/// apply path (e.g. dev-mode block production) to get non-empty `kv_mods`.
pub fn apply_block_with_delta_mode<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
    mode: ApplyMode,
) -> Result<crate::state_delta::StateDelta, AlgoError> {
    let (delta, _apply_data) = apply_block_with_delta_mode_and_apply_data(
        store,
        block,
        mode,
        DeltaApplyOptions::default(),
    )?;
    Ok(delta)
}

/// [`apply_block_with_delta_mode`] for a certified block from the network:
/// also runs go's `validateForPayouts` (see [`apply_block_checking_payouts`]).
pub fn apply_block_with_delta_mode_checking_payouts<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
    mode: ApplyMode,
) -> Result<crate::state_delta::StateDelta, AlgoError> {
    let (delta, _apply_data) = apply_block_with_delta_mode_and_apply_data(
        store,
        block,
        mode,
        DeltaApplyOptions {
            validate_payouts: true,
            ..DeltaApplyOptions::default()
        },
    )?;
    Ok(delta)
}

/// [`apply_generated_block_capturing_apply_data_with_delta`] that also reports the
/// payset index of the transaction whose apply failed (when one owns the
/// failure), so the dev-mode producer can drop that transaction's group
/// from the pool, as go's `AssembleDevModeBlock` drops a group its
/// evaluator rejects (issue #2127).
pub fn apply_generated_block_capturing_apply_data_with_delta_or_failed_txn<
    L: crate::store_trait::LedgerStore,
>(
    store: &mut L,
    block: &Block,
    mode: ApplyMode,
) -> Result<(Vec<ApplyData>, crate::state_delta::StateDelta), (AlgoError, Option<usize>)> {
    let mut failed = None;
    apply_block_with_delta_mode_and_apply_data(
        store,
        block,
        mode,
        DeltaApplyOptions {
            capture_apply_data: true,
            check_dup: true,
            failed_txn_out: Some(&mut failed),
            ..DeltaApplyOptions::default()
        },
    )
    .map(|(delta, apply_data)| (apply_data, delta))
    .map_err(|e| (e, failed))
}

/// Like [`apply_block_with_delta_mode`], but also returns the per-transaction
/// [`ApplyData`] captured during the same apply pass (payset order), so a
/// caller that already needs `ApplyData` (e.g. the dev-mode block producer,
/// issue #581) doesn't have to apply the block a second time to also get a
/// fully-populated `StateDelta`.
///
/// The returned `StateDelta` has the same field coverage as
/// [`apply_block_with_delta_mode`]: `Accts` (base account data only, no
/// per-resource deltas), `Txids`, `Txleases`, `Hdr`, and `KvMods` (real box
/// deltas under `Execute` mode) are populated; `Accts.AppResources`/
/// `AssetResources`, `Creatables`, `Totals`, and `StateProofNext` stay at
/// their zero values — computing those is tracked separately in #586, not
/// something this function (or issue #581's dev-mode caching fix) is
/// responsible for.
///
/// It applies a block the node generated (the dev-mode producer): go's dev
/// block comes out of a Generate + Validate evaluator
/// (`AssembleDevModeBlock`), so go's `Alive`, `checkDup` and authorizer run
/// (issue #2127). See [`apply_generated_block_capturing_apply_data_with_delta_or_failed_txn`]
/// for the failing transaction's index.
pub fn apply_generated_block_capturing_apply_data_with_delta<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
    mode: ApplyMode,
) -> Result<(Vec<ApplyData>, crate::state_delta::StateDelta), AlgoError> {
    apply_generated_block_capturing_apply_data_with_delta_or_failed_txn(store, block, mode)
        .map_err(|(error, _)| error)
}

/// What [`apply_block_with_delta_mode_and_apply_data`] runs beyond the
/// apply itself.
#[derive(Default)]
struct DeltaApplyOptions<'a> {
    /// Return the per-transaction `ApplyData` (always captured internally).
    capture_apply_data: bool,
    /// Run go's `validateForPayouts` (a certified block from the network).
    validate_payouts: bool,
    /// Run go's `Alive` / `checkDup` / authorizer (a block the node
    /// generated: the dev-mode producer, issue #2127).
    check_dup: bool,
    /// Receives the payset index of the failing transaction, if any.
    failed_txn_out: Option<&'a mut Option<usize>>,
}

fn apply_block_with_delta_mode_and_apply_data<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
    mode: ApplyMode,
    options: DeltaApplyOptions<'_>,
) -> Result<(crate::state_delta::StateDelta, Vec<ApplyData>), AlgoError> {
    let DeltaApplyOptions {
        capture_apply_data,
        validate_payouts,
        check_dup,
        failed_txn_out,
    } = options;
    use std::collections::{HashMap, HashSet};

    use crate::state_delta::{
        AccountBaseData, AccountDeltas, BalanceRecord, IncludedTransactions, LedgercoreAccountData,
        StateDelta, Txlease, VotingData,
    };

    // ── 1. Collect all addresses referenced in the payset ──────────
    let mut addrs = HashSet::new();
    for stx in &block.payset {
        collect_txn_addresses(&stx.txn, &mut addrs);
    }
    // End-of-block participation accounts.
    if let Some(ref expired) = block.expired_participation_accounts {
        for a in expired {
            addrs.insert(*a);
        }
    }
    if let Some(ref absent) = block.absent_participation_accounts {
        for a in absent {
            addrs.insert(*a);
        }
    }
    // Always include fee sink and rewards pool.
    addrs.insert(block.fee_sink);
    addrs.insert(block.rewards_pool);

    // ── 2. Snapshot pre-state for all collected addresses ──────────
    let mut addr_list: Vec<Address> = addrs.iter().copied().collect();
    let mut pre_accounts: HashMap<Address, Option<algo_types::AccountData>> = HashMap::new();
    for addr in &addr_list {
        pre_accounts.insert(*addr, store.get_account(addr));
    }
    // TODO(#190): prev_timestamp should be the previous block's timestamp.
    // We don't have easy access to it here; callers can fill it in if needed.
    let prev_timestamp = 0i64;

    // ── 2b. Collect app/asset resource keys touched by top-level txns and
    // snapshot their pre-state (issue #586) ────────────────────────────
    //
    // Mirrors go-algorand's `roundCowState` resource tracking
    // (`ledger/eval/cow.go`'s `Put`/`putAsset`), but scoped to what the
    // payset's *top-level* transaction fields name directly. This pass
    // alone does not recurse into inner transactions (an app call's inner
    // `acfg`/`axfer`/`afrz`/`appl` can touch resources it never names) --
    // step 3c below closes that gap (and `collect_txn_addresses`'s
    // matching account-address gap) using a different mechanism, since
    // the resource keys an inner transaction touches aren't knowable
    // until after the block has actually been applied (issue #604; see
    // `recording_store`'s module doc comment for why).
    //
    // - Acfg (update/destroy, `config_asset != 0`): the asset's params
    //   delta is attributed to the *creator* address (go keys
    //   `AssetParamsDelta` by creator, not by whoever signed the reconfig/
    //   destroy as manager) — resolved from the pre-image below, since
    //   `apply_acfg`'s own destroy path removes the params record entirely.
    // - Acfg (create, `config_asset == 0`): the new asset id doesn't exist
    //   pre-apply, so it's resolved post-apply from `ApplyData::config_asset`
    //   instead (below, after applying the block).
    // - Axfer: holding changes for every address the transfer can touch
    //   (sender, receiver, close-to, clawback source).
    // - Afrz: the holding (frozen flag) change for the target account.
    // - Appl: local-state changes are always attributed to the *sender*
    //   (go-algorand only ever lets a call mutate its own sender's local
    //   state via `AppLocalPut`/`AppLocalDel`, regardless of on-completion —
    //   not just at OptIn/CloseOut/ClearState) plus any `accounts` array
    //   entries (an app can also write another opted-in account's local
    //   state when that account is named in the call's `Accounts` array).
    //   Params changes are attributed to the creator, resolved from the
    //   pre-image (Update/Delete) or, for a create, from `ApplyData::
    //   application_id` post-apply.
    let mut asset_holding_keys: HashSet<(Address, u64)> = HashSet::new();
    // Issue #603 (live-verification against a real go-algorand
    // v4.7.0-stable node found this): go-algorand's `AccountDeltas` entries
    // are "was this resource `Put` during the round"-tracked
    // (`ledger/eval/cow.go`), not before/after diffed the way this
    // function's own `pre != post` gating works elsewhere. Concretely, a
    // *reconfigure* Acfg that re-affirms identical manager/reserve/freeze/
    // clawback values (a legal, real no-op reconfigure) still produces a
    // full `AssetResourceRecord` on go's wire response -- both `Params` and
    // (unexpectedly) `Holding`, even though neither value actually changed.
    // Every key in this set is force-emitted below regardless of the
    // pre/post diff. Originally scoped to just the (creator, asset) key an
    // existing-asset Acfg (reconfigure/destroy) resolves in the loop below
    // (that key never itself goes through `set_asset_holding`/
    // `remove_asset_holding` for a reconfigure, so it can't be discovered
    // via `touches` -- go's own combined `UpsertAssetResource` call from
    // `putAssetParams` is what forces the creator's holding onto the wire
    // even though the holding itself wasn't `Put`). Issue #608 widened this
    // to *also* be populated from `touches.asset_holdings` below (every key
    // an actual `set_asset_holding`/`remove_asset_holding` call touched,
    // top-level or inner, any txn type) -- live-verification confirmed
    // go's `AssetFreeze`/`AssetTransfer` (`ledger/apply/asset.go`) call
    // `PutAssetHolding` unconditionally too, so Axfer/Afrz-touched holdings
    // need the same force-emit treatment as the Acfg case.
    let mut asset_holding_force_emit: HashSet<(Address, u64)> = HashSet::new();
    let mut asset_creators: HashMap<u64, Address> = HashMap::new();
    let mut asset_params_pre: HashMap<u64, Option<AssetParams>> = HashMap::new();
    let mut asset_ids_resolved: HashSet<u64> = HashSet::new();
    let mut app_state_keys: HashSet<(Address, u64)> = HashSet::new();
    let mut app_creators: HashMap<u64, Address> = HashMap::new();
    let mut app_params_pre: HashMap<u64, Option<AppParams>> = HashMap::new();
    let mut app_ids_resolved: HashSet<u64> = HashSet::new();

    for stx in &block.payset {
        let txn = &stx.txn;
        match txn.txn_type {
            algo_types::TxnType::Acfg => {
                if txn.config_asset != 0 && asset_ids_resolved.insert(txn.config_asset) {
                    if let Some(rec) = store.get_asset_params(txn.config_asset) {
                        asset_creators.insert(txn.config_asset, rec.creator);
                        asset_params_pre.insert(txn.config_asset, Some(rec.params));
                        // A destroy Acfg removes the creator's holding too
                        // (`apply_acfg`'s destroy branch calls
                        // `remove_asset_holding`); a reconfigure never
                        // changes it. Either way, track it as force-emit
                        // (see `asset_holding_force_emit`'s doc comment) so
                        // it always appears in the resulting
                        // `AssetResourceRecord`, matching go.
                        asset_holding_keys.insert((rec.creator, txn.config_asset));
                        asset_holding_force_emit.insert((rec.creator, txn.config_asset));
                    } else {
                        asset_params_pre.insert(txn.config_asset, None);
                    }
                }
            }
            algo_types::TxnType::Axfer => {
                if txn.xaid != 0 {
                    asset_holding_keys.insert((txn.sender, txn.xaid));
                    if let Some(r) = txn.asset_receiver {
                        if !r.is_zero() {
                            asset_holding_keys.insert((r, txn.xaid));
                        }
                    }
                    if let Some(c) = txn.asset_close_to {
                        if !c.is_zero() {
                            asset_holding_keys.insert((c, txn.xaid));
                        }
                    }
                    if let Some(s) = txn.asset_sender {
                        if !s.is_zero() {
                            asset_holding_keys.insert((s, txn.xaid));
                        }
                    }
                }
            }
            algo_types::TxnType::Afrz => {
                if txn.freeze_asset != 0 {
                    if let Some(a) = txn.freeze_account {
                        if !a.is_zero() {
                            asset_holding_keys.insert((a, txn.freeze_asset));
                        }
                    }
                }
            }
            algo_types::TxnType::Appl if txn.application_id != 0 => {
                app_state_keys.insert((txn.sender, txn.application_id));
                if let Some(ref accts) = txn.accounts {
                    for a in accts {
                        if !a.is_zero() {
                            app_state_keys.insert((*a, txn.application_id));
                        }
                    }
                }
                if app_ids_resolved.insert(txn.application_id) {
                    if let Some(params) = store.get_app_params(txn.application_id) {
                        app_creators.insert(txn.application_id, params.creator);
                        app_params_pre.insert(txn.application_id, Some(params));
                    } else {
                        app_params_pre.insert(txn.application_id, None);
                    }
                }
            }
            _ => {}
        }
    }

    let mut asset_holding_pre: HashMap<(Address, u64), Option<AssetHolding>> = HashMap::new();
    for &(addr, aid) in &asset_holding_keys {
        asset_holding_pre.insert((addr, aid), store.get_asset_holding(&addr, aid));
    }
    let mut app_state_pre: HashMap<(Address, u64), Option<AppLocalState>> = HashMap::new();
    for &(addr, aid) in &app_state_keys {
        app_state_pre.insert((addr, aid), store.get_app_local_state(&addr, aid));
    }

    // ── 3. Apply the block ────────────────────────────────────────
    let mut kv_mods: HashMap<Vec<u8>, crate::state_delta::KvValueDelta> = HashMap::new();
    // Always capture ApplyData internally -- resource-delta attribution for
    // Acfg/Appl *creates* needs the created id regardless of whether the
    // caller itself wants ApplyData back (`capture_apply_data`); the return
    // value below still honors that flag.
    let mut apply_data: Vec<ApplyData> = Vec::new();
    // Issue #604: wrap `store` for the duration of the real apply so that
    // every account/resource mutation -- top-level *or* inner-transaction,
    // at any nesting depth -- has its pre-mutation value recorded as it
    // happens. This is what lets step 3c below attribute resource deltas
    // for resources only ever touched by an `itxn_submit`-driven inner
    // transaction, which the top-level-only scan in step 2b can't see and
    // which (for a freshly-executed, not-yet-recorded block) can't be
    // discovered before the apply either. See `recording_store`'s module
    // doc comment for why a pre-apply snapshot alone doesn't work here.
    let mut recording_store = crate::recording_store::RecordingStore::new(store);
    let mut probe = ExecProbe {
        request: ProbeRequest {
            validate_payouts,
            check_dup,
            ..ProbeRequest::default()
        },
        ..ExecProbe::default()
    };
    let applied = apply_block_impl_probe(
        &mut recording_store,
        block,
        mode,
        false,
        None,
        None,
        Some(&mut apply_data),
        Some(&mut kv_mods),
        false,
        Some(&mut probe),
    );
    if let Some(out) = failed_txn_out {
        *out = probe.out.failed_txn_index;
    }
    applied?;
    let touches = recording_store.touches;

    // ── 3b. Resolve create-time resource keys now that new ids exist ───
    for (stx, ad) in block.payset.iter().zip(apply_data.iter()) {
        let txn = &stx.txn;
        if txn.txn_type == algo_types::TxnType::Acfg
            && txn.config_asset == 0
            && ad.config_asset != 0
        {
            asset_holding_keys.insert((txn.sender, ad.config_asset));
            asset_creators.insert(ad.config_asset, txn.sender);
            asset_params_pre.entry(ad.config_asset).or_insert(None);
        }
        if txn.txn_type == algo_types::TxnType::Appl
            && txn.application_id == 0
            && ad.application_id != 0
        {
            app_state_keys.insert((txn.sender, ad.application_id));
            app_creators.insert(ad.application_id, txn.sender);
            app_params_pre.entry(ad.application_id).or_insert(None);
        }
    }
    // Newly-created ids have no pre-image holding/local-state to look up
    // (the account couldn't hold/opt into a resource that didn't exist yet).
    for &(addr, aid) in &asset_holding_keys {
        asset_holding_pre.entry((addr, aid)).or_insert(None);
    }
    for &(addr, aid) in &app_state_keys {
        app_state_pre.entry((addr, aid)).or_insert(None);
    }

    // ── 3c. Merge in resources/accounts only ever touched by an inner
    // transaction (issue #604) ──────────────────────────────────────────
    //
    // `touches` (populated by the `RecordingStore` wrapper around step 3)
    // captured the pre-mutation value of every account/asset/app resource
    // actually written this round, including ones only reachable via
    // `itxn_submit` at any nesting depth -- something the top-level-only
    // scan in step 2b (and `collect_txn_addresses`'s own long-standing
    // TODO(#190) gap, in step 1) can't see. Keys step 1/2b/3b already
    // resolved are left untouched here (their pre-image was captured
    // correctly, before the block applied, which is strictly more
    // reliable than a post-apply store read for a key that step 2b/3b
    // themselves mutated); this only *adds* newly-discovered
    // inner-transaction-only keys, using each one's actual first-touch
    // pre-mutation value (not a post-apply read, which would silently
    // read the *post* value for a key mutated earlier in the same round).
    for (&aid, pre) in &touches.asset_params {
        if asset_params_pre.contains_key(&aid) {
            continue;
        }
        let creator = match pre {
            Some(rec) => rec.creator,
            None => match store.get_asset_params(aid) {
                Some(rec) => rec.creator,
                // Created and destroyed within the same round, leaving no
                // surviving params record to resolve a creator from --
                // nothing stable to attribute a delta to.
                None => continue,
            },
        };
        asset_creators.insert(aid, creator);
        asset_params_pre.insert(aid, pre.as_ref().map(|rec| rec.params.clone()));
        if let Some(pre_rec) = pre {
            // Existing asset touched (reconfigure/destroy semantics) --
            // mirror issue #603's force-emit of the creator's holding
            // record for a top-level Acfg on an existing asset (go's
            // `AccountDeltas` are "was this resource `Put`"-tracked, not
            // value-diffed).
            asset_holding_keys.insert((pre_rec.creator, aid));
            asset_holding_force_emit.insert((pre_rec.creator, aid));
        }
    }
    for (&app_id, pre) in &touches.app_params {
        if app_params_pre.contains_key(&app_id) {
            continue;
        }
        let creator = match pre {
            Some(p) => p.creator,
            None => match store.get_app_params(app_id) {
                Some(p) => p.creator,
                None => continue,
            },
        };
        app_creators.insert(app_id, creator);
        app_params_pre.insert(app_id, pre.clone());
    }
    for (&(addr, aid), pre) in &touches.asset_holdings {
        asset_holding_keys.insert((addr, aid));
        asset_holding_pre
            .entry((addr, aid))
            .or_insert_with(|| pre.clone());
        // Issue #608 (widening #603's Acfg-only fix): `touches.asset_holdings`
        // is populated by `RecordingStore` on every `set_asset_holding`/
        // `remove_asset_holding` call made *anywhere* during this block's
        // apply -- top-level or inner, and for every txn type (Acfg's own
        // creator-holding writes, Axfer's opt-in/transfer/close-out, Afrz's
        // freeze/unfreeze), not just Acfg. That's the exact same "was this
        // resource `Put`" signal go-algorand's `roundCowState.putAssetHolding`
        // (`ledger/eval/cow_creatables.go`) uses to force an entry into
        // `AccountDeltas` -- go calls `PutAssetHolding` unconditionally
        // whenever `takeOut`/`putIn`/`AssetFreeze` run (`ledger/apply/
        // asset.go`), even when the resulting value is byte-identical to the
        // value already there (e.g. a non-zero-amount self-transfer, or a
        // re-freeze to the already-current flag). Force-emitting every
        // touched key, not just the Acfg-derived ones, makes algod-rust
        // match that unconditional-Put semantics for Axfer/Afrz too.
        asset_holding_force_emit.insert((addr, aid));
    }
    // Issue #608 (the other half of go's combined-record semantics): go's
    // `putAssetHolding` (`ledger/eval/cow_creatables.go`) doesn't just
    // upsert the touched `Holding` -- it calls `lookupAssetParams(addr,
    // aidx, cacheOnly=true)` first and bundles *that* onto the very same
    // `AssetResourceRecord`. When the touched address is the asset's own
    // creator (e.g. the creator self-transfers or freezes their own asset,
    // live-verified: a value-identical self-transfer's wire record from a
    // real go-algorand v4.7.0-stable node carries a full `Params` object,
    // not null), go's response shows the asset's actual (round-unchanged)
    // `Params` on that record too. Resolve and attach it here if no Acfg
    // already did so above -- since nothing touched the params this round,
    // the post-apply store read *is* the correct pre-image too (nothing to
    // diff against a stale value).
    for &(addr, aid) in touches.asset_holdings.keys() {
        if asset_creators.contains_key(&aid) {
            continue;
        }
        if let Some(rec) = store.get_asset_params(aid) {
            if rec.creator == addr {
                asset_creators.insert(aid, addr);
                asset_params_pre.insert(aid, Some(rec.params));
            }
        }
    }
    for (&(addr, app_id), pre) in &touches.app_local_states {
        app_state_keys.insert((addr, app_id));
        app_state_pre
            .entry((addr, app_id))
            .or_insert_with(|| pre.clone());
    }
    // Same first-touch-wins merge for accounts (issue #190's gap, folded
    // into #604's fix since it needs the identical mechanism): an account
    // only ever referenced by an inner transaction (e.g. an inner `axfer`
    // receiver never named in the outer txn's own fields or `Accounts`
    // array) was never added to `addr_list`/`pre_accounts` in step 1/2.
    for (&addr, pre) in &touches.accounts {
        if let std::collections::hash_map::Entry::Vacant(e) = pre_accounts.entry(addr) {
            e.insert(pre.clone());
            addr_list.push(addr);
        }
    }

    // ── 4. Build the StateDelta by diffing pre vs post state ──────
    let mut accts = Vec::new();
    for addr in &addr_list {
        let post = store.get_account(addr);
        let pre = pre_accounts.get(addr).cloned().flatten();
        // Only include in delta if something actually changed.
        if pre != post {
            let ad = post.unwrap_or_default();
            let voting = VotingData {
                vote_id: ad.vote_id.unwrap_or([0u8; 32]),
                selection_id: ad.selection_id.unwrap_or([0u8; 32]),
                state_proof_id: ad.state_proof_id.unwrap_or([0u8; 64]),
                vote_first_valid: Round(ad.vote_first_valid),
                vote_last_valid: Round(ad.vote_last_valid),
                vote_key_dilution: ad.vote_key_dilution,
            };
            let base = AccountBaseData {
                status: ad.status as u64,
                micro_algos: ad.micro_algos,
                rewards_base: ad.rewards_base,
                rewarded_micro_algos: ad.rewarded_micro_algos,
                auth_addr: ad.auth_addr.unwrap_or(Address::ZERO),
                incentive_eligible: ad.incentive_eligible,
                total_app_schema: ad.total_app_schema.clone(),
                total_extra_app_pages: ad.total_extra_app_pages,
                total_app_params: ad.total_created_apps,
                total_app_local_states: ad.total_apps_opted_in,
                total_asset_params: ad.total_created_assets,
                total_assets: ad.total_assets_opted_in,
                total_boxes: ad.total_boxes,
                total_box_bytes: ad.total_box_bytes,
                last_proposed: Round(ad.last_proposed),
                last_heartbeat: Round(ad.last_heartbeat),
            };
            accts.push(BalanceRecord {
                addr: *addr,
                account_data: LedgercoreAccountData { base, voting },
            });
        }
    }

    // ── 4b. Build app_resources/asset_resources/creatables by diffing the
    // resource keys collected in step 2b/3b against their post-apply state
    // (issue #586) ───────────────────────────────────────────────────────
    use crate::state_delta::{
        AppLocalStateDelta, AppParamsDelta, AppResourceRecord, AssetHoldingDelta, AssetParamsDelta,
        AssetResourceRecord, ModifiedCreatable,
    };

    let mut asset_records: HashMap<(Address, u64), AssetResourceRecord> = HashMap::new();
    let mut creatables: HashMap<u64, ModifiedCreatable> = HashMap::new();

    for (&aid, &creator) in &asset_creators {
        let pre = asset_params_pre.get(&aid).cloned().flatten();
        let post_rec = store.get_asset_params(aid);
        let post = post_rec.as_ref().map(|r| r.params.clone());
        // `asset_creators` is populated solely by processing an Acfg (see
        // step 2b/3b above) -- create, reconfigure, or destroy. Emit
        // unconditionally, not gated on `pre != post`: go-algorand's own
        // `/v2/deltas` response always carries an `AssetResourceRecord.Params`
        // entry for any Acfg that touches an existing asset, even a
        // no-op reconfigure that re-affirms identical values (issue #603,
        // live-verified against a real go-algorand v4.7.0-stable node).
        let delta = match &post {
            Some(p) => AssetParamsDelta {
                params: Some(asset_params_record(p)),
                deleted: false,
            },
            None => AssetParamsDelta {
                params: None,
                deleted: true,
            },
        };
        asset_records
            .entry((creator, aid))
            .or_insert_with(|| AssetResourceRecord {
                aidx: aid,
                addr: creator,
                params: AssetParamsDelta::default(),
                holding: AssetHoldingDelta::default(),
            })
            .params = delta;
        match (pre.is_some(), post.is_some()) {
            (false, true) => {
                creatables.insert(
                    aid,
                    ModifiedCreatable {
                        ctype: 0,
                        created: true,
                        creator,
                        ndeltas: 1,
                    },
                );
            }
            (true, false) => {
                creatables.insert(
                    aid,
                    ModifiedCreatable {
                        ctype: 0,
                        created: false,
                        creator,
                        ndeltas: 1,
                    },
                );
            }
            _ => {}
        }
    }
    for &(addr, aid) in &asset_holding_keys {
        let pre = asset_holding_pre.get(&(addr, aid)).cloned().flatten();
        let post = store.get_asset_holding(&addr, aid);
        // See `asset_holding_force_emit`'s doc comment: an existing-asset
        // Acfg (reconfigure/destroy) always emits the creator's holding on
        // go's wire response too, even when its value is unchanged.
        if pre != post || asset_holding_force_emit.contains(&(addr, aid)) {
            let delta = match &post {
                Some(h) => AssetHoldingDelta {
                    holding: Some(asset_holding_record(h)),
                    deleted: false,
                },
                None => AssetHoldingDelta {
                    holding: None,
                    deleted: true,
                },
            };
            asset_records
                .entry((addr, aid))
                .or_insert_with(|| AssetResourceRecord {
                    aidx: aid,
                    addr,
                    params: AssetParamsDelta::default(),
                    holding: AssetHoldingDelta::default(),
                })
                .holding = delta;
        }
    }
    let asset_resources: Vec<AssetResourceRecord> = asset_records.into_values().collect();

    let mut app_records: HashMap<(Address, u64), AppResourceRecord> = HashMap::new();
    for (&aid, &creator) in &app_creators {
        let pre = app_params_pre.get(&aid).cloned().flatten();
        let post = store.get_app_params(aid);
        if pre != post {
            let delta = match &post {
                Some(p) => AppParamsDelta {
                    params: Some(app_params_record(p)),
                    deleted: false,
                },
                None => AppParamsDelta {
                    params: None,
                    deleted: true,
                },
            };
            app_records
                .entry((creator, aid))
                .or_insert_with(|| AppResourceRecord {
                    aidx: aid,
                    addr: creator,
                    params: AppParamsDelta::default(),
                    state: AppLocalStateDelta::default(),
                })
                .params = delta;
            match (pre.is_some(), post.is_some()) {
                (false, true) => {
                    creatables.insert(
                        aid,
                        ModifiedCreatable {
                            ctype: 1,
                            created: true,
                            creator,
                            ndeltas: 1,
                        },
                    );
                }
                (true, false) => {
                    creatables.insert(
                        aid,
                        ModifiedCreatable {
                            ctype: 1,
                            created: false,
                            creator,
                            ndeltas: 1,
                        },
                    );
                }
                _ => {}
            }
        }
    }
    for &(addr, aid) in &app_state_keys {
        let pre = app_state_pre.get(&(addr, aid)).cloned().flatten();
        let post = store.get_app_local_state(&addr, aid);
        if pre != post {
            let delta = match &post {
                Some(s) => AppLocalStateDelta {
                    local_state: Some(app_local_state_record(s)),
                    deleted: false,
                },
                None => AppLocalStateDelta {
                    local_state: None,
                    deleted: true,
                },
            };
            app_records
                .entry((addr, aid))
                .or_insert_with(|| AppResourceRecord {
                    aidx: aid,
                    addr,
                    params: AppParamsDelta::default(),
                    state: AppLocalStateDelta::default(),
                })
                .state = delta;
        }
    }
    let app_resources: Vec<AppResourceRecord> = app_records.into_values().collect();

    // ── 5. Build Txids from the payset ────────────────────────────
    let mut txids: HashMap<algo_types::Digest, IncludedTransactions> = HashMap::new();
    for (i, stx) in block.payset.iter().enumerate() {
        let canonical = algo_codec::canonical_encode_transaction(&stx.txn);
        let mut hasher = Sha512_256::new();
        hasher.update(b"TX");
        hasher.update(&canonical);
        let hash: [u8; 32] = hasher.finalize().into();
        txids.insert(
            algo_types::Digest(hash),
            IncludedTransactions {
                last_valid: stx.txn.last_valid,
                intra: i as u64,
            },
        );
    }

    // ── 6. Build Txleases from the payset ─────────────────────────
    let mut txleases: Vec<(Txlease, Round)> = Vec::new();
    for stx in &block.payset {
        if stx.txn.lease != [0u8; 32] {
            txleases.push((
                Txlease {
                    sender: stx.txn.sender,
                    lease: stx.txn.lease,
                },
                stx.txn.last_valid,
            ));
        }
    }

    // ── 7. Build block header ─────────────────────────────────────
    let hdr = algo_types::BlockHeader {
        round: block.round,
        branch: block.branch,
        seed: block.seed,
        txn_commitment: block.txn_commitment,
        timestamp: block.timestamp,
        genesis_id: block.genesis_id.clone(),
        genesis_hash: block.genesis_hash,
        proposer: block.proposer,
        fee_sink: block.fee_sink,
        rewards_pool: block.rewards_pool,
        fees_collected: block.fees_collected,
        bonus: block.bonus,
        proposer_payout: block.proposer_payout,
        rewards_level: block.rewards_level,
        rewards_rate: block.rewards_rate,
        rewards_residue: block.rewards_residue,
        rewards_recalculation_round: block.rewards_recalculation_round,
        current_protocol: block.current_protocol.clone(),
        next_protocol: block.next_protocol.clone(),
        next_protocol_approvals: block.next_protocol_approvals,
        next_protocol_vote_before: block.next_protocol_vote_before,
        next_protocol_switch_on: block.next_protocol_switch_on,
        txn_counter: block.txn_counter,
        state_proof_tracking: block.state_proof_tracking.clone(),
        prev512: block.prev512,
        txn256: block.txn256,
        txn512: block.txn512,
        upgrade_propose: block.upgrade_propose.clone(),
        upgrade_delay: block.upgrade_delay,
        upgrade_approve: block.upgrade_approve,
        expired_participation_accounts: block.expired_participation_accounts.clone(),
        absent_participation_accounts: block.absent_participation_accounts.clone(),
        load: block.load,
        congestion_tax: block.congestion_tax,
    };

    let delta = StateDelta {
        accts: AccountDeltas {
            accts,
            app_resources,
            asset_resources,
        },
        kv_mods,
        txids,
        txleases: if txleases.is_empty() {
            None
        } else {
            Some(txleases)
        },
        creatables,
        hdr: Some(hdr),
        // Closes #586: mirrors go's `endOfBlock` (`ledger/eval/eval.go:1391-1400`),
        // which reads the cow's (post-`apply.StateProof`) `StateProofNextRound`
        // back into the header's `StateProofTracking[StateProofBasic].NextRound`.
        // For any block received from the wire (the state proof security-relevant
        // path this issue is about), `block.state_proof_tracking` already carries
        // that real value from go-algorand's own block production -- so reading
        // it back out of the header we just built is exactly the cow readback,
        // without needing a separate per-round mutable tracking field threaded
        // through `apply_transaction_inner`.
        state_proof_next: Round(crate::block_header::state_proof_next_round(
            &block.state_proof_tracking,
        )),
        prev_timestamp,
        totals: store.account_totals(),
    };

    // Preserve the pre-#586 contract: ApplyData is only actually returned
    // (non-empty) when the caller opted in via `capture_apply_data`, even
    // though it's now always populated internally above (needed to attribute
    // Acfg/Appl *create* resource deltas to the right id -- see step 3b).
    let apply_data = if capture_apply_data {
        apply_data
    } else {
        Vec::new()
    };

    Ok((delta, apply_data))
}

/// Collect all addresses referenced by a transaction (sender, receiver, etc.).
///
/// Deliberately does not recurse into inner transactions -- an address only
/// referenced by an inner app call isn't knowable from the top-level
/// transaction fields alone (issue #190/#604). For
/// [`apply_block_with_delta_mode_and_apply_data`], that gap is closed by a
/// different mechanism (step 3c's `RecordingStore`-captured `touches`,
/// which sees every address actually mutated regardless of nesting depth)
/// rather than by extending this function -- see that function's step 2b
/// doc comment. The other caller (this function's use inside `Execute`
/// mode's per-group delta capture, gated by
/// `sqlite::block_state_delta_is_complete`) had the same gap until issue
/// #609, which closed it the same way: a group-scoped
/// [`crate::recording_store::RecordingStore`] wraps `store` for the
/// duration of each group's apply (see the `capture_group_deltas` branch
/// below), and any address only ever touched by that group's inner
/// transactions is merged into the group's pre-image map from the
/// wrapper's `touches.accounts`, using each address's actual first-touch
/// pre-mutation value.
pub(crate) fn collect_txn_addresses(
    txn: &algo_types::Transaction,
    addrs: &mut std::collections::HashSet<Address>,
) {
    addrs.insert(txn.sender);
    if !txn.receiver.is_zero() {
        addrs.insert(txn.receiver);
    }
    if !txn.close_remainder_to.is_zero() {
        addrs.insert(txn.close_remainder_to);
    }
    if let Some(ar) = txn.asset_receiver {
        if !ar.is_zero() {
            addrs.insert(ar);
        }
    }
    if let Some(asnd) = txn.asset_sender {
        if !asnd.is_zero() {
            addrs.insert(asnd);
        }
    }
    if let Some(ac) = txn.asset_close_to {
        if !ac.is_zero() {
            addrs.insert(ac);
        }
    }
    if let Some(fa) = txn.freeze_account {
        if !fa.is_zero() {
            addrs.insert(fa);
        }
    }
    // App call accounts array.
    if let Some(ref accts) = txn.accounts {
        for a in accts {
            addrs.insert(*a);
        }
    }
    // Heartbeat target: the account whose last-heartbeat the transaction sets.
    if let Some(ref hb) = txn.heartbeat {
        if !hb.address.is_zero() {
            addrs.insert(hb.address);
        }
    }
}

/// go `BlockEvaluator.transaction`'s prologue for top-level payset
/// transaction `index`, run wherever go's evaluator validates (a validating
/// apply, the proposal check, block generation: [`ApplyContext::checkdup`]
/// is set): `BlockHeader.Alive` and `checkDup`
/// ([`crate::check_dup::BlockCheckDup`]), then the authorizer. The one place
/// both apply loops run it, so the order and the checks cannot drift; every
/// rejection is the proposal check's verdict.
pub(crate) fn txn_prologue<S: crate::store_trait::LedgerStore>(
    store: &S,
    ctx: &ApplyContext,
    genesis_rule: &algo_types::genesis_restore::GenesisRestoreRule<'_>,
    stx: &SignedTransaction,
    index: usize,
) -> Result<(), AlgoError> {
    let Some(checkdup) = &ctx.checkdup else {
        // A validating context without the block's `checkDup` state (a
        // caller that builds its own `ApplyContext`): go's `Alive` and the
        // authorizer still run; only `checkDup` needs the block's txids.
        if ctx.validate {
            crate::check_dup::alive(Round(ctx.round), &ctx.consensus, genesis_rule, stx)?;
            check_authorizer_for(store, stx, None)?;
        }
        return Ok(());
    };
    let mut checkdup = checkdup.borrow_mut();
    checkdup.check(store, &ctx.consensus, genesis_rule, stx, index)?;
    let txid = checkdup.txids().get(index).copied();
    if let Err(e) = check_authorizer_for(store, stx, txid) {
        checkdup.record_violation(index, &e.to_string());
        return Err(e);
    }
    Ok(())
}

/// Apply one atomic transaction group's transactions against `store`, in
/// payset order, threading a shared [`GroupBudget`] for pooled Execute-mode
/// AVM budget accounting (matches go-algorand's per-group `feeCredit`
/// pooling).
///
/// Factored out of `apply_block_impl`'s `Execute` arm (issue #609) so the
/// exact same per-transaction dispatch logic can run against either the
/// real ledger store or a group-scoped [`crate::recording_store::RecordingStore`]
/// wrapper, without duplicating it -- the caller picks which by choosing
/// what `S` is instantiated with at the call site.
/// Check that the address that actually authorized `stx` (via a valid
/// signature -- `stx.auth_addr` if set, else the sender) matches whatever
/// address the sender has been rekeyed to per the ledger's account state.
/// Matches go-algorand's authorizer-vs-`AuthAddr` check
/// (`ledger/eval/eval.go:1264-1277`, run only when `eval.validate`): the
/// signature itself was already checked against `txn.Authorizer()`
/// upstream (this repo: `algo_validate::verify_transaction_signature`,
/// using the wire-declared `stx.auth_addr`) -- this is the separate,
/// ledger-state-aware check that the wire-declared authorizer is actually
/// the one the sender's account has rekeyed to, not an attacker-chosen
/// address with its own valid key. Run by [`txn_prologue`] wherever go's
/// evaluator validates (block validation, the proposal check, block
/// generation, simulate), never on replay of an already-certified block.
///
/// `txid` names the transaction when known (a block's stripped payset
/// transaction hashes to the restored txid only with its genesis fields
/// restored).
fn check_authorizer_for<L: crate::store_trait::LedgerStore>(
    store: &L,
    stx: &SignedTransaction,
    txid: Option<algo_types::Digest>,
) -> Result<(), AlgoError> {
    let sender = stx.txn.sender;
    let correct_authorizer = store
        .get_account(&sender)
        .and_then(|a| a.auth_addr)
        .unwrap_or(sender);
    let actual_authorizer = stx.auth_addr.unwrap_or(sender);
    if actual_authorizer != correct_authorizer {
        let txid = txid.unwrap_or_else(|| algo_codec::compute_txn_id(&stx.txn));
        // go returns this text bare (`fmt.Errorf`), and simulate and the
        // proposal check report it as is: typed as already framed.
        return Err(algo_error::authorizer_rejection(
            txid,
            correct_authorizer,
            actual_authorizer,
        ));
    }
    Ok(())
}

/// The per-group state of an [`ApplyContext`] (and the caller's group
/// bookkeeping) that applying a member can change, captured so a failed group
/// leaves no trace: go applies a group to a child cow that is dropped when any
/// member fails. Only these cells are restored here: the STORE effects of the
/// failed members are rolled back by the caller's own snapshot
/// (`apply_transaction`'s per-transaction `restore_snapshot`, and the block
/// level rollback of a failed apply).
///
/// No caller reads these cells after a failed group: the block apply returns
/// the error (`final_txn_counter` / `final_state_proof_next` are only set from
/// a successful apply), the proposer's per-group pass builds a fresh context
/// per call (`proposal_eval`, which reads `final_txn_counter` only on success),
/// and the simulator does not go through this function at all (it applies the
/// members itself and only reads `failed_eval_delta` / `txn_index` after a
/// failure). The restore keeps the context consistent for any future caller.
///
/// Deliberately NOT restored:
/// * `failed_eval_delta`: it exists to carry the failing member's partial
///   EvalDelta out to the tracer / simulator (CLAUDE.md, "Simulation
///   EvalDelta-on-Error Semantics"); it is only written on failure.
/// * `kv_mods_recorder`: an append-only recorder read by the caller only after
///   a successful block (a failed block drops it).
struct GroupCells {
    state_proof_next: u64,
    txn_counter: u64,
    fees_collected: u64,
    txn_index: usize,
    fee_credit: u64,
    fee_residue: u64,
    global_txn_idx: usize,
    apply_data_len: Option<usize>,
    /// The block's `checkDup` records before the group
    /// ([`crate::check_dup::BlockCheckDup::mark`]).
    checkdup_mark: Option<crate::check_dup::DupMark>,
}

impl GroupCells {
    fn capture(
        ctx: &ApplyContext,
        global_txn_idx: usize,
        apply_data_out: &Option<&mut Vec<ApplyData>>,
    ) -> Self {
        Self {
            state_proof_next: ctx.state_proof_next.get(),
            txn_counter: ctx.txn_counter.get(),
            fees_collected: ctx.fees_collected.get(),
            txn_index: ctx.txn_index.get(),
            fee_credit: ctx.fee_credit.get(),
            fee_residue: ctx.fee_residue.get(),
            global_txn_idx,
            apply_data_len: apply_data_out.as_ref().map(|v| v.len()),
            checkdup_mark: ctx.checkdup.as_ref().map(|c| c.borrow().mark()),
        }
    }

    fn restore(
        &self,
        ctx: &ApplyContext,
        global_txn_idx: &mut usize,
        apply_data_out: &mut Option<&mut Vec<ApplyData>>,
    ) {
        ctx.state_proof_next.set(self.state_proof_next);
        ctx.txn_counter.set(self.txn_counter);
        ctx.fees_collected.set(self.fees_collected);
        ctx.txn_index.set(self.txn_index);
        ctx.fee_credit.set(self.fee_credit);
        ctx.fee_residue.set(self.fee_residue);
        *global_txn_idx = self.global_txn_idx;
        if let (Some(out), Some(len)) = (apply_data_out.as_mut(), self.apply_data_len) {
            out.truncate(len);
        }
        if let (Some(checkdup), Some(mark)) = (&ctx.checkdup, self.checkdup_mark) {
            checkdup.borrow_mut().rollback_to(mark);
        }
    }
}

/// go's `BlockEvaluator.transaction` frames a `checkMinBalance` failure
/// `transaction <txid>: ` (`ledger/eval/eval.go`). The top-level apply returns
/// it typed and unframed ([`algo_error::min_balance_rejected`]); the group
/// loops, which know the member's txid, frame it here. `idx` is the member's
/// position in the block (the `checkDup` txid list).
fn frame_apply_error(
    err: AlgoError,
    ctx: &ApplyContext,
    genesis_rule: &algo_types::genesis_restore::GenesisRestoreRule<'_>,
    stx: &SignedTransaction,
    idx: usize,
) -> AlgoError {
    algo_error::frame_min_balance(err, || {
        let hashed = ctx
            .checkdup
            .as_ref()
            .and_then(|c| c.borrow().txids().get(idx).copied());
        hashed
            .unwrap_or_else(|| {
                let (genesis_id, genesis_hash) = genesis_rule.restored_genesis(stx);
                algo_codec::compute_txn_id_with_genesis(&stx.txn, genesis_id, genesis_hash)
            })
            .to_string()
    })
}

/// Apply one atomic group; on failure everything in [`GroupCells`] is restored.
#[allow(clippy::too_many_arguments)]
fn apply_group_transactions<S: crate::store_trait::LedgerStore>(
    store: &mut S,
    group: &[&SignedTransaction],
    ctx: &ApplyContext,
    genesis_rule: &algo_types::genesis_restore::GenesisRestoreRule<'_>,
    group_budget: &mut GroupBudget,
    group_box_budget: &mut BoxBudgetState,
    tracer: Option<&mut dyn EvalTracer>,
    mut apply_data_out: Option<&mut Vec<ApplyData>>,
    global_txn_idx: &mut usize,
    failed_txn: &mut Option<usize>,
) -> Result<(), AlgoError> {
    let cells = GroupCells::capture(ctx, *global_txn_idx, &apply_data_out);
    let result = apply_group_transactions_inner(
        store,
        group,
        ctx,
        genesis_rule,
        group_budget,
        group_box_budget,
        tracer,
        apply_data_out.as_deref_mut(),
        global_txn_idx,
        failed_txn,
    );
    if result.is_err() {
        cells.restore(ctx, global_txn_idx, &mut apply_data_out);
    }
    result
}

#[allow(clippy::too_many_arguments)]
fn apply_group_transactions_inner<S: crate::store_trait::LedgerStore>(
    store: &mut S,
    group: &[&SignedTransaction],
    ctx: &ApplyContext,
    genesis_rule: &algo_types::genesis_restore::GenesisRestoreRule<'_>,
    group_budget: &mut GroupBudget,
    group_box_budget: &mut BoxBudgetState,
    mut tracer: Option<&mut dyn EvalTracer>,
    mut apply_data_out: Option<&mut Vec<ApplyData>>,
    global_txn_idx: &mut usize,
    failed_txn: &mut Option<usize>,
) -> Result<(), AlgoError> {
    // Shared across every member of this atomic group so `gload`/`gloads`/
    // `gloadss` in a later transaction can see whether an earlier sibling
    // actually ran a program (see `GroupInfo::ran_program`) and read back
    // the real values it wrote (see `GroupInfo::scratch`).
    let ran_program = RefCell::new(vec![false; group.len()]);
    let scratch = RefCell::new(vec![None; group.len()]);
    let group_txid_cache = crate::avm_context::GroupTxidCache::default();
    let group_created = crate::apply::GroupCreatedResources::default();
    let group_effects = GroupEffects::new(group.len());
    for (gi_idx, stx) in group.iter().enumerate() {
        ctx.txn_index.set(*global_txn_idx);
        txn_prologue(&*store, ctx, genesis_rule, stx, *global_txn_idx).inspect_err(|_| {
            *failed_txn = Some(*global_txn_idx);
        })?;
        let gi = GroupInfo {
            txns: group,
            index: gi_idx,
            ran_program: &ran_program,
            scratch: &scratch,
            txid_cache: &group_txid_cache,
            created: &group_created,
            effects: &group_effects,
        };
        if stx.txn.txn_type == "appl" {
            // App-call opcode budget is pooled across the whole atomic
            // group's top-level app calls only when `EnableAppCostPooling`
            // is set for this block's protocol version (go: v30+,
            // `config/consensus.go`). Before that, go-algorand gives each
            // top-level app call its own independent `MaxAppProgramCost`
            // budget (`data/transactions/logic/eval.go`'s
            // `remainingBudget()`, taken when `PooledApplicationBudget ==
            // nil`) -- see issue #1254. Reset the shared budget to a fresh
            // single-call allotment right before each top-level app call so
            // no cost carries over between group members when pooling is
            // disabled.
            if !ctx.consensus.enable_app_cost_pooling {
                *group_budget = GroupBudget::new(1);
            }
            // Fresh per-call re-borrow via explicit `match`-bound reborrow.
            // The inner `&mut dyn EvalTracer` lives only for the duration
            // of this synchronous call; matching binds a fresh borrow with
            // a local lifetime that the borrow checker can prove doesn't
            // outlive the call.
            let tracer_ref: Option<&mut dyn EvalTracer> = match tracer {
                Some(ref mut t) => Some(&mut **t),
                None => None,
            };
            let ad = apply_transaction_with_budget(
                store,
                stx,
                ctx,
                0,
                Some(&mut *group_budget),
                Some(&mut *group_box_budget),
                Some(&gi),
                tracer_ref,
            )
            .map_err(|e| frame_apply_error(e, ctx, genesis_rule, stx, *global_txn_idx))
            .inspect_err(|_| {
                *failed_txn = Some(*global_txn_idx);
            })?;
            group_effects.record(gi_idx, &ad);
            if let Some(out) = apply_data_out.as_deref_mut() {
                out.push(ad);
            }
        } else {
            let ad = apply_transaction(store, stx, ctx, 0)
                .map_err(|e| frame_apply_error(e, ctx, genesis_rule, stx, *global_txn_idx))
                .inspect_err(|_| {
                    *failed_txn = Some(*global_txn_idx);
                })?;
            group_effects.record(gi_idx, &ad);
            if let Some(out) = apply_data_out.as_deref_mut() {
                out.push(ad);
            }
        }
        *global_txn_idx += 1;
    }
    Ok(())
}

/// Copy of `block` whose payset transactions carry the genesis id/hash the
/// block stores only once in its header, or `None` if nothing needs
/// restoring. Built on the single shared, protocol-aware rule
/// ([`algo_types::genesis_restore`], go's `DecodeSignedTxn`; issue #1704).
///
/// The pre-check is an allocation-free `any()` of pure compares (one
/// protocol lookup per block); when restoration is needed the block is
/// cloned exactly once and restored in place.
fn block_with_restored_genesis_fields(
    block: &Block,
    rule: &algo_types::genesis_restore::GenesisRestoreRule<'_>,
) -> Option<Block> {
    if !block.payset.iter().any(|stx| rule.needs_restore(stx)) {
        return None;
    }
    let mut b = block.clone();
    for stx in &mut b.payset {
        rule.restore(stx);
    }
    Some(b)
}

/// Apply a full block to the ledger state (internal implementation).
///
/// Updates rewards parameters from the block header, then applies each
/// transaction in payset order. Finally updates `current_round`.
///
/// In `Replay` mode, recorded EvalDeltas from block data are used directly.
/// In `Execute` mode, AVM programs are run to produce results.
///
/// When `validate` is true, end-of-block participation validation checks
/// are run (matching Go's `eval.validate`). When false (replay/catchup),
/// only the apply-side state transitions run.
///
/// On error, rewards state is restored to its pre-block values. Note that
/// account mutations from earlier successful transactions in the payset are
/// NOT rolled back — the caller should treat the state as corrupted on error.
/// In practice, committed blocks are already validated and should never
/// produce errors — the checks here are defensive safety nets.
#[allow(clippy::too_many_arguments)]
fn apply_block_impl<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
    mode: ApplyMode,
    validate: bool,
    tracer: Option<&mut dyn EvalTracer>,
    group_deltas: Option<&mut crate::txn_group_delta_tracer::TxnGroupDeltaTracer>,
    apply_data_out: Option<&mut Vec<ApplyData>>,
    kv_mods_out: Option<&mut KvModsMap>,
) -> Result<(), AlgoError> {
    apply_block_impl_ex(
        store,
        block,
        mode,
        validate,
        tracer,
        group_deltas,
        apply_data_out,
        kv_mods_out,
        false,
    )
}

/// [`apply_block_impl`] with a `scratch` switch used by the shadow-execute
/// diagnostic ([`crate::shadow_execute`]): a scratch apply stops after the
/// consensus-relevant state transitions (transactions, end-of-block
/// participation, round/protocol/txn-counter bookkeeping) and skips the
/// auxiliary tracker writes (block/txtail rows, retention pruning, state
/// proof and voters caches) that the caller's real apply performs next.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_block_impl_ex<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
    mode: ApplyMode,
    validate: bool,
    tracer: Option<&mut dyn EvalTracer>,
    group_deltas: Option<&mut crate::txn_group_delta_tracer::TxnGroupDeltaTracer>,
    apply_data_out: Option<&mut Vec<ApplyData>>,
    kv_mods_out: Option<&mut KvModsMap>,
    scratch: bool,
) -> Result<(), AlgoError> {
    apply_block_impl_probe(
        store,
        block,
        mode,
        validate,
        tracer,
        group_deltas,
        apply_data_out,
        kv_mods_out,
        scratch,
        None,
    )
}

/// Side channel of an apply for the proposer's evaluator (block assembly,
/// issue #1776): what it asks the apply to do ([`ProbeRequest`], set by the
/// caller before the call) and what the apply reports back
/// ([`ProbeOutput`], read by the caller after it). Kept in separate structs
/// so an input is never mistaken for a result (issue #1799).
#[derive(Debug, Default)]
pub struct ExecProbe {
    /// Inputs.
    pub request: ProbeRequest,
    /// Outputs; only meaningful after the apply returned.
    pub out: ProbeOutput,
}

/// What an apply is asked to do beyond a plain apply (see [`ExecProbe`]).
#[derive(Debug, Default, Clone)]
pub struct ProbeRequest {
    /// Apply only the transactions (go per-group `TransactionGroup`)
    /// and skip the block epilogue (end-of-block participation updates,
    /// proposer payout, `record_proposal`, round / protocol / txn-counter
    /// bookkeeping, lease purge). The proposer runs that epilogue exactly
    /// once, in the final scratch apply of the whole payset.
    pub skip_epilogue: bool,
    /// The block-start rewards-pool withdrawal ([`withdraw_block_rewards`])
    /// is already part of the state this apply runs on: a later group of the
    /// pool's pending block (`proposal_eval::evaluate_group`), where go's
    /// single `BlockEvaluator` ran `StartEvaluator` once for the whole block.
    pub pool_withdrawn: bool,
    /// Compute [`ProbeOutput::final_fee_sink_available`]. Only the proposer's
    /// final scratch apply asks; per-group overlay runs and plain applies
    /// skip the account read and min-balance scan.
    pub want_fee_sink_available: bool,
    /// Run go's `validateForPayouts` (see `validate_proposer_payout`)
    /// in the end-of-block step even though the rest of the apply is not in
    /// validating mode. Used by the scratch proposal check so a peer's
    /// payout / fees / proposer header fields are judged against the
    /// pre-block state without turning on every other validate-mode check.
    pub validate_payouts: bool,
    /// Run go's `Alive` and `checkDup` (see
    /// [`crate::check_dup::BlockCheckDup`]) even though the apply is not in
    /// validating mode, and report the first rejection in
    /// [`ProbeOutput::dup_violation`]. Set by the agreement proposal check
    /// (go `Ledger.Validate`'s verdict) and by block generation (go's
    /// Generate + Validate evaluator).
    pub check_dup: bool,
    /// The payset's txids (as the txtail records them), when the caller
    /// already hashed them; otherwise the apply hashes them for `checkDup`.
    pub txids: Option<Vec<algo_types::Digest>>,
    /// Hand the `checkDup` ledger half (the payset's txids and the confirmed
    /// set the apply loaded) back in [`ProbeOutput::ledger_dups`], for a
    /// caller that continues with the same payset (the proposal check's
    /// pre-pass, issue #2134). Needs [`Self::check_dup`].
    pub keep_ledger_dups: bool,
    /// The txids and leases the earlier groups of the same pending block
    /// hold, when the caller keeps them across groups (the pool's evaluator,
    /// issue #2131): `checkDup` then starts from them instead of an empty
    /// block. `None`: a fresh owned set for this apply.
    ///
    /// Only honoured together with [`Self::check_dup`] (or a validating
    /// apply): without a `checkDup` nothing would read or extend it, which is
    /// a caller bug (`debug_assert!` in the apply). Cloned, not taken, so the
    /// caller's handle stays valid for what it does after the apply.
    ///
    /// Single owner: the caller extends it from one evaluation at a time (the
    /// one holding `&mut PendingOverlay`); the shared `checkDup` is not atomic
    /// across its check and its record ([`crate::check_dup::SharedBlockDups`]).
    pub block_dups: Option<crate::check_dup::SharedBlockDups>,
    /// Evaluate as a block *generator* (pool admission, block assembly):
    /// go `EvaluatorOptions.Generate` / `roundCowState.generate`, carried
    /// into [`ApplyContext::generate`]. Policies that must never affect
    /// validation (see [`check_close_min_balance`]) consult it; no
    /// validation path sets it.
    pub generate: bool,
    /// Compute go's expired / absent participation lists from the state
    /// the payset leaves behind (go `generateKnockOfflineAccountsList` runs in
    /// `endOfBlock`, after every transaction; issue #1795). The set holds the
    /// proposer's own participating addresses, which go never lists. Only the
    /// proposer's final scratch apply asks.
    pub knock_offline_exclude: Option<std::sync::Arc<std::collections::HashSet<Address>>>,
    /// Stop with an error before the next transaction group once this is set:
    /// go's `eval.Eval` checks its `ctx` between groups. Set by the agreement
    /// proposal check, whose caller may have cancelled the validation.
    pub cancelled: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

/// What an apply reports back to its [`ExecProbe`] caller.
#[derive(Debug, Default)]
pub struct ProbeOutput {
    /// The latest prologue (`Alive` / `checkDup` / authorizer) rejection
    /// when [`ProbeRequest::check_dup`] (or validation) ran it: the payset
    /// index it rejected and go's error text.
    pub dup_violation: Option<(usize, String)>,
    /// The `checkDup` ledger half, when [`ProbeRequest::keep_ledger_dups`].
    pub ledger_dups: Option<crate::check_dup::LedgerDups>,
    /// Payset index of the transaction whose apply failed. `None` when the
    /// apply did not fail, or failed in a group-level step that no single
    /// transaction owns.
    pub failed_txn_index: Option<usize>,
    /// The transaction counter after every top-level and inner transaction
    /// of the block (go's `block.TxnCounter`); only set on success.
    pub final_txn_counter: u64,
    /// The fees the block's transactions paid, top-level and inner, excluding
    /// fee-sink senders (go `eval.state.feesCollected`, issue #1908); only set
    /// on success. The header's `FeesCollected` must equal it.
    pub final_fees_collected: u64,
    /// The `StateProofNextRound` after every state proof transaction of the
    /// block (go `cow.GetStateProofNextRound()` at `endOfBlock`, issue
    /// #1791); only set on success. `Some(n)`: a state proof was applied and
    /// `n` is the resulting round; `None`: none was applied, so the template
    /// (previous header) value stands. No previous-header lookup is involved.
    pub final_state_proof_next: Option<u64>,
    /// The fee sink's available balance (`micro_algos - min balance`, floored
    /// at 0, rewards NOT applied) once every transaction of the block has been
    /// applied, before the epilogue: go `eval.state.lookup(FeeSink)
    /// .AvailableBalance(&proto)` in `proposerPayout()` (issue #1794). Only
    /// set on success, and only when [`ProbeRequest::want_fee_sink_available`].
    pub final_fee_sink_available: Option<u64>,
    /// Result of [`ProbeRequest::knock_offline_exclude`] for a store that
    /// cannot enumerate its modified accounts (computed in the pass); only
    /// set on success.
    pub knock_offline_lists: Option<KnockOfflineLists>,
    /// Result of [`ProbeRequest::knock_offline_exclude`] for a store that
    /// can ([`crate::store_trait::LedgerStore::pending_modified_addresses`]):
    /// the post-payset state of the modified accounts, from which the lists
    /// are computed after the proposer has kept the payset (issue #1885). A
    /// discarded (oversize / failed) pass costs only this small capture.
    pub knock_offline_modified: Option<KnockOfflineModified>,
}

/// The post-payset state of the accounts a payset modified, as captured by a
/// scratch pass (see [`ProbeOutput::knock_offline_modified`]). `None` marks an
/// account the payset removed.
#[derive(Debug, Default, Clone)]
pub struct KnockOfflineModified {
    pub accounts: std::collections::BTreeMap<Address, Option<algo_types::AccountData>>,
}

/// What the proposer asks of its final scratch pass: the expired / absent
/// lists inputs, skipping its own participating addresses.
#[derive(Debug, Clone, Default)]
pub struct ListsRequest {
    /// Shared (not cloned under the ledger mutex).
    pub own_addresses: std::sync::Arc<std::collections::HashSet<Address>>,
}

/// The accounts a proposer lists in `ParticipationUpdates` (go
/// `ExpiredParticipationAccounts` / `AbsentParticipationAccounts`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct KnockOfflineLists {
    pub expired: Vec<Address>,
    pub absent: Vec<Address>,
}

/// go `generateKnockOfflineAccountsList` (`ledger/eval/eval.go`): the expired
/// and absent participation accounts a proposer lists, computed over `store`
/// as of `round` -- the state AFTER the block's payset, which is also the state
/// [`validate_expired_online_accounts`] / [`validate_absent_online_accounts`]
/// judge the lists against (issue #1795).
///
/// Candidates follow go: every online account (go's top-N online accounts of
/// the previous round, whose data is unchanged unless modified) plus the
/// accounts the block modified, with their post-payset data and whatever their
/// status -- an offline (suspended) account that still holds voting keys can be
/// expired. `touched` approximates "modified": the addresses the payset's
/// top-level transactions name. An under-approximation only shortens the list,
/// which validators accept (they check what is listed, never completeness).
///
/// Per candidate, in ascending address order (go iterates a Go map; any order
/// is valid): zero rewards-adjusted balance (`MicroAlgosWithRewards.IsZero()`,
/// an account being closed) and `exclude` (the proposer's own addresses) are
/// skipped; a non-empty vote key with `VoteLastValid < round` is expired
/// (no other condition: `VoteLastValid == 0` counts, as in go) and takes
/// precedence over suspension; otherwise an `Online`, `IncentiveEligible`
/// account is suspended when [`is_absent`] or the active challenge says so.
/// Absence is judged like go's `validateAbsentOnlineAccounts`: the total and
/// the account's stake come from the balance-round lookback
/// (`onlineStake()` / `lookupAgreement().VotingStake()`), the last-seen round
/// from the post-payset record. Each list is capped at its consensus maximum.
pub fn knock_offline_lists<L: crate::store_trait::LedgerStore>(
    store: &L,
    round: u64,
    consensus: &ConsensusParams,
    exclude: &std::collections::HashSet<Address>,
    touched: &[Address],
) -> KnockOfflineLists {
    let mut modified = KnockOfflineModified::default();
    for addr in touched {
        if addr.is_zero() {
            continue;
        }
        if let Some(acct) = store.get_account(addr) {
            modified.accounts.insert(*addr, Some(acct));
        }
    }
    knock_offline_lists_from_modified(store, round, consensus, exclude, &modified)
}

/// [`knock_offline_lists`] with the modified accounts' post-payset state
/// given explicitly (captured by a scratch pass, see
/// [`ProbeOutput::knock_offline_modified`]) and `store` being the committed
/// ledger the payset was evaluated against. An account in `modified` replaces
/// (or, when `None`, removes) its online-set entry, exactly as if the payset
/// had been applied to `store`. This is what lets the proposer compute the
/// lists once, after the exact size check, without re-executing the payset
/// (issue #1885).
pub fn knock_offline_lists_from_modified<L: crate::store_trait::LedgerStore>(
    store: &L,
    round: u64,
    consensus: &ConsensusParams,
    exclude: &std::collections::HashSet<Address>,
    modified: &KnockOfflineModified,
) -> KnockOfflineLists {
    let mut scan = KnockOfflineScan::new(store, round, consensus, exclude, modified);
    while scan.step(store, usize::MAX) == KnockScanProgress::More {}
    scan.into_lists()
}

/// Candidate rows one ledger-mutex hold may scan in the proposer's chunked
/// knock-offline selection (issue #1895); see
/// [`knock_offline_lists_from_modified_chunked`].
pub const KNOCK_SCAN_CHUNK_ROWS: usize = 1_024;

/// Whether a [`KnockOfflineScan`] has more work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnockScanProgress {
    /// Call [`KnockOfflineScan::step`] again.
    More,
    /// The lists are final ([`KnockOfflineScan::into_lists`]).
    Done,
}

/// A resumable [`knock_offline_lists_from_modified`] (issue #1895). The
/// candidate stream is address-ordered, so the scan keeps the last address it
/// passed (`cursor`) and each [`Self::step`] resumes strictly after it. This
/// lets the proposer re-take the ledger mutex between bounded chunks instead
/// of holding it for the whole online-set walk. The scan holds no reference to
/// the store: the caller must hand every step the SAME committed state (it
/// checks the ledger round is unchanged between chunks and abandons the scan
/// otherwise), so the lists are never computed from mixed states.
pub struct KnockOfflineScan<'a> {
    round: u64,
    consensus: &'a ConsensusParams,
    exclude: &'a std::collections::HashSet<Address>,
    touched: std::iter::Peekable<
        std::collections::btree_map::Iter<'a, Address, Option<algo_types::AccountData>>,
    >,
    lists: KnockOfflineLists,
    max_expired: usize,
    max_absent: usize,
    /// Balance round whose history the stake figures come from.
    brnd: u64,
    history_uncertain: bool,
    /// Lazily fetched balance-round total online stake (outer `None`: not yet
    /// fetched; inner `None`: undeterminable).
    total_cache: Option<Option<u64>>,
    challenge: crate::heartbeat::Challenge,
    /// Last candidate address passed; the next chunk starts after it.
    cursor: Option<Address>,
    finished: bool,
}

impl<'a> KnockOfflineScan<'a> {
    /// Set up the scan: the cheap per-proposal reads (history marker,
    /// active challenge) happen here, under the caller's first hold.
    pub fn new<L: crate::store_trait::LedgerStore>(
        store: &L,
        round: u64,
        consensus: &'a ConsensusParams,
        exclude: &'a std::collections::HashSet<Address>,
        modified: &'a KnockOfflineModified,
    ) -> Self {
        let max_expired = consensus.max_proposed_expired_online_accounts;
        let max_absent = consensus.payouts_max_mark_absent;
        // The payset's touched accounts overwrite the base data with their
        // end-of-block state (go: `mods.Accts.GetData`). Like go, the online
        // set is only a candidate source while suspensions are enabled
        // (`if maxSuspensions > 0 { GetKnockOfflineCandidates }`); otherwise
        // only the modified accounts are considered and the online set is not
        // read. The online set is streamed in ascending address order and
        // merged with the (few) touched accounts, so the scan stops as soon as
        // both lists are full instead of decoding and sorting every online
        // account (issue #1817).
        let mut scan = KnockOfflineScan {
            round,
            consensus,
            exclude,
            touched: modified.accounts.iter().peekable(),
            lists: KnockOfflineLists::default(),
            max_expired,
            max_absent,
            brnd: 0,
            history_uncertain: false,
            total_cache: None,
            challenge: crate::heartbeat::Challenge::default(),
            cursor: None,
            finished: max_expired == 0 && max_absent == 0,
        };
        if scan.finished {
            return scan;
        }
        #[cfg(any(test, feature = "test-hooks"))]
        crate::shadow_execute::test_hooks::note_knock_offline();

        // Absence inputs. The total online stake is the balance-round lookback
        // total on the same history basis as each account's stake
        // (`balance_round_total_online_stake`: supply snapshot, else derived
        // from the `onlineaccounts` history), fetched lazily at the first
        // candidate that needs the stake-based lag test. If it cannot be
        // determined the lag test is undecidable and skipped -- an empty list
        // is always valid -- and that is logged once per process, not per
        // block. The challenge-failure test needs no stake and keeps working.
        let brnd = algo_agreement::balance_round(algo_types::Round(round), consensus);
        scan.brnd = brnd.0;
        // Synthetic history rows (legacy-database upgrade): go's stake figures
        // cannot be reproduced yet, so nobody is listed by lag.
        // A marker read error is also "uncertain": never decide on rows that
        // may be synthetic.
        scan.history_uncertain = max_absent > 0
            && match store.absence_history_uncertain(brnd.0) {
                Ok(false) => false,
                Ok(true) => {
                    note_undecidable_absence(
                        round,
                        brnd.0,
                        &AlgoError::Ledger {
                            message: "online-account history was synthesized at upgrade"
                                .to_string(),
                        },
                    );
                    true
                }
                Err(e) => {
                    note_undecidable_absence(round, brnd.0, &e);
                    true
                }
            };
        if max_absent > 0 {
            let provider = crate::heartbeat::StoreHeaderProvider { store };
            scan.challenge = crate::heartbeat::find_challenge(
                consensus,
                round,
                &provider,
                crate::heartbeat::ChallengePeriod::Active,
            );
        }
        scan
    }

    /// The lists (final once [`Self::step`] returned `Done`).
    pub fn into_lists(self) -> KnockOfflineLists {
        self.lists
    }

    /// go computes `onlineStake()` up front whenever it checks absences, and a
    /// block it cannot compute it for fails: so nothing is listed (challenge
    /// failures included) unless the total can be determined. Fetched lazily
    /// at the first account that would be listed.
    fn total<L: crate::store_trait::LedgerStore>(&mut self, store: &L) -> Option<u64> {
        let (round, brnd) = (self.round, self.brnd);
        *self.total_cache.get_or_insert_with(|| {
            match store.balance_round_total_online_stake(brnd, round) {
                Ok(t) => Some(t),
                Err(e) => {
                    note_undecidable_absence(round, brnd, &e);
                    None
                }
            }
        })
    }

    /// One candidate; `false` once both lists are full (stop the scan).
    fn consider<L: crate::store_trait::LedgerStore>(
        &mut self,
        store: &L,
        addr: Address,
        acct: algo_types::AccountData,
    ) -> bool {
        let round = self.round;
        let lists = &mut self.lists;
        if lists.expired.len() >= self.max_expired && lists.absent.len() >= self.max_absent {
            return false; // both lists are full
        }
        // go skips `MicroAlgosWithRewards.IsZero()` (an account being
        // closed). Rewards are `(level - base) * (micro / unit)`, nonzero only
        // for a nonzero balance, so this is `micro_algos == 0` whichever
        // rewards level (prior round for untouched candidates, post-payset for
        // touched ones) the figure is taken at.
        if acct.micro_algos == 0 || self.exclude.contains(&addr) {
            return true;
        }
        let has_vote_key = acct.vote_id.is_some_and(|v| v != [0u8; 32]);
        if has_vote_key && acct.vote_last_valid < round && lists.expired.len() < self.max_expired {
            lists.expired.push(addr);
            return true; // if marking expired, do not consider suspension
        }
        if lists.absent.len() >= self.max_absent {
            return true; // no more room (more expiries may follow)
        }
        if acct.status != AccountStatus::Online || !acct.incentive_eligible {
            return true;
        }
        let last_seen = crate::heartbeat::last_seen(acct.last_proposed, acct.last_heartbeat);
        // The challenge test needs no lookup, and `is_absent` is false for a
        // never-seen account, so the (database) stake lookup is the last,
        // rarest step.
        if self.challenge.failed(&addr.0, last_seen) {
            if self.total(store).is_some() {
                self.lists.absent.push(addr);
            }
            return true;
        }
        // Cheap prefilter before any database access: the allowable lag is
        // `ABSENT_FACTOR * total / stake`, at least `ABSENT_FACTOR` whenever the
        // stake does not exceed the total, so an account seen within the last
        // `ABSENT_FACTOR` rounds is not absent. (Skipping a candidate only
        // shortens the list, which is always valid.)
        if self.history_uncertain
            || last_seen == 0
            || last_seen.saturating_add(ABSENT_FACTOR) >= round
        {
            return true;
        }
        let Some(total_online_stake) = self.total(store) else {
            return true; // undecidable: the lag test is skipped
        };
        let stake = match lookback_voting_stake(store, round, self.consensus, &addr) {
            Ok(stake) => stake,
            Err(e) => {
                // e.g. no block header at the balance round: undecidable.
                note_undecidable_absence(round, self.brnd, &e);
                return true;
            }
        };
        if is_absent(total_online_stake, stake, last_seen, round) {
            self.lists.absent.push(addr);
        }
        true
    }

    /// Scan at most `max_rows` further candidate rows of `store` (merging in
    /// the touched accounts that fall in the range scanned). `usize::MAX`
    /// finishes the scan in one call.
    pub fn step<L: crate::store_trait::LedgerStore>(
        &mut self,
        store: &L,
        max_rows: usize,
    ) -> KnockScanProgress {
        if self.finished {
            return KnockScanProgress::Done;
        }
        // Merge the ordered online stream with the touched accounts (which
        // win on an address present in both).
        if self.max_absent > 0 {
            let after = self.cursor;
            let (round, challenge_round) = (self.round, self.challenge.round);
            let next = store.for_each_knock_offline_candidate_page(
                round,
                challenge_round,
                after.as_ref(),
                max_rows,
                &mut |addr, acct| {
                    while let Some((t_addr, _)) = self.touched.peek() {
                        if t_addr.0 > addr.0 {
                            break;
                        }
                        let (t_addr, t_acct) = self.touched.next().expect("peeked");
                        if let Some(t_acct) = t_acct {
                            if !self.consider(store, *t_addr, t_acct.clone()) {
                                self.finished = true;
                                return false;
                            }
                        }
                        if *t_addr == addr {
                            return true; // the touched record replaces the online one
                        }
                    }
                    if !self.consider(store, addr, acct) {
                        self.finished = true;
                        return false;
                    }
                    true
                },
            );
            if self.finished {
                return KnockScanProgress::Done;
            }
            if let Some(resume) = next {
                self.cursor = Some(resume);
                return KnockScanProgress::More;
            }
        }
        // The stream is exhausted: the touched accounts past its last address.
        let rest: Vec<_> = self.touched.by_ref().collect();
        for (t_addr, t_acct) in rest {
            if let Some(t_acct) = t_acct {
                if !self.consider(store, *t_addr, t_acct.clone()) {
                    break;
                }
            }
        }
        self.finished = true;
        KnockScanProgress::Done
    }
}

/// [`knock_offline_lists_from_modified`] in bounded ledger holds (issue
/// #1895): `acquire` takes the ledger (a mutex guard) and returns `Ok(None)`
/// when the state the lists must be computed from is gone (the caller's stale
/// check -- a commit landed since the previous chunk); the guard is dropped
/// between chunks of `chunk_rows` candidate rows, and `record_hold` receives
/// each chunk's hold time. Any `Ok(None)` abandons the scan -- lists are never
/// computed from mixed states. With `chunk_rows == usize::MAX` this is one
/// hold, identical to [`knock_offline_lists_from_modified`].
pub fn knock_offline_lists_from_modified_chunked<L, G, E>(
    round: u64,
    consensus: &ConsensusParams,
    exclude: &std::collections::HashSet<Address>,
    modified: &KnockOfflineModified,
    chunk_rows: usize,
    mut acquire: impl FnMut() -> Result<Option<G>, E>,
    mut record_hold: impl FnMut(std::time::Duration),
) -> Result<Option<KnockOfflineLists>, E>
where
    L: crate::store_trait::LedgerStore,
    G: std::ops::Deref<Target = L>,
{
    let mut scan: Option<KnockOfflineScan<'_>> = None;
    loop {
        let Some(guard) = acquire()? else {
            return Ok(None);
        };
        let held = std::time::Instant::now();
        let progress = scan
            .get_or_insert_with(|| {
                KnockOfflineScan::new(&*guard, round, consensus, exclude, modified)
            })
            .step(&*guard, chunk_rows);
        record_hold(held.elapsed());
        drop(guard);
        if progress == KnockScanProgress::Done {
            return Ok(scan.map(KnockOfflineScan::into_lists));
        }
    }
}

/// Log that the stake-based absence test is undecidable (the balance-round
/// total cannot be determined): a warning at most once per five minutes, so a
/// long-lived degradation stays visible without a line per block, and a debug
/// line otherwise.
fn note_undecidable_absence(round: u64, balance_round: u64, err: &AlgoError) {
    use std::sync::atomic::{AtomicU64, Ordering};
    const WARN_EVERY_SECS: u64 = 300;
    static LAST_WARN_SECS: AtomicU64 = AtomicU64::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let last = LAST_WARN_SECS.load(Ordering::Relaxed);
    if last == 0 || now.saturating_sub(last) >= WARN_EVERY_SECS {
        LAST_WARN_SECS.store(now.max(1), Ordering::Relaxed);
        tracing::warn!(
            round,
            balance_round,
            "{err}; not proposing stake-based absences (warned at most every {WARN_EVERY_SECS}s)"
        );
    } else {
        tracing::debug!(
            round,
            balance_round,
            "{err}; no stake-based absences proposed"
        );
    }
}

/// The addresses a payset's top-level transactions name: the accounts a block
/// plausibly modified, as extra [`knock_offline_lists`] candidates.
///
/// This under-approximates go's `modifiedAccounts()`: accounts changed only
/// by inner transactions are missing (heartbeat targets, freeze targets and
/// the other named accounts are included). That merely shortens the proposed
/// expired list (an offline account with keys that only an inner transaction
/// touched is not offered for expiry), and validators accept any valid
/// subset, so the omission is always safe.
pub fn payset_touched_addresses(payset: &[algo_types::SignedTransaction]) -> Vec<Address> {
    let mut addrs = std::collections::HashSet::new();
    for stx in payset {
        collect_txn_addresses(&stx.txn, &mut addrs);
    }
    let mut out: Vec<Address> = addrs.into_iter().collect();
    out.sort_by_key(|a| a.0);
    out
}

/// The accounts `payset` is known not to have modified beyond: its
/// [`payset_touched_addresses`], or `None` when that set cannot be bounded.
/// Checked against go's transaction effects: payments (receiver, close-out
/// credit), asset transfers (sender/clawback, receiver, close-to), freezes
/// (freeze target), keyregs, asset configs and heartbeats (target) only ever
/// modify accounts the transaction itself names, and a rekey changes the
/// sender's own record. Only an application call can modify other accounts
/// (inner transactions), so an `appl` is the one unbounded case.
/// Used to filter lists computed from the pre-payset ledger tip.
pub fn payset_touched_addresses_bounded(payset: &[SignedTransaction]) -> Option<Vec<Address>> {
    if payset
        .iter()
        .any(|s| s.txn.txn_type == algo_types::TxnType::Appl)
    {
        return None;
    }
    Some(payset_touched_addresses(payset))
}

/// [`apply_block_impl_ex`] plus an [`ExecProbe`] out-parameter.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_block_impl_probe<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
    mode: ApplyMode,
    validate: bool,
    mut tracer: Option<&mut dyn EvalTracer>,
    mut group_deltas: Option<&mut crate::txn_group_delta_tracer::TxnGroupDeltaTracer>,
    mut apply_data_out: Option<&mut Vec<ApplyData>>,
    kv_mods_out: Option<&mut KvModsMap>,
    scratch: bool,
    mut probe: Option<&mut ExecProbe>,
) -> Result<(), AlgoError> {
    let skip_epilogue = probe.as_ref().is_some_and(|p| p.request.skip_epilogue);
    let pool_withdrawn = probe.as_ref().is_some_and(|p| p.request.pool_withdrawn);
    let generate = probe.as_ref().is_some_and(|p| p.request.generate);
    let check_payouts = validate || probe.as_ref().is_some_and(|p| p.request.validate_payouts);
    // Index of the transaction whose apply failed (see `ExecProbe`).
    let mut failed_txn: Option<usize> = None;
    // A block's payset stores each transaction without the genesis id/hash
    // (the header carries them; `hgi` marks whether the id was elided).
    // go decodes them back in (`DecodeSignedTxn`), so a program reading
    // `txn TxID` -- or an inner transaction deriving its id from its
    // parent's -- sees the id of the *full* transaction. Executing the AVM
    // on the stored form made every `TxID` differ from go's (issue #1664:
    // a shuffle app hashing `TxID` picked different NFTs).
    //
    // The restored copy is evaluation-local: the block that is *stored* must
    // stay in its stripped (`SignedTxnInBlock`) form, or a node-produced
    // block would carry `gen`/`gh` where go records only `hgi` (issue #1703).
    // Callers hand in stripped blocks by convention; storage does not
    // re-normalise.
    let stored_block = block;
    // Look up consensus parameters from the block's protocol version: the
    // ONE lookup per block, shared by the genesis-restore rule, the apply
    // context below and the txtail builder at the end.
    let consensus =
        consensus_params_for_version(&block.current_protocol).ok_or_else(|| AlgoError::Ledger {
            message: algo_types::genesis_restore::UnknownProtocolError {
                protocol: block.current_protocol.clone(),
            }
            .to_string(),
        })?;
    // The genesis-restore rule is built from those params (no second
    // lookup) and shared by the Execute-mode evaluation copy below and the
    // txtail builder at the end (issue #1707), which hashes the stripped
    // `stored_block` with the restored genesis fields as overrides.
    let genesis_rule =
        algo_types::genesis_restore::GenesisRestoreRule::for_params(&consensus, stored_block);
    // go's `DecodePaysetGroups` fails the whole block on a payset entry that
    // violates `DecodeSignedTxn`'s stripped-form rules (issue #1727): one
    // pass of pure compares on the rule just resolved. A payset still
    // carrying gen/gh is what a Rust-only localnet produced between #1665
    // and #1703 (issue #1703): name that cause and the remedy.
    if let Err((index, error)) = genesis_rule.check_payset(&stored_block.payset) {
        use algo_types::genesis_restore::GenesisFieldError;
        let hint = match error {
            GenesisFieldError::GenesisIdNotEmpty(_) | GenesisFieldError::GenesisHashNotEmpty => {
                " (payset txn carries gen/gh: blocks produced by algod-rust between #1665 and \
                 #1703 are affected; resync from genesis/catchpoint)"
            }
            GenesisFieldError::HasGenesisHashObviated => "",
        };
        return Err(AlgoError::Ledger {
            message: format!("payset txn {index}: {error}{hint}"),
        });
    }
    let restored_block;
    let block = if mode == ApplyMode::Execute {
        match block_with_restored_genesis_fields(block, &genesis_rule) {
            Some(b) => {
                restored_block = b;
                &restored_block
            }
            None => block,
        }
    } else {
        block
    };
    // go runs `Alive`, `checkDup` and the authorizer only in an evaluator
    // with `Validate` set: proposal validation (`Ledger.Validate`) and block
    // generation (`StartEvaluator` with Generate + Validate), never
    // `Ledger.AddBlock` (catchup, certified blocks). Built before any state
    // is touched, so a bad txid count fails the apply cleanly. The txids are
    // the ones the txtail records, hashed once here (or handed over by the
    // pool) and reused for the block's txtail row below (issue #2127).
    let run_check_dup = validate || probe.as_ref().is_some_and(|p| p.request.check_dup);
    let cancelled = probe.as_ref().and_then(|p| p.request.cancelled.clone());
    debug_assert!(
        run_check_dup
            || probe
                .as_ref()
                .is_none_or(|p| p.request.block_dups.is_none()),
        "ProbeRequest::block_dups is only honoured with checkDup on"
    );
    let (checkdup, checked_txtail) = if run_check_dup {
        let txids = match probe.as_mut().and_then(|p| p.request.txids.take()) {
            Some(txids) if txids.len() == stored_block.payset.len() => txids,
            Some(txids) => {
                return Err(AlgoError::Ledger {
                    message: format!(
                        "checkDup: {} txids for a payset of {}",
                        txids.len(),
                        stored_block.payset.len()
                    ),
                })
            }
            None => algo_codec::block_txids_with_rule(stored_block, &genesis_rule),
        };
        // The block's txtail row, from the very txids `checkDup` checks.
        let txtail = algo_codec::build_txtail_from_block_with_txids(stored_block, &txids)?;
        (
            Some(RefCell::new(
                match probe.as_ref().and_then(|p| p.request.block_dups.clone()) {
                    Some(dups) => {
                        crate::check_dup::BlockCheckDup::with_block_dups(block.round.0, txids, dups)
                    }
                    None => crate::check_dup::BlockCheckDup::new(block.round.0, txids),
                },
            )),
            Some(txtail),
        )
    } else {
        (None, None)
    };
    // Issue #570: only allocate the shared box-delta recorder when a caller
    // actually wants `kv_mods` back (Execute mode, via
    // `apply_block_with_delta_mode`) — this keeps the hot Replay-mode sync
    // path free of the extra `Rc<RefCell<_>>` bookkeeping.
    let kv_mods_recorder = kv_mods_out
        .is_some()
        .then(|| std::rc::Rc::new(std::cell::RefCell::new(std::collections::HashMap::new())));
    // Validate round monotonicity.
    let expected = Round(store.current_round().0 + 1);
    if block.round != expected {
        return Err(AlgoError::Ledger {
            message: format!("expected round {}, got {}", expected, block.round),
        });
    }

    // Save rewards state and addresses for rollback on error.
    let prev_rewards_level = store.rewards_level();
    let prev_rewards_rate = store.rewards_rate();
    let prev_rewards_residue = store.rewards_residue();
    let prev_rewards_recalc = store.rewards_recalculation_round();
    let prev_fee_sink = store.fee_sink();
    let prev_rewards_pool = store.rewards_pool();
    // go `StartEvaluator` takes `prevTotals` from `l.LatestTotals()` before
    // the block changes anything; only its reward units are needed, and only
    // when the level moves (the withdrawal is units * 0 otherwise, so a
    // no-rewards network such as mainnet never reads the totals here).
    let prev_reward_units = if pool_withdrawn || block.rewards_level == prev_rewards_level {
        0
    } else {
        store.account_totals().reward_units()
    };

    // Update rewards state and reward addresses from block header.
    store.set_rewards_level(block.rewards_level);
    // go stamps `UpdateRound` on every account of the round's delta
    // (issue #2748).
    store.set_update_round_stamp(if consensus.enable_ledger_data_update_round {
        block.round.0
    } else {
        0
    });
    store.set_rewards_rate(block.rewards_rate);
    store.set_rewards_residue(block.rewards_residue);
    store.set_rewards_recalculation_round(block.rewards_recalculation_round.0);
    store.set_fee_sink(block.fee_sink);
    store.set_rewards_pool(block.rewards_pool);

    let mut gh = [0u8; 32];
    if block.genesis_hash.len() == 32 {
        gh.copy_from_slice(&block.genesis_hash);
    }

    // go `StartEvaluator`: withdraw the rewards this block accrues from the
    // pool, before any transaction (issue #2116). The pool is go's
    // `prevHeader.RewardsPool`, the one the ledger tracks.
    let withdrawal = BlockRewardsWithdrawal {
        round: block.round.0,
        pool: prev_rewards_pool,
        prev_rewards_level,
        rewards_level: block.rewards_level,
        prev_reward_units,
        genesis_hash: *store.genesis_hash(),
        min_balance: consensus.min_balance,
    };
    // go `Put`s the pool on every block, so the withdrawal always writes it;
    // the testnet bank only on its hotfix rounds.
    let pool_snapshot = (!pool_withdrawn).then(|| {
        if withdrawal.is_testnet_hotfix_round() {
            store.snapshot(&[withdrawal.pool, Address(TESTNET_BANK_ADDRESS)])
        } else {
            store.snapshot(&[withdrawal.pool])
        }
    });
    if !pool_withdrawn {
        if let Err(e) = withdraw_block_rewards(store, &withdrawal) {
            if let Some(s) = pool_snapshot {
                store.restore_snapshot(s);
            }
            store.set_rewards_level(prev_rewards_level);
            store.set_rewards_rate(prev_rewards_rate);
            store.set_rewards_residue(prev_rewards_residue);
            store.set_rewards_recalculation_round(prev_rewards_recalc);
            store.set_fee_sink(prev_fee_sink);
            store.set_rewards_pool(prev_rewards_pool);
            return Err(e);
        }
    }

    // Initialize txn_counter from the store's current value (= previous block's
    // TxnCounter). This is the base for creatable ID generation.
    let base_txn_counter = store.txn_counter();

    let ctx = ApplyContext {
        rewards_level: block.rewards_level,
        fee_sink: block.fee_sink,
        round: block.round.0,
        mode,
        validate,
        caller_tracks_leases: false,
        checkdup,
        generate,
        // `global LatestTimestamp` is the *previous* block's timestamp in go
        // (`roundCowState.PrevTimestamp`, `ledger/eval/cow.go`), never the
        // block being applied. Fall back to the block's own timestamp only
        // when the previous header is unavailable (fresh test stores).
        latest_timestamp: block
            .round
            .0
            .checked_sub(1)
            .and_then(|r| store.get_block_header(r).ok().flatten())
            .map(|h| h.timestamp as u64)
            .unwrap_or(block.timestamp as u64),
        genesis_hash: gh,
        txn_counter: Cell::new(base_txn_counter),
        fees_collected: Cell::new(0),
        state_proof_next: Cell::new(0),
        prev_header: RefCell::new(None),
        fee_credit: Cell::new(0),
        fee_residue: Cell::new(0),
        txn_index: Cell::new(0),
        consensus: consensus.clone(),
        avm_overrides: Default::default(),
        failed_eval_delta: Cell::new(None),
        kv_mods_recorder: kv_mods_recorder.clone(),
        avm_timing: Default::default(),
    };
    // Publishes this apply's AVM total to the follow scope on every exit
    // path (issue #1815); declared after `ctx` so it drops first.
    let _avm_publish = crate::follow_timing::AvmPublishGuard(&ctx.avm_timing);

    // Re-borrow the tracer per iteration with `Option::as_deref_mut` so
    // each `apply_transaction_with_budget` call gets its own short-lived
    // `Option<&mut dyn EvalTracer>` without aliasing. A labeled block
    // (rather than the previous IIFE) lets us early-exit on error without
    // pulling `tracer` into a closure capture — the closure form would
    // reborrow `tracer` for the lifetime of the captured `&mut`, which
    // conflicts with the per-iteration `as_deref_mut` borrows. Resolves
    // GH #209 — replaces the previous `*mut dyn EvalTracer` round-trip
    // with a fully-checked borrow chain.
    let result: Result<(), AlgoError> = 'block: {
        match ctx.mode {
            ApplyMode::Replay => {
                // Replay mode: process transactions individually (no AVM execution).
                for (replay_idx, stx) in block.payset.iter().enumerate() {
                    if let Err(e) = txn_prologue(&*store, &ctx, &genesis_rule, stx, replay_idx) {
                        failed_txn = Some(replay_idx);
                        break 'block Err(e);
                    }
                    match apply_transaction(store, stx, &ctx, 0) {
                        Ok(ad) => {
                            if let Some(out) = apply_data_out.as_deref_mut() {
                                out.push(ad);
                            }
                        }
                        Err(e) => {
                            failed_txn = Some(replay_idx);
                            break 'block Err(e);
                        }
                    }
                }
            }
            ApplyMode::Execute => {
                // Execute mode: detect transaction groups, create group budgets,
                // and pass them through to apply_appl for AVM execution.
                let groups = detect_transaction_groups(&block.payset);
                let mut global_txn_idx: usize = 0;

                // Per-group state-delta capture (opt-in via `group_deltas`),
                // gated on the same completeness check as the per-round delta
                // cache. The diff-based capture only reconstructs full deltas for
                // pay/keyreg blocks, because `collect_txn_addresses` does not
                // enumerate every account touched by app calls, asset ops, or
                // heartbeats. For incomplete blocks the round is left unretained,
                // so the endpoints report the delta as unavailable rather than
                // returning a partial one.
                let capture_group_deltas =
                    group_deltas.is_some() && crate::sqlite::block_state_delta_is_complete(block);
                if let Some(t) = group_deltas.as_deref_mut() {
                    if capture_group_deltas {
                        // Advance the window and retain this round for recording.
                        t.before_block(block.round.0);
                    } else {
                        // Still advance/evict the window so a run of incomplete
                        // blocks can't leave stale deltas past the lookback, but
                        // leave this round unretained (delta unavailable).
                        t.advance(block.round.0);
                    }
                }

                for group in &groups {
                    if cancelled
                        .as_ref()
                        .is_some_and(|c| c.load(std::sync::atomic::Ordering::Acquire))
                    {
                        return Err(AlgoError::Ledger {
                            message: "context canceled".into(),
                        });
                    }
                    let num_app_calls = group
                        .iter()
                        .filter(|stx| stx.txn.txn_type == "appl")
                        .count();
                    let mut group_budget = GroupBudget::new(num_app_calls);
                    // Group-scoped box I/O budget state (issue #727): mirrors
                    // go-algorand's shared `EvalParams.ioBudget`/
                    // `readBudgetChecked`/`available` (boxes, dirtyBytes,
                    // updateBytes), which persist across every top-level
                    // app-call transaction in this atomic group via one
                    // shared `EvalParams` pointer -- not just within a
                    // single top-level call's own inner-txn tree (which the
                    // existing `BoxBudgetState` propagation already
                    // handled).
                    let mut group_box_budget = BoxBudgetState {
                        pooled_inners: ctx.consensus.enable_inner_transaction_pooling.then(|| {
                            ctx.consensus.max_tx_group_size * ctx.consensus.max_inner_transactions
                        }),
                        ..BoxBudgetState::default()
                    };

                    // Compute per-group fee credit and residue (matches go-algorand feeCredit).
                    let (group_fee_credit, group_fee_residue) =
                        compute_group_fee_credit_and_residue(group, &ctx.consensus);
                    ctx.fee_credit.set(group_fee_credit);
                    ctx.fee_residue.set(group_fee_residue);

                    // Snapshot the group's touched accounts before applying it, so
                    // the per-group state delta can be built by diffing afterwards
                    // (the diff-based equivalent of go's per-group cow delta).
                    let group_start_idx = global_txn_idx;
                    let group_pre: Option<
                        std::collections::HashMap<Address, Option<algo_types::AccountData>>,
                    > = if capture_group_deltas {
                        let mut addrs = std::collections::HashSet::new();
                        for stx in group.iter() {
                            collect_txn_addresses(&stx.txn, &mut addrs);
                        }
                        addrs.insert(ctx.fee_sink);
                        addrs.insert(block.rewards_pool);
                        Some(
                            addrs
                                .into_iter()
                                .map(|a| (a, store.get_account(&a)))
                                .collect(),
                        )
                    } else {
                        None
                    };

                    // Issue #609: run this group's transactions through a
                    // group-scoped `RecordingStore` whenever the group's
                    // delta is actually being captured, so that an account
                    // only ever touched by one of this group's *inner*
                    // transactions (an `appl` call's `itxn_submit`, at any
                    // nesting depth) is still picked up by the diff below --
                    // `collect_txn_addresses` above only sees each
                    // top-level transaction's own fields, the same
                    // long-standing gap issue #604 fixed for the per-round
                    // delta cache's own resource-key collection. Scoped
                    // fresh per group (not once for the whole block) so
                    // that an address touched again in a later group still
                    // gets that later group's own correct first-touch
                    // pre-value, not an earlier group's.
                    let mut inner_touched_accounts: Option<
                        std::collections::HashMap<Address, Option<algo_types::AccountData>>,
                    > = None;
                    // Fresh per-iteration reborrow via explicit `match`, same
                    // rationale as `apply_group_transactions`'s own per-call
                    // reborrow: a plain `.as_deref_mut()` here makes rustc
                    // unify the reborrow's lifetime with `tracer`'s own `'1`
                    // input lifetime across loop iterations (E0499), since
                    // it's threaded through a second, generic function call
                    // boundary. The explicit reborrow binds a lifetime local
                    // to this `match`, which the borrow checker can prove
                    // ends when the call returns.
                    let tracer_reborrow: Option<&mut dyn EvalTracer> = match tracer {
                        Some(ref mut t) => Some(&mut **t),
                        None => None,
                    };
                    if capture_group_deltas {
                        let mut recording_store =
                            crate::recording_store::RecordingStore::new(store);
                        if let Err(e) = apply_group_transactions(
                            &mut recording_store,
                            group,
                            &ctx,
                            &genesis_rule,
                            &mut group_budget,
                            &mut group_box_budget,
                            tracer_reborrow,
                            apply_data_out.as_deref_mut(),
                            &mut global_txn_idx,
                            &mut failed_txn,
                        ) {
                            break 'block Err(e);
                        }
                        inner_touched_accounts = Some(recording_store.touches.accounts);
                    } else if let Err(e) = apply_group_transactions(
                        store,
                        group,
                        &ctx,
                        &genesis_rule,
                        &mut group_budget,
                        &mut group_box_budget,
                        tracer_reborrow,
                        apply_data_out.as_deref_mut(),
                        &mut global_txn_idx,
                        &mut failed_txn,
                    ) {
                        break 'block Err(e);
                    }

                    // Build and record this group's state delta (account diff +
                    // txids + txleases, matching the per-round delta's scope).
                    if let (Some(t), Some(mut pre)) = (group_deltas.as_deref_mut(), group_pre) {
                        use crate::state_delta::{IncludedTransactions, StateDelta, Txlease};
                        if let Some(extra) = inner_touched_accounts {
                            for (addr, pre_val) in extra {
                                pre.entry(addr).or_insert(pre_val);
                            }
                        }
                        let mut delta = StateDelta::default();
                        for (addr, pre_ad) in &pre {
                            let post = store.get_account(addr);
                            if *pre_ad != post {
                                delta
                                    .accts
                                    .accts
                                    .push(balance_record_for(addr, &post.unwrap_or_default()));
                            }
                        }
                        let mut ids = Vec::new();
                        let mut group_id_added = false;
                        for (j, stx) in group.iter().enumerate() {
                            let tid = transaction_id(&stx.txn);
                            delta.txids.insert(
                                tid,
                                IncludedTransactions {
                                    last_valid: stx.txn.last_valid,
                                    intra: (group_start_idx + j) as u64,
                                },
                            );
                            ids.push(tid);
                            // The shared group ID resolves to the same delta.
                            if stx.txn.group != [0u8; 32] && !group_id_added {
                                ids.push(algo_types::Digest(stx.txn.group));
                                group_id_added = true;
                            }
                            if stx.txn.lease != [0u8; 32] {
                                delta.txleases.get_or_insert_with(Vec::new).push((
                                    Txlease {
                                        sender: stx.txn.sender,
                                        lease: stx.txn.lease,
                                    },
                                    stx.txn.last_valid,
                                ));
                            }
                        }
                        t.record_group(ids, delta);
                    }
                }
            }
        }
        Ok(())
    };

    // The NextRound a payset leaves behind, for the proposer: set only when a
    // state proof was applied. `None` = none applied, the template (built from
    // the previous header) stands -- no lookup, so a pass over a payset
    // without a state proof never depends on the previous header.
    let final_state_proof_next = match ctx.state_proof_next.get() {
        0 => None,
        advanced => Some(advanced),
    };
    if let Some(p) = probe {
        p.out.failed_txn_index = if result.is_err() { failed_txn } else { None };
        p.out.dup_violation = ctx
            .checkdup
            .as_ref()
            .and_then(|c| c.borrow().violation().map(|(i, m)| (i, m.to_owned())));
        // The last reader of `ctx.checkdup` (nothing after this block reads
        // it, and the spent checker refuses further checks).
        if p.request.keep_ledger_dups {
            p.out.ledger_dups = ctx
                .checkdup
                .as_ref()
                .map(|c| c.borrow_mut().take_ledger_dups());
        }
        if result.is_ok() {
            p.out.final_txn_counter = ctx.txn_counter.get();
            p.out.final_fees_collected = ctx.fees_collected.get();
            p.out.final_state_proof_next = final_state_proof_next;
            if let Some(exclude) = &p.request.knock_offline_exclude {
                // After the payset, before the epilogue: go `endOfBlock`.
                let touched = payset_touched_addresses(&block.payset);
                match store.pending_modified_addresses() {
                    Some(mut addrs) => {
                        // Capture only (cheap): the lists are computed after
                        // the proposer has kept the payset (issue #1885).
                        addrs.extend(touched);
                        let mut modified = KnockOfflineModified::default();
                        for addr in addrs {
                            if addr.is_zero() {
                                continue;
                            }
                            modified.accounts.insert(addr, store.get_account(&addr));
                        }
                        p.out.knock_offline_modified = Some(modified);
                    }
                    None => {
                        p.out.knock_offline_lists = Some(knock_offline_lists(
                            &*store,
                            block.round.0,
                            &consensus,
                            exclude,
                            &touched,
                        ));
                    }
                }
            }
            if p.request.want_fee_sink_available {
                p.out.final_fee_sink_available = Some(crate::block_header::fee_sink_available(
                    store,
                    &block.fee_sink,
                    0,
                ));
            }
        }
    }
    if result.is_err() {
        // Restore the block-start pool withdrawal, rewards state and
        // addresses on failure.
        if let Some(s) = pool_snapshot {
            store.restore_snapshot(s);
        }
        store.set_rewards_level(prev_rewards_level);
        store.set_rewards_rate(prev_rewards_rate);
        store.set_rewards_residue(prev_rewards_residue);
        store.set_rewards_recalculation_round(prev_rewards_recalc);
        store.set_fee_sink(prev_fee_sink);
        store.set_rewards_pool(prev_rewards_pool);
        return result;
    }

    // Per-group evaluation (the proposer pending evaluator) stops here: the
    // block epilogue below runs once, over the whole payset.
    if skip_epilogue {
        return Ok(());
    }

    // ── End-of-block participation updates ──────────────────────────
    // Mirrors go-algorand endOfBlock: for each category, first validate
    // (gated on ctx.validate, matching Go's `eval.validate`), then apply.
    //
    // Go order:
    //   1. validateExpiredOnlineAccounts()   — gated on eval.validate
    //   2. resetExpiredOnlineAccountsParticipationKeys()  — always runs
    //   3. validateAbsentOnlineAccounts()    — gated on eval.validate
    //   4. suspendAbsentAccounts()           — always runs
    //
    // Wrap in a snapshot/rollback guard so that if any function fails,
    // partial mutations from end-of-block processing are reverted.
    {
        // Collect all addresses that will be mutated by end-of-block processing
        // so we can snapshot them for rollback.
        let mut eob_addrs: Vec<Address> = Vec::new();
        if let Some(ref expired) = block.expired_participation_accounts {
            for addr in expired {
                if !eob_addrs.contains(addr) {
                    eob_addrs.push(*addr);
                }
            }
        }
        if let Some(ref absent) = block.absent_participation_accounts {
            for addr in absent {
                if !eob_addrs.contains(addr) {
                    eob_addrs.push(*addr);
                }
            }
        }
        // The proposer-payout step below (issue #523) mutates the fee sink
        // and proposer accounts, so they need the same rollback coverage.
        if !eob_addrs.contains(&block.fee_sink) {
            eob_addrs.push(block.fee_sink);
        }
        if !block.proposer.is_zero() && !eob_addrs.contains(&block.proposer) {
            eob_addrs.push(block.proposer);
        }
        let eob_snapshot = store.snapshot(&eob_addrs);
        let eob_result = (|| {
            validate_expired_online_accounts(store, block, &consensus, ctx.validate)?;
            reset_expired_online_accounts(store, block, &consensus)?;
            validate_absent_online_accounts(store, block, &consensus, ctx.validate)?;
            suspend_absent_accounts(store, block, &consensus)?;
            // go order: `validateForPayouts` precedes the state proof checks.
            if check_payouts {
                validate_proposer_payout(store, block, &consensus, ctx.fees_collected.get())?;
            }
            if ctx.validate {
                validate_state_proof_tracking(store, &ctx, block, &consensus)?;
            }
            apply_proposer_payout(store, block)?;
            record_proposal(store, block)
        })();
        if eob_result.is_err() {
            store.restore_snapshot(eob_snapshot);
            // Undo the block-start pool withdrawal and the rewards state as
            // the payset-failure path does, so a retry does not withdraw
            // twice (issue #2116).
            if let Some(s) = pool_snapshot {
                store.restore_snapshot(s);
            }
            store.set_rewards_level(prev_rewards_level);
            store.set_rewards_rate(prev_rewards_rate);
            store.set_rewards_residue(prev_rewards_residue);
            store.set_rewards_recalculation_round(prev_rewards_recalc);
            store.set_fee_sink(prev_fee_sink);
            store.set_rewards_pool(prev_rewards_pool);
            return eob_result;
        }
    }

    store.set_current_round(block.round);
    // Keep the ledger's tracked "live" protocol version (`resolve_protocol`'s
    // `ledger.protocol()`, consulted by `/v2/status`'s `last-version` and by
    // `/v2/transactions/params`'s fee/param resolution) advancing with the
    // chain. `set_protocol` used to be called only once, at genesis
    // (`genesis.rs`'s `populate_store`) -- so a node that lived through a
    // real on-chain consensus-protocol upgrade (`current_protocol` switching
    // via `block_header.rs`'s `process_upgrade_params`/`apply_upgrade_vote`)
    // kept reporting its *pre-upgrade* protocol forever after, even though
    // every block header correctly recorded the new one. Found live via
    // `bin/algod-rust/tests/multi_node_consensus_sync.rs`'s consensus-upgrade
    // test (issue #827 theme 4, `TestSimpleUpgrade`): both nodes' block
    // headers switched to the new protocol right on schedule, but
    // `/v2/status` kept reporting the old one indefinitely.
    store.set_protocol(block.current_protocol.clone());
    store.purge_expired_leases(block.round.0);

    // Persist the block's txn_counter so the next block's ID generation
    // starts from the right base (matches go-algorand endOfBlock).
    store.set_txn_counter(block.txn_counter);

    // KEEP IN SYNC: a scratch apply (shadow-execute) skips exactly the
    // auxiliary tracker writes below -- put_block, put_txtail, retention
    // pruning, and the state-proof/voters cache updates. Any persistent write
    // the real apply gains must stay below this early return (a scratch pass
    // must never persist anything).
    if scratch {
        if let (Some(out), Some(recorder)) = (kv_mods_out, kv_mods_recorder) {
            *out = Rc::try_unwrap(recorder)
                .map(RefCell::into_inner)
                .unwrap_or_else(|rc| rc.borrow().clone());
        }
        return Ok(());
    }

    // Store block header data, full block data, and txtail for history.
    // These are auxiliary tracker writes — failures are logged but do not
    // fail block application (matches go-algorand's tracker persistence pattern).
    let hdrdata = algo_codec::canonical_encode_block_header_from_block(block);
    let blkdata = algo_codec::canonical_encode_block(stored_block);
    let proto = &block.current_protocol;
    if let Err(e) = store.put_block(block.round.0, proto, &hdrdata, &blkdata) {
        tracing::warn!("put_block failed for round {}: {e}", block.round.0);
    }

    // A `checkDup` evaluation built the row from its txids up front; any
    // other apply hashes the payset here.
    let txtail = match checked_txtail {
        Some(txtail) => txtail,
        None => algo_codec::build_txtail_from_block_with_rule(stored_block, &genesis_rule),
    };
    let txtail_data = algo_codec::canonical_encode_txtail_round(&txtail);
    if let Err(e) = store.put_txtail(block.round.0, &txtail_data) {
        tracing::warn!("put_txtail failed for round {}: {e}", block.round.0);
    }

    // Prune blockdb/txtail rows that have fallen outside the retention
    // window, mirroring go-algorand's `txTail` tracker (`ledger/txtail.go`):
    // `prepareCommit` sets `retainSize := MaxTxnLife + DeeperBlockHeaderHistory`
    // and `commitRound` computes `forgetBeforeRound := (newBase + 1).SubSaturate(retainSize)`
    // before calling `TxtailNewRound(..., forgetBeforeRound)`. Without this,
    // `SqliteLedger`'s blockdb/txtail tables grow unbounded on a live node
    // (issue #1350) -- `forget_before` existed but was never invoked from the
    // real per-block commit path. Same failure policy as the writes above:
    // auxiliary tracker maintenance, logged rather than fatal.
    //
    // go's `Ledger.notifyCommit` (`ledger/ledger.go`) doesn't stop at this
    // consensus-derived floor: it further combines it with two more
    // node-level inputs (issue #1354) --
    //   1. `MaxBlockHistoryLookback` -- an explicit operator override that
    //      can *extend* retention further back than the consensus window,
    //   2. a catchpoint-interval-derived floor (`2 * CatchpointInterval`
    //      rounds back) when the node stores catchpoints, so enough history
    //      survives around each catchpoint boundary,
    // and `archival` mode forces "retain everything", overriding both. The
    // combined floor is the OLDEST (smallest) round implied by whichever of
    // these apply -- matching `notifyCommit`'s `if x < minToSave { minToSave
    // = x }` chain -- unless archival, which always wins outright.
    let retain_size = consensus.max_txn_life + consensus.deeper_block_header_history;
    let mut forget_before_round = (block.round.0 + 1).saturating_sub(retain_size);
    let retention = store.retention_config();
    if retention.archival {
        forget_before_round = 0;
    } else {
        if retention.max_block_history_lookback > 0 {
            let lookback_floor =
                (block.round.0 + 1).saturating_sub(retention.max_block_history_lookback);
            forget_before_round = forget_before_round.min(lookback_floor);
        }
        if retention.catchpoint_min_rounds_lookback > 0 {
            let catchpoint_floor =
                (block.round.0 + 1).saturating_sub(retention.catchpoint_min_rounds_lookback);
            forget_before_round = forget_before_round.min(catchpoint_floor);
        }
    }
    if forget_before_round > 0 {
        if let Err(e) = store.forget_before(forget_before_round) {
            tracing::warn!(
                "forget_before({forget_before_round}) failed for round {}: {e}",
                block.round.0
            );
        }
    }

    // State-proof verification-context tracker (issue #632): mirrors go's
    // `spVerificationTracker.newBlock` — record this block's own voters
    // data if it's a "voters round", and prune contexts a proof already
    // covered. Auxiliary tracker writes, same failure policy as above.
    if let Err(e) = crate::apply_stateproof::record_state_proof_verification_context(
        store,
        block.round.0,
        &block.current_protocol,
        &block.state_proof_tracking,
        consensus.state_proof_interval,
    ) {
        tracing::warn!(
            "record_state_proof_verification_context failed for round {}: {e}",
            block.round.0
        );
    }
    let state_proof_next = crate::block_header::state_proof_next_round(&block.state_proof_tracking);
    if let Err(e) =
        crate::apply_stateproof::prune_state_proof_verification_contexts(store, state_proof_next)
    {
        tracing::warn!(
            "prune_state_proof_verification_contexts failed for round {}: {e}",
            block.round.0
        );
    }

    // Voters-snapshot cache (issue #780): mirrors go's
    // `votersTracker.newBlock`/`postCommit` -- record this block's own
    // online-account snapshot if it's a "voters round", then prune entries
    // no longer needed. Auxiliary tracker writes, same failure policy as the
    // state-proof-verification-context tracker above: these feed *future*
    // block production/validation, not this block's own correctness, so a
    // failure here is logged rather than failing the whole block apply.
    if let Err(e) = crate::voters_tracker::record_voters_snapshot(
        store,
        block.round.0,
        block.rewards_level,
        &consensus,
    ) {
        tracing::warn!(
            "record_voters_snapshot failed for round {}: {e}",
            block.round.0
        );
    }
    if let Err(e) = crate::voters_tracker::prune_voters_snapshots(
        store,
        block.round.0,
        &block.state_proof_tracking,
        &consensus,
    ) {
        tracing::warn!(
            "prune_voters_snapshots failed for round {}: {e}",
            block.round.0
        );
    }

    // Issue #570: hand the accumulated box deltas back to the caller.
    if let (Some(out), Some(recorder)) = (kv_mods_out, kv_mods_recorder) {
        *out = Rc::try_unwrap(recorder)
            .map(RefCell::into_inner)
            .unwrap_or_else(|rc| rc.borrow().clone());
    }

    Ok(())
}

/// Validate expired participation accounts at end of block.
///
/// Mirrors go-algorand's `validateExpiredOnlineAccounts`. Gated on the
/// `validate` flag (matching Go's `if !eval.validate { return nil }`).
///
/// Checks: count <= max, no duplicate addresses, each account has a vote
/// key and its vote_last_valid < current round.
fn validate_expired_online_accounts<L: crate::store_trait::LedgerStore>(
    store: &L,
    block: &Block,
    consensus: &ConsensusParams,
    validate: bool,
) -> Result<(), AlgoError> {
    if !validate {
        return Ok(());
    }

    let max_expired = consensus.max_proposed_expired_online_accounts;
    let expired = block
        .expired_participation_accounts
        .as_deref()
        .unwrap_or(&[]);

    // If the length exceeds the max, it is an error (also handles max==0 disabling the feature).
    if expired.len() > max_expired {
        return Err(AlgoError::Ledger {
            message: format!(
                "length of expired accounts ({}) was greater than expected ({})",
                expired.len(),
                max_expired
            ),
        });
    }

    // Check for duplicates and that each account truly has expired keys.
    let round = block.round.0;
    let mut seen = std::collections::HashSet::with_capacity(expired.len());
    for addr in expired {
        if !seen.insert(*addr) {
            return Err(AlgoError::Ledger {
                message: format!("duplicate address found: {}", addr),
            });
        }

        let acct = store.get_or_default_account(addr);

        // Go: if acctData.VoteID.IsEmpty() -> error
        if acct.vote_id.is_none() || acct.vote_id.as_ref().is_some_and(|v| v == &[0u8; 32]) {
            return Err(AlgoError::Ledger {
                message: format!(
                    "endOfBlock found expiration candidate {} had no vote key",
                    addr
                ),
            });
        }
        // Go: if acctData.VoteLastValid >= currentRound -> error
        if acct.vote_last_valid >= round {
            return Err(AlgoError::Ledger {
                message: format!(
                    "endOfBlock found {} round ({}) was not less than current round ({})",
                    addr, acct.vote_last_valid, round
                ),
            });
        }
    }

    Ok(())
}

/// Apply expired participation accounts at end of block.
///
/// Mirrors go-algorand's `resetExpiredOnlineAccountsParticipationKeys`.
/// Always runs (not gated on validate). For each address in
/// `block.expired_participation_accounts`, looks up the account (returning
/// default for missing), calls ClearOnlineState, and persists.
///
/// Keeps the count check (Go has this in the apply function too).
fn reset_expired_online_accounts<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
    consensus: &ConsensusParams,
) -> Result<(), AlgoError> {
    let max_expired = consensus.max_proposed_expired_online_accounts;
    let expired = block
        .expired_participation_accounts
        .as_deref()
        .unwrap_or(&[]);

    // If the length exceeds the max, it is an error (also handles max==0 disabling the feature).
    if expired.len() > max_expired {
        return Err(AlgoError::Ledger {
            message: format!(
                "length of expired accounts ({}) was greater than expected ({})",
                expired.len(),
                max_expired
            ),
        });
    }

    // ClearOnlineState on each expired account.
    for addr in expired {
        let mut acct = store.get_or_default_account(addr);
        // ClearOnlineState: set Offline and clear all voting keys.
        acct.status = AccountStatus::Offline;
        acct.vote_id = None;
        acct.selection_id = None;
        acct.state_proof_id = None;
        acct.vote_first_valid = 0;
        acct.vote_last_valid = 0;
        acct.vote_key_dilution = 0;
        store.set_account(addr, acct);
    }

    Ok(())
}

/// Factor controlling how many rounds of silence are tolerated before an
/// online account becomes eligible for absentee suspension, scaled by the
/// account's share of total online stake (go-algorand's `absentFactor`,
/// `ledger/eval/eval.go`).
pub(crate) const ABSENT_FACTOR: u64 = 20;

/// Whether an online account should be considered absent (silent for
/// suspiciously long, relative to its stake) as of `current`, mirroring
/// go-algorand's `isAbsent` (`ledger/eval/eval.go`). Pure function.
///
/// Used on the validation side by [`validate_absent_online_accounts`] to
/// check a *received* block's claimed absentee list, and reused on the
/// proposal side by [`knock_offline_lists`] to compute this node's own
/// block-assembly-time absentee list, mirroring go's
/// `generateKnockOfflineAccountsList` (issues #845, #1795).
pub(crate) fn is_absent(
    total_online_stake: u64,
    acct_stake: u64,
    last_seen: u64,
    current: u64,
) -> bool {
    // Don't consider accounts that were online when payouts went into effect
    // as absent -- they get noticed the next time they propose or keyreg.
    if last_seen == 0 || acct_stake == 0 {
        return false;
    }
    // allowable_lag = ABSENT_FACTOR * total_online_stake / acct_stake,
    // computed in u128 so the multiply can never itself overflow (unlike
    // go's `Muldiv`, which multiplies via two u64 words and can overflow a
    // u64 quotient). The `> u32::MAX` bound below is strictly tighter than
    // that u64-quotient-overflow case, so it's checked either way -- a
    // dedicated overflow flag isn't needed.
    let allowable_lag =
        (ABSENT_FACTOR as u128) * (total_online_stake as u128) / (acct_stake as u128);
    // Just return false for a huge allowable_lag: it implies the lag is
    // longer than any network could be around, and computing with
    // wraparound is annoying.
    if allowable_lag > u32::MAX as u128 {
        return false;
    }
    last_seen.saturating_add(allowable_lag as u64) < current
}

/// Total online stake for absence checks: go `roundCowBase.onlineStake()`,
/// i.e. `OnlineCirculation(balanceRound, round)` -- the balance-round lookback
/// total, NOT the state after this block's payset (go TestWhaleJoin relies on
/// that: stake that joins in this block does not count yet).
pub(crate) fn lookback_total_online_stake<L: crate::store_trait::LedgerStore>(
    store: &L,
    round: u64,
    consensus: &ConsensusParams,
) -> Result<u64, AlgoError> {
    let brnd = algo_agreement::balance_round(algo_types::Round(round), consensus);
    store.balance_round_total_online_stake(brnd.0, round)
}

/// An account's voting stake for absence checks: go
/// `lookupAgreement(addr).VotingStake()`, read at the balance round (0 when the
/// account was not online then).
pub(crate) fn lookback_voting_stake<L: crate::store_trait::LedgerStore>(
    store: &L,
    round: u64,
    consensus: &ConsensusParams,
    addr: &Address,
) -> Result<u64, AlgoError> {
    let brnd = algo_agreement::balance_round(algo_types::Round(round), consensus);
    Ok(store
        .voter_agreement_data_at_round(brnd.0, addr)?
        .micro_algos)
}

/// Validate absent participation accounts at end of block.
///
/// Mirrors go-algorand's `validateAbsentOnlineAccounts` (`ledger/eval/eval.go`).
/// Gated on the `validate` flag (matching Go's `if !eval.validate { return nil }`).
///
/// Checks, in Go's exact order, for every claimed address:
/// 1. count <= max (also handles max==0 disabling the feature)
/// 2. no duplicate addresses
/// 3. the account is `Online`, has non-zero balance, and is `IncentiveEligible`
/// 4. the account is *actually* absent: either [`is_absent`] (silent for
///    longer than its stake-scaled allowance, computed against
///    [`lookback_total_online_stake`]) or it failed the currently-active
///    challenge (`heartbeat::find_challenge` with
///    [`heartbeat::ChallengePeriod::Active`] + [`heartbeat::Challenge::failed`])
///
/// Check 4 is the security-relevant one this function used to skip (per its
/// old doc comment): without it, a malicious or buggy proposer could claim
/// an online, actively-participating account is "absent" and have it
/// wrongly suspended by every validating node. A proposed absent account
/// that satisfies neither condition is rejected, matching Go's
/// `"proposed absent account %v is not absent in %d, %d"` error.
pub(crate) fn validate_absent_online_accounts<L: crate::store_trait::LedgerStore>(
    store: &L,
    block: &Block,
    consensus: &ConsensusParams,
    validate: bool,
) -> Result<(), AlgoError> {
    if !validate {
        return Ok(());
    }

    let max_suspensions = consensus.payouts_max_mark_absent;
    let absent = block
        .absent_participation_accounts
        .as_deref()
        .unwrap_or(&[]);

    // If the length exceeds the max, it is an error (also handles max==0 disabling the feature).
    if absent.len() > max_suspensions {
        return Err(AlgoError::Ledger {
            message: format!(
                "length of absent accounts ({}) was greater than expected ({})",
                absent.len(),
                max_suspensions
            ),
        });
    }

    // The currently-active challenge (go's `FindChallenge(..., ChActive)`) and,
    // lazily, the total online stake (balance-round lookback, go
    // `onlineStake()`) are only needed when a candidate reaches that check.
    //
    // The total is on the history basis (supply snapshot, else derived from
    // the `onlineaccounts` rows; see `balance_round_total_online_stake`). If it
    // cannot be determined the block is REJECTED (the store error propagates):
    // the validating path never skips the check.
    let challenge = if absent.is_empty() {
        crate::heartbeat::Challenge::default()
    } else {
        let provider = crate::heartbeat::StoreHeaderProvider { store };
        crate::heartbeat::find_challenge(
            consensus,
            block.round.0,
            &provider,
            crate::heartbeat::ChallengePeriod::Active,
        )
    };
    // Like go (`validateAbsentOnlineAccounts` computes `onlineStake()` before
    // looking at any account), the total is fetched up front whenever the list
    // is non-empty, so an undeterminable total rejects even a list of only
    // challenge-failed accounts.
    let total_online_stake = if absent.is_empty() {
        0
    } else {
        lookback_total_online_stake(store, block.round.0, consensus)?
    };
    // Synthetic history rows (legacy-database upgrade only, for about one
    // lookback window -- 320 rounds -- after the upgrade): go's stake figures
    // cannot be reproduced for this balance round, so ONLY the stake-lag test
    // is skipped (status, eligibility and the challenge test still apply)
    // instead of rejecting a block go accepts. A marker read error propagates:
    // the strict test is never run against rows that may be synthetic.
    let history_uncertain = !absent.is_empty()
        && store.absence_history_uncertain(
            algo_agreement::balance_round(algo_types::Round(block.round.0), consensus).0,
        )?;

    // Check for duplicates and basic account eligibility for suspension.
    let mut seen = std::collections::HashSet::with_capacity(absent.len());
    for addr in absent {
        if !seen.insert(*addr) {
            return Err(AlgoError::Ledger {
                message: format!("duplicate address found: {}", addr),
            });
        }

        let acct = store.get_or_default_account(addr);

        if acct.status != AccountStatus::Online {
            return Err(AlgoError::Ledger {
                message: format!(
                    "proposed absent account {} was {:?}, not Online",
                    addr, acct.status
                ),
            });
        }
        if acct.micro_algos == 0 {
            return Err(AlgoError::Ledger {
                message: format!("proposed absent account {} with zero algos", addr),
            });
        }
        if !acct.incentive_eligible {
            return Err(AlgoError::Ledger {
                message: format!("proposed absent account {} not IncentiveEligible", addr),
            });
        }

        let last_seen = crate::heartbeat::last_seen(acct.last_proposed, acct.last_heartbeat);
        if challenge.failed(&addr.0, last_seen) {
            continue; // ok. it's "challenge absent"
        }
        if history_uncertain {
            continue; // undecidable while the history is synthetic (see above)
        }
        let acct_stake = lookback_voting_stake(store, block.round.0, consensus, addr)?;
        if is_absent(total_online_stake, acct_stake, last_seen, block.round.0) {
            continue; // ok. it's "normal absent"
        }
        return Err(AlgoError::Ledger {
            message: format!(
                "proposed absent account {} is not absent in {}, {}",
                addr, acct.last_proposed, acct.last_heartbeat
            ),
        });
    }

    Ok(())
}

impl ApplyContext {
    /// The previous round's header, read from `store` at most once per context.
    pub(crate) fn previous_header<L: crate::store_trait::LedgerStore>(
        &self,
        store: &L,
    ) -> Result<Option<Rc<algo_types::BlockHeader>>, AlgoError> {
        if let Some(cached) = self.prev_header.borrow().as_ref() {
            return Ok(cached.clone());
        }
        let found = match self.round.checked_sub(1) {
            Some(r) => store.get_block_header(r)?.map(Rc::new),
            None => None,
        };
        *self.prev_header.borrow_mut() = Some(found.clone());
        Ok(found)
    }

    /// [`Self::previous_header`], or the "not available" error that state
    /// proof tracking reports.
    pub(crate) fn require_previous_header<L: crate::store_trait::LedgerStore>(
        &self,
        store: &L,
    ) -> Result<Rc<algo_types::BlockHeader>, AlgoError> {
        self.previous_header(store)?
            .ok_or_else(|| AlgoError::Ledger {
                message: format!(
                    "StateProofNextRound: previous header {} is not available",
                    self.round.saturating_sub(1)
                ),
            })
    }
}

/// The ledger's `StateProofNextRound` once this block's state proof
/// transactions have been applied (go `cow.GetStateProofNextRound()` read by
/// `endOfBlock`, `ledger/eval/eval.go:1489`; issue #1791).
///
/// [`ApplyContext::state_proof_next`] is non-zero once a state proof was
/// applied (or this function already derived the value): it is returned as is,
/// with no store access. Otherwise the previous header (read once per
/// context) gives go's `startEvaluator` initialization of its tracking
/// (`eval.go:766-782`, [`crate::block_header::initial_state_proof_next_round`]),
/// cached in the cell. Only the validating end-of-block check calls this: a
/// replay or an Execute pass never does. `0` when the block's protocol has no
/// state proofs. Store errors and a missing previous header are errors.
pub(crate) fn expected_state_proof_next<L: crate::store_trait::LedgerStore>(
    store: &L,
    ctx: &ApplyContext,
    block: &Block,
) -> Result<u64, AlgoError> {
    if ctx.consensus.state_proof_interval == 0 {
        return Ok(0);
    }
    let tracked = ctx.state_proof_next.get();
    if tracked != 0 {
        return Ok(tracked);
    }
    let prev = ctx.require_previous_header(store)?;
    let seeded = crate::block_header::initial_state_proof_next_round(
        crate::block_header::state_proof_next_round(&prev.state_proof_tracking),
        block.round.0,
        &ctx.consensus,
    );
    ctx.state_proof_next.set(seeded);
    Ok(seeded)
}

/// Cross-check an incoming block's own `state_proof_tracking` `"v"`/`"t"`
/// fields (voters commitment / online total weight) against an independent
/// recomputation from the voters-snapshot cache, rejecting a mismatch --
/// issue #780, matching go's `endOfBlock`'s `eval.validate` branch
/// (`ledger/eval/eval.go:1532-1562`). Only called when `ctx.validate` (never
/// for trusted replay of already-accepted blocks).
///
/// The commitment root must match exactly. The online total weight matches
/// exactly too when `consensus.exclude_expired_circulation` (v38+, i.e.
/// every protocol this repo currently targets) -- go additionally tolerates
/// up to a 1% delta on older protocols, which this ports for completeness
/// even though it is unreachable at the currently-supported consensus
/// versions.
fn validate_state_proof_tracking<L: crate::store_trait::LedgerStore>(
    store: &L,
    ctx: &ApplyContext,
    block: &Block,
    consensus: &ConsensusParams,
) -> Result<(), AlgoError> {
    if consensus.state_proof_interval == 0 {
        return Ok(());
    }

    // A block without a tracking map: go always writes one on a state proof
    // protocol (and fails `0 != expected` on NextRound). Rejected whenever the
    // previous header tracked state proofs. The one residual (no change, kept
    // deliberately): the very first block of a chain whose previous header has
    // no tracking at all (genesis, or the switch to a state proof protocol);
    // there only this repo's synthetic unit-test blocks omit the map.
    //
    // A store error is an error; a previous header that is simply absent (a
    // chain without history, e.g. the first block applied to a bare test
    // ledger) leaves nothing to hold the block to.
    if block.state_proof_tracking.is_none() {
        let prev = ctx.previous_header(store)?;
        if prev.is_some_and(|p| p.state_proof_tracking.is_some()) {
            return Err(AlgoError::Ledger {
                message: format!(
                    "StateProofTracking missing: block {} has no tracking map but the previous                      header tracks state proofs",
                    block.round.0
                ),
            });
        }
    }

    // go `endOfBlock` order (eval.go:1532-1566): voters commitment, online
    // total weight, then `StateProofNextRound`.
    validate_voters_commitment_and_weight(store, block, consensus)?;

    // go (eval.go:1564): the header's `StateProofNextRound` must equal the
    // cow's, i.e. the previous header's value advanced by every state proof
    // transaction of this block (issue #1791).
    if block.state_proof_tracking.is_some() {
        let expected_next = expected_state_proof_next(store, ctx, block)?;
        let actual_next = crate::block_header::state_proof_next_round(&block.state_proof_tracking);
        if actual_next != expected_next {
            return Err(AlgoError::Ledger {
                message: format!("StateProofNextRound wrong: {actual_next} != {expected_next}"),
            });
        }
    }
    Ok(())
}

/// The voters-commitment and online-total-weight half of go's `endOfBlock`
/// state proof validation (issue #780).
fn validate_voters_commitment_and_weight<L: crate::store_trait::LedgerStore>(
    store: &L,
    block: &Block,
    consensus: &ConsensusParams,
) -> Result<(), AlgoError> {
    let (expected_root, expected_weight) =
        crate::voters_tracker::expected_voters_tracking(store, block.round.0, consensus)?;
    let actual_root =
        crate::block_header::state_proof_voters_commitment(&block.state_proof_tracking);
    let actual_weight =
        crate::block_header::state_proof_online_total_weight(&block.state_proof_tracking);

    if actual_root != expected_root {
        return Err(AlgoError::Ledger {
            message: format!(
                "StateProofVotersCommitment wrong: {actual_root:?} != {expected_root:?}"
            ),
        });
    }

    if actual_weight == expected_weight {
        return Ok(());
    }

    if consensus.exclude_expired_circulation {
        return Err(AlgoError::Ledger {
            message: format!(
                "StateProofOnlineTotalWeight wrong: {actual_weight} != {expected_weight}"
            ),
        });
    }

    // go: `stakeDiffusionFactor := uint64(1)`, `allowedDelta :=
    // expectedVotersWeight * 1 / 100` -- tolerate up to 1% skew.
    let (high, low) = if expected_weight < actual_weight {
        (actual_weight, expected_weight)
    } else {
        (expected_weight, actual_weight)
    };
    let allowed_delta = ((expected_weight as u128) / 100) as u64;
    if high - low > allowed_delta {
        return Err(AlgoError::Ledger {
            message: format!(
                "StateProofOnlineTotalWeight wrong: {actual_weight} != {expected_weight} greater \
                 than {allowed_delta}"
            ),
        });
    }
    Ok(())
}

/// Apply absent participation accounts at end of block.
///
/// Mirrors go-algorand's `suspendAbsentAccounts`. Always runs (not gated
/// on validate). For each address in `block.absent_participation_accounts`,
/// looks up the account (returning default for missing), suspends it
/// (Offline + clear IncentiveEligible), and persists.
///
/// Go's `suspendAbsentAccounts` has NO count check — the count check is
/// only in `validateAbsentOnlineAccounts`.
fn suspend_absent_accounts<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
    _consensus: &ConsensusParams,
) -> Result<(), AlgoError> {
    let absent = block
        .absent_participation_accounts
        .as_deref()
        .unwrap_or(&[]);

    // Suspend each absent account.
    for addr in absent {
        let mut acct = store.get_or_default_account(addr);
        // Suspend: set Offline and clear incentive eligibility, but keep voting keys.
        acct.status = AccountStatus::Offline;
        acct.incentive_eligible = false;
        store.set_account(addr, acct);
    }

    Ok(())
}

/// Port of go's `BlockEvaluator.validateForPayouts` (`ledger/eval/eval.go`),
/// run for validating (non-generating) evaluation, over the state after the
/// payset and before the payout moves.
///
/// * Payouts disabled: `FeesCollected`, `Proposer` and `ProposerPayout` must
///   all be zero.
/// * Payouts enabled: `FeesCollected` must equal `paid`, the fees the payset
///   paid -- top-level AND inner transactions (fees paid by the fee sink itself
///   add no net algos and are not counted, go `takeFee`); `ProposerPayout` must not exceed `min(percent% *
///   FeesCollected + Bonus, fee-sink balance above MinBalance)` (a lower
///   payout is fine: a proposer may be altruistic); the proposer must be set,
///   and must not be a closed account when a payout is expected.
fn validate_proposer_payout<L: crate::store_trait::LedgerStore>(
    store: &L,
    block: &Block,
    consensus: &ConsensusParams,
    paid: u64,
) -> Result<(), AlgoError> {
    let err = |message: String| Err(AlgoError::PayoutViolation { message });
    if !consensus.payouts_enabled {
        if block.fees_collected != 0 {
            return err(format!(
                "feesCollected {} present when payouts disabled",
                block.fees_collected
            ));
        }
        if !block.proposer.is_zero() {
            return err(format!(
                "proposer {} present when payouts disabled",
                block.proposer
            ));
        }
        if block.proposer_payout != 0 {
            return err(format!(
                "payout {} present when payouts disabled",
                block.proposer_payout
            ));
        }
        return Ok(());
    }

    // `paid` is the apply's own accumulator (top-level + inner fees, go
    // `eval.state.feesCollected`), complete here: the payset loop has run.
    if block.fees_collected != paid {
        return err(format!(
            "fees collected wrong: {} != {}",
            block.fees_collected, paid
        ));
    }

    // Offset 0: the payset loop has already credited every fee to the sink
    // by the time this runs (go reads the same post-payset sink state).
    let available = crate::block_header::fee_sink_available(store, &block.fee_sink, 0);
    let allowed = crate::block_header::proposer_payout(
        consensus,
        block.fees_collected,
        block.bonus,
        available,
    )
    .map_err(|e| AlgoError::PayoutViolation {
        message: e.to_string(),
    })?;
    if block.proposer_payout > allowed {
        return err(format!(
            "proposal wants {} payout, {} is allowed",
            block.proposer_payout, allowed
        ));
    }

    if block.proposer.is_zero() {
        return err("proposer missing when payouts enabled".to_string());
    }
    if block.proposer_payout != 0
        && store
            .get_account(&block.proposer)
            .is_none_or(|acct| crate::block_header::is_closed_account(&acct))
    {
        return err(format!(
            "proposer {} is closed but expects payout {}",
            block.proposer, block.proposer_payout
        ));
    }
    Ok(())
}

/// Credit the block's proposer with its incentive payout.
///
/// Mirrors go-algorand's `BlockEvaluator.performPayout`
/// (`ledger/eval/eval.go`): moves `block.proposer_payout` microAlgos from
/// `block.fee_sink` to `block.proposer`. Runs unconditionally from
/// `endOfBlock` in go — not gated on `eval.generate` or `eval.validate` —
/// because by the time a block reaches apply/replay, its `Proposer` and
/// `ProposerPayout` header fields already encode whatever agreement
/// decided (a proposer found ineligible has its payout zeroed by
/// `WithProposer()` before the block is finalized); a replaying node just
/// applies what's in the header, exactly like a normal `Pay`-shaped
/// transfer.
///
/// Before this function existed, algod-rust's apply path only threaded
/// `block.proposer_payout` into the stored header/hash — it never actually
/// moved the money, so the proposer's balance and the ledger's
/// online/total money supply (`accounttotals`, `GET /v2/ledger/supply`)
/// silently diverged from go-algorand by the cumulative sum of every
/// block's payout. See issue #523.
///
/// No-op when there is no proposer (payouts not enabled for this block, or
/// a zero header) or the payout is zero, matching go's early return in
/// `performPayout`.
fn apply_proposer_payout<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
) -> Result<(), AlgoError> {
    if block.proposer.is_zero() || block.proposer_payout == 0 {
        return Ok(());
    }

    let mut sink = store.get_or_default_account(&block.fee_sink);
    // The real limit (payout <= min(percent% * fees + bonus, sink balance
    // above MinBalance)) is enforced by `validate_proposer_payout` for
    // validating evaluation, as in go's `validateForPayouts`. Replay trusts
    // certified blocks, but the header is still peer-reachable data, so the
    // money movement itself uses checked arithmetic and errors, never wraps.
    let overflow = |what: &str| AlgoError::Ledger {
        message: format!(
            "proposer payout {} overflow: {} (round {})",
            block.proposer_payout, what, block.round.0
        ),
    };
    let sink_balance = sink.micro_algos;
    sink.micro_algos = sink_balance
        .checked_sub(block.proposer_payout)
        .ok_or_else(|| AlgoError::Ledger {
            message: format!(
                "fee sink {} balance {} insufficient for proposer payout {} (round {})",
                block.fee_sink, sink_balance, block.proposer_payout, block.round.0
            ),
        })?;
    // Write the debit before reading the proposer so a proposer that is the
    // fee sink itself sees it.
    store.set_account(&block.fee_sink, sink);
    let mut proposer = store.get_or_default_account(&block.proposer);
    proposer.micro_algos = proposer
        .micro_algos
        .checked_add(block.proposer_payout)
        .ok_or_else(|| overflow("proposer balance"))?;
    store.set_account(&block.proposer, proposer);

    Ok(())
}

/// Record the block's proposer bookkeeping: `LastProposed` and suspension
/// recovery.
///
/// Mirrors go-algorand's `BlockEvaluator.recordProposal`
/// (`ledger/eval/eval.go`), called immediately after `performPayout` in
/// `endOfBlock`:
///
/// ```go
/// func (eval *BlockEvaluator) recordProposal() error {
///     proposer := eval.block.Proposer()
///     if proposer.IsZero() {
///         return nil
///     }
///     prp, err := eval.state.Get(proposer, false)
///     if err != nil {
///         return err
///     }
///     if !prp.IsZero() {
///         prp.LastProposed = eval.Round()
///     }
///     if prp.Suspended() {
///         prp.Status = basics.Online
///     }
///     return eval.state.Put(proposer, prp)
/// }
/// ```
///
/// No-op when there is no proposer, matching go's early return. The
/// `!prp.IsZero()` guard on `LastProposed` (skip recording for a wholly
/// absent/default account) is mirrored by comparing against
/// `AccountData::default()` — go's comment explains the intent: a proposer
/// that has since closed its account, but is still voting (it takes 320
/// rounds for a keyreg to take effect), should not have `LastProposed`
/// recorded, since that would prevent the account from being GC'd.
///
/// Un-suspension mirrors go's `ledgercore.AccountData.Suspended()`
/// (`ledger/ledgercore/accountdata.go`): `Status == Offline && !VoteID
/// empty`. An account could propose while suspended because of the
/// 320-round key-registration lookback; doing so is evidence the account is
/// actually operational, so it is unsuspended. It remains not
/// `IncentiveEligible` until it keyregs again with the extra fee (go
/// intentionally leaves that field alone here).
fn record_proposal<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
) -> Result<(), AlgoError> {
    if block.proposer.is_zero() {
        return Ok(());
    }

    let mut prp = store.get_or_default_account(&block.proposer);
    if !crate::block_header::is_closed_account(&prp) {
        prp.last_proposed = block.round.0;
    }
    // Go: `!VoteID.IsEmpty()` -- an unset or all-zero vote key means "no
    // voting keys", matching the check already used by
    // `validate_expired_online_accounts` above.
    let has_vote_key = prp.vote_id.is_some_and(|v| v != [0u8; 32]);
    if prp.status == AccountStatus::Offline && has_vote_key {
        prp.status = AccountStatus::Online;
    }
    store.set_account(&block.proposer, prp);

    Ok(())
}

/// Apply a block in Execute mode with EvalDelta comparison enabled.
///
/// Returns the collected comparison statistics alongside the apply result.
/// This is a convenience wrapper that enables stats collection, calls
/// `apply_block_with_mode(Execute)`, and extracts the stats afterward.
pub fn apply_block_with_comparison<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    block: &Block,
) -> (Result<(), AlgoError>, EvalDeltaStats) {
    // We need to set up stats before apply_block_with_mode runs, but that
    // function creates its own ApplyContext internally. To avoid duplicating
    // the entire function, we use a thread-local to pass stats through.
    EVAL_DELTA_STATS_SLOT.with(|slot| {
        *slot.borrow_mut() = Some(EvalDeltaStats::default());
    });

    let result = apply_block_with_mode(store, block, ApplyMode::Execute);

    let stats = EVAL_DELTA_STATS_SLOT.with(|slot| slot.borrow_mut().take().unwrap_or_default());

    (result, stats)
}

thread_local! {
    /// Thread-local slot for passing EvalDelta stats into the apply path.
    ///
    /// When `Some`, the AVM Execute path records comparison results here.
    /// Set by `apply_block_with_comparison`, consumed after apply completes.
    static EVAL_DELTA_STATS_SLOT: RefCell<Option<EvalDeltaStats>> = const { RefCell::new(None) };
}

/// Record an EvalDelta comparison result into the thread-local stats slot.
///
/// Called from the AVM Execute path in `apply_appl`. No-op if stats
/// collection is not active (i.e., called via `apply_block_with_mode`
/// directly rather than `apply_block_with_comparison`).
fn record_eval_delta_comparison(
    stx: &SignedTransaction,
    avm_result: &algo_avm::eval::AvmResult,
    round: u64,
    txn_index: usize,
    app_id: u64,
) {
    EVAL_DELTA_STATS_SLOT.with(|slot| {
        let mut guard = slot.borrow_mut();
        if let Some(ref mut stats) = *guard {
            // Parse the recorded EvalDelta from block data.
            let recorded = stx
                .eval_delta
                .as_ref()
                .and_then(|dt| parse_eval_delta(dt).ok());

            let cmp = compare_eval_delta(avm_result, recorded.as_ref(), stx);
            if cmp.matches {
                stats.record_match_with_coverage(&avm_result.coverage);
            } else {
                stats.record_mismatch_with_coverage(
                    EvalDeltaMismatchDetail {
                        round,
                        txn_index,
                        app_id,
                        mismatches: cmp.mismatches,
                    },
                    &avm_result.coverage,
                    MismatchCategory::SemanticMismatch,
                );
            }
        }
    });
}

/// Build the AVM group and group_index from optional `GroupInfo`.
///
/// When `group_info` is available (Execute mode with detected groups), the
/// full atomic group is cloned so that `gtxn`/`global GroupSize` opcodes
/// see the real group, the earlier members with the effects they had when they
/// were applied (go's `ep.RecordAD`). When absent (Replay mode or standalone calls), falls
/// back to a single-element group with index 0.
fn build_avm_group(
    stx: &SignedTransaction,
    group_info: Option<&GroupInfo<'_>>,
) -> (Vec<SignedTransaction>, usize) {
    match group_info {
        Some(gi) => {
            let mut group: Vec<SignedTransaction> = gi.txns.iter().map(|s| (*s).clone()).collect();
            for (stx, effects) in group.iter_mut().zip(gi.effects.earlier(gi.index).iter()) {
                stx.apply_data_config_asset = effects.config_asset;
                stx.apply_data_application_id = effects.application_id;
                stx.eval_delta = effects.eval_delta.clone();
            }
            (group, gi.index)
        }
        None => (vec![stx.clone()], 0),
    }
}

/// Point a freshly-built top-level `LedgerAvmContext` at its group's shared
/// [`GroupInfo::txid_cache`] (go: every app call of the top-level group
/// evaluates against the same `EvalParams`, hence the same `txidCache`;
/// issue #1736). A no-op without group info (standalone transaction).
fn seed_avm_txid_cache_from_group<L: crate::store_trait::LedgerStore>(
    avm_ctx: &mut LedgerAvmContext<'_, L>,
    group_info: Option<&GroupInfo<'_>>,
) {
    if let Some(gi) = group_info {
        avm_ctx.share_group_txid_cache(gi.txid_cache.clone());
    }
}

/// Seed a freshly-built `LedgerAvmContext`'s scratch view from the group's
/// shared `ran_program`/`scratch` record, so `gload`/`gloads`/`gloadss` can
/// see which earlier siblings already ran a program and read back the real
/// per-slot values those siblings' `store`/`stores` wrote (issue #686;
/// mirrors go-algorand's `cx.pastScratch[cx.groupIndex] = &cx.Scratch`,
/// `data/transactions/logic/eval.go`, which is a live pointer into the
/// sibling's actual scratch space, not a placeholder). A sibling that never
/// ran (or hasn't executed yet) is left `None`, which `gload` reports as an
/// explicit error rather than a default/garbage value.
///
/// Gated on `ran_program` rather than `scratch` alone: `ran_program[idx]` is
/// set the instant that sibling's evaluation *starts* (matching
/// go-algorand's ordering), while `scratch[idx]` is only populated once
/// that evaluation *returns* a result. A sibling that started but hit a
/// hard pre-execution error (e.g. failed the program-version-ceiling
/// check) before producing an `AvmResult` -- practically unreachable in a
/// valid block, since such a transaction would fail validation before
/// reaching group apply -- still falls back to an all-zero row rather than
/// an erroring `None`, matching `cx.Scratch`'s zero-initialized state at
/// the point go-algorand sets the `pastScratch` pointer.
fn seed_avm_scratch_from_group<L: crate::store_trait::LedgerStore>(
    avm_ctx: &mut LedgerAvmContext<'_, L>,
    group_info: Option<&GroupInfo<'_>>,
) {
    if let Some(gi) = group_info {
        let ran = gi.ran_program.borrow();
        let recorded = gi.scratch.borrow();
        for idx in 0..avm_ctx.scratch.len().min(ran.len()) {
            if ran[idx] {
                avm_ctx.scratch[idx] = Some(
                    recorded[idx]
                        .clone()
                        .unwrap_or_else(crate::avm_context::default_scratch_row),
                );
            }
        }
    }
}

/// Seed `avm_ctx.created_apps`/`created_assets` with the creatable IDs of
/// EARLIER top-level siblings in this atomic group (issue #824), matching
/// go-algorand's "pending creates are available" rule (see
/// `TestParentGlobals`/`TestCheckHoldingNewApp` in go's `ledger/
/// apptxn_test.go`): an app/asset created by an earlier group member is a
/// legal `app_params_get`/`asset_params_get`/`asset_holding_get` target for
/// a later member even without being explicitly listed in that later
/// member's `ForeignApps`/`ForeignAssets` -- exactly the same
/// `created_apps`/`created_assets` allowance `apply_itxn_submit` already
/// grants for INNER transaction creates (see the loop over `txns` a few
/// hundred lines below this one). `gaid`/`created_id`
/// (`LedgerAvmContext::created_id`) reads the same [`GroupEffects`] off the
/// group array for the *explicit-index* lookup; this does the same for the
/// *implicit resource-availability* check that `resolve_app_unchecked`/
/// `resolve_asset_unchecked` perform via `self.created_apps`/
/// `self.created_assets`. Only siblings at an index STRICTLY BEFORE the
/// current one are included, matching `gaid`'s own "can't reference a txn
/// ahead of the current one" rule -- a later sibling's not-yet-applied
/// create is not available yet.
fn seed_avm_created_resources_from_group<L: crate::store_trait::LedgerStore>(
    avm_ctx: &mut LedgerAvmContext<'_, L>,
    group_info: Option<&GroupInfo<'_>>,
) {
    if let Some(gi) = group_info {
        for sibling in gi.effects.earlier(gi.index).iter() {
            if sibling.config_asset != 0 {
                avm_ctx.created_assets.push(sibling.config_asset);
            }
            if sibling.application_id != 0 {
                avm_ctx.created_apps.push(sibling.application_id);
            }
        }
        // Ids created inside earlier members' inner-call trees (#2038).
        for &id in gi.created.apps.borrow().iter() {
            if !avm_ctx.created_apps.contains(&id) {
                avm_ctx.created_apps.push(id);
            }
        }
        for &id in gi.created.assets.borrow().iter() {
            if !avm_ctx.created_assets.contains(&id) {
                avm_ctx.created_assets.push(id);
            }
        }
    }
}

/// After a top-level program run, publish everything its context knows to
/// have been created (at any inner depth) to the group-wide record.
fn record_group_created_resources<L: crate::store_trait::LedgerStore>(
    group_info: Option<&GroupInfo<'_>>,
    avm_ctx: &LedgerAvmContext<'_, L>,
) {
    if let Some(gi) = group_info {
        let mut apps = gi.created.apps.borrow_mut();
        for &id in &avm_ctx.created_apps {
            if !apps.contains(&id) {
                apps.push(id);
            }
        }
        let mut assets = gi.created.assets.borrow_mut();
        for &id in &avm_ctx.created_assets {
            if !assets.contains(&id) {
                assets.push(id);
            }
        }
    }
}

/// Mark the current group member as having started running its program, per
/// the shared `ran_program` record. Mirrors go-algorand's
/// `cx.pastScratch[cx.groupIndex] = &cx.Scratch` in `EvalContract`
/// (`data/transactions/logic/eval.go`), which is set the instant evaluation
/// begins -- before the program runs -- so a rejected or erroring program
/// still counts as "ran" for `gload` purposes; only a group member whose
/// program never actually starts (e.g. a ClearState call against an
/// already-deleted app, which has no clear-state program to run) stays
/// unmarked.
fn mark_group_member_ran(group_info: Option<&GroupInfo<'_>>) {
    if let Some(gi) = group_info {
        gi.ran_program.borrow_mut()[gi.index] = true;
    }
}

/// Record this group member's *real* final scratch space, once its program
/// has actually run (approved, rejected, or errored -- see `AvmResult::
/// scratch`'s doc for why all three cases still carry real data), so a
/// later sibling's `gload`/`gloads`/`gloadss` reads what this transaction
/// actually wrote via `store`/`stores` rather than a zero-filled
/// placeholder (issue #686). Call this immediately after the program run
/// that produced `result`, alongside `mark_group_member_ran` (which is
/// called *before* the run to match go-algorand's ordering).
fn record_group_member_scratch(group_info: Option<&GroupInfo<'_>>, scratch: &[TealValue; 256]) {
    if let Some(gi) = group_info {
        gi.scratch.borrow_mut()[gi.index] = Some(scratch.clone());
    }
}

/// Compute the fee credit and fee residue for a transaction group.
///
/// Mirrors go-algorand's `feeCredit(txgroup, proto) (credit MicroAlgos, residue
/// uint64)` (`data/transactions/logic/eval.go`, PR #6650 "Fees: Handle rounding
/// of fees with non-integral usage better"): usage-weights each group member
/// via `SummarizeFees` (`Transaction.feeFactor`, which is 0 for `stpf` and can
/// exceed one `MinTxnFee` for oversized notes/programs, unlike a flat per-txn
/// count) and rounds the required fee up via `FeeForUsage` with no incoming
/// residue (a top-level group always starts a fresh rounding sequence). The
/// returned residue seeds the group's inner-txn evaluation
/// (`ApplyContext::fee_residue` / `LedgerAvmContext::fee_residue`) so that
/// inner-txn groups round their aggregate fee up only once in concert with
/// the top-level group, rather than once per group.
pub(crate) fn compute_group_fee_credit_and_residue(
    group: &[&SignedTransaction],
    params: &ConsensusParams,
) -> (u64, u64) {
    let (usage, fees_paid) = algo_validate::summarize_fees(group, params);
    let (fee_needed, residue, _overflow) =
        algo_validate::fee_for_usage(params.min_txn_fee, usage, algo_validate::ONE_MICROS, 0);
    (fees_paid.saturating_sub(fee_needed), residue)
}

/// Detect transaction groups within a block's payset.
///
/// Consecutive transactions sharing the same non-empty `group` hash form an
/// atomic group. Transactions with an empty group hash are treated as their
/// own single-transaction group.
///
/// Safety: two distinct atomic groups cannot share the same group hash in a
/// valid block. The group ID is `SHA512/256("TG" || encode(TxGroup))` where
/// `TxGroup` contains the individual transaction hashes (each unique), so a
/// collision would require breaking SHA-512/256. Merging adjacent runs with
/// the same hash is therefore correct.
fn detect_transaction_groups(payset: &[SignedTransaction]) -> Vec<Vec<&SignedTransaction>> {
    let mut groups: Vec<Vec<&SignedTransaction>> = Vec::new();
    let mut i = 0;
    while i < payset.len() {
        let stx = &payset[i];
        if stx.txn.group == [0u8; 32] {
            // Standalone transaction.
            groups.push(vec![stx]);
            i += 1;
        } else {
            // Atomic group: collect consecutive transactions with the same group hash.
            let group_hash = &stx.txn.group;
            let mut group = vec![stx];
            i += 1;
            while i < payset.len() && payset[i].txn.group == *group_hash {
                group.push(&payset[i]);
                i += 1;
            }
            groups.push(group);
        }
    }
    groups
}

/// Information about the current transaction's group, used to provide correct
/// group context to AVM execution (gtxn opcodes, global GroupSize, etc.).
pub struct GroupInfo<'a> {
    /// All transactions in the atomic group.
    pub txns: &'a [&'a SignedTransaction],
    /// Index of the current transaction within the group.
    pub index: usize,
    /// Shared, group-wide record of which group members have actually
    /// invoked their approval/clear-state program so far (`ran_program[gi]`),
    /// mirroring go-algorand's per-group `pastScratch` population in
    /// `EvalContract` (`data/transactions/logic/eval.go`) -- set the instant
    /// a program starts running, even if it later rejects or errors, and
    /// left `false` for a group member whose program never actually ran
    /// (e.g. a ClearState call against an already-deleted app). Read by
    /// `apply_appl` to seed each subsequent sibling's `LedgerAvmContext`
    /// scratch view so `gload`/`gloads`/`gloadss` can distinguish "ran" from
    /// "never ran" instead of nil-dereferencing or returning a default value.
    pub ran_program: &'a RefCell<Vec<bool>>,
    /// Shared, group-wide record of each group member's *real* final
    /// scratch-space contents, once that member's program has run
    /// (`scratch[gi]`). Populated by `record_group_member_scratch`
    /// immediately after a group member's `run_approval_program`/
    /// `run_clear_state_program` call returns, and read by
    /// `seed_avm_scratch_from_group` to seed each subsequent sibling's
    /// `LedgerAvmContext::scratch` with the actual values earlier siblings
    /// wrote via `store`/`stores` -- not a zero-filled placeholder (issue
    /// #686). `None` until that index's program has run, matching
    /// `ran_program`.
    pub scratch: &'a RefCell<Vec<Option<[TealValue; 256]>>>,
    /// go's top-level `EvalParams.txidCache` (eval.go:409): the pre-v34
    /// `getTxIDNotUnified` TxID cache lives on the group's single shared
    /// `EvalParams`, so every app call of the top-level group reads and
    /// fills the same slots (keyed only by group index; issue #1736).
    /// Borrowed like `ran_program`/`scratch`: the cache lives exactly as
    /// long as ONE top-level group evaluation and is created once per group
    /// by its driver (`apply_group_transactions` and the simulator's
    /// per-group loop); every member's `GroupInfo` must borrow that same
    /// instance. Seeded into each member's `LedgerAvmContext` by
    /// `seed_avm_txid_cache_from_group`.
    pub txid_cache: &'a crate::avm_context::GroupTxidCache,
    /// Group-wide record of every app/asset id created so far by earlier
    /// members' programs, including ids created deep inside their inner-call
    /// trees (issue #2038). Same lifetime/ownership rules as `txid_cache`.
    pub created: &'a GroupCreatedResources,
    /// What the members applied so far did, for the later ones to read.
    pub effects: &'a GroupEffects,
}

/// The part of a member's ApplyData that a later member of its group can read:
/// `gaid`, and the effects fields of `gtxn` (`Logs`, `NumLogs`, `LastLog`,
/// `CreatedAssetID`, `CreatedApplicationID`).
#[derive(Debug, Clone, Default)]
struct MemberEffects {
    config_asset: u64,
    application_id: u64,
    eval_delta: Option<rmpv::Value>,
}

/// The effects of each member of a top-level group, recorded as the member is
/// applied: go's `EvalParams.RecordAD`, called by `BlockEvaluator.transaction`
/// with the ApplyData the evaluator itself computed (`ledger/eval/eval.go`).
/// The submitted transactions carry none, and what a received block says of
/// them is only a claim until the whole group is evaluated (issue #2834).
/// Same lifetime and ownership rules as [`GroupInfo::txid_cache`].
#[derive(Debug)]
pub struct GroupEffects(RefCell<Vec<MemberEffects>>);

impl GroupEffects {
    /// For a group of `len` members, none applied yet.
    pub fn new(len: usize) -> Self {
        GroupEffects(RefCell::new(vec![MemberEffects::default(); len]))
    }

    /// Member `index` was applied with the result `ad`.
    pub fn record(&self, index: usize, ad: &ApplyData) {
        let mut members = self.0.borrow_mut();
        // The last member has nobody to read it.
        if index + 1 >= members.len() {
            return;
        }
        members[index] = MemberEffects {
            config_asset: ad.config_asset,
            // `application_id` prefers the id recorded in the block.
            application_id: match ad.derived_application_id {
                0 => ad.application_id,
                derived => derived,
            },
            eval_delta: ad.eval_delta.clone(),
        };
    }

    /// The effects of the members before `index`.
    fn earlier(&self, index: usize) -> std::cell::Ref<'_, [MemberEffects]> {
        std::cell::Ref::map(self.0.borrow(), |members| &members[..index])
    }
}

/// go-algorand keeps a single `available.createdApps`/`createdAsas` set on the
/// group's shared `EvalParams` (`data/transactions/logic/resources.go`,
/// `eval.go` `addInnerTxn`/`EvalContract`), so an app/asset created at any
/// depth of one top-level member's inner-call tree stays an available
/// resource to every later member of the group. Populated after each
/// top-level program run by `record_group_created_resources`, read by
/// `seed_avm_created_resources_from_group`.
#[derive(Debug, Default)]
pub struct GroupCreatedResources {
    apps: RefCell<Vec<u64>>,
    assets: RefCell<Vec<u64>>,
}

/// Apply a single signed transaction with a group budget for AVM execution.
///
/// Same as `apply_transaction` but threads the group budget, group-scoped
/// box I/O budget (issue #727), and group info through to `apply_appl` for
/// Execute-mode pooled budget accounting.
#[allow(clippy::too_many_arguments)]
pub fn apply_transaction_with_budget<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    stx: &SignedTransaction,
    ctx: &ApplyContext,
    depth: u32,
    group_budget: Option<&mut GroupBudget>,
    group_box_budget: Option<&mut BoxBudgetState>,
    group_info: Option<&GroupInfo<'_>>,
    tracer: Option<&mut dyn EvalTracer>,
) -> Result<ApplyData, AlgoError> {
    apply_transaction_inner(
        store,
        stx,
        ctx,
        depth,
        group_budget,
        group_box_budget,
        group_info,
        tracer,
    )
}

/// Apply a single signed transaction to the ledger state.
///
/// Matches go-algorand's `applyTransaction` ordering:
/// 1. Snapshot touched accounts, then apply rewards.
/// 2. Handle rekey_to (before type-specific dispatch).
/// 3. Dispatch by transaction type (fee + type-specific logic).
/// 4. (Rewards leave the pool once per block, at block start: `withdraw_block_rewards`.)
/// 5. Check min balance for all touched accounts.
///
/// On error, touched account data is restored to pre-reward state.
///
/// **Note:** This per-transaction API passes `None` for the group budget,
/// so each app call in Execute mode gets an isolated `GroupBudget(1)` (700
/// opcodes). For correct pooled-budget semantics across atomic groups, use
/// `apply_block()` which detects groups and threads a shared `GroupBudget`.
/// A public group-aware API (`apply_group()`) is planned for Epic 23 (#27).
pub fn apply_transaction<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    stx: &SignedTransaction,
    ctx: &ApplyContext,
    depth: u32,
) -> Result<ApplyData, AlgoError> {
    apply_transaction_inner(store, stx, ctx, depth, None, None, None, None)
}

/// Apply a single signed transaction with an optional execution tracer.
///
/// Like [`apply_transaction`] but accepts an [`EvalTracer`] for capturing
/// opcode-level execution details (used by the simulation engine).
pub fn apply_transaction_with_tracer<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    stx: &SignedTransaction,
    ctx: &ApplyContext,
    depth: u32,
    tracer: &mut dyn EvalTracer,
) -> Result<ApplyData, AlgoError> {
    apply_transaction_inner(store, stx, ctx, depth, None, None, None, Some(tracer))
}

/// The start of the generate-only cross-type lookup failure (go's `noteMiss`
/// text). It leaves apply bare, as go's `BlockEvaluator.transaction` frames it
/// (`transaction <txid>: ...`) in its caller; simulate frames it on that prefix.
pub const CROSS_TYPE_LOOKUP_PREFIX: &str = "cannot look up ";

/// Core transaction application logic, shared by `apply_transaction`,
/// `apply_transaction_with_tracer`, and `apply_transaction_with_budget`.
///
/// go `BlockEvaluator.transaction`'s generate-only cross-type check (v5.1.1,
/// issue #2545): while generating, a top-level transaction that applied but
/// looked a resource up as the creatable type it is not (an app id as an
/// asset the account holds, or the reverse) is refused. Like
/// [`check_close_min_balance`] it runs only while generating and never while
/// validating, so it cannot make this node vote differently from its peers.
#[allow(clippy::too_many_arguments)]
fn apply_transaction_inner<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    stx: &SignedTransaction,
    ctx: &ApplyContext,
    depth: u32,
    group_budget: Option<&mut GroupBudget>,
    group_box_budget: Option<&mut BoxBudgetState>,
    group_info: Option<&GroupInfo<'_>>,
    tracer: Option<&mut dyn EvalTracer>,
) -> Result<ApplyData, AlgoError> {
    let watching = ctx.generate && depth == 0;
    if watching {
        store.watch_cross_types();
    }
    let result = apply_transaction_inner_watched(
        store,
        stx,
        ctx,
        depth,
        group_budget,
        group_box_budget,
        group_info,
        tracer,
    );
    if !watching {
        return result;
    }
    let cross_type = store.stop_watching_cross_types();
    let ad = result?;
    match cross_type {
        Some(message) => Err(AlgoError::Eval { message }),
        None => Ok(ad),
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_transaction_inner_watched<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    stx: &SignedTransaction,
    ctx: &ApplyContext,
    depth: u32,
    group_budget: Option<&mut GroupBudget>,
    group_box_budget: Option<&mut BoxBudgetState>,
    group_info: Option<&GroupInfo<'_>>,
    tracer: Option<&mut dyn EvalTracer>,
) -> Result<ApplyData, AlgoError> {
    let txn = &stx.txn;

    // State proof transactions are protocol-injected: no rewards, no fees,
    // no ledger state changes beyond the round-matching/crypto checks in
    // `apply_stateproof::apply_state_proof` (go's `apply.StateProof`,
    // `ledger/apply/stateproof.go:38`). See issue #626 -- this used to be an
    // unconditional no-op that accepted any state proof with zero
    // cryptographic verification.
    if txn.txn_type == "stpf" {
        let ad = crate::apply_stateproof::apply_state_proof(store, ctx, txn)?;
        // go's `roundCowState.addTx` counts a state proof like any other
        // top-level transaction; ids derived from the running counter later
        // in the block (inner app/asset creates) depend on it (issue #1664).
        ctx.txn_counter.set(ctx.txn_counter.get() + 1);
        return Ok(ad);
    }

    // Convert lease bytes to [u8; 32] for lease table operations.
    let lease_arr: [u8; 32] = if txn.lease == [0u8; 32] {
        [0u8; 32]
    } else {
        <[u8; 32]>::try_from(txn.lease.as_ref()).map_err(|_| AlgoError::Ledger {
            message: format!("invalid lease length {}, expected 32", txn.lease.len()),
        })?
    };

    // No lease check here: go checks leases only in `checkDup`, under
    // `Validate` (`crate::check_dup`, run before each top-level transaction
    // by validating block applies and simulate). A replayed certified block
    // (go `Ledger.AddBlock`) is never lease-checked (issue #2127).

    // Addresses go's `Move` brings up to the rewards level (see
    // `reward_participants`: strictly narrower than the touched set).
    let reward_addrs = reward_participants(txn);

    // Every account the transaction may mutate (sender, receiver, close-to,
    // asset participants, freeze target) is snapshotted for rollback, plus
    // the additional addresses below. Only `reward_addrs` receive rewards.
    let mut touched = txn_participants(txn);
    // Application accounts array: EvalDelta local deltas can mutate these.
    if let Some(ref accounts) = txn.accounts {
        for acct in accounts {
            if !acct.is_zero() && !touched.contains(acct) {
                touched.push(*acct);
            }
        }
    }
    // Heartbeat target address: heartbeat mutates the target account.
    if let Some(ref hb) = txn.heartbeat {
        if !hb.address.is_zero() && !touched.contains(&hb.address) {
            touched.push(hb.address);
        }
    }

    // Determine asset/app IDs to snapshot for rollback, and include
    // creator addresses that may differ from the transaction sender.
    let mut asset_ids_to_snap = Vec::new();
    let mut app_ids_to_snap = Vec::new();
    match txn.txn_type.as_str() {
        "acfg" => {
            if txn.config_asset != 0 {
                asset_ids_to_snap.push(txn.config_asset);
                // Snapshot the asset creator for destroy/reconfig rollback.
                if let Some(params) = store.get_asset_params(txn.config_asset) {
                    if !touched.contains(&params.creator) {
                        touched.push(params.creator);
                    }
                }
            }
            // For creates (config_asset == 0), snapshot the ID that apply_acfg
            // will derive (txn_counter + 1) so rollback can clean it up on failure.
            // Also snapshot apply_data_config_asset from block data if present.
            let derived_id = ctx.txn_counter.get() + 1;
            if txn.config_asset == 0 && derived_id != 0 {
                asset_ids_to_snap.push(derived_id);
            }
            if stx.apply_data_config_asset != 0
                && !asset_ids_to_snap.contains(&stx.apply_data_config_asset)
            {
                asset_ids_to_snap.push(stx.apply_data_config_asset);
            }
        }
        "axfer" => {
            if txn.xaid != 0 {
                asset_ids_to_snap.push(txn.xaid);
            }
        }
        "afrz" => {
            if txn.freeze_asset != 0 {
                asset_ids_to_snap.push(txn.freeze_asset);
            }
        }
        "appl" => {
            if txn.application_id != 0 {
                app_ids_to_snap.push(txn.application_id);
                // Snapshot the app creator for delete rollback, and the
                // current "size sponsor" (if it differs from the creator --
                // see the `ON_COMPLETION_UPDATE` resizing logic below) for
                // resize-update rollback.
                if let Some(params) = store.get_app_params(txn.application_id) {
                    if !touched.contains(&params.creator) {
                        touched.push(params.creator);
                    }
                    if !params.size_sponsor.is_zero() && !touched.contains(&params.size_sponsor) {
                        touched.push(params.size_sponsor);
                    }
                }
            }
            if stx.apply_data_application_id != 0 {
                app_ids_to_snap.push(stx.apply_data_application_id);
            }
        }
        _ => {}
    }

    // Snapshot all accounts that may be mutated (touched + fee_sink + rewards_pool)
    // for rollback. Claims never touch the pool any more (issue #2116), but an
    // app's inner transaction may still pay it without the pool appearing in
    // `touched` (a group-shared or foreign-app account), and address-scoped
    // stores (`LedgerState`) only restore the accounts listed here.
    let mut snapshot_addrs = touched.clone();
    if !snapshot_addrs.contains(&ctx.fee_sink) {
        snapshot_addrs.push(ctx.fee_sink);
    }
    {
        let rp = store.rewards_pool();
        if !snapshot_addrs.contains(&rp) {
            snapshot_addrs.push(rp);
        }
    }

    let snapshot = if asset_ids_to_snap.is_empty() && app_ids_to_snap.is_empty() {
        store.snapshot(&snapshot_addrs)
    } else {
        store.snapshot_with_ids(&snapshot_addrs, &asset_ids_to_snap, &app_ids_to_snap)
    };

    // The `appl` branch below re-borrows `tracer` per call via
    // `Option::as_deref_mut`, giving each `apply_appl` invocation its
    // own short-lived `Option<&mut dyn EvalTracer>` without aliasing.
    // The IIFE pattern remains so an early-return via `?` still triggers
    // the post-closure snapshot rollback. Resolves GH #209 — replaces
    // the previous `*mut dyn EvalTracer` round-trip with a fully-checked
    // borrow chain.

    // Execute all transaction logic in a helper so that ANY error
    // (fee, type-specific, EvalDelta, rewards-pool debit, rekey) returns
    // through `?` and we trigger a full rollback via `restore_snapshot`.
    // Pulling the body out of an IIFE (which it used to be) lets the
    // borrow checker see `tracer` as a normal function parameter, so the
    // appl branch can do a fresh `tracer.as_deref_mut()` per call without
    // the lifetime tangles a closure capture would create. Resolves
    // GH #209 — replaces the previous `*mut dyn EvalTracer` round-trip.
    let result = apply_transaction_inner_body(
        store,
        stx,
        ctx,
        depth,
        group_budget,
        group_box_budget,
        group_info,
        tracer,
        &reward_addrs,
        &snapshot_addrs,
        &lease_arr,
    );

    if result.is_err() {
        store.restore_snapshot(snapshot);
    }

    result
}

/// Accounts a transaction directly names (sender, pay receiver/close-to,
/// asset receiver/sender/close-to, freeze target): the set that must be
/// snapshotted for rollback and min-balance checked. This is NOT the set that
/// receives rewards -- see [`reward_participants`].
pub(crate) fn txn_participants(txn: &algo_types::Transaction) -> Vec<Address> {
    let mut addrs = Vec::with_capacity(6);
    addrs.push(txn.sender);
    if !txn.receiver.is_zero() && txn.receiver != txn.sender {
        addrs.push(txn.receiver);
    }
    if !txn.close_remainder_to.is_zero()
        && txn.close_remainder_to != txn.sender
        && txn.close_remainder_to != txn.receiver
    {
        addrs.push(txn.close_remainder_to);
    }
    // Asset transfer: receiver, sender (clawback source), close-to.
    for a in [txn.asset_receiver, txn.asset_sender, txn.asset_close_to]
        .into_iter()
        .flatten()
    {
        if !a.is_zero() && !addrs.contains(&a) {
            addrs.push(a);
        }
    }
    // Asset freeze: target account.
    if let Some(fa) = txn.freeze_account {
        if !fa.is_zero() && !addrs.contains(&fa) {
            addrs.push(fa);
        }
    }
    addrs
}

/// The addresses go runs `WithUpdatedRewards` on for `txn`, and nothing else.
/// Shared by the top-level pass and the inner-transaction pass (issue #1731).
///
/// go brings an account up to the rewards level only through
/// `roundCowState.Move` (`ledger/eval/eval.go` L567-618), which is called
/// for (a) the fee payer, `takeFee` -> `Move(tx.Sender, FeeSink, ...)`
/// (L1330) -- every transaction type, inner transactions included
/// (`Perform`, `ledger/eval/applications.go` L308) -- and (b) `pay`
/// receiver and `CloseRemainderTo`
/// (`ledger/apply/payment.go` L36/L50). Asset and application operations
/// read their other accounts with `balances.Get(addr, false)`
/// (`ledger/apply/asset.go` L59/L124/L294/L344,
/// `ledger/apply/application.go`), i.e. WITHOUT pending rewards, and write
/// them back unchanged, so an asset receiver / clawback source / asset
/// close-to / freeze target keeps its stale `rewards_base` and balance.
pub(crate) fn reward_participants(txn: &algo_types::Transaction) -> Vec<Address> {
    let mut addrs = vec![txn.sender];
    if txn.txn_type == "pay" {
        if !txn.receiver.is_zero() && txn.receiver != txn.sender {
            addrs.push(txn.receiver);
        }
        if !txn.close_remainder_to.is_zero()
            && txn.close_remainder_to != txn.sender
            && txn.close_remainder_to != txn.receiver
        {
            addrs.push(txn.close_remainder_to);
        }
    }
    addrs
}

/// Whether `addr` is credited by a `pay` through `apply_pay` (receiver or
/// close-to) rather than being the sender.
///
/// This is the one place the two halves of go's `Move` meet: the rewards
/// pass brings a credited account up to the rewards level *when it exists*,
/// but skips the write for an empty/absent one (go's
/// `!amt.IsZero() || units > 0 || !UnfundedSenders` write guard), and
/// `apply_pay` then stamps the account it actually credits via
/// `apply_rewards`. For an account the pass already updated that second call
/// is a no-op (`rewards_base == level`); for a skipped account its balance is
/// 0, so it earns nothing -- the two halves never both pay out.
fn is_pay_credit_role(txn: &algo_types::Transaction, addr: &Address) -> bool {
    txn.txn_type == "pay"
        && *addr != txn.sender
        && (*addr == txn.receiver || *addr == txn.close_remainder_to)
}

/// Testnet genesis hash (`JBR3KGFEWPEE5SAQ6IWU6EEBZMHXD4CZU6WCBXWGF57XBZIJHIRA`),
/// the only network go's `workaroundOverspentRewards` patches.
pub(crate) const TESTNET_GENESIS_HASH: [u8; 32] = [
    0x48, 0x63, 0xb5, 0x18, 0xa4, 0xb3, 0xc8, 0x4e, 0xc8, 0x10, 0xf2, 0x2d, 0x4f, 0x10, 0x81, 0xcb,
    0x0f, 0x71, 0xf0, 0x59, 0xa7, 0xac, 0x20, 0xde, 0xc6, 0x2f, 0x7f, 0x70, 0xe5, 0x09, 0x3a, 0x22,
];
/// Testnet bank (dispenser) `GD64YIY3TWGDMCNPP553DZPPR6LDUSFQOIJVFDPPXWEG3FVOJCCDBBHU5A`.
pub(crate) const TESTNET_BANK_ADDRESS: [u8; 32] = [
    0x30, 0xfd, 0xcc, 0x23, 0x1b, 0x9d, 0x8c, 0x36, 0x09, 0xaf, 0x7f, 0x7b, 0xb1, 0xe5, 0xef, 0x8f,
    0x96, 0x3a, 0x48, 0xb0, 0x72, 0x13, 0x52, 0x8d, 0xef, 0xbd, 0x88, 0x6d, 0x96, 0xae, 0x48, 0x84,
];
/// The two testnet stall rounds (08/26/2019, 11/07/2019) go's
/// `workaroundOverspentRewards` refills the pool at.
pub(crate) const TESTNET_OVERSPENT_REWARDS_ROUNDS: [u64; 2] = [1_499_995, 2_926_564];
/// µAlgos go moves from the testnet bank to the pool at those rounds.
pub(crate) const TESTNET_OVERSPENT_REWARDS_AMOUNT: u64 = 20_000_000_000;

/// Inputs of [`withdraw_block_rewards`].
pub(crate) struct BlockRewardsWithdrawal {
    /// The block being evaluated.
    pub round: u64,
    /// go `eval.prevHeader.RewardsPool`.
    pub pool: Address,
    /// go `eval.prevHeader.RewardsLevel`.
    pub prev_rewards_level: u64,
    /// go `eval.block.BlockHeader.RewardsLevel`.
    pub rewards_level: u64,
    /// go `prevTotals.RewardUnits()` (online + offline reward units).
    pub prev_reward_units: u64,
    /// The ledger's genesis hash (go `eval.genesisHash`).
    pub genesis_hash: [u8; 32],
    /// The block protocol's `MinBalance`.
    pub min_balance: u64,
}

impl BlockRewardsWithdrawal {
    /// go `workaroundOverspentRewards`'s guard: one of the two stall rounds,
    /// on the ledger whose genesis is testnet's.
    pub(crate) fn is_testnet_hotfix_round(&self) -> bool {
        TESTNET_OVERSPENT_REWARDS_ROUNDS.contains(&self.round)
            && self.genesis_hash == TESTNET_GENESIS_HASH
    }
}

/// go `BlockEvaluator.workaroundOverspentRewards` (`ledger/eval/eval.go`):
/// on testnet at the two stall rounds, move 20,000 Algos from the testnet
/// bank to the rewards pool (a `roundCowState.Move`, both sides brought up to
/// the block's rewards level first).
fn workaround_overspent_rewards<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    w: &BlockRewardsWithdrawal,
) -> Result<(), AlgoError> {
    if !w.is_testnet_hotfix_round() {
        return Ok(());
    }
    let bank_addr = Address(TESTNET_BANK_ADDRESS);
    let amount = TESTNET_OVERSPENT_REWARDS_AMOUNT;
    let fail = |why: String| AlgoError::Ledger {
        message: format!("unable to move funds from testnet bank to incentive pool: {why}"),
    };
    let mut bank = store.get_or_default_account(&bank_addr);
    crate::rewards::apply_rewards(&mut bank, w.rewards_level)?;
    bank.micro_algos = bank.micro_algos.checked_sub(amount).ok_or_else(|| {
        fail(format!(
            "overspend (account {bank_addr}, data {}, tried to spend {amount})",
            bank.micro_algos
        ))
    })?;
    store.set_account(&bank_addr, bank);
    let mut pool = store.get_or_default_account(&w.pool);
    crate::rewards::apply_rewards(&mut pool, w.rewards_level)?;
    pool.micro_algos = pool
        .micro_algos
        .checked_add(amount)
        .ok_or_else(|| fail(format!("overflowed account balance of {}", w.pool)))?;
    store.set_account(&w.pool, pool);
    Ok(())
}

/// go `StartEvaluator` (`ledger/eval/eval.go` L826-L860, issue #2116): at the
/// start of every block, withdraw from the rewards pool all rewards the
/// block accrues, `prevTotals.RewardUnits() * (RewardsLevel -
/// prevRewardsLevel)`, after `workaroundOverspentRewards`, and require that
/// the pool keeps at least `MinBalance`.
///
/// This is the only place rewards leave the pool: when a transaction later
/// brings an account up to the rewards level (go `WithUpdatedRewards` in
/// `roundCowState.Move`), only that account's balance and rewards base
/// change.
pub(crate) fn withdraw_block_rewards<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    w: &BlockRewardsWithdrawal,
) -> Result<(), AlgoError> {
    let rewards_per_unit = w
        .rewards_level
        .checked_sub(w.prev_rewards_level)
        .ok_or_else(|| AlgoError::Ledger {
            message: format!(
                "overflowed subtracting rewards({}, {}) levels for block {}",
                w.rewards_level, w.prev_rewards_level, w.round
            ),
        })?;
    workaround_overspent_rewards(store, w)?;
    // go `eval.state.Get(poolAddr, true)`: the pool with its pending rewards.
    let mut pool = store.get_or_default_account(&w.pool);
    crate::rewards::apply_rewards(&mut pool, w.rewards_level)?;
    let withdrawal = w.prev_reward_units.checked_mul(rewards_per_unit);
    pool.micro_algos = withdrawal
        .and_then(|amt| pool.micro_algos.checked_sub(amt))
        .ok_or_else(|| AlgoError::Ledger {
            message: format!("overflowed subtracting reward unit for block {}", w.round),
        })?;
    // go `eval.state.Put(poolAddr, poolNew)` is unconditional: the pool is in
    // every round's delta, so it gets the round's `UpdateRound` (issue #2748)
    // even when nothing about it changes.
    store.set_account(&w.pool, pool.clone());
    // "ensure that we have at least MinBalance after withdrawing rewards"
    if pool.micro_algos < w.min_balance {
        return Err(AlgoError::Ledger {
            message: format!("overflowed subtracting rewards for block {}", w.round),
        });
    }
    Ok(())
}

/// Rewards earned per role by one rewards pass.
#[derive(Default, Clone, Copy)]
pub(crate) struct RewardsPassOutcome {
    pub sender_rewards: u64,
    pub receiver_rewards: u64,
    pub close_rewards: u64,
}

/// go's per-transaction `WithUpdatedRewards` pass over the transaction's
/// participants (`roundCowState.Move`, `ledger/eval/eval.go` L567-618),
/// shared by top-level transactions and inner transactions (go's
/// `roundCowState.Perform`, `ledger/eval/applications.go`, runs the very same
/// `takeFee`/`apply.Payment` -> `Move` path). `rewards_level` is required so a
/// caller cannot silently skip the pass (issue #1731).
pub(crate) fn apply_rewards_pass<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    txn: &algo_types::Transaction,
    reward_addrs: &[Address],
    rewards_level: u64,
    consensus: &ConsensusParams,
) -> Result<RewardsPassOutcome, AlgoError> {
    let mut out = RewardsPassOutcome::default();
    for addr in reward_addrs {
        let account_before = store.get_or_default_account(addr);
        let mut account = account_before.clone();
        let reward = apply_rewards(&mut account, rewards_level)?;

        // UnfundedSenders (go-algorand v34+, `config/consensus.go`):
        // don't force a zero-balance account into on-disk existence
        // merely by bumping its RewardsBase, when this transaction
        // doesn't otherwise move algos through it. Mirrors go's
        // `roundCowState.Move` (`ledger/eval/eval.go`), whose
        // fee-payment call site (`cs.Move(tx.Sender, ep.Specials.FeeSink,
        // tx.Fee, ...)`, `ledger/eval/eval.go`) writes the sender's
        // updated account only if
        // `!amt.IsZero() || fromBal.RewardUnits(...) > 0 ||
        // !proto.UnfundedSenders`. Scoped here to the sender/fee case,
        // the one universally-applicable across every txn type (every
        // transaction's sender pays `txn.fee`, possibly zero under fee
        // pooling); other reward_addrs roles keep the unconditional
        // write.
        //
        // Issue #1654: the same `Move` guard applies to the payment
        // receiver -- a zero-amount `pay` to a zero-balance account must
        // not write it (live mainnet block 65539696 paid 0 to a
        // non-existent account; the rewards write made it non-default
        // and tripped the min-balance check).
        //
        // The pass only visits `reward_participants` (fee payer, pay receiver
        // and close-to), so the asset-participant cases of issue #1654
        // (live mainnet block 65582745) cannot arise here any more: go never
        // runs `Move` on them (see `reward_participants`).
        let unwritten_sender = *addr == txn.sender && txn.fee == 0;
        let unwritten_pay_receiver = *addr != txn.sender
            && *addr == txn.receiver
            && txn.txn_type == "pay"
            && txn.amount == 0;
        // Issue #1729: the receiver and close-to target of a `pay` are
        // written by go's `Move` only when it actually credits them
        // (`!amt.IsZero() || units > 0 || !UnfundedSenders`), each time
        // after `WithUpdatedRewards`. `apply_pay` performs that
        // credit and brings both up to the current level via
        // `apply_rewards`, so an empty (absent/default) receiver or
        // close-to target is left untouched by this pass and stamped there.
        let pay_credit_role = is_pay_credit_role(txn, addr);
        let unwritten_role = unwritten_sender || pay_credit_role;
        let skip_write = consensus.unfunded_senders
            && unwritten_role
            && account_before.micro_algos == 0
            && reward == 0
            && (unwritten_sender
                || unwritten_pay_receiver
                // Issue #1669 (live mainnet block 65668288): an account
                // that was zeroed earlier may linger as a default
                // record; go treats it exactly like a missing one.
                || store
                    .get_account(addr)
                    .is_none_or(|a| a == algo_types::AccountData::default()));
        if !skip_write {
            store.set_account(addr, account);
        }

        // Track per-address rewards.
        // go-algorand's block evaluator (`ledger/eval/eval.go`): "If the
        // protocol does not support rewards in ApplyData, clear them
        // out" -- `if !params.RewardsInApplyData { ad.SenderRewards =
        // ...; ad.ReceiverRewards = ...; ad.CloseRewards = ... }`.
        // Before v15, ApplyData never carries these fields even though
        // the account's actual reward accrual above is unaffected.
        if consensus.rewards_in_apply_data {
            if *addr == txn.sender {
                out.sender_rewards += reward;
            } else if *addr == txn.receiver {
                out.receiver_rewards += reward;
            } else if *addr == txn.close_remainder_to {
                out.close_rewards += reward;
            }
        }
    }
    Ok(out)
}

/// Body of `apply_transaction_inner` extracted into a helper so the
/// `?`-based control flow doesn't have to live inside an IIFE that
/// captured `tracer` and `store` simultaneously. The outer
/// `apply_transaction_inner` still owns the snapshot rollback path; this
/// helper is purely the work that needs rollback on error.
#[allow(clippy::too_many_arguments)]
fn apply_transaction_inner_body<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    stx: &SignedTransaction,
    ctx: &ApplyContext,
    depth: u32,
    group_budget: Option<&mut GroupBudget>,
    group_box_budget: Option<&mut BoxBudgetState>,
    group_info: Option<&GroupInfo<'_>>,
    mut tracer: Option<&mut dyn EvalTracer>,
    reward_addrs: &[Address],
    snapshot_addrs: &[Address],
    lease_arr: &[u8; 32],
) -> Result<ApplyData, AlgoError> {
    let txn = &stx.txn;
    {
        let mut apply_data = ApplyData::default();

        let pass = apply_rewards_pass(store, txn, reward_addrs, ctx.rewards_level, &ctx.consensus)?;
        apply_data.sender_rewards += pass.sender_rewards;
        apply_data.receiver_rewards += pass.receiver_rewards;
        apply_data.close_rewards += pass.close_rewards;

        // Handle rekey_to BEFORE type-specific apply (matching Go's ordering:
        // rewards -> rekey -> type-specific dispatch). go's `apply.Rekey`
        // ignores a zero RekeyTo rather than clearing AuthAddr (#2409).
        if let Some(rekey_addr) = txn.rekey_to.filter(|a| !a.is_zero()) {
            let mut account = store.get_or_default_account(&txn.sender);
            if rekey_addr == txn.sender {
                account.auth_addr = None;
            } else {
                account.auth_addr = Some(rekey_addr);
            }
            store.set_account(&txn.sender, account);
        }

        // Dispatch by transaction type and capture InnerApplyData.
        match txn.txn_type.as_str() {
            "pay" => {
                let closing = closing_record(store, &stx.txn, ctx.generate);
                apply_fee(store, &txn.sender, txn.fee, ctx)?;
                let ad = apply_pay(store, &stx.txn, ctx.rewards_level, &ctx.consensus)?;
                check_close_min_balance(closing.as_ref(), &txn.sender, &ctx.consensus)?;
                apply_data.closing_amount = ad.closing_amount;
            }
            "acfg" => {
                apply_fee(store, &txn.sender, txn.fee, ctx)?;
                // Replaying a committed block: the block records the created
                // asset id (`caid`), which is authoritative. Deriving it from
                // the running counter is off by one for an inner create (the
                // enclosing app call has not been counted yet) -- issue
                // #1654.
                let counter = if ctx.mode == ApplyMode::Replay
                    && txn.config_asset == 0
                    && stx.apply_data_config_asset != 0
                {
                    stx.apply_data_config_asset - 1
                } else {
                    ctx.txn_counter.get()
                };
                let ad = apply_acfg(store, &stx.txn, counter, &ctx.consensus)?;
                apply_data.config_asset = ad.config_asset;
            }
            "axfer" => {
                apply_fee(store, &txn.sender, txn.fee, ctx)?;
                let ad = apply_axfer(store, &stx.txn, &ctx.consensus)?;
                apply_data.asset_closing_amount = ad.asset_closing_amount;
            }
            "afrz" => {
                apply_fee(store, &txn.sender, txn.fee, ctx)?;
                apply_afrz(store, &stx.txn)?;
            }
            "appl" => {
                // Fresh re-borrow via explicit `match`-bound reborrow so
                // the inner `&mut dyn EvalTracer` has a local lifetime
                // the borrow checker accepts across `apply_appl`'s
                // elided lifetime.
                let tracer_ref: Option<&mut dyn EvalTracer> = match tracer {
                    Some(ref mut t) => Some(&mut **t),
                    None => None,
                };
                // Capture the app ID that will be created (txn_counter + 1)
                // before apply_appl runs, in case we need it for ApplyData.
                let pre_apply_counter = ctx.txn_counter.get();
                let executed_eval_delta = apply_appl(
                    store,
                    stx,
                    ctx,
                    depth,
                    group_budget,
                    group_box_budget,
                    group_info,
                    tracer_ref,
                )?;
                // For appl creates, capture the created application ID.
                if txn.application_id == 0 {
                    if ctx.mode == ApplyMode::Execute {
                        apply_data.derived_application_id = pre_apply_counter + 1;
                    }
                    apply_data.application_id = if stx.apply_data_application_id != 0 {
                        stx.apply_data_application_id // Replay: from block data
                    } else {
                        pre_apply_counter + 1 // Execute: derived from txn_counter
                    };
                }
                // In Execute mode, record the AVM-produced eval delta (state
                // changes / logs / inner txns). Replay mode records the block's
                // recorded delta below.
                if ctx.mode == ApplyMode::Execute {
                    apply_data.eval_delta = executed_eval_delta;
                }
            }
            "keyreg" => {
                apply_fee(store, &txn.sender, txn.fee, ctx)?;
                apply_keyreg(store, &stx.txn, ctx.round, &ctx.consensus)?;
            }
            "hb" => {
                if !ctx.consensus.enable_heartbeat {
                    return Err(AlgoError::Ledger {
                        message: "heartbeat transaction not supported".to_string(),
                    });
                }
                apply_fee(store, &txn.sender, txn.fee, ctx)?;
                apply_heartbeat(store, &stx.txn, ctx.round, &ctx.consensus)?;
            }
            other => {
                return Err(AlgoError::Ledger {
                    message: format!("unknown transaction type: {}", other),
                });
            }
        }

        // Apply EvalDelta if present. For "appl" transactions, EvalDelta is
        // already applied inside apply_appl() before on_completion structural
        // changes, so we skip it here to avoid double-application.
        if txn.txn_type != "appl" {
            if let Some(ref dt) = stx.eval_delta {
                let delta = parse_eval_delta(dt)?;
                apply_eval_delta(stx, &delta, store, ctx, depth)?;
            }
        }

        // Capture EvalDelta in Replay mode (from block data).
        if ctx.mode == ApplyMode::Replay {
            apply_data.eval_delta = stx.eval_delta.clone();
        }

        // Check min balance for all touched accounts after the transaction.
        // Go checks all modified accounts per-transaction (skipping FeeSink,
        // RewardsPool, StateProofSender, and zeroed-out accounts).
        //
        // Issue #1654: go runs `checkMinBalance` once per *top-level*
        // transaction (`BlockEvaluator.transaction`), never between the
        // inner transactions of an app call, so an inner payment may
        // transiently take an account below its minimum as long as a later
        // inner transaction (closing a holding, closing the account) restores
        // it (live mainnet block 65549710: pay 200000 out, then asset
        // opt-out, then close-out). Replaying an already-validated block
        // must therefore only check at depth 0 -- in every apply mode
        // (issue #1657), not just replay: go evaluates txpool, proposal,
        // validation and simulate through the same evaluator.
        if depth == 0 {
            let rewards_pool_addr = store.rewards_pool();
            // Issue #1660: go's `checkMinBalance` covers every account the
            // top-level transaction modified, including accounts touched only
            // by inner transactions, so extend the address set with every
            // participant of the recorded inner transactions.
            let mut check_addrs: Vec<Address> = snapshot_addrs.to_vec();
            if let Some(dt) = apply_data.eval_delta.as_ref() {
                collect_inner_participants(dt, &mut check_addrs, 0);
            }
            for addr in &check_addrs {
                // Skip special accounts that are exempt from min balance checks.
                if *addr == ctx.fee_sink || *addr == rewards_pool_addr {
                    continue;
                }
                if let Some(account) = store.get_account(addr) {
                    // Zeroed-out accounts (will be deleted) are OK.
                    if account == algo_types::AccountData::default() {
                        continue;
                    }
                    // go's `checkMinBalance` covers `cow.modifiedAccounts()`, and
                    // `Move` writes an account only when `!amt.IsZero() ||
                    // RewardUnits > 0 || !UnfundedSenders`: a zero-amount payment
                    // does not modify a receiver (below its minimum or not).
                    if txn.txn_type == "pay"
                        && txn.amount == 0
                        && *addr == txn.receiver
                        && *addr != txn.sender
                        && *addr != txn.close_remainder_to
                        && ctx.consensus.unfunded_senders
                        && account.micro_algos / ctx.consensus.reward_unit.max(1) == 0
                    {
                        continue;
                    }
                    let min_bal = store.min_balance_with_state(addr, &account);
                    if account.micro_algos < min_bal {
                        // go `ledgercore.MinBalanceError`, typed so the pool
                        // tags it from the class; the group loops frame it
                        // `transaction <txid>: ` like `BlockEvaluator.transaction`.
                        return Err(algo_error::min_balance_rejected(
                            addr,
                            account.micro_algos,
                            min_bal,
                            account.total_assets_opted_in,
                        ));
                    }
                    // go-algorand's `BlockEvaluator.checkMinBalance`
                    // (`ledger/eval/eval.go`): "Check if we have exceeded the
                    // maximum minimum balance" --
                    // `if eval.proto.MaximumMinimumBalance != 0 { if
                    // effectiveMinBalance.Raw > eval.proto.MaximumMinimumBalance
                    // { ... } }`. 0 means unlimited (v32+ removes the cap).
                    if ctx.consensus.maximum_minimum_balance != 0
                        && min_bal > ctx.consensus.maximum_minimum_balance
                    {
                        return Err(AlgoError::Ledger {
                            message: format!(
                                "account {} would use too much space after this transaction. Minimum balance requirements would be {} (greater than max {})",
                                addr, min_bal, ctx.consensus.maximum_minimum_balance,
                            ),
                        });
                    }
                }
            }
        }

        // Record lease on success (no-op for empty/zero leases).
        if !ctx.caller_tracks_leases {
            store.record_lease(&txn.sender, lease_arr, txn.last_valid.0);
        }

        // Increment the running transaction counter for this top-level txn.
        // Mirrors go-algorand's `addTx` -> `incTxnCount()`. This ensures
        // creatable IDs from subsequent app calls use fresh counter values.
        ctx.txn_counter.set(ctx.txn_counter.get() + 1);

        // Set update_round on all touched accounts (including fee_sink).
        // This tracks which round last modified each account, used by the
        // Merkle trie V6 hash builder as affinity bytes.
        for addr in snapshot_addrs {
            // UnfundedSenders (v34+): the sender-specific skip-write above
            // (rewards loop, `apply_fee`) is only meaningful if this
            // bookkeeping pass doesn't independently force the same
            // zero-balance sender into existence just to record
            // `update_round`. Mirrors go's real update-round tracking,
            // which only ever touches an account that some other write
            // path actually persisted (`putAccount`) this round.
            //
            // Issue #1654: likewise for the receiver of a zero-amount `pay`
            // (go's `Move` never writes it), otherwise this stamp leaves a
            // zero-balance stub with a non-zero `update_round`, which is not
            // `AccountData::default()` and trips the min-balance check on
            // the next zero-amount pay to the same account (live mainnet
            // block 65539712, after 65539696 created the stub).
            let is_unwritten_pay_receiver = *addr == txn.receiver
                && txn.txn_type == "pay"
                && txn.amount == 0
                && txn.close_remainder_to.is_zero();
            if ctx.consensus.unfunded_senders
                && (*addr == txn.sender || is_unwritten_pay_receiver)
                && store.get_account(addr).is_none()
            {
                continue;
            }
            // Issue #1654 (live mainnet block 65560235): an address that is
            // merely *referenced* (foreign accounts, app-call accounts) and
            // that nothing wrote does not exist, and must not be created by
            // this bookkeeping pass -- the resulting zero-balance stub has a
            // non-zero `update_round`, is not `AccountData::default()`, and
            // trips the min-balance check of the next transaction touching it.
            if store.get_account(addr).is_none() {
                continue;
            }
            let mut account = store.get_or_default_account(addr);
            // Issue #1660: an inner transaction that closed its sender out
            // (go's `CloseAccount` zeroes the whole record) leaves a zeroed
            // account that go deletes and that its once-per-top-level
            // `checkMinBalance` skips. Stamping `update_round` here would
            // turn it into a non-default balance-0 record, which the
            // post-top-level minimum-balance sweep over inner participants
            // then rejects (live mainnet block 65589704). Issue #1669 (block
            // 65668288): the same holds at depth 0 for an account that is only
            // a participant (an `aclose` target that was zeroed earlier) or
            // that this transaction closed out: go deletes a zeroed record.
            if account == algo_types::AccountData::default() {
                continue;
            }
            if account.update_round < ctx.round {
                account.update_round = ctx.round;
                store.set_account(addr, account);
            }
        }

        Ok(apply_data)
    }
}

/// Append every account participating in the inner transactions recorded in
/// `eval_delta` (recursively) to `out`, skipping duplicates and the zero
/// address. Used by the once-per-top-level-transaction minimum-balance check
/// (issue #1660), which in go covers all modified accounts.
fn collect_inner_participants(eval_delta: &rmpv::Value, out: &mut Vec<Address>, nesting: u32) {
    // Inner transactions nest at most a few levels; bound recursion defensively.
    if nesting > 16 {
        return;
    }
    let Ok(delta) = parse_eval_delta(eval_delta) else {
        return;
    };
    for inner in delta.inner_txns.iter().flatten() {
        let t = &inner.txn;
        let candidates = [
            Some(t.sender),
            Some(t.receiver),
            Some(t.close_remainder_to),
            t.asset_receiver,
            t.asset_sender,
            t.asset_close_to,
            t.freeze_account,
        ];
        for a in candidates.into_iter().flatten() {
            if !a.is_zero() && !out.contains(&a) {
                out.push(a);
            }
        }
        if let Some(dt) = inner.eval_delta.as_ref() {
            collect_inner_participants(dt, out, nesting + 1);
        }
    }
}

/// go's `ledgercore.OverspendError` from the fee or payment `Move`, bare
/// (`overspend (account <addr>, data {...}, tried to spend <A>)`); the group
/// loop frames it `transaction <txid>: ` ([`frame_apply_error`]) and an inner
/// transaction reports it as `inner tx <i> failed: <this>`.
fn overspend_rejected(account: &Address, data: &algo_types::AccountData, tried: u64) -> AlgoError {
    AlgoError::Rejected {
        source: None,
        message: algo_validate::overspend::overspend_error_text(account, data, tried),
        class: algo_error::RejectClass::Overspend,
    }
}

/// Debit fee from sender and credit to fee_sink.
///
/// Also counts the fee into `ctx.fees_collected` (go `takeFee`), unless the
/// sender is the fee sink itself.
fn apply_fee<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    sender: &Address,
    fee: u64,
    ctx: &ApplyContext,
) -> Result<(), AlgoError> {
    let fee_sink = &ctx.fee_sink;
    let consensus = &ctx.consensus;
    let sender_account_before = store.get_or_default_account(sender);
    if sender_account_before.micro_algos < fee {
        return Err(overspend_rejected(sender, &sender_account_before, fee));
    }
    let mut sender_account = sender_account_before.clone();
    sender_account.micro_algos -= fee;
    // UnfundedSenders (go-algorand v34+, `config/consensus.go`): mirrors
    // go's `roundCowState.Move` (`ledger/eval/eval.go`) fee-payment call
    // site (`cs.Move(tx.Sender, ep.Specials.FeeSink, tx.Fee, ...)`,
    // `ledger/eval/eval.go`), which writes the sender's updated account only
    // if `!amt.IsZero() || fromBal.RewardUnits(...) > 0 || !proto.
    // UnfundedSenders`. A zero-fee transaction from a genuinely
    // zero-balance sender must not be forced into on-disk existence by
    // this fee no-op write. Before v34, the write always happens.
    let skip_write =
        consensus.unfunded_senders && fee == 0 && sender_account_before.micro_algos == 0;
    if !skip_write {
        store.set_account(sender, sender_account);
    }

    let mut fee_sink_account = store.get_or_default_account(fee_sink);
    fee_sink_account.micro_algos += fee;
    store.set_account(fee_sink, fee_sink_account);

    if sender != fee_sink {
        ctx.fees_collected
            .set(ctx.fees_collected.get().saturating_add(fee));
    }
    Ok(())
}

/// go `roundCowState.closingRecord` (`ledger/eval/eval.go`): the sender's
/// record before a payment that would close its account, captured only while
/// generating so [`check_close_min_balance`] can judge it once the payment has
/// been applied (the apply zeroes the record). `None` when there is nothing
/// to check. Inner payments use it too.
pub(crate) fn closing_record<L: crate::store_trait::LedgerStore>(
    store: &L,
    txn: &algo_types::Transaction,
    generate: bool,
) -> Option<algo_types::AccountData> {
    if !generate || txn.txn_type != "pay" || txn.close_remainder_to.is_zero() {
        return None;
    }
    Some(store.get_or_default_account(&txn.sender))
}

/// go `checkCloseMinBalance` (`ledger/eval/eval.go`, v5.0.4-stable): refuse to
/// *assemble* a close-out of an account that still carried a minimum balance
/// requirement above the base amount. `apply_pay` checks the individual
/// counters (or, from v43, the base MBR); this catches anything those checks
/// do not. It runs only while generating (pool admission, block assembly,
/// simulation) and never while validating, so it cannot make this node vote
/// differently from its peers.
pub(crate) fn check_close_min_balance(
    closing: Option<&algo_types::AccountData>,
    sender: &Address,
    consensus: &ConsensusParams,
) -> Result<(), AlgoError> {
    let Some(rec) = closing else {
        return Ok(());
    };
    let mbr = crate::params::min_balance(rec);
    if mbr > consensus.min_balance {
        return Err(AlgoError::Eval {
            message: format!("cannot close: account {sender} requires a minimum balance of {mbr}"),
        });
    }
    Ok(())
}

/// The close-out rules before `CloseRequiresBaseMinBalance` (v43): texts and
/// check order are go's `legacyCloseChecks` (`ledger/apply/payment.go`).
fn legacy_close_checks(sender: &algo_types::AccountData) -> Result<(), AlgoError> {
    if sender.total_assets_opted_in > 0 {
        return Err(AlgoError::Eval {
            message: format!(
                "cannot close: {} outstanding assets",
                sender.total_assets_opted_in,
            ),
        });
    }
    if sender.total_created_assets > 0 {
        return Err(AlgoError::Eval {
            message: format!(
                "cannot close: {} outstanding created assets",
                sender.total_created_assets,
            ),
        });
    }
    if sender.total_apps_opted_in > 0 {
        return Err(AlgoError::Eval {
            message: format!(
                "cannot close: {} outstanding applications opted in. Please opt out or clear them",
                sender.total_apps_opted_in,
            ),
        });
    }
    if sender.total_boxes > 0 {
        return Err(AlgoError::Eval {
            message: format!("cannot close: {} outstanding boxes", sender.total_boxes),
        });
    }
    if sender.total_box_bytes > 0 {
        return Err(AlgoError::Eval {
            message: format!(
                "cannot close: {} outstanding box bytes",
                sender.total_box_bytes,
            ),
        });
    }
    if sender.total_created_apps > 0 {
        return Err(AlgoError::Eval {
            message: format!(
                "cannot close: {} outstanding created applications",
                sender.total_created_apps,
            ),
        });
    }

    Ok(())
}

/// Apply a payment transaction (core state mutation only).
///
/// Debits `amount` from sender, credits `amount` to receiver.
/// If `close_remainder_to` is set, moves the sender's remaining balance
/// to that address and zeros the account.
///
/// Does NOT debit fees — the caller handles fee application separately.
/// Returns `InnerApplyData` with `closing_amount` populated when applicable.
///
/// Used by both outer dispatch (after `apply_fee`) and inner transaction dispatch.
///
/// The receiver and close-to account are brought up to `rewards_level` when
/// credited (issues #1729, #1731): go's `Move` (`ledger/eval/eval.go`
/// ~L567-618) runs `WithUpdatedRewards` (`data/basics/userBalance.go`
/// L453-473) on the target before crediting it, so an account the earlier
/// rewards pass left untouched (empty, `UnfundedSenders`) ends up with
/// `rewards_base` = the current level. When the pass already updated it the
/// call is a no-op. The level is a required parameter so no caller (inner
/// transactions included) can skip it.
pub fn apply_pay<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    txn: &algo_types::Transaction,
    rewards_level: u64,
    consensus: &ConsensusParams,
) -> Result<InnerApplyData, AlgoError> {
    let mut ad = InnerApplyData::default();

    // Transfer amount from sender to receiver.
    if txn.amount > 0 || !txn.receiver.is_zero() {
        let mut sender = store.get_or_default_account(&txn.sender);
        if sender.micro_algos < txn.amount {
            return Err(overspend_rejected(&txn.sender, &sender, txn.amount));
        }
        sender.micro_algos -= txn.amount;
        // Issue #1654 (live mainnet block 65561121, zero-fee zero-amount
        // self-payments from a non-existent account): go's `Move` writes the
        // sender only when `!amt.IsZero() || rewardUnits > 0 ||
        // !UnfundedSenders`. Writing an account that does not exist
        // materialises a stub that the update-round pass then stamps,
        // leaving a non-default zero-balance account that fails the
        // min-balance check of the next transaction touching it.
        if txn.amount > 0 || store.get_account(&txn.sender).is_some() {
            store.set_account(&txn.sender, sender);
        }

        if txn.amount > 0 {
            let mut receiver = store.get_or_default_account(&txn.receiver);
            crate::rewards::apply_rewards(&mut receiver, rewards_level)?;
            receiver.micro_algos += txn.amount;
            store.set_account(&txn.receiver, receiver);
        }
    }

    // Handle close_remainder_to.
    if !txn.close_remainder_to.is_zero() {
        let sender = store.get_or_default_account(&txn.sender);

        let close_amount = sender.micro_algos;
        ad.closing_amount = close_amount;

        // Go `apply.Payment` (`ledger/apply/payment.go`): from
        // `CloseRequiresBaseMinBalance` (v43) the account may only be closed
        // when it owes nothing beyond the base MBR -- the per-counter checks
        // miss MBR an `AppSizeUpdates` size sponsor holds for globals / extra
        // pages of apps it neither created nor opted into. Older protocols
        // keep the legacy checks so historical blocks replay unchanged.
        if consensus.close_requires_base_min_balance {
            let mbr = crate::params::min_balance(&sender);
            if mbr != consensus.min_balance {
                return Err(AlgoError::Eval {
                    message: format!(
                        concat!(
                            "cannot close: min balance {} exceeds base {}: ",
                            "{} outstanding assets, {} created apps, {} opted-in apps, ",
                            "{} boxes, {} extra pages, {}/{} globals/locals (uint/bytes)"
                        ),
                        mbr,
                        consensus.min_balance,
                        sender.total_assets_opted_in,
                        sender.total_created_apps,
                        sender.total_apps_opted_in,
                        sender.total_boxes,
                        sender.total_extra_app_pages,
                        sender.total_app_schema.num_uint,
                        sender.total_app_schema.num_byte_slice,
                    ),
                });
            }
        } else {
            legacy_close_checks(&sender)?;
        }

        // Go calls CloseAccount() which zeros the entire account record.
        // Reset to default to match that behavior.
        store.set_account(&txn.sender, algo_types::AccountData::default());

        // Credit close-to address.
        if close_amount > 0 {
            let mut close_to = store.get_or_default_account(&txn.close_remainder_to);
            crate::rewards::apply_rewards(&mut close_to, rewards_level)?;
            close_to.micro_algos += close_amount;
            store.set_account(&txn.close_remainder_to, close_to);
        }
    }

    Ok(ad)
}

/// Apply an asset config transaction (core state mutation only).
///
/// Handles asset creation (config_asset == 0), reconfiguration, and destruction.
/// For creation, `txn_counter` is used to derive the new asset ID (txn_counter + 1),
/// matching go-algorand's `AssetConfig` function.
/// Does NOT debit fees — the outer dispatch handles fee application.
/// Callable by both outer and inner transaction paths.
///
/// Returns `InnerApplyData` with `config_asset` populated on create.
pub fn apply_acfg<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    txn: &algo_types::Transaction,
    txn_counter: u64,
    consensus: &ConsensusParams,
) -> Result<InnerApplyData, AlgoError> {
    let mut ad = InnerApplyData::default();

    if txn.config_asset == 0 {
        // ── Create ──
        let new_asset_id = txn_counter + 1;

        // go-algorand (ledger/apply/asset.go `AssetConfig`): reject asset
        // creation once the sender's total held/created-asset count already
        // reaches `MaxAssetsPerAccount` (0 = unlimited, the case from v32 on).
        let sender_account = store.get_or_default_account(&txn.sender);
        let total_assets = sender_account.total_assets_opted_in;
        if consensus.max_assets_per_account > 0
            && total_assets >= consensus.max_assets_per_account as u64
        {
            return Err(AlgoError::Ledger {
                message: format!(
                    "acfg: too many assets in account: {} >= {}",
                    total_assets, consensus.max_assets_per_account
                ),
            });
        }

        let txn_params = txn.asset_params.as_ref().cloned().unwrap_or_default();
        let total = txn_params.total;

        let record = AssetParamsRecord {
            params: txn_params,
            creator: txn.sender,
        };
        store.set_asset_params(new_asset_id, record);

        // Creator gets the full supply and an opt-in holding.
        store.set_asset_holding(
            &txn.sender,
            new_asset_id,
            AssetHolding {
                amount: total,
                frozen: false,
            },
        );

        let mut sender_account = store.get_or_default_account(&txn.sender);
        sender_account.total_created_assets += 1;
        sender_account.total_assets_opted_in += 1;
        store.set_account(&txn.sender, sender_account);

        ad.config_asset = new_asset_id;
    } else {
        // ── Reconfigure or Destroy ──
        let asset_id = txn.config_asset;
        let existing = store
            .get_asset_params(asset_id)
            .ok_or_else(|| AlgoError::Ledger {
                message: format!("acfg: asset {} does not exist", asset_id),
            })?;

        // Sender must be the manager.
        let existing_manager = existing.params.manager.unwrap_or(Address::ZERO);
        if existing_manager.is_zero() || txn.sender != existing_manager {
            return Err(AlgoError::Ledger {
                message: format!(
                    "acfg: sender {} is not the manager of asset {}",
                    txn.sender, asset_id,
                ),
            });
        }

        let creator = existing.creator;
        let txn_params = txn.asset_params.as_ref().cloned().unwrap_or_default();

        if txn_params == AssetParams::default() {
            // ── Destroy ──
            // Verify creator holds full supply.
            let holding =
                store
                    .get_asset_holding(&creator, asset_id)
                    .ok_or_else(|| AlgoError::Ledger {
                        message: format!(
                            "acfg destroy: creator {} has no holding for asset {}",
                            creator, asset_id,
                        ),
                    })?;
            let params_total = existing.params.total;
            if holding.amount != params_total {
                return Err(AlgoError::Ledger {
                    message: format!(
                        "acfg destroy: creator holds {} but total supply is {} for asset {}",
                        holding.amount, params_total, asset_id,
                    ),
                });
            }

            // Remove asset params and creator holding.
            // NOTE: This intentionally does NOT remove other accounts' zero-balance
            // holdings for this asset. In go-algorand, asset destruction only removes
            // the creator's holding and the asset params. Other opted-in accounts with
            // zero balance keep their stale holdings — they must explicitly close-out
            // via an axfer with asset_close_to to reclaim their min-balance.
            store.remove_asset_params(asset_id);
            store.remove_asset_holding(&creator, asset_id);

            let mut creator_account = store.get_or_default_account(&creator);
            creator_account.total_created_assets =
                creator_account.total_created_assets.saturating_sub(1);
            creator_account.total_assets_opted_in =
                creator_account.total_assets_opted_in.saturating_sub(1);
            store.set_account(&creator, creator_account);
        } else {
            // ── Reconfigure ──
            let mut updated_params = existing.params.clone();

            // Only update a role when the existing on-chain role is non-zero
            // AND the transaction explicitly set the field (is_some()).
            // In go-algorand, unset inner txn fields are zero-valued Address{},
            // but Rust uses Option<Address> where None = "not set via itxn_field".
            // The is_some() guard prevents None from clearing existing roles.
            // For outer transactions, all fields are always Some(...), so the
            // guard is transparent.
            if updated_params.manager.is_some_and(|a| !a.is_zero()) && txn_params.manager.is_some()
            {
                updated_params.manager = txn_params.manager;
            }
            if updated_params.reserve.is_some_and(|a| !a.is_zero()) && txn_params.reserve.is_some()
            {
                updated_params.reserve = txn_params.reserve;
            }
            if updated_params.freeze.is_some_and(|a| !a.is_zero()) && txn_params.freeze.is_some() {
                updated_params.freeze = txn_params.freeze;
            }
            if updated_params.clawback.is_some_and(|a| !a.is_zero())
                && txn_params.clawback.is_some()
            {
                updated_params.clawback = txn_params.clawback;
            }

            let mut record = existing;
            record.params = updated_params;
            store.set_asset_params(asset_id, record);
        }
    }

    Ok(ad)
}

/// Apply an asset transfer transaction (core state mutation only).
///
/// Handles opt-in, transfer (including clawback), and close-to paths.
/// Does NOT debit fees — the outer dispatch handles fee application.
/// Callable by both outer and inner transaction paths.
///
/// Returns `InnerApplyData` with `asset_closing_amount` populated when
/// a close-to address is present.
pub fn apply_axfer<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    txn: &algo_types::Transaction,
    consensus: &ConsensusParams,
) -> Result<InnerApplyData, AlgoError> {
    let mut ad = InnerApplyData::default();

    let asset_id = txn.xaid;
    if asset_id == 0 {
        return Err(AlgoError::Ledger {
            message: "axfer: asset ID (xaid) is zero".to_string(),
        });
    }

    // An omitted receiver IS the zero address (go `AssetTransfer`): a zero
    // transfer to it is a no-op, so a close-out can carry only `AssetCloseTo`
    // (issue #1943).
    let asset_receiver = txn.asset_receiver.unwrap_or(Address::ZERO);

    let clawback_source = txn.asset_sender.filter(|a| !a.is_zero());
    let from_addr = clawback_source.unwrap_or(txn.sender);
    let is_clawback = clawback_source.is_some();

    // ── Clawback authorization ──
    // go-algorand checks clawback auth before anything else when AssetSender is set.
    if is_clawback {
        let params = store
            .get_asset_params(asset_id)
            .ok_or_else(|| AlgoError::Ledger {
                message: format!("axfer: asset {} does not exist", asset_id),
            })?;
        let clawback = params.params.clawback.unwrap_or(Address::ZERO);
        if txn.sender != clawback {
            return Err(AlgoError::Ledger {
                message: format!(
                    "axfer clawback: sender {} is not the clawback address for asset {}",
                    txn.sender, asset_id,
                ),
            });
        }
    }

    // ── Opt-in detection ──
    // Matches go-algorand: `ct.AssetReceiver == source && ct.AssetAmount == 0 && !clawback`
    // where `source` is `from_addr` (clawback_source or txn.sender). Since opt-in
    // requires `!is_clawback`, `from_addr == txn.sender` in the opt-in path.
    // go-algorand does NOT check AssetCloseTo here — close-to is handled independently.
    let is_optin = asset_receiver == from_addr && txn.asset_amount == 0 && !is_clawback;

    // If already opted in, this is a no-op (matching go-algorand).
    if is_optin && !store.has_asset_holding(&from_addr, asset_id) {
        let params = store
            .get_asset_params(asset_id)
            .ok_or_else(|| AlgoError::Ledger {
                message: format!("axfer opt-in: asset {} does not exist", asset_id),
            })?;
        let default_frozen = params.params.default_frozen;

        // go-algorand (ledger/apply/asset.go `AssetTransfer`): reject a new
        // opt-in holding allocation once the account's total held/created-asset
        // count already reaches `MaxAssetsPerAccount` (0 = unlimited, the case
        // from v32 on). This mirrors the identical cap enforced at `acfg`
        // asset-creation time.
        let total_assets = store
            .get_or_default_account(&from_addr)
            .total_assets_opted_in;
        if consensus.max_assets_per_account > 0
            && total_assets >= consensus.max_assets_per_account as u64
        {
            return Err(AlgoError::Ledger {
                message: format!(
                    "axfer opt-in: too many assets in account: {} >= {}",
                    total_assets, consensus.max_assets_per_account
                ),
            });
        }

        store.set_asset_holding(
            &from_addr,
            asset_id,
            AssetHolding {
                amount: 0,
                frozen: default_frozen,
            },
        );
        let mut account = store.get_or_default_account(&from_addr);
        account.total_assets_opted_in += 1;
        store.set_account(&from_addr, account);
    }

    // ── Transfer ──
    // go-algorand always runs takeOut/putIn after opt-in (they short-circuit on amount==0).
    // Frozen checks and balance checks happen inside takeOut/putIn when amount > 0.
    if txn.asset_amount > 0 {
        // takeOut: debit from source
        let mut from_holding = store
            .get_asset_holding(&from_addr, asset_id)
            .ok_or_else(|| AlgoError::Ledger {
                message: format!("axfer: {} has no holding for asset {}", from_addr, asset_id),
            })?;
        if from_holding.frozen && !is_clawback {
            return Err(AlgoError::Ledger {
                message: format!(
                    "axfer: {} holding for asset {} is frozen",
                    from_addr, asset_id,
                ),
            });
        }
        if from_holding.amount < txn.asset_amount {
            return Err(AlgoError::Ledger {
                message: format!(
                    "axfer: {} holding {} insufficient for transfer {} of asset {}",
                    from_addr, from_holding.amount, txn.asset_amount, asset_id,
                ),
            });
        }
        from_holding.amount -= txn.asset_amount;
        store.set_asset_holding(&from_addr, asset_id, from_holding);

        // putIn: credit receiver
        let mut recv_holding = store
            .get_asset_holding(&asset_receiver, asset_id)
            .ok_or_else(|| AlgoError::Ledger {
                message: format!(
                    "axfer: receiver {} has no holding for asset {} (not opted in)",
                    asset_receiver, asset_id,
                ),
            })?;
        if recv_holding.frozen && !is_clawback {
            return Err(AlgoError::Ledger {
                message: format!(
                    "axfer: receiver {} holding for asset {} is frozen",
                    asset_receiver, asset_id,
                ),
            });
        }
        recv_holding.amount += txn.asset_amount;
        store.set_asset_holding(&asset_receiver, asset_id, recv_holding);
    }

    // ── Close-to ──
    if let Some(close_to) = txn.asset_close_to {
        if !close_to.is_zero() {
            // Cannot close by clawback (go-algorand: "cannot close asset by clawback").
            if is_clawback {
                return Err(AlgoError::Ledger {
                    message: format!("axfer: cannot close asset by clawback (asset {})", asset_id,),
                });
            }

            let close_from = from_addr;

            // The creator of the asset cannot close their holding.
            // go-algorand: HasAssetParams(source, ct.XferAsset) -> "cannot close asset ID in allocating account"
            // Also determine bypass_freeze: allowed when closing to the asset creator.
            let bypass_freeze = if let Some(params_record) = store.get_asset_params(asset_id) {
                if params_record.creator == close_from {
                    return Err(AlgoError::Ledger {
                        message: "cannot close asset ID in allocating account".to_string(),
                    });
                }
                params_record.creator == close_to
            } else {
                false
            };

            let from_holding = store
                .get_asset_holding(&close_from, asset_id)
                .ok_or_else(|| AlgoError::Ledger {
                    message: format!(
                        "axfer close: {} has no holding for asset {}",
                        close_from, asset_id,
                    ),
                })?;
            let remaining = from_holding.amount;
            // go-algorand's asset-transfer close-to handling
            // (`ledger/apply/asset.go`): "AssetCloseAmount was a late
            // addition, checking that the current protocol version supports
            // it." -- `if balances.ConsensusParams().EnableAssetCloseAmount { ad.AssetClosingAmount = closeAmount }`.
            // Before v25, ApplyData never records the closed amount even
            // though the close itself still happens.
            if consensus.enable_asset_close_amount {
                ad.asset_closing_amount = remaining;
            }

            // Check frozen on the sender's holding (unless bypassed). go's
            // `takeOut` short-circuits on a zero amount before looking at
            // the holding ("If we are closing out 0 units of the asset, then
            // takeOut and putIn will short circuit (so bypassFreeze doesn't
            // matter)"), so a frozen holding with nothing left in it can
            // always be closed out (issue #1654, live mainnet block
            // 65596480).
            if remaining > 0 && from_holding.frozen && !bypass_freeze {
                return Err(AlgoError::Ledger {
                    message: format!(
                        "axfer close: {} holding for asset {} is frozen",
                        close_from, asset_id,
                    ),
                });
            }

            if remaining > 0 {
                // Check frozen on close-to's holding (unless bypassed).
                let mut close_holding =
                    store
                        .get_asset_holding(&close_to, asset_id)
                        .ok_or_else(|| AlgoError::Ledger {
                            message: format!(
                                "axfer close: {} has no holding for asset {} (not opted in)",
                                close_to, asset_id,
                            ),
                        })?;
                if close_holding.frozen && !bypass_freeze {
                    return Err(AlgoError::Ledger {
                        message: format!(
                            "axfer close: receiver {} holding for asset {} is frozen",
                            close_to, asset_id,
                        ),
                    });
                }
                close_holding.amount += remaining;
                store.set_asset_holding(&close_to, asset_id, close_holding);
            }

            // Remove sender holding.
            store.remove_asset_holding(&close_from, asset_id);

            let mut account = store.get_or_default_account(&close_from);
            account.total_assets_opted_in = account.total_assets_opted_in.saturating_sub(1);
            store.set_account(&close_from, account);
        }
    }

    Ok(ad)
}

/// Apply an asset freeze transaction (core state mutation only).
///
/// Freezes or unfreezes an asset holding for the target account.
/// Does NOT debit fees — the outer dispatch handles fee application.
/// Callable by both outer and inner transaction paths.
pub fn apply_afrz<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    txn: &algo_types::Transaction,
) -> Result<InnerApplyData, AlgoError> {
    let asset_id = txn.freeze_asset;
    if asset_id == 0 {
        return Err(AlgoError::Ledger {
            message: "afrz: freeze asset ID (faid) is zero".to_string(),
        });
    }

    // Look up asset params to verify sender is the freeze address.
    let params = store
        .get_asset_params(asset_id)
        .ok_or_else(|| AlgoError::Ledger {
            message: format!("afrz: asset {} does not exist", asset_id),
        })?;
    let freeze_addr = params.params.freeze.unwrap_or(Address::ZERO);
    if freeze_addr.is_zero() || txn.sender != freeze_addr {
        return Err(AlgoError::Ledger {
            message: format!(
                "afrz: sender {} is not the freeze address for asset {}",
                txn.sender, asset_id,
            ),
        });
    }

    let target = txn.freeze_account.ok_or_else(|| AlgoError::Ledger {
        message: "afrz: freeze_account (fadd) is missing".to_string(),
    })?;

    let mut holding =
        store
            .get_asset_holding(&target, asset_id)
            .ok_or_else(|| AlgoError::Ledger {
                message: format!("afrz: {} has no holding for asset {}", target, asset_id,),
            })?;
    holding.frozen = txn.asset_frozen;
    store.set_asset_holding(&target, asset_id, holding);

    Ok(InnerApplyData::default())
}

/// On-completion action constants for application calls.
pub(crate) const ON_COMPLETION_NOOP: u64 = 0;
pub(crate) const ON_COMPLETION_OPT_IN: u64 = 1;
pub(crate) const ON_COMPLETION_CLOSE_OUT: u64 = 2;
pub(crate) const ON_COMPLETION_CLEAR_STATE: u64 = 3;
pub(crate) const ON_COMPLETION_UPDATE: u64 = 4;
pub(crate) const ON_COMPLETION_DELETE: u64 = 5;

/// Compute SHA-512/256 hash of program bytes for AVM context.
pub(crate) fn program_hash(program: &[u8]) -> [u8; 32] {
    let mut h = Sha512_256::new();
    h.update(b"Program");
    h.update(program);
    h.finalize().into()
}

/// Discriminates the error context for shared application call helpers.
///
/// Used by shared helpers to produce `AlgoError::Ledger` (outer transactions)
/// or `AlgoError::Avm` (inner transactions) as appropriate.
#[derive(Clone, Copy)]
pub(crate) enum ApplErrorContext {
    Outer,
    Inner,
}

impl ApplErrorContext {
    /// Create an `AlgoError` with the appropriate variant for this context.
    #[inline]
    fn error(&self, message: String) -> AlgoError {
        match self {
            ApplErrorContext::Outer => AlgoError::Ledger { message },
            ApplErrorContext::Inner => AlgoError::Avm { message },
        }
    }

    /// Prefix for error messages.
    #[inline]
    fn prefix(&self) -> &'static str {
        match self {
            ApplErrorContext::Outer => "appl",
            ApplErrorContext::Inner => "inner appl",
        }
    }
}

/// go's `checkPrograms` (`ledger/apply/application.go`): the static check of an
/// application's programs when it is created or updated, approval first. Only
/// the constructs `algo_avm::check` ports are rejected (issue #2286).
fn check_programs<A: AsRef<[u8]>, C: AsRef<[u8]>>(
    approval: Option<&A>,
    clear: Option<&C>,
) -> Result<(), AlgoError> {
    let programs = [
        ("ApprovalProgram", approval.map(|p| p.as_ref())),
        ("ClearStateProgram", clear.map(|p| p.as_ref())),
    ];
    for (which, program) in programs {
        if let Some(err) = program.and_then(algo_avm::check::contract_static_check) {
            return Err(algo_error::program_check_rejected(which, err));
        }
    }
    Ok(())
}

/// Create a new application in the store.
///
/// Writes `AppParams`, increments the creator's counters, and returns the
/// created `app_id`. The caller provides `app_id` directly — outer callers
/// pass `stx.apply_data_application_id`, inner callers pass `txn_counter + 1`.
pub(crate) fn create_application<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    txn: &algo_types::Transaction,
    app_id: u64,
    err_ctx: ApplErrorContext,
    consensus: &algo_types::ConsensusParams,
) -> Result<(), AlgoError> {
    if app_id == 0 {
        return Err(err_ctx.error(format!(
            "{} create: application id is zero",
            err_ctx.prefix()
        )));
    }

    // go's `ApplicationCall` runs `checkPrograms` before `createApplication`.
    check_programs(
        txn.approval_program.as_ref(),
        txn.clear_state_program.as_ref(),
    )?;

    // go-algorand's `createApplication` (`ledger/apply/application.go`):
    // `maxAppsCreated := balances.ConsensusParams().MaxAppsCreated`
    // `if maxAppsCreated > 0 && totalAppParams >= uint64(maxAppsCreated) { ... }`
    // 0 means unlimited (v32+).
    if consensus.max_apps_created > 0 {
        let creator_account = store.get_or_default_account(&txn.sender);
        if creator_account.total_created_apps >= consensus.max_apps_created as u64 {
            return Err(err_ctx.error(format!(
                "{} create: cannot create app for {}: max created apps per acct is {}",
                err_ctx.prefix(),
                txn.sender,
                consensus.max_apps_created,
            )));
        }
    }

    let approval = txn
        .approval_program
        .as_ref()
        .map(|b| b.to_vec())
        .unwrap_or_default();
    let clear = txn
        .clear_state_program
        .as_ref()
        .map(|b| b.to_vec())
        .unwrap_or_default();

    let global_schema = txn.global_state_schema.clone().unwrap_or_default();
    let local_schema = txn.local_state_schema.clone().unwrap_or_default();
    let extra_pages = txn.extra_program_pages;

    store.set_app_params(
        app_id,
        AppParams {
            creator: txn.sender,
            approval_program: approval,
            clear_state_program: clear,
            global_state: std::collections::BTreeMap::new(),
            local_state_schema: local_schema,
            global_state_schema: global_schema.clone(),
            extra_program_pages: extra_pages,

            ..Default::default()
        },
    );

    let mut sender_account = store.get_or_default_account(&txn.sender);
    sender_account.total_created_apps += 1;
    sender_account.total_extra_app_pages += extra_pages;
    // Update aggregate schema: creator stores global state.
    sender_account.total_app_schema = sender_account.total_app_schema.add_schema(&global_schema);
    store.set_account(&txn.sender, sender_account);

    Ok(())
}

/// Pre-program opt-in: create local state before running the called app's program.
///
/// Used by the inner transaction path where opt-in happens before program execution
/// (matching go-algorand's `optInApplication` called before `StatefulEval`).
/// Rejects duplicate opt-in.
pub(crate) fn apply_appl_opt_in_pre_program<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    sender: &Address,
    app_id: u64,
    err_ctx: ApplErrorContext,
    consensus: &ConsensusParams,
) -> Result<(), AlgoError> {
    if store.has_app_local_state(sender, app_id) {
        return Err(err_ctx.error(format!(
            "{} opt-in: {} is already opted into app {}",
            err_ctx.prefix(),
            sender,
            app_id,
        )));
    }
    // Go: `optInApplication` -- "Make sure the user isn't already at the app
    // opt-in max" (`ledger/apply/application.go`). `MaxAppsOptedIn == 0` means
    // unlimited (true for every protocol version from v32 on); the cap only
    // ever bites on a historical pre-v32 block being replayed.
    let max_apps_opted_in = consensus.max_apps_opted_in;
    if max_apps_opted_in > 0 {
        let total_apps_opted_in = store.get_or_default_account(sender).total_apps_opted_in;
        if total_apps_opted_in >= max_apps_opted_in as u64 {
            return Err(err_ctx.error(format!(
                "cannot opt in app {} for {}: max opted-in apps per acct is {}",
                app_id, sender, max_apps_opted_in,
            )));
        }
    }
    let app = store.get_app_params(app_id).ok_or_else(|| {
        err_ctx.error(format!(
            "{} opt-in: app {} not found",
            err_ctx.prefix(),
            app_id
        ))
    })?;
    let local = AppLocalState {
        schema: app.local_state_schema.clone(),
        key_value: std::collections::BTreeMap::new(),
    };
    store.set_app_local_state(sender, app_id, local);

    // Update account counters.
    let mut acct = store.get_or_default_account(sender);
    acct.total_apps_opted_in += 1;
    acct.total_app_schema = acct.total_app_schema.add_schema(&app.local_state_schema);
    store.set_account(sender, acct);

    Ok(())
}

/// Apply on-completion side effects after program execution.
///
/// Handles NoOp, OptIn (post-program, outer path only — `had_local_state` + `is_create`
/// semantics), CloseOut, ClearState, Delete, and Update.
///
/// For ClearState, local state is required (the caller must have already
/// verified the sender is opted in). This matches go-algorand's
/// `closeOutApplication`, which errors if local state is absent.
pub(crate) fn apply_appl_on_completion<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    txn: &algo_types::Transaction,
    app_id: u64,
    err_ctx: ApplErrorContext,
    consensus: &ConsensusParams,
) -> Result<(), AlgoError> {
    match txn.on_completion {
        ON_COMPLETION_NOOP => {
            // NoOp — no structural state changes.
        }
        ON_COMPLETION_OPT_IN => {
            // OptIn — already handled before program execution (inner path)
            // or handled separately by outer path's `had_local_state` logic.
            // Nothing to do here.
        }
        ON_COMPLETION_CLOSE_OUT => {
            let local_state = store
                .get_app_local_state(&txn.sender, app_id)
                .ok_or_else(|| {
                    err_ctx.error(format!(
                        "{} close-out: {} is not opted into app {}",
                        err_ctx.prefix(),
                        txn.sender,
                        app_id,
                    ))
                })?;
            let local_schema = local_state.schema.clone();
            store.remove_app_local_state(&txn.sender, app_id);
            let mut sender_account = store.get_or_default_account(&txn.sender);
            sender_account.total_apps_opted_in =
                sender_account.total_apps_opted_in.saturating_sub(1);
            sender_account.total_app_schema =
                sender_account.total_app_schema.sub_schema(&local_schema);
            store.set_account(&txn.sender, sender_account);
        }
        ON_COMPLETION_CLEAR_STATE => {
            // ClearState removes local state. The caller must have already
            // verified that the sender is opted in (has local state) before
            // reaching this point, matching go-algorand's closeOutApplication.
            let local_state = store
                .get_app_local_state(&txn.sender, app_id)
                .ok_or_else(|| {
                    err_ctx.error(format!(
                        "{} clear-state: {} is not opted into app {}",
                        err_ctx.prefix(),
                        txn.sender,
                        app_id,
                    ))
                })?;
            let local_schema = local_state.schema.clone();
            store.remove_app_local_state(&txn.sender, app_id);
            let mut sender_account = store.get_or_default_account(&txn.sender);
            sender_account.total_apps_opted_in =
                sender_account.total_apps_opted_in.saturating_sub(1);
            sender_account.total_app_schema =
                sender_account.total_app_schema.sub_schema(&local_schema);
            store.set_account(&txn.sender, sender_account);
        }
        ON_COMPLETION_DELETE => {
            if let Some(existing) = store.get_app_params(app_id) {
                // go-algorand's `ApplicationCall` -> `deleteApplication`
                // (`ledger/apply/application.go`) has no sender-is-creator
                // check: who may delete is decided solely by the approval
                // program (issue #1654, live mainnet block 65549861).
                let creator = existing.creator;
                let global_schema = existing.global_state_schema.clone();
                let extra_program_pages = existing.extra_program_pages;
                // go-algorand's `deleteApplication` (`ledger/apply/application.go`):
                // `sponsor := params.SizeSponsor; if sponsor.IsZero() { sponsor =
                // creator }` -- release the schema/extra-pages MBR from
                // whoever is actually on the hook for it (the account that
                // last resized the app via `AppSizeUpdates`), not
                // unconditionally from the creator. Falls back to the
                // creator when no resize ever happened (`size_sponsor` is
                // still the zero address).
                let sponsor = if existing.size_sponsor.is_zero() {
                    creator
                } else {
                    existing.size_sponsor
                };
                store.remove_app_params(app_id);
                // `total_created_apps` is always the creator's own count of
                // apps it created, independent of who sponsors the MBR --
                // this decrement stays on `creator` unconditionally.
                let mut creator_account = store.get_or_default_account(&creator);
                creator_account.total_created_apps =
                    creator_account.total_created_apps.saturating_sub(1);
                store.set_account(&creator, creator_account);

                // Sponsor and creator may be the same account (the common,
                // never-resized case) -- fetching the sponsor's record only
                // now, after the creator's `total_created_apps` update
                // above, mirrors `ON_COMPLETION_UPDATE`'s resize branch's
                // explicit sponsor-then-updater ordering for the same
                // reason: a single record must see both updates when
                // `sponsor == creator`.
                let mut sponsor_account = store.get_or_default_account(&sponsor);
                // go-algorand's `deleteApplication`: "There was a short-lived
                // bug so in one version, pages were not deallocated" --
                // `if balances.ConsensusParams().EnableProperExtraPageAccounting { ... }`.
                // Before v29, deleting an app never freed its extra pages'
                // MBR space from the size sponsor.
                if consensus.enable_proper_extra_page_accounting {
                    sponsor_account.total_extra_app_pages = sponsor_account
                        .total_extra_app_pages
                        .saturating_sub(extra_program_pages);
                }
                sponsor_account.total_app_schema =
                    sponsor_account.total_app_schema.sub_schema(&global_schema);
                store.set_account(&sponsor, sponsor_account);
            }
        }
        ON_COMPLETION_UPDATE => {
            if let Some(mut app) = store.get_app_params(app_id) {
                // Unlike Delete, go-algorand's `ApplicationCall`
                // (`ledger/apply/application.go`) does NOT require the
                // update's sender to be the app's creator -- it calls
                // `updateApplication(&ac, balances, creator, appIdx,
                // header.Sender)` unconditionally. Permissioning an update
                // to a particular admin address (or to the creator) is left
                // entirely to the approval program's own TEAL logic.
                // go-algorand `transactions.CheckContractVersions`
                // (`data/transactions/transaction.go`): once a program
                // version reaches `MinInnerApplVersion` (callable as an
                // inner-app target), it must not be downgraded below that
                // version on update -- an app A that opted its account into
                // this app's account (requiring a callable ClearStateProgram)
                // must always be able to ClearState back out.
                if let Some(ref approval) = txn.approval_program {
                    let prev_version = algo_avm::bytecode::parse(&app.approval_program)
                        .map(|p| p.version as u64)
                        .unwrap_or(0);
                    let new_version = algo_avm::bytecode::parse(approval)
                        .map(|p| p.version as u64)
                        .unwrap_or(0);
                    if prev_version >= consensus.min_inner_appl_version
                        && new_version < prev_version
                    {
                        return Err(err_ctx.error(format!(
                            "approval program version downgrade: {} < {}",
                            new_version, prev_version
                        )));
                    }
                }
                if let Some(ref clear) = txn.clear_state_program {
                    let prev_version = algo_avm::bytecode::parse(&app.clear_state_program)
                        .map(|p| p.version as u64)
                        .unwrap_or(0);
                    let new_version = algo_avm::bytecode::parse(clear)
                        .map(|p| p.version as u64)
                        .unwrap_or(0);
                    if prev_version >= consensus.min_inner_appl_version
                        && new_version < prev_version
                    {
                        return Err(err_ctx.error(format!(
                            "clearstate program version downgrade: {} < {}",
                            new_version, prev_version
                        )));
                    }
                }

                // `checkPrograms` follows `CheckContractVersions`.
                check_programs(
                    txn.approval_program.as_ref(),
                    txn.clear_state_program.as_ref(),
                )?;

                // go-algorand `ledger/apply/application.go`'s
                // `updateApplication`: `sizeChange := ac.UpdatingSizes()`,
                // computed before the program-size recheck below so the
                // `!sizeChange` branch can use it.
                let new_global_schema = txn.global_state_schema.clone().unwrap_or_default();
                let size_change = txn.extra_program_pages != 0 || !new_global_schema.is_empty();

                // Issue #1309 / go-algorand `updateApplication`
                // (`ledger/apply/application.go:200-208`):
                //
                //   if !sizeChange {
                //       // The wellFormed() check rejects big programs
                //       // conservatively, but it doesn't know the actual
                //       // params.ExtraProgramPages, so it allows any
                //       // programs that fit under the absolute max. (if
                //       // there is a size change, that check is precise
                //       // because the programs are in the transaction)
                //       if err = ac.WellSizedPrograms(params.ExtraProgramPages, proto); err != nil {
                //           return err
                //       }
                //   }
                //
                // `algo_validate::rules`'s well-formedness pass deliberately
                // uses the lenient `max_absolute_extra_program_pages` bound
                // for a non-resizing update (it can't see the app's real
                // stored `extra_program_pages` at mempool-admission time).
                // That means a program between the app's real per-page limit
                // and the absolute max can pass well-formedness -- go closes
                // that gap here, at apply time, against the real stored
                // value; this recheck mirrors that exactly. When
                // `size_change` is true the transaction's own
                // `extra_program_pages` already gave well-formedness a
                // precise bound, so no recheck is needed (matching go's
                // comment).
                if !size_change {
                    let new_approval_len = txn
                        .approval_program
                        .as_ref()
                        .map(|p| p.len())
                        .unwrap_or(app.approval_program.len());
                    let new_clear_len = txn
                        .clear_state_program
                        .as_ref()
                        .map(|p| p.len())
                        .unwrap_or(app.clear_state_program.len());
                    let pages = 1usize + app.extra_program_pages as usize;
                    let max_program_len = pages * consensus.max_app_program_len;
                    if new_approval_len > max_program_len {
                        return Err(err_ctx.error(format!(
                            "approval program too long. ({} > {})",
                            new_approval_len, max_program_len
                        )));
                    }
                    if new_clear_len > max_program_len {
                        return Err(err_ctx.error(format!(
                            "clear state program too long. ({} > {})",
                            new_clear_len, max_program_len
                        )));
                    }
                    let max_total_program_len = pages * consensus.max_app_total_program_len;
                    if new_approval_len + new_clear_len > max_total_program_len {
                        return Err(err_ctx.error(format!(
                            "app programs too long. ({} + {} > {})",
                            new_approval_len, new_clear_len, max_total_program_len
                        )));
                    }
                }

                if let Some(ref approval) = txn.approval_program {
                    app.approval_program = approval.to_vec();
                }
                if let Some(ref clear) = txn.clear_state_program {
                    app.clear_state_program = clear.to_vec();
                }
                // go-algorand `ledger/apply/application.go`'s `updateApplication`:
                // `if proto.EnableAppVersioning { params.Version++ }`.
                if consensus.enable_app_versioning {
                    app.version += 1;
                }

                // Resizing (`AppSizeUpdates`, go-algorand
                // `ledger/apply/application.go:190-267`'s `updateApplication`,
                // `sizeChange := ac.UpdatingSizes()` branch): a nonzero
                // `GlobalStateSchema`/`ExtraProgramPages` on an update is
                // rejected at well-formedness time unless `AppSizeUpdates`
                // is active (`algo_validate::rules`'s `updating_sizes` gate),
                // so by the time apply runs, a size-changing update here is
                // already known-legal. Installs the new sizes and moves MBR
                // responsibility (the "size sponsor") from whoever is
                // currently on the hook to this update's sender -- back to
                // "nobody" (encoded as the zero address) if the sender is
                // the creator itself.
                if size_change {
                    // go-algorand `ledger/apply/application.go`'s
                    // `updateApplication` calls `balances.SetAppGlobalSchema`
                    // (`ledger/eval/appcow.go`) BEFORE installing the new
                    // schema, which runs `storageDelta.checkCounts()`
                    // against the app's *live* stored global key/value
                    // counts and rejects the whole update -- wrapped as
                    // `"unable to change global schema: %w"` -- if the new,
                    // possibly-shrunk schema no longer covers what's
                    // actually stored. Must run before any mutation below
                    // (sponsor accounting, `app.global_state_schema`) so a
                    // rejected shrink leaves everything completely
                    // untouched -- issue #1345.
                    if let Err(AlgoError::Avm { message }) =
                        crate::avm_context::check_state_schema_counts(
                            &app.global_state,
                            &new_global_schema,
                        )
                    {
                        return Err(
                            err_ctx.error(format!("unable to change global schema: {}", message))
                        );
                    }

                    let sponsor = if app.size_sponsor.is_zero() {
                        app.creator
                    } else {
                        app.size_sponsor
                    };
                    // Move the *old* size's MBR off the current sponsor
                    // before overwriting `app.global_state_schema`/
                    // `app.extra_program_pages` below -- matches go's
                    // `sponsorRecord.TotalAppSchema.SubSchema(params.
                    // GlobalStateSchema)` running before `params.
                    // GlobalStateSchema = ac.GlobalStateSchema`.
                    let mut sponsor_account = store.get_or_default_account(&sponsor);
                    sponsor_account.total_app_schema = sponsor_account
                        .total_app_schema
                        .sub_schema(&app.global_state_schema);
                    sponsor_account.total_extra_app_pages = sponsor_account
                        .total_extra_app_pages
                        .saturating_sub(app.extra_program_pages);
                    store.set_account(&sponsor, sponsor_account);

                    app.global_state_schema = new_global_schema.clone();
                    app.extra_program_pages = txn.extra_program_pages;
                    app.size_sponsor = if txn.sender == app.creator {
                        Address::ZERO
                    } else {
                        txn.sender
                    };

                    // Sponsor and updater may be the same account (a repeat
                    // resize by whoever already sponsors it) -- fetching the
                    // updater's record only now, after the sponsor's `Put`
                    // above, mirrors go's explicit ordering comment for
                    // exactly this reason.
                    let mut updater_account = store.get_or_default_account(&txn.sender);
                    updater_account.total_app_schema = updater_account
                        .total_app_schema
                        .add_schema(&new_global_schema);
                    updater_account.total_extra_app_pages = updater_account
                        .total_extra_app_pages
                        .saturating_add(txn.extra_program_pages);
                    store.set_account(&txn.sender, updater_account);
                }

                store.set_app_params(app_id, app);
            }
        }
        other => {
            return Err(err_ctx.error(format!(
                "{}: unknown on_completion value {}",
                err_ctx.prefix(),
                other,
            )));
        }
    }

    Ok(())
}

/// Apply an application call transaction.
///
/// Handles creation, opt-in, close-out, clear-state, update, delete, and no-op.
/// EvalDelta is applied BEFORE the on_completion structural changes (matching
/// go-algorand ordering): TEAL executes first (writing state via EvalDelta),
/// then the runtime performs close-out/delete cleanup. This prevents EvalDelta's
/// `or_insert_with` calls from recreating entries that close-out/delete removed.
///
/// In `Execute` mode, the AVM programs are run to produce state changes
/// directly. In `Replay` mode, the recorded EvalDelta from the block is used.
/// The optional `group_budget` and `group_box_budget` are consumed only in
/// `Execute` mode. `group_box_budget` (issue #727) carries the box I/O
/// budget state (`io_budget`/`dirty_bytes`/`update_bytes`/
/// `read_budget_checked`/`available_boxes`/`boxes_initialized`) across every
/// top-level `appl` call in the same atomic group, mirroring go-algorand's
/// single shared `EvalParams` pointer (`ledger/eval/eval.go:1090`) -- the
/// same role `group_budget` already plays for pooled opcode-cost budget.
#[allow(clippy::too_many_arguments)]
fn apply_appl<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    stx: &SignedTransaction,
    ctx: &ApplyContext,
    depth: u32,
    group_budget: Option<&mut GroupBudget>,
    mut group_box_budget: Option<&mut BoxBudgetState>,
    group_info: Option<&GroupInfo<'_>>,
    mut tracer: Option<&mut dyn EvalTracer>,
) -> Result<Option<rmpv::Value>, AlgoError> {
    let txn = &stx.txn;

    // EvalDelta (state changes / logs / inner txns) encoded from the AVM result
    // in Execute mode, for the caller to record in ApplyData. `None` in Replay
    // mode (the caller uses the block's recorded delta instead).
    let mut captured_eval_delta: Option<rmpv::Value> = None;

    // Debit fee first.
    apply_fee(store, &txn.sender, txn.fee, ctx)?;

    let is_create = txn.application_id == 0;
    let app_id = if is_create {
        // In Replay mode, use the recorded ID from block data.
        // In Execute mode (simulation), derive from txn_counter
        // (matching inner transaction create behavior).
        if stx.apply_data_application_id != 0 {
            stx.apply_data_application_id
        } else {
            ctx.txn_counter.get() + 1
        }
    } else {
        txn.application_id
    };

    // For non-create calls, verify the app exists in state.
    // Exception: ClearState always succeeds even if app is deleted (lets users reclaim local state).
    if !is_create && txn.on_completion != ON_COMPLETION_CLEAR_STATE && !store.has_app_params(app_id)
    {
        return Err(AlgoError::AppDoesNotExist { app_id });
    }

    if is_create {
        create_application(store, txn, app_id, ApplErrorContext::Outer, &ctx.consensus)?;
        // During simulation with state-change tracing, apps created
        // mid-simulation are excluded from initial-state capture (they have no
        // pre-existing on-chain state). No-op when no tracer is attached, so the
        // consensus apply path is unaffected. Mirrors go-algorand's
        // `tracer.go` `CreatedApp` population on app-create calls.
        if let Some(ref mut t) = tracer {
            t.record_created_app(app_id);
        }
    }

    // ClearState requires the sender to be opted in (have local state).
    // go-algorand checks this BEFORE running the clear-state program.
    if txn.on_completion == ON_COMPLETION_CLEAR_STATE
        && !store.has_app_local_state(&txn.sender, app_id)
    {
        return Err(AlgoError::Ledger {
            message: format!(
                "cannot clear state: {} is not currently opted in to app {}",
                txn.sender, app_id,
            ),
        });
    }

    // Record whether local state exists BEFORE EvalDelta, so the OptIn branch
    // can correctly detect a new opt-in even if EvalDelta creates a placeholder entry.
    // Only needed in Replay mode; Execute mode handles opt-in pre-program.
    let had_local_state = if ctx.mode == ApplyMode::Replay {
        store.has_app_local_state(&txn.sender, app_id)
    } else {
        false
    };

    // EvalDelta sourcing: Replay uses recorded block data, Execute runs AVM.
    match ctx.mode {
        ApplyMode::Replay => {
            // Apply EvalDelta BEFORE on_completion structural changes (matching go-algorand).
            // TEAL executes first (writing global/local state), then the runtime performs
            // structural close-out/delete. This ordering prevents EvalDelta from recreating
            // entries that close-out or delete would remove.
            if let Some(ref dt) = stx.eval_delta {
                let delta = parse_eval_delta(dt)?;
                apply_eval_delta(stx, &delta, store, ctx, depth)?;
            }
        }
        ApplyMode::Execute => {
            // Look up app params to get the program bytes.
            let app_params = store.get_app_params(app_id);
            let creator = app_params
                .as_ref()
                .map(|p| p.creator.0)
                .unwrap_or([0u8; 32]);

            if txn.on_completion == ON_COMPLETION_CLEAR_STATE {
                // ClearState: run clear-state program with isolated budget.
                // If program rejects or errors, roll back any store mutations
                // made during AVM execution (IsolateClearState semantics), then
                // proceed to the on-completion branch which clears local state.
                let clear_program = app_params
                    .map(|p| p.clear_state_program.clone())
                    .unwrap_or_default();

                if !clear_program.is_empty() {
                    let mut fallback_budget = GroupBudget::new(1);
                    let budget = group_budget.unwrap_or(&mut fallback_budget);
                    // go `EvalContract` (`data/transactions/logic/eval.go`):
                    // under IsolateClearState a ClearState program does not
                    // start while the pooled budget is below
                    // `MaxAppProgramCost`. It is a plain error, not a
                    // `logic.EvalError`, so `ledger/apply/application.go`
                    // fails the transaction instead of swallowing it.
                    let pooled = ctx.consensus.enable_app_cost_pooling;
                    if ctx.consensus.isolate_clear_state
                        && pooled
                        && budget.remaining() < ctx.consensus.max_app_program_cost as i64
                    {
                        return Err(algo_error::framed_rejection(
                            algo_codec::compute_txn_id(txn),
                            format_args!(
                                "attempted ClearState execution with low OpcodeBudget {}",
                                budget.remaining()
                            ),
                        ));
                    }
                    let ph = program_hash(&clear_program);

                    // Snapshot store BEFORE AVM execution so we can roll back
                    // any state mutations if the program rejects/errors.
                    // We snapshot the sender, any accounts in the txn's accounts
                    // array, and the app's global state (via app_ids). Before
                    // IsolateClearState (v30) the program may also issue inner
                    // transactions, so the accounts and assets those can touch
                    // (the app and foreign-app addresses, the fee sink, the
                    // foreign assets) are covered too.
                    let mut cs_addrs = vec![txn.sender];
                    let mut cs_assets = Vec::new();
                    let mut extra = Vec::new();
                    if !ctx.consensus.isolate_clear_state {
                        use crate::avm_context::app_address;
                        extra.push(Address(app_address(app_id)));
                        extra.push(ctx.fee_sink);
                        for app in txn.foreign_apps.iter().flatten() {
                            extra.push(Address(app_address(*app)));
                        }
                        cs_assets.extend(txn.foreign_assets.iter().flatten().copied());
                    }
                    for acct in txn.accounts.iter().flatten().chain(&extra) {
                        if !acct.is_zero() && !cs_addrs.contains(acct) {
                            cs_addrs.push(*acct);
                        }
                    }
                    let cs_snapshot = store.snapshot_with_ids(&cs_addrs, &cs_assets, &[app_id]);

                    let (avm_group, avm_group_index) = build_avm_group(stx, group_info);
                    let mut avm_ctx = LedgerAvmContext::new(
                        store,
                        avm_group,
                        avm_group_index,
                        ctx.round,
                        ctx.latest_timestamp,
                        app_id,
                        creator,
                        true, // app_mode
                        ph,
                        ctx.genesis_hash,
                        ctx.consensus.clone(),
                        ctx.rewards_level,
                    );
                    avm_ctx.generate = ctx.generate;
                    avm_ctx.set_program_version(
                        algo_avm::bytecode::parse(&clear_program)
                            .map(|p| p.version)
                            .unwrap_or(0),
                    );
                    // Issue #1128: this is a top-level call (no caller), so
                    // unnamed-resource group sharing is purely this
                    // transaction's own program-version eligibility.
                    avm_ctx.init_top_level_sharing();
                    avm_ctx.fee_sink = ctx.fee_sink;
                    avm_ctx.txn_counter = ctx.txn_counter.get();
                    avm_ctx.fee_credit = ctx.fee_credit.get();
                    avm_ctx.fee_residue = ctx.fee_residue.get();
                    ctx.configure_avm_ctx(&mut avm_ctx);
                    seed_avm_scratch_from_group(&mut avm_ctx, group_info);
                    seed_avm_txid_cache_from_group(&mut avm_ctx, group_info);
                    seed_avm_created_resources_from_group(&mut avm_ctx, group_info);
                    if let Some(ref mut t) = tracer {
                        avm_ctx.tracer_ptr = Some(*t as *mut dyn EvalTracer);
                    }
                    // Seed box I/O budget state from the group-scoped carrier
                    // (issue #727): a prior sibling top-level app call in
                    // this same atomic group may already have computed
                    // `io_budget`/checked the read budget/accumulated
                    // `dirty_bytes` -- go-algorand shares this state by
                    // pointer across the whole group's `EvalParams`
                    // (`ledger/eval/eval.go:1090`), not just within one
                    // call's own inner-txn tree.
                    if let Some(ref gbb) = group_box_budget {
                        avm_ctx.load_box_budget_state(gbb);
                    }
                    // Mark this group member as having started running its
                    // program *before* invoking it (matching go-algorand's
                    // `EvalContract` ordering), so a sibling that reads
                    // `gload` on us sees "ran" even if we go on to
                    // reject/error.
                    mark_group_member_ran(group_info);
                    // Eager box read-I/O-budget check (issue #725): matches
                    // go-algorand's `EvalContract`'s
                    // `if cx.caller == nil && !cx.readBudgetChecked { ... }`
                    // gate (`data/transactions/logic/eval.go:1275-1344`),
                    // which runs unconditionally before a single opcode
                    // executes -- regardless of whether the clear-state
                    // program ever touches a box.
                    //
                    // Whether an overrun here fails the outer transaction is
                    // gated on `EnableBareBudgetError` (v38+, issue #752),
                    // not unconditional: when true, this is a bare error, not
                    // a `logic.EvalError` -- so unlike an ordinary
                    // ClearState-program rejection/error, it is NOT swallowed
                    // by `ledger/apply/application.go`'s
                    // `if _, ok := evalErr.(logic.EvalError); !ok { return
                    // evalErr }` and must fail the outer transaction. Before
                    // v38, this same overrun *was* an `EvalError`, so
                    // go's `EvalContract` returns it before a single opcode
                    // runs (`eval.go:1334`, i.e. the ClearState program never
                    // actually executes) and `application.go` swallows it
                    // like any other ClearState failure -- mirrored below by
                    // building an empty `AvmResult` instead of running the
                    // program, exactly as `run_clear_state_program`'s own
                    // `Err(e)` branch already does for in-program errors.
                    avm_ctx.ensure_boxes_initialized();
                    let result = match avm_ctx.check_read_budget() {
                        Err(e) if ctx.consensus.enable_bare_budget_error => return Err(e),
                        Err(e) => {
                            let mut empty = algo_avm::eval::AvmResult::empty();
                            empty.error = Some(e.to_string());
                            empty
                        }
                        Ok(()) => {
                            let _avm_timer = crate::follow_timing::AvmTimer::start(&ctx.avm_timing);
                            let pool = pooled.then_some(&mut *budget);
                            if let Some(ref mut t) = tracer {
                                run_clear_state_program_with_tracer_pooled(
                                    &clear_program,
                                    &mut avm_ctx,
                                    &ctx.consensus,
                                    *t,
                                    pool,
                                )
                            } else {
                                run_clear_state_program_pooled(
                                    &clear_program,
                                    &mut avm_ctx,
                                    &ctx.consensus,
                                    pool,
                                )
                            }
                        }
                    };
                    // Export box I/O budget state back to the group-scoped
                    // carrier (issue #727) so the next top-level app call in
                    // this group sees the accumulated state. Matches
                    // go-algorand's shared `EvalParams` pointer, which keeps
                    // this state regardless of whether ClearState ultimately
                    // rejects (a ClearState rejection is swallowed at the
                    // ledger/apply layer, never rolling back the
                    // already-shared `EvalParams` fields).
                    if let Some(ref mut gbb) = group_box_budget {
                        avm_ctx.save_box_budget_state(gbb);
                    }
                    // Record this clear-state program's real final scratch
                    // space so a sibling's `gload` sees the actual values
                    // written, not a zero-filled placeholder (issue #686).
                    record_group_member_scratch(group_info, &result.scratch);
                    record_group_created_resources(group_info, &avm_ctx);
                    // Propagate updated counters back to context.
                    ctx.txn_counter.set(avm_ctx.txn_counter);
                    ctx.fee_credit.set(avm_ctx.fee_credit);
                    ctx.fee_residue.set(avm_ctx.fee_residue);
                    // Inner fees count only when the program approved: go
                    // swallows a failed ClearState and drops its child cow.
                    if result.approved {
                        ctx.fees_collected.set(
                            ctx.fees_collected
                                .get()
                                .saturating_add(avm_ctx.fees_collected),
                        );
                    }
                    // Record EvalDelta comparison (clear-state).
                    record_eval_delta_comparison(
                        stx,
                        &result,
                        ctx.round,
                        ctx.txn_index.get(),
                        app_id,
                    );
                    if !result.approved {
                        // ClearState rejection: roll back any state changes the
                        // program made during execution. The on-completion branch
                        // below will still clear local state regardless.
                        store.restore_snapshot(cs_snapshot);
                    } else {
                        // Report the clear-state program's state changes / logs.
                        captured_eval_delta = crate::eval_delta::encode_eval_delta(
                            &result,
                            txn,
                            ctx.consensus.no_empty_local_deltas,
                        );
                    }
                }
            } else {
                // Non-ClearState: run approval program.
                //
                // No separate snapshot is needed here: if the program rejects,
                // apply_appl returns Err, which propagates to apply_transaction_inner's
                // closure. That outer closure's error path restores the snapshot
                // taken at the top of apply_transaction_inner, reverting all state
                // changes (including any AVM writes) for the entire transaction.

                // OptIn: create local state BEFORE program execution (matching
                // go-algorand's `optInApplication()` before `StatefulEval()`).
                // This lets the approval program read/write the sender's local
                // state in the same transaction that opts them in.
                if txn.on_completion == ON_COMPLETION_OPT_IN {
                    apply_appl_opt_in_pre_program(
                        store,
                        &txn.sender,
                        app_id,
                        ApplErrorContext::Outer,
                        &ctx.consensus,
                    )?;
                }

                let approval_program = app_params
                    .map(|p| p.approval_program.clone())
                    .unwrap_or_default();

                if approval_program.is_empty() {
                    return Err(AlgoError::Ledger {
                        message: format!("appl execute: app {} has empty approval program", app_id),
                    });
                }

                let ph = program_hash(&approval_program);
                let (avm_group, avm_group_index) = build_avm_group(stx, group_info);
                let mut avm_ctx = LedgerAvmContext::new(
                    store,
                    avm_group,
                    avm_group_index,
                    ctx.round,
                    ctx.latest_timestamp,
                    app_id,
                    creator,
                    true, // app_mode
                    ph,
                    ctx.genesis_hash,
                    ctx.consensus.clone(),
                    ctx.rewards_level,
                );
                avm_ctx.generate = ctx.generate;
                avm_ctx.set_program_version(
                    algo_avm::bytecode::parse(&approval_program)
                        .map(|p| p.version)
                        .unwrap_or(0),
                );
                // Record the opt-in touch (issue #1280) now that `avm_ctx`
                // exists, so an opt-in-only top-level call (no local-state
                // writes) still surfaces an entry in `take_local_deltas` for
                // pre-v27 `EvalDelta` encoding.
                if txn.on_completion == ON_COMPLETION_OPT_IN {
                    avm_ctx.mark_local_delta_touch(txn.sender);
                }
                // Issue #1128: this is a top-level call (no caller), so
                // unnamed-resource group sharing is purely this
                // transaction's own program-version eligibility.
                avm_ctx.init_top_level_sharing();
                avm_ctx.fee_sink = ctx.fee_sink;
                avm_ctx.txn_counter = ctx.txn_counter.get();
                avm_ctx.fee_credit = ctx.fee_credit.get();
                avm_ctx.fee_residue = ctx.fee_residue.get();
                ctx.configure_avm_ctx(&mut avm_ctx);
                seed_avm_scratch_from_group(&mut avm_ctx, group_info);
                seed_avm_txid_cache_from_group(&mut avm_ctx, group_info);
                seed_avm_created_resources_from_group(&mut avm_ctx, group_info);
                // go `StatefulEval`: the app this very transaction creates is
                // added to `createdApps` before its program runs, so the
                // sender's local state of it (and a box of it) is available.
                if is_create && !avm_ctx.created_apps.contains(&app_id) {
                    avm_ctx.created_apps.push(app_id);
                }
                if let Some(ref mut t) = tracer {
                    avm_ctx.tracer_ptr = Some(*t as *mut dyn EvalTracer);
                }
                // Seed box I/O budget state from the group-scoped carrier
                // (issue #727): a prior sibling top-level app call in this
                // same atomic group may already have computed
                // `io_budget`/checked the read budget/accumulated
                // `dirty_bytes` -- go-algorand shares this state by pointer
                // across the whole group's `EvalParams`
                // (`ledger/eval/eval.go:1090`), not just within one call's
                // own inner-txn tree.
                if let Some(ref gbb) = group_box_budget {
                    avm_ctx.load_box_budget_state(gbb);
                }

                // Use the group budget if provided, otherwise create a single-call budget.
                let mut fallback_budget = GroupBudget::new(1);
                let budget = group_budget.unwrap_or(&mut fallback_budget);
                // Mark this group member as having started running its
                // program *before* invoking it (matching go-algorand's
                // `EvalContract` ordering), so a sibling that reads `gload`
                // on us sees "ran" even if we go on to reject/error.
                mark_group_member_ran(group_info);
                // Eager box read-I/O-budget check (issue #725): matches
                // go-algorand's `EvalContract`'s
                // `if cx.caller == nil && !cx.readBudgetChecked { ... }` gate
                // (`data/transactions/logic/eval.go:1275-1344`), which sums
                // the sizes of all boxes referenced by the group's box refs
                // against the I/O budget those refs grant -- unconditionally,
                // before a single opcode executes, regardless of whether the
                // approval program ever touches a box. Preserves the
                // existing lazy call sites (`available_app_box`,
                // `itxn_submit`'s inner-`appl` dispatch): `read_budget_checked`
                // makes every call after this one a no-op.
                avm_ctx.ensure_boxes_initialized();
                avm_ctx.check_read_budget()?;
                let _avm_timer = crate::follow_timing::AvmTimer::start(&ctx.avm_timing);
                let mut result = if let Some(ref mut t) = tracer {
                    run_approval_program_with_tracer(&approval_program, &mut avm_ctx, budget, *t)?
                } else {
                    run_approval_program(&approval_program, &mut avm_ctx, budget)?
                };
                // Mirrors go-algorand's `EvalContract`
                // (`data/transactions/logic/eval.go:1353-1358`): `err == nil
                // && pass` gates `considerBudgetProgramWrites`, and a
                // failure there flips `pass` to false the same as any other
                // post-execution rejection (issue #723).
                if result.approved {
                    if let Err(e) = avm_ctx.consider_budget_program_writes() {
                        result.approved = false;
                        result.error = Some(e.to_string());
                    }
                }
                // Export box I/O budget state back to the group-scoped
                // carrier (issue #727) so the next top-level app call in
                // this group sees the accumulated state -- regardless of
                // whether this call's own program approved, since
                // go-algorand's shared `EvalParams` pointer accumulates
                // this state unconditionally as each top-level call runs.
                if let Some(ref mut gbb) = group_box_budget {
                    avm_ctx.save_box_budget_state(gbb);
                }
                // Record this approval program's real final scratch space
                // so a sibling's `gload` sees the actual values written,
                // not a zero-filled placeholder (issue #686) -- regardless
                // of whether this program approved, rejected, or errored
                // (see `AvmResult::scratch`'s doc).
                record_group_member_scratch(group_info, &result.scratch);
                record_group_created_resources(group_info, &avm_ctx);

                // Propagate updated counters back to context.
                ctx.txn_counter.set(avm_ctx.txn_counter);
                ctx.fee_credit.set(avm_ctx.fee_credit);
                ctx.fee_residue.set(avm_ctx.fee_residue);
                // Inner-transaction fees (go `takeFee` in `Perform`); a rejected
                // program fails the transaction, so the cell is restored anyway.
                ctx.fees_collected.set(
                    ctx.fees_collected
                        .get()
                        .saturating_add(avm_ctx.fees_collected),
                );

                // Record EvalDelta comparison (approval program).
                record_eval_delta_comparison(stx, &result, ctx.round, ctx.txn_index.get(), app_id);

                if !result.approved {
                    // Surface whatever global/local state, logs, and inner
                    // transactions accumulated before the program rejected or
                    // errored (algo_avm::eval preserves these rather than
                    // discarding them — see the error-preservation comments
                    // there). The transaction still fails and none of this is
                    // applied to the ledger; it exists purely so callers that
                    // need failure visibility (the simulation engine) can
                    // report the partial delta instead of `None`. Mirrors
                    // go-algorand's `evalTracer.saveEvalDelta`.
                    ctx.failed_eval_delta
                        .set(crate::eval_delta::encode_eval_delta(
                            &result,
                            txn,
                            ctx.consensus.no_empty_local_deltas,
                        ));
                    let rejected = AlgoError::ApprovalRejected {
                        app_id,
                        reason: result.error.clone(),
                        opcodes: result
                            .error_detail
                            .as_ref()
                            .and_then(|detail| detail.opcodes.clone()),
                    };
                    // When the approval program actually errored (as opposed
                    // to a clean reject), preserve the structured
                    // pc/group-index/app-index/eval-states diagnostics
                    // `run_approval_program` attached to `result.error_detail`
                    // (issue #1135) by wrapping them in an
                    // `AlgoError::AvmLogicSig`, matching go's
                    // `basics.Annotate`-based `evalError()`
                    // (`data/transactions/logic/eval.go`). The message text is
                    // unchanged either way; the typed `ApprovalRejected` is
                    // the wrapped source so callers can match the type.
                    return Err(match result.error_detail {
                        Some(detail) => AlgoError::AvmLogicSig {
                            message: rejected.to_string(),
                            source: Box::new(rejected),
                            pc: detail.pc,
                            group_index: detail.group_index,
                            app_index: detail.app_index,
                            eval_states: detail.eval_states,
                            inner: detail.inner,
                        },
                        None => rejected,
                    });
                }
                // Report the approval program's state changes / logs / inner txns.
                captured_eval_delta = crate::eval_delta::encode_eval_delta(
                    &result,
                    txn,
                    ctx.consensus.no_empty_local_deltas,
                );
            }
        }
    }

    // Handle OptIn for Replay mode — uses `had_local_state` and `is_create`
    // to support EvalDelta placeholder merging. In Execute mode, opt-in is
    // handled pre-program via `apply_appl_opt_in_pre_program` (matching
    // go-algorand's `optInApplication()` before `StatefulEval()`).
    if txn.on_completion == ON_COMPLETION_OPT_IN && ctx.mode == ApplyMode::Replay {
        if had_local_state {
            return Err(AlgoError::Ledger {
                message: format!(
                    "appl opt-in: {} is already opted into app {}",
                    txn.sender, app_id,
                ),
            });
        }
        // Go: `optInApplication`'s `MaxAppsOptedIn` cap (v32+ unlimited, see
        // `apply_appl_opt_in_pre_program`'s doc comment for the historical
        // rationale). Replay mode has its own opt-in branch (this one)
        // rather than going through `apply_appl_opt_in_pre_program`, so the
        // cap must be checked here too.
        let max_apps_opted_in = ctx.consensus.max_apps_opted_in;
        if max_apps_opted_in > 0 {
            let total_apps_opted_in = store
                .get_or_default_account(&txn.sender)
                .total_apps_opted_in;
            if total_apps_opted_in >= max_apps_opted_in as u64 {
                return Err(AlgoError::Ledger {
                    message: format!(
                        "cannot opt in app {} for {}: max opted-in apps per acct is {}",
                        app_id, txn.sender, max_apps_opted_in,
                    ),
                });
            }
        }
        let local_schema = if is_create {
            txn.local_state_schema.clone().unwrap_or_default()
        } else {
            store
                .get_app_params(app_id)
                .map(|p| p.local_state_schema.clone())
                .unwrap_or_default()
        };

        // Insert or update with the correct schema (EvalDelta may have
        // already created a placeholder with default schema).
        let mut local = store
            .get_app_local_state(&txn.sender, app_id)
            .unwrap_or_else(|| AppLocalState {
                schema: local_schema.clone(),
                key_value: std::collections::BTreeMap::new(),
            });
        local.schema = local_schema.clone();
        store.set_app_local_state(&txn.sender, app_id, local);

        let mut sender_account = store.get_or_default_account(&txn.sender);
        sender_account.total_apps_opted_in += 1;
        // Update aggregate schema: sender stores local state.
        sender_account.total_app_schema = sender_account.total_app_schema.add_schema(&local_schema);
        store.set_account(&txn.sender, sender_account);
    }

    // Apply remaining on-completion side effects via the shared helper.
    // ON_COMPLETION_OPT_IN is a no-op in the shared helper (handled above).
    apply_appl_on_completion(store, txn, app_id, ApplErrorContext::Outer, &ctx.consensus)?;

    Ok(captured_eval_delta)
}

/// Apply a key registration transaction (core state mutation only).
///
/// Transitions account participation status:
/// - a zero (or absent) `vote_pk` or `selection_pk`: go-algorand's `IsEmpty()`
///   keys, so offline, or NotParticipating (irreversible) with
///   `non_participation`; the voting fields are cleared
/// - otherwise: go Online, copy key material
///
/// Does NOT debit fees — the caller is responsible for calling `apply_fee()`
/// before dispatching here. This allows the same function to be used for both
/// outer transactions (where `apply_fee` is called in the dispatch layer) and
/// inner transactions (where fee pooling is handled by `itxn_submit`).
pub fn apply_keyreg<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    txn: &algo_types::Transaction,
    round: u64,
    consensus: &ConsensusParams,
) -> Result<InnerApplyData, AlgoError> {
    // Guard: NotParticipating is irreversible.
    {
        let account = store.get_or_default_account(&txn.sender);
        if account.status == AccountStatus::NotParticipating {
            return Err(AlgoError::Ledger {
                message: format!(
                    "keyreg: account {} has status NotParticipating (irreversible)",
                    txn.sender,
                ),
            });
        }
    }

    // go's `Keyreg` (`ledger/apply/keyreg.go`): the keys are fixed-size
    // arrays there, and `IsEmpty()` means all zero bytes. An inner keyreg
    // built with `itxn_field VotePK <32 zero bytes>` carries `Some([0; 32])`
    // here, which is the same empty key as an absent one (issue #2515).
    let vote_pk = txn.vote_pk.filter(|k| *k != [0u8; 32]);
    let selection_pk = txn.selection_pk.filter(|k| *k != [0u8; 32]);
    let state_proof_pk = txn.state_proof_pk.filter(|k| *k != [0u8; 64]);

    let mut account = store.get_or_default_account(&txn.sender);

    // Update the registered keys and mark the account online (or, if the
    // voting or selection key is zero, offline / not participating).
    account.vote_id = vote_pk;
    account.selection_id = selection_pk;
    // Go: `if params.EnableStateProofKeyregCheck { record.StateProofID = keyreg.StateProofPK }`
    // (v31+). Before v31 the field is left untouched by Keyreg entirely.
    if consensus.enable_state_proof_keyreg_check {
        account.state_proof_id = state_proof_pk;
    }

    if vote_pk.is_none() || selection_pk.is_none() {
        // ── Offline or non-participating ──
        if txn.non_participation {
            if !consensus.support_become_non_participating_transactions {
                // Go: SupportBecomeNonParticipatingTransactions (v18+). Before
                // v18, a keyreg requesting Nonparticipation is rejected
                // outright rather than treated as an ordinary offline keyreg.
                return Err(AlgoError::Ledger {
                    message: "transaction tries to mark an account as nonparticipating, but that transaction is not supported".to_string(),
                });
            }
            account.status = AccountStatus::NotParticipating;
        } else {
            account.status = AccountStatus::Offline;
        }
        account.vote_first_valid = 0;
        account.vote_last_valid = 0;
        account.vote_key_dilution = 0;
        // IncentiveEligible is not reset: the account has gracefully gone
        // offline and may come back without paying again.
    } else {
        // ── Online keyreg ──
        // D14: Round-based keyreg coherency check (Go: EnableKeyregCoherencyCheck, v28+).
        // VoteLast must be beyond the current round, and VoteFirst must start by next round.
        // Before v28 go-algorand did not perform this check at all, so gate it
        // on the consensus flag rather than enforcing it unconditionally --
        // otherwise a pre-v28 historical block containing a keyreg that was
        // valid under its own protocol version would be wrongly rejected.
        //
        // go's `Keyreg` has no other check on the fields here. That an online
        // keyreg has a non-zero VoteKeyDilution and VoteFirst <= VoteLast are
        // `WellFormed`'s (`KeyregTxnFields.wellFormed`), and only under the
        // same v28+ flag, so they are checked here under that flag too and
        // never before v28 (a pre-v28 block may hold such a keyreg).
        if consensus.enable_keyreg_coherency_check {
            if txn.vote_key_dilution == 0 {
                return Err(AlgoError::Ledger {
                    message: "keyreg online: vote_key_dilution must be > 0".to_string(),
                });
            }
            if txn.vote_last < txn.vote_first {
                return Err(AlgoError::Ledger {
                    message: format!(
                        "keyreg online: vote_last {} < vote_first {}",
                        txn.vote_last, txn.vote_first
                    ),
                });
            }
            if txn.vote_last <= round {
                return Err(AlgoError::Ledger {
                    message: format!(
                        "keyreg online: vote_last {} <= current round {} (expired participation key)",
                        txn.vote_last, round,
                    ),
                });
            }
            if txn.vote_first > round + 1 {
                return Err(AlgoError::Ledger {
                    message: format!(
                        "keyreg online: vote_first {} > round+1 {} (first voting round too far in future)",
                        txn.vote_first, round + 1,
                    ),
                });
            }
        }

        account.status = AccountStatus::Online;
        account.vote_first_valid = txn.vote_first;
        account.vote_last_valid = txn.vote_last;
        account.vote_key_dilution = txn.vote_key_dilution;

        // D15: Incentive eligibility and last heartbeat (Go: Payouts.Enabled, since v40).
        // Go sets LastHeartbeat = round + lookback when Payouts.Enabled.
        // Go sets IncentiveEligible = true when fee >= Payouts.GoOnlineFee && Payouts.Enabled.
        // lookback = 2 * SeedRefreshInterval * SeedLookback = 2 * 80 * 2 = 320.
        const BALANCE_LOOKBACK: u64 = 320; // 2 * SeedRefreshInterval(80) * SeedLookback(2)

        if consensus.payouts_enabled {
            account.last_heartbeat = round + BALANCE_LOOKBACK;

            if txn.fee >= consensus.payouts_go_online_fee {
                account.incentive_eligible = true;
            }
        }
    }

    store.set_account(&txn.sender, account);

    Ok(InnerApplyData::default())
}

/// Apply a heartbeat transaction.
///
/// Matches go-algorand's `Heartbeat()` in `ledger/apply/heartbeat.go`.
/// A heartbeat proves that the target account (hb_address) is online by
/// demonstrating possession of the account's participation keys.
///
/// This implementation covers:
/// - Challenge-based fee validation: if the fee is below MinTxnFee and the txn
///   is a singleton (no group), the heartbeat is only allowed if the target
///   account is online, incentive-eligible, and currently challenged.
/// - Validates the target account exists and has matching voting keys
/// - Sets `last_heartbeat = round` on the target account
pub fn apply_heartbeat<L: crate::store_trait::LedgerStore>(
    store: &mut L,
    txn: &algo_types::Transaction,
    round: u64,
    consensus: &ConsensusParams,
) -> Result<InnerApplyData, AlgoError> {
    let hb = txn.heartbeat.as_ref().ok_or_else(|| AlgoError::Ledger {
        message: "heartbeat transaction missing heartbeat fields".to_string(),
    })?;

    let hb_address = &hb.address;

    // Look up the target account.
    let account = store.get_account(hb_address);
    if account.is_none() {
        return Err(AlgoError::Ledger {
            message: format!("heartbeat: target account {} does not exist", hb_address),
        });
    }
    let account = account.unwrap();

    // Cheap/free/discounted heartbeat validation.
    //
    // `kind` mirrors go's `Heartbeat()` local variable (`ledger/apply/heartbeat.go`):
    // how (if at all) this heartbeat is claiming the challenge fee discount.
    // `None` means no discount is being claimed, so no eligibility
    // verification is needed here (well-formedness/fee checks upstream
    // already require the full, undiscounted fee in that case).
    //
    // Post-v42 (`TxnSizePricingEnabled`): the discount is claimed explicitly
    // via `hb_challenge_discount`, regardless of grouping. Pre-v42: it is
    // inferred from an underpaying singleton heartbeat (Go:
    // `header.Fee.Raw < proto.MinTxnFee && header.Group.IsZero()`).
    //
    // Either way, claiming the discount (via either convention) is only a
    // *request* -- it is granted only if the target account is actually
    // online, incentive-eligible, and currently challenged (the "risky"
    // challenge period).
    let is_singleton = txn.group == [0u8; 32];
    let kind: Option<&'static str> = if consensus.txn_size_pricing_enabled() {
        if hb.hb_challenge_discount {
            Some("discounted")
        } else {
            None
        }
    } else if txn.fee < consensus.min_txn_fee && is_singleton {
        Some(if txn.fee > 0 { "cheap" } else { "free" })
    } else {
        None
    };
    if let Some(kind) = kind {
        if account.status != AccountStatus::Online {
            return Err(AlgoError::Ledger {
                message: format!(
                    "{} heartbeat is not allowed for {} {}",
                    kind, account.status, hb_address
                ),
            });
        }
        if !account.incentive_eligible {
            return Err(AlgoError::Ledger {
                message: format!(
                    "{} heartbeat is not allowed when not IncentiveEligible {}",
                    kind, hb_address
                ),
            });
        }

        let provider = crate::heartbeat::StoreHeaderProvider { store: &*store };
        let ch = crate::heartbeat::find_challenge(
            consensus,
            round,
            &provider,
            crate::heartbeat::ChallengePeriod::Risky,
        );
        if ch.is_zero() {
            return Err(AlgoError::Ledger {
                message: format!(
                    "{} heartbeat for {} is not allowed with no challenge",
                    kind, hb_address
                ),
            });
        }
        let acct_last_seen =
            crate::heartbeat::last_seen(account.last_proposed, account.last_heartbeat);
        if !ch.failed(&hb_address.0, acct_last_seen) {
            return Err(AlgoError::Ledger {
                message: format!("{} heartbeat for {} is not challenged", kind, hb_address),
            });
        }
    }

    // Validate HbSeed matches the block seed at FirstValid.
    // Go (heartbeat.go:76-83): fetches the block header at header.FirstValid,
    // checks hdr.Seed != hb.HbSeed. This discourages pre-signing heartbeats.
    {
        let first_valid = txn.first_valid.0;
        let hdr_data = store
            .get_block_header_data(first_valid)
            .map_err(|e| AlgoError::Ledger {
                message: format!(
                    "heartbeat: failed to get block header at round {}: {}",
                    first_valid, e
                ),
            })?;
        let hdr_data = hdr_data.ok_or_else(|| AlgoError::Ledger {
            message: format!("heartbeat: block header not found at round {}", first_valid),
        })?;
        // decode_block works on header-only data because Block is a flat struct;
        // the payset fields simply default to empty.
        let hdr_block = algo_codec::decode_block(&hdr_data).map_err(|e| AlgoError::Ledger {
            message: format!(
                "heartbeat: failed to decode block header at round {}: {}",
                first_valid, e
            ),
        })?;
        let hdr_seed: [u8; 32] = hdr_block.seed;
        let hb_seed: [u8; 32] = hb.seed;
        if hdr_seed != hb_seed {
            return Err(AlgoError::Ledger {
                message: format!(
                    "heartbeat: provided seed does not match round {}'s seed",
                    first_valid
                ),
            });
        }
    }

    // Validate vote_id matches.
    // Go: account.VotingData.VoteID != hb.HbVoteID
    let account_vote_id = account.vote_id.unwrap_or([0u8; 32]);
    let hb_vote_id: [u8; 32] = hb.vote_id;
    if account_vote_id != hb_vote_id {
        return Err(AlgoError::Ledger {
            message: format!(
                "heartbeat: provided vote ID does not match {}'s vote ID",
                hb_address
            ),
        });
    }

    // Validate key_dilution matches.
    // Go: account.VotingData.VoteKeyDilution != hb.HbKeyDilution
    if account.vote_key_dilution != hb.key_dilution {
        return Err(AlgoError::Ledger {
            message: format!(
                "heartbeat: provided key dilution {} does not match {}'s key dilution {}",
                hb.key_dilution, hb_address, account.vote_key_dilution
            ),
        });
    }

    // Update last_heartbeat on the target account.
    // Go: account.LastHeartbeat = round
    let mut account = store.get_or_default_account(hb_address);
    account.last_heartbeat = round;
    store.set_account(hb_address, account);

    Ok(InnerApplyData::default())
}

// ── Inner transaction apply functions ────────────────────────────────
//
// These functions perform ONLY the core state mutation for inner transactions
// dispatched by `itxn_submit`. They skip:
// - Fee debit (fee pooling is handled by the itxn_submit coordinator)
// - Lease checks (not applicable to inner transactions)
// - Reward distribution (not applicable to inner transactions)
// - Snapshot/rollback (managed by the itxn_submit coordinator)
// - Min-balance checks (deferred to the end of the outer transaction)
//
// Corresponds to go-algorand's `roundCowState.Perform()` dispatch
// (ledger/eval/applications.go), which calls the same `apply.*` functions
// but without the outer-transaction ceremony.

/// Data returned from inner transaction application.
///
/// Contains created asset/app IDs and closing amounts that the
/// `itxn_submit` coordinator records in the inner transaction's ApplyData.
#[derive(Debug, Default, Clone)]
pub struct InnerApplyData {
    /// Created asset ID (for acfg create transactions).
    pub config_asset: u64,
    /// Created app ID (for appl create transactions).
    pub application_id: u64,
    /// Closing amount for payment close-remainder-to.
    pub closing_amount: u64,
    /// Closing amount for asset transfer close-to.
    pub asset_closing_amount: u64,
    /// Remaining fee credit after inner app call execution.
    /// Propagated back so the parent can sync its fee_credit.
    pub fee_credit: u64,
    /// Remaining fee residue after inner app call execution.
    /// Propagated back so the parent can sync its fee_residue (see
    /// `LedgerAvmContext::fee_residue`).
    pub fee_residue: u64,
    /// Final transaction counter after inner app call execution.
    /// Propagated back so the parent can sync its txn_counter.
    pub txn_counter: u64,
    /// Fees paid by this inner app call's own inner transactions (nested
    /// included), for the parent to add to its `fees_collected` (issue #1908).
    pub fees_collected: u64,
    /// All asset IDs created by this inner app call and any nested inner txns.
    /// Used by the parent to track resources for snapshot rollback (P1-3).
    pub nested_created_assets: Vec<u64>,
    /// All app IDs created by this inner app call and any nested inner txns.
    /// Used by the parent to track resources for snapshot rollback (P1-3).
    pub nested_created_apps: Vec<u64>,
    /// Box state propagated back from inner app call to parent.
    /// In go-algorand, box state is shared by pointer; in Rust we pass it
    /// through and propagate back.
    pub box_state: Option<BoxBudgetState>,
}

/// Shared box budget state that is passed between parent and inner app calls.
/// Mirrors go-algorand's shared `resources` + `EvalParams` box fields.
#[derive(Debug, Clone, Default)]
pub struct BoxBudgetState {
    /// Available box references: `(app_id, box_name) -> is_dirty`.
    pub available_boxes: std::collections::HashMap<(u64, Vec<u8>), bool>,
    /// Total dirty bytes written to boxes.
    pub dirty_bytes: u64,
    /// I/O budget: `num_box_refs * BYTES_PER_BOX_REFERENCE`.
    pub io_budget: u64,
    /// Whether the read budget check has already been performed.
    pub read_budget_checked: bool,
    /// Whether boxes have been initialized.
    pub boxes_initialized: bool,
    /// Number of unnamed box ref slots available for newly created apps.
    pub unnamed_access: i64,
    /// Per-app-ID oversized-program-bytes contribution currently folded
    /// into `dirty_bytes` (issue #723). Mirrors go-algorand's
    /// `resources.updateBytes`; see
    /// `LedgerAvmContext::consider_budget_program_writes`.
    pub update_bytes: std::collections::HashMap<u64, u64>,
    /// Whether the caller should fold this inner call's family-shared-box
    /// touch mark into its own (issue #662). Already resolved to the
    /// caller-should-touch condition (child touched family-shared state
    /// *and* shares the caller's creator) by the point it's set, matching
    /// go-algorand's merge-back condition
    /// (`data/transactions/logic/eval.go:1373-1384`).
    pub touched_family_shared: bool,
    /// Group-wide pool of inner transactions still allowed (issue #1664).
    ///
    /// Mirrors go-algorand's `EvalParams.pooledAllowedInners`
    /// (`data/transactions/logic/eval.go:489-505`): one counter shared by
    /// every app call in the atomic group and every nested inner call,
    /// seeded with `MaxTxGroupSize * MaxInnerTransactions` when
    /// `EnableInnerTransactionPooling` is set, and decremented at each
    /// `itxn_submit`. `None` leaves the legacy per-context budget in place.
    pub pooled_inners: Option<usize>,
}

/// Test fixtures for the block-start rewards-pool withdrawal (issue #2116):
/// go `StartEvaluator` rejects every block whose rewards pool would hold less
/// than `MinBalance`, so test ledgers fund their pool as every real genesis
/// does. Shared by this crate's unit and integration tests and the
/// `algod-rust` bin's tests (`test-hooks`).
#[cfg(any(test, feature = "test-hooks"))]
pub mod pool_fixtures {
    /// Issue #2116: go `StartEvaluator` rejects every block whose rewards
    /// pool would hold less than `MinBalance`, so a fixture whose pool
    /// (`state.rewards_pool`, the zero address unless a test sets it) is not
    /// one of its accounts gets a not-participating pool holding exactly the
    /// minimum, like every real genesis funds it. A fixture that lists the
    /// pool keeps its own balance.
    pub fn fund_test_rewards_pool<L: crate::store_trait::LedgerStore>(store: &mut L) {
        let pool = store.rewards_pool();
        if store.get_account(&pool).is_none() {
            store.set_account(
                &pool,
                algo_types::AccountData {
                    micro_algos: TEST_POOL_MIN_BALANCE,
                    status: algo_types::AccountStatus::NotParticipating,
                    ..algo_types::AccountData::default()
                },
            );
        }
    }

    /// [`fund_test_rewards_pool`] for the pool `block` names (a fixture
    /// whose store never learned its pool withdraws from the block's).
    pub fn fund_test_block_rewards_pool<L: crate::store_trait::LedgerStore>(
        store: &mut L,
        block: &algo_types::Block,
    ) {
        if store.rewards_pool().is_zero() {
            store.set_rewards_pool(block.rewards_pool);
        }
        fund_test_rewards_pool(store);
    }

    /// The `MinBalance` of every protocol the tests run.
    pub const TEST_POOL_MIN_BALANCE: u64 = 100_000;

    /// An in-memory `SqliteLedger` whose (zero-address) rewards pool holds
    /// `MinBalance`, as every real genesis funds it.
    pub fn funded_sqlite_ledger() -> crate::sqlite::SqliteLedger {
        let mut l = crate::sqlite::SqliteLedger::open_in_memory().expect("in-memory ledger");
        fund_test_rewards_pool(&mut l);
        l
    }

    /// The genesis hash of [`funded_simulation_state`], which simulate test
    /// transactions carry: go's `BlockHeader.Alive` requires every
    /// transaction to name the block's genesis hash (`RequireGenesisHash`,
    /// issue #2118).
    pub const TEST_GENESIS_HASH: [u8; 32] = [0x6e; 32];

    /// [`funded_ledger_state`] with genesis hash [`TEST_GENESIS_HASH`].
    pub fn funded_simulation_state() -> crate::state::LedgerState {
        let mut s = funded_ledger_state();
        s.genesis_hash = TEST_GENESIS_HASH;
        s
    }

    /// A `LedgerState` whose (zero-address) rewards pool holds `MinBalance`.
    pub fn funded_ledger_state() -> crate::state::LedgerState {
        let mut s = crate::state::LedgerState::new();
        fund_test_rewards_pool(&mut s);
        s
    }
}

#[cfg(test)]
mod tests {
    use super::pool_fixtures::*;
    use super::*;

    /// `block_with_restored_genesis_fields` with the rule resolved from `b`.
    fn restored_copy(b: &Block) -> Option<Block> {
        block_with_restored_genesis_fields(
            b,
            &algo_types::genesis_restore::GenesisRestoreRule::for_block(b),
        )
    }
    use crate::state::LedgerState;

    // ── isAbsent (issue #833) ───────────────────────────────────────
    // Ported directly from go-algorand's TestIsAbsent
    // (ledger/eval/eval_test.go), which calls `isAbsent` with raw
    // `basics.Algos(n)`-scaled values; since `is_absent` only ever
    // consumes `total_online_stake`/`acct_stake` as a ratio, using the
    // same unscaled integers here is behavior-equivalent.

    #[test]
    fn is_absent_matches_go_test_vectors() {
        // 1% of stake, absent for 1000 rounds -- not yet absent.
        assert!(!is_absent(1000, 10, 5000, 6000));
        // 1% of stake, absent for 2000 rounds -- still not yet absent
        // (allowable_lag == 2000, and the check is strict `<`).
        assert!(!is_absent(1000, 10, 5000, 7000));
        // One round past the allowable lag -- now absent.
        assert!(is_absent(1000, 10, 5000, 7001));
        // More acct stake drives the allowable lag down, making it absent
        // at the same `current` that 10 wasn't.
        assert!(is_absent(1000, 11, 5000, 7000));
        // Less acct stake raises the allowable lag -- not absent.
        assert!(!is_absent(1000, 9, 5000, 7001));
        // More online stake also raises the allowable lag -- not absent.
        assert!(!is_absent(1001, 10, 5000, 7001));
        // Never seen (last_seen == 0) is never absent.
        assert!(!is_absent(1000, 10, 0, 2001));
        assert!(is_absent(1000, 10, 1, 2002));
    }

    #[test]
    fn is_absent_false_when_acct_stake_zero() {
        assert!(!is_absent(1000, 0, 5000, 1_000_000));
    }

    #[test]
    fn is_absent_false_on_huge_allowable_lag() {
        // A vanishingly small acct_stake relative to total_online_stake
        // drives allowable_lag far past u32::MAX -- must return false
        // rather than compute a bogus (wrapped or absurd) result.
        assert!(!is_absent(u64::MAX, 1, 1, u64::MAX));
    }

    /// Header fields every validating-mode test block needs once payouts are
    /// enabled (go `validateForPayouts`): a proposer, and `FeesCollected`
    /// equal to the fee of its single `pay_txn(.., TEST_PAYSET_FEE)`.
    const TEST_PROPOSER: Address = Address([0x55u8; 32]);
    const TEST_PAYSET_FEE: u64 = 1_000;

    fn make_state_with_accounts(balances: &[(Address, u64)], fee_sink: Address) -> LedgerState {
        let mut state = LedgerState::new();
        state.fee_sink = fee_sink;
        for (addr, balance) in balances {
            let account = state.get_or_default_account_mut(addr);
            account.micro_algos = *balance;
        }
        fund_test_rewards_pool(&mut state);
        state
    }

    fn pay_txn(sender: Address, receiver: Address, amount: u64, fee: u64) -> SignedTransaction {
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "pay".into();
        stx.txn.sender = sender;
        stx.txn.receiver = receiver;
        stx.txn.amount = amount;
        stx.txn.fee = fee;
        // Issue #1152: default to a wide-open [FirstValid, LastValid]
        // window so existing fixtures using this helper across a range of
        // block rounds aren't spuriously rejected by the FirstValid/
        // LastValid round-liveness check (go `Alive`, `txn_prologue`) now enforced
        // in `ctx.validate` paths. Tests that specifically exercise
        // liveness set `first_valid`/`last_valid` explicitly.
        stx.txn.last_valid = Round(1_000_000);
        stx
    }

    /// Issue #602: `app_params_record` must thread real `version`/
    /// `size_sponsor` values through instead of hard-coding zero.
    #[test]
    fn test_app_params_record_threads_version_and_size_sponsor() {
        let p = AppParams {
            creator: Address([1u8; 32]),
            version: 4,
            size_sponsor: Address([9u8; 32]),
            ..Default::default()
        };
        let record = app_params_record(&p);
        assert_eq!(record.version, 4);
        assert_eq!(record.size_sponsor, Address([9u8; 32]));
    }

    #[test]
    fn test_simple_payment() {
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (receiver, 500_000), (fee_sink, 0)],
            fee_sink,
        );
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);
        let stx = pay_txn(sender, receiver, 200_000, 1_000);

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        assert_eq!(state.get_account(&sender).unwrap().micro_algos, 799_000);
        assert_eq!(state.get_account(&receiver).unwrap().micro_algos, 700_000);
        assert_eq!(state.get_account(&fee_sink).unwrap().micro_algos, 1_000);
    }

    #[test]
    fn test_insufficient_balance() {
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 100), (fee_sink, 0)], fee_sink);
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);
        let stx = pay_txn(sender, receiver, 200, 1_000);

        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());
        // Verify state was not mutated (rollback).
        assert_eq!(state.get_account(&sender).unwrap().micro_algos, 100);
    }

    #[test]
    fn test_close_remainder_to() {
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let close_to = Address([4u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[
                (sender, 1_000_000),
                (receiver, 0),
                (close_to, 0),
                (fee_sink, 0),
            ],
            fee_sink,
        );
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);
        let mut stx = pay_txn(sender, receiver, 100_000, 1_000);
        stx.txn.close_remainder_to = close_to;

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        assert_eq!(state.get_account(&sender).unwrap().micro_algos, 0);
        assert_eq!(state.get_account(&receiver).unwrap().micro_algos, 100_000);
        // close_to gets remainder: 1_000_000 - 100_000 - 1_000 = 899_000
        assert_eq!(state.get_account(&close_to).unwrap().micro_algos, 899_000);
        assert_eq!(state.get_account(&fee_sink).unwrap().micro_algos, 1_000);
    }

    #[test]
    fn test_close_with_assets_fails() {
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let close_to = Address([4u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);
        state
            .get_or_default_account_mut(&sender)
            .total_assets_opted_in = 1;

        let ctx = ApplyContext::new_replay(0, fee_sink, 1);
        let mut stx = pay_txn(sender, receiver, 0, 1_000);
        stx.txn.close_remainder_to = close_to;

        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());
    }

    #[test]
    fn test_min_balance_check() {
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 200_000), (fee_sink, 0)], fee_sink);
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);
        // Try to send 100_000 + 1_000 fee, leaving 99_000 < min_balance (100_000)
        let stx = pay_txn(sender, receiver, 100_000, 1_000);

        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());
    }

    #[test]
    fn test_rekey_to() {
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let auth = Address([5u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (receiver, 100_000), (fee_sink, 0)],
            fee_sink,
        );
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);
        let mut stx = pay_txn(sender, receiver, 1_000, 1_000);
        stx.txn.rekey_to = Some(auth);

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();
        assert_eq!(state.get_account(&sender).unwrap().auth_addr, Some(auth),);

        // Rekey back to self clears auth_addr.
        let mut stx2 = pay_txn(sender, receiver, 1_000, 1_000);
        stx2.txn.rekey_to = Some(sender);

        apply_transaction(&mut state, &stx2, &ctx, 0).unwrap();
        assert_eq!(state.get_account(&sender).unwrap().auth_addr, None);
    }

    /// Issue #2409: go's `apply.Rekey` (ledger/apply/apply.go) only touches
    /// `AuthAddr` when `RekeyTo` is non-zero, so an explicit zero `RekeyTo`
    /// leaves an existing rekey in place instead of clearing it.
    #[test]
    fn test_zero_rekey_to_keeps_existing_auth_addr() {
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let auth = Address([5u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (receiver, 100_000), (fee_sink, 0)],
            fee_sink,
        );
        state.get_or_default_account_mut(&sender).auth_addr = Some(auth);
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);
        let mut stx = pay_txn(sender, receiver, 1_000, 1_000);
        stx.txn.rekey_to = Some(Address([0u8; 32]));

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();
        assert_eq!(state.get_account(&sender).unwrap().auth_addr, Some(auth));
    }

    // ── Authorizer-vs-AuthAddr enforcement (issue #824, ported from
    // go-algorand's TestPQRekeyedAddressAuthorization semantics, minus the
    // Falcon crypto -- the check itself is authorization-scheme-agnostic:
    // it only compares Address values, not signatures) ─────────────────

    #[test]
    fn check_authorizer_rejects_spend_with_stale_authorizer_after_rekey() {
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let new_auth = Address([5u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (receiver, 100_000), (fee_sink, 0)],
            fee_sink,
        );

        // Round 1: rekey `sender` to `new_auth` (self-authorized: no
        // stx.auth_addr needed yet, since the account hasn't rekeyed at
        // the start of this block).
        let mut rekey_stx = pay_txn(sender, sender, 0, 1_000);
        rekey_stx.txn.rekey_to = Some(new_auth);
        let block1 = Block {
            round: Round(1),
            fee_sink,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            proposer: TEST_PROPOSER,
            fees_collected: TEST_PAYSET_FEE,
            payset: vec![rekey_stx],
            genesis_hash: crate::apply::pool_fixtures::TEST_GENESIS_HASH,
            ..Block::default()
        };
        apply_block_validating(&mut state, &block1).expect("rekey should succeed");
        assert_eq!(
            state.get_account(&sender).unwrap().auth_addr,
            Some(new_auth)
        );

        // Round 2: a spend from `sender` that does NOT declare
        // `auth_addr = new_auth` (i.e. claims to be authorized by the
        // sender's own, now-stale key) must be rejected -- this is exactly
        // the gap go's `eval.go:1264-1277` check exists to close.
        let stale_spend = pay_txn(sender, receiver, 1_000, 1_000);
        let block2_bad = Block {
            round: Round(2),
            fee_sink,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            proposer: TEST_PROPOSER,
            fees_collected: TEST_PAYSET_FEE,
            payset: vec![stale_spend],
            genesis_hash: crate::apply::pool_fixtures::TEST_GENESIS_HASH,
            ..Block::default()
        };
        let err = apply_block_validating(&mut state, &block2_bad).unwrap_err();
        assert!(
            err.to_string().contains("should have been authorized by"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn check_authorizer_accepts_spend_declaring_correct_authorizer_after_rekey() {
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let new_auth = Address([5u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (receiver, 100_000), (fee_sink, 0)],
            fee_sink,
        );

        let mut rekey_stx = pay_txn(sender, sender, 0, 1_000);
        rekey_stx.txn.rekey_to = Some(new_auth);
        let block1 = Block {
            round: Round(1),
            fee_sink,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            proposer: TEST_PROPOSER,
            fees_collected: TEST_PAYSET_FEE,
            payset: vec![rekey_stx],
            genesis_hash: crate::apply::pool_fixtures::TEST_GENESIS_HASH,
            ..Block::default()
        };
        apply_block_validating(&mut state, &block1).expect("rekey should succeed");

        // Correctly declares the new authorizer -- must be accepted.
        let mut correct_spend = pay_txn(sender, receiver, 1_000, 1_000);
        correct_spend.auth_addr = Some(new_auth);
        let block2_good = Block {
            round: Round(2),
            fee_sink,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            proposer: TEST_PROPOSER,
            fees_collected: TEST_PAYSET_FEE,
            payset: vec![correct_spend],
            genesis_hash: crate::apply::pool_fixtures::TEST_GENESIS_HASH,
            ..Block::default()
        };
        apply_block_validating(&mut state, &block2_good)
            .expect("spend declaring the correct post-rekey authorizer should succeed");
    }

    // ── FirstValid/LastValid round liveness (issue #1152, ported from
    // go-algorand's `TestAlive`, `data/bookkeeping/block_test.go:1279`) ──
    //
    // go's `BlockHeader.Alive` is called at the per-txn apply site gated on
    // `eval.validate` (`ledger/eval/eval.go:1254-1258` for the real apply
    // path this mirrors). algod-rust's `ApplyMode::Replay` (used by
    // `apply_block_validating`, exercised here) and `ApplyMode::Execute`
    // dispatch through genuinely separate per-txn loops
    // (`apply_block_impl`'s Replay branch vs. `apply_group_transactions`),
    // so both need their own coverage -- a fix placed in only one would
    // leave the other silently unguarded.

    /// Builds a ledger whose `current_round` is `round - 1` (so `block`
    /// with `round: Round(round)` passes `apply_block_impl`'s round-
    /// monotonicity precheck) and applies a single `pay` from `sender` to
    /// `receiver` with the given `[first_valid, last_valid]` window,
    /// through the `ApplyMode::Replay`, `validate=true` path (matches
    /// `apply_block_validating`).
    fn apply_single_payment_at_round(
        round: u64,
        first_valid: u64,
        last_valid: u64,
    ) -> Result<(), AlgoError> {
        use crate::store_trait::LedgerStore;
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (receiver, 100_000), (fee_sink, 0)],
            fee_sink,
        );
        state.set_current_round(Round(round - 1));

        let mut stx = pay_txn(sender, receiver, 1_000, 1_000);
        stx.txn.first_valid = Round(first_valid);
        stx.txn.last_valid = Round(last_valid);
        let block = Block {
            round: Round(round),
            fee_sink,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            proposer: TEST_PROPOSER,
            fees_collected: TEST_PAYSET_FEE,
            payset: vec![stx],
            genesis_hash: crate::apply::pool_fixtures::TEST_GENESIS_HASH,
            ..Block::default()
        };
        apply_block_validating(&mut state, &block)
    }

    #[test]
    fn alive_during_lifetime_is_accepted() {
        // bh.Round = header.FirstValid + 1 in go's TestAlive.
        apply_single_payment_at_round(101, 100, 150)
            .expect("transaction should be alive during its lifetime");
    }

    #[test]
    fn alive_at_issuance_is_accepted() {
        // bh.Round = header.FirstValid in go's TestAlive.
        apply_single_payment_at_round(100, 100, 150)
            .expect("transaction should be alive at issuance (round == FirstValid)");
    }

    #[test]
    fn alive_at_expiry_is_accepted() {
        // bh.Round = header.LastValid in go's TestAlive.
        apply_single_payment_at_round(150, 100, 150)
            .expect("transaction should be alive at expiry (round == LastValid)");
    }

    #[test]
    fn premature_transaction_one_round_before_first_valid_is_rejected() {
        // bh.Round = header.FirstValid - 1 in go's TestAlive: go rejects
        // this as premature (`TxnDeadError{Early: true}`). Before this
        // fix, algod-rust's `ApplyMode::Replay` validate path had no code
        // checking FirstValid at all and would have accepted this txn.
        let err = apply_single_payment_at_round(99, 100, 150)
            .expect_err("premature transaction (round == FirstValid - 1) must be rejected");
        assert!(err.to_string().contains("dead"), "unexpected error: {err}");
    }

    #[test]
    fn expired_transaction_one_round_after_last_valid_is_rejected() {
        // bh.Round = header.LastValid + 1 in go's TestAlive.
        let err = apply_single_payment_at_round(151, 100, 150)
            .expect_err("expired transaction (round == LastValid + 1) must be rejected");
        assert!(err.to_string().contains("dead"), "unexpected error: {err}");
    }

    #[test]
    fn premature_transaction_rejected_in_execute_mode_too() {
        // Same boundary as `premature_transaction_one_round_before_first_valid_is_rejected`,
        // but through `ApplyMode::Execute`'s separate per-txn dispatch
        // (`apply_group_transactions`) rather than `ApplyMode::Replay`'s --
        // the two are independent code paths in algod-rust (unlike go,
        // where both real-apply call sites share the same `eval.go`
        // function), so this pins that the fix was not applied to only one
        // of them.
        use crate::store_trait::LedgerStore;
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (receiver, 100_000), (fee_sink, 0)],
            fee_sink,
        );
        state.set_current_round(Round(98));

        let mut stx = pay_txn(sender, receiver, 1_000, 1_000);
        stx.txn.first_valid = Round(100);
        stx.txn.last_valid = Round(150);
        let block = Block {
            round: Round(99),
            fee_sink,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![stx],
            ..Block::default()
        };
        let err = apply_block_impl(
            &mut state,
            &block,
            ApplyMode::Execute,
            true,
            None,
            None,
            None,
            None,
        )
        .expect_err("premature transaction must be rejected in Execute mode too");
        assert!(err.to_string().contains("dead"), "unexpected error: {err}");
    }

    #[test]
    fn liveness_check_skipped_outside_validate_mode() {
        // Replay (validate=false) must not enforce liveness at all -- an
        // already-certified block is trusted as-is, matching go's `if
        // eval.validate` gate (mirrors `check_authorizer_skipped_outside_validate_mode`
        // for the sibling authorizer check).
        use crate::store_trait::LedgerStore;
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (receiver, 100_000), (fee_sink, 0)],
            fee_sink,
        );
        state.set_current_round(Round(98));

        let mut stx = pay_txn(sender, receiver, 1_000, 1_000);
        stx.txn.first_valid = Round(100);
        stx.txn.last_valid = Round(150);
        let block = Block {
            round: Round(99),
            fee_sink,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![stx],
            ..Block::default()
        };
        apply_block(&mut state, &block).expect("replay (validate=false) must not enforce liveness");
    }

    #[test]
    fn check_authorizer_skipped_outside_validate_mode() {
        // Replay (validate=false) must not cross-check the authorizer at
        // all -- an already-certified block is trusted as-is, matching
        // go's `if eval.validate` gate.
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let new_auth = Address([5u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (receiver, 100_000), (fee_sink, 0)],
            fee_sink,
        );
        state.get_or_default_account_mut(&sender).auth_addr = Some(new_auth);

        // Does NOT declare auth_addr = new_auth, but validate=false via
        // plain `apply_block` (Replay mode, validate=false).
        let stale_spend = pay_txn(sender, receiver, 1_000, 1_000);
        let block = Block {
            round: Round(1),
            fee_sink,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![stale_spend],
            ..Block::default()
        };
        apply_block(&mut state, &block)
            .expect("replay (validate=false) must not enforce the authorizer check");
    }

    #[test]
    fn test_stpf_no_longer_unconditionally_accepted() {
        // Issue #626: a `stpf` transaction used to be an unconditional no-op
        // that accepted *any* state proof (forged or otherwise) with zero
        // cryptographic verification. It now goes through
        // `apply_stateproof::apply_state_proof`, which requires the ledger
        // to have a tracked `StateProofNext` round to check against -- a
        // bare `stpf` txn with no such context (no previous block header at
        // all) is correctly rejected, not silently accepted. See
        // `apply_stateproof::tests` for full round-matching/crypto coverage.
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "stpf".into();
        stx.txn.sender = sender;
        stx.txn.fee = 0;

        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(
            result.is_err(),
            "a state proof txn with no ledger context must not be silently accepted"
        );
        // Balance unchanged: state proof txns carry no fee/reward regardless.
        assert_eq!(state.get_account(&sender).unwrap().micro_algos, 1_000_000);
    }

    #[test]
    fn test_unknown_type_returns_error() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "bogus".into();
        stx.txn.sender = sender;
        stx.txn.fee = 2_000;

        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());
        // Balance unchanged — unknown type is rejected.
        assert_eq!(state.get_account(&sender).unwrap().micro_algos, 1_000_000);
    }

    #[test]
    fn test_keyreg_offline_debits_fee() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "keyreg".into();
        stx.txn.sender = sender;
        stx.txn.fee = 2_000;

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();
        assert_eq!(state.get_account(&sender).unwrap().micro_algos, 998_000);
        assert_eq!(state.get_account(&fee_sink).unwrap().micro_algos, 2_000);
        assert_eq!(
            state.get_account(&sender).unwrap().status,
            AccountStatus::Offline,
        );
    }

    #[test]
    fn test_non_pay_min_balance_check() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        // Sender at exactly min_balance (100_000). Fee of 1_000 drops below.
        let mut state = make_state_with_accounts(&[(sender, 100_000), (fee_sink, 0)], fee_sink);
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "keyreg".into();
        stx.txn.sender = sender;
        stx.txn.fee = 1_000;

        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());
        // Verify rollback — sender balance unchanged.
        assert_eq!(state.get_account(&sender).unwrap().micro_algos, 100_000);
    }

    /// Issue #2116 fixture: an offline account of 64 Algos and an online one
    /// of 400 Algos (464 reward units), a not-participating pool and fee
    /// sink, at rewards level 0 and round 0.
    fn issue_2116_state(pool_balance: u64) -> (LedgerState, Address, Address, Address) {
        let offline = Address([0x21; 32]);
        let online = Address([0x22; 32]);
        let fee_sink = Address([0x23; 32]);
        let pool = Address([0x24; 32]);
        let mut state = LedgerState::new();
        state.fee_sink = fee_sink;
        state.rewards_pool = pool;
        let acct = |micro_algos, status| algo_types::AccountData {
            micro_algos,
            status,
            ..algo_types::AccountData::default()
        };
        state
            .accounts
            .insert(offline, acct(64_000_000, AccountStatus::Offline));
        state
            .accounts
            .insert(online, acct(400_000_000, AccountStatus::Online));
        state
            .accounts
            .insert(fee_sink, acct(1_000_000, AccountStatus::NotParticipating));
        state
            .accounts
            .insert(pool, acct(pool_balance, AccountStatus::NotParticipating));
        (state, offline, online, pool)
    }

    fn issue_2116_block(round: u64, rewards_level: u64, state: &LedgerState) -> Block {
        Block {
            round: Round(round),
            rewards_level,
            fee_sink: state.fee_sink,
            rewards_pool: state.rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            ..Block::default()
        }
    }

    /// Every µAlgo, pending rewards included: rewards only move between the
    /// pool and the accounts, so this never changes.
    fn issue_2116_money(state: &LedgerState) -> u64 {
        let t = crate::store_trait::LedgerStore::account_totals(state);
        t.online.money + t.offline.money + t.not_participating.money
    }

    /// Issue #2116, go `StartEvaluator` (`ledger/eval/eval.go` L826-L860): a
    /// block that raises the rewards level withdraws
    /// `prevTotals.RewardUnits() * (level - prevLevel)` from the pool before
    /// any transaction, even when nobody claims anything, and the
    /// not-participating totals drop by it.
    #[test]
    fn issue_2116_block_start_withdraws_accrued_rewards_from_the_pool() {
        let (mut state, offline, online, pool) = issue_2116_state(100_000_000_000);
        let money = issue_2116_money(&state);
        let notpart = crate::store_trait::LedgerStore::account_totals(&state)
            .not_participating
            .money;
        {
            let b = issue_2116_block(1, 3, &state);
            apply_block(&mut state, &b)
        }
        .unwrap();
        // 464 reward units * 3 levels.
        assert_eq!(
            state.get_account(&pool).unwrap().micro_algos,
            100_000_000_000 - 1_392
        );
        let t = crate::store_trait::LedgerStore::account_totals(&state);
        assert_eq!(t.not_participating.money, notpart - 1_392);
        assert_eq!(t.online.money, 400_000_000 + 1_200);
        assert_eq!(t.offline.money, 64_000_000 + 192);
        assert_eq!(issue_2116_money(&state), money, "no µAlgo is minted");
        // Nobody claimed: the accounts' stored balances are unchanged.
        assert_eq!(state.get_account(&offline).unwrap().micro_algos, 64_000_000);
        assert_eq!(state.get_account(&online).unwrap().micro_algos, 400_000_000);
    }

    /// Issue #2116: a claim in a later block moves only the claimant's
    /// balance; the pool pays each level once, at the block start.
    #[test]
    fn issue_2116_later_claims_do_not_debit_the_pool_again() {
        let (mut state, offline, online, pool) = issue_2116_state(100_000_000_000);
        let money = issue_2116_money(&state);
        {
            let b = issue_2116_block(1, 1, &state);
            apply_block(&mut state, &b)
        }
        .unwrap();
        let mut b2 = issue_2116_block(2, 2, &state);
        b2.payset = vec![pay_txn(offline, online, 1_000_000, 1_000)];
        apply_block(&mut state, &b2).unwrap();
        // Two blocks, one level each, 464 units: 928 µAlgos, and nothing for
        // the offline account's claim of its 2 * 64 pending µAlgos.
        assert_eq!(
            state.get_account(&pool).unwrap().micro_algos,
            100_000_000_000 - 928
        );
        let o = state.get_account(&offline).unwrap();
        assert_eq!(o.rewarded_micro_algos, 128);
        assert_eq!(o.rewards_base, 2);
        assert_eq!(issue_2116_money(&state), money, "no µAlgo is minted");
    }

    /// Issue #2116: go fails the block when the pool cannot pay the
    /// withdrawal ("overflowed subtracting reward unit") and leaves the state
    /// as it was.
    #[test]
    fn issue_2116_pool_that_cannot_cover_the_withdrawal_fails_the_block() {
        let (mut state, _, _, pool) = issue_2116_state(1_000);
        let err = {
            let b = issue_2116_block(1, 3, &state);
            apply_block(&mut state, &b)
        }
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("overflowed subtracting reward unit for block 1"),
            "{err}"
        );
        assert_eq!(state.get_account(&pool).unwrap().micro_algos, 1_000);
        assert_eq!(state.rewards_level, 0);
        assert_eq!(state.current_round, Round(0));
    }

    /// Issue #2116: "ensure that we have at least MinBalance after
    /// withdrawing rewards": a pool left below `MinBalance` fails the block,
    /// with or without a withdrawal.
    #[test]
    fn issue_2116_pool_below_min_balance_after_the_withdrawal_fails_the_block() {
        // 100_000 MinBalance + 1_392 withdrawal - 1.
        let (mut state, _, _, pool) = issue_2116_state(101_391);
        let err = {
            let b = issue_2116_block(1, 3, &state);
            apply_block(&mut state, &b)
        }
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("overflowed subtracting rewards for block 1"),
            "{err}"
        );
        assert_eq!(state.get_account(&pool).unwrap().micro_algos, 101_391);
        // Exactly MinBalance left is fine.
        let (mut state, _, _, pool) = issue_2116_state(101_392);
        {
            let b = issue_2116_block(1, 3, &state);
            apply_block(&mut state, &b)
        }
        .unwrap();
        assert_eq!(state.get_account(&pool).unwrap().micro_algos, 100_000);
        // No withdrawal at all still needs the pool at MinBalance.
        let (mut state, _, _, _) = issue_2116_state(99_999);
        assert!({
            let b = issue_2116_block(1, 0, &state);
            apply_block(&mut state, &b)
        }
        .is_err());
    }

    /// Issue #2116: a rewards level that goes down fails like go's
    /// `ot.Sub` overflow.
    #[test]
    fn issue_2116_decreasing_rewards_level_fails_the_block() {
        let (mut state, _, _, _) = issue_2116_state(100_000_000_000);
        state.rewards_level = 5;
        let err = {
            let b = issue_2116_block(1, 4, &state);
            apply_block(&mut state, &b)
        }
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("overflowed subtracting rewards(4, 5) levels for block 1"),
            "{err}"
        );
    }

    /// Issue #2116, go `workaroundOverspentRewards`: on testnet only, at
    /// rounds 1499995 and 2926564, 20,000 Algos move from the testnet bank
    /// to the pool before the withdrawal.
    #[test]
    fn issue_2116_testnet_overspent_rewards_workaround() {
        let bank = Address(TESTNET_BANK_ADDRESS);
        for (genesis, round, moved) in [
            (TESTNET_GENESIS_HASH, 1_499_995u64, true),
            (TESTNET_GENESIS_HASH, 2_926_564, true),
            (TESTNET_GENESIS_HASH, 1_499_996, false),
            ([7u8; 32], 1_499_995, false),
        ] {
            let (mut state, _, _, pool) = issue_2116_state(1_000_000);
            state.current_round = Round(round - 1);
            state.accounts.insert(
                bank,
                algo_types::AccountData {
                    micro_algos: 30_000_000_000,
                    status: AccountStatus::NotParticipating,
                    ..algo_types::AccountData::default()
                },
            );
            let mut b = issue_2116_block(round, 0, &state);
            b.genesis_hash = genesis;
            state.genesis_hash = genesis;
            apply_block(&mut state, &b).unwrap();
            let shift = if moved { 20_000_000_000 } else { 0 };
            assert_eq!(
                state.get_account(&bank).unwrap().micro_algos,
                30_000_000_000 - shift,
                "round {round}"
            );
            assert_eq!(
                state.get_account(&pool).unwrap().micro_algos,
                1_000_000 + shift,
                "round {round}"
            );
        }
    }

    /// Issue #2105 review: the devmode (no payout check) apply keeps the
    /// shadow-execute path, through the one helper every follow / catchup
    /// call site uses.
    #[test]
    fn devmode_apply_still_runs_the_shadow_execute_path() {
        use crate::shadow_execute::test_hooks::shadow_entries;
        let (mut state, _, _, _) = issue_2116_state(100_000_000_000);
        // A V41 block without a proposer, as a go devmode chain makes.
        let b = issue_2116_block(1, 0, &state);
        let before = shadow_entries();
        apply_block_executing_app_calls_with(&mut state, &b, false, true).unwrap();
        assert_eq!(shadow_entries(), before + 1, "shadow path not taken");

        let (mut state, _, _, _) = issue_2116_state(100_000_000_000);
        let before = shadow_entries();
        apply_block_executing_app_calls_with(&mut state, &b, false, false).unwrap();
        assert_eq!(shadow_entries(), before, "no shadow when it is off");

        let (mut state, _, _, _) = issue_2116_state(100_000_000_000);
        let err = apply_block_executing_app_calls_with(&mut state, &b, true, false).unwrap_err();
        assert!(err.to_string().contains("proposer missing"), "{err}");
    }

    /// Issue #2116 review: a block that fails in the end-of-block epilogue
    /// (here go's `validateForPayouts`: a V41 block without a proposer) after
    /// the block-start withdrawal must leave the pool and the rewards state
    /// as they were, so a retry does not withdraw twice.
    #[test]
    fn issue_2116_end_of_block_failure_restores_the_pool_withdrawal() {
        let (mut state, _, _, pool) = issue_2116_state(100_000_000_000);
        let b = issue_2116_block(1, 3, &state);
        for _ in 0..2 {
            let err = apply_block_checking_payouts(&mut state, &b, ApplyMode::Replay).unwrap_err();
            assert!(
                err.to_string().contains("proposer missing"),
                "unexpected: {err}"
            );
            assert_eq!(
                state.get_account(&pool).unwrap().micro_algos,
                100_000_000_000
            );
            assert_eq!(state.rewards_level, 0);
        }
    }

    /// Issue #2116 review: the withdrawal also writes the pool when only its
    /// own pending rewards are applied (go `Get(pool, true)` + `Put`), e.g. an
    /// offline pool whose rewards base is behind while the level does not
    /// move. A payset failure must restore that write too.
    #[test]
    fn issue_2116_payset_failure_restores_a_pool_updated_only_by_its_own_rewards() {
        let (mut state, offline, online, pool) = issue_2116_state(100_000_000_000);
        state.rewards_level = 5;
        state.accounts.get_mut(&pool).unwrap().status = AccountStatus::Offline;
        let before = state.get_account(&pool).unwrap().clone();
        let mut b = issue_2116_block(1, 5, &state);
        // Overspends: the payset fails after the block-start pool update.
        b.payset = vec![pay_txn(offline, online, 1_000_000_000, 1_000)];
        assert!(apply_block(&mut state, &b).is_err());
        assert_eq!(state.get_account(&pool).unwrap(), &before);
    }

    /// Issue #2116 review: go's `workaroundOverspentRewards` checks the
    /// ledger's genesis hash (`eval.genesisHash`), not the block header's.
    #[test]
    fn issue_2116_testnet_workaround_uses_the_ledger_genesis_hash() {
        let bank = Address(TESTNET_BANK_ADDRESS);
        let (mut state, _, _, pool) = issue_2116_state(1_000_000);
        state.genesis_hash = TESTNET_GENESIS_HASH;
        state.current_round = Round(1_499_994);
        state.accounts.insert(
            bank,
            algo_types::AccountData {
                micro_algos: 30_000_000_000,
                status: AccountStatus::NotParticipating,
                ..algo_types::AccountData::default()
            },
        );
        // A header without its genesis hash does not skip the hotfix.
        let b = issue_2116_block(1_499_995, 0, &state);
        assert_eq!(b.genesis_hash, [0u8; 32]);
        apply_block(&mut state, &b).unwrap();
        assert_eq!(
            state.get_account(&pool).unwrap().micro_algos,
            1_000_000 + 20_000_000_000
        );
    }

    /// Issue #2116 review: at a testnet hotfix round the per-round state
    /// delta carries the bank, whose balance the hotfix changes (go's delta
    /// holds every account the cow touched).
    #[test]
    fn issue_2116_testnet_workaround_bank_is_in_the_state_delta() {
        let bank = Address(TESTNET_BANK_ADDRESS);
        let (mut state, _, _, pool) = issue_2116_state(1_000_000);
        state.genesis_hash = TESTNET_GENESIS_HASH;
        state.current_round = Round(2_926_563);
        state.accounts.insert(
            bank,
            algo_types::AccountData {
                micro_algos: 30_000_000_000,
                status: AccountStatus::NotParticipating,
                ..algo_types::AccountData::default()
            },
        );
        let mut b = issue_2116_block(2_926_564, 0, &state);
        b.genesis_hash = TESTNET_GENESIS_HASH;
        let delta = apply_block_with_delta(&mut state, &b).unwrap();
        let rec = delta
            .accts
            .accts
            .iter()
            .find(|r| r.addr == bank)
            .expect("bank in the state delta");
        assert_eq!(rec.addr, bank);
        assert!(delta.accts.accts.iter().any(|r| r.addr == pool));
    }

    /// Issue #2116: claiming pending rewards inside a transaction (go
    /// `WithUpdatedRewards` in `roundCowState.Move`) only moves the claiming
    /// account's own balance and rewards base. The pool paid for those
    /// rewards when the block started (`withdraw_block_rewards`), so the claim
    /// must not debit it a second time.
    #[test]
    fn test_reward_claim_does_not_debit_the_pool() {
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let rewards_pool = Address([4u8; 32]);

        let mut state = make_state_with_accounts(
            &[
                (sender, 5_000_000),
                (receiver, 100_000),
                (fee_sink, 0),
                (rewards_pool, 10_000_000),
            ],
            fee_sink,
        );
        state.rewards_pool = rewards_pool;

        let ctx = ApplyContext::new_replay(10, fee_sink, 1);
        let stx = pay_txn(sender, receiver, 1_000, 1_000);

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        // Sender had 5 Algos = 5 reward units. Pending = (10 - 0) * 5 = 50,
        // claimed by the sender; the pool is untouched by the claim.
        let s = state.get_account(&sender).unwrap();
        assert_eq!(s.rewarded_micro_algos, 50);
        assert_eq!(s.micro_algos, 5_000_000 + 50 - 1_000 - 1_000);
        assert_eq!(
            state.get_account(&rewards_pool).unwrap().micro_algos,
            10_000_000
        );
    }

    #[test]
    fn test_error_rollback_with_rewards() {
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let rewards_pool = Address([4u8; 32]);

        let mut state = make_state_with_accounts(
            &[
                (sender, 5_000_000),
                (receiver, 0),
                (fee_sink, 0),
                (rewards_pool, 10_000_000),
            ],
            fee_sink,
        );
        state.rewards_pool = rewards_pool;

        let ctx = ApplyContext::new_replay(10, fee_sink, 1);
        // Sender has 5M but tries to send 10M — will fail.
        // Rewards would have been applied (50) bumping to 5_000_050, still < 10M.
        let stx = pay_txn(sender, receiver, 10_000_000, 1_000);

        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());

        // Verify full rollback — sender balance and rewards_base unchanged.
        let acct = state.get_account(&sender).unwrap();
        assert_eq!(acct.micro_algos, 5_000_000);
        assert_eq!(acct.rewards_base, 0);
        assert_eq!(acct.rewarded_micro_algos, 0);

        // Rewards pool should NOT have been debited.
        assert_eq!(
            state.get_account(&rewards_pool).unwrap().micro_algos,
            10_000_000
        );
    }

    #[test]
    fn test_fee_sink_rolled_back_on_close_failure() {
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let close_to = Address([4u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 1_000_000), (fee_sink, 100)], fee_sink);
        state
            .get_or_default_account_mut(&sender)
            .total_assets_opted_in = 1;

        let ctx = ApplyContext::new_replay(0, fee_sink, 1);
        let mut stx = pay_txn(sender, receiver, 0, 1_000);
        stx.txn.close_remainder_to = close_to;

        // This fails because sender has opted-in assets.
        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());

        // Fee sink should be rolled back — fee was credited by apply_fee
        // but the close check failed in apply_pay, so the whole transaction is reverted.
        assert_eq!(state.get_account(&fee_sink).unwrap().micro_algos, 100);
        assert_eq!(state.get_account(&sender).unwrap().micro_algos, 1_000_000);
    }

    // -----------------------------------------------------------------------
    // Asset Config (acfg) tests
    // -----------------------------------------------------------------------

    /// Helper: build an acfg create transaction.
    fn acfg_create_txn(sender: Address, fee: u64, params: AssetParams) -> SignedTransaction {
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "acfg".into();
        stx.txn.sender = sender;
        stx.txn.fee = fee;
        stx.txn.config_asset = 0; // 0 = create
        stx.txn.asset_params = Some(params);
        stx
    }

    /// Helper: create an asset in state and return the asset_id.
    ///
    /// Sets `ctx.txn_counter` to `asset_id - 1` so that `apply_acfg` computes
    /// `txn_counter + 1 == asset_id`. After `apply_transaction` the counter
    /// will be incremented by the dispatch epilogue.
    fn create_asset_in_state(
        state: &mut LedgerState,
        ctx: &ApplyContext,
        creator: Address,
        asset_id: u64,
        params: AssetParams,
    ) {
        // Set counter so txn_counter + 1 == asset_id inside apply_acfg.
        ctx.txn_counter.set(asset_id - 1);
        let stx = acfg_create_txn(creator, 1_000, params);
        apply_transaction(state, &stx, ctx, 0).unwrap();
    }

    /// Issue #1654 (live mainnet, asset 3727639599): when replaying a block,
    /// the asset id created by an acfg must be the one the block recorded
    /// (`caid`), not `ctx.txn_counter + 1`. For an inner create the counter
    /// has not yet been advanced past the enclosing app call, so deriving it
    /// is off by one and a later destroy of the real id found no asset.
    #[test]
    fn replay_acfg_create_uses_block_recorded_asset_id() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut state = make_state_with_accounts(&[(sender, 10_000_000), (fee_sink, 0)], fee_sink);
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);
        ctx.txn_counter.set(100);

        let mut stx = acfg_create_txn(sender, 1_000, AssetParams::default());
        stx.apply_data_config_asset = 102;
        apply_transaction(&mut state, &stx, &ctx, 1).unwrap();

        assert!(state.get_asset_params(102).is_some(), "recorded id used");
        assert!(state.get_asset_params(101).is_none(), "no derived id");
    }

    /// Issue #1654: a referenced-but-never-written account must not be
    /// materialised (as a zero-balance `update_round` stub) by a transaction
    /// that merely touches it in its account list.
    #[test]
    fn referenced_nonexistent_account_is_not_created_by_update_round_stamp() {
        let sender = Address([1u8; 32]);
        let other = Address([2u8; 32]);
        let ghost = Address([9u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut state = make_state_with_accounts(
            &[(sender, 900_000), (other, 500_000), (fee_sink, 0)],
            fee_sink,
        );
        let ctx = apply_context_for_version(fee_sink, 5, algo_types::consensus::CONSENSUS_V34);
        // Zero-amount pay to `ghost` that also closes the sender out to
        // `other`: `ghost` is only referenced, nothing writes it.
        let mut pay = pay_txn(sender, ghost, 0, 1_000);
        pay.txn.close_remainder_to = other;
        apply_transaction(&mut state, &pay, &ctx, 0).unwrap();
        assert!(
            state.get_account(&ghost).is_none(),
            "an account nothing wrote must not be created"
        );
    }

    /// Issue #1654 (live mainnet block 65561121): repeated zero-fee,
    /// zero-amount self-payments from a non-existent account must all apply
    /// and leave the account non-existent.
    #[test]
    fn unfunded_zero_fee_self_payments_do_not_materialise_the_account() {
        let ghost = Address([9u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut state = make_state_with_accounts(&[(fee_sink, 0)], fee_sink);
        let mut ctx = apply_context_for_version(fee_sink, 5, algo_types::consensus::CONSENSUS_V34);
        ctx.rewards_level = 12_345;
        for _ in 0..3 {
            apply_transaction(&mut state, &pay_txn(ghost, ghost, 0, 0), &ctx, 0)
                .expect("zero-fee zero-amount self payment from an unfunded sender");
        }
        assert!(state.get_account(&ghost).is_none());
    }

    /// Issue #1654 (live mainnet block 65582745): an asset opt-out whose
    /// close-to is an account that does not exist must not materialise it.
    #[test]
    fn axfer_close_to_nonexistent_account_does_not_create_it() {
        let creator = Address([1u8; 32]);
        let holder = Address([2u8; 32]);
        let ghost = Address([9u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut state = make_state_with_accounts(
            &[(creator, 900_000), (holder, 900_000), (fee_sink, 0)],
            fee_sink,
        );
        let ctx = apply_context_for_version(fee_sink, 5, algo_types::consensus::CONSENSUS_V34);
        create_asset_in_state(&mut state, &ctx, creator, 7, AssetParams::default());

        let axfer = |close_to: Option<Address>| {
            let mut stx = SignedTransaction::default();
            stx.txn.txn_type = "axfer".into();
            stx.txn.sender = holder;
            stx.txn.fee = 1_000;
            stx.txn.xaid = 7;
            stx.txn.asset_receiver = Some(holder);
            stx.txn.asset_close_to = close_to;
            stx
        };
        apply_transaction(&mut state, &axfer(None), &ctx, 0).unwrap(); // opt in
        apply_transaction(&mut state, &axfer(Some(ghost)), &ctx, 0).unwrap(); // opt out
        assert!(state.get_account(&ghost).is_none());
    }

    /// Issue #1669 (live mainnet block 65668288): an asset opt-out whose
    /// close-to is a previously zeroed account (an app account that was
    /// deleted earlier) must leave that account zeroed. go never writes the
    /// close-to account for a zero-unit close, and its minimum-balance check
    /// skips zeroed accounts; stamping `update_round` onto it at depth 0
    /// turned it into a non-default balance-0 record that was rejected.
    #[test]
    fn axfer_close_to_zeroed_account_leaves_it_zeroed() {
        let creator = Address([1u8; 32]);
        let holder = Address([2u8; 32]);
        let zeroed = Address([9u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut state = make_state_with_accounts(
            &[(creator, 900_000), (holder, 900_000), (fee_sink, 0)],
            fee_sink,
        );
        let ctx = apply_context_for_version(fee_sink, 5, algo_types::consensus::CONSENSUS_V41);
        create_asset_in_state(&mut state, &ctx, creator, 7, AssetParams::default());
        crate::store_trait::LedgerStore::set_account(
            &mut state,
            &zeroed,
            algo_types::AccountData::default(),
        );

        let axfer = |close_to: Option<Address>| {
            let mut stx = SignedTransaction::default();
            stx.txn.txn_type = "axfer".into();
            stx.txn.sender = holder;
            stx.txn.fee = 1_000;
            stx.txn.xaid = 7;
            stx.txn.asset_receiver = Some(holder);
            stx.txn.asset_close_to = close_to;
            stx
        };
        apply_transaction(&mut state, &axfer(None), &ctx, 0).unwrap(); // opt in
        apply_transaction(&mut state, &axfer(Some(zeroed)), &ctx, 0).unwrap(); // opt out
        let after = state.get_account(&zeroed).cloned().unwrap_or_default();
        assert_eq!(after, algo_types::AccountData::default(), "{after:?}");
    }

    /// Issue #1654 (live mainnet block 65596480): closing out a *frozen*
    /// holding that holds zero units must succeed (go's `takeOut` returns
    /// early on a zero amount).
    #[test]
    fn axfer_close_out_of_frozen_zero_holding_succeeds() {
        let creator = Address([1u8; 32]);
        let holder = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut state = make_state_with_accounts(
            &[(creator, 900_000), (holder, 900_000), (fee_sink, 0)],
            fee_sink,
        );
        let ctx = apply_context_for_version(fee_sink, 5, algo_types::consensus::CONSENSUS_V34);
        create_asset_in_state(&mut state, &ctx, creator, 7, AssetParams::default());

        let mut optin = SignedTransaction::default();
        optin.txn.txn_type = "axfer".into();
        optin.txn.sender = holder;
        optin.txn.fee = 1_000;
        optin.txn.xaid = 7;
        optin.txn.asset_receiver = Some(holder);
        apply_transaction(&mut state, &optin, &ctx, 0).unwrap();
        crate::store_trait::LedgerStore::set_asset_holding(
            &mut state,
            &holder,
            7,
            AssetHolding {
                amount: 0,
                frozen: true,
            },
        );

        let mut close = optin.clone();
        close.txn.asset_close_to = Some(Address([9u8; 32]));
        apply_transaction(&mut state, &close, &ctx, 0)
            .expect("a frozen holding with zero units can be closed out");
        assert!(state.get_asset_holding(&holder, 7).is_none());
    }

    #[test]
    fn test_acfg_create() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 10_000_000), (fee_sink, 0)], fee_sink);
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let params = AssetParams {
            total: 1_000_000,
            decimals: 6,
            default_frozen: false,
            unit_name: b"TST".to_vec(),
            asset_name: b"Test Asset".to_vec(),
            manager: Some(sender),
            reserve: Some(sender),
            freeze: Some(sender),
            clawback: Some(sender),
            ..Default::default()
        };
        // Set txn_counter so txn_counter + 1 == 42.
        ctx.txn_counter.set(41);
        let stx = acfg_create_txn(sender, 1_000, params.clone());
        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        // Verify asset params record.
        let record = state.get_asset_params(42).unwrap();
        assert_eq!(record.creator, sender);
        assert_eq!(record.params.total, 1_000_000);
        assert_eq!(record.params.decimals, 6);
        assert_eq!(record.params.unit_name, b"TST");

        // Creator holds full supply.
        let holding = state.get_asset_holding(&sender, 42).unwrap();
        assert_eq!(holding.amount, 1_000_000);
        assert!(!holding.frozen);

        // Account counters incremented.
        let acct = state.get_account(&sender).unwrap();
        assert_eq!(acct.total_created_assets, 1);
        assert_eq!(acct.total_assets_opted_in, 1);

        // Fee deducted.
        assert_eq!(acct.micro_algos, 10_000_000 - 1_000);
    }

    #[test]
    fn test_acfg_create_default_frozen() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 10_000_000), (fee_sink, 0)], fee_sink);
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let params = AssetParams {
            total: 500,
            default_frozen: true,
            manager: Some(sender),
            ..Default::default()
        };
        // Set txn_counter so txn_counter + 1 == 50.
        ctx.txn_counter.set(49);
        let stx = acfg_create_txn(sender, 1_000, params);
        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        // Per Go semantics, creator holding is always unfrozen on create
        // (the implementation sets frozen: false for the creator).
        let holding = state.get_asset_holding(&sender, 50).unwrap();
        assert_eq!(holding.amount, 500);
        assert!(!holding.frozen);
    }

    /// go-algorand `ledger/apply/asset.go` `AssetConfig`'s create branch:
    /// `if maxAssetsPerAccount > 0 && totalAssets >= uint64(maxAssetsPerAccount)`
    /// rejects creating a new asset once the sender already holds/created
    /// `MaxAssetsPerAccount` assets. Pre-v32 (e.g. V31) the cap is 1000;
    /// from v32 on it's 0 (unlimited). Issue #1262: `max_assets_per_account`
    /// was ported onto `ConsensusParams` but never consulted by `apply_acfg`.
    #[test]
    fn test_acfg_create_rejects_at_max_assets_per_account_cap_pre_v32() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 10_000_000), (fee_sink, 0)], fee_sink);
        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V31,
        )
        .expect("V31 params");
        assert_eq!(consensus.max_assets_per_account, 1000);

        // Seed the sender as already holding exactly the cap.
        state
            .get_or_default_account_mut(&sender)
            .total_assets_opted_in = 1000;

        let params = AssetParams {
            total: 1,
            manager: Some(sender),
            ..Default::default()
        };
        let txn = algo_types::Transaction {
            txn_type: "acfg".into(),
            sender,
            config_asset: 0,
            asset_params: Some(params),
            ..Default::default()
        };
        let err = apply_acfg(&mut state, &txn, 1000, &consensus).unwrap_err();
        assert!(
            format!("{err}").contains("too many assets"),
            "expected a too-many-assets rejection, got: {err}"
        );
    }

    /// Same cap, one below the boundary: creation must succeed.
    #[test]
    fn test_acfg_create_succeeds_below_max_assets_per_account_cap_pre_v32() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 10_000_000), (fee_sink, 0)], fee_sink);
        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V31,
        )
        .expect("V31 params");

        state
            .get_or_default_account_mut(&sender)
            .total_assets_opted_in = 999;

        let params = AssetParams {
            total: 1,
            manager: Some(sender),
            ..Default::default()
        };
        let txn = algo_types::Transaction {
            txn_type: "acfg".into(),
            sender,
            config_asset: 0,
            asset_params: Some(params),
            ..Default::default()
        };
        let ad = apply_acfg(&mut state, &txn, 1000, &consensus).unwrap();
        assert_eq!(ad.config_asset, 1001);
    }

    /// Current-protocol (v32+) sanity check: the cap is 0/unlimited, so the
    /// same seeded-at-1000 scenario must NOT be rejected.
    #[test]
    fn test_acfg_create_unlimited_at_current_protocol() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 10_000_000), (fee_sink, 0)], fee_sink);
        let consensus = ConsensusParams::default();
        assert_eq!(consensus.max_assets_per_account, 0);

        state
            .get_or_default_account_mut(&sender)
            .total_assets_opted_in = 1000;

        let params = AssetParams {
            total: 1,
            manager: Some(sender),
            ..Default::default()
        };
        let txn = algo_types::Transaction {
            txn_type: "acfg".into(),
            sender,
            config_asset: 0,
            asset_params: Some(params),
            ..Default::default()
        };
        apply_acfg(&mut state, &txn, 1000, &consensus).unwrap();
    }

    #[test]
    fn test_acfg_destroy() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 10_000_000), (fee_sink, 0)], fee_sink);
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        // Create asset first.
        let params = AssetParams {
            total: 1_000,
            manager: Some(sender),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, sender, 42, params);

        // Destroy: config_asset = existing ID, asset_params = default (empty).
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "acfg".into();
        stx.txn.sender = sender;
        stx.txn.fee = 1_000;
        stx.txn.config_asset = 42;
        // No asset_params means destroy.

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        // Params and holding removed.
        assert!(state.get_asset_params(42).is_none());
        assert!(state.get_asset_holding(&sender, 42).is_none());

        // Counters decremented.
        let acct = state.get_account(&sender).unwrap();
        assert_eq!(acct.total_created_assets, 0);
        assert_eq!(acct.total_assets_opted_in, 0);
    }

    #[test]
    fn test_acfg_destroy_not_full_supply_fails() {
        let sender = Address([1u8; 32]);
        let other = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[(sender, 10_000_000), (other, 10_000_000), (fee_sink, 0)],
            fee_sink,
        );
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        // Create asset with total=1000.
        let params = AssetParams {
            total: 1_000,
            manager: Some(sender),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, sender, 42, params);

        // Opt-in other and transfer some supply.
        state.asset_holdings.insert(
            (other, 42),
            AssetHolding {
                amount: 0,
                frozen: false,
            },
        );
        state
            .get_or_default_account_mut(&other)
            .total_assets_opted_in += 1;

        // Manually move 100 units from creator to other.
        state.asset_holdings.get_mut(&(sender, 42)).unwrap().amount = 900;
        state.asset_holdings.get_mut(&(other, 42)).unwrap().amount = 100;

        // Attempt destroy — should fail because creator doesn't hold full supply.
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "acfg".into();
        stx.txn.sender = sender;
        stx.txn.fee = 1_000;
        stx.txn.config_asset = 42;

        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("total supply"));
    }

    #[test]
    fn test_acfg_reconfig() {
        let sender = Address([1u8; 32]);
        let new_manager = Address([5u8; 32]);
        let new_reserve = Address([6u8; 32]);
        let new_freeze = Address([7u8; 32]);
        let new_clawback = Address([8u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 10_000_000), (fee_sink, 0)], fee_sink);
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let params = AssetParams {
            total: 1_000,
            manager: Some(sender),
            reserve: Some(sender),
            freeze: Some(sender),
            clawback: Some(sender),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, sender, 42, params);

        // Reconfigure: change all role addresses.
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "acfg".into();
        stx.txn.sender = sender;
        stx.txn.fee = 1_000;
        stx.txn.config_asset = 42;
        stx.txn.asset_params = Some(AssetParams {
            manager: Some(new_manager),
            reserve: Some(new_reserve),
            freeze: Some(new_freeze),
            clawback: Some(new_clawback),
            ..Default::default()
        });

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        let record = state.get_asset_params(42).unwrap();
        assert_eq!(record.params.manager, Some(new_manager));
        assert_eq!(record.params.reserve, Some(new_reserve));
        assert_eq!(record.params.freeze, Some(new_freeze));
        assert_eq!(record.params.clawback, Some(new_clawback));
        // Total should be unchanged.
        assert_eq!(record.params.total, 1_000);
    }

    #[test]
    fn test_acfg_reconfig_unauthorized() {
        let creator = Address([1u8; 32]);
        let attacker = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[(creator, 10_000_000), (attacker, 10_000_000), (fee_sink, 0)],
            fee_sink,
        );
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let params = AssetParams {
            total: 1_000,
            manager: Some(creator),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, creator, 42, params);

        // Attacker tries to reconfigure.
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "acfg".into();
        stx.txn.sender = attacker;
        stx.txn.fee = 1_000;
        stx.txn.config_asset = 42;
        stx.txn.asset_params = Some(AssetParams {
            manager: Some(attacker),
            ..Default::default()
        });

        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("not the manager"));
    }

    #[test]
    fn test_acfg_reconfig_cleared_role_locked() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 10_000_000), (fee_sink, 0)], fee_sink);
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let params = AssetParams {
            total: 1_000,
            manager: Some(sender),
            reserve: Some(sender),
            freeze: Some(sender),
            clawback: Some(sender),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, sender, 42, params);

        // Clear the manager (set to zero address).
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "acfg".into();
        stx.txn.sender = sender;
        stx.txn.fee = 1_000;
        stx.txn.config_asset = 42;
        stx.txn.asset_params = Some(AssetParams {
            manager: Some(Address::ZERO),
            reserve: Some(sender),
            freeze: Some(sender),
            clawback: Some(sender),
            ..Default::default()
        });

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        // Now manager is zero — any further reconfig should fail.
        let mut stx2 = SignedTransaction::default();
        stx2.txn.txn_type = "acfg".into();
        stx2.txn.sender = sender;
        stx2.txn.fee = 1_000;
        stx2.txn.config_asset = 42;
        stx2.txn.asset_params = Some(AssetParams {
            manager: Some(sender),
            ..Default::default()
        });

        let result = apply_transaction(&mut state, &stx2, &ctx, 0);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("not the manager"));
    }

    // -----------------------------------------------------------------------
    // Inner acfg reconfig: P1-2 — unset fields must not clear existing roles
    // -----------------------------------------------------------------------

    #[test]
    fn p1_2_inner_acfg_reconfig_preserves_unset_roles() {
        // Create an asset with all four role addresses set.
        // Then do an inner acfg reconfig that only sets the manager field.
        // The reserve, freeze, and clawback should remain unchanged.
        let creator = Address([1u8; 32]);
        let new_manager = Address([5u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(creator, 10_000_000), (fee_sink, 0)], fee_sink);
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let original_params = AssetParams {
            total: 1_000,
            manager: Some(creator),
            reserve: Some(Address([10u8; 32])),
            freeze: Some(Address([11u8; 32])),
            clawback: Some(Address([12u8; 32])),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, creator, 42, original_params.clone());

        // Build an inner acfg transaction that ONLY sets the manager field.
        // Other role fields are None (not set via itxn_field).
        let inner_txn = algo_types::Transaction {
            txn_type: "acfg".into(),
            sender: creator,
            config_asset: 42,
            asset_params: Some(AssetParams {
                manager: Some(new_manager),
                // reserve, freeze, clawback are None (not set by itxn_field)
                ..Default::default()
            }),
            ..Default::default()
        };

        let _ad = apply_acfg(&mut state, &inner_txn, 100, &ctx.consensus).unwrap();

        let record = state.get_asset_params(42).unwrap();
        // Manager should be updated.
        assert_eq!(record.params.manager, Some(new_manager));
        // Reserve, freeze, clawback should be PRESERVED (not cleared to None).
        assert_eq!(
            record.params.reserve,
            Some(Address([10u8; 32])),
            "reserve should be preserved when not set in inner txn"
        );
        assert_eq!(
            record.params.freeze,
            Some(Address([11u8; 32])),
            "freeze should be preserved when not set in inner txn"
        );
        assert_eq!(
            record.params.clawback,
            Some(Address([12u8; 32])),
            "clawback should be preserved when not set in inner txn"
        );
    }

    #[test]
    fn p1_2_inner_acfg_reconfig_explicit_zero_clears_role() {
        // When an inner acfg explicitly sets a role to the zero address
        // (via itxn_field), it should clear that role.
        let creator = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(creator, 10_000_000), (fee_sink, 0)], fee_sink);
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let original_params = AssetParams {
            total: 1_000,
            manager: Some(creator),
            reserve: Some(Address([10u8; 32])),
            freeze: Some(Address([11u8; 32])),
            clawback: Some(Address([12u8; 32])),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, creator, 42, original_params);

        // Inner txn sets reserve to zero address (explicitly clearing it)
        // and also sets manager to keep it valid.
        let inner_txn = algo_types::Transaction {
            txn_type: "acfg".into(),
            sender: creator,
            config_asset: 42,
            asset_params: Some(AssetParams {
                manager: Some(creator),
                reserve: Some(Address::ZERO), // explicit clear
                // freeze, clawback are None (not set)
                ..Default::default()
            }),
            ..Default::default()
        };

        let _ad = apply_acfg(&mut state, &inner_txn, 100, &ctx.consensus).unwrap();

        let record = state.get_asset_params(42).unwrap();
        assert_eq!(record.params.manager, Some(creator));
        // Reserve should be cleared to zero address.
        assert_eq!(
            record.params.reserve,
            Some(Address::ZERO),
            "reserve should be cleared when explicitly set to zero"
        );
        // Freeze and clawback should be preserved.
        assert_eq!(
            record.params.freeze,
            Some(Address([11u8; 32])),
            "freeze should be preserved when not set in inner txn"
        );
        assert_eq!(
            record.params.clawback,
            Some(Address([12u8; 32])),
            "clawback should be preserved when not set in inner txn"
        );
    }

    // -----------------------------------------------------------------------
    // Asset Transfer (axfer) tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_axfer_optin() {
        let creator = Address([1u8; 32]);
        let user = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[(creator, 10_000_000), (user, 10_000_000), (fee_sink, 0)],
            fee_sink,
        );
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        // Create asset with default_frozen = true.
        let params = AssetParams {
            total: 1_000,
            default_frozen: true,
            manager: Some(creator),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, creator, 42, params);

        // Opt-in: axfer to self, amount 0.
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "axfer".into();
        stx.txn.sender = user;
        stx.txn.fee = 1_000;
        stx.txn.xaid = 42;
        stx.txn.asset_amount = 0;
        stx.txn.asset_receiver = Some(user);

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        // Holding created with default_frozen.
        let holding = state.get_asset_holding(&user, 42).unwrap();
        assert_eq!(holding.amount, 0);
        assert!(holding.frozen); // default_frozen = true

        // Counter incremented.
        assert_eq!(state.get_account(&user).unwrap().total_assets_opted_in, 1);
    }

    #[test]
    fn test_axfer_optin_duplicate_fails() {
        let creator = Address([1u8; 32]);
        let user = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[(creator, 10_000_000), (user, 10_000_000), (fee_sink, 0)],
            fee_sink,
        );
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let params = AssetParams {
            total: 1_000,
            manager: Some(creator),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, creator, 42, params);

        // First opt-in succeeds.
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "axfer".into();
        stx.txn.sender = user;
        stx.txn.fee = 1_000;
        stx.txn.xaid = 42;
        stx.txn.asset_amount = 0;
        stx.txn.asset_receiver = Some(user);

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        // Second opt-in is a no-op (matches Go behavior — no error).
        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();
        // Holding unchanged, count unchanged.
        assert_eq!(state.get_asset_holding(&user, 42).unwrap().amount, 0);
        assert_eq!(state.get_account(&user).unwrap().total_assets_opted_in, 1);
    }

    /// go-algorand `ledger/apply/asset.go` `AssetTransfer`'s opt-in-allocation
    /// branch enforces the identical `MaxAssetsPerAccount` cap as `AssetConfig`
    /// create. Pre-v32 (e.g. V31) the cap is 1000; from v32 on it's 0
    /// (unlimited). Issue #1262: the cap was ported onto `ConsensusParams`
    /// but never consulted by `apply_axfer`.
    #[test]
    fn test_axfer_optin_rejects_at_max_assets_per_account_cap_pre_v32() {
        let creator = Address([1u8; 32]);
        let user = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[(creator, 10_000_000), (user, 10_000_000), (fee_sink, 0)],
            fee_sink,
        );
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let params = AssetParams {
            total: 1_000,
            manager: Some(creator),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, creator, 42, params);

        // Seed user as already holding exactly the pre-v32 cap.
        state
            .get_or_default_account_mut(&user)
            .total_assets_opted_in = 1000;

        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V31,
        )
        .expect("V31 params");
        let txn = algo_types::Transaction {
            txn_type: "axfer".into(),
            sender: user,
            xaid: 42,
            asset_amount: 0,
            asset_receiver: Some(user),
            ..Default::default()
        };
        let err = apply_axfer(&mut state, &txn, &consensus).unwrap_err();
        assert!(
            format!("{err}").contains("too many assets"),
            "expected a too-many-assets rejection, got: {err}"
        );
        // No holding was allocated.
        use crate::store_trait::LedgerStore;
        assert!(!state.has_asset_holding(&user, 42));
    }

    /// Current-protocol (v32+) sanity check: the cap is 0/unlimited, so the
    /// same seeded-at-1000 scenario must NOT be rejected.
    #[test]
    fn test_axfer_optin_unlimited_at_current_protocol() {
        let creator = Address([1u8; 32]);
        let user = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[(creator, 10_000_000), (user, 10_000_000), (fee_sink, 0)],
            fee_sink,
        );
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let params = AssetParams {
            total: 1_000,
            manager: Some(creator),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, creator, 42, params);

        state
            .get_or_default_account_mut(&user)
            .total_assets_opted_in = 1000;

        let consensus = ConsensusParams::default();
        let txn = algo_types::Transaction {
            txn_type: "axfer".into(),
            sender: user,
            xaid: 42,
            asset_amount: 0,
            asset_receiver: Some(user),
            ..Default::default()
        };
        apply_axfer(&mut state, &txn, &consensus).unwrap();
        use crate::store_trait::LedgerStore;
        assert!(state.has_asset_holding(&user, 42));
    }

    /// Issue #1943: an asset close-out whose only meaningful field is
    /// `AssetCloseTo` has a zero (omitted) receiver. go allows it
    /// (`ledger/apply/asset.go`: "it's fine to have a zero transfer to an
    /// all-zero address (e.g., when the only meaningful part of the
    /// transaction is the close-to address)"); mainnet block 65981549 closes
    /// out an app's holding this way through an inner `axfer`. algod-rust
    /// failed it with "asset_receiver (arcv) is missing" and the node stalled.
    #[test]
    fn test_axfer_close_out_with_zero_receiver() {
        use crate::store_trait::LedgerStore;
        let creator = Address([1u8; 32]);
        let holder = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut state = make_state_with_accounts(
            &[(creator, 10_000_000), (holder, 10_000_000), (fee_sink, 0)],
            fee_sink,
        );
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);
        create_asset_in_state(
            &mut state,
            &ctx,
            creator,
            42,
            AssetParams {
                total: 1_000,
                manager: Some(creator),
                ..Default::default()
            },
        );
        // The holder owns 0 of the asset and closes the holding out to the
        // creator, with NO receiver and NO amount.
        state.asset_holdings.insert(
            (holder, 42),
            AssetHolding {
                amount: 0,
                frozen: false,
            },
        );
        state
            .get_or_default_account_mut(&holder)
            .total_assets_opted_in = 1;
        let txn = algo_types::Transaction {
            txn_type: "axfer".into(),
            sender: holder,
            xaid: 42,
            asset_receiver: None,
            asset_close_to: Some(creator),
            ..Default::default()
        };
        apply_axfer(&mut state, &txn, &ConsensusParams::default())
            .expect("a zero-receiver close-out is valid in go");
        assert!(!state.has_asset_holding(&holder, 42), "holding closed");
        assert_eq!(
            state.get_or_default_account(&holder).total_assets_opted_in,
            0
        );
    }

    #[test]
    fn test_axfer_transfer() {
        let creator = Address([1u8; 32]);
        let user = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[(creator, 10_000_000), (user, 10_000_000), (fee_sink, 0)],
            fee_sink,
        );
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let params = AssetParams {
            total: 1_000,
            manager: Some(creator),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, creator, 42, params);

        // Opt-in user.
        state.asset_holdings.insert(
            (user, 42),
            AssetHolding {
                amount: 0,
                frozen: false,
            },
        );
        state
            .get_or_default_account_mut(&user)
            .total_assets_opted_in += 1;

        // Transfer 300 from creator to user.
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "axfer".into();
        stx.txn.sender = creator;
        stx.txn.fee = 1_000;
        stx.txn.xaid = 42;
        stx.txn.asset_amount = 300;
        stx.txn.asset_receiver = Some(user);

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        assert_eq!(state.get_asset_holding(&creator, 42).unwrap().amount, 700);
        assert_eq!(state.get_asset_holding(&user, 42).unwrap().amount, 300);
    }

    #[test]
    fn test_axfer_transfer_insufficient_fails() {
        let creator = Address([1u8; 32]);
        let user = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[(creator, 10_000_000), (user, 10_000_000), (fee_sink, 0)],
            fee_sink,
        );
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let params = AssetParams {
            total: 1_000,
            manager: Some(creator),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, creator, 42, params);

        // Opt-in user.
        state.asset_holdings.insert(
            (user, 42),
            AssetHolding {
                amount: 0,
                frozen: false,
            },
        );
        state
            .get_or_default_account_mut(&user)
            .total_assets_opted_in += 1;

        // Try to transfer more than creator holds.
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "axfer".into();
        stx.txn.sender = creator;
        stx.txn.fee = 1_000;
        stx.txn.xaid = 42;
        stx.txn.asset_amount = 2_000; // > 1_000 total supply
        stx.txn.asset_receiver = Some(user);

        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("insufficient"));
    }

    #[test]
    fn test_axfer_transfer_not_opted_in_fails() {
        let creator = Address([1u8; 32]);
        let user = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[(creator, 10_000_000), (user, 10_000_000), (fee_sink, 0)],
            fee_sink,
        );
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let params = AssetParams {
            total: 1_000,
            manager: Some(creator),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, creator, 42, params);

        // Transfer to user who hasn't opted in.
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "axfer".into();
        stx.txn.sender = creator;
        stx.txn.fee = 1_000;
        stx.txn.xaid = 42;
        stx.txn.asset_amount = 100;
        stx.txn.asset_receiver = Some(user);

        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("not opted in"));
    }

    #[test]
    fn test_axfer_clawback() {
        let creator = Address([1u8; 32]);
        let user = Address([2u8; 32]);
        let clawback_addr = Address([5u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[
                (creator, 10_000_000),
                (user, 10_000_000),
                (clawback_addr, 10_000_000),
                (fee_sink, 0),
            ],
            fee_sink,
        );
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let params = AssetParams {
            total: 1_000,
            manager: Some(creator),
            clawback: Some(clawback_addr),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, creator, 42, params);

        // Opt-in user and give them some tokens.
        state.asset_holdings.insert(
            (user, 42),
            AssetHolding {
                amount: 500,
                frozen: false,
            },
        );
        state
            .get_or_default_account_mut(&user)
            .total_assets_opted_in += 1;
        // Adjust creator holding.
        state.asset_holdings.get_mut(&(creator, 42)).unwrap().amount = 500;

        // Clawback: sender=clawback_addr, asset_sender=user (source), receiver=creator.
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "axfer".into();
        stx.txn.sender = clawback_addr;
        stx.txn.fee = 1_000;
        stx.txn.xaid = 42;
        stx.txn.asset_amount = 200;
        stx.txn.asset_sender = Some(user);
        stx.txn.asset_receiver = Some(creator);

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        assert_eq!(state.get_asset_holding(&user, 42).unwrap().amount, 300);
        assert_eq!(state.get_asset_holding(&creator, 42).unwrap().amount, 700);
    }

    #[test]
    fn test_axfer_clawback_unauthorized_fails() {
        let creator = Address([1u8; 32]);
        let user = Address([2u8; 32]);
        let attacker = Address([5u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[
                (creator, 10_000_000),
                (user, 10_000_000),
                (attacker, 10_000_000),
                (fee_sink, 0),
            ],
            fee_sink,
        );
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let params = AssetParams {
            total: 1_000,
            manager: Some(creator),
            clawback: Some(creator), // creator is clawback, not attacker
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, creator, 42, params);

        // Opt-in user.
        state.asset_holdings.insert(
            (user, 42),
            AssetHolding {
                amount: 500,
                frozen: false,
            },
        );
        state
            .get_or_default_account_mut(&user)
            .total_assets_opted_in += 1;

        // Attacker tries clawback.
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "axfer".into();
        stx.txn.sender = attacker;
        stx.txn.fee = 1_000;
        stx.txn.xaid = 42;
        stx.txn.asset_amount = 100;
        stx.txn.asset_sender = Some(user);
        stx.txn.asset_receiver = Some(attacker);

        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("not the clawback"));
    }

    #[test]
    fn test_axfer_close_to() {
        let creator = Address([1u8; 32]);
        let user = Address([2u8; 32]);
        let close_target = Address([4u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[
                (creator, 10_000_000),
                (user, 10_000_000),
                (close_target, 10_000_000),
                (fee_sink, 0),
            ],
            fee_sink,
        );
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let params = AssetParams {
            total: 1_000,
            manager: Some(creator),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, creator, 42, params);

        // Opt-in user and give them 300 tokens.
        state.asset_holdings.insert(
            (user, 42),
            AssetHolding {
                amount: 300,
                frozen: false,
            },
        );
        state
            .get_or_default_account_mut(&user)
            .total_assets_opted_in += 1;

        // Opt-in close_target.
        state.asset_holdings.insert(
            (close_target, 42),
            AssetHolding {
                amount: 0,
                frozen: false,
            },
        );
        state
            .get_or_default_account_mut(&close_target)
            .total_assets_opted_in += 1;

        // Close asset holding: transfer 100 to creator, close remainder to close_target.
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "axfer".into();
        stx.txn.sender = user;
        stx.txn.fee = 1_000;
        stx.txn.xaid = 42;
        stx.txn.asset_amount = 100;
        stx.txn.asset_receiver = Some(creator);
        stx.txn.asset_close_to = Some(close_target);

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        // Creator gets the 100 transferred (had 1000 from create).
        assert_eq!(state.get_asset_holding(&creator, 42).unwrap().amount, 1100);
        // close_target gets the remaining 200.
        assert_eq!(
            state.get_asset_holding(&close_target, 42).unwrap().amount,
            200
        );
        // User holding removed.
        assert!(state.get_asset_holding(&user, 42).is_none());
        // Counter decremented.
        assert_eq!(state.get_account(&user).unwrap().total_assets_opted_in, 0);
    }

    #[test]
    fn test_axfer_transfer_frozen_fails() {
        let creator = Address([1u8; 32]);
        let user = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[(creator, 10_000_000), (user, 10_000_000), (fee_sink, 0)],
            fee_sink,
        );
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let params = AssetParams {
            total: 1_000,
            manager: Some(creator),
            freeze: Some(creator),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, creator, 42, params);

        // Opt-in user with frozen holding.
        state.asset_holdings.insert(
            (user, 42),
            AssetHolding {
                amount: 500,
                frozen: true,
            },
        );
        state
            .get_or_default_account_mut(&user)
            .total_assets_opted_in += 1;

        // User tries to transfer from frozen holding.
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "axfer".into();
        stx.txn.sender = user;
        stx.txn.fee = 1_000;
        stx.txn.xaid = 42;
        stx.txn.asset_amount = 100;
        stx.txn.asset_receiver = Some(creator);

        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("frozen"));
    }

    // -----------------------------------------------------------------------
    // Asset Freeze (afrz) tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_afrz_freeze() {
        let creator = Address([1u8; 32]);
        let user = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[(creator, 10_000_000), (user, 10_000_000), (fee_sink, 0)],
            fee_sink,
        );
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let params = AssetParams {
            total: 1_000,
            manager: Some(creator),
            freeze: Some(creator),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, creator, 42, params);

        // Opt-in user.
        state.asset_holdings.insert(
            (user, 42),
            AssetHolding {
                amount: 100,
                frozen: false,
            },
        );
        state
            .get_or_default_account_mut(&user)
            .total_assets_opted_in += 1;

        // Freeze user's holding.
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "afrz".into();
        stx.txn.sender = creator;
        stx.txn.fee = 1_000;
        stx.txn.freeze_asset = 42;
        stx.txn.freeze_account = Some(user);
        stx.txn.asset_frozen = true;

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        assert!(state.get_asset_holding(&user, 42).unwrap().frozen);
    }

    #[test]
    fn test_afrz_unfreeze() {
        let creator = Address([1u8; 32]);
        let user = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[(creator, 10_000_000), (user, 10_000_000), (fee_sink, 0)],
            fee_sink,
        );
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let params = AssetParams {
            total: 1_000,
            manager: Some(creator),
            freeze: Some(creator),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, creator, 42, params);

        // Opt-in user with frozen holding.
        state.asset_holdings.insert(
            (user, 42),
            AssetHolding {
                amount: 100,
                frozen: true,
            },
        );
        state
            .get_or_default_account_mut(&user)
            .total_assets_opted_in += 1;

        // Unfreeze.
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "afrz".into();
        stx.txn.sender = creator;
        stx.txn.fee = 1_000;
        stx.txn.freeze_asset = 42;
        stx.txn.freeze_account = Some(user);
        stx.txn.asset_frozen = false;

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        assert!(!state.get_asset_holding(&user, 42).unwrap().frozen);
    }

    #[test]
    fn test_afrz_unauthorized_fails() {
        let creator = Address([1u8; 32]);
        let user = Address([2u8; 32]);
        let attacker = Address([5u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[
                (creator, 10_000_000),
                (user, 10_000_000),
                (attacker, 10_000_000),
                (fee_sink, 0),
            ],
            fee_sink,
        );
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let params = AssetParams {
            total: 1_000,
            manager: Some(creator),
            freeze: Some(creator),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, creator, 42, params);

        // Opt-in user.
        state.asset_holdings.insert(
            (user, 42),
            AssetHolding {
                amount: 100,
                frozen: false,
            },
        );
        state
            .get_or_default_account_mut(&user)
            .total_assets_opted_in += 1;

        // Attacker tries to freeze.
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "afrz".into();
        stx.txn.sender = attacker;
        stx.txn.fee = 1_000;
        stx.txn.freeze_asset = 42;
        stx.txn.freeze_account = Some(user);
        stx.txn.asset_frozen = true;

        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("not the freeze address"));
    }

    #[test]
    fn test_afrz_no_holding_fails() {
        let creator = Address([1u8; 32]);
        let user = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[(creator, 10_000_000), (user, 10_000_000), (fee_sink, 0)],
            fee_sink,
        );
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let params = AssetParams {
            total: 1_000,
            manager: Some(creator),
            freeze: Some(creator),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, creator, 42, params);

        // User has NOT opted in — no holding.
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "afrz".into();
        stx.txn.sender = creator;
        stx.txn.fee = 1_000;
        stx.txn.freeze_asset = 42;
        stx.txn.freeze_account = Some(user);
        stx.txn.asset_frozen = true;

        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("no holding"));
    }

    // -----------------------------------------------------------------------
    // Key Registration (keyreg) tests
    // -----------------------------------------------------------------------

    fn keyreg_online_txn(sender: Address, fee: u64) -> SignedTransaction {
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "keyreg".into();
        stx.txn.sender = sender;
        stx.txn.fee = fee;
        stx.txn.vote_pk = Some([1u8; 32]);
        stx.txn.selection_pk = Some([2u8; 32]);
        stx.txn.state_proof_pk = Some([3u8; 64]);
        // vote_first <= round+1 and vote_last > round to pass coherency checks.
        // Tests use round=1, so vote_first=1, vote_last=200.
        stx.txn.vote_first = 1;
        stx.txn.vote_last = 200;
        stx.txn.vote_key_dilution = 10;
        stx
    }

    fn keyreg_offline_txn(sender: Address, fee: u64) -> SignedTransaction {
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "keyreg".into();
        stx.txn.sender = sender;
        stx.txn.fee = fee;
        // No keys, non_participation=false => offline
        stx
    }

    fn keyreg_nonpart_txn(sender: Address, fee: u64) -> SignedTransaction {
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "keyreg".into();
        stx.txn.sender = sender;
        stx.txn.fee = fee;
        stx.txn.non_participation = true;
        stx
    }

    #[test]
    fn test_keyreg_online() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let stx = keyreg_online_txn(sender, 1_000);
        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        let acct = state.get_account(&sender).unwrap();
        assert_eq!(acct.status, AccountStatus::Online);
        assert_eq!(acct.vote_id, Some([1u8; 32]));
        assert_eq!(acct.selection_id, Some([2u8; 32]));
        assert_eq!(acct.state_proof_id, Some([3u8; 64]));
        assert_eq!(acct.vote_first_valid, 1);
        assert_eq!(acct.vote_last_valid, 200);
        assert_eq!(acct.vote_key_dilution, 10);
        // Fee deducted.
        assert_eq!(acct.micro_algos, 999_000);
        // D15: last_heartbeat = round(1) + lookback(320) = 321.
        assert_eq!(acct.last_heartbeat, 321);
        // Fee < 2_000_000, so incentive_eligible remains false.
        assert!(!acct.incentive_eligible);
    }

    #[test]
    fn test_keyreg_offline() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);
        // Set account to Online with keys first.
        {
            let acct = state.get_or_default_account_mut(&sender);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some([1u8; 32]);
            acct.selection_id = Some([2u8; 32]);
            acct.state_proof_id = Some([3u8; 64]);
            acct.vote_first_valid = 100;
            acct.vote_last_valid = 200;
            acct.vote_key_dilution = 10;
        }
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let stx = keyreg_offline_txn(sender, 1_000);
        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        let acct = state.get_account(&sender).unwrap();
        assert_eq!(acct.status, AccountStatus::Offline);
        assert_eq!(acct.vote_id, None);
        assert_eq!(acct.selection_id, None);
        assert_eq!(acct.state_proof_id, None);
        assert_eq!(acct.vote_first_valid, 0);
        assert_eq!(acct.vote_last_valid, 0);
        assert_eq!(acct.vote_key_dilution, 0);
    }

    /// Phase 17 (issue #1322): TestLedgerKeyregFlip
    /// (ledger/ledger_test.go:2821) -- ports the core "rapid flip across
    /// rounds" property go's (much larger, 1000-round) stress test proves:
    /// an account's participation status and its VoteID/SelectionID key
    /// material must correctly flip online<->offline round after round,
    /// with each round's real (distinct) key bytes actually landing in the
    /// account -- not stale bytes surviving from an earlier online period.
    /// `test_keyreg_online`/`test_keyreg_offline` each only prove a SINGLE
    /// isolated transition; this drives several accounts through many
    /// rounds of alternating on/off with round- and account-distinct key
    /// bytes (mirroring go's `isOnline`/per-round-distinct-byte pattern)
    /// and checks every round's resulting status and key bytes.
    #[test]
    fn test_keyreg_rapid_flip_across_rounds_tracks_distinct_vote_keys() {
        let accounts: Vec<Address> = (0u8..4).map(|i| Address([i + 10; 32])).collect();
        let fee_sink = Address([3u8; 32]);

        let mut balances: Vec<(Address, u64)> = accounts.iter().map(|a| (*a, 10_000_000)).collect();
        balances.push((fee_sink, 0));
        let mut state = make_state_with_accounts(&balances, fee_sink);

        // Same shape as go's `isOnline`: (round + acct_idx) % 4 == 1.
        let is_online = |round: u64, acct_idx: u64| (round + acct_idx) % 4 == 1;

        for round in 1..=12u64 {
            let ctx = ApplyContext::new_replay(0, fee_sink, round);
            for (acct_idx, addr) in accounts.iter().enumerate() {
                let acct_idx = acct_idx as u64;
                let mut stx = SignedTransaction::default();
                stx.txn.txn_type = "keyreg".into();
                stx.txn.sender = *addr;
                stx.txn.fee = 1_000;
                stx.txn.vote_first = round;
                stx.txn.vote_last = round + 100_000;

                let online = is_online(round, acct_idx);
                if online {
                    // Distinct, round- and account-derived key bytes, so a
                    // stale carry-over from a PRIOR online period would be
                    // caught by the byte assertions below.
                    let mut vote_pk = [0u8; 32];
                    vote_pk[0] = acct_idx as u8;
                    vote_pk[1] = round as u8;
                    vote_pk[2] = 254;
                    let mut selection_pk = [0u8; 32];
                    selection_pk[0] = acct_idx as u8;
                    selection_pk[1] = round as u8;
                    selection_pk[2] = 255;
                    stx.txn.vote_pk = Some(vote_pk);
                    stx.txn.selection_pk = Some(selection_pk);
                    stx.txn.vote_key_dilution = 10;
                }

                apply_transaction(&mut state, &stx, &ctx, 0).unwrap_or_else(|e| {
                    panic!("round {round} acct {acct_idx} keyreg must apply: {e}")
                });

                let acct = state.get_account(addr).unwrap();
                if online {
                    assert_eq!(
                        acct.status,
                        AccountStatus::Online,
                        "round {round} acct {acct_idx} must be online"
                    );
                    let vote_id = acct.vote_id.unwrap_or_else(|| {
                        panic!("round {round} acct {acct_idx}: online account must have a VoteID")
                    });
                    assert_eq!(vote_id[0], acct_idx as u8);
                    assert_eq!(vote_id[1], round as u8);
                    assert_eq!(vote_id[2], 254);
                    let selection_id = acct.selection_id.unwrap();
                    assert_eq!(selection_id[0], acct_idx as u8);
                    assert_eq!(selection_id[1], round as u8);
                    assert_eq!(selection_id[2], 255);
                } else {
                    assert_eq!(
                        acct.status,
                        AccountStatus::Offline,
                        "round {round} acct {acct_idx} must be offline"
                    );
                    assert_eq!(
                        acct.vote_id, None,
                        "round {round} acct {acct_idx}: going offline must clear any prior VoteID, \
                         not leave a stale one behind"
                    );
                    assert_eq!(acct.selection_id, None);
                }
            }
        }
    }

    #[test]
    fn test_keyreg_nonpart() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let stx = keyreg_nonpart_txn(sender, 1_000);
        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        let acct = state.get_account(&sender).unwrap();
        assert_eq!(acct.status, AccountStatus::NotParticipating);
        assert_eq!(acct.vote_id, None);
        assert_eq!(acct.selection_id, None);
        assert_eq!(acct.state_proof_id, None);
    }

    #[test]
    fn test_keyreg_nonpart_irreversible() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);
        // Set account to NotParticipating.
        state.get_or_default_account_mut(&sender).status = AccountStatus::NotParticipating;

        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        // Attempt online keyreg — should fail.
        let stx = keyreg_online_txn(sender, 1_000);
        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("NotParticipating"),
            "expected NotParticipating error, got: {}",
            err_msg,
        );

        // Account should be unchanged (rollback).
        let acct = state.get_account(&sender).unwrap();
        assert_eq!(acct.status, AccountStatus::NotParticipating);
        assert_eq!(acct.micro_algos, 1_000_000); // fee rolled back
    }

    // -----------------------------------------------------------------
    // issue #1259: `apply_keyreg` consulted three version-gated consensus
    // flags (`EnableStateProofKeyregCheck`, `SupportBecomeNonParticipatingTransactions`,
    // `EnableKeyregCoherencyCheck`) unconditionally instead of gating on
    // them per go-algorand's `ledger/apply/keyreg.go`. Each field was ported
    // onto `ConsensusParams` and set correctly per protocol version, but
    // never actually read by `apply_keyreg` -- a historical (pre-v18/v28/v31)
    // block-replay divergence, matching `TestStateProofPKKeyReg`.
    // -----------------------------------------------------------------

    #[test]
    fn test_keyreg_nonpart_rejected_pre_v18() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);
        let mut ctx = ApplyContext::new_replay(0, fee_sink, 1);
        ctx.consensus = consensus_params_for_version(algo_types::consensus::CONSENSUS_V17)
            .expect("V17 must be a known protocol version");
        assert!(!ctx.consensus.support_become_non_participating_transactions);

        let stx = keyreg_nonpart_txn(sender, 1_000);
        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(
            result.is_err(),
            "a Nonparticipation keyreg must be rejected before v18"
        );
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("not supported"),
            "expected go-algorand's 'not supported' message, got: {}",
            msg
        );

        // Confirm the same transaction succeeds once the flag is enabled (v18+).
        let ctx_v41 = ApplyContext::new_replay(0, fee_sink, 1);
        assert!(
            ctx_v41
                .consensus
                .support_become_non_participating_transactions
        );
        let stx2 = keyreg_nonpart_txn(sender, 1_000);
        apply_transaction(&mut state, &stx2, &ctx_v41, 0)
            .expect("Nonparticipation keyreg must succeed under the current protocol");
        assert_eq!(
            state.get_account(&sender).unwrap().status,
            AccountStatus::NotParticipating
        );
    }

    #[test]
    fn test_keyreg_state_proof_id_not_set_pre_v31() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);
        let mut ctx = ApplyContext::new_replay(0, fee_sink, 1);
        ctx.consensus = consensus_params_for_version(algo_types::consensus::CONSENSUS_V30)
            .expect("V30 must be a known protocol version");
        assert!(!ctx.consensus.enable_state_proof_keyreg_check);

        let stx = keyreg_online_txn(sender, 1_000);
        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        let acct = state.get_account(&sender).unwrap();
        assert_eq!(acct.status, AccountStatus::Online);
        assert_eq!(
            acct.state_proof_id, None,
            "StateProofID must stay unset before v31 even when the txn supplies state_proof_pk"
        );
    }

    #[test]
    fn test_keyreg_coherency_check_not_enforced_pre_v28() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);
        let mut ctx = ApplyContext::new_replay(0, fee_sink, 1);
        ctx.consensus = consensus_params_for_version(algo_types::consensus::CONSENSUS_V27)
            .expect("V27 must be a known protocol version");
        assert!(!ctx.consensus.enable_keyreg_coherency_check);

        // vote_last <= round(1): would be rejected as "expired participation
        // key" under v28+'s coherency check, but go-algorand never performed
        // that check before v28, so it must succeed here.
        let mut stx = keyreg_online_txn(sender, 1_000);
        stx.txn.vote_first = 0;
        stx.txn.vote_last = 1;
        apply_transaction(&mut state, &stx, &ctx, 0)
            .expect("incoherent vote_last/vote_first must be accepted before v28");

        let acct = state.get_account(&sender).unwrap();
        assert_eq!(acct.status, AccountStatus::Online);
        assert_eq!(acct.vote_last_valid, 1);

        // Confirm the same shape is rejected once the check is enabled (v28+).
        let mut state2 = make_state_with_accounts(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);
        let ctx_v41 = ApplyContext::new_replay(0, fee_sink, 1);
        assert!(ctx_v41.consensus.enable_keyreg_coherency_check);
        let mut stx2 = keyreg_online_txn(sender, 1_000);
        stx2.txn.vote_first = 0;
        stx2.txn.vote_last = 1;
        let result = apply_transaction(&mut state2, &stx2, &ctx_v41, 0);
        assert!(
            result.is_err(),
            "the same incoherent vote_last/vote_first must be rejected under the current protocol"
        );
    }

    /// Issue #2515: go's `Keyreg` (`ledger/apply/keyreg.go`) holds the keys as
    /// fixed-size arrays where `IsEmpty()` is "all zero bytes", so an
    /// explicitly zero key is an empty one, not an online key without a
    /// VoteKeyDilution.
    #[test]
    fn test_keyreg_zero_keys_are_empty_keys() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);
        apply_transaction(&mut state, &keyreg_online_txn(sender, 1_000), &ctx, 0).unwrap();
        assert_eq!(
            state.get_account(&sender).unwrap().status,
            AccountStatus::Online
        );

        let mut off = keyreg_offline_txn(sender, 1_000);
        off.txn.vote_pk = Some([0u8; 32]);
        off.txn.selection_pk = Some([0u8; 32]);
        off.txn.state_proof_pk = Some([0u8; 64]);
        apply_transaction(&mut state, &off, &ctx, 0)
            .expect("a keyreg with zero keys is an offline keyreg");
        let acct = state.get_account(&sender).unwrap();
        assert_eq!(acct.status, AccountStatus::Offline);
        assert_eq!(acct.vote_id, None);
        assert_eq!(acct.selection_id, None);
        assert_eq!(acct.state_proof_id, None);
        assert_eq!(acct.vote_key_dilution, 0);
        assert_eq!(acct.vote_last_valid, 0);

        // One zero key is enough for go's `VotePK.IsEmpty() || SelectionPK.IsEmpty()`.
        let mut one = keyreg_online_txn(sender, 1_000);
        one.txn.selection_pk = Some([0u8; 32]);
        one.txn.vote_key_dilution = 0;
        apply_transaction(&mut state, &one, &ctx, 0)
            .expect("a keyreg with one zero key is offline in go");
        assert_eq!(
            state.get_account(&sender).unwrap().status,
            AccountStatus::Offline
        );

        // Zero keys with Nonparticipation take the account out for good.
        let mut np = keyreg_nonpart_txn(sender, 1_000);
        np.txn.vote_pk = Some([0u8; 32]);
        np.txn.selection_pk = Some([0u8; 32]);
        apply_transaction(&mut state, &np, &ctx, 0).unwrap();
        assert_eq!(
            state.get_account(&sender).unwrap().status,
            AccountStatus::NotParticipating
        );
    }

    /// go's `Keyreg` itself never checks VoteKeyDilution or VoteFirst <=
    /// VoteLast (they are `WellFormed`'s, v28+): before v28 an online keyreg
    /// without a dilution applies.
    #[test]
    fn test_keyreg_online_without_dilution_applies_pre_v28() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);
        let mut ctx = ApplyContext::new_replay(0, fee_sink, 1);
        ctx.consensus = consensus_params_for_version(algo_types::consensus::CONSENSUS_V27)
            .expect("V27 must be a known protocol version");

        let mut stx = keyreg_online_txn(sender, 1_000);
        stx.txn.vote_key_dilution = 0;
        stx.txn.vote_first = 50;
        stx.txn.vote_last = 10;
        apply_transaction(&mut state, &stx, &ctx, 0)
            .expect("go's Keyreg has no VoteKeyDilution or round-order check");
        let acct = state.get_account(&sender).unwrap();
        assert_eq!(acct.status, AccountStatus::Online);
        assert_eq!(acct.vote_key_dilution, 0);
        assert_eq!(acct.vote_first_valid, 50);
        assert_eq!(acct.vote_last_valid, 10);
    }

    #[test]
    fn test_keyreg_online_then_offline() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        // Go online.
        let stx_on = keyreg_online_txn(sender, 1_000);
        apply_transaction(&mut state, &stx_on, &ctx, 0).unwrap();
        assert_eq!(
            state.get_account(&sender).unwrap().status,
            AccountStatus::Online
        );
        assert!(state.get_account(&sender).unwrap().vote_id.is_some());

        // Go offline.
        let stx_off = keyreg_offline_txn(sender, 1_000);
        apply_transaction(&mut state, &stx_off, &ctx, 0).unwrap();

        let acct = state.get_account(&sender).unwrap();
        assert_eq!(acct.status, AccountStatus::Offline);
        assert_eq!(acct.vote_id, None);
        assert_eq!(acct.selection_id, None);
        assert_eq!(acct.state_proof_id, None);
        assert_eq!(acct.vote_first_valid, 0);
        assert_eq!(acct.vote_last_valid, 0);
        assert_eq!(acct.vote_key_dilution, 0);
        // Two fees deducted.
        assert_eq!(acct.micro_algos, 998_000);
    }

    #[test]
    fn test_keyreg_rewards_stop_for_nonpart() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let rewards_pool = Address([4u8; 32]);

        let mut state = make_state_with_accounts(
            &[
                (sender, 5_000_000),
                (fee_sink, 0),
                (rewards_pool, 10_000_000),
            ],
            fee_sink,
        );
        state.rewards_pool = rewards_pool;

        // Set account Online with rewards_base=0.
        {
            let acct = state.get_or_default_account_mut(&sender);
            acct.status = AccountStatus::Online;
            acct.rewards_base = 0;
        }

        // Verify pending rewards are > 0 at rewards_level=10.
        use crate::rewards::compute_pending_rewards;
        let pending = compute_pending_rewards(state.get_account(&sender).unwrap(), 10).unwrap();
        assert!(pending > 0, "expected pending rewards > 0, got {}", pending);

        // Apply nonpart keyreg.
        let ctx = ApplyContext::new_replay(10, fee_sink, 1);
        let stx = keyreg_nonpart_txn(sender, 1_000);
        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        let acct = state.get_account(&sender).unwrap();
        assert_eq!(acct.status, AccountStatus::NotParticipating);

        // After becoming NotParticipating, compute_pending_rewards returns 0.
        let pending_after = compute_pending_rewards(acct, 20).unwrap();
        assert_eq!(pending_after, 0);
    }

    #[test]
    fn test_keyreg_online_zero_dilution_rejected() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let mut stx = keyreg_online_txn(sender, 1_000);
        stx.txn.vote_key_dilution = 0;
        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("vote_key_dilution"),
            "error should mention vote_key_dilution"
        );
        // Balance unchanged (rollback).
        assert_eq!(state.get_account(&sender).unwrap().micro_algos, 1_000_000);
    }

    #[test]
    fn test_keyreg_online_vote_last_before_first_rejected() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);
        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        let mut stx = keyreg_online_txn(sender, 1_000);
        stx.txn.vote_first = 200;
        stx.txn.vote_last = 100;
        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());
        assert!(
            result.unwrap_err().to_string().contains("vote_last"),
            "error should mention vote_last"
        );
        assert_eq!(state.get_account(&sender).unwrap().micro_algos, 1_000_000);
    }

    #[test]
    fn test_detect_transaction_groups() {
        // Build a payset with mixed standalone and grouped transactions:
        // [standalone_A, group_B1, group_B2, group_B3, standalone_C]

        let mut standalone_a = SignedTransaction::default();
        standalone_a.txn.txn_type = "pay".into();
        standalone_a.txn.sender = Address([1u8; 32]);
        // Empty group hash => standalone.

        let group_hash = [42u8; 32];

        let mut group_b1 = SignedTransaction::default();
        group_b1.txn.txn_type = "appl".into();
        group_b1.txn.sender = Address([2u8; 32]);
        group_b1.txn.group = group_hash;

        let mut group_b2 = SignedTransaction::default();
        group_b2.txn.txn_type = "pay".into();
        group_b2.txn.sender = Address([3u8; 32]);
        group_b2.txn.group = group_hash;

        let mut group_b3 = SignedTransaction::default();
        group_b3.txn.txn_type = "axfer".into();
        group_b3.txn.sender = Address([4u8; 32]);
        group_b3.txn.group = group_hash;

        let mut standalone_c = SignedTransaction::default();
        standalone_c.txn.txn_type = "pay".into();
        standalone_c.txn.sender = Address([5u8; 32]);

        let payset = vec![standalone_a, group_b1, group_b2, group_b3, standalone_c];
        let groups = detect_transaction_groups(&payset);

        // Should produce 3 groups: [standalone_A], [B1, B2, B3], [standalone_C].
        assert_eq!(groups.len(), 3, "expected 3 groups, got {}", groups.len());

        // First group: standalone A.
        assert_eq!(groups[0].len(), 1);
        assert_eq!(groups[0][0].txn.sender, Address([1u8; 32]));

        // Second group: atomic group of 3.
        assert_eq!(groups[1].len(), 3);
        assert_eq!(groups[1][0].txn.sender, Address([2u8; 32]));
        assert_eq!(groups[1][1].txn.sender, Address([3u8; 32]));
        assert_eq!(groups[1][2].txn.sender, Address([4u8; 32]));

        // Third group: standalone C.
        assert_eq!(groups[2].len(), 1);
        assert_eq!(groups[2][0].txn.sender, Address([5u8; 32]));
    }

    #[test]
    fn test_detect_transaction_groups_empty() {
        let groups = detect_transaction_groups(&[]);
        assert!(groups.is_empty());
    }

    #[test]
    fn test_detect_transaction_groups_all_standalone() {
        let mut stx1 = SignedTransaction::default();
        stx1.txn.sender = Address([1u8; 32]);
        let mut stx2 = SignedTransaction::default();
        stx2.txn.sender = Address([2u8; 32]);

        let payset = vec![stx1, stx2];
        let groups = detect_transaction_groups(&payset);

        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].len(), 1);
        assert_eq!(groups[1].len(), 1);
    }

    #[test]
    fn test_detect_transaction_groups_two_different_groups() {
        let group_a = [10u8; 32];
        let group_b = [20u8; 32];

        let mut a1 = SignedTransaction::default();
        a1.txn.sender = Address([1u8; 32]);
        a1.txn.group = group_a;

        let mut a2 = SignedTransaction::default();
        a2.txn.sender = Address([2u8; 32]);
        a2.txn.group = group_a;

        let mut b1 = SignedTransaction::default();
        b1.txn.sender = Address([3u8; 32]);
        b1.txn.group = group_b;

        let mut b2 = SignedTransaction::default();
        b2.txn.sender = Address([4u8; 32]);
        b2.txn.group = group_b;

        let payset = vec![a1, a2, b1, b2];
        let groups = detect_transaction_groups(&payset);

        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].len(), 2);
        assert_eq!(groups[0][0].txn.sender, Address([1u8; 32]));
        assert_eq!(groups[0][1].txn.sender, Address([2u8; 32]));
        assert_eq!(groups[1].len(), 2);
        assert_eq!(groups[1][0].txn.sender, Address([3u8; 32]));
        assert_eq!(groups[1][1].txn.sender, Address([4u8; 32]));
    }

    /// Create a minimal Block for round 1 with a single payment transaction.
    fn make_test_block(fee_sink: Address) -> Block {
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let stx = pay_txn(sender, receiver, 100, 1_000);

        Block {
            round: Round(1),
            branch: [0u8; 32],
            seed: [0u8; 32],
            txn_commitment: [0u8; 32],
            timestamp: 1000,
            genesis_id: String::new(),
            genesis_hash: [0u8; 32],
            proposer: Address::ZERO,
            fee_sink,
            rewards_pool: Address::ZERO,
            rewards_level: 0,
            rewards_rate: 0,
            rewards_residue: 0,
            rewards_recalculation_round: Round(0),
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            next_protocol: String::new(),
            next_protocol_approvals: 0,
            next_protocol_switch_on: Round(0),
            next_protocol_vote_before: Round(0),
            txn_counter: 1,
            fees_collected: 0,
            bonus: 0,
            proposer_payout: 0,
            prev512: [0u8; 64],
            txn256: [0u8; 32],
            txn512: [0u8; 64],
            state_proof_tracking: None,
            upgrade_propose: String::new(),
            upgrade_delay: 0,
            upgrade_approve: false,
            expired_participation_accounts: None,
            absent_participation_accounts: None,
            load: 0,
            congestion_tax: 0,
            payset: vec![stx],
        }
    }

    /// Issue #1727: go's `DecodePaysetGroups` fails the whole block on a
    /// payset entry that violates `DecodeSignedTxn`'s stripped-form rules,
    /// so the apply boundary rejects it too (same single pass of compares
    /// as `validate_block`, on the rule already resolved once per block).
    #[test]
    fn apply_rejects_payset_txn_violating_decode_signed_txn_rules() {
        let fee_sink = Address([3u8; 32]);
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let accounts = [(sender, 10_000_000), (receiver, 1_000_000), (fee_sink, 0)];

        let mut state = make_state_with_accounts(&accounts, fee_sink);
        let mut block = make_test_block(fee_sink);
        block.payset[0].txn.genesis_hash = [9u8; 32];
        let err = apply_block(&mut state, &block).unwrap_err().to_string();
        assert!(err.contains("GenesisHash not empty"), "{err}");
        // A block produced by algod-rust between #1665 and #1703 carried
        // gen/gh in its payset: the error names that cause and the remedy.
        assert!(
            err.contains("between #1665 and #1703") && err.contains("resync"),
            "{err}"
        );

        let mut state = make_state_with_accounts(&accounts, fee_sink);
        let mut block = make_test_block(fee_sink);
        block.payset[0].has_genesis_hash = true; // obviated on V41
        let err = apply_block(&mut state, &block).unwrap_err().to_string();
        assert!(err.contains("HasGenesisHash"), "{err}");

        let mut state = make_state_with_accounts(&accounts, fee_sink);
        let mut block = make_test_block(fee_sink);
        block.payset[0].txn.genesis_id = "gid".into();
        let err = apply_block(&mut state, &block).unwrap_err().to_string();
        assert!(err.contains("GenesisID <gid> not empty"), "{err}");
    }

    #[test]
    fn test_apply_stores_block() {
        use crate::store_trait::LedgerStore;

        let fee_sink = Address([3u8; 32]);
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let mut state = make_state_with_accounts(
            &[(sender, 10_000_000), (receiver, 1_000_000), (fee_sink, 0)],
            fee_sink,
        );

        let block = make_test_block(fee_sink);
        apply_block(&mut state, &block).unwrap();

        let blkdata = state.get_block_data(1).unwrap();
        assert!(blkdata.is_some(), "block data should be stored after apply");
        assert!(!blkdata.unwrap().is_empty());

        let hdrdata = state.get_block_header_data(1).unwrap();
        assert!(
            hdrdata.is_some(),
            "header data should be stored after apply"
        );
        assert!(!hdrdata.unwrap().is_empty());
    }

    #[test]
    fn test_apply_stores_txtail() {
        use crate::store_trait::LedgerStore;

        let fee_sink = Address([3u8; 32]);
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let mut state = make_state_with_accounts(
            &[(sender, 10_000_000), (receiver, 1_000_000), (fee_sink, 0)],
            fee_sink,
        );

        let block = make_test_block(fee_sink);
        apply_block(&mut state, &block).unwrap();

        let txtail = state.get_txtail(1).unwrap();
        assert!(txtail.is_some(), "txtail should be stored after apply");
        assert!(!txtail.unwrap().is_empty());
    }

    // ---------------------------------------------------------------------
    // Proposer payout (issue #523)
    // ---------------------------------------------------------------------

    /// Issue #523: `apply_block` must move `block.proposer_payout`
    /// microAlgos from the fee sink to `block.proposer`, mirroring
    /// go-algorand's `BlockEvaluator.performPayout` (`ledger/eval/eval.go`).
    /// Before this fix, `apply_block_impl` only threaded `proposer_payout`
    /// through into the stored header — it never actually credited the
    /// proposer or debited the fee sink, so a live mixed-cluster run
    /// diverged from go-algorand's `GET /v2/ledger/supply` by the
    /// cumulative sum of every block's payout (observed: 30,000,000,000,000
    /// microAlgos over 150 rounds).
    #[test]
    fn apply_block_credits_proposer_payout_from_fee_sink() {
        let fee_sink = Address([3u8; 32]);
        let proposer = Address([9u8; 32]);
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let mut state = make_state_with_accounts(
            &[
                (sender, 10_000_000),
                (receiver, 1_000_000),
                (fee_sink, 5_000_000),
                (proposer, 1_000_000),
            ],
            fee_sink,
        );

        let mut block = make_test_block(fee_sink);
        block.proposer = proposer;
        block.proposer_payout = 200_000;

        apply_block(&mut state, &block).unwrap();

        assert_eq!(
            state.get_account(&proposer).unwrap().micro_algos,
            1_200_000,
            "proposer must be credited with the block's proposer_payout"
        );
        assert_eq!(
            state.get_account(&fee_sink).unwrap().micro_algos,
            // fee_sink starts at 5_000_000; make_test_block's payment sends
            // its 1_000 fee to fee_sink too (pay_txn(..., 1_000)).
            5_000_000 + 1_000 - 200_000,
            "fee sink must be debited by the block's proposer_payout"
        );
    }

    /// A zero `proposer_payout` (or no proposer — payouts not enabled for
    /// this block) must not move any money, matching go's early return in
    /// `performPayout`.
    #[test]
    fn apply_block_zero_proposer_payout_is_a_no_op() {
        let fee_sink = Address([3u8; 32]);
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let mut state = make_state_with_accounts(
            &[(sender, 10_000_000), (receiver, 1_000_000), (fee_sink, 0)],
            fee_sink,
        );

        // make_test_block leaves proposer = Address::ZERO, proposer_payout = 0.
        let block = make_test_block(fee_sink);
        apply_block(&mut state, &block).unwrap();

        assert_eq!(
            state.get_account(&fee_sink).unwrap().micro_algos,
            1_000,
            "only the payment's fee should have reached the fee sink"
        );
    }

    // ---------------------------------------------------------------------
    // Proposer payout allowance (issue #1798)
    // ---------------------------------------------------------------------

    /// A validating-mode block carrying `fees_collected = 1_000` (the test
    /// payment's fee), the given `bonus`, `payout`, and a fee sink starting
    /// at `sink_start`. The sink ends the payset at `sink_start + 1_000`.
    fn payout_case(
        sink_start: u64,
        bonus: u64,
        payout: u64,
    ) -> (LedgerState, Block, Address, Address) {
        let fee_sink = Address([3u8; 32]);
        let proposer = Address([9u8; 32]);
        let state = make_state_with_accounts(
            &[
                (Address([1u8; 32]), 10_000_000),
                (Address([2u8; 32]), 1_000_000),
                (fee_sink, sink_start),
                (proposer, 1_000_000),
            ],
            fee_sink,
        );
        let mut block = make_test_block(fee_sink);
        // V41 requires a genesis hash for go's `Alive` (validating, #2127).
        block.genesis_hash = crate::apply::pool_fixtures::TEST_GENESIS_HASH;
        block.proposer = proposer;
        block.fees_collected = 1_000;
        block.bonus = bonus;
        block.proposer_payout = payout;
        (state, block, fee_sink, proposer)
    }

    /// go `endOfBlock`: `proposal wants N payout, M is allowed` when the
    /// header payout exceeds `min(percent% * fees + bonus, sink available)`.
    #[test]
    fn validating_rejects_payout_above_allowance() {
        let params = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        let allowed = crate::block_header::proposer_payout(&params, 1_000, 0, u64::MAX).unwrap();
        assert!(allowed > 0);
        let (mut state, block, _, _) = payout_case(5_000_000, 0, allowed + 1);
        let err = apply_block_validating(&mut state, &block).unwrap_err();
        assert!(
            err.to_string().contains(&format!(
                "proposal wants {} payout, {} is allowed",
                allowed + 1,
                allowed
            )),
            "got: {err}"
        );
    }

    /// Payout exactly at the allowance, and below it ("proposer can be
    /// altruistic"), are accepted.
    #[test]
    fn validating_accepts_payout_at_and_below_allowance() {
        let params = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        let allowed = crate::block_header::proposer_payout(&params, 1_000, 0, u64::MAX).unwrap();
        for payout in [allowed, allowed - 1, 0] {
            let (mut state, block, _, proposer) = payout_case(5_000_000, 0, payout);
            apply_block_validating(&mut state, &block)
                .unwrap_or_else(|e| panic!("payout {payout} must be accepted: {e}"));
            assert_eq!(
                state.get_account(&proposer).unwrap().micro_algos,
                1_000_000 + payout
            );
        }
    }

    /// The allowance is capped by the sink's balance above its MinBalance
    /// (100_000): sink 150_000 + 1_000 fee leaves 51_000 available even
    /// with a huge bonus.
    #[test]
    fn validating_payout_allowance_honors_sink_min_balance_floor() {
        let (mut state, block, _, _) = payout_case(150_000, 10_000_000, 51_001);
        let err = apply_block_validating(&mut state, &block).unwrap_err();
        assert!(
            err.to_string()
                .contains("proposal wants 51001 payout, 51000 is allowed"),
            "got: {err}"
        );
        let (mut state, block, fee_sink, _) = payout_case(150_000, 10_000_000, 51_000);
        apply_block_validating(&mut state, &block).unwrap();
        assert_eq!(state.get_account(&fee_sink).unwrap().micro_algos, 100_000);
    }

    fn validating_err(state: &mut LedgerState, block: &Block) -> String {
        apply_block_validating(state, block)
            .unwrap_err()
            .to_string()
    }

    /// go `validateForPayouts`: FeesCollected must equal the fees the payset
    /// actually paid, otherwise a forged value inflates the allowance.
    #[test]
    fn validating_rejects_forged_fees_collected() {
        let (mut state, mut block, _, _) = payout_case(5_000_000, 0, 0);
        block.fees_collected = 2_000;
        assert!(validating_err(&mut state, &block).contains("fees collected wrong: 2000 != 1000"),);
        let (mut state, mut block, _, _) = payout_case(5_000_000, 0, 0);
        block.fees_collected = 0;
        assert!(validating_err(&mut state, &block).contains("fees collected wrong: 0 != 1000"));
    }

    /// Fees paid BY the fee sink add no net algos and are not collected.
    #[test]
    fn validating_does_not_count_fee_sink_paid_fees() {
        let (mut state, mut block, fee_sink, _) = payout_case(5_000_000, 0, 0);
        block.payset = vec![pay_txn(fee_sink, Address([2u8; 32]), 100, 1_000)];
        block.fees_collected = 0;
        apply_block_validating(&mut state, &block).unwrap();
    }

    /// With payouts disabled the header must carry no fees, proposer or payout.
    #[test]
    fn validating_rejects_payout_fields_when_payouts_disabled() {
        let old = algo_types::consensus::CONSENSUS_V38.to_string();
        let case = || {
            let (state, mut block, _, proposer) = payout_case(5_000_000, 0, 0);
            block.current_protocol = old.clone();
            block.fees_collected = 0;
            block.proposer = Address::ZERO;
            (state, block, proposer)
        };
        let (mut state, block, _) = case();
        apply_block_validating(&mut state, &block).expect("clean legacy block");

        let (mut state, mut block, _) = case();
        block.fees_collected = 1_000;
        assert!(validating_err(&mut state, &block)
            .contains("feesCollected 1000 present when payouts disabled"));

        let (mut state, mut block, proposer) = case();
        block.proposer = proposer;
        let e = validating_err(&mut state, &block);
        assert!(
            e.contains(&format!(
                "proposer {proposer} present when payouts disabled"
            )),
            "{e}"
        );

        let (mut state, mut block, _) = case();
        block.proposer_payout = 7;
        assert!(
            validating_err(&mut state, &block).contains("payout 7 present when payouts disabled")
        );
    }

    // ---------------------------------------------------------------------
    // Sync-applied (certified) blocks run validateForPayouts too (issue #1803)
    // ---------------------------------------------------------------------

    /// go applies a certified block received from the network through the
    /// validating evaluator, so a bad payout / fees header is rejected there
    /// too. The follow/catch-up entry point must do the same.
    #[test]
    fn sync_apply_rejects_bad_payout_header() {
        let params = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        let allowed = crate::block_header::proposer_payout(&params, 1_000, 0, u64::MAX).unwrap();
        let (mut state, block, _, _) = payout_case(5_000_000, 0, allowed + 1);
        let err = apply_block_executing_app_calls(&mut state, &block).unwrap_err();
        assert!(matches!(err, AlgoError::PayoutViolation { .. }), "{err}");

        let (mut state, mut block, _, _) = payout_case(5_000_000, 0, 0);
        block.fees_collected = 999;
        let err =
            apply_block_with_delta_mode_checking_payouts(&mut state, &block, ApplyMode::Replay)
                .unwrap_err();
        assert!(matches!(err, AlgoError::PayoutViolation { .. }), "{err}");

        let (mut state, mut block, _, _) = payout_case(5_000_000, 0, 0);
        block.proposer = Address::ZERO;
        let err = apply_block_checking_payouts(&mut state, &block, ApplyMode::Replay).unwrap_err();
        assert!(matches!(err, AlgoError::PayoutViolation { .. }), "{err}");
    }

    /// Valid payout headers, and pre-payouts protocols with all-zero payout
    /// fields, still sync.
    #[test]
    fn sync_apply_accepts_valid_and_pre_payout_blocks() {
        let (mut state, block, _, _) = payout_case(5_000_000, 0, 0);
        apply_block_executing_app_calls(&mut state, &block).unwrap();

        let (mut state, mut block, _, _) = payout_case(5_000_000, 0, 0);
        block.current_protocol = algo_types::consensus::CONSENSUS_V38.to_string();
        block.fees_collected = 0;
        block.proposer = Address::ZERO;
        apply_block_with_delta_mode_checking_payouts(&mut state, &block, ApplyMode::Replay)
            .unwrap();
    }

    /// The post-payset fee sink balance is only computed when the probe asks
    /// for it (the proposer's final scratch apply): a plain apply and the
    /// per-group overlay runs (default probe) skip the account read and the
    /// min-balance scan (issues #1794, #1799).
    #[test]
    fn fee_sink_available_is_only_computed_when_the_probe_asks() {
        let sink_start = 5_000_000u64;
        let run = |want: bool| {
            let (mut state, block, _, _) = payout_case(sink_start, 0, 0);
            let mut probe = ExecProbe {
                request: ProbeRequest {
                    want_fee_sink_available: want,
                    ..ProbeRequest::default()
                },
                ..ExecProbe::default()
            };
            apply_block_impl_probe(
                &mut state,
                &block,
                ApplyMode::Execute,
                false,
                None,
                None,
                None,
                None,
                false,
                Some(&mut probe),
            )
            .unwrap();
            probe.out.final_fee_sink_available
        };
        let skipped = run(false);
        assert_eq!(skipped, None, "default probe must not read the fee sink");
        let asked = run(true);
        // Sink balance after the payset (its start plus the 1_000 fee), above
        // the 100_000 minimum balance; the payout has not moved yet.
        assert_eq!(asked, Some(sink_start + 1_000 - 100_000));
    }

    /// Payouts enabled: a validating evaluator needs the proposer set.
    #[test]
    fn validating_rejects_missing_proposer_when_payouts_enabled() {
        let (mut state, mut block, _, _) = payout_case(5_000_000, 0, 0);
        block.proposer = Address::ZERO;
        assert!(
            validating_err(&mut state, &block).contains("proposer missing when payouts enabled")
        );
        let (mut state, mut block, _, _) = payout_case(5_000_000, 0, 1);
        block.proposer = Address::ZERO;
        assert!(
            validating_err(&mut state, &block).contains("proposer missing when payouts enabled")
        );
    }

    /// A closed (all-zero) proposer account cannot receive a payout.
    #[test]
    fn validating_rejects_payout_to_closed_proposer() {
        let (mut state, mut block, _, _) = payout_case(5_000_000, 0, 5);
        block.proposer = Address([0x77; 32]);
        let e = validating_err(&mut state, &block);
        assert!(e.contains("is closed but expects payout 5"), "{e}");
        // zero payout to a closed proposer is fine
        let (mut state, mut block, _, _) = payout_case(5_000_000, 0, 0);
        block.proposer = Address([0x77; 32]);
        apply_block_validating(&mut state, &block).unwrap();
    }

    /// go errors when incentive + bonus overflows.
    #[test]
    fn validating_errors_when_bonus_overflows_the_allowance() {
        let (mut state, block, _, _) = payout_case(5_000_000, u64::MAX, 0);
        let e = validating_err(&mut state, &block);
        assert!(
            e.contains(&format!(
                "payout overflowed adding bonus incentive 500 {}",
                u64::MAX
            )),
            "{e}"
        );
    }

    /// The replay-path payout moves money with checked arithmetic.
    #[test]
    fn apply_proposer_payout_errors_instead_of_wrapping_the_proposer_credit() {
        let (mut state, block, _, proposer) = payout_case(5_000_000, 0, 10);
        state.get_or_default_account_mut(&proposer).micro_algos = u64::MAX - 5;
        let err = apply_proposer_payout(&mut state, &block).unwrap_err();
        assert!(err.to_string().contains("overflow"), "{err}");
    }

    // ---------------------------------------------------------------------
    // Record proposal: LastProposed + un-suspend (issue #528)
    // ---------------------------------------------------------------------

    /// Issue #528: `apply_block` must mirror go-algorand's
    /// `BlockEvaluator.recordProposal` (`ledger/eval/eval.go`), called
    /// immediately after `performPayout` in `endOfBlock`. A proposer that
    /// was suspended (Offline with voting keys intact) proves it is
    /// actually online by proposing — even though it takes 320 rounds for
    /// a keyreg to take effect — so `recordProposal` unsuspends it
    /// (`Status = Online`) and records `LastProposed = eval.Round()`.
    #[test]
    fn apply_block_unsuspends_proposer_and_records_last_proposed() {
        let fee_sink = Address([3u8; 32]);
        let proposer = Address([9u8; 32]);
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let mut state = make_state_with_accounts(
            &[
                (sender, 10_000_000),
                (receiver, 1_000_000),
                (fee_sink, 0),
                (proposer, 1_000_000),
            ],
            fee_sink,
        );

        // Set the proposer as suspended: Offline but with voting keys intact
        // and IncentiveEligible cleared (mirrors `suspend_absent_accounts`'s
        // effect from a prior round).
        {
            let acct = state.get_or_default_account_mut(&proposer);
            acct.status = AccountStatus::Offline;
            acct.vote_id = Some([7u8; 32]);
            acct.selection_id = Some([8u8; 32]);
            acct.vote_key_dilution = 10;
            acct.vote_first_valid = 0;
            acct.vote_last_valid = 999_999;
            acct.incentive_eligible = false;
            acct.last_proposed = 0;
        }

        let mut block = make_test_block(fee_sink);
        block.proposer = proposer;
        block.proposer_payout = 0;

        apply_block(&mut state, &block).unwrap();

        let acct = state.get_account(&proposer).unwrap();
        assert_eq!(
            acct.last_proposed, 1,
            "last_proposed must be set to the block's round"
        );
        assert_eq!(
            acct.status,
            AccountStatus::Online,
            "a suspended proposer must be un-suspended by proposing"
        );
        // Un-suspension does not restore incentive eligibility -- that
        // requires a fresh keyreg with the extra fee (matches go's comment
        // in recordProposal).
        assert!(!acct.incentive_eligible);
        // Voting keys must be preserved untouched.
        assert_eq!(acct.vote_id, Some([7u8; 32]));
    }

    /// A proposer that was already `Online` (not suspended) must still get
    /// `LastProposed` updated, but `recordProposal` must not touch any
    /// other field (no accidental clearing of voting keys, incentive
    /// eligibility, etc.).
    #[test]
    fn apply_block_records_last_proposed_for_already_online_proposer() {
        let fee_sink = Address([3u8; 32]);
        let proposer = Address([9u8; 32]);
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let mut state = make_state_with_accounts(
            &[
                (sender, 10_000_000),
                (receiver, 1_000_000),
                (fee_sink, 0),
                (proposer, 1_000_000),
            ],
            fee_sink,
        );

        let before = {
            let acct = state.get_or_default_account_mut(&proposer);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some([7u8; 32]);
            acct.selection_id = Some([8u8; 32]);
            acct.vote_key_dilution = 10;
            acct.vote_first_valid = 0;
            acct.vote_last_valid = 999_999;
            acct.incentive_eligible = true;
            acct.last_proposed = 0;
            acct.clone()
        };

        let mut block = make_test_block(fee_sink);
        block.proposer = proposer;
        block.proposer_payout = 0;

        apply_block(&mut state, &block).unwrap();

        let acct = state.get_account(&proposer).unwrap();
        assert_eq!(
            acct.last_proposed, 1,
            "last_proposed must be updated to the new block's round"
        );
        assert_eq!(acct.status, AccountStatus::Online);
        assert_eq!(acct.vote_id, before.vote_id);
        assert_eq!(acct.selection_id, before.selection_id);
        assert_eq!(acct.incentive_eligible, before.incentive_eligible);
        assert_eq!(
            acct.micro_algos, before.micro_algos,
            "recordProposal must not touch the balance"
        );
    }

    /// A zero proposer (no proposer for this block) must leave every
    /// account's `last_proposed`/`status` untouched, matching go's early
    /// return `if proposer.IsZero() { return nil }`.
    #[test]
    fn apply_block_no_proposer_is_a_no_op_for_record_proposal() {
        let fee_sink = Address([3u8; 32]);
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let mut state = make_state_with_accounts(
            &[(sender, 10_000_000), (receiver, 1_000_000), (fee_sink, 0)],
            fee_sink,
        );

        // make_test_block leaves proposer = Address::ZERO.
        let block = make_test_block(fee_sink);
        apply_block(&mut state, &block).unwrap();

        // No panic, and the (untouched) sender/receiver accounts are
        // unaffected -- record_proposal must not have run against anything.
        assert_eq!(state.get_account(&sender).unwrap().last_proposed, 0);
        assert_eq!(state.get_account(&receiver).unwrap().last_proposed, 0);
    }

    #[test]
    fn test_forget_before_in_memory() {
        use crate::store_trait::LedgerStore;

        let mut state = LedgerState::new();

        // Insert block and txtail entries for rounds 1-5.
        for r in 1..=5u64 {
            state
                .put_block(r, "test-v1", &[r as u8], &[r as u8, 0])
                .unwrap();
            state.put_txtail(r, &[r as u8, 1]).unwrap();
        }

        // Verify all 5 rounds are present.
        for r in 1..=5u64 {
            assert!(state.get_block_data(r).unwrap().is_some());
            assert!(state.get_txtail(r).unwrap().is_some());
        }

        // Forget rounds before 3.
        state.forget_before(3).unwrap();

        // Rounds 1, 2 should be gone.
        assert!(state.get_block_data(1).unwrap().is_none());
        assert!(state.get_block_data(2).unwrap().is_none());
        assert!(state.get_txtail(1).unwrap().is_none());
        assert!(state.get_txtail(2).unwrap().is_none());

        // Rounds 3, 4, 5 should still be present.
        for r in 3..=5u64 {
            assert!(state.get_block_data(r).unwrap().is_some());
            assert!(state.get_txtail(r).unwrap().is_some());
        }
    }

    /// Issue #1350: `apply_block`'s real per-block commit path must prune
    /// blockdb/txtail rows once they fall outside go-algorand's txTail
    /// retention window (`MaxTxnLife + DeeperBlockHeaderHistory`), not just
    /// leave `forget_before` wired up but uncalled. Before the fix, this
    /// failed: round 1's block/txtail rows were still present after a much
    /// later block was applied.
    #[test]
    fn test_apply_block_prunes_old_blocks_and_txtail_beyond_retention_window() {
        use crate::store_trait::LedgerStore;

        let fee_sink = Address([3u8; 32]);
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let mut state = make_state_with_accounts(
            &[(sender, 10_000_000), (receiver, 1_000_000), (fee_sink, 0)],
            fee_sink,
        );

        // Apply a block at round 1 -- its block/header/txtail rows must
        // exist right after commit.
        let mut block1 = make_test_block(fee_sink);
        block1.round = Round(1);
        apply_block(&mut state, &block1).unwrap();

        assert!(state.get_block_data(1).unwrap().is_some());
        assert!(state.get_txtail(1).unwrap().is_some());

        // go-algorand's txTail tracker retains `MaxTxnLife +
        // DeeperBlockHeaderHistory` rounds (`ledger/txtail.go`'s
        // `prepareCommit`/`commitRound`); for CONSENSUS_V41 that's
        // 1000 + 1 = 1001. Apply blocks (round monotonicity is enforced,
        // so every intermediate round must be applied too, with empty
        // paysets to keep this cheap) far enough ahead that round 1 falls
        // outside that window: forget_before = (far_round + 1) - retain_size.
        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        let retain_size = consensus.max_txn_life + consensus.deeper_block_header_history;
        let far_round = retain_size + 50;

        for r in 2..far_round {
            let mut block = make_test_block(fee_sink);
            block.round = Round(r);
            block.payset = Vec::new();
            apply_block(&mut state, &block).unwrap();
        }

        let mut block2 = make_test_block(fee_sink);
        block2.round = Round(far_round);
        apply_block(&mut state, &block2).unwrap();

        assert!(
            state.get_block_data(1).unwrap().is_none(),
            "round 1's block data must be pruned once it falls outside the retention window"
        );
        assert!(
            state.get_txtail(1).unwrap().is_none(),
            "round 1's txtail entry must be pruned once it falls outside the retention window"
        );
        assert!(
            state.get_block_data(far_round).unwrap().is_some(),
            "the just-applied round's block data must remain"
        );
        assert!(
            state.get_txtail(far_round).unwrap().is_some(),
            "the just-applied round's txtail entry must remain"
        );
    }

    /// Issue #1354: go-algorand's `Ledger.notifyCommit` (`ledger/ledger.go`)
    /// combines the consensus-derived `committedUpTo` floor with
    /// `config.Local.MaxBlockHistoryLookback` — an explicit operator
    /// override that can *extend* retention further back than the
    /// consensus-derived window alone would allow (`if configuredMinToSave
    /// := r.SubSaturate(basics.Round(l.cfg.MaxBlockHistoryLookback));
    /// configuredMinToSave < minToSave { minToSave = configuredMinToSave }`).
    ///
    /// Before this fix, `algo_ledger`'s commit-time pruning (issue #1350)
    /// consulted only `consensus.max_txn_life +
    /// consensus.deeper_block_header_history`, never
    /// `RetentionConfig::max_block_history_lookback` — so a round that a
    /// larger configured lookback should still keep got pruned anyway.
    #[test]
    fn test_apply_block_max_block_history_lookback_extends_retention() {
        use crate::store_trait::{LedgerStore, RetentionConfig};

        let fee_sink = Address([3u8; 32]);
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let mut state = make_state_with_accounts(
            &[(sender, 10_000_000), (receiver, 1_000_000), (fee_sink, 0)],
            fee_sink,
        );

        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        let retain_size = consensus.max_txn_life + consensus.deeper_block_header_history;

        // Configure a lookback comfortably larger than the consensus-derived
        // window, so it becomes the binding (smallest) floor.
        let lookback = retain_size + 100;
        state.configure_retention(RetentionConfig {
            max_block_history_lookback: lookback,
            ..RetentionConfig::default()
        });

        let mut block1 = make_test_block(fee_sink);
        block1.round = Round(1);
        apply_block(&mut state, &block1).unwrap();
        assert!(state.get_block_data(1).unwrap().is_some());
        assert!(state.get_txtail(1).unwrap().is_some());

        // Commit far enough ahead that the consensus-only window would have
        // pruned round 1 (far_round + 1 - retain_size > 1), but not far
        // enough to exceed the configured lookback (far_round + 1 -
        // lookback <= 1).
        let far_round = retain_size + 50;
        assert!(
            far_round + 1 > retain_size + 1,
            "sanity: consensus-only window would already prune round 1"
        );
        assert!(
            (far_round + 1).saturating_sub(lookback) <= 1,
            "sanity: the configured lookback must not yet prune round 1"
        );

        for r in 2..=far_round {
            let mut block = make_test_block(fee_sink);
            block.round = Round(r);
            block.payset = Vec::new();
            apply_block(&mut state, &block).unwrap();
        }

        assert!(
            state.get_block_data(1).unwrap().is_some(),
            "round 1 must still be retrievable: MaxBlockHistoryLookback ({lookback}) \
             extends retention past the consensus-only window ({retain_size})"
        );
        assert!(
            state.get_txtail(1).unwrap().is_some(),
            "round 1's txtail entry must still be retrievable under the extended lookback"
        );
    }

    /// Issue #1354: go-algorand's `Ledger.notifyCommit` also combines in a
    /// catchpoint-interval-derived floor via `calcMinCatchpointRoundsLookback`
    /// (`ledger/ledger.go`): `2 * CatchpointInterval` rounds back, whenever
    /// the node stores catchpoints (and `CatchpointFileHistoryLength != 0`).
    /// Verified directly against source (not just the issue's paraphrase):
    /// this floor only *extends* retention past the consensus-derived window
    /// when `2 * CatchpointInterval` exceeds `MaxTxnLife +
    /// DeeperBlockHeaderHistory` — otherwise the (already wider)
    /// consensus-derived floor stays binding, exactly as go's `if
    /// catchpointsMinToSave < minToSave` comparison implies.
    #[test]
    fn test_apply_block_catchpoint_interval_floor_extends_retention() {
        use crate::store_trait::{LedgerStore, RetentionConfig};

        let fee_sink = Address([3u8; 32]);
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let mut state = make_state_with_accounts(
            &[(sender, 10_000_000), (receiver, 1_000_000), (fee_sink, 0)],
            fee_sink,
        );

        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        let retain_size = consensus.max_txn_life + consensus.deeper_block_header_history;

        // Pick a catchpoint interval whose `2 * interval` floor comfortably
        // exceeds the consensus-derived window, so it becomes binding.
        let catchpoint_interval = retain_size / 2 + 100;
        let catchpoint_min_rounds_lookback = 2 * catchpoint_interval;
        state.configure_retention(RetentionConfig {
            catchpoint_min_rounds_lookback,
            ..RetentionConfig::default()
        });

        let mut block1 = make_test_block(fee_sink);
        block1.round = Round(1);
        apply_block(&mut state, &block1).unwrap();

        let far_round = retain_size + 50;
        assert!(
            far_round + 1 > retain_size + 1,
            "sanity: consensus-only window would already prune round 1"
        );
        assert!(
            (far_round + 1).saturating_sub(catchpoint_min_rounds_lookback) <= 1,
            "sanity: the catchpoint floor must not yet prune round 1"
        );

        for r in 2..=far_round {
            let mut block = make_test_block(fee_sink);
            block.round = Round(r);
            block.payset = Vec::new();
            apply_block(&mut state, &block).unwrap();
        }

        assert!(
            state.get_block_data(1).unwrap().is_some(),
            "round 1 must still be retrievable: the catchpoint-interval floor \
             (2 * {catchpoint_interval} = {catchpoint_min_rounds_lookback}) extends \
             retention past the consensus-only window ({retain_size})"
        );
        assert!(
            state.get_txtail(1).unwrap().is_some(),
            "round 1's txtail entry must still be retrievable under the catchpoint floor"
        );
    }

    /// Issue #1354: go-algorand's `Ledger.notifyCommit` forces `minToSave =
    /// 0` unconditionally when the node is archival, overriding both
    /// `MaxBlockHistoryLookback` and the catchpoint-interval floor -- an
    /// archival node never forgets a block/txtail row.
    #[test]
    fn test_apply_block_archival_retains_everything() {
        use crate::store_trait::{LedgerStore, RetentionConfig};

        let fee_sink = Address([3u8; 32]);
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let mut state = make_state_with_accounts(
            &[(sender, 10_000_000), (receiver, 1_000_000), (fee_sink, 0)],
            fee_sink,
        );

        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        let retain_size = consensus.max_txn_life + consensus.deeper_block_header_history;

        // Archival, with a small (irrelevant) MaxBlockHistoryLookback and no
        // catchpoint floor configured -- archival must win outright.
        state.configure_retention(RetentionConfig {
            archival: true,
            max_block_history_lookback: 10,
            catchpoint_min_rounds_lookback: 0,
        });

        let mut block1 = make_test_block(fee_sink);
        block1.round = Round(1);
        apply_block(&mut state, &block1).unwrap();

        // Commit well past where the consensus-only window (and the tiny
        // configured lookback) would have pruned round 1.
        let far_round = retain_size + 50;
        for r in 2..=far_round {
            let mut block = make_test_block(fee_sink);
            block.round = Round(r);
            block.payset = Vec::new();
            apply_block(&mut state, &block).unwrap();
        }

        assert!(
            state.get_block_data(1).unwrap().is_some(),
            "archival mode must retain round 1's block data regardless of any other input"
        );
        assert!(
            state.get_txtail(1).unwrap().is_some(),
            "archival mode must retain round 1's txtail entry regardless of any other input"
        );
    }

    // ── Heartbeat tests ──────────────────────────────────────────────

    /// Default seed used for heartbeat tests.
    const HB_TEST_SEED: [u8; 32] = [0xABu8; 32];

    fn heartbeat_txn(
        sender: Address,
        hb_address: Address,
        vote_id: [u8; 32],
        key_dilution: u64,
        fee: u64,
    ) -> SignedTransaction {
        heartbeat_txn_with_seed(
            sender,
            hb_address,
            vote_id,
            key_dilution,
            fee,
            &HB_TEST_SEED,
        )
    }

    fn heartbeat_txn_with_seed(
        sender: Address,
        hb_address: Address,
        vote_id: [u8; 32],
        key_dilution: u64,
        fee: u64,
        seed: &[u8; 32],
    ) -> SignedTransaction {
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "hb".into();
        stx.txn.sender = sender;
        stx.txn.fee = fee;
        // first_valid = 1 (matching the round of the stored block header).
        stx.txn.first_valid = Round(1);
        stx.txn.heartbeat = Some(algo_types::HeartbeatTxnFields {
            address: hb_address,
            proof: None,
            seed: *seed,
            vote_id,
            key_dilution,
            hb_challenge_discount: false,
        });
        stx
    }

    /// Store a minimal block header at the given round with the given seed.
    /// Used by heartbeat tests so that HbSeed validation can find the header.
    fn store_block_header_with_seed(state: &mut LedgerState, round: u64, seed: &[u8; 32]) {
        use crate::store_trait::LedgerStore;

        // Build a minimal block with the seed for header encoding.
        let block = Block {
            round: Round(round),
            branch: [0u8; 32],
            seed: *seed,
            txn_commitment: [0u8; 32],
            timestamp: 0,
            genesis_id: String::new(),
            genesis_hash: [0u8; 32],
            proposer: Address::ZERO,
            fee_sink: Address::ZERO,
            rewards_pool: Address::ZERO,
            rewards_level: 0,
            rewards_rate: 0,
            rewards_residue: 0,
            rewards_recalculation_round: Round(0),
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            next_protocol: String::new(),
            next_protocol_approvals: 0,
            next_protocol_switch_on: Round(0),
            next_protocol_vote_before: Round(0),
            txn_counter: 0,
            fees_collected: 0,
            bonus: 0,
            proposer_payout: 0,
            prev512: [0u8; 64],
            txn256: [0u8; 32],
            txn512: [0u8; 64],
            state_proof_tracking: None,
            upgrade_propose: String::new(),
            upgrade_delay: 0,
            upgrade_approve: false,
            expired_participation_accounts: None,
            absent_participation_accounts: None,
            load: 0,
            congestion_tax: 0,
            payset: vec![],
        };
        let hdrdata = algo_codec::canonical_encode_block_header_from_block(&block);
        let blkdata = algo_codec::encode_block(&block).unwrap();
        state
            .put_block(
                round,
                algo_types::consensus::CONSENSUS_V41,
                &hdrdata,
                &blkdata,
            )
            .unwrap();
    }

    /// Create an ApplyContext with heartbeat-compatible consensus params (V41).
    fn heartbeat_ctx(fee_sink: Address, round: u64) -> ApplyContext {
        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        ApplyContext {
            rewards_level: 0,
            fee_sink,
            round,
            mode: ApplyMode::Replay,
            validate: false,
            caller_tracks_leases: false,
            checkdup: None,
            generate: false,
            latest_timestamp: 0,
            genesis_hash: [0u8; 32],
            txn_counter: Cell::new(0),
            fees_collected: Cell::new(0),
            state_proof_next: Cell::new(0),
            prev_header: RefCell::new(None),
            fee_credit: Cell::new(0),
            fee_residue: Cell::new(0),
            txn_index: Cell::new(0),
            consensus,
            avm_overrides: Default::default(),
            failed_eval_delta: Cell::new(None),
            kv_mods_recorder: None,
            avm_timing: Default::default(),
        }
    }

    #[test]
    fn test_heartbeat_updates_last_heartbeat() {
        let sender = Address([1u8; 32]);
        let target = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let vote_id = [42u8; 32];

        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (target, 500_000), (fee_sink, 0)],
            fee_sink,
        );

        // Store block header at round 1 (first_valid) with matching seed.
        store_block_header_with_seed(&mut state, 1, &HB_TEST_SEED);

        // Set target account to Online with matching voting keys.
        {
            let acct = state.get_or_default_account_mut(&target);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some(vote_id);
            acct.vote_key_dilution = 10;
            acct.last_heartbeat = 0;
        }

        let ctx = heartbeat_ctx(fee_sink, 100);
        let stx = heartbeat_txn(sender, target, vote_id, 10, 1_000);
        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        // Verify last_heartbeat is updated to the current round.
        let acct = state.get_account(&target).unwrap();
        assert_eq!(acct.last_heartbeat, 100);

        // Verify fee was deducted from sender.
        let sender_acct = state.get_account(&sender).unwrap();
        assert_eq!(sender_acct.micro_algos, 999_000);
    }

    #[test]
    fn test_heartbeat_nonexistent_account_errors() {
        let sender = Address([1u8; 32]);
        let target = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let vote_id = [42u8; 32];

        // Only create sender and fee_sink -- target does NOT exist.
        let mut state = make_state_with_accounts(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);
        store_block_header_with_seed(&mut state, 1, &HB_TEST_SEED);

        let ctx = heartbeat_ctx(fee_sink, 100);
        let stx = heartbeat_txn(sender, target, vote_id, 10, 1_000);
        let result = apply_transaction(&mut state, &stx, &ctx, 0);

        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("does not exist"),
            "expected 'does not exist' in error: {}",
            err_msg
        );
    }

    #[test]
    fn test_heartbeat_vote_id_mismatch_errors() {
        let sender = Address([1u8; 32]);
        let target = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let account_vote_id = [42u8; 32];
        let wrong_vote_id = [99u8; 32];

        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (target, 500_000), (fee_sink, 0)],
            fee_sink,
        );
        store_block_header_with_seed(&mut state, 1, &HB_TEST_SEED);

        // Set target account with one vote_id.
        {
            let acct = state.get_or_default_account_mut(&target);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some(account_vote_id);
            acct.vote_key_dilution = 10;
        }

        let ctx = heartbeat_ctx(fee_sink, 100);
        // Heartbeat with a different vote_id.
        let stx = heartbeat_txn(sender, target, wrong_vote_id, 10, 1_000);
        let result = apply_transaction(&mut state, &stx, &ctx, 0);

        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("vote ID"),
            "expected 'vote ID' in error: {}",
            err_msg
        );
    }

    #[test]
    fn test_heartbeat_key_dilution_mismatch_errors() {
        let sender = Address([1u8; 32]);
        let target = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let vote_id = [42u8; 32];

        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (target, 500_000), (fee_sink, 0)],
            fee_sink,
        );
        store_block_header_with_seed(&mut state, 1, &HB_TEST_SEED);

        // Set target account with key_dilution=10.
        {
            let acct = state.get_or_default_account_mut(&target);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some(vote_id);
            acct.vote_key_dilution = 10;
        }

        let ctx = heartbeat_ctx(fee_sink, 100);
        // Heartbeat with wrong key_dilution=99.
        let stx = heartbeat_txn(sender, target, vote_id, 99, 1_000);
        let result = apply_transaction(&mut state, &stx, &ctx, 0);

        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("key dilution"),
            "expected 'key dilution' in error: {}",
            err_msg
        );
    }

    #[test]
    fn test_heartbeat_missing_fields_errors() {
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);

        let ctx = heartbeat_ctx(fee_sink, 100);
        // Heartbeat with no heartbeat fields (None).
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "hb".into();
        stx.txn.sender = sender;
        stx.txn.fee = 1_000;
        // heartbeat field is None

        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("missing heartbeat fields"),
            "expected 'missing heartbeat fields' in error: {}",
            err_msg
        );
    }

    // ── Expired / absent participation account tests ──────────────────

    /// Helper: create a minimal block for round 1 with the given protocol version,
    /// no transactions, and optional expired/absent lists.
    fn make_empty_block_with_protocol(
        fee_sink: Address,
        protocol: &str,
        expired: Option<Vec<Address>>,
        absent: Option<Vec<Address>>,
    ) -> Block {
        Block {
            round: Round(1),
            branch: [0u8; 32],
            seed: [0u8; 32],
            txn_commitment: [0u8; 32],
            timestamp: 1000,
            genesis_id: String::new(),
            genesis_hash: [0u8; 32],
            proposer: Address::ZERO,
            fee_sink,
            rewards_pool: Address::ZERO,
            rewards_level: 0,
            rewards_rate: 0,
            rewards_residue: 0,
            rewards_recalculation_round: Round(0),
            current_protocol: protocol.to_string(),
            next_protocol: String::new(),
            next_protocol_approvals: 0,
            next_protocol_switch_on: Round(0),
            next_protocol_vote_before: Round(0),
            txn_counter: 0,
            fees_collected: 0,
            bonus: 0,
            proposer_payout: 0,
            prev512: [0u8; 64],
            txn256: [0u8; 32],
            txn512: [0u8; 64],
            state_proof_tracking: None,
            upgrade_propose: String::new(),
            upgrade_delay: 0,
            upgrade_approve: false,
            expired_participation_accounts: expired,
            absent_participation_accounts: absent,
            load: 0,
            congestion_tax: 0,
            payset: vec![],
        }
    }

    #[test]
    fn test_expired_accounts_clear_online_state() {
        let expired_addr = Address([10u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state =
            make_state_with_accounts(&[(expired_addr, 5_000_000), (fee_sink, 0)], fee_sink);

        // Set up the expired account as Online with voting keys.
        // vote_last_valid = 0 so it is less than block round (1), i.e. truly expired.
        {
            let acct = state.get_or_default_account_mut(&expired_addr);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some([1u8; 32]);
            acct.selection_id = Some([2u8; 32]);
            acct.state_proof_id = Some([3u8; 64]);
            acct.vote_first_valid = 0;
            acct.vote_last_valid = 0;
            acct.vote_key_dilution = 50;
            acct.incentive_eligible = true;
        }

        // V41 has max_proposed_expired_online_accounts = 32.
        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            Some(vec![expired_addr]),
            None,
        );

        apply_block(&mut state, &block).unwrap();

        // Verify the account is now Offline with all voting keys cleared.
        let acct = state.get_account(&expired_addr).unwrap();
        assert_eq!(acct.status, AccountStatus::Offline);
        assert!(acct.vote_id.is_none());
        assert!(acct.selection_id.is_none());
        assert!(acct.state_proof_id.is_none());
        assert_eq!(acct.vote_first_valid, 0);
        assert_eq!(acct.vote_last_valid, 0);
        assert_eq!(acct.vote_key_dilution, 0);
        // Balance should be unchanged (no fee deducted for end-of-block processing).
        assert_eq!(acct.micro_algos, 5_000_000);
    }

    #[test]
    fn test_absent_accounts_suspend_preserves_keys() {
        let absent_addr = Address([11u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state =
            make_state_with_accounts(&[(absent_addr, 5_000_000), (fee_sink, 0)], fee_sink);

        // Set up the absent account as Online with voting keys and incentive eligible.
        let vote_id = [42u8; 32];
        let selection_id = [43u8; 32];
        let state_proof_id = [44u8; 64];
        {
            let acct = state.get_or_default_account_mut(&absent_addr);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some(vote_id);
            acct.selection_id = Some(selection_id);
            acct.state_proof_id = Some(state_proof_id);
            acct.vote_first_valid = 100;
            acct.vote_last_valid = 999_999;
            acct.vote_key_dilution = 50;
            acct.incentive_eligible = true;
        }

        // V41 has payouts_enabled = true.
        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            None,
            Some(vec![absent_addr]),
        );

        apply_block(&mut state, &block).unwrap();

        // Verify the account is now Offline with incentive_eligible = false.
        let acct = state.get_account(&absent_addr).unwrap();
        assert_eq!(acct.status, AccountStatus::Offline);
        assert!(!acct.incentive_eligible);

        // Voting keys should be PRESERVED (unlike expired which clears them).
        assert_eq!(acct.vote_id, Some(vote_id));
        assert_eq!(acct.selection_id, Some(selection_id));
        assert_eq!(acct.state_proof_id, Some(state_proof_id));
        assert_eq!(acct.vote_first_valid, 100);
        assert_eq!(acct.vote_last_valid, 999_999);
        assert_eq!(acct.vote_key_dilution, 50);
    }

    #[test]
    fn test_expired_gating_pre_v31_skips_processing() {
        let expired_addr = Address([10u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state =
            make_state_with_accounts(&[(expired_addr, 5_000_000), (fee_sink, 0)], fee_sink);

        {
            let acct = state.get_or_default_account_mut(&expired_addr);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some([1u8; 32]);
        }

        // V30 has max_proposed_expired_online_accounts = 0.
        // Any non-empty list should be rejected.
        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V30,
            Some(vec![expired_addr]),
            None,
        );

        let result = apply_block(&mut state, &block);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("greater than expected"),
            "expected gating error, got: {}",
            err_msg
        );
    }

    #[test]
    fn test_expired_empty_list_pre_v31_succeeds() {
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(fee_sink, 0)], fee_sink);

        // V30 has max_proposed_expired_online_accounts = 0.
        // An empty list (or None) should succeed.
        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V30,
            None,
            None,
        );

        apply_block(&mut state, &block).unwrap();
    }

    #[test]
    fn test_absent_gating_payouts_not_enabled_validate() {
        // V39 does not have payouts_enabled (payouts_max_mark_absent = 0).
        // In validate mode, a non-empty absent list should be rejected by
        // the count check (absent.len() > 0 = max).
        let absent_addr = Address([11u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state =
            make_state_with_accounts(&[(absent_addr, 5_000_000), (fee_sink, 0)], fee_sink);

        {
            let acct = state.get_or_default_account_mut(&absent_addr);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some([1u8; 32]);
            acct.incentive_eligible = true;
        }

        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V39,
            None,
            Some(vec![absent_addr]),
        );

        let result = apply_block_validating(&mut state, &block);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("greater than expected"),
            "expected count overflow error, got: {}",
            err_msg
        );
    }

    #[test]
    fn test_absent_gating_payouts_not_enabled_replay_succeeds() {
        // V39 does not have payouts_enabled. In replay mode, no validation
        // runs, so the suspend just applies (matching Go's replay behavior).
        let absent_addr = Address([11u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state =
            make_state_with_accounts(&[(absent_addr, 5_000_000), (fee_sink, 0)], fee_sink);

        {
            let acct = state.get_or_default_account_mut(&absent_addr);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some([1u8; 32]);
            acct.incentive_eligible = true;
        }

        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V39,
            None,
            Some(vec![absent_addr]),
        );

        // Replay mode: no validation, apply succeeds.
        apply_block(&mut state, &block).unwrap();
    }

    #[test]
    fn test_absent_empty_list_payouts_not_enabled_succeeds() {
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(fee_sink, 0)], fee_sink);

        // V39 does not have payouts_enabled.
        // An empty list (or None) should succeed.
        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V39,
            None,
            None,
        );

        apply_block(&mut state, &block).unwrap();
    }

    #[test]
    fn test_empty_expired_and_absent_lists_noop() {
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(fee_sink, 0)], fee_sink);

        // V41 with empty lists — should be a no-op.
        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            Some(vec![]),
            Some(vec![]),
        );

        apply_block(&mut state, &block).unwrap();
    }

    #[test]
    fn test_integration_block_with_expired_and_absent() {
        let expired_addr = Address([10u8; 32]);
        let absent_addr = Address([11u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[
                (expired_addr, 5_000_000),
                (absent_addr, 5_000_000),
                (fee_sink, 0),
            ],
            fee_sink,
        );

        // Set up expired account as Online with voting keys.
        // vote_last_valid = 0 so it is less than block round (1), i.e. truly expired.
        {
            let acct = state.get_or_default_account_mut(&expired_addr);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some([1u8; 32]);
            acct.selection_id = Some([2u8; 32]);
            acct.state_proof_id = Some([3u8; 64]);
            acct.vote_first_valid = 0;
            acct.vote_last_valid = 0;
            acct.vote_key_dilution = 50;
            acct.incentive_eligible = true;
        }

        // Set up absent account as Online with voting keys.
        let absent_vote_id = [42u8; 32];
        {
            let acct = state.get_or_default_account_mut(&absent_addr);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some(absent_vote_id);
            acct.selection_id = Some([43u8; 32]);
            acct.state_proof_id = Some([44u8; 64]);
            acct.vote_first_valid = 100;
            acct.vote_last_valid = 999_999;
            acct.vote_key_dilution = 50;
            acct.incentive_eligible = true;
        }

        // Build block with both expired and absent lists.
        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            Some(vec![expired_addr]),
            Some(vec![absent_addr]),
        );

        apply_block(&mut state, &block).unwrap();

        // Verify expired: Offline, keys cleared.
        let expired_acct = state.get_account(&expired_addr).unwrap();
        assert_eq!(expired_acct.status, AccountStatus::Offline);
        assert!(expired_acct.vote_id.is_none());
        assert!(expired_acct.selection_id.is_none());
        assert!(expired_acct.state_proof_id.is_none());
        assert_eq!(expired_acct.vote_first_valid, 0);
        assert_eq!(expired_acct.vote_last_valid, 0);
        assert_eq!(expired_acct.vote_key_dilution, 0);

        // Verify absent: Offline, incentive_eligible = false, keys preserved.
        let absent_acct = state.get_account(&absent_addr).unwrap();
        assert_eq!(absent_acct.status, AccountStatus::Offline);
        assert!(!absent_acct.incentive_eligible);
        assert_eq!(absent_acct.vote_id, Some(absent_vote_id));
        assert_eq!(absent_acct.selection_id, Some([43u8; 32]));
        assert_eq!(absent_acct.state_proof_id, Some([44u8; 64]));
        assert_eq!(absent_acct.vote_first_valid, 100);
        assert_eq!(absent_acct.vote_last_valid, 999_999);
        assert_eq!(absent_acct.vote_key_dilution, 50);
    }

    #[test]
    fn test_expired_exceeds_max_errors() {
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(fee_sink, 0)], fee_sink);

        // Create 33 expired addresses (max is 32 for V41).
        let expired: Vec<Address> = (0..33u8).map(|i| Address([100 + i; 32])).collect();
        for addr in &expired {
            let acct = state.get_or_default_account_mut(addr);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some([1u8; 32]);
        }

        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            Some(expired),
            None,
        );

        let result = apply_block(&mut state, &block);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("greater than expected"),
            "expected overflow error, got: {}",
            err_msg
        );
    }

    #[test]
    fn test_expired_at_max_succeeds() {
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(fee_sink, 0)], fee_sink);

        // Create exactly 32 expired addresses (max is 32 for V41).
        let expired: Vec<Address> = (0..32u8).map(|i| Address([100 + i; 32])).collect();
        for addr in &expired {
            let acct = state.get_or_default_account_mut(addr);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some([1u8; 32]);
            acct.micro_algos = 1_000_000;
        }

        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            Some(expired.clone()),
            None,
        );

        apply_block(&mut state, &block).unwrap();

        // All 32 accounts should be set Offline with cleared keys.
        for addr in &expired {
            let acct = state.get_account(addr).unwrap();
            assert_eq!(acct.status, AccountStatus::Offline);
            assert!(acct.vote_id.is_none());
        }
    }

    // ── New tests for issue #62 fixes ──────────────────────────────────

    #[test]
    fn test_heartbeat_seed_mismatch_errors() {
        let sender = Address([1u8; 32]);
        let target = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let vote_id = [42u8; 32];

        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (target, 500_000), (fee_sink, 0)],
            fee_sink,
        );

        // Store block header at round 1 with one seed.
        let block_seed = [0xBBu8; 32];
        store_block_header_with_seed(&mut state, 1, &block_seed);

        // Set target account to Online with matching voting keys.
        {
            let acct = state.get_or_default_account_mut(&target);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some(vote_id);
            acct.vote_key_dilution = 10;
        }

        let ctx = heartbeat_ctx(fee_sink, 100);
        // Heartbeat with a different seed than the block.
        let wrong_seed = [0xCCu8; 32];
        let stx = heartbeat_txn_with_seed(sender, target, vote_id, 10, 1_000, &wrong_seed);
        let result = apply_transaction(&mut state, &stx, &ctx, 0);

        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("provided seed does not match"),
            "expected seed mismatch error, got: {}",
            err_msg
        );
    }

    #[test]
    fn test_heartbeat_seed_match_succeeds() {
        let sender = Address([1u8; 32]);
        let target = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let vote_id = [42u8; 32];

        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (target, 500_000), (fee_sink, 0)],
            fee_sink,
        );

        // Store block header at round 1 with a specific seed.
        let seed = [0xDDu8; 32];
        store_block_header_with_seed(&mut state, 1, &seed);

        // Set target account to Online with matching voting keys.
        {
            let acct = state.get_or_default_account_mut(&target);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some(vote_id);
            acct.vote_key_dilution = 10;
        }

        let ctx = heartbeat_ctx(fee_sink, 100);
        // Heartbeat with the same seed as the block.
        let stx = heartbeat_txn_with_seed(sender, target, vote_id, 10, 1_000, &seed);
        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        // Verify heartbeat was applied.
        let acct = state.get_account(&target).unwrap();
        assert_eq!(acct.last_heartbeat, 100);
    }

    #[test]
    fn test_heartbeat_rejected_pre_v40() {
        let sender = Address([1u8; 32]);
        let target = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let vote_id = [42u8; 32];

        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (target, 500_000), (fee_sink, 0)],
            fee_sink,
        );

        // Set target account to Online.
        {
            let acct = state.get_or_default_account_mut(&target);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some(vote_id);
            acct.vote_key_dilution = 10;
        }

        // V39 does not support heartbeats (enable_heartbeat = false).
        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V39,
        )
        .unwrap();
        let ctx = ApplyContext {
            rewards_level: 0,
            fee_sink,
            round: 100,
            mode: ApplyMode::Replay,
            validate: false,
            caller_tracks_leases: false,
            checkdup: None,
            generate: false,
            latest_timestamp: 0,
            genesis_hash: [0u8; 32],
            txn_counter: Cell::new(0),
            fees_collected: Cell::new(0),
            state_proof_next: Cell::new(0),
            prev_header: RefCell::new(None),
            fee_credit: Cell::new(0),
            fee_residue: Cell::new(0),
            txn_index: Cell::new(0),
            consensus,
            avm_overrides: Default::default(),
            failed_eval_delta: Cell::new(None),
            kv_mods_recorder: None,
            avm_timing: Default::default(),
        };
        let stx = heartbeat_txn(sender, target, vote_id, 10, 1_000);
        let result = apply_transaction(&mut state, &stx, &ctx, 0);

        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("heartbeat transaction not supported"),
            "expected heartbeat not supported error, got: {}",
            err_msg
        );
    }

    #[test]
    fn test_absent_exceeds_max_errors() {
        // The count check for absent accounts is in the validate path
        // (matching Go's validateAbsentOnlineAccounts), not the apply path.
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(fee_sink, 0)], fee_sink);

        // Create 33 absent addresses (max is 32 for V41).
        let absent: Vec<Address> = (0..33u8).map(|i| Address([100 + i; 32])).collect();
        for addr in &absent {
            let acct = state.get_or_default_account_mut(addr);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some([1u8; 32]);
            acct.incentive_eligible = true;
            acct.micro_algos = 1_000_000;
        }

        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            None,
            Some(absent),
        );

        let result = apply_block_validating(&mut state, &block);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("greater than expected"),
            "expected absent overflow error, got: {}",
            err_msg
        );
    }

    #[test]
    fn test_absent_at_max_succeeds() {
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(fee_sink, 0)], fee_sink);

        // Create exactly 32 absent addresses (max is 32 for V41).
        let absent: Vec<Address> = (0..32u8).map(|i| Address([100 + i; 32])).collect();
        for addr in &absent {
            let acct = state.get_or_default_account_mut(addr);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some([1u8; 32]);
            acct.incentive_eligible = true;
            acct.micro_algos = 1_000_000;
        }

        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            None,
            Some(absent.clone()),
        );

        apply_block(&mut state, &block).unwrap();

        // All 32 accounts should be suspended (Offline, not incentive eligible).
        for addr in &absent {
            let acct = state.get_account(addr).unwrap();
            assert_eq!(acct.status, AccountStatus::Offline);
            assert!(!acct.incentive_eligible);
        }
    }

    #[test]
    fn test_eob_error_rolls_back_partial_mutations() {
        // In validate mode: expired is valid (1 addr, max=32), but absent
        // exceeds max (33 addresses). The expired validate+apply will succeed,
        // then absent validate will fail. The rollback guard should revert
        // all end-of-block mutations.
        let expired_addr = Address([10u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state =
            make_state_with_accounts(&[(expired_addr, 5_000_000), (fee_sink, 0)], fee_sink);

        // Set up expired account as Online with expired keys.
        {
            let acct = state.get_or_default_account_mut(&expired_addr);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some([1u8; 32]);
            acct.selection_id = Some([2u8; 32]);
            acct.vote_key_dilution = 50;
            acct.incentive_eligible = true;
            acct.vote_last_valid = 0; // Expired (< round 1)
        }

        let absent: Vec<Address> = (0..33u8).map(|i| Address([200 + i; 32])).collect();
        for addr in &absent {
            let acct = state.get_or_default_account_mut(addr);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some([1u8; 32]);
            acct.incentive_eligible = true;
            acct.micro_algos = 1_000_000;
        }

        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            Some(vec![expired_addr]),
            Some(absent),
        );

        let result = apply_block_validating(&mut state, &block);
        assert!(result.is_err());

        // The expired account should be ROLLED BACK to Online with keys intact.
        let acct = state.get_account(&expired_addr).unwrap();
        assert_eq!(
            acct.status,
            AccountStatus::Online,
            "expired account should be rolled back to Online"
        );
        assert!(
            acct.vote_id.is_some(),
            "expired account vote_id should be rolled back"
        );
    }

    // ── Cheap/free heartbeat path tests ─────────────────────────────────

    /// Helper: build a minimal msgpack-encoded block header for challenge lookup.
    /// The header contains the seed and protocol version needed by `find_challenge`.
    fn make_challenge_header_data(seed: &[u8; 32], proto: &str) -> Vec<u8> {
        use serde::Serialize;
        use serde_bytes::ByteBuf;

        #[derive(Serialize)]
        struct MinHeader {
            #[serde(rename = "seed")]
            seed: ByteBuf,
            #[serde(rename = "proto")]
            proto: String,
            #[serde(rename = "rnd")]
            rnd: u64,
        }

        let hdr = MinHeader {
            seed: ByteBuf::from(seed.to_vec()),
            proto: proto.to_string(),
            rnd: 0,
        };
        rmp_serde::to_vec_named(&hdr).expect("encode block header")
    }

    /// Helper: create an ApplyContext with V41 consensus parameters.
    fn make_v41_apply_context(fee_sink: Address, round: u64) -> ApplyContext {
        use algo_types::consensus::consensus_params_for_version;
        let consensus =
            consensus_params_for_version(algo_types::consensus::CONSENSUS_V41).expect("V41 params");
        ApplyContext {
            rewards_level: 0,
            fee_sink,
            round,
            mode: ApplyMode::Replay,
            validate: false,
            caller_tracks_leases: false,
            checkdup: None,
            generate: false,
            latest_timestamp: 0,
            genesis_hash: [0u8; 32],
            txn_counter: Cell::new(0),
            fees_collected: Cell::new(0),
            state_proof_next: Cell::new(0),
            prev_header: RefCell::new(None),
            fee_credit: Cell::new(0),
            fee_residue: Cell::new(0),
            txn_index: Cell::new(0),
            consensus,
            avm_overrides: Default::default(),
            failed_eval_delta: Cell::new(None),
            kv_mods_recorder: None,
            avm_timing: Default::default(),
        }
    }

    fn apply_context_for_version(fee_sink: Address, round: u64, version: &str) -> ApplyContext {
        use algo_types::consensus::consensus_params_for_version;
        let consensus = consensus_params_for_version(version).expect("known version");
        ApplyContext {
            rewards_level: 100,
            fee_sink,
            round,
            mode: ApplyMode::Replay,
            validate: false,
            caller_tracks_leases: false,
            checkdup: None,
            generate: false,
            latest_timestamp: 0,
            genesis_hash: [0u8; 32],
            txn_counter: Cell::new(0),
            fees_collected: Cell::new(0),
            state_proof_next: Cell::new(0),
            prev_header: RefCell::new(None),
            fee_credit: Cell::new(0),
            fee_residue: Cell::new(0),
            txn_index: Cell::new(0),
            consensus,
            avm_overrides: Default::default(),
            failed_eval_delta: Cell::new(None),
            kv_mods_recorder: None,
            avm_timing: Default::default(),
        }
    }

    /// UnfundedSenders (go-algorand v34+, `config/consensus.go`) activation
    /// boundary: a zero-balance, zero-fee sender (e.g. a fee-pooled group
    /// member) must not be forced into on-disk existence merely by a
    /// rewards-bookkeeping write when the transaction doesn't otherwise move
    /// algos through it.
    ///
    /// Before v34, the write always happens (a bumped `RewardsBase` makes the
    /// account no longer equal to `AccountData::default()`), which then trips
    /// the post-transaction min-balance check for a genuinely zero-balance
    /// account -- this is the actual historical bug `UnfundedSenders` fixes:
    /// pre-v34, a truly zero-balance account could not act as a transaction
    /// sender at all, even paying zero fee.
    #[test]
    fn unfunded_senders_skips_write_for_zero_balance_zero_fee_sender() {
        let sender = Address([7u8; 32]);
        let fee_sink = Address([3u8; 32]);

        // ── Pre-v34: the rewards-bookkeeping write happens unconditionally,
        // touching the zero-balance sender into existence and tripping the
        // min-balance check. ──
        let mut store_pre = LedgerState::new();
        store_pre.fee_sink = fee_sink;
        let ctx_pre = apply_context_for_version(fee_sink, 1, algo_types::consensus::CONSENSUS_V33);
        assert!(!ctx_pre.consensus.unfunded_senders);
        let txn_pre = pay_txn(sender, Address::default(), 0, 0);
        let err = apply_transaction(&mut store_pre, &txn_pre, &ctx_pre, 0)
            .expect_err("pre-v34 must reject a zero-balance sender (min balance violation)");
        assert_eq!(
            err.to_string(),
            format!("account {sender} balance 0 below min 100000 (0 assets)")
        );

        // ── v34+: the write is skipped -- the sender stays fully
        // non-existent, so the min-balance check never sees it. ──
        let mut store_post = LedgerState::new();
        store_post.fee_sink = fee_sink;
        let ctx_post = apply_context_for_version(fee_sink, 1, algo_types::consensus::CONSENSUS_V34);
        assert!(ctx_post.consensus.unfunded_senders);
        let txn_post = pay_txn(sender, Address::default(), 0, 0);
        apply_transaction(&mut store_post, &txn_post, &ctx_post, 0).expect("apply v34+");
        assert!(
            store_post.get_account(&sender).is_none(),
            "v34+ must leave a zero-balance, zero-fee sender fully unwritten"
        );
    }

    /// Issue #1654 (live mainnet block 65539696): a zero-amount payment to a
    /// non-existent account must leave the receiver non-existent. go's
    /// `roundCowState.Move` only writes the receiver when
    /// `!amt.IsZero() || rewardUnits > 0 || !UnfundedSenders`; writing the
    /// rewards-bookkeeping update instead made the empty receiver non-default
    /// (`rewards_base` = current level) and tripped the min-balance check
    /// ("balance 0 below min 100000 (0 assets)").
    #[test]
    fn unfunded_senders_zero_amount_payment_leaves_empty_receiver_unwritten() {
        let sender = Address([7u8; 32]);
        let receiver = Address([8u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut store = make_state_with_accounts(&[(sender, 900_000), (fee_sink, 0)], fee_sink);
        let mut ctx = apply_context_for_version(fee_sink, 1, algo_types::consensus::CONSENSUS_V34);
        ctx.rewards_level = 12_345;
        assert!(ctx.consensus.unfunded_senders);
        let txn = pay_txn(sender, receiver, 0, 1_000);
        apply_transaction(&mut store, &txn, &ctx, 0)
            .expect("zero-amount pay to an empty account must apply");
        assert!(
            store.get_account(&receiver).is_none(),
            "an untouched empty receiver must stay non-existent"
        );
        // A second zero-amount pay to the same account (live block 65539712)
        // must apply as well.
        let ctx2 = {
            let mut c =
                apply_context_for_version(fee_sink, 2, algo_types::consensus::CONSENSUS_V34);
            c.rewards_level = 12_345;
            c
        };
        apply_transaction(&mut store, &pay_txn(sender, receiver, 0, 1_000), &ctx2, 0)
            .expect("second zero-amount pay to the same empty account must apply");
        assert!(store.get_account(&receiver).is_none());
    }

    /// Issue #1729 (live mainnet round 65723764 -> 65723784, shadow-execute
    /// finding): a `pay` of amount 0 whose receiver is also its
    /// `close_remainder_to` into a non-existent account. go's `Move` skips the
    /// zero-amount receiver write, but the following close `Move` (closing
    /// amount > 0) writes the account with `WithUpdatedRewards`, i.e.
    /// `rewards_base` = current level. algod-rust skipped the receiver in the
    /// rewards pass and `apply_pay` then credited the close-to account with
    /// `rewards_base` still 0, so its next transaction computed a bogus
    /// `sender_rewards` (go recorded 0).
    #[test]
    fn issue_1729_close_to_new_receiver_gets_rewards_base_stamped() {
        let closer = Address([7u8; 32]);
        let target = Address([8u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut store = make_state_with_accounts(&[(closer, 2_000_000), (fee_sink, 0)], fee_sink);
        let mut ctx = apply_context_for_version(fee_sink, 1, algo_types::consensus::CONSENSUS_V34);
        ctx.rewards_level = 218_288;
        assert!(ctx.consensus.unfunded_senders);
        let mut closer_acct = store.get_account(&closer).unwrap().clone();
        closer_acct.rewards_base = 218_288;
        crate::store_trait::LedgerStore::set_account(&mut store, &closer, closer_acct);

        let mut close = pay_txn(closer, target, 0, 1_000);
        close.txn.close_remainder_to = target;
        let ad = apply_transaction(&mut store, &close, &ctx, 0).expect("close must apply");
        assert_eq!(ad.closing_amount, 1_999_000);
        let t = store
            .get_account(&target)
            .expect("close-to account written");
        assert_eq!(t.micro_algos, 1_999_000);
        assert_eq!(
            t.rewards_base, 218_288,
            "go's close Move stamps rewards_base at the current level"
        );

        // The target's next transaction must record zero SenderRewards.
        let other = Address([9u8; 32]);
        let ad2 = apply_transaction(
            &mut store,
            &pay_txn(target, other, 1_000_000, 1_000),
            &ctx,
            0,
        )
        .expect("follow-up pay must apply");
        assert_eq!(ad2.sender_rewards, 0);
    }

    fn issue_1729_ctx(fee_sink: Address, version: &str) -> ApplyContext {
        let mut ctx = apply_context_for_version(fee_sink, 1, version);
        ctx.rewards_level = 218_288;
        ctx
    }

    fn issue_1729_set_base(store: &mut LedgerState, addr: Address, base: u64) {
        let mut a = store.get_account(&addr).unwrap().clone();
        a.rewards_base = base;
        crate::store_trait::LedgerStore::set_account(store, &addr, a);
    }

    /// (a) closing amount 0: go's close `Move` skips the write, so a
    /// zero-amount receiver that is also the close-to target stays absent.
    #[test]
    fn issue_1729_zero_closing_amount_does_not_materialise_close_to() {
        let closer = Address([7u8; 32]);
        let target = Address([8u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut store = make_state_with_accounts(&[(closer, 1_000), (fee_sink, 0)], fee_sink);
        let ctx = issue_1729_ctx(fee_sink, algo_types::consensus::CONSENSUS_V34);
        issue_1729_set_base(&mut store, closer, 218_288);
        let mut close = pay_txn(closer, target, 0, 1_000);
        close.txn.close_remainder_to = target;
        let ad = apply_transaction(&mut store, &close, &ctx, 0).expect("close must apply");
        assert_eq!(ad.closing_amount, 0);
        assert!(store.get_account(&target).is_none());
    }

    /// Sibling (issue #1729 audit): a close-to account distinct from the
    /// receiver, with closing amount 0, must not be materialised either
    /// (go `Move`: `!amt.IsZero() || units > 0 || !UnfundedSenders`).
    #[test]
    fn issue_1729_distinct_close_to_with_zero_closing_amount_stays_absent() {
        let closer = Address([7u8; 32]);
        let receiver = Address([8u8; 32]);
        let target = Address([6u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut store =
            make_state_with_accounts(&[(closer, 1_000 + 500_000), (fee_sink, 0)], fee_sink);
        let ctx = issue_1729_ctx(fee_sink, algo_types::consensus::CONSENSUS_V34);
        issue_1729_set_base(&mut store, closer, 218_288);
        let mut close = pay_txn(closer, receiver, 500_000, 1_000);
        close.txn.close_remainder_to = target;
        let ad = apply_transaction(&mut store, &close, &ctx, 0).expect("close must apply");
        assert_eq!(ad.closing_amount, 0);
        assert!(
            store.get_account(&target).is_none(),
            "an untouched empty close-to account must stay non-existent"
        );
    }

    /// Distinct close-to account with closing amount > 0 is stamped and
    /// credited.
    #[test]
    fn issue_1729_distinct_close_to_with_funds_is_stamped() {
        let closer = Address([7u8; 32]);
        let receiver = Address([8u8; 32]);
        let target = Address([6u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut store = make_state_with_accounts(&[(closer, 2_000_000), (fee_sink, 0)], fee_sink);
        let ctx = issue_1729_ctx(fee_sink, algo_types::consensus::CONSENSUS_V34);
        issue_1729_set_base(&mut store, closer, 218_288);
        let mut close = pay_txn(closer, receiver, 500_000, 1_000);
        close.txn.close_remainder_to = target;
        let ad = apply_transaction(&mut store, &close, &ctx, 0).expect("close must apply");
        assert_eq!(ad.closing_amount, 1_499_000);
        let t = store.get_account(&target).unwrap();
        assert_eq!((t.micro_algos, t.rewards_base), (1_499_000, 218_288));
        assert_eq!(ad.close_rewards, 0);
    }

    /// Review regression guard: amount > 0 paid to a fresh receiver that is
    /// also the close-to target. go's `Move` credits the receiver with
    /// `WithUpdatedRewards` at the current level before adding the amount,
    /// then the close `Move` repeats it for the closer; neither accrues a
    /// reward on an empty account and both leave `rewards_base` = level.
    fn issue_1729_run_receiver_is_close_to(closer_balance: u64) -> (ApplyData, LedgerState) {
        let closer = Address([7u8; 32]);
        let target = Address([8u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut store =
            make_state_with_accounts(&[(closer, closer_balance), (fee_sink, 0)], fee_sink);
        let ctx = issue_1729_ctx(fee_sink, algo_types::consensus::CONSENSUS_V34);
        issue_1729_set_base(&mut store, closer, 218_288);
        let mut close = pay_txn(closer, target, 5_000_000, 1_000);
        close.txn.close_remainder_to = target;
        let ad = apply_transaction(&mut store, &close, &ctx, 0).expect("close must apply");
        (ad, store)
    }

    #[test]
    fn issue_1729_receiver_is_close_to_amount_and_closing_amount_positive() {
        let (ad, store) = issue_1729_run_receiver_is_close_to(8_000_000);
        assert_eq!(ad.closing_amount, 2_999_000);
        let t = store.get_account(&Address([8u8; 32])).unwrap();
        assert_eq!((t.micro_algos, t.rewards_base), (7_999_000, 218_288));
        assert_eq!((ad.receiver_rewards, ad.close_rewards), (0, 0));
        assert_eq!(t.rewarded_micro_algos, 0);
    }

    #[test]
    fn issue_1729_receiver_is_close_to_amount_positive_closing_amount_zero() {
        let (ad, store) = issue_1729_run_receiver_is_close_to(5_001_000);
        assert_eq!(ad.closing_amount, 0);
        let t = store.get_account(&Address([8u8; 32])).unwrap();
        assert_eq!((t.micro_algos, t.rewards_base), (5_000_000, 218_288));
        assert_eq!((ad.receiver_rewards, ad.close_rewards), (0, 0));
    }

    /// Original behaviour: amount > 0 to a fresh receiver distinct from the
    /// close-to target is stamped (by the rewards pass) as before.
    #[test]
    fn issue_1729_fresh_receiver_amount_positive_distinct_close_to() {
        let closer = Address([7u8; 32]);
        let receiver = Address([8u8; 32]);
        let target = Address([6u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut store = make_state_with_accounts(&[(closer, 8_000_000), (fee_sink, 0)], fee_sink);
        let ctx = issue_1729_ctx(fee_sink, algo_types::consensus::CONSENSUS_V34);
        issue_1729_set_base(&mut store, closer, 218_288);
        let mut close = pay_txn(closer, receiver, 5_000_000, 1_000);
        close.txn.close_remainder_to = target;
        let ad = apply_transaction(&mut store, &close, &ctx, 0).unwrap();
        let r = store.get_account(&receiver).unwrap();
        assert_eq!((r.micro_algos, r.rewards_base), (5_000_000, 218_288));
        let t = store.get_account(&target).unwrap();
        assert_eq!((t.micro_algos, t.rewards_base), (2_999_000, 218_288));
        assert_eq!((ad.receiver_rewards, ad.close_rewards), (0, 0));
    }

    /// (b) pre-UnfundedSenders protocol: the rewards pass writes everything,
    /// and the close-to target ends up stamped exactly once.
    #[test]
    fn issue_1729_pre_unfunded_senders_protocol_stamps_close_to() {
        let closer = Address([7u8; 32]);
        let target = Address([8u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut store = make_state_with_accounts(&[(closer, 2_000_000), (fee_sink, 0)], fee_sink);
        let ctx = issue_1729_ctx(fee_sink, algo_types::consensus::CONSENSUS_V33);
        assert!(!ctx.consensus.unfunded_senders);
        issue_1729_set_base(&mut store, closer, 218_288);
        let mut close = pay_txn(closer, target, 0, 1_000);
        close.txn.close_remainder_to = target;
        apply_transaction(&mut store, &close, &ctx, 0).expect("close must apply");
        let t = store.get_account(&target).unwrap();
        assert_eq!((t.micro_algos, t.rewards_base), (1_999_000, 218_288));
    }

    /// (c) an existing zero-balance close-to account that still holds an
    /// asset (stale `rewards_base`) is brought to the current level.
    #[test]
    fn issue_1729_existing_zero_balance_close_to_with_assets_is_stamped() {
        let closer = Address([7u8; 32]);
        let target = Address([8u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut store = make_state_with_accounts(&[(closer, 2_000_000), (fee_sink, 0)], fee_sink);
        let ctx = issue_1729_ctx(fee_sink, algo_types::consensus::CONSENSUS_V34);
        issue_1729_set_base(&mut store, closer, 218_288);
        let stale = algo_types::AccountData {
            total_assets_opted_in: 1,
            rewards_base: 5,
            ..Default::default()
        };
        crate::store_trait::LedgerStore::set_account(&mut store, &target, stale);
        let mut close = pay_txn(closer, target, 0, 1_000);
        close.txn.close_remainder_to = target;
        apply_transaction(&mut store, &close, &ctx, 0).expect("close must apply");
        let t = store.get_account(&target).unwrap();
        assert_eq!((t.micro_algos, t.rewards_base), (1_999_000, 218_288));
        assert_eq!(t.rewards_base, ctx.rewards_level);
        assert_eq!(t.rewarded_micro_algos, 0);
    }

    /// (d) a close that fails after the rewards pass (sender holds an asset)
    /// leaves no stamp/materialisation of the target and no change to the sender.
    #[test]
    fn issue_1729_failed_close_leaves_target_untouched() {
        let closer = Address([7u8; 32]);
        let target = Address([8u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut store = make_state_with_accounts(&[(closer, 2_000_000), (fee_sink, 0)], fee_sink);
        let ctx = issue_1729_ctx(fee_sink, algo_types::consensus::CONSENSUS_V34);
        let mut a = store.get_account(&closer).unwrap().clone();
        a.rewards_base = 218_288;
        a.total_assets_opted_in = 1;
        crate::store_trait::LedgerStore::set_account(&mut store, &closer, a);
        let before = store.get_account(&closer).unwrap().clone();
        let mut close = pay_txn(closer, target, 0, 1_000);
        close.txn.close_remainder_to = target;
        apply_transaction(&mut store, &close, &ctx, 0).expect_err("close with assets must fail");
        assert!(store.get_account(&target).is_none());
        assert_eq!(store.get_account(&closer).unwrap(), &before);
    }

    /// Issue #1654 (live mainnet block 65549710): go checks minimum balances
    /// once per top-level transaction, so an inner transaction (depth > 0)
    /// may transiently leave an account below its minimum while replaying.
    #[test]
    fn replay_defers_min_balance_check_for_inner_transactions() {
        let sender = Address([7u8; 32]);
        let receiver = Address([8u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let ctx = apply_context_for_version(fee_sink, 1, algo_types::consensus::CONSENSUS_V34);
        let txn = pay_txn(sender, receiver, 100_000, 0);

        let mut top = make_state_with_accounts(&[(sender, 150_000), (fee_sink, 0)], fee_sink);
        let err = apply_transaction(&mut top, &txn, &ctx, 0)
            .expect_err("top-level payment below min balance must be rejected");
        // go `MinBalanceError`, typed; the group loops add the txid frame
        assert_eq!(
            err.to_string(),
            format!("account {sender} balance 50000 below min 100000 (0 assets)")
        );
        assert!(matches!(
            err,
            AlgoError::Rejected {
                class: algo_error::RejectClass::MinBalance,
                ..
            }
        ));

        let mut inner = make_state_with_accounts(&[(sender, 150_000), (fee_sink, 0)], fee_sink);
        apply_transaction(&mut inner, &txn, &ctx, 1)
            .expect("an inner transaction may transiently dip below the minimum");
    }

    /// Issue #1657: the once-per-top-level-transaction minimum-balance rule
    /// is not a replay-only relaxation. go's `BlockEvaluator.transaction`
    /// (`ledger/eval/eval.go`) checks minimum balances after the whole
    /// top-level transaction in every evaluation path (txpool, proposal,
    /// validation, simulate), so a non-replay inner transaction (depth > 0)
    /// must not be rejected for transiently dipping below the minimum, while
    /// the top-level (depth 0) check is unchanged.
    #[test]
    fn execute_defers_min_balance_check_for_inner_transactions() {
        let sender = Address([7u8; 32]);
        let receiver = Address([8u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut ctx = apply_context_for_version(fee_sink, 1, algo_types::consensus::CONSENSUS_V34);
        ctx.mode = ApplyMode::Execute;
        let txn = pay_txn(sender, receiver, 100_000, 0);

        let mut top = make_state_with_accounts(&[(sender, 150_000), (fee_sink, 0)], fee_sink);
        let err = apply_transaction(&mut top, &txn, &ctx, 0)
            .expect_err("top-level payment below min balance must be rejected");
        // go `MinBalanceError`, typed; the group loops add the txid frame
        assert_eq!(
            err.to_string(),
            format!("account {sender} balance 50000 below min 100000 (0 assets)")
        );
        assert!(matches!(
            err,
            AlgoError::Rejected {
                class: algo_error::RejectClass::MinBalance,
                ..
            }
        ));

        let mut inner = make_state_with_accounts(&[(sender, 150_000), (fee_sink, 0)], fee_sink);
        apply_transaction(&mut inner, &txn, &ctx, 1)
            .expect("a non-replay inner transaction may transiently dip below the minimum");
    }

    /// Issue #1657, end to end in `ApplyMode::Execute`: an app call whose
    /// first inner payment takes the app account below its minimum balance
    /// and whose second inner payment (close-out) empties it must apply --
    /// go checks minimum balances once, after the whole top-level
    /// transaction, and a fully-emptied account is exempt.
    #[test]
    fn execute_app_call_inner_pay_may_dip_below_min_then_close_out() {
        let creator = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let rewards_pool = Address([9u8; 32]);
        let mut state = make_state_with_accounts(
            &[
                (creator, 20_000_000),
                (fee_sink, 0),
                (rewards_pool, TEST_POOL_MIN_BALANCE),
            ],
            fee_sink,
        );
        state.rewards_pool = rewards_pool;

        let approval_src = "#pragma version 8
            txn ApplicationID
            bz approve
            itxn_begin
            int pay
            itxn_field TypeEnum
            txn Sender
            itxn_field Receiver
            int 250000
            itxn_field Amount
            itxn_next
            int pay
            itxn_field TypeEnum
            txn Sender
            itxn_field Receiver
            txn Sender
            itxn_field CloseRemainderTo
            itxn_submit
            approve:
            int 1
            return
";
        let approval = algo_avm::assembler::assemble_string(approval_src)
            .expect("approval program must assemble")
            .program;
        let clear = algo_avm::assembler::assemble_string(
            "#pragma version 8
int 1
return
",
        )
        .expect("clear program must assemble")
        .program;

        let mk_block = |round: u64, payset: Vec<SignedTransaction>| Block {
            round: Round(round),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset,
            ..Block::default()
        };

        let mut create = SignedTransaction::default();
        create.txn.txn_type = "appl".into();
        create.txn.sender = creator;
        create.txn.fee = 1_000;
        create.txn.approval_program = Some(serde_bytes::ByteBuf::from(approval));
        create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(clear));
        fund_test_rewards_pool(&mut state);
        let delta1 =
            apply_block_with_delta_mode(&mut state, &mk_block(1, vec![create]), ApplyMode::Execute)
                .unwrap();
        let (&app_id, _) = delta1.creatables.iter().next().unwrap();
        let app_addr = Address(crate::avm_context::app_address(app_id));

        // 300_000 -> 50_000 after the first inner pay (below the 100_000
        // minimum), then 0 after the close-out.
        let fund = pay_txn(creator, app_addr, 300_000, 1_000);
        apply_block_with_delta_mode(&mut state, &mk_block(2, vec![fund]), ApplyMode::Execute)
            .unwrap();

        let mut call = SignedTransaction::default();
        call.txn.txn_type = "appl".into();
        call.txn.sender = creator;
        call.txn.fee = 3_000;
        call.txn.application_id = app_id;
        apply_block_with_delta_mode(&mut state, &mk_block(3, vec![call]), ApplyMode::Execute)
            .expect("inner dip below min followed by close-out must apply in Execute mode");
        assert!(
            state
                .get_account(&app_addr)
                .map(|a| a.micro_algos == 0)
                .unwrap_or(true),
            "app account must have been closed out"
        );
    }

    // ---------------------------------------------------------------------
    // FeesCollected counts inner-transaction fees (issue #1908)
    // ---------------------------------------------------------------------

    /// State at round 2 holding an app that, when called, pays a 1_000 inner
    /// fee (inner `pay` of 1 microAlgo to the caller), plus the round-3 call
    /// block: top-level fee 1_000 + inner fee 1_000 = 2_000 collected.
    fn issue_1908_fixture() -> (LedgerState, Block) {
        let creator = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let rewards_pool = Address([9u8; 32]);
        let mut state = make_state_with_accounts(
            &[
                (creator, 20_000_000),
                (fee_sink, 0),
                (rewards_pool, TEST_POOL_MIN_BALANCE),
            ],
            fee_sink,
        );
        state.rewards_pool = rewards_pool;
        let approval = algo_avm::assembler::assemble_string(
            "#pragma version 8
            txn ApplicationID
            bz approve
            itxn_begin
            int pay
            itxn_field TypeEnum
            txn Sender
            itxn_field Receiver
            int 1
            itxn_field Amount
            int 1000
            itxn_field Fee
            itxn_submit
            approve:
            int 1
            return
",
        )
        .expect("approval must assemble")
        .program;
        let clear = algo_avm::assembler::assemble_string(
            "#pragma version 8
int 1
return
",
        )
        .expect("clear must assemble")
        .program;
        let mk_block = |round: u64, payset: Vec<SignedTransaction>| Block {
            round: Round(round),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset,
            ..Block::default()
        };
        let mut create = SignedTransaction::default();
        create.txn.txn_type = "appl".into();
        create.txn.sender = creator;
        create.txn.fee = 1_000;
        create.txn.approval_program = Some(serde_bytes::ByteBuf::from(approval));
        create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(clear));
        fund_test_rewards_pool(&mut state);
        let delta1 =
            apply_block_with_delta_mode(&mut state, &mk_block(1, vec![create]), ApplyMode::Execute)
                .unwrap();
        let (&app_id, _) = delta1.creatables.iter().next().unwrap();
        let app_addr = Address(crate::avm_context::app_address(app_id));
        let fund = pay_txn(creator, app_addr, 300_000, 1_000);
        apply_block_with_delta_mode(&mut state, &mk_block(2, vec![fund]), ApplyMode::Execute)
            .unwrap();

        let mut call = SignedTransaction::default();
        call.txn.txn_type = "appl".into();
        call.txn.sender = creator;
        call.txn.fee = 1_000;
        call.txn.application_id = app_id;
        let mut block = mk_block(3, vec![call]);
        block.proposer = Address([0xAB; 32]);
        block.fees_collected = 2_000;
        (state, block)
    }

    /// go `takeFee` also counts every paid inner-transaction fee: the header
    /// carrying top-level + inner fees passes the sync-apply
    /// `validateForPayouts`, the top-level sum alone is rejected.
    #[test]
    fn issue_1908_sync_apply_counts_inner_transaction_fees() {
        let (mut state, block) = issue_1908_fixture();
        apply_block_executing_app_calls(&mut state, &block)
            .expect("FeesCollected = top-level + inner fees must be accepted");

        let (mut state, mut block) = issue_1908_fixture();
        block.fees_collected = 1_000; // the top-level-only sum (the old bug)
        let err = apply_block_executing_app_calls(&mut state, &block).unwrap_err();
        assert!(
            matches!(err, AlgoError::PayoutViolation { .. })
                && err
                    .to_string()
                    .contains("fees collected wrong: 1000 != 2000"),
            "{err}"
        );
    }

    /// The same holds when the block is replayed from its recorded ApplyData
    /// (`ApplyMode::Replay`, which applies the recorded inner transactions):
    /// the live fast-catchup path of mainnet block 65929681.
    #[test]
    fn issue_1908_replay_counts_inner_transaction_fees() {
        let (mut exec_state, block) = issue_1908_fixture();
        let mut ad: Vec<ApplyData> = Vec::new();
        let mut probe = ExecProbe::default();
        apply_block_impl_probe(
            &mut exec_state,
            &block,
            ApplyMode::Execute,
            false,
            None,
            None,
            Some(&mut ad),
            None,
            true,
            Some(&mut probe),
        )
        .unwrap();
        assert_eq!(probe.out.final_fees_collected, 2_000);
        // Record the executed ApplyData the way the proposer puts it in a block.
        let mut recorded = block.clone();
        for (stx, ad) in recorded.payset.iter_mut().zip(&ad) {
            stx.eval_delta = ad.eval_delta.clone();
        }
        assert!(recorded.payset[0].eval_delta.is_some());

        let (mut state, _) = issue_1908_fixture();
        apply_block_checking_payouts(&mut state, &recorded, ApplyMode::Replay)
            .expect("replayed FeesCollected must include the recorded inner fee");

        let (mut state, _) = issue_1908_fixture();
        recorded.fees_collected = 1_000;
        let err =
            apply_block_checking_payouts(&mut state, &recorded, ApplyMode::Replay).unwrap_err();
        assert!(
            err.to_string()
                .contains("fees collected wrong: 1000 != 2000"),
            "{err}"
        );
    }

    /// Fees whose sender is the fee sink are not collected, top-level or inner
    /// (go `takeFee`: no net algos reach the sink).
    #[test]
    fn issue_1908_fee_sink_sender_fees_are_not_collected() {
        let sink = Address([3u8; 32]);
        let other = Address([1u8; 32]);
        let mut store = make_state_with_accounts(&[(sink, 5_000_000), (other, 5_000_000)], sink);
        let mut ctx = apply_context_for_version(sink, 1, algo_types::consensus::CONSENSUS_V41);
        ctx.rewards_level = 0;
        for depth in [0u32, 1] {
            apply_transaction(&mut store, &pay_txn(sink, other, 10, 1_000), &ctx, depth).unwrap();
            assert_eq!(
                ctx.fees_collected.get(),
                0,
                "sink-paid fee at depth {depth}"
            );
        }
        apply_transaction(&mut store, &pay_txn(other, sink, 10, 1_000), &ctx, 1).unwrap();
        assert_eq!(
            ctx.fees_collected.get(),
            1_000,
            "inner fee of a normal sender"
        );
    }

    /// (e) Issue #1731: an app account closed out by an inner `pay` (amount 0,
    /// receiver == close_remainder_to == a fresh account) must leave the
    /// target stamped at the block's rewards level, as go's close `Move`
    /// does for inner transactions too (`Perform` -> `apply.Payment` ->
    /// `roundCowState.Move`, `ledger/eval/applications.go`/`eval.go`).
    #[test]
    fn issue_1729_execute_inner_pay_close_to_new_account_gets_rewards_base() {
        let creator = Address([1u8; 32]);
        let target = Address([5u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let rewards_pool = Address([9u8; 32]);
        let mut state = make_state_with_accounts(
            &[
                (creator, 20_000_000),
                (fee_sink, 0),
                (rewards_pool, 10_000_000_000),
            ],
            fee_sink,
        );
        state.rewards_pool = rewards_pool;
        issue_1729_set_base(&mut state, creator, 218_288);
        let target_hex: String = target.0.iter().map(|b| format!("{b:02x}")).collect();
        let approval_src = format!(
            "#pragma version 8
            txn ApplicationID
            bz approve
            itxn_begin
            int pay
            itxn_field TypeEnum
            byte 0x{target_hex}
            itxn_field Receiver
            byte 0x{target_hex}
            itxn_field CloseRemainderTo
            itxn_submit
            approve:
            int 1
            return
"
        );
        let approval = algo_avm::assembler::assemble_string(&approval_src)
            .expect("approval program must assemble")
            .program;
        let clear = algo_avm::assembler::assemble_string(
            "#pragma version 8
int 1
return
",
        )
        .unwrap()
        .program;
        let mk_block = |round: u64, payset: Vec<SignedTransaction>| Block {
            round: Round(round),
            fee_sink,
            rewards_pool,
            rewards_level: 218_288,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset,
            ..Block::default()
        };
        let mut create = SignedTransaction::default();
        create.txn.txn_type = "appl".into();
        create.txn.sender = creator;
        create.txn.fee = 1_000;
        create.txn.approval_program = Some(serde_bytes::ByteBuf::from(approval));
        create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(clear));
        let d1 =
            apply_block_with_delta_mode(&mut state, &mk_block(1, vec![create]), ApplyMode::Execute)
                .unwrap();
        let (&app_id, _) = d1.creatables.iter().next().unwrap();
        let app_addr = Address(crate::avm_context::app_address(app_id));
        let fund = pay_txn(creator, app_addr, 300_000, 1_000);
        apply_block_with_delta_mode(&mut state, &mk_block(2, vec![fund]), ApplyMode::Execute)
            .unwrap();
        let mut call = SignedTransaction::default();
        call.txn.txn_type = "appl".into();
        call.txn.sender = creator;
        call.txn.fee = 2_000;
        call.txn.application_id = app_id;
        // go's `assignAccount`: the inner Receiver must be available (#2669).
        call.txn.accounts = Some(vec![target]);
        apply_block_with_delta_mode(&mut state, &mk_block(3, vec![call]), ApplyMode::Execute)
            .expect("inner close-out must apply");
        let t = state
            .get_account(&target)
            .expect("close-to account written");
        assert_eq!(t.micro_algos, 300_000);
        assert_eq!(t.rewards_base, 218_288);
    }

    /// Issue #1732: a NotParticipating pay receiver/sender keeps its
    /// `rewards_base` through the top-level rewards pass (go's
    /// `WithUpdatedRewards` returns it unchanged).
    #[test]
    fn issue_1732_not_participating_accounts_keep_rewards_base_through_pay() {
        let sender = Address([1u8; 32]);
        let receiver = Address([5u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let rewards_pool = Address([9u8; 32]);
        let mut state = make_state_with_accounts(
            &[
                (sender, 20_000_000),
                (receiver, 5_000_000),
                (fee_sink, 0),
                (rewards_pool, 10_000_000),
            ],
            fee_sink,
        );
        state.rewards_pool = rewards_pool;
        for a in [sender, receiver] {
            let mut acct = state.get_account(&a).unwrap().clone();
            acct.rewards_base = 5;
            acct.status = algo_types::AccountStatus::NotParticipating;
            crate::store_trait::LedgerStore::set_account(&mut state, &a, acct);
        }
        let block = Block {
            round: Round(1),
            fee_sink,
            rewards_pool,
            rewards_level: 218_288,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![pay_txn(sender, receiver, 1_000, 1_000)],
            ..Block::default()
        };
        apply_block_with_delta_mode(&mut state, &block, ApplyMode::Execute).unwrap();
        for a in [sender, receiver] {
            let acct = state.get_account(&a).unwrap();
            assert_eq!(acct.rewards_base, 5, "NotParticipating base must not move");
            assert_eq!(acct.rewarded_micro_algos, 0);
        }
        assert_eq!(state.get_account(&receiver).unwrap().micro_algos, 5_001_000);
    }

    /// Issue #1731: an inner `pay` to an existing account with pending rewards
    /// must bring BOTH sides up to the block's rewards level exactly like go's
    /// `Move` (`WithUpdatedRewards` on sender and receiver,
    /// `ledger/eval/eval.go` ~L567-618), and record the inner
    /// `SenderRewards`/`ReceiverRewards` in the inner ApplyData.
    #[test]
    fn issue_1731_execute_inner_pay_applies_rewards_to_sender_and_receiver() {
        let creator = Address([1u8; 32]);
        let target = Address([5u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let rewards_pool = Address([9u8; 32]);
        let mut state = make_state_with_accounts(
            &[
                (creator, 20_000_000),
                (target, 5_000_000),
                (fee_sink, 0),
                (rewards_pool, 10_000_000),
            ],
            fee_sink,
        );
        state.rewards_pool = rewards_pool;
        issue_1729_set_base(&mut state, creator, 218_288);
        issue_1729_set_base(&mut state, target, 218_000);
        let target_hex: String = target.0.iter().map(|b| format!("{b:02x}")).collect();
        let approval_src = format!(
            "#pragma version 8
            txn ApplicationID
            bz approve
            itxn_begin
            int pay
            itxn_field TypeEnum
            byte 0x{target_hex}
            itxn_field Receiver
            int 1000
            itxn_field Amount
            itxn_submit
            approve:
            int 1
            return
"
        );
        let approval = algo_avm::assembler::assemble_string(&approval_src)
            .expect("approval program must assemble")
            .program;
        let clear = algo_avm::assembler::assemble_string(
            "#pragma version 8
int 1
return
",
        )
        .unwrap()
        .program;
        let mk_block = |round: u64, payset: Vec<SignedTransaction>| Block {
            round: Round(round),
            fee_sink,
            rewards_pool,
            rewards_level: 218_288,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset,
            ..Block::default()
        };
        let mut create = SignedTransaction::default();
        create.txn.txn_type = "appl".into();
        create.txn.sender = creator;
        create.txn.fee = 1_000;
        create.txn.approval_program = Some(serde_bytes::ByteBuf::from(approval));
        create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(clear));
        let d1 =
            apply_block_with_delta_mode(&mut state, &mk_block(1, vec![create]), ApplyMode::Execute)
                .unwrap();
        let (&app_id, _) = d1.creatables.iter().next().unwrap();
        let app_addr = Address(crate::avm_context::app_address(app_id));
        // 2.5 Algo: 2 whole reward units; the app account has never been
        // touched by a rewards pass, so its base is 0.
        let fund = pay_txn(creator, app_addr, 2_500_000, 1_000);
        apply_block_with_delta_mode(&mut state, &mk_block(2, vec![fund]), ApplyMode::Execute)
            .unwrap();
        let app_before = state.get_account(&app_addr).unwrap().clone();
        assert_eq!(
            app_before.rewards_base, 218_288,
            "outer fund pass stamps it"
        );
        // Re-open the pending gap on the app account so the inner Move has
        // something to pay out.
        issue_1729_set_base(&mut state, app_addr, 218_000);
        let mut call = SignedTransaction::default();
        call.txn.txn_type = "appl".into();
        call.txn.sender = creator;
        call.txn.fee = 2_000;
        call.txn.application_id = app_id;
        // go's `assignAccount`: the inner Receiver must be available (#2669).
        call.txn.accounts = Some(vec![target]);
        apply_block_with_delta_mode(&mut state, &mk_block(3, vec![call]), ApplyMode::Execute)
            .expect("inner pay must apply");
        let t = state.get_account(&target).unwrap();
        // 5 whole units * (218_288 - 218_000) = 1_440 pending, plus the 1_000.
        assert_eq!(t.micro_algos, 5_000_000 + 1_440 + 1_000);
        assert_eq!(t.rewards_base, 218_288);
        assert_eq!(t.rewarded_micro_algos, 1_440);
        let a = state.get_account(&app_addr).unwrap();
        // 2 whole units * 288 = 576 pending on the sender side.
        assert_eq!(a.rewards_base, 218_288);
        assert_eq!(a.rewarded_micro_algos, 576);
        assert_eq!(a.micro_algos, 2_500_000 + 576 - 1_000);
    }

    /// `(micro_algos, rewards_base, rewarded_micro_algos)`; `update_round`
    /// bookkeeping legitimately changes when a holding is touched.
    fn issue_1731_rewards_view(a: &algo_types::AccountData) -> (u64, u64, u64) {
        (a.micro_algos, a.rewards_base, a.rewarded_micro_algos)
    }

    fn issue_1731_hex(a: &Address) -> String {
        a.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn issue_1731_block(
        round: u64,
        fee_sink: Address,
        rewards_pool: Address,
        payset: Vec<SignedTransaction>,
        txn_counter: u64,
    ) -> Block {
        Block {
            txn_counter,
            round: Round(round),
            fee_sink,
            rewards_pool,
            rewards_level: 218_288,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset,
            ..Block::default()
        }
    }

    fn issue_1731_app_create(creator: Address, approval_src: &str) -> SignedTransaction {
        let approval = algo_avm::assembler::assemble_string(approval_src)
            .expect("approval program must assemble")
            .program;
        let clear = algo_avm::assembler::assemble_string("#pragma version 8\nint 1\nreturn\n")
            .unwrap()
            .program;
        let mut create = SignedTransaction::default();
        create.txn.txn_type = "appl".into();
        create.txn.sender = creator;
        create.txn.fee = 1_000;
        create.txn.approval_program = Some(serde_bytes::ByteBuf::from(approval));
        create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(clear));
        create
    }

    fn issue_1731_app_call(creator: Address, app_id: u64, fee: u64) -> SignedTransaction {
        let mut call = SignedTransaction::default();
        call.txn.txn_type = "appl".into();
        call.txn.sender = creator;
        call.txn.fee = fee;
        call.txn.application_id = app_id;
        call
    }

    /// Creates an app from `approval_src`, funds its account with `fund`
    /// and re-opens its pending-rewards gap to `base`; returns
    /// `(app_id, app_addr)`. Uses block rounds 1 and 2.
    fn issue_1731_deploy(
        state: &mut LedgerState,
        creator: Address,
        fee_sink: Address,
        rewards_pool: Address,
        approval_src: &str,
        fund: u64,
        base: u64,
    ) -> (u64, Address) {
        let round = 1;
        let d = apply_block_with_delta_mode(
            state,
            &issue_1731_block(
                round,
                fee_sink,
                rewards_pool,
                vec![issue_1731_app_create(creator, approval_src)],
                1,
            ),
            ApplyMode::Execute,
        )
        .unwrap();
        let (&app_id, _) = d.creatables.iter().next().unwrap();
        let app_addr = Address(crate::avm_context::app_address(app_id));
        let fund_txn = pay_txn(creator, app_addr, fund, 1_000);
        apply_block_with_delta_mode(
            state,
            &issue_1731_block(round + 1, fee_sink, rewards_pool, vec![fund_txn], 2),
            ApplyMode::Execute,
        )
        .unwrap();
        issue_1729_set_base(state, app_addr, base);
        (app_id, app_addr)
    }

    fn issue_1731_pay_program(target: &Address) -> String {
        format!(
            "#pragma version 8
            txn ApplicationID
            bz approve
            itxn_begin
            int pay
            itxn_field TypeEnum
            byte 0x{}
            itxn_field Receiver
            int 1000
            itxn_field Amount
            itxn_submit
            approve:
            int 1
            return
",
            issue_1731_hex(target)
        )
    }

    /// A depth-2 inner payment (outer app -> inner app call -> inner pay)
    /// inherits the block's rewards level (`execute_inner_appl` propagation).
    #[test]
    fn issue_1731_nested_inner_app_call_inherits_rewards_level() {
        let creator = Address([1u8; 32]);
        let target = Address([5u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let rewards_pool = Address([9u8; 32]);
        let mut state = make_state_with_accounts(
            &[
                (creator, 20_000_000),
                (target, 5_000_000),
                (fee_sink, 0),
                (rewards_pool, 10_000_000),
            ],
            fee_sink,
        );
        state.rewards_pool = rewards_pool;
        issue_1729_set_base(&mut state, creator, 218_288);
        issue_1729_set_base(&mut state, target, 218_000);
        // App B (inner-inner) pays the target.
        let (b_id, b_addr) = issue_1731_deploy(
            &mut state,
            creator,
            fee_sink,
            rewards_pool,
            &issue_1731_pay_program(&target),
            2_500_000,
            218_000,
        );
        // App A calls B.
        let a_src = format!(
            "#pragma version 8
            txn ApplicationID
            bz approve
            itxn_begin
            int appl
            itxn_field TypeEnum
            int {b_id}
            itxn_field ApplicationID
            byte 0x{target_hex}
            itxn_field Accounts
            itxn_submit
            approve:
            int 1
            return
",
            target_hex = issue_1731_hex(&target)
        );
        let d = apply_block_with_delta_mode(
            &mut state,
            &issue_1731_block(
                3,
                fee_sink,
                rewards_pool,
                vec![issue_1731_app_create(creator, &a_src)],
                3,
            ),
            ApplyMode::Execute,
        )
        .unwrap();
        let a_id = *d.creatables.keys().find(|k| **k != b_id).unwrap();
        let mut call = issue_1731_app_call(creator, a_id, 3_000);
        call.txn.foreign_apps = Some(vec![b_id]);
        // A passes the target to B through the inner `Accounts` array; both
        // assignments need it available (go's `assignAccount`, #2669).
        call.txn.accounts = Some(vec![target]);
        apply_block_with_delta_mode(
            &mut state,
            &issue_1731_block(4, fee_sink, rewards_pool, vec![call], 6),
            ApplyMode::Execute,
        )
        .expect("nested inner pay must apply");
        let t = state.get_account(&target).unwrap();
        assert_eq!(t.rewards_base, 218_288);
        assert_eq!(t.rewarded_micro_algos, 1_440);
        assert_eq!(t.micro_algos, 5_000_000 + 1_440 + 1_000);
        let b = state.get_account(&b_addr).unwrap();
        assert_eq!(b.rewards_base, 218_288);
        assert_eq!(b.rewarded_micro_algos, 576);
    }

    /// go runs `WithUpdatedRewards` only through `Move` (fee payer, pay
    /// receiver, pay close-to): asset operations read their accounts with
    /// `balances.Get(addr, false)` (`ledger/apply/asset.go` L59/L124/L294/
    /// L344) and never bring a clawback source, asset receiver, asset
    /// close-to or freeze target up to the rewards level.
    #[test]
    fn issue_1731_asset_participants_are_not_rewarded_top_level() {
        let creator = Address([1u8; 32]);
        let user = Address([2u8; 32]);
        let clawback_addr = Address([5u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let rewards_pool = Address([9u8; 32]);
        let mut state = make_state_with_accounts(
            &[
                (creator, 10_000_000),
                (user, 10_000_000),
                (clawback_addr, 10_000_000),
                (fee_sink, 0),
                (rewards_pool, 10_000_000),
            ],
            fee_sink,
        );
        state.rewards_pool = rewards_pool;
        let setup_ctx = ApplyContext::new_replay(0, fee_sink, 1);
        let params = AssetParams {
            total: 1_000,
            manager: Some(creator),
            clawback: Some(clawback_addr),
            freeze: Some(creator),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &setup_ctx, creator, 42, params);
        state.asset_holdings.insert(
            (user, 42),
            AssetHolding {
                amount: 500,
                frozen: false,
            },
        );
        state
            .get_or_default_account_mut(&user)
            .total_assets_opted_in += 1;
        state.asset_holdings.get_mut(&(creator, 42)).unwrap().amount = 500;
        for a in [creator, user, clawback_addr] {
            issue_1729_set_base(&mut state, a, 0);
        }
        let pool_before = state.get_account(&rewards_pool).unwrap().micro_algos;
        let creator_before = state.get_account(&creator).unwrap().clone();
        let user_before = state.get_account(&user).unwrap().clone();

        let ctx = ApplyContext::new_replay(100, fee_sink, 2);
        // Clawback: sender = clawback (fee payer, rewarded); source = user,
        // receiver = creator (not rewarded).
        let mut claw = SignedTransaction::default();
        claw.txn.txn_type = "axfer".into();
        claw.txn.sender = clawback_addr;
        claw.txn.fee = 1_000;
        claw.txn.xaid = 42;
        claw.txn.asset_amount = 200;
        claw.txn.asset_sender = Some(user);
        claw.txn.asset_receiver = Some(creator);
        apply_transaction(&mut state, &claw, &ctx, 0).unwrap();
        let cb = state.get_account(&clawback_addr).unwrap();
        assert_eq!(cb.rewards_base, 100, "fee payer is rewarded");
        assert_eq!(cb.rewarded_micro_algos, 1_000);
        assert_eq!(
            state.get_account(&rewards_pool).unwrap().micro_algos,
            pool_before,
            "a claim never debits the pool (issue #2116)"
        );
        assert_eq!(
            issue_1731_rewards_view(state.get_account(&user).unwrap()),
            issue_1731_rewards_view(&user_before)
        );
        assert_eq!(
            issue_1731_rewards_view(state.get_account(&creator).unwrap()),
            issue_1731_rewards_view(&creator_before)
        );

        // Freeze: sender = creator (rewarded); target = user (not).
        let mut frz = SignedTransaction::default();
        frz.txn.txn_type = "afrz".into();
        frz.txn.sender = creator;
        frz.txn.fee = 1_000;
        frz.txn.freeze_asset = 42;
        frz.txn.freeze_account = Some(user);
        frz.txn.asset_frozen = true;
        apply_transaction(&mut state, &frz, &ctx, 0).unwrap();
        assert_eq!(
            issue_1731_rewards_view(state.get_account(&user).unwrap()),
            issue_1731_rewards_view(&user_before)
        );
        assert!(state.get_asset_holding(&user, 42).unwrap().frozen);
        assert_eq!(state.get_account(&creator).unwrap().rewards_base, 100);
    }

    /// Same rule for inner transactions: an inner `afrz` rewards the app
    /// account (fee payer) but not the freeze target.
    #[test]
    fn issue_1731_inner_afrz_target_is_not_rewarded() {
        let creator = Address([1u8; 32]);
        let user = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let rewards_pool = Address([9u8; 32]);
        let mut state = make_state_with_accounts(
            &[
                (creator, 20_000_000),
                (user, 5_000_000),
                (fee_sink, 0),
                (rewards_pool, 10_000_000),
            ],
            fee_sink,
        );
        state.rewards_pool = rewards_pool;
        issue_1729_set_base(&mut state, creator, 218_288);
        let src = format!(
            "#pragma version 8
            txn ApplicationID
            bz approve
            itxn_begin
            int afrz
            itxn_field TypeEnum
            int 42
            itxn_field FreezeAsset
            byte 0x{}
            itxn_field FreezeAssetAccount
            int 1
            itxn_field FreezeAssetFrozen
            itxn_submit
            approve:
            int 1
            return
",
            issue_1731_hex(&user)
        );
        let (app_id, app_addr) = issue_1731_deploy(
            &mut state,
            creator,
            fee_sink,
            rewards_pool,
            &src,
            2_500_000,
            218_000,
        );
        let setup_ctx = ApplyContext::new_replay(218_288, fee_sink, 1);
        let params = AssetParams {
            total: 1_000,
            manager: Some(creator),
            freeze: Some(app_addr),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &setup_ctx, creator, 42, params);
        state.asset_holdings.insert(
            (user, 42),
            AssetHolding {
                amount: 100,
                frozen: false,
            },
        );
        state
            .get_or_default_account_mut(&user)
            .total_assets_opted_in += 1;
        issue_1729_set_base(&mut state, user, 218_000);
        let user_before = state.get_account(&user).unwrap().clone();
        let mut call = issue_1731_app_call(creator, app_id, 2_000);
        call.txn.foreign_assets = Some(vec![42]);
        call.txn.accounts = Some(vec![user]);
        apply_block_with_delta_mode(
            &mut state,
            &issue_1731_block(3, fee_sink, rewards_pool, vec![call], 0),
            ApplyMode::Execute,
        )
        .expect("inner afrz must apply");
        assert!(state.get_asset_holding(&user, 42).unwrap().frozen);
        assert_eq!(
            issue_1731_rewards_view(state.get_account(&user).unwrap()),
            issue_1731_rewards_view(&user_before)
        );
        let a = state.get_account(&app_addr).unwrap();
        assert_eq!(a.rewards_base, 218_288, "inner fee payer is rewarded");
        assert_eq!(a.rewarded_micro_algos, 576);
    }

    /// Issue #1660: go's `BlockEvaluator.transaction` (`ledger/eval/eval.go`)
    /// runs `checkMinBalance` once after each top-level transaction over
    /// every account the transaction modified, including accounts touched
    /// only by inner transactions. An app account paid below its minimum by
    /// an inner payment, with nothing restoring it, must reject the call.
    #[test]
    fn execute_app_call_inner_pay_leaving_app_account_below_min_is_rejected() {
        let creator = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let rewards_pool = Address([9u8; 32]);
        let mut state = make_state_with_accounts(
            &[
                (creator, 20_000_000),
                (fee_sink, 0),
                (rewards_pool, TEST_POOL_MIN_BALANCE),
            ],
            fee_sink,
        );
        state.rewards_pool = rewards_pool;

        // Pays 250_000 from the app account to the caller and stops.
        let approval_src = "#pragma version 8
            txn ApplicationID
            bz approve
            itxn_begin
            int pay
            itxn_field TypeEnum
            txn Sender
            itxn_field Receiver
            int 250000
            itxn_field Amount
            itxn_submit
            approve:
            int 1
            return
";
        let approval = algo_avm::assembler::assemble_string(approval_src)
            .expect("approval program must assemble")
            .program;
        let clear = algo_avm::assembler::assemble_string(
            "#pragma version 8
int 1
return
",
        )
        .expect("clear program must assemble")
        .program;

        let mk_block = |round: u64, payset: Vec<SignedTransaction>| Block {
            round: Round(round),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset,
            ..Block::default()
        };

        let mut create = SignedTransaction::default();
        create.txn.txn_type = "appl".into();
        create.txn.sender = creator;
        create.txn.fee = 1_000;
        create.txn.approval_program = Some(serde_bytes::ByteBuf::from(approval));
        create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(clear));
        fund_test_rewards_pool(&mut state);
        let delta1 =
            apply_block_with_delta_mode(&mut state, &mk_block(1, vec![create]), ApplyMode::Execute)
                .unwrap();
        let (&app_id, _) = delta1.creatables.iter().next().unwrap();
        let app_addr = Address(crate::avm_context::app_address(app_id));

        // 300_000 -> 50_000 after the inner pay: below the 100_000 minimum.
        let fund = pay_txn(creator, app_addr, 300_000, 1_000);
        apply_block_with_delta_mode(&mut state, &mk_block(2, vec![fund]), ApplyMode::Execute)
            .unwrap();

        let mut call = SignedTransaction::default();
        call.txn.txn_type = "appl".into();
        call.txn.sender = creator;
        call.txn.fee = 2_000;
        call.txn.application_id = app_id;
        let call_txid = algo_codec::compute_txn_id(&call.txn);
        let err =
            apply_block_with_delta_mode(&mut state, &mk_block(3, vec![call]), ApplyMode::Execute)
                .expect_err("inner pay leaving the app account below its minimum must be rejected");
        // go frames `checkMinBalance`'s error `transaction <txid>: `
        assert!(
            err.to_string().ends_with(&format!(
                "transaction {call_txid}: account {app_addr} balance 50000 below min 100000 (0 assets)"
            )),
            "{err}"
        );
    }

    /// Issue #1660 regression (live mainnet block 65589704, replayed from
    /// catchpoint 65590000): an inner app call deletes an app whose account
    /// closes its assets and then closes its algos out. go's `CloseAccount`
    /// zeroes the whole record, and go's once-per-top-level `checkMinBalance`
    /// skips zeroed accounts. algod-rust's per-transaction `update_round`
    /// bookkeeping must therefore not re-stamp a zeroed account at depth > 0:
    /// the stamp turned it into a non-default balance-0 record that the
    /// post-top-level minimum-balance check (which now also covers inner
    /// participants) rejected.
    #[test]
    fn inner_pay_closeout_leaves_zeroed_account_unstamped() {
        let app_acct = Address([7u8; 32]);
        let creator = Address([8u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut ctx = apply_context_for_version(fee_sink, 5, algo_types::consensus::CONSENSUS_V41);
        ctx.mode = ApplyMode::Replay;
        ctx.rewards_level = 0;
        let mut close = pay_txn(app_acct, creator, 0, 0);
        close.txn.close_remainder_to = creator;

        let mut state = make_state_with_accounts(
            &[(app_acct, 400_000), (creator, 1_000_000), (fee_sink, 0)],
            fee_sink,
        );
        apply_transaction(&mut state, &close, &ctx, 1).unwrap();
        let after = state.get_account(&app_acct).cloned().unwrap_or_default();
        assert_eq!(
            after,
            algo_types::AccountData::default(),
            "a closed-out inner sender must stay zeroed, got {after:?}"
        );
    }

    #[test]
    fn test_cheap_heartbeat_challenged_account_succeeds() {
        // Test gap #1: Cheap heartbeat for a challenged account should succeed.
        // Challenge seed first 5 bits: 1111_1 (0xF8). Account address first 5 bits
        // must match: 1111_1xxx (e.g., 0xFF).
        let seed = [0xF8; 32];
        let target = Address([0xFF; 32]); // First 5 bits match seed.
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let vote_id = [42u8; 32];

        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (target, 5_000_000), (fee_sink, 0)],
            fee_sink,
        );

        // Set target account as Online, IncentiveEligible, with voting keys.
        {
            let acct = state.get_or_default_account_mut(&target);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some(vote_id);
            acct.vote_key_dilution = 10;
            acct.incentive_eligible = true;
            acct.last_heartbeat = 0; // Not heartbeated since before challenge.
            acct.last_proposed = 0;
        }

        // V41 params: interval=1000, grace=200, bits=5.
        // Challenge round = 2000 for rounds in [2000..3000).
        // Risky window: (2000 + 100, 2000 + 200] = (2100, 2200].
        // Use round 2150, which is in the risky window.
        let round = 2150;

        // Store block header data at challenge round 2000 with matching seed.
        {
            use crate::store_trait::LedgerStore;
            let hdr = make_challenge_header_data(&seed, algo_types::consensus::CONSENSUS_V41);
            state
                .put_block(2000, algo_types::consensus::CONSENSUS_V41, &hdr, &[])
                .unwrap();
        }

        // Store block header at first_valid round (1) with matching HbSeed.
        store_block_header_with_seed(&mut state, 1, &HB_TEST_SEED);

        let ctx = make_v41_apply_context(fee_sink, round);
        // Fee = 0 (free heartbeat), singleton (no group).
        let stx = heartbeat_txn(sender, target, vote_id, 10, 0);

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        // Verify last_heartbeat is updated.
        let acct = state.get_account(&target).unwrap();
        assert_eq!(acct.last_heartbeat, round);
    }

    #[test]
    fn test_cheap_heartbeat_non_matching_address_rejected() {
        // Test gap #2: Cheap heartbeat for account whose address does NOT match
        // challenge bits should fail.
        let seed = [0xF8; 32]; // First 5 bits: 1111_1
        let target = Address([0x00; 32]); // First bit differs — no match.
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let vote_id = [42u8; 32];

        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (target, 5_000_000), (fee_sink, 0)],
            fee_sink,
        );

        {
            let acct = state.get_or_default_account_mut(&target);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some(vote_id);
            acct.vote_key_dilution = 10;
            acct.incentive_eligible = true;
            acct.last_heartbeat = 0;
            acct.last_proposed = 0;
        }

        let round = 2150;
        {
            use crate::store_trait::LedgerStore;
            let hdr = make_challenge_header_data(&seed, algo_types::consensus::CONSENSUS_V41);
            state
                .put_block(2000, algo_types::consensus::CONSENSUS_V41, &hdr, &[])
                .unwrap();
        }

        let ctx = make_v41_apply_context(fee_sink, round);
        let stx = heartbeat_txn(sender, target, vote_id, 10, 0);

        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("not challenged"),
            "expected 'not challenged' in error: {}",
            err_msg
        );
    }

    #[test]
    fn test_cheap_heartbeat_non_incentive_eligible_rejected() {
        // Test gap #3: Cheap heartbeat for account that matches challenge but
        // is not IncentiveEligible should fail.
        let seed = [0xF8; 32];
        let target = Address([0xFF; 32]); // Matches seed.
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let vote_id = [42u8; 32];

        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (target, 5_000_000), (fee_sink, 0)],
            fee_sink,
        );

        {
            let acct = state.get_or_default_account_mut(&target);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some(vote_id);
            acct.vote_key_dilution = 10;
            acct.incentive_eligible = false; // NOT incentive eligible.
            acct.last_heartbeat = 0;
        }

        let round = 2150;
        {
            use crate::store_trait::LedgerStore;
            let hdr = make_challenge_header_data(&seed, algo_types::consensus::CONSENSUS_V41);
            state
                .put_block(2000, algo_types::consensus::CONSENSUS_V41, &hdr, &[])
                .unwrap();
        }

        let ctx = make_v41_apply_context(fee_sink, round);
        let stx = heartbeat_txn(sender, target, vote_id, 10, 0);

        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("not IncentiveEligible"),
            "expected 'not IncentiveEligible' in error: {}",
            err_msg
        );
    }

    #[test]
    fn test_cheap_heartbeat_offline_account_rejected() {
        // Test gap #4: Cheap heartbeat for Offline account should fail,
        // even if address matches challenge.
        let seed = [0xF8; 32];
        let target = Address([0xFF; 32]); // Matches seed bits.
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let vote_id = [42u8; 32];

        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (target, 5_000_000), (fee_sink, 0)],
            fee_sink,
        );

        {
            let acct = state.get_or_default_account_mut(&target);
            acct.status = AccountStatus::Offline; // Offline.
            acct.vote_id = Some(vote_id);
            acct.vote_key_dilution = 10;
            acct.incentive_eligible = true;
            acct.last_heartbeat = 0;
        }

        let round = 2150;
        {
            use crate::store_trait::LedgerStore;
            let hdr = make_challenge_header_data(&seed, algo_types::consensus::CONSENSUS_V41);
            state
                .put_block(2000, algo_types::consensus::CONSENSUS_V41, &hdr, &[])
                .unwrap();
        }

        let ctx = make_v41_apply_context(fee_sink, round);
        let stx = heartbeat_txn(sender, target, vote_id, 10, 0);

        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("not allowed for Offline"),
            "expected 'not allowed for Offline' in error: {}",
            err_msg
        );
    }

    /// Helper: create an ApplyContext with V42 consensus parameters (size
    /// pricing / explicit `HbChallengeDiscount` enabled). V42 inherits V41's
    /// payout-challenge parameters unchanged, so the same round/window math
    /// used by the V41 challenge tests above applies here too.
    fn make_v42_apply_context(fee_sink: Address, round: u64) -> ApplyContext {
        use algo_types::consensus::consensus_params_for_version;
        let consensus =
            consensus_params_for_version(algo_types::consensus::CONSENSUS_V42).expect("V42 params");
        assert!(consensus.txn_size_pricing_enabled());
        ApplyContext {
            rewards_level: 0,
            fee_sink,
            round,
            mode: ApplyMode::Replay,
            validate: false,
            caller_tracks_leases: false,
            checkdup: None,
            generate: false,
            latest_timestamp: 0,
            genesis_hash: [0u8; 32],
            txn_counter: Cell::new(0),
            fees_collected: Cell::new(0),
            state_proof_next: Cell::new(0),
            prev_header: RefCell::new(None),
            fee_credit: Cell::new(0),
            fee_residue: Cell::new(0),
            txn_index: Cell::new(0),
            consensus,
            avm_overrides: Default::default(),
            failed_eval_delta: Cell::new(None),
            kv_mods_recorder: None,
            avm_timing: Default::default(),
        }
    }

    #[test]
    fn test_discounted_heartbeat_post_v42_challenged_account_succeeds() {
        // Post-v42 mirror of test_cheap_heartbeat_challenged_account_succeeds:
        // the explicit `hb_challenge_discount` flag (not fee underpayment)
        // claims the discount, and a genuinely challenged/eligible account is
        // still granted it.
        let seed = [0xF8; 32];
        let target = Address([0xFF; 32]); // First 5 bits match seed.
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let vote_id = [42u8; 32];

        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (target, 5_000_000), (fee_sink, 0)],
            fee_sink,
        );

        {
            let acct = state.get_or_default_account_mut(&target);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some(vote_id);
            acct.vote_key_dilution = 10;
            acct.incentive_eligible = true;
            acct.last_heartbeat = 0;
            acct.last_proposed = 0;
        }

        let round = 2150; // within the V41/V42-shared risky window.
        {
            use crate::store_trait::LedgerStore;
            let hdr = make_challenge_header_data(&seed, algo_types::consensus::CONSENSUS_V42);
            state
                .put_block(2000, algo_types::consensus::CONSENSUS_V42, &hdr, &[])
                .unwrap();
        }
        store_block_header_with_seed(&mut state, 1, &HB_TEST_SEED);

        let ctx = make_v42_apply_context(fee_sink, round);
        // Full fee paid (not underpaying) -- the flag alone claims the discount.
        let mut stx = heartbeat_txn(sender, target, vote_id, 10, ctx.consensus.min_txn_fee);
        stx.txn.heartbeat.as_mut().unwrap().hb_challenge_discount = true;

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        let acct = state.get_account(&target).unwrap();
        assert_eq!(acct.last_heartbeat, round);
    }

    #[test]
    fn test_discounted_heartbeat_post_v42_not_incentive_eligible_rejected() {
        // Post-v42 mirror of test_cheap_heartbeat_non_incentive_eligible_rejected:
        // the explicit flag is a request, not an assertion -- apply must
        // still independently verify eligibility.
        let seed = [0xF8; 32];
        let target = Address([0xFF; 32]); // Matches seed.
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let vote_id = [42u8; 32];

        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (target, 5_000_000), (fee_sink, 0)],
            fee_sink,
        );

        {
            let acct = state.get_or_default_account_mut(&target);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some(vote_id);
            acct.vote_key_dilution = 10;
            acct.incentive_eligible = false; // NOT incentive eligible.
            acct.last_heartbeat = 0;
        }

        let round = 2150;
        {
            use crate::store_trait::LedgerStore;
            let hdr = make_challenge_header_data(&seed, algo_types::consensus::CONSENSUS_V42);
            state
                .put_block(2000, algo_types::consensus::CONSENSUS_V42, &hdr, &[])
                .unwrap();
        }

        let ctx = make_v42_apply_context(fee_sink, round);
        let mut stx = heartbeat_txn(sender, target, vote_id, 10, ctx.consensus.min_txn_fee);
        stx.txn.heartbeat.as_mut().unwrap().hb_challenge_discount = true;

        let result = apply_transaction(&mut state, &stx, &ctx, 0);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("not IncentiveEligible"),
            "expected 'not IncentiveEligible' in error: {}",
            err_msg
        );
    }

    #[test]
    fn test_heartbeat_post_v42_without_discount_flag_skips_eligibility_gate() {
        // Post-v42, a heartbeat that does NOT set hb_challenge_discount makes
        // no discount claim, so apply_heartbeat must not require online/
        // eligible/challenged status for it -- even though (pre-v42) an
        // underpaying singleton heartbeat would have implied exactly that.
        // (In a full pipeline this txn would be rejected upstream by the fee
        // check for underpaying without the flag; this test isolates
        // apply_heartbeat's own eligibility gate.)
        let target = Address([0x00; 32]); // Would NOT match any challenge seed.
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let vote_id = [42u8; 32];

        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (target, 5_000_000), (fee_sink, 0)],
            fee_sink,
        );

        {
            let acct = state.get_or_default_account_mut(&target);
            acct.status = AccountStatus::Offline; // Would fail the eligibility gate.
            acct.vote_id = Some(vote_id);
            acct.vote_key_dilution = 10;
            acct.incentive_eligible = false;
            acct.last_heartbeat = 0;
        }

        let round = 2150;
        store_block_header_with_seed(&mut state, 1, &HB_TEST_SEED);

        let ctx = make_v42_apply_context(fee_sink, round);
        // No discount flag set, full fee paid -- kind is None, so the
        // online/eligible/challenged gate must not run at all.
        let stx = heartbeat_txn(sender, target, vote_id, 10, ctx.consensus.min_txn_fee);

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        let acct = state.get_account(&target).unwrap();
        assert_eq!(acct.last_heartbeat, round);
    }

    #[test]
    fn test_store_header_provider_retrieves_correct_seed() {
        // Test gap #5: StoreHeaderProvider integration -- store a block header,
        // then look it up via StoreHeaderProvider and verify the seed.
        use crate::heartbeat::{HeaderProvider, StoreHeaderProvider};
        use crate::store_trait::LedgerStore;

        let fee_sink = Address([3u8; 32]);
        let mut state = make_state_with_accounts(&[(fee_sink, 0)], fee_sink);

        let seed = [0xAB; 32];
        let hdr = make_challenge_header_data(&seed, algo_types::consensus::CONSENSUS_V41);
        state
            .put_block(1000, algo_types::consensus::CONSENSUS_V41, &hdr, &[])
            .unwrap();

        let provider = StoreHeaderProvider { store: &state };
        let data = provider.block_header_data(1000).unwrap();
        assert!(data.is_some(), "block header should be retrievable");

        // Decode and verify the seed.
        let block = algo_codec::decode_block(&data.unwrap()).unwrap();
        let mut got_seed = [0u8; 32];
        got_seed.copy_from_slice(&block.seed[..32]);
        assert_eq!(got_seed, seed);

        // Non-existent round returns None.
        let missing = provider.block_header_data(9999).unwrap();
        assert!(missing.is_none());
    }

    #[test]
    fn test_find_challenge_with_store_header_provider() {
        // Test gap #6: find_challenge with a real StoreHeaderProvider.
        use crate::heartbeat::{find_challenge, ChallengePeriod, StoreHeaderProvider};
        use crate::store_trait::LedgerStore;
        use algo_types::consensus::consensus_params_for_version;

        let fee_sink = Address([3u8; 32]);
        let mut state = make_state_with_accounts(&[(fee_sink, 0)], fee_sink);

        let seed = [0xCD; 32];
        let hdr = make_challenge_header_data(&seed, algo_types::consensus::CONSENSUS_V41);
        state
            .put_block(2000, algo_types::consensus::CONSENSUS_V41, &hdr, &[])
            .unwrap();

        let params =
            consensus_params_for_version(algo_types::consensus::CONSENSUS_V41).expect("V41 params");
        let provider = StoreHeaderProvider { store: &state };

        // Round 2150 is in the risky window (2100, 2200].
        let ch = find_challenge(&params, 2150, &provider, ChallengePeriod::Risky);
        assert!(!ch.is_zero());
        assert_eq!(ch.round, 2000);
        assert_eq!(ch.seed, seed);
        assert_eq!(ch.bits, 5);

        // Round outside risky window should return zero challenge.
        let ch = find_challenge(&params, 2050, &provider, ChallengePeriod::Risky);
        assert!(ch.is_zero());
    }

    #[test]
    fn test_heartbeat_on_suspended_account_updates_last_heartbeat() {
        // Test gap #7: A suspended account (Offline with voting keys) receives
        // a normal-fee heartbeat. The heartbeat should succeed and update
        // last_heartbeat. (A cheap heartbeat would be rejected because the
        // cheap path requires status == Online.)
        let sender = Address([1u8; 32]);
        let target = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let vote_id = [42u8; 32];

        let mut state = make_state_with_accounts(
            &[(sender, 1_000_000), (target, 5_000_000), (fee_sink, 0)],
            fee_sink,
        );
        store_block_header_with_seed(&mut state, 1, &HB_TEST_SEED);

        // Set target as suspended: Offline but with voting keys intact.
        {
            let acct = state.get_or_default_account_mut(&target);
            acct.status = AccountStatus::Offline;
            acct.vote_id = Some(vote_id);
            acct.selection_id = Some([2u8; 32]);
            acct.vote_key_dilution = 10;
            acct.vote_first_valid = 100;
            acct.vote_last_valid = 999_999;
            acct.incentive_eligible = false; // Cleared by suspension.
            acct.last_heartbeat = 0;
        }

        let ctx = heartbeat_ctx(fee_sink, 500);
        // Normal fee (>= MinTxnFee of 1000), so it bypasses the cheap heartbeat check.
        let stx = heartbeat_txn(sender, target, vote_id, 10, 1_000);

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        // Verify last_heartbeat is updated.
        let acct = state.get_account(&target).unwrap();
        assert_eq!(acct.last_heartbeat, 500);

        // Account remains Offline -- heartbeat only updates last_heartbeat,
        // it does NOT restore Online status (that requires a keyreg).
        assert_eq!(acct.status, AccountStatus::Offline);

        // Voting keys are preserved.
        assert_eq!(acct.vote_id, Some(vote_id));
    }

    #[test]
    fn test_multiple_heartbeats_in_same_block() {
        // Test gap #8: Two heartbeat transactions for different accounts
        // in the same block should both succeed.
        let sender = Address([1u8; 32]);
        let target1 = Address([10u8; 32]);
        let target2 = Address([20u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let vote_id1 = [41u8; 32];
        let vote_id2 = [42u8; 32];

        let mut state = make_state_with_accounts(
            &[
                (sender, 10_000_000),
                (target1, 5_000_000),
                (target2, 5_000_000),
                (fee_sink, 0),
            ],
            fee_sink,
        );
        store_block_header_with_seed(&mut state, 1, &HB_TEST_SEED);

        // Set up both accounts as Online with voting keys.
        {
            let acct = state.get_or_default_account_mut(&target1);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some(vote_id1);
            acct.vote_key_dilution = 10;
            acct.last_heartbeat = 0;
        }
        {
            let acct = state.get_or_default_account_mut(&target2);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some(vote_id2);
            acct.vote_key_dilution = 20;
            acct.last_heartbeat = 0;
        }

        let round = 500;
        let ctx = heartbeat_ctx(fee_sink, round);

        // Apply first heartbeat.
        let stx1 = heartbeat_txn(sender, target1, vote_id1, 10, 1_000);
        apply_transaction(&mut state, &stx1, &ctx, 0).unwrap();

        // Apply second heartbeat.
        let stx2 = heartbeat_txn(sender, target2, vote_id2, 20, 1_000);
        apply_transaction(&mut state, &stx2, &ctx, 0).unwrap();

        // Verify both accounts have updated last_heartbeat.
        let acct1 = state.get_account(&target1).unwrap();
        assert_eq!(acct1.last_heartbeat, round);

        let acct2 = state.get_account(&target2).unwrap();
        assert_eq!(acct2.last_heartbeat, round);

        // Verify fee deducted from sender for both heartbeats.
        let sender_acct = state.get_account(&sender).unwrap();
        assert_eq!(sender_acct.micro_algos, 10_000_000 - 2_000);
    }

    // ── Tests for non-existent accounts in expired/absent lists (issue #62) ──
    // In replay mode (validate=false), nonexistent accounts are treated as
    // defaults (matching Go's lookup). In validate mode, they fail validation.

    #[test]
    fn test_expired_nonexistent_account_replay_applies_default() {
        // In replay mode, a nonexistent expired account gets a default
        // AccountData. ClearOnlineState is applied (a no-op on defaults).
        // This matches Go where lookup returns default for missing accounts.
        let fee_sink = Address([3u8; 32]);
        let nonexistent = Address([99u8; 32]);

        let mut state = make_state_with_accounts(&[(fee_sink, 0)], fee_sink);

        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            Some(vec![nonexistent]),
            None,
        );

        // Replay mode: no validation, just apply. Should succeed.
        apply_block(&mut state, &block).unwrap();
    }

    #[test]
    fn test_expired_nonexistent_account_validate_errors() {
        // In validate mode, a nonexistent expired account has no vote key,
        // so it fails the "had no vote key" check.
        let fee_sink = Address([3u8; 32]);
        let nonexistent = Address([99u8; 32]);

        let mut state = make_state_with_accounts(&[(fee_sink, 0)], fee_sink);

        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            Some(vec![nonexistent]),
            None,
        );

        let result = apply_block_validating(&mut state, &block);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("had no vote key"),
            "expected no-vote-key error for nonexistent expired, got: {}",
            err_msg
        );
    }

    #[test]
    fn test_absent_nonexistent_account_replay_applies_default() {
        // In replay mode, a nonexistent absent account gets a default
        // AccountData. Suspend is applied (sets Offline + not eligible).
        // This matches Go where lookup returns default for missing accounts.
        let fee_sink = Address([3u8; 32]);
        let nonexistent = Address([99u8; 32]);

        let mut state = make_state_with_accounts(&[(fee_sink, 0)], fee_sink);

        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            None,
            Some(vec![nonexistent]),
        );

        // Replay mode: no validation, just apply. Should succeed.
        apply_block(&mut state, &block).unwrap();
    }

    #[test]
    fn test_absent_nonexistent_account_validate_errors() {
        // In validate mode, a nonexistent absent account has Offline status,
        // so it fails the "not Online" check.
        let fee_sink = Address([3u8; 32]);
        let nonexistent = Address([99u8; 32]);

        let mut state = make_state_with_accounts(&[(fee_sink, 0)], fee_sink);

        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            None,
            Some(vec![nonexistent]),
        );

        let result = apply_block_validating(&mut state, &block);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("not Online"),
            "expected not-Online error for nonexistent absent, got: {}",
            err_msg
        );
    }

    // ── Voters-tracking cross-check (issue #780) ────────────────────────
    // go's `endOfBlock`'s `eval.validate` branch independently recomputes
    // the expected voters commitment/online-total-weight from the voters
    // snapshot cache and rejects a block whose own `state_proof_tracking`
    // disagrees, rather than trusting the incoming value -- these pin that
    // behavior end-to-end through `apply_block_validating`.

    fn spt_value(voters_commitment: &[u8], online_total_weight: u64) -> Option<rmpv::Value> {
        spt_value_with_next(768, voters_commitment, online_total_weight)
    }

    /// `spt_value` with an explicit `StateProofNextRound`. The default 768 is
    /// go's enabling-block initialization at round 256 (V41: interval 256,
    /// lookback 16): `roundUp(256 + 16, 256) + 256` (issue #1791).
    fn spt_value_with_next(
        next: u64,
        voters_commitment: &[u8],
        online_total_weight: u64,
    ) -> Option<rmpv::Value> {
        let mut fields = vec![(rmpv::Value::from("n"), rmpv::Value::from(next))];
        if !voters_commitment.is_empty() {
            fields.push((
                rmpv::Value::from("v"),
                rmpv::Value::Binary(voters_commitment.to_vec()),
            ));
        }
        if online_total_weight != 0 {
            fields.push((
                rmpv::Value::from("t"),
                rmpv::Value::from(online_total_weight),
            ));
        }
        Some(rmpv::Value::Map(vec![(
            rmpv::Value::from(0u64),
            rmpv::Value::Map(fields),
        )]))
    }

    /// Shared setup: a V41 ledger with one online account, a voters snapshot
    /// recorded at round 240 (V41: interval 256, lookback 16 -- `(240 + 16)
    /// % 256 == 0`), and the ledger positioned at round 255 so the next
    /// applied block is round 256 (an interval multiple, consuming the
    /// round-240 snapshot). Returns the snapshot's real `(root, weight)`.
    fn state_with_voters_snapshot_at_240() -> (LedgerState, Vec<u8>, u64) {
        let (mut state, root, weight) = snapshot_state_without_prev_header();
        put_prev_header_with_next(&mut state, Some(768));
        (state, root, weight)
    }

    /// [`state_with_voters_snapshot_at_240`] without the round-255 header.
    fn snapshot_state_without_prev_header() -> (LedgerState, Vec<u8>, u64) {
        let fee_sink = Address([3u8; 32]);
        let online_addr = Address([7u8; 32]);
        let mut state =
            make_state_with_accounts(&[(online_addr, 5_000_000), (fee_sink, 0)], fee_sink);
        {
            let acct = state.get_or_default_account_mut(&online_addr);
            acct.status = AccountStatus::Online;
            acct.vote_first_valid = 0;
            acct.vote_last_valid = 10_000_000;
        }
        let params = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        crate::voters_tracker::record_voters_snapshot(&mut state, 240, 0, &params).unwrap();
        let (root, weight) =
            crate::voters_tracker::expected_voters_tracking(&state, 256, &params).unwrap();
        assert!(!root.is_empty(), "setup sanity: snapshot must be real");
        state.current_round = Round(255);
        (state, root, weight)
    }

    /// Store the round-255 header with `StateProofNextRound` `next` (`None`:
    /// no tracking map at all, i.e. state proofs enabled by round 256).
    fn put_prev_header_with_next(state: &mut LedgerState, next: Option<u64>) {
        let prev = algo_types::BlockHeader {
            round: Round(255),
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            state_proof_tracking: next.and_then(|n| spt_value_with_next(n, &[], 0)),
            ..algo_types::BlockHeader::default()
        };
        crate::store_trait::LedgerStore::put_block(
            state,
            255,
            &prev.current_protocol,
            &algo_codec::canonical_encode_block_header(&prev),
            &[],
        )
        .unwrap();
    }

    #[test]
    fn validate_state_proof_tracking_accepts_the_recomputed_commitment() {
        let (mut state, root, weight) = state_with_voters_snapshot_at_240();
        let block = Block {
            round: Round(256),
            state_proof_tracking: spt_value(&root, weight),
            proposer: TEST_PROPOSER,
            ..make_empty_block_with_protocol(
                Address([3u8; 32]),
                algo_types::consensus::CONSENSUS_V41,
                None,
                None,
            )
        };
        apply_block_validating(&mut state, &block)
            .expect("matching voters commitment/weight must be accepted");
    }

    /// Issue #1791: go's `endOfBlock` rejects a header whose
    /// `StateProofNextRound` differs from the cow's
    /// (`StateProofNextRound wrong: 1024 != 1280`); algod-rust used to accept it
    /// and even attested to its own wrong proposal.
    #[test]
    fn validate_state_proof_tracking_rejects_wrong_next_round() {
        let (mut state, root, weight) = state_with_voters_snapshot_at_240();
        // Round 255 tracks NextRound 768, which round 256 must carry on.
        let block = Block {
            round: Round(256),
            state_proof_tracking: spt_value_with_next(1024, &root, weight),
            proposer: TEST_PROPOSER,
            ..make_empty_block_with_protocol(
                Address([3u8; 32]),
                algo_types::consensus::CONSENSUS_V41,
                None,
                None,
            )
        };
        let err = apply_block_validating(&mut state, &block).unwrap_err();
        assert!(
            err.to_string()
                .contains("StateProofNextRound wrong: 1024 != 768"),
            "unexpected error: {err}"
        );
    }

    /// The enabling block (previous header without any tracking) is validated
    /// against go's `startEvaluator` initialization
    /// `roundUp(round + lookback, interval) + interval` (eval.go:766-782):
    /// round 256, lookback 16, interval 256 -> 768.
    #[test]
    fn validate_state_proof_tracking_checks_the_enabling_block_initialization() {
        let mk = |next| {
            let (mut state, root, weight) = state_with_voters_snapshot_at_240();
            put_prev_header_with_next(&mut state, None);
            let block = Block {
                round: Round(256),
                state_proof_tracking: spt_value_with_next(next, &root, weight),
                proposer: TEST_PROPOSER,
                ..make_empty_block_with_protocol(
                    Address([3u8; 32]),
                    algo_types::consensus::CONSENSUS_V41,
                    None,
                    None,
                )
            };
            apply_block_validating(&mut state, &block)
        };
        mk(768).expect("go's initial value must be accepted");
        let err = mk(512).unwrap_err();
        assert!(
            err.to_string()
                .contains("StateProofNextRound wrong: 512 != 768"),
            "unexpected error: {err}"
        );
    }

    /// A missing previous header is an error in validate mode, not a skipped
    /// check.
    #[test]
    fn validate_state_proof_tracking_errors_without_the_previous_header() {
        let (mut state, root, weight) = snapshot_state_without_prev_header();
        let block = Block {
            round: Round(256),
            state_proof_tracking: spt_value_with_next(768, &root, weight),
            proposer: TEST_PROPOSER,
            ..make_empty_block_with_protocol(
                Address([3u8; 32]),
                algo_types::consensus::CONSENSUS_V41,
                None,
                None,
            )
        };
        let err = apply_block_validating(&mut state, &block).unwrap_err();
        assert!(
            err.to_string()
                .contains("previous header 255 is not available"),
            "unexpected error: {err}"
        );
    }

    /// The end-of-block validation accepts the header an applied state proof
    /// leaves behind (1024 -> 1280) and rejects the previous round's value
    /// (the go error of issue #1791). The cryptographic half of `apply.StateProof`
    /// needs a real ~300 KB proof, so the cell is advanced as the apply does.
    #[test]
    fn end_of_block_validation_accepts_the_header_after_an_applied_state_proof() {
        let fee_sink = Address([3u8; 32]);
        let state = make_state_with_accounts(&[(fee_sink, 0)], fee_sink);
        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        let mut ctx = ApplyContext::new_replay(0, fee_sink, 1172);
        ctx.consensus = consensus.clone();
        ctx.state_proof_next.set(1280); // after an stpf for round 1024
        let block = |next| Block {
            round: Round(1172),
            state_proof_tracking: spt_value_with_next(next, &[], 0),
            proposer: TEST_PROPOSER,
            ..make_empty_block_with_protocol(
                fee_sink,
                algo_types::consensus::CONSENSUS_V41,
                None,
                None,
            )
        };
        validate_state_proof_tracking(&state, &ctx, &block(1280), &consensus)
            .expect("the header carrying the advanced round is correct");
        let err =
            validate_state_proof_tracking(&state, &ctx, &block(1024), &consensus).unwrap_err();
        assert!(
            err.to_string()
                .contains("StateProofNextRound wrong: 1024 != 1280"),
            "unexpected error: {err}"
        );
    }

    /// A block of a state proof protocol must carry the tracking map once the
    /// previous header did (go: `StateProofNextRound wrong: 0 != X`); only the
    /// very first block, whose previous header has none, may omit it.
    #[test]
    fn validate_state_proof_tracking_requires_the_map_after_a_tracked_header() {
        let bare = |state: &mut LedgerState| {
            let block = Block {
                round: Round(256),
                proposer: TEST_PROPOSER,
                ..make_empty_block_with_protocol(
                    Address([3u8; 32]),
                    algo_types::consensus::CONSENSUS_V41,
                    None,
                    None,
                )
            };
            apply_block_validating(state, &block)
        };
        let (mut tracked, _r, _w) = state_with_voters_snapshot_at_240();
        let err = bare(&mut tracked).unwrap_err();
        assert!(
            err.to_string().contains("StateProofTracking missing"),
            "unexpected error: {err}"
        );
        let mut first = make_state_with_accounts(&[(Address([3u8; 32]), 0)], Address([3u8; 32]));
        first.current_round = Round(255);
        put_prev_header_with_next(&mut first, None);
        bare(&mut first).expect("residual: the previous header tracks nothing");
    }

    /// The previous header is looked up only when a state proof is applied (or
    /// when validating): an Execute/probe pass over a payset with no state
    /// proof succeeds without it and reports "no state proof applied" (the
    /// template stands), as does replay.
    #[test]
    fn state_proof_next_lookup_is_lazy_and_never_guesses() {
        let fee_sink = Address([3u8; 32]);
        let block = Block {
            round: Round(300),
            ..make_empty_block_with_protocol(
                fee_sink,
                algo_types::consensus::CONSENSUS_V41,
                None,
                None,
            )
        };
        let mut replay = make_state_with_accounts(&[(fee_sink, 0)], fee_sink);
        replay.current_round = Round(299);
        apply_block_with_mode(&mut replay, &block, ApplyMode::Replay)
            .expect("replay needs no previous header for state proof tracking");
        let mut exec = make_state_with_accounts(&[(fee_sink, 0)], fee_sink);
        exec.current_round = Round(299);
        let (_ad, next) =
            apply_block_capturing_state_proof_next(&mut exec, &block, ApplyMode::Execute)
                .expect("a payset without a state proof needs no previous header");
        assert_eq!(
            next, None,
            "no state proof applied: the template value stands"
        );

        // Validating needs it, and says so.
        let mut validating = make_state_with_accounts(&[(fee_sink, 0)], fee_sink);
        validating.current_round = Round(299);
        let tracked = Block {
            state_proof_tracking: spt_value_with_next(768, &[], 0),
            proposer: TEST_PROPOSER,
            ..block.clone()
        };
        let err = apply_block_validating(&mut validating, &tracked).unwrap_err();
        assert!(
            err.to_string()
                .contains("previous header 299 is not available"),
            "unexpected error: {err}"
        );
    }

    /// A context without consensus params cannot advance the cell, so a state
    /// proof is refused outright instead of being appliable twice.
    #[test]
    fn state_proof_without_consensus_params_is_rejected_not_repeatable() {
        let fee_sink = Address([3u8; 32]);
        let mut state = make_state_with_accounts(&[(fee_sink, 0)], fee_sink);
        let prev = algo_types::BlockHeader {
            round: Round(1171),
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            state_proof_tracking: spt_value_with_next(1024, &[], 0),
            proposer: TEST_PROPOSER,
            ..algo_types::BlockHeader::default()
        };
        crate::store_trait::LedgerStore::put_block(
            &mut state,
            1171,
            &prev.current_protocol,
            &algo_codec::canonical_encode_block_header(&prev),
            &[],
        )
        .unwrap();
        let mut ctx = ApplyContext::new_replay(0, fee_sink, 1172);
        ctx.consensus.state_proof_interval = 0;
        let mut stpf = SignedTransaction::default();
        stpf.txn.txn_type = "stpf".into();
        stpf.txn.state_proof_message = Some(algo_types::StateProofMessage {
            last_attested_round: 1024,
            ..Default::default()
        });
        for _ in 0..2 {
            let err =
                crate::apply_stateproof::apply_state_proof(&state, &ctx, &stpf.txn).unwrap_err();
            assert!(
                err.to_string().contains("not enabled for this protocol"),
                "unexpected error: {err}"
            );
        }
    }

    /// go applies a group to a child cow that is dropped when a member fails:
    /// an `stpf` that advanced `StateProofNextRound` must not leave it
    /// advanced when a later member of the same group fails (issue #1791).
    #[test]
    fn failed_group_restores_the_state_proof_next_round() {
        let fee_sink = Address([3u8; 32]);
        let mut state = make_state_with_accounts(&[(fee_sink, 0)], fee_sink);
        let prev = algo_types::BlockHeader {
            round: Round(1171),
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            state_proof_tracking: spt_value_with_next(1024, &[], 0),
            proposer: TEST_PROPOSER,
            ..algo_types::BlockHeader::default()
        };
        crate::store_trait::LedgerStore::put_block(
            &mut state,
            1171,
            &prev.current_protocol,
            &algo_codec::canonical_encode_block_header(&prev),
            &[],
        )
        .unwrap();
        let mut ctx = ApplyContext::new_replay(0, fee_sink, 1172);
        ctx.consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        ctx.state_proof_next.set(1024);
        ctx.txn_counter.set(7);

        let mut stpf = SignedTransaction::default();
        stpf.txn.txn_type = "stpf".into();
        stpf.txn.state_proof_message = Some(algo_types::StateProofMessage {
            last_attested_round: 1024,
            ..Default::default()
        });
        // The sender does not exist: this member fails.
        let bad_pay = pay_txn(Address([9u8; 32]), Address([8u8; 32]), 5_000_000, 1_000);
        let group = [&stpf, &bad_pay];
        let rule = algo_types::genesis_restore::GenesisRestoreRule::unstripped("", &[0u8; 32]);

        ctx.fee_credit.set(11);
        ctx.fee_residue.set(12);
        ctx.txn_index.set(13);
        let mut budget = GroupBudget::new(0);
        let mut box_budget = BoxBudgetState::default();
        let (mut idx, mut failed) = (4usize, None);
        let mut out: Vec<ApplyData> = vec![ApplyData::default()];
        let err = apply_group_transactions(
            &mut state,
            &group,
            &ctx,
            &rule,
            &mut budget,
            &mut box_budget,
            None,
            Some(&mut out),
            &mut idx,
            &mut failed,
        );
        assert!(err.is_err(), "the second member must fail");
        assert_eq!(failed, Some(5), "the failing member is still reported");
        assert_eq!(ctx.state_proof_next.get(), 1024, "advance rolled back");
        assert_eq!(ctx.txn_counter.get(), 7, "counter rolled back");
        assert_eq!(
            (
                ctx.fee_credit.get(),
                ctx.fee_residue.get(),
                ctx.txn_index.get()
            ),
            (11, 12, 13),
            "per-group cells rolled back"
        );
        assert_eq!(idx, 4, "global index rolled back");
        assert_eq!(
            out.len(),
            1,
            "the stpf's ApplyData was dropped with the group"
        );

        // The same group without the failing member keeps the advance.
        let ok_group = [&stpf];
        let mut budget = GroupBudget::new(0);
        let mut box_budget = BoxBudgetState::default();
        apply_group_transactions(
            &mut state,
            &ok_group,
            &ctx,
            &rule,
            &mut budget,
            &mut box_budget,
            None,
            None,
            &mut idx,
            &mut failed,
        )
        .expect("stpf alone applies");
        assert_eq!(ctx.state_proof_next.get(), 1280);
    }

    /// A failed group's txids and leases do not stay in the block's
    /// `checkDup` state (go applies a group to a child cow and runs `addTx`
    /// only once it applied), so a later group of the same evaluation that
    /// reuses the lease is accepted, while a repeat inside one group is still
    /// rejected (issue #2127).
    #[test]
    fn failed_group_rolls_back_its_checkdup_records() {
        let fee_sink = Address([3u8; 32]);
        let (a, b) = (Address([0xA1; 32]), Address([0xB2; 32]));
        let gh = [0x6E; 32];
        let lease = [0x5A; 32];
        let mut state =
            make_state_with_accounts(&[(fee_sink, 0), (a, 10_000_000), (b, 10_000_000)], fee_sink);
        let leased = |amount: u64, note: u8| {
            let mut s = pay_txn(a, b, amount, 1_000);
            s.txn.lease = lease;
            s.txn.genesis_hash = gh;
            s.txn.note = serde_bytes::ByteBuf::from(vec![note]);
            s
        };
        let overspend = leased(1_000_000_000, 1);
        let ok = leased(1_000, 2);
        let ok2 = leased(1_000, 3);
        let txids: Vec<_> = [&overspend, &ok, &ok2, &ok]
            .iter()
            .map(|s| algo_codec::compute_txn_id(&s.txn))
            .collect();
        let mut ctx = ApplyContext::new_replay(0, fee_sink, 1172);
        ctx.consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        ctx.caller_tracks_leases = true;
        ctx.checkdup = Some(RefCell::new(crate::check_dup::BlockCheckDup::new(
            1172, txids,
        )));
        let rule = algo_types::genesis_restore::GenesisRestoreRule::unstripped("", &gh);
        let mut run = |group: &[&SignedTransaction], idx: usize| {
            let (mut idx, mut failed) = (idx, None);
            apply_group_transactions(
                &mut state,
                group,
                &ctx,
                &rule,
                &mut GroupBudget::new(0),
                &mut BoxBudgetState::default(),
                None,
                None,
                &mut idx,
                &mut failed,
            )
        };
        let err = run(&[&overspend], 0).expect_err("the overspend fails");
        assert!(!err.to_string().contains("overlapping lease"), "{err}");
        // A repeat inside one group is still caught against its own earlier
        // member.
        let err = run(&[&ok, &ok2], 1).expect_err("in-group lease repeat");
        assert!(err.to_string().contains("overlapping lease"), "{err}");
        // Neither failed group left its txids or lease behind.
        run(&[&ok], 3).expect("the failed groups' records were rolled back");
    }

    /// A validating context built without the block's `checkDup` state
    /// still runs go's `Alive` (and the authorizer): a dead transaction is
    /// rejected with go's bare text (issue #2127).
    #[test]
    fn validating_context_without_checkdup_still_runs_alive() {
        let fee_sink = Address([3u8; 32]);
        let (a, b) = (Address([0xA1; 32]), Address([0xB2; 32]));
        let gh = [0x6E; 32];
        let mut state =
            make_state_with_accounts(&[(fee_sink, 0), (a, 10_000_000), (b, 10_000_000)], fee_sink);
        let mut dead = pay_txn(a, b, 1_000, 1_000);
        dead.txn.genesis_hash = gh;
        dead.txn.first_valid = Round(1);
        dead.txn.last_valid = Round(10);
        let mut ctx = ApplyContext::new_replay(0, fee_sink, 1172);
        ctx.consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        ctx.validate = true;
        assert!(ctx.checkdup.is_none());
        let rule = algo_types::genesis_restore::GenesisRestoreRule::unstripped("", &gh);
        let (mut idx, mut failed) = (0usize, None);
        let err = apply_group_transactions(
            &mut state,
            &[&dead],
            &ctx,
            &rule,
            &mut GroupBudget::new(0),
            &mut BoxBudgetState::default(),
            None,
            None,
            &mut idx,
            &mut failed,
        )
        .expect_err("a dead transaction is rejected");
        assert_eq!(err.to_string(), "txn dead: round 1172 outside of 1--10");
        assert_eq!(failed, Some(0));

        // Without validation nothing is checked (go `Ledger.AddBlock`).
        ctx.validate = false;
        let (mut idx, mut failed) = (0usize, None);
        apply_group_transactions(
            &mut state,
            &[&dead],
            &ctx,
            &rule,
            &mut GroupBudget::new(0),
            &mut BoxBudgetState::default(),
            None,
            None,
            &mut idx,
            &mut failed,
        )
        .expect("replay applies it");
    }

    /// go's `endOfBlock` order: voters commitment, online total weight, then
    /// NextRound. A block wrong in both reports the commitment first.
    #[test]
    fn validate_state_proof_tracking_reports_go_error_order() {
        let (mut state, _root, weight) = state_with_voters_snapshot_at_240();
        let wrong_both = Block {
            round: Round(256),
            state_proof_tracking: spt_value_with_next(1024, &[0xFFu8; 64], weight),
            proposer: TEST_PROPOSER,
            ..make_empty_block_with_protocol(
                Address([3u8; 32]),
                algo_types::consensus::CONSENSUS_V41,
                None,
                None,
            )
        };
        let err = apply_block_validating(&mut state, &wrong_both).unwrap_err();
        assert!(
            err.to_string().contains("StateProofVotersCommitment wrong"),
            "commitment is reported before NextRound: {err}"
        );

        let (mut state, root, weight) = state_with_voters_snapshot_at_240();
        let wrong_weight_and_next = Block {
            round: Round(256),
            state_proof_tracking: spt_value_with_next(1024, &root, weight + 1),
            proposer: TEST_PROPOSER,
            ..make_empty_block_with_protocol(
                Address([3u8; 32]),
                algo_types::consensus::CONSENSUS_V41,
                None,
                None,
            )
        };
        let err = apply_block_validating(&mut state, &wrong_weight_and_next).unwrap_err();
        assert!(
            err.to_string()
                .contains("StateProofOnlineTotalWeight wrong"),
            "weight is reported before NextRound: {err}"
        );
    }

    #[test]
    fn validate_state_proof_tracking_rejects_wrong_commitment() {
        let (mut state, _root, weight) = state_with_voters_snapshot_at_240();
        let tampered_root = vec![0xFFu8; 64];
        let block = Block {
            round: Round(256),
            state_proof_tracking: spt_value(&tampered_root, weight),
            proposer: TEST_PROPOSER,
            ..make_empty_block_with_protocol(
                Address([3u8; 32]),
                algo_types::consensus::CONSENSUS_V41,
                None,
                None,
            )
        };
        let err = apply_block_validating(&mut state, &block).unwrap_err();
        assert!(
            err.to_string().contains("StateProofVotersCommitment wrong"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn validate_state_proof_tracking_rejects_wrong_weight_under_exclude_expired_circulation() {
        // V41 has ExcludeExpiredCirculation=true, so the weight check is
        // exact (no 1% tolerance).
        let (mut state, root, weight) = state_with_voters_snapshot_at_240();
        let block = Block {
            round: Round(256),
            state_proof_tracking: spt_value(&root, weight + 1),
            proposer: TEST_PROPOSER,
            ..make_empty_block_with_protocol(
                Address([3u8; 32]),
                algo_types::consensus::CONSENSUS_V41,
                None,
                None,
            )
        };
        let err = apply_block_validating(&mut state, &block).unwrap_err();
        assert!(
            err.to_string()
                .contains("StateProofOnlineTotalWeight wrong"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn validate_state_proof_tracking_is_skipped_outside_validate_mode() {
        // Replay (validate=false) must not cross-check at all -- a garbage
        // commitment must still apply cleanly, matching go's `eval.validate`
        // gate.
        let (mut state, _root, _weight) = state_with_voters_snapshot_at_240();
        let block = Block {
            round: Round(256),
            state_proof_tracking: spt_value(&[0xFFu8; 64], 999_999),
            proposer: TEST_PROPOSER,
            ..make_empty_block_with_protocol(
                Address([3u8; 32]),
                algo_types::consensus::CONSENSUS_V41,
                None,
                None,
            )
        };
        apply_block(&mut state, &block).expect("replay must not validate voters tracking");
    }

    // ── Validation-path tests (validate=true, matching Go's eval.validate) ──
    // These tests exercise the validate functions that are gated behind
    // ctx.validate=true (i.e., only during block validation, not replay).

    // Fix #2: Validate expired accounts have expired keys
    #[test]
    fn test_expired_validation_rejects_non_expired_keys() {
        // An account with vote_last_valid >= round should NOT be allowed in expired list.
        let expired_addr = Address([10u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state =
            make_state_with_accounts(&[(expired_addr, 5_000_000), (fee_sink, 0)], fee_sink);

        {
            let acct = state.get_or_default_account_mut(&expired_addr);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some([1u8; 32]);
            acct.selection_id = Some([2u8; 32]);
            acct.vote_last_valid = 999; // Not expired (>= round 1)
            acct.vote_key_dilution = 50;
        }

        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            Some(vec![expired_addr]),
            None,
        );

        let result = apply_block_validating(&mut state, &block);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("was not less than current round"),
            "expected non-expired key error, got: {}",
            err_msg
        );
    }

    #[test]
    fn test_expired_non_expired_keys_replay_succeeds() {
        // In replay mode, non-expired keys are NOT checked — apply just runs.
        let expired_addr = Address([10u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state =
            make_state_with_accounts(&[(expired_addr, 5_000_000), (fee_sink, 0)], fee_sink);

        {
            let acct = state.get_or_default_account_mut(&expired_addr);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some([1u8; 32]);
            acct.selection_id = Some([2u8; 32]);
            acct.vote_last_valid = 999; // Not actually expired
            acct.vote_key_dilution = 50;
        }

        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            Some(vec![expired_addr]),
            None,
        );

        // Replay mode: validation skipped, apply succeeds.
        apply_block(&mut state, &block).unwrap();

        // Account should still be cleared (ClearOnlineState applied).
        let acct = state.get_account(&expired_addr).unwrap();
        assert_eq!(acct.status, AccountStatus::Offline);
        assert!(acct.vote_id.is_none());
    }

    #[test]
    fn test_expired_validation_rejects_no_vote_key() {
        // An account with no vote key should NOT be allowed in expired list.
        let expired_addr = Address([10u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state =
            make_state_with_accounts(&[(expired_addr, 5_000_000), (fee_sink, 0)], fee_sink);

        {
            let acct = state.get_or_default_account_mut(&expired_addr);
            acct.status = AccountStatus::Online;
            // No vote_id set (None) -> should be rejected
            acct.vote_last_valid = 0;
        }

        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            Some(vec![expired_addr]),
            None,
        );

        let result = apply_block_validating(&mut state, &block);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("had no vote key"),
            "expected no-vote-key error, got: {}",
            err_msg
        );
    }

    #[test]
    fn test_expired_validation_rejects_duplicate_addresses() {
        let expired_addr = Address([10u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state =
            make_state_with_accounts(&[(expired_addr, 5_000_000), (fee_sink, 0)], fee_sink);

        {
            let acct = state.get_or_default_account_mut(&expired_addr);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some([1u8; 32]);
            acct.vote_last_valid = 0;
        }

        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            Some(vec![expired_addr, expired_addr]), // duplicate!
            None,
        );

        let result = apply_block_validating(&mut state, &block);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("duplicate address found"),
            "expected duplicate error, got: {}",
            err_msg
        );
    }

    #[test]
    fn test_expired_duplicate_addresses_replay_succeeds() {
        // In replay mode, duplicate check is skipped — apply just runs.
        let expired_addr = Address([10u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state =
            make_state_with_accounts(&[(expired_addr, 5_000_000), (fee_sink, 0)], fee_sink);

        {
            let acct = state.get_or_default_account_mut(&expired_addr);
            acct.status = AccountStatus::Online;
            acct.vote_id = Some([1u8; 32]);
            acct.vote_last_valid = 0;
        }

        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            Some(vec![expired_addr, expired_addr]), // duplicate
            None,
        );

        // Replay mode: no validation, apply succeeds.
        apply_block(&mut state, &block).unwrap();
    }

    // Fix #3: Validate absent accounts are Online, non-zero balance, IncentiveEligible
    #[test]
    fn test_absent_validation_rejects_offline_account() {
        let absent_addr = Address([11u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state =
            make_state_with_accounts(&[(absent_addr, 5_000_000), (fee_sink, 0)], fee_sink);

        {
            let acct = state.get_or_default_account_mut(&absent_addr);
            acct.status = AccountStatus::Offline; // Not Online!
            acct.incentive_eligible = true;
        }

        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            None,
            Some(vec![absent_addr]),
        );

        let result = apply_block_validating(&mut state, &block);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("not Online"),
            "expected not-Online error, got: {}",
            err_msg
        );
    }

    #[test]
    fn test_absent_offline_account_replay_succeeds() {
        // In replay mode, Online check is skipped — Suspend just runs.
        let absent_addr = Address([11u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state =
            make_state_with_accounts(&[(absent_addr, 5_000_000), (fee_sink, 0)], fee_sink);

        {
            let acct = state.get_or_default_account_mut(&absent_addr);
            acct.status = AccountStatus::Offline;
            acct.incentive_eligible = true;
        }

        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            None,
            Some(vec![absent_addr]),
        );

        // Replay mode: no validation, apply succeeds.
        apply_block(&mut state, &block).unwrap();
    }

    #[test]
    fn test_absent_validation_rejects_zero_balance() {
        let absent_addr = Address([11u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(fee_sink, 0)], fee_sink);

        {
            let acct = state.get_or_default_account_mut(&absent_addr);
            acct.status = AccountStatus::Online;
            acct.incentive_eligible = true;
            acct.micro_algos = 0; // Zero balance!
        }

        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            None,
            Some(vec![absent_addr]),
        );

        let result = apply_block_validating(&mut state, &block);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("zero algos"),
            "expected zero-algos error, got: {}",
            err_msg
        );
    }

    #[test]
    fn test_absent_validation_rejects_not_incentive_eligible() {
        let absent_addr = Address([11u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state =
            make_state_with_accounts(&[(absent_addr, 5_000_000), (fee_sink, 0)], fee_sink);

        {
            let acct = state.get_or_default_account_mut(&absent_addr);
            acct.status = AccountStatus::Online;
            acct.incentive_eligible = false; // Not incentive eligible!
        }

        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            None,
            Some(vec![absent_addr]),
        );

        let result = apply_block_validating(&mut state, &block);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("not IncentiveEligible"),
            "expected not-IncentiveEligible error, got: {}",
            err_msg
        );
    }

    #[test]
    fn test_absent_validation_rejects_duplicate_addresses() {
        let absent_addr = Address([11u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state =
            make_state_with_accounts(&[(absent_addr, 5_000_000), (fee_sink, 0)], fee_sink);

        {
            let acct = state.get_or_default_account_mut(&absent_addr);
            acct.status = AccountStatus::Online;
            acct.incentive_eligible = true;
            // Make the account genuinely absent (per the new isAbsent check)
            // so the *first* occurrence passes every eligibility check and
            // the test actually exercises the duplicate-detection branch on
            // the second occurrence, rather than failing earlier on
            // "is not absent". total_online_stake == 2x this account's own
            // stake (there's a second online account below), so
            // allowable_lag = ABSENT_FACTOR * 2 = 40; last_heartbeat=1 and
            // block round=100 puts it well past that.
            acct.last_heartbeat = 1;
        }
        // A second online account of equal stake, just to give
        // total_online_stake a realistic (>1x) denominator.
        {
            use crate::store_trait::LedgerStore;
            let whale = Address([12u8; 32]);
            state.set_account(
                &whale,
                algo_types::AccountData {
                    micro_algos: 5_000_000,
                    status: AccountStatus::Online,
                    incentive_eligible: true,
                    ..Default::default()
                },
            );
        }

        // Round monotonicity is checked before end-of-block processing, so
        // advance the store's current round to make round 100 valid next.
        {
            use crate::store_trait::LedgerStore;
            state.set_current_round(Round(99));
        }

        let mut block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            None,
            Some(vec![absent_addr, absent_addr]), // duplicate!
        );
        block.round = Round(100);

        let result = apply_block_validating(&mut state, &block);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("duplicate address found"),
            "expected duplicate error, got: {}",
            err_msg
        );
    }

    #[test]
    fn test_absent_duplicate_addresses_replay_succeeds() {
        // In replay mode, duplicate check is skipped — Suspend just runs.
        let absent_addr = Address([11u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state =
            make_state_with_accounts(&[(absent_addr, 5_000_000), (fee_sink, 0)], fee_sink);

        {
            let acct = state.get_or_default_account_mut(&absent_addr);
            acct.status = AccountStatus::Online;
            acct.incentive_eligible = true;
        }

        let block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            None,
            Some(vec![absent_addr, absent_addr]), // duplicate
        );

        // Replay mode: no validation, apply succeeds.
        apply_block(&mut state, &block).unwrap();
    }

    // ── isAbsent / challenge-failure validation (issue #845) ────────────
    //
    // TDD oracle: go-algorand's `TestAbsenteeChecks` (`ledger/eval/eval_test.go`)
    // and `validateAbsentOnlineAccounts` (`ledger/eval/eval.go`). These call
    // `validate_absent_online_accounts` directly rather than going through
    // `apply_block_validating`, since it's a pure function of `(store, block,
    // consensus, validate)` and testing it directly keeps each scenario
    // focused on the isAbsent/challenge decision rather than unrelated
    // block-apply plumbing (round sequencing, fee sink, etc).

    #[test]
    fn test_absent_validation_accepts_genuinely_absent_account() {
        // Account claimed absent really has been silent far longer than its
        // stake-scaled allowance -- validation must accept it.
        let absent_addr = Address([11u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state =
            make_state_with_accounts(&[(absent_addr, 5_000_000), (fee_sink, 0)], fee_sink);
        {
            let acct = state.get_or_default_account_mut(&absent_addr);
            acct.status = AccountStatus::Online;
            acct.incentive_eligible = true;
            acct.last_heartbeat = 1; // last seen at round 1
        }
        // A second online account of equal stake: total_online_stake == 2x
        // this account's own stake, so allowable_lag = ABSENT_FACTOR * 2 =
        // 40. Round 100 is well past last_heartbeat(1) + 40.
        {
            use crate::store_trait::LedgerStore;
            state.set_account(
                &Address([12u8; 32]),
                algo_types::AccountData {
                    micro_algos: 5_000_000,
                    status: AccountStatus::Online,
                    incentive_eligible: true,
                    ..Default::default()
                },
            );
        }

        let mut block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            None,
            Some(vec![absent_addr]),
        );
        block.round = Round(100);
        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();

        validate_absent_online_accounts(&state, &block, &consensus, true)
            .expect("genuinely absent account must validate");
    }

    #[test]
    fn test_absent_validation_rejects_when_not_absent_and_no_challenge() {
        // Security-relevant direction: a proposer falsely claims an online,
        // actively-participating account is absent. It satisfies every
        // basic-eligibility check (Online, funded, IncentiveEligible) but
        // neither isAbsent (it was seen very recently, well within its
        // stake-scaled allowance) nor an active challenge -- validation must
        // REJECT the block, matching go's
        // "proposed absent account %v is not absent in %d, %d".
        let absent_addr = Address([11u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state =
            make_state_with_accounts(&[(absent_addr, 5_000_000), (fee_sink, 0)], fee_sink);
        {
            let acct = state.get_or_default_account_mut(&absent_addr);
            acct.status = AccountStatus::Online;
            acct.incentive_eligible = true;
            // Seen one round ago -- nowhere near any plausible allowance.
            acct.last_heartbeat = 99;
        }

        let mut block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            None,
            Some(vec![absent_addr]),
        );
        block.round = Round(100);
        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();

        let result = validate_absent_online_accounts(&state, &block, &consensus, true);
        assert!(
            result.is_err(),
            "falsely-claimed absent account must be rejected"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("is not absent"),
            "expected 'is not absent' error, got: {}",
            err_msg
        );
    }

    #[test]
    fn test_absent_validation_accepts_challenge_failed_account() {
        // Account does NOT satisfy isAbsent (never seen -- is_absent's
        // "last_seen == 0" short-circuit) but DOES fail an active challenge
        // (its address matches the challenge seed's leading bits, and it
        // has been silent since before the challenge round) -- validation
        // must accept it via the challenge-failure branch.
        //
        // V41 challenge params: interval=1000, grace=200, bits=5. Challenge
        // round = 2000 for rounds in [2000, 3000). Active window:
        // (2000 + 200, 2000 + 400] = (2200, 2400].
        let seed = [0xF8u8; 32]; // first 5 bits: 1111_1
        let challenged_addr = Address([0xFFu8; 32]); // first 5 bits match seed
        let fee_sink = Address([3u8; 32]);

        let mut state =
            make_state_with_accounts(&[(challenged_addr, 5_000_000), (fee_sink, 0)], fee_sink);
        {
            let acct = state.get_or_default_account_mut(&challenged_addr);
            acct.status = AccountStatus::Online;
            acct.incentive_eligible = true;
            // Never heartbeated/proposed -- last_seen == 0, so is_absent is
            // always false regardless of stake ratio; only the challenge
            // path can accept this account.
        }

        // Store the challenge-round block header (round 2000) with the
        // matching seed.
        {
            use crate::store_trait::LedgerStore;
            let hdr = make_challenge_header_data(&seed, algo_types::consensus::CONSENSUS_V41);
            state
                .put_block(2000, algo_types::consensus::CONSENSUS_V41, &hdr, &[])
                .unwrap();
        }

        let mut block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            None,
            Some(vec![challenged_addr]),
        );
        block.round = Round(2250); // inside the Active window
        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();

        validate_absent_online_accounts(&state, &block, &consensus, true)
            .expect("challenge-failed account must validate via the challenge path");
    }

    /// The fallback that filters ledger-tip lists by the payset's touched
    /// accounts relies on every transaction type modifying only accounts it
    /// names, except application calls (inner transactions). One assertion
    /// per transaction type: the helper returns the named accounts, or `None`
    /// for `appl`.
    #[test]
    fn touched_addresses_are_bounded_for_every_type_except_appl() {
        use algo_types::{HeartbeatTxnFields, SignedTransaction, TxnType};
        let a = |n: u8| Address([n; 32]);
        let stx = |f: &dyn Fn(&mut SignedTransaction)| {
            let mut s = SignedTransaction::default();
            s.txn.sender = a(1);
            f(&mut s);
            s
        };
        let cases: Vec<(&str, SignedTransaction, Vec<Address>)> = vec![
            (
                "pay: receiver and close-out credit",
                stx(&|s| {
                    s.txn.txn_type = TxnType::Pay;
                    s.txn.receiver = a(2);
                    s.txn.close_remainder_to = a(3);
                }),
                vec![a(1), a(2), a(3)],
            ),
            (
                "axfer: clawback source, receiver, close-to",
                stx(&|s| {
                    s.txn.txn_type = TxnType::Axfer;
                    s.txn.asset_sender = Some(a(4));
                    s.txn.asset_receiver = Some(a(5));
                    s.txn.asset_close_to = Some(a(6));
                }),
                vec![a(1), a(4), a(5), a(6)],
            ),
            (
                "afrz: freeze target",
                stx(&|s| {
                    s.txn.txn_type = TxnType::Afrz;
                    s.txn.freeze_account = Some(a(7));
                }),
                vec![a(1), a(7)],
            ),
            (
                "acfg: sender only",
                stx(&|s| s.txn.txn_type = TxnType::Acfg),
                vec![a(1)],
            ),
            (
                "keyreg: sender only (rekey_to changes the sender record)",
                stx(&|s| {
                    s.txn.txn_type = TxnType::Keyreg;
                    s.txn.rekey_to = Some(a(8));
                }),
                vec![a(1)],
            ),
            (
                "stpf: sender only",
                stx(&|s| s.txn.txn_type = TxnType::Stpf),
                vec![a(1)],
            ),
            (
                "hb: heartbeat target",
                stx(&|s| {
                    s.txn.txn_type = TxnType::Hb;
                    s.txn.heartbeat = Some(HeartbeatTxnFields {
                        address: a(9),
                        ..Default::default()
                    });
                }),
                vec![a(1), a(9)],
            ),
        ];
        for (name, tx, named) in cases {
            let got = payset_touched_addresses_bounded(std::slice::from_ref(&tx))
                .unwrap_or_else(|| panic!("{name}: must be bounded"));
            for n in &named {
                assert!(got.contains(n), "{name}: missing {n}");
            }
        }
        let appl = stx(&|s| s.txn.txn_type = TxnType::Appl);
        assert!(
            payset_touched_addresses_bounded(std::slice::from_ref(&appl)).is_none(),
            "appl: inner transactions can modify any account"
        );
    }

    /// `collect_txn_addresses` is the one per-transaction-type address table
    /// (issue #1819): it names the heartbeat target too, and the sorted
    /// `payset_touched_addresses` is exactly its set over the payset.
    #[test]
    fn collect_txn_addresses_covers_every_named_account_incl_heartbeat() {
        use algo_types::{HeartbeatTxnFields, TxnType};
        let a = |n: u8| Address([n; 32]);
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = TxnType::Hb;
        stx.txn.sender = a(1);
        stx.txn.receiver = a(2);
        stx.txn.close_remainder_to = a(3);
        stx.txn.asset_sender = Some(a(4));
        stx.txn.asset_receiver = Some(a(5));
        stx.txn.asset_close_to = Some(a(6));
        stx.txn.freeze_account = Some(a(7));
        stx.txn.accounts = Some(vec![a(8)]);
        stx.txn.heartbeat = Some(HeartbeatTxnFields {
            address: a(9),
            ..Default::default()
        });
        let mut got = std::collections::HashSet::new();
        collect_txn_addresses(&stx.txn, &mut got);
        let want: std::collections::HashSet<Address> = (1..=9).map(a).collect();
        assert_eq!(got, want);
        // Duplicate-free, sorted, and zero addresses are not named.
        let touched = payset_touched_addresses(&[stx.clone(), stx]);
        assert_eq!(touched, (1..=9).map(a).collect::<Vec<_>>());
    }

    /// A challenge-failed account is proposed (and accepted) as absent even
    /// when there is no per-round supply snapshot: only the stake-based lag
    /// test needs one.
    #[test]
    fn challenge_failed_suspension_does_not_need_the_supply_snapshot() {
        use crate::sqlite::SqliteLedger;
        use crate::store_trait::LedgerStore;

        let seed = [0xF8u8; 32];
        let challenged = Address([0xFFu8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.begin_block().unwrap();
        ledger.set_account(
            &challenged,
            algo_types::AccountData {
                micro_algos: 5_000_000,
                status: AccountStatus::Online,
                incentive_eligible: true,
                vote_id: Some([1u8; 32]),
                vote_last_valid: 1_000_000,
                ..algo_types::AccountData::default()
            },
        );
        let hdr = make_challenge_header_data(&seed, algo_types::consensus::CONSENSUS_V41);
        ledger
            .put_block(2000, algo_types::consensus::CONSENSUS_V41, &hdr, &[])
            .unwrap();
        ledger.commit_block().unwrap();
        // The balance round's header (round 2250 - 320) for the total.
        ledger.put_block_header_fixture(1930, 0).unwrap();
        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        // No supply snapshot at round 2250's balance round; the challenge
        // path decides without the total.

        let lists = knock_offline_lists(&ledger, 2250, &consensus, &Default::default(), &[]);
        assert_eq!(
            lists.absent,
            vec![challenged],
            "challenge path, no snapshot"
        );

        // The validator accepts the same listing.
        let mut block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            None,
            Some(vec![challenged]),
        );
        block.round = Round(2250);
        validate_absent_online_accounts(&ledger, &block, &consensus, true)
            .expect("challenge-failed account validates without a snapshot");
    }

    /// go computes `onlineStake()` before looking at any account: with an
    /// undeterminable total even a list of only challenge-failed accounts is
    /// rejected (and the proposer, which would otherwise propose a block its
    /// own validator rejects, lists nobody).
    #[test]
    fn undeterminable_total_rejects_even_challenge_only_lists() {
        use crate::sqlite::SqliteLedger;
        use crate::store_trait::LedgerStore;

        let seed = [0xF8u8; 32];
        let challenged = Address([0xFFu8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        // The account exists but there is NO supply snapshot and NO history.
        ledger.set_account(
            &challenged,
            algo_types::AccountData {
                micro_algos: 5_000_000,
                status: AccountStatus::Online,
                incentive_eligible: true,
                vote_id: Some([1u8; 32]),
                vote_last_valid: 1_000_000,
                ..algo_types::AccountData::default()
            },
        );
        let hdr = make_challenge_header_data(&seed, algo_types::consensus::CONSENSUS_V41);
        ledger.begin_block().unwrap();
        ledger
            .put_block(2000, algo_types::consensus::CONSENSUS_V41, &hdr, &[])
            .unwrap();
        ledger.commit_block().unwrap();
        ledger.put_block_header_fixture(1930, 0).unwrap();
        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        assert!(ledger.balance_round_total_online_stake(1930, 2250).is_err());

        let mut block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            None,
            Some(vec![challenged]),
        );
        block.round = Round(2250);
        let err = validate_absent_online_accounts(&ledger, &block, &consensus, true).unwrap_err();
        assert!(err.to_string().contains("cannot determine"), "{err}");
        let lists = knock_offline_lists(&ledger, 2250, &consensus, &Default::default(), &[]);
        assert!(lists.absent.is_empty());
    }

    /// Without a supply snapshot at the balance round the total is derived
    /// from the `onlineaccounts` history (the basis of the per-account
    /// stake), never from today's aggregate: the check stays decidable and
    /// matches go. With the snapshot present the same listing is judged
    /// against it.
    #[test]
    fn validator_derives_the_total_from_history_without_a_supply_snapshot() {
        use crate::sqlite::SqliteLedger;
        use crate::store_trait::LedgerStore;

        let x = Address([11u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let acct = algo_types::AccountData {
            micro_algos: 5_000_000,
            status: AccountStatus::Online,
            incentive_eligible: true,
            last_heartbeat: 1,
            vote_id: Some([5u8; 32]),
            vote_last_valid: 1_000_000,
            ..algo_types::AccountData::default()
        };
        ledger.set_account(&x, acct.clone());
        ledger.put_online_account_at_round(&x, 0, &acct).unwrap();
        ledger.put_block_header_fixture(181, 0).unwrap();
        // Today's aggregate says 500M online (lag 2000 > 500 quiet rounds);
        // the history says 5M (lag 20): the history decides.
        ledger
            .put_account_totals_seed(500_000_000, 0, 0, 0, 0, 0)
            .unwrap();
        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        let mut block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            None,
            Some(vec![x]),
        );
        block.round = Round(501);

        validate_absent_online_accounts(&ledger, &block, &consensus, true)
            .expect("derived total 5M: the account is absent");

        // Round 501's balance round is 181; its snapshot is judged when present.
        ledger.put_online_supply_at_round(181, 500_000_000).unwrap();
        let err = validate_absent_online_accounts(&ledger, &block, &consensus, true).unwrap_err();
        assert!(err.to_string().contains("is not absent"), "{err}");
    }

    /// No snapshot and no history: the total cannot be determined on the
    /// historical basis, so the validating path fails closed (rejects the
    /// block) instead of skipping the check.
    #[test]
    fn validator_fails_closed_when_the_total_cannot_be_determined() {
        use crate::sqlite::SqliteLedger;
        use crate::store_trait::LedgerStore;

        let x = Address([11u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.set_account(
            &x,
            algo_types::AccountData {
                micro_algos: 5_000_000,
                status: AccountStatus::Online,
                incentive_eligible: true,
                last_heartbeat: 1,
                vote_id: Some([5u8; 32]),
                vote_last_valid: 1_000_000,
                ..algo_types::AccountData::default()
            },
        );
        ledger.put_block_header_fixture(181, 0).unwrap();
        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        let mut block = make_empty_block_with_protocol(
            fee_sink,
            algo_types::consensus::CONSENSUS_V41,
            None,
            Some(vec![x]),
        );
        block.round = Round(501);
        let err = validate_absent_online_accounts(&ledger, &block, &consensus, true).unwrap_err();
        assert!(err.to_string().contains("cannot determine"), "{err}");
    }

    /// Phase 17 (e2e sweep batch 2): TestWhaleJoin / TestBigJoin /
    /// TestBigIncrease (`test/e2e-go/features/incentives/whalejoin_test.go`).
    ///
    /// go judges absence against the balance-round LOOKBACK
    /// (`roundCowBase.onlineStake()` = `OnlineCirculation(balanceRound, ..)`,
    /// `lookupAgreement` at the balance round), never against stake that
    /// changes within the block or since the lookback round. So a whale
    /// keyreg'ing online in the very block that lists an account absent does
    /// NOT enlarge that account's allowable lag: the block is accepted on the
    /// strength of the lookback total, and (the other half of the e2e tests)
    /// the whale itself, with no online row at the balance round, has stake 0
    /// and is never absent while the lookback catches up.
    ///
    /// Uses `SqliteLedger`, whose history honors the round (the in-memory
    /// `LedgerState` double ignores it): `absent_addr` was online at the
    /// balance round (181 for round 501) with 5_000_000, the lookback total
    /// is 5_000_000, and it was last seen at round 1, so its lag allowance is
    /// ABSENT_FACTOR (20) < 500: absent. A fresh (post-keyreg) total would be
    /// ~505_000_000 and a lag of ~2020 > 500 would reject the block; go does
    /// not, and neither may we.
    #[test]
    fn test_absent_validation_uses_lookback_total_not_same_block_whale_keyreg() {
        use crate::sqlite::SqliteLedger;
        use crate::store_trait::LedgerStore;

        let absent_addr = Address([11u8; 32]);
        let whale_addr = Address([12u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let absent_acct = algo_types::AccountData {
            micro_algos: 5_000_000,
            status: AccountStatus::Online,
            incentive_eligible: true,
            last_heartbeat: 1,
            vote_id: Some([5u8; 32]),
            vote_last_valid: 1_000_000,
            ..algo_types::AccountData::default()
        };
        ledger.set_account(&absent_addr, absent_acct.clone());
        ledger.set_account(
            &whale_addr,
            algo_types::AccountData {
                micro_algos: 500_000_000,
                ..algo_types::AccountData::default()
            },
        );
        ledger.set_account(
            &fee_sink,
            algo_types::AccountData {
                micro_algos: 1_000_000,
                ..algo_types::AccountData::default()
            },
        );
        ledger.set_fee_sink(fee_sink);
        ledger.set_current_round(Round(500));
        // Online history at the balance round, and the lookback total.
        ledger
            .put_online_account_at_round(&absent_addr, 0, &absent_acct)
            .unwrap();
        ledger.put_online_supply_at_round(181, 5_000_000).unwrap();
        ledger.put_block_header_fixture(181, 0).unwrap();

        let mut whale_keyreg = SignedTransaction::default();
        whale_keyreg.txn.txn_type = "keyreg".into();
        whale_keyreg.txn.sender = whale_addr;
        whale_keyreg.txn.fee = 1_000;
        whale_keyreg.txn.vote_pk = Some([1u8; 32]);
        whale_keyreg.txn.selection_pk = Some([2u8; 32]);
        whale_keyreg.txn.state_proof_pk = Some([3u8; 64]);
        whale_keyreg.txn.vote_first = 1;
        whale_keyreg.txn.vote_last = 1_000_000;
        whale_keyreg.txn.vote_key_dilution = 10;
        whale_keyreg.txn.last_valid = Round(1_000_000);

        let block = Block {
            round: Round(501),
            fee_sink,
            fees_collected: 1_000,
            proposer: whale_addr,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            absent_participation_accounts: Some(vec![absent_addr]),
            payset: vec![whale_keyreg],
            genesis_hash: crate::apply::pool_fixtures::TEST_GENESIS_HASH,
            ..Block::default()
        };

        fund_test_block_rewards_pool(&mut ledger, &block);
        apply_block_validating(&mut ledger, &block)
            .expect("lookback total: the account is absent whatever the whale brings online");
        let whale = ledger.get_account(&whale_addr).unwrap();
        assert_eq!(
            whale.status,
            AccountStatus::Online,
            "the whale really did join in this block"
        );
        assert_eq!(
            ledger.get_account(&absent_addr).unwrap().status,
            AccountStatus::Offline,
            "and the absent account was suspended"
        );
    }

    // Fix #4: Gate keyreg last_heartbeat/incentive_eligible on payouts_enabled
    #[test]
    fn test_keyreg_online_payouts_disabled_no_heartbeat_or_incentive() {
        // When payouts_enabled = false (pre-v40), keyreg should NOT set
        // last_heartbeat or incentive_eligible.
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 10_000_000), (fee_sink, 0)], fee_sink);

        // Use a pre-V40 consensus where payouts_enabled = false.
        let consensus = ConsensusParams {
            payouts_enabled: false,
            ..ConsensusParams::default()
        };

        let mut stx = keyreg_online_txn(sender, 3_000_000); // High fee
        stx.txn.fee = 3_000_000;

        let ctx = ApplyContext {
            rewards_level: 0,
            fee_sink,
            round: 1,
            mode: ApplyMode::Replay,
            validate: false,
            caller_tracks_leases: false,
            checkdup: None,
            generate: false,
            latest_timestamp: 0,
            genesis_hash: [0u8; 32],
            txn_counter: Cell::new(0),
            fees_collected: Cell::new(0),
            state_proof_next: Cell::new(0),
            prev_header: RefCell::new(None),
            fee_credit: Cell::new(0),
            fee_residue: Cell::new(0),
            txn_index: Cell::new(0),
            consensus,
            avm_overrides: Default::default(),
            failed_eval_delta: Cell::new(None),
            kv_mods_recorder: None,
            avm_timing: Default::default(),
        };

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        let acct = state.get_account(&sender).unwrap();
        assert_eq!(acct.status, AccountStatus::Online);
        // With payouts disabled, last_heartbeat should remain 0.
        assert_eq!(
            acct.last_heartbeat, 0,
            "last_heartbeat should not be set when payouts_enabled = false"
        );
        // With payouts disabled, incentive_eligible should remain false.
        assert!(
            !acct.incentive_eligible,
            "incentive_eligible should not be set when payouts_enabled = false"
        );
    }

    #[test]
    fn test_keyreg_online_payouts_enabled_sets_heartbeat_and_incentive() {
        // When payouts_enabled = true (v40+) and fee >= go_online_fee,
        // keyreg should set last_heartbeat and incentive_eligible.
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 10_000_000), (fee_sink, 0)], fee_sink);

        let mut stx = keyreg_online_txn(sender, 2_000_000); // fee >= payouts_go_online_fee
        stx.txn.fee = 2_000_000;

        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        let acct = state.get_account(&sender).unwrap();
        assert_eq!(acct.status, AccountStatus::Online);
        // With payouts enabled: last_heartbeat = round(1) + lookback(320) = 321.
        assert_eq!(acct.last_heartbeat, 321);
        // With payouts enabled and fee >= 2_000_000: incentive_eligible = true.
        assert!(acct.incentive_eligible);
    }

    #[test]
    fn test_keyreg_online_payouts_enabled_low_fee_no_incentive() {
        // When payouts_enabled = true but fee < go_online_fee,
        // last_heartbeat should be set but incentive_eligible should NOT.
        let sender = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(&[(sender, 10_000_000), (fee_sink, 0)], fee_sink);

        let stx = keyreg_online_txn(sender, 1_000); // fee < payouts_go_online_fee

        let ctx = ApplyContext::new_replay(0, fee_sink, 1);

        apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        let acct = state.get_account(&sender).unwrap();
        assert_eq!(acct.status, AccountStatus::Online);
        // last_heartbeat should still be set (independent of fee).
        assert_eq!(acct.last_heartbeat, 321);
        // But incentive_eligible should NOT be set (fee too low).
        assert!(!acct.incentive_eligible);
    }

    // ── Issue #586: AccountDeltas.app_resources/asset_resources/creatables/
    // totals population ─────────────────────────────────────────────────

    /// TDD regression for issue #586: before this fix, `apply_block_with_delta`
    /// hard-coded `asset_resources: Vec::new()` and `creatables: HashMap::new()`
    /// regardless of what the block actually did (a stale `TODO(#190)` --
    /// #190 itself is closed). An asset-create transaction must produce a
    /// real `AssetResourceRecord` (creator's params + holding) and a
    /// `ModifiedCreatable` entry.
    #[test]
    fn issue_586_asset_create_populates_asset_resources_and_creatables() {
        let creator = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let rewards_pool = Address([9u8; 32]);

        let mut state = make_state_with_accounts(
            &[
                (creator, 10_000_000),
                (fee_sink, 0),
                (rewards_pool, TEST_POOL_MIN_BALANCE),
            ],
            fee_sink,
        );
        state.rewards_pool = rewards_pool;

        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "acfg".into();
        stx.txn.sender = creator;
        stx.txn.fee = 1_000;
        stx.txn.asset_params = Some(algo_types::AssetParams {
            total: 1_000_000,
            unit_name: b"UNIT".to_vec(),
            asset_name: b"Asset".to_vec(),
            ..Default::default()
        });

        let block = Block {
            round: Round(1),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![stx],
            ..Block::default()
        };

        fund_test_block_rewards_pool(&mut state, &block);
        let delta = apply_block_with_delta(&mut state, &block).unwrap();

        assert_eq!(
            delta.accts.asset_resources.len(),
            1,
            "expected exactly one AssetResourceRecord: {:?}",
            delta.accts.asset_resources
        );
        let rec = &delta.accts.asset_resources[0];
        assert_eq!(rec.aidx, 1, "first txn_counter-derived asset id is 1");
        assert_eq!(rec.addr, creator);
        assert!(!rec.params.deleted);
        let params = rec.params.params.as_ref().expect("params delta present");
        assert_eq!(params.total, 1_000_000);
        assert_eq!(params.unit_name, b"UNIT");
        assert!(!rec.holding.deleted);
        let holding = rec.holding.holding.as_ref().expect("holding delta present");
        assert_eq!(
            holding.amount, 1_000_000,
            "creator gets the full supply on create"
        );

        assert_eq!(delta.creatables.len(), 1);
        let creatable = delta.creatables.get(&1).expect("creatable entry for id 1");
        assert_eq!(creatable.ctype, 0, "0 = asset");
        assert!(creatable.created);
        assert_eq!(creatable.creator, creator);
    }

    /// TDD regression for issue #603 (found via live dual-node verification
    /// against a real go-algorand v4.7.0-stable node): an asset *destroy*
    /// Acfg must attribute the creator's holding removal too, not just the
    /// params removal. Before this fix, step 2b's `Acfg` match arm only
    /// tracked `asset_creators`/`asset_params_pre` for a non-create Acfg,
    /// never adding the creator to `asset_holding_keys` -- so even though
    /// `apply_acfg`'s destroy branch calls `store.remove_asset_holding`, the
    /// resulting `StateDelta.accts.asset_resources` entry for the destroy
    /// round only carried `Params: {Deleted: true}`, silently omitting
    /// `Holding: {Deleted: true}` even though the creator's holding really
    /// was removed by this round.
    #[test]
    fn issue_603_asset_destroy_populates_holding_removal() {
        let creator = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let rewards_pool = Address([9u8; 32]);

        let mut state = make_state_with_accounts(
            &[
                (creator, 10_000_000),
                (fee_sink, 0),
                (rewards_pool, TEST_POOL_MIN_BALANCE),
            ],
            fee_sink,
        );
        state.rewards_pool = rewards_pool;

        // Round 1: create the asset (manager = creator, so destroy is
        // authorized).
        let mut create = SignedTransaction::default();
        create.txn.txn_type = "acfg".into();
        create.txn.sender = creator;
        create.txn.fee = 1_000;
        create.txn.asset_params = Some(algo_types::AssetParams {
            total: 1_000_000,
            unit_name: b"UNIT".to_vec(),
            asset_name: b"Asset".to_vec(),
            manager: Some(creator),
            ..Default::default()
        });
        let block1 = Block {
            round: Round(1),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![create],
            ..Block::default()
        };
        fund_test_block_rewards_pool(&mut state, &block1);
        apply_block_with_delta(&mut state, &block1).unwrap();

        // Round 2: destroy it (empty `AssetParams` signals destroy).
        let mut destroy = SignedTransaction::default();
        destroy.txn.txn_type = "acfg".into();
        destroy.txn.sender = creator;
        destroy.txn.fee = 1_000;
        destroy.txn.config_asset = 1;
        let block2 = Block {
            round: Round(2),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![destroy],
            ..Block::default()
        };
        let delta = apply_block_with_delta(&mut state, &block2).unwrap();

        assert_eq!(
            delta.accts.asset_resources.len(),
            1,
            "expected exactly one AssetResourceRecord for the destroy round: {:?}",
            delta.accts.asset_resources
        );
        let rec = &delta.accts.asset_resources[0];
        assert_eq!(rec.aidx, 1);
        assert_eq!(rec.addr, creator);
        assert!(rec.params.deleted, "params must be marked deleted");
        assert!(rec.params.params.is_none());
        assert!(
            rec.holding.deleted,
            "creator's holding removal must be attributed to the destroy round \
             (apply_acfg calls remove_asset_holding on destroy): {rec:?}"
        );
        assert!(rec.holding.holding.is_none());

        let creatable = delta.creatables.get(&1).expect("creatable entry for id 1");
        assert_eq!(creatable.ctype, 0, "0 = asset");
        assert!(!creatable.created, "destroy => created=false");
        assert_eq!(creatable.creator, creator);
    }

    /// TDD regression for issue #603 (also found via live dual-node
    /// verification): a *reconfigure* Acfg that re-affirms identical
    /// manager/reserve/freeze/clawback values -- a legal, real no-op
    /// reconfigure -- must still produce a full `AssetResourceRecord`
    /// (both `Params` and `Holding`) in the round's `StateDelta`. Before
    /// this fix, both loops in step 4b only emitted a record when
    /// `pre != post`, so a value-identical reconfigure round produced an
    /// *empty* `asset_resources` -- go-algorand's real `/v2/deltas`
    /// response always includes the record regardless (its `AccountDeltas`
    /// tracks "was this resource `Put` during the round", not a value
    /// diff).
    #[test]
    fn issue_603_asset_reconfigure_with_unchanged_values_still_emits_record() {
        let creator = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let rewards_pool = Address([9u8; 32]);

        let mut state = make_state_with_accounts(
            &[
                (creator, 10_000_000),
                (fee_sink, 0),
                (rewards_pool, TEST_POOL_MIN_BALANCE),
            ],
            fee_sink,
        );
        state.rewards_pool = rewards_pool;

        let mut create = SignedTransaction::default();
        create.txn.txn_type = "acfg".into();
        create.txn.sender = creator;
        create.txn.fee = 1_000;
        create.txn.asset_params = Some(algo_types::AssetParams {
            total: 1_000_000,
            unit_name: b"UNIT".to_vec(),
            asset_name: b"Asset".to_vec(),
            manager: Some(creator),
            reserve: Some(creator),
            freeze: Some(creator),
            clawback: Some(creator),
            ..Default::default()
        });
        let block1 = Block {
            round: Round(1),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![create],
            ..Block::default()
        };
        fund_test_block_rewards_pool(&mut state, &block1);
        apply_block_with_delta(&mut state, &block1).unwrap();

        // Reconfigure with the exact same role addresses -- a real,
        // legal no-op reconfigure.
        let mut reconfig = SignedTransaction::default();
        reconfig.txn.txn_type = "acfg".into();
        reconfig.txn.sender = creator;
        reconfig.txn.fee = 1_000;
        reconfig.txn.config_asset = 1;
        reconfig.txn.asset_params = Some(algo_types::AssetParams {
            manager: Some(creator),
            reserve: Some(creator),
            freeze: Some(creator),
            clawback: Some(creator),
            ..Default::default()
        });
        let block2 = Block {
            round: Round(2),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![reconfig],
            ..Block::default()
        };
        let delta = apply_block_with_delta(&mut state, &block2).unwrap();

        assert_eq!(
            delta.accts.asset_resources.len(),
            1,
            "a value-identical reconfigure must still emit an AssetResourceRecord \
             (go tracks Put, not value diffs): {:?}",
            delta.accts.asset_resources
        );
        let rec = &delta.accts.asset_resources[0];
        assert_eq!(rec.aidx, 1);
        assert_eq!(rec.addr, creator);
        assert!(!rec.params.deleted);
        assert!(
            rec.params.params.is_some(),
            "Params must be present: {rec:?}"
        );
        assert!(!rec.holding.deleted);
        let holding = rec
            .holding
            .holding
            .as_ref()
            .expect("Holding must be present even though its value is unchanged");
        assert_eq!(holding.amount, 1_000_000);

        // A pure reconfigure is not a create/destroy transition -- no
        // Creatables entry.
        assert!(delta.creatables.is_empty());
    }

    /// TDD regression for issue #586: an app-create transaction must produce
    /// a real `AppResourceRecord` (creator's params delta) in
    /// `AccountDeltas::app_resources`, and a `ModifiedCreatable` entry.
    #[test]
    fn issue_586_app_create_populates_app_resources_and_creatables() {
        let creator = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let rewards_pool = Address([9u8; 32]);

        let mut state = make_state_with_accounts(
            &[
                (creator, 10_000_000),
                (fee_sink, 0),
                (rewards_pool, TEST_POOL_MIN_BALANCE),
            ],
            fee_sink,
        );
        state.rewards_pool = rewards_pool;

        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "appl".into();
        stx.txn.sender = creator;
        stx.txn.fee = 1_000;
        stx.txn.approval_program = Some(serde_bytes::ByteBuf::from(vec![0x06, 0x81, 0x01]));
        stx.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(vec![0x06, 0x81, 0x01]));

        let block = Block {
            round: Round(1),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![stx],
            ..Block::default()
        };

        fund_test_block_rewards_pool(&mut state, &block);
        let delta = apply_block_with_delta(&mut state, &block).unwrap();

        assert_eq!(
            delta.accts.app_resources.len(),
            1,
            "expected exactly one AppResourceRecord: {:?}",
            delta.accts.app_resources
        );
        let rec = &delta.accts.app_resources[0];
        assert_eq!(rec.aidx, 1, "first txn_counter-derived app id is 1");
        assert_eq!(rec.addr, creator);
        assert!(!rec.params.deleted);
        let params = rec.params.params.as_ref().expect("params delta present");
        assert_eq!(params.approval_program, vec![0x06, 0x81, 0x01]);

        assert_eq!(delta.creatables.len(), 1);
        let creatable = delta.creatables.get(&1).expect("creatable entry for id 1");
        assert_eq!(creatable.ctype, 1, "1 = app");
        assert!(creatable.created);
        assert_eq!(creatable.creator, creator);
    }

    /// TDD regression for issue #586: `StateDelta::totals` must reflect the
    /// real post-apply `AccountTotals`, not the permanent
    /// `AccountTotals::default()` stub. `LedgerState` computes this via a
    /// full scan (see `LedgerStore::account_totals`'s `LedgerState` impl in
    /// `state.rs`).
    #[test]
    fn issue_586_state_delta_totals_reflects_post_apply_balances() {
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let rewards_pool = Address([9u8; 32]);

        let mut state = make_state_with_accounts(
            &[
                (sender, 5_000_000),
                (receiver, 0),
                (fee_sink, 0),
                (rewards_pool, TEST_POOL_MIN_BALANCE),
            ],
            fee_sink,
        );
        state.rewards_pool = rewards_pool;
        state.get_or_default_account_mut(&sender).status = AccountStatus::Online;
        state.get_or_default_account_mut(&receiver).status = AccountStatus::Online;

        let stx = pay_txn(sender, receiver, 1_000_000, 1_000);
        let block = Block {
            round: Round(1),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![stx],
            ..Block::default()
        };

        fund_test_block_rewards_pool(&mut state, &block);
        let delta = apply_block_with_delta(&mut state, &block).unwrap();

        // sender: 5_000_000 - 1_000_000 - 1_000 = 3_999_000; receiver:
        // 0 + 1_000_000 = 1_000_000; fee_sink (offline, excluded from
        // "online") absorbs the 1_000 fee. Total online money: 4_999_000.
        assert_eq!(delta.totals.online.money, 3_999_000 + 1_000_000);
        assert_eq!(
            delta.totals.online.reward_units,
            (3_999_000 / crate::rewards::REWARD_UNITS) + (1_000_000 / crate::rewards::REWARD_UNITS)
        );
    }

    // ── Issue #604: inner-transaction-touched resources ───────────────────

    /// TDD regression for issue #604: an `Appl` call whose approval program
    /// issues an inner `acfg` (asset create) via `itxn_submit` must produce
    /// a real `AssetResourceRecord` (the app account's params + holding, as
    /// creator) and a `ModifiedCreatable` entry -- not just apply the
    /// mutation to the ledger while silently omitting it from the
    /// `StateDelta`. Before this fix, step 2b's resource-key collection
    /// only walked the block's top-level `Acfg`/`Axfer`/`Afrz`/`Appl`
    /// fields, never an app call's inner transactions, so this asset
    /// simply never appeared in `delta.accts.asset_resources`/
    /// `delta.creatables` even though `store.get_asset_params` shows it was
    /// really created.
    ///
    /// Uses `ApplyMode::Execute` on a freshly-built (unexecuted) block, per
    /// the issue's own TDD instructions -- this is deliberately the harder
    /// case where no recorded `EvalDelta` exists before the apply to walk
    /// (see `recording_store`'s module doc comment for why that matters).
    #[test]
    fn issue_604_inner_acfg_create_populates_asset_resources_and_creatables() {
        // Scoped locally (not at module level) -- `LedgerState` has its own
        // inherent `get_or_default_account` with a different signature than
        // the trait's; see this module's top-of-file NOTE for why the
        // trait isn't brought into scope via a blanket `use`.
        use crate::store_trait::LedgerStore;

        let creator = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let rewards_pool = Address([9u8; 32]);

        let mut state = make_state_with_accounts(
            &[
                (creator, 20_000_000),
                (fee_sink, 0),
                (rewards_pool, TEST_POOL_MIN_BALANCE),
            ],
            fee_sink,
        );
        state.rewards_pool = rewards_pool;

        // Approval program: on create (ApplicationID == 0), just approve.
        // On any later call, issue an inner acfg (asset create) and
        // approve. The same program runs for both create and call, exactly
        // like a real deployed app.
        let approval_src = "#pragma version 6\n\
            txn ApplicationID\n\
            bz approve\n\
            itxn_begin\n\
            int acfg\n\
            itxn_field TypeEnum\n\
            int 1000000\n\
            itxn_field ConfigAssetTotal\n\
            int 0\n\
            itxn_field ConfigAssetDecimals\n\
            byte \"UNIT\"\n\
            itxn_field ConfigAssetUnitName\n\
            byte \"Asset\"\n\
            itxn_field ConfigAssetName\n\
            itxn_submit\n\
            approve:\n\
            int 1\n\
            return\n";
        let approval = algo_avm::assembler::assemble_string(approval_src)
            .expect("approval program must assemble")
            .program;
        let clear = algo_avm::assembler::assemble_string("#pragma version 6\nint 1\nreturn\n")
            .expect("clear program must assemble")
            .program;

        // Round 1: create the app (no itxn -- ApplicationID == 0 on create).
        let mut create = SignedTransaction::default();
        create.txn.txn_type = "appl".into();
        create.txn.sender = creator;
        create.txn.fee = 1_000;
        create.txn.approval_program = Some(serde_bytes::ByteBuf::from(approval));
        create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(clear));
        let block1 = Block {
            round: Round(1),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![create],
            ..Block::default()
        };
        fund_test_block_rewards_pool(&mut state, &block1);
        let delta1 = apply_block_with_delta_mode(&mut state, &block1, ApplyMode::Execute).unwrap();
        assert_eq!(delta1.creatables.len(), 1, "app create must be a creatable");
        let (&app_id, app_creatable) = delta1.creatables.iter().next().unwrap();
        assert_eq!(app_creatable.ctype, 1, "1 = app");
        let app_addr = Address(crate::avm_context::app_address(app_id));

        // Round 2: fund the app account so its inner acfg can cover the
        // asset's minimum-balance requirement.
        let fund = pay_txn(creator, app_addr, 3_000_000, 1_000);
        let block2 = Block {
            round: Round(2),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![fund],
            ..Block::default()
        };
        apply_block_with_delta_mode(&mut state, &block2, ApplyMode::Execute).unwrap();

        // Round 3: call the app -- its approval program itxn_submits an
        // inner acfg asset create. Outer fee covers the inner txn's fee via
        // fee pooling.
        let mut call = SignedTransaction::default();
        call.txn.txn_type = "appl".into();
        call.txn.sender = creator;
        call.txn.fee = 3_000;
        call.txn.application_id = app_id;
        let block3 = Block {
            round: Round(3),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![call],
            ..Block::default()
        };
        let delta3 = apply_block_with_delta_mode(&mut state, &block3, ApplyMode::Execute).unwrap();

        // Confirm the mutation itself really happened (the AVM execution
        // side was never in question -- only its *attribution* into the
        // StateDelta is what issue #604 is about).
        let created_asset_id = *state
            .created_assets_for_addr(&app_addr)
            .first()
            .map(|(id, _)| id)
            .expect("inner acfg must have created an asset owned by the app account");

        assert_eq!(
            delta3.accts.asset_resources.len(),
            1,
            "expected exactly one AssetResourceRecord for the inner-created asset: {:?}",
            delta3.accts.asset_resources
        );
        let rec = &delta3.accts.asset_resources[0];
        assert_eq!(rec.aidx, created_asset_id);
        assert_eq!(
            rec.addr, app_addr,
            "the app account (not the outer call's sender) is the inner acfg's creator"
        );
        assert!(!rec.params.deleted);
        let params = rec.params.params.as_ref().expect("params delta present");
        assert_eq!(params.total, 1_000_000);
        assert_eq!(params.unit_name, b"UNIT");
        assert!(!rec.holding.deleted);
        let holding = rec.holding.holding.as_ref().expect("holding delta present");
        assert_eq!(
            holding.amount, 1_000_000,
            "the app account gets the full supply on create"
        );

        assert_eq!(
            delta3.creatables.len(),
            1,
            "expected exactly one ModifiedCreatable for the inner-created asset: {:?}",
            delta3.creatables
        );
        let creatable = delta3
            .creatables
            .get(&created_asset_id)
            .expect("creatable entry for the inner-created asset id");
        assert_eq!(creatable.ctype, 0, "0 = asset");
        assert!(creatable.created);
        assert_eq!(creatable.creator, app_addr);
    }

    /// TDD regression for issue #604, the harder half: an inner `acfg` that
    /// *reconfigures* an asset that already existed **before** this round
    /// (created by an ordinary top-level Acfg, not by the app). Unlike a
    /// create, this has a real pre-image to get right -- the fix must
    /// attribute the delta to the asset's original creator (not the app
    /// account that reconfigured it, matching go-algorand's
    /// creator-keyed `AssetParamsDelta`) and force-emit the creator's
    /// holding record alongside it (issue #603's "was this resource `Put`"
    /// semantics), using the value captured at the actual moment of
    /// mutation -- not a value read from the store after the whole block
    /// already applied, which would silently look like a no-op change.
    ///
    /// Reconfigure only lets an Acfg change the manager/reserve/freeze/
    /// clawback addresses (`apply_acfg`'s `Reconfigure` branch, matching
    /// go-algorand -- `unit_name`/`asset_name`/`total`/etc. are immutable
    /// after creation), so the inner acfg here reassigns the manager to a
    /// new address to produce a real, observable change.
    #[test]
    fn issue_604_inner_acfg_reconfigure_of_preexisting_asset_populates_asset_resources() {
        let creator = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let rewards_pool = Address([9u8; 32]);
        let new_manager = Address([7u8; 32]);

        let mut state = make_state_with_accounts(
            &[
                (creator, 20_000_000),
                (fee_sink, 0),
                (rewards_pool, TEST_POOL_MIN_BALANCE),
            ],
            fee_sink,
        );
        state.rewards_pool = rewards_pool;

        // Approval program: on create, just approve. On any later call,
        // reconfigure the asset named by ApplicationArgs[0] (an 8-byte
        // big-endian asset id), reassigning its manager to the 32-byte
        // address in ApplicationArgs[1], then approve.
        let approval_src = "#pragma version 6\n\
            txn ApplicationID\n\
            bz approve\n\
            itxn_begin\n\
            int acfg\n\
            itxn_field TypeEnum\n\
            txna ApplicationArgs 0\n\
            btoi\n\
            itxn_field ConfigAsset\n\
            txna ApplicationArgs 1\n\
            itxn_field ConfigAssetManager\n\
            itxn_submit\n\
            approve:\n\
            int 1\n\
            return\n";
        let approval = algo_avm::assembler::assemble_string(approval_src)
            .expect("approval program must assemble")
            .program;
        let clear = algo_avm::assembler::assemble_string("#pragma version 6\nint 1\nreturn\n")
            .expect("clear program must assemble")
            .program;

        // Round 1: create the app.
        let mut create = SignedTransaction::default();
        create.txn.txn_type = "appl".into();
        create.txn.sender = creator;
        create.txn.fee = 1_000;
        create.txn.approval_program = Some(serde_bytes::ByteBuf::from(approval));
        create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(clear));
        let block1 = Block {
            round: Round(1),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![create],
            ..Block::default()
        };
        fund_test_block_rewards_pool(&mut state, &block1);
        let delta1 = apply_block_with_delta_mode(&mut state, &block1, ApplyMode::Execute).unwrap();
        let (&app_id, _) = delta1.creatables.iter().next().unwrap();
        let app_addr = Address(crate::avm_context::app_address(app_id));

        // Round 2: fund the app account (it must cover the inner acfg's
        // own fee via fee pooling in round 3) and have the creator create
        // a *separate*, pre-existing asset with the app account as
        // manager (so the app is authorized to reconfigure it later) --
        // an ordinary top-level Acfg, already correctly handled before
        // this fix.
        let fund = pay_txn(creator, app_addr, 3_000_000, 1_000);
        let mut asset_create = SignedTransaction::default();
        asset_create.txn.txn_type = "acfg".into();
        asset_create.txn.sender = creator;
        asset_create.txn.fee = 1_000;
        asset_create.txn.asset_params = Some(algo_types::AssetParams {
            total: 500_000,
            unit_name: b"OLD".to_vec(),
            asset_name: b"Asset2".to_vec(),
            manager: Some(app_addr),
            ..Default::default()
        });
        let block2 = Block {
            round: Round(2),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![fund, asset_create],
            ..Block::default()
        };
        let delta2 = apply_block_with_delta_mode(&mut state, &block2, ApplyMode::Execute).unwrap();
        let (&asset_id, _) = delta2.creatables.iter().next().unwrap();

        // Round 3: call the app, passing the asset id as an app arg. Its
        // approval program itxn_submits an inner acfg reconfigure. Outer
        // fee covers the inner txn's fee via fee pooling.
        let mut call = SignedTransaction::default();
        call.txn.txn_type = "appl".into();
        call.txn.sender = creator;
        call.txn.fee = 3_000;
        call.txn.application_id = app_id;
        call.txn.app_arguments = Some(vec![
            Some(serde_bytes::ByteBuf::from(asset_id.to_be_bytes().to_vec())),
            Some(serde_bytes::ByteBuf::from(new_manager.0.to_vec())),
        ]);
        // go's `assignAsset`: the inner ConfigAsset must be available (#2669).
        call.txn.foreign_assets = Some(vec![asset_id]);
        let block3 = Block {
            round: Round(3),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![call],
            ..Block::default()
        };
        let delta3 = apply_block_with_delta_mode(&mut state, &block3, ApplyMode::Execute).unwrap();

        assert_eq!(
            delta3.accts.asset_resources.len(),
            1,
            "expected exactly one AssetResourceRecord for the inner-reconfigured asset: {:?}",
            delta3.accts.asset_resources
        );
        let rec = &delta3.accts.asset_resources[0];
        assert_eq!(rec.aidx, asset_id);
        assert_eq!(
            rec.addr, creator,
            "the asset's original creator (not the reconfiguring app account) owns the params delta"
        );
        assert!(!rec.params.deleted);
        let params = rec.params.params.as_ref().expect("params delta present");
        assert_eq!(
            params.manager, new_manager,
            "the inner acfg's manager reassignment must have applied"
        );
        assert_eq!(
            params.unit_name, b"OLD",
            "unit_name is immutable after creation -- reconfigure must not have touched it"
        );
        // Issue #603 force-emit semantics: the creator's holding record is
        // present even though its value (the original supply) is
        // unchanged by a reconfigure.
        assert!(!rec.holding.deleted);
        let holding = rec.holding.holding.as_ref().expect(
            "creator's holding must be force-emitted for an existing-asset Acfg, even via an inner txn",
        );
        assert_eq!(
            holding.amount, 500_000,
            "creator's original supply is unchanged"
        );

        assert!(
            delta3.creatables.is_empty(),
            "a pure reconfigure is not a create/destroy transition -- no Creatables entry: {:?}",
            delta3.creatables
        );
    }

    /// Phase 17 (issue #1322): `TestAcfgAction` (`ledger/apptxn_test.go`).
    ///
    /// go's version has an app CREATE its own asset via inner acfg (itself
    /// as manager/reserve/freeze/clawback), then reconfigure each of those
    /// four special addresses in turn via further inner acfg calls, and
    /// finally shows that once the app reassigns its OWN manager role away
    /// to someone else, a further reconfigure attempt by the same app fails
    /// with "this transaction should be issued by the manager" -- a
    /// self-inflicted authorization loss. `issue_604_inner_acfg_reconfigure_
    /// of_preexisting_asset_populates_asset_resources` above only exercises
    /// an app reconfiguring an asset it was made manager of by someone
    /// else, and never loses that authority -- it never proves (a) an app
    /// creating its OWN asset via inner acfg with itself as every special
    /// address, nor (b) the authorization-loss-after-self-reassignment
    /// property that is the actual point of go's test name ("Not the
    /// manager anymore so this won't work").
    #[test]
    fn test_acfg_action_app_creates_asset_then_loses_manager_authority_via_inner_reconfigure() {
        let creator = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let rewards_pool = Address([9u8; 32]);
        let new_manager = Address([7u8; 32]);

        let mut state = make_state_with_accounts(
            &[
                (creator, 20_000_000),
                (fee_sink, 0),
                (rewards_pool, TEST_POOL_MIN_BALANCE),
            ],
            fee_sink,
        );
        state.rewards_pool = rewards_pool;

        // Approval program: on create, just approve. On any later call:
        //   ApplicationArgs[0] == "create": create an asset with the app's
        //     own address as manager/reserve/freeze/clawback.
        //   otherwise: reconfigure the existing asset (ApplicationArgs[1],
        //     an 8-byte big-endian asset id) to the four 32-byte addresses
        //     given in ApplicationArgs[2..=5] (manager/reserve/freeze/
        //     clawback, in that order) -- this only succeeds while the
        //     calling app is still the asset's manager, mirroring go's
        //     `asset_params_get`-then-`itxn_field`-unchanged-fields pattern
        //     but with the caller supplying the (possibly unchanged)
        //     values directly, since the authorization property under test
        //     doesn't depend on how the unchanged fields are sourced.
        let approval_src = "#pragma version 6\n\
            txn ApplicationID\n\
            bz approve\n\
            itxn_begin\n\
            int acfg\n\
            itxn_field TypeEnum\n\
            txna ApplicationArgs 0\n\
            byte \"create\"\n\
            ==\n\
            bz reconfig\n\
            int 1000000\n\
            itxn_field ConfigAssetTotal\n\
            byte \"oz\"\n\
            itxn_field ConfigAssetUnitName\n\
            global CurrentApplicationAddress\n\
            itxn_field ConfigAssetManager\n\
            global CurrentApplicationAddress\n\
            itxn_field ConfigAssetReserve\n\
            global CurrentApplicationAddress\n\
            itxn_field ConfigAssetFreeze\n\
            global CurrentApplicationAddress\n\
            itxn_field ConfigAssetClawback\n\
            b submit\n\
            reconfig:\n\
            txna ApplicationArgs 1\n\
            btoi\n\
            itxn_field ConfigAsset\n\
            txna ApplicationArgs 2\n\
            itxn_field ConfigAssetManager\n\
            txna ApplicationArgs 3\n\
            itxn_field ConfigAssetReserve\n\
            txna ApplicationArgs 4\n\
            itxn_field ConfigAssetFreeze\n\
            txna ApplicationArgs 5\n\
            itxn_field ConfigAssetClawback\n\
            submit:\n\
            itxn_submit\n\
            approve:\n\
            int 1\n\
            return\n";
        let approval = algo_avm::assembler::assemble_string(approval_src)
            .expect("approval program must assemble")
            .program;
        let clear = algo_avm::assembler::assemble_string("#pragma version 6\nint 1\nreturn\n")
            .expect("clear program must assemble")
            .program;

        // Round 1: create the app.
        let mut create = SignedTransaction::default();
        create.txn.txn_type = "appl".into();
        create.txn.sender = creator;
        create.txn.fee = 1_000;
        create.txn.approval_program = Some(serde_bytes::ByteBuf::from(approval));
        create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(clear));
        let block1 = Block {
            round: Round(1),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![create],
            ..Block::default()
        };
        fund_test_block_rewards_pool(&mut state, &block1);
        let delta1 = apply_block_with_delta_mode(&mut state, &block1, ApplyMode::Execute).unwrap();
        let (&app_id, _) = delta1.creatables.iter().next().unwrap();
        let app_addr = Address(crate::avm_context::app_address(app_id));

        // Round 2: fund the app account (asset MBR + inner-txn fee via fee
        // pooling), then call it with args=["create"] so it creates its OWN
        // asset via inner acfg, with itself as every special address.
        let fund = pay_txn(creator, app_addr, 3_000_000, 1_000);
        let mut create_call = SignedTransaction::default();
        create_call.txn.txn_type = "appl".into();
        create_call.txn.sender = creator;
        create_call.txn.fee = 3_000;
        create_call.txn.application_id = app_id;
        create_call.txn.app_arguments =
            Some(vec![Some(serde_bytes::ByteBuf::from(b"create".to_vec()))]);
        let block2 = Block {
            round: Round(2),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![fund, create_call],
            ..Block::default()
        };
        let delta2 = apply_block_with_delta_mode(&mut state, &block2, ApplyMode::Execute).unwrap();
        let (&asset_id, _) = delta2.creatables.iter().next().unwrap();

        let params = state.get_asset_params(asset_id).expect("asset must exist");
        assert_eq!(
            params.params.manager,
            Some(app_addr),
            "the app-created asset's manager must be the app's own address"
        );
        assert_eq!(params.params.reserve, Some(app_addr));
        assert_eq!(params.params.freeze, Some(app_addr));
        assert_eq!(params.params.clawback, Some(app_addr));

        // Round 3: the app, still manager, reassigns ONLY its manager role
        // away to `new_manager` (reserve/freeze/clawback stay the app's own
        // address) -- a legitimate reconfigure while still authorized.
        let mut reassign = SignedTransaction::default();
        reassign.txn.txn_type = "appl".into();
        reassign.txn.sender = creator;
        reassign.txn.fee = 3_000;
        reassign.txn.application_id = app_id;
        reassign.txn.app_arguments = Some(vec![
            Some(serde_bytes::ByteBuf::from(b"manager".to_vec())),
            Some(serde_bytes::ByteBuf::from(asset_id.to_be_bytes().to_vec())),
            Some(serde_bytes::ByteBuf::from(new_manager.0.to_vec())),
            Some(serde_bytes::ByteBuf::from(app_addr.0.to_vec())),
            Some(serde_bytes::ByteBuf::from(app_addr.0.to_vec())),
            Some(serde_bytes::ByteBuf::from(app_addr.0.to_vec())),
        ]);
        // go's `assignAsset`: the inner ConfigAsset must be available (#2669).
        reassign.txn.foreign_assets = Some(vec![asset_id]);
        let block3 = Block {
            round: Round(3),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![reassign],
            ..Block::default()
        };
        apply_block_with_delta_mode(&mut state, &block3, ApplyMode::Execute)
            .expect("the app, still manager at this point, must be able to reassign its own manager role away");
        let params_after = state
            .get_asset_params(asset_id)
            .expect("asset must still exist");
        assert_eq!(
            params_after.params.manager,
            Some(new_manager),
            "the manager reassignment must have applied"
        );

        // Round 4: "Not the manager anymore so this won't work" -- the app
        // attempts ANOTHER reconfigure (trying to move reserve to itself
        // again, redundantly, but that's irrelevant -- any reconfigure
        // requires manager authority), and must now fail, since round 3
        // gave that authority away.
        let mut nodice = SignedTransaction::default();
        nodice.txn.txn_type = "appl".into();
        nodice.txn.sender = creator;
        nodice.txn.fee = 3_000;
        nodice.txn.application_id = app_id;
        nodice.txn.app_arguments = Some(vec![
            Some(serde_bytes::ByteBuf::from(b"reserve".to_vec())),
            Some(serde_bytes::ByteBuf::from(asset_id.to_be_bytes().to_vec())),
            Some(serde_bytes::ByteBuf::from(new_manager.0.to_vec())),
            Some(serde_bytes::ByteBuf::from(app_addr.0.to_vec())),
            Some(serde_bytes::ByteBuf::from(app_addr.0.to_vec())),
            Some(serde_bytes::ByteBuf::from(app_addr.0.to_vec())),
        ]);
        nodice.txn.foreign_assets = Some(vec![asset_id]);
        let block4 = Block {
            round: Round(4),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![nodice],
            ..Block::default()
        };
        let err = apply_block_with_delta_mode(&mut state, &block4, ApplyMode::Execute).expect_err(
            "the app is no longer the asset's manager -- this reconfigure must be rejected",
        );
        assert!(
            err.to_string().contains("not the manager"),
            "expected a manager-authorization error, got: {err}"
        );

        // And the asset's params must be completely unchanged by the
        // rejected attempt -- the whole transaction (and its inner txn)
        // must have been rolled back, not partially applied.
        let params_unchanged = state
            .get_asset_params(asset_id)
            .expect("asset must still exist");
        assert_eq!(params_unchanged.params.manager, Some(new_manager));
        assert_eq!(params_unchanged.params.reserve, Some(app_addr));
    }

    // ── Issue #1254: EnableAppCostPooling must gate the shared app-call
    // budget `apply_group_transactions` threads across an atomic group's
    // top-level app calls ──
    //
    // Sibling of issue #1253's LogicSig-budget-pooling gap (`block.rs`).
    // `GroupBudget::new(num_app_calls)` unconditionally pooled
    // `APP_BUDGET_PER_CALL` (700) opcodes per top-level app call across the
    // whole group with no consensus gate, but go-algorand only allocates
    // `PooledApplicationBudget` when `EnableAppCostPooling` (v30+,
    // `config/consensus.go`) is set -- before that, each top-level app call
    // gets its own independent 700-opcode budget
    // (`data/transactions/logic/eval.go`'s `remainingBudget()`).

    /// On create (`ApplicationID == 0`), just approves cheaply -- exactly
    /// like a real deployed app's create call, and needed so the round-1
    /// setup below (which creates this app as its own single-member group)
    /// doesn't itself trip the very budget limit this program exists to
    /// probe. On every later call, runs a backward-branch loop whose total
    /// opcode cost (`1 + 1 + 1 + 200*4 + 1 + 1 = 805`) exceeds a single app
    /// call's own 700-opcode budget on its own, but comfortably fits within
    /// a 2-call pooled group's 1,400-opcode budget alongside a cheap
    /// sibling. `#pragma version 4` matches `CONSENSUS_V29`'s
    /// `LogicSigVersion` ceiling so the same program runs unmodified at
    /// both the pre-v30 and v30+ protocol under test.
    fn app_cost_pooling_expensive_program() -> Vec<u8> {
        let src = "#pragma version 4\n\
            txn ApplicationID\n\
            bz approve\n\
            int 200\n\
            loop:\n\
            int 1\n\
            -\n\
            dup\n\
            bnz loop\n\
            pop\n\
            approve:\n\
            int 1\n";
        algo_avm::assembler::assemble_string(src)
            .expect("expensive app program must assemble")
            .program
    }

    fn app_cost_pooling_cheap_program() -> Vec<u8> {
        algo_avm::assembler::assemble_string("#pragma version 4\nint 1\n")
            .expect("cheap app program must assemble")
            .program
    }

    /// Create two standalone (ungrouped) apps -- one whose approval program
    /// is cheap, one expensive per the helpers above -- in round 1, and
    /// return `(state, cheap_app_id, expensive_app_id)` ready for a round-2
    /// grouped call.
    fn app_cost_pooling_setup(creator: Address, fee_sink: Address) -> (LedgerState, u64, u64) {
        let mut state = make_state_with_accounts(&[(creator, 20_000_000), (fee_sink, 0)], fee_sink);

        let clear = algo_avm::assembler::assemble_string("#pragma version 4\nint 1\n")
            .expect("clear program must assemble")
            .program;

        let mut create_cheap = SignedTransaction::default();
        create_cheap.txn.txn_type = "appl".into();
        create_cheap.txn.sender = creator;
        create_cheap.txn.fee = 1_000;
        create_cheap.txn.approval_program =
            Some(serde_bytes::ByteBuf::from(app_cost_pooling_cheap_program()));
        create_cheap.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(clear.clone()));

        let mut create_expensive = SignedTransaction::default();
        create_expensive.txn.txn_type = "appl".into();
        create_expensive.txn.sender = creator;
        create_expensive.txn.fee = 1_000;
        create_expensive.txn.approval_program = Some(serde_bytes::ByteBuf::from(
            app_cost_pooling_expensive_program(),
        ));
        create_expensive.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(clear));

        let block1 = Block {
            round: Round(1),
            fee_sink,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![create_cheap, create_expensive],
            ..Block::default()
        };
        let delta1 = apply_block_with_delta_mode(&mut state, &block1, ApplyMode::Execute).unwrap();
        let mut ids: Vec<u64> = delta1.creatables.keys().copied().collect();
        ids.sort_unstable();
        assert_eq!(ids.len(), 2, "expected exactly two created apps");
        (state, ids[0], ids[1])
    }

    /// Build a round-2 atomic group calling the cheap app then the
    /// expensive app (same order the pool is consumed in), sharing a
    /// nonzero group hash so `detect_transaction_groups` treats them as one
    /// atomic group.
    fn app_cost_pooling_call_block(
        creator: Address,
        fee_sink: Address,
        cheap_app_id: u64,
        expensive_app_id: u64,
        current_protocol: &str,
    ) -> Block {
        let group_hash = [0x55u8; 32];
        let mut call_cheap = SignedTransaction::default();
        call_cheap.txn.txn_type = "appl".into();
        call_cheap.txn.sender = creator;
        call_cheap.txn.fee = 1_000;
        call_cheap.txn.application_id = cheap_app_id;
        call_cheap.txn.group = group_hash;

        let mut call_expensive = SignedTransaction::default();
        call_expensive.txn.txn_type = "appl".into();
        call_expensive.txn.sender = creator;
        call_expensive.txn.fee = 1_000;
        call_expensive.txn.application_id = expensive_app_id;
        call_expensive.txn.group = group_hash;

        Block {
            round: Round(2),
            fee_sink,
            current_protocol: current_protocol.to_string(),
            payset: vec![call_cheap, call_expensive],
            ..Block::default()
        }
    }

    #[test]
    fn issue_1254_app_cost_pooling_disabled_rejects_expensive_sibling() {
        let creator = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let (mut state, cheap_id, expensive_id) = app_cost_pooling_setup(creator, fee_sink);

        // Pre-v30 protocol: pooling disabled, so the expensive app call
        // can't borrow the cheap sibling's unused budget and fails its own
        // independent 700-opcode budget (needs 803).
        let block2 = app_cost_pooling_call_block(
            creator,
            fee_sink,
            cheap_id,
            expensive_id,
            algo_types::consensus::CONSENSUS_V29,
        );
        let result = apply_block_with_mode(&mut state, &block2, ApplyMode::Execute);
        let err = result.expect_err(
            "expensive app call must fail its own independent 700-opcode budget pre-v30",
        );
        let msg = err.to_string();
        assert!(
            msg.contains("budget"),
            "expected a budget-exhaustion error, got: {msg}"
        );
    }

    #[test]
    fn issue_1254_app_cost_pooling_enabled_lets_expensive_sibling_borrow() {
        let creator = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let (mut state, cheap_id, expensive_id) = app_cost_pooling_setup(creator, fee_sink);

        // v30+ protocol: pooling enabled, so the group's combined
        // 1,400-opcode pool easily covers the expensive sibling (803) after
        // the cheap sibling's negligible consumption.
        let block2 = app_cost_pooling_call_block(
            creator,
            fee_sink,
            cheap_id,
            expensive_id,
            algo_types::consensus::CONSENSUS_V41,
        );
        apply_block_with_mode(&mut state, &block2, ApplyMode::Execute).unwrap_or_else(|e| {
            panic!("pooled group budget should cover the expensive app call, got: {e}")
        });
    }

    // ---- Issue #723: considerBudgetProgramWrites (oversized app-program
    // create/update gated behind the box I/O write budget) ----
    //
    // End-to-end tests through the full apply path (real AVM execution),
    // complementing the direct unit tests against
    // `LedgerAvmContext::consider_budget_program_writes` in
    // `avm_context.rs`'s test module. V41's free program-size tier is
    // `MaxAppTotalProgramLen(2048) * (1+MaxExtraAppProgramPages(3)) == 8192`
    // bytes (approval+clear combined); `BytesPerBoxReference == 2048`.

    /// An approving program of (approximately) `payload_len` extra bytes,
    /// built the same way as `bin/algod-rust/tests/
    /// live_fee_size_pricing_parity.rs`'s `program_of_len`: a `pushbytes`
    /// literal immediately `pop`ped, so the padding is real (assembled,
    /// executable) bytes rather than dead code after a terminator.
    fn padded_approving_program(payload_len: usize) -> Vec<u8> {
        // `pushbytes` literals are capped at 4096 bytes each, so split the
        // padding across as many chunks as needed (each immediately
        // `pop`ped) rather than one oversized literal.
        const CHUNK: usize = 3_800;
        let mut src = "#pragma version 6\n".to_string();
        let mut remaining = payload_len;
        while remaining > 0 {
            let take = remaining.min(CHUNK);
            src.push_str(&format!("pushbytes 0x{}\npop\n", "00".repeat(take)));
            remaining -= take;
        }
        src.push_str("int 1\nreturn\n");
        algo_avm::assembler::assemble_string(&src)
            .expect("padded program must assemble")
            .program
    }

    fn trivial_clear_program() -> Vec<u8> {
        algo_avm::assembler::assemble_string("#pragma version 6\nint 1\nreturn\n")
            .expect("clear program must assemble")
            .program
    }

    #[test]
    fn issue_723_create_with_oversized_program_and_no_box_refs_is_rejected() {
        let creator = Address([7u8; 32]);
        let fee_sink = Address([0xFEu8; 32]);
        let rewards_pool = Address([0xFDu8; 32]);
        let mut state = make_state_with_accounts(&[(creator, 10_000_000)], fee_sink);

        let approval = padded_approving_program(8_200); // pushes total well past the 8192-byte free tier
        let clear = trivial_clear_program();
        let total_len = approval.len() + clear.len();
        assert!(
            total_len > 8_192,
            "test program must actually exceed V41's free tier, got {total_len}"
        );

        let mut create = SignedTransaction::default();
        create.txn.txn_type = "appl".into();
        create.txn.sender = creator;
        create.txn.fee = 10_000;
        create.txn.approval_program = Some(serde_bytes::ByteBuf::from(approval));
        create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(clear));
        // No box refs supplied -> io_budget == 0, so any nonzero extra bytes
        // exceed it immediately.

        let block = Block {
            round: Round(1),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![create],
            ..Block::default()
        };

        fund_test_block_rewards_pool(&mut state, &block);
        let err = apply_block_with_delta_mode(&mut state, &block, ApplyMode::Execute).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("write budget exceeded") && msg.contains("creating app"),
            "expected a write-budget-exceeded rejection for the oversized create, got: {msg}"
        );
    }

    #[test]
    fn issue_723_create_with_oversized_program_and_enough_box_bumps_is_accepted() {
        // Companion to the rejection test above: the identical oversized
        // create succeeds once enough empty ("io bump") box refs are
        // supplied to cover the program's extra bytes -- matching how
        // `bin/algod-rust/tests/live_fee_size_pricing_parity.rs`'s
        // `app_program_size_pricing_boundaries_match_live` works around
        // this exact gap today.
        let creator = Address([7u8; 32]);
        let fee_sink = Address([0xFEu8; 32]);
        let rewards_pool = Address([0xFDu8; 32]);
        let mut state = make_state_with_accounts(&[(creator, 10_000_000)], fee_sink);

        let approval = padded_approving_program(8_200);
        let clear = trivial_clear_program();
        let total_len = approval.len() + clear.len();
        let extra = total_len.saturating_sub(8_192);
        let bumps_needed = extra.div_ceil(2_048); // V41 BytesPerBoxReference

        let mut create = SignedTransaction::default();
        create.txn.txn_type = "appl".into();
        create.txn.sender = creator;
        create.txn.fee = 10_000;
        create.txn.approval_program = Some(serde_bytes::ByteBuf::from(approval));
        create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(clear));
        create.txn.boxes = Some(vec![algo_types::BoxRef::default(); bumps_needed]);

        let block = Block {
            round: Round(1),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![create],
            ..Block::default()
        };

        fund_test_block_rewards_pool(&mut state, &block);
        let delta = apply_block_with_delta_mode(&mut state, &block, ApplyMode::Execute)
            .expect("enough io-bump box refs must satisfy the write budget");
        assert_eq!(
            delta.creatables.len(),
            1,
            "app create must succeed and register a creatable"
        );
    }

    #[test]
    fn issue_723_update_with_oversized_program_and_no_box_refs_is_rejected() {
        let creator = Address([7u8; 32]);
        let fee_sink = Address([0xFEu8; 32]);
        let rewards_pool = Address([0xFDu8; 32]);
        let mut state = make_state_with_accounts(&[(creator, 10_000_000)], fee_sink);

        // Round 1: create a small (well within the free tier) app.
        let small_approval = trivial_clear_program();
        let small_clear = trivial_clear_program();
        let mut create = SignedTransaction::default();
        create.txn.txn_type = "appl".into();
        create.txn.sender = creator;
        create.txn.fee = 10_000;
        create.txn.approval_program = Some(serde_bytes::ByteBuf::from(small_approval));
        create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(small_clear));
        let block1 = Block {
            round: Round(1),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![create],
            ..Block::default()
        };
        fund_test_block_rewards_pool(&mut state, &block1);
        let delta1 = apply_block_with_delta_mode(&mut state, &block1, ApplyMode::Execute).unwrap();
        let &app_id = delta1
            .creatables
            .keys()
            .next()
            .expect("app create must register a creatable");

        // Round 2: update it with an oversized program and no box refs.
        let approval = padded_approving_program(8_200);
        let clear = trivial_clear_program();
        let mut update = SignedTransaction::default();
        update.txn.txn_type = "appl".into();
        update.txn.sender = creator;
        update.txn.fee = 10_000;
        update.txn.application_id = app_id;
        update.txn.on_completion = ON_COMPLETION_UPDATE;
        update.txn.approval_program = Some(serde_bytes::ByteBuf::from(approval));
        update.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(clear));
        let block2 = Block {
            round: Round(2),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![update],
            ..Block::default()
        };

        let err = apply_block_with_delta_mode(&mut state, &block2, ApplyMode::Execute).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("write budget exceeded")
                && msg.contains(&format!("updating app {app_id}")),
            "expected a write-budget-exceeded rejection for the oversized update, got: {msg}"
        );
    }

    // ---- Issue #1335: a real (non-simulation) top-level app CALL must
    // charge the called app's oversized approval+clear-state program bytes
    // against the read I/O budget, exactly like go-algorand's
    // `EvalContract` (data/transactions/logic/eval.go ~1274-1344), which
    // loops over `cx.available.sharedApps` and adds
    // `transactions.LargeProgramExtraBytes(...)` to `bytesRead`
    // unconditionally -- regardless of whether any box opcode ever runs.
    // This is distinct from issue #723's create/update WRITE-budget check
    // (`consider_budget_program_writes`, only active while creating/
    // updating/deleting) and issue #1020's `capacity_allows_app`
    // (only active under simulation/unnamed-resource tracking) -- neither
    // of those paths fires for a plain NoOp call to an already-created app.

    #[test]
    fn issue_1335_call_to_existing_oversized_app_with_no_box_refs_is_rejected() {
        let creator = Address([7u8; 32]);
        let fee_sink = Address([0xFEu8; 32]);
        let rewards_pool = Address([0xFDu8; 32]);
        let mut state = make_state_with_accounts(&[(creator, 10_000_000)], fee_sink);

        // Round 1: create an oversized app, with enough box-ref bumps to
        // satisfy issue #723's CREATE-time WRITE-budget check.
        let approval = padded_approving_program(8_200);
        let clear = trivial_clear_program();
        let total_len = approval.len() + clear.len();
        let extra = total_len.saturating_sub(8_192);
        let bumps_needed = extra.div_ceil(2_048); // V41 BytesPerBoxReference

        let mut create = SignedTransaction::default();
        create.txn.txn_type = "appl".into();
        create.txn.sender = creator;
        create.txn.fee = 10_000;
        create.txn.approval_program = Some(serde_bytes::ByteBuf::from(approval));
        create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(clear));
        create.txn.boxes = Some(vec![algo_types::BoxRef::default(); bumps_needed]);
        let block1 = Block {
            round: Round(1),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![create],
            ..Block::default()
        };
        fund_test_block_rewards_pool(&mut state, &block1);
        let delta1 = apply_block_with_delta_mode(&mut state, &block1, ApplyMode::Execute)
            .expect("oversized create with enough box bumps must succeed");
        let &app_id = delta1
            .creatables
            .keys()
            .next()
            .expect("app create must register a creatable");

        // Round 2: call the already-created app with a plain NoOp and zero
        // box refs. No box opcode ever runs, but go-algorand still rejects
        // this because the called app's own program size already exceeds
        // the free tier -- the entire point of this issue.
        let mut call = SignedTransaction::default();
        call.txn.txn_type = "appl".into();
        call.txn.sender = creator;
        call.txn.fee = 10_000;
        call.txn.application_id = app_id;
        let block2 = Block {
            round: Round(2),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![call],
            ..Block::default()
        };

        let err = apply_block_with_delta_mode(&mut state, &block2, ApplyMode::Execute).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("read budget exceeded"),
            "expected a read-budget-exceeded rejection for calling an oversized app with no box refs, got: {msg}"
        );
    }

    #[test]
    fn issue_1335_call_to_existing_oversized_app_with_enough_box_bumps_is_accepted() {
        // Companion to the rejection test above: supplying enough empty
        // ("io bump") box refs to cover the app's oversized-program charge
        // lets the identical call succeed.
        let creator = Address([7u8; 32]);
        let fee_sink = Address([0xFEu8; 32]);
        let rewards_pool = Address([0xFDu8; 32]);
        let mut state = make_state_with_accounts(&[(creator, 10_000_000)], fee_sink);

        let approval = padded_approving_program(8_200);
        let clear = trivial_clear_program();
        let total_len = approval.len() + clear.len();
        let extra = total_len.saturating_sub(8_192);
        let bumps_needed = extra.div_ceil(2_048); // V41 BytesPerBoxReference

        let mut create = SignedTransaction::default();
        create.txn.txn_type = "appl".into();
        create.txn.sender = creator;
        create.txn.fee = 10_000;
        create.txn.approval_program = Some(serde_bytes::ByteBuf::from(approval));
        create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(clear));
        create.txn.boxes = Some(vec![algo_types::BoxRef::default(); bumps_needed]);
        let block1 = Block {
            round: Round(1),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![create],
            ..Block::default()
        };
        fund_test_block_rewards_pool(&mut state, &block1);
        let delta1 = apply_block_with_delta_mode(&mut state, &block1, ApplyMode::Execute)
            .expect("oversized create with enough box bumps must succeed");
        let &app_id = delta1
            .creatables
            .keys()
            .next()
            .expect("app create must register a creatable");

        // Round 2: call the app again, this time with enough empty box
        // refs to cover the read-budget charge.
        let mut call = SignedTransaction::default();
        call.txn.txn_type = "appl".into();
        call.txn.sender = creator;
        call.txn.fee = 10_000;
        call.txn.application_id = app_id;
        call.txn.boxes = Some(vec![algo_types::BoxRef::default(); bumps_needed]);
        let block2 = Block {
            round: Round(2),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![call],
            ..Block::default()
        };

        apply_block_with_delta_mode(&mut state, &block2, ApplyMode::Execute)
            .expect("enough io-bump box refs must satisfy the real-call read budget");
    }

    // ---- Issue #809: app-version downgrade must be rejected once the
    // program has reached MinInnerApplVersion (matches go-algorand's
    // CheckContractVersions, data/transactions/transaction.go) ----

    #[test]
    fn issue_809_app_approval_program_downgrade_is_rejected() {
        let creator = Address([7u8; 32]);
        let fee_sink = Address([0xFEu8; 32]);
        let rewards_pool = Address([0xFDu8; 32]);
        let mut state = make_state_with_accounts(&[(creator, 10_000_000)], fee_sink);

        // Round 1: create an app with a v6 approval program.
        // v41's MinInnerApplVersion is 4, so a v6 program is already
        // downgrade-protected.
        let v6_approval = trivial_clear_program();
        let v6_clear = trivial_clear_program();
        let mut create = SignedTransaction::default();
        create.txn.txn_type = "appl".into();
        create.txn.sender = creator;
        create.txn.fee = 10_000;
        create.txn.approval_program = Some(serde_bytes::ByteBuf::from(v6_approval));
        create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(v6_clear));
        let block1 = Block {
            round: Round(1),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![create],
            ..Block::default()
        };
        fund_test_block_rewards_pool(&mut state, &block1);
        let delta1 = apply_block_with_delta_mode(&mut state, &block1, ApplyMode::Execute).unwrap();
        let &app_id = delta1
            .creatables
            .keys()
            .next()
            .expect("app create must register a creatable");

        // Round 2: attempt to update it with a v2 approval program -- a
        // downgrade from v6, which must be rejected.
        let v2_approval =
            algo_avm::assembler::assemble_string("#pragma version 2\nint 1\nreturn\n")
                .expect("v2 program must assemble")
                .program;
        let v6_clear_again = trivial_clear_program();
        let mut update = SignedTransaction::default();
        update.txn.txn_type = "appl".into();
        update.txn.sender = creator;
        update.txn.fee = 10_000;
        update.txn.application_id = app_id;
        update.txn.on_completion = ON_COMPLETION_UPDATE;
        update.txn.approval_program = Some(serde_bytes::ByteBuf::from(v2_approval));
        update.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(v6_clear_again));
        let block2 = Block {
            round: Round(2),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![update],
            ..Block::default()
        };

        let err = apply_block_with_delta_mode(&mut state, &block2, ApplyMode::Execute).unwrap_err();
        assert!(
            err.to_string()
                .contains("approval program version downgrade: 2 < 6"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn issue_809_app_approval_program_upgrade_is_allowed() {
        let creator = Address([8u8; 32]);
        let fee_sink = Address([0xFEu8; 32]);
        let rewards_pool = Address([0xFDu8; 32]);
        let mut state = make_state_with_accounts(&[(creator, 10_000_000)], fee_sink);

        let v6_approval = trivial_clear_program();
        let v6_clear = trivial_clear_program();
        let mut create = SignedTransaction::default();
        create.txn.txn_type = "appl".into();
        create.txn.sender = creator;
        create.txn.fee = 10_000;
        create.txn.approval_program = Some(serde_bytes::ByteBuf::from(v6_approval));
        create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(v6_clear));
        let block1 = Block {
            round: Round(1),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![create],
            ..Block::default()
        };
        fund_test_block_rewards_pool(&mut state, &block1);
        let delta1 = apply_block_with_delta_mode(&mut state, &block1, ApplyMode::Execute).unwrap();
        let &app_id = delta1
            .creatables
            .keys()
            .next()
            .expect("app create must register a creatable");

        // An upgrade (v6 -> v8) must be allowed.
        let v8_approval =
            algo_avm::assembler::assemble_string("#pragma version 8\nint 1\nreturn\n")
                .expect("v8 program must assemble")
                .program;
        let v6_clear_again = trivial_clear_program();
        let mut update = SignedTransaction::default();
        update.txn.txn_type = "appl".into();
        update.txn.sender = creator;
        update.txn.fee = 10_000;
        update.txn.application_id = app_id;
        update.txn.on_completion = ON_COMPLETION_UPDATE;
        update.txn.approval_program = Some(serde_bytes::ByteBuf::from(v8_approval));
        update.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(v6_clear_again));
        let block2 = Block {
            round: Round(2),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![update],
            ..Block::default()
        };

        apply_block_with_delta_mode(&mut state, &block2, ApplyMode::Execute)
            .expect("upgrading the approval program version must be allowed");
    }

    // ---- Issue #2286: go's `checkPrograms` (static check of the programs of
    // an app create / update) ----

    fn apps_check_block(
        round: u64,
        fee_sink: Address,
        rewards_pool: Address,
        payset: Vec<SignedTransaction>,
    ) -> Block {
        Block {
            round: Round(round),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset,
            ..Block::default()
        }
    }

    fn app_call(
        creator: Address,
        app_id: u64,
        oc: u64,
        approval: Vec<u8>,
        clear: Vec<u8>,
    ) -> SignedTransaction {
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "appl".into();
        stx.txn.sender = creator;
        stx.txn.fee = 10_000;
        stx.txn.application_id = app_id;
        stx.txn.on_completion = oc;
        stx.txn.approval_program = Some(serde_bytes::ByteBuf::from(approval));
        stx.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(clear));
        stx
    }

    #[test]
    fn issue_2286_app_create_with_a_malformed_program_is_rejected_with_go_s_text() {
        let creator = Address([8u8; 32]);
        let fee_sink = Address([0xFEu8; 32]);
        let rewards_pool = Address([0xFDu8; 32]);
        let good = trivial_clear_program();
        // v10: `txn` without its field immediate.
        let bad = vec![10u8, 0x31];
        for (which, approval, clear) in [
            ("ApprovalProgram", bad.clone(), good.clone()),
            ("ClearStateProgram", good.clone(), bad.clone()),
        ] {
            let mut state = make_state_with_accounts(&[(creator, 10_000_000)], fee_sink);
            let create = app_call(creator, 0, 0, approval, clear);
            let txid = algo_codec::compute_txn_id(&create.txn).to_string();
            let block = apps_check_block(1, fee_sink, rewards_pool, vec![create]);
            fund_test_block_rewards_pool(&mut state, &block);
            let err = apply_block_with_delta_mode(&mut state, &block, ApplyMode::Execute)
                .expect_err("a program go's static check rejects must not create an app");
            let text = err.to_string();
            assert!(
                text.contains(&format!(
                    "transaction {txid}: check failed on {which}: pc=  1 program ends without immediate value(s)"
                )),
                "{text}"
            );
        }
    }

    #[test]
    fn issue_2286_app_update_with_a_malformed_program_is_rejected_and_a_good_one_is_not() {
        let creator = Address([8u8; 32]);
        let fee_sink = Address([0xFEu8; 32]);
        let rewards_pool = Address([0xFDu8; 32]);
        let mut state = make_state_with_accounts(&[(creator, 10_000_000)], fee_sink);
        let good = trivial_clear_program();
        let create = app_call(creator, 0, 0, good.clone(), good.clone());
        let block1 = apps_check_block(1, fee_sink, rewards_pool, vec![create]);
        fund_test_block_rewards_pool(&mut state, &block1);
        let delta1 = apply_block_with_delta_mode(&mut state, &block1, ApplyMode::Execute).unwrap();
        let &app_id = delta1.creatables.keys().next().expect("app created");

        // v6: a branch target past the end of the program.
        let bad = vec![6u8, 0x42, 0x00, 0x09];
        let update = app_call(creator, app_id, ON_COMPLETION_UPDATE, bad, good.clone());
        let block2 = apps_check_block(2, fee_sink, rewards_pool, vec![update]);
        let err = apply_block_with_delta_mode(&mut state, &block2, ApplyMode::Execute)
            .expect_err("a malformed update must be rejected");
        assert!(
            err.to_string().contains(
                "check failed on ApprovalProgram: pc=  1 branch target 13 outside of program"
            ),
            "{err}"
        );

        // The same update with a program go's check accepts goes through.
        let update = app_call(creator, app_id, ON_COMPLETION_UPDATE, good.clone(), good);
        let block2 = apps_check_block(2, fee_sink, rewards_pool, vec![update]);
        apply_block_with_delta_mode(&mut state, &block2, ApplyMode::Execute)
            .expect("a statically valid update is applied");
    }

    // ---- Issue #1309: a non-resizing app update must recheck program sizes
    // against the app's REAL stored `extra_program_pages`, not the lenient
    // absolute-max bound well-formedness uses when it can't see the app's
    // actual on-chain sizing (go-algorand `ledger/apply/application.go`'s
    // `updateApplication`, `if !sizeChange { ac.WellSizedPrograms(params.
    // ExtraProgramPages, proto) }`) ----

    #[test]
    fn issue_1309_app_update_without_resize_rejects_program_over_real_epp_limit() {
        let creator = Address([11u8; 32]);
        let fee_sink = Address([0xFEu8; 32]);
        let rewards_pool = Address([0xFDu8; 32]);
        let mut state = make_state_with_accounts(&[(creator, 10_000_000)], fee_sink);

        // Round 1: create an app with extra_program_pages == 0 (the default
        // -- the create txn sets no ExtraProgramPages), so its real program
        // size limit is 1 * MaxAppProgramLen (2048 bytes at v42).
        let create_approval = trivial_clear_program();
        let create_clear = trivial_clear_program();
        let mut create = SignedTransaction::default();
        create.txn.txn_type = "appl".into();
        create.txn.sender = creator;
        create.txn.fee = 10_000;
        create.txn.approval_program = Some(serde_bytes::ByteBuf::from(create_approval));
        create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(create_clear));
        let block1 = Block {
            round: Round(1),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V42.to_string(),
            payset: vec![create],
            ..Block::default()
        };
        fund_test_block_rewards_pool(&mut state, &block1);
        let delta1 = apply_block_with_delta_mode(&mut state, &block1, ApplyMode::Execute).unwrap();
        let &app_id = delta1
            .creatables
            .keys()
            .next()
            .expect("app create must register a creatable");

        // Round 2: update the app WITHOUT setting ExtraProgramPages/
        // GlobalStateSchema (size_change == false), but with an approval
        // program well past the real 1-page (2048-byte) limit -- still
        // within the lenient absolute-max bound
        // ((1 + MaxAbsoluteExtraProgramPages) * MaxAppProgramLen ==
        // 8 * 2048 == 16384 bytes at v42) that well-formedness alone would
        // have allowed. go-algorand's real ledger rejects this at apply
        // time; algod-rust must too.
        let oversized_approval = padded_approving_program(3_000);
        assert!(
            oversized_approval.len() > 2_048,
            "test program must actually exceed the real 1-page limit, got {}",
            oversized_approval.len()
        );
        let clear_again = trivial_clear_program();
        let mut update = SignedTransaction::default();
        update.txn.txn_type = "appl".into();
        update.txn.sender = creator;
        update.txn.fee = 10_000;
        update.txn.application_id = app_id;
        update.txn.on_completion = ON_COMPLETION_UPDATE;
        update.txn.approval_program = Some(serde_bytes::ByteBuf::from(oversized_approval));
        update.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(clear_again));
        let block2 = Block {
            round: Round(2),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V42.to_string(),
            payset: vec![update],
            ..Block::default()
        };

        let err = apply_block_with_delta_mode(&mut state, &block2, ApplyMode::Execute).unwrap_err();
        assert!(
            err.to_string().contains("approval program too long"),
            "expected a real-epp-limit rejection for the oversized non-resizing update, got: {err}"
        );
    }

    #[test]
    fn issue_1309_app_update_with_resize_allows_program_up_to_new_epp_limit() {
        let creator = Address([12u8; 32]);
        let fee_sink = Address([0xFEu8; 32]);
        let rewards_pool = Address([0xFDu8; 32]);
        let mut state = make_state_with_accounts(&[(creator, 10_000_000)], fee_sink);

        // Round 1: create an app with extra_program_pages == 0.
        let create_approval = trivial_clear_program();
        let create_clear = trivial_clear_program();
        let mut create = SignedTransaction::default();
        create.txn.txn_type = "appl".into();
        create.txn.sender = creator;
        create.txn.fee = 10_000;
        create.txn.approval_program = Some(serde_bytes::ByteBuf::from(create_approval));
        create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(create_clear));
        let block1 = Block {
            round: Round(1),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V42.to_string(),
            payset: vec![create],
            ..Block::default()
        };
        fund_test_block_rewards_pool(&mut state, &block1);
        let delta1 = apply_block_with_delta_mode(&mut state, &block1, ApplyMode::Execute).unwrap();
        let &app_id = delta1
            .creatables
            .keys()
            .next()
            .expect("app create must register a creatable");

        // Round 2: this time the update DOES resize (ExtraProgramPages = 1),
        // so the same oversized-relative-to-1-page program is legitimately
        // within the new 2-page limit (2 * 2048 == 4096 bytes) and must be
        // accepted -- confirming the fix's `!size_change` gate doesn't
        // over-reject the legitimate resizing path.
        let resized_approval = padded_approving_program(3_000);
        assert!(resized_approval.len() <= 4_096);
        let clear_again = trivial_clear_program();
        let mut update = SignedTransaction::default();
        update.txn.txn_type = "appl".into();
        update.txn.sender = creator;
        update.txn.fee = 10_000;
        update.txn.application_id = app_id;
        update.txn.on_completion = ON_COMPLETION_UPDATE;
        update.txn.approval_program = Some(serde_bytes::ByteBuf::from(resized_approval));
        update.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(clear_again));
        update.txn.extra_program_pages = 1;
        let block2 = Block {
            round: Round(2),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V42.to_string(),
            payset: vec![update],
            ..Block::default()
        };

        apply_block_with_delta_mode(&mut state, &block2, ApplyMode::Execute)
            .expect("a legitimately resizing update must still be accepted");
    }

    // ---- Issue #725: box read-I/O-budget check must run eagerly for every
    // top-level app call, not only when a box opcode actually executes ----
    //
    // Oracle: go-algorand's `EvalContract`'s eager
    // `if cx.caller == nil && !cx.readBudgetChecked { ... }` gate
    // (`data/transactions/logic/eval.go:1275-1344`) runs this check
    // unconditionally at the start of every top-level contract evaluation,
    // before a single opcode executes -- regardless of whether the
    // approval/clear-state program ever touches a box. Each test below uses
    // a trivial approval program (`int 1; return`) that never executes a
    // box opcode, so the *only* way the rejection below can fire is via the
    // eager top-level call added to `apply_appl` -- the pre-existing lazy
    // call sites (`available_app_box`, `itxn_submit`) are never reached.

    #[test]
    fn issue_725_no_box_opcode_but_oversized_referenced_box_is_rejected_eagerly() {
        use crate::store_trait::LedgerStore;

        let creator = Address([7u8; 32]);
        let fee_sink = Address([0xFEu8; 32]);
        let rewards_pool = Address([0xFDu8; 32]);
        let mut state = make_state_with_accounts(&[(creator, 10_000_000)], fee_sink);

        // Round 1: create an app whose approval/clear programs never touch
        // any box opcode.
        let approval = trivial_clear_program();
        let clear = trivial_clear_program();
        let mut create = SignedTransaction::default();
        create.txn.txn_type = "appl".into();
        create.txn.sender = creator;
        create.txn.fee = 10_000;
        create.txn.approval_program = Some(serde_bytes::ByteBuf::from(approval));
        create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(clear));
        let block1 = Block {
            round: Round(1),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![create],
            ..Block::default()
        };
        fund_test_block_rewards_pool(&mut state, &block1);
        let delta1 = apply_block_with_delta_mode(&mut state, &block1, ApplyMode::Execute).unwrap();
        let &app_id = delta1
            .creatables
            .keys()
            .next()
            .expect("app create must register a creatable");

        // Directly seed an existing box for this app whose size (3000 bytes)
        // exceeds the I/O budget a single box reference grants
        // (`BytesPerBoxReference == 2048` under V41) -- standing in for a
        // box that was written to in some earlier round.
        state.set_box(app_id, b"mybox", vec![0u8; 3_000]);

        // Round 2: call the app again, referencing that box via `txn.boxes`,
        // but the approval program (still the same trivial, box-opcode-free
        // program) never actually reads it.
        let mut call = SignedTransaction::default();
        call.txn.txn_type = "appl".into();
        call.txn.sender = creator;
        call.txn.fee = 1_000;
        call.txn.application_id = app_id;
        call.txn.boxes = Some(vec![algo_types::BoxRef {
            index: 0,
            name: Some(serde_bytes::ByteBuf::from(b"mybox".to_vec())),
        }]);
        let block2 = Block {
            round: Round(2),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![call],
            ..Block::default()
        };

        let err = apply_block_with_delta_mode(&mut state, &block2, ApplyMode::Execute).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("read budget exceeded (3000 > 2048)"),
            "expected an eager read-budget rejection even though the program never executed a box opcode, got: {msg}"
        );
    }

    #[test]
    fn issue_725_no_box_opcode_and_small_referenced_box_is_accepted() {
        // Companion to the rejection test above: identical setup, but the
        // existing box is small enough to fit the I/O budget the single box
        // ref grants, so the call must succeed.
        use crate::store_trait::LedgerStore;

        let creator = Address([7u8; 32]);
        let fee_sink = Address([0xFEu8; 32]);
        let rewards_pool = Address([0xFDu8; 32]);
        let mut state = make_state_with_accounts(&[(creator, 10_000_000)], fee_sink);

        let approval = trivial_clear_program();
        let clear = trivial_clear_program();
        let mut create = SignedTransaction::default();
        create.txn.txn_type = "appl".into();
        create.txn.sender = creator;
        create.txn.fee = 10_000;
        create.txn.approval_program = Some(serde_bytes::ByteBuf::from(approval));
        create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(clear));
        let block1 = Block {
            round: Round(1),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![create],
            ..Block::default()
        };
        fund_test_block_rewards_pool(&mut state, &block1);
        let delta1 = apply_block_with_delta_mode(&mut state, &block1, ApplyMode::Execute).unwrap();
        let &app_id = delta1
            .creatables
            .keys()
            .next()
            .expect("app create must register a creatable");

        // Well within the 2048-byte budget a single box ref grants.
        state.set_box(app_id, b"mybox", vec![0u8; 10]);

        let mut call = SignedTransaction::default();
        call.txn.txn_type = "appl".into();
        call.txn.sender = creator;
        call.txn.fee = 1_000;
        call.txn.application_id = app_id;
        call.txn.boxes = Some(vec![algo_types::BoxRef {
            index: 0,
            name: Some(serde_bytes::ByteBuf::from(b"mybox".to_vec())),
        }]);
        let block2 = Block {
            round: Round(2),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![call],
            ..Block::default()
        };

        apply_block_with_delta_mode(&mut state, &block2, ApplyMode::Execute)
            .expect("a small existing box referenced without a box opcode must not be rejected");
    }

    #[test]
    fn issue_725_eager_check_does_not_double_count_when_box_opcode_also_runs() {
        // Regression for the `read_budget_checked` guard: a program that
        // *does* execute a box opcode (`box_len`) against the same
        // eagerly-checked box must not re-sum/re-reject on the lazy call
        // site inside `available_app_box` -- the eager `apply_appl` call
        // must have already flipped `read_budget_checked`, making the later
        // in-program call a no-op. Uses a box just under the budget so any
        // accidental double-counting (summing the box's bytes twice) would
        // push it over and wrongly reject.
        use crate::store_trait::LedgerStore;

        let creator = Address([7u8; 32]);
        let fee_sink = Address([0xFEu8; 32]);
        let rewards_pool = Address([0xFDu8; 32]);
        let mut state = make_state_with_accounts(&[(creator, 10_000_000)], fee_sink);

        // `box_len mybox` then discard both results, approve.
        let approval = algo_avm::assembler::assemble_string(
            "#pragma version 8\npushbytes \"mybox\"\nbox_len\npop\npop\nint 1\nreturn\n",
        )
        .expect("box_len program must assemble")
        .program;
        let clear = trivial_clear_program();
        let mut create = SignedTransaction::default();
        create.txn.txn_type = "appl".into();
        create.txn.sender = creator;
        create.txn.fee = 10_000;
        create.txn.approval_program = Some(serde_bytes::ByteBuf::from(approval));
        create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(clear));
        create.txn.boxes = Some(vec![algo_types::BoxRef {
            index: 0,
            name: Some(serde_bytes::ByteBuf::from(b"mybox".to_vec())),
        }]);
        let block1 = Block {
            round: Round(1),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![create],
            ..Block::default()
        };
        fund_test_block_rewards_pool(&mut state, &block1);
        let delta1 = apply_block_with_delta_mode(&mut state, &block1, ApplyMode::Execute).unwrap();
        let &app_id = delta1
            .creatables
            .keys()
            .next()
            .expect("app create must register a creatable");

        // Just under the single box ref's 2048-byte budget; double-counting
        // it (eager sum + a second, un-guarded lazy sum) would push the
        // total to 4000 and wrongly reject.
        state.set_box(app_id, b"mybox", vec![0u8; 2_000]);

        let approval2 = algo_avm::assembler::assemble_string(
            "#pragma version 8\npushbytes \"mybox\"\nbox_len\npop\npop\nint 1\nreturn\n",
        )
        .expect("box_len program must assemble")
        .program;
        let mut call = SignedTransaction::default();
        call.txn.txn_type = "appl".into();
        call.txn.sender = creator;
        call.txn.fee = 1_000;
        call.txn.application_id = app_id;
        call.txn.on_completion = ON_COMPLETION_UPDATE;
        call.txn.approval_program = Some(serde_bytes::ByteBuf::from(approval2));
        call.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(trivial_clear_program()));
        call.txn.boxes = Some(vec![algo_types::BoxRef {
            index: 0,
            name: Some(serde_bytes::ByteBuf::from(b"mybox".to_vec())),
        }]);
        let block2 = Block {
            round: Round(2),
            fee_sink,
            rewards_pool,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![call],
            ..Block::default()
        };

        apply_block_with_delta_mode(&mut state, &block2, ApplyMode::Execute).expect(
            "eager read-budget check + a later in-program box opcode must not double-count the same box",
        );
    }

    // ── Deep-pass 4 (docs/phase17/parity_ledger_core.md): consensus-gated
    // behaviors that were applied unconditionally instead of reading the
    // matching `ConsensusParams` field at the decision point. ──

    fn trivial_appl_program() -> Vec<u8> {
        // Same minimal "version 6, approve" bytes used elsewhere in this
        // module's tests (e.g. `issue_586_app_create_populates_app_resources_and_creatables`).
        vec![0x06, 0x81, 0x01]
    }

    fn appl_create_txn(sender: Address, fee: u64, extra_program_pages: u32) -> SignedTransaction {
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "appl".into();
        stx.txn.sender = sender;
        stx.txn.fee = fee;
        stx.txn.approval_program = Some(serde_bytes::ByteBuf::from(trivial_appl_program()));
        stx.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(trivial_appl_program()));
        stx.txn.extra_program_pages = extra_program_pages;
        stx
    }

    /// Issue #1264: `create_application` must enforce `MaxAppsCreated`
    /// (go-algorand's `ledger/apply/application.go`'s
    /// `maxAppsCreated > 0 && totalAppParams >= uint64(maxAppsCreated)`).
    #[test]
    fn test_max_apps_created_enforced() {
        let creator = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut state = make_state_with_accounts(&[(creator, 10_000_000), (fee_sink, 0)], fee_sink);

        let mut ctx = ApplyContext::new_replay(0, fee_sink, 1);
        ctx.mode = ApplyMode::Execute;
        ctx.consensus.max_apps_created = 1;

        apply_transaction(&mut state, &appl_create_txn(creator, 1_000, 0), &ctx, 0)
            .expect("first app create must succeed under the cap");

        let err = apply_transaction(&mut state, &appl_create_txn(creator, 1_000, 0), &ctx, 0)
            .expect_err("second app create must be rejected once at MaxAppsCreated");
        assert!(
            format!("{err}").contains("max created apps"),
            "unexpected error: {err}"
        );
    }

    /// Issue #1264: `max_apps_created == 0` means unlimited (matches go's
    /// `maxAppsCreated > 0 &&` short-circuit; current pin / v32+).
    #[test]
    fn test_max_apps_created_zero_is_unlimited() {
        let creator = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut state = make_state_with_accounts(&[(creator, 10_000_000), (fee_sink, 0)], fee_sink);

        let mut ctx = ApplyContext::new_replay(0, fee_sink, 1);
        ctx.mode = ApplyMode::Execute;
        ctx.consensus.max_apps_created = 0; // unlimited

        apply_transaction(&mut state, &appl_create_txn(creator, 1_000, 0), &ctx, 0).unwrap();
        apply_transaction(&mut state, &appl_create_txn(creator, 1_000, 0), &ctx, 0)
            .expect("app creation must be unlimited when max_apps_created == 0");
    }

    /// Issue #1265: pre-v29, deleting an app must NOT deallocate its extra
    /// program pages from the creator's `total_extra_app_pages` (the
    /// historical go-algorand bug `EnableProperExtraPageAccounting` fixed).
    #[test]
    fn test_enable_proper_extra_page_accounting_pre_v29_delete_leaves_pages() {
        let creator = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut state = make_state_with_accounts(&[(creator, 10_000_000), (fee_sink, 0)], fee_sink);

        let mut ctx = ApplyContext::new_replay(0, fee_sink, 1);
        ctx.mode = ApplyMode::Execute;
        // `ApplyContext::new_replay`'s `ConsensusParams::default()` is the
        // current (V42) params, which has this flag true (set at v29 and
        // never reset) -- explicitly force it false to model pre-v29.
        ctx.consensus.enable_proper_extra_page_accounting = false;

        apply_transaction(&mut state, &appl_create_txn(creator, 1_000, 1), &ctx, 0).unwrap();
        assert_eq!(
            state.get_account(&creator).unwrap().total_extra_app_pages,
            1
        );

        let mut delete = SignedTransaction::default();
        delete.txn.txn_type = "appl".into();
        delete.txn.sender = creator;
        delete.txn.fee = 1_000;
        delete.txn.application_id = 1; // first txn_counter-derived app id
        delete.txn.on_completion = ON_COMPLETION_DELETE;

        apply_transaction(&mut state, &delete, &ctx, 0).unwrap();

        assert_eq!(
            state.get_account(&creator).unwrap().total_extra_app_pages,
            1,
            "pre-v29 delete must not decrement total_extra_app_pages (matches the historical bug)"
        );
    }

    /// Issue #1265: v29+, deleting an app must deallocate its extra program
    /// pages from the creator.
    #[test]
    fn test_enable_proper_extra_page_accounting_v29_delete_frees_pages() {
        let creator = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut state = make_state_with_accounts(&[(creator, 10_000_000), (fee_sink, 0)], fee_sink);

        let mut ctx = ApplyContext::new_replay(0, fee_sink, 1);
        ctx.mode = ApplyMode::Execute;
        ctx.consensus.enable_proper_extra_page_accounting = true;

        apply_transaction(&mut state, &appl_create_txn(creator, 1_000, 1), &ctx, 0).unwrap();
        assert_eq!(
            state.get_account(&creator).unwrap().total_extra_app_pages,
            1
        );

        let mut delete = SignedTransaction::default();
        delete.txn.txn_type = "appl".into();
        delete.txn.sender = creator;
        delete.txn.fee = 1_000;
        delete.txn.application_id = 1;
        delete.txn.on_completion = ON_COMPLETION_DELETE;

        apply_transaction(&mut state, &delete, &ctx, 0).unwrap();

        assert_eq!(
            state.get_account(&creator).unwrap().total_extra_app_pages,
            0,
            "v29+ delete must decrement total_extra_app_pages"
        );
    }

    /// Issue #1280: an `ApplicationOptIn` call whose approval program writes
    /// no local-state key must still produce a real (empty) `"ld"` entry in
    /// the resulting `EvalDelta` pre-v27 -- go-algorand's `roundCowState.
    /// buildEvalDelta` (`ledger/eval/appcow.go`) creates a `storageDelta`
    /// purely from the opt-in touch, and only suppresses the empty entry
    /// once `ConsensusParams.NoEmptyLocalDeltas` activates at v27.
    #[test]
    fn test_no_empty_local_deltas_pre_v27_opt_in_only_call_keeps_empty_ld_entry() {
        let creator = Address([1u8; 32]);
        let sender = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut state = make_state_with_accounts(
            &[(creator, 10_000_000), (sender, 10_000_000), (fee_sink, 0)],
            fee_sink,
        );

        let mut ctx = ApplyContext::new_replay(0, fee_sink, 1);
        ctx.mode = ApplyMode::Execute;
        // Explicit pre-v27: `no_empty_local_deltas` defaults false, but spell
        // it out so this test doesn't silently rot if the default changes.
        ctx.consensus.no_empty_local_deltas = false;

        apply_transaction(&mut state, &appl_create_txn(creator, 1_000, 0), &ctx, 0)
            .expect("app create must succeed");

        let mut opt_in = SignedTransaction::default();
        opt_in.txn.txn_type = "appl".into();
        opt_in.txn.sender = sender;
        opt_in.txn.fee = 1_000;
        opt_in.txn.application_id = 1; // first txn_counter-derived app id
        opt_in.txn.on_completion = ON_COMPLETION_OPT_IN;

        let applied =
            apply_transaction(&mut state, &opt_in, &ctx, 0).expect("opt-in-only call must succeed");
        let dt = applied
            .eval_delta
            .expect("pre-v27 opt-in-only call must produce a non-empty EvalDelta");
        let parsed = crate::eval_delta::parse_eval_delta(&dt).expect("dt must parse");
        let ld = parsed
            .local_deltas
            .expect("pre-v27 must record a local_deltas map");
        let sender_delta = ld
            .get(&0)
            .expect("sender (index 0, own opt-in) must have an entry");
        assert!(
            sender_delta.is_empty(),
            "opt-in-only touch must be an empty per-key delta map"
        );
    }

    /// Issue #1280: the v27+ counterpart of the test above -- once
    /// `NoEmptyLocalDeltas` activates, the same opt-in-only scenario must
    /// produce no `"ld"` entry at all (and, since nothing else changed,
    /// no `EvalDelta` at all).
    #[test]
    fn test_no_empty_local_deltas_v27_opt_in_only_call_omits_ld_entry() {
        let creator = Address([1u8; 32]);
        let sender = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut state = make_state_with_accounts(
            &[(creator, 10_000_000), (sender, 10_000_000), (fee_sink, 0)],
            fee_sink,
        );

        let mut ctx = ApplyContext::new_replay(0, fee_sink, 1);
        ctx.mode = ApplyMode::Execute;
        ctx.consensus.no_empty_local_deltas = true;

        apply_transaction(&mut state, &appl_create_txn(creator, 1_000, 0), &ctx, 0)
            .expect("app create must succeed");

        let mut opt_in = SignedTransaction::default();
        opt_in.txn.txn_type = "appl".into();
        opt_in.txn.sender = sender;
        opt_in.txn.fee = 1_000;
        opt_in.txn.application_id = 1;
        opt_in.txn.on_completion = ON_COMPLETION_OPT_IN;

        let applied =
            apply_transaction(&mut state, &opt_in, &ctx, 0).expect("opt-in-only call must succeed");
        assert!(
            applied.eval_delta.is_none(),
            "v27+ opt-in-only call must produce no EvalDelta at all \
             (the empty ld entry is suppressed and nothing else is present), got {:?}",
            applied.eval_delta
        );
    }

    /// Issue #1266: pre-v25, an axfer close-to must still perform the close
    /// but must NOT record `AssetClosingAmount` in `ApplyData`.
    #[test]
    fn test_enable_asset_close_amount_pre_v25_leaves_apply_data_unset() {
        let creator = Address([1u8; 32]);
        let user = Address([2u8; 32]);
        let close_target = Address([4u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[
                (creator, 10_000_000),
                (user, 10_000_000),
                (close_target, 10_000_000),
                (fee_sink, 0),
            ],
            fee_sink,
        );
        // `ApplyContext::new_replay`'s `ConsensusParams::default()` is the
        // current (V42) params, which has this flag true (set at v25 and
        // never reset) -- explicitly force it false to model pre-v25.
        let mut ctx = ApplyContext::new_replay(0, fee_sink, 1);
        ctx.consensus.enable_asset_close_amount = false;

        let params = AssetParams {
            total: 1_000,
            manager: Some(creator),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, creator, 42, params);

        state.asset_holdings.insert(
            (user, 42),
            AssetHolding {
                amount: 300,
                frozen: false,
            },
        );
        state
            .get_or_default_account_mut(&user)
            .total_assets_opted_in += 1;
        state.asset_holdings.insert(
            (close_target, 42),
            AssetHolding {
                amount: 0,
                frozen: false,
            },
        );
        state
            .get_or_default_account_mut(&close_target)
            .total_assets_opted_in += 1;

        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "axfer".into();
        stx.txn.sender = user;
        stx.txn.fee = 1_000;
        stx.txn.xaid = 42;
        stx.txn.asset_amount = 100;
        stx.txn.asset_receiver = Some(creator);
        stx.txn.asset_close_to = Some(close_target);

        let ad = apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        // The close itself still happens...
        assert_eq!(
            state.get_asset_holding(&close_target, 42).unwrap().amount,
            200
        );
        // ...but pre-v25, ApplyData must not record the closed amount.
        assert_eq!(
            ad.asset_closing_amount, 0,
            "pre-v25 ApplyData must not record AssetClosingAmount"
        );
    }

    /// Issue #1266: v25+, an axfer close-to must record `AssetClosingAmount`.
    #[test]
    fn test_enable_asset_close_amount_v25_records_apply_data() {
        let creator = Address([1u8; 32]);
        let user = Address([2u8; 32]);
        let close_target = Address([4u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[
                (creator, 10_000_000),
                (user, 10_000_000),
                (close_target, 10_000_000),
                (fee_sink, 0),
            ],
            fee_sink,
        );
        let mut ctx = ApplyContext::new_replay(0, fee_sink, 1);
        ctx.consensus.enable_asset_close_amount = true;

        let params = AssetParams {
            total: 1_000,
            manager: Some(creator),
            ..Default::default()
        };
        create_asset_in_state(&mut state, &ctx, creator, 42, params);

        state.asset_holdings.insert(
            (user, 42),
            AssetHolding {
                amount: 300,
                frozen: false,
            },
        );
        state
            .get_or_default_account_mut(&user)
            .total_assets_opted_in += 1;
        state.asset_holdings.insert(
            (close_target, 42),
            AssetHolding {
                amount: 0,
                frozen: false,
            },
        );
        state
            .get_or_default_account_mut(&close_target)
            .total_assets_opted_in += 1;

        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "axfer".into();
        stx.txn.sender = user;
        stx.txn.fee = 1_000;
        stx.txn.xaid = 42;
        stx.txn.asset_amount = 100;
        stx.txn.asset_receiver = Some(creator);
        stx.txn.asset_close_to = Some(close_target);

        let ad = apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        assert_eq!(
            ad.asset_closing_amount, 200,
            "v25+ ApplyData must record AssetClosingAmount"
        );
    }

    /// Issue #1267: `MaximumMinimumBalance` (nonzero) must reject a
    /// transaction that pushes a touched account's effective minimum
    /// balance requirement above the cap, even though the account's actual
    /// balance is well above that requirement.
    #[test]
    fn test_maximum_minimum_balance_enforced() {
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[(sender, 10_000_000), (receiver, 10_000_000), (fee_sink, 0)],
            fee_sink,
        );

        let mut ctx = ApplyContext::new_replay(0, fee_sink, 1);
        // Base MinBalance (crate::params::MIN_BALANCE) is 100_000 for every
        // touched account; cap below that so the check trips regardless of
        // the account's real (well-funded) balance.
        ctx.consensus.maximum_minimum_balance = 50_000;

        let stx = pay_txn(sender, receiver, 1_000, 1_000);
        let err = apply_transaction(&mut state, &stx, &ctx, 0)
            .expect_err("effective min balance above MaximumMinimumBalance must be rejected");
        assert!(
            format!("{err}").contains("Minimum balance requirements"),
            "unexpected error: {err}"
        );
    }

    /// Issue #1267: `MaximumMinimumBalance == 0` means unlimited (v32+ /
    /// current pin).
    #[test]
    fn test_maximum_minimum_balance_zero_is_unlimited() {
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut state = make_state_with_accounts(
            &[(sender, 10_000_000), (receiver, 10_000_000), (fee_sink, 0)],
            fee_sink,
        );

        let mut ctx = ApplyContext::new_replay(0, fee_sink, 1);
        ctx.consensus.maximum_minimum_balance = 0; // unlimited

        let stx = pay_txn(sender, receiver, 1_000, 1_000);
        apply_transaction(&mut state, &stx, &ctx, 0)
            .expect("maximum_minimum_balance == 0 must not reject");
    }

    /// Issue #1268: pre-v15, `ApplyData` must not record per-transaction
    /// rewards even though the account's actual reward accrual is
    /// unaffected.
    #[test]
    fn test_rewards_in_apply_data_pre_v15_leaves_apply_data_unset() {
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let rewards_pool = Address([9u8; 32]);

        let mut state = make_state_with_accounts(
            &[
                (sender, 10_000_000),
                (receiver, 10_000_000),
                (fee_sink, 0),
                (rewards_pool, 10_000_000),
            ],
            fee_sink,
        );
        state.rewards_pool = rewards_pool;

        // rewards_level = 100 (nonzero) so `apply_rewards` earns a real,
        // nonzero reward for both sender and receiver.
        // `ApplyContext::new_replay`'s `ConsensusParams::default()` is the
        // current (V42) params, which has this flag true (set at v15 and
        // never reset) -- explicitly force it false to model pre-v15.
        let mut ctx = ApplyContext::new_replay(100, fee_sink, 1);
        ctx.consensus.rewards_in_apply_data = false;

        let sender_before = state.get_account(&sender).unwrap().micro_algos;
        let stx = pay_txn(sender, receiver, 1_000, 1_000);
        let ad = apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        // The account-level reward accrual still happened...
        let sender_after = state.get_account(&sender).unwrap().micro_algos;
        assert!(
            sender_after + 1_000 + 1_000 > sender_before,
            "sender must still accrue the actual reward"
        );
        // ...but pre-v15, ApplyData must not record it.
        assert_eq!(
            ad.sender_rewards, 0,
            "pre-v15 ApplyData must not record SenderRewards"
        );
        assert_eq!(
            ad.receiver_rewards, 0,
            "pre-v15 ApplyData must not record ReceiverRewards"
        );
    }

    /// Issue #1268: v15+, `ApplyData` must record per-transaction rewards.
    #[test]
    fn test_rewards_in_apply_data_v15_records_apply_data() {
        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let rewards_pool = Address([9u8; 32]);

        let mut state = make_state_with_accounts(
            &[
                (sender, 10_000_000),
                (receiver, 10_000_000),
                (fee_sink, 0),
                (rewards_pool, 10_000_000),
            ],
            fee_sink,
        );
        state.rewards_pool = rewards_pool;

        let mut ctx = ApplyContext::new_replay(100, fee_sink, 1);
        ctx.consensus.rewards_in_apply_data = true;

        let stx = pay_txn(sender, receiver, 1_000, 1_000);
        let ad = apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

        assert!(ad.sender_rewards > 0, "v15+ must record SenderRewards");
        assert!(ad.receiver_rewards > 0, "v15+ must record ReceiverRewards");
    }

    // ── payset genesis-field restoration is protocol-aware (issue #1704) ──
    // go: `BlockHeader.DecodeSignedTxn` (data/bookkeeping/block.go:983).

    fn genesis_restore_block(proto: &str, hgi: bool, hgh: bool) -> Block {
        let stx = SignedTransaction {
            has_genesis_id: hgi,
            has_genesis_hash: hgh,
            ..SignedTransaction::default()
        };
        Block {
            genesis_id: "gid".into(),
            genesis_hash: [9u8; 32],
            current_protocol: proto.into(),
            payset: vec![stx],
            ..Block::default()
        }
    }

    #[test]
    fn restore_hash_optional_protocol_without_hgh_keeps_gh_omitted() {
        use algo_types::consensus::CONSENSUS_V15;
        let b = genesis_restore_block(CONSENSUS_V15, false, false);
        assert!(restored_copy(&b).is_none());
        let b = genesis_restore_block(CONSENSUS_V15, true, false);
        let r = restored_copy(&b).expect("gen restored via hgi");
        assert_eq!(r.payset[0].txn.genesis_id, "gid");
        assert_eq!(r.payset[0].txn.genesis_hash, [0u8; 32]);
    }

    #[test]
    fn restore_hash_optional_protocol_with_hgh_restores_gh() {
        use algo_types::consensus::CONSENSUS_V15;
        let b = genesis_restore_block(CONSENSUS_V15, false, true);
        let r = restored_copy(&b).expect("gh restored via hgh");
        assert_eq!(r.payset[0].txn.genesis_hash, [9u8; 32]);
        assert_eq!(r.payset[0].txn.genesis_id, "", "gen needs hgi");
    }

    #[test]
    fn restore_returns_none_for_complete_payset_and_clones_once_otherwise() {
        use algo_types::consensus::CONSENSUS_V41;
        // Already-complete payset (gen/gh present): nothing to restore, None
        // (no clone is made on this path: the pre-check only compares).
        let mut b = genesis_restore_block(CONSENSUS_V41, true, false);
        b.payset[0].txn.genesis_id = "gid".into();
        b.payset[0].txn.genesis_hash = [9u8; 32];
        assert!(restored_copy(&b).is_none());
        // Needs restoring: exactly one restored clone comes back, the input
        // block is untouched, and a second pass over the result is a no-op.
        let b = genesis_restore_block(CONSENSUS_V41, true, false);
        let r = restored_copy(&b).expect("restored");
        assert_eq!(b.payset[0].txn.genesis_hash, [0u8; 32], "input unchanged");
        assert_eq!(r.payset[0].txn.genesis_hash, [9u8; 32]);
        assert!(restored_copy(&r).is_none());
    }

    #[test]
    fn restore_hash_required_protocol_restores_gh_without_hgh() {
        use algo_types::consensus::CONSENSUS_V41;
        let b = genesis_restore_block(CONSENSUS_V41, false, false);
        let r = restored_copy(&b).expect("gh restored");
        assert_eq!(r.payset[0].txn.genesis_hash, [9u8; 32]);
    }

    // ---- issue #1817: bounded, streaming knock-offline selection ----

    /// The pre-#1817 implementation (collect + sort the whole online set,
    /// then walk it), kept verbatim as the oracle the streaming selection
    /// must reproduce list-for-list.
    fn knock_offline_lists_full_scan_oracle<L: crate::store_trait::LedgerStore>(
        store: &L,
        round: u64,
        consensus: &ConsensusParams,
        exclude: &std::collections::HashSet<Address>,
        touched: &[Address],
    ) -> KnockOfflineLists {
        let max_expired = consensus.max_proposed_expired_online_accounts;
        let max_absent = consensus.payouts_max_mark_absent;
        let mut lists = KnockOfflineLists::default();
        if max_expired == 0 && max_absent == 0 {
            return lists;
        }

        // One scan of the online set; the payset's touched accounts overwrite the
        // base data with their end-of-block state (go: `mods.Accts.GetData`). Like
        // go, the online set is only a candidate source while suspensions are
        // enabled (`if maxSuspensions > 0 { GetKnockOfflineCandidates }`);
        // otherwise only the modified accounts are considered, and the scan is
        // skipped.
        let mut index: std::collections::HashMap<Address, usize> = std::collections::HashMap::new();
        let mut candidates: Vec<(Address, algo_types::AccountData)> = Vec::new();
        if max_absent > 0 {
            for (addr, acct) in store.online_accounts() {
                index.insert(addr, candidates.len());
                candidates.push((addr, acct));
            }
        }
        for addr in touched {
            if addr.is_zero() {
                continue;
            }
            let Some(acct) = store.get_account(addr) else {
                continue;
            };
            match index.get(addr) {
                Some(&i) => candidates[i].1 = acct,
                None => {
                    index.insert(*addr, candidates.len());
                    candidates.push((*addr, acct));
                }
            }
        }
        candidates.sort_by_key(|(a, _)| a.0);

        // Absence inputs. The total online stake is the balance-round lookback
        // total on the same history basis as each account's stake
        // (`balance_round_total_online_stake`: supply snapshot, else derived from
        // the `onlineaccounts` history), fetched lazily at the first candidate
        // that needs the stake-based lag test. If it cannot be determined the lag
        // test is undecidable and skipped -- an empty list is always valid -- and
        // that is logged once per process, not per block. The challenge-failure
        // test needs no stake and keeps working.
        let brnd = algo_agreement::balance_round(algo_types::Round(round), consensus);
        // Synthetic history rows (legacy-database upgrade): go's stake figures
        // cannot be reproduced yet, so nobody is listed by lag.
        // A marker read error is also "uncertain": never decide on rows that may
        // be synthetic.
        let history_uncertain = max_absent > 0
            && match store.absence_history_uncertain(brnd.0) {
                Ok(false) => false,
                Ok(true) => {
                    note_undecidable_absence(
                        round,
                        brnd.0,
                        &AlgoError::Ledger {
                            message: "online-account history was synthesized at upgrade"
                                .to_string(),
                        },
                    );
                    true
                }
                Err(e) => {
                    note_undecidable_absence(round, brnd.0, &e);
                    true
                }
            };
        // go computes `onlineStake()` up front whenever it checks absences, and a
        // block it cannot compute it for fails: so nothing is listed (challenge
        // failures included) unless the total can be determined. Fetched lazily
        // at the first account that would be listed.
        let mut total_cache: Option<Option<u64>> = None;
        let mut total = |store: &L| -> Option<u64> {
            *total_cache.get_or_insert_with(|| {
                match store.balance_round_total_online_stake(brnd.0, round) {
                    Ok(t) => Some(t),
                    Err(e) => {
                        note_undecidable_absence(round, brnd.0, &e);
                        None
                    }
                }
            })
        };
        let challenge = if max_absent > 0 {
            let provider = crate::heartbeat::StoreHeaderProvider { store };
            crate::heartbeat::find_challenge(
                consensus,
                round,
                &provider,
                crate::heartbeat::ChallengePeriod::Active,
            )
        } else {
            crate::heartbeat::Challenge::default()
        };
        for (addr, acct) in candidates {
            if lists.expired.len() >= max_expired && lists.absent.len() >= max_absent {
                break; // both lists are full
            }
            // go skips `MicroAlgosWithRewards.IsZero()` (an account being
            // closed). Rewards are `(level - base) * (micro / unit)`, nonzero only
            // for a nonzero balance, so this is `micro_algos == 0` whichever
            // rewards level (prior round for untouched candidates, post-payset for
            // touched ones) the figure is taken at.
            if acct.micro_algos == 0 || exclude.contains(&addr) {
                continue;
            }
            let has_vote_key = acct.vote_id.is_some_and(|v| v != [0u8; 32]);
            if has_vote_key && acct.vote_last_valid < round && lists.expired.len() < max_expired {
                lists.expired.push(addr);
                continue; // if marking expired, do not consider suspension
            }
            if lists.absent.len() >= max_absent {
                continue; // no more room (more expiries may follow)
            }
            if acct.status != AccountStatus::Online || !acct.incentive_eligible {
                continue;
            }
            let last_seen = crate::heartbeat::last_seen(acct.last_proposed, acct.last_heartbeat);
            // The challenge test needs no lookup, and `is_absent` is false for a
            // never-seen account, so the (database) stake lookup is the last,
            // rarest step.
            if challenge.failed(&addr.0, last_seen) {
                if total(store).is_some() {
                    lists.absent.push(addr);
                }
                continue;
            }
            // Cheap prefilter before any database access: the allowable lag is
            // `ABSENT_FACTOR * total / stake`, at least `ABSENT_FACTOR` whenever the
            // stake does not exceed the total, so an account seen within the last
            // `ABSENT_FACTOR` rounds is not absent. (Skipping a candidate only
            // shortens the list, which is always valid.)
            if history_uncertain
                || last_seen == 0
                || last_seen.saturating_add(ABSENT_FACTOR) >= round
            {
                continue;
            }
            let Some(total_online_stake) = total(store) else {
                continue; // undecidable: the lag test is skipped
            };
            let stake = match lookback_voting_stake(store, round, consensus, &addr) {
                Ok(stake) => stake,
                Err(e) => {
                    // e.g. no block header at the balance round: undecidable.
                    note_undecidable_absence(round, brnd.0, &e);
                    continue;
                }
            };
            if is_absent(total_online_stake, stake, last_seen, round) {
                lists.absent.push(addr);
            }
        }
        lists
    }
    /// Deterministic address from an index (spread over the keyspace).
    fn ko_addr(i: u32) -> Address {
        let mut a = [0u8; 32];
        let h = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        a[..8].copy_from_slice(&h.to_be_bytes());
        a[8..12].copy_from_slice(&i.to_be_bytes());
        Address(a)
    }

    /// A mix: expired (vote_last_valid < round), stale-heartbeat (absent
    /// candidates), healthy, zero-balance and offline-with-keys accounts.
    fn ko_populate<S: crate::store_trait::LedgerStore>(
        store: &mut S,
        n: u32,
        expired_every: u32,
        stale_every: u32,
    ) {
        for i in 0..n {
            let expired = expired_every != 0 && i % expired_every == 0;
            let stale = stale_every != 0 && i % stale_every == 1;
            let acct = algo_types::AccountData {
                micro_algos: if i % 97 == 5 { 0 } else { 5_000_000 },
                status: if i % 89 == 7 {
                    AccountStatus::Offline
                } else {
                    AccountStatus::Online
                },
                incentive_eligible: true,
                last_heartbeat: if stale { 1 } else { 495 },
                vote_id: Some([5u8; 32]),
                vote_last_valid: if expired { 100 } else { 1_000_000 },
                ..algo_types::AccountData::default()
            };
            store.set_account(&ko_addr(i), acct);
        }
    }

    fn ko_consensus() -> ConsensusParams {
        algo_types::consensus::consensus_params_for_version(algo_types::consensus::CONSENSUS_V41)
            .unwrap()
    }

    /// Chunk sizes (candidate rows per ledger hold) the chunked scan must
    /// reproduce the oracle at (issue #1895).
    const KO_CHUNKS: [usize; 5] = [1, 2, 7, 64, usize::MAX];

    /// [`knock_offline_lists`] computed by stepping a [`KnockOfflineScan`]
    /// `chunk` rows at a time.
    fn ko_chunked<L: crate::store_trait::LedgerStore>(
        store: &L,
        round: u64,
        consensus: &ConsensusParams,
        exclude: &std::collections::HashSet<Address>,
        touched: &[Address],
        chunk: usize,
    ) -> KnockOfflineLists {
        let mut modified = KnockOfflineModified::default();
        for addr in touched {
            if addr.is_zero() {
                continue;
            }
            if let Some(acct) = store.get_account(addr) {
                modified.accounts.insert(*addr, Some(acct));
            }
        }
        let mut scan = KnockOfflineScan::new(store, round, consensus, exclude, &modified);
        let mut steps = 0usize;
        while scan.step(store, chunk) == KnockScanProgress::More {
            steps += 1;
            assert!(steps < 1_000_000, "chunked scan makes no progress");
        }
        scan.into_lists()
    }

    /// The chunked scan equals `want` (the oracle) at every chunk size in `chunks`.
    #[allow(clippy::too_many_arguments)]
    fn ko_assert_chunked<L: crate::store_trait::LedgerStore>(
        store: &L,
        round: u64,
        consensus: &ConsensusParams,
        exclude: &std::collections::HashSet<Address>,
        touched: &[Address],
        want: &KnockOfflineLists,
        chunks: &[usize],
        what: &str,
    ) {
        for &chunk in chunks {
            let got = ko_chunked(store, round, consensus, exclude, touched, chunk);
            assert_eq!(&got, want, "{what}: chunk={chunk}");
        }
    }

    #[test]
    fn knock_offline_streaming_matches_full_scan_oracle_sqlite() {
        use crate::sqlite::SqliteLedger;
        use crate::store_trait::LedgerStore;

        let consensus = ko_consensus();
        // (n, expired_every, stale_every): lists overflow, partially fill,
        // and stay empty.
        for (n, ex, st) in [
            (400u32, 3u32, 0u32),
            (400, 0, 4),
            (400, 40, 50),
            (400, 0, 0),
        ] {
            let mut ledger = SqliteLedger::open_in_memory().unwrap();
            ko_populate(&mut ledger, n, ex, st);
            ledger.put_block_header_fixture(181, 0).unwrap();
            ledger
                .put_online_supply_at_round(181, 5_000_000 * 10)
                .unwrap();
            for i in 0..n {
                let acct = ledger.get_account(&ko_addr(i)).unwrap();
                if acct.status == AccountStatus::Online {
                    ledger
                        .put_online_account_at_round(&ko_addr(i), 0, &acct)
                        .unwrap();
                }
            }
            // Touched: an overwrite that expires an online account, one that
            // takes a healthy account offline-with-keys expired, a brand-new
            // account, an unknown address and the zero address; exclude two.
            let mut touched = vec![ko_addr(1), ko_addr(2), ko_addr(n + 1), ko_addr(n + 2)];
            touched.push(Address([0u8; 32]));
            let mut t1 = ledger.get_account(&ko_addr(1)).unwrap();
            t1.vote_last_valid = 7;
            ledger.set_account(&ko_addr(1), t1);
            let mut t2 = ledger.get_account(&ko_addr(2)).unwrap();
            t2.status = AccountStatus::Offline;
            t2.vote_last_valid = 7;
            ledger.set_account(&ko_addr(2), t2);
            ledger.set_account(
                &ko_addr(n + 1),
                algo_types::AccountData {
                    micro_algos: 9,
                    vote_id: Some([1u8; 32]),
                    vote_last_valid: 3,
                    ..algo_types::AccountData::default()
                },
            );
            touched.sort_by_key(|a| a.0);
            let mut exclude = std::collections::HashSet::new();
            exclude.insert(ko_addr(3));
            exclude.insert(ko_addr(6));
            for t in [&[][..], &touched[..]] {
                for ex_set in [&Default::default(), &exclude] {
                    let want =
                        knock_offline_lists_full_scan_oracle(&ledger, 501, &consensus, ex_set, t);
                    let got = knock_offline_lists(&ledger, 501, &consensus, ex_set, t);
                    assert_eq!(got, want, "n={n} ex={ex} st={st} touched={}", t.len());
                    ko_assert_chunked(
                        &ledger,
                        501,
                        &consensus,
                        ex_set,
                        t,
                        &want,
                        &KO_CHUNKS,
                        &format!("sqlite n={n} ex={ex} st={st} touched={}", t.len()),
                    );
                    if ex != 0 || st != 0 {
                        assert!(
                            !got.expired.is_empty() || !got.absent.is_empty(),
                            "fixture must exercise a list (n={n} ex={ex} st={st})"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn knock_offline_streaming_matches_full_scan_oracle_default_store() {
        use crate::store_trait::LedgerStore;

        let consensus = ko_consensus();
        for (ex, touched_n) in [(3u32, 0usize), (40, 3), (0, 3)] {
            let mut state = LedgerState::new();
            ko_populate(&mut state, 300, ex, 0);
            let mut t = vec![ko_addr(1), ko_addr(2), ko_addr(5000)];
            t.truncate(touched_n);
            let mut acct = state.get_account(&ko_addr(1)).unwrap().clone();
            acct.vote_last_valid = 7;
            state.set_account(&ko_addr(1), acct);
            t.sort_by_key(|a| a.0);
            let want = knock_offline_lists_full_scan_oracle(
                &state,
                501,
                &consensus,
                &Default::default(),
                &t,
            );
            let got = knock_offline_lists(&state, 501, &consensus, &Default::default(), &t);
            assert_eq!(got, want, "ex={ex} touched={touched_n}");
            ko_assert_chunked(
                &state,
                501,
                &consensus,
                &Default::default(),
                &t,
                &want,
                &KO_CHUNKS,
                &format!("default store ex={ex} touched={touched_n}"),
            );
        }
    }

    /// The ordered visitor honours an early stop (the point of #1817: the
    /// scan ends once both lists are full instead of decoding every account).
    #[test]
    fn knock_offline_ordered_visitor_stops_early_and_is_sorted() {
        use crate::sqlite::SqliteLedger;

        let consensus = ko_consensus();
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ko_populate(&mut ledger, 400, 1, 0); // everyone expired
        let mut visited = Vec::new();
        crate::store_trait::LedgerStore::for_each_online_account_ordered(&ledger, &mut |a, _| {
            visited.push(a);
            visited.len() < 5
        });
        assert_eq!(visited.len(), 5, "visitor stop is honoured");
        assert!(visited.windows(2).all(|w| w[0].0 < w[1].0));
        let lists = knock_offline_lists(&ledger, 501, &consensus, &Default::default(), &[]);
        assert_eq!(
            lists.expired.len(),
            consensus.max_proposed_expired_online_accounts
        );
        let want = knock_offline_lists_full_scan_oracle(
            &ledger,
            501,
            &consensus,
            &Default::default(),
            &[],
        );
        assert_eq!(lists, want);
    }

    /// Lock-hold measurement (issue #1817): run with
    /// `cargo test -p algo-ledger --release knock_offline_timing -- --ignored --nocapture`.
    #[test]
    #[ignore = "timing measurement, not a correctness test"]
    fn knock_offline_timing_100k_online() {
        use crate::sqlite::SqliteLedger;

        let consensus = ko_consensus();
        let n = 100_000u32;
        let dir = std::env::temp_dir().join(format!("ko_timing_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let mut ledger = SqliteLedger::open_with_prefix(&dir.join("ko")).unwrap();
        for (label, ex, st) in [
            ("sparse (lists never fill)", 0u32, 0u32),
            ("sparse, 100 stale candidates", 0, 1000),
            ("dense (fills early)", 1, 0),
        ] {
            ledger.begin_block().unwrap();
            ko_populate(&mut ledger, n, ex, st);
            ledger.commit_block().unwrap();
            ledger.knock_index_drop();
            let t0 = std::time::Instant::now();
            let old = knock_offline_lists_full_scan_oracle(
                &ledger,
                501,
                &consensus,
                &Default::default(),
                &[],
            );
            let d_old = t0.elapsed();
            // Cold: includes the one-time index build (first proposal).
            let t1 = std::time::Instant::now();
            let cold = knock_offline_lists(&ledger, 501, &consensus, &Default::default(), &[]);
            let d_cold = t1.elapsed();
            // Warm: every later proposal (the index is kept across blocks).
            let t2 = std::time::Instant::now();
            let new = knock_offline_lists(&ledger, 501, &consensus, &Default::default(), &[]);
            let d_new = t2.elapsed();
            assert_eq!(old, new);
            assert_eq!(old, cold);
            println!(
                "KNOCK_OFFLINE_TIMING {label}: n={n} full_scan_oracle={d_old:?} index_cold={d_cold:?} index_warm={d_new:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #1895: with a challenge active (round 2300, challenge round
    /// 2000) the chunked scan equals the oracle at every chunk size, with the
    /// candidate index warm, cold, and falling back to the stream.
    #[test]
    fn knock_offline_chunked_with_active_challenge_matches_oracle() {
        use crate::sqlite::SqliteLedger;
        use crate::store_trait::LedgerStore;

        let consensus = ko_consensus();
        let round = 2_300u64;
        let brnd = algo_agreement::balance_round(algo_types::Round(round), &consensus).0;
        for divisor in [0usize, 16] {
            for cold in [false, true] {
                let mut ledger = SqliteLedger::open_in_memory().unwrap();
                ledger.knock_index_set_fallback_divisor(divisor);
                ledger
                    .put_block_header_fixture_with_seed(
                        2_000,
                        0,
                        [0u8; 32],
                        algo_types::consensus::CONSENSUS_V41,
                    )
                    .unwrap();
                ledger.put_block_header_fixture(brnd, 0).unwrap();
                ledger
                    .put_online_supply_at_round(brnd, 5_000_000 * 10)
                    .unwrap();
                ledger.begin_block().unwrap();
                ko_populate(&mut ledger, 300, 0, 4);
                for i in 0..300 {
                    let acct = ledger.get_account(&ko_addr(i)).unwrap();
                    if acct.status == AccountStatus::Online {
                        ledger
                            .put_online_account_at_round(&ko_addr(i), 0, &acct)
                            .unwrap();
                    }
                }
                ledger.commit_block().unwrap();
                if cold {
                    ledger.knock_index_drop();
                }
                let provider = crate::heartbeat::StoreHeaderProvider { store: &ledger };
                let challenge = crate::heartbeat::find_challenge(
                    &consensus,
                    round,
                    &provider,
                    crate::heartbeat::ChallengePeriod::Active,
                );
                assert!(
                    !challenge.is_zero(),
                    "the fixture must have an active challenge"
                );
                let touched = [ko_addr(1), ko_addr(2), ko_addr(400)];
                let want = knock_offline_lists_full_scan_oracle(
                    &ledger,
                    round,
                    &consensus,
                    &Default::default(),
                    &touched,
                );
                assert!(!want.absent.is_empty(), "the challenge must list accounts");
                ko_assert_chunked(
                    &ledger,
                    round,
                    &consensus,
                    &Default::default(),
                    &touched,
                    &want,
                    &KO_CHUNKS,
                    &format!("challenge divisor={divisor} cold={cold}"),
                );
            }
        }
    }

    /// Issue #1895: the chunked driver re-acquires the ledger per chunk, its
    /// result equals the oracle, and every hold is bounded by the chunk (many
    /// holds, none covering the whole set).
    #[test]
    fn knock_offline_chunked_driver_bounds_each_hold() {
        use crate::sqlite::SqliteLedger;
        use crate::store_trait::LedgerStore;

        let consensus = ko_consensus();
        let n = 3_000u32;
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.knock_index_set_fallback_divisor(1_000_000); // always stream
        ledger.put_block_header_fixture(181, 0).unwrap();
        ledger
            .put_online_supply_at_round(181, 5_000_000 * 10)
            .unwrap();
        ledger.begin_block().unwrap();
        ko_populate(&mut ledger, n, 2, 0);
        ledger.commit_block().unwrap();
        // Everything is excluded, so the lists stay empty and the scan has to
        // walk the whole online set.
        let exclude: std::collections::HashSet<Address> = (0..n).map(ko_addr).collect();
        let mut modified = KnockOfflineModified::default();
        let mut touched_acct = ledger.get_account(&ko_addr(5)).unwrap();
        touched_acct.micro_algos += 1;
        modified.accounts.insert(ko_addr(5), Some(touched_acct));
        let want = knock_offline_lists_from_modified(&ledger, 501, &consensus, &exclude, &modified);
        let mut acquired = 0usize;
        let mut holds = 0usize;
        let got = knock_offline_lists_from_modified_chunked(
            501,
            &consensus,
            &exclude,
            &modified,
            64,
            || {
                acquired += 1;
                Ok::<_, ()>(Some(&ledger))
            },
            |_| holds += 1,
        )
        .unwrap()
        .expect("not stale");
        assert_eq!(got, want);
        assert_eq!(acquired, holds);
        assert!(
            holds >= (n as usize - n as usize / 97) / 64,
            "a 64-row chunk must need many holds, got {holds}"
        );
        // An unbounded chunk is one hold.
        let mut holds_one = 0usize;
        let one = knock_offline_lists_from_modified_chunked(
            501,
            &consensus,
            &exclude,
            &modified,
            usize::MAX,
            || Ok::<_, ()>(Some(&ledger)),
            |_| holds_one += 1,
        )
        .unwrap()
        .expect("not stale");
        assert_eq!(holds_one, 1);
        assert_eq!(one, want);
    }

    /// Issue #1895: a commit landing between two chunks (the caller's stale
    /// check failing at a later `acquire`) abandons the scan: no lists, never
    /// lists computed from mixed states; a commit before the first chunk does
    /// the same.
    #[test]
    fn knock_offline_chunked_commit_between_chunks_is_stale() {
        use crate::sqlite::SqliteLedger;

        let consensus = ko_consensus();
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.put_block_header_fixture(181, 0).unwrap();
        ledger
            .put_online_supply_at_round(181, 5_000_000 * 10)
            .unwrap();
        ledger.begin_block().unwrap();
        ko_populate(&mut ledger, 400, 1, 0); // every account is a candidate
        ledger.commit_block().unwrap();
        let exclude: std::collections::HashSet<Address> = (0..400).map(ko_addr).collect();
        let modified = KnockOfflineModified::default();
        for stale_at in [1usize, 2, 4] {
            // The tip the proposal was built on; the "commit" bumps it, exactly
            // what the proposer's `current_round() + 1 != hdr.round` sees.
            let tip = std::cell::Cell::new(10u64);
            let mut calls = 0usize;
            let got = knock_offline_lists_from_modified_chunked(
                501,
                &consensus,
                &exclude,
                &modified,
                16,
                || {
                    calls += 1;
                    if calls == stale_at {
                        tip.set(tip.get() + 1); // a block commits between chunks
                    }
                    Ok::<_, ()>((tip.get() == 10).then_some(&ledger))
                },
                |_| {},
            )
            .unwrap();
            assert_eq!(got, None, "stale_at={stale_at}");
            assert_eq!(calls, stale_at, "the scan stops at the first stale chunk");
        }
        // No commit: the same call completes with the oracle's lists.
        let got = knock_offline_lists_from_modified_chunked(
            501,
            &consensus,
            &Default::default(),
            &modified,
            16,
            || Ok::<_, ()>(Some(&ledger)),
            |_| {},
        )
        .unwrap();
        assert_eq!(
            got,
            Some(knock_offline_lists_full_scan_oracle(
                &ledger,
                501,
                &consensus,
                &Default::default(),
                &[],
            ))
        );
    }

    /// Issue #1895: `warm_knock_index` builds the index up front, is
    /// idempotent, counts exactly the indexed (online, non-zero stake)
    /// accounts, and the lists computed after it equal the cold-start ones.
    #[test]
    fn warm_knock_index_matches_lazy_build() {
        use crate::sqlite::SqliteLedger;

        let consensus = ko_consensus();
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.begin_block().unwrap();
        ko_populate(&mut ledger, 2_000, 3, 50);
        ledger.commit_block().unwrap();
        ledger.knock_index_drop();
        let cold = knock_offline_lists(&ledger, 501, &consensus, &Default::default(), &[]);
        ledger.knock_index_drop();
        let warmed = ledger.warm_knock_index();
        assert!(warmed > 0);
        assert_eq!(ledger.warm_knock_index(), warmed, "idempotent");
        assert_eq!(ledger.knock_index_check().unwrap(), warmed);
        let warm = knock_offline_lists(&ledger, 501, &consensus, &Default::default(), &[]);
        assert_eq!(cold, warm);
    }

    /// Lock-hold measurement for issue #1895: the exact computation
    /// `SimpleBlockEvaluator::knock_offline_from_modified` runs under the
    /// ledger mutex (`knock_offline_lists_from_modified` over a small modified
    /// set), with the candidate index cold and warm, on sparse / dense /
    /// worst-case (every candidate excluded, so the scan cannot stop early)
    /// candidate sets. Run with
    /// `cargo test -p algo-ledger --release knock_offline_from_modified_timing -- --ignored --nocapture`.
    #[test]
    #[ignore = "timing measurement, not a correctness test"]
    fn knock_offline_from_modified_timing_100k_online() {
        use crate::sqlite::SqliteLedger;
        use crate::store_trait::LedgerStore;

        let consensus = ko_consensus();
        let n = 100_000u32;
        let dir = std::env::temp_dir().join(format!("ko_mod_timing_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let mut ledger = SqliteLedger::open_with_prefix(&dir.join("ko")).unwrap();
        // (label, expired_every, stale_every, exclude_every): `exclude_every`
        // excludes every candidate of that stride (own participation keys), so
        // the lists stay empty and the scan visits every candidate.
        for (label, ex, st, excl) in [
            ("sparse (no candidates)", 0u32, 0u32, 0u32),
            ("sparse, 100 stale candidates", 0, 1000, 0),
            ("dense (fills early)", 1, 0, 0),
            ("5% candidates all excluded (point lookups)", 20, 0, 20),
            ("10% candidates all excluded (streamed fallback)", 10, 0, 10),
        ] {
            ledger.begin_block().unwrap();
            ko_populate(&mut ledger, n, ex, st);
            ledger.commit_block().unwrap();
            let exclude: std::sync::Arc<std::collections::HashSet<Address>> = std::sync::Arc::new(
                (0..n)
                    .filter(|i| excl != 0 && i % excl == 0)
                    .map(ko_addr)
                    .collect(),
            );
            let mut modified = KnockOfflineModified::default();
            for i in (1..n).step_by(5_000) {
                let mut acct = ledger.get_account(&ko_addr(i)).unwrap();
                acct.micro_algos += 1;
                modified.accounts.insert(ko_addr(i), Some(acct));
            }
            ledger.knock_index_drop();
            let t0 = std::time::Instant::now();
            let cold =
                knock_offline_lists_from_modified(&ledger, 501, &consensus, &exclude, &modified);
            let d_cold = t0.elapsed();
            let t1 = std::time::Instant::now();
            let warm =
                knock_offline_lists_from_modified(&ledger, 501, &consensus, &exclude, &modified);
            let d_warm = t1.elapsed();
            assert_eq!(cold, warm);
            println!(
                "KNOCK_OFFLINE_FROM_MODIFIED_TIMING {label}: n={n} index_cold={d_cold:?} index_warm={d_warm:?}"
            );
            // Issue #1895: the same scan in bounded holds; the longest single
            // hold is what the proposer's ledger mutex waiters see.
            for chunk in [512usize, 1_024, 2_048, usize::MAX] {
                let mut longest = std::time::Duration::ZERO;
                let mut holds = 0usize;
                let t2 = std::time::Instant::now();
                let chunked = knock_offline_lists_from_modified_chunked(
                    501,
                    &consensus,
                    &exclude,
                    &modified,
                    chunk,
                    || Ok::<_, ()>(Some(&ledger)),
                    |d| {
                        holds += 1;
                        longest = longest.max(d);
                    },
                )
                .unwrap()
                .expect("not stale");
                let total = t2.elapsed();
                assert_eq!(chunked, warm);
                println!(
                    "KNOCK_OFFLINE_CHUNKED_TIMING {label}: chunk={chunk} holds={holds} longest_hold={longest:?} total={total:?}"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #1885: the candidate-index selection equals the full-scan oracle
    /// over randomized online sets, through block commits, rollbacks, scratch
    /// snapshot restores, removals, a dropped (rebuilt) index and out-of-block
    /// writes, and the index itself never drifts from the account table.
    #[test]
    fn knock_offline_candidate_index_matches_full_scan_oracle_randomized() {
        use crate::sqlite::SqliteLedger;
        use crate::store_trait::LedgerStore;

        let consensus = ko_consensus();
        let mut seed = 0x1885_u64;
        let mut rnd = move |m: u64| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) % m
        };
        let random_acct = |rnd: &mut dyn FnMut(u64) -> u64| {
            let seen = |r: u64| match r {
                0 => 0,
                1 => 1,
                2 => 480,
                3 => 495,
                _ => 150,
            };
            algo_types::AccountData {
                micro_algos: if rnd(10) == 0 { 0 } else { 5_000_000 },
                status: if rnd(8) == 0 {
                    AccountStatus::Offline
                } else {
                    AccountStatus::Online
                },
                incentive_eligible: rnd(4) != 0,
                last_proposed: seen(rnd(5)),
                last_heartbeat: seen(rnd(5)),
                vote_id: match rnd(5) {
                    0 => None,
                    1 => Some([0u8; 32]),
                    _ => Some([7u8; 32]),
                },
                vote_last_valid: [0, 50, 300, 499, 500, 501, 1_000_000][rnd(7) as usize],
                ..algo_types::AccountData::default()
            }
        };
        let n = 250u32;
        // 0: always the index; 16: the production threshold (this dense
        // fixture then streams).
        let mut compared_nonempty = 0usize;
        for divisor in [0usize, 16] {
            let mut ledger = SqliteLedger::open_in_memory().unwrap();
            ledger.knock_index_set_fallback_divisor(divisor);
            ledger.put_block_header_fixture(181, 0).unwrap();
            ledger
                .put_online_supply_at_round(181, 5_000_000 * 10)
                .unwrap();
            ledger.begin_block().unwrap();
            for i in 0..n {
                let a = random_acct(&mut rnd);
                if a.status == AccountStatus::Online {
                    ledger
                        .put_online_account_at_round(&ko_addr(i), 0, &a)
                        .unwrap();
                }
                ledger.set_account(&ko_addr(i), a);
            }
            ledger.commit_block().unwrap();

            let mut exclude = std::collections::HashSet::new();
            exclude.insert(ko_addr(3));
            exclude.insert(ko_addr(9));
            let mut check = |ledger: &SqliteLedger, touched: &[Address], what: &str| {
                for round in [15u64, 300, 501, 700] {
                    for ex_set in [&Default::default(), &exclude] {
                        let want = knock_offline_lists_full_scan_oracle(
                            ledger, round, &consensus, ex_set, touched,
                        );
                        let got = knock_offline_lists(ledger, round, &consensus, ex_set, touched);
                        assert_eq!(got, want, "{what}: round={round}");
                        ko_assert_chunked(
                            ledger,
                            round,
                            &consensus,
                            ex_set,
                            touched,
                            &want,
                            &[1, 7, 64],
                            &format!("{what}: round={round}"),
                        );
                        if !want.expired.is_empty() || !want.absent.is_empty() {
                            compared_nonempty += 1;
                        }
                    }
                }
            };
            check(&ledger, &[], "initial");
            for step in 0..40u32 {
                let mode = step % 5; // commit, rollback, scratch restore, remove+commit, rebuild
                ledger.begin_block().unwrap();
                let mut touched = Vec::new();
                let snap = (mode == 2).then(|| ledger.snapshot(&[]));
                for _ in 0..(5 + rnd(20)) {
                    let i = rnd(n as u64 + 20) as u32;
                    touched.push(ko_addr(i));
                    if mode == 3 && rnd(3) == 0 {
                        ledger.remove_account(&ko_addr(i));
                    } else {
                        let a = random_acct(&mut rnd);
                        ledger.set_account(&ko_addr(i), a);
                    }
                }
                touched.sort_by_key(|a| a.0);
                touched.dedup();
                // In flight: the pending writes are visible to the selection.
                check(&ledger, &[], "in-block");
                check(&ledger, &touched, "in-block touched");
                match mode {
                    1 => ledger.rollback_block().unwrap(),
                    2 => {
                        ledger.restore_snapshot(snap.unwrap());
                        ledger.commit_block().unwrap();
                    }
                    _ => ledger.commit_block().unwrap(),
                }
                if mode == 4 {
                    ledger.knock_index_drop();
                }
                check(&ledger, &[], &format!("step {step} mode {mode}"));
                ledger
                    .knock_index_check()
                    .unwrap_or_else(|e| panic!("step {step} mode {mode}: {e}"));
                if step % 11 == 10 {
                    // Out-of-block write (no begin_block), then a later commit.
                    ledger.set_account(&ko_addr(1), random_acct(&mut rnd));
                    check(&ledger, &[], "out-of-block write");
                    ledger.begin_block().unwrap();
                    ledger.commit_block().unwrap();
                    ledger.knock_index_check().unwrap();
                }
            }
        }
        assert!(
            compared_nonempty > 50,
            "the fixture must exercise non-empty lists ({compared_nonempty})"
        );
    }

    /// Issue #1885: an index built while a block's uncommitted writes are
    /// visible must not keep what a rollback undoes.
    #[test]
    fn knock_offline_candidate_index_built_mid_block_survives_rollback() {
        use crate::sqlite::SqliteLedger;
        use crate::store_trait::LedgerStore;

        let consensus = ko_consensus();
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.put_block_header_fixture(181, 0).unwrap();
        ledger
            .put_online_supply_at_round(181, 5_000_000 * 10)
            .unwrap();
        ko_populate(&mut ledger, 50, 0, 0);
        ledger.begin_block().unwrap();
        ledger.commit_block().unwrap();
        ledger.begin_block().unwrap();
        let mut a = ledger.get_account(&ko_addr(4)).unwrap();
        a.vote_last_valid = 10; // would be expired at round 501
        ledger.set_account(&ko_addr(4), a);
        // First query ever: builds the index with the write visible.
        let mid = knock_offline_lists(&ledger, 501, &consensus, &Default::default(), &[]);
        assert!(mid.expired.contains(&ko_addr(4)));
        ledger.rollback_block().unwrap();
        let after = knock_offline_lists(&ledger, 501, &consensus, &Default::default(), &[]);
        let want = knock_offline_lists_full_scan_oracle(
            &ledger,
            501,
            &consensus,
            &Default::default(),
            &[],
        );
        assert_eq!(after, want);
        assert!(!after.expired.contains(&ko_addr(4)));
        ledger.begin_block().unwrap();
        ledger.commit_block().unwrap();
        ledger.knock_index_check().unwrap();
    }

    /// Issue #1885: the lists computed AFTER the payset from the captured
    /// post-payset state of the modified accounts (on the committed ledger)
    /// equal the lists computed over the ledger the payset was applied to,
    /// including removed accounts and replaced ones.
    #[test]
    fn knock_offline_lists_from_modified_match_the_applied_state() {
        use crate::sqlite::SqliteLedger;
        use crate::store_trait::LedgerStore;

        let consensus = ko_consensus();
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.put_block_header_fixture(181, 0).unwrap();
        ledger
            .put_online_supply_at_round(181, 5_000_000 * 10)
            .unwrap();
        ledger.begin_block().unwrap();
        ko_populate(&mut ledger, 200, 7, 5);
        for i in 0..200 {
            let acct = ledger.get_account(&ko_addr(i)).unwrap();
            if acct.status == AccountStatus::Online {
                ledger
                    .put_online_account_at_round(&ko_addr(i), 0, &acct)
                    .unwrap();
            }
        }
        ledger.commit_block().unwrap();
        let mut exclude = std::collections::HashSet::new();
        exclude.insert(ko_addr(14));

        // The "payset": removes an expired online account, un-expires another,
        // expires a healthy one, creates a new expired one.
        let removed = ko_addr(0);
        let renewed = ko_addr(7);
        let expiring = ko_addr(2);
        let created = ko_addr(500);
        let mut modified = KnockOfflineModified::default();
        let mut renewed_acct = ledger.get_account(&renewed).unwrap();
        renewed_acct.vote_last_valid = 1_000_000;
        let mut expiring_acct = ledger.get_account(&expiring).unwrap();
        expiring_acct.vote_last_valid = 9;
        let created_acct = algo_types::AccountData {
            micro_algos: 7,
            vote_id: Some([3u8; 32]),
            vote_last_valid: 2,
            ..algo_types::AccountData::default()
        };
        modified.accounts.insert(removed, None);
        modified
            .accounts
            .insert(renewed, Some(renewed_acct.clone()));
        modified
            .accounts
            .insert(expiring, Some(expiring_acct.clone()));
        modified
            .accounts
            .insert(created, Some(created_acct.clone()));

        // Deferred: computed on the committed ledger.
        let deferred =
            knock_offline_lists_from_modified(&ledger, 501, &consensus, &exclude, &modified);
        // Direct: apply the payset's effects, then compute (and the oracle).
        ledger.begin_block().unwrap();
        ledger.remove_account(&removed);
        ledger.set_account(&renewed, renewed_acct);
        ledger.set_account(&expiring, expiring_acct);
        ledger.set_account(&created, created_acct);
        let touched = [removed, renewed, expiring, created];
        let direct = knock_offline_lists(&ledger, 501, &consensus, &exclude, &touched);
        let oracle =
            knock_offline_lists_full_scan_oracle(&ledger, 501, &consensus, &exclude, &touched);
        ledger.rollback_block().unwrap();
        assert_eq!(direct, oracle);
        assert_eq!(deferred, oracle);
        assert!(!deferred.expired.contains(&removed));
        assert!(!deferred.expired.contains(&renewed));
        assert!(!deferred.expired.is_empty());
    }

    /// Issue #1815: the approval and ClearState paths time into the same
    /// per-apply `AvmTiming` owned by the `ApplyContext`, and one apply's
    /// time never shows up in another's (no thread-local accumulator, no
    /// reset/take pairing to get wrong).
    #[test]
    fn issue_1815_approval_and_clear_state_share_the_apply_timer_and_applies_are_isolated() {
        use crate::follow_timing::{AvmPublishGuard, FollowScope};

        let creator = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let mut state = make_state_with_accounts(&[(creator, 50_000_000), (fee_sink, 0)], fee_sink);

        // Identical bounded loop (~500 opcodes) as approval and as clear.
        let src = "#pragma version 6\n\
            int 0\n\
            loop:\n\
            int 1\n\
            +\n\
            dup\n\
            int 100\n\
            <\n\
            bnz loop\n\
            pop\n\
            int 1\n\
            return\n";
        let program = algo_avm::assembler::assemble_string(src)
            .expect("loop program must assemble")
            .program;
        let mut create = appl_create_txn(creator, 1_000, 0);
        create.txn.approval_program = Some(serde_bytes::ByteBuf::from(program.clone()));
        create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(program));

        let exec_ctx = || {
            let mut ctx = ApplyContext::new_replay(0, fee_sink, 1);
            ctx.mode = ApplyMode::Execute;
            ctx
        };

        // Create runs the approval program once.
        let create_ctx = exec_ctx();
        apply_transaction(&mut state, &create, &create_ctx, 0).expect("create");
        let create_time = create_ctx.avm_timing.total().expect("approval is timed");

        // Opt in (approval), then ClearState (clear program), each in its own
        // context with the identical program.
        let mut opt_in = SignedTransaction::default();
        opt_in.txn.txn_type = "appl".into();
        opt_in.txn.sender = creator;
        opt_in.txn.fee = 1_000;
        opt_in.txn.application_id = 1;
        opt_in.txn.on_completion = ON_COMPLETION_OPT_IN;
        let opt_ctx = exec_ctx();
        apply_transaction(&mut state, &opt_in, &opt_ctx, 0).expect("opt in");
        let approval_time = opt_ctx.avm_timing.total().expect("approval is timed");

        let mut clear = opt_in.clone();
        clear.txn.on_completion = ON_COMPLETION_CLEAR_STATE;
        let clear_ctx = exec_ctx();
        apply_transaction(&mut state, &clear, &clear_ctx, 0).expect("clear state");
        let clear_time = clear_ctx
            .avm_timing
            .total()
            .expect("ClearState is timed into the same accumulator");

        // Same work, same mechanism: neither is orders of magnitude off.
        for (a, b) in [(approval_time, clear_time), (clear_time, create_time)] {
            assert!(a < b * 200 && b < a * 200, "{a:?} vs {b:?}");
        }

        // Isolation: a scratch apply running while another apply's context is
        // live on the same thread leaves that context's timer untouched.
        let outer_ctx = exec_ctx();
        let before = outer_ctx.avm_timing.total();
        let scope = FollowScope::begin();
        let inner_ctx = exec_ctx();
        let mut noop = opt_in.clone();
        noop.txn.on_completion = 0;
        apply_transaction(&mut state, &noop, &inner_ctx, 0).expect("scratch noop");
        drop(AvmPublishGuard(&inner_ctx.avm_timing));
        assert_eq!(outer_ctx.avm_timing.total(), before);
        let (published, _) = scope.finish();
        assert_eq!(
            published,
            inner_ctx.avm_timing.total(),
            "the scope sees exactly the apply that ran inside it"
        );

        // A scope abandoned without `finish` (the old missing-take case)
        // leaks nothing into the next block's measurement.
        let abandoned = FollowScope::begin();
        let leak_ctx = exec_ctx();
        let mut noop = opt_in.clone();
        noop.txn.on_completion = 0;
        apply_transaction(&mut state, &noop, &leak_ctx, 0).expect("noop");
        drop(AvmPublishGuard(&leak_ctx.avm_timing));
        drop(abandoned);
        assert_eq!(FollowScope::begin().finish().0, None);
    }
}
