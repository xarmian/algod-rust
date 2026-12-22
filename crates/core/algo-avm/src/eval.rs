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

//! AVM program evaluation -- result types and execution entry points.
//!
//! Provides `AvmResult` (the output of running an approval or clear-state
//! program) and the execution functions that bridge the gap between the
//! transaction evaluator and the AVM stack machine.

use std::collections::HashMap;

use algo_error::{AlgoError, AvmDiagnosticValue, AvmErrorDetail, AvmEvalStateDump};
use algo_types::consensus::ConsensusParams;
use algo_types::{Address, SignedTransaction, TealValue};

use crate::bytecode;
use crate::context::AvmContext;
use crate::group::GroupBudget;
use crate::machine::{AvmMachine, AvmValue, ExecMode, OpcodeCoverage};
use crate::tracer::{EvalTracer, ProgramType};

/// SHA-512/256 hash of program bytes, matching go-algorand's
/// `crypto.Hash(program)` used for exec-trace program-hash fields.
fn program_trace_hash(program: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha512_256};
    let mut hasher = Sha512_256::new();
    hasher.update(program);
    hasher.finalize().into()
}

// ---------------------------------------------------------------------------
// Budget constants — sourced from ConsensusParams (V41 defaults).
//
// These are re-exported for backward compatibility with callers that
// reference the named constants.  The authoritative source is now
// `ConsensusParams`; these are simply the V41 default values.
// ---------------------------------------------------------------------------

/// LogicSig budget per transaction (pooled across the group).
/// Sourced from `ConsensusParams::logic_sig_max_cost` (V41 default).
pub const LOGICSIG_BUDGET: i64 = 20_000;

/// Application budget added per app call in the group.
/// Sourced from `ConsensusParams::max_app_program_cost` (V41 default).
pub const APP_BUDGET_PER_CALL: i64 = 700;

/// Maximum cost a single ClearState program may consume.
/// ClearState programs run with an isolated budget capped at this value.
/// Sourced from `ConsensusParams::max_app_program_cost` (V41 default).
pub const MAX_APP_PROGRAM_COST: i64 = 700;

// ---------------------------------------------------------------------------
// AvmResult
// ---------------------------------------------------------------------------

/// The result of executing an AVM program (approval or clear-state).
#[derive(Debug, Clone)]
pub struct AvmResult {
    /// Changes to the application's global state.
    /// `Some(val)` = set, `None` = delete.
    pub global_delta: HashMap<Vec<u8>, Option<TealValue>>,
    /// Changes to per-account local state, keyed by account address.
    /// Inner values: `Some(val)` = set, `None` = delete.
    pub local_deltas: HashMap<Address, HashMap<Vec<u8>, Option<TealValue>>>,
    /// Addresses of `local_deltas` in the order their local delta was first
    /// created during execution. go appends each non-`accounts` address to
    /// `EvalDelta.SharedAccts` at that moment (`ensureLocalDelta`,
    /// `data/transactions/logic/eval.go`), so `sa` follows this order, not an
    /// address sort. May omit addresses (callers fall back to address order).
    pub local_delta_order: Vec<Address>,
    /// Inner transactions emitted by the program.
    pub inner_transactions: Vec<SignedTransaction>,
    /// Log messages emitted by the program.
    pub logs: Vec<Vec<u8>>,
    /// Whether the program approved the transaction.
    pub approved: bool,
    /// If set, indicates a runtime error (as opposed to a clean rejection).
    pub error: Option<String>,
    /// Structured go-algorand-style diagnostics (pc/group-index/app-index/
    /// eval-states) for `error`, when the failure was an AVM evaluation
    /// error. Mirrors `basics.SError`'s attributes, attached by go's
    /// `cx.evalError()` (`data/transactions/logic/eval.go`) and surfaced by
    /// the REST API's `returnError()` -- see issue #1135. `None` for a
    /// clean rejection (no error at all) or a non-AVM failure (e.g. a
    /// parse/version-check error caught before the machine ran).
    pub error_detail: Option<AvmErrorDetail>,
    /// Opcode coverage from this execution run.
    pub coverage: OpcodeCoverage,
    /// The program's final scratch-space contents (all 256 slots), as left
    /// behind when execution stopped -- whether by clean completion,
    /// rejection, or runtime error. Mirrors go-algorand's `cx.Scratch`,
    /// which a later sibling's `gload`/`gloads`/`gloadss` reads via
    /// `cx.pastScratch[groupIndex]` (`data/transactions/logic/eval.go`): the
    /// pointer is live and reflects whatever `store`/`stores` wrote up to
    /// the point execution stopped, not just a successful run's final
    /// state. Callers that thread real cross-transaction `gload` values
    /// (`algo_ledger::apply`) read this field instead of substituting a
    /// zero-filled placeholder.
    pub scratch: [TealValue; 256],
}

/// Snapshot an `AvmMachine`'s scratch space into `TealValue`s for storage
/// outside the machine (e.g. in `AvmResult`, for cross-transaction `gload`).
fn scratch_snapshot(scratch: &[AvmValue]) -> [TealValue; 256] {
    std::array::from_fn(|i| match &scratch[i] {
        AvmValue::Uint64(v) => TealValue::Uint(*v),
        AvmValue::Bytes(b) => TealValue::Bytes(b.clone()),
    })
}

/// An all-zero scratch row, matching a fresh machine's initial scratch space.
fn empty_scratch() -> [TealValue; 256] {
    std::array::from_fn(|_| TealValue::Uint(0))
}

/// Build the structured `eval-states` diagnostic attribute, mirroring
/// go-algorand's `cx.evalStates()` (`data/transactions/logic/eval.go`): one
/// entry per transaction up to and including the failing one. `past` is what
/// the context knows of them ([`AvmContext::past_eval_states`]); the failing
/// program's own stack and scratch come from `machine`.
///
/// A LogicSig is verified on its own (`past` is empty): earlier entries are
/// present, to match go's `states[0..=group_index]` shape, but empty.
fn eval_states(
    machine: &AvmMachine,
    group_index: usize,
    past: Vec<AvmEvalStateDump>,
) -> Vec<AvmEvalStateDump> {
    let mut states = past;
    states.resize(group_index + 1, AvmEvalStateDump::default());
    states[group_index].scratch = trim_scratch(machine.scratch.iter().map(avm_value_to_diagnostic));
    states[group_index].stack = machine.stack.iter().map(avm_value_to_diagnostic).collect();
    states
}

/// A scratch space as go's `evalStates()` reports it: cut one past the last
/// slot in use, so an untouched scratch space is empty rather than 256 zeros.
/// Only the zero uint counts as unused (go's `stackValue.isEmpty`): a slot that
/// holds an empty byte string is in use.
pub fn trim_scratch(slots: impl Iterator<Item = AvmDiagnosticValue>) -> Vec<AvmDiagnosticValue> {
    let mut out: Vec<_> = slots.collect();
    let used = out
        .iter()
        .rposition(|v| *v != AvmDiagnosticValue::Uint(0))
        .map_or(0, |last| last + 1);
    out.truncate(used);
    out
}

fn avm_value_to_diagnostic(v: &AvmValue) -> AvmDiagnosticValue {
    match v {
        AvmValue::Uint64(u) => AvmDiagnosticValue::Uint(*u),
        AvmValue::Bytes(b) => AvmDiagnosticValue::Bytes(b.clone()),
    }
}

/// Wrap a raw AVM evaluation error with go-algorand-style structured
/// diagnostics (pc, group index, app index, per-transaction eval-state
/// dump) -- mirrors `cx.evalError()` (`data/transactions/logic/eval.go`),
/// which attaches the same attributes to every AVM evaluation failure,
/// LogicSig or app-call alike (`app_index` is only attached when
/// `cx.runMode == ModeApp`, i.e. `app_index.is_some()` here).
fn attach_eval_error_details(
    err: AlgoError,
    machine: &AvmMachine,
    group_index: usize,
    app_index: Option<u64>,
    past: Vec<AvmEvalStateDump>,
) -> AlgoError {
    let message = err.to_string();
    let pc = machine.byte_pc();
    let inner = match &err {
        AlgoError::AvmInnerTxn { inner, .. } => Some(inner.clone()),
        _ => None,
    };
    AlgoError::AvmLogicSig {
        source: Box::new(err),
        message,
        pc,
        group_index,
        app_index,
        eval_states: eval_states(machine, group_index, past),
        inner,
    }
}

impl AvmResult {
    /// Create an empty result with `approved = false` and no deltas/logs.
    pub fn empty() -> Self {
        AvmResult {
            global_delta: HashMap::new(),
            local_deltas: HashMap::new(),
            local_delta_order: Vec::new(),
            inner_transactions: Vec::new(),
            logs: Vec::new(),
            approved: false,
            error: None,
            error_detail: None,
            coverage: OpcodeCoverage::default(),
            scratch: empty_scratch(),
        }
    }
}

// ---------------------------------------------------------------------------
// Execution entry points
// ---------------------------------------------------------------------------

/// go's `begin` (`eval.go`): decode the program and hold its version against
/// the protocol and the group. `logic_sig_version` is `None` for a context
/// without a protocol.
fn begin(
    program: &[u8],
    ctx: &dyn AvmContext,
    logic_sig_version: Option<u64>,
    mode: ExecMode,
    budget: i64,
) -> Result<AvmMachine, AlgoError> {
    if let Some(version) = bytecode::peek_version(program) {
        if let Some(ceiling) = logic_sig_version {
            crate::validator::check_program_version_allowed(version, ceiling)?;
        }
        if mode == ExecMode::Application {
            crate::validator::check_pre_shared_resources_access(version, ctx.txn_has_access())?;
        }
        crate::validator::check_min_avm_version(version, ctx.min_avm_version())?;
    }
    let mut machine = AvmMachine::new(bytecode::parse(program)?, mode, budget);
    if let Some(version) = logic_sig_version {
        machine.logic_sig_version = version;
    }
    Ok(machine)
}

/// Run what [`begin`] made of the program, between the tracer's program
/// callbacks; a program that does not begin still gets them, balanced. A failure
/// of the evaluation comes with the machine it left.
#[allow(clippy::type_complexity)]
fn execute(
    program: &[u8],
    ctx: &mut dyn AvmContext,
    begun: Result<AvmMachine, AlgoError>,
    kind: ProgramType,
    mut tracer: Option<&mut dyn EvalTracer>,
) -> Result<(AvmMachine, Result<bool, AlgoError>), AlgoError> {
    if let Some(t) = tracer.as_deref_mut() {
        t.before_program(kind, program_trace_hash(program));
    }
    let mut machine = match begun {
        Ok(machine) => machine,
        Err(e) => {
            if let Some(t) = tracer {
                t.after_program(kind, false, Some(&e.to_string()));
            }
            return Err(e);
        }
    };
    let outcome = match (oversized_args(ctx.args()), tracer.as_deref_mut()) {
        (Some(message), _) => Err(AlgoError::Avm {
            message: message.to_string(),
        }),
        (None, Some(t)) => machine.run_with_tracer(ctx, t),
        (None, None) => machine.run(ctx),
    };
    // go annotates every evaluation failure (`cx.evalError()`) with its pc, the
    // group index and the state of the evaluation (issue #1135).
    let outcome = outcome.map_err(|e| {
        let (app, past) = match kind {
            ProgramType::LogicSig => (None, Vec::new()),
            _ => (Some(ctx.current_app_id()), ctx.past_eval_states()),
        };
        attach_eval_error_details(e, &machine, ctx.group_index(), app, past)
    });
    if let Some(t) = tracer {
        match &outcome {
            Ok(pass) => t.after_program(kind, *pass, None),
            Err(e) => t.after_program(kind, false, Some(&e.to_string())),
        }
        t.record_program_cost(kind, machine.cost);
    }
    Ok((machine, outcome))
}

/// go's limits on the arguments of a LogicSig (`eval`): why they are too many or
/// too large.
fn oversized_args(args: &[Vec<u8>]) -> Option<&'static str> {
    if args.len() > algo_types::go_msgp::EVAL_MAX_ARGS {
        Some("LogicSig has too many arguments")
    } else if args
        .iter()
        .any(|a| a.len() > algo_types::go_msgp::MAX_LOGIC_SIG_ARG_SIZE)
    {
        Some("LogicSig argument too large")
    } else {
        None
    }
}

/// What a finished run leaves whatever its outcome: the opcodes hit, the scratch
/// space (a sibling's `gload` sees it even after a failure) and the error.
fn result_of(program: &[u8], machine: &AvmMachine, outcome: &Result<bool, AlgoError>) -> AvmResult {
    let mut result = AvmResult::empty();
    result.coverage = machine.opcode_coverage();
    result.scratch = scratch_snapshot(&machine.scratch);
    match outcome {
        Ok(pass) => result.approved = *pass,
        Err(e) => {
            result.error = Some(e.to_string());
            result.error_detail = e.avm_eval_detail().map(|mut detail| {
                // go's simulate prints the opcodes around the failing pc
                // (`pcDetails`) in an app call's failure details.
                detail.opcodes =
                    Some(crate::disassembler::pc_details(program, detail.pc).into_boxed_str());
                detail
            });
        }
    }
    result
}

/// Move the state the run accumulated in `ctx` into `result`.
fn take_effects(result: &mut AvmResult, ctx: &mut dyn AvmContext) {
    result.global_delta = ctx.take_global_delta();
    result.local_deltas = ctx.take_local_deltas();
    result.local_delta_order = ctx.take_local_delta_order();
    result.inner_transactions = ctx.take_inner_transactions();
    result.logs = ctx.take_logs();
}

/// Run an approval program (OptIn, NoOp, CloseOut, Update, Delete).
///
/// Returns `Ok(AvmResult)` with `approved = true/false`, or `Err` on
/// infrastructure failure (e.g. parse error). A program that cleanly rejects
/// (pushes 0 / empty stack) is **not** an `Err` -- it returns `Ok(AvmResult)`
/// with `approved = false`.
///
/// The pooled `GroupBudget` is consumed by the actual opcode cost incurred
/// during execution. The machine runs with the group's remaining budget so
/// that costs are automatically shared across app calls in the group.
pub fn run_approval_program(
    program: &[u8],
    ctx: &mut dyn AvmContext,
    budget: &mut GroupBudget,
) -> Result<AvmResult, AlgoError> {
    run_approval(program, ctx, budget, None)
}

/// Run an approval program with an [`EvalTracer`] attached.
///
/// Identical to [`run_approval_program`] but invokes tracer callbacks for
/// each opcode and for program lifecycle events.
pub fn run_approval_program_with_tracer(
    program: &[u8],
    ctx: &mut dyn AvmContext,
    budget: &mut GroupBudget,
    tracer: &mut dyn EvalTracer,
) -> Result<AvmResult, AlgoError> {
    run_approval(program, ctx, budget, Some(tracer))
}

fn run_approval(
    program: &[u8],
    ctx: &mut dyn AvmContext,
    budget: &mut GroupBudget,
    tracer: Option<&mut dyn EvalTracer>,
) -> Result<AvmResult, AlgoError> {
    let before = budget.remaining();
    let ceiling = ctx.consensus_logic_sig_version();
    let begun = begin(program, ctx, ceiling, ExecMode::Application, before);
    let (machine, outcome) = execute(program, ctx, begun, ProgramType::Approval, tracer)?;
    budget.add(machine.budget - before);
    let mut result = result_of(program, &machine, &outcome);
    // Also after a failure: the ledger never applies it, but simulation shows the
    // partial EvalDelta, as go's `saveEvalDelta` (tracer.go) keeps it.
    take_effects(&mut result, ctx);
    Ok(result)
}

/// Run a clear-state program (ClearState on-completion).
///
/// Always returns an `AvmResult` (never errors at caller level).
/// On program failure: `approved = false`, no deltas/logs/inner txns are
/// propagated, but local state is still cleared by the caller.
///
/// Runs with no shared pool: the program gets `max_app_program_cost` (go's
/// `remainingBudget()` when `PooledApplicationBudget` is nil). Callers that
/// evaluate a real group use [`run_clear_state_program_pooled`].
pub fn run_clear_state_program(
    program: &[u8],
    ctx: &mut dyn AvmContext,
    consensus: &ConsensusParams,
) -> AvmResult {
    run_clear_state(program, ctx, consensus, None, None)
}

/// The budget a ClearState program starts with, go's `remainingBudget()`
/// (`data/transactions/logic/eval.go`): under `IsolateClearState` (v31+) the
/// program is capped at `MaxAppProgramCost - cx.cost` whatever the pool
/// holds; before it, a ClearState program runs on the pool like an approval
/// program; with no pool (pre-v30) it gets `MaxAppProgramCost`.
fn clear_state_start_budget(consensus: &ConsensusParams, pool: Option<&GroupBudget>) -> i64 {
    match pool {
        Some(p) if !consensus.isolate_clear_state => p.remaining(),
        _ => consensus.max_app_program_cost as i64,
    }
}

/// Charges a ClearState run to the shared pool. go's `step()` takes every
/// opcode out of `*cx.PooledApplicationBudget` even when `remainingBudget()`
/// isolates the program (the pool only gives up `cx.cost`). Without
/// isolation the machine ran on the pool itself, so its whole budget delta,
/// inner transactions' credits included, is the pool's.
fn charge_clear_state_to_pool(
    consensus: &ConsensusParams,
    pool: Option<&mut GroupBudget>,
    start_budget: i64,
    (cost, final_budget): (u64, i64),
) {
    if let Some(p) = pool {
        if consensus.isolate_clear_state {
            p.add(-(cost as i64));
        } else {
            p.add(final_budget - start_budget);
        }
    }
}

/// [`run_clear_state_program`] for a program evaluated inside a group whose
/// pooled app budget is `pool` (`None` when `EnableAppCostPooling` is off).
/// The program's opcodes are charged to `pool` as go's `step()` charges
/// them, see [`charge_clear_state_to_pool`]. The caller applies go's
/// `IsolateClearState` low-budget gate before calling.
pub fn run_clear_state_program_pooled(
    program: &[u8],
    ctx: &mut dyn AvmContext,
    consensus: &ConsensusParams,
    pool: Option<&mut GroupBudget>,
) -> AvmResult {
    run_clear_state(program, ctx, consensus, None, pool)
}

/// [`run_clear_state_program_pooled`] with an [`EvalTracer`] attached.
pub fn run_clear_state_program_with_tracer_pooled(
    program: &[u8],
    ctx: &mut dyn AvmContext,
    consensus: &ConsensusParams,
    tracer: &mut dyn EvalTracer,
    pool: Option<&mut GroupBudget>,
) -> AvmResult {
    run_clear_state(program, ctx, consensus, Some(tracer), pool)
}

fn run_clear_state(
    program: &[u8],
    ctx: &mut dyn AvmContext,
    consensus: &ConsensusParams,
    tracer: Option<&mut dyn EvalTracer>,
    pool: Option<&mut GroupBudget>,
) -> AvmResult {
    let start = clear_state_start_budget(consensus, pool.as_deref());
    let ceiling = Some(consensus.logic_sig_version);
    let begun = begin(program, ctx, ceiling, ExecMode::Application, start);
    let run = execute(program, ctx, begun, ProgramType::ClearState, tracer);
    let Ok((machine, outcome)) = run else {
        return AvmResult::empty();
    };
    charge_clear_state_to_pool(consensus, pool, start, (machine.cost, machine.budget));
    let mut result = result_of(program, &machine, &outcome);
    // A rejected or failed ClearState program has no effects, in simulate
    // either: go swallows the error (`ledger/apply/application.go`), so its tracer
    // never substitutes a partial EvalDelta.
    if result.approved {
        take_effects(&mut result, ctx);
    }
    result
}

/// Run a LogicSig program.
///
/// LogicSig programs execute in `ExecMode::LogicSig` mode, which disallows
/// state writes and inner transactions. The program must leave a non-zero
/// value on top of the stack to approve the transaction.
///
/// # Budget
///
/// The caller passes the remaining pooled budget for the transaction group.
/// Each transaction in the group contributes `LOGICSIG_BUDGET` (20,000)
/// opcodes. The actual cost consumed is deducted from `budget` so that the
/// caller can track the shared pool across all LogicSig evaluations in the
/// group.
///
/// # Return value
///
/// Returns `Ok(true)` if the program approved (stack top is non-zero),
/// `Ok(false)` if it cleanly rejected (stack top is zero or stack empty),
/// or `Err` on parse failure or runtime error.
pub fn run_logicsig_program(
    program: &[u8],
    ctx: &mut dyn AvmContext,
    budget: &mut GroupBudget,
) -> Result<bool, AlgoError> {
    run_logicsig(program, ctx, budget, None)
}

/// Run a LogicSig program with an [`EvalTracer`] attached.
///
/// Identical to [`run_logicsig_program`] but invokes tracer callbacks for
/// each opcode and for program lifecycle events.
pub fn run_logicsig_program_with_tracer(
    program: &[u8],
    ctx: &mut dyn AvmContext,
    budget: &mut GroupBudget,
    tracer: &mut dyn EvalTracer,
) -> Result<bool, AlgoError> {
    run_logicsig(program, ctx, budget, Some(tracer))
}

fn run_logicsig(
    program: &[u8],
    ctx: &mut dyn AvmContext,
    budget: &mut GroupBudget,
    tracer: Option<&mut dyn EvalTracer>,
) -> Result<bool, AlgoError> {
    let before = budget.remaining();
    let ceiling = ctx.consensus_logic_sig_version();
    let begun = begin(program, ctx, ceiling, ExecMode::LogicSig, before);
    let (machine, outcome) = execute(program, ctx, begun, ProgramType::LogicSig, tracer)?;
    budget.add(machine.budget - before);
    outcome
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::NullContext;

    /// Build a raw program from version byte + code bytes.
    fn prog(version: u8, code: &[u8]) -> Vec<u8> {
        let mut p = vec![version];
        p.extend_from_slice(code);
        p
    }

    /// A minimal stateful context that records `log` calls, for testing that
    /// state accumulated before a runtime error is preserved rather than
    /// discarded (issue #215: "EvalDelta preserved on error", mirroring
    /// go-algorand's per-opcode `saveEvalDelta`).
    #[derive(Default)]
    struct LoggingContext {
        logs: Vec<Vec<u8>>,
    }

    impl crate::context::AvmContext for LoggingContext {
        fn log(&mut self, data: Vec<u8>) -> Result<(), AlgoError> {
            self.logs.push(data);
            Ok(())
        }

        fn take_logs(&mut self) -> Vec<Vec<u8>> {
            std::mem::take(&mut self.logs)
        }
    }

    #[test]
    fn test_avm_result_empty() {
        let result = AvmResult::empty();
        assert!(!result.approved);
        assert!(result.error.is_none());
        assert!(result.global_delta.is_empty());
        assert!(result.local_deltas.is_empty());
        assert!(result.inner_transactions.is_empty());
        assert!(result.logs.is_empty());
    }

    #[test]
    fn test_avm_result_construction() {
        let mut global_delta = HashMap::new();
        global_delta.insert(b"key".to_vec(), Some(TealValue::Uint(42)));

        let mut local_deltas = HashMap::new();
        let mut account_delta = HashMap::new();
        account_delta.insert(
            b"local_key".to_vec(),
            Some(TealValue::Bytes(b"val".to_vec())),
        );
        local_deltas.insert(Address::ZERO, account_delta);

        let result = AvmResult {
            global_delta,
            local_deltas,
            local_delta_order: Vec::new(),
            inner_transactions: vec![],
            logs: vec![b"hello".to_vec()],
            approved: true,
            error: None,
            error_detail: None,
            coverage: OpcodeCoverage::default(),
            scratch: empty_scratch(),
        };

        assert!(result.approved);
        assert_eq!(result.global_delta.len(), 1);
        assert_eq!(
            result.global_delta.get(b"key".as_slice()),
            Some(&Some(TealValue::Uint(42)))
        );
        assert_eq!(result.local_deltas.len(), 1);
        assert_eq!(result.logs.len(), 1);
        assert_eq!(result.logs[0], b"hello");
    }

    #[test]
    fn test_avm_result_with_error() {
        let mut result = AvmResult::empty();
        result.error = Some("runtime panic".to_string());
        assert!(!result.approved);
        assert_eq!(result.error.as_deref(), Some("runtime panic"));
    }

    #[test]
    fn test_constants() {
        assert_eq!(LOGICSIG_BUDGET, 20_000);
        assert_eq!(APP_BUDGET_PER_CALL, 700);
        assert_eq!(MAX_APP_PROGRAM_COST, 700);
    }

    // -----------------------------------------------------------------------
    // run_approval_program tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_approval_program_approves() {
        // pushint 1, return  =>  approves
        let raw = prog(2, &[0x20, 0x01, 0x01, 0x22, 0x43]);
        let mut ctx = NullContext;
        let mut budget = GroupBudget::new(1);

        let result = run_approval_program(&raw, &mut ctx, &mut budget).unwrap();
        assert!(result.approved);
        assert!(result.error.is_none());
    }

    #[test]
    fn test_approval_program_rejects() {
        // intcblock [0], intc_0, return  =>  rejects (top of stack is 0)
        let raw = prog(2, &[0x20, 0x01, 0x00, 0x22, 0x43]);
        let mut ctx = NullContext;
        let mut budget = GroupBudget::new(1);

        let result = run_approval_program(&raw, &mut ctx, &mut budget).unwrap();
        assert!(!result.approved);
        assert!(result.error.is_none());
    }

    #[test]
    fn test_approval_program_runtime_error() {
        // err opcode (0x00) triggers a runtime error
        let raw = prog(1, &[0x00]);
        let mut ctx = NullContext;
        let mut budget = GroupBudget::new(1);

        let result = run_approval_program(&raw, &mut ctx, &mut budget).unwrap();
        assert!(!result.approved);
        assert!(result.error.is_some());
    }

    /// Issue #1135: an app-call (approval program) runtime error must carry
    /// the same structured pc/group-index/app-index/eval-states diagnostics
    /// the LogicSig path already attached (issue #1113) -- go's
    /// `cx.evalError()` (`data/transactions/logic/eval.go`) annotates every
    /// AVM evaluation failure this way, not just `ModeSig` ones. This
    /// pinned the correct behavior before `AvmResult::error_detail` /
    /// `attach_eval_error_details`'s app_index generalization existed --
    /// verified failing (returning `None`) against the pre-fix code.
    #[test]
    fn test_approval_program_runtime_error_carries_structured_detail() {
        // pushbytes "hi"; log; err -- several opcodes execute before the
        // unconditional runtime error, so pc must be nonzero.
        let raw = prog(6, &[0x80, 0x02, b'h', b'i', 0xb0, 0x00]);
        let mut ctx = LoggingContext::default();
        let mut budget = GroupBudget::new(1);

        let result = run_approval_program(&raw, &mut ctx, &mut budget).unwrap();
        assert!(!result.approved);
        let detail = result
            .error_detail
            .expect("app-call runtime error must carry structured detail");
        assert!(detail.pc > 0, "pc should point at (or past) the err opcode");
        assert_eq!(
            detail.group_index, 0,
            "single-txn group: group-index must be 0"
        );
        assert_eq!(
            detail.app_index,
            Some(ctx.current_app_id()),
            "app-call failure must attach app-index (unlike a LogicSig failure)"
        );
        assert_eq!(
            detail.eval_states.len(),
            1,
            "eval-states must have one entry per txn up to group_index"
        );
    }

    #[test]
    fn test_approval_program_runtime_error_preserves_partial_state() {
        // pushbytes "hi"; log; err -- the log call succeeds before the
        // program hits the unconditional runtime error. go-algorand's
        // tracer preserves whatever EvalDelta/logs accumulated up to the
        // failing opcode (tracer.go: saveEvalDelta is called before every
        // opcode); the result should carry that partial state rather than
        // discarding it via AvmResult::empty().
        let raw = prog(6, &[0x80, 0x02, b'h', b'i', 0xb0, 0x00]);
        let mut ctx = LoggingContext::default();
        let mut budget = GroupBudget::new(1);

        let result = run_approval_program(&raw, &mut ctx, &mut budget).unwrap();
        assert!(!result.approved);
        assert!(result.error.is_some());
        assert_eq!(result.logs, vec![b"hi".to_vec()]);
    }

    #[test]
    fn test_approval_program_with_tracer_runtime_error_preserves_partial_state() {
        let raw = prog(6, &[0x80, 0x02, b'h', b'i', 0xb0, 0x00]);
        let mut ctx = LoggingContext::default();
        let mut budget = GroupBudget::new(1);
        let mut tracer = crate::tracer::NullTracer;

        let result =
            run_approval_program_with_tracer(&raw, &mut ctx, &mut budget, &mut tracer).unwrap();
        assert!(!result.approved);
        assert!(result.error.is_some());
        assert_eq!(result.logs, vec![b"hi".to_vec()]);
    }

    #[test]
    fn test_approval_program_parse_error() {
        // Empty program bytes should fail to parse
        let result = run_approval_program(&[], &mut NullContext, &mut GroupBudget::new(1));
        assert!(result.is_err());
    }

    #[test]
    fn test_approval_program_consumes_budget() {
        // intcblock [1], intc_0, return  -- a few opcodes each costing 1
        let raw = prog(2, &[0x20, 0x01, 0x01, 0x22, 0x43]);
        let mut ctx = NullContext;
        let mut budget = GroupBudget::new(1);
        let before = budget.remaining();

        let result = run_approval_program(&raw, &mut ctx, &mut budget).unwrap();
        assert!(result.approved);

        // Budget should have decreased by the cost of executed opcodes.
        let after = budget.remaining();
        assert!(
            after < before,
            "budget should decrease: before={before}, after={after}"
        );
        // Each of the 3 instructions costs 1, so 3 total consumed.
        assert_eq!(before - after, 3);
    }

    #[test]
    fn test_approval_program_empty_stack_rejects() {
        // A program with version byte only (no instructions) -- empty stack
        // should reject (approved = false).
        let raw = prog(1, &[]);
        let mut ctx = NullContext;
        let mut budget = GroupBudget::new(1);

        let result = run_approval_program(&raw, &mut ctx, &mut budget).unwrap();
        assert!(!result.approved);
    }

    // -----------------------------------------------------------------------
    // run_clear_state_program tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_clear_state_program_approves() {
        // intcblock [1], intc_0, return  =>  approves
        let raw = prog(2, &[0x20, 0x01, 0x01, 0x22, 0x43]);
        let mut ctx = NullContext;

        let result = run_clear_state_program(&raw, &mut ctx, &ConsensusParams::default());
        assert!(result.approved);
    }

    #[test]
    fn test_clear_state_program_rejects_returns_empty() {
        // intcblock [0], intc_0, return  =>  rejects
        let raw = prog(2, &[0x20, 0x01, 0x00, 0x22, 0x43]);
        let mut ctx = NullContext;

        let result = run_clear_state_program(&raw, &mut ctx, &ConsensusParams::default());
        assert!(!result.approved);
        // On rejection, no deltas/logs/inner txns should be propagated.
        assert!(result.global_delta.is_empty());
        assert!(result.local_deltas.is_empty());
        assert!(result.inner_transactions.is_empty());
        assert!(result.logs.is_empty());
    }

    #[test]
    fn test_clear_state_program_error_returns_empty() {
        // pushbytes "hi"; log; err -- the log call succeeds before the
        // unconditional runtime error, but the result must still be empty.
        // Unlike approval programs, go-algorand swallows a ClearState
        // program's runtime `logic.EvalError` entirely (`ledger/apply/
        // application.go`) rather than failing the transaction, so it never
        // substitutes a partial EvalDelta for the (always-empty) real one —
        // both a clean reject and a runtime error report nothing.
        let raw = prog(6, &[0x80, 0x02, b'h', b'i', 0xb0, 0x00]);
        let mut ctx = LoggingContext::default();

        let result = run_clear_state_program(&raw, &mut ctx, &ConsensusParams::default());
        assert!(!result.approved);
        assert!(result.error.is_some());
        assert!(result.global_delta.is_empty());
        assert!(result.local_deltas.is_empty());
        assert!(result.inner_transactions.is_empty());
        assert!(result.logs.is_empty());
    }

    /// Issue #1135: a ClearState program's runtime error must still carry
    /// structured pc/group-index/app-index/eval-states diagnostics on
    /// `AvmResult::error_detail`, even though (unlike an approval program)
    /// go-algorand swallows the failure and never fails the outer
    /// transaction for it -- the structured detail exists for callers that
    /// want failure visibility (e.g. a future exec-trace/simulate surface),
    /// independent of whether the txn itself fails.
    #[test]
    fn test_clear_state_program_error_carries_structured_detail() {
        let raw = prog(6, &[0x80, 0x02, b'h', b'i', 0xb0, 0x00]);
        let mut ctx = LoggingContext::default();

        let result = run_clear_state_program(&raw, &mut ctx, &ConsensusParams::default());
        assert!(!result.approved);
        let detail = result
            .error_detail
            .expect("ClearState runtime error must carry structured detail");
        assert!(detail.pc > 0);
        assert_eq!(detail.group_index, 0);
        assert_eq!(detail.app_index, Some(ctx.current_app_id()));
    }

    #[test]
    fn test_clear_state_program_with_tracer_error_returns_empty() {
        let raw = prog(6, &[0x80, 0x02, b'h', b'i', 0xb0, 0x00]);
        let mut ctx = LoggingContext::default();
        let mut tracer = crate::tracer::NullTracer;

        let result = run_clear_state_program_with_tracer_pooled(
            &raw,
            &mut ctx,
            &ConsensusParams::default(),
            &mut tracer,
            None,
        );
        assert!(!result.approved);
        assert!(result.error.is_some());
        assert!(result.global_delta.is_empty());
        assert!(result.logs.is_empty());
    }

    #[test]
    fn test_clear_state_program_parse_error_returns_empty() {
        // Empty program bytes -- parse failure returns empty result
        let result = run_clear_state_program(&[], &mut NullContext, &ConsensusParams::default());
        assert!(!result.approved);
    }

    #[test]
    fn test_clear_state_does_not_consume_group_budget() {
        // Verify that clear-state runs with its own isolated budget and
        // does not draw from GroupBudget.
        let raw = prog(2, &[0x20, 0x01, 0x01, 0x22, 0x43]);
        let budget = GroupBudget::new(1);
        let before = budget.remaining();

        // run_clear_state_program doesn't even take a GroupBudget --
        // this is enforced by the function signature. Just verify the
        // budget we created is untouched.
        let mut ctx = NullContext;
        let result = run_clear_state_program(&raw, &mut ctx, &ConsensusParams::default());
        assert!(result.approved);
        assert_eq!(budget.remaining(), before);
    }

    // -----------------------------------------------------------------------
    // run_logicsig_program tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_logicsig_program_approves() {
        // intcblock [1], intc_0, return  =>  approves (top of stack is 1)
        let raw = prog(2, &[0x20, 0x01, 0x01, 0x22, 0x43]);
        let mut ctx = NullContext;
        let mut budget = GroupBudget::for_logicsig(1);

        let pass = run_logicsig_program(&raw, &mut ctx, &mut budget).unwrap();
        assert!(pass);
    }

    #[test]
    fn test_logicsig_program_rejects() {
        // intcblock [0], intc_0, return  =>  rejects (top of stack is 0)
        let raw = prog(2, &[0x20, 0x01, 0x00, 0x22, 0x43]);
        let mut ctx = NullContext;
        let mut budget = GroupBudget::for_logicsig(1);

        let pass = run_logicsig_program(&raw, &mut ctx, &mut budget).unwrap();
        assert!(!pass);
    }

    #[test]
    fn test_logicsig_program_runtime_error() {
        // err opcode (0x00) triggers a runtime error
        let raw = prog(1, &[0x00]);
        let mut ctx = NullContext;
        let mut budget = GroupBudget::for_logicsig(1);

        let result = run_logicsig_program(&raw, &mut ctx, &mut budget);
        assert!(result.is_err());
    }

    #[test]
    fn test_logicsig_program_parse_error() {
        // Empty program bytes should fail to parse
        let result = run_logicsig_program(&[], &mut NullContext, &mut GroupBudget::for_logicsig(1));
        assert!(result.is_err());
    }

    #[test]
    fn test_logicsig_program_consumes_budget() {
        // intcblock [1], intc_0, return  -- 3 opcodes each costing 1
        let raw = prog(2, &[0x20, 0x01, 0x01, 0x22, 0x43]);
        let mut ctx = NullContext;
        let mut budget = GroupBudget::for_logicsig(1);
        let before = budget.remaining();

        let pass = run_logicsig_program(&raw, &mut ctx, &mut budget).unwrap();
        assert!(pass);

        let after = budget.remaining();
        assert!(
            after < before,
            "budget should decrease: before={before}, after={after}"
        );
        assert_eq!(before - after, 3);
    }

    #[test]
    fn test_logicsig_program_empty_stack_errors() {
        // A program with version byte only (no instructions) -- the stack
        // is empty at the implicit end. go-algorand's implicit-end check
        // requires exactly one leftover item ("stack len is %d instead of
        // 1"), so this is a hard error, not merely `pass = false` --
        // see TestStackLeftover (data/transactions/logic/eval_test.go).
        let raw = prog(1, &[]);
        let mut ctx = NullContext;
        let mut budget = GroupBudget::for_logicsig(1);

        let result = run_logicsig_program(&raw, &mut ctx, &mut budget);
        assert!(result.is_err());
    }

    #[test]
    fn test_logicsig_budget_pooled_across_group() {
        // With group_size=2, the pooled budget should be 2 * LOGICSIG_BUDGET.
        let mut budget = GroupBudget::for_logicsig(2);
        assert_eq!(budget.remaining(), 2 * LOGICSIG_BUDGET);

        // Run a small program and verify budget is deducted from the pool.
        let raw = prog(2, &[0x20, 0x01, 0x01, 0x22, 0x43]);
        let mut ctx = NullContext;
        let pass = run_logicsig_program(&raw, &mut ctx, &mut budget).unwrap();
        assert!(pass);
        assert_eq!(budget.remaining(), 2 * LOGICSIG_BUDGET - 3);
    }
}
