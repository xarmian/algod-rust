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

//! Simulation tracer implementing `algo_avm::tracer::EvalTracer`.
//!
//! Captures opcode-level execution details (stack changes, scratch changes)
//! according to an [`ExecTraceConfig`] and accumulates them into
//! [`TransactionTrace`] structures for the simulation result.

use algo_avm::machine::AvmValue;
use algo_avm::Explained;

use algo_avm::tracer::{AppStateOp, AppStateType, EvalTracer, ProgramType};
use algo_types::{Address, TealValue};

use super::trace::{
    AvmValueTrace, ExecTraceConfig, InitialStatesAccumulator, OpcodeTraceUnit, ProgramTrace,
    StateChange, StateChangeKind, StateChangeOp, TransactionTrace,
};

/// Tracks the "transaction path" (go-algorand's `TxnPath`) pointing at the
/// currently-executing inner transaction, relative to the top-level
/// transaction this tracer instance was created for.
///
/// A direct Rust port of go-algorand's `cursorEvalTracer`
/// (`ledger/simulation/tracer.go`), which maintains this same push-on-enter/
/// pop-on-return bookkeeping across `BeforeTxnGroup`/`BeforeTxn`/`AfterTxn`/
/// `AfterTxnGroup`. One structural difference: go's tracer is shared across
/// the *whole* top-level group and its `BeforeTxnGroup`/`BeforeTxn` hooks
/// fire for the top-level transaction too, so `absolutePath()` returns a
/// fully-absolute path (top-level index included). algod-rust creates one
/// `SimulationTracer` per top-level transaction, and `before_txn_group`/
/// `before_txn` only ever fire for *inner* transaction groups (see
/// `avm_context.rs`) — so this cursor is seeded with one synthetic opening
/// frame (equivalent to go's state immediately after the top-level
/// `BeforeTxnGroup`+`BeforeTxn`) purely to host the sibling-accumulator slot
/// that later inner-group closures need (`AfterTxnGroup`'s
/// `previous_inner_txns[top-1]` bump). `relative_path()` then strips that
/// synthetic leading element, leaving a path relative to the top-level
/// transaction; the caller (the simulation loop in `mod.rs`) prepends the
/// real top-level index.
// Deliberately no `Default` impl: an empty cursor (no seeded base frame)
// would break the accumulator invariant `relative_path` relies on — always
// construct via `new()`.
#[derive(Debug)]
struct TxnCursor {
    /// Mirrors go's `relativeCursor`. Seeded with one entry (`0`) standing in
    /// for the top-level transaction's own (never-materialized) frame.
    relative_cursor: Vec<i64>,
    /// Mirrors go's `previousInnerTxns`. Seeded with one entry (`0`) so the
    /// first real inner-group closure has a slot to accumulate into.
    previous_inner_txns: Vec<i64>,
}

impl TxnCursor {
    fn new() -> Self {
        TxnCursor {
            relative_cursor: vec![0],
            previous_inner_txns: vec![0],
        }
    }

    fn before_txn_group(&mut self) {
        self.relative_cursor.push(-1); // will go to 0 in before_txn
    }

    fn before_txn(&mut self) {
        let top = self.relative_cursor.len() - 1;
        self.relative_cursor[top] += 1;
        self.previous_inner_txns.push(0);
    }

    fn after_txn(&mut self) {
        self.previous_inner_txns.pop();
    }

    fn after_txn_group(&mut self) {
        let top = self.relative_cursor.len() - 1;
        if !self.previous_inner_txns.is_empty() {
            let last = self.previous_inner_txns.len() - 1;
            self.previous_inner_txns[last] += self.relative_cursor[top] + 1;
        }
        self.relative_cursor.pop();
    }

    /// The full path, including the synthetic leading element standing in
    /// for the top-level transaction's own frame (always index 0 relative to
    /// itself).
    fn absolute_path(&self) -> Vec<i64> {
        let mut path = Vec::with_capacity(self.relative_cursor.len());
        for (i, &relative_group_index) in self.relative_cursor.iter().enumerate() {
            let mut absolute_index = relative_group_index;
            if i > 0 {
                absolute_index += self.previous_inner_txns[i - 1];
            }
            path.push(absolute_index);
        }
        path
    }

    /// The path relative to the top-level transaction (the synthetic leading
    /// element stripped off), ready to be appended after the real top-level
    /// index. Returns `None` if any component is negative — which can only
    /// happen if `after_txn_group` fires without a matching `before_txn`
    /// having run first (a pre-existing structural gap in a couple of
    /// early-fee-check error paths in `avm_context.rs`, unrelated to this
    /// path-tracking fix); callers fall back to the top-level-only path in
    /// that case, matching pre-fix behavior.
    fn relative_path(&self) -> Option<Vec<usize>> {
        let absolute = self.absolute_path();
        let mut out = Vec::with_capacity(absolute.len().saturating_sub(1));
        for &v in &absolute[1..] {
            if v < 0 {
                return None;
            }
            out.push(v as usize);
        }
        Some(out)
    }
}

/// Converts an AVM machine value to a trace-friendly representation.
fn to_trace_value(v: &AvmValue) -> AvmValueTrace {
    match v {
        AvmValue::Uint64(n) => AvmValueTrace::Uint64(*n),
        AvmValue::Bytes(b) => AvmValueTrace::Bytes(b.clone()),
    }
}

/// Converts a ledger [`TealValue`] to a trace-friendly representation.
fn teal_to_trace_value(v: &TealValue) -> AvmValueTrace {
    match v {
        TealValue::Uint(n) => AvmValueTrace::Uint64(*n),
        TealValue::Bytes(b) => AvmValueTrace::Bytes(b.clone()),
    }
}

/// State tracked during a single program's execution.
struct ProgramTraceState {
    /// The type of program being traced.
    program_type: ProgramType,
    /// SHA-512/256 hash of the program bytes being executed.
    program_hash: [u8; 32],
    /// Accumulated opcode trace entries.
    trace: ProgramTrace,
    /// How many values the current opcode leaves on the stack below those it
    /// adds.
    kept: usize,
    /// The scratch slot that the current opcode stores to.
    slot: Option<usize>,
}

/// A tracer that captures execution details for the simulation endpoint.
///
/// Implements [`EvalTracer`] and accumulates trace data into a
/// [`TransactionTrace`]. The tracer is designed to be used for a single
/// transaction; create a new instance for each transaction in the group.
///
/// The [`ExecTraceConfig`] controls which details are captured:
/// - `enable`: must be `true` for any tracing to occur.
/// - `stack`: capture stack additions and pop counts per opcode.
/// - `scratch`: capture scratch space changes per opcode.
/// - `state`: capture initial application state and per-opcode global/local/box
///   state-changes.
pub struct SimulationTracer {
    /// Configuration controlling what to capture.
    config: ExecTraceConfig,
    /// Current program execution state (set between before_program/after_program).
    current_program: Option<ProgramTraceState>,
    /// The accumulated transaction trace being built.
    transaction_trace: TransactionTrace,
    /// Path from root to the current active TransactionTrace.
    /// Empty = operating on the root `transaction_trace`.
    /// Each element is an index into `inner_traces` at that depth level.
    trace_path: Vec<usize>,
    /// Saved program states when descending into inner transactions.
    /// When `before_txn` is called, the current program state is pushed here
    /// so it can be restored after the inner transaction completes.
    program_state_stack: Vec<Option<ProgramTraceState>>,
    /// Initial application state captured for this transaction (populated only
    /// when `config.state` is set). The simulation engine drains this after
    /// each transaction and merges it into the simulation-level snapshot.
    initial_states: InitialStatesAccumulator,
    /// Total app opcode cost consumed by this transaction — the sum of every
    /// approval and clear-state program run under it, including inner app calls
    /// (which invoke `record_program_cost` on this same tracer). Mirrors
    /// go-algorand's per-transaction `AppBudgetConsumed` roll-up
    /// (`tracer.go:504`). Accumulated even when opcode tracing is disabled,
    /// since per-transaction budget is a standard simulate response field.
    app_cost_consumed: u64,
    /// Number of inner transaction groups submitted under this transaction
    /// (i.e. `itxn_submit` calls, including from nested inner app calls).
    /// The production `before_txn_group` call site
    /// (`avm_context.rs::submit_inner_group`) only fires for inner groups, so
    /// every call here counts one `MaxAppProgramCost` unit toward the group's
    /// `AppBudgetAdded` — mirroring go-algorand's `BeforeTxnGroup`, which adds
    /// `ep.Proto.MaxAppProgramCost` whenever `ep.GetCaller() != nil`
    /// (`tracer.go:156`). Accumulated even when opcode tracing is disabled,
    /// since group budget is a standard simulate response field.
    inner_txn_group_count: u64,
    /// Path/cursor tracking the currently-executing inner transaction,
    /// relative to the top-level transaction (issue #972). Updated
    /// unconditionally (not gated on `config.is_enabled()`) — `failed_at` is
    /// a standard simulate response field, not a trace-capture detail.
    cursor: TxnCursor,
    /// The relative path (see `TxnCursor::relative_path`) to the first
    /// transaction — top-level or nested inner — that failed under this
    /// top-level transaction. `None` until the first failure; mirrors
    /// go-algorand's `evalTracer.handleError`, which only ever sets
    /// `failedAt` once (`tracer.go:114`).
    failed_at: Option<Vec<usize>>,
}

impl SimulationTracer {
    /// Create a new simulation tracer with the given configuration.
    pub fn new(config: ExecTraceConfig) -> Self {
        SimulationTracer {
            config,
            current_program: None,
            transaction_trace: TransactionTrace::default(),
            trace_path: Vec::new(),
            program_state_stack: Vec::new(),
            initial_states: InitialStatesAccumulator::default(),
            app_cost_consumed: 0,
            inner_txn_group_count: 0,
            cursor: TxnCursor::new(),
            failed_at: None,
        }
    }

    /// Total app opcode cost consumed by this transaction (approval +
    /// clear-state programs, including inner app calls). This is the
    /// per-transaction `AppBudgetConsumed` figure for the simulate response.
    pub fn app_budget_consumed(&self) -> u64 {
        self.app_cost_consumed
    }

    /// Number of inner transaction groups submitted under this transaction
    /// (including nested inner app calls). Each unit contributes one
    /// `MaxAppProgramCost` to the group's `AppBudgetAdded` figure.
    pub fn inner_txn_group_count(&self) -> u64 {
        self.inner_txn_group_count
    }

    /// The path (relative to this tracer's top-level transaction) to the
    /// first inner transaction that failed while this top-level transaction
    /// was executing, if any (issue #972). Empty when the top-level
    /// transaction's own execution failed directly (no inner descent).
    /// `None` only in the rare case a group-level failure fired without a
    /// matching `before_txn` (see `TxnCursor::relative_path`); callers
    /// should fall back to the top-level-only path then.
    pub fn failed_at(&self) -> Option<&[usize]> {
        self.failed_at.as_deref()
    }

    /// Take the initial-state snapshot captured during this transaction,
    /// leaving an empty accumulator behind. Called by the simulation engine
    /// before consuming the tracer for its execution trace.
    pub fn take_initial_states(&mut self) -> InitialStatesAccumulator {
        std::mem::take(&mut self.initial_states)
    }

    /// Goes on from the initial states of the transactions before in the group.
    pub fn with_initial_states(mut self, states: InitialStatesAccumulator) -> Self {
        self.initial_states = states;
        self
    }

    /// Consume the tracer and return the accumulated transaction trace.
    ///
    /// Returns `None` if tracing was not enabled.
    pub fn into_transaction_trace(self) -> Option<TransactionTrace> {
        if self.config.is_enabled() {
            Some(self.transaction_trace)
        } else {
            None
        }
    }

    /// Get a reference to the trace config.
    pub fn config(&self) -> &ExecTraceConfig {
        &self.config
    }

    /// Get a mutable reference to the currently active `TransactionTrace`.
    /// When `trace_path` is empty, returns the root trace.
    /// When `trace_path` has entries, follows the path through `inner_traces`.
    fn current_trace_mut(&mut self) -> &mut TransactionTrace {
        let mut trace = &mut self.transaction_trace;
        for &idx in &self.trace_path {
            trace = &mut trace.inner_traces[idx];
        }
        trace
    }
}

impl EvalTracer for SimulationTracer {
    fn before_txn_group(&mut self, _group_size: usize, app_calls: usize) {
        // The only production call site (avm_context.rs, inner-txn
        // submission) fires this exclusively for inner groups. go-algorand
        // v5.1.0-beta (#6708) reports one MaxAppProgramCost grant for each
        // app call in the inner group, not one per group: a group of
        // payments adds nothing. See `inner_txn_group_count`. Counted
        // unconditionally (not gated on `config.is_enabled()`), matching
        // `app_cost_consumed`: group budget is a standard simulate response
        // field, not a trace-capture detail.
        self.inner_txn_group_count += app_calls as u64;
        self.cursor.before_txn_group();
    }

    fn before_program(&mut self, program_type: ProgramType, program_hash: [u8; 32]) {
        if !self.config.is_enabled() {
            return;
        }

        self.current_program = Some(ProgramTraceState {
            program_type,
            program_hash,
            trace: ProgramTrace::default(),
            kept: 0,
            slot: None,
        });
    }

    fn after_program(&mut self, _program_type: ProgramType, pass: bool, error: Option<&str>) {
        if !self.config.is_enabled() {
            return;
        }

        if let Some(state) = self.current_program.take() {
            let trace = self.current_trace_mut();
            match state.program_type {
                ProgramType::Approval => {
                    trace.approval_program_trace = Some(state.trace);
                    trace.approval_program_hash = Some(state.program_hash);
                }
                ProgramType::ClearState => {
                    trace.clear_state_program_trace = Some(state.trace);
                    trace.clear_state_program_hash = Some(state.program_hash);
                    // A clear-state program that rejected or errored has its
                    // persistent state changes rolled back, but the txn itself
                    // still succeeds (go-algorand `tracer.go:506-513`). Record
                    // the rollback and, when it was an execution error, the
                    // error message.
                    if !pass || error.is_some() {
                        trace.clear_state_rollback = true;
                        if let Some(msg) = error {
                            trace.clear_state_rollback_error = Some(msg.to_string());
                        }
                    }
                }
                ProgramType::LogicSig => {
                    trace.logicsig_trace = Some(state.trace);
                    trace.logicsig_hash = Some(state.program_hash);
                }
            }
        }
    }

    fn before_txn(&mut self, _group_index: usize) {
        // Cursor bookkeeping (issue #972) happens unconditionally, matching
        // `inner_txn_group_count`/`app_cost_consumed`: `failed_at` is a
        // standard simulate response field, not a trace-capture detail.
        self.cursor.before_txn();

        if !self.config.is_enabled() {
            return;
        }
        // Push a new TransactionTrace onto the current trace's inner_traces
        // and record its index.
        let idx = {
            let current = self.current_trace_mut();
            current.inner_traces.push(TransactionTrace::default());
            current.inner_traces.len() - 1
        };
        // The opcode that spawns it is the last of the program so far.
        let spawning = self.current_program.as_mut();
        if let Some(unit) = spawning.and_then(|p| p.trace.opcodes.last_mut()) {
            unit.spawned_inners.push(idx);
        }
        // Save the current program state (the outer program is mid-execution)
        // and descend into the inner trace.
        self.program_state_stack.push(self.current_program.take());
        self.trace_path.push(idx);
    }

    fn after_txn(&mut self, _group_index: usize, error: Option<&str>) {
        // Capture `failed_at` (issue #972) using the cursor's *current*
        // state — i.e. still including this transaction's own frame — before
        // popping it, so the path points at the actual failing transaction.
        // Mirrors go-algorand's `evalTracer.AfterTxn`, which calls
        // `handleError` before `cursorEvalTracer.AfterTxn` (`tracer.go:250-
        // 251,267`). Only the *first* failure is recorded (`handleError`'s
        // nil-check), since later, outer `AfterTxn`/`AfterTxnGroup` calls see
        // the same error as it propagates back up.
        if error.is_some() && self.failed_at.is_none() {
            self.failed_at = self.cursor.relative_path();
        }
        self.cursor.after_txn();

        if !self.config.is_enabled() {
            return;
        }
        // Pop back to the parent trace.
        self.trace_path.pop();
        // Restore the saved program state.
        self.current_program = self.program_state_stack.pop().flatten();
    }

    fn after_txn_group(&mut self, error: Option<&str>) {
        // See `after_txn`: capture before popping, first-failure-only.
        // Handles group-level failures not attributable to one specific
        // member's `AfterTxn` (e.g. the whole inner group rejected as
        // malformed) — mirrors go's `evalTracer.AfterTxnGroup`
        // (`tracer.go:181-183`).
        if error.is_some() && self.failed_at.is_none() {
            self.failed_at = self.cursor.relative_path();
        }
        self.cursor.after_txn_group();
    }

    fn before_opcode(&mut self, pc: usize, _opcode: u8, explained: Explained) {
        let Some(program) = self.current_program.as_mut() else {
            return;
        };
        let mut unit = OpcodeTraceUnit {
            pc,
            ..Default::default()
        };
        if self.config.stack {
            unit.stack_pop_count = explained.pops;
        }
        if let Some(access) = explained.state {
            self.initial_states.record(&access);
            let op = match access.op {
                AppStateOp::Read => None,
                AppStateOp::Write => Some(StateChangeOp::Write),
                AppStateOp::Delete => Some(StateChangeOp::Delete),
            };
            unit.state_changes.extend(op.map(|op| StateChange {
                kind: match access.state {
                    AppStateType::Global => StateChangeKind::GlobalState,
                    AppStateType::Local => StateChangeKind::LocalState,
                    AppStateType::Box => StateChangeKind::BoxState,
                },
                op,
                app_id: access.app_id,
                key: access.key,
                new_value: None,
                account: access.account.map(Address),
            }));
        }
        program.kept = explained.kept;
        program.slot = explained.slot;
        program.trace.opcodes.push(unit);
    }

    fn wants_app_state(&self) -> bool {
        self.config.state
    }

    fn app_state_written(&mut self, value: Option<TealValue>) {
        let program = self.current_program.as_mut();
        let unit = program.and_then(|p| p.trace.opcodes.last_mut());
        if let Some(change) = unit.and_then(|u| u.state_changes.last_mut()) {
            change.new_value = value.as_ref().map(teal_to_trace_value);
        }
    }

    fn after_opcode(
        &mut self,
        _pc: usize,
        _opcode: u8,
        stack: &[AvmValue],
        scratch: &[AvmValue],
        error: Option<&str>,
    ) {
        let Some(program) = self.current_program.as_mut() else {
            return;
        };
        let (Some(unit), None) = (program.trace.opcodes.last_mut(), error) else {
            return;
        };
        if self.config.stack {
            let added = stack.iter().skip(program.kept);
            unit.stack_additions = added.map(to_trace_value).collect();
        }
        if self.config.scratch {
            let slot = program.slot;
            unit.scratch_changes
                .extend(slot.map(|slot| (slot, to_trace_value(&scratch[slot]))));
        }
    }

    fn record_created_app(&mut self, app_id: u64) {
        if self.config.state {
            self.initial_states.mark_created_app(app_id);
        }
    }

    fn record_program_cost(&mut self, program_type: ProgramType, cost: u64) {
        // Roll approval + clear-state program costs (including inner app calls,
        // which call this on the same tracer) into the transaction's app budget
        // consumed — go-algorand `tracer.go:504`. LogicSig cost is measured
        // separately during signature verification in `Simulator::check()`, so
        // it is not accumulated here. Not gated on trace config: per-transaction
        // budget is always reported.
        match program_type {
            ProgramType::Approval | ProgramType::ClearState => {
                self.app_cost_consumed = self.app_cost_consumed.saturating_add(cost);
            }
            ProgramType::LogicSig => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_simulation_tracer_disabled() {
        let config = ExecTraceConfig::default();
        let mut tracer = SimulationTracer::new(config);

        tracer.before_program(ProgramType::Approval, [0u8; 32]);
        tracer.before_opcode(1, 0x81, Explained::default());
        tracer.after_opcode(1, 0x81, &[AvmValue::Uint64(1)], &[], None);
        tracer.after_program(ProgramType::Approval, true, None);

        let trace = tracer.into_transaction_trace();
        assert!(trace.is_none());
    }

    #[test]
    fn test_simulation_tracer_enabled_captures_opcodes() {
        let config = ExecTraceConfig {
            enable: true,
            stack: false,
            scratch: false,
            state: false,
        };
        let mut tracer = SimulationTracer::new(config);

        tracer.before_program(ProgramType::Approval, [0u8; 32]);
        tracer.before_opcode(1, 0x81, Explained::default());
        tracer.after_opcode(1, 0x81, &[AvmValue::Uint64(1)], &[], None);
        tracer.before_opcode(3, 0x43, Explained::default());
        tracer.after_opcode(3, 0x43, &[AvmValue::Uint64(1)], &[], None);
        tracer.after_program(ProgramType::Approval, true, None);

        let trace = tracer.into_transaction_trace().unwrap();
        let approval = trace.approval_program_trace.unwrap();
        assert_eq!(approval.opcodes.len(), 2);
        // Byte offsets with the version header: `pushint 1` at 1, `return` at 3.
        assert_eq!(approval.opcodes[0].pc, 1);
        assert_eq!(approval.opcodes[1].pc, 3);
    }

    #[test]
    fn test_simulation_tracer_logicsig() {
        let config = ExecTraceConfig {
            enable: true,
            stack: false,
            scratch: false,
            state: false,
        };
        let mut tracer = SimulationTracer::new(config);

        tracer.before_program(ProgramType::LogicSig, [0u8; 32]);
        tracer.before_opcode(1, 0x81, Explained::default());
        tracer.after_opcode(1, 0x81, &[AvmValue::Uint64(1)], &[], None);
        tracer.after_program(ProgramType::LogicSig, true, None);

        let trace = tracer.into_transaction_trace().unwrap();
        assert!(trace.logicsig_trace.is_some());
        assert!(trace.approval_program_trace.is_none());
    }

    #[test]
    fn test_simulation_tracer_inner_txn_traces() {
        let config = ExecTraceConfig {
            enable: true,
            stack: false,
            scratch: false,
            state: false,
        };
        let mut tracer = SimulationTracer::new(config);

        // Top-level approval program begins
        tracer.before_program(ProgramType::Approval, [0u8; 32]);
        tracer.before_opcode(1, 0x81, Explained::default());
        tracer.after_opcode(1, 0x81, &[AvmValue::Uint64(1)], &[], None);

        // Inner transaction group (simulating itxn_submit hook calls)
        tracer.before_txn_group(1, 1);
        tracer.before_txn(0);

        // Inner program executes
        tracer.before_program(ProgramType::Approval, [0u8; 32]);
        tracer.before_opcode(1, 0x81, Explained::default());
        tracer.after_opcode(1, 0x81, &[AvmValue::Uint64(1)], &[], None);
        tracer.after_program(ProgramType::Approval, true, None);

        tracer.after_txn(0, None);
        tracer.after_txn_group(None);

        // Continue top-level program
        tracer.before_opcode(3, 0x43, Explained::default());
        tracer.after_opcode(3, 0x43, &[AvmValue::Uint64(1)], &[], None);
        tracer.after_program(ProgramType::Approval, true, None);

        let trace = tracer.into_transaction_trace().unwrap();

        // Top-level approval trace should have 2 opcodes
        let approval = trace.approval_program_trace.unwrap();
        assert_eq!(approval.opcodes.len(), 2);

        // Should have one inner trace
        assert_eq!(trace.inner_traces.len(), 1);
        let inner = &trace.inner_traces[0];
        let inner_approval = inner.approval_program_trace.as_ref().unwrap();
        assert_eq!(inner_approval.opcodes.len(), 1);
    }

    #[test]
    fn test_simulation_tracer_nested_inner_txns() {
        let config = ExecTraceConfig {
            enable: true,
            stack: false,
            scratch: false,
            state: false,
        };
        let mut tracer = SimulationTracer::new(config);

        // Top-level program
        tracer.before_program(ProgramType::Approval, [0u8; 32]);
        tracer.before_opcode(1, 0x81, Explained::default());
        tracer.after_opcode(1, 0x81, &[AvmValue::Uint64(1)], &[], None);

        // First inner txn
        tracer.before_txn_group(1, 1);
        tracer.before_txn(0);

        tracer.before_program(ProgramType::Approval, [0u8; 32]);
        tracer.before_opcode(1, 0x81, Explained::default());
        tracer.after_opcode(1, 0x81, &[AvmValue::Uint64(1)], &[], None);

        // Nested inner txn (depth 2)
        tracer.before_txn_group(1, 1);
        tracer.before_txn(0);

        tracer.before_program(ProgramType::Approval, [0u8; 32]);
        tracer.before_opcode(1, 0x81, Explained::default());
        tracer.after_opcode(1, 0x81, &[AvmValue::Uint64(1)], &[], None);
        tracer.after_program(ProgramType::Approval, true, None);

        tracer.after_txn(0, None);
        tracer.after_txn_group(None);

        // Continue first inner program
        tracer.before_opcode(3, 0x43, Explained::default());
        tracer.after_opcode(3, 0x43, &[AvmValue::Uint64(1)], &[], None);
        tracer.after_program(ProgramType::Approval, true, None);

        tracer.after_txn(0, None);
        tracer.after_txn_group(None);

        // Continue top-level
        tracer.before_opcode(3, 0x43, Explained::default());
        tracer.after_opcode(3, 0x43, &[AvmValue::Uint64(1)], &[], None);
        tracer.after_program(ProgramType::Approval, true, None);

        let trace = tracer.into_transaction_trace().unwrap();

        // Top-level: 2 opcodes, 1 inner
        assert_eq!(
            trace.approval_program_trace.as_ref().unwrap().opcodes.len(),
            2
        );
        assert_eq!(trace.inner_traces.len(), 1);

        // First inner: 2 opcodes, 1 nested inner
        let inner = &trace.inner_traces[0];
        assert_eq!(
            inner.approval_program_trace.as_ref().unwrap().opcodes.len(),
            2
        );
        assert_eq!(inner.inner_traces.len(), 1);

        // Nested inner: 1 opcode, no further inners
        let nested = &inner.inner_traces[0];
        assert_eq!(
            nested
                .approval_program_trace
                .as_ref()
                .unwrap()
                .opcodes
                .len(),
            1
        );
        assert_eq!(nested.inner_traces.len(), 0);
    }

    #[test]
    fn test_simulation_tracer_multiple_sibling_inner_txns() {
        let config = ExecTraceConfig {
            enable: true,
            stack: false,
            scratch: false,
            state: false,
        };
        let mut tracer = SimulationTracer::new(config);

        tracer.before_program(ProgramType::Approval, [0u8; 32]);
        tracer.before_opcode(1, 0x81, Explained::default());
        tracer.after_opcode(1, 0x81, &[AvmValue::Uint64(1)], &[], None);

        // Inner txn group with 2 siblings
        tracer.before_txn_group(2, 2);

        // Sibling 1
        tracer.before_txn(0);
        tracer.before_program(ProgramType::Approval, [0u8; 32]);
        tracer.before_opcode(1, 0x81, Explained::default());
        tracer.after_opcode(1, 0x81, &[AvmValue::Uint64(1)], &[], None);
        tracer.after_program(ProgramType::Approval, true, None);
        tracer.after_txn(0, None);

        // Sibling 2
        tracer.before_txn(1);
        tracer.before_program(ProgramType::Approval, [0u8; 32]);
        tracer.before_opcode(1, 0x81, Explained::default());
        tracer.after_opcode(1, 0x81, &[AvmValue::Uint64(2)], &[], None);
        tracer.after_program(ProgramType::Approval, true, None);
        tracer.after_txn(1, None);

        tracer.after_txn_group(None);

        tracer.before_opcode(3, 0x43, Explained::default());
        tracer.after_opcode(3, 0x43, &[AvmValue::Uint64(1)], &[], None);
        tracer.after_program(ProgramType::Approval, true, None);

        let trace = tracer.into_transaction_trace().unwrap();

        assert_eq!(trace.inner_traces.len(), 2);
        assert!(trace.inner_traces[0].approval_program_trace.is_some());
        assert!(trace.inner_traces[1].approval_program_trace.is_some());
    }

    /// When an opcode spawns inner transactions, its trace unit records the
    /// indices of those inners (go-algorand `OpcodeTraceUnit.SpawnedInners`).
    /// The inners spawn *during* the opcode (between `before_opcode` and
    /// `after_opcode`), and the indices must land on that opcode's unit.
    #[test]
    fn test_simulation_tracer_spawned_inners_recorded() {
        let config = ExecTraceConfig {
            enable: true,
            ..Default::default()
        };
        let mut tracer = SimulationTracer::new(config);

        tracer.before_program(ProgramType::Approval, [0u8; 32]);
        // Opcode 0: a plain push (no inners).
        tracer.before_opcode(1, 0x81, Explained::default());
        tracer.after_opcode(1, 0x81, &[AvmValue::Uint64(1)], &[], None);

        // Opcode 1: itxn_submit. Two inners spawn during its execution.
        tracer.before_opcode(1, 0xb6, Explained::default());
        tracer.before_txn_group(2, 2);
        tracer.before_txn(0);
        tracer.before_program(ProgramType::Approval, [0u8; 32]);
        tracer.before_opcode(1, 0x81, Explained::default());
        tracer.after_opcode(1, 0x81, &[AvmValue::Uint64(1)], &[], None);
        tracer.after_program(ProgramType::Approval, true, None);
        tracer.after_txn(0, None);
        tracer.before_txn(1);
        tracer.before_program(ProgramType::Approval, [0u8; 32]);
        tracer.before_opcode(1, 0x81, Explained::default());
        tracer.after_opcode(1, 0x81, &[AvmValue::Uint64(2)], &[], None);
        tracer.after_program(ProgramType::Approval, true, None);
        tracer.after_txn(1, None);
        tracer.after_txn_group(None);
        // itxn_submit completes — its unit is flushed here with the inners.
        tracer.after_opcode(1, 0xb6, &[], &[], None);

        tracer.after_program(ProgramType::Approval, true, None);

        let trace = tracer.into_transaction_trace().unwrap();
        let approval = trace.approval_program_trace.unwrap();
        assert_eq!(approval.opcodes.len(), 2);
        // The push opcode spawned nothing.
        assert!(approval.opcodes[0].spawned_inners.is_empty());
        // itxn_submit spawned inner traces 0 and 1.
        assert_eq!(approval.opcodes[1].spawned_inners, vec![0, 1]);
        assert_eq!(trace.inner_traces.len(), 2);
    }

    /// A failing clear-state program sets `clear_state_rollback` and, when the
    /// failure is an execution error, `clear_state_rollback_error`
    /// (go-algorand `tracer.go:506-513`).
    #[test]
    fn test_simulation_tracer_clear_state_rollback_on_error() {
        let config = ExecTraceConfig {
            enable: true,
            ..Default::default()
        };
        let mut tracer = SimulationTracer::new(config);

        tracer.before_program(ProgramType::ClearState, [7u8; 32]);
        tracer.before_opcode(1, 0x81, Explained::default());
        tracer.after_opcode(1, 0x81, &[AvmValue::Uint64(0)], &[], None);
        tracer.after_program(
            ProgramType::ClearState,
            false,
            Some("logic eval error: assert failed"),
        );

        let trace = tracer.into_transaction_trace().unwrap();
        assert!(trace.clear_state_program_trace.is_some());
        assert!(trace.clear_state_rollback);
        assert_eq!(
            trace.clear_state_rollback_error.as_deref(),
            Some("logic eval error: assert failed")
        );
    }

    /// A clear-state program that merely rejects (returns 0, no error) still
    /// rolls back, but records no rollback error.
    #[test]
    fn test_simulation_tracer_clear_state_rollback_on_reject_no_error() {
        let config = ExecTraceConfig {
            enable: true,
            ..Default::default()
        };
        let mut tracer = SimulationTracer::new(config);

        tracer.before_program(ProgramType::ClearState, [7u8; 32]);
        tracer.before_opcode(1, 0x81, Explained::default());
        tracer.after_opcode(1, 0x81, &[AvmValue::Uint64(0)], &[], None);
        tracer.after_program(ProgramType::ClearState, false, None);

        let trace = tracer.into_transaction_trace().unwrap();
        assert!(trace.clear_state_rollback);
        assert!(trace.clear_state_rollback_error.is_none());
    }

    /// A clear-state program that passes records no rollback.
    #[test]
    fn test_simulation_tracer_clear_state_no_rollback_on_pass() {
        let config = ExecTraceConfig {
            enable: true,
            ..Default::default()
        };
        let mut tracer = SimulationTracer::new(config);

        tracer.before_program(ProgramType::ClearState, [7u8; 32]);
        tracer.before_opcode(1, 0x81, Explained::default());
        tracer.after_opcode(1, 0x81, &[AvmValue::Uint64(1)], &[], None);
        tracer.after_program(ProgramType::ClearState, true, None);

        let trace = tracer.into_transaction_trace().unwrap();
        assert!(!trace.clear_state_rollback);
        assert!(trace.clear_state_rollback_error.is_none());
    }

    /// go-algorand v5.1.0-beta (#6708): AppBudgetAdded gets one
    /// MaxAppProgramCost grant per app call in an inner group, so an inner
    /// group of payments adds nothing and a group of two app calls adds two.
    #[test]
    fn test_simulation_tracer_inner_group_budget_counts_app_calls() {
        let mut tracer = SimulationTracer::new(ExecTraceConfig::default());
        tracer.before_txn_group(3, 0);
        assert_eq!(tracer.inner_txn_group_count(), 0);
        tracer.before_txn_group(3, 2);
        assert_eq!(tracer.inner_txn_group_count(), 2);
        tracer.before_txn_group(1, 1);
        assert_eq!(tracer.inner_txn_group_count(), 3);
    }
}
