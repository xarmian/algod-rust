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

//! AVM stack machine -- the runtime execution engine.
//!
//! Provides the `AvmMachine` struct that executes parsed AVM programs
//! instruction by instruction, managing the value stack, call stack,
//! scratch space, and cost budget.

use algo_error::AlgoError;

use crate::bytecode::{Immediates, Instruction, Program};
use crate::context::AvmContext;
use crate::opcode::{self, CostKind};
use crate::ops;
use crate::tracer::EvalTracer;

/// The `store i` opcode byte (`ops::stack::op_store`).
const OPCODE_STORE: u8 = 0x35;
/// The `stores` opcode byte (`ops::stack::op_stores`).
const OPCODE_STORES: u8 = 0x3f;

/// Determine which scratch slot (if any) `instr` is about to write, reading
/// only pre-dispatch state (the instruction's own immediate, and the stack
/// as it stands before dispatch mutates it) -- see `step_with_tracer`'s call
/// site (issue #1225).
///
/// Returns `None` for any other opcode, or when the slot cannot be
/// determined from the pre-dispatch state (e.g. `stores` with fewer than two
/// values on the stack, or a non-uint64 index) -- in those cases dispatch
/// itself will error and no write happens, so there is nothing to report.
fn scratch_write_slot(instr: &Instruction, stack: &[AvmValue]) -> Option<usize> {
    match instr.opcode {
        OPCODE_STORE => match instr.immediates {
            Immediates::Uint8(slot) => Some(slot as usize),
            _ => None,
        },
        OPCODE_STORES => {
            // `stores` pops the value first, then the index (see
            // `op_stores`), so before dispatch the index sits directly
            // beneath the value: `stack[len-2]`.
            let idx_val = stack.len().checked_sub(2).map(|i| &stack[i])?;
            match idx_val {
                AvmValue::Uint64(n) => Some(*n as usize),
                // Mirrors `AvmMachine::pop_uint`: any bytes value (empty or
                // not) is not a valid slot index, so `op_stores`'s own
                // `pop_uint()` call will reject it and dispatch will error --
                // this speculative guess is only ever consulted on the `Ok`
                // path (see the `step_with_tracer` call site below), so
                // `None` here is simply discarded on that error path.
                AvmValue::Bytes(_) => None,
            }
        }
        _ => None,
    }
}

/// Maximum stack depth allowed by the AVM.
const MAX_STACK_DEPTH: usize = 1000;

/// Number of scratch space slots.
const SCRATCH_SPACE_SIZE: usize = 256;

/// Maximum call stack depth.
const MAX_CALL_STACK_DEPTH: usize = 256;

/// A value on the AVM stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AvmValue {
    /// Unsigned 64-bit integer.
    Uint64(u64),
    /// Byte string.
    Bytes(Vec<u8>),
}

impl AvmValue {
    /// go's type name of the value (`uint64`, `[]byte`), the one mapping
    /// shared with [`crate::arg_gate::ArgKind::type_name`].
    pub(crate) fn type_name(&self) -> &'static str {
        match self {
            AvmValue::Uint64(_) => crate::arg_gate::UINT64_NAME,
            AvmValue::Bytes(_) => crate::arg_gate::BYTES_NAME,
        }
    }

    /// Returns `true` if the value is "truthy" (nonzero uint64 or non-empty bytes).
    pub fn is_truthy(&self) -> bool {
        match self {
            AvmValue::Uint64(v) => *v != 0,
            AvmValue::Bytes(b) => !b.is_empty(),
        }
    }
}

/// Execution mode for the AVM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecMode {
    /// Running as a LogicSig (stateless signature check).
    LogicSig,
    /// Running as an Application (approval/clear-state program).
    Application,
}

/// A frame on the call stack, pushed by `callsub` and popped by `retsub`.
#[derive(Debug, Clone)]
pub struct CallFrame {
    /// Instruction index to return to (the instruction after the callsub).
    pub return_pc: usize,
    /// Stack depth at the call point (for frame_dig/frame_bury).
    pub frame_pointer: usize,
    /// Whether `proto` was used — triggers stack cleanup in `retsub`.
    pub clear: bool,
    /// Number of arguments declared by `proto`.
    pub args: usize,
    /// Number of return values declared by `proto`.
    pub returns: usize,
}

/// Aggregated opcode coverage statistics.
///
/// Tracks which opcode bytes were executed across one or more program runs.
/// Use [`AvmMachine::opcode_coverage`] to retrieve the current snapshot and
/// [`OpcodeCoverage::merge`] to combine coverage across multiple runs.
#[derive(Debug, Clone)]
pub struct OpcodeCoverage {
    /// One flag per opcode byte (0..255). `true` if that opcode was executed.
    pub hit: [bool; 256],
}

impl Default for OpcodeCoverage {
    fn default() -> Self {
        Self { hit: [false; 256] }
    }
}

impl OpcodeCoverage {
    /// Merge another coverage snapshot into this one (union of hits).
    pub fn merge(&mut self, other: &OpcodeCoverage) {
        for i in 0..256 {
            self.hit[i] |= other.hit[i];
        }
    }

    /// Count of defined opcodes that were hit.
    pub fn hit_count(&self) -> usize {
        opcode::all_opcodes()
            .iter()
            .filter(|(byte, _)| self.hit[*byte as usize])
            .count()
    }

    /// Total number of defined opcodes (denominator).
    pub fn total_defined(&self) -> usize {
        opcode::defined_opcode_count()
    }

    /// Return the list of defined opcodes that were NOT hit.
    pub fn missed_opcodes(&self) -> Vec<(u8, &'static str)> {
        opcode::all_opcodes()
            .into_iter()
            .filter(|(byte, _)| !self.hit[*byte as usize])
            .collect()
    }

    /// Return the list of defined opcodes that were hit.
    pub fn hit_opcodes(&self) -> Vec<(u8, &'static str)> {
        opcode::all_opcodes()
            .into_iter()
            .filter(|(byte, _)| self.hit[*byte as usize])
            .collect()
    }

    /// Coverage ratio as a percentage (0.0 - 100.0).
    pub fn coverage_pct(&self) -> f64 {
        let total = self.total_defined();
        if total == 0 {
            return 0.0;
        }
        (self.hit_count() as f64 / total as f64) * 100.0
    }
}

/// The AVM stack machine.
pub struct AvmMachine {
    /// Value stack.
    pub stack: Vec<AvmValue>,
    /// Call stack for callsub/retsub.
    pub call_stack: Vec<CallFrame>,
    /// Scratch space (256 slots).
    pub scratch: Vec<AvmValue>,
    /// Program counter as an INSTRUCTION INDEX into the decoded program (not
    /// a byte offset). go's `pc` (in an `EvalError` and in the tracer's
    /// `before_opcode` / `after_opcode`) is the byte offset with the version
    /// header: [`AvmMachine::byte_pc`] converts.
    pub pc: usize,
    /// `(opcode byte, sub-opcode)` of the instruction being executed, `None`
    /// outside an instruction (finish and final-stack checks, frame handling):
    /// the opcode's mnemonic for go's per-opcode error texts (`stack underflow
    /// in <op>`, `<op> arg <i> wanted ... but got ...`, `dynamic cost budget
    /// exceeded, executing <op>`) is resolved from it only when an error is
    /// formatted, so execution pays two byte stores per instruction.
    pub(crate) current_instr: Option<(u8, Option<u8>)>,
    /// Cost budget remaining. Shared/pooled across app calls — inner app calls
    /// add to and consume from this, so its delta is not this program's own
    /// cost (use [`AvmMachine::cost`] for that).
    pub budget: i64,
    /// Total opcode cost charged by *this* program's own opcodes, accumulated
    /// independently of the shared `budget`. Mirrors go-algorand's `cx.cost`:
    /// unaffected by inner app calls' budget pooling, so it is the faithful
    /// per-program cost for budget reporting.
    pub cost: u64,
    /// Execution mode.
    pub mode: ExecMode,
    /// Integer constant pool (set by intcblock).
    pub int_constants: Vec<u64>,
    /// Byte constant pool (set by bytecblock).
    pub byte_constants: Vec<Vec<u8>>,
    /// The parsed program being executed. Shared, so that `run` can hold the
    /// instruction being executed by reference while the handlers borrow the
    /// machine mutably: cloning an `Instruction` (its immediates own heap data)
    /// on every step was 26% of a tight loop (issue #2320).
    pub program: std::sync::Arc<Program>,
    /// Program version (convenience, copied from program.version).
    pub version: u8,
    /// Whether execution has finished.
    pub finished: bool,
    /// Final result: true = pass (approve), false = reject.
    pub pass: bool,
    /// Byte offset just past the last instruction (valid branch-to-end target).
    pub(crate) end_of_program_offset: usize,
    /// Tracks which opcode bytes have been executed during this run.
    pub opcode_hits: [bool; 256],
    /// Set by `callsub` when the branch target is a `proto` instruction.
    /// Cleared by `proto` after checking. Mirrors Go's `cx.fromCallsub`.
    pub from_callsub: bool,
    /// Test-only seam: when set, cost-charging resolves opcode specs
    /// against this table instead of the real production `OPCODE_TABLE`.
    /// Lets unit tests pin `step`/`step_with_tracer`'s exact cost-resolution
    /// logic against a private table with a deliberately mismatched
    /// sub-opcode cost (see issue #698) -- the production table has no such
    /// mismatch today (every `app_box_*` sub-opcode and the `0xd4` prefix
    /// stub declare the same `CostKind::Static(1)`), so there is otherwise
    /// no externally observable divergence to regression-test against.
    /// Does not exist in non-test builds; absent from the public API.
    #[cfg(test)]
    cost_table_override: Option<&'static [Option<opcode::OpSpec>; 256]>,
}

impl AvmMachine {
    /// Create a new AVM machine ready to execute the given program.
    ///
    /// `budget` is the initial cost budget (e.g. 700 for LogicSig, 700 per app call).
    pub fn new(program: Program, mode: ExecMode, budget: i64) -> Self {
        let version = program.version;
        let mut scratch = Vec::with_capacity(SCRATCH_SPACE_SIZE);
        for _ in 0..SCRATCH_SPACE_SIZE {
            scratch.push(AvmValue::Uint64(0));
        }
        // Compute end-of-program byte offset (after last instruction + its immediates).
        let end_of_program_offset = if let Some(last) = program.instructions.last() {
            let imm_len = crate::validator::immediate_byte_len(&last.immediates);
            last.offset + 1 + imm_len
        } else {
            0
        };
        AvmMachine {
            stack: Vec::new(),
            call_stack: Vec::new(),
            scratch,
            pc: 0,
            current_instr: None,
            budget,
            cost: 0,
            mode,
            int_constants: Vec::new(),
            byte_constants: Vec::new(),
            version,
            program: std::sync::Arc::new(program),
            finished: false,
            pass: false,
            end_of_program_offset,
            opcode_hits: [false; 256],
            from_callsub: false,
            #[cfg(test)]
            cost_table_override: None,
        }
    }

    /// Resolve the [`opcode::OpSpec`] to use for cost-charging `(opcode_byte,
    /// sub_opcode)`. Always [`opcode::resolve_spec`] (the real production
    /// table) except in test builds where [`Self::cost_table_override`] has
    /// been set.
    fn resolve_cost_spec(
        &self,
        opcode_byte: u8,
        sub_opcode: Option<u8>,
    ) -> Option<&'static opcode::OpSpec> {
        #[cfg(test)]
        if let Some(table) = self.cost_table_override {
            return opcode::resolve_spec_in(table, opcode_byte, sub_opcode);
        }
        opcode::resolve_spec(opcode_byte, sub_opcode)
    }

    /// Mark `instr` as the instruction being executed (see
    /// [`AvmMachine::current_instr`]).
    #[inline]
    fn begin_instruction(&mut self, instr: &Instruction) {
        self.current_instr = Some((instr.opcode, instr.sub_opcode));
    }

    /// The spec of the instruction being executed, if any.
    fn current_spec(&self) -> Option<&'static opcode::OpSpec> {
        let (byte, sub) = self.current_instr?;
        self.resolve_cost_spec(byte, sub)
    }

    /// The current opcode's mnemonic (`""` outside an instruction).
    fn current_op_name(&self) -> &'static str {
        self.current_spec().map_or("", |spec| spec.name)
    }

    /// Whether go's argument gate (`EvalContext.step`) passes: enough values
    /// on the stack and each of the opcode's `proto` argument types matched,
    /// for the opcodes the [`crate::arg_gate`] table lists. The hot path: no
    /// error is built here (see [`AvmMachine::arg_gate_error`]).
    #[inline(always)]
    fn arg_gate_passes(&self, instr: &Instruction) -> bool {
        if instr.sub_opcode.is_some() {
            return true;
        }
        let Some(types) = crate::arg_gate::gate_for(instr.opcode, self.version) else {
            return true;
        };
        let len = self.stack.len();
        let n = types.len();
        if len < n {
            return false;
        }
        // At most five arguments (`ecdsa_verify`): a plain indexed loop on the
        // top of the stack.
        let top = &self.stack[len - n..];
        let mut i = 0;
        while i < n {
            if !crate::arg_gate::accepts(types[i], &top[i]) {
                return false;
            }
            i += 1;
        }
        true
    }

    /// Whether go lets `opcode` run in this machine's mode: the version-dependent
    /// mode sets (`ed25519verify`) and the opcodes the argument gate lists as
    /// application-only, whose mode error precedes their argument gate in a
    /// LogicSig.
    #[inline(always)]
    fn mode_permits(&self, opcode: u8) -> bool {
        crate::arg_gate::mode_allows(opcode, self.version, self.mode)
            && !(self.mode == ExecMode::LogicSig && crate::arg_gate::app_only(opcode))
    }

    /// go's `<op> not allowed in current mode` for the instruction being
    /// executed (`EvalContext.step`).
    #[cold]
    #[inline(never)]
    fn mode_error(&self) -> AlgoError {
        AlgoError::Avm {
            message: format!("{} not allowed in current mode", self.current_op_name()),
        }
    }

    /// go's argument gate failure for `instr` (call only when
    /// [`AvmMachine::arg_gate_passes`] is false): the stack height first, then
    /// the first wrong argument from argument 0 upward, BEFORE the cost is
    /// charged.
    #[cold]
    #[inline(never)]
    fn arg_gate_error(&self, instr: &Instruction) -> AlgoError {
        let types = crate::arg_gate::gate_for(instr.opcode, self.version).unwrap_or(&[]);
        let name = self.current_op_name();
        if self.stack.len() < types.len() {
            return AlgoError::Avm {
                message: format!("stack underflow in {name}"),
            };
        }
        let first = self.stack.len() - types.len();
        for (i, want) in types.iter().enumerate() {
            if crate::arg_gate::accepts(*want, &self.stack[first + i]) {
                continue;
            }
            let got = self.stack[first + i].type_name();
            return AlgoError::Avm {
                message: format!("{name} arg {i} wanted {} but got {got}", want.name()),
            };
        }
        // Unreachable when `arg_gate_passes` is false; a plain error rather
        // than a panic on a path reachable from untrusted programs.
        AlgoError::Avm {
            message: format!("argument gate failed in {name}"),
        }
    }

    /// Execute one instruction and advance the PC.
    ///
    /// `ctx` provides external state access (transaction fields, app state, etc.).
    /// Pure-opcode tests can pass `&mut NullContext`.
    pub fn step(&mut self, ctx: &mut dyn AvmContext) -> Result<(), AlgoError> {
        let program = std::sync::Arc::clone(&self.program);
        let result = self.step_inner(&program, ctx);
        // No instruction is current once it ran (or failed): a pop outside an
        // instruction must not print a stale mnemonic.
        self.current_instr = None;
        result
    }

    fn step_inner(&mut self, program: &Program, ctx: &mut dyn AvmContext) -> Result<(), AlgoError> {
        if self.finished {
            return Err(AlgoError::Avm {
                message: "step called after execution finished".to_string(),
            });
        }

        // If PC is past end of instructions, program finishes.
        if self.pc >= program.instructions.len() {
            return self.finish_implicit();
        }

        let instr = &program.instructions[self.pc];
        let old_pc = self.pc;

        // Record opcode hit for coverage tracking.
        self.opcode_hits[instr.opcode as usize] = true;
        self.begin_instruction(instr);

        // go checks the opcode's run mode for the program's version first
        // (`<op> not allowed in current mode`), then the arguments, both
        // before the cost is charged.
        if !self.mode_permits(instr.opcode) {
            return Err(self.mode_error());
        }
        if !self.arg_gate_passes(instr) {
            return Err(self.arg_gate_error(instr));
        }

        // Charge static cost. Must resolve through `resolve_spec` (not the
        // bare prefix-byte `lookup`) so a multi-byte "prefix opcode" family
        // (e.g. `app_box_*` at 0xd4) charges its actual sub-opcode's own
        // declared cost, not the synthetic prefix-family stub's -- see
        // issue #698.
        if let Some(cost) = self.instruction_cost(instr) {
            self.charge_cost(cost)?;
        }
        // Other dynamic costs are charged by the handler.

        // Dispatch to opcode handler.
        ops::dispatch(self, instr, ctx)?;
        self.check_produced_sizes(instr)?;

        // If the handler didn't change the PC (no branch), advance by 1.
        if !self.finished && self.pc == old_pc {
            self.pc += 1;
        }

        Ok(())
    }

    /// Run the program to completion. Returns `true` for pass, `false` for reject.
    ///
    /// `ctx` provides external state access (transaction fields, app state, etc.).
    /// Pure-opcode tests can pass `&mut NullContext`.
    pub fn run(&mut self, ctx: &mut dyn AvmContext) -> Result<bool, AlgoError> {
        // One reference count for the whole run, not one per instruction.
        let program = std::sync::Arc::clone(&self.program);
        while !self.finished {
            let result = self.step_inner(&program, ctx);
            self.current_instr = None;
            result?;
        }
        Ok(self.pass)
    }

    /// Execute one instruction with tracer callbacks.
    ///
    /// Identical to [`step`] but invokes `tracer.before_opcode` before
    /// dispatch and `tracer.after_opcode` after dispatch (or on error).
    pub fn step_with_tracer(
        &mut self,
        ctx: &mut dyn AvmContext,
        tracer: &mut dyn EvalTracer,
    ) -> Result<(), AlgoError> {
        let program = std::sync::Arc::clone(&self.program);
        let result = self.step_with_tracer_inner(&program, ctx, tracer);
        self.current_instr = None;
        result
    }

    fn step_with_tracer_inner(
        &mut self,
        program: &Program,
        ctx: &mut dyn AvmContext,
        tracer: &mut dyn EvalTracer,
    ) -> Result<(), AlgoError> {
        if self.finished {
            return Err(AlgoError::Avm {
                message: "step called after execution finished".to_string(),
            });
        }

        // If PC is past end of instructions, program finishes.
        if self.pc >= program.instructions.len() {
            return self.finish_implicit();
        }

        let instr = &program.instructions[self.pc];
        let old_pc = self.pc;
        // go's tracer reports the program counter as a BYTE offset into the
        // program (the version header counts), not an instruction index.
        let old_byte_pc = self.byte_pc();

        // Record opcode hit for coverage tracking.
        self.opcode_hits[instr.opcode as usize] = true;
        self.begin_instruction(instr);

        // Tracer: before opcode (called before cost charge so budget-
        // exhaustion opcodes are visible in the trace, matching go-algorand).
        tracer.before_opcode(old_byte_pc, instr.opcode);

        // Mode, then arguments, both before the cost (see `step_inner`).
        if !self.mode_permits(instr.opcode) {
            let e = self.mode_error();
            let msg = e.to_string();
            tracer.after_opcode(
                old_byte_pc,
                instr.opcode,
                &self.stack,
                &self.scratch,
                Some(&msg),
            );
            return Err(e);
        }
        if !self.arg_gate_passes(instr) {
            let e = self.arg_gate_error(instr);
            let msg = e.to_string();
            tracer.after_opcode(
                old_byte_pc,
                instr.opcode,
                &self.stack,
                &self.scratch,
                Some(&msg),
            );
            return Err(e);
        }

        // After the argument gate (no stack-dependent precompute before the
        // underflow check): capture the scratch slot a `store`/`stores` instruction is about to
        // write, *before* dispatch mutates the stack/immediates state (issue
        // #1225). Reported to the tracer only if dispatch actually succeeds
        // (see below) -- go-algorand's tracer only records the write once the
        // opcode has actually run. `store`'s slot is a static immediate;
        // `stores`' slot is popped dynamically from the stack (value on top,
        // index directly beneath it -- see `ops::stack::op_stores`), so it
        // must be read from the pre-dispatch stack here since `ops::dispatch`
        // does not currently thread a tracer through to the opcode handlers.
        let scratch_write_slot = scratch_write_slot(instr, &self.stack);

        // Charge static cost. Must resolve through `resolve_spec` (not the
        // bare prefix-byte `lookup`) so a multi-byte "prefix opcode" family
        // (e.g. `app_box_*` at 0xd4) charges its actual sub-opcode's own
        // declared cost, not the synthetic prefix-family stub's -- see
        // issue #698.
        if let Some(cost) = self.instruction_cost(instr) {
            if let Err(e) = self.charge_cost(cost) {
                let msg = e.to_string();
                tracer.after_opcode(
                    old_byte_pc,
                    instr.opcode,
                    &self.stack,
                    &self.scratch,
                    Some(&msg),
                );
                return Err(e);
            }
        }

        // Dispatch to opcode handler. go's `step()` runs its result-size
        // check before the tracer's `AfterOpcode`, which gets that error.
        let result =
            ops::dispatch(self, instr, ctx).and_then(|()| self.check_produced_sizes(instr));

        // Tracer: after opcode (with error if any).
        match &result {
            Ok(()) => {
                // Report the scratch write (if any) before `after_opcode` so
                // a tracer building its opcode trace unit inside
                // `after_opcode` can incorporate it into that same unit.
                if let Some(slot) = scratch_write_slot {
                    tracer.record_scratch_write(slot);
                }
                tracer.after_opcode(old_byte_pc, instr.opcode, &self.stack, &self.scratch, None);
            }
            Err(e) => {
                let msg = e.to_string();
                tracer.after_opcode(
                    old_byte_pc,
                    instr.opcode,
                    &self.stack,
                    &self.scratch,
                    Some(&msg),
                );
            }
        }

        result?;

        // If the handler didn't change the PC (no branch), advance by 1.
        if !self.finished && self.pc == old_pc {
            self.pc += 1;
        }

        Ok(())
    }

    /// Run the program to completion with tracer callbacks.
    ///
    /// Identical to [`run`] but calls [`step_with_tracer`] so that
    /// `before_opcode` / `after_opcode` events are emitted for each
    /// instruction.
    pub fn run_with_tracer(
        &mut self,
        ctx: &mut dyn AvmContext,
        tracer: &mut dyn EvalTracer,
    ) -> Result<bool, AlgoError> {
        let program = std::sync::Arc::clone(&self.program);
        while !self.finished {
            let result = self.step_with_tracer_inner(&program, ctx, tracer);
            self.current_instr = None;
            result?;
        }
        Ok(self.pass)
    }

    /// go's `cx.pc`: the BYTE offset of the current instruction in the whole
    /// program (the version byte counts), which is what an `EvalError`'s
    /// `pc=` reports. Past the last instruction (the implicit end of the
    /// program) it is the program length, like go's.
    pub fn byte_pc(&self) -> usize {
        // The version header is a uvarint: one byte below 128, two above.
        let header = if self.version < 128 { 1 } else { 2 };
        header
            + match self.program.instructions.get(self.pc) {
                Some(instr) => instr.offset,
                None => self.end_of_program_offset,
            }
    }

    /// The type error for the value just popped by an opcode the
    /// [`crate::arg_gate`] table does not cover (the table's own opcodes are
    /// gated before they run, so go's exact `<op> arg <i> wanted <T> but got
    /// <U>` is produced there). Without the opcode's argument types the lowest
    /// wrong argument cannot be computed, and a lazily popped (top-first)
    /// index could name the wrong argument, so this text carries no index.
    fn arg_type_error(&self, wanted: &str, got: &str) -> AlgoError {
        AlgoError::Avm {
            message: format!("expected {wanted} on stack, got {got}"),
        }
    }

    /// Push a value onto the stack.
    #[inline]
    pub fn push(&mut self, val: AvmValue) -> Result<(), AlgoError> {
        if self.stack.len() >= MAX_STACK_DEPTH {
            return Err(Self::stack_overflow_error());
        }
        self.stack.push(val);
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn stack_overflow_error() -> AlgoError {
        AlgoError::Avm {
            message: format!("stack overflow: depth exceeds {MAX_STACK_DEPTH}"),
        }
    }

    /// Pop any value from the stack.
    #[inline]
    pub fn pop(&mut self) -> Result<AvmValue, AlgoError> {
        match self.stack.pop() {
            Some(v) => Ok(v),
            None => Err(self.stack_underflow_error()),
        }
    }

    /// go: `stack underflow in <op>` (`step`'s argument gate).
    #[cold]
    #[inline(never)]
    fn stack_underflow_error(&self) -> AlgoError {
        AlgoError::Avm {
            message: match self.current_op_name() {
                "" => "stack underflow".to_string(),
                name => format!("stack underflow in {name}"),
            },
        }
    }

    /// Pop any value from the stack (alias for `pop`).
    pub fn pop_any(&mut self) -> Result<AvmValue, AlgoError> {
        self.pop()
    }

    /// Pop a uint64 value from the stack.
    ///
    /// Empty bytes are coerced to 0 (matching Go's behavior).
    /// Non-empty bytes produce an error.
    #[inline]
    pub fn pop_uint(&mut self) -> Result<u64, AlgoError> {
        match self.pop()? {
            AvmValue::Uint64(v) => Ok(v),
            // go-algorand's runtime type gate (`avmType()`/`opCompat()` in
            // `data/transactions/logic/eval.go`) rejects ANY bytes-typed
            // stack value in a uint64 arg position -- `avmType()` returns
            // `avmBytes` whenever `sv.Bytes != nil`, with no special case
            // for a zero-length slice. A prior version of this code
            // coerced empty bytes to `0`, which diverges from go and is a
            // consensus-validation risk (see issue #1255): on-chain
            // programs are raw bytecode, so a crafted program can push a
            // non-nil, zero-length bytes value where the assembler's own
            // static type tracker would never allow it.
            AvmValue::Bytes(_) => {
                Err(self.arg_type_error(crate::arg_gate::UINT64_NAME, crate::arg_gate::BYTES_NAME))
            }
        }
    }

    /// Pop a bytes value from the stack. Uint64 values produce an error.
    pub fn pop_bytes(&mut self) -> Result<Vec<u8>, AlgoError> {
        match self.pop()? {
            AvmValue::Bytes(b) => Ok(b),
            AvmValue::Uint64(_) => {
                Err(self.arg_type_error(crate::arg_gate::BYTES_NAME, crate::arg_gate::UINT64_NAME))
            }
        }
    }

    /// The cost to charge before `instr` runs: its static cost, or for the v14
    /// length-costed opcodes the cost computed from the stack
    /// ([`crate::cost14`], go's `deets.Cost(program, pc, stack)`). `None` when
    /// the handler charges its own dynamic cost.
    /// go's `step()` (`data/transactions/logic/eval.go`), after an opcode
    /// succeeds: each value it returned (the top `len(spec.Return.Types)`
    /// stack entries) must be at most `maxStringSize` bytes, else
    /// `<op> produced a too big (<n>) byte-array`. At every version; this is
    /// what bounds `b+`/`b*` on v14's unlimited inputs and `box_get` on a
    /// box bigger than 4096 bytes.
    ///
    /// `stack_pushes` equals go's return count for every opcode go checks
    /// here. The `-1` (dynamic) entries are go's `trusted` opcodes (`dupn`,
    /// `pushbytess`, `pushints`, ...), which go skips, and the pure movers
    /// `dig`/`cover`/`uncover`, which only reorder values that were checked
    /// when they were produced.
    #[inline]
    fn check_produced_sizes(&self, instr: &Instruction) -> Result<(), AlgoError> {
        let Some(spec) = self.resolve_cost_spec(instr.opcode, instr.sub_opcode) else {
            return Ok(());
        };
        let Ok(n) = usize::try_from(spec.stack_pushes) else {
            return Ok(());
        };
        let first = self.stack.len().saturating_sub(n);
        for value in &self.stack[first..] {
            if let AvmValue::Bytes(b) = value {
                if b.len() > opcode::MAX_STRING_SIZE {
                    return Err(AlgoError::Avm {
                        message: format!(
                            "{} produced a too big ({}) byte-array",
                            spec.name,
                            b.len()
                        ),
                    });
                }
            }
        }
        Ok(())
    }

    fn instruction_cost(&self, instr: &Instruction) -> Option<u64> {
        let spec = self.resolve_cost_spec(instr.opcode, instr.sub_opcode)?;
        match opcode::effective_cost(spec, self.version) {
            CostKind::Static(cost) => Some(cost),
            CostKind::Dynamic => {
                if crate::cost14::has_dynamic_cost(instr.opcode, self.version) {
                    crate::cost14::dynamic_cost(instr, &self.stack)
                } else {
                    None
                }
            }
        }
    }

    /// Deduct cost from the budget. Returns an error if the budget is exceeded.
    ///
    /// Checks *before* charging, matching go-algorand's `step()`
    /// (`data/transactions/logic/eval.go`: `if opcost > cx.remainingBudget()
    /// { return error }` runs before `cx.cost += opcost`) — an opcode whose
    /// own cost would exceed the remaining budget is never added to `self.cost`
    /// or subtracted from `self.budget`. Previously this charged first and
    /// checked after, which left the failing opcode's own cost included in
    /// the reported total (a purely cosmetic divergence in the diagnostic
    /// `AppBudgetConsumed` figure simulate reports for an over-budget
    /// transaction -- see issue tracked in `docs/phase17/parity_ledger_sim.md`'s
    /// `TestAppCallOverBudget` row). The opcode's actual handler is never
    /// dispatched in either case (the caller returns this error before
    /// calling `ops::dispatch`), so real execution outcomes are unaffected.
    #[inline]
    pub fn charge_cost(&mut self, cost: u64) -> Result<(), AlgoError> {
        if cost as i64 > self.budget {
            return Err(self.budget_exceeded_error(cost));
        }
        // Track this program's own cumulative cost independently of the shared
        // (pooled) budget, mirroring go-algorand's `cx.cost`.
        self.cost = self.cost.saturating_add(cost);
        self.budget -= cost as i64;
        Ok(())
    }

    /// go's `step`: `dynamic cost budget exceeded, executing <op> (<opcost>):
    /// local program cost was <cost so far>` (the `(<opcost>)` is go v5.1's). The budget compared is the pooled one
    /// and the figure printed is this program's own `cost`, both as go's
    /// (`remainingBudget()` vs `cx.cost`). Outside an instruction (direct
    /// calls) there is no opcode to name.
    #[cold]
    #[inline(never)]
    fn budget_exceeded_error(&self, opcost: u64) -> AlgoError {
        let message = match self.current_op_name() {
            "" => format!(
                "dynamic cost budget exceeded: local program cost was {}",
                self.cost
            ),
            name => format!(
                "dynamic cost budget exceeded, executing {name} ({opcost}): local program cost was {}",
                self.cost
            ),
        };
        AlgoError::Avm { message }
    }

    /// Resolve a branch target from an instruction index + int16 offset.
    ///
    /// The target byte offset = (byte offset after instruction) + int16_value.
    /// This function finds the instruction index at that byte offset.
    /// The index of the instruction that starts at byte `offset` of the code
    /// (after the version byte), or `None` when `offset` is not an instruction
    /// boundary. The instructions are in ascending offset order, so this is a
    /// binary search: no map to build per evaluation and no hashing per branch.
    #[inline]
    pub(crate) fn index_of_offset(&self, offset: usize) -> Option<usize> {
        self.program
            .instructions
            .binary_search_by_key(&offset, |i| i.offset)
            .ok()
    }

    pub fn get_branch_target(
        &self,
        from_instruction: usize,
        offset: i16,
    ) -> Result<usize, AlgoError> {
        let instr = &self.program.instructions[from_instruction];
        let imm_len = crate::validator::immediate_byte_len(&instr.immediates);
        let after_instr = instr.offset + 1 + imm_len;
        let target_offset = (after_instr as isize + offset as isize) as usize;

        // Check if target is an instruction boundary.
        if let Some(idx) = self.index_of_offset(target_offset) {
            return Ok(idx);
        }

        // Allow branching to end-of-program (triggers implicit termination).
        if target_offset == self.end_of_program_offset {
            return Ok(self.program.instructions.len());
        }

        Err(AlgoError::Avm {
            message: format!(
                "branch target byte offset {target_offset} does not match any instruction"
            ),
        })
    }

    /// go v5.1 `branchTargetVarint`'s bounds checks, which a varint branch makes
    /// whether or not it is taken: an offset beyond the program's length is
    /// rejected before a target is computed (a 32-bit `int` must not truncate it
    /// into a valid one), then a target outside `0..=len`. Returns the target's
    /// byte offset.
    pub fn varint_branch_target_in_bounds(
        &self,
        from_instruction: usize,
        offset: i64,
        varint_len: usize,
    ) -> Result<usize, AlgoError> {
        let len = self.end_of_program_offset as i64;
        if offset > len || offset < -len {
            return Err(AlgoError::Avm {
                message: format!("branch offset {offset} outside of program"),
            });
        }
        let instr = &self.program.instructions[from_instruction];
        let target = crate::bytecode::varint_branch_target(instr.offset, varint_len, offset);
        if target < 0 || target > self.end_of_program_offset as i128 {
            return Err(AlgoError::Avm {
                message: format!("branch target {target} outside of program"),
            });
        }
        Ok(target as usize)
    }

    /// Resolve a branch target from an instruction index + varint-encoded
    /// (zigzag+ULEB128) offset -- `bnz`/`bz`/`b`/`callsub` at
    /// `LogicSigVersion >= opcode::VARINT_BRANCH_VERSION`.
    ///
    /// Sign-dependent base point (see [`crate::bytecode::varint_branch_target`]):
    /// a negative offset back-jumps from the start of the instruction; a
    /// non-negative offset forward-jumps from the end of the instruction
    /// (opcode byte + `varint_len` encoded bytes).
    pub fn get_varint_branch_target(
        &self,
        from_instruction: usize,
        offset: i64,
        varint_len: usize,
    ) -> Result<usize, AlgoError> {
        let target_offset =
            self.varint_branch_target_in_bounds(from_instruction, offset, varint_len)?;

        // Check if target is an instruction boundary.
        if let Some(idx) = self.index_of_offset(target_offset) {
            return Ok(idx);
        }

        // Allow branching to end-of-program (triggers implicit termination).
        if target_offset == self.end_of_program_offset {
            return Ok(self.program.instructions.len());
        }

        Err(AlgoError::Avm {
            message: format!(
                "branch target byte offset {target_offset} does not match any instruction"
            ),
        })
    }

    /// Push a frame onto the call stack.
    pub fn push_call_frame(&mut self, frame: CallFrame) -> Result<(), AlgoError> {
        if self.call_stack.len() >= MAX_CALL_STACK_DEPTH {
            return Err(AlgoError::Avm {
                message: format!("call stack overflow: depth exceeds {MAX_CALL_STACK_DEPTH}"),
            });
        }
        self.call_stack.push(frame);
        Ok(())
    }

    /// Pop a frame from the call stack.
    pub fn pop_call_frame(&mut self) -> Result<CallFrame, AlgoError> {
        self.call_stack.pop().ok_or_else(|| AlgoError::Avm {
            message: "retsub with empty callstack".to_string(),
        })
    }

    /// Return a coverage snapshot from this machine's execution.
    pub fn opcode_coverage(&self) -> OpcodeCoverage {
        OpcodeCoverage {
            hit: self.opcode_hits,
        }
    }

    /// Handle implicit program termination (PC past end of instructions,
    /// i.e. the program did not end with an explicit `return`).
    ///
    /// Mirrors go-algorand's post-loop check in `EvalContract`
    /// (`data/transactions/logic/eval.go`): the final stack must contain
    /// exactly one item, and that item must be an integer (not bytes).
    /// Pass iff that integer is non-zero; a wrong stack shape/type is a
    /// hard error, not merely a reject (`TestStackLeftover`,
    /// `TestStackBytesLeftover`).
    fn finish_implicit(&mut self) -> Result<(), AlgoError> {
        self.finished = true;
        self.pass = false;

        if self.stack.len() != 1 {
            return Err(AlgoError::Avm {
                message: format!("stack len is {} instead of 1", self.stack.len()),
            });
        }
        match &self.stack[0] {
            AvmValue::Uint64(v) => {
                self.pass = *v != 0;
                Ok(())
            }
            AvmValue::Bytes(_) => Err(AlgoError::Avm {
                message: "stack finished with bytes not int".to_string(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytecode::parse;
    use crate::context::NullContext;

    /// Helper: build a raw program from version + code bytes.
    fn prog(version: u8, code: &[u8]) -> Vec<u8> {
        let mut p = vec![version];
        p.extend_from_slice(code);
        p
    }

    #[test]
    fn test_new_machine() {
        let raw = prog(2, &[0x20, 0x01, 0x01, 0x22, 0x43]);
        let program = parse(&raw).unwrap();
        let machine = AvmMachine::new(program, ExecMode::LogicSig, 700);
        assert_eq!(machine.version, 2);
        assert_eq!(machine.pc, 0);
        assert_eq!(machine.budget, 700);
        assert!(!machine.finished);
        assert!(!machine.pass);
        assert_eq!(machine.stack.len(), 0);
        assert_eq!(machine.scratch.len(), 256);
        assert_eq!(machine.mode, ExecMode::LogicSig);
    }

    #[test]
    fn test_push_pop() {
        let program = Program {
            version: 1,
            instructions: vec![],
        };
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 700);

        m.push(AvmValue::Uint64(42)).unwrap();
        m.push(AvmValue::Bytes(vec![1, 2, 3])).unwrap();

        let b = m.pop_bytes().unwrap();
        assert_eq!(b, vec![1, 2, 3]);

        let u = m.pop_uint().unwrap();
        assert_eq!(u, 42);
    }

    #[test]
    fn test_pop_empty_bytes_as_uint_rejected() {
        // go-algorand's `avmType()`/`opCompat()` reject ANY bytes-typed
        // stack value -- including a non-nil, zero-length slice -- in a
        // uint64 arg position (issue #1255). algod-rust must match that
        // unconditional rejection, not coerce empty bytes to 0.
        let program = Program {
            version: 1,
            instructions: vec![],
        };
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 700);
        m.push(AvmValue::Bytes(vec![])).unwrap();
        assert!(m.pop_uint().is_err());
    }

    #[test]
    fn test_pop_nonempty_bytes_as_uint_fails() {
        let program = Program {
            version: 1,
            instructions: vec![],
        };
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 700);
        m.push(AvmValue::Bytes(vec![1])).unwrap();
        assert!(m.pop_uint().is_err());
    }

    #[test]
    fn test_stack_underflow() {
        let program = Program {
            version: 1,
            instructions: vec![],
        };
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 700);
        assert!(m.pop().is_err());
    }

    #[test]
    fn test_stack_overflow() {
        let program = Program {
            version: 1,
            instructions: vec![],
        };
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 700);
        for i in 0..1000 {
            m.push(AvmValue::Uint64(i)).unwrap();
        }
        // 1001st push should fail.
        assert!(m.push(AvmValue::Uint64(0)).is_err());
    }

    #[test]
    fn test_charge_cost() {
        let program = Program {
            version: 1,
            instructions: vec![],
        };
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 10);
        assert!(m.charge_cost(5).is_ok());
        assert_eq!(m.budget, 5);
        assert!(m.charge_cost(6).is_err());
    }

    /// `bytecblock{0xaa} bytec_0 sha256` -- exercises real (dynamic)
    /// execution cost charging in `step`, not just the static preflight in
    /// `eval.rs`. Matches go-algorand's per-version hash-opcode cost split
    /// (`data/transactions/logic/opcodes.go:535-545`, issue #1121):
    /// sha256 costs 7 at v1, 35 from v2 on.
    fn bytec_sha256_program(version: u8) -> Vec<u8> {
        prog(version, &[0x26, 0x01, 0x01, 0xaa, 0x28, 0x01])
    }

    #[test]
    fn test_step_charges_pre_v2_sha256_cost() {
        let program = parse(&bytec_sha256_program(1)).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 1000);
        let mut ctx = NullContext;
        // The program falls off the end with a lone *bytes* value (the
        // sha256 digest) on the stack, which the implicit-end check now
        // correctly rejects (`stack finished with bytes not int`) -- but
        // that check runs only after every opcode's cost has already been
        // charged, so `m.cost` below is unaffected. This test cares only
        // about cost accounting, not the final pass/reject outcome.
        let _ = m.run(&mut ctx);
        // bytecblock (1) + bytec_0 (1) + sha256 (7 pre-v2) = 9.
        assert_eq!(m.cost, 9);
    }

    #[test]
    fn test_step_charges_v2_plus_sha256_cost() {
        let program = parse(&bytec_sha256_program(2)).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 1000);
        let mut ctx = NullContext;
        // See test_step_charges_pre_v2_sha256_cost: the lone leftover bytes
        // value now errors at the implicit-end check, after cost is charged.
        let _ = m.run(&mut ctx);
        // bytecblock (1) + bytec_0 (1) + sha256 (35 from v2 on) = 37.
        assert_eq!(m.cost, 37);
    }

    /// Issue #2320: a branch target is found by binary search over the sorted
    /// instruction offsets (it used to be a `HashMap` built per evaluation).
    /// Every instruction boundary resolves to its own index, everything else
    /// (inside an immediate, before the first instruction) does not.
    #[test]
    fn index_of_offset_finds_exactly_the_instruction_boundaries() {
        // v8: intcblock 3 [1 2 3], intc_0, intc_1, +, intc_2, ==, bnz +0, int 1
        let program = parse(&[
            0x08, 0x20, 0x03, 0x01, 0x02, 0x03, 0x22, 0x23, 0x08, 0x24, 0x12, 0x40, 0x00, 0x00,
            0x81, 0x01,
        ])
        .unwrap();
        let m = AvmMachine::new(program, ExecMode::LogicSig, 1000);
        let offsets: Vec<usize> = m.program.instructions.iter().map(|i| i.offset).collect();
        assert!(offsets.len() >= 7, "{offsets:?}");
        assert!(
            offsets.windows(2).all(|w| w[0] < w[1]),
            "ascending: {offsets:?}"
        );
        let last_end = m.end_of_program_offset;
        for offset in 0..=last_end + 3 {
            let want = offsets.iter().position(|&o| o == offset);
            assert_eq!(m.index_of_offset(offset), want, "offset {offset}");
        }
    }

    /// The program is shared, not copied: `run` and `step` leave it intact and
    /// a second machine over the same instructions behaves identically.
    #[test]
    fn running_does_not_change_the_shared_program() {
        let program = parse(&bytec_sha256_program(2)).unwrap();
        let before = program.instructions.len();
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 1000);
        let _ = m.run(&mut NullContext);
        assert_eq!(m.program.instructions.len(), before);
        assert_eq!(
            std::sync::Arc::strong_count(&m.program),
            1,
            "no leaked clone"
        );
    }

    /// Build a private single-prefix-family opcode table (mirroring the
    /// pattern in `opcode.rs`'s own `resolve()` tests) where sub-opcode `6`
    /// declares a *different* static cost (7) than its prefix entry `0xf0`'s
    /// synthetic stub (1). Leaked to get the `'static` lifetime
    /// `AvmMachine::cost_table_override` requires.
    fn mismatched_cost_test_table() -> &'static [Option<opcode::OpSpec>; 256] {
        use crate::opcode::{CostKind as CK, ImmKind, Mode, OpSpec, SubOpTable, MAX_SUB_OPCODES};

        const EMPTY: Option<OpSpec> = None;
        let mut subs: SubOpTable = [EMPTY; MAX_SUB_OPCODES];
        subs[6] = Some(OpSpec {
            opcode: 0xf0,
            name: "test_sub_expensive",
            version: 13,
            cost: CK::Static(7),
            stack_pops: 0,
            stack_pushes: 0,
            mode: Mode::Any,
            imm: ImmKind::None,
            sub_opcode: 6,
            sub_ops: None,
        });
        let subs: &'static SubOpTable = Box::leak(Box::new(subs));

        let mut table: [Option<OpSpec>; 256] = [EMPTY; 256];
        table[0xf0] = Some(OpSpec {
            opcode: 0xf0,
            name: "test_prefix",
            version: 13,
            cost: CK::Static(1), // the stub's own declared cost
            stack_pops: 0,
            stack_pushes: 0,
            mode: Mode::Any,
            imm: ImmKind::None,
            sub_opcode: 0,
            sub_ops: Some(subs),
        });
        Box::leak(Box::new(table))
    }

    #[test]
    fn test_step_charges_sub_opcode_cost_not_prefix_stub() {
        // Regression pin for issue #698: `AvmMachine::step` must charge cost
        // via `opcode::resolve_spec(instr.opcode, instr.sub_opcode)` (through
        // `resolve_cost_spec`), not the bare prefix-byte `opcode::lookup
        // (instr.opcode)`. The latter returns only the synthetic
        // prefix-family stub entry for a multi-byte "prefix opcode" family
        // (e.g. `app_box_*` at 0xd4), which is harmless in production only
        // because every registered `app_box_*` sub-opcode happens to share
        // the same `CostKind::Static(1)` as the `0xd4` stub -- so this test
        // injects a private table (`cost_table_override`, test-only) with a
        // deliberate mismatch to make the divergence externally observable
        // via `step`'s own budget accounting.
        use crate::bytecode::{Immediates, Instruction};

        let program = Program {
            version: 13,
            instructions: vec![Instruction {
                opcode: 0xf0,
                sub_opcode: Some(6),
                offset: 0,
                immediates: Immediates::None,
            }],
        };
        let mut m = AvmMachine::new(program, ExecMode::Application, 700);
        m.cost_table_override = Some(mismatched_cost_test_table());

        // Dispatch will error afterward (0xf0 isn't a real opcode `ops::dispatch`
        // knows how to run) -- irrelevant here, since cost is charged before
        // dispatch runs.
        let _ = m.step(&mut NullContext);
        assert_eq!(
            m.budget, 693,
            "must charge the sub-opcode's own cost (7), not the prefix stub's (1)"
        );
    }

    #[test]
    fn test_step_with_tracer_charges_sub_opcode_cost_not_prefix_stub() {
        // Same as `test_step_charges_sub_opcode_cost_not_prefix_stub`, but
        // for `step_with_tracer`'s separate (near-identical) cost-charging
        // block -- issue #698 covers both call sites.
        use crate::bytecode::{Immediates, Instruction};
        use crate::tracer::EvalTracer;

        struct NullTracer;
        impl EvalTracer for NullTracer {}

        let program = Program {
            version: 13,
            instructions: vec![Instruction {
                opcode: 0xf0,
                sub_opcode: Some(6),
                offset: 0,
                immediates: Immediates::None,
            }],
        };
        let mut m = AvmMachine::new(program, ExecMode::Application, 700);
        m.cost_table_override = Some(mismatched_cost_test_table());

        let _ = m.step_with_tracer(&mut NullContext, &mut NullTracer);
        assert_eq!(
            m.budget, 693,
            "must charge the sub-opcode's own cost (7), not the prefix stub's (1)"
        );
    }

    #[test]
    fn test_app_box_get_charges_its_own_declared_cost_via_machine_step() {
        // End-to-end sanity check against the *production* opcode table:
        // `app_box_get` (0xd4/0x06) must be charged through
        // `AvmMachine::step` at its own declared static cost (1), resolved
        // via `opcode::resolve_spec`, not just the `0xd4` prefix stub's cost
        // (also 1 today -- see issue #698 and the injected-table tests above
        // for why identical costs today can't alone prove the resolution is
        // correct).
        let raw = prog(13, &[0xd4, 0x06]);
        let program = parse(&raw).unwrap();
        assert_eq!(program.instructions[0].opcode, 0xd4);
        assert_eq!(program.instructions[0].sub_opcode, Some(6));

        let mut m = AvmMachine::new(program, ExecMode::Application, 700);
        // Dispatch itself will error (NullContext has no box storage and the
        // stack is empty) -- irrelevant here, since cost is charged before
        // dispatch runs.
        let _ = m.step(&mut NullContext);
        assert_eq!(
            m.budget, 699,
            "app_box_get must charge cost 1, its own declared static cost"
        );
    }

    #[test]
    fn test_avm_value_truthiness() {
        assert!(AvmValue::Uint64(1).is_truthy());
        assert!(!AvmValue::Uint64(0).is_truthy());
        assert!(AvmValue::Bytes(vec![0]).is_truthy());
        assert!(!AvmValue::Bytes(vec![]).is_truthy());
    }

    #[test]
    fn test_empty_program_rejects() {
        // Empty program (no instructions): the stack is empty at the
        // implicit end, which go-algorand's check rejects with a hard
        // error ("stack len is 0 instead of 1"), not a silent reject.
        let program = Program {
            version: 1,
            instructions: vec![],
        };
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 700);
        let result = m.run(&mut NullContext);
        assert!(result.is_err());
    }

    #[test]
    fn test_step_after_finished() {
        // intcblock [1], intc_0 -> falls off the end with exactly one int
        // left on the stack, so implicit finish passes cleanly and `run`
        // succeeds; a *subsequent* `step` call must still error.
        let raw = prog(2, &[0x20, 0x01, 0x01, 0x22]);
        let program = parse(&raw).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 700);
        m.run(&mut NullContext).unwrap();
        assert!(m.step(&mut NullContext).is_err());
    }

    #[test]
    fn test_err_opcode() {
        // err (0x00) should return an error.
        let raw = prog(1, &[0x00]);
        let program = parse(&raw).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 700);
        let result = m.run(&mut NullContext);
        assert!(result.is_err());
    }

    #[test]
    fn test_return_with_truthy_value() {
        // intcblock [1], intc_0, return -> pass
        let raw = prog(2, &[0x20, 0x01, 0x01, 0x22, 0x43]);
        let program = parse(&raw).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 700);
        let result = m.run(&mut NullContext).unwrap();
        assert!(result);
    }

    #[test]
    fn test_return_with_zero_value() {
        // intcblock [0], intc_0, return -> reject
        let raw = prog(2, &[0x20, 0x01, 0x00, 0x22, 0x43]);
        let program = parse(&raw).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 700);
        let result = m.run(&mut NullContext).unwrap();
        assert!(!result);
    }

    #[test]
    fn test_stack_leftover_errors() {
        // Port of go-algorand's TestStackLeftover
        // (data/transactions/logic/eval_test.go): "int 1; int 1" falls off
        // the end with two items left on the stack. go-algorand's
        // implicit-end check requires exactly one -- this must error, not
        // silently pass with `Ok(true)`.
        let raw = prog(2, &[0x20, 0x01, 0x01, 0x22, 0x22]);
        let program = parse(&raw).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 700);
        let result = m.run(&mut NullContext);
        assert!(result.is_err());
    }

    #[test]
    fn test_stack_bytes_leftover_errors() {
        // Port of go-algorand's TestStackBytesLeftover
        // (data/transactions/logic/eval_test.go): "byte 0x10101010" falls
        // off the end with a single leftover *bytes* value. go-algorand's
        // implicit-end check requires that lone item be an integer -- this
        // must error, not silently pass/reject based on truthiness.
        let raw = prog(2, &[0x26, 0x01, 0x04, 0x10, 0x10, 0x10, 0x10, 0x28]);
        let program = parse(&raw).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 700);
        let result = m.run(&mut NullContext);
        assert!(result.is_err());
    }

    #[test]
    fn test_assert_with_truthy_value() {
        // pushint 1, assert -> assert pops the 1 and doesn't set finished,
        // so PC advances and hits end-of-program with an *empty* stack.
        // go-algorand's implicit-end check requires exactly one item left
        // (`stack len is %d instead of 1`), so this errors rather than
        // silently rejecting -- see TestStackLeftover.
        let raw = prog(3, &[0x81, 0x01, 0x44]);
        let program = parse(&raw).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 700);
        let result = m.run(&mut NullContext);
        assert!(result.is_err());
    }

    #[test]
    fn test_assert_with_zero_fails() {
        // pushint 0, assert -> error
        let raw = prog(3, &[0x81, 0x00, 0x44]);
        let program = parse(&raw).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 700);
        assert!(m.run(&mut NullContext).is_err());
    }

    #[test]
    fn test_opcode_coverage_tracking() {
        // intcblock [1], intc_0, return -- opcodes 0x20, 0x22, 0x43
        let raw = prog(2, &[0x20, 0x01, 0x01, 0x22, 0x43]);
        let program = parse(&raw).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 700);
        m.run(&mut NullContext).unwrap();

        let cov = m.opcode_coverage();
        assert!(cov.hit[0x20]); // intcblock
        assert!(cov.hit[0x22]); // intc_0
        assert!(cov.hit[0x43]); // return
        assert!(!cov.hit[0x00]); // err was not executed
        assert!(!cov.hit[0x01]); // sha256 was not executed

        assert!(cov.hit_count() >= 3);
        assert!(cov.total_defined() >= 140);
        assert!(cov.coverage_pct() > 0.0);
    }

    #[test]
    fn test_opcode_coverage_merge() {
        let mut cov1 = OpcodeCoverage::default();
        cov1.hit[0x20] = true;
        cov1.hit[0x22] = true;

        let mut cov2 = OpcodeCoverage::default();
        cov2.hit[0x43] = true;
        cov2.hit[0x22] = true; // overlap

        cov1.merge(&cov2);
        assert!(cov1.hit[0x20]);
        assert!(cov1.hit[0x22]);
        assert!(cov1.hit[0x43]);
        assert!(!cov1.hit[0x00]);
    }

    /// Test proto/retsub stack cleanup: a subroutine declared with `proto 2 1`
    /// takes 2 args, returns 1. After retsub, the 2 args should be replaced by
    /// the single return value, and any extra values pushed in the subroutine
    /// should be cleaned up.
    ///
    /// Program layout (byte offsets include version byte at offset 0):
    ///   0: version 8
    ///   1-2: pushint 10
    ///   3-4: pushint 20
    ///   5-7: callsub offset=+1  (end of callsub is byte 8, target = byte 9)
    ///   8: return
    ///   9-11: proto 2 1
    ///  12-13: frame_dig -2
    ///  14-15: frame_dig -1
    ///  16: +
    ///  17: retsub
    #[test]
    fn test_retsub_proto_stack_cleanup() {
        let raw = prog(
            8,
            &[
                0x81, 0x0a, // pushint 10
                0x81, 0x14, // pushint 20
                0x88, 0x00, 0x01, // callsub offset=+1 (target byte 9)
                0x43, // return
                0x8a, 0x02, 0x01, // proto 2 1
                0x8b, 0xfe, // frame_dig -2
                0x8b, 0xff, // frame_dig -1
                0x08, // +
                0x89, // retsub
            ],
        );
        let program = parse(&raw).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::Application, 700);
        let result = m.run(&mut NullContext).unwrap();
        assert!(result, "program should pass (return 30)");
    }

    /// Test retsub without proto: should NOT do any stack cleanup (backwards compatible).
    #[test]
    fn test_retsub_without_proto_no_cleanup() {
        // Layout:
        //   0: version 8
        //   1-2: pushint 42
        //   3-5: callsub offset=+1 (end of callsub is byte 6, target = byte 7)
        //   6: return
        //   7-8: pushint 1
        //   9: retsub
        let raw = prog(
            8,
            &[
                0x81, 0x2a, // pushint 42
                0x88, 0x00, 0x01, // callsub offset=+1 (target byte 7)
                0x43, // return
                0x81, 0x01, // pushint 1
                0x89, // retsub
            ],
        );
        let program = parse(&raw).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::Application, 700);
        let result = m.run(&mut NullContext).unwrap();
        assert!(result, "program should pass (return pops 1)");
    }

    /// Test retsub with proto: not enough return values should error.
    #[test]
    fn test_retsub_proto_insufficient_returns_errors() {
        // Layout:
        //   0: version 8
        //   1-2: pushint 10
        //   3-4: pushint 20
        //   5-7: callsub offset=+1 (target byte 9)
        //   8: return
        //   9-11: proto 2 1
        //  12: retsub
        let raw = prog(
            8,
            &[
                0x81, 0x0a, // pushint 10
                0x81, 0x14, // pushint 20
                0x88, 0x00, 0x01, // callsub offset=+1 (target byte 9)
                0x43, // return
                0x8a, 0x02, 0x01, // proto 2 1
                0x89, // retsub
            ],
        );
        let program = parse(&raw).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::Application, 700);
        let result = m.run(&mut NullContext);
        assert!(
            result.is_err(),
            "retsub should error with no return values on stack"
        );
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("no return values"),
            "error should mention missing return values: {err}"
        );
    }

    /// Test that `proto` without a preceding `callsub` errors.
    /// Program: pushint 1, proto 0 0 — proto should fail because
    /// there was no callsub to set the from_callsub flag.
    #[test]
    fn test_proto_without_callsub_errors() {
        // Version 8+: proto 0 0, pushint 1
        // But proto is inside a subroutine in normal usage. Let's directly
        // jump into a proto without callsub — use `b` (unconditional branch)
        // to skip to a proto instruction.
        let raw = prog(
            8,
            &[
                0x42, 0x00, 0x00, // b offset=+0 (target byte 3, i.e. next instr)
                0x8a, 0x00, 0x00, // proto 0 0 — should error
                0x81, 0x01, // pushint 1
            ],
        );
        let program = parse(&raw).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::Application, 700);
        let result = m.run(&mut NullContext);
        assert!(result.is_err(), "proto without callsub should error");
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("proto was executed without a callsub"),
            "unexpected error: {err}"
        );
    }

    /// Test that callsub → proto handshake works correctly (no error).
    #[test]
    fn test_callsub_proto_handshake_ok() {
        // pushint 1, callsub target, return
        // target: proto 0 0, pushint 1, retsub
        let raw = prog(
            8,
            &[
                0x81, 0x01, // pushint 1 (for final return)
                0x88, 0x00, 0x01, // callsub offset=+1 (target = byte 6)
                0x43, // return (uses value left on stack)
                0x8a, 0x00, 0x00, // proto 0 0
                0x89, // retsub
            ],
        );
        let program = parse(&raw).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::Application, 700);
        let result = m.run(&mut NullContext);
        assert!(
            result.is_ok(),
            "callsub->proto should succeed: {:?}",
            result.err()
        );
        assert!(result.unwrap(), "program should approve");
    }

    /// A typed pop in an opcode outside the arg-gate table carries no
    /// positional `arg N`: popping top-first it could name the wrong argument
    /// (issue #2200). `args` (LogicSig-only, so not in the table) pops a
    /// wrong-typed value.
    #[test]
    fn an_ungated_opcode_has_no_positional_arg_index() {
        use crate::arg_gate::arg_types;
        assert!(
            arg_types(0xc3).is_none(),
            "args must stay ungated for this test"
        );
        let program = Program {
            version: 8,
            instructions: vec![],
        };
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 700);
        m.push(AvmValue::Bytes(vec![1])).unwrap();
        m.current_instr = Some((0xc3, None));
        let err = m.pop_uint().unwrap_err().to_string();
        assert_eq!(err, "AVM: expected uint64 on stack, got []byte");
        assert!(!err.contains("arg "));
    }
}
