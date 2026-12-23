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

//! AVM execution tracer infrastructure.
//!
//! Provides the [`EvalTracer`] trait for observing AVM program execution at
//! the opcode level. Implementations can capture stack snapshots, scratch
//! changes, and program lifecycle events for simulation tracing or debugging.
//!
//! The trait mirrors the program-level subset of go-algorand's
//! `logic.EvalTracer` interface (transaction-group-level hooks live in the
//! simulation layer in `algo-ledger`).

use algo_types::TealValue;

use crate::explain::Explained;
use crate::machine::AvmValue;

/// The type of AVM program being executed.
///
/// Used by [`EvalTracer`] callbacks to distinguish between approval,
/// clear-state, and LogicSig programs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgramType {
    /// Application approval program.
    Approval,
    /// Application clear-state program.
    ClearState,
    /// LogicSig (stateless signature) program.
    LogicSig,
}

/// The category of application state involved in an access.
///
/// Mirrors the `logic.AppStateEnum` categories used by go-algorand's
/// `OpSpec.AppStateExplain`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppStateType {
    /// Application global state.
    Global,
    /// Application local state (tied to an account address).
    Local,
    /// Application box storage.
    Box,
}

/// The kind of operation performed on application state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppStateOp {
    /// A read access (e.g. `app_global_get`, `box_get`).
    Read,
    /// A write access (e.g. `app_global_put`, `box_put`).
    Write,
    /// A delete access (e.g. `app_global_del`, `box_del`).
    Delete,
}

/// The application state that an opcode is about to use: go's
/// `AppStateExplain`, and `AppStateQuerying` of it.
#[derive(Debug, Clone)]
pub struct AppStateAccess {
    /// The application that runs.
    pub executing_app_id: u64,
    /// The application whose state it is.
    pub app_id: u64,
    pub state: AppStateType,
    pub op: AppStateOp,
    /// Of local state.
    pub account: Option<[u8; 32]>,
    pub key: Vec<u8>,
    /// The value before the opcode, if there is one.
    pub value: Option<TealValue>,
}

/// Trait for observing AVM program execution.
///
/// All methods have no-op default implementations so that callers only need
/// to override the events they care about.
///
/// Lifecycle:
/// 1. `before_program` — called once before the first opcode.
/// 2. For each opcode: `before_opcode` → dispatch → `after_opcode`.
/// 3. `after_program` — called once after execution completes or errors.
pub trait EvalTracer {
    /// Called before a block is evaluated.
    fn before_block(&mut self, _round: u64) {}

    /// Called before a transaction group is executed (top-level or inner).
    fn before_txn_group(&mut self, _group_size: usize, _app_calls: usize) {}

    /// Called after a transaction group has been executed.
    fn after_txn_group(&mut self, _error: Option<&str>) {}

    /// Called before a transaction within a group is executed.
    /// `group_index` is the index within the current group.
    fn before_txn(&mut self, _group_index: usize) {}

    /// Called after a transaction within a group has been executed.
    fn after_txn(&mut self, _group_index: usize, _error: Option<&str>) {}

    /// Called before a program begins executing.
    ///
    /// `program_hash` is the SHA-512/256 hash of the program bytes about to run
    /// (go-algorand's `crypto.Hash(cx.GetProgram())`), used to populate the
    /// exec-trace program hash fields.
    fn before_program(&mut self, _program_type: ProgramType, _program_hash: [u8; 32]) {}

    /// Called after a program finishes executing.
    ///
    /// `pass` indicates whether the program approved (`true`) or rejected
    /// (`false`). `error` is `Some` if the program terminated with an error.
    fn after_program(&mut self, _program_type: ProgramType, _pass: bool, _error: Option<&str>) {}

    /// Called once a program finishes, reporting the opcode `cost` it consumed
    /// (go-algorand's `cx.Cost()`). Inner app calls invoke this on the same
    /// tracer as their caller, so a tracer can roll the cost up into the
    /// top-level transaction's budget figure (`tracer.go:495,504`). Unlike the
    /// trace-capture callbacks, implementors should record this regardless of
    /// whether opcode tracing is enabled, since per-transaction budget is a
    /// standard simulate response field.
    fn record_program_cost(&mut self, _program_type: ProgramType, _cost: u64) {}

    /// Called before each opcode is dispatched.
    ///
    /// `pc` is the program counter as go reports it: a byte offset into the
    /// program, the version header included (issue #2225; it was an
    /// instruction index). `opcode` is the raw opcode byte, `explained` what it
    /// is about to do.
    fn before_opcode(&mut self, _pc: usize, _opcode: u8, _explained: Explained) {}

    /// Whether [`Explained::state`] is wanted.
    fn wants_app_state(&self) -> bool {
        false
    }

    /// The opcode has written or deleted the application state it was explained
    /// with, which now has `value`. Called before `after_opcode`.
    fn app_state_written(&mut self, _value: Option<TealValue>) {}

    /// Called after each opcode completes (or errors).
    ///
    /// `stack` and `scratch` are snapshots of the machine state after the
    /// opcode executed. `error` is `Some` if the opcode produced an error.
    fn after_opcode(
        &mut self,
        _pc: usize,
        _opcode: u8,
        _stack: &[AvmValue],
        _scratch: &[AvmValue],
        _error: Option<&str>,
    ) {
    }

    /// Report that an application was created during simulation.
    ///
    /// The initial states of apps created mid-simulation are excluded from
    /// capture (they have no pre-existing on-chain state). Mirrors
    /// go-algorand's `ResourcesInitialStates.CreatedApp` population in
    /// `ledger/simulation/tracer.go`.
    fn record_created_app(&mut self, _app_id: u64) {}
}

/// A no-op tracer that discards all events.
///
/// Used as a placeholder when tracing is not needed. All trait methods use
/// the default no-op implementations.
pub struct NullTracer;

impl EvalTracer for NullTracer {}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verify that NullTracer compiles and can be used as a trait object.
    #[test]
    fn test_null_tracer_is_usable() {
        let mut tracer = NullTracer;
        tracer.before_program(ProgramType::Approval, [0u8; 32]);
        tracer.before_opcode(0, 0x81, Explained::default());
        tracer.after_opcode(0, 0x81, &[], &[], None);
        tracer.after_program(ProgramType::Approval, true, None);
    }

    /// Verify that a custom tracer can capture events.
    #[test]
    fn test_custom_tracer_captures_events() {
        struct CountingTracer {
            opcode_count: usize,
        }
        impl EvalTracer for CountingTracer {
            fn before_opcode(&mut self, _pc: usize, _opcode: u8, _explained: Explained) {
                self.opcode_count += 1;
            }
        }

        let mut tracer = CountingTracer { opcode_count: 0 };
        tracer.before_opcode(0, 0x81, Explained::default());
        tracer.before_opcode(1, 0x43, Explained::default());
        assert_eq!(tracer.opcode_count, 2);
    }
}
