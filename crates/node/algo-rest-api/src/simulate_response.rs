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

//! What the simulator found, as `POST /v2/transactions/simulate` answers it:
//! go's `convertSimulationResult` (`daemon/algod/api/server/v2/utils.go`),
//! which leaves out every zero and every empty list.

use algo_ledger::simulation::{
    AppInitialState, AvmValueTrace, ExecTraceConfig, OpcodeTraceUnit, ProgramTrace,
    ResourcesInitialStates, ResultEvalOverrides, SimulationResult, StateChange, StateChangeKind,
    StateChangeOp, TransactionTrace, TxnGroupResult, TxnResult, UnnamedResourcesAccessed,
};

use crate::handlers::eval_delta_parts;
use crate::models::{
    ApplicationInitialStates, ApplicationKVStorage, ApplicationLocalReference,
    ApplicationStateOperation, AssetHoldingReference, AvmKeyValue, AvmValue, BoxReference,
    PreEncodedTxInfo, ScratchChange, SimulateInitialStates, SimulateResponse, SimulateTraceConfig,
    SimulateTransactionGroupResult, SimulateTransactionResult, SimulateUnnamedResourcesAccessed,
    SimulationEvalOverrides, SimulationOpcodeTraceUnit, SimulationTransactionExecTrace,
};

/// go's `omitEmpty`.
fn omit_empty<T: Default + PartialEq>(value: T) -> Option<T> {
    Some(value).filter(|v| *v != T::default())
}

/// go's `sliceOrNil(util.Map(..))`.
fn list<T, U>(items: impl IntoIterator<Item = T>, convert: fn(T) -> U) -> Option<Vec<U>> {
    let items: Vec<U> = items.into_iter().map(convert).collect();
    Some(items).filter(|v| !v.is_empty())
}

impl From<SimulationResult> for SimulateResponse {
    fn from(result: SimulationResult) -> Self {
        SimulateResponse {
            eval_overrides: eval_overrides(&result.eval_overrides),
            exec_trace_config: exec_trace_config(&result.trace_config),
            initial_states: result.initial_states.map(initial_states),
            last_round: result.last_round.0,
            txn_groups: result.txn_groups.into_iter().map(txn_group).collect(),
            version: result.version,
        }
    }
}

fn eval_overrides(ov: &ResultEvalOverrides) -> Option<SimulationEvalOverrides> {
    omit_empty(SimulationEvalOverrides {
        allow_empty_signatures: omit_empty(ov.allow_empty_signatures),
        allow_unnamed_resources: omit_empty(ov.allow_unnamed_resources),
        extra_opcode_budget: omit_empty(ov.extra_opcode_budget),
        fix_signers: omit_empty(ov.fix_signers),
        max_log_calls: ov.max_log_calls,
        max_log_size: ov.max_log_size,
    })
}

fn exec_trace_config(cfg: &ExecTraceConfig) -> Option<SimulateTraceConfig> {
    omit_empty(SimulateTraceConfig {
        enable: omit_empty(cfg.enable),
        scratch_change: omit_empty(cfg.scratch),
        stack_change: omit_empty(cfg.stack),
        state_change: omit_empty(cfg.state),
    })
}

fn txn_group(group: TxnGroupResult) -> SimulateTransactionGroupResult {
    let path = group.failed_at.unwrap_or_default();
    SimulateTransactionGroupResult {
        app_budget_added: omit_empty(group.app_budget_added),
        app_budget_consumed: omit_empty(group.app_budget_consumed),
        failed_at: list(path, |i| i as u64),
        failure_message: group.failure_message,
        group_usage: omit_empty(group.group_usage),
        group_fees_paid: omit_empty(group.group_fees_paid),
        txn_results: group.txn_results.into_iter().map(txn_result).collect(),
        unnamed_resources_accessed: group.unnamed_resources_accessed.and_then(unnamed_resources),
    }
}

fn txn_result(result: TxnResult) -> SimulateTransactionResult {
    SimulateTransactionResult {
        unnamed_resources_accessed: result
            .unnamed_resources_accessed
            .clone()
            .and_then(unnamed_resources),
        app_budget_consumed: omit_empty(result.app_budget_consumed),
        // A top-level trace without anything in it is left out, an inner one
        // is an empty object.
        exec_trace: result.trace.as_ref().map(exec_trace).and_then(omit_empty),
        fees_paid: omit_empty(result.fees_paid),
        fixed_signer: result.fixed_signer.map(|a| a.to_string()),
        logic_sig_budget_consumed: omit_empty(result.logicsig_budget_consumed),
        txn_result: txn_info(result),
    }
}

/// go's `ConvertInnerTxn`. For a failed approval program the delta is the
/// partial one that the simulator saved.
fn txn_info(result: TxnResult) -> PreEncodedTxInfo {
    let txn = result.txn.unwrap_or_default();
    let ad = result.apply_data.unwrap_or_default();
    let delta = ad.eval_delta.as_ref();
    let parts = delta
        .map(|dt| eval_delta_parts(&txn, dt))
        .unwrap_or_default();
    PreEncodedTxInfo {
        txn,
        pool_error: String::new(),
        confirmed_round: None,
        closing_amount: omit_empty(ad.closing_amount),
        asset_closing_amount: omit_empty(ad.asset_closing_amount),
        sender_rewards: omit_empty(ad.sender_rewards),
        receiver_rewards: omit_empty(ad.receiver_rewards),
        close_rewards: omit_empty(ad.close_rewards),
        asset_index: omit_empty(ad.config_asset),
        application_index: omit_empty(ad.application_id),
        global_state_delta: parts.global_state_delta,
        local_state_delta: parts.local_state_delta,
        logs: parts.logs,
        inner_txns: parts.inner_txns,
    }
}

/// go's `convertUnnamedResourcesAccessed`; `None` when there are none, as the
/// codec leaves out an object without fields here.
fn unnamed_resources(
    unnamed: UnnamedResourcesAccessed,
) -> Option<SimulateUnnamedResourcesAccessed> {
    omit_empty(SimulateUnnamedResourcesAccessed {
        accounts: list(unnamed.accounts, |a| a.to_string()),
        app_locals: list(unnamed.app_locals, |(account, app)| {
            ApplicationLocalReference {
                account: account.to_string(),
                app,
            }
        }),
        apps: list(unnamed.apps, |id| id),
        asset_holdings: list(unnamed.asset_holdings, |(account, asset)| {
            AssetHoldingReference {
                account: account.to_string(),
                asset,
            }
        }),
        assets: list(unnamed.assets, |id| id),
        boxes: list(unnamed.boxes, |(app, name)| BoxReference { app, name }),
        extra_box_refs: omit_empty(unnamed.num_empty_box_refs as u64),
    })
}

fn exec_trace(trace: &TransactionTrace) -> SimulationTransactionExecTrace {
    let units = |program: &Option<ProgramTrace>| {
        program.as_ref().and_then(|p| list(&p.opcodes, opcode_unit))
    };
    let hash = |hash: Option<[u8; 32]>| hash.map(|h| h.to_vec());
    SimulationTransactionExecTrace {
        approval_program_hash: hash(trace.approval_program_hash),
        approval_program_trace: units(&trace.approval_program_trace),
        clear_state_program_hash: hash(trace.clear_state_program_hash),
        clear_state_program_trace: units(&trace.clear_state_program_trace),
        clear_state_rollback: omit_empty(trace.clear_state_rollback),
        clear_state_rollback_error: trace.clear_state_rollback_error.clone(),
        inner_trace: list(&trace.inner_traces, exec_trace),
        logic_sig_hash: hash(trace.logicsig_hash),
        logic_sig_trace: units(&trace.logicsig_trace),
    }
}

fn opcode_unit(unit: &OpcodeTraceUnit) -> SimulationOpcodeTraceUnit {
    SimulationOpcodeTraceUnit {
        pc: unit.pc as u64,
        scratch_changes: list(&unit.scratch_changes, |(slot, value)| ScratchChange {
            slot: *slot as u64,
            new_value: avm_value(value),
        }),
        spawned_inners: list(&unit.spawned_inners, |i| *i as u64),
        stack_additions: list(&unit.stack_additions, avm_value),
        stack_pop_count: omit_empty(unit.stack_pop_count as u64),
        state_changes: list(&unit.state_changes, state_change),
    }
}

/// The operation comes from what was recorded, not from the new value: a box
/// write whose opcode failed is a write without one.
fn state_change(change: &StateChange) -> ApplicationStateOperation {
    ApplicationStateOperation {
        account: change.account.map(|a| a.to_string()),
        app_state_type: match change.kind {
            StateChangeKind::GlobalState => "g",
            StateChangeKind::LocalState => "l",
            StateChangeKind::BoxState => "b",
        }
        .to_string(),
        key: change.key.clone(),
        new_value: change.new_value.as_ref().map(avm_value),
        operation: match change.op {
            StateChangeOp::Write => "w",
            StateChangeOp::Delete => "d",
        }
        .to_string(),
    }
}

/// The type is 1 for bytes and 2 for a uint.
fn avm_value(value: &AvmValueTrace) -> AvmValue {
    match value {
        AvmValueTrace::Uint64(n) => AvmValue {
            bytes: None,
            value_type: 2,
            uint: omit_empty(*n),
        },
        AvmValueTrace::Bytes(b) => AvmValue {
            bytes: omit_empty(b.clone()),
            value_type: 1,
            uint: None,
        },
        AvmValueTrace::Empty => AvmValue {
            bytes: None,
            value_type: 0,
            uint: None,
        },
    }
}

fn initial_states(states: ResourcesInitialStates) -> SimulateInitialStates {
    SimulateInitialStates {
        app_initial_states: list(states.app_initial_states, app_initial_states),
    }
}

fn app_initial_states((id, app): (u64, AppInitialState)) -> ApplicationInitialStates {
    type Pair = (Vec<u8>, AvmValueTrace);
    fn pair((key, value): Pair) -> AvmKeyValue {
        let value = avm_value(&value);
        AvmKeyValue { key, value }
    }
    fn storage(kvs: Vec<AvmKeyValue>) -> ApplicationKVStorage {
        ApplicationKVStorage { account: None, kvs }
    }
    ApplicationInitialStates {
        app_boxes: list(app.boxes, pair).map(storage),
        app_globals: list(app.global_state, pair).map(storage),
        app_locals: list(app.local_states, |(account, kvs)| ApplicationKVStorage {
            account: Some(account.to_string()),
            kvs: kvs.into_iter().map(pair).collect(),
        }),
        id,
    }
}
