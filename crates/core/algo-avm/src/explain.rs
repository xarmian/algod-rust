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

//! What an opcode is about to do, told to an [`EvalTracer`] before it runs:
//! go's `data/transactions/logic/opcodeExplain.go`.
//!
//! It is worked out from the stack before anything is checked, so it is also
//! there for an opcode that fails.
//!
//! [`EvalTracer`]: crate::tracer::EvalTracer

use algo_types::TealValue;

use crate::arg_gate;
use crate::bytecode::{Immediates, Instruction};
use crate::context::AvmContext;
use crate::machine::{AvmMachine, AvmValue, SCRATCH_SPACE_SIZE};
use crate::ops::state::{locals_reference, resolve_mutable_account};
use crate::tracer::{AppStateAccess, AppStateOp, AppStateType};

/// What an opcode is about to do.
#[derive(Debug, Clone, Default)]
pub struct Explained {
    /// How many values it takes from the stack.
    pub pops: usize,
    /// How many values stay on the stack below those it adds.
    pub kept: usize,
    /// The scratch slot it stores to.
    pub slot: Option<usize>,
    /// The application state it uses, if the tracer wants to know.
    pub state: Option<AppStateAccess>,
}

impl Explained {
    pub(crate) fn new(machine: &AvmMachine, instr: &Instruction) -> Self {
        let pops = pops(machine, instr);
        Self {
            pops,
            kept: machine.stack.len().saturating_sub(pops),
            slot: slot(machine, instr),
            state: None,
        }
    }
}

/// How many arguments the opcode has, by its specification.
fn args(machine: &AvmMachine, instr: &Instruction) -> usize {
    arg_gate::gate_for(instr, machine.version).map_or(0, <[_]>::len)
}

/// go's `StackExplain`.
fn pops(machine: &AvmMachine, instr: &Instruction) -> usize {
    let n = match &instr.immediates {
        Immediates::Uint8(n) => usize::from(*n),
        Immediates::Labels(labels) => labels.len(),
        _ => 0,
    };
    let height = machine.stack.len();
    match instr.opcode {
        0x43 => height,       // return
        0x45 => n + 1,        // bury
        0x46 => n,            // popn
        0x47 => 1,            // dupn
        0x4b | 0x8b => 0,     // dig, frame_dig
        0x4e | 0x4f => n + 1, // cover, uncover
        0x8e => n + 1,        // match
        0x89 => match machine.call_stack.last() {
            // retsub
            Some(frame) if frame.clear => (height + frame.args).saturating_sub(frame.frame_pointer),
            _ => 0,
        },
        0x8c => machine.call_stack.last().map_or(0, |frame| {
            // frame_bury
            let at = frame.frame_pointer as isize + isize::from(n as u8 as i8);
            usize::try_from(height as isize - at).unwrap_or(0)
        }),
        _ => args(machine, instr),
    }
}

/// The slot that `store` and `stores` write.
fn slot(machine: &AvmMachine, instr: &Instruction) -> Option<usize> {
    match (instr.opcode, &instr.immediates, machine.stack.as_slice()) {
        (0x35, Immediates::Uint8(slot), _) => Some(usize::from(*slot)),
        (0x3f, _, [.., AvmValue::Uint64(slot), _]) => usize::try_from(*slot)
            .ok()
            .filter(|slot| *slot < SCRATCH_SPACE_SIZE),
        _ => None,
    }
}

/// go's `AppStateExplain`, with the value before the opcode. An account or an
/// application that cannot be used is shown as zero: the opcode is about to
/// fail for it. `None` if the opcode uses no application state, or has too few
/// arguments.
pub(crate) fn state_access(
    machine: &AvmMachine,
    instr: &Instruction,
    ctx: &dyn AvmContext,
) -> Option<AppStateAccess> {
    use {AppStateOp::*, AppStateType::*};
    let (state, op) = match (instr.opcode, instr.sub_opcode) {
        (0x62 | 0x63, _) => (Local, Read),
        (0x64 | 0x65, _) => (Global, Read),
        (0x66, _) => (Local, Write),
        (0x67, _) => (Global, Write),
        (0x68, _) => (Local, Delete),
        (0x69, _) => (Global, Delete),
        (0xba | 0xbd | 0xbe, _) | (0xd4, Some(2 | 5 | 6)) => (Box, Read),
        (0xbc, _) | (0xd4, Some(4)) => (Box, Delete),
        (0xb9 | 0xbb | 0xbf | 0xd2 | 0xd3, _) | (0xd4, _) => (Box, Write),
        _ => return None,
    };
    let first = machine.stack.len().checked_sub(args(machine, instr))?;
    let args = &machine.stack[first..];
    let bytes = |i: usize| match &args[i] {
        AvmValue::Bytes(bytes) => bytes.clone(),
        AvmValue::Uint64(_) => Vec::new(),
    };
    let uint = |i: usize| match args[i] {
        AvmValue::Uint64(n) => n,
        AvmValue::Bytes(_) => 0,
    };
    let current = ctx.current_app_id();
    let mut access = AppStateAccess {
        executing_app_id: current,
        app_id: current,
        state,
        op,
        account: None,
        key: Vec::new(),
        value: None,
    };
    match instr.opcode {
        0x62 | 0x63 => {
            let (app, key) = if instr.opcode == 0x62 {
                (0, 1)
            } else {
                (uint(1), 2)
            };
            let found = locals_reference(machine.version, ctx, args[0].clone(), app);
            let (account, app) = found.unwrap_or_default();
            if instr.opcode == 0x63 {
                access.app_id = app;
            }
            access.account = Some(account);
            access.key = bytes(key);
        }
        0x66 | 0x68 => {
            let account = resolve_mutable_account(args[0].clone(), ctx, machine.version);
            access.account = Some(account.unwrap_or_default());
            access.key = bytes(1);
        }
        0x65 => {
            access.app_id = ctx.resolve_app(uint(0)).unwrap_or(0);
            access.key = bytes(1);
        }
        0xd4 => {
            access.app_id = uint(0);
            access.key = bytes(1);
        }
        _ => access.key = bytes(0),
    }
    access.value = current_value(machine.version, &access, ctx);
    Some(access)
}

/// go's `AppStateQuerying`: the value that the state has now.
pub(crate) fn current_value(
    version: u8,
    access: &AppStateAccess,
    ctx: &dyn AvmContext,
) -> Option<TealValue> {
    let account = match access.account {
        None => None,
        Some(account) => {
            let account = AvmValue::Bytes(account.to_vec());
            Some(match access.op {
                AppStateOp::Read => {
                    locals_reference(version, ctx, account, access.app_id)
                        .ok()?
                        .0
                }
                _ => resolve_mutable_account(account, ctx, version).ok()?,
            })
        }
    };
    ctx.app_state_value(access.state, access.app_id, account.as_ref(), &access.key)
}
