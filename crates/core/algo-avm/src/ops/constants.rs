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

//! Constant-loading opcodes: intcblock, bytecblock, intc, bytec, pushint, pushbytes, etc.

use algo_error::AlgoError;

use crate::bytecode::{Immediates, Instruction};
use crate::machine::{AvmMachine, AvmValue};
use crate::opcode;
use crate::ops::helpers::{get_uint8, immediates};

/// `intcblock`: load integer constant pool from immediates.
pub fn op_intcblock(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    let values = immediates!(instruction, Immediates::IntBlock(values) => values);
    machine.int_constants = values.clone();
    Ok(())
}

/// `intc i`: push int_constants[i] onto stack.
pub fn op_intc(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    let idx = get_uint8(instruction)?;
    let val = get_int_constant(machine, usize::from(idx))?;
    machine.push(AvmValue::Uint64(val))
}

/// `intc_0` through `intc_3`: push int_constants[N] where N is derived from the opcode.
pub fn op_intc_n(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    let idx = (instruction.opcode - 0x22) as usize; // 0x22=0, 0x23=1, 0x24=2, 0x25=3
    let val = get_int_constant(machine, idx)?;
    machine.push(AvmValue::Uint64(val))
}

/// `bytecblock`: load byte constant pool from immediates.
pub fn op_bytecblock(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    let entries = immediates!(instruction, Immediates::ByteBlock(entries) => entries);
    check_byte_constants(machine, instruction, entries)?;
    machine.byte_constants = entries.clone();
    Ok(())
}

/// `bytec i`: push byte_constants[i] onto stack.
pub fn op_bytec(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    let idx = get_uint8(instruction)?;
    let val = get_byte_constant(machine, usize::from(idx))?;
    machine.push(AvmValue::Bytes(val))
}

/// `bytec_0` through `bytec_3`: push byte_constants[N] where N is derived from the opcode.
pub fn op_bytec_n(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    let idx = (instruction.opcode - 0x28) as usize; // 0x28=0, 0x29=1, 0x2a=2, 0x2b=3
    let val = get_byte_constant(machine, idx)?;
    machine.push(AvmValue::Bytes(val))
}

/// `pushint v`: push immediate varuint value onto stack.
pub fn op_pushint(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    let v = immediates!(instruction, Immediates::Varuint(v) => v);
    machine.push(AvmValue::Uint64(*v))
}

/// `pushbytes b`: push immediate byte array onto stack.
pub fn op_pushbytes(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    let b = immediates!(instruction, Immediates::Bytes(b) => b);
    machine.push(AvmValue::Bytes(b.clone()))
}

/// `pushints` (0x83): push each varuint value from the immediate list onto the stack, in order.
pub fn op_pushints(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    let values = immediates!(instruction, Immediates::PushInts(values) => values);
    machine.ensure_stack_room(values.len())?;
    for &v in values {
        machine.push(AvmValue::Uint64(v))?;
    }
    Ok(())
}

/// `pushbytess` (0x82): push each byte array from the immediate list onto the stack, in order.
pub fn op_pushbytess(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    let entries = immediates!(instruction, Immediates::PushBytess(entries) => entries);
    check_byte_constants(machine, instruction, entries)?;
    machine.ensure_stack_room(entries.len())?;
    for entry in entries {
        machine.push(AvmValue::Bytes(entry.clone()))?;
    }
    Ok(())
}

/// go's `byteImmArgs` (`eval.go`): what the protocol's `LogicSigVersion` says
/// about the constants, checked each time the opcode runs.
fn check_byte_constants(
    machine: &AvmMachine,
    instruction: &Instruction,
    entries: &[Vec<u8>],
) -> Result<(), AlgoError> {
    if machine.logic_sig_version >= opcode::CHECKED_BYTE_CONSTANTS_VERSION {
        let limit = opcode::MAX_STRING_SIZE;
        if let Some((i, b)) = entries.iter().enumerate().find(|(_, b)| b.len() > limit) {
            return Err(AlgoError::Avm {
                message: format!(
                    "{} arg {i} is too big ({} bytes, limit {limit})",
                    machine.current_op_name(),
                    b.len()
                ),
            });
        }
    } else if entries.last().is_some_and(Vec::is_empty)
        && machine
            .program
            .instructions
            .last()
            .is_some_and(|last| last.offset == instruction.offset)
    {
        return Err(AlgoError::Avm {
            message: "const bytes list ran past end of program".to_string(),
        });
    }
    Ok(())
}

fn get_int_constant(machine: &AvmMachine, idx: usize) -> Result<u64, AlgoError> {
    machine
        .int_constants
        .get(idx)
        .copied()
        .ok_or_else(|| AlgoError::Avm {
            message: format!(
                "intc {idx} beyond {} constants",
                machine.int_constants.len()
            ),
        })
}

fn get_byte_constant(machine: &AvmMachine, idx: usize) -> Result<Vec<u8>, AlgoError> {
    machine
        .byte_constants
        .get(idx)
        .cloned()
        .ok_or_else(|| AlgoError::Avm {
            message: format!(
                "bytec {idx} beyond {} constants",
                machine.byte_constants.len()
            ),
        })
}
