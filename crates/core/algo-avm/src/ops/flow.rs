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

//! Flow control opcodes: err, bnz, bz, b, return, assert, callsub, retsub,
//! proto, frame_dig, frame_bury, switch, match.

use algo_error::AlgoError;

use crate::bytecode::{Immediates, Instruction};
use crate::machine::{AvmMachine, CallFrame};
use crate::ops::helpers::{get_uint8, get_uint8_pair, immediates};

/// go's `backBranchEnabledVersion`.
const BACK_BRANCH_ENABLED_VERSION: u8 = 4;

/// `err` (0x00): always fail.
pub fn op_err(_machine: &mut AvmMachine, _instruction: &Instruction) -> Result<(), AlgoError> {
    Err(AlgoError::Avm {
        message: "err opcode executed".to_string(),
    })
}

/// `bnz offset` (0x40): pop top of stack; branch if non-zero.
pub fn op_bnz(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    let val = machine.pop_uint()?;
    validate_varint_target(machine, instruction)?;
    if val != 0 {
        branch(machine, instruction)?;
    }
    Ok(())
}

/// `bz offset` (0x41): pop top of stack; branch if zero.
pub fn op_bz(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    let val = machine.pop_uint()?;
    validate_varint_target(machine, instruction)?;
    if val == 0 {
        branch(machine, instruction)?;
    }
    Ok(())
}

/// `b offset` (0x42): unconditional branch.
pub fn op_b(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    branch(machine, instruction)?;
    Ok(())
}

/// `return` (0x43): pop uint64, finish execution. Non-zero = pass, zero = reject.
pub fn op_return(machine: &mut AvmMachine, _instruction: &Instruction) -> Result<(), AlgoError> {
    // go keeps the value as the only one on the stack and jumps to the end of
    // the program, whose rules decide the outcome.
    let last = machine.pop_any()?;
    machine.stack.clear();
    machine.stack.push(last);
    machine.next_pc = Some(machine.program.instructions.len());
    Ok(())
}

/// `assert` (0x44): pop uint64, error if zero.
pub fn op_assert(machine: &mut AvmMachine, _instruction: &Instruction) -> Result<(), AlgoError> {
    let val = machine.pop_uint()?;
    if val != 0 {
        Ok(())
    } else {
        // go `opAssert`: `assert failed pc=<byte offset>`.
        Err(AlgoError::Avm {
            message: format!("assert failed pc={}", machine.byte_pc()),
        })
    }
}

/// `callsub offset` (0x88): push return address + frame pointer, branch to target.
pub fn op_callsub(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    machine.call_stack.push(CallFrame {
        return_pc: machine.pc + 1,
        frame_pointer: machine.stack.len(),
        clear: false,
        args: 0,
        returns: 0,
    });
    let target = branch(machine, instruction)?;

    // Handshake with proto: set from_callsub if the branch target is a proto (0x8a).
    // Go: cx.fromCallsub = true only when cx.program[cx.nextpc] == protoByte
    const PROTO_BYTE: u8 = 0x8a;
    if (machine.program.instructions.get(target)).is_some_and(|i| i.opcode == PROTO_BYTE) {
        machine.from_callsub = true;
    }

    Ok(())
}

/// `retsub` (0x89): pop call frame and return to saved PC.
///
/// When `proto` was used (frame.clear == true), performs Go-style stack cleanup:
/// copies the top `returns` values down over the arguments, then truncates the stack.
pub fn op_retsub(machine: &mut AvmMachine, _instruction: &Instruction) -> Result<(), AlgoError> {
    let Some(frame) = machine.call_stack.pop() else {
        return Err(AlgoError::Avm {
            message: "retsub with empty callstack".to_string(),
        });
    };

    if frame.clear {
        // Go: expect = frame.height + frame.returns
        let expect = frame.frame_pointer + frame.returns;
        if machine.stack.len() < expect {
            if machine.stack.len() < frame.frame_pointer {
                return Err(AlgoError::Avm {
                    message: "retsub executed with stack below frame. Did you pop args?"
                        .to_string(),
                });
            } else if machine.stack.len() == frame.frame_pointer {
                return Err(AlgoError::Avm {
                    message: format!(
                        "retsub executed with no return values on stack. proto declared {}",
                        frame.returns
                    ),
                });
            } else {
                return Err(AlgoError::Avm {
                    message: format!(
                        "retsub executed with {} return values on stack. proto declared {}",
                        machine.stack.len() - frame.frame_pointer,
                        frame.returns
                    ),
                });
            }
        }

        // Go: argstart = frame.height - frame.args
        let argstart = frame.frame_pointer - frame.args;

        // Copy return values from [frame_pointer .. frame_pointer+returns)
        // down to [argstart .. argstart+returns).
        // We need to handle potential overlap, so collect first.
        let return_values = machine.stack[frame.frame_pointer..expect].to_vec();
        for (i, val) in return_values.into_iter().enumerate() {
            machine.stack[argstart + i] = val;
        }

        // Truncate stack to argstart + returns.
        machine.stack.truncate(argstart + frame.returns);
    }

    machine.next_pc = Some(frame.return_pc);
    Ok(())
}

/// `proto a r` (0x8a): declare subroutine expects `a` args and returns `r` values.
/// In go-algorand, callsub sets frame_pointer = stack.len() *before* entering the
/// callee, so the callee's arguments live *below* frame_pointer.
/// Proto marks the current call frame for stack cleanup on retsub.
pub fn op_proto(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    // Go: "proto was executed without a callsub"
    if !machine.from_callsub {
        return Err(AlgoError::Avm {
            message: "proto was executed without a callsub".to_string(),
        });
    }
    machine.from_callsub = false;

    let (num_args, num_returns) = get_uint8_pair(instruction)?;
    let (num_args, num_returns) = (usize::from(num_args), usize::from(num_returns));

    if num_args > machine.stack.len() {
        return Err(AlgoError::Avm {
            message: format!(
                "callsub to proto that requires {num_args} args with stack height {}",
                machine.stack.len()
            ),
        });
    }
    let frame = machine
        .call_stack
        .last_mut()
        .expect("`from_callsub` says callsub just pushed a frame");
    // Mark the frame for cleanup on retsub (Go: frame.clear = true).
    frame.clear = true;
    frame.args = num_args;
    frame.returns = num_returns;

    Ok(())
}

/// `frame_dig i` (0x8b): access value relative to frame pointer (signed int8 offset).
pub fn op_frame_dig(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    let idx = frame_index(machine, instruction, "frame_dig", machine.stack.len())?;
    let val = machine.stack[idx].clone();
    machine.push(val)
}

/// `frame_bury i` (0x8c): pop top of stack and write to frame-relative position.
pub fn op_frame_bury(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    let last = machine.stack.len() - 1;
    let idx = frame_index(machine, instruction, "frame_bury", last)?;
    machine.stack.swap_remove(idx);
    Ok(())
}

/// `switch` (0x8d): pop uint64 index; if index < n, branch to label[index].
pub fn op_switch(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    let offsets = immediates!(instruction, Immediates::Labels(labels) => labels);

    let index = machine.pop_uint()? as usize;

    if index < offsets.len() {
        let target = machine.get_branch_target(instruction, offsets[index])?;
        machine.next_pc = Some(target);
    }
    Ok(())
}

/// `match` (0x8e): pop a target and n case values, branch to first matching
/// label. Matches go-algorand's stack effect exactly: `"[A1, A2, ..., AN],
/// B" -> ""` -- the target `B` is pushed LAST (top of stack, popped
/// first), with the `N` case values `A1..AN` pushed before it in the same
/// left-to-right order as the opcode's label list.
pub fn op_match(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    let offsets = immediates!(instruction, Immediates::Labels(labels) => labels);

    let n = offsets.len();
    if n + 1 > machine.stack.len() {
        return Err(AlgoError::Avm {
            message: format!(
                "match expects {} stack args while stack only contains {}",
                n + 1,
                machine.stack.len()
            ),
        });
    }

    // Pop the target value (top of stack).
    let target_val = machine.pop()?;

    // Pop n case values (in reverse order since they were pushed first-to-last).
    let mut match_values = Vec::with_capacity(n);
    for _ in 0..n {
        match_values.push(machine.pop()?);
    }
    match_values.reverse(); // Now match_values[i] corresponds to offsets[i].

    // Find first match.
    for (i, val) in match_values.iter().enumerate() {
        if *val == target_val {
            let target = machine.get_branch_target(instruction, offsets[i])?;
            machine.next_pc = Some(target);
            return Ok(());
        }
    }

    Ok(())
}

/// The stack index `frame_dig` and `frame_bury` name relative to the frame,
/// which must be below `top`.
fn frame_index(
    machine: &AvmMachine,
    instruction: &Instruction,
    name: &str,
    top: usize,
) -> Result<usize, AlgoError> {
    let fail = |message: String| Err(AlgoError::Avm { message });
    let i = isize::from(get_uint8(instruction)? as i8);
    let Some(frame) = machine.call_stack.last() else {
        return fail(format!("{name} with empty callstack"));
    };
    // With `proto`, nothing below the declared arguments can be reached.
    if frame.clear && -i > frame.args as isize {
        return fail(format!("{name} {i} in sub with {} args", frame.args));
    }
    let idx = frame.frame_pointer as isize + i;
    if idx >= top as isize {
        return fail(format!("{name} above stack"));
    }
    usize::try_from(idx).or_else(|_| fail(format!("{name} below stack")))
}

/// go v5.1's varint branches (`opBnz`/`opBz`, LogicSigVersion 13+) work out and
/// validate the target before looking at the condition, so a bad offset fails
/// the program even when the branch is not taken. The fixed-width form (below
/// v13) only resolves a target that is taken.
fn validate_varint_target(
    machine: &AvmMachine,
    instruction: &Instruction,
) -> Result<(), AlgoError> {
    if let Immediates::BranchVarint(offset, varint_len) = instruction.immediates {
        machine.get_varint_branch_target(instruction, offset, varint_len)?;
    }
    Ok(())
}

/// Jump to the target of `b`/`bnz`/`bz`/`callsub`; the target is returned.
fn branch(machine: &mut AvmMachine, instruction: &Instruction) -> Result<usize, AlgoError> {
    let target = match instruction.immediates {
        Immediates::Int16(offset) => {
            if offset < 0 && machine.version < BACK_BRANCH_ENABLED_VERSION {
                return Err(AlgoError::Avm {
                    message: format!("negative branch offset -{:x}", offset.unsigned_abs()),
                });
            }
            machine.get_branch_target(instruction, offset)?
        }
        Immediates::BranchVarint(offset, varint_len) => {
            machine.get_varint_branch_target(instruction, offset, varint_len)?
        }
        _ => {
            return Err(AlgoError::Avm {
                message: "branch: expected Int16 or BranchVarint immediate".to_string(),
            })
        }
    };
    machine.next_pc = Some(target);
    Ok(target)
}
