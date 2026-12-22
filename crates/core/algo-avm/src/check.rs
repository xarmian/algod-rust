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

//! go's static check of a program (`logic.CheckSignature` /
//! `logic.CheckContract` -> `check`/`checkStep`,
//! `data/transactions/logic/eval.go`; issues #2225, #2286).
//!
//! A node runs the check BEFORE it evaluates a LogicSig
//! (`verify.logicSigSanityCheck`) and when an application is created or
//! updated (`ledger/apply/application.go` `checkPrograms`), so a malformed
//! program never reaches the runtime `step` texts
//! (`program ends without immediate value(s)`): the error is reported as
//! `pc=%3d <err>`. `step`'s own `<op> changed stack height improperly` /
//! `<op> produced <T> but intended <U>` are invariants of go's own opcode
//! implementations (they cannot be reached by any program), so they have no
//! counterpart here.
//!
//! The verdict and the text equal go's for every program: `algo-conformance`'s
//! check corpus and `tests/program_oracle_parity.rs` compare both.

use crate::machine::ExecMode;
use crate::opcode::{self, CostKind, ImmKind};

/// Go's `binary.Uvarint`: `(value, bytes read)`; the count is `0` when the
/// buffer ends first and negative on 64-bit overflow.
pub fn uvarint(buf: &[u8]) -> (u64, isize) {
    let mut x: u64 = 0;
    let mut shift = 0u32;
    for (i, &b) in buf.iter().enumerate() {
        if i == 10 {
            return (0, -((i + 1) as isize));
        }
        if b < 0x80 {
            if i == 9 && b > 1 {
                return (0, -((i + 1) as isize));
            }
            return (x | (u64::from(b) << shift), (i + 1) as isize);
        }
        x |= u64::from(b & 0x7f) << shift;
        shift += 7;
    }
    (0, 0)
}

/// Go's `binary.Varint` (zigzag over [`uvarint`]).
fn varint(buf: &[u8]) -> (i64, isize) {
    let (ux, n) = uvarint(buf);
    let mut x = (ux >> 1) as i64;
    if ux & 1 != 0 {
        x = !x;
    }
    (x, n)
}

/// go's `parseIntImmArgs` (`assembler.go`): the end of an `intcblock` /
/// `pushints` immediate, or go's error text.
fn int_block_end(program: &[u8], mut pos: usize) -> Result<usize, String> {
    let (count, used) = uvarint(&program[pos.min(program.len())..]);
    if used <= 0 {
        return Err(format!("could not decode length of int list at pc={pos}"));
    }
    pos += used as usize;
    if count > program.len() as u64 {
        return Err("const int list with too many items".to_string());
    }
    for i in 0..count {
        if pos >= program.len() {
            return Err("const int list ran past end of program".to_string());
        }
        let (_, used) = uvarint(&program[pos..]);
        if used <= 0 {
            return Err(format!("could not decode int const[{i}] at pc={pos}"));
        }
        pos += used as usize;
    }
    Ok(pos)
}

/// go's `byteImmArgs` (`eval.go`) for `bytecblock` / `pushbytess`: the end of
/// the immediate, or go's error text. The rules around it depend on the
/// protocol's `LogicSigVersion`, not on the version of the program.
fn byte_block_end(
    program: &[u8],
    mut pos: usize,
    name: &str,
    logic_sig_version: u64,
) -> Result<usize, String> {
    const RAN_PAST: &str = "const bytes list ran past end of program";
    let (count, used) = uvarint(&program[pos.min(program.len())..]);
    if used <= 0 {
        return Err(format!("could not decode length of bytes list at pc={pos}"));
    }
    pos += used as usize;
    if count > program.len() as u64 {
        return Err("const bytes list with too many items".to_string());
    }
    let mut too_big = None;
    let mut last_empty = false;
    for i in 0..count {
        if pos >= program.len() {
            return Err(RAN_PAST.to_string());
        }
        let (len, used) = uvarint(&program[pos..]);
        if used <= 0 {
            return Err(format!("could not decode []byte const[{i}] at pc={pos}"));
        }
        pos += used as usize;
        let end = (pos as u64).checked_add(len);
        match end {
            Some(end) if end <= program.len() as u64 => pos = end as usize,
            _ => return Err(RAN_PAST.to_string()),
        }
        last_empty = len == 0;
        if len > opcode::MAX_STRING_SIZE as u64 {
            too_big.get_or_insert((i, len));
        }
    }
    if logic_sig_version >= opcode::CHECKED_BYTE_CONSTANTS_VERSION {
        if let Some((i, len)) = too_big {
            return Err(format!(
                "{name} arg {i} is too big ({len} bytes, limit {})",
                opcode::MAX_STRING_SIZE
            ));
        }
    } else if last_empty && pos == program.len() {
        return Err(RAN_PAST.to_string());
    }
    Ok(pos)
}

/// go's `sharedResourcesVersion`.
const SHARED_RESOURCES_VERSION: u8 = 9;
/// go's `backBranchEnabledVersion`: from here on a program may loop, so the
/// static cost bounds nothing.
const BACK_BRANCH_ENABLED_VERSION: u8 = 4;

/// What go's `check` reads from its `EvalParams` and transaction.
#[derive(Debug, Clone, Copy)]
pub struct CheckParams {
    /// `Proto.LogicSigVersion`.
    pub logic_sig_version: u64,
    /// `computeMinAvmVersion` of the group.
    pub min_avm_version: u64,
    /// `remainingBudget()` when the check starts.
    pub budget: i64,
    /// The application call has a `tx.Access` list.
    pub tx_access: bool,
}

impl CheckParams {
    /// The parameters of a LogicSig of `group`, `budget` being what the
    /// LogicSigs before it left of the group's pool.
    pub fn logicsig(
        group: &[algo_types::SignedTransaction],
        consensus: &algo_types::consensus::ConsensusParams,
        budget: i64,
    ) -> Self {
        Self {
            logic_sig_version: consensus.logic_sig_version,
            min_avm_version: crate::logicsig_context::compute_min_avm_version(group),
            budget,
            tx_access: false,
        }
    }
}

/// How many field values have a cost, for the opcodes whose cost depends on
/// their immediate (go's `costByField` and `costs`).
fn costed_fields(op: u8, version: u8) -> Option<u8> {
    Some(match op {
        0x05 | 0x06 => 2, // ecdsa_verify, _pk_decompress
        0xe0..=0xe5 => 4, // ec_*
        0xe6 | 0xe7 => 2, // mimc, poseidon2
        0x85 if version >= opcode::FALCON_CONFIG_VERSION => 2, // falcon_verify
        0xe8 => 2,        // mldsa_verify
        _ => return None,
    })
}

/// The branch bookkeeping of `check`: which offsets began an instruction and
/// which are targeted by a branch (go's `instructionStarts`/`branchTargets`).
struct Targets {
    starts: Vec<bool>,
    targets: Vec<bool>,
}

impl Targets {
    /// go's `checkBranch` / `checkBranchVarint` / `checkSwitch` tail: a branch
    /// that goes backwards must land on an instruction that already began.
    fn note(&mut self, target: usize, backwards: bool) -> Result<(), String> {
        if backwards && !self.starts[target] {
            return Err(format!(
                "back branch target {target} is not an aligned instruction"
            ));
        }
        self.targets[target] = true;
        Ok(())
    }
}

/// go's `check` of a program run in `mode`: its error text, `None` when the
/// program is fine.
pub fn static_check(program: &[u8], mode: ExecMode, params: &CheckParams) -> Option<String> {
    if params.logic_sig_version == 0 {
        return Some("LogicSig not supported".to_string());
    }
    if program.is_empty() {
        return Some("invalid program (empty)".to_string());
    }
    let (version, vlen) = uvarint(program);
    if vlen <= 0 {
        return Some("invalid version".to_string());
    }
    if version > u64::from(opcode::MAX_AVM_VERSION) {
        return Some(format!(
            "program version {version} greater than max supported version {}",
            opcode::MAX_AVM_VERSION
        ));
    }
    if version > params.logic_sig_version {
        return Some(format!(
            "program version {version} greater than protocol supported version {}",
            params.logic_sig_version
        ));
    }
    let version = version as u8;
    if version < SHARED_RESOURCES_VERSION && mode == ExecMode::Application && params.tx_access {
        return Some("pre-sharedResources program cannot be invoked with tx.Access".to_string());
    }
    if u64::from(version) < params.min_avm_version {
        return Some(format!(
            "program version must be >= {} for this transaction group, but have version {version}",
            params.min_avm_version
        ));
    }
    let mut static_cost = 0;
    let len = program.len();
    let mut pc = vlen as usize;
    let mut t = Targets {
        starts: vec![false; len + 1],
        targets: vec![false; len + 1],
    };
    let fail = |pc: usize, msg: String| Some(format!("pc={pc:>3} {msg}"));
    while pc < len {
        t.starts[pc] = true;
        let op = program[pc];
        // Version 0 runs the opcodes of version 1.
        if opcode::lookup(op).is_none_or(|s| s.version > version.max(1)) {
            return fail(pc, format!("illegal opcode 0x{op:02x}"));
        }
        let (spec, header) = match opcode::resolve(program, pc) {
            Ok(found) => found,
            Err(e) => return fail(pc, e),
        };
        if !crate::arg_gate::mode_allows(spec, version, mode) {
            return fail(pc, format!("{} not allowed in current mode", spec.name));
        }
        let varint_branch =
            opcode::is_varint_branch_opcode(op) && version >= opcode::VARINT_BRANCH_VERSION;
        let size = if varint_branch {
            None
        } else {
            match opcode::effective_imm(spec, version) {
                ImmKind::None => Some(header),
                ImmKind::Uint8 => Some(header + 1),
                ImmKind::Uint8Uint8 | ImmKind::Int16 => Some(header + 2),
                ImmKind::Uint8Uint8Uint8 => Some(header + 3),
                _ => None,
            }
        };
        let next;
        if let Some(size) = size {
            if pc + size > len {
                return fail(pc, "program ends without immediate value(s)".to_string());
            }
            if costed_fields(op, version).is_some_and(|n| program[pc + 1] >= n) {
                return fail(pc, format!("{} reported non-positive cost 0", spec.name));
            }
            if spec.imm == ImmKind::Int16 {
                // go's `checkBranch` for `bnz`/`bz`/`b`/`callsub`.
                let offset = i64::from(i16::from_be_bytes([program[pc + 1], program[pc + 2]]));
                if offset < 0 && version < 4 {
                    // `%x` of a negative int.
                    return fail(pc, format!("negative branch offset -{:x}", -offset));
                }
                let target = pc as i64 + 3 + offset;
                let too_far = if version >= 2 {
                    target > len as i64 || target < 0
                } else {
                    target >= len as i64 || target < 0
                };
                if too_far {
                    return fail(pc, format!("branch target {target} outside of program"));
                }
                if let Err(e) = t.note(target as usize, target < pc as i64 + 3) {
                    return fail(pc, e);
                }
            }
            next = pc + size;
        } else if varint_branch {
            let (offset, used) = varint(program.get(pc + 1..).unwrap_or(&[]));
            if used == 0 {
                return fail(pc, "program ends without branch target".to_string());
            }
            if used < 0 {
                return fail(pc, "branch offset varint overflows int64".to_string());
            }
            // go v5.1 `branchTargetVarint`: reject offsets outside the program
            // before computing the target (also guards a 32-bit `int`).
            if offset > len as i64 || offset < -(len as i64) {
                return fail(pc, format!("branch offset {offset} outside of program"));
            }
            let instr_size = 1 + used as usize;
            let target = if offset < 0 {
                pc as i64 + offset
            } else {
                (pc + instr_size) as i64 + offset
            };
            if target > len as i64 || target < 0 {
                return fail(pc, format!("branch target {target} outside of program"));
            }
            if let Err(e) = t.note(target as usize, target < pc as i64) {
                return fail(pc, e);
            }
            next = pc + instr_size;
        } else {
            match spec.imm {
                ImmKind::Varuint => {
                    let pos = pc + 1;
                    let (_, used) = uvarint(program.get(pos..).unwrap_or(&[]));
                    if used <= 0 {
                        return fail(pc, format!("could not decode int at program[{pos}]"));
                    }
                    next = pos + used as usize;
                }
                ImmKind::VaruintBytes => {
                    let mut pos = pc + 1;
                    let (blen, used) = uvarint(program.get(pos..).unwrap_or(&[]));
                    if used <= 0 {
                        return fail(pc, format!("could not decode length at program[{pos}]"));
                    }
                    pos += used as usize;
                    match (pos as u64).checked_add(blen) {
                        Some(end) if end <= len as u64 => next = end as usize,
                        _ => return fail(pc, format!("pushbytes too long at program[{pos}]")),
                    }
                }
                ImmKind::IntcBlock | ImmKind::PushInts => match int_block_end(program, pc + 1) {
                    Ok(end) => next = end,
                    Err(e) => return fail(pc, e),
                },
                ImmKind::BytecBlock | ImmKind::PushBytess => {
                    match byte_block_end(program, pc + 1, spec.name, params.logic_sig_version) {
                        Ok(end) => next = end,
                        Err(e) => return fail(pc, e),
                    }
                }
                ImmKind::Labels => {
                    // go's `checkSwitch` / `switchTarget`.
                    let Some(&count) = program.get(pc + 1) else {
                        return fail(pc, format!("bare {} opcode at end of program", spec.name));
                    };
                    let count = usize::from(count);
                    let eoi = pc + 2 + 2 * count;
                    for i in 0..count {
                        if eoi > len {
                            return fail(
                                pc,
                                format!("{} opcode claims to extend beyond program", spec.name),
                            );
                        }
                        let at = pc + 2 + 2 * i;
                        let offset = i64::from(i16::from_be_bytes([program[at], program[at + 1]]));
                        let target = eoi as i64 + offset;
                        if target > len as i64 || target < 0 {
                            return fail(pc, format!("branch target {target} outside of program"));
                        }
                        if let Err(e) = t.note(target as usize, target < eoi as i64) {
                            return fail(pc, e);
                        }
                    }
                    next = eoi;
                }
                _ => unreachable!("every other immediate has a fixed size"),
            }
        }
        // go: a branch target inside the instruction just walked is not an
        // instruction boundary (reported at the pc AFTER the instruction).
        let first = pc + 1;
        let end = next.min(len + 1).max(first);
        if let Some(off) = t.targets[first..end].iter().position(|&b| b) {
            let p = first + off;
            return fail(
                next,
                format!("branch target {p} is not an aligned instruction"),
            );
        }
        pc = next;
        if version < BACK_BRANCH_ENABLED_VERSION {
            // Nothing these versions have costs by length or field.
            if let CostKind::Static(cost) = opcode::effective_cost(spec, version) {
                static_cost += cost as i64;
            }
            if static_cost > params.budget {
                return fail(
                    pc,
                    format!("static cost budget of {} exceeded", params.budget),
                );
            }
        }
    }
    None
}

/// [`static_check`] of a LogicSig program (`logic.CheckSignature`).
pub fn logicsig_static_check(program: &[u8], params: &CheckParams) -> Option<String> {
    static_check(program, ExecMode::LogicSig, params)
}

/// [`static_check`] of an application program (`logic.CheckContract`).
pub fn contract_static_check(program: &[u8], params: &CheckParams) -> Option<String> {
    static_check(program, ExecMode::Application, params)
}

#[cfg(test)]
mod tests {
    pub(super) const PARAMS: super::CheckParams = super::CheckParams {
        logic_sig_version: 14,
        min_avm_version: 0,
        budget: 20_000,
        tx_access: false,
    };

    // Issue #2576: go's `TestBranchOffsetTruncation`. Varint branch offsets too
    // large for a 32-bit int are rejected by the checker, the evaluator and the
    // disassembler alike, rather than truncated into a valid target.
    #[test]
    fn varint_branch_offsets_beyond_32_bits_are_outside_of_program() {
        use crate::machine::{AvmMachine, ExecMode};
        fn varint(v: i64) -> Vec<u8> {
            // binary.AppendVarint: zigzag then uvarint
            let mut u = ((v << 1) ^ (v >> 63)) as u64;
            let mut out = Vec::new();
            while u >= 0x80 {
                out.push((u as u8) | 0x80);
                u >>= 7;
            }
            out.push(u as u8);
            out
        }
        let offsets = [
            1i64 << 32,
            (1i64 << 32) + 2,
            -(1i64 << 32),
            i64::MAX,
            i64::MIN,
        ];
        for op in [0x42u8, 0x41, 0x40, 0x88] {
            for offset in offsets {
                // pushint 0; <op> <offset>; pushint 1; pushint 1
                let mut program = vec![13u8, 0x81, 0x00, op];
                program.extend(varint(offset));
                program.extend_from_slice(&[0x81, 0x01, 0x81, 0x01]);
                let what = format!("{op:#x} {offset}");
                let e = super::static_check(&program, super::ExecMode::LogicSig, &PARAMS)
                    .unwrap_or_else(|| panic!("check accepted {what}"));
                assert!(e.contains("outside of program"), "{what}: {e}");
                let e = crate::disassembler::disassemble(&program)
                    .err()
                    .unwrap_or_else(|| panic!("disassembled {what}"));
                assert!(e.contains("outside of program"), "{what}: {e}");
                // the evaluator: parse + run
                let run = crate::bytecode::parse(&program)
                    .map_err(|e| e.to_string())
                    .and_then(|p| {
                        AvmMachine::new(p, ExecMode::LogicSig, 1000)
                            .run(&mut crate::context::NullContext)
                            .map_err(|e| e.to_string())
                    });
                let e = run.err().unwrap_or_else(|| panic!("ran {what}"));
                assert!(e.contains("outside of program"), "{what}: {e}");
            }
        }
    }

    // The other side of `TestBranchOffsetTruncation`: a valid offset, taken or
    // not, still runs (offset 0 falls through to the next instruction).
    #[test]
    fn varint_branches_with_valid_offsets_run_taken_or_not() {
        use crate::machine::{AvmMachine, ExecMode};
        // pushint <cond>; <op> 0; pushint 1
        for (op, cond) in [(0x40u8, 0u8), (0x40, 1), (0x41, 0), (0x41, 1)] {
            let program = vec![13u8, 0x81, cond, op, 0x00, 0x81, 0x01];
            assert!(super::static_check(&program, super::ExecMode::LogicSig, &PARAMS).is_none());
            let parsed = crate::bytecode::parse(&program).unwrap();
            let mut m = AvmMachine::new(parsed, ExecMode::LogicSig, 1000);
            assert!(
                m.run(&mut crate::context::NullContext).unwrap(),
                "{op:#x} {cond}"
            );
        }
    }

    // Issue #2575: `mldsa_verify <p>` with a parameter set that has no cost.
    #[test]
    fn mldsa_verify_unknown_parameter_set_has_no_cost() {
        let prog = |cfg: u8| {
            let mut p = vec![14u8];
            for _ in 0..4 {
                p.extend_from_slice(&[0x80, 0x00]);
            }
            p.extend_from_slice(&[0xe8, cfg, 0x22]);
            p
        };
        let e = super::static_check(&prog(2), super::ExecMode::LogicSig, &PARAMS).unwrap();
        assert!(
            e.contains("mldsa_verify reported non-positive cost 0"),
            "{e}"
        );
        assert!(super::static_check(&prog(1), super::ExecMode::LogicSig, &PARAMS).is_none());
    }

    // Issue #2572: v14 `falcon_verify <config>` in go's `check`.
    #[test]
    fn falcon_verify_config_is_checked_and_the_walk_goes_on() {
        // v14: pushbytes x3, falcon_verify <cfg>, then an out-of-range branch
        let prog = |cfg: u8, tail: &[u8]| {
            let mut p = vec![14u8, 0x80, 0x00, 0x80, 0x00, 0x80, 0x00, 0x85, cfg];
            p.extend_from_slice(tail);
            p
        };
        // config 2 has no cost: go reports `non-positive cost 0`
        let e = super::static_check(&prog(2, &[0x22]), super::ExecMode::LogicSig, &PARAMS).unwrap();
        assert!(
            e.contains("falcon_verify reported non-positive cost 0"),
            "{e}"
        );
        // a known config continues the walk: a bad opcode after it is found
        let e = super::static_check(&prog(1, &[0xff]), super::ExecMode::LogicSig, &PARAMS);
        assert!(
            e.is_some(),
            "the walk must continue past a costed falcon_verify"
        );
    }

    use super::*;

    #[test]
    fn a_valid_program_passes() {
        // v8: int 1
        assert_eq!(logicsig_static_check(&[8, 0x81, 1], &PARAMS), None);
        assert_eq!(contract_static_check(&[8, 0x81, 1], &PARAMS), None);
    }

    #[test]
    fn a_truncated_fixed_size_immediate_is_go_s_text_and_pc() {
        // v8: pushint 1; txn <missing field>
        assert_eq!(
            logicsig_static_check(&[8, 0x81, 1, 0x31], &PARAMS).as_deref(),
            Some("pc=  3 program ends without immediate value(s)")
        );
    }

    #[test]
    fn the_run_mode_decides_which_opcodes_are_allowed() {
        // v8: `balance` (application only) and `arg_0` (LogicSig only).
        assert_eq!(
            logicsig_static_check(&[8, 0x60], &PARAMS).as_deref(),
            Some("pc=  1 balance not allowed in current mode")
        );
        assert_eq!(contract_static_check(&[8, 0x60], &PARAMS), None);
        assert_eq!(logicsig_static_check(&[8, 0x2d], &PARAMS), None);
        assert!(contract_static_check(&[8, 0x2d], &PARAMS)
            .is_some_and(|e| e.ends_with("not allowed in current mode")));
    }

    #[test]
    fn a_forward_branch_to_the_end_of_the_program_is_fine_and_past_it_is_not() {
        // v8: b +0 (to the end of the program, 4)
        assert_eq!(logicsig_static_check(&[8, 0x42, 0, 0], &PARAMS), None);
        // b +1: one byte past the end.
        assert_eq!(
            logicsig_static_check(&[8, 0x42, 0, 1], &PARAMS).as_deref(),
            Some("pc=  1 branch target 5 outside of program")
        );
    }

    #[test]
    fn a_varint_branch_offset_longer_than_the_program_is_rejected_by_offset() {
        // v13 `b` with varint offset +10 (zigzag 0x14) in a 3-byte program:
        // go v5.1 reports the offset, not the computed target.
        assert_eq!(
            logicsig_static_check(&[13, 0x42, 0x14], &PARAMS).as_deref(),
            Some("pc=  1 branch offset 10 outside of program")
        );
        // Within the length bound the target message is unchanged.
        assert_eq!(
            logicsig_static_check(&[13, 0x42, 0x04], &PARAMS).as_deref(),
            Some("pc=  1 branch target 5 outside of program")
        );
    }

    #[test]
    fn varuint_decoding_follows_go() {
        assert_eq!(uvarint(&[0x01]), (1, 1));
        assert_eq!(uvarint(&[0xac, 0x02]), (300, 2));
        assert_eq!(uvarint(&[0xac]), (0, 0));
        assert!(uvarint(&[0xff; 11]).1 < 0);
        assert_eq!(varint(&[0x03]), (-2, 1));
        assert_eq!(varint(&[0x04]), (2, 1));
    }

    fn costs(program: &[u8], budget: i64) -> Option<String> {
        logicsig_static_check(program, &CheckParams { budget, ..PARAMS })
    }

    /// go's `TestBackwardCompatTEALv1` (`backwardCompat_test.go`): the static cost
    /// of its `programV1` is 2140 for versions 0 and 1 (cheaper hashes), 2308
    /// for 2 and 3, and is not bounded from version 4 on.
    #[test]
    fn static_cost_bounds_programs_without_back_branches() {
        let mut program = hex::decode(PROGRAM_V1_HEX).unwrap();
        for (version, cost) in [(0, 2140), (1, 2140), (2, 2308), (3, 2308)] {
            program[0] = version;
            let e = costs(&program, cost - 1).unwrap();
            assert!(
                e.ends_with(&format!("static cost budget of {} exceeded", cost - 1)),
                "{e}"
            );
            assert_eq!(costs(&program, cost), None, "version {version}");
        }
        program[0] = 4;
        assert_eq!(costs(&program, 0), None);
    }

    const PROGRAM_V1_HEX: &str = "01200500010220ffffffffffffffffff012608014120559aead08264d5795d3909718cdd05abd49572e84fe55590eef31a88a08fdffd0142201f675bff07515f5df96737194ea945c36c41e7b4fcef307b7cd4d0e602a6911101432034b99f8dde1ba273c0a28cf5b2e4dbe497f8cb2453de0c8ba6d578c9431a62cb0100200000000000000000000000000000000000000000000000000000000000000000280129122a022b1210270403270512102d2e2f041022082209230a230b240c220d230e230f231022112312231314301525121617182319231a221b21041c1d12222312242512102104231210482829122a2b121027042706121048310031071331013102121022310413103105310613103108311613103109310a1210310b310f1310310c310d1210310e31101310311131121310311331141210311531171210483300003300071333000133000212102233000413103300053300061310330008330016131033000933000a121033000b33000f131033000c33000d121033000e3300101310330011330012131033001333001412103300153300171210483200320112320232041310320327071210350034001040000100234912";

    /// go's `TestSlowLogic` (`eval_test.go`): a program that repeats `keccak256`
    /// as often as version 2 cannot afford still fits under version 1's cost.
    #[test]
    fn slow_logic_is_grandfathered_by_version() {
        const MAX_COST: i64 = 25_000;
        let fragment = "byte 0x666E6F7264\nkeccak256\n\
             byte 0xc195eca25a6f4c82bfba0287082ddb0d602ae9230f9cf1f1a40b68f8e2c41567\n==\n";
        let build = |reps: i64, version: u8| {
            let mut source = format!("#pragma version {version}\n{fragment}");
            for _ in 0..reps {
                source.push_str(fragment);
                source.push_str("&&\n");
            }
            crate::assembler::assemble_string(&source).unwrap().program
        };
        let (v1, v2) = (MAX_COST / 30, MAX_COST / 134);
        assert!(costs(&build(v1, 1), MAX_COST).is_some());
        assert_eq!(costs(&build(v2, 1), MAX_COST), None);
        assert!(costs(&build(v2, 2), MAX_COST).is_some());
        // From version 4 on the evaluation itself runs out of budget.
        for reps in [v1, v2] {
            let program = build(reps, 4);
            assert_eq!(costs(&program, 0), None);
            let mut budget = crate::group::GroupBudget::with_remaining(MAX_COST);
            let e = crate::run_logicsig_program(
                &program,
                &mut crate::context::NullContext,
                &mut budget,
            )
            .unwrap_err();
            assert!(
                e.to_string().contains("dynamic cost budget exceeded"),
                "{e}"
            );
        }
    }
}
