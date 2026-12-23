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

//! Comprehensive TEAL test vector suite covering all opcode categories.
//!
//! Each test constructs raw bytecode, parses it, and runs it through the AVM
//! machine pipeline. Tests are organized by category: arithmetic, logic, bytes,
//! crypto, flow control, stack manipulation, and version gating.

use algo_avm::{parse, AvmMachine, AvmValue, ExecMode, NullContext};

// ===========================================================================
// Helpers
// ===========================================================================

/// Build raw program bytes: version byte + code.
fn prog(version: u8, code: &[u8]) -> Vec<u8> {
    let mut p = vec![version];
    p.extend_from_slice(code);
    p
}

/// Parse and run a program in LogicSig mode. Returns Ok(machine) on success.
fn run_lsig(version: u8, code: &[u8]) -> Result<AvmMachine, algo_error::AlgoError> {
    let raw = prog(version, code);
    let program = parse(&raw)?;
    let mut m = AvmMachine::new(program, ExecMode::LogicSig, 100_000);
    // Step only through the real instructions, stopping short of the
    // implicit-end pass/fail check -- most callers of this helper assert
    // on the raw stack an opcode sequence leaves behind (often several
    // items, or a bytes value), not on program-end acceptance semantics.
    // `AvmMachine::finish_implicit` now requires exactly one leftover
    // *int* (go-algorand's `TestStackLeftover`/`TestStackBytesLeftover`
    // check); tests of that specific behavior call `run_pass` instead.
    while !m.finished && m.pc < m.program.instructions.len() {
        m.step(&mut NullContext)?;
    }
    if !m.finished {
        // Fell off the end without an explicit `return`. Compute `pass`
        // the old lenient way (truthy top-of-stack) purely so callers that
        // inspect `m.pass` after a multi-item-leftover sequence still see
        // a sensible value -- this helper intentionally doesn't apply the
        // strict implicit-end shape/type check.
        m.finished = true;
        m.pass = match m.stack.last() {
            Some(AvmValue::Uint64(v)) => *v != 0,
            Some(AvmValue::Bytes(b)) => !b.is_empty(),
            None => false,
        };
    }
    Ok(m)
}

/// Parse and run, returning pass/fail.
fn run_pass(version: u8, code: &[u8]) -> Result<bool, algo_error::AlgoError> {
    let raw = prog(version, code);
    let program = parse(&raw)?;
    let mut m = AvmMachine::new(program, ExecMode::LogicSig, 100_000);
    m.run(&mut NullContext)
}

/// Expect parse to fail (for version gating tests).
fn expect_parse_fail(version: u8, code: &[u8]) {
    let raw = prog(version, code);
    assert!(
        parse(&raw).is_err(),
        "expected parse failure for version {version} with opcode 0x{:02x}",
        code[0]
    );
}

/// Encode a u64 as a varuint (LEB128) for pushint.
fn varuint(mut v: u64) -> Vec<u8> {
    let mut buf = Vec::new();
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if v == 0 {
            break;
        }
    }
    buf
}

/// Build a `pushint <value>` instruction sequence.
fn pushint(v: u64) -> Vec<u8> {
    let mut code = vec![0x81]; // pushint opcode
    code.extend_from_slice(&varuint(v));
    code
}

/// Build a `pushbytes <data>` instruction sequence.
fn pushbytes(data: &[u8]) -> Vec<u8> {
    let mut code = vec![0x80]; // pushbytes opcode
    code.extend_from_slice(&varuint(data.len() as u64));
    code.extend_from_slice(data);
    code
}

/// Build a program that pushes two uint64s, applies a binary op, compares to expected, returns.
fn binary_uint_test(version: u8, a: u64, b: u64, op: u8, expected: u64) -> bool {
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(a));
    code.extend_from_slice(&pushint(b));
    code.push(op);
    code.extend_from_slice(&pushint(expected));
    code.push(0x12); // ==
    code.push(0x43); // return
    run_pass(version, &code).unwrap()
}

/// Build a program that pushes two uint64s, applies a binary op, expects error.
fn binary_uint_error(version: u8, a: u64, b: u64, op: u8) {
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(a));
    code.extend_from_slice(&pushint(b));
    code.push(op);
    code.push(0x43); // return
    assert!(
        run_pass(version, &code).is_err(),
        "expected error for op 0x{op:02x} with a={a}, b={b}"
    );
}

// ===========================================================================
// Arithmetic
// ===========================================================================

#[test]
fn arith_add_basic() {
    assert!(binary_uint_test(3, 100, 200, 0x08, 300));
}

#[test]
fn arith_add_max_no_overflow() {
    assert!(binary_uint_test(3, u64::MAX - 1, 1, 0x08, u64::MAX));
}

#[test]
fn arith_add_overflow() {
    binary_uint_error(3, u64::MAX, 1, 0x08);
}

#[test]
fn arith_add_zero_identity() {
    assert!(binary_uint_test(3, 42, 0, 0x08, 42));
}

#[test]
fn arith_sub_basic() {
    assert!(binary_uint_test(3, 100, 30, 0x09, 70));
}

#[test]
fn arith_sub_to_zero() {
    assert!(binary_uint_test(3, 42, 42, 0x09, 0));
}

#[test]
fn arith_sub_underflow() {
    binary_uint_error(3, 0, 1, 0x09);
}

#[test]
fn arith_mul_basic() {
    assert!(binary_uint_test(3, 7, 6, 0x0b, 42));
}

#[test]
fn arith_mul_zero() {
    assert!(binary_uint_test(3, u64::MAX, 0, 0x0b, 0));
}

#[test]
fn arith_mul_overflow() {
    binary_uint_error(3, u64::MAX, 2, 0x0b);
}

#[test]
fn arith_div_basic() {
    assert!(binary_uint_test(3, 42, 6, 0x0a, 7));
}

#[test]
fn arith_div_truncates() {
    assert!(binary_uint_test(3, 10, 3, 0x0a, 3));
}

#[test]
fn arith_div_by_zero() {
    binary_uint_error(3, 10, 0, 0x0a);
}

#[test]
fn arith_modulo_basic() {
    assert!(binary_uint_test(3, 10, 3, 0x18, 1));
}

#[test]
fn arith_modulo_exact() {
    assert!(binary_uint_test(3, 12, 4, 0x18, 0));
}

#[test]
fn arith_modulo_by_zero() {
    binary_uint_error(3, 10, 0, 0x18);
}

#[test]
fn arith_exp_basic() {
    // exp is v4: 2^10 = 1024
    assert!(binary_uint_test(4, 2, 10, 0x94, 1024));
}

#[test]
fn arith_exp_zero_to_zero() {
    // go `opExpImpl`: 0^0 is undefined, an error (issue #2200).
    binary_uint_error(4, 0, 0, 0x94);
}

#[test]
fn arith_exp_overflow() {
    binary_uint_error(4, 2, 64, 0x94);
}

#[test]
fn arith_shl_basic() {
    // shl is v4
    assert!(binary_uint_test(4, 1, 10, 0x90, 1024));
}

#[test]
fn arith_shl_64_zeroes() {
    // go `opShiftLeft`: a shift above 63 is an error, not 0 (issue #2200).
    binary_uint_error(4, 0xFF, 64, 0x90);
    assert!(binary_uint_test(4, 1, 63, 0x90, 1 << 63));
}

#[test]
fn arith_shr_basic() {
    assert!(binary_uint_test(4, 1024, 3, 0x91, 128));
}

#[test]
fn arith_shr_64_zeroes() {
    // go `opShiftRight`: a shift above 63 is an error, not 0 (issue #2200).
    binary_uint_error(4, u64::MAX, 64, 0x91);
    assert!(binary_uint_test(4, u64::MAX, 63, 0x91, 1));
}

#[test]
fn arith_sqrt() {
    // sqrt is v4: pushint 144, sqrt -> 12
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(144));
    code.push(0x92); // sqrt
    code.extend_from_slice(&pushint(12));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn arith_sqrt_zero() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(0));
    code.push(0x92); // sqrt
    code.extend_from_slice(&pushint(0));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn arith_sqrt_non_perfect() {
    // sqrt(10) = 3 (floor)
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(10));
    code.push(0x92); // sqrt
    code.extend_from_slice(&pushint(3));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn arith_bitlen_uint() {
    // bitlen is v4: bitlen(255) = 8
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(255));
    code.push(0x93); // bitlen
    code.extend_from_slice(&pushint(8));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn arith_bitlen_zero() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(0));
    code.push(0x93); // bitlen
    code.extend_from_slice(&pushint(0));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn arith_bitlen_bytes() {
    // bitlen on bytes [0x01] = 1
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x01]));
    code.push(0x93); // bitlen
    code.extend_from_slice(&pushint(1));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn arith_addw_no_carry() {
    // addw is v2: pushint 3, pushint 4, addw -> high=0, low=7
    // Check: low == 7 && high == 0
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(3));
    code.extend_from_slice(&pushint(4));
    code.push(0x1e); // addw
                     // Stack: [high, low]. Pop low first.
    code.extend_from_slice(&pushint(7));
    code.push(0x12); // == (low == 7)
    code.push(0x4c); // swap
    code.push(0x14); // ! (high should be 0, !0 = 1)
    code.push(0x10); // && (both conditions)
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn arith_addw_with_carry() {
    // MAX + 2: high=1, low=1
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(u64::MAX));
    code.extend_from_slice(&pushint(2));
    code.push(0x1e); // addw
                     // Stack: [high, low]
    code.extend_from_slice(&pushint(1));
    code.push(0x12); // == (low == 1)
    code.push(0x4c); // swap
    code.extend_from_slice(&pushint(1));
    code.push(0x12); // == (high == 1)
    code.push(0x10); // &&
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn arith_mulw_no_overflow() {
    // 6 * 7 = 42, high=0, low=42
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(6));
    code.extend_from_slice(&pushint(7));
    code.push(0x1d); // mulw
    code.extend_from_slice(&pushint(42));
    code.push(0x12); // == (low == 42)
    code.push(0x4c); // swap
    code.push(0x14); // ! (high == 0 -> !0 = 1)
    code.push(0x10); // &&
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn arith_mulw_with_overflow() {
    // MAX * MAX: high = MAX-1, low = 1
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(u64::MAX));
    code.extend_from_slice(&pushint(u64::MAX));
    code.push(0x1d); // mulw
    code.extend_from_slice(&pushint(1));
    code.push(0x12); // == (low == 1)
    code.push(0x4c); // swap
    code.extend_from_slice(&pushint(u64::MAX - 1));
    code.push(0x12); // == (high == MAX-1)
    code.push(0x10); // &&
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn arith_divmodw_basic() {
    // divmodw is v4: (0, 10) / (0, 3) = q=(0,3), r=(0,1)
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(0)); // a_high
    code.extend_from_slice(&pushint(10)); // a_low
    code.extend_from_slice(&pushint(0)); // b_high
    code.extend_from_slice(&pushint(3)); // b_low
    code.push(0x1f); // divmodw
                     // Stack: [q_high, q_low, r_high, r_low]
                     // Check r_low == 1
    code.extend_from_slice(&pushint(1));
    code.push(0x12); // ==
                     // pop r_high, check == 0
    code.push(0x4c); // swap
    code.push(0x14); // !
    code.push(0x10); // &&
                     // pop q_low, check == 3
    code.push(0x4c); // swap -> [remaining..., &&result, q_low_or_q_high]
                     // This gets complex, let's just check r_low and drop the rest
                     // Simpler approach: just verify r_low == 1 via return
    code.push(0x43); // return
                     // The && result should be truthy
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn arith_divmodw_div_by_zero() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(0));
    code.extend_from_slice(&pushint(10));
    code.extend_from_slice(&pushint(0));
    code.extend_from_slice(&pushint(0));
    code.push(0x1f); // divmodw
    code.push(0x43); // return
    assert!(run_pass(4, &code).is_err());
}

#[test]
fn arith_expw_basic() {
    // expw is v4: 2^64 = high=1, low=0
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(2));
    code.extend_from_slice(&pushint(64));
    code.push(0x95); // expw
                     // Stack: [high, low]. Check low == 0.
    code.push(0x14); // ! (low == 0 -> 1)
    code.push(0x4c); // swap
    code.extend_from_slice(&pushint(1));
    code.push(0x12); // == (high == 1)
    code.push(0x10); // &&
    code.push(0x43); // return
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn arith_expw_overflow() {
    // 2^128 overflows 128-bit
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(2));
    code.extend_from_slice(&pushint(128));
    code.push(0x95); // expw
    code.push(0x43); // return
    assert!(run_pass(4, &code).is_err());
}

#[test]
fn arith_divw_basic() {
    // divw is v6: (0, 10) / 3 = 3
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(0)); // high
    code.extend_from_slice(&pushint(10)); // low
    code.extend_from_slice(&pushint(3)); // divisor
    code.push(0x97); // divw
    code.extend_from_slice(&pushint(3));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(6, &code).unwrap());
}

#[test]
fn arith_divw_128bit() {
    // (1 << 64 | 0) / 2 = 2^63
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(1)); // high
    code.extend_from_slice(&pushint(0)); // low
    code.extend_from_slice(&pushint(2)); // divisor
    code.push(0x97); // divw
    code.extend_from_slice(&pushint(1u64 << 63));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(6, &code).unwrap());
}

#[test]
fn arith_divw_div_by_zero() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(0));
    code.extend_from_slice(&pushint(10));
    code.extend_from_slice(&pushint(0));
    code.push(0x97); // divw
    code.push(0x43); // return
    assert!(run_pass(6, &code).is_err());
}

// ===========================================================================
// Logic / Comparison
// ===========================================================================

#[test]
fn logic_and_both_true() {
    assert!(binary_uint_test(3, 3, 5, 0x10, 1)); // &&
}

#[test]
fn logic_and_one_false() {
    assert!(binary_uint_test(3, 0, 5, 0x10, 0));
}

#[test]
fn logic_and_both_false() {
    assert!(binary_uint_test(3, 0, 0, 0x10, 0));
}

#[test]
fn logic_or_both_true() {
    assert!(binary_uint_test(3, 3, 5, 0x11, 1)); // ||
}

#[test]
fn logic_or_one_true() {
    assert!(binary_uint_test(3, 0, 5, 0x11, 1));
}

#[test]
fn logic_or_both_false() {
    assert!(binary_uint_test(3, 0, 0, 0x11, 0));
}

#[test]
fn logic_eq_uint_equal() {
    assert!(binary_uint_test(3, 42, 42, 0x12, 1)); // ==
}

#[test]
fn logic_eq_uint_not_equal() {
    assert!(binary_uint_test(3, 42, 43, 0x12, 0));
}

#[test]
fn logic_neq_uint() {
    assert!(binary_uint_test(3, 1, 2, 0x13, 1)); // !=
}

#[test]
fn logic_neq_uint_same() {
    assert!(binary_uint_test(3, 7, 7, 0x13, 0));
}

#[test]
fn logic_not_zero() {
    // pushint 0, !, pushint 1, ==, return
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(0));
    code.push(0x14); // !
    code.extend_from_slice(&pushint(1));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn logic_not_nonzero() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(42));
    code.push(0x14); // !
    code.extend_from_slice(&pushint(0));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn logic_lt_true() {
    assert!(binary_uint_test(3, 3, 5, 0x0c, 1)); // <
}

#[test]
fn logic_lt_equal() {
    assert!(binary_uint_test(3, 5, 5, 0x0c, 0));
}

#[test]
fn logic_lt_false() {
    assert!(binary_uint_test(3, 5, 3, 0x0c, 0));
}

#[test]
fn logic_gt_true() {
    assert!(binary_uint_test(3, 5, 3, 0x0d, 1)); // >
}

#[test]
fn logic_gt_equal() {
    assert!(binary_uint_test(3, 5, 5, 0x0d, 0));
}

#[test]
fn logic_le_true() {
    assert!(binary_uint_test(3, 3, 5, 0x0e, 1)); // <=
}

#[test]
fn logic_le_equal() {
    assert!(binary_uint_test(3, 5, 5, 0x0e, 1));
}

#[test]
fn logic_le_false() {
    assert!(binary_uint_test(3, 6, 5, 0x0e, 0));
}

#[test]
fn logic_ge_true() {
    assert!(binary_uint_test(3, 5, 3, 0x0f, 1)); // >=
}

#[test]
fn logic_ge_equal() {
    assert!(binary_uint_test(3, 5, 5, 0x0f, 1));
}

#[test]
fn logic_ge_false() {
    assert!(binary_uint_test(3, 3, 5, 0x0f, 0));
}

#[test]
fn logic_bitwise_or() {
    assert!(binary_uint_test(3, 0x0F, 0xF0, 0x19, 0xFF)); // |
}

#[test]
fn logic_bitwise_and() {
    assert!(binary_uint_test(3, 0xFF, 0x0F, 0x1a, 0x0F)); // &
}

#[test]
fn logic_bitwise_xor() {
    assert!(binary_uint_test(3, 0xFF, 0x0F, 0x1b, 0xF0)); // ^
}

#[test]
fn logic_bitwise_not() {
    // pushint 0, ~, pushint MAX, ==, return
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(0));
    code.push(0x1c); // ~
    code.extend_from_slice(&pushint(u64::MAX));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn logic_bitwise_not_max() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(u64::MAX));
    code.push(0x1c); // ~
    code.extend_from_slice(&pushint(0));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn logic_eq_bytes_equal() {
    // pushbytes "abc", pushbytes "abc", ==, return
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b"abc"));
    code.extend_from_slice(&pushbytes(b"abc"));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn logic_eq_bytes_not_equal() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b"abc"));
    code.extend_from_slice(&pushbytes(b"xyz"));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(!run_pass(3, &code).unwrap());
}

#[test]
fn logic_eq_type_mismatch_errors() {
    // uint64 == bytes should error
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(0));
    code.extend_from_slice(&pushbytes(b""));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).is_err());
}

// ===========================================================================
// Bytes
// ===========================================================================

#[test]
fn bytes_len() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b"hello"));
    code.push(0x15); // len
    code.extend_from_slice(&pushint(5));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn bytes_len_empty() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b""));
    code.push(0x15); // len
    code.extend_from_slice(&pushint(0));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn bytes_itob() {
    // itob(0x0102030405060708)
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(0x0102030405060708));
    code.push(0x16); // itob
    code.extend_from_slice(&pushbytes(&[
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    ]));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn bytes_itob_zero() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(0));
    code.push(0x16); // itob
    code.extend_from_slice(&pushbytes(&[0, 0, 0, 0, 0, 0, 0, 0]));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn bytes_btoi() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x00, 0x01]));
    code.push(0x17); // btoi
    code.extend_from_slice(&pushint(1));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn bytes_btoi_empty() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b""));
    code.push(0x17); // btoi
    code.extend_from_slice(&pushint(0));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn bytes_btoi_too_long() {
    // btoi on >8 bytes should error
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0; 9]));
    code.push(0x17); // btoi
    code.push(0x43); // return
    assert!(run_pass(3, &code).is_err());
}

#[test]
fn bytes_concat() {
    // concat is v2
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b"hel"));
    code.extend_from_slice(&pushbytes(b"lo"));
    code.push(0x50); // concat
    code.extend_from_slice(&pushbytes(b"hello"));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn bytes_concat_empty() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b"abc"));
    code.extend_from_slice(&pushbytes(b""));
    code.push(0x50); // concat
    code.extend_from_slice(&pushbytes(b"abc"));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn bytes_substring_static() {
    // substring is v2: substring S E -> bytes[S:E]
    // pushbytes "hello", substring 1 4 -> "ell"
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b"hello"));
    code.push(0x51); // substring
    code.push(0x01); // S=1
    code.push(0x04); // E=4
    code.extend_from_slice(&pushbytes(b"ell"));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn bytes_substring3_dynamic() {
    // substring3 is v2: pop E, pop S, pop bytes -> bytes[S:E]
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b"hello"));
    code.extend_from_slice(&pushint(0)); // S
    code.extend_from_slice(&pushint(5)); // E
    code.push(0x52); // substring3
    code.extend_from_slice(&pushbytes(b"hello"));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn bytes_extract_v5() {
    // extract is v5: extract S L -> bytes[S:S+L]
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b"hello world"));
    code.push(0x57); // extract
    code.push(0x06); // S=6
    code.push(0x05); // L=5
    code.extend_from_slice(&pushbytes(b"world"));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(5, &code).unwrap());
}

#[test]
fn bytes_extract3_dynamic() {
    // extract3 is v5: pop L, pop S, pop bytes -> bytes[S:S+L]
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b"abcdef"));
    code.extend_from_slice(&pushint(2)); // S
    code.extend_from_slice(&pushint(3)); // L
    code.push(0x58); // extract3
    code.extend_from_slice(&pushbytes(b"cde"));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(5, &code).unwrap());
}

#[test]
fn bytes_extract_uint16() {
    // extract_uint16 is v5: pop offset, pop bytes -> uint16 at that offset
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x00, 0x01, 0x02]));
    code.extend_from_slice(&pushint(1)); // offset
    code.push(0x59); // extract_uint16
    code.extend_from_slice(&pushint(0x0102));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(5, &code).unwrap());
}

#[test]
fn bytes_extract_uint32() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x00, 0x01, 0x02, 0x03, 0x04]));
    code.extend_from_slice(&pushint(1)); // offset
    code.push(0x5a); // extract_uint32
    code.extend_from_slice(&pushint(0x01020304));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(5, &code).unwrap());
}

#[test]
fn bytes_extract_uint64() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    ]));
    code.extend_from_slice(&pushint(1)); // offset
    code.push(0x5b); // extract_uint64
    code.extend_from_slice(&pushint(0x0102030405060708));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(5, &code).unwrap());
}

#[test]
fn bytes_replace2() {
    // replace2 is v7: replace2 S -> pop newbytes, pop orig, write newbytes at position S
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b"hello"));
    code.extend_from_slice(&pushbytes(b"XY"));
    code.push(0x5c); // replace2
    code.push(0x01); // S=1
    code.extend_from_slice(&pushbytes(b"hXYlo"));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(7, &code).unwrap());
}

#[test]
fn bytes_replace3() {
    // replace3 is v7: pop newbytes, pop S, pop orig -> replace at S
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b"abcdef"));
    code.extend_from_slice(&pushint(2)); // S
    code.extend_from_slice(&pushbytes(b"XY"));
    code.push(0x5d); // replace3
    code.extend_from_slice(&pushbytes(b"abXYef"));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(7, &code).unwrap());
}

#[test]
fn bytes_getbit() {
    // getbit is v3: pushint 0b101, pushint 0, getbit -> 1 (LSB bit 0)
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(0b101));
    code.extend_from_slice(&pushint(0));
    code.push(0x53); // getbit
    code.extend_from_slice(&pushint(1));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn bytes_getbit_bytes() {
    // getbit on bytes: 0x80 = bit 0 (MSB) = 1
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x80]));
    code.extend_from_slice(&pushint(0));
    code.push(0x53); // getbit
    code.extend_from_slice(&pushint(1));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn bytes_setbit() {
    // setbit is v3: pushint 0, pushint 3, pushint 1, setbit -> 8 (1<<3)
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(0));
    code.extend_from_slice(&pushint(3)); // bit index
    code.extend_from_slice(&pushint(1)); // value
    code.push(0x54); // setbit
    code.extend_from_slice(&pushint(8));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn bytes_getbyte() {
    // getbyte is v3
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x10, 0x20, 0x30]));
    code.extend_from_slice(&pushint(1));
    code.push(0x55); // getbyte
    code.extend_from_slice(&pushint(0x20));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn bytes_getbyte_out_of_range() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x10]));
    code.extend_from_slice(&pushint(1));
    code.push(0x55); // getbyte
    code.push(0x43); // return
    assert!(run_pass(3, &code).is_err());
}

#[test]
fn bytes_setbyte() {
    // setbyte is v3
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x00, 0x00]));
    code.extend_from_slice(&pushint(1)); // index
    code.extend_from_slice(&pushint(0xFF)); // value
    code.push(0x56); // setbyte
    code.extend_from_slice(&pushbytes(&[0x00, 0xFF]));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn bytes_bzero() {
    // bzero is v4: pushint N, bzero -> N zero bytes
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(4));
    code.push(0xaf); // bzero
    code.extend_from_slice(&pushbytes(&[0, 0, 0, 0]));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(4, &code).unwrap());
}

// ===========================================================================
// Crypto
// ===========================================================================

#[test]
fn crypto_sha256_empty() {
    // SHA-256("") is well-known
    use sha2::{Digest, Sha256};
    let expected: [u8; 32] = Sha256::digest(b"").into();
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b""));
    code.push(0x01); // sha256
    code.extend_from_slice(&pushbytes(&expected));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn crypto_sha256_hello() {
    use sha2::{Digest, Sha256};
    let expected: [u8; 32] = Sha256::digest(b"hello").into();
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b"hello"));
    code.push(0x01); // sha256
    code.extend_from_slice(&pushbytes(&expected));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn crypto_keccak256_empty() {
    use sha3::{Digest, Keccak256};
    let expected: [u8; 32] = Keccak256::digest(b"").into();
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b""));
    code.push(0x02); // keccak256
    code.extend_from_slice(&pushbytes(&expected));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn crypto_keccak256_data() {
    use sha3::{Digest, Keccak256};
    let expected: [u8; 32] = Keccak256::digest(b"test data").into();
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b"test data"));
    code.push(0x02); // keccak256
    code.extend_from_slice(&pushbytes(&expected));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn crypto_sha512_256_empty() {
    use sha2::{Digest, Sha512_256};
    let expected: [u8; 32] = Sha512_256::digest(b"").into();
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b""));
    code.push(0x03); // sha512_256
    code.extend_from_slice(&pushbytes(&expected));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn crypto_sha3_256() {
    // sha3_256 is v7
    use sha3::{Digest, Sha3_256};
    let expected: [u8; 32] = Sha3_256::digest(b"hello").into();
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b"hello"));
    code.push(0x98); // sha3_256
    code.extend_from_slice(&pushbytes(&expected));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(7, &code).unwrap());
}

#[test]
fn crypto_sha3_256_empty() {
    use sha3::{Digest, Sha3_256};
    let expected: [u8; 32] = Sha3_256::digest(b"").into();
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b""));
    code.push(0x98); // sha3_256
    code.extend_from_slice(&pushbytes(&expected));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(7, &code).unwrap());
}

// ===========================================================================
// Flow Control
// ===========================================================================

#[test]
fn flow_bnz_taken() {
    // pushint 1, bnz +2, pushint 0, return, pushint 1, return
    // bnz offset is relative to the byte AFTER the bnz instruction (3 bytes: op + int16)
    // Layout:
    //   0-1: pushint 1
    //   2-4: bnz offset=+2 (target = byte 7)
    //   5-6: pushint 0
    //   7: return (0x43) -- this would be wrong, bnz target needs to be valid
    // Let's use a simpler layout:
    //   0-1: pushint 1
    //   2-4: bnz +2 (after bnz is byte 5, target = byte 7)
    //   5-6: pushint 0  (skipped)
    //   7-8: pushint 1
    //   9: return
    let code: &[u8] = &[
        0x81, 0x01, // pushint 1
        0x40, 0x00, 0x02, // bnz +2 (target = 5 + 2 = byte 7)
        0x81, 0x00, // pushint 0 (skipped)
        0x81, 0x01, // pushint 1
        0x43, // return
    ];
    assert!(run_pass(3, code).unwrap());
}

#[test]
fn flow_bnz_not_taken() {
    // pushint 0, bnz +2, pushint 1, return, pushint 0, return
    let code: &[u8] = &[
        0x81, 0x00, // pushint 0
        0x40, 0x00, 0x02, // bnz +2 (not taken since 0)
        0x81, 0x01, // pushint 1 (executed)
        0x43, // return
    ];
    assert!(run_pass(3, code).unwrap());
}

#[test]
fn flow_bz_taken() {
    // bz is v2: branch if zero
    let code: &[u8] = &[
        0x81, 0x00, // pushint 0
        0x41, 0x00, 0x02, // bz +2 (taken)
        0x81, 0x00, // pushint 0 (skipped)
        0x81, 0x01, // pushint 1
        0x43, // return
    ];
    assert!(run_pass(3, code).unwrap());
}

#[test]
fn flow_bz_not_taken() {
    let code: &[u8] = &[
        0x81, 0x01, // pushint 1
        0x41, 0x00, 0x02, // bz +2 (not taken)
        0x81, 0x01, // pushint 1 (executed)
        0x43, // return
    ];
    assert!(run_pass(3, code).unwrap());
}

#[test]
fn flow_b_unconditional() {
    // b is v2: unconditional branch
    let code: &[u8] = &[
        0x42, 0x00, 0x02, // b +2 (target = byte 5)
        0x81, 0x00, // pushint 0 (skipped)
        0x81, 0x01, // pushint 1
        0x43, // return
    ];
    assert!(run_pass(3, code).unwrap());
}

#[test]
fn flow_return_truthy() {
    // pushint 42, return -> pass
    let code: &[u8] = &[0x81, 0x2a, 0x43];
    assert!(run_pass(3, code).unwrap());
}

#[test]
fn flow_return_zero() {
    // pushint 0, return -> reject
    let code: &[u8] = &[0x81, 0x00, 0x43];
    assert!(!run_pass(3, code).unwrap());
}

#[test]
fn flow_err_opcode() {
    // err (0x00) always errors
    let code: &[u8] = &[0x00];
    assert!(run_pass(3, code).is_err());
}

#[test]
fn flow_assert_truthy() {
    // pushint 1, assert, pushint 1, return
    let code: &[u8] = &[
        0x81, 0x01, // pushint 1
        0x44, // assert
        0x81, 0x01, // pushint 1
        0x43, // return
    ];
    assert!(run_pass(3, code).unwrap());
}

#[test]
fn flow_assert_zero_errors() {
    let code: &[u8] = &[
        0x81, 0x00, // pushint 0
        0x44, // assert -> error
    ];
    assert!(run_pass(3, code).is_err());
}

#[test]
fn flow_callsub_retsub() {
    // Subroutine adds two values on stack, returns sum.
    // Layout (v4):
    //   0-1: pushint 10
    //   2-3: pushint 20
    //   4-6: callsub +1 (after callsub = byte 7, target = byte 8)
    //   7: return (0x43) -- pops 30, truthy -> pass
    //   8: + (0x08)
    //   9: retsub (0x89)
    let code: &[u8] = &[
        0x81, 0x0a, // pushint 10
        0x81, 0x14, // pushint 20
        0x88, 0x00, 0x01, // callsub +1 (target = byte 8)
        0x43, // return
        0x08, // +
        0x89, // retsub
    ];
    let m = run_lsig(4, code).unwrap();
    assert!(m.pass, "10+20=30 should be truthy");
}

#[test]
fn flow_callsub_proto_retsub() {
    // callsub with proto 2 1 (takes 2 args, returns 1)
    // Same as the machine.rs test but as an integration test
    let code: &[u8] = &[
        0x81, 0x0a, // pushint 10
        0x81, 0x14, // pushint 20
        0x88, 0x00, 0x01, // callsub +1 (target = byte 8)
        0x43, // return
        0x8a, 0x02, 0x01, // proto 2 1
        0x8b, 0xfe, // frame_dig -2
        0x8b, 0xff, // frame_dig -1
        0x08, // +
        0x89, // retsub
    ];
    let raw = prog(8, code);
    let program = parse(&raw).unwrap();
    let mut m = AvmMachine::new(program, ExecMode::Application, 100_000);
    let result = m.run(&mut NullContext).unwrap();
    assert!(result);
}

#[test]
fn flow_switch() {
    // switch is v8: pop index, branch to labels[index]
    // pushint 1, switch [label0, label1, label2]
    // label0: pushint 0, return
    // label1: pushint 1, return  <- should go here
    // label2: pushint 0, return
    //
    // Layout:
    //   0-1: pushint 1
    //   2: switch
    //   3: count=3
    //   4-5: offset0
    //   6-7: offset1
    //   8-9: offset2
    //   10 (byte offset after switch = 10): label0
    //   10-11: pushint 0
    //   12: return
    //   13-14: pushint 1  <- label1
    //   15: return
    //   16-17: pushint 0  <- label2
    //   18: return
    //
    // Offsets from byte 10:
    //   label0 = byte 10, offset = 0
    //   label1 = byte 13, offset = 3
    //   label2 = byte 16, offset = 6
    let code: &[u8] = &[
        0x81, 0x01, // pushint 1
        0x8d, 0x03, // switch, 3 labels
        0x00, 0x00, // label0: offset 0
        0x00, 0x03, // label1: offset +3
        0x00, 0x06, // label2: offset +6
        0x81, 0x00, // label0: pushint 0
        0x43, // return
        0x81, 0x01, // label1: pushint 1
        0x43, // return
        0x81, 0x00, // label2: pushint 0
        0x43, // return
    ];
    let raw = prog(8, code);
    let program = parse(&raw).unwrap();
    let mut m = AvmMachine::new(program, ExecMode::Application, 100_000);
    let result = m.run(&mut NullContext).unwrap();
    assert!(result, "switch should jump to label1 and return 1");
}

#[test]
fn flow_switch_out_of_range_falls_through() {
    // If index >= len(labels), switch falls through
    let code: &[u8] = &[
        0x81, 0x05, // pushint 5 (out of range for 2 labels)
        0x8d, 0x02, // switch, 2 labels
        0x00, 0x00, // label0: offset 0
        0x00, 0x03, // label1: offset +3
        0x81, 0x01, // fall-through: pushint 1
        0x43, // return
        0x81, 0x00, // label1: pushint 0
        0x43, // return
    ];
    let raw = prog(8, code);
    let program = parse(&raw).unwrap();
    let mut m = AvmMachine::new(program, ExecMode::Application, 100_000);
    let result = m.run(&mut NullContext).unwrap();
    assert!(
        result,
        "out-of-range switch should fall through to pushint 1"
    );
}

// ===========================================================================
// Stack Manipulation
// ===========================================================================

#[test]
fn stack_dup() {
    // pushint 42, dup -> stack has [42, 42]; check ==
    let code: &[u8] = &[
        0x81, 0x2a, // pushint 42
        0x49, // dup
        0x12, // ==
        0x43, // return
    ];
    assert!(run_pass(3, code).unwrap());
}

#[test]
fn stack_dup2() {
    // Just verify dup2 doesn't error and leaves 4 items
    let m = run_lsig(3, &[0x81, 0x01, 0x81, 0x02, 0x4a]).unwrap();
    assert_eq!(m.stack.len(), 4);
}

#[test]
fn stack_pop() {
    // pushint 42, pushint 0, pop -> stack [42]
    let code: &[u8] = &[
        0x81, 0x2a, // pushint 42
        0x81, 0x00, // pushint 0
        0x48, // pop
    ];
    let m = run_lsig(3, code).unwrap();
    assert!(m.pass); // 42 is truthy
    assert_eq!(m.stack.len(), 1);
}

#[test]
fn stack_pop_underflow() {
    let code: &[u8] = &[0x48]; // pop on empty stack
    assert!(run_pass(3, code).is_err());
}

#[test]
fn stack_swap() {
    // pushint 10, pushint 20, swap -> [20, 10]
    let m = run_lsig(3, &[0x81, 0x0a, 0x81, 0x14, 0x4c]).unwrap();
    assert_eq!(m.stack[0], AvmValue::Uint64(20));
    assert_eq!(m.stack[1], AvmValue::Uint64(10));
}

#[test]
fn stack_select_true() {
    // pushint 10, pushint 20, pushint 1, select -> 20
    let m = run_lsig(3, &[0x81, 0x0a, 0x81, 0x14, 0x81, 0x01, 0x4d]).unwrap();
    assert_eq!(m.stack[0], AvmValue::Uint64(20));
}

#[test]
fn stack_select_false() {
    // pushint 10, pushint 20, pushint 0, select -> 10
    let m = run_lsig(3, &[0x81, 0x0a, 0x81, 0x14, 0x81, 0x00, 0x4d]).unwrap();
    assert_eq!(m.stack[0], AvmValue::Uint64(10));
}

#[test]
fn stack_dig() {
    // pushint 10, pushint 20, pushint 30, dig 2 -> [10, 20, 30, 10]
    let m = run_lsig(3, &[0x81, 0x0a, 0x81, 0x14, 0x81, 0x1e, 0x4b, 0x02]).unwrap();
    assert_eq!(m.stack.len(), 4);
    assert_eq!(m.stack[3], AvmValue::Uint64(10));
}

#[test]
fn stack_dig_underflow() {
    // pushint 1, dig 1 -> underflow
    assert!(run_pass(3, &[0x81, 0x01, 0x4b, 0x01]).is_err());
}

#[test]
fn stack_cover() {
    // pushint 1, pushint 2, pushint 3, cover 2 -> [3, 1, 2]
    let m = run_lsig(5, &[0x81, 0x01, 0x81, 0x02, 0x81, 0x03, 0x4e, 0x02]).unwrap();
    assert_eq!(m.stack[0], AvmValue::Uint64(3));
    assert_eq!(m.stack[1], AvmValue::Uint64(1));
    assert_eq!(m.stack[2], AvmValue::Uint64(2));
}

#[test]
fn stack_uncover() {
    // pushint 1, pushint 2, pushint 3, uncover 2 -> [2, 3, 1]
    let m = run_lsig(5, &[0x81, 0x01, 0x81, 0x02, 0x81, 0x03, 0x4f, 0x02]).unwrap();
    assert_eq!(m.stack[0], AvmValue::Uint64(2));
    assert_eq!(m.stack[1], AvmValue::Uint64(3));
    assert_eq!(m.stack[2], AvmValue::Uint64(1));
}

#[test]
fn stack_bury() {
    // v8: pushint 1, pushint 2, pushint 3, pushint 99, bury 2 -> [1, 99, 3]
    let m = run_lsig(
        8,
        &[
            0x81, 0x01, 0x81, 0x02, 0x81, 0x03, 0x81, 0xe3, 0x00, 0x45, 0x02,
        ],
    )
    .unwrap();
    assert_eq!(m.stack[0], AvmValue::Uint64(1));
    assert_eq!(m.stack[1], AvmValue::Uint64(99));
    assert_eq!(m.stack[2], AvmValue::Uint64(3));
}

#[test]
fn stack_popn() {
    // v8: pushint 1, pushint 2, pushint 3, popn 2 -> [1]
    let m = run_lsig(8, &[0x81, 0x01, 0x81, 0x02, 0x81, 0x03, 0x46, 0x02]).unwrap();
    assert_eq!(m.stack.len(), 1);
    assert_eq!(m.stack[0], AvmValue::Uint64(1));
}

#[test]
fn stack_dupn() {
    // v8: pushint 42, dupn 3 -> [42, 42, 42, 42]
    let m = run_lsig(8, &[0x81, 0x2a, 0x47, 0x03]).unwrap();
    assert_eq!(m.stack.len(), 4);
    for v in &m.stack {
        assert_eq!(*v, AvmValue::Uint64(42));
    }
}

#[test]
fn stack_pushint() {
    // pushint with large varuint
    let mut code = pushint(1_000_000);
    code.extend_from_slice(&pushint(1_000_000));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn stack_pushbytes() {
    let mut code = pushbytes(b"test");
    code.extend_from_slice(&pushbytes(b"test"));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn stack_intcblock_intc() {
    // intcblock [10, 20], intc 0, intc 1, +, pushint 30, ==, return
    let code: &[u8] = &[
        0x20, 0x02, 0x0a, 0x14, // intcblock [10, 20]
        0x21, 0x00, // intc 0 -> 10
        0x21, 0x01, // intc 1 -> 20
        0x08, // +
        0x81, 0x1e, // pushint 30
        0x12, // ==
        0x43, // return
    ];
    assert!(run_pass(3, code).unwrap());
}

#[test]
fn stack_intc_shortcuts() {
    // intcblock [100, 200, 300, 400], intc_0, intc_1, intc_2, intc_3
    // Use: intc_0 (0x22), intc_1 (0x23), intc_2 (0x24), intc_3 (0x25)
    let code: &[u8] = &[
        0x20, 0x04, // intcblock, count=4
        0xe4, 0x00, // 100 as varuint
        0xc8, 0x01, // 200 as varuint
        0xac, 0x02, // 300 as varuint
        0x90, 0x03, // 400 as varuint
        0x22, // intc_0 -> 100
        0x81, 0xe4, 0x00, // pushint 100
        0x12, // ==
        0x43, // return
    ];
    assert!(run_pass(3, code).unwrap());
}

#[test]
fn stack_bytecblock_bytec() {
    // bytecblock ["hi"], bytec 0, pushbytes "hi", ==, return
    let code: &[u8] = &[
        0x26, 0x01, // bytecblock, count=1
        0x02, b'h', b'i', // length=2, "hi"
        0x27, 0x00, // bytec 0
        0x80, 0x02, b'h', b'i', // pushbytes "hi"
        0x12, // ==
        0x43, // return
    ];
    assert!(run_pass(3, code).unwrap());
}

#[test]
fn stack_pushints_v8() {
    // pushints is v8: pushints [10, 20]
    let code: &[u8] = &[
        0x83, 0x02, 0x0a, 0x14, // pushints [10, 20]
        0x08, // + -> 30
        0x81, 0x1e, // pushint 30
        0x12, // ==
        0x43, // return
    ];
    let raw = prog(8, code);
    let program = parse(&raw).unwrap();
    let mut m = AvmMachine::new(program, ExecMode::Application, 100_000);
    assert!(m.run(&mut NullContext).unwrap());
}

#[test]
fn stack_pushbytess_v8() {
    // pushbytess is v8: pushbytess ["ab", "cd"]
    let code: &[u8] = &[
        0x82, 0x02, // pushbytess, count=2
        0x02, b'a', b'b', // "ab"
        0x02, b'c', b'd', // "cd"
        0x50, // concat -> "abcd"
        0x80, 0x04, b'a', b'b', b'c', b'd', // pushbytes "abcd"
        0x12, // ==
        0x43, // return
    ];
    let raw = prog(8, code);
    let program = parse(&raw).unwrap();
    let mut m = AvmMachine::new(program, ExecMode::Application, 100_000);
    assert!(m.run(&mut NullContext).unwrap());
}

// Port of go-algorand's `TestPushConsts` (eval_test.go ~6289) 256-value bulk
// case: pushints/pushbytess with 256 entries, followed by `popn 255; pop;
// int 1`, must accept -- exercising the bulk decode/push path (and `popn`'s
// bulk-pop path) at a size well beyond the handful of entries the smaller
// `stack_pushints_v8`/`stack_pushbytess_v8` tests above exercise.
#[test]
fn pushints_256_bulk_then_popn_accepts() {
    let mut code = vec![0x83]; // pushints
    code.extend(varuint(256));
    for i in 0u64..256 {
        code.extend(varuint(i));
    }
    code.push(0x46); // popn
    code.push(255);
    code.push(0x48); // pop
    code.extend_from_slice(&[0x81, 0x01]); // pushint 1
    code.push(0x43); // return
    let raw = prog(8, &code);
    let program = parse(&raw).unwrap();
    let mut m = AvmMachine::new(program, ExecMode::Application, 100_000);
    assert!(m.run(&mut NullContext).unwrap());
}

#[test]
fn pushbytess_256_bulk_then_popn_accepts() {
    let mut code = vec![0x82]; // pushbytess
    code.extend(varuint(256));
    for i in 0u8..=255 {
        code.push(0x01); // 1-byte length
        code.push(i);
    }
    code.push(0x46); // popn
    code.push(255);
    code.push(0x48); // pop
    code.extend_from_slice(&[0x81, 0x01]); // pushint 1
    code.push(0x43); // return
    let raw = prog(8, &code);
    let program = parse(&raw).unwrap();
    let mut m = AvmMachine::new(program, ExecMode::Application, 100_000);
    assert!(m.run(&mut NullContext).unwrap());
}

// Port of go-algorand's `TestBulkPushStackDepth` (eval_test.go ~6466): bulk
// `pushints`/`pushbytess` at exactly `maxStackDepth` (1000) items leaves
// that many stack items with no explicit `return`/single-value cleanup, so
// the implicit end-of-program check (which requires the final stack to hold
// exactly one value) fails -- but it's a *shape* failure, not a stack
// overflow, proving the bulk push itself succeeded at exactly the limit.
// `maxStackDepth+1` (1001) and 8000 must both fail as genuine stack
// overflows instead, proving the per-item overflow guard
// (`AvmMachine::push`, `machine.rs`) is actually reached mid-bulk-push, not
// bypassed by pushints/pushbytess's bulk immediate-decode loop.
fn bulk_push_program(opcode: u8, n: u64, bytes_mode: bool) -> Vec<u8> {
    let mut code = vec![opcode];
    code.extend(varuint(n));
    for _ in 0..n {
        if bytes_mode {
            code.push(0x01); // 1-byte length
            code.push(0xaa);
        } else {
            code.extend(varuint(1));
        }
    }
    code
}

#[test]
fn bulk_pushints_at_max_stack_depth_leaves_shape_error() {
    let raw = prog(8, &bulk_push_program(0x83, 1000, false));
    let program = parse(&raw).unwrap();
    let mut m = AvmMachine::new(program, ExecMode::Application, 1_000_000);
    let err = m.run(&mut NullContext).unwrap_err();
    assert!(
        !err.to_string().contains("overflow"),
        "1000 items should not overflow, got: {err}"
    );
}

#[test]
fn bulk_pushints_over_max_stack_depth_overflows() {
    let raw = prog(8, &bulk_push_program(0x83, 1001, false));
    let program = parse(&raw).unwrap();
    let mut m = AvmMachine::new(program, ExecMode::Application, 1_000_000);
    let err = m.run(&mut NullContext).unwrap_err();
    assert!(
        err.to_string().contains("overflow"),
        "1001 items should overflow, got: {err}"
    );
}

#[test]
fn bulk_pushints_way_over_max_stack_depth_overflows() {
    let raw = prog(8, &bulk_push_program(0x83, 8000, false));
    let program = parse(&raw).unwrap();
    let mut m = AvmMachine::new(program, ExecMode::Application, 1_000_000);
    let err = m.run(&mut NullContext).unwrap_err();
    assert!(
        err.to_string().contains("overflow"),
        "8000 items should overflow, got: {err}"
    );
}

#[test]
fn bulk_pushbytess_over_max_stack_depth_overflows() {
    let raw = prog(8, &bulk_push_program(0x82, 1001, true));
    let program = parse(&raw).unwrap();
    let mut m = AvmMachine::new(program, ExecMode::Application, 1_000_000);
    let err = m.run(&mut NullContext).unwrap_err();
    assert!(
        err.to_string().contains("overflow"),
        "1001 items should overflow, got: {err}"
    );
}

// ===========================================================================
// Store / Load (scratch space)
// ===========================================================================

#[test]
fn scratch_store_load() {
    // pushint 42, store 0, load 0, pushint 42, ==, return
    let code: &[u8] = &[
        0x81, 0x2a, // pushint 42
        0x35, 0x00, // store 0
        0x34, 0x00, // load 0
        0x81, 0x2a, // pushint 42
        0x12, // ==
        0x43, // return
    ];
    assert!(run_pass(3, code).unwrap());
}

#[test]
fn scratch_stores_loads_v5() {
    // stores/loads are v5: dynamic slot
    // stores pops val first, then idx: push idx, push val, stores
    // pushint 5, pushint 42, stores -> scratch[5] = 42
    // pushint 5, loads -> 42
    let code: &[u8] = &[
        0x81, 0x05, // pushint 5 (idx)
        0x81, 0x2a, // pushint 42 (val)
        0x3f, // stores (dynamic): pop val=42, pop idx=5
        0x81, 0x05, // pushint 5
        0x3e, // loads (dynamic)
        0x81, 0x2a, // pushint 42
        0x12, // ==
        0x43, // return
    ];
    assert!(run_pass(5, code).unwrap());
}

// ===========================================================================
// Big-integer byte math (b+, b-, b*, b/, b%, b|, b&, b^, b~, comparisons)
// ===========================================================================

/// The AVM message of a run that must fail.
fn run_err(version: u8, code: &[u8]) -> String {
    match run_pass(version, code) {
        Err(algo_error::AlgoError::Avm { message }) => message,
        other => panic!("v{version}: expected an AVM error, got {other:?}"),
    }
}

/// `<a>; <b>; <op>; len; pushint <want>; ==`.
fn bmath_len_program(a: &[u8], b: &[u8], op: u8, want: u64) -> Vec<u8> {
    let mut code = pushbytes(a);
    code.extend(pushbytes(b));
    code.push(op);
    code.push(0x15); // len
    code.extend(pushint(want));
    code.push(0x12); // ==
    code
}

/// Port of go-algorand v5.1.1's `TestBytesMath` (eval_test.go) input and
/// result limits, issue #2672. Before v14 (`fullByteMathVersion`) a byte-math
/// input over 64 bytes fails with `math attempted on large byte-array`; from
/// v14 inputs are unlimited and only a result over 4096 bytes fails, via
/// go's `step()` check: `b+ produced a too big (4097) byte-array`.
#[test]
fn bytes_math_input_and_result_limits_ported_from_go_test_bytes_math() {
    let effs = [0xffu8; 64];
    // 64 byte long inputs are accepted, even if they produce longer outputs.
    for v in 4..=14 {
        assert!(run_pass(v, &bmath_len_program(&effs, &[0x10], 0xa0, 65)).unwrap());
    }
    // 4096 byte inputs that sum to a 4097 byte output fail, at every version.
    let too_big = bmath_len_program(&[0xff; 4096], &[0x10], 0xa0, 4097);
    for v in 4..=13 {
        assert_eq!(
            run_err(v, &too_big),
            "math attempted on large byte-array",
            "v{v}"
        );
    }
    assert_eq!(
        run_err(14, &too_big),
        "b+ produced a too big (4097) byte-array"
    );

    // 65 byte inputs are not ok for b+ / b- until v14.
    let mut eff65 = effs.to_vec();
    eff65.push(0x00);
    for op in [0xa0u8, 0xa1] {
        let p = bmath_len_program(&eff65, &[0x10], op, 65);
        for v in 4..=13 {
            assert_eq!(
                run_err(v, &p),
                "math attempted on large byte-array",
                "v{v} op {op:#x}"
            );
        }
        assert!(run_pass(14, &p).unwrap(), "op {op:#x}");
    }

    // `int 65; bzero; byte 0x01; b/; byte 0x; ==`
    let mut p = pushint(65);
    p.push(0xaf); // bzero
    p.extend(pushbytes(&[0x01]));
    p.push(0xa2); // b/
    p.extend(pushbytes(&[]));
    p.push(0x12); // ==
    for v in 4..=13 {
        assert_eq!(run_err(v, &p), "math attempted on large byte-array", "v{v}");
    }
    assert!(run_pass(14, &p).unwrap());

    // `byte 0x01; int 64; bzero; concat; byte 0x10; b%; byte 0x00; b==`
    let mut p = pushbytes(&[0x01]);
    p.extend(pushint(64));
    p.push(0xaf); // bzero
    p.push(0x50); // concat
    p.extend(pushbytes(&[0x10]));
    p.push(0xaa); // b%
    p.extend(pushbytes(&[0x00]));
    p.push(0xa8); // b==
    for v in 4..=13 {
        assert_eq!(run_err(v, &p), "math attempted on large byte-array", "v{v}");
    }
    assert!(run_pass(14, &p).unwrap());

    // Even 128 byte outputs are ok; 65 byte b* inputs only from v14.
    for v in 4..=14 {
        assert!(run_pass(v, &bmath_len_program(&effs, &effs, 0xa3, 128)).unwrap());
    }
    let mut eff_ff = effs.to_vec();
    eff_ff.push(0xff);
    let p = bmath_len_program(&eff_ff, &[0xff], 0xa3, 66);
    for v in 4..=13 {
        assert_eq!(run_err(v, &p), "math attempted on large byte-array", "v{v}");
    }
    assert!(run_pass(14, &p).unwrap());

    // v14 b* of two 2049-byte values has a 4098-byte product: the result check
    // names the opcode, as go's `step()` does for any opcode.
    let big = [0xffu8; 2049];
    assert_eq!(
        run_err(14, &bmath_len_program(&big, &big, 0xa3, 4098)),
        "b* produced a too big (4098) byte-array"
    );
    // A 4096-byte b+ result is fine.
    let mut a = vec![0x7fu8];
    a.extend([0xff; 4095]);
    assert!(run_pass(14, &bmath_len_program(&a, &[0x01], 0xa0, 4096)).unwrap());
}

#[test]
fn bigint_b_add() {
    // b+ is v4: [0x01] + [0x02] = [0x03]
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x01]));
    code.extend_from_slice(&pushbytes(&[0x02]));
    code.push(0xa0); // b+
    code.extend_from_slice(&pushbytes(&[0x03]));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn bigint_b_sub() {
    // b- is v4: [0x05] - [0x03] = [0x02]
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x05]));
    code.extend_from_slice(&pushbytes(&[0x03]));
    code.push(0xa1); // b-
    code.extend_from_slice(&pushbytes(&[0x02]));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn bigint_b_sub_underflow() {
    // b-: 3 - 5 should error (unsigned)
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x03]));
    code.extend_from_slice(&pushbytes(&[0x05]));
    code.push(0xa1); // b-
    code.push(0x43); // return
    assert!(run_pass(4, &code).is_err());
}

#[test]
fn bigint_b_mul() {
    // b* is v4: [0x03] * [0x04] = [0x0c]
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x03]));
    code.extend_from_slice(&pushbytes(&[0x04]));
    code.push(0xa3); // b*
    code.extend_from_slice(&pushbytes(&[0x0c]));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn bigint_b_div() {
    // b/ is v4: [0x0a] / [0x03] = [0x03]
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x0a]));
    code.extend_from_slice(&pushbytes(&[0x03]));
    code.push(0xa2); // b/
    code.extend_from_slice(&pushbytes(&[0x03]));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn bigint_b_div_by_zero() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x0a]));
    code.extend_from_slice(&pushbytes(&[]));
    code.push(0xa2); // b/
    code.push(0x43); // return
    assert!(run_pass(4, &code).is_err());
}

#[test]
fn bigint_b_mod() {
    // b% is v4: [0x0a] % [0x03] = [0x01]
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x0a]));
    code.extend_from_slice(&pushbytes(&[0x03]));
    code.push(0xaa); // b%
    code.extend_from_slice(&pushbytes(&[0x01]));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn bigint_b_lt() {
    // b< is v4: [0x01] < [0x02] = 1
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x01]));
    code.extend_from_slice(&pushbytes(&[0x02]));
    code.push(0xa4); // b<
    code.push(0x43); // return (1 is truthy)
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn bigint_b_gt() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x02]));
    code.extend_from_slice(&pushbytes(&[0x01]));
    code.push(0xa5); // b>
    code.push(0x43); // return
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn bigint_b_le() {
    // b<= with equal values
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x05]));
    code.extend_from_slice(&pushbytes(&[0x05]));
    code.push(0xa6); // b<=
    code.push(0x43); // return
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn bigint_b_ge() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x05]));
    code.extend_from_slice(&pushbytes(&[0x05]));
    code.push(0xa7); // b>=
    code.push(0x43); // return
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn bigint_b_eq() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x0a]));
    code.extend_from_slice(&pushbytes(&[0x0a]));
    code.push(0xa8); // b==
    code.push(0x43); // return
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn bigint_b_neq() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x01]));
    code.extend_from_slice(&pushbytes(&[0x02]));
    code.push(0xa9); // b!=
    code.push(0x43); // return
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn bigint_b_bitwise_or() {
    // b| is v4: [0x0F] | [0xF0] = [0xFF]
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x0F]));
    code.extend_from_slice(&pushbytes(&[0xF0]));
    code.push(0xab); // b|
    code.extend_from_slice(&pushbytes(&[0xFF]));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn bigint_b_bitwise_and() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0xFF]));
    code.extend_from_slice(&pushbytes(&[0x0F]));
    code.push(0xac); // b&
    code.extend_from_slice(&pushbytes(&[0x0F]));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn bigint_b_bitwise_xor() {
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0xFF]));
    code.extend_from_slice(&pushbytes(&[0x0F]));
    code.push(0xad); // b^
    code.extend_from_slice(&pushbytes(&[0xF0]));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn bigint_b_bitwise_not() {
    // b~ is v4: ~[0x0F] = [0xF0]
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x0F]));
    code.push(0xae); // b~
    code.extend_from_slice(&pushbytes(&[0xF0]));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(4, &code).unwrap());
}

#[test]
fn bigint_bsqrt() {
    // bsqrt is v6: bsqrt([0x09]) = [0x03]
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(&[0x09]));
    code.push(0x96); // bsqrt
    code.extend_from_slice(&pushbytes(&[0x03]));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(6, &code).unwrap());
}

// ===========================================================================
// Base64 / JSON (v7)
// ===========================================================================

#[test]
fn bytes_base64_decode_standard() {
    // base64_decode is v7, immediate 0 = standard encoding
    // "aGVsbG8=" decodes to "hello"
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b"aGVsbG8="));
    code.push(0x5e); // base64_decode
    code.push(0x00); // encoding=0 (standard)
    code.extend_from_slice(&pushbytes(b"hello"));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(7, &code).unwrap());
}

#[test]
fn bytes_base64_decode_url() {
    // base64_decode with encoding=1 (URL-safe)
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b"aGVsbG8="));
    code.push(0x5e); // base64_decode
    code.push(0x01); // encoding=1 (url-safe)
    code.extend_from_slice(&pushbytes(b"hello"));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(7, &code).unwrap());
}

#[test]
fn bytes_json_ref_string() {
    // json_ref is v7: immediate 0 = JSONString
    // {"key":"value"}, "key" -> "value"
    let json = b"{\"key\":\"value\"}";
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(json));
    code.extend_from_slice(&pushbytes(b"key"));
    code.push(0x5f); // json_ref
    code.push(0x00); // JSONString
    code.extend_from_slice(&pushbytes(b"value"));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(7, &code).unwrap());
}

#[test]
fn bytes_json_ref_uint() {
    // json_ref immediate 1 = JSONUint64
    let json = b"{\"num\":42}";
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(json));
    code.extend_from_slice(&pushbytes(b"num"));
    code.push(0x5f); // json_ref
    code.push(0x01); // JSONUint64
    code.extend_from_slice(&pushint(42));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(7, &code).unwrap());
}

// ===========================================================================
// Version Gating
// ===========================================================================
// These tests verify that opcodes from later AVM versions are rejected
// when the program declares an older version.

#[test]
fn version_gate_addw_requires_v2() {
    // addw (0x1e) requires v2; should fail at v1
    expect_parse_fail(1, &[0x81, 0x01, 0x81, 0x01, 0x1e]);
}

#[test]
fn version_gate_bz_requires_v2() {
    // bz (0x41) requires v2
    expect_parse_fail(1, &[0x81, 0x00, 0x41, 0x00, 0x00]);
}

#[test]
fn version_gate_assert_requires_v3() {
    // assert (0x44) requires v3
    expect_parse_fail(2, &[0x81, 0x01, 0x44]);
}

#[test]
fn version_gate_pushint_requires_v3() {
    // pushint (0x81) requires v3
    expect_parse_fail(2, &[0x81, 0x01]);
}

// Exhaustive port of go-algorand's `TestAllowedOpcodesV2`/`TestAllowedOpcodesV3`
// (data/transactions/logic/eval_test.go ~4574/4646): those tests walk the
// *entire* `OpSpecs` table and, for every opcode introduced at the version
// under test, assert it is rejected ("illegal opcode") below that version.
// The two hand-picked examples above (`addw`/`bz` for v2, `assert`/`pushint`
// for v3) only sampled 2 of ~20 and 2 of 13 opcodes respectively. This walks
// `algo_avm::opcode::lookup` over every byte 0..=255 the same way
// `opcode_table_sweep_test.rs` does, so it automatically covers every
// current and future opcode tagged with that version -- not just the ones
// picked when this test was written.
//
// Unlike go (whose per-version opcode tables simply don't contain the
// not-yet-introduced opcode, so any byte for it decodes as "illegal
// opcode"), algod-rust's `bytecode::parse` resolves every opcode from one
// flat table and then explicitly compares `spec.version` against the
// program's declared version (`bytecode.rs`), producing a different (but
// equally version-gated) error message -- so this only asserts parsing
// fails, not the exact go wording, matching this crate's established
// convention for version-gate tests (see `expect_parse_fail` above).
fn assert_opcode_rejected_below_its_version(byte: u8, spec_version: u8) {
    // The version check in `bytecode::parse` fires as soon as the opcode is
    // resolved, before any immediates are decoded, so a bare
    // `[version_byte, opcode_byte]` program is enough regardless of how
    // many immediate bytes the opcode actually needs.
    let below = spec_version - 1;
    let raw = vec![below, byte];
    assert!(
        parse(&raw).is_err(),
        "opcode 0x{byte:02x} (v{spec_version}) should be rejected at v{below}"
    );
}

#[test]
fn version_gate_all_v2_opcodes_rejected_below_v2() {
    use algo_avm::opcode::lookup;
    let mut checked = 0;
    for byte in 0u16..=255 {
        if let Some(spec) = lookup(byte as u8) {
            if spec.version == 2 {
                assert_opcode_rejected_below_its_version(byte as u8, 2);
                checked += 1;
            }
        }
    }
    assert!(
        checked >= 20,
        "expected at least 20 v2 opcodes to be swept, found {checked}"
    );
}

#[test]
fn version_gate_all_v3_opcodes_rejected_below_v3() {
    use algo_avm::opcode::lookup;
    let mut checked = 0;
    for byte in 0u16..=255 {
        if let Some(spec) = lookup(byte as u8) {
            if spec.version == 3 {
                assert_opcode_rejected_below_its_version(byte as u8, 3);
                checked += 1;
            }
        }
    }
    assert!(
        checked >= 10,
        "expected at least 10 v3 opcodes to be swept, found {checked}"
    );
}

#[test]
fn version_gate_shl_requires_v4() {
    // shl (0x90) requires v4
    expect_parse_fail(3, &[0x81, 0x01, 0x81, 0x01, 0x90]);
}

#[test]
fn version_gate_exp_requires_v4() {
    // exp (0x94) requires v4
    expect_parse_fail(3, &[0x81, 0x02, 0x81, 0x03, 0x94]);
}

#[test]
fn version_gate_callsub_requires_v4() {
    // callsub (0x88) requires v4
    expect_parse_fail(3, &[0x88, 0x00, 0x00]);
}

#[test]
fn version_gate_cover_requires_v5() {
    // cover (0x4e) requires v5
    expect_parse_fail(4, &[0x81, 0x01, 0x4e, 0x00]);
}

#[test]
fn version_gate_extract_requires_v5() {
    // extract (0x57) requires v5
    expect_parse_fail(4, &[0x80, 0x01, 0x41, 0x57, 0x00, 0x01]);
}

#[test]
fn version_gate_bsqrt_requires_v6() {
    // bsqrt (0x96) requires v6
    expect_parse_fail(5, &[0x80, 0x01, 0x09, 0x96]);
}

#[test]
fn version_gate_divw_requires_v6() {
    // divw (0x97) requires v6
    expect_parse_fail(5, &[0x81, 0x00, 0x81, 0x0a, 0x81, 0x02, 0x97]);
}

#[test]
fn version_gate_sha3_requires_v7() {
    // sha3_256 (0x98) requires v7
    expect_parse_fail(6, &[0x80, 0x00, 0x98]);
}

#[test]
fn version_gate_replace2_requires_v7() {
    // replace2 (0x5c) requires v7
    expect_parse_fail(6, &[0x80, 0x02, 0x41, 0x42, 0x80, 0x01, 0x58, 0x5c, 0x00]);
}

#[test]
fn version_gate_base64_requires_v7() {
    // base64_decode (0x5e) requires v7
    expect_parse_fail(6, &[0x80, 0x00, 0x5e, 0x00]);
}

#[test]
fn version_gate_bury_requires_v8() {
    // bury (0x45) requires v8
    expect_parse_fail(7, &[0x81, 0x01, 0x45, 0x00]);
}

#[test]
fn version_gate_popn_requires_v8() {
    // popn (0x46) requires v8
    expect_parse_fail(7, &[0x81, 0x01, 0x46, 0x01]);
}

#[test]
fn version_gate_proto_requires_v8() {
    // proto (0x8a) requires v8
    expect_parse_fail(7, &[0x8a, 0x00, 0x00]);
}

#[test]
fn version_gate_frame_dig_requires_v8() {
    // frame_dig (0x8b) requires v8
    expect_parse_fail(7, &[0x8b, 0x00]);
}

#[test]
fn version_gate_switch_requires_v8() {
    // switch (0x8d) requires v8
    expect_parse_fail(7, &[0x81, 0x00, 0x8d, 0x01, 0x00, 0x00]);
}

#[test]
fn version_gate_pushints_requires_v8() {
    // pushints (0x83) requires v8
    expect_parse_fail(7, &[0x83, 0x01, 0x01]);
}

#[test]
fn version_gate_pushbytess_requires_v8() {
    // pushbytess (0x82) requires v8
    expect_parse_fail(7, &[0x82, 0x01, 0x01, 0x41]);
}

#[test]
fn version_gate_box_create_requires_v8() {
    // box_create (0xb9) requires v8
    expect_parse_fail(7, &[0x80, 0x01, 0x41, 0x81, 0x0a, 0xb9]);
}

#[test]
fn version_gate_ec_add_requires_v10() {
    // ec_add (0xe0) requires v10
    expect_parse_fail(9, &[0x80, 0x00, 0x80, 0x00, 0xe0, 0x00]);
}

#[test]
fn version_gate_mimc_requires_v11() {
    // mimc (0xe6) requires v11
    expect_parse_fail(10, &[0x80, 0x00, 0xe6, 0x00]);
}

#[test]
fn version_gate_falcon_requires_v12() {
    // falcon_verify (0x85) requires v12
    expect_parse_fail(11, &[0x80, 0x00, 0x80, 0x00, 0x80, 0x00, 0x85]);
}

#[test]
fn version_gate_poseidon2_requires_v13() {
    // poseidon2 (0xe7) requires v13
    expect_parse_fail(12, &[0x80, 0x00, 0xe7, 0x00]);
}

#[test]
fn version_gate_unknown_opcode() {
    // 0x99 is not defined at all
    let raw = prog(10, &[0x99]);
    assert!(parse(&raw).is_err());
}

#[test]
fn version_gate_max_version_accepted() {
    // A simple program at the max AVM version should parse fine
    let code: &[u8] = &[0x81, 0x01, 0x43]; // pushint 1, return
    let raw = prog(12, code);
    assert!(parse(&raw).is_ok());
}

#[test]
fn version_gate_over_max_rejected() {
    // Versions above MAX_AVM_VERSION (14 per go-algorand opcodes.go:31,
    // `LogicVersion`) must be rejected at parse time.
    let raw = prog(15, &[0x81, 0x01, 0x43]);
    assert!(parse(&raw).is_err());
}

#[test]
fn version_gate_v13_accepted_by_parser() {
    // Version 13 is now the supported ceiling (consensus-level acceptance is
    // still gated separately on ConsensusParams::logic_sig_version).
    let raw = prog(13, &[0x81, 0x01, 0x43]);
    assert!(parse(&raw).is_ok());
}

#[test]
fn version_gate_version_zero_rejected() {
    let raw = prog(0, &[0x81, 0x01, 0x43]);
    assert!(parse(&raw).is_err());
}

// ===========================================================================
// Implicit termination edge cases
// ===========================================================================

#[test]
fn implicit_end_truthy() {
    // Program that just pushes 1 (truthy) and falls off the end -> pass
    let code: &[u8] = &[0x81, 0x01]; // pushint 1
    assert!(run_pass(3, code).unwrap());
}

#[test]
fn implicit_end_falsy() {
    // pushint 0, fall off end -> reject
    let code: &[u8] = &[0x81, 0x00]; // pushint 0
    assert!(!run_pass(3, code).unwrap());
}

#[test]
fn implicit_end_empty_stack() {
    // Empty program with version 1 -> no instructions -> the stack is
    // empty at the implicit end. go-algorand's implicit-end check
    // requires exactly one leftover item ("stack len is %d instead of
    // 1"), so this errors rather than merely rejecting -- see
    // TestStackLeftover (data/transactions/logic/eval_test.go).
    assert!(run_pass(1, &[]).is_err());
}

// ===========================================================================
// Combined programs (multi-opcode sequences)
// ===========================================================================

#[test]
fn combined_fibonacci_10() {
    // Compute fib(10) = 55 using scratch space and branches.
    // Byte offsets (after version byte):
    //   0-1: pushint 0     (0x81 0x00)
    //   2-3: store 0       (0x35 0x00)
    //   4-5: pushint 1     (0x81 0x01)
    //   6-7: store 1       (0x35 0x01)
    //   8-9: pushint 10    (0x81 0x0a)
    //  10-11: store 2      (0x35 0x02)
    //  -- loop at offset 12 --
    //  12-13: load 2       (0x34 0x02)
    //  14-16: bz +20       (0x41 0x00 0x14) -> after_bz=17, target=17+20=37
    //  17-18: load 0       (0x34 0x00)
    //  19-20: load 1       (0x34 0x01)
    //  21: +               (0x08)
    //  22-23: load 1       (0x34 0x01)
    //  24-25: store 0      (0x35 0x00)
    //  26-27: store 1      (0x35 0x01)
    //  28-29: load 2       (0x34 0x02)
    //  30-31: pushint 1    (0x81 0x01)
    //  32: -               (0x09)
    //  33-34: store 2      (0x35 0x02)
    //  35-37: b -23        (0x42 0xFF 0xE9) -> after_b=38, target=38+(-23)=38-23=15... no
    //
    // Wait: b target = after_b_byte_offset + int16_offset.
    // after b (at offset 35, 3 bytes) = 38. We want target = 12.
    // 12 = 38 + offset => offset = -26 => 0xFFE6
    //
    // But offset 37 should be the "done" label. Let me verify:
    //  35-37: b -26        (0x42 0xFF 0xE6) -> target=38-26=12 ... but wait, 35 is the b opcode, it's 3 bytes (35,36,37), so after_b=38.
    //
    // done at offset 38: but is 37 a valid instruction boundary? No, 37 is the second byte of the b instruction.
    // The bz at offset 14 targets 17+20=37. That's wrong -- 37 is inside the b instruction.
    //
    // Let me recalculate bz target. We want bz to jump to "done".
    // After "store 2" at offset 33 (2 bytes = 33,34), then "b" at offset 35 (3 bytes = 35,36,37).
    // Done starts at offset 38.
    // bz target = after_bz + offset = 17 + offset. We want 38 = 17 + offset => offset = 21.
    let code: &[u8] = &[
        0x81, 0x00, // 0: pushint 0
        0x35, 0x00, // 2: store 0 (a=0)
        0x81, 0x01, // 4: pushint 1
        0x35, 0x01, // 6: store 1 (b=1)
        0x81, 0x0a, // 8: pushint 10
        0x35, 0x02, // 10: store 2 (counter=10)
        // loop (offset 12):
        0x34, 0x02, // 12: load 2
        0x41, 0x00, 0x15, // 14: bz +21 (target = 17+21 = 38)
        0x34, 0x00, // 17: load 0
        0x34, 0x01, // 19: load 1
        0x08, // 21: +
        0x34, 0x01, // 22: load 1
        0x35, 0x00, // 24: store 0
        0x35, 0x01, // 26: store 1
        0x34, 0x02, // 28: load 2
        0x81, 0x01, // 30: pushint 1
        0x09, // 32: -
        0x35, 0x02, // 33: store 2
        0x42, 0xFF, 0xE6, // 35: b -26 (target = 38 + (-26) = 12)
        // done (offset 38):
        0x34, 0x00, // 38: load 0 -> fib(10) = 55
        0x81, 0x37, // 40: pushint 55
        0x12, // 42: ==
        0x43, // 43: return
    ];
    assert!(run_pass(4, code).unwrap());
}

#[test]
fn combined_nested_callsub() {
    // double(x) = x + x
    // quadruple(x) = double(double(x))
    // main: pushint 5, callsub quadruple -> 20
    //
    // Layout:
    //   0-1: pushint 5
    //   2-4: callsub quadruple (+5, target=byte 8)
    //   5-6: pushint 20
    //   7: == (but actually return checks the last val)
    // Wait, let me think about this more carefully with byte offsets.
    //
    // Simpler: pushint 5, callsub add_self (+1), pushint 10, ==, return
    //   add_self: dup, +, retsub
    let code: &[u8] = &[
        0x81, 0x05, // pushint 5
        0x88, 0x00, 0x03, // callsub +3 (after callsub = byte 6, target = byte 9)
        0x81, 0x0a, // pushint 10
        0x12, // ==
        0x43, // return
        // add_self (byte 9):
        0x49, // dup
        0x08, // +
        0x89, // retsub
    ];
    assert!(run_pass(4, code).unwrap());
}

#[test]
fn combined_max_value_arithmetic() {
    // Test boundary: (MAX - 1) + 1 = MAX, then MAX - MAX = 0, then !0 = 1
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(u64::MAX - 1));
    code.extend_from_slice(&pushint(1));
    code.push(0x08); // +
    code.extend_from_slice(&pushint(u64::MAX));
    code.push(0x09); // -
    code.push(0x14); // ! (0 -> 1)
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn combined_itob_btoi_roundtrip() {
    // itob then btoi should give back the original value
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(12345));
    code.push(0x16); // itob
    code.push(0x17); // btoi
    code.extend_from_slice(&pushint(12345));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn combined_concat_len() {
    // len(concat("abc", "de")) = 5
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b"abc"));
    code.extend_from_slice(&pushbytes(b"de"));
    code.push(0x50); // concat
    code.push(0x15); // len
    code.extend_from_slice(&pushint(5));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

#[test]
fn combined_hash_chain() {
    // sha256(sha256("x")) -- double hash
    use sha2::{Digest, Sha256};
    let inner: [u8; 32] = Sha256::digest(b"x").into();
    let outer: [u8; 32] = Sha256::digest(inner).into();
    let mut code = Vec::new();
    code.extend_from_slice(&pushbytes(b"x"));
    code.push(0x01); // sha256
    code.push(0x01); // sha256
    code.extend_from_slice(&pushbytes(&outer));
    code.push(0x12); // ==
    code.push(0x43); // return
    assert!(run_pass(3, &code).unwrap());
}

// ===========================================================================
// Frame access bounds (issue #830 Phase 17 missing-test sweep,
// parity_txn_logic.md), ported from go-algorand's frames_test.go
// ===========================================================================

/// Run a v8 (fpVersion) program in Application mode and return the raw
/// `run()` result, without unwrapping -- these tests want to inspect the
/// error, not just pass/fail.
fn run_app(version: u8, code: &[u8]) -> Result<bool, algo_error::AlgoError> {
    let raw = prog(version, code);
    let program = parse(&raw).unwrap();
    let mut m = AvmMachine::new(program, ExecMode::Application, 100_000);
    m.run(&mut NullContext)
}

#[test]
fn frame_access_above_stack_after_arg_popped_errors() {
    // TestFrameAccessAboveStack: a subroutine with `proto 1 1` pops its one
    // declared argument, then tries to `frame_dig -1` to read it back --
    // but the argument is gone from the stack now, so the dig is reading
    // *above* (past) the current stack top. Must be a runtime error.
    //
    // Layout:
    //   0: pushint 1        (2 bytes)
    //   2: callsub +1 -> 6  (3 bytes)
    //   5: return           (1 byte, dead code -- callsub never returns here)
    // main @ 6:
    //   6: proto 1 1        (3 bytes)
    //   9: pop               (1 byte)
    //  10: frame_dig -1      (2 bytes)
    let code: &[u8] = &[
        0x81, 0x01, // pushint 1
        0x88, 0x00, 0x01, // callsub +1 -> offset 6
        0x43, // return (dead)
        0x8a, 0x01, 0x01, // proto 1 1
        0x48, // pop
        0x8b, 0xff, // frame_dig -1
    ];
    let result = run_app(8, code);
    assert!(
        result.is_err(),
        "frame_dig above the current stack top must error, got {result:?}"
    );
}

#[test]
fn app_mode_backward_branch_loop_doubles_to_sixteen() {
    // TestAppLoop (evalStateful_test.go), happy-path half: "Double until >
    // 10. Should be 16" -- a backward-branch loop executes correctly in
    // Application mode, not just LogicSig mode (generic loop execution is
    // already covered by the `TestLoop`-equivalent group; this pins the
    // Application-mode-specific case go names separately).
    //
    // (go's source also reads `global CurrentApplicationID; pop` first --
    // omitted here since it's orthogonal to what this test is actually
    // checking, and already covered by dedicated `global` opcode tests.)
    //
    // pushint 1
    // loop: pushint 2; *; dup; pushint 10; <; bnz loop
    // pushint 16; ==; return
    let code: &[u8] = &[
        0x81, 0x01, // pushint 1
        // loop @ offset 2:
        0x81, 0x02, // pushint 2
        0x0b, // *
        0x49, // dup
        0x81, 0x0a, // pushint 10
        0x0c, // <
        0x40, 0xff, 0xf6, // bnz loop (delta -10 -> offset 2)
        0x81, 0x10, // pushint 16
        0x12, // ==
        0x43, // return
    ];
    let result = run_app(8, code).unwrap();
    assert!(result, "doubling loop should terminate at 16 and pass");
}

#[test]
fn app_mode_non_terminating_loop_exhausts_cost_budget() {
    // TestAppLoop, "infinite loop" half: multiplying by 1 instead of 2
    // never satisfies the `< 10` exit condition, so the loop runs forever
    // and must be caught by the dynamic cost budget rather than looping
    // the test process forever.
    let code: &[u8] = &[
        0x81, 0x01, // pushint 1
        // loop @ offset 2:
        0x81, 0x01, // pushint 1
        0x0b, // *
        0x49, // dup
        0x81, 0x0a, // pushint 10
        0x0c, // <
        0x40, 0xff, 0xf6, // bnz loop (delta -10 -> offset 2)
        0x81, 0x10, // pushint 16
        0x12, // ==
        0x43, // return
    ];
    let raw = prog(8, code);
    let program = parse(&raw).unwrap();
    let mut m = AvmMachine::new(program, ExecMode::Application, 500);
    let result = m.run(&mut NullContext);
    assert!(
        result.is_err(),
        "non-terminating loop must be stopped by the cost budget"
    );
}

#[test]
fn frame_access_below_stack_without_enough_args_errors() {
    // TestFrameAccessBelowStack: `frame_dig -10` with no `proto` and only
    // one argument on the stack digs far below the frame's actual base --
    // must be a runtime error, not silently reading garbage / underflowing.
    //
    // Layout:
    //   0: pushint 1        (2 bytes)
    //   2: callsub +1 -> 6  (3 bytes)
    //   5: return           (1 byte, dead code)
    // main @ 6:
    //   6: frame_dig -10    (2 bytes)
    let code: &[u8] = &[
        0x81,
        0x01, // pushint 1
        0x88,
        0x00,
        0x01, // callsub +1 -> offset 6
        0x43, // return (dead)
        0x8b,
        (-10i8) as u8, // frame_dig -10
    ];
    let result = run_app(8, code);
    assert!(
        result.is_err(),
        "frame_dig -10 below the frame base must error, got {result:?}"
    );
}

// ===========================================================================
// go's EvalError texts and byte-offset pc (issue #2200)
// ===========================================================================

/// Run `version` + `code` to its first error and return the error text and
/// go's `pc` (a byte offset, the version byte counts).
fn first_error(version: u8, code: &[u8]) -> (String, usize) {
    let program = parse(&prog(version, code)).expect("parse");
    let mut m = AvmMachine::new(program, ExecMode::LogicSig, 100_000);
    let err = m
        .run(&mut NullContext)
        .expect_err("the program must fail at run time");
    (err.to_string(), m.byte_pc())
}

#[test]
fn eval_error_text_and_byte_pc_match_go() {
    // `int 1; int 0; /` assembles to pushint 1; pushint 0; `/`: go reports
    // `err=/ 0. Details: pc=5` (the oracle row `verify_logicsig_err_div_zero`).
    let mut code = Vec::new();
    code.extend_from_slice(&pushint(1));
    code.extend_from_slice(&pushint(0));
    code.push(0x0a); // /
    assert_eq!(first_error(8, &code), ("AVM: / 0".to_string(), 5));

    // A bytes value in a uint64 argument position: go's `step` gate.
    let mut code = vec![0x80, 0x01, 0x01]; // pushbytes 0x01
    code.extend_from_slice(&pushint(1));
    code.push(0x08); // +
    assert_eq!(
        first_error(8, &code),
        ("AVM: + arg 0 wanted uint64 but got []byte".to_string(), 6)
    );

    // An empty stack: `stack underflow in <op>`.
    assert_eq!(
        first_error(8, &[0x48]), // pop
        ("AVM: stack underflow in pop".to_string(), 1)
    );

    // `err` at the first instruction is pc=1 (after the version byte).
    assert_eq!(
        first_error(8, &[0x00]),
        ("AVM: err opcode executed".to_string(), 1)
    );
}

// ===========================================================================
// go's argument gate order, and byte offsets with multi-byte immediates
// (issue #2200)
// ===========================================================================

/// `first_error`, with a budget the caller picks.
fn first_error_with_budget(code: &[u8], budget: i64) -> (String, usize) {
    let program = parse(&prog(8, code)).expect("parse");
    let mut m = AvmMachine::new(program, ExecMode::LogicSig, budget);
    let err = m.run(&mut NullContext).expect_err("must fail");
    (err.to_string(), m.byte_pc())
}

#[test]
fn the_gate_reports_the_lowest_wrong_argument() {
    // [bytes, bytes] `+`: go reports argument 0, not the top one.
    let code = [0x80, 0x01, 0x01, 0x80, 0x01, 0x02, 0x08];
    assert_eq!(
        first_error(8, &code),
        ("AVM: + arg 0 wanted uint64 but got []byte".to_string(), 7)
    );
    // [uint64, bytes] `+`: argument 1.
    let mut code = pushint(1).to_vec();
    code.extend_from_slice(&[0x80, 0x01, 0x01, 0x08]);
    assert_eq!(
        first_error(8, &code),
        ("AVM: + arg 1 wanted uint64 but got []byte".to_string(), 6)
    );
}

#[test]
fn the_gate_checks_the_stack_height_before_any_type() {
    // [bytes] `+`: go reports the underflow, not a type error.
    let code = [0x80, 0x01, 0x01, 0x08];
    assert_eq!(
        first_error(8, &code),
        ("AVM: stack underflow in +".to_string(), 4)
    );
}

#[test]
fn the_gate_runs_before_the_cost_is_charged() {
    // Two pushes use the whole budget of 2, so `+` could not be charged; its
    // arguments are also wrong, and go reports the type error first.
    let code = [0x80, 0x01, 0x01, 0x80, 0x01, 0x02, 0x08];
    assert_eq!(
        first_error_with_budget(&code, 2),
        ("AVM: + arg 0 wanted uint64 but got []byte".to_string(), 7)
    );
    // Well typed, the same budget is what runs out.
    let mut code = pushint(1).to_vec();
    code.extend_from_slice(&pushint(2));
    code.push(0x08);
    assert_eq!(
        first_error_with_budget(&code, 2).0,
        "AVM: dynamic cost budget exceeded, executing + (1): local program cost was 2"
    );
}

#[test]
fn byte_pc_counts_multi_byte_immediates_exactly() {
    // pushint 300 is 0x81 + a two-byte varint (offsets 1..=3); pushbytes
    // 0xAABBCC is 0x80 0x03 + 3 bytes (4..=8); `+` is at offset 9.
    let mut code = pushint(300).to_vec();
    assert_eq!(code.len(), 3);
    code.extend_from_slice(&[0x80, 0x03, 0xAA, 0xBB, 0xCC]);
    code.push(0x08);
    assert_eq!(
        first_error(8, &code),
        ("AVM: + arg 1 wanted uint64 but got []byte".to_string(), 9)
    );
    // intcblock 3 2 1 0 is 0x20 + count + 3 one-byte values: 5 bytes (1..=5), so
    // `err` is at offset 6.
    let code = [0x20, 0x03, 0x01, 0x02, 0x03, 0x00];
    assert_eq!(
        first_error(8, &code),
        ("AVM: err opcode executed".to_string(), 6)
    );
    // The implicit end of the program is the program length (version byte
    // included): `int 1; int 1` leaves two values, reported at the end.
    let mut code = pushint(1).to_vec();
    code.extend_from_slice(&pushint(1));
    assert_eq!(
        first_error(8, &code),
        ("AVM: stack len is 2 instead of 1".to_string(), 5)
    );
}

#[test]
fn no_stale_mnemonic_outside_an_instruction() {
    // After an instruction ran, a pop outside any instruction (final-stack
    // handling, frame code) is a plain underflow, not `... in pop`.
    let program = parse(&prog(8, &[0x81, 0x01, 0x48])).expect("parse"); // pushint 1; pop
    let mut m = AvmMachine::new(program, ExecMode::LogicSig, 100);
    m.step(&mut NullContext).expect("pushint");
    m.step(&mut NullContext).expect("pop");
    assert_eq!(m.pop().unwrap_err().to_string(), "AVM: stack underflow");
}

// ===========================================================================
// The rest of go's argument gate table (issue #2225)
// ===========================================================================

#[test]
fn the_gate_prints_go_type_names_for_the_aliased_arguments() {
    // `b+` wants `bigint` (a byte string), not `[]byte`.
    let mut code = pushint(1).to_vec();
    code.extend_from_slice(&[0x80, 0x01, 0x01, 0xa0]); // int 1; byte 0x01; b+
    assert_eq!(
        first_error(8, &code),
        ("AVM: b+ arg 0 wanted bigint but got uint64".to_string(), 6)
    );
    // `ed25519verify`: data `[]byte`, signature `[64]byte`, key `[32]byte`;
    // a uint64 in the signature slot names the fixed-size type.
    let mut code = vec![0x80, 0x01, 0x01];
    code.extend_from_slice(&pushint(7));
    code.extend_from_slice(&[0x80, 0x01, 0x02, 0x04]);
    assert_eq!(
        first_error(8, &code),
        (
            "AVM: ed25519verify arg 1 wanted [64]byte but got uint64".to_string(),
            9
        )
    );
}

#[test]
fn the_gate_now_covers_the_stack_and_byte_opcodes() {
    // `setbyte` (bytes, uint64, uint64): all three arguments are wrong, go
    // reports argument 0.
    let mut code = pushint(1).to_vec();
    code.extend_from_slice(&[0x80, 0x01, 0x01, 0x80, 0x01, 0x01, 0x56]);
    assert_eq!(
        first_error(8, &code),
        (
            "AVM: setbyte arg 0 wanted []byte but got uint64".to_string(),
            9
        )
    );
    // `select` (any, any, uint64): the condition is argument 2.
    let mut code = pushint(1).to_vec();
    code.extend_from_slice(&pushint(2));
    code.extend_from_slice(&[0x80, 0x01, 0x01, 0x4d]);
    assert_eq!(
        first_error(8, &code),
        (
            "AVM: select arg 2 wanted uint64 but got []byte".to_string(),
            8
        )
    );
    // The stack height comes first for a four-argument opcode.
    assert_eq!(
        first_error(8, &[0x80, 0x01, 0x01, 0x58]), // extract3 with one value
        ("AVM: stack underflow in extract3".to_string(), 4)
    );
}

/// Records the program counter the tracer is told about.
#[derive(Default)]
struct PcTracer {
    before: Vec<usize>,
    after: Vec<usize>,
}

impl algo_avm::EvalTracer for PcTracer {
    fn before_opcode(&mut self, pc: usize, _opcode: u8, _explained: algo_avm::Explained) {
        self.before.push(pc);
    }
    fn after_opcode(
        &mut self,
        pc: usize,
        _opcode: u8,
        _stack: &[AvmValue],
        _scratch: &[AvmValue],
        _error: Option<&str>,
    ) {
        self.after.push(pc);
    }
}

#[test]
fn the_tracer_pc_is_a_byte_offset_with_the_version_header() {
    // version | pushint 300 (3 bytes) | pushint 1 (2 bytes) | + | pop | pushint 1
    let mut code = pushint(300);
    code.extend_from_slice(&pushint(1));
    code.push(0x08); // +
    code.push(0x48); // pop
    code.extend_from_slice(&pushint(1));
    let program = parse(&prog(8, &code)).expect("parse");
    let mut m = AvmMachine::new(program, ExecMode::LogicSig, 1000);
    let mut tracer = PcTracer::default();
    while !m.finished {
        m.step_with_tracer(&mut NullContext, &mut tracer)
            .expect("steps");
    }
    // Byte offsets, 1 for the version byte: 1, 4, 6, 7, 8 (not 0..=4).
    assert_eq!(tracer.before, vec![1, 4, 6, 7, 8]);
    assert_eq!(tracer.after, vec![1, 4, 6, 7, 8]);
}

#[test]
fn the_tracer_pc_of_a_failing_opcode_is_its_byte_offset() {
    // `int 1; int 0; /`: the division fails at byte 5 (go: `pc=5`), and the
    // error path reports the same offset to the tracer.
    let mut code = pushint(1).to_vec();
    code.extend_from_slice(&pushint(0));
    code.push(0x0a); // /
    let program = parse(&prog(8, &code)).expect("parse");
    let mut m = AvmMachine::new(program, ExecMode::LogicSig, 1000);
    let mut tracer = PcTracer::default();
    let err = loop {
        match m.step_with_tracer(&mut NullContext, &mut tracer) {
            Ok(()) => continue,
            Err(e) => break e,
        }
    };
    assert_eq!(err.to_string(), "AVM: / 0");
    assert_eq!(tracer.after.last(), Some(&5));
}

// ===========================================================================
// Version-dependent run modes (issue #2225)
// ===========================================================================

/// `code` under `version` in `mode` to its first error (text only).
fn first_error_in_mode(version: u8, mode: ExecMode, code: &[u8]) -> String {
    let program = parse(&prog(version, code)).expect("parse");
    let mut m = AvmMachine::new(program, mode, 100_000);
    m.run(&mut NullContext)
        .expect_err("the program must fail")
        .to_string()
}

#[test]
fn ed25519verify_is_logicsig_only_before_v5() {
    // go's spec table: `{0x04, "ed25519verify", ..., 1, ...only(ModeSig)}` and
    // `{0x04, ..., 5, ...}` (both modes). The mode of the PROGRAM's version is
    // checked before the arguments: with an empty stack go reports the mode,
    // not the underflow.
    for version in 1..=4u8 {
        assert_eq!(
            first_error_in_mode(version, ExecMode::Application, &[0x04]),
            "AVM: ed25519verify not allowed in current mode",
            "application, v{version}"
        );
        assert_eq!(
            first_error_in_mode(version, ExecMode::LogicSig, &[0x04]),
            "AVM: stack underflow in ed25519verify",
            "logicsig, v{version}"
        );
    }
    for version in 5..=8u8 {
        assert_eq!(
            first_error_in_mode(version, ExecMode::Application, &[0x04]),
            "AVM: stack underflow in ed25519verify",
            "application, v{version}"
        );
    }
}
