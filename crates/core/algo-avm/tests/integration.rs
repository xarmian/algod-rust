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

//! End-to-end integration tests for the AVM.
//!
//! Each test assembles raw bytecode, parses, and runs through the full machine pipeline.

use algo_avm::{assemble_string, parse, AvmMachine, ExecMode, NullContext};

/// Helper: prepend version byte, parse, and run. Returns Ok(true) for pass, Ok(false) for reject.
fn run_program(version: u8, code: &[u8]) -> Result<bool, algo_error::AlgoError> {
    let mut raw = vec![version];
    raw.extend_from_slice(code);
    let program = parse(&raw)?;
    let mut machine = AvmMachine::new(program, ExecMode::LogicSig, 20_000);
    machine.run(&mut NullContext)
}

/// Helper: assemble a TEAL source snippet (prefixed with the given version's
/// pragma) and run it end to end. Mirrors go-algorand's `testPanics`/
/// `testLogic` helpers -- returns the same `Result` shape as `run_program`.
fn run_source(version: u8, source: &str) -> Result<bool, algo_error::AlgoError> {
    let full_source = format!("#pragma version {version}\n{source}\n");
    let ops = assemble_string(&full_source)
        .unwrap_or_else(|e| panic!("assembly failed for {full_source:?}: {e:?}"));
    let program = parse(&ops.program)?;
    let mut machine = AvmMachine::new(program, ExecMode::LogicSig, 20_000);
    machine.run(&mut NullContext)
}

#[test]
fn test_intc_too_far() {
    // TestIntcTooFar (eval_test.go): intc_1 must fail at runtime whether an
    // intcblock exists (but is too small) or not at all.
    assert!(
        run_source(1, "intc_1").is_err(),
        "intc_1 with no intcblock should fail at runtime"
    );
    assert!(
        run_source(1, "intcblock 7\nintc_1\npop").is_err(),
        "intc_1 indexing past a 1-entry intcblock should fail at runtime"
    );
}

#[test]
fn test_bytec_too_far() {
    // TestBytecTooFar (eval_test.go): bytec_1/bytec_2 must fail at runtime
    // whether a bytecblock exists (but is too small) or not at all.
    assert!(
        run_source(1, "bytec_1\nbtoi").is_err(),
        "bytec_1 with no bytecblock should fail at runtime"
    );
    assert!(
        run_source(1, "bytecblock 0x23 0x45\nbytec_2\nbtoi").is_err(),
        "bytec_2 indexing past a 2-entry bytecblock should fail at runtime"
    );
}

// ---------------------------------------------------------------------------
// 1. Arithmetic chain: pushint 10, pushint 3, +, pushint 13, ==, return
// ---------------------------------------------------------------------------
#[test]
fn test_arithmetic_chain() {
    let code: &[u8] = &[
        0x81, 0x0a, // pushint 10
        0x81, 0x03, // pushint 3
        0x08, // +
        0x81, 0x0d, // pushint 13
        0x12, // ==
        0x43, // return
    ];
    let result = run_program(3, code).unwrap();
    assert!(result, "10 + 3 == 13 should pass");
}

// ---------------------------------------------------------------------------
// 2. Fibonacci via scratch: compute fib(10) = 55 using store/load and branch loop
// ---------------------------------------------------------------------------
#[test]
fn test_fibonacci_via_scratch() {
    // Algorithm:
    //   scratch[0] = 0 (a)
    //   scratch[1] = 1 (b)
    //   scratch[2] = 10 (counter)
    // loop:
    //   if counter == 0, branch to done
    //   tmp = a + b
    //   a = b
    //   b = tmp
    //   counter -= 1
    //   branch to loop
    // done:
    //   load a, return
    //
    // Version 4 is the first with backward branches.
    //
    // Instruction layout (byte offsets):
    //   0: pushint 0       (0x81, 0x00)  2 bytes
    //   2: store 0          (0x35, 0x00)  2 bytes
    //   4: pushint 1       (0x81, 0x01)  2 bytes
    //   6: store 1          (0x35, 0x01)  2 bytes
    //   8: pushint 10      (0x81, 0x0a)  2 bytes
    //  10: store 2          (0x35, 0x02)  2 bytes
    // loop (offset 12):
    //  12: load 2           (0x34, 0x02)  2 bytes
    //  14: bz done          (0x41, XX, XX) 3 bytes  -> done is at offset 37
    //      target = offset_after_bz + int16 = 17 + 20 = 37
    //  17: load 0           (0x34, 0x00)  2 bytes
    //  19: load 1           (0x34, 0x01)  2 bytes
    //  21: +                (0x08)        1 byte
    //  22: load 1           (0x34, 0x01)  2 bytes
    //  24: store 0          (0x35, 0x00)  2 bytes
    //  26: store 1          (0x35, 0x01)  2 bytes  (tmp from stack)
    //  28: load 2           (0x34, 0x02)  2 bytes
    //  30: pushint 1       (0x81, 0x01)  2 bytes
    //  32: -                (0x09)        1 byte
    //  33: store 2          (0x35, 0x02)  2 bytes
    //  35: b loop           (0x42, XX, XX) 3 bytes -> loop is at offset 12
    //      target = offset_after_b + int16 = 38 + (-26) = 12
    //      -26 = 0xFF, 0xE6
    // done (offset 38):
    //  38: load 0           (0x34, 0x00) 2 bytes
    //  40: pushint 55      (0x81, 0x37)  2 bytes
    //  42: ==               (0x12)       1 byte
    //  43: return           (0x43)       1 byte

    // Wait, let me recalculate carefully. The `b tmp` result goes on stack before store 1.
    // Actually: after `+`, the sum (tmp) is on stack. Then load 1 pushes b.
    // We need: store 0 <- b (= old scratch[1]), store 1 <- tmp (= a+b).
    // So: load 0, load 1, + => stack: [a+b]
    //     load 1           => stack: [a+b, b]
    //     store 0          => scratch[0] = b, stack: [a+b]
    //     store 1          => scratch[1] = a+b, stack: []
    // That's correct.

    // Recalculate offsets:
    //   offset  0: pushint 0  (2 bytes)
    //   offset  2: store 0    (2 bytes)
    //   offset  4: pushint 1  (2 bytes)
    //   offset  6: store 1    (2 bytes)
    //   offset  8: pushint 10 (2 bytes)
    //   offset 10: store 2    (2 bytes)
    // loop @ offset 12:
    //   offset 12: load 2     (2 bytes)
    //   offset 14: bz +24     (3 bytes) -> target = 17 + 24 = 41 [to "done"]
    //                                      Actually let me compute where "done" is...
    //   offset 17: load 0     (2 bytes)
    //   offset 19: load 1     (2 bytes)
    //   offset 21: +          (1 byte)
    //   offset 22: load 1     (2 bytes)
    //   offset 24: store 0    (2 bytes)
    //   offset 26: store 1    (2 bytes)
    //   offset 28: load 2     (2 bytes)
    //   offset 30: pushint 1  (2 bytes)
    //   offset 32: -          (1 byte)
    //   offset 33: store 2    (2 bytes)
    //   offset 35: b -26      (3 bytes) -> target = 38 + (-26) = 12 [loop]
    // done @ offset 38:
    //   offset 38: load 0     (2 bytes)
    //   offset 40: pushint 55 (2 bytes)
    //   offset 42: ==         (1 byte)
    //   offset 43: return     (1 byte)

    // bz target: after_bz = 14 + 3 = 17, need target = 38, offset = 38 - 17 = 21
    // b target:  after_b  = 35 + 3 = 38, need target = 12, offset = 12 - 38 = -26

    let code: &[u8] = &[
        0x81, 0x00, // pushint 0
        0x35, 0x00, // store 0  (a = 0)
        0x81, 0x01, // pushint 1
        0x35, 0x01, // store 1  (b = 1)
        0x81, 0x0a, // pushint 10
        0x35, 0x02, // store 2  (counter = 10)
        // loop @ offset 12
        0x34, 0x02, // load 2
        0x41, 0x00, 21, // bz +21  -> offset 38 ("done")
        0x34, 0x00, // load 0
        0x34, 0x01, // load 1
        0x08, // +  (a + b)
        0x34, 0x01, // load 1
        0x35, 0x00, // store 0  (a = old b)
        0x35, 0x01, // store 1  (b = a + b)
        0x34, 0x02, // load 2
        0x81, 0x01, // pushint 1
        0x09, // -  (counter - 1)
        0x35, 0x02, // store 2
        0x42, 0xFF, 0xE6, // b -26  -> offset 12 ("loop")
        // done @ offset 38
        0x34, 0x00, // load 0
        0x81, 0x37, // pushint 55
        0x12, // ==
        0x43, // return
    ];
    let result = run_program(4, code).unwrap();
    assert!(result, "fib(10) should be 55");
}

// ---------------------------------------------------------------------------
// 3. Byte manipulation: pushbytes "hello", len, pushint 5, ==, return
// ---------------------------------------------------------------------------
#[test]
fn test_byte_len() {
    let code: &[u8] = &[
        0x80, 0x05, b'h', b'e', b'l', b'l', b'o', // pushbytes "hello"
        0x15, // len
        0x81, 0x05, // pushint 5
        0x12, // ==
        0x43, // return
    ];
    let result = run_program(3, code).unwrap();
    assert!(result, "len(\"hello\") == 5 should pass");
}

// ---------------------------------------------------------------------------
// 4. String concat + extract: concat two byte strings, extract substring, verify
// ---------------------------------------------------------------------------
#[test]
fn test_concat_and_extract() {
    // concat "hel" + "lo" = "hello", then extract3(offset=1, length=3) = "ell"
    // Then compare with pushbytes "ell"
    let code: &[u8] = &[
        0x80, 0x03, b'h', b'e', b'l', // pushbytes "hel"
        0x80, 0x02, b'l', b'o', // pushbytes "lo"
        0x50, // concat -> "hello"
        0x81, 0x01, // pushint 1 (start)
        0x81, 0x03, // pushint 3 (length)
        0x58, // extract3 -> "ell"
        0x80, 0x03, b'e', b'l', b'l', // pushbytes "ell"
        0x12, // ==
        0x43, // return
    ];
    let result = run_program(5, code).unwrap();
    assert!(
        result,
        "extract3(concat(\"hel\",\"lo\"),1,3) == \"ell\" should pass"
    );
}

// ---------------------------------------------------------------------------
// 5. Wide math: pushint MAX, pushint 1, addw -> high=1, low=0
// ---------------------------------------------------------------------------
#[test]
fn test_addw_overflow() {
    // addw: pops A, B; pushes (A+B) as (high, low) with carry.
    // u64::MAX + 1 = (1, 0)
    // addw pushes high first, then low.
    // Stack after addw: [..., high, low] (low on top).
    //
    // Verify: low == 0 and high == 1
    // pop low, assert == 0, pop high, assert == 1
    //
    // Code: pushint MAX, pushint 1, addw, pushint 0, ==, swap, pushint 1, ==, &&, return
    //
    // u64::MAX in varuint: 0xFF 0xFF 0xFF 0xFF 0xFF 0xFF 0xFF 0xFF 0xFF 0x01
    let code: &[u8] = &[
        0x81, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01, // pushint u64::MAX
        0x81, 0x01, // pushint 1
        0x1e, // addw  -> stack: [high=1, low=0]
        // Check low == 0
        0x81, 0x00, // pushint 0
        0x12, // ==     -> stack: [1, 1]  (high, low==0)
        // swap to get high on top
        0x4c, // swap   -> stack: [1, 1]
        // Check high == 1
        0x81, 0x01, // pushint 1
        0x12, // ==     -> stack: [1, 1]
        // Both must be true
        0x10, // &&     -> stack: [1]
        0x43, // return
    ];
    let result = run_program(3, code).unwrap();
    assert!(result, "u64::MAX + 1 should produce (high=1, low=0)");
}

// ---------------------------------------------------------------------------
// 6. Subroutine call: callsub to a function that doubles a value, retsub, verify
// ---------------------------------------------------------------------------
#[test]
fn test_callsub_double() {
    // Program: pushint 21, callsub double, pushint 42, ==, return
    //          double: dup, +, retsub
    //
    // Offsets:
    //   0: pushint 21    (0x81, 0x15)  2 bytes
    //   2: callsub +5    (0x88, 0x00, 0x05)  3 bytes -> target = 5 + 5 = 10
    //   5: pushint 42    (0x81, 0x2a)  2 bytes
    //   7: ==             (0x12)       1 byte
    //   8: return         (0x43)       1 byte
    //   9: (end of main path)
    // double @ offset 9:
    //   9: dup            (0x49)       1 byte
    //  10: +              (0x08)       1 byte
    //  11: retsub         (0x89)       1 byte

    // callsub offset: after_callsub = 2 + 3 = 5, target = 9, delta = 9 - 5 = 4
    let code: &[u8] = &[
        0x81, 0x15, // pushint 21
        0x88, 0x00, 0x04, // callsub +4 -> offset 9
        0x81, 0x2a, // pushint 42
        0x12, // ==
        0x43, // return
        // double subroutine @ offset 9
        0x49, // dup
        0x08, // +
        0x89, // retsub
    ];
    let result = run_program(4, code).unwrap();
    assert!(result, "callsub double(21) == 42 should pass");
}

// ---------------------------------------------------------------------------
// 7. Cost budget exhaustion: loop that exceeds budget
// ---------------------------------------------------------------------------
#[test]
fn test_budget_exhaustion() {
    // Tight loop: pushint 1, b -4 (back to pushint)
    // Each iteration costs at least 2 (pushint + b).
    // With budget 20000, this should eventually exhaust or stack overflow.
    //
    // Actually, pushint 1 pushes onto stack each time -- stack overflow at 1000.
    // But let's make it properly loop: pushint 1, pop, b -5
    //
    // Offsets:
    //   0: pushint 1  (0x81, 0x01)  2 bytes
    //   2: pop         (0x48)        1 byte
    //   3: b -6        (0x42, 0xFF, 0xFA)  3 bytes -> target = 6 + (-6) = 0
    let mut raw = vec![4u8]; // backward branches start at version 4
    raw.extend_from_slice(&[
        0x81, 0x01, // pushint 1
        0x48, // pop
        0x42, 0xFF, 0xFA, // b -6 -> offset 0
    ]);
    let program = parse(&raw).unwrap();
    let mut machine = AvmMachine::new(program, ExecMode::LogicSig, 100); // small budget
    let result = machine.run(&mut NullContext);
    assert!(result.is_err(), "should exhaust cost budget");
    let err_msg = format!("{}", result.unwrap_err());
    assert!(
        err_msg.contains("dynamic cost budget exceeded, executing "),
        "error should be go's budget text: {err_msg}"
    );
}

// ---------------------------------------------------------------------------
// 8. Scratch space round-trip: store values, load them back, verify
// ---------------------------------------------------------------------------
#[test]
fn test_scratch_round_trip() {
    let code: &[u8] = &[
        0x81, 0x2a, // pushint 42
        0x35, 0x00, // store 0
        0x81, 0x63, // pushint 99
        0x35, 0x01, // store 1
        // load both back and verify sum
        0x34, 0x00, // load 0 -> 42
        0x34, 0x01, // load 1 -> 99
        0x08, // + -> 141
        0x81, 0x8D, 0x01, // pushint 141
        0x12, // ==
        0x43, // return
    ];
    let result = run_program(3, code).unwrap();
    assert!(result, "scratch round-trip: 42 + 99 == 141 should pass");
}

// ---------------------------------------------------------------------------
// 9. Select opcode: pushint 10, pushint 20, pushint 1, select -> 20
// ---------------------------------------------------------------------------
#[test]
fn test_select_opcode() {
    let code: &[u8] = &[
        0x81, 0x0a, // pushint 10
        0x81, 0x14, // pushint 20
        0x81, 0x01, // pushint 1
        0x4d, // select -> 20 (c=1 != 0, pick b=20)
        0x81, 0x14, // pushint 20
        0x12, // ==
        0x43, // return
    ];
    let result = run_program(3, code).unwrap();
    assert!(result, "select with c=1 should pick 20");
}

// ---------------------------------------------------------------------------
// 10. Pushints/pushbytess: push multiple constants at once, verify all on stack
// ---------------------------------------------------------------------------
#[test]
fn test_pushints() {
    // pushints [10, 20, 30] -> stack: [10, 20, 30]
    // 30 on top; verify 30 + 20 + 10 == 60
    let code: &[u8] = &[
        0x83, // pushints
        0x03, // count = 3
        0x0a, // 10
        0x14, // 20
        0x1e, // 30
        0x08, // + (20 + 30 = 50)
        0x08, // + (10 + 50 = 60)
        0x81, 0x3c, // pushint 60
        0x12, // ==
        0x43, // return
    ];
    let result = run_program(8, code).unwrap();
    assert!(result, "pushints [10, 20, 30]: sum should be 60");
}

#[test]
fn test_pushbytess() {
    // pushbytess ["AB", "CD"] -> stack: ["AB", "CD"]
    // "CD" on top; concat -> "ABCD"; len == 4
    let code: &[u8] = &[
        0x82, // pushbytess
        0x02, // count = 2
        0x02, b'A', b'B', // len=2, "AB"
        0x02, b'C', b'D', // len=2, "CD"
        0x50, // concat -> "ABCD"
        0x15, // len -> 4
        0x81, 0x04, // pushint 4
        0x12, // ==
        0x43, // return
    ];
    let result = run_program(8, code).unwrap();
    assert!(result, "pushbytess concat len should be 4");
}

// ---------------------------------------------------------------------------
// 11. Bitwise operations chain
// ---------------------------------------------------------------------------
#[test]
fn test_bitwise_chain() {
    // Compute: (0xFF & 0x0F) | 0xF0 == 0xFF
    // pushint 0xFF, pushint 0x0F, bitwise_and -> 0x0F
    // pushint 0xF0, bitwise_or -> 0xFF
    // pushint 0xFF, ==, return
    let code: &[u8] = &[
        0x81, 0xFF, 0x01, // pushint 255 (0xFF)
        0x81, 0x0F, // pushint 15  (0x0F)
        0x1a, // bitwise_and -> 0x0F
        0x81, 0xF0, 0x01, // pushint 240 (0xF0)
        0x19, // bitwise_or  -> 0xFF
        0x81, 0xFF, 0x01, // pushint 255
        0x12, // ==
        0x43, // return
    ];
    let result = run_program(3, code).unwrap();
    assert!(
        result,
        "bitwise chain (0xFF & 0x0F) | 0xF0 == 0xFF should pass"
    );
}

#[test]
fn test_bitwise_xor_and_not() {
    // ~(0xFF ^ 0x0F) -> ~(0xF0) -> 0xFFFFFFFFFFFFFF0F
    // But that's big. Let's do something simpler:
    // 5 ^ 3 = 6, then bitwise_not -> ~6 = u64::MAX - 6
    let code: &[u8] = &[
        0x81, 0x05, // pushint 5
        0x81, 0x03, // pushint 3
        0x1b, // bitwise_xor -> 6
        0x1c, // bitwise_not -> u64::MAX - 6
        // Verify: result == u64::MAX - 6 = 18446744073709551609
        // That's awkward to encode. Let's re-xor with ~0 to get 6 back.
        // Actually, let's just do: bitwise_not(bitwise_not(6)) == 6
        0x1c, // bitwise_not -> 6
        0x81, 0x06, // pushint 6
        0x12, // ==
        0x43, // return
    ];
    let result = run_program(3, code).unwrap();
    assert!(result, "~~(5^3) == 6 should pass");
}

// ---------------------------------------------------------------------------
// 12. Big-int byte math: b+ with large numbers, verify result
// ---------------------------------------------------------------------------
#[test]
fn test_big_int_byte_add() {
    // b+ adds two big-endian byte strings as unsigned big integers.
    // 0x00FF + 0x0001 = 0x0100
    let code: &[u8] = &[
        0x80, 0x02, 0x00, 0xFF, // pushbytes [0x00, 0xFF]
        0x80, 0x02, 0x00, 0x01, // pushbytes [0x00, 0x01]
        0xa0, // b+ -> [0x01, 0x00]
        0x80, 0x02, 0x01, 0x00, // pushbytes [0x01, 0x00]
        0x12, // ==
        0x43, // return
    ];
    let result = run_program(4, code).unwrap();
    assert!(result, "b+(0x00FF, 0x0001) == 0x0100 should pass");
}

#[test]
fn test_big_int_byte_mul() {
    // b* : 0x10 * 0x10 = 0x0100
    let code: &[u8] = &[
        0x80, 0x01, 0x10, // pushbytes [0x10]
        0x80, 0x01, 0x10, // pushbytes [0x10]
        0xa3, // b* -> [0x01, 0x00]
        0x80, 0x02, 0x01, 0x00, // pushbytes [0x01, 0x00]
        0x12, // ==
        0x43, // return
    ];
    let result = run_program(4, code).unwrap();
    assert!(result, "b*(0x10, 0x10) == 0x0100 should pass");
}

// ---------------------------------------------------------------------------
// Additional: stores/loads (dynamic scratch access)
// ---------------------------------------------------------------------------
#[test]
fn test_stores_and_loads() {
    // Use stores (dynamic) to write, loads (dynamic) to read back.
    // pushint 5, pushint 99, stores -> scratch[5] = 99
    // pushint 5, loads -> 99
    // pushint 99, ==, return
    let code: &[u8] = &[
        0x81, 0x05, // pushint 5    (index)
        0x81, 0x63, // pushint 99   (value)
        0x3f, // stores       -> scratch[5] = 99
        0x81, 0x05, // pushint 5    (index)
        0x3e, // loads        -> 99
        0x81, 0x63, // pushint 99
        0x12, // ==
        0x43, // return
    ];
    let result = run_program(5, code).unwrap();
    assert!(result, "stores/loads round-trip should pass");
}

// ---------------------------------------------------------------------------
// Additional: scratch space inspection via machine
// ---------------------------------------------------------------------------
#[test]
fn test_scratch_bytes() {
    // Store bytes in scratch, load them back.
    let code: &[u8] = &[
        0x80, 0x03, b'f', b'o', b'o', // pushbytes "foo"
        0x35, 0x0A, // store 10
        0x34, 0x0A, // load 10
        0x80, 0x03, b'f', b'o', b'o', // pushbytes "foo"
        0x12, // ==
        0x43, // return
    ];
    let result = run_program(3, code).unwrap();
    assert!(result, "scratch bytes round-trip should pass");
}

// ---------------------------------------------------------------------------
// Additional: stores out-of-range should error
// ---------------------------------------------------------------------------
#[test]
fn test_stores_out_of_range() {
    let code: &[u8] = &[
        0x81, 0x80, 0x02, // pushint 256 (out of range)
        0x81, 0x01, // pushint 1
        0x3f, // stores
    ];
    let mut raw = vec![5u8];
    raw.extend_from_slice(code);
    let program = parse(&raw).unwrap();
    let mut machine = AvmMachine::new(program, ExecMode::LogicSig, 20_000);
    let result = machine.run(&mut NullContext);
    assert!(result.is_err(), "stores with index 256 should error");
}

// ---------------------------------------------------------------------------
// Additional: pushints with large values
// ---------------------------------------------------------------------------
#[test]
fn test_pushints_large_values() {
    // pushints [1000, 2000], add them, verify 3000
    let code: &[u8] = &[
        0x83, // pushints
        0x02, // count = 2
        0xE8, 0x07, // 1000 (varuint)
        0xD0, 0x0F, // 2000 (varuint)
        0x08, // + -> 3000
        0x81, 0xB8, 0x17, // pushint 3000
        0x12, // ==
        0x43, // return
    ];
    let result = run_program(8, code).unwrap();
    assert!(result, "pushints [1000, 2000] sum should be 3000");
}

// ---------------------------------------------------------------------------
// Additional: verify scratch default is 0
// ---------------------------------------------------------------------------
#[test]
fn test_scratch_default_zero() {
    let code: &[u8] = &[
        0x34, 0xFF, // load 255 (last slot, should be 0)
        0x81, 0x00, // pushint 0
        0x12, // ==
        0x43, // return
    ];
    let result = run_program(3, code).unwrap();
    assert!(result, "scratch default should be Uint64(0)");
}

// ---------------------------------------------------------------------------
// Regression (issue #1255): a bytes-typed stack value -- even a non-nil,
// zero-length one -- in a uint64 arg position must be rejected at runtime,
// exactly like go-algorand's unconditional `opCompat`/`avmType()` gate
// (`data/transactions/logic/eval.go`). algod-rust's assembler would refuse to
// *assemble* this source (its static type tracker rejects `+` after
// `pushbytes ""`), so this test hand-builds raw bytecode -- the same
// technique go-algorand's own `TestWrongStackTypeRuntime`/
// `TestWrongStackTypeRuntime2` (eval_test.go) use to reach the runtime-only
// path, since on-chain programs are raw bytecode, not source.
// ---------------------------------------------------------------------------
#[test]
fn test_plus_rejects_empty_bytes_arg() {
    let code: &[u8] = &[
        0x80, 0x00, // pushbytes "" (empty, non-nil bytes)
        0x81, 0x01, // pushint 1
        0x08, // + (uint64, uint64) -> uint64
    ];
    let result = run_program(3, code);
    let err = result.expect_err("+ with an empty-bytes operand must error, not coerce to 0");
    let msg = err.to_string();
    assert!(
        msg.contains("bytes") || msg.contains("uint64") || msg.contains("type"),
        "expected a type-mismatch error, got: {msg}"
    );
}

// ---------------------------------------------------------------------------
// Port of go-algorand's `TestWrongStackTypeRuntime` (eval_test.go ~line
// 3229): `int 1` leaves a uint64 on the stack, then raw `sha256` (opcode
// 0x01) is appended directly (bypassing the assembler, which would reject
// this statically) -- sha256 requires a bytes argument, so this must error
// at runtime, exactly like the `+`/empty-bytes case above (issue #1255) but
// for the opposite direction (uint64 supplied where bytes is wanted) and a
// crypto opcode rather than an arithmetic one.
// ---------------------------------------------------------------------------
#[test]
fn test_sha256_rejects_uint64_arg() {
    let code: &[u8] = &[
        0x81, 0x01, // pushint 1
        0x01, // sha256 (wants bytes, got uint64)
    ];
    let result = run_program(3, code);
    let err = result.expect_err("sha256 with a uint64 operand must error, not coerce");
    let msg = err.to_string();
    assert!(
        msg.contains("bytes") || msg.contains("uint64") || msg.contains("type"),
        "expected a type-mismatch error, got: {msg}"
    );
}

// ---------------------------------------------------------------------------
// Port of go-algorand's `TestShortProgramTrue` (eval_test.go ~line 3353):
// `intcblock 1; intc 0; intc 0; bnz done; done:` -- the `done:` label sits
// at the very *end* of the program with no instructions after it, so taking
// the branch must land exactly on the end-of-program offset (not
// off-by-one/out-of-range) and execution must then finish via the implicit
// end-of-program acceptance rule (truthy leftover top-of-stack), not error.
// `test_valid_branch_forward` in `validator.rs` covers a related but
// different shape (branch lands just before one trailing instruction, and
// only checks static validation, not execution); this is the specific
// branch-to-true-end-of-program runtime case.
// ---------------------------------------------------------------------------
#[test]
fn test_short_program_true_branch_to_end_of_program() {
    let code: &[u8] = &[
        0x20, 0x01, 0x01, // intcblock [1]
        0x21, 0x00, // intc 0  (push 1)
        0x21, 0x00, // intc 0  (push 1, this is the bnz condition)
        0x40, 0x00, 0x00, // bnz done (offset 0 -> lands exactly at end of program)
    ];
    let result = run_program(2, code);
    let pass = result.expect("branch to end-of-program label must not error");
    assert!(pass, "leftover truthy int on stack must accept");
}

// ---------------------------------------------------------------------------
// Frame-pointer / subroutine coverage (frames_test.go, fpVersion = 8)
// ---------------------------------------------------------------------------

/// Port of go-algorand's `TestFrameAccess` `ijsum` case: a subroutine that
/// uses `frame_bury` to write both its return slot and a loop-local variable
/// across iterations of a backward-branch loop, summing `frame_dig -2..-1`
/// (2..8) into the return slot via repeated `frame_bury 0`/`frame_bury 1`.
/// This is the load-bearing runtime exercise of `frame_bury` actually storing
/// into the frame -- the existing `test_frame_dig` coverage in
/// `bytecode.rs` only checks decode of the immediate, never execution.
#[test]
fn test_frame_bury_loop_accumulator() {
    let source = r#"
        b main
  ijsum:
        proto 2 1
        int 0; int 0            // room for sum and one "local", a loop variable

        frame_dig -2            // first arg
        frame_bury 1            // initialize loop var
   loop:
        frame_dig 1              // loop var
        frame_dig -1            // second arg
        >
        bnz break

        frame_dig 1
        frame_dig 0              // the sum, to be returned
        +
        frame_bury 0

        frame_dig 1
        int 1
        +
        frame_bury 1
        b loop
  break:
        retsub                   // sum is sitting in frame_dig 0, which will end up ToS

  main: int 2
        int 8
        callsub ijsum
        int 35                   // 2+3+4+5+6+7+8
        ==
    "#;
    let result = run_source(8, source).unwrap();
    assert!(result, "frame_bury-accumulated loop sum should equal 35");
}

/// Port of go-algorand's `TestFrameAccesAtStart`: `frame_dig`/`frame_bury`
/// with an empty callstack (no enclosing subroutine at all) must be a
/// runtime error, not a silent garbage read/write -- there's no frame to
/// index into.
#[test]
fn test_frame_dig_empty_callstack_errors() {
    let result = run_source(8, "frame_dig 1");
    assert!(
        result.is_err(),
        "frame_dig with empty callstack must error, got {result:?}"
    );
}

#[test]
fn test_frame_bury_empty_callstack_errors() {
    let result = run_source(8, "int 7\nframe_bury 1");
    assert!(
        result.is_err(),
        "frame_bury with empty callstack must error, got {result:?}"
    );
}

/// Port of go-algorand's `TestDirectDig`: a subroutine can use the ordinary
/// `dig` opcode (not `frame_dig`) to reach its own arguments, as long as the
/// offset accounts for whatever else the subroutine itself has already
/// pushed since entry. This is a distinct code path from `frame_dig` (which
/// is frame-pointer-relative); `dig` inside a subroutine is stack-relative
/// like anywhere else, so this exercises frame arguments being ordinary,
/// reachable stack slots.
#[test]
fn test_direct_dig_reaches_subroutine_args() {
    let source = r#"
        int 3
        int 5
        callsub double_both
        +
        int 16; ==; return
double_both:
        proto 2 2
        dig 1; int 2; *          // dig for first arg
        dig 1; int 2; *          // dig for second
        retsub
    "#;
    let result = run_source(8, source).unwrap();
    assert!(
        result,
        "dig-based subroutine arg access should compute 3*2 + 5*2 == 16"
    );
}

/// Port of go-algorand's `TestVoidSub`: a void (`proto 0 0`) subroutine's
/// locals are always cleared off the stack on `retsub`, regardless of
/// whether the caller cares about a return value -- so a junk local left on
/// the stack inside the sub must not leak into the caller's stack.
#[test]
fn test_void_sub_clears_junk_local() {
    let source = r#"
        b main
     a: proto 0 0
        int 4                    // junk local should get cleared
        retsub
  main: callsub a
        int 1                    // would fail because of two stack items unless 4 cleared
    "#;
    let result = run_source(8, source).unwrap();
    assert!(
        result,
        "void subroutine must clear its junk local before retsub"
    );
}

/// The `TestVoidSub` counterpart: without a `proto` declaration at all, the
/// subroutine has no frame discipline, so a junk local pushed inside it is
/// *not* cleared on `retsub` -- the caller is left with 2 stack items where
/// it expects 1, which must fail (go's variant panics with a stack-height
/// mismatch at the end of the program).
#[test]
fn test_no_proto_sub_does_not_clear_junk_local() {
    let code: &[u8] = &[
        0x42, 0x00, 0x03, // b main (delta +3 -> offset 6)
        // a @ offset 3:
        0x81, 0x04, // int 4 (junk local, no proto to clear it)
        0x89, // retsub
        // main @ offset 6:
        0x88, 0xff, 0xfa, // callsub a (delta -6 -> offset 3)
        0x81, 0x01, // int 1
    ];
    let result = run_program(8, code);
    assert!(
        result.is_err(),
        "without proto, the junk local must NOT be cleared, leaving 2 stack items and failing, got {result:?}"
    );
}

// ---------------------------------------------------------------------------
// Byte-wise bitwise ops and bytes<->uint conversions (eval_test.go, v4)
// ---------------------------------------------------------------------------

/// Port of go-algorand's `TestBytesBits`: `b|`/`b&`/`b^`/`b~` are byte-wise
/// (not word-wise) bitwise operators over the wider of the two operands
/// (`b|`/`b&`/`b^`), and `b~` complements every byte of its single operand
/// in place, including the zero-length case. Only `bzero` had a dedicated
/// Rust test before this; the byte-wise logical ops themselves were untested.
#[test]
fn test_bytes_bits_or_and_xor_not() {
    let cases: &[&str] = &[
        "byte 0x11; byte 0x10; b|; byte 0x11; ==",
        "byte 0x01; byte 0x10; b|; byte 0x11; ==",
        "byte 0x0201; byte 0x10f1; b|; byte 0x12f1; ==",
        "byte 0x0001; byte 0x00f1; b|; byte 0x00f1; ==",
        "byte 0x11; byte 0x10; b&; byte 0x10; ==",
        "byte 0x01; byte 0x10; b&; byte 0x00; ==",
        "byte 0x0201; byte 0x10f1; b&; byte 0x0001; ==",
        "byte 0x01; byte 0x00f1; b&; byte 0x0001; ==",
        "byte 0x11; byte 0x10; b^; byte 0x01; ==",
        "byte 0x01; byte 0x10; b^; byte 0x11; ==",
        "byte 0x0201; byte 0x10f1; b^; byte 0x12f0; ==",
        "byte 0x0001; byte 0xf1; b^; byte 0x00f0; ==",
        "byte 0x0001; b~; byte 0xfffe; ==",
        "byte 0x; b~; byte 0x; ==",
        "byte 0xf001; b~; byte 0x0ffe; ==",
    ];
    for src in cases {
        let result = run_source(4, src).unwrap();
        assert!(result, "expected accept for {src:?}");
    }
}

/// Port of go-algorand's `TestBytesConversions`: `b+` (byte-wise big-endian
/// addition) followed by `btoi` round-trips back through the uint64 domain,
/// including when the operands have mismatched/leading-zero-padded lengths.
/// The existing `bigint_b_add` coverage checked `b+` in isolation; this
/// closes the `b+` -> `btoi` chain go's test actually exercises.
#[test]
fn test_bytes_conversions_b_add_then_btoi() {
    let result = run_source(4, "byte 0x11; byte 0x10; b+; btoi; int 0x21; ==").unwrap();
    assert!(result, "0x11 + 0x10 via b+/btoi should equal 0x21");

    let result = run_source(4, "byte 0x0011; byte 0x10; b+; btoi; int 0x21; ==").unwrap();
    assert!(
        result,
        "leading-zero-padded 0x0011 + 0x10 via b+/btoi should still equal 0x21"
    );
}

// ---------------------------------------------------------------------------
// String literal parsing at runtime (eval_test.go, v1)
// ---------------------------------------------------------------------------

/// Port of go-algorand's `TestStringLiteral`: a quoted string literal must
/// decode to exactly the same bytes as its base64 equivalent -- including a
/// string containing what looks like a `//` comment marker (must not be
/// truncated by the assembler's comment stripping), and the empty string
/// (`byte ""`) must be byte-for-byte equal to the empty byte constant
/// (`byte 0x`), not e.g. a nil/empty-type mismatch. The existing assembler
/// unit tests check literal *parsing* in isolation; this exercises the
/// runtime equality go's test actually asserts.
#[test]
fn test_string_literal_runtime_equality() {
    let result = run_source(1, "byte \"foo bar\"\nbyte b64(Zm9vIGJhcg==)\n==\n").unwrap();
    assert!(
        result,
        "quoted string literal must equal its base64 encoding"
    );

    let result = run_source(
        1,
        "byte \"foo bar // not a comment\"\nbyte b64(Zm9vIGJhciAvLyBub3QgYSBjb21tZW50)\n==\n",
    )
    .unwrap();
    assert!(
        result,
        "a `//` inside a quoted string literal must not be treated as a comment"
    );

    let result = run_source(1, "byte \"\"\nbyte 0x\n==\n").unwrap();
    assert!(
        result,
        "empty string literal must equal the empty byte constant"
    );

    let result = run_source(
        1,
        "byte \"\" // empty string literal\nbyte 0x // empty byte constant\n==\n",
    )
    .unwrap();
    assert!(
        result,
        "empty string literal must equal empty byte constant even with trailing comments"
    );
}

/// TestLoop (eval_test.go#L5011): a backward-branch loop that doubles a
/// value until it exceeds 10 (terminating at 16) must accept, while the
/// same loop shape multiplying by 1 instead of 2 (never terminating) must
/// panic (error) rather than pass or plain-reject, since it runs until the
/// AVM's cost/step budget is exhausted.
#[test]
fn test_loop() {
    let doubling = "int 1; loop: int 2; *; dup; int 10; <; bnz loop; int 16; ==";
    let result = run_source(4, doubling).unwrap();
    assert!(
        result,
        "doubling loop must terminate with 16 and accept, mirroring go's TestLoop"
    );

    let infinite = "int 1; loop:; int 1; *; dup; int 10; <; bnz loop; int 16; ==";
    let err = run_source(4, infinite)
        .expect_err("multiplying by 1 forever must never terminate the loop and must error out");
    // go's testPanics asserts pass==false && err != nil (a genuine panic, not
    // a plain reject) -- here that's the budget/cost-exhaustion error since
    // there's no other termination condition.
    let _ = err;
}

/// TestWideMath (eval_test.go#L924): a composed `mulw`/`addw`/`divmodw`/
/// `load`/`store` algorithm -- multiply two u64s widened, add back a
/// correction term, then divide back out by the first operand and verify
/// the quotient/remainder recover the second operand exactly. Ported
/// verbatim (same TEAL pattern, same four representative operand pairs
/// go's test uses) rather than testing each opcode in isolation.
#[test]
fn test_wide_math() {
    let pattern = |a: u64, b: u64| -> String {
        format!(
            "
int {a}
dup
store 0
int {b}
dup
store 1
mulw
// add one less than the first number
load 0
int 1
-
addw
// stack is now [high word, carry bit, low word]
store 2
+				// combine carry and high
load 2
// now divmodw by the 1st given number (widened)
int 0
load 0
divmodw
// remainder should be one less that first number
load 0; int 1; -;  ==; assert
int 0; ==; assert		// (upper word)
// then the 2nd given number is left (widened)
load 1; ==; assert
int 0; ==; assert
// succeed
int 1
"
        )
    };

    for (a, b) in [
        (1000u64, 8192378u64),
        (1082734200, 8192378),
        (1000, 8129387292378),
        (10278362800, 8192378),
    ] {
        let result = run_source(4, &pattern(a, b))
            .unwrap_or_else(|e| panic!("TestWideMath({a}, {b}) errored: {e:?}"));
        assert!(
            result,
            "TestWideMath({a}, {b}): composed mulw/addw/divmodw algorithm must recover the \
             original operands exactly, matching go"
        );
    }
}

/// TestMulDiv (eval_test.go#L971): a `callsub`/`retsub` subroutine
/// computing `B*C/A` via `mulw`/`dig`/`divmodw`, exercised with both a
/// passing and a deliberately-wrong expected result, plus a
/// large-operand case.
#[test]
fn test_muldiv() {
    let muldiv = "
muldiv:
mulw				// multiply B*C. puts TWO u64s on stack
int 0				// high word of C as a double-word
dig 3				// pull C to TOS
divmodw
pop				// pop unneeded remainder low word
pop                             // pop unneeded remainder high word
swap
int 0
==
assert				// ensure high word of quotient was 0
swap				// bring C to surface
pop				// in order to get rid of it
retsub
";

    let accept1 = format!("int 5; int 8; int 10; callsub muldiv; int 16; ==; return;{muldiv}");
    assert!(
        run_source(4, &accept1).unwrap(),
        "5,8,10 -> muldiv -> 16 must accept, matching go's TestMulDiv"
    );

    let reject = format!("int 5; int 8; int 10; callsub muldiv; int 15; ==; return;{muldiv}");
    assert!(
        !run_source(4, &reject).unwrap(),
        "5,8,10 -> muldiv -> 15 (wrong) must reject, matching go's TestMulDiv"
    );

    let accept2 = format!(
        "int 500000000000; int 80000000000; int 100000000000; callsub muldiv; \
         int 16000000000; ==; return;{muldiv}"
    );
    assert!(
        run_source(4, &accept2).unwrap(),
        "large-operand muldiv case must accept, matching go's TestMulDiv"
    );
}
