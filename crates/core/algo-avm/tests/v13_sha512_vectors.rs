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

//! Byte-exact parity tests for the `sha512` opcode (0x87, TEAL v13).
//!
//! Consumes vectors captured from go-algorand's underlying `crypto/sha512`
//! primitive (the same one `data/transactions/logic/crypto.go:128` calls into)
//! and runs the opcode on them, with a pre-pushed stack; the
//! end-to-end v13 program path is covered by `v13_gating_matrix.rs`.

use algo_avm::context::NullContext;
use algo_avm::machine::ExecMode;
use algo_avm::{parse, AvmMachine, AvmValue};

/// A machine about to run the opcode, the only one of the program.
fn new_machine(budget: i64) -> AvmMachine {
    let program = parse(&[13, 0x87]).expect("parses");
    AvmMachine::new(program, ExecMode::LogicSig, budget)
}

#[derive(serde::Deserialize)]
struct Vector {
    name: String,
    input_hex: String,
    output_hex: String,
}

fn load_vectors() -> Vec<Vector> {
    let data = include_str!("fixtures/v13/sha512/vectors.json");
    serde_json::from_str(data).expect("vectors.json must deserialize")
}

#[test]
fn sha512_parity_all_fixture_vectors() {
    let vectors = load_vectors();
    assert!(
        vectors.len() >= 20,
        "expected >= 20 fixture vectors, got {}",
        vectors.len()
    );

    for v in &vectors {
        let input = hex::decode(&v.input_hex).expect("input_hex decodes");
        let expected = hex::decode(&v.output_hex).expect("output_hex decodes");
        assert_eq!(expected.len(), 64, "SHA-512 output must be 64 bytes");

        // Budget large enough for the largest vector (~1MB → ~16.8M cost).
        let mut machine = new_machine(32_000_000);
        machine.push(AvmValue::Bytes(input)).expect("push input");

        machine
            .step(&mut NullContext)
            .unwrap_or_else(|e| panic!("op_sha512 failed on vector {}: {e}", v.name));

        let top = machine.pop_bytes().expect("pop result");
        assert_eq!(top, expected, "sha512 output mismatch on vector {}", v.name);
    }
}

#[test]
fn sha512_costs_15_plus_2_per_32_byte_chunk() {
    // cost = baseCost + chunkCost * DivCeil(len, chunkSize)
    //      = 15 + 2 * DivCeil(len, 32)
    //
    // Matches go-algorand opcodes.go:705 `costByLength(15, 2, 32, 0)` (the
    // corrected, non-reversed argument order fixed by go-algorand PR #6695
    // "AVM: Fix reversed costs arguments" / commit e4b8e0eac, first released
    // in v5.0.0-beta but applying unconditionally to every LogicSigVersion
    // that carries sha512). Values below are pinned exactly to
    // go-algorand's `TestHashCosts` (data/transactions/logic/crypto_test.go).
    let starting_budget = 10_000i64;

    // size 0 -> 15
    let mut machine = new_machine(starting_budget);
    machine.push(AvmValue::Bytes(vec![])).unwrap();
    machine.step(&mut NullContext).unwrap();
    assert_eq!(
        starting_budget - machine.budget,
        15,
        "size-0 cost must be 15"
    );

    // size 1 -> 17
    let mut machine = new_machine(starting_budget);
    machine.push(AvmValue::Bytes(vec![0xaa])).unwrap();
    machine.step(&mut NullContext).unwrap();
    assert_eq!(
        starting_budget - machine.budget,
        17,
        "size-1 cost must be 17"
    );

    // size 64 -> 19
    let mut machine = new_machine(starting_budget);
    machine.push(AvmValue::Bytes(vec![0xaa; 64])).unwrap();
    machine.step(&mut NullContext).unwrap();
    assert_eq!(
        starting_budget - machine.budget,
        19,
        "size-64 cost must be 19"
    );

    // size 1000 -> 79
    let mut machine = new_machine(starting_budget);
    machine.push(AvmValue::Bytes(vec![0xaa; 1000])).unwrap();
    machine.step(&mut NullContext).unwrap();
    assert_eq!(
        starting_budget - machine.budget,
        79,
        "size-1000 cost must be 79"
    );
}

#[test]
fn sha512_budget_exhaustion_is_an_error() {
    // Budget less than the base cost of 15: must error.
    let mut machine = new_machine(10);
    machine.push(AvmValue::Bytes(vec![])).unwrap();
    assert!(machine.step(&mut NullContext).is_err());
}
