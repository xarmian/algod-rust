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

//! go's `byteImmArgs` (`data/transactions/logic/eval.go`) at run time. An app
//! program is checked when it is put on chain, not when it is called, so one
//! accepted under an older protocol meets these checks as it runs.

use algo_avm::{run_approval_program, AvmContext, GroupBudget};

struct Protocol(u64);

impl AvmContext for Protocol {
    fn consensus_logic_sig_version(&self) -> Option<u64> {
        Some(self.0)
    }
}

/// The failure of `program` under a protocol of `logic_sig_version`, if any.
fn failure(program: &[u8], logic_sig_version: u64) -> Option<String> {
    let mut budget = GroupBudget::new(1);
    match run_approval_program(program, &mut Protocol(logic_sig_version), &mut budget) {
        Ok(result) => result.error.map(|e| e.to_string()),
        Err(e) => Some(e.to_string()),
    }
}

/// `<op> <one constant of 4097 bytes>; int 1`, as version 12.
fn oversized(opcode: u8) -> Vec<u8> {
    let mut program = vec![12, opcode, 1, 0x81, 0x20];
    program.extend(std::iter::repeat_n(0u8, 4097));
    program.extend([0x81, 1]);
    program
}

#[test]
fn an_oversized_constant_fails_the_run_from_logic_sig_version_13() {
    for (opcode, name) in [(0x26, "bytecblock"), (0x82, "pushbytess")] {
        let program = oversized(opcode);
        let error = failure(&program, 13).expect("refused");
        let want = format!("{name} arg 0 is too big (4097 bytes, limit 4096)");
        assert!(error.contains(&want), "{error}");
        // Before version 13 the size is not checked here.
        let before = failure(&program, 12).unwrap_or_default();
        assert!(!before.contains("is too big"), "{before}");
    }
}

#[test]
fn an_empty_last_constant_at_the_end_fails_before_logic_sig_version_13() {
    for opcode in [0x26, 0x82] {
        let program = [8, opcode, 1, 0];
        let error = failure(&program, 12).expect("refused");
        assert!(
            error.contains("const bytes list ran past end of program"),
            "{error}"
        );
        let later = failure(&program, 13).unwrap_or_default();
        assert!(!later.contains("ran past end"), "{later}");
    }
}
