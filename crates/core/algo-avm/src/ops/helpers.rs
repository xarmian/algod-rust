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

//! Shared helper functions used across opcode modules.

use algo_error::AlgoError;
use algo_types::TealValue;

use crate::bytecode::{Immediates, Instruction};
use crate::machine::AvmValue;

/// An evaluation error with go's text.
pub(crate) fn avm_err(msg: impl Into<String>) -> AlgoError {
    AlgoError::Avm {
        message: msg.into(),
    }
}

/// Convert a [`TealValue`] (external state representation) to an [`AvmValue`]
/// (stack representation).
pub fn teal_to_avm(tv: TealValue) -> AvmValue {
    match tv {
        TealValue::Uint(v) => AvmValue::Uint64(v),
        TealValue::Bytes(b) => AvmValue::Bytes(b),
    }
}

/// Convert an [`AvmValue`] (stack representation) to a [`TealValue`]
/// (external state representation).
pub fn avm_to_teal(av: AvmValue) -> TealValue {
    match av {
        AvmValue::Uint64(v) => TealValue::Uint(v),
        AvmValue::Bytes(b) => TealValue::Bytes(b),
    }
}

/// Take the immediates of an instruction apart. `bytecode::parse` picks the
/// shape by opcode, so another shape is a bug in the opcode table.
macro_rules! immediates {
    ($instruction:expr, $shape:pat => $value:expr) => {
        match &$instruction.immediates {
            $shape => $value,
            other => {
                let message = format!("unexpected immediates {other:?}");
                return Err($crate::ops::helpers::avm_err(message));
            }
        }
    };
}
pub(crate) use immediates;

/// The single Uint8 immediate of an instruction.
pub fn get_uint8(instruction: &Instruction) -> Result<u8, AlgoError> {
    Ok(immediates!(instruction, Immediates::Uint8(v) => *v))
}

/// The Uint8Pair immediate of an instruction.
pub fn get_uint8_pair(instruction: &Instruction) -> Result<(u8, u8), AlgoError> {
    Ok(immediates!(instruction, Immediates::Uint8Pair(a, b) => (*a, *b)))
}

/// The Uint8Triple immediate of an instruction.
pub fn get_uint8_triple(instruction: &Instruction) -> Result<(u8, u8, u8), AlgoError> {
    Ok(immediates!(instruction, Immediates::Uint8Triple(a, b, c) => (*a, *b, *c)))
}

/// Build raw program bytes from version + code (test helper).
#[cfg(test)]
pub fn prog(version: u8, code: &[u8]) -> Vec<u8> {
    let mut p = vec![version];
    p.extend_from_slice(code);
    p
}

/// `a < b` for two big-endian unsigned integers of any lengths (leading zero
/// bytes ignored). Used for field-modulus range checks without building
/// num-bigint values (issue #1876).
pub(crate) fn be_lt(a: &[u8], b: &[u8]) -> bool {
    let a = &a[a.iter().position(|&x| x != 0).unwrap_or(a.len())..];
    let b = &b[b.iter().position(|&x| x != 0).unwrap_or(b.len())..];
    a.len() < b.len() || (a.len() == b.len() && a < b)
}

#[cfg(test)]
mod be_lt_tests {
    use super::be_lt;

    #[test]
    fn be_lt_ignores_leading_zeros() {
        assert!(be_lt(&[0, 0, 5], &[6]));
        assert!(!be_lt(&[6], &[0, 0, 5]));
        assert!(!be_lt(&[0, 5], &[5]));
        assert!(be_lt(&[], &[1]));
        assert!(!be_lt(&[], &[0]));
        assert!(be_lt(&[0xff], &[1, 0]));
    }

    #[test]
    fn be_lt_is_strict() {
        assert!(!be_lt(&[7, 7], &[7, 7]));
        assert!(be_lt(&[7, 6], &[7, 7]));
    }
}
