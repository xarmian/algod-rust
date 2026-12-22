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
//
// This file contains Rust ports of code from the Go standard library
// (math/big, https://go.dev), Copyright 2009 The Go Authors, licensed under
// the BSD 3-Clause License (https://go.dev/LICENSE).

//! How go's `math/big` reads a number: `Int.UnmarshalJSON` and
//! `Rat.UnmarshalText`, with their errors.

use num_bigint::{BigInt, BigUint, Sign};

/// What a [`scan`] found: the digits' value, their base and how many follow the
/// radix point.
struct Scanned {
    value: BigUint,
    base: u32,
    fraction: i64,
}

/// The bytes not read yet.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.0.first().copied()
    }

    fn next(&mut self) {
        self.0 = &self.0[1..];
    }

    /// go's `scanSign`.
    fn sign(&mut self) -> bool {
        let sign = self.peek().filter(|c| matches!(c, b'+' | b'-'));
        if sign.is_some() {
            self.next();
        }
        sign == Some(b'-')
    }

    /// go's `nat.scan(r, 0, fracOk)`: a number with an optional base prefix,
    /// `_` between its digits, and a radix point if `fraction_ok`.
    fn scan(&mut self, mut fraction_ok: bool) -> Option<Scanned> {
        let mut base = 10;
        let mut octal = false;
        let mut count = 0i64;
        // whether the last character was a digit, and whether a `_` stood
        // elsewhere than after one
        let mut after_digit = false;
        let mut after_separator = false;
        let mut misplaced = false;
        if self.peek() == Some(b'0') {
            self.next();
            after_digit = true;
            count = 1;
            let prefix = match self.peek() {
                Some(b'b' | b'B') => 2,
                Some(b'o' | b'O') => 8,
                Some(b'x' | b'X') => 16,
                _ => 0,
            };
            if prefix != 0 {
                self.next();
                base = prefix;
                count = 0;
            } else if self.peek().is_some() && !fraction_ok {
                base = 8;
                octal = true;
                count = 0;
            }
        }
        let mut digits = Vec::new();
        let mut point = None;
        while let Some(c) = self.peek() {
            match c {
                b'.' if fraction_ok => {
                    fraction_ok = false;
                    misplaced |= after_separator;
                    (after_digit, after_separator) = (false, false);
                    point = Some(count);
                }
                b'_' => {
                    misplaced |= !after_digit;
                    (after_digit, after_separator) = (false, true);
                }
                _ => {
                    let Some(digit) = char::from(c).to_digit(base) else {
                        break;
                    };
                    digits.push(digit as u8);
                    (after_digit, after_separator) = (true, false);
                    count += 1;
                }
            }
            self.next();
        }
        if misplaced || after_separator || (count == 0 && !octal) {
            return None;
        }
        Some(Scanned {
            value: BigUint::from_radix_be(&digits, base).unwrap_or_default(),
            base,
            fraction: point.map_or(0, |point| count - point),
        })
    }

    /// go's `scanExponent(r, true, true)`: the exponent and its base.
    fn exponent(&mut self) -> Option<(i64, u32)> {
        let base = match self.peek() {
            Some(b'e' | b'E') => 10,
            Some(b'p' | b'P') => 2,
            _ => return Some((0, 10)),
        };
        self.next();
        let negative = self.sign();
        let mut digits = String::from(if negative { "-" } else { "" });
        let mut after_digit = false;
        let mut misplaced = false;
        while let Some(c) = self.peek() {
            match c {
                b'0'..=b'9' => digits.push(char::from(c)),
                b'_' => misplaced |= !after_digit,
                _ => break,
            }
            after_digit = c != b'_';
            self.next();
        }
        if misplaced || !after_digit {
            return None;
        }
        Some((digits.parse().ok()?, base))
    }
}

fn unread(text: &[u8], go_type: &str) -> String {
    format!(
        "math/big: cannot unmarshal {} into a *big.{go_type}",
        algo_avm::assembler::go_quote_bytes(text)
    )
}

/// go's `Int.UnmarshalJSON`.
pub(crate) fn int(text: &[u8]) -> Result<BigInt, String> {
    if text == b"null" {
        return Ok(BigInt::ZERO);
    }
    signed_int(text).ok_or_else(|| unread(text, "Int"))
}

/// go's `Int.SetString(s, 0)`.
fn signed_int(text: &[u8]) -> Option<BigInt> {
    let mut r = Reader(text);
    let sign = if r.sign() { Sign::Minus } else { Sign::Plus };
    let scanned = r.scan(false).filter(|_| r.0.is_empty())?;
    Some(BigInt::from_biguint(sign, scanned.value))
}

/// A fraction.
pub(crate) struct Rat {
    num: BigInt,
    denom: BigInt,
}

impl Rat {
    /// The fraction times `by`, if that is an integer.
    pub(crate) fn scaled(self, by: BigInt) -> Option<BigInt> {
        let num = self.num * by;
        (&num % &self.denom == BigInt::ZERO).then(|| num / self.denom)
    }
}

/// go's `Rat.UnmarshalText`.
pub(crate) fn rat(text: &[u8]) -> Result<Rat, String> {
    rat_of(text).ok_or_else(|| unread(text, "Rat"))
}

/// go's `Rat.SetString`.
fn rat_of(text: &[u8]) -> Option<Rat> {
    if let Some(slash) = text.iter().position(|c| *c == b'/') {
        let num = signed_int(&text[..slash])?;
        let mut r = Reader(&text[slash + 1..]);
        let denom = r.scan(false).filter(|_| r.0.is_empty())?.value;
        return (denom != BigUint::ZERO).then(|| Rat {
            num,
            denom: denom.into(),
        });
    }

    let mut r = Reader(text);
    let sign = if r.sign() { Sign::Minus } else { Sign::Plus };
    let mantissa = r.scan(true)?;
    let (exponent, exponent_base) = r.exponent()?;
    if !r.0.is_empty() {
        return None;
    }
    let mut num = BigInt::from_biguint(sign, mantissa.value);
    let mut denom = BigInt::from(1);
    if num == BigInt::ZERO {
        return Some(Rat { num, denom });
    }
    // Both parts are powers of 2 and of 5 (a power of 10 is one of each).
    let (mut exp2, mut exp5) = match mantissa.base {
        10 => (-mantissa.fraction, -mantissa.fraction),
        base => (-mantissa.fraction * i64::from(base.ilog2()), 0),
    };
    exp2 = exp2.wrapping_add(exponent);
    if exponent_base == 10 {
        exp5 = exp5.wrapping_add(exponent);
    }
    if exp5.unsigned_abs() > 1_000_000 || exp2.unsigned_abs() > 10_000_000 {
        return None;
    }
    let pow5 = BigInt::from(5).pow(exp5.unsigned_abs() as u32);
    if exp5 < 0 {
        denom = pow5;
    } else {
        num *= pow5;
    }
    if exp2 < 0 {
        denom <<= exp2.unsigned_abs();
    } else {
        num <<= exp2.unsigned_abs();
    }
    Some(Rat { num, denom })
}
