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

//! go's `strconv`: the numbers of a request, with go's error texts.

use crate::go_url::go_quote_bytes;

fn fail<T>(func: &str, text: &[u8], why: &str) -> Result<T, String> {
    Err(format!(
        "strconv.{func}: parsing {}: {why}",
        go_quote_bytes(text)
    ))
}

const SYNTAX: &str = "invalid syntax";
const RANGE: &str = "value out of range";

/// The digits, or go's reason.
fn digits(text: &[u8], bits: u32) -> Result<u64, &'static str> {
    if text.is_empty() {
        return Err(SYNTAX);
    }
    let mut n = 0u64;
    for c in text {
        if !c.is_ascii_digit() {
            return Err(SYNTAX);
        }
        let next = n
            .checked_mul(10)
            .and_then(|n| n.checked_add(u64::from(c - b'0')))
            // go stops at the digit that is too much
            .filter(|&n| n <= u64::MAX >> (64 - bits));
        n = next.ok_or(RANGE)?;
    }
    Ok(n)
}

/// `strconv.ParseUint(text, 10, bits)`.
///
/// # Errors
///
/// The text of go's `NumError`.
pub fn parse_uint(text: &[u8], bits: u32) -> Result<u64, String> {
    digits(text, bits).or_else(|why| fail("ParseUint", text, why))
}

/// `strconv.ParseInt(text, 10, 64)`.
///
/// # Errors
///
/// The text of go's `NumError`.
pub fn parse_int(text: &[u8]) -> Result<i64, String> {
    let (negative, number) = match text {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] => (false, rest),
        _ => (false, text),
    };
    let magnitude = digits(number, 64).or_else(|why| fail("ParseInt", text, why))?;
    let value = if negative {
        0i64.checked_sub_unsigned(magnitude)
    } else {
        i64::try_from(magnitude).ok()
    };
    value.map_or_else(|| fail("ParseInt", text, RANGE), Ok)
}

/// `strconv.ParseBool(text)`.
///
/// # Errors
///
/// The text of go's `NumError`.
pub fn parse_bool(text: &[u8]) -> Result<bool, String> {
    match text {
        b"1" | b"t" | b"T" | b"TRUE" | b"true" | b"True" => Ok(true),
        b"0" | b"f" | b"F" | b"FALSE" | b"false" | b"False" => Ok(false),
        _ => fail("ParseBool", text, SYNTAX),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `strconv/atoi_test.go`'s edges for base 10.
    #[test]
    fn parses_signed_numbers_as_go_does() {
        assert_eq!(parse_int(b"-9223372036854775808"), Ok(i64::MIN));
        assert_eq!(parse_int(b"9223372036854775807"), Ok(i64::MAX));
        assert_eq!(parse_int(b"+0"), Ok(0));
        let err = |s: &str| parse_int(s.as_bytes()).unwrap_err();
        for s in ["9223372036854775808", "-9223372036854775809"] {
            let want = format!("strconv.ParseInt: parsing \"{s}\": value out of range");
            assert_eq!(err(s), want);
        }
        for s in ["", "-", "+", "--1", "1_0", "0x1"] {
            let want = format!("strconv.ParseInt: parsing \"{s}\": invalid syntax");
            assert_eq!(err(s), want);
        }
    }
}
