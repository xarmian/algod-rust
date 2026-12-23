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

//! Box name encoding parser matching go-algorand's `apps.NewAppCallBytes`.
//!
//! Parses goal-style box name encodings of the form `encoding:value`:
//!
//! - `str:hello` — raw bytes of "hello"
//! - `int:42` — 8-byte big-endian encoding of 42
//! - `addr:AAAA...` — 32-byte decoded Algorand address
//! - `b64:AQID` — base64-decoded bytes
//! - `b32:MFRGG...` — base32-decoded bytes (RFC 4648, standard alphabet, with padding)
//! - `abi:uint64:42` — ABI-encoded value based on type descriptor
//!
//! Reference: `github.com/algorand/avm-abi/apps/parsing.go`

use algo_types::raw_text::go_lossy;
use algo_types::{go_base32, go_base64, go_strconv};

use crate::abi;

/// go's `NewAppCallBytes(arg)` and `Raw()`: the bytes of a value written as
/// `encoding:value`, or go's error text.
pub fn parse_box_name(arg: &[u8]) -> Result<Vec<u8>, String> {
    let Some((encoding, value)) = split_colon(arg) else {
        return Err(
            "all arguments and box names should be of the form 'encoding:value'".to_string(),
        );
    };
    let text = go_lossy(value);
    match encoding {
        b"str" | b"string" => Ok(value.to_vec()),
        b"int" | b"integer" => go_strconv::parse_uint(value, 64)
            .map(|n| n.to_be_bytes().to_vec())
            .map_err(|e| format!("Could not parse uint64 from string ({text}): {e}")),
        b"addr" | b"address" => abi::address_from_string(&text)
            .map(|a| a.to_vec())
            .map_err(|e| {
                format!("Could not unmarshal checksummed address from string ({text}): {e}")
            }),
        b"b32" | b"base32" | b"byte base32" => go_base32::decode(value, true).map_err(|at| {
            format!(
                "Could not decode base32-encoded string ({text}): \
                 illegal base32 data at input byte {at}"
            )
        }),
        b"b64" | b"base64" | b"byte base64" => go_base64::decode(value).map_err(|at| {
            format!(
                "Could not decode base64-encoded string ({text}): \
                 illegal base64 data at input byte {at}"
            )
        }),
        b"abi" => {
            let Some((kind, value)) = split_colon(value) else {
                return Err(format!(
                    "Could not decode abi string ({text}): \
                     should split abi-type and abi-value with colon"
                ));
            };
            let (kind, value) = (go_lossy(kind), go_lossy(value));
            let abi_type = abi::type_of(&kind)
                .map_err(|e| format!("Could not decode abi type string ({kind}): {e}"))?;
            let value = abi::unmarshal_from_json(&abi_type, &value)
                .map_err(|e| format!("Could not decode abi value string ({value}): {e} "))?;
            abi::encode(&value)
        }
        _ => Err(format!("Unknown encoding: {}", go_lossy(encoding))),
    }
}

fn split_colon(text: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = text.iter().position(|&c| c == b':')?;
    Some((&text[..at], &text[at + 1..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_str_encoding() {
        let result = parse_box_name(b"str:hello").unwrap();
        assert_eq!(result, b"hello");
    }

    #[test]
    fn test_string_encoding() {
        let result = parse_box_name(b"string:world").unwrap();
        assert_eq!(result, b"world");
    }

    #[test]
    fn test_str_empty() {
        let result = parse_box_name(b"str:").unwrap();
        assert_eq!(result, b"");
    }

    #[test]
    fn test_str_with_colon() {
        // "str:hello:world" should parse as encoding=str, value=hello:world
        let result = parse_box_name(b"str:hello:world").unwrap();
        assert_eq!(result, b"hello:world");
    }

    #[test]
    fn test_int_encoding() {
        let result = parse_box_name(b"int:3").unwrap();
        assert_eq!(result, vec![0, 0, 0, 0, 0, 0, 0, 3]);
    }

    #[test]
    fn test_int_zero() {
        let result = parse_box_name(b"int:0").unwrap();
        assert_eq!(result, vec![0, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn test_int_max() {
        let result = parse_box_name(b"int:18446744073709551615").unwrap();
        assert_eq!(result, vec![0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    }

    #[test]
    fn test_int_invalid() {
        assert!(parse_box_name(b"int:abc").is_err());
        assert!(parse_box_name(b"int:-1").is_err());
    }

    #[test]
    fn test_addr_encoding() {
        // Zero address
        let result =
            parse_box_name(b"addr:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ")
                .unwrap();
        assert_eq!(result, vec![0u8; 32]);
    }

    #[test]
    fn test_addr_invalid() {
        assert!(parse_box_name(b"addr:INVALID").is_err());
    }

    #[test]
    fn test_b64_encoding() {
        let result = parse_box_name(b"b64:AQID").unwrap();
        assert_eq!(result, vec![1, 2, 3]);
    }

    #[test]
    fn test_b64_empty() {
        let result = parse_box_name(b"b64:").unwrap();
        assert_eq!(result, Vec::<u8>::new());
    }

    #[test]
    fn test_b64_invalid() {
        assert!(parse_box_name(b"b64:!!!").is_err());
    }

    #[test]
    fn test_b32_encoding() {
        // "MFRA====" in base32 standard with padding decodes to [0x61, 0x62]
        // which is "ab"
        let result = parse_box_name(b"b32:MFRA====").unwrap();
        assert_eq!(result, b"ab");
    }

    #[test]
    fn test_unknown_encoding() {
        assert!(parse_box_name(b"unknown:value").is_err());
    }

    #[test]
    fn test_no_colon() {
        assert!(parse_box_name(b"noencoding").is_err());
    }

    #[test]
    fn test_abi_uint64() {
        // Format: abi:uint64:42 — type without parens, matching Go's TypeOf
        let result = parse_box_name(b"abi:uint64:42").unwrap();
        assert_eq!(result, vec![0, 0, 0, 0, 0, 0, 0, 42]);
    }

    #[test]
    fn test_abi_uint8() {
        let result = parse_box_name(b"abi:uint8:255").unwrap();
        assert_eq!(result, vec![255]);
    }

    #[test]
    fn test_abi_uint16() {
        let result = parse_box_name(b"abi:uint16:256").unwrap();
        assert_eq!(result, vec![1, 0]);
    }

    #[test]
    fn test_abi_bool_true() {
        // ABI bool encodes as 0x80 for true (matching Go)
        let result = parse_box_name(b"abi:bool:true").unwrap();
        assert_eq!(result, vec![0x80]);
    }

    #[test]
    fn test_abi_bool_false() {
        // ABI bool encodes as 0x00 for false (matching Go)
        let result = parse_box_name(b"abi:bool:false").unwrap();
        assert_eq!(result, vec![0x00]);
    }

    #[test]
    fn test_abi_invalid_type() {
        assert!(parse_box_name(b"abi:uint7:42").is_err());
        assert!(parse_box_name(b"abi:uint0:42").is_err());
    }

    #[test]
    fn test_abi_no_colon() {
        // Missing the second colon separating type from value
        assert!(parse_box_name(b"abi:uint64").is_err());
    }

    #[test]
    fn test_abi_overflow() {
        assert!(parse_box_name(b"abi:uint8:256").is_err());
    }

    #[test]
    fn test_abi_overflowing_static_type_rejected() {
        // FIND-ba9c86e5-03 (#2057): must be a clean error, not a panic/alloc.
        let name = "abi:uint64[65535][65535][65535][65535][65535]:[]";
        assert!(parse_box_name(name.as_bytes()).is_err());
        assert!(parse_box_name(b"abi:(uint8[65535][65535][65535][65535],uint8[65535][65535][65535][65535],uint8[65535][65535][65535][65535],uint8[65535][65535][65535][65535],uint8[65535][65535][65535][65535],uint8[65535][65535][65535][65535],uint8[65535][65535][65535][65535],uint8[65535][65535][65535][65535],string):[]").is_err());
    }

    #[test]
    fn test_abi_tuple() {
        // Tuple type: (uint8,uint16) with JSON array value [1,256]
        let result = parse_box_name(b"abi:(uint8,uint16):[1,256]").unwrap();
        assert_eq!(result, vec![1, 1, 0]);
    }

    #[test]
    fn test_abi_string() {
        let result = parse_box_name(b"abi:string:\"hello\"").unwrap();
        assert_eq!(result, vec![0, 5, b'h', b'e', b'l', b'l', b'o']);
    }

    #[test]
    fn test_abi_dynamic_array() {
        let result = parse_box_name(b"abi:uint8[]:[1,2,3]").unwrap();
        assert_eq!(result, vec![0, 3, 1, 2, 3]);
    }
}
