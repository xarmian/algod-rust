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

//! ARC-4 ABI type system: recursive type parser, JSON unmarshaling, and
//! binary encoding/decoding matching go-algorand's `avm-abi/abi` package
//! (not vendored into the `../go-algorand` pin — go-algorand's own `goal`
//! CLI depends on it as an external Go module, so this crate is built
//! directly from the [ARC-4 specification](https://arc.algorand.foundation/ARCs/arc-0004)
//! and cross-checked against `goal`/AVM-observable behavior, e.g. the
//! `method` pseudo-op's selector computation in
//! `crates/core/algo-avm/src/assembler.rs`).
//!
//! Parses ABI type strings like `"uint64"`, `"bool"`, `"(uint64,address)"`,
//! `"uint64[3]"`, `"uint64[]"`, and `"(uint64,(bool,address))"` into a
//! structured [`AbiType`] enum. Supports encoding/decoding values to/from
//! ABI binary format, parsing JSON values into [`AbiValue`] for encoding,
//! and computing ARC-4 method selectors ([`method_selector`]) and
//! signatures ([`Method`]) for `goal app call`/`goal app method`.
//!
//! Originally extracted from `algo-rest-api`'s box-name ABI-encoding helper
//! (`crates/node/algo-rest-api/src/box_name.rs`), which re-exports this
//! crate's public API rather than duplicating it, so `goal-rust`'s ABI CLI
//! subcommand (issue #888) shares one implementation with the REST API's
//! box-name ABI parsing instead of maintaining a second copy.
//!
//! Reference: `github.com/algorand/avm-abi/abi/type.go`, `encode.go`, `json.go`

mod go_big;

use std::fmt;

use algo_avm::go_json::{json_array_items, json_uint, json_unquote, json_value};
use algo_types::raw_text;
use base64::Engine as _;
use num_bigint::{BigInt, BigUint};
use sha2::{Digest, Sha512_256};

// ---------------------------------------------------------------------------
// ABI Type Enum
// ---------------------------------------------------------------------------

/// Represents an ABI type as defined by the Algorand ABI specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AbiType {
    /// Unsigned integer with bit size in `[8, 512]`, must be a multiple of 8.
    Uint(u16),
    /// Unsigned fixed-point decimal: `ufixed<N>x<M>` with bit size N and precision M.
    Ufixed(u16, u8),
    /// Boolean value.
    Bool,
    /// Single byte (alias for uint8 in encoding, but distinct type).
    Byte,
    /// 32-byte Algorand address.
    Address,
    /// Variable-length byte string (dynamic).
    String,
    /// Static-length array: element type + length.
    ArrayStatic(Box<AbiType>, usize),
    /// Dynamic-length array: element type.
    ArrayDynamic(Box<AbiType>),
    /// Tuple: ordered list of types.
    Tuple(Vec<AbiType>),
}

impl fmt::Display for AbiType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AbiType::Uint(n) => write!(f, "uint{n}"),
            AbiType::Ufixed(n, m) => write!(f, "ufixed{n}x{m}"),
            AbiType::Bool => write!(f, "bool"),
            AbiType::Byte => write!(f, "byte"),
            AbiType::Address => write!(f, "address"),
            AbiType::String => write!(f, "string"),
            AbiType::ArrayStatic(elem, len) => write!(f, "{elem}[{len}]"),
            AbiType::ArrayDynamic(elem) => write!(f, "{elem}[]"),
            AbiType::Tuple(types) => {
                write!(f, "(")?;
                for (i, t) in types.iter().enumerate() {
                    if i > 0 {
                        write!(f, ",")?;
                    }
                    write!(f, "{t}")?;
                }
                write!(f, ")")
            }
        }
    }
}

impl AbiType {
    /// Returns `true` if this type is dynamically sized per the ABI spec.
    ///
    /// Dynamic types are: `String`, `ArrayDynamic`, and any `Tuple` or
    /// `ArrayStatic` that contains a dynamic child type.
    pub fn is_dynamic(&self) -> bool {
        match self {
            AbiType::ArrayDynamic(_) | AbiType::String => true,
            AbiType::ArrayStatic(elem, _) => elem.is_dynamic(),
            AbiType::Tuple(children) => children.iter().any(|c| c.is_dynamic()),
            _ => false,
        }
    }

    /// Returns the byte length for static types, or `None` for dynamic types.
    ///
    /// For tuples, consecutive bool fields are packed into bytes (matching Go).
    ///
    /// Arithmetic is checked: a static type whose encoded size overflows
    /// `usize` also yields `None` (never wraps or panics). [`type_of`]
    /// rejects such types, so `None` for a non-dynamic type only arises from
    /// hand-built `AbiType` values.
    pub fn byte_len(&self) -> Option<usize> {
        if self.is_dynamic() {
            None
        } else {
            self.head_len()
        }
    }

    /// Bytes this type contributes to an enclosing head: the full encoded
    /// size for static types, 2 (the offset) for dynamic ones. For a dynamic
    /// type itself this is the size of its own head. `None` on overflow.
    pub fn head_len(&self) -> Option<usize> {
        match self {
            AbiType::Uint(n) | AbiType::Ufixed(n, _) => Some(*n as usize / 8),
            AbiType::Bool => Some(1),
            AbiType::Byte => Some(1),
            AbiType::Address => Some(32),
            AbiType::String | AbiType::ArrayDynamic(_) => Some(2),
            AbiType::ArrayStatic(elem, len) => {
                if **elem == AbiType::Bool {
                    // Bool arrays are bit-packed.
                    Some((*len).div_ceil(8))
                } else {
                    elem.child_head_len()?.checked_mul(*len)
                }
            }
            AbiType::Tuple(children) => {
                let mut size = 0usize;
                let mut i = 0;
                while i < children.len() {
                    if children[i] == AbiType::Bool {
                        // Count consecutive bools and pack them.
                        let mut bool_count = 0;
                        while i + bool_count < children.len()
                            && children[i + bool_count] == AbiType::Bool
                        {
                            bool_count += 1;
                        }
                        size = size.checked_add(bool_count.div_ceil(8))?;
                        i += bool_count;
                    } else {
                        size = size.checked_add(children[i].child_head_len()?)?;
                        i += 1;
                    }
                }
                Some(size)
            }
        }
    }

    fn child_head_len(&self) -> Option<usize> {
        if self.is_dynamic() {
            Some(2)
        } else {
            self.head_len()
        }
    }
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

/// Maximum nesting depth for ABI type parsing, to prevent stack overflow from
/// deeply nested types (e.g. `(((((...))))` or `uint8[][][]...[]`).
const MAX_ABI_DEPTH: usize = 64;

/// Parse an ABI type string into an [`AbiType`].
///
/// Handles all types supported by go-algorand's `abi.TypeOf`:
/// - Basic types: `uint<N>`, `ufixed<N>x<M>`, `bool`, `byte`, `address`, `string`
/// - Static arrays: `<type>[<N>]`
/// - Dynamic arrays: `<type>[]`
/// - Tuples: `(<type>,<type>,...)`
///
/// # Errors
///
/// Returns an error string if the input is malformed or exceeds the maximum
/// nesting depth of 64.
pub fn type_of(s: &str) -> Result<AbiType, String> {
    type_of_inner(s, 0)
}

/// Inner recursive parser with depth tracking.
fn type_of_inner(s: &str, depth: usize) -> Result<AbiType, String> {
    if depth > MAX_ABI_DEPTH {
        return Err(format!(
            "ABI type nesting depth exceeds maximum of {MAX_ABI_DEPTH}"
        ));
    }

    // Dynamic array: ends with "[]"
    if let Some(inner) = s.strip_suffix("[]") {
        let elem = type_of_inner(inner, depth + 1)?;
        return Ok(AbiType::ArrayDynamic(Box::new(elem)));
    }

    // Static array: ends with "[<N>]"
    if s.ends_with(']') {
        return parse_static_array(s, depth);
    }

    // uint<N>
    if let Some(rest) = s.strip_prefix("uint") {
        let bits = parse_u16(rest).map_err(|_| format!("ill formed uint type: \"{s}\""))?;
        if !(8..=512).contains(&bits) || !bits.is_multiple_of(8) {
            return Err(format!("unsupported uint type bitSize: {bits}"));
        }
        return Ok(AbiType::Uint(bits));
    }

    // byte (must be checked before "bool" since "byte" doesn't start with "bool")
    if s == "byte" {
        return Ok(AbiType::Byte);
    }

    // ufixed<N>x<M>
    if let Some(rest) = s.strip_prefix("ufixed") {
        return parse_ufixed(rest, s);
    }

    // bool
    if s == "bool" {
        return Ok(AbiType::Bool);
    }

    // address
    if s == "address" {
        return Ok(AbiType::Address);
    }

    // string
    if s == "string" {
        return Ok(AbiType::String);
    }

    // Tuple: starts with '(' and ends with ')'
    if s.len() >= 2 && s.starts_with('(') && s.ends_with(')') {
        let inner = &s[1..s.len() - 1];
        let parts = parse_tuple_content(inner)?;
        let mut types = Vec::with_capacity(parts.len());
        for part in &parts {
            types.push(type_of_inner(part, depth + 1)?);
        }
        if types.len() >= u16::MAX as usize {
            return Err("tuple type child type number larger than maximum uint16 error".into());
        }
        return check_static_size(AbiType::Tuple(types));
    }

    Err(format!("cannot convert the string \"{s}\" to an ABI type"))
}

/// go's `strconv.ParseUint(s, 10, 16)`.
fn parse_u16(s: &str) -> Result<u16, String> {
    let fail = |reason| Err(format!("strconv.ParseUint: parsing \"{s}\": {reason}"));
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return fail("invalid syntax");
    }
    s.parse().or_else(|_| fail("value out of range"))
}

/// A number without leading zeros: `[1-9][0-9]*`.
fn is_positive(s: &str) -> bool {
    !s.starts_with('0') && !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// go's `^([a-z\d\[\](),]+)\[(0|[1-9][\d]*)]$`: the element type and the length.
fn parse_static_array(s: &str, depth: usize) -> Result<AbiType, String> {
    let (elem, len) = s
        .strip_suffix(']')
        .and_then(|s| s.rsplit_once('['))
        .filter(|(elem, len)| {
            let of_a_type =
                |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"[](),".contains(&b);
            !elem.is_empty() && elem.bytes().all(of_a_type) && (*len == "0" || is_positive(len))
        })
        .ok_or_else(|| format!("static array ill formated: \"{s}\""))?;
    let len = usize::from(parse_u16(len)?);
    let elem = type_of_inner(elem, depth + 1)?;
    check_static_size(AbiType::ArrayStatic(Box::new(elem), len))
}

/// Reject a static type whose encoded size overflows `usize` (FIND-ba9c86e5-03,
/// #2057). go-algorand's `int` byteLen wraps silently here; no such type can
/// be encoded, so refusing it at parse time changes no valid behaviour.
// DIVERGENCE DIV-003: type_of rejects ABI types whose head size overflows usize
fn check_static_size(t: AbiType) -> Result<AbiType, String> {
    if t.head_len().is_none() {
        return Err("ABI type is too large to encode: head size overflows".into());
    }
    Ok(t)
}

/// go's `^ufixed([1-9][\d]*)x([1-9][\d]*)$`, after its `ufixed`.
fn parse_ufixed(rest: &str, original: &str) -> Result<AbiType, String> {
    let (bits, precision) = rest
        .split_once('x')
        .filter(|(bits, precision)| is_positive(bits) && is_positive(precision))
        .ok_or_else(|| format!("ill formed ufixed type: \"{original}\""))?;
    let bits = parse_u16(bits)?;
    let precision = parse_u16(precision)?;
    if !(8..=512).contains(&bits) || !bits.is_multiple_of(8) {
        return Err(format!("unsupported ufixed type bitSize: {bits}"));
    }
    match u8::try_from(precision) {
        Ok(p @ 1..=160) => Ok(AbiType::Ufixed(bits, p)),
        _ => Err(format!("unsupported ufixed type precision: {precision}")),
    }
}

/// go's `parseTupleContent`: the elements of a tuple's text. go cuts the
/// parenthesized elements out, splits the rest at the commas and puts them back
/// where nothing is left between two commas, so what stands before such an
/// element is all it keeps of it (`x(a),b` is `x` and `b`).
fn parse_tuple_content(s: &str) -> Result<Vec<&str>, String> {
    if s.is_empty() {
        return Ok(Vec::new());
    }
    if s.starts_with(',') || s.ends_with(',') {
        return Err("parsing error: tuple content should not start or end with comma".into());
    }
    if s.contains(",,") {
        return Err("no consecutive commas".into());
    }

    let unpaired = || format!("unpaired parentheses: {s}");
    let bytes = s.as_bytes();
    let mut segments: Vec<(usize, usize)> = Vec::new();
    let mut open = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => open.push(i),
            b')' => {
                let left = open.pop().ok_or_else(unpaired)?;
                if open.is_empty() {
                    // an array of tuples: up to the next comma
                    let end = bytes[i..].iter().position(|b| *b == b',');
                    i = end.map_or(bytes.len(), |n| i + n);
                    segments.push((left, i));
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    if !open.is_empty() {
        return Err(unpaired());
    }

    let mut result = Vec::new();
    let mut cut = segments.iter();
    let mut start = 0;
    let mut next = segments.iter().peekable();
    while start <= s.len() {
        // the element's text up to a cut segment or a comma
        let comma = s[start..].find(',').map_or(s.len(), |n| start + n);
        let (text, end) = match next.peek() {
            Some((left, right)) if *left < comma => {
                next.next();
                (&s[start..*left], *right)
            }
            _ => (&s[start..comma], comma),
        };
        result.push(if text.is_empty() {
            let (left, right) = cut.next().ok_or_else(unpaired)?;
            &s[*left..*right]
        } else {
            text
        });
        start = end + 1;
    }
    Ok(result)
}

// ---------------------------------------------------------------------------
// ABI Value Enum
// ---------------------------------------------------------------------------

/// Represents a parsed ABI value ready for binary encoding.
#[derive(Debug, Clone, PartialEq)]
pub enum AbiValue {
    /// Unsigned integer: value + bit size.
    Uint(BigUint, u16),
    /// Unsigned fixed-point: value + bit size + precision.
    Ufixed(BigUint, u16, u8),
    /// Boolean value.
    Bool(bool),
    /// Single byte.
    Byte(u8),
    /// 32-byte Algorand address.
    Address([u8; 32]),
    /// Variable-length UTF-8 string as bytes.
    String(Vec<u8>),
    /// Static-length array: elements + element type.
    ArrayStatic(Vec<AbiValue>, AbiType),
    /// Dynamic-length array: elements + element type.
    ArrayDynamic(Vec<AbiValue>, AbiType),
    /// Tuple: ordered values.
    Tuple(Vec<AbiValue>),
}

// ---------------------------------------------------------------------------
// JSON Unmarshaling
// ---------------------------------------------------------------------------

/// go's `Type.UnmarshalFromJSON`.
pub fn unmarshal_from_json(abi_type: &AbiType, json_str: &str) -> Result<AbiValue, String> {
    from_json(abi_type, &raw_text::decode(json_str))
}

fn from_json(abi_type: &AbiType, json: &[u8]) -> Result<AbiValue, String> {
    let cast = |what: &str, e: String| {
        format!(
            "cannot cast JSON encoded ({}) to {what}: {e}",
            raw_text::encode(json)
        )
    };
    match abi_type {
        AbiType::Uint(bits) => {
            let num = go_big::int(json).map_err(|e| cast("uint", e))?;
            Ok(AbiValue::Uint(to_uint(num, *bits)?, *bits))
        }
        AbiType::Ufixed(bits, precision) => {
            let rat = go_big::rat(json).map_err(|e| cast("ufixed", e))?;
            let num = rat
                .scaled(BigInt::from(10u32).pow(u32::from(*precision)))
                .ok_or_else(|| cast("ufixed", "precision out of range".to_string()))?;
            Ok(AbiValue::Ufixed(to_uint(num, *bits)?, *bits, *precision))
        }
        AbiType::Bool => match json_value(json).map_err(|e| cast("bool", e))? {
            ("bool", token) => Ok(AbiValue::Bool(token == b"true")),
            ("null", _) => Ok(AbiValue::Bool(false)),
            (kind, _) => Err(cast("bool", cannot_unmarshal(kind, "bool"))),
        },
        AbiType::Byte => json_value(json)
            .and_then(|value| json_byte(value, "Go value"))
            .map(AbiValue::Byte)
            .map_err(|e| format!("cannot cast JSON encoded to byte: {e}")),
        AbiType::Address => {
            let text = match json_value(json).map_err(|e| cast("address string", e))? {
                ("string", token) => json_unquote(token),
                ("null", _) => Vec::new(),
                (kind, _) => return Err(cast("address string", cannot_unmarshal(kind, "string"))),
            };
            address_from_string(&raw_text::encode(&text)).map(AbiValue::Address)
        }
        AbiType::ArrayStatic(elem, len) => {
            let values = if **elem == AbiType::Byte && json.first() == Some(&b'"') {
                let bytes = json_bytes(json).map_err(|e| cast("bytes", e))?;
                if bytes.len() != *len {
                    return Err(format!(
                        "length of slice {} != type specific length {len}",
                        bytes.len()
                    ));
                }
                bytes.into_iter().map(AbiValue::Byte).collect()
            } else {
                let items = json_items(json).map_err(|e| cast("array", e))?;
                if items.len() != *len {
                    return Err("JSON array element number != ABI array elem number".to_string());
                }
                items
                    .into_iter()
                    .map(|item| from_json(elem, item))
                    .collect::<Result<_, _>>()?
            };
            Ok(AbiValue::ArrayStatic(values, (**elem).clone()))
        }
        AbiType::ArrayDynamic(elem) => {
            let values = if **elem == AbiType::Byte && json.first() == Some(&b'"') {
                let bytes = json_bytes(json).map_err(|e| cast("bytes", e))?;
                bytes.into_iter().map(AbiValue::Byte).collect()
            } else {
                json_items(json)
                    .map_err(|e| cast("array", e))?
                    .into_iter()
                    .map(|item| from_json(elem, item))
                    .collect::<Result<_, _>>()?
            };
            Ok(AbiValue::ArrayDynamic(values, (**elem).clone()))
        }
        AbiType::String => match json.first() {
            Some(b'"') => json_value(json)
                .map(|(_, token)| AbiValue::String(json_unquote(token)))
                .map_err(|e| cast("string", e)),
            Some(b'[') => json_bytes(json)
                .map(AbiValue::String)
                .map_err(|e| cast("string", e)),
            _ => Err(format!(
                "cannot cast JSON encoded ({}) to string",
                raw_text::encode(json)
            )),
        },
        AbiType::Tuple(types) => {
            let items = json_items(json).map_err(|e| cast("array for tuple", e))?;
            if items.len() != types.len() {
                return Err("JSON array element number != ABI tuple elem number".to_string());
            }
            types
                .iter()
                .zip(items)
                .map(|(ty, item)| from_json(ty, item))
                .collect::<Result<_, _>>()
                .map(AbiValue::Tuple)
        }
    }
}

fn cannot_unmarshal(kind: &str, go_type: &str) -> String {
    cannot_unmarshal_into(kind, "Go value", go_type)
}

fn cannot_unmarshal_into(kind: &str, place: &str, go_type: &str) -> String {
    format!("json: cannot unmarshal {kind} into {place} of type {go_type}")
}

/// A value `json.Unmarshal` reads into a `byte`.
fn json_byte((kind, token): (&str, &[u8]), place: &str) -> Result<u8, String> {
    match kind {
        "null" => Ok(0),
        "number" => json_uint(token)
            .and_then(|n| u8::try_from(n).ok())
            .ok_or_else(|| {
                let number = format!("number {}", String::from_utf8_lossy(token));
                cannot_unmarshal_into(&number, place, "uint8")
            }),
        _ => Err(cannot_unmarshal_into(kind, place, "uint8")),
    }
}

/// `json.Unmarshal` into a `[]byte`: base64 or an array of numbers.
fn json_bytes(json: &[u8]) -> Result<Vec<u8>, String> {
    let (kind, token) = json_value(json)?;
    if kind == "string" {
        return algo_codec::go_codec_json::go_base64_decode(&json_unquote(token)).map_err(|at| {
            let error = cannot_unmarshal(kind, "[]uint8");
            format!("{error}: illegal base64 data at input byte {at}")
        });
    }
    json_array_items(token)
        .into_iter()
        .enumerate()
        .map(|(i, item)| json_value(item).and_then(|value| json_byte(value, &format!(".{i}"))))
        .collect()
}

/// `json.Unmarshal` into a `[]json.RawMessage`.
fn json_items(json: &[u8]) -> Result<Vec<&[u8]>, String> {
    match json_value(json)? {
        ("array", token) => Ok(json_array_items(token)),
        ("null", _) => Ok(Vec::new()),
        (kind, _) => Err(cannot_unmarshal(kind, "[]jsontext.Value")),
    }
}

/// go's `castBigIntToNearestPrimitive`.
fn to_uint(num: BigInt, bits: u16) -> Result<BigUint, String> {
    if num.bits() > u64::from(bits) {
        return Err(format!(
            "cast big int to nearest primitive failure: {num} >= 2^{bits}"
        ));
    }
    num.to_biguint()
        .ok_or_else(|| format!("cannot cast big int to near primitive: {num} < 0"))
}

/// go's `address.FromString` (`avm-abi/address`): unpadded base32 of the 32
/// byte address and its 4 byte checksum (the last 4 bytes of SHA-512/256).
pub fn address_from_string(s: &str) -> Result<[u8; 32], String> {
    let cast =
        |detail: String| format!("cannot cast encoded address string ({s}) to address: {detail}");
    let decoded = algo_avm::assembler::go_base32_decode_string(s, false)
        .map_err(|e| cast(format!("base32 decode error: {e}")))?;
    if decoded.len() != 36 {
        return Err(cast(
            "decoded byte length should equal 36 with address and checksum".to_string(),
        ));
    }
    let mut addr = [0u8; 32];
    addr.copy_from_slice(&decoded[..32]);
    let hash = Sha512_256::digest(addr);
    let checksum = &hash[28..32];
    if checksum != &decoded[32..] {
        let show = |b: &[u8]| {
            let numbers: Vec<_> = b.iter().map(u8::to_string).collect();
            format!("[{}]", numbers.join(" "))
        };
        return Err(cast(format!(
            "decoded checksum mismatch, {} != {}",
            show(checksum),
            show(&decoded[32..])
        )));
    }
    Ok(addr)
}

// ---------------------------------------------------------------------------
// ABI Encoding
// ---------------------------------------------------------------------------

/// ABI-encode a value to bytes.
///
/// This mirrors go-algorand's `Type.Encode`.
pub fn encode(value: &AbiValue) -> Result<Vec<u8>, String> {
    match value {
        AbiValue::Uint(num, bits) => encode_uint(num, *bits),
        AbiValue::Ufixed(num, bits, _) => encode_uint(num, *bits),
        AbiValue::Bool(b) => {
            if *b {
                Ok(vec![0x80])
            } else {
                Ok(vec![0x00])
            }
        }
        AbiValue::Byte(b) => Ok(vec![*b]),
        AbiValue::Address(addr) => Ok(addr.to_vec()),
        AbiValue::String(bytes) => {
            check_length(bytes.len())?;
            let mut result = Vec::with_capacity(2 + bytes.len());
            result.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            result.extend_from_slice(bytes);
            Ok(result)
        }
        AbiValue::ArrayStatic(values, elem_type) => encode_array_as_tuple(values, elem_type),
        AbiValue::ArrayDynamic(values, elem_type) => {
            let mut result = Vec::new();
            result.extend_from_slice(&(values.len() as u16).to_be_bytes());
            let tuple_bytes = encode_array_as_tuple(values, elem_type)?;
            result.extend_from_slice(&tuple_bytes);
            Ok(result)
        }
        AbiValue::Tuple(values) => encode_tuple_values(values),
    }
}

/// go encodes an array as a tuple of as many types (`MakeTupleType`).
fn check_length(len: usize) -> Result<(), String> {
    if len >= usize::from(u16::MAX) {
        return Err("tuple type child type number larger than maximum uint16 error".into());
    }
    Ok(())
}

/// Encode a BigUint as a big-endian byte array, zero-padded to `bits/8` bytes.
fn encode_uint(num: &BigUint, bits: u16) -> Result<Vec<u8>, String> {
    let byte_len = bits as usize / 8;
    let raw = num.to_bytes_be();
    if raw.len() > byte_len {
        return Err(format!(
            "input value bit size {} > abi type bit size {bits}",
            num.bits()
        ));
    }
    let mut result = vec![0u8; byte_len];
    let start = byte_len - raw.len();
    result[start..].copy_from_slice(&raw);
    Ok(result)
}

/// Encode an array (static or dynamic body) as a tuple of homogeneous elements.
fn encode_array_as_tuple(values: &[AbiValue], elem_type: &AbiType) -> Result<Vec<u8>, String> {
    check_length(values.len())?;
    // Build child types list (all the same elem_type)
    let child_types: Vec<AbiType> = vec![elem_type.clone(); values.len()];
    encode_tuple_with_types(values, &child_types)
}

/// Encode tuple values with their corresponding types.
///
/// Implements Go's head/tail encoding with bool packing for consecutive bools.
fn encode_tuple_values(values: &[AbiValue]) -> Result<Vec<u8>, String> {
    // Infer child types from values
    let child_types: Vec<AbiType> = values.iter().map(infer_type).collect();
    encode_tuple_with_types(values, &child_types)
}

/// Core tuple encoding: head/tail layout with bool packing.
fn encode_tuple_with_types(
    values: &[AbiValue],
    child_types: &[AbiType],
) -> Result<Vec<u8>, String> {
    if values.len() != child_types.len() {
        return Err("cannot encode abi tuple: value slice length != child type number".into());
    }

    let n = values.len();
    let mut heads: Vec<Vec<u8>> = vec![Vec::new(); n];
    let mut tails: Vec<Vec<u8>> = vec![Vec::new(); n];
    let mut is_dynamic: Vec<bool> = vec![false; n];

    let mut i = 0;
    while i < n {
        if child_types[i].is_dynamic() {
            // Dynamic: placeholder 2-byte offset in head, encoded value in tail
            heads[i] = vec![0x00, 0x00];
            is_dynamic[i] = true;
            tails[i] = encode(&values[i])?;
            i += 1;
        } else if child_types[i] == AbiType::Bool {
            // Count consecutive bools from position i looking backward
            let before = find_bool_lr(child_types, i, -1);
            // Count consecutive bools from position i looking forward
            let mut after = find_bool_lr(child_types, i, 1);

            if !before.is_multiple_of(8) {
                return Err(
                    "cannot encode abi tuple: expected before has number of bool mod 8 == 0".into(),
                );
            }
            if after > 7 {
                after = 7;
            }

            // Pack up to 8 consecutive bools into a single byte
            let mut compressed: u8 = 0;
            for j in 0..=after {
                if let AbiValue::Bool(true) = &values[i + j] {
                    compressed |= 1 << (7 - j);
                }
            }
            heads[i] = vec![compressed];
            // Skip the bools we just packed
            i += after + 1;
        } else {
            heads[i] = encode(&values[i])?;
            i += 1;
        }
    }

    // Calculate total head length
    let head_length: usize = heads.iter().map(|h| h.len()).sum();

    // Fill in dynamic offsets
    let mut tail_curr_length: usize = 0;
    for i in 0..n {
        if is_dynamic[i] {
            let head_value = head_length + tail_curr_length;
            if head_value >= (1 << 16) {
                return Err("cannot encode abi tuple: encode length exceeds uint16 maximum".into());
            }
            heads[i] = (head_value as u16).to_be_bytes().to_vec();
        }
        tail_curr_length += tails[i].len();
    }

    // Concatenate heads + tails
    let mut result = Vec::with_capacity(head_length + tail_curr_length);
    for head in &heads {
        result.extend_from_slice(head);
    }
    for tail in &tails {
        result.extend_from_slice(tail);
    }
    Ok(result)
}

/// Port of Go's `findBoolLR`: count consecutive bool types in a direction from index.
///
/// `delta` is -1 (look left/before) or 1 (look right/after).
/// Returns the count of consecutive bools found (not including start if going backward,
/// or not including start if going forward — matching Go semantics).
fn find_bool_lr(type_list: &[AbiType], index: usize, delta: i32) -> usize {
    let mut until: usize = 0;
    loop {
        let curr = index as i64 + delta as i64 * until as i64;
        if curr < 0 || curr >= type_list.len() as i64 {
            break;
        }
        let curr = curr as usize;
        if type_list[curr] == AbiType::Bool {
            let can_continue =
                (delta > 0 && curr != type_list.len() - 1) || (delta < 0 && curr > 0);
            if can_continue {
                until += 1;
            } else {
                break;
            }
        } else {
            debug_assert!(until > 0, "find_bool_lr: non-bool at starting index");
            until = until.saturating_sub(1);
            break;
        }
    }
    until
}

/// Infer the AbiType from an AbiValue.
fn infer_type(value: &AbiValue) -> AbiType {
    match value {
        AbiValue::Uint(_, bits) => AbiType::Uint(*bits),
        AbiValue::Ufixed(_, bits, prec) => AbiType::Ufixed(*bits, *prec),
        AbiValue::Bool(_) => AbiType::Bool,
        AbiValue::Byte(_) => AbiType::Byte,
        AbiValue::Address(_) => AbiType::Address,
        AbiValue::String(_) => AbiType::String,
        AbiValue::ArrayStatic(elems, elem_type) => {
            AbiType::ArrayStatic(Box::new(elem_type.clone()), elems.len())
        }
        AbiValue::ArrayDynamic(_, elem_type) => AbiType::ArrayDynamic(Box::new(elem_type.clone())),
        AbiValue::Tuple(values) => AbiType::Tuple(values.iter().map(infer_type).collect()),
    }
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Parse an ABI type string and a JSON value string, then ABI-encode to bytes.
///
/// Combines [`type_of`] + [`unmarshal_from_json`] + [`encode`].
pub fn parse_and_encode_abi(type_str: &str, value_str: &str) -> Result<Vec<u8>, String> {
    let abi_type = type_of(type_str)?;
    let abi_value = unmarshal_from_json(&abi_type, value_str)?;
    encode(&abi_value)
}

// ---------------------------------------------------------------------------
// ABI Decoding
// ---------------------------------------------------------------------------

/// go's `Type.Decode`. Where go reads past the end of the value and panics,
/// or picks up what its buffer holds there, the value is too short.
pub fn decode(abi_type: &AbiType, data: &[u8]) -> Result<AbiValue, String> {
    decode_inner(abi_type, data, &mut { MAX_ZERO_SIZE_ELEMS })
}

/// Total number of zero-byte array elements one [`decode`] call may expand:
/// elements that occupy no bytes (`()`, `uint8[0]`, nesting thereof) are the
/// only ones the input's length does not bound.
// DIVERGENCE DIV-003: cap on zero-size ABI array element expansion in decode
const MAX_ZERO_SIZE_ELEMS: usize = 1 << 20;

fn decode_inner(abi_type: &AbiType, data: &[u8], budget: &mut usize) -> Result<AbiValue, String> {
    let uint = |bits: u16| {
        let len = usize::from(bits) / 8;
        if data.len() != len {
            return Err(format!(
                "uint/ufixed decode: expected byte length {len}, but got byte length {}",
                data.len()
            ));
        }
        Ok(BigUint::from_bytes_be(data))
    };
    match abi_type {
        AbiType::Uint(bits) => Ok(AbiValue::Uint(uint(*bits)?, *bits)),
        AbiType::Ufixed(bits, precision) => Ok(AbiValue::Ufixed(uint(*bits)?, *bits, *precision)),
        AbiType::Bool => match data {
            [0x00] => Ok(AbiValue::Bool(false)),
            [0x80] => Ok(AbiValue::Bool(true)),
            [_] => Err("single boolean encoded byte should be of form 0x80 or 0x00".into()),
            _ => Err("boolean byte should be length 1 byte".into()),
        },
        AbiType::Byte => match data {
            [b] => Ok(AbiValue::Byte(*b)),
            _ => Err("byte should be length 1".into()),
        },
        AbiType::Address => data
            .try_into()
            .map(AbiValue::Address)
            .map_err(|_| "address should be length 32".into()),
        AbiType::String => {
            let (len, text) = data.split_first_chunk().ok_or("string format corrupted")?;
            if text.len() != usize::from(u16::from_be_bytes(*len)) {
                return Err("string representation in byte: length not matching".into());
            }
            Ok(AbiValue::String(text.to_vec()))
        }
        AbiType::ArrayStatic(elem, len) => {
            check_length(*len)?;
            let values = decode_tuple(&vec![&**elem; *len], data, budget)?;
            Ok(AbiValue::ArrayStatic(values, (**elem).clone()))
        }
        AbiType::ArrayDynamic(elem) => {
            let (len, items) = data
                .split_first_chunk()
                .ok_or("dynamic array format corrupted")?;
            let len = usize::from(u16::from_be_bytes(*len));
            check_length(len)?;
            let values = decode_tuple(&vec![&**elem; len], items, budget)?;
            Ok(AbiValue::ArrayDynamic(values, (**elem).clone()))
        }
        AbiType::Tuple(types) => {
            decode_tuple(&types.iter().collect::<Vec<_>>(), data, budget).map(AbiValue::Tuple)
        }
    }
}

/// go's `decodeTuple`: a value for each of `types`.
fn decode_tuple(
    types: &[&AbiType],
    data: &[u8],
    budget: &mut usize,
) -> Result<Vec<AbiValue>, String> {
    const TOO_SHORT: &str = "input byte not enough to decode";
    const TOO_MANY: &str = "too many zero-size ABI array elements";
    /// The encoding of one value.
    enum Part {
        Bool(bool),
        Bytes(usize, usize),
        /// From this offset to the next dynamic value's.
        Dynamic(usize),
    }

    let mut parts = Vec::with_capacity(types.len());
    let mut pos = 0;
    while parts.len() < types.len() {
        let ty = types[parts.len()];
        if ty.is_dynamic() {
            let offset = data
                .get(pos..pos + 2)
                .ok_or("ill formed tuple dynamic typed value encoding")?;
            parts.push(Part::Dynamic(usize::from(u16::from_be_bytes([
                offset[0], offset[1],
            ]))));
            pos += 2;
        } else if *ty == AbiType::Bool {
            let byte = *data.get(pos).ok_or(TOO_SHORT)?;
            let bools = types[parts.len()..]
                .iter()
                .take(8)
                .take_while(|t| ***t == AbiType::Bool)
                .count();
            parts.extend((0..bools).map(|bit| Part::Bool(byte & (0x80 >> bit) != 0)));
            pos += 1;
        } else {
            let end = ty
                .byte_len()
                .and_then(|len| pos.checked_add(len))
                .filter(|end| *end <= data.len())
                .ok_or(TOO_SHORT)?;
            if end == pos {
                *budget = budget.checked_sub(1).ok_or(TOO_MANY)?;
            }
            parts.push(Part::Bytes(pos, end));
            pos = end;
        }
        if parts.len() < types.len() && pos >= data.len() {
            return Err(TOO_SHORT.into());
        }
    }

    let offsets: Vec<usize> = parts
        .iter()
        .filter_map(|part| match part {
            Part::Dynamic(offset) => Some(*offset),
            _ => None,
        })
        .chain([data.len()])
        .collect();
    if offsets.len() == 1 && pos < data.len() {
        return Err("input byte not fully consumed".into());
    }
    if offsets.windows(2).any(|w| w[0] > w[1]) {
        return Err("dynamic segment should display a [l, r] space with l <= r".into());
    }

    let mut ends = offsets.iter().skip(1);
    types
        .iter()
        .zip(parts)
        .map(|(ty, part)| match part {
            Part::Bool(b) => Ok(AbiValue::Bool(b)),
            Part::Bytes(start, end) => decode_inner(ty, &data[start..end], budget),
            Part::Dynamic(start) => {
                let end = ends.next().copied().unwrap_or(data.len());
                decode_inner(ty, &data[start..end], budget)
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// JSON display
// ---------------------------------------------------------------------------

/// go's `Type.MarshalToJSON`.
pub fn value_to_json_string(value: &AbiValue) -> String {
    match value {
        AbiValue::Uint(n, _) => n.to_string(),
        AbiValue::Ufixed(n, _, precision) => {
            let precision = usize::from(*precision);
            let digits = format!("{n:0>width$}", n = n.to_string(), width = precision + 1);
            let (int, frac) = digits.split_at(digits.len() - precision);
            format!("{int}.{frac}")
        }
        AbiValue::Bool(b) => b.to_string(),
        AbiValue::Byte(b) => b.to_string(),
        AbiValue::Address(addr) => {
            json_string(algo_types::Address(*addr).to_algorand_string().as_bytes())
        }
        AbiValue::String(bytes) => json_string(bytes),
        AbiValue::ArrayStatic(values, AbiType::Byte)
        | AbiValue::ArrayDynamic(values, AbiType::Byte) => {
            let bytes: Vec<u8> = values
                .iter()
                .filter_map(|v| match v {
                    AbiValue::Byte(b) => Some(*b),
                    _ => None,
                })
                .collect();
            json_string(
                base64::engine::general_purpose::STANDARD
                    .encode(bytes)
                    .as_bytes(),
            )
        }
        AbiValue::ArrayStatic(values, _)
        | AbiValue::ArrayDynamic(values, _)
        | AbiValue::Tuple(values) => {
            let items: Vec<_> = values.iter().map(value_to_json_string).collect();
            format!("[{}]", items.join(","))
        }
    }
}

/// `json.Marshal` of a string.
fn json_string(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::from("\"");
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '"' | '\\' => out.extend(['\\', c]),
                '\u{8}' => out.push_str("\\b"),
                '\u{c}' => out.push_str("\\f"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\0'..='\u{1f}' | '<' | '>' | '&' | '\u{2028}' | '\u{2029}' => {
                    let _ = write!(out, "\\u{:04x}", u32::from(c));
                }
                c => out.push(c),
            }
        }
        out.extend(chunk.invalid().iter().map(|_| char::REPLACEMENT_CHARACTER));
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// Methods
// ---------------------------------------------------------------------------

/// The most arguments of an application call ARC-4 uses, the method's selector
/// included.
const MAX_APP_ARGS: usize = 16;

/// go's `parseMethodArgJSONtoByteSlice` (`cmd/goal/application.go`): the
/// application arguments of a method's arguments, each a type and a JSON value.
/// Of more than 15 the ones from the 15th on share the last application
/// argument, as a tuple.
pub fn encode_method_args(args: &[(String, String)]) -> Result<Vec<Vec<u8>>, String> {
    let args = args
        .iter()
        .map(|(ty, json)| Ok((type_of(ty)?, json.as_str())))
        .collect::<Result<Vec<_>, String>>()?;
    let alone = if args.len() > MAX_APP_ARGS - 1 {
        MAX_APP_ARGS - 2
    } else {
        args.len()
    };
    let (alone, tuple) = args.split_at(alone);
    // go puts the values of the tuple into a JSON array and reads them back
    let tuple = tuple
        .iter()
        .map(|(ty, json)| Ok((ty, compact_json(&raw_text::decode(json))?)))
        .collect::<Result<Vec<_>, String>>()?;
    let mut encoded = alone
        .iter()
        .map(|(ty, json)| encode(&unmarshal_from_json(ty, json)?))
        .collect::<Result<Vec<_>, String>>()?;
    if !tuple.is_empty() {
        let values = tuple
            .iter()
            .map(|(ty, json)| from_json(ty, json))
            .collect::<Result<_, _>>()?;
        encoded.push(encode(&AbiValue::Tuple(values))?);
    }
    Ok(encoded)
}

/// `json.Marshal` of a `json.RawMessage`: the value without white space and
/// with the characters escaped that mean something to HTML.
fn compact_json(json: &[u8]) -> Result<Vec<u8>, String> {
    let (_, value) = json_value(json)
        .map_err(|e| format!("json: error calling MarshalJSON for type json.RawMessage: {e}"))?;
    let mut out = Vec::with_capacity(value.len());
    let mut in_string = false;
    let mut escaped = false;
    for &b in value {
        match b {
            b' ' | b'\t' | b'\r' | b'\n' if !in_string => continue,
            b'<' | b'>' | b'&' => out.extend_from_slice(format!("\\u{b:04x}").as_bytes()),
            _ => out.push(b),
        }
        if b == b'"' && !escaped {
            in_string = !in_string;
        }
        escaped = b == b'\\' && !escaped;
    }
    Ok(out)
}

/// go's `abi.ParseMethodSignature`: the name, the types of the arguments and
/// the return type, none of them looked at.
pub fn parse_method_signature(sig: &str) -> Result<(&str, Vec<&str>, &str), String> {
    let start = match sig.find('(') {
        None => return Err(format!("No parenthesis in method signature: \"{sig}\"")),
        Some(0) => return Err(format!("Method signature has no name: \"{sig}\"")),
        Some(start) => start,
    };
    let unpaired = || format!("Unpaired parenthesis in method signature: \"{sig}\"");
    let mut depth = 0;
    let mut end = None;
    for (i, c) in sig.char_indices() {
        match c {
            '(' => depth += 1,
            ')' if depth == 0 => return Err(unpaired()),
            ')' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(i);
                    break;
                }
            }
            _ => {}
        }
    }
    let end = end.ok_or_else(unpaired)?;
    let args = parse_tuple_content(&sig[start + 1..end])?;
    Ok((&sig[..start], args, &sig[end + 1..]))
}

/// go's `abi.IsTransactionType`: a method argument that is a transaction before
/// the call in its group.
pub fn is_transaction_type(s: &str) -> bool {
    matches!(
        s,
        "txn" | "pay" | "keyreg" | "acfg" | "axfer" | "afrz" | "appl"
    )
}

/// go's `abi.IsReferenceType`: a method argument that is an index into the
/// call's accounts, assets or applications.
pub fn is_reference_type(s: &str) -> bool {
    matches!(s, "account" | "asset" | "application")
}

/// Compute the ARC-4 method selector for a signature string: the first 4
/// bytes of `SHA512/256(signature)`.
pub fn method_selector(signature: &str) -> [u8; 4] {
    let hash = Sha512_256::digest(signature.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- Basic types ---

    #[test]
    fn test_uint_types() {
        assert_eq!(type_of("uint8").unwrap(), AbiType::Uint(8));
        assert_eq!(type_of("uint64").unwrap(), AbiType::Uint(64));
        assert_eq!(type_of("uint256").unwrap(), AbiType::Uint(256));
        assert_eq!(type_of("uint512").unwrap(), AbiType::Uint(512));
    }

    #[test]
    fn test_uint_invalid() {
        assert!(type_of("uint7").is_err());
        assert!(type_of("uint0").is_err());
        assert!(type_of("uint520").is_err());
        assert!(type_of("uint").is_err());
        assert!(type_of("uint-8").is_err());
    }

    #[test]
    fn test_ufixed_types() {
        assert_eq!(type_of("ufixed64x10").unwrap(), AbiType::Ufixed(64, 10));
        assert_eq!(type_of("ufixed8x1").unwrap(), AbiType::Ufixed(8, 1));
        assert_eq!(type_of("ufixed512x160").unwrap(), AbiType::Ufixed(512, 160));
    }

    #[test]
    fn test_ufixed_invalid() {
        assert!(type_of("ufixed7x10").is_err()); // bad bit size
        assert!(type_of("ufixed64x0").is_err()); // precision too low
        assert!(type_of("ufixed64x161").is_err()); // precision too high
        assert!(type_of("ufixed").is_err()); // missing params
        assert!(type_of("ufixed64").is_err()); // missing precision
    }

    #[test]
    fn test_bool() {
        assert_eq!(type_of("bool").unwrap(), AbiType::Bool);
    }

    #[test]
    fn test_byte() {
        assert_eq!(type_of("byte").unwrap(), AbiType::Byte);
    }

    #[test]
    fn test_address() {
        assert_eq!(type_of("address").unwrap(), AbiType::Address);
    }

    #[test]
    fn test_string() {
        assert_eq!(type_of("string").unwrap(), AbiType::String);
    }

    // --- Arrays ---

    #[test]
    fn test_static_array() {
        assert_eq!(
            type_of("uint64[3]").unwrap(),
            AbiType::ArrayStatic(Box::new(AbiType::Uint(64)), 3)
        );
        assert_eq!(
            type_of("bool[8]").unwrap(),
            AbiType::ArrayStatic(Box::new(AbiType::Bool), 8)
        );
        assert_eq!(
            type_of("address[0]").unwrap(),
            AbiType::ArrayStatic(Box::new(AbiType::Address), 0)
        );
    }

    #[test]
    fn test_dynamic_array() {
        assert_eq!(
            type_of("uint64[]").unwrap(),
            AbiType::ArrayDynamic(Box::new(AbiType::Uint(64)))
        );
        assert_eq!(
            type_of("bool[]").unwrap(),
            AbiType::ArrayDynamic(Box::new(AbiType::Bool))
        );
    }

    #[test]
    fn test_nested_array() {
        // uint64[3][]
        assert_eq!(
            type_of("uint64[3][]").unwrap(),
            AbiType::ArrayDynamic(Box::new(AbiType::ArrayStatic(
                Box::new(AbiType::Uint(64)),
                3
            )))
        );
        // uint64[][5]
        assert_eq!(
            type_of("uint64[][5]").unwrap(),
            AbiType::ArrayStatic(
                Box::new(AbiType::ArrayDynamic(Box::new(AbiType::Uint(64)))),
                5
            )
        );
    }

    // --- Tuples ---

    #[test]
    fn test_empty_tuple() {
        assert_eq!(type_of("()").unwrap(), AbiType::Tuple(vec![]));
    }

    #[test]
    fn test_simple_tuple() {
        assert_eq!(
            type_of("(uint64,address)").unwrap(),
            AbiType::Tuple(vec![AbiType::Uint(64), AbiType::Address])
        );
    }

    #[test]
    fn test_nested_tuple() {
        assert_eq!(
            type_of("(uint64,(bool,address))").unwrap(),
            AbiType::Tuple(vec![
                AbiType::Uint(64),
                AbiType::Tuple(vec![AbiType::Bool, AbiType::Address]),
            ])
        );
    }

    #[test]
    fn test_tuple_with_array() {
        assert_eq!(
            type_of("(uint64,bool[3])").unwrap(),
            AbiType::Tuple(vec![
                AbiType::Uint(64),
                AbiType::ArrayStatic(Box::new(AbiType::Bool), 3),
            ])
        );
    }

    #[test]
    fn test_tuple_array() {
        // (uint64,bool)[2]
        assert_eq!(
            type_of("(uint64,bool)[2]").unwrap(),
            AbiType::ArrayStatic(
                Box::new(AbiType::Tuple(vec![AbiType::Uint(64), AbiType::Bool])),
                2
            )
        );
    }

    #[test]
    fn test_tuple_dynamic_array() {
        // (uint64,bool)[]
        assert_eq!(
            type_of("(uint64,bool)[]").unwrap(),
            AbiType::ArrayDynamic(Box::new(AbiType::Tuple(vec![
                AbiType::Uint(64),
                AbiType::Bool,
            ])))
        );
    }

    #[test]
    fn test_complex_nested() {
        // ((uint64,bool),(address,string[]))
        let parsed = type_of("((uint64,bool),(address,string[]))").unwrap();
        assert_eq!(
            parsed,
            AbiType::Tuple(vec![
                AbiType::Tuple(vec![AbiType::Uint(64), AbiType::Bool]),
                AbiType::Tuple(vec![
                    AbiType::Address,
                    AbiType::ArrayDynamic(Box::new(AbiType::String)),
                ]),
            ])
        );
    }

    // --- parse_tuple_content ---

    #[test]
    fn test_parse_tuple_content_empty() {
        assert_eq!(parse_tuple_content("").unwrap(), Vec::<&str>::new());
    }

    #[test]
    fn test_parse_tuple_content_simple() {
        assert_eq!(
            parse_tuple_content("uint64,bool").unwrap(),
            vec!["uint64", "bool"]
        );
    }

    #[test]
    fn test_parse_tuple_content_nested() {
        assert_eq!(
            parse_tuple_content("uint64,(bool,address)").unwrap(),
            vec!["uint64", "(bool,address)"]
        );
    }

    #[test]
    fn test_parse_tuple_content_nested_array() {
        assert_eq!(
            parse_tuple_content("uint64,(bool,address)[3]").unwrap(),
            vec!["uint64", "(bool,address)[3]"]
        );
    }

    #[test]
    fn test_parse_tuple_content_leading_comma() {
        assert!(parse_tuple_content(",uint64").is_err());
    }

    #[test]
    fn test_parse_tuple_content_trailing_comma() {
        assert!(parse_tuple_content("uint64,").is_err());
    }

    #[test]
    fn test_parse_tuple_content_consecutive_commas() {
        assert!(parse_tuple_content("uint64,,bool").is_err());
    }

    // --- is_dynamic ---

    #[test]
    fn test_is_dynamic() {
        assert!(!AbiType::Uint(64).is_dynamic());
        assert!(!AbiType::Bool.is_dynamic());
        assert!(!AbiType::Byte.is_dynamic());
        assert!(!AbiType::Address.is_dynamic());
        assert!(AbiType::String.is_dynamic());
        assert!(AbiType::ArrayDynamic(Box::new(AbiType::Uint(8))).is_dynamic());
        assert!(!AbiType::ArrayStatic(Box::new(AbiType::Uint(8)), 3).is_dynamic());
        assert!(AbiType::ArrayStatic(Box::new(AbiType::String), 3).is_dynamic());
        assert!(!AbiType::Tuple(vec![AbiType::Uint(64), AbiType::Bool]).is_dynamic());
        assert!(AbiType::Tuple(vec![AbiType::Uint(64), AbiType::String]).is_dynamic());
    }

    // --- byte_len ---

    #[test]
    fn test_byte_len_basic() {
        assert_eq!(AbiType::Uint(8).byte_len(), Some(1));
        assert_eq!(AbiType::Uint(64).byte_len(), Some(8));
        assert_eq!(AbiType::Uint(512).byte_len(), Some(64));
        assert_eq!(AbiType::Bool.byte_len(), Some(1));
        assert_eq!(AbiType::Byte.byte_len(), Some(1));
        assert_eq!(AbiType::Address.byte_len(), Some(32));
        assert_eq!(AbiType::String.byte_len(), None);
    }

    #[test]
    fn test_byte_len_ufixed() {
        assert_eq!(AbiType::Ufixed(64, 10).byte_len(), Some(8));
        assert_eq!(AbiType::Ufixed(256, 80).byte_len(), Some(32));
    }

    #[test]
    fn test_byte_len_static_array() {
        assert_eq!(
            AbiType::ArrayStatic(Box::new(AbiType::Uint(64)), 3).byte_len(),
            Some(24)
        );
        // Bool arrays are bit-packed.
        assert_eq!(
            AbiType::ArrayStatic(Box::new(AbiType::Bool), 8).byte_len(),
            Some(1)
        );
        assert_eq!(
            AbiType::ArrayStatic(Box::new(AbiType::Bool), 9).byte_len(),
            Some(2)
        );
    }

    #[test]
    fn test_byte_len_dynamic() {
        assert_eq!(
            AbiType::ArrayDynamic(Box::new(AbiType::Uint(8))).byte_len(),
            None
        );
    }

    #[test]
    fn test_byte_len_tuple() {
        // (uint64, bool, bool, bool) -> 8 + ceil(3/8) = 8 + 1 = 9
        assert_eq!(
            AbiType::Tuple(vec![
                AbiType::Uint(64),
                AbiType::Bool,
                AbiType::Bool,
                AbiType::Bool,
            ])
            .byte_len(),
            Some(9)
        );
    }

    #[test]
    fn test_byte_len_tuple_dynamic_child() {
        assert_eq!(
            AbiType::Tuple(vec![AbiType::Uint(64), AbiType::String]).byte_len(),
            None
        );
    }

    // --- Display round-trip ---

    #[test]
    fn test_display_roundtrip() {
        let cases = vec![
            "uint8",
            "uint64",
            "uint512",
            "ufixed64x10",
            "bool",
            "byte",
            "address",
            "string",
            "uint64[3]",
            "uint64[]",
            "(uint64,bool)",
            "(uint64,(bool,address))",
            "()",
            "((uint64,bool),(address,string[]))",
            "(uint64,bool)[2]",
            "(uint64,bool)[]",
        ];
        for case in cases {
            let parsed = type_of(case).unwrap();
            assert_eq!(parsed.to_string(), case, "round-trip failed for {case}");
        }
    }

    // --- Invalid inputs ---

    #[test]
    fn test_invalid_types() {
        assert!(type_of("").is_err());
        assert!(type_of("foo").is_err());
        assert!(type_of("uint").is_err());
        assert!(type_of("int64").is_err());
        assert!(type_of("(").is_err());
        assert!(type_of(")").is_err());
        assert!(type_of("uint64[").is_err());
    }

    // --- Encoding tests ---

    #[test]
    fn test_encode_uint64() {
        let result = parse_and_encode_abi("uint64", "42").unwrap();
        assert_eq!(result, vec![0, 0, 0, 0, 0, 0, 0, 42]);
    }

    #[test]
    fn test_encode_uint8() {
        let result = parse_and_encode_abi("uint8", "255").unwrap();
        assert_eq!(result, vec![255]);
    }

    #[test]
    fn test_encode_uint16() {
        let result = parse_and_encode_abi("uint16", "256").unwrap();
        assert_eq!(result, vec![1, 0]);
    }

    #[test]
    fn test_encode_bool_true() {
        let result = parse_and_encode_abi("bool", "true").unwrap();
        assert_eq!(result, vec![0x80]);
    }

    #[test]
    fn test_encode_bool_false() {
        let result = parse_and_encode_abi("bool", "false").unwrap();
        assert_eq!(result, vec![0x00]);
    }

    #[test]
    fn test_encode_byte() {
        let result = parse_and_encode_abi("byte", "42").unwrap();
        assert_eq!(result, vec![42]);
    }

    #[test]
    fn test_encode_address() {
        let result = parse_and_encode_abi(
            "address",
            "\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ\"",
        )
        .unwrap();
        assert_eq!(result, vec![0u8; 32]);
    }

    #[test]
    fn test_encode_string() {
        let result = parse_and_encode_abi("string", "\"hello\"").unwrap();
        // 2-byte length prefix (5) + "hello"
        assert_eq!(result, vec![0, 5, b'h', b'e', b'l', b'l', b'o']);
    }

    #[test]
    fn test_encode_static_array_uint8() {
        let result = parse_and_encode_abi("uint8[3]", "[1,2,3]").unwrap();
        assert_eq!(result, vec![1, 2, 3]);
    }

    #[test]
    fn test_encode_dynamic_array_uint8() {
        let result = parse_and_encode_abi("uint8[]", "[1,2,3]").unwrap();
        // 2-byte length (3) + elements
        assert_eq!(result, vec![0, 3, 1, 2, 3]);
    }

    #[test]
    fn test_encode_tuple_static() {
        // (uint8,uint16) with values [1, 256]
        let result = parse_and_encode_abi("(uint8,uint16)", "[1,256]").unwrap();
        assert_eq!(result, vec![1, 1, 0]);
    }

    #[test]
    fn test_encode_tuple_with_dynamic() {
        // (uint8,string) with values [1, "ab"]
        let result = parse_and_encode_abi("(uint8,string)", "[1,\"ab\"]").unwrap();
        // head: uint8=1 (1 byte) + offset to tail (2 bytes) = 3 bytes head
        // offset = 3 (pointing to start of tail)
        // tail: string "ab" = [0, 2, 97, 98]
        assert_eq!(result, vec![1, 0, 3, 0, 2, b'a', b'b']);
    }

    #[test]
    fn test_encode_tuple_bool_packing() {
        // (bool,bool,bool) => packed into a single byte
        let result = parse_and_encode_abi("(bool,bool,bool)", "[true,false,true]").unwrap();
        // bits: 1,0,1 => 0b10100000 = 0xA0
        assert_eq!(result, vec![0xA0]);
    }

    #[test]
    fn test_encode_uint_overflow() {
        assert!(parse_and_encode_abi("uint8", "256").is_err());
    }

    #[test]
    fn test_parse_and_encode_abi_end_to_end() {
        // Same as the go-algorand parsing.go flow: type_str => parse => unmarshal => encode
        let result = parse_and_encode_abi("uint64", "42").unwrap();
        assert_eq!(result, vec![0, 0, 0, 0, 0, 0, 0, 42]);
    }

    // -----------------------------------------------------------------------
    // Wave 3: Comprehensive test coverage
    // -----------------------------------------------------------------------

    // --- Type parsing edge cases ---

    #[test]
    fn test_parse_ufixed_boundary_values() {
        // Min valid: ufixed8x1
        assert_eq!(type_of("ufixed8x1").unwrap(), AbiType::Ufixed(8, 1));
        // Max valid: ufixed512x160
        assert_eq!(type_of("ufixed512x160").unwrap(), AbiType::Ufixed(512, 160));
        // Various valid combinations
        assert_eq!(type_of("ufixed128x10").unwrap(), AbiType::Ufixed(128, 10));
        assert_eq!(type_of("ufixed256x80").unwrap(), AbiType::Ufixed(256, 80));
    }

    #[test]
    fn test_parse_ufixed_leading_zeros_rejected() {
        // Leading zeros in bitsize or precision should be rejected
        assert!(type_of("ufixed008x01").is_err());
        assert!(type_of("ufixed64x010").is_err());
        assert!(type_of("ufixed064x10").is_err());
    }

    #[test]
    fn test_parse_deeply_nested_tuple() {
        // (uint64,(bool,(address,string)))
        let parsed = type_of("(uint64,(bool,(address,string)))").unwrap();
        assert_eq!(
            parsed,
            AbiType::Tuple(vec![
                AbiType::Uint(64),
                AbiType::Tuple(vec![
                    AbiType::Bool,
                    AbiType::Tuple(vec![AbiType::Address, AbiType::String]),
                ]),
            ])
        );
    }

    #[test]
    fn test_parse_array_of_tuples() {
        // (uint64,bool)[3]
        assert_eq!(
            type_of("(uint64,bool)[3]").unwrap(),
            AbiType::ArrayStatic(
                Box::new(AbiType::Tuple(vec![AbiType::Uint(64), AbiType::Bool])),
                3
            )
        );
    }

    #[test]
    fn test_parse_tuple_containing_arrays() {
        // (uint64[],bool[3],string)
        assert_eq!(
            type_of("(uint64[],bool[3],string)").unwrap(),
            AbiType::Tuple(vec![
                AbiType::ArrayDynamic(Box::new(AbiType::Uint(64))),
                AbiType::ArrayStatic(Box::new(AbiType::Bool), 3),
                AbiType::String,
            ])
        );
    }

    #[test]
    fn test_parse_complex_go_reference_types() {
        // From go-algorand type_test.go
        // (uint32,(address,byte,bool[10],ufixed256x10[]),byte[])
        let parsed = type_of("(uint32,(address,byte,bool[10],ufixed256x10[]),byte[])").unwrap();
        assert_eq!(
            parsed,
            AbiType::Tuple(vec![
                AbiType::Uint(32),
                AbiType::Tuple(vec![
                    AbiType::Address,
                    AbiType::Byte,
                    AbiType::ArrayStatic(Box::new(AbiType::Bool), 10),
                    AbiType::ArrayDynamic(Box::new(AbiType::Ufixed(256, 10))),
                ]),
                AbiType::ArrayDynamic(Box::new(AbiType::Byte)),
            ])
        );
    }

    #[test]
    fn test_parse_nested_tuple_variants() {
        // (uint32,(address,byte,bool[10],(ufixed256x10[])))
        let parsed = type_of("(uint32,(address,byte,bool[10],(ufixed256x10[])))").unwrap();
        assert_eq!(
            parsed,
            AbiType::Tuple(vec![
                AbiType::Uint(32),
                AbiType::Tuple(vec![
                    AbiType::Address,
                    AbiType::Byte,
                    AbiType::ArrayStatic(Box::new(AbiType::Bool), 10),
                    AbiType::Tuple(vec![AbiType::ArrayDynamic(Box::new(AbiType::Ufixed(
                        256, 10
                    )))]),
                ]),
            ])
        );

        // ((uint32),(address,(byte,bool[10],ufixed256x10[])))
        let parsed = type_of("((uint32),(address,(byte,bool[10],ufixed256x10[])))").unwrap();
        assert_eq!(
            parsed,
            AbiType::Tuple(vec![
                AbiType::Tuple(vec![AbiType::Uint(32)]),
                AbiType::Tuple(vec![
                    AbiType::Address,
                    AbiType::Tuple(vec![
                        AbiType::Byte,
                        AbiType::ArrayStatic(Box::new(AbiType::Bool), 10),
                        AbiType::ArrayDynamic(Box::new(AbiType::Ufixed(256, 10))),
                    ]),
                ]),
            ])
        );
    }

    #[test]
    fn test_parse_tuple_with_tuple_array_and_bools() {
        // From go-algorand: (bool,bool,(string,uint64)[3])
        let parsed = type_of("(bool,bool,(string,uint64)[3])").unwrap();
        assert_eq!(
            parsed,
            AbiType::Tuple(vec![
                AbiType::Bool,
                AbiType::Bool,
                AbiType::ArrayStatic(
                    Box::new(AbiType::Tuple(vec![AbiType::String, AbiType::Uint(64)])),
                    3
                ),
            ])
        );

        // (bool,(string,uint64)[3],bool)
        let parsed = type_of("(bool,(string,uint64)[3],bool)").unwrap();
        assert_eq!(
            parsed,
            AbiType::Tuple(vec![
                AbiType::Bool,
                AbiType::ArrayStatic(
                    Box::new(AbiType::Tuple(vec![AbiType::String, AbiType::Uint(64)])),
                    3
                ),
                AbiType::Bool,
            ])
        );

        // ((string,uint64)[3],bool,bool)
        let parsed = type_of("((string,uint64)[3],bool,bool)").unwrap();
        assert_eq!(
            parsed,
            AbiType::Tuple(vec![
                AbiType::ArrayStatic(
                    Box::new(AbiType::Tuple(vec![AbiType::String, AbiType::Uint(64)])),
                    3
                ),
                AbiType::Bool,
                AbiType::Bool,
            ])
        );
    }

    #[test]
    fn test_parse_multi_nested_dynamic_arrays() {
        // byte[][][][]
        assert_eq!(
            type_of("byte[][][][]").unwrap(),
            AbiType::ArrayDynamic(Box::new(AbiType::ArrayDynamic(Box::new(
                AbiType::ArrayDynamic(Box::new(AbiType::ArrayDynamic(Box::new(AbiType::Byte))))
            ))))
        );
    }

    // --- Invalid type strings from go-algorand ---

    #[test]
    fn test_invalid_types_from_go_reference() {
        let invalid_cases = vec![
            "uint123x345",
            "uint 128",
            "uint8 ",
            "uint!8",
            "uint[32]",
            "uint-893",
            "ufixed123x345",
            "ufixed 128 x 100",
            "ufixed64x10 ",
            "ufixed!8x2 ",
            "ufixed[32]x16",
            "ufixed-64x+100",
            "uint256 []",
            "byte[] ",
            "[][][]",
            "stuff[]",
            "byte[01]",
            "byte[10 ]",
            "uint64[0x21]",
            "(,uint128,byte[])",
            "(address,ufixed64x5,)",
            "(byte[16],somethingwrong)",
            "(                )",
            "((uint32)",
            "(byte,,byte)",
            "((byte),,(byte))",
        ];
        for case in invalid_cases {
            assert!(type_of(case).is_err(), "expected error for: {case}");
        }
    }

    // --- Display round-trip for complex types ---

    #[test]
    fn test_display_roundtrip_complex() {
        let cases = vec![
            "ufixed128x10",
            "ufixed8x1",
            "ufixed512x160",
            "ufixed256x80",
            "byte[][][][]",
            "bool[128][256]",
            "(uint32,(address,byte,bool[10],ufixed256x10[]),byte[])",
            "(uint32,(address,byte,bool[10],(ufixed256x10[])))",
            "((uint32),(address,(byte,bool[10],ufixed256x10[])))",
            "(bool,bool,(string,uint64)[3])",
            "(bool,(string,uint64)[3],bool)",
            "((string,uint64)[3],bool,bool)",
            "(uint64,(bool,(address,string)))",
            "(uint64[],bool[3],string)",
        ];
        for case in cases {
            let parsed = type_of(case).unwrap();
            assert_eq!(parsed.to_string(), case, "round-trip failed for {case}");
        }
    }

    // --- JSON unmarshaling tests ---

    #[test]
    fn test_unmarshal_uint_from_json() {
        let ty = type_of("uint64").unwrap();
        let val = unmarshal_from_json(&ty, "42").unwrap();
        assert_eq!(val, AbiValue::Uint(BigUint::from(42u64), 64));
    }

    #[test]
    fn test_unmarshal_uint256_large_value() {
        let ty = type_of("uint256").unwrap();
        // 2^128
        let val = unmarshal_from_json(&ty, "340282366920938463463374607431768211456").unwrap();
        assert_eq!(val, AbiValue::Uint(BigUint::from(1u64) << 128, 256));
    }

    #[test]
    fn test_unmarshal_bool_from_json() {
        let ty = type_of("bool").unwrap();
        assert_eq!(
            unmarshal_from_json(&ty, "true").unwrap(),
            AbiValue::Bool(true)
        );
        assert_eq!(
            unmarshal_from_json(&ty, "false").unwrap(),
            AbiValue::Bool(false)
        );
    }

    #[test]
    fn test_unmarshal_byte_from_json() {
        let ty = type_of("byte").unwrap();
        assert_eq!(
            unmarshal_from_json(&ty, "255").unwrap(),
            AbiValue::Byte(255)
        );
        assert_eq!(unmarshal_from_json(&ty, "0").unwrap(), AbiValue::Byte(0));
    }

    #[test]
    fn test_unmarshal_string_from_json_quoted() {
        let ty = type_of("string").unwrap();
        let val = unmarshal_from_json(&ty, "\"hello world\"").unwrap();
        assert_eq!(val, AbiValue::String(b"hello world".to_vec()));
    }

    #[test]
    fn test_unmarshal_string_from_json_byte_array() {
        // Go allows string to be unmarshaled from a JSON byte array
        let ty = type_of("string").unwrap();
        let val = unmarshal_from_json(&ty, "[65,66,67]").unwrap();
        assert_eq!(val, AbiValue::String(vec![65, 66, 67])); // "ABC"
    }

    #[test]
    fn test_unmarshal_string_empty() {
        let ty = type_of("string").unwrap();
        let val = unmarshal_from_json(&ty, "\"\"").unwrap();
        assert_eq!(val, AbiValue::String(vec![]));
    }

    #[test]
    fn test_unmarshal_static_array_from_json() {
        let ty = type_of("uint8[3]").unwrap();
        let val = unmarshal_from_json(&ty, "[1,2,3]").unwrap();
        assert_eq!(
            val,
            AbiValue::ArrayStatic(
                vec![
                    AbiValue::Uint(BigUint::from(1u8), 8),
                    AbiValue::Uint(BigUint::from(2u8), 8),
                    AbiValue::Uint(BigUint::from(3u8), 8),
                ],
                AbiType::Uint(8)
            )
        );
    }

    #[test]
    fn test_unmarshal_dynamic_array_from_json() {
        let ty = type_of("bool[]").unwrap();
        let val = unmarshal_from_json(&ty, "[true,false,true]").unwrap();
        assert_eq!(
            val,
            AbiValue::ArrayDynamic(
                vec![
                    AbiValue::Bool(true),
                    AbiValue::Bool(false),
                    AbiValue::Bool(true),
                ],
                AbiType::Bool
            )
        );
    }

    #[test]
    fn test_unmarshal_empty_dynamic_array() {
        let ty = type_of("uint64[]").unwrap();
        let val = unmarshal_from_json(&ty, "[]").unwrap();
        assert_eq!(val, AbiValue::ArrayDynamic(vec![], AbiType::Uint(64)));
    }

    #[test]
    fn test_unmarshal_tuple_from_json() {
        let ty = type_of("(uint64,bool,string)").unwrap();
        let val = unmarshal_from_json(&ty, "[42,true,\"hi\"]").unwrap();
        assert_eq!(
            val,
            AbiValue::Tuple(vec![
                AbiValue::Uint(BigUint::from(42u64), 64),
                AbiValue::Bool(true),
                AbiValue::String(b"hi".to_vec()),
            ])
        );
    }

    #[test]
    fn test_unmarshal_nested_tuple_from_json() {
        let ty = type_of("(uint8,(bool,uint16))").unwrap();
        let val = unmarshal_from_json(&ty, "[1,[true,256]]").unwrap();
        assert_eq!(
            val,
            AbiValue::Tuple(vec![
                AbiValue::Uint(BigUint::from(1u8), 8),
                AbiValue::Tuple(vec![
                    AbiValue::Bool(true),
                    AbiValue::Uint(BigUint::from(256u64), 16),
                ]),
            ])
        );
    }

    #[test]
    fn test_unmarshal_empty_tuple() {
        let ty = type_of("()").unwrap();
        let val = unmarshal_from_json(&ty, "[]").unwrap();
        assert_eq!(val, AbiValue::Tuple(vec![]));
    }

    #[test]
    fn test_unmarshal_ufixed_from_json() {
        // Integer input: 42 with precision 10 → 42 * 10^10 = 420000000000
        let ty = type_of("ufixed64x10").unwrap();
        let val = unmarshal_from_json(&ty, "42").unwrap();
        assert_eq!(
            val,
            AbiValue::Ufixed(BigUint::from(420_000_000_000u64), 64, 10)
        );
    }

    // --- JSON unmarshal error cases ---

    #[test]
    fn test_unmarshal_bool_wrong_type() {
        let ty = type_of("bool").unwrap();
        assert!(unmarshal_from_json(&ty, "42").is_err());
        assert!(unmarshal_from_json(&ty, "\"true\"").is_err());
    }

    #[test]
    fn test_unmarshal_uint_overflow() {
        let ty = type_of("uint8").unwrap();
        assert!(unmarshal_from_json(&ty, "256").is_err());
    }

    #[test]
    fn test_unmarshal_uint_negative() {
        let ty = type_of("uint64").unwrap();
        assert!(unmarshal_from_json(&ty, "-1").is_err());
    }

    #[test]
    fn test_unmarshal_static_array_wrong_length() {
        let ty = type_of("uint8[3]").unwrap();
        assert!(unmarshal_from_json(&ty, "[1,2]").is_err());
        assert!(unmarshal_from_json(&ty, "[1,2,3,4]").is_err());
    }

    #[test]
    fn test_unmarshal_tuple_wrong_length() {
        let ty = type_of("(uint8,bool)").unwrap();
        assert!(unmarshal_from_json(&ty, "[1]").is_err());
        assert!(unmarshal_from_json(&ty, "[1,true,3]").is_err());
    }

    #[test]
    fn test_unmarshal_string_wrong_type() {
        let ty = type_of("string").unwrap();
        assert!(unmarshal_from_json(&ty, "42").is_err());
        assert!(unmarshal_from_json(&ty, "true").is_err());
    }

    #[test]
    fn test_unmarshal_byte_overflow() {
        let ty = type_of("byte").unwrap();
        assert!(unmarshal_from_json(&ty, "256").is_err());
    }

    #[test]
    fn test_unmarshal_array_not_json_array() {
        let ty = type_of("uint8[3]").unwrap();
        assert!(unmarshal_from_json(&ty, "\"not an array\"").is_err());
    }

    // --- Encoding correctness tests ---

    #[test]
    fn test_encode_uint256_large_value() {
        // 2^128 = 340282366920938463463374607431768211456
        let result =
            parse_and_encode_abi("uint256", "340282366920938463463374607431768211456").unwrap();
        // 32 bytes total, byte 16 should be 1, rest 0
        assert_eq!(result.len(), 32);
        assert_eq!(result[15], 1);
        // All bytes before index 15 should be 0
        assert!(result[..15].iter().all(|&b| b == 0));
        // All bytes after index 15 should be 0
        assert!(result[16..].iter().all(|&b| b == 0));
    }

    #[test]
    fn test_encode_uint256_max_value() {
        // 2^256 - 1
        let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        let result = parse_and_encode_abi("uint256", max).unwrap();
        assert_eq!(result.len(), 32);
        assert!(result.iter().all(|&b| b == 0xFF));
    }

    #[test]
    fn test_encode_uint512_zero() {
        let result = parse_and_encode_abi("uint512", "0").unwrap();
        assert_eq!(result.len(), 64);
        assert!(result.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_encode_ufixed64x10() {
        // ufixed64x10 with "0.0000000001" → 0.0000000001 * 10^10 = 1
        let result = parse_and_encode_abi("ufixed64x10", "0.0000000001").unwrap();
        assert_eq!(result, vec![0, 0, 0, 0, 0, 0, 0, 1]);
    }

    #[test]
    fn test_encode_ufixed256x80() {
        // ufixed256x80 with "0" → 0 * 10^80 = 0
        let result = parse_and_encode_abi("ufixed256x80", "0").unwrap();
        assert_eq!(result.len(), 32);
        assert!(result.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_encode_string_empty() {
        let result = parse_and_encode_abi("string", "\"\"").unwrap();
        // 2-byte length prefix (0) + empty content
        assert_eq!(result, vec![0, 0]);
    }

    #[test]
    fn test_encode_string_unicode() {
        // UTF-8 multi-byte characters
        let result = parse_and_encode_abi("string", "\"hi\"").unwrap();
        assert_eq!(result, vec![0, 2, b'h', b'i']);
    }

    #[test]
    fn test_encode_string_as_byte_array() {
        // String from JSON byte array
        let result = parse_and_encode_abi("string", "[65,66,67]").unwrap();
        // "ABC" = length 3 + bytes
        assert_eq!(result, vec![0, 3, 65, 66, 67]);
    }

    // --- Static bool array encoding (from go-algorand) ---

    #[test]
    fn test_encode_static_bool_array_5() {
        // {T, F, F, T, T} => 0b10011000
        let result = parse_and_encode_abi("bool[5]", "[true,false,false,true,true]").unwrap();
        assert_eq!(result, vec![0b10011000]);
    }

    #[test]
    fn test_encode_static_bool_array_11() {
        // {F,F,F,T,T,F,T,F,T,F,T} => {0b00011010, 0b10100000}
        let result = parse_and_encode_abi(
            "bool[11]",
            "[false,false,false,true,true,false,true,false,true,false,true]",
        )
        .unwrap();
        assert_eq!(result, vec![0b00011010, 0b10100000]);
    }

    // --- Dynamic bool array encoding ---

    #[test]
    fn test_encode_dynamic_bool_array() {
        // {F,T,F,T,F,T,F,T,F,T} => length(10) + {0b01010101, 0b01000000}
        let result = parse_and_encode_abi(
            "bool[]",
            "[false,true,false,true,false,true,false,true,false,true]",
        )
        .unwrap();
        assert_eq!(result, vec![0x00, 0x0A, 0b01010101, 0b01000000]);
    }

    #[test]
    fn test_encode_dynamic_bool_array_empty() {
        let result = parse_and_encode_abi("bool[]", "[]").unwrap();
        assert_eq!(result, vec![0x00, 0x00]);
    }

    // --- Tuple encoding with mixed static/dynamic (from go-algorand) ---

    #[test]
    fn test_encode_tuple_string_bools_string() {
        // (string,bool,bool,bool,bool,string) with ("ABC", T, F, T, F, "DEF")
        // Head: offset_to_str1(2) + packed_bools(1) + offset_to_str2(2) = 5 bytes
        // offset_to_str1 = 5, offset_to_str2 = 10
        // Tail: str1 = [0,3,'A','B','C'], str2 = [0,3,'D','E','F']
        let result = parse_and_encode_abi(
            "(string,bool,bool,bool,bool,string)",
            "[\"ABC\",true,false,true,false,\"DEF\"]",
        )
        .unwrap();
        assert_eq!(
            result,
            vec![
                0x00, 0x05, 0b10100000, 0x00, 0x0A, 0x00, 0x03, b'A', b'B', b'C', 0x00, 0x03, b'D',
                b'E', b'F',
            ]
        );
    }

    // --- Tuple with static bool arrays ---

    #[test]
    fn test_encode_tuple_static_bool_arrays() {
        // (bool[2],bool[2]) with ({T,T},{T,T})
        // Each bool[2] encodes independently (not packed across array boundaries)
        let result =
            parse_and_encode_abi("(bool[2],bool[2])", "[[true,true],[true,true]]").unwrap();
        assert_eq!(result, vec![0b11000000, 0b11000000]);
    }

    #[test]
    fn test_encode_tuple_static_and_dynamic_bool_arrays() {
        // (bool[2],bool[]) with ({T,T},{T,T})
        // Head: bool[2]=0b11000000(1) + offset(2) = 3 bytes
        // offset = 3
        // Tail: bool[] = length(2) + 0b11000000
        let result = parse_and_encode_abi("(bool[2],bool[])", "[[true,true],[true,true]]").unwrap();
        assert_eq!(result, vec![0b11000000, 0x00, 0x03, 0x00, 0x02, 0b11000000]);
    }

    #[test]
    fn test_encode_tuple_two_dynamic_bool_arrays_empty() {
        // (bool[],bool[]) with ({},{})
        // Head: offset1(2) + offset2(2) = 4 bytes
        // offset1 = 4, offset2 = 6
        // Tail: [] = [0,0], [] = [0,0]
        let result = parse_and_encode_abi("(bool[],bool[])", "[[],[]]").unwrap();
        assert_eq!(result, vec![0x00, 0x04, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn test_encode_empty_tuple() {
        let result = parse_and_encode_abi("()", "[]").unwrap();
        assert!(result.is_empty());
    }

    // --- Static array encoding ---

    #[test]
    fn test_encode_static_array_uint64() {
        let result = parse_and_encode_abi("uint64[2]", "[1,2]").unwrap();
        let mut expected = vec![0u8; 16];
        expected[7] = 1;
        expected[15] = 2;
        assert_eq!(result, expected);
    }

    #[test]
    fn test_encode_static_array_address() {
        // address[0] is valid (zero-length)
        let result = parse_and_encode_abi("address[0]", "[]").unwrap();
        assert!(result.is_empty());
    }

    // --- Dynamic array encoding ---

    #[test]
    fn test_encode_dynamic_array_uint64() {
        let result = parse_and_encode_abi("uint64[]", "[1,2]").unwrap();
        // 2-byte length (2) + 8 bytes per element
        let mut expected = vec![0x00, 0x02];
        expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
        expected.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 2]);
        assert_eq!(result, expected);
    }

    #[test]
    fn test_encode_dynamic_array_empty() {
        let result = parse_and_encode_abi("uint8[]", "[]").unwrap();
        assert_eq!(result, vec![0x00, 0x00]);
    }

    // --- Nested dynamic elements ---

    #[test]
    fn test_encode_tuple_nested_dynamic() {
        // (uint8,string,uint16) with [1,"ab",2]
        // Head: uint8=1(1) + offset(2) + uint16=2(2) = 5 bytes
        // offset = 5
        // Tail: string "ab" = [0, 2, 'a', 'b']
        let result = parse_and_encode_abi("(uint8,string,uint16)", "[1,\"ab\",2]").unwrap();
        assert_eq!(result, vec![1, 0, 5, 0, 2, 0, 2, b'a', b'b']);
    }

    #[test]
    fn test_encode_tuple_two_dynamic_strings() {
        // (string,string) with ("AB","CD")
        // Head: offset1(2) + offset2(2) = 4 bytes
        // offset1 = 4, offset2 = 8
        // Tail1: [0, 2, 'A', 'B'], Tail2: [0, 2, 'C', 'D']
        let result = parse_and_encode_abi("(string,string)", "[\"AB\",\"CD\"]").unwrap();
        assert_eq!(
            result,
            vec![0x00, 0x04, 0x00, 0x08, 0x00, 0x02, b'A', b'B', 0x00, 0x02, b'C', b'D',]
        );
    }

    // --- Bool packing edge cases ---

    #[test]
    fn test_encode_tuple_8_consecutive_bools() {
        // 8 bools should pack into exactly 1 byte
        let result = parse_and_encode_abi(
            "(bool,bool,bool,bool,bool,bool,bool,bool)",
            "[true,true,true,true,true,true,true,true]",
        )
        .unwrap();
        assert_eq!(result, vec![0xFF]);
    }

    #[test]
    fn test_encode_tuple_9_bools() {
        // 9 bools should pack into 2 bytes
        let result = parse_and_encode_abi(
            "(bool,bool,bool,bool,bool,bool,bool,bool,bool)",
            "[true,false,true,false,true,false,true,false,true]",
        )
        .unwrap();
        // First 8: 10101010 = 0xAA, Next 1: 10000000 = 0x80
        assert_eq!(result, vec![0xAA, 0x80]);
    }

    #[test]
    fn test_encode_tuple_bool_between_static() {
        // (uint8,bool,uint8) - bool not packed with non-bools
        let result = parse_and_encode_abi("(uint8,bool,uint8)", "[1,true,2]").unwrap();
        assert_eq!(result, vec![1, 0x80, 2]);
    }

    // --- parse_and_encode_abi end-to-end complex ---

    #[test]
    fn test_e2e_tuple_with_dynamic_array() {
        // (uint64,string,bool[]) with [399,"should pass",[true,false,false,true]]
        let result = parse_and_encode_abi(
            "(uint64,string,bool[])",
            "[399,\"should pass\",[true,false,false,true]]",
        )
        .unwrap();
        // Verify it produces valid output (non-empty and starts with uint64 encoding)
        assert!(!result.is_empty());
        // First 8 bytes = uint64(399)
        assert_eq!(&result[0..8], &[0, 0, 0, 0, 0, 0, 1, 143]);
    }

    #[test]
    fn test_e2e_nested_tuple() {
        // (uint8,(uint8,uint8)) with [1,[2,3]]
        let result = parse_and_encode_abi("(uint8,(uint8,uint8))", "[1,[2,3]]").unwrap();
        assert_eq!(result, vec![1, 2, 3]);
    }

    #[test]
    fn test_e2e_static_array_of_tuples() {
        // (uint8,uint8)[2] with [[1,2],[3,4]]
        let result = parse_and_encode_abi("(uint8,uint8)[2]", "[[1,2],[3,4]]").unwrap();
        assert_eq!(result, vec![1, 2, 3, 4]);
    }

    #[test]
    fn test_e2e_all_uint_sizes_boundary() {
        // Test smallest and largest values at various sizes
        assert_eq!(parse_and_encode_abi("uint8", "0").unwrap(), vec![0]);
        assert_eq!(parse_and_encode_abi("uint8", "255").unwrap(), vec![255]);
        assert_eq!(parse_and_encode_abi("uint16", "0").unwrap(), vec![0, 0]);
        assert_eq!(
            parse_and_encode_abi("uint16", "65535").unwrap(),
            vec![255, 255]
        );
    }

    #[test]
    fn test_e2e_error_invalid_type() {
        assert!(parse_and_encode_abi("invalid", "42").is_err());
    }

    #[test]
    fn test_e2e_error_json_mismatch() {
        assert!(parse_and_encode_abi("uint64", "true").is_err());
        assert!(parse_and_encode_abi("bool", "42").is_err());
        assert!(parse_and_encode_abi("string", "42").is_err());
    }

    // --- is_dynamic additional tests ---

    #[test]
    fn test_is_dynamic_nested_cases() {
        // Static array of dynamic type is dynamic
        assert!(AbiType::ArrayStatic(
            Box::new(AbiType::ArrayDynamic(Box::new(AbiType::Uint(8)))),
            5
        )
        .is_dynamic());
        // Tuple with nested dynamic child
        assert!(AbiType::Tuple(vec![
            AbiType::Uint(64),
            AbiType::Tuple(vec![AbiType::Bool, AbiType::String]),
        ])
        .is_dynamic());
        // Ufixed is static
        assert!(!AbiType::Ufixed(64, 10).is_dynamic());
    }

    // --- byte_len additional tests ---

    #[test]
    fn test_byte_len_bool_packing_in_tuple() {
        // (bool,bool,bool,bool,bool,bool,bool,bool) = 1 byte (8 bools packed)
        let ty = AbiType::Tuple(vec![AbiType::Bool; 8]);
        assert_eq!(ty.byte_len(), Some(1));

        // (bool,bool,bool,bool,bool,bool,bool,bool,bool) = 2 bytes (9 bools)
        let ty = AbiType::Tuple(vec![AbiType::Bool; 9]);
        assert_eq!(ty.byte_len(), Some(2));

        // (uint8, bool, bool, bool, uint8) = 1 + 1 (3 bools packed) + 1 = 3
        let ty = AbiType::Tuple(vec![
            AbiType::Uint(8),
            AbiType::Bool,
            AbiType::Bool,
            AbiType::Bool,
            AbiType::Uint(8),
        ]);
        assert_eq!(ty.byte_len(), Some(3));
    }

    #[test]
    fn test_byte_len_static_array_zero_length() {
        assert_eq!(
            AbiType::ArrayStatic(Box::new(AbiType::Uint(64)), 0).byte_len(),
            Some(0)
        );
    }

    // --- infer_type round-trip ---

    #[test]
    fn test_infer_type_from_value() {
        let val = AbiValue::Uint(BigUint::from(42u64), 64);
        assert_eq!(infer_type(&val), AbiType::Uint(64));

        let val = AbiValue::Ufixed(BigUint::from(1u64), 128, 10);
        assert_eq!(infer_type(&val), AbiType::Ufixed(128, 10));

        let val = AbiValue::Bool(true);
        assert_eq!(infer_type(&val), AbiType::Bool);

        let val = AbiValue::Byte(42);
        assert_eq!(infer_type(&val), AbiType::Byte);

        let val = AbiValue::Address([0u8; 32]);
        assert_eq!(infer_type(&val), AbiType::Address);

        let val = AbiValue::String(vec![1, 2, 3]);
        assert_eq!(infer_type(&val), AbiType::String);

        let val = AbiValue::ArrayStatic(
            vec![AbiValue::Uint(BigUint::from(1u64), 8)],
            AbiType::Uint(8),
        );
        assert_eq!(
            infer_type(&val),
            AbiType::ArrayStatic(Box::new(AbiType::Uint(8)), 1)
        );

        let val = AbiValue::ArrayDynamic(vec![], AbiType::Bool);
        assert_eq!(
            infer_type(&val),
            AbiType::ArrayDynamic(Box::new(AbiType::Bool))
        );

        let val = AbiValue::Tuple(vec![
            AbiValue::Uint(BigUint::from(0u64), 64),
            AbiValue::Bool(false),
        ]);
        assert_eq!(
            infer_type(&val),
            AbiType::Tuple(vec![AbiType::Uint(64), AbiType::Bool])
        );
    }

    // --- parse_tuple_content edge cases ---

    #[test]
    fn test_parse_tuple_content_deeply_nested() {
        assert_eq!(
            parse_tuple_content("uint64,(bool,(address,string))").unwrap(),
            vec!["uint64", "(bool,(address,string))"]
        );
    }

    #[test]
    fn test_parse_tuple_content_multiple_nested() {
        assert_eq!(
            parse_tuple_content("(uint8,uint16),(bool,address)").unwrap(),
            vec!["(uint8,uint16)", "(bool,address)"]
        );
    }

    #[test]
    fn test_parse_tuple_content_unpaired_parens() {
        assert!(parse_tuple_content("(uint64").is_err());
        assert!(parse_tuple_content("uint64)").is_err());
    }

    // --- Fix #1: ufixed decimal JSON unmarshaling ---

    #[test]
    fn test_unmarshal_ufixed64x1_decimal() {
        // ufixed64x1 with "1.5" → 1*10 + 5 = 15
        let result = parse_and_encode_abi("ufixed64x1", "1.5").unwrap();
        assert_eq!(result, vec![0, 0, 0, 0, 0, 0, 0, 15]);
    }

    #[test]
    fn test_unmarshal_ufixed128x3_decimal() {
        // ufixed128x3 with "1.234" → 1*1000 + 234 = 1234
        let result = parse_and_encode_abi("ufixed128x3", "1.234").unwrap();
        assert_eq!(result.len(), 16);
        // 1234 in big-endian 16 bytes
        assert_eq!(result[14], 0x04);
        assert_eq!(result[15], 0xD2);
        assert!(result[..14].iter().all(|&b| b == 0));
    }

    #[test]
    fn test_unmarshal_ufixed_too_many_decimals() {
        // ufixed64x1 with "1.55" should fail — 2 fractional digits > precision 1
        let ty = type_of("ufixed64x1").unwrap();
        assert!(unmarshal_from_json(&ty, "1.55").is_err());
    }

    #[test]
    fn test_unmarshal_ufixed_integer_scales() {
        // ufixed64x2 with "3" → 3 * 100 = 300
        let result = parse_and_encode_abi("ufixed64x2", "3").unwrap();
        assert_eq!(result, vec![0, 0, 0, 0, 0, 0, 1, 44]); // 300 = 0x012C
    }

    // --- Fix #2: byte array base64 decoding ---

    #[test]
    fn test_unmarshal_static_byte_array_base64() {
        // base64("AQID") = [1, 2, 3]
        let result = parse_and_encode_abi("byte[3]", "\"AQID\"").unwrap();
        assert_eq!(result, vec![1, 2, 3]);
    }

    #[test]
    fn test_unmarshal_dynamic_byte_array_base64() {
        // base64("AQID") = [1, 2, 3]
        let result = parse_and_encode_abi("byte[]", "\"AQID\"").unwrap();
        // 2-byte length (3) + elements
        assert_eq!(result, vec![0, 3, 1, 2, 3]);
    }

    #[test]
    fn test_unmarshal_static_byte_array_base64_wrong_length() {
        // base64("AQID") = [1, 2, 3] but type expects 2 elements
        let ty = type_of("byte[2]").unwrap();
        assert!(unmarshal_from_json(&ty, "\"AQID\"").is_err());
    }

    #[test]
    fn test_unmarshal_static_byte_array_json_still_works() {
        // JSON array input should still work for byte arrays
        let result = parse_and_encode_abi("byte[3]", "[1,2,3]").unwrap();
        assert_eq!(result, vec![1, 2, 3]);
    }

    // --- Fix #6: find_bool_lr edge case tests ---

    #[test]
    fn test_encode_tuple_single_trailing_bool() {
        // (uint8,bool) — single trailing bool
        let result = parse_and_encode_abi("(uint8,bool)", "[1,true]").unwrap();
        assert_eq!(result, vec![1, 0x80]);
    }

    #[test]
    fn test_encode_tuple_bools_separated_by_non_bool() {
        // (bool,uint8,bool,bool) — bools separated by non-bool
        let result = parse_and_encode_abi("(bool,uint8,bool,bool)", "[true,1,false,true]").unwrap();
        // First bool: 0x80, uint8: 1, then two consecutive bools packed: false=0, true=1 → 0b01000000 = 0x40
        assert_eq!(result, vec![0x80, 1, 0x40]);
    }

    // --- Recursion depth limit tests ---

    #[test]
    fn test_type_of_rejects_deep_nested_tuples() {
        // 65 levels of nested tuples exceeds MAX_ABI_DEPTH (64)
        let deep = "(".repeat(65) + "uint8" + &")".repeat(65);
        let result = type_of(&deep);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .contains("nesting depth exceeds maximum"),
            "expected depth limit error"
        );
    }

    #[test]
    fn test_type_of_rejects_deep_nested_arrays() {
        // 65 levels of dynamic array nesting exceeds MAX_ABI_DEPTH (64)
        let deep = "uint8".to_string() + &"[]".repeat(65);
        let result = type_of(&deep);
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .contains("nesting depth exceeds maximum"),
            "expected depth limit error"
        );
    }

    #[test]
    fn test_type_of_allows_moderate_nesting() {
        // 30 levels of nesting should be fine
        let moderate = "(".repeat(30) + "uint8" + &")".repeat(30);
        assert!(type_of(&moderate).is_ok());
    }

    // -----------------------------------------------------------------------
    // Decode round-trips (inverse of encode)
    // -----------------------------------------------------------------------

    fn roundtrip(type_str: &str, value_json: &str) {
        let abi_type = type_of(type_str).unwrap();
        let value = unmarshal_from_json(&abi_type, value_json).unwrap();
        let bytes = encode(&value).unwrap();
        let decoded = decode(&abi_type, &bytes).unwrap();
        let bytes2 = encode(&decoded).unwrap();
        assert_eq!(bytes, bytes2, "roundtrip byte mismatch for {type_str}");
    }

    #[test]
    fn test_decode_uint_roundtrip() {
        roundtrip("uint64", "42");
        roundtrip("uint8", "255");
        roundtrip("uint256", "123456789012345678901234567890");
    }

    #[test]
    fn test_decode_bool() {
        let d = decode(&AbiType::Bool, &[0x80]).unwrap();
        assert_eq!(d, AbiValue::Bool(true));
        let d = decode(&AbiType::Bool, &[0x00]).unwrap();
        assert_eq!(d, AbiValue::Bool(false));
    }

    #[test]
    fn test_decode_string_roundtrip() {
        roundtrip("string", "\"hello world\"");
        roundtrip("string", "\"\"");
    }

    #[test]
    fn test_decode_address_roundtrip() {
        roundtrip(
            "address",
            "\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ\"",
        );
    }

    #[test]
    fn test_decode_static_array_roundtrip() {
        roundtrip("uint8[3]", "[1,2,3]");
        roundtrip(
            "bool[9]",
            "[true,false,true,true,false,false,true,false,true]",
        );
    }

    #[test]
    fn test_decode_dynamic_array_roundtrip() {
        roundtrip("uint64[]", "[1,2,3,4,5]");
        roundtrip("string[]", "[\"a\",\"bb\",\"ccc\"]");
    }

    #[test]
    fn test_decode_tuple_roundtrip() {
        roundtrip("(uint8,string)", "[1,\"ab\"]");
        roundtrip("(bool,bool,bool)", "[true,false,true]");
        roundtrip(
            "(uint32,(address,byte,bool[10],ufixed256x10[]),byte[])",
            "[7,[\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAY5HFKQ\",9,[true,false,true,false,true,false,true,false,true,false],[1.5]],\"AQID\"]",
        );
    }

    #[test]
    fn test_decode_referencetest_vector() {
        // Cross-checked against go-algorand's own e2e ABI fixture
        // (`../go-algorand/test/scripts/e2e_subs/e2e-app-abi-method.sh`):
        // `referenceTest(...)uint8[9]` returns `[2,0,2,0,2,1,0,1,0]`, and the
        // TEAL implementation (`app-abi-method-example.teal`) builds that
        // uint8[9] as nine single `setbyte`+`concat` calls with no length
        // prefix — i.e. a plain 9-byte concatenation, confirming uint8[9]
        // static-array encoding has no head/tail indirection.
        let abi_type = type_of("uint8[9]").unwrap();
        let raw: [u8; 9] = [2, 0, 2, 0, 2, 1, 0, 1, 0];
        let decoded = decode(&abi_type, &raw).unwrap();
        let AbiValue::ArrayStatic(values, _) = &decoded else {
            panic!("expected ArrayStatic");
        };
        let bytes: Vec<u8> = values
            .iter()
            .map(|v| match v {
                // The signature uses `uint8[9]`, not `byte[9]`, so elements
                // decode as `AbiValue::Uint(_, 8)`, not `AbiValue::Byte`.
                AbiValue::Uint(n, 8) => n.to_bytes_be().last().copied().unwrap_or(0),
                _ => panic!("expected Uint(_, 8)"),
            })
            .collect();
        assert_eq!(bytes, raw);
        assert_eq!(value_to_json_string(&decoded), "[2,0,2,0,2,1,0,1,0]");
    }

    #[test]
    fn test_decode_length_mismatch_errors() {
        assert!(decode(&AbiType::Uint(64), &[0u8; 4]).is_err());
        assert!(decode(&AbiType::Bool, &[0u8; 2]).is_err());
        assert!(decode(&AbiType::Address, &[0u8; 10]).is_err());
    }

    // -----------------------------------------------------------------------
    // Method selector
    // -----------------------------------------------------------------------

    #[test]
    fn test_method_selector_return_prefix_known_vector() {
        // The ARC-4 "abi return value" log prefix is the well-known
        // constant 0x151f7c75 = SHA512/256("return")[:4], used throughout
        // the Algorand ABI ecosystem (algosdk's `ABI_RETURN_HASH`, etc.)
        // and directly visible in go-algorand's own generated ABI-method
        // TEAL fixture (`../go-algorand/test/scripts/e2e_subs/tealprogs/
        // app-abi-method-example.teal`: `byte 0x151f7c75`). This is an
        // externally-known vector, not one derived from this crate's own
        // code, so it is a genuine cross-check of `method_selector`'s
        // SHA512/256-then-truncate algorithm.
        assert_eq!(method_selector("return"), [0x15, 0x1f, 0x7c, 0x75]);
    }

    #[test]
    fn test_method_selector_matches_independent_sha512_256() {
        // Recompute the selector independently (calling the `sha2` crate
        // directly rather than `method_selector`) for a handful of
        // signatures pulled from go-algorand's own ABI e2e fixture
        // (`e2e-app-abi-method.sh`), the same pattern used by
        // `resource_resolution::app_address_matches_known_vector` in
        // `goal-rust`.
        for sig in [
            "create(uint64)uint64",
            "optIn(string)string",
            "empty()void",
            "add(uint64,uint64)uint64",
            "payment(pay,uint64)bool",
            "referenceTest(account,application,account,asset,account,asset,asset,application,application)uint8[9]",
            "closeOut()string",
            "update()void",
            "delete()void",
        ] {
            let hash = Sha512_256::digest(sig.as_bytes());
            let mut expected = [0u8; 4];
            expected.copy_from_slice(&hash[..4]);
            assert_eq!(method_selector(sig), expected, "mismatch for {sig}");
        }
    }

    #[test]
    fn test_method_selector_differs_for_different_signatures() {
        // Selectors must be sensitive to the full signature (name + arg
        // types + return type), not just the method name.
        let a = method_selector("add(uint64,uint64)uint64");
        let b = method_selector("add(uint32,uint32)uint32");
        let c = method_selector("subtract(uint64,uint64)uint64");
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(b, c);
    }

    // Ports of go's `TestParseMethodArgJSONtoByteSlice`
    // (`cmd/goal/application_test.go`).

    fn encode_args(types: &[&str], json: &[&str]) -> Result<Vec<Vec<u8>>, String> {
        let args: Vec<_> = types
            .iter()
            .zip(json)
            .map(|(ty, json)| (ty.to_string(), json.to_string()))
            .collect();
        encode_method_args(&args)
    }

    #[test]
    fn test_encode_method_args_empty() {
        let out = encode_args(&[], &[]).unwrap();
        assert_eq!(out, Vec::<Vec<u8>>::new());
    }

    #[test]
    fn test_encode_method_args_single_uint8() {
        let types = ["uint8"];
        let out = encode_args(&types, &["100"]).unwrap();
        assert_eq!(out, vec![vec![100u8]]);
    }

    #[test]
    fn test_encode_method_args_uint8_uint16() {
        let types = ["uint8", "uint16"];
        let out = encode_args(&types, &["100", "65535"]).unwrap();
        assert_eq!(out, vec![vec![100u8], vec![255u8, 255u8]]);
    }

    #[test]
    fn test_encode_method_args_15_strings_no_packing() {
        // Exactly at the 15-argument ceiling: still one appArg per value.
        let types = ["string"; 15];
        let letters = [
            "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o",
        ];
        let json_args: Vec<std::string::String> =
            letters.iter().map(|l| format!("\"{l}\"")).collect();
        let json_arg_refs: Vec<&str> = json_args.iter().map(std::string::String::as_str).collect();
        let out = encode_args(&types, &json_arg_refs).unwrap();
        assert_eq!(out.len(), 15);
        for (i, l) in letters.iter().enumerate() {
            let mut expected = vec![0u8, 1u8];
            expected.push(l.as_bytes()[0]);
            assert_eq!(out[i], expected, "mismatch at index {i}");
        }
    }

    #[test]
    fn test_encode_method_args_16_strings_bundles_tail_into_tuple() {
        // 16 args exceeds the 15-slot ceiling: the first 14 stay individual
        // ("a".."n"), and the 15th output entry is a 2-element ARC-4 tuple
        // bundling the remaining two values ("o", "p") — go-algorand's exact
        // fixture bytes from `TestParseMethodArgJSONtoByteSlice`.
        let types = ["string"; 16];
        let letters = [
            "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p",
        ];
        let json_args: Vec<std::string::String> =
            letters.iter().map(|l| format!("\"{l}\"")).collect();
        let json_arg_refs: Vec<&str> = json_args.iter().map(std::string::String::as_str).collect();
        let out = encode_args(&types, &json_arg_refs).unwrap();
        assert_eq!(out.len(), 15);
        for (i, l) in letters.iter().take(14).enumerate() {
            let mut expected = vec![0u8, 1u8];
            expected.push(l.as_bytes()[0]);
            assert_eq!(out[i], expected, "mismatch at index {i}");
        }
        // Tuple of ("o","p"): head = [0,4] [0,7] (2 dynamic-string offsets),
        // tail = string("o") ++ string("p").
        assert_eq!(out[14], vec![0u8, 4, 0, 7, 0, 1, b'o', 0, 1, b'p'],);
    }

    // --- FIND-ba9c86e5-03 (#2057): byte_len overflow / unbounded expansion ---

    const OVERFLOW_TYPE: &str = "uint64[65535][65535][65535][65535][65535]";

    fn nested_overflow_type() -> AbiType {
        let mut t = AbiType::Uint(64);
        for _ in 0..5 {
            t = AbiType::ArrayStatic(Box::new(t), u16::MAX as usize);
        }
        t
    }

    #[test]
    fn test_byte_len_nested_static_overflow_is_none() {
        assert_eq!(nested_overflow_type().byte_len(), None);
        // A tuple summing two near-max children must not wrap either.
        let big = AbiType::ArrayStatic(
            Box::new(AbiType::ArrayStatic(
                Box::new(AbiType::ArrayStatic(
                    Box::new(AbiType::ArrayStatic(
                        Box::new(AbiType::Uint(8)),
                        u16::MAX as usize,
                    )),
                    u16::MAX as usize,
                )),
                u16::MAX as usize,
            )),
            u16::MAX as usize,
        );
        // 65535^4 < 2^64: representable, so Some on 64-bit.
        assert!(big.byte_len().is_some());
        let tup = AbiType::Tuple(vec![big.clone(); 8]);
        assert_eq!(tup.byte_len(), None);
    }

    #[test]
    fn test_type_of_rejects_overflowing_static_size() {
        assert!(type_of(OVERFLOW_TYPE).is_err());
        assert!(type_of(&format!("({OVERFLOW_TYPE},uint8)")).is_err());
        // Large-but-representable static types still parse.
        assert!(type_of("uint8[65535][65535]").is_ok());
        // An overflowing static element makes the enclosing dynamic array invalid too.
        assert!(type_of("uint64[65535][65535][65535][65535][65535][]").is_err());
        // Dynamic tuple whose static head parts sum past usize.
        let big = "uint8[65535][65535][65535][65535]";
        let tup = format!("({big},{big},{big},{big},{big},{big},{big},{big},string)");
        assert!(type_of(&tup).is_err());
        assert!(type_of(&format!("({big},string)")).is_ok());
        assert!(type_of("string[65535][65535][65535][65535][65535]").is_ok());
    }

    #[test]
    fn test_decode_overflowing_static_type_errors_without_panic() {
        let t = nested_overflow_type();
        assert!(decode(&t, &[0u8; 8]).is_err());
        let t = AbiType::ArrayStatic(Box::new(t), 2);
        assert!(decode(&t, &[0u8; 8]).is_err());
    }

    #[test]
    fn test_bool_array_sizes_do_not_wrap() {
        // avm-abi#24: u16 rounding wrapped bool[65535] to 0.
        assert_eq!(type_of("bool[65535]").unwrap().byte_len(), Some(8192));
        assert_eq!(
            type_of("(bool[65535],uint8)").unwrap().byte_len(),
            Some(8193)
        );
    }

    #[test]
    fn test_decode_short_input_never_panics() {
        for (ty, data) in [
            ("uint64[3]", &[0u8, 0][..]),
            ("(bool,uint8)", &[][..]),
            ("uint8[65534]", &[0u8, 0][..]),
            ("uint8[3][3][3]", &[1u8][..]),
            ("(string,uint64)", &[0u8][..]),
        ] {
            assert!(decode(&type_of(ty).unwrap(), data).is_err(), "{ty}");
        }
    }

    #[test]
    fn test_decode_truncation_and_mutation_no_panic() {
        let types = [
            "uint64",
            "string",
            "bool[11]",
            "uint16[]",
            "string[]",
            "(uint8,bool,bool,string,uint64[2],address)",
            "(string,(bool,uint32[]),byte[3])[2]",
            "ufixed64x10[]",
        ];
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for ts in types {
            let t = type_of(ts).unwrap();
            // Build a valid encoding where possible via zeroed buffers of many lengths.
            for len in 0..80usize {
                let data: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
                for cut in 0..=len {
                    let _ = decode(&t, &data[..cut]);
                }
                for _ in 0..40 {
                    let mut m = data.clone();
                    for b in m.iter_mut() {
                        if next() % 4 == 0 {
                            *b = next() as u8;
                        }
                    }
                    let _ = decode(&t, &m);
                }
            }
        }
    }

    #[test]
    fn test_type_of_wide_and_deep_parse_is_fast() {
        let start = std::time::Instant::now();
        let wide = format!("({})", vec!["uint8"; 20000].join(","));
        let _ = type_of(&wide);
        let wide_nested = format!("({})", vec!["(uint8,bool)"; 5000].join(","));
        let _ = type_of(&wide_nested);
        let deep = format!("{}uint8{}", "(".repeat(5000), ")".repeat(5000));
        assert!(type_of(&deep).is_err());
        let deep_arr = format!("uint8{}", "[2]".repeat(5000));
        assert!(type_of(&deep_arr).is_err());
        assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
    }

    #[test]
    fn test_decode_huge_static_array_tiny_data_rejected_early() {
        let t = type_of("uint64[65535]").unwrap();
        assert!(decode(&t, &[0u8; 8]).is_err());
        let t = type_of("string[65535]").unwrap();
        assert!(decode(&t, &[0u8; 8]).is_err());
        let t = type_of("bool[65535]").unwrap();
        assert!(decode(&t, &[0u8; 8]).is_err());
        let t = type_of("string[]").unwrap();
        assert!(decode(&t, &[0xFF, 0xFF, 0, 0]).is_err());
        // go has every element but the last leave some input, so neither do
        // more than one of no size.
        for ty in ["()[65535]", "()[65535][65535]", "()[3][4]"] {
            assert!(decode(&type_of(ty).unwrap(), &[]).is_err(), "{ty}");
        }
        assert!(decode(&type_of("()[1][1]").unwrap(), &[]).is_ok());
    }
}
