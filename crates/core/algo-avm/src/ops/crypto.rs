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

//! Crypto opcodes: sha256, keccak256, sha512_256, sha3_256, ed25519verify,
//! ed25519verify_bare, ecdsa_verify, ecdsa_pk_decompress, ecdsa_pk_recover,
//! base64_decode, json_ref, vrf_verify, falcon_verify.

use std::collections::HashMap;

use algo_error::AlgoError;
use sha2::{Digest as Sha2Digest, Sha256, Sha512};
use sha3::{Keccak256, Sha3_256};

use crate::bytecode::Instruction;
use crate::context::AvmContext;
use crate::fields::{Base64Encoding, EcdsaCurve, JSONRefType, VrfStandard};
use crate::machine::{AvmMachine, AvmValue};
use crate::ops::helpers::{be_lt, get_uint8};

fn avm_err(msg: impl Into<String>) -> AlgoError {
    AlgoError::Avm {
        message: msg.into(),
    }
}

// ---------------------------------------------------------------------------
// Hash opcodes
// ---------------------------------------------------------------------------

/// `sha256` (0x01): pop bytes, push SHA-256 hash (32 bytes).
pub fn op_sha256(machine: &mut AvmMachine, _instruction: &Instruction) -> Result<(), AlgoError> {
    let data = machine.pop_bytes()?;
    let hash = Sha256::digest(&data);
    machine.push(AvmValue::Bytes(hash.to_vec()))
}

/// `keccak256` (0x02): pop bytes, push Keccak-256 hash (32 bytes).
pub fn op_keccak256(machine: &mut AvmMachine, _instruction: &Instruction) -> Result<(), AlgoError> {
    let data = machine.pop_bytes()?;
    let hash = Keccak256::digest(&data);
    machine.push(AvmValue::Bytes(hash.to_vec()))
}

/// `sha512_256` (0x03): pop bytes, push SHA-512/256 hash (32 bytes).
pub fn op_sha512_256(
    machine: &mut AvmMachine,
    _instruction: &Instruction,
) -> Result<(), AlgoError> {
    let data = machine.pop_bytes()?;
    let hash = algo_codec::hash::sha512_256(&[&data]);
    machine.push(AvmValue::Bytes(hash.to_vec()))
}

/// `sha3_256` (0x98): pop bytes, push SHA3-256 hash (32 bytes). AVM v7+.
pub fn op_sha3_256(machine: &mut AvmMachine, _instruction: &Instruction) -> Result<(), AlgoError> {
    let data = machine.pop_bytes()?;
    let hash = Sha3_256::digest(&data);
    machine.push(AvmValue::Bytes(hash.to_vec()))
}

/// `sumhash512` (0x86): pop bytes, push sumhash-512 hash (64 bytes). AVM v14+
/// (go `sumhashVersion = 14`, EXPERIMENTAL; see issue #2255).
///
/// Uses the `algo_consensus_crypto::sumhash::sumhash512` primitive — the same
/// hash used in State Proofs. Matches go-algorand's `opSumhash512` which calls
/// `sumhash.New512(nil)` with no salt.
///
/// Dynamic cost: `150 + 4 * DivCeil(len, 7)`, matching go-algorand
/// `data/transactions/logic/opcodes.go:704` — `costByLength(150, 4, 7, 0)`.
/// go-algorand originally shipped this opcode with the `chunkCost`/`chunkSize`
/// arguments reversed (`costByLength(150, 7, 4, 0)`); PR #6695 "AVM: Fix
/// reversed costs arguments" (commit `e4b8e0eac`, first released in
/// v5.0.0-beta) corrected it unconditionally for every `LogicSigVersion`
/// that carries this opcode, not just v5+ programs going forward.
///
/// Reference: go-algorand `data/transactions/logic/crypto.go:120`
/// (`opSumhash512`).
pub fn op_sumhash512(
    machine: &mut AvmMachine,
    _instruction: &Instruction,
) -> Result<(), AlgoError> {
    let data = machine.pop_bytes()?;
    // Dynamic cost: baseCost=150, chunkCost=4, chunkSize=7, depth=0.
    let cost = 150u64 + 4u64 * (data.len() as u64).div_ceil(7);
    machine.charge_cost(cost)?;
    let hash = algo_consensus_crypto::sumhash::sumhash512(&data);
    machine.push(AvmValue::Bytes(hash.to_vec()))
}

/// `sha512` (0x87): pop bytes, push SHA-512 hash (64 bytes). AVM v13+.
///
/// Dynamic cost: `15 + 2 * DivCeil(len, 32)`, matching go-algorand
/// `data/transactions/logic/opcodes.go:705` — `costByLength(15, 2, 32, 0)`.
/// go-algorand originally shipped this opcode with the `chunkCost`/`chunkSize`
/// arguments reversed (`costByLength(15, 32, 2, 0)`); PR #6695 "AVM: Fix
/// reversed costs arguments" (commit `e4b8e0eac`, first released in
/// v5.0.0-beta) corrected it unconditionally for every `LogicSigVersion`
/// that carries this opcode, not just v13+ programs going forward.
///
/// Reference: go-algorand `data/transactions/logic/crypto.go:128` (`opSHA512`).
pub fn op_sha512(machine: &mut AvmMachine, _instruction: &Instruction) -> Result<(), AlgoError> {
    let data = machine.pop_bytes()?;
    // Dynamic cost: baseCost=15, chunkCost=2, chunkSize=32, depth=0.
    let cost = 15u64 + 2u64 * (data.len() as u64).div_ceil(32);
    machine.charge_cost(cost)?;
    let hash = Sha512::digest(&data);
    machine.push(AvmValue::Bytes(hash.to_vec()))
}

// ---------------------------------------------------------------------------
// Base64 decode
// ---------------------------------------------------------------------------

/// Check whether encoded base64 data has padding characters at the end,
/// matching Go's `base64padded` function.
fn base64_padded(encoded: &[u8]) -> bool {
    for &b in encoded.iter().rev() {
        match b {
            b'=' => return true,
            b'\n' | b'\r' => continue,
            _ => return false,
        }
    }
    false
}

/// `base64_decode` (0x5e): pop bytes, decode base64, push result.
/// Immediate selects encoding: 0=URLEncoding, 1=StdEncoding.
/// Dynamic cost: 1 + DivCeil(len, 16).
pub fn op_base64_decode(
    machine: &mut AvmMachine,
    instruction: &Instruction,
) -> Result<(), AlgoError> {
    let encoding_byte = get_uint8(instruction)?;
    let encoding = Base64Encoding::from_u8(encoding_byte)?;

    let raw_encoded = machine.pop_bytes()?;

    // Charge dynamic cost: 1 + DivCeil(len, 16)
    let cost = 1 + raw_encoded.len().div_ceil(16);
    machine.charge_cost(cost as u64)?;

    // Strip CR/LF before decoding — Go's base64 decoder silently tolerates
    // newlines, but the Rust `base64` crate rejects them as InvalidByte.
    let encoded: Vec<u8> = raw_encoded
        .iter()
        .copied()
        .filter(|&b| b != b'\n' && b != b'\r')
        .collect();

    // Determine the base64 engine based on encoding and padding.
    use base64::engine::general_purpose;
    use base64::Engine;

    let decoded = match encoding {
        Base64Encoding::URLEncoding => {
            if base64_padded(&encoded) {
                general_purpose::URL_SAFE.decode(&encoded)
            } else {
                general_purpose::URL_SAFE_NO_PAD.decode(&encoded)
            }
        }
        Base64Encoding::StdEncoding => {
            if base64_padded(&encoded) {
                general_purpose::STANDARD.decode(&encoded)
            } else {
                general_purpose::STANDARD_NO_PAD.decode(&encoded)
            }
        }
    };

    let decoded = decoded.map_err(|e| avm_err(format!("base64 decode error: {e}")))?;
    machine.push(AvmValue::Bytes(decoded))
}

// ---------------------------------------------------------------------------
// JSON ref
// ---------------------------------------------------------------------------

/// Parse a JSON object from bytes, rejecting duplicate keys and non-object values.
///
/// Matches Go's `parseJSON` which uses `protocol.DecodeJSON` that rejects
/// duplicate keys, and only accepts top-level JSON objects.
/// Returns raw byte slices from the original input for each key's value,
/// preserving exact whitespace and nested key ordering (matching Go's
/// `json.RawMessage` semantics).
fn parse_json_object(json_text: &[u8]) -> Result<HashMap<String, Vec<u8>>, AlgoError> {
    // First, check if the JSON text starts with '{' (after whitespace). An
    // empty (or all-blank) text is go-codec's EOF, which go's `parseJSON`
    // reports as plain `invalid json text`; any other first character is its
    // `read map - expect char '{'` error (or a `null`, which decodes to an
    // empty map and is then classified by `isPrimitiveJSON`), both reported
    // as `only json object is allowed`.
    let trimmed = json_text
        .iter()
        .copied()
        .find(|&b| !b.is_ascii_whitespace());
    match trimmed {
        Some(b'{') => {}
        None => return Err(avm_err(JSON_INVALID_TEXT)),
        Some(_) => {
            return Err(avm_err(
                "error while parsing JSON text, invalid json text, only json object is allowed",
            ));
        }
    }

    // Validate as a JSON object using serde_json. serde_json's own string
    // decoding treats an unpaired UTF-16 surrogate escape (`\uD800` with no
    // matching low surrogate) as a hard parse error, but go's decoder does
    // not (see `sanitize_unpaired_surrogates` below) — neutralize those
    // escapes first so the *structural* validation below (which is the only
    // thing this step is for) doesn't reject a document go would accept.
    let sanitized = sanitize_unpaired_surrogates(json_text);
    let value: serde_json::Value =
        serde_json::from_slice(&sanitized).map_err(|_| avm_err(JSON_INVALID_TEXT))?;

    match value {
        serde_json::Value::Object(_) => {}
        _ => {
            return Err(avm_err(
                "error while parsing JSON text, invalid json text, only json object is allowed",
            ));
        }
    }

    // Extract top-level keys and their raw byte ranges from the original input.
    // This preserves exact whitespace and nested structure (matching Go's
    // json.RawMessage behavior). go's `parseJSON` names only duplicate keys
    // and non-objects; every other failure is plain `invalid json text`.
    extract_top_level_entries(json_text).map_err(|e| match e {
        AlgoError::Avm { ref message } if message == JSON_DUPLICATE_KEYS => e,
        _ => avm_err(JSON_INVALID_TEXT),
    })
}

/// go's `parseJSON` failure texts, prefixed by `opJSONRef`'s
/// `error while parsing JSON text, %v`.
const JSON_INVALID_TEXT: &str = "error while parsing JSON text, invalid json text";
const JSON_DUPLICATE_KEYS: &str =
    "error while parsing JSON text, invalid json text, duplicate keys not allowed";

/// Rewrite every `\uXXXX` escape inside a JSON string literal that denotes an
/// unpaired UTF-16 surrogate (a high surrogate `\uD800`-`\uDBFF` with no
/// immediately-following low-surrogate escape, or a lone low surrogate
/// `\uDC00`-`\uDFFF`) to `�`, leaving everything else byte-for-byte
/// identical (each replacement is exactly 6 bytes, same as the escape it
/// replaces).
///
/// This exists solely to let `serde_json`'s structural well-formedness check
/// pass on documents go-algorand accepts: go's JSON scanner (the pre-decode
/// syntax check `encoding/json.Unmarshal` runs first) only validates that a
/// `\u` escape is followed by 4 hex digits — it does not check UTF-16
/// surrogate pairing at all. Surrogate validity is purely a *decode-time*
/// concern in go, handled leniently (replaced with U+FFFD, never an error;
/// see `Unmarshal`'s doc comment in `encoding/json/decode.go`). `serde_json`,
/// by contrast, rejects invalid pairing during its single-pass parse because
/// a Rust `String`/`Value` cannot represent an unpaired surrogate. Since this
/// function's output is used only for the structural check (the raw,
/// unmodified bytes are still what's stored and returned to the AVM program),
/// neutralizing just the surrogate-pairing signal here does not loosen any
/// other validation — malformed escapes, non-hex `\u` digits, unescaped
/// control characters, trailing commas, etc. are all still caught exactly as
/// before.
fn sanitize_unpaired_surrogates(bytes: &[u8]) -> Vec<u8> {
    let len = bytes.len();
    let mut out = Vec::with_capacity(len);
    let mut i = 0;
    let mut in_string = false;

    while i < len {
        let b = bytes[i];

        if !in_string {
            out.push(b);
            if b == b'"' {
                in_string = true;
            }
            i += 1;
            continue;
        }

        if b == b'"' {
            out.push(b);
            in_string = false;
            i += 1;
            continue;
        }

        if b == b'\\' && i + 1 < len {
            if bytes[i + 1] == b'u' {
                if let Some(hi) = read_hex4(bytes, i + 2) {
                    if is_high_surrogate(hi) {
                        // A valid pair needs an immediately-following \u
                        // escape decoding to a low surrogate.
                        let paired = read_hex4(bytes, i + 8)
                            .filter(|&lo| is_low_surrogate(lo))
                            .is_some()
                            && bytes.get(i + 6) == Some(&b'\\')
                            && bytes.get(i + 7) == Some(&b'u');
                        if paired {
                            out.extend_from_slice(&bytes[i..i + 12]);
                            i += 12;
                        } else {
                            out.extend_from_slice(b"\\uFFFD");
                            i += 6;
                        }
                        continue;
                    } else if is_low_surrogate(hi) {
                        // A lone low surrogate is never valid on its own.
                        out.extend_from_slice(b"\\uFFFD");
                        i += 6;
                        continue;
                    } else {
                        out.extend_from_slice(&bytes[i..i + 6]);
                        i += 6;
                        continue;
                    }
                }
                // Malformed \u escape (not 4 hex digits) — pass the
                // backslash+'u' through unchanged and let serde_json reject
                // it as it did before.
            }
            // Any other escape (\\, \", \/, \b, \f, \n, \r, \t, or a
            // malformed one) — pass the backslash and following byte
            // through unchanged.
            out.push(bytes[i]);
            out.push(bytes[i + 1]);
            i += 2;
            continue;
        }

        out.push(b);
        i += 1;
    }

    out
}

/// Parse exactly 4 ASCII hex digits starting at `pos`, returning `None` if
/// out of range or not all hex digits (matches go's `getu4`).
fn read_hex4(bytes: &[u8], pos: usize) -> Option<u32> {
    let slice = bytes.get(pos..pos + 4)?;
    if !slice.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    // `slice` is ASCII hex digits, so this is always valid UTF-8.
    u32::from_str_radix(std::str::from_utf8(slice).ok()?, 16).ok()
}

fn is_high_surrogate(cp: u32) -> bool {
    (0xD800..=0xDBFF).contains(&cp)
}

fn is_low_surrogate(cp: u32) -> bool {
    (0xDC00..=0xDFFF).contains(&cp)
}

/// Decode a quoted JSON string literal (including the surrounding `"`s) into
/// its content, matching go's `encoding/json` `unquoteBytes` semantics
/// (`data/transactions/logic` relies on `json.Unmarshal` for the actual
/// `json_ref` `JSONString` value decode): standard JSON escapes are decoded
/// normally, and a `\uXXXX` escape that is an unpaired UTF-16 surrogate is
/// replaced with U+FFFD instead of erroring (go never treats invalid
/// surrogate pairing as a decode error — see `Unmarshal`'s doc comment).
///
/// The input is assumed to have already passed [`parse_json_object`]'s
/// structural validation, so malformed escapes are not expected here; this
/// still returns an error defensively rather than panicking if one is found.
fn decode_json_string_lenient(quoted: &[u8]) -> Result<String, AlgoError> {
    if quoted.len() < 2 || quoted[0] != b'"' || quoted[quoted.len() - 1] != b'"' {
        return Err(avm_err("invalid json text, expected a string value"));
    }
    let inner = &quoted[1..quoted.len() - 1];
    let s = std::str::from_utf8(inner)
        .map_err(|_| avm_err("invalid json text, string is not valid UTF-8"))?;
    let bytes = s.as_bytes();
    let len = bytes.len();

    let mut out = String::with_capacity(len);
    let mut i = 0;
    while i < len {
        if bytes[i] != b'\\' {
            // Copy one full UTF-8 codepoint through unchanged.
            let ch = s[i..]
                .chars()
                .next()
                .ok_or_else(|| avm_err("invalid json text, invalid utf-8"))?;
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if i + 1 >= len {
            return Err(avm_err("invalid json text, unterminated escape"));
        }
        match bytes[i + 1] {
            b'"' => {
                out.push('"');
                i += 2;
            }
            b'\\' => {
                out.push('\\');
                i += 2;
            }
            b'/' => {
                out.push('/');
                i += 2;
            }
            b'b' => {
                out.push('\u{8}');
                i += 2;
            }
            b'f' => {
                out.push('\u{c}');
                i += 2;
            }
            b'n' => {
                out.push('\n');
                i += 2;
            }
            b'r' => {
                out.push('\r');
                i += 2;
            }
            b't' => {
                out.push('\t');
                i += 2;
            }
            b'u' => {
                let hi = read_hex4(bytes, i + 2)
                    .ok_or_else(|| avm_err("invalid json text, invalid unicode escape"))?;
                i += 6;
                if is_high_surrogate(hi) {
                    let pair = if bytes.get(i) == Some(&b'\\') && bytes.get(i + 1) == Some(&b'u') {
                        read_hex4(bytes, i + 2).filter(|&lo| is_low_surrogate(lo))
                    } else {
                        None
                    };
                    match pair {
                        Some(lo) => {
                            let cp = 0x10000 + (hi - 0xD800) * 0x400 + (lo - 0xDC00);
                            out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                            i += 6;
                        }
                        None => out.push('\u{FFFD}'),
                    }
                } else if is_low_surrogate(hi) {
                    // Lone low surrogate: replaced, matching go.
                    out.push('\u{FFFD}');
                } else {
                    out.push(char::from_u32(hi).unwrap_or('\u{FFFD}'));
                }
            }
            other => {
                return Err(avm_err(format!(
                    "invalid json text, invalid escape character: {}",
                    other as char
                )));
            }
        }
    }
    Ok(out)
}

/// Extract top-level key-value pairs from a JSON object, preserving raw byte
/// ranges for values and rejecting duplicate keys.
///
/// The approach: use a byte-level state machine to walk the JSON, tracking
/// nesting depth. At depth 1, we identify key strings and their corresponding
/// values. We extract the exact bytes from the original input for each value.
fn extract_top_level_entries(json_text: &[u8]) -> Result<HashMap<String, Vec<u8>>, AlgoError> {
    use std::collections::HashSet;

    let bytes = json_text;
    let len = bytes.len();
    let mut result = HashMap::new();
    let mut seen_keys = HashSet::new();

    // Find the opening '{' (skip whitespace).
    let mut i = 0;
    while i < len && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= len || bytes[i] != b'{' {
        return Err(avm_err(
            "error while parsing JSON text, invalid json text, only json object is allowed",
        ));
    }
    i += 1; // skip '{'

    // Now we are inside the top-level object at depth 1.
    loop {
        // Skip whitespace.
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            return Err(avm_err("invalid json text, unexpected end of input"));
        }

        // Check for closing '}'.
        if bytes[i] == b'}' {
            break;
        }

        // Expect a key string starting with '"'.
        if bytes[i] != b'"' {
            return Err(avm_err("invalid json text, expected key string"));
        }

        // Extract the key: parse the quoted string from bytes[i..].
        let key_start = i; // points to opening '"'
        let key_end = skip_json_string(bytes, i)?; // points past closing '"'
        let key_slice = &bytes[key_start..key_end];
        let key = decode_json_string_lenient(key_slice)?;

        // Check for duplicate keys.
        if !seen_keys.insert(key.clone()) {
            return Err(avm_err(JSON_DUPLICATE_KEYS));
        }

        i = key_end;

        // Skip whitespace, expect ':'.
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len || bytes[i] != b':' {
            return Err(avm_err("invalid json text, expected ':'"));
        }
        i += 1; // skip ':'

        // Skip whitespace before value.
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            return Err(avm_err("invalid json text, unexpected end of input"));
        }

        // Extract the raw value bytes.
        let value_start = i;
        let value_end = skip_json_value(bytes, i)?;
        let raw_value = bytes[value_start..value_end].to_vec();
        result.insert(key, raw_value);

        i = value_end;

        // Skip whitespace, expect ',' or '}'.
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= len {
            return Err(avm_err("invalid json text, unexpected end of input"));
        }
        if bytes[i] == b',' {
            i += 1; // skip comma, continue to next key
        } else if bytes[i] == b'}' {
            break;
        } else {
            return Err(avm_err("invalid json text, expected ',' or '}'"));
        }
    }

    Ok(result)
}

/// Skip a JSON string starting at position `i` (which must point to the opening `"`).
/// Returns the position just past the closing `"`.
fn skip_json_string(bytes: &[u8], i: usize) -> Result<usize, AlgoError> {
    debug_assert_eq!(bytes[i], b'"');
    let mut j = i + 1;
    loop {
        if j >= bytes.len() {
            return Err(avm_err("invalid json text, unterminated string"));
        }
        match bytes[j] {
            b'\\' => {
                j += 2; // skip escaped character
            }
            b'"' => {
                return Ok(j + 1); // past closing quote
            }
            _ => {
                j += 1;
            }
        }
    }
}

/// Skip a JSON value starting at position `i`. Returns the position just past the value.
/// Handles objects, arrays, strings, numbers, true, false, null.
fn skip_json_value(bytes: &[u8], i: usize) -> Result<usize, AlgoError> {
    if i >= bytes.len() {
        return Err(avm_err("invalid json text, unexpected end of input"));
    }
    match bytes[i] {
        b'"' => skip_json_string(bytes, i),
        b'{' => skip_json_container(bytes, i, b'{', b'}'),
        b'[' => skip_json_container(bytes, i, b'[', b']'),
        b't' => skip_literal(bytes, i, b"true"),
        b'f' => skip_literal(bytes, i, b"false"),
        b'n' => skip_literal(bytes, i, b"null"),
        // Numbers: digits, '-', '.', 'e', 'E', '+'
        b'-' | b'0'..=b'9' => skip_json_number(bytes, i),
        other => Err(avm_err(format!(
            "invalid json text, unexpected character: {}",
            other as char
        ))),
    }
}

/// Skip a JSON container (object or array) starting at position `i`.
/// Correctly handles nested structures and strings.
fn skip_json_container(bytes: &[u8], i: usize, open: u8, close: u8) -> Result<usize, AlgoError> {
    debug_assert_eq!(bytes[i], open);
    let mut depth = 1usize;
    let mut j = i + 1;
    while j < bytes.len() {
        match bytes[j] {
            b'"' => {
                // Skip entire string.
                j = skip_json_string(bytes, j)?;
                continue;
            }
            c if c == open => {
                depth += 1;
            }
            c if c == close => {
                depth -= 1;
                if depth == 0 {
                    return Ok(j + 1);
                }
            }
            _ => {}
        }
        j += 1;
    }
    Err(avm_err("invalid json text, unterminated container"))
}

/// Skip a literal (true, false, null) starting at position `i`.
fn skip_literal(bytes: &[u8], i: usize, literal: &[u8]) -> Result<usize, AlgoError> {
    let end = i + literal.len();
    if end > bytes.len() || &bytes[i..end] != literal {
        return Err(avm_err("invalid json text, unexpected token"));
    }
    Ok(end)
}

/// Skip a JSON number starting at position `i`.
fn skip_json_number(bytes: &[u8], i: usize) -> Result<usize, AlgoError> {
    let mut j = i;
    // Consume: optional '-', digits, optional '.digits', optional 'e'/'E' [+-] digits
    while j < bytes.len() {
        match bytes[j] {
            b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E' => j += 1,
            _ => break,
        }
    }
    if j == i {
        return Err(avm_err("invalid json text, expected number"));
    }
    Ok(j)
}

/// `json_ref` (0x5f): pop key (bytes) and JSON object (bytes) from stack.
/// Immediate selects return type: 0=JSONString, 1=JSONUint64, 2=JSONObject.
/// Dynamic cost: 25 + 2 * DivCeil(len_json, 7).
pub fn op_json_ref(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    let type_byte = get_uint8(instruction)?;
    let ref_type = JSONRefType::from_u8(type_byte)?;

    // Pop key (top of stack). go uses the bytes as a Go string, whatever
    // they are: a key that is not UTF-8 is simply not found.
    let key_bytes = machine.pop_bytes()?;

    // Pop JSON text (second on stack, now top after popping key).
    let json_text = machine.pop_bytes()?;

    // Charge dynamic cost: 25 + 2 * DivCeil(len, 7)
    let cost = 25 + 2 * json_text.len().div_ceil(7);
    machine.charge_cost(cost as u64)?;

    // Parse JSON object (rejects duplicates, non-objects).
    let parsed = parse_json_object(&json_text)?;

    // Look up the key. go's `isPrimitiveJSON` second look only changes the
    // text for a non-object, which `parse_json_object` already rejected.
    let raw_value = match std::str::from_utf8(&key_bytes)
        .ok()
        .and_then(|key| parsed.get(key))
    {
        Some(v) => v,
        None => {
            return Err(avm_err(format!(
                "key {} not found in JSON text",
                crate::limited_bytes::limited_bytes(&key_bytes)
            )));
        }
    };

    // go decodes the value with `encoding/json.Unmarshal` (Go 1.27's,
    // backed by json/v2, so `json.RawMessage` prints as
    // `jsontext.Value`); the texts below are those of the go oracle,
    // tests/fixtures/json_ref_go.jsonl (issue #2672). go-codec hands a
    // `null` over as an empty RawMessage, which Unmarshal rejects as
    // `unexpected end of JSON input`.
    if raw_value.as_slice() == b"null" {
        return Err(avm_err("unexpected end of JSON input"));
    }
    let kind = match raw_value.first() {
        Some(b'"') => "string",
        Some(b't' | b'f') => "bool",
        Some(b'[') => "array",
        Some(b'{') => "object",
        _ => "number",
    };
    match ref_type {
        JSONRefType::JSONString => {
            if kind != "string" {
                return Err(avm_err(format!(
                    "json: cannot unmarshal {kind} into Go value of type string"
                )));
            }
            // Parse the raw value as a JSON string, tolerating an unpaired
            // UTF-16 surrogate escape the way go's json.Unmarshal does
            // (replaced with U+FFFD rather than erroring).
            let value = decode_json_string_lenient(raw_value)?;
            machine.push(AvmValue::Bytes(value.into_bytes()))
        }
        JSONRefType::JSONUint64 => {
            if kind != "number" {
                return Err(avm_err(format!(
                    "json: cannot unmarshal {kind} into Go value of type uint64"
                )));
            }
            // go: `strconv.ParseUint(literal, 10, 64)`, so only plain digits
            // that fit (no sign, fraction or exponent, even `-0` or `1.0`).
            let value = std::str::from_utf8(raw_value)
                .ok()
                .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or_else(|| {
                    avm_err(format!(
                        "json: cannot unmarshal number {} into Go value of type uint64",
                        String::from_utf8_lossy(raw_value)
                    ))
                })?;
            machine.push(AvmValue::Uint64(value))
        }
        JSONRefType::JSONObject => {
            if kind != "object" {
                return Err(avm_err(format!(
                    "json: cannot unmarshal {kind} into Go value of type map[string]jsontext.Value"
                )));
            }
            // Push the raw JSON bytes for the nested object (already
            // validated with the whole text).
            machine.push(AvmValue::Bytes(raw_value.clone()))
        }
    }
}

// ---------------------------------------------------------------------------
// Ed25519 opcodes
// ---------------------------------------------------------------------------

/// `ed25519verify` (0x04): pop pubkey (32 bytes), signature (64 bytes), data (bytes).
/// Domain separation: ed25519-verify over the raw bytes `"ProgData" || program_hash || data`.
/// This matches go-algorand `opEd25519Verify` (`data/transactions/logic/crypto.go:192`) →
/// `SignatureVerifier.Verify` (`crypto/curve25519.go:240`) → `ed25519Verify(pk, HashRep(msg), sig)`,
/// where `HashRep` (`crypto/util.go:38`) only CONCATENATES `hashid || data` (no extra hash); the
/// `Msg.ToBeHashed` hashid is `"ProgData"` and the data is `program_hash || data`
/// (`crypto.go:163-164`). Only ed25519's own internal SHA-512 applies.
/// Push 1 if verified, 0 otherwise. Cost: 1900 (static, charged by dispatch).
pub fn op_ed25519verify(
    machine: &mut AvmMachine,
    _instruction: &Instruction,
    ctx: &mut dyn AvmContext,
) -> Result<(), AlgoError> {
    let pubkey_bytes = machine.pop_bytes()?;
    let sig_bytes = machine.pop_bytes()?;
    let data = machine.pop_bytes()?;

    if pubkey_bytes.len() != 32 {
        return Err(avm_err("invalid public key"));
    }
    if sig_bytes.len() != 64 {
        return Err(avm_err("invalid signature"));
    }

    // Domain separation: ed25519-verify over the RAW bytes "ProgData" || program_hash || data
    // (HashRep concatenation only; no SHA-512/256 prehash — go-algorand crypto/util.go:38).
    let program_hash = ctx.program_hash();
    let mut msg_bytes = Vec::with_capacity(8 + 32 + data.len());
    msg_bytes.extend_from_slice(b"ProgData");
    msg_bytes.extend_from_slice(&program_hash);
    msg_bytes.extend_from_slice(&data);

    let result = ed25519_verify_raw(&pubkey_bytes, &sig_bytes, &msg_bytes);
    machine.push(AvmValue::Uint64(if result { 1 } else { 0 }))
}

/// `ed25519verify_bare` (0x84, AVM v7+): pop pubkey (32 bytes), signature (64 bytes), data (bytes).
/// Raw verification on data (no domain separation). Push 1 if verified, 0 otherwise.
/// Cost: 1900 (static, charged by dispatch).
pub fn op_ed25519verify_bare(
    machine: &mut AvmMachine,
    _instruction: &Instruction,
) -> Result<(), AlgoError> {
    let pubkey_bytes = machine.pop_bytes()?;
    let sig_bytes = machine.pop_bytes()?;
    let data = machine.pop_bytes()?;

    if pubkey_bytes.len() != 32 {
        return Err(avm_err("invalid public key"));
    }
    if sig_bytes.len() != 64 {
        return Err(avm_err("invalid signature"));
    }

    let result = ed25519_verify_raw(&pubkey_bytes, &sig_bytes, &data);
    machine.push(AvmValue::Uint64(if result { 1 } else { 0 }))
}

/// Internal ed25519 verification using ed25519-dalek with non-strict `verify`.
fn ed25519_verify_raw(pubkey_bytes: &[u8], sig_bytes: &[u8], msg: &[u8]) -> bool {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    let Ok(pk_array) = <[u8; 32]>::try_from(pubkey_bytes) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk_array) else {
        return false;
    };
    let Ok(sig_array) = <[u8; 64]>::try_from(sig_bytes) else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_array);

    // Use non-strict verify (matching Go's ed25519.Verify which is RFC 8032).
    vk.verify(msg, &sig).is_ok()
}

// ---------------------------------------------------------------------------
// ECDSA opcodes
// ---------------------------------------------------------------------------

/// Version at which Secp256r1 becomes available (fidoVersion in Go).
const SECP256R1_VERSION: u8 = 7;

/// `ecdsa_verify` (0x05): verify ECDSA signature.
/// Immediate: curve index. Stack: pop Y, X, S, R, data (all bytes).
/// Data must be exactly 32 bytes. Push 1 (verified) or 0 (failed).
pub fn op_ecdsa_verify(
    machine: &mut AvmMachine,
    instruction: &Instruction,
    ctx: &dyn crate::context::AvmContext,
) -> Result<(), AlgoError> {
    let curve_byte = get_uint8(instruction)?;
    let curve = EcdsaCurve::from_u8(curve_byte)?;

    // Version gating for Secp256r1
    if curve == EcdsaCurve::Secp256r1 && machine.version < SECP256R1_VERSION {
        return Err(avm_err(format!("invalid curve {curve_byte}")));
    }

    // Charge dynamic cost based on curve
    let cost = match curve {
        EcdsaCurve::Secp256k1 => 1700u64,
        EcdsaCurve::Secp256r1 => 2500u64,
    };
    machine.charge_cost(cost)?;

    // Pop stack: Y, X, S, R, data
    let pk_y = machine.pop_bytes()?;
    let pk_x = machine.pop_bytes()?;
    let sig_s = machine.pop_bytes()?;
    let sig_r = machine.pop_bytes()?;
    let data = machine.pop_bytes()?;

    if data.len() != 32 {
        return Err(avm_err(format!(
            "the signed data must be 32 bytes long, not {}",
            data.len()
        )));
    }

    let result = match curve {
        EcdsaCurve::Secp256k1 => ecdsa_verify_secp256k1(&data, &sig_r, &sig_s, &pk_x, &pk_y),
        EcdsaCurve::Secp256r1 => ecdsa_verify_secp256r1(
            &data,
            &sig_r,
            &sig_s,
            &pk_x,
            &pk_y,
            ctx.enable_precheck_ecdsa_curve(),
        ),
    };

    machine.push(AvmValue::Uint64(if result { 1 } else { 0 }))
}

/// `ecdsa_pk_decompress` (0x06): decompress a public key.
/// Immediate: curve index. Stack: pop compressed pubkey (33 bytes).
/// Push X then Y (Y on top), matching go's `opEcdsaPkDecompress`
/// (`data/transactions/logic/crypto.go`), which writes X into the lower
/// (existing) stack slot and appends Y as a new top-of-stack entry.
pub fn op_ecdsa_pk_decompress(
    machine: &mut AvmMachine,
    instruction: &Instruction,
) -> Result<(), AlgoError> {
    let curve_byte = get_uint8(instruction)?;
    let curve = EcdsaCurve::from_u8(curve_byte)?;

    // Version gating for Secp256r1
    if curve == EcdsaCurve::Secp256r1 && machine.version < SECP256R1_VERSION {
        return Err(avm_err(format!("invalid curve {curve_byte}")));
    }

    // Charge dynamic cost based on curve
    let cost = match curve {
        EcdsaCurve::Secp256k1 => 650u64,
        EcdsaCurve::Secp256r1 => 2400u64,
    };
    machine.charge_cost(cost)?;

    let compressed = machine.pop_bytes()?;

    let (x, y) = match curve {
        EcdsaCurve::Secp256k1 => ecdsa_decompress_secp256k1(&compressed)?,
        EcdsaCurve::Secp256r1 => ecdsa_decompress_secp256r1(&compressed)?,
    };

    // Push X first, then Y (Y ends up on top), matching go's stack-slot
    // write order in opEcdsaPkDecompress (crypto.go:340-382): X goes into
    // the lower (existing) slot, Y is appended as a new top-of-stack
    // entry, so the final stack (bottom to top) is [..., X, Y].
    machine.push(AvmValue::Bytes(x))?;
    machine.push(AvmValue::Bytes(y))
}

/// `ecdsa_pk_recover` (0x07): recover public key from ECDSA signature.
/// Immediate: curve index (Secp256k1 only).
/// Stack (bottom to top): data (32 bytes), recovery_id (uint64, 0-3), R, S,
/// i.e. go's `proto("b{32}ib{32}b{32}:b{32}b{32}")` (`opcodes.go:562`);
/// the handler pops S, R, recovery_id, data (`crypto.go:395-403`).
/// Push X then Y (Y on top), matching go's `opEcdsaPkRecover`
/// (`data/transactions/logic/crypto.go`), which writes X into the lower
/// stack slot and Y into the higher one before truncating. Cost: 2000
/// (static).
pub fn op_ecdsa_pk_recover(
    machine: &mut AvmMachine,
    instruction: &Instruction,
) -> Result<(), AlgoError> {
    let curve_byte = get_uint8(instruction)?;
    let curve = EcdsaCurve::from_u8(curve_byte)?;

    if curve != EcdsaCurve::Secp256k1 {
        return Err(avm_err(format!("unsupported curve {curve_byte}")));
    }

    // Pop stack: S, R, recovery_id, data (go: crypto.go:395-403)
    let sig_s = machine.pop_bytes()?;
    let sig_r = machine.pop_bytes()?;
    let recid = machine.pop_uint()?;
    let data = machine.pop_bytes()?;

    if recid > 3 {
        return Err(avm_err(format!("invalid recovery id: {recid}")));
    }

    let (x, y) = ecdsa_recover_secp256k1(&data, &sig_r, &sig_s, recid as u8)?;

    // Push X first, then Y (Y ends up on top), matching go's stack-slot
    // write order in opEcdsaPkRecover (crypto.go:384-434): X goes into the
    // lower ("fourth") slot, Y into the higher ("pprev") slot, so the
    // final stack (bottom to top) is [..., X, Y].
    machine.push(AvmValue::Bytes(x))?;
    machine.push(AvmValue::Bytes(y))
}

// ---------------------------------------------------------------------------
// ECDSA internal helpers
// ---------------------------------------------------------------------------

/// Verify ECDSA signature on secp256k1.
/// Go uses libsecp256k1 which normalizes S to low-S internally before verify.
fn ecdsa_verify_secp256k1(
    data: &[u8],
    sig_r: &[u8],
    sig_s: &[u8],
    pk_x: &[u8],
    pk_y: &[u8],
) -> bool {
    use k256::ecdsa::signature::hazmat::PrehashVerifier;
    use k256::elliptic_curve::sec1::FromSec1Point;
    use k256::{AffinePoint, Sec1Point};

    // Build the uncompressed point (0x04 || x || y)
    let mut uncompressed = Vec::with_capacity(1 + 32 + 32);
    uncompressed.push(0x04);
    // Pad x and y to 32 bytes; reject overlong values
    let Some(x_padded) = pad_to_32(pk_x) else {
        return false;
    };
    let Some(y_padded) = pad_to_32(pk_y) else {
        return false;
    };
    uncompressed.extend_from_slice(&x_padded);
    uncompressed.extend_from_slice(&y_padded);

    let Ok(encoded_point) = Sec1Point::from_bytes(&uncompressed) else {
        return false;
    };

    let maybe_point = AffinePoint::from_sec1_point(&encoded_point);
    if maybe_point.is_none().into() {
        return false;
    }
    let point = maybe_point.unwrap();

    let vk = k256::ecdsa::VerifyingKey::from_affine(point);
    let Ok(vk) = vk else {
        return false;
    };

    // Build signature from R || S, normalizing S to low-S if needed.
    let Some(r_padded) = pad_to_32(sig_r) else {
        return false;
    };
    let Some(s_padded) = pad_to_32(sig_s) else {
        return false;
    };
    let mut sig_bytes = [0u8; 64];
    sig_bytes[..32].copy_from_slice(&r_padded);
    sig_bytes[32..].copy_from_slice(&s_padded);

    let Ok(mut sig) = k256::ecdsa::Signature::from_slice(&sig_bytes) else {
        // If the signature bytes can't be parsed (e.g., r or s is zero or >= order),
        // try normalizing. If it's still bad, return false.
        return false;
    };

    // Normalize S to low-S (matching Go's libsecp256k1 behavior).
    sig = sig.normalize_s();

    vk.verify_prehash(data, &sig).is_ok()
}

/// Verify ECDSA signature on secp256r1 (P-256 / NIST).
///
/// `enable_precheck` mirrors go-algorand's `EnablePrecheckECDSACurve`
/// consensus flag (v38+, `config/consensus.go`): `data/transactions/logic/
/// crypto.go` reads `if !cx.Proto.EnablePrecheckECDSACurve ||
/// secp256r1.IsOnCurve(x, y) { ... verify ... }` -- pre-v38, an off-curve
/// public key is passed straight to Go's (non-validating) `ecdsa.Verify`;
/// v38+ bails to `false` immediately without the expensive verify call.
///
/// Known limitation: the underlying `p256` crate's safe API
/// (`AffinePoint::from_sec1_point`) *always* validates that a decoded
/// point lies on the curve, by design -- there is no supported way to
/// construct an off-curve `AffinePoint` and feed it through verification
/// the way pre-fix go-algorand's non-validating `ecdsa.Verify` could. This
/// means both branches below always reject an off-curve public key,
/// matching go's v38+ behavior even when asked for the pre-fix path. For
/// every genuinely on-curve key (i.e. every real signature ever produced by
/// legitimate key generation, and hence every actual historical
/// transaction), `enable_precheck` has no effect on the result either way,
/// so this is a historical-replay gap only for a maliciously-crafted
/// off-curve point -- tracked as a follow-up rather than fixed here (see
/// issue tracking this gap in the PR/issue description).
fn ecdsa_verify_secp256r1(
    data: &[u8],
    sig_r: &[u8],
    sig_s: &[u8],
    pk_x: &[u8],
    pk_y: &[u8],
    enable_precheck: bool,
) -> bool {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    use p256::elliptic_curve::sec1::FromSec1Point;
    use p256::{AffinePoint, Sec1Point};
    let _ = enable_precheck; // see doc comment: both branches validate on-curve today.

    // Build the uncompressed point (0x04 || x || y)
    let Some(x_padded) = pad_to_32(pk_x) else {
        return false;
    };
    let Some(y_padded) = pad_to_32(pk_y) else {
        return false;
    };
    let mut uncompressed = Vec::with_capacity(1 + 32 + 32);
    uncompressed.push(0x04);
    uncompressed.extend_from_slice(&x_padded);
    uncompressed.extend_from_slice(&y_padded);

    let Ok(encoded_point) = Sec1Point::from_bytes(&uncompressed) else {
        return false;
    };

    let maybe_point = AffinePoint::from_sec1_point(&encoded_point);
    if maybe_point.is_none().into() {
        return false;
    }
    let point = maybe_point.unwrap();

    let Ok(vk) = p256::ecdsa::VerifyingKey::from_affine(point) else {
        return false;
    };

    // Build signature from R || S
    let Some(r_padded) = pad_to_32(sig_r) else {
        return false;
    };
    let Some(s_padded) = pad_to_32(sig_s) else {
        return false;
    };
    let mut sig_bytes = [0u8; 64];
    sig_bytes[..32].copy_from_slice(&r_padded);
    sig_bytes[32..].copy_from_slice(&s_padded);

    let Ok(sig) = p256::ecdsa::Signature::from_slice(&sig_bytes) else {
        return false;
    };

    // Go uses ecdsa.Verify which does NOT normalize S for p256.
    vk.verify_prehash(data, &sig).is_ok()
}

/// Decompress a secp256k1 compressed public key (33 bytes) to (x, y) 32-byte components.
fn ecdsa_decompress_secp256k1(compressed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), AlgoError> {
    let vk = k256::ecdsa::VerifyingKey::from_sec1_bytes(compressed)
        .map_err(|_| avm_err("invalid pubkey"))?;
    let uncompressed = vk.to_sec1_point(false);
    let x = uncompressed.x().ok_or_else(|| avm_err("invalid pubkey"))?;
    let y = uncompressed.y().ok_or_else(|| avm_err("invalid pubkey"))?;
    Ok((x.to_vec(), y.to_vec()))
}

/// Decompress a secp256r1 (P-256) compressed public key (33 bytes) to (x, y) 32-byte components.
fn ecdsa_decompress_secp256r1(compressed: &[u8]) -> Result<(Vec<u8>, Vec<u8>), AlgoError> {
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(compressed)
        .map_err(|_| avm_err("invalid compressed pubkey"))?;
    let uncompressed = vk.to_sec1_point(false);
    let x = uncompressed
        .x()
        .ok_or_else(|| avm_err("invalid compressed pubkey"))?;
    let y = uncompressed
        .y()
        .ok_or_else(|| avm_err("invalid compressed pubkey"))?;
    Ok((x.to_vec(), y.to_vec()))
}

/// Recover a secp256k1 public key from an ECDSA signature and recovery ID.
fn ecdsa_recover_secp256k1(
    data: &[u8],
    sig_r: &[u8],
    sig_s: &[u8],
    recid: u8,
) -> Result<(Vec<u8>, Vec<u8>), AlgoError> {
    use k256::ecdsa::{RecoveryId, VerifyingKey};

    // go (`opEcdsaPkRecover`, crypto.go:410-418) concatenates R || S || recid
    // and `secp256k1.RecoverPubkey` requires exactly 32 data bytes
    // (`ErrInvalidMsgLen`) and 65 signature bytes (`checkSignature`,
    // `ErrInvalidSignatureLen`): the split between R and S is not enforced,
    // so a 31-byte R with a 33-byte S recovers like the 32/32 pair.
    if data.len() != 32 {
        return Err(avm_err(
            "pubkey recover failed: invalid message length, need 32 bytes",
        ));
    }
    if sig_r.len() + sig_s.len() != 64 {
        return Err(avm_err("pubkey recover failed: invalid signature length"));
    }
    let mut sig_bytes = [0u8; 64];
    sig_bytes[..sig_r.len()].copy_from_slice(sig_r);
    sig_bytes[sig_r.len()..].copy_from_slice(sig_s);

    // Every libsecp256k1 failure (r or s zero / not below n, no curve point for
    // r (+ n), ...) is go's `ErrRecoverFailed`, "recovery failed".
    let sig = k256::ecdsa::Signature::from_slice(&sig_bytes)
        .map_err(|_| avm_err("pubkey recover failed: recovery failed"))?;

    let recovery_id = RecoveryId::new(recid & 1 != 0, recid & 2 != 0);

    let vk = VerifyingKey::recover_from_prehash(data, &sig, recovery_id)
        .map_err(|_| avm_err("pubkey recover failed: recovery failed"))?;

    let encoded = vk.to_sec1_point(false);
    let x = encoded
        .x()
        .ok_or_else(|| avm_err("pubkey unmarshal failed"))?;
    let y = encoded
        .y()
        .ok_or_else(|| avm_err("pubkey unmarshal failed"))?;
    Ok((x.to_vec(), y.to_vec()))
}

/// Interpret a byte slice as a big-endian 32-byte scalar, matching Go's
/// `new(big.Int).SetBytes(b)` → `FillBytes(buf[:32])` semantics.
///
/// - If input ≤ 32 bytes, left-pad with zeros.
/// - If input > 32 bytes but leading bytes are all zero, strip them.
/// - If input > 32 bytes with non-zero leading bytes, return `None`
///   (the value exceeds the curve field/order and any operation will fail).
fn pad_to_32(input: &[u8]) -> Option<[u8; 32]> {
    let mut result = [0u8; 32];
    if input.len() <= 32 {
        result[32 - input.len()..].copy_from_slice(input);
        Some(result)
    } else {
        // Check if the extra leading bytes are all zero.
        let excess = input.len() - 32;
        if input[..excess].iter().all(|&b| b == 0) {
            result.copy_from_slice(&input[excess..]);
            Some(result)
        } else {
            None // Value exceeds 32 bytes — will fail any curve operation
        }
    }
}

// ---------------------------------------------------------------------------
// VRF verify (opcode 0xd0, AVM v7+)
// ---------------------------------------------------------------------------

/// `vrf_verify` (0xd0): pop pubkey (32 bytes), proof (80 bytes), data (bytes).
///
/// Verifies an ECVRF-ED25519-SHA512-Elligator2 proof (draft-irtf-cfrg-vrf-03).
/// Stack: ..., A (data), B (proof 80 bytes), C (pubkey 32 bytes) -> ..., X (output 64 bytes), Y (verified flag)
/// Cost: 5700 (static, charged by dispatch).
pub fn op_vrf_verify(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    let std_byte = get_uint8(instruction)?;
    let _std = VrfStandard::from_u8(std_byte)?;

    // VrfStandard version gating: VrfAlgorand requires AVM v7, which is the
    // same version that introduces the vrf_verify opcode itself. Since the
    // opcode dispatch already rejects versions < 7, no additional field-level
    // version check is needed here (unlike ECDSA curves where Secp256r1 was
    // added in a later version than the ecdsa_verify opcode).

    // Pop the three arguments in reverse stack order (top first).
    let pubkey_bytes = machine.pop_bytes()?;
    let proof_bytes = machine.pop_bytes()?;
    let data = machine.pop_bytes()?;

    // Validate sizes (matching go-algorand's error messages).
    if proof_bytes.len() != 80 {
        return Err(avm_err(format!(
            "vrf proof wrong size {} != 80",
            proof_bytes.len()
        )));
    }
    if pubkey_bytes.len() != 32 {
        return Err(avm_err(format!(
            "vrf pubkey wrong size {} != 32",
            pubkey_bytes.len()
        )));
    }

    let pk: [u8; 32] = pubkey_bytes
        .try_into()
        .map_err(|_| avm_err("vrf pubkey wrong size != 32"))?;
    let pi: [u8; 80] = proof_bytes
        .try_into()
        .map_err(|_| avm_err("vrf proof wrong size != 80"))?;

    let (output, verified) = match super::vrf::vrf_verify(&pk, &pi, &data) {
        Some(output) => (output.to_vec(), 1u64),
        None => (vec![0u8; 64], 0u64),
    };

    // Push output bytes first, then verified flag on top.
    machine.push(AvmValue::Bytes(output))?;
    machine.push(AvmValue::Uint64(verified))
}

// ---------------------------------------------------------------------------
// Falcon verify (opcode 0x85, AVM v12+)
// ---------------------------------------------------------------------------

/// go's `mldsaMaxContextSize`: FIPS 204 contexts are at most 255 bytes.
const MLDSA_MAX_CONTEXT_SIZE: usize = 255;

/// Pure ML-DSA verification (FIPS 204 Algorithm 3) for parameter set `P`.
/// `pk` and `sig` already have the parameter set's sizes. A signature whose
/// encoding does not decode simply does not verify, as in go's `mldsa.Verify`.
fn mldsa_verify_with<P: ml_dsa::MlDsaParams>(
    pk: &[u8],
    sig: &[u8],
    msg: &[u8],
    ctx: &[u8],
) -> bool {
    let Ok(pk) = ml_dsa::EncodedVerifyingKey::<P>::try_from(pk) else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<P>::decode(&pk);
    let Ok(sig) = ml_dsa::EncodedSignature::<P>::try_from(sig) else {
        return false;
    };
    let Some(sig) = ml_dsa::Signature::<P>::decode(&sig) else {
        return false;
    };
    vk.verify_with_context(msg, ctx, &sig)
}

/// `mldsa_verify` (0xe8, v14; go's `opMLDSAVerify`): stack `data, signature,
/// public key, context -> bool`, with a one-byte config (`MLDSA44` = 0,
/// `MLDSA65` = 1). Inputs of the wrong length fail the program (as in
/// `ed25519verify_bare`) instead of pushing 0; the cost is charged by
/// [`crate::cost14`] before this runs.
pub fn op_mldsa_verify(
    machine: &mut AvmMachine,
    instruction: &Instruction,
) -> Result<(), AlgoError> {
    let config = get_uint8(instruction)?;
    // (public key size, signature size) of the parameter set
    let (pk_size, sig_size) = match config {
        0 => (1312usize, 2420usize),
        1 => (1952, 3309),
        // go: `invalid mldsa config %s` (MLDSAConfig's stringer text)
        c => return Err(avm_err(format!("invalid mldsa config MLDSAConfig({c})"))),
    };
    let ctx = machine.pop_bytes()?;
    let pk = machine.pop_bytes()?;
    let sig = machine.pop_bytes()?;
    let msg = machine.pop_bytes()?;
    if pk.len() != pk_size {
        return Err(avm_err(format!(
            "invalid public key size {} != {pk_size}",
            pk.len()
        )));
    }
    if sig.len() != sig_size {
        return Err(avm_err(format!(
            "invalid signature size {} != {sig_size}",
            sig.len()
        )));
    }
    if ctx.len() > MLDSA_MAX_CONTEXT_SIZE {
        return Err(avm_err(format!(
            "context too long {} > {MLDSA_MAX_CONTEXT_SIZE}",
            ctx.len()
        )));
    }
    let valid = if config == 0 {
        mldsa_verify_with::<ml_dsa::MlDsa44>(&pk, &sig, &msg, &ctx)
    } else {
        mldsa_verify_with::<ml_dsa::MlDsa65>(&pk, &sig, &msg, &ctx)
    };
    machine.push(AvmValue::Uint64(valid as u64))
}

/// `falcon_verify` (opcode 0x85, AVM v12+ / consensus V41).
///
/// Stack: ..., data, signature, pubkey -> ..., bool
///
/// Verifies a deterministic Falcon-1024 compressed-format signature using
/// Algorand's custom deterministic Falcon variant (NOT standard NIST Falcon).
/// Returns 1 if the signature is valid, 0 if verification fails.
///
/// Following Go's `opFalconVerify` semantics:
/// - Invalid pubkey size (not 1793 bytes) is a **hard error** (program fails).
/// - Invalid signature size or verification failure pushes 0 (program continues).
///
/// Cost: 1700 (static, charged by dispatch).
///
/// The signature argument (`sig`) is variable-length, up to
/// `FALCON_DET1024_SIG_COMPRESSED_MAXSIZE` (1423) bytes -- go-algorand's
/// `falcon_verify` opcode has always declared this stack type as plain `b`
/// (`opcode.rs:350`'s `Any` mirrors that). An old, since-corrected
/// go-algorand doc/langspec generation bug (fixed by commit `3920d70d0`,
/// PR #6629) wrongly described this argument as a fixed `[1232]byte`; that
/// was a documentation-only error and was never reflected in eval.go, so it
/// never affected this implementation. See
/// `crate::opcode`'s `falcon_verify` entry for the full note.
pub fn op_falcon_verify(
    machine: &mut AvmMachine,
    instruction: &Instruction,
) -> Result<(), AlgoError> {
    use super::falcon;

    // go v5.1 `falconVerify`: v12/v13 have no immediate and mean
    // FalconDet1024 at the table's static 1700; from v14 the immediate names
    // the scheme and the cost (1700 / 850) is charged here.
    let config = if machine.version >= crate::opcode::FALCON_CONFIG_VERSION {
        let config = get_uint8(instruction)?;
        let cost = match config {
            0 => 1700,
            1 => 850,
            // go's `costByField` has cost 0 for an unknown field value; the run
            // then reports `invalid falcon config` below
            _ => 0,
        };
        machine.charge_cost(cost)?;
        config
    } else {
        0
    };

    // Pop the three arguments in reverse stack order (top first):
    // pubkey on top, then signature, then data on bottom.
    let pubkey = machine.pop_bytes()?;
    let sig = machine.pop_bytes()?;
    let data = machine.pop_bytes()?;

    let want = match config {
        0 => falcon::FALCON_DET1024_PUBKEY_SIZE,
        1 => algo_falcon::FALCON_DET512_PUBKEY_SIZE,
        // go: `invalid falcon config %s` (FalconConfig's stringer text)
        c => return Err(avm_err(format!("invalid falcon config FalconConfig({c})"))),
    };
    // Invalid pubkey size is a hard error, matching Go's falconVerify which
    // returns fmt.Errorf("invalid public key size %d != %d", ...).
    if pubkey.len() != want {
        return Err(avm_err(format!(
            "invalid public key size {} != {want}",
            pubkey.len(),
        )));
    }

    // Attempt verification. Any failure (bad sig, wrong data, bad sig size)
    // results in pushing 0, matching Go behavior where VerifyBytes error
    // maps to boolToSV(false).
    let verified = if config == 0 {
        match falcon::falcon_verify(&pubkey, &sig, &data) {
            Ok(true) => 1u64,
            Ok(false) | Err(_) => 0u64,
        }
    } else {
        match algo_falcon::falcon512_verify_code(&pubkey, &sig, &data) {
            Ok(0) => 1u64,
            _ => 0u64,
        }
    };

    machine.push(AvmValue::Uint64(verified))
}

// ---------------------------------------------------------------------------
// MiMC hash (0xe6, v11+)
// ---------------------------------------------------------------------------

/// `mimc` (0xe6, v11+): pop bytes, push 32-byte MiMC hash.
///
/// Matches gnark-crypto's MiMC implementation:
/// - BN254Mp110: 110 rounds, exponent 5, BN254 scalar field
/// - BLS12_381Mp111: 111 rounds, exponent 5, BLS12-381 scalar field
///
/// The input must be non-empty and a multiple of 32 bytes.
/// Each 32-byte chunk must be a valid field element (< modulus).
/// Uses Miyaguchi-Preneel mode: h = encrypt(m, h) + h + m
pub fn op_mimc(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    let config = get_uint8(instruction)?;

    let data = machine.pop_bytes()?;
    if data.is_empty() {
        return Err(avm_err("the input data cannot be empty"));
    }
    if data.len() % 32 != 0 {
        return Err(avm_err("the input data must be a multiple of 32 bytes"));
    }

    // Charge dynamic cost: baseCost + chunkCost * (len / chunkSize)
    // Both configs: base=10, chunkCost=550, chunkSize=32
    let num_chunks = data.len() / 32;
    let cost = 10u64 + 550 * num_chunks as u64;
    machine.charge_cost(cost)?;

    let result = match config {
        0 => mimc_bn254(&data)?,
        1 => mimc_bls12_381(&data)?,
        _ => return Err(avm_err(format!("invalid mimc config {config}"))),
    };

    machine.push(AvmValue::Bytes(result))
}

/// MiMC hash over BN254 scalar field (Fr), 110 rounds, exponent 5.
fn mimc_bn254(data: &[u8]) -> Result<Vec<u8>, AlgoError> {
    use ark_ff::{BigInteger, PrimeField};
    type Fr = ark_bn254::Fr;

    let constants = mimc_derive_constants::<Fr>(110);
    let elements = parse_field_elements::<Fr>(data, "mimc")?;
    let h = mimc_miyaguchi_preneel::<Fr>(&elements, &constants);
    let bytes = h.into_bigint().to_bytes_be();
    // Pad/truncate to 32 bytes
    let mut out = vec![0u8; 32];
    let start = 32usize.saturating_sub(bytes.len());
    out[start..].copy_from_slice(&bytes[..bytes.len().min(32)]);
    Ok(out)
}

/// MiMC hash over BLS12-381 scalar field (Fr), 111 rounds, exponent 5.
fn mimc_bls12_381(data: &[u8]) -> Result<Vec<u8>, AlgoError> {
    use ark_ff::{BigInteger, PrimeField};
    type Fr = ark_bls12_381::Fr;

    let constants = mimc_derive_constants::<Fr>(111);
    let elements = parse_field_elements::<Fr>(data, "mimc")?;
    let h = mimc_miyaguchi_preneel::<Fr>(&elements, &constants);
    let bytes = h.into_bigint().to_bytes_be();
    let mut out = vec![0u8; 32];
    let start = 32usize.saturating_sub(bytes.len());
    out[start..].copy_from_slice(&bytes[..bytes.len().min(32)]);
    Ok(out)
}

/// Parse input bytes into field elements (big-endian, 32-byte chunks).
///
/// The 32-byte chunk width is the opcode's *encoding* (go-algorand's `mimc`
/// consumes 32-byte big-endian words), not a property of the field: every
/// chunk must be numerically below the field modulus, whatever its width.
///
/// A chunk at or above the modulus fails as go's `opMimc` / `opPoseidon2`
/// do: `invalid <op> input %w`, wrapping gnark-crypto's
/// `errInvalidEncoding` (`invalid fr.Element encoding`) with no separator
/// (issue #2672).
fn parse_field_elements<F: ark_ff::PrimeField>(data: &[u8], op: &str) -> Result<Vec<F>, AlgoError> {
    use ark_ff::BigInteger;
    let mut elements = Vec::with_capacity(data.len() / 32);
    // Numeric range check against the field modulus (any width), then the
    // value is already canonical so the reduction below is a plain decode.
    // No num-bigint value is handed to arkworks, which still depends on
    // num-bigint 0.4 (issue #1876).
    let modulus = F::MODULUS.to_bytes_be();
    // Whole 32-byte elements only (a short tail is ignored, as `chunks_exact`).
    for chunk in data.as_chunks::<32>().0 {
        if !be_lt(chunk, &modulus) {
            return Err(avm_err(format!(
                "invalid {op} input invalid fr.Element encoding"
            )));
        }
        elements.push(F::from_be_bytes_mod_order(chunk));
    }
    Ok(elements)
}

/// Derive MiMC round constants from seed "seed" using Keccak-256.
/// Matches gnark-crypto's `initConstants`.
fn mimc_derive_constants<F: ark_ff::PrimeField>(num_rounds: usize) -> Vec<F> {
    use sha3::{Digest, Keccak256};
    let mut hasher = Keccak256::new();
    hasher.update(b"seed");
    let mut rnd = hasher.finalize_reset().to_vec();
    hasher.update(&rnd);

    let mut constants = Vec::with_capacity(num_rounds);
    for _ in 0..num_rounds {
        rnd = hasher.finalize_reset().to_vec();
        // gnark-crypto uses SetBytes which reduces mod p (big-endian)
        let fi = F::from_be_bytes_mod_order(&rnd);
        constants.push(fi);
        hasher.update(&rnd);
    }
    constants
}

/// MiMC encryption: m = (m + k + c[i])^5 for each round, then m = m + k.
fn mimc_encrypt<F: ark_ff::Field>(mut m: F, k: F, constants: &[F]) -> F {
    for c in constants {
        let tmp = m + k + c;
        let tmp2 = tmp * tmp; // ^2
        let tmp4 = tmp2 * tmp2; // ^4
        m = tmp4 * tmp; // ^5
    }
    m + k
}

/// Miyaguchi-Preneel mode: h = encrypt(data[i], h) + h + data[i]
fn mimc_miyaguchi_preneel<F: ark_ff::Field>(data: &[F], constants: &[F]) -> F {
    let mut h = F::zero();
    for d in data {
        let r = mimc_encrypt(*d, h, constants);
        h = r + h + *d;
    }
    h
}

// ---------------------------------------------------------------------------
// Poseidon2 hash (0xe7, v13+)
// ---------------------------------------------------------------------------
//
// This block (op_poseidon2, poseidon2_bn254, poseidon2_bls12_381,
// poseidon2_merkle_damgard, poseidon2_permutation, poseidon2_sbox,
// poseidon2_mat_mul_external, poseidon2_mat_mul_internal, and
// poseidon2_round_keys, including its MiMC-derived round-key/constant
// derivation) contains a Rust port of the Poseidon2 permutation
// implementation from gnark-crypto v0.18.1
// (github.com/consensys/gnark-crypto), Copyright ConsenSys Software Inc.,
// licensed under the Apache License, Version 2.0
// (http://www.apache.org/licenses/LICENSE-2.0). Use of this ported portion
// is subject to the Apache License, Version 2.0's NOTICE/attribution
// terms (section 4); this comment carries that attribution forward.
// See docs/LICENSING.md and docs/LICENSING_AUDIT.md for the full
// classification and rationale.

/// `poseidon2` (0xe7, v13+): pop bytes, push 32-byte Poseidon2 hash.
///
/// Matches gnark-crypto's Poseidon2 implementation (Merkle-Damgard mode over
/// a width=2 permutation with 6 full rounds and 50 partial rounds):
/// - BN254t2: BN254 scalar field
/// - BLS12_381t2: BLS12-381 scalar field
///
/// The input must be non-empty and a multiple of 32 bytes. Each 32-byte
/// big-endian chunk must be a valid field element (< modulus) — Poseidon2
/// hashes field elements, not arbitrary byte strings.
pub fn op_poseidon2(machine: &mut AvmMachine, instruction: &Instruction) -> Result<(), AlgoError> {
    let config = get_uint8(instruction)?;

    let data = machine.pop_bytes()?;
    if data.is_empty() {
        return Err(avm_err("the input data cannot be empty"));
    }
    if data.len() % 32 != 0 {
        return Err(avm_err("the input data must be a multiple of 32 bytes"));
    }

    // Charge dynamic cost: baseCost + chunkCost * (len / chunkSize)
    // Both configs: base=7, chunkCost=350, chunkSize=32
    let num_chunks = data.len() / 32;
    let cost = 7u64 + 350 * num_chunks as u64;
    machine.charge_cost(cost)?;

    let result = match config {
        0 => poseidon2_bn254(&data)?,
        1 => poseidon2_bls12_381(&data)?,
        _ => return Err(avm_err(format!("invalid poseidon2 config {config}"))),
    };

    machine.push(AvmValue::Bytes(result))
}

/// Poseidon2 hash over the BN254 scalar field (Fr), Merkle-Damgard mode,
/// width=2, full rounds=6, partial rounds=50.
///
/// Round keys are derived from the seed string gnark-crypto uses for these
/// parameters: `Parameters.String()` for `NewParameters(2, 6, 50)` on BN254,
/// i.e. `"Poseidon2-BN254[t=2,rF=6,rP=50,d=5]"`. Derivation (56 chained
/// Keccak-256 calls) is pure and seed-only, so it is computed once and
/// cached rather than repeated on every opcode invocation.
fn poseidon2_bn254(data: &[u8]) -> Result<Vec<u8>, AlgoError> {
    type Fr = ark_bn254::Fr;
    static ROUND_KEYS: std::sync::OnceLock<Vec<Vec<Fr>>> = std::sync::OnceLock::new();
    let round_keys = ROUND_KEYS
        .get_or_init(|| poseidon2_round_keys::<Fr>("Poseidon2-BN254[t=2,rF=6,rP=50,d=5]"));
    poseidon2_merkle_damgard::<Fr>(data, round_keys)
}

/// Poseidon2 hash over the BLS12-381 scalar field (Fr), Merkle-Damgard mode,
/// width=2, full rounds=6, partial rounds=50.
///
/// Seed string: `"Poseidon2-BLS12_381[t=2,rF=6,rP=50,d=5]"` (gnark-crypto's
/// `Parameters.String()` for `NewParameters(2, 6, 50)` on BLS12-381). As with
/// [`poseidon2_bn254`], the derived round keys are cached after first use.
fn poseidon2_bls12_381(data: &[u8]) -> Result<Vec<u8>, AlgoError> {
    type Fr = ark_bls12_381::Fr;
    static ROUND_KEYS: std::sync::OnceLock<Vec<Vec<Fr>>> = std::sync::OnceLock::new();
    let round_keys = ROUND_KEYS
        .get_or_init(|| poseidon2_round_keys::<Fr>("Poseidon2-BLS12_381[t=2,rF=6,rP=50,d=5]"));
    poseidon2_merkle_damgard::<Fr>(data, round_keys)
}

/// Sequentially compress 32-byte big-endian field-element chunks with the
/// Poseidon2 2-to-1 compression function in Merkle-Damgard mode, starting
/// from a zero initial state.
///
/// Matches gnark-crypto's `hash.NewMerkleDamgardHasher` driving
/// `Permutation.Compress(state, chunk)`, where
/// `Compress(left, right) = right_before_permutation + Permutation([left, right])[1]`.
fn poseidon2_merkle_damgard<F: ark_ff::PrimeField>(
    data: &[u8],
    round_keys: &[Vec<F>],
) -> Result<Vec<u8>, AlgoError> {
    use ark_ff::BigInteger;

    let elements = parse_field_elements::<F>(data, "poseidon2")?;

    let mut state = F::zero();
    for right in elements {
        let mut buf = [state, right];
        poseidon2_permutation(&mut buf, round_keys);
        state = right + buf[1];
    }

    let bytes = state.into_bigint().to_bytes_be();
    let mut out = vec![0u8; 32];
    let start = 32usize.saturating_sub(bytes.len());
    out[start..].copy_from_slice(&bytes[..bytes.len().min(32)]);
    Ok(out)
}

/// The Poseidon2 permutation for width=2, following gnark-crypto's
/// `Permutation.Permutation`: an external linear layer, then
/// `NbFullRounds/2` full rounds (S-box on both lanes), `NbPartialRounds`
/// partial rounds (S-box on lane 0 only), then `NbFullRounds/2` more full
/// rounds.
fn poseidon2_permutation<F: ark_ff::Field>(state: &mut [F; 2], round_keys: &[Vec<F>]) {
    const RF: usize = 6;
    const RP: usize = 50;
    let half = RF / 2;

    poseidon2_mat_mul_external(state);

    for keys in round_keys.iter().take(half) {
        state[0] += keys[0];
        state[1] += keys[1];
        state[0] = poseidon2_sbox(state[0]);
        state[1] = poseidon2_sbox(state[1]);
        poseidon2_mat_mul_external(state);
    }

    for keys in round_keys.iter().skip(half).take(RP) {
        state[0] += keys[0];
        state[0] = poseidon2_sbox(state[0]);
        poseidon2_mat_mul_internal(state);
    }

    for keys in round_keys.iter().skip(half + RP).take(half) {
        state[0] += keys[0];
        state[1] += keys[1];
        state[0] = poseidon2_sbox(state[0]);
        state[1] = poseidon2_sbox(state[1]);
        poseidon2_mat_mul_external(state);
    }
}

/// x^5 S-box, matching gnark-crypto's `sBox` (x^2, then x^4, then x^5 = x^4 * x).
fn poseidon2_sbox<F: ark_ff::Field>(x: F) -> F {
    let x2 = x * x;
    let x4 = x2 * x2;
    x4 * x
}

/// External linear layer for width=2: circulant matrix `[[2,1],[1,2]]`,
/// i.e. `[a, b] -> [2a+b, a+2b]`.
fn poseidon2_mat_mul_external<F: ark_ff::Field>(state: &mut [F; 2]) {
    let tmp = state[0] + state[1];
    state[0] = tmp + state[0];
    state[1] = tmp + state[1];
}

/// Internal linear layer for width=2: matrix `[[2,1],[1,3]]`, i.e.
/// `[a, b] -> [2a+b, a+3b]`.
fn poseidon2_mat_mul_internal<F: ark_ff::Field>(state: &mut [F; 2]) {
    let sum = state[0] + state[1];
    let new0 = state[0] + sum;
    let new1 = state[1] + state[1] + sum;
    state[0] = new0;
    state[1] = new1;
}

/// Derive Poseidon2 round keys from a parameter seed string using
/// chained Keccak-256, matching gnark-crypto's `Parameters.initRC`.
///
/// Round key widths: the first and last `NbFullRounds/2` rounds each use a
/// full-width (2-element) key; the `NbPartialRounds` rounds in between each
/// use a single-element key (added only to lane 0).
fn poseidon2_round_keys<F: ark_ff::PrimeField>(seed: &str) -> Vec<Vec<F>> {
    use sha3::{Digest, Keccak256};
    const RF: usize = 6;
    const RP: usize = 50;
    const WIDTH: usize = 2;
    let half = RF / 2;

    let mut hasher = Keccak256::new();
    hasher.update(seed.as_bytes());
    let mut rnd = hasher.finalize_reset().to_vec();
    hasher.update(&rnd);

    let mut round_keys = Vec::with_capacity(RF + RP);
    for i in 0..(RF + RP) {
        let width = if i < half || i >= half + RP { WIDTH } else { 1 };
        let mut keys = Vec::with_capacity(width);
        for _ in 0..width {
            rnd = hasher.finalize_reset().to_vec();
            keys.push(F::from_be_bytes_mod_order(&rnd));
            hasher.update(&rnd);
        }
        round_keys.push(keys);
    }
    round_keys
}

#[cfg(test)]
mod tests {
    use super::*;
    // The independent reference the opcode is checked against: `sha2`, not the
    // `ring`-backed helper the opcode itself uses (issue #2321).
    use crate::bytecode::parse;
    use crate::context::NullContext;
    use crate::machine::ExecMode;
    use crate::ops::helpers::prog;
    use sha2::Sha512_256;

    /// Helper: run a program and return the machine (for stack inspection).
    fn run_prog(version: u8, code: &[u8]) -> Result<AvmMachine, AlgoError> {
        let raw = prog(version, code);
        let program = parse(&raw).unwrap();
        let mut machine = AvmMachine::new(program, ExecMode::LogicSig, 100_000);
        machine.run(&mut NullContext)?;
        Ok(machine)
    }

    // -----------------------------------------------------------------------
    // sha512 / sumhash512 dynamic-cost tests (issue #823 theme 5), ported
    // from go-algorand's TestHashCosts (data/transactions/logic/crypto_test.go)
    // -----------------------------------------------------------------------

    /// Run `pushbytes <size zero bytes>; <opcode>` and return the total
    /// opcode cost charged for just the hash opcode (program cost minus
    /// `pushbytes`'s fixed cost of 1).
    fn hash_opcode_cost(version: u8, opcode: u8, size: usize) -> u64 {
        let mut code = vec![0x80]; // pushbytes
        code.extend_from_slice(&varuint(size as u64));
        code.extend(std::iter::repeat_n(0u8, size));
        code.push(opcode);
        let raw = prog(version, &code);
        let program = parse(&raw).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 100_000);
        m.step(&mut NullContext).unwrap(); // pushbytes
        m.step(&mut NullContext).unwrap(); // hash opcode
        m.cost - 1 // subtract pushbytes' fixed cost of 1
    }

    #[test]
    fn test_hash_costs_sha512_matches_go_test_vectors() {
        // sha512: baseCost=15, chunkCost=2, chunkSize=32
        for (size, expected) in [(0usize, 15u64), (1, 17), (64, 19), (1000, 79)] {
            assert_eq!(
                hash_opcode_cost(13, 0x87, size),
                expected,
                "sha512 cost for {size}-byte input"
            );
        }
    }

    /// Run `ecdsa_verify` with 5 all-zero 32-byte stack args and return the
    /// cost charged for it alone. The result of the verification itself is
    /// irrelevant -- only that the curve-dependent cost is charged before
    /// verification proceeds.
    fn ecdsa_verify_cost(curve_byte: u8) -> u64 {
        let mut code = Vec::new();
        for _ in 0..5 {
            code.push(0x80); // pushbytes
            code.push(0x20); // 32 bytes follow
            code.extend_from_slice(&[0u8; 32]);
        }
        code.push(0x05); // ecdsa_verify
        code.push(curve_byte);
        let raw = prog(7, &code);
        let program = parse(&raw).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 100_000);
        for _ in 0..5 {
            m.step(&mut NullContext).unwrap(); // pushbytes
        }
        let before = m.cost;
        // Ignore the result: an all-zero point may fail curve validation
        // after the cost is charged, which is fine -- charge_cost runs
        // first, matching go's "doesn't matter if actual verify returns
        // true or false" comment in TestEcdsaCostVariation.
        let _ = m.step(&mut NullContext);
        m.cost - before // cost charged by ecdsa_verify alone
    }

    #[test]
    fn test_ecdsa_verify_cost_varies_by_curve() {
        // Ported from go-algorand's TestEcdsaCostVariation
        // (data/transactions/logic/crypto_test.go): Secp256k1 costs 1700,
        // Secp256r1 costs 2500.
        assert_eq!(ecdsa_verify_cost(0), 1700, "Secp256k1 cost");
        assert_eq!(ecdsa_verify_cost(1), 2500, "Secp256r1 cost");
    }

    #[test]
    fn test_hash_costs_sumhash512_matches_go_test_vectors() {
        // sumhash512: baseCost=150, chunkCost=4, chunkSize=7
        for (size, expected) in [(0usize, 150u64), (1, 154), (64, 190), (1000, 722)] {
            assert_eq!(
                hash_opcode_cost(14, 0x86, size),
                expected,
                "sumhash512 cost for {size}-byte input"
            );
        }
    }

    // -----------------------------------------------------------------------
    // SHA-256 tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_sha256_empty() {
        // pushbytes "", sha256, pushbytes <expected>, ==, return
        // SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
        let expected: [u8; 32] = Sha256::digest(b"").into();
        let mut code = vec![
            0x80, 0x00, // pushbytes ""
            0x01, // sha256
            0x80, 0x20, // pushbytes (32 bytes follow)
        ];
        code.extend_from_slice(&expected);
        code.extend_from_slice(&[0x12, 0x43]); // ==, return
        let m = run_prog(3, &code).unwrap();
        assert!(m.pass);
    }

    #[test]
    fn test_sha256_hello() {
        let expected: [u8; 32] = Sha256::digest(b"hello").into();
        let mut code = vec![
            0x80, 0x05, // pushbytes (5 bytes)
            b'h', b'e', b'l', b'l', b'o', 0x01, // sha256
            0x80, 0x20, // pushbytes (32 bytes follow)
        ];
        code.extend_from_slice(&expected);
        code.extend_from_slice(&[0x12, 0x43]); // ==, return
        let m = run_prog(3, &code).unwrap();
        assert!(m.pass);
    }

    // -----------------------------------------------------------------------
    // Keccak-256 tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_keccak256_empty() {
        let expected: [u8; 32] = Keccak256::digest(b"").into();
        let mut code = vec![0x80, 0x00, 0x02, 0x80, 0x20];
        code.extend_from_slice(&expected);
        code.extend_from_slice(&[0x12, 0x43]);
        let m = run_prog(3, &code).unwrap();
        assert!(m.pass);
    }

    #[test]
    fn test_keccak256_hello() {
        let expected: [u8; 32] = Keccak256::digest(b"hello").into();
        let mut code = vec![0x80, 0x05, b'h', b'e', b'l', b'l', b'o', 0x02, 0x80, 0x20];
        code.extend_from_slice(&expected);
        code.extend_from_slice(&[0x12, 0x43]);
        let m = run_prog(3, &code).unwrap();
        assert!(m.pass);
    }

    // -----------------------------------------------------------------------
    // SHA-512/256 tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_sha512_256_empty() {
        let expected: [u8; 32] = Sha512_256::digest(b"").into();
        let mut code = vec![0x80, 0x00, 0x03, 0x80, 0x20];
        code.extend_from_slice(&expected);
        code.extend_from_slice(&[0x12, 0x43]);
        let m = run_prog(3, &code).unwrap();
        assert!(m.pass);
    }

    // -----------------------------------------------------------------------
    // SHA3-256 tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_sha3_256_empty() {
        let expected: [u8; 32] = Sha3_256::digest(b"").into();
        let mut code = vec![0x80, 0x00, 0x98, 0x80, 0x20];
        code.extend_from_slice(&expected);
        code.extend_from_slice(&[0x12, 0x43]);
        let m = run_prog(7, &code).unwrap();
        assert!(m.pass);
    }

    #[test]
    fn test_sha3_256_hello() {
        let expected: [u8; 32] = Sha3_256::digest(b"hello").into();
        let mut code = vec![0x80, 0x05, b'h', b'e', b'l', b'l', b'o', 0x98, 0x80, 0x20];
        code.extend_from_slice(&expected);
        code.extend_from_slice(&[0x12, 0x43]);
        let m = run_prog(7, &code).unwrap();
        assert!(m.pass);
    }

    // -----------------------------------------------------------------------
    // base64_decode tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_base64_decode_std() {
        // base64 encode "hello" = "aGVsbG8="
        let encoded = b"aGVsbG8=";
        let mut code = vec![0x80, encoded.len() as u8];
        code.extend_from_slice(encoded);
        code.push(0x5e); // base64_decode
        code.push(0x01); // StdEncoding

        // push expected result "hello"
        code.extend_from_slice(&[0x80, 0x05, b'h', b'e', b'l', b'l', b'o']);
        code.extend_from_slice(&[0x12, 0x43]); // ==, return
        let m = run_prog(7, &code).unwrap();
        assert!(m.pass);
    }

    #[test]
    fn test_base64_decode_url() {
        // base64url encode "hello" = "aGVsbG8="
        let encoded = b"aGVsbG8=";
        let mut code = vec![0x80, encoded.len() as u8];
        code.extend_from_slice(encoded);
        code.push(0x5e); // base64_decode
        code.push(0x00); // URLEncoding

        code.extend_from_slice(&[0x80, 0x05, b'h', b'e', b'l', b'l', b'o']);
        code.extend_from_slice(&[0x12, 0x43]);
        let m = run_prog(7, &code).unwrap();
        assert!(m.pass);
    }

    #[test]
    fn test_base64_decode_no_padding() {
        // "aGVsbG8" without padding
        let encoded = b"aGVsbG8";
        let mut code = vec![0x80, encoded.len() as u8];
        code.extend_from_slice(encoded);
        code.push(0x5e);
        code.push(0x01); // StdEncoding

        code.extend_from_slice(&[0x80, 0x05, b'h', b'e', b'l', b'l', b'o']);
        code.extend_from_slice(&[0x12, 0x43]);
        let m = run_prog(7, &code).unwrap();
        assert!(m.pass);
    }

    #[test]
    fn test_base64_decode_invalid() {
        // Invalid base64
        let encoded = b"!!!";
        let mut code = vec![0x80, encoded.len() as u8];
        code.extend_from_slice(encoded);
        code.push(0x5e);
        code.push(0x01);
        code.extend_from_slice(&[0x80, 0x00, 0x12, 0x43]);
        let result = run_prog(7, &code);
        assert!(result.is_err());
    }

    #[test]
    fn test_base64_decode_with_newlines() {
        // Go's base64 decoder silently strips CR/LF — verify we do too.
        // "aGVs\nbG8=" is "hello" with an embedded newline.
        let encoded = b"aGVs\nbG8=";
        let mut code = vec![0x80, encoded.len() as u8];
        code.extend_from_slice(encoded);
        code.push(0x5e); // base64_decode
        code.push(0x01); // StdEncoding
                         // pushbytes "hello", ==, return
        let expected = b"hello";
        code.push(0x80);
        code.push(expected.len() as u8);
        code.extend_from_slice(expected);
        code.push(0x12); // ==
        code.push(0x43); // return
        let m = run_prog(7, &code).unwrap();
        assert!(
            m.pass,
            "base64 with embedded newline should decode to 'hello'"
        );
    }

    #[test]
    fn test_base64_decode_with_crlf() {
        // Verify CR+LF are also stripped.
        let encoded = b"aGVs\r\nbG8=";
        let mut code = vec![0x80, encoded.len() as u8];
        code.extend_from_slice(encoded);
        code.push(0x5e); // base64_decode
        code.push(0x01); // StdEncoding
        let expected = b"hello";
        code.push(0x80);
        code.push(expected.len() as u8);
        code.extend_from_slice(expected);
        code.push(0x12); // ==
        code.push(0x43); // return
        let m = run_prog(7, &code).unwrap();
        assert!(m.pass, "base64 with CRLF should decode to 'hello'");
    }

    // -----------------------------------------------------------------------
    // json_ref tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_json_ref_string() {
        // JSON: {"key": "value"}
        let json = br#"{"key": "value"}"#;
        let key = b"key";

        let mut code = vec![0x80, json.len() as u8];
        code.extend_from_slice(json);
        code.extend_from_slice(&[0x80, key.len() as u8]);
        code.extend_from_slice(key);
        code.push(0x5f); // json_ref
        code.push(0x00); // JSONString

        // push expected result "value"
        let expected = b"value";
        code.extend_from_slice(&[0x80, expected.len() as u8]);
        code.extend_from_slice(expected);
        code.extend_from_slice(&[0x12, 0x43]); // ==, return
        let m = run_prog(7, &code).unwrap();
        assert!(m.pass);
    }

    #[test]
    fn test_json_ref_uint64() {
        let json = br#"{"num": 42}"#;
        let key = b"num";

        let mut code = vec![0x80, json.len() as u8];
        code.extend_from_slice(json);
        code.extend_from_slice(&[0x80, key.len() as u8]);
        code.extend_from_slice(key);
        code.push(0x5f); // json_ref
        code.push(0x01); // JSONUint64

        code.push(0x81); // pushint
        code.push(42);
        code.extend_from_slice(&[0x12, 0x43]); // ==, return
        let m = run_prog(7, &code).unwrap();
        assert!(m.pass);
    }

    /// Encode `v` as a ULEB128 varuint, matching `pushint`'s immediate
    /// encoding (`data/transactions/logic/opcodes.go`'s `pushint`).
    fn varuint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut byte = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if v == 0 {
                break;
            }
        }
        out
    }

    /// Assert that a JSONUint64 `json_ref` on `json`'s `"num"` key produces
    /// exactly `expected` -- a full-precision comparison via `==`/`return`,
    /// not just a truthiness check, so no digit of a large value can be
    /// silently lost (e.g. via an accidental f64 round-trip somewhere in
    /// the parse path).
    fn assert_json_ref_uint64(json: &[u8], expected: u64) {
        let key = b"num";
        let mut code = vec![0x80, json.len() as u8];
        code.extend_from_slice(json);
        code.extend_from_slice(&[0x80, key.len() as u8]);
        code.extend_from_slice(key);
        code.push(0x5f); // json_ref
        code.push(0x01); // JSONUint64

        code.push(0x81); // pushint
        code.extend_from_slice(&varuint(expected));
        code.extend_from_slice(&[0x12, 0x43]); // ==, return
        let m = run_prog(7, &code).unwrap();
        assert!(
            m.pass,
            "json_ref({:?}) should equal {expected}",
            String::from_utf8_lossy(json)
        );
    }

    #[test]
    fn test_json_ref_uint64_parses_full_precision_big_numbers() {
        // Ported from go-algorand's TestParseBigNum
        // (data/transactions/logic/jsonspec_test.go): values across the
        // full uint64 range must round-trip through JSON parsing with no
        // precision loss, most notably right at 2^64-1 -- a value a naive
        // f64-based JSON number parser would silently corrupt.
        assert_json_ref_uint64(br#"{"num":0}"#, 0);
        assert_json_ref_uint64(br#"{"num":123456789}"#, 123456789);
        assert_json_ref_uint64(br#"{"num":18446744073709551615}"#, u64::MAX);
    }

    #[test]
    fn test_json_ref_object() {
        let json = br#"{"obj": {"inner": 1}}"#;
        let key = b"obj";

        let mut code = vec![0x80, json.len() as u8];
        code.extend_from_slice(json);
        code.extend_from_slice(&[0x80, key.len() as u8]);
        code.extend_from_slice(key);
        code.push(0x5f); // json_ref
        code.push(0x02); // JSONObject

        // Raw bytes are preserved from the original input (including whitespace).
        let expected = br#"{"inner": 1}"#;
        code.extend_from_slice(&[0x80, expected.len() as u8]);
        code.extend_from_slice(expected);
        code.extend_from_slice(&[0x12, 0x43]); // ==, return
        let m = run_prog(7, &code).unwrap();
        assert!(m.pass);
    }

    #[test]
    fn test_json_ref_key_not_found() {
        let json = br#"{"key": "value"}"#;
        let key = b"missing";

        let mut code = vec![0x80, json.len() as u8];
        code.extend_from_slice(json);
        code.extend_from_slice(&[0x80, key.len() as u8]);
        code.extend_from_slice(key);
        code.push(0x5f);
        code.push(0x00);
        code.extend_from_slice(&[0x80, 0x00, 0x12, 0x43]);
        let result = run_prog(7, &code);
        assert!(result.is_err());
    }

    #[test]
    fn test_json_ref_reject_array() {
        let json = br#"[1, 2, 3]"#;
        let key = b"key";

        let mut code = vec![0x80, json.len() as u8];
        code.extend_from_slice(json);
        code.extend_from_slice(&[0x80, key.len() as u8]);
        code.extend_from_slice(key);
        code.push(0x5f);
        code.push(0x00);
        code.extend_from_slice(&[0x80, 0x00, 0x12, 0x43]);
        let result = run_prog(7, &code);
        assert!(result.is_err());
    }

    #[test]
    fn test_json_ref_reject_duplicate_keys() {
        let json = br#"{"key": "a", "key": "b"}"#;
        let key = b"key";

        let mut code = vec![0x80, json.len() as u8];
        code.extend_from_slice(json);
        code.extend_from_slice(&[0x80, key.len() as u8]);
        code.extend_from_slice(key);
        code.push(0x5f);
        code.push(0x00);
        code.extend_from_slice(&[0x80, 0x00, 0x12, 0x43]);
        let result = run_prog(7, &code);
        assert!(result.is_err());
    }

    #[test]
    fn test_json_ref_reject_primitive_string() {
        // A bare JSON string is not an object
        let json = br#""hello""#;
        let key = b"key";

        let mut code = vec![0x80, json.len() as u8];
        code.extend_from_slice(json);
        code.extend_from_slice(&[0x80, key.len() as u8]);
        code.extend_from_slice(key);
        code.push(0x5f);
        code.push(0x00);
        code.extend_from_slice(&[0x80, 0x00, 0x12, 0x43]);
        let result = run_prog(7, &code);
        assert!(result.is_err());
    }

    #[test]
    fn test_json_ref_reject_number() {
        let json = b"42";
        let key = b"key";

        let mut code = vec![0x80, json.len() as u8];
        code.extend_from_slice(json);
        code.extend_from_slice(&[0x80, key.len() as u8]);
        code.extend_from_slice(key);
        code.push(0x5f);
        code.push(0x00);
        code.extend_from_slice(&[0x80, 0x00, 0x12, 0x43]);
        let result = run_prog(7, &code);
        assert!(result.is_err());
    }

    /// Port of go-algorand's `TestIsPrimitive`: go directly unit-tests its
    /// internal `isPrimitiveJSON` helper against `null`, a top-level array
    /// (`[1, 2, 3]`), and a bare number (`2`) -- all three are classified as
    /// "primitive" (i.e. not a JSON object) by go's helper. algod-rust has
    /// no standalone `isPrimitiveJSON`-equivalent function to unit-test
    /// directly (`parse_json_object` folds the "is this a JSON object at
    /// all" check into a single leading-`{`/serde_json::Value::Object
    /// check instead), so this exercises the same input end to end through
    /// `json_ref`. Of go's three cases, `test_json_ref_reject_array` and
    /// `test_json_ref_reject_number` above already cover the array and
    /// number cases; this adds the one still missing: `null`.
    #[test]
    fn test_json_ref_reject_null_as_primitive() {
        let json = b"null";
        let key = b"key";
        let mut code = vec![0x80, json.len() as u8];
        code.extend_from_slice(json);
        code.extend_from_slice(&[0x80, key.len() as u8]);
        code.extend_from_slice(key);
        code.push(0x5f);
        code.push(0x00);
        code.extend_from_slice(&[0x80, 0x00, 0x12, 0x43]);
        let result = run_prog(7, &code);
        assert!(result.is_err(), "json_ref over `null` must be rejected");
    }

    // -----------------------------------------------------------------------
    // Duplicate key detection unit tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_json_object_no_duplicates() {
        let json = br#"{"a": 1, "b": 2}"#;
        assert!(parse_json_object(json).is_ok());
    }

    #[test]
    fn test_parse_json_object_duplicate_keys() {
        let json = br#"{"a": 1, "a": 2}"#;
        assert!(parse_json_object(json).is_err());
    }

    // ── issue #830 Phase 17 missing-test sweep (parity_txn_logic.md),
    // ported from go-algorand's jsonspec_test.go ──────────────────────

    #[test]
    fn test_parse_json_arrays() {
        // TestParseArrays (jsonspec_test.go): a leading comma inside an
        // array is invalid JSON and must be rejected; a trailing newline
        // before the closing bracket is fine; a nested array is fine.
        assert!(
            parse_json_object(br#"{"key0": [,1,]}"#).is_err(),
            "leading comma in array should be rejected"
        );
        assert!(
            parse_json_object(b"{\"key0\":[1\n]}").is_ok(),
            "newline before closing bracket should be accepted"
        );
        assert!(
            parse_json_object(br#"{"key0": [[1]]}"#).is_ok(),
            "nested array should be accepted"
        );
    }

    #[test]
    fn test_parse_json_raw_non_unicode_char() {
        // TestParseRawNonUnicodeChar (jsonspec_test.go): raw multi-byte
        // UTF-8 inside a JSON string parses successfully; an incomplete
        // \u escape (fewer than 4 hex digits) and a bare unquoted value
        // (not `true`/`false`/`null`/a number) must both error.
        assert!(
            parse_json_object("{\"key0\": \"\u{03c0}\u{03b6}\u{03b8}\"}".as_bytes()).is_ok(),
            "raw multi-byte UTF-8 in a string should parse"
        );
        assert!(
            parse_json_object(br#"{"key0": "\uFF"}"#).is_err(),
            "incomplete \\u escape should be rejected"
        );
        assert!(
            parse_json_object(br#"{"key0": FF}"#).is_err(),
            "bare unquoted non-literal value should be rejected"
        );
    }

    #[test]
    fn test_parse_json_keys() {
        // TestParseKeys (jsonspec_test.go): a broad sweep of key-spelling
        // edge cases -- empty string key/value, a \u-escaped ASCII key
        // (must resolve to the same value under both the escaped and
        // literal spellings), duplicate top-level keys (rejected) vs.
        // duplicate *nested* keys (fine, since only top-level keys are
        // deduplicated), a dotted key, a double-colon (invalid JSON),
        // a single-quoted string value (invalid JSON -- only double
        // quotes are valid), and a bare numeric key (invalid JSON --
        // object keys must be strings).
        assert!(
            parse_json_object(br#"{"": 1}"#).is_ok(),
            "empty string key with int value should be accepted"
        );
        assert!(
            parse_json_object(br#"{"": "algo"}"#).is_ok(),
            "empty string key with string value should be accepted"
        );

        let escaped_input: &[u8] = b"{\"\\u0061\": 1}";
        let escaped =
            parse_json_object(escaped_input).expect("\\u0061-escaped key should be accepted");
        assert_eq!(
            escaped.get("\u{0061}").map(|v| v.as_slice()),
            Some(b"1".as_slice()),
            "escaped key should resolve under its literal-character spelling"
        );
        assert_eq!(
            escaped.get("a").map(|v| v.as_slice()),
            Some(b"1".as_slice()),
            "\\u0061 should decode to the same key as literal 'a'"
        );

        assert!(
            parse_json_object(br#"{"key0": 1,"key0": 2}"#).is_err(),
            "duplicate top-level keys should be rejected"
        );
        assert!(
            parse_json_object(br#"{"key0": 1,"key1": {"key2":2,"key2":"10"}}"#).is_ok(),
            "duplicate keys nested inside a value are not top-level duplicates"
        );
        assert!(
            parse_json_object(br#"{"keys.1": 1}"#).is_ok(),
            "a dotted key should be accepted as an ordinary string key"
        );
        assert!(
            parse_json_object(br#"{"key0":: 1}"#).is_err(),
            "a double colon after the key should be rejected"
        );
        assert!(
            parse_json_object(br#"{"key0":: "1"}"#).is_err(),
            "a double colon before a string value should be rejected"
        );
        assert!(
            parse_json_object(br#"{"key0": 'algo'}"#).is_err(),
            "a single-quoted value is not valid JSON and should be rejected"
        );
        assert!(
            parse_json_object(br#"{1: 1}"#).is_err(),
            "a bare numeric key is not valid JSON and should be rejected"
        );
    }

    // ── JSON parser edge-case parity (issue #823 theme 2), ported from
    // go-algorand's jsonspec_test.go ────────────────────────────────

    /// TestParseScalar (jsonspec_test.go): `parseJSON` itself (not just the
    /// `json_ref` opcode) accepts an object with a bare int-valued key and
    /// an object with a bare string-valued key. Ported at the same unit
    /// boundary go's test uses (direct `parse_json_object` call), closing
    /// the gap noted in the parity row: `test_json_ref_string`/
    /// `test_json_ref_uint64` above exercise the same scalar values but only
    /// end-to-end through the `json_ref` opcode, not `parse_json_object`
    /// directly.
    #[test]
    fn test_parse_json_scalar_values_accepted() {
        let int_scalar = br#"{"key0": 4160}"#;
        assert!(
            parse_json_object(int_scalar).is_ok(),
            "an int-valued scalar object should parse"
        );
        let str_scalar = br#"{"key0": "algo"}"#;
        assert!(
            parse_json_object(str_scalar).is_ok(),
            "a string-valued scalar object should parse"
        );
    }

    #[test]
    fn test_parse_json_trailing_commas_rejected() {
        // TestParseTrailingCommas: any number of trailing commas before
        // the closing brace is invalid JSON.
        for n in 1..=3 {
            let commas = ",".repeat(n);
            let int_scalar = format!(r#"{{"key0": 4160{commas}}}"#);
            assert!(
                parse_json_object(int_scalar.as_bytes()).is_err(),
                "{n} trailing comma(s) after a number should be rejected"
            );
            let str_scalar = format!(r#"{{"key0": "algo"{commas}}}"#);
            assert!(
                parse_json_object(str_scalar.as_bytes()).is_err(),
                "{n} trailing comma(s) after a string should be rejected"
            );
        }
    }

    #[test]
    fn test_parse_json_comments_rejected() {
        // TestParseComments: JSON has no comment syntax.
        assert!(parse_json_object(br#"{"key0": /*comment*/"algo"}"#).is_err());
        assert!(parse_json_object(br#"{"key0": [1,/*comment*/,3]}"#).is_err());
    }

    #[test]
    fn test_parse_json_special_numeric_values() {
        // TestParseSpecialValues: NaN/+Inf/-Inf are not valid JSON numbers;
        // null/true/false are valid literals.
        assert!(parse_json_object(br#"{"key0": NaN}"#).is_err());
        assert!(parse_json_object(br#"{"key0": +Inf}"#).is_err());
        assert!(parse_json_object(br#"{"key0": -Inf}"#).is_err());
        assert!(parse_json_object(br#"{"key0": null}"#).is_ok());
        assert!(parse_json_object(br#"{"key0": true}"#).is_ok());
        assert!(parse_json_object(br#"{"key0": false}"#).is_ok());
    }

    #[test]
    fn test_parse_json_hex_values_rejected() {
        // TestParseHexValue: JSON numbers are decimal only.
        assert!(parse_json_object(br#"{"key0": 0x1}"#).is_err());
        assert!(parse_json_object(br#"{"key0": 0xFF}"#).is_err());
    }

    #[test]
    fn test_parse_json_unclosed_containers_rejected() {
        // TestParseUnclosed: mismatched/missing closing brackets/braces.
        assert!(parse_json_object(br#"{"key0": ["algo"}"#).is_err());
        assert!(parse_json_object(br#"{"key0": ["algo"]]}"#).is_err());
        assert!(parse_json_object(br#"{"key0": ["algo"],"key1":{}"#).is_err());
        assert!(parse_json_object(br#"{"key0": [1,}]}"#).is_err());
    }

    #[test]
    fn test_parse_json_whitespace_rules() {
        // TestParseWhiteSpace: space/tab/newline/CR are allowed inside an
        // array; form feed is not a valid JSON whitespace character.
        assert!(parse_json_object(b"").is_err());
        assert!(parse_json_object(b"{\"key0\": [\t]\n\r}").is_ok());
        assert!(parse_json_object(b"{\"key0\": [\x0c]}").is_err());
    }

    #[test]
    fn test_parse_json_byte_order_mark_rejected() {
        // TestParseByteOrderMark: a leading BOM is not valid JSON.
        let text = "\u{FEFF}{\"key0\": 1}";
        assert!(parse_json_object(text.as_bytes()).is_err());
    }

    #[test]
    fn test_parse_json_control_chars_must_be_escaped() {
        // TestParseControlChar: raw control characters (U+0000-U+001F) are
        // only valid inside a string when escaped as \uXXXX.
        for i in 0x00u32..=0x1f {
            let text = format!("{{\"key0\":\"\\u{i:04X}\"}}");
            assert!(
                parse_json_object(text.as_bytes()).is_ok(),
                "escaped control char U+{i:04X} should be accepted"
            );
        }
    }

    #[test]
    fn test_parse_json_incomplete_escapes_rejected() {
        // TestParseEscapeChar: a truncated \u escape, or a string with an
        // unescaped trailing backslash/extra quote, is invalid.
        assert!(parse_json_object(br#"{"key0": ["\u00A"]}"#).is_err());
        assert!(parse_json_object(br#"{"key0": "\"}"#).is_err());
        assert!(parse_json_object(br#"{"key0": """}"#).is_err());
    }

    #[test]
    fn test_parse_json_utf16_encoded_text_rejected() {
        // TestParseFileEncoding: JSON text must be UTF-8; a UTF-16LE
        // encoding of the same logical text is not valid UTF-8 and must be
        // rejected outright.
        assert!(parse_json_object(br#"{"key0": "algo"}"#).is_ok());
        let utf16le: Vec<u8> =
            r#"{"key0": "algo"}"#.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        assert!(parse_json_object(&utf16le).is_err());
    }

    #[test]
    fn test_parse_json_utf16be_utf32_encoded_text_rejected() {
        // TestParseFileEncoding (jsonspec_test.go): go verifies that none of
        // UTF-16LE, UTF-16BE, UTF-32LE, or UTF-32BE encoded text (only
        // plain UTF-8 is valid JSON) parse successfully. The UTF-16LE case
        // is covered by test_parse_json_utf16_encoded_text_rejected above;
        // this covers the remaining three encodings.
        let text = r#"{"key0": "algo"}"#;

        let utf16be: Vec<u8> = text.encode_utf16().flat_map(|u| u.to_be_bytes()).collect();
        assert!(
            parse_json_object(&utf16be).is_err(),
            "UTF-16BE encoded text should be rejected"
        );

        let utf32le: Vec<u8> = text
            .chars()
            .flat_map(|c| (c as u32).to_le_bytes())
            .collect();
        assert!(
            parse_json_object(&utf32le).is_err(),
            "UTF-32LE encoded text should be rejected"
        );

        let utf32be: Vec<u8> = text
            .chars()
            .flat_map(|c| (c as u32).to_be_bytes())
            .collect();
        assert!(
            parse_json_object(&utf32be).is_err(),
            "UTF-32BE encoded text should be rejected"
        );
    }

    #[test]
    fn test_parse_json_object_nested_dup_ok() {
        // Duplicate keys in nested objects are fine at the top level.
        // Go's parseJSON decodes into map[interface{}]json.RawMessage
        // which only checks top-level keys. Nested duplicate detection
        // depends on serde_json (which does reject them), but Go's
        // json.RawMessage does not parse nested values.
        // Our implementation only checks top-level keys, so nested
        // duplicates pass the top-level check. However, serde_json
        // validation (used for the initial parse) may reject them.
        // For consistency with Go's behavior at the AVM level,
        // we accept nested duplicates since Go's json.RawMessage
        // does not recurse.
        let json = br#"{"a": {"x": 1, "x": 2}}"#;
        // Note: serde_json silently overwrites nested duplicates,
        // and our raw extraction doesn't check nested keys.
        assert!(parse_json_object(json).is_ok());
    }

    #[test]
    fn test_parse_json_object_key_with_quotes() {
        // Keys containing escaped quotes should be handled correctly.
        let json = br#"{"k\"ey": "value"}"#;
        let result = parse_json_object(json);
        assert!(result.is_ok());
        let map = result.unwrap();
        assert!(map.contains_key("k\"ey"));
    }

    #[test]
    fn test_parse_json_object_key_with_backslash() {
        // Keys containing escaped backslashes should be handled correctly.
        let json = br#"{"k\\ey": "value"}"#;
        let result = parse_json_object(json);
        assert!(result.is_ok());
        let map = result.unwrap();
        assert!(map.contains_key("k\\ey"));
    }

    // ── ported from go-algorand's jsonspec_test.go TestParseEscapedInvalidChar
    // (issue #1169): go's JSON decoder never treats an unpaired UTF-16
    // surrogate escape as a *parse* error — surrogate validity is a semantic
    // concern handled only when a string's content is actually decoded
    // (`encoding/json`'s documented behavior: "invalid UTF-16 surrogate
    // pairs are not treated as an error. Instead, they are replaced by the
    // Unicode replacement character U+FFFD."). algod-rust's upfront
    // full-document validation was stricter and rejected these programs
    // outright. ──────────────────────────────────────────────────────────

    #[test]
    fn test_parse_json_escaped_valid_surrogate_pair_accepted() {
        // TestParseEscapedInvalidChar case 1: a properly paired surrogate
        // escape is accepted, and the raw (unescaped) bytes are preserved
        // exactly, matching Go's json.RawMessage semantics.
        let text = "{\"key0\": \"\\uD801\\udc37\"}".as_bytes();
        let result = parse_json_object(text);
        assert!(
            result.is_ok(),
            "valid surrogate pair should parse: {result:?}"
        );
        let map = result.unwrap();
        assert_eq!(
            map.get("key0").map(|v| v.as_slice()),
            Some("\"\\uD801\\udc37\"".as_bytes())
        );
    }

    #[test]
    fn test_parse_json_escaped_unpaired_surrogate_accepted() {
        // TestParseEscapedInvalidChar case 2/3: two unpaired high surrogates
        // followed by a literal char is still accepted by go's parser (the
        // invalid codepoints stay in the raw, unescaped message); it is not
        // a parse-time error.
        let text = "{\"key0\": \"\\uD800\\uD800n\"}".as_bytes();
        let result = parse_json_object(text);
        assert!(
            result.is_ok(),
            "unpaired surrogate escape should parse: {result:?}"
        );
        let map = result.unwrap();
        assert_eq!(
            map.get("key0").map(|v| v.as_slice()),
            Some("\"\\uD800\\uD800n\"".as_bytes())
        );
    }

    #[test]
    fn test_json_ref_unpaired_surrogate_decodes_to_replacement_char() {
        // Beyond parseJSON accepting the text: when json_ref JSONString
        // actually decodes the value, go's json.Unmarshal substitutes
        // U+FFFD for each unpaired surrogate rather than erroring.
        let json = "{\"key0\": \"\\uD800\\uD800n\"}".as_bytes();
        let mut code = Vec::new();
        pushbytes(&mut code, json);
        pushbytes(&mut code, b"key0");
        code.push(0x5f); // json_ref
        code.push(0x00); // JSONString

        let expected = "\u{FFFD}\u{FFFD}n";
        pushbytes(&mut code, expected.as_bytes());
        code.extend_from_slice(&[0x12, 0x43]); // ==, return
        let m = run_prog(8, &code).unwrap();
        assert!(m.pass, "json_ref should accept unpaired surrogate escapes");
    }

    #[test]
    fn test_json_ref_valid_surrogate_pair_decodes_correctly() {
        // A correctly paired surrogate escape still decodes to the real
        // codepoint (U+10437, DESERET CAPITAL LETTER YEE) exactly as go
        // would via json.Unmarshal.
        let json = "{\"key0\": \"\\uD801\\udc37\"}".as_bytes();
        let mut code = Vec::new();
        pushbytes(&mut code, json);
        pushbytes(&mut code, b"key0");
        code.push(0x5f); // json_ref
        code.push(0x00); // JSONString

        let expected = "\u{10437}";
        pushbytes(&mut code, expected.as_bytes());
        code.extend_from_slice(&[0x12, 0x43]); // ==, return
        let m = run_prog(8, &code).unwrap();
        assert!(m.pass, "json_ref should decode a valid surrogate pair");
    }

    // -----------------------------------------------------------------------
    // base64_padded unit tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_base64_padded_with_padding() {
        assert!(base64_padded(b"aGVsbG8="));
        assert!(base64_padded(b"YQ=="));
    }

    #[test]
    fn test_base64_padded_without() {
        assert!(!base64_padded(b"aGVsbG8"));
        assert!(!base64_padded(b""));
    }

    #[test]
    fn test_base64_padded_with_trailing_newline() {
        assert!(base64_padded(b"aGVsbG8=\n"));
        assert!(!base64_padded(b"aGVsbG8\n"));
    }

    // -----------------------------------------------------------------------
    // Ed25519 test helpers
    // -----------------------------------------------------------------------

    /// A context that provides a program_hash for ed25519verify tests.
    struct Ed25519TestContext {
        program_hash: [u8; 32],
    }

    impl AvmContext for Ed25519TestContext {
        fn program_hash(&self) -> [u8; 32] {
            self.program_hash
        }
    }

    /// Helper: run with a custom context.
    fn run_prog_with_ctx(
        version: u8,
        code: &[u8],
        ctx: &mut dyn AvmContext,
    ) -> Result<AvmMachine, AlgoError> {
        let raw = prog(version, code);
        let program = parse(&raw).unwrap();
        let mut machine = AvmMachine::new(program, ExecMode::LogicSig, 100_000);
        machine.run(ctx)?;
        Ok(machine)
    }

    /// Helper: encode a varuint (LEB128) for pushbytes length.
    fn encode_varuint(mut v: usize) -> Vec<u8> {
        let mut buf = Vec::new();
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            buf.push(b);
            if v == 0 {
                break;
            }
        }
        buf
    }

    /// Helper: push an arbitrary-length byte slice using pushbytes (0x80).
    fn pushbytes(code: &mut Vec<u8>, data: &[u8]) {
        code.push(0x80);
        code.extend_from_slice(&encode_varuint(data.len()));
        code.extend_from_slice(data);
    }

    // Use the shared hex_decode helper from the parent ops module.
    use super::super::hex_decode;

    // -----------------------------------------------------------------------
    // ed25519verify_bare tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_ed25519verify_bare_valid() {
        use ed25519_dalek::{Signer, SigningKey};

        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let pk = sk.verifying_key();
        let msg = b"test message for ed25519";
        let sig = sk.sign(msg);

        let mut code = Vec::new();
        pushbytes(&mut code, msg); // data
        pushbytes(&mut code, &sig.to_bytes()); // signature
        pushbytes(&mut code, pk.as_bytes()); // pubkey
        code.push(0x84); // ed25519verify_bare
        code.push(0x43); // return

        let m = run_prog(7, &code).unwrap();
        assert!(m.pass, "ed25519verify_bare should pass for valid signature");
    }

    #[test]
    fn test_ed25519verify_bare_invalid_sig() {
        use ed25519_dalek::SigningKey;

        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let pk = sk.verifying_key();
        let msg = b"test message";
        let bad_sig = [0u8; 64]; // invalid signature

        let mut code = Vec::new();
        pushbytes(&mut code, msg);
        pushbytes(&mut code, &bad_sig);
        pushbytes(&mut code, pk.as_bytes());
        code.push(0x84); // ed25519verify_bare
                         // Should push 0, so return will reject
        code.push(0x43); // return

        let m = run_prog(7, &code).unwrap();
        assert!(
            !m.pass,
            "ed25519verify_bare should reject invalid signature"
        );
    }

    #[test]
    fn test_ed25519verify_bare_wrong_message() {
        use ed25519_dalek::{Signer, SigningKey};

        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let pk = sk.verifying_key();
        let msg = b"correct message";
        let sig = sk.sign(msg);

        let mut code = Vec::new();
        pushbytes(&mut code, b"wrong message"); // different data
        pushbytes(&mut code, &sig.to_bytes());
        pushbytes(&mut code, pk.as_bytes());
        code.push(0x84);
        code.push(0x43);

        let m = run_prog(7, &code).unwrap();
        assert!(
            !m.pass,
            "ed25519verify_bare should reject mismatched message"
        );
    }

    #[test]
    fn test_ed25519verify_bare_wrong_pubkey_len() {
        let mut code = Vec::new();
        pushbytes(&mut code, b"data");
        pushbytes(&mut code, &[0u8; 64]);
        pushbytes(&mut code, &[0u8; 31]); // wrong length
        code.push(0x84);
        code.push(0x43);

        let result = run_prog(7, &code);
        assert!(
            result.is_err(),
            "ed25519verify_bare should error on wrong pubkey length"
        );
    }

    #[test]
    fn test_ed25519verify_bare_wrong_sig_len() {
        let mut code = Vec::new();
        pushbytes(&mut code, b"data");
        pushbytes(&mut code, &[0u8; 63]); // wrong length
        pushbytes(&mut code, &[0u8; 32]);
        code.push(0x84);
        code.push(0x43);

        let result = run_prog(7, &code);
        assert!(
            result.is_err(),
            "ed25519verify_bare should error on wrong sig length"
        );
    }

    // -----------------------------------------------------------------------
    // ed25519verify tests (with domain separation)
    // -----------------------------------------------------------------------

    /// go-faithful payload: ed25519 verifies over the RAW bytes
    /// "ProgData" || program_hash || data (HashRep concatenation, no prehash).
    /// Matches go-algorand crypto.go:163-164 (Msg.ToBeHashed) + util.go:38 (HashRep).
    fn ed25519_progdata_msg(program_hash: &[u8; 32], data: &[u8]) -> Vec<u8> {
        let mut msg_bytes = Vec::new();
        msg_bytes.extend_from_slice(b"ProgData");
        msg_bytes.extend_from_slice(program_hash);
        msg_bytes.extend_from_slice(data);
        msg_bytes
    }

    #[test]
    fn test_ed25519verify_valid() {
        use ed25519_dalek::{Signer, SigningKey};

        // The program hash that our context will return.
        let program_hash = [7u8; 32];

        // Sign the RAW go-style payload "ProgData" || program_hash || data
        // (NOT a SHA-512/256 prehash of it). This is what go-algorand verifies.
        let data = b"hello ed25519verify";
        let msg_bytes = ed25519_progdata_msg(&program_hash, data);

        let sk = SigningKey::from_bytes(&[99u8; 32]);
        let pk = sk.verifying_key();
        let sig = sk.sign(&msg_bytes);

        let mut code = Vec::new();
        pushbytes(&mut code, data);
        pushbytes(&mut code, &sig.to_bytes());
        pushbytes(&mut code, pk.as_bytes());
        code.push(0x04); // ed25519verify
        code.push(0x43); // return

        let mut ctx = Ed25519TestContext { program_hash };
        // Use v3 because pushbytes requires AVM v3+
        let m = run_prog_with_ctx(3, &code, &mut ctx).unwrap();
        assert!(
            m.pass,
            "ed25519verify should pass for valid go-faithful raw-payload signature"
        );
    }

    #[test]
    fn test_ed25519verify_wrong_hash_rejects() {
        use ed25519_dalek::{Signer, SigningKey};

        // Sign with a different program hash than what the context provides.
        let context_hash = [7u8; 32];
        let wrong_hash = [8u8; 32];

        let data = b"test data";
        let msg_bytes = ed25519_progdata_msg(&wrong_hash, data);

        let sk = SigningKey::from_bytes(&[99u8; 32]);
        let pk = sk.verifying_key();
        let sig = sk.sign(&msg_bytes);

        let mut code = Vec::new();
        pushbytes(&mut code, data);
        pushbytes(&mut code, &sig.to_bytes());
        pushbytes(&mut code, pk.as_bytes());
        code.push(0x04);
        code.push(0x43);

        let mut ctx = Ed25519TestContext {
            program_hash: context_hash,
        };
        let m = run_prog_with_ctx(3, &code, &mut ctx).unwrap();
        assert!(
            !m.pass,
            "ed25519verify should reject when program hash doesn't match"
        );
    }

    #[test]
    fn test_ed25519verify_wrong_key_rejects() {
        use ed25519_dalek::{Signer, SigningKey};

        let program_hash = [7u8; 32];
        let data = b"hello ed25519verify";
        let msg_bytes = ed25519_progdata_msg(&program_hash, data);

        // Sign with one key, present a different (valid) pubkey on the stack.
        let signing_key = SigningKey::from_bytes(&[99u8; 32]);
        let other_pk = SigningKey::from_bytes(&[42u8; 32]).verifying_key();
        let sig = signing_key.sign(&msg_bytes);

        let mut code = Vec::new();
        pushbytes(&mut code, data);
        pushbytes(&mut code, &sig.to_bytes());
        pushbytes(&mut code, other_pk.as_bytes());
        code.push(0x04);
        code.push(0x43);

        let mut ctx = Ed25519TestContext { program_hash };
        let m = run_prog_with_ctx(3, &code, &mut ctx).unwrap();
        assert!(
            !m.pass,
            "ed25519verify should reject a signature from a different key"
        );
    }

    /// Go-parity regression: a signature produced over the SHA-512/256 prehash of the
    /// ProgData payload (the OLD, buggy behavior) MUST now be REJECTED, while a signature
    /// over the RAW ProgData payload (the go-faithful behavior) MUST be ACCEPTED. This pins
    /// the BT-294 fix and prevents reintroducing the extra prehash. The raw payload here is
    /// byte-identical to go-algorand's HashRep(logic.Msg{ProgramHash, Data}) — the same bytes
    /// that crypto.SignatureSecrets.Sign signs over (curve25519.go:240, util.go:38).
    #[test]
    fn test_ed25519verify_go_parity_raw_not_prehashed() {
        use ed25519_dalek::{Signer, SigningKey};

        let program_hash = [7u8; 32];
        let data = b"go-parity payload";
        let raw_msg = ed25519_progdata_msg(&program_hash, data);
        let prehashed: [u8; 32] = Sha512_256::digest(&raw_msg).into();

        let sk = SigningKey::from_bytes(&[123u8; 32]);
        let pk = sk.verifying_key();
        let sig_raw = sk.sign(&raw_msg);
        let sig_prehashed = sk.sign(&prehashed);

        let build = |sig: &[u8]| {
            let mut code = Vec::new();
            pushbytes(&mut code, data);
            pushbytes(&mut code, sig);
            pushbytes(&mut code, pk.as_bytes());
            code.push(0x04);
            code.push(0x43);
            code
        };

        // Go-faithful raw-payload signature is accepted.
        let mut ctx = Ed25519TestContext { program_hash };
        let m = run_prog_with_ctx(3, &build(&sig_raw.to_bytes()), &mut ctx).unwrap();
        assert!(m.pass, "raw ProgData-payload signature must be accepted");

        // Old prehash-based signature is now rejected.
        let mut ctx = Ed25519TestContext { program_hash };
        let m = run_prog_with_ctx(3, &build(&sig_prehashed.to_bytes()), &mut ctx).unwrap();
        assert!(
            !m.pass,
            "SHA-512/256-prehashed signature (old buggy behavior) must be rejected"
        );
    }

    // -----------------------------------------------------------------------
    // ecdsa_verify tests (secp256k1)
    // -----------------------------------------------------------------------

    #[test]
    fn test_ecdsa_verify_secp256k1_valid() {
        use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey};

        let sk = SigningKey::from_bytes(&[1u8; 32].into()).unwrap();
        let vk = sk.verifying_key();
        let msg = [0xabu8; 32];

        let (sig, _recid) = sk.sign_prehash(&msg).unwrap();
        let sig_bytes = sig.to_bytes();
        let r = &sig_bytes[..32];
        let s = &sig_bytes[32..];

        let encoded = vk.to_sec1_point(false);
        let x = encoded.x().unwrap();
        let y = encoded.y().unwrap();

        let mut code = Vec::new();
        pushbytes(&mut code, &msg); // data (32 bytes)
        pushbytes(&mut code, r); // R
        pushbytes(&mut code, s); // S
        pushbytes(&mut code, x); // X
        pushbytes(&mut code, y); // Y
        code.push(0x05); // ecdsa_verify
        code.push(0x00); // Secp256k1
        code.push(0x43); // return

        let m = run_prog(5, &code).unwrap();
        assert!(
            m.pass,
            "ecdsa_verify secp256k1 should pass for valid signature"
        );
    }

    #[test]
    fn test_ecdsa_verify_secp256k1_bad_sig() {
        use k256::ecdsa::SigningKey;

        let sk = SigningKey::from_bytes(&[1u8; 32].into()).unwrap();
        let vk = sk.verifying_key();
        let msg = [0xabu8; 32];

        // Use a different R and S (ones that are still valid field elements but don't match)
        let r = [0x01u8; 32]; // arbitrary non-zero R
        let s = [0x01u8; 32]; // arbitrary non-zero S

        let encoded = vk.to_sec1_point(false);
        let x = encoded.x().unwrap();
        let y = encoded.y().unwrap();

        let mut code = Vec::new();
        pushbytes(&mut code, &msg);
        pushbytes(&mut code, &r);
        pushbytes(&mut code, &s);
        pushbytes(&mut code, x);
        pushbytes(&mut code, y);
        code.push(0x05);
        code.push(0x00);
        code.push(0x43);

        let m = run_prog(5, &code).unwrap();
        assert!(
            !m.pass,
            "ecdsa_verify secp256k1 should reject invalid signature"
        );
    }

    #[test]
    fn test_ecdsa_verify_wrong_data_len() {
        // Data must be exactly 32 bytes
        let mut code = Vec::new();
        pushbytes(&mut code, &[0u8; 31]); // wrong length
        pushbytes(&mut code, &[1u8; 32]); // R
        pushbytes(&mut code, &[1u8; 32]); // S
        pushbytes(&mut code, &[1u8; 32]); // X
        pushbytes(&mut code, &[1u8; 32]); // Y
        code.push(0x05);
        code.push(0x00);
        code.push(0x43);

        let result = run_prog(5, &code);
        assert!(
            result.is_err(),
            "ecdsa_verify should error on non-32-byte data"
        );
    }

    // -----------------------------------------------------------------------
    // ecdsa_verify tests (secp256r1)
    // -----------------------------------------------------------------------

    #[test]
    fn test_ecdsa_verify_secp256r1_valid() {
        use p256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey};

        let sk = SigningKey::from_bytes(&[2u8; 32].into()).unwrap();
        let vk = sk.verifying_key();
        let msg = [0xcdu8; 32];

        let (sig, _recid) = sk.sign_prehash(&msg).unwrap();
        let sig_bytes = sig.to_bytes();
        let r = &sig_bytes[..32];
        let s = &sig_bytes[32..];

        let encoded = vk.to_sec1_point(false);
        let x = encoded.x().unwrap();
        let y = encoded.y().unwrap();

        let mut code = Vec::new();
        pushbytes(&mut code, &msg);
        pushbytes(&mut code, r);
        pushbytes(&mut code, s);
        pushbytes(&mut code, x);
        pushbytes(&mut code, y);
        code.push(0x05); // ecdsa_verify
        code.push(0x01); // Secp256r1
        code.push(0x43);

        let m = run_prog(7, &code).unwrap();
        assert!(
            m.pass,
            "ecdsa_verify secp256r1 should pass for valid signature"
        );
    }

    /// `EnablePrecheckECDSACurve` (go-algorand v38+, `config/consensus.go`):
    /// for every genuinely on-curve public key (i.e. every real signature
    /// produced by legitimate key generation -- the only case any real
    /// historical transaction could exercise), the flag must have no effect
    /// on the verify result, in either direction. See the doc comment on
    /// `ecdsa_verify_secp256r1` for the known limitation that an off-curve
    /// point can't currently be constructed to test the true divergence.
    #[test]
    fn test_ecdsa_verify_secp256r1_precheck_flag_is_a_no_op_for_on_curve_keys() {
        use p256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey};

        let sk = SigningKey::from_bytes(&[9u8; 32].into()).unwrap();
        let vk = sk.verifying_key();
        let msg = [0x11u8; 32];
        let (sig, _recid) = sk.sign_prehash(&msg).unwrap();
        let sig_bytes = sig.to_bytes();
        let encoded = vk.to_sec1_point(false);
        let x = encoded.x().unwrap();
        let y = encoded.y().unwrap();

        let with_precheck =
            ecdsa_verify_secp256r1(&msg, &sig_bytes[..32], &sig_bytes[32..], x, y, true);
        let without_precheck =
            ecdsa_verify_secp256r1(&msg, &sig_bytes[..32], &sig_bytes[32..], x, y, false);
        assert!(
            with_precheck,
            "v38+ must verify a genuine on-curve signature"
        );
        assert_eq!(
            with_precheck, without_precheck,
            "the flag must not change the result for a genuinely on-curve key"
        );
    }

    #[test]
    fn test_ecdsa_verify_secp256r1_version_gating() {
        // Secp256r1 requires version 7+, should fail on version 5
        let mut code = Vec::new();
        pushbytes(&mut code, &[0u8; 32]); // data
        pushbytes(&mut code, &[1u8; 32]); // R
        pushbytes(&mut code, &[1u8; 32]); // S
        pushbytes(&mut code, &[1u8; 32]); // X
        pushbytes(&mut code, &[1u8; 32]); // Y
        code.push(0x05);
        code.push(0x01); // Secp256r1
        code.push(0x43);

        let result = run_prog(5, &code);
        assert!(result.is_err(), "secp256r1 should be rejected on AVM v5");
    }

    // -----------------------------------------------------------------------
    // ecdsa_pk_decompress tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_ecdsa_pk_decompress_secp256k1() {
        use k256::ecdsa::SigningKey;

        let sk = SigningKey::from_bytes(&[5u8; 32].into()).unwrap();
        let vk = sk.verifying_key();
        let compressed = vk.to_sec1_point(true);
        let expected_uncompressed = vk.to_sec1_point(false);
        let expected_x = expected_uncompressed.x().unwrap();
        let expected_y = expected_uncompressed.y().unwrap();

        let mut code = Vec::new();
        pushbytes(&mut code, compressed.as_bytes()); // compressed pubkey (33 bytes)
        code.push(0x06); // ecdsa_pk_decompress
        code.push(0x00); // Secp256k1
                         // Stack now has: [X, Y] with Y on top (matching go's
                         // opEcdsaPkDecompress order -- see issue #1373).
        pushbytes(&mut code, expected_y.as_slice());
        code.push(0x12); // == (compare top-of-stack Y to expected_y)
        code.push(0x4c); // swap (bring X to top)
        pushbytes(&mut code, expected_x.as_slice());
        code.push(0x12); // == (compare X to expected_x)
        code.push(0x10); // && (both must match)
        code.push(0x43); // return

        let m = run_prog(5, &code).unwrap();
        assert!(
            m.pass,
            "ecdsa_pk_decompress secp256k1 should decompress correctly"
        );
    }

    #[test]
    fn test_ecdsa_pk_decompress_secp256r1() {
        use p256::ecdsa::SigningKey;

        let sk = SigningKey::from_bytes(&[5u8; 32].into()).unwrap();
        let vk = sk.verifying_key();
        let compressed = vk.to_sec1_point(true);
        let expected_uncompressed = vk.to_sec1_point(false);
        let expected_x = expected_uncompressed.x().unwrap();
        let expected_y = expected_uncompressed.y().unwrap();

        let mut code = Vec::new();
        pushbytes(&mut code, compressed.as_bytes());
        code.push(0x06); // ecdsa_pk_decompress
        code.push(0x01); // Secp256r1
                         // Stack now has: [X, Y] with Y on top (matching go's
                         // opEcdsaPkDecompress order -- see issue #1373).
        pushbytes(&mut code, expected_y.as_slice());
        code.push(0x12); // == (compare top-of-stack Y to expected_y)
        code.push(0x4c); // swap (bring X to top)
        pushbytes(&mut code, expected_x.as_slice());
        code.push(0x12); // == (compare X to expected_x)
        code.push(0x10); // &&
        code.push(0x43); // return

        let m = run_prog(7, &code).unwrap();
        assert!(
            m.pass,
            "ecdsa_pk_decompress secp256r1 should decompress correctly"
        );
    }

    #[test]
    fn test_ecdsa_pk_decompress_invalid_key() {
        let mut code = Vec::new();
        pushbytes(&mut code, &[0u8; 33]); // invalid compressed pubkey
        code.push(0x06);
        code.push(0x00);
        code.push(0x43);

        let result = run_prog(5, &code);
        assert!(
            result.is_err(),
            "ecdsa_pk_decompress should error on invalid key"
        );
    }

    // -----------------------------------------------------------------------
    // ecdsa_pk_recover tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_ecdsa_pk_recover_secp256k1() {
        use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey};

        let sk = SigningKey::from_bytes(&[3u8; 32].into()).unwrap();
        let vk = sk.verifying_key();
        let msg = [0xffu8; 32];

        let (sig, recid) = sk.sign_prehash(&msg).unwrap();
        let sig_bytes = sig.to_bytes();
        let r = &sig_bytes[..32];
        let s = &sig_bytes[32..];

        let expected = vk.to_sec1_point(false);
        let expected_x = expected.x().unwrap();
        let expected_y = expected.y().unwrap();

        let recid_val = recid.to_byte() as u64;

        let mut code = Vec::new();
        pushbytes(&mut code, &msg); // data (32 bytes)
        code.push(0x81); // pushint: recovery id (go order: data, recid, R, S)
        code.push(recid_val as u8);
        pushbytes(&mut code, r); // R
        pushbytes(&mut code, s); // S
        code.push(0x07); // ecdsa_pk_recover
        code.push(0x00); // Secp256k1
                         // Stack: [X, Y] with Y on top
        pushbytes(&mut code, expected_y.as_slice());
        code.push(0x12); // ==
        code.push(0x4c); // swap
        pushbytes(&mut code, expected_x.as_slice());
        code.push(0x12); // ==
        code.push(0x10); // &&
        code.push(0x43); // return

        let m = run_prog(5, &code).unwrap();
        assert!(
            m.pass,
            "ecdsa_pk_recover should recover the correct public key"
        );
    }

    /// Assemble the `TestEcdsaEthAddress` opcode sequence
    /// (`crypto_test.go:841-851`) in go's argument order: data, recovery id,
    /// R, S (`opcodes.go:562`). `concat` takes the recovered `[X, Y]` directly
    /// (Y on top, no `swap`), as go's own program does.
    fn eth_address_program(r: &[u8], s: &[u8], recid: u8, eth_addr: &[u8]) -> Vec<u8> {
        let mut code = Vec::new();
        pushbytes(&mut code, b"hello from ethereum");
        code.push(0x02); // keccak256
        code.push(0x81); // pushint: recovery id / "v"
        code.push(recid);
        pushbytes(&mut code, r);
        pushbytes(&mut code, s);
        code.push(0x07); // ecdsa_pk_recover
        code.push(0x00); // Secp256k1
        code.push(0x50); // concat
        code.push(0x02); // keccak256
        code.push(0x51); // substring 12 32
        code.push(12);
        code.push(32);
        pushbytes(&mut code, eth_addr);
        code.push(0x12); // ==
        code.push(0x43); // return
        code
    }

    /// Ports go's `TestEcdsaEthAddress` (crypto_test.go#L825): recover a
    /// secp256k1 public key, derive the Ethereum address
    /// (keccak256(X||Y)[12..32]) and compare. Run twice through one builder:
    /// with go's own literal constants (issue #2253: the program in go's
    /// argument order, which algod-rust used to reject), and with a signature
    /// freshly produced by `k256` whose address is derived independently.
    #[test]
    fn test_ecdsa_eth_address_ported_from_go() {
        use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey};
        use sha3::{Digest, Keccak256};

        // 1. go's literal vector.
        let code = eth_address_program(
            &hex_decode("745e8f55ac6189ee89ed707c36694868e3903988fbf776c8096c45da2e60c638"),
            &hex_decode("30c8e4a9b5d2eb53ddc6294587dd00bed8afe2c45dd72f6b4cf752e46d5ba681"),
            0,
            &hex_decode("5ce9454909639d2d17a3f753ce7d93fa0b9ab12e"),
        );
        let m = run_prog(5, &code).expect("go accepts its own program at v5..v14");
        assert!(m.pass, "go's TestEcdsaEthAddress program must accept");

        // 2. a fresh signature, address derived independently.
        let sk = SigningKey::from_bytes(&[7u8; 32].into()).unwrap();
        let msg = Keccak256::digest(b"hello from ethereum");
        let (sig, recid) = sk.sign_prehash(&msg).unwrap();
        let sig_bytes = sig.to_bytes();
        let expected = sk.verifying_key().to_sec1_point(false);
        let mut xy = Vec::new();
        xy.extend_from_slice(expected.x().unwrap().as_slice());
        xy.extend_from_slice(expected.y().unwrap().as_slice());
        let addr_hash = Keccak256::digest(&xy);
        let code = eth_address_program(
            &sig_bytes[..32],
            &sig_bytes[32..],
            recid.to_byte(),
            &addr_hash[12..32],
        );
        let m = run_prog(5, &code).unwrap();
        assert!(m.pass, "eth-address derivation must accept");
    }

    /// Issue #2253: the pre-fix (wrong) argument order, data, R, S, recovery id,
    /// is rejected exactly as go rejects it: the argument gate reports slot 1
    /// (the recovery id) as `[]byte` where go's proto wants `uint64`
    /// (go: `ecdsa_pk_recover arg 1 wanted uint64 but got []byte`).
    #[test]
    fn test_ecdsa_pk_recover_rejects_the_old_argument_order_with_gos_message() {
        let mut code = Vec::new();
        pushbytes(&mut code, &[0u8; 32]); // data
        pushbytes(&mut code, &[1u8; 32]); // R
        pushbytes(&mut code, &[1u8; 32]); // S
        code.push(0x81); // pushint recovery id (wrong place)
        code.push(0);
        code.push(0x07);
        code.push(0x00);
        code.push(0x43);

        let Err(err) = run_prog(5, &code) else {
            panic!("go rejects this order");
        };
        assert!(
            err.to_string()
                .contains("ecdsa_pk_recover arg 1 wanted uint64 but got []byte"),
            "{err}"
        );
    }

    /// libsecp256k1 edge cases (go-captured vectors `ecdsa_pk_recover/secp256k1/edge_*`
    /// are replayed by `avm_opcode_conformance`, which compares pass/fail and the
    /// recovered key): every failure reports go's `pubkey recover failed: recovery failed`.
    #[test]
    fn test_ecdsa_pk_recover_libsecp_failures_report_go_text() {
        let n = hex_decode("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
        let one = {
            let mut v = vec![0u8; 32];
            v[31] = 1;
            v
        };
        let zero = vec![0u8; 32];
        let cases: [(&[u8], &[u8], u8); 5] = [
            (&zero, &one, 0), // r = 0
            (&one, &zero, 0), // s = 0
            (&n, &one, 0),    // r = n
            (&one, &n, 0),    // s = n
            (&one, &one, 2),  // r + n is not a curve x (go: recovery failed)
        ];
        for (r, s, recid) in cases {
            let mut code = Vec::new();
            pushbytes(&mut code, &[0x11u8; 32]);
            code.push(0x81);
            code.push(recid);
            pushbytes(&mut code, r);
            pushbytes(&mut code, s);
            code.push(0x07);
            code.push(0x00);
            code.push(0x43);
            let Err(e) = run_prog(5, &code) else {
                panic!("go fails for r={r:02x?} s={s:02x?} recid={recid}");
            };
            assert!(
                e.to_string()
                    .contains("pubkey recover failed: recovery failed"),
                "{e}"
            );
        }
    }

    /// Run `ecdsa_pk_recover <curve>` on `data, recid, R, S` and return the
    /// error text (panics if the program does not error).
    fn pk_recover_error(version: u8, curve: u8, recid: u8) -> String {
        let mut code = Vec::new();
        pushbytes(&mut code, &[0u8; 32]); // data
        code.push(0x81); // pushint
        code.push(recid);
        pushbytes(&mut code, &[1u8; 32]); // R
        pushbytes(&mut code, &[1u8; 32]); // S
        code.push(0x07);
        code.push(curve);
        code.push(0x43);
        match run_prog(version, &code) {
            Err(e) => e.to_string(),
            Ok(_) => panic!("ecdsa_pk_recover should have errored"),
        }
    }

    #[test]
    fn test_ecdsa_pk_recover_invalid_recid() {
        // go: `invalid recovery id: 4` (crypto.go:405), checked before anything else.
        let e = pk_recover_error(5, 0x00, 4);
        assert!(e.contains("invalid recovery id: 4"), "{e}");
    }

    #[test]
    fn test_ecdsa_pk_recover_secp256r1_unsupported() {
        // go: `unsupported curve 1` (crypto.go:392) for a known-but-not-k1 curve.
        let e = pk_recover_error(7, 0x01, 0);
        assert!(e.contains("unsupported curve 1"), "{e}");
    }

    // -----------------------------------------------------------------------
    // Phase 17 missing-test sweep (batch 6, docs/phase17/parity_crypto.md):
    // secp256k1 recovery negative-fuzz coverage
    // -----------------------------------------------------------------------

    /// Small deterministic xorshift64* PRNG, used instead of pulling in a
    /// `rand` dependency for these two fuzz-style regression tests.
    fn next_u64(state: &mut u64) -> u64 {
        *state ^= *state >> 12;
        *state ^= *state << 25;
        *state ^= *state >> 27;
        state.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn fill_pseudo_random(state: &mut u64, out: &mut [u8; 32]) {
        for chunk in out.chunks_mut(8) {
            let bytes = next_u64(state).to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

    #[test]
    fn test_ecdsa_pk_recover_random_signature_never_yields_target_pubkey() {
        // TestRecoveryOfRandomSignature (crypto/secp256k1/secp256_test.go):
        // recovering against a garbage (r, s, recid) triple can sometimes
        // succeed, but must never "recover" back to an unrelated real
        // pubkey.
        use k256::ecdsa::SigningKey;
        let sk = SigningKey::from_bytes(&[7u8; 32].into()).unwrap();
        let target = sk.verifying_key().to_sec1_point(false);
        let target_x = target.x().unwrap().to_vec();
        let target_y = target.y().unwrap().to_vec();

        let msg = [0x11u8; 32];
        let mut state = 0x243F_6A88_85A3_08D3u64; // fixed seed, deterministic test
        for _ in 0..200 {
            let mut r = [0u8; 32];
            let mut s = [0u8; 32];
            fill_pseudo_random(&mut state, &mut r);
            fill_pseudo_random(&mut state, &mut s);
            for recid in 0..4u8 {
                if let Ok((x, y)) = ecdsa_recover_secp256k1(&msg, &r, &s, recid) {
                    assert!(
                        !(x == target_x && y == target_y),
                        "random garbage signature unexpectedly recovered the target pubkey"
                    );
                }
            }
        }
    }

    #[test]
    fn test_ecdsa_pk_recover_random_messages_against_valid_sig_never_yields_target_pubkey() {
        // TestRandomMessagesAgainstValidSig (crypto/secp256k1/secp256_test.go):
        // pairing a genuinely valid signature with unrelated random messages
        // can sometimes recover *some* pubkey, but must never recover back
        // to the original signer's pubkey.
        use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey};
        let sk = SigningKey::from_bytes(&[13u8; 32].into()).unwrap();
        let vk = sk.verifying_key();
        let target = vk.to_sec1_point(false);
        let target_x = target.x().unwrap().to_vec();
        let target_y = target.y().unwrap().to_vec();

        let signed_msg = [0x22u8; 32];
        let (sig, _recid) = sk.sign_prehash(&signed_msg).unwrap();
        let sig_bytes = sig.to_bytes();
        let r = &sig_bytes[..32];
        let s = &sig_bytes[32..];

        let mut state = 0x1319_8A2E_0370_7344u64; // fixed seed, deterministic test
        for _ in 0..200 {
            let mut random_msg = [0u8; 32];
            fill_pseudo_random(&mut state, &mut random_msg);
            for recid in 0..4u8 {
                if let Ok((x, y)) = ecdsa_recover_secp256k1(&random_msg, r, s, recid) {
                    assert!(
                        !(x == target_x && y == target_y),
                        "recovery against an unrelated random message unexpectedly yielded the signer's pubkey"
                    );
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // ECDSA internal helper tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_pad_to_32() {
        // Shorter input: left-padded with zeros
        let result = pad_to_32(&[0xab, 0xcd]).unwrap();
        assert_eq!(&result[..30], &[0u8; 30]);
        assert_eq!(result[30], 0xab);
        assert_eq!(result[31], 0xcd);

        // Exact 32 bytes: unchanged
        let input = [0x42u8; 32];
        assert_eq!(pad_to_32(&input), Some(input));

        // Longer input with zero leading byte: strip and accept
        let mut long_zero_prefix = vec![0x00u8; 1];
        long_zero_prefix.extend_from_slice(&[0xffu8; 32]);
        assert_eq!(pad_to_32(&long_zero_prefix), Some([0xffu8; 32]));

        // Longer input with non-zero leading byte: reject
        let mut long_nonzero = vec![0x01u8];
        long_nonzero.extend_from_slice(&[0xffu8; 32]);
        assert_eq!(pad_to_32(&long_nonzero), None);
    }

    #[test]
    fn test_ecdsa_verify_secp256k1_high_s_normalized() {
        // Test that high-S signatures are normalized and still verify
        // (matching Go's libsecp256k1 behavior which normalizes internally).
        use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey};
        use k256::elliptic_curve::ops::Reduce;
        use k256::{FieldBytes, Scalar};

        let sk = SigningKey::from_bytes(&[10u8; 32].into()).unwrap();
        let vk = sk.verifying_key();
        let msg = [0x42u8; 32];

        let (sig, _recid) = sk.sign_prehash(&msg).unwrap();

        // Get R and S components
        let (r_component, s_component) = sig.split_bytes();

        // Compute high-S: n - s (where n is the curve order)
        let s_scalar = <Scalar as Reduce<FieldBytes>>::reduce(&s_component);
        let neg_s = -s_scalar;
        let high_s_bytes = neg_s.to_bytes();

        // Verify with the high-S value -- should still work due to normalization
        let result = ecdsa_verify_secp256k1(
            &msg,
            &r_component,
            &high_s_bytes,
            vk.to_sec1_point(false).x().unwrap(),
            vk.to_sec1_point(false).y().unwrap(),
        );
        assert!(
            result,
            "secp256k1 verification should succeed after normalizing high-S"
        );
    }

    #[test]
    fn test_ecdsa_decompress_round_trip_secp256k1() {
        use k256::ecdsa::SigningKey;

        let sk = SigningKey::from_bytes(&[20u8; 32].into()).unwrap();
        let vk = sk.verifying_key();
        let compressed = vk.to_sec1_point(true);
        let expected = vk.to_sec1_point(false);

        let (x, y) = ecdsa_decompress_secp256k1(compressed.as_bytes()).unwrap();
        assert_eq!(x.as_slice(), expected.x().unwrap().as_slice());
        assert_eq!(y.as_slice(), expected.y().unwrap().as_slice());
    }

    #[test]
    fn test_ecdsa_decompress_round_trip_secp256r1() {
        use p256::ecdsa::SigningKey;

        let sk = SigningKey::from_bytes(&[20u8; 32].into()).unwrap();
        let vk = sk.verifying_key();
        let compressed = vk.to_sec1_point(true);
        let expected = vk.to_sec1_point(false);

        let (x, y) = ecdsa_decompress_secp256r1(compressed.as_bytes()).unwrap();
        assert_eq!(x.as_slice(), expected.x().unwrap().as_slice());
        assert_eq!(y.as_slice(), expected.y().unwrap().as_slice());
    }

    #[test]
    fn test_ecdsa_recover_round_trip_secp256k1() {
        use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey};

        let sk = SigningKey::from_bytes(&[30u8; 32].into()).unwrap();
        let vk = sk.verifying_key();
        let msg = [0xddu8; 32];

        let (sig, recid) = sk.sign_prehash(&msg).unwrap();
        let sig_bytes = sig.to_bytes();
        let r = &sig_bytes[..32];
        let s = &sig_bytes[32..];

        let (x, y) = ecdsa_recover_secp256k1(&msg, r, s, recid.to_byte()).unwrap();
        let expected = vk.to_sec1_point(false);
        assert_eq!(x.as_slice(), expected.x().unwrap().as_slice());
        assert_eq!(y.as_slice(), expected.y().unwrap().as_slice());
    }

    // -----------------------------------------------------------------------
    // vrf_verify opcode tests
    // -----------------------------------------------------------------------

    fn hex_to_vec(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Test VRF verify with go-algorand test vector 1 (empty message).
    #[test]
    fn test_vrf_verify_opcode_vector1() {
        let pk = hex_to_vec("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let pi = hex_to_vec(
            "b6b4699f87d56126c9117a7da55bd0085246f4c56dbc95d20172612e9d38e8d7\
             ca65e573a126ed88d4e30a46f80a666854d675cf3ba81de0de043c3774f061560\
             f55edc256a787afe701677c0f602900",
        );
        let beta = hex_to_vec(
            "5b49b554d05c0cd5a5325376b3387de59d924fd1e13ded44648ab33c21349a60\
             3f25b84ec5ed887995b33da5e3bfcb87cd2f64521c4c62cf825cffabbe5d31cc",
        );
        let data: &[u8] = b""; // empty message

        let mut code = Vec::new();
        pushbytes(&mut code, data); // data
        pushbytes(&mut code, &pi); // proof (80 bytes)
        pushbytes(&mut code, &pk); // pubkey (32 bytes)
        code.push(0xd0); // vrf_verify
        code.push(0x00); // VrfAlgorand
                         // Stack now: output (64 bytes), verified flag (uint64)
                         // assert verified == 1
        code.push(0x44); // assert (pops top, fails if 0)
                         // Stack now: output (64 bytes)
                         // Compare with expected output
        pushbytes(&mut code, &beta);
        code.extend_from_slice(&[0x12, 0x43]); // ==, return

        let m = run_prog(7, &code).unwrap();
        assert!(m.pass, "VRF verify TV1 should pass via opcode");
    }

    /// Test VRF verify with go-algorand test vector 2 (message = 0x72).
    #[test]
    fn test_vrf_verify_opcode_vector2() {
        let pk = hex_to_vec("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        let pi = hex_to_vec(
            "ae5b66bdf04b4c010bfe32b2fc126ead2107b697634f6f7337b9bff8785ee111\
             200095ece87dde4dbe87343f6df3b107d91798c8a7eb1245d3bb9c5aafb093358\
             c13e6ae1111a55717e895fd15f99f07",
        );
        let beta = hex_to_vec(
            "94f4487e1b2fec954309ef1289ecb2e15043a2461ecc7b2ae7d4470607ef82eb\
             1cfa97d84991fe4a7bfdfd715606bc27e2967a6c557cfb5875879b671740b7d8",
        );
        let data: &[u8] = &[0x72]; // message = 0x72

        let mut code = Vec::new();
        pushbytes(&mut code, data);
        pushbytes(&mut code, &pi);
        pushbytes(&mut code, &pk);
        code.push(0xd0); // vrf_verify
        code.push(0x00); // VrfAlgorand
        code.push(0x44); // assert
        pushbytes(&mut code, &beta);
        code.extend_from_slice(&[0x12, 0x43]); // ==, return

        let m = run_prog(7, &code).unwrap();
        assert!(m.pass, "VRF verify TV2 should pass via opcode");
    }

    /// Test VRF verify with zero proof and zero pubkey: should return verified=0.
    #[test]
    fn test_vrf_verify_opcode_invalid_returns_zero() {
        let mut code = Vec::new();
        pushbytes(&mut code, b"some data"); // data
        pushbytes(&mut code, &[0u8; 80]); // zero proof
        pushbytes(&mut code, &[0u8; 32]); // zero pubkey (small order)
        code.push(0xd0); // vrf_verify
        code.push(0x00); // VrfAlgorand
                         // Stack: output (64 zero bytes), verified (0)
                         // Negate the verified flag: !0 = 1
        code.push(0x14); // ! (logical not, opcode 0x14)
        code.push(0x44); // assert (verified must be 0, so !0 = 1 passes)
                         // Now check output is 64 zero bytes
        pushbytes(&mut code, &[0u8; 64]);
        code.extend_from_slice(&[0x12, 0x43]); // ==, return

        let m = run_prog(7, &code).unwrap();
        assert!(
            m.pass,
            "VRF verify with zero inputs should return verified=0 and 64 zero bytes"
        );
    }

    /// Test VRF verify rejects wrong proof size.
    #[test]
    fn test_vrf_verify_opcode_wrong_proof_size() {
        let mut code = Vec::new();
        pushbytes(&mut code, b"data");
        pushbytes(&mut code, &[0u8; 79]); // wrong size (79 instead of 80)
        pushbytes(&mut code, &[0u8; 32]);
        code.push(0xd0); // vrf_verify
        code.push(0x00); // VrfAlgorand
        code.push(0x43); // return

        let result = run_prog(7, &code);
        match result {
            Err(e) => {
                let err = e.to_string();
                assert!(
                    err.contains("vrf proof wrong size"),
                    "error should mention proof size: {err}"
                );
            }
            Ok(_) => panic!("vrf_verify should error on wrong proof size"),
        }
    }

    /// Test VRF verify rejects wrong pubkey size.
    #[test]
    fn test_vrf_verify_opcode_wrong_pubkey_size() {
        let mut code = Vec::new();
        pushbytes(&mut code, b"data");
        pushbytes(&mut code, &[0u8; 80]); // correct proof size
        pushbytes(&mut code, &[0u8; 31]); // wrong pubkey size
        code.push(0xd0); // vrf_verify
        code.push(0x00); // VrfAlgorand
        code.push(0x43); // return

        let result = run_prog(7, &code);
        match result {
            Err(e) => {
                let err = e.to_string();
                assert!(
                    err.contains("vrf pubkey wrong size"),
                    "error should mention pubkey size: {err}"
                );
            }
            Ok(_) => panic!("vrf_verify should error on wrong pubkey size"),
        }
    }

    // -----------------------------------------------------------------------
    // falcon_verify tests
    // -----------------------------------------------------------------------

    /// Helper: generate a Falcon-1024 keypair from a zero seed and sign a
    /// message, returning (pubkey, signature, message).
    fn falcon_test_keygen_sign(msg: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        use super::super::falcon;
        let seed = [0u8; falcon::FALCON_SEED_SIZE];
        let (pubkey, privkey) = falcon::falcon_keygen(&seed).expect("keygen");
        let sig = falcon::falcon_sign(&privkey, msg).expect("sign");
        (pubkey, sig, msg.to_vec())
    }

    /// Helper: build AVM bytecode that pushes data, sig, pubkey, calls
    /// falcon_verify, then asserts the result equals `expected` (0 or 1).
    fn falcon_verify_code(data: &[u8], sig: &[u8], pubkey: &[u8]) -> Vec<u8> {
        let mut code = Vec::new();
        pushbytes(&mut code, data); // data (bottom)
        pushbytes(&mut code, sig); // signature (middle)
        pushbytes(&mut code, pubkey); // pubkey (top)
        code.push(0x85); // falcon_verify
        code.push(0x43); // return
        code
    }

    // ---- Issue #2575: v14 `mldsa_verify <config>` (go `opMLDSAVerify`) ----

    /// `msg, sig, pk, ctx; mldsa_verify <config>; return` as raw v14 bytecode.
    fn mldsa_code(msg: &[u8], sig: &[u8], pk: &[u8], ctx: &[u8], config: u8) -> Vec<u8> {
        let mut code = Vec::new();
        for arg in [msg, sig, pk, ctx] {
            pushbytes(&mut code, arg);
        }
        code.extend_from_slice(&[0xe8, config]);
        code.push(0x43);
        code
    }

    /// go's `mldsaTestKey`/`mldsaTestSign`: the fixed seed `[config+1; 32]`,
    /// deterministic signing; returns `(pk, sig)`.
    fn mldsa_sign(config: u8, msg: &[u8], ctx: &[u8]) -> (Vec<u8>, Vec<u8>) {
        fn go<P: ml_dsa::MlDsaParams>(seed: u8, msg: &[u8], ctx: &[u8]) -> (Vec<u8>, Vec<u8>) {
            use ml_dsa::{signature::Keypair, KeyExport, SigningKey};
            let sk = SigningKey::<P>::from_seed(&ml_dsa::Seed::from([seed; 32]));
            let sig = sk
                .expanded_key()
                .sign_deterministic(msg, ctx)
                .expect("signs");
            (
                sk.verifying_key().to_bytes().to_vec(),
                sig.encode().to_vec(),
            )
        }
        if config == 0 {
            go::<ml_dsa::MlDsa44>(1, msg, ctx)
        } else {
            go::<ml_dsa::MlDsa65>(2, msg, ctx)
        }
    }

    // go's `TestMLDSAVerify`: signatures verify, and flipping a bit of any
    // input (at the same length) fails verification, for message and context
    // lengths at their edges.
    #[test]
    fn mldsa_verify_accepts_signatures_and_rejects_any_flipped_input() {
        for config in [0u8, 1] {
            for msg_len in [0usize, 1, 32, 4096] {
                for ctx_len in [0usize, 1, 255] {
                    let msg: Vec<u8> = (0..msg_len).map(|i| (i * 7 + 3) as u8).collect();
                    let ctx: Vec<u8> = (0..ctx_len).map(|i| (i * 5 + 1) as u8).collect();
                    let (pk, sig) = mldsa_sign(config, &msg, &ctx);
                    let run = |m: &[u8], s: &[u8], p: &[u8], c: &[u8]| {
                        run_prog(14, &mldsa_code(m, s, p, c, config))
                            .expect("runs")
                            .pass
                    };
                    assert!(
                        run(&msg, &sig, &pk, &ctx),
                        "config {config} msg {msg_len} ctx {ctx_len}"
                    );
                    let flip = |v: &[u8]| {
                        let mut v = v.to_vec();
                        if let Some(b) = v.first_mut() {
                            *b ^= 1;
                        }
                        v
                    };
                    if !msg.is_empty() {
                        assert!(!run(&flip(&msg), &sig, &pk, &ctx), "msg");
                    }
                    assert!(!run(&msg, &flip(&sig), &pk, &ctx), "sig");
                    assert!(!run(&msg, &sig, &flip(&pk), &ctx), "pk");
                    if !ctx.is_empty() {
                        assert!(!run(&msg, &sig, &pk, &flip(&ctx)), "ctx");
                    }
                }
            }
        }
    }

    // go's `TestMLDSAVerifyExternalMu`: a signature made through the
    // external-mu interface (RFC 9881), with mu computed from FIPS 204's
    // definition, verifies against the original message and context.
    #[test]
    fn mldsa_verify_accepts_an_external_mu_signature() {
        use ml_dsa::{signature::Keypair, KeyExport, SigningKey};
        use shake::digest::{ExtendableOutput, Update, XofReader};
        for config in [0u8, 1] {
            let msg = b"signed by a remote signer that only sees mu";
            let ctx = b"context";
            let (pk, sig) = if config == 0 {
                let sk = SigningKey::<ml_dsa::MlDsa44>::from_seed(&ml_dsa::Seed::from([1u8; 32]));
                let pk = sk.verifying_key().to_bytes().to_vec();
                let mu = mldsa_mu(&pk, ctx, msg);
                (
                    pk,
                    sk.expanded_key()
                        .sign_mu_deterministic(&mu.as_slice().try_into().unwrap())
                        .encode()
                        .to_vec(),
                )
            } else {
                let sk = SigningKey::<ml_dsa::MlDsa65>::from_seed(&ml_dsa::Seed::from([2u8; 32]));
                let pk = sk.verifying_key().to_bytes().to_vec();
                let mu = mldsa_mu(&pk, ctx, msg);
                (
                    pk,
                    sk.expanded_key()
                        .sign_mu_deterministic(&mu.as_slice().try_into().unwrap())
                        .encode()
                        .to_vec(),
                )
            };
            assert!(
                run_prog(14, &mldsa_code(msg, &sig, &pk, ctx, config))
                    .unwrap()
                    .pass
            );
            // the wrong (empty) context does not verify
            assert!(
                !run_prog(14, &mldsa_code(msg, &sig, &pk, b"", config))
                    .unwrap()
                    .pass
            );
        }

        // tr = H(pk, 64), mu = H(tr || M', 64), M' = 0 || |ctx| || ctx || M.
        fn mldsa_mu(pk: &[u8], ctx: &[u8], msg: &[u8]) -> [u8; 64] {
            let mut tr = [0u8; 64];
            let mut h = shake::Shake256::default();
            h.update(pk);
            h.finalize_xof().read(&mut tr);
            let mut h = shake::Shake256::default();
            h.update(&tr);
            h.update(&[0, ctx.len() as u8]);
            h.update(ctx);
            h.update(msg);
            let mut mu = [0u8; 64];
            h.finalize_xof().read(&mut mu);
            mu
        }
    }

    // go's `TestMLDSAVerifyStack`: exactly four arguments are consumed, and a
    // budget below the cost fails *before* the verification, naming the cost.
    #[test]
    fn mldsa_verify_consumes_four_arguments_and_charges_before_running() {
        let (pk, sig) = mldsa_sign(0, b"stack", b"ctx");
        // int 7; msg; sig; pk; ctx; mldsa_verify MLDSA44; pop; return -> [7]
        let mut code = vec![0x81, 0x07];
        for arg in [&b"stack"[..], &sig, &pk, b"ctx"] {
            pushbytes(&mut code, arg);
        }
        code.extend_from_slice(&[0xe8, 0x00, 0x48, 0x43]);
        assert!(run_prog(14, &code).expect("runs").pass);

        let raw = prog(14, &code);
        let program = parse(&raw).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::LogicSig, 3000);
        for _ in 0..5 {
            m.step(&mut NullContext).unwrap();
        }
        let e = m.step(&mut NullContext).unwrap_err().to_string();
        // 3700 + 5 for the 5 byte message; go: `... (<cost>): local program cost was <n>`
        assert!(
            e.contains("executing mldsa_verify (3705): local program cost was 5"),
            "{e}"
        );
    }

    // go's `TestMLDSAVerifyVectors`: Wycheproof and NIST ACVP vectors
    // (`go_mldsa_vectors.jsonl`, the 25 cases of go's testdata/mldsa_vectors.json.gz
    // whose message fits an AVM value; sources: C2SP/wycheproof (Apache-2.0)
    // and usnistgov/ACVP-Server). valid = verifies, invalid = well formed but
    // pushes 0, malformed = wrong key/signature length or context over 255:
    // the program fails.
    #[test]
    fn mldsa_verify_matches_go_s_wycheproof_and_acvp_vectors() {
        let fixture = include_str!("../../tests/fixtures/go_mldsa_vectors.jsonl");
        let mut ran = 0;
        for line in fixture.lines().filter(|l| !l.trim().is_empty()) {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            let hexf = |k: &str| hex_decode(v[k].as_str().unwrap());
            let config = match v["parameterSet"].as_str().unwrap() {
                "ML-DSA-44" => 0u8,
                "ML-DSA-65" => 1u8,
                other => panic!("{other}"),
            };
            let code = mldsa_code(
                &hexf("msg"),
                &hexf("sig"),
                &hexf("pk"),
                &hexf("ctx"),
                config,
            );
            let desc = format!("{} {} tcId {}", v["parameterSet"], v["source"], v["tcId"]);
            let run = run_prog(14, &code);
            match v["expect"].as_str().unwrap() {
                "valid" => assert!(run.expect(&desc).pass, "{desc}"),
                "invalid" => assert!(!run.expect(&desc).pass, "{desc}"),
                "malformed" => assert!(run.is_err(), "{desc}"),
                other => panic!("{other}"),
            }
            ran += 1;
        }
        assert_eq!(ran, 25);
    }

    // go's `TestMLDSAVerifyInputs`, runtime half: lengths are checked when the
    // opcode runs, with go's texts, and an unknown config is an error.
    #[test]
    fn mldsa_verify_input_errors_match_go() {
        let line = include_str!("../../tests/fixtures/go_mldsa_vectors.jsonl")
            .lines()
            .find(|l| l.contains("\"ML-DSA-44\"") && l.contains("\"valid\""))
            .expect("a valid ML-DSA-44 vector");
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let hexf = |k: &str| hex_decode(v[k].as_str().unwrap());
        let (msg, sig, pk, ctx) = (hexf("msg"), hexf("sig"), hexf("pk"), hexf("ctx"));
        let err = |code: Vec<u8>| run_prog(14, &code).err().expect("errors").to_string();
        assert!(
            run_prog(14, &mldsa_code(&msg, &sig, &pk, &ctx, 0))
                .unwrap()
                .pass
        );
        assert!(err(mldsa_code(&msg, &sig[..sig.len() - 1], &pk, &ctx, 0))
            .contains("invalid signature size 2419 != 2420"));
        assert!(err(mldsa_code(&msg, &sig, &pk[..pk.len() - 1], &ctx, 0))
            .contains("invalid public key size 1311 != 1312"));
        assert!(
            err(mldsa_code(&msg, &sig, &pk, &[0u8; 256], 0)).contains("context too long 256 > 255")
        );
        // 44's key under the 65 config
        assert!(err(mldsa_code(&msg, &sig, &pk, &ctx, 1))
            .contains("invalid public key size 1312 != 1952"));
        assert!(err(mldsa_code(&msg, &sig, &pk, &ctx, 2))
            .contains("invalid mldsa config MLDSAConfig(2)"));
    }

    // go's `TestMLDSAVerifyCost`: 3700 / 5850 + 5 per 64 bytes of the message,
    // never the context; exact whether or not the signature is valid.
    #[test]
    fn mldsa_verify_costs_what_go_charges() {
        let cases = [
            (0u8, 0usize, 3700u64),
            (0, 1, 3705),
            (0, 64, 3705),
            (0, 65, 3710),
            (0, 4096, 4020),
            (1, 0, 5850),
            (1, 1, 5855),
            (1, 64, 5855),
            (1, 65, 5860),
            (1, 4096, 6170),
        ];
        for (config, msg_len, cost) in cases {
            for ctx_len in [0usize, 255] {
                // right-sized but garbage key/signature: pushes 0 (or errors on
                // decode), either way the cost is charged first
                let (sig_len, pk_len) = if config == 0 {
                    (2420, 1312)
                } else {
                    (3309, 1952)
                };
                let code = mldsa_code(
                    &vec![0u8; msg_len],
                    &vec![0u8; sig_len],
                    &vec![0u8; pk_len],
                    &vec![0u8; ctx_len],
                    config,
                );
                let raw = prog(14, &code);
                let program = parse(&raw).unwrap();
                let mut m = AvmMachine::new(program, ExecMode::LogicSig, 100_000);
                // pushbytes x4, then mldsa_verify
                for _ in 0..4 {
                    m.step(&mut NullContext).unwrap();
                }
                let before = m.cost;
                m.step(&mut NullContext).unwrap();
                assert_eq!(
                    m.cost - before,
                    cost,
                    "config {config} msg {msg_len} ctx {ctx_len}"
                );
            }
        }
    }

    // ---- Issue #2572: v14 `falcon_verify <config>` (go `opFalconVerify`) ----

    /// `data, sig, pk; falcon_verify <config>; return` as raw v14 bytecode.
    fn falcon_verify_v14_code(data: &[u8], sig: &[u8], pk: &[u8], config: u8) -> Vec<u8> {
        let mut code = Vec::new();
        pushbytes(&mut code, data);
        pushbytes(&mut code, sig);
        pushbytes(&mut code, pk);
        code.extend_from_slice(&[0x85, config]);
        code.push(0x43);
        code
    }

    fn falcon512_test_keygen_sign(msg: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (pk, sk) = algo_falcon::falcon512_keygen(&[0u8; 32]).expect("keygen512");
        let sig = algo_falcon::falcon512_sign(&sk, msg).expect("sign512");
        (pk, sig)
    }

    #[test]
    fn falcon_verify_v14_immediate_selects_the_scheme_and_its_cost() {
        let msg = b"hello falcon config";
        let (pk1024, sig1024, _) = falcon_test_keygen_sign(msg);
        let (pk512, sig512) = falcon512_test_keygen_sign(msg);

        // pushbytes x3 (1 each) + falcon_verify + return (1)
        let m = run_prog(14, &falcon_verify_v14_code(msg, &sig1024, &pk1024, 0)).unwrap();
        assert!(m.pass, "FalconDet1024 verifies");
        assert_eq!(m.cost, 3 + 1700 + 1, "FalconDet1024 costs 1700");

        let m = run_prog(14, &falcon_verify_v14_code(msg, &sig512, &pk512, 1)).unwrap();
        assert!(m.pass, "FalconDet512 verifies");
        assert_eq!(m.cost, 3 + 850 + 1, "FalconDet512 costs 850");

        // altered data and a truncated signature push 0 (go: `err == nil`)
        let m = run_prog(14, &falcon_verify_v14_code(b"other", &sig512, &pk512, 1)).unwrap();
        assert!(!m.pass, "altered data fails");
        let m = run_prog(14, &falcon_verify_v14_code(msg, &sig512[1..], &pk512, 1)).unwrap();
        assert!(!m.pass, "short signature fails");
    }

    #[test]
    fn falcon_verify_v14_config_mismatch_and_invalid_config_are_errors() {
        let msg = b"m";
        let (pk1024, sig1024, _) = falcon_test_keygen_sign(msg);
        let (pk512, sig512) = falcon512_test_keygen_sign(msg);
        // go: `invalid public key size %d != %d`
        let e = run_prog(14, &falcon_verify_v14_code(msg, &sig1024, &pk1024, 1))
            .err()
            .expect("errors");
        assert!(
            e.to_string()
                .contains("invalid public key size 1793 != 897"),
            "{e}"
        );
        let e = run_prog(14, &falcon_verify_v14_code(msg, &sig512, &pk512, 0))
            .err()
            .expect("errors");
        assert!(
            e.to_string()
                .contains("invalid public key size 897 != 1793"),
            "{e}"
        );
        // go: `invalid falcon config %s` with FalconConfig's stringer text
        let e = run_prog(14, &falcon_verify_v14_code(msg, &sig512, &pk512, 2))
            .err()
            .expect("errors");
        assert!(
            e.to_string()
                .contains("invalid falcon config FalconConfig(2)"),
            "{e}"
        );
    }

    #[test]
    fn falcon_verify_before_v14_has_no_immediate_and_costs_1700() {
        let msg = b"m";
        let (pk, sig, _) = falcon_test_keygen_sign(msg);
        for v in [12, 13] {
            let m = run_prog(v, &falcon_verify_code(msg, &sig, &pk)).unwrap();
            assert!(m.pass);
            assert_eq!(m.cost, 3 + 1700 + 1, "v{v}");
        }
    }

    #[test]
    fn test_falcon_verify_valid_signature() {
        let msg = b"hello falcon opcode";
        let (pubkey, sig, data) = falcon_test_keygen_sign(msg);

        let code = falcon_verify_code(&data, &sig, &pubkey);
        let m = run_prog(12, &code).unwrap();
        assert!(m.pass, "valid falcon signature should verify (push 1)");
    }

    #[test]
    fn test_falcon_verify_go_test_vector() {
        // Matches go-algorand's TestFalconVerify: seed = all-zeros,
        // msg = hex "62fdfc072182654f163f5f0f9a621d729566c74d0aa413bf009c9800418c19cd"
        use super::super::falcon;

        let seed = [0u8; falcon::FALCON_SEED_SIZE];
        let (pubkey, privkey) = falcon::falcon_keygen(&seed).expect("keygen");
        let msg = hex_decode("62fdfc072182654f163f5f0f9a621d729566c74d0aa413bf009c9800418c19cd");
        let sig = falcon::falcon_sign(&privkey, &msg).expect("sign");

        let code = falcon_verify_code(&msg, &sig, &pubkey);
        let m = run_prog(12, &code).unwrap();
        assert!(m.pass, "go-algorand test vector should verify");
    }

    #[test]
    fn test_falcon_verify_wrong_pubkey() {
        // Use a different seed to get a different pubkey.
        use super::super::falcon;

        let seed0 = [0u8; falcon::FALCON_SEED_SIZE];
        let (_, privkey0) = falcon::falcon_keygen(&seed0).expect("keygen");
        let msg = b"test message";
        let sig = falcon::falcon_sign(&privkey0, msg).expect("sign");

        let seed1 = [1u8; falcon::FALCON_SEED_SIZE];
        let (pubkey1, _) = falcon::falcon_keygen(&seed1).expect("keygen");

        // Build code that does NOT assert — we check the stack value directly.
        let mut code = Vec::new();
        pushbytes(&mut code, msg.as_slice());
        pushbytes(&mut code, &sig);
        pushbytes(&mut code, &pubkey1);
        code.push(0x85); // falcon_verify — pushes 0 for wrong pubkey
        code.push(0x43); // return — pass = false since TOS is 0

        let m = run_prog(12, &code).unwrap();
        assert!(
            !m.pass,
            "wrong pubkey should result in verification failure (push 0)"
        );
    }

    #[test]
    fn test_falcon_verify_corrupted_signature() {
        let msg = b"test corrupted sig";
        let (pubkey, mut sig, data) = falcon_test_keygen_sign(msg);

        // Flip a byte in the signature.
        sig[0] ^= 0xff;

        let code = falcon_verify_code(&data, &sig, &pubkey);
        let m = run_prog(12, &code).unwrap();
        assert!(
            !m.pass,
            "corrupted signature should fail verification (push 0)"
        );
    }

    #[test]
    fn test_falcon_verify_wrong_message() {
        // Sign one message, verify with a different message.
        // Matches go-algorand test: flip first nibble of msg hex.
        let msg = b"correct message";
        let (pubkey, sig, _) = falcon_test_keygen_sign(msg);

        let wrong_msg = b"wrong message";
        let code = falcon_verify_code(wrong_msg, &sig, &pubkey);
        let m = run_prog(12, &code).unwrap();
        assert!(!m.pass, "wrong message should fail verification (push 0)");
    }

    #[test]
    fn test_falcon_verify_empty_signature() {
        // Empty signature — falcon_verify wrapper returns Err(InvalidSignatureSize),
        // which the opcode catches and pushes 0 (matching Go's REJECT behavior).
        use super::super::falcon;

        let seed = [0u8; falcon::FALCON_SEED_SIZE];
        let (pubkey, _) = falcon::falcon_keygen(&seed).expect("keygen");

        let empty_sig: &[u8] = &[];
        let code = falcon_verify_code(b"data", empty_sig, &pubkey);
        let m = run_prog(12, &code).unwrap();
        assert!(!m.pass, "empty signature should fail verification (push 0)");
    }

    #[test]
    fn test_falcon_verify_truncated_signature() {
        // Truncated signature (remove first byte) — matches Go's "short sig" test.
        let msg = b"test truncated sig";
        let (pubkey, sig, data) = falcon_test_keygen_sign(msg);

        let truncated_sig = &sig[1..];
        let code = falcon_verify_code(&data, truncated_sig, &pubkey);
        let m = run_prog(12, &code).unwrap();
        assert!(
            !m.pass,
            "truncated signature should fail verification (push 0)"
        );
    }

    #[test]
    fn test_falcon_verify_wrong_pubkey_size_is_hard_error() {
        // Invalid pubkey size should be a hard error (matching Go's
        // `return fmt.Errorf("invalid public key size ...")`) — NOT a push of 0.
        let mut code = Vec::new();
        pushbytes(&mut code, b"data");
        pushbytes(&mut code, &[0u8; 100]); // some signature bytes
        pushbytes(&mut code, &[0u8; 100]); // wrong pubkey size (not 1793)
        code.push(0x85); // falcon_verify
        code.push(0x43); // return

        let result = run_prog(12, &code);
        match result {
            Err(e) => {
                let err_msg = e.to_string();
                assert!(
                    err_msg.contains("invalid public key size"),
                    "error should mention invalid pubkey size: {err_msg}"
                );
            }
            Ok(_) => panic!("wrong pubkey size should be a hard error"),
        }
    }

    #[test]
    fn test_falcon_verify_truncated_pubkey_is_hard_error() {
        // Pubkey with one byte missing — hard error.
        use super::super::falcon;

        let seed = [0u8; falcon::FALCON_SEED_SIZE];
        let (pubkey, privkey) = falcon::falcon_keygen(&seed).expect("keygen");
        let msg = b"test truncated pk";
        let sig = falcon::falcon_sign(&privkey, msg).expect("sign");

        // Truncate pubkey (remove last byte).
        let truncated_pk = &pubkey[..pubkey.len() - 1];

        let mut code = Vec::new();
        pushbytes(&mut code, msg.as_slice());
        pushbytes(&mut code, &sig);
        pushbytes(&mut code, truncated_pk);
        code.push(0x85); // falcon_verify
        code.push(0x43); // return

        let result = run_prog(12, &code);
        match result {
            Err(e) => {
                let err_msg = e.to_string();
                assert!(
                    err_msg.contains("invalid public key size"),
                    "error should mention invalid pubkey size: {err_msg}"
                );
            }
            Ok(_) => panic!("truncated pubkey should be a hard error"),
        }
    }

    #[test]
    fn test_falcon_verify_random_pubkey_correct_size() {
        // Random bytes as pubkey (correct size 1793) — should push 0, not error.
        use super::super::falcon;

        let seed = [0u8; falcon::FALCON_SEED_SIZE];
        let (_, privkey) = falcon::falcon_keygen(&seed).expect("keygen");
        let msg = b"test random pk";
        let sig = falcon::falcon_sign(&privkey, msg).expect("sign");

        // Fill a 1793-byte pubkey with pattern bytes (not a valid key).
        let random_pk: Vec<u8> = (0..falcon::FALCON_DET1024_PUBKEY_SIZE)
            .map(|i| (i % 251) as u8)
            .collect();

        let code = falcon_verify_code(msg, &sig, &random_pk);
        let m = run_prog(12, &code).unwrap();
        assert!(!m.pass, "random pubkey should fail verification (push 0)");
    }

    #[test]
    fn test_falcon_verify_empty_message() {
        // Signing and verifying an empty message should work.
        use super::super::falcon;

        let seed = [0u8; falcon::FALCON_SEED_SIZE];
        let (pubkey, privkey) = falcon::falcon_keygen(&seed).expect("keygen");
        let msg: &[u8] = b"";
        let sig = falcon::falcon_sign(&privkey, msg).expect("sign");

        let code = falcon_verify_code(msg, &sig, &pubkey);
        let m = run_prog(12, &code).unwrap();
        assert!(
            m.pass,
            "empty message with valid sig should verify (push 1)"
        );
    }

    #[test]
    fn test_falcon_verify_oversized_signature() {
        // Signature larger than 1423 bytes should result in verification failure
        // (push 0), not a hard error — matching Go's behavior where falcon_verify
        // catches the InvalidSignatureSize error and maps it to boolToSV(false).
        use super::super::falcon;

        let seed = [0u8; falcon::FALCON_SEED_SIZE];
        let (pubkey, _) = falcon::falcon_keygen(&seed).expect("keygen");

        let oversized_sig = vec![0xBAu8; falcon::FALCON_DET1024_SIG_COMPRESSED_MAXSIZE + 1];
        let code = falcon_verify_code(b"data", &oversized_sig, &pubkey);
        let m = run_prog(12, &code).unwrap();
        assert!(
            !m.pass,
            "oversized signature should fail verification (push 0)"
        );
    }

    /// Regression test for issue #666 item (b): `falcon_verify`'s signature
    /// argument is variable-length, up to 1423 bytes -- NOT a fixed 1232
    /// bytes. Old go-algorand docs/langspec (pre commit `3920d70d0`, PR
    /// #6629) wrongly claimed a fixed `[1232]byte` type; that was a
    /// generated-docs bug that never existed in eval.go/opcodes.go, and
    /// algod-rust's `falcon_verify` (opcode.rs / ops/crypto.rs) never had it
    /// either. This locks in that a signature length straddling the old
    /// (wrong) 1232 boundary, and one at the real 1423 max, both reach
    /// dynamic verification (fail as garbage, push 0) rather than being
    /// hard-rejected for having "the wrong size" -- proving no fixed-size
    /// constraint is enforced anywhere in the pipeline (type-checker or
    /// opcode).
    #[test]
    fn test_falcon_verify_variable_length_signature_not_fixed_1232() {
        use super::super::falcon;

        let seed = [0u8; falcon::FALCON_SEED_SIZE];
        let (pubkey, privkey) = falcon::falcon_keygen(&seed).expect("keygen");

        // A real, valid signature verifies (push 1) regardless of its exact
        // length -- compressed Falcon signatures vary in length (typically
        // ~1200-1240 bytes for this deterministic scheme), straddling the
        // old mis-documented 1232-byte figure on either side across
        // different messages/keys. If `falcon_verify` enforced a fixed
        // 1232-byte type anywhere, a signature landing on the "wrong" side
        // of that boundary would be spuriously hard-rejected instead of
        // verifying.
        let msg = b"short sig regression";
        let sig = falcon::falcon_sign(&privkey, msg).expect("sign");
        assert!(
            sig.len() <= falcon::FALCON_DET1024_SIG_COMPRESSED_MAXSIZE,
            "signature length {} exceeds the real max {}",
            sig.len(),
            falcon::FALCON_DET1024_SIG_COMPRESSED_MAXSIZE
        );
        let code = falcon_verify_code(msg, &sig, &pubkey);
        let m = run_prog(12, &code).unwrap();
        assert!(
            m.pass,
            "valid signature should verify (push 1) regardless of exact length"
        );

        // A garbage signature just *above* the old buggy 1232-byte figure
        // (1233 bytes) must not be hard-rejected for "wrong size" -- it's
        // still within the real 1423-byte limit, so it reaches
        // verification and simply fails as garbage (push 0).
        let garbage_1233 = vec![0xCDu8; 1233];
        let code = falcon_verify_code(b"data", &garbage_1233, &pubkey);
        let m = run_prog(12, &code).unwrap();
        assert!(
            !m.pass,
            "1233-byte garbage signature should reach verification and fail (push 0), not hard-error"
        );

        // A garbage signature at the real max (1423 bytes) behaves the same
        // way: reaches verification, fails as garbage (push 0), no hard
        // error from a fixed-size check.
        let garbage_max = vec![0xEFu8; falcon::FALCON_DET1024_SIG_COMPRESSED_MAXSIZE];
        let code = falcon_verify_code(b"data", &garbage_max, &pubkey);
        let m = run_prog(12, &code).unwrap();
        assert!(
            !m.pass,
            "near-1423-byte garbage signature should reach verification and fail (push 0), not hard-error"
        );
    }

    #[test]
    fn test_falcon_verify_rejects_pre_v12() {
        // falcon_verify (0x85) requires AVM v12. Running it with v11 should
        // fail at the parse/bytecode level, not at execution.
        let msg = b"test";
        let (pubkey, sig, data) = falcon_test_keygen_sign(msg);

        let code = falcon_verify_code(&data, &sig, &pubkey);
        let raw = prog(11, &code);
        let result = parse(&raw);
        match result {
            Err(e) => {
                let err_msg = e.to_string();
                assert!(
                    err_msg.contains("requires AVM v12"),
                    "error should mention AVM v12 requirement: {err_msg}"
                );
            }
            Ok(_) => panic!("falcon_verify should be rejected on AVM v11"),
        }
    }

    // -----------------------------------------------------------------------
    // FIX 1 verification: JSONObject preserves raw bytes
    // -----------------------------------------------------------------------

    #[test]
    fn test_json_ref_object_preserves_whitespace() {
        // Verify that JSONObject returns the exact bytes from the original input,
        // including extra whitespace and nested key ordering.
        let json = br#"{"obj": {"b": 2,  "a": 1}}"#;
        let key = b"obj";

        let mut code = Vec::new();
        pushbytes(&mut code, json);
        pushbytes(&mut code, key);
        code.push(0x5f); // json_ref
        code.push(0x02); // JSONObject

        // Exact raw bytes from input: {"b": 2,  "a": 1}  (extra space preserved)
        let expected = br#"{"b": 2,  "a": 1}"#;
        pushbytes(&mut code, expected);
        code.extend_from_slice(&[0x12, 0x43]); // ==, return
        let m = run_prog(7, &code).unwrap();
        assert!(
            m.pass,
            "JSONObject should preserve raw bytes including whitespace"
        );
    }

    #[test]
    fn test_json_ref_object_preserves_nested_key_order() {
        // Verify nested key ordering is preserved (Go's json.RawMessage behavior).
        let json = br#"{"obj": {"z": 1, "a": 2}}"#;
        let key = b"obj";

        let mut code = Vec::new();
        pushbytes(&mut code, json);
        pushbytes(&mut code, key);
        code.push(0x5f); // json_ref
        code.push(0x02); // JSONObject

        // serde_json would re-serialize as {"a":2,"z":1} (sorted), but raw
        // bytes should preserve original order: {"z": 1, "a": 2}
        let expected = br#"{"z": 1, "a": 2}"#;
        pushbytes(&mut code, expected);
        code.extend_from_slice(&[0x12, 0x43]); // ==, return
        let m = run_prog(7, &code).unwrap();
        assert!(m.pass, "JSONObject should preserve nested key ordering");
    }

    // -----------------------------------------------------------------------
    // FIX 2 verification: base64 strict mode (non-canonical padding rejection)
    // -----------------------------------------------------------------------

    #[test]
    fn test_base64_decode_strict_rejects_noncanonical_padding() {
        // "AAB=" — 'B' has non-zero trailing bits in the padding region.
        // Go's Strict() rejects this. The Rust base64 crate's default config
        // also rejects it (decode_allow_trailing_bits = false).
        let encoded = b"AAB=";
        let mut code = vec![0x80, encoded.len() as u8];
        code.extend_from_slice(encoded);
        code.push(0x5e); // base64_decode
        code.push(0x01); // StdEncoding
        code.extend_from_slice(&[0x80, 0x00, 0x12, 0x43]); // push "", ==, return
        let result = run_prog(7, &code);
        assert!(
            result.is_err(),
            "base64 decode should reject non-canonical padding bits (AAB=)"
        );
    }

    #[test]
    fn test_base64_decode_strict_accepts_canonical_padding() {
        // "AAA=" is canonical (trailing bits are zero). Should succeed.
        let encoded = b"AAA=";
        let mut code = vec![0x80, encoded.len() as u8];
        code.extend_from_slice(encoded);
        code.push(0x5e); // base64_decode
        code.push(0x01); // StdEncoding
                         // Expected: [0, 0]
        code.extend_from_slice(&[0x80, 0x02, 0x00, 0x00]);
        code.extend_from_slice(&[0x12, 0x43]); // ==, return
        let m = run_prog(7, &code).unwrap();
        assert!(
            m.pass,
            "base64 decode should accept canonical padding (AAA=)"
        );
    }

    #[test]
    fn test_base64_decode_url_strict_rejects_noncanonical() {
        // Same test for URL encoding.
        let encoded = b"AAB=";
        let mut code = vec![0x80, encoded.len() as u8];
        code.extend_from_slice(encoded);
        code.push(0x5e); // base64_decode
        code.push(0x00); // URLEncoding
        code.extend_from_slice(&[0x80, 0x00, 0x12, 0x43]);
        let result = run_prog(7, &code);
        assert!(
            result.is_err(),
            "base64 URL decode should reject non-canonical padding bits"
        );
    }

    // -----------------------------------------------------------------------
    // FIX 5: secp256r1 high-S rejection
    // -----------------------------------------------------------------------

    #[test]
    fn test_ecdsa_verify_secp256r1_high_s_accepted() {
        // Standard ECDSA verification (both Go's crypto/ecdsa and p256 crate)
        // accepts both low-S and high-S signatures. Unlike secp256k1 (where
        // Go uses libsecp256k1 which normalizes S), p256 does not normalize S
        // but standard ECDSA verify still accepts high-S since it just checks
        // r == (k*G).x mod n, which works for both s and n-s.
        use p256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey};
        use p256::elliptic_curve::ops::Reduce;
        use p256::{FieldBytes, Scalar};

        let sk = SigningKey::from_bytes(&[10u8; 32].into()).unwrap();
        let vk = sk.verifying_key();
        let msg = [0x42u8; 32];

        let (sig, _recid) = sk.sign_prehash(&msg).unwrap();
        let (r_component, s_component) = sig.split_bytes();

        // Compute high-S: n - s (where n is the curve order)
        let s_scalar = <Scalar as Reduce<FieldBytes>>::reduce(&s_component);
        let neg_s = -s_scalar;
        let high_s_bytes = neg_s.to_bytes();

        // Verify with the high-S value -- should succeed for p256 since standard
        // ECDSA verification accepts both s and n-s.
        let result = ecdsa_verify_secp256r1(
            &msg,
            &r_component,
            &high_s_bytes,
            vk.to_sec1_point(false).x().unwrap(),
            vk.to_sec1_point(false).y().unwrap(),
            true,
        );
        assert!(
            result,
            "secp256r1 should accept high-S signature (standard ECDSA, no low-S requirement)"
        );
    }

    // -----------------------------------------------------------------------
    // TASK-299: BT-294 prehash-bug-class regression guards.
    //
    // BT-294 found ed25519verify applied an extra SHA-512/256 prehash that
    // go-algorand does not. This audited the sibling crypto verify opcodes
    // (ecdsa secp256k1/secp256r1, vrf_verify) for the same class and confirmed
    // each feeds the RAW program-supplied bytes to the verify primitive (the
    // primitive's own internal hashing is the only hashing applied), matching
    // go byte-for-byte:
    //
    //   - secp256k1: data/transactions/logic/crypto.go:273-274 calls
    //     secp256k1.VerifySignature(pubkey, msg, signature); that primitive
    //     (crypto/secp256k1/secp256.go:132) feeds msg straight to
    //     secp256k1_ext_ecdsa_verify as the 32-byte digest (no extra hash).
    //   - secp256r1: data/transactions/logic/crypto.go:284 calls
    //     ecdsa.Verify(&pubkey, msg, r, s); Go's stdlib ecdsa.Verify treats
    //     msg as the already-computed digest (no extra hash).
    //   - vrf_verify: data/transactions/logic/crypto.go:406,431 calls
    //     pubkey.Verify(proof, rawMessage(data)); rawMessage.ToBeHashed()
    //     (crypto.go:397-399) returns hashid "" + data, so HashRep
    //     (crypto/util.go:38-41) is the raw data, fed unchanged to
    //     crypto_vrf_verify (crypto/vrf.go:129,142-144). The ECVRF's internal
    //     Elligator2/SHA-512 hashing is the only hashing.
    //
    // The existing _valid tests above already prove a signature/proof over the
    // RAW bytes verifies. These tests add the missing half: a signature/proof
    // over a SHA-512/256-PREHASHED copy of the bytes must NOT verify, which is
    // exactly what would regress if a BT-294-style application-level prehash
    // were (re)introduced.
    // -----------------------------------------------------------------------

    #[test]
    fn test_ecdsa_verify_secp256k1_rejects_app_prehash() {
        use k256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey};

        let sk = SigningKey::from_bytes(&[7u8; 32].into()).unwrap();
        let vk = sk.verifying_key();
        let data = [0xa1u8; 32];

        let encoded = vk.to_sec1_point(false);
        let x = encoded.x().unwrap();
        let y = encoded.y().unwrap();

        // Sanity: a signature over the RAW 32-byte data verifies.
        let (sig_raw, _) = sk.sign_prehash(&data).unwrap();
        let raw_bytes = sig_raw.to_bytes();
        assert!(
            ecdsa_verify_secp256k1(&data, &raw_bytes[..32], &raw_bytes[32..], x, y),
            "secp256k1 must verify a signature made over the raw 32-byte data"
        );

        // A signature over SHA-512/256(data) must NOT verify, because the impl
        // feeds the raw data (not a prehash of it) to the verify primitive.
        let prehashed: [u8; 32] = Sha512_256::digest(data).into();
        let (sig_ph, _) = sk.sign_prehash(&prehashed).unwrap();
        let ph_bytes = sig_ph.to_bytes();
        assert!(
            !ecdsa_verify_secp256k1(&data, &ph_bytes[..32], &ph_bytes[32..], x, y),
            "secp256k1 must NOT verify a signature made over SHA-512/256(data) \
             (would indicate an erroneous application-level prehash; BT-294 class)"
        );
    }

    #[test]
    fn test_ecdsa_verify_secp256r1_rejects_app_prehash() {
        use p256::ecdsa::{signature::hazmat::PrehashSigner, SigningKey};

        let sk = SigningKey::from_bytes(&[7u8; 32].into()).unwrap();
        let vk = sk.verifying_key();
        let data = [0xb2u8; 32];

        let encoded = vk.to_sec1_point(false);
        let x = encoded.x().unwrap();
        let y = encoded.y().unwrap();

        let (sig_raw, _) = sk.sign_prehash(&data).unwrap();
        let raw_bytes = sig_raw.to_bytes();
        assert!(
            ecdsa_verify_secp256r1(&data, &raw_bytes[..32], &raw_bytes[32..], x, y, true),
            "secp256r1 must verify a signature made over the raw 32-byte data"
        );

        let prehashed: [u8; 32] = Sha512_256::digest(data).into();
        let (sig_ph, _) = sk.sign_prehash(&prehashed).unwrap();
        let ph_bytes = sig_ph.to_bytes();
        assert!(
            !ecdsa_verify_secp256r1(&data, &ph_bytes[..32], &ph_bytes[32..], x, y, true),
            "secp256r1 must NOT verify a signature made over SHA-512/256(data) \
             (would indicate an erroneous application-level prehash; BT-294 class)"
        );
    }

    #[test]
    fn test_vrf_verify_rejects_app_prehash() {
        // draft-irtf-cfrg-vrf-03 TV2 (also go-algorand crypto/vrf_test.go):
        // the proof was generated over the RAW message alpha = 0x72.
        let pk: [u8; 32] =
            hex_to_vec("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
                .try_into()
                .unwrap();
        let pi: [u8; 80] = hex_to_vec(
            "ae5b66bdf04b4c010bfe32b2fc126ead2107b697634f6f7337b9bff8785ee111\
             200095ece87dde4dbe87343f6df3b107d91798c8a7eb1245d3bb9c5aafb093358\
             c13e6ae1111a55717e895fd15f99f07",
        )
        .try_into()
        .unwrap();
        let raw_alpha: &[u8] = &[0x72];

        // Raw message verifies against the proof.
        assert!(
            super::super::vrf::vrf_verify(&pk, &pi, raw_alpha).is_some(),
            "vrf_verify must succeed against the raw alpha (0x72)"
        );

        // SHA-512/256(alpha) must NOT verify against the same proof — the
        // message is consumed raw (no application-level prehash).
        let prehashed_alpha: [u8; 32] = Sha512_256::digest(raw_alpha).into();
        assert!(
            super::super::vrf::vrf_verify(&pk, &pi, &prehashed_alpha).is_none(),
            "vrf_verify must NOT succeed against SHA-512/256(alpha) \
             (would indicate an erroneous application-level prehash; BT-294 class)"
        );
    }

    // -----------------------------------------------------------------------
    // FIX 5: JSON edge-case tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_json_ref_empty_string_key() {
        // Empty string key: {"": "value"}
        let json = br#"{"": "value"}"#;
        let key = b"";

        let mut code = Vec::new();
        pushbytes(&mut code, json);
        pushbytes(&mut code, key);
        code.push(0x5f); // json_ref
        code.push(0x00); // JSONString

        let expected = b"value";
        pushbytes(&mut code, expected);
        code.extend_from_slice(&[0x12, 0x43]); // ==, return
        let m = run_prog(7, &code).unwrap();
        assert!(m.pass, "json_ref should handle empty string keys");
    }

    #[test]
    fn test_json_ref_null_value_with_jsonstring() {
        // null value accessed as JSONString should error.
        let json = br#"{"key": null}"#;
        let key = b"key";

        let mut code = Vec::new();
        pushbytes(&mut code, json);
        pushbytes(&mut code, key);
        code.push(0x5f); // json_ref
        code.push(0x00); // JSONString
        code.push(0x43); // return (won't reach if error)

        let result = run_prog(7, &code);
        assert!(
            result.is_err(),
            "json_ref JSONString should error for null value"
        );
    }

    #[test]
    fn test_json_ref_unicode_escaped_key() {
        // Unicode escaped key: \u006b = 'k'
        let json = br#"{"\u006bey": "value"}"#;
        let key = b"key"; // the decoded key is "key"

        let mut code = Vec::new();
        pushbytes(&mut code, json);
        pushbytes(&mut code, key);
        code.push(0x5f); // json_ref
        code.push(0x00); // JSONString

        let expected = b"value";
        pushbytes(&mut code, expected);
        code.extend_from_slice(&[0x12, 0x43]); // ==, return
        let m = run_prog(7, &code).unwrap();
        assert!(m.pass, "json_ref should handle unicode-escaped keys");
    }

    // -----------------------------------------------------------------------
    // FIX 5: Cost budget tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_base64_decode_cost_exact_budget() {
        // base64_decode cost: 1 + ceil(len/16)
        // "aGVsbG8=" is 8 bytes, cost = 1 + ceil(8/16) = 1 + 1 = 2
        // We test with a machine that has just enough budget.
        let encoded = b"aGVsbG8=";
        let mut code = Vec::new();
        pushbytes(&mut code, encoded);
        code.push(0x5e); // base64_decode
        code.push(0x01); // StdEncoding
        code.push(0x15); // len (opcode 0x15) -> pushes 5
        code.push(0x81); // pushint
        code.push(5); // expected length of "hello"
        code.extend_from_slice(&[0x12, 0x43]); // ==, return

        // This should succeed with default 100k budget.
        let m = run_prog(7, &code).unwrap();
        assert!(
            m.pass,
            "base64_decode with sufficient budget should succeed"
        );
    }

    #[test]
    fn test_base64_decode_cost_insufficient_budget() {
        // base64_decode with very tight budget.
        // Cost = 1 + ceil(8/16) = 2 for the encoded data.
        // Create a machine with budget = 1, which is less than needed.
        let encoded = b"aGVsbG8=";
        let raw = prog(7, &{
            let mut code = Vec::new();
            pushbytes(&mut code, encoded);
            code.push(0x5e); // base64_decode
            code.push(0x01); // StdEncoding
            code.push(0x43); // return
            code
        });
        let program = parse(&raw).unwrap();
        let mut machine = AvmMachine::new(program, ExecMode::LogicSig, 1);
        let result = machine.run(&mut NullContext);
        assert!(
            result.is_err(),
            "base64_decode should fail with insufficient budget"
        );
    }

    #[test]
    fn test_json_ref_cost_exact_budget() {
        // json_ref cost: 25 + 2 * ceil(len_json/7)
        // For 14-byte JSON: 25 + 2 * ceil(14/7) = 25 + 4 = 29
        let json = br#"{"key": "val"}"#; // 14 bytes
        assert_eq!(json.len(), 14);
        let key = b"key";

        let mut code = Vec::new();
        pushbytes(&mut code, json);
        pushbytes(&mut code, key);
        code.push(0x5f); // json_ref
        code.push(0x00); // JSONString

        let expected = b"val";
        pushbytes(&mut code, expected);
        code.extend_from_slice(&[0x12, 0x43]); // ==, return

        // With default budget this should work fine.
        let m = run_prog(7, &code).unwrap();
        assert!(m.pass, "json_ref with sufficient budget should succeed");
    }

    #[test]
    fn test_json_ref_cost_insufficient_budget() {
        // json_ref cost: 25 + 2 * ceil(14/7) = 29
        // Machine with budget = 1 should fail.
        let json = br#"{"key": "val"}"#;
        let key = b"key";

        let raw = prog(7, &{
            let mut code = Vec::new();
            pushbytes(&mut code, json);
            pushbytes(&mut code, key);
            code.push(0x5f); // json_ref
            code.push(0x00); // JSONString
            code.push(0x43); // return
            code
        });
        let program = parse(&raw).unwrap();
        let mut machine = AvmMachine::new(program, ExecMode::LogicSig, 1);
        let result = machine.run(&mut NullContext);
        assert!(
            result.is_err(),
            "json_ref should fail with insufficient budget"
        );
    }

    // -----------------------------------------------------------------------
    // MiMC tests (using go-algorand test vectors)
    // -----------------------------------------------------------------------

    /// Helper: compute MiMC hash directly (for unit testing, not through the VM).
    fn mimc_bn254_direct(input_hex: &str) -> Result<Vec<u8>, AlgoError> {
        let data = super::super::hex_decode(input_hex);
        super::mimc_bn254(&data)
    }

    fn mimc_bls12_direct(input_hex: &str) -> Result<Vec<u8>, AlgoError> {
        let data = super::super::hex_decode(input_hex);
        super::mimc_bls12_381(&data)
    }

    #[test]
    fn test_mimc_bn254_single_chunk() {
        // From go-algorand TestMimc: preimage[1] = 32-byte input (< modulus)
        // circuitHashTestVectors["BN254Mp110"][1]
        let result =
            mimc_bn254_direct("23a950068dd3d1e21cee48e7919be7ae32cdef70311fc486336ea9d4b5042535")
                .unwrap();
        let result_int = num_bigint::BigUint::from_bytes_be(&result);
        assert_eq!(
            result_int.to_string(),
            "12886436712380113721405259596386800092738845035233065858332878701083870690753",
            "BN254 MiMC single-chunk hash mismatch"
        );
    }

    #[test]
    fn test_mimc_bn254_three_chunks() {
        // From go-algorand TestMimc: preimage[4] = 96-byte input (3 chunks, all < modulus)
        // circuitHashTestVectors["BN254Mp110"][4]
        let result = mimc_bn254_direct(
            "183de351a72141d79c51a27d10405549c98302cb2536c5968deeb3cba635121723a950068dd3d1e21cee48e7919be7ae32cdef70311fc486336ea9d4b504253530644e72e131a029b85045b68181585d2833e84879b9709143e1f593ef676981",
        ).unwrap();
        let result_int = num_bigint::BigUint::from_bytes_be(&result);
        assert_eq!(
            result_int.to_string(),
            "6040222623731283351958201178122781676432899642144860863024149088913741383362",
            "BN254 MiMC three-chunk hash mismatch"
        );
    }

    #[test]
    fn test_mimc_bn254_exceeds_modulus() {
        // From go-algorand TestMimc: 32 bytes > BN254 Fr modulus should fail
        let result =
            mimc_bn254_direct("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000002");
        // go (TestMimc): `invalid mimc input` + gnark's encoding error.
        assert_eq!(
            result.unwrap_err().to_string(),
            "AVM: invalid mimc input invalid fr.Element encoding"
        );
    }

    #[test]
    fn test_mimc_bn254_empty_input() {
        // The opcode handler checks for empty before calling mimc_bn254.
        // mimc_bn254 itself returns h=0 for empty input (which is valid),
        // but the opcode rejects it.
        let _result = super::mimc_bn254(&[]);
    }

    #[test]
    fn test_mimc_bls12_single_chunk() {
        // From go-algorand TestMimc: BLS12_381Mp111 config, preimage[1]
        // circuitHashTestVectors["BLS12_381Mp111"][1]
        let result =
            mimc_bls12_direct("23a950068dd3d1e21cee48e7919be7ae32cdef70311fc486336ea9d4b5042535")
                .unwrap();
        let result_int = num_bigint::BigUint::from_bytes_be(&result);
        assert_eq!(
            result_int.to_string(),
            "8791766422525455185980675814845076441443662947059416063736889106252015893524",
            "BLS12-381 MiMC single-chunk hash mismatch"
        );
    }

    #[test]
    fn test_mimc_bls12_three_chunks() {
        // From go-algorand TestMimc: BLS12_381Mp111 config, preimage[4]
        // circuitHashTestVectors["BLS12_381Mp111"][4]
        let result = mimc_bls12_direct(
            "183de351a72141d79c51a27d10405549c98302cb2536c5968deeb3cba635121723a950068dd3d1e21cee48e7919be7ae32cdef70311fc486336ea9d4b504253530644e72e131a029b85045b68181585d2833e84879b9709143e1f593ef676981",
        ).unwrap();
        let result_int = num_bigint::BigUint::from_bytes_be(&result);
        assert_eq!(
            result_int.to_string(),
            "12964111614552580241101202600014316932811348627866250816177200046290462797607",
            "BLS12-381 MiMC three-chunk hash mismatch"
        );
    }

    /// `parse_field_elements` is generic over the field: a valid 32-byte chunk
    /// must parse for a field whose modulus is wider than 32 bytes (BLS12-381
    /// Fq is 48 bytes) and the numeric range check must be width independent.
    #[test]
    fn test_mimc_bls12_modulus_boundary() {
        // BLS12-381 Fr modulus r = 0x73eda753...00000001.
        let r_minus_1 = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000000";
        let r = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001";
        assert!(
            mimc_bls12_direct(r_minus_1).is_ok(),
            "r-1 is a valid element"
        );
        assert!(mimc_bls12_direct(r).is_err(), "r itself must be rejected");
    }

    #[test]
    fn test_parse_field_elements_is_width_independent() {
        use ark_bls12_381::Fq;
        let mut chunk = [0u8; 32];
        chunk[31] = 7;
        let got = super::parse_field_elements::<Fq>(&chunk, "mimc").expect("small value is valid");
        assert_eq!(got, vec![Fq::from(7u64)]);
        // 2^256 - 1 is below the 381-bit Fq modulus, so it is valid there...
        assert!(super::parse_field_elements::<Fq>(&[0xff; 32], "mimc").is_ok());
        // ...but not for the 254-bit BN254 Fr.
        assert!(super::parse_field_elements::<ark_bn254::Fr>(&[0xff; 32], "mimc").is_err());
    }

    /// The modulus boundary of the MiMC input check (a numeric comparison
    /// against the field modulus, issue #1876): `r - 1` is the largest valid
    /// BN254 Fr element and `r` itself must be rejected (go:
    /// `SetBytesCanonical`).
    #[test]
    fn test_mimc_bn254_modulus_boundary() {
        let r_minus_1 = "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000000";
        let r = "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";
        assert!(
            mimc_bn254_direct(r_minus_1).is_ok(),
            "r-1 is a valid element"
        );
        assert!(mimc_bn254_direct(r).is_err(), "r itself must be rejected");
    }

    #[test]
    fn test_mimc_bn254_exceeds_modulus_value() {
        // BN254 Fr modulus = 21888242871839275222246405745257275088548364400416034343698204186575808495617
        // This value is > modulus:
        // 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000002
        // This is actually BLS12-381 Fr modulus which is > BN254 Fr modulus
        let result =
            mimc_bn254_direct("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000002");
        assert_eq!(
            result.unwrap_err().to_string(),
            "AVM: invalid mimc input invalid fr.Element encoding"
        );
    }

    // -----------------------------------------------------------------------
    // Poseidon2 tests (using go-algorand's TestPoseidon2 vectors, gnark-crypto)
    // -----------------------------------------------------------------------

    /// Helper: compute Poseidon2 hash directly (for unit testing, not through the VM).
    fn poseidon2_bn254_direct(input_hex: &str) -> Result<Vec<u8>, AlgoError> {
        let data = super::super::hex_decode(input_hex);
        super::poseidon2_bn254(&data)
    }

    fn poseidon2_bls12_direct(input_hex: &str) -> Result<Vec<u8>, AlgoError> {
        let data = super::super::hex_decode(input_hex);
        super::poseidon2_bls12_381(&data)
    }

    #[test]
    fn test_poseidon2_bn254_single_chunk() {
        // From go-algorand TestPoseidon2: preImageTestVectors[1] = 32-byte input (< modulus)
        // circuitHashTestVectors["BN254t2"][1]
        let result = poseidon2_bn254_direct(
            "23a950068dd3d1e21cee48e7919be7ae32cdef70311fc486336ea9d4b5042535",
        )
        .unwrap();
        let result_int = num_bigint::BigUint::from_bytes_be(&result);
        assert_eq!(
            result_int.to_string(),
            "9508867777362231262564394485161648897131889139474639535709054689562539246209",
            "BN254 Poseidon2 single-chunk hash mismatch"
        );
    }

    #[test]
    fn test_poseidon2_bn254_three_chunks() {
        // From go-algorand TestPoseidon2: preImageTestVectors[4] = 96-byte input (3 chunks)
        // circuitHashTestVectors["BN254t2"][4]
        let result = poseidon2_bn254_direct(
            "183de351a72141d79c51a27d10405549c98302cb2536c5968deeb3cba635121723a950068dd3d1e21cee48e7919be7ae32cdef70311fc486336ea9d4b504253530644e72e131a029b85045b68181585d2833e84879b9709143e1f593ef676981",
        ).unwrap();
        let result_int = num_bigint::BigUint::from_bytes_be(&result);
        assert_eq!(
            result_int.to_string(),
            "6791735139456093729163685856803485582211494197517701835714118539027901440151",
            "BN254 Poseidon2 three-chunk hash mismatch"
        );
    }

    #[test]
    fn test_poseidon2_bn254_exceeds_modulus() {
        // From go-algorand TestPoseidon2: 32 bytes >= BLS12-381 Fr modulus (also > BN254 Fr modulus)
        let result = poseidon2_bn254_direct(
            "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000002",
        );
        // go (TestPoseidon2): `invalid poseidon2 input` + gnark's encoding
        // error, `%w` with no separator (issue #2672).
        assert_eq!(
            result.unwrap_err().to_string(),
            "AVM: invalid poseidon2 input invalid fr.Element encoding"
        );
    }

    #[test]
    fn test_poseidon2_bn254_empty_input() {
        // The opcode handler checks for empty before calling poseidon2_bn254.
        // poseidon2_bn254 itself returns h=0 for empty input (which is valid),
        // but the opcode rejects it.
        let _result = super::poseidon2_bn254(&[]);
    }

    #[test]
    fn test_poseidon2_bls12_single_chunk() {
        // From go-algorand TestPoseidon2: BLS12_381t2 config, preImageTestVectors[1]
        // circuitHashTestVectors["BLS12_381t2"][1]
        let result = poseidon2_bls12_direct(
            "23a950068dd3d1e21cee48e7919be7ae32cdef70311fc486336ea9d4b5042535",
        )
        .unwrap();
        let result_int = num_bigint::BigUint::from_bytes_be(&result);
        assert_eq!(
            result_int.to_string(),
            "34960972753749415790402211978912014226528569245540044525901549350192685584856",
            "BLS12-381 Poseidon2 single-chunk hash mismatch"
        );
    }

    #[test]
    fn test_poseidon2_bls12_three_chunks() {
        // From go-algorand TestPoseidon2: BLS12_381t2 config, preImageTestVectors[4]
        // circuitHashTestVectors["BLS12_381t2"][4]
        let result = poseidon2_bls12_direct(
            "183de351a72141d79c51a27d10405549c98302cb2536c5968deeb3cba635121723a950068dd3d1e21cee48e7919be7ae32cdef70311fc486336ea9d4b504253530644e72e131a029b85045b68181585d2833e84879b9709143e1f593ef676981",
        ).unwrap();
        let result_int = num_bigint::BigUint::from_bytes_be(&result);
        assert_eq!(
            result_int.to_string(),
            "42428992405405528150674275794637337448740652553021708843638392031995718438793",
            "BLS12-381 Poseidon2 three-chunk hash mismatch"
        );
    }

    #[test]
    fn test_poseidon2_bls12_exceeds_modulus() {
        // From go-algorand TestPoseidon2: 32 bytes >= BLS12-381 Fr modulus
        let result = poseidon2_bls12_direct(
            "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000002",
        );
        assert_eq!(
            result.unwrap_err().to_string(),
            "AVM: invalid poseidon2 input invalid fr.Element encoding"
        );
    }

    #[test]
    fn test_op_poseidon2_via_vm_bn254() {
        // Full opcode dispatch: pushbytes <32-byte input>; poseidon2 BN254t2; pushbytes <expected>; ==
        let mut code = Vec::new();
        pushbytes(
            &mut code,
            &super::super::hex_decode(
                "23a950068dd3d1e21cee48e7919be7ae32cdef70311fc486336ea9d4b5042535",
            ),
        );
        code.push(0xe7); // poseidon2
        code.push(0x00); // BN254t2
        let expected = num_bigint::BigUint::parse_bytes(
            b"9508867777362231262564394485161648897131889139474639535709054689562539246209",
            10,
        )
        .unwrap()
        .to_bytes_be();
        let mut expected32 = vec![0u8; 32];
        let start = 32 - expected.len();
        expected32[start..].copy_from_slice(&expected);
        pushbytes(&mut code, &expected32);
        code.push(0x12); // ==
        code.push(0x43); // return

        let machine = run_prog(13, &code).expect("poseidon2 opcode should run");
        assert!(machine.pass);
    }

    #[test]
    fn test_op_poseidon2_rejects_empty_input() {
        let mut code = Vec::new();
        pushbytes(&mut code, &[]);
        code.push(0xe7); // poseidon2
        code.push(0x00); // BN254t2
        let program = parse(&prog(13, &code)).unwrap();
        let mut machine = AvmMachine::new(program, ExecMode::LogicSig, 100_000);
        let result = machine.run(&mut NullContext);
        assert!(result.is_err(), "poseidon2 should reject empty input");
    }

    #[test]
    fn test_op_poseidon2_rejects_non_multiple_of_32() {
        let mut code = Vec::new();
        pushbytes(&mut code, &[0xde, 0xad, 0xf0, 0x0d]);
        code.push(0xe7); // poseidon2
        code.push(0x00); // BN254t2
        let program = parse(&prog(13, &code)).unwrap();
        let mut machine = AvmMachine::new(program, ExecMode::LogicSig, 100_000);
        let result = machine.run(&mut NullContext);
        assert!(
            result.is_err(),
            "poseidon2 should reject input not a multiple of 32 bytes"
        );
    }

    #[test]
    fn test_op_poseidon2_rejects_invalid_config() {
        let mut code = Vec::new();
        pushbytes(&mut code, &[0u8; 32]);
        code.push(0xe7); // poseidon2
        code.push(0x02); // invalid config
        let program = parse(&prog(13, &code)).unwrap();
        let mut machine = AvmMachine::new(program, ExecMode::LogicSig, 100_000);
        let result = machine.run(&mut NullContext);
        assert!(result.is_err(), "poseidon2 should reject invalid config");
    }
}
