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

//! The JSON handling of go-algorand's `json_ref` opcode (issue #2674).
//!
//! go-algorand (`data/transactions/logic/eval.go`) parses the text with
//! `parseJSON`, i.e. `protocol.DecodeJSON(text, &map[any]json.RawMessage)`:
//! go-codec's JSON decoder, which is far more lenient than RFC 8259. It
//! stops after the top-level `}` (trailing bytes are ignored), captures each
//! value as raw bytes with a loose scanner (a number is any run of
//! `0-9 e E . + -` that `jsonParseInteger` or `strconv.ParseFloat` accepts,
//! a string is not checked for control characters or UTF-8, nested
//! containers are walked but their keys may be any value), decodes keys with
//! its own quirky unescaper (an escaped surrogate pair becomes one U+FFFD, a
//! `\u` with non-hex digits becomes U+FFFD and may swallow the closing
//! quote), treats a NUL byte as "no token yet", and reports a duplicate key
//! (unless the later value is `null`) only through a reflection error. Only
//! the value that is asked for then goes through `encoding/json.Unmarshal`
//! (go1.27: json/v2 with the v1 options), which first validates that raw
//! value strictly and reports v1-style syntax errors.
//!
//! [`parse_json`] ports the first step and [`decode_value`] the second, both
//! literally, so that every accept/reject decision and every error text is
//! go's. `tests/json_ref_parity.rs` replays the go oracle fixture
//! (`tools/json-ref-oracle`) through the opcode with zero tolerated
//! differences.
//
// This file contains Rust ports of code from go-codec
// (github.com/algorand/go-codec, a fork of github.com/ugorji/go/codec),
// Copyright (c) 2012-2015 Ugorji Nwoke, licensed under the MIT License, and
// from the Go standard library (encoding/json, internal/jsonwire, strconv,
// unicode/utf8, https://go.dev), Copyright 2009 The Go Authors, licensed
// under the BSD 3-Clause License (https://go.dev/LICENSE). Redistribution of
// these ported portions is subject to those licenses' notices and
// disclaimers; this comment carries the attribution forward. See
// docs/LICENSING.md and docs/LICENSING_AUDIT.md.

use std::collections::HashMap;

use super::go_isprint::is_print;

/// go's `parseJSON` failures, prefixed by `opJSONRef`'s
/// `error while parsing JSON text, %v`.
pub(crate) const ERR_INVALID_TEXT: &str = "error while parsing JSON text, invalid json text";
pub(crate) const ERR_DUPLICATE_KEYS: &str =
    "error while parsing JSON text, invalid json text, duplicate keys not allowed";
pub(crate) const ERR_NOT_OBJECT: &str =
    "error while parsing JSON text, invalid json text, only json object is allowed";

/// encoding/json's `errUnexpectedEnd`.
const UNEXPECTED_END: &str = "unexpected end of JSON input";

/// The result of go's `parseJSON`: top-level key -> raw value bytes. A
/// `null` value is go-codec's nil `json.RawMessage`, stored as an empty
/// vector (a non-null raw value is never empty).
#[derive(Debug, Default)]
pub(crate) struct JsonObject {
    map: HashMap<Vec<u8>, Vec<u8>>,
    /// The text was a top-level `null` (go-codec decodes it to a nil map).
    top_level_null: bool,
}

impl JsonObject {
    pub(crate) fn get<K: AsRef<[u8]>>(&self, key: K) -> Option<&Vec<u8>> {
        self.map.get(key.as_ref())
    }

    #[cfg(test)]
    pub(crate) fn contains_key<K: AsRef<[u8]>>(&self, key: K) -> bool {
        self.map.contains_key(key.as_ref())
    }
}

// ---------------------------------------------------------------------------
// Go's unicode/utf8 and strconv quoting
// ---------------------------------------------------------------------------

const RUNE_ERROR: u32 = 0xFFFD;

/// `utf8.DecodeRune(b[i..])`: (rune, width); invalid input is
/// (`RuneError`, 1), empty input (`RuneError`, 0).
fn decode_rune(b: &[u8], i: usize) -> (u32, usize) {
    let n = b.len().saturating_sub(i);
    if n == 0 {
        return (RUNE_ERROR, 0);
    }
    let c0 = b[i];
    if c0 < 0x80 {
        return (u32::from(c0), 1);
    }
    let (need, lo, hi, init) = match c0 {
        0xC2..=0xDF => (1, 0x80, 0xBF, u32::from(c0 & 0x1F)),
        0xE0 => (2, 0xA0, 0xBF, u32::from(c0 & 0x0F)),
        0xE1..=0xEC | 0xEE..=0xEF => (2, 0x80, 0xBF, u32::from(c0 & 0x0F)),
        0xED => (2, 0x80, 0x9F, u32::from(c0 & 0x0F)),
        0xF0 => (3, 0x90, 0xBF, u32::from(c0 & 0x07)),
        0xF4 => (3, 0x80, 0x8F, u32::from(c0 & 0x07)),
        0xF1..=0xF3 => (3, 0x80, 0xBF, u32::from(c0 & 0x07)),
        _ => return (RUNE_ERROR, 1),
    };
    if n < need + 1 {
        return (RUNE_ERROR, 1);
    }
    let c1 = b[i + 1];
    if !(lo..=hi).contains(&c1) {
        return (RUNE_ERROR, 1);
    }
    let mut cp = (init << 6) | u32::from(c1 & 0x3F);
    for &c in &b[i + 2..i + need + 1] {
        if !(0x80..=0xBF).contains(&c) {
            return (RUNE_ERROR, 1);
        }
        cp = (cp << 6) | u32::from(c & 0x3F);
    }
    (cp, need + 1)
}

/// `utf8.FullRune(b[i..])`.
fn full_rune(b: &[u8], i: usize) -> bool {
    let n = b.len().saturating_sub(i);
    if n == 0 {
        return false;
    }
    let c0 = b[i];
    if !(0xC2..=0xF4).contains(&c0) {
        return true;
    }
    let need = match c0 {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        _ => 4,
    };
    if n >= need {
        return true;
    }
    if n > 1 {
        let (lo, hi) = match c0 {
            0xE0 => (0xA0, 0xBF),
            0xED => (0x80, 0x9F),
            0xF0 => (0x90, 0xBF),
            0xF4 => (0x80, 0x8F),
            _ => (0x80, 0xBF),
        };
        if !(lo..=hi).contains(&b[i + 1]) {
            return true;
        }
    }
    n > 2 && !(0x80..=0xBF).contains(&b[i + 2])
}

/// The runes of `b` as Go's `range` over a string yields them.
fn runes(b: &[u8]) -> Vec<u32> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let (r, n) = decode_rune(b, i);
        out.push(r);
        i += n;
    }
    out
}

/// `unicode.IsSpace`.
fn is_space(r: u32) -> bool {
    if r <= 0xFF {
        return matches!(r, 0x09..=0x0D | 0x20 | 0x85 | 0xA0);
    }
    matches!(
        r,
        0x1680 | 0x2000..=0x200A | 0x2028 | 0x2029 | 0x202F | 0x205F | 0x3000
    )
}

/// strconv's `appendEscapedRune` (not ASCII-only, not graphic-only).
fn append_escaped_rune(out: &mut String, r: u32, quote: u8) {
    if r == u32::from(quote) || r == u32::from(b'\\') {
        out.push('\\');
        out.push(quote_char(r));
        return;
    }
    if is_print(r) {
        out.push(quote_char(r));
        return;
    }
    match r {
        0x07 => out.push_str("\\a"),
        0x08 => out.push_str("\\b"),
        0x0C => out.push_str("\\f"),
        0x0A => out.push_str("\\n"),
        0x0D => out.push_str("\\r"),
        0x09 => out.push_str("\\t"),
        0x0B => out.push_str("\\v"),
        _ if r < 0x20 || r == 0x7F => out.push_str(&format!("\\x{r:02x}")),
        _ if r > 0x10FFFF || (0xD800..=0xDFFF).contains(&r) => out.push_str("\\ufffd"),
        _ if r < 0x10000 => out.push_str(&format!("\\u{r:04x}")),
        _ => out.push_str(&format!("\\U{r:08x}")),
    }
}

fn quote_char(r: u32) -> char {
    char::from_u32(r).unwrap_or('\u{FFFD}')
}

/// `strconv.QuoteRune`.
fn strconv_quote_rune(mut r: u32) -> String {
    if r > 0x10FFFF || (0xD800..=0xDFFF).contains(&r) {
        r = RUNE_ERROR;
    }
    let mut out = String::from("'");
    append_escaped_rune(&mut out, r, b'\'');
    out.push('\'');
    out
}

/// `strconv.Quote` of the bytes of a Go string.
fn strconv_quote(b: &[u8]) -> String {
    let mut out = String::from("\"");
    let mut i = 0;
    while i < b.len() {
        let (r, w) = decode_rune(b, i);
        if w == 1 && r == RUNE_ERROR {
            out.push_str(&format!("\\x{:02x}", b[i]));
            i += 1;
            continue;
        }
        append_escaped_rune(&mut out, r, b'"');
        i += w;
    }
    out.push('"');
    out
}

/// jsonwire's `QuoteRune`: quotes the first rune of `b`.
fn jsonwire_quote_rune(b: &[u8]) -> String {
    let (r, n) = decode_rune(b, 0);
    if r == RUNE_ERROR && n == 1 {
        return format!("'\\x{:x}'", b[0]);
    }
    strconv_quote_rune(r)
}

// ---------------------------------------------------------------------------
// encoding/json (go1.27, json/v2 under the v1 options) on one raw value
// ---------------------------------------------------------------------------

/// jsonwire's `InvalidTextError.Error()`.
fn invalid_text(label: &str, what: &[u8], where_: &str) -> String {
    let rs = runes(what);
    let need_escape = rs
        .iter()
        .any(|&r| r == u32::from(b'`') || r == RUNE_ERROR || is_space(r) || !is_print(r));
    let shown = if rs.len() == 1 {
        jsonwire_quote_rune(what)
    } else if need_escape {
        strconv_quote(what)
    } else {
        format!("`{}`", String::from_utf8_lossy(what))
    };
    let s = format!("invalid {label} {shown} {where_}");
    match s.strip_suffix(' ') {
        Some(t) => t.to_string(),
        None => s,
    }
}

/// jsonwire's `NewInvalidCharacterError(b[pos:], where)`.
fn invalid_char(b: &[u8], pos: usize, where_: &str) -> String {
    let (_, n) = decode_rune(b, pos);
    invalid_text("character", &b[pos..pos + n], where_)
}

/// jsonwire's `NewInvalidEscapeSequenceError(what)`.
fn invalid_escape(what: &[u8]) -> String {
    if what.len() > 6 {
        invalid_text("surrogate pair", what, "in string")
    } else {
        invalid_text("escape sequence", what, "in string")
    }
}

/// encoding/json's `transformSyntacticError` text rewrite.
fn legacy_text(msg: &str) -> String {
    let mut m = msg.to_string();
    if let Some(i) = m.find(" (expecting") {
        if !m.contains(" in literal") {
            m.truncate(i);
        }
    }
    for (from, to) in [
        ("object name", "object key"),
        ("at start of value", "looking for beginning of value"),
        (
            "at start of string",
            "looking for beginning of object key string",
        ),
        ("after object value", "after object key:value pair"),
        ("in number", "in numeric literal"),
    ] {
        m = m.replace(from, to);
    }
    m
}

/// A syntax error of the v2 scanner (untransformed text).
struct V2Err(String);

type V2Result = Result<usize, V2Err>;

fn eof() -> V2Err {
    V2Err(UNEXPECTED_END.to_string())
}

fn is_ws(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\r' | b'\n')
}

fn skip_ws(b: &[u8], mut p: usize) -> usize {
    while p < b.len() && is_ws(b[p]) {
        p += 1;
    }
    p
}

fn hex4(b: &[u8]) -> Option<u32> {
    if b.len() != 4 {
        return None;
    }
    let mut v = 0u32;
    for &c in b {
        let d = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => return None,
        };
        v = v * 16 + u32::from(d);
    }
    Some(v)
}

fn is_digit_at(b: &[u8], n: usize) -> bool {
    n < b.len() && b[n].is_ascii_digit()
}

/// jsonwire `ConsumeLiteral`.
fn v2_literal(b: &[u8], p: usize, lit: &[u8]) -> V2Result {
    let avail = b.len() - p;
    for (i, (&got, &want)) in b[p..].iter().zip(lit).enumerate() {
        if got != want {
            let lit_s = String::from_utf8_lossy(lit);
            return Err(V2Err(invalid_char(
                b,
                p + i,
                &format!(
                    "in literal {lit_s} (expecting {})",
                    strconv_quote_rune(u32::from(want))
                ),
            )));
        }
    }
    if avail < lit.len() {
        return Err(eof());
    }
    Ok(p + lit.len())
}

/// jsonwire `hasEscapedUTF16Prefix`.
fn has_escaped_utf16_prefix(b: &[u8], lower: bool) -> bool {
    for (i, &c) in b.iter().enumerate() {
        let hex = c.is_ascii_hexdigit();
        if (i == 0 && c != b'\\')
            || (i == 1 && c != b'u')
            || (i == 2 && lower && c != b'd' && c != b'D')
            || (i == 3 && lower && !matches!(c, b'c'..=b'f' | b'C'..=b'F'))
            || ((2..6).contains(&i) && !hex)
        {
            return false;
        }
    }
    true
}

/// jsonwire `ConsumeString` with `validateUTF8 = false` (v1's
/// `AllowInvalidUTF8`).
fn v2_string(b: &[u8], p: usize) -> V2Result {
    if p >= b.len() {
        return Err(eof());
    }
    if b[p] != b'"' {
        return Err(V2Err(invalid_char(
            b,
            p,
            "at start of string (expecting '\"')",
        )));
    }
    let mut n = p + 1;
    while n < b.len() {
        let c = b[n];
        if (b' '..0x80).contains(&c) && c != b'\\' && c != b'"' {
            n += 1;
            continue;
        }
        if c == b'"' {
            return Ok(n + 1);
        }
        let (r, rn) = decode_rune(b, n);
        if rn > 1 {
            n += rn;
        } else if r == u32::from(b'\\') {
            if b.len() < n + 2 {
                return Err(eof());
            }
            match b[n + 1] {
                b'/' | b'"' | b'\\' | b'b' | b'f' | b'n' | b'r' | b't' => n += 2,
                b'u' => {
                    if b.len() < n + 6 {
                        if has_escaped_utf16_prefix(&b[n..], false) {
                            return Err(eof());
                        }
                        return Err(V2Err(invalid_escape(&b[n..])));
                    }
                    if hex4(&b[n + 2..n + 6]).is_none() {
                        return Err(V2Err(invalid_escape(&b[n..n + 6])));
                    }
                    n += 6;
                }
                _ => return Err(V2Err(invalid_escape(&b[n..n + 2]))),
            }
        } else if r == RUNE_ERROR {
            if !full_rune(b, n) {
                return Err(eof());
            }
            n += 1;
        } else {
            // r < ' ': the only case left.
            return Err(V2Err(invalid_char(
                b,
                n,
                "in string (expecting non-control character)",
            )));
        }
    }
    Err(eof())
}

/// jsonwire `ConsumeNumber`.
fn v2_number(b: &[u8], p: usize) -> V2Result {
    let mut n = p;
    if n < b.len() && b[n] == b'-' {
        n += 1;
    }
    if n >= b.len() {
        return Err(eof());
    }
    if b[n] == b'0' {
        n += 1;
    } else if (b'1'..=b'9').contains(&b[n]) {
        n += 1;
        while is_digit_at(b, n) {
            n += 1;
        }
    } else {
        return Err(V2Err(invalid_char(b, n, "in number (expecting digit)")));
    }
    if n < b.len() && b[n] == b'.' {
        n += 1;
        if n >= b.len() {
            return Err(eof());
        }
        if !is_digit_at(b, n) {
            return Err(V2Err(invalid_char(b, n, "in number (expecting digit)")));
        }
        while is_digit_at(b, n) {
            n += 1;
        }
    }
    if n < b.len() && (b[n] == b'e' || b[n] == b'E') {
        n += 1;
        if n < b.len() && (b[n] == b'-' || b[n] == b'+') {
            n += 1;
        }
        if n >= b.len() {
            return Err(eof());
        }
        if !is_digit_at(b, n) {
            return Err(V2Err(invalid_char(b, n, "in number (expecting digit)")));
        }
        while is_digit_at(b, n) {
            n += 1;
        }
    }
    Ok(n)
}

/// jsontext `consumeValue` (with `consumeObject`/`consumeArray`); `b[p]`
/// is the first byte of the value. Nesting is bounded by go-codec's depth
/// limit, which every raw value has already passed.
fn v2_value(b: &[u8], p: usize) -> V2Result {
    match b[p] {
        b'n' => v2_literal(b, p, b"null"),
        b'f' => v2_literal(b, p, b"false"),
        b't' => v2_literal(b, p, b"true"),
        b'"' => v2_string(b, p),
        b'-' | b'0'..=b'9' => v2_number(b, p),
        b'{' => {
            let mut p = skip_ws(b, p + 1);
            if p >= b.len() {
                return Err(eof());
            }
            if b[p] == b'}' {
                return Ok(p + 1);
            }
            loop {
                p = skip_ws(b, p);
                if p >= b.len() {
                    return Err(eof());
                }
                p = v2_string(b, p)?;
                p = skip_ws(b, p);
                if p >= b.len() {
                    return Err(eof());
                }
                if b[p] != b':' {
                    return Err(V2Err(invalid_char(
                        b,
                        p,
                        "after object name (expecting ':')",
                    )));
                }
                p = skip_ws(b, p + 1);
                if p >= b.len() {
                    return Err(eof());
                }
                p = v2_value(b, p)?;
                p = skip_ws(b, p);
                if p >= b.len() {
                    return Err(eof());
                }
                match b[p] {
                    b',' => p += 1,
                    b'}' => return Ok(p + 1),
                    _ => {
                        return Err(V2Err(invalid_char(
                            b,
                            p,
                            "after object value (expecting ',' or '}')",
                        )))
                    }
                }
            }
        }
        b'[' => {
            let mut p = skip_ws(b, p + 1);
            if p >= b.len() {
                return Err(eof());
            }
            if b[p] == b']' {
                return Ok(p + 1);
            }
            loop {
                p = skip_ws(b, p);
                if p >= b.len() {
                    return Err(eof());
                }
                p = v2_value(b, p)?;
                p = skip_ws(b, p);
                if p >= b.len() {
                    return Err(eof());
                }
                match b[p] {
                    b',' => p += 1,
                    b']' => return Ok(p + 1),
                    _ => {
                        return Err(V2Err(invalid_char(
                            b,
                            p,
                            "after array element (expecting ',' or ']')",
                        )))
                    }
                }
            }
        }
        _ => Err(V2Err(invalid_char(b, p, "at start of value"))),
    }
}

/// jsonwire `AppendUnquote` of a string the scanner accepted; invalid UTF-8
/// and unpaired surrogates become U+FFFD (v1 `AllowInvalidUTF8` ignores the
/// error it reports).
pub fn json_unquote(src: &[u8]) -> Vec<u8> {
    let mut dst = Vec::with_capacity(src.len());
    let mut n = 1;
    let mut i = 1;
    while n < src.len() {
        let c = src[n];
        if (b' '..0x80).contains(&c) && c != b'\\' && c != b'"' {
            n += 1;
            continue;
        }
        if c == b'"' {
            dst.extend_from_slice(&src[i..n]);
            return dst;
        }
        let (r, rn) = decode_rune(src, n);
        if rn > 1 {
            n += rn;
        } else if r == u32::from(b'\\') {
            dst.extend_from_slice(&src[i..n]);
            let e = src[n + 1];
            let simple = match e {
                b'"' | b'\\' | b'/' => Some(e),
                b'b' => Some(0x08),
                b'f' => Some(0x0C),
                b'n' => Some(b'\n'),
                b'r' => Some(b'\r'),
                b't' => Some(b'\t'),
                _ => None,
            };
            if let Some(s) = simple {
                dst.push(s);
                n += 2;
            } else {
                // `\uXXXX`, validated by the scanner.
                let v1 = hex4(&src[n + 2..n + 6]).unwrap_or(RUNE_ERROR);
                n += 6;
                let mut r = v1;
                if (0xD800..=0xDFFF).contains(&v1) {
                    r = RUNE_ERROR;
                    if src.len() >= n + 6 && src[n] == b'\\' && src[n + 1] == b'u' {
                        if let Some(v2) = hex4(&src[n + 2..n + 6]) {
                            if (0xD800..0xDC00).contains(&v1) && (0xDC00..0xE000).contains(&v2) {
                                r = (((v1 - 0xD800) << 10) | (v2 - 0xDC00)) + 0x10000;
                                n += 6;
                            }
                        }
                    }
                }
                let mut buf = [0u8; 4];
                dst.extend_from_slice(quote_char(r).encode_utf8(&mut buf).as_bytes());
            }
            i = n;
        } else if r == RUNE_ERROR {
            dst.extend_from_slice(&src[i..n]);
            dst.extend_from_slice("\u{FFFD}".as_bytes());
            n += rn;
            i = n;
        } else {
            // A control character cannot reach here (the scanner rejects it).
            dst.extend_from_slice(&src[i..n]);
            return dst;
        }
    }
    dst.extend_from_slice(&src[i..n]);
    dst
}

/// jsonwire `ParseUint`.
pub fn json_uint(b: &[u8]) -> Option<u64> {
    if b.is_empty() || !b.iter().all(u8::is_ascii_digit) || (b[0] == b'0' && b != b"0") {
        return None;
    }
    std::str::from_utf8(b).ok()?.parse::<u64>().ok()
}

/// The asked-for `json_ref` return type.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ValueType {
    String,
    Uint64,
    Object,
}

/// What `json_ref` pushes.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Decoded {
    Bytes(Vec<u8>),
    Uint(u64),
}

/// What `json.Unmarshal(raw, ...)` finds in `raw`, whatever it is to be read
/// into: the kind of the value, as go's errors name it, and its bytes, or the
/// syntax error.
pub fn json_value(raw: &[u8]) -> Result<(&'static str, &[u8]), String> {
    // unmarshalDecode under ReportErrorsWithLegacySemantics: the whole
    // value is validated first (CheckNextValue), then trailing bytes.
    let p = skip_ws(raw, 0);
    if p >= raw.len() {
        return Err(UNEXPECTED_END.to_string());
    }
    let end = v2_value(raw, p).map_err(|V2Err(m)| legacy_text(&m))?;
    let q = skip_ws(raw, end);
    if q < raw.len() {
        return Err(legacy_text(&invalid_char(raw, q, "after top-level value")));
    }
    let kind = match raw[p] {
        b'"' => "string",
        b't' | b'f' => "bool",
        b'[' => "array",
        b'{' => "object",
        b'n' => "null",
        _ => "number",
    };
    Ok((kind, &raw[p..end]))
}

/// The items of a JSON array [`json_value`] found.
pub fn json_array_items(array: &[u8]) -> Vec<&[u8]> {
    let mut items = Vec::new();
    let mut p = skip_ws(array, 1);
    while p < array.len() && array[p] != b']' {
        let Ok(end) = v2_value(array, p) else {
            break;
        };
        items.push(&array[p..end]);
        p = skip_ws(array, end);
        if array.get(p) == Some(&b',') {
            p = skip_ws(array, p + 1);
        }
    }
    items
}

/// `json.Unmarshal(raw, &v)` for `v` a `string`, `uint64` or
/// `map[string]json.RawMessage`, as `opJSONRef` does it, with go's error
/// texts. `raw` is go-codec's captured value (empty for `null`).
pub(crate) fn decode_value(raw: &[u8], ty: ValueType) -> Result<Decoded, String> {
    let (kind, token) = json_value(raw)?;
    match ty {
        ValueType::String => match kind {
            "null" => Ok(Decoded::Bytes(Vec::new())),
            "string" => Ok(Decoded::Bytes(json_unquote(token))),
            _ => Err(format!(
                "json: cannot unmarshal {kind} into Go value of type string"
            )),
        },
        ValueType::Uint64 => match kind {
            "null" => Ok(Decoded::Uint(0)),
            "number" => json_uint(token).map(Decoded::Uint).ok_or_else(|| {
                format!(
                    "json: cannot unmarshal number {} into Go value of type uint64",
                    String::from_utf8_lossy(token)
                )
            }),
            _ => Err(format!(
                "json: cannot unmarshal {kind} into Go value of type uint64"
            )),
        },
        ValueType::Object => match kind {
            "object" | "null" => Ok(Decoded::Bytes(raw.to_vec())),
            _ => Err(format!(
                "json: cannot unmarshal {kind} into Go value of type map[string]jsontext.Value"
            )),
        },
    }
}

/// `isPrimitiveJSON`: the first token of the text, read with a v1
/// `json.Decoder`, is not `{`. Only consulted after [`parse_json`]
/// succeeded, so the text starts (after whitespace) with `{`, `null`, or a
/// single NUL that go-codec skipped and the v1 decoder rejects.
fn is_primitive_json(text: &[u8]) -> Result<bool, String> {
    let p = skip_ws(text, 0);
    if p >= text.len() {
        return Err("EOF".to_string());
    }
    match text[p] {
        b'{' => Ok(false),
        b'[' | b'n' | b't' | b'f' | b'"' | b'-' | b'0'..=b'9' => Ok(true),
        _ => Err(legacy_text(&invalid_char(text, p, "at start of value"))),
    }
}

// ---------------------------------------------------------------------------
// go-codec JSON decode of map[any]json.RawMessage
// ---------------------------------------------------------------------------

/// How a go-codec decode failed, as far as `parseJSON` tells them apart.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fail {
    Plain,
    /// `cannot decode into a non-pointer value`: a repeated key.
    Duplicate,
    /// `read map - expect char '{' but got char ...` at the top level.
    NotObject,
}

type CResult<T> = Result<T, Fail>;

/// go-codec's `containerState` (one field, not a stack).
#[derive(Clone, Copy, PartialEq, Eq)]
enum CState {
    MapStart,
    MapKey,
    MapValue,
    MapEnd,
    ArrayStart,
    ArrayElem,
    ArrayEnd,
}

/// go-codec's `valueType` as `ContainerType` reports it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum VType {
    Unset,
    Nil,
    Map,
    Array,
    String,
}

/// A decoded `interface{}` map key (`DecodeNaked`).
#[derive(Clone, Debug)]
enum Key {
    Str(Vec<u8>),
    Uint(u64),
    Int(i64),
    Float(f64),
    Bool(bool),
    Nil,
    /// A map or array: decoded, then unhashable as a Go map key.
    Container,
}

impl Key {
    /// Go interface equality.
    fn go_eq(&self, other: &Key) -> bool {
        match (self, other) {
            (Key::Uint(a), Key::Uint(b)) => a == b,
            (Key::Int(a), Key::Int(b)) => a == b,
            (Key::Float(a), Key::Float(b)) => a == b,
            (Key::Bool(a), Key::Bool(b)) => a == b,
            (Key::Nil, Key::Nil) => true,
            _ => false,
        }
    }
}

const MAX_DEPTH: u32 = 1024; // go-codec decDefMaxDepth

fn is_num_char(c: u8) -> bool {
    matches!(c, b'0'..=b'9' | b'e' | b'E' | b'.' | b'+' | b'-')
}

/// go-codec `jsonParseInteger`: (n, neg, badSyntax, overflow).
fn json_parse_integer(s: &[u8]) -> (u64, bool, bool, bool) {
    const CUTOFF: u64 = u64::MAX / 10 + 1;
    let mut s = s;
    let mut neg = false;
    if let Some(&c) = s.first() {
        if c == b'+' {
            s = &s[1..];
        } else if c == b'-' {
            s = &s[1..];
            neg = true;
        }
    }
    let mut n: u64 = 0;
    for &c in s {
        if !c.is_ascii_digit() {
            return (n, neg, true, false);
        }
        if n >= CUTOFF {
            return (n, neg, false, true);
        }
        n *= 10;
        match n.checked_add(u64::from(c - b'0')) {
            Some(n1) => n = n1,
            None => return (n, neg, false, true),
        }
    }
    (n, neg, false, false)
}

/// `strconv.ParseFloat(s, 64)` succeeding (no syntax or range error) on a
/// run of number characters.
fn go_parse_float(s: &[u8]) -> Option<f64> {
    let mut i = 0;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        i += 1;
    }
    let mut saw_digits = false;
    let mut saw_dot = false;
    while i < s.len() {
        match s[i] {
            b'0'..=b'9' => saw_digits = true,
            b'.' if !saw_dot => saw_dot = true,
            _ => break,
        }
        i += 1;
    }
    if !saw_digits {
        return None;
    }
    if i < s.len() && (s[i] == b'e' || s[i] == b'E') {
        i += 1;
        if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
            i += 1;
        }
        if !is_digit_at(s, i) {
            return None;
        }
        while is_digit_at(s, i) {
            i += 1;
        }
    }
    if i != s.len() {
        return None;
    }
    let f: f64 = std::str::from_utf8(s).ok()?.parse().ok()?;
    if f.is_infinite() {
        return None; // ErrRange
    }
    Some(f)
}

/// go-codec `nakedNum` (JsonHandle defaults: no PreferFloat/SignedInteger).
fn naked_num(bs: &[u8]) -> CResult<Key> {
    let (n, neg, bad, ovf) = json_parse_integer(bs);
    if !bad && !ovf {
        if !neg {
            return Ok(Key::Uint(n));
        }
        if n <= 1 << 63 {
            return Ok(Key::Int((n as i64).wrapping_neg()));
        }
    }
    go_parse_float(bs).map(Key::Float).ok_or(Fail::Plain)
}

/// go-codec's `jsonDecDriver` over a `bytesDecReader`.
struct Codec<'a> {
    b: &'a [u8],
    /// Reader cursor.
    c: usize,
    /// The token read after skipping whitespace; 0 means none (so a NUL
    /// byte token is indistinguishable from "none", as in go-codec).
    tok: u8,
    state: CState,
    depth: u32,
}

impl<'a> Codec<'a> {
    // --- bytesDecReader ---

    fn skip(&mut self) -> CResult<u8> {
        let mut i = self.c;
        while i < self.b.len() {
            let t = self.b[i];
            i += 1;
            if is_ws(t) {
                continue;
            }
            self.c = i;
            return Ok(t);
        }
        Err(Fail::Plain)
    }

    fn unreadn1(&mut self) -> CResult<()> {
        if self.c == 0 || self.b.is_empty() {
            return Err(Fail::Plain);
        }
        self.c -= 1;
        Ok(())
    }

    fn readx(&mut self, n: usize) -> CResult<&'a [u8]> {
        self.c += n;
        if self.c > self.b.len() {
            self.c = self.b.len();
            return Err(Fail::Plain);
        }
        Ok(&self.b[self.c - n..self.c])
    }

    fn read_to_num(&mut self) -> CResult<&'a [u8]> {
        let mut i = self.c;
        if i == self.b.len() {
            return Err(Fail::Plain);
        }
        while i < self.b.len() && is_num_char(self.b[i]) {
            i += 1;
        }
        let out = &self.b[self.c..i];
        self.c = i;
        Ok(out)
    }

    /// `readUntil('"')`: the bytes up to and including the next quote.
    fn read_until_quote(&mut self) -> CResult<&'a [u8]> {
        let mut i = self.c;
        while i < self.b.len() {
            if self.b[i] == b'"' {
                i += 1;
                let out = &self.b[self.c..i];
                self.c = i;
                return Ok(out);
            }
            i += 1;
        }
        Err(Fail::Plain)
    }

    // --- jsonDecDriver ---

    fn fill(&mut self) -> CResult<()> {
        if self.tok == 0 {
            self.tok = self.skip()?;
        }
        Ok(())
    }

    fn uncache_read(&mut self) -> CResult<()> {
        if self.tok != 0 {
            self.unreadn1()?;
            self.tok = 0;
        }
        Ok(())
    }

    fn read_map_start(&mut self, top_level: bool) -> CResult<()> {
        self.fill()?;
        if self.tok != b'{' {
            return Err(if top_level {
                Fail::NotObject
            } else {
                Fail::Plain
            });
        }
        self.tok = 0;
        self.state = CState::MapStart;
        Ok(())
    }

    fn read_array_start(&mut self) -> CResult<()> {
        self.fill()?;
        if self.tok != b'[' {
            return Err(Fail::Plain);
        }
        self.tok = 0;
        self.state = CState::ArrayStart;
        Ok(())
    }

    fn check_break(&mut self) -> CResult<bool> {
        self.fill()?;
        Ok(self.tok == b'}' || self.tok == b']')
    }

    fn read_array_elem(&mut self) -> CResult<()> {
        self.fill()?;
        if self.state != CState::ArrayStart {
            if self.tok != b',' {
                return Err(Fail::Plain);
            }
            self.tok = 0;
        }
        self.state = CState::ArrayElem;
        Ok(())
    }

    fn read_array_end(&mut self) -> CResult<()> {
        self.fill()?;
        if self.tok != b']' {
            return Err(Fail::Plain);
        }
        self.tok = 0;
        self.state = CState::ArrayEnd;
        Ok(())
    }

    fn read_map_elem_key(&mut self) -> CResult<()> {
        self.fill()?;
        if self.state != CState::MapStart {
            if self.tok != b',' {
                return Err(Fail::Plain);
            }
            self.tok = 0;
        }
        self.state = CState::MapKey;
        Ok(())
    }

    fn read_map_elem_value(&mut self) -> CResult<()> {
        self.fill()?;
        if self.tok != b':' {
            return Err(Fail::Plain);
        }
        self.tok = 0;
        self.state = CState::MapValue;
        Ok(())
    }

    fn read_map_end(&mut self) -> CResult<()> {
        self.fill()?;
        if self.tok != b'}' {
            return Err(Fail::Plain);
        }
        self.tok = 0;
        self.state = CState::MapEnd;
        Ok(())
    }

    /// `readLit4True`/`readLit4False`/`readLit4Null`: the bytes after the
    /// first letter.
    fn read_lit(&mut self, rest: &[u8]) -> CResult<()> {
        let bs = self.readx(rest.len())?;
        self.tok = 0;
        if bs != rest {
            return Err(Fail::Plain);
        }
        Ok(())
    }

    fn try_decode_as_nil(&mut self) -> CResult<bool> {
        self.fill()?;
        if self.tok == b'n' {
            self.read_lit(b"ull")?;
            return Ok(true);
        }
        Ok(false)
    }

    fn container_type(&mut self) -> CResult<VType> {
        self.fill()?;
        Ok(match self.tok {
            b'{' => VType::Map,
            b'[' => VType::Array,
            b'n' => VType::Nil,
            b'"' => VType::String,
            _ => VType::Unset,
        })
    }

    fn dec_num_bytes(&mut self) -> CResult<&'a [u8]> {
        self.fill()?;
        let bs = if self.tok == b'"' {
            let s = self.read_until_quote()?;
            &s[..s.len() - 1]
        } else {
            self.unreadn1()?;
            self.read_to_num()?
        };
        self.tok = 0;
        Ok(bs)
    }

    /// `appendStringAsBytes` with the opening quote as the current token:
    /// go-codec's unescaper, quirks included.
    fn decode_string(&mut self) -> CResult<Vec<u8>> {
        self.tok = 0;
        let mut cs = self.read_until_quote()?;
        let mut v = Vec::new();
        let (mut i, mut cursor) = (0usize, 0usize);
        loop {
            if i == cs.len() {
                v.extend_from_slice(&cs[cursor..]);
                cs = self.read_until_quote()?;
                i = 0;
                cursor = 0;
            }
            if i >= cs.len() {
                return Err(Fail::Plain); // index out of range
            }
            let c = cs[i];
            if c == b'"' {
                v.extend_from_slice(&cs[cursor..i]);
                return Ok(v);
            }
            if c != b'\\' {
                i += 1;
                continue;
            }
            v.extend_from_slice(&cs[cursor..i]);
            i += 1;
            // cs ends with '"', so a backslash is never its last byte.
            match cs[i] {
                c @ (b'"' | b'\\' | b'/' | b'\'') => v.push(c),
                b'b' => v.push(0x08),
                b'f' => v.push(0x0C),
                b'n' => v.push(b'\n'),
                b'r' => v.push(b'\r'),
                b't' => v.push(b'\t'),
                b'u' => {
                    // go reads cs[i+1:i+5]; when that runs past the closing
                    // quote, decoding always ends in a bounds panic.
                    if cs.len() < i + 5 {
                        return Err(Fail::Plain);
                    }
                    let digits = hex4(&cs[i + 1..i + 5]);
                    i += 4;
                    let mut r = RUNE_ERROR;
                    if let Some(rr) = digits {
                        r = rr;
                        if (0xD800..=0xDFFF).contains(&rr) {
                            // go-codec's surrogate handling never combines
                            // the pair (it decodes the second half into the
                            // wrong variable): a following `\u` plus four
                            // bytes is consumed and the result is U+FFFD.
                            r = RUNE_ERROR;
                            if cs.len() >= i + 6 && cs[i + 1] == b'\\' && cs[i + 2] == b'u' {
                                if cs.len() == i + 6 {
                                    return Err(Fail::Plain);
                                }
                                i += 6;
                            }
                        }
                    }
                    let mut buf = [0u8; 4];
                    v.extend_from_slice(quote_char(r).encode_utf8(&mut buf).as_bytes());
                }
                _ => return Err(Fail::Plain), // unsupported escaped value
            }
            i += 1;
            cursor = i;
        }
    }

    /// `DecodeNaked`, as used for an `interface{}` map key and by `swallow`.
    fn decode_naked(&mut self) -> CResult<Key> {
        self.fill()?;
        match self.tok {
            b'n' => {
                self.read_lit(b"ull")?;
                Ok(Key::Nil)
            }
            b'f' => {
                self.read_lit(b"alse")?;
                Ok(Key::Bool(false))
            }
            b't' => {
                self.read_lit(b"rue")?;
                Ok(Key::Bool(true))
            }
            b'{' | b'[' => Ok(Key::Container),
            b'"' => Ok(Key::Str(self.decode_string()?)),
            _ => {
                let bs = self.dec_num_bytes()?;
                if bs.is_empty() {
                    return Err(Fail::Plain); // decode number from empty string
                }
                naked_num(bs)
            }
        }
    }

    fn depth_incr(&mut self) -> CResult<()> {
        self.depth += 1;
        if self.depth >= MAX_DEPTH {
            return Err(Fail::Plain);
        }
        Ok(())
    }

    /// `swallow`: walk one value without keeping it.
    fn swallow(&mut self) -> CResult<()> {
        if self.try_decode_as_nil()? {
            return Ok(());
        }
        match self.container_type()? {
            VType::Map => {
                self.read_map_start(false)?;
                self.depth_incr()?;
                while !self.check_break()? {
                    self.read_map_elem_key()?;
                    self.swallow()?;
                    self.read_map_elem_value()?;
                    self.swallow()?;
                }
                self.read_map_end()?;
                self.depth -= 1;
            }
            VType::Array => {
                self.read_array_start()?;
                self.depth_incr()?;
                while !self.check_break()? {
                    self.read_array_elem()?;
                    self.swallow()?;
                }
                self.read_array_end()?;
                self.depth -= 1;
            }
            VType::String => {
                self.decode_string()?;
            }
            VType::Unset | VType::Nil => {
                if let Key::Container = self.decode_naked()? {
                    // Reached after NUL tokens: DecodeNaked leaves the
                    // container unread, so whatever reads next sees `{`/`[`
                    // where it needs `,`, `:` or a closer and fails.
                    return Err(Fail::Plain);
                }
            }
        }
        Ok(())
    }
}

/// One decoded top-level entry: the key and the raw value (`None` = null).
struct Entry {
    key: Key,
    value: Option<(usize, usize)>,
}

/// `kMap` for `map[interface{}]json.RawMessage`.
fn codec_decode(b: &[u8]) -> CResult<Option<Vec<Entry>>> {
    let mut d = Codec {
        b,
        c: 0,
        tok: 0,
        state: CState::MapStart,
        depth: 0,
    };
    // mustDecode: a top-level null decodes to a nil map.
    if d.try_decode_as_nil()? {
        return Ok(None);
    }
    d.read_map_start(true)?;
    d.depth_incr()?;
    let mut entries: Vec<Entry> = Vec::new();
    let mut str_index: HashMap<Vec<u8>, usize> = HashMap::new();
    while !d.check_break()? {
        d.read_map_elem_key()?;
        // kInterface -> kInterfaceNaked; a map or array key is decoded and
        // then panics as an unhashable map key: a plain failure either way.
        let key = d.decode_naked()?;
        if let Key::Container = key {
            return Err(Fail::Plain);
        }
        d.read_map_elem_value()?;
        let existing = match &key {
            Key::Str(s) => str_index.get(s).copied(),
            k => entries.iter().position(|e| e.key.go_eq(k)),
        };
        if d.try_decode_as_nil()? {
            // SetMapIndex(key, nil RawMessage): overwrites, never a duplicate.
            match existing {
                Some(i) => entries[i].value = None,
                None => {
                    if let Key::Str(s) = &key {
                        str_index.insert(s.clone(), entries.len());
                    }
                    entries.push(Entry { key, value: None });
                }
            }
            continue;
        }
        if existing.is_some() {
            // The existing map element is not addressable.
            return Err(Fail::Duplicate);
        }
        // jsonUnmarshal -> nextValueBytes: uncacheRead, track, swallow.
        d.uncache_read()?;
        let start = d.c;
        d.swallow()?;
        if let Key::Str(s) = &key {
            str_index.insert(s.clone(), entries.len());
        }
        entries.push(Entry {
            key,
            value: Some((start, d.c)),
        });
    }
    d.read_map_end()?;
    Ok(Some(entries))
}

/// go's `parseJSON`.
pub(crate) fn parse_json(text: &[u8]) -> Result<JsonObject, &'static str> {
    let entries = match codec_decode(text) {
        Ok(e) => e,
        Err(Fail::Plain) => return Err(ERR_INVALID_TEXT),
        Err(Fail::Duplicate) => return Err(ERR_DUPLICATE_KEYS),
        Err(Fail::NotObject) => return Err(ERR_NOT_OBJECT),
    };
    let Some(entries) = entries else {
        return Ok(JsonObject {
            map: HashMap::new(),
            top_level_null: true,
        });
    };
    let mut map = HashMap::with_capacity(entries.len());
    for e in entries {
        let Key::Str(k) = e.key else {
            return Err(ERR_INVALID_TEXT); // a key that is not a string
        };
        let v = e
            .value
            .map(|(s, t)| text[s..t].to_vec())
            .unwrap_or_default();
        map.insert(k, v);
    }
    Ok(JsonObject {
        map,
        top_level_null: false,
    })
}

/// The body of go's `opJSONRef` after the operands are popped and the cost
/// is charged: the pushed value, or go's error text.
pub(crate) fn json_ref(text: &[u8], key: &[u8], ty: ValueType) -> Result<Decoded, String> {
    let parsed = parse_json(text).map_err(str::to_string)?;
    let Some(raw) = parsed.get(key) else {
        let primitive = if parsed.top_level_null {
            Ok(true)
        } else {
            is_primitive_json(text)
        };
        return Err(match primitive {
            Ok(true) => ERR_NOT_OBJECT.to_string(),
            Err(e) => format!("error while parsing JSON text, {e}"),
            Ok(false) => format!(
                "key {} not found in JSON text",
                crate::limited_bytes::limited_bytes(key)
            ),
        });
    };
    decode_value(raw, ty)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_codec_parse_is_lenient_like_go() {
        // Trailing bytes after the object are ignored.
        let p = parse_json(br#"{"a":"x"} trailing"#).unwrap();
        assert_eq!(p.get("a").unwrap().as_slice(), br#""x""#);
        // Loose numbers are captured raw.
        let p = parse_json(br#"{"a": 01, "b": 2}"#).unwrap();
        assert_eq!(p.get("a").unwrap().as_slice(), b"01");
        // A raw tab inside a string is accepted at parse time.
        assert!(parse_json(b"{\"a\": \"x\ty\"}").is_ok());
        // An escaped surrogate pair key decodes to one U+FFFD.
        let p = parse_json(b"{\"\\ud83d\\ude00\":1}").unwrap();
        assert!(p.contains_key("\u{FFFD}"));
        // A later null overwrites, a later value is a duplicate.
        assert!(parse_json(br#"{"a":1,"a":null}"#).is_ok());
        assert_eq!(
            parse_json(br#"{"a":null,"a":1}"#).unwrap_err(),
            ERR_DUPLICATE_KEYS
        );
        // A NUL token is skipped before a value.
        let p = parse_json(b"{\"a\":\x00\"x\"}").unwrap();
        assert_eq!(p.get("a").unwrap().as_slice(), br#""x""#);
    }

    #[test]
    fn decode_value_texts_match_go() {
        assert_eq!(
            decode_value(b"01", ValueType::Uint64).unwrap_err(),
            "invalid character '1' after top-level value"
        );
        assert_eq!(
            decode_value(b"1.", ValueType::Uint64).unwrap_err(),
            "unexpected end of JSON input"
        );
        assert_eq!(
            decode_value(b".5", ValueType::String).unwrap_err(),
            "invalid character '.' looking for beginning of value"
        );
        assert_eq!(
            decode_value(b"\"x\ty\"", ValueType::String).unwrap_err(),
            "invalid character '\\t' in string"
        );
        assert_eq!(
            decode_value(br#""\u 123""#, ValueType::String).unwrap_err(),
            r#"invalid escape sequence "\\u 123" in string"#
        );
        assert_eq!(
            decode_value(b"\"\\ud83d\\ude00\"", ValueType::String).unwrap(),
            Decoded::Bytes("\u{1F600}".as_bytes().to_vec())
        );
    }

    #[test]
    fn parse_float_matches_strconv() {
        for (s, ok) in [
            ("1.", true),
            (".5", true),
            ("+1", true),
            ("-.5", true),
            ("1e5", true),
            ("1e", false),
            ("1e+", false),
            (".", false),
            ("1.5.5", false),
            ("1e400", false),
            ("1e-400", true),
            ("1.7976931348623157e308", true),
            ("1.7976931348623159e308", false),
        ] {
            assert_eq!(go_parse_float(s.as_bytes()).is_some(), ok, "{s}");
        }
    }
}
