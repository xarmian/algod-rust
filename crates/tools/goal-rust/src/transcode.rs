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

//! Port of go-algorand's `protocol/transcode` msgpack-to-JSON direction
//! (`Transcode(true, base32Encoding, strictJSON, in, out)`), the conversion
//! `goal ledger block` and `msgpacktool -d` print (issue #2460).
//!
//! go decodes each msgpack value of the input into an `interface{}` with
//! go-codec's msgpack handle (`RawToString`, `PositiveIntUnsigned`,
//! `WriteExt`), rewrites it (`toJSON`: a binary value under a string key
//! becomes `<key>:b64` / `<key>:b32` with the value encoded, `--strict`
//! turns every other key into its `%v` string), and encodes it with
//! go-codec's JSON handle (`Canonical`, `Indent: 2`), a newline after each
//! value. What that means, byte for byte:
//! - integers: a positive one is a `uint64`, a negative one an `int64`;
//!   floats (`float32` widened) as go-codec prints them
//!   (`jsonFloatStrconvFmtPrec`: `strconv` `'e'` or `'f'`, integral values
//!   with `.0`, `NaN`, `+Inf`);
//! - strings: go-codec's `quoteStr` (HTML characters, controls, invalid
//!   UTF-8 as `�`, U+2028/U+2029 escaped), binary values as standard
//!   base64 strings, a binary map key as the string it holds;
//! - an extension value is `null`, except the msgpack timestamp (type -1),
//!   an RFC 3339 time in UTC;
//! - map keys sorted by their encoded bytes (go-codec's canonical order for
//!   `map[interface{}]interface{}`), a non-string key printed bare;
//! - an input that ends inside a value ends the output there without an
//!   error (go-codec reports `io.EOF`); `0xc1`, a timestamp of the wrong
//!   length and an unhashable map key are errors, with go-codec's text.

use std::fmt::Write as _;

use algo_codec::go_codec_msgpack::{Any as Value, Decoder, Error};
use algo_types::raw_text;

const NANOS_PER_SEC: i128 = 1_000_000_000;

/// A value after go's `toJSON`: what go-codec's JSON encoder sees.
#[derive(Debug)]
pub(crate) enum Json {
    Nil,
    Bool(bool),
    Uint(u64),
    Int(i64),
    Float(f64),
    Str(Vec<u8>),
    /// A `[]byte` go-codec prints as a base64 string.
    Bytes(Vec<u8>),
    Time(i128),
    Arr(Vec<Json>),
    Map(Vec<(Json, Json)>),
    /// A struct, or a map go-codec has already put in canonical order: the
    /// entries in the order given (issue #2467).
    Ordered(Vec<(Json, Json)>),
}

impl Json {
    fn key_eq(&self, other: &Json) -> bool {
        match (self, other) {
            (Json::Nil, Json::Nil) => true,
            (Json::Bool(a), Json::Bool(b)) => a == b,
            (Json::Uint(a), Json::Uint(b)) => a == b,
            (Json::Int(a), Json::Int(b)) => a == b,
            (Json::Float(a), Json::Float(b)) => a == b,
            (Json::Str(a), Json::Str(b)) => a == b,
            (Json::Time(a), Json::Time(b)) => a == b,
            _ => false,
        }
    }
}

/// go's `isSliceOfBytes`: a non-empty array of binary values only.
fn is_slice_of_bytes(v: &Value) -> bool {
    matches!(v, Value::Arr(a) if a.len > 0 && a.elems().iter().all(|e| matches!(e, Value::Bin(_))))
}

/// go's `toJSON`.
fn to_json(v: Value, base32: bool, strict: bool) -> Json {
    match v {
        Value::Map(entries) => {
            let suffix: &[u8] = if base32 { b":b32" } else { b":b64" };
            let mut r: Vec<(Json, Json)> = Vec::new();
            for (k, e) in entries {
                let (kenc, eenc) = match (k, e) {
                    (Value::Str(ks), Value::Bin(eb)) => {
                        let enc = if base32 {
                            data_encoding::BASE32.encode(eb.elems())
                        } else {
                            data_encoding::BASE64.encode(eb.elems())
                        };
                        (
                            Json::Str([ks, suffix.to_vec()].concat()),
                            Json::Str(enc.into_bytes()),
                        )
                    }
                    (Value::Str(ks), e) if is_slice_of_bytes(&e) => (
                        Json::Str([ks, suffix.to_vec()].concat()),
                        to_json(e, base32, strict),
                    ),
                    (k, e) => {
                        let k = if strict { Value::Str(go_v(&k)) } else { k };
                        (to_json(k, base32, strict), to_json(e, base32, strict))
                    }
                };
                // the encoder looks each sorted key up again, and finds no NaN
                let eenc = match kenc {
                    Json::Float(f) if f.is_nan() => Json::Nil,
                    _ => eenc,
                };
                match r.iter_mut().find(|(rk, _)| rk.key_eq(&kenc)) {
                    Some(slot) => slot.1 = eenc,
                    None => r.push((kenc, eenc)),
                }
            }
            Json::Map(r)
        }
        Value::Arr(a) => Json::Arr(
            (a.backing.into_iter().take(a.len))
                .map(|e| to_json(e, base32, strict))
                .collect(),
        ),
        Value::Nil | Value::Ext => Json::Nil,
        Value::Bool(b) => Json::Bool(b),
        Value::Uint(u) => Json::Uint(u),
        Value::Int(i) => Json::Int(i),
        Value::Float(f) => Json::Float(f),
        Value::Str(s) => Json::Str(s),
        Value::Bin(b) => Json::Bytes(b.backing),
        Value::Time(t) => Json::Time(t),
    }
}

/// go's `fmt.Sprintf("%v", k)` of a map key.
fn go_v(k: &Value) -> Vec<u8> {
    match k {
        Value::Nil => "<nil>".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Uint(u) => u.to_string(),
        Value::Int(i) => i.to_string(),
        Value::Float(f) => format_float(*f, FloatFmt::G),
        Value::Str(s) => return s.clone(),
        Value::Time(t) => time_string(*t),
        Value::Bin(_) | Value::Ext | Value::Arr(_) | Value::Map(_) => {
            unreachable!("not a key go can hash")
        }
    }
    .into_bytes()
}

// ---- floats -------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum FloatFmt {
    /// `strconv` `'e'`, shortest.
    E,
    /// `strconv` `'f'`, shortest.
    F,
    /// `strconv` `'f'` with one decimal.
    F1,
    /// `strconv` `'g'`, shortest (`%v`).
    G,
}

/// `strconv.AppendFloat(f, fmt, prec, 64)` for the formats go-codec and
/// `%v` use.
fn format_float(f: f64, fmt: FloatFmt) -> String {
    if f.is_nan() {
        return "NaN".to_string();
    }
    if f.is_infinite() {
        return if f > 0.0 { "+Inf" } else { "-Inf" }.to_string();
    }
    if fmt == FloatFmt::F1 {
        return format!("{f:.1}");
    }
    // The shortest digits that round-trip and the decimal exponent:
    // `d.ddd` x 10^exp.
    let sci = format!("{:e}", f.abs());
    let (mant, exp) = sci.split_once('e').expect("{:e} has an exponent");
    let exp: i32 = exp.parse().expect("{:e} exponent");
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let neg = if f.is_sign_negative() { "-" } else { "" };
    // `'g'` shortest: `%e` when the exponent is < -4 or >= 6.
    let fmt = match fmt {
        FloatFmt::G if !(-4..6).contains(&exp) => FloatFmt::E,
        FloatFmt::G => FloatFmt::F,
        other => other,
    };
    match fmt {
        FloatFmt::E => {
            let mut s = format!("{neg}{}", &digits[..1]);
            if digits.len() > 1 {
                s.push('.');
                s.push_str(&digits[1..]);
            }
            let sign = if exp < 0 { '-' } else { '+' };
            let _ = write!(s, "e{sign}{:02}", exp.abs());
            s
        }
        _ => format!("{neg}{}", f.abs()),
    }
}

/// go-codec's `EncodeFloat64` (`jsonFloatStrconvFmtPrec`).
fn json_float(f: f64) -> String {
    let abs = f.abs();
    if abs != 0.0 && (abs < 1e-6 || abs >= 1e21) {
        return format_float(f, FloatFmt::E);
    }
    if abs.is_finite() && (abs == 0.0 || abs == 1.0 || (abs > 1.0 && abs.fract() == 0.0)) {
        return format_float(f, FloatFmt::F1);
    }
    format_float(f, FloatFmt::F)
}

// ---- times ----------------------------------------------------------------------

/// `(year, month, day, hour, minute, second, nanosecond)` of a UTC instant in
/// nanoseconds since the Unix epoch.
fn civil(t: i128) -> (i128, u32, u32, u32, u32, u32, u32) {
    // go counts seconds from the year -292277022399 in a uint64, which wraps
    // for an earlier time
    const TO_ABSOLUTE: i128 = 9_223_372_028_715_321_600;
    let secs = i128::from((t.div_euclid(NANOS_PER_SEC) + TO_ABSOLUTE) as u64) - TO_ABSOLUTE;
    let nanos = t.rem_euclid(NANOS_PER_SEC) as u32;
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400) as u32;
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = yoe + era * 400 + i128::from(month <= 2);
    (year, month, day, sod / 3600, sod / 60 % 60, sod % 60, nanos)
}

/// go's year in a layout: at least four digits, a leading `-` when negative.
fn go_year(year: i128) -> String {
    if year < 0 {
        format!("-{:04}", -year)
    } else {
        format!("{year:04}")
    }
}

/// `.999999999`: the nanoseconds without trailing zeros, nothing for none.
fn go_fraction(nanos: u32) -> String {
    if nanos == 0 {
        return String::new();
    }
    format!(".{nanos:09}").trim_end_matches('0').to_string()
}

/// go-codec's `EncodeTime`: `time.RFC3339Nano` in UTC.
fn rfc3339_nano(t: i128) -> String {
    let (y, mo, d, h, mi, s, n) = civil(t);
    format!(
        "{}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}{}Z",
        go_year(y),
        go_fraction(n)
    )
}

/// go's `time.Time.String()` of a UTC time.
fn time_string(t: i128) -> String {
    let (y, mo, d, h, mi, s, n) = civil(t);
    format!(
        "{}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}{} +0000 UTC",
        go_year(y),
        go_fraction(n)
    )
}

/// `time.Time{}` (January 1, year 1, 00:00:00 UTC), which go-codec prints
/// as `null`.
const ZERO_TIME: i128 = -62_135_596_800 * NANOS_PER_SEC;

// ---- the JSON encoder -------------------------------------------------------------

/// go-codec's `quoteStr`; `<`, `>` and `&` are escaped unless
/// `HTMLCharsAsIs` (`html_as_is`).
fn quote(out: &mut Vec<u8>, s: &[u8], html_as_is: bool) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    let mut i = 0;
    while i < s.len() {
        let b = s[i];
        if b < 0x80 {
            match b {
                b'\\' | b'"' => out.extend_from_slice(&[b'\\', b]),
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\r' => out.extend_from_slice(b"\\r"),
                0x08 => out.extend_from_slice(b"\\b"),
                0x0c => out.extend_from_slice(b"\\f"),
                b'\t' => out.extend_from_slice(b"\\t"),
                b'<' | b'>' | b'&' if html_as_is => out.push(b),
                b'<' | b'>' | b'&' | 0x00..=0x1f => {
                    out.extend_from_slice(b"\\u00");
                    out.push(HEX[usize::from(b >> 4)]);
                    out.push(HEX[usize::from(b & 0xf)]);
                }
                _ => out.push(b),
            }
            i += 1;
            continue;
        }
        let (c, size) = decode_rune(&s[i..]);
        match c {
            None => out.extend_from_slice(b"\\ufffd"),
            Some('\u{2028}') => out.extend_from_slice(b"\\u2028"),
            Some('\u{2029}') => out.extend_from_slice(b"\\u2029"),
            Some(_) => out.extend_from_slice(&s[i..i + size]),
        }
        i += size;
    }
    out.push(b'"');
}

/// go's `utf8.DecodeRuneInString` for a non-ASCII start byte: the rune and
/// its length, or `None` and 1 for an invalid encoding.
fn decode_rune(s: &[u8]) -> (Option<char>, usize) {
    let want = match s[0] {
        0xc2..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf4 => 4,
        _ => return (None, 1),
    };
    match s.get(..want).and_then(|b| std::str::from_utf8(b).ok()) {
        Some(t) => (t.chars().next(), want),
        None => (None, 1),
    }
}

fn indent(out: &mut Vec<u8>, level: usize) {
    out.push(b'\n');
    out.resize(out.len() + 2 * level, b' ');
}

/// go-codec's JSON encoding of `v` (`Canonical`, `Indent: 2`, and
/// `HTMLCharsAsIs` when `html`) at nesting `level`.
fn encode(out: &mut Vec<u8>, v: &Json, level: usize, html: bool) {
    match v {
        Json::Nil => out.extend_from_slice(b"null"),
        Json::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Json::Uint(u) => out.extend_from_slice(u.to_string().as_bytes()),
        Json::Int(i) => out.extend_from_slice(i.to_string().as_bytes()),
        Json::Float(f) => out.extend_from_slice(json_float(*f).as_bytes()),
        Json::Str(s) => quote(out, s, html),
        Json::Bytes(b) => {
            out.push(b'"');
            out.extend_from_slice(data_encoding::BASE64.encode(b).as_bytes());
            out.push(b'"');
        }
        Json::Time(t) if *t == ZERO_TIME => out.extend_from_slice(b"null"),
        Json::Time(t) => quote(out, rfc3339_nano(*t).as_bytes(), html),
        Json::Arr(a) => {
            out.push(b'[');
            for (i, e) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                indent(out, level + 1);
                encode(out, e, level + 1, html);
            }
            if !a.is_empty() {
                indent(out, level);
            }
            out.push(b']');
        }
        Json::Map(m) => {
            // canonical: the keys sorted by their encoding
            let mut keyed: Vec<(Vec<u8>, &Json)> = m
                .iter()
                .map(|(k, e)| {
                    let mut kb = Vec::new();
                    encode(&mut kb, k, 0, html);
                    (kb, e)
                })
                .collect();
            keyed.sort_by(|a, b| a.0.cmp(&b.0));
            encode_entries(out, &keyed, level, html);
        }
        Json::Ordered(m) => {
            let keyed: Vec<(Vec<u8>, &Json)> = m
                .iter()
                .map(|(k, e)| {
                    let mut kb = Vec::new();
                    encode(&mut kb, k, 0, html);
                    (kb, e)
                })
                .collect();
            encode_entries(out, &keyed, level, html);
        }
    }
}

/// The `{...}` of a map or struct whose keys are already encoded, in order.
fn encode_entries(out: &mut Vec<u8>, keyed: &[(Vec<u8>, &Json)], level: usize, html: bool) {
    out.push(b'{');
    for (i, (k, e)) in keyed.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        indent(out, level + 1);
        out.extend_from_slice(k);
        out.extend_from_slice(b": ");
        encode(out, e, level + 1, html);
    }
    if !keyed.is_empty() {
        indent(out, level);
    }
    out.push(b'}');
}

/// go's `protocol.EncodeJSON` / `EncodeJSONStrict` of a value already in
/// go-codec's shape: `protocol.JSONHandle` (`Canonical`, `Indent: 2`,
/// `HTMLCharsAsIs`), no trailing newline.
pub(crate) fn encode_protocol_json(v: &Json) -> Vec<u8> {
    let mut out = Vec::new();
    encode(&mut out, v, 0, true);
    out
}

/// go's `transcode.Transcode(true, base32Encoding, strictJSON, in, out)`:
/// the JSON of each msgpack value of `input`, each followed by a newline,
/// or go-codec's decode error.
pub fn msgpack_to_json(input: &[u8], base32: bool, strict: bool) -> Result<Vec<u8>, String> {
    // Up to `MAX_DEPTH` nested values recurse through the decoder, `to_json`
    // and the encoder: a stack of its own, the same size on every platform.
    std::thread::scope(|s| {
        std::thread::Builder::new()
            .stack_size(TRANSCODE_STACK_BYTES)
            .spawn_scoped(s, || transcode(input, base32, strict))
            .map_err(|e| format!("transcode thread: {e}"))?
            .join()
            .unwrap_or_else(|p| std::panic::resume_unwind(p))
    })
}

/// The stack of [`msgpack_to_json`]'s thread: room for `MAX_DEPTH` levels of
/// recursion in a debug build.
const TRANSCODE_STACK_BYTES: usize = 64 << 20;

fn transcode(input: &[u8], base32: bool, strict: bool) -> Result<Vec<u8>, String> {
    let mut dec = Decoder::transcoder(input);
    let mut out = Vec::new();
    loop {
        let v = match dec.decode_any() {
            Ok(v) => v,
            Err(Error::Eof) => break,
            Err(e) => return Err(raw_text::encode(&e.to_bytes()).into_owned()),
        };
        encode(&mut out, &to_json(v, base32, strict), 0, false);
        out.push(b'\n');
    }
    Ok(out)
}
