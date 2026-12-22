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

//! go's `multiaddr.NewMultiaddr`: the text of a libp2p address to its bytes.
//!
//! The Rust `multiaddr` crate knows other protocols, decodes the values with
//! other rules and has its own error texts. Pinned to go by
//! `algo-types/tests/go_multiaddr_test.rs` (`tools/address-oracle`).
//!
//! go reads the bytes back and validates them a second time; what the first
//! pass accepts always passes that, so it is left out.
//!
//! This file reimplements the text parser of
//! `github.com/multiformats/go-multiaddr` v0.16.1 and the decoders it calls:
//! `go-multibase` v0.3.0, `go-multihash` v0.2.3, `go-varint` v0.1.0,
//! `github.com/ipfs/go-cid` v0.6.2, `github.com/mr-tron/base58` v1.3.0 (all
//! MIT License), `go-base36` v0.2.0 (Apache-2.0 or MIT) and `go-base32` v0.1.0
//! (BSD 3-Clause, from the go standard library). That attribution is recorded
//! here and in `docs/LICENSING.md` / `docs/LICENSING_AUDIT.md`.

use std::net::IpAddr;

use crate::go_base64::{self, Base64};
use crate::go_url::{go_is_print, go_query_unescape, go_quote, go_quote_bytes, go_quote_char};

/// How the value of a protocol is read.
#[derive(Clone, Copy)]
enum Value {
    Ip4,
    Ip6,
    Ip6Zone,
    IpCidr,
    Port,
    Memory,
    Dns,
    Onion,
    Onion3,
    Garlic64,
    Garlic32,
    P2p,
    CertHash,
    HttpPath,
    Unix,
}

impl Value {
    /// Whether the value has a fixed size, so that no length is written.
    fn is_sized(self) -> bool {
        use Value::*;
        matches!(self, Ip4 | Ip6 | IpCidr | Port | Memory | Onion | Onion3)
    }
}

/// Name, code and value of every protocol go knows.
const PROTOCOLS: &[(&str, u64, Option<Value>)] = &[
    ("ip4", 4, Some(Value::Ip4)),
    ("tcp", 6, Some(Value::Port)),
    ("dccp", 33, Some(Value::Port)),
    ("ip6", 41, Some(Value::Ip6)),
    ("ip6zone", 42, Some(Value::Ip6Zone)),
    ("ipcidr", 43, Some(Value::IpCidr)),
    ("dns", 53, Some(Value::Dns)),
    ("dns4", 54, Some(Value::Dns)),
    ("dns6", 55, Some(Value::Dns)),
    ("dnsaddr", 56, Some(Value::Dns)),
    ("sctp", 132, Some(Value::Port)),
    ("udp", 273, Some(Value::Port)),
    ("p2p-webrtc-direct", 276, None),
    ("webrtc-direct", 280, None),
    ("webrtc", 281, None),
    ("p2p-circuit", 290, None),
    ("udt", 301, None),
    ("utp", 302, None),
    ("unix", 400, Some(Value::Unix)),
    ("p2p", 421, Some(Value::P2p)),
    ("https", 443, None),
    ("onion", 444, Some(Value::Onion)),
    ("onion3", 445, Some(Value::Onion3)),
    ("garlic64", 446, Some(Value::Garlic64)),
    ("garlic32", 447, Some(Value::Garlic32)),
    ("tls", 448, None),
    ("sni", 449, Some(Value::Dns)),
    ("noise", 454, None),
    ("quic", 460, None),
    ("quic-v1", 461, None),
    ("webtransport", 465, None),
    ("certhash", 466, Some(Value::CertHash)),
    ("ws", 477, None),
    ("wss", 478, None),
    ("http", 480, None),
    ("http-path", 481, Some(Value::HttpPath)),
    ("memory", 777, Some(Value::Memory)),
    ("plaintextv2", 7_367_777, None),
];

/// Why a value is refused.
enum Fail {
    /// The error of the value, which go puts the address in front of.
    Value(String),
    /// go panics; `NewMultiaddr` returns the text of the panic alone.
    Panic(String),
}

impl From<String> for Fail {
    fn from(why: String) -> Self {
        Self::Value(why)
    }
}

/// go's `multiaddr.NewMultiaddr`: the bytes of the address, or go's error
/// text. A byte of the text that is not UTF-8 becomes `U+FFFD`.
///
/// # Errors
///
/// go refuses the address.
pub fn parse(text: &str) -> Result<Vec<u8>, String> {
    Ok(components(text)?
        .into_iter()
        .flat_map(|c| c.bytes)
        .collect())
}

/// One protocol of an address and its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    /// The code of the protocol.
    pub code: u64,
    /// Empty for a protocol without one.
    pub value: Vec<u8>,
    /// The code, the length if the protocol has one, and the value.
    pub bytes: Vec<u8>,
}

/// [`parse`], keeping the components apart.
///
/// # Errors
///
/// go refuses the address.
pub fn components(text: &str) -> Result<Vec<Component>, String> {
    let s = text.trim_end_matches('/');
    let fail = |why: String| format!("failed to parse multiaddr {}: {why}", go_quote(s));
    let mut out = Vec::new();
    let mut parts = s.split('/');
    if parts.next() != Some("") {
        return Err(fail("must begin with /".into()));
    }
    if s.is_empty() {
        return Err(fail("empty multiaddr".into()));
    }
    while let Some(name) = parts.next() {
        let known = if name == "ipfs" { "p2p" } else { name };
        let Some(&(name, code, value)) = PROTOCOLS.iter().find(|p| p.0 == known) else {
            return Err(fail(format!("unknown protocol {name}")));
        };
        let mut bytes = Vec::new();
        put_uvarint(&mut bytes, code);
        let Some(value) = value else {
            let value = Vec::new();
            out.push(Component { code, value, bytes });
            continue;
        };
        let Some(part) = parts.next() else {
            return Err(fail("unexpected end of multiaddr".into()));
        };
        let mut text = part.to_string();
        if matches!(value, Value::Unix) {
            // a path takes the rest of the address
            text.insert(0, '/');
            for part in parts.by_ref() {
                text.push('/');
                text.push_str(part);
            }
        }
        let read = read_value(value, &text).map_err(|e| match e {
            Fail::Value(why) => fail(format!(
                "invalid value {} for protocol {name}: {why}",
                go_quote(&text)
            )),
            Fail::Panic(why) => why,
        })?;
        if !value.is_sized() {
            put_uvarint(&mut bytes, read.len() as u64);
        }
        bytes.extend_from_slice(&read);
        let value = read;
        out.push(Component { code, value, bytes });
    }
    Ok(out)
}

fn put_uvarint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

/// The `StringToBytes` of the protocol's transcoder.
fn read_value(value: Value, s: &str) -> Result<Vec<u8>, Fail> {
    let refuse = |why: String| Err(Fail::Value(why));
    Ok(match value {
        Value::Ip4 => match parse_ip(s) {
            Some(IpAddr::V4(ip)) => ip.octets().to_vec(),
            _ => return refuse(format!("failed to parse ip4 addr: {s}")),
        },
        Value::Ip6 => match s.parse() {
            Ok(IpAddr::V4(ip)) => ip.to_ipv6_mapped().octets().to_vec(),
            Ok(IpAddr::V6(ip)) => ip.octets().to_vec(),
            Err(_) => return refuse(format!("failed to parse ip6 addr: {s}")),
        },
        Value::Ip6Zone if s.is_empty() => return refuse("empty ip6zone".into()),
        Value::Dns if s.is_empty() => return refuse("empty dns addr".into()),
        Value::Ip6Zone | Value::Dns | Value::Unix => s.as_bytes().to_vec(),
        Value::IpCidr => vec![parse_uint(s, 8)? as u8],
        Value::Port => {
            let port = parse_uint(s, 16).map_err(|e| format!("failed to parse port addr: {e}"))?;
            (port as u16).to_be_bytes().to_vec()
        }
        Value::Memory => parse_uint(s, 64)?.to_be_bytes().to_vec(),
        Value::Onion | Value::Onion3 => return onion(s, matches!(value, Value::Onion3)),
        Value::Garlic64 => {
            let bytes = go_base64::decode_with(s.as_bytes(), &Base64::I2P).map_err(|at| {
                format!(
                    "failed to decode base64 i2p addr: {s} illegal base64 data at input byte {at}"
                )
            })?;
            if bytes.len() < 386 {
                let (text, len) = (lossy(&bytes), bytes.len());
                return refuse(format!(
                    "failed to validate garlic addr: {text} not an i2p base64 address. len: {len}"
                ));
            }
            bytes
        }
        Value::Garlic32 => {
            let mut s = s.to_string();
            while !s.len().is_multiple_of(8) {
                s.push('=');
            }
            let bytes =
                base32(&s, b"abcdefghijklmnopqrstuvwxyz234567", false, true).map_err(|e| {
                    let len = s.len();
                    format!("failed to decode base32 garlic addr: {s}, err: {e} len: {len}")
                })?;
            if bytes.len() < 35 && bytes.len() != 32 {
                let (text, len) = (lossy(&bytes), bytes.len());
                return refuse(format!(
                    "failed to validate garlic addr: {text} not an i2p base32 address. len: {len}"
                ));
            }
            bytes
        }
        Value::P2p => p2p(s)?,
        Value::CertHash => {
            let bytes = multibase(s)?;
            whole_multihash(&bytes)?;
            bytes
        }
        Value::HttpPath => {
            let path = go_query_unescape(s)?;
            if path.is_empty() {
                return refuse("empty http path is not allowed".into());
            }
            path
        }
    })
}

/// The text of `bytes` as `encoding/json` would write it.
fn lossy(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
        out.extend(chunk.invalid().iter().map(|_| '\u{fffd}'));
    }
    out
}

/// go's `net.ParseIP(s).To4()`, or the IPv6 address.
fn parse_ip(s: &str) -> Option<IpAddr> {
    Some(s.parse::<IpAddr>().ok()?.to_canonical())
}

/// go's `strconv.ParseUint(s, 10, bits)`.
fn parse_uint(s: &str, bits: u32) -> Result<u64, String> {
    let fail = |why| format!("strconv.ParseUint: parsing {}: {why}", go_quote(s));
    if s.is_empty() {
        return Err(fail("invalid syntax"));
    }
    let mut n: Option<u64> = Some(0);
    for c in s.bytes() {
        if !c.is_ascii_digit() {
            return Err(fail("invalid syntax"));
        }
        n = n.and_then(|n| n.checked_mul(10)?.checked_add(u64::from(c - b'0')));
        // go stops at the digit that is too much
        if n.is_none_or(|n| n > u64::MAX >> (64 - bits)) {
            return Err(fail("value out of range"));
        }
    }
    Ok(n.unwrap_or(0))
}

/// `onionStB` and `onion3StB`: the host in base32 and the port.
fn onion(s: &str, v3: bool) -> Result<Vec<u8>, Fail> {
    let refuse = |why: String| Err(Fail::Value(format!("failed to parse onion addr: {why}")));
    let mut parts = s.split(':');
    let (Some(host), Some(port), None) = (parts.next(), parts.next(), parts.next()) else {
        return refuse(format!("{s} does not contain a port number"));
    };
    if v3 && host.len() != 56 {
        let len = host.len();
        return refuse(format!("{s} not a Tor onionv3 address. len == {len}"));
    }
    // strings.ToUpper, which maps `ı` and `ſ` into the alphabet
    let upper: String = host
        .chars()
        .map(|c| {
            let mut upper = c.to_uppercase();
            match (upper.next(), upper.next()) {
                (Some(one), None) => one,
                _ => c,
            }
        })
        .collect();
    let mut bytes = base32(&upper, BASE32, false, true)
        .map_err(|e| format!("failed to decode base32 onion addr: {s} {e}"))?;
    if !v3 && bytes.len() != 10 {
        return refuse(format!("{s} not a Tor onion address"));
    }
    let port = match parse_uint(port, 16) {
        Ok(0) => return refuse("non-zero port".into()),
        Ok(port) => port as u16,
        Err(e) => return refuse(e),
    };
    if v3 && bytes.len() != 35 {
        // go takes 35 bytes of the buffer it decoded in place, past what was
        // decoded: there the text is still in it, and then zeros. The buffer
        // is at least 48 bytes when the text is longer than 32.
        if upper.len() <= 32 {
            return Err(Fail::Panic(
                "runtime error: slice bounds out of range [:35] with capacity 32".into(),
            ));
        }
        let mut buf = upper.into_bytes();
        let mut kept = 0;
        for i in 0..buf.len() {
            if !matches!(buf[i], b'\r' | b'\n') {
                buf[kept] = buf[i];
                kept += 1;
            }
        }
        buf.resize(35.max(buf.len()), 0);
        bytes.extend_from_slice(&buf[bytes.len()..35]);
    }
    bytes.extend_from_slice(&port.to_be_bytes());
    Ok(bytes)
}

/// `p2pStB`: a peer id, as a base58 multihash or as a CID.
fn p2p(s: &str) -> Result<Vec<u8>, String> {
    let fail = |why: String| format!("failed to parse p2p addr: {s} {why}");
    let hash = if s.starts_with("Qm") || s.starts_with('1') {
        let hash = base58(s.as_bytes(), BASE58_BTC)
            .map_err(|_| fail("input isn't valid multihash".into()))?;
        whole_multihash(&hash).map_err(fail)?;
        hash
    } else {
        const LIBP2P_KEY: u64 = 0x72;
        let (codec, hash) = cid(s).map_err(fail)?;
        if codec != LIBP2P_KEY {
            return Err(fail(format!("has the invalid codec {codec}")));
        }
        hash
    };
    match whole_multihash(&hash)? {
        (0x12, 32) | (0, _) => Ok(hash),
        (0x12, len) => Err(format!(
            "invalid digest length {len} for sha256 addr: expected 32"
        )),
        (code, _) => Err(format!(
            "invalid multihash code {code} expected sha-256 or identity"
        )),
    }
}

/// go-varint's `FromUvarint`: the number and how many bytes it takes.
fn uvarint(buf: &[u8]) -> Result<(u64, usize), String> {
    let mut x = 0;
    for (i, &b) in buf.iter().enumerate() {
        if i == 8 && b >= 0x80 {
            return Err("varints larger than uint63 not supported".into());
        }
        if b == 0 && i > 0 {
            return Err("varint not minimally encoded".into());
        }
        x |= u64::from(b & 0x7f) << (7 * i);
        if b < 0x80 {
            return Ok((x, i + 1));
        }
    }
    Err("varints malformed, could not reach the end".into())
}

/// go-multihash's `readMultihashFromBuf`: the code, the length of the digest
/// and the length of the whole.
fn multihash(buf: &[u8]) -> Result<(u64, usize, usize), String> {
    if buf.len() < 2 {
        return Err("multihash too short. must be >= 2 bytes".into());
    }
    let (code, n) = uvarint(buf)?;
    let (len, m) = uvarint(&buf[n..])?;
    if len > i32::MAX as u64 {
        return Err("digest too long, supporting only <= 2^31-1".into());
    }
    let len = len as usize;
    if len > buf.len() - n - m {
        return Err("length greater than remaining number of bytes in buffer".into());
    }
    Ok((code, len, n + m + len))
}

/// go-multihash's `Decode`: the code and the length of the digest.
fn whole_multihash(buf: &[u8]) -> Result<(u64, usize), String> {
    match multihash(buf)? {
        (code, len, whole) if whole == buf.len() => Ok((code, len)),
        (_, len, whole) => Err(format!(
            "multihash length inconsistent: expected {len}; got {whole}"
        )),
    }
}

/// go-cid's `Decode` of a text that is not a base58 multihash: the codec and
/// the multihash.
fn cid(s: &str) -> Result<(u64, Vec<u8>), String> {
    const DAG_PROTOBUF: u64 = 0x70;
    let once = |e: String| format!("invalid cid: {e}");
    let twice = |e: String| format!("invalid cid: invalid cid: {e}");
    if s.len() < 2 {
        return Err(once("cid too short".into()));
    }
    let data = multibase(s).map_err(once)?;
    let (codec, at, end) = if data.len() > 2 && data.starts_with(&[0x12, 32]) {
        if data.len() < 34 {
            return Err(twice("not enough bytes for cid v0".into()));
        }
        (DAG_PROTOBUF, 0, 34)
    } else {
        let (version, n) = uvarint(&data).map_err(twice)?;
        if version != 1 {
            return Err(twice(format!(
                "expected 1 as the cid version number, got: {version}"
            )));
        }
        let (codec, m) = uvarint(&data[n..]).map_err(twice)?;
        let (_, _, len) = multihash(&data[n + m..]).map_err(twice)?;
        (codec, n + m, n + m + len)
    };
    if end != data.len() {
        return Err(once(
            "trailing bytes in data buffer passed to cid Cast".into(),
        ));
    }
    Ok((codec, data[at..].to_vec()))
}

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const BASE32_HEX: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
const BASE58_BTC: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_FLICKR: &[u8; 58] = b"123456789abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ";

/// go-multibase's `Decode`: the first character says the base.
fn multibase(s: &str) -> Result<Vec<u8>, String> {
    let mut chars = s.chars();
    let Some(base) = chars.next() else {
        return Err("cannot decode multibase for zero length string".into());
    };
    let text = chars.as_str();
    let bytes = text.as_bytes();
    let base64 = |how| {
        go_base64::decode_with(bytes, how)
            .map_err(|at| format!("illegal base64 data at input byte {at}"))
    };
    match base {
        '\0' => Ok(bytes.to_vec()),
        '0' => base2(bytes),
        'f' | 'F' => base16(bytes),
        'b' | 'B' => base32(text, BASE32, true, false),
        'c' | 'C' => base32(text, BASE32, true, true),
        'v' | 'V' => base32(text, BASE32_HEX, true, false),
        't' | 'T' => base32(text, BASE32_HEX, true, true),
        'k' | 'K' => base36(text),
        'z' => base58(bytes, BASE58_BTC),
        'Z' => base58(bytes, BASE58_FLICKR),
        'm' => base64(&Base64::RAW_STD),
        'u' => base64(&Base64::RAW_URL),
        'M' => base64(&Base64::STD),
        'U' => base64(&Base64::URL),
        '🚀' => {
            let digit = |(at, c)| {
                let digit = BASE256.chars().position(|d| d == c);
                digit.map(|d| d as u8).ok_or_else(|| {
                    format!("illegal base256emoji data at input byte {at}, char: '{c}'")
                })
            };
            text.char_indices().map(digit).collect()
        }
        _ => Err("selected encoding not supported".into()),
    }
}

/// go-multibase's base2: `strconv.ParseInt` of every eight characters, so that
/// each may start with a sign.
fn base2(s: &[u8]) -> Result<Vec<u8>, String> {
    let mut padded = vec![b'0'; s.len().wrapping_neg() % 8];
    padded.extend_from_slice(s);
    let eight = |s: &[u8]| {
        let digits = s.strip_prefix(b"-").or(s.strip_prefix(b"+")).unwrap_or(s);
        let mut n = 0u8;
        for c in digits {
            if !matches!(c, b'0' | b'1') {
                let s = go_quote_bytes(s);
                return Err(format!(
                    "error while conversion: strconv.ParseInt: parsing {s}: invalid syntax"
                ));
            }
            n = n << 1 | (c - b'0');
        }
        Ok(if s[0] == b'-' { n.wrapping_neg() } else { n })
    };
    padded.chunks(8).map(eight).collect()
}

/// go's `hex.DecodeString`.
fn base16(s: &[u8]) -> Result<Vec<u8>, String> {
    let digit = |&b: &u8| {
        char::from(b).to_digit(16).ok_or_else(|| {
            let c = char::from(b);
            let shown = if matches!(c, ' '..='~') || (b >= 0x80 && go_is_print(c)) {
                format!(" '{c}'")
            } else {
                String::new()
            };
            format!("encoding/hex: invalid byte: U+{b:04X}{shown}")
        })
    };
    let digits = s.iter().map(digit).collect::<Result<Vec<_>, _>>()?;
    if !digits.len().is_multiple_of(2) {
        return Err("encoding/hex: odd length hex string".into());
    }
    Ok(digits.chunks(2).map(|d| (d[0] << 4 | d[1]) as u8).collect())
}

/// go's `base32.Encoding.DecodeString` (`encoding/base32` and `go-base32`,
/// whose alphabets may ignore the case).
fn base32(s: &str, alphabet: &[u8; 32], ci: bool, padded: bool) -> Result<Vec<u8>, String> {
    let corrupt = |at: usize| Err(format!("illegal base32 data at input byte {at}"));
    let src: Vec<u8> = s.bytes().filter(|b| !matches!(b, b'\r' | b'\n')).collect();
    let mut out = Vec::new();
    let mut at = 0;
    let mut end = false;
    while at < src.len() && !end {
        let mut group = [0u8; 8];
        let mut n = 0;
        while n < 8 {
            let Some(&c) = src.get(at) else {
                if padded {
                    return corrupt(at - n);
                }
                break;
            };
            at += 1;
            let left = src.len() - at;
            if padded && c == b'=' && n >= 2 && left < 8 {
                if left + n < 7 {
                    return corrupt(src.len());
                }
                if let Some(k) = src[at..at + 7 - n].iter().position(|&c| c != b'=') {
                    return corrupt(at + k - 1);
                }
                if matches!(n, 3 | 6) {
                    return corrupt(at - 1);
                }
                end = true;
                break;
            }
            let c = if ci { c.to_ascii_uppercase() } else { c };
            let Some(digit) = alphabet.iter().position(|&d| d == c) else {
                return corrupt(at - 1);
            };
            group[n] = digit as u8;
            n += 1;
        }
        let bits = group.iter().fold(0u64, |bits, &d| bits << 5 | u64::from(d));
        let bytes = match n {
            8 => 5,
            7 => 4,
            5 => 3,
            4 => 2,
            2 => 1,
            _ => 0,
        };
        out.extend_from_slice(&bits.to_be_bytes()[3..3 + bytes]);
    }
    Ok(out)
}

/// `go-base36`'s `DecodeString`.
fn base36(s: &str) -> Result<Vec<u8>, String> {
    if s.is_empty() {
        return Err("can not decode zero-length string".into());
    }
    let digit = |c: char| {
        c.to_digit(36)
            .ok_or_else(|| format!("invalid base36 character ({})", go_quote_char(c)))
    };
    let digits = s.chars().map(digit).collect::<Result<Vec<_>, _>>()?;
    Ok(from_digits(&digits, 36))
}

/// `mr-tron/base58`'s `DecodeAlphabet`.
fn base58(s: &[u8], alphabet: &[u8; 58]) -> Result<Vec<u8>, String> {
    if s.is_empty() {
        return Err("zero length string".into());
    }
    let digit = |c: &u8| {
        if !c.is_ascii() {
            return Err("high-bit set on invalid digit".to_string());
        }
        match alphabet.iter().position(|d| d == c) {
            Some(digit) => Ok(digit as u32),
            None => {
                let c = go_quote_char(char::from(*c));
                Err(format!("invalid base58 digit ({c})"))
            }
        }
    };
    let digits = s.iter().map(digit).collect::<Result<Vec<_>, _>>()?;
    Ok(from_digits(&digits, 58))
}

/// The number that `digits` are in `base`, big-endian, after a zero byte for
/// every zero in front.
fn from_digits(digits: &[u32], base: u32) -> Vec<u8> {
    let zeros = digits.iter().take_while(|&&d| d == 0).count();
    let mut words: Vec<u32> = Vec::new(); // little-endian
    for &digit in &digits[zeros..] {
        let mut carry = u64::from(digit);
        for word in &mut words {
            carry += u64::from(*word) * u64::from(base);
            *word = carry as u32;
            carry >>= 32;
        }
        if carry != 0 {
            words.push(carry as u32);
        }
    }
    let number = words.iter().rev().flat_map(|w| w.to_be_bytes());
    let mut out = vec![0; zeros];
    out.extend(number.skip_while(|&b| b == 0));
    out
}

/// The digits of base256emoji.
const BASE256: &str = "\
🚀🪐☄🛰🌌🌑🌒🌓🌔🌕🌖🌗🌘🌍🌏🌎🐉☀💻🖥💾💿😂❤😍🤣😊🙏💕😭😘👍\
😅👏😁🔥🥰💔💖💙😢🤔😆🙄💪😉☺👌🤗💜😔😎😇🌹🤦🎉💞✌✨🤷😱😌🌸🙌\
😋💗💚😏💛🙂💓🤩😄😀🖤😃💯🙈👇🎶😒🤭❣😜💋👀😪😑💥🙋😞😩😡🤪👊🥳\
😥🤤👉💃😳✋😚😝😴🌟😬🙃🍀🌷😻😓⭐✅🥺🌈😈🤘💦✔😣🏃💐☹🎊💘😠☝\
😕🌺🎂🌻😐🖕💝🙊😹🗣💫💀👑🎵🤞😛🔴😤🌼😫⚽🤙☕🏆🤫👈😮🙆🍻🍃🐶💁\
😲🌿🧡🎁⚡🌞🎈❌✊👋😰🤨😶🤝🚶💰🍓💢🤟🙁🚨💨🤬✈🎀🍺🤓😙💟🌱😖👶\
🥴▶➡❓💎💸⬇😨🌚🦋😷🕺⚠🙅😟😵👎🤲🤠🤧📌🔵💅🧐🐾🍒😗🤑🌊🤯🐷☎\
💧😯💆👆🎤🙇🍑❄🌴💣🐸💌📍🥀🤢👅💡💩👐📸👻🤐🤮🎼🥵🚩🍎🍊👼💍📣🥂";
