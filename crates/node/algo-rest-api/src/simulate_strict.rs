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

//! Strict decoding of a msgpack `POST /v2/transactions/simulate` request
//! (issue #1967).
//!
//! go's `SimulateTransaction` (`daemon/algod/api/server/v2/handlers.go`
//! ~1562) decodes the body into `PreEncodedSimulateRequest` with
//! `protocol.CodecHandle` (`ErrorIfNoField = true`) and, when that fails,
//! retries with `protocol.JSONStrictHandle` on the same bytes. A msgpack body
//! the first decode rejects -- an unknown key at the request, the
//! transaction-group, the `SignedTxn` or any nested level, including the
//! block-only `hgi`/`hgh` -- therefore always ends in the JSON decoder
//! choking on the msgpack map marker, so the response is one fixed text
//! (captured from a go-algorand v5.0.5-stable node for these bodies):
//!
//! ```text
//! failed to decode object: json decode error [pos 1]: only encoded map or array can be decoded into a struct
//! ```
//!
//! JSON bodies are a separate go path with their own offsets and are not
//! handled here (see #1971). They are decoded here only in go's JSON form
//! (see [`parse_json_request`], issue #1972).

use algo_types::{without_msgp_checks, SignedTransaction};
use rmpv::Value;

use crate::json_scan::{parse_ordered, Member, Node};

/// go's response for a msgpack simulate body that its strict msgpack decode rejects.
pub const GO_MSGPACK_REJECTION: &str = "failed to decode object: json decode error [pos 1]: only encoded map or array can be decoded into a struct";

/// Keys of go's `PreEncodedSimulateRequest`, in its field order (a msgpack
/// array decodes into the fields in this order).
const REQUEST_KEYS: &[&str] = &[
    "txn-groups",
    "round",
    "allow-empty-signatures",
    "allow-more-logging",
    "allow-unnamed-resources",
    "extra-opcode-budget",
    "exec-trace-config",
    "fix-signers",
];
/// Keys of go's `simulation.ExecTraceConfig`.
const TRACE_CONFIG_KEYS: &[&str] = &["enable", "stack-change", "scratch-change", "state-change"];

/// The `(key, value)` pairs of `pairs`, or `None` when any key is not one of
/// `allowed` (or not a string).
fn map_keys_within<'a>(
    pairs: &'a [(Value, Value)],
    allowed: &[&str],
) -> Option<Vec<(&'a str, &'a Value)>> {
    pairs
        .iter()
        .map(|(k, v)| match k.as_str() {
            Some(name) if allowed.contains(&name) => Some((name, v)),
            _ => None,
        })
        .collect()
}

/// Read one `SignedTxn` that go already decoded: written from what go-codec
/// left of a JSON request, or cut from a msgpack one its generated decoder
/// took. go-codec checks no `codec:",required"` field and no `allocbound`
/// (issue #2477: `{}` is a transaction go decodes), so neither is checked here.
///
/// Synchronous: the decode mode is thread-local and never held across an await.
pub fn decode_signed_txn(bytes: &[u8]) -> Result<SignedTransaction, String> {
    let _unchecked = without_msgp_checks(bytes);
    let mut cursor = bytes;
    let stxn = SignedTransaction::decode_from_reader(&mut cursor).map_err(|e| e.to_string())?;
    if !cursor.is_empty() {
        return Err("trailing bytes after the transaction".to_string());
    }
    Ok(stxn)
}

/// Strictly decode one `SignedTxn` value; its msgpack bytes when go's
/// decode would accept it.
fn strict_signed_txn_bytes(stxn: &Value) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    rmpv::encode::write_value(&mut bytes, stxn).ok()?;
    decode_signed_txn(&bytes).is_ok().then_some(bytes)
}

/// A msgpack simulate request split the way the handler needs it.
pub struct DecodedMsgpackRequest {
    /// The request with every transaction replaced by `null` (the group and
    /// transaction counts are preserved for the size checks).
    pub request: crate::models::SimulateRequest,
    /// The msgpack bytes of each `SignedTxn`, per group (aligned with
    /// `request.txn_groups`), binary fields intact.
    pub raw_txns: Vec<Vec<Vec<u8>>>,
}

/// The outcome of parsing a simulate body as go's strict msgpack decode would.
pub enum MsgpackSimulate {
    /// Not a msgpack map (JSON text, garbage): the JSON path handles it.
    NotMsgpack,
    /// A msgpack map go's strict decode rejects: an unknown key at any level,
    /// a field of the wrong type, a malformed transaction. The answer is
    /// [`GO_MSGPACK_REJECTION`].
    Rejected,
    Decoded(DecodedMsgpackRequest),
}

/// Parse and strictly validate a msgpack `SimulateRequest` in one pass.
///
/// Transactions are never routed through `serde_json::Value`, which cannot
/// hold a msgpack `bin` (issue #1968: every real request has binary
/// addresses and signatures); each keeps its own msgpack bytes.
pub fn parse_msgpack_request(body: &[u8]) -> MsgpackSimulate {
    let mut rd = body;
    let value = match rmpv::decode::read_value(&mut rd) {
        Ok(v @ (Value::Map(_) | Value::Array(_))) => v,
        // go-codec: `nil` leaves the struct zero (issue #2477)
        // (`rmpv` also reads the reserved 0xc1 as `nil`; go-codec rejects it)
        Ok(Value::Nil) if body.first() == Some(&0xc0) => return decoded_or_rejected(Vec::new()),
        _ => return MsgpackSimulate::NotMsgpack,
    };
    // `rmpv` reads a nested reserved 0xc1 as `nil` too: go-codec decodes it
    // into no type (issue #2494)
    if first_value_has_reserved_byte(body) {
        return MsgpackSimulate::Rejected;
    }
    match go_codec_shape(value, &crate::simulate_request_schema::SIMULATE_REQUEST) {
        Some(Value::Map(pairs)) => decoded_or_rejected(pairs),
        _ => MsgpackSimulate::Rejected,
    }
}

fn decoded_or_rejected(pairs: Vec<(Value, Value)>) -> MsgpackSimulate {
    parse_request_pairs(pairs).map_or(MsgpackSimulate::Rejected, MsgpackSimulate::Decoded)
}

/// Whether the first msgpack value of `body` holds the reserved marker 0xc1
/// (outside any `str`/`bin`/`ext` payload). Walked iteratively: the count of
/// values still to read grows by a container's element count.
fn first_value_has_reserved_byte(body: &[u8]) -> bool {
    let mut at = 0usize;
    let mut pending = 1usize;
    let be = |at: usize, n: usize| -> Option<usize> {
        let b = body.get(at..at + n)?;
        Some(b.iter().fold(0usize, |acc, &x| (acc << 8) | usize::from(x)))
    };
    while pending > 0 {
        pending -= 1;
        let Some(&m) = body.get(at) else {
            return false;
        };
        at += 1;
        // (header bytes, payload length) of a scalar; containers add to `pending`
        let (hdr, payload) = match m {
            0xc1 => return true,
            0x00..=0x7f | 0xe0..=0xff | 0xc0 | 0xc2 | 0xc3 => (0, 0),
            0x80..=0x8f => {
                pending += 2 * usize::from(m & 0x0f);
                (0, 0)
            }
            0x90..=0x9f => {
                pending += usize::from(m & 0x0f);
                (0, 0)
            }
            0xa0..=0xbf => (0, usize::from(m & 0x1f)),
            0xcc | 0xd0 => (0, 1),
            0xcd | 0xd1 => (0, 2),
            0xca | 0xce | 0xd2 => (0, 4),
            0xcb | 0xcf | 0xd3 => (0, 8),
            0xc4 | 0xd9 => (1, be(at, 1).unwrap_or(0)),
            0xc5 | 0xda => (2, be(at, 2).unwrap_or(0)),
            0xc6 | 0xdb => (4, be(at, 4).unwrap_or(0)),
            0xd4 => (0, 2),
            0xd5 => (0, 3),
            0xd6 => (0, 5),
            0xd7 => (0, 9),
            0xd8 => (0, 17),
            0xc7 => (1, be(at, 1).unwrap_or(0) + 1),
            0xc8 => (2, be(at, 2).unwrap_or(0) + 1),
            0xc9 => (4, be(at, 4).unwrap_or(0) + 1),
            0xdc | 0xde => {
                let n = be(at, 2).unwrap_or(0);
                pending += if m == 0xde { 2 * n } else { n };
                (2, 0)
            }
            0xdd | 0xdf => {
                let n = be(at, 4).unwrap_or(0);
                pending += if m == 0xdf { 2 * n } else { n };
                (4, 0)
            }
        };
        at = at.saturating_add(hdr).saturating_add(payload);
    }
    false
}

/// A msgpack value as go-codec's reflection decodes it into `ty`, rewritten
/// into the map form the strict readers take (issue #2494): a struct sent as
/// an array is its fields in go-codec's order (`kStruct`, more elements than
/// fields fail), a slice sent as a map is its keys and values in turn
/// (`decSliceHelperStart`), and a struct key may be a `bin` too
/// (`DecodeStringAsBytes`). `None` where go-codec fails: an excess array
/// element, a struct key that is not a known field.
fn go_codec_shape(v: Value, ty: &'static algo_codec::go_codec_json::Ty) -> Option<Value> {
    use algo_codec::go_codec_json::{Field, Ty};
    let key = |name: &'static str| Value::String(name.into());
    Some(match (ty, v) {
        (Ty::Ptr(t), v) => go_codec_shape(v, t)?,
        (Ty::Struct(fields), Value::Map(pairs)) => Value::Map(
            pairs
                .into_iter()
                .map(|(k, x)| {
                    let name: &[u8] = match &k {
                        Value::String(s) => s.as_bytes(),
                        Value::Binary(b) => b,
                        _ => return None,
                    };
                    let Field(name, t) = fields.iter().find(|f| f.0.as_bytes() == name)?;
                    Some((key(name), go_codec_shape(x, t)?))
                })
                .collect::<Option<_>>()?,
        ),
        (Ty::Struct(fields), Value::Array(items)) => {
            if items.len() > fields.len() {
                return None;
            }
            Value::Map(
                fields
                    .iter()
                    .zip(items)
                    .map(|(Field(name, t), x)| Some((key(name), go_codec_shape(x, t)?)))
                    .collect::<Option<_>>()?,
            )
        }
        (Ty::Slice(elem, _) | Ty::FastSlice(elem), Value::Array(items)) => Value::Array(
            items
                .into_iter()
                .map(|x| go_codec_shape(x, elem))
                .collect::<Option<_>>()?,
        ),
        (Ty::Slice(elem, _) | Ty::FastSlice(elem), Value::Map(pairs)) => Value::Array(
            pairs
                .into_iter()
                .flat_map(|(k, x)| [k, x])
                .map(|x| go_codec_shape(x, elem))
                .collect::<Option<_>>()?,
        ),
        (Ty::Map(_, val), Value::Map(pairs)) => Value::Map(
            pairs
                .into_iter()
                .map(|(k, x)| Some((k, go_codec_shape(x, val)?)))
                .collect::<Option<_>>()?,
        ),
        // anything else is decoded (or rejected) by the readers as it is
        (_, v) => v,
    })
}

fn parse_request_pairs(pairs: Vec<(Value, Value)>) -> Option<DecodedMsgpackRequest> {
    map_keys_within(&pairs, REQUEST_KEYS)?;
    let mut raw_txns: Vec<Vec<Vec<u8>>> = Vec::new();
    let mut stripped = Vec::with_capacity(pairs.len());
    for (k, v) in pairs {
        match (k.as_str(), v) {
            (Some("txn-groups"), Value::Array(groups)) => {
                let mut new_groups = Vec::with_capacity(groups.len());
                for group in groups {
                    let gpairs = match group {
                        Value::Map(gpairs) => gpairs,
                        // go-codec: a `nil` element is a zero group
                        Value::Nil => Vec::new(),
                        _ => return None,
                    };
                    map_keys_within(&gpairs, &["txns"])?;
                    let mut raw_group = Vec::new();
                    let mut new_gpairs = Vec::with_capacity(gpairs.len());
                    for (gk, gv) in gpairs {
                        match gv {
                            Value::Array(txns) => {
                                for t in &txns {
                                    raw_group.push(strict_signed_txn_bytes(t)?);
                                }
                                new_gpairs.push((gk, Value::Array(vec![Value::Nil; txns.len()])));
                            }
                            other => new_gpairs.push((gk, other)),
                        }
                    }
                    raw_txns.push(raw_group);
                    new_groups.push(Value::Map(new_gpairs));
                }
                stripped.push((k, Value::Array(new_groups)));
            }
            (Some("exec-trace-config"), Value::Map(cfg)) => {
                map_keys_within(&cfg, TRACE_CONFIG_KEYS)?;
                stripped.push((k, Value::Map(cfg)));
            }
            (_, v) => stripped.push((k, v)),
        }
    }
    let request =
        rmpv::ext::from_value::<crate::models::SimulateRequest>(Value::Map(stripped)).ok()?;
    // The typed model is the final word on shape: group and transaction
    // counts must line up with the raw bytes collected above.
    let aligned = request.txn_groups.len() == raw_txns.len()
        && request
            .txn_groups
            .iter()
            .zip(&raw_txns)
            .all(|(g, r)| g.txns.len() == r.len());
    aligned.then_some(DecodedMsgpackRequest { request, raw_txns })
}

/// JSON string leaves that are text in go's structs (`string`, not `[]byte`).
const TEXT_KEYS: &[&str] = &["type", "gen", "an", "un", "au"];

/// Decode a checksummed 58-character Algorand address to its 32 bytes, with
/// the canonical parser (checksum included).
fn address_from_base32(text: &str) -> Option<[u8; 32]> {
    algo_types::Address::from_algorand_string(text)
        .ok()
        .map(|a| a.0)
}

/// A JSON scalar as the msgpack value go's structs hold: text for
/// [`TEXT_KEYS`], a 32-byte address for the address keys, base64 bytes for any
/// other string, integers as integers. `None` for anything that is not go's
/// JSON form (a string that is not valid base64 or a checksummed address where
/// bytes are expected, a non-integral number).
fn scalar_to_value(node: &Node, key: &str, parent: &str) -> Option<Value> {
    use base64::Engine;
    Some(match node {
        Node::Null => Value::Nil,
        Node::Bool(b) => Value::Boolean(*b),
        Node::Number(n) => match n.as_u64() {
            Some(u) => Value::from(u),
            None => Value::from(n.as_i64()?),
        },
        Node::Str(text) => {
            if TEXT_KEYS.contains(&key) {
                Value::String(text.as_str().into())
            } else if crate::block_json::ADDRESS_KEYS.contains(&key)
                || (crate::block_json::APAR_ADDRESS_KEYS.contains(&key) && parent == "apar")
            {
                Value::Binary(address_from_base32(text)?.to_vec())
            } else {
                Value::Binary(
                    base64::engine::general_purpose::STANDARD
                        .decode(text.as_bytes())
                        .ok()?,
                )
            }
        }
        Node::Array(_) | Node::Object(_) => return None,
    })
}

/// Convert go's JSON encoding of a request (`protocol.JSONStrictHandle`:
/// addresses as checksummed base32, other `[]byte` as base64, text as text,
/// the same short keys as msgpack) into the msgpack value tree the strict
/// parser works on. The inverse of `block_json`'s key-driven rendering, so the
/// same key tables decide which strings are addresses; a key the tables do not
/// know is treated as base64 bytes, and a string that is not valid base64 makes
/// the whole conversion `None` (the caller then falls back to older handling)
/// instead of being misread. `address_keys_round_trip_through_block_json_rendering`
/// pins the two directions together.
pub fn json_to_msgpack(node: &Node, key: &str, parent: &str) -> Option<Value> {
    match node {
        Node::Array(items) => Some(Value::Array(
            items
                .iter()
                .map(|i| json_to_msgpack(i, key, parent))
                .collect::<Option<Vec<_>>>()?,
        )),
        Node::Object(members) => Some(Value::Map(
            members
                .iter()
                .map(|m| {
                    Some((
                        Value::String(m.key.as_str().into()),
                        json_to_msgpack(&m.value, &m.key, key)?,
                    ))
                })
                .collect::<Option<Vec<_>>>()?,
        )),
        scalar => scalar_to_value(scalar, key, parent),
    }
}

/// Where a key's bytes end in an encoded transaction, and where that key sits
/// in the JSON text, to turn the strict reader's byte offset into go's JSON one.
struct KeyMark {
    end: usize,
    after_colon: usize,
    key: String,
}

fn write_len(out: &mut Vec<u8>, n: usize, fix: u8, b16: u8, b32: u8) {
    if n < 16 {
        out.push(fix | n as u8);
    } else if n <= u16::MAX as usize {
        out.push(b16);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        out.push(b32);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    }
}

/// Encode `node` (as [`json_to_msgpack`] would) while recording every map key's
/// end offset, in stream order. A scalar that does not convert (the value of an
/// unknown key can be anything) is written as `nil` and sets `lossy`: a scan
/// that stops at an unknown key before reaching it is still right, one that
/// gets past it is not to be trusted.
fn encode_node(
    node: &Node,
    key: &str,
    parent: &str,
    out: &mut Vec<u8>,
    marks: &mut Vec<KeyMark>,
    lossy: &mut bool,
) -> Option<()> {
    match node {
        Node::Object(members) => {
            write_len(out, members.len(), 0x80, 0xde, 0xdf);
            for m in members {
                rmpv::encode::write_value(out, &Value::String(m.key.as_str().into())).ok()?;
                marks.push(KeyMark {
                    end: out.len(),
                    after_colon: m.after_colon,
                    key: m.key.clone(),
                });
                encode_node(&m.value, &m.key, key, out, marks, lossy)?;
            }
            Some(())
        }
        Node::Array(items) => {
            write_len(out, items.len(), 0x90, 0xdc, 0xdd);
            items
                .iter()
                .try_for_each(|i| encode_node(i, key, parent, out, marks, lossy))
        }
        scalar => {
            let value = scalar_to_value(scalar, key, parent).unwrap_or_else(|| {
                *lossy = true;
                Value::Nil
            });
            rmpv::encode::write_value(out, &value).ok()
        }
    }
}

/// An unknown key as go reports it for a JSON body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonUnknownField {
    /// Byte offset just after the colon that follows the key.
    pub pos: usize,
    pub key: String,
}

impl JsonUnknownField {
    /// go's response text.
    pub fn message(&self) -> String {
        format!(
            "failed to decode object: json decode error [pos {}]: no matching struct field found when decoding stream map with key {}",
            self.pos, self.key
        )
    }
}

fn unknown_at(m: &Member) -> JsonUnknownField {
    JsonUnknownField {
        pos: m.after_colon,
        key: m.key.clone(),
    }
}

/// The first unknown key inside one `SignedTxn` node, in stream order, found by
/// running the strict reader over its msgpack form in scan mode (go's JSON
/// decoder enforces no required fields, so the scan must not stop on them).
/// `Err(())`: the node is not go's JSON form, or fails for another reason.
fn signed_txn_unknown(node: &Node) -> Result<Option<JsonUnknownField>, ()> {
    let mut bytes = Vec::new();
    let mut marks = Vec::new();
    let mut lossy = false;
    encode_node(node, "", "", &mut bytes, &mut marks, &mut lossy).ok_or(())?;
    let _scan = algo_types::strict_unknown_fields_scan(&bytes);
    let mut cursor = &bytes[..];
    match SignedTransaction::decode_from_reader(&mut cursor) {
        // no unknown key found, but a value was replaced by a placeholder:
        // this is not go's JSON form and the scan cannot vouch for it
        Ok(_) if lossy => Err(()),
        Ok(_) => Ok(None),
        Err(algo_error::AlgoError::Codec { source, .. }) => {
            let Some(u) = source.downcast_ref::<algo_types::UnknownFieldError>() else {
                return Err(());
            };
            let mark = marks.iter().find(|m| m.end == u.pos).ok_or(())?;
            Ok(Some(JsonUnknownField {
                pos: mark.after_colon,
                key: mark.key.clone(),
            }))
        }
        Err(_) => Err(()),
    }
}

/// The first unknown key of a request in stream order: request keys, then each
/// group's keys, each transaction's keys at every nesting level, the trace
/// config's keys, in the order the text has them (go's decoder stops at the
/// first one it meets).
fn first_unknown(members: &[Member]) -> Result<Option<JsonUnknownField>, ()> {
    for m in members {
        if !REQUEST_KEYS.contains(&m.key.as_str()) {
            return Ok(Some(unknown_at(m)));
        }
        match (m.key.as_str(), &m.value) {
            ("txn-groups", Node::Array(groups)) => {
                for group in groups {
                    let Node::Object(gm) = group else {
                        continue;
                    };
                    for g in gm {
                        if g.key != "txns" {
                            return Ok(Some(unknown_at(g)));
                        }
                        if let Node::Array(txns) = &g.value {
                            for t in txns {
                                if let Some(u) = signed_txn_unknown(t)? {
                                    return Ok(Some(u));
                                }
                            }
                        }
                    }
                }
            }
            ("exec-trace-config", Node::Object(cfg)) => {
                if let Some(c) = cfg
                    .iter()
                    .find(|c| !TRACE_CONFIG_KEYS.contains(&c.key.as_str()))
                {
                    return Ok(Some(unknown_at(c)));
                }
            }
            _ => {}
        }
    }
    Ok(None)
}

/// The outcome of parsing a JSON simulate body.
pub enum JsonSimulate {
    /// Not JSON, or not go's JSON form, or it fails for a reason other than an
    /// unknown key: the caller keeps its older serde-form handling.
    NotGoForm,
    /// go's strict JSON decode rejects the body at this key (issue #1971).
    UnknownField(JsonUnknownField),
    Decoded(DecodedMsgpackRequest),
}

/// Not used by the handler any more (issue #2608: go-codec's own decode, with
/// per-transaction positions, is the answer; see [`go_json_decode_request`]);
/// kept for the tests that pin its key tables.
///
/// Parse a JSON simulate body written in go's JSON form (issues #1972, #1971):
/// an unknown key anywhere is reported with go's offset and text, otherwise the
/// body goes through the same pipeline as a msgpack one.
pub fn parse_json_request(body: &[u8]) -> JsonSimulate {
    let Ok(text) = std::str::from_utf8(body) else {
        return JsonSimulate::NotGoForm;
    };
    let Some(Node::Object(members)) = parse_ordered(text) else {
        return JsonSimulate::NotGoForm;
    };
    match first_unknown(&members) {
        Ok(Some(u)) => return JsonSimulate::UnknownField(u),
        Ok(None) => {}
        Err(()) => return JsonSimulate::NotGoForm,
    }
    let Some(pairs) = members
        .iter()
        .map(|m| {
            Some((
                Value::String(m.key.as_str().into()),
                json_to_msgpack(&m.value, &m.key, "")?,
            ))
        })
        .collect::<Option<Vec<_>>>()
    else {
        return JsonSimulate::NotGoForm;
    };
    parse_request_pairs(pairs).map_or(JsonSimulate::NotGoForm, JsonSimulate::Decoded)
}

/// go's `decodeSimulateRequest` for a JSON body (issues #2477, #2608):
/// `decode(protocol.JSONStrictHandle, body, &simulateRequestJSON)` with each
/// transaction kept as `codec.Raw`, then `simulation.CheckTxnGroupCount`, then
/// `bounds.MaxTxGroupSize` per group, and only then each transaction decoded
/// on its own (`SignedTxn`; an empty one, from `null`, stays zero), so that
/// go-codec's error positions are relative to the transaction. Returns the
/// request as the typed [`crate::simulate_request_schema::SIMULATE_REQUEST`]
/// value, or go's response text for the failure (as bytes: the text quotes
/// the body's own tokens).
pub fn go_json_decode_request(body: &[u8]) -> Result<serde_json::Value, Vec<u8>> {
    use crate::simulate_request_schema::{SIMULATE_REQUEST_JSON, TRANSACTIONS_SIGNEDTXN};
    use algo_codec::go_codec_json::decode_slice;
    use base64::Engine as _;
    // `decode`: `failed to decode object: <go-codec error>`
    let failed = |e: algo_codec::go_codec_json::Error| {
        [b"failed to decode object: ".as_slice(), &e.to_bytes()].concat()
    };
    let mut value = decode_slice(body, &SIMULATE_REQUEST_JSON).map_err(failed)?;
    let no_values = Vec::new();
    let groups = match value.get("txn-groups") {
        Some(serde_json::Value::Array(groups)) => groups,
        _ => &no_values,
    };
    // `simulation.CheckTxnGroupCount`: `MaxTxnGroups` is 1
    if groups.len() != 1 {
        return Err(format!("expected 1 transaction group, got {}", groups.len()).into_bytes());
    }
    let no_txns = Vec::new();
    let raw_txns = |group: &serde_json::Value| -> Vec<serde_json::Value> {
        match group.get("txns") {
            Some(serde_json::Value::Array(txns)) => txns.clone(),
            _ => no_txns.clone(),
        }
    };
    for group in groups {
        let n = group
            .get("txns")
            .and_then(serde_json::Value::as_array)
            .map_or(0, Vec::len);
        if n > 16 {
            return Err(format!("transaction group size {n} exceeds limit 16").into_bytes());
        }
    }
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut decoded_groups = Vec::with_capacity(groups.len());
    for group in groups {
        let mut txns = Vec::new();
        for raw in raw_txns(group) {
            let bytes = match &raw {
                serde_json::Value::String(text) => {
                    b64.decode(text).expect("a value this decoder encoded")
                }
                // `len(raw) == 0`: a `null`, which leaves the transaction empty
                _ => b"null".to_vec(),
            };
            txns.push(decode_slice(&bytes, &TRANSACTIONS_SIGNEDTXN).map_err(failed)?);
        }
        decoded_groups.push(serde_json::json!({ "txns": txns }));
    }
    let value_groups = serde_json::Value::Array(decoded_groups);
    value["txn-groups"] = value_groups;
    Ok(value)
}

/// A request go-codec decoded ([`go_json_decode_request`]) as the msgpack go would
/// encode it, through the same pipeline as a msgpack body: for the JSON go
/// accepts beyond its own JSON form (a quoted number, `1e3`, a struct from an
/// array, a string from a number, text after the first value).
pub fn request_from_go_value(value: &serde_json::Value) -> Option<DecodedMsgpackRequest> {
    let Value::Map(pairs) =
        go_value_to_msgpack(value, &crate::simulate_request_schema::SIMULATE_REQUEST)?
    else {
        return None;
    };
    parse_request_pairs(pairs)
}

/// go's msgpack encoding (`omitempty`) of a value go-codec decoded as `ty`.
fn go_value_to_msgpack(
    v: &serde_json::Value,
    ty: &'static algo_codec::go_codec_json::Ty,
) -> Option<Value> {
    use algo_codec::go_codec_json::{Field, Ty};
    use base64::Engine;
    use serde_json::Value as J;
    let b64 = base64::engine::general_purpose::STANDARD;
    let list = |v: &J, elem: &'static Ty| -> Option<Value> {
        match v {
            J::Null => Some(Value::Nil),
            J::Array(items) => items
                .iter()
                .map(|i| go_value_to_msgpack(i, elem))
                .collect::<Option<Vec<_>>>()
                .map(Value::Array),
            _ => None,
        }
    };
    Some(match ty {
        Ty::Str => Value::String(v.as_str()?.into()),
        Ty::U64 | Ty::U32 | Ty::U16 | Ty::U8 => Value::from(v.as_u64()?),
        Ty::I64 => Value::from(v.as_i64()?),
        Ty::Bool => Value::Boolean(v.as_bool()?),
        Ty::Bytes | Ty::ByteArray(_) => match v {
            J::Null => Value::Nil,
            _ => Value::Binary(b64.decode(v.as_str()?).ok()?),
        },
        Ty::Address => Value::Binary(address_from_base32(v.as_str()?)?.to_vec()),
        Ty::Strings => list(v, &Ty::Str)?,
        Ty::FastSlice(elem) | Ty::Slice(elem, _) => list(v, elem)?,
        Ty::Ptr(t) => go_value_to_msgpack(v, t)?,
        // no request type holds an `interface{}`, and `codec.Raw` is only in
        // the JSON-form request, never in the value this converts
        Ty::Any | Ty::Raw => return None,
        Ty::Map(key, val) => match v {
            J::Null => Value::Nil,
            J::Object(m) => {
                let mut entries = m
                    .iter()
                    .map(|(k, x)| {
                        let k = match key {
                            Ty::U64 => k.parse::<u64>().ok()?,
                            _ => return None,
                        };
                        Some((k, go_value_to_msgpack(x, val)?))
                    })
                    .collect::<Option<Vec<_>>>()?;
                entries.sort_by_key(|(k, _)| *k);
                Value::Map(
                    entries
                        .into_iter()
                        .map(|(k, x)| (Value::from(k), x))
                        .collect(),
                )
            }
            _ => return None,
        },
        Ty::Struct(fields) => {
            let J::Object(m) = v else {
                return None;
            };
            let mut pairs = Vec::new();
            for Field(name, t) in fields.iter() {
                let Some(x) = m.get(*name) else {
                    continue;
                };
                let x = go_value_to_msgpack(x, t)?;
                if !go_empty(&x, t) {
                    pairs.push((Value::String((*name).into()), x));
                }
            }
            // canonical msgpack: keys in byte order
            pairs.sort_by(|a, b| a.0.as_str().cmp(&b.0.as_str()));
            Value::Map(pairs)
        }
    })
}

/// go-codec's `omitempty` (`RecursiveEmptyCheck`) of an encoded value.
fn go_empty(v: &Value, ty: &algo_codec::go_codec_json::Ty) -> bool {
    use algo_codec::go_codec_json::Ty;
    match v {
        Value::Nil => true,
        Value::Boolean(b) => !b,
        Value::Integer(i) => i.as_u64() == Some(0) || i.as_i64() == Some(0),
        Value::String(s) => s.as_bytes().is_empty(),
        Value::Binary(b) => match ty {
            Ty::ByteArray(_) | Ty::Address => b.iter().all(|&x| x == 0),
            _ => b.is_empty(),
        },
        Value::Array(a) => a.is_empty(),
        Value::Map(m) => m.is_empty(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rejection(body: &[u8]) -> Option<&'static str> {
        match parse_msgpack_request(body) {
            MsgpackSimulate::Rejected => Some(GO_MSGPACK_REJECTION),
            _ => None,
        }
    }
    fn decode(body: &[u8]) -> Option<DecodedMsgpackRequest> {
        match parse_msgpack_request(body) {
            MsgpackSimulate::Decoded(d) => Some(d),
            _ => None,
        }
    }

    fn s(x: &str) -> Value {
        Value::String(x.into())
    }
    fn bin(b: &[u8]) -> Value {
        Value::Binary(b.to_vec())
    }
    fn map(pairs: Vec<(&str, Value)>) -> Value {
        Value::Map(pairs.into_iter().map(|(k, v)| (s(k), v)).collect())
    }
    fn txn(extra: Vec<(&str, Value)>) -> Value {
        let mut p = vec![
            ("amt", Value::from(1000u64)),
            ("fee", Value::from(1000u64)),
            ("fv", Value::from(100u64)),
            ("gh", bin(&[3u8; 32])),
            ("lv", Value::from(1100u64)),
            ("rcv", bin(&[2u8; 32])),
            ("snd", bin(&[1u8; 32])),
            ("type", s("pay")),
        ];
        p.extend(extra);
        map(p)
    }
    fn stxn(top_extra: Vec<(&str, Value)>, txn_extra: Vec<(&str, Value)>) -> Value {
        let mut p = vec![("sig", bin(&[7u8; 64])), ("txn", txn(txn_extra))];
        p.extend(top_extra);
        map(p)
    }
    fn request(
        stxns: Vec<Value>,
        group_extra: Vec<(&str, Value)>,
        top_extra: Vec<(&str, Value)>,
    ) -> Vec<u8> {
        let mut g = vec![("txns", Value::Array(stxns))];
        g.extend(group_extra);
        let mut p = vec![("txn-groups", Value::Array(vec![map(g)]))];
        p.extend(top_extra);
        let mut out = Vec::new();
        rmpv::encode::write_value(&mut out, &map(p)).unwrap();
        out
    }

    #[test]
    fn a_clean_request_is_accepted() {
        let ok = request(vec![stxn(vec![], vec![])], vec![], vec![]);
        assert_eq!(rejection(&ok), None);
    }

    #[test]
    fn every_known_request_key_is_accepted() {
        let top = vec![
            ("round", Value::from(5u64)),
            ("allow-empty-signatures", Value::Boolean(true)),
            ("allow-more-logging", Value::Boolean(true)),
            ("allow-unnamed-resources", Value::Boolean(true)),
            ("extra-opcode-budget", Value::from(700u64)),
            ("fix-signers", Value::Boolean(true)),
            (
                "exec-trace-config",
                map(vec![
                    ("enable", Value::Boolean(true)),
                    ("stack-change", Value::Boolean(true)),
                    ("scratch-change", Value::Boolean(true)),
                    ("state-change", Value::Boolean(true)),
                ]),
            ),
        ];
        let ok = request(vec![stxn(vec![], vec![])], vec![], top);
        assert_eq!(rejection(&ok), None);
    }

    /// Each body below is rejected by a live go-algorand v5.0.5-stable node with
    /// exactly `GO_MSGPACK_REJECTION`.
    #[test]
    fn unknown_keys_at_every_level_get_gos_fixed_text() {
        let z = || ("zzz", Value::from(1u64));
        let bodies = [
            (
                "request",
                request(vec![stxn(vec![], vec![])], vec![], vec![z()]),
            ),
            (
                "group",
                request(vec![stxn(vec![], vec![])], vec![z()], vec![]),
            ),
            (
                "signed txn",
                request(vec![stxn(vec![z()], vec![])], vec![], vec![]),
            ),
            (
                "txn",
                request(vec![stxn(vec![], vec![z()])], vec![], vec![]),
            ),
            (
                "hgi",
                request(
                    vec![stxn(vec![("hgi", Value::Boolean(true))], vec![])],
                    vec![],
                    vec![],
                ),
            ),
            (
                "trace config",
                request(
                    vec![stxn(vec![], vec![])],
                    vec![],
                    vec![("exec-trace-config", map(vec![z()]))],
                ),
            ),
        ];
        for (name, body) in bodies {
            assert_eq!(rejection(&body), Some(GO_MSGPACK_REJECTION), "{name}");
        }
    }

    #[test]
    fn json_text_and_garbage_are_left_to_the_existing_handling() {
        assert_eq!(rejection(br#"{"txn-groups":[],"zzz":1}"#), None);
        assert_eq!(rejection(b""), None);
        assert_eq!(rejection(&[0xc1, 0xff]), None);
        // go-codec decodes a struct from an array of its fields in order
        // (issue #2477): `[1]` is a `txn-groups` of 1, which fails
        assert_eq!(rejection(&[0x91, 0x01]), Some(GO_MSGPACK_REJECTION));
        assert!(decode(&[0x91, 0x90]).is_some_and(|d| d.request.txn_groups.is_empty()));
        assert!(decode(&[0xc0]).is_some());
    }

    #[test]
    fn decode_keeps_binary_transactions_and_request_fields() {
        let st = stxn(vec![], vec![]);
        let body = request(
            vec![st.clone(), st.clone()],
            vec![],
            vec![
                ("round", Value::from(77u64)),
                ("allow-empty-signatures", Value::Boolean(true)),
            ],
        );
        let d = decode(&body).expect("decodes");
        assert_eq!(d.request.round, Some(77));
        assert_eq!(d.request.allow_empty_signatures, Some(true));
        assert_eq!(d.request.txn_groups.len(), 1);
        assert_eq!(d.request.txn_groups[0].txns.len(), 2);
        assert_eq!(d.raw_txns.len(), 1);
        assert_eq!(d.raw_txns[0].len(), 2);
        // the transaction bytes are the original msgpack, binary fields intact
        let mut want = Vec::new();
        rmpv::encode::write_value(&mut want, &st).unwrap();
        assert_eq!(d.raw_txns[0][0], want);
        let back: SignedTransaction =
            rmp_serde::from_slice(&d.raw_txns[0][0]).expect("typed decode");
        assert_eq!(back.txn.txn_type, "pay");
        assert_eq!(back.sig, [7u8; 64]);
    }

    #[test]
    fn decode_is_none_for_json_text_and_non_maps() {
        assert!(decode(br#"{"txn-groups":[]}"#).is_none());
        assert!(decode(b"").is_none());
        assert!(decode(&[0x91, 0x01]).is_none());
    }

    /// go's strict msgpack decode also fails on a wrongly typed field or a
    /// malformed group, and the JSON fallback then gives the same fixed text.
    #[test]
    fn wrongly_typed_fields_and_malformed_groups_are_rejected_too() {
        let st = stxn(vec![], vec![]);
        let bad_round = request(vec![st.clone()], vec![], vec![("round", s("seven"))]);
        assert_eq!(rejection(&bad_round), Some(GO_MSGPACK_REJECTION));
        let neg_budget = request(
            vec![st.clone()],
            vec![],
            vec![("extra-opcode-budget", Value::from(-5i64))],
        );
        assert_eq!(
            rejection(&neg_budget),
            None,
            "a signed int is a valid Go int"
        );
        let mut out = Vec::new();
        let not_a_map_group = map(vec![("txn-groups", Value::Array(vec![Value::from(5u64)]))]);
        rmpv::encode::write_value(&mut out, &not_a_map_group).unwrap();
        assert_eq!(rejection(&out), Some(GO_MSGPACK_REJECTION));
        // a `nil` group is a zero one (issue #2494, `msgpack_shape_07`)
        let mut out = Vec::new();
        let nil_group = map(vec![("txn-groups", Value::Array(vec![Value::Nil]))]);
        rmpv::encode::write_value(&mut out, &nil_group).unwrap();
        assert!(decode(&out).is_some_and(|d| d.request.txn_groups[0].txns.is_empty()));
    }

    fn encode(v: &Value) -> Vec<u8> {
        let mut out = Vec::new();
        rmpv::encode::write_value(&mut out, v).unwrap();
        out
    }

    /// go-codec decodes a struct from an array of its fields and a slice from
    /// a map of its elements in turn, at every level (issue #2494): each body
    /// decodes to the same transactions as its map form.
    #[test]
    fn struct_from_array_and_slice_from_map_decode_like_their_map_form() {
        let st = stxn(vec![], vec![]);
        let Value::Map(st_pairs) = &st else {
            unreachable!()
        };
        let field = |k: &str| {
            st_pairs
                .iter()
                .find(|(x, _)| x.as_str() == Some(k))
                .unwrap()
                .1
                .clone()
        };
        // SignedTxn fields in go-codec's order: sig, msig, lsig, pqsig, txn
        let st_array = Value::Array(vec![
            field("sig"),
            Value::Nil,
            Value::Nil,
            Value::Nil,
            field("txn"),
        ]);
        let want = decode(&request(vec![st.clone(), st.clone()], vec![], vec![])).unwrap();
        for body in [
            // the group as an array, the signed transaction as an array
            map(vec![(
                "txn-groups",
                Value::Array(vec![Value::Array(vec![Value::Array(vec![
                    st.clone(),
                    st_array.clone(),
                ])])]),
            )]),
            // the request as an array, `txns` as a map
            Value::Array(vec![Value::Array(vec![map(vec![(
                "txns",
                Value::Map(vec![(st.clone(), st_array.clone())]),
            )])])]),
            // a struct key sent as a `bin`
            Value::Map(vec![(
                bin(b"txn-groups"),
                Value::Array(vec![map(vec![(
                    "txns",
                    Value::Array(vec![st.clone(), st]),
                )])]),
            )]),
        ] {
            let got = decode(&encode(&body)).expect("decodes");
            let typed = |d: &DecodedMsgpackRequest| -> Vec<SignedTransaction> {
                d.raw_txns[0]
                    .iter()
                    .map(|b| decode_signed_txn(b).unwrap())
                    .collect()
            };
            assert_eq!(typed(&got), typed(&want), "{body}");
        }
        // more elements than fields, a key no field has, a non-string key
        for body in [
            map(vec![(
                "txn-groups",
                Value::Array(vec![Value::Array(vec![Value::Array(vec![]), Value::Nil])]),
            )]),
            Value::Map(vec![(bin(b"txn-groupz"), Value::Array(vec![]))]),
            Value::Map(vec![(Value::from(1u64), Value::Array(vec![]))]),
            Value::Map(vec![(s(""), Value::Array(vec![]))]),
        ] {
            assert_eq!(
                rejection(&encode(&body)),
                Some(GO_MSGPACK_REJECTION),
                "{body}"
            );
        }
    }

    /// A repeated position in a state proof's `Reveals`: go's generated decoder
    /// (`crypto/stateproof/msgp_gen.go`, `StateProof.UnmarshalMsg`) decodes each
    /// entry into a new `Reveal` and the last one stays.
    #[test]
    fn a_repeated_reveal_position_keeps_the_last() {
        let reveal = |l: u64| map(vec![("s", map(vec![("l", Value::from(l))]))]);
        let reveals = Value::Map(vec![(5.into(), reveal(7)), (5.into(), reveal(9))]);
        let body = request(
            vec![stxn(vec![], vec![("sp", map(vec![("r", reveals)]))])],
            vec![],
            vec![],
        );
        let raw = decode(&body).unwrap().raw_txns;
        let txn = decode_signed_txn(&raw[0][0]).unwrap().txn;
        let reveals = txn.state_proof.unwrap().reveals.unwrap();
        assert_eq!(reveals.len(), 1);
        assert_eq!(reveals[&5].sig_slot.as_ref().unwrap().l, 9);
    }

    /// go-codec decodes the reserved 0xc1 into no type; after the first value
    /// it is never read (issue #2494, `msgpack_c1_*`).
    #[test]
    fn a_nested_reserved_byte_is_rejected_but_trailing_bytes_are_not_read() {
        let ok = request(vec![stxn(vec![], vec![])], vec![], vec![]);
        assert!(!first_value_has_reserved_byte(&ok));
        assert!(decode(&[ok.as_slice(), &[0xc1, 0xc1]].concat()).is_some());
        // 0xc1 inside a bin or str payload is data
        assert!(!first_value_has_reserved_byte(&encode(&bin(&[0xc1; 40]))));
        assert!(!first_value_has_reserved_byte(&encode(&Value::String(
            String::from_utf8(vec![b'a'; 300]).unwrap().into()
        ))));
        let c1_round = [
            &[0x82][..],
            &encode(&s("txn-groups")),
            &[0x90],
            &encode(&s("round")),
            &[0xc1],
        ]
        .concat();
        assert!(first_value_has_reserved_byte(&c1_round));
        assert_eq!(rejection(&c1_round), Some(GO_MSGPACK_REJECTION));
        // a 0xc1 replacing any single-byte value of a real body is found
        let target = encode(&Value::from(1000u64));
        let at = ok.windows(target.len()).position(|w| w == target).unwrap();
        let mut bad = ok.clone();
        bad.splice(at..at + target.len(), [0xc1]);
        assert!(first_value_has_reserved_byte(&bad));
        assert_eq!(rejection(&bad), Some(GO_MSGPACK_REJECTION));
    }

    /// Every JSON body go-codec decodes (the go-recorded ones and every
    /// one-byte change of them) reaches the msgpack pipeline, so the handler's
    /// conversion failure is unreachable (issue #2494).
    #[test]
    fn every_body_go_decodes_reaches_the_msgpack_pipeline() {
        const FIXTURE: &str = include_str!("../tests/fixtures/simulate_request_texts.jsonl");
        let reaches = |body: &[u8]| -> bool {
            if !matches!(parse_msgpack_request(body), MsgpackSimulate::NotMsgpack) {
                return true;
            }
            let Ok(value) = go_json_decode_request(body) else {
                return true;
            };
            request_from_go_value(&value).is_some()
        };
        let mut checked = 0;
        for line in FIXTURE.lines() {
            let case: serde_json::Value = serde_json::from_str(line).unwrap();
            let body = hex::decode(case["body_hex"].as_str().unwrap()).unwrap();
            if body.len() > 400 {
                assert!(reaches(&body), "{}", case["name"]);
                continue;
            }
            // every byte offset, with one of the changes in turn
            for at in 0..=body.len() {
                let c = [
                    None,
                    Some(b'['),
                    Some(b'1'),
                    Some(b'"'),
                    Some(b'n'),
                    Some(0xff),
                ][at % 6];
                let mut b = body.clone();
                match (c, at < b.len()) {
                    (Some(c), true) => b[at] = c,
                    (None, true) => {
                        b.remove(at);
                    }
                    (_, false) => {}
                }
                assert!(
                    reaches(&b),
                    "{}: {}",
                    case["name"],
                    String::from_utf8_lossy(&b)
                );
                checked += 1;
            }
        }
        assert!(checked > 30_000, "{checked}");
    }

    #[test]
    fn raw_transactions_stay_aligned_with_the_groups_across_several_groups() {
        let g = |n: usize| map(vec![("txns", Value::Array(vec![stxn(vec![], vec![]); n]))]);
        let mut body = Vec::new();
        rmpv::encode::write_value(
            &mut body,
            &map(vec![("txn-groups", Value::Array(vec![g(1), g(3), g(2)]))]),
        )
        .unwrap();
        let d = decode(&body).expect("decodes");
        let counts: Vec<usize> = d.raw_txns.iter().map(Vec::len).collect();
        assert_eq!(counts, vec![1, 3, 2]);
        let model: Vec<usize> = d.request.txn_groups.iter().map(|g| g.txns.len()).collect();
        assert_eq!(model, counts);
    }

    /// go's JSON form of the same transaction `stxn()` builds in msgpack:
    /// addresses as checksummed base32, other bytes as base64, text as text.
    fn go_json_stxn_text() -> String {
        use base64::Engine;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        format!(
            r#"{{"sig":"{}","txn":{{"type":"pay","snd":"{}","rcv":"{}","amt":1000,"fee":1000,"fv":100,"lv":1100,"gh":"{}"}}}}"#,
            b64(&[7u8; 64]),
            crate::block_json::address_to_base32(&[1u8; 32]),
            crate::block_json::address_to_base32(&[2u8; 32]),
            b64(&[3u8; 32]),
        )
    }

    fn json_request(stxns: &[String], extra: &str) -> Vec<u8> {
        format!(
            r#"{{"txn-groups":[{{"txns":[{}]}}]{}}}"#,
            stxns.join(","),
            extra
        )
        .into_bytes()
    }

    fn decoded_json(body: &[u8]) -> DecodedMsgpackRequest {
        match parse_json_request(body) {
            JsonSimulate::Decoded(d) => d,
            JsonSimulate::UnknownField(u) => panic!("unknown field: {}", u.message()),
            JsonSimulate::NotGoForm => panic!("not go's JSON form"),
        }
    }

    fn unknown_of(text: &str) -> JsonUnknownField {
        match parse_json_request(text.as_bytes()) {
            JsonSimulate::UnknownField(u) => u,
            JsonSimulate::Decoded(_) => panic!("accepted: {text}"),
            JsonSimulate::NotGoForm => panic!("not go's JSON form: {text}"),
        }
    }

    /// Issue #1972: go's JSON form of a SignedTxn (base64 `sig`, address
    /// strings) decodes to exactly the transaction the msgpack form does.
    #[test]
    fn go_json_form_decodes_to_the_same_transaction_as_msgpack() {
        let from_json = decoded_json(&json_request(
            &[go_json_stxn_text()],
            r#","round":9,"allow-empty-signatures":true"#,
        ));
        let from_msgpack = decode(&request(vec![stxn(vec![], vec![])], vec![], vec![])).unwrap();

        let a: SignedTransaction = rmp_serde::from_slice(&from_json.raw_txns[0][0]).unwrap();
        let b: SignedTransaction = rmp_serde::from_slice(&from_msgpack.raw_txns[0][0]).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.sig, [7u8; 64]);
        assert_eq!(a.txn.sender.0, [1u8; 32]);
        assert_eq!(a.txn.receiver.0, [2u8; 32]);
        assert_eq!(a.txn.txn_type, "pay");
        assert_eq!(from_json.request.round, Some(9));
        assert_eq!(from_json.request.allow_empty_signatures, Some(true));
    }

    fn convert(text: &str, key: &str, parent: &str) -> Option<Value> {
        json_to_msgpack(&parse_ordered(text).unwrap(), key, parent)
    }

    #[test]
    fn json_text_keys_stay_text_and_other_strings_are_bytes() {
        assert_eq!(
            convert(r#""pay""#, "type", ""),
            Some(Value::String("pay".into()))
        );
        assert_eq!(
            convert(r#""My Asset""#, "an", ""),
            Some(Value::String("My Asset".into()))
        );
        assert_eq!(
            convert(r#""AQID""#, "note", ""),
            Some(Value::Binary(vec![1, 2, 3]))
        );
        // asset-params letters are addresses only under `apar`
        let addr = format!("\"{}\"", crate::block_json::address_to_base32(&[9u8; 32]));
        assert_eq!(
            convert(&addr, "m", "apar"),
            Some(Value::Binary(vec![9u8; 32]))
        );
        assert_eq!(
            convert(r#""AQID""#, "m", ""),
            Some(Value::Binary(vec![1, 2, 3]))
        );
    }

    /// The decoder shares `block_json`'s key tables with the encoder: every
    /// address key renders (via `address_to_base32`) to a string that converts
    /// back to the same 32 bytes, the asset-params letters only under `apar`.
    #[test]
    fn address_keys_round_trip_through_block_json_rendering() {
        let bytes = [0x5Au8; 32];
        let text = format!("\"{}\"", crate::block_json::address_to_base32(&bytes));
        for key in crate::block_json::ADDRESS_KEYS {
            assert_eq!(
                convert(&text, key, ""),
                Some(Value::Binary(bytes.to_vec())),
                "{key}"
            );
        }
        for key in crate::block_json::APAR_ADDRESS_KEYS {
            assert_eq!(
                convert(&text, key, "apar"),
                Some(Value::Binary(bytes.to_vec())),
                "{key} under apar"
            );
            // elsewhere the same letter is plain base64 bytes: a base32
            // address string is not base64 of the same bytes
            assert_ne!(
                convert(&text, key, ""),
                Some(Value::Binary(bytes.to_vec())),
                "{key} outside apar"
            );
        }
    }

    #[test]
    fn json_that_is_not_go_form_is_not_go_form() {
        let not_go =
            |text: &str| matches!(parse_json_request(text.as_bytes()), JsonSimulate::NotGoForm);
        // an address with a bad checksum, bytes that are not base64, a float
        let bad_addr = "A".repeat(58);
        assert!(not_go(&format!(
            r#"{{"txn-groups":[{{"txns":[{{"txn":{{"snd":"{bad_addr}"}}}}]}}]}}"#
        )));
        assert!(not_go(
            r#"{"txn-groups":[{"txns":[{"sig":"not base64!"}]}]}"#
        ));
        assert!(not_go(r#"{"txn-groups":[{"txns":[{"txn":{"amt":1.5}}]}]}"#));
        // bytes as an array of numbers is go-codec's too (issue #2477)
        assert!(!not_go(&format!(
            r#"{{"txn-groups":[{{"txns":[{{"sig":{:?}}}]}}]}}"#,
            vec![0u8; 64]
        )));
        assert!(not_go("[]"));
        assert!(not_go("not json"));
    }

    /// Positions captured from a real go-algorand v5.0.5-stable node
    /// (`curl -X POST -H 'Content-Type: application/json' --data-binary @body
    /// /v2/transactions/simulate`): go reports the first unknown key in stream
    /// order with the offset just after the colon that follows it.
    #[test]
    fn unknown_keys_get_gos_offset_and_text() {
        let samples: &[(&str, usize, &str)] = &[
            (
                r#"{"txn-groups":[{"txns":[{"txn":{"type":"pay"},"z":1}]}]}"#,
                50,
                "z",
            ),
            (
                r#"{"txn-groups":[{"txns":[{"txn":{"type":"pay"},"zzz":1}]}]}"#,
                52,
                "zzz",
            ),
            (
                r#"{"txn-groups":[{"txns":[{"txn":{"type":"pay"},"zzzzzzzz":1}]}]}"#,
                57,
                "zzzzzzzz",
            ),
            (
                r#"{"txn-groups":[{"txns":[{"txn":{"type":"pay"},"zzz":"hello"}]}]}"#,
                52,
                "zzz",
            ),
            (
                r#"{"txn-groups":[{"txns":[{"txn":{"type":"pay"},"zzz":1234567890}]}]}"#,
                52,
                "zzz",
            ),
            (
                r#"{ "txn-groups" : [ { "txns" : [ { "txn" : { "type" : "pay" } , "zzz" : 1 } ] } ] }"#,
                70,
                "zzz",
            ),
            (
                r#"{"txn-groups":[{"txns":[{"zzz":1,"txn":{"type":"pay"}}]}]}"#,
                31,
                "zzz",
            ),
            (
                r#"{"zzz":1,"txn-groups":[{"txns":[{"txn":{"type":"pay"}}]}]}"#,
                7,
                "zzz",
            ),
            (
                r#"{"txn-groups":[{"zzz":1,"txns":[{"txn":{"type":"pay"}}]}]}"#,
                22,
                "zzz",
            ),
            (
                r#"{"txn-groups":[{"txns":[{"txn":{"type":"pay"}}]}],"zzz":1}"#,
                56,
                "zzz",
            ),
            (
                r#"{"txn-groups":[{"txns":[{"txn":{"type":"pay"},"lsig":{"l":"BoEB","zzz":1}}]}]}"#,
                71,
                "zzz",
            ),
            (
                r#"{"txn-groups":[{"txns":[{"txn":{"type":"pay"},"msig":{"subsig":[{"pk":"AAAA","zzz":1}],"thr":1,"v":1}}]}]}"#,
                83,
                "zzz",
            ),
            (
                r#"{"txn-groups":[{"txns":[{"txn":{"type":"pay"},"pqsig":{"sch":"ZjE=","zzz":1}}]}]}"#,
                74,
                "zzz",
            ),
            (
                r#"{"txn-groups":[{"txns":[{"hgi":true,"txn":{"type":"pay"}}]}]}"#,
                31,
                "hgi",
            ),
            (
                r#"{"txn-groups":[{"txns":[{"txn":{"type":"pay"}}]}],"exec-trace-config":{"zzz":true}}"#,
                77,
                "zzz",
            ),
            (
                r#"{"txn-groups":[{"txns":[{"txn":{"type":"acfg","apar":{"zzz":1}}}]}]}"#,
                60,
                "zzz",
            ),
            // the first unknown key in stream order, not the last
            (
                r#"{"txn-groups":[{"txns":[{"txn":{"type":"pay","aaa":1,"bbb":2}}]}],"ccc":3}"#,
                51,
                "aaa",
            ),
            (
                r#"{"txn-groups":[{"txns":[{"txn":{"type":"pay"}},{"txn":{"type":"pay"},"zzz":1}]}]}"#,
                75,
                "zzz",
            ),
            // the key is reported with its escapes decoded
            (
                r#"{"txn-groups":[{"txns":[{"txn":{"type":"pay"},"zAz":1}]}]}"#,
                52,
                "zAz",
            ),
            // python's json.dumps spacing
            (
                r#"{"txn-groups": [{"txns": [{"txn": {"type": "pay"}, "zzz": 1}]}]}"#,
                57,
                "zzz",
            ),
            (
                r#"{"txn-groups": [{"txns": [{"txn": {"type": "pay", "zzz": 1}}]}]}"#,
                56,
                "zzz",
            ),
        ];
        for (text, pos, key) in samples {
            let u = unknown_of(text);
            assert_eq!((u.pos, u.key.as_str()), (*pos, *key), "{text}");
            assert_eq!(
                u.message(),
                format!(
                    "failed to decode object: json decode error [pos {pos}]: no matching struct field found when decoding stream map with key {key}"
                )
            );
        }
    }

    #[test]
    fn a_clean_go_form_body_has_no_unknown_field() {
        let body = json_request(&[go_json_stxn_text()], "");
        assert!(matches!(
            parse_json_request(&body),
            JsonSimulate::Decoded(_)
        ));
        // a missing sender is not an unknown field, and go-codec enforces no
        // required field: go decodes the body (issue #2477)
        assert!(matches!(
            parse_json_request(br#"{"txn-groups":[{"txns":[{"txn":{"type":"pay"}}]}]}"#),
            JsonSimulate::Decoded(_)
        ));
    }

    #[test]
    fn a_nested_unknown_key_deep_in_the_transaction_is_found() {
        let boxes = Value::Array(vec![map(vec![("zzz", Value::from(1u64))])]);
        let body = request(vec![stxn(vec![], vec![("apbx", boxes)])], vec![], vec![]);
        assert_eq!(rejection(&body), Some(GO_MSGPACK_REJECTION));
    }

    /// What go-codec accepts beyond go's own JSON form goes through the
    /// msgpack pipeline (issue #2477): each of these decodes in go.
    #[test]
    fn go_codec_leniency_reaches_the_msgpack_pipeline() {
        for body in [
            r#"{"txn-groups":[{"txns":[{"sig":"AAAA"}]}]}"#,
            r#"{"txn-groups":[{"txns":[{"txn":{"fee":"12"}}]}]}"#,
            r#"{"txn-groups":[{"txns":[{"txn":{"type":5}}]}]}"#,
            r#"{"txn-groups":[{"txns":[[]]}]}"#,
            r#"{"txn-groups":[{"txns":[null]}]}"#,
            r#"{"txn-groups":[{"txns":[{}]}]}xyz"#,
        ] {
            let value = go_json_decode_request(body.as_bytes())
                .unwrap_or_else(|e| panic!("{body}: {}", String::from_utf8_lossy(&e)));
            let decoded = request_from_go_value(&value);
            assert!(decoded.is_some(), "{body}: {value}");
        }
    }
}
