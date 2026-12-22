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

//! Zero-allocation serde helpers for fixed-size byte arrays.
//!
//! These modules serialize fixed-size byte arrays as msgpack `bin` (same as
//! `serde_bytes::ByteBuf`) but deserialize directly into stack-allocated arrays
//! via a custom Visitor, avoiding the intermediate `Vec<u8>` heap allocation.

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serializer};
use std::fmt;

// ── Visitor ──────────────────────────────────────────────────────

struct ByteArray<const N: usize>([u8; N]);

impl<'de, const N: usize> Deserialize<'de> for ByteArray<N> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_bytes(ByteArrayVisitor::<N>).map(Self)
    }
}

struct ByteArrayVisitor<const N: usize>;

impl<'de, const N: usize> Visitor<'de> for ByteArrayVisitor<N> {
    type Value = [u8; N];

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{N} bytes")
    }

    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<[u8; N], E> {
        v.try_into()
            .map_err(|_| E::custom(format!("expected {N} bytes, got {}", v.len())))
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<[u8; N], A::Error> {
        let mut arr = [0u8; N];
        for (i, byte) in arr.iter_mut().enumerate() {
            *byte = seq
                .next_element()?
                .ok_or_else(|| de::Error::invalid_length(i, &self))?;
        }
        Ok(arr)
    }
}

// ── Helper predicates (for skip_serializing_if) ──────────────────

/// Returns `true` when all 32 bytes are zero (the "empty" / omit-on-encode value).
pub fn is_zero_32(v: &[u8; 32]) -> bool {
    *v == [0u8; 32]
}

/// Returns `true` when all 64 bytes are zero.
pub fn is_zero_64(v: &[u8; 64]) -> bool {
    *v == [0u8; 64]
}

/// Returns `true` when the option is `None` or all bytes are zero.
pub fn is_none_or_zero_32(v: &Option<[u8; 32]>) -> bool {
    match v {
        None => true,
        Some(arr) => *arr == [0u8; 32],
    }
}

/// Returns `true` when the option is `None` or all bytes are zero.
pub fn is_none_or_zero_64(v: &Option<[u8; 64]>) -> bool {
    match v {
        None => true,
        Some(arr) => *arr == [0u8; 64],
    }
}

/// Default value helper for `[u8; 64]` fields (stable Rust lacks `Default` for arrays > 32).
pub fn zeros_64() -> [u8; 64] {
    [0u8; 64]
}

// ── serde_bytes_32: required [u8; 32] ────────────────────────────

/// Serde module for a required `[u8; 32]` field encoded as msgpack `bin`.
pub mod serde_bytes_32 {
    use super::*;

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v.as_slice())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        d.deserialize_bytes(ByteArrayVisitor)
    }
}

// ── serde_bytes_64: required [u8; 64] ────────────────────────────

/// Serde module for a required `[u8; 64]` field encoded as msgpack `bin`.
pub mod serde_bytes_64 {
    use super::*;

    pub fn serialize<S: Serializer>(v: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v.as_slice())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        d.deserialize_bytes(ByteArrayVisitor)
    }
}

// ── serde_bytes_32_opt: Option<[u8; 32]> ─────────────────────────

/// Serde module for an optional `[u8; 32]` field encoded as msgpack `bin`.
pub mod serde_bytes_32_opt {
    use super::*;

    pub fn serialize<S: Serializer>(v: &Option<[u8; 32]>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(arr) => s.serialize_bytes(arr.as_slice()),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 32]>, D::Error> {
        Ok(Option::<ByteArray<32>>::deserialize(d)?.map(|b| b.0))
    }
}

// ── serde_bytes_64_opt: Option<[u8; 64]> ─────────────────────────

/// Serde module for an optional `[u8; 64]` field encoded as msgpack `bin`.
pub mod serde_bytes_64_opt {
    use super::*;

    pub fn serialize<S: Serializer>(v: &Option<[u8; 64]>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(arr) => s.serialize_bytes(arr.as_slice()),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<[u8; 64]>, D::Error> {
        Ok(Option::<ByteArray<64>>::deserialize(d)?.map(|b| b.0))
    }
}

// ── serde_raw_str: Vec<u8> encoded as msgpack `str` (issue #1608) ────

/// Serde module for a `Vec<u8>` field that go-algorand encodes as a native
/// Go `string` (a `codec:"..."` tag on a `string`-typed field) but that is
/// NOT guaranteed to hold valid UTF-8 -- a Go `string` is an arbitrary byte
/// sequence, and fields like `basics.AssetParams.UnitName`/`AssetName`/`URL`
/// (`data/basics/userBalance.go`) are only length-bounded
/// (`MaxAssetUnitNameBytes`/`MaxAssetNameBytes`/`MaxAssetURLBytes`,
/// `config/consensus.go`), never content/encoding-validated. msgpack's own
/// "str" format marker carries no UTF-8 requirement either -- it is purely a
/// type tag the writer chooses; go-algorand's own msgp-generated codec never
/// validates on encode.
///
/// **Encode** (`serialize`): for a non-human-readable format (msgpack, the
/// only wire format this module's callers use for real protocol bytes) this
/// writes the msgpack "str" format for valid UTF-8 (byte-identical to go).
/// `serde::Serializer::serialize_str` only accepts `&str`, and a `&str` over
/// invalid UTF-8 is undefined behaviour (issue #2042), so bytes that are not
/// valid UTF-8 are written as a placeholder msgpack ext (tag
/// `RAW_STR_EXT_TAG`) and a thread-local flag is raised; edges that need
/// byte-exact `str` output call `algo_codec::to_vec_named_str_preserving`,
/// which rewrites the ext into a `str` (see [`rewrite_ext_to_str`]).
/// `deserialize` accepts the ext, so plain serde round trips are lossless.
/// The canonical encoders in `algo-codec` write the real `str` directly. For
/// a human-readable format (JSON, used by the REST API surface) this emits a
/// lossy UTF-8 string instead; REST callers that need the exact bytes should
/// use a `_b64`-suffixed sibling field, matching go's own
/// `UnitNameB64`/`AssetNameB64`/`URLB64` REST convention
/// (`daemon/algod/api/server/v2/account.go`).
///
/// **Decode** (`deserialize`): for msgpack, this is a *best-effort*
/// operation. `rmp_serde` 1.3.1's `Deserializer` validates UTF-8 for the
/// "str" marker family itself (`str::from_utf8` in `read_str_data`,
/// `rmp-serde-1.3.1/src/decode.rs`) *before* our `Visitor` is ever invoked
/// -- there is no way to intercept and recover the raw bytes of an
/// invalid-UTF-8 "str" payload through the generic `serde::Deserializer`
/// trait with this crate version. This is a library limitation, not
/// something this module works around. The consensus-critical, real wire
/// decode path for asset-config transactions
/// (`algo_types::AssetParams::decode_from_reader`, used by
/// `Transaction::decode_from_reader` for both block-sync payset decode and
/// the raw-msgpack `/v2/transactions` broadcast handler) does **not** go
/// through `rmp_serde`/this module at all -- it reads bytes directly via
/// `rmp_decode::read_bytes_vec`, which has no such limitation. This module's
/// `#[derive(Deserialize)]` support exists only for the handful of
/// non-consensus-critical auxiliary paths (e.g. round-tripping in tests, or
/// JSON, where invalid UTF-8 cannot occur at all since JSON text is always
/// valid Unicode) that still derive `Deserialize` on these structs.
pub mod serde_raw_str {
    use super::*;

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            return s.serialize_str(&String::from_utf8_lossy(v));
        }
        match std::str::from_utf8(v) {
            // Valid UTF-8 (every real-world value): msgpack `str`,
            // byte-identical to go.
            Ok(text) => s.serialize_str(text),
            // Not representable as a Rust `&str`; constructing one would be
            // UB (issue #2042). A generic serde `Serializer` cannot write a
            // msgpack `str` over such bytes, so emit a msgpack ext
            // (`_ExtStruct`, tag `RAW_STR_EXT_TAG`) carrying the raw bytes and
            // raise a thread-local flag. Byte-exact `str` edges
            // (`algo_codec::to_vec_named_str_preserving`) rewrite the ext
            // back into a `str`; `deserialize` below accepts the ext too.
            Err(_) => {
                RAW_STR_EXT_EMITTED.with(|f| f.set(true));
                s.serialize_newtype_struct(
                    "_ExtStruct",
                    &(RAW_STR_EXT_TAG, serde_bytes::Bytes::new(v)),
                )
            }
        }
    }

    /// Msgpack ext type used as an in-band placeholder for a non-UTF-8 `str`.
    pub const RAW_STR_EXT_TAG: i8 = 0x5a;

    thread_local! {
        static RAW_STR_EXT_EMITTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// Returns (and clears) whether this thread's `serialize` emitted a
    /// non-UTF-8 placeholder ext since the last call.
    pub fn take_ext_emitted() -> bool {
        RAW_STR_EXT_EMITTED.with(|f| f.replace(false))
    }

    /// Sets the flag to `v`, returning the previous value. Wrappers use this
    /// to save/restore around a nested serialization (nesting-safe).
    pub fn replace_ext_emitted(v: bool) -> bool {
        RAW_STR_EXT_EMITTED.with(|f| f.replace(v))
    }

    thread_local! {
        static EXT_ACCEPTED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }

    /// Run `f` with `deserialize` accepting the placeholder ext. Only for
    /// decoding bytes this process itself wrote via plain serde (local crash
    /// persistence). Untrusted ingress uses the hand decoders
    /// (`decode_from_reader` / `read_str_bytes`), which reject an ext, and
    /// any serde decode outside this scope rejects it too.
    pub fn with_ext_accepted<R>(f: impl FnOnce() -> R) -> R {
        struct Guard;
        impl Drop for Guard {
            fn drop(&mut self) {
                EXT_ACCEPTED.with(|c| c.set(c.get() - 1));
            }
        }
        EXT_ACCEPTED.with(|c| c.set(c.get() + 1));
        let _g = Guard;
        f()
    }

    /// Rewrite every `RAW_STR_EXT_TAG` ext in msgpack `bytes` into a msgpack
    /// `str` holding the same raw bytes (what go writes).
    pub fn rewrite_ext_to_str(bytes: &[u8]) -> Result<Vec<u8>, String> {
        // `rmpv::encode::write_value` writes a non-UTF-8 string as `bin`, so
        // strings, and what may hold one, are written here. The lengths were
        // read from msgpack: they fit its u32.
        fn put(
            out: &mut Vec<u8>,
            v: &rmpv::Value,
        ) -> Result<(), rmp::encode::ValueWriteError<std::io::Error>> {
            use rmpv::Value;
            let mut put_str = |b: &[u8]| {
                rmp::encode::write_str_len(out, b.len() as u32)?;
                out.extend_from_slice(b);
                Ok(())
            };
            match v {
                Value::String(s) => put_str(s.as_bytes()),
                Value::Ext(t, data) if *t == RAW_STR_EXT_TAG => put_str(data),
                Value::Array(a) => {
                    rmp::encode::write_array_len(out, a.len() as u32)?;
                    a.iter().try_for_each(|x| put(out, x))
                }
                Value::Map(m) => {
                    rmp::encode::write_map_len(out, m.len() as u32)?;
                    m.iter().try_for_each(|(k, x)| {
                        put(out, k)?;
                        put(out, x)
                    })
                }
                other => rmpv::encode::write_value(out, other),
            }
        }
        let v = rmpv::decode::read_value(&mut &bytes[..]).map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(bytes.len());
        put(&mut out, &v).map_err(|e| e.to_string())?;
        Ok(out)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        struct RawStrVisitor;

        impl<'de> Visitor<'de> for RawStrVisitor {
            type Value = Vec<u8>;

            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a string or raw bytes")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Vec<u8>, E> {
                Ok(v.as_bytes().to_vec())
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Vec<u8>, E> {
                Ok(v.to_vec())
            }

            // rmp_serde surfaces a msgpack ext as a newtype struct holding
            // `(i8 tag, bytes)`; accept our own non-UTF-8 placeholder.
            fn visit_newtype_struct<D2: Deserializer<'de>>(
                self,
                d: D2,
            ) -> Result<Vec<u8>, D2::Error> {
                if EXT_ACCEPTED.with(|c| c.get()) == 0 {
                    return Err(de::Error::custom(
                        "msgpack ext (0x5a) is not valid in a string field",
                    ));
                }
                struct ExtVisitor;
                impl<'de> Visitor<'de> for ExtVisitor {
                    type Value = Vec<u8>;
                    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                        f.write_str("a raw-str ext (tag, bytes)")
                    }
                    fn visit_seq<A: de::SeqAccess<'de>>(
                        self,
                        mut seq: A,
                    ) -> Result<Vec<u8>, A::Error> {
                        let tag: i8 = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(0, &self))?;
                        if tag != RAW_STR_EXT_TAG {
                            return Err(de::Error::custom("unexpected msgpack ext type"));
                        }
                        let data: serde_bytes::ByteBuf = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(1, &self))?;
                        Ok(data.into_vec())
                    }
                }
                d.deserialize_tuple(2, ExtVisitor)
            }
        }

        d.deserialize_any(RawStrVisitor)
    }

    /// `skip_serializing_if` helper: matches Go's `omitempty` for a
    /// zero-length string/byte field.
    pub fn is_empty(v: &[u8]) -> bool {
        v.is_empty()
    }
}

#[cfg(test)]
mod serde_raw_str_tests {
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize, Debug, PartialEq)]
    struct W {
        #[serde(with = "super::serde_raw_str")]
        un: Vec<u8>,
    }

    fn rmp(v: &[u8]) -> Vec<u8> {
        rmp_serde::to_vec_named(&W { un: v.to_vec() }).unwrap()
    }

    // Issue #2042: no `&str` over invalid UTF-8 may ever be built.
    #[test]
    fn valid_utf8_msgpack_is_str_byte_identical() {
        #[derive(Serialize)]
        struct S {
            un: String,
        }
        let expected = rmp_serde::to_vec_named(&S { un: "USDC".into() }).unwrap();
        assert_eq!(rmp(b"USDC"), expected);
    }

    #[test]
    fn non_utf8_msgpack_roundtrips_without_ub() {
        let bytes = rmp(&[0xff, 0xfe]);
        // Placeholder ext (fixext 2 = 0xd5, tag 0x5a), never `str`/`bin`.
        assert!(bytes.windows(2).any(|w| w == [0xd5, 0x5a]), "{bytes:x?}");
        assert!(super::serde_raw_str::take_ext_emitted());
        // Untrusted-style serde decode (no scope) rejects the ext.
        assert!(rmp_serde::from_slice::<W>(&bytes).is_err());
        let back: W =
            super::serde_raw_str::with_ext_accepted(|| rmp_serde::from_slice(&bytes)).unwrap();
        assert_eq!(back.un, vec![0xff, 0xfe]);
        // Scope is released afterwards, even on the success path.
        assert!(rmp_serde::from_slice::<W>(&bytes).is_err());
    }

    #[test]
    fn flag_save_restore_is_nesting_safe() {
        use super::serde_raw_str::{replace_ext_emitted, take_ext_emitted};
        take_ext_emitted();
        let _ = rmp(&[0xff]); // direct serde leaks the flag
        assert!(replace_ext_emitted(false), "leaked flag set");
        // Nested save/restore: outer value survives an inner scope.
        let outer = replace_ext_emitted(true);
        let inner_prev = replace_ext_emitted(false);
        assert!(inner_prev);
        assert!(!replace_ext_emitted(inner_prev));
        assert!(take_ext_emitted());
        assert!(!outer);
    }

    #[test]
    fn rewrite_ext_to_str_emits_exact_str_bytes() {
        let bytes = rmp(&[0xff, 0xfe]);
        let fixed = super::serde_raw_str::rewrite_ext_to_str(&bytes).unwrap();
        let valid = rmp(b"ab");
        let mut expected = valid.clone();
        let pos = expected.windows(2).position(|w| w == b"ab").unwrap();
        expected[pos] = 0xff;
        expected[pos + 1] = 0xfe;
        assert_eq!(fixed, expected);
    }

    /// Every kind of value around a placeholder is written back as it was.
    #[test]
    fn rewrite_ext_to_str_keeps_the_other_values() {
        use rmpv::Value;
        let doc = |name: Value| {
            let doc = Value::Array(vec![
                Value::Nil,
                Value::from(true),
                Value::from(-7),
                Value::from(u64::MAX),
                Value::from(1.5f64),
                Value::Binary(vec![0xff; 300]),
                Value::from("text"),
                Value::Ext(7, vec![1, 2]),
                Value::Map(vec![(Value::from("un"), name)]),
            ]);
            let mut out = Vec::new();
            rmpv::encode::write_value(&mut out, &doc).unwrap();
            out
        };
        let raw = Value::Ext(super::serde_raw_str::RAW_STR_EXT_TAG, b"ab".to_vec());
        assert_eq!(
            super::serde_raw_str::rewrite_ext_to_str(&doc(raw)).unwrap(),
            doc(Value::from("ab"))
        );
        assert!(super::serde_raw_str::rewrite_ext_to_str(&[0x91]).is_err());
    }

    #[test]
    fn deserialize_reads_str_bin_and_only_its_own_ext() {
        let read = |value: &[u8]| {
            let body = [&[0x81, 0xa2, b'u', b'n'], value].concat();
            super::serde_raw_str::with_ext_accepted(|| rmp_serde::from_slice::<W>(&body))
                .map(|w| w.un)
                .map_err(|e| e.to_string())
        };
        assert_eq!(read(&[0xa1, b'x']).unwrap(), b"x");
        assert_eq!(read(&[0xc4, 1, 0xff]).unwrap(), [0xff]);
        assert_eq!(read(&[0xd4, 0x5a, 0xff]).unwrap(), [0xff]);
        assert!(read(&[0xd4, 0x5b, 0xff]).unwrap_err().contains("ext type"));
        assert!(read(&[0x07]).unwrap_err().contains("a string or raw bytes"));
    }

    #[test]
    fn fixed_arrays_need_their_exact_length() {
        #[derive(Serialize, Deserialize, Debug, PartialEq)]
        struct A {
            #[serde(with = "super::serde_bytes_32")]
            a: [u8; 32],
            #[serde(with = "super::serde_bytes_64_opt")]
            b: Option<[u8; 64]>,
        }
        for b in [None, Some([2; 64])] {
            let v = A { a: [1; 32], b };
            let bytes = rmp_serde::to_vec_named(&v).unwrap();
            assert_eq!(rmp_serde::from_slice::<A>(&bytes).unwrap(), v);
            // JSON has no byte strings: an array of numbers
            let json = serde_json::to_vec(&v).unwrap();
            assert_eq!(serde_json::from_slice::<A>(&json).unwrap(), v);
        }
        let err = |json: &str| serde_json::from_str::<A>(json).unwrap_err().to_string();
        assert!(err(r#"{"a":[1,2],"b":null}"#).contains("expected 32 bytes"));
        assert!(err(r#"{"a":"xy","b":null}"#).contains("expected 32 bytes, got 2"));
        assert!(err(r#"{"a":7,"b":null}"#).contains("32 bytes"));
    }

    #[test]
    fn asset_params_non_utf8_roundtrip() {
        let p = crate::AssetParams {
            unit_name: vec![0xff, 0xfe],
            asset_name: b"ok".to_vec(),
            url: vec![0x80],
            ..Default::default()
        };
        let bytes = rmp_serde::to_vec_named(&p).unwrap();
        let back: crate::AssetParams =
            super::serde_raw_str::with_ext_accepted(|| rmp_serde::from_slice(&bytes)).unwrap();
        assert_eq!(back, p);
    }

    #[test]
    fn json_is_defined_for_valid_and_invalid_utf8() {
        let j = serde_json::to_string(&W {
            un: b"abc".to_vec(),
        })
        .unwrap();
        assert_eq!(j, r#"{"un":"abc"}"#);
        let j = serde_json::to_string(&W {
            un: vec![0xff, 0xfe],
        })
        .unwrap();
        assert_eq!(j, "{\"un\":\"\u{fffd}\u{fffd}\"}");
    }
}
