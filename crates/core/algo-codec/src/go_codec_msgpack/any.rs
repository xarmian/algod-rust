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

//! go-codec's msgpack decode into an `interface{}` (`kInterface`,
//! `DecodeNaked`, the fast paths of `map[interface{}]interface{}` and
//! `[]interface{}`) with the handle of go's `protocol/transcode`
//! (`RawToString`): the first value under a key gets the type the msgpack
//! has, a repeated key decodes into the value already there, of that type.

use super::{infer_len, Decoder, GoSlice, Res, CT_STR, VT_BYTES, VT_STRING};

/// What an `interface{}` holds.
#[derive(Clone, Debug, PartialEq)]
pub enum Any {
    Nil,
    Bool(bool),
    Uint(u64),
    /// `int64`: a fixnum, or one of msgpack's signed integers.
    Int(i64),
    Float(f64),
    /// A msgpack string, possibly not UTF-8.
    Str(Vec<u8>),
    Bin(GoSlice<u8>),
    /// A msgpack timestamp, in nanoseconds since the Unix epoch, UTC.
    Time(i128),
    /// Any other extension value (`codec.RawExt`); go-codec's JSON handle
    /// prints none of it.
    Ext,
    Arr(GoSlice<Any>),
    Map(Vec<(Any, Any)>),
}

const NANOS_PER_SEC: i128 = 1_000_000_000;

/// The size of an `interface{}`.
const UNIT: usize = 16;

impl Any {
    /// go's `==` on two hashable `interface{}` map keys.
    pub fn key_eq(&self, other: &Any) -> bool {
        !matches!(self, Any::Bin(_) | Any::Ext | Any::Arr(_) | Any::Map(_)) && self == other
    }

    /// The go type of a value that cannot be a map key.
    fn unhashable(&self) -> Option<&'static str> {
        match self {
            Any::Arr(_) => Some("[]interface {}"),
            Any::Map(_) => Some("map[interface {}]interface {}"),
            Any::Ext => Some("codec.RawExt"),
            _ => None,
        }
    }
}

/// The capacity go's `append` gives a full `[]interface{}` of `cap` elements,
/// more than the 32 KiB it has size classes for.
fn append_cap(cap: usize) -> usize {
    const PER_PAGE: usize = 8192 / UNIT;
    (cap + (cap + 3 * 256) / 4).next_multiple_of(PER_PAGE)
}

fn slice<T>(backing: Vec<T>, len: usize) -> GoSlice<T> {
    GoSlice {
        nil: false,
        len,
        backing,
    }
}

impl<'a> Decoder<'a> {
    /// A decoder of `transcode.Transcode`'s handle.
    pub fn transcoder(src: &'a [u8]) -> Self {
        Self {
            raw_to_string: true,
            ..Self::new(src)
        }
    }

    /// `var a any; dec.Decode(&a)`.
    pub fn decode_any(&mut self) -> Res<Any> {
        self.nil_or_naked()
    }

    fn nil_or_naked(&mut self) -> Res<Any> {
        if self.try_decode_as_nil()? {
            return Ok(Any::Nil);
        }
        self.naked()
    }

    /// `kInterfaceNaked` of a value that is not nil.
    fn naked(&mut self) -> Res<Any> {
        self.ensure_bd()?;
        let bd = self.bd;
        let v = match bd {
            0xc2 => Any::Bool(false),
            0xc3 => Any::Bool(true),
            0xca | 0xcb => return self.decode_f64().map(Any::Float),
            0xcc..=0xcf => return self.decode_u64().map(Any::Uint),
            0x00..=0x7f | 0xe0..=0xff | 0xd0..=0xd3 => return self.decode_i64().map(Any::Int),
            0xa0..=0xbf | 0xd9..=0xdb => return self.decode_bytes().map(Any::Str),
            0xc4..=0xc6 => {
                let b = self.decode_bytes()?;
                let len = b.len();
                return Ok(Any::Bin(slice(b, len)));
            }
            0x90..=0x9f | 0xdc | 0xdd => return self.new_slice(),
            0x80..=0x8f | 0xde | 0xdf => {
                let mut entries = Vec::new();
                self.map_into(&mut entries)?;
                return Ok(Any::Map(entries));
            }
            0xd4..=0xd8 | 0xc7..=0xc9 => {
                let n = self.read_ext_len()?;
                if self.readn1()? == 0xff {
                    return self.time_of(n).map(Any::Time);
                }
                self.readx(n)?;
                Any::Ext
            }
            _ => {
                return self.err(format!(
                    "cannot infer value: unrecognized descriptor byte: Ox{bd:x}/{bd}/unknown"
                ))
            }
        };
        self.bd_read = false;
        Ok(v)
    }

    /// `kInterface`: into the value `v` already holds (the caller has read
    /// past a nil).
    fn decode_into(&mut self, v: &mut Any) -> Res<()> {
        match v {
            Any::Nil => *v = self.naked()?,
            Any::Bool(b) => *b = self.decode_bool()?,
            Any::Uint(u) => *u = self.decode_u64()?,
            Any::Int(i) => *i = self.decode_i64()?,
            Any::Float(f) => *f = self.decode_f64()?,
            Any::Str(s) => *s = self.decode_bytes()?,
            Any::Bin(b) => self.k_bytes(b, false)?,
            Any::Time(t) => *t = self.decode_time()?,
            Any::Ext => self.decode_ext()?,
            Any::Arr(s) => self.slice_into(s)?,
            Any::Map(entries) => self.map_into(entries)?,
        }
        Ok(())
    }

    /// `DecMapIntfIntfV`.
    fn map_into(&mut self, entries: &mut Vec<(Any, Any)>) -> Res<()> {
        let n = self.read_map_start()?;
        if n == 0 {
            return Ok(());
        }
        self.nested(|d| {
            for _ in 0..n {
                let key = match d.nil_or_naked()? {
                    // a `[]byte` key becomes the string it holds
                    Any::Bin(b) => Any::Str(b.backing),
                    k => k,
                };
                let is_nil = d.try_decode_as_nil()?;
                if let Some(t) = key.unhashable() {
                    // go looks a key up in an empty map without hashing it
                    return d.err(if entries.is_empty() && !is_nil {
                        format!("hash of unhashable type: {t}")
                    } else {
                        format!("runtime error: hash of unhashable type {t}")
                    });
                }
                let at = match entries.iter().position(|(k, _)| k.key_eq(&key)) {
                    Some(i) => i,
                    None => {
                        entries.push((key, Any::Nil));
                        entries.len() - 1
                    }
                };
                if is_nil {
                    entries[at].1 = Any::Nil;
                } else {
                    d.decode_into(&mut entries[at].1)?;
                }
            }
            Ok(())
        })
    }

    /// `DecSliceIntfX` of a nil slice.
    fn new_slice(&mut self) -> Res<Any> {
        let n = self.slice_helper_start()?;
        let mut v = Vec::new();
        if n > 0 {
            let cap = self.nested(|d| {
                let mut cap = infer_len(n, UNIT);
                for j in 0..n {
                    if j == cap {
                        cap = append_cap(cap);
                    }
                    v.push(d.nil_or_naked()?);
                }
                Ok(cap)
            })?;
            v.resize(cap, Any::Nil);
        }
        Ok(Any::Arr(slice(v, n)))
    }

    /// `fastpathDecSliceIntfR` of the slice in an `interface{}`, which keeps
    /// its length: in place as far as its capacity goes, else into a new one
    /// whose elements are then copied over the old.
    fn slice_into(&mut self, s: &mut GoSlice<Any>) -> Res<()> {
        let n = self.slice_helper_start()?;
        if n == 0 {
            return Ok(());
        }
        self.nested(|d| {
            let cap = s.backing.len();
            let in_place = n <= cap || infer_len(n, UNIT) <= cap;
            for j in 0..n {
                let is_nil = d.try_decode_as_nil()?;
                if in_place && j < cap {
                    if is_nil {
                        s.backing[j] = Any::Nil;
                    } else {
                        d.decode_into(&mut s.backing[j])?;
                    }
                    continue;
                }
                let v = if is_nil { Any::Nil } else { d.naked()? };
                if !in_place && j < s.len {
                    s.backing[j] = v;
                }
            }
            Ok(())
        })
    }

    fn decode_f64(&mut self) -> Res<f64> {
        self.ensure_bd()?;
        let f = match self.bd {
            0xca => f64::from(f32::from_bits(self.be(4)? as u32)),
            0xcb => f64::from_bits(self.be(8)?),
            _ => return Ok(self.decode_i64()? as f64),
        };
        self.bd_read = false;
        Ok(f)
    }

    /// `readExtLen`.
    fn read_ext_len(&mut self) -> Res<usize> {
        Ok(match self.bd {
            0xd4..=0xd8 => 1 << (self.bd - 0xd4),
            0xc7..=0xc9 => self.be(1 << (self.bd - 0xc7))? as usize,
            bd => return self.err(format!("decoding ext bytes: found unexpected byte: {bd:x}")),
        })
    }

    /// `DecodeExt` into a `RawExt`.
    fn decode_ext(&mut self) -> Res<()> {
        self.ensure_bd()?;
        if matches!(self.bd, 0xc4..=0xc6 | 0xd9..=0xdb | 0xa0..=0xbf) {
            self.decode_bytes()?;
            return Ok(());
        }
        let n = self.read_ext_len()?;
        self.readn1()?;
        self.readx(n)?;
        self.bd_read = false;
        Ok(())
    }

    /// `DecodeTime`.
    fn decode_time(&mut self) -> Res<i128> {
        let n = match self.container_type()? {
            VT_BYTES | VT_STRING => self.read_container_len(CT_STR)? as usize,
            _ => {
                let bd = self.bd;
                self.bd_read = false;
                let b2 = self.readn1()?;
                match (bd, b2) {
                    (0xd6, 0xff) => 4,
                    (0xd7, 0xff) => 8,
                    (0xc7, 12) if self.readn1()? == 0xff => 12,
                    _ => {
                        return self.err(format!(
                            "invalid bytes for decoding time as extension: got 0x{bd:x}, 0x{b2:x}"
                        ))
                    }
                }
            }
        };
        self.time_of(n)
    }

    /// `decodeTime`.
    fn time_of(&mut self, n: usize) -> Res<i128> {
        self.bd_read = false;
        let (secs, nanos) = match n {
            4 => (self.be(4)? as i64, 0),
            8 => {
                let v = self.be(8)?;
                ((v & 0x3_ffff_ffff) as i64, v >> 34)
            }
            12 => {
                let nanos = self.be(4)?;
                (self.be(8)? as i64, nanos)
            }
            _ => {
                return self.err(format!(
                    "invalid length of bytes for decoding time - expecting 4 or 8 or 12, got {n}"
                ))
            }
        };
        Ok(i128::from(secs) * NANOS_PER_SEC + i128::from(nanos))
    }
}
