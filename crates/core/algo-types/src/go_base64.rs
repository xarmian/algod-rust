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

//! go's `encoding/base64`.

/// An `Encoding`: the last two digits, and whether the text is padded.
pub(crate) struct Base64 {
    last: [u8; 2],
    padded: bool,
}

impl Base64 {
    const fn new(last: &[u8; 2], padded: bool) -> Self {
        Self {
            last: *last,
            padded,
        }
    }
    pub(crate) const STD: Self = Self::new(b"+/", true);
    pub(crate) const URL: Self = Self::new(b"-_", true);
    pub(crate) const RAW_STD: Self = Self::new(b"+/", false);
    pub(crate) const RAW_URL: Self = Self::new(b"-_", false);
    /// The alphabet of i2p addresses.
    pub(crate) const I2P: Self = Self::new(b"-~", true);
}

/// go's `base64.StdEncoding.Decode`: the bytes, or the offset of its
/// `illegal base64 data at input byte N` (`\r` and `\n` are skipped).
pub fn decode(src: &[u8]) -> Result<Vec<u8>, usize> {
    decode_with(src, &Base64::STD)
}

/// [`decode`] with another `Encoding`.
pub(crate) fn decode_with(src: &[u8], how: &Base64) -> Result<Vec<u8>, usize> {
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            _ if c == how.last[0] => Some(62),
            _ if c == how.last[1] => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::new();
    let mut si = 0;
    while si < src.len() {
        let mut dbuf = [0u8; 4];
        let mut dlen = 4;
        let mut j = 0;
        let mut trailing = None;
        while j < 4 {
            if si == src.len() {
                if j == 0 {
                    return Ok(out); // only newlines were left
                }
                if j == 1 || how.padded {
                    return Err(si - j);
                }
                dlen = j;
                break;
            }
            let c = src[si];
            si += 1;
            if let Some(v) = val(c) {
                dbuf[j] = v;
                j += 1;
                continue;
            }
            if c == b'\n' || c == b'\r' {
                continue;
            }
            if !how.padded || c != b'=' {
                return Err(si - 1);
            }
            match j {
                0 | 1 => return Err(si - 1),
                2 => {
                    while si < src.len() && (src[si] == b'\n' || src[si] == b'\r') {
                        si += 1;
                    }
                    if si == src.len() {
                        return Err(src.len());
                    }
                    if src[si] != b'=' {
                        return Err(si - 1);
                    }
                    si += 1;
                }
                _ => {}
            }
            while si < src.len() && (src[si] == b'\n' || src[si] == b'\r') {
                si += 1;
            }
            if si < src.len() {
                trailing = Some(si);
            }
            dlen = j;
            break;
        }
        let v = u32::from(dbuf[0]) << 18
            | u32::from(dbuf[1]) << 12
            | u32::from(dbuf[2]) << 6
            | u32::from(dbuf[3]);
        let bytes = [(v >> 16) as u8, (v >> 8) as u8, v as u8];
        out.extend_from_slice(&bytes[..dlen - 1]);
        if let Some(at) = trailing {
            return Err(at);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_like_go() {
        assert_eq!(decode(b"!!"), Err(0));
        assert_eq!(decode(b"QQ=="), Ok(b"A".to_vec()));
        assert_eq!(decode(b"QQ="), Err(3));
        assert_eq!(decode(b"QQ==x"), Err(4));
        assert_eq!(decode(b"Q\nQ=\r="), Ok(b"A".to_vec()));
        assert_eq!(decode(b"QUJD"), Ok(b"ABC".to_vec()));
        assert_eq!(decode(b"QUJ"), Err(0));
        assert_eq!(decode(b"QUJD\n"), Ok(b"ABC".to_vec()));
        assert_eq!(decode(b"QQ\n"), Err(1));
    }
}
