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

//! go's `encoding/base32`.

const STD: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// go's `base32.StdEncoding.DecodeString`, or that of
/// `WithPadding(base32.NoPadding)`: the bytes, or the offset of its
/// `illegal base32 data at input byte N` (`\r` and `\n` are dropped first).
pub fn decode(src: &[u8], padded: bool) -> Result<Vec<u8>, usize> {
    decode_with(src, STD, false, padded)
}

/// [`decode`] with another alphabet, which may ignore the case.
///
/// Without padding a final group of 1, 3 or 6 characters yields no byte for
/// the last one, and `0xff` (the "no padding" rune as a byte) still reads as
/// padding.
pub(crate) fn decode_with(
    src: &[u8],
    alphabet: &[u8; 32],
    ignore_case: bool,
    padded: bool,
) -> Result<Vec<u8>, usize> {
    let pad = if padded { b'=' } else { 0xff };
    let src: Vec<u8> = src
        .iter()
        .copied()
        .filter(|b| !matches!(b, b'\r' | b'\n'))
        .collect();
    let mut out = Vec::new();
    let mut at = 0;
    let mut end = false;
    while at < src.len() && !end {
        let mut group = [0u8; 8];
        let mut n = 0;
        while n < 8 {
            let Some(&c) = src.get(at) else {
                if padded {
                    return Err(at - n);
                }
                break;
            };
            at += 1;
            let left = src.len() - at;
            if c == pad && n >= 2 && left < 8 {
                if left + n < 7 {
                    return Err(src.len());
                }
                if let Some(k) = src[at..].iter().take(7 - n).position(|&c| c != pad) {
                    return Err(at + k - 1);
                }
                if matches!(n, 3 | 6) {
                    return Err(at - 1);
                }
                end = true;
                break;
            }
            let c = if ignore_case {
                c.to_ascii_uppercase()
            } else {
                c
            };
            let Some(digit) = alphabet.iter().position(|&d| d == c) else {
                return Err(at - 1);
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

#[cfg(test)]
mod tests {
    use super::decode;

    #[test]
    fn unpadded_text_is_decoded_as_go_does() {
        assert_eq!(decode(b"AE", false), Ok(vec![1]));
        // a final group of three characters decodes to nothing
        assert_eq!(decode(b"AEA", false), Ok(vec![]));
        assert_eq!(decode(b"AEAQ", false), Ok(vec![1, 1]));
        assert_eq!(decode(b"A1", false), Err(1));
    }
}
