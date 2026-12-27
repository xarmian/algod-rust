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
//
// Ported from the Go standard library's `compress/gzip` and `compress/flate`
// (decompression only), Copyright 2009 The Go Authors, licensed under the
// BSD 3-Clause License (https://go.dev/LICENSE).

//! What go's `io.ReadAll` of a `gzip.Reader` gives for a whole stream: the
//! data, or go's error. A port rather than a crate because the error of a
//! damaged stream names the byte it was found at, as go counts it.

/// go: `maxMatchOffset`, the history a back reference may reach.
const WINDOW: usize = 1 << 15;
const MAX_CODE_LEN: usize = 16;
const MAX_NUM_LIT: usize = 286;
const MAX_NUM_DIST: usize = 30;
const CHUNK_BITS: u32 = 9;
const NUM_CHUNKS: usize = 1 << CHUNK_BITS;
const COUNT_MASK: u32 = 15;
const VALUE_SHIFT: u32 = 4;
const END_OF_BLOCK: usize = 256;
const CODE_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Why a stream could not be read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GzipError {
    /// go: `io.ErrUnexpectedEOF`: the input ended inside the stream. A
    /// reader that failed instead of ending reports its own error here.
    UnexpectedEof,
    /// go: `gzip.ErrHeader`.
    Header,
    /// go: `gzip.ErrChecksum`.
    Checksum,
    /// go: `flate.CorruptInputError`: the bytes of the member's deflate
    /// stream that had been read.
    Corrupt(usize),
}

impl GzipError {
    /// go: the error's `Error()`.
    pub(crate) fn text(&self) -> String {
        match self {
            Self::UnexpectedEof => "unexpected EOF".to_string(),
            Self::Header => "gzip: invalid header".to_string(),
            Self::Checksum => "gzip: invalid checksum".to_string(),
            Self::Corrupt(at) => format!("flate: corrupt input before offset {at}"),
        }
    }
}

/// Every member of `data`, concatenated (go's multistream reader). No data at
/// all is no output, as `io.ReadAll` takes the reader's `io.EOF`.
pub(crate) fn decode(data: &[u8]) -> Result<Vec<u8>, GzipError> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < data.len() {
        at += header(&data[at..])?;
        let start = out.len();
        let mut inflate = Inflate {
            data: &data[at..],
            read: 0,
            bits: 0,
            count: 0,
        };
        inflate.run(&mut out, start)?;
        at += inflate.read;
        let trailer = data.get(at..at + 8).ok_or(GzipError::UnexpectedEof)?;
        let mut crc = flate2::Crc::new();
        crc.update(&out[start..]);
        // `amount` is the length modulo 2^32, as the trailer holds it
        if trailer[..4] != crc.sum().to_le_bytes() || trailer[4..] != crc.amount().to_le_bytes() {
            return Err(GzipError::Checksum);
        }
        at += 8;
    }
    Ok(out)
}

/// go: `readHeader`: the length of the member header `data` starts with.
fn header(data: &[u8]) -> Result<usize, GzipError> {
    const FLAG_HDR_CRC: u8 = 1 << 1;
    const FLAG_EXTRA: u8 = 1 << 2;
    const FLAG_NAME: u8 = 1 << 3;
    const FLAG_COMMENT: u8 = 1 << 4;
    let take = |from: usize, n: usize| data.get(from..from + n).ok_or(GzipError::UnexpectedEof);
    let fixed = take(0, 10)?;
    if fixed[..3] != [0x1f, 0x8b, 8] {
        return Err(GzipError::Header);
    }
    let flags = fixed[3];
    let mut at = 10;
    if flags & FLAG_EXTRA != 0 {
        let len = take(at, 2)?;
        let len = usize::from(u16::from_le_bytes([len[0], len[1]]));
        take(at + 2, len)?;
        at += 2 + len;
    }
    for flag in [FLAG_NAME, FLAG_COMMENT] {
        if flags & flag != 0 {
            // go's buffer: 512 bytes, the NUL included
            let mut i = 0;
            loop {
                if i >= 512 {
                    return Err(GzipError::Header);
                }
                let byte = *data.get(at).ok_or(GzipError::UnexpectedEof)?;
                at += 1;
                i += 1;
                if byte == 0 {
                    break;
                }
            }
        }
    }
    if flags & FLAG_HDR_CRC != 0 {
        let want = take(at, 2)?;
        let mut crc = flate2::Crc::new();
        crc.update(&data[..at]);
        if want != &crc.sum().to_le_bytes()[..2] {
            return Err(GzipError::Header);
        }
        at += 2;
    }
    Ok(at)
}

/// go: `huffmanDecoder`.
struct Huffman {
    min: u32,
    chunks: [u32; NUM_CHUNKS],
    links: Vec<Vec<u32>>,
    link_mask: u32,
}

impl Huffman {
    fn empty() -> Self {
        Self {
            min: 0,
            chunks: [0; NUM_CHUNKS],
            links: Vec::new(),
            link_mask: 0,
        }
    }

    /// go: `init`: the decoder for code lengths, `None` for lengths that are
    /// not a complete code.
    fn new(lengths: &[u8]) -> Option<Self> {
        let mut h = Self::empty();
        let mut count = [0u32; MAX_CODE_LEN];
        let (mut min, mut max) = (0u32, 0u32);
        for &n in lengths.iter().filter(|&&n| n != 0) {
            let n = u32::from(n);
            if min == 0 || n < min {
                min = n;
            }
            max = max.max(n);
            count[n as usize] += 1;
        }
        if max == 0 {
            return Some(h);
        }
        let mut code = 0u32;
        let mut next = [0u32; MAX_CODE_LEN];
        for i in min as usize..=max as usize {
            code <<= 1;
            next[i] = code;
            code += count[i];
        }
        if code != 1 << max && !(code == 1 && max == 1) {
            return None;
        }
        h.min = min;
        let reverse = |code: u32, n: u32| usize::from((code as u16).reverse_bits() >> (16 - n));
        if max > CHUNK_BITS {
            let num_links = 1usize << (max - CHUNK_BITS);
            h.link_mask = num_links as u32 - 1;
            let link = next[CHUNK_BITS as usize + 1] >> 1;
            h.links = vec![vec![0; num_links]; NUM_CHUNKS - link as usize];
            for j in link..NUM_CHUNKS as u32 {
                h.chunks[reverse(j, CHUNK_BITS)] = ((j - link) << VALUE_SHIFT) | (CHUNK_BITS + 1);
            }
        }
        for (i, &n) in lengths.iter().enumerate() {
            if n == 0 {
                continue;
            }
            let n = u32::from(n);
            let code = next[n as usize];
            next[n as usize] += 1;
            let chunk = ((i as u32) << VALUE_SHIFT) | n;
            let mut at = reverse(code, n);
            if n <= CHUNK_BITS {
                while at < NUM_CHUNKS {
                    h.chunks[at] = chunk;
                    at += 1 << n;
                }
            } else {
                let value = h.chunks[at & (NUM_CHUNKS - 1)] >> VALUE_SHIFT;
                let table = &mut h.links[value as usize];
                at >>= CHUNK_BITS;
                while at < table.len() {
                    table[at] = chunk;
                    at += 1 << (n - CHUNK_BITS);
                }
            }
        }
        Some(h)
    }

    /// go: `fixedHuffmanDecoder`.
    fn fixed() -> Option<Self> {
        let mut lengths = [8u8; 288];
        lengths[144..256].fill(9);
        lengths[256..280].fill(7);
        Self::new(&lengths)
    }
}

/// go: `decompressor` over a stream that is all in memory.
struct Inflate<'a> {
    data: &'a [u8],
    /// go: `roffset`.
    read: usize,
    bits: u32,
    count: u32,
}

impl Inflate<'_> {
    fn corrupt(&self) -> GzipError {
        GzipError::Corrupt(self.read)
    }

    fn more_bits(&mut self) -> Result<(), GzipError> {
        let byte = *self.data.get(self.read).ok_or(GzipError::UnexpectedEof)?;
        self.read += 1;
        self.bits |= u32::from(byte).wrapping_shl(self.count);
        self.count += 8;
        Ok(())
    }

    /// The next `n` bits.
    fn take(&mut self, n: u32) -> Result<u32, GzipError> {
        while self.count < n {
            self.more_bits()?;
        }
        let v = self.bits & ((1u32 << n) - 1);
        self.bits >>= n;
        self.count -= n;
        Ok(v)
    }

    /// go: `huffSym`: no more bytes are read than the symbol needs.
    fn symbol(&mut self, h: &Huffman) -> Result<usize, GzipError> {
        let mut need = h.min;
        loop {
            while self.count < need {
                self.more_bits()?;
            }
            let mut chunk = h.chunks[self.bits as usize & (NUM_CHUNKS - 1)];
            need = chunk & COUNT_MASK;
            if need > CHUNK_BITS {
                let link = (self.bits >> CHUNK_BITS) & h.link_mask;
                chunk = h.links[(chunk >> VALUE_SHIFT) as usize][link as usize];
                need = chunk & COUNT_MASK;
            }
            if need <= self.count {
                if need == 0 {
                    return Err(self.corrupt());
                }
                self.bits >>= need;
                self.count -= need;
                return Ok((chunk >> VALUE_SHIFT) as usize);
            }
        }
    }

    /// The deflate stream, appended to `out`; its history starts at `start`.
    fn run(&mut self, out: &mut Vec<u8>, start: usize) -> Result<(), GzipError> {
        loop {
            let head = self.take(3)?;
            match head >> 1 {
                0 => self.stored(out)?,
                1 => {
                    let lit = Huffman::fixed().ok_or_else(|| self.corrupt())?;
                    self.block(out, start, &lit, None)?;
                }
                2 => {
                    let (lit, dist) = self.codes()?;
                    self.block(out, start, &lit, Some(&dist))?;
                }
                _ => return Err(self.corrupt()),
            }
            if head & 1 == 1 {
                return Ok(());
            }
        }
    }

    /// go: `dataBlock`: the bits left of the current bytes are dropped.
    fn stored(&mut self, out: &mut Vec<u8>) -> Result<(), GzipError> {
        self.bits = 0;
        self.count = 0;
        let rest = &self.data[self.read..];
        let Some(&[a, b, c, d]) = rest.first_chunk::<4>() else {
            return Err(GzipError::UnexpectedEof);
        };
        self.read += 4;
        let len = u16::from_le_bytes([a, b]);
        if u16::from_le_bytes([c, d]) != !len {
            return Err(self.corrupt());
        }
        let data = rest
            .get(4..4 + usize::from(len))
            .ok_or(GzipError::UnexpectedEof)?;
        out.extend_from_slice(data);
        self.read += data.len();
        Ok(())
    }

    /// go: `readHuffman`: the literal and distance codes of a dynamic block.
    fn codes(&mut self) -> Result<(Huffman, Huffman), GzipError> {
        while self.count < 5 + 5 + 4 {
            self.more_bits()?;
        }
        let nlit = (self.bits & 0x1f) as usize + 257;
        if nlit > MAX_NUM_LIT {
            return Err(self.corrupt());
        }
        self.bits >>= 5;
        let ndist = (self.bits & 0x1f) as usize + 1;
        if ndist > MAX_NUM_DIST {
            return Err(self.corrupt());
        }
        self.bits >>= 5;
        let nclen = (self.bits & 0xf) as usize + 4;
        self.bits >>= 4;
        self.count -= 5 + 5 + 4;
        let mut meta = [0u8; CODE_ORDER.len()];
        for &i in &CODE_ORDER[..nclen] {
            meta[i] = self.take(3)? as u8;
        }
        let meta = Huffman::new(&meta).ok_or_else(|| self.corrupt())?;
        let mut lengths = [0u8; MAX_NUM_LIT + MAX_NUM_DIST];
        let total = nlit + ndist;
        let mut i = 0;
        while i < total {
            let x = self.symbol(&meta)?;
            if x < 16 {
                lengths[i] = x as u8;
                i += 1;
                continue;
            }
            let (base, extra, value) = match x {
                16 => {
                    if i == 0 {
                        return Err(self.corrupt());
                    }
                    (3, 2, lengths[i - 1])
                }
                17 => (3, 3, 0),
                _ => (11, 7, 0),
            };
            let repeat = base + self.take(extra)? as usize;
            if i + repeat > total {
                return Err(self.corrupt());
            }
            lengths[i..i + repeat].fill(value);
            i += repeat;
        }
        let (Some(mut lit), Some(dist)) = (
            Huffman::new(&lengths[..nlit]),
            Huffman::new(&lengths[nlit..total]),
        ) else {
            return Err(self.corrupt());
        };
        // every block has an end marker: read that many bits at least
        lit.min = lit.min.max(u32::from(lengths[END_OF_BLOCK]));
        Ok((lit, dist))
    }

    /// go: `huffmanBlock`; without `dist_code` the fixed distances.
    fn block(
        &mut self,
        out: &mut Vec<u8>,
        start: usize,
        lit: &Huffman,
        dist_code: Option<&Huffman>,
    ) -> Result<(), GzipError> {
        loop {
            let v = self.symbol(lit)?;
            let (length, extra) = match v {
                0..=255 => {
                    out.push(v as u8);
                    continue;
                }
                256 => return Ok(()),
                257..=264 => (v - 254, 0),
                265..=268 => (v * 2 - 519, 1),
                269..=272 => (v * 4 - 1057, 2),
                273..=276 => (v * 8 - 2149, 3),
                277..=280 => (v * 16 - 4365, 4),
                281..=284 => (v * 32 - 8861, 5),
                285 => (258, 0),
                _ => return Err(self.corrupt()),
            };
            let length = length + self.take(extra)? as usize;
            let code = match dist_code {
                Some(h) => self.symbol(h)?,
                // five bits, most significant first
                None => usize::from((self.take(5)? as u8).reverse_bits() >> 3),
            };
            let dist = match code {
                0..=3 => code + 1,
                4..MAX_NUM_DIST => {
                    let n = (code as u32 - 2) >> 1;
                    let rest = ((code & 1) << n) | self.take(n)? as usize;
                    (1 << (n + 1)) + 1 + rest
                }
                _ => return Err(self.corrupt()),
            };
            if dist > (out.len() - start).min(WINDOW) {
                return Err(self.corrupt());
            }
            for _ in 0..length {
                out.push(out[out.len() - dist]);
            }
        }
    }
}
