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
// Third-party attribution: ported from Go's `net/http` (`response.go`,
// `transfer.go`, `internal/chunked.go`) and `net/textproto` (`reader.go`),
// Copyright 2009, 2010 The Go Authors, BSD-3-Clause licensed. See
// https://go.dev/LICENSE.

//! The answer to an HTTP request on a byte stream, read as go's
//! `http.ReadResponse(bufio.NewReader(stream), request)` reads it. An error's
//! text is go's.
//!
//! go reads an answer this way in two places: the answer to a websocket
//! upgrade request (`websocket.Dialer.DialContext`, issue #2969) and one on a
//! P2P stream (`p2pHTTPRoundTripper`, issue #2953).

use std::collections::BTreeMap;
use std::io::{Error, ErrorKind, Result};

use algo_types::go_url::go_quote_bytes;
use algo_types::raw_text;
use tokio::io::{AsyncRead, AsyncReadExt};

/// The head (status line and headers) of a response, with the bytes read after
/// it.
#[derive(Debug)]
pub struct ResponseHead {
    /// HTTP status code (e.g. `200`, `404`).
    pub status: u16,
    pub headers: Headers,
    framing: Framing,
    /// What was read after the head.
    pub read_ahead: Vec<u8>,
}

impl ResponseHead {
    /// How long the body is, when the response says so.
    pub fn content_length(&self) -> Option<u64> {
        match self.framing {
            Framing::Length(n) => Some(n),
            _ => None,
        }
    }

    /// The body, which goes on in `stream`.
    pub fn into_body<S>(self, stream: S) -> ResponseBody<S> {
        ResponseBody {
            stream,
            framing: self.framing,
            buf: self.read_ahead,
            pos: 0,
        }
    }
}

/// go's `http.Header`: the values of a name in their order. A value is in the
/// lossless form of [`raw_text`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Headers(BTreeMap<String, Vec<String>>);

impl Headers {
    /// go's `Header.Values`.
    pub fn values(&self, name: &str) -> &[String] {
        let name = canonical_name(name.as_bytes()).unwrap_or_default();
        self.0.get(&name).map_or(&[], Vec::as_slice)
    }

    /// go's `Header.Get`: the first value, empty without one.
    pub fn get(&self, name: &str) -> &str {
        self.values(name).first().map_or("", String::as_str)
    }

    /// Those an [`http::HeaderMap`] can hold: a name with a blank is none that
    /// anything looks up.
    pub fn to_header_map(&self) -> http::HeaderMap {
        let mut map = http::HeaderMap::new();
        for (name, values) in &self.0 {
            let Ok(name) = http::HeaderName::try_from(name) else {
                continue;
            };
            for value in values {
                if let Ok(value) = http::HeaderValue::from_bytes(&raw_text::decode(value)) {
                    map.append(&name, value);
                }
            }
        }
        map
    }

    /// go's `%#v`.
    pub fn go_syntax(&self) -> String {
        let quote = |s: &String| go_quote_bytes(&raw_text::decode(s));
        let entry = |(name, values): (&String, &Vec<String>)| {
            let values: Vec<_> = values.iter().map(quote).collect();
            format!("{}:[]string{{{}}}", quote(name), values.join(", "))
        };
        let entries: Vec<_> = self.0.iter().map(entry).collect();
        format!("http.Header{{{}}}", entries.join(", "))
    }
}

/// A header value as go has it, in the lossless form of [`raw_text`].
pub(crate) fn header_text(value: &http::HeaderValue) -> std::borrow::Cow<'_, str> {
    raw_text::encode(value.as_bytes())
}

/// go's `canonicalMIMEHeaderKey`; `None`: not a name.
fn canonical_name(name: &[u8]) -> Option<String> {
    let token = |b: &u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b);
    if name.is_empty() || !name.iter().all(|b| token(b) || *b == b' ') {
        return None;
    }
    let mut name = String::from_utf8_lossy(name).into_owned();
    // One with a blank is kept as it is.
    if !name.contains(' ') {
        name.make_ascii_lowercase();
        let mut first = true;
        name = name
            .chars()
            .map(|c| {
                if std::mem::replace(&mut first, c == '-') {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            })
            .collect();
    }
    Some(name)
}

/// The size of the buffer go reads through (`bufio.NewReader`), which bounds a
/// chunk-size line and the trailers.
const LINE_BUFFER: usize = 4096;

/// How the end of a body is told: go's `readTransfer` (`net/http/transfer.go`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Framing {
    /// This many more bytes.
    Length(u64),
    /// All bytes until the peer closes the stream.
    UntilClose,
    /// `Transfer-Encoding: chunked`: what is left of the chunk, whether its
    /// CRLF is still to come, and go's count of overhead.
    Chunked {
        left: u64,
        check_end: bool,
        excess: i64,
    },
}

/// The body of a response on a stream, without its framing: go's
/// `Response.Body` of an `http.ReadResponse` (issue #2953). go's ledger service
/// gives no length, so its files come chunked.
pub struct ResponseBody<S> {
    stream: S,
    framing: Framing,
    /// Bytes read from the stream; those from `pos` on are not used yet.
    buf: Vec<u8>,
    pos: usize,
}

impl<S: AsyncRead + Unpin> ResponseBody<S> {
    /// Read some of the body into `out`, which must not be empty; 0 at its
    /// end. A body that ends early or has wrong framing is an error.
    pub async fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        loop {
            match self.framing {
                Framing::UntilClose => return self.take(out).await,
                Framing::Length(0) => return Ok(0),
                Framing::Length(left) => {
                    let n = self.take_of(left, out).await?;
                    self.framing = Framing::Length(left - n as u64);
                    return Ok(n);
                }
                Framing::Chunked {
                    left: 0,
                    check_end: true,
                    excess,
                } => {
                    self.buffer(2).await?;
                    if self.buf[self.pos..self.pos + 2] != *b"\r\n" {
                        return Err(invalid("malformed chunked encoding"));
                    }
                    self.pos += 2;
                    self.framing = Framing::Chunked {
                        left: 0,
                        check_end: false,
                        excess,
                    };
                }
                Framing::Chunked {
                    left: 0,
                    check_end: false,
                    excess,
                } => {
                    let (left, excess) = self.chunk_size(excess).await?;
                    if left == 0 {
                        self.trailer().await?;
                        self.framing = Framing::Length(0);
                        return Ok(0);
                    }
                    self.framing = Framing::Chunked {
                        left,
                        check_end: false,
                        excess,
                    };
                }
                Framing::Chunked { left, excess, .. } => {
                    let n = self.take_of(left, out).await?;
                    let left = left - n as u64;
                    self.framing = Framing::Chunked {
                        left,
                        check_end: left == 0,
                        excess,
                    };
                    return Ok(n);
                }
            }
        }
    }

    async fn take(&mut self, out: &mut [u8]) -> Result<usize> {
        let buffered = &self.buf[self.pos..];
        if buffered.is_empty() {
            return self.stream.read(out).await;
        }
        let n = buffered.len().min(out.len());
        out[..n].copy_from_slice(&buffered[..n]);
        self.pos += n;
        Ok(n)
    }

    /// Like `take`, at most `left` bytes, of which there must be some.
    async fn take_of(&mut self, left: u64, out: &mut [u8]) -> Result<usize> {
        let len = usize::try_from(left).unwrap_or(usize::MAX).min(out.len());
        match self.take(&mut out[..len]).await? {
            0 => Err(cut()),
            n => Ok(n),
        }
    }

    /// Have at least `len` unused bytes in the buffer.
    async fn buffer(&mut self, len: usize) -> Result<()> {
        while self.buf.len() - self.pos < len {
            let mut more = [0u8; LINE_BUFFER];
            let n = self.stream.read(&mut more).await?;
            if n == 0 {
                return Err(cut());
            }
            self.buf.drain(..self.pos);
            self.pos = 0;
            self.buf.extend_from_slice(&more[..n]);
        }
        Ok(())
    }

    /// The unused bytes up to and including `end`, all within go's buffer.
    async fn up_to(&mut self, end: &[u8]) -> Result<Vec<u8>> {
        let mut len = end.len();
        loop {
            let found = {
                let unused = &self.buf[self.pos..];
                let unused = &unused[..unused.len().min(LINE_BUFFER)];
                unused.windows(end.len()).position(|w| w == end)
            };
            if let Some(at) = found {
                let start = self.pos;
                self.pos += at + end.len();
                return Ok(self.buf[start..self.pos].to_vec());
            }
            len = len.max(self.buf.len() - self.pos) + 1;
            if len > LINE_BUFFER {
                return Err(invalid("line too long"));
            }
            self.buffer(len).await?;
        }
    }

    /// go's `chunkedReader.beginChunk` (`net/http/internal/chunked.go`).
    async fn chunk_size(&mut self, excess: i64) -> Result<(u64, i64)> {
        let line = self.up_to(b"\n").await?;
        let Some(line) = line.strip_suffix(b"\r\n").filter(|l| !l.contains(&b'\r')) else {
            return Err(invalid("chunked line without a CRLF at its end only"));
        };
        let overhead = line.len() as i64 + 2;
        let blanks = line.iter().rev().take_while(|b| matches!(b, b' ' | b'\t'));
        let digits = &line[..line.len() - blanks.count()];
        let digits = digits.split(|b| *b == b';').next().unwrap_or_default();
        if digits.is_empty() || digits.len() > 16 {
            return Err(invalid("bad chunk length"));
        }
        let mut size = 0u64;
        for digit in digits {
            let Some(digit) = char::from(*digit).to_digit(16) else {
                return Err(invalid("invalid byte in chunk length"));
            };
            size = size << 4 | u64::from(digit);
        }
        // A sender may not hide a long stream in chunk extensions.
        let allowed = 16i64.wrapping_add((size as i64).wrapping_mul(2));
        let excess = (excess + overhead).wrapping_sub(allowed).max(0);
        if excess > 16 * 1024 {
            return Err(invalid("chunked encoding contains too much non-data"));
        }
        Ok((size, excess))
    }

    /// go's `body.readTrailer`: the headers after the last chunk are read and
    /// dropped.
    async fn trailer(&mut self) -> Result<()> {
        self.buffer(2).await?;
        if self.buf[self.pos..].starts_with(b"\r\n") {
            self.pos += 2;
            return Ok(());
        }
        let trailer = self.up_to(b"\r\n\r\n").await?;
        Lines::new(&mut &trailer[..]).headers().await.map(|_| ())
    }
}

fn cut() -> Error {
    Error::new(ErrorKind::UnexpectedEof, "the response body ends early")
}

fn invalid(what: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Error {
    Error::new(ErrorKind::InvalidData, what)
}

fn unexpected_eof() -> Error {
    Error::new(ErrorKind::UnexpectedEof, "unexpected EOF")
}

/// go's `badStringError`.
fn bad_string(what: &str, value: &[u8]) -> Error {
    invalid(format!("{what} {}", go_quote_bytes(value)))
}

/// go's `http.ReadResponse` without the body. A stream that ends in the head
/// gives the error of what was read, if there is one.
pub async fn read_response_head<S>(stream: &mut S) -> Result<ResponseHead>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let mut lines = Lines::new(stream);
    let line = lines.next().await?.ok_or_else(unexpected_eof)?;
    let cut = |text: &[u8]| {
        let blank = text.iter().position(|b| *b == b' ');
        blank.map(|at| (text[..at].to_vec(), text[at + 1..].to_vec()))
    };
    let Some((proto, status)) = cut(&line) else {
        return Err(bad_string("malformed HTTP response", &line));
    };
    let blanks = status.iter().take_while(|b| **b == b' ').count();
    let status = cut(&status[blanks..]).map_or_else(|| status[blanks..].to_vec(), |(s, _)| s);
    let code = std::str::from_utf8(&status).ok().filter(|s| s.len() == 3);
    let Some(code) = code.and_then(|s| s.parse::<u16>().ok()) else {
        return Err(bad_string("malformed HTTP status code", &status));
    };
    let version = match proto[..] {
        [b'H', b'T', b'T', b'P', b'/', major @ b'0'..=b'9', b'.', minor @ b'0'..=b'9'] => {
            (major - b'0', minor - b'0')
        }
        _ => return Err(bad_string("malformed HTTP version", &proto)),
    };
    let mut headers = lines.headers().await?;
    // go's `fixPragmaCacheControl`
    if headers.get("Pragma") == "no-cache" {
        let implied = || vec!["no-cache".to_string()];
        let cache = headers.0.entry("Cache-Control".into());
        cache.or_insert_with(implied);
    }
    let framing = framing_of(code, version, &mut headers)?;
    let read_ahead = lines.buf.split_off(lines.pos);
    Ok(ResponseHead {
        status: code,
        headers,
        framing,
        read_ahead,
    })
}

/// go's `readTransfer` for the response to a GET, with what it does to the
/// headers.
fn framing_of(status: u16, version: (u8, u8), headers: &mut Headers) -> Result<Framing> {
    // go: "Default to HTTP/1.1"
    let since_1_1 = version >= (1, 1) || version == (0, 0);
    let quoted = |values: &[String]| {
        let quoted = values.iter().map(|v| go_quote_bytes(&raw_text::decode(v)));
        format!("[{}]", quoted.collect::<Vec<_>>().join(" "))
    };
    if version > (1, 0) {
        let tokens = headers
            .values("Connection")
            .iter()
            .flat_map(|v| v.split(','));
        let mut tokens = tokens.map(|t| t.trim_matches([' ', '\t']));
        if tokens.any(|t| t.eq_ignore_ascii_case("close")) {
            headers.0.remove("Connection");
        }
    }
    let encodings = headers.0.remove("Transfer-Encoding").unwrap_or_default();
    let chunked = match &encodings[..] {
        _ if !since_1_1 => false,
        [] => false,
        [one] if one.eq_ignore_ascii_case("chunked") => true,
        [one] => {
            let one = go_quote_bytes(&raw_text::decode(one));
            return Err(invalid(format!("unsupported transfer encoding: {one}")));
        }
        many => {
            let many = quoted(many);
            return Err(invalid(format!("too many transfer encodings: {many}")));
        }
    };
    let length = match headers.values("Content-Length") {
        [] => None,
        lengths @ [first, ..] => {
            if lengths.iter().any(|l| l != first) {
                return Err(invalid(format!(
                    "http: message cannot contain multiple Content-Length headers; got {}",
                    quoted(lengths)
                )));
            }
            let first = first.clone();
            if first.is_empty() {
                return Err(bad_string("invalid empty Content-Length", b""));
            }
            let digits = first.bytes().all(|b| b.is_ascii_digit());
            let length = first.parse().ok().filter(|_| digits);
            let length = length.filter(|n: &u64| i64::try_from(*n).is_ok());
            let bad = || bad_string("bad Content-Length", &raw_text::decode(&first));
            let length = length.ok_or_else(bad)?;
            headers.0.insert("Content-Length".into(), vec![first]);
            Some(length)
        }
    };
    if matches!(status, 100..=199 | 204 | 304) {
        check_trailer(chunked, headers)?;
        return Ok(Framing::Length(0));
    }
    if !chunked {
        return Ok(length.map_or(Framing::UntilClose, Framing::Length));
    }
    headers.0.remove("Content-Length");
    check_trailer(chunked, headers)?;
    Ok(Framing::Chunked {
        left: 0,
        check_end: false,
        excess: 0,
    })
}

/// go's `fixTrailer`.
fn check_trailer(chunked: bool, headers: &mut Headers) -> Result<()> {
    if !chunked {
        return Ok(());
    }
    let trailer = headers.0.remove("Trailer").unwrap_or_default();
    for key in trailer.iter().flat_map(|v| v.split(',')) {
        let key = canonical_name(key.trim_matches([' ', '\t']).as_bytes()).unwrap_or_default();
        if ["Transfer-Encoding", "Trailer", "Content-Length"].contains(&key.as_str()) {
            return Err(bad_string("bad trailer key", key.as_bytes()));
        }
    }
    Ok(())
}

/// go's `textproto.Reader`.
struct Lines<'a, S: ?Sized> {
    stream: &'a mut S,
    buf: Vec<u8>,
    /// Those before it are used.
    pos: usize,
}

impl<'a, S: AsyncRead + Unpin + ?Sized> Lines<'a, S> {
    fn new(stream: &'a mut S) -> Self {
        Self {
            stream,
            buf: Vec::new(),
            pos: 0,
        }
    }

    /// Read more; `false` at the end of the stream.
    async fn fill(&mut self) -> Result<bool> {
        let mut more = [0u8; LINE_BUFFER];
        let n = self.stream.read(&mut more).await?;
        self.buf.extend_from_slice(&more[..n]);
        Ok(n != 0)
    }

    /// The next line without its LF or CRLF. What precedes the end of the
    /// stream is a line too; `None` is the end itself.
    async fn next(&mut self) -> Result<Option<Vec<u8>>> {
        let mut searched = self.pos;
        loop {
            if let Some(at) = self.buf[searched..].iter().position(|b| *b == b'\n') {
                let line = &self.buf[self.pos..searched + at];
                let line = line.strip_suffix(b"\r").unwrap_or(line).to_vec();
                self.pos = searched + at + 1;
                return Ok(Some(line));
            }
            searched = self.buf.len();
            if !self.fill().await? {
                let rest = self.buf[self.pos..].to_vec();
                self.pos = self.buf.len();
                return Ok(Some(rest).filter(|rest| !rest.is_empty()));
            }
        }
    }

    /// Whether the next line starts with a blank, which is for a header that
    /// goes on from the line before.
    async fn folded(&mut self) -> Result<bool> {
        while self.pos == self.buf.len() {
            if !self.fill().await? {
                return Ok(false);
            }
        }
        Ok(matches!(self.buf[self.pos], b' ' | b'\t'))
    }

    /// go's `ReadMIMEHeader`: the headers up to an empty line.
    async fn headers(&mut self) -> Result<Headers> {
        if self.folded().await? {
            let line = self.next().await?.unwrap_or_default();
            // go's `errorLimit`
            if line.len() > 80 {
                return Err(invalid("message too large"));
            }
            let what = "malformed MIME header initial line:";
            return Err(bad_string(what, &line));
        }
        let mut headers = Headers::default();
        loop {
            let line = self.next().await?.ok_or_else(unexpected_eof)?;
            if line.is_empty() {
                return Ok(headers);
            }
            if !line.contains(&b':') {
                return Err(bad_string("malformed MIME header: missing colon:", &line));
            }
            let mut field = trim(&line).to_vec();
            while self.folded().await? {
                // go's `skipSpace`, then what is left of the line
                while self.folded().await? {
                    self.pos += 1;
                }
                let more = self.next().await?.ok_or_else(unexpected_eof)?;
                field.push(b' ');
                field.extend_from_slice(trim(&more));
            }
            let malformed = || bad_string("malformed MIME header line:", &field);
            let colon = field.iter().position(|b| *b == b':');
            let (name, value) = field.split_at(colon.ok_or_else(malformed)?);
            let name = canonical_name(name).ok_or_else(malformed)?;
            let text = |b: &u8| matches!(b, b'\t' | 0x20..=0x7e | 0x80..);
            if !value.iter().all(text) {
                return Err(malformed());
            }
            let value = raw_text::encode(trim(&value[1..])).into_owned();
            headers.0.entry(name).or_default().push(value);
        }
    }
}

/// Without the blanks and tabs around it.
fn trim(text: &[u8]) -> &[u8] {
    let blank = |b: &&u8| matches!(b, b' ' | b'\t');
    let text = &text[text.iter().take_while(blank).count()..];
    &text[..text.len() - text.iter().rev().take_while(blank).count()]
}
