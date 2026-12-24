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

//! Abstraction over "an HTTP/1.1 request/response, carried over some duplex
//! byte stream" — the piece [`crate::CatchpointDownloader`] needs to speak
//! the same catchpoint-file HTTP protocol over a transport other than plain
//! TCP `reqwest` (issue #1127).
//!
//! ## Why this exists
//!
//! go-algorand's `TestLedgerFetcherP2P` (`catchup/ledgerFetcher_test.go`)
//! does not test a separate binary wire protocol for catchpoint download
//! over P2P. It proves that the *same* HTTP-shaped
//! `ledgerFetcher.headLedger`/`downloadLedger` code (built against go's
//! `network.HTTPPeer` interface) works correctly when the peer happens to be
//! a P2P-derived HTTP peer (an HTTP request/response carried over a libp2p
//! stream rather than a raw TCP connection) — go's P2P host exposes an
//! HTTP-compatible peer wrapper for exactly this reason
//! (`network/p2p/http.go`'s `p2pHTTPRoundTripper`).
//!
//! algod-rust already has the equivalent transport primitive:
//! `algo_p2p::httpproto`'s `/algorand-http/1.0.0` stream protocol, served
//! and dialed by `bin/algod-rust`'s `P2pTransport` (`open_http_stream`)
//! exactly the way go's `p2pHTTPRoundTripper` does — write a raw HTTP/1.1
//! request onto the stream, read a raw HTTP/1.1 response back. But
//! `crates/node/algo-p2p` and the concrete `P2pTransport` type both live
//! outside `algo-rest-client` (this crate cannot depend on `algo-p2p`'s
//! `libp2p`/`libp2p-stream` dependencies without pulling a large,
//! P2P-transport-specific dependency tree into every consumer of REST-only
//! catchpoint download — most of which never enable P2P at all), and
//! `bin/algod-rust` — the only crate that constructs a `P2pTransport` — is a
//! binary, not a library another crate can depend on.
//!
//! [`HttpPeerTransport`] is the seam that lets `CatchpointDownloader` stay
//! transport-agnostic (mirroring go's `network.HTTPPeer` interface) without
//! this crate depending on `algo-p2p`: `bin/algod-rust` implements this
//! trait once, wrapping `P2pTransport::open_http_stream` and adapting the
//! returned libp2p stream to `tokio`'s `AsyncRead`/`AsyncWrite` via
//! `tokio_util::compat` (exactly as `p2p_transport.rs`'s own HTTP-serving
//! accept loop already does for the server side), and hands a
//! `CatchpointDownloader` an `Arc<dyn HttpPeerTransport>` instead of a base
//! URL.

use std::collections::HashMap;

use algo_error::{AlgoError, Result};
use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Marker trait for a duplex byte stream capable of carrying one raw
/// HTTP/1.1 request/response exchange — the trait-object-safe combination of
/// `AsyncRead` + `AsyncWrite` this module's helpers operate over.
pub trait AsyncDuplexStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncDuplexStream for T {}

/// A boxed [`AsyncDuplexStream`] — what [`HttpPeerTransport::open_stream`]
/// hands back. `tokio`'s blanket `AsyncRead`/`AsyncWrite` impls for
/// `Box<T>` (`T: ... + Unpin`) mean this can be read from / written to
/// directly, no `Pin` juggling required at call sites.
pub type BoxedDuplexStream = Box<dyn AsyncDuplexStream>;

/// Opens a duplex stream to a peer, capable of carrying one raw HTTP/1.1
/// request/response exchange — algod-rust's counterpart to go-algorand's
/// `network.HTTPPeer`/`p2pHTTPRoundTripper`, abstracted so
/// [`crate::CatchpointDownloader`] doesn't need to know whether the
/// underlying transport is a P2P libp2p stream, a Unix socket, or anything
/// else — only that a fresh stream can be opened per request, exactly like
/// go's `p2pHTTPRoundTripper.RoundTrip` opening one stream per request.
#[async_trait]
pub trait HttpPeerTransport: Send + Sync {
    /// Open a fresh duplex stream to `peer` (this transport's own peer
    /// identity format — e.g. a libp2p `PeerId`'s string form for the P2P
    /// implementation).
    async fn open_stream(&self, peer: &str) -> Result<BoxedDuplexStream>;
}

/// Build a raw `HEAD <path> HTTP/1.1` request, matching go's
/// `p2pHTTPRoundTripper` framing (a plain HTTP/1.1 request written directly
/// onto the stream, no additional envelope). `Connection: close` tells the
/// peer's HTTP server not to keep the (single-use, per-request) stream open
/// past this one response.
pub fn build_head_request(path: &str, host: &str) -> Vec<u8> {
    format!("HEAD {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").into_bytes()
}

/// Build a raw `GET <path> HTTP/1.1` request. `accept_gzip` mirrors
/// [`crate::CatchpointDownloader`]'s reqwest path's `Accept-Encoding: gzip`
/// header, requesting the still-compressed catchpoint tarball directly from
/// [`algo_network::catchpoint_service`]'s handler.
pub fn build_get_request(path: &str, host: &str, accept_gzip: bool) -> Vec<u8> {
    let mut s = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    if accept_gzip {
        s.push_str("Accept-Encoding: gzip\r\n");
    }
    s.push_str("\r\n");
    s.into_bytes()
}

/// Write `request` to `stream` and flush it.
pub async fn write_request(stream: &mut BoxedDuplexStream, request: &[u8]) -> Result<()> {
    stream
        .write_all(request)
        .await
        .map_err(|e| stream_io_error("writing HTTP request", e))?;
    stream
        .flush()
        .await
        .map_err(|e| stream_io_error("flushing HTTP request", e))
}

/// The head (status line and headers) of an HTTP/1.1 response, with the body
/// bytes that came along in the same read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawHttpResponseHead {
    /// HTTP status code (e.g. `200`, `404`).
    pub status: u16,
    /// Header names, lowercased, with their values in order.
    headers: HashMap<String, Vec<String>>,
    framing: Framing,
    prefetched_body: Vec<u8>,
}

impl RawHttpResponseHead {
    /// The values of the header `name` (in lower case).
    pub fn header_values(&self, name: &str) -> &[String] {
        self.headers.get(name).map_or(&[], Vec::as_slice)
    }

    /// go's `Header.Get`: the first value of the header `name`.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.header_values(name).first().map(String::as_str)
    }

    /// How long the body is, when the response says so.
    pub fn content_length(&self) -> Option<u64> {
        match self.framing {
            Framing::Length(n) => Some(n),
            _ => None,
        }
    }

    /// The body, which goes on in `stream`.
    pub fn into_body(self, stream: BoxedDuplexStream) -> ResponseBody {
        ResponseBody {
            stream,
            framing: self.framing,
            buf: self.prefetched_body,
            pos: 0,
        }
    }
}

/// Safety cap on how many header bytes this module will buffer while
/// scanning for the end of the head, before giving up on a
/// malformed/hostile peer: go v5.1.1 `maxResponseHeaderBytes`.
const MAX_HEADER_BYTES: usize = 64 * 1024;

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
pub struct ResponseBody {
    stream: BoxedDuplexStream,
    framing: Framing,
    /// Bytes read from the stream; those from `pos` on are not used yet.
    buf: Vec<u8>,
    pos: usize,
}

impl ResponseBody {
    /// Read some of the body into `out`, which must not be empty; 0 at its
    /// end. A body that ends early or has wrong framing is an error.
    pub async fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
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

    async fn take(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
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
    async fn take_of(&mut self, left: u64, out: &mut [u8]) -> std::io::Result<usize> {
        let len = usize::try_from(left).unwrap_or(usize::MAX).min(out.len());
        match self.take(&mut out[..len]).await? {
            0 => Err(cut()),
            n => Ok(n),
        }
    }

    /// Have at least `len` unused bytes in the buffer.
    async fn buffer(&mut self, len: usize) -> std::io::Result<()> {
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
    async fn up_to(&mut self, end: &[u8]) -> std::io::Result<Vec<u8>> {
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
    async fn chunk_size(&mut self, excess: i64) -> std::io::Result<(u64, i64)> {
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
    async fn trailer(&mut self) -> std::io::Result<()> {
        self.buffer(2).await?;
        if self.buf[self.pos..].starts_with(b"\r\n") {
            self.pos += 2;
            return Ok(());
        }
        let trailer = self.up_to(b"\r\n\r\n").await?;
        parse_headers(&trailer).map(|_| ()).map_err(invalid)
    }
}

fn cut() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        "the response body ends early",
    )
}

fn invalid(what: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, what)
}

/// Read the head of an HTTP/1.1 response off `stream`: go's
/// `http.ReadResponse(bufio.NewReader(s), r)` (`p2pHTTPRoundTripper.RoundTrip`),
/// just without pulling in a full HTTP client library for it — algod-rust's
/// P2P transport crates are deliberately kept free of one (see this module's
/// doc comment).
pub async fn read_http_response_head(
    stream: &mut BoxedDuplexStream,
) -> Result<RawHttpResponseHead> {
    let error = |e: std::io::Error| AlgoError::RestClient {
        source: Box::new(e),
        context: "reading HTTP response head over P2P stream".into(),
    };
    let too_long = || {
        error(invalid(format!(
            "response headers exceeded {MAX_HEADER_BYTES} bytes"
        )))
    };
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];

    loop {
        if let Some(body_start) = find_body_start(&buf) {
            // go v5.1.1 `maxResponseHeaderBytes`: the status line and headers
            // may not exceed 64 KiB, whatever the read chunking.
            if body_start > MAX_HEADER_BYTES {
                return Err(too_long());
            }
            let prefetched_body = buf.split_off(body_start);
            let (status, headers, framing) = parse_head(&buf).map_err(|e| error(invalid(e)))?;
            return Ok(RawHttpResponseHead {
                status,
                headers,
                framing,
                prefetched_body,
            });
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(too_long());
        }
        let n = stream.read(&mut chunk).await.map_err(error)?;
        if n == 0 {
            return Err(error(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed before HTTP response headers were complete",
            )));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Where the body starts: after the first empty line. go ends a line at its LF
/// and drops a CR before it.
fn find_body_start(buf: &[u8]) -> Option<usize> {
    let mut start = 0;
    loop {
        let end = start + buf[start..].iter().position(|b| *b == b'\n')?;
        let line = &buf[start..end];
        if line.is_empty() || line == b"\r" {
            return Some(end + 1);
        }
        start = end + 1;
    }
}

type Headers = HashMap<String, Vec<String>>;

/// go's `http.ReadResponse` without the body.
fn parse_head(head: &[u8]) -> std::result::Result<(u16, Headers, Framing), String> {
    let end = head.iter().position(|b| *b == b'\n').unwrap_or(head.len());
    let (line, rest) = head.split_at(end);
    let line = String::from_utf8_lossy(line.strip_suffix(b"\r").unwrap_or(line));
    let (proto, status) = line
        .split_once(' ')
        .ok_or_else(|| format!("malformed HTTP response {line:?}"))?;
    let status = status.trim_start_matches(' ');
    let status = status.split(' ').next().unwrap_or_default();
    let status = Some(status)
        .filter(|s| s.len() == 3)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status code {status:?}"))?;
    let version = match proto.as_bytes() {
        [b'H', b'T', b'T', b'P', b'/', major @ b'0'..=b'9', b'.', minor @ b'0'..=b'9'] => {
            (*major, *minor)
        }
        _ => return Err(format!("malformed HTTP version {proto:?}")),
    };
    let headers = parse_headers(rest.get(1..).unwrap_or_default())?;
    let framing = framing_of(status, version >= (b'1', b'1'), &headers)?;
    Ok((status, headers, framing))
}

/// go's `readTransfer` for the response to a GET.
fn framing_of(
    status: u16,
    since_1_1: bool,
    headers: &Headers,
) -> std::result::Result<Framing, String> {
    let values = |name: &str| headers.get(name).map_or(&[][..], Vec::as_slice);
    let chunked = match values("transfer-encoding") {
        _ if !since_1_1 => false,
        [] => false,
        [one] if one.eq_ignore_ascii_case("chunked") => true,
        other => return Err(format!("unsupported transfer encoding: {other:?}")),
    };
    let length = match values("content-length") {
        [] => None,
        lengths @ [first, ..] => {
            if lengths.iter().any(|l| l != first) {
                return Err(format!("different Content-Length headers: {lengths:?}"));
            }
            let digits = first.bytes().all(|b| b.is_ascii_digit());
            let length = first.parse().ok().filter(|_| digits);
            let length = length.filter(|n: &u64| i64::try_from(*n).is_ok());
            Some(length.ok_or_else(|| format!("bad Content-Length {first:?}"))?)
        }
    };
    if chunked {
        let forbidden = ["transfer-encoding", "trailer", "content-length"];
        for key in values("trailer").iter().flat_map(|v| v.split(',')) {
            let key = key.trim_matches([' ', '\t']).to_ascii_lowercase();
            if forbidden.contains(&key.as_str()) {
                return Err(format!("bad trailer key {key:?}"));
            }
        }
    }
    Ok(match status {
        100..=199 | 204 | 304 => Framing::Length(0),
        _ if chunked => Framing::Chunked {
            left: 0,
            check_end: false,
            excess: 0,
        },
        _ => length.map_or(Framing::UntilClose, Framing::Length),
    })
}

/// go's `textproto.Reader.ReadMIMEHeader`, on lines that end with an empty one.
fn parse_headers(text: &[u8]) -> std::result::Result<Headers, String> {
    let malformed =
        |line: &[u8]| format!("malformed MIME header: {:?}", String::from_utf8_lossy(line));
    let blank = |b: &u8| matches!(b, b' ' | b'\t');
    let trim = |mut line: &[u8]| {
        line = &line[line.iter().take_while(|b| blank(b)).count()..];
        line[..line.len() - line.iter().rev().take_while(|b| blank(b)).count()].to_vec()
    };
    let mut lines = text
        .split(|b| *b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .peekable();
    if let Some(first) = lines.next_if(|line| line.first().is_some_and(blank)) {
        return Err(malformed(first));
    }
    let mut headers = Headers::new();
    while let Some(line) = lines.next().filter(|line| !line.is_empty()) {
        let mut field = trim(line);
        while let Some(more) = lines.next_if(|line| line.first().is_some_and(blank)) {
            field.push(b' ');
            field.extend(trim(more));
        }
        let colon = line.contains(&b':').then_some(());
        let colon = colon.and_then(|()| field.iter().position(|b| *b == b':'));
        let (name, value) = field.split_at(colon.ok_or_else(|| malformed(line))?);
        let token = |b: &u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~ ".contains(b);
        let text = |b: &u8| matches!(b, b'\t' | 0x20..=0x7e | 0x80..);
        if name.is_empty() || !name.iter().all(token) || !value.iter().all(text) {
            return Err(malformed(line));
        }
        // A name with a space before the colon is kept as another name.
        let name = String::from_utf8_lossy(name).to_ascii_lowercase();
        let value = String::from_utf8_lossy(&trim(&value[1..])).into_owned();
        headers.entry(name).or_default().push(value);
    }
    Ok(headers)
}

fn stream_io_error(context: &str, e: std::io::Error) -> AlgoError {
    AlgoError::RestClient {
        source: Box::new(e),
        context: format!("{context} over P2P stream"),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use tokio::io::duplex;

    #[test]
    fn build_head_request_shape() {
        let req = build_head_request("/v1/test-v1.0/ledger/7", "some-peer");
        assert_eq!(
            String::from_utf8(req).unwrap(),
            "HEAD /v1/test-v1.0/ledger/7 HTTP/1.1\r\nHost: some-peer\r\nConnection: close\r\n\r\n"
        );
    }

    #[test]
    fn build_get_request_shape_with_gzip() {
        let req = build_get_request("/v1/test-v1.0/ledger/7", "some-peer", true);
        assert_eq!(
            String::from_utf8(req).unwrap(),
            "GET /v1/test-v1.0/ledger/7 HTTP/1.1\r\nHost: some-peer\r\nConnection: close\r\n\
             Accept-Encoding: gzip\r\n\r\n"
        );
    }

    #[test]
    fn build_get_request_shape_without_gzip() {
        let req = build_get_request("/v1/test-v1.0/ledger/7", "some-peer", false);
        assert_eq!(
            String::from_utf8(req).unwrap(),
            "GET /v1/test-v1.0/ledger/7 HTTP/1.1\r\nHost: some-peer\r\nConnection: close\r\n\r\n"
        );
    }

    /// What `tools/http-response-oracle` recorded: a response, and what go's
    /// `http.ReadResponse` makes of it.
    #[derive(serde::Deserialize)]
    pub(crate) struct ResponseRow {
        #[serde(default)]
        pub(crate) name: String,
        raw: String,
        /// 0: go does not read the head.
        status: u16,
        #[serde(default)]
        content_types: Vec<String>,
        body: String,
        /// The body ends with an error, after `body`.
        #[serde(default)]
        cut: bool,
    }

    impl ResponseRow {
        pub(crate) fn raw(&self) -> Vec<u8> {
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &self.raw).unwrap()
        }
        pub(crate) fn body(&self) -> Vec<u8> {
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &self.body).unwrap()
        }
    }

    pub(crate) fn response_rows() -> Vec<ResponseRow> {
        let gz = &include_bytes!("../tests/fixtures/http_response_go.jsonl.gz")[..];
        let text = std::io::read_to_string(flate2::read::GzDecoder::new(gz)).unwrap();
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// go v5.1.2 `http.ReadResponse` on a P2P stream (issue #2953).
    #[tokio::test]
    async fn responses_on_a_stream_are_read_as_in_go() {
        let rows = response_rows();
        assert!(rows.len() > 1500);
        let mut differ = Vec::new();
        // the bytes arrive one by one, in small pieces, at once
        for row in &rows {
            for piece in [1, 7, usize::MAX] {
                let (client, mut server) = duplex(piece.min(1 << 20));
                let raw = row.raw();
                if raw.len() > 1000 && piece < 7 {
                    continue;
                }
                tokio::spawn(async move { server.write_all(&raw).await });
                let mut stream: BoxedDuplexStream = Box::new(client);
                let mut got = (0, Vec::new(), Vec::new(), false);
                if let Ok(head) = read_http_response_head(&mut stream).await {
                    got.0 = head.status;
                    got.1 = head.header_values("content-type").to_vec();
                    let mut body = head.into_body(stream);
                    let mut out = [0; 100];
                    got.3 = loop {
                        match body.read(&mut out).await {
                            Ok(0) => break false,
                            Ok(n) => got.2.extend_from_slice(&out[..n]),
                            Err(_) => break true,
                        }
                    };
                }
                let want = (row.status, row.content_types.clone(), row.body(), row.cut);
                if got != want {
                    let raw = String::from_utf8_lossy(&row.raw()).into_owned();
                    let raw: String = raw.chars().take(200).collect();
                    differ.push(format!("{raw:?} in {piece}:\n  {got:?}\n  go {want:?}"));
                }
            }
        }
        let first = differ.iter().take(10).cloned().collect::<Vec<_>>();
        assert!(differ.is_empty(), "{}: {}", differ.len(), first.join("\n"));
    }

    #[tokio::test]
    async fn read_http_response_head_errors_on_early_close() {
        let (client, mut server) = duplex(4096);
        tokio::spawn(async move {
            server.write_all(b"HTTP/1.1 200 O").await.unwrap();
            // Drop without ever sending the header terminator.
        });

        let mut boxed: BoxedDuplexStream = Box::new(client);
        let result = read_http_response_head(&mut boxed).await;
        assert!(result.is_err());
    }

    /// go v5.1.1 `maxResponseHeaderBytes` (#2554): a response head of more than
    /// 64 KiB is refused even when its terminator arrives in the same read.
    #[tokio::test]
    async fn read_http_response_head_enforces_the_64_kib_head_limit() {
        async fn head_of(len: usize) -> Result<RawHttpResponseHead> {
            let (client, mut server) = duplex(256 * 1024);
            let mut head = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
            let pad = len - head.len() - 4;
            head.extend(std::iter::repeat_n(b'a', pad));
            head.extend_from_slice(b"\r\n\r\n");
            assert_eq!(head.len(), len);
            tokio::spawn(async move {
                server.write_all(&head).await.unwrap();
            });
            let mut boxed: BoxedDuplexStream = Box::new(client);
            read_http_response_head(&mut boxed).await
        }
        assert!(head_of(MAX_HEADER_BYTES).await.is_ok());
        assert!(head_of(MAX_HEADER_BYTES + 1).await.is_err());
        assert!(head_of(MAX_HEADER_BYTES + 3000).await.is_err());
    }

    #[tokio::test]
    async fn write_request_delivers_bytes_to_the_peer() {
        let (client, mut server) = duplex(4096);
        let mut boxed: BoxedDuplexStream = Box::new(client);

        let request = build_head_request("/v1/test/ledger/1", "peer");
        let request_clone = request.clone();
        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; request_clone.len()];
            server.read_exact(&mut buf).await.unwrap();
            buf
        });

        write_request(&mut boxed, &request).await.unwrap();
        let received = reader.await.unwrap();
        assert_eq!(received, request);
    }
}
