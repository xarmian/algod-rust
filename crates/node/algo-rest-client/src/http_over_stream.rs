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

use algo_error::{AlgoError, Result};
use algo_network::http_response::{self, ResponseHead};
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

/// The body of a response on such a stream.
pub type ResponseBody = http_response::ResponseBody<BoxedDuplexStream>;

/// How long the status line and headers of a response may be: go
/// `maxResponseHeaderBytes` (`network/p2p/http.go`).
const MAX_HEADER_BYTES: u64 = 64 * 1024;

/// Read the head of a response off `stream`, as go's
/// `p2pHTTPRoundTripper.RoundTrip`.
pub async fn read_http_response_head(stream: &mut BoxedDuplexStream) -> Result<ResponseHead> {
    let mut limited = stream.take(MAX_HEADER_BYTES);
    let head = http_response::read_response_head(&mut limited).await;
    let too_long = limited.limit() == 0;
    head.map_err(|e| AlgoError::RestClient {
        source: if too_long {
            format!("response headers exceeded {MAX_HEADER_BYTES} bytes: {e}").into()
        } else {
            e.into()
        },
        context: "reading HTTP response head over P2P stream".into(),
    })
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
    use algo_types::raw_text;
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
                    let types = head.headers.values("Content-Type");
                    let lossy = |v: &String| raw_text::go_lossy(&raw_text::decode(v));
                    got.1 = types.iter().map(lossy).collect();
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
        async fn head_of(len: usize) -> Result<ResponseHead> {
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
        let max = MAX_HEADER_BYTES as usize;
        assert!(head_of(max).await.is_ok());
        assert!(head_of(max + 1).await.is_err());
        assert!(head_of(max + 3000).await.is_err());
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
