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

//! Serving the HTTP requests of one accepted gossip connection with the
//! timeouts and header limits of go's `WebsocketNetwork.server`
//! (`network/wsNetwork.go`).

use std::convert::Infallible;
use std::future::{poll_fn, Future};
use std::io;
use std::pin::{pin, Pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::response::Response;
use axum::BoxError;
use bytes::Bytes;
use http::{header, HeaderValue, Request, StatusCode};
use http_body::{Body, Frame, SizeHint};
use hyper::body::Incoming;
use hyper::service::Service;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;
use tokio::time::{Instant, Sleep};

use crate::write_deadline::{DeadlineIo, WriteDeadline, HTTP_SERVER_WRITE_TIMEOUT};

/// The time allowed to read the headers of a request (go
/// `httpServerReadHeaderTimeout`).
pub(crate) const READ_HEADER_TIMEOUT: Duration = Duration::from_secs(10);

/// The time allowed to read a whole request, headers and body (go
/// `httpServerReadTimeout`). It does not apply once a connection is upgraded.
pub(crate) const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// The time a connection may wait for its next request (go
/// `httpServerIdleTimeout`).
const IDLE_TIMEOUT: Duration = Duration::from_secs(4);

/// How many bytes of a request end the wait for it (`Peek(4)` in go's
/// `net/http`).
const REQUEST_STARTED: usize = 4;

/// The size limit of the request line and the headers: go's
/// `httpServerMaxHeaderBytes`, to which `net/http` adds 4096 bytes.
const MAX_HEADER_BYTES: usize = 4096 + 4096;

/// How many headers a request may have (go `net/http`'s
/// `DefaultMaxHeaderValueCount`).
const MAX_HEADERS: usize = 500;

/// How much of a body that its handler left unread is read to keep the
/// connection usable (go `net/http`'s `maxPostHandlerReadBytes`).
const MAX_POST_HANDLER_READ_BYTES: u64 = 256 << 10;

/// Serve the requests of one connection until it is closed or upgraded.
pub(crate) async fn serve_connection<IO, S>(
    io: IO,
    service: S,
    read_timeout: Duration,
) -> hyper::Result<()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    S: Service<Request<RequestBody>, Response = Response, Error = Infallible>,
{
    let accepted = Instant::now();
    let first = AtomicBool::new(true);
    let write_deadline = WriteDeadline::new(accepted + HTTP_SERVER_WRITE_TIMEOUT);
    let wait = Arc::new(ReadWait(Mutex::new(Wait::Headers(
        accepted + READ_HEADER_TIMEOUT,
    ))));
    let io = WaitIo {
        io: DeadlineIo::new(io, write_deadline.clone()),
        wait: Arc::clone(&wait),
    };
    let request_wait = Arc::clone(&wait);
    let service = hyper::service::service_fn(move |mut req: Request<Incoming>| {
        write_deadline.set(Instant::now() + HTTP_SERVER_WRITE_TIMEOUT);
        *request_wait.lock() = Wait::None;
        let wait = Arc::clone(&request_wait);
        req.extensions_mut().insert(write_deadline.clone());
        let write_deadline = write_deadline.clone();
        let start = if first.swap(false, Ordering::Relaxed) {
            accepted
        } else {
            Instant::now()
        };
        let deadline = start + read_timeout;
        let has_body = !req.body().is_end_stream();
        let expects_continue = req.headers().contains_key(header::EXPECT);
        let (unread_tx, unread) = oneshot::channel();
        let response = service.call(req.map(|body| RequestBody {
            body: Some(body),
            deadline,
            sleep: None,
            unread: Some(unread_tx),
        }));
        async move {
            let mut response = response.await?;
            if response.status() == StatusCode::SWITCHING_PROTOCOLS {
                write_deadline.clear();
                return Ok(response);
            }
            // go's `net/http` reads what the handler left of the request body
            // before it replies. If it cannot, the next request could not be
            // found on the connection, so the reply says that it is closed.
            if has_body && !read_to_end(unread, deadline, expects_continue).await {
                response
                    .headers_mut()
                    .insert(header::CONNECTION, HeaderValue::from_static("close"));
            }
            Ok::<_, Infallible>(response.map(|body| {
                axum::body::Body::new(ResponseBody {
                    body,
                    _sent: SentGuard(wait),
                })
            }))
        }
    });
    let mut connection = pin!(hyper::server::conn::http1::Builder::new()
        .header_read_timeout(None)
        .max_header_size(MAX_HEADER_BYTES)
        .max_headers(MAX_HEADERS)
        .serve_connection(hyper_util::rt::TokioIo::new(io), service)
        .with_upgrades());
    let mut sleep = pin!(tokio::time::sleep_until(accepted + READ_HEADER_TIMEOUT));
    poll_fn(|cx| {
        if let Poll::Ready(served) = connection.as_mut().poll(cx) {
            return Poll::Ready(served);
        }
        // Whatever changes the wait is polled as part of the connection, so it
        // is up to date here.
        let Some(deadline) = wait.lock().deadline() else {
            return Poll::Pending;
        };
        if sleep.deadline() != deadline {
            sleep.as_mut().reset(deadline);
        }
        // go closes the connection without a reply
        sleep.as_mut().poll(cx).map(Ok)
    })
    .await
}

/// What a connection waits for the client to send, except the body of a
/// request, which has the deadline of [`RequestBody`].
enum Wait {
    /// Nothing: a request is being handled, or its reply is being sent.
    None,
    /// The reply is complete, but a part of it may still be in a buffer.
    Flush,
    /// The first bytes of the next request, until the deadline; `read` of them
    /// have arrived.
    Request { deadline: Instant, read: usize },
    /// The rest of the request line and headers, until the deadline.
    Headers(Instant),
}

impl Wait {
    fn deadline(&self) -> Option<Instant> {
        match self {
            Wait::None | Wait::Flush => None,
            Wait::Request { deadline, .. } | Wait::Headers(deadline) => Some(*deadline),
        }
    }
}

/// The [`Wait`] of a connection, shared by its parts.
struct ReadWait(Mutex<Wait>);

impl ReadWait {
    fn lock(&self) -> MutexGuard<'_, Wait> {
        self.0.lock().expect("read wait mutex poisoned")
    }
}

/// The byte stream of a connection, which follows the connection's [`Wait`].
struct WaitIo<S> {
    io: S,
    wait: Arc<ReadWait>,
}

impl<S: AsyncRead + Unpin> AsyncRead for WaitIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let polled = Pin::new(&mut this.io).poll_read(cx, buf);
        let mut wait = this.wait.lock();
        if let Wait::Request { read, .. } = &mut *wait {
            *read += buf.filled().len() - before;
            if *read >= REQUEST_STARTED {
                *wait = Wait::Headers(Instant::now() + READ_HEADER_TIMEOUT);
            }
        }
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WaitIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.io).poll_flush(cx);
        if matches!(polled, Poll::Ready(Ok(()))) {
            let mut wait = this.wait.lock();
            if matches!(*wait, Wait::Flush) {
                *wait = Wait::Request {
                    deadline: Instant::now() + IDLE_TIMEOUT,
                    read: 0,
                };
            }
        }
        polled
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

/// The body of a reply. hyper drops it once it has read all of it.
struct ResponseBody {
    body: axum::body::Body,
    _sent: SentGuard,
}

/// Marks the reply as complete when it is dropped.
struct SentGuard(Arc<ReadWait>);

impl Drop for SentGuard {
    fn drop(&mut self) {
        *self.0.lock() = Wait::Flush;
    }
}

impl Body for ResponseBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

/// Read the rest of the body that a handler dropped. False if that is not
/// possible.
async fn read_to_end(
    mut unread: oneshot::Receiver<Option<Incoming>>,
    deadline: Instant,
    expects_continue: bool,
) -> bool {
    let mut body = match unread.try_recv() {
        Ok(Some(body)) => body,
        Ok(None) => return false,
        // It was read to its end, or something still reads it.
        Err(_) => return true,
    };
    // The client sends the body only when told to, and will not be.
    if expects_continue || body.size_hint().lower() >= MAX_POST_HANDLER_READ_BYTES {
        return false;
    }
    let drain = async {
        let mut size = 0;
        while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            let Ok(frame) = frame else { return false };
            size += frame.data_ref().map_or(0, |data| data.len() as u64);
            if size > MAX_POST_HANDLER_READ_BYTES {
                return false;
            }
        }
        true
    };
    tokio::time::timeout_at(deadline, drain)
        .await
        .unwrap_or(false)
}

/// The body of a request, whose reads fail after the request's deadline.
pub(crate) struct RequestBody {
    /// `None` once a read has failed.
    body: Option<Incoming>,
    deadline: Instant,
    sleep: Option<Pin<Box<Sleep>>>,
    /// Gets the body back if it is dropped before its end.
    unread: Option<oneshot::Sender<Option<Incoming>>>,
}

impl Body for RequestBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let Some(body) = self.body.as_mut() else {
            return Poll::Ready(None);
        };
        let error: BoxError = match Pin::new(body).poll_frame(cx) {
            Poll::Ready(Some(Err(e))) => e.into(),
            Poll::Ready(frame) => return Poll::Ready(frame.map(|f| f.map_err(Into::into))),
            Poll::Pending => {
                let deadline = self.deadline;
                let sleep = self
                    .sleep
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
                if sleep.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                std::io::Error::from(std::io::ErrorKind::TimedOut).into()
            }
        };
        self.body = None;
        Poll::Ready(Some(Err(error)))
    }

    fn is_end_stream(&self) -> bool {
        self.body.as_ref().is_none_or(Body::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        self.body.as_ref().map(Body::size_hint).unwrap_or_default()
    }
}

impl Drop for RequestBody {
    fn drop(&mut self) {
        let body = self.body.take();
        if body.as_ref().is_some_and(Body::is_end_stream) {
            return;
        }
        if let Some(unread) = self.unread.take() {
            let _ = unread.send(body);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::post;
    use axum::Router;
    use hyper_util::service::TowerToHyperService;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    /// A connection to a server that knows the path `/echo` only.
    fn connect(read_timeout: Duration) -> DuplexStream {
        let app = Router::new().route("/echo", post(|body: String| async move { body }));
        let (client, server) = tokio::io::duplex(1 << 20);
        tokio::spawn(serve_connection(
            server,
            TowerToHyperService::new(app),
            read_timeout,
        ));
        client
    }

    /// What the server sends in reply to `request` until it closes the
    /// connection.
    async fn reply_until_closed(read_timeout: Duration, request: &str) -> String {
        let mut conn = connect(read_timeout);
        conn.write_all(request.as_bytes()).await.unwrap();
        let mut reply = String::new();
        tokio::time::timeout(Duration::from_secs(5), conn.read_to_string(&mut reply))
            .await
            .expect("the server closes the connection")
            .unwrap();
        reply
    }

    /// go `TestHTTPRequestBodyReadTimeout`.
    #[tokio::test]
    async fn a_request_whose_body_is_not_sent_is_answered_and_closed_at_the_read_timeout() {
        assert_eq!(READ_TIMEOUT, Duration::from_secs(30));
        let timeout = Duration::from_millis(200);
        let start = Instant::now();
        let reply = reply_until_closed(
            timeout,
            "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\n",
        )
        .await;
        assert!(start.elapsed() >= timeout);
        assert!(reply.contains("HTTP/1.1 404 Not Found"), "{reply}");
        assert!(reply.contains("connection: close"), "{reply}");
    }

    #[tokio::test]
    async fn a_handler_that_waits_for_the_body_gets_an_error_at_the_read_timeout() {
        let reply = reply_until_closed(
            Duration::from_millis(200),
            "POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nab",
        )
        .await;
        assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");
        assert!(reply.contains("connection: close"), "{reply}");
    }

    /// The deadline is per request, and a body no handler reads does not end
    /// the connection if it arrives.
    #[tokio::test]
    async fn a_connection_with_complete_requests_outlives_the_read_timeout() {
        let timeout = Duration::from_millis(300);
        let mut conn = connect(timeout);
        let mut buf = vec![0; 4096];
        for _ in 0..3 {
            for (path, status) in [("/", "404"), ("/echo", "200")] {
                let request =
                    format!("POST {path} HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nab");
                conn.write_all(request.as_bytes()).await.unwrap();
                let n = conn.read(&mut buf).await.unwrap();
                let reply = String::from_utf8_lossy(&buf[..n]);
                assert!(reply.starts_with(&format!("HTTP/1.1 {status}")), "{reply}");
                assert!(!reply.contains("connection: close"), "{reply}");
            }
            tokio::time::sleep(timeout / 2).await;
        }
    }

    /// go does not ask for a body only to throw it away, nor read a large one.
    #[tokio::test]
    async fn an_unread_body_that_is_large_or_awaits_a_go_ahead_closes_at_once() {
        for headers in [
            "Content-Length: 300000",
            "Content-Length: 1\r\nExpect: 100-continue",
        ] {
            let request = format!("POST / HTTP/1.1\r\nHost: a\r\n{headers}\r\n\r\n");
            let reply = reply_until_closed(Duration::from_secs(60), &request).await;
            assert!(reply.starts_with("HTTP/1.1 404"), "{reply}");
            assert!(reply.contains("connection: close"), "{reply}");
        }
    }

    /// A client that does not read loses its connection at the write timeout, or
    /// at the deadline that the handler set. An upgraded connection has none.
    #[tokio::test(start_paused = true)]
    async fn a_response_that_is_not_read_ends_the_connection_at_the_write_deadline() {
        use axum::routing::get;
        let app = Router::new()
            .route("/big", get(|| async { vec![0u8; 1 << 16] }))
            .route(
                "/short",
                get(|request: axum::extract::Request| async move {
                    let deadline = request.extensions().get::<WriteDeadline>().unwrap();
                    deadline.set(Instant::now() + Duration::from_secs(15));
                    vec![0u8; 1 << 16]
                }),
            )
            .route(
                "/upgrade",
                get(|mut request: axum::extract::Request| async move {
                    let upgrade = hyper::upgrade::on(&mut request);
                    tokio::spawn(async move {
                        let io = upgrade.await.unwrap();
                        let mut io = hyper_util::rt::TokioIo::new(io);
                        tokio::time::sleep(HTTP_SERVER_WRITE_TIMEOUT * 2).await;
                        io.write_all(b"late").await.unwrap();
                    });
                    Response::builder()
                        .status(StatusCode::SWITCHING_PROTOCOLS)
                        .header("upgrade", "x")
                        .header("connection", "upgrade")
                        .body(axum::body::Body::empty())
                        .unwrap()
                }),
            );
        for (path, seconds) in [("big", 60), ("short", 15)] {
            let (mut client, server) = tokio::io::duplex(1024);
            let service = TowerToHyperService::new(app.clone());
            let served = tokio::spawn(serve_connection(server, service, READ_TIMEOUT));
            // the timeout counts from the request
            tokio::time::sleep(Duration::from_secs(5)).await;
            let start = Instant::now();
            let request = format!("GET /{path} HTTP/1.1\r\nHost: a\r\n\r\n");
            client.write_all(request.as_bytes()).await.unwrap();
            assert!(served.await.unwrap().is_err());
            assert_eq!(start.elapsed().as_secs(), seconds, "{path}");
        }

        let (mut client, server) = tokio::io::duplex(1024);
        let service = TowerToHyperService::new(app);
        tokio::spawn(serve_connection(server, service, READ_TIMEOUT));
        client
            .write_all(
                b"GET /upgrade HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\nUpgrade: x\r\n\r\n",
            )
            .await
            .unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).await.unwrap();
        assert!(reply.ends_with("\r\n\r\nlate"), "{reply}");
    }

    async fn read_reply(conn: &mut DuplexStream) -> String {
        let mut buf = vec![0; 1 << 12];
        let n = conn.read(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }

    const GET: &str = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";

    /// The times at which a go server with these limits closes the connection:
    /// it takes 4 bytes of a request to end the wait for it.
    #[tokio::test(start_paused = true)]
    async fn a_connection_without_a_next_request_is_closed_at_the_idle_timeout() {
        for (sent, seconds) in [("", 4), ("GET", 4), ("GET ", 1 + 10)] {
            let mut conn = connect(READ_TIMEOUT);
            for _ in 0..2 {
                conn.write_all(GET.as_bytes()).await.unwrap();
                assert!(read_reply(&mut conn).await.contains("404"));
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
            conn.write_all(GET.as_bytes()).await.unwrap();
            assert!(read_reply(&mut conn).await.contains("404"));
            let start = Instant::now();
            tokio::time::sleep(Duration::from_secs(1)).await;
            conn.write_all(sent.as_bytes()).await.unwrap();
            assert_eq!(conn.read(&mut [0; 16]).await.unwrap(), 0);
            assert_eq!(start.elapsed().as_secs(), seconds, "{sent:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_request_has_the_header_timeout() {
        for sent in ["", "GET / HTTP/1.1\r\n"] {
            let mut conn = connect(READ_TIMEOUT);
            let start = Instant::now();
            conn.write_all(sent.as_bytes()).await.unwrap();
            assert_eq!(conn.read(&mut [0; 16]).await.unwrap(), 0);
            assert_eq!(start.elapsed().as_secs(), 10, "{sent:?}");
        }
    }

    /// Neither a slow handler nor a client that takes long to read the reply is
    /// idle.
    #[tokio::test(start_paused = true)]
    async fn the_idle_time_counts_from_the_end_of_the_reply() {
        use axum::routing::get;
        const SIZE: usize = 1 << 14;
        let app = Router::new().route(
            "/",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(20)).await;
                vec![b'x'; SIZE]
            }),
        );
        let (mut client, server) = tokio::io::duplex(1024);
        let service = TowerToHyperService::new(app);
        tokio::spawn(serve_connection(server, service, READ_TIMEOUT));
        client.write_all(GET.as_bytes()).await.unwrap();
        let mut got = 0;
        let mut buf = [0; 1024];
        while got < SIZE {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let n = client.read(&mut buf).await.unwrap();
            assert_ne!(n, 0, "closed after {got} bytes");
            got += buf[..n].iter().filter(|b| **b == b'x').count();
        }
        let start = Instant::now();
        assert_eq!(client.read(&mut buf).await.unwrap(), 0);
        assert!((3..=4).contains(&start.elapsed().as_secs()));
    }

    /// The limits measured with a go server: 8192 bytes and 500 headers pass.
    #[tokio::test]
    async fn a_request_over_the_header_limits_gets_status_431() {
        let of_size = |size: usize| {
            let fill = size - GET.len() - "X: \r\n".len();
            GET.replace("a\r\n", &format!("a\r\nX: {}\r\n", "y".repeat(fill)))
        };
        let of_count =
            |count: usize| GET.replace("a\r\n", &format!("a\r\n{}", "b: \r\n".repeat(count - 1)));
        for (request, status) in [
            (of_size(8192), "404"),
            (of_size(8193), "431"),
            (of_count(500), "404"),
            (of_count(501), "431"),
        ] {
            let mut conn = connect(READ_TIMEOUT);
            conn.write_all(request.as_bytes()).await.unwrap();
            let reply = read_reply(&mut conn).await;
            assert!(reply.starts_with(&format!("HTTP/1.1 {status}")), "{reply}");
            if status == "431" {
                assert_eq!(conn.read(&mut [0; 16]).await.unwrap(), 0);
            }
        }
    }
}
