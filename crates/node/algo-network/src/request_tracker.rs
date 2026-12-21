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

//! Tracking of the connections and requests that a listener accepts, per remote
//! host: go's `RequestTracker` (`network/requestTracker.go`).
//!
//! `ConnectionsRateLimitingCount` limits, for each host,
//!
//! - the connections it opens per `ConnectionsRateLimitingWindowSeconds`, and
//!   those it holds open ([`ConnectionTracker::admit_connection`]), and
//! - the HTTP requests it makes in that time, whichever service they are for
//!   ([`ConnectionTracker::admit_request`]).
//!
//! Behind a proxy (`UseXForwardedForAddressField`) all connections come from
//! the proxy, so only its rate of new connections is limited, and the requests
//! count for the address that the proxy names.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use http::{HeaderMap, HeaderName, StatusCode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use url::Url;

// ---------------------------------------------------------------------------
// ConnectionTracker
// ---------------------------------------------------------------------------

/// How long a connection over the limit has to send its request and to take the
/// reply.
const BLOCKED_RESPONSE_TIMEOUT: Duration = Duration::from_millis(500);

/// The configuration of a [`ConnectionTracker`], named after the fields of
/// `config.Local`.
#[derive(Debug, Clone, Default)]
pub struct ConnectionTrackerConfig {
    /// No limit if zero.
    pub connections_rate_limiting_count: u32,
    /// No limit if zero.
    pub connections_rate_limiting_window: Duration,
    pub disable_localhost_connection_rate_limit: bool,
    pub use_x_forwarded_for_address_field: String,
    pub incoming_connections_limit: u32,
}

/// The connections and requests of each remote host (go `RequestTracker`). It is
/// not the `RequestTracker` of [`crate::request_response`], which matches
/// responses to requests.
#[derive(Debug, Default)]
pub struct ConnectionTracker {
    config: ConnectionTrackerConfig,
    connections: Mutex<Connections>,
    /// go `httpHostRequests`.
    requests: Mutex<Recent>,
    /// Whether the warning about a proxy that does not name the client was
    /// logged.
    misconfigured_x_forwarded_for: AtomicBool,
}

#[derive(Debug, Default)]
struct Connections {
    /// go `hostRequests`.
    opened: Recent,
    /// go `openConnections`.
    open: HashMap<IpAddr, usize>,
    /// The number of open connections that have not sent a request yet (go
    /// `acceptedConnections`).
    without_request: usize,
}

/// When each host did something lately, oldest first (go `hostsIncomingMap`).
#[derive(Debug, Default)]
struct Recent(HashMap<IpAddr, VecDeque<Instant>>);

impl Recent {
    /// Add what `host` did `at` a time, and count its entries of the `window`
    /// before `now`.
    fn add(&mut self, host: IpAddr, at: Instant, now: Instant, window: Duration) -> usize {
        let entries = self.0.entry(host).or_default();
        entries.insert(entries.partition_point(|other| *other <= at), at);
        let stale = |at: &Instant| now.duration_since(*at) >= window;
        // One host's stale entries at a time are enough to keep the map small.
        let prune = self.0.iter_mut().find_map(|(host, entries)| {
            let n = entries.partition_point(stale);
            entries.drain(..n);
            (n > 0).then_some((*host, entries.is_empty()))
        });
        if let Some((host, true)) = prune {
            self.0.remove(&host);
        }
        self.0
            .get(&host)
            .map_or(0, |entries| entries.len() - entries.partition_point(stale))
    }
}

/// What to do with a new connection.
#[derive(Debug)]
pub enum Admission {
    /// Serve it.
    Accepted(Arc<TrackedConnection>),
    /// Its host is over the limit: reply so ([`ConnectionTracker::block`]).
    Blocked,
    /// Its host is over twice the limit: close it.
    Closed,
}

/// An open connection. Dropping it is go's `Close` of the connection.
#[derive(Debug)]
pub struct TrackedConnection {
    tracker: Arc<ConnectionTracker>,
    host: IpAddr,
    accepted: Instant,
    without_request: AtomicBool,
}

impl TrackedConnection {
    /// Whether this is the first request of the connection, or its end.
    fn got_request(&self, connections: &mut Connections) -> bool {
        let first = self.without_request.swap(false, Ordering::Relaxed);
        if first {
            connections.without_request -= 1;
        }
        first
    }
}

impl Drop for TrackedConnection {
    fn drop(&mut self) {
        let mut connections = self.tracker.connections();
        self.got_request(&mut connections);
        if let Some(open) = connections.open.get_mut(&self.host) {
            *open -= 1;
            if *open == 0 {
                connections.open.remove(&self.host);
            }
        }
    }
}

impl ConnectionTracker {
    pub fn new(config: ConnectionTrackerConfig) -> Self {
        Self {
            config,
            ..Self::default()
        }
    }

    fn connections(&self) -> std::sync::MutexGuard<'_, Connections> {
        self.connections.lock().expect("connections lock poisoned")
    }

    /// Whether `count` connections or requests of `host` are too many.
    fn is_over_limit(&self, host: IpAddr, count: usize) -> bool {
        let config = &self.config;
        // go `isLocalhost`
        let is_localhost = host == IpAddr::from([127, 0, 0, 1])
            || host == IpAddr::from(std::net::Ipv6Addr::LOCALHOST);
        count > config.connections_rate_limiting_count as usize
            && config.connections_rate_limiting_count > 0
            && !config.connections_rate_limiting_window.is_zero()
            && !(config.disable_localhost_connection_rate_limit && is_localhost)
    }

    /// go `Accept`: count a new connection from `host`.
    pub fn admit_connection(self: &Arc<Self>, host: IpAddr) -> Admission {
        let host = host.to_canonical();
        let mut connections = self.connections();
        let window = self.config.connections_rate_limiting_window;
        let now = Instant::now();
        let mut count = connections.opened.add(host, now, now, window);
        let open = connections.open.get(&host).copied().unwrap_or(0) + 1;
        if self.config.use_x_forwarded_for_address_field.is_empty() {
            count = count.max(open);
        }
        if self.is_over_limit(host, count) {
            tracing::debug!(%host, count, "connection rejected: over the rate limit");
            // Beyond twice the limit not even a reply is worth a task.
            return if count > self.config.connections_rate_limiting_count as usize * 2 {
                Admission::Closed
            } else {
                Admission::Blocked
            };
        }
        connections.open.insert(host, open);
        connections.without_request += 1;
        Admission::Accepted(Arc::new(TrackedConnection {
            tracker: self.clone(),
            host,
            accepted: now,
            without_request: AtomicBool::new(true),
        }))
    }

    /// go `sendBlockedConnectionResponse`: read what the client sends to its
    /// end, tell it that it makes too many connections, and close.
    pub async fn block(&self, mut conn: TcpStream) {
        let reply = format!(
            "HTTP/1.1 429 Too Many Requests\r\nContent-Type: text/plain; charset=utf-8\r\n\
             Connection: close\r\nRetry-After: {}\r\n\r\n",
            self.config.connections_rate_limiting_window.as_secs()
        );
        let _ = tokio::time::timeout(BLOCKED_RESPONSE_TIMEOUT, async {
            let mut buf = [0; 1024];
            while conn.read(&mut buf).await.is_ok_and(|n| n > 0) {}
            conn.write_all(reply.as_bytes()).await
        })
        .await;
    }

    /// go `RequestTracker.ServeHTTP`: count a request that came from `remote`
    /// over `connection`. The host it counts for, or the reply that refuses it.
    pub fn admit_request(
        &self,
        connection: Option<&TrackedConnection>,
        remote: IpAddr,
        path: &str,
        headers: &HeaderMap,
    ) -> Result<IpAddr, (StatusCode, HeaderMap)> {
        let now = Instant::now();
        // The first request of a connection counts as of its accept.
        let mut at = now;
        {
            let mut connections = self.connections();
            if connections.without_request > self.config.incoming_connections_limit as usize
                && path != crate::health_service::HEALTH_SERVICE_STATUS_PATH
            {
                return Err((StatusCode::SERVICE_UNAVAILABLE, HeaderMap::new()));
            }
            if let Some(connection) = connection {
                if connection.got_request(&mut connections) {
                    at = connection.accepted;
                }
            }
        }
        let host = get_forwarded_connection_address(
            headers,
            &self.config.use_x_forwarded_for_address_field,
            &self.misconfigured_x_forwarded_for,
        )
        .unwrap_or(remote)
        .to_canonical();
        let window = self.config.connections_rate_limiting_window;
        let count = self
            .requests
            .lock()
            .expect("requests lock poisoned")
            .add(host, at, now, window);
        if self.is_over_limit(host, count) {
            tracing::debug!(%host, count, "request rejected: over the rate limit");
            let mut headers = HeaderMap::new();
            headers.insert(http::header::RETRY_AFTER, window.as_secs().into());
            return Err((StatusCode::TOO_MANY_REQUESTS, headers));
        }
        Ok(host)
    }
}

/// A byte stream that keeps `guard` until it is dropped, which for an upgraded
/// connection is after its HTTP server is done.
pub(crate) struct GuardedIo<S, G> {
    io: S,
    _guard: G,
}

impl<S, G> GuardedIo<S, G> {
    pub(crate) fn new(io: S, guard: G) -> Self {
        Self { io, _guard: guard }
    }
}

impl<S: AsyncRead + Unpin, G: Unpin> AsyncRead for GuardedIo<S, G> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin, G: Unpin> AsyncWrite for GuardedIo<S, G> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// X-Forwarded-For client-address extraction
// ---------------------------------------------------------------------------

/// Extracts the client's "real" address from an HTTP header, when the node
/// is configured to trust a reverse proxy / load balancer.
///
/// Mirrors go-algorand's `RequestTracker.getForwardedConnectionAddress`
/// (`network/requestTracker.go:483-519`), gated by the same
/// `UseXForwardedForAddressField` config knob (here:
/// `use_x_forwarded_for_address_field`):
///
/// - An empty field name disables the feature entirely: returns `None`
///   without touching `misconfigured_logged` or logging anything.
/// - When the configured field name is (case-insensitively) the standard
///   `X-Forwarded-For` header, this reads *all* occurrences of the header,
///   takes the value of the *last* occurrence, splits it on commas (a proxy
///   chain appends its own hop with a comma), and takes the last
///   (right-most, i.e. nearest-to-us-hop) entry — matching go's exact
///   "last header, last comma-separated value" parsing.
/// - Any other field name is read as a single header value via
///   `HeaderMap::get` (no comma-splitting) — matching go's
///   `header.Get(field)` fallback for a non-standard field name.
/// - An empty resolved value, or a value that fails `IpAddr` parsing, is
///   treated as "no forwarded address": returns `None`. The "empty value"
///   case is logged once per tracker lifetime (via `misconfigured_logged`,
///   matching go's `atomic.Bool` + `CompareAndSwap(false, true)` gate) to
///   warn about a proxy that isn't actually setting the configured header.
pub fn get_forwarded_connection_address(
    header: &HeaderMap,
    use_x_forwarded_for_address_field: &str,
    misconfigured_logged: &AtomicBool,
) -> Option<IpAddr> {
    if use_x_forwarded_for_address_field.is_empty() {
        return None;
    }

    let header_name = HeaderName::from_bytes(use_x_forwarded_for_address_field.as_bytes()).ok()?;

    let forwarded_for_string =
        if use_x_forwarded_for_address_field.eq_ignore_ascii_case("X-Forwarded-For") {
            // Use the last value from the last X-Forwarded-For header's list of
            // values (go-algorand's documented behavior for the standard field).
            let values: Vec<&str> = header
                .get_all(&header_name)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .collect();
            match values.last() {
                Some(last) => last
                    .rsplit(',')
                    .next()
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default(),
                None => String::new(),
            }
        } else {
            header
                .get(&header_name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string()
        };

    if forwarded_for_string.is_empty() {
        if misconfigured_logged
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            tracing::warn!(
                field = %use_x_forwarded_for_address_field,
                "UseForwardedForAddressField is configured, but no value was retrieved from header"
            );
        }
        return None;
    }

    match forwarded_for_string.parse::<IpAddr>() {
        Ok(ip) => Some(ip),
        Err(_) => {
            tracing::warn!(value = %forwarded_for_string, "unable to parse origin address");
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Effective remote-address resolution (X-Algorand-Location precedence)
// ---------------------------------------------------------------------------

/// Computes the best-guess effective remote address for an incoming
/// connection, mirroring go-algorand's `TrackerRequest.remoteAddress()`
/// (`network/requestTracker.go:94-115`).
///
/// `remoteAddress()` is used either for logging or as the `rootURL` when
/// registering a new peer (i.e. the address stored for future re-dialing).
/// Per go's doc comment, the rationale is:
///
/// - `other_public_addr` (go's `otherPublicAddr`) is provided by the remote
///   peer via the `X-Algorand-Location` header and cannot be trusted, but
///   can be used if `remote_host` matches its hostname. In this case it is
///   a better guess for a rootURL because it might include the peer's
///   actual listening port (as opposed to its ephemeral outbound TCP source
///   port).
/// - `remote_host` (go's `remoteHost`) is either the real address of the
///   remote peer, or a value derived from an `X-Forwarded-For`-style
///   header. It is used when it disagrees with the host portion of
///   `remote_addr`, signalling it came from a trusted proxy.
/// - `remote_addr` (go's `remoteAddr`) --- the raw "host:port" of the
///   accepted connection --- is used otherwise.
///
/// # Arguments
///
/// - `remote_addr` --- the raw `"host:port"` of the incoming connection.
/// - `remote_host` --- the resolved host only (no port): either the host
///   part of `remote_addr`, or a proxy-header-derived override.
/// - `other_public_addr` --- the raw `X-Algorand-Location` header value, if
///   present.
pub fn remote_address(
    remote_addr: &str,
    remote_host: &str,
    other_public_addr: Option<&str>,
) -> String {
    if let Some(other) = other_public_addr {
        if !other.is_empty() {
            if let Some(hostname) = parse_hostname(other) {
                if !remote_host.is_empty() && hostname == remote_host {
                    return other.to_string();
                }
            }
        }
    }

    match parse_hostname(remote_addr) {
        None => {
            // remote_addr can't be parsed, so try remote_host (there is a
            // chance it came from a proxy and has a meaningful value).
            if !remote_host.is_empty() {
                remote_host.to_string()
            } else {
                remote_addr.to_string()
            }
        }
        Some(hostname) => {
            if hostname != remote_host {
                // remote_addr's host isn't equal to remote_host, so
                // remote_host definitely came from a proxy -- use it.
                remote_host.to_string()
            } else {
                remote_addr.to_string()
            }
        }
    }
}

/// Extracts just the hostname portion of a `"host:port"` or bare-host
/// string, mirroring go's `addr.ParseHostOrURL(s).Hostname()`.
fn parse_hostname(s: &str) -> Option<String> {
    parse_host_or_url(s).and_then(|u| u.host_str().map(|h| h.to_string()))
}

/// Parses a `"host:port"` string or bare host into a [`Url`], mirroring
/// go's `addr.ParseHostOrURL`'s handling of a plain `"host:port"` (which
/// `net/url`-style parsing otherwise chokes on, reading `"host:"` as a
/// scheme) by assuming an `http://` scheme when no scheme is present.
fn parse_host_or_url(s: &str) -> Option<Url> {
    if is_host_colon_port(s) {
        return Url::parse(&format!("http://{s}")).ok();
    }
    if let Ok(url) = Url::parse(s) {
        if url.host().is_some() {
            return Some(url);
        }
        return None;
    }
    let with_scheme = Url::parse(&format!("http://{s}")).ok()?;
    if with_scheme.host().is_some() {
        Some(with_scheme)
    } else {
        None
    }
}

/// Matches go's `HostColonPortPattern` (`^[-a-zA-Z0-9.]+:\d+$`).
fn is_host_colon_port(s: &str) -> bool {
    let Some((host, port)) = s.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        && !port.is_empty()
        && port.chars().all(|c| c.is_ascii_digit())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ipv4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn tracker(count: u32) -> Arc<ConnectionTracker> {
        Arc::new(ConnectionTracker::new(ConnectionTrackerConfig {
            connections_rate_limiting_count: count,
            connections_rate_limiting_window: Duration::from_secs(1),
            incoming_connections_limit: 100,
            ..Default::default()
        }))
    }

    fn with_config(
        count: u32,
        change: impl FnOnce(&mut ConnectionTrackerConfig),
    ) -> Arc<ConnectionTracker> {
        let mut config = tracker(count).config.clone();
        change(&mut config);
        Arc::new(ConnectionTracker::new(config))
    }

    fn accept(tracker: &Arc<ConnectionTracker>, host: IpAddr) -> Arc<TrackedConnection> {
        match tracker.admit_connection(host) {
            Admission::Accepted(connection) => connection,
            other => panic!("the connection was not accepted: {other:?}"),
        }
    }

    /// Forget the attempts, as if the window had passed.
    fn pass_window(tracker: &ConnectionTracker) {
        tracker.connections().opened = Recent::default();
        *tracker.requests.lock().unwrap() = Recent::default();
    }

    #[test]
    fn recent_entries_are_counted_per_host_and_pruned() {
        let mut recent = Recent::default();
        let window = Duration::from_secs(1);
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let (a, b) = (ipv4(10, 0, 0, 1), ipv4(10, 0, 0, 2));
        assert_eq!(recent.add(a, at(0), at(0), window), 1);
        assert_eq!(recent.add(a, at(400), at(400), window), 2);
        assert_eq!(recent.add(b, at(400), at(400), window), 1);
        assert_eq!(recent.add(a, at(999), at(999), window), 3);
        // the entry of 0 ms is a window old
        assert_eq!(recent.add(a, at(1000), at(1000), window), 3);
        assert_eq!(recent.0[&a].len(), 3);
        // an older one is put in its place, and counts if it is recent enough
        assert_eq!(recent.add(b, at(500), at(1000), window), 2);
        assert_eq!(recent.add(b, at(450), at(1000), window), 3);
        assert_eq!(recent.0[&b], [at(400), at(450), at(500)]);
        assert_eq!(recent.add(b, at(1100), at(1475), window), 2);
        // a host that does not come back is forgotten, too
        assert_eq!(recent.add(a, at(5000), at(5000), window), 1);
        assert_eq!(recent.add(a, at(5000), at(5000), window), 2);
        assert_eq!(recent.add(a, at(5000), at(5000), window), 3);
        assert_eq!(recent.0.keys().collect::<Vec<_>>(), [&a]);
    }

    /// go `TestRequestTrackerOpenConnections`: a host's open connections count
    /// until they are closed, unless it is a proxy.
    #[test]
    fn open_connections_count_against_the_limit_until_closed() {
        let host = IpAddr::from([127, 0, 0, 1]);
        for field in ["", "X-Forwarded-For"] {
            let tracker = with_config(3, |config| {
                config.use_x_forwarded_for_address_field = field.to_string();
            });
            let tracked = |open: usize| {
                let connections = tracker.connections();
                let expected = (open > 0).then_some((host, open)).into_iter().collect();
                assert_eq!(connections.open, expected);
                assert_eq!(connections.without_request, open);
            };
            let mut open: Vec<_> = (0..3).map(|_| accept(&tracker, host)).collect();
            tracked(3);
            pass_window(&tracker);
            if !field.is_empty() {
                open.push(accept(&tracker, host));
                tracked(4);
                continue;
            }
            assert!(matches!(tracker.admit_connection(host), Admission::Blocked));
            tracked(3);
            open.pop();
            tracked(2);
            open.push(accept(&tracker, host));
            tracked(3);
            drop(open);
            tracked(0);
        }
    }

    #[test]
    fn new_connections_over_the_rate_limit_are_blocked_then_closed() {
        let tracker = tracker(2);
        let host = ipv4(10, 0, 0, 1);
        for _ in 0..2 {
            drop(accept(&tracker, host));
        }
        for _ in 0..2 {
            assert!(matches!(tracker.admit_connection(host), Admission::Blocked));
        }
        assert!(matches!(tracker.admit_connection(host), Admission::Closed));
        // other hosts are not concerned
        drop(accept(&tracker, ipv4(10, 0, 0, 2)));
        pass_window(&tracker);
        drop(accept(&tracker, host));
        // an IPv4 address of a dual-stack listener is the IPv4 host
        drop(accept(&tracker, "::ffff:10.0.0.1".parse().unwrap()));
        assert!(matches!(tracker.admit_connection(host), Admission::Blocked));
    }

    /// go `TestIsLocalHost`, and the limits that are off.
    #[test]
    fn exempt_localhost_and_disabled_limits_are_not_limited() {
        let exempt = |config: &mut ConnectionTrackerConfig| {
            config.disable_localhost_connection_rate_limit = true;
        };
        let unlimited = |tracker: Arc<ConnectionTracker>, host: IpAddr| {
            let connections: Vec<_> = (0..5).map(|_| tracker.admit_connection(host)).collect();
            connections
                .iter()
                .all(|admission| matches!(admission, Admission::Accepted(_)))
        };
        for host in ["127.0.0.1", "::1"] {
            let host = host.parse().unwrap();
            assert!(unlimited(with_config(1, exempt), host), "{host}");
            assert!(!unlimited(tracker(1), host), "{host}");
        }
        assert!(!unlimited(with_config(1, exempt), ipv4(192, 168, 0, 1)));
        assert!(unlimited(tracker(0), ipv4(192, 168, 0, 1)));
        let no_window = with_config(1, |config| {
            config.connections_rate_limiting_window = Duration::ZERO;
        });
        assert!(unlimited(no_window, ipv4(192, 168, 0, 1)));
    }

    /// go `TestRateLimiting`: requests over the limit are refused for a window.
    #[test]
    fn requests_over_the_rate_limit_are_refused() {
        let tracker = with_config(2, |config| {
            config.use_x_forwarded_for_address_field = "X-Forwarded-For".to_string();
        });
        let proxy = ipv4(10, 0, 0, 100);
        let request = |client: &str| {
            let mut headers = HeaderMap::new();
            if !client.is_empty() {
                headers.insert("x-forwarded-for", client.parse().unwrap());
            }
            tracker.admit_request(None, proxy, "/v1/x/block/1", &headers)
        };
        for _ in 0..2 {
            assert_eq!(request("203.0.113.7"), Ok(ipv4(203, 0, 113, 7)));
        }
        let (status, headers) = request("203.0.113.7").unwrap_err();
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(headers["retry-after"], "1");
        // another client of the proxy, and one the proxy does not name
        assert_eq!(request("203.0.113.8"), Ok(ipv4(203, 0, 113, 8)));
        assert_eq!(request(""), Ok(proxy));
        pass_window(&tracker);
        assert_eq!(request("203.0.113.7"), Ok(ipv4(203, 0, 113, 7)));
    }

    /// With more connections waiting than the node takes, only the health check
    /// is answered.
    #[test]
    fn requests_are_refused_while_too_many_connections_have_sent_none() {
        let tracker = with_config(100, |config| config.incoming_connections_limit = 1);
        let host = ipv4(10, 0, 0, 1);
        let first = accept(&tracker, host);
        let second = accept(&tracker, host);
        let request = |c: &TrackedConnection, path| {
            tracker.admit_request(Some(c), host, path, &HeaderMap::new())
        };
        let (status, _) = request(&first, "/v1/x/gossip").unwrap_err();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(request(&first, "/status"), Ok(host));
        assert_eq!(request(&first, "/v1/x/gossip"), Ok(host));
        assert_eq!(request(&second, "/v1/x/gossip"), Ok(host));
        drop((first, second));
        assert_eq!(tracker.connections().without_request, 0);
    }

    /// go counts the first request of a connection as of its accept, so slow
    /// clients do not add up when they send their requests at the same moment.
    #[test]
    fn a_first_request_counts_as_of_the_accept_of_its_connection() {
        let tracker = tracker(1);
        let host = ipv4(10, 0, 0, 1);
        let old = |without_request| TrackedConnection {
            tracker: tracker.clone(),
            host,
            accepted: Instant::now() - Duration::from_secs(5),
            without_request: AtomicBool::new(without_request),
        };
        tracker.connections().without_request = 3;
        let request = |c| tracker.admit_request(Some(c), host, "/", &HeaderMap::new());
        let connections = [old(true), old(true), old(true)];
        for connection in &connections {
            assert_eq!(request(connection), Ok(host));
        }
        assert_eq!(request(&connections[0]), Ok(host));
        assert!(request(&connections[1]).is_err());
    }

    /// go `sendBlockedConnectionResponse` replies once the client has sent its
    /// request, and does not wait long for that.
    #[tokio::test]
    async fn a_blocked_connection_gets_a_reply_after_its_request() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        for finishes in [true, false] {
            let mut client = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (server, _) = listener.accept().await.unwrap();
            let tracker = tracker(1);
            tokio::spawn(async move { tracker.block(server).await });
            client.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
            if finishes {
                client.shutdown().await.unwrap();
            }
            let mut reply = String::new();
            client.read_to_string(&mut reply).await.unwrap();
            let expected = "HTTP/1.1 429 Too Many Requests\r\n\
                 Content-Type: text/plain; charset=utf-8\r\n\
                 Connection: close\r\nRetry-After: 1\r\n\r\n";
            assert_eq!(reply, if finishes { expected } else { "" });
        }
    }

    // -- X-Forwarded-For extraction (ported from go-algorand's
    // TestGetForwardedConnectionAddress, network/requestTracker_test.go:221)
    // -------------------------------------------------------------------

    #[test]
    fn forwarded_address_disabled_when_field_unset() {
        let header = HeaderMap::new();
        let logged = AtomicBool::new(false);

        let ip = get_forwarded_connection_address(&header, "", &logged);
        assert!(ip.is_none());
        // Disabled entirely: never touches the misconfigured-logging gate.
        assert!(!logged.load(Ordering::SeqCst));
    }

    #[test]
    fn forwarded_address_custom_field_missing_warns_once() {
        let header = HeaderMap::new();
        let logged = AtomicBool::new(false);

        let ip = get_forwarded_connection_address(&header, "X-Custom-Addr", &logged);
        assert!(ip.is_none());
        assert!(logged.load(Ordering::SeqCst));

        // Second call: gate already tripped, must not attempt to log again
        // (compare_exchange fails silently) but still resolves to None.
        let ip = get_forwarded_connection_address(&header, "X-Custom-Addr", &logged);
        assert!(ip.is_none());
    }

    #[test]
    fn forwarded_address_custom_field_single_value_parses() {
        let mut header = HeaderMap::new();
        header.insert("X-Custom-Addr", "123.123.123.123".parse().unwrap());
        let logged = AtomicBool::new(false);

        let ip = get_forwarded_connection_address(&header, "X-Custom-Addr", &logged);
        assert_eq!(ip, Some("123.123.123.123".parse::<IpAddr>().unwrap()));
        assert!(!logged.load(Ordering::SeqCst));
    }

    #[test]
    fn forwarded_address_custom_field_list_not_split() {
        // A non-standard field name is read as a single value via `get`,
        // with no comma-splitting — go's "original behavior since the
        // Release" per the upstream test's own comment.
        let mut header = HeaderMap::new();
        header.insert(
            "X-Custom-Addr",
            "123.123.123.123, 234.234.234.234".parse().unwrap(),
        );
        let logged = AtomicBool::new(false);

        let ip = get_forwarded_connection_address(&header, "X-Custom-Addr", &logged);
        assert!(ip.is_none());
    }

    #[test]
    fn forwarded_address_x_forwarded_for_empty_warns() {
        let header = HeaderMap::new();
        let logged = AtomicBool::new(false);

        let ip = get_forwarded_connection_address(&header, "X-Forwarded-For", &logged);
        assert!(ip.is_none());
        assert!(logged.load(Ordering::SeqCst));
    }

    #[test]
    fn forwarded_address_x_forwarded_for_single_value() {
        let mut header = HeaderMap::new();
        header.insert("X-Forwarded-For", "123.123.123.123".parse().unwrap());
        let logged = AtomicBool::new(false);

        let ip = get_forwarded_connection_address(&header, "X-Forwarded-For", &logged);
        assert_eq!(ip, Some("123.123.123.123".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn forwarded_address_x_forwarded_for_list_uses_last_value() {
        // Single header occurrence with a comma-separated proxy chain: the
        // last (right-most) address is used — this is the new behavior go's
        // test comment calls out explicitly.
        let mut header = HeaderMap::new();
        header.insert(
            "X-Forwarded-For",
            "123.123.123.123, 234.234.234.234".parse().unwrap(),
        );
        let logged = AtomicBool::new(false);

        let ip = get_forwarded_connection_address(&header, "X-Forwarded-For", &logged);
        assert_eq!(ip, Some("234.234.234.234".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn forwarded_address_x_forwarded_for_multiple_headers_uses_last_occurrence() {
        // Multiple X-Forwarded-For header lines: use the last occurrence's
        // value (then the last comma-separated entry within it).
        let mut header = HeaderMap::new();
        header.append("X-Forwarded-For", "10.0.0.1".parse().unwrap());
        header.append(
            "X-Forwarded-For",
            "123.123.123.123, 234.234.234.234".parse().unwrap(),
        );
        let logged = AtomicBool::new(false);

        let ip = get_forwarded_connection_address(&header, "X-Forwarded-For", &logged);
        assert_eq!(ip, Some("234.234.234.234".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn forwarded_address_field_name_case_insensitive() {
        // go canonicalizes via textproto.CanonicalMIMEHeaderKey before
        // comparing to "X-Forwarded-For"; a lowercase config value must
        // still hit the comma-splitting path.
        let mut header = HeaderMap::new();
        header.insert("x-forwarded-for", "1.2.3.4, 5.6.7.8".parse().unwrap());
        let logged = AtomicBool::new(false);

        let ip = get_forwarded_connection_address(&header, "x-forwarded-for", &logged);
        assert_eq!(ip, Some("5.6.7.8".parse::<IpAddr>().unwrap()));
    }

    // -- remote_address (X-Algorand-Location precedence, ported from go's
    // TestRemoteAddress, network/requestTracker_test.go:180) ---------------

    #[test]
    fn remote_address_no_header_uses_remote_addr() {
        // tr := makeTrackerRequest("127.0.0.1:444", "", "", time.Now())
        // remoteHost derived from remoteAddr: "127.0.0.1"
        // require.Equal(t, "127.0.0.1:444", tr.remoteAddress())
        assert_eq!(
            remote_address("127.0.0.1:444", "127.0.0.1", None),
            "127.0.0.1:444"
        );
    }

    #[test]
    fn remote_address_proxy_remote_host_used_when_it_disagrees() {
        // remoteHost set to something else via X-Forwarded-For HTTP headers.
        // require.Equal(t, "10.0.0.1", tr.remoteAddress())
        assert_eq!(
            remote_address("127.0.0.1:444", "10.0.0.1", None),
            "10.0.0.1"
        );
    }

    #[test]
    fn remote_address_header_used_when_hostname_matches_remote_host() {
        // otherPublicAddr is set via X-Algorand-Location HTTP header and
        // matches to the remoteHost.
        // require.Equal(t, "10.0.0.1:555", tr.remoteAddress())
        assert_eq!(
            remote_address("127.0.0.1:444", "10.0.0.1", Some("10.0.0.1:555")),
            "10.0.0.1:555"
        );
    }

    #[test]
    fn remote_address_header_ignored_when_hostname_does_not_match() {
        // otherPublicAddr does not match remoteHost -- ignored, falls back
        // to remoteAddr (whose hostname matches remoteHost here).
        // require.Equal(t, "127.0.0.1:444", tr.remoteAddress())
        assert_eq!(
            remote_address("127.0.0.1:444", "127.0.0.1", Some("127.0.0.99:555")),
            "127.0.0.1:444"
        );
    }

    #[test]
    fn remote_address_unparseable_remote_addr_falls_back_to_remote_host() {
        assert_eq!(
            remote_address("not a valid addr :: at all", "10.0.0.1", None),
            "10.0.0.1"
        );
    }

    #[test]
    fn remote_address_empty_header_ignored() {
        assert_eq!(
            remote_address("127.0.0.1:444", "127.0.0.1", Some("")),
            "127.0.0.1:444"
        );
    }
}
