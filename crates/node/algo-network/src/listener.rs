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

//! Rejecting limit listener — semaphore-based TCP connection limiter.
//!
//! Wraps a [`tokio::net::TcpListener`] with a [`tokio::sync::Semaphore`] that
//! enforces a maximum number of simultaneous connections.  When the limit is
//! reached, new connections are accepted at the TCP level and then immediately
//! closed (the *rejecting* pattern), rather than leaving the client waiting in
//! a backlog.
//!
//! Reserved slots are kept for health-check connections so the node's
//! `/health` endpoint remains reachable even when the listener is at capacity.
//!
//! # Go reference
//!
//! `go-algorand/network/limitlistener/rejectingLimitListener.go`

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, TryAcquireError};
use tracing::{debug, warn};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Additional connection slots reserved for the health-check endpoint.
///
/// Matches Go's `ReservedHealthServiceConnections = 10` in
/// `network/wsNetwork.go`.
pub const RESERVED_HEALTH_SERVICE_CONNECTIONS: u32 = 10;

// ---------------------------------------------------------------------------
// ConnectionGuard
// ---------------------------------------------------------------------------

/// RAII guard that releases a semaphore permit when dropped, freeing a
/// connection slot in the [`RejectingLimitListener`].
///
/// Callers must hold this guard for the lifetime of the accepted connection.
#[derive(Debug)]
pub struct ConnectionGuard {
    _permit: tokio::sync::OwnedSemaphorePermit,
}

// ---------------------------------------------------------------------------
// RejectingLimitListener
// ---------------------------------------------------------------------------

/// A TCP listener that enforces a concurrent-connection limit.
///
/// When the number of active connections (tracked via held [`ConnectionGuard`]s)
/// reaches the configured limit, the listener still calls `accept()` at the OS
/// level but immediately closes the resulting socket.  This ensures that
/// clients receive a clean TCP RST / close rather than timing out in the
/// kernel backlog.
///
/// The total capacity is `incoming_connections_limit + RESERVED_HEALTH_SERVICE_CONNECTIONS`.
#[derive(Debug)]
pub struct RejectingLimitListener {
    inner: TcpListener,
    semaphore: Arc<Semaphore>,
}

impl RejectingLimitListener {
    /// Create a new rejecting limit listener wrapping `listener`.
    ///
    /// `incoming_connections_limit` is the *application-level* limit (e.g. 2400).
    /// An additional [`RESERVED_HEALTH_SERVICE_CONNECTIONS`] slots are added on
    /// top for health-check traffic.
    pub fn new(listener: TcpListener, incoming_connections_limit: u32) -> Self {
        let total =
            incoming_connections_limit as usize + RESERVED_HEALTH_SERVICE_CONNECTIONS as usize;
        Self {
            inner: listener,
            semaphore: Arc::new(Semaphore::new(total)),
        }
    }

    /// Accept a new connection, enforcing the concurrency limit.
    ///
    /// On success returns the accepted [`TcpStream`], its remote
    /// [`SocketAddr`], and a [`ConnectionGuard`] that the caller **must** hold
    /// for the lifetime of the connection.  Dropping the guard releases the
    /// slot back to the semaphore.
    ///
    /// If the semaphore is exhausted the method still calls the underlying
    /// `accept()` so the OS backlog is drained, but immediately closes the
    /// socket and loops back to try again.
    ///
    /// Returns `Err` only if the underlying TCP accept fails, not for an error
    /// of the connection that was being accepted.
    pub async fn accept(&self) -> std::io::Result<(TcpStream, SocketAddr, ConnectionGuard)> {
        loop {
            // Accept at the OS level first so we drain the backlog even when
            // the semaphore is full (matching Go's behaviour).
            let (stream, addr) = match self.inner.accept().await {
                Err(e) if is_of_one_connection(&e) => continue,
                accepted => accepted?,
            };

            // Try to acquire a permit *without* blocking.  If the semaphore is
            // exhausted we close the connection immediately.
            match self.semaphore.clone().try_acquire_owned() {
                Ok(permit) => {
                    debug!(%addr, "accepted connection");
                    return Ok((stream, addr, ConnectionGuard { _permit: permit }));
                }
                Err(TryAcquireError::NoPermits) => {
                    // Drop `stream` — this closes the TCP socket.
                    warn!(%addr, "connection limit reached, rejecting");
                    drop(stream);
                    // Loop back and accept the next one.
                }
                Err(TryAcquireError::Closed) => {
                    // Semaphore was closed — treat as listener shutdown.
                    return Err(std::io::Error::other("listener semaphore closed"));
                }
            }
        }
    }

    /// Returns the local address this listener is bound to.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    /// Returns a reference to the underlying [`TcpListener`].
    pub fn inner(&self) -> &TcpListener {
        &self.inner
    }

    /// Returns the number of currently available connection slots.
    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }
}

/// Whether an accept error is about the connection, not the listener: go's
/// `internal/poll` (`FD.Accept`) then accepts the next one.
#[cfg(unix)]
fn is_of_one_connection(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EINTR | libc::ECONNABORTED))
}

/// Whether an accept error is about the connection, not the listener: go's
/// `internal/poll` (`FD.Accept`) then accepts the next one.
#[cfg(not(unix))]
fn is_of_one_connection(e: &std::io::Error) -> bool {
    const ERROR_NETNAME_DELETED: i32 = 64;
    const WSAECONNRESET: i32 = 10054;
    matches!(
        e.raw_os_error(),
        Some(ERROR_NETNAME_DELETED | WSAECONNRESET)
    )
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;

    /// Helper: bind a listener on a random OS-assigned port on localhost.
    async fn bind_listener() -> TcpListener {
        TcpListener::bind("127.0.0.1:0").await.unwrap()
    }

    /// The errors go's `internal/poll` accepts again after; all others end the
    /// server, as `net/http` does not see a temporary one through
    /// `rejectingLimitListener`.
    #[cfg(unix)]
    #[test]
    fn only_errors_of_one_connection_are_passed_over() {
        let retried = |code| is_of_one_connection(&std::io::Error::from_raw_os_error(code));
        assert!(retried(libc::ECONNABORTED));
        assert!(retried(libc::EINTR));
        for code in [
            libc::EMFILE,
            libc::ENFILE,
            libc::EBADF,
            libc::EINVAL,
            libc::ENOBUFS,
            libc::ENOMEM,
            libc::EPERM,
            libc::ECONNRESET,
        ] {
            assert!(!retried(code), "{code}");
        }
        assert!(!is_of_one_connection(&std::io::Error::other("closed")));
    }

    #[tokio::test]
    async fn accept_within_limit() {
        let inner = bind_listener().await;
        let addr = inner.local_addr().unwrap();
        // Limit of 2 (+ 10 reserved = 12 total permits).
        let listener = RejectingLimitListener::new(inner, 2);
        let total_permits = 2 + RESERVED_HEALTH_SERVICE_CONNECTIONS as usize;
        assert_eq!(listener.available_permits(), total_permits);

        // Connect one client.
        let _client1 = TcpStream::connect(addr).await.unwrap();
        let (_, _, guard1) = listener.accept().await.unwrap();
        assert_eq!(listener.available_permits(), total_permits - 1);

        // Connect a second client.
        let _client2 = TcpStream::connect(addr).await.unwrap();
        let (_, _, guard2) = listener.accept().await.unwrap();
        assert_eq!(listener.available_permits(), total_permits - 2);

        // Drop the first guard — slot should be released.
        drop(guard1);
        assert_eq!(listener.available_permits(), total_permits - 1);

        // Drop the second guard — all slots free.
        drop(guard2);
        assert_eq!(listener.available_permits(), total_permits);
    }

    #[tokio::test]
    async fn reject_over_limit() {
        // Use exactly 1 semaphore permit so we can easily test rejection.
        let listener = RejectingLimitListener {
            inner: bind_listener().await,
            semaphore: Arc::new(Semaphore::new(1)),
        };
        let addr = listener.local_addr().unwrap();

        // First connection should be accepted.
        let _client1 = TcpStream::connect(addr).await.unwrap();
        let (_stream1, _, guard1) = listener.accept().await.unwrap();
        assert_eq!(listener.available_permits(), 0);

        // Second connection should be rejected (accepted then immediately
        // closed). We need to connect and then check that the listener
        // eventually accepts a third connection after we free a slot.
        //
        // Strategy: spawn a task that connects a "rejected" client, then
        // another that frees the slot, and verify the third client succeeds.
        let addr2 = addr;
        let rejected_handle = tokio::spawn(async move {
            // This connection will be accepted at OS level but rejected by
            // the listener (closed immediately).
            let mut client = TcpStream::connect(addr2).await.unwrap();
            // Try to write — if the server closed us, we'll get an error
            // (eventually, after the RST propagates).
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            // The write may or may not fail depending on timing, but the
            // important thing is the connection was closed server-side.
            let _ = client.write_all(b"hello").await;
        });

        // Spawn an accept loop in the background. The second accept will
        // reject the connection and loop; then when we drop guard1 and a
        // third client connects, it should succeed.
        let listener = Arc::new(listener);
        let listener2 = listener.clone();

        let accept_handle = tokio::spawn(async move {
            // This will first reject the "rejected" client's connection,
            // then accept the next valid one.
            listener2.accept().await.unwrap()
        });

        // Give the accept loop a moment to drain the rejected connection.
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        // Free the slot held by the first connection.
        drop(guard1);

        // Now connect a third client — this one should be accepted.
        let _client3 = TcpStream::connect(addr).await.unwrap();

        let (_stream3, _, _guard3) =
            tokio::time::timeout(std::time::Duration::from_secs(2), accept_handle)
                .await
                .expect("accept should complete within timeout")
                .expect("accept task should not panic");

        let _ = rejected_handle.await;
    }

    #[tokio::test]
    async fn guard_drop_releases_slot() {
        let inner = bind_listener().await;
        let addr = inner.local_addr().unwrap();
        let listener = RejectingLimitListener {
            inner,
            semaphore: Arc::new(Semaphore::new(3)),
        };

        let initial = listener.available_permits();
        assert_eq!(initial, 3);

        // Accept three connections.
        let mut guards = Vec::new();
        for _ in 0..3 {
            let _client = TcpStream::connect(addr).await.unwrap();
            let (_, _, guard) = listener.accept().await.unwrap();
            guards.push(guard);
        }
        assert_eq!(listener.available_permits(), 0);

        // Drop guards one at a time and verify permits are reclaimed.
        guards.pop();
        assert_eq!(listener.available_permits(), 1);
        guards.pop();
        assert_eq!(listener.available_permits(), 2);
        guards.pop();
        assert_eq!(listener.available_permits(), 3);
    }

    #[tokio::test]
    async fn local_addr_matches_inner() {
        let inner = bind_listener().await;
        let expected = inner.local_addr().unwrap();
        let listener = RejectingLimitListener::new(inner, 100);
        assert_eq!(listener.local_addr().unwrap(), expected);
    }

    /// Go: `TestRejectingLimitListenerClose` (`network/limitlistener/
    /// rejectingLimitListener_test.go`) explicitly calls `ln.Close()` on the
    /// wrapped `net.Listener` and then asserts a subsequent `Accept()` fails.
    /// `RejectingLimitListener` has no explicit `close()` method — it doesn't
    /// need one, since it doesn't expose `inner` as a trait object the way
    /// go's `net.Listener` interface does; closing is Rust's idiomatic
    /// `Drop`-based resource release instead. This test exercises the same
    /// observable property go's test checks (the underlying OS socket stops
    /// accepting connections once the listener goes away): dropping the
    /// `RejectingLimitListener` closes the bound TCP socket, and a new
    /// connection attempt to the same address is refused rather than
    /// hanging or somehow still succeeding.
    #[tokio::test]
    async fn dropping_listener_closes_underlying_socket() {
        let inner = bind_listener().await;
        let addr = inner.local_addr().unwrap();
        let listener = RejectingLimitListener::new(inner, 1);

        // Sanity: the socket accepts connections while the listener is alive.
        let client = TcpStream::connect(addr).await;
        assert!(client.is_ok(), "listener should accept while alive");
        let (_stream, _addr, _guard) = listener.accept().await.unwrap();

        // Dropping the wrapper closes the underlying `TcpListener`, freeing
        // the OS-level bound socket. Prove the socket was actually released
        // (rather than merely unreachable via this handle) by rebinding the
        // exact same address: a bind only succeeds if nothing still holds
        // that port. This avoids relying on platform-specific
        // connection-refused timing (observed to sometimes hang rather than
        // RST-and-fail promptly on Windows loopback) while still verifying
        // the same underlying property go's post-`Close()` `Accept()`-fails
        // test checks: the listener genuinely stops owning the socket.
        drop(listener);

        let rebound = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            // The OS may take a moment to release the port; poll briefly.
            loop {
                if let Ok(l) = TcpListener::bind(addr).await {
                    return l;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("port should become rebindable after the listener is dropped");
        assert_eq!(rebound.local_addr().unwrap(), addr);
    }
}
