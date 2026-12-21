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

//! Dials from the port that the host listens on, as go-libp2p does
//! (`p2p/net/reuseport` and `p2p/transport/tcp`).
//!
//! Other nodes then see the host at the address it can be dialed at, also
//! through a NAT that keeps the port. [`crate::observed_addrs`] needs the
//! addresses of a dialed connection for that. rust-libp2p reports the address
//! that was dialed only, which can be a DNS name, so [`Tracked`] hands them to
//! the host through [`Dials`].

use std::collections::HashMap;
use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};

use futures_util::future::BoxFuture;
use futures_util::FutureExt;
use libp2p::core::transport::{DialOpts, ListenerId, PortUse, TransportError, TransportEvent};
use libp2p::core::{Endpoint, Transport};
use libp2p::multiaddr::Protocol;
use libp2p::swarm::{
    dummy, ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent,
    THandlerOutEvent, ToSwarm,
};
use libp2p::tcp::{self, tokio::TcpStream};
use libp2p::{dns, Multiaddr, PeerId};

#[derive(Default)]
struct State {
    /// The connection that the swarm is about to dial.
    next: Option<ConnectionId>,
    /// The local and the remote address of the dials that reached the peer.
    addrs: HashMap<(ConnectionId, Multiaddr), (Multiaddr, Multiaddr)>,
}

/// The addresses of the dialed connections. As a behaviour it learns which
/// connection the swarm dials next: the swarm asks its behaviours for addresses
/// right before it calls the transport.
#[derive(Clone, Default)]
pub struct Dials(Arc<Mutex<State>>);

impl Dials {
    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().expect("dials mutex poisoned")
    }

    /// The local and the remote address of the connection that was dialed at
    /// `dialed` (go: `LocalMultiaddr` and `RemoteMultiaddr` of the connection).
    pub(crate) fn addrs(
        &self,
        id: ConnectionId,
        dialed: &Multiaddr,
    ) -> Option<(Multiaddr, Multiaddr)> {
        let key = (id, without_peer_id(dialed.clone()));
        self.state().addrs.get(&key).cloned()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.state().addrs.len()
    }

    /// Forgets the addresses of a dial that has ended.
    pub(crate) fn ended(&self, id: ConnectionId) {
        self.state().addrs.retain(|(dial, _), _| *dial != id);
    }
}

fn without_peer_id(mut addr: Multiaddr) -> Multiaddr {
    if matches!(addr.iter().last(), Some(Protocol::P2p(_))) {
        addr.pop();
    }
    addr
}

impl NetworkBehaviour for Dials {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = Infallible;

    fn handle_pending_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        _: Option<PeerId>,
        _: &[Multiaddr],
        _: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        self.state().next = Some(connection_id);
        Ok(Vec::new())
    }

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(dummy::ConnectionHandler)
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(dummy::ConnectionHandler)
    }

    fn on_swarm_event(&mut self, _: FromSwarm) {}

    fn on_connection_handler_event(
        &mut self,
        _: PeerId,
        _: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        match event {}
    }

    fn poll(&mut self, _: &mut Context<'_>) -> Poll<ToSwarm<Infallible, THandlerInEvent<Self>>> {
        Poll::Pending
    }
}

/// The transport of the host (go: `tcp.NewTCPTransport` and the resolver of the
/// swarm).
pub(crate) fn transport(dials: Dials) -> Tracked<dns::tokio::Transport<ReusePort>> {
    let dns = dns::tokio::Transport::system(ReusePort::new()).unwrap_or_else(|error| {
        tracing::warn!(%error, "no system DNS configuration, using the default resolver");
        let (config, opts) = (dns::ResolverConfig::default(), dns::ResolverOpts::default());
        dns::tokio::Transport::custom(ReusePort::new(), config, opts)
    });
    Tracked { inner: dns, dials }
}

/// Records the addresses of the connections that `T` dials.
pub(crate) struct Tracked<T> {
    inner: T,
    dials: Dials,
}

impl<T> Transport for Tracked<T>
where
    T: Transport<Output = TcpStream> + Unpin,
    T::Dial: Send + 'static,
{
    type Output = TcpStream;
    type Error = T::Error;
    type ListenerUpgrade = T::ListenerUpgrade;
    type Dial = BoxFuture<'static, Result<TcpStream, T::Error>>;

    fn listen_on(
        &mut self,
        id: ListenerId,
        addr: Multiaddr,
    ) -> Result<(), TransportError<T::Error>> {
        self.inner.listen_on(id, addr)
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.inner.remove_listener(id)
    }

    fn dial(
        &mut self,
        addr: Multiaddr,
        opts: DialOpts,
    ) -> Result<Self::Dial, TransportError<T::Error>> {
        let dial = self.inner.dial(addr.clone(), opts)?;
        let connection = self.dials.state().next;
        let dials = self.dials.clone();
        Ok(async move {
            let stream = dial.await?;
            let tcp = &stream.0;
            if let (Some(connection), Ok(local), Ok(remote)) =
                (connection, tcp.local_addr(), tcp.peer_addr())
            {
                let key = (connection, without_peer_id(addr));
                let addrs = (tcp_multiaddr(local), tcp_multiaddr(remote));
                dials.state().addrs.insert(key, addrs);
            }
            Ok(stream)
        }
        .boxed())
    }

    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, T::Error>> {
        Pin::new(&mut self.inner).poll(cx)
    }
}

/// A TCP transport that dials from the port it listens on.
pub(crate) struct ReusePort {
    tcp: tcp::tokio::Transport,
    /// The addresses given to `listen_on`.
    listeners: HashMap<ListenerId, IpAddr>,
}

impl ReusePort {
    fn new() -> Self {
        Self {
            tcp: tcp::tokio::Transport::new(tcp::Config::default()),
            listeners: HashMap::new(),
        }
    }

    /// Whether a dial to `remote` uses the port of a listener (go
    /// `dialer.DialContext`): one at the address that the system sends from, at
    /// a loopback address if `remote` is one, or at all addresses.
    fn has_listener_for(&self, remote: IpAddr) -> bool {
        let source = std::cell::LazyCell::new(|| source_addr(remote));
        self.listeners.values().any(|ip| {
            ip.is_ipv4() == remote.is_ipv4()
                && (ip.is_unspecified()
                    || if ip.is_loopback() {
                        remote.is_loopback()
                    } else {
                        *source == Some(*ip)
                    })
        })
    }
}

/// The address that the system sends to `remote` from. Sends nothing.
fn source_addr(remote: IpAddr) -> Option<IpAddr> {
    let any: IpAddr = match remote {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind((any, 0)).ok()?;
    socket.connect((remote, 1)).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

/// go `tryLinger(conn, 0)`: a closed connection does not stay in TIME-WAIT, so
/// that the next dial can use the port again.
fn no_linger(stream: TcpStream) -> TcpStream {
    let _ = stream.0.set_zero_linger();
    stream
}

fn ip_of(addr: &Multiaddr) -> Option<IpAddr> {
    match addr.iter().next()? {
        Protocol::Ip4(ip) => Some(ip.into()),
        Protocol::Ip6(ip) => Some(ip.into()),
        _ => None,
    }
}

fn tcp_multiaddr(addr: SocketAddr) -> Multiaddr {
    Multiaddr::from(addr.ip()).with(Protocol::Tcp(addr.port()))
}

impl Transport for ReusePort {
    type Output = TcpStream;
    type Error = io::Error;
    type ListenerUpgrade = BoxFuture<'static, io::Result<TcpStream>>;
    type Dial = BoxFuture<'static, io::Result<TcpStream>>;

    fn listen_on(
        &mut self,
        id: ListenerId,
        addr: Multiaddr,
    ) -> Result<(), TransportError<io::Error>> {
        let ip = ip_of(&addr);
        self.tcp.listen_on(id, addr)?;
        self.listeners.extend(ip.map(|ip| (id, ip)));
        Ok(())
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.listeners.remove(&id);
        self.tcp.remove_listener(id)
    }

    fn dial(
        &mut self,
        addr: Multiaddr,
        mut opts: DialOpts,
    ) -> Result<Self::Dial, TransportError<io::Error>> {
        if !ip_of(&addr).is_some_and(|ip| self.has_listener_for(ip)) {
            opts.port_use = PortUse::New;
        }
        let dial = self.tcp.dial(addr.clone(), opts)?;
        Ok(async move {
            let stream = match dial.await {
                // go `reuseErrShouldRetry`: there may be a connection with the
                // same addresses. go wraps the error of the system, which this
                // function does not look into, so that it is true for all but
                // timeouts.
                Err(error)
                    if opts.port_use == PortUse::Reuse
                        && error.kind() != io::ErrorKind::TimedOut =>
                {
                    tracing::debug!(%addr, %error, "failed to reuse the port, trying a random one");
                    opts.port_use = PortUse::New;
                    let mut tcp = tcp::tokio::Transport::new(tcp::Config::default());
                    let dial = tcp.dial(addr.clone(), opts).map_err(|error| match error {
                        TransportError::Other(error) => error,
                        error => io::Error::other(error),
                    })?;
                    dial.await?
                }
                stream => stream?,
            };
            Ok(no_linger(stream))
        }
        .boxed())
    }

    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, io::Error>> {
        let event = std::task::ready!(Pin::new(&mut self.tcp).poll(cx));
        if let TransportEvent::ListenerClosed { listener_id, .. } = &event {
            self.listeners.remove(listener_id);
        }
        Poll::Ready(event.map_upgrade(|upgrade| upgrade.map(|s| s.map(no_linger)).boxed()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The cases of go `dialer.DialContext`.
    #[test]
    fn listener_decides_about_the_port() {
        for (listen, remote, reuse) in [
            (vec![], "127.0.0.1", false),
            (vec!["0.0.0.0"], "127.0.0.1", true),
            (vec!["0.0.0.0"], "8.8.8.8", true),
            (vec!["0.0.0.0"], "::1", false),
            (vec!["::"], "::1", true),
            (vec!["127.0.0.1"], "127.0.0.1", true),
            (vec!["127.0.0.1"], "8.8.8.8", false),
            // Not an address of this machine, so nothing is sent from it.
            (vec!["203.0.113.7"], "127.0.0.1", false),
            (vec!["203.0.113.7"], "8.8.8.8", false),
            (vec!["203.0.113.7", "0.0.0.0"], "8.8.8.8", true),
        ] {
            let mut transport = ReusePort::new();
            for ip in &listen {
                let ip = ip.parse().unwrap();
                transport.listeners.insert(ListenerId::next(), ip);
            }
            let got = transport.has_listener_for(remote.parse().unwrap());
            assert_eq!(got, reuse, "{listen:?} {remote}");
        }
    }

    /// A transport that listens at a loopback port, and its address.
    async fn listening() -> (ReusePort, Multiaddr) {
        let mut transport = ReusePort::new();
        let any = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
        transport.listen_on(ListenerId::next(), any).unwrap();
        loop {
            let event = std::future::poll_fn(|cx| Pin::new(&mut transport).poll(cx)).await;
            if let TransportEvent::NewAddress { listen_addr, .. } = event {
                return (transport, listen_addr);
            }
        }
    }

    const OPTS: DialOpts = DialOpts {
        role: Endpoint::Dialer,
        port_use: PortUse::Reuse,
    };

    // go `tryLinger(conn, 0)`, for dialed and accepted connections.
    #[tokio::test]
    async fn connections_do_not_linger() {
        let (mut dialer, own) = listening().await;
        let (mut server, addr) = listening().await;
        let dialed = tokio::spawn(dialer.dial(addr, OPTS).unwrap());
        let event = std::future::poll_fn(|cx| Pin::new(&mut server).poll(cx)).await;
        let (upgrade, from) = event.into_incoming().unwrap();
        assert_eq!(from, own);
        for stream in [upgrade.await, dialed.await.unwrap()] {
            let linger = stream.unwrap().0.linger().unwrap();
            assert_eq!(linger, Some(std::time::Duration::ZERO));
        }
    }

    // go `reuseDial`. The first dial fails because nothing listens yet; it does
    // when the second one starts.
    #[tokio::test]
    async fn failed_dial_is_repeated_from_a_random_port() {
        for port_use in [PortUse::Reuse, PortUse::New] {
            let (mut dialer, own) = listening().await;
            let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = closed.local_addr().unwrap();
            drop(closed);
            let opts = DialOpts { port_use, ..OPTS };
            let mut dial = dialer.dial(tcp_multiaddr(addr), opts).unwrap();
            // The first dial starts, and is refused right away.
            assert!(futures_util::poll!(&mut dial).is_pending());
            let server = std::net::TcpListener::bind(addr).unwrap();
            let result = dial.await;
            if port_use == PortUse::New {
                assert!(result.is_err());
                continue;
            }
            let from = result.unwrap().0.local_addr().unwrap();
            assert_ne!(tcp_multiaddr(from), own);
            assert_eq!(server.accept().unwrap().1, from);
        }
    }

    #[test]
    fn peer_id_is_not_part_of_the_dialed_address() {
        let addr: Multiaddr = "/ip4/1.2.3.4/tcp/1".parse().unwrap();
        let with_peer = addr.clone().with(Protocol::P2p(PeerId::random()));
        assert_eq!(without_peer_id(with_peer), addr);
        assert_eq!(without_peer_id(addr.clone()), addr);
    }
}
