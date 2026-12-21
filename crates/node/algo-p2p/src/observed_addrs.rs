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

//! The addresses that other nodes observed for this node: a port of
//! go-libp2p's `p2p/host/observedaddrs/manager.go` (MIT License, Copyright (c)
//! 2014 Juan Batiz-Benet).
//!
//! A peer reports in `identify` the address it sees this node at. An address
//! that [`ACTIVATION_THRESH`] different observers reported is announced next to
//! the ones the node listens on, which is how a node behind a NAT, or in a
//! container with a mapped port, gets a dialable address.
//!
//! Only the part of go's manager that decides about addresses is here: its NAT
//! type detection feeds go-libp2p's hole punching, which go-algorand does not
//! use.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};

use libp2p::multiaddr::Protocol;
use libp2p::swarm::ConnectionId;
use libp2p::Multiaddr;

use crate::conn_limits::{is_ip_unspecified, is_nat64};

/// go `ActivationThresh`: the number of observers that make an address valid.
const ACTIVATION_THRESH: usize = 4;

/// go `maxExternalThinWaistAddrsPerLocalAddr` (and
/// `maxObservedAddrsPerListenAddr`, which has the same value).
const MAX_EXTERNAL_ADDRS_PER_LOCAL_ADDR: usize = 3;

/// Splits off the IP address and the TCP or UDP port at the start of `addr` (go
/// `thinWaistForm`).
fn thin_waist(addr: &Multiaddr) -> Option<(Multiaddr, Multiaddr)> {
    let mut parts = addr.iter();
    let (ip, port) = (parts.next()?, parts.next()?);
    if !matches!(ip, Protocol::Ip4(_) | Protocol::Ip6(_))
        || !matches!(port, Protocol::Tcp(_) | Protocol::Udp(_))
    {
        return None;
    }
    Some((Multiaddr::empty().with(ip).with(port), parts.collect()))
}

/// The first component of `addr` as an IP address, an IPv4-mapped one as IPv4.
fn ip_of(addr: &Multiaddr) -> Option<IpAddr> {
    let first = addr.iter().find(|p| !matches!(p, Protocol::Ip6zone(_)))?;
    match first {
        Protocol::Ip4(ip) => Some(ip.into()),
        Protocol::Ip6(ip) => Some(IpAddr::V6(ip).to_canonical()),
        _ => None,
    }
}

/// Who counts as one observer at `remote`: an IPv4 address or an IPv6 /56 (go
/// `getObserver`).
fn observer(remote: &Multiaddr) -> Option<IpAddr> {
    Some(match ip_of(remote)? {
        IpAddr::V6(ip) => Ipv6Addr::from(u128::from(ip) & !(u128::MAX >> 56)).into(),
        ip => ip,
    })
}

/// Whether both thin waist addresses use the same protocols (go
/// `hasConsistentTransport`).
fn same_transport(a: &Multiaddr, b: &Multiaddr) -> bool {
    a.protocol_stack().eq(b.protocol_stack())
}

/// The connections of each observer that reported an address.
type Observers = HashMap<IpAddr, usize>;

/// An open connection.
struct Connection {
    /// Thin waist of this node's end.
    local: Multiaddr,
    observer: IpAddr,
    /// Thin waist that the peer reported last.
    observed: Option<Multiaddr>,
}

/// See this module's doc comment.
#[derive(Default)]
pub(crate) struct ObservedAddrs {
    /// Local thin waist => observed thin waist => its observers.
    external: HashMap<Multiaddr, HashMap<Multiaddr, Observers>>,
    connections: HashMap<ConnectionId, Connection>,
}

impl ObservedAddrs {
    /// A connection between `local` and `remote` was opened.
    pub(crate) fn connected(&mut self, id: ConnectionId, local: &Multiaddr, remote: &Multiaddr) {
        let (Some((local, _)), Some(observer)) = (thin_waist(local), observer(remote)) else {
            return;
        };
        let connection = Connection {
            local,
            observer,
            observed: None,
        };
        self.connections.insert(id, connection);
    }

    #[cfg(test)]
    pub(crate) fn local_addr(&self, id: ConnectionId) -> Option<&Multiaddr> {
        Some(&self.connections.get(&id)?.local)
    }

    /// The connection was closed (go `removeConn`).
    pub(crate) fn closed(&mut self, id: ConnectionId) {
        if let Some(connection) = self.connections.remove(&id) {
            if let Some(observed) = &connection.observed {
                self.forget(&connection.local, observed, connection.observer);
            }
        }
    }

    /// The peer of the connection sees this node, which listens on `listen`, at
    /// `observed` (go `maybeRecordObservation`).
    pub(crate) fn observe(&mut self, id: ConnectionId, observed: &Multiaddr, listen: &[Multiaddr]) {
        let Some(connection) = self.connections.get_mut(&id) else {
            return;
        };
        let not_ours = match ip_of(observed) {
            Some(ip) => ip.is_loopback() || matches!(ip, IpAddr::V6(ip) if is_nat64(ip)),
            None => true,
        };
        if not_ours || observed.iter().any(|p| p == Protocol::P2pCircuit) {
            return;
        }
        let mut listen = listen.iter().filter_map(thin_waist);
        if !listen.any(|(listen, _)| listen == connection.local) {
            return;
        }
        let Some((observed, _)) = thin_waist(observed) else {
            return;
        };
        if !same_transport(&connection.local, &observed)
            || connection.observed.as_ref() == Some(&observed)
        {
            return;
        }

        let (local, observer) = (connection.local.clone(), connection.observer);
        if let Some(previous) = connection.observed.replace(observed.clone()) {
            self.forget(&local, &previous, observer);
        }
        let observers = self.external.entry(local).or_default();
        let count = observers.entry(observed).or_default();
        *count.entry(observer).or_default() += 1;
    }

    /// Removes one report of `observed` (go `removeExternalAddrsUnlocked`).
    fn forget(&mut self, local: &Multiaddr, observed: &Multiaddr, observer: IpAddr) {
        let Some(external) = self.external.get_mut(local) else {
            return;
        };
        if let Some(observers) = external.get_mut(observed) {
            if let Some(count) = observers.get_mut(&observer) {
                *count -= 1;
                if *count == 0 {
                    observers.remove(&observer);
                }
            }
            if observers.is_empty() {
                external.remove(observed);
            }
        }
        if external.is_empty() {
            self.external.remove(local);
        }
    }

    /// The valid observed addresses of a node that listens on `listen`, without
    /// duplicates (go `appendObservedAddrs`).
    pub(crate) fn addrs(&self, listen: &[Multiaddr]) -> Vec<Multiaddr> {
        let mut addrs: Vec<_> = listen.iter().flat_map(|a| self.addrs_for(a)).collect();
        addrs.retain(|addr| !is_ip_unspecified(addr));
        addrs.sort();
        addrs.dedup();
        addrs
    }

    /// The valid observed addresses of `listen`, the ones with the most
    /// observers first (go `AddrsFor`).
    fn addrs_for(&self, listen: &Multiaddr) -> Vec<Multiaddr> {
        let Some((local, rest)) = thin_waist(listen) else {
            return Vec::new();
        };
        let mut valid: Vec<_> = self
            .external
            .get(&local)
            .into_iter()
            .flatten()
            .map(|(observed, observers)| (observers.len(), observed))
            .filter(|(observers, _)| *observers >= ACTIVATION_THRESH)
            .collect();
        valid.sort_by(|(a, a_addr), (b, b_addr)| b.cmp(a).then_with(|| a_addr.cmp(b_addr)));
        valid.truncate(MAX_EXTERNAL_ADDRS_PER_LOCAL_ADDR);
        let join = |observed: &Multiaddr| rest.iter().fold(observed.clone(), Multiaddr::with);
        valid.into_iter().map(|(_, addr)| join(addr)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP4: &str = "/ip4/192.168.1.100/tcp/1";
    const TCP6: &str = "/ip6/2004::1/tcp/1";
    const QUIC4: &str = "/ip4/192.168.1.100/udp/1/quic-v1";

    fn ma(addr: &str) -> Multiaddr {
        addr.parse().unwrap()
    }

    fn listen() -> Vec<Multiaddr> {
        [TCP4, TCP6, QUIC4].map(ma).to_vec()
    }

    /// Opens connection `id` to `remote` at `local`, whose peer then reports
    /// `observed`.
    fn report(o: &mut ObservedAddrs, id: usize, local: &str, remote: &str, observed: &str) {
        let id = ConnectionId::new_unchecked(id);
        if !o.connections.contains_key(&id) {
            o.connected(id, &ma(local), &ma(remote));
        }
        o.observe(id, &ma(observed), &listen());
    }

    fn close(o: &mut ObservedAddrs, id: usize) {
        o.closed(ConnectionId::new_unchecked(id));
    }

    fn assert_empty(o: &ObservedAddrs) {
        assert!(o.external.is_empty() && o.connections.is_empty());
    }

    // go `TestObservedAddrsManager/Single_Observation`, plus the count before
    // the threshold.
    #[test]
    fn address_is_valid_from_four_observers_on() {
        let mut o = ObservedAddrs::default();
        for i in 1..=4 {
            assert!(o.addrs(&listen()).is_empty(), "{} observers", i - 1);
            let remote = format!("/ip4/1.2.3.{i}/tcp/1");
            report(&mut o, i, TCP4, &remote, "/ip4/2.2.2.2/tcp/2");
        }
        assert_eq!(o.addrs(&listen()), [ma("/ip4/2.2.2.2/tcp/2")]);
        close(&mut o, 1);
        assert!(o.addrs(&listen()).is_empty());
        (2..=4).for_each(|i| close(&mut o, i));
        assert_empty(&o);
    }

    // go `TestObservedAddrsManager/many_observed_addrs_output_size_limited`.
    #[test]
    fn at_most_three_addresses_per_listen_address() {
        let mut o = ObservedAddrs::default();
        for i in 0..40 {
            let remote = format!("/ip4/1.2.3.{i}/tcp/1");
            report(
                &mut o,
                i,
                TCP4,
                &remote,
                &format!("/ip4/2.2.2.{}/tcp/2", i % 6),
            );
        }
        // 0..=3 have seven observers, 4 and 5 have six.
        let expected = [0, 1, 2].map(|i| ma(&format!("/ip4/2.2.2.{i}/tcp/2")));
        assert_eq!(o.addrs_for(&ma(TCP4)), expected);
        // One more observer moves the last address to the front.
        for i in 40..42 {
            report(
                &mut o,
                i,
                TCP4,
                &format!("/ip4/1.2.3.{i}/tcp/1"),
                "/ip4/2.2.2.5/tcp/2",
            );
        }
        let expected = [5, 0, 1].map(|i| ma(&format!("/ip4/2.2.2.{i}/tcp/2")));
        assert_eq!(o.addrs_for(&ma(TCP4)), expected);
        (0..42).for_each(|i| close(&mut o, i));
        assert_empty(&o);
    }

    // go `TestObservedAddrsManager/SameObservers`.
    #[test]
    fn connections_of_one_observer_count_once() {
        let mut o = ObservedAddrs::default();
        let both = |o: &mut ObservedAddrs, i: usize| {
            for (id, port) in [(i, 1), (i + 10, 2)] {
                let remote = format!("/ip4/1.2.3.{i}/tcp/{port}");
                report(o, id, TCP4, &remote, "/ip4/2.2.2.2/tcp/2");
            }
        };
        (0..3).for_each(|i| both(&mut o, i));
        assert!(o.addrs(&listen()).is_empty());
        both(&mut o, 3);
        assert_eq!(o.addrs(&listen()), [ma("/ip4/2.2.2.2/tcp/2")]);
        // The second connection of each observer keeps the address.
        (0..4).for_each(|i| close(&mut o, i));
        assert_eq!(o.addrs(&listen()), [ma("/ip4/2.2.2.2/tcp/2")]);
        (10..14).for_each(|i| close(&mut o, i));
        assert_empty(&o);
    }

    // go `TestObservedAddrsManager/SameObserversDifferentAddrs`.
    #[test]
    fn one_observer_can_report_two_addresses() {
        let mut o = ObservedAddrs::default();
        for i in 0..4 {
            for (id, port) in [(i, 2), (i + 10, 3)] {
                let remote = format!("/ip4/1.2.3.{i}/tcp/{port}");
                report(
                    &mut o,
                    id,
                    TCP4,
                    &remote,
                    &format!("/ip4/2.2.2.2/tcp/{port}"),
                );
            }
        }
        let both = ["/ip4/2.2.2.2/tcp/2", "/ip4/2.2.2.2/tcp/3"].map(ma);
        assert_eq!(o.addrs(&listen()), both);
        (0..4).for_each(|i| close(&mut o, i));
        assert_eq!(o.addrs(&listen()), both[1..]);
        (10..14).for_each(|i| close(&mut o, i));
        assert_empty(&o);
    }

    // go `TestObservedAddrsManager/Old_observations_discarded`.
    #[test]
    fn new_report_replaces_the_old_one() {
        let mut o = ObservedAddrs::default();
        for observed in 0..10 {
            for i in 0..5 {
                let remote = format!("/ip4/1.2.3.{i}/tcp/1");
                report(
                    &mut o,
                    i,
                    TCP4,
                    &remote,
                    &format!("/ip4/2.2.2.{observed}/tcp/2"),
                );
            }
        }
        assert_eq!(o.external[&ma(TCP4)].len(), 1);
        assert_eq!(o.addrs(&listen()), [ma("/ip4/2.2.2.9/tcp/2")]);
        // An unknown connection changes nothing.
        close(&mut o, 77);
        assert_eq!(o.addrs(&listen()), [ma("/ip4/2.2.2.9/tcp/2")]);
        (0..5).for_each(|i| close(&mut o, i));
        assert_empty(&o);
    }

    // The checks of go `shouldRecordObservation`.
    #[test]
    fn unusable_reports_are_ignored() {
        let refused = [
            // Loopback, also as an IPv4-mapped address.
            (TCP4, "/ip4/127.0.0.1/tcp/2"),
            (TCP6, "/ip6/::1/tcp/2"),
            (TCP6, "/ip6/::ffff:127.0.0.1/tcp/2"),
            // NAT64.
            (TCP6, "/ip6/64:ff9b::102:304/tcp/2"),
            (TCP6, "/ip6/64:ff9b:1::102:304/tcp/2"),
            // Another transport than the connection's.
            (TCP4, "/ip4/2.2.2.2/udp/2"),
            (TCP4, "/ip6/2005::1/tcp/2"),
            // Not an IP address with a port.
            (TCP4, "/ip4/2.2.2.2"),
            (TCP4, "/dns4/example.com/tcp/2"),
            (TCP4, "/ip4/2.2.2.2/tcp/2/p2p-circuit"),
            // The connection did not come in at a listen address, as one that
            // the node dialed from another port.
            ("/ip4/192.168.1.100/tcp/50000", "/ip4/2.2.2.2/tcp/2"),
        ];
        for (local, observed) in refused {
            let mut o = ObservedAddrs::default();
            report(&mut o, 1, local, "/ip4/1.2.3.4/tcp/1", observed);
            assert!(o.external.is_empty(), "{local} {observed}");
        }
        // Closed before the report.
        let mut o = ObservedAddrs::default();
        o.observe(
            ConnectionId::new_unchecked(1),
            &ma("/ip4/2.2.2.2/tcp/2"),
            &listen(),
        );
        assert_empty(&o);
    }

    #[test]
    fn unspecified_address_is_not_announced() {
        let mut o = ObservedAddrs::default();
        for i in 0..4 {
            report(
                &mut o,
                i,
                TCP4,
                &format!("/ip4/1.2.3.{i}/tcp/1"),
                "/ip4/0.0.0.0/tcp/2",
            );
        }
        assert_eq!(o.addrs_for(&ma(TCP4)).len(), 1);
        assert!(o.addrs(&listen()).is_empty());
    }

    // `AddrsFor` appends what the listen address has after the port.
    #[test]
    fn rest_of_the_listen_address_is_kept() {
        let mut o = ObservedAddrs::default();
        for i in 0..4 {
            report(
                &mut o,
                i,
                QUIC4,
                &format!("/ip4/1.2.3.{i}/udp/1"),
                "/ip4/2.2.2.2/udp/2",
            );
        }
        assert_eq!(o.addrs(&listen()), [ma("/ip4/2.2.2.2/udp/2/quic-v1")]);
    }

    // go `TestObserver`.
    #[test]
    fn observer_is_an_ipv4_address_or_an_ipv6_prefix() {
        for (addr, want) in [
            ("/ip4/1.2.3.4/tcp/1", "1.2.3.4"),
            ("/ip4/192.168.0.1/tcp/1", "192.168.0.1"),
            ("/ip6/200::1/udp/1/quic-v1", "200::"),
            ("/ip6/::1/udp/1/quic-v1", "::"),
            // Not in go's table: the ends of a /56, and `net.IP.To4`.
            ("/ip6/2001:db8:0:1ff:ffff::1/tcp/1", "2001:db8:0:100::"),
            ("/ip6/::ffff:1.2.3.4/tcp/1", "1.2.3.4"),
        ] {
            assert_eq!(observer(&ma(addr)), Some(want.parse().unwrap()), "{addr}");
        }
    }
}
