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

//! The DHT behaviour of a [`crate::host::P2pHost`]: [`kad::Behaviour`] with
//! go-algorand's address filter around it.
//!
//! go installs `filterAddrs` as `dht.AddressFilter`, which kad-dht applies to
//! the addresses the node announces itself with and to those in messages of
//! other nodes; `PeersForCapability` adds `FilterProviderAddrs`. rust-libp2p has
//! no such option, so [`DhtBehaviour`] edits the messages that pass between the
//! wrapped behaviour and its connections. Announcements of other nodes are
//! filtered in [`crate::dht::accept_provider_record`].

use std::collections::{HashSet, VecDeque};
use std::ops::{Deref, DerefMut};
use std::task::{Context, Poll};

use libp2p::core::transport::PortUse;
use libp2p::core::Endpoint;
use libp2p::kad;
use libp2p::kad::store::MemoryStore;
use libp2p::swarm::behaviour::{ExternalAddrConfirmed, ExternalAddrExpired};
use libp2p::swarm::{
    ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent,
    THandlerOutEvent, ToSwarm,
};
use libp2p::{Multiaddr, PeerId};

use crate::conn_limits::address_filter;
use crate::dht::{filter_addrs, filter_provider_addrs, is_host_tcp_addr, strip_peer_id};

type Kad = kad::Behaviour<MemoryStore>;
/// The messages from the behaviour to a connection.
type ToConnection = THandlerInEvent<Kad>;
/// The messages from a connection to the behaviour.
type FromConnection = THandlerOutEvent<Kad>;

/// The number of found providers whose addresses are kept.
const MAX_FOUND_PROVIDERS: usize = 256;

/// See this module's doc comment.
pub struct DhtBehaviour {
    kad: Kad,
    /// Do not announce private addresses (go `needAddressFilter`).
    filter_private: bool,
    /// The addresses the node listens on.
    listen_addrs: HashSet<Multiaddr>,
    /// The addresses that other nodes observed for the node.
    observed_addrs: HashSet<Multiaddr>,
    /// The addresses that lookups returned for providers, latest last.
    found_providers: VecDeque<(PeerId, Vec<Multiaddr>)>,
}

impl DhtBehaviour {
    /// Wrap `kad`. `filter_private` removes private and unroutable addresses
    /// from the ones the node announces itself with.
    pub fn new(kad: Kad, filter_private: bool) -> Self {
        Self {
            kad,
            filter_private,
            listen_addrs: HashSet::new(),
            observed_addrs: HashSet::new(),
            found_providers: VecDeque::new(),
        }
    }

    /// The addresses that the last capability lookup returned for `peer` (go:
    /// the `peer.AddrInfo` of `PeersForCapability`).
    pub fn provider_addrs(&self, peer: &PeerId) -> &[Multiaddr] {
        self.found_providers
            .iter()
            .find(|(provider, _)| provider == peer)
            .map_or(&[], |(_, addrs)| addrs)
    }

    /// Whether the node announces itself with `addr`.
    fn announces(&self, addr: &Multiaddr) -> bool {
        is_host_tcp_addr(addr)
            && !(self.filter_private && address_filter(std::slice::from_ref(addr)).is_empty())
    }

    /// Keeps the addresses of a provider that a lookup found: kad reports the
    /// provider without them, and forgets them when the lookup ends.
    fn keep_provider_addrs(&mut self, provider: PeerId, addrs: Vec<Multiaddr>) {
        let addrs = filter_provider_addrs(addrs);
        if addrs.is_empty() {
            return;
        }
        self.found_providers.retain(|(peer, _)| *peer != provider);
        if self.found_providers.len() == MAX_FOUND_PROVIDERS {
            self.found_providers.pop_front();
        }
        self.found_providers.push_back((provider, addrs));
    }
}

/// `addrs` of `peer` as go sends and compares them.
fn strip_peer_ids(peer: &PeerId, addrs: &[Multiaddr]) -> Vec<Multiaddr> {
    let addrs = addrs.iter().cloned();
    addrs.map(|addr| strip_peer_id(peer, addr)).collect()
}

impl Deref for DhtBehaviour {
    type Target = Kad;

    fn deref(&self) -> &Kad {
        &self.kad
    }
}

impl DerefMut for DhtBehaviour {
    fn deref_mut(&mut self) -> &mut Kad {
        &mut self.kad
    }
}

impl NetworkBehaviour for DhtBehaviour {
    type ConnectionHandler = <Kad as NetworkBehaviour>::ConnectionHandler;
    type ToSwarm = kad::Event;

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.kad
            .handle_established_inbound_connection(connection_id, peer, local_addr, remote_addr)
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        role_override: Endpoint,
        port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.kad.handle_established_outbound_connection(
            connection_id,
            peer,
            addr,
            role_override,
            port_use,
        )
    }

    fn handle_pending_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        self.kad
            .handle_pending_inbound_connection(connection_id, local_addr, remote_addr)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        maybe_peer: Option<PeerId>,
        addresses: &[Multiaddr],
        effective_role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        let mut addrs = self.kad.handle_pending_outbound_connection(
            connection_id,
            maybe_peer,
            addresses,
            effective_role,
        )?;
        if let Some(peer) = maybe_peer {
            let known = strip_peer_ids(&peer, &addrs);
            let found = self.provider_addrs(&peer).iter();
            addrs.extend(found.filter(|addr| !known.contains(addr)).cloned());
        }
        Ok(addrs)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        // kad announces the node with its external addresses only, and
        // go-libp2p also with those it listens on. go drops an announcement
        // without an address. An address can be both, and stays until it is
        // neither.
        let event = match event {
            FromSwarm::NewListenAddr(e) => {
                self.listen_addrs.insert(e.addr.clone());
                FromSwarm::ExternalAddrConfirmed(ExternalAddrConfirmed { addr: e.addr })
            }
            FromSwarm::ExpiredListenAddr(e) => {
                self.listen_addrs.remove(e.addr);
                if self.observed_addrs.contains(e.addr) {
                    return;
                }
                FromSwarm::ExternalAddrExpired(ExternalAddrExpired { addr: e.addr })
            }
            FromSwarm::ExternalAddrConfirmed(e) => {
                self.observed_addrs.insert(e.addr.clone());
                event
            }
            FromSwarm::ExternalAddrExpired(e) => {
                self.observed_addrs.remove(e.addr);
                if self.listen_addrs.contains(e.addr) {
                    return;
                }
                event
            }
            event => event,
        };
        match event {
            FromSwarm::ExternalAddrConfirmed(e) if !self.announces(e.addr) => {}
            event => self.kad.on_swarm_event(event),
        }
    }

    fn on_connection_handler_event(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        mut event: THandlerOutEvent<Self>,
    ) {
        // go `maybeAddAddrs`. The peer IDs stay, as kad compares the addresses
        // with those of failed dials, which have them.
        match &mut event {
            FromConnection::FindNodeRes { closer_peers, .. }
            | FromConnection::GetRecordRes { closer_peers, .. } => {
                for peer in closer_peers {
                    let id = peer.node_id;
                    peer.multiaddrs
                        .retain(|addr| is_host_tcp_addr(&strip_peer_id(&id, addr.clone())));
                }
            }
            FromConnection::GetProvidersRes {
                closer_peers,
                provider_peers,
                ..
            } => {
                for peer in closer_peers.iter_mut().chain(provider_peers.iter_mut()) {
                    let id = peer.node_id;
                    peer.multiaddrs
                        .retain(|addr| is_host_tcp_addr(&strip_peer_id(&id, addr.clone())));
                }
                for peer in provider_peers {
                    let addrs = strip_peer_ids(&peer.node_id, &peer.multiaddrs);
                    self.keep_provider_addrs(peer.node_id, addrs);
                }
            }
            _ => {}
        }
        self.kad
            .on_connection_handler_event(peer_id, connection_id, event);
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        let mut event = std::task::ready!(self.kad.poll(cx));
        if let ToSwarm::NotifyHandler { event, .. } = &mut event {
            match event {
                ToConnection::FindNodeRes { closer_peers, .. }
                | ToConnection::GetRecordRes { closer_peers, .. } => {
                    for peer in closer_peers {
                        peer.multiaddrs = strip_peer_ids(&peer.node_id, &peer.multiaddrs);
                    }
                }
                ToConnection::GetProvidersRes {
                    closer_peers,
                    provider_peers,
                    ..
                } => {
                    for peer in closer_peers {
                        peer.multiaddrs = strip_peer_ids(&peer.node_id, &peer.multiaddrs);
                    }
                    for peer in provider_peers {
                        let addrs = strip_peer_ids(&peer.node_id, &peer.multiaddrs);
                        peer.multiaddrs = filter_addrs(addrs);
                    }
                }
                _ => {}
            }
        }
        Poll::Ready(event)
    }
}
