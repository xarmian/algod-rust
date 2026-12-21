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

//! Kademlia DHT configuration for the `algo-p2p` transport.
//!
//! Mirrors go-algorand's `network/p2p/dht/dht.go` `MakeDHT`: a thin
//! wrapper around a Kademlia implementation configured with an
//! Algorand-specific protocol prefix. Go wraps `go-libp2p-kad-dht`; this
//! crate wraps `rust-libp2p`'s own [`libp2p::kad`] `NetworkBehaviour` —
//! nothing here reimplements Kademlia itself, only the Algorand-specific
//! configuration go's `MakeDHT` applies on top of it.
//!
//! The actual host wiring (composing the DHT behaviour into the swarm,
//! bootstrap, and deadline-safe routing lookups) lives in
//! [`crate::host`], which is where go's `CapabilitiesDiscovery` /
//! `p2pNetwork` glue those pieces together.

use libp2p::kad;
use libp2p::multiaddr::Protocol;
use libp2p::{Multiaddr, PeerId, StreamProtocol};

/// Algorand's DHT protocol-name pattern:
/// `/algorand/kad/<network-id>/kad/1.0.0`.
///
/// Go: `network/p2p/dht/dht.go` `dhtProtocolPrefix` produces only the
/// *prefix* half of this:
/// ```go
/// func dhtProtocolPrefix(networkID algoproto.NetworkID) protocol.ID {
///     return protocol.ID(fmt.Sprintf("/algorand/kad/%s", networkID))
/// }
/// ```
/// — passed to `go-libp2p-kad-dht`'s `dht.ProtocolPrefix(...)` option. That
/// library does NOT use the prefix as the wire protocol string verbatim:
/// `go-libp2p-kad-dht@v0.28.0`'s `makeDHT` (`dht.go`) computes
/// `v1proto := cfg.ProtocolPrefix + kad1` where `kad1 = protocol.ID("/kad/1.0.0")`,
/// and negotiates DHT streams under `v1proto`, not `cfg.ProtocolPrefix`
/// alone. Missing this suffix here does not fail closed — it silently
/// produces a *different, non-overlapping* protocol string, so a rust
/// host's own `get_closest_peers` calls fail to reach a real go-algorand
/// peer at all (rust-libp2p's kad simply has no shared protocol to open a
/// stream over) while a `libp2p::kad::Behaviour::add_address`-seeded
/// connection to that peer still looks perfectly healthy at the transport
/// layer, which is why this went uncaught until a live multi-node
/// interop run against a real go-algorand DHT (`ops/mixed-cluster-p2p/`,
/// issue #560) surfaced it — #539's own tests only ever connect two
/// `P2pHost`s to each other, which stayed protocol-compatible with
/// *itself* even without the suffix.
pub fn dht_protocol_name(network_id: &str) -> StreamProtocol {
    StreamProtocol::try_from_owned(format!("/algorand/kad/{network_id}/kad/1.0.0"))
        .expect("a network-id-derived protocol name is always a valid StreamProtocol")
}

/// Build the [`libp2p::kad::Config`] used by [`crate::host::P2pHost`]'s DHT
/// behaviour.
///
/// Go's `MakeDHT` additionally sets `dht.DisableValues()` (this DHT is
/// only ever used for peer routing, never as a key/value store) and
/// `dht.Mode(...)` (server if the node has a listen address, client
/// otherwise). This crate's `kad::Behaviour` defaults to
/// `auto_mode: true` (client until an external address is confirmed, then
/// server) — the direct rust-libp2p equivalent of go's listen-address-based
/// default — and simply never calls `put_record`/`get_record`, which
/// achieves the same "no arbitrary value store" behavior as go's explicit
/// `DisableValues()` without needing a config knob for it. This does *not*
/// extend to `start_providing`/`get_providers` (provider records): that is
/// a separate DHT mechanism, unaffected by `DisableValues()` in both
/// go-libp2p and rust-libp2p, and is exactly what [`crate::capabilities`]
/// (#541) uses for capability advertisement — mirroring go-algorand's own
/// `capabilities.go`, which likewise calls DHT `Provide`/`FindProvidersAsync`
/// on a `DisableValues()`-configured DHT.
/// rust-libp2p's default periodic routing-table refresh
/// (`periodic_bootstrap_interval = 5 minutes`, in [`libp2p::kad::Config`])
/// is left as-is: go-algorand's `MakeDHT` does not override
/// `go-libp2p-kad-dht`'s own refresh cadence either, so both sides simply
/// inherit their underlying Kademlia library's default.
pub fn dht_config(network_id: &str) -> libp2p::kad::Config {
    let mut config = libp2p::kad::Config::new(dht_protocol_name(network_id));
    // go v5.1.1 `makeNamespaceProviderStore`: inbound records are not stored
    // as they arrive; `P2pHost::next_event` hands each `AddProvider` to
    // [`accept_provider_record`] and stores only what it returns (no value
    // records at all, like go's `DisableValues`).
    config.set_record_filtering(libp2p::kad::StoreInserts::FilterBoth);
    config
}

/// The number of addresses kept from a provider announcement (go
/// `maxProviderAddrs`): the peerstore limits the addresses of all peers
/// together, so one peer must not use it up.
pub const MAX_PROVIDER_ADDRS: usize = 16;

/// The longest DNS name, in bytes, accepted in an address (go `maxDNSNameLen`).
const MAX_DNS_NAME_LEN: usize = 253;

/// Whether `addr` is an IP address or a DNS name of at most
/// [`MAX_DNS_NAME_LEN`] bytes, followed by a TCP port and nothing else (go
/// `isHostTCPAddr`).
pub(crate) fn is_host_tcp_addr(addr: &Multiaddr) -> bool {
    let mut parts = addr.iter();
    let host = match parts.next() {
        Some(Protocol::Ip4(_) | Protocol::Ip6(_)) => true,
        Some(Protocol::Dns(name) | Protocol::Dns4(name) | Protocol::Dns6(name)) => {
            name.len() <= MAX_DNS_NAME_LEN
        }
        _ => false,
    };
    host && matches!(parts.next(), Some(Protocol::Tcp(_))) && parts.next().is_none()
}

/// `addr` without the `/p2p/<peer>` that rust-libp2p appends to each address it
/// decodes or stores. go sends none, and refuses an address that has one.
pub(crate) fn strip_peer_id(peer: &PeerId, mut addr: Multiaddr) -> Multiaddr {
    if addr.iter().last() == Some(Protocol::P2p(*peer)) {
        addr.pop();
    }
    addr
}

/// The addresses that the DHT may keep and send to other peers (go
/// `filterAddrs`): nodes listen on TCP only, and relays are configured as IP or
/// DNS name with a port.
pub(crate) fn filter_addrs(mut addrs: Vec<Multiaddr>) -> Vec<Multiaddr> {
    addrs.retain(is_host_tcp_addr);
    addrs
}

/// At most [`MAX_PROVIDER_ADDRS`] of the addresses accepted by [`filter_addrs`]
/// (go `FilterProviderAddrs`), for the ones a lookup returned.
pub(crate) fn filter_provider_addrs(addrs: Vec<Multiaddr>) -> Vec<Multiaddr> {
    let mut addrs = filter_addrs(addrs);
    addrs.truncate(MAX_PROVIDER_ADDRS);
    addrs
}

/// What the DHT keeps of a peer's announcement (go `makeProviderRequestHook`
/// and kad-dht's `handleAddProvider`): nothing for a key other than those of
/// the capabilities, so that a peer cannot fill the store, and nothing without
/// an address; else the acceptable ones of the first [`MAX_PROVIDER_ADDRS`]
/// addresses, which may be none.
///
/// go also resets the stream of a refused announcement, which rust-libp2p
/// cannot. The announcer gets no answer in either case.
pub fn accept_provider_record(mut record: kad::ProviderRecord) -> Option<kad::ProviderRecord> {
    use crate::capabilities::Capability;
    let known = [
        Capability::Archival,
        Capability::Catchpoints,
        Capability::Gossip,
    ]
    .iter()
    .any(|c| c.record_key() == record.key);
    if !known || record.addresses.is_empty() {
        return None;
    }
    let announced = record.addresses.into_iter().take(MAX_PROVIDER_ADDRS);
    let announced = announced.map(|addr| strip_peer_id(&record.provider, addr));
    record.addresses = filter_addrs(announced.collect());
    Some(record)
}

/// Resolve go's `DHTMode` config string (`config.Local.DHTMode`,
/// `version[38]`, issue #768) into the [`kad::Mode`] to pass to
/// [`crate::host::P2pHost::set_dht_mode`].
///
/// Go's exact semantics (`localTemplate.go:632-638`):
/// - `"server"` — always operate as DHT server.
/// - `"client"` — always operate as DHT client only.
/// - `""` (default) — server if the node has a listen address (`NetAddress`
///   or `P2PHybridNetAddress` set, i.e. `cfg.IsListenServer()`), client
///   otherwise.
///
/// The `""` + no-listen-address case returns `None` rather than
/// `Some(kad::Mode::Client)`: `set_dht_mode(None)` restores rust-libp2p's
/// own automatic mode-switching, which starts as client and only promotes
/// to server once an external address is confirmed reachable — the
/// direct rust-libp2p equivalent of "client, but never advertised as
/// discoverable" (see [`crate::host::P2pHost::set_dht_mode`]'s doc
/// comment for why that promotion never actually fires today).
pub fn resolve_dht_mode(dht_mode: &str, has_listen_address: bool) -> Option<kad::Mode> {
    match dht_mode {
        "server" => Some(kad::Mode::Server),
        "client" => Some(kad::Mode::Client),
        _ => has_listen_address.then_some(kad::Mode::Server),
    }
}

#[cfg(test)]
mod tests {

    fn provider(key: kad::RecordKey, addrs: usize) -> kad::ProviderRecord {
        let addresses = (0..addrs)
            .map(|i| format!("/ip4/10.0.0.1/tcp/{}", 1000 + i).parse().unwrap())
            .collect();
        kad::ProviderRecord::new(key, libp2p::PeerId::random(), addresses)
    }

    /// go v5.1.1 `namespaceProviderStore`: only the capability keys are kept.
    #[test]
    fn provider_records_are_kept_only_for_the_capability_keys() {
        use crate::capabilities::Capability;
        for cap in [
            Capability::Archival,
            Capability::Catchpoints,
            Capability::Gossip,
        ] {
            let kept = accept_provider_record(provider(cap.record_key(), 1)).expect("kept");
            assert_eq!(kept.key, cap.record_key());
        }
        assert!(accept_provider_record(provider(kad::RecordKey::new(&"arbitrary"), 1)).is_none());
        // the raw namespace bytes are not the DHT key
        assert!(accept_provider_record(provider(kad::RecordKey::new(&"gossip"), 1)).is_none());
    }

    /// ... with at most 16 addresses per provider.
    #[test]
    fn provider_addresses_are_capped() {
        use crate::capabilities::Capability;
        let kept =
            accept_provider_record(provider(Capability::Gossip.record_key(), 40)).expect("kept");
        assert_eq!(kept.addresses.len(), MAX_PROVIDER_ADDRS);
        let kept = accept_provider_record(provider(Capability::Gossip.record_key(), 3)).unwrap();
        assert_eq!(kept.addresses.len(), 3);
        // go: "handleAddProvider no valid provider"
        assert!(accept_provider_record(provider(Capability::Gossip.record_key(), 0)).is_none());
    }

    /// go truncates in the request hook, before kad-dht filters.
    #[test]
    fn provider_addresses_are_capped_before_they_are_filtered() {
        use crate::capabilities::Capability;
        let mut record = provider(Capability::Gossip.record_key(), 40);
        for addr in &mut record.addresses[..15] {
            *addr = "/ip4/10.0.0.1/udp/4160/quic-v1".parse().unwrap();
        }
        let kept = accept_provider_record(record).expect("kept");
        assert_eq!(kept.addresses, ["/ip4/10.0.0.1/tcp/1015".parse().unwrap()]);
        let mut record = provider(Capability::Gossip.record_key(), 1);
        record.addresses[0] = "/ip4/10.0.0.1/udp/4160/quic-v1".parse().unwrap();
        let kept = accept_provider_record(record).expect("a provider without a usable address");
        assert!(kept.addresses.is_empty());
    }

    /// Port of go's `TestFilterAddrs`.
    #[test]
    fn filter_addrs_keeps_host_and_tcp_port_only() {
        let pid = libp2p::PeerId::random();
        let long = |len| format!("/dns4/{}/tcp/4160", "a".repeat(len));
        let accepted = [
            "/ip4/1.2.3.4/tcp/4160".into(),
            "/ip6/2001:db8::1/tcp/4160".into(),
            "/dns/relay.example.com/tcp/4160".into(),
            "/dns4/relay.example.com/tcp/4160".into(),
            "/dns6/relay.example.com/tcp/4160".into(),
            long(MAX_DNS_NAME_LEN),
        ];
        let rejected = [
            long(MAX_DNS_NAME_LEN + 1),
            long(200_000),
            "/dnsaddr/relay.example.com".into(),
            "/dnsaddr/relay.example.com/tcp/4160".into(),
            "/ip4/1.2.3.4".into(),
            "/ip4/1.2.3.4/udp/4160".into(),
            "/ip4/1.2.3.4/udp/4160/quic-v1".into(),
            "/ip4/1.2.3.4/tcp/4160/ws".into(),
            format!("/ip4/1.2.3.4/tcp/4160/p2p/{pid}"),
            format!("/ip4/1.2.3.4/tcp/4160/p2p/{pid}/p2p-circuit"),
            "/ip6zone/eth0/ip6/fe80::1/tcp/4160".into(),
            "/tcp/4160".into(),
        ];
        // rust-multiaddr has no `ip6zone`, so such an address is refused when
        // it is decoded.
        let mut addrs: Vec<Multiaddr> = rejected
            .iter()
            .filter(|a| !a.starts_with("/ip6zone"))
            .chain(&accepted)
            .map(|a| a.parse().unwrap())
            .collect();
        addrs.push(Multiaddr::empty());
        let got: Vec<String> = filter_addrs(addrs).iter().map(|a| a.to_string()).collect();
        assert_eq!(got, accepted);
    }

    /// Port of go's `TestFilterProviderAddrs`.
    #[test]
    fn filter_provider_addrs_caps_after_filtering() {
        let addrs: Vec<Multiaddr> = (4000..4000 + 2 * MAX_PROVIDER_ADDRS)
            .flat_map(|port| {
                [
                    format!("/ip4/1.2.3.4/udp/{port}/quic-v1"),
                    format!("/ip4/1.2.3.4/tcp/{port}"),
                ]
            })
            .map(|a| a.parse().unwrap())
            .collect();
        let got = filter_provider_addrs(addrs.clone());
        assert_eq!(got.len(), MAX_PROVIDER_ADDRS);
        for (i, addr) in got.iter().enumerate() {
            assert_eq!(addr.to_string(), format!("/ip4/1.2.3.4/tcp/{}", 4000 + i));
        }
        assert!(filter_provider_addrs(Vec::new()).is_empty());
        assert_eq!(filter_provider_addrs(addrs[..4].to_vec()).len(), 2);
    }
    use super::*;

    #[test]
    fn protocol_name_includes_network_id() {
        let proto = dht_protocol_name("testnet-v1.0");
        assert_eq!(proto.as_ref(), "/algorand/kad/testnet-v1.0/kad/1.0.0");
    }

    /// Regression guard for issue #560's finding: go-libp2p-kad-dht
    /// appends `/kad/1.0.0` to whatever `ProtocolPrefix` go-algorand
    /// configures — this crate's protocol string must include that exact
    /// suffix or a real go-algorand DHT peer negotiates no shared
    /// protocol at all (see this function's doc comment for the full
    /// citation).
    #[test]
    fn protocol_name_matches_go_libp2p_kad_dhts_v1_suffix() {
        let proto = dht_protocol_name("p2pinterop");
        assert_eq!(proto.as_ref(), "/algorand/kad/p2pinterop/kad/1.0.0");
    }

    #[test]
    fn different_network_ids_yield_different_protocol_names() {
        assert_ne!(
            dht_protocol_name("mainnet-v1.0"),
            dht_protocol_name("testnet-v1.0")
        );
    }

    // --- resolve_dht_mode (issue #768) -------------------------------------

    #[test]
    fn dht_mode_explicit_server_always_server() {
        assert_eq!(resolve_dht_mode("server", false), Some(kad::Mode::Server));
        assert_eq!(resolve_dht_mode("server", true), Some(kad::Mode::Server));
    }

    #[test]
    fn dht_mode_explicit_client_always_client() {
        assert_eq!(resolve_dht_mode("client", false), Some(kad::Mode::Client));
        assert_eq!(resolve_dht_mode("client", true), Some(kad::Mode::Client));
    }

    #[test]
    fn dht_mode_empty_follows_listen_address() {
        assert_eq!(resolve_dht_mode("", true), Some(kad::Mode::Server));
        assert_eq!(resolve_dht_mode("", false), None);
    }

    #[test]
    fn dht_mode_unrecognized_value_falls_back_to_empty_semantics() {
        // An unrecognized value isn't rejected (this is a config-string
        // field, not an enum) — falls back to the same listen-address-based
        // behavior as "".
        assert_eq!(resolve_dht_mode("bogus", true), Some(kad::Mode::Server));
        assert_eq!(resolve_dht_mode("bogus", false), None);
    }
}
