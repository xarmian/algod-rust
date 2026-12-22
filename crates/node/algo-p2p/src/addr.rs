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

//! Combined "host:port, full URL, or libp2p multiaddr" bootstrap-entry
//! parser (issue #1088, Phase 17 gap).
//!
//! Mirrors go-algorand's `network/addr` package (`ParseHostOrURL`,
//! `IsMultiaddr`, `ParseHostOrURLOrMultiaddr`) at `v5.0.1-stable`. Its real
//! callers in go (`cmd/algod/main.go`, `cmd/goal/node.go`) use it to
//! validate/normalize a single `-p`/`--peer` command-line entry that may be
//! either a classic relay address (`host:port` or a full `ws://`/`http://`
//! URL) or a libp2p multiaddr (`/ip4/.../tcp/.../p2p/<peer-id>`) — algod-rust
//! supports both relay transports (`algo-network`'s WS gossip and this
//! crate's libp2p transport) from the same binary, so a mixed peer-override
//! list needs the same disambiguation.
//!
//! This module lives in `algo-p2p` (not `algo-network`) because multiaddr
//! validation needs the `multiaddr`/libp2p types already depended on here;
//! `algo-network` has no multiaddr dependency and doesn't need one — its own
//! bootstrap entries are always `host:port`.

use std::str::FromStr;

use libp2p::Multiaddr;

pub use algo_types::go_url::{parse_host_or_url, AddrParseError};

/// Returns `true` if `addr` looks like (and validates as) a libp2p multiaddr.
///
/// Mirrors go's `IsMultiaddr`: a multiaddr always starts with `/` but not
/// `//` (which is reserved for scheme-relative URLs, e.g. `//host/path`).
pub fn is_multiaddr(addr: &str) -> bool {
    if addr.starts_with('/') && !addr.starts_with("//") {
        Multiaddr::from_str(addr).is_ok()
    } else {
        false
    }
}

/// Parses `addr` as a `host:port`, full URL, or libp2p multiaddr, returning
/// the normalized `host:port`/URL host, or the multiaddr string unchanged.
///
/// Mirrors go's `ParseHostOrURLOrMultiaddr`.
pub fn parse_host_or_url_or_multiaddr(addr: &str) -> Result<String, AddrParseError> {
    if addr.starts_with('/') && !addr.starts_with("//") {
        return Multiaddr::from_str(addr)
            .map(|_| addr.to_string())
            .map_err(|e| AddrParseError::MultiaddrParse(e.to_string()));
    }
    Ok(parse_host_or_url(addr)?.host())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Mirrors go's `TestParseHostURLOrMultiaddr` (network/addr/addr_test.go).
    #[test]
    fn valid_multiaddrs_round_trip() {
        let valid = [
            "/ip4/127.0.0.1/tcp/8080",
            "/ip6/::1/tcp/8080",
            "/ip4/192.168.1.1/udp/9999/quic",
            "/ip4/192.168.1.1/tcp/8180/p2p/Qmewz5ZHN1AAGTarRbMupNPbZRfg3p5jUGoJ3JYEatJVVk",
            "/ip4/192.255.2.8/tcp/8180/ws",
        ];
        for addr in valid {
            assert!(
                is_multiaddr(addr),
                "expected {addr} to be a valid multiaddr"
            );
            let v = parse_host_or_url_or_multiaddr(addr)
                .unwrap_or_else(|e| panic!("expected {addr} to parse, got {e:?}"));
            assert_eq!(v, addr);
        }
    }

    #[test]
    fn bad_multiaddrs_and_hosts_are_rejected() {
        let invalid_ip4 = "/ip4/256.256.256.256/tcp/8080";
        let bad_protocol = "/ip4/127.0.0.1/abc/8080";
        let bad_port = "/ip4/127.0.0.1/tcp/abc";
        let unix_no_path = "/unix";
        let tcp_no_port = "/ip4/127.0.0.1/tcp";
        let bad_peer_id = "/p2p/invalidPeerID";
        let missing_leading_slash = "ip4/127.0.0.1/tcp/8080";
        let bare_colon_port = ":1234";

        for addr in [
            invalid_ip4,
            bad_protocol,
            bad_port,
            unix_no_path,
            tcp_no_port,
            bad_peer_id,
        ] {
            assert!(!is_multiaddr(addr), "expected {addr} to be rejected");
            match parse_host_or_url_or_multiaddr(addr) {
                Err(AddrParseError::MultiaddrParse(_)) => {}
                other => panic!("expected {addr} to fail multiaddr parse, got {other:?}"),
            }
        }

        // Missing the starting '/' — parsed as a URL instead, and rejected
        // for having no host (go: errURLNoHost).
        assert!(!is_multiaddr(missing_leading_slash));
        match parse_host_or_url_or_multiaddr(missing_leading_slash) {
            Err(AddrParseError::NoHost) => {}
            other => panic!("expected {missing_leading_slash} to fail with NoHost, got {other:?}"),
        }

        // Host starts with a colon (not an IPv6 literal) — go: errURLColonHost.
        assert!(!is_multiaddr(bare_colon_port));
        match parse_host_or_url_or_multiaddr(bare_colon_port) {
            Err(AddrParseError::ColonHost) => {}
            other => panic!("expected {bare_colon_port} to fail with ColonHost, got {other:?}"),
        }
    }

    #[test]
    fn host_colon_port_parses_as_http() {
        let url = parse_host_or_url("relay.example.com:4160").unwrap();
        assert_eq!(url.scheme, "http");
        assert_eq!(url.host(), "relay.example.com:4160");
    }

    #[test]
    fn ipv6_bracket_host_port_parses() {
        let url = parse_host_or_url("[::]:4601").unwrap();
        assert_eq!(url.scheme, "http");
        assert_eq!(url.host(), "[::]:4601");
        assert_eq!(
            parse_host_or_url_or_multiaddr("[::]:4601").unwrap(),
            "[::]:4601"
        );
    }

    // go's `TestParseHostOrURL` (network/addr/addr_test.go, v5.1.1) valid
    // table: `(text, Scheme, Host)`. v5.1.1 replaced the unbracketed
    // `::11.22.33.44:123` case by `[::11.22.33.44]:123`.
    #[test]
    fn parse_host_or_url_matches_go_valid_cases_table() {
        let cases: &[(&str, &str, &str)] = &[
            ("localhost:123", "http", "localhost:123"),
            ("http://localhost:123", "http", "localhost:123"),
            ("ws://localhost:9999", "ws", "localhost:9999"),
            ("wss://localhost:443", "wss", "localhost:443"),
            ("https://localhost:123", "https", "localhost:123"),
            ("https://somewhere.tld", "https", "somewhere.tld"),
            ("http://127.0.0.1:123", "http", "127.0.0.1:123"),
            ("//somewhere.tld", "", "somewhere.tld"),
            ("//somewhere.tld:4601", "", "somewhere.tld:4601"),
            ("http://[::]:123", "http", "[::]:123"),
            ("1.2.3.4:123", "http", "1.2.3.4:123"),
            ("[::]:123", "http", "[::]:123"),
            (
                "r2-devnet.devnet.algodev.network:4560",
                "http",
                "r2-devnet.devnet.algodev.network:4560",
            ),
            ("[::11.22.33.44]:123", "http", "[::11.22.33.44]:123"),
        ];
        for (input, scheme, host) in cases {
            let url = parse_host_or_url(input).unwrap_or_else(|e| panic!("{input:?}: {e:?}"));
            assert_eq!(
                (url.scheme.as_str(), url.host().as_str()),
                (*scheme, *host),
                "{input:?}"
            );
            assert_eq!(
                parse_host_or_url_or_multiaddr(input).unwrap(),
                *host,
                "{input:?}"
            );
        }
    }

    // go's bad-URL table with the error text v5.1.1 asserts (`ErrorContains`).
    #[test]
    fn parse_host_or_url_rejects_go_bad_url_table() {
        const BAD_PORT: &str = "invalid port";
        const NO_SCHEME: &str = "missing protocol scheme";
        const NO_HOST: &str = "could not parse a host from url";
        const COLON_HOST: &str = "host name starts with a colon";
        let bad: &[(&str, &str)] = &[
            ("justahost", NO_HOST),
            ("localhost:WAT", NO_HOST),
            ("http://localhost:WAT", BAD_PORT),
            ("https://localhost:WAT", BAD_PORT),
            ("ws://localhost:WAT", BAD_PORT),
            ("wss://localhost:WAT", BAD_PORT),
            ("//localhost:WAT", BAD_PORT),
            ("://badaddress", NO_SCHEME),
            ("://localhost:1234", NO_SCHEME),
            (":xxx", NO_SCHEME),
            (":xxx:1234", NO_SCHEME),
            ("::11.22.33.44", NO_SCHEME),
            ("::11.22.33.44:123", NO_SCHEME),
            (":a:1", NO_SCHEME),
            (":a:", NO_SCHEME),
            (":1", COLON_HOST),
            (":a", NO_SCHEME),
            (":", COLON_HOST),
            ("", NO_HOST),
        ];
        for (addr, want) in bad {
            let e = parse_host_or_url(addr).expect_err(addr);
            assert!(e.to_string().contains(want), "{addr:?}: {e}");
            assert!(!is_multiaddr(addr), "{addr:?}");
            let e = parse_host_or_url_or_multiaddr(addr).expect_err(addr);
            assert!(e.to_string().contains(want), "{addr:?}: {e}");
        }
    }

    #[test]
    fn full_urls_pass_through() {
        let url = parse_host_or_url("ws://relay.example.com:4160/v1/net/gossip").unwrap();
        assert_eq!(url.scheme, "ws");
        assert_eq!(url.host(), "relay.example.com:4160");
    }

    // -------------------------------------------------------------------
    // Go: `TestPeerInfoFromAddr` / `TestPeerInfoFromAddrs`
    // (`network/p2p/peerstore/utils_test.go`) and
    // `TestP2PMultiaddrConversionToFrom` (`network/p2pNetwork_test.go`).
    //
    // go-libp2p needs an explicit `peer.AddrInfoFromP2pAddr`/
    // `AddrInfoToP2pAddrs` step to split a `/.../p2p/<id>` multiaddr into
    // a dialable `peer.AddrInfo` (and back) before its `host.Connect` will
    // accept it. rust-libp2p has no equivalent split step: `Swarm::dial`
    // (this crate's `P2pHost::dial`, `host.rs`) takes the *whole*
    // multiaddr — including a trailing `/p2p/<peer-id>` component — and
    // resolves the target `PeerId` internally
    // (`DialOpts::unknown_peer_id().address(addr)`), so there is no
    // isolated conversion function to port 1:1 (this row's own note
    // already says as much). What both go tests actually pin down is
    // parse validity/error-shape for the same table of multiaddr strings,
    // and that a valid multiaddr with a `/p2p/<id>` suffix round-trips
    // through parsing unchanged — both of which map directly onto
    // `Multiaddr::from_str` (the primitive `is_multiaddr` above already
    // wraps), so this ports that behavior instead of a function that
    // doesn't exist here.
    // -------------------------------------------------------------------

    /// Go: `TestPeerInfoFromAddr`. Same table of valid/invalid multiaddr
    /// strings; asserts parse success/failure exactly like go's
    /// `PeerInfoFromAddr` (which itself starts with `ma.NewMultiaddr`).
    #[test]
    fn multiaddr_from_str_matches_peer_info_from_addr_table() {
        let cases: &[(&str, bool)] = &[
            ("/ip4/", false),
            ("/ip4/1.2.3.4/tcp/AAAAAAA", false),
            ("/ip4/1.2.3.4/tcp/443/AAAAAAA", false),
            (
                "/badprotocol/1.2.3.4/tcp/443/wss/p2p/QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Nb",
                false,
            ),
            ("/ip4/1.2.3.4/tcp/4041/p2p/AAAAAAA", false),
            (
                "/ip4/ams-2.bootstrap.libp2p.io/tcp/443/wss/p2p/QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Nb",
                false,
            ),
            (
                "/dns4/ams-2.bootstrap.libp2p.io/tcp/443/wss/p2p/QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Nb",
                true,
            ),
            (
                "/ip4/147.75.83.83/tcp/4001/p2p/QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Na",
                true,
            ),
        ];

        for (addr, should_parse) in cases {
            let result = Multiaddr::from_str(addr);
            assert_eq!(
                result.is_ok(),
                *should_parse,
                "{addr}: expected parse success = {should_parse}, got {result:?}"
            );
        }
    }

    /// Go: `TestPeerInfoFromAddrs` — given a mixed batch of valid and
    /// malformed multiaddr strings, exactly the valid ones parse and the
    /// malformed ones are individually reported.
    #[test]
    fn multiaddr_from_str_partitions_a_batch_like_peer_info_from_addrs() {
        let addrs = [
            "/ip4/1.2.3.4/tcp/4041/p2p/AAAAAAA",
            "/ip4/1.2.3.4/tcp/AAAAAAA",
            "/dns4/ams-2.bootstrap.libp2p.io/tcp/443/wss/p2p/QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Nb",
            "/ip4/147.75.83.83/tcp/4001/p2p/QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Na",
        ];

        let (parsed, malformed): (Vec<_>, Vec<_>) =
            addrs.iter().partition(|a| Multiaddr::from_str(a).is_ok());

        assert_eq!(parsed.len(), 2, "expected exactly 2 valid multiaddrs");
        assert_eq!(
            malformed.len(),
            2,
            "expected exactly 2 malformed multiaddrs"
        );
        assert!(malformed.contains(&&"/ip4/1.2.3.4/tcp/4041/p2p/AAAAAAA"));
        assert!(malformed.contains(&&"/ip4/1.2.3.4/tcp/AAAAAAA"));
    }

    /// Go: `TestP2PMultiaddrConversionToFrom` — a multiaddr carrying a
    /// `/p2p/<peer-id>` suffix round-trips through parsing unchanged
    /// (`ma.String() == a`), and the peer ID embedded in it is
    /// extractable. In go this requires the explicit
    /// `AddrInfoFromP2pAddr`/`AddrInfoToP2pAddrs` round trip (which drops
    /// and restores the p2p component); here `Multiaddr` keeps the whole
    /// address as one value and `iter()` finds the embedded `PeerId`
    /// directly, without ever needing to split it off.
    #[test]
    fn multiaddr_with_peer_id_round_trips_and_extracts_peer_id() {
        let a = "/ip4/192.168.1.1/tcp/8180/p2p/Qmewz5ZHN1AAGTarRbMupNPbZRfg3p5jUGoJ3JYEatJVVk";
        let ma = Multiaddr::from_str(a).expect("valid multiaddr");
        assert_eq!(
            ma.to_string(),
            a,
            "round trip through parsing must be lossless"
        );

        let peer_id = ma.iter().find_map(|proto| match proto {
            libp2p::multiaddr::Protocol::P2p(peer_id) => Some(peer_id),
            _ => None,
        });
        assert_eq!(
            peer_id.map(|p| p.to_string()),
            Some("Qmewz5ZHN1AAGTarRbMupNPbZRfg3p5jUGoJ3JYEatJVVk".to_string()),
            "the /p2p/<id> suffix must yield the same PeerId go's AddrInfoFromP2pAddr extracts"
        );
    }
}
