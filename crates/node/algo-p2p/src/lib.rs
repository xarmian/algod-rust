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

//! `algo-p2p` — libp2p-based P2P transport foundation for algod-rust.
//!
//! This crate is the Rust counterpart to go-algorand's `network/p2p/`
//! package: a libp2p [`Swarm`](libp2p::Swarm) host secured with Noise over
//! TCP, a persisted-or-ephemeral peer identity, and basic dial/listen.
//!
//! It is **additive and alternate** to `algo-network`'s existing WebSocket
//! gossip stack, not a replacement — nothing here is wired into that stack.
//! Kademlia DHT peer discovery, a persistent peer cache, and `dnsaddr`
//! DNS-based bootstrap resolution are implemented here (#539), and so is
//! gossipsub-based publish/subscribe pubsub for block/vote/tx propagation
//! (#540, see the [`pubsub`] module for topic naming) and DHT-based peer
//! capability advertisement (#541, see the [`capabilities`] module).
//! WS/P2P transport-mode selection (wiring this crate's pubsub and
//! capability discovery into `algo-network`'s broadcast/consume interfaces
//! and node startup so the running node can actually use them) is a later,
//! separate sub-issue of the P2P epic (#544, see #542) and is deliberately
//! out of scope for this crate so far.
//!
//! Reference: `../go-algorand/network/p2p/` at `v5.0.1-stable`
//! (`p2p.go`, `peerID.go`, `streams.go`, `http.go`, `dht/dht.go`,
//! `dnsaddr/resolve.go`, `peerstore/peerstore.go`, `pubsub.go`,
//! `capabilities.go`).

pub mod addr;
pub mod capabilities;
pub mod conn_limits;
pub mod dht;
pub mod dht_behaviour;
pub mod dnsaddr;
pub mod errors;
pub mod filtered_identify;
mod go_print_table;
pub mod host;
pub mod httpproto;
pub mod identity;
pub mod identity_tracker;
pub mod mesh;
pub mod metrics;
pub mod peerstore;
pub mod pubsub;
pub mod streams;
pub mod wsproto;

pub use addr::{is_multiaddr, parse_host_or_url, parse_host_or_url_or_multiaddr, AddrParseError};
pub use capabilities::Capability;
pub use conn_limits::{
    address_filter, derive_conn_limits, is_ip_unspecified, needs_address_filter,
    net_address_to_listen_address, ConnLimitConfig,
};
pub use dht::{dht_protocol_name, resolve_dht_mode};
pub use dnsaddr::{resolve_multiaddrs, DnsaddrError, DnsaddrResolver, HickoryDnsaddrResolver};
pub use errors::P2pError;
pub use host::{
    MessageValidationResult, P2pBehaviour, P2pBehaviourEvent, P2pHost, P2pHostConfig,
    DHT_LOOKUP_TIMEOUT, DIAL_TIMEOUT,
};
pub use httpproto::{ALGORAND_HTTP_PROTOCOL, LIBP2P_HTTP_PROTOCOL};
pub use identity::{
    encode_go_key_file, get_or_create_keypair, to_identity_signing_key, write_keypair_to_file,
    IdentityConfig, DEFAULT_PRIV_KEY_FILENAME,
};
pub use identity_tracker::IdentityTracker;
pub use metrics::{GossipsubMetrics, GossipsubTagCounts};
pub use peerstore::{PersistentPeerStore, DEFAULT_PEERSTORE_FILENAME};
pub use pubsub::{
    derive_algorand_gossipsub_params, ident_topic, tag_code_for_topic_name,
    topic_name_for_tag_code, GossipsubMeshParams, AGREEMENT_VOTE_TOPIC, ALL_TOPICS,
    DIRECT_CONNECT_INITIAL_DELAY, IWANT_FOLLOWUP_TIME, PROPOSAL_PAYLOAD_TOPIC, TX_TOPIC,
    VOTE_BUNDLE_TOPIC,
};
pub use streams::{
    find_handler, should_initiate_stream, DispatchError, HandlerEntry, LogLevel, StreamHandlers,
    StreamManager, StreamSetup,
};
pub use wsproto::{
    build_headers, handshake_inbound, handshake_outbound, handshake_v1_inbound,
    handshake_v1_outbound, read_frame, write_frame, PeerMeta, PeerMetaHeaders, WsProtoError,
    ALGORAND_WS_PROTOCOL_V1, ALGORAND_WS_PROTOCOL_V22,
};

/// Re-exported so downstream crates (e.g. `bin/algod-rust`'s `p2p_transport`)
/// can name [`libp2p_stream::Control`]/[`libp2p_stream::Stream`] without
/// adding a direct `libp2p-stream` dependency of their own (version-pinning
/// it against the exact `libp2p-swarm` this crate's `libp2p` facade uses is
/// this crate's job — see this crate's `Cargo.toml` comment on
/// `libp2p-stream`).
pub use libp2p_stream;
