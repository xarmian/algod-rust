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

//! `algo-p2p-hostile` — a misbehaving libp2p peer for the P2P mixed cluster
//! (issue #2698 item 1).
//!
//! It exercises go v5.1.1's P2P peer limits (`network/p2p/p2p.go`
//! `configureResourceManager`, `network/p2pNetwork.go` `p2pHandshakeTimeout`,
//! `network/p2p/streams.go` `closeWithoutStream`) against a go node and an
//! algod-rust node alike, and only records what each node does; the go/Rust
//! comparison is `ops/mixed-cluster-p2p/scripts/hostile_p2p.py`'s.
//!
//! - `peer-id --dir D [--grind N --lowest|--highest]`: load or create
//!   `D/peerIDPrivKey.key` and print its peer ID (the harness gives a node, or
//!   this tool, a known identity). With `--grind`, a new key is the lowest or
//!   highest of `N` random ones, so the harness can pick which side of a peer-ID
//!   comparison (go `streamManager.Connected`) the hostile peer is on.
//!   `--pem` writes the new key in go's format instead (PEM PKCS#8, go
//!   `network/p2p/peerID.go`), so a go node can be given a known identity
//!   too (issue #2698 item 4).
//! - `streams --target M --protocol gossip|http --count N --hold-secs S`: dial
//!   `M`, open `N` streams of `/algorand-ws/2.2.0` or `/http/1.1` at once,
//!   never send a byte on them, and record when the node ends each one (a
//!   refused stream ends at once, an accepted gossip stream at the 10 s
//!   handshake deadline, an accepted HTTP stream at the request read timeout).
//! - `no-stream --listen M --dir D --secs S`: listen with the identity in `D`
//!   and speak no gossip protocol, so a node that dials this peer never gets
//!   a gossip stream; record when each node connects and when it closes.
//!   The node logs why it closed (go: `no gossip stream with <peer> after
//!   30s, closing the connection`).

use std::path::PathBuf;
use std::time::Duration;

use algo_p2p::{
    get_or_create_keypair, IdentityConfig, P2pHost, P2pHostConfig, ALGORAND_WS_PROTOCOL_V22,
    LIBP2P_HTTP_PROTOCOL, TX_TOPIC,
};
use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use libp2p::futures::AsyncReadExt;
use libp2p::multiaddr::Protocol;
use libp2p::swarm::SwarmEvent;
use libp2p::{Multiaddr, PeerId};
use serde_json::{json, Value};
use tokio::time::Instant;

#[derive(Parser, Debug)]
#[command(about = "A misbehaving libp2p peer for the P2P mixed cluster (issue #2698 item 1)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Print the peer ID of `<dir>/peerIDPrivKey.key`, creating the key first.
    PeerId {
        #[arg(long)]
        dir: PathBuf,
        /// Make a new key the lowest (or, with `--highest`) highest-ordered of
        /// this many random keys.
        #[arg(long, default_value_t = 0)]
        grind: u32,
        #[arg(long, conflicts_with = "highest")]
        lowest: bool,
        #[arg(long)]
        highest: bool,
        /// Write the new key as go does (`peerIDPrivKey.key`, PEM PKCS#8)
        /// rather than libp2p's protobuf encoding. Needs `--grind`.
        #[arg(long)]
        pem: bool,
    },
    /// Open `count` streams of one protocol to `target` and never use them.
    Streams {
        /// The node's multiaddr, with its trailing `/p2p/<peer-id>`.
        #[arg(long)]
        target: String,
        /// The network's genesis ID (this host's DHT protocol name).
        #[arg(long)]
        genesis_id: String,
        /// `gossip` (`/algorand-ws/2.2.0`) or `http` (`/http/1.1`).
        #[arg(long, value_parser = ["gossip", "http"])]
        protocol: String,
        #[arg(long)]
        count: usize,
        /// How long to watch the streams after opening them.
        #[arg(long, default_value_t = 30)]
        hold_secs: u64,
        #[arg(long)]
        out: PathBuf,
    },
    /// Listen and never take a gossip stream; record connections.
    NoStream {
        /// The address to listen on, e.g. `/ip4/0.0.0.0/tcp/5170`.
        #[arg(long)]
        listen: String,
        /// Directory of this peer's `peerIDPrivKey.key` (see `peer-id`).
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        genesis_id: String,
        #[arg(long, default_value_t = 240)]
        secs: u64,
        #[arg(long)]
        out: PathBuf,
    },
}

fn identity(dir: &std::path::Path) -> IdentityConfig {
    IdentityConfig {
        private_key_path: None,
        data_dir: Some(dir.to_path_buf()),
        persist_peer_id: true,
    }
}

/// The lowest (or highest) peer ID of `tries` random Ed25519 keys, ordered by
/// the bytes of the peer ID as go orders `peer.ID` strings.
fn grind_keypair(tries: u32, highest: bool) -> libp2p::identity::Keypair {
    let mut best = libp2p::identity::Keypair::generate_ed25519();
    let mut best_id = best.public().to_peer_id().to_bytes();
    for _ in 1..tries {
        let k = libp2p::identity::Keypair::generate_ed25519();
        let id = k.public().to_peer_id().to_bytes();
        if (highest && id > best_id) || (!highest && id < best_id) {
            best = k;
            best_id = id;
        }
    }
    best
}

/// go's P2P key file (`network/p2p/peerID.go` `writePrivateKeyToFile`): a PEM
/// `PRIVATE KEY` block holding `x509.MarshalPKCS8PrivateKey` of the Ed25519
/// key (RFC 8410), which go's `loadPrivateKeyFromFile` reads back.
fn go_pem_private_key(keypair: &libp2p::identity::Keypair) -> Result<String> {
    use base64::Engine as _;
    let ed = keypair
        .clone()
        .try_into_ed25519()
        .map_err(|e| anyhow!("not an Ed25519 key: {e}"))?;
    let secret = ed.secret();
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(secret.as_ref());
    let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
    let mut out = String::from("-----BEGIN PRIVATE KEY-----\n");
    // go's pem.Encode wraps the base64 at 64 columns
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line)?);
        out.push('\n');
    }
    out.push_str("-----END PRIVATE KEY-----\n");
    Ok(out)
}

fn target_peer(addr: &Multiaddr) -> Result<PeerId> {
    addr.iter()
        .find_map(|p| match p {
            Protocol::P2p(peer_id) => Some(peer_id),
            _ => None,
        })
        .ok_or_else(|| anyhow!("{addr} has no trailing /p2p/<peer-id>"))
}

fn ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

async fn run_streams(
    target: &str,
    genesis_id: &str,
    protocol: &str,
    count: usize,
    hold: Duration,
) -> Result<Value> {
    let target: Multiaddr = target
        .parse()
        .with_context(|| format!("parsing --target {target}"))?;
    let peer = target_peer(&target)?;
    let proto = match protocol {
        "gossip" => ALGORAND_WS_PROTOCOL_V22,
        "http" => LIBP2P_HTTP_PROTOCOL,
        other => bail!("unknown protocol {other}"),
    };
    let ephemeral = IdentityConfig::default();
    let mut host = P2pHost::new(&ephemeral, genesis_id, &P2pHostConfig::default())
        .map_err(|e| anyhow!("building the P2P host: {e}"))?;
    let control = host.stream_control();
    host.dial(target.clone())
        .with_context(|| format!("dialing {target}"))?;

    let (conn_tx, conn_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
    let (closed_tx, mut closed_rx) = tokio::sync::watch::channel(false);
    let pump = tokio::spawn(async move {
        let mut conn_tx = Some(conn_tx);
        loop {
            match host.next_event().await {
                SwarmEvent::ConnectionEstablished { peer_id, .. } if peer_id == peer => {
                    if let Some(tx) = conn_tx.take() {
                        let _ = tx.send(Ok(()));
                    }
                }
                SwarmEvent::OutgoingConnectionError { error, .. } => {
                    if let Some(tx) = conn_tx.take() {
                        let _ = tx.send(Err(error.to_string()));
                    }
                }
                SwarmEvent::ConnectionClosed {
                    peer_id,
                    num_established,
                    ..
                } if peer_id == peer && num_established == 0 => {
                    let _ = closed_tx.send(true);
                }
                _ => {}
            }
        }
    });
    match tokio::time::timeout(Duration::from_secs(30), conn_rx).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(e))) => {
            pump.abort();
            bail!("dial to {target} failed: {e}");
        }
        _ => {
            pump.abort();
            bail!("no connection to {target} within 30 s");
        }
    }

    let start = Instant::now();
    let deadline = start + hold;
    let mut tasks = Vec::with_capacity(count);
    for index in 0..count {
        let mut control = control.clone();
        let proto = proto.clone();
        tasks.push(tokio::spawn(async move {
            match control.open_stream(peer, proto).await {
                Err(e) => json!({
                    "index": index,
                    "opened": false,
                    "error": e.to_string(),
                    "ended_ms": ms(start),
                }),
                Ok(mut stream) => {
                    let opened_ms = ms(start);
                    let mut buf = [0u8; 4096];
                    let mut received = 0usize;
                    let ended = tokio::time::timeout_at(deadline, async {
                        loop {
                            match stream.read(&mut buf).await {
                                Ok(0) => return "eof".to_string(),
                                Ok(n) => received += n,
                                Err(e) => return format!("error: {e}"),
                            }
                        }
                    })
                    .await;
                    match ended {
                        Ok(how) => json!({
                            "index": index,
                            "opened": true,
                            "opened_ms": opened_ms,
                            "ended_ms": ms(start),
                            "end": how,
                            "received": received,
                        }),
                        Err(_) => json!({
                            "index": index,
                            "opened": true,
                            "opened_ms": opened_ms,
                            "ended_ms": Value::Null,
                            "received": received,
                        }),
                    }
                }
            }
        }));
    }
    let mut streams = Vec::with_capacity(count);
    for task in tasks {
        streams.push(task.await.context("stream task panicked")?);
    }
    let connection_closed = *closed_rx.borrow_and_update();
    pump.abort();
    Ok(json!({
        "mode": "streams",
        "target": target.to_string(),
        "protocol": protocol,
        "count": count,
        "hold_ms": u64::try_from(hold.as_millis()).unwrap_or(u64::MAX),
        "connection_closed": connection_closed,
        "streams": streams,
    }))
}

async fn run_no_stream(
    listen: &str,
    dir: &std::path::Path,
    genesis_id: &str,
    secs: u64,
) -> Result<Value> {
    let listen: Multiaddr = listen
        .parse()
        .with_context(|| format!("parsing --listen {listen}"))?;
    let mut host = P2pHost::new(&identity(dir), genesis_id, &P2pHostConfig::default())
        .map_err(|e| anyhow!("building the P2P host: {e}"))?;
    let me = host.peer_id();
    // A plain libp2p peer otherwise: in the TX gossipsub mesh, which keeps the
    // connection alive (rust-libp2p's gossipsub handler keeps a connection
    // only while the peer is in a mesh), so a close is the node's decision.
    // The gossipsub stream is not a gossip stream to `closeWithoutStream`.
    host.gossipsub_subscribe(TX_TOPIC)
        .map_err(|e| anyhow!("subscribing to {TX_TOPIC}: {e}"))?;
    host.listen(listen.clone())
        .map_err(|e| anyhow!("listening on {listen}: {e}"))?;
    let start = Instant::now();
    let deadline = start + Duration::from_secs(secs);
    let mut events = Vec::new();
    loop {
        tokio::select! {
            () = tokio::time::sleep_until(deadline) => break,
            event = host.next_event() => match event {
                SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, .. } => {
                    eprintln!("{} ms: connection {connection_id:?} from {peer_id}", ms(start));
                    events.push(json!({
                        "t_ms": ms(start),
                        "event": "open",
                        "peer": peer_id.to_string(),
                        "connection": format!("{connection_id:?}"),
                        "we_dialed": endpoint.is_dialer(),
                    }));
                }
                SwarmEvent::ConnectionClosed { peer_id, connection_id, cause, .. } => {
                    eprintln!("{} ms: connection {connection_id:?} with {peer_id} closed: {cause:?}", ms(start));
                    events.push(json!({
                        "t_ms": ms(start),
                        "event": "close",
                        "peer": peer_id.to_string(),
                        "connection": format!("{connection_id:?}"),
                        "cause": format!("{cause:?}"),
                    }));
                }
                _ => {}
            },
        }
    }
    Ok(json!({
        "mode": "no-stream",
        "peer_id": me.to_string(),
        "listen": listen.to_string(),
        "secs": secs,
        "events": events,
    }))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let (report, out) = match cli.cmd {
        Cmd::PeerId {
            dir,
            grind,
            lowest,
            highest,
            pem,
        } => {
            let path = dir.join(algo_p2p::DEFAULT_PRIV_KEY_FILENAME);
            if pem {
                if grind == 0 || lowest == highest || path.exists() {
                    bail!("--pem makes a new key: it needs --grind with --lowest or --highest and no existing {}", path.display());
                }
                let keypair = grind_keypair(grind, highest);
                std::fs::create_dir_all(&dir)?;
                std::fs::write(&path, go_pem_private_key(&keypair)?)?;
                println!("{}", keypair.public().to_peer_id());
                return Ok(());
            }
            if grind > 0 && !path.exists() {
                if lowest == highest {
                    bail!("--grind needs --lowest or --highest");
                }
                let keypair = grind_keypair(grind, highest);
                std::fs::create_dir_all(&dir)?;
                std::fs::write(&path, keypair.to_protobuf_encoding()?)?;
            }
            let keypair = get_or_create_keypair(&identity(&dir))
                .map_err(|e| anyhow!("loading or creating the key in {}: {e}", dir.display()))?;
            println!("{}", keypair.public().to_peer_id());
            return Ok(());
        }
        Cmd::Streams {
            target,
            genesis_id,
            protocol,
            count,
            hold_secs,
            out,
        } => (
            run_streams(
                &target,
                &genesis_id,
                &protocol,
                count,
                Duration::from_secs(hold_secs),
            )
            .await?,
            out,
        ),
        Cmd::NoStream {
            listen,
            dir,
            genesis_id,
            secs,
            out,
        } => (run_no_stream(&listen, &dir, &genesis_id, secs).await?, out),
    };
    let text = serde_json::to_string_pretty(&report)?;
    std::fs::write(&out, &text).with_context(|| format!("writing {}", out.display()))?;
    println!("{text}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// go v5.1.1's file for the seed 1..=32 (`ed25519.NewKeyFromSeed`,
    /// `x509.MarshalPKCS8PrivateKey`, `pem.Encode`, as
    /// `network/p2p/peerID.go` `writePrivateKeyToFile` writes it).
    #[test]
    fn pem_key_file_is_byte_identical_to_go() {
        let mut seed: Vec<u8> = (1..=32).collect();
        let keypair = libp2p::identity::Keypair::ed25519_from_bytes(&mut seed).unwrap();
        assert_eq!(
            go_pem_private_key(&keypair).unwrap(),
            "-----BEGIN PRIVATE KEY-----\n\
             MC4CAQAwBQYDK2VwBCIEIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g\n\
             -----END PRIVATE KEY-----\n"
        );
    }
}
