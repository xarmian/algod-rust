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
// SPDX-License-Identifier: AGPL-3.0-or-later

//! TLS of the relay's listener: what go's `http.Server.ServeTLS` does with
//! `TLSCertFile` and `TLSKeyFile` and with the first bytes of a connection
//! (issue #2963, recorded by `tools/tls-relay-oracle`).

use std::io::{self, Cursor};
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::sign::{CertifiedKey, SingleCertAndKey};
use tokio_rustls::rustls::{self, ConfigBuilder, ServerConfig, WantsVerifier};
use tokio_rustls::TlsAcceptor;

/// The size of a TLS record header (go `recordHeaderLen`).
const RECORD_HEADER_LEN: usize = 5;

/// A server config on aws-lc-rs with rustls' default protocol versions.
pub(crate) fn server_config_builder(
) -> Result<ConfigBuilder<ServerConfig, WantsVerifier>, rustls::Error> {
    ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
}

/// Build the acceptor from the PEM files, as go's `tls.LoadX509KeyPair`.
pub(crate) fn load_acceptor(
    cert_file: &str,
    key_file: &str,
) -> Result<TlsAcceptor, Box<dyn std::error::Error + Send + Sync>> {
    let certs = CertificateDer::pem_slice_iter(&std::fs::read(cert_file)?)
        .collect::<Result<Vec<_>, _>>()?;
    let leaf = certs
        .first()
        .ok_or("failed to find any PEM data in certificate input")?
        .clone();
    let key = PrivateKeyDer::from_pem_slice(&std::fs::read(key_file)?)?;
    // go goes by the content of the key, not by its label
    let key = PrivateKeyDer::try_from(key.secret_der().to_vec())?;

    let builder = server_config_builder()?.with_no_client_auth();
    let key = builder
        .crypto_provider()
        .key_provider
        .load_private_key(key)?;
    // rustls does not read an X.509 v1 certificate, which go does: there the
    // key is looked for in its bytes
    let public_key = key.public_key();
    let has_key = public_key.is_some_and(|spki| {
        let spki: &[u8] = spki.as_ref();
        leaf.windows(spki.len()).any(|bytes| bytes == spki)
    });
    let certified = CertifiedKey::new(certs, key);
    if !has_key {
        certified.keys_match()?;
    }
    let config = builder.with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// Do the TLS handshake of an accepted connection.
///
/// A client whose first bytes are no TLS record gets what go's `net/http` and
/// `crypto/tls` send: a plain `400 Bad Request` for an HTTP request, an alert
/// for SSLv2, else nothing.
pub(crate) async fn accept<S>(
    acceptor: &TlsAcceptor,
    mut stream: S,
) -> io::Result<impl AsyncRead + AsyncWrite + Unpin + Send + 'static>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // go's first read takes up to `bytes.MinRead` more: what is left unread
    // would reset the connection before the client has the answer
    let mut first = Vec::with_capacity(RECORD_HEADER_LEN + 512);
    while first.len() < RECORD_HEADER_LEN {
        if stream.read_buf(&mut first).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    if let Some((answer, reason)) = not_tls(&first) {
        stream.write_all(answer).await?;
        return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
    }
    let (read, write) = tokio::io::split(stream);
    let stream = tokio::io::join(Cursor::new(first).chain(read), write);
    acceptor.accept(stream).await
}

/// The answer to, and the name of, first bytes that are no TLS record (go
/// `Conn.readRecordOrCCS` and `tlsRecordHeaderLooksLikeHTTP`).
fn not_tls(first: &[u8]) -> Option<(&'static [u8], &'static str)> {
    const ALERT: u8 = 0x15;
    const HANDSHAKE: u8 = 0x16;
    match first {
        [0x80, ..] => Some((
            b"\x15\x03\x01\x00\x02\x02\x46",
            "unsupported SSLv2 handshake received",
        )),
        [ALERT | HANDSHAKE, 0..=0x0f, ..] => None,
        [b'G', b'E', b'T', b' ', b'/', ..]
        | [b'H', b'E', b'A', b'D', b' ', ..]
        | [b'P', b'O', b'S', b'T', b' ', ..]
        | [b'P', b'U', b'T', b' ', b'/', ..]
        | [b'O', b'P', b'T', b'I', b'O', ..] => Some((
            b"HTTP/1.0 400 Bad Request\r\n\r\nClient sent an HTTP request to an HTTPS server.\n",
            "client sent an HTTP request to an HTTPS server",
        )),
        _ => Some((b"", "first record does not look like a TLS handshake")),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use base64::Engine;
    use tokio::net::{TcpListener, TcpStream};

    use crate::connect::{try_connect, ConnectConfig};
    use crate::gossip_node::GossipNode;
    use crate::phonebook::Phonebook;
    use crate::ws_network::{WebsocketNetwork, WebsocketNetworkConfig};

    use super::*;

    #[derive(serde::Deserialize)]
    struct Probe {
        tls: bool,
        send: String,
        reply: String,
        end: String,
    }

    #[derive(serde::Deserialize)]
    struct Row {
        name: String,
        cert: Option<String>,
        key: Option<String>,
        start: String,
        listen: bool,
        scheme: String,
        probes: Vec<Probe>,
    }

    fn rows() -> Vec<Row> {
        include_str!("../tests/fixtures/tls_relay_go.jsonl")
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// A relay with the files of `row`.
    fn relay(row: &Row, dir: &std::path::Path) -> Arc<WebsocketNetwork> {
        let file = |name: &str, content: &Option<String>| {
            let content = content.as_ref()?;
            let path = dir.join(name);
            if content != "missing" {
                std::fs::write(&path, content).unwrap();
            }
            Some(path.to_str().unwrap().to_string())
        };
        let config = WebsocketNetworkConfig {
            genesis_id: "test-v1.0".to_string(),
            network_id: "test".to_string(),
            net_address: Some("127.0.0.1:0".to_string()),
            relay_messages: true,
            gossip_fanout: 0,
            tls_cert_file: file("cert.pem", &row.cert),
            tls_key_file: file("key.pem", &row.key),
            ..Default::default()
        };
        let phonebook = Arc::new(Phonebook::new(10, Duration::from_secs(60)));
        Arc::new(WebsocketNetwork::new(config, phonebook))
    }

    async fn tls_client(tcp: TcpStream) -> Option<tokio_native_tls::TlsStream<TcpStream>> {
        let connector = native_tls::TlsConnector::builder()
            .danger_accept_invalid_certs(true)
            .danger_accept_invalid_hostnames(true)
            .build()
            .unwrap();
        tokio_native_tls::TlsConnector::from(connector)
            .connect("localhost", tcp)
            .await
            .ok()
    }

    /// What a client that sends `send` gets back, and how that ends.
    async fn exchange(
        mut stream: impl AsyncRead + AsyncWrite + Unpin,
        send: &[u8],
        limit: Duration,
    ) -> (Vec<u8>, &'static str) {
        let mut reply = Vec::new();
        let read = async {
            // the server may have closed the connection already
            let _ = stream.write_all(send).await;
            let _ = stream.read_to_end(&mut reply).await;
        };
        let end = match tokio::time::timeout(limit, read).await {
            Ok(()) => "eof",
            Err(_) => "timeout",
        };
        (reply, end)
    }

    async fn probe(addr: &str, probe: &Probe) -> (String, &'static str) {
        let send = base64::engine::general_purpose::STANDARD
            .decode(&probe.send)
            .unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        // go's client waited 500 ms; an answer may take longer on a busy machine
        let limit = match probe.end.as_str() {
            "eof" => Duration::from_secs(20),
            _ => Duration::from_millis(500),
        };
        let (reply, end) = if probe.tls {
            let handshake = tokio::time::timeout(limit, tls_client(tcp));
            match handshake.await.ok().flatten() {
                Some(stream) => exchange(stream, &send, limit).await,
                None => return (String::new(), "handshake"),
            }
        } else {
            exchange(tcp, &send, limit).await
        };
        let reply = String::from_utf8(reply).unwrap();
        // the headers of the other answers are compared elsewhere
        let status_only = probe.tls || probe.reply.starts_with("HTTP/1.1");
        match status_only {
            true => (reply.lines().next().unwrap_or("").to_string(), end),
            false => (reply, end),
        }
    }

    /// Each pair of files gives what the go relay with them gave.
    #[tokio::test]
    async fn the_tls_listener_answers_as_go() {
        let rows = rows();
        assert!(rows.len() >= 23);
        let mut wrong = Vec::new();
        for row in &rows {
            let dir = tempfile::tempdir().unwrap();
            let net = relay(row, dir.path());
            let start = net
                .start_arc()
                .await
                .map_or_else(|e| e.to_string(), |()| String::new());
            let (addr, listen) = net.address();
            let scheme = net.public_address();
            let scheme = scheme.split("://").next().unwrap();
            if (start.as_str(), listen, scheme) != (&row.start, row.listen, &row.scheme) {
                wrong.push(format!("{}: {start:?} {listen} {scheme}", row.name));
            }
            if !listen {
                continue;
            }
            for want in &row.probes {
                let got = probe(&addr, want).await;
                let reply = match want.reply.starts_with("HTTP/1.1") {
                    true => want.reply.lines().next().unwrap(),
                    false => &want.reply,
                };
                if (got.0.as_str(), got.1) != (reply, want.end.as_str()) {
                    wrong.push(format!(
                        "{}: tls {} {}: {got:?}, go {:?}",
                        row.name,
                        want.tls,
                        want.send,
                        (reply, &want.end)
                    ));
                }
            }
            net.stop().await;
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// The gossip handshake and the websocket work above the relay's TLS.
    #[tokio::test]
    async fn a_peer_connects_to_the_relay_over_tls() {
        let rows = rows();
        let row = rows.iter().find(|r| r.name == "p256 pkcs8").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let net = relay(row, dir.path());
        net.start_arc().await.unwrap();
        let (addr, _) = net.address();

        // our dialer checks certificates: this adds TLS without that
        let plain = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plain_addr = plain.local_addr().unwrap().to_string();
        let proxy = tokio::spawn(async move {
            let (mut client, _) = plain.accept().await.unwrap();
            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut relay = tls_client(tcp).await.expect("the TLS handshake");
            let _ = tokio::io::copy_bidirectional(&mut client, &mut relay).await;
        });
        let config = ConnectConfig {
            genesis_id: "test-v1.0".to_string(),
            ..ConnectConfig::default()
        };
        let peer = try_connect(&plain_addr, &config).await.expect("connected");
        let peers = |want: usize| {
            let net = Arc::clone(&net);
            async move {
                for _ in 0..500 {
                    if net.peer_count().await == want {
                        return true;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                false
            }
        };
        assert!(peers(1).await, "the relay has the peer");
        peer.close();
        assert!(peers(0).await, "the relay saw it go");
        proxy.await.unwrap();
        net.stop().await;
    }
}
