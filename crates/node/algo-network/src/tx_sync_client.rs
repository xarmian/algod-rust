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

//! Transaction-sync client — HTTP peer side of the [`TxSyncer`] pull
//! protocol (issues #774, #792).
//!
//! [`HttpTxSyncClient`] implements [`TxSyncPeerClient`] against
//! [`crate::tx_sync_service::TxSyncService`]'s HTTP endpoint, speaking
//! go's real Bloom-filter wire protocol (`rpcs/httpTxSync.go`'s
//! `HTTPTxSync.Sync`): build a [`Filter`] sized by
//! `Filter::optimal(pending.len(), 0.01)` (matching go's
//! `TxSyncer.syncFromClient`'s `bloomFilterFalsePositiveRate`), set every
//! locally-pending txid, POST it form-encoded to go's real path
//! (`/v1/{genesisID}/txsync`), and regroup the flat response array by each
//! transaction's `Group` field (matching go's
//! `bookkeeping.SignedTxnsToGroups`).
//!
//! Go's filter uses a monotonically-incrementing per-syncer `counter` as
//! the hash prefix, purely so successive filters from the same client
//! don't share identical hash patterns; the wire format does not require
//! (and the peer does not verify) any particular prefix value, so this
//! client uses a fresh random `u32` per call instead of threading a
//! persistent counter through every [`HttpTxSyncClient`] —
//! [`GossipTxSyncPeerSource`] constructs a new client per sampled peer
//! each round, and a random nonce gives the same "don't repeat" property
//! without extra shared mutable state.
//!
//! [`GossipTxSyncPeerSource`] implements [`PeerSource`] by sampling one
//! outgoing-connected peer from any [`GossipNode`] (`WebsocketNetwork` or
//! the libp2p `P2pTransport` both qualify), matching Go's
//! `TxSyncer.syncFromClient` peer selection
//! (`GossipNode.GetPeers(PeersConnectedOut)` + random pick) — see that
//! trait method's own doc comment for why only *outgoing* connections are
//! sampled: those are the peers we dialed via their advertised
//! `net_address`, which is exactly the host:port this module's HTTP
//! client needs to be dialable (an inbound peer's ephemeral source port
//! is not).
//!
//! [`TxSyncer`]: crate::tx_syncer::TxSyncer
//! [`PeerSource`]: crate::tx_syncer::PeerSource

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::StreamExt;
use rand::RngExt;

use algo_types::{Digest, SignedTransaction};

use crate::bloom::Filter;
use crate::gossip_node::{GossipNode, PeerOption};
use crate::tx_sync_service::{TX_SYNC_REQUEST_CONTENT_TYPE, TX_SYNC_RESPONSE_CONTENT_TYPE};
use crate::tx_syncer::{PeerSource, TxSyncError, TxSyncPeerClient};

/// False-positive rate for the client's Bloom filter, matching go's
/// `rpcs.bloomFilterFalsePositiveRate` (`txSyncer.go`).
const BLOOM_FALSE_POSITIVE_RATE: f64 = 0.01;

/// Partition a flat list of transactions into groups by each txn's
/// `Group` field. A zero `Group` (ungrouped) always starts its own
/// singleton group, even for consecutive ungrouped txns; a nonzero
/// `Group` shared by consecutive txns bundles them together. Matches go's
/// `data/bookkeeping.SignedTxnsToGroups` exactly.
fn signed_txns_to_groups(txns: Vec<SignedTransaction>) -> Vec<Vec<SignedTransaction>> {
    let mut groups: Vec<Vec<SignedTransaction>> = Vec::new();
    let mut current: Vec<SignedTransaction> = Vec::new();
    for stxn in txns {
        let starts_new_group = match current.first() {
            Some(first) => first.txn.group != stxn.txn.group || first.txn.group == [0u8; 32],
            None => false,
        };
        if starts_new_group {
            groups.push(std::mem::take(&mut current));
        }
        current.push(stxn);
    }
    if !current.is_empty() {
        groups.push(current);
    }
    groups
}

/// [`TxSyncPeerClient`] that pulls missing transactions from a peer over
/// HTTP, against [`crate::tx_sync_service::TxSyncService`]'s endpoint.
pub struct HttpTxSyncClient {
    peer_addr: String,
    genesis_id: String,
    http: reqwest::Client,
    /// Cap on the total response bytes read from the peer — defense
    /// against a peer that lies about (or omits) `Content-Length` and
    /// streams an unbounded body. Mirrors go's `maxTxSyncResponseBytes`.
    response_size_limit: usize,
}

impl HttpTxSyncClient {
    /// Build a client that will sync against `peer_addr`
    /// (`host:port`, dialable — see module doc).
    #[must_use]
    pub fn new(
        peer_addr: String,
        genesis_id: String,
        http: reqwest::Client,
        response_size_limit: usize,
    ) -> Self {
        Self {
            peer_addr,
            genesis_id,
            http,
            response_size_limit: response_size_limit.max(1),
        }
    }
}

#[async_trait]
impl TxSyncPeerClient for HttpTxSyncClient {
    fn address(&self) -> String {
        self.peer_addr.clone()
    }

    async fn sync(
        &self,
        pending: &[Digest],
        timeout: Duration,
    ) -> Result<Vec<Vec<SignedTransaction>>, TxSyncError> {
        // A single overall deadline for the whole round-trip (send +
        // headers + body read), not one `timeout` budget for the send and
        // a *second*, fresh `timeout` budget for the read — a peer that's
        // merely slow (not hung) could otherwise make one `sync()` call
        // take up to ~2x the configured `sync_timeout`.
        let deadline = tokio::time::Instant::now() + timeout;

        // Build go's real wire request: a Bloom filter over every locally
        // pending txid, sized by go's own `Optimal` formula. See the
        // module doc comment for why the prefix is a random nonce rather
        // than a threaded, persistent counter.
        let (size_bits, num_hashes) = Filter::optimal(pending.len(), BLOOM_FALSE_POSITIVE_RATE);
        let prefix: u32 = rand::rng().random();
        let mut filter = Filter::new(size_bits, num_hashes, prefix);
        for id in pending {
            filter.set(id.as_bytes());
        }
        let bloom_param = base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE,
            filter.marshal_binary(),
        );
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("bf", &bloom_param)
            .finish()
            .into_bytes();

        // go's real path: `/v1/{genesisID}/txsync` (`TxServiceHTTPPath`).
        let url = format!("http://{}/v1/{}/txsync", self.peer_addr, self.genesis_id);

        let send_result = tokio::time::timeout(
            deadline.saturating_duration_since(tokio::time::Instant::now()),
            self.http
                .post(&url)
                .header("Content-Type", TX_SYNC_REQUEST_CONTENT_TYPE)
                .body(body)
                .send(),
        )
        .await;
        let response = match send_result {
            Ok(Ok(resp)) => resp,
            Ok(Err(e)) => {
                return Err(TxSyncError::Peer {
                    peer: self.peer_addr.clone(),
                    message: e.to_string(),
                })
            }
            Err(_) => {
                return Err(TxSyncError::Timeout {
                    peer: self.peer_addr.clone(),
                    elapsed: timeout,
                })
            }
        };

        // go's server returns 204 No Content when it has nothing to send
        // (`HTTPTxSync.Sync`'s `http.StatusNoContent` case) rather than an
        // empty 200 body; our `TxSyncService` always answers 200 with an
        // empty array, but tolerate 204 too since it's the real go
        // server's documented behavior for "no transactions".
        if response.status() == reqwest::StatusCode::NO_CONTENT {
            return Ok(Vec::new());
        }
        if !response.status().is_success() {
            return Err(TxSyncError::Peer {
                peer: self.peer_addr.clone(),
                message: format!("unexpected status {}", response.status()),
            });
        }

        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        if content_type.as_deref() != Some(TX_SYNC_RESPONSE_CONTENT_TYPE) {
            return Err(TxSyncError::Peer {
                peer: self.peer_addr.clone(),
                message: format!("unexpected response content type {content_type:?}"),
            });
        }

        let bytes = self.read_bounded(response, deadline, timeout).await?;
        let txns = decode_tx_sync_response(&bytes).map_err(|e| TxSyncError::Peer {
            peer: self.peer_addr.clone(),
            message: format!("decode response: {e}"),
        })?;
        Ok(signed_txns_to_groups(txns))
    }
}

/// go's `rpcs.maxTxSyncResponseTxns`.
const MAX_TX_SYNC_RESPONSE_TXNS: usize = 25_000;

/// Decode a tx-sync response body: go v5.1 `protocol.Decode` into the generated
/// `txSyncResponse` (`[]transactions.SignedTxn`, `rpcs/httpTxSync.go`, `Sync`;
/// before v5.1 it was go-codec's `DecodeReflect`, #6729): a key `SignedTxn`
/// lacks (including the block-only `hgi`/`hgh`/`ApplyData` keys of a
/// `SignedTxnInBlock`) fails the whole response (issue #2396), at most
/// `maxTxSyncResponseTxns` (25000) elements are allocated, every struct is a
/// map (the generated decoders read no array form), `required` fields and
/// `allocbound`s are enforced, `nil` is an empty response and trailing bytes
/// are ignored (go-codec compat in `DecodeMsgp`).
///
/// Synchronous: the strict-unknown-fields mode is thread-local and must not be
/// held across an `.await`.
pub fn decode_tx_sync_response(bytes: &[u8]) -> Result<Vec<SignedTransaction>, String> {
    let _strict = algo_types::strict_unknown_fields(bytes);
    let mut rd = bytes;
    if rd.first() == Some(&0xc0) {
        return Ok(Vec::new());
    }
    let n = rmp::decode::read_array_len(&mut rd).map_err(|e| format!("txns array: {e}"))?;
    // go's `msgp:allocbound txSyncResponse maxTxSyncResponseTxns`.
    if n as usize > MAX_TX_SYNC_RESPONSE_TXNS {
        return Err(format!(
            "msgp: length overflow: {n} > {MAX_TX_SYNC_RESPONSE_TXNS}"
        ));
    }
    let mut txns = Vec::with_capacity((n as usize).min(1024));
    for i in 0..n {
        // the generated decoder's verdict and text first (maps only, required
        // fields, allocbounds), then the value
        let used = algo_codec::decode_signed_txn_go(rd).map_err(|e| format!("txn {i}: {e}"))?;
        txns.push(
            SignedTransaction::decode_from_reader(&mut &rd[..used])
                .map_err(|e| format!("txn {i}: {e}"))?,
        );
        rd = &rd[used..];
    }
    Ok(txns)
}

impl HttpTxSyncClient {
    /// Read `response`'s body, aborting as soon as it would exceed
    /// `response_size_limit` bytes or `deadline` passes — whichever comes
    /// first. Never trusts `Content-Length` alone: a peer can omit or
    /// understate it and still stream an unbounded body, so the stream
    /// itself is capped as it's read.
    ///
    /// `deadline` is the *overall* round-trip deadline computed once in
    /// [`sync`](Self::sync) (not a fresh `timeout` window started here) —
    /// see that method's comment. `original_timeout` is threaded through
    /// only to report in [`TxSyncError::Timeout`].
    async fn read_bounded(
        &self,
        response: reqwest::Response,
        deadline: tokio::time::Instant,
        original_timeout: Duration,
    ) -> Result<Vec<u8>, TxSyncError> {
        let mut buf = Vec::new();
        let mut stream = response.bytes_stream();
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let next = tokio::time::timeout(remaining, stream.next())
                .await
                .map_err(|_| TxSyncError::Timeout {
                    peer: self.peer_addr.clone(),
                    elapsed: original_timeout,
                })?;
            match next {
                Some(Ok(chunk)) => {
                    buf.extend_from_slice(&chunk);
                    if buf.len() > self.response_size_limit {
                        return Err(TxSyncError::Peer {
                            peer: self.peer_addr.clone(),
                            message: format!(
                                "response exceeded {}-byte cap",
                                self.response_size_limit
                            ),
                        });
                    }
                }
                Some(Err(e)) => {
                    return Err(TxSyncError::Peer {
                        peer: self.peer_addr.clone(),
                        message: e.to_string(),
                    })
                }
                None => break,
            }
        }
        Ok(buf)
    }
}

/// [`PeerSource`] backed by any [`GossipNode`]'s outgoing-connected
/// peers.
///
/// Sampling only [`PeerOption::PeersConnectedOut`] (rather than all
/// peers, or `PeersConnectedIn`) means every candidate is a peer *this*
/// node dialed via its advertised `net_address` — the same host:port
/// that peer's HTTP server (block service, tx-sync service) listens on.
/// An inbound peer's observed address is its ephemeral outbound source
/// port, which is not meaningfully dialable, so it's deliberately never
/// sampled here (mirrors go's `TxSyncer` peer selection, and this
/// module's own `crate::tx_syncer` skeleton doc comment).
pub struct GossipTxSyncPeerSource {
    gossip: Arc<dyn GossipNode>,
    genesis_id: String,
    http: reqwest::Client,
    response_size_limit: usize,
}

impl GossipTxSyncPeerSource {
    /// Build a peer source over `gossip`.
    #[must_use]
    pub fn new(
        gossip: Arc<dyn GossipNode>,
        genesis_id: String,
        http: reqwest::Client,
        response_size_limit: usize,
    ) -> Self {
        Self {
            gossip,
            genesis_id,
            http,
            response_size_limit,
        }
    }
}

impl PeerSource for GossipTxSyncPeerSource {
    fn sample_peer(&self) -> Option<Arc<dyn TxSyncPeerClient>> {
        let peers = self.gossip.get_peers(&[PeerOption::PeersConnectedOut]);
        if peers.is_empty() {
            return None;
        }
        let idx = rand::rng().random_range(0..peers.len());
        let addr = peers[idx].get_address().to_string();
        Some(Arc::new(HttpTxSyncClient::new(
            addr,
            self.genesis_id.clone(),
            self.http.clone(),
            self.response_size_limit,
        )))
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gossip_node::Peer;
    use crate::tx_sync_service::{PendingTxGroupsSource, TxSyncService};
    use algo_codec::compute_txn_id;
    use std::net::TcpListener;

    fn make_txn(fee: u64) -> SignedTransaction {
        let mut stx = SignedTransaction::default();
        // See the identical comment in `tx_sync_service`'s test helper: a
        // real pending transaction always has a non-empty type and a
        // non-zero sender, and the server's response now goes through the
        // real canonical wire encoding (which omits either when
        // zero-valued), so this fixture must set both.
        stx.txn.txn_type = algo_types::TxnType::Pay;
        stx.txn.sender = algo_types::Address([1u8; 32]);
        stx.txn.fee = fee;
        stx
    }

    /// go v5.1.1's `TestTxSyncResponseDecode` (`rpcs/httpTxSync_test.go`).
    #[test]
    fn tx_sync_response_decode_go_v5_1_1() {
        let encode = |txns: &[SignedTransaction]| {
            let mut out = vec![0xdd];
            out.extend_from_slice(&(txns.len() as u32).to_be_bytes());
            for t in txns {
                out.extend_from_slice(&algo_codec::canonical_encode_signed_transaction(t));
            }
            out
        };
        // normal
        let txns = vec![make_txn(1000), make_txn(7)];
        let decoded = decode_tx_sync_response(&encode(&txns)).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[1].txn.fee, 7);
        // empty response: an empty array and nil both decode to nothing
        assert!(decode_tx_sync_response(&[0x90]).unwrap().is_empty());
        assert!(decode_tx_sync_response(&[0xc0]).unwrap().is_empty());
        // a nil element is refused, `txn` being required
        let mut nils = vec![0xdd, 0, 0, 0, 8];
        nils.extend_from_slice(&[0xc0; 8]);
        let err = decode_tx_sync_response(&nils).unwrap_err();
        assert!(err.contains("missing required field: txn"), "{err}");
        // at the bound
        let minimal = make_txn(0);
        let at =
            decode_tx_sync_response(&encode(&vec![minimal.clone(); MAX_TX_SYNC_RESPONSE_TXNS]))
                .unwrap();
        assert_eq!(at.len(), MAX_TX_SYNC_RESPONSE_TXNS);
        // over the bound: refused before the array is allocated
        let err = decode_tx_sync_response(&encode(&vec![minimal; MAX_TX_SYNC_RESPONSE_TXNS + 1]))
            .unwrap_err();
        assert!(err.contains("length overflow"), "{err}");
    }

    /// A repeated `txn` key decodes into the `Transaction` already there (the
    /// generated decoder merges), so its `required` members persist: the
    /// fuzz mutants `{txn: <full>, txn: {}}` are accepted by go (#2555).
    #[test]
    fn a_repeated_txn_key_merges_into_the_decoded_transaction() {
        let one = algo_codec::canonical_encode_signed_transaction(&make_txn(5));
        // one = fixmap(1) 'txn' <txn map>; repeat the key with an empty map
        assert_eq!(&one[..5], &[0x81, 0xa3, b't', b'x', b'n']);
        let mut body = vec![0x91, 0x82];
        body.extend_from_slice(&one[1..]);
        body.extend_from_slice(&[0xa3, b't', b'x', b'n', 0x80]);
        let txns = decode_tx_sync_response(&body).expect("go accepts the merge");
        assert_eq!(txns[0].txn.fee, 5);
    }

    struct FakePool(Vec<Vec<SignedTransaction>>);
    impl PendingTxGroupsSource for FakePool {
        fn pending_tx_groups(&self) -> Vec<Vec<SignedTransaction>> {
            self.0.clone()
        }
    }

    /// Bind an ephemeral loopback port and spawn `router` on it via
    /// axum, returning the bound `host:port`.
    async fn spawn_router(router: axum::Router) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("local_addr");
        let listener = tokio::net::TcpListener::from_std(listener).expect("tokio listener");
        // `TxSyncService`'s handler requires axum's `ConnectInfo<SocketAddr>`
        // extractor (issues #821, #860's peer-fairness gate identifies
        // requesting peers by source IP even when no `TxSyncPeerLimiter` is
        // installed) -- a bare `axum::serve(listener, router)` does not
        // supply it, so this must use the connect-info-aware `MakeService`,
        // exactly as `WebsocketNetwork`'s real relay listener does.
        tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .ok();
        });
        addr.to_string()
    }

    #[tokio::test]
    async fn http_client_pulls_missing_group_from_real_server() {
        let missing = make_txn(7);
        let missing_id = compute_txn_id(&missing.txn);
        let service = TxSyncService::new(
            Arc::new(FakePool(vec![vec![missing.clone()]])),
            "test-genesis".to_string(),
            1_000_000,
        );
        let addr = spawn_router(service.http_router()).await;
        // Give the listener a moment to accept.
        tokio::time::sleep(Duration::from_millis(50)).await;

        let client = HttpTxSyncClient::new(
            addr,
            "test-genesis".to_string(),
            reqwest::Client::new(),
            1_000_000,
        );
        let groups = client
            .sync(&[], Duration::from_secs(5))
            .await
            .expect("sync should succeed");
        assert_eq!(groups.len(), 1);
        assert_eq!(compute_txn_id(&groups[0][0].txn), missing_id);
    }

    #[tokio::test]
    async fn http_client_times_out_against_unreachable_peer() {
        // Port 0 never accepts a connection from a real dial.
        let client = HttpTxSyncClient::new(
            "127.0.0.1:1".to_string(), // reserved, nothing listens here
            "g".to_string(),
            reqwest::Client::new(),
            1_000,
        );
        let result = client.sync(&[], Duration::from_millis(200)).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn oversized_response_is_rejected_not_buffered_unbounded() {
        // Server has no cap of its own here — the fake pool returns one
        // big group, and the *client's* response_size_limit is what
        // must bite.
        let big_note = vec![0u8; 4096];
        let mut big_txn = make_txn(1);
        big_txn.txn.note = serde_bytes::ByteBuf::from(big_note);
        let service = TxSyncService::new(
            Arc::new(FakePool(vec![vec![big_txn]])),
            "g".to_string(),
            10_000_000, // server-side cap is generous
        );
        let addr = spawn_router(service.http_router()).await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let client = HttpTxSyncClient::new(
            addr,
            "g".to_string(),
            reqwest::Client::new(),
            16, // client-side cap: far smaller than the actual response
        );
        let result = client.sync(&[], Duration::from_secs(5)).await;
        assert!(
            matches!(result, Err(TxSyncError::Peer { .. })),
            "expected a bounded-size rejection, got {result:?}"
        );
    }

    /// Port of `TestSyncFromUnsupportedClient` (`rpcs/txSyncer_test.go`):
    /// go's test simulates a peer whose RPC layer returns `nil, nil` (no
    /// error, no reply) for the sync call — the behavior of a peer too old
    /// (or otherwise incapable) to understand the sync RPC method at all —
    /// and asserts `syncFromClient` treats that as an error rather than
    /// silently proceeding with zero groups.
    ///
    /// algod-rust's tx-sync is HTTP-pull rather than RPC-over-gossip, so
    /// the direct analog of "peer doesn't understand this sync protocol"
    /// is a peer whose HTTP server has no handler at all for the
    /// `/v1/{genesisID}/txsync` path (a stock 404, not the 400
    /// `wrong_genesis_id_is_bad_request` gives for a *recognized* endpoint
    /// with a mismatched genesis). Pins that `HttpTxSyncClient::sync`
    /// surfaces this as `TxSyncError::Peer`, not `Ok(vec![])`.
    #[tokio::test]
    async fn http_client_rejects_response_from_unsupported_peer() {
        // A router that answers everything with 404 -- standing in for a
        // peer with no txsync handler registered at all.
        let router = axum::Router::new()
            .fallback(|| async { (http::StatusCode::NOT_FOUND, "no such route") });
        let addr = spawn_router(router).await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let client =
            HttpTxSyncClient::new(addr, "g".to_string(), reqwest::Client::new(), 1_000_000);
        let result = client.sync(&[], Duration::from_secs(5)).await;
        assert!(
            matches!(result, Err(TxSyncError::Peer { .. })),
            "an unsupported/unrecognized peer must be a sync error, not Ok(_), got {result:?}"
        );
    }

    /// go's server returns a *flat* array (`protocol.EncodeReflect(txns)`
    /// over `[]transactions.SignedTxn`, never grouped); the client must
    /// reconstruct groups from each txn's `Group` field
    /// (`bookkeeping.SignedTxnsToGroups`). This proves that round-trip
    /// through the real (in-process) `TxSyncService` server.
    #[tokio::test]
    async fn http_client_regroups_flat_response_by_group_field() {
        let group_id = [7u8; 32];
        let mut a = make_txn(1);
        a.txn.group = group_id;
        let mut b = make_txn(2);
        b.txn.group = group_id;
        let solo = make_txn(3); // ungrouped -- its own singleton group

        let service = TxSyncService::new(
            Arc::new(FakePool(vec![
                vec![a.clone(), b.clone()],
                vec![solo.clone()],
            ])),
            "g".to_string(),
            1_000_000,
        );
        let addr = spawn_router(service.http_router()).await;
        tokio::time::sleep(Duration::from_millis(50)).await;

        let client =
            HttpTxSyncClient::new(addr, "g".to_string(), reqwest::Client::new(), 1_000_000);
        let mut groups = client
            .sync(&[], Duration::from_secs(5))
            .await
            .expect("sync should succeed");
        groups.sort_by_key(|g| g.len());

        assert_eq!(groups.len(), 2, "grouped pair + solo singleton");
        assert_eq!(groups[0], vec![solo]);
        assert_eq!(groups[1], vec![a, b]);
    }

    #[test]
    fn signed_txns_to_groups_bundles_consecutive_same_group() {
        let group_id = [9u8; 32];
        let mut a = make_txn(1);
        a.txn.group = group_id;
        let mut b = make_txn(2);
        b.txn.group = group_id;
        let groups = signed_txns_to_groups(vec![a.clone(), b.clone()]);
        assert_eq!(groups, vec![vec![a, b]]);
    }

    #[test]
    fn signed_txns_to_groups_splits_ungrouped_into_singletons() {
        let a = make_txn(1);
        let b = make_txn(2);
        let groups = signed_txns_to_groups(vec![a.clone(), b.clone()]);
        assert_eq!(groups, vec![vec![a], vec![b]]);
    }

    #[test]
    fn signed_txns_to_groups_breaks_on_group_change() {
        let mut a = make_txn(1);
        a.txn.group = [1u8; 32];
        let mut b = make_txn(2);
        b.txn.group = [2u8; 32];
        let groups = signed_txns_to_groups(vec![a.clone(), b.clone()]);
        assert_eq!(groups, vec![vec![a], vec![b]]);
    }

    /// `peers`: the connections; `relays`: the phonebook's relays.
    struct FakeGossip {
        peers: Vec<Arc<dyn Peer>>,
        relays: Vec<Arc<dyn Peer>>,
    }

    #[async_trait]
    impl GossipNode for FakeGossip {
        fn address(&self) -> (String, bool) {
            (String::new(), false)
        }
        async fn broadcast(
            &self,
            _tag: crate::tag::Tag,
            _data: Vec<u8>,
            _wait: bool,
            _except: Option<Arc<dyn Peer>>,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            Ok(())
        }
        async fn relay(
            &self,
            _tag: crate::tag::Tag,
            _data: Vec<u8>,
            _wait: bool,
            _except: Option<Arc<dyn Peer>>,
        ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            Ok(())
        }
        fn disconnect(&self, _peer: Arc<dyn Peer>) {}
        fn disconnect_peers(&self) {}
        async fn request_connect_outgoing(&self, _replace: bool) {}
        fn get_peers(&self, options: &[PeerOption]) -> Vec<Arc<dyn Peer>> {
            options
                .iter()
                .flat_map(|o| match o {
                    PeerOption::PeersConnectedOut | PeerOption::PeersConnectedIn => {
                        self.peers.clone()
                    }
                    PeerOption::PeersPhonebookRelays | PeerOption::PeersPhonebookArchivalNodes => {
                        self.relays.clone()
                    }
                })
                .collect()
        }
        async fn start(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            Ok(())
        }
        async fn stop(&self) {}
        fn register_handlers(&self, _dispatch: Vec<crate::handler::TaggedMessageHandler>) {}
        fn clear_handlers(&self) {}
        fn register_validator_handlers(
            &self,
            _dispatch: Vec<crate::handler::TaggedMessageValidatorHandler>,
        ) {
        }
        fn clear_validator_handlers(&self) {}
        fn on_network_advance(&self) {}
        fn get_genesis_id(&self) -> &str {
            "g"
        }
        fn register_http_handler(&self, _path: &str, _handler: axum::Router) {}
    }

    #[test]
    fn peer_source_returns_none_with_no_peers() {
        let source = GossipTxSyncPeerSource::new(
            Arc::new(FakeGossip {
                peers: vec![],
                relays: vec![],
            }),
            "g".to_string(),
            reqwest::Client::new(),
            1_000,
        );
        assert!(source.sample_peer().is_none());
    }

    struct FakePeer {
        addr: String,
    }
    impl Peer for FakePeer {
        fn get_address(&self) -> &str {
            &self.addr
        }
        fn get_connection_latency(&self) -> Duration {
            Duration::ZERO
        }
        fn routing_addr(&self) -> &[u8] {
            &[]
        }
    }

    #[test]
    fn peer_source_returns_a_client_addressed_to_the_sampled_peer() {
        let source = GossipTxSyncPeerSource::new(
            Arc::new(FakeGossip {
                peers: vec![],
                relays: vec![Arc::new(FakePeer {
                    addr: "10.0.0.5:1234".to_string(),
                })],
            }),
            "g".to_string(),
            reqwest::Client::new(),
            1_000,
        );
        let client = source.sample_peer().expect("one peer available");
        assert_eq!(client.address(), "10.0.0.5:1234");
    }

    /// Issue #2732: go's `HTTPTxSync.Sync` takes a random peer from
    /// `GetPeers(PeersPhonebookRelays)` (`rpcs/httpTxSync.go:107-112`), not
    /// from the connections: a relay with no connection yet is asked, and a
    /// connection that is not a phonebook relay never is.
    #[test]
    fn peer_source_samples_the_phonebook_relays_not_the_connections() {
        let peer = |addr: &str| -> Arc<dyn Peer> {
            Arc::new(FakePeer {
                addr: addr.to_string(),
            })
        };
        let source = GossipTxSyncPeerSource::new(
            Arc::new(FakeGossip {
                peers: vec![peer("10.0.0.9:1")],
                relays: vec![peer("relay.example:4161")],
            }),
            "g".to_string(),
            reqwest::Client::new(),
            1_000,
        );
        for _ in 0..20 {
            assert_eq!(
                source.sample_peer().expect("the relay").address(),
                "relay.example:4161"
            );
        }
        let connections_only = GossipTxSyncPeerSource::new(
            Arc::new(FakeGossip {
                peers: vec![peer("10.0.0.9:1")],
                relays: vec![],
            }),
            "g".to_string(),
            reqwest::Client::new(),
            1_000,
        );
        assert!(
            connections_only.sample_peer().is_none(),
            "go returns no peer: the round does nothing"
        );
    }
}
