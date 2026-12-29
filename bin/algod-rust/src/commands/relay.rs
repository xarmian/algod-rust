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

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use algo_ledger::catchpoint::{get_catchpoint_stream, CatchpointError};
use algo_ledger::catchup_service::CatchupLedger;
use algo_ledger::{apply::apply_block_executing_app_calls_for, LedgerStore, SqliteLedger};
use algo_network::{
    BlockRequestHandler, BlockService, BlockServiceError, CatchpointService,
    CatchpointServiceError, ForwardingPolicy, GossipNode, IncomingMessage, LedgerForBlockService,
    LedgerForCatchpointService, MessageHandler, OutgoingMessage, Phonebook, Tag,
    TaggedMessageHandler, WebsocketNetwork, WebsocketNetworkConfig, RELAY_ROLE,
};
use algo_types::Round;
use async_trait::async_trait;
use tokio::sync::Notify;
use tracing::{debug, info, warn};

use crate::commands::network_common::{
    genesis_id_for, networking_active, resolve_account_updates_stats_config,
    resolve_automatic_catchpoint_config, resolve_gossip_fanout, resolve_retention_config,
    resolve_unsigned_limit,
};

// ---------------------------------------------------------------------------
// SqliteLedger-backed block service
// ---------------------------------------------------------------------------

/// How long shutdown waits for an in-flight automatic catchpoint export
/// (issue #770) to finish before giving up (issue #794). Bounded rather
/// than unconditional: `export_catchpoint_file` writes atomically (temp
/// file + rename, issue #794), so an abandoned wait can only lose the
/// newest catchpoint being written -- it can never leave a half-written
/// file at a path a restart or a peer's catchpoint download would treat
/// as valid.
const CATCHPOINT_EXPORT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(30);

/// Wraps a `SqliteLedger` behind a `Mutex` so it can satisfy the
/// `Send + Sync + 'static` bounds required by `LedgerForBlockService`.
///
/// Also provides write methods for block ingestion from peer gossip.
struct LedgerBlockService {
    ledger: Arc<Mutex<SqliteLedger>>,
    /// Checks the certificates of fetched blocks. `None` for a relay that
    /// cannot: one without a genesis file has no stake to weigh votes with
    /// (archive-only mode), and a DevMode chain has no certificates.
    verifier: Option<algo_ledger::AgreementLedgerBridge>,
}

impl LedgerBlockService {
    /// Store a raw block + certificate fetched from a peer, and (when
    /// possible) apply the block's state transitions so the local
    /// ledger's accountbase stays current.
    ///
    /// History: before PLAN-32 / TASK-95 this function passed an empty
    /// `proto` + empty `hdrdata` to `put_block` and skipped block application
    /// entirely — fine for a pure block archive but left the
    /// `accountbase` / `accounttotals` / per-round header fields empty,
    /// which in turn broke `algo_agreement::Certificate::authenticate`
    /// for downstream consumers (the TASK-88 cert cross-verify tool).
    ///
    /// Current behavior:
    /// 1. Decode the block msgpack bytes to a typed `Block`. If decode
    ///    fails we fall back to the legacy behavior (raw blob store
    ///    without apply) so a malformed block doesn't break gossip —
    ///    downstream consumers surface the resulting gaps on their own.
    /// 2. Call `put_block` with the real `proto` (from
    ///    `Block::current_protocol`) and canonical `hdrdata` so
    ///    `LedgerReader::{consensus_version, seed, lookup_digest}` work.
    /// 3. For every round > 0, call `apply_block_executing_app_calls_for` to mutate `accountbase`.
    ///    Round 0 (genesis) is stored without apply since the opening
    ///    state should come from `populate_store`. If apply fails we
    ///    log + continue — still better than silently dropping the
    ///    block. Downstream verification fails visibly in that case.
    fn store_block_and_cert(
        &self,
        round: u64,
        block_data: &[u8],
        cert_data: &[u8],
    ) -> Result<(), String> {
        let mut ledger = self.ledger.lock().map_err(|e| format!("lock: {e}"))?;
        ledger.begin_block().map_err(|e| format!("begin: {e}"))?;

        // Attempt a typed decode. decode_block_fast is the rmp-direct
        // path; fall back to decode_block (serde) for shapes the fast
        // path can't yet round-trip. If BOTH fail and this is round 0,
        // fall back to a raw-bytes archive (genesis blocks have a
        // minimal shape that isn't always round-trip-decodable today);
        // for any other round, treat decode as fatal — we refuse to
        // commit a block we can't apply, to keep accountbase
        // consistent.
        let decoded = algo_codec::decode_block_fast(block_data)
            .or_else(|_| algo_codec::decode_block(block_data));
        match decoded {
            Ok(block) => {
                let proto = block.current_protocol.clone();
                let hdrdata = algo_codec::canonical_encode_block_header_from_block(&block);
                if let Err(e) = ledger.put_block(round, &proto, &hdrdata, block_data) {
                    let _ = ledger.rollback_block();
                    return Err(format!("put_block: {e}"));
                }
                if let Err(e) = ledger.put_block_cert(round, cert_data) {
                    let _ = ledger.rollback_block();
                    return Err(format!("put_block_cert: {e}"));
                }
                // Apply state transitions for non-genesis rounds. Applying
                // round 0 would re-run the genesis transactions (which
                // is both redundant and sometimes incorrect — the genesis
                // state has already been loaded via populate_store).
                if round > 0 {
                    // go re-evaluates every app call on every path; blocks with
                    // an `appl` run the AVM (Execute) like the follow path
                    // (issue #1709), the rest keep the cheap Replay path.
                    let check_payouts = !ledger.is_devmode_chain();
                    if let Err(e) =
                        apply_block_executing_app_calls_for(&mut *ledger, &block, check_payouts)
                    {
                        // Apply failure is fatal: the apply only rolls
                        // back rewards on error, not earlier per-txn
                        // accountbase mutations within the same block.
                        // Committing would leave corrupted state that
                        // future rounds build on. Roll the whole
                        // transaction back instead; gossip will retry
                        // fetching the block.
                        warn!(
                            round = round,
                            error = %e,
                            "apply_block failed; rolling back this round"
                        );
                        let _ = ledger.rollback_block();
                        return Err(format!("apply_block failed: {e}"));
                    }
                }
                ledger.set_current_round(Round(round));
                ledger.commit_block().map_err(|e| format!("commit: {e}"))?;
                Ok(())
            }
            Err(decode_err) if round == 0 => {
                // Round 0 — genesis block shape isn't always round-trip
                // decodable today. Accept the raw msgpack as `hdrdata`
                // so `seed()` extracting the "seed" codec key at the
                // top of the map still works (consumers that need
                // round 0's seed go through this path). Skip apply —
                // populate_store already supplied genesis state.
                warn!(
                    error = %decode_err,
                    "round 0 decode failed; storing raw bytes as hdrdata fallback"
                );
                ledger
                    .put_block(0, "", block_data, block_data)
                    .map_err(|e| {
                        let _ = ledger.rollback_block();
                        format!("put_block: {e}")
                    })?;
                ledger.put_block_cert(0, cert_data).map_err(|e| {
                    let _ = ledger.rollback_block();
                    format!("put_block_cert: {e}")
                })?;
                ledger.set_current_round(Round(0));
                ledger.commit_block().map_err(|e| format!("commit: {e}"))?;
                Ok(())
            }
            Err(decode_err) => {
                // Non-genesis decode failure: refuse to store. Storing
                // without apply would leave the accountbase out of
                // sync with the block history, which poisons all
                // subsequent verification. Rolling back + returning
                // err keeps the gossip fetch loop retrying — if the
                // peer really returned malformed bytes, that's visible
                // in logs.
                let _ = ledger.rollback_block();
                Err(format!(
                    "block decode failed at round {round}: {decode_err}"
                ))
            }
        }
    }

    /// What go checks before it writes a fetched block
    /// (`catchup/service.go` `fetchAndWrite`): the block is the round asked
    /// for, its certificate has a quorum for exactly this block, and the
    /// payset is the one the header commits to.
    fn authenticate(&self, round: u64, block_data: &[u8], cert_data: &[u8]) -> Result<(), String> {
        let Some(verifier) = &self.verifier else {
            return Ok(());
        };
        let block = algo_codec::decode_block(block_data).map_err(|e| format!("block: {e}"))?;
        if block.round.0 != round {
            return Err(format!("asked for round {round}, got {}", block.round));
        }
        let bundle = algo_agreement::codec::decode_bundle(cert_data)
            .map_err(|e| format!("certificate: {e}"))?;
        verifier.authenticate_block(&block, &algo_agreement::Certificate::from_bundle(&bundle))?;
        let payset = algo_codec::extract_raw_payset_blobs_from_block(block_data).ok();
        if !algo_validate::contents_match_header(&block, payset.as_deref())? {
            return Err("the block contents do not match its header".to_string());
        }
        Ok(())
    }

    fn latest_round_inner(&self) -> u64 {
        self.ledger.lock().map(|l| l.current_round().0).unwrap_or(0)
    }
}

impl LedgerForBlockService for LedgerBlockService {
    fn encoded_block_cert(&self, round: u64) -> Result<(Vec<u8>, Vec<u8>), BlockServiceError> {
        let ledger = self
            .ledger
            .lock()
            .map_err(|_| BlockServiceError::BlockNotAvailable {
                round,
                latest_round: None,
            })?;
        let latest = ledger.current_round().0;

        let block_data = ledger
            .get_block_data(round)
            .map_err(|_| BlockServiceError::BlockNotAvailable {
                round,
                latest_round: Some(latest),
            })?
            .ok_or(BlockServiceError::BlockNotAvailable {
                round,
                latest_round: Some(latest),
            })?;

        let cert_data = ledger
            .get_block_cert(round)
            .map_err(|_| BlockServiceError::BlockNotAvailable {
                round,
                latest_round: Some(latest),
            })?
            .unwrap_or_default();

        Ok((block_data, cert_data))
    }

    fn latest_round(&self) -> u64 {
        self.latest_round_inner()
    }
}

// ---------------------------------------------------------------------------
// Catchpoint-directory-backed catchpoint service (issue #955)
// ---------------------------------------------------------------------------

/// Adapts a catchpoint directory on disk to [`LedgerForCatchpointService`],
/// wiring [`algo_ledger::catchpoint::get_catchpoint_stream`] (issue #957) up
/// to the server-side HTTP catchpoint-serving endpoint (go's
/// `rpcs.LedgerService`).
struct CatchpointFileLedger {
    dir: std::path::PathBuf,
}

impl LedgerForCatchpointService for CatchpointFileLedger {
    fn catchpoint_file_bytes(&self, round: u64) -> Result<Vec<u8>, CatchpointServiceError> {
        use std::io::Read;

        let mut stream = get_catchpoint_stream(&self.dir, round).map_err(|e| match e {
            CatchpointError::NotFound(round) => CatchpointServiceError::NotFound { round },
            other => CatchpointServiceError::Internal(other.to_string()),
        })?;
        let mut bytes = Vec::new();
        stream
            .read_to_end(&mut bytes)
            .map_err(|e| CatchpointServiceError::Internal(e.to_string()))?;
        Ok(bytes)
    }
}

// ---------------------------------------------------------------------------
// Gossip handler: notifies the catchup loop when new blocks may be available
// ---------------------------------------------------------------------------

/// A gossip handler that signals the block catchup loop whenever
/// agreement-related messages arrive (ProposalPayload, AgreementVote).
///
/// This handler does not process the message content itself; it simply
/// triggers a wakeup so the catchup loop can fetch the new block via HTTP.
struct BlockNotifyHandler {
    notify: Arc<Notify>,
}

#[async_trait]
impl MessageHandler for BlockNotifyHandler {
    async fn handle(&self, msg: IncomingMessage) -> OutgoingMessage {
        // Signal the catchup loop that new consensus activity was seen.
        self.notify.notify_one();
        OutgoingMessage {
            action: ForwardingPolicy::Broadcast,
            tag: msg.tag,
            payload: msg.data,
            topics: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Block catchup: fetch blocks from peers via HTTP
// ---------------------------------------------------------------------------

/// Parse a `PreEncodedBlockCert` msgpack response body into raw block bytes
/// and raw cert bytes.
///
/// The response is a msgpack map: `{"block": <raw>, "cert": <raw>}`.
/// We decode just enough to extract the two raw byte sequences.
fn parse_block_cert_response(body: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let value: rmpv::Value =
        rmpv::decode::read_value(&mut &body[..]).map_err(|e| format!("msgpack decode: {e}"))?;

    let map = value.as_map().ok_or("response is not a msgpack map")?;

    let mut block_data: Option<Vec<u8>> = None;
    let mut cert_data: Option<Vec<u8>> = None;

    for (key, val) in map {
        let key_str = key.as_str().unwrap_or("");
        match key_str {
            "block" => {
                // Go's PreEncodedBlockCert stores block as raw msgpack bytes
                // (protocol.EncodedBytes = []byte).  In the msgpack response
                // these appear as Binary values — extract the raw bytes directly
                // rather than re-encoding (which would double-wrap them).
                if let Some(bytes) = val.as_slice() {
                    block_data = Some(bytes.to_vec());
                } else {
                    // Fallback: re-encode non-binary values.
                    let mut buf = Vec::new();
                    rmpv::encode::write_value(&mut buf, val)
                        .map_err(|e| format!("re-encode block: {e}"))?;
                    block_data = Some(buf);
                }
            }
            "cert" => {
                if let Some(bytes) = val.as_slice() {
                    cert_data = Some(bytes.to_vec());
                } else {
                    let mut buf = Vec::new();
                    rmpv::encode::write_value(&mut buf, val)
                        .map_err(|e| format!("re-encode cert: {e}"))?;
                    cert_data = Some(buf);
                }
            }
            _ => {}
        }
    }

    let block = block_data.ok_or("response missing 'block' key")?;
    let cert = cert_data.ok_or("response missing 'cert' key")?;
    Ok((block, cert))
}

/// Convert a gossip peer address to an HTTP base URL.
///
/// Peer addresses from the CLI are typically `host:port` (e.g. `go-relay:4161`).
/// Go algod serves both WebSocket gossip and HTTP block service on the same port.
fn peer_to_http_base(addr: &str) -> String {
    if addr.starts_with("http://") || addr.starts_with("https://") {
        addr.to_string()
    } else {
        format!("http://{}", addr)
    }
}

/// Background task that fetches new blocks from peer relays via HTTP and
/// stores them in the local SQLite ledger.
///
/// The loop is woken by the `Notify` signal (from gossip handlers) or by a
/// periodic 2-second poll as a fallback.
async fn block_catchup_loop(
    ledger: Arc<LedgerBlockService>,
    peers: Vec<String>,
    genesis_id: String,
    notify: Arc<Notify>,
    cancel: tokio_util::sync::CancellationToken,
) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("failed to build HTTP client");

    info!(peers = peers.len(), "block catchup loop started");

    loop {
        // Wait for a gossip signal or a timeout (poll fallback).
        tokio::select! {
            _ = cancel.cancelled() => {
                info!("block catchup loop cancelled");
                return;
            }
            _ = notify.notified() => {
                // Woken by gossip activity — try to fetch immediately.
            }
            _ = tokio::time::sleep(Duration::from_secs(2)) => {
                // Periodic poll fallback.
            }
        }

        // Determine what round to fetch next.
        // If current is 0 and we haven't stored the genesis block yet,
        // fetch round 0 first (needed by Go nodes to bootstrap).
        let current = ledger.latest_round_inner();
        let has_genesis = current > 0
            || ledger
                .ledger
                .lock()
                .ok()
                .and_then(|l| l.get_block_data(0).ok().flatten())
                .is_some();
        let next_round = if has_genesis { current + 1 } else { 0 };

        // Try each peer until one succeeds.
        let mut fetched = false;
        for peer_addr in &peers {
            let base = peer_to_http_base(peer_addr);
            let url = format!(
                "{}/v1/{}/block/{}",
                base,
                genesis_id,
                algo_network::format_round_base36(next_round)
            );

            match client.get(&url).send().await {
                Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                    Ok(body) => match parse_block_cert_response(&body) {
                        Ok((block_data, cert_data)) => {
                            let stored = ledger
                                .authenticate(next_round, &block_data, &cert_data)
                                .and_then(|()| {
                                    ledger.store_block_and_cert(next_round, &block_data, &cert_data)
                                });
                            match stored {
                                Ok(()) => {
                                    info!(
                                        round = next_round,
                                        peer = peer_addr.as_str(),
                                        block_bytes = block_data.len(),
                                        cert_bytes = cert_data.len(),
                                        "stored block from peer"
                                    );
                                    fetched = true;
                                }
                                Err(e) => {
                                    warn!(
                                        round = next_round,
                                        error = %e,
                                        "failed to store block"
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            warn!(
                                round = next_round,
                                peer = peer_addr.as_str(),
                                error = %e,
                                "failed to parse block response"
                            );
                        }
                    },
                    Err(e) => {
                        debug!(
                            round = next_round,
                            peer = peer_addr.as_str(),
                            error = %e,
                            "failed to read block response body"
                        );
                    }
                },
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    debug!(
                        round = next_round,
                        peer = peer_addr.as_str(),
                        status = status,
                        "block not available from peer"
                    );
                }
                Err(e) => {
                    debug!(
                        round = next_round,
                        peer = peer_addr.as_str(),
                        error = %e,
                        "failed to connect to peer for block fetch"
                    );
                }
            }

            if fetched {
                break;
            }
        }

        // If we fetched a block successfully, immediately try the next one
        // (don't wait for notify/timeout). This handles catch-up of multiple
        // rounds efficiently.
        if fetched {
            notify.notify_one();
        }
    }
}

// ---------------------------------------------------------------------------
// Run
// ---------------------------------------------------------------------------

/// Run the relay command: start a relay node that listens for inbound
/// connections and forwards gossip messages.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    bind_address: &str,
    genesis_id: &str,
    network: &str,
    peers: &[String],
    incoming_limit: u32,
    max_per_ip: u32,
    rate_limit: u32,
    rate_limit_window_seconds: u64,
    broadcast_limit: i64,
    tls_cert: Option<&str>,
    tls_key: Option<&str>,
    mem_cap_mb: u64,
    ledger_path: &Path,
    genesis_json_path: Option<&Path>,
    node_config: &algo_config::Local,
    data_dir: Option<&Path>,
) -> anyhow::Result<()> {
    // Resolve genesis ID: use the provided value, or look it up by network name.
    let resolved_genesis_id = if genesis_id.is_empty() {
        genesis_id_for(network)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "unknown network '{}': use --genesis-id to specify the genesis ID",
                    network
                )
            })?
            .to_string()
    } else {
        genesis_id.to_string()
    };

    // Decimal megabytes, matching go's `BlockServiceMemCap` literal byte
    // count (`500000000`, not `500 * 1024 * 1024`) — issue #748 fixed a
    // prior binary-MiB interpretation here that overcounted by ~5%.
    let mem_cap = mem_cap_mb * 1_000_000;
    let resolved_broadcast_limit = resolve_unsigned_limit(broadcast_limit);

    info!(
        bind = bind_address,
        genesis_id = %resolved_genesis_id,
        network = network,
        incoming_limit = incoming_limit,
        max_per_ip = max_per_ip,
        rate_limit = rate_limit,
        rate_limit_window_seconds = rate_limit_window_seconds,
        broadcast_limit = broadcast_limit,
        mem_cap_mb = mem_cap_mb,
        peers = peers.len(),
        "starting relay node"
    );

    // Issue #1189: `DisableNetworking` -- a relay is unconditionally a
    // listen server, so `networking_active(true, ...)` reduces to just
    // `!node_config.disable_networking`, but goes through the same helper
    // `participate` uses for consistency. When disabled, no listener opens,
    // no peer is ever dialed, and the block-catchup loop never starts
    // (below) -- mirroring go's `node.go`/`follower_node.go` `startNetwork`
    // closures, which skip `node.net.Start()` entirely under this flag.
    let relay_networking_active = networking_active(true, node_config.disable_networking);
    if !relay_networking_active {
        warn!(
            "DisableNetworking is true in config.json; relay will not listen, dial any peers, \
             or run block catchup"
        );
    }

    // Build phonebook and seed with any initial peer addresses.
    let phonebook = Arc::new(Phonebook::new(
        rate_limit as usize,
        Duration::from_secs(rate_limit_window_seconds),
    ));

    if relay_networking_active && !peers.is_empty() {
        phonebook.replace_peer_list(
            &algo_network::phonebook::websocket_addresses(peers),
            "cli",
            RELAY_ROLE,
        );
        info!(count = peers.len(), "added initial peer addresses");
    }

    // `phonebook.json`'s `Include` allow-list (issue #949, go:
    // `config.LoadPhonebook`) — see `commands::participate::run`'s
    // identical wiring for the full rationale.
    if relay_networking_active {
        if let Some(dir) = data_dir {
            match algo_network::phonebook_file::load_phonebook(dir) {
                Ok(entries) if !entries.is_empty() => {
                    info!(count = entries.len(), "loaded phonebook.json include list");
                    phonebook.add_persistent_peers(
                        &algo_network::phonebook::websocket_addresses(&entries),
                        "phonebook.json",
                        RELAY_ROLE,
                    );
                }
                Ok(_) => {}
                Err(e) => {
                    warn!(error = %e, "failed to load phonebook.json; continuing without it");
                }
            }
        }
    }

    // Build network config with relay mode enabled.
    let config = WebsocketNetworkConfig {
        genesis_id: resolved_genesis_id.clone(),
        network_id: network.to_string(),
        net_address: relay_networking_active.then(|| bind_address.to_string()),
        relay_messages: true,
        incoming_connections_limit: incoming_limit,
        enable_gossip_service: node_config.enable_gossip_service,
        public_address: node_config.public_address.clone(),
        max_connections_per_ip: max_per_ip,
        connections_rate_limiting_count: rate_limit,
        connections_rate_limiting_window: Duration::from_secs(rate_limit_window_seconds),
        broadcast_connections_limit: resolved_broadcast_limit,
        tls_cert_file: tls_cert.map(|s| s.to_string()),
        tls_key_file: tls_key.map(|s| s.to_string()),
        block_service_mem_cap: mem_cap,
        // Issue #788: a relay is unconditionally a listen server (that's
        // what `--bind-address` is), so it always applies go's
        // `enrichNetworkingConfig` `GossipFanout` bump — `node_config`
        // previously wasn't even consulted here, silently ignoring any
        // `GossipFanout` set in `config.json` in favor of a hardcoded
        // `DEFAULT_GOSSIP_FANOUT`/`peers.len()` floor.
        gossip_fanout: resolve_gossip_fanout(node_config, true, peers.len()),
        // Message-hash dedup filter sizing + localhost rate-limit
        // exemption (issue #768) — same `config.json` fields
        // `participate` wires, now available on `relay` too.
        enable_incoming_message_filter: node_config.enable_incoming_message_filter,
        incoming_message_filter_bucket_count: node_config
            .incoming_message_filter_bucket_count
            .max(0) as usize,
        incoming_message_filter_bucket_size: node_config.incoming_message_filter_bucket_size.max(0)
            as usize,
        enable_outgoing_network_message_filtering: node_config
            .enable_outgoing_network_message_filtering,
        outgoing_message_filter_bucket_count: node_config
            .outgoing_message_filter_bucket_count
            .max(0) as usize,
        outgoing_message_filter_bucket_size: node_config.outgoing_message_filter_bucket_size.max(0)
            as usize,
        disable_localhost_connection_rate_limit: node_config
            .disable_localhost_connection_rate_limit,
        // Issue #1088: wires go's `EnableRequestLogger` through to the
        // relay's HTTP request-logging middleware (`request_logger.rs`).
        enable_request_logger: node_config.enable_request_logger,
        // Issue #1157: wires go's `UseXForwardedForAddressField` through to
        // inbound connection tracking (`request_tracker.rs`).
        use_x_forwarded_for_address_field: node_config.use_x_forwarded_for_address_field.clone(),
        // Issue #1191: wires go's `ForceFetchTransactions` through to
        // `wantTXGossip` seeding. A relay already sets `relay_messages:
        // true` above (which alone forces `wantTXGossip` to "yes"), so this
        // is a no-op in practice here, but it keeps the field threaded the
        // same way as `p2pNetwork.go`'s identical `relayMessages ||
        // ForceFetchTransactions` gate for consistency across commands.
        force_fetch_transactions: node_config.force_fetch_transactions,
        // Issue #1239: wires go's `EnableVoteCompression` through to
        // `advertise_vote_compression`'s call sites in `ws_network.rs`,
        // same as `participate`'s `net_config` above.
        enable_vote_compression: node_config.enable_vote_compression,
        vote_compression_table_size: node_config.normalized_vote_compression_table_size(),
        // Issue #1316: wires go's `DisableOutgoingConnectionThrottling`
        // through to `throttled_outgoing_connections`'s post-seed override.
        disable_outgoing_connection_throttling: node_config.disable_outgoing_connection_throttling,
        // Issue #1320: wires go's `NetworkProtocolVersion` override through
        // to the handshake's supported-version list (both directions).
        network_protocol_version: node_config.network_protocol_version.clone(),
        ..Default::default()
    };

    let net = Arc::new(WebsocketNetwork::new(config, phonebook));

    // Open the SQLite ledger and register the block service HTTP handler.
    let mut sqlite_ledger = SqliteLedger::open(ledger_path).map_err(|e| {
        anyhow::anyhow!("failed to open ledger at {}: {}", ledger_path.display(), e)
    })?;

    // Reject anything but a fully populated block archive before
    // serving blocks. A relay must be able to satisfy block requests
    // from peers; both BlockBehind (post-crash gap) and CatchpointOnly
    // (catchpoint-imported with no block download yet) leave holes.
    match sqlite_ledger
        .reconcile_cross_file()
        .map_err(|e| anyhow::anyhow!("reconcile cross-file consistency for relay ledger: {e}"))?
    {
        algo_ledger::CrossFileState::Empty | algo_ledger::CrossFileState::Consistent { .. } => {}
        algo_ledger::CrossFileState::CatchpointOnly { tracker_round } => {
            anyhow::bail!(
                "relay requires blocks on disk; the ledger is catchpoint-only at round \
                 {tracker_round}. Run `algod-rust sync` first to populate the block archive."
            );
        }
        algo_ledger::CrossFileState::BlockBehind {
            tracker_round,
            block_max_round,
        } => {
            anyhow::bail!(
                "ledger inconsistency: tracker at round {tracker_round} but blockdb.blocks max \
                 is {block_max_round}. Recover from a catchpoint or delete the DB."
            );
        }
    }

    // Issue #2210: archived rounds above the tracker round are replayed first.
    super::node::replay_archive_at_startup(&mut sqlite_ledger);

    let latest = sqlite_ledger.current_round().0;
    info!(path = %ledger_path.display(), latest_round = latest, "opened ledger database");

    // Issue #770: automatic interval-driven catchpoint generation, wired
    // into the live block-apply loop via `commit_block`. A no-op unless
    // `config.json` resolves `CatchpointTracking`/`CatchpointInterval`/
    // `CatchpointDir` to an enabled state (see
    // `resolve_automatic_catchpoint_config`).
    if let Some(auto_cfg) = resolve_automatic_catchpoint_config(node_config) {
        info!(
            interval = auto_cfg.interval,
            file_history_length = auto_cfg.file_history_length,
            dir = %auto_cfg.dir.display(),
            "automatic catchpoint generation enabled"
        );
        sqlite_ledger.configure_automatic_catchpoints(Some(auto_cfg));
    }

    // Issue #1187: periodic AccountUpdates telemetry-equivalent `tracing`
    // event, wired into the live block-apply loop via `commit_block`. A
    // no-op unless `config.json` resolves `EnableAccountUpdatesStats` to
    // `true` (see `resolve_account_updates_stats_config`).
    if let Some(stats_cfg) = resolve_account_updates_stats_config(node_config) {
        info!(
            interval = ?stats_cfg.interval,
            "AccountUpdates telemetry event enabled"
        );
        sqlite_ledger.configure_account_updates_stats(Some(stats_cfg));
    }

    // Issue #1354: node-level block/txtail retention overrides
    // (`MaxBlockHistoryLookback`/`Archival`/catchpoint-interval floor),
    // consulted by the live block-apply loop's per-block pruning
    // (`algo_ledger::apply`). A no-op (identical to pre-#1354 behavior)
    // when `config.json` leaves all three at their stock defaults.
    sqlite_ledger.configure_retention(resolve_retention_config(node_config));
    crate::commands::participate::trace_group_deltas(&mut sqlite_ledger, node_config);
    // go `OpenLedger`: the last rounds are at hand again (issues #2148, #2959).
    sqlite_ledger
        .open_history(node_config.max_acct_lookback)
        .map_err(|e| anyhow::anyhow!("trackers replay failed: {e}"))?;

    // Optional: bootstrap genesis state when the ledger is fresh.
    // Without this the relay's accountbase + accounttotals stay empty
    // forever (apply_block alone doesn't populate totals — see
    // PLAN-32 / TASK-95), which breaks downstream consumers that need
    // full ledger state.
    //
    // "Already seeded" is detected by whether the `accounttotals` ROW
    // EXISTS, not whether online stake is non-zero — a network with
    // every allocation offline legitimately has online=0 after
    // seeding, and `online_stake > 0` would then re-seed every
    // restart, trampling accumulated state.
    //
    // Pre-TASK-95 archive volumes (blocks present, no accounttotals
    // row) are a genuinely ambiguous state: re-running populate_store
    // would reset `accountbase` to genesis while the blocks table
    // stays at the current tip, leaving the ledger internally
    // inconsistent (genesis state + history of later-round apply
    // writes, with nothing tying them together). Rather than paper
    // over that, fail fast and force the operator to `--purge` and
    // rebuild from scratch. This path only fires on the first
    // TASK-95 upgrade of an existing volume; `--purge` is already
    // the documented upgrade procedure.
    if let Some(genesis_path) = genesis_json_path {
        super::participate::seed_ledger_from_genesis(&mut sqlite_ledger, genesis_path, latest)?;
        super::sync::set_devmode_from_genesis(&mut sqlite_ledger, genesis_json_path)?;
    } else {
        debug!("no --genesis-json provided; accountbase will remain empty (archive-only mode)");
    }

    let devmode = sqlite_ledger.is_devmode_chain();
    let sqlite_ledger = Arc::new(Mutex::new(sqlite_ledger));
    if genesis_json_path.is_some() {
        // Issue #2838: a ledger with account state can weigh the peers by their
        // stake. This node has no participation keys to answer with.
        net.set_prio_scheme(Arc::new(
            super::net_prio_scheme::NodePrioScheme::verify_only(
                algo_ledger::AgreementLedgerBridge::new(sqlite_ledger.clone()),
            ),
        ));
    }
    let verifier = (genesis_json_path.is_some() && !devmode)
        .then(|| algo_ledger::AgreementLedgerBridge::new(sqlite_ledger.clone()));
    let ledger = Arc::new(LedgerBlockService {
        ledger: sqlite_ledger,
        verifier,
    });
    let block_service = Arc::new(
        BlockService::new(
            Arc::clone(&ledger) as Arc<dyn LedgerForBlockService>,
            resolved_genesis_id.clone(),
            mem_cap,
        )
        .with_proxy_field(&node_config.use_x_forwarded_for_address_field)
        .with_custom_fallback_endpoints(&node_config.block_service_custom_fallback_endpoints),
    );
    net.register_http_handler("/", block_service.http_router());

    // Issue #955: server-side catchpoint-tarball-serving endpoint (go's
    // `rpcs.LedgerService`), gated on `EnableLedgerService` the same way go
    // gates registering its handler at all. Only meaningful with a
    // configured `CatchpointDir` -- without one there's nowhere on disk a
    // catchpoint file could ever have been written to serve.
    if node_config.enable_ledger_service && !node_config.catchpoint_dir.is_empty() {
        let catchpoint_ledger = Arc::new(CatchpointFileLedger {
            dir: std::path::PathBuf::from(&node_config.catchpoint_dir),
        });
        let catchpoint_service = CatchpointService::new(
            catchpoint_ledger as Arc<dyn LedgerForCatchpointService>,
            resolved_genesis_id.clone(),
        );
        net.register_http_handler("/", catchpoint_service.http_router());
        info!(
            dir = %node_config.catchpoint_dir,
            "catchpoint-serving endpoint enabled (EnableLedgerService)"
        );
    }

    // Register gossip handlers for all relay-forwarded message types.
    // The handler returns ForwardingPolicy::Broadcast so the network layer
    // enqueues each message to the broadcast thread for delivery to all
    // connected peers (excluding the originator).  Agreement-related tags
    // (PP, AV, VB, VP) also notify the catchup loop so it can fetch the
    // committed block via HTTP from the upstream peer.
    let catchup_notify = Arc::new(Notify::new());
    let notify_handler: Arc<dyn MessageHandler> = Arc::new(BlockNotifyHandler {
        notify: Arc::clone(&catchup_notify),
    });
    // Register the block request handler for UniEnsBlockReq — this allows
    // Go peers to fetch blocks directly over WebSocket instead of falling
    // back to periodic HTTP catchup (~17s intervals).
    let block_request_handler: Arc<dyn MessageHandler> = BlockRequestHandler::start(
        Arc::clone(&block_service),
        node_config.catchup_parallel_blocks,
    );

    net.register_handlers(vec![
        TaggedMessageHandler {
            tag: Tag::ProposalPayload,
            handler: Arc::clone(&notify_handler),
        },
        TaggedMessageHandler {
            tag: Tag::AgreementVote,
            handler: Arc::clone(&notify_handler),
        },
        TaggedMessageHandler {
            tag: Tag::VoteBundle,
            handler: Arc::clone(&notify_handler),
        },
        TaggedMessageHandler {
            tag: Tag::VotePacked,
            handler: Arc::clone(&notify_handler),
        },
        TaggedMessageHandler {
            tag: Tag::Transaction,
            handler: Arc::clone(&notify_handler),
        },
        TaggedMessageHandler {
            tag: Tag::StateProofSig,
            handler: Arc::clone(&notify_handler),
        },
        TaggedMessageHandler {
            tag: Tag::UniEnsBlockReq,
            handler: block_request_handler,
        },
    ]);

    super::participate::start_ws_only_identity(&net, &node_config.public_address);

    // Start the network (listener + mesh + monitor tasks).
    net.start_arc()
        .await
        .map_err(|e| anyhow::anyhow!("{}", e))?;

    let (addr, listening) = net.address();
    if listening {
        info!(address = %addr, "relay node listening");
    } else {
        info!("relay node started (no listener)");
    }

    // Spawn the background block catchup task that fetches committed blocks
    // from peer relays via HTTP and stores them in the local SQLite ledger.
    let catchup_cancel = tokio_util::sync::CancellationToken::new();
    let catchup_task = if relay_networking_active && !peers.is_empty() {
        let cancel = catchup_cancel.clone();
        let ledger_for_catchup = Arc::clone(&ledger);
        let genesis = resolved_genesis_id.clone();
        let peer_list: Vec<String> = peers.to_vec();
        let notify = Arc::clone(&catchup_notify);
        Some(tokio::spawn(async move {
            block_catchup_loop(ledger_for_catchup, peer_list, genesis, notify, cancel).await;
        }))
    } else {
        if relay_networking_active {
            warn!("no peers configured; block catchup is disabled");
        }
        None
    };

    info!(
        genesis_id = %resolved_genesis_id,
        "relay node active — press Ctrl+C to stop"
    );

    // Wait for Ctrl+C or SIGTERM.
    super::wait_for_shutdown_signal().await?;

    info!("shutting down relay node...");
    catchup_cancel.cancel();
    if let Some(task) = catchup_task {
        let _ = task.await;
    }
    net.stop().await;

    // Issue #794: don't let the process exit while a background automatic
    // catchpoint export (issue #770) is still writing. `export_catchpoint_file`
    // now writes atomically (temp file + rename), so abandoning the wait
    // can never leave a corrupt file at a previously-published path -- but
    // waiting (briefly, bounded) still lets the newest catchpoint actually
    // land instead of being silently dropped on every restart.
    let wait_result = tokio::task::spawn_blocking({
        let ledger = Arc::clone(&ledger);
        move || {
            ledger
                .ledger
                .lock()
                .unwrap()
                .wait_for_pending_catchpoint_export_timeout(CATCHPOINT_EXPORT_SHUTDOWN_TIMEOUT)
        }
    })
    .await;
    match wait_result {
        Ok(true) => {}
        Ok(false) => warn!(
            timeout = ?CATCHPOINT_EXPORT_SHUTDOWN_TIMEOUT,
            "shutting down with an automatic catchpoint export still in flight"
        ),
        Err(e) => warn!(error = %e, "catchpoint-export shutdown wait task panicked"),
    }

    info!("relay node stopped");

    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    //! Integration-level coverage for the peer-facing catchpoint-serving
    //! wiring (issue #955), closing the remaining gap in go-algorand's
    //! `TestCatchpointGetCatchpointStream`
    //! (`../go-algorand/ledger/catchpointtracker_test.go#L97`): the go test
    //! and `crates/core/algo-ledger/src/catchpoint/stream.rs`'s own unit
    //! tests already prove `get_catchpoint_stream`'s lookup semantics in
    //! isolation, but neither proved that a real HTTP request for a round
    //! actually reaches [`CatchpointFileLedger`] and, through it,
    //! `get_catchpoint_stream` -- i.e. that the wiring documented in this
    //! file's `serve_ledger_endpoint`/`CatchpointFileLedger` actually
    //! connects the two. This module closes that gap end-to-end: a real
    //! gzip-compressed file written to a temp directory in this crate's
    //! flat naming convention, served through the exact same
    //! `CatchpointService::http_router()` a live relay node registers, with
    //! no mock in between.

    use super::*;
    use algo_ledger::catchpoint::catchpoint_filename;
    use axum::body::Body;
    use hyper::http::{Request, StatusCode};
    use std::io::Write;
    use tower::ServiceExt; // for `oneshot`

    fn gzip(plaintext: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(plaintext).unwrap();
        encoder.finish().unwrap()
    }

    /// A peer's HTTP request for a round whose catchpoint file exists on
    /// disk (this crate's flat naming convention) is served all the way
    /// through `CatchpointService`'s router -> `CatchpointFileLedger` ->
    /// `get_catchpoint_stream`, decompressed, with the exact original
    /// bytes.
    #[tokio::test]
    async fn peer_http_request_for_a_round_streams_the_real_on_disk_catchpoint_file() {
        let dir = tempfile::tempdir().unwrap();
        let round = 1u64;
        let plaintext = b"real-catchpoint-tarball-bytes";
        std::fs::write(dir.path().join(catchpoint_filename(round)), gzip(plaintext)).unwrap();

        let ledger = Arc::new(CatchpointFileLedger {
            dir: dir.path().to_path_buf(),
        });
        let service = CatchpointService::new(
            ledger as Arc<dyn LedgerForCatchpointService>,
            "testnet-v1.0".to_string(),
        );
        let app = service.http_router();

        let req = Request::builder()
            .uri(format!(
                "/v1/testnet-v1.0/ledger/{}",
                algo_network::format_round_base36(round)
            ))
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(&body[..], &plaintext[..]);
    }

    /// A peer's HTTP request for a round with no catchpoint file anywhere
    /// on disk gets go's real `ErrNoEntry`-equivalent 404 through the same
    /// live path, not just a mock's canned response.
    #[tokio::test]
    async fn peer_http_request_for_an_unknown_round_returns_404_through_the_real_ledger_lookup() {
        let dir = tempfile::tempdir().unwrap();

        let ledger = Arc::new(CatchpointFileLedger {
            dir: dir.path().to_path_buf(),
        });
        let service = CatchpointService::new(
            ledger as Arc<dyn LedgerForCatchpointService>,
            "testnet-v1.0".to_string(),
        );
        let app = service.http_router();

        let req = Request::builder()
            .uri(format!(
                "/v1/testnet-v1.0/ledger/{}",
                algo_network::format_round_base36(404)
            ))
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();

        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    fn relay_service(ledger: SqliteLedger) -> LedgerBlockService {
        LedgerBlockService {
            ledger: Arc::new(Mutex::new(ledger)),
            verifier: None,
        }
    }

    /// Issue #1709: the relay's block-ingest path applies an `appl` block by
    /// running the AVM (like the follow path), so the box the program writes
    /// exists afterwards; Replay mode would never create it.
    #[test]
    fn store_block_and_cert_executes_appl_blocks() {
        use crate::commands::test_support as fx;
        let bytes = algo_codec::encode_block(&fx::block()).expect("encode");
        let svc = relay_service(fx::ledger());
        svc.store_block_and_cert(1, &bytes, b"cert").expect("store");
        let ledger = svc.ledger.lock().unwrap();
        assert_eq!(
            ledger.get_box(fx::APP_ID, fx::BOX_NAME),
            Some(b"hello".to_vec()),
            "relay must Execute appl blocks, not Replay them"
        );
    }

    /// A pay-only block keeps the cheap Replay path through the relay and
    /// still applies as before.
    #[test]
    fn store_block_and_cert_applies_pay_only_blocks() {
        use crate::commands::test_support as fx;
        let block = fx::pay_block();
        assert!(!algo_ledger::apply::block_has_app_call(&block));
        let bytes = algo_codec::encode_block(&block).expect("encode");
        let svc = relay_service(fx::ledger());
        svc.store_block_and_cert(1, &bytes, b"cert").expect("store");
        let ledger = svc.ledger.lock().unwrap();
        assert_eq!(
            ledger.get_or_default_account(&fx::receiver()).micro_algos,
            1_000_000
        );
    }

    /// An `appl` block whose approval program rejects fails the apply: the
    /// relay returns Err and rolls the round back (no box, no stored block,
    /// round not advanced).
    #[test]
    fn store_block_and_cert_rolls_back_a_failing_appl_block() {
        use crate::commands::test_support as fx;
        let bytes = algo_codec::encode_block(&fx::block()).expect("encode");
        let svc = relay_service(fx::rejecting_ledger());
        let err = svc
            .store_block_and_cert(1, &bytes, b"cert")
            .expect_err("a rejecting appl block must fail the round");
        assert!(err.contains("apply_block failed"), "{err}");
        let ledger = svc.ledger.lock().unwrap();
        assert_eq!(ledger.get_box(fx::APP_ID, fx::BOX_NAME), None);
        assert!(ledger.get_block_data(1).unwrap().is_none());
        assert_eq!(ledger.current_round(), Round(0));
    }

    /// Bytes that are not a block are archived as they are for round 0 only
    /// (the genesis block), and refused for any later round.
    #[test]
    fn store_block_and_cert_keeps_undecodable_bytes_for_round_zero_only() {
        use crate::commands::test_support as fx;
        let raw = b"\xc1 not a block";
        let svc = relay_service(SqliteLedger::open_in_memory().expect("ledger"));
        svc.store_block_and_cert(0, raw, b"cert").expect("genesis");
        assert_eq!(
            svc.ledger.lock().unwrap().get_block_data(0).unwrap(),
            Some(raw.to_vec())
        );

        let svc = relay_service(fx::ledger());
        let err = svc
            .store_block_and_cert(1, raw, b"cert")
            .expect_err("a later round must decode");
        assert!(err.starts_with("block decode failed at round 1: "), "{err}");
        assert!(svc
            .ledger
            .lock()
            .unwrap()
            .get_block_data(1)
            .unwrap()
            .is_none());
    }
}
