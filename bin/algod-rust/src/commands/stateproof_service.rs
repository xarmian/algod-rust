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

//! The state proof worker, go's `stateproof.Worker` (`stateproof/worker.go`,
//! `signer.go`, `builder.go`): every node signs each state proof round with
//! the state proof keys it holds, gathers the signatures of its peers
//! ([`StateProofSigHandler`], `Tag::StateProofSig`), sends them on while the
//! round has no state proof, and submits the `StateProofTx` once enough
//! weight has signed. As in go every participating node runs it; there is no
//! option to turn it off.
//!
//! Signatures and provers live in go's `stateproof.sqlite`
//! ([`algo_ledger::stateproof_worker::db`]), so a restarted node goes on where
//! it stopped. go runs a signer and a builder goroutine; here one thread
//! ([`spawn`]) does both per round, the signer first, which is the order go's
//! `waitForSignature` enforces.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use tracing::{info, warn};

use algo_ledger::participation::ParticipationStore;
use algo_ledger::stateproof_message::generate_state_proof_message;
use algo_ledger::stateproof_worker::{
    build_state_proof_transaction, db, is_eligible_signing_round, next_state_proof_round,
    pending_sigs_to_broadcast, sign_state_proof_message, SigFromAddr, SigOutcome,
    StateProofRuntime, StateProofSigningKey,
};
use algo_ledger::store_trait::LedgerStore;
use algo_ledger::SqliteLedger;
use algo_network::handler::{MessageHandler, TaggedMessageHandler};
use algo_network::local_tx_broadcast::LocalTxBroadcaster;
use algo_network::message::{IncomingMessage, OutgoingMessage};
use algo_network::{ForwardingPolicy, GossipNode, Tag};
use algo_types::consensus::consensus_params_for_version;
use algo_types::Round;

/// Same fallback poll interval as the heartbeat service (issue #820) --
/// state-proof round-eligibility windows span whole `StateProofInterval`s
/// (>= 256 rounds), far longer than any plausible poll delay.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// For every eligible signing round in `(*next_round - 1, current]` (i.e.
/// `*next_round..=current`), sign with every locally-held, currently-valid
/// state-proof key, persist each signature (`from_this_node = true`,
/// idempotent against a re-signed round), insert it into `runtime` (so this
/// node's own weight is counted immediately, without waiting for its own
/// gossip message to round-trip back), and collect the produced
/// [`SigFromAddr`]s for the caller to broadcast. Advances `*next_round` past
/// every round considered, matching go's `signer()` loop
/// (`signer.go:44-58`).
///
/// Errors reading the ledger/participation store for one round are logged
/// and skipped (that round is still marked considered) -- matching go's
/// `signStateProof`, which logs a warning and returns rather than crashing
/// the worker.
pub fn find_and_sign_eligible_rounds<L: LedgerStore>(
    store: &L,
    part_store: &ParticipationStore,
    sig_conn: &rusqlite::Connection,
    runtime: &mut StateProofRuntime,
    current: Round,
    next_round: &mut u64,
) -> Vec<SigFromAddr> {
    let hdr = match store.get_block_header(current.0) {
        Ok(Some(h)) => h,
        Ok(None) => return Vec::new(),
        Err(e) => {
            warn!(round = current.0, error = %e, "stateproof: failed to read block header");
            return Vec::new();
        }
    };
    let params = match consensus_params_for_version(&hdr.current_protocol) {
        Some(p) => p,
        None => {
            warn!(proto = %hdr.current_protocol, "stateproof: unknown consensus protocol version");
            return Vec::new();
        }
    };
    if params.state_proof_interval == 0 {
        *next_round = current.0 + 1;
        return Vec::new();
    }

    let mut out = Vec::new();
    while *next_round <= current.0 {
        let round = *next_round;
        *next_round += 1;

        if !is_eligible_signing_round(round, params.state_proof_interval) {
            continue;
        }

        let records = match part_store.get_for_voting_round(Round(round)) {
            Ok(r) => r,
            Err(e) => {
                warn!(round, error = %e, "stateproof: failed to read participation store");
                continue;
            }
        };
        if records.is_empty() {
            continue;
        }

        let mut secrets_holder = Vec::new();
        for record in &records {
            match part_store.get_for_round(&record.participation_id, Round(round)) {
                Ok(Some(p)) => {
                    if let Some(secrets) = p.state_proof_secrets {
                        secrets_holder.push((
                            record.account,
                            record.first_valid.0,
                            record.last_valid.0,
                            secrets,
                        ));
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    warn!(round, account = %record.account, error = %e, "stateproof: failed to load signing secrets");
                }
            }
        }
        if secrets_holder.is_empty() {
            continue;
        }

        // go `getStateProofMessage` (signer.go): the message of the round's
        // stored prover, else one generated from the ledger.
        let stored = match db::get_message(sig_conn, round) {
            Ok(m) => Some(m),
            Err(db::GetProverError::NotFound { .. }) => None,
            Err(e) => {
                tracing::error!(round, error = %e, "stateproof: getStateProofMessage: error while fetching prover from DB");
                None
            }
        };
        let message = match stored {
            Some(m) => m,
            None => match generate_state_proof_message(store, round) {
                Ok(m) => m,
                Err(e) => {
                    warn!(round, error = %e, "stateproof: failed to build state proof message");
                    continue;
                }
            },
        };
        let msg_hash = algo_ledger::apply_stateproof::state_proof_message_hash(&message);

        let keys: Vec<StateProofSigningKey> = secrets_holder
            .iter()
            .map(
                |(account, first_valid, last_valid, secrets)| StateProofSigningKey {
                    account: *account,
                    first_valid: *first_valid,
                    last_valid: *last_valid,
                    secrets,
                },
            )
            .collect();
        let sigs = sign_state_proof_message(msg_hash, round, &keys, |addr| {
            db::sig_exists_in_db(sig_conn, round, addr).unwrap_or(false)
        });

        // go `signStateProofMessage` (signer.go): every signature goes
        // through `handleSig(sfa, nil)`, which inserts it into the prover and
        // only then stores it (`from_this_node = true`); an error means it was
        // not stored, and the signature is skipped.
        for sfa in sigs {
            if let Err(e) = runtime.handle_sig(store, sig_conn, &sfa, current.0, true) {
                warn!(round, signer = %sfa.signer_address, error = %e, "stateproof: handleSig of own signature");
                continue;
            }
            info!(round, signer = %sfa.signer_address, "stateproof: signed state proof message");
            out.push(sfa);
        }
    }
    out
}

/// For every round in `[*next_broadcast_round, current)`, select pending
/// signatures for periodic re-broadcast via
/// [`algo_ledger::stateproof_worker::pending_sigs_to_broadcast`], and
/// advance `*next_broadcast_round` to `current`. Mirrors go's
/// `Worker.builder`'s per-round `broadcastSigs` call
/// (`stateproof/builder.go:470-474`): each round between the last
/// observation and the current one is scanned exactly once, using the
/// *current* block header's consensus params/`StateProofNextRound` for the
/// whole batch (go does the same -- it recomputes these once from
/// `newLatestHdr` per builder-loop iteration, not per historical round's own
/// header).
///
/// This is the fix for issue #1231: before it, a signature broadcast lost to
/// a one-shot gossip-propagation failure had no retry path anywhere in this
/// daemon.
pub fn find_and_broadcast_pending_sigs(
    sig_conn: &rusqlite::Connection,
    interval: u64,
    state_proof_next_round: u64,
    current: u64,
    next_broadcast_round: &mut u64,
) -> Vec<SigFromAddr> {
    let mut out = Vec::new();
    while *next_broadcast_round < current {
        let brnd = *next_broadcast_round;
        *next_broadcast_round += 1;

        match pending_sigs_to_broadcast(sig_conn, brnd, state_proof_next_round, interval) {
            Ok(sigs) => out.extend(sigs),
            Err(e) => {
                warn!(brnd, error = %e, "stateproof: failed to query pending signatures for rebroadcast");
            }
        }
    }
    out
}

/// Gossip handler for `Tag::StateProofSig` -- decodes an incoming
/// [`SigFromAddr`], inserts it into the shared [`StateProofRuntime`], and
/// persists it (marked `from_this_node = false`) on acceptance. Mirrors the
/// insertion half of go's `Worker.handleSigMessage`/`handleSig`
/// (`builder.go:318-435`), including go's reply per outcome: `Broadcast`
/// for an accepted signature, `Disconnect` for a message that does not
/// decode and for the error classes [`HandleSigError::forwarding_policy`]
/// maps to it, `Ignore` otherwise.
///
/// [`HandleSigError::forwarding_policy`]: algo_ledger::stateproof_worker::HandleSigError::forwarding_policy
pub struct StateProofSigHandler {
    ledger: Arc<Mutex<SqliteLedger>>,
    runtime: Arc<Mutex<StateProofRuntime>>,
    sig_conn: Arc<Mutex<rusqlite::Connection>>,
}

impl StateProofSigHandler {
    pub fn new(
        ledger: Arc<Mutex<SqliteLedger>>,
        runtime: Arc<Mutex<StateProofRuntime>>,
        sig_conn: Arc<Mutex<rusqlite::Connection>>,
    ) -> Self {
        Self {
            ledger,
            runtime,
            sig_conn,
        }
    }
}

fn ignore_message() -> OutgoingMessage {
    reply(ForwardingPolicy::Ignore, Vec::new())
}

fn reply(action: ForwardingPolicy, payload: Vec<u8>) -> OutgoingMessage {
    OutgoingMessage {
        action,
        tag: Tag::StateProofSig,
        payload,
        topics: None,
    }
}

/// The reply go's `handleSigMessage` (`stateproof/builder.go:318-332`,
/// v5.1.1) sends for a `handleSig` result: its forwarding policy, the error
/// only logged. `Broadcast` relays `data`.
fn reply_for(
    outcome: &Result<SigOutcome, algo_ledger::stateproof_worker::HandleSigError>,
    data: Vec<u8>,
) -> OutgoingMessage {
    let policy = match outcome {
        Ok(o) => *o,
        Err(e) => e.forwarding_policy(),
    };
    match policy {
        SigOutcome::Broadcast => reply(ForwardingPolicy::Broadcast, data),
        SigOutcome::Ignore => ignore_message(),
        SigOutcome::Disconnect => reply(ForwardingPolicy::Disconnect, Vec::new()),
    }
}

#[async_trait]
impl MessageHandler for StateProofSigHandler {
    async fn handle(&self, msg: IncomingMessage) -> OutgoingMessage {
        let sfa = match SigFromAddr::from_msgpack(&msg.data) {
            Ok(s) => s,
            Err(e) => {
                // go handleSigMessage: a message that does not decode
                // disconnects the sender.
                warn!(sender = %msg.sender, error = %e, "stateproof: handleSigMessage: decode");
                return reply(ForwardingPolicy::Disconnect, Vec::new());
            }
        };

        // Lock order ledger -> sig_conn -> runtime, the same as `Worker`.
        // `handle_sig` stores an accepted signature (`from_this_node =
        // false`) itself, as go's `handleSig` does.
        let outcome = {
            let ledger = match self.ledger.lock() {
                Ok(l) => l,
                Err(_) => return ignore_message(),
            };
            let conn = match self.sig_conn.lock() {
                Ok(c) => c,
                Err(_) => return ignore_message(),
            };
            let mut runtime = match self.runtime.lock() {
                Ok(r) => r,
                Err(_) => return ignore_message(),
            };
            let latest_round = ledger.current_round().0;
            runtime.handle_sig(&*ledger, &conn, &sfa, latest_round, false)
        };

        match &outcome {
            Ok(SigOutcome::Broadcast) => {
                info!(round = sfa.round, signer = %sfa.signer_address, sender = %msg.sender, "stateproof: accepted signature from peer");
            }
            Ok(_) => {}
            Err(e) => {
                warn!(round = sfa.round, signer = %sfa.signer_address, sender = %msg.sender, error = %e, "stateproof: handleSigMessage");
            }
        }
        reply_for(&outcome, msg.data)
    }
}

/// Register the `Tag::StateProofSig` handler and construct the shared
/// runtime/db state a [`spawn`]ed background loop needs. Callers register
/// the returned [`TaggedMessageHandler`] on the primary gossip node's
/// multiplexer *before* starting the network listener (matching this
/// codebase's other tag-handler registration ordering), then pass the
/// returned `runtime`/`sig_conn` into [`spawn`].
pub fn build_handler(
    ledger: Arc<Mutex<SqliteLedger>>,
    sig_conn: Arc<Mutex<rusqlite::Connection>>,
) -> (TaggedMessageHandler, Arc<Mutex<StateProofRuntime>>) {
    // go `Worker.Start` runs `initProvers` before registering the handler:
    // rebuild the provers of the rounds the `sigs` table holds signatures
    // for, with those signatures loaded.
    let mut initial = StateProofRuntime::new();
    if let (Ok(l), Ok(conn)) = (ledger.lock(), sig_conn.lock()) {
        let latest = l.current_round().0;
        initial.init_provers(&*l, &conn, latest);
    }
    let runtime = Arc::new(Mutex::new(initial));
    let handler = TaggedMessageHandler {
        tag: Tag::StateProofSig,
        handler: Arc::new(StateProofSigHandler::new(
            ledger,
            Arc::clone(&runtime),
            sig_conn,
        )),
    };
    (handler, runtime)
}

/// Open (creating if needed) the state-proof database `stateproof.sqlite` in
/// `dir` the way go's `NewWorker` + `Worker.initDb` do
/// (`stateproof/worker.go:78-135`): the deprecated `compactcert.sqlite` next
/// to it is deleted first (errors ignored, as go's `os.Remove`), then the
/// file is opened with go's `util/db` settings and schema migrations
/// ([`db::open_state_proof_db`]). `None` opens an in-memory database
/// (go's `inMemory` test mode).
pub fn open_sig_db(dir: Option<&std::path::Path>) -> Result<rusqlite::Connection, db::OpenError> {
    match dir {
        Some(dir) => {
            let _ = std::fs::remove_file(dir.join(db::DEPRECATED_COMPACT_CERT_FILE_NAME));
            db::open_state_proof_db(Some(&dir.join(db::STATE_PROOF_FILE_NAME)))
        }
        None => db::open_state_proof_db(None),
    }
}

/// go's `deleteStaleSigs` and `deleteStaleProver` (`stateproof/builder.go:576-606`):
/// the rows of rounds before `retain_round` leave the `sigs` and `provers`
/// tables; a failure is logged, as in go.
fn delete_stale_db_rows(conn: &rusqlite::Connection, retain_round: u64) {
    if let Err(e) = db::delete_pending_sigs_before_round(conn, retain_round) {
        warn!(retain_round, error = %e, "stateproof: deleteStaleSigs");
    }
    if let Err(e) = db::delete_provers_before_round(conn, retain_round) {
        warn!(retain_round, error = %e, "stateproof: deleteStaleProver");
    }
}

/// go's `TransactionSender` (`stateproof/abstractions.go`).
#[async_trait]
pub trait StateProofTxSender: Send + Sync {
    async fn send(&self, txn: algo_types::SignedTransaction) -> Result<(), String>;
}

#[async_trait]
impl StateProofTxSender for LocalTxBroadcaster {
    async fn send(&self, txn: algo_types::SignedTransaction) -> Result<(), String> {
        let txid = self
            .submit_group(vec![txn])
            .await
            .map_err(|e| e.to_string())?;
        info!(txid = %txid, "stateproof: submitted StateProofTx");
        Ok(())
    }
}

/// What the worker works with, and how far it is.
struct Worker {
    ledger: Arc<Mutex<SqliteLedger>>,
    part_store: ParticipationStore,
    sig_conn: Arc<Mutex<rusqlite::Connection>>,
    runtime: Arc<Mutex<StateProofRuntime>>,
    gossip_node: Arc<dyn GossipNode>,
    tx_sender: Arc<dyn StateProofTxSender>,
    genesis_hash: [u8; 32],
    rt_handle: tokio::runtime::Handle,
    /// The next round to sign (go's signer).
    next_round: u64,
    /// The next round whose pending signatures are sent (go's builder).
    next_broadcast_round: u64,
    /// The last round whose prover was stored.
    voters_commit_base: u64,
    /// go `Worker.lastCleanupRound`.
    last_cleanup_round: u64,
    /// The round `try_broadcast` last ran at.
    built_at: Option<Round>,
}

/// What [`Worker::step`] needs of the latest header.
struct LatestHeader {
    round: Round,
    state_proof_next_round: u64,
    params: algo_types::consensus::ConsensusParams,
}

fn latest_header(ledger: &SqliteLedger) -> Option<LatestHeader> {
    let round = ledger.current_round();
    let header = match ledger.get_block_header(round.0) {
        Ok(header) => header?,
        Err(e) => {
            warn!(round = round.0, error = %e, "stateproof: BlockHdr");
            return None;
        }
    };
    Some(LatestHeader {
        round,
        state_proof_next_round: algo_ledger::block_header::state_proof_next_round(
            &header.state_proof_tracking,
        ),
        params: consensus_params_for_version(&header.current_protocol)?,
    })
}

impl Worker {
    #[allow(clippy::too_many_arguments)]
    fn new(
        ledger: Arc<Mutex<SqliteLedger>>,
        part_store: ParticipationStore,
        sig_conn: Arc<Mutex<rusqlite::Connection>>,
        runtime: Arc<Mutex<StateProofRuntime>>,
        gossip_node: Arc<dyn GossipNode>,
        tx_sender: Arc<dyn StateProofTxSender>,
        genesis_hash: [u8; 32],
        rt_handle: tokio::runtime::Handle,
    ) -> Option<Self> {
        let (latest, next, interval) = {
            let ledger = ledger.lock().ok()?;
            let latest = ledger.current_round().0;
            latest_header(&ledger).map_or((latest, 0, 0), |h| {
                (
                    latest,
                    h.state_proof_next_round,
                    h.params.state_proof_interval,
                )
            })
        };
        Some(Self {
            ledger,
            part_store,
            sig_conn,
            runtime,
            gossip_node,
            tx_sender,
            genesis_hash,
            rt_handle,
            next_round: next_state_proof_round(next, latest),
            next_broadcast_round: latest,
            // go's voters tracker calls `OnPrepareVoterCommit` for every
            // committed range. One interval back covers the latest state
            // proof round at startup (issue #2687).
            voters_commit_base: latest.saturating_sub(interval),
            last_cleanup_round: 0,
            built_at: None,
        })
    }

    /// Do what the rounds the ledger gained since the last call ask for.
    /// `None` when a lock is poisoned: the worker ends.
    fn step(&mut self) -> Option<()> {
        let current = self.ledger.lock().ok()?.current_round();
        if self.built_at == Some(current) {
            return Some(());
        }
        let own_sigs = {
            let ledger = self.ledger.lock().ok()?;
            let conn = self.sig_conn.lock().ok()?;
            // Provers are stored first, before the voters they need leave the
            // ledger (go `OnPrepareVoterCommit`).
            if current.0 > self.voters_commit_base {
                StateProofRuntime::on_prepare_voter_commit(
                    &*ledger,
                    &conn,
                    self.voters_commit_base,
                    current.0,
                );
                self.voters_commit_base = current.0;
            }
            let mut runtime = self.runtime.lock().ok()?;
            find_and_sign_eligible_rounds(
                &*ledger,
                &self.part_store,
                &conn,
                &mut runtime,
                current,
                &mut self.next_round,
            )
        };
        self.broadcast(own_sigs);

        let header = latest_header(&*self.ledger.lock().ok()?);
        if let Some(header) = header {
            self.delete_prover_data(&header)?;
            let pending = find_and_broadcast_pending_sigs(
                &*self.sig_conn.lock().ok()?,
                header.params.state_proof_interval,
                header.state_proof_next_round,
                current.0,
                &mut self.next_broadcast_round,
            );
            self.broadcast(pending);
        }
        self.try_broadcast()?;
        self.built_at = Some(current);
        Some(())
    }

    fn broadcast(&self, sigs: Vec<SigFromAddr>) {
        for sfa in sigs {
            if let Err(e) = self.rt_handle.block_on(self.gossip_node.broadcast(
                Tag::StateProofSig,
                sfa.to_msgpack(),
                false,
                None,
            )) {
                warn!(round = sfa.round, error = %e, "stateproof: broadcasting a signature failed");
            }
        }
    }

    /// go `deleteProverData` (`stateproof/builder.go:552-573`). The state
    /// proof keys go only now that a committed header says the proof they
    /// signed is on chain (issue #1139).
    fn delete_prover_data(&mut self, header: &LatestHeader) -> Option<()> {
        let interval = header.params.state_proof_interval;
        let next = header.state_proof_next_round;
        if interval == 0 || next == 0 {
            return Some(());
        }
        self.runtime.lock().ok()?.trim_provers_cache(interval, next);
        if self.last_cleanup_round == next {
            return Some(());
        }
        delete_stale_db_rows(&*self.sig_conn.lock().ok()?, next);
        if let Err(e) =
            algo_ledger::stateproof_worker::prune_confirmed_state_proof_keys(&self.part_store, next)
        {
            warn!(next, error = %e, "stateproof: deleteStaleKeys");
        }
        self.last_cleanup_round = next;
        Some(())
    }

    /// go `tryBroadcast` (`stateproof/builder.go:647-703`).
    fn try_broadcast(&self) -> Option<()> {
        let mut from = 0;
        loop {
            let header = latest_header(&*self.ledger.lock().ok()?);
            let Some(header) = header else {
                return Some(());
            };
            let first_valid = header.round.0;
            let proof = self.runtime.lock().ok()?.next_proof(from, first_valid);
            let Some((round, proof, message)) = proof else {
                return Some(());
            };
            info!(round, "stateproof: building state proof transaction");
            let txn = build_state_proof_transaction(
                first_valid,
                header.params.max_txn_life,
                self.genesis_hash,
                &proof,
                &message,
            );
            if let Err(e) = self.rt_handle.block_on(self.tx_sender.send(txn)) {
                // No later state proof is accepted before this one.
                warn!(round, error = %e, "stateproof: broadcasting state proof txn");
                return Some(());
            }
            from = round + 1;
        }
    }
}

/// Start the worker on its own thread, woken by `round_advanced` and at the
/// latest after `poll_interval`. Returns a stop flag and the join handle.
#[allow(clippy::too_many_arguments)]
pub fn spawn(
    ledger: Arc<Mutex<SqliteLedger>>,
    part_store: ParticipationStore,
    sig_conn: Arc<Mutex<rusqlite::Connection>>,
    runtime: Arc<Mutex<StateProofRuntime>>,
    gossip_node: Arc<dyn GossipNode>,
    tx_sender: Arc<dyn StateProofTxSender>,
    genesis_hash: [u8; 32],
    round_advanced: Arc<Condvar>,
    rt_handle: tokio::runtime::Handle,
    poll_interval: Duration,
) -> (Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_for_thread = Arc::clone(&stop);
    let join = std::thread::Builder::new()
        .name("stateproof-service".to_string())
        .spawn(move || {
            let Some(mut worker) = Worker::new(
                ledger,
                part_store,
                sig_conn,
                runtime,
                gossip_node,
                tx_sender,
                genesis_hash,
                rt_handle,
            ) else {
                return;
            };
            let wait_gate = Mutex::new(());
            while !stop_for_thread.load(Ordering::Relaxed) && worker.step().is_some() {
                let guard = wait_gate.lock().expect("wait_gate mutex poisoned");
                let _ = round_advanced.wait_timeout(guard, poll_interval);
            }
        })
        .expect("failed to spawn stateproof-service thread");
    (stop, join)
}

#[cfg(test)]
mod tests {
    use super::*;
    use algo_consensus_crypto::merklesig;
    use algo_ledger::participation::Participation;
    use algo_ledger::voters_tracker::record_voters_snapshot;
    use algo_ledger::LedgerState;
    use algo_types::consensus::CONSENSUS_V41;
    use algo_types::{AccountData, AccountStatus, Address, BlockHeader};

    /// Issue #2681 / go `NewWorker` + `initDb`: the worker's database is
    /// `stateproof.sqlite` in the state-proof directory, the deprecated
    /// `compactcert.sqlite` there is deleted, signatures survive a reopen,
    /// and go's `deleteProverData` cleanup removes the `sigs` and `provers`
    /// rows below the retained round.
    #[test]
    fn open_sig_db_persists_stateproof_sqlite_in_the_directory() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("compactcert.sqlite"), b"old").unwrap();
        let secrets = merklesig::Secrets::new(1, 1, 1).unwrap();
        let sig = secrets.get_signer(1).sign_bytes(&[1u8; 32]).unwrap();
        {
            let conn = open_sig_db(Some(dir.path())).unwrap();
            for round in [256u64, 512] {
                db::add_pending_sig(
                    &conn,
                    round,
                    &db::PendingSig {
                        signer: Address([3u8; 32]),
                        sig: sig.clone(),
                        from_this_node: true,
                    },
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO provers (round, prover) VALUES (?1, x'80')",
                    [round as i64],
                )
                .unwrap();
            }
        }
        assert!(!dir.path().join("compactcert.sqlite").exists());
        assert!(dir.path().join("stateproof.sqlite").exists());

        let conn = open_sig_db(Some(dir.path())).unwrap();
        let mut rounds = db::get_signature_rounds(&conn, 1024, 1024).unwrap();
        rounds.sort_unstable();
        assert_eq!(rounds, vec![256, 512]);
        delete_stale_db_rows(&conn, 512);
        assert_eq!(
            db::get_signature_rounds(&conn, 1024, 1024).unwrap(),
            vec![512]
        );
        let provers: i64 = conn
            .query_row("SELECT COUNT(*) FROM provers WHERE round < 512", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(provers, 0);
        let pending = db::get_pending_sigs_for_round(&conn, 512).unwrap();
        assert!(pending[0].from_this_node);
    }

    fn tracking(voters_commitment: &[u8], total_weight: u64) -> Option<rmpv::Value> {
        let mut fields = Vec::new();
        if !voters_commitment.is_empty() {
            fields.push((
                rmpv::Value::from("v"),
                rmpv::Value::Binary(voters_commitment.to_vec()),
            ));
        }
        if total_weight != 0 {
            fields.push((rmpv::Value::from("t"), rmpv::Value::from(total_weight)));
        }
        Some(rmpv::Value::Map(vec![(
            rmpv::Value::from(0u64),
            rmpv::Value::Map(fields),
        )]))
    }

    fn put_header(store: &mut LedgerState, hdr: &BlockHeader) {
        let bytes = algo_codec::canonical_encode_block_header(hdr);
        store
            .put_block(hdr.round.0, &hdr.current_protocol, &bytes, &[])
            .unwrap();
    }

    #[test]
    fn find_and_sign_eligible_rounds_signs_local_keys_and_advances_next_round() {
        let params = algo_types::consensus::consensus_params_for_version(CONSENSUS_V41).unwrap();
        let mut store = LedgerState::new();
        let part_store = ParticipationStore::open_in_memory().expect("part store");
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        db::install_sigs_table(&conn).unwrap();
        let mut runtime = StateProofRuntime::new();

        const SNAPSHOT_ROUND: u64 = 240;
        const VOTERS_ROUND: u64 = 256;
        const STATE_PROOF_ROUND: u64 = 512;

        // One online account with a real MSS key, registered locally too.
        let secrets =
            merklesig::Secrets::new(STATE_PROOF_ROUND, STATE_PROOF_ROUND, 1).expect("mss keygen");
        let commitment = secrets.get_verifier().commitment;
        let addr = Address([1u8; 32]);
        store.set_account(
            &addr,
            AccountData {
                micro_algos: 5_000_000,
                status: AccountStatus::Online,
                vote_first_valid: 0,
                vote_last_valid: STATE_PROOF_ROUND + 1000,
                state_proof_id: Some(commitment),
                ..Default::default()
            },
        );
        record_voters_snapshot(&mut store, SNAPSHOT_ROUND, 0, &params).unwrap();
        let (root, total_weight) = store.get_voters_snapshot(SNAPSHOT_ROUND).unwrap().unwrap();

        put_header(
            &mut store,
            &BlockHeader {
                round: Round(VOTERS_ROUND),
                current_protocol: CONSENSUS_V41.to_string(),
                genesis_hash: [0xABu8; 32],
                txn256: [VOTERS_ROUND as u8; 32],
                state_proof_tracking: tracking(&root, total_weight),
                ..BlockHeader::default()
            },
        );
        for r in (VOTERS_ROUND + 1)..STATE_PROOF_ROUND {
            put_header(
                &mut store,
                &BlockHeader {
                    round: Round(r),
                    current_protocol: CONSENSUS_V41.to_string(),
                    genesis_hash: [0xABu8; 32],
                    txn256: [(r % 256) as u8; 32],
                    ..BlockHeader::default()
                },
            );
        }
        put_header(
            &mut store,
            &BlockHeader {
                round: Round(STATE_PROOF_ROUND),
                current_protocol: CONSENSUS_V41.to_string(),
                genesis_hash: [0xABu8; 32],
                txn256: [STATE_PROOF_ROUND as u8; 32],
                state_proof_tracking: tracking(&root, total_weight),
                ..BlockHeader::default()
            },
        );

        // Register the local participation key with state-proof secrets.
        let part = Participation {
            parent: addr,
            vrf: algo_consensus_crypto::VrfKeypair::generate(),
            voting: algo_consensus_crypto::OneTimeSignatureSecrets::generate(0, 10),
            first_valid: Round(0),
            last_valid: Round(STATE_PROOF_ROUND + 1000),
            key_dilution: 10,
            state_proof_secrets: Some(secrets),
        };
        let id = part_store.insert(&part).expect("insert participation");
        part_store.register(&id, Round(1)).expect("register");

        let mut next_round = STATE_PROOF_ROUND; // start right at the eligible round
        let sigs = find_and_sign_eligible_rounds(
            &store,
            &part_store,
            &conn,
            &mut runtime,
            Round(STATE_PROOF_ROUND),
            &mut next_round,
        );
        assert_eq!(sigs.len(), 1, "the one locally-held key must sign");
        assert_eq!(sigs[0].signer_address, addr);
        assert_eq!(sigs[0].round, STATE_PROOF_ROUND);
        assert_eq!(next_round, STATE_PROOF_ROUND + 1);
        assert!(db::sig_exists_in_db(&conn, STATE_PROOF_ROUND, addr).unwrap());
        assert_eq!(runtime.signed_weight(STATE_PROOF_ROUND), Some(5_000_000));

        // Calling again over the same already-considered window signs
        // nothing new (round already advanced past).
        let sigs2 = find_and_sign_eligible_rounds(
            &store,
            &part_store,
            &conn,
            &mut runtime,
            Round(STATE_PROOF_ROUND),
            &mut next_round,
        );
        assert!(sigs2.is_empty());
    }

    fn incoming(data: Vec<u8>) -> IncomingMessage {
        IncomingMessage {
            tag: Tag::StateProofSig,
            data,
            sender: "1.2.3.4:4160".to_string(),
            received_at: 0,
            peer: None,
            sender_routing_addr: None,
            outgoing: false,
            respond_to: None,
        }
    }

    fn handler_over_empty_ledger() -> StateProofSigHandler {
        let ledger = Arc::new(Mutex::new(
            SqliteLedger::open_in_memory().expect("in-memory ledger"),
        ));
        let sig_conn = Arc::new(Mutex::new(open_sig_db(None).unwrap()));
        StateProofSigHandler::new(
            ledger,
            Arc::new(Mutex::new(StateProofRuntime::new())),
            sig_conn,
        )
    }

    /// go's `TestWorkerHandleSigCorrupt` (`stateproof/worker_test.go:1689`,
    /// issue #2683): a message that does not decode disconnects the sender.
    #[tokio::test]
    async fn handler_disconnects_a_message_that_does_not_decode() {
        let mut data = SigFromAddr {
            signer_address: Address([1u8; 32]),
            round: 256,
            sig: merklesig::Signature::default(),
        }
        .to_msgpack();
        data[0] = 55;
        let out = handler_over_empty_ledger().handle(incoming(data)).await;
        assert_eq!(out.action, ForwardingPolicy::Disconnect);
        assert!(out.payload.is_empty());
    }

    /// go `handleSig` (builder.go:361-364): a decodable signature the node
    /// cannot place (no latest header) is ignored, not disconnected.
    #[tokio::test]
    async fn handler_ignores_a_signature_when_the_latest_header_is_missing() {
        let data = SigFromAddr {
            signer_address: Address([1u8; 32]),
            round: 256,
            sig: merklesig::Signature::default(),
        }
        .to_msgpack();
        let out = handler_over_empty_ledger().handle(incoming(data)).await;
        assert_eq!(out.action, ForwardingPolicy::Ignore);
    }

    /// go `handleSigMessage` (builder.go:318-332): the reply carries
    /// `handleSig`'s policy; only `Broadcast` relays the payload.
    #[test]
    fn reply_for_maps_each_outcome_to_gos_policy() {
        use algo_ledger::stateproof_worker::{HandleSigError, InsertSigError};
        let data = vec![1u8, 2, 3];
        let out = reply_for(&Ok(SigOutcome::Broadcast), data.clone());
        assert_eq!(out.action, ForwardingPolicy::Broadcast);
        assert_eq!(out.payload, data);
        assert_eq!(
            reply_for(&Ok(SigOutcome::Ignore), data.clone()).action,
            ForwardingPolicy::Ignore
        );
        let cases = [
            (
                HandleSigError::InsertSig(InsertSigError::AddressNotInVoters),
                ForwardingPolicy::Disconnect,
            ),
            (
                HandleSigError::InsertSig(InsertSigError::VerificationFailed("x".into())),
                ForwardingPolicy::Disconnect,
            ),
            (
                HandleSigError::NotOnInterval {
                    round: 300,
                    interval: 256,
                },
                ForwardingPolicy::Disconnect,
            ),
            (
                HandleSigError::IntervalZero(1),
                ForwardingPolicy::Disconnect,
            ),
            (
                HandleSigError::InsertSig(InsertSigError::SigProofRejected("x".into())),
                ForwardingPolicy::Ignore,
            ),
            (
                HandleSigError::RoundAfterLatest(1),
                ForwardingPolicy::Ignore,
            ),
        ];
        for (err, want) in cases {
            let out = reply_for(&Err(err), data.clone());
            assert_eq!(out.action, want);
            assert!(out.payload.is_empty());
        }
    }

    #[test]
    fn find_and_sign_eligible_rounds_noop_when_state_proofs_disabled() {
        let mut store = LedgerState::new();
        put_header(
            &mut store,
            &BlockHeader {
                round: Round(10),
                current_protocol: algo_types::consensus::CONSENSUS_V33.to_string(),
                ..BlockHeader::default()
            },
        );
        let part_store = ParticipationStore::open_in_memory().expect("part store");
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        db::install_sigs_table(&conn).unwrap();
        let mut runtime = StateProofRuntime::new();
        let mut next_round = 1u64;
        let sigs = find_and_sign_eligible_rounds(
            &store,
            &part_store,
            &conn,
            &mut runtime,
            Round(10),
            &mut next_round,
        );
        assert!(sigs.is_empty());
        assert_eq!(
            next_round, 11,
            "advances past the disabled round without looping"
        );
    }

    /// Issue #1231: wiring-level test for `find_and_broadcast_pending_sigs`
    /// -- the function `Worker::step` calls. Unlike `algo_ledger::stateproof_worker`'s own
    /// `pending_sigs_to_broadcast_*` tests (which pin the pure, single-round
    /// selection logic), this drives the daemon-loop call site itself
    /// across several simulated ticks -- each call passing `current`
    /// exactly as `Worker::step` would (the ledger's `current_round().0`) and
    /// threading `next_broadcast_round` through exactly as the worker's
    /// state does -- and proves two things end to end: (a) the
    /// DB query bounds it derives (`threshold`/`max_round` via
    /// `pending_sigs_to_broadcast`) are correct across a multi-round batch,
    /// not just a single hand-picked round; and (b) a signature lost to a
    /// one-shot broadcast failure (simulated here by it simply never having
    /// been offered on the tick covering its own round) is picked back up
    /// and re-sent on a strictly later tick once the round advances into
    /// the interval's second half and this signer's address-based schedule
    /// slot comes up.
    #[test]
    fn find_and_broadcast_pending_sigs_recovers_lost_broadcast_across_daemon_ticks() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        db::install_sigs_table(&conn).unwrap();

        const INTERVAL: u64 = 8; // half = 4
        let mut addr = [0u8; 32];
        addr[0] = 4; // addr64 % 4 == 0
        let sig = {
            let secrets = merklesig::Secrets::new(1, 1, 1).unwrap();
            secrets.get_signer(1).sign_bytes(&[1u8; 32]).unwrap()
        };
        db::add_pending_sig(
            &conn,
            8,
            &db::PendingSig {
                signer: Address(addr),
                sig,
                from_this_node: false,
            },
        )
        .unwrap();

        let mut next_broadcast_round = 8u64;

        // Tick 1: the ledger has only advanced to round 9, so this call
        // covers exactly brnd=8 -- the first-half tick for round 8's own
        // period, where only this node's own signatures are candidates.
        // The peer-received signature is excluded (simulating: it was
        // never broadcast by us on this tick because it isn't ours to
        // re-offer yet), and `next_broadcast_round` advances to 9.
        let tick1 =
            find_and_broadcast_pending_sigs(&conn, INTERVAL, 0, 9, &mut next_broadcast_round);
        assert!(
            tick1.is_empty(),
            "first tick (covering only brnd=8, first-half) must not re-offer a foreign signature"
        );
        assert_eq!(next_broadcast_round, 9);

        // Tick 2: the ledger has advanced further, to round 13. This call
        // must scan every round in between (9, 10, 11, 12) exactly once --
        // proving the wiring doesn't skip rounds between ticks (a coarser
        // poll cadence than one tick per round must not create a gap in
        // coverage). Round 12 is the interval's second half
        // (12 % 8 == 4) with this signer's address slot (addr64 % 4 == 0
        // matching 12 % 4 == 0), so the lost broadcast is recovered here.
        let tick2 =
            find_and_broadcast_pending_sigs(&conn, INTERVAL, 0, 13, &mut next_broadcast_round);
        assert_eq!(next_broadcast_round, 13);
        assert_eq!(
            tick2.len(),
            1,
            "a later tick spanning the second-half/matching-slot round must recover the lost broadcast"
        );
        assert_eq!(tick2[0].signer_address, Address(addr));
        assert_eq!(tick2[0].round, 8);

        // Tick 3: no new rounds to scan (current == next_broadcast_round) --
        // must not re-offer the same signature again on every subsequent
        // tick once it's already been covered.
        let tick3 =
            find_and_broadcast_pending_sigs(&conn, INTERVAL, 0, 13, &mut next_broadcast_round);
        assert!(
            tick3.is_empty(),
            "a tick with no new rounds must not re-scan already-covered rounds"
        );
    }

    /// The stubs of go's `stateproof/worker_test.go`: they record what the
    /// worker sends.
    #[derive(Default)]
    struct Sent {
        sigs: Mutex<Vec<SigFromAddr>>,
        txns: Mutex<Vec<algo_types::Transaction>>,
        refuse_txns: AtomicBool,
    }

    #[async_trait]
    impl StateProofTxSender for Sent {
        async fn send(&self, txn: algo_types::SignedTransaction) -> Result<(), String> {
            self.txns.lock().unwrap().push(txn.txn);
            if self.refuse_txns.load(Ordering::Relaxed) {
                return Err("refused".to_string());
            }
            Ok(())
        }
    }

    type NetResult = Result<(), Box<dyn std::error::Error + Send + Sync>>;
    use algo_network::gossip_node::{Peer, PeerOption};

    #[async_trait]
    impl GossipNode for Sent {
        fn address(&self) -> (String, bool) {
            (String::new(), false)
        }
        async fn broadcast(
            &self,
            tag: Tag,
            data: Vec<u8>,
            _wait: bool,
            _except: Option<Arc<dyn Peer>>,
        ) -> NetResult {
            assert_eq!(tag, Tag::StateProofSig);
            self.sigs
                .lock()
                .unwrap()
                .push(SigFromAddr::from_msgpack(&data)?);
            Ok(())
        }
        async fn relay(
            &self,
            _tag: Tag,
            _data: Vec<u8>,
            _wait: bool,
            _except: Option<Arc<dyn Peer>>,
        ) -> NetResult {
            Ok(())
        }
        fn disconnect(&self, _peer: Arc<dyn Peer>) {}
        fn disconnect_peers(&self) {}
        async fn request_connect_outgoing(&self, _replace: bool) {}
        fn get_peers(&self, _options: &[PeerOption]) -> Vec<Arc<dyn Peer>> {
            Vec::new()
        }
        async fn start(&self) -> NetResult {
            Ok(())
        }
        async fn stop(&self) {}
        fn register_handlers(&self, _dispatch: Vec<TaggedMessageHandler>) {}
        fn clear_handlers(&self) {}
        fn register_validator_handlers(
            &self,
            _dispatch: Vec<algo_network::handler::TaggedMessageValidatorHandler>,
        ) {
        }
        fn clear_validator_handlers(&self) {}
        fn on_network_advance(&self) {}
        fn get_genesis_id(&self) -> &str {
            ""
        }
        fn register_http_handler(&self, _path: &str, _handler: axum::Router) {}
    }

    const INTERVAL: u64 = 256;
    const VOTERS: u8 = 10;

    /// A ledger with equal voters, and a worker that holds the keys of the
    /// first `keys` of them (go `newWorkerStubsWithChannel`). As there, the
    /// ledger stands at the last round before the first one to sign.
    struct Fixture {
        worker: Worker,
        sent: Arc<Sent>,
        voters: (Vec<u8>, u64),
        next: u64,
        _rt: tokio::runtime::Runtime,
    }

    impl Fixture {
        fn new(keys: u8) -> Self {
            Self::with(VOTERS, keys, 4)
        }

        /// The voters and their keys last for `intervals` intervals.
        fn with(voters: u8, keys: u8, intervals: u64) -> Self {
            let params = consensus_params_for_version(CONSENSUS_V41).unwrap();
            let mut ledger = SqliteLedger::open_in_memory().unwrap();
            let part_store = ParticipationStore::open_in_memory().unwrap();
            for i in 1..=voters {
                let secrets = merklesig::Secrets::new(0, intervals * INTERVAL, INTERVAL).unwrap();
                let account = Address([i; 32]);
                ledger.set_account(
                    &account,
                    AccountData {
                        micro_algos: 5_000_000,
                        status: AccountStatus::Online,
                        vote_last_valid: 1 << 20,
                        state_proof_id: Some(secrets.get_verifier().commitment),
                        ..Default::default()
                    },
                );
                if i <= keys {
                    part_store
                        .insert(&Participation {
                            parent: account,
                            vrf: algo_consensus_crypto::VrfKeypair::generate(),
                            voting: algo_consensus_crypto::OneTimeSignatureSecrets::generate(0, 1),
                            first_valid: Round(0),
                            last_valid: Round(intervals * INTERVAL),
                            key_dilution: 10,
                            state_proof_secrets: Some(secrets),
                        })
                        .unwrap();
                }
            }
            let mut voters = Default::default();
            for interval in 1..intervals {
                let snapshot = interval * INTERVAL - 16;
                record_voters_snapshot(&mut ledger, snapshot, 0, &params).unwrap();
                voters = ledger.get_voters_snapshot(snapshot).unwrap().unwrap();
            }
            let ledger = Arc::new(Mutex::new(ledger));
            let sig_conn = Arc::new(Mutex::new(open_sig_db(None).unwrap()));
            let sent = Arc::new(Sent::default());
            let rt = tokio::runtime::Runtime::new().unwrap();
            for round in 1..2 * INTERVAL {
                add_block(&ledger, round, 2 * INTERVAL, &voters);
            }
            let (_, runtime) = build_handler(Arc::clone(&ledger), Arc::clone(&sig_conn));
            let worker = Worker::new(
                ledger,
                part_store,
                sig_conn,
                runtime,
                sent.clone(),
                sent.clone(),
                [1; 32],
                rt.handle().clone(),
            )
            .unwrap();
            Self {
                worker,
                sent,
                voters,
                next: 2 * INTERVAL,
                _rt: rt,
            }
        }

        /// go's `Stop` and `Start` on the same database, with the keys of
        /// `part_store` if it is given.
        fn restart(&mut self, part_store: Option<ParticipationStore>) {
            let ledger = Arc::clone(&self.worker.ledger);
            let sig_conn = Arc::clone(&self.worker.sig_conn);
            let (_, runtime) = build_handler(Arc::clone(&ledger), Arc::clone(&sig_conn));
            let keys = part_store.unwrap_or_else(|| {
                std::mem::replace(
                    &mut self.worker.part_store,
                    ParticipationStore::open_in_memory().unwrap(),
                )
            });
            self.worker = Worker::new(
                ledger,
                keys,
                sig_conn,
                runtime,
                self.sent.clone(),
                self.sent.clone(),
                [1; 32],
                self._rt.handle().clone(),
            )
            .unwrap();
        }

        fn cached_provers(&self) -> Vec<u64> {
            self.worker.runtime.lock().unwrap().prover_rounds()
        }

        fn stored_provers(&self) -> u64 {
            let conn = self.worker.sig_conn.lock().unwrap();
            conn.query_row("SELECT COUNT(*) FROM provers", [], |r| r.get::<_, i64>(0))
                .unwrap() as u64
        }

        /// go `advanceRoundsWithoutStateProof`.
        fn advance(&mut self, rounds: u64) {
            for _ in 0..rounds {
                let latest = self.worker.ledger.lock().unwrap().current_round().0;
                add_block(&self.worker.ledger, latest + 1, self.next, &self.voters);
                self.worker.step().unwrap();
            }
        }

        fn signers(&self, round: u64) -> std::collections::BTreeSet<Address> {
            let sigs = self.sent.sigs.lock().unwrap();
            sigs.iter()
                .filter(|sig| sig.round == round)
                .map(|sig| sig.signer_address)
                .collect()
        }

        /// The state proof transactions sent since the last call. Each must
        /// be one the ledger accepts at its first valid round.
        fn take_txns(&self) -> Vec<algo_types::Transaction> {
            let txns = std::mem::take(&mut *self.sent.txns.lock().unwrap());
            for txn in &txns {
                assert_eq!(txn.txn_type, algo_types::TxnType::Stpf);
                assert_eq!(txn.sender, Address::STATE_PROOF_SENDER);
                assert_eq!(txn.genesis_hash, [1; 32]);
                assert_eq!(txn.last_valid.0, txn.first_valid.0 + 1000);
                let message = txn.state_proof_message.as_ref().unwrap();
                assert_eq!(
                    *message,
                    generate_state_proof_message(
                        &*self.worker.ledger.lock().unwrap(),
                        message.last_attested_round
                    )
                    .unwrap()
                );
                algo_ledger::apply_stateproof::validate_state_proof(
                    &algo_codec::StateProofVerificationContext {
                        last_attested_round: message.last_attested_round,
                        voters_commitment: self.voters.0.clone(),
                        online_total_weight: self.voters.1,
                        version: CONSENSUS_V41.to_string(),
                    },
                    txn.state_proof.as_ref().unwrap(),
                    txn.first_valid.0,
                    message,
                )
                .unwrap();
            }
            txns
        }
    }

    /// go `testWorkerStubs.addBlock`.
    fn add_block(ledger: &Mutex<SqliteLedger>, round: u64, next: u64, voters: &(Vec<u8>, u64)) {
        let mut fields = vec![(rmpv::Value::from("n"), rmpv::Value::from(next))];
        if round.is_multiple_of(INTERVAL) {
            fields.push((
                rmpv::Value::from("v"),
                rmpv::Value::Binary(voters.0.clone()),
            ));
            fields.push((rmpv::Value::from("t"), rmpv::Value::from(voters.1)));
        }
        let header = BlockHeader {
            round: Round(round),
            current_protocol: CONSENSUS_V41.to_string(),
            state_proof_tracking: Some(rmpv::Value::Map(vec![(
                rmpv::Value::from(0u64),
                rmpv::Value::Map(fields),
            )])),
            ..BlockHeader::default()
        };
        let mut ledger = ledger.lock().unwrap();
        let bytes = algo_codec::canonical_encode_block_header(&header);
        ledger.put_block(round, CONSENSUS_V41, &bytes, &[]).unwrap();
        ledger.set_current_round(Round(round));
    }

    /// go's `TestWorkerAllSigs` and `TestProverGeneratesValidStateProofTXN`
    /// (`stateproof/worker_test.go:564`, `:1312`): with every voter's key the
    /// proof goes out at the attested round. It is sent again on every block
    /// until a header says it is on chain, also when it was refused.
    #[test]
    fn with_every_signature_the_proof_goes_out_at_once() {
        let mut f = Fixture::new(VOTERS);
        f.worker.step().unwrap();
        assert!(f.signers(512).is_empty() && f.take_txns().is_empty());

        f.sent.refuse_txns.store(true, Ordering::Relaxed);
        f.advance(1);
        assert_eq!(f.signers(512).len(), usize::from(VOTERS));
        let txns = f.take_txns();
        assert_eq!(txns.len(), 1);
        assert_eq!(txns[0].first_valid.0, 512);
        // Nothing new for the same block.
        f.worker.step().unwrap();
        assert!(f.take_txns().is_empty());

        f.sent.refuse_txns.store(false, Ordering::Relaxed);
        f.advance(1);
        assert_eq!(f.take_txns()[0].first_valid.0, 513);

        // go's `TestKeysRemoveOnlyAfterStateProofAccepted` (`:882`): the key
        // of round 512 stays until its proof is on chain.
        let keys_of_512 = |f: &Fixture| {
            f.worker
                .part_store
                .get_for_voting_round(Round(512))
                .unwrap()
                .iter()
                .filter(|record| {
                    f.worker
                        .part_store
                        .get_for_round(&record.participation_id, Round(512))
                        .unwrap()
                        .and_then(|p| p.state_proof_secrets)
                        .is_some_and(|secrets| secrets.get_key(512).is_some())
                })
                .count()
        };
        assert_eq!(keys_of_512(&f), usize::from(VOTERS));
        f.next = 768;
        f.advance(1);
        assert_eq!(keys_of_512(&f), 0);
        assert!(f.take_txns().is_empty(), "round 512 is attested");
        let conn = f.worker.sig_conn.lock().unwrap();
        assert!(db::get_pending_sigs_for_round(&conn, 512)
            .unwrap()
            .is_empty());
    }

    /// While the first proof is refused the next one is not sent: the ledger
    /// takes them in order. Once it is taken both are.
    #[test]
    fn a_refused_proof_holds_back_the_next_one() {
        let mut f = Fixture::new(VOTERS);
        f.sent.refuse_txns.store(true, Ordering::Relaxed);
        f.advance(INTERVAL);
        f.take_txns();
        f.advance(1);
        let attested = |txns: Vec<algo_types::Transaction>| -> Vec<u64> {
            txns.iter()
                .map(|t| t.state_proof_message.as_ref().unwrap().last_attested_round)
                .collect()
        };
        assert_eq!(f.signers(768).len(), usize::from(VOTERS));
        assert_eq!(attested(f.take_txns()), [512]);
        f.sent.refuse_txns.store(false, Ordering::Relaxed);
        f.advance(1);
        assert_eq!(attested(f.take_txns()), [512, 768]);
    }

    /// go's `TestWorkerPartialSigs` (`stateproof/worker_test.go:628`): seven
    /// votes of ten are not enough in the first half of the interval and are
    /// by its end.
    #[test]
    fn with_part_of_the_signatures_the_proof_waits_for_the_schedule() {
        let mut f = Fixture::new(7);
        f.advance(1);
        f.advance(INTERVAL / 2 + 1);
        assert_eq!(f.signers(512).len(), 7);
        assert!(f.take_txns().is_empty(), "too early");
        f.advance(INTERVAL / 2 - 1);
        let txns = f.take_txns();
        // 100% falls to 30% over the second half: 70% is enough once the
        // elapsed share of it reaches 3/7.
        assert_eq!(txns[0].first_valid.0, 512 + 128 + 55);
    }

    /// go's `TestWorkerInsufficientSigs` (`stateproof/worker_test.go:690`).
    #[test]
    fn with_too_few_signatures_there_is_no_proof() {
        let mut f = Fixture::new(2);
        f.advance(INTERVAL + INTERVAL / 2);
        assert_eq!(f.signers(512).len(), 2);
        assert_eq!(f.signers(768).len(), 2);
        assert!(f.take_txns().is_empty());
    }

    /// go's `TestWorkerRestart` (`stateproof/worker_test.go:724`): five state
    /// proofs, each with a restart in the middle of its interval.
    #[test]
    fn a_restarted_worker_goes_on_with_the_next_proof() {
        let mut f = Fixture::with(2, 2, 9);
        f.advance(1);
        let mut attested = 0;
        for _ in 0..5 {
            f.advance(INTERVAL / 2 - 1);
            f.restart(None);
            f.advance(INTERVAL / 2);
            attested = f
                .take_txns()
                .iter()
                .map(|t| t.state_proof_message.as_ref().unwrap().last_attested_round)
                .find(|round| *round > attested)
                .expect("a new state proof");
            f.next = attested + INTERVAL;
            f.advance(1);
        }
        assert_eq!(attested / INTERVAL, 6);
    }

    /// go's `TestWorkersProversCacheAndSignatures` (`:989`): while no state
    /// proof is confirmed, five provers stay in memory and all in the
    /// database; a confirmed one removes those before it.
    #[test]
    fn stalled_provers_leave_memory_and_stay_in_the_database() {
        const PROOFS: u64 = 7;
        let mut f = Fixture::with(2, 1, PROOFS + 3);
        f.advance((PROOFS - 1) * INTERVAL + INTERVAL / 2);
        assert_eq!(f.cached_provers(), [512, 768, 1024, 1280, 2048]);
        assert_eq!(f.stored_provers(), PROOFS);
        let rounds_to_send = |f: &Fixture| {
            let latest = f.worker.ledger.lock().unwrap().current_round().0;
            let threshold =
                algo_ledger::stateproof_worker::online_provers_threshold(f.next, INTERVAL);
            let conn = f.worker.sig_conn.lock().unwrap();
            db::get_signature_rounds(&conn, threshold, latest - latest % INTERVAL)
                .unwrap()
                .len()
        };
        assert_eq!(rounds_to_send(&f), 5);

        f.next = PROOFS * INTERVAL;
        f.advance(1);
        // 1792 and 2048
        assert_eq!(f.stored_provers(), 2);
        assert_eq!(rounds_to_send(&f), 2);
    }

    /// go's `TestWorkerDoesNotLimitProversAndSignaturesOnDisk` (`:1125`): the
    /// worker does not give up on a round, however late its proof.
    #[test]
    fn no_round_is_given_up_after_the_recovery_intervals() {
        let rounds = consensus_params_for_version(CONSENSUS_V41)
            .unwrap()
            .state_proof_max_recovery_intervals
            + 1;
        let mut f = Fixture::with(2, 1, rounds + 3);
        f.advance(rounds * INTERVAL);
        assert_eq!(f.cached_provers().len(), 5);
        assert_eq!(f.stored_provers(), rounds);
        let conn = f.worker.sig_conn.lock().unwrap();
        let signed = db::get_signature_rounds(&conn, u32::MAX.into(), 0).unwrap();
        assert_eq!(signed.len() as u64, rounds);
    }

    /// go's `TestWorkerIgnoresSignatureForNonCacheProvers` (`:808`): of six
    /// waiting rounds, the signature of a peer is taken for the four oldest
    /// and the newest.
    #[test]
    fn a_peers_signature_outside_the_prover_cache_is_ignored() {
        let mut f = Fixture::with(2, 1, 9);
        f.advance(6 * INTERVAL);
        let sigs = std::mem::take(&mut *f.sent.sigs.lock().unwrap());
        let ledger = f.worker.ledger.lock().unwrap();
        let conn = f.worker.sig_conn.lock().unwrap();
        conn.execute("DELETE FROM sigs", []).unwrap();
        let mut runtime = StateProofRuntime::new();
        for (round, want) in [
            (512, SigOutcome::Broadcast),
            (768, SigOutcome::Broadcast),
            (1024, SigOutcome::Broadcast),
            (1280, SigOutcome::Broadcast),
            (1536, SigOutcome::Ignore),
            (1792, SigOutcome::Broadcast),
        ] {
            let sig = sigs.iter().find(|sig| sig.round == round).unwrap();
            let latest = ledger.current_round().0;
            let got = runtime
                .handle_sig(&*ledger, &conn, sig, latest, false)
                .unwrap();
            assert_eq!(got, want, "round {round}");
        }
    }

    /// go's `TestSignerUsesPersistedProverLatestProto` (`:1952`): the blocks
    /// the message is made of are gone, and a key that comes later signs the
    /// message of the stored prover.
    #[test]
    fn a_late_key_signs_the_message_of_the_stored_prover() {
        let mut f = Fixture::with(2, 1, 4);
        let keys = std::mem::replace(
            &mut f.worker.part_store,
            ParticipationStore::open_in_memory().unwrap(),
        );
        f.advance(2);
        assert_eq!(f.stored_provers(), 1);
        assert!(f.signers(512).is_empty());
        {
            let mut ledger = f.worker.ledger.lock().unwrap();
            ledger.forget_before(513).unwrap();
            assert!(generate_state_proof_message(&*ledger, 512).is_err());
        }
        f.restart(Some(keys));
        f.advance(1);
        assert_eq!(f.signers(512).len(), 1);
    }

    /// go's `TestSigBroacastTwoPerSig`, `TestForwardNotFromThisNodeSecondHalf`
    /// and `TestForwardNotFromThisNodeFirstHalf` (`:1259`, `:1348`, `:1370`):
    /// per interval a node sends its own signatures once in each half, and
    /// those of others once, in the second.
    #[test]
    fn own_signatures_are_sent_twice_per_interval_and_others_once() {
        let conn = open_sig_db(None).unwrap();
        let secrets = merklesig::Secrets::new(255, 255, 1).unwrap();
        let sig = secrets.get_signer(255).sign_bytes(&[1; 32]).unwrap();
        let signer = |i: u64| {
            let mut address = [0; 32];
            address[..8].copy_from_slice(&i.to_le_bytes());
            Address(address)
        };
        for i in 0..10 {
            db::add_pending_sig(
                &conn,
                255,
                &db::PendingSig {
                    signer: signer(i),
                    sig: sig.clone(),
                    from_this_node: i % 2 == 0,
                },
            )
            .unwrap();
        }
        for periods in [1, 4, 7] {
            let mut sent: std::collections::BTreeMap<Address, [u64; 2]> = Default::default();
            for round in 257..257 + INTERVAL * periods {
                for sig in pending_sigs_to_broadcast(&conn, round, 512, INTERVAL).unwrap() {
                    let half = usize::from(round % INTERVAL >= INTERVAL / 2);
                    sent.entry(sig.signer_address).or_default()[half] += 1;
                }
            }
            for i in 0..10 {
                let own = u64::from(i % 2 == 0);
                assert_eq!(sent[&signer(i)], [periods * own, periods], "signer {i}");
            }
        }
    }
}
