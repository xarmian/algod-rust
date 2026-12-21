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

//! Autonomous state-proof signing/proving daemon (issue #814's live-daemon-
//! wiring scope, following on from PR #898's algorithmic core and issue
//! #912's voters-participant-array persistence precursor).
//!
//! Mirrors go-algorand's `stateproof.Worker`: watches every locally-held
//! state-proof participation key, signs eligible rounds
//! (`algo_ledger::stateproof_worker::sign_state_proof_message`), gathers its
//! own and peers' signatures into a per-round
//! [`algo_ledger::stateproof_worker::StateProofRuntime`] (via a new gossip
//! `Tag::StateProofSig` handler this module registers), and once a round has
//! gathered enough signed weight, builds the `StateProof` and submits a
//! `StateProofTx` through the same local-submission path any other
//! locally-originated transaction uses
//! ([`algo_network::local_tx_broadcast::LocalTxBroadcaster`]).
//!
//! **Deliberately opt-in, unlike go's always-on `Worker`** -- gated behind
//! `config.json`'s `EnableStateProofWorker` (default `false`), because this
//! introduces a new gossip wire message type peers need to understand and
//! autonomous transaction construction/broadcast that has not yet
//! accumulated the same production mileage as the rest of this node's
//! participation path. See `crate::commands::heartbeat_service` (issue
//! #820) for the established pattern this module follows: a dedicated
//! background thread woken by the same `round_advanced` condvar the pool
//! follower and heartbeat service already share.
//!
//! # Scope (see issue #814's Progress section for the full writeup)
//!
//! - Only the primary WS-gossip node (`algo_network::WebsocketNetwork`) is
//!   wired for `Tag::StateProofSig` -- not the libp2p P2P transport. This
//!   matches `ops/mixed-cluster/`'s topology (go-algorand relays speak the
//!   WS gossip protocol) and keeps this pass's live-cluster verification
//!   scope tractable.
//! - Signatures and serialized provers persist in go's `stateproof.sqlite`
//!   (issues #2681 / #2687: schema, migrations, location and the `provers`
//!   rows as go writes them), so a restarted node reads its provers back
//!   instead of rebuilding them from the ledger.
//! - `StateProofRuntime::try_build` always targets the full proven-weight
//!   threshold rather than go's `AcceptableStateProofWeight` incremental
//!   schedule -- strictly safe, just potentially slower to produce the very
//!   first proof of a round (see that function's doc comment).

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
use algo_ledger::AccountManager;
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

        let records = match part_store.get_for_voting_round(Round(round), Round(round)) {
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

        // Lock order ledger -> sig_conn -> runtime, the same as `run_loop`.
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

/// The background loop body. Mirrors [`crate::commands::heartbeat_service`]'s
/// `run_loop` structure: runs until `stop` is set, woken by
/// `round_advanced` (falling back to `poll_interval`). Each iteration signs
/// any newly-eligible rounds, broadcasts the resulting signatures over
/// gossip, and tries to build+submit any round that has gathered enough
/// weight.
#[allow(clippy::too_many_arguments)]
fn run_loop(
    ledger: &Arc<Mutex<SqliteLedger>>,
    part_store: &ParticipationStore,
    sig_conn: &Arc<Mutex<rusqlite::Connection>>,
    runtime: &Arc<Mutex<StateProofRuntime>>,
    gossip_node: &Arc<dyn GossipNode>,
    broadcaster: &LocalTxBroadcaster,
    genesis_hash: [u8; 32],
    round_advanced: &Condvar,
    stop: &AtomicBool,
    poll_interval: Duration,
    rt_handle: &tokio::runtime::Handle,
) {
    let wait_gate = Mutex::new(());

    // Start signing from the round the ledger's own tracker says it still
    // needs a proof for -- mirrors go's `Worker.signer`'s
    // `nextStateProofRound(latest)` at startup.
    let mut next_round: u64 = {
        let l = match ledger.lock() {
            Ok(l) => l,
            Err(_) => return,
        };
        let latest = l.current_round();
        let state_proof_next_round = l
            .get_block_header(latest.0)
            .ok()
            .flatten()
            .map(|h| algo_ledger::block_header::state_proof_next_round(&h.state_proof_tracking))
            .unwrap_or(0);
        next_state_proof_round(state_proof_next_round, latest.0)
    };

    // Periodic pending-signature rebroadcast (issue #1231) starts scanning
    // from the round observed at startup -- mirrors go's `Worker.builder`'s
    // `nextBroadcastRnd := latest` (`stateproof/builder.go:440`).
    let mut next_broadcast_round: u64 = {
        let l = match ledger.lock() {
            Ok(l) => l,
            Err(_) => return,
        };
        l.current_round().0
    };

    // go's voters tracker calls `OnPrepareVoterCommit(oldBase, newBase)` for
    // every committed range; this loop passes the rounds the ledger gained
    // since its last pass, starting one state-proof interval back so that
    // the latest state-proof round at startup is covered (issue #2687).
    let mut voters_commit_base: u64 = {
        let l = match ledger.lock() {
            Ok(l) => l,
            Err(_) => return,
        };
        let latest = l.current_round().0;
        let interval = l
            .get_block_header(latest)
            .ok()
            .flatten()
            .and_then(|h| consensus_params_for_version(&h.current_protocol))
            .map(|p| p.state_proof_interval)
            .unwrap_or(0);
        latest.saturating_sub(interval)
    };

    // go `Worker.lastCleanupRound`.
    let mut last_cleanup_round: u64 = 0;

    while !stop.load(Ordering::Relaxed) {
        let current = {
            let l = match ledger.lock() {
                Ok(l) => l,
                Err(_) => break,
            };
            l.current_round()
        };

        // 0. Persist the provers of the state-proof rounds the ledger gained
        // (go `OnPrepareVoterCommit`).
        if current.0 > voters_commit_base {
            let l = match ledger.lock() {
                Ok(l) => l,
                Err(_) => break,
            };
            let conn = match sig_conn.lock() {
                Ok(c) => c,
                Err(_) => break,
            };
            StateProofRuntime::on_prepare_voter_commit(&*l, &conn, voters_commit_base, current.0);
            voters_commit_base = current.0;
        }

        // 1. Sign any newly-eligible rounds and broadcast the results.
        let sigs = {
            let l = match ledger.lock() {
                Ok(l) => l,
                Err(_) => break,
            };
            let conn = match sig_conn.lock() {
                Ok(c) => c,
                Err(_) => break,
            };
            let mut rt = match runtime.lock() {
                Ok(r) => r,
                Err(_) => break,
            };
            find_and_sign_eligible_rounds(&*l, part_store, &conn, &mut rt, current, &mut next_round)
        };
        for sfa in sigs {
            let payload = sfa.to_msgpack();
            if let Err(e) =
                rt_handle.block_on(gossip_node.broadcast(Tag::StateProofSig, payload, false, None))
            {
                warn!(round = sfa.round, error = %e, "stateproof: failed to broadcast own signature");
            }
        }

        // 1a. Periodically re-broadcast pending signatures for rounds that
        // haven't yet formed a state proof (issue #1231) -- recovers a
        // signature lost to a one-shot gossip-propagation failure. Mirrors
        // go's `Worker.builder`'s per-round `broadcastSigs` call
        // (`stateproof/builder.go:470-474`); reuses the same
        // header/consensus-params lookup the pruning step below needs.
        let (needed_round, interval, default_key_dilution) = {
            let l = match ledger.lock() {
                Ok(l) => l,
                Err(_) => break,
            };
            l.get_block_header(current.0)
                .ok()
                .flatten()
                .map(|h| {
                    let needed =
                        algo_ledger::block_header::state_proof_next_round(&h.state_proof_tracking);
                    let params = consensus_params_for_version(&h.current_protocol);
                    let interval = params.as_ref().map(|p| p.state_proof_interval).unwrap_or(0);
                    let default_key_dilution = params.map(|p| p.default_key_dilution).unwrap_or(0);
                    (needed, interval, default_key_dilution)
                })
                .unwrap_or((0, 0, 0))
        };
        let rebroadcast_sigs = {
            let conn = match sig_conn.lock() {
                Ok(c) => c,
                Err(_) => break,
            };
            find_and_broadcast_pending_sigs(
                &conn,
                interval,
                needed_round,
                current.0,
                &mut next_broadcast_round,
            )
        };
        for sfa in rebroadcast_sigs {
            let payload = sfa.to_msgpack();
            if let Err(e) =
                rt_handle.block_on(gossip_node.broadcast(Tag::StateProofSig, payload, false, None))
            {
                warn!(round = sfa.round, error = %e, "stateproof: failed to rebroadcast pending signature");
            }
        }

        // 1b. Prune stale in-progress provers before attempting to build.
        // `StateProofRuntime::try_build` scans `self.provers` in ascending
        // round order and stops at the first round that isn't ready yet
        // (state proofs are chained -- round N+interval's proof can't be
        // submitted before round N's), mirroring go's `tryBroadcast`. But
        // unlike a single-node testbed, a real multi-node network races: any
        // OTHER online signer can independently gather enough weight and
        // commit round N's `StateProofTx` first, advancing the ledger's
        // `StateProofNextRound` past N without this node's own local prover
        // for N ever reaching its own weight threshold. Go's worker handles
        // this via `OnPrepareVoterCommit`/`trimProversCache`, invoked on
        // every new block; this is the equivalent, invoked once per loop
        // iteration from the ledger's own committed state. Without it, a
        // single lost race permanently wedges `try_build`'s ascending scan
        // on a round that will now never gather more signatures (peers stop
        // broadcasting for an already-superseded round), silently blocking
        // every later round's build forever. Found live during issue #814's
        // shortened-`StateProofInterval` mixed-cluster verification: the
        // three go-algorand relays (90% combined stake) routinely built and
        // committed real `StateProofTx`s among themselves before the Rust
        // node (10% stake, plus real signature-gossip propagation delay)
        // ever finished gathering its own.
        {
            // `needed_round` was already computed above for the rebroadcast
            // step (1a) -- reuse it rather than re-reading the same header.
            // go `deleteProverData` (`stateproof/builder.go:552-573`): nothing
            // while state proofs are off; otherwise `trimProversCache` on every
            // pass and, once per new `StateProofNextRound`, the `sigs` and
            // `provers` rows below it leave the database file.
            if interval != 0 && needed_round != 0 {
                if let Ok(mut rt) = runtime.lock() {
                    rt.trim_provers_cache(interval, needed_round);
                }
                if last_cleanup_round != needed_round {
                    if let Ok(conn) = sig_conn.lock() {
                        delete_stale_db_rows(&conn, needed_round);
                    }
                    last_cleanup_round = needed_round;
                }
            }
            if needed_round > 0 {
                // 1c. Now that we know a state proof covering rounds before
                // `needed_round` has been CONFIRMED ACCEPTED on-chain (this
                // is the ledger's own committed `StateProofNextRound`
                // tracking value, read a few lines up from an
                // already-applied block header -- never a round this node
                // merely built/broadcast itself), it's safe to permanently
                // discard the state-proof keys that signed it. Matches go's
                // `Worker.deleteProverData` -> `deleteStaleKeys`
                // (`stateproof/builder.go:462-464,578-591`), which is
                // likewise only ever invoked from the just-committed
                // block's tracked `StateProofNextRound`. See
                // `algo_ledger::stateproof_worker::state_proof_keys_prune_round`'s
                // doc comment for why this must never fire on a
                // merely-broadcast round (issue #1139).
                match algo_ledger::stateproof_worker::prune_confirmed_state_proof_keys(
                    part_store,
                    needed_round,
                ) {
                    Ok(0) => {}
                    Ok(n) => {
                        info!(
                            needed_round,
                            deleted = n,
                            "stateproof: pruned confirmed-accepted state-proof keys"
                        );
                    }
                    Err(e) => {
                        warn!(needed_round, error = %e, "stateproof: failed to prune confirmed-accepted state-proof keys");
                    }
                }
            }
        }

        // 1d. Forward-secure key pruning: delete fully-expired participations
        // and trim ephemeral one-time-signature key material for rounds
        // already passed. Matches go's `node.go` calling
        // `AccountManager.DeleteOldKeys(latestHdr, agreementProto)` on every
        // new block -- this loop's own per-round header/consensus-params
        // read (just above, for the rebroadcast/pruning steps) is the
        // natural equivalent "on new block" hook, and this was previously
        // dead code with no production call site at all (issue #1493).
        if default_key_dilution > 0 {
            let deleted =
                AccountManager::new(part_store).delete_old_keys(current, default_key_dilution);
            if deleted > 0 {
                info!(
                    current_round = current.0,
                    deleted, "stateproof: pruned old participation key material"
                );
            }
        }

        // 2. Try to build+submit any round that's now ready.
        let built = {
            let mut rt = match runtime.lock() {
                Ok(r) => r,
                Err(_) => break,
            };
            rt.try_build()
        };
        for (round, proof, message) in built {
            let stx = build_state_proof_transaction(
                current.0,
                algo_types::consensus::consensus_params_for_version(
                    // max_txn_life for the *current* protocol governs a
                    // freshly-submitted transaction's validity window --
                    // matches go's `config.Consensus[latestHeader.CurrentProtocol].MaxTxnLife`.
                    &{
                        let l = ledger.lock().ok();
                        l.and_then(|l| l.get_block_header(current.0).ok().flatten())
                            .map(|h| h.current_protocol)
                            .unwrap_or_default()
                    },
                )
                .map(|p| p.max_txn_life)
                .unwrap_or(1000),
                genesis_hash,
                &proof,
                &message,
            );
            match rt_handle.block_on(broadcaster.submit_group(vec![stx])) {
                Ok(txid) => {
                    info!(round, txid = %txid, "stateproof: submitted StateProofTx");
                    if let Ok(mut rt) = runtime.lock() {
                        rt.mark_submitted(round);
                    }
                }
                Err(e) => {
                    warn!(round, error = %e, "stateproof: failed to submit StateProofTx");
                }
            }
        }

        if stop.load(Ordering::Relaxed) {
            break;
        }
        let guard = wait_gate.lock().expect("wait_gate mutex poisoned");
        let _ = round_advanced.wait_timeout(guard, poll_interval);
    }
}

/// Spawn the autonomous state-proof service as a dedicated background
/// thread. Returns a stop flag and join handle; call
/// `stop.store(true, Ordering::Relaxed)` then `join_handle.join()` to shut
/// it down (mirroring `heartbeat_service::spawn`'s shutdown sequence).
#[allow(clippy::too_many_arguments)]
pub fn spawn(
    ledger: Arc<Mutex<SqliteLedger>>,
    part_store: ParticipationStore,
    sig_conn: Arc<Mutex<rusqlite::Connection>>,
    runtime: Arc<Mutex<StateProofRuntime>>,
    gossip_node: Arc<dyn GossipNode>,
    broadcaster: Arc<LocalTxBroadcaster>,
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
            run_loop(
                &ledger,
                &part_store,
                &sig_conn,
                &runtime,
                &gossip_node,
                &broadcaster,
                genesis_hash,
                &round_advanced,
                &stop_for_thread,
                poll_interval,
                &rt_handle,
            );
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

    /// Like [`tracking`] but also sets `StateProofNextRound` (the `"n"`
    /// field) -- the value the live daemon's `run_loop` reads back out with
    /// `algo_ledger::block_header::state_proof_next_round` to decide what's
    /// safe to prune (issue #1139).
    fn tracking_with_next_round(next_round: u64) -> Option<rmpv::Value> {
        Some(rmpv::Value::Map(vec![(
            rmpv::Value::from(0u64),
            rmpv::Value::Map(vec![(
                rmpv::Value::from("n"),
                rmpv::Value::from(next_round),
            )]),
        )]))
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

    /// Issue #1139: end-to-end wiring check of the daemon's commit-reaction
    /// pruning step -- read a committed block header's confirmed
    /// `StateProofNextRound` (exactly like `run_loop`'s step 1b/1c does),
    /// then feed it into `prune_confirmed_state_proof_keys` the same way
    /// `run_loop` does. Confirms a participant's state-proof keys are kept
    /// while no state proof has been confirmed accepted (`StateProofNextRound
    /// == 0`, the ledger's default before any proof lands), and are pruned
    /// only once a later block header shows a state proof was actually
    /// confirmed accepted on-chain -- never merely built/broadcast.
    #[test]
    fn run_loop_prunes_state_proof_keys_only_after_ledger_confirms_acceptance() {
        let mut store = LedgerState::new();
        let part_store = ParticipationStore::open_in_memory().expect("part store");

        // key_lifetime = 256 (default): keys at rounds 0, 256, 512, ...
        let secrets =
            merklesig::Secrets::new(0, 2048, merklesig::KEY_LIFETIME_DEFAULT).expect("mss keygen");
        let addr = Address([9u8; 32]);
        let part = Participation {
            parent: addr,
            vrf: algo_consensus_crypto::VrfKeypair::generate(),
            voting: algo_consensus_crypto::OneTimeSignatureSecrets::generate(0, 10),
            first_valid: Round(0),
            last_valid: Round(2048),
            key_dilution: 10,
            state_proof_secrets: Some(secrets),
        };
        let id = part_store.insert(&part).expect("insert participation");

        // Block header committed before any state proof has landed:
        // StateProofNextRound == 0 -- the ledger's default, matching go's
        // never-fires-on-a-fresh-chain case.
        put_header(
            &mut store,
            &BlockHeader {
                round: Round(500),
                current_protocol: CONSENSUS_V41.to_string(),
                state_proof_tracking: tracking_with_next_round(0),
                ..BlockHeader::default()
            },
        );
        let needed_round_before = store
            .get_block_header(500)
            .unwrap()
            .map(|h| algo_ledger::block_header::state_proof_next_round(&h.state_proof_tracking))
            .unwrap_or(0);
        assert_eq!(needed_round_before, 0);
        let deleted_before = algo_ledger::stateproof_worker::prune_confirmed_state_proof_keys(
            &part_store,
            needed_round_before,
        )
        .unwrap();
        assert_eq!(
            deleted_before, 0,
            "must not prune before any state proof is confirmed accepted"
        );
        assert!(
            part_store
                .get_for_round(&id, Round(0))
                .unwrap()
                .and_then(|r| r.state_proof_secrets)
                .is_some(),
            "round-0 key must still exist"
        );

        // A later block header commits a StateProofNextRound of 520,
        // meaning a state proof covering earlier rounds is now CONFIRMED
        // ACCEPTED in the ledger (this is a committed, applied block header
        // -- not a broadcast-but-unconfirmed proof).
        put_header(
            &mut store,
            &BlockHeader {
                round: Round(600),
                current_protocol: CONSENSUS_V41.to_string(),
                state_proof_tracking: tracking_with_next_round(520),
                ..BlockHeader::default()
            },
        );
        let needed_round_after = store
            .get_block_header(600)
            .unwrap()
            .map(|h| algo_ledger::block_header::state_proof_next_round(&h.state_proof_tracking))
            .unwrap_or(0);
        assert_eq!(needed_round_after, 520);
        let deleted_after = algo_ledger::stateproof_worker::prune_confirmed_state_proof_keys(
            &part_store,
            needed_round_after,
        )
        .unwrap();
        assert_eq!(
            deleted_after, 2,
            "keys for rounds 0 and 256 are now safe to discard"
        );
        assert!(
            part_store
                .get_for_round(&id, Round(0))
                .unwrap()
                .and_then(|r| r.state_proof_secrets)
                .map(|s| s.get_key(0).is_none())
                .unwrap_or(true),
            "round-0 key must now be pruned"
        );
        assert!(
            part_store
                .get_for_round(&id, Round(600))
                .unwrap()
                .and_then(|r| r.state_proof_secrets)
                .is_some(),
            "key covering the confirmed round must remain"
        );
    }

    /// Issue #1231: wiring-level test for `find_and_broadcast_pending_sigs`
    /// -- the function `run_loop`'s step 1a actually calls on every
    /// iteration. Unlike `algo_ledger::stateproof_worker`'s own
    /// `pending_sigs_to_broadcast_*` tests (which pin the pure, single-round
    /// selection logic), this drives the daemon-loop call site itself
    /// across several simulated ticks -- each call passing `current`
    /// exactly as `run_loop` would (the ledger's `current_round().0`) and
    /// threading `next_broadcast_round` through exactly as `run_loop`'s
    /// mutable loop state does -- and proves two things end to end: (a) the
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
}
