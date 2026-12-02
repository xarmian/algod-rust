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

//! State-proof signing/proving worker — the core algorithm behind
//! go-algorand's `stateproof` package (`stateproof/worker.go`,
//! `stateproof/signer.go`, `stateproof/builder.go`, `stateproof/db.go`).
//!
//! algod-rust already *verifies*/*applies* a state-proof transaction that
//! already exists in a block (`crate::apply_stateproof`) and tracks the
//! voters snapshot each proof round needs (`crate::voters_tracker`). This
//! module is the missing piece for a node that actually *participates* in
//! producing state proofs: given its own state-proof participation keys, it
//! signs eligible rounds, gathers/persists signatures (its own and peers'),
//! and builds the final `StateProof` once enough weight has signed —
//! wrapping the cryptographic core (`algo_consensus_crypto::stateproof::
//! Prover`, issue #814's crypto-side counterpart to the pre-existing
//! `Verifier`) with the round-eligibility, persistence, and gathering logic
//! go's `Worker` type provides.
//!
//! # Scope (see issue #814)
//!
//! This module implements the algorithmic core as a well-tested, standalone
//! set of types and pure functions:
//!
//! - **Round eligibility** ([`next_state_proof_round`],
//!   [`is_eligible_signing_round`], [`online_provers_threshold`],
//!   [`meets_broadcast_policy`]) — mirrors `signer.go`/`builder.go`'s
//!   round-arithmetic gates.
//! - **Per-account signing** ([`sign_state_proof_message`]) — mirrors
//!   `signer.go`'s `signStateProofMessage`, reusing the existing
//!   `merklesig::Secrets`/`Signer` Falcon-backed signing primitives.
//! - **Signature gathering** ([`SigCollector`]) — mirrors `builder.go`'s
//!   `spProver.insertSig`, wrapping `Prover` with the `AddrToPos` map real
//!   voters snapshots provide.
//! - **Persistence** (the `db` submodule) — mirrors `db.go`'s `sigs` and
//!   `provers` tables, schema and queries exactly, via `rusqlite`; a prover
//!   row is go's msgp encoding of `spProver` (`algo_types::sp_prover`,
//!   issue #2687).
//!
//! It deliberately does **not** wire these pieces into a live background
//! service inside `bin/algod-rust` that runs automatically, listens on the
//! gossip network for `StateProofSig` messages, or autonomously broadcasts
//! `StateProofTx` transactions — go's `Worker::Start`/`Stop`, its two
//! goroutines (`signer`, `builder`), and its network/transaction-sender
//! integration (`stateproof.Network`, `stateproof.TransactionSender`). That
//! needs live multi-node interop testing this pass cannot perform; wiring
//! it in without that verification risks a node that signs/broadcasts
//! incorrectly on live consensus. See the PR description for the
//! follow-up this defers to.

use std::collections::BTreeMap;

use algo_consensus_crypto::merklearray;
use algo_consensus_crypto::merklesig;
use algo_consensus_crypto::stateproof::{self as crypto_sp, MessageHash, Prover};
use algo_error::AlgoError;
use algo_types::consensus::consensus_params_for_version;
use algo_types::{Address, StateProofBody, StateProofMessage};
use serde_bytes::ByteBuf;

use crate::store_trait::LedgerStore;

fn ledger_err(message: impl Into<String>) -> AlgoError {
    AlgoError::Ledger {
        message: message.into(),
    }
}

// ── Round eligibility (stateproof/signer.go, stateproof/builder.go) ────

/// The round the signer should resume signing from, given the latest
/// block's tracked `StateProofNextRound` and the latest round itself.
///
/// Matches go's `Worker.nextStateProofRound` (`signer.go:60`): if state
/// proofs aren't enabled yet (`StateProofNextRound == 0`), start watching
/// from the round *after* the latest one; otherwise resume exactly where
/// the ledger's tracker says the chain still needs a proof.
pub fn next_state_proof_round(state_proof_next_round: u64, latest: u64) -> u64 {
    if state_proof_next_round == 0 {
        latest + 1
    } else {
        state_proof_next_round
    }
}

/// Whether `round` is one this node should sign (a nonzero multiple of the
/// consensus `StateProofInterval`).
///
/// Matches go's `Worker.signStateProof`'s round-eligibility gate
/// (`signer.go:90-97`): `proto.StateProofInterval == 0` (disabled) or
/// `round % interval != 0` both skip signing.
pub fn is_eligible_signing_round(round: u64, interval: u64) -> bool {
    interval != 0 && round.is_multiple_of(interval)
}

/// Soft limit on how many provers are kept in memory at once — the rest are
/// fetched from the database. Matches go's `proversCacheLength`
/// (`builder.go:40`): at least 2 to function (earliest + latest state
/// proof).
pub const PROVERS_CACHE_LENGTH: u64 = 5;

/// The highest round for which a prover should be kept in the in-memory
/// cache (and the boundary used to limit which pending signatures get
/// re-broadcast over the network).
///
/// Matches go's `onlineProversThreshold` (`builder.go:605`):
/// `stateProofNextRound + (proversCacheLength - 2) * interval` — reserving
/// slot `proversCacheLength - 1` for the *latest* round's prover, which may
/// be far ahead of `stateProofNextRound` if the state-proof chain is
/// stalled.
pub fn online_provers_threshold(state_proof_next_round: u64, interval: u64) -> u64 {
    state_proof_next_round + (PROVERS_CACHE_LENGTH - 2) * interval
}

/// Whether an externally-received signature for `sig_round` is worth
/// accepting, given the state-proof chain isn't stalled beyond reason.
///
/// Matches go's `Worker.meetsBroadcastPolicy` (`builder.go:331`): a
/// signature is accepted either when its round is within the online-prover
/// cache window, or when it's for the *current* latest state-proof round
/// (relevant precisely when the chain has stalled and `sig_round` is ahead
/// of `state_proof_next_round + cache window`).
pub fn meets_broadcast_policy(
    sig_round: u64,
    latest_round: u64,
    interval: u64,
    state_proof_next_round: u64,
) -> bool {
    if interval == 0 {
        return false;
    }
    if sig_round <= online_provers_threshold(state_proof_next_round, interval) {
        return true;
    }
    let latest_state_proof_round = latest_round - (latest_round % interval);
    sig_round == latest_state_proof_round
}

/// Select which pending (not-yet-formed-into-a-proof) signatures should be
/// (re-)broadcast for round `brnd`, matching go's `Worker.broadcastSigs`
/// (`builder.go:493`) for a *single* round of its `nextBroadcastRnd..
/// newLatest` loop (`builder.go:470-474`).
///
/// Signature re-broadcasting happens in periods of `interval` rounds: in
/// the first half of each period only this node's own signatures are
/// candidates (the common path -- already covered by the daemon
/// broadcasting once on signing/acceptance); in the second half, any
/// signature this node has *seen* (from any signer) is a candidate. This
/// recovers a signature lost to a one-shot gossip-propagation failure —
/// the node keeps re-offering it until a state proof for that round is
/// confirmed and the row is pruned (`db::delete_pending_sigs_before_round`).
///
/// Within the selected half, each candidate is further gated by a
/// per-signer, address-based schedule (`addr64 % (interval / 2) == brnd %
/// (interval / 2)`, `builder.go:524-527`) so that, across consecutive
/// rounds, different signers' pending signatures get re-offered at
/// different times rather than every pending signature firing on the same
/// tick — load-balancing the rebroadcast traffic over the period instead of
/// bursting it. `interval / 2 == 0` (only reachable with a degenerate
/// `interval` of 0 or 1, which no real consensus version sets) disables
/// this gate rather than dividing by zero, matching the fact that go's
/// `uint64 % 0` would panic and is therefore never exercised upstream
/// either.
pub fn pending_sigs_to_broadcast(
    conn: &rusqlite::Connection,
    brnd: u64,
    state_proof_next_round: u64,
    interval: u64,
) -> rusqlite::Result<Vec<SigFromAddr>> {
    if interval == 0 {
        return Ok(Vec::new());
    }

    let latest_state_proof_round = brnd - (brnd % interval);
    let threshold = online_provers_threshold(state_proof_next_round, interval);
    let only_from_this_node = brnd % interval < interval / 2;
    let round_sigs = db::get_pending_sigs(
        conn,
        threshold,
        latest_state_proof_round,
        only_from_this_node,
    )?;

    let half = interval / 2;
    let mut out = Vec::new();
    for (rnd, sigs) in round_sigs {
        // Signature is for a later round than brnd -- can happen during
        // catchup or testing; a later call with a suitably high brnd will
        // pick it up. Matches go's `if rnd > brnd { continue }`.
        if rnd > brnd {
            continue;
        }
        for sig in sigs {
            if half != 0 {
                let addr64 = u64::from_le_bytes(sig.signer.0[..8].try_into().unwrap());
                if addr64 % half != brnd % half {
                    continue;
                }
            }
            out.push(SigFromAddr {
                signer_address: sig.signer,
                round: rnd,
                sig: sig.sig,
            });
        }
    }
    Ok(out)
}

// ── Per-account signing (stateproof/signer.go's signStateProofMessage) ──

/// A signature on a state-proof message hash, ready to be gathered into a
/// [`Prover`] or broadcast to peers.
///
/// Matches go's `sigFromAddr` (`signer.go:36`).
#[derive(Debug, Clone)]
pub struct SigFromAddr {
    pub signer_address: Address,
    pub round: u64,
    pub sig: merklesig::Signature,
}

impl SigFromAddr {
    /// Canonical msgpack encoding for gossip transmission over
    /// `Tag::StateProofSig` -- matches go's `sigFromAddr` codec tags
    /// exactly: `"a"` (SignerAddress), `"r"` (Round), `"s"` (Sig),
    /// omitempty, sorted lexicographically ("a" < "r" < "s").
    pub fn to_msgpack(&self) -> Vec<u8> {
        let addr_zero = self.signer_address.is_zero();
        let sig_bytes = self.sig.to_msgpack();
        let sig_empty = sig_bytes == [0x80];

        let mut field_count: u8 = 0;
        if !addr_zero {
            field_count += 1;
        }
        if self.round != 0 {
            field_count += 1;
        }
        if !sig_empty {
            field_count += 1;
        }

        let mut buf = Vec::with_capacity(8 + sig_bytes.len());
        buf.push(0x80 | field_count);
        if !addr_zero {
            write_fixstr(&mut buf, "a");
            rmp::encode::write_bin(&mut buf, &self.signer_address.0).unwrap();
        }
        if self.round != 0 {
            write_fixstr(&mut buf, "r");
            rmp::encode::write_uint(&mut buf, self.round).unwrap();
        }
        if !sig_empty {
            write_fixstr(&mut buf, "s");
            buf.extend_from_slice(&sig_bytes);
        }
        buf
    }

    /// Decode a [`SigFromAddr`] previously produced by [`Self::to_msgpack`]
    /// (or by a real go peer, whose canonical encoder produces the
    /// identical field set/ordering). Unknown map keys are ignored,
    /// matching this crate's other forward-compatible msgpack readers.
    pub fn from_msgpack(data: &[u8]) -> Result<Self, String> {
        let value = rmpv::decode::read_value(&mut std::io::Cursor::new(data))
            .map_err(|e| format!("SigFromAddr: decode: {e}"))?;
        let rmpv::Value::Map(fields) = value else {
            return Err("SigFromAddr: expected a msgpack map".to_string());
        };

        let mut signer_address = Address::default();
        let mut round = 0u64;
        let mut sig = merklesig::Signature::default();

        for (key, val) in fields {
            match key.as_str() {
                Some("a") => {
                    // go `Address` -> `ReadExactBytes` (issue #2063): bin/str/
                    // nil/uint8-array, min-copy; a non-container is an error
                    // (previously silently dropped to the zero address).
                    let mut raw = Vec::new();
                    rmpv::encode::write_value(&mut raw, &val)
                        .map_err(|e| format!("SigFromAddr: re-encode a: {e}"))?;
                    let mut rd: &[u8] = &raw;
                    signer_address = algo_types::go_msgp::read_address_go_compat(&mut rd)
                        .map_err(|e| format!("SigFromAddr: a: {e}"))?;
                }
                Some("r") => round = val.as_u64().unwrap_or(0),
                Some("s") => {
                    let mut sig_buf = Vec::new();
                    rmpv::encode::write_value(&mut sig_buf, &val)
                        .map_err(|e| format!("SigFromAddr: re-encode sig: {e}"))?;
                    let (decoded, _) = merklesig::Signature::from_msgpack(&sig_buf)
                        .map_err(|e| format!("SigFromAddr: sig: {e}"))?;
                    sig = decoded;
                }
                _ => {}
            }
        }

        Ok(SigFromAddr {
            signer_address,
            round,
            sig,
        })
    }
}

fn write_fixstr(buf: &mut Vec<u8>, s: &str) {
    debug_assert!(s.len() <= 31, "fixstr supports up to 31 bytes");
    buf.push(0xa0 | s.len() as u8);
    buf.extend_from_slice(s.as_bytes());
}

/// One participation account's state-proof signing key material for a
/// range of rounds, mirroring go's `account.StateProofSecretsForRound`
/// (the type `Accounts.StateProofKeys(round)` returns in go's `Worker`).
pub struct StateProofSigningKey<'a> {
    pub account: Address,
    pub first_valid: u64,
    pub last_valid: u64,
    pub secrets: &'a merklesig::Secrets,
}

/// Sign `message_hash` (the state-proof message for `round`) with every key
/// in `keys` that is eligible for `round` and hasn't already signed.
///
/// Matches go's `Worker.signStateProofMessage` (`signer.go:146`): for each
/// key, skip it if `round` falls outside `[FirstValid, LastValid]`, skip it
/// if `already_signed` reports a signature already exists (go checks this
/// against its local sig database — callers here supply that check via the
/// closure so this function stays storage-agnostic), then sign via the
/// key's `merklesig::Secrets` (go: `key.StateProofSecrets.SignBytes`) and
/// collect the resulting [`SigFromAddr`]. A key whose `sign_bytes` call
/// itself fails (go logs a warning and `continue`s) is silently skipped —
/// callers that want that visibility should log around this call.
pub fn sign_state_proof_message(
    message_hash: MessageHash,
    round: u64,
    keys: &[StateProofSigningKey<'_>],
    already_signed: impl Fn(Address) -> bool,
) -> Vec<SigFromAddr> {
    let mut sigs = Vec::with_capacity(keys.len());
    for key in keys {
        if key.first_valid > round || round > key.last_valid {
            continue;
        }
        if already_signed(key.account) {
            continue;
        }
        let signer = key.secrets.get_signer(round);
        let Ok(sig) = signer.sign_bytes(&message_hash) else {
            continue;
        };
        sigs.push(SigFromAddr {
            signer_address: key.account,
            round,
            sig,
        });
    }
    sigs
}

// ── Signature gathering (stateproof/builder.go's spProver.insertSig) ────

/// Errors from [`SigCollector::insert_sig`].
///
/// Matches go's sentinel errors in `builder.go` (`errAddressNotInVoters`,
/// `errFailedToAddSigAtPos`, `errSigAlreadyPresentAtPos`,
/// `errSignatureVerification`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InsertSigError {
    /// The signer's address is not among the selected voters for this
    /// round (go: `errAddressNotInVoters`).
    #[error("address not in participants for this round")]
    AddressNotInVoters,
    /// A signature is already present at this position (go:
    /// `errSigAlreadyPresentAtPos`).
    #[error("signature already present at this position")]
    AlreadyPresent,
    /// The signature failed cryptographic verification (go:
    /// `errSignatureVerification`).
    #[error("signature verification failed: {0}")]
    VerificationFailed(String),
    /// The signature's Merkle proof cannot be used in a state proof: wrong
    /// path length, tree depth above `MaxEncodedTreeDepth`, or a hash type
    /// other than the Merkle signature scheme's (go v5.1.1:
    /// `errSigProofRejected`). Peers that do not apply these checks relay
    /// such signatures, so go answers it with `network.Ignore`, never
    /// `Disconnect`.
    #[error("signature Merkle proof rejected: {0}")]
    SigProofRejected(String),
    /// Adding the signature to the underlying prover failed for a reason
    /// other than the above (go: `errFailedToAddSigAtPos`, plus the
    /// fallback "unknown error" arm of go's `handleSig`).
    #[error("could not add signature to prover: {0}")]
    FailedToAdd(String),
}

/// Wraps a [`Prover`] with the `Address -> position` map real voters
/// snapshots provide, gathering per-account signatures into it.
///
/// Matches go's `spProver` (`builder.go:45`), minus the `VotersHdr`/
/// `Message` fields that don't participate in signature gathering itself
/// (callers that need them — e.g. to decide whether/when to try building —
/// track them alongside a `SigCollector`, exactly as go's `spProver` embeds
/// them for the worker's own bookkeeping).
pub struct SigCollector {
    pub prover: Prover,
    pub addr_to_pos: BTreeMap<Address, u64>,
}

impl SigCollector {
    /// Construct a collector from a fresh [`Prover`] and the selected
    /// voters' address-to-position map (go: `voters.AddrToPos`, populated
    /// by the ledger's voters snapshot alongside the participant array
    /// itself).
    pub fn new(prover: Prover, addr_to_pos: BTreeMap<Address, u64>) -> Self {
        Self {
            prover,
            addr_to_pos,
        }
    }

    /// Insert one participant's signature. `verify` should be `false` only
    /// when the signature was already verified once (e.g. reloaded from a
    /// local database) — matches go's `spProver.insertSig` (`builder.go:287`)
    /// exactly, including its evaluation order: address lookup, then
    /// already-present check, then (optional) cryptographic verification,
    /// then insertion.
    pub fn insert_sig(
        &mut self,
        addr: Address,
        sig: merklesig::Signature,
        verify: bool,
    ) -> Result<(), InsertSigError> {
        let pos = *self
            .addr_to_pos
            .get(&addr)
            .ok_or(InsertSigError::AddressNotInVoters)?;

        let is_present = self
            .prover
            .present(pos)
            .map_err(|e| InsertSigError::FailedToAdd(e.to_string()))?;
        if is_present {
            return Err(InsertSigError::AlreadyPresent);
        }

        self.prover.is_valid(pos, &sig, verify).map_err(|e| {
            // go v5.1.1 builder.go insertSig: ErrUnexpectedPathLength /
            // ErrTreeDepthTooLarge / ErrInvalidHashType ->
            // errSigProofRejected; every other IsValid error ->
            // errSignatureVerification.
            if e.is_sig_proof_rejection() {
                InsertSigError::SigProofRejected(e.to_string())
            } else {
                InsertSigError::VerificationFailed(e.to_string())
            }
        })?;

        self.prover
            .add(pos, sig)
            .map_err(|e| InsertSigError::FailedToAdd(e.to_string()))?;

        Ok(())
    }
}

// ── Persistence (stateproof/db.go) ───────────────────────────────────────

/// Local database persistence for pending signatures, mirroring go's
/// `sigs` table (`db.go`) via `rusqlite`. Kept as free functions over
/// `&rusqlite::Connection`/`&rusqlite::Transaction` (which derefs to
/// `Connection`) rather than a struct, matching this crate's existing
/// persistence-module style (e.g. `participation::stateproof_persist`).
pub mod db {
    use super::*;
    use rusqlite::{params, Connection, OptionalExtension};

    /// go's `createSigsTable` (`db.go:41-46`), byte for byte (SQLite keeps
    /// the statement text in `sqlite_master`, so the schema of a file
    /// algod-rust creates reads back exactly as go's, issue #2687): at most
    /// one signature per `(sprnd, signer)` pair.
    const CREATE_SIGS_TABLE: &str = "CREATE TABLE IF NOT EXISTS sigs (\n\t\tsprnd integer,\n\t\tsigner blob,\n\t\tsig blob,\n\t\tfrom_this_node integer,\n\t\tUNIQUE (sprnd, signer))";

    /// Matches go's `createSigsIdx` (`db.go:48`).
    const CREATE_SIGS_IDX: &str =
        "CREATE INDEX IF NOT EXISTS sigs_from_this_node ON sigs (from_this_node)";

    /// go's `createProverTable` (`db.go:51-54`), byte for byte: one row per
    /// state-proof round, the go msgp encoding of its `spProver`
    /// ([`persist_prover`], issue #2687).
    const CREATE_PROVER_TABLE: &str = "CREATE TABLE IF NOT EXISTS provers (\n    \tround INTEGER PRIMARY KEY NOT NULL,\n    \tprover BLOB NOT NULL\n    )";

    /// go `config.StateProofFileName` (`config/config.go:75`).
    pub const STATE_PROOF_FILE_NAME: &str = "stateproof.sqlite";

    /// The database go's `NewWorker` deletes from the state-proof directory
    /// (`stateproof/worker.go:80-81`).
    pub const DEPRECATED_COMPACT_CERT_FILE_NAME: &str = "compactcert.sqlite";

    /// go `busy` (`util/db/dbutil.go:61`): the `_busy_timeout` of every
    /// `util/db` accessor, in milliseconds.
    pub const BUSY_TIMEOUT_MS: u64 = 5000;

    /// Install the `sigs` table (idempotent). Matches go's
    /// `dbSchemaUpgrade0` (`db.go:64`).
    pub fn install_sigs_table(conn: &Connection) -> rusqlite::Result<()> {
        conn.execute_batch(&format!("{CREATE_SIGS_TABLE}; {CREATE_SIGS_IDX};"))
    }

    /// go's `dbSchemaUpgrade1` (`db.go:74`): the `provers` table.
    fn install_provers_table(conn: &Connection) -> rusqlite::Result<()> {
        conn.execute_batch(CREATE_PROVER_TABLE)
    }

    /// go's migrations list in `makeStateProofDB` (`db.go:80-84`); the
    /// schema version (`PRAGMA user_version`) is its length.
    const MIGRATIONS: [fn(&Connection) -> rusqlite::Result<()>; 2] =
        [install_sigs_table, install_provers_table];

    /// The schema version [`make_state_proof_db`] brings a database to
    /// (go: `len(migrations)`).
    pub const SCHEMA_VERSION: i32 = MIGRATIONS.len() as i32;

    /// go `util/db` `Initialize`'s errors (`util/db/initialize.go`), with
    /// go's texts.
    #[derive(Debug, thiserror::Error)]
    pub enum InitError {
        /// go `ErrUnableToRead`: `PRAGMA user_version` could not be read.
        #[error("unable to read database")]
        UnableToRead,
        /// go `ErrUnknownVersion`: the file is from a newer binary.
        #[error("database schema version is {current}, but algod only supports up to {supported}")]
        UnknownVersion { current: i32, supported: i32 },
        /// go `ErrUpgradeFailure`: migration `to` (or its version bump)
        /// failed; `from` is the version the database had.
        #[error("failed to upgrade database from schema {from} to {to}")]
        UpgradeFailure { from: i32, to: i32 },
        /// The surrounding transaction could not begin or commit.
        #[error("{0}")]
        Sqlite(#[from] rusqlite::Error),
    }

    /// Errors of [`open_state_proof_db`], worded as go's `Worker.initDb`
    /// (`stateproof/worker.go:122-135`) reports them.
    #[derive(Debug, thiserror::Error)]
    pub enum OpenError {
        /// go `db.MakeAccessor` failed (also a file that is not a database:
        /// go's `_journal_mode=wal` connect parameter reads its header).
        #[error("spw.initDb(): cannot load state proof data: {0}")]
        Access(#[from] rusqlite::Error),
        /// go `makeStateProofDB` failed.
        #[error("spw.initDb(): makeStateProofDB failed: unable to initialize participation registry database: {0}")]
        Init(#[from] InitError),
    }

    /// go `db.Initialize(accessor, migrations)` for the state-proof
    /// database (`makeStateProofDB`, `db.go:79-91`, and
    /// `util/db/initialize.go`): in one `BEGIN IMMEDIATE` transaction (go
    /// accessors open with `_txlock=immediate`), read `user_version`, refuse a
    /// version above [`SCHEMA_VERSION`], run every missing migration and bump
    /// `user_version` after each. Any error rolls the whole transaction back.
    pub fn make_state_proof_db(conn: &mut Connection) -> Result<(), InitError> {
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let db_version: i32 = tx
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(|_| InitError::UnableToRead)?;
        if db_version > SCHEMA_VERSION {
            return Err(InitError::UnknownVersion {
                current: db_version,
                supported: SCHEMA_VERSION,
            });
        }
        for i in db_version..SCHEMA_VERSION {
            let upgrade_failure = |_| InitError::UpgradeFailure {
                from: db_version,
                to: i,
            };
            MIGRATIONS[i as usize](&tx).map_err(upgrade_failure)?;
            tx.execute_batch(&format!("PRAGMA user_version = {}", i + 1))
                .map_err(upgrade_failure)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Open the state-proof database at `path` (creating it if needed) the
    /// way go's `Worker.initDb` does (`stateproof/worker.go:122-135`):
    /// `db.MakeAccessor(path, false, false)` -- `_busy_timeout=5000`,
    /// `_journal_mode=wal`, `_synchronous=full` re-applied by
    /// `SetSynchronousMode(Full, fullfsync=true)` (`util/db/dbutil.go`;
    /// `PRAGMA fullfsync=true` only on darwin) -- then [`make_state_proof_db`].
    /// `None` opens an in-memory database (go's `inMemory` test mode). A
    /// file that is not a database, or one from a newer schema, is an error
    /// and is left as it is, as in go.
    pub fn open_state_proof_db(path: Option<&std::path::Path>) -> Result<Connection, OpenError> {
        let mut conn = match path {
            Some(p) => Connection::open(p)?,
            None => Connection::open_in_memory()?,
        };
        conn.busy_timeout(std::time::Duration::from_millis(BUSY_TIMEOUT_MS))?;
        if path.is_some() {
            conn.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))?;
        }
        conn.execute_batch("PRAGMA synchronous = 2")?;
        // go's `enableFullfsyncStatements` is non-empty only on darwin.
        #[cfg(target_os = "macos")]
        conn.execute_batch("PRAGMA fullfsync = true")?;
        make_state_proof_db(&mut conn)?;
        Ok(conn)
    }

    /// Matches go's `deleteProvers` (`db.go:241-245`): every `provers` row
    /// before (not including) `round`.
    pub fn delete_provers_before_round(conn: &Connection, round: u64) -> rusqlite::Result<()> {
        conn.execute(
            "DELETE FROM provers WHERE round < ?1",
            params![round as i64],
        )?;
        Ok(())
    }

    /// go's `persistProver` (`db.go:187-190`): `INSERT OR REPLACE` the round's
    /// row with go's msgp encoding of `spProver`.
    pub fn persist_prover(
        conn: &Connection,
        round: u64,
        prover: &algo_types::sp_prover::SpProver,
    ) -> rusqlite::Result<()> {
        conn.execute(
            "INSERT OR REPLACE INTO provers (round,prover) VALUES (?1,?2)",
            params![round as i64, algo_codec::canonical_encode_sp_prover(prover)],
        )?;
        Ok(())
    }

    /// Why [`get_prover`] / [`get_message`] returned no value, worded as go's
    /// `getProver` / `getMessage` (`db.go:192-231`). `NotFound` is go's
    /// `sql.ErrNoRows` case, the one `loadOrCreateProver` and
    /// `getStateProofMessage` do not log.
    #[derive(Debug, thiserror::Error)]
    pub enum GetProverError {
        #[error(
            "{op}: prover for round {round} not found in the database: sql: no rows in result set"
        )]
        NotFound { op: &'static str, round: u64 },
        #[error("{op}: prover for round {round} not found in the database: {source}")]
        Sqlite {
            op: &'static str,
            round: u64,
            source: rusqlite::Error,
        },
        #[error("{op}: prover for round {round} failed to decode: {message}")]
        Decode {
            op: &'static str,
            round: u64,
            message: String,
        },
        #[error("getProver: prover for round {round} is corrupted")]
        Corrupted { round: u64 },
    }

    /// go's `row.Scan(&rawProver)` into a `[]byte` (`database/sql`
    /// `convertAssign`): a blob or text as its bytes, an integer as its
    /// decimal text.
    fn read_prover_blob(
        conn: &Connection,
        op: &'static str,
        round: u64,
    ) -> Result<Vec<u8>, GetProverError> {
        let raw = conn
            .query_row(
                "SELECT prover FROM provers WHERE round=?1",
                params![round as i64],
                |row| {
                    Ok(match row.get_ref(0)? {
                        rusqlite::types::ValueRef::Blob(b) | rusqlite::types::ValueRef::Text(b) => {
                            Some(b.to_vec())
                        }
                        rusqlite::types::ValueRef::Integer(i) => Some(i.to_string().into_bytes()),
                        rusqlite::types::ValueRef::Real(_) | rusqlite::types::ValueRef::Null => {
                            None
                        }
                    })
                },
            )
            .optional()
            .map_err(|source| GetProverError::Sqlite { op, round, source })?;
        match raw {
            None => Err(GetProverError::NotFound { op, round }),
            Some(None) => Err(GetProverError::Decode {
                op,
                round,
                message: "unsupported column type".into(),
            }),
            Some(Some(b)) => Ok(b),
        }
    }

    /// go's `getProver` (`db.go:192-213`): the round's row decoded with go's
    /// msgp rules; a row without a prover (`Prover == nil`) is corrupted.
    /// The returned value always has `prover: Some(..)`; go's `AllocSigs`
    /// happens when it becomes a runtime prover (no signature is stored in
    /// the row).
    pub fn get_prover(
        conn: &Connection,
        round: u64,
    ) -> Result<algo_types::sp_prover::SpProver, GetProverError> {
        let raw = read_prover_blob(conn, "getProver", round)?;
        let sp =
            algo_types::sp_prover::SpProver::decode(&raw).map_err(|e| GetProverError::Decode {
                op: "getProver: getProver",
                round,
                message: e.to_string(),
            })?;
        if sp.prover.is_none() {
            return Err(GetProverError::Corrupted { round });
        }
        Ok(sp)
    }

    /// go's `getMessage` (`db.go:215-231`): only the message of the round's
    /// stored prover (a row without a prover still has one).
    pub fn get_message(conn: &Connection, round: u64) -> Result<StateProofMessage, GetProverError> {
        let raw = read_prover_blob(conn, "getMessage", round)?;
        algo_types::sp_prover::SpProver::decode(&raw)
            .map(|sp| sp.message)
            .map_err(|e| GetProverError::Decode {
                op: "getMessage",
                round,
                message: e.to_string(),
            })
    }

    /// go's `proverExistInDB` (`db.go:233-242`).
    pub fn prover_exist_in_db(conn: &Connection, round: u64) -> rusqlite::Result<bool> {
        let exists: i64 = conn.query_row(
            "SELECT EXISTS ( SELECT 1 FROM provers WHERE round=?1 )",
            params![round as i64],
            |row| row.get(0),
        )?;
        Ok(exists != 0)
    }

    /// A signature pending inclusion in a state proof, as stored on disk.
    ///
    /// Matches go's `pendingSig` (`db.go:97`).
    #[derive(Debug, Clone)]
    pub struct PendingSig {
        pub signer: Address,
        pub sig: merklesig::Signature,
        pub from_this_node: bool,
    }

    /// Matches go's `addPendingSig` (`db.go:103`), including v5.1.1's
    /// `INSERT OR REPLACE` for an existing `(sprnd, signer)` row.
    pub fn add_pending_sig(
        conn: &Connection,
        round: u64,
        psig: &PendingSig,
    ) -> rusqlite::Result<()> {
        conn.execute(
            "INSERT OR REPLACE INTO sigs (sprnd, signer, sig, from_this_node) VALUES (?1, ?2, ?3, ?4)",
            params![
                round as i64,
                psig.signer.0.as_slice(),
                psig.sig.to_msgpack(),
                psig.from_this_node,
            ],
        )?;
        Ok(())
    }

    /// Matches go's `deletePendingSigsBeforeRound` (`db.go:112`).
    pub fn delete_pending_sigs_before_round(conn: &Connection, round: u64) -> rusqlite::Result<()> {
        conn.execute("DELETE FROM sigs WHERE sprnd < ?1", params![round as i64])?;
        Ok(())
    }

    /// Matches go's `sigExistsInDB` (`db.go:147`).
    pub fn sig_exists_in_db(
        conn: &Connection,
        round: u64,
        account: Address,
    ) -> rusqlite::Result<bool> {
        let exists: i64 = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM sigs WHERE signer = ?1 AND sprnd = ?2)",
            params![account.0.as_slice(), round as i64],
            |row| row.get(0),
        )?;
        Ok(exists != 0)
    }

    fn decode_row(
        signer: Vec<u8>,
        sigbuf: Vec<u8>,
        from_this_node: bool,
    ) -> rusqlite::Result<PendingSig> {
        let mut addr = [0u8; 32];
        let n = signer.len().min(32);
        addr[..n].copy_from_slice(&signer[..n]);
        let (sig, _) = merklesig::Signature::from_msgpack(&sigbuf).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                sigbuf.len(),
                rusqlite::types::Type::Blob,
                Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
            )
        })?;
        Ok(PendingSig {
            signer: Address(addr),
            sig,
            from_this_node,
        })
    }

    /// Pending sigs up to (and including) `threshold`, plus any sigs
    /// exactly at `max_round` (which may be higher than `threshold`) —
    /// grouped by round. Matches go's `getPendingSigs` (`db.go:119`).
    pub fn get_pending_sigs(
        conn: &Connection,
        threshold: u64,
        max_round: u64,
        only_from_this_node: bool,
    ) -> rusqlite::Result<BTreeMap<u64, Vec<PendingSig>>> {
        let mut query = String::from(
            "SELECT sprnd, signer, sig, from_this_node FROM sigs WHERE (sprnd <= ?1 OR sprnd = ?2)",
        );
        if only_from_this_node {
            query.push_str(" AND from_this_node = 1");
        }
        let mut stmt = conn.prepare(&query)?;
        let rows = stmt.query_map(params![threshold as i64, max_round as i64], |row| {
            let rnd = row.get::<_, i64>(0)? as u64;
            let signer: Vec<u8> = row.get(1)?;
            let sigbuf: Vec<u8> = row.get(2)?;
            let from_this_node: bool = row.get(3)?;
            Ok((rnd, signer, sigbuf, from_this_node))
        })?;

        let mut out: BTreeMap<u64, Vec<PendingSig>> = BTreeMap::new();
        for row in rows {
            let (rnd, signer, sigbuf, from_this_node) = row?;
            let psig = decode_row(signer, sigbuf, from_this_node)?;
            out.entry(rnd).or_default().push(psig);
        }
        Ok(out)
    }

    /// Pending sigs for exactly one round. Matches go's
    /// `getPendingSigsForRound` (`db.go:134`).
    pub fn get_pending_sigs_for_round(
        conn: &Connection,
        round: u64,
    ) -> rusqlite::Result<Vec<PendingSig>> {
        let mut stmt =
            conn.prepare("SELECT signer, sig, from_this_node FROM sigs WHERE sprnd = ?1")?;
        let rows = stmt.query_map(params![round as i64], |row| {
            let signer: Vec<u8> = row.get(0)?;
            let sigbuf: Vec<u8> = row.get(1)?;
            let from_this_node: bool = row.get(2)?;
            Ok((signer, sigbuf, from_this_node))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (signer, sigbuf, from_this_node) = row?;
            out.push(decode_row(signer, sigbuf, from_this_node)?);
        }
        Ok(out)
    }

    /// Distinct rounds with pending sigs, up to `threshold` (plus
    /// `max_round`). Matches go's `getSignatureRounds` (`db.go:250`).
    pub fn get_signature_rounds(
        conn: &Connection,
        threshold: u64,
        max_round: u64,
    ) -> rusqlite::Result<Vec<u64>> {
        let mut stmt =
            conn.prepare("SELECT DISTINCT sprnd FROM sigs WHERE (sprnd <= ?1 OR sprnd = ?2)")?;
        let rows = stmt.query_map(params![threshold as i64, max_round as i64], |row| {
            row.get::<_, i64>(0).map(|v| v as u64)
        })?;
        rows.collect()
    }

    /// Whether a signature already exists for `(round, account)` — a thin,
    /// `Option`-returning convenience some callers prefer over
    /// [`sig_exists_in_db`]'s bool. Not present in go (go always uses the
    /// bool form) — provided for ergonomics only.
    #[allow(dead_code)]
    fn signer_of(
        conn: &Connection,
        round: u64,
        account: Address,
    ) -> rusqlite::Result<Option<Address>> {
        conn.query_row(
            "SELECT signer FROM sigs WHERE sprnd = ?1 AND signer = ?2",
            params![round as i64, account.0.as_slice()],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()
        .map(|opt| {
            opt.map(|bytes| {
                let mut addr = [0u8; 32];
                let n = bytes.len().min(32);
                addr[..n].copy_from_slice(&bytes[..n]);
                Address(addr)
            })
        })
    }
}

// ── Autonomous daemon runtime (issue #814's live-daemon-wiring scope) ──
//
// The pieces above (round eligibility, per-account signing, [`SigCollector`],
// the `db` persistence module) are the algorithmic core PR #898 landed.
// What follows wraps them into the per-round orchestration a live
// `bin/algod-rust` background service needs: lazily building/caching a
// [`SigCollector`] per state-proof round from the ledger's persisted
// voters snapshot ([`crate::voters_tracker::voters_participants_and_tree`]/
// [`crate::voters_tracker::voters_addr_to_pos`], issue #912 extended by
// #814 to carry addresses), gathering signatures into it (mirroring go's
// `Worker.handleSig`, `builder.go:343`), and building the final
// `StateProof` once ready (mirroring `tryBroadcast`, `builder.go:641`).
//
// Provers are persisted like go's (issue #2687): a prover created from the
// ledger is written to the `provers` table (go's `loadOrCreateProver` and
// `OnPrepareVoterCommit`, [`StateProofRuntime::on_prepare_voter_commit`]), a
// prover that is not in memory is read back from it before the ledger is
// asked ([`StateProofRuntime::init_provers`], `handle_sig`), and at most go's
// `proversCacheLength` provers stay in memory
// ([`StateProofRuntime::trim_provers_cache`]).
//
// Deliberately simplified relative to go's `Worker`:
// - [`StateProofRuntime::try_build`] always targets the *final*,
//   full-`ProvenWeight` proof rather than go's `AcceptableStateProofWeight`
//   incremental schedule (`stateproof/verify/stateproof.go`), which lets a
//   real node accept smaller (cheaper-to-verify) proofs early in a round's
//   signing window and only fall back to the full threshold once enough
//   time has passed. Skipping that schedule is strictly safe (a proof this
//   runtime submits always meets the *full* proven-weight bar, a strict
//   superset of what any smaller acceptable-weight proof would need) --
//   just potentially slower to produce the very first proof of a round.

use crate::apply_stateproof::state_proof_message_hash;
use crate::stateproof_message::generate_state_proof_message;
use crate::voters_tracker::{voters_addr_to_pos, voters_participants_and_tree};

/// `a*b/d`, matching go's `basics.Muldiv` usage for `provenWeight = total *
/// WeightThreshold / (1<<32)`. Returns `None` on overflow.
fn muldiv_u64_u32(a: u64, b: u32, d: u64) -> Option<u64> {
    let product = (a as u128) * (b as u128);
    u64::try_from(product / (d as u128)).ok()
}

/// One state-proof round's in-memory prover state, go's `spProver`
/// (`builder.go:43-53`): the prover and `AddrToPos` (the [`SigCollector`]),
/// the voters header and the message it signs.
pub struct ProverEntry {
    pub collector: SigCollector,
    pub message: StateProofMessage,
    pub voters_hdr: algo_types::BlockHeader,
}

/// The `spProver` go's `persistProver` would write for `entry` (issue #2687).
pub fn sp_prover_of(entry: &ProverEntry) -> algo_types::sp_prover::SpProver {
    use algo_types::sp_prover::{MerkleArrayTree, ProverPersistedFields, SpProver};
    let p = &entry.collector.prover;
    let tree = &p.part_tree;
    SpProver {
        prover: Some(ProverPersistedFields {
            data: p.data,
            round: p.round,
            participants: p
                .participants
                .iter()
                .map(|part| algo_types::Participant {
                    pk: Some(algo_types::MerkleSignatureVerifier {
                        commitment: part.pk.commitment,
                        key_lifetime: part.pk.key_lifetime,
                    }),
                    weight: part.weight,
                })
                .collect(),
            parttree: Some(MerkleArrayTree {
                levels: tree
                    .levels
                    .iter()
                    .map(|layer| {
                        Some(
                            layer
                                .iter()
                                .map(|d| Some(ByteBuf::from(d.clone())))
                                .collect(),
                        )
                    })
                    .collect(),
                num_of_elements: tree.num_of_elements,
                hash: algo_types::HashFactory {
                    hash_type: tree.hash.hash_type as u16,
                },
                is_vector_commitment: tree.is_vector_commitment,
            }),
            ln_proven_weight: p.ln_proven_weight,
            proven_weight: p.proven_weight,
            strength_target: p.strength_target,
        }),
        addr_to_pos: entry.collector.addr_to_pos.clone(),
        voters_hdr: entry.voters_hdr.clone(),
        message: entry.message.clone(),
    }
}

/// The runtime prover of a stored `spProver` (go's `getProver` result after
/// `AllocSigs`): no signature yet. An error when it has no prover (go: a
/// corrupted row) or a hash type algod-rust's Merkle code does not know.
pub fn prover_entry_of(sp: algo_types::sp_prover::SpProver) -> Result<ProverEntry, String> {
    let persisted = sp
        .prover
        .ok_or_else(|| "the stored spProver has no prover".to_string())?;
    let tree = persisted.parttree.unwrap_or_default();
    let hash = merklearray::HashType::from_u16(tree.hash.hash_type)
        .map(merklearray::HashFactory::new)
        .ok_or_else(|| format!("unknown hash type {}", tree.hash.hash_type))?;
    let part_tree = merklearray::Tree {
        levels: tree
            .levels
            .into_iter()
            .map(|layer| {
                layer
                    .unwrap_or_default()
                    .into_iter()
                    .map(|d| d.map(|b| b.into_vec()).unwrap_or_default())
                    .collect()
            })
            .collect(),
        num_of_elements: tree.num_of_elements,
        hash,
        is_vector_commitment: tree.is_vector_commitment,
    };
    let participants = persisted
        .participants
        .into_iter()
        .map(|part| {
            let pk = part.pk.unwrap_or_default();
            crypto_sp::Participant {
                pk: merklesig::Verifier {
                    commitment: pk.commitment,
                    key_lifetime: pk.key_lifetime,
                },
                weight: part.weight,
            }
        })
        .collect();
    let prover = Prover::from_persisted_fields(
        persisted.data,
        persisted.round,
        participants,
        part_tree,
        persisted.ln_proven_weight,
        persisted.proven_weight,
        persisted.strength_target,
    );
    Ok(ProverEntry {
        collector: SigCollector::new(prover, sp.addr_to_pos),
        message: sp.message,
        voters_hdr: sp.voters_hdr,
    })
}

/// Build a fresh [`ProverEntry`] for `round`, mirroring go's `createProver`
/// (`builder.go:181`): resolve the voters round/lookback, retrieve the
/// persisted participant array + address map for it, resolve the proven
/// weight from the voters header's online total weight, build the message,
/// and construct the [`Prover`]/[`SigCollector`] pair.
fn create_prover_entry<L: LedgerStore>(store: &L, round: u64) -> Result<ProverEntry, AlgoError> {
    let hdr = store.get_block_header(round)?.ok_or_else(|| {
        ledger_err(format!(
            "create_prover_entry: no block header for round {round}"
        ))
    })?;
    let params = consensus_params_for_version(&hdr.current_protocol).ok_or_else(|| {
        ledger_err(format!(
            "create_prover_entry: unknown consensus protocol '{}'",
            hdr.current_protocol
        ))
    })?;
    if params.state_proof_interval == 0 {
        return Err(ledger_err(
            "create_prover_entry: state proofs are not enabled for this protocol",
        ));
    }

    let voters_round = round.saturating_sub(params.state_proof_interval);
    let lookback = voters_round.saturating_sub(params.state_proof_voters_lookback);

    let (participants, tree) = voters_participants_and_tree(store, lookback)?.ok_or_else(|| {
        ledger_err(format!(
            "create_prover_entry: no voters snapshot recorded for lookback round {lookback} \
             (round {round}'s state proof cannot be built yet)"
        ))
    })?;
    let addr_to_pos = voters_addr_to_pos(store, lookback)?.ok_or_else(|| {
        ledger_err(format!(
            "create_prover_entry: no address map recorded for lookback round {lookback}"
        ))
    })?;

    let voters_hdr = store.get_block_header(voters_round)?.ok_or_else(|| {
        ledger_err(format!(
            "create_prover_entry: no block header for voters round {voters_round}"
        ))
    })?;
    // go `verify.GetProvenWeight` and `createProver` read the weight threshold
    // and the strength target from the voters header's protocol
    // (`builder.go:211-225`); the strength target is persisted (`str`).
    let voters_params = consensus_params_for_version(&voters_hdr.current_protocol)
        .filter(|p| p.state_proof_interval != 0)
        .ok_or_else(|| {
            ledger_err(format!(
                "create_prover_entry: state proofs are not enabled for the voters header's protocol '{}'",
                voters_hdr.current_protocol
            ))
        })?;
    let online_total_weight =
        crate::block_header::state_proof_online_total_weight(&voters_hdr.state_proof_tracking);
    let proven_weight = muldiv_u64_u32(
        online_total_weight,
        voters_params.state_proof_weight_threshold,
        1u64 << 32,
    )
    .ok_or_else(|| ledger_err("create_prover_entry: overflow computing provenWeight"))?;

    let message = generate_state_proof_message(store, round)?;
    let msg_hash = state_proof_message_hash(&message);

    let prover = Prover::make_prover(
        msg_hash,
        round,
        proven_weight,
        participants,
        tree,
        voters_params.state_proof_strength_target,
    )
    .map_err(|e| ledger_err(format!("create_prover_entry: {e}")))?;

    Ok(ProverEntry {
        collector: SigCollector::new(prover, addr_to_pos),
        message,
        voters_hdr,
    })
}

/// A forwarding policy of go's `network.ForwardingPolicy` as
/// `Worker.handleSig` (`stateproof/builder.go:349-435`, v5.1.1) returns it.
/// [`StateProofRuntime::handle_sig`] returns `Ok(Broadcast)` or `Ok(Ignore)`
/// (go: the policy with a nil error); an error carries its own policy,
/// [`HandleSigError::forwarding_policy`] (go: the policy returned next to
/// the error), which is the only way to get `Disconnect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigOutcome {
    Broadcast,
    Ignore,
    Disconnect,
}

/// Errors from [`StateProofRuntime::handle_sig`].
#[derive(Debug, thiserror::Error)]
pub enum HandleSigError {
    #[error("ledger: {0}")]
    Ledger(#[from] AlgoError),
    #[error(transparent)]
    InsertSig(#[from] InsertSigError),
    /// Reading or writing the `sigs` table failed (go: the error
    /// `getPendingSigsForRound` / `addPendingSig` returns from
    /// `loadSignaturesIntoProver` / `handleSig`, answered with
    /// `network.Ignore`).
    #[error("sigs db: {0}")]
    Db(#[from] rusqlite::Error),
    /// go: `handleSig: StateProofInterval is 0 for round %d` (the latest
    /// round), answered with `Disconnect`.
    #[error("handleSig: StateProofInterval is 0 for round {0}")]
    IntervalZero(u64),
    /// go: `handleSig: round %d is not a multiple of SP interval %d`,
    /// answered with `Disconnect`.
    #[error("handleSig: round {round} is not a multiple of SP interval {interval}")]
    NotOnInterval { round: u64, interval: u64 },
    /// go: `handleSig: latest round is smaller than given round %d`,
    /// answered with `Ignore` (the sender may be ahead while this node
    /// recovers).
    #[error("handleSig: latest round is smaller than given round {0}")]
    RoundAfterLatest(u64),
}

impl HandleSigError {
    /// The policy go's `handleSig` returns with this error
    /// (`stateproof/builder.go:349-435`, v5.1.1): `Disconnect` for a
    /// signature round on no state-proof interval (interval 0, or not a
    /// multiple of it) and for `insertSig`'s `errAddressNotInVoters` /
    /// `errSignatureVerification`; `Ignore` for everything else (ledger or
    /// prover errors, a round above the latest, `errSigProofRejected`,
    /// `errFailedToAddSigAtPos`, a `sigs` table error).
    pub fn forwarding_policy(&self) -> SigOutcome {
        match self {
            HandleSigError::IntervalZero(_)
            | HandleSigError::NotOnInterval { .. }
            | HandleSigError::InsertSig(InsertSigError::AddressNotInVoters)
            | HandleSigError::InsertSig(InsertSigError::VerificationFailed(_)) => {
                SigOutcome::Disconnect
            }
            HandleSigError::Ledger(_)
            | HandleSigError::Db(_)
            | HandleSigError::RoundAfterLatest(_)
            | HandleSigError::InsertSig(_) => SigOutcome::Ignore,
        }
    }
}

/// Insert every signature the `sigs` table holds for the entry's round into
/// a freshly created prover entry, without re-verifying them. Matches go's
/// `Worker.loadSignaturesIntoProver` (`stateproof/builder.go:161-179`,
/// v5.1.1): a failed read is returned (the entry is then not used), a
/// signature that cannot be inserted is logged and skipped.
fn load_signatures_into_prover(
    conn: &rusqlite::Connection,
    round: u64,
    entry: &mut ProverEntry,
) -> rusqlite::Result<()> {
    let sigs = db::get_pending_sigs_for_round(conn, round)?;
    for psig in sigs {
        if let Err(e) = entry.collector.insert_sig(psig.signer, psig.sig, false) {
            tracing::warn!(round, signer = %psig.signer, error = %e, "stateproof: loadSignaturesIntoProver: insertSig");
        }
    }
    Ok(())
}

/// The rounds [`StateProofRuntime::init_provers`] builds provers for: every
/// round with a stored signature up to the online-provers threshold, plus the
/// latest state-proof round. Matches go's `Worker.getAllOnlineProverRounds`
/// (`stateproof/builder.go:256-280`): no rounds while state proofs are
/// disabled.
fn all_online_prover_rounds<L: LedgerStore>(
    store: &L,
    conn: &rusqlite::Connection,
    latest_round: u64,
) -> Result<Vec<u64>, HandleSigError> {
    let latest_hdr = store.get_block_header(latest_round)?.ok_or_else(|| {
        ledger_err(format!(
            "getAllOnlineProverRounds: no block header for round {latest_round}"
        ))
    })?;
    let interval = consensus_params_for_version(&latest_hdr.current_protocol)
        .map(|p| p.state_proof_interval)
        .unwrap_or(0);
    if interval == 0 {
        return Ok(Vec::new());
    }
    let latest_state_proof_round = latest_round - latest_round % interval;
    let threshold = online_provers_threshold(
        crate::block_header::state_proof_next_round(&latest_hdr.state_proof_tracking),
        interval,
    );
    Ok(db::get_signature_rounds(
        conn,
        threshold,
        latest_state_proof_round,
    )?)
}

/// go's `Worker.loadOrCreateProver` (`stateproof/builder.go:128-159`): the
/// round's prover from the `provers` table; failing that (no row: silently,
/// any other error: logged) it is created from the ledger and written to the
/// table, a write error only logged.
fn load_or_create_prover<L: LedgerStore>(
    store: &L,
    conn: &rusqlite::Connection,
    round: u64,
) -> Result<ProverEntry, HandleSigError> {
    match db::get_prover(conn, round) {
        Ok(sp) => match prover_entry_of(sp) {
            Ok(entry) => return Ok(entry),
            Err(e) => {
                tracing::error!(round, error = %e, "stateproof: loadOrCreateProver: error while fetching builder from DB");
            }
        },
        Err(db::GetProverError::NotFound { .. }) => {}
        Err(e) => {
            tracing::error!(round, error = %e, "stateproof: loadOrCreateProver: error while fetching builder from DB");
        }
    }

    let entry = create_prover_entry(store, round)?;
    if let Err(e) = db::persist_prover(conn, round, &sp_prover_of(&entry)) {
        tracing::error!(round, error = %e, "stateproof: loadOrCreateProver: failed to insert prover into database");
    }
    Ok(entry)
}

/// go's `Worker.loadOrCreateProverWithSignatures`
/// (`stateproof/builder.go:114-126`): [`load_or_create_prover`], then the
/// signatures the `sigs` table holds for the prover's round.
fn load_or_create_prover_with_signatures<L: LedgerStore>(
    store: &L,
    conn: &rusqlite::Connection,
    round: u64,
) -> Result<ProverEntry, HandleSigError> {
    let mut entry = load_or_create_prover(store, conn, round)?;
    let prover_round = entry.collector.prover.round;
    load_signatures_into_prover(conn, prover_round, &mut entry)?;
    Ok(entry)
}

/// Lazily-populated per-round prover cache plus submitted-round bookkeeping
/// for the autonomous signing/proving daemon. Pure/synchronous and
/// independent of any network/thread machinery, so it is unit-testable
/// directly -- mirrors go's `Worker.provers` map plus the "already built
/// and submitted" half of `tryBroadcast`'s loop-break behavior.
#[derive(Default)]
pub struct StateProofRuntime {
    provers: BTreeMap<u64, ProverEntry>,
    submitted: std::collections::BTreeSet<u64>,
}

impl StateProofRuntime {
    pub fn new() -> Self {
        Self::default()
    }

    /// Get (loading or creating it if needed, with the round's stored
    /// signatures loaded into it) the prover entry for `round`.
    fn ensure_prover<L: LedgerStore>(
        &mut self,
        store: &L,
        conn: &rusqlite::Connection,
        round: u64,
    ) -> Result<(), HandleSigError> {
        match self.provers.entry(round) {
            std::collections::btree_map::Entry::Occupied(_) => {}
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(load_or_create_prover_with_signatures(store, conn, round)?);
            }
        }
        Ok(())
    }

    /// Rebuild the prover cache from the `sigs` table at startup: one entry,
    /// with its stored signatures loaded, per round the table holds
    /// signatures for up to the online-provers threshold plus the latest
    /// state-proof round. Matches go's `Worker.initProvers` /
    /// `getAllOnlineProverRounds` (`stateproof/builder.go:233-280`, v5.1.1):
    /// a failed round lookup is logged and leaves the cache empty, a round
    /// whose prover cannot be built is logged and skipped.
    pub fn init_provers<L: LedgerStore>(
        &mut self,
        store: &L,
        conn: &rusqlite::Connection,
        latest_round: u64,
    ) {
        self.provers.clear();
        let rounds = match all_online_prover_rounds(store, conn, latest_round) {
            Ok(r) => r,
            Err(e) => {
                tracing::error!(error = %e, "stateproof: initProvers: failed to load rounds");
                return;
            }
        };
        for round in rounds {
            if self.provers.contains_key(&round) {
                tracing::warn!(round, "stateproof: initProvers: round already present");
                continue;
            }
            match load_or_create_prover_with_signatures(store, conn, round) {
                Ok(entry) => {
                    self.provers.insert(round, entry);
                }
                Err(e) => {
                    tracing::warn!(round, error = %e, "stateproof: initProvers: failed to load prover");
                }
            }
        }
    }

    /// The message a round's prover is signing over, if a prover has been
    /// built for it yet.
    pub fn message_for(&self, round: u64) -> Option<&StateProofMessage> {
        self.provers.get(&round).map(|e| &e.message)
    }

    pub fn has_prover(&self, round: u64) -> bool {
        self.provers.contains_key(&round)
    }

    pub fn signed_weight(&self, round: u64) -> Option<u64> {
        self.provers
            .get(&round)
            .map(|e| e.collector.prover.signed_weight())
    }

    pub fn is_submitted(&self, round: u64) -> bool {
        self.submitted.contains(&round)
    }

    pub fn mark_submitted(&mut self, round: u64) {
        self.submitted.insert(round);
    }

    /// Insert one signature into `sfa.round`'s prover, lazily creating the
    /// prover entry first if needed. Mirrors the insertion half of go's
    /// `Worker.handleSig` (`builder.go:343`): an already-present signature
    /// is a harmless [`SigOutcome::Ignore`], not an error.
    ///
    /// Before creating a *new* prover entry for a round this runtime isn't
    /// tracking yet, applies the same anti-spam/already-complete gating go's
    /// `handleSig` does (`builder.go:355-390`), using `latest_round` (the
    /// caller's already-fetched ledger tip -- mirroring go's
    /// `spw.ledger.Latest()`/`BlockHdr(latest)` call) to look up the current
    /// `StateProofNextRound` and consensus params:
    /// - a round the ledger has already produced a state proof for
    ///   (`sfa.round < state_proof_next_round`) is silently ignored -- go's
    ///   "already have a complete state proof in ledger" case;
    /// - a latest header that cannot be read is an error (go: `Ignore`);
    /// - state proofs disabled (interval 0, also for an unknown protocol, go's
    ///   zero `ConsensusParams`) or a round that isn't a multiple of the
    ///   interval is [`HandleSigError::IntervalZero`] /
    ///   [`HandleSigError::NotOnInterval`] (go: `Disconnect`);
    /// - a round beyond the ledger tip is [`HandleSigError::RoundAfterLatest`]
    ///   (go: `Ignore`, "avoiding an inspection in DB in case we haven't
    ///   reached the round");
    /// - and, only for `from_this_node == false` (go: `sender != nil`),
    ///   [`meets_broadcast_policy`] must pass -- this is the anti-spam gate
    ///   that keeps an externally-gossiped signature for a round far ahead
    ///   of the online-prover cache window (a stalled-chain spam scenario)
    ///   from forcing this node to eagerly build a brand-new prover entry
    ///   (fetch voters data, rebuild the vector-commitment tree) for every
    ///   distinct round a malicious peer cares to send.
    ///
    /// A signature for a round already tracked in `self.provers` (including
    /// one this node signed itself) always skips this gate and is inserted
    /// directly, matching go's `if ok { ... }` fast path in `handleSig`.
    ///
    /// A newly created prover entry is first filled with the signatures
    /// `conn`'s `sigs` table holds for the round (go's
    /// `loadSignaturesIntoProver`), so a relayed copy of a stored signature
    /// is [`SigOutcome::Ignore`] and never rewrites its row. A signature the
    /// prover accepts is written to `conn` (`from_this_node` as given) before
    /// [`SigOutcome::Broadcast`] is returned, as go's `handleSig` does with
    /// `addPendingSig`.
    pub fn handle_sig<L: LedgerStore>(
        &mut self,
        store: &L,
        conn: &rusqlite::Connection,
        sfa: &SigFromAddr,
        latest_round: u64,
        from_this_node: bool,
    ) -> Result<SigOutcome, HandleSigError> {
        if !self.provers.contains_key(&sfa.round) {
            // go handleSig (builder.go:358-408), in go's order.
            let latest_hdr = store.get_block_header(latest_round)?.ok_or_else(|| {
                ledger_err(format!(
                    "handleSig: no block header for round {latest_round}"
                ))
            })?;
            let state_proof_next_round =
                crate::block_header::state_proof_next_round(&latest_hdr.state_proof_tracking);
            if sfa.round < state_proof_next_round {
                // Already have a complete state proof in the ledger for
                // this round -- nothing to gather.
                return Ok(SigOutcome::Ignore);
            }
            // An unknown protocol is go's zero `ConsensusParams`: interval 0.
            let interval = consensus_params_for_version(&latest_hdr.current_protocol)
                .map(|p| p.state_proof_interval)
                .unwrap_or(0);
            if interval == 0 {
                return Err(HandleSigError::IntervalZero(latest_round));
            }
            if !sfa.round.is_multiple_of(interval) {
                return Err(HandleSigError::NotOnInterval {
                    round: sfa.round,
                    interval,
                });
            }
            if sfa.round > latest_round {
                return Err(HandleSigError::RoundAfterLatest(sfa.round));
            }
            if !from_this_node
                && !meets_broadcast_policy(
                    sfa.round,
                    latest_round,
                    interval,
                    state_proof_next_round,
                )
            {
                return Ok(SigOutcome::Ignore);
            }
        }
        self.ensure_prover(store, conn, sfa.round)?;
        let entry = self
            .provers
            .get_mut(&sfa.round)
            .expect("ensure_prover just inserted this round's entry");
        match entry
            .collector
            .insert_sig(sfa.signer_address, sfa.sig.clone(), true)
        {
            Ok(()) => {}
            Err(InsertSigError::AlreadyPresent) => return Ok(SigOutcome::Ignore),
            Err(e) => return Err(HandleSigError::InsertSig(e)),
        }
        // go `handleSig` (builder.go:427-434): only a signature the prover
        // accepted is written, with `fromThisNode = sender == nil`.
        db::add_pending_sig(
            conn,
            sfa.round,
            &db::PendingSig {
                signer: sfa.signer_address,
                sig: sfa.sig.clone(),
                from_this_node,
            },
        )?;
        Ok(SigOutcome::Broadcast)
    }

    /// For every not-yet-submitted round (in ascending order) whose prover
    /// has gathered enough signed weight, build the `StateProof` and
    /// return it alongside the message it attests to -- the caller
    /// constructs and broadcasts the `StateProofTx`, then calls
    /// [`Self::mark_submitted`]. Mirrors go's `tryBroadcast`
    /// (`builder.go:641`): stops at the first round that isn't ready yet,
    /// since `StateProofNext` only ever advances sequentially -- a later
    /// round's proof can't be submitted before an earlier one is.
    pub fn try_build(&mut self) -> Vec<(u64, crypto_sp::StateProof, StateProofMessage)> {
        let mut out = Vec::new();
        let rounds: Vec<u64> = self.provers.keys().copied().collect();
        for round in rounds {
            if self.submitted.contains(&round) {
                continue;
            }
            let entry = self
                .provers
                .get_mut(&round)
                .expect("round from provers keys");
            if !entry.collector.prover.ready() {
                tracing::debug!(
                    round,
                    signed_weight = entry.collector.prover.signed_weight(),
                    proven_weight = entry.collector.prover.proven_weight,
                    "stateproof: try_build: round not ready yet, stopping ascending scan"
                );
                break;
            }
            match entry.collector.prover.create_proof() {
                Ok(proof) => out.push((round, proof, entry.message.clone())),
                Err(e) => {
                    tracing::warn!(
                        round,
                        error = %e,
                        signed_weight = entry.collector.prover.signed_weight(),
                        proven_weight = entry.collector.prover.proven_weight,
                        "stateproof: try_build: create_proof failed, stopping ascending scan"
                    );
                    break;
                }
            }
        }
        out
    }

    /// The rounds of the provers held in memory, ascending.
    pub fn prover_rounds(&self) -> Vec<u64> {
        self.provers.keys().copied().collect()
    }

    /// The `spProver` of the in-memory prover of `round`.
    pub fn sp_prover(&self, round: u64) -> Option<algo_types::sp_prover::SpProver> {
        self.provers.get(&round).map(sp_prover_of)
    }

    /// go's `trimProversCache` (`stateproof/builder.go:622-645`): keep in
    /// memory only the provers from `state_proof_next_round` up to the
    /// online-provers threshold, plus the latest one; the others stay on disk
    /// and are read back when needed. The submitted-round markers below
    /// `state_proof_next_round` go too.
    pub fn trim_provers_cache(&mut self, interval: u64, state_proof_next_round: u64) {
        let max_prover_round = self.provers.keys().next_back().copied().unwrap_or(0);
        let threshold = online_provers_threshold(state_proof_next_round, interval);
        self.provers.retain(|&r, _| {
            !(r < state_proof_next_round || (threshold < r && r < max_prover_round))
        });
        self.submitted.retain(|&r| r >= state_proof_next_round);
    }

    /// go's `Worker.OnPrepareVoterCommit` (`stateproof/builder.go:55-112`):
    /// for every state-proof round in `(old_base, new_base]` without a
    /// `provers` row, create the prover from the ledger and write it. A
    /// round whose prover cannot be created is logged and skipped. go runs
    /// this from the voters tracker's commit (before old voters are
    /// dropped); algod-rust's service loop runs it for the rounds the ledger
    /// gained since its last pass.
    pub fn on_prepare_voter_commit<L: LedgerStore>(
        store: &L,
        conn: &rusqlite::Connection,
        old_base: u64,
        new_base: u64,
    ) {
        for round in old_base.saturating_add(1)..=new_base {
            let hdr = match store.get_block_header(round) {
                Ok(Some(h)) => h,
                Ok(None) => {
                    tracing::error!(
                        round,
                        "stateproof: OnPrepareVoterCommit: could not fetch round header"
                    );
                    continue;
                }
                Err(e) => {
                    tracing::error!(round, error = %e, "stateproof: OnPrepareVoterCommit: could not fetch round header");
                    continue;
                }
            };
            let interval = consensus_params_for_version(&hdr.current_protocol)
                .map(|p| p.state_proof_interval)
                .unwrap_or(0);
            if interval == 0 || !round.is_multiple_of(interval) {
                continue;
            }
            match db::prover_exist_in_db(conn, round) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => {
                    tracing::warn!(round, error = %e, "stateproof: OnPrepareVoterCommit: could not check prover existence, assuming it doesn't exist");
                }
            }
            let entry = match create_prover_entry(store, round) {
                Ok(e) => e,
                Err(e) => {
                    tracing::warn!(round, error = %e, "stateproof: OnPrepareVoterCommit: could not create prover");
                    continue;
                }
            };
            if let Err(e) = db::persist_prover(conn, round, &sp_prover_of(&entry)) {
                tracing::error!(round, error = %e, "stateproof: OnPrepareVoterCommit: could not persist prover");
            }
        }
    }
}

// ── Wire conversion: crypto StateProof -> StateProofBody (issue #814) ──
//
// The inverse of `apply_stateproof.rs`'s private `convert_state_proof`
// (wire -> crypto, used to verify an already-built proof). This direction
// is needed once, here, to embed a freshly-*built* proof into the
// `StateProofTx` this daemon submits.
//
// Every substructure is wrapped in `Some(..)` unconditionally rather than
// hand-replicating go's per-field omitempty detection: `algo_codec`'s
// `canonical_encode_state_proof_body`/`canonical_encode_merkle_proof`/etc.
// already omit a zero-valued field (or an entirely empty nested map, via
// `CanonicalMap::add_map`'s empty-map check) regardless of whether the
// intermediate Rust value was wrapped in `Some` or left as `None` -- so a
// `Some(zero-value)` here still round-trips to the same canonical bytes a
// hand-tuned `None` would have produced.

fn wire_hash_factory(hf: &merklearray::HashFactory) -> Option<algo_types::HashFactory> {
    Some(algo_types::HashFactory {
        hash_type: hf.hash_type as u16,
    })
}

fn wire_merkle_proof(p: &merklearray::Proof) -> Option<algo_types::MerkleProof> {
    let path = if p.path.is_empty() {
        None
    } else {
        Some(
            p.path
                .iter()
                .map(|d| {
                    if d.is_empty() {
                        None
                    } else {
                        Some(ByteBuf::from(d.clone()))
                    }
                })
                .collect(),
        )
    };
    Some(algo_types::MerkleProof {
        path,
        hash_factory: wire_hash_factory(&p.hash_factory),
        tree_depth: p.tree_depth,
    })
}

fn wire_falcon_verifier(fv: &merklesig::FalconVerifier) -> Option<algo_types::FalconVerifier> {
    Some(algo_types::FalconVerifier {
        public_key: ByteBuf::from(fv.k.to_vec()),
    })
}

fn wire_merkle_signature(sig: &merklesig::Signature) -> Option<algo_types::MerkleSignature> {
    Some(algo_types::MerkleSignature {
        signature: ByteBuf::from(sig.signature.clone()),
        vector_commitment_index: sig.vector_commitment_index,
        proof: wire_merkle_proof(&sig.proof.proof),
        verifying_key: wire_falcon_verifier(&sig.verifying_key),
    })
}

fn wire_sig_slot(slot: &crypto_sp::SigSlotCommit) -> Option<algo_types::SigSlotCommit> {
    Some(algo_types::SigSlotCommit {
        sig: wire_merkle_signature(&slot.sig),
        l: slot.l,
    })
}

fn wire_participant(p: &crypto_sp::Participant) -> Option<algo_types::Participant> {
    Some(algo_types::Participant {
        pk: Some(algo_types::MerkleSignatureVerifier {
            commitment: p.pk.commitment,
            key_lifetime: p.pk.key_lifetime,
        }),
        weight: p.weight,
    })
}

fn wire_reveal(r: &crypto_sp::Reveal) -> algo_types::Reveal {
    algo_types::Reveal {
        sig_slot: wire_sig_slot(&r.sig_slot),
        part: wire_participant(&r.part),
    }
}

/// Convert a freshly-built `crypto_sp::StateProof` into the wire
/// `StateProofBody` a `StateProofTx` embeds.
pub fn state_proof_body_from_crypto(sp: &crypto_sp::StateProof) -> StateProofBody {
    let reveals = if sp.reveals.is_empty() {
        None
    } else {
        Some(
            sp.reveals
                .iter()
                .map(|(pos, r)| (*pos, wire_reveal(r)))
                .collect(),
        )
    };
    let positions_to_reveal = if sp.positions_to_reveal.is_empty() {
        None
    } else {
        Some(sp.positions_to_reveal.clone())
    };
    StateProofBody {
        sig_commit: ByteBuf::from(sp.sig_commit.clone()),
        signed_weight: sp.signed_weight,
        sig_proofs: wire_merkle_proof(&sp.sig_proofs),
        part_proofs: wire_merkle_proof(&sp.part_proofs),
        merkle_signature_salt_version: sp.merkle_signature_salt_version,
        reveals,
        positions_to_reveal,
    }
}

/// Build the (unsigned -- `STATE_PROOF_SENDER` needs no signature)
/// `StateProofTx` `SignedTransaction` for a just-built proof, ready for
/// `LocalTxBroadcaster::submit_group`.
///
/// Matches go's `Worker.tryBroadcast` transaction construction
/// (`builder.go:676-684`): `FirstValid` is the *current* ledger tip at
/// submission time (not the state-proof round itself), `LastValid =
/// FirstValid + MaxTxnLife`, zero fee (the sender's zero-signature-category
/// bypass exempts it from the fee floor -- see `algo_pool::fee`), and no
/// `lsig`/`sig`/`msig` at all (go's `stxn.Txn` has no signature fields set
/// either -- `verify/txn.go:344`'s zero-signature-category check is what
/// allows this).
pub fn build_state_proof_transaction(
    latest_round: u64,
    max_txn_life: u64,
    genesis_hash: [u8; 32],
    proof: &crypto_sp::StateProof,
    message: &StateProofMessage,
) -> algo_types::SignedTransaction {
    let txn = algo_types::Transaction {
        txn_type: algo_types::TxnType::Stpf,
        sender: Address::STATE_PROOF_SENDER,
        fee: 0,
        first_valid: algo_types::Round(latest_round),
        last_valid: algo_types::Round(latest_round + max_txn_life),
        genesis_hash,
        state_proof_type: 0,
        state_proof: Some(state_proof_body_from_crypto(proof)),
        state_proof_message: Some(message.clone()),
        ..algo_types::Transaction::default()
    };
    algo_types::SignedTransaction {
        txn,
        ..algo_types::SignedTransaction::default()
    }
}

// ── Key pruning (stateproof/builder.go's deleteStaleKeys) ────────────────

/// If a state-proof key holder is still active at `needed_round`, returns
/// the round *before which* that holder's state-proof keys are now safe to
/// delete; returns `None` when nothing should be pruned (yet).
///
/// `needed_round` must be the ledger's own confirmed `StateProofNextRound`
/// tracking value read from an **already-committed** block header --
/// i.e. the round of a state proof that has actually landed on-chain, never
/// a round that has merely been built/broadcast but not yet applied. This
/// mirrors go's `Worker.deleteProverData`/`deleteStaleKeys`
/// (`stateproof/builder.go:462-464,578-591`), which is likewise only ever
/// invoked with the just-committed block's `StateProofTracking[...]
/// .StateProofNextRound` -- see `OnBlockCommitted`'s caller in
/// `builder.go`. Pruning against a merely-broadcast round would risk
/// discarding a key that's still needed if the proof never actually lands
/// (a fork, a missed round); `needed_round == 0` (state proofs not yet
/// enabled / no proof ever confirmed) and a holder whose validity interval
/// doesn't cover `needed_round` (`Participation.OverlapsInterval`,
/// `participation.go:127`) both correctly yield `None` here, matching go.
///
/// The returned round is `firstRoundInKeyLifetime(needed_round,
/// key_lifetime)` (`merklesignature.Verifier.FirstRoundInKeyLifetime`,
/// via `GetStateProofSecretsForRound` + `Signer.FirstRoundInKeyLifetime`
/// in `data/account/participationRegistry.go:786` /
/// `stateproof/builder.go:581`) -- the start of the key-lifetime bucket
/// that covers `needed_round`, so a key still reachable from a *future*
/// eligible signing round within the same bucket (relevant whenever
/// `key_lifetime > StateProofInterval`, see
/// `TestKeysRemoveOnlyAfterStateProofAcceptedSmallIntervals`) is never
/// deleted, only the buckets strictly before it.
pub fn state_proof_keys_prune_round(
    verifier: &merklesig::Verifier,
    first_valid: algo_types::Round,
    last_valid: algo_types::Round,
    needed_round: u64,
) -> Option<u64> {
    if needed_round == 0 || verifier.key_lifetime == 0 {
        return None;
    }
    if needed_round < first_valid.0 || needed_round > last_valid.0 {
        return None;
    }
    Some(merklesig::first_round_in_key_lifetime(
        needed_round,
        verifier.key_lifetime,
    ))
}

/// Prune every participant's used-and-now-safe-to-discard state-proof keys
/// from `part_store`, gated on `needed_round` (the ledger's confirmed
/// `StateProofNextRound`, see [`state_proof_keys_prune_round`]).
///
/// Mirrors go's `Worker.deleteProverData` calling `deleteStaleKeys` for
/// every locally-held key (`stateproof/builder.go:546-591`). Returns the
/// total number of key rows successfully deleted across all participants.
/// A failure pruning one participant's keys is logged and skipped rather
/// than aborting the whole pass -- matches go's `deleteStaleKeys`, which
/// warns (`spw.log.Warnf`) and continues past a single participant's error.
pub fn prune_confirmed_state_proof_keys(
    part_store: &crate::participation::ParticipationStore,
    needed_round: u64,
) -> Result<usize, rusqlite::Error> {
    if needed_round == 0 {
        return Ok(0);
    }
    let records = part_store.get_all()?;
    let mut total = 0;
    for record in &records {
        let Some(verifier) = record.state_proof_verifier.as_ref() else {
            continue;
        };
        if let Some(prune_round) = state_proof_keys_prune_round(
            verifier,
            record.first_valid,
            record.last_valid,
            needed_round,
        ) {
            match part_store.delete_state_proof_keys_before(
                &record.participation_id,
                algo_types::Round(prune_round),
            ) {
                Ok(n) => total += n,
                Err(e) => {
                    tracing::warn!(
                        participation_id = ?record.participation_id,
                        round = prune_round,
                        error = %e,
                        "stateproof: failed to prune state-proof keys for participant"
                    );
                }
            }
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use algo_consensus_crypto::merklearray;
    use algo_consensus_crypto::stateproof::{self, Participant, StateProofError};
    use rusqlite::Connection;

    // ── Round eligibility ────────────────────────────────────────────

    #[test]
    fn next_state_proof_round_starts_after_latest_when_disabled() {
        assert_eq!(next_state_proof_round(0, 100), 101);
    }

    #[test]
    fn next_state_proof_round_resumes_from_tracker() {
        assert_eq!(next_state_proof_round(512, 900), 512);
    }

    #[test]
    fn is_eligible_signing_round_requires_interval_multiple() {
        assert!(is_eligible_signing_round(256, 256));
        assert!(is_eligible_signing_round(512, 256));
        assert!(!is_eligible_signing_round(300, 256));
        assert!(!is_eligible_signing_round(256, 0), "disabled");
        // go's signStateProof has no round-0 special case: 0 % interval == 0
        // passes the modulo gate like any other multiple (in practice
        // nextStateProofRound never actually offers round 0 as a candidate,
        // since it starts from `latest + 1` at minimum -- see
        // next_state_proof_round -- but the gate itself doesn't exclude it).
        assert!(is_eligible_signing_round(0, 256));
    }

    #[test]
    fn online_provers_threshold_matches_go_formula() {
        // proversCacheLength=5: threshold = next + 3*interval.
        assert_eq!(online_provers_threshold(1024, 256), 1024 + 3 * 256);
        assert_eq!(online_provers_threshold(0, 256), 3 * 256);
    }

    #[test]
    fn meets_broadcast_policy_accepts_within_threshold_or_at_latest() {
        let interval = 256u64;
        let next = 1024u64;
        // Within threshold (1024 + 3*256 = 1792): accepted regardless of
        // latest round.
        assert!(meets_broadcast_policy(1792, 5000, interval, next));
        assert!(meets_broadcast_policy(256, 5000, interval, next));
        // Beyond threshold but exactly the current latest state-proof
        // round: still accepted (stalled-chain recovery path).
        let latest = 5000u64;
        let latest_sp_round = latest - (latest % interval);
        assert!(meets_broadcast_policy(
            latest_sp_round,
            latest,
            interval,
            next
        ));
        // Beyond threshold and not the latest state-proof round: rejected.
        assert!(!meets_broadcast_policy(2048, latest, interval, next));
        // Disabled: always rejected.
        assert!(!meets_broadcast_policy(256, latest, 0, next));
    }

    /// Build a minimal ledger with a single block header at `round`,
    /// carrying `state_proof_next_round` (the `"n"` field) and using
    /// `CONSENSUS_V41`'s state-proof interval -- just enough for
    /// [`StateProofRuntime::handle_sig`]'s anti-spam gate to run without
    /// needing a real voters snapshot (which is only fetched once the gate
    /// is passed and `ensure_prover`/`create_prover_entry` actually runs).
    fn store_with_header_at(round: u64, state_proof_next_round: u64) -> crate::state::LedgerState {
        let mut store = crate::state::LedgerState::new();
        let tracking = Some(rmpv::Value::Map(vec![(
            rmpv::Value::from(0u64),
            rmpv::Value::Map(vec![(
                rmpv::Value::from("n"),
                rmpv::Value::from(state_proof_next_round),
            )]),
        )]));
        let hdr = algo_types::BlockHeader {
            round: algo_types::Round(round),
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            state_proof_tracking: tracking,
            ..algo_types::BlockHeader::default()
        };
        let bytes = algo_codec::canonical_encode_block_header(&hdr);
        store
            .put_block(round, &hdr.current_protocol, &bytes, &[])
            .unwrap();
        store
    }

    fn dummy_sfa(round: u64) -> SigFromAddr {
        SigFromAddr {
            signer_address: Address([7u8; 32]),
            round,
            sig: merklesig::Signature::default(),
        }
    }

    #[test]
    fn handle_sig_ignores_a_round_the_ledger_already_has_a_complete_proof_for() {
        // state_proof_next_round (2048) is already past sfa.round (1024):
        // the ledger has moved on, so a lingering/replayed signature for
        // 1024 is silently dropped without ever touching create_prover_entry
        // (which would otherwise fail since no voters snapshot exists).
        let store = store_with_header_at(5000, 2048);
        let mut runtime = StateProofRuntime::new();
        let outcome = runtime
            .handle_sig(&store, &fresh_db(), &dummy_sfa(1024), 5000, false)
            .unwrap();
        assert_eq!(outcome, SigOutcome::Ignore);
        assert!(!runtime.has_prover(1024));
    }

    #[test]
    fn handle_sig_ignores_an_externally_sourced_signature_beyond_the_broadcast_policy() {
        // interval=256 (CONSENSUS_V41), state_proof_next_round=1024, so the
        // online-prover threshold is 1024 + 3*256 = 1792. `latest_round` is
        // itself an exact multiple of 256 (5120), so the current latest
        // state-proof round is 5120. A signature for round 2048 -- beyond
        // the threshold, not the latest state-proof round, but still at or
        // below `latest_round` (so it doesn't also trip the separate
        // "round is beyond the ledger tip" check) -- from a peer must be
        // ignored: the anti-spam gate this test closes, rather than eagerly
        // building a brand-new prover entry for a stale, far-behind round a
        // malicious peer cares to spam.
        let latest_round = 5120u64;
        let store = store_with_header_at(latest_round, 1024);
        let mut runtime = StateProofRuntime::new();
        let outcome = runtime
            .handle_sig(&store, &fresh_db(), &dummy_sfa(2048), latest_round, false)
            .unwrap();
        assert_eq!(outcome, SigOutcome::Ignore);
        assert!(
            !runtime.has_prover(2048),
            "a spam round from a peer must never create a prover entry"
        );
    }

    #[test]
    fn handle_sig_does_not_apply_the_broadcast_policy_to_this_nodes_own_signature() {
        // Same out-of-window round as above, but from_this_node=true (go:
        // sender == nil) -- the anti-spam gate is skipped and the runtime
        // proceeds to actually try building the prover entry, which fails
        // here only because round 2048 has no block header of its own in
        // this minimal store (a ledger-data error, not the anti-spam
        // Ignore).
        let latest_round = 5120u64;
        let store = store_with_header_at(latest_round, 1024);
        let mut runtime = StateProofRuntime::new();
        let result = runtime.handle_sig(&store, &fresh_db(), &dummy_sfa(2048), latest_round, true);
        assert!(
            result.is_err(),
            "own signature bypasses the spam gate and reaches create_prover_entry, \
             which fails here for lack of a round-2048 block header -- not Ok(Ignore)"
        );
    }

    // ── handle_sig: go's `Worker.handleSig` entrypoint (builder.go:343) ──
    //
    // The tests above already pin `handle_sig`'s anti-spam gate (already-
    // complete round, broadcast-policy window) and `SigCollector::insert_sig`
    // already pins the underlying wrong-signature/unknown-address/duplicate
    // rejections at the collector layer. These tests exercise the same
    // rejections one layer up, through `handle_sig` itself -- the direct
    // Rust equivalent of go's `handleSig` daemon entrypoint that go's
    // `TestWorkerHandleSigWrongSignature`/`TestWorkerHandleSigAddrsNotInTopN`/
    // `TestWorkerHandleSigAlreadyIn`/`TestWorkerHandleSigIntervalZero`/
    // `TestWorkerHandleSigNotOnInterval` (`stateproof/worker_test.go`) each
    // call, proving the anti-spam gate and the collector rejection are wired
    // together correctly, not just correct in isolation.

    /// A minimal ledger with one real online voter (`ADDR`) registered for
    /// `STATE_PROOF_ROUND`'s voters snapshot -- enough for `handle_sig` to
    /// pass its anti-spam gate and successfully build a real prover entry
    /// via `create_prover_entry`, so signature-insertion rejections can be
    /// exercised through the full `handle_sig` call path (not just
    /// `SigCollector::insert_sig` directly).
    fn store_with_one_voter() -> (crate::state::LedgerState, Address, merklesig::Secrets, u64) {
        let params = consensus_params_for_version(algo_types::consensus::CONSENSUS_V41).unwrap();
        let mut store = crate::state::LedgerState::new();

        const SNAPSHOT_ROUND: u64 = 240;
        const VOTERS_ROUND: u64 = 256;
        const STATE_PROOF_ROUND: u64 = 512;

        let secrets =
            merklesig::Secrets::new(STATE_PROOF_ROUND, STATE_PROOF_ROUND, 1).expect("mss keygen");
        let commitment = secrets.get_verifier().commitment;
        let addr = Address([1u8; 32]);
        store.set_account(
            &addr,
            algo_types::AccountData {
                micro_algos: 5_000_000,
                status: algo_types::AccountStatus::Online,
                vote_first_valid: 0,
                vote_last_valid: STATE_PROOF_ROUND + 1000,
                state_proof_id: Some(commitment),
                ..Default::default()
            },
        );
        crate::voters_tracker::record_voters_snapshot(&mut store, SNAPSHOT_ROUND, 0, &params)
            .unwrap();
        let (root, total_weight) = store.get_voters_snapshot(SNAPSHOT_ROUND).unwrap().unwrap();

        let put_header =
            |store: &mut crate::state::LedgerState, round: u64, tracking: Option<rmpv::Value>| {
                let hdr = algo_types::BlockHeader {
                    round: algo_types::Round(round),
                    current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
                    genesis_hash: [0xABu8; 32],
                    txn256: [(round % 256) as u8; 32],
                    state_proof_tracking: tracking,
                    ..algo_types::BlockHeader::default()
                };
                let bytes = algo_codec::canonical_encode_block_header(&hdr);
                store
                    .put_block(round, &hdr.current_protocol, &bytes, &[])
                    .unwrap();
            };
        let tracking = |next_round: u64| {
            Some(rmpv::Value::Map(vec![(
                rmpv::Value::from(0u64),
                rmpv::Value::Map(vec![
                    (rmpv::Value::from("v"), rmpv::Value::Binary(root.to_vec())),
                    (rmpv::Value::from("t"), rmpv::Value::from(total_weight)),
                    (rmpv::Value::from("n"), rmpv::Value::from(next_round)),
                ]),
            )]))
        };
        put_header(&mut store, VOTERS_ROUND, tracking(0));
        for r in (VOTERS_ROUND + 1)..STATE_PROOF_ROUND {
            put_header(&mut store, r, None);
        }
        put_header(&mut store, STATE_PROOF_ROUND, tracking(0));

        (store, addr, secrets, STATE_PROOF_ROUND)
    }

    /// go's `TestWorkerHandleSigWrongSignature` (`stateproof/worker_test.go:1465`):
    /// a cryptographically invalid signature from an otherwise-legitimate
    /// voter must be rejected, not silently accepted or ignored.
    #[test]
    fn handle_sig_rejects_forged_signature_through_the_full_handler() {
        let (store, addr, secrets, round) = store_with_one_voter();
        let mut runtime = StateProofRuntime::new();
        let forged = SigFromAddr {
            signer_address: addr,
            round,
            // Signed over the wrong message -- the prover's real message
            // hash for this round is whatever `create_prover_entry` computed
            // from the ledger, not this arbitrary byte string.
            sig: secrets.get_signer(round).sign_bytes(&[0xAAu8; 32]).unwrap(),
        };
        let err = runtime
            .handle_sig(&store, &fresh_db(), &forged, round, false)
            .expect_err("forged signature must be rejected");
        assert!(matches!(
            err,
            HandleSigError::InsertSig(InsertSigError::VerificationFailed(_))
        ));
        assert_eq!(err.forwarding_policy(), SigOutcome::Disconnect);
    }

    /// go's `TestWorkerHandleSigAddrsNotInTopN` (`stateproof/worker_test.go:1483`):
    /// a signature from an address that isn't among the selected voters for
    /// this round must be rejected.
    #[test]
    fn handle_sig_rejects_address_not_in_voters_through_the_full_handler() {
        let (store, _addr, _secrets, round) = store_with_one_voter();
        let mut runtime = StateProofRuntime::new();
        let stranger_secrets = merklesig::Secrets::new(round, round, 1).unwrap();
        let stranger = SigFromAddr {
            signer_address: Address([0xFFu8; 32]),
            round,
            sig: stranger_secrets
                .get_signer(round)
                .sign_bytes(&[0u8; 32])
                .unwrap(),
        };
        let err = runtime
            .handle_sig(&store, &fresh_db(), &stranger, round, false)
            .expect_err("address not among this round's selected voters must be rejected");
        assert!(matches!(
            err,
            HandleSigError::InsertSig(InsertSigError::AddressNotInVoters)
        ));
        assert_eq!(err.forwarding_policy(), SigOutcome::Disconnect);
    }

    /// go's `TestWorkerHandleSigAlreadyIn` (`stateproof/worker_test.go:1527`):
    /// a signature already gathered for this (round, address) is harmlessly
    /// ignored on redelivery, not treated as an error or double-counted.
    #[test]
    fn handle_sig_ignores_already_gathered_signature_through_the_full_handler() {
        let (store, addr, secrets, round) = store_with_one_voter();
        let mut runtime = StateProofRuntime::new();

        // Force prover creation with a throwaway (intentionally wrong,
        // discarded) signature -- `ensure_prover` runs before signature
        // verification, so this populates `runtime`'s prover entry (and
        // its real message hash) even though the insert itself is
        // rejected.
        let warmup = SigFromAddr {
            signer_address: addr,
            round,
            sig: secrets.get_signer(round).sign_bytes(&[0u8; 32]).unwrap(),
        };
        let _ = runtime.handle_sig(&store, &fresh_db(), &warmup, round, false);
        assert!(
            runtime.has_prover(round),
            "warmup call must create the prover entry"
        );

        let msg = runtime
            .message_for(round)
            .expect("prover entry now exists")
            .clone();
        let msg_hash = crate::apply_stateproof::state_proof_message_hash(&msg);
        let sfa = SigFromAddr {
            signer_address: addr,
            round,
            sig: secrets.get_signer(round).sign_bytes(&msg_hash).unwrap(),
        };
        let first = runtime
            .handle_sig(&store, &fresh_db(), &sfa, round, false)
            .expect("first delivery of a validly-signed message must be accepted");
        assert_eq!(first, SigOutcome::Broadcast);

        let second = runtime
            .handle_sig(&store, &fresh_db(), &sfa, round, false)
            .expect("redelivery of an already-gathered signature must not error");
        assert_eq!(
            second,
            SigOutcome::Ignore,
            "duplicate must be silently ignored"
        );
    }

    /// A validly signed `SigFromAddr` for `round` from `addr` (the message is
    /// generated from the ledger, as go's `signStateProof` does).
    fn valid_sfa(
        store: &crate::state::LedgerState,
        addr: Address,
        secrets: &merklesig::Secrets,
        round: u64,
    ) -> SigFromAddr {
        let msg = crate::stateproof_message::generate_state_proof_message(store, round).unwrap();
        let msg_hash = crate::apply_stateproof::state_proof_message_hash(&msg);
        SigFromAddr {
            signer_address: addr,
            round,
            sig: secrets.get_signer(round).sign_bytes(&msg_hash).unwrap(),
        }
    }

    fn stored_from_this_node(conn: &Connection, round: u64, addr: Address) -> Vec<bool> {
        db::get_pending_sigs_for_round(conn, round)
            .unwrap()
            .into_iter()
            .filter(|p| p.signer == addr)
            .map(|p| p.from_this_node)
            .collect()
    }

    /// go's `TestWorkerLoadsProverAndSignatureUponMsgRecv`
    /// (`stateproof/worker_test.go:1848`, issues #2679 / #2687): once the
    /// prover of a round is created (and written to the `provers` table),
    /// the ledger is made unable to build it; a prover that is not in memory
    /// is then read from the table and filled with the signatures the `sigs`
    /// table holds (`loadSignaturesIntoProver`), so the stored signature
    /// arriving again is `Ignore`; with no stored signature it is accepted
    /// again; with the `provers` row deleted too, the prover cannot be built,
    /// which is an error and leaves no entry.
    #[test]
    fn handle_sig_loads_stored_signatures_into_a_new_prover() {
        let (store, addr, secrets, round) = store_with_one_voter();
        let conn = fresh_db();
        let sfa = valid_sfa(&store, addr, &secrets, round);

        let mut runtime = StateProofRuntime::new();
        let first = runtime
            .handle_sig(&store, &conn, &sfa, round, false)
            .unwrap();
        assert_eq!(first, SigOutcome::Broadcast);
        assert_eq!(stored_from_this_node(&conn, round, addr), vec![false]);

        // go: `s.keysForVoters = []` -- the ledger cannot create the prover.
        let bare = store_with_header_at(round, 0);

        // Drop the in-memory prover: it is loaded from disk with the stored
        // signature, so the same signature is a duplicate.
        let mut runtime = StateProofRuntime::new();
        let again = runtime
            .handle_sig(&bare, &conn, &sfa, round, false)
            .unwrap();
        assert_eq!(again, SigOutcome::Ignore);
        assert!(runtime.has_prover(round));
        assert_eq!(runtime.signed_weight(round), Some(5_000_000));

        // A prover is loaded even when the table holds no signature.
        conn.execute("DELETE  from sigs", []).unwrap();
        let mut runtime = StateProofRuntime::new();
        let fresh = runtime
            .handle_sig(&bare, &conn, &sfa, round, false)
            .unwrap();
        assert_eq!(fresh, SigOutcome::Broadcast);
        assert!(runtime.has_prover(round));

        // Without its `provers` row it cannot be built: an error, no entry.
        conn.execute("DELETE  from provers", []).unwrap();
        let mut runtime = StateProofRuntime::new();
        assert!(runtime
            .handle_sig(&bare, &conn, &sfa, round, false)
            .is_err());
        assert!(!runtime.has_prover(round));
    }

    /// Issue #2679 / go's `TestWorkerHandleSig`
    /// (`stateproof/worker_test.go:773`): this node's own signature is
    /// stored with `from_this_node = true`; a peer relaying it back, before
    /// or after the prover is rebuilt from the `sigs` table, is `Ignore` and
    /// leaves the row as it is (go never reaches `addPendingSig` for it).
    #[test]
    fn handle_sig_relayed_copy_of_own_signature_keeps_from_this_node() {
        let (store, addr, secrets, round) = store_with_one_voter();
        let conn = fresh_db();
        let sfa = valid_sfa(&store, addr, &secrets, round);

        let mut runtime = StateProofRuntime::new();
        assert_eq!(
            runtime
                .handle_sig(&store, &conn, &sfa, round, true)
                .unwrap(),
            SigOutcome::Broadcast
        );
        assert_eq!(stored_from_this_node(&conn, round, addr), vec![true]);
        assert_eq!(
            runtime
                .handle_sig(&store, &conn, &sfa, round, false)
                .unwrap(),
            SigOutcome::Ignore
        );

        let mut restarted = StateProofRuntime::new();
        assert_eq!(
            restarted
                .handle_sig(&store, &conn, &sfa, round, false)
                .unwrap(),
            SigOutcome::Ignore
        );
        assert_eq!(stored_from_this_node(&conn, round, addr), vec![true]);
    }

    /// go's `TestWorkerHandleSigExceptionsDbError`
    /// (`stateproof/worker_test.go:1566`): with the `sigs` table gone,
    /// loading the round's signatures fails, the error is returned (go:
    /// `network.Ignore` plus "no such table: sigs") and no prover is cached.
    #[test]
    fn handle_sig_returns_the_sigs_table_error() {
        let (store, addr, secrets, round) = store_with_one_voter();
        let conn = fresh_db();
        conn.execute("DROP TABLE sigs", []).unwrap();
        let sfa = valid_sfa(&store, addr, &secrets, round);

        let mut runtime = StateProofRuntime::new();
        let err = runtime
            .handle_sig(&store, &conn, &sfa, round, false)
            .expect_err("a sigs table error must be returned");
        assert!(matches!(err, HandleSigError::Db(_)), "{err:?}");
        assert_eq!(err.forwarding_policy(), SigOutcome::Ignore);
        assert!(err.to_string().contains("no such table: sigs"), "{err}");
        assert!(!runtime.has_prover(round));
    }

    /// go's `TestWorkerInitOnlySignaturesInDatabase`
    /// (`stateproof/worker_test.go:1784`) / `initProvers`: at startup a
    /// prover is built for every round the `sigs` table holds signatures
    /// for, with those signatures loaded; no stored signature, no prover.
    #[test]
    fn init_provers_rebuilds_provers_from_the_sigs_table() {
        let (store, addr, secrets, round) = store_with_one_voter();
        let conn = fresh_db();

        let mut runtime = StateProofRuntime::new();
        runtime.init_provers(&store, &conn, round);
        assert!(!runtime.has_prover(round), "no stored signature, no prover");

        let sfa = valid_sfa(&store, addr, &secrets, round);
        assert_eq!(
            runtime
                .handle_sig(&store, &conn, &sfa, round, true)
                .unwrap(),
            SigOutcome::Broadcast
        );

        let mut restarted = StateProofRuntime::new();
        restarted.init_provers(&store, &conn, round);
        assert!(restarted.has_prover(round));
        assert_eq!(restarted.signed_weight(round), Some(5_000_000));
        assert_eq!(
            restarted
                .handle_sig(&store, &conn, &sfa, round, false)
                .unwrap(),
            SigOutcome::Ignore
        );
        assert_eq!(stored_from_this_node(&conn, round, addr), vec![true]);
    }

    /// Issue #2681: the signature database is the `stateproof.sqlite` file, so a signature
    /// gathered before the process stops (connection and runtime dropped) is
    /// loaded by `init_provers` after it (go `Worker.Start` ->
    /// `initDb`/`initProvers`), keeps its `from_this_node` flag, and the
    /// rebuilt prover still produces the round's state proof.
    #[test]
    fn state_proof_db_file_survives_a_restart() {
        let (store, addr, secrets, round) = store_with_one_voter();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(db::STATE_PROOF_FILE_NAME);
        let sfa = valid_sfa(&store, addr, &secrets, round);

        {
            let conn = db::open_state_proof_db(Some(&path)).unwrap();
            let mut runtime = StateProofRuntime::new();
            runtime.init_provers(&store, &conn, round);
            assert!(!runtime.has_prover(round));
            assert_eq!(
                runtime
                    .handle_sig(&store, &conn, &sfa, round, true)
                    .unwrap(),
                SigOutcome::Broadcast
            );
        }

        let conn = db::open_state_proof_db(Some(&path)).unwrap();
        assert_eq!(stored_from_this_node(&conn, round, addr), vec![true]);
        let mut restarted = StateProofRuntime::new();
        restarted.init_provers(&store, &conn, round);
        assert!(restarted.has_prover(round));
        assert_eq!(restarted.signed_weight(round), Some(5_000_000));
        assert_eq!(
            restarted
                .handle_sig(&store, &conn, &sfa, round, false)
                .unwrap(),
            SigOutcome::Ignore
        );
        let built = restarted.try_build();
        assert_eq!(built.len(), 1, "the reloaded prover builds the proof");
        assert_eq!(built[0].0, round);
    }

    fn user_version(conn: &Connection) -> i32 {
        conn.query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap()
    }

    fn schema_names(conn: &Connection) -> Vec<(String, String)> {
        let mut stmt = conn
            .prepare("SELECT type, name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name")
            .unwrap();
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).unwrap();
        rows.collect::<rusqlite::Result<_>>().unwrap()
    }

    /// Issue #2681: a new file gets go's schema (`makeStateProofDB`: `sigs`
    /// with its index, `provers`, `user_version` 2) and go's `util/db`
    /// accessor settings (WAL, `synchronous=FULL`, 5 s busy timeout);
    /// reopening it runs no migration.
    #[test]
    fn state_proof_db_file_has_gos_schema_and_pragmas() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(db::STATE_PROOF_FILE_NAME);
        let conn = db::open_state_proof_db(Some(&path)).unwrap();
        assert_eq!(user_version(&conn), 2);
        assert_eq!(db::SCHEMA_VERSION, 2);
        assert_eq!(
            schema_names(&conn),
            vec![
                ("index".to_string(), "sigs_from_this_node".to_string()),
                ("table".to_string(), "provers".to_string()),
                ("table".to_string(), "sigs".to_string()),
            ]
        );
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        let sync: i64 = conn
            .query_row("PRAGMA synchronous", [], |r| r.get(0))
            .unwrap();
        assert_eq!(sync, 2);
        let busy: i64 = conn
            .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
            .unwrap();
        assert_eq!(busy, 5000);
        drop(conn);

        let again = db::open_state_proof_db(Some(&path)).unwrap();
        assert_eq!(user_version(&again), 2);
    }

    /// go's `TestDbSchemaUpgrade1` (`stateproof/db_test.go:52`): a database
    /// at schema version 1 (only `sigs`) has no `provers` table; opening it
    /// migrates it to version 2 and keeps its signatures.
    #[test]
    fn state_proof_db_migrates_a_version_1_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(db::STATE_PROOF_FILE_NAME);
        {
            let conn = Connection::open(&path).unwrap();
            db::install_sigs_table(&conn).unwrap();
            conn.execute_batch("PRAGMA user_version = 1").unwrap();
            db::add_pending_sig(
                &conn,
                0,
                &db::PendingSig {
                    signer: Address([7u8; 32]),
                    sig: dummy_sig(),
                    from_this_node: true,
                },
            )
            .unwrap();
            let err = conn
                .execute(
                    "INSERT OR REPLACE INTO provers (round,prover) VALUES (0, x'00')",
                    [],
                )
                .unwrap_err();
            assert!(err.to_string().contains("no such table: provers"), "{err}");
        }
        let conn = db::open_state_proof_db(Some(&path)).unwrap();
        assert_eq!(user_version(&conn), 2);
        conn.execute(
            "INSERT OR REPLACE INTO provers (round,prover) VALUES (0, x'00')",
            [],
        )
        .unwrap();
        let sigs = db::get_pending_sigs_for_round(&conn, 0).unwrap();
        assert_eq!(sigs.len(), 1);
        assert!(sigs[0].from_this_node);
    }

    /// Issue #2681: go's `db.Initialize` refuses a schema newer than it
    /// knows (`ErrUnknownVersion`) and a file that is not a database cannot
    /// be opened; `Worker.Start` then logs and does not start. Neither file
    /// is changed.
    #[test]
    fn state_proof_db_rejects_a_newer_schema_and_a_corrupt_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(db::STATE_PROOF_FILE_NAME);
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch("PRAGMA user_version = 3").unwrap();
        }
        let err = db::open_state_proof_db(Some(&path)).unwrap_err();
        assert_eq!(
            err.to_string(),
            "spw.initDb(): makeStateProofDB failed: unable to initialize participation \
             registry database: database schema version is 3, but algod only supports up to 2"
        );
        let conn = Connection::open(&path).unwrap();
        assert_eq!(user_version(&conn), 3);
        assert!(schema_names(&conn).is_empty());
        drop(conn);

        let corrupt = dir.path().join("corrupt.sqlite");
        let garbage = vec![0xA5u8; 4096];
        std::fs::write(&corrupt, &garbage).unwrap();
        let err = db::open_state_proof_db(Some(&corrupt)).unwrap_err();
        assert!(matches!(err, db::OpenError::Access(_)), "{err:?}");
        assert!(
            err.to_string()
                .starts_with("spw.initDb(): cannot load state proof data: "),
            "{err}"
        );
        assert_eq!(std::fs::read(&corrupt).unwrap(), garbage);
    }

    /// Issue #2681: a file laid out with go v5.1.1's DDL (`stateproof/db.go`'s
    /// statements verbatim, `user_version` 2, a row inserted with go's
    /// `addPendingSig` statement and `provers` rows; built here, not by a go
    /// binary) opens without migration and its signature loads;
    /// `delete_provers_before_round` is go's `deleteProvers`.
    #[test]
    fn state_proof_db_opens_a_go_layout_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(db::STATE_PROOF_FILE_NAME);
        let sig = dummy_sig();
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS sigs (
		sprnd integer,
		signer blob,
		sig blob,
		from_this_node integer,
		UNIQUE (sprnd, signer));
CREATE INDEX IF NOT EXISTS sigs_from_this_node ON sigs (from_this_node);
CREATE TABLE IF NOT EXISTS provers (
    	round INTEGER PRIMARY KEY NOT NULL,
    	prover BLOB NOT NULL
    );
PRAGMA user_version = 2;",
            )
            .unwrap();
            conn.execute(
                "INSERT OR REPLACE INTO sigs (sprnd, signer, sig, from_this_node) VALUES (?, ?, ?, ?)",
                rusqlite::params![256i64, [9u8; 32].as_slice(), sig.to_msgpack(), false],
            )
            .unwrap();
            conn.execute(
                "INSERT OR REPLACE INTO provers (round,prover) VALUES (?,?)",
                rusqlite::params![256i64, [0x80u8].as_slice()],
            )
            .unwrap();
            conn.execute(
                "INSERT OR REPLACE INTO provers (round,prover) VALUES (?,?)",
                rusqlite::params![512i64, [0x80u8].as_slice()],
            )
            .unwrap();
        }
        let conn = db::open_state_proof_db(Some(&path)).unwrap();
        assert_eq!(user_version(&conn), 2);
        let sigs = db::get_pending_sigs_for_round(&conn, 256).unwrap();
        assert_eq!(sigs.len(), 1);
        assert_eq!(sigs[0].signer, Address([9u8; 32]));
        assert!(!sigs[0].from_this_node);
        assert_eq!(sigs[0].sig.to_msgpack(), sig.to_msgpack());

        db::delete_provers_before_round(&conn, 512).unwrap();
        let rounds: Vec<i64> = conn
            .prepare("SELECT round FROM provers")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(rounds, vec![512]);
    }

    /// go's `TestWorkerHandleSigIntervalZero` (`stateproof/worker_test.go:1644`):
    /// a signature for a round is rejected outright when state proofs are
    /// disabled for the active protocol (`StateProofInterval == 0`),
    /// exercised through `handle_sig` itself rather than the standalone
    /// `is_eligible_signing_round` helper.
    #[test]
    fn handle_sig_disconnects_signature_when_state_proofs_disabled_via_full_handler() {
        let mut store = crate::state::LedgerState::new();
        let hdr = algo_types::BlockHeader {
            round: algo_types::Round(300),
            current_protocol: algo_types::consensus::CONSENSUS_V33.to_string(),
            ..algo_types::BlockHeader::default()
        };
        let bytes = algo_codec::canonical_encode_block_header(&hdr);
        store
            .put_block(300, &hdr.current_protocol, &bytes, &[])
            .unwrap();

        let mut runtime = StateProofRuntime::new();
        let err = runtime
            .handle_sig(&store, &fresh_db(), &dummy_sfa(256), 300, false)
            .expect_err("interval 0 is an error");
        assert!(matches!(err, HandleSigError::IntervalZero(300)), "{err:?}");
        assert_eq!(
            err.to_string(),
            "handleSig: StateProofInterval is 0 for round 300"
        );
        assert_eq!(err.forwarding_policy(), SigOutcome::Disconnect);
        assert!(!runtime.has_prover(256));
    }

    /// go's `TestWorkerHandleSigNotOnInterval` (`stateproof/worker_test.go:1670`):
    /// a signature for a round that isn't an exact multiple of the active
    /// `StateProofInterval` is rejected, exercised through `handle_sig`.
    #[test]
    fn handle_sig_disconnects_signature_for_round_not_on_interval_via_full_handler() {
        let store = store_with_header_at(5000, 0);
        let mut runtime = StateProofRuntime::new();
        // CONSENSUS_V41's interval is 256; round 300 is not a multiple.
        let err = runtime
            .handle_sig(&store, &fresh_db(), &dummy_sfa(300), 5000, false)
            .expect_err("a round off the interval is an error");
        assert_eq!(
            err.to_string(),
            "handleSig: round 300 is not a multiple of SP interval 256"
        );
        assert_eq!(err.forwarding_policy(), SigOutcome::Disconnect);
        assert!(!runtime.has_prover(300));
    }

    /// go's `TestWorkerHandleSigRoundNotInLedger`
    /// (`stateproof/worker_test.go:1447`): a round above the latest is
    /// `Ignore` with "latest round is smaller than given round".
    #[test]
    fn handle_sig_ignores_a_round_above_the_latest_with_an_error() {
        let store = store_with_header_at(5000, 0);
        let mut runtime = StateProofRuntime::new();
        let err = runtime
            .handle_sig(&store, &fresh_db(), &dummy_sfa(5120), 5000, false)
            .expect_err("a round above the latest is an error");
        assert!(
            err.to_string()
                .contains("latest round is smaller than given round 5120"),
            "{err}"
        );
        assert_eq!(err.forwarding_policy(), SigOutcome::Ignore);
        assert!(!runtime.has_prover(5120));
    }

    /// go's `TestWorkerHandleSigCantMakeProver`
    /// (`stateproof/worker_test.go:1599`): a peer's signature for a round
    /// whose prover cannot be built from the ledger (here: no voters data)
    /// is `Ignore` with the ledger error, and no prover is cached.
    #[test]
    fn handle_sig_ignores_when_the_prover_cannot_be_built() {
        let store = store_with_header_at(512, 0);
        let mut runtime = StateProofRuntime::new();
        let err = runtime
            .handle_sig(&store, &fresh_db(), &dummy_sfa(512), 512, false)
            .expect_err("the prover cannot be built");
        assert!(matches!(err, HandleSigError::Ledger(_)), "{err:?}");
        assert_eq!(err.forwarding_policy(), SigOutcome::Ignore);
        assert!(!runtime.has_prover(512));
    }

    /// go `handleSig` (builder.go:361-364): the latest header cannot be
    /// read -> `Ignore` with the error; an unknown protocol is go's zero
    /// `ConsensusParams` (interval 0) -> `Disconnect`.
    #[test]
    fn handle_sig_policy_for_a_missing_header_and_an_unknown_protocol() {
        let mut runtime = StateProofRuntime::new();
        let empty = crate::state::LedgerState::new();
        let err = runtime
            .handle_sig(&empty, &fresh_db(), &dummy_sfa(512), 600, false)
            .expect_err("no latest header");
        assert!(matches!(err, HandleSigError::Ledger(_)), "{err:?}");
        assert_eq!(err.forwarding_policy(), SigOutcome::Ignore);

        let mut store = crate::state::LedgerState::new();
        let hdr = algo_types::BlockHeader {
            round: algo_types::Round(600),
            current_protocol: "https://example.invalid/unknown-protocol".to_string(),
            ..algo_types::BlockHeader::default()
        };
        let bytes = algo_codec::canonical_encode_block_header(&hdr);
        store
            .put_block(600, &hdr.current_protocol, &bytes, &[])
            .unwrap();
        let err = runtime
            .handle_sig(&store, &fresh_db(), &dummy_sfa(512), 600, false)
            .expect_err("unknown protocol");
        assert!(matches!(err, HandleSigError::IntervalZero(600)), "{err:?}");
        assert_eq!(err.forwarding_policy(), SigOutcome::Disconnect);
    }

    /// go `handleSig` (builder.go:415-432), one row per `insertSig` /
    /// `addPendingSig` outcome: `errAddressNotInVoters` and
    /// `errSignatureVerification` disconnect, `errSigProofRejected`,
    /// `errFailedToAddSigAtPos` and a `sigs` table error are ignored.
    #[test]
    fn handle_sig_error_forwarding_policy_per_class() {
        let cases = [
            (
                HandleSigError::InsertSig(InsertSigError::AddressNotInVoters),
                SigOutcome::Disconnect,
            ),
            (
                HandleSigError::InsertSig(InsertSigError::VerificationFailed("x".into())),
                SigOutcome::Disconnect,
            ),
            (
                HandleSigError::InsertSig(InsertSigError::SigProofRejected("x".into())),
                SigOutcome::Ignore,
            ),
            (
                HandleSigError::InsertSig(InsertSigError::FailedToAdd("x".into())),
                SigOutcome::Ignore,
            ),
            (
                HandleSigError::InsertSig(InsertSigError::AlreadyPresent),
                SigOutcome::Ignore,
            ),
            (
                HandleSigError::Db(rusqlite::Error::InvalidQuery),
                SigOutcome::Ignore,
            ),
            (HandleSigError::Ledger(ledger_err("x")), SigOutcome::Ignore),
            (HandleSigError::RoundAfterLatest(1), SigOutcome::Ignore),
            (HandleSigError::IntervalZero(1), SigOutcome::Disconnect),
            (
                HandleSigError::NotOnInterval {
                    round: 1,
                    interval: 2,
                },
                SigOutcome::Disconnect,
            ),
        ];
        for (err, want) in cases {
            assert_eq!(err.forwarding_policy(), want, "{err:?}");
        }
    }

    /// Mirrors go's `TestRoundDownToMultipleOf`
    /// (`data/basics/units_test.go:216`): pins the `round - (round % n)`
    /// round-down-to-a-multiple formula this module inlines at
    /// [`meets_broadcast_policy`] (and go's `Worker.RoundDownToMultipleOf`
    /// callers in `stateproof/builder.go`) — algod-rust has no standalone
    /// `RoundDownToMultipleOf` helper; the arithmetic is inlined at each
    /// call site instead, so this test exercises the formula directly.
    #[test]
    fn round_down_to_multiple_of_matches_go_invariants() {
        let r = 24u64;
        for n in 1..100u64 {
            let mul = r - (r % n);
            assert!(mul <= r, "round-down must not exceed the input round");
            assert_eq!(mul % n, 0, "result must be an exact multiple of n");
            if r < n {
                assert_eq!(mul, 0, "rounding down below n must yield 0");
            } else if r == n {
                assert_eq!(mul, n, "rounding down at exactly n must yield n");
            }
        }
    }

    // ── Per-account signing ──────────────────────────────────────────

    #[test]
    fn sign_state_proof_message_filters_by_validity_window_and_skips_signed() {
        let round = 500u64;
        let msg: MessageHash = [3u8; 32];

        let secrets_a = merklesig::Secrets::new(round, round, 1).unwrap();
        let secrets_b = merklesig::Secrets::new(round, round, 1).unwrap();
        let secrets_c = merklesig::Secrets::new(round, round, 1).unwrap();

        let addr_a = Address([1u8; 32]);
        let addr_b = Address([2u8; 32]);
        let addr_c = Address([3u8; 32]);

        let keys = vec![
            StateProofSigningKey {
                account: addr_a,
                first_valid: 0,
                last_valid: 1000,
                secrets: &secrets_a,
            },
            StateProofSigningKey {
                account: addr_b,
                // Not yet valid at `round`.
                first_valid: 501,
                last_valid: 1000,
                secrets: &secrets_b,
            },
            StateProofSigningKey {
                account: addr_c,
                first_valid: 0,
                last_valid: 1000,
                secrets: &secrets_c,
            },
        ];

        // addr_c already signed (per the predicate) -- should be skipped.
        let sigs = sign_state_proof_message(msg, round, &keys, |a| a == addr_c);

        assert_eq!(sigs.len(), 1, "only addr_a is eligible and unsigned");
        assert_eq!(sigs[0].signer_address, addr_a);
        assert_eq!(sigs[0].round, round);

        // The produced signature genuinely verifies against addr_a's key.
        let verifier = secrets_a.get_verifier();
        verifier
            .verify_bytes(round, &msg, &sigs[0].sig)
            .expect("must verify");
    }

    #[test]
    fn sign_state_proof_message_empty_when_no_keys_eligible() {
        let round = 10u64;
        let msg: MessageHash = [0u8; 32];
        let secrets = merklesig::Secrets::new(100, 200, 1).unwrap();
        let keys = vec![StateProofSigningKey {
            account: Address([9u8; 32]),
            first_valid: 100,
            last_valid: 200,
            secrets: &secrets,
        }];
        let sigs = sign_state_proof_message(msg, round, &keys, |_| false);
        assert!(sigs.is_empty());
    }

    // ── SigCollector (signature gathering) ───────────────────────────

    fn build_collector(
        round: u64,
        msg: MessageHash,
        n: usize,
        weight: u64,
    ) -> (SigCollector, Vec<merklesig::Secrets>) {
        let mut secrets_list = Vec::with_capacity(n);
        let mut participants = Vec::with_capacity(n);
        let mut addr_to_pos = BTreeMap::new();
        for i in 0..n {
            let secrets = merklesig::Secrets::new(round, round, 1).unwrap();
            participants.push(Participant {
                pk: secrets.get_verifier(),
                weight,
            });
            let addr = Address([(i as u8) + 1; 32]);
            addr_to_pos.insert(addr, i as u64);
            secrets_list.push(secrets);
        }
        let factory = merklearray::HashFactory::new(merklearray::HashType::Sumhash);
        struct PartArray(Vec<Participant>);
        impl merklearray::Array for PartArray {
            fn length(&self) -> u64 {
                self.0.len() as u64
            }
            fn marshal(
                &self,
                pos: u64,
            ) -> Result<Box<dyn merklearray::Hashable>, merklearray::MerkleError> {
                Ok(Box::new(self.0[pos as usize].clone()))
            }
        }
        let part_tree =
            merklearray::build_vector_commitment_tree(&PartArray(participants.clone()), factory)
                .unwrap();
        let prover = Prover::make_prover(msg, round, weight, participants, part_tree, 0).unwrap();
        (SigCollector::new(prover, addr_to_pos), secrets_list)
    }

    // ── StateProofRuntime: try_build's ascending-scan + prune interaction
    //    (issue #814 live mixed-cluster verification) ──────────────────

    /// `try_build` scans `provers` in ascending round order and stops at the
    /// first not-ready round, mirroring go's `tryBroadcast` -- correct when
    /// state proofs genuinely can't skip an interval. But it doesn't handle
    /// a real multi-node race: some OTHER online signer can independently
    /// gather enough weight and commit the earlier round's `StateProofTx`
    /// first, and this node's own local prover for that round then never
    /// gathers more signatures (peers stop broadcasting for an
    /// already-superseded round) -- so without pruning, `try_build` stays
    /// wedged on the stale round forever, even once a LATER round's prover
    /// has gathered full weight. `trim_provers_cache` (fed by the ledger's
    /// own `StateProofNextRound`, like go's `trimProversCache`) is what
    /// breaks the wedge.
    #[test]
    fn try_build_is_wedged_by_a_stale_round_until_pruned() {
        let mut rt = StateProofRuntime::new();

        // Round 16: only 1 of 3 participants signed (not ready) -- stands in
        // for "this node lost the race; the network already committed round
        // 16's real proof via another signer, so no more round-16 sigs will
        // ever arrive here".
        let (mut early_collector, early_secrets) = build_collector(16, [1u8; 32], 3, 100);
        early_collector
            .insert_sig(
                Address([1u8; 32]),
                early_secrets[0]
                    .get_signer(16)
                    .sign_bytes(&[1u8; 32])
                    .unwrap(),
                true,
            )
            .unwrap();
        assert!(!early_collector.prover.ready(), "only 1/3 weight signed");
        rt.provers.insert(
            16,
            ProverEntry {
                collector: early_collector,
                message: StateProofMessage::default(),
                voters_hdr: algo_types::BlockHeader::default(),
            },
        );

        // Round 32: all 3 participants signed -- genuinely ready to build.
        let (mut late_collector, late_secrets) = build_collector(32, [2u8; 32], 3, 100);
        for (i, secrets) in late_secrets.iter().enumerate() {
            late_collector
                .insert_sig(
                    Address([(i as u8) + 1; 32]),
                    secrets.get_signer(32).sign_bytes(&[2u8; 32]).unwrap(),
                    true,
                )
                .unwrap();
        }
        assert!(late_collector.prover.ready(), "3/3 weight signed");
        rt.provers.insert(
            32,
            ProverEntry {
                collector: late_collector,
                message: StateProofMessage::default(),
                voters_hdr: algo_types::BlockHeader::default(),
            },
        );

        // Before pruning: the ascending scan hits round 16 first, finds it
        // not ready, and stops -- round 32 is never even attempted, despite
        // being fully ready.
        assert!(
            rt.try_build().is_empty(),
            "must not build anything while the stale round-16 entry blocks the scan"
        );

        // The ledger reports round 32 as the next one still needed (i.e.
        // round 16's real proof already landed on-chain via another
        // signer) -- go's trimProversCache (interval 16) discards the
        // now-moot round-16 entry.
        rt.trim_provers_cache(16, 32);
        assert!(!rt.provers.contains_key(&16), "stale round must be pruned");
        assert!(
            rt.provers.contains_key(&32),
            "still-needed round must survive"
        );

        // Now the ascending scan reaches round 32 immediately and builds it.
        let built = rt.try_build();
        assert_eq!(built.len(), 1, "round 32 must now build");
        assert_eq!(built[0].0, 32);
    }

    #[test]
    fn sig_collector_inserts_valid_signature_and_advances_signed_weight() {
        let round = 20u64;
        let msg: MessageHash = [4u8; 32];
        let (mut collector, secrets_list) = build_collector(round, msg, 3, 100);

        let addr0 = Address([1u8; 32]);
        let sig = secrets_list[0].get_signer(round).sign_bytes(&msg).unwrap();
        collector
            .insert_sig(addr0, sig, true)
            .expect("valid signature must insert");
        assert_eq!(collector.prover.signed_weight(), 100);
    }

    #[test]
    fn sig_collector_rejects_unknown_address() {
        let round = 20u64;
        let msg: MessageHash = [5u8; 32];
        let (mut collector, _secrets_list) = build_collector(round, msg, 2, 100);
        let stranger_secrets = merklesig::Secrets::new(round, round, 1).unwrap();
        let sig = stranger_secrets.get_signer(round).sign_bytes(&msg).unwrap();
        let err = collector
            .insert_sig(Address([99u8; 32]), sig, true)
            .expect_err("address not among voters");
        assert_eq!(err, InsertSigError::AddressNotInVoters);
    }

    #[test]
    fn sig_collector_rejects_duplicate_signature() {
        let round = 20u64;
        let msg: MessageHash = [6u8; 32];
        let (mut collector, secrets_list) = build_collector(round, msg, 2, 100);
        let addr0 = Address([1u8; 32]);
        let sig = secrets_list[0].get_signer(round).sign_bytes(&msg).unwrap();
        collector.insert_sig(addr0, sig.clone(), true).unwrap();
        let err = collector
            .insert_sig(addr0, sig, true)
            .expect_err("second insert at same address must fail");
        assert_eq!(err, InsertSigError::AlreadyPresent);
    }

    #[test]
    fn sig_collector_rejects_forged_signature_when_verifying() {
        let round = 20u64;
        let msg: MessageHash = [7u8; 32];
        let (mut collector, secrets_list) = build_collector(round, msg, 2, 100);
        let addr0 = Address([1u8; 32]);
        // Sign a different message than the prover's `data`.
        let wrong_sig = secrets_list[0]
            .get_signer(round)
            .sign_bytes(&[0xAAu8; 32])
            .unwrap();
        let err = collector
            .insert_sig(addr0, wrong_sig, true)
            .expect_err("forged signature must fail verification");
        assert!(matches!(err, InsertSigError::VerificationFailed(_)));
    }

    /// go v5.1.1 `spProver.insertSig` (`stateproof/builder.go` L303-308):
    /// `IsValid`'s Merkle-proof errors (`ErrUnexpectedPathLength`,
    /// `ErrTreeDepthTooLarge`, `ErrInvalidHashType`) become
    /// `errSigProofRejected`, not `errSignatureVerification`, with or without
    /// signature verification, and the signature is not added.
    #[test]
    fn sig_collector_rejects_unusable_signature_merkle_proof() {
        let round = 20u64;
        let msg: MessageHash = [9u8; 32];
        let (mut collector, secrets_list) = build_collector(round, msg, 2, 100);
        let addr0 = Address([1u8; 32]);
        let good = secrets_list[0].get_signer(round).sign_bytes(&msg).unwrap();

        let mut long = good.clone();
        long.proof.proof.path.push(vec![0u8; 64]);
        let mut deep = good.clone();
        deep.proof.proof.tree_depth = 17;
        let mut sha = good.clone();
        sha.proof.proof.hash_factory.hash_type = merklearray::HashType::Sha512_256;

        for verify in [true, false] {
            for bad in [&long, &deep] {
                let err = collector
                    .insert_sig(addr0, bad.clone(), verify)
                    .expect_err("unusable Merkle proof");
                assert!(
                    matches!(err, InsertSigError::SigProofRejected(_)),
                    "verify={verify}: {err:?}"
                );
            }
        }
        // The hash type is checked after the signature, so only an
        // unverified (database-loaded) signature reaches that check.
        let err = collector.insert_sig(addr0, sha, false).unwrap_err();
        assert!(
            matches!(err, InsertSigError::SigProofRejected(_)),
            "{err:?}"
        );
        assert_eq!(collector.prover.signed_weight(), 0, "nothing was added");

        // The honest signature from the same signer is still accepted.
        collector.insert_sig(addr0, good, true).unwrap();
        assert_eq!(collector.prover.signed_weight(), 100);
    }

    #[test]
    fn sig_collector_end_to_end_builds_a_verifiable_proof() {
        let round = 30u64;
        let msg: MessageHash = [8u8; 32];
        let (mut collector, secrets_list) = build_collector(round, msg, 5, 1000);
        let part_commit = collector.prover.part_tree.root();

        for i in [0usize, 1, 3] {
            let addr = Address([(i as u8) + 1; 32]);
            let sig = secrets_list[i].get_signer(round).sign_bytes(&msg).unwrap();
            collector.insert_sig(addr, sig, true).unwrap();
        }
        assert_eq!(collector.prover.signed_weight(), 3000);
        assert!(collector.prover.ready());

        let proof = collector.prover.create_proof().expect("create_proof");
        let verifier = stateproof::Verifier::new(part_commit, 1000, 0).unwrap();
        verifier.verify(round, msg, &proof).expect("must verify");
    }

    // ── Multi-node simulated gossip (issue #1496 batch 2) ──────────────
    //
    // go's `TestWorkerAllSigs`/`TestWorkerPartialSigs`/`TestWorkerInsufficientSigs`
    // (`stateproof/worker_test.go`) each spin up several independent
    // `Worker` instances wired to a fake in-process network, have some
    // subset of them locally sign and broadcast a `StateProofSig`, and
    // assert every worker's own prover converges (or correctly fails to
    // converge) purely from gossip -- including workers that never
    // produced a signature themselves. That's a genuine multi-node
    // property (weight gathered from *peers*, not just locally inserted),
    // distinct from the single-collector tests above.
    //
    // The previous notes on these three parity rows said this needed real
    // multi-node gossip infrastructure to reproduce. It doesn't: every
    // node's `SigCollector` is a pure, synchronous, in-memory object (no
    // network/thread/async machinery), and every node derives an
    // identical `participants`/`part_tree`/`addr_to_pos` from the same
    // ledger snapshot in reality -- so N independent `SigCollector`s
    // sharing that same deterministic setup, with a plain in-process loop
    // standing in for "broadcast this signature to every peer", faithfully
    // reproduces the multi-node property without needing real sockets or
    // a network simulator.

    /// Build `n` independent nodes' [`SigCollector`]s for the same
    /// round/voter set (byte-identical `participants`/`part_tree`/
    /// `addr_to_pos` across all of them, as every node would derive
    /// deterministically from the same ledger snapshot in reality), each
    /// starting with zero gathered signatures -- the multi-node analogue
    /// of `build_collector` above.
    fn build_multi_node_collectors(
        round: u64,
        msg: MessageHash,
        n: usize,
        per_signer_weight: u64,
        proven_weight: u64,
    ) -> (Vec<SigCollector>, Vec<merklesig::Secrets>, Vec<Address>) {
        let mut secrets_list = Vec::with_capacity(n);
        let mut participants = Vec::with_capacity(n);
        let mut addrs = Vec::with_capacity(n);
        let mut addr_to_pos = BTreeMap::new();
        for i in 0..n {
            let secrets = merklesig::Secrets::new(round, round, 1).unwrap();
            participants.push(Participant {
                pk: secrets.get_verifier(),
                weight: per_signer_weight,
            });
            let addr = Address([(i as u8) + 1; 32]);
            addr_to_pos.insert(addr, i as u64);
            addrs.push(addr);
            secrets_list.push(secrets);
        }
        let factory = merklearray::HashFactory::new(merklearray::HashType::Sumhash);
        struct PartArray(Vec<Participant>);
        impl merklearray::Array for PartArray {
            fn length(&self) -> u64 {
                self.0.len() as u64
            }
            fn marshal(
                &self,
                pos: u64,
            ) -> Result<Box<dyn merklearray::Hashable>, merklearray::MerkleError> {
                Ok(Box::new(self.0[pos as usize].clone()))
            }
        }
        let part_tree =
            merklearray::build_vector_commitment_tree(&PartArray(participants.clone()), factory)
                .unwrap();

        let collectors = (0..n)
            .map(|_| {
                let prover = Prover::make_prover(
                    msg,
                    round,
                    proven_weight,
                    participants.clone(),
                    part_tree.clone(),
                    0,
                )
                .unwrap();
                SigCollector::new(prover, addr_to_pos.clone())
            })
            .collect();
        (collectors, secrets_list, addrs)
    }

    /// Simulate broadcasting `signer_idx`'s own signature to every node's
    /// collector (including itself) -- the in-process stand-in for a
    /// `StateProofSig` gossip message reaching every peer.
    fn gossip_sig(
        collectors: &mut [SigCollector],
        secrets_list: &[merklesig::Secrets],
        addrs: &[Address],
        round: u64,
        msg: &MessageHash,
        signer_idx: usize,
    ) {
        let sig = secrets_list[signer_idx]
            .get_signer(round)
            .sign_bytes(msg)
            .unwrap();
        for collector in collectors.iter_mut() {
            collector
                .insert_sig(addrs[signer_idx], sig.clone(), true)
                .unwrap();
        }
    }

    /// go: `TestWorkerAllSigs` (`stateproof/worker_test.go:564`) -- every
    /// online signer broadcasts its signature; every node (there is no
    /// "did I sign" special case) must independently converge on a
    /// verifiable proof purely from the gossip it received.
    #[test]
    fn multi_node_simulated_gossip_all_signers_converge_on_a_verifiable_proof() {
        let round = 40u64;
        let msg: MessageHash = [10u8; 32];
        let n = 4;
        let (mut collectors, secrets_list, addrs) =
            build_multi_node_collectors(round, msg, n, 1000, 3000);
        let part_commit = collectors[0].prover.part_tree.root();

        for signer_idx in 0..n {
            gossip_sig(
                &mut collectors,
                &secrets_list,
                &addrs,
                round,
                &msg,
                signer_idx,
            );
        }

        for (i, collector) in collectors.iter().enumerate() {
            assert_eq!(
                collector.prover.signed_weight(),
                4000,
                "node {i} should have gathered every signer's weight via gossip"
            );
            assert!(collector.prover.ready(), "node {i} should be ready");
        }

        let verifier = stateproof::Verifier::new(part_commit, 3000, 0).unwrap();
        for (i, mut collector) in collectors.into_iter().enumerate() {
            let proof = collector
                .prover
                .create_proof()
                .unwrap_or_else(|e| panic!("node {i}: create_proof: {e}"));
            verifier
                .verify(round, msg, &proof)
                .unwrap_or_else(|e| panic!("node {i}: proof must verify: {e}"));
        }
    }

    /// go: `TestWorkerPartialSigs` (`stateproof/worker_test.go:628`) -- only
    /// some signers broadcast, but enough combined weight is gathered that
    /// every node -- including the ones that never signed themselves --
    /// converges on a verifiable proof purely from the sigs it received
    /// over gossip.
    #[test]
    fn multi_node_simulated_gossip_partial_signers_still_converge_via_gossip() {
        let round = 41u64;
        let msg: MessageHash = [11u8; 32];
        let n = 5;
        let (mut collectors, secrets_list, addrs) =
            build_multi_node_collectors(round, msg, n, 1000, 2000);
        let part_commit = collectors[0].prover.part_tree.root();

        // Only signers 0, 2, 4 actually sign (3000 of 5000 possible
        // weight, comfortably above the 2000 proven-weight threshold) --
        // signers 1 and 3 never produce a signature at all, and must
        // still converge purely from what gossip delivers them.
        for signer_idx in [0usize, 2, 4] {
            gossip_sig(
                &mut collectors,
                &secrets_list,
                &addrs,
                round,
                &msg,
                signer_idx,
            );
        }

        for (i, collector) in collectors.iter().enumerate() {
            assert_eq!(
                collector.prover.signed_weight(),
                3000,
                "node {i} should have gathered exactly the 3 broadcast signers' weight"
            );
            assert!(
                collector.prover.ready(),
                "node {i} (including non-signers 1 and 3) should be ready from gossip alone"
            );
        }

        let verifier = stateproof::Verifier::new(part_commit, 2000, 0).unwrap();
        for (i, mut collector) in collectors.into_iter().enumerate() {
            let proof = collector
                .prover
                .create_proof()
                .unwrap_or_else(|e| panic!("node {i}: create_proof: {e}"));
            verifier
                .verify(round, msg, &proof)
                .unwrap_or_else(|e| panic!("node {i}: proof must verify: {e}"));
        }
    }

    /// go: `TestWorkerInsufficientSigs` (`stateproof/worker_test.go:690`) --
    /// too few signers broadcast to ever reach the proven-weight threshold;
    /// every node, having gathered every signature that will ever arrive,
    /// must correctly stay not-ready and refuse to build a proof.
    #[test]
    fn multi_node_simulated_gossip_insufficient_signers_never_converge() {
        let round = 42u64;
        let msg: MessageHash = [12u8; 32];
        let n = 5;
        let (mut collectors, secrets_list, addrs) =
            build_multi_node_collectors(round, msg, n, 1000, 3000);

        // Only signer 0 broadcasts (1000 of the 3000 proven_weight
        // threshold) -- every node has now seen every signature it ever
        // will, and none should reach readiness.
        gossip_sig(&mut collectors, &secrets_list, &addrs, round, &msg, 0);

        for (i, collector) in collectors.iter_mut().enumerate() {
            assert_eq!(
                collector.prover.signed_weight(),
                1000,
                "node {i} should have gathered only signer 0's weight"
            );
            assert!(
                !collector.prover.ready(),
                "node {i} must not be ready below the proven-weight threshold"
            );
            let err = collector
                .prover
                .create_proof()
                .expect_err("node {i}: create_proof must reject insufficient signed weight");
            assert!(matches!(
                err,
                StateProofError::SignedWeightLessThanProvenWeight {
                    signed: 1000,
                    proven: 3000
                }
            ));
        }
    }

    // ── DB persistence ───────────────────────────────────────────────

    fn fresh_db() -> Connection {
        db::open_state_proof_db(None).unwrap()
    }

    fn dummy_sig() -> merklesig::Signature {
        let round = 1u64;
        let secrets = merklesig::Secrets::new(round, round, 1).unwrap();
        secrets.get_signer(round).sign_bytes(&[1u8; 32]).unwrap()
    }

    #[test]
    fn db_add_and_sig_exists_roundtrip() {
        let conn = fresh_db();
        let addr = Address([1u8; 32]);
        assert!(!db::sig_exists_in_db(&conn, 256, addr).unwrap());

        let psig = db::PendingSig {
            signer: addr,
            sig: dummy_sig(),
            from_this_node: true,
        };
        db::add_pending_sig(&conn, 256, &psig).unwrap();
        assert!(db::sig_exists_in_db(&conn, 256, addr).unwrap());
        assert!(
            !db::sig_exists_in_db(&conn, 512, addr).unwrap(),
            "different round"
        );
    }

    #[test]
    fn db_add_pending_sig_replaces_duplicate_signer_round() {
        // go v5.1.1 `addPendingSig` (stateproof/db.go) is
        // `INSERT OR REPLACE`: a second row for the same (sprnd, signer)
        // replaces the first instead of failing on UNIQUE (sprnd, signer).
        let conn = fresh_db();
        let addr = Address([2u8; 32]);
        let first = db::PendingSig {
            signer: addr,
            sig: dummy_sig(),
            from_this_node: false,
        };
        db::add_pending_sig(&conn, 256, &first).unwrap();
        let mut replacement_sig = dummy_sig();
        replacement_sig.vector_commitment_index = 7;
        let second = db::PendingSig {
            signer: addr,
            sig: replacement_sig,
            from_this_node: true,
        };
        db::add_pending_sig(&conn, 256, &second).expect("INSERT OR REPLACE");
        let rows = db::get_pending_sigs_for_round(&conn, 256).unwrap();
        assert_eq!(rows.len(), 1, "still one row per (sprnd, signer)");
        assert_eq!(rows[0].signer, addr);
        assert!(rows[0].from_this_node);
        assert_eq!(rows[0].sig.vector_commitment_index, 7);
    }

    #[test]
    fn db_get_pending_sigs_for_round_returns_only_that_round() {
        let conn = fresh_db();
        let addr1 = Address([1u8; 32]);
        let addr2 = Address([2u8; 32]);
        db::add_pending_sig(
            &conn,
            256,
            &db::PendingSig {
                signer: addr1,
                sig: dummy_sig(),
                from_this_node: true,
            },
        )
        .unwrap();
        db::add_pending_sig(
            &conn,
            512,
            &db::PendingSig {
                signer: addr2,
                sig: dummy_sig(),
                from_this_node: false,
            },
        )
        .unwrap();

        let sigs_256 = db::get_pending_sigs_for_round(&conn, 256).unwrap();
        assert_eq!(sigs_256.len(), 1);
        assert_eq!(sigs_256[0].signer, addr1);
        assert!(sigs_256[0].from_this_node);

        let sigs_512 = db::get_pending_sigs_for_round(&conn, 512).unwrap();
        assert_eq!(sigs_512.len(), 1);
        assert_eq!(sigs_512[0].signer, addr2);
        assert!(!sigs_512[0].from_this_node);
    }

    #[test]
    fn db_get_pending_sigs_respects_threshold_and_max_round() {
        let conn = fresh_db();
        for (round, tag) in [(100u64, 1u8), (200, 2), (300, 3), (900, 9)] {
            db::add_pending_sig(
                &conn,
                round,
                &db::PendingSig {
                    signer: Address([tag; 32]),
                    sig: dummy_sig(),
                    from_this_node: true,
                },
            )
            .unwrap();
        }

        // threshold=250 admits rounds <=250, plus round 900 because it
        // equals max_round exactly (simulating "the current latest state
        // proof round", which is always included even beyond threshold).
        let grouped = db::get_pending_sigs(&conn, 250, 900, false).unwrap();
        let mut rounds: Vec<u64> = grouped.keys().copied().collect();
        rounds.sort_unstable();
        assert_eq!(rounds, vec![100, 200, 900]);
    }

    #[test]
    fn db_get_pending_sigs_only_from_this_node_filters() {
        let conn = fresh_db();
        db::add_pending_sig(
            &conn,
            100,
            &db::PendingSig {
                signer: Address([1u8; 32]),
                sig: dummy_sig(),
                from_this_node: true,
            },
        )
        .unwrap();
        db::add_pending_sig(
            &conn,
            100,
            &db::PendingSig {
                signer: Address([2u8; 32]),
                sig: dummy_sig(),
                from_this_node: false,
            },
        )
        .unwrap();

        let all = db::get_pending_sigs(&conn, 200, 200, false).unwrap();
        assert_eq!(all.get(&100).map(|v| v.len()), Some(2));

        let mine = db::get_pending_sigs(&conn, 200, 200, true).unwrap();
        assert_eq!(mine.get(&100).map(|v| v.len()), Some(1));
        assert!(mine[&100][0].from_this_node);
    }

    #[test]
    fn db_delete_pending_sigs_before_round() {
        let conn = fresh_db();
        for round in [100u64, 200, 300] {
            db::add_pending_sig(
                &conn,
                round,
                &db::PendingSig {
                    signer: Address([round as u8; 32]),
                    sig: dummy_sig(),
                    from_this_node: true,
                },
            )
            .unwrap();
        }
        db::delete_pending_sigs_before_round(&conn, 300).unwrap();
        let remaining = db::get_signature_rounds(&conn, 1000, 1000).unwrap();
        assert_eq!(remaining, vec![300]);
    }

    #[test]
    fn db_get_signature_rounds_is_distinct() {
        let conn = fresh_db();
        db::add_pending_sig(
            &conn,
            256,
            &db::PendingSig {
                signer: Address([1u8; 32]),
                sig: dummy_sig(),
                from_this_node: true,
            },
        )
        .unwrap();
        db::add_pending_sig(
            &conn,
            256,
            &db::PendingSig {
                signer: Address([2u8; 32]),
                sig: dummy_sig(),
                from_this_node: true,
            },
        )
        .unwrap();
        let rounds = db::get_signature_rounds(&conn, 1000, 1000).unwrap();
        assert_eq!(rounds, vec![256]);
    }

    /// Issue #1231 (TDD): a signature this node has seen but which was lost
    /// to a one-shot gossip-propagation failure (never marked
    /// `from_this_node`, simulating "received from a peer, our own forward
    /// attempt silently dropped") is NOT a candidate during the first half
    /// of the `StateProofInterval` period (go only re-offers this node's
    /// OWN signatures then), but eventually becomes one once the period
    /// advances into its second half and this signer's address-based
    /// schedule slot comes up -- exactly matching go's
    /// `Worker.broadcastSigs` (`builder.go:493-543`). This pins the
    /// liveness fix end to end via [`pending_sigs_to_broadcast`]: before
    /// this issue, no equivalent function/call site existed anywhere in the
    /// daemon, so a dropped broadcast for a still-pending round was never
    /// retried.
    #[test]
    fn pending_sigs_to_broadcast_recovers_lost_broadcast_in_second_half() {
        let conn = fresh_db();
        const INTERVAL: u64 = 8; // half = 4
        let mut addr = [0u8; 32];
        addr[0] = 4; // addr64 (LE of first 8 bytes) == 4, so addr64 % 4 == 0
        db::add_pending_sig(
            &conn,
            8,
            &db::PendingSig {
                signer: Address(addr),
                sig: dummy_sig(),
                from_this_node: false,
            },
        )
        .unwrap();

        // brnd = 8: first half of the period (8 % 8 == 0 < 4) -> only this
        // node's own sigs are candidates. The peer-received sig is not
        // ours, so it's excluded -- matching go's `broadcastSigs` querying
        // `getPendingSigs(tx, threshold, latestStateProofRound, true)`.
        let first_half = pending_sigs_to_broadcast(&conn, 8, 0, INTERVAL).unwrap();
        assert!(
            first_half.is_empty(),
            "first-half tick must not re-offer a foreign signature"
        );

        // brnd = 9..11: still first half (9%8=1, 10%8=2, 11%8=3, all < 4) --
        // still excluded regardless of the address schedule.
        for brnd in [9u64, 10, 11] {
            assert!(
                pending_sigs_to_broadcast(&conn, brnd, 0, INTERVAL)
                    .unwrap()
                    .is_empty(),
                "brnd={brnd} is still first-half, must stay excluded"
            );
        }

        // brnd = 12: second half (12 % 8 == 4, not < 4) -- any seen
        // signature is now a candidate, and this signer's schedule slot
        // (addr64 % 4 == 0) lines up with brnd % 4 == 0. The lost broadcast
        // is finally re-sent.
        let second_half = pending_sigs_to_broadcast(&conn, 12, 0, INTERVAL).unwrap();
        assert_eq!(
            second_half.len(),
            1,
            "second-half tick with a matching address slot must recover the lost broadcast"
        );
        assert_eq!(second_half[0].signer_address, Address(addr));
        assert_eq!(second_half[0].round, 8);

        // brnd = 13: second half (13 % 8 == 5, not < 4), but 13 % 4 == 1 !=
        // addr64 % 4 == 0 -- this signer's slot hasn't come up on this
        // particular tick, load-balancing the rebroadcast traffic.
        assert!(
            pending_sigs_to_broadcast(&conn, 13, 0, INTERVAL)
                .unwrap()
                .is_empty(),
            "a non-matching address slot must not fire every second-half tick"
        );
    }

    #[test]
    fn pending_sigs_to_broadcast_returns_empty_when_state_proofs_disabled() {
        let conn = fresh_db();
        db::add_pending_sig(
            &conn,
            8,
            &db::PendingSig {
                signer: Address([1u8; 32]),
                sig: dummy_sig(),
                from_this_node: true,
            },
        )
        .unwrap();
        assert!(pending_sigs_to_broadcast(&conn, 8, 0, 0)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn pending_sigs_to_broadcast_skips_rounds_later_than_brnd() {
        let conn = fresh_db();
        // A signature for a round later than `brnd` can appear during
        // catchup/testing; matches go's `if rnd > brnd { continue }`. Set
        // state_proof_next_round high enough that `threshold` (which
        // doesn't itself depend on brnd) still admits round 200 through the
        // DB query, so this actually exercises the explicit `rnd > brnd`
        // guard rather than the DB's own bounds.
        db::add_pending_sig(
            &conn,
            200,
            &db::PendingSig {
                signer: Address([7u8; 32]),
                sig: dummy_sig(),
                from_this_node: true,
            },
        )
        .unwrap();
        assert!(pending_sigs_to_broadcast(&conn, 100, 200, 8)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn db_sig_roundtrips_through_msgpack() {
        let conn = fresh_db();
        let addr = Address([7u8; 32]);
        let sig = dummy_sig();
        db::add_pending_sig(
            &conn,
            256,
            &db::PendingSig {
                signer: addr,
                sig: sig.clone(),
                from_this_node: true,
            },
        )
        .unwrap();
        let got = db::get_pending_sigs_for_round(&conn, 256).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].sig.signature, sig.signature);
        assert_eq!(
            got[0].sig.vector_commitment_index,
            sig.vector_commitment_index
        );
    }

    // ── SigFromAddr wire encoding ────────────────────────────────────

    #[test]
    fn sig_from_addr_round_trips_through_msgpack() {
        let sig = dummy_sig();
        let sfa = SigFromAddr {
            signer_address: Address([9u8; 32]),
            round: 512,
            sig: sig.clone(),
        };
        let wire = sfa.to_msgpack();
        let decoded = SigFromAddr::from_msgpack(&wire).unwrap();
        assert_eq!(decoded.signer_address, sfa.signer_address);
        assert_eq!(decoded.round, sfa.round);
        assert_eq!(decoded.sig.signature, sig.signature);
        assert_eq!(
            decoded.sig.vector_commitment_index,
            sig.vector_commitment_index
        );
    }

    /// Issue #2063: the signer address decodes like go's `ReadExactBytes`
    /// (str/array/short forms accepted); a non-container is an error instead
    /// of silently becoming the zero address.
    #[test]
    fn sig_from_addr_signer_address_go_msgp_forms() {
        let dec = |body: &[u8]| {
            let mut w = vec![0x81, 0xa1, b'a'];
            w.extend_from_slice(body);
            SigFromAddr::from_msgpack(&w).map(|s| s.signer_address)
        };
        let mut want = [0u8; 32];
        want[0] = 4;
        want[1] = 5;
        assert_eq!(dec(&[0xa2, 4, 5]).unwrap(), Address(want)); // short str
        assert_eq!(dec(&[0x92, 4, 5]).unwrap(), Address(want)); // uint8 array
        assert_eq!(dec(&[0xc0]).unwrap(), Address::default()); // nil
        assert!(dec(&[0x05]).is_err());
    }

    #[test]
    fn sig_from_addr_rejects_garbage() {
        assert!(SigFromAddr::from_msgpack(&[0xFF, 0xFF]).is_err());
    }

    /// go: `TestRandomizedEncodingsigFromAddr` (`stateproof/msgp_gen_test.go`)
    /// runs `protocol.RunEncodingTest`, which round-trips many randomly
    /// generated `sigFromAddr` values (including the all-zero/all-omitted
    /// case) through `MarshalMsg`/`UnmarshalMsg`/`Skip`. `sig_from_addr_round_trips_through_msgpack`
    /// above already covers one fixed instance (go's
    /// `TestMarshalUnmarshalsigFromAddr`); this closes the "randomized,
    /// many combinations of populated/omitted fields" half by round-tripping
    /// the cross product of several distinct signer addresses, rounds
    /// (including `0`, which go's `omitempty` field tags special-case, and
    /// `u64::MAX`), and both a populated and an empty (default) signature
    /// (phase17 `parity_config_proto_sp.md`, `TestRandomizedEncodingsigFromAddr`).
    #[test]
    fn sig_from_addr_randomized_roundtrip_over_field_combinations() {
        let addresses = [
            Address::default(),    // every field zero/omitted
            Address([0xFFu8; 32]), // every byte set
            Address([7u8; 32]),    // an arbitrary non-trivial pattern
        ];
        let rounds = [0u64, 1, 12_345, u64::MAX];
        let sigs = [merklesig::Signature::default(), dummy_sig()];

        let mut cases_checked = 0usize;
        for &signer_address in &addresses {
            for &round in &rounds {
                for sig in &sigs {
                    let sfa = SigFromAddr {
                        signer_address,
                        round,
                        sig: sig.clone(),
                    };
                    let wire = sfa.to_msgpack();
                    let decoded = SigFromAddr::from_msgpack(&wire).unwrap_or_else(|e| {
                        panic!("decode failed for address={signer_address:?} round={round}: {e}")
                    });
                    assert_eq!(decoded.signer_address, sfa.signer_address);
                    assert_eq!(decoded.round, sfa.round);
                    assert_eq!(decoded.sig.signature, sfa.sig.signature);
                    assert_eq!(
                        decoded.sig.vector_commitment_index,
                        sfa.sig.vector_commitment_index
                    );
                    cases_checked += 1;
                }
            }
        }
        assert_eq!(cases_checked, addresses.len() * rounds.len() * sigs.len());
    }

    // ── build_state_proof_transaction ────────────────────────────────

    #[test]
    fn build_state_proof_transaction_is_fee_exempt_and_unsigned() {
        let sp = crypto_sp::StateProof {
            sig_commit: vec![1, 2, 3],
            signed_weight: 100,
            sig_proofs: merklearray::Proof::default(),
            part_proofs: merklearray::Proof::default(),
            merkle_signature_salt_version: 0,
            reveals: BTreeMap::new(),
            positions_to_reveal: vec![],
        };
        let msg = StateProofMessage {
            first_attested_round: 1,
            last_attested_round: 512,
            ..Default::default()
        };
        let stx = build_state_proof_transaction(1000, 1000, [7u8; 32], &sp, &msg);
        assert_eq!(stx.txn.txn_type, algo_types::TxnType::Stpf);
        assert_eq!(stx.txn.sender, Address::STATE_PROOF_SENDER);
        assert_eq!(stx.txn.fee, 0, "state proofs are fee-exempt");
        assert_eq!(stx.txn.first_valid, algo_types::Round(1000));
        assert_eq!(stx.txn.last_valid, algo_types::Round(2000));
        assert_eq!(stx.txn.genesis_hash, [7u8; 32]);
        assert_eq!(stx.sig, [0u8; 64]);
        assert!(stx.msig.is_none() && stx.lsig.is_none());
        assert_eq!(stx.txn.state_proof.as_ref().unwrap().signed_weight, 100);
        assert_eq!(
            stx.txn
                .state_proof_message
                .as_ref()
                .unwrap()
                .last_attested_round,
            512
        );
    }

    // ── Key pruning (issue #1139) ───────────────────────────────────────

    fn test_verifier(key_lifetime: u64) -> merklesig::Verifier {
        merklesig::Verifier {
            key_lifetime,
            ..Default::default()
        }
    }

    #[test]
    fn prune_round_none_before_any_state_proof_confirmed() {
        // needed_round == 0 means the ledger has never confirmed a state
        // proof (state_proof_next_round(0, latest) semantics) -- nothing is
        // safe to prune yet, matching
        // `TestKeysRemoveOnlyAfterStateProofAccepted`'s pre-confirmation
        // assertion that no keys have been deleted at all.
        let v = test_verifier(merklesig::KEY_LIFETIME_DEFAULT);
        assert_eq!(
            state_proof_keys_prune_round(&v, algo_types::Round(0), algo_types::Round(10_000), 0),
            None
        );
    }

    #[test]
    fn prune_round_none_outside_validity_interval() {
        let v = test_verifier(merklesig::KEY_LIFETIME_DEFAULT);
        // Holder's key isn't valid yet at needed_round.
        assert_eq!(
            state_proof_keys_prune_round(&v, algo_types::Round(1000), algo_types::Round(2000), 512),
            None
        );
        // Holder's key already expired before needed_round.
        assert_eq!(
            state_proof_keys_prune_round(&v, algo_types::Round(0), algo_types::Round(256), 512),
            None
        );
    }

    #[test]
    fn prune_round_small_interval_keeps_reused_bucket() {
        // Mirrors TestKeysRemoveOnlyAfterStateProofAcceptedSmallIntervals:
        // StateProofInterval=64 < KeyLifetime=256, so the first confirmed
        // state proof round (128) falls inside the very first key-lifetime
        // bucket ([0, 256)) -- nothing strictly before round 0 exists, so
        // this must resolve to round 0 (i.e. a no-op prune), not round 128.
        let v = test_verifier(merklesig::KEY_LIFETIME_DEFAULT);
        let prune_round =
            state_proof_keys_prune_round(&v, algo_types::Round(0), algo_types::Round(100_000), 128)
                .expect("holder is active at needed_round");
        assert_eq!(
            prune_round, 0,
            "must not cross into the still-in-use bucket"
        );
    }

    #[test]
    fn prune_round_large_interval_crosses_bucket_boundary() {
        // Mirrors TestKeysRemoveOnlyAfterStateProofAcceptedLargeIntervals:
        // StateProofInterval=260 > KeyLifetime=256, so the first confirmed
        // state proof round (520) has moved past the first key-lifetime
        // bucket -- keys for [0, 512) are now safe to discard.
        let v = test_verifier(merklesig::KEY_LIFETIME_DEFAULT);
        let prune_round =
            state_proof_keys_prune_round(&v, algo_types::Round(0), algo_types::Round(100_000), 520)
                .expect("holder is active at needed_round");
        assert_eq!(prune_round, 512);
    }

    fn make_prune_test_participation(
        seed_byte: u8,
        first: u64,
        last: u64,
        key_lifetime: u64,
    ) -> crate::participation::Participation {
        crate::participation::Participation {
            parent: Address([seed_byte; 32]),
            vrf: algo_consensus_crypto::VrfKeypair::from_seed([seed_byte; 32]),
            voting: algo_consensus_crypto::OneTimeSignatureSecrets::generate(0, 10),
            first_valid: algo_types::Round(first),
            last_valid: algo_types::Round(last),
            key_dilution: 10,
            state_proof_secrets: Some(merklesig::Secrets::new(first, last, key_lifetime).unwrap()),
        }
    }

    #[test]
    fn prune_confirmed_state_proof_keys_noop_before_confirmation() {
        let part_store = crate::participation::ParticipationStore::open_in_memory().unwrap();
        let part = make_prune_test_participation(1, 0, 100_000, merklesig::KEY_LIFETIME_DEFAULT);
        part_store.insert(&part).unwrap();

        // No state proof has ever been confirmed (needed_round == 0):
        // nothing should be pruned.
        let deleted = prune_confirmed_state_proof_keys(&part_store, 0).unwrap();
        assert_eq!(deleted, 0);
    }

    #[test]
    fn prune_confirmed_state_proof_keys_deletes_only_past_bucket() {
        let part_store = crate::participation::ParticipationStore::open_in_memory().unwrap();
        // key_lifetime = 256 (default); registers one key every 256 rounds
        // from 0 to 2048.
        let part = make_prune_test_participation(2, 0, 2048, merklesig::KEY_LIFETIME_DEFAULT);
        let id = part_store.insert(&part).unwrap();

        // A confirmed state proof at round 520 (StateProofInterval=260-style
        // large-interval scenario) crosses into the third bucket ([512,
        // 768)); the first two buckets' keys (rounds 0, 256) become safe to
        // discard.
        let deleted = prune_confirmed_state_proof_keys(&part_store, 520).unwrap();
        assert_eq!(deleted, 2, "keys for rounds 0 and 256 should be pruned");

        // The key covering the confirmed round itself, and everything
        // after it, must remain retrievable.
        let restored = part_store
            .get_for_round(&id, algo_types::Round(600))
            .unwrap()
            .expect("key for round 600 should still exist");
        assert!(restored.state_proof_secrets.is_some());
    }

    // ── Prover persistence (issue #2687, go stateproof/db.go + builder.go) ──

    fn count_provers(conn: &Connection) -> i64 {
        conn.query_row("SELECT count(1) FROM provers", [], |r| r.get(0))
            .unwrap()
    }

    /// go's `TestProversDB` (`stateproof/db_test.go:217`): 100 provers (an
    /// empty non-nil `Prover` with `Round = i`) are written, `deleteProvers(35)`
    /// leaves 65, round 34 is then `sql.ErrNoRows` and round 35 reads back.
    #[test]
    fn provers_db_persist_delete_and_get() {
        use algo_types::sp_prover::{ProverPersistedFields, SpProver};
        let conn = fresh_db();
        for i in 0..100u64 {
            let sp = SpProver {
                prover: Some(ProverPersistedFields {
                    round: i,
                    ..Default::default()
                }),
                ..Default::default()
            };
            db::persist_prover(&conn, i, &sp).unwrap();
        }
        assert_eq!(count_provers(&conn), 100);
        db::delete_provers_before_round(&conn, 35).unwrap();
        assert_eq!(count_provers(&conn), 100 - 35);
        let err = db::get_prover(&conn, 34).unwrap_err();
        assert!(
            matches!(err, db::GetProverError::NotFound { round: 34, .. }),
            "{err:?}"
        );
        assert_eq!(
            err.to_string(),
            "getProver: prover for round 34 not found in the database: sql: no rows in result set"
        );
        let got = db::get_prover(&conn, 35).unwrap();
        assert_eq!(got.prover.unwrap().round, 35);
    }

    /// go's `TestDbProverAlreadyExists` (`stateproof/db_test.go:273`): writing
    /// the same round twice replaces the row, and the persisted fields read
    /// back equal each time.
    #[test]
    fn db_prover_already_exists_is_replaced() {
        use algo_types::sp_prover::{ProverPersistedFields, SpProver};
        let conn = fresh_db();
        let mut fields = ProverPersistedFields {
            round: 2,
            ..Default::default()
        };
        fields.data[3] = 5;
        let sp = SpProver {
            prover: Some(fields.clone()),
            ..Default::default()
        };
        for _ in 0..2 {
            db::persist_prover(&conn, 2, &sp).unwrap();
            let out = db::get_prover(&conn, 2).unwrap();
            assert_eq!(out.prover.as_ref(), Some(&fields));
            assert_eq!(count_provers(&conn), 1);
        }
    }

    /// go's `getProver` / `getMessage` on a row without a prover: the prover
    /// is corrupted (go's error text), its message still reads.
    #[test]
    fn db_get_prover_reports_a_row_without_prover_as_corrupted() {
        use algo_types::sp_prover::SpProver;
        let conn = fresh_db();
        let sp = SpProver {
            message: StateProofMessage {
                first_attested_round: 1,
                last_attested_round: 256,
                ..Default::default()
            },
            ..Default::default()
        };
        db::persist_prover(&conn, 256, &sp).unwrap();
        let err = db::get_prover(&conn, 256).unwrap_err();
        assert_eq!(
            err.to_string(),
            "getProver: prover for round 256 is corrupted"
        );
        assert_eq!(db::get_message(&conn, 256).unwrap(), sp.message);
        assert!(matches!(
            db::get_message(&conn, 512).unwrap_err(),
            db::GetProverError::NotFound { .. }
        ));
        conn.execute(
            "INSERT OR REPLACE INTO provers (round,prover) VALUES (768, x'c1')",
            [],
        )
        .unwrap();
        let err = db::get_prover(&conn, 768).unwrap_err();
        assert!(
            err.to_string()
                .starts_with("getProver: getProver: prover for round 768 failed to decode: "),
            "{err}"
        );
        assert!(db::prover_exist_in_db(&conn, 768).unwrap());
        assert!(!db::prover_exist_in_db(&conn, 1024).unwrap());
    }

    /// Issue #2687 TDD anchor (go `loadOrCreateProver`, builder.go:128-159): a
    /// prover created for a round is written to the `provers` table, and
    /// after a restart it is read back from there even though the ledger can
    /// no longer build it; its stored signature is loaded into it and the
    /// proof builds.
    #[test]
    fn persisted_prover_is_loaded_when_the_ledger_cannot_build_it() {
        let (store, addr, secrets, round) = store_with_one_voter();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(db::STATE_PROOF_FILE_NAME);
        let sfa = valid_sfa(&store, addr, &secrets, round);

        let written = {
            let conn = db::open_state_proof_db(Some(&path)).unwrap();
            let mut runtime = StateProofRuntime::new();
            assert_eq!(
                runtime
                    .handle_sig(&store, &conn, &sfa, round, true)
                    .unwrap(),
                SigOutcome::Broadcast
            );
            assert!(db::prover_exist_in_db(&conn, round).unwrap());
            let written = runtime.sp_prover(round).unwrap();
            assert_eq!(db::get_prover(&conn, round).unwrap(), written);
            written
        };

        // The ledger after the restart has only the latest header: no voters
        // snapshot and no headers to build round 512's prover from.
        let bare = store_with_header_at(round, 0);
        assert!(create_prover_entry(&bare, round).is_err());
        let conn = db::open_state_proof_db(Some(&path)).unwrap();
        let mut restarted = StateProofRuntime::new();
        restarted.init_provers(&bare, &conn, round);
        assert!(restarted.has_prover(round), "loaded from the provers table");
        assert_eq!(restarted.sp_prover(round).unwrap(), written);
        assert_eq!(restarted.signed_weight(round), Some(5_000_000));
        assert_eq!(
            restarted
                .handle_sig(&bare, &conn, &sfa, round, false)
                .unwrap(),
            SigOutcome::Ignore
        );
        let built = restarted.try_build();
        assert_eq!(built.len(), 1, "the loaded prover builds the proof");
        assert_eq!(built[0].0, round);
    }

    /// go's `loadOrCreateProver`: a row that does not decode, or has no
    /// prover, is logged and the prover is created from the ledger and the
    /// row replaced.
    #[test]
    fn a_bad_prover_row_is_rebuilt_from_the_ledger_and_replaced() {
        let (store, addr, secrets, round) = store_with_one_voter();
        let conn = fresh_db();
        for bad in [&[0xc1u8][..], &[0x80u8][..]] {
            conn.execute(
                "INSERT OR REPLACE INTO provers (round,prover) VALUES (?1, ?2)",
                rusqlite::params![round as i64, bad],
            )
            .unwrap();
            let mut runtime = StateProofRuntime::new();
            let sfa = valid_sfa(&store, addr, &secrets, round);
            assert_eq!(
                runtime
                    .handle_sig(&store, &conn, &sfa, round, false)
                    .unwrap(),
                SigOutcome::Broadcast
            );
            assert_eq!(
                db::get_prover(&conn, round).unwrap(),
                runtime.sp_prover(round).unwrap()
            );
            conn.execute("DELETE FROM sigs", []).unwrap();
        }
    }

    const SP_INTERVAL: u64 = 256;

    /// A ledger whose one online voter signs state-proof rounds 512,
    /// 768, ..., `last_sp_round` (go's `newWorkerStubs` with
    /// `advanceRoundsWithoutStateProof`: no state proof is ever confirmed, so
    /// every header carries `StateProofNextRound = 512`), with headers up to
    /// `latest`.
    fn store_with_voters_until(
        last_sp_round: u64,
        latest: u64,
    ) -> (crate::state::LedgerState, Address, merklesig::Secrets) {
        let params = consensus_params_for_version(algo_types::consensus::CONSENSUS_V41).unwrap();
        let mut store = crate::state::LedgerState::new();
        let secrets = merklesig::Secrets::new(512, last_sp_round, SP_INTERVAL).expect("mss keygen");
        let addr = Address([1u8; 32]);
        store.set_account(
            &addr,
            algo_types::AccountData {
                micro_algos: 5_000_000,
                status: algo_types::AccountStatus::Online,
                vote_first_valid: 0,
                vote_last_valid: last_sp_round + 1000,
                state_proof_id: Some(secrets.get_verifier().commitment),
                ..Default::default()
            },
        );
        let mut voters = BTreeMap::new();
        let mut voters_round = SP_INTERVAL;
        // every state-proof round's header carries the voters (and online
        // weight) of the next proof, as a real ledger's does
        while voters_round <= last_sp_round {
            let snapshot = voters_round - params.state_proof_voters_lookback;
            crate::voters_tracker::record_voters_snapshot(&mut store, snapshot, 0, &params)
                .unwrap();
            voters.insert(
                voters_round,
                store.get_voters_snapshot(snapshot).unwrap().unwrap(),
            );
            voters_round += SP_INTERVAL;
        }
        for r in SP_INTERVAL..=latest {
            let mut tracking = vec![(rmpv::Value::from("n"), rmpv::Value::from(512u64))];
            if let Some((root, total)) = voters.get(&r) {
                tracking.push((rmpv::Value::from("v"), rmpv::Value::Binary(root.to_vec())));
                tracking.push((rmpv::Value::from("t"), rmpv::Value::from(*total)));
            }
            let hdr = algo_types::BlockHeader {
                round: algo_types::Round(r),
                current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
                genesis_hash: [0xABu8; 32],
                txn256: [(r % 256) as u8; 32],
                state_proof_tracking: Some(rmpv::Value::Map(vec![(
                    rmpv::Value::from(0u64),
                    rmpv::Value::Map(tracking),
                )])),
                ..algo_types::BlockHeader::default()
            };
            let bytes = algo_codec::canonical_encode_block_header(&hdr);
            store
                .put_block(r, &hdr.current_protocol, &bytes, &[])
                .unwrap();
        }
        (store, addr, secrets)
    }

    const EXPECTED_STATE_PROOFS: u64 = PROVERS_CACHE_LENGTH + 1;

    /// The first half of go's `TestWorkerCacheAndDiskAfterRestart` /
    /// `TestWorkerInitOnlySignaturesInDatabase` (`worker_test.go:1726-1846`):
    /// the node signs `proversCacheLength + 1` state-proof rounds (512 ..
    /// 1792) while no state proof is confirmed, the builder trims the cache
    /// after each round, and the chain stops half an interval later. go then
    /// holds `proversCacheLength` provers in memory (the four up to the
    /// online threshold 1280 and the latest, 1792) and all six on disk, and
    /// the signatures `broadcastSigs` would select cover five rounds.
    fn sign_rounds_until_the_cache_is_full() -> (
        crate::state::LedgerState,
        Connection,
        tempfile::TempDir,
        std::path::PathBuf,
        u64,
    ) {
        let last_sp_round = 512 + SP_INTERVAL * (EXPECTED_STATE_PROOFS - 1);
        let latest = last_sp_round + SP_INTERVAL / 2;
        let (store, addr, secrets) = store_with_voters_until(last_sp_round, latest);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(db::STATE_PROOF_FILE_NAME);
        let conn = db::open_state_proof_db(Some(&path)).unwrap();

        let mut runtime = StateProofRuntime::new();
        let mut round = 512;
        while round <= last_sp_round {
            let sfa = valid_sfa(&store, addr, &secrets, round);
            assert_eq!(
                runtime
                    .handle_sig(&store, &conn, &sfa, round, true)
                    .unwrap(),
                SigOutcome::Broadcast
            );
            runtime.trim_provers_cache(SP_INTERVAL, 512);
            round += SP_INTERVAL;
        }

        assert_eq!(
            runtime.prover_rounds(),
            vec![512, 768, 1024, 1280, 1792],
            "go: len(w.provers) == proversCacheLength"
        );
        assert_eq!(count_provers(&conn), EXPECTED_STATE_PROOFS as i64);
        let threshold = online_provers_threshold(512, SP_INTERVAL);
        let round_sigs = db::get_pending_sigs(
            &conn,
            threshold,
            256 + SP_INTERVAL * EXPECTED_STATE_PROOFS,
            false,
        )
        .unwrap();
        assert_eq!(round_sigs.len() as u64, PROVERS_CACHE_LENGTH);
        drop(runtime);
        (store, conn, dir, path, latest)
    }

    /// go's `verifyPersistedProvers`: every prover in memory equals its row.
    fn verify_persisted_provers(runtime: &StateProofRuntime, conn: &Connection) {
        for round in runtime.prover_rounds() {
            let from_disk = db::get_prover(conn, round).unwrap();
            assert_eq!(
                from_disk.prover,
                runtime.sp_prover(round).unwrap().prover,
                "round {round}"
            );
        }
    }

    /// go's `TestWorkerCacheAndDiskAfterRestart` (`worker_test.go:1726`):
    /// after a restart with a ledger that cannot build any prover, the
    /// provers of the rounds the `sigs` table names are read from the
    /// `provers` table: `proversCacheLength` in memory, all six rows kept,
    /// each equal to its row (and holding its signature again).
    #[test]
    fn worker_cache_and_disk_after_restart() {
        let (_store, conn, _dir, path, latest) = sign_rounds_until_the_cache_is_full();
        drop(conn);

        // go: `s.keysForVoters = []` -- no prover can be created any more.
        let bare = store_with_header_at(latest, 512);
        let conn = db::open_state_proof_db(Some(&path)).unwrap();
        let mut restarted = StateProofRuntime::new();
        restarted.init_provers(&bare, &conn, latest);
        assert_eq!(restarted.prover_rounds(), vec![512, 768, 1024, 1280, 1792]);
        assert_eq!(count_provers(&conn), EXPECTED_STATE_PROOFS as i64);
        verify_persisted_provers(&restarted, &conn);
        for round in restarted.prover_rounds() {
            assert_eq!(restarted.signed_weight(round), Some(5_000_000));
        }
    }

    /// go's `TestWorkerInitOnlySignaturesInDatabase` (`worker_test.go:1784`):
    /// with the `provers` rows deleted, the restart creates the provers of
    /// the rounds the `sigs` table names from the ledger and writes them:
    /// `proversCacheLength` in memory and on disk, each equal to its row.
    #[test]
    fn worker_init_only_signatures_in_database() {
        let (store, conn, _dir, path, latest) = sign_rounds_until_the_cache_is_full();
        conn.execute("DELETE  from provers", []).unwrap();
        drop(conn);

        let conn = db::open_state_proof_db(Some(&path)).unwrap();
        let mut restarted = StateProofRuntime::new();
        restarted.init_provers(&store, &conn, latest);
        assert_eq!(restarted.prover_rounds(), vec![512, 768, 1024, 1280, 1792]);
        assert_eq!(count_provers(&conn), PROVERS_CACHE_LENGTH as i64);
        verify_persisted_provers(&restarted, &conn);
    }

    /// go's `TestWorkerCreatesProversOnCommit` (`worker_test.go:1915`) /
    /// `OnPrepareVoterCommit` (builder.go:57-112): no row before the commit,
    /// then every state-proof round in the committed range gets a `provers`
    /// row (round 256 has no
    /// voters and is skipped), an existing row is left as it is.
    #[test]
    fn on_prepare_voter_commit_persists_each_state_proof_round_once() {
        let (store, _addr, _secrets) = store_with_voters_until(1024, 1100);
        let conn = fresh_db();
        assert!(!db::prover_exist_in_db(&conn, 512).unwrap());
        StateProofRuntime::on_prepare_voter_commit(&store, &conn, 0, 1100);
        let rounds: Vec<i64> = conn
            .prepare("SELECT round FROM provers ORDER BY round")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(rounds, vec![512, 768, 1024]);
        let first = db::get_prover(&conn, 768).unwrap();
        assert_eq!(first.prover.as_ref().unwrap().round, 768);
        assert_eq!(first.voters_hdr.round.0, 512);

        // An existing row is not rewritten.
        conn.execute("UPDATE provers SET prover = x'80' WHERE round = 768", [])
            .unwrap();
        StateProofRuntime::on_prepare_voter_commit(&store, &conn, 700, 1100);
        assert!(matches!(
            db::get_prover(&conn, 768).unwrap_err(),
            db::GetProverError::Corrupted { round: 768 }
        ));
    }

    /// go's `trimProversCache` (builder.go:622-645): provers below
    /// `StateProofNextRound` and those between the online threshold and the
    /// latest one leave memory.
    #[test]
    fn trim_provers_cache_keeps_the_online_window_and_the_latest() {
        let mut rt = StateProofRuntime::new();
        for round in [256u64, 512, 768, 1024, 1280, 1536, 1792, 2048] {
            let (collector, _) = build_collector(round, [1u8; 32], 1, 100);
            rt.provers.insert(
                round,
                ProverEntry {
                    collector,
                    message: StateProofMessage::default(),
                    voters_hdr: algo_types::BlockHeader::default(),
                },
            );
        }
        rt.mark_submitted(256);
        rt.mark_submitted(512);
        rt.trim_provers_cache(256, 512);
        // threshold = 512 + 3*256 = 1280
        assert_eq!(rt.prover_rounds(), vec![512, 768, 1024, 1280, 2048]);
        assert!(!rt.is_submitted(256));
        assert!(rt.is_submitted(512));
    }

    #[test]
    fn prune_confirmed_state_proof_keys_keeps_reused_bucket_small_interval() {
        let part_store = crate::participation::ParticipationStore::open_in_memory().unwrap();
        let part = make_prune_test_participation(3, 0, 2048, merklesig::KEY_LIFETIME_DEFAULT);
        part_store.insert(&part).unwrap();

        // A confirmed state proof at round 128 (StateProofInterval=64-style
        // small-interval scenario) is still inside the very first bucket
        // ([0, 256)) -- nothing should be deleted.
        let deleted = prune_confirmed_state_proof_keys(&part_store, 128).unwrap();
        assert_eq!(
            deleted, 0,
            "round 128 is still within the first, still-live bucket"
        );
    }
}
