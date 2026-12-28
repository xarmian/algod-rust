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

//! Participation key persistence (SQLite-backed store).
//!
//! Matches go-algorand's `data/account/participationRegistry.go` schema
//! with `Keysets` and `Rolling` tables joined by an auto-increment primary key.
//!
//! # Security
//!
//! **The SQLite database file contains raw private key material** (VRF seeds,
//! ed25519 signing keys for voting). It should be protected with filesystem
//! permissions (e.g., mode 0600) and ideally stored on an encrypted volume.
//! This matches go-algorand's storage model.
//!
//! # Layout
//!
//! The file is go's (issue #2909): see [`super::schema`]. `Keysets.vrf` and
//! `stateProof` hold go's msgpack, and the voting secrets are one row per
//! subkey ([`super::voting_rows`]), so deleting the key of a used round deletes
//! a row. The file is in WAL mode, and every write is followed by go's erasure
//! of the log ([`ErasableDb::erase_wal`]).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use algo_consensus_crypto::merklesig::{self, index_to_round, FalconSigner};
use algo_consensus_crypto::onetimesig::VotingHeader;
use algo_consensus_crypto::VrfPubkey;
use algo_consensus_crypto::{OneTimeSignatureSecrets, VrfKeypair};
use algo_types::{Address, Round};
use rusqlite::{params, Connection, OptionalExtension};
use thiserror::Error;

use crate::erasable_db::ErasableDb;

use super::persist::encode_vrf_blob;
use super::{schema, voting_rows};
use super::{Participation, ParticipationAction, ParticipationID, ParticipationRecord};

/// A failure of the registry itself, with go's text where go has one.
pub(super) fn registry_error(message: String) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(std::io::Error::other(message)))
}

/// One lock per registry file: [`ErasableDb::erase_wal`] needs to be the only
/// writer, and a process opens several handles on one file.
fn write_lock(path: &Path) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    let key = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut locks = LOCKS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    Arc::clone(locks.entry(key).or_default())
}

fn decode_vrf(blob: Option<&[u8]>) -> Result<Option<VrfKeypair>, rusqlite::Error> {
    match blob {
        Some(blob) if !blob.is_empty() => VrfKeypair::from_msgpack(blob)
            .map(Some)
            .map_err(|e| registry_error(format!("unable to decode VRF: {e}"))),
        _ => Ok(None),
    }
}

fn state_proof_error(e: impl std::fmt::Display) -> rusqlite::Error {
    registry_error(format!("unable to decode stateproof: {e}"))
}

/// Errors from [`ParticipationStore::get_state_proof_secrets_for_round`].
///
/// Mirrors go-algorand's `GetStateProofSecretsForRound`
/// (`../go-algorand/data/account/participationRegistry.go:771`), which
/// delegates to `GetForRound` (any of its errors, e.g.
/// `ErrParticipationIDNotFound` / `ErrRequestedRoundOutOfRange`, propagate
/// unchanged) and then returns `ErrStateProofVerifierNotFound`
/// (`../go-algorand/data/account/participationRegistry.go:227`) when the
/// resolved record's `StateProof` field is `nil`.
#[derive(Debug, Error)]
pub enum GetStateProofSecretsError {
    /// Underlying sqlite read failure.
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// No record exists for this `ParticipationID`, or `round` is outside
    /// its `[firstValid, lastValid]` validity window. Corresponds to go's
    /// `ErrParticipationIDNotFound` / `ErrRequestedRoundOutOfRange`, which
    /// `GetForRound` would have returned.
    #[error("no participation record found for the requested (ParticipationID, round)")]
    RecordNotFound,
    /// The resolved record has no state-proof signing material (its
    /// `StateProof` field is nil/absent). Corresponds to go's
    /// `ErrStateProofVerifierNotFound`.
    #[error("record contains no StateProofVerifier: for participation ID {0}")]
    StateProofVerifierNotFound(ParticipationID),
}

// ---------------------------------------------------------------------------
// SQL statements
// ---------------------------------------------------------------------------

const INSERT_KEYSET: &str = "
INSERT INTO Keysets (participationID, account, firstValidRound, lastValidRound, keyDilution, vrf, stateProof)
VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)";

const INSERT_ROLLING: &str = "INSERT INTO Rolling (pk, votingHeader) VALUES (?1, ?2)";

const SELECT_RECORDS: &str = "
SELECT
    k.participationID, k.account, k.firstValidRound, k.lastValidRound, k.keyDilution,
    k.vrf, k.stateProof,
    r.lastVoteRound, r.lastBlockProposalRound, r.lastStateProofRound,
    r.effectiveFirstRound, r.effectiveLastRound, r.votingHeader, k.pk
FROM Keysets k
INNER JOIN Rolling r ON k.pk = r.pk";

const SELECT_PK: &str = "SELECT pk FROM Keysets WHERE participationID = ?1 LIMIT 1";

const DELETE_KEYSET: &str = "DELETE FROM Keysets WHERE pk = ?1";
const DELETE_ROLLING: &str = "DELETE FROM Rolling WHERE pk = ?1";
const DELETE_STATE_PROOF_KEYS: &str = "DELETE FROM StateProofKeys WHERE pk = ?1";

const INSERT_STATE_PROOF_KEY: &str =
    "INSERT INTO StateProofKeys (pk, round, key) VALUES (?1, ?2, ?3)";
const SELECT_STATE_PROOF_KEYS: &str =
    "SELECT round, key FROM StateProofKeys WHERE pk = ?1 ORDER BY round ASC";
const DELETE_STATE_PROOF_KEYS_BEFORE: &str =
    "DELETE FROM StateProofKeys WHERE pk = ?1 AND round < ?2";

// ---------------------------------------------------------------------------
// ParticipationStore
// ---------------------------------------------------------------------------

/// A single key-updated event subscriber callback.
type KeyUpdatedCallback = Box<dyn Fn(ParticipationID) + Send>;

/// The registry's connection: go's erasable accessor on a file.
enum Db {
    File(ErasableDb),
    Memory(Connection),
}

impl std::ops::Deref for Db {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        match self {
            Db::File(db) => db.conn(),
            Db::Memory(conn) => conn,
        }
    }
}

impl Db {
    fn erase_log(&self, all: bool) {
        if let Db::File(db) = self {
            if let Err(e) = db.erase_wal(all) {
                tracing::warn!("participationDB: unable to erase the write-ahead log: {e}");
            }
        }
    }
}

/// SQLite-backed participation key registry.
///
/// Mirrors go-algorand's `participationDB` with synchronous operations
/// (no background write thread).
pub struct ParticipationStore {
    conn: Db,
    write_lock: Arc<Mutex<()>>,

    /// Callbacks fired whenever a participation key's persisted state
    /// changes (insert / register / record / delete / voting-secret
    /// update). Mirrors go-algorand's `registerOp`/write-queue mechanism
    /// (`../go-algorand/data/account/participationRegistry.go`,
    /// `TestRegisterUpdatedEvent`), which pushes a batch of
    /// `updatingParticipationRecord`s through the async write queue every
    /// time a key is registered or otherwise updated. algod-rust's store is
    /// synchronous (no write queue), so the notification fires inline,
    /// immediately after the write commits.
    key_updated_subscribers: Mutex<Vec<KeyUpdatedCallback>>,

    /// The most recent error produced by a mutating operation, if any.
    ///
    /// Mirrors go-algorand's `participationDB.writeThread`, which
    /// accumulates the last write error from its async queue and returns
    /// (then resets) it on the next `Flush()` call
    /// (`../go-algorand/data/account/participationRegistry.go`,
    /// `TestFlushResetsLastError`). algod-rust's operations already return
    /// their `Result` synchronously to the caller, but this field lets a
    /// caller that isn't checking every individual `Result` (e.g. a
    /// fire-and-forget background task) observe and clear the last failure
    /// later via [`take_last_error`](Self::take_last_error), the same way
    /// `Flush` does.
    last_error: Mutex<Option<String>>,
}

impl ParticipationStore {
    /// Creates the schema, or brings an older one up to date, and reads every
    /// record: one that cannot be read fails the open, as go's
    /// `initializeCache` does.
    fn with_db(conn: Db, lock: Arc<Mutex<()>>) -> Result<Self, rusqlite::Error> {
        let store = Self {
            conn,
            write_lock: lock,
            key_updated_subscribers: Mutex::new(Vec::new()),
            last_error: Mutex::new(None),
        };
        {
            let _writer = store.write_lock.lock().unwrap_or_else(|e| e.into_inner());
            schema::initialize(&store.conn)?;
            store.check_records()?;
            // An upgrade writes wholesale: erase its images from the log.
            store.conn.erase_log(true);
        }
        Ok(store)
    }

    fn check_records(&self) -> Result<(), rusqlite::Error> {
        let sql = format!("{SELECT_RECORDS} ORDER BY k.pk");
        let mut stmt = self.conn.prepare(&sql)?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            Self::scan_record(row)?;
            let header: Option<Vec<u8>> = row.get(12)?;
            voting_rows::load(&self.conn, row.get(13)?, header.as_deref())?;
        }
        Ok(())
    }

    /// One write transaction followed by the erasure of the log. `f` returns
    /// its result and whether it wrote secrets wholesale.
    fn write<T>(
        &self,
        f: impl FnOnce(&Connection) -> Result<(T, bool), rusqlite::Error>,
    ) -> Result<T, rusqlite::Error> {
        let _writer = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let tx = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let (value, bulk) = f(&tx)?;
        tx.commit()?;
        self.conn.erase_log(bulk);
        Ok(value)
    }

    /// Open (or create) a store backed by the given file path.
    ///
    /// The database holds raw private key material (VRF seeds, ed25519 voting
    /// keys, Falcon state-proof keys), so on unix the file is restricted to
    /// `0600` (owner read/write only) — matching go-algorand, which opens the
    /// participation registry via an erasable accessor with restricted
    /// permissions (`../go-algorand/node/node.go:868`). The chmod is best-effort
    /// idempotent: it runs on every open, tightening a file created under a
    /// looser umask on a prior run.
    pub fn open(path: &Path) -> Result<Self, rusqlite::Error> {
        let lock = write_lock(path);
        let db = {
            let _writer = lock.lock().unwrap_or_else(|e| e.into_inner());
            ErasableDb::open(path).map_err(|e| registry_error(e.to_string()))?
        };
        // Restrict the file before anything is written to it; SQLite gives
        // the `-wal` and `-shm` files the same mode.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(
                |e| {
                    registry_error(format!(
                        "restricting participation registry permissions to 0600: {e}"
                    ))
                },
            )?;
        }
        Self::with_db(Db::File(db), lock)
    }

    /// Open an in-memory store (useful for tests).
    pub fn open_in_memory() -> Result<Self, rusqlite::Error> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA secure_delete = ON;")?;
        Self::with_db(Db::Memory(conn), Arc::default())
    }

    // -- Key-updated event subscription --------------------------------------

    /// Register a callback to be invoked whenever a participation key's
    /// persisted state changes (insert, register, record, delete, or a
    /// voting-secret update).
    ///
    /// Mirrors go-algorand's registry pushing `updatingParticipationRecord`
    /// batches through its async write queue on every key update
    /// (`../go-algorand/data/account/participationRegistry.go`,
    /// `TestRegisterUpdatedEvent`). Multiple subscribers may be registered;
    /// each is invoked, in registration order, once per updated
    /// `ParticipationID`.
    pub fn subscribe_key_updated<F>(&self, callback: F)
    where
        F: Fn(ParticipationID) + Send + 'static,
    {
        self.key_updated_subscribers
            .lock()
            .unwrap()
            .push(Box::new(callback));
    }

    /// Notify all subscribers that `id`'s persisted state changed.
    fn notify_key_updated(&self, id: ParticipationID) {
        let subscribers = self.key_updated_subscribers.lock().unwrap();
        for callback in subscribers.iter() {
            callback(id);
        }
    }

    // -- Last-error state -----------------------------------------------------

    /// Record `message` as the most recent mutating-operation failure.
    fn set_last_error(&self, message: String) {
        *self.last_error.lock().unwrap() = Some(message);
    }

    /// Return the most recent mutating-operation error, if any, clearing it.
    ///
    /// Mirrors go-algorand's `participationDB.Flush`, which returns the
    /// latest error accumulated by the async write queue and resets it to
    /// `nil` so the next `Flush` doesn't re-report a stale failure
    /// (`../go-algorand/data/account/participationRegistry.go`,
    /// `TestFlushResetsLastError`). A second call with no intervening
    /// failure returns `None`.
    pub fn take_last_error(&self) -> Option<String> {
        self.last_error.lock().unwrap().take()
    }

    /// Run a mutating operation, recording its error (if any) via
    /// [`set_last_error`](Self::set_last_error) before propagating it.
    fn track_error<T>(&self, result: Result<T, rusqlite::Error>) -> Result<T, rusqlite::Error> {
        if let Err(ref e) = result {
            self.set_last_error(e.to_string());
        }
        result
    }

    // -- CRUD ---------------------------------------------------------------

    /// Insert a participation key, returning its computed `ParticipationID`.
    ///
    /// The VRF seed (32 bytes) is stored in the `vrf` column.
    /// Voting secrets are serialized via `OneTimeSignatureSecrets::to_msgpack()`
    /// and stored as a blob in the Rolling table.
    /// State proof secrets (if any) are stored as-is.
    ///
    /// Returns an error if a key with the same `ParticipationID` already exists
    /// (enforced by the UNIQUE constraint on `participationID`).
    pub fn insert(
        &self,
        participation: &Participation,
    ) -> Result<ParticipationID, rusqlite::Error> {
        let id = participation.id();
        let result = self.insert_impl(id, participation);
        let result = self.track_error(result);
        if result.is_ok() {
            self.notify_key_updated(id);
        }
        result
    }

    fn insert_impl(
        &self,
        id: ParticipationID,
        participation: &Participation,
    ) -> Result<ParticipationID, rusqlite::Error> {
        let vrf = encode_vrf_blob(&participation.vrf);
        let header = participation.voting.header().to_msgpack();

        // State proof: the SignerContext (without ephemeral keys) goes to the
        // Keysets table.
        let state_proof_blob: Option<Vec<u8>> = participation
            .state_proof_secrets
            .as_ref()
            .map(|s| s.to_msgpack());

        self.write(|tx| {
            let known: Option<i64> = tx
                .query_row(SELECT_PK, params![id.0.as_slice()], |row| row.get(0))
                .optional()?;
            if known.is_some() {
                // go's `ErrAlreadyInserted`; go's table has no constraint.
                return Err(rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT),
                    Some("these participation keys are already inserted".to_string()),
                ));
            }
            tx.execute(
                INSERT_KEYSET,
                params![
                    id.0.as_slice(),
                    participation.parent.0.as_slice(),
                    participation.first_valid.0 as i64,
                    participation.last_valid.0 as i64,
                    participation.key_dilution as i64,
                    vrf,
                    state_proof_blob,
                ],
            )?;
            let pk = tx.last_insert_rowid();
            tx.execute(INSERT_ROLLING, params![pk, header])?;
            voting_rows::insert(tx, pk, &participation.voting)?;

            // Persist individual state proof keys to the StateProofKeys table.
            if let Some(ref secrets) = participation.state_proof_secrets {
                Self::persist_state_proof_keys_in_tx(tx, pk, secrets)?;
            }
            Ok((id, true))
        })
    }

    /// Get a participation record by ID (metadata only, no secrets).
    pub fn get(
        &self,
        id: &ParticipationID,
    ) -> Result<Option<ParticipationRecord>, rusqlite::Error> {
        let sql = format!("{SELECT_RECORDS} WHERE k.participationID = ?1");
        self.conn
            .query_row(&sql, params![id.0.as_slice()], Self::scan_record)
            .optional()
    }

    /// Get all participation records (metadata only).
    pub fn get_all(&self) -> Result<Vec<ParticipationRecord>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(SELECT_RECORDS)?;
        let rows = stmt.query_map([], Self::scan_record)?;
        let mut records = Vec::new();
        for r in rows {
            records.push(r?);
        }
        Ok(records)
    }

    /// Get a full `Participation` (with signing-capable voting secrets) for a
    /// specific round.
    ///
    /// Queries both Keysets and Rolling tables by participation ID, filters by
    /// round range (`first_valid <= round <= last_valid`), assembles the
    /// voting secrets from the header and subkey rows, and decodes the
    /// msgpack VRF keys.
    ///
    /// Returns `None` if the key is not found, the round is outside the valid
    /// range, or the record was stored without VRF or voting secrets (go
    /// returns zero ones, which cannot sign either).
    pub fn get_for_round(
        &self,
        id: &ParticipationID,
        round: Round,
    ) -> Result<Option<Participation>, rusqlite::Error> {
        let sql = format!(
            "{SELECT_RECORDS} WHERE k.participationID = ?1 AND k.firstValidRound <= ?2 AND k.lastValidRound >= ?2"
        );
        let result = self
            .conn
            .query_row(&sql, params![id.0.as_slice(), round.0 as i64], |row| {
                let raw_account: Vec<u8> = row.get(1)?;
                let first_valid: i64 = row.get(2)?;
                let last_valid: i64 = row.get(3)?;
                let key_dilution: i64 = row.get(4)?;
                let raw_vrf: Option<Vec<u8>> = row.get(5)?;
                let raw_state_proof: Option<Vec<u8>> = row.get(6)?;
                let header: Option<Vec<u8>> = row.get(12)?;
                let pk: i64 = row.get(13)?;

                Ok((
                    raw_account,
                    first_valid,
                    last_valid,
                    key_dilution,
                    raw_vrf,
                    raw_state_proof,
                    header,
                    pk,
                ))
            })
            .optional()?;

        let (
            raw_account,
            first_valid,
            last_valid,
            key_dilution,
            raw_vrf,
            raw_state_proof,
            header,
            pk,
        ) = match result {
            Some(r) => r,
            None => return Ok(None),
        };

        let voting = match voting_rows::load(&self.conn, pk, header.as_deref())? {
            Some(voting) => voting,
            None => return Ok(None),
        };
        let Some(vrf) = decode_vrf(raw_vrf.as_deref())? else {
            return Ok(None);
        };

        // Reconstruct account address.
        if raw_account.len() != 32 {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                1,
                rusqlite::types::Type::Blob,
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "account address: expected 32 bytes, got {}",
                        raw_account.len()
                    ),
                )),
            ));
        }
        let mut parent = Address([0u8; 32]);
        parent.0.copy_from_slice(&raw_account);

        // Reconstruct state proof secrets from the SignerContext + StateProofKeys.
        let state_proof_secrets = match raw_state_proof {
            Some(ref blob) if !blob.is_empty() => {
                let (mut secrets, _) =
                    merklesig::Secrets::from_msgpack(blob).map_err(state_proof_error)?;
                let (offset, keys) = Self::restore_state_proof_keys(
                    &self.conn,
                    pk,
                    secrets.signer_context.first_valid,
                    secrets.signer_context.key_lifetime,
                )?;
                secrets.ephemeral_keys = keys;
                secrets.first_key_offset = offset;
                Some(secrets)
            }
            _ => None,
        };

        Ok(Some(Participation {
            parent,
            vrf,
            voting,
            first_valid: Round(first_valid as u64),
            last_valid: Round(last_valid as u64),
            key_dilution: key_dilution as u64,
            state_proof_secrets,
        }))
    }

    /// Get a full `Participation` with state-proof signing secrets for a
    /// specific round.
    ///
    /// Matches go's `participationDB.GetStateProofSecretsForRound`
    /// (`../go-algorand/data/account/participationRegistry.go:771`):
    /// resolves the record the same way [`get_for_round`](Self::get_for_round)
    /// does, then requires that its `state_proof_secrets` field be present.
    ///
    /// Returns [`GetStateProofSecretsError::RecordNotFound`] when no record
    /// exists for `id`, or `round` falls outside its validity window (the
    /// cases in which go's `GetForRound` would have returned
    /// `ErrParticipationIDNotFound` / `ErrRequestedRoundOutOfRange`), and
    /// [`GetStateProofSecretsError::StateProofVerifierNotFound`] when a
    /// record is found but carries no state-proof signing material — e.g.
    /// state proofs are disabled for this key, or the cached record's
    /// `StateProof` field was nil, mirroring go's
    /// `ErrStateProofVerifierNotFound`
    /// (`../go-algorand/data/account/participationRegistry.go:227`).
    pub fn get_state_proof_secrets_for_round(
        &self,
        id: &ParticipationID,
        round: Round,
    ) -> Result<Participation, GetStateProofSecretsError> {
        let participation = self
            .get_for_round(id, round)?
            .ok_or(GetStateProofSecretsError::RecordNotFound)?;
        if participation.state_proof_secrets.is_none() {
            return Err(GetStateProofSecretsError::StateProofVerifierNotFound(*id));
        }
        Ok(participation)
    }

    /// Bring the stored voting secrets of a participation key to the state of
    /// `secrets`, deleting the rows of the subkeys used since (go's
    /// `updateRollingFields`).
    ///
    /// Secrets behind the stored ones are refused: writing them would bring
    /// deleted keys back.
    pub fn update_voting_secrets(
        &self,
        id: &ParticipationID,
        secrets: &OneTimeSignatureSecrets,
    ) -> Result<(), rusqlite::Error> {
        let result = self.update_voting_secrets_impl(id, secrets);
        let result = self.track_error(result);
        if result.is_ok() {
            self.notify_key_updated(*id);
        }
        result
    }

    fn update_voting_secrets_impl(
        &self,
        id: &ParticipationID,
        secrets: &OneTimeSignatureSecrets,
    ) -> Result<(), rusqlite::Error> {
        self.write(|tx| {
            let pk: i64 = tx.query_row(SELECT_PK, params![id.0.as_slice()], |row| row.get(0))?;
            let raw = voting_rows::stored_header(tx, pk)?;
            // A record stored without voting secrets has nothing to keep up.
            if raw.as_ref().is_none_or(Vec::is_empty) && secrets.header() == VotingHeader::default()
            {
                return Ok(((), false));
            }
            let stored = voting_rows::decode_header(raw.as_deref()).map_err(|e| {
                registry_error(format!(
                    "stored voting header for key {id} is undecodable; refusing to rewrite \
                     voting rows from memory: {e}"
                ))
            })?;
            let synced = voting_rows::sync(tx, pk, &stored, secrets)?;
            if let Some(header) = synced.header {
                tx.execute(
                    "UPDATE Rolling SET votingHeader = ?1 WHERE pk = ?2",
                    params![header.to_msgpack(), pk],
                )?;
            }
            Ok(((), synced.bulk))
        })
    }

    /// Delete a participation key by ID. Returns `true` if a row was deleted.
    pub fn delete(&self, id: &ParticipationID) -> Result<bool, rusqlite::Error> {
        let result = self.delete_impl(id);
        let result = self.track_error(result);
        if matches!(result, Ok(true)) {
            self.notify_key_updated(*id);
        }
        result
    }

    fn delete_impl(&self, id: &ParticipationID) -> Result<bool, rusqlite::Error> {
        self.write(|tx| {
            let pk: Option<i64> = tx
                .query_row(SELECT_PK, params![id.0.as_slice()], |row| row.get(0))
                .optional()?;
            match pk {
                None => Ok((false, false)),
                Some(pk) => Ok((Self::delete_rows(tx, pk)? > 0, false)),
            }
        })
    }

    /// Every row of the record `pk`, returning the `Keysets` rows deleted.
    fn delete_rows(tx: &Connection, pk: i64) -> Result<usize, rusqlite::Error> {
        tx.execute(DELETE_STATE_PROOF_KEYS, params![pk])?;
        voting_rows::delete(tx, pk)?;
        tx.execute(DELETE_ROLLING, params![pk])?;
        tx.execute(DELETE_KEYSET, params![pk])
    }

    // -- Lifecycle operations -----------------------------------------------

    /// Delete all records where `lastValidRound < latest_round`.
    ///
    /// Returns the number of records deleted.
    pub fn delete_expired(&self, latest_round: Round) -> Result<usize, rusqlite::Error> {
        self.write(|tx| {
            let mut stmt = tx.prepare("SELECT k.pk FROM Keysets k WHERE k.lastValidRound < ?1")?;
            let pks: Vec<i64> = stmt
                .query_map(params![latest_round.0 as i64], |row| row.get(0))?
                .collect::<Result<Vec<_>, _>>()?;
            for &pk in &pks {
                Self::delete_rows(tx, pk)?;
            }
            Ok((pks.len(), false))
        })
    }

    /// Returns `true` if any key has a validity window overlapping `[from, to]`.
    pub fn has_live_keys(&self, from: Round, to: Round) -> Result<bool, rusqlite::Error> {
        let exists: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM Keysets WHERE lastValidRound >= ?1 AND firstValidRound <= ?2)",
            params![from.0 as i64, to.0 as i64],
            |row| row.get(0),
        )?;
        Ok(exists)
    }

    /// Register a key as active: set `effectiveFirst` and `effectiveLast`.
    ///
    /// Does nothing if the key is already active at `on_round`: go's
    /// `node.VotingKeys` registers every voting key every round.
    ///
    /// `on_round` must be within the key's `[firstValid, lastValid]` range.
    ///
    /// Matches Go's `Register` logic: deactivates any currently-active keys
    /// for the same account by setting their `effectiveLast = on_round - 1`.
    pub fn register(&self, id: &ParticipationID, on_round: Round) -> Result<(), rusqlite::Error> {
        let result = self.register_impl(id, on_round);
        match self.track_error(result) {
            Ok(None) => Ok(()),
            Ok(Some(deactivated)) => {
                // Mirrors go-algorand's `registerOp`, which pushes the whole
                // `updated` map (the newly-registered key plus every key it
                // deactivated) through the write queue as one key-updated
                // event batch (`TestRegisterUpdatedEvent`).
                self.notify_key_updated(*id);
                for other in deactivated {
                    self.notify_key_updated(other);
                }
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Implementation of [`register`](Self::register). Returns `None` if the
    /// key was already active, so nothing was written, else the list of other `ParticipationID`s (for the same account) that were
    /// deactivated as a side effect, so the caller can fire a key-updated
    /// notification for each of them too.
    fn register_impl(
        &self,
        id: &ParticipationID,
        on_round: Round,
    ) -> Result<Option<Vec<ParticipationID>>, rusqlite::Error> {
        // go's `Register` looks at its cache first: a key that is already
        // active must not wait for a writer.
        let active: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM Keysets k INNER JOIN Rolling r ON k.pk = r.pk
               WHERE k.participationID = ?1
                 AND r.effectiveLastRound != 0
                 AND r.effectiveFirstRound <= ?2
                 AND ?2 <= r.effectiveLastRound)",
            params![id.0.as_slice(), on_round.0 as i64],
            |row| row.get(0),
        )?;
        if active {
            return Ok(None);
        }
        self.write(|tx| Ok((Self::register_in_tx(tx, id, on_round)?, false)))
    }

    fn register_in_tx(
        tx: &Connection,
        id: &ParticipationID,
        on_round: Round,
    ) -> Result<Option<Vec<ParticipationID>>, rusqlite::Error> {
        let pk: Option<i64> = tx
            .query_row(SELECT_PK, params![id.0.as_slice()], |row| row.get(0))
            .optional()?;

        let pk = match pk {
            Some(pk) => pk,
            None => {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
        };

        // Look up first/last valid and account for range check.
        let (first_valid, last_valid, account_blob): (i64, i64, Vec<u8>) = tx.query_row(
            "SELECT firstValidRound, lastValidRound, account FROM Keysets WHERE pk = ?1",
            params![pk],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;

        let on = on_round.0 as i64;
        // go's `recordActive`
        let active: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM Rolling WHERE pk = ?1
               AND effectiveLastRound != 0
               AND effectiveFirstRound <= ?2
               AND ?2 <= effectiveLastRound)",
            params![pk, on],
            |row| row.get(0),
        )?;
        if active {
            return Ok(None);
        }

        if on < first_valid || on > last_valid {
            return Err(rusqlite::Error::InvalidParameterName(format!(
                "round {} outside valid range [{}, {}]",
                on, first_valid, last_valid,
            )));
        }

        // Find other currently-active keys for the same account that this
        // registration will deactivate, so we can report their IDs.
        // A key is "active" if effectiveLastRound != 0 AND effectiveFirstRound <= on
        // AND on <= effectiveLastRound.
        let mut stmt = tx.prepare(
            "SELECT k.participationID FROM Keysets k
             INNER JOIN Rolling r ON k.pk = r.pk
             WHERE k.account = ?1
               AND k.pk != ?2
               AND r.effectiveLastRound IS NOT NULL
               AND r.effectiveLastRound != 0
               AND r.effectiveFirstRound <= ?3
               AND ?3 <= r.effectiveLastRound",
        )?;
        let deactivated: Vec<ParticipationID> = stmt
            .query_map(params![account_blob, pk, on], |row| {
                let raw: Vec<u8> = row.get(0)?;
                let mut buf = [0u8; 32];
                if raw.len() == 32 {
                    buf.copy_from_slice(&raw);
                }
                Ok(ParticipationID(buf))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        // Deactivate those keys.
        tx.execute(
            "UPDATE Rolling SET effectiveLastRound = ?1
             WHERE pk IN (
                 SELECT k.pk FROM Keysets k
                 INNER JOIN Rolling r ON k.pk = r.pk
                 WHERE k.account = ?2
                   AND k.pk != ?3
                   AND r.effectiveLastRound IS NOT NULL
                   AND r.effectiveLastRound != 0
                   AND r.effectiveFirstRound <= ?4
                   AND ?4 <= r.effectiveLastRound
             )",
            params![on - 1, account_blob, pk, on],
        )?;

        // Mark the new key as registered.
        tx.execute(
            "UPDATE Rolling SET effectiveFirstRound = ?1, effectiveLastRound = ?2 WHERE pk = ?3",
            params![on, last_valid, pk],
        )?;

        Ok(Some(deactivated))
    }

    /// Record that a participation action was taken for a key at a given round.
    pub fn record(
        &self,
        id: &ParticipationID,
        round: Round,
        action: ParticipationAction,
    ) -> Result<(), rusqlite::Error> {
        let result = self.record_impl(id, round, action);
        let result = self.track_error(result);
        if result.is_ok() {
            self.notify_key_updated(*id);
        }
        result
    }

    fn record_impl(
        &self,
        id: &ParticipationID,
        round: Round,
        action: ParticipationAction,
    ) -> Result<(), rusqlite::Error> {
        let pk: Option<i64> = self
            .conn
            .query_row(SELECT_PK, params![id.0.as_slice()], |row| row.get(0))
            .optional()?;

        let pk = match pk {
            Some(pk) => pk,
            None => {
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
        };

        let round_val = round.0 as i64;
        let sql = match action {
            ParticipationAction::Vote => "UPDATE Rolling SET lastVoteRound = ?1 WHERE pk = ?2",
            ParticipationAction::BlockProposal => {
                "UPDATE Rolling SET lastBlockProposalRound = ?1 WHERE pk = ?2"
            }
            ParticipationAction::StateProof => {
                "UPDATE Rolling SET lastStateProofRound = ?1 WHERE pk = ?2"
            }
        };

        self.write(|tx| {
            tx.execute(sql, params![round_val, pk])?;
            Ok(((), false))
        })
    }

    // -- Filtered queries ---------------------------------------------------

    /// Get the participation records valid at a voting round, in insertion order.
    ///
    /// Matches go's `AccountManager.Keys(rnd)`, which looks at the validity
    /// range only. The effective window that [`Self::register`] sets says which
    /// key [`Self::record_for_account`] updates; it must not decide here, as it
    /// starts at the round in which a key votes for the first time.
    pub fn get_for_voting_round(
        &self,
        voting_round: Round,
    ) -> Result<Vec<ParticipationRecord>, rusqlite::Error> {
        let sql = format!(
            "{SELECT_RECORDS} WHERE k.firstValidRound <= ?1 AND k.lastValidRound >= ?1 ORDER BY k.pk"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params![voting_round.0 as i64], Self::scan_record)?;
        let mut records = Vec::new();
        for r in rows {
            records.push(r?);
        }
        Ok(records)
    }

    /// Record a participation action for an account, resolving the active key.
    ///
    /// Finds the active participation key for `account` at `round` (where
    /// `effectiveFirst <= round <= effectiveLast`), then records the action.
    ///
    /// Returns an error if no active key is found or multiple active keys exist.
    ///
    /// Matches Go's `Record(account, round, action)`.
    pub fn record_for_account(
        &self,
        account: &Address,
        round: Round,
        action: ParticipationAction,
    ) -> Result<(), rusqlite::Error> {
        let result = self.record_for_account_impl(account, round, action);
        let result = self.track_error(result);
        match result {
            Ok(Some(id)) => {
                self.notify_key_updated(id);
                Ok(())
            }
            Ok(None) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn record_for_account_impl(
        &self,
        account: &Address,
        round: Round,
        action: ParticipationAction,
    ) -> Result<Option<ParticipationID>, rusqlite::Error> {
        let sql = "SELECT k.pk, k.participationID FROM Keysets k
                   INNER JOIN Rolling r ON k.pk = r.pk
                   WHERE k.account = ?1
                     AND r.effectiveLastRound IS NOT NULL
                     AND r.effectiveLastRound != 0
                     AND r.effectiveFirstRound <= ?2
                     AND ?2 <= r.effectiveLastRound";
        let mut stmt = self.conn.prepare(sql)?;
        let matches: Vec<(i64, Vec<u8>)> = stmt
            .query_map(params![account.0.as_slice(), round.0 as i64], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let (pk, id) = match matches.len() {
            0 => {
                // No active key for this account — no-op per Go behavior.
                return Ok(None);
            }
            1 => matches.into_iter().next().unwrap(),
            _ => {
                // Multiple active keys is a bug — return error like Go.
                return Err(rusqlite::Error::QueryReturnedNoRows);
            }
        };

        let round_val = round.0 as i64;
        let update_sql = match action {
            ParticipationAction::Vote => "UPDATE Rolling SET lastVoteRound = ?1 WHERE pk = ?2",
            ParticipationAction::BlockProposal => {
                "UPDATE Rolling SET lastBlockProposalRound = ?1 WHERE pk = ?2"
            }
            ParticipationAction::StateProof => {
                "UPDATE Rolling SET lastStateProofRound = ?1 WHERE pk = ?2"
            }
        };

        self.write(|tx| {
            tx.execute(update_sql, params![round_val, pk])?;
            Ok(((), false))
        })?;

        let mut id_buf = [0u8; 32];
        if id.len() == 32 {
            id_buf.copy_from_slice(&id);
        }
        Ok(Some(ParticipationID(id_buf)))
    }

    // -- State proof key persistence ----------------------------------------

    /// Persist individual Falcon keys from a `Secrets` to the `StateProofKeys`
    /// table, one row per key-round.
    ///
    /// Each key is stored as its msgpack-encoded `FalconSigner` blob.
    /// Matches Go's `Secrets.Persist()` in `persistentMerkleSignatureScheme.go`.
    fn persist_state_proof_keys_in_tx(
        tx: &Connection,
        pk: i64,
        secrets: &merklesig::Secrets,
    ) -> Result<(), rusqlite::Error> {
        if secrets.signer_context.key_lifetime == 0 {
            return Ok(());
        }

        let mut round = index_to_round(
            secrets.signer_context.first_valid,
            secrets.signer_context.key_lifetime,
            0,
        );

        for key in &secrets.ephemeral_keys {
            let key_blob = key.to_msgpack();
            tx.execute(INSERT_STATE_PROOF_KEY, params![pk, round as i64, key_blob])?;
            round += secrets.signer_context.key_lifetime;
        }

        Ok(())
    }

    /// Restore all Falcon keys from the `StateProofKeys` table for the given
    /// internal primary key.
    ///
    /// Returns `(first_key_offset, keys)` where `first_key_offset` is the
    /// index of the first returned key relative to the original dense array
    /// (the array that starts at `round_to_index(first_valid, …, 0)`).
    /// Keys are ordered by round (ascending), matching Go's
    /// `Secrets.RestoreAllSecrets()`.
    ///
    /// After pruning via `delete_state_proof_keys_before`, the earliest
    /// remaining key may correspond to a later index than 0.  The offset
    /// is stored on `Secrets.first_key_offset` so that `get_key()` can
    /// translate a round-based index to the correct position in the
    /// (now shorter) vector without padding with dummy entries.
    fn restore_state_proof_keys(
        conn: &Connection,
        pk: i64,
        first_valid: u64,
        key_lifetime: u64,
    ) -> Result<(u64, Vec<FalconSigner>), rusqlite::Error> {
        let mut stmt = conn.prepare(SELECT_STATE_PROOF_KEYS)?;
        let rows = stmt.query_map(params![pk], |row| {
            let round: i64 = row.get(0)?;
            let key_blob: Vec<u8> = row.get(1)?;
            Ok((round as u64, key_blob))
        })?;

        let mut round_keys: Vec<(u64, FalconSigner)> = Vec::new();
        for row in rows {
            let (round, key_blob) = row?;
            let (signer, _) = FalconSigner::from_msgpack(&key_blob).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    0,
                    rusqlite::types::Type::Blob,
                    Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
                )
            })?;
            round_keys.push((round, signer));
        }

        if round_keys.is_empty() || key_lifetime == 0 {
            let keys = round_keys.into_iter().map(|(_, k)| k).collect();
            return Ok((0, keys));
        }

        // Compute how many index positions precede the first remaining key.
        let first_remaining_round = round_keys[0].0;
        let first_key_offset =
            merklesig::round_to_index(first_valid, first_remaining_round, key_lifetime);

        let keys = round_keys.into_iter().map(|(_, k)| k).collect();
        Ok((first_key_offset, keys))
    }

    /// Delete state proof keys for rounds before the given round.
    ///
    /// This is used for forward-secure deletion of state proof keys.
    /// Matches Go's `DeleteStateProofKeys(id, round)`.
    pub fn delete_state_proof_keys_before(
        &self,
        id: &ParticipationID,
        round: Round,
    ) -> Result<usize, rusqlite::Error> {
        let pk: Option<i64> = self
            .conn
            .query_row(SELECT_PK, params![id.0.as_slice()], |row| row.get(0))
            .optional()?;

        match pk {
            None => Ok(0),
            Some(pk) => self.write(|tx| {
                let deleted =
                    tx.execute(DELETE_STATE_PROOF_KEYS_BEFORE, params![pk, round.0 as i64])?;
                Ok((deleted, false))
            }),
        }
    }

    /// Append state proof keys carrying explicit rounds (a `(round, signer)`
    /// slice) to an existing participation key.
    ///
    /// Unlike [`append_state_proof_keys`](Self::append_state_proof_keys), which
    /// recomputes each round from the existing key count, this preserves the
    /// round attached to each key. It mirrors go-algorand's
    /// `appendKeysOp.apply` (`data/account/registeryDbOps.go:268`), which
    /// inserts `(pk, key.Round, encode(key.Key))` verbatim from the
    /// `StateProofKeys` (`[]KeyRoundPair`) wire body.
    ///
    /// Returns `Ok(false)` when no record matches `id` (matches Go's silent
    /// `sql.ErrNoRows` → "nothing to do" branch); `Ok(true)` once the keys are
    /// inserted.
    pub fn append_state_proof_keys_with_rounds(
        &self,
        id: &ParticipationID,
        keys: &[(u64, FalconSigner)],
    ) -> Result<bool, rusqlite::Error> {
        if keys.is_empty() {
            return Ok(false);
        }

        let pk: Option<i64> = self
            .conn
            .query_row(SELECT_PK, params![id.0.as_slice()], |row| row.get(0))
            .optional()?;
        let pk = match pk {
            Some(pk) => pk,
            None => return Ok(false),
        };

        self.write(|tx| {
            for (round, key) in keys {
                let key_blob = key.to_msgpack();
                tx.execute(INSERT_STATE_PROOF_KEY, params![pk, *round as i64, key_blob])?;
            }
            Ok((true, true))
        })
    }

    // -- Internal helpers ---------------------------------------------------

    /// Scan a single row from the joined `Keysets`/`Rolling` query into a
    /// `ParticipationRecord`.
    fn scan_record(row: &rusqlite::Row<'_>) -> Result<ParticipationRecord, rusqlite::Error> {
        // Column indices match SELECT_RECORDS:
        //  0: participationID  1: account  2: firstValidRound  3: lastValidRound
        //  4: keyDilution  5: vrf  6: stateProof
        //  7: lastVoteRound  8: lastBlockProposalRound  9: lastStateProofRound
        // 10: effectiveFirstRound  11: effectiveLastRound  12: votingHeader

        let raw_id: Vec<u8> = row.get(0)?;
        let raw_account: Vec<u8> = row.get(1)?;
        let first_valid: i64 = row.get(2)?;
        let last_valid: i64 = row.get(3)?;
        let key_dilution: i64 = row.get(4)?;
        let raw_vrf: Option<Vec<u8>> = row.get(5)?;
        let raw_state_proof: Option<Vec<u8>> = row.get(6)?;
        let last_vote: Option<i64> = row.get(7)?;
        let last_block_proposal: Option<i64> = row.get(8)?;
        let last_state_proof: Option<i64> = row.get(9)?;
        let effective_first: Option<i64> = row.get(10)?;
        let effective_last: Option<i64> = row.get(11)?;
        let raw_header: Option<Vec<u8>> = row.get(12)?;

        let mut participation_id = [0u8; 32];
        if raw_id.len() == 32 {
            participation_id.copy_from_slice(&raw_id);
        }

        let mut account = Address([0u8; 32]);
        if raw_account.len() == 32 {
            account.0.copy_from_slice(&raw_account);
        }

        // go lists a record stored without secrets with zero keys: its
        // cache hands out `Duplicate()` copies, which are never nil.
        let vrf_public_key =
            Some(decode_vrf(raw_vrf.as_deref())?.map_or(VrfPubkey([0; 32]), |vrf| vrf.pk));

        let state_proof_verifier = match raw_state_proof {
            Some(ref blob) if !blob.is_empty() => {
                let (ctx, _) =
                    merklesig::SignerContext::from_msgpack(blob).map_err(state_proof_error)?;
                Some(ctx.get_verifier())
            }
            _ => None,
        };

        // The OTS verifier (vote id) is in the voting header.
        let vote_id = match raw_header {
            Some(ref blob) if !blob.is_empty() => {
                Some(voting_rows::decode_header(Some(blob))?.verifier)
            }
            _ => Some([0; 32]),
        };

        Ok(ParticipationRecord {
            participation_id: ParticipationID(participation_id),
            account,
            first_valid: Round(first_valid as u64),
            last_valid: Round(last_valid as u64),
            key_dilution: key_dilution as u64,
            last_vote: Round(last_vote.unwrap_or(0) as u64),
            last_block_proposal: Round(last_block_proposal.unwrap_or(0) as u64),
            last_state_proof: Round(last_state_proof.unwrap_or(0) as u64),
            effective_first: Round(effective_first.unwrap_or(0) as u64),
            effective_last: Round(effective_last.unwrap_or(0) as u64),
            vrf_public_key,
            vote_id,
            state_proof_verifier,
        })
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper to create a test `Participation` key.
    fn make_test_participation(
        seed_byte: u8,
        first: u64,
        last: u64,
        dilution: u64,
    ) -> Participation {
        let vrf = VrfKeypair::from_seed([seed_byte; 32]);
        let voting = OneTimeSignatureSecrets::generate(0, 10);
        Participation {
            parent: Address([seed_byte; 32]),
            vrf,
            voting,
            first_valid: Round(first),
            last_valid: Round(last),
            key_dilution: dilution,
            state_proof_secrets: None,
        }
    }

    // -- go `data/account/walErase_test.go`: no retired subkey is recoverable
    // from the registry file or its journal / write-ahead log ---------------

    /// The 32-byte seed of every ephemeral subkey in an encoded voting blob:
    /// the msgpack `SK` key followed by the header of a 64-byte bin (the
    /// ed25519 private key, whose first half is the seed). go's detector,
    /// `subkeySeedMarker`.
    fn subkey_seeds(voting: &OneTimeSignatureSecrets) -> std::collections::HashSet<Vec<u8>> {
        const MARKER: [u8; 5] = [0xa2, b'S', b'K', 0xc4, 0x40];
        let blob = voting.to_msgpack();
        let mut seeds = std::collections::HashSet::new();
        let mut i = 0;
        while i + MARKER.len() + 32 <= blob.len() {
            if blob[i..i + MARKER.len()] == MARKER {
                seeds.insert(blob[i + MARKER.len()..i + MARKER.len() + 32].to_vec());
                i += MARKER.len() + 32;
            } else {
                i += 1;
            }
        }
        seeds
    }

    /// How many of `seeds` appear in the database file or any of its sidecar
    /// files (`-wal`, `-journal`).
    fn seeds_on_disk(db: &Path, seeds: &std::collections::HashSet<Vec<u8>>) -> usize {
        let mut found = 0;
        for suffix in ["", "-wal", "-journal"] {
            let mut name = db.as_os_str().to_owned();
            name.push(suffix);
            let Ok(data) = std::fs::read(std::path::PathBuf::from(name)) else {
                continue;
            };
            for seed in seeds {
                if data.windows(seed.len()).any(|w| w == seed.as_slice()) {
                    found += 1;
                }
            }
        }
        found
    }

    #[test]
    fn retired_subkeys_are_not_recoverable_from_the_registry_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.sqlite");
        let store = ParticipationStore::open(&path).unwrap();

        let dilution = 10;
        let mut part = make_test_participation(1, 1, 309, dilution);
        part.voting = OneTimeSignatureSecrets::generate(0, 31);
        part.voting.delete_before(37, dilution);
        let id = store.insert(&part).unwrap();
        let mut live = subkey_seeds(&part.voting);
        assert!(
            !live.is_empty(),
            "the SK marker no longer matches the encoding"
        );
        // the detector must see live subkeys, else finding no retired one is vacuous
        assert_eq!(seeds_on_disk(&path, &live), live.len());

        let mut retired = std::collections::HashSet::new();
        for round in (38..=82).chain([150, 300, 309]) {
            part.voting.delete_before(round, dilution);
            store.update_voting_secrets(&id, &part.voting).unwrap();
            let now = subkey_seeds(&part.voting);
            retired.extend(live.difference(&now).cloned());
            live = now;
            assert_eq!(
                seeds_on_disk(&path, &retired),
                0,
                "a retired subkey is recoverable after round {round}"
            );
        }
        assert!(retired.len() > 60, "{} retired", retired.len());

        // deleting a live key retires every subkey it had
        let mut part2 = make_test_participation(2, 1, 309, dilution);
        part2.voting = OneTimeSignatureSecrets::generate(0, 31);
        let id2 = store.insert(&part2).unwrap();
        let seeds2 = subkey_seeds(&part2.voting);
        assert_eq!(seeds_on_disk(&path, &seeds2), seeds2.len());
        assert!(store.delete(&id2).unwrap());
        assert_eq!(
            seeds_on_disk(&path, &seeds2),
            0,
            "a deleted key's subkeys are recoverable"
        );
    }

    #[test]
    fn roundtrip_insert_get() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation(1, 100, 1000, 32);
        let expected_id = part.id();

        let id = store.insert(&part).unwrap();
        assert_eq!(id, expected_id);

        let record = store.get(&id).unwrap().expect("should find record");
        assert_eq!(record.participation_id, id);
        assert_eq!(record.account, Address([1u8; 32]));
        assert_eq!(record.first_valid, Round(100));
        assert_eq!(record.last_valid, Round(1000));
        assert_eq!(record.key_dilution, 32);
        assert_eq!(record.last_vote, Round(0));
        assert_eq!(record.last_block_proposal, Round(0));

        // VRF public key should be reconstructed from seed.
        let expected_pk = VrfKeypair::from_seed([1u8; 32]).pk;
        assert_eq!(record.vrf_public_key, Some(expected_pk));
    }

    #[test]
    fn get_nonexistent_returns_none() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let id = ParticipationID([99u8; 32]);
        assert!(store.get(&id).unwrap().is_none());
    }

    #[test]
    fn get_all() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let p1 = make_test_participation(1, 100, 200, 10);
        let p2 = make_test_participation(2, 300, 400, 20);

        store.insert(&p1).unwrap();
        store.insert(&p2).unwrap();

        let all = store.get_all().unwrap();
        assert_eq!(all.len(), 2);
    }

    #[test]
    fn delete_key() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation(3, 100, 200, 10);
        let id = store.insert(&part).unwrap();

        assert!(store.get(&id).unwrap().is_some());
        let deleted = store.delete(&id).unwrap();
        assert!(deleted);
        assert!(store.get(&id).unwrap().is_none());
    }

    #[test]
    fn delete_nonexistent_returns_false() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let id = ParticipationID([42u8; 32]);
        assert!(!store.delete(&id).unwrap());
    }

    #[test]
    fn delete_expired_removes_old_keys() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let old = make_test_participation(1, 10, 50, 5);
        let current = make_test_participation(2, 100, 200, 10);

        store.insert(&old).unwrap();
        store.insert(&current).unwrap();

        // Delete keys expired before round 100.
        let count = store.delete_expired(Round(100)).unwrap();
        assert_eq!(count, 1);

        let all = store.get_all().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].account, Address([2u8; 32]));
    }

    /// Mirrors go's `TestParticipation_CleanupTablesAfterDeleteExpired`
    /// exactly: after `DeleteExpired`, the go test queries the raw SQLite
    /// `Keysets`/`Rolling`/`stateproofkeys` tables directly and asserts each
    /// is empty (`count(*) == 0`), not just that the higher-level API no
    /// longer returns the record. `delete_expired_removes_old_keys` above
    /// only checks the latter via `get_all()`. This strengthens coverage to
    /// the same raw-table-emptiness assertion go makes, including state
    /// proof keys (which go's loop also inserts via `AppendKeys`).
    #[test]
    fn delete_expired_empties_all_backing_tables() {
        let store = ParticipationStore::open_in_memory().unwrap();
        for i in 10u8..20 {
            let part = make_test_participation_with_state_proof(
                i,
                i as u64,
                i as u64 + merklesig::KEY_LIFETIME_DEFAULT,
                1,
            );
            store.insert(&part).unwrap();
        }

        let rows = |table: &str| -> i64 {
            let sql = format!("SELECT count(*) FROM {table}");
            store.conn.query_row(&sql, [], |row| row.get(0)).unwrap()
        };
        assert!(rows("VotingBatches") > 0);

        let latest_round = 10 + merklesig::KEY_LIFETIME_DEFAULT * 20;
        let deleted = store.delete_expired(Round(latest_round)).unwrap();
        assert_eq!(deleted, 10);

        let keysets_count: i64 = store
            .conn
            .query_row("SELECT count(*) FROM Keysets", [], |row| row.get(0))
            .unwrap();
        assert_eq!(keysets_count, 0);

        let rolling_count: i64 = store
            .conn
            .query_row("SELECT count(*) FROM Rolling", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rolling_count, 0);

        let state_proof_count: i64 = store
            .conn
            .query_row("SELECT count(*) FROM StateProofKeys", [], |row| row.get(0))
            .unwrap();
        assert_eq!(state_proof_count, 0);
        assert_eq!((rows("VotingBatches"), rows("VotingOffsets")), (0, 0));
    }

    #[test]
    fn has_live_keys_basic() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation(1, 100, 200, 10);
        store.insert(&part).unwrap();

        assert!(store.has_live_keys(Round(100), Round(200)).unwrap());
        assert!(store.has_live_keys(Round(150), Round(180)).unwrap());
        assert!(store.has_live_keys(Round(50), Round(150)).unwrap());
        assert!(!store.has_live_keys(Round(201), Round(300)).unwrap());
        assert!(!store.has_live_keys(Round(1), Round(99)).unwrap());
    }

    #[test]
    fn register_updates_effective_rounds() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation(1, 100, 200, 10);
        let id = store.insert(&part).unwrap();

        store.register(&id, Round(150)).unwrap();

        let record = store.get(&id).unwrap().unwrap();
        assert_eq!(record.effective_first, Round(150));
        assert_eq!(record.effective_last, Round(200));
    }

    /// go's `TestParticipation_RegisterActiveDoesNotWaitForWriteQueue`:
    /// registering a key that is already active, as `node.VotingKeys` does
    /// every round, changes nothing and does not wait for a writer.
    #[test]
    fn register_of_an_active_key_does_not_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.sqlite");
        let store = ParticipationStore::open(&path).unwrap();
        let id = store
            .insert(&make_test_participation(1, 1, 20, 10))
            .unwrap();
        store.register(&id, Round(5)).unwrap();

        let updates = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&updates);
        store.subscribe_key_updated(move |_| {
            counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        });

        // another connection holds the write lock, so any write here fails
        let writer = Connection::open(&path).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        store
            .conn
            .busy_timeout(std::time::Duration::from_millis(0))
            .unwrap();
        for round in [5, 6, 20] {
            store.register(&id, Round(round)).unwrap();
        }
        let record = store.get(&id).unwrap().unwrap();
        assert_eq!(record.effective_first, Round(5));
        assert_eq!(record.effective_last, Round(20));
        assert_eq!(updates.load(std::sync::atomic::Ordering::Relaxed), 0);

        // a round before the active window is not covered: that is a write
        assert!(store.register(&id, Round(4)).is_err());
        writer.execute_batch("ROLLBACK").unwrap();
        store.register(&id, Round(4)).unwrap();
        let record = store.get(&id).unwrap().unwrap();
        assert_eq!(record.effective_first, Round(4));
        assert_eq!(updates.load(std::sync::atomic::Ordering::Relaxed), 1);
    }

    #[test]
    fn register_out_of_range_fails() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation(1, 100, 200, 10);
        let id = store.insert(&part).unwrap();

        // Round 50 is before firstValid=100.
        assert!(store.register(&id, Round(50)).is_err());
        // Round 300 is after lastValid=200.
        assert!(store.register(&id, Round(300)).is_err());
    }

    /// Mirrors go's `TestParticipation_RegisterInvalidID`
    /// (`data/account/participationRegistry_test.go:421`): registering a
    /// `ParticipationID` that was never inserted fails with
    /// `ErrParticipationIDNotFound` (`register_impl`'s `SELECT_PK` lookup
    /// returns no rows, surfaced as `rusqlite::Error::QueryReturnedNoRows`).
    #[test]
    fn register_unknown_id_fails() {
        let store = ParticipationStore::open_in_memory().unwrap();
        // Never inserted into the store.
        let part = make_test_participation(0, 250_000, 3_000_000, 0);
        let unknown_id = part.id();

        let err = store.register(&unknown_id, Round(10_000_000)).unwrap_err();
        assert!(
            matches!(err, rusqlite::Error::QueryReturnedNoRows),
            "expected QueryReturnedNoRows for an unregistered ID, got: {err:?}"
        );
    }

    #[test]
    fn record_vote_and_block_proposal() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation(1, 100, 200, 10);
        let id = store.insert(&part).unwrap();

        store
            .record(&id, Round(110), ParticipationAction::Vote)
            .unwrap();
        store
            .record(&id, Round(120), ParticipationAction::BlockProposal)
            .unwrap();
        store
            .record(&id, Round(130), ParticipationAction::StateProof)
            .unwrap();

        let record = store.get(&id).unwrap().unwrap();
        assert_eq!(record.last_vote, Round(110));
        assert_eq!(record.last_block_proposal, Round(120));
        assert_eq!(record.last_state_proof, Round(130));
    }

    #[test]
    fn insert_duplicate_participation_id_fails() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation(1, 100, 200, 10);
        store.insert(&part).unwrap();
        // Same participation key inserted again should fail due to UNIQUE constraint.
        assert!(store.insert(&part).is_err());
    }

    #[test]
    fn register_deactivates_other_keys_for_same_account() {
        let store = ParticipationStore::open_in_memory().unwrap();
        // Two keys for the same account (same seed_byte = same address).
        let p1 = make_test_participation(1, 100, 300, 10);
        let p2 = Participation {
            parent: Address([1u8; 32]),
            vrf: VrfKeypair::from_seed([2u8; 32]),
            voting: algo_consensus_crypto::OneTimeSignatureSecrets::generate(0, 10),
            first_valid: Round(200),
            last_valid: Round(400),
            key_dilution: 10,
            state_proof_secrets: None,
        };
        let id1 = store.insert(&p1).unwrap();
        let id2 = store.insert(&p2).unwrap();

        // Register first key at round 150.
        store.register(&id1, Round(150)).unwrap();
        let r1 = store.get(&id1).unwrap().unwrap();
        assert_eq!(r1.effective_first, Round(150));
        assert_eq!(r1.effective_last, Round(300));

        // Register second key at round 200 — should deactivate first key.
        store.register(&id2, Round(200)).unwrap();

        let r1 = store.get(&id1).unwrap().unwrap();
        assert_eq!(r1.effective_last, Round(199)); // deactivated: on - 1

        let r2 = store.get(&id2).unwrap().unwrap();
        assert_eq!(r2.effective_first, Round(200));
        assert_eq!(r2.effective_last, Round(400));
    }

    #[test]
    fn record_for_account_with_active_key() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation(1, 100, 200, 10);
        let id = store.insert(&part).unwrap();
        store.register(&id, Round(100)).unwrap();

        // Record via address lookup.
        store
            .record_for_account(&Address([1u8; 32]), Round(150), ParticipationAction::Vote)
            .unwrap();

        let record = store.get(&id).unwrap().unwrap();
        assert_eq!(record.last_vote, Round(150));
    }

    #[test]
    fn record_for_account_no_active_key_is_noop() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation(1, 100, 200, 10);
        store.insert(&part).unwrap();
        // Key not registered — record_for_account should be a no-op.
        store
            .record_for_account(&Address([1u8; 32]), Round(150), ParticipationAction::Vote)
            .unwrap();
    }

    /// Mirrors the out-of-range half of go's
    /// `TestParticipation_RecordInvalidActionAndOutOfRange`
    /// (`data/account/participationRegistry_test.go:506`): recording past a
    /// key's `lastValidRound` (here, `register`'s `on - 1` deactivation
    /// round) finds no active key and is a no-op, exactly like recording for
    /// an account that was never registered
    /// (`record_for_account_no_active_key_is_noop`). Go's own test also
    /// asserts an unknown-action-variant error at valid rounds, which has no
    /// algod-rust analog since `ParticipationAction` is a closed Rust enum —
    /// an invalid discriminant simply can't be constructed.
    #[test]
    fn record_for_account_round_past_last_valid_is_noop() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation(1, 0, 3_000_000, 0);
        let id = store.insert(&part).unwrap();
        store.register(&id, Round(0)).unwrap();

        // Round 3_000_001 is one past lastValidRound=3_000_000 — no active
        // key covers it, so recording is a silent no-op (matches go's
        // ErrActiveKeyNotFound-at-the-caller-level semantics: nothing to
        // update).
        store
            .record_for_account(
                &Address([1u8; 32]),
                Round(3_000_001),
                ParticipationAction::Vote,
            )
            .unwrap();

        let record = store.get(&id).unwrap().unwrap();
        assert_eq!(
            record.last_vote,
            Round(0),
            "out-of-range record() must not touch lastVoteRound"
        );
    }

    /// Mirrors go's `TestParticipation_RecordMultipleUpdates`
    /// (`data/account/participationRegistry_test.go:540`): if the DB ends up
    /// in an inconsistent state with two keys simultaneously "active"
    /// (overlapping `effectiveFirstRound..effectiveLastRound`) for the same
    /// account, `Record`/`record_for_account` must refuse to guess which one
    /// to update rather than silently updating one or both. Go surfaces this
    /// as `ErrMultipleValidKeys`; algod-rust's `record_for_account_impl`
    /// detects the same `matches.len() > 1` condition and returns an error
    /// instead of updating anything.
    #[test]
    fn record_for_account_multiple_active_keys_errors() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let p1 = make_test_participation(1, 0, 3_000_000, 0);
        let p2 = Participation {
            parent: Address([1u8; 32]),
            vrf: VrfKeypair::from_seed([2u8; 32]),
            voting: algo_consensus_crypto::OneTimeSignatureSecrets::generate(0, 10),
            first_valid: Round(1),
            last_valid: Round(3_000_000),
            key_dilution: 0,
            state_proof_secrets: None,
        };
        let id1 = store.insert(&p1).unwrap();
        let id2 = store.insert(&p2).unwrap();

        // Register the first key normally.
        store.register(&id1, Round(0)).unwrap();

        // Force the DB into an inconsistent state by directly activating the
        // second key over the same round range, bypassing `register`'s
        // deactivation-of-others logic (mirrors go's test tampering with the
        // registry's private cache to simulate DB corruption).
        store
            .conn
            .execute(
                "UPDATE Rolling SET effectiveFirstRound = ?1, effectiveLastRound = ?2
                 WHERE pk = (SELECT pk FROM Keysets WHERE participationID = ?3)",
                params![
                    p2.first_valid.0 as i64,
                    p2.last_valid.0 as i64,
                    id2.0.as_slice()
                ],
            )
            .unwrap();

        // Sanity: both records are now active at round 5000.
        let r1 = store.get(&id1).unwrap().unwrap();
        let r2 = store.get(&id2).unwrap().unwrap();
        assert!(r1.effective_first.0 <= 5000 && 5000 <= r1.effective_last.0);
        assert!(r2.effective_first.0 <= 5000 && 5000 <= r2.effective_last.0);

        let err = store
            .record_for_account(&Address([1u8; 32]), Round(5000), ParticipationAction::Vote)
            .unwrap_err();
        assert!(
            matches!(err, rusqlite::Error::QueryReturnedNoRows),
            "expected the multiple-active-keys sentinel error, got: {err:?}"
        );

        // Neither record's lastVoteRound should have been touched.
        let r1 = store.get(&id1).unwrap().unwrap();
        let r2 = store.get(&id2).unwrap().unwrap();
        assert_eq!(r1.last_vote, Round(0));
        assert_eq!(r2.last_vote, Round(0));
    }

    #[test]
    fn get_for_voting_round_selects_by_validity_only() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let p1 = make_test_participation(1, 100, 300, 10);
        let p2 = Participation {
            parent: Address([1u8; 32]),
            vrf: VrfKeypair::from_seed([2u8; 32]),
            voting: algo_consensus_crypto::OneTimeSignatureSecrets::generate(0, 10),
            first_valid: Round(200),
            last_valid: Round(400),
            key_dilution: 10,
            state_proof_secrets: None,
        };
        let id1 = store.insert(&p1).unwrap();
        let id2 = store.insert(&p2).unwrap();
        // the second registration ends the first key's effective window at 249
        store.register(&id1, Round(150)).unwrap();
        store.register(&id2, Round(250)).unwrap();

        let ids = |round| -> Vec<ParticipationID> {
            let records = store.get_for_voting_round(Round(round)).unwrap();
            records.iter().map(|r| r.participation_id).collect()
        };
        assert_eq!(ids(99), []);
        assert_eq!(ids(100), [id1]);
        assert_eq!(ids(199), [id1]);
        assert_eq!(ids(200), [id1, id2]);
        assert_eq!(ids(300), [id1, id2]);
        assert_eq!(ids(301), [id2]);
        assert_eq!(ids(401), []);
    }

    #[test]
    fn voting_keys_for_round_filtering() {
        let store = ParticipationStore::open_in_memory().unwrap();

        // Key valid for rounds 100-200.
        let p1 = make_test_participation(1, 100, 200, 10);
        store.insert(&p1).unwrap();

        // Key valid for rounds 300-400.
        let p2 = make_test_participation(2, 300, 400, 10);
        store.insert(&p2).unwrap();

        // Round 150 should only match p1.
        let keys = store.get_for_voting_round(Round(150)).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].account, Address([1u8; 32]));

        // Round 350 should only match p2.
        let keys = store.get_for_voting_round(Round(350)).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].account, Address([2u8; 32]));

        // Round 250 matches neither.
        let keys = store.get_for_voting_round(Round(250)).unwrap();
        assert!(keys.is_empty());
    }

    // -- get_for_round and voting secrets roundtrip tests --------------------

    #[test]
    fn roundtrip_signing_via_get_for_round() {
        use algo_consensus_crypto::onetimesig::verify_one_time_signature;

        let store = ParticipationStore::open_in_memory().unwrap();
        let key_dilution = 10u64;
        let part = make_test_participation(1, 0, 100, key_dilution);
        let verifier = part.voting.verifier();
        let id = store.insert(&part).unwrap();

        // Retrieve the full Participation via get_for_round.
        let restored = store
            .get_for_round(&id, Round(50))
            .unwrap()
            .expect("should find key");

        // Sign a message with the restored voting secrets.
        let msg = b"test message for roundtrip signing";
        let round = 5u64;
        let sig = restored.voting.sign(msg, round, key_dilution);

        // Verify the signature with the original verifier.
        let batch = round / key_dilution;
        let offset = round % key_dilution;
        assert!(
            verify_one_time_signature(&sig, &verifier, batch, offset, msg),
            "signature from restored secrets must verify"
        );
    }

    #[test]
    fn get_for_round_restores_all_fields() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let key_dilution = 32u64;
        let part = make_test_participation(7, 100, 500, key_dilution);
        let original_verifier = part.voting.verifier();
        let original_vrf_pk = part.vrf.pk;
        let id = store.insert(&part).unwrap();

        let restored = store
            .get_for_round(&id, Round(300))
            .unwrap()
            .expect("should find key");

        assert_eq!(restored.parent, Address([7u8; 32]));
        assert_eq!(restored.first_valid, Round(100));
        assert_eq!(restored.last_valid, Round(500));
        assert_eq!(restored.key_dilution, key_dilution);
        assert_eq!(restored.voting.verifier(), original_verifier);
        assert_eq!(restored.vrf.pk, original_vrf_pk);
        assert!(restored.state_proof_secrets.is_none());
    }

    /// Mirrors go's `TestRetrieveFromDB`: insert a full `Participation`
    /// (including state proof secrets, matching `setupParticipationKey`'s
    /// `RestoreParticipation`/`intoComparable` deep-equality check) and
    /// confirm every field round-trips, not just the non-state-proof fields
    /// already covered by `get_for_round_restores_all_fields` or the raw key
    /// count already covered by `state_proof_keys_roundtrip`.
    #[test]
    fn get_for_round_restores_participation_with_state_proof_secrets() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let key_dilution = 32u64;
        let part = make_test_participation_with_state_proof(7, 0, 1024, key_dilution);
        let original_verifier = part.voting.verifier();
        let original_vrf_pk = part.vrf.pk;
        let original_secrets = part.state_proof_secrets.clone().unwrap();
        let id = store.insert(&part).unwrap();

        let restored = store
            .get_for_round(&id, Round(500))
            .unwrap()
            .expect("should find key");

        assert_eq!(restored.parent, Address([7u8; 32]));
        assert_eq!(restored.first_valid, Round(0));
        assert_eq!(restored.last_valid, Round(1024));
        assert_eq!(restored.key_dilution, key_dilution);
        assert_eq!(restored.voting.verifier(), original_verifier);
        assert_eq!(restored.vrf.pk, original_vrf_pk);

        let restored_secrets = restored
            .state_proof_secrets
            .expect("state proof secrets should round-trip");
        assert_eq!(
            restored_secrets.signer_context,
            original_secrets.signer_context
        );
        assert_eq!(
            restored_secrets.first_key_offset,
            original_secrets.first_key_offset
        );
        assert_eq!(
            restored_secrets.ephemeral_keys,
            original_secrets.ephemeral_keys
        );
    }

    #[test]
    fn update_voting_secrets_persists_deletion() {
        use algo_consensus_crypto::onetimesig::verify_one_time_signature;

        let store = ParticipationStore::open_in_memory().unwrap();
        let key_dilution = 4u64;
        let part = make_test_participation(3, 0, 100, key_dilution);
        let verifier = part.voting.verifier();
        let id = store.insert(&part).unwrap();

        // Retrieve, delete old keys, and persist.
        let mut restored = store
            .get_for_round(&id, Round(0))
            .unwrap()
            .expect("should find key");
        restored.voting.delete_before(8, key_dilution); // advance past batch 0 and 1

        store.update_voting_secrets(&id, &restored.voting).unwrap();

        // Retrieve again and verify the deletion state was persisted.
        let restored2 = store
            .get_for_round(&id, Round(50))
            .unwrap()
            .expect("should find key");

        // Should be able to sign round 8 (batch 2, offset 0) but not round 3 (deleted).
        let sig = restored2.voting.sign(b"after delete", 8, key_dilution);
        assert!(verify_one_time_signature(
            &sig,
            &verifier,
            2,
            0,
            b"after delete"
        ));
    }

    #[test]
    fn get_for_round_outside_range_returns_none() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation(1, 100, 200, 10);
        let id = store.insert(&part).unwrap();

        // Before valid range.
        assert!(store.get_for_round(&id, Round(50)).unwrap().is_none());
        // After valid range.
        assert!(store.get_for_round(&id, Round(250)).unwrap().is_none());
    }

    #[test]
    fn get_for_round_nonexistent_id_returns_none() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let id = ParticipationID([99u8; 32]);
        assert!(store.get_for_round(&id, Round(100)).unwrap().is_none());
    }

    // -- State proof key persistence tests ----------------------------------

    /// Helper to create a `Participation` with state proof secrets.
    fn make_test_participation_with_state_proof(
        seed_byte: u8,
        first: u64,
        last: u64,
        dilution: u64,
    ) -> Participation {
        let vrf = VrfKeypair::from_seed([seed_byte; 32]);
        let voting = OneTimeSignatureSecrets::generate(0, 10);

        // Generate state proof secrets for the round range.
        let state_proof =
            merklesig::Secrets::new(first, last, merklesig::KEY_LIFETIME_DEFAULT).unwrap();

        Participation {
            parent: Address([seed_byte; 32]),
            vrf,
            voting,
            first_valid: Round(first),
            last_valid: Round(last),
            key_dilution: dilution,
            state_proof_secrets: Some(state_proof),
        }
    }

    #[test]
    fn state_proof_keys_roundtrip() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation_with_state_proof(1, 0, 1024, 32);

        let original_num_keys = part
            .state_proof_secrets
            .as_ref()
            .unwrap()
            .ephemeral_keys
            .len();
        assert!(original_num_keys > 0, "should have generated some keys");

        let original_verifier = part.state_proof_secrets.as_ref().unwrap().get_verifier();

        let id = store.insert(&part).unwrap();

        // Retrieve and verify secrets are fully restored.
        let restored = store
            .get_for_round(&id, Round(500))
            .unwrap()
            .expect("should find key");

        let restored_secrets = restored
            .state_proof_secrets
            .as_ref()
            .expect("state proof secrets should be present");

        // Number of keys should match.
        assert_eq!(
            restored_secrets.ephemeral_keys.len(),
            original_num_keys,
            "number of restored keys should match original"
        );

        // Verifier should match.
        assert_eq!(
            restored_secrets.get_verifier(),
            original_verifier,
            "verifier commitment should match after restore"
        );

        // First key should have matching public key.
        assert_eq!(
            restored_secrets.ephemeral_keys[0].pk,
            part.state_proof_secrets.as_ref().unwrap().ephemeral_keys[0].pk,
            "first falcon public key should match"
        );
    }

    /// Mirrors go's `TestAddingSecretTwice`
    /// (`data/account/participationRegistry_test.go:1008`): appending the
    /// same `(round, key)` pair to `StateProofKeys` twice fails — go
    /// surfaces this as a SQLite `UNIQUE constraint failed` error on
    /// `Flush()`; algod-rust's `StateProofKeys` table declares
    /// `PRIMARY KEY (pk, round)` (see `CREATE_STATE_PROOF_KEYS` above), so
    /// the second `append_state_proof_keys_with_rounds` call for the same
    /// round fails synchronously (no separate flush step).
    #[test]
    fn append_state_proof_keys_with_rounds_same_round_twice_fails() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation_with_state_proof(3, 0, 4096, 32);
        let id = store.insert(&part).unwrap();

        let signer = part.state_proof_secrets.as_ref().unwrap().ephemeral_keys[0].clone();
        // A round far outside `[first_valid, last_valid]` (0..4096) so it
        // can't collide with any of the ephemeral-key rounds `insert()`
        // already persisted for `part.state_proof_secrets` above.
        let keys = [(10_000_000u64, signer)];

        // First append succeeds.
        assert!(store
            .append_state_proof_keys_with_rounds(&id, &keys)
            .unwrap());

        // Appending the exact same round again must fail (primary-key
        // collision on (pk, round)), mirroring go's UNIQUE-constraint error.
        let err = store
            .append_state_proof_keys_with_rounds(&id, &keys)
            .unwrap_err();
        assert!(
            err.to_string().to_lowercase().contains("unique")
                || err.to_string().to_lowercase().contains("constraint"),
            "expected a uniqueness/constraint violation, got: {err}"
        );
    }

    #[test]
    fn state_proof_verifier_in_record() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation_with_state_proof(2, 0, 512, 16);

        let original_verifier = part.state_proof_secrets.as_ref().unwrap().get_verifier();

        let id = store.insert(&part).unwrap();

        // The ParticipationRecord should have the verifier decoded.
        let record = store.get(&id).unwrap().expect("should find record");
        let verifier = record
            .state_proof_verifier
            .expect("verifier should be present");

        assert_eq!(
            verifier.key_lifetime,
            merklesig::KEY_LIFETIME_DEFAULT,
            "key lifetime should match"
        );
        assert_eq!(
            verifier.commitment, original_verifier.commitment,
            "commitment should match"
        );
    }

    #[test]
    fn state_proof_keys_delete_before_round() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation_with_state_proof(3, 0, 2048, 32);

        let original_num_keys = part
            .state_proof_secrets
            .as_ref()
            .unwrap()
            .ephemeral_keys
            .len();
        let id = store.insert(&part).unwrap();

        // Delete keys before round 512.
        let deleted = store
            .delete_state_proof_keys_before(&id, Round(512))
            .unwrap();
        assert!(deleted > 0, "should have deleted some keys");

        // Retrieve — vector should have fewer keys, with first_key_offset
        // tracking the number of pruned entries.
        let restored = store
            .get_for_round(&id, Round(1000))
            .unwrap()
            .expect("should find key");

        let restored_secrets = restored
            .state_proof_secrets
            .as_ref()
            .expect("state proof secrets should be present");

        assert!(
            restored_secrets.ephemeral_keys.len() < original_num_keys,
            "should have fewer keys after deletion (had {}, now {})",
            original_num_keys,
            restored_secrets.ephemeral_keys.len()
        );
        assert!(
            restored_secrets.first_key_offset > 0,
            "first_key_offset should be non-zero after pruning"
        );
    }

    #[test]
    fn state_proof_keys_get_key_correct_after_pruning() {
        // Regression test for issue #110: after deleting early-round keys
        // and restoring, `get_key()` must still return the correct key for
        // remaining rounds.
        let store = ParticipationStore::open_in_memory().unwrap();

        // first_valid=0, last_valid=2048, key_lifetime=256 → 9 keys
        // (rounds 0, 256, 512, 768, 1024, 1280, 1536, 1792, 2048)
        let part = make_test_participation_with_state_proof(5, 0, 2048, 32);

        let original_secrets = part.state_proof_secrets.as_ref().unwrap();
        let key_lifetime = original_secrets.signer_context.key_lifetime;
        assert_eq!(key_lifetime, merklesig::KEY_LIFETIME_DEFAULT);

        // Capture the public keys for later comparison.
        let original_keys: Vec<_> = original_secrets
            .ephemeral_keys
            .iter()
            .map(|k| k.pk)
            .collect();

        let id = store.insert(&part).unwrap();

        // Delete keys for rounds < 512 (removes rounds 0 and 256).
        let deleted = store
            .delete_state_proof_keys_before(&id, Round(512))
            .unwrap();
        assert_eq!(deleted, 2, "should have deleted 2 keys (rounds 0, 256)");

        // Restore and verify get_key returns correct keys for remaining rounds.
        let restored = store
            .get_for_round(&id, Round(1000))
            .unwrap()
            .expect("should find key");

        let restored_secrets = restored
            .state_proof_secrets
            .as_ref()
            .expect("state proof secrets should be present");

        // Pruned rounds should return None from get_key.
        assert!(
            restored_secrets.get_key(0).is_none(),
            "pruned round 0 should return None"
        );
        assert!(
            restored_secrets.get_key(256).is_none(),
            "pruned round 256 should return None"
        );

        // Remaining rounds should return the correct key (matching the original).
        for (idx, original_pk) in original_keys.iter().enumerate().skip(2) {
            let round = merklesig::index_to_round(0, key_lifetime, idx as u64);
            let key = restored_secrets
                .get_key(round)
                .unwrap_or_else(|| panic!("get_key({}) should succeed", round));
            assert_eq!(
                key.pk, *original_pk,
                "key at round {} should match original",
                round
            );
        }
    }

    #[test]
    fn state_proof_keys_deleted_with_participation() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation_with_state_proof(4, 0, 512, 32);
        let id = store.insert(&part).unwrap();

        // Verify keys are in the DB.
        assert!(store.get(&id).unwrap().is_some());

        // Delete the participation key entirely.
        let deleted = store.delete(&id).unwrap();
        assert!(deleted);

        // The participation key and its state proof keys should be gone.
        assert!(store.get(&id).unwrap().is_none());
    }

    #[test]
    fn state_proof_none_still_works() {
        // Ensure that participation keys without state proof secrets
        // still work correctly after the type change.
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation(1, 100, 200, 10);
        let id = store.insert(&part).unwrap();

        let record = store.get(&id).unwrap().expect("should find record");
        assert!(
            record.state_proof_verifier.is_none(),
            "verifier should be None for keys without state proof"
        );

        let full = store
            .get_for_round(&id, Round(150))
            .unwrap()
            .expect("should find key");
        assert!(
            full.state_proof_secrets.is_none(),
            "secrets should be None for keys without state proof"
        );
    }

    // -- get_state_proof_secrets_for_round tests -----------------------------
    //
    // Mirrors go-algorand's `TestGetRoundSecretsWithNilStateProofVerifier`
    // (`../go-algorand/data/account/participationRegistry_test.go#L959`):
    // a record whose `StateProof` field is nil must produce
    // `ErrStateProofVerifierNotFound`, not a panic or a generic error, while
    // a record with a real state proof returns its secrets successfully.

    #[test]
    fn get_state_proof_secrets_for_round_returns_secrets() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation_with_state_proof(1, 0, 1024, 32);
        let id = store.insert(&part).unwrap();

        let result = store
            .get_state_proof_secrets_for_round(&id, Round(500))
            .expect("record has state proof secrets");

        assert!(result.state_proof_secrets.is_some());
    }

    #[test]
    fn get_state_proof_secrets_for_round_nil_state_proof_errors() {
        // Ensuring that get_state_proof_secrets_for_round fails with
        // StateProofVerifierNotFound for a record without a StateProof
        // field, mirroring go's
        // `TestGetRoundSecretsWithNilStateProofVerifier`.
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation(1, 0, 1024, 32);
        let id = store.insert(&part).unwrap();

        let result = store.get_state_proof_secrets_for_round(&id, Round(500));
        let err = match result {
            Ok(_) => panic!("expected an error, got Ok"),
            Err(e) => e,
        };

        match err {
            GetStateProofSecretsError::StateProofVerifierNotFound(err_id) => {
                assert_eq!(err_id, id);
            }
            other => panic!("expected StateProofVerifierNotFound, got {other:?}"),
        }
    }

    #[test]
    fn get_state_proof_secrets_for_round_record_not_found() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let id = ParticipationID([7u8; 32]);

        let result = store.get_state_proof_secrets_for_round(&id, Round(100));
        let err = match result {
            Ok(_) => panic!("expected an error, got Ok"),
            Err(e) => e,
        };

        assert!(matches!(err, GetStateProofSecretsError::RecordNotFound));
    }

    #[test]
    fn get_state_proof_secrets_for_round_out_of_range_is_record_not_found() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation_with_state_proof(1, 100, 200, 32);
        let id = store.insert(&part).unwrap();

        let result = store.get_state_proof_secrets_for_round(&id, Round(1000));
        let err = match result {
            Ok(_) => panic!("expected an error, got Ok"),
            Err(e) => e,
        };

        assert!(matches!(err, GetStateProofSecretsError::RecordNotFound));
    }

    // -- Key-updated event subscription tests --------------------------------
    //
    // Mirrors go-algorand's `TestRegisterUpdatedEvent`
    // (`../go-algorand/data/account/participationRegistry_test.go`), which
    // verifies that registering a key pushes an update for both the newly
    // registered key and any other key it deactivates.

    #[test]
    fn key_updated_subscriber_fires_on_insert() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let seen: std::sync::Arc<std::sync::Mutex<Vec<ParticipationID>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_clone = seen.clone();
        store.subscribe_key_updated(move |id| seen_clone.lock().unwrap().push(id));

        let part = make_test_participation(1, 100, 200, 10);
        let id = store.insert(&part).unwrap();

        assert_eq!(*seen.lock().unwrap(), vec![id]);
    }

    #[test]
    fn key_updated_subscriber_fires_on_register() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation(1, 100, 200, 10);
        let id = store.insert(&part).unwrap();

        let seen: std::sync::Arc<std::sync::Mutex<Vec<ParticipationID>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_clone = seen.clone();
        store.subscribe_key_updated(move |updated| seen_clone.lock().unwrap().push(updated));

        store.register(&id, Round(150)).unwrap();

        assert_eq!(*seen.lock().unwrap(), vec![id]);
    }

    #[test]
    fn key_updated_subscriber_fires_for_deactivated_keys() {
        // Two keys for the same account. Registering the second one must
        // notify for both the newly-registered key and the key it
        // deactivates — matching go's `registerOp.updated` map, which
        // includes every touched `ParticipationID` in one event batch.
        let store = ParticipationStore::open_in_memory().unwrap();
        let p1 = make_test_participation(1, 100, 300, 10);
        let p2 = Participation {
            parent: Address([1u8; 32]),
            vrf: VrfKeypair::from_seed([2u8; 32]),
            voting: algo_consensus_crypto::OneTimeSignatureSecrets::generate(0, 10),
            first_valid: Round(200),
            last_valid: Round(400),
            key_dilution: 10,
            state_proof_secrets: None,
        };
        let id1 = store.insert(&p1).unwrap();
        let id2 = store.insert(&p2).unwrap();
        store.register(&id1, Round(150)).unwrap();

        let seen: std::sync::Arc<std::sync::Mutex<Vec<ParticipationID>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_clone = seen.clone();
        store.subscribe_key_updated(move |updated| seen_clone.lock().unwrap().push(updated));

        // Registering id2 at round 200 deactivates id1.
        store.register(&id2, Round(200)).unwrap();

        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2, "expected an event for both keys");
        assert!(seen.contains(&id1));
        assert!(seen.contains(&id2));
    }

    #[test]
    fn key_updated_subscriber_does_not_fire_on_failed_register() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation(1, 100, 200, 10);
        let id = store.insert(&part).unwrap();

        let seen: std::sync::Arc<std::sync::Mutex<Vec<ParticipationID>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_clone = seen.clone();
        store.subscribe_key_updated(move |updated| seen_clone.lock().unwrap().push(updated));

        // Round 50 is before firstValid=100 — register fails.
        assert!(store.register(&id, Round(50)).is_err());
        assert!(
            seen.lock().unwrap().is_empty(),
            "a failed register must not fire a key-updated event"
        );
    }

    #[test]
    fn key_updated_subscriber_fires_on_delete() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation(1, 100, 200, 10);
        let id = store.insert(&part).unwrap();

        let seen: std::sync::Arc<std::sync::Mutex<Vec<ParticipationID>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_clone = seen.clone();
        store.subscribe_key_updated(move |updated| seen_clone.lock().unwrap().push(updated));

        store.delete(&id).unwrap();

        assert_eq!(*seen.lock().unwrap(), vec![id]);
    }

    #[test]
    fn key_updated_subscriber_multiple_subscribers_all_fire() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation(1, 100, 200, 10);

        let count_a = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count_b = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count_a_clone = count_a.clone();
        let count_b_clone = count_b.clone();
        store.subscribe_key_updated(move |_| {
            count_a_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });
        store.subscribe_key_updated(move |_| {
            count_b_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });

        store.insert(&part).unwrap();

        assert_eq!(count_a.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(count_b.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    // -- Persistent last-flush-error state tests ------------------------------
    //
    // Mirrors go-algorand's `TestFlushResetsLastError`
    // (`../go-algorand/data/account/participationRegistry_test.go`), which
    // verifies that a failed async write is surfaced exactly once, by the
    // next `Flush()` call, and is then reset.

    #[test]
    fn last_error_none_when_nothing_failed() {
        let store = ParticipationStore::open_in_memory().unwrap();
        assert!(store.take_last_error().is_none());
    }

    #[test]
    fn last_error_recorded_and_reset_by_take_last_error() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation(1, 100, 200, 10);
        let id = store.insert(&part).unwrap();

        // Round 50 is before firstValid=100 — this fails and should be
        // recorded as the last error.
        assert!(store.register(&id, Round(50)).is_err());

        let last_error = store.take_last_error();
        assert!(
            last_error.is_some(),
            "the failed register should have recorded a last error"
        );

        // Mirrors `TestFlushResetsLastError`: after being read once, the
        // error resets — a second read with no intervening failure is None.
        assert!(
            store.take_last_error().is_none(),
            "take_last_error should reset after being read"
        );
    }

    #[test]
    fn last_error_records_failed_insert() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation(1, 100, 200, 10);
        store.insert(&part).unwrap();

        // Inserting the same participation ID again fails (UNIQUE
        // constraint) and should populate last_error.
        assert!(store.insert(&part).is_err());
        assert!(store.take_last_error().is_some());
    }

    #[test]
    fn last_error_unaffected_by_successful_operations() {
        let store = ParticipationStore::open_in_memory().unwrap();
        let part = make_test_participation(1, 100, 200, 10);
        let id = store.insert(&part).unwrap();

        // A successful operation must not leave a stale error behind.
        store.register(&id, Round(150)).unwrap();
        assert!(store.take_last_error().is_none());
    }

    /// Mirrors go's `TestParticipationDBInstallWhileReading`
    /// (`../go-algorand/data/account/participationRegistry_test.go:1279`):
    /// 50 concurrent `GetStateProofSecretsForRound` reads racing a writer
    /// thread that is installing a brand-new key
    /// (`Insert`+`AppendStateProofKeys`) at the same time, asserting none of
    /// the reads ever error.
    ///
    /// go's `participationDB` drives the writer through an async queue on a
    /// *second* SQLite connection sharing one file, so the property under
    /// test is that SQLite's own locking (WAL mode + go's queue) never
    /// surfaces "database is locked" to a concurrent reader. algod-rust has
    /// no such second-connection queue: every production call site
    /// (`node_interface_impl.rs`'s `AlgodNodeInterface::part_store`) already
    /// wraps `ParticipationStore` in `Arc<Mutex<ParticipationStore>>` because
    /// the underlying `rusqlite::Connection` is `Send` but not `Sync`. This
    /// test drives the same 50-readers-racing-a-writer shape through that
    /// exact production wrapper: a `Mutex` makes SQLite-level lock
    /// contention structurally impossible (all access is serialized before
    /// it reaches the connection), so this proves the *production*
    /// concurrency-safety property that matters for algod-rust's
    /// architecture — concurrent callers never observe a locked-database
    /// error, deadlock, or panic — rather than reproducing go's
    /// two-connection race mechanism, which algod-rust's design doesn't
    /// have.
    #[test]
    fn install_while_reading_never_errors_under_concurrent_access() {
        use std::sync::{Arc, Mutex};
        use std::thread;

        let store = Arc::new(Mutex::new(ParticipationStore::open_in_memory().unwrap()));

        // Seed 3 existing participation keys with small state-proof key sets
        // (mirrors go's loop of 3 `makeTestParticipation` inserts), and
        // sample the first one's ID to read from concurrently.
        let mut sampled_id = None;
        for i in 0..3u8 {
            let part = Participation::generate(
                Address([i; 32]),
                Round(0),
                Round(511),
                10_000,
                merklesig::KEY_LIFETIME_DEFAULT,
            )
            .unwrap();
            let id = store.lock().unwrap().insert(&part).unwrap();
            if i == 0 {
                sampled_id = Some(id);
            }
        }
        let sampled_id = sampled_id.unwrap();

        // Writer thread: install a brand-new key (Insert, which — like go's
        // Insert+AppendKeys pair — writes the Keysets/Rolling/StateProofKeys
        // rows transactionally), racing the readers below.
        let writer_store = Arc::clone(&store);
        let writer = thread::spawn(move || {
            let new_part = Participation::generate(
                Address([9u8; 32]),
                Round(0),
                Round(511),
                10_000,
                merklesig::KEY_LIFETIME_DEFAULT,
            )
            .unwrap();
            let id = writer_store.lock().unwrap().insert(&new_part).unwrap();
            assert_eq!(id, new_part.id());
        });

        // 50 concurrent reads of the sampled key's state-proof secrets,
        // racing the writer's install above. None may error.
        let mut readers = Vec::with_capacity(50);
        for _ in 0..50 {
            let reader_store = Arc::clone(&store);
            readers.push(thread::spawn(move || {
                reader_store
                    .lock()
                    .unwrap()
                    .get_state_proof_secrets_for_round(&sampled_id, Round(256))
            }));
        }

        for reader in readers {
            let result = reader.join().expect("reader thread panicked");
            assert!(result.is_ok(), "concurrent read raced the writer's install");
        }
        writer.join().expect("writer thread panicked");
    }
}
