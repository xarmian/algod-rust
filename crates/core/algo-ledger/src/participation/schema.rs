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

//! The registry's schema and its versions (go
//! `data/account/participationRegistry.go`, `dbSchemaUpgrade0` / `1`, applied
//! as `util/db/initialize.go` does through `PRAGMA user_version`).
//!
//! algod-rust before issue #2909 wrote its own layout without a version: the
//! VRF seed alone in `Keysets.vrf` and go's version 1 `Rolling.voting` blob.
//! [`initialize`] converts it in the same transaction that sets the version.

use algo_consensus_crypto::{OneTimeSignatureSecrets, VrfKeypair};
use rusqlite::{params, Connection, TransactionBehavior};

use super::persist::encode_vrf_blob;
use super::store::registry_error;
use super::voting_rows;

const VERSION: i64 = 2;

// go wraps what `db.Initialize` returns.
const UNABLE: &str = "unable to initialize participation registry database";

// go's statements, comments and all: SQLite stores their text.
const CREATE_KEYSETS: &str = "CREATE TABLE Keysets (
			pk INTEGER PRIMARY KEY NOT NULL,

			participationID BLOB NOT NULL,
			account         BLOB NOT NULL,

			firstValidRound INTEGER NOT NULL,
			lastValidRound  INTEGER NOT NULL,
			keyDilution     INTEGER NOT NULL,

			vrf BLOB,       --*  msgpack encoding of ParticipationAccount.vrf
			stateProof BLOB --*  msgpack encoding of merklesignature.SignerContext
		)";

const CREATE_ROLLING: &str = "CREATE TABLE Rolling (
			pk INTEGER PRIMARY KEY NOT NULL,

			lastVoteRound               INTEGER,
			lastBlockProposalRound      INTEGER,
			lastStateProofRound         INTEGER,
			effectiveFirstRound         INTEGER,
			effectiveLastRound          INTEGER,

			votingHeader BLOB --*  msgpack encoding of crypto.OneTimeSignatureSecretsHeader
		)";

const CREATE_STATE_PROOF_KEYS: &str = "CREATE TABLE StateProofKeys (
			pk    INTEGER NOT NULL, --* join with keyset to find key for a particular participation id
			round INTEGER NOT NULL, --*  committed round for this key
			key   BLOB    NOT NULL, --*  msgpack encoding of ParticipationAccount.BlockProof.SignatureAlgorithm
			PRIMARY KEY (pk, round)
		)";

const CREATE_VOTING_BATCHES: &str = "CREATE TABLE VotingBatches (
			pk    INTEGER NOT NULL,
			batch INTEGER NOT NULL, --* absolute batch number
			data  BLOB    NOT NULL, --* msgpack encoding of the batch subkey
			PRIMARY KEY (pk, batch)
		) WITHOUT ROWID";

const CREATE_VOTING_OFFSETS: &str = "CREATE TABLE VotingOffsets (
			pk    INTEGER NOT NULL,
			off   INTEGER NOT NULL, --* absolute offset within the expanded batch (FirstBatch-1 of the header)
			data  BLOB    NOT NULL, --* msgpack encoding of the offset subkey
			PRIMARY KEY (pk, off)
		) WITHOUT ROWID";

fn user_version(conn: &Connection) -> Result<i64, rusqlite::Error> {
    conn.query_row("PRAGMA user_version", [], |row| row.get(0))
}

/// Create the schema, or bring an older one up to date, in one transaction.
pub(super) fn initialize(conn: &Connection) -> Result<(), rusqlite::Error> {
    let tx = rusqlite::Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let version = user_version(&tx)?;
    if version > VERSION {
        return Err(registry_error(format!(
            "{UNABLE}: database schema version is {version}, but algod only supports up to {VERSION}"
        )));
    }
    match version {
        VERSION => return Ok(()),
        // `db.Initialize` returns the versions (the second one is the index
        // of the failed step, not its target) and go logs the cause.
        1 => upgrade_blobs(&tx).map_err(|e| {
            tracing::error!("participationDB: registry upgrade to version 2 failed: {e}");
            registry_error(format!(
                "{UNABLE}: failed to upgrade database from schema 1 to 1"
            ))
        })?,
        _ => {
            let ours: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='Keysets')",
                [],
                |row| row.get(0),
            )?;
            if ours {
                convert_unversioned(&tx)?;
            } else {
                for sql in [CREATE_KEYSETS, CREATE_ROLLING, CREATE_STATE_PROOF_KEYS] {
                    tx.execute_batch(sql)?;
                }
                tx.execute_batch(CREATE_VOTING_BATCHES)?;
                tx.execute_batch(CREATE_VOTING_OFFSETS)?;
            }
        }
    }
    tx.execute_batch(&format!("PRAGMA user_version = {VERSION}"))?;
    tx.commit()
}

/// The `(pk, voting)` blobs of `table`.
fn voting_blobs(conn: &Connection, table: &str) -> Result<Vec<(i64, Vec<u8>)>, rusqlite::Error> {
    let mut stmt = conn.prepare(&format!("SELECT pk, voting FROM {table}"))?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, Option<Vec<u8>>>(1)?.unwrap_or_default(),
        ))
    })?;
    rows.collect()
}

/// go `convertLegacyVotingBlob`: one record's blob into a header and rows,
/// verified by reading them back.
fn convert_blob(conn: &Connection, pk: i64, blob: &[u8]) -> Result<(), rusqlite::Error> {
    let fail = |e: String| {
        registry_error(format!(
            "voting blob of registry record pk {pk} cannot be converted: {e}"
        ))
    };
    let voting = OneTimeSignatureSecrets::from_msgpack(blob)
        .map_err(|e| fail(format!("undecodable voting blob: {e}")))?;
    voting_rows::rewrite(conn, pk, &voting)?;
    let raw = voting_rows::stored_header(conn, pk)?;
    let read = voting_rows::load(conn, pk, raw.as_deref())?;
    if read.map(|v| v.to_msgpack()) != Some(voting.to_msgpack()) {
        return Err(fail(
            "converted voting state does not match the original key material".to_string(),
        ));
    }
    Ok(())
}

/// go `dbSchemaUpgrade1`: the blobs become rows.
fn upgrade_blobs(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(CREATE_VOTING_BATCHES)?;
    conn.execute_batch(CREATE_VOTING_OFFSETS)?;
    conn.execute_batch("ALTER TABLE Rolling ADD COLUMN votingHeader BLOB")?;
    for (pk, blob) in voting_blobs(conn, "Rolling")? {
        if !blob.is_empty() {
            convert_blob(conn, pk, &blob)?;
        }
    }
    conn.execute_batch("ALTER TABLE Rolling DROP COLUMN voting")
}

/// The unversioned algod-rust layout into go's current one. The tables are
/// made anew so that they read as go's do.
fn convert_unversioned(conn: &Connection) -> Result<(), rusqlite::Error> {
    for table in ["Keysets", "Rolling", "StateProofKeys"] {
        conn.execute_batch(&format!("ALTER TABLE {table} RENAME TO {table}_old"))?;
    }
    for sql in [CREATE_KEYSETS, CREATE_ROLLING, CREATE_STATE_PROOF_KEYS] {
        conn.execute_batch(sql)?;
    }
    conn.execute_batch(CREATE_VOTING_BATCHES)?;
    conn.execute_batch(CREATE_VOTING_OFFSETS)?;
    conn.execute_batch(
        "INSERT INTO Keysets SELECT pk, participationID, account, firstValidRound,
             lastValidRound, keyDilution, vrf, stateProof FROM Keysets_old;
         INSERT INTO Rolling SELECT pk, lastVoteRound, lastBlockProposalRound,
             lastStateProofRound, effectiveFirstRound, effectiveLastRound, NULL
             FROM Rolling_old;
         INSERT INTO StateProofKeys SELECT pk, round, key FROM StateProofKeys_old;",
    )?;

    let seeds: Vec<(i64, Vec<u8>)> = {
        let mut stmt = conn.prepare("SELECT pk, vrf FROM Keysets WHERE vrf IS NOT NULL")?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        rows.collect::<Result<_, _>>()?
    };
    for (pk, seed) in seeds {
        let seed: [u8; 32] = seed.as_slice().try_into().map_err(|_| {
            registry_error(format!(
                "vrf of registry record pk {pk} cannot be converted: not a 32 byte seed"
            ))
        })?;
        conn.execute(
            "UPDATE Keysets SET vrf=?1 WHERE pk=?2",
            params![encode_vrf_blob(&VrfKeypair::from_seed(seed)), pk],
        )?;
    }
    for (pk, blob) in voting_blobs(conn, "Rolling_old")? {
        if !blob.is_empty() {
            convert_blob(conn, pk, &blob)?;
        }
    }
    conn.execute_batch(
        "DROP TABLE Keysets_old; DROP TABLE Rolling_old; DROP TABLE StateProofKeys_old;",
    )
}
