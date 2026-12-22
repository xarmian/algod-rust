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

//! Read a participation key file (go `RestoreParticipationWithSecrets`,
//! `data/account/account.go`): migrate it to the present schema, then read its
//! row and its state proof keys. `tools/partkey-oracle` writes what go makes of
//! a set of files, `tests/partkey_oracle_test.rs` compares.

use algo_consensus_crypto::merklesig::{self, FalconSigner};
use algo_consensus_crypto::{OneTimeSignatureSecrets, VrfKeypair};
use algo_types::{Address, Round};
use thiserror::Error;

use crate::erasable_db::ErasableDb;
use crate::go_scan::{scan_bytes, scan_int, scan_uint64, sqlite_text, NO_ROWS};
use crate::participation::install::{part_migrate, PART_TABLE_SCHEMA_VERSION};
use crate::participation::stateproof_persist::install_state_proof_table;
use crate::participation::{Participation, StateProofPersistError};

/// Errors from [`restore_participation`], with go's texts.
#[derive(Debug, PartialEq, Eq, Error)]
pub enum Error {
    /// go's `ErrUnsupportedSchema`, the one error its callers tell apart.
    #[error(
        "unsupported participation file schema version (expected {PART_TABLE_SCHEMA_VERSION})"
    )]
    UnsupportedSchema,
    #[error("{0}")]
    Other(String),
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        Error::Other(sqlite_text(&e))
    }
}

/// go's `Migrate` (`data/account/participation.go`).
fn migrate(db: &ErasableDb) -> Result<(), Error> {
    let tx = db.conn().unchecked_transaction()?;
    part_migrate(&tx)?;
    install_state_proof_table(&tx).map_err(|e| match e {
        StateProofPersistError::Sqlite(e) => Error::Other(sqlite_text(&e)),
        e => Error::Other(e.to_string()),
    })?;
    tx.commit()?;
    Ok(())
}

/// Read a participation key file with all its secrets. A file of an older
/// schema is migrated in place.
pub fn restore_participation(db: &ErasableDb) -> Result<Participation, Error> {
    migrate(db)?;

    let unreadable = |e: String| {
        Error::Other(format!(
            "RestoreParticipation: could not read account raw data: {e}"
        ))
    };
    let conn = db.conn();
    conn.query_row("select count(*) from ParticipationAccount", [], |row| {
        Ok(scan_int(row, 0, "int"))
    })
    .map_err(|e| sqlite_text(&e))
    .and_then(|rows| rows)
    .map_err(|e| {
        Error::Other(format!(
            "RestoreParticipation: could not query storage: {e}"
        ))
    })?;

    let mut stmt = conn
        .prepare(
            "select parent, vrf, voting, firstValid, lastValid, keyDilution, stateProof \
             from ParticipationAccount",
        )
        .map_err(|e| unreadable(sqlite_text(&e)))?;
    let mut rows = stmt.query([])?;
    let row = rows
        .next()
        .map_err(|e| unreadable(sqlite_text(&e)))?
        .ok_or_else(|| unreadable(NO_ROWS.to_string()))?;
    let raw_parent = scan_bytes(row, 0).map_err(unreadable)?;
    let raw_vrf = scan_bytes(row, 1).map_err(unreadable)?;
    let raw_voting = scan_bytes(row, 2).map_err(unreadable)?;
    let first_valid = scan_uint64(row, 3).map_err(unreadable)?;
    let last_valid = scan_uint64(row, 4).map_err(unreadable)?;
    let key_dilution = scan_uint64(row, 5).map_err(unreadable)?;
    let raw_state_proof = scan_bytes(row, 6).map_err(unreadable)?;

    // go: `copy(acc.Parent[:32], rawParent)`
    let mut parent = Address([0; 32]);
    let n = raw_parent.len().min(32);
    parent.0[..n].copy_from_slice(&raw_parent[..n]);

    let vrf = VrfKeypair::from_msgpack(&raw_vrf).map_err(Error::Other)?;
    let voting = OneTimeSignatureSecrets::from_msgpack(&raw_voting).map_err(Error::Other)?;
    let state_proof_secrets = if raw_state_proof.is_empty() {
        None
    } else {
        let (mut secrets, _) =
            merklesig::Secrets::from_msgpack(&raw_state_proof).map_err(Error::Other)?;
        secrets.ephemeral_keys = restore_all_secrets(conn).map_err(Error::Other)?;
        Some(secrets)
    };

    Ok(Participation {
        parent,
        vrf,
        voting,
        first_valid: Round(first_valid),
        last_valid: Round(last_valid),
        key_dilution,
        state_proof_secrets,
    })
}

/// go's `Secrets.RestoreAllSecrets`
/// (`crypto/merklesignature/persistentMerkleSignatureScheme.go`): the keys in
/// the table's order. Their rounds are not read, a key's place gives its round.
fn restore_all_secrets(conn: &rusqlite::Connection) -> Result<Vec<FalconSigner>, String> {
    let no_select = |e: rusqlite::Error| {
        format!(
            "failed to fetch stateproof keys from DB - {}",
            sqlite_text(&e)
        )
    };
    let mut stmt = conn
        .prepare("SELECT key FROM StateProofKeys")
        .map_err(no_select)?;
    let mut rows = stmt.query([]).map_err(no_select)?;
    let mut keys = Vec::new();
    while let Some(row) = rows.next().map_err(|e| sqlite_text(&e))? {
        let raw = scan_bytes(row, 0)?;
        let (key, _) = FalconSigner::from_msgpack(&raw)
            .map_err(|e| format!("failed to decode stateproof key - {e}"))?;
        keys.push(key);
    }
    Ok(keys)
}
