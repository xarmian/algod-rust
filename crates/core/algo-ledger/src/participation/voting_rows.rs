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

//! Row storage of the registry's voting secrets (go
//! `data/account/votingRows.go`). `Rolling.votingHeader` describes one row per
//! subkey in `VotingBatches` / `VotingOffsets`, so deleting the key of a used
//! round is a row delete. Every function runs inside the caller's transaction.

use algo_consensus_crypto::onetimesig::{KeyedSubkey, OneTimeSignatureSecrets, VotingHeader};
use rusqlite::{params, Connection, OptionalExtension};
use zeroize::Zeroizing;

use super::store::registry_error;

const INSERT_BATCH: &str = "INSERT INTO VotingBatches (pk, batch, data) VALUES (?1, ?2, ?3)";
const INSERT_OFFSET: &str = "INSERT INTO VotingOffsets (pk, off, data) VALUES (?1, ?2, ?3)";
const SELECT_BATCHES: &str = "SELECT batch, data FROM VotingBatches WHERE pk=?1 ORDER BY batch";
const SELECT_OFFSETS: &str = "SELECT off, data FROM VotingOffsets WHERE pk=?1 ORDER BY off";
const DELETE_BATCHES: &str = "DELETE FROM VotingBatches WHERE pk=?1";
const DELETE_OFFSETS: &str = "DELETE FROM VotingOffsets WHERE pk=?1";
const DELETE_BATCHES_BELOW: &str = "DELETE FROM VotingBatches WHERE pk=?1 AND batch<?2";
const DELETE_OFFSETS_BELOW: &str = "DELETE FROM VotingOffsets WHERE pk=?1 AND off<?2";
const UPDATE_HEADER: &str = "UPDATE Rolling SET votingHeader=?1 WHERE pk=?2";

/// go `decodeVotingHeader`: an empty value is an error.
pub(super) fn decode_header(raw: Option<&[u8]>) -> Result<VotingHeader, rusqlite::Error> {
    match raw {
        Some(raw) if !raw.is_empty() => VotingHeader::from_msgpack(raw).map_err(registry_error),
        _ => Err(registry_error("no voting header stored".to_string())),
    }
}

/// go `storedHeaderAhead`: exhaustion is terminal.
fn stored_header_ahead(stored: &VotingHeader, mem: &VotingHeader) -> bool {
    if stored.exhausted() {
        return !mem.exhausted();
    }
    if mem.exhausted() {
        return false;
    }
    (stored.first_batch, stored.first_offset) > (mem.first_batch, mem.first_offset)
}

fn insert_rows(
    conn: &Connection,
    sql: &str,
    pk: i64,
    rows: &[KeyedSubkey],
) -> Result<(), rusqlite::Error> {
    if rows.is_empty() {
        return Ok(());
    }
    let mut stmt = conn.prepare(sql)?;
    for row in rows {
        stmt.execute(params![pk, row.index as i64, row.key.as_slice()])?;
    }
    Ok(())
}

/// go `insertVotingRows`: the rows of a key stored for the first time.
pub(super) fn insert(
    conn: &Connection,
    pk: i64,
    secrets: &OneTimeSignatureSecrets,
) -> Result<(), rusqlite::Error> {
    insert_rows(conn, INSERT_BATCH, pk, &secrets.encoded_batches())?;
    insert_rows(conn, INSERT_OFFSET, pk, &secrets.encoded_offsets())
}

/// go `rewriteVotingRows`: rows and header replaced. For format conversion
/// and repair.
pub(super) fn rewrite(
    conn: &Connection,
    pk: i64,
    secrets: &OneTimeSignatureSecrets,
) -> Result<(), rusqlite::Error> {
    conn.execute(DELETE_BATCHES, params![pk])?;
    conn.execute(DELETE_OFFSETS, params![pk])?;
    insert(conn, pk, secrets)?;
    let updated = conn.execute(UPDATE_HEADER, params![secrets.header().to_msgpack(), pk])?;
    if updated != 1 {
        return Err(registry_error(format!(
            "update voting header: {updated} rows affected"
        )));
    }
    Ok(())
}

/// Delete the subkey rows of the record `pk`.
pub(super) fn delete(conn: &Connection, pk: i64) -> Result<(), rusqlite::Error> {
    conn.execute(DELETE_BATCHES, params![pk])?;
    conn.execute(DELETE_OFFSETS, params![pk])?;
    Ok(())
}

fn read_rows(conn: &Connection, sql: &str, pk: i64) -> Result<Vec<KeyedSubkey>, rusqlite::Error> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map(params![pk], |row| {
        Ok(KeyedSubkey {
            index: row.get::<_, i64>(0)? as u64,
            key: Zeroizing::new(row.get(1)?),
        })
    })?;
    rows.collect()
}

/// The secrets of the record `pk` with the stored header `raw`, or `None`
/// for a record stored without voting secrets (go `getAllFromDB`).
pub(super) fn load(
    conn: &Connection,
    pk: i64,
    raw: Option<&[u8]>,
) -> Result<Option<OneTimeSignatureSecrets>, rusqlite::Error> {
    let batches = read_rows(conn, SELECT_BATCHES, pk)?;
    let offsets = read_rows(conn, SELECT_OFFSETS, pk)?;
    if raw.is_none_or(<[u8]>::is_empty) && batches.is_empty() && offsets.is_empty() {
        return Ok(None);
    }
    let header = decode_header(raw)?;
    OneTimeSignatureSecrets::from_rows(&header, &batches, &offsets)
        .map(Some)
        .map_err(registry_error)
}

/// What [`sync`] wrote.
pub(super) struct Synced {
    /// The header the caller must store to complete the transition.
    pub header: Option<VotingHeader>,
    /// Subkey rows were written wholesale: erase them from the log at once.
    pub bulk: bool,
}

/// go `syncVotingRows`: bring the rows from the `stored` header to the state
/// of `secrets`, writing only the difference. Refuses to write secrets behind
/// the stored ones, which would bring deleted keys back.
pub(super) fn sync(
    conn: &Connection,
    pk: i64,
    stored: &VotingHeader,
    secrets: &OneTimeSignatureSecrets,
) -> Result<Synced, rusqlite::Error> {
    let mem = secrets.header();
    if stored_header_ahead(stored, &mem) {
        return Err(registry_error(format!(
            "stored voting state (batch {}, offset {}, {}+{} subkeys) is ahead of memory (batch \
             {}, offset {}, {}+{} subkeys): stale or corrupt store; refusing to resurrect deleted \
             keys",
            stored.first_batch,
            stored.first_offset,
            stored.batch_count,
            stored.offset_count,
            mem.first_batch,
            mem.first_offset,
            mem.batch_count,
            mem.offset_count,
        )));
    }
    if *stored == mem {
        return Ok(Synced {
            header: None,
            bulk: false,
        });
    }
    let rolled = stored.first_batch != mem.first_batch;
    if apply_transition(conn, pk, stored, &mem, secrets)? {
        return Ok(Synced {
            header: Some(mem),
            bulk: rolled,
        });
    }
    tracing::warn!(
        "participation voting subkey rows were inconsistent with the stored header and have been \
         rebuilt from memory"
    );
    rewrite(conn, pk, secrets)?;
    Ok(Synced {
        header: None,
        bulk: true,
    })
}

/// go `deleteExactly`: false when the delete did not remove `expected` rows.
fn delete_exactly(
    conn: &Connection,
    sql: &str,
    args: impl rusqlite::Params,
    expected: u64,
) -> Result<bool, rusqlite::Error> {
    Ok(conn.execute(sql, args)? as u64 == expected)
}

/// go `applyVotingTransition`: false when the stored rows drifted from the
/// header.
fn apply_transition(
    conn: &Connection,
    pk: i64,
    stored: &VotingHeader,
    mem: &VotingHeader,
    secrets: &OneTimeSignatureSecrets,
) -> Result<bool, rusqlite::Error> {
    if mem.exhausted() {
        return Ok(
            delete_exactly(conn, DELETE_BATCHES, params![pk], stored.batch_count)?
                && delete_exactly(conn, DELETE_OFFSETS, params![pk], stored.offset_count)?,
        );
    }
    if mem.first_batch == stored.first_batch {
        // The guard of `sync` gives mem.first_offset >= stored.first_offset.
        let consumed = mem.first_offset - stored.first_offset;
        if mem.batch_count != stored.batch_count
            || mem.offset_count.checked_add(consumed) != Some(stored.offset_count)
        {
            return Ok(false);
        }
        return delete_exactly(
            conn,
            DELETE_OFFSETS_BELOW,
            params![pk, mem.first_offset as i64],
            consumed,
        );
    }
    // A batch rollover: batch rows go from the front, offset rows are new.
    if mem.batch_count > stored.batch_count {
        return Ok(false);
    }
    if !delete_exactly(
        conn,
        DELETE_BATCHES_BELOW,
        params![pk, mem.first_batch as i64],
        stored.batch_count - mem.batch_count,
    )? || !delete_exactly(conn, DELETE_OFFSETS, params![pk], stored.offset_count)?
    {
        return Ok(false);
    }
    insert_rows(conn, INSERT_OFFSET, pk, &secrets.encoded_offsets())?;
    Ok(true)
}

/// The header stored for the record `pk`.
pub(super) fn stored_header(
    conn: &Connection,
    pk: i64,
) -> Result<Option<Vec<u8>>, rusqlite::Error> {
    Ok(conn
        .query_row(
            "SELECT votingHeader FROM Rolling WHERE pk=?1",
            params![pk],
            |row| row.get::<_, Option<Vec<u8>>>(0),
        )
        .optional()?
        .flatten())
}
