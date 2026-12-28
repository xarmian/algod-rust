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

//! The rounds a node can still answer for, as go's trackers have them (issues
//! #2959, #2148).
//!
//! go writes its account database behind the block database: `dbRound` moves
//! to `latest - MaxAcctLookback` at most every `balancesFlushInterval`, or
//! sooner when `pendingDeltasFlushThreshold` accounts have changed
//! (`ledger/tracker.go` `scheduleCommit`). State deltas are served for rounds
//! after `dbRound`, and past state from `dbRound` on. When go starts it
//! evaluates the blocks after `dbRound` again (`trackerRegistry.replay`), so
//! both are there at once.
//!
//! This ledger writes the state of every block at once. It keeps the same
//! `dbRound` as a number, and in the block's own transaction the pre-images of
//! the rounds after it ([`RoundUndo`], table `undorounds`). At start the
//! pre-images give the state of `dbRound`, on which the later blocks are
//! evaluated again in memory.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use algo_error::AlgoError;
use algo_types::{Address, Round};
use rusqlite::{params, Connection};

use crate::undo_journal::RoundUndo;

/// go's `balancesFlushInterval` (`ledger/acctupdates.go`).
pub(crate) const FLUSH_INTERVAL: Duration = Duration::from_secs(5);

/// go's `pendingDeltasFlushThreshold` (`ledger/acctupdates.go`).
pub(crate) const PENDING_DELTAS_THRESHOLD: usize = 128;

/// How far go's `dbRound` would be.
#[derive(Debug)]
pub(crate) struct History {
    /// `MaxAcctLookback`.
    pub(crate) lookback: u64,
    pub(crate) db_round: u64,
    /// The last round whose pre-images are committed to the table.
    pub(crate) saved: u64,
    pub(crate) flush_interval: Duration,
    /// When `db_round` last moved; `None` lets it move at once.
    pub(crate) last_flush: Option<Instant>,
}

impl History {
    pub(crate) fn new(lookback: u64, latest: u64) -> Self {
        Self {
            lookback,
            db_round: latest,
            saved: latest,
            flush_interval: FLUSH_INTERVAL,
            last_flush: None,
        }
    }

    /// Whether go would write its accounts now: `pending` accounts changed in
    /// the rounds it would write.
    pub(crate) fn flush_due(&self, pending: usize) -> bool {
        pending >= PENDING_DELTAS_THRESHOLD
            || self
                .last_flush
                .is_none_or(|at| at.elapsed() > self.flush_interval)
    }
}

/// The accounts a round changed, go's `len(delta.Accts)`.
pub(crate) fn changed_accounts(undo: &RoundUndo) -> usize {
    let mut of: HashSet<&Address> = undo.accounts.keys().collect();
    of.extend(undo.asset_holdings.keys().map(|(addr, _)| addr));
    of.extend(undo.app_local_states.keys().map(|(addr, _)| addr));
    of.len()
}

fn err(what: &str, e: impl std::fmt::Display) -> AlgoError {
    AlgoError::Ledger {
        message: format!("undo rounds: {what}: {e}"),
    }
}

pub(crate) fn save(conn: &Connection, undo: &RoundUndo) -> Result<(), AlgoError> {
    let data = algo_codec::to_vec_named_str_preserving(undo).map_err(|e| err("encode", e))?;
    conn.prepare_cached("INSERT OR REPLACE INTO undorounds(rnd, data) VALUES(?1, ?2)")
        .and_then(|mut s| s.execute(params![undo.round.0 as i64, data]))
        .map_err(|e| err("save", e))?;
    Ok(())
}

pub(crate) fn delete_through(conn: &Connection, round: u64) -> Result<(), AlgoError> {
    conn.prepare_cached("DELETE FROM undorounds WHERE rnd <= ?1")
        .and_then(|mut s| s.execute(params![round as i64]))
        .map_err(|e| err("delete", e))?;
    Ok(())
}

pub(crate) fn delete_all(conn: &Connection) -> Result<(), AlgoError> {
    conn.execute("DELETE FROM undorounds", [])
        .map_err(|e| err("delete", e))?;
    Ok(())
}

/// The saved rounds up to `latest`, oldest first; nothing unless they run
/// without a gap up to it (a database moved on without them).
pub(crate) fn load(conn: &Connection, latest: Round) -> Result<Vec<RoundUndo>, AlgoError> {
    let mut statement = conn
        .prepare("SELECT rnd, data FROM undorounds ORDER BY rnd")
        .map_err(|e| err("load", e))?;
    let rows = statement
        .query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })
        .map_err(|e| err("load", e))?;
    let mut out: Vec<RoundUndo> = Vec::new();
    for row in rows {
        let (round, data) = row.map_err(|e| err("load", e))?;
        // The bytes are this process's own: an asset name that is not UTF-8
        // was written as `serde_raw_str`'s placeholder.
        let decoded: Result<RoundUndo, _> =
            algo_types::serde_bytes_array::serde_raw_str::with_ext_accepted(|| {
                rmp_serde::from_slice(&data)
            });
        // Saved by a build that wrote them otherwise: no undo data.
        let undo = match decoded {
            Ok(undo) => undo,
            Err(e) => {
                tracing::warn!(round, "undo rounds: cannot read the saved round: {e}");
                return Ok(Vec::new());
            }
        };
        if undo.round.0 != round as u64 || out.last().is_some_and(|l| l.round.0 + 1 != undo.round.0)
        {
            return Ok(Vec::new());
        }
        out.push(undo);
    }
    match out.last() {
        Some(last) if last.round == latest => Ok(out),
        _ => Ok(Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use algo_types::{
        AccountData, AccountStatus, AppLocalState, AppParams, AssetHolding, AssetParams,
        AssetParamsRecord, StateSchema, TealValue,
    };

    fn schema() -> StateSchema {
        StateSchema {
            num_uint: 3,
            num_byte_slice: 4,
        }
    }

    fn kv() -> std::collections::BTreeMap<Vec<u8>, TealValue> {
        [
            (vec![0, 0xff], TealValue::Uint(u64::MAX)),
            (b"k".to_vec(), TealValue::Bytes(vec![0xfe; 40])),
        ]
        .into()
    }

    fn asset() -> AssetParams {
        AssetParams {
            total: 7,
            decimals: 2,
            default_frozen: true,
            unit_name: vec![0xff, b'u'],
            asset_name: b"name".to_vec(),
            url: b"url".to_vec(),
            metadata_hash: Some([9; 32]),
            manager: Some(Address([1; 32])),
            reserve: Some(Address([2; 32])),
            freeze: Some(Address([3; 32])),
            clawback: Some(Address([4; 32])),
        }
    }

    /// Every field of every value a round can hold comes back from the table.
    #[test]
    fn saved_pre_images_are_read_back_whole() {
        let app = AppParams {
            approval_program: vec![8, 1],
            clear_state_program: vec![8, 2],
            global_state: kv(),
            global_state_schema: schema(),
            local_state_schema: schema(),
            extra_program_pages: 3,
            size_sponsor: Address([5; 32]),
            version: 6,
            creator: Address([10; 32]),
            family_box_access: true,
            foreign_box_reads: true,
        };
        let local = AppLocalState {
            schema: schema(),
            key_value: kv(),
        };
        let holding = AssetHolding {
            amount: 11,
            frozen: true,
        };
        let account = AccountData {
            micro_algos: 1,
            rewards_base: 2,
            rewarded_micro_algos: 3,
            status: AccountStatus::Online,
            vote_id: Some([1; 32]),
            selection_id: Some([2; 32]),
            state_proof_id: Some([3; 64]),
            vote_first_valid: 4,
            vote_last_valid: 5,
            vote_key_dilution: 6,
            auth_addr: Some(Address([7; 32])),
            total_assets_opted_in: 8,
            total_created_assets: 9,
            total_apps_opted_in: 10,
            total_created_apps: 11,
            total_extra_app_pages: 12,
            total_box_bytes: 13,
            total_boxes: 14,
            total_app_schema: schema(),
            incentive_eligible: true,
            last_proposed: 15,
            last_heartbeat: 16,
            update_round: 17,
            asset_params: [(1, asset())].into(),
            assets: [(1, holding.clone())].into(),
            app_local_states: [(2, local.clone())].into(),
            app_params: [(2, app.clone())].into(),
        };
        let mut undo = RoundUndo {
            round: Round(5),
            ..Default::default()
        };
        undo.totals_before.offline.money = 3;
        undo.totals_before.online.reward_units = 4;
        undo.totals_before.rewards_level = 9;
        let a = Address([6; 32]);
        undo.accounts.insert(a, Some(account));
        undo.accounts
            .insert(Address([0; 32]), Some(AccountData::default()));
        undo.accounts.insert(Address([8; 32]), None);
        undo.asset_holdings.insert((a, 1), Some(holding));
        undo.asset_params.insert(
            1,
            Some(AssetParamsRecord {
                params: asset(),
                creator: a,
            }),
        );
        undo.app_params.insert(2, Some(app));
        undo.app_local_states.insert((a, 2), Some(local));
        undo.boxes.insert((2, vec![0xff, 0]), Some(Vec::new()));
        undo.boxes.insert((2, Vec::new()), None);

        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE undorounds (rnd INTEGER PRIMARY KEY, data BLOB)")
            .unwrap();
        save(&conn, &undo).unwrap();
        let back = load(&conn, Round(5)).unwrap().remove(0);
        assert_eq!(back.round, undo.round);
        assert_eq!(back.totals_before, undo.totals_before);
        assert_eq!(back.accounts, undo.accounts);
        assert_eq!(back.asset_holdings, undo.asset_holdings);
        assert_eq!(back.asset_params, undo.asset_params);
        assert_eq!(back.app_params, undo.app_params);
        assert_eq!(back.app_local_states, undo.app_local_states);
        assert_eq!(back.boxes, undo.boxes);
    }

    /// Rows that do not run without a gap up to the latest round are of no use.
    #[test]
    fn a_table_that_does_not_reach_the_latest_round_gives_nothing() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE undorounds (rnd INTEGER PRIMARY KEY, data BLOB)")
            .unwrap();
        let round = |r| RoundUndo {
            round: Round(r),
            ..Default::default()
        };
        for r in [3, 4] {
            save(&conn, &round(r)).unwrap();
        }
        assert_eq!(load(&conn, Round(4)).unwrap().len(), 2);
        assert!(load(&conn, Round(5)).unwrap().is_empty());
        save(&conn, &round(6)).unwrap();
        assert!(load(&conn, Round(6)).unwrap().is_empty());
        delete_through(&conn, 4).unwrap();
        assert_eq!(load(&conn, Round(6)).unwrap().len(), 1);
        // A row that this build cannot read does not stop the node.
        conn.execute("UPDATE undorounds SET data = x'c1' WHERE rnd = 6", [])
            .unwrap();
        assert!(load(&conn, Round(6)).unwrap().is_empty());
    }
}
