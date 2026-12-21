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

//! SQLite-backed ledger storage with Go-compatible schema.
//!
//! Implements `LedgerStore` using `rusqlite`, matching go-algorand's
//! trackerdb table layout. AccountData is serialized as msgpack blobs
//! using Go-compatible codec keys.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use algo_error::AlgoError;
use algo_types::{
    AccountData, AccountStatus, Address, AppLocalState, AppParams, AssetHolding, AssetParams,
    AssetParamsRecord, BlockHeader, Round, StateSchema, TealValue,
};
use rusqlite::{params, Connection, OptionalExtension};

use crate::catchpoint::verify::{encode_mixed_map, encode_msgpack_uint};
use crate::lease::LeaseTable;
use crate::rewards::{normalized_online_balance, REWARD_UNITS};
use crate::store_trait::{LedgerStore, VoterAgreementData};

/// Compute the normalized online balance for an account and convert to i64
/// for SQLite storage. Panics if the result does not fit in i64.
fn account_nob_i64(account: &AccountData) -> i64 {
    let nob = normalized_online_balance(
        account.status,
        account.micro_algos,
        account.rewards_base,
        REWARD_UNITS,
    );
    i64::try_from(nob).expect("normalized online balance should fit in i64")
}

/// Mirrors go-algorand's `BaseOnlineAccountData.IsVotingEmpty`
/// (`ledger/store/trackerdb/data.go`, via `BaseVotingData.IsEmpty`): true
/// when every participation-key field is at its zero value, i.e. this
/// `onlineaccounts` row represents an offline marker rather than a real
/// online snapshot.
pub(crate) fn is_voting_empty(account: &AccountData) -> bool {
    account.vote_id.is_none()
        && account.selection_id.is_none()
        && account.state_proof_id.is_none()
        && account.vote_first_valid == 0
        && account.vote_last_valid == 0
        && account.vote_key_dilution == 0
}

// ---------------------------------------------------------------------------
// Schema DDL
// ---------------------------------------------------------------------------
//
// go-algorand splits the ledger database into two SQLite files
// (`<prefix>.tracker.sqlite` for tracker tables and `<prefix>.block.sqlite`
// for the block archive — see `../go-algorand/ledger/ledger.go:327,336`).
// We mirror that layout by opening the tracker file as the `main` schema and
// `ATTACH`-ing the block file as the `blockdb` schema on the same connection.
// All block-table SQL therefore qualifies the table as `blockdb.blocks`.

/// DDL run on the tracker connection (the `main` schema). Mirrors
/// go-algorand's `accountsSchema` plus the auxiliary tables used by the Rust
/// reimplementation. Excludes the `blocks` table — that lives in the
/// attached `blockdb` schema (`SCHEMA_BLOCK_SQL`).
const SCHEMA_TRACKER_SQL: &str = "
CREATE TABLE IF NOT EXISTS acctrounds (
    id    TEXT PRIMARY KEY,
    rnd   INTEGER
);

CREATE TABLE IF NOT EXISTS accounttotals (
    id                           TEXT PRIMARY KEY,
    online                       INTEGER,
    onlinerewardunits            INTEGER,
    offline                      INTEGER,
    offlinerewardunits           INTEGER,
    notparticipating             INTEGER,
    notparticipatingrewardunits  INTEGER,
    rewardslevel                 INTEGER
);

CREATE TABLE IF NOT EXISTS accountbase (
    addrid                  INTEGER PRIMARY KEY NOT NULL,
    address                 BLOB NOT NULL,
    data                    BLOB,
    normalizedonlinebalance INTEGER
);

CREATE UNIQUE INDEX IF NOT EXISTS accountbase_address_idx ON accountbase (address);

CREATE INDEX IF NOT EXISTS onlineaccountbals
    ON accountbase ( normalizedonlinebalance, address, data ) WHERE normalizedonlinebalance>0;

-- `ctype` matches Go's post-migration shape:
-- `../go-algorand/ledger/store/trackerdb/sqlitedriver/schema.go:970`
-- (`ALTER TABLE resources ADD COLUMN ctype INTEGER NOT NULL DEFAULT -1`).
-- Pre-existing Rust DBs with a nullable `ctype` are rebuilt to this shape
-- in `migrate_resources_ctype_not_null` during open.
CREATE TABLE IF NOT EXISTS resources (
    addrid  INTEGER NOT NULL,
    aidx    INTEGER NOT NULL,
    data    BLOB    NOT NULL,
    ctype   INTEGER NOT NULL DEFAULT -1,
    PRIMARY KEY (addrid, aidx)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS assetcreators (
    asset   INTEGER PRIMARY KEY,
    creator BLOB,
    ctype   INTEGER
);

-- Catchpoint catalog. Matches
-- `../go-algorand/ledger/store/trackerdb/sqlitedriver/schema.go:60-65`
-- byte-for-byte modulo the IF NOT EXISTS clause. Phase A is reader-only;
-- the row is populated by the catchpoint tracker (out of scope for
-- PLAN-35, see PLAN-37). The table must exist with this exact shape so a
-- Go-written DB containing rows here re-opens cleanly under Rust, and a
-- Rust-initialized DB re-opens cleanly under Go.
CREATE TABLE IF NOT EXISTS storedcatchpoints (
    round     INTEGER PRIMARY KEY,
    filename  TEXT NOT NULL,
    catchpoint TEXT NOT NULL,
    filesize  size NOT NULL,
    pinned    INTEGER NOT NULL
);

-- First-stage catchpoint metadata. Matches
-- `../go-algorand/ledger/store/trackerdb/sqlitedriver/schema.go:143-146`.
-- `info` is a msgp-encoded `catchpointFirstStageInfo`. Empty for the
-- reader path; the writer is downstream of PLAN-35.
CREATE TABLE IF NOT EXISTS catchpointfirststageinfo (
    round INTEGER PRIMARY KEY NOT NULL,
    info  BLOB NOT NULL
);

-- Unfinished catchpoints staging. Matches
-- `../go-algorand/ledger/store/trackerdb/sqlitedriver/schema.go:148-151`.
-- Empty for the reader path; the writer is downstream of PLAN-35.
CREATE TABLE IF NOT EXISTS unfinishedcatchpoints (
    round     INTEGER PRIMARY KEY NOT NULL,
    blockhash BLOB NOT NULL
);

-- G6 part 3 (TASK-107) removed the Rust-only `algod_rust_meta` table.
-- Chain-level state is derived from `acctrounds.acctbase` + the
-- committed block's header (see `derive_chain_meta_from_latest_block`).
-- Sync-state persistence (Rust-only operational state) moved to
-- namespaced `algod_rust_sync_*` keys in `catchpointstate` — Go's own
-- k-v table, which ignores unknown keys (precedent: TASK-110's
-- `algod_rust_kvstore_null_norm_v1` marker). `DROP TABLE IF EXISTS
-- algod_rust_meta` runs at open below to clean up DBs initialized by
-- a pre-G6-part-3 binary.

-- Go-compatible paged trie storage. Matches
-- `../go-algorand/ledger/store/trackerdb/sqlitedriver/schema.go:66-68`
-- byte-for-byte modulo the IF NOT EXISTS clause. Each row is one page
-- of the merkle trie serialized with the format documented on
-- `algo_ledger::merkle_page::Page`. This is the sole source of truth
-- for trie persistence; the Rust-only single-blob `merkle_trie` table
-- (DDL removed in PLAN-36 G4 / TASK-118) is no longer created. Old
-- Rust DBs may still carry an orphan `merkle_trie` row, but the
-- runtime neither reads nor writes it.
CREATE TABLE IF NOT EXISTS accounthashes (
    id   INTEGER PRIMARY KEY,
    data BLOB
);

-- Staging table for catchpoint imports. Mirrors
-- `../go-algorand/ledger/store/trackerdb/sqlitedriver/catchpoint.go:534`;
-- the orchestrator writes new pages here and renames the table to
-- `accounthashes` once the catchpoint is fully imported. Created
-- up-front by `IF NOT EXISTS` so the import path doesn't have to.
CREATE TABLE IF NOT EXISTS catchpointaccounthashes (
    id   INTEGER PRIMARY KEY,
    data BLOB
);

CREATE TABLE IF NOT EXISTS kvstore (
    key   BLOB PRIMARY KEY,
    value BLOB
);

CREATE TABLE IF NOT EXISTS txtail (
    rnd INTEGER PRIMARY KEY NOT NULL,
    data BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS onlineaccounts (
    address BLOB NOT NULL,
    updround INTEGER NOT NULL,
    normalizedonlinebalance INTEGER NOT NULL,
    votelastvalid INTEGER NOT NULL,
    data BLOB NOT NULL,
    PRIMARY KEY (address, updround)
);

CREATE INDEX IF NOT EXISTS onlineaccountnorm
    ON onlineaccounts (normalizedonlinebalance, address);

CREATE INDEX IF NOT EXISTS onlineaccounts_votelastvalid_idx
    ON onlineaccounts (votelastvalid);

CREATE TABLE IF NOT EXISTS onlineroundparamstail (
    rnd INTEGER NOT NULL PRIMARY KEY,
    data BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS catchpointstate (
    id TEXT PRIMARY KEY,
    intval INTEGER,
    strval TEXT
);

CREATE TABLE IF NOT EXISTS stateproofverification (
    lastattestedround INTEGER PRIMARY KEY NOT NULL,
    verificationcontext BLOB NOT NULL
);

-- Voters-snapshot cache (issue #780): mirrors go-algorand's in-memory
-- `votersTracker.votersForRoundCache`. Persisted (rather than kept purely
-- in-memory) so a restarted node doesn't lose a snapshot it needs to serve a
-- block within `StateProofVotersLookback` rounds of restart.
CREATE TABLE IF NOT EXISTS votersnapshot (
    round INTEGER PRIMARY KEY NOT NULL,
    voterscommitment BLOB NOT NULL,
    onlinetotalweight INTEGER NOT NULL
);

-- Full participant-array cache for the voters snapshot (issue #912): the
-- `Vec<Participant>` selected at a voters round (state-proof key commitment
-- + weight, per `voters::encode_participants`), retained so a future
-- state-proof signing/proving daemon can rebuild the vector-commitment tree
-- and build/verify a `StateProofSig` -- go persists the equivalent data in
-- the `stateproof` package's own `provers` table (`stateproof/db.go`,
-- built from the ledger's in-memory `votersForRoundCache` at
-- `OnPrepareVoterCommit` time). algod-rust has no separate in-memory
-- ledger-side voters cache to draw from later, so the full array is
-- persisted here instead, in the *same* tracker database/transaction as
-- `votersnapshot` above, at snapshot time -- same round key, same
-- retention lifecycle (`crate::voters_tracker::prune_voters_snapshots`).
CREATE TABLE IF NOT EXISTS votersparticipants (
    round INTEGER PRIMARY KEY NOT NULL,
    participants BLOB NOT NULL
);
";

/// DDL run on the attached `blockdb` schema. Mirrors
/// `../go-algorand/ledger/store/blockdb/blockdb.go:35-40` byte-for-byte
/// (modulo the `IF NOT EXISTS` clause we always use).
pub(crate) const SCHEMA_BLOCK_SQL: &str = "
CREATE TABLE IF NOT EXISTS blockdb.blocks (
    rnd INTEGER PRIMARY KEY,
    proto TEXT,
    hdrdata BLOB,
    blkdata BLOB,
    certdata BLOB
);
";

/// Suffix appended to the ledger prefix to form the tracker file path,
/// matching go-algorand's `<prefix>.tracker.sqlite` convention
/// (`../go-algorand/ledger/ledger.go:327`).
pub const TRACKER_SUFFIX: &str = ".tracker.sqlite";

/// Suffix appended to the ledger prefix to form the block file path,
/// matching go-algorand's `<prefix>.block.sqlite` convention
/// (`../go-algorand/ledger/ledger.go:336`).
pub const BLOCK_SUFFIX: &str = ".block.sqlite";

/// Default SQLite `synchronous` pragma value for the main ledger
/// connection — go's `LedgerSynchronousMode` default (`FULL` = 2,
/// `../go-algorand/config/local_defaults.go:106`). Overridable via
/// [`SqliteLedger::set_synchronous_mode`] (issue #749).
pub const DEFAULT_LEDGER_SYNCHRONOUS_MODE: i64 = 2;

/// Default `journal_size_limit` of the tracker database, in bytes (issue
/// #2206). A long-lived read transaction (an automatic catchpoint export,
/// the lazy trie loader, an external tool) pins the tracker WAL, which then
/// grows by every block committed meanwhile; SQLite reuses the file from its
/// start once the reader is gone but keeps its peak size unless this limit
/// is set, so a long export would leave the peak on disk for good. With the
/// limit, the next WAL restart cuts the file back to this size. It bounds
/// only the residual file, not growth during the pin (inherent to a
/// consistent snapshot); 64 MiB is far above a normal working set (about 80
/// KB per block).
///
/// Applied to the connections that write the tracker WAL: the
/// [`SqliteLedger`] connection (`init`) and the raw rebuild connection
/// [`open_ledger_connection_with_sync_mode`] (catchpoint import/verify and
/// other bulk-loading maintenance). Not applied to read-only connections
/// (snapshots, the lazy trie loader, the read pool), which never restart the
/// WAL. The block archive file has its own limit, [`DEFAULT_BLOCK_WAL_SIZE_LIMIT`]. No `config.json` field: the value is a
/// disk-space safety net far above any working set, not a tuning knob.
// DIVERGENCE DIV-008: journal_size_limit on the tracker, go sets none (issue #2206).
pub const DEFAULT_TRACKER_WAL_SIZE_LIMIT: i64 = 64 * 1024 * 1024;

/// go's `config.Local.MaxAcctLookback` default (`localTemplate.go`,
/// `version[23]:"4"`): the online-history retention lag, see
/// `SqliteLedger::set_max_acct_lookback` (issue #2697).
pub const DEFAULT_MAX_ACCT_LOOKBACK: u64 = 4;

/// `PRAGMA main.journal_size_limit` on a tracker-writing connection. A
/// negative value would mean "no limit" in SQLite and silently disable the
/// protection, so it is rejected.
fn apply_tracker_wal_size_limit(conn: &Connection, bytes: i64) -> Result<(), AlgoError> {
    if bytes < 0 {
        return Err(AlgoError::Ledger {
            message: format!(
                "journal_size_limit must not be negative (SQLite reads that as 'no limit'), got {bytes}"
            ),
        });
    }
    conn.execute_batch(&format!("PRAGMA main.journal_size_limit={bytes};"))
        .map_err(|e| AlgoError::Ledger {
            message: format!("journal_size_limit pragma error: {e}"),
        })
}

/// The block archive WAL size from which [`SqliteLedger::commit_block`]
/// truncates it between blocks (issue #2205); about the size SQLite's own
/// auto-checkpoint (1000 pages) lets it reach.
const BLOCK_WAL_RESTART_BYTES: u64 = 4 * 1024 * 1024;

/// rusqlite's default busy timeout, restored after the non-waiting block WAL
/// checkpoint.
const DEFAULT_BUSY_TIMEOUT: Duration = Duration::from_millis(5000);

/// Default `journal_size_limit` of the block archive file, in bytes (issue
/// #2205). The Docker `catchup` tier left `ledger.block.sqlite-wal` at 248 MB
/// beside a 4 MB block file after a betanet catchup (60 KB block bodies): a
/// reader (or the lookback import's one large transaction) had let the WAL
/// grow, and SQLite keeps a WAL file at its peak size after the restart unless
/// this limit cuts it back. Same reasoning and same marker as
/// [`DEFAULT_TRACKER_WAL_SIZE_LIMIT`]; 32 MiB is far above the WAL of a normal
/// block commit (about 60 KB).
// DIVERGENCE DIV-008: journal_size_limit on the block archive, go sets none (issue #2205).
pub const DEFAULT_BLOCK_WAL_SIZE_LIMIT: i64 = 32 * 1024 * 1024;

/// `PRAGMA <schema>.journal_size_limit` on a connection that writes the block
/// archive file (`blockdb` on the ledger connection, `main` on the archive
/// writer). A negative value would mean "no limit" and is rejected.
fn apply_block_wal_size_limit(
    conn: &Connection,
    schema: &str,
    bytes: i64,
) -> Result<(), AlgoError> {
    if bytes < 0 {
        return Err(AlgoError::Ledger {
            message: format!(
                "journal_size_limit must not be negative (SQLite reads that as 'no limit'), got {bytes}"
            ),
        });
    }
    conn.execute_batch(&format!("PRAGMA {schema}.journal_size_limit={bytes};"))
        .map_err(|e| AlgoError::Ledger {
            message: format!("block journal_size_limit pragma error: {e}"),
        })
}

/// Default SQLite `synchronous` pragma value for rebuild-shaped
/// connections that bulk-load a fresh accounts snapshot (catchpoint
/// import/verify, catchpoint-sync bulk import) — go's
/// `AccountsRebuildSynchronousMode` default (`NORMAL` = 1,
/// `../go-algorand/config/local_defaults.go:25`). This is the value both
/// [`open_ledger_connection`] and `SyncEngine::open_db` hardcoded
/// unconditionally before issue #749.
pub const DEFAULT_ACCOUNTS_REBUILD_SYNCHRONOUS_MODE: i64 = 1;

/// Run SQLite `VACUUM` on `conn`'s main schema — go's
/// `OptimizeAccountsDatabaseOnStartup` (`config.Local`, issue #749). Free
/// function for callers holding a raw [`Connection`] (e.g. catchpoint
/// import CLI tooling) rather than a [`SqliteLedger`]; see
/// [`SqliteLedger::vacuum_accounts_database`] for the method form.
pub fn vacuum_connection(conn: &Connection) -> Result<(), AlgoError> {
    conn.execute_batch("VACUUM;")
        .map_err(|e| AlgoError::Ledger {
            message: format!("vacuum accounts database error: {e}"),
        })
}

/// Clamp an operator-supplied `synchronous` pragma value to SQLite's valid
/// range (`0` = OFF .. `3` = EXTRA), matching go's own PRAGMA-level values
/// (`../go-algorand/util/db/dbutil.go:441-461`). An out-of-range value from
/// a hand-edited `config.json` is clamped rather than rejected — this pragma
/// only affects durability/performance trade-offs, not correctness, so a
/// bogus value degrading gracefully to the nearest valid mode is preferable
/// to refusing to start the node.
pub(crate) fn clamp_synchronous_mode(mode: i64) -> i64 {
    mode.clamp(0, 3)
}

/// Derive the ledger prefix from a path that may already include a
/// `.sqlite` or `.tracker.sqlite` suffix.
///
/// Examples:
/// - `/foo/ledger` → `/foo/ledger`
/// - `/foo/ledger.sqlite` → `/foo/ledger`
/// - `/foo/ledger.tracker.sqlite` → `/foo/ledger`
/// - `/foo/ledger.block.sqlite` → `/foo/ledger`
///
/// Kept as a free function so CLI callers can normalize a `--ledger-path`
/// argument to a prefix before handing it to other tooling.
pub fn derive_ledger_prefix(path: &Path) -> std::path::PathBuf {
    let s = path.to_string_lossy();
    let trimmed = s
        .strip_suffix(TRACKER_SUFFIX)
        .or_else(|| s.strip_suffix(BLOCK_SUFFIX))
        .or_else(|| s.strip_suffix(".sqlite"))
        .unwrap_or(&s);
    std::path::PathBuf::from(trimmed.to_string())
}

/// Compute the tracker file path for a given ledger prefix.
pub fn tracker_path_for_prefix(prefix: &Path) -> std::path::PathBuf {
    let mut s = prefix.as_os_str().to_owned();
    s.push(TRACKER_SUFFIX);
    std::path::PathBuf::from(s)
}

/// go's msgp encoding of `ledgercore.OnlineRoundParamsData`
/// (`ledger/ledgercore/msgp_gen.go`): a map of the non-zero fields in key
/// order `online`, `proto`, `rwdlvl`.
pub(crate) fn encode_online_round_params_data(
    online: u64,
    rewards_level: u64,
    proto: &str,
) -> Vec<u8> {
    let mut entries: Vec<(&str, Vec<u8>)> = Vec::new();
    if online != 0 {
        entries.push(("online", encode_msgpack_uint(online)));
    }
    if !proto.is_empty() {
        let mut p = Vec::new();
        rmp::encode::write_str(&mut p, proto).expect("write_str to Vec never fails");
        entries.push(("proto", p));
    }
    if rewards_level != 0 {
        entries.push(("rwdlvl", encode_msgpack_uint(rewards_level)));
    }
    encode_mixed_map(&entries)
}

/// Directory of a ledger's catchpoint first stages (go: the tracker's
/// `catchpoints/` data directory): `<prefix>.catchpoints`.
pub fn first_stage_dir_for_prefix(prefix: &Path) -> std::path::PathBuf {
    let mut s = prefix.as_os_str().to_owned();
    s.push(".catchpoints");
    std::path::PathBuf::from(s)
}

/// Open a read-only connection to the tracker of `prefix` and pin its read
/// snapshot to `round`: `BEGIN DEFERRED` takes the snapshot at the first
/// read, so read the accounts round now (issue #2748).
fn open_catchpoint_snapshot(prefix: &Path, round: u64) -> Result<Connection, AlgoError> {
    let err = |e: rusqlite::Error| AlgoError::Ledger {
        message: format!("catchpoint snapshot: {e}"),
    };
    let conn = Connection::open_with_flags(
        tracker_path_for_prefix(prefix),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(err)?;
    conn.execute_batch("BEGIN DEFERRED").map_err(err)?;
    let base: i64 = conn
        .query_row(
            "SELECT rnd FROM acctrounds WHERE id = 'acctbase'",
            [],
            |r| r.get(0),
        )
        .map_err(err)?;
    if base as u64 != round {
        return Err(AlgoError::Ledger {
            message: format!("catchpoint snapshot is at round {base}, not {round}"),
        });
    }
    Ok(conn)
}

/// go `finishCatchpoint`: finish the first stage of `balances_round`, if
/// there is one, with the block digest of `round` into `out_path`.
fn finish_automatic_catchpoint(
    stage_dir: &Path,
    balances_round: u64,
    round: u64,
    digest: &[u8; 32],
    out_path: &Path,
) -> Result<Option<crate::catchpoint::ExportResult>, crate::catchpoint::CatchpointError> {
    let Some(first) = crate::catchpoint::read_first_stage(stage_dir, balances_round)? else {
        return Ok(None);
    };
    crate::catchpoint::finish_catchpoint_file(
        &crate::catchpoint::first_stage_data_path(stage_dir, balances_round),
        &first,
        round,
        digest,
        true,
        None,
        out_path,
    )
    .map(Some)
}

/// Compute the block file path for a given ledger prefix.
pub fn block_path_for_prefix(prefix: &Path) -> std::path::PathBuf {
    let mut s = prefix.as_os_str().to_owned();
    s.push(BLOCK_SUFFIX);
    std::path::PathBuf::from(s)
}

/// The newest `onlineaccounts` row of one address (`record_online_account_history`).
///
/// `address IN (?1)` and not `address = ?1` on purpose (issue #2333): with the
/// bundled SQLite (`SQLITE_ENABLE_STAT4`) the planner consumes the variable of
/// the equality on the first column of this composite primary key when the
/// second column is ordered or range-scanned, which makes `rusqlite`'s
/// statement cache (it clears the bindings when it takes a statement back)
/// re-parse and re-plan the statement on EVERY use: ~4.1 us instead of ~1.2 us
/// per query, 23,246 times in a 2,000-block replay. A one-element `IN` is the
/// same lookup (same index, same order, no sort: pinned by
/// `reprepare_tests`) without consuming the variable.
pub(crate) const ONLINE_ACCOUNT_LATEST_SQL: &str =
    "SELECT data FROM onlineaccounts WHERE address IN (?1) ORDER BY updround DESC LIMIT 1";

/// The newest `onlineaccounts` row of one address at or before a round
/// (`get_online_account_at_round`, the read pool's `lookup_agreement_account`).
/// See [`ONLINE_ACCOUNT_LATEST_SQL`] for `IN (?1)`.
pub(crate) const ONLINE_ACCOUNT_AT_ROUND_SQL: &str =
    "SELECT data FROM onlineaccounts WHERE address IN (?1) AND updround <= ?2 ORDER BY updround DESC LIMIT 1";

/// Statement-cached `execute` / `query_row` (issue #1757): rusqlite's plain
/// `Connection::execute` / `query_row` compile their SQL on every call, which
/// the heavy-block profile showed to be a large share of the ~9k writes and
/// the remaining reads of one block apply. These go through the connection's
/// prepared-statement cache instead (same SQL text, same results).
trait CachedConn {
    fn execute_cached<P: rusqlite::Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize>;
    fn query_row_cached<T, P, F>(&self, sql: &str, params: P, f: F) -> rusqlite::Result<T>
    where
        P: rusqlite::Params,
        F: FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>;
}

impl CachedConn for Connection {
    fn execute_cached<P: rusqlite::Params>(&self, sql: &str, params: P) -> rusqlite::Result<usize> {
        self.prepare_cached(sql)?.execute(params)
    }

    fn query_row_cached<T, P, F>(&self, sql: &str, params: P, f: F) -> rusqlite::Result<T>
    where
        P: rusqlite::Params,
        F: FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    {
        self.prepare_cached(sql)?.query_row(params, f)
    }
}

/// Run one parameterless control statement (`BEGIN ...`, `COMMIT`, the lock
/// probe) through the connection's statement cache. `Connection::execute_batch`
/// parses its text on every call; the per-block statements of the apply path
/// are the same few texts every block (issue #2333).
fn exec_cached(conn: &Connection, sql: &str) -> rusqlite::Result<()> {
    conn.prepare_cached(sql)?.execute([]).map(drop)
}

/// Open a raw `rusqlite::Connection` against the ledger pair derived from
/// `path` (a prefix or legacy `.sqlite`-suffixed path). The tracker file is
/// opened as the `main` schema and the block file is attached as `blockdb`.
///
/// This is the lower-level companion to [`SqliteLedger::open`]: it returns a
/// bare connection (without running any schema DDL or loading cached chain
/// state) so callers that perform raw SQL — catchpoint import, ad-hoc
/// maintenance tooling, etc. — can address both schemas through the same
/// connection. Both schemas are switched to WAL mode and `synchronous=NORMAL`
/// (go's `AccountsRebuildSynchronousMode` default — see
/// [`open_ledger_connection_with_sync_mode`] for a configurable variant).
pub fn open_ledger_connection(path: &Path) -> Result<Connection, AlgoError> {
    open_ledger_connection_with_sync_mode(path, DEFAULT_ACCOUNTS_REBUILD_SYNCHRONOUS_MODE)
}

/// Same as [`open_ledger_connection`], but with an explicit SQLite
/// `synchronous` pragma value (`0`=OFF, `1`=NORMAL, `2`=FULL, `3`=EXTRA) —
/// go's `AccountsRebuildSynchronousMode` (`config.Local`, issue #749),
/// applied to this "rebuild"-shaped connection (catchpoint import/verify
/// and other raw-SQL maintenance tooling that bulk-loads a fresh
/// snapshot).
pub fn open_ledger_connection_with_sync_mode(
    path: &Path,
    sync_mode: i64,
) -> Result<Connection, AlgoError> {
    let sync_mode = clamp_synchronous_mode(sync_mode);
    let prefix = derive_ledger_prefix(path);
    let tracker = tracker_path_for_prefix(&prefix);
    let block = block_path_for_prefix(&prefix);
    let conn = Connection::open(&tracker).map_err(|e| AlgoError::Ledger {
        message: format!(
            "sqlite open error opening tracker db {}: {e}",
            tracker.display()
        ),
    })?;
    conn.execute_cached(
        "ATTACH DATABASE ?1 AS blockdb",
        params![block.to_string_lossy().as_ref()],
    )
    .map_err(|e| AlgoError::Ledger {
        message: format!(
            "sqlite attach error opening block db {}: {e}",
            block.display()
        ),
    })?;
    conn.execute_batch(&format!(
        "PRAGMA journal_mode=WAL;
         PRAGMA blockdb.journal_mode=WAL;
         PRAGMA synchronous={sync_mode};
         PRAGMA blockdb.synchronous={sync_mode};"
    ))
    .map_err(|e| AlgoError::Ledger {
        message: format!("set pragmas on ledger connection: {e}"),
    })?;
    // Issue #2206: this connection bulk-writes the tracker WAL.
    apply_tracker_wal_size_limit(&conn, DEFAULT_TRACKER_WAL_SIZE_LIMIT)?;
    Ok(conn)
}

/// Rate-limited (once a minute) warning for a snapshot-time WAL checkpoint
/// that could not backfill: the #2166 bound only holds while no other reader
/// pins the tracker WAL.
fn warn_wal_checkpoint_partial(busy: i64, log: i64, ckpt: i64) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static LAST_WARN_SECS: AtomicU64 = AtomicU64::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let last = LAST_WARN_SECS.load(Ordering::Relaxed);
    if now.saturating_sub(last) >= 60
        && LAST_WARN_SECS
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        tracing::warn!(
            busy,
            log,
            ckpt,
            "tracker WAL checkpoint before a read snapshot was incomplete: another reader \
             holds the WAL, so it can grow until that reader is released"
        );
    }
}

/// Return `true` if a ledger database pair (tracker file) already exists at
/// the given prefix-or-path. Mirrors the "does the on-disk DB exist?" check
/// callers used to perform against a single-file `ledger.sqlite`.
pub fn ledger_exists(path: &Path) -> bool {
    let prefix = derive_ledger_prefix(path);
    tracker_path_for_prefix(&prefix).exists()
}

/// Outcome of [`SqliteLedger::reconcile_cross_file`]. Distinguishes the
/// fresh-DB / consistent / catchpoint-imported / split-commit-gap cases
/// so callers can route to the right startup recovery path.
///
/// `BlockBehind` is the only state that signals a corrupt-on-disk
/// hazard. `CatchpointOnly` is a legitimate shape (right after a
/// standalone catchpoint import, before any blocks have been fetched);
/// callers that REQUIRE the block archive (relay, participate, follow,
/// replay) treat it like `BlockBehind`, while callers that drive a
/// recovery (sync, the catchpoint orchestrator's gossip handoff)
/// accept it and proceed to download blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrossFileState {
    /// Neither the tracker nor `blockdb.blocks` has committed any rounds.
    Empty,
    /// Tracker and `blockdb.blocks` agree on the latest round, or
    /// `blockdb.blocks` is ahead of the tracker (a transient state
    /// during sync where the block is stored before the apply commits).
    /// The tracker's own `current_round` is reported for callers that
    /// want to log it.
    Consistent { round: u64 },
    /// Tracker recorded a round but `blockdb.blocks` is completely
    /// empty. Mirrors the shape produced by the standalone `algod-rust
    /// catchpoint import` command: tracker state has been bulk-loaded
    /// from a catchpoint file but no blocks have been downloaded yet.
    /// `sync` accepts this and refetches; `relay` / `participate` /
    /// `follow` / `replay` treat it as fatal because they cannot
    /// reproduce the block tail.
    CatchpointOnly { tracker_round: u64 },
    /// Tracker recorded round `tracker_round` as committed and
    /// `blockdb.blocks` contains some rows up to `block_max_round`, but
    /// the row for `tracker_round` itself is missing. This is the
    /// split-commit hazard documented on [`SqliteLedger::open_split`]:
    /// a crash between the tracker WAL fsync and the blockdb WAL fsync
    /// left the tracker ahead of the durable block archive. The caller
    /// is responsible for backfilling the missing block(s) or rejecting
    /// startup. Mirrors go-algorand's split tracker/block DB recovery
    /// (`../go-algorand/ledger/ledger.go:327,336`).
    BlockBehind {
        tracker_round: u64,
        block_max_round: u64,
    },
}

/// Remove every file backing a ledger pair (`<prefix>.tracker.sqlite`,
/// `<prefix>.block.sqlite`, and their SQLite WAL/SHM sidecars).
///
/// Matches the cleanup paths in go-algorand's tests
/// (`../go-algorand/ledger/ledger_test.go:1485-2520`) which remove the same
/// six files when a stale DB needs to be recreated. Missing files are
/// silently ignored; the first I/O error stops the cleanup and is returned.
pub fn remove_ledger_files(path: &Path) -> std::io::Result<()> {
    let prefix = derive_ledger_prefix(path);
    for suffix in [
        TRACKER_SUFFIX,
        BLOCK_SUFFIX,
        // SQLite WAL-mode sidecars created next to each DB file.
        ".tracker.sqlite-wal",
        ".tracker.sqlite-shm",
        ".block.sqlite-wal",
        ".block.sqlite-shm",
    ] {
        let mut full = prefix.as_os_str().to_owned();
        full.push(suffix);
        let target = std::path::PathBuf::from(full);
        match std::fs::remove_file(&target) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

// Resource ctype constants (matches Go's `basics.AssetCreatable = 0`, `basics.AppCreatable = 1`)
pub(crate) const CTYPE_ASSET: i64 = 0;
pub(crate) const CTYPE_APP: i64 = 1;

/// Marker key written to `catchpointstate` after the G13 kvstore NULL
/// normalization has run. Namespaced with `algod_rust_` so it cannot
/// collide with Go's well-known keys (Go reads specific keys by name and
/// ignores everything else, so leaving the row in place is safe).
const KVSTORE_NULL_NORM_MARKER: &str = "algod_rust_kvstore_null_norm_v1";

/// G13: one-shot conversion of NULL `kvstore.value` rows to empty BLOBs.
/// Mirrors Go's `performKVStoreNullBlobConversion`. Persists a marker in
/// `catchpointstate` so subsequent opens skip the table scan; idempotent
/// either way.
fn normalize_kvstore_nulls(conn: &Connection) -> rusqlite::Result<()> {
    let already_done: Option<i64> = conn
        .query_row_cached(
            "SELECT intval FROM catchpointstate WHERE id = ?1",
            [KVSTORE_NULL_NORM_MARKER],
            |row| row.get(0),
        )
        .optional()?;
    if already_done == Some(1) {
        return Ok(());
    }

    // Rewrite two shapes that break Rust's `Vec<u8>` reads:
    //   - NULL (pre-G13 Rust and pre-G13 Go)
    //   - empty TEXT (`''`, the literal Go's own
    //     `performKVStoreNullBlobConversion` writes — SQLite stores it
    //     with TEXT affinity, which rusqlite refuses to scan into
    //     `Vec<u8>`). A DB previously migrated by Go would otherwise
    //     have the marker stamped without those values ever being
    //     coerced to BLOB.
    // The `typeof(value) = 'text' AND length(value) = 0` predicate is
    // strict enough not to touch any non-empty TEXT.
    conn.execute_cached(
        "UPDATE kvstore
             SET value = x''
             WHERE value IS NULL
                OR (typeof(value) = 'text' AND length(value) = 0)",
        [],
    )?;
    conn.execute_cached(
        "INSERT OR REPLACE INTO catchpointstate (id, intval) VALUES (?1, 1)",
        [KVSTORE_NULL_NORM_MARKER],
    )?;
    Ok(())
}

/// Marker key written to `catchpointstate` once the txtail restored-txid
/// repair (issue #1707) has run.
const TXTAIL_RESTORED_TXID_MARKER: &str = "algod_rust_txtail_restored_txid_v1";

/// One-shot repair of txtail rows written by builds that hashed the STRIPPED
/// payset (issue #1707). Rebuilds the rows of the retained duplicate-check
/// window (`LOOKBACK_ROUNDS` rounds below the newest stored block) from the
/// stored blocks with the current builder, so duplicate-txid detection is
/// correct immediately after an upgrade. Only rounds that already have a
/// txtail row AND a decodable stored block are touched. Runs once, guarded by
/// a `catchpointstate` marker (Go ignores unknown keys); at most ~1000 block
/// decodes. The marker is written in the same transaction as the rebuilt rows.
fn repair_txtail_restored_txids(conn: &Connection) -> rusqlite::Result<()> {
    let done: Option<i64> = conn
        .query_row_cached(
            "SELECT intval FROM catchpointstate WHERE id = ?1",
            [TXTAIL_RESTORED_TXID_MARKER],
            |row| row.get(0),
        )
        .optional()?;
    if done == Some(1) {
        return Ok(());
    }
    let tx = conn.unchecked_transaction()?;
    let max_rnd: Option<i64> =
        tx.query_row_cached("SELECT MAX(rnd) FROM blockdb.blocks", [], |r| r.get(0))?;
    // Same inclusive window `TxTailDupCache::sync` reads:
    // `current - LOOKBACK_ROUNDS ..= current`.
    let mut all_repaired = true;
    if let Some(max_rnd) = max_rnd {
        let lo = max_rnd.saturating_sub(crate::txtail_cache::LOOKBACK_ROUNDS as i64);
        // Only the round numbers are collected; each block is fetched,
        // decoded and rebuilt one at a time (no blob accumulation).
        let rounds: Vec<i64> = {
            let mut stmt = tx.prepare(
                "SELECT b.rnd FROM blockdb.blocks b
                 JOIN txtail t ON t.rnd = b.rnd
                 WHERE b.rnd >= ?1 AND b.blkdata IS NOT NULL
                 ORDER BY b.rnd",
            )?;
            let it = stmt.query_map([lo], |r| r.get(0))?;
            it.collect::<rusqlite::Result<_>>()?
        };
        for rnd in rounds {
            let blkdata: Vec<u8> = tx.query_row_cached(
                "SELECT blkdata FROM blockdb.blocks WHERE rnd = ?1",
                [rnd],
                |r| r.get(0),
            )?;
            let block = match algo_codec::decode_block(&blkdata) {
                Ok(b) => b,
                Err(e) => {
                    tracing::warn!(
                        "txtail repair: cannot decode stored block {rnd}: {e};                          leaving its row as is and retrying on next open"
                    );
                    all_repaired = false;
                    continue;
                }
            };
            let data = algo_codec::canonical_encode_txtail_round(
                &algo_codec::build_txtail_from_block(&block),
            );
            tx.execute_cached(
                "UPDATE txtail SET data = ?2 WHERE rnd = ?1",
                params![rnd, data],
            )?;
        }
    }
    // The marker is only written when every row in the window was repaired,
    // so a skipped (undecodable) block is retried on the next open.
    if all_repaired {
        tx.execute_cached(
            "INSERT OR REPLACE INTO catchpointstate (id, intval) VALUES (?1, 1)",
            [TXTAIL_RESTORED_TXID_MARKER],
        )?;
    }
    tx.commit()
}

/// SQL condition: the `accountbase` row encodes an empty account (a msgpack map
/// without fields) and owns no resource.
const EMPTY_ACCOUNT_ROW: &str = "data = x'80' \
     AND NOT EXISTS (SELECT 1 FROM resources r WHERE r.addrid = accountbase.rowid)";

const EMPTY_ACCOUNT_ROWS_DELETED_MARKER: &str = "algod_rust_empty_account_rows_deleted_v1";

/// Before issue #2860 an emptied account kept its row, which go does not have
/// and which is part of a catchpoint label. Delete such rows once per database;
/// a `catchpointstate` marker (go ignores unknown keys) records it.
fn delete_empty_account_rows_once(conn: &Connection) -> rusqlite::Result<()> {
    let done: Option<i64> = conn
        .query_row(
            "SELECT intval FROM catchpointstate WHERE id = ?1",
            [EMPTY_ACCOUNT_ROWS_DELETED_MARKER],
            |row| row.get(0),
        )
        .optional()?;
    if done == Some(1) {
        return Ok(());
    }
    let tx = conn.unchecked_transaction()?;
    let deleted = tx.execute(
        &format!("DELETE FROM accountbase WHERE {EMPTY_ACCOUNT_ROW}"),
        [],
    )?;
    tx.execute(
        "INSERT OR REPLACE INTO catchpointstate (id, intval) VALUES (?1, 1)",
        [EMPTY_ACCOUNT_ROWS_DELETED_MARKER],
    )?;
    tx.commit()?;
    if deleted > 0 {
        tracing::info!(deleted, "deleted the rows of empty accounts");
    }
    Ok(())
}

/// Upgrade pre-G5 Rust DBs whose `resources.ctype` was declared `INTEGER`
/// (nullable) to Go's post-migration shape `INTEGER NOT NULL DEFAULT -1`.
/// SQLite can't change a column's `NOT NULL` in place, so we rebuild the
/// table when it is detected to be in the old shape.
///
/// Go reference:
/// `../go-algorand/ledger/store/trackerdb/sqlitedriver/schema.go:970`
/// (the `accountsAddCreatableTypeColumn` migration) — the column shape we
/// converge on is identical, although the migration paths differ (Go's
/// adds the column via `ALTER TABLE`; we rebuild because Rust always
/// declared the column from the start).
///
/// Idempotent: a DB already in the new shape is a no-op.
fn migrate_resources_ctype_not_null(conn: &Connection) -> Result<(), AlgoError> {
    // Three on-disk shapes are possible:
    //   (a) `resources` doesn't exist at all → schema creation will have
    //       just produced the new shape; nothing to do.
    //   (b) `resources` exists but has no `ctype` column → this is a
    //       pre-ctype Go DB (the column was added by Go's
    //       `accountsAddCreatableTypeColumn` at
    //       `../go-algorand/ledger/store/trackerdb/sqlitedriver/schema.go:970`).
    //       Replay that exact ALTER so subsequent code can read `r.ctype`.
    //   (c) `resources.ctype` exists but is nullable → pre-G5 Rust shape;
    //       rebuild the table to enforce NOT NULL DEFAULT -1.
    let table_exists: bool = conn
        .query_row_cached(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='resources')",
            [],
            |row| row.get(0),
        )
        .map_err(|e| AlgoError::Ledger {
            message: format!("query resources table existence: {e}"),
        })?;
    if !table_exists {
        // Case (a).
        return Ok(());
    }

    // `pragma_table_info` returns rows {cid, name, type, notnull, dflt_value, pk}.
    let notnull: Option<i64> = conn
        .query_row_cached(
            "SELECT \"notnull\" FROM pragma_table_info('resources') WHERE name='ctype'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| AlgoError::Ledger {
            message: format!("query resources.ctype pragma: {e}"),
        })?;

    let Some(notnull) = notnull else {
        // Case (b): column missing. Go's `accountsAddCreatableTypeColumn`
        // adds the column AND backfills `ctype` per row (from
        // `assetcreators` and then by decoding resource blobs;
        // `../go-algorand/ledger/store/trackerdb/sqlitedriver/schema.go:946-1039`).
        // Skipping the backfill would leave existing asset/app rows with
        // ctype=-1, which is treated as "unknown" by lookups filtering on
        // ctype = 0/1 (e.g. `r.ctype = ?`) and would make those resources
        // silently invisible. Porting the full backfill is the job of
        // TASK-109 / G12 (pre-v3 migration, explicitly out of scope here);
        // until then, refuse to open such a DB with a clear pointer.
        return Err(AlgoError::Ledger {
            message: "resources table is missing the `ctype` column \
                      (pre-ctype Go shape). Backfill migration is not \
                      yet ported (see PLAN-35 TASK-109 / DOC-24 §G12). \
                      Recover by re-syncing this ledger from a catchpoint."
                .to_string(),
        });
    };

    // Already in the new shape — done.
    if notnull == 1 {
        return Ok(());
    }

    // Old shape: rebuild the table with the new declaration, backfilling
    // any existing NULL ctypes to -1 (Go's "unknown" sentinel).
    conn.execute_batch(
        "BEGIN;
         CREATE TABLE resources_g5_migration (
             addrid  INTEGER NOT NULL,
             aidx    INTEGER NOT NULL,
             data    BLOB    NOT NULL,
             ctype   INTEGER NOT NULL DEFAULT -1,
             PRIMARY KEY (addrid, aidx)
         ) WITHOUT ROWID;
         INSERT INTO resources_g5_migration (addrid, aidx, data, ctype)
             SELECT addrid, aidx, data, COALESCE(ctype, -1) FROM resources;
         DROP TABLE resources;
         ALTER TABLE resources_g5_migration RENAME TO resources;
         COMMIT;",
    )
    .map_err(|e| AlgoError::Ledger {
        message: format!("rebuild resources for NOT NULL ctype: {e}"),
    })?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Resource flag handling
// ---------------------------------------------------------------------------
//
// Every encoder + merge/strip helper writes Go-canonical bytes via
// `algo_codec::canonical_encode_resources_data`. The single source of
// truth for `ResourceFlags` enum values is
// [`algo_codec::resource_flags`] (`HOLDING = 0`, `NOT_HOLDING = 1`,
// `OWNERSHIP = 2`, `EMPTY_ASSET = 4`, `EMPTY_APP = 8` — matching
// go-algorand's `trackerdb.ResourceFlags` at
// `../go-algorand/ledger/store/trackerdb/data.go:62-75`). PLAN-189.

// Box key prefix and layout constants (matches go-algorand's avm-abi/apps.MakeBoxKey).
const BOX_PREFIX: &[u8] = b"bx:";

/// Build the full kvstore key for a box: `"bx:" + big-endian(app_id) + box_name`.
///
/// This matches go-algorand's `apps.MakeBoxKey(appIdx, name)`. `pub(crate)`
/// so `avm_context.rs` can key its per-round `kv_mods` box-delta recorder
/// (issue #570) with the same raw bytes this module uses for the box store
/// itself, keeping both sides byte-exact and consistent.
pub(crate) fn make_box_key(app_id: u64, name: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(BOX_PREFIX.len() + 8 + name.len());
    key.extend_from_slice(BOX_PREFIX);
    key.extend_from_slice(&app_id.to_be_bytes());
    key.extend_from_slice(name);
    key
}

// ---------------------------------------------------------------------------
// Msgpack encode/decode helpers for AccountData (Go-compatible codec keys)
// ---------------------------------------------------------------------------

/// Encode an `AccountData` to the byte form stored in `accountbase.data`.
///
/// PLAN-36 G8 (TASK-120) routed this through
/// [`algo_codec::canonical_encode_base_account_data`], which is the
/// authoritative byte-exact encoder for go-algorand's
/// `trackerdb.BaseAccountData` (codec tags `a`..`q`, `A`..`F`, `z`).
/// Only the base fields of `AccountData` end up in this BLOB; the
/// resource maps (`assets` / `asset_params` / `app_local_states` /
/// `app_params`) live in the separate `resources` table and are
/// encoded elsewhere.
pub(crate) fn encode_account_data(acct: &AccountData) -> Vec<u8> {
    algo_codec::canonical_encode_base_account_data(acct)
}

/// `Value::as_slice` for the borrowed form: only msgpack `bin` counts.
fn vref_bytes<'a>(v: &rmpv::ValueRef<'a>) -> Option<&'a [u8]> {
    match v {
        rmpv::ValueRef::Binary(b) => Some(b),
        _ => None,
    }
}

pub(crate) fn decode_account_data(data: &[u8]) -> Result<AccountData, AlgoError> {
    // Borrowed decode (`ValueRef`): no per-key/per-value allocation, which
    // matters for scans over every online account (issue #1817).
    let val: rmpv::ValueRef<'_> =
        rmpv::decode::read_value_ref(&mut &data[..]).map_err(|e| AlgoError::Ledger {
            message: format!("msgpack decode error: {e}"),
        })?;

    let map = match val {
        rmpv::ValueRef::Map(m) => m,
        _ => {
            return Err(AlgoError::Ledger {
                message: "expected msgpack map for AccountData".into(),
            })
        }
    };

    let mut acct = AccountData::default();

    for (k, v) in map {
        let key = match &k {
            rmpv::ValueRef::String(s) => s.as_str().unwrap_or(""),
            _ => "",
        };
        match key {
            "a" => acct.status = AccountStatus::from(v.as_u64().unwrap_or(0) as u8),
            "b" => acct.micro_algos = v.as_u64().unwrap_or(0),
            "c" => acct.rewards_base = v.as_u64().unwrap_or(0),
            "d" => acct.rewarded_micro_algos = v.as_u64().unwrap_or(0),
            "e" => {
                if let Some(bytes) = vref_bytes(&v) {
                    if bytes.len() == 32 {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(bytes);
                        acct.auth_addr = Some(Address(arr));
                    }
                }
            }
            "f" => acct.total_app_schema.num_uint = v.as_u64().unwrap_or(0),
            "g" => acct.total_app_schema.num_byte_slice = v.as_u64().unwrap_or(0),
            "h" => acct.total_extra_app_pages = v.as_u64().unwrap_or(0) as u32,
            "i" => acct.total_created_assets = v.as_u64().unwrap_or(0),
            "j" => acct.total_assets_opted_in = v.as_u64().unwrap_or(0),
            "k" => acct.total_created_apps = v.as_u64().unwrap_or(0),
            "l" => acct.total_apps_opted_in = v.as_u64().unwrap_or(0),
            "m" => acct.total_boxes = v.as_u64().unwrap_or(0),
            "n" => acct.total_box_bytes = v.as_u64().unwrap_or(0),
            "o" => acct.incentive_eligible = matches!(v, rmpv::ValueRef::Boolean(true)),
            "p" => acct.last_proposed = v.as_u64().unwrap_or(0),
            "q" => acct.last_heartbeat = v.as_u64().unwrap_or(0),
            "A" => {
                if let Some(bytes) = vref_bytes(&v) {
                    if bytes.len() == 32 {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(bytes);
                        acct.vote_id = Some(arr);
                    }
                }
            }
            "B" => {
                if let Some(bytes) = vref_bytes(&v) {
                    if bytes.len() == 32 {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(bytes);
                        acct.selection_id = Some(arr);
                    }
                }
            }
            "C" => acct.vote_first_valid = v.as_u64().unwrap_or(0),
            "D" => acct.vote_last_valid = v.as_u64().unwrap_or(0),
            "E" => acct.vote_key_dilution = v.as_u64().unwrap_or(0),
            "F" => {
                if let Some(bytes) = vref_bytes(&v) {
                    if bytes.len() == 64 {
                        let mut arr = [0u8; 64];
                        arr.copy_from_slice(bytes);
                        acct.state_proof_id = Some(arr);
                    }
                }
            }
            "z" => acct.update_round = v.as_u64().unwrap_or(0),
            _ => {} // ignore unknown fields
        }
    }

    Ok(acct)
}

/// Encode `account`'s online-relevant fields to the byte form stored in
/// `onlineaccounts.data`.
///
/// This is a **different Go struct** than [`encode_account_data`]'s
/// `trackerdb.BaseAccountData` (`accountbase.data`): go's
/// `onlineaccounts.data` column holds `trackerdb.BaseOnlineAccountData`
/// (`InsertOnlineAccount(addr, normBalance, data BaseOnlineAccountData,
/// ...)`, `../go-algorand/ledger/store/trackerdb/interface.go:159`) --
/// only the embedded `BaseVotingData` (codec `A`-`F`) plus five
/// online-specific fields (codec `V`-`Z`), with **no** `status`/asset-count/
/// box-count fields at all. Before this fix, [`insert_online_account_row`]
/// called [`encode_account_data`] here by mistake, writing full
/// `BaseAccountData` bytes (codec `a`-`q`) into a column go-algorand's own
/// strict msgpack decoder expects to contain only `BaseOnlineAccountData`
/// fields -- harmless for algod-rust's own round-trip (its decode side made
/// the same mistake symmetrically) but a real wire-format break for any
/// consumer that decodes these bytes with go's actual schema, most
/// notably a real go-algorand node fetching an algod-rust-exported
/// catchpoint file's online-accounts chunk (`getCatchpointStream`'s output
/// round-trips this column's bytes near-verbatim -- see
/// `catchpoint::writer::read_online_accounts`), which failed decoding with
/// go's `"Unknown field: a"` (found via live interop verification, issue
/// #955).
pub(crate) fn encode_online_account_data(acct: &AccountData) -> Vec<u8> {
    algo_codec::canonical_encode_base_online_account_data(&to_base_online_account_data(acct))
}

/// Project `acct`'s `BaseOnlineAccountData`-equivalent fields (the same
/// subset [`encode_online_account_data`] serializes). Also used to compare
/// "did the online-relevant data actually change" independently of
/// `AccountData`'s many other (non-online) fields -- see
/// `record_online_account_history`'s use of this for that comparison,
/// instead of a whole-`AccountData` `!=` that would spuriously fire on
/// every unrelated field (e.g. an asset opt-in) touching an online account.
fn to_base_online_account_data(acct: &AccountData) -> algo_codec::BaseOnlineAccountData {
    algo_codec::BaseOnlineAccountData {
        vote_id: acct.vote_id.unwrap_or_default(),
        selection_id: acct.selection_id.unwrap_or_default(),
        vote_first_valid: acct.vote_first_valid,
        vote_last_valid: acct.vote_last_valid,
        vote_key_dilution: acct.vote_key_dilution,
        state_proof_id: acct.state_proof_id.unwrap_or([0u8; 64]),
        last_proposed: acct.last_proposed,
        last_heartbeat: acct.last_heartbeat,
        incentive_eligible: acct.incentive_eligible,
        micro_algos: acct.micro_algos,
        rewards_base: acct.rewards_base,
    }
}

/// Decode `onlineaccounts.data` bytes (Go's `trackerdb.BaseOnlineAccountData`
/// shape -- see [`encode_online_account_data`]) back into the subset of
/// [`AccountData`] fields it carries.
///
/// `status` is not a `BaseOnlineAccountData` field in Go -- a row's
/// "online" vs. "offline marker" meaning is carried entirely by whether its
/// voting data is empty (matches [`is_voting_empty`] and the "zero entry
/// means offline" convention `record_online_account_history` and Go's own
/// `onlineAccountsNewRoundImpl` both use), so this reconstructs `status`
/// from that rather than persisting it as a field.
pub(crate) fn decode_online_account_data(data: &[u8]) -> Result<AccountData, AlgoError> {
    let base =
        crate::catchpoint::msgp_compat::decode_base_online_account_data(data).map_err(|e| {
            AlgoError::Ledger {
                message: format!("decode onlineaccounts data error: {e}"),
            }
        })?;

    let zero32 = [0u8; 32];
    let zero64 = [0u8; 64];
    let vote_id = (base.vote_id != zero32).then_some(base.vote_id);
    let selection_id = (base.selection_id != zero32).then_some(base.selection_id);
    let state_proof_id = (base.state_proof_id != zero64).then_some(base.state_proof_id);

    let mut acct = AccountData {
        micro_algos: base.micro_algos,
        rewards_base: base.rewards_base,
        vote_id,
        selection_id,
        state_proof_id,
        vote_first_valid: base.vote_first_valid,
        vote_last_valid: base.vote_last_valid,
        vote_key_dilution: base.vote_key_dilution,
        incentive_eligible: base.incentive_eligible,
        last_proposed: base.last_proposed,
        last_heartbeat: base.last_heartbeat,
        ..Default::default()
    };
    acct.status = if is_voting_empty(&acct) {
        AccountStatus::Offline
    } else {
        AccountStatus::Online
    };
    Ok(acct)
}

// ---------------------------------------------------------------------------
// Resource msgpack helpers
// ---------------------------------------------------------------------------

pub(crate) fn encode_asset_holding(h: &AssetHolding) -> Vec<u8> {
    encode_asset_holding_with_round(h, 0)
}

pub fn encode_asset_holding_with_round(h: &AssetHolding, update_round: u64) -> Vec<u8> {
    // Delegate to the canonical Go-compatible encoder. The output BLOB
    // is byte-identical to what go-algorand's `trackerdb.ResourcesData.MarshalMsg`
    // would write for the equivalent struct value, modulo Go's omitempty
    // defaults (e.g. a zero-balance opt-in encodes to `{}`).
    // PLAN-189 / TASK-191.
    let rd = algo_codec::ResourcesData {
        amount: h.amount,
        frozen: h.frozen,
        resource_flags: algo_codec::resource_flags::HOLDING,
        update_round,
        ..Default::default()
    };
    algo_codec::canonical_encode_resources_data(&rd)
}

pub(crate) fn decode_asset_holding(data: &[u8]) -> Result<AssetHolding, AlgoError> {
    let val: rmpv::Value =
        rmpv::decode::read_value(&mut &data[..]).map_err(|e| AlgoError::Ledger {
            message: format!("msgpack decode: {e}"),
        })?;
    let map = match val {
        rmpv::Value::Map(m) => m,
        _ => {
            return Err(AlgoError::Ledger {
                message: "expected map for asset holding".into(),
            })
        }
    };

    let mut h = AssetHolding::default();
    for (k, v) in map {
        match k.as_str().unwrap_or("") {
            "l" => h.amount = v.as_u64().unwrap_or(0),
            "m" => h.frozen = v.as_bool().unwrap_or(false),
            _ => {}
        }
    }
    Ok(h)
}

pub(crate) fn encode_asset_params(p: &AssetParams, creator: &Address) -> Vec<u8> {
    encode_asset_params_with_round(p, creator, 0)
}

pub fn encode_asset_params_with_round(
    p: &AssetParams,
    creator: &Address,
    update_round: u64,
) -> Vec<u8> {
    // Delegate to canonical encoder. Note: creator is NOT part of the
    // BLOB — go-algorand stores creator in the `assetcreators` table,
    // not in `resources.data`. We accept it in the signature only to
    // match the legacy ABI; it's intentionally unused.
    // PLAN-189 / TASK-191.
    let _ = creator;
    let rd = algo_codec::ResourcesData {
        total: p.total,
        decimals: p.decimals,
        default_frozen: p.default_frozen,
        unit_name: p.unit_name.clone(),
        asset_name: p.asset_name.clone(),
        url: p.url.clone(),
        metadata_hash: p.metadata_hash.unwrap_or([0u8; 32]),
        manager: p.manager.map(|a| a.0).unwrap_or([0u8; 32]),
        reserve: p.reserve.map(|a| a.0).unwrap_or([0u8; 32]),
        freeze: p.freeze.map(|a| a.0).unwrap_or([0u8; 32]),
        clawback: p.clawback.map(|a| a.0).unwrap_or([0u8; 32]),
        resource_flags: algo_codec::resource_flags::OWNERSHIP,
        update_round,
        ..Default::default()
    };
    algo_codec::canonical_encode_resources_data(&rd)
}

pub(crate) fn decode_asset_params(data: &[u8]) -> Result<AssetParams, AlgoError> {
    let val: rmpv::Value =
        rmpv::decode::read_value(&mut &data[..]).map_err(|e| AlgoError::Ledger {
            message: format!("msgpack decode: {e}"),
        })?;
    let map = match val {
        rmpv::Value::Map(m) => m,
        _ => {
            return Err(AlgoError::Ledger {
                message: "expected map for asset params".into(),
            })
        }
    };

    let mut p = AssetParams::default();
    for (k, v) in map {
        match k.as_str().unwrap_or("") {
            "a" => p.total = v.as_u64().unwrap_or(0),
            "b" => {
                let raw = v.as_u64().unwrap_or(0);
                p.decimals = u32::try_from(raw).map_err(|_| AlgoError::Ledger {
                    message: format!("asset decimals {raw} exceeds u32::MAX"),
                })?;
            }
            "c" => p.default_frozen = v.as_bool().unwrap_or(false),
            // Issue #1608: `Value::as_slice()`, not `as_str()` -- go's
            // `string`-typed unit_name/asset_name/url are not
            // UTF-8-validated on the wire, and `as_str()` returns `None`
            // for a msgpack "str" whose payload is invalid UTF-8 (unlike
            // `as_slice()`, which returns the raw bytes for both `String`
            // and `Binary` values regardless of validity).
            "d" => {
                if let Some(bytes) = v.as_slice() {
                    p.unit_name = bytes.to_vec();
                }
            }
            "e" => {
                if let Some(bytes) = v.as_slice() {
                    p.asset_name = bytes.to_vec();
                }
            }
            "f" => {
                if let Some(bytes) = v.as_slice() {
                    p.url = bytes.to_vec();
                }
            }
            "g" => {
                if let Some(bytes) = v.as_slice() {
                    let mut arr = [0u8; 32];
                    let len = bytes.len().min(32);
                    arr[..len].copy_from_slice(&bytes[..len]);
                    p.metadata_hash = Some(arr);
                }
            }
            "h" => {
                if let Some(bytes) = v.as_slice() {
                    if bytes.len() == 32 {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(bytes);
                        p.manager = Some(Address(arr));
                    }
                }
            }
            "i" => {
                if let Some(bytes) = v.as_slice() {
                    if bytes.len() == 32 {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(bytes);
                        p.reserve = Some(Address(arr));
                    }
                }
            }
            "j" => {
                if let Some(bytes) = v.as_slice() {
                    if bytes.len() == 32 {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(bytes);
                        p.freeze = Some(Address(arr));
                    }
                }
            }
            "k" => {
                if let Some(bytes) = v.as_slice() {
                    if bytes.len() == 32 {
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(bytes);
                        p.clawback = Some(Address(arr));
                    }
                }
            }
            _ => {}
        }
    }
    Ok(p)
}

// Note: pre-PLAN-189 `encode_teal_key_value` (which emitted binary-keyed
// rmpv::Value::Maps) was deleted in TASK-193 — every TEAL kv write path
// now flows through `algo_codec::canonical_encode_teal_key_value`, which
// produces Go's `map[string]TealValue` shape (msgpack STRING keys with
// raw byte content). `decode_teal_key_value` remains tolerant of both
// shapes for back-compat with legacy on-disk rows.

fn decode_teal_key_value(val: &rmpv::Value) -> BTreeMap<Vec<u8>, TealValue> {
    let mut result = BTreeMap::new();
    if let rmpv::Value::Map(pairs) = val {
        for (k, v) in pairs {
            // Canonical Go `map[string]TealValue` writes keys as msgpack
            // STRINGS holding raw bytes (`rmpv::Utf8String::as_bytes`
            // returns them regardless of UTF-8 validity). TASK-196
            // removed the legacy binary-key tolerance — only canonical
            // shape is accepted.
            let key_bytes = match k {
                rmpv::Value::String(s) => s.as_bytes().to_vec(),
                _ => continue,
            };
            if let rmpv::Value::Map(inner) = v {
                let mut tt = 0u64;
                let mut ui = 0u64;
                let mut tb = Vec::new();
                for (ik, iv) in inner {
                    match ik.as_str().unwrap_or("") {
                        "tt" => tt = iv.as_u64().unwrap_or(0),
                        "ui" => ui = iv.as_u64().unwrap_or(0),
                        "tb" => {
                            if let Some(b) = iv.as_slice() {
                                tb = b.to_vec();
                            }
                        }
                        _ => {}
                    }
                }
                let tval = match tt {
                    1 => TealValue::Bytes(tb),
                    2 => TealValue::Uint(ui),
                    _ => TealValue::Uint(ui), // default to uint
                };
                result.insert(key_bytes, tval);
            }
        }
    }
    result
}

pub(crate) fn encode_app_params(p: &AppParams) -> Vec<u8> {
    encode_app_params_with_round(p, 0)
}

pub fn encode_app_params_with_round(p: &AppParams, update_round: u64) -> Vec<u8> {
    // Delegate to canonical encoder. PLAN-189 / TASK-192.
    //
    // Field layout changes from the legacy hand-rolled encoder:
    //   local_state_schema   t (nested {nui,nbs})  →  t (nui u64), u (nbs u64)
    //   global_state_schema  u (nested {nui,nbs})  →  v (nui u64), w (nbs u64)
    //   extra_program_pages  v (u64)               →  x (u64)
    //   y (resource_flags)   4 (legacy OWNERSHIP)  →  2 (canonical OWNERSHIP)
    //   global_state         encoded with binary keys (rmpv Map)
    //                                              →  encoded with string keys
    //                                                 (Go's `map[string]TealValue`)
    let rd = build_app_resource_data(None, Some(p), update_round);
    algo_codec::canonical_encode_resources_data(&rd)
}

/// Build a canonical `algo_codec::ResourcesData` carrying the union of
/// an optional `AppLocalState` and an optional `AppParams`. Mirrors
/// [`build_asset_resource_data`] for the app side. PLAN-189 / TASK-192.
pub fn build_app_resource_data(
    local_state: Option<&AppLocalState>,
    params: Option<&AppParams>,
    update_round: u64,
) -> algo_codec::ResourcesData {
    let mut rd = algo_codec::ResourcesData {
        update_round,
        ..Default::default()
    };

    rd.resource_flags = match (local_state.is_some(), params.is_some()) {
        (true, true) => algo_codec::resource_flags::OWNERSHIP,
        (false, true) => {
            algo_codec::resource_flags::NOT_HOLDING | algo_codec::resource_flags::OWNERSHIP
        }
        (true, false) | (false, false) => algo_codec::resource_flags::HOLDING,
    };

    if let Some(s) = local_state {
        rd.schema_num_uint = s.schema.num_uint;
        rd.schema_num_byte_slice = s.schema.num_byte_slice;
        if !s.key_value.is_empty() {
            rd.key_value = algo_codec::canonical_encode_teal_key_value(&s.key_value);
        }
    }
    if let Some(p) = params {
        rd.approval_program = p.approval_program.clone();
        rd.clear_state_program = p.clear_state_program.clone();
        if !p.global_state.is_empty() {
            rd.global_state = algo_codec::canonical_encode_teal_key_value(&p.global_state);
        }
        rd.local_state_schema_num_uint = p.local_state_schema.num_uint;
        rd.local_state_schema_num_byte_slice = p.local_state_schema.num_byte_slice;
        rd.global_state_schema_num_uint = p.global_state_schema.num_uint;
        rd.global_state_schema_num_byte_slice = p.global_state_schema.num_byte_slice;
        rd.extra_program_pages = p.extra_program_pages;
        rd.version = p.version;
        rd.size_sponsor = p.size_sponsor.0;
        rd.foreign_box_reads = p.foreign_box_reads;
        rd.family_box_access = p.family_box_access;
    }

    rd
}

pub(crate) fn decode_app_params(data: &[u8], creator: Address) -> Result<AppParams, AlgoError> {
    let val: rmpv::Value =
        rmpv::decode::read_value(&mut &data[..]).map_err(|e| AlgoError::Ledger {
            message: format!("msgpack decode: {e}"),
        })?;
    let map = match val {
        rmpv::Value::Map(m) => m,
        _ => {
            return Err(AlgoError::Ledger {
                message: "expected map for app params".into(),
            })
        }
    };

    let mut p = AppParams {
        creator,
        approval_program: Vec::new(),
        clear_state_program: Vec::new(),
        global_state: BTreeMap::new(),
        local_state_schema: StateSchema::default(),
        global_state_schema: StateSchema::default(),
        extra_program_pages: 0,
        ..Default::default()
    };

    // Canonical Go layout only (TASK-196 removed legacy tolerance):
    //   q = approval, r = clear_state, s = global_state,
    //   t = local_state_schema.num_uint, u = local_state_schema.num_byte_slice,
    //   v = global_state_schema.num_uint, w = global_state_schema.num_byte_slice,
    //   x = extra_program_pages, A = version, B = size_sponsor,
    //   C = foreign_box_reads, D = family_box_access.
    for (k, v) in &map {
        match k.as_str().unwrap_or("") {
            "q" => {
                if let Some(b) = v.as_slice() {
                    p.approval_program = b.to_vec();
                }
            }
            "r" => {
                if let Some(b) = v.as_slice() {
                    p.clear_state_program = b.to_vec();
                }
            }
            "s" => p.global_state = decode_teal_key_value(v),
            "t" => p.local_state_schema.num_uint = v.as_u64().unwrap_or(0),
            "u" => p.local_state_schema.num_byte_slice = v.as_u64().unwrap_or(0),
            "v" => p.global_state_schema.num_uint = v.as_u64().unwrap_or(0),
            "w" => p.global_state_schema.num_byte_slice = v.as_u64().unwrap_or(0),
            "x" => {
                let raw = v.as_u64().unwrap_or(0);
                p.extra_program_pages = u32::try_from(raw).map_err(|_| AlgoError::Ledger {
                    message: format!("extra_program_pages {raw} exceeds u32::MAX"),
                })?;
            }
            "A" => p.version = v.as_u64().unwrap_or(0),
            "B" => {
                if let Some(b) = v.as_slice() {
                    if b.len() == 32 {
                        let mut addr = [0u8; 32];
                        addr.copy_from_slice(b);
                        p.size_sponsor = Address(addr);
                    }
                }
            }
            "C" => p.foreign_box_reads = v.as_bool().unwrap_or(false),
            "D" => p.family_box_access = v.as_bool().unwrap_or(false),
            _ => {}
        }
    }

    Ok(p)
}

pub(crate) fn encode_app_local_state(s: &AppLocalState) -> Vec<u8> {
    encode_app_local_state_with_round(s, 0)
}

pub fn encode_app_local_state_with_round(s: &AppLocalState, update_round: u64) -> Vec<u8> {
    // Delegate to canonical encoder. PLAN-189 / TASK-193.
    //
    // Field layout changes from the legacy hand-rolled encoder:
    //   schema.num_uint        p.nui (nested submap)  →  n (u64)
    //   schema.num_byte_slice  p.nbs (nested submap)  →  o (u64)
    //   key_value              s (rmpv Map, BIN keys) →  p (rmpv Map, STR keys
    //                                                       per Go's
    //                                                       `map[string]TealValue`)
    //   y (resource_flags)     1 (legacy HOLDING bit) →  0 (canonical HOLDING,
    //                                                       omitted by canonical
    //                                                       encoder)
    //
    // The standalone local-state row's canonical `y` is HOLDING (0), which
    // the canonical encoder omits via add_u64; the resulting blob can be
    // an empty map `{}` for an opted-in account with zero schema and no
    // kv entries. `inspect_resource_blob` recognizes that shape as
    // has_holding=true (TASK-191's empty-map fallback).
    let rd = build_app_resource_data(Some(s), None, update_round);
    algo_codec::canonical_encode_resources_data(&rd)
}

pub(crate) fn decode_app_local_state(data: &[u8]) -> Result<AppLocalState, AlgoError> {
    let val: rmpv::Value =
        rmpv::decode::read_value(&mut &data[..]).map_err(|e| AlgoError::Ledger {
            message: format!("msgpack decode: {e}"),
        })?;
    let map = match val {
        rmpv::Value::Map(m) => m,
        _ => {
            return Err(AlgoError::Ledger {
                message: "expected map for app local state".into(),
            })
        }
    };

    let mut s = AppLocalState {
        schema: StateSchema::default(),
        key_value: BTreeMap::new(),
    };

    // Canonical Go layout only (TASK-196 removed legacy tolerance):
    //   n = schema.num_uint, o = schema.num_byte_slice, p = key_value map.
    // `s` belongs to app params (global_state) on a combined row, never
    // to the local-state subset.
    for (k, v) in map {
        match k.as_str().unwrap_or("") {
            "n" => s.schema.num_uint = v.as_u64().unwrap_or(0),
            "o" => s.schema.num_byte_slice = v.as_u64().unwrap_or(0),
            "p" => s.key_value = decode_teal_key_value(&v),
            _ => {}
        }
    }

    Ok(s)
}

// ---------------------------------------------------------------------------
// App resource blob merging helpers
// ---------------------------------------------------------------------------

/// Semantic view of a canonical resources.data BLOB.
///
/// Derived by inspecting the `y` flag plus the set of top-level keys
/// present in the BLOB. PLAN-189 / TASK-190; legacy-shape tolerance
/// removed in TASK-196.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ResourceMeta {
    /// Raw `y` field value as stored on disk. See
    /// [`algo_codec::resource_flags`] for the enum values. Prefer
    /// `has_holding` / `has_ownership` for dispatch.
    pub raw_flags: u64,
    /// `true` if the row carries asset-holding or app-local-state data.
    pub has_holding: bool,
    /// `true` if the row carries asset-params or app-params data.
    pub has_ownership: bool,
}

/// Inspect a raw `resources.data` BLOB and derive its semantic
/// holding/ownership classification by walking the canonical
/// top-level keys.
///
/// Field-presence rules (Go canonical layout):
///
/// * Asset holding: `l` (amount) or `m` (frozen) → `has_holding`.
/// * Asset params: any of `a..k` → `has_ownership`.
/// * App local-state schema: `n` (num_uint) or `o` (num_byte_slice)
///   → `has_holding`.
/// * App local-state kv: `p` (a `map[string]TealValue`) → `has_holding`.
/// * App params: `q` (approval) / `r` (clear_state) / `s`
///   (global_state) / `t..w` (flat u64 schemas) / `x` (extra_pages)
///   → `has_ownership`.
///
/// Plus the canonical `y` enum (`HOLDING=0`, `NOT_HOLDING=1`,
/// `OWNERSHIP=2`, `NOT_HOLDING|OWNERSHIP=3`, `EMPTY_ASSET=4`,
/// `EMPTY_APP=8`) layered on top — see the `match meta.raw_flags`
/// arm at the bottom of the function.
pub(crate) fn inspect_resource_blob(data: &[u8]) -> ResourceMeta {
    let val: rmpv::Value = match rmpv::decode::read_value(&mut &data[..]) {
        Ok(v) => v,
        Err(_) => return ResourceMeta::default(),
    };
    let pairs = match val {
        rmpv::Value::Map(m) => m,
        _ => return ResourceMeta::default(),
    };

    let mut meta = ResourceMeta::default();

    for (k, v) in &pairs {
        let Some(key) = k.as_str() else { continue };
        match key {
            "y" => meta.raw_flags = v.as_u64().unwrap_or(0),
            // Asset holding fields.
            "l" | "m" => meta.has_holding = true,
            // Asset params fields.
            "a" | "b" | "c" | "d" | "e" | "f" | "g" | "h" | "i" | "j" | "k" => {
                meta.has_ownership = true;
            }
            // App local-state schema + kv.
            "n" | "o" | "p" => meta.has_holding = true,
            // App params (programs, global_state, flat schemas, extra_pages).
            "q" | "r" | "s" | "t" | "u" | "v" | "w" | "x" => meta.has_ownership = true,
            _ => {}
        }
    }

    // Canonical default holding rows (e.g., zero-balance asset opt-ins
    // with amount=0, frozen=false, resource_flags=HOLDING=0) encode to
    // a completely empty map `{}` because every field is omitempty-
    // dropped including `y=0`. Without a special case we'd classify
    // such a row as having neither signal — but its existence in the
    // resources table (with an asset-holding `ctype`) means it IS a
    // holding row. Treat any blob that decoded as a non-empty *bytes*
    // sequence but produced an entirely empty *key set* as a canonical-
    // default holding row (set has_holding). PLAN-189 / TASK-191.
    let saw_any_signal = meta.has_holding || meta.has_ownership;
    let mut is_canonical_default_holding = false;
    if !saw_any_signal && meta.raw_flags == 0 {
        // We got here only after a successful msgpack decode, so the
        // input bytes were a valid (possibly empty) map. Anything we
        // saw in the key loop would have set a signal flag; reaching
        // here means the map carried only metadata keys (z/A/B) or
        // was literally `{}`.
        is_canonical_default_holding = true;
    }

    // Canonical Go `ResourceFlags` enum (`../go-algorand/ledger/store/
    // trackerdb/data.go:62-75`):
    //   y == 0  HOLDING (default; usually omitted by canonical writer)
    //   y == 1  NOT_HOLDING (no holding subset)
    //   y == 2  OWNERSHIP (params + implicit holding; creator row)
    //   y == 3  NOT_HOLDING | OWNERSHIP (params only)
    //   y == 4  EMPTY_ASSET marker
    //   y == 8  EMPTY_APP marker
    //
    // TASK-196 removed the legacy-y tolerance arms (1/4/5 read as
    // legacy bitmask). The migrator + canonical encoders have been the
    // only writers, so every on-disk row is canonical.
    match meta.raw_flags {
        2 => {
            meta.has_ownership = true;
            meta.has_holding = true;
        }
        3 => {
            meta.has_ownership = true;
            meta.has_holding = false;
        }
        // Issue #1654: go sets EmptyAsset (4) / EmptyApp (8) whenever the
        // asset / app fields are all zero (`ResourcesData.SetAssetHolding`
        // and friends, trackerdb/data.go) -- so a zero-balance, unfrozen
        // asset opt-in, or an app opt-in with empty local state, arrives in
        // a go catchpoint as a blob with *no* field keys and `y` = 4 / 8
        // (plus 2 when it also owns the resource). Holding is the absence of
        // NotHolding (1), ownership is bit 2. Without this those holdings
        // were invisible and e.g. the first transfer into a freshly opted-in
        // account failed with "receiver has no holding ... (not opted in)".
        f if f & (4 | 8) != 0 => {
            if f & 2 != 0 {
                meta.has_ownership = true;
            }
            meta.has_holding = f & 1 == 0;
        }
        _ => {}
    }

    if is_canonical_default_holding && !meta.has_ownership {
        meta.has_holding = true;
    }

    meta
}

/// Merge app-params blob fields into an existing local-state blob, producing a
/// combined blob with both ownership and holding flags set.
///
/// `existing_blob` contains local-state fields (p, s) with holding flag.
/// `new_params` is the AppParams to merge in.
/// Returns the combined blob with flags = HOLDING | OWNERSHIP.
fn merge_app_params_into_local_state(existing_blob: &[u8], new_params: &AppParams) -> Vec<u8> {
    // Decode the existing local state (tolerates both legacy and
    // canonical shapes via the updated `decode_app_local_state`), then
    // re-encode via the canonical builder with both subsets. PLAN-189 / TASK-192.
    //
    // Canonical layout avoids the legacy `s` collision entirely:
    //   local state key_value → `p`
    //   app params global_state → `s`
    // so the old hand-rolled "strip s if global_state present" logic
    // is no longer needed.
    let existing_local = decode_app_local_state(existing_blob).unwrap_or_else(|_| AppLocalState {
        schema: StateSchema::default(),
        key_value: BTreeMap::new(),
    });
    let update_round = extract_update_round(existing_blob);
    let rd = build_app_resource_data(Some(&existing_local), Some(new_params), update_round);
    algo_codec::canonical_encode_resources_data(&rd)
}

/// Merge local-state blob fields into an existing app-params blob, producing a
/// canonical combined blob (`y = OWNERSHIP`). PLAN-189 / TASK-192.
fn merge_app_local_state_into_params(existing_blob: &[u8], new_local: &AppLocalState) -> Vec<u8> {
    // Decode existing params using the dummy creator placeholder; we only
    // need the BLOB fields, not the creator address (creator lives in a
    // separate column).
    let existing_params =
        decode_app_params(existing_blob, Address([0u8; 32])).unwrap_or_else(|_| AppParams {
            creator: Address([0u8; 32]),
            approval_program: Vec::new(),
            clear_state_program: Vec::new(),
            global_state: BTreeMap::new(),
            local_state_schema: StateSchema::default(),
            global_state_schema: StateSchema::default(),
            extra_program_pages: 0,
            ..Default::default()
        });
    let update_round = extract_update_round(existing_blob);
    let rd = build_app_resource_data(Some(new_local), Some(&existing_params), update_round);
    algo_codec::canonical_encode_resources_data(&rd)
}

/// Strip ownership (app params) fields from a combined app blob,
/// keeping only the local-state subset. Returns a canonical
/// local-state-only blob (`y = HOLDING`), or None if the input cannot
/// be decoded. PLAN-189 / TASK-192.
fn strip_ownership_from_blob(data: &[u8]) -> Option<Vec<u8>> {
    rmpv::decode::read_value(&mut &data[..]).ok()?;
    let local = decode_app_local_state(data).ok()?;
    let update_round = extract_update_round(data);
    let rd = build_app_resource_data(Some(&local), None, update_round);
    Some(algo_codec::canonical_encode_resources_data(&rd))
}

/// Strip holding (app local-state) fields from a combined app blob,
/// keeping only the app-params subset. Returns a canonical app-params-only
/// blob (`y = NOT_HOLDING | OWNERSHIP`), or None if the input cannot
/// be decoded. PLAN-189 / TASK-192.
fn strip_holding_from_blob(data: &[u8]) -> Option<Vec<u8>> {
    rmpv::decode::read_value(&mut &data[..]).ok()?;
    let params = decode_app_params(data, Address([0u8; 32])).ok()?;
    let update_round = extract_update_round(data);
    let rd = build_app_resource_data(None, Some(&params), update_round);
    Some(algo_codec::canonical_encode_resources_data(&rd))
}

// ---------------------------------------------------------------------------
// Asset resource blob merging helpers
// ---------------------------------------------------------------------------
//
// All helpers in this section delegate to
// `algo_codec::canonical_encode_resources_data` for the final write so
// that merged / stripped asset blobs are byte-identical to what
// go-algorand would produce. The `y` flag follows Go's bitwise enum:
//
//   has_holding && has_ownership  → y = OWNERSHIP (NOT_HOLDING bit clear)
//   !has_holding && has_ownership → y = NOT_HOLDING | OWNERSHIP
//   has_holding && !has_ownership → y = HOLDING (omitted at canonical write)
//
// PLAN-189 / TASK-191.

/// Build a canonical `algo_codec::ResourcesData` carrying the union of
/// an optional `AssetHolding` and an optional `AssetParams`. The
/// `creator` address from `AssetParams` is intentionally NOT stored in
/// the BLOB — go-algorand keeps that in the `assetcreators` table.
pub fn build_asset_resource_data(
    holding: Option<&AssetHolding>,
    params: Option<&AssetParams>,
    update_round: u64,
) -> algo_codec::ResourcesData {
    let mut rd = algo_codec::ResourcesData {
        update_round,
        ..Default::default()
    };

    rd.resource_flags = match (holding.is_some(), params.is_some()) {
        (true, true) => algo_codec::resource_flags::OWNERSHIP,
        (false, true) => {
            algo_codec::resource_flags::NOT_HOLDING | algo_codec::resource_flags::OWNERSHIP
        }
        (true, false) | (false, false) => algo_codec::resource_flags::HOLDING,
    };

    if let Some(h) = holding {
        rd.amount = h.amount;
        rd.frozen = h.frozen;
    }
    if let Some(p) = params {
        rd.total = p.total;
        rd.decimals = p.decimals;
        rd.default_frozen = p.default_frozen;
        rd.unit_name = p.unit_name.clone();
        rd.asset_name = p.asset_name.clone();
        rd.url = p.url.clone();
        rd.metadata_hash = p.metadata_hash.unwrap_or([0u8; 32]);
        rd.manager = p.manager.map(|a| a.0).unwrap_or([0u8; 32]);
        rd.reserve = p.reserve.map(|a| a.0).unwrap_or([0u8; 32]);
        rd.freeze = p.freeze.map(|a| a.0).unwrap_or([0u8; 32]);
        rd.clawback = p.clawback.map(|a| a.0).unwrap_or([0u8; 32]);
    }

    rd
}

/// Extract the `z` (update_round) field from a raw resource blob, if
/// present. Used by merge/strip helpers that must preserve metadata
/// across the canonical re-encode.
fn extract_update_round(data: &[u8]) -> u64 {
    let Ok(val) = rmpv::decode::read_value(&mut &data[..]) else {
        return 0;
    };
    let rmpv::Value::Map(pairs) = val else {
        return 0;
    };
    for (k, v) in pairs {
        if k.as_str() == Some("z") {
            return v.as_u64().unwrap_or(0);
        }
    }
    0
}

/// Merge asset holding fields into an existing params blob, producing
/// a canonical combined blob (`y = OWNERSHIP`).
fn merge_asset_holding_into_params(
    existing_params_blob: &[u8],
    new_holding: &AssetHolding,
) -> Vec<u8> {
    let existing_params = decode_asset_params(existing_params_blob).unwrap_or_default();
    let update_round = extract_update_round(existing_params_blob);
    let rd = build_asset_resource_data(Some(new_holding), Some(&existing_params), update_round);
    algo_codec::canonical_encode_resources_data(&rd)
}

/// Merge asset params fields into an existing holding blob, producing
/// a canonical combined blob (`y = OWNERSHIP`).
fn merge_asset_params_into_holding(
    existing_holding_blob: &[u8],
    new_params: &AssetParams,
    creator: &Address,
) -> Vec<u8> {
    let _ = creator;
    let existing_holding = decode_asset_holding(existing_holding_blob).unwrap_or_default();
    let update_round = extract_update_round(existing_holding_blob);
    let rd = build_asset_resource_data(Some(&existing_holding), Some(new_params), update_round);
    algo_codec::canonical_encode_resources_data(&rd)
}

/// Strip asset holding fields from a combined blob, keeping only
/// params fields. Returns the params-only blob (`y = NOT_HOLDING |
/// OWNERSHIP`), or None if the input cannot be decoded.
fn strip_asset_holding_from_blob(data: &[u8]) -> Option<Vec<u8>> {
    rmpv::decode::read_value(&mut &data[..]).ok()?;
    let params = decode_asset_params(data).unwrap_or_default();
    let update_round = extract_update_round(data);
    let rd = build_asset_resource_data(None, Some(&params), update_round);
    Some(algo_codec::canonical_encode_resources_data(&rd))
}

/// Strip asset params fields from a combined blob, keeping only
/// holding fields. Returns the holding-only blob (`y = HOLDING`,
/// omitted), or None if the input cannot be decoded.
fn strip_asset_params_from_blob(data: &[u8]) -> Option<Vec<u8>> {
    rmpv::decode::read_value(&mut &data[..]).ok()?;
    let holding = decode_asset_holding(data).unwrap_or_default();
    let update_round = extract_update_round(data);
    let rd = build_asset_resource_data(Some(&holding), None, update_round);
    Some(algo_codec::canonical_encode_resources_data(&rd))
}

/// Set or overwrite the `"z"` (UpdateRound) field in a resource msgpack blob.
///
/// If `update_round` is 0, the blob is returned unmodified.
/// Otherwise, the `"z"` key is added or replaced in the top-level msgpack map.
pub(crate) fn set_blob_update_round(blob: &[u8], update_round: u64) -> Vec<u8> {
    if update_round == 0 {
        return blob.to_vec();
    }
    let val = match rmpv::decode::read_value(&mut &blob[..]) {
        Ok(v) => v,
        Err(_) => return blob.to_vec(),
    };
    let mut pairs: Vec<(rmpv::Value, rmpv::Value)> = Vec::new();
    if let rmpv::Value::Map(m) = val {
        for (k, v) in m {
            if k.as_str() == Some("z") {
                continue; // will be rewritten below
            }
            pairs.push((k, v));
        }
    }
    pairs.push((
        rmpv::Value::String("z".into()),
        rmpv::Value::from(update_round),
    ));
    let out = rmpv::Value::Map(pairs);
    let mut buf = Vec::new();
    // `write_value_str_preserving`, not `rmpv::encode::write_value`: the
    // latter re-encodes a `str` whose bytes are not valid UTF-8 (e.g. a Go
    // `TealKeyValue` global-state key) as `bin`, and the app-params reader
    // then drops that key (issue #1664).
    crate::catchpoint::types::write_value_str_preserving(&mut buf, &out).expect("msgpack encode");
    buf
}

// ---------------------------------------------------------------------------
// Chain-level meta helpers
// ---------------------------------------------------------------------------

/// G12 (TASK-109): refuse to open a pre-v3 tracker DB.
///
/// Pre-v3 shape: the tracker stores each account as a single
/// msgpack blob in `accountbase` (columns: `address PRIMARY KEY,
/// data BLOB`). Assets and apps held by an account are embedded
/// inside that blob — there is no separate `resources` table. Go's
/// `performResourceTableMigration`
/// (`../go-algorand/ledger/store/trackerdb/sqlitedriver/schema.go:399-534`)
/// rebuilds `accountbase` with the modern `addrid, address, data,
/// normalizedonlinebalance` shape and migrates the embedded
/// resources into a new `resources` table.
///
/// Detection: `accountbase` table exists AND `resources` does not.
/// `SCHEMA_TRACKER_SQL` always creates both, so this check MUST run
/// before the schema is created (the call site at the top of `init`
/// is what makes that work). On a fresh DB, neither table exists →
/// no-op. On a post-migration v3+ DB, both exist → no-op.
///
/// Rust will port the migration when fixture coverage is available;
/// until then we refuse to open with a structured error so the
/// silent-corruption path (empty `resources` coexisting with a
/// legacy `accountbase`) stays closed.
fn refuse_pre_v3_tracker_db(conn: &Connection) -> Result<(), AlgoError> {
    let has_accountbase: bool = conn
        .query_row_cached(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='accountbase')",
            [],
            |row| row.get(0),
        )
        .map_err(|e| AlgoError::Ledger {
            message: format!("pre-v3 detect: accountbase probe: {e}"),
        })?;
    if !has_accountbase {
        return Ok(());
    }

    let has_resources: bool = conn
        .query_row_cached(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='resources')",
            [],
            |row| row.get(0),
        )
        .map_err(|e| AlgoError::Ledger {
            message: format!("pre-v3 detect: resources probe: {e}"),
        })?;
    if has_resources {
        // Post-migration / fresh-DB shape; nothing to refuse.
        return Ok(());
    }

    Err(AlgoError::Ledger {
        message: "pre-v3 tracker DB detected: `accountbase` exists but `resources` \
                  does not. Go's `performResourceTableMigration` \
                  (schema.go:399-534) has not run, and the Rust port is not yet \
                  available. Recover by re-syncing this ledger from a catchpoint, \
                  or run a pre-port Go binary once to perform the migration in \
                  place. See PLAN-35 / TASK-109 / DOC-24 §G12."
            .to_string(),
    })
}

/// G6 part 3 — one-shot migration that retires `algod_rust_meta`.
///
/// 1. If the table exists and `current_round` is set, mirror that value
///    into `acctrounds.acctbase` so `derive_chain_meta_from_latest_block`
///    has a tracker round to read after the table is dropped. The Rust
///    apply path never wrote to `acctrounds` pre-G6-part-3.
/// 2. Migrate the four `sync_*` rows to `catchpointstate` with namespaced
///    `algod_rust_sync_*` ids — see `sync_state_keys` for the canonical
///    list. This preserves resume-after-restart behaviour.
/// 3. `DROP TABLE IF EXISTS algod_rust_meta`. Idempotent (the migration
///    is a no-op on DBs that were never initialized by a pre-G6-part-3
///    binary).
fn migrate_off_algod_rust_meta(conn: &Connection) -> rusqlite::Result<()> {
    let exists: bool = conn.query_row_cached(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='algod_rust_meta')",
        [],
        |row| row.get(0),
    )?;
    if !exists {
        return Ok(());
    }

    // Step 1: mirror current_round → acctrounds.acctbase if missing.
    let legacy_round: Option<Vec<u8>> = conn
        .query_row_cached(
            "SELECT value FROM algod_rust_meta WHERE key = 'current_round'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(bytes) = legacy_round {
        if bytes.len() == 8 {
            let rnd = u64::from_le_bytes(bytes.try_into().unwrap()) as i64;
            let acctrounds_present: Option<i64> = conn
                .query_row_cached(
                    "SELECT rnd FROM acctrounds WHERE id = 'acctbase'",
                    [],
                    |row| row.get(0),
                )
                .optional()?;
            // Mirror only when acctrounds is missing or behind — never
            // regress an authoritative tracker round.
            let should_mirror = match acctrounds_present {
                None => true,
                Some(existing) => rnd > existing,
            };
            if should_mirror {
                conn.execute_cached(
                    "INSERT OR REPLACE INTO acctrounds (id, rnd) VALUES ('acctbase', ?1)",
                    [rnd],
                )?;
            }
        }
    }

    // Step 2: migrate sync_* rows to namespaced catchpointstate ids.
    // Ensure the destination exists (it always should — schema creates
    // it — but be defensive in case migration runs before the rest of
    // the schema is in place during exotic flows).
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS catchpointstate (
             id     TEXT PRIMARY KEY,
             intval INTEGER,
             strval TEXT
         );",
    )?;
    for (legacy_key, new_key) in [
        ("sync_state", "algod_rust_sync_state"),
        ("sync_catchpoint_label", "algod_rust_sync_catchpoint_label"),
        ("sync_catchpoint_file", "algod_rust_sync_catchpoint_file"),
    ] {
        let val: Option<Vec<u8>> = conn
            .query_row_cached(
                "SELECT value FROM algod_rust_meta WHERE key = ?1",
                [legacy_key],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(bytes) = val {
            let s = String::from_utf8(bytes).unwrap_or_default();
            conn.execute_cached(
                "INSERT OR REPLACE INTO catchpointstate (id, strval) VALUES (?1, ?2)",
                rusqlite::params![new_key, s],
            )?;
        }
    }
    // sync_catchpoint_round was stored as string LE bytes of a decimal
    // (set_sync_meta uses `value.as_bytes()` on `round.to_string()`); we
    // round-trip through string here.
    let round_str: Option<Vec<u8>> = conn
        .query_row_cached(
            "SELECT value FROM algod_rust_meta WHERE key = 'sync_catchpoint_round'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(bytes) = round_str {
        let s = String::from_utf8(bytes).unwrap_or_default();
        if let Ok(n) = s.parse::<i64>() {
            conn.execute_cached(
                "INSERT OR REPLACE INTO catchpointstate (id, intval) VALUES (?1, ?2)",
                rusqlite::params!["algod_rust_sync_catchpoint_round", n],
            )?;
        }
    }

    // Step 3: verify the migrated round is recoverable from the
    // block header before dropping the legacy table. Otherwise an
    // upgraded DB whose `algod_rust_meta` had a committed round but
    // whose `blockdb.blocks` row for that round is missing or
    // undecodable would silently regress to zero-defaults on next
    // open. (Reachable because the apply path treats put_block
    // failures as warnings, not commit blockers.)
    //
    // We only enforce this when `algod_rust_meta` had a NON-ZERO
    // committed round to lose. A genesis-initialized DB writes
    // `current_round = 0` before any block exists (and so before
    // any `blockdb.blocks` row exists); treating that as a recovery
    // target would refuse the drop on legitimate first-open scenarios
    // — there is no committed state there to protect.
    let legacy_round_value: Option<Vec<u8>> = conn
        .query_row_cached(
            "SELECT value FROM algod_rust_meta WHERE key = 'current_round'",
            [],
            |row| row.get(0),
        )
        .optional()?;
    let had_committed_round = matches!(
        legacy_round_value,
        Some(ref bytes) if bytes.len() == 8 && {
            let mut arr = [0u8; 8];
            arr.copy_from_slice(bytes);
            u64::from_le_bytes(arr) > 0
        }
    );
    if had_committed_round {
        // `derive_chain_meta_from_latest_block` returns Ok(None) for
        // any condition that would land startup on zero defaults
        // (missing acctrounds, missing header, undecodable header).
        // Treat any of those as a refusal signal — the operator must
        // either keep running the pre-G6-part-3 binary or recover
        // via catchpoint re-sync.
        let derivable = derive_chain_meta_from_latest_block(conn).map_err(|e| {
            rusqlite::Error::ToSqlConversionFailure(
                format!("verify derivation before dropping algod_rust_meta: {e}").into(),
            )
        })?;
        if derivable.is_none() {
            return Err(rusqlite::Error::ToSqlConversionFailure(
                "algod_rust_meta retirement aborted: legacy cache had a committed round \
                 but the corresponding block header is missing or undecodable in \
                 blockdb.blocks. Dropping the cache would lose the committed round on \
                 next open. Recover by re-syncing this ledger from a catchpoint, or \
                 keep running the pre-G6-part-3 binary until that's possible."
                    .into(),
            ));
        }
    }

    // Step 4: drop the legacy table.
    conn.execute_batch("DROP TABLE IF EXISTS algod_rust_meta;")?;
    Ok(())
}

/// Snapshot of cached chain-level state derived from a block header.
/// Mirrors the subset of fields the runtime currently caches in the
/// (Rust-only) `algod_rust_meta` table — keeping the shape identical
/// lets the init path swap one source for the other without touching
/// downstream callers.
#[derive(Debug)]
pub(crate) struct ChainMetaFromHeader {
    pub current_round: Round,
    pub rewards_level: u64,
    pub rewards_rate: u64,
    pub rewards_residue: u64,
    pub rewards_recalculation_round: u64,
    pub fee_sink: Address,
    pub rewards_pool: Address,
    pub genesis_id: String,
    pub genesis_hash: [u8; 32],
    pub protocol: String,
    pub txn_counter: u64,
}

/// G6 part 1 — derive cached chain-level state from the **committed
/// tracker round**'s block header. The tracker round comes from
/// `acctrounds` (Go's `accountsRound`, id=`'acctbase'`), not from
/// `MAX(rnd) FROM blockdb.blocks`: the block archive is allowed to be
/// ahead of the tracker (sync writes blocks before applying them), and
/// trusting the archive MAX would advance `current_round`, rewards
/// state, and `txn_counter` past the committed accountbase round —
/// `next_round()` would then skip the next real block.
///
/// Returns `None` when `acctrounds` has no row yet (Rust-only DBs
/// before genesis apply, or freshly-opened empty DBs); the caller falls
/// back to the legacy `algod_rust_meta` table. Also returns `None` if
/// the corresponding header is missing or fails to decode.
///
/// Go's tracker has no `algod_rust_meta` analogue: it reads
/// `acctrounds.acctbase` and reconstructs live chain state from that
/// header on demand. This helper is the Phase-A reader-side
/// equivalent. Source: DOC-24 §G6; `BlockHeader` / `RewardsState` in
/// `../go-algorand/data/bookkeeping/block.go`.
pub(crate) fn derive_chain_meta_from_latest_block(
    conn: &Connection,
) -> Result<Option<ChainMetaFromHeader>, AlgoError> {
    // Tracker round = committed accountbase round (matches Go's
    // `accountsRound`). NULL/missing row → fall back to legacy meta.
    // Committed round = `acctrounds.acctbase` (Go's `accountsRound`).
    // The Rust apply path mirrors `current_round` into this row on every
    // `commit_block`; the catchpoint importer seeds it at cutover.
    // Pre-G6-part-3 DBs that only had the round cached in the legacy
    // `algod_rust_meta.current_round` have been migrated into
    // `acctrounds` by `migrate_off_algod_rust_meta` before this helper
    // ever runs.
    let acctrounds_rnd: Option<i64> = conn
        .query_row_cached(
            "SELECT rnd FROM acctrounds WHERE id = 'acctbase'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| AlgoError::Ledger {
            message: format!("derive chain meta: acctrounds query: {e}"),
        })?;
    let Some(rnd) = acctrounds_rnd else {
        return Ok(None);
    };
    if rnd < 0 {
        tracing::warn!(
            "derive chain meta: acctrounds 'acctbase' is negative ({rnd}); skipping derivation"
        );
        return Ok(None);
    }
    if rnd == 0 {
        // Fresh / never-initialized DBs commonly have acctrounds at 0
        // with no matching block at round 0. Treat as "nothing to
        // derive yet" so genesis init can populate from scratch.
        // Genuine round-0 ledgers with a real header at 0 are
        // exercised exclusively in tests; production catchpoints
        // never produce a round-0 acctbase.
        let header_at_zero: Option<Vec<u8>> = conn
            .query_row_cached(
                "SELECT hdrdata FROM blockdb.blocks WHERE rnd = 0",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| AlgoError::Ledger {
                message: format!("derive chain meta: round-0 probe: {e}"),
            })?;
        if header_at_zero.is_none() {
            return Ok(None);
        }
    }

    let hdrdata: Option<Vec<u8>> = conn
        .query_row_cached(
            "SELECT hdrdata FROM blockdb.blocks WHERE rnd = ?1",
            params![rnd],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| AlgoError::Ledger {
            message: format!("derive chain meta: hdrdata fetch for round {rnd}: {e}"),
        })?;
    let Some(hdrdata) = hdrdata else {
        // Tracker has been told it's at round N but blockdb has no
        // matching header. This is the split-commit gap documented on
        // `reconcile_cross_file`; fall back rather than guessing.
        tracing::warn!(
            "derive chain meta: no header at tracker round {rnd}; falling back to legacy meta"
        );
        return Ok(None);
    };

    // Tolerate malformed headers by falling back to the legacy meta
    // table rather than refusing to open. In production a header that
    // failed to decode is a real corruption signal worth investigating,
    // but for Phase A we'd rather degrade to the algod_rust_meta cache
    // than brick the node — and unit tests that seed raw byte fixtures
    // (`put_block(_, _, b"hdr", _)`) rely on this behaviour.
    let hdr: BlockHeader = match rmp_serde::from_slice(&hdrdata) {
        Ok(h) => h,
        Err(e) => {
            tracing::warn!(
                "derive chain meta: failed to decode BlockHeader at round {rnd} ({e}); \
                 falling back to algod_rust_meta"
            );
            return Ok(None);
        }
    };

    Ok(Some(ChainMetaFromHeader {
        current_round: hdr.round,
        rewards_level: hdr.rewards_level,
        rewards_rate: hdr.rewards_rate,
        rewards_residue: hdr.rewards_residue,
        rewards_recalculation_round: hdr.rewards_recalculation_round.0,
        fee_sink: hdr.fee_sink,
        rewards_pool: hdr.rewards_pool,
        genesis_id: hdr.genesis_id,
        genesis_hash: hdr.genesis_hash,
        protocol: hdr.current_protocol,
        txn_counter: hdr.txn_counter,
    }))
}

// ---------------------------------------------------------------------------
// SqliteLedger
// ---------------------------------------------------------------------------

/// SQLite-backed ledger storage implementing `LedgerStore`.
///
/// Uses a Go-compatible schema (matching go-algorand's trackerdb) for
/// account and resource storage. Chain-level metadata is stored in an
/// `algod_rust_meta` table.
/// Pre-mutation record for SQLite trie tracking.
enum SqlitePreMutation {
    Account {
        addr: Address,
        old_data: Option<Box<AccountData>>,
    },
    Resource {
        addr: Address,
        index: u64,
        old_blob: Option<Vec<u8>>,
        ctype: i64,
        old_affinity: u32,
    },
    Kv {
        /// Full kvstore key (e.g. "bx:" + big-endian app_id + box_name).
        full_key: Vec<u8>,
        /// Old value before mutation (None if key didn't exist).
        old_value: Option<Vec<u8>>,
    },
}

/// A read-only point-in-time snapshot of the ledger database.
///
/// Holds a separate SQLite connection with a deferred read transaction,
/// providing MVCC snapshot isolation in WAL mode. Account lookups through
/// this snapshot see a consistent view of the database as it existed when
/// the snapshot was created, regardless of concurrent writes on the main
/// connection.
///
/// The read transaction is released when this struct is dropped.
pub struct ReadSnapshot {
    conn: Connection,
}

impl ReadSnapshot {
    /// Look up an account by address from the snapshot connection.
    ///
    /// Returns the decoded `AccountData` if the account exists, or `None`
    /// if it does not. This read is isolated from concurrent writes.
    pub fn get_account(&self, addr: &Address) -> Option<AccountData> {
        let result: Option<Vec<u8>> = self
            .conn
            .query_row_cached(
                "SELECT data FROM accountbase WHERE address = ?1",
                params![addr.0.as_slice()],
                |row| row.get(0),
            )
            .optional()
            .unwrap_or_else(|e| {
                tracing::error!("ReadSnapshot: SQLite error querying account: {}", e);
                None
            });

        result.and_then(|data| {
            decode_account_data(&data)
                .map_err(|e| {
                    tracing::error!("ReadSnapshot: failed to decode account data: {}", e);
                    e
                })
                .ok()
        })
    }
}

impl Drop for ReadSnapshot {
    fn drop(&mut self) {
        // End the read transaction. Errors are non-fatal — the connection
        // will be closed immediately after this anyway.
        let _ = self.conn.execute_batch("ROLLBACK");
    }
}

/// A single-entry cache of the rewards level of one committed block header.
/// The `(round, level)` pair is one `Cell` value, written and read as a unit, so
/// a reader can never observe a round with another round's level; `Cell` is
/// not `Sync`, so the compiler (not a lock) guarantees it is never shared
/// across threads (a `SqliteLedger` is used behind its owner's mutex). Only
/// committed headers are ever stored (a header written by an in-flight block
/// that may still be rolled back must not be cached).
#[derive(Debug, Default)]
pub(crate) struct RewardsLevelCache(std::cell::Cell<Option<(u64, u64)>>);

impl RewardsLevelCache {
    pub(crate) fn get(&self, round: u64) -> Option<u64> {
        match self.0.get() {
            Some((r, level)) if r == round => Some(level),
            _ => None,
        }
    }

    pub(crate) fn put(&self, round: u64, level: u64) {
        self.0.set(Some((round, level)));
    }
}

/// The txid cache [`SqliteLedger::txtail_found`] answers from: the shared
/// one, or a throwaway one for a span that starts behind it.
enum TxtailView<'a> {
    Shared(std::sync::MutexGuard<'a, crate::txtail_cache::TxTailDupCache>),
    Own(crate::txtail_cache::TxTailDupCache),
}

impl std::ops::Deref for TxtailView<'_> {
    type Target = crate::txtail_cache::TxTailDupCache;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Shared(cache) => cache,
            Self::Own(cache) => cache,
        }
    }
}

/// The txids of the rounds an open span has applied, see
/// `SqliteLedger::span_txids` (issue #2134).
#[derive(Debug, Default)]
struct SpanTxids {
    /// The committed round the span started from (`None`: not built).
    committed: Option<u64>,
    /// Every round of `committed + 1 ..= synced_to` was read once: decoded
    /// into `ids`, or (an absent or unreadable row) listed in `missing`. An
    /// undecodable row counts as read (it adds no ids, as the old scan treated
    /// it, and is warned about once) and is not read again.
    synced_to: u64,
    /// The rounds of the range whose row was absent when read. They never
    /// hide the rounds after them. They are read again when the ledger's round
    /// advanced since the last retry, or when `put_txtail` wrote one of them
    /// (`retry_requested`): not on every lookup, so the lookups of one block
    /// evaluation do not repeat the reads under the lock.
    missing: Vec<u64>,
    /// The ledger round at the last retry of `missing`.
    retried_at: u64,
    /// `put_txtail` wrote a row listed in `missing`.
    retry_requested: bool,
    ids: std::collections::HashSet<algo_types::Digest>,
}

pub struct SqliteLedger {
    conn: Connection,
    /// Ledger prefix for the on-disk database pair, or `None` for in-memory
    /// databases. The tracker file lives at `<prefix>.tracker.sqlite` and the
    /// block file at `<prefix>.block.sqlite`, matching
    /// `../go-algorand/ledger/ledger.go:327,336`. Used to open read-only
    /// snapshot connections for point-in-time account lookups without holding
    /// the main ledger mutex.
    db_prefix: Option<std::path::PathBuf>,
    /// Lock-free committed-state reader over the same tracker + block files
    /// (issue #1764); `None` for in-memory ledgers. See [`crate::read_pool`].
    read_pool: Option<std::sync::Arc<crate::read_pool::LedgerReadPool>>,
    /// In-memory lease table. Not persisted: rebuilt from the txtail rows
    /// when the ledger is opened (`rebuild_lease_table_from_txtail`).
    lease_table: LeaseTable,
    /// In-memory mirror of the recent txtail txids for
    /// [`LedgerStore::txtail_confirmed_txids`] (go `checkDup`'s txid half,
    /// used by simulate and the pool, issue #2125): loaded once, then
    /// advanced one row per committed round (absent rows are retried), so a
    /// lookup never rescans the txtail table. Derived from committed rows
    /// only and rebuilt when the ledger round goes backwards; a reopened
    /// ledger (e.g. after a catchpoint import) starts a fresh one. It needs
    /// no block snapshot.
    txtail_dups: std::sync::Mutex<crate::txtail_cache::TxTailDupCache>,
    /// The txids of the rounds the open span has applied (`committed + 1 ..=
    /// current_round`), decoded once per span instead of once per lookup
    /// (issue #2134). Reset when a span begins, commits or aborts.
    span_txids: std::sync::Mutex<SpanTxids>,
    /// Test hook: in-span txtail rows decoded so far.
    #[cfg(any(test, feature = "test-hooks"))]
    span_rows_decoded: std::sync::atomic::AtomicU64,
    /// Test hook: in-span txtail row reads (decoded or absent) so far.
    #[cfg(any(test, feature = "test-hooks"))]
    span_row_reads: std::sync::atomic::AtomicU64,
    /// Test hook: [`LedgerStore::txtail_confirmed_txids`] calls so far.
    #[cfg(any(test, feature = "test-hooks"))]
    confirmed_txid_loads: std::sync::atomic::AtomicU64,
    /// Snapshot of `lease_table` taken at `begin_block`, restored by
    /// `rollback_block`. The SQLite/trie rollback does not cover the in-memory
    /// lease table, so without this a partially-applied-then-rolled-back block
    /// (e.g. a group whose later transaction fails under Execute mode) would
    /// leave the earlier transactions' leases recorded, rejecting future
    /// transactions that reuse them as duplicates until expiry. `None` outside a
    /// `begin_block`/`commit_block` span.
    lease_snapshot: Option<LeaseTable>,
    /// In-memory chain-level fields captured at `begin_block`, restored by
    /// `rollback_block` / a failed commit. `apply` advances them
    /// (`set_current_round`, `set_protocol`, ...) before the SQL transaction
    /// is decided, and the SQL ROLLBACK does not undo them, so without this a
    /// rolled-back block left `current_round` one ahead of the committed
    /// state (`ensure_block` would then treat a retry as already committed).
    /// `None` outside a `begin_block`/`commit_block` span.
    chain_snapshot: Option<ChainSnapshot>,
    /// An earlier ROLLBACK failed with the SQL transaction still open: the
    /// aborted block's state is retained and the next `begin_block` /
    /// `commit_block` must complete the abort first.
    pub(crate) pending_abort: bool,
    /// DIVERGENCE DIV-009: block archive writes of the open block span, held
    /// in memory until `commit_block` writes them to the block file in one
    /// durable transaction BEFORE the tracker transaction commits.
    pending_archive: PendingArchive,
    /// DIVERGENCE DIV-009: second connection to the block file that commits
    /// the buffered archive rows while the main connection still holds the
    /// block's tracker transaction open. Opened on first use.
    archive_writer: Option<Connection>,
    /// The `synchronous` level the archive writer was last configured with.
    archive_writer_sync: i64,
    /// The block archive file's `journal_size_limit` (issue #2205).
    block_wal_limit: i64,
    /// Current `synchronous` level (shared by the main connection, both
    /// schemas, and the archive writer).
    synchronous_mode: std::sync::atomic::AtomicI64,
    /// DIVERGENCE DIV-011: a catchup pass is applying many blocks in a row, so
    /// the tracker connection runs at `NORMAL` instead of the configured
    /// `FULL` (see [`SqliteLedger::set_bulk_apply`]). The archive writer is not
    /// affected.
    bulk_apply: std::sync::atomic::AtomicBool,
    /// DIVERGENCE DIV-011: the WAL auto-checkpoint threshold of the tracker
    /// connection (frames), read by the hook installed in `init`: raised
    /// during a bulk apply (issue #2316). Declared after `conn`, which it must
    /// outlive (the hook holds a pointer to it).
    wal_autocheckpoint: std::sync::Arc<std::sync::atomic::AtomicI32>,
    /// DIVERGENCE DIV-011: archive writes of blocks that committed during a
    /// bulk apply and are staged in the tracker (`algod_rust_staged_archive`),
    /// not yet in the block file; served to readers like the open span's
    /// buffer.
    staged_archive: PendingArchive,
    /// DIVERGENCE DIV-011: the highest `seq` of `algod_rust_staged_archive` the
    /// in-memory `staged_archive` covers (a move deletes exactly those rows),
    /// and the one the open span's staging wrote (moved over on commit).
    staged_max_seq: i64,
    span_staged_seq: Option<i64>,
    /// The `synchronous` level last applied to the tracker connection (see
    /// [`SqliteLedger::sync_tracker_level`]).
    tracker_sync_applied: std::sync::atomic::AtomicI64,
    /// DIVERGENCE DIV-009: the rounds of blocks whose archive rows are
    /// committed but whose tracker transaction is not yet. The read pool
    /// treats such rows as not yet visible.
    archive_inflight: std::sync::Arc<crate::read_pool::ArchiveInflight>,
    /// DIVERGENCE DIV-009: the real file attached as `blockdb` (what the
    /// archive writer opens); `None` for in-memory ledgers.
    block_path: Option<std::path::PathBuf>,
    /// DIVERGENCE DIV-009: rounds whose archive row the last archive commit
    /// CREATED (no row existed); deleted again if the tracker commit fails.
    archive_created: Vec<i64>,
    /// DIVERGENCE DIV-009: created rows whose tracker commit failed and whose
    /// delete failed too; retried at the next `begin_block` / archive commit,
    /// and kept in the in-flight marker (hidden from the read pool) until gone.
    orphan_rounds: Vec<i64>,
    /// Test hook: fail the next N tracker COMMITs (after the archive commit).
    #[cfg(any(test, feature = "test-hooks"))]
    fail_tracker_commit: usize,
    /// Test hook: fail the next N orphan-row deletes.
    #[cfg(any(test, feature = "test-hooks"))]
    fail_orphan_delete: usize,
    /// Test hook: fail the next `n` moves of staged block archive rows.
    #[cfg(any(test, feature = "test-hooks"))]
    fail_staged_drain: usize,
    /// Test hook (see [`Self::set_failpoint`]).
    #[cfg(any(test, feature = "test-hooks"))]
    failpoint_cfg: Option<Failpoint>,
    /// Test-only: make the next N SQL ROLLBACKs fail while the transaction
    /// stays open (stands in for SQLITE_BUSY on ROLLBACK). The field exists
    /// only under `cfg(test)`, so the production struct layout is unchanged.
    #[cfg(test)]
    pub(crate) fail_rollback_count: u32,
    /// Cached chain-level state (loaded from DB, flushed on commit).
    current_round: Round,
    /// See [`crate::store_trait::LedgerStore::earliest_round`]. Not
    /// persisted across restarts -- a follower node re-establishes it via
    /// `SetSyncRound` on every startup, matching go's own
    /// process-lifetime-only `disableSyncRound` state.
    earliest_round: Round,
    /// Retained pre-images of the last rounds, for `simulate` at a past round
    /// (issue #2148). Memory-only; empty after a restart.
    undo: crate::undo_journal::UndoJournal,
    /// The round being applied, not yet complete (see `undo`).
    undo_capture: Option<crate::undo_journal::RoundUndo>,
    rewards_level: u64,
    rewards_rate: u64,
    rewards_residue: u64,
    rewards_recalculation_round: u64,
    fee_sink: Address,
    rewards_pool: Address,
    genesis_id: String,
    genesis_hash: [u8; 32],
    protocol: String,
    /// Transaction counter from the latest committed block header.
    txn_counter: u64,
    /// Savepoint counter for nested transactions.
    savepoint_counter: AtomicU64,
    /// Whether we are inside a begin_block/commit_block transaction.
    in_block: bool,
    /// Block-scoped read memo (issue #1757), see `read_cache`.
    read_cache: crate::read_cache::BlockReadCache,
    /// Merkle trie for account/resource state tracking.
    trie: Option<crate::merkle_trie::MerkleTrie>,
    /// Pre-mutation records for trie updates.
    pre_mutations: Vec<SqlitePreMutation>,
    /// Eviction target for the trie's in-memory page cache. `None` →
    /// [`crate::merkle_cache::DEFAULT_CACHED_NODES_TARGET`] (9000,
    /// matching go-algorand's `TrieCachedNodesCount`). Applied at
    /// `load_trie` time and to any trie set via `enable_trie` /
    /// `rebuild_trie_from_db`. PLAN-144 TASK-147.
    trie_cache_target: Option<usize>,
    /// Whether the trie's LRU page cache eviction is disabled — go's
    /// `DisableLedgerLRUCache` (`config.Local`, issue #749). Applied
    /// alongside `trie_cache_target` at `load_trie` time and to any trie
    /// set via `enable_trie` / `rebuild_trie_from_db`.
    lru_cache_disabled: bool,
    /// go's `config.Local.MaxAcctLookback` (default 4): how far go's tracker
    /// `dbRound` trails the latest round (`produceCommittingTask`:
    /// `newBase := committedRound - dcr.lookback`). The online-account
    /// history (`onlineaccounts`) and the online-supply tail
    /// (`onlineroundparamstail`) are pruned from that lagging base, see
    /// [`Self::online_history_forget_before`] (issue #2697).
    max_acct_lookback: u64,
    /// In-memory rolling window of recent [`crate::state_delta::StateDelta`]s,
    /// keyed by round. Populated by [`Self::apply_block_caching_delta`] (used
    /// by the live sync driver in `bin/algod-rust`) and served by the REST API
    /// adapter's `get_state_delta_for_round`. Window size defaults to
    /// [`crate::delta_cache::DEFAULT_WINDOW_SIZE`] (320 rounds -- issue
    /// #755 investigated go-algorand's `config.Local.MaxAcctLookback`
    /// default of 4 as a replacement and found it unsafe: go's field is a
    /// *minimum* beneath a lazily-batched commit process, not a hard
    /// ceiling, so go's real retained depth is usually much larger than 4
    /// -- see `DEFAULT_WINDOW_SIZE`'s doc comment for the full writeup and
    /// the CI regression that proved it). Extendable via
    /// [`Self::set_delta_cache_window`], which applies
    /// `config.Local.MaxAcctLookback` as a *floor* on top of this default,
    /// matching go's own "minimum" framing -- never below it. The cache is
    /// in-memory only -- it does not survive a restart, matching Go.
    /// PLAN-36 TASK-128.
    delta_cache: crate::delta_cache::DeltaCache,

    /// Optional per-transaction-group state-delta tracer backing the
    /// `GET /v2/deltas/txn/group/...` endpoints (TASK-257). `None` by default,
    /// matching go-algorand's opt-in `TxnGroupDeltaTracer`; when absent the
    /// endpoints report 501. Enabled via [`Self::enable_group_delta_tracer`].
    group_delta_tracer: Option<crate::txn_group_delta_tracer::TxnGroupDeltaTracer>,

    /// The chain is a go `devmode` chain: its blocks are assembled without
    /// agreement (`AssembleDevModeBlock`), so they never carry a proposer and
    /// go itself could not validate them. Sync-applied blocks then skip
    /// `validateForPayouts` (issue #1803). Set via [`Self::set_devmode_chain`].
    devmode_chain: bool,

    /// The legacy online-history backfill has been checked (done or not
    /// needed) by this instance; see [`Self::upgrade_legacy_online_history`].
    online_history_checked: std::sync::atomic::AtomicBool,

    /// Accumulated `accounttotals` per-status money/reward-unit deltas for
    /// the block currently open between `begin_block`/`commit_block`.
    /// Populated incrementally by `set_account`/`remove_account` and
    /// flushed to the `accounttotals` row as a single UPDATE in
    /// `commit_block` — see [`AccountTotalsDelta`] and issue #523.
    pending_totals_delta: AccountTotalsDelta,

    /// Addresses written by `set_account`/`remove_account` during the block
    /// currently open between `begin_block`/`commit_block`, consumed and
    /// cleared by [`Self::record_online_account_history`] at `commit_block`
    /// (issue #960). Mirrors go-algorand's `onlineAccounts.newBlockImpl`
    /// collecting `delta.Accts` (the block's touched-account deltas,
    /// `ledger/acctonline.go`) as the input to
    /// `makeCompactOnlineAccountDeltas`/`onlineAccountsNewRoundImpl`
    /// (`ledger/acctdeltas.go`) — the set of addresses a normal block
    /// commit considers for a new `onlineaccounts` history row, as opposed
    /// to a full sweep of every currently-online account.
    pending_online_touched: std::collections::HashSet<Address>,

    /// Accounts written empty since `begin_block`. `commit_block` deletes the
    /// rows that are still empty, as go's `accountsNewRoundImpl` does with
    /// `newAcct.IsEmpty()` (issue #2860). An address may be here and no longer
    /// be empty: the delete looks at the stored row.
    pending_emptied: std::collections::HashSet<Address>,

    /// Candidate index for the proposer's knock-offline selection (issue
    /// #1885), built lazily from the account table and kept in step at
    /// `commit_block` from the written addresses. `RefCell`: built on first
    /// use behind `&self` (the ledger is single-writer, see `rewards_cache`).
    knock_index: std::cell::RefCell<Option<crate::knock_index::KnockIndex>>,

    /// Addresses written by `set_account`/`remove_account` OUTSIDE a
    /// `begin_block`/`commit_block` span (genesis / bootstrap / tests):
    /// `begin_block` clears `pending_online_touched`, so these are tracked
    /// apart and folded into the index at the next commit (and overlaid on
    /// queries until then).
    knock_dirty: std::collections::HashSet<Address>,

    /// When more than `1/knock_fallback_divisor` of the indexed accounts are
    /// candidates, walking the whole ordered stream is cheaper than one point
    /// lookup per candidate, so it is used instead (a superset either way).
    /// 0 never falls back (tests).
    knock_fallback_divisor: usize,

    /// `(round, rewards_level)` of the last COMMITTED block header consulted by
    /// [`Self::rewards_level_at`]. The pair is a single `Cell` value read and
    /// written as a unit, so a reader never sees a round with another round's
    /// level; `Cell` is not `Sync`, so the compiler keeps the ledger
    /// single-writer (it is used behind its owner's mutex, never shared across
    /// threads). See [`RewardsLevelCache`].
    rewards_cache: RewardsLevelCache,

    /// Automatic interval-driven catchpoint generation config (issue
    /// #770), set via [`Self::configure_automatic_catchpoints`]. `None`
    /// (the default) disables the feature entirely — matching go's
    /// `CatchpointInterval == 0` — with zero per-commit overhead beyond
    /// one `Option` check.
    catchpoint_auto: Option<crate::catchpoint::AutoCatchpointConfig>,

    /// Background thread spawned by the most recent automatic catchpoint
    /// stage, if one is still tracked. The next one joins it before doing
    /// anything (go defers the commit while
    /// `catchpointTracker.isWritingCatchpointDataFile()`), so stages run in
    /// round order and never concurrently.
    ///
    /// The thread's return value is `Some(label)` on a successful export
    /// (`""` is a valid label only for a corrupt/empty export and never
    /// actually produced by [`crate::catchpoint::export_catchpoint_file`]),
    /// `None` otherwise (a thread that joined a previous one returns the
    /// newest label of the two) — read back by
    /// `wait_for_pending_catchpoint_export`, which reaps this handle, so it
    /// can persist the label via [`Self::set_last_catchpoint_label`] on the
    /// main thread's writable connection (issue #824 theme 6 /
    /// `Ledger.GetLastCatchpointLabel`) — the spawned thread itself only
    /// holds a read-only snapshot connection and cannot write it directly.
    catchpoint_worker: Option<std::thread::JoinHandle<Option<String>>>,

    /// Issue #2748: the `UpdateRound` stamped on accounts written while a
    /// block is applied ([`LedgerStore::set_update_round_stamp`]); 0 outside
    /// of one. Cleared when the block commits or is rolled back.
    update_round_stamp: u64,

    /// Issue #1285: mirrors go's `catchpointTracker.reenableCatchpointsRound`
    /// one-time latch (`ledger/catchpointtracker.go`'s `newBlock`). `0`
    /// means unset. Set exactly once, on the first committed block whose
    /// consensus params have `enable_catchpoints_with_sp_contexts == true`,
    /// to `that block's round + catchpoint_lookback` (falling back to
    /// `max_bal_lookback` when `catchpoint_lookback == 0`, matching
    /// `StoreBalancesRound`) — never updated again afterwards. Consulted by
    /// [`Self::maybe_spawn_automatic_catchpoint`] to suppress catchpoint
    /// export for `catchpoint_lookback` rounds after the SP-contexts
    /// feature first activates on this chain's history (distinct from, and
    /// in addition to, the fixed genesis-relative `round <=
    /// catchpoint_lookback` underflow guard already there).
    reenable_catchpoints_round: u64,

    /// Periodic "AccountUpdates telemetry event" config (issue #1187), set
    /// via [`Self::configure_account_updates_stats`]. `None` (the default)
    /// disables the feature entirely — matching go's
    /// `EnableAccountUpdatesStats == false` — with zero per-commit overhead
    /// beyond one `Option` check.
    acctupdates_stats: Option<crate::acctupdates_stats::AccountUpdatesStatsConfig>,
    /// Tracks whether `acctupdates_stats`'s interval has elapsed since the
    /// last emitted event — go's `accountUpdates.lastMetricsLogTime`.
    acctupdates_stats_gate: crate::acctupdates_stats::AccountUpdatesStatsGate,

    /// Node-level retention overrides (issue #1354), set via
    /// [`Self::configure_retention`]. Defaults to the all-default
    /// [`crate::store_trait::RetentionConfig`], which reproduces the
    /// pre-existing consensus-only pruning window (issue #1350) exactly.
    retention: crate::store_trait::RetentionConfig,

    /// Wall-clock instant of the most recent successful [`Self::commit_block`]
    /// (issue #1592). Mirrors go-algorand's `AlgorandFullNode.lastRoundTimestamp`,
    /// set by `OnNewBlock` (`node/node.go`) -- a `BlockListener` callback the
    /// ledger invokes after *every* locally-written block, whatever its
    /// source (agreement commit, catchup/sync replay, dev-mode production).
    /// `commit_block` is the single low-level function every one of those
    /// paths in this codebase funnels through (`AgreementLedgerBridge`,
    /// `commands::sync`, `commands::replay`, `dev_producer`), so stamping it
    /// there is the direct analog of go's listener without needing a
    /// separate notification channel. `None` until the first successful
    /// commit this process has made (matches go's zero-valued
    /// `lastRoundTimestamp` before any block, and both are process-lifetime
    /// only -- neither is persisted across a restart). Process-local
    /// `Instant`, not a wall-clock `SystemTime`: only ever compared against
    /// a later `Instant::now()` in the same process (see
    /// `time_since_last_round` in `bin/algod-rust/src/node_interface_impl.rs`),
    /// so it needs no serialization and is immune to system-clock jumps.
    last_commit_wall_time: Option<std::time::Instant>,
}

/// The in-memory chain-level fields a block apply advances (see
/// `SqliteLedger::chain_snapshot`): `apply` calls `set_current_round`,
/// `set_rewards_*`, `set_fee_sink`, `set_rewards_pool`, `set_protocol` and
/// `set_txn_counter` inside the block span. `genesis_id`/`genesis_hash` are
/// only set by genesis population (never inside a block) and `earliest_round`
/// is process-lifetime SetSyncRound state, so they are deliberately absent; the
/// compile-time field audit in the tests forces every new `SqliteLedger` field
/// to be classified.
#[derive(Clone)]
struct ChainSnapshot {
    current_round: Round,
    rewards_level: u64,
    rewards_rate: u64,
    rewards_residue: u64,
    rewards_recalculation_round: u64,
    fee_sink: Address,
    rewards_pool: Address,
    txn_counter: u64,
    /// Copy-on-write: `None` means "unchanged since the snapshot"; the old
    /// value is saved by `set_protocol` the first time it actually changes
    /// inside the block, so the per-block fast path allocates nothing.
    protocol: Option<String>,
}

/// In-memory accumulator for the per-round change to the `accounttotals`
/// aggregate row, mirroring go-algorand's `roundCowState.CalculateTotals`
/// (`ledger/eval/cow.go`): `DelAccount(previous) + AddAccount(updated)` for
/// every account touched during block application (`ledger/ledgercore/totals.go`
/// `AccountTotals.AddAccount`/`DelAccount`). Values are signed and summed
/// in `i128` to avoid overflow across a block's worth of deltas before the
/// single clamped flush to the `i64` SQLite columns.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct AccountTotalsDelta {
    online_money: i128,
    online_reward_units: i128,
    offline_money: i128,
    offline_reward_units: i128,
    not_participating_money: i128,
    not_participating_reward_units: i128,
}

impl AccountTotalsDelta {
    fn is_zero(&self) -> bool {
        *self == Self::default()
    }

    /// Fold in one account snapshot's contribution to its status bucket,
    /// with `sign` `1` for an addition (new state) or `-1` for a removal
    /// (previous state) — mirrors go's `AddAccount`/`DelAccount` pair.
    ///
    /// `money` is the reward-extrapolated balance (go's `AccountData.Money`,
    /// `ledger/ledgercore/accountdata.go`): this repo's rewards model
    /// already stores each account's balance with rewards eagerly folded
    /// in up to that account's own `rewards_base` (see `rewards.rs`), so
    /// the extrapolation to the ledger's current `rewards_level` is just
    /// `compute_pending_rewards`.
    fn fold(&mut self, account: &AccountData, rewards_level: u64, sign: i128) {
        // Every write lands at the ledger's current level, which no stored
        // account's rewards base exceeds; an overflowing product cannot fit
        // the u64 balance it is added to. Neither wraps: the extrapolation
        // is dropped instead (the removal and the addition of the same
        // write stay symmetric).
        let pending = crate::rewards::compute_pending_rewards(account, rewards_level).unwrap_or(0);
        let money = sign * (account.micro_algos as i128 + pending as i128);
        let reward_units = sign * (account.micro_algos / crate::rewards::REWARD_UNITS) as i128;
        match account.status {
            AccountStatus::Online => {
                self.online_money += money;
                self.online_reward_units += reward_units;
            }
            AccountStatus::Offline => {
                self.offline_money += money;
                self.offline_reward_units += reward_units;
            }
            AccountStatus::NotParticipating => {
                self.not_participating_money += money;
                self.not_participating_reward_units += reward_units;
            }
        }
    }
}

/// Whether the current `apply_block_with_delta` builder produces a
/// `StateDelta` that is safe to cache and return through the REST
/// `GET /v2/deltas/:round` endpoint for `block`. Consulted only by
/// `apply_block_caching_delta`, i.e. the *sync* path
/// (`bin/algod-rust/src/commands/sync.rs`) that replays blocks received
/// from peers. The `--dev`-mode self-produced-block path
/// (`bin/algod-rust/src/dev_producer.rs`) always runs `ApplyMode::Execute`
/// to build the block in the first place, so it calls
/// `SqliteLedger::cache_state_delta` directly with the real delta it
/// already has in hand and never consults this gate at all.
///
/// `Pay` and `Keyreg` payloads touch only the account-base fields of the
/// accounts already collected by `apply::collect_txn_addresses`, so they
/// were always admitted. Issue #586 then made `app_resources` /
/// `asset_resources` / `creatables` / `totals` real (previously
/// `TODO(#190)`-stubbed) for `Acfg` / `Axfer` / `Afrz` / `Appl`'s
/// **top-level** transaction fields (`apply.rs`'s step "2b"/"3b" resource-key
/// collection) — issue #603 widens this gate to admit `Acfg` / `Axfer` /
/// `Afrz` accordingly, since none of those three types can spawn inner
/// transactions, so top-level-only resource-key collection is already
/// complete for them.
///
/// `Appl` was excluded until issue #609: an approval program's `itxn_submit`
/// can create/update/destroy assets and apps, transfer assets, and opt other
/// accounts' apps in/out via *inner* transactions, and `apply.rs`'s
/// resource-key collection originally only walked `block.payset` (top-level
/// transactions), never inner transactions embedded in an `appl` call's
/// `EvalDelta` — a real gap, not just an unexercised one (issue #604).
/// Issue #604 closed that gap for [`crate::apply::apply_block_with_delta_mode`]
/// (this gate's own consumer, via `apply_block_caching_delta` below) using a
/// [`crate::recording_store::RecordingStore`] wrapper that records every
/// account/resource mutation's pre-image as it happens, at any call depth —
/// so resource-key collection no longer needs to know the keys up front.
/// Issue #609 then fixed the *other* caller gated on this same predicate
/// (`apply.rs`'s `Execute`-mode per-group delta capture, used by
/// `TxnGroupDeltaTracer`) with an equivalent group-scoped `RecordingStore`
/// wrap, and fixed `apply_block_caching_delta`'s "complete" branch to select
/// `ApplyMode::Execute` (not the hard-coded `Replay` it used before) for a
/// block containing an `appl` call — see [`block_has_app_call`]. With both
/// gaps closed, `Appl` is now admitted here too.
///
/// `Hb` (heartbeat) is intentionally excluded: `apply::apply_heartbeat`
/// mutates the heartbeat **target**'s `last_heartbeat`, but the target
/// address isn't currently included in the diff's address set, so a
/// heartbeat for an off-payset target would produce an incomplete `accts`
/// delta. `Stpf` / `Unknown(_)` remain excluded — `state_proof_next` is
/// still `TODO(#586)`-stubbed regardless of payset content.
///
/// See `apply_block_caching_delta` for the rest of the contract, including
/// the per-field gaps that remain even on cached rounds (#190).
pub(crate) fn block_state_delta_is_complete(block: &algo_types::Block) -> bool {
    use algo_types::TxnType;
    block.payset.iter().all(|stx| {
        matches!(
            stx.txn.txn_type,
            TxnType::Pay
                | TxnType::Keyreg
                | TxnType::Acfg
                | TxnType::Axfer
                | TxnType::Afrz
                | TxnType::Appl
        )
    })
}

/// Whether `block` contains any `appl` transaction (issue #574).
///
/// Box create/put/replace/resize/splice/delete only ever happen inside AVM
/// execution (`avm_context.rs`'s box-mutation call sites), and
/// go-algorand's own `ApplyData`/`EvalDelta` carries no box-content field
/// at all (`../go-algorand/data/transactions/teal.go`,
/// `data/transactions/transaction.go`) — box mutations are ledger-level
/// `KvMods`, entirely outside `ApplyData`. A block replayed purely from
/// recorded `EvalDelta` (`ApplyMode::Replay`) therefore can never observe a
/// box mutation, by construction. go-algorand itself has no
/// "replay-from-recorded-delta" fast path for normal block application —
/// `ledger/eval/eval.go`'s `Eval()` (used for every synced block, not just
/// proposal validation) always calls `eval.TransactionGroup()`, which runs
/// the AVM for real. `apply_block_caching_delta` uses this predicate to
/// route any block containing an `appl` call through `ApplyMode::Execute`
/// instead of the cheaper `Replay` path, so box storage stays correct for
/// normally-synced nodes too. Blocks with no `appl` transactions (even
/// `Acfg`/`Axfer`/`Afrz`/`Stpf`/`Hb`, none of which can touch box storage)
/// keep using the cheap Replay path.
fn block_has_app_call(block: &algo_types::Block) -> bool {
    crate::apply::block_has_app_call(block)
}

impl SqliteLedger {
    /// Open or create a SQLite ledger database pair.
    ///
    /// `path` may be either a bare prefix (e.g. `/foo/ledger`) or a legacy
    /// single-file path with a `.sqlite` / `.tracker.sqlite` / `.block.sqlite`
    /// suffix; the suffix is stripped to recover the prefix. The tracker
    /// database opens at `<prefix>.tracker.sqlite` and the block database is
    /// attached as the `blockdb` schema from `<prefix>.block.sqlite`,
    /// matching go-algorand's layout (`../go-algorand/ledger/ledger.go:327,336`).
    pub fn open(path: &Path) -> Result<Self, AlgoError> {
        let prefix = derive_ledger_prefix(path);
        Self::open_with_prefix(&prefix)
    }

    /// Open a ledger database pair using an explicit prefix (no suffix
    /// stripping). The tracker and block files are derived as
    /// `<prefix>.tracker.sqlite` and `<prefix>.block.sqlite`.
    pub fn open_with_prefix(prefix: &Path) -> Result<Self, AlgoError> {
        let tracker = tracker_path_for_prefix(prefix);
        let block = block_path_for_prefix(prefix);
        Self::open_split(&tracker, &block, Some(prefix.to_path_buf()))
    }

    /// Open a tracker + block database pair from fully explicit paths.
    ///
    /// `prefix` is the canonical prefix recorded on the resulting ledger
    /// instance; pass `None` only for ephemeral databases that should not be
    /// re-openable via `open_read_snapshot`.
    pub fn open_split(
        tracker_path: &Path,
        block_path: &Path,
        prefix: Option<std::path::PathBuf>,
    ) -> Result<Self, AlgoError> {
        let conn = Connection::open(tracker_path).map_err(|e| AlgoError::Ledger {
            message: format!(
                "sqlite open error opening tracker db {}: {e}",
                tracker_path.display()
            ),
        })?;
        // ATTACH the block file as the `blockdb` schema. Mirrors go-algorand's
        // two-file layout while keeping all SQL routed through a single
        // connection. The block file is parameter-bound to avoid quoting
        // issues with paths that contain a quote character.
        //
        // Cross-file commit semantics: SQLite commits a transaction that
        // touches both schemas file by file in attach order (tracker `main`
        // first, then `blockdb`), and in WAL mode that is NOT atomic across
        // files, so a block row written inside the tracker's transaction
        // became durable AFTER the tracker commit and a kill between the two
        // left the tracker a round ahead of the archive (#2209). go never has
        // that state: it commits the block to blockdb first and the trackers
        // lag behind it (`ledger.go` AddValidatedBlock: `blockQ.putBlock`,
        // then `trackers.newBlock`). DIVERGENCE DIV-009: inside a block span
        // `put_block` / `put_block_cert` only buffer, and `commit_block`
        // commits the buffered rows to the block file on a second connection
        // BEFORE it commits the tracker transaction (`flush_pending_archive`),
        // so a crash leaves the archive at most one block AHEAD of the
        // tracker (`CrossFileState::Consistent`); the follower commits that
        // block again (`put_block` is an upsert). The caller MUST NOT assume
        // that "tracker says round N" implies "blockdb contains round N's row"
        // for ledgers written by older builds.
        conn.execute_cached(
            "ATTACH DATABASE ?1 AS blockdb",
            params![block_path.to_string_lossy().as_ref()],
        )
        .map_err(|e| AlgoError::Ledger {
            message: format!(
                "sqlite attach error opening block db {}: {e}",
                block_path.display()
            ),
        })?;
        // The legacy online-history backfill is NOT run here: it writes, and
        // a tool or orchestrator reopening a database the node holds must
        // not fail with `database is locked` (issue #1819). The node calls
        // [`Self::upgrade_legacy_online_history`] at startup and
        // `begin_block` runs it before the first block otherwise.
        let mut ledger = Self::init(conn, prefix)?;
        // DIVERGENCE DIV-009: the archive writer must open the file that is
        // attached as `blockdb`, which need not live next to the tracker (the
        // block DB directory is configurable).
        ledger.block_path = Some(attached_file(&ledger.conn, "blockdb")?);
        ledger.read_pool = Some(std::sync::Arc::new(crate::read_pool::LedgerReadPool::new(
            tracker_path.to_path_buf(),
            block_path.to_path_buf(),
            std::sync::Arc::clone(&ledger.archive_inflight),
        )));
        Ok(ledger)
    }

    /// Lock-free committed-state reader over this ledger's files (issue
    /// #1764), or `None` for an in-memory ledger. The `Arc` can be used
    /// without holding the ledger mutex.
    pub fn read_pool(&self) -> Option<std::sync::Arc<crate::read_pool::LedgerReadPool>> {
        self.read_pool.clone()
    }

    /// Upgrade path for a database synced before the `onlineaccounts` history
    /// was maintained at every commit (only catchpoint import populated it):
    /// an account that went online since then is `Online` in `accountbase` but
    /// has no history row, so it would read as stake 0 at the balance round.
    ///
    /// Runs once: the `acctrounds` row `onlinebackfill` is the marker that the
    /// database has been checked. Every currently-online account with NO
    /// history row gets one, in a single transaction together with the marker,
    /// dated at the earliest balance round upcoming blocks can look up
    /// (`tip + 1 - lookback`) -- the best available stake for
    /// `voter_params_get`. The true online-since round is unknowable, so those
    /// rows are SYNTHETIC: the marker value is the tip they were made at, and
    /// while a balance round is below it ([`LedgerStore::absence_history_uncertain`])
    /// the stake-based absence test is undecidable (the proposer lists nobody
    /// by lag, the validator skips the test), because a quiet account that
    /// really joined recently would otherwise be listed absent while go sees
    /// stake 0. From balance round `tip` on, rows are real and the checks decide
    /// normally. Marker value 0 means nothing was synthesized (a fresh or
    /// catchpoint-imported database).
    pub fn upgrade_legacy_online_history(&self) -> Result<(), AlgoError> {
        if self
            .online_history_checked
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Ok(());
        }
        self.backfill_legacy_online_history()?;
        self.online_history_checked
            .store(true, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    fn backfill_legacy_online_history(&self) -> Result<(), AlgoError> {
        let done: Option<i64> = self
            .conn
            .query_row_cached(
                "SELECT rnd FROM acctrounds WHERE id = 'onlinebackfill'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| AlgoError::Ledger {
                message: format!("read onlinebackfill marker error: {e}"),
            })?;
        if done.is_some() {
            return Ok(());
        }
        let tip = self.current_round.0;
        let max_bal_lookback = algo_types::consensus::consensus_params_for_version(&self.protocol)
            .map(|p| p.max_bal_lookback)
            .unwrap_or(crate::catchpoint::writer::DEFAULT_MAX_BAL_LOOKBACK);
        let row_round = (tip + 1).saturating_sub(max_bal_lookback);
        let mut missing: Vec<(Address, AccountData)> = Vec::new();
        if tip > 0 {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT a.address, a.data FROM accountbase a \
                     WHERE a.normalizedonlinebalance > 0 \
                     AND NOT EXISTS (SELECT 1 FROM onlineaccounts o WHERE o.address = a.address)",
                )
                .map_err(|e| AlgoError::Ledger {
                    message: format!("prepare legacy online-history scan error: {e}"),
                })?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                })
                .map_err(|e| AlgoError::Ledger {
                    message: format!("query legacy online-history scan error: {e}"),
                })?;
            for row in rows {
                let (addr_bytes, data) = row.map_err(|e| AlgoError::Ledger {
                    message: format!("read legacy online-history row error: {e}"),
                })?;
                let addr: [u8; 32] =
                    addr_bytes
                        .try_into()
                        .map_err(|v: Vec<u8>| AlgoError::Ledger {
                            message: format!(
                                "legacy online-history scan: bad address length {}",
                                v.len()
                            ),
                        })?;
                missing.push((Address(addr), decode_account_data(&data)?));
            }
        }
        let tx = self
            .conn
            .unchecked_transaction()
            .map_err(|e| AlgoError::Ledger {
                message: format!("begin legacy online-history backfill error: {e}"),
            })?;
        for (addr, acct) in &missing {
            self.insert_online_account_row(addr, row_round, acct)?;
        }
        let history_since = if missing.is_empty() { 0 } else { tip };
        self.conn
            .execute_cached(
                "INSERT OR REPLACE INTO acctrounds (id, rnd) VALUES ('onlinebackfill', ?1)",
                params![history_since as i64],
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("write onlinebackfill marker error: {e}"),
            })?;
        tx.commit().map_err(|e| AlgoError::Ledger {
            message: format!("commit legacy online-history backfill error: {e}"),
        })?;
        if !missing.is_empty() {
            tracing::warn!(
                accounts = missing.len(),
                tip,
                row_round,
                "online-account history predates this database: synthesized one row per online \
                 account; stake-based absence is undecidable until balance round {tip}"
            );
        }
        Ok(())
    }

    /// Open an in-memory database pair (for testing). Both the tracker and
    /// the attached `blockdb` schema are in-memory; no physical files are
    /// created and `open_read_snapshot` is unavailable.
    ///
    /// This deliberately keeps a single connection (with `ATTACH DATABASE
    /// ':memory:' AS blockdb`) — there is no separate on-disk file pair to
    /// reopen, so the production two-file behavior does not apply to
    /// in-memory tests.
    pub fn open_in_memory() -> Result<Self, AlgoError> {
        let conn = Connection::open_in_memory().map_err(|e| AlgoError::Ledger {
            message: format!("sqlite open error: {e}"),
        })?;
        // A fresh anonymous in-memory database is created per ATTACH call,
        // so the attached blockdb is fully isolated from the main schema.
        conn.execute_batch("ATTACH DATABASE ':memory:' AS blockdb;")
            .map_err(|e| AlgoError::Ledger {
                message: format!("sqlite attach in-memory blockdb error: {e}"),
            })?;
        Self::init(conn, None)
    }

    fn init(conn: Connection, db_prefix: Option<std::path::PathBuf>) -> Result<Self, AlgoError> {
        // Issue #1757: room for every distinct hot statement (see `CachedConn`).
        conn.set_prepared_statement_cache_capacity(256);
        // Enable WAL mode for better concurrent read performance. ATTACH-ed
        // databases inherit their own journal mode, so we explicitly switch
        // both schemas to WAL. (`PRAGMA blockdb.journal_mode=WAL` is a no-op
        // for the in-memory case.)
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA blockdb.journal_mode=WAL;")
            .map_err(|e| AlgoError::Ledger {
                message: format!("pragma error: {e}"),
            })?;
        // DIVERGENCE DIV-012: statement and sub-journals (SAVEPOINTs, the
        // per-group rollback points) and temporary b-trees stay in memory
        // instead of spilling to deleted temp files (issue #2316).
        conn.execute_batch("PRAGMA temp_store=MEMORY;")
            .map_err(|e| AlgoError::Ledger {
                message: format!("temp_store pragma error: {e}"),
            })?;
        // Explicitly set the synchronous mode to go's `LedgerSynchronousMode`
        // default (`FULL` = 2) rather than relying on SQLite's own
        // compile-time default happening to match. `config.Local`'s
        // real default is 2 (`../go-algorand/config/local_defaults.go:106`);
        // callers with a loaded config apply a different value via
        // `set_synchronous_mode` after `open`/`open_with_prefix` (issue
        // #749).
        conn.execute_batch(&format!(
            "PRAGMA synchronous={DEFAULT_LEDGER_SYNCHRONOUS_MODE};
             PRAGMA blockdb.synchronous={DEFAULT_LEDGER_SYNCHRONOUS_MODE};"
        ))
        .map_err(|e| AlgoError::Ledger {
            message: format!("synchronous pragma error: {e}"),
        })?;
        // Issue #1678: time the WAL checkpoints SQLite runs on the committing
        // thread (same PASSIVE auto-checkpoint, now observable).
        let wal_autocheckpoint = std::sync::Arc::new(std::sync::atomic::AtomicI32::new(
            crate::follow_timing::DEFAULT_AUTOCHECKPOINT_FRAMES,
        ));
        crate::follow_timing::install_wal_checkpoint_hook(&conn, &wal_autocheckpoint);
        // Issue #2206: cut the tracker WAL file back after a long pin.
        apply_tracker_wal_size_limit(&conn, DEFAULT_TRACKER_WAL_SIZE_LIMIT)?;
        // Issue #2205: and the block archive file attached as `blockdb`.
        apply_block_wal_size_limit(&conn, "blockdb", DEFAULT_BLOCK_WAL_SIZE_LIMIT)?;

        // G12 (TASK-109): refuse pre-v3 tracker DBs cleanly before
        // schema creation. Go's `performResourceTableMigration`
        // (`../go-algorand/ledger/store/trackerdb/sqlitedriver/schema.go:399-534`)
        // splits the legacy single-`accountdata`-blob layout into the
        // modern `accountbase` + `resources` shape. Rust hasn't ported
        // that migration yet; opening such a DB would silently create
        // an empty `resources` table via `CREATE IF NOT EXISTS` and
        // leave the asset/app data stranded in `accountdata`. Detect
        // and refuse before the schema runs so the silent-corruption
        // path is closed.
        refuse_pre_v3_tracker_db(&conn)?;

        // Create tables if they don't exist. The block schema is run against
        // the `blockdb` schema; the tracker schema is the default `main`.
        conn.execute_batch(SCHEMA_TRACKER_SQL)
            .map_err(|e| AlgoError::Ledger {
                message: format!("schema creation error (tracker): {e}"),
            })?;
        conn.execute_batch(SCHEMA_BLOCK_SQL)
            .map_err(|e| AlgoError::Ledger {
                message: format!("schema creation error (block): {e}"),
            })?;
        // DIVERGENCE DIV-011: block archive rows a bulk apply staged in the
        // tracker and had not yet moved to the block file when the process
        // stopped: move them now, before anything below reads the archive.
        conn.execute_batch(STAGED_ARCHIVE_DDL)
            .map_err(|e| AlgoError::Ledger {
                message: format!("schema creation error (staged archive): {e}"),
            })?;
        recover_staged_archive(&conn).map_err(|e| AlgoError::Ledger {
            message: format!("recover staged block archive rows: {e}"),
        })?;

        // Upgrade pre-G5 Rust DBs whose `resources.ctype` is nullable to
        // Go's post-migration shape (NOT NULL DEFAULT -1). See DOC-24 §G5
        // and `../go-algorand/ledger/store/trackerdb/sqlitedriver/schema.go:970`.
        migrate_resources_ctype_not_null(&conn)?;

        // G13: normalize NULL kvstore values to empty blobs (one-shot).
        // Mirrors Go's `performKVStoreNullBlobConversion`
        // (`../go-algorand/ledger/store/trackerdb/sqlitedriver/schema.go:358-362`).
        // Without it, a Rust reader on a Go-written DB would see NULL where
        // Go intends an empty box value, and a `Vec<u8>` column read would
        // error instead of returning the empty value.
        //
        // We write `x''` (empty BLOB literal) rather than Go's `''` (empty
        // TEXT literal) because rusqlite's column-type checks treat them
        // differently: a TEXT-typed empty value reads back as
        // `InvalidColumnType` under `row.get::<_, Vec<u8>>`, while a BLOB
        // empty reads cleanly as `Vec::new()`. Semantically identical to
        // Go (both are "not NULL, length zero").
        //
        // Performance: `kvstore.value` is not indexed, so a NULL-check
        // would scan the entire box store on every open. Persist a marker
        // in `catchpointstate` (Go's own k-v table — Go ignores unknown
        // keys) and skip the UPDATE once the migration has run.
        normalize_kvstore_nulls(&conn).map_err(|e| AlgoError::Ledger {
            message: format!("kvstore NULL normalization error: {e}"),
        })?;

        // Issue #1707: one-shot repair of stripped-form txtail txids.
        repair_txtail_restored_txids(&conn).map_err(|e| AlgoError::Ledger {
            message: format!("txtail restored-txid repair error: {e}"),
        })?;

        // G6 part 2 (TASK-106): rename any legacy Rust-only
        // `catchpointstate` keys to their Go-canonical equivalents.
        // Currently a no-op — Rust has only ever written Go-canonical
        // keys — but the call point is wired in so a future rename
        // lands here without churn at the init site. See
        // `crate::catchpoint::state_keys` for the canonical list.
        crate::catchpoint::state_keys::migrate_legacy_keys(&conn).map_err(|e| {
            AlgoError::Ledger {
                message: format!("catchpointstate key migration error: {e}"),
            }
        })?;

        // G6 part 3 (TASK-107): retire the legacy Rust-only
        // `algod_rust_meta` table.
        //
        // 1. Migration: an upgrade from a pre-G6-part-3 binary leaves
        //    the round cached in `algod_rust_meta.current_round` but
        //    NOT in `acctrounds.acctbase` (Rust's apply path didn't
        //    mirror it back). Copy the value across before dropping
        //    so derivation has a tracker round to read on next open.
        // 2. Sync-state migration: the four `sync_*` keys move to
        //    `catchpointstate` with `algod_rust_sync_*` namespaced ids
        //    (precedent: TASK-110's kvstore-null marker; Go ignores
        //    unknown keys, so the rows are safe to leave behind when
        //    a Go binary reopens the DB).
        // 3. Drop the table.
        migrate_off_algod_rust_meta(&conn).map_err(|e| AlgoError::Ledger {
            message: format!("algod_rust_meta retirement error: {e}"),
        })?;

        // Trie persistence (PLAN-35 G2 / PLAN-36 G4 / DOC-24):
        //
        // The runtime trie is persisted exclusively as Go-compatible
        // pages in `accounthashes` (see `crate::merkle_committer`).
        // PLAN-35 G2 (TASK-136) ported the page-shaped format and
        // PLAN-36 G4 (TASK-118) dropped the Rust-only single-blob
        // `merkle_trie` table from the schema. Older Rust DBs that
        // were initialized before G4 may still carry an orphan
        // `merkle_trie` row; the runtime ignores it and a fresh
        // tracker DB contains no such table. Existing-DB migration
        // (DROP / recovery from the legacy blob) is intentionally
        // out of scope for Phase B writer parity — recovery is via
        // catchpoint re-sync, which lands the new format.

        // Load cached chain-level state. Sole source: derive from
        // `acctrounds.acctbase` (Go's tracker round) + that round's
        // `BlockHeader` in `blockdb.blocks`. G6 part 3 removed the
        // legacy `algod_rust_meta` fallback; a fresh DB with neither
        // source populated lands on zero-defaults, which the genesis
        // / catchpoint init paths overwrite before the runtime is
        // exposed to consumers.
        let (
            current_round,
            rewards_level,
            rewards_rate,
            rewards_residue,
            rewards_recalculation_round,
            fee_sink,
            rewards_pool,
            genesis_id,
            genesis_hash,
            protocol,
            txn_counter,
        ) = match derive_chain_meta_from_latest_block(&conn)? {
            Some(m) => (
                m.current_round,
                m.rewards_level,
                m.rewards_rate,
                m.rewards_residue,
                m.rewards_recalculation_round,
                m.fee_sink,
                m.rewards_pool,
                m.genesis_id,
                m.genesis_hash,
                m.protocol,
                m.txn_counter,
            ),
            None => {
                // `derive_chain_meta_from_latest_block` also returns `None`
                // for a DB whose tracker (`acctrounds.acctbase`) is already
                // at a committed, non-zero round but whose matching block
                // header row is entirely missing in `blockdb.blocks` -- not
                // just for a genuinely fresh/uninitialized DB (no
                // `acctrounds` row at all, which legitimately zero-defaults
                // before genesis/catchpoint init populates it).
                //
                // `migrate_off_algod_rust_meta`'s own "Step 3" comment
                // already identifies this exact hazard for the one-time
                // legacy-table retirement: silently zero-defaulting here
                // would make every consumer of this `SqliteLedger` instance
                // (this connection's own `current_round`, and therefore
                // every reader such as `CatchupService`/agreement) believe
                // the ledger is back at round 1, while any OTHER reader of
                // the same on-disk files that queries `acctrounds`/blockdb
                // directly (or a `SqliteLedger` instance that never lost
                // its own in-memory cache) still correctly reports the real
                // committed round -- exactly the split-brain symptom behind
                // issue #1633 (a live catchpoint-catchup reopen landing the
                // participate ledger's `current_round` back at ~1 while the
                // REST-reported round stays correct, so the catchup service
                // spins forever re-fetching low rounds nothing can ever
                // supply instead of erroring loudly). Fail the open instead
                // of guessing.
                //
                // Deliberately scoped to "no header row at all", not "header
                // present but undecodable": a handful of existing tests
                // seed a placeholder (non-msgpack) header byte string on
                // purpose to exercise unrelated round-tracking paths without
                // needing a full `BlockHeader` fixture, and that decode
                // failure already warns loudly (`derive_chain_meta_from_latest_block`'s
                // "failed to decode BlockHeader" branch) without this guard's
                // help. The dangerous, silent case issue #1633 hit is a
                // genuinely absent row, not a malformed one.
                let acctrounds_rnd: Option<i64> = conn
                    .query_row_cached(
                        "SELECT rnd FROM acctrounds WHERE id = 'acctbase'",
                        [],
                        |row| row.get(0),
                    )
                    .optional()
                    .map_err(|e| AlgoError::Ledger {
                        message: format!("open: acctrounds recheck: {e}"),
                    })?;
                if let Some(rnd) = acctrounds_rnd.filter(|rnd| *rnd > 0) {
                    let header_row_exists: bool = conn
                        .query_row_cached(
                            "SELECT EXISTS(SELECT 1 FROM blockdb.blocks WHERE rnd = ?1)",
                            params![rnd],
                            |row| row.get(0),
                        )
                        .map_err(|e| AlgoError::Ledger {
                            message: format!("open: blockdb row recheck: {e}"),
                        })?;
                    if !header_row_exists {
                        return Err(AlgoError::Ledger {
                            message: format!(
                                "ledger inconsistency: acctrounds.acctbase reports round {rnd} \
                                 already committed, but blockdb.blocks has no row for it at \
                                 all. Opening this ledger would silently reset the runtime's \
                                 current round to 0 instead of {rnd}. Recover by re-syncing \
                                 this ledger from a catchpoint rather than trusting a \
                                 zero-defaulted round."
                            ),
                        });
                    }
                }
                (
                    Round(0),
                    0,
                    0,
                    0,
                    0,
                    Address::ZERO,
                    Address::ZERO,
                    String::new(),
                    [0u8; 32],
                    String::new(),
                    0,
                )
            }
        };

        let db_prefix_is_none = db_prefix.is_none();
        let mut ledger = Self {
            conn,
            db_prefix,
            read_pool: None,
            lease_table: LeaseTable::new(),
            txtail_dups: std::sync::Mutex::new(crate::txtail_cache::TxTailDupCache::new()),
            span_txids: std::sync::Mutex::new(SpanTxids::default()),
            #[cfg(any(test, feature = "test-hooks"))]
            span_rows_decoded: std::sync::atomic::AtomicU64::new(0),
            #[cfg(any(test, feature = "test-hooks"))]
            span_row_reads: std::sync::atomic::AtomicU64::new(0),
            #[cfg(any(test, feature = "test-hooks"))]
            confirmed_txid_loads: std::sync::atomic::AtomicU64::new(0),
            lease_snapshot: None,
            chain_snapshot: None,
            pending_abort: false,
            pending_archive: PendingArchive::default(),
            archive_writer: None,
            archive_writer_sync: DEFAULT_LEDGER_SYNCHRONOUS_MODE,
            block_wal_limit: DEFAULT_BLOCK_WAL_SIZE_LIMIT,
            synchronous_mode: std::sync::atomic::AtomicI64::new(DEFAULT_LEDGER_SYNCHRONOUS_MODE),
            bulk_apply: std::sync::atomic::AtomicBool::new(false),
            wal_autocheckpoint,
            staged_archive: PendingArchive::default(),
            staged_max_seq: 0,
            span_staged_seq: None,
            tracker_sync_applied: std::sync::atomic::AtomicI64::new(
                DEFAULT_LEDGER_SYNCHRONOUS_MODE,
            ),
            archive_inflight: std::sync::Arc::new(crate::read_pool::ArchiveInflight::default()),
            block_path: None,
            archive_created: Vec::new(),
            orphan_rounds: Vec::new(),
            #[cfg(any(test, feature = "test-hooks"))]
            fail_tracker_commit: 0,
            #[cfg(any(test, feature = "test-hooks"))]
            fail_orphan_delete: 0,
            #[cfg(any(test, feature = "test-hooks"))]
            fail_staged_drain: 0,
            #[cfg(any(test, feature = "test-hooks"))]
            failpoint_cfg: None,
            #[cfg(test)]
            fail_rollback_count: 0,
            current_round,
            earliest_round: Round(0),
            undo: crate::undo_journal::UndoJournal::default(),
            undo_capture: None,
            rewards_level,
            rewards_rate,
            rewards_residue,
            rewards_recalculation_round,
            fee_sink,
            rewards_pool,
            genesis_id,
            genesis_hash,
            protocol,
            txn_counter,
            savepoint_counter: AtomicU64::new(0),
            in_block: false,
            read_cache: Default::default(),
            trie: None,
            pre_mutations: Vec::new(),
            trie_cache_target: None,
            lru_cache_disabled: false,
            max_acct_lookback: DEFAULT_MAX_ACCT_LOOKBACK,
            delta_cache: crate::delta_cache::DeltaCache::with_default_window(),
            group_delta_tracer: None,
            devmode_chain: false,
            // An ephemeral (prefix-less) database has no legacy shape.
            online_history_checked: std::sync::atomic::AtomicBool::new(db_prefix_is_none),
            pending_totals_delta: AccountTotalsDelta::default(),
            pending_online_touched: std::collections::HashSet::new(),
            pending_emptied: std::collections::HashSet::new(),
            knock_index: std::cell::RefCell::new(None),
            knock_dirty: std::collections::HashSet::new(),
            knock_fallback_divisor: crate::knock_index::DEFAULT_FALLBACK_DIVISOR,
            rewards_cache: RewardsLevelCache::default(),
            catchpoint_auto: None,
            catchpoint_worker: None,
            update_round_stamp: 0,
            reenable_catchpoints_round: 0,
            acctupdates_stats: None,
            acctupdates_stats_gate: crate::acctupdates_stats::AccountUpdatesStatsGate::default(),
            retention: crate::store_trait::RetentionConfig::default(),
            last_commit_wall_time: None,
        };
        ledger.rebuild_lease_table_from_txtail();
        Ok(ledger)
    }

    /// Rebuild the in-memory lease table from the persisted txtail rows of
    /// the last `MaxTxnLife` rounds, as go's `txTail.loadFromDisk`
    /// (`ledger/txtail.go`) rebuilds its recent leases on every start.
    ///
    /// The table is never persisted. Without this, a restarted node, or one
    /// reopened after a catchpoint import (`reload_ledger`), would accept a
    /// transaction reusing a lease that is still in force, in block apply
    /// and in simulate alike (issue #2125). A missing row adds no leases;
    /// an unreadable or undecodable one is logged and skipped.
    fn rebuild_lease_table_from_txtail(&mut self) {
        let latest = self.current_round.0;
        let max_txn_life = algo_types::consensus::consensus_params_for_version(&self.protocol)
            .map_or(crate::txtail_cache::LOOKBACK_ROUNDS, |p| p.max_txn_life);
        // One pass over the rows fills both the lease table and the txid
        // cache, so the first duplicate check does not decode them again.
        let mut table = LeaseTable::new();
        let mut cache = crate::txtail_cache::TxTailDupCache::new();
        cache.sync_window_with(
            latest,
            max_txn_life,
            || None,
            |round| match self.get_txtail(round) {
                Ok(bytes) => bytes,
                Err(e) => {
                    tracing::warn!(round, "lease rebuild: txtail read failed: {e}");
                    None
                }
            },
            |_, tail| table.record_txtail_round(tail, latest),
        );
        self.lease_table = table;
        *self
            .txtail_dups
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = cache;
    }

    /// The members of `txids` committed in the last `max_txn_life` rounds,
    /// from the shared txid cache.
    ///
    /// Out of a block the cache is synced to `current_round`. Inside a
    /// `begin_block` span (the dev-mode commit, a validating apply, a span
    /// applying several rounds) the cache is synced only up to the round
    /// committed when the span began, and never moved backwards (that would
    /// force a full rebuild); a span starting behind the cache (a rewound
    /// ledger) is answered from a throwaway cache of the span start's window
    /// instead. The rounds the span applied since then are read from their
    /// rows (a span is short), so their txids are found too: decoded once per
    /// span into a per-span set ([`Self::sync_span_txids`], issue #2134) that
    /// begin, commit, abort and a replaced span row reset; the round being
    /// applied has no row yet and is `checkDup`'s in-block half.
    fn txtail_found(
        &self,
        txids: &[algo_types::Digest],
        max_txn_life: u64,
    ) -> std::collections::HashSet<algo_types::Digest> {
        let (cache, committed) = self.synced_txtail_cache(max_txn_life);
        let mut found = cache.confirmed(txids, max_txn_life);
        drop(cache);
        if self.in_block && committed < self.current_round.0 {
            // The span's own txids, decoded once per span (issue #2134): each
            // lookup is a membership test per queried id.
            let mut span = self
                .span_txids
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.sync_span_txids(&mut span, committed);
            found.extend(txids.iter().filter(|id| span.ids.contains(id)).copied());
        }
        found
    }

    /// Bring `span` up to the rounds `committed + 1 ..= current_round`: a row
    /// is decoded once, except that a round whose row is absent (a failed
    /// `put_txtail` is only logged by the apply) is skipped like the old scan
    /// skipped it, without hiding the later rounds, and is read again by every
    /// sync until its row exists.
    fn sync_span_txids(&self, span: &mut SpanTxids, committed: u64) {
        if span.committed != Some(committed) || span.synced_to > self.current_round.0 {
            *span = SpanTxids {
                committed: Some(committed),
                synced_to: committed,
                missing: Vec::new(),
                retried_at: self.current_round.0,
                retry_requested: false,
                ids: std::collections::HashSet::new(),
            };
        }
        let mut still_missing = Vec::new();
        let due = span.retry_requested || self.current_round.0 > span.retried_at;
        let missing = std::mem::take(&mut span.missing);
        let (retry, parked) = if due {
            (missing, Vec::new())
        } else {
            (Vec::new(), missing)
        };
        span.retried_at = self.current_round.0;
        span.retry_requested = false;
        still_missing.extend(parked);
        let fresh = span.synced_to + 1..=self.current_round.0;
        for round in retry.into_iter().chain(fresh) {
            #[cfg(any(test, feature = "test-hooks"))]
            self.span_row_reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let Some(bytes) = self.get_txtail(round).ok().flatten() else {
                still_missing.push(round);
                continue;
            };
            #[cfg(any(test, feature = "test-hooks"))]
            self.span_rows_decoded
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            match rmp_serde::from_slice::<algo_types::TxTailRound>(&bytes) {
                Ok(tail) => span.ids.extend(tail.txn_ids.iter().filter_map(|id| {
                    <[u8; 32]>::try_from(id.as_ref())
                        .ok()
                        .map(algo_types::Digest)
                })),
                Err(e) => tracing::warn!(round, "span txtail row is undecodable, skipped: {e}"),
            }
        }
        span.synced_to = span.synced_to.max(self.current_round.0);
        span.missing = still_missing;
    }

    /// A span row is being written (`put_txtail` is `INSERT OR REPLACE`): one
    /// already decoded makes the span's decoded txids stale, so they are
    /// dropped and the next lookup reads the rows again; a missing one is
    /// flagged for the next sync's retry; a round beyond the synced range has
    /// not been read yet.
    fn invalidate_span_txids_for(&mut self, round: u64) {
        let span = self
            .span_txids
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(committed) = span.committed else {
            return;
        };
        if round <= committed || round > span.synced_to {
            return;
        }
        if span.missing.contains(&round) {
            span.retry_requested = true;
        } else {
            *span = SpanTxids::default();
        }
    }

    /// Test hook (issue #2134): in-span txtail rows decoded so far.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn span_rows_decoded(&self) -> u64 {
        self.span_rows_decoded
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Test hook (issue #2134): in-span txtail row reads so far.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn span_row_reads(&self) -> u64 {
        self.span_row_reads
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Test hook (issue #2134): confirmed-txid loads (`txtail_confirmed_txids`)
    /// so far.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn confirmed_txid_loads(&self) -> u64 {
        self.confirmed_txid_loads
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    fn reset_span_txids(&self) {
        *self
            .span_txids
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = SpanTxids::default();
    }

    /// The shared txid cache synced as [`Self::txtail_found`] describes, and
    /// the round it is synced to (the committed round).
    fn synced_txtail_cache(&self, max_txn_life: u64) -> (TxtailView<'_>, u64) {
        let fetch = |r| self.get_txtail(r).ok().flatten();
        let committed = if self.in_block {
            self.chain_snapshot
                .as_ref()
                .map_or(self.current_round, |c| c.current_round)
        } else {
            self.current_round
        };
        // Absent rows below the earliest txtail row (e.g. before a
        // catchpoint) can never land: the cache stops retrying them.
        let earliest = || {
            self.conn
                .query_row("SELECT MIN(rnd) FROM txtail", [], |row| {
                    row.get::<_, Option<i64>>(0)
                })
                .ok()
                .flatten()
                .and_then(|r| u64::try_from(r).ok())
        };
        // The cache only holds data re-derivable from the rows: a panic in
        // another holder cannot leave it wrong, so poisoning is ignored.
        let mut cache = self
            .txtail_dups
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.in_block || cache.loaded_hi() <= committed.0 {
            cache.sync_window_with(committed.0, max_txn_life, earliest, fetch, |_, _| {});
            return (TxtailView::Shared(cache), committed.0);
        }
        // In a span whose start is behind the shared cache (the ledger was
        // rewound below rounds the cache already loaded): those rounds are
        // not part of this chain, and moving the shared cache backwards
        // would force its full rebuild. Answer from a throwaway cache of
        // exactly the span start's window instead.
        drop(cache);
        let mut own = crate::txtail_cache::TxTailDupCache::new();
        own.sync_window_with(committed.0, max_txn_life, earliest, fetch, |_, _| {});
        (TxtailView::Own(own), committed.0)
    }

    /// Return a reference to the in-memory lease table.
    ///
    /// Used by the block evaluator to snapshot the current lease state
    /// while holding the ledger lock.
    pub fn lease_table(&self) -> &LeaseTable {
        &self.lease_table
    }

    /// Open a read-only snapshot connection to the same database files.
    ///
    /// The returned [`ReadSnapshot`] holds a separate SQLite connection with
    /// a deferred read transaction, which in WAL mode provides a
    /// point-in-time consistent view of the tracker database. This allows the
    /// block evaluator to read account data without re-acquiring the main
    /// ledger mutex, eliminating the risk of seeing data from a different
    /// round if the ledger advances concurrently (e.g., from catchup).
    ///
    /// Only the tracker file is opened here — `ReadSnapshot` exists solely
    /// for account lookups, which never touch the block archive.
    ///
    /// Returns `None` for in-memory databases (which cannot share state
    /// across connections).
    ///
    /// **Contract: call outside `begin_block`..`commit_block`.** Issue #2166:
    /// before opening the snapshot, the *tracker* WAL is checkpointed
    /// (PASSIVE). The pool follower replaces its snapshot after every block
    /// -- drop the old one, open the next -- so a snapshot is alive across
    /// every commit and the writer never sees a moment with no WAL reader.
    /// SQLite can only restart (reuse) the WAL from its start when every
    /// frame is backfilled and no reader holds a WAL read mark, so the WAL
    /// then grew with every block (~80 KB each). Backfilling here, in the
    /// gap between the old snapshot's drop and the new one's first read,
    /// makes the new snapshot read straight from the database file (read
    /// mark 0), which does not stop the next commit from restarting the WAL.
    /// Inside a block span the checkpoint is skipped (counted in
    /// `algod_rust_follow_block_snapshot_wal_checkpoint_skipped_in_block_total`).
    ///
    /// Best effort: any other long-lived reader of the tracker file (the lazy
    /// trie loader, a catchpoint export snapshot, an external tool) still
    /// pins the WAL and the checkpoint then reports busy/partial (counted in
    /// `..._snapshot_wal_checkpoint_partial_total`). The checkpoint only
    /// touches the tracker file; the block archive is not checkpointed.
    pub fn open_read_snapshot(&self) -> Option<ReadSnapshot> {
        let prefix = self.db_prefix.as_ref()?;
        if self.in_block {
            crate::follow_timing::follow_timing()
                .snapshot_checkpoint_skipped_in_block
                .inc();
            tracing::debug!("read snapshot opened inside a block span: WAL checkpoint skipped");
        } else {
            self.checkpoint_tracker_wal_for_snapshot();
        }
        let tracker_path = tracker_path_for_prefix(prefix);
        let conn = match Connection::open_with_flags(
            &tracker_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("failed to open read snapshot: {}", e);
                return None;
            }
        };
        // Begin a deferred read transaction. In WAL mode this pins the
        // reader to the current database state, so subsequent reads see a
        // consistent snapshot even if the writer commits new data.
        if let Err(e) = conn.execute_batch("BEGIN DEFERRED") {
            tracing::warn!("failed to open read snapshot: {}", e);
            return None;
        }
        Some(ReadSnapshot { conn })
    }

    /// DIVERGENCE DIV-008: go has no long-lived read snapshot; this keeps ours
    /// from pinning the tracker WAL. `main.` limits the checkpoint to the
    /// tracker file (the attached `blockdb` is not copied or fsynced). A
    /// PASSIVE checkpoint with nothing to backfill does no I/O, so repeated
    /// opens within one block cost one cheap call.
    fn checkpoint_tracker_wal_for_snapshot(&self) {
        let timing = crate::follow_timing::follow_timing();
        let started = Instant::now();
        // The pragma reports BUSY as a row (busy, log frames, checkpointed
        // frames), not as an error.
        let row = self
            .conn
            .query_row("PRAGMA main.wal_checkpoint(PASSIVE)", [], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            });
        timing.snapshot_checkpoint.observe(started.elapsed());
        match row {
            Ok((busy, log, ckpt)) => {
                if busy != 0 || ckpt < log {
                    timing.snapshot_checkpoint_partial.inc();
                    tracing::debug!(
                        busy,
                        log,
                        ckpt,
                        "read snapshot: tracker WAL checkpoint incomplete (another reader pins it)"
                    );
                    warn_wal_checkpoint_partial(busy, log, ckpt);
                }
            }
            Err(e) => {
                timing.snapshot_checkpoint_partial.inc();
                tracing::debug!("read snapshot: pre-open WAL checkpoint failed: {e}");
            }
        }
    }

    /// Root hash of the in-memory Merkle trie, `None` when the trie is not
    /// enabled or cannot be hashed. Lets differential tests compare two
    /// ledgers' committed state (issue #1757).
    pub fn trie_root(&mut self) -> Option<[u8; 32]> {
        self.trie.as_mut()?.root_hash().ok()
    }

    /// Load the trie from the paged `accounthashes` table, or rebuild from
    /// DB contents if no paged state exists.
    ///
    /// PLAN-130 TASK-136 swap: the runtime trie is persisted as pages
    /// in `accounthashes` (the Go-compatible format), via
    /// [`crate::merkle_committer::SqliteMerkleCommitter`]. PLAN-36 G4
    /// (TASK-118) dropped the legacy Rust-only `merkle_trie`
    /// single-blob table from the schema, so the page-shaped store is
    /// now the sole on-disk trie representation.
    pub fn load_trie(&mut self) -> Result<(), AlgoError> {
        // PLAN-144 TASK-146: lazy on-demand page loading.
        //
        // For on-disk ledgers we install an owned read-only
        // [`crate::merkle_committer::OwnedSqliteCommitter`] as the
        // trie cache's `lazy_loader`. Subsequent page reads go through
        // that connection (SQLite WAL allows concurrent readers); the
        // write path still uses [`SqliteMerkleCommitter`] against
        // `self.conn` inside the block transaction.
        //
        // For in-memory ledgers (`db_prefix is None`) the lazy loader
        // can't be constructed — `Connection::open_in_memory` returns a
        // distinct DB per call. In-memory ledgers therefore skip the
        // lazy path and rebuild from `accountbase` / `resources` /
        // `kvstore`; this matches the historical behavior, since
        // in-memory DBs never survive process restart anyway.
        let load_result: Result<Option<crate::merkle_trie::MerkleTrie>, AlgoError> =
            match self.db_prefix.as_ref() {
                Some(prefix) => {
                    let tracker = tracker_path_for_prefix(prefix);
                    match crate::merkle_committer::OwnedSqliteCommitter::open_active(&tracker) {
                        Ok(owned) => crate::merkle_trie::MerkleTrie::load(Box::new(owned)),
                        Err(e) => {
                            tracing::warn!(
                                "merkle_trie: could not open owned lazy-loader for {}: {e}",
                                tracker.display()
                            );
                            Ok(None)
                        }
                    }
                }
                None => Ok(None),
            };
        let trie = match load_result {
            Ok(Some(t)) => t,
            Ok(None) => {
                tracing::debug!(
                    "merkle_trie: no accounthashes metadata page found (or in-memory ledger); rebuilding from DB"
                );
                self.rebuild_trie_from_db()?
            }
            Err(e) => {
                tracing::warn!("merkle_trie: accounthashes load failed ({e}); rebuilding from DB");
                self.rebuild_trie_from_db()?
            }
        };

        self.trie = Some(trie);
        // Re-apply the configured cache target. `load_trie` is also
        // called from `rollback_block`, so the target must stick across
        // reloads.
        self.apply_trie_cache_target();
        self.pre_mutations.clear();
        Ok(())
    }

    /// Rebuild the trie from all accounts and resources currently in the DB.
    fn rebuild_trie_from_db(&self) -> Result<crate::merkle_trie::MerkleTrie, AlgoError> {
        use crate::trie_hash::{
            account_hash_v6, extract_raw_affinity, kv_hash_v6, resource_hash_v6_with_kind,
            HashKind, ELEMENT_SIZE,
        };

        let mut trie = crate::merkle_trie::MerkleTrie::new(ELEMENT_SIZE);

        // 1. Process all accounts from accountbase.
        {
            let mut stmt = self
                .conn
                .prepare("SELECT address, data FROM accountbase")
                .map_err(|e| AlgoError::Ledger {
                    message: format!("prepare accounts for trie rebuild: {e}"),
                })?;

            let rows = stmt
                .query_map([], |row| {
                    let addr_bytes: Vec<u8> = row.get(0)?;
                    let data: Vec<u8> = row.get(1)?;
                    Ok((addr_bytes, data))
                })
                .map_err(|e| AlgoError::Ledger {
                    message: format!("query accounts for trie rebuild: {e}"),
                })?;

            for row in rows {
                let (addr_bytes, data) = row.map_err(|e| AlgoError::Ledger {
                    message: format!("read account row: {e}"),
                })?;
                if addr_bytes.len() != 32 {
                    return Err(AlgoError::Ledger {
                        message: format!(
                            "bad address length {} (expected 32) in accountbase",
                            addr_bytes.len()
                        ),
                    });
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&addr_bytes);
                let addr = Address(arr);
                let acct = decode_account_data(&data)?;
                if acct.is_empty() {
                    continue;
                }
                let elem = account_hash_v6(&addr, &acct);
                trie.add(&elem).map_err(|e| AlgoError::Ledger {
                    message: format!("trie add account: {e}"),
                })?;
            }
        }

        // 2. Process all resources.
        {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT r.addrid, r.aidx, r.ctype, r.data, a.address, a.data \
                     FROM resources r \
                     JOIN accountbase a ON a.rowid = r.addrid",
                )
                .map_err(|e| AlgoError::Ledger {
                    message: format!("prepare resources for trie rebuild: {e}"),
                })?;

            let rows = stmt
                .query_map([], |row| {
                    let _addrid: i64 = row.get(0)?;
                    let aidx: i64 = row.get(1)?;
                    let ctype: i64 = row.get(2)?;
                    let rdata: Vec<u8> = row.get(3)?;
                    let addr_bytes: Vec<u8> = row.get(4)?;
                    let acct_data: Vec<u8> = row.get(5)?;
                    Ok((aidx, ctype, rdata, addr_bytes, acct_data))
                })
                .map_err(|e| AlgoError::Ledger {
                    message: format!("query resources for trie rebuild: {e}"),
                })?;

            for row in rows {
                let (aidx, ctype, rdata, addr_bytes, _acct_data) =
                    row.map_err(|e| AlgoError::Ledger {
                        message: format!("read resource row: {e}"),
                    })?;
                if addr_bytes.len() != 32 {
                    return Err(AlgoError::Ledger {
                        message: format!(
                            "bad address length {} (expected 32) for resource aidx={aidx}",
                            addr_bytes.len()
                        ),
                    });
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&addr_bytes);
                let addr = Address(arr);

                // Use the resource's own UpdateRound for affinity, matching Go's
                // ResourcesHashBuilderV6 which passes resData.UpdateRound.
                let affinity = extract_raw_affinity(&rdata);

                let kind = if ctype == CTYPE_APP {
                    HashKind::App
                } else {
                    HashKind::Asset
                };

                let elem = resource_hash_v6_with_kind(&addr, aidx as u64, &rdata, affinity, kind);
                trie.add(&elem).map_err(|e| AlgoError::Ledger {
                    message: format!("trie add resource: {e}"),
                })?;
            }
        }

        // 3. Process all KV (box) entries from kvstore.
        {
            let mut stmt = self
                .conn
                .prepare("SELECT key, value FROM kvstore")
                .map_err(|e| AlgoError::Ledger {
                    message: format!("prepare kvstore for trie rebuild: {e}"),
                })?;

            let rows = stmt
                .query_map([], |row| {
                    let key: Vec<u8> = row.get(0)?;
                    let value: Vec<u8> = row.get(1)?;
                    Ok((key, value))
                })
                .map_err(|e| AlgoError::Ledger {
                    message: format!("query kvstore for trie rebuild: {e}"),
                })?;

            for row in rows {
                let (key, value) = row.map_err(|e| AlgoError::Ledger {
                    message: format!("read kvstore row: {e}"),
                })?;
                let elem = kv_hash_v6(&key, &value);
                trie.add(&elem).map_err(|e| AlgoError::Ledger {
                    message: format!("trie add kv: {e}"),
                })?;
            }
        }

        Ok(trie)
    }

    /// Record the old resource blob before mutation, for trie tracking.
    fn record_resource_pre_mutation(&mut self, addr: &Address, index: u64, ctype: i64) {
        if self.trie.is_some() {
            let old_blob = self.get_rowid(addr).and_then(|rowid| {
                self.conn
                    .query_row_cached(
                        "SELECT data FROM resources WHERE addrid = ?1 AND aidx = ?2 AND ctype = ?3",
                        params![rowid, index as i64, ctype],
                        |row| row.get::<_, Vec<u8>>(0),
                    )
                    .optional()
                    .unwrap_or(None)
            });
            // Derive affinity from the resource blob, not the account,
            // matching Go's ResourcesHashBuilderV6 which uses resData.UpdateRound.
            let old_affinity = old_blob
                .as_ref()
                .map(|b| crate::trie_hash::extract_raw_affinity(b))
                .unwrap_or(0);
            self.pre_mutations.push(SqlitePreMutation::Resource {
                addr: *addr,
                index,
                old_blob,
                ctype,
                old_affinity,
            });
        }
    }

    /// Begin a block-level transaction.
    ///
    /// Rollback state is kept by several mechanisms with different scopes
    /// (issue #1768 asks for them to be unified; until then this is the map):
    /// this method's SQL transaction plus the in-memory `chain_snapshot` /
    /// `lease_snapshot` (the whole block); [`SqliteSnapshot`] SAVEPOINTs
    /// (`snapshot` / `restore_snapshot`, used by per-group and end-of-block
    /// rollback inside a block); the shadow-execute `ChainFields` and the
    /// scratch group-delta capture (scratch applies rolled back inside an open
    /// block). Each restores only what it captured.
    pub fn begin_block(&mut self) -> Result<(), AlgoError> {
        self.sync_tracker_level();
        // A legacy database missing its online-account history is upgraded
        // before the first block it applies (issue #1819), before this
        // block's own write transaction starts.
        self.upgrade_legacy_online_history()?;
        // Self-healing: finish an abort whose ROLLBACK failed earlier before
        // anything new starts (most callers ignore rollback_block's result).
        self.heal_pending_abort()?;
        // DIVERGENCE DIV-011: blocks still staged outside a bulk apply, or at
        // the staging cap: retry the move before the span opens, so a block
        // file that is writable again is used by the very next block (review
        // of PR #2335: at the cap nothing else retried it until a restart). A
        // failure keeps them staged; at the cap the commit then refuses.
        if !self.staged_archive.is_empty()
            && (!self.bulk_apply.load(std::sync::atomic::Ordering::SeqCst)
                || self.staged_archive.block_rounds().len() >= 4 * STAGE_MAX_BLOCKS)
        {
            if let Err(e) = self.drain_staged_archive() {
                tracing::warn!(error = %e, "could not move staged blocks to the block file");
            }
        }
        self.pending_archive.clear();
        self.reconcile_orphans();
        // DIVERGENCE DIV-009: the span's transaction takes the TRACKER write
        // lock only (`BEGIN IMMEDIATE` would also lock the attached block
        // file, and the archive writer commits to it before the tracker
        // does). The no-op UPDATE is the first statement, so it takes the
        // lock now (waiting on the busy handler, as `BEGIN IMMEDIATE` did)
        // instead of at the first real write.
        exec_cached(&self.conn, "BEGIN DEFERRED").map_err(|e| AlgoError::Ledger {
            message: format!("begin block error: {e}"),
        })?;
        if let Err(e) = exec_cached(&self.conn, "UPDATE acctrounds SET rnd = rnd WHERE 0") {
            let _ = self.conn.execute_batch("ROLLBACK");
            return Err(AlgoError::Ledger {
                message: format!("begin block error: {e}"),
            });
        }
        // A scratch-apply undo journal still open here is stale (its restore
        // never ran); close it so it cannot outlive the block boundary.
        self.lease_table.discard_undo();
        // Snapshot the in-memory lease table so rollback_block can restore it —
        // the SQLite/trie transaction does not cover it.
        self.lease_snapshot = Some(self.lease_table.clone());
        self.chain_snapshot = Some(self.capture_chain_snapshot(false));
        self.in_block = true;
        self.reset_span_txids();
        self.read_cache.clear();
        // Issue #523: start this block's `accounttotals` delta accumulator
        // clean. Guards against `set_account`/`remove_account` calls made
        // outside any begin_block/commit_block span (a supported pattern in
        // this codebase's own tests, and genesis/catchpoint bootstrap code)
        // leaking into the next real block's flush.
        self.pending_totals_delta = AccountTotalsDelta::default();
        // Issue #960: same reasoning as `pending_totals_delta` above -- start
        // this block's online-account-history touched-address set clean.
        self.pending_online_touched.clear();
        self.pending_emptied.clear();
        Ok(())
    }

    /// Commit the current block-level transaction and flush chain state.
    /// Override the in-memory page-cache size for the trie. Takes
    /// effect immediately on the currently loaded trie (if any) and is
    /// applied to any future trie reloaded via `load_trie` /
    /// `enable_trie`. Eviction occurs at the end of every successful
    /// [`SqliteLedger::commit_block`] so the in-memory cache is
    /// bounded by `target` after every block. PLAN-144 TASK-147.
    pub fn set_trie_cache_target(&mut self, target: usize) {
        self.trie_cache_target = Some(target);
        self.apply_trie_cache_target();
    }

    /// Enable/disable the trie's LRU page-cache eviction — go's
    /// `DisableLedgerLRUCache` (`config.Local`, issue #749). Takes effect
    /// immediately on the currently loaded trie (if any) and is applied to
    /// any future trie reloaded via `load_trie` / `enable_trie`.
    pub fn set_lru_cache_disabled(&mut self, disabled: bool) {
        self.lru_cache_disabled = disabled;
        self.apply_trie_cache_target();
    }

    /// Extend the in-memory delta-cache retention window — go's
    /// `MaxAcctLookback` (`config.Local`, issue #755). Applied as a
    /// **floor** on top of [`crate::delta_cache::DEFAULT_WINDOW_SIZE`]
    /// (320 rounds), never below it: `window_size` only takes effect when
    /// it is *larger* than the compiled-in default. This mirrors go's own
    /// doc comment for `MaxAcctLookback` -- "sets the **minimum** deltas
    /// size to keep in memory" (`ledger/acctupdates.go:224`) -- and avoids
    /// the real regression an earlier version of this change caused by
    /// treating go's literal default (4) as a ceiling instead: go's
    /// tracker commits lazily/in batches, so it retains far more than 4
    /// rounds in practice, while algod-rust's `DeltaCache` is a hard
    /// ceiling with no equivalent lazy-commit-lag mechanism (see
    /// `DEFAULT_WINDOW_SIZE`'s doc comment). Applies lazily on the next
    /// cache insert/advance, same as [`Self::set_lru_cache_disabled`]'s
    /// trie-cache application.
    pub fn set_delta_cache_window(&mut self, window_size: usize) {
        self.delta_cache
            .set_window_size(window_size.max(crate::delta_cache::DEFAULT_WINDOW_SIZE));
    }

    /// Set go's `config.Local.MaxAcctLookback` for the online-history
    /// retention (issue #2697, see [`Self::online_history_forget_before`]).
    pub fn set_max_acct_lookback(&mut self, max_acct_lookback: u64) {
        self.max_acct_lookback = max_acct_lookback;
    }

    /// The round before which `onlineaccounts` / `onlineroundparamstail`
    /// history is pruned after committing `round` (issue #2697).
    ///
    /// go (`ledger/acctonline.go` `prepareCommit`):
    /// `onlineAccountsForgetBefore = (newBase + 1).SubSaturate(MaxBalLookback)`
    /// with `newBase = committedRound - MaxAcctLookback`
    /// (`produceCommittingTask`), and `lookupOnlineAccountData` answers every
    /// round `>= dbRound + 1 - MaxBalLookback` (`roundParamsOffset`). go's
    /// agreement verifies period-0 proposal votes up to `credentialRoundLag`
    /// rounds old (`proposalUsefulForCredentialHistory`), so a vote for round
    /// `latest - 3` needs the record at `latest - 323`, which go always still
    /// has. Pruning from `newBase = round` (the old code) deleted it: an
    /// account with a later row in the gap (a proposer's payout, a payment)
    /// then read as "not online", and the vote failed "OTS signature
    /// verification failed" against an empty VoteID (mainnet soaks 46451245840,
    /// 46762338055, 47030904557).
    ///
    /// algod-rust commits synchronously, so its `newBase` is `round -
    /// MaxAcctLookback`. A lookback of 0 or 1 keeps `round - MaxBalLookback`
    /// (issue #529: the commit must not prune the round it was about to
    /// serve).
    fn online_history_forget_before(&self, round: u64) -> u64 {
        let max_bal_lookback = algo_types::consensus::consensus_params_for_version(&self.protocol)
            .map(|p| p.max_bal_lookback)
            .unwrap_or(crate::catchpoint::writer::DEFAULT_MAX_BAL_LOOKBACK);
        round.saturating_sub(
            max_bal_lookback.saturating_add(self.max_acct_lookback.max(1).saturating_sub(1)),
        )
    }

    /// Apply the configured `trie_cache_target` (or
    /// [`crate::merkle_cache::DEFAULT_CACHED_NODES_TARGET`] when unset)
    /// and `lru_cache_disabled` to the currently loaded trie, if any.
    fn apply_trie_cache_target(&mut self) {
        let target = self
            .trie_cache_target
            .unwrap_or(crate::merkle_cache::DEFAULT_CACHED_NODES_TARGET);
        if let Some(t) = self.trie.as_mut() {
            t.set_cache_target(target);
            t.set_lru_disabled(self.lru_cache_disabled);
        }
    }

    /// Set the tracker database's `journal_size_limit` (issue #2206): after a
    /// WAL restart the file is truncated to at most `bytes`. See
    /// [`DEFAULT_TRACKER_WAL_SIZE_LIMIT`]. A negative value is rejected (it
    /// would disable the limit).
    pub fn set_tracker_wal_size_limit(&self, bytes: i64) -> Result<(), AlgoError> {
        apply_tracker_wal_size_limit(&self.conn, bytes)
    }

    /// Set the block archive file's `journal_size_limit` (issue #2205), on the
    /// ledger connection's `blockdb` schema and on the archive writer. See
    /// [`DEFAULT_BLOCK_WAL_SIZE_LIMIT`]. A negative value is rejected.
    pub fn set_block_wal_size_limit(&mut self, bytes: i64) -> Result<(), AlgoError> {
        apply_block_wal_size_limit(&self.conn, "blockdb", bytes)?;
        if let Some(w) = self.archive_writer.as_ref() {
            apply_block_wal_size_limit(w, "main", bytes)?;
        }
        self.block_wal_limit = bytes;
        Ok(())
    }

    /// Override the SQLite `synchronous` pragma on the main ledger
    /// connection (tracker + attached `blockdb` schema) — go's
    /// `LedgerSynchronousMode` (`config.Local`, issue #749). `init` sets
    /// [`DEFAULT_LEDGER_SYNCHRONOUS_MODE`] (`FULL` = 2, matching go's own
    /// default) at open time; callers with a loaded config apply a
    /// different value via this method. Takes effect immediately, unlike
    /// `journal_mode`, which SQLite requires to be set once at connect
    /// time.
    pub fn set_synchronous_mode(&self, mode: i64) -> Result<(), AlgoError> {
        let mode = clamp_synchronous_mode(mode);
        self.synchronous_mode
            .store(mode, std::sync::atomic::Ordering::SeqCst);
        self.conn
            .execute_batch(&format!(
                "PRAGMA synchronous={mode}; PRAGMA blockdb.synchronous={mode};"
            ))
            .map_err(|e| AlgoError::Ledger {
                message: format!("set synchronous mode error: {e}"),
            })?;
        self.apply_tracker_synchronous()
    }

    /// The `synchronous` level the tracker connection should run at: the
    /// configured one, except `NORMAL` while [`SqliteLedger::set_bulk_apply`]
    /// is on and the configured level is `FULL` or `EXTRA`.
    fn effective_tracker_synchronous(&self) -> i64 {
        let configured = self
            .synchronous_mode
            .load(std::sync::atomic::Ordering::SeqCst);
        if self.bulk_apply.load(std::sync::atomic::Ordering::SeqCst) && configured >= 2 {
            1
        } else {
            configured
        }
    }

    /// Apply [`Self::effective_tracker_synchronous`] to the tracker schema. A
    /// no-op inside a block span (SQLite ignores the pragma in a transaction;
    /// the next call outside one applies it).
    fn apply_tracker_synchronous(&self) -> Result<(), AlgoError> {
        if self.in_block {
            return Ok(());
        }
        let level = self.effective_tracker_synchronous();
        self.conn
            .execute_batch(&format!("PRAGMA main.synchronous={level};"))
            .map_err(|e| AlgoError::Ledger {
                message: format!("set tracker synchronous mode error: {e}"),
            })?;
        self.tracker_sync_applied
            .store(level, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    /// Re-apply the effective tracker level if it differs from the one last
    /// applied. [`Self::apply_tracker_synchronous`] cannot run inside a block
    /// span (SQLite ignores the pragma in a transaction), so a flag or level
    /// changed while a span was open (a failed `ROLLBACK` can keep one open
    /// into the next call) would otherwise leave the tracker at a stale level,
    /// possibly `NORMAL` at the tip. Called at the start of every block and
    /// after every commit, outside any span; best effort (a failure is
    /// retried at the next block).
    fn sync_tracker_level(&self) {
        if self.in_block
            || self.effective_tracker_synchronous()
                == self
                    .tracker_sync_applied
                    .load(std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }
        if let Err(e) = self.apply_tracker_synchronous() {
            tracing::warn!(
                "tracker synchronous level not applied, retrying at the next block: {e}"
            );
        }
    }

    /// DIVERGENCE DIV-011: tell the ledger that a catchup pass is (`true`) or is
    /// no longer (`false`) applying many blocks in a row.
    ///
    /// While on, and when the configured `LedgerSynchronousMode` is `FULL` or
    /// `EXTRA`, the TRACKER connection runs at `NORMAL`: in WAL mode a commit no
    /// longer `fsync`s. The block archive keeps the configured level, and
    /// `commit_block` still makes the archive rows of a block durable BEFORE it
    /// issues the tracker `COMMIT` (DIV-009), so a power loss can only lose a
    /// suffix of tracker commits: tracker <= archive, the state a crash between
    /// the two commits already produced and `reconcile_cross_file` classifies as
    /// consistent. A process crash loses nothing in either mode. The caller
    /// enters the mode only after several blocks of the pass committed at the
    /// configured level, and a `FULL` commit `fsync`s the whole WAL, so
    /// everything written before the mode was entered is already durable.
    /// Turning it off restores the configured level and runs a best-effort
    /// `PASSIVE` checkpoint (it syncs the WAL when there are frames to move and
    /// no reader pins them); otherwise the commits of the bulk window become
    /// durable with the next `FULL` commit or checkpoint, and until then only
    /// the archive's copy of those blocks is guaranteed.
    ///
    /// Call it outside a block span; inside one it only records the flag, and
    /// the level is applied at the next block boundary (`sync_tracker_level`).
    pub fn set_bulk_apply(&mut self, bulk: bool) -> Result<(), AlgoError> {
        let was = self
            .bulk_apply
            .swap(bulk, std::sync::atomic::Ordering::SeqCst);
        if was == bulk {
            return Ok(());
        }
        self.apply_tracker_synchronous()?;
        // DIVERGENCE DIV-011: fewer WAL checkpoints (each one `fsync`s on the
        // apply thread) while a bulk apply runs; the end of the pass below
        // checkpoints what grew, and the next commit would anyway.
        self.wal_autocheckpoint.store(
            if bulk {
                crate::follow_timing::BULK_AUTOCHECKPOINT_FRAMES
            } else {
                crate::follow_timing::DEFAULT_AUTOCHECKPOINT_FRAMES
            },
            std::sync::atomic::Ordering::Relaxed,
        );
        if was && !bulk && !self.in_block {
            // DIVERGENCE DIV-011: the bulk apply is over: move what it staged to
            // the block file now (a failure keeps the rows staged, durable in
            // the tracker; the next commit retries).
            if let Err(e) = self.drain_staged_archive() {
                tracing::warn!(error = %e, "could not move staged blocks to the block file at the end of a bulk apply");
            }
            // Best effort: a reader may hold the WAL; the next checkpoint
            // (SQLite's own auto-checkpoint included) makes it durable anyway.
            let _ = self
                .conn
                .query_row("PRAGMA main.wal_checkpoint(PASSIVE)", [], |_| Ok(()));
        }
        Ok(())
    }

    /// The `synchronous` level the tracker connection currently runs at
    /// (`0` OFF, `1` NORMAL, `2` FULL, `3` EXTRA).
    pub fn tracker_synchronous_mode(&self) -> Result<i64, AlgoError> {
        self.conn
            .query_row("PRAGMA main.synchronous", [], |r| r.get(0))
            .map_err(|e| AlgoError::Ledger {
                message: format!("read tracker synchronous mode error: {e}"),
            })
    }

    /// The tracker connection's WAL auto-checkpoint threshold, in frames.
    pub fn wal_autocheckpoint_frames(&self) -> i32 {
        self.wal_autocheckpoint
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The ledger connection's `temp_store` (`0` default, `1` FILE, `2` MEMORY).
    pub fn temp_store_mode(&self) -> Result<i64, AlgoError> {
        self.conn
            .query_row("PRAGMA temp_store", [], |r| r.get(0))
            .map_err(|e| AlgoError::Ledger {
                message: format!("read temp_store mode error: {e}"),
            })
    }

    /// The `synchronous` level the block archive is written at.
    pub fn archive_synchronous_mode(&self) -> i64 {
        self.synchronous_mode
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Run SQLite `VACUUM` on the tracker (accounts) schema — go's
    /// `OptimizeAccountsDatabaseOnStartup` (`config.Local`, issue #749),
    /// which calls `accountUpdates.vacuumDatabase` →
    /// `trackerSQLStore.Vacuum` (`../go-algorand/ledger/ledger.go:268-272`,
    /// `ledger/store/trackerdb/sqlitedriver/sqlitedriver.go:141`). `VACUUM`
    /// rewrites the whole main-schema file to reclaim free space and
    /// defragment it; it does not touch the attached `blockdb` schema
    /// (SQLite's `VACUUM` only ever operates on the connection's `main`
    /// schema). Expensive on a large accounts DB — callers should only
    /// invoke this once at startup when the config flag is set, never on
    /// a hot path.
    pub fn vacuum_accounts_database(&self) -> Result<(), AlgoError> {
        vacuum_connection(&self.conn)
    }

    // ---- Delta cache helpers below; see PLAN-36 TASK-128 ----

    /// Look up a recent state delta from the in-memory rolling window.
    ///
    /// Returns `Some(StateDelta)` when `round` falls inside the cache window
    /// (default 320 rounds back from the latest cached round) and `None`
    /// otherwise. Mirrors go-algorand's `accountUpdates.deltas` window served
    /// from `daemon/algod/api/server/v2/handlers.go::GetLedgerStateDelta`.
    ///
    /// The returned delta is a clone — the cache continues to own its entry
    /// so the next block-apply can evict it safely.
    pub fn get_cached_state_delta(&self, round: u64) -> Option<crate::state_delta::StateDelta> {
        self.delta_cache.get(round).cloned()
    }

    /// Insert (or overwrite) a state delta into the in-memory rolling window.
    ///
    /// The cache evicts entries older than `round - window_size + 1` after the
    /// insert, so callers don't need to evict explicitly. Public so tests and
    /// alternative apply drivers (catchpoint replay, future block producer)
    /// can populate the cache without going through
    /// [`Self::apply_block_caching_delta`].
    pub fn cache_state_delta(&mut self, round: u64, delta: crate::state_delta::StateDelta) {
        self.delta_cache.insert(round, delta);
    }

    /// Smallest round currently present in the in-memory delta cache.
    ///
    /// Used by callers that need to distinguish "round outside the rolling
    /// window" (caller should respond `NotFound`) from "round inside the
    /// window but never cached" (an internal invariant violation). Returns
    /// `0` before any delta has been inserted.
    pub fn delta_cache_min_round(&self) -> u64 {
        self.delta_cache.min_round()
    }

    /// Number of entries currently held in the delta cache. Test helper.
    pub fn delta_cache_len(&self) -> usize {
        self.delta_cache.len()
    }

    /// Reconstruct an application's full box-name/value map as of `round`
    /// (a round strictly older than the latest committed round), by walking
    /// the in-memory delta cache's `kv_mods` backward from latest down to
    /// `round + 1` and applying each touched key's `old_data` on top of the
    /// current committed state (issue #570).
    ///
    /// Returns `None` when `round` is not reconstructable: at or beyond
    /// latest (the caller should use the normal, non-historical lookup
    /// instead), or older than [`Self::delta_cache_min_round`] -- the
    /// `DeltaCache`'s rolling window, analogous to go-algorand's own
    /// `RoundOffsetError` for a round outside `accountUpdates.deltas`'
    /// lookback (`ledger/acctupdates.go`).
    ///
    /// Walking backward and taking the *last-applied* (i.e. smallest-round)
    /// touch's `old_data` for each key is what recovers the value at the
    /// round boundary: `kv_mods` for round `r` records the box's value
    /// immediately before `r`'s block was applied, so the smallest `r` in
    /// `(round, latest]` that touched a given key tells us exactly what
    /// that key held at the end of `round`. A key untouched anywhere in
    /// that range is unchanged since `round`, so the current committed
    /// value is already correct and needs no adjustment.
    pub fn reconstruct_box_state_at_round(
        &self,
        app_id: u64,
        round: u64,
    ) -> Option<HashMap<Vec<u8>, Vec<u8>>> {
        let latest = self.current_round().0;
        if round >= latest {
            return None;
        }
        if round < self.delta_cache_min_round() {
            return None;
        }

        // Start from the current committed box state for this app.
        let mut state: HashMap<Vec<u8>, Vec<u8>> = HashMap::new();
        for name in self.box_keys_for_app(app_id) {
            if let Some(v) = self.get_box(app_id, &name) {
                state.insert(name, v);
            }
        }

        let app_prefix = make_box_key(app_id, b"");
        for r in (round + 1..=latest).rev() {
            let Some(delta) = self.delta_cache.get(r) else {
                continue;
            };
            for (key, kv_delta) in &delta.kv_mods {
                let Some(name) = key.strip_prefix(app_prefix.as_slice()) else {
                    continue;
                };
                if kv_delta.old_data.is_empty() {
                    state.remove(name);
                } else {
                    state.insert(name.to_vec(), kv_delta.old_data.clone());
                }
            }
        }

        Some(state)
    }

    /// Historical variant of [`box_keys_by_prefix_paginated`
    /// default](crate::store_trait::LedgerStore::box_keys_by_prefix_paginated):
    /// filters, sorts, and paginates [`Self::reconstruct_box_state_at_round`]'s
    /// output the same way the live path does, so callers get identical
    /// ordering/pagination semantics for a historical round (issue #570).
    /// Returns `None` when the round can't be reconstructed (see
    /// `reconstruct_box_state_at_round`).
    #[allow(clippy::type_complexity)]
    pub fn lookup_kv_pairs_by_prefix_at_round(
        &self,
        app_id: u64,
        round: u64,
        prefix: &[u8],
        cursor: Option<&[u8]>,
        limit: Option<u64>,
        include_values: bool,
    ) -> Option<(crate::store_trait::BoxPage, bool)> {
        let state = self.reconstruct_box_state_at_round(app_id, round)?;

        let mut names: Vec<Vec<u8>> = state
            .keys()
            .filter(|name| name.starts_with(prefix))
            .filter(|name| match cursor {
                Some(c) => name.as_slice() > c,
                None => true,
            })
            .cloned()
            .collect();
        names.sort();

        let more_data = match limit {
            Some(l) => (names.len() as u64) > l,
            None => false,
        };
        if let Some(l) = limit {
            names.truncate(l as usize);
        }

        let results = names
            .into_iter()
            .map(|name| {
                let value = if include_values {
                    state.get(&name).cloned()
                } else {
                    None
                };
                (name, value)
            })
            .collect();

        Some((results, more_data))
    }

    /// Apply a block and, when safe, populate the in-memory delta cache as
    /// a side effect.
    ///
    /// The cache is populated only when [`block_state_delta_is_complete`]
    /// reports the block's payset is fully covered by the current
    /// [`crate::apply::apply_block_with_delta_mode`] builder — practically
    /// that means a payset of only `Pay` / `Keyreg` / `Acfg` / `Axfer` /
    /// `Afrz` / `Appl` transactions (issue #609 widened this to admit
    /// `Appl` once #604's `RecordingStore`-based inner-transaction fix
    /// landed). Blocks that contain `Stpf` / `Hb` transactions (or any
    /// unrecognized type) skip the delta build entirely — the REST endpoint
    /// returns `NotFound` for those rounds, which is strictly preferable to
    /// serving a known-incomplete `StateDelta` (`state_proof_next` is still
    /// `TODO(#190)`-stubbed in the builder, and `Hb`'s target address isn't
    /// covered by the diff's address set). This "complete" branch selects
    /// [`crate::apply::ApplyMode::Execute`] (real AVM execution) instead of
    /// the cheaper `Replay` mode whenever the block contains an `appl` call
    /// — see [`block_has_app_call`] (issue #574) for why: box mutations
    /// only happen inside AVM execution, and go-algorand's own
    /// `EvalDelta`/`ApplyData` carries no box-content field for `Replay` to
    /// fall back on. Of the uncached ("incomplete") blocks, one containing
    /// an `appl` call similarly still runs `ApplyMode::Execute` rather than
    /// the cheaper bare [`crate::apply::apply_block`] Replay path, for the
    /// same box-correctness reason.
    ///
    /// **Known limitation even on cached rounds** (#190): a few
    /// `StateDelta` fields are still unconditionally defaulted by
    /// `apply_block_with_delta` regardless of payset content —
    /// `totals` (zero), `prev_timestamp` (zero), and `state_proof_next`
    /// (zero). Consumers that rely on these fields must wait for #190 to
    /// land before trusting the response. The `accts` / `txids` /
    /// `txleases` / `hdr` fields are computed correctly under the gating
    /// rule above, which is the primary use case today (account-balance /
    /// keyreg replay).
    ///
    /// The wider node-level apply driver
    /// (`bin/algod-rust/src/commands/sync.rs`) calls this instead of the
    /// bare `apply_block` so a node serving REST populates the cache as a
    /// normal side effect of block application.
    /// Enable per-transaction-group delta tracking with the given lookback
    /// window, so the `GET /v2/deltas/txn/group/...` endpoints serve data
    /// instead of 501. Opt-in, matching go-algorand's configured tracer.
    pub fn enable_group_delta_tracer(&mut self, lookback: u64) {
        self.group_delta_tracer = Some(crate::txn_group_delta_tracer::TxnGroupDeltaTracer::new(
            lookback,
        ));
    }

    /// Mark this ledger as following a go `devmode` chain, whose blocks carry
    /// no proposer: sync-applied blocks then skip `validateForPayouts`.
    pub fn set_devmode_chain(&mut self, devmode: bool) {
        self.devmode_chain = devmode;
    }

    /// Whether [`Self::set_devmode_chain`] marked this ledger as following a
    /// go `devmode` chain.
    pub fn is_devmode_chain(&self) -> bool {
        self.devmode_chain
    }

    /// Whether the per-group delta tracer is enabled.
    pub fn group_delta_tracer_enabled(&self) -> bool {
        self.group_delta_tracer.is_some()
    }

    /// The per-group delta for a transaction ID or group ID, if retained.
    pub fn txn_group_delta_for_id(
        &self,
        id: &algo_types::Digest,
    ) -> Option<crate::state_delta::StateDeltaSubset> {
        self.group_delta_tracer
            .as_ref()
            .and_then(|t| t.get_delta_for_id(id).cloned())
    }

    /// All per-group deltas (with their IDs) for a round, if the round is
    /// retained. Returns `None` when the round is outside the window or
    /// uncaptured (so the handler can report 404, matching go).
    pub fn txn_group_deltas_for_round(
        &self,
        round: u64,
    ) -> Option<Vec<crate::txn_group_delta_tracer::TxnGroupDelta>> {
        self.group_delta_tracer
            .as_ref()
            .and_then(|t| t.get_deltas_for_round(round).map(|g| g.to_vec()))
    }

    /// Feed the per-group delta tracer on a scratch SAVEPOINT that is rolled
    /// back, leaving every piece of ledger state exactly as it was.
    pub(crate) fn scratch_capture_group_deltas(
        &mut self,
        block: &algo_types::Block,
        tracer: &mut crate::txn_group_delta_tracer::TxnGroupDeltaTracer,
    ) {
        // The SQLite SAVEPOINT rolls back account/DB state, but the
        // apply path also mutates in-memory ledger fields (the round
        // counter, rewards state, reward addresses, protocol, txn counter, and
        // lease table) that the savepoint does not cover. Save and
        // restore exactly those (the same set `begin_block` snapshots) so the
        // scratch capture leaves the ledger identical for the authoritative
        // apply below.
        let saved_chain = self.capture_chain_snapshot(true);
        // The in-memory lease table is not covered by the savepoint
        // either; without restoring it the authoritative apply below
        // sees the scratch apply's leases as duplicates and rejects any
        // block whose transactions carry a nonzero lease.
        let saved_leases = self.lease_table.clone();
        // Trie-tracking pre-mutations are an append-only in-memory log
        // (cleared only at commit, which this path does not call), so the
        // scratch apply's entries must be truncated away or they would be
        // consumed by the authoritative commit's trie finalization.
        let saved_pre_mutations_len = self.pre_mutations.len();
        // Issue #523/#1521: the scratch apply's `set_account`/
        // `remove_account` calls also accumulate into
        // `pending_totals_delta`/`pending_online_touched`; without
        // restoring them the authoritative apply below would
        // double-count every account touched by the scratch run on
        // top of its own. `snapshot`/`restore_snapshot` now save and
        // restore both fields generically (see `SqliteSnapshot`), so
        // no separate manual save/restore is needed here.
        let sp = self.snapshot(&[]);
        let _ = crate::apply::apply_block_capturing_group_deltas(self, block, tracer);
        self.restore_snapshot(sp);
        self.pre_mutations.truncate(saved_pre_mutations_len);

        self.apply_chain_snapshot(saved_chain);
        if self.lease_table.replace_with(saved_leases) {
            tracing::error!(
                "group-delta scratch apply found an open lease undo journal; rolled it back"
            );
        }
    }

    pub fn apply_block_caching_delta(
        &mut self,
        block: &algo_types::Block,
    ) -> Result<(), AlgoError> {
        if block_state_delta_is_complete(block) {
            let round = block.round.0;
            // Feed the per-group delta tracer (opt-in) on a scratch SAVEPOINT
            // that is rolled back, so the authoritative per-round commit below
            // is unchanged. The Execute-mode group capture and the Replay-mode
            // per-round delta both commit the block, so they cannot share one
            // apply; the scratch apply keeps them independent.
            if let Some(mut tracer) = self.group_delta_tracer.take() {
                self.scratch_capture_group_deltas(block, &mut tracer);
                self.group_delta_tracer = Some(tracer);
            }
            // Issue #609: this branch used to hard-code `ApplyMode::Replay`
            // via `apply_block_with_delta` (never runs the AVM), which was
            // safe only while `Appl` was excluded from
            // `block_state_delta_is_complete` above. Now that `Appl` is
            // admitted, mirror the "incomplete" branch's own
            // `block_has_app_call` check below so a real `appl` call still
            // runs through the AVM for real — otherwise box mutations
            // (issue #574) would silently regress for exactly the blocks
            // this widening was meant to newly support.
            let mode = if block_has_app_call(block) {
                crate::apply::ApplyMode::Execute
            } else {
                crate::apply::ApplyMode::Replay
            };
            // No payout check on a go devmode chain (issues #1803, #2105).
            let check_payouts = !self.devmode_chain;
            let delta =
                crate::apply::apply_block_with_delta_mode_for(self, block, mode, check_payouts)?;
            self.cache_state_delta(round, delta);
            Ok(())
        } else {
            // Incomplete block: still advance the group window so stale deltas
            // are evicted on schedule (the round itself stays unretained →
            // endpoints report it unavailable).
            if let Some(t) = self.group_delta_tracer.as_mut() {
                t.advance(block.round.0);
            }
            // Payset contains a transaction type the builder doesn't yet
            // fully cover. Leave the cache empty — the handler will return
            // `NotFound` for this round rather than a partial delta. Still
            // advance the rolling window so stale entries from earlier
            // cached rounds are evicted on schedule even when long runs of
            // unsupported blocks intervene.
            //
            // Issue #574: a block containing an `appl` call must still run
            // the AVM for real (`ApplyMode::Execute`), or box mutations
            // (create/put/replace/resize/splice/delete) are silently never
            // applied to `LedgerStore` — see `block_has_app_call`'s doc
            // comment for why `ApplyMode::Replay` can never observe them.
            // Blocks with no `appl` transaction (Acfg/Axfer/Afrz/Stpf/Hb)
            // cannot touch box storage, so they keep the cheaper Replay
            // path. `apply_block_executing_app_calls_for` makes exactly that
            // choice, honours the shadow-execute switch, and skips the payout
            // check on a go devmode chain (issues #1803, #2105) -- the same
            // entry point as the catchup / agreement commit.
            let check_payouts = !self.devmode_chain;
            crate::apply::apply_block_executing_app_calls_for(self, block, check_payouts)?;
            self.delta_cache.advance(block.round.0);
            Ok(())
        }
    }

    /// Flush the block's accumulated `accounttotals` delta ([`AccountTotalsDelta`])
    /// to the persisted row, then reset the accumulator.
    ///
    /// Mirrors go-algorand's `roundCowState.CalculateTotals` writing
    /// `cb.mods.Totals` once per round (`ledger/eval/cow.go`) rather than on
    /// every individual account touch:
    ///
    /// ```go
    /// totals := cb.prevTotals
    /// totals.ApplyRewards(mods.Hdr.RewardsLevel, &ot)
    /// for addr, delta := range accountDeltas { ... DelAccount/AddAccount ... }
    /// ```
    ///
    /// `ApplyRewards` (`ledger/ledgercore/totals.go`) bumps `Online`/`Offline`
    /// (never `NotParticipating` — it doesn't earn rewards) by
    /// `(newLevel - oldLevel) * RewardUnits`, using the reward-unit counts
    /// *as of before this round's account touches* — i.e. computed from the
    /// same row snapshot this function also applies `delta` to, before either
    /// is written back. This matters because most rounds in a low-activity
    /// network (e.g. a smoke-test cluster with no real transaction traffic)
    /// touch no accounts at all (`delta.is_zero()`), yet `RewardsLevel` still
    /// advances every round the pool has a nonzero rate — skipping the flush
    /// on `delta.is_zero()` alone would leave every online/offline account's
    /// accrued-but-untouched rewards permanently unreflected in `GetSupply`.
    ///
    /// No-op if the row hasn't been seeded yet — e.g. a raw `SqliteLedger` in
    /// tests that never called `seed_account_totals_from_genesis` /
    /// catchpoint import. Values are clamped to `[0, i64::MAX]` on the way
    /// into the `i64` columns: a negative result would indicate an accounting
    /// bug upstream (conservation of money means a correctly-computed delta
    /// can't drive a bucket below zero), but this is a persistence layer, not
    /// the place to panic on untrusted-input-adjacent arithmetic — see
    /// CLAUDE.md's Result-not-panics bar.
    fn flush_pending_account_totals_delta(&mut self) -> Result<(), AlgoError> {
        let delta = std::mem::take(&mut self.pending_totals_delta);
        let row: Option<(i64, i64, i64, i64, i64, i64, i64)> = self
            .conn
            .query_row_cached(
                "SELECT online, onlinerewardunits, offline, offlinerewardunits, \
                 notparticipating, notparticipatingrewardunits, rewardslevel \
                 FROM accounttotals WHERE id = ''",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| AlgoError::Ledger {
                message: format!("flush_pending_account_totals_delta read error: {e}"),
            })?;
        let Some((online, online_ru, offline, offline_ru, notpart, notpart_ru, row_level)) = row
        else {
            // Row not seeded — nothing to maintain incrementally (e.g. a
            // catchpoint-only or unseeded test ledger).
            return Ok(());
        };
        let new_level = self.rewards_level;
        let row_level = row_level.max(0) as u64;
        if delta.is_zero() && new_level == row_level {
            return Ok(());
        }
        // Rewards accrued since the row's last flush, using the PRE-round
        // reward-unit counts (`online_ru`/`offline_ru`, not yet touched by
        // `delta` below) — matches go's `ApplyRewards` running before
        // `AddAccount`/`DelAccount` each round.
        let level_delta = new_level.saturating_sub(row_level) as i128;
        let online_rewards_bump = online_ru as i128 * level_delta;
        let offline_rewards_bump = offline_ru as i128 * level_delta;

        let clamp =
            |base: i64, d: i128| -> i64 { (base as i128 + d).clamp(0, i64::MAX as i128) as i64 };
        let new_online = clamp(online, online_rewards_bump + delta.online_money);
        let new_online_ru = clamp(online_ru, delta.online_reward_units);
        let new_offline = clamp(offline, offline_rewards_bump + delta.offline_money);
        let new_offline_ru = clamp(offline_ru, delta.offline_reward_units);
        let new_notpart = clamp(notpart, delta.not_participating_money);
        let new_notpart_ru = clamp(notpart_ru, delta.not_participating_reward_units);
        self.conn
            .execute_cached(
                "UPDATE accounttotals SET online = ?1, onlinerewardunits = ?2, offline = ?3, \
                 offlinerewardunits = ?4, notparticipating = ?5, notparticipatingrewardunits = ?6, \
                 rewardslevel = ?7 WHERE id = ''",
                params![
                    new_online,
                    new_online_ru,
                    new_offline,
                    new_offline_ru,
                    new_notpart,
                    new_notpart_ru,
                    new_level as i64,
                ],
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("flush_pending_account_totals_delta write error: {e}"),
            })?;
        Ok(())
    }

    pub fn commit_block(&mut self) -> Result<(), AlgoError> {
        if self.pending_abort {
            // The open transaction is an aborted, half-applied block: roll it
            // back (or report that we cannot) -- never commit it.
            self.heal_pending_abort()?;
            return Err(AlgoError::Ledger {
                message: "previous block could not be rolled back: it was aborted, \
                          nothing to commit"
                    .into(),
            });
        }
        // Hard bound on any scratch-apply undo journal left open by a panic
        // between save and restore: it must never survive a commit.
        self.lease_table.discard_undo();
        // Issue #1757: the read memo never outlives the block it was filled in.
        self.read_cache.clear();
        let result = self.commit_block_uncleaned();
        self.read_cache.clear();
        match &result {
            Err(_) => self.reset_after_failed_commit(),
            Ok(()) => {
                // The block is committed: its pre-block snapshot is dead.
                self.chain_snapshot = None;
                // A bulk-apply change made while this span was open (see
                // `sync_tracker_level`) takes effect now that it is closed.
                self.sync_tracker_level();
                if self.current_round.0 > 0 {
                    // Issue #1592: stamp the commit instant here, not on some
                    // later REST poll -- see `last_commit_wall_time`'s doc comment.
                    //
                    // Guard on round > 0: go-algorand's `OnNewBlock` listener is
                    // never invoked for the genesis block -- genesis is installed
                    // as the ledger's synthetic initial state, not delivered as "a
                    // new block" through the same path a real committed round
                    // takes (`ledger/ledger.go`'s genesis-init path never calls
                    // `notifyCommit`/the `BlockListener`s the way `AddBlock` does).
                    // `StatusReport.LastRoundTimestamp` therefore stays zero-valued
                    // until the first real round-1+ commit, and `/v2/status` at
                    // round 0 reports `time-since-last-round: 0` on both sides --
                    // without this guard, committing genesis here would stamp the
                    // instant genesis was written (node startup), not "no blocks
                    // seen yet", diverging from go the moment any REST client
                    // polls status more than an instant after startup (caught live
                    // by `bin/algod-rust/tests/live_go_parity.rs`'s
                    // `status_at_genesis_is_byte_identical`).
                    self.last_commit_wall_time = Some(std::time::Instant::now());
                }
            }
        }
        if result.is_ok() {
            // DIVERGENCE DIV-011: move staged blocks to the block file once
            // enough have accumulated or the bulk apply has ended. A failure
            // keeps them staged (durable in the tracker) and retries next time.
            let bulk = self.bulk_apply.load(std::sync::atomic::Ordering::SeqCst);
            if !self.staged_archive.is_empty()
                && (!bulk || self.staged_archive.block_rounds().len() >= STAGE_MAX_BLOCKS)
            {
                if let Err(e) = self.drain_staged_archive() {
                    tracing::warn!(error = %e, "could not move staged blocks to the block file; retrying after the next block");
                }
            }
            self.restart_block_wal_if_large();
        }
        result
    }

    /// DIVERGENCE DIV-008: truncate the block archive's WAL between blocks
    /// (issue #2205); go sets no such thing. Inside a block span the ledger
    /// connection reads the attached `blockdb` (the previous header), so it
    /// holds a read mark on the block WAL when the archive writer commits the
    /// span's blocks; SQLite can then neither backfill past that mark nor
    /// restart the WAL, and the file grows with every block (a betanet catchup in
    /// the Docker `catchup` tier: 332 MB of WAL beside a 4 MB block file). Here, the
    /// span is over and the connection holds no mark, so a `TRUNCATE`
    /// checkpoint can backfill everything and cut the file to zero. It only
    /// runs once the file is at least [`BLOCK_WAL_RESTART_BYTES`], and without
    /// waiting: if a pooled reader holds the WAL the call returns busy and is
    /// retried after the next block.
    fn restart_block_wal_if_large(&self) {
        let Some(block_path) = self.block_path.as_ref() else {
            return;
        };
        let mut wal = block_path.as_os_str().to_owned();
        wal.push("-wal");
        if std::fs::metadata(&wal).map_or(0, |m| m.len()) < BLOCK_WAL_RESTART_BYTES {
            return;
        }
        let _ = self.conn.busy_timeout(Duration::ZERO);
        let res = self
            .conn
            .query_row("PRAGMA blockdb.wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            });
        let _ = self.conn.busy_timeout(DEFAULT_BUSY_TIMEOUT);
        match res {
            Ok((0, _, _)) => {}
            Ok((busy, log, ckpt)) => tracing::debug!(
                busy,
                log,
                ckpt,
                "block WAL truncate checkpoint incomplete (a reader holds it); retrying after the next block"
            ),
            Err(e) => tracing::debug!("block WAL truncate checkpoint failed: {e}"),
        }
    }

    /// The wall-clock instant of the most recent successful [`Self::commit_block`]
    /// in this process, or `None` if none has happened yet. See
    /// `last_commit_wall_time`'s doc comment for the go-algorand parity this
    /// backs (`StatusReport.LastRoundTimestamp` / `TimeSinceLastRound`).
    pub fn last_commit_wall_time(&self) -> Option<std::time::Instant> {
        self.last_commit_wall_time
    }

    /// Undo whatever `commit_block_uncleaned` left behind when it failed
    /// partway through (issue #1081).
    ///
    /// Mirrors go-algorand's catchpoint tracker: it retries DB writes on
    /// SQLite-busy/lock contention under sustained fast-round production
    /// rather than failing outright, and #6190 fixed a real bug in that
    /// retry path -- a failed `commitRound` attempt left the in-memory
    /// `balancesTrie` cache out of sync with the (rolled-back) DB, so the
    /// next retry corrupted the trie (duplicate/missing hash errors).
    /// `clearCommitRoundRetry`/`handleCommitError` reset the trie on any
    /// commit failure so the next attempt starts clean.
    ///
    /// algod-rust's commits are synchronous rather than retried by a
    /// generic DB-transaction wrapper, so the equivalent bug shows up
    /// differently: without this cleanup, a failed `commit_block()` left
    /// the SQL transaction dangling open (nothing had issued a `ROLLBACK`)
    /// and `self.trie` reflecting mutations that were never durably
    /// committed. The very next `begin_block()` call -- exactly what a
    /// caller retrying after a transient DB-busy failure does -- then
    /// failed with "cannot start a transaction within a transaction",
    /// permanently wedging the ledger; `AgreementLedgerBridge::try_commit_block`
    /// even silently fell back to writing outside any transaction at all
    /// rather than surfacing the wedge.
    ///
    /// `ROLLBACK`'s own error is ignored: certain fatal errors (disk full,
    /// I/O faults) can cause SQLite to auto-abort the transaction already,
    /// in which case an explicit `ROLLBACK` just reports "cannot rollback -
    /// no transaction is active". Either way the transaction is no longer
    /// usable, so the rest of this cleanup runs unconditionally.
    fn reset_after_failed_commit(&mut self) {
        let sql_rollback = self.exec_rollback();
        if !self.abort_block_state(&sql_rollback) {
            tracing::error!(
                "ROLLBACK after a failed commit failed with the transaction still open; \
                 keeping the block state until rollback_block succeeds"
            );
            return;
        }
        // Reload the trie from the last committed state -- any in-memory
        // mutations `commit_block_uncleaned` applied belong to the round
        // that just failed to commit.
        if self.trie.is_some() {
            let _ = self.load_trie();
        }
    }

    fn commit_block_uncleaned(&mut self) -> Result<(), AlgoError> {
        // Issue #1187: decide once, up front, whether this round's commit
        // is due for the periodic AccountUpdates telemetry-equivalent
        // event -- go's `prepareCommit` deciding `dcc.updateStats` before
        // timing any of the phases below (`ledger/acctupdates.go`). Marking
        // "due" now (not after gathering the sample) matches go setting
        // `au.lastMetricsLogTime = now` at decision time.
        let log_acctupdates_stats = self
            .acctupdates_stats
            .map(|cfg| self.acctupdates_stats_gate.due(cfg.interval))
            .unwrap_or(false);
        let mut acctupdates_sample = crate::acctupdates_stats::AccountUpdatesStatsSample::default();

        // Flush chain-level state to meta table.
        self.flush_chain_state()?;

        // Issue #523: flush this block's accumulated `accounttotals` delta —
        // must run before COMMIT so it lands atomically with the account
        // writes it summarizes, and rolls back with them on failure.
        let accounts_writing_start = log_acctupdates_stats.then(Instant::now);
        self.flush_pending_account_totals_delta()?;

        // Issue #519: append this round's online-supply snapshot to
        // `onlineroundparamstail` on every commit, not just catchpoint import.
        // Mirrors go-algorand's `onlineAccounts.newBlockImpl` appending
        // `OnlineRoundParamsData` every block and `onlineAccounts.commitRound`
        // pruning entries older than `MaxBalLookback` via
        // `AccountsPruneOnlineRoundParams` (`ledger/acctonline.go`). Without a
        // live writer, `online_supply_at_round`/`online_circulation_at_round`
        // (shared by sortition's `AgreementLedgerBridge::circulation` and
        // `GetSupply`'s `online-stake`) silently fall back to today's
        // aggregate for any round the last catchpoint import didn't cover.
        self.record_online_supply_snapshot()?;

        // Capture the touched-account count before `record_online_account_history`
        // consumes (and clears) `pending_online_touched` — algod-rust's
        // closest per-round equivalent to go's `UpdatedAccountsCount`.
        if log_acctupdates_stats {
            acctupdates_sample.updated_accounts_count = self.pending_online_touched.len() as u64;
        }

        // Issue #960: append per-account online-status history rows to
        // `onlineaccounts` on every commit, not just catchpoint import.
        // Mirrors go-algorand's `onlineAccounts.newBlockImpl` +
        // `onlineAccountsNewRoundImpl` (`ledger/acctonline.go`,
        // `ledger/acctdeltas.go`). Without a live writer,
        // `get_online_account_at_round` (backing `AgreementLedgerBridge`'s
        // per-round online-status lookups) silently fell back to current
        // state for any round the last catchpoint import didn't cover.
        // Issue #1885: the addresses this commit writes, for the knock-offline
        // candidate index (applied once the COMMIT has succeeded).
        let knock_changed: Vec<Address> = if self.knock_index.get_mut().is_some() {
            self.pending_online_touched
                .iter()
                .chain(self.knock_dirty.iter())
                .copied()
                .collect()
        } else {
            Vec::new()
        };
        self.record_online_account_history()?;
        self.delete_emptied_accounts()?;
        if let Some(start) = accounts_writing_start {
            acctupdates_sample.accounts_writing_duration = start.elapsed();
        }

        // Persist the trie if enabled. Paged commit via the same SQLite
        // transaction we're about to COMMIT — page writes happen against
        // `accounthashes` (PLAN-130 TASK-136). PLAN-36 G4 (TASK-118)
        // dropped the legacy `merkle_trie` single-blob table; the
        // runtime no longer creates, reads, or writes it.
        if let Some(ref mut trie) = self.trie {
            let trie_commit_start = log_acctupdates_stats.then(Instant::now);
            let committer = crate::merkle_committer::SqliteMerkleCommitter::active(&self.conn);
            trie.commit(&committer)?;
            if let Some(start) = trie_commit_start {
                acctupdates_sample.merkle_trie_update_duration = start.elapsed();
            }
            // PLAN-144 TASK-147: bound runtime cache memory. On the
            // first commit for a freshly-built (`rebuild_trie_from_db`)
            // trie the cache has no lazy loader installed — install one
            // now so subsequent `evict` is safe. Only disk ledgers
            // (with a tracker file we can re-open read-only) get a
            // loader; in-memory ledgers skip eviction (cache stays
            // unbounded, which is acceptable for the test-only paths
            // that build in-memory ledgers).
            if !trie.has_lazy_loader() {
                if let Some(prefix) = self.db_prefix.as_ref() {
                    let tracker = tracker_path_for_prefix(prefix);
                    match crate::merkle_committer::OwnedSqliteCommitter::open_active(&tracker) {
                        Ok(owned) => {
                            trie.set_lazy_loader(Box::new(owned));
                            tracing::debug!(
                                "merkle_trie: installed OwnedSqliteCommitter as lazy loader (post first commit)"
                            );
                        }
                        Err(e) => {
                            tracing::warn!(
                                "merkle_trie: could not install lazy loader for {}: {e} (eviction will be skipped)",
                                tracker.display()
                            );
                        }
                    }
                }
            }
            // Eviction is safe immediately after commit (dirty=false)
            // and lazy load (PLAN-144 TASK-146) re-fetches evicted
            // pages on demand if subsequent blocks touch them.
            // `MerkleTrie::evict` is a no-op when no loader is
            // installed.
            match trie.evict() {
                Ok(evicted) => {
                    tracing::debug!(
                        "merkle_trie: evicted {evicted} pages; cache_nodes={} target={}",
                        trie.cached_node_count(),
                        trie.cache_target()
                    );
                }
                Err(e) => {
                    // Defensive: evict refuses on a dirty trie; we just
                    // committed so this shouldn't happen, but surface
                    // rather than silently swallow.
                    tracing::warn!("merkle_trie: post-commit evict failed: {e}");
                }
            }
        }

        // DIVERGENCE DIV-009: the block archive becomes durable BEFORE the
        // tracker transaction commits (go: blockdb first, trackers lag).
        // DIVERGENCE DIV-011: during a bulk apply the archive writes are staged
        // in the tracker instead, in this same transaction (atomic with the
        // block's tracker rows, no block file `fsync`), and moved to the block
        // file every `STAGE_MAX_BLOCKS` blocks.
        // The rounds this block writes: once its tracker commit succeeds they
        // are committed, never orphans (review of PR #2335: a stale orphan
        // entry for a round later committed deleted its block).
        let committed_rounds = self.pending_archive.block_rounds();
        let staged = self.stage_pending_archive()?;
        if !staged {
            self.flush_pending_archive()?;
        }
        let database_commit_start = log_acctupdates_stats.then(Instant::now);
        #[cfg(any(test, feature = "test-hooks"))]
        if self.fail_tracker_commit > 0 {
            self.fail_tracker_commit -= 1;
            return Err(AlgoError::Ledger {
                message: "commit block error: injected tracker commit failure".into(),
            });
        }
        exec_cached(&self.conn, "COMMIT").map_err(|e| AlgoError::Ledger {
            message: format!("commit block error: {e}"),
        })?;
        // The block is committed in both files: nothing is in flight any more.
        self.archive_created.clear();
        if staged {
            // DIVERGENCE DIV-011: committed; readers find it in the staged set
            // until it is moved to the block file.
            let ops = std::mem::take(&mut self.pending_archive.ops);
            self.staged_archive.ops.extend(ops);
            if let Some(seq) = self.span_staged_seq.take() {
                self.staged_max_seq = self.staged_max_seq.max(seq);
            }
        }
        self.orphan_rounds.retain(|r| !committed_rounds.contains(r));
        self.refresh_inflight_marker();
        self.failpoint("after_tracker_commit");
        if let Some(start) = database_commit_start {
            acctupdates_sample.database_commit_duration = start.elapsed();
        }
        // The committed lease changes stand; discard the rollback snapshot.
        self.lease_snapshot = None;
        self.in_block = false;
        self.update_round_stamp = 0;
        self.reset_span_txids();
        self.apply_knock_index_commit(&knock_changed);

        // Issue #1187: emit the periodic AccountUpdates telemetry-equivalent
        // event now that the commit has actually succeeded — go's
        // `postCommit` logging `dcc.stats` after `commitRound` returns.
        if log_acctupdates_stats {
            acctupdates_sample.start_round = self.current_round.0;
            crate::acctupdates_stats::log_event(&acctupdates_sample);
        }

        // Issue #1285: mirror go's `catchpointTracker.newBlock`, which
        // latches `reenableCatchpointsRound` on *every* committed block
        // regardless of whether interval-based catchpoint generation is
        // even configured — not just when about to attempt an export.
        self.update_reenable_catchpoints_round();

        // Issue #770: automatic interval-driven catchpoint generation.
        // Fire-and-forget on a background OS thread — deliberately placed
        // after COMMIT (and after `in_block` is cleared) so this never
        // delays the block-apply hot path: the caller's `commit_block()`
        // returns as soon as the (cheap, indexed) digest lookup and the
        // read-only snapshot connection are opened, not when the export
        // itself finishes.
        self.maybe_spawn_automatic_catchpoint();

        Ok(())
    }

    /// Persist the label of the most recently successfully exported
    /// catchpoint under the Go-canonical `catchpointstate` key
    /// `lastCatchpoint` (issue #824 theme 6 — go:
    /// `catchpointTracker.lastCatchpointLabel`,
    /// `trackerdb.CatchpointStateLastCatchpoint`). Survives a restart, so
    /// [`Self::last_catchpoint_label`] keeps reporting the newest
    /// successful export's label without needing to re-scan for
    /// catchpoint files on disk.
    pub fn set_last_catchpoint_label(&self, label: &str) -> Result<(), AlgoError> {
        self.conn
            .execute_cached(
                "INSERT OR REPLACE INTO catchpointstate(id, strval) VALUES(?1, ?2)",
                params![crate::catchpoint::state_keys::LAST_CATCHPOINT, label],
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("set_last_catchpoint_label: {e}"),
            })?;
        Ok(())
    }

    /// Read the label of the most recently successfully exported
    /// catchpoint, or `""` if none has ever been recorded — matches go's
    /// `Ledger.GetLastCatchpointLabel` (`ledger/ledger.go`), whose backing
    /// `catchpointTracker.lastCatchpointLabel` field defaults to the
    /// empty string until the first successful export.
    pub fn last_catchpoint_label(&self) -> Result<String, AlgoError> {
        match self.conn.query_row_cached(
            "SELECT strval FROM catchpointstate WHERE id = ?1",
            params![crate::catchpoint::state_keys::LAST_CATCHPOINT],
            |row| row.get(0),
        ) {
            Ok(label) => Ok(label),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(String::new()),
            Err(e) => Err(AlgoError::Ledger {
                message: format!("last_catchpoint_label: {e}"),
            }),
        }
    }

    /// Configure (or disable, with `None`) automatic interval-driven
    /// catchpoint generation (issue #770). Callers resolve
    /// `enabled`/`interval`/`file_history_length`/`dir` from
    /// `algo_config::Local` once at node startup
    /// (`Local::stores_catchpoints`, `Local::catchpoint_interval`,
    /// `Local::catchpoint_file_history_length`, `Local::catchpoint_dir`)
    /// and call this before the live apply loop starts.
    ///
    /// A `Some(cfg)` with `cfg.interval == 0` is treated the same as
    /// `None` (disabled) — defensive, since `Local::stores_catchpoints()`
    /// already implies `catchpoint_interval > 0`.
    pub fn configure_automatic_catchpoints(
        &mut self,
        cfg: Option<crate::catchpoint::AutoCatchpointConfig>,
    ) {
        self.catchpoint_auto = cfg.filter(|c| c.interval > 0);
        if self.catchpoint_auto.is_some() {
            if let Err(e) = delete_empty_account_rows_once(&self.conn) {
                tracing::warn!(error = %e, "could not delete the rows of empty accounts; the labels of our own catchpoints may be wrong");
            }
        }
    }

    /// go `accountsNewRoundImpl` (`ledger/acctdeltas.go`): an account that is
    /// empty after the round has no row (issue #2860).
    fn delete_emptied_accounts(&mut self) -> Result<(), AlgoError> {
        for addr in std::mem::take(&mut self.pending_emptied) {
            self.conn
                .execute_cached(
                    &format!("DELETE FROM accountbase WHERE address = ?1 AND {EMPTY_ACCOUNT_ROW}"),
                    params![addr.0.as_slice()],
                )
                .map_err(|e| AlgoError::Ledger {
                    message: format!("delete the row of empty account {addr}: {e}"),
                })?;
        }
        Ok(())
    }

    /// Configure (or disable, with `None`) the periodic "AccountUpdates
    /// telemetry event" (issue #1187). Callers resolve
    /// `enable_account_updates_stats`/`account_updates_stats_interval`
    /// from `algo_config::Local` once at node startup and call this before
    /// the live apply loop starts — see
    /// `crate::acctupdates_stats`'s module doc comment for the full
    /// go-parity mapping.
    pub fn configure_account_updates_stats(
        &mut self,
        cfg: Option<crate::acctupdates_stats::AccountUpdatesStatsConfig>,
    ) {
        self.acctupdates_stats = cfg;
        // A fresh gate so a reconfiguration (e.g. a config reload) doesn't
        // inherit a stale "last logged" timestamp from a prior interval.
        self.acctupdates_stats_gate = crate::acctupdates_stats::AccountUpdatesStatsGate::default();
    }

    /// Configure node-level retention overrides (issue #1354): callers
    /// resolve `max_block_history_lookback`/`archival` from
    /// `algo_config::Local` directly, and the catchpoint floor via
    /// `Local::stores_catchpoints()` + `catchpoint_file_history_length !=
    /// 0` gating `2 * catchpoint_interval` (mirroring go's
    /// `Ledger.calcMinCatchpointRoundsLookback`), once at node startup —
    /// same pattern as [`Self::configure_automatic_catchpoints`]/
    /// [`Self::configure_account_updates_stats`] just above. See
    /// [`crate::store_trait::RetentionConfig`]'s doc comment for the full
    /// semantics this feeds into `apply.rs`'s per-block pruning.
    pub fn configure_retention(&mut self, cfg: crate::store_trait::RetentionConfig) {
        self.retention = cfg;
    }

    /// Block until any in-flight automatic catchpoint export finishes.
    /// Not called by the live apply loop (which is deliberately
    /// fire-and-forget) — used by tests, and by
    /// [`Self::wait_for_pending_catchpoint_export_timeout`] once the wait
    /// is known to be short.
    pub fn wait_for_pending_catchpoint_export(&mut self) {
        if let Some(handle) = self.catchpoint_worker.take() {
            match handle.join() {
                Ok(label) => self.record_joined_catchpoint_label(label),
                Err(e) => {
                    tracing::warn!("automatic catchpoint export thread panicked: {e:?}");
                }
            }
        }
    }

    /// Persist a just-joined export thread's label (issue #824 theme 6),
    /// if it succeeded. Shared by every `catchpoint_worker` join site so
    /// [`Self::last_catchpoint_label`] reflects the most recent
    /// *successful* export, matching go's `Ledger.GetLastCatchpointLabel`
    /// (a failed export leaves the previously recorded label in place,
    /// exactly as go's `lastCatchpointLabel` field is only ever
    /// overwritten by `finishFirstStage` on success).
    fn record_joined_catchpoint_label(&self, label: Option<String>) {
        if let Some(label) = label {
            if let Err(e) = self.set_last_catchpoint_label(&label) {
                tracing::warn!(error = %e, "failed to persist last catchpoint label");
            }
        }
    }

    /// Graceful-shutdown hook (issue #794): wait for any in-flight
    /// automatic catchpoint export to finish, but give up after `timeout`
    /// rather than blocking the process's exit forever.
    ///
    /// Returns `true` if there was nothing pending or the pending export
    /// finished within `timeout`; returns `false` if the timeout was hit
    /// first, in which case the export thread is left running detached
    /// (its `JoinHandle` is *not* taken, so a later call can still observe
    /// and join it) and the caller should log a warning rather than treat
    /// this as fatal. Because [`writer::export_catchpoint_file`] now
    /// writes to a temp file and only `rename`s it into place on success
    /// (issue #794's other half), abandoning the wait here can at worst
    /// lose the newest catchpoint file being written — it can never leave
    /// a corrupt file at a previously-published path for a later restart
    /// or a peer's catchpoint download to observe.
    ///
    /// `JoinHandle::join` itself has no timeout variant, so this polls
    /// `JoinHandle::is_finished` on a short interval instead.
    pub fn wait_for_pending_catchpoint_export_timeout(
        &mut self,
        timeout: std::time::Duration,
    ) -> bool {
        const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(25);

        let Some(handle) = &self.catchpoint_worker else {
            return true;
        };
        if handle.is_finished() {
            self.wait_for_pending_catchpoint_export();
            return true;
        }

        let deadline = std::time::Instant::now() + timeout;
        loop {
            let Some(handle) = &self.catchpoint_worker else {
                return true;
            };
            if handle.is_finished() {
                self.wait_for_pending_catchpoint_export();
                return true;
            }
            if std::time::Instant::now() >= deadline {
                tracing::warn!(
                    ?timeout,
                    "automatic catchpoint export still running at shutdown timeout; \
                     exiting without waiting further (the in-progress file, if any, is \
                     written atomically so it can never be observed half-written)"
                );
                return false;
            }
            std::thread::sleep(
                POLL_INTERVAL.min(deadline.saturating_duration_since(std::time::Instant::now())),
            );
        }
    }

    /// Read the block header digest recorded for `round` in
    /// `blockdb.blocks`. Every committed round has a row here — real ones
    /// via `put_block`, synthesized ones via `flush_chain_state` — so this
    /// is a fast, always-populated indexed lookup, not a fallible
    /// best-effort read.
    fn block_header_digest_at_round(&self, round: u64) -> Result<[u8; 32], AlgoError> {
        // Through the span-aware getter (DIV-009): a span's own buffered
        // header is not in the file yet.
        let hdrdata: Vec<u8> =
            self.get_block_header_data(round)?
                .ok_or_else(|| AlgoError::Ledger {
                    message: format!("automatic catchpoint: no block header at round {round}"),
                })?;
        let header: BlockHeader =
            rmp_serde::from_slice(&hdrdata).map_err(|e| AlgoError::Ledger {
                message: format!("automatic catchpoint: decode block header at round {round}: {e}"),
            })?;
        Ok(algo_codec::compute_block_header_digest(&header).0)
    }

    /// Issue #1285: mirror go's `catchpointTracker.newBlock`
    /// (`ledger/catchpointtracker.go`) — latch
    /// [`Self::reenable_catchpoints_round`] exactly once, on the first
    /// committed block whose consensus params have
    /// `enable_catchpoints_with_sp_contexts == true`. go also latches on
    /// its `forceCatchpointFileWriting` test-only override, which
    /// algod-rust has no equivalent of and so does not model here.
    ///
    /// Deliberately called unconditionally from `commit_block` (not only
    /// when [`Self::catchpoint_auto`] is configured), matching go: the
    /// tracker always observes every block, independent of whether
    /// `CatchpointInterval` is even nonzero — only *consulting* the latch
    /// is gated on catchpoint generation being configured
    /// ([`Self::maybe_spawn_automatic_catchpoint`]).
    fn update_reenable_catchpoints_round(&mut self) {
        if self.reenable_catchpoints_round != 0 {
            return;
        }
        let Some(p) = algo_types::consensus_params_for_version(&self.protocol) else {
            return;
        };
        if !p.enable_catchpoints_with_sp_contexts {
            return;
        }
        // go: `StoreBalancesRound` falls back to `MaxBalLookback` when
        // `CatchpointLookback` is unset — same fallback used by
        // `maybe_spawn_automatic_catchpoint` just below.
        let lookback = if p.catchpoint_lookback != 0 {
            p.catchpoint_lookback
        } else {
            p.max_bal_lookback
        };
        self.reenable_catchpoints_round = self.current_round.0 + lookback;
    }

    /// Run the catchpoint stages this just-committed round calls for under
    /// the configured [`crate::catchpoint::AutoCatchpointConfig`], as go's
    /// `catchpointTracker` does per commit (issue #2748):
    ///
    /// - a first stage when `round + CatchpointLookback` is a catchpoint
    ///   round ([`crate::catchpoint::calculate_first_stage_rounds`], go
    ///   `finishFirstStage` + `generateCatchpointData`): the label
    ///   components and data file of the state at `round`, kept in
    ///   [`first_stage_dir_for_prefix`];
    /// - the catchpoint itself when `round` is a catchpoint round above
    ///   `CatchpointLookback` ([`crate::catchpoint::calculate_catchpoint_rounds`],
    ///   go `finishCatchpoint`): the first stage of `round -
    ///   CatchpointLookback`, if there is one, finished with this round's
    ///   block digest into the published file, then pruned with old files.
    ///
    /// The work runs on a background thread. The calling thread only reads
    /// the block digest and opens a read-only snapshot of the tracker
    /// (WAL readers do not block `self.conn`'s writer), pinned to this
    /// round by a first read. The thread first joins the previous one, so
    /// stages run in round order and none is skipped (go defers the commit
    /// while a data file is being written).
    fn maybe_spawn_automatic_catchpoint(&mut self) {
        let Some(cfg) = self.catchpoint_auto.clone() else {
            return;
        };
        let round = self.current_round.0;
        // Round 0 (genesis) is never committed by go's tracker, and a zero
        // interval means no catchpoints (defensive: the resolved config
        // never has one).
        if round == 0 || cfg.interval == 0 {
            return;
        }

        let (enable_sp_contexts, include_online_data, catchpoint_lookback) =
            match algo_types::consensus_params_for_version(&self.protocol) {
                Some(p) => (
                    p.enable_catchpoints_with_sp_contexts,
                    p.enable_catchpoints_with_online_accounts,
                    // go: `StoreBalancesRound` falls back to `MaxBalLookback`
                    // when `CatchpointLookback` is unset (pre-v33 protocols
                    // never set it) -- `ledger/catchupaccessor.go`.
                    if p.catchpoint_lookback != 0 {
                        p.catchpoint_lookback
                    } else {
                        p.max_bal_lookback
                    },
                ),
                None => (false, false, crate::catchpoint::DEFAULT_MAX_BAL_LOOKBACK),
            };

        // go `produceCommittingTask` for a one-round commit range
        // `(round - 1, round]`. The reenable latch (issue #1285) gates the
        // first stage: none is made before `EnableCatchpointsWithSPContexts`
        // is on, nor for a catchpoint round inside the `CatchpointLookback`
        // window after it turned on.
        let first_stage = crate::catchpoint::calculate_first_stage_rounds(
            round - 1,
            1,
            self.reenable_catchpoints_round,
            cfg.interval,
            catchpoint_lookback,
        )
        .0;
        // go `calculateCatchpointRounds`: never at or below the lookback,
        // where `balances_round` would underflow (issue #1054).
        let finish = !crate::catchpoint::calculate_catchpoint_rounds(
            round.max(catchpoint_lookback.saturating_add(1)),
            round,
            cfg.interval,
        )
        .is_empty();
        if !first_stage && !finish {
            return;
        }
        let Some(prefix) = self.db_prefix.clone() else {
            tracing::warn!(
                round,
                "automatic catchpoint generation is configured but this ledger is in-memory \
                 (no on-disk tracker file to snapshot); skipping"
            );
            return;
        };
        let stage_dir = first_stage_dir_for_prefix(&prefix);

        let digest = if finish {
            match self.block_header_digest_at_round(round) {
                Ok(d) => Some(d),
                Err(e) => {
                    tracing::warn!(round, error = %e, "automatic catchpoint: no block digest; skipping the catchpoint");
                    None
                }
            }
        } else {
            None
        };
        let snapshot = if first_stage {
            match open_catchpoint_snapshot(&prefix, round) {
                Ok(c) => Some(c),
                Err(e) => {
                    tracing::warn!(round, error = %e, "automatic catchpoint: no snapshot; skipping the first stage");
                    None
                }
            }
        } else {
            None
        };
        if digest.is_none() && snapshot.is_none() {
            return;
        }

        // A finished previous thread is joined here, so its label is
        // recorded now; a running one is joined by the new thread, which
        // then returns the newest label of the two.
        let mut previous = self.catchpoint_worker.take();
        if previous.as_ref().is_some_and(|h| h.is_finished()) {
            match previous.take().map(|h| h.join()) {
                Some(Ok(label)) => self.record_joined_catchpoint_label(label),
                Some(Err(e)) => {
                    tracing::warn!("automatic catchpoint export thread panicked: {e:?}")
                }
                None => {}
            }
        }
        let dir = cfg.dir.clone();
        let history_length = cfg.file_history_length;
        let first_stage_opts = crate::catchpoint::ExportOptions {
            balances_round: round,
            blocks_round: round + catchpoint_lookback,
            include_online_data,
            enable_sp_contexts,
            ..Default::default()
        };

        let spawned = std::thread::Builder::new()
            .name(format!("catchpoint-export-{round}"))
            .spawn(move || {
                let mut label = None;
                if let Some(handle) = previous {
                    match handle.join() {
                        Ok(l) => label = l,
                        Err(e) => {
                            tracing::warn!("automatic catchpoint export thread panicked: {e:?}")
                        }
                    }
                }
                if let Some(digest) = digest {
                    let balances_round = round - catchpoint_lookback;
                    let out_path = dir.join(crate::catchpoint::catchpoint_filename(round));
                    match finish_automatic_catchpoint(
                        &stage_dir,
                        balances_round,
                        round,
                        &digest,
                        &out_path,
                    ) {
                        Ok(Some(result)) => {
                            tracing::info!(
                                round,
                                label = %result.label,
                                size = result.file_size,
                                accounts = result.total_accounts,
                                "automatic catchpoint export complete"
                            );
                            label = Some(result.label);
                        }
                        // go `finishCatchpoint`: no first stage, no catchpoint.
                        Ok(None) => tracing::debug!(
                            round,
                            balances_round,
                            "automatic catchpoint: no first stage for this catchpoint round"
                        ),
                        Err(e) => {
                            tracing::warn!(round, error = %e, "automatic catchpoint export failed")
                        }
                    }
                    if let Err(e) = crate::catchpoint::prune_first_stages(&stage_dir, balances_round)
                    {
                        tracing::warn!(round, error = %e, "automatic catchpoint: pruning first stages failed");
                    }
                    // Still prune after a failure: an old, valid catchpoint
                    // set shouldn't accumulate unboundedly just because the
                    // newest generation attempt failed.
                    if let Err(e) = crate::catchpoint::prune_catchpoint_files(&dir, history_length)
                    {
                        tracing::warn!(round, error = %e, "automatic catchpoint: pruning old files failed");
                    }
                }
                if let Some(conn) = snapshot {
                    let data_path = crate::catchpoint::first_stage_data_path(&stage_dir, round);
                    let stored = crate::catchpoint::export_catchpoint_first_stage(
                        &conn,
                        &data_path,
                        &first_stage_opts,
                    )
                    .and_then(|first| crate::catchpoint::write_first_stage(&stage_dir, &first));
                    match stored {
                        Ok(()) => tracing::info!(round, "automatic catchpoint: first stage done"),
                        Err(e) => {
                            let _ = std::fs::remove_file(&data_path);
                            tracing::warn!(round, error = %e, "automatic catchpoint: first stage failed");
                        }
                    }
                }
                label
            });
        match spawned {
            Ok(handle) => self.catchpoint_worker = Some(handle),
            Err(e) => {
                tracing::warn!(round, error = %e, "automatic catchpoint: failed to spawn export thread");
            }
        }
    }

    /// Rollback the current block-level transaction, discarding all changes
    /// made since `begin_block`. Used by the replay CLI when `apply_block` fails.
    pub fn rollback_block(&mut self) -> Result<(), AlgoError> {
        let sql_rollback = self.exec_rollback();
        let tx_gone = self.abort_block_state(&sql_rollback);
        if let Err(e) = sql_rollback {
            // Transaction still open: state retained for a retry. Transaction
            // gone despite the error: state was restored above.
            if tx_gone && self.trie.is_some() {
                let _ = self.load_trie();
            }
            return Err(AlgoError::Ledger {
                message: format!("rollback block error: {e}"),
            });
        }

        // Reload the trie from the last committed state (DB was rolled back).
        if self.trie.is_some() {
            self.load_trie()?;
        }

        Ok(())
    }

    /// Capture the chain-level fields. `eager_protocol` clones the protocol
    /// now (scratch captures); the per-block snapshot leaves it copy-on-write.
    fn capture_chain_snapshot(&self, eager_protocol: bool) -> ChainSnapshot {
        ChainSnapshot {
            current_round: self.current_round,
            rewards_level: self.rewards_level,
            rewards_rate: self.rewards_rate,
            rewards_residue: self.rewards_residue,
            rewards_recalculation_round: self.rewards_recalculation_round,
            fee_sink: self.fee_sink,
            rewards_pool: self.rewards_pool,
            txn_counter: self.txn_counter,
            protocol: eager_protocol.then(|| self.protocol.clone()),
        }
    }

    fn apply_chain_snapshot(&mut self, c: ChainSnapshot) {
        self.current_round = c.current_round;
        self.rewards_level = c.rewards_level;
        self.rewards_rate = c.rewards_rate;
        self.rewards_residue = c.rewards_residue;
        self.rewards_recalculation_round = c.rewards_recalculation_round;
        self.fee_sink = c.fee_sink;
        self.rewards_pool = c.rewards_pool;
        self.txn_counter = c.txn_counter;
        if let Some(p) = c.protocol {
            self.protocol = p;
        }
    }

    /// Drop the delta-cache / group-tracer entries of rounds above
    /// `committed_round`: they belong to a block that never committed and must
    /// not be served (nor shadow a different block retried at the same round).
    /// `committed_round` is the ledger's committed round, so a cached round
    /// above it is by definition uncommitted; entries at or below it are kept.
    ///
    /// Window evictions already performed by the failed block's inserts are
    /// deliberately not undone (issue #1768): they only drop entries older
    /// than `round - window + 1`, and the retry of the same round (the chain
    /// cannot advance past a block that has not committed) evicts exactly the
    /// same ones, so no entry is ever served that would otherwise have been.
    fn discard_uncommitted_deltas(&mut self, committed_round: u64) {
        self.delta_cache.remove_after(committed_round);
        if let Some(t) = self.group_delta_tracer.as_mut() {
            t.remove_after(committed_round);
        }
    }

    /// Run the SQL ROLLBACK (test builds can inject a failure that leaves the
    /// transaction open, standing in for SQLITE_BUSY).
    fn exec_rollback(&mut self) -> rusqlite::Result<()> {
        #[cfg(test)]
        if self.fail_rollback_count > 0 {
            self.fail_rollback_count -= 1;
            return Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                Some("injected rollback failure".into()),
            ));
        }
        self.conn.execute_batch("ROLLBACK")
    }

    /// Complete an abort whose ROLLBACK failed earlier with the transaction
    /// still open (`pending_abort`): retry the ROLLBACK, restore the retained
    /// in-memory state and reload the trie. If it still fails, the ledger stays
    /// in the pending-abort state and the caller must NOT start or commit a
    /// block on top of the half-applied one.
    pub fn heal_pending_abort(&mut self) -> Result<(), AlgoError> {
        if !self.pending_abort {
            return Ok(());
        }
        let sql_rollback = self.exec_rollback();
        if !self.abort_block_state(&sql_rollback) {
            let detail = sql_rollback
                .err()
                .map_or_else(|| "transaction still open".to_string(), |e| e.to_string());
            return Err(AlgoError::Ledger {
                message: format!("previous block could not be rolled back: {detail}"),
            });
        }
        if self.trie.is_some() {
            self.load_trie()?;
        }
        Ok(())
    }

    /// Whether an earlier failed ROLLBACK left an aborted block open (see
    /// [`Self::begin_block`]); callers must treat a `begin_block` error in this
    /// state as a failed attempt, never fall back to non-transactional apply.
    pub fn has_pending_abort(&self) -> bool {
        self.pending_abort
    }

    /// Undo the in-memory effects of an aborted block after an SQL ROLLBACK
    /// attempt, but ONLY if the SQL transaction is really gone (the ROLLBACK
    /// succeeded, or the connection is back in autocommit). If the transaction
    /// is still open the database still holds the partially applied block, so
    /// memory must keep matching it: nothing is touched (snapshots retained,
    /// `in_block` stays true) and a retried `rollback_block` can complete.
    /// Returns whether the transaction is gone.
    fn abort_block_state(&mut self, sql_rollback: &rusqlite::Result<()>) -> bool {
        // Issue #1757: the SQL state is about to be (or was) rolled back.
        self.read_cache.clear();
        self.update_round_stamp = 0;
        let tx_gone = sql_rollback.is_ok() || self.conn.is_autocommit();
        if !tx_gone {
            // The next begin_block / commit_block completes the abort.
            self.pending_abort = true;
            return false;
        }
        self.pending_abort = false;
        // DIVERGENCE DIV-009: an aborted block's buffered archive rows are
        // dropped. Rows it already committed to the archive (its tracker
        // COMMIT failed afterwards) are removed again by `reconcile_orphans`.
        self.pending_archive.clear();
        self.span_staged_seq = None;
        self.reconcile_orphans();
        // Clear pre-mutation records -- they are for the aborted block.
        self.pre_mutations.clear();
        // Discard the aborted block's accumulated `accounttotals` delta
        // (issue #523) and touched-address set (issue #960): their account
        // writes were undone with the transaction.
        self.pending_totals_delta = AccountTotalsDelta::default();
        self.pending_online_touched.clear();
        self.pending_emptied.clear();
        // The in-memory lease table is not covered by the SQL transaction.
        if let Some(snapshot) = self.lease_snapshot.take() {
            if self.lease_table.replace_with(snapshot) {
                tracing::error!("lease undo journal still open at block abort; rolled it back");
            }
        }
        self.in_block = false;
        self.reset_span_txids();
        if let Some(snap) = self.chain_snapshot.take() {
            self.discard_uncommitted_deltas(snap.current_round.0);
            self.apply_chain_snapshot(snap);
        }
        true
    }

    /// Get the last committed round (for resume capability).
    ///
    /// Sole source: `acctrounds.acctbase` (Go's `accountsRound`).
    /// Apply mirrors `current_round` here via `flush_chain_state`;
    /// catchpoint cutover seeds it; the legacy `algod_rust_meta`
    /// cache was retired in G6 part 3 (TASK-107) — pre-existing rows
    /// are migrated into `acctrounds` by `migrate_off_algod_rust_meta`
    /// during open. Returns `None` only when the row doesn't exist
    /// (truly fresh / never-initialized DB).
    pub fn last_committed_round(&self) -> Result<Option<u64>, AlgoError> {
        let rnd: Option<i64> = self
            .conn
            .query_row_cached(
                "SELECT rnd FROM acctrounds WHERE id = 'acctbase'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| AlgoError::Ledger {
                message: format!("acctrounds query error: {e}"),
            })?;
        Ok(rnd.map(|v| v.max(0) as u64))
    }

    /// Highest round currently stored in the attached block database, or
    /// `None` if the table is empty.
    ///
    /// Used together with [`Self::last_committed_round`] to detect the
    /// cross-file split-commit gap documented on [`Self::open_split`]: if
    /// the tracker reports round `N` but `blockdb.blocks` only goes up to
    /// `M < N`, the tail block was not durably written. Callers can use
    /// the gap to decide between bailing out, refetching, or rolling
    /// forward.
    pub fn max_block_round_in_blockdb(&self) -> Result<Option<u64>, AlgoError> {
        // G6 part 3: filter out the synthesized header rows that
        // `initialize_meta_from_catchpoint` writes (empty `blkdata`).
        // Those rows exist only so `derive_chain_meta_from_latest_block`
        // has a header to read post-cutover-but-pre-lookback. They are
        // NOT real archived blocks, so they must not count here —
        // otherwise `reconcile_cross_file` would classify a freshly
        // catchpoint-imported ledger as `Consistent` and let relay /
        // follow / participate paths skip the lookback safety gate.
        //
        // SQLite `MAX()` over an empty filtered result returns NULL,
        // so collect into Option<i64>.
        // Reads the file only: a span's buffered rows (DIV-009) are not in it.
        debug_assert!(
            !self.in_block,
            "max_block_round_in_blockdb inside a block span"
        );
        let raw: Option<i64> = self
            .conn
            .query_row_cached(
                "SELECT MAX(rnd) FROM blockdb.blocks WHERE blkdata IS NOT NULL AND length(blkdata) > 0",
                [],
                |row| row.get(0),
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("max_block_round_in_blockdb query error: {e}"),
            })?;
        Ok(raw.map(|v| v as u64))
    }

    /// Result of cross-file (tracker vs `blockdb`) consistency checks
    /// at startup. See [`Self::reconcile_cross_file`].
    fn _consistency_state_doc(&self) {}

    /// Inspect the tracker / block-DB round pair and report the disk-
    /// layout state.
    ///
    /// Returns:
    /// - [`CrossFileState::Empty`] when no rounds have been committed yet
    ///   (fresh DB or post-`remove_ledger_files`).
    /// - [`CrossFileState::Consistent`] when the tracker round has a
    ///   matching row in `blockdb.blocks`, or `blockdb.blocks` is ahead
    ///   of the tracker.
    /// - [`CrossFileState::CatchpointOnly`] when the tracker has rounds
    ///   but `blockdb.blocks` is fully empty — the legitimate shape
    ///   after a standalone `catchpoint import`.
    /// - [`CrossFileState::BlockBehind`] when the tracker round is
    ///   missing from `blockdb.blocks` even though `blockdb.blocks` has
    ///   other rows — the cross-file split-commit hazard documented on
    ///   [`Self::open_split`]. The caller must backfill the missing
    ///   block(s) or refuse to start.
    pub fn reconcile_cross_file(&self) -> Result<CrossFileState, AlgoError> {
        let tracker = self.last_committed_round()?;
        let block_max = self.max_block_round_in_blockdb()?;
        let state = match (tracker, block_max) {
            (None, _) => CrossFileState::Empty,
            // Tracker reports round 0 with no blocks committed — fresh
            // DB just after schema creation, not a gap.
            (Some(0), None) => CrossFileState::Empty,
            // Tracker has rounds but blockdb is completely empty.
            // Catchpoint import shape; not a crash hazard, but callers
            // that need blocks should reject it.
            (Some(t), None) => CrossFileState::CatchpointOnly { tracker_round: t },
            // Tracker behind blockdb (block stored before tracker apply
            // committed — happens during sync). Not the hazard.
            (Some(t), Some(b)) if t <= b => CrossFileState::Consistent { round: t },
            // Tracker ahead of blockdb max with at least one stored
            // block. The row for the tracker round itself is missing —
            // double-check, since a previous run may have committed the
            // exact round but pruned older ones.
            (Some(t), Some(b)) => {
                // Mirror `max_block_round_in_blockdb`'s payload filter:
                // a synthesized catchpoint-seed row (empty `blkdata`)
                // is not a real archived block and must not satisfy
                // the row-present check.
                debug_assert!(!self.in_block, "reconcile_cross_file inside a block span");
                let row_present: bool = self
                    .conn
                    .query_row_cached(
                        "SELECT EXISTS(SELECT 1 FROM blockdb.blocks \
                         WHERE rnd = ?1 AND blkdata IS NOT NULL AND length(blkdata) > 0)",
                        params![t as i64],
                        |row| row.get(0),
                    )
                    .map_err(|e| AlgoError::Ledger {
                        message: format!("reconcile_cross_file row probe error: {e}"),
                    })?;
                if row_present {
                    CrossFileState::Consistent { round: t }
                } else {
                    CrossFileState::BlockBehind {
                        tracker_round: t,
                        block_max_round: b,
                    }
                }
            }
        };
        Ok(state)
    }

    /// Check whether the `accounttotals` row has been populated —
    /// either by the catchpoint importer or by
    /// [`put_account_totals_seed`]. Used by the mixed-cluster relay
    /// bootstrap as the "already seeded" sentinel; presence of the
    /// row is the safe check even for networks whose online stake is
    /// legitimately zero (where `online_stake()` returns Ok(0) from
    /// both a populated and an empty table).
    pub fn has_account_totals(&self) -> Result<bool, AlgoError> {
        let count: i64 = self
            .conn
            .query_row_cached(
                "SELECT COUNT(*) FROM accounttotals WHERE id = ''",
                [],
                |row| row.get(0),
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("query accounttotals count error: {e}"),
            })?;
        Ok(count > 0)
    }

    /// Discard any `accounttotals` delta accumulated so far in the current
    /// block (issue #523's [`AccountTotalsDelta`]) without flushing it.
    ///
    /// Used by [`crate::genesis::seed_account_totals_from_genesis`]: the
    /// genesis allocations it seeds were written via `set_account` (which
    /// accumulates a delta), but the seed row it writes already reflects
    /// those same accounts directly, so the accumulated delta would
    /// double-count them if left to flush at the next `commit_block`.
    pub fn discard_pending_account_totals_delta(&mut self) {
        self.pending_totals_delta = AccountTotalsDelta::default();
    }

    /// Seed the `accounttotals` row from genesis-time totals (PLAN-32
    /// / TASK-95). A brand-new ledger has no `accounttotals` row at all
    /// until something writes one, so the mixed-cluster relay would
    /// otherwise see `online_stake() == 0` on every call, which breaks
    /// `Certificate::authenticate`'s `circulation()` lookup. As of issue
    /// #523, `apply_block` maintains this row incrementally after genesis
    /// (`set_account`/`remove_account` accumulate a delta, flushed here in
    /// `commit_block`'s call to `flush_pending_account_totals_delta`), so
    /// this seed only needs to establish the correct round-0 baseline.
    ///
    /// Per-status reward-unit columns are seeded from the caller (go's
    /// `AccountTotals.RewardUnits()` feeds the per-round rewards-level
    /// advance); the rewards-level column is left zero (genesis level).
    ///
    /// Safe to call multiple times; it `INSERT OR REPLACE`s the row.
    #[allow(clippy::too_many_arguments)]
    pub fn put_account_totals_seed(
        &mut self,
        online_money: u64,
        online_reward_units: u64,
        offline_money: u64,
        offline_reward_units: u64,
        not_participating_money: u64,
        not_participating_reward_units: u64,
    ) -> Result<(), AlgoError> {
        self.conn
            .execute_cached(
                "INSERT OR REPLACE INTO accounttotals(id, online, onlinerewardunits, \
                 offline, offlinerewardunits, notparticipating, \
                 notparticipatingrewardunits, rewardslevel) \
                 VALUES('', ?1, ?2, ?3, ?4, ?5, ?6, 0)",
                params![
                    online_money as i64,
                    online_reward_units as i64,
                    offline_money as i64,
                    offline_reward_units as i64,
                    not_participating_money as i64,
                    not_participating_reward_units as i64,
                ],
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("put_account_totals_seed error: {e}"),
            })?;
        Ok(())
    }

    /// Query the total online stake from the `accounttotals` table.
    ///
    /// Returns the `online` column (total microAlgos of all online accounts)
    /// from the `accounttotals` row with `id = ''`. This is the value used by
    /// go-algorand for circulation / committee membership checks.
    ///
    /// Returns `Ok(0)` if the table is empty or the row is missing (e.g.,
    /// fresh database before catchpoint import).
    pub fn online_stake(&self) -> Result<u64, AlgoError> {
        let result: Option<i64> = self
            .conn
            .query_row_cached(
                "SELECT online FROM accounttotals WHERE id = ''",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| AlgoError::Ledger {
                message: format!("query accounttotals error: {e}"),
            })?;
        Ok(result.unwrap_or(0).max(0) as u64)
    }

    /// Query the total *participating* money from the `accounttotals` table.
    ///
    /// Returns `online + offline` (microAlgos) from the `accounttotals` row with
    /// `id = ''` — go's `AccountTotals.Participating()` (`Online.Money +
    /// Offline.Money`, excluding NotParticipating). This is the `total_money`
    /// value reported by the `/v2/ledger/supply` endpoint.
    ///
    /// Returns `Ok(0)` if the table is empty or the row is missing.
    pub fn participating_money(&self) -> Result<u64, AlgoError> {
        let result: Option<(i64, i64)> = self
            .conn
            .query_row_cached(
                "SELECT online, offline FROM accounttotals WHERE id = ''",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| AlgoError::Ledger {
                message: format!("query accounttotals participating money error: {e}"),
            })?;
        let (online, offline) = result.unwrap_or((0, 0));
        Ok((online.max(0) as u64).saturating_add(offline.max(0) as u64))
    }

    /// Query the total reward units from the `accounttotals` table.
    ///
    /// Returns `onlinerewardunits + offlinerewardunits` from the
    /// `accounttotals` row with `id = ''` — go's `AccountTotals.RewardUnits()`
    /// (`Online.RewardUnits + Offline.RewardUnits`, excluding NotParticipating).
    /// This is the divisor in the per-round rewards-level advance.
    ///
    /// Returns `Ok(0)` if the table is empty or the row is missing.
    pub fn total_reward_units(&self) -> Result<u64, AlgoError> {
        let result: Option<(i64, i64)> = self
            .conn
            .query_row_cached(
                "SELECT onlinerewardunits, offlinerewardunits FROM accounttotals WHERE id = ''",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|e| AlgoError::Ledger {
                message: format!("query accounttotals reward units error: {e}"),
            })?;
        let (online, offline) = result.unwrap_or((0, 0));
        Ok((online.max(0) as u64).saturating_add(offline.max(0) as u64))
    }

    /// Compute the current `accounttotals` aggregate as
    /// [`crate::state_delta::AccountTotals`] (issue #586), including this
    /// block's not-yet-flushed `pending_totals_delta` and this round's
    /// rewards-level bump.
    ///
    /// This is a read-only peek used by
    /// [`crate::apply::apply_block_with_delta_mode`] to populate
    /// `StateDelta::totals` *mid-block*, before `commit_block` has run
    /// [`Self::flush_pending_account_totals_delta`] to persist the same
    /// arithmetic into the row. Deliberately reimplements that function's
    /// formula independently (see its doc comment for the derivation from
    /// go's `roundCowState.CalculateTotals`/`AccountTotals.ApplyRewards`)
    /// rather than sharing code with it, so a bug in this peek can never
    /// perturb the tested persist path that `commit_block` depends on.
    ///
    /// Returns [`AccountTotals::default`] (all-zero) if the `accounttotals`
    /// row hasn't been seeded yet (fresh/catchpoint-only ledger) — matching
    /// [`Self::online_stake`]/[`Self::participating_money`]'s same
    /// "unseeded ⇒ zero" convention, and if the query itself fails (should
    /// not happen outside catastrophic DB corruption) — this is an
    /// infallible accessor by design (mirroring `rewards_level()` and
    /// friends), so a freak SQL error degrades to zero totals rather than
    /// panicking or forcing a `Result` onto every caller.
    pub fn account_totals(&self) -> crate::state_delta::AccountTotals {
        use crate::state_delta::{AccountTotals, AlgoCount};
        let row: Option<(i64, i64, i64, i64, i64, i64, i64)> = self
            .conn
            .query_row_cached(
                "SELECT online, onlinerewardunits, offline, offlinerewardunits, \
                 notparticipating, notparticipatingrewardunits, rewardslevel \
                 FROM accounttotals WHERE id = ''",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .optional()
            .unwrap_or(None);
        let Some((online, online_ru, offline, offline_ru, notpart, notpart_ru, row_level)) = row
        else {
            return AccountTotals::default();
        };
        let delta = self.pending_totals_delta;
        let new_level = self.rewards_level;
        let row_level_u = row_level.max(0) as u64;
        let level_delta = new_level.saturating_sub(row_level_u) as i128;
        let online_rewards_bump = online_ru as i128 * level_delta;
        let offline_rewards_bump = offline_ru as i128 * level_delta;
        let clamp =
            |base: i64, d: i128| -> u64 { (base as i128 + d).clamp(0, i64::MAX as i128) as u64 };
        AccountTotals {
            online: AlgoCount {
                money: clamp(online, online_rewards_bump + delta.online_money),
                reward_units: clamp(online_ru, delta.online_reward_units),
            },
            offline: AlgoCount {
                money: clamp(offline, offline_rewards_bump + delta.offline_money),
                reward_units: clamp(offline_ru, delta.offline_reward_units),
            },
            not_participating: AlgoCount {
                money: clamp(notpart, delta.not_participating_money),
                reward_units: clamp(notpart_ru, delta.not_participating_reward_units),
            },
            rewards_level: new_level,
        }
    }

    /// Query the online supply for a specific round from the
    /// `onlineroundparamstail` table.
    ///
    /// The `data` column contains msgpack-encoded `OnlineRoundParamsData`
    /// with codec key `"online"` holding the online supply for that round.
    ///
    /// Returns `Ok(None)` if the round is not in the tail table.
    pub fn online_supply_at_round(&self, round: u64) -> Result<Option<u64>, AlgoError> {
        let data: Option<Vec<u8>> = self
            .conn
            .query_row_cached(
                "SELECT data FROM onlineroundparamstail WHERE rnd = ?1",
                params![round as i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| AlgoError::Ledger {
                message: format!("query onlineroundparamstail error: {e}"),
            })?;

        let data = match data {
            Some(d) => d,
            None => return Ok(None),
        };

        // Parse msgpack to extract the "online" field.
        let value: rmpv::Value =
            rmpv::decode::read_value(&mut &data[..]).map_err(|e| AlgoError::Ledger {
                message: format!("decode onlineroundparamstail msgpack error: {e}"),
            })?;

        if let Some(map) = value.as_map() {
            for (k, v) in map {
                if k.as_str() == Some("online") {
                    return Ok(Some(v.as_u64().unwrap_or(0)));
                }
            }
        }
        Ok(Some(0))
    }

    /// Record the total online stake for `round` in the per-round online-supply
    /// tail (`onlineroundparamstail`), keyed by round.
    ///
    /// Mirrors the shape go-algorand persists in `OnlineRoundParamsData`
    /// (`ledger/acctonline.go`) -- a msgpack map with the `"online"` key read
    /// back by [`Self::online_supply_at_round`]. Low-level primitive used by
    /// both catchpoint import (`catchpoint/importer.rs`) and the live writer
    /// [`Self::record_online_supply_snapshot`] invoked from every
    /// [`Self::commit_block`] (issue #519); also usable directly to
    /// backfill/seed known per-round snapshots in tests.
    pub fn put_online_supply_at_round(&self, round: u64, online: u64) -> Result<(), AlgoError> {
        self.put_online_round_params(round, online, 0, "")
    }

    /// Record go's `OnlineRoundParamsData{OnlineSupply, RewardsLevel,
    /// CurrentProtocol}` (`ledger/ledgercore/totals.go`) for `round` in
    /// `onlineroundparamstail`, encoded as go does
    /// ([`encode_online_round_params_data`]). go appends it per block in
    /// `onlineAccounts.newBlock` (`ledger/acctonline.go`) from the block's
    /// totals and `CurrentProtocol`; the rows are hashed into a catchpoint
    /// label (issue #2748).
    pub fn put_online_round_params(
        &self,
        round: u64,
        online: u64,
        rewards_level: u64,
        proto: &str,
    ) -> Result<(), AlgoError> {
        let data = encode_online_round_params_data(online, rewards_level, proto);
        self.conn
            .execute_cached(
                "INSERT OR REPLACE INTO onlineroundparamstail (rnd, data) VALUES (?1, ?2)",
                params![round as i64, data],
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("insert onlineroundparamstail error: {e}"),
            })?;
        Ok(())
    }

    /// Delete all `onlineroundparamstail` rows for rounds strictly older than
    /// `before_round`.
    ///
    /// Mirrors go-algorand's `AccountsPruneOnlineRoundParams`
    /// (`ledger/store/trackerdb/sqlitedriver/accountsV2.go`): `DELETE FROM
    /// onlineroundparamstail WHERE rnd < ?`.
    fn prune_online_supply_before(&self, before_round: u64) -> Result<(), AlgoError> {
        self.conn
            .execute_cached(
                "DELETE FROM onlineroundparamstail WHERE rnd < ?1",
                params![before_round as i64],
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("prune onlineroundparamstail error: {e}"),
            })?;
        Ok(())
    }

    /// Append the current round's online-supply snapshot to
    /// `onlineroundparamstail` and prune snapshots that have fallen outside
    /// the `MaxBalLookback` retention window. Called from every
    /// [`Self::commit_block`] (issue #519) so the table is a live, bounded
    /// history rather than something only catchpoint import populates.
    ///
    /// Retention is based on go-algorand's `onlineAccounts.commitRound`
    /// (`ledger/acctonline.go`): `onlineAccountsForgetBefore = (newBase +
    /// 1).SubSaturate(MaxBalLookback)`. Read literally that keeps rows
    /// `>= round + 1 - MaxBalLookback`, one round short of the exact
    /// lookback round `agreement.BalanceRound`/`round - MaxBalLookback`
    /// needs. Go gets away with the literal formula because `newBase` is
    /// the *durably committed* round, which trails the live agreement
    /// round by at least one round of deferred-commit lag (see the
    /// `dcc.newBase()`/`ao.cachedDBRoundOnline` bookkeeping in the same
    /// file) -- so by the time go prunes, the round it needs has already
    /// been retained by that lag. `commit_block` here writes and prunes
    /// synchronously for every round with no such lag, so `newBase` here
    /// *is* `round`; reusing go's formula verbatim prunes the exact
    /// lookback round in the same commit that would have served it
    /// (issue #529). Issue #2697: go's `newBase` is in fact
    /// `committedRound - MaxAcctLookback`, so the horizon is now
    /// [`Self::online_history_forget_before`]
    /// (`round + 1 - MaxAcctLookback - MaxBalLookback`, never later than
    /// `round - MaxBalLookback`), shared with the `onlineaccounts` pruning.
    /// This crate's catchpoint export
    /// (`ExportOptions::online_horizon_round`, `catchpoint/writer.rs`)
    /// keeps go's literal formula, which is correct there since a
    /// catchpoint always describes an already-durable round.
    ///
    /// Go additionally extends retention to cover the state-proof voters
    /// lookback (`ao.voters.lowestRound`) when that is smaller than the
    /// `MaxBalLookback` cutoff. algod-rust does not yet track state-proof
    /// voter history in this table, so only the `MaxBalLookback` bound is
    /// applied here; revisit if/when voter-lookback tracking lands.
    fn record_online_supply_snapshot(&self) -> Result<(), AlgoError> {
        let round = self.current_round.0;
        let online = self.online_stake()?;
        // go `onlineAccounts.newBlock`: `delta.Totals.Online.Money`,
        // `delta.Totals.RewardsLevel` (the block's) and `blk.CurrentProtocol`.
        self.put_online_round_params(round, online, self.rewards_level, &self.protocol)?;

        // Issue #2697: the same horizon as `onlineaccounts` (go prunes both
        // with `onlineAccountsForgetBefore`).
        let forget_before = self.online_history_forget_before(round);
        self.prune_online_supply_before(forget_before)
    }

    /// Append per-account online-status snapshot rows to `onlineaccounts`
    /// for every address touched during this round, and prune rows that
    /// have fallen outside the `MaxBalLookback` retention window. Called
    /// from every [`Self::commit_block`] (issue #960) so the table is a
    /// live, bounded per-account history rather than something only
    /// catchpoint import populates.
    ///
    /// Mirrors go-algorand's `onlineAccounts.newBlockImpl` collecting
    /// `delta.Accts` (the block's touched-account deltas) and
    /// `onlineAccountsNewRoundImpl`'s per-address decision
    /// (`ledger/acctdeltas.go`): for each address touched this round,
    /// compare its new status/data against the most recently stored
    /// `onlineaccounts` row (regardless of round) for that address --
    ///
    /// - No previous row and the account is now online -> insert a new row.
    /// - No previous row and the account is not online -> nothing to record.
    /// - A previous row exists and the account is (still) online -> insert a
    ///   new row only if the online-relevant data actually changed (skips a
    ///   write when, e.g., an unrelated resource-only transaction happened
    ///   to touch the account without changing its status/balance/voting
    ///   data).
    /// - A previous row exists and the account is now offline -> insert a
    ///   "zero" marker row (matching go's `InsertOnlineAccount` with a zero
    ///   `BaseOnlineAccountData`), unless the previous row was already such
    ///   a marker (both old and new are offline: nothing changed, skip).
    ///
    /// Round-window retention is [`Self::online_history_forget_before`],
    /// shared with [`Self::record_online_supply_snapshot`] (issues #529,
    /// #2697): go's horizon is computed from its lagging tracker base
    /// `committedRound - MaxAcctLookback`.
    fn record_online_account_history(&mut self) -> Result<(), AlgoError> {
        let round = self.current_round.0;
        let touched = std::mem::take(&mut self.pending_online_touched);

        for addr in touched {
            let new_account = self.get_account(&addr).unwrap_or_default();
            let new_online = new_account.status == AccountStatus::Online;

            let prev_blob: Option<Vec<u8>> = self
                .conn
                .query_row_cached(
                    ONLINE_ACCOUNT_LATEST_SQL,
                    params![addr.0.as_slice()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| AlgoError::Ledger {
                    message: format!("record_online_account_history: query latest row error: {e}"),
                })?;

            match prev_blob {
                None => {
                    if new_online {
                        self.insert_online_account_row(&addr, round, &new_account)?;
                    }
                    // else: never had online history and still isn't online
                    // -- nothing to record, matching go's `prevAcct.Ref ==
                    // nil && newStatus != Online` skip.
                }
                Some(blob) => {
                    let prev_account =
                        decode_online_account_data(&blob).map_err(|e| AlgoError::Ledger {
                            message: format!(
                                "record_online_account_history: decode latest row error: {e}"
                            ),
                        })?;
                    if new_online {
                        // Compare only the `BaseOnlineAccountData`-equivalent
                        // subset (not full `AccountData` equality) so an
                        // unrelated field change (e.g. an asset opt-in)
                        // doesn't spuriously look like a voting-data change.
                        if to_base_online_account_data(&prev_account)
                            != to_base_online_account_data(&new_account)
                        {
                            self.insert_online_account_row(&addr, round, &new_account)?;
                        }
                    } else if !is_voting_empty(&prev_account) {
                        // Was online (or otherwise carried voting data)
                        // before, offline now -- record the transition with
                        // a zero marker row, matching go's "delete by
                        // inserting a zero entry".
                        self.insert_online_account_row(&addr, round, &AccountData::default())?;
                    }
                    // else: both old and new are offline markers -- skip.
                }
            }
        }

        let forget_before = self.online_history_forget_before(round);
        self.prune_online_account_history_before(forget_before)
    }

    /// Seed one `onlineaccounts` history row for `addr` at `round` (what the
    /// live writer [`Self::record_online_account_history`] and catchpoint
    /// import record). For tests and backfills that need an account to have
    /// been online at a past round, e.g. before a balance-round lookback.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn put_online_account_at_round(
        &self,
        addr: &Address,
        round: u64,
        account: &AccountData,
    ) -> Result<(), AlgoError> {
        self.insert_online_account_row(addr, round, account)
    }

    /// Insert (or replace, for an idempotent re-run within the same round) a
    /// single `onlineaccounts` history row for `addr` at `round`, keeping
    /// `normalizedonlinebalance`/`votelastvalid` in sync with `account`.
    fn insert_online_account_row(
        &self,
        addr: &Address,
        round: u64,
        account: &AccountData,
    ) -> Result<(), AlgoError> {
        let nob = account_nob_i64(account);
        let data = encode_online_account_data(account);
        self.conn
            .execute_cached(
                "INSERT INTO onlineaccounts \
                 (address, updround, normalizedonlinebalance, votelastvalid, data) \
                 VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(address, updround) DO UPDATE SET \
                     normalizedonlinebalance = excluded.normalizedonlinebalance, \
                     votelastvalid = excluded.votelastvalid, \
                     data = excluded.data",
                params![
                    addr.0.as_slice(),
                    round as i64,
                    nob,
                    account.vote_last_valid as i64,
                    data,
                ],
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("insert_online_account_row error: {e}"),
            })?;
        Ok(())
    }

    /// Prune `onlineaccounts` rows that have fallen outside the retention
    /// window, matching go-algorand's `onlineAccountsDelete`
    /// (`ledger/store/trackerdb/sqlitedriver/accountsV2.go`): among rows
    /// older than `forget_before`, keep at most the single most recent one
    /// per address -- and even that one only if it represents an online
    /// (non-empty-voting-data) snapshot, since an offline marker older than
    /// the window carries no information a lookback query still needs (a
    /// miss already answers "offline").
    fn prune_online_account_history_before(&self, forget_before: u64) -> Result<(), AlgoError> {
        // Step 1: for each address, delete every row older than the window
        // except the single most recent one (still older than the window).
        self.conn
            .execute_cached(
                "DELETE FROM onlineaccounts \
                 WHERE updround < ?1 \
                 AND updround < ( \
                     SELECT MAX(updround) FROM onlineaccounts AS o2 \
                     WHERE o2.address = onlineaccounts.address AND o2.updround < ?1 \
                 )",
                params![forget_before as i64],
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("prune_online_account_history_before step1 error: {e}"),
            })?;

        // Step 2: at most one row per address now remains older than the
        // window. Drop it too if it's an offline marker.
        let mut to_delete: Vec<(Vec<u8>, i64)> = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT address, updround, data FROM onlineaccounts WHERE updround < ?1")
                .map_err(|e| AlgoError::Ledger {
                    message: format!("prune_online_account_history_before prepare error: {e}"),
                })?;
            let rows = stmt
                .query_map(params![forget_before as i64], |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                })
                .map_err(|e| AlgoError::Ledger {
                    message: format!("prune_online_account_history_before query error: {e}"),
                })?;
            for row in rows {
                let (addr_bytes, updround, data) = row.map_err(|e| AlgoError::Ledger {
                    message: format!("prune_online_account_history_before read row error: {e}"),
                })?;
                let account = decode_online_account_data(&data).map_err(|e| AlgoError::Ledger {
                    message: format!("prune_online_account_history_before decode error: {e}"),
                })?;
                if is_voting_empty(&account) {
                    to_delete.push((addr_bytes, updround));
                }
            }
        }
        for (addr_bytes, updround) in to_delete {
            self.conn
                .execute_cached(
                    "DELETE FROM onlineaccounts WHERE address = ?1 AND updround = ?2",
                    params![addr_bytes, updround],
                )
                .map_err(|e| AlgoError::Ledger {
                    message: format!("prune_online_account_history_before delete error: {e}"),
                })?;
        }
        Ok(())
    }

    /// Returns the total online stake to report as "circulation" at `round`:
    /// the per-round snapshot from [`Self::online_supply_at_round`] (an error
    /// when the round has none, as go's `roundParamsOffset`, issue #2701),
    /// minus the stake behind participation keys that will have expired by
    /// `vote_rnd` when the current protocol's `exclude_expired_circulation`
    /// is set.
    ///
    /// This is the single accessor behind both agreement's lookback-round
    /// circulation query (`AgreementLedgerBridge::circulation`, used for
    /// sortition/committee sizing) and `GET /v2/ledger/supply`'s `online-stake`
    /// field -- mirrors go-algorand's `onlineAccounts.onlineCirculation`
    /// (`ledger/acctonline.go`): `rnd` is the round the total is drawn from,
    /// `vote_rnd` is the round agreement is voting for (a `VoteLastValid`
    /// strictly less than `vote_rnd` counts as expired). Go skips the
    /// subtraction entirely for `rnd == 0` (the first `MaxBalLookback`
    /// rounds still use genesis balances); this mirrors that.
    ///
    /// Go computes the expired-stake subtraction from the exact historical
    /// online-account snapshot at `rnd`. algod-rust does not yet persist a
    /// live per-account online history (only catchpoint import populates
    /// `onlineaccounts`), so -- consistent with this function's existing
    /// current-aggregate fallback for the total itself -- the expired-stake
    /// scan reads the *current* `accountbase` online-account set via
    /// [`Self::expired_online_stake`] rather than a `rnd`-historical one.
    ///
    /// `total` and `expired` are drawn from two independently-maintained
    /// bookkeeping paths -- `accounttotals`'s incrementally-updated
    /// aggregate vs. a fresh per-account rewards-applied scan -- which can
    /// disagree by a small amount when reward accrual has been applied to
    /// one but not yet folded into the other (live-verified while adding
    /// this exclusion: issue #518). Go's own `OverflowTracker.SubA` assumes
    /// both figures come from one consistent snapshot and never diverge;
    /// algod-rust's two-path approximation cannot make that same guarantee,
    /// so unlike go this saturates at 0 rather than erroring -- a
    /// public REST endpoint must never 500 over bookkeeping skew between
    /// two otherwise-correct internal figures.
    pub fn online_circulation_at_round(&self, round: u64, vote_rnd: u64) -> Result<u64, AlgoError> {
        // Issue #2701: no fallback. go's `onlineCirculation` -> `onlineTotals`
        // -> `roundParamsOffset` returns a `RoundOffsetError` for a round
        // outside the retained online-round-params window
        // (`ledger/acctonline.go`); answering with the current aggregate
        // instead weighed sortition against the wrong total.
        let Some(total) = self.online_supply_at_round(round)? else {
            return Err(AlgoError::Ledger {
                message: format!(
                    "online circulation: round {round} is not in the online round params \
                     history (go: RoundOffsetError)"
                ),
            });
        };
        self.exclude_expired_from_total(total, round, vote_rnd)
    }

    /// `total` less the stake of accounts whose keys are expired by `vote_rnd`
    /// (go `onlineCirculation`'s `expiredOnlineCirculation` subtraction).
    fn exclude_expired_from_total(
        &self,
        total: u64,
        round: u64,
        vote_rnd: u64,
    ) -> Result<u64, AlgoError> {
        let exclude_expired = algo_types::consensus::consensus_params_for_version(&self.protocol)
            .map(|p| p.exclude_expired_circulation)
            .unwrap_or(false);
        if !exclude_expired || round == 0 {
            return Ok(total);
        }

        // Issue #1654: go's `expiredOnlineCirculation(rnd, voteRnd)` sums the
        // stake (rewards applied at `rnd`'s level) of the accounts that were
        // online *at round `rnd`* and whose keys are expired by `voteRnd` --
        // historical, not today's accountbase. Using the current state made
        // the circulation (and so every sortition weight) drift from go's by
        // a few accounts' stake, failing a catchup certificate quorum by one
        // vote (live soaks 36926581071 / 36961924125). Fall back to the
        // current-state scan only if the history query fails.
        let expired = match self.expired_online_stake_at_round(round, vote_rnd) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    round,
                    "expired_online_stake_at_round failed; falling back to the current-state scan"
                );
                self.expired_online_stake(vote_rnd)?
            }
        };
        Ok(total.saturating_sub(expired))
    }

    /// The online supply at `round` derived from the `onlineaccounts`
    /// history: the stake (rewards pending at `round`'s level folded in) of
    /// every account whose latest row at or before `round` is a real online
    /// row. `None` when the history holds no row at or before `round` at all
    /// (nothing to derive from).
    fn derive_online_supply_from_history(&self, round: u64) -> Result<Option<u64>, AlgoError> {
        let rewards_level = self.rewards_level_at(round)?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT o.data FROM onlineaccounts o \
                 WHERE o.updround = (SELECT MAX(i.updround) FROM onlineaccounts i \
                                     WHERE i.address = o.address AND i.updround <= ?1)",
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("prepare derive_online_supply_from_history error: {e}"),
            })?;
        let rows = stmt
            .query_map(params![round as i64], |row| row.get::<_, Vec<u8>>(0))
            .map_err(|e| AlgoError::Ledger {
                message: format!("query derive_online_supply_from_history error: {e}"),
            })?;
        let mut count = 0u64;
        let mut total: u128 = 0;
        for row in rows {
            let data = row.map_err(|e| AlgoError::Ledger {
                message: format!("read derive_online_supply_from_history row error: {e}"),
            })?;
            count += 1;
            let acct = decode_online_account_data(&data)?;
            if acct.status != AccountStatus::Online {
                continue;
            }
            let pending = if rewards_level >= acct.rewards_base {
                crate::rewards::compute_pending_rewards(&acct, rewards_level)?
            } else {
                0
            };
            total += acct.micro_algos as u128 + pending as u128;
        }
        Ok((count > 0).then_some(total.min(u64::MAX as u128) as u64))
    }

    /// Sum the stake -- with the rewards pending at `round`'s rewards level
    /// folded in (go's `MicroAlgosWithRewards`) -- of every account whose
    /// latest `onlineaccounts` row at or before `round` is a real online row
    /// with a nonzero `VoteLastValid` strictly below `vote_rnd`.
    ///
    /// Mirrors go's `onlineAccounts.expiredOnlineCirculation(rnd, voteRnd)` /
    /// `onlineAcctsExpiredByRound` (`ledger/acctonline.go`).
    fn expired_online_stake_at_round(&self, round: u64, vote_rnd: u64) -> Result<u64, AlgoError> {
        let rewards_level = self
            .get_block_header_data(round)
            .ok()
            .flatten()
            .and_then(|hdr| BlockHeader::decode_from_bytes(&hdr).ok())
            .map(|hdr| hdr.rewards_level)
            .unwrap_or_else(|| self.rewards_level());

        let mut stmt = self
            .conn
            .prepare(
                "SELECT o.data FROM onlineaccounts o                  WHERE o.votelastvalid != 0 AND o.votelastvalid < ?2                    AND o.updround = (SELECT MAX(i.updround) FROM onlineaccounts i                                      WHERE i.address = o.address AND i.updround <= ?1)",
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("prepare expired_online_stake_at_round query error: {e}"),
            })?;
        let rows = stmt
            .query_map(params![round as i64, vote_rnd as i64], |row| {
                row.get::<_, Vec<u8>>(0)
            })
            .map_err(|e| AlgoError::Ledger {
                message: format!("query expired_online_stake_at_round error: {e}"),
            })?;

        let mut expired_stake: u64 = 0;
        for row in rows {
            let data = row.map_err(|e| AlgoError::Ledger {
                message: format!("read expired_online_stake_at_round row error: {e}"),
            })?;
            let mut account = decode_online_account_data(&data).map_err(|e| AlgoError::Ledger {
                message: format!("decode expired_online_stake_at_round account error: {e}"),
            })?;
            // A zero marker row (account went offline) has no stake.
            if account.vote_last_valid == 0 || vote_rnd <= account.vote_last_valid {
                continue;
            }
            if rewards_level >= account.rewards_base {
                crate::rewards::apply_rewards(&mut account, rewards_level)?;
            }
            expired_stake = expired_stake
                .checked_add(account.micro_algos)
                .ok_or_else(|| AlgoError::Ledger {
                    message: "expired_online_stake_at_round: overflow totaling expired stake"
                        .to_string(),
                })?;
        }
        Ok(expired_stake)
    }

    /// Sum the stake held by currently-online accounts (`accountbase`,
    /// `normalizedonlinebalance > 0`) whose participation key has a nonzero
    /// `VoteLastValid` strictly less than `vote_rnd`.
    ///
    /// Mirrors go-algorand's `onlineAccounts.expiredOnlineCirculation` /
    /// `onlineAcctsExpiredByRound` predicate (`ledger/acctonline.go`):
    /// `d.Status == basics.Online && d.VoteLastValid != 0 && voteRnd >
    /// d.VoteLastValid`.
    fn expired_online_stake(&self, vote_rnd: u64) -> Result<u64, AlgoError> {
        let mut stmt = self
            .conn
            .prepare("SELECT data FROM accountbase WHERE normalizedonlinebalance > 0")
            .map_err(|e| AlgoError::Ledger {
                message: format!("prepare expired_online_stake query error: {e}"),
            })?;
        let rows = stmt
            .query_map([], |row| row.get::<_, Vec<u8>>(0))
            .map_err(|e| AlgoError::Ledger {
                message: format!("query expired_online_stake error: {e}"),
            })?;

        let mut expired_stake: u64 = 0;
        for row in rows {
            let data = row.map_err(|e| AlgoError::Ledger {
                message: format!("read expired_online_stake row error: {e}"),
            })?;
            let account = decode_account_data(&data).map_err(|e| AlgoError::Ledger {
                message: format!("decode expired_online_stake account error: {e}"),
            })?;
            if account.status == AccountStatus::Online
                && account.vote_last_valid != 0
                && vote_rnd > account.vote_last_valid
            {
                expired_stake =
                    expired_stake
                        .checked_add(account.micro_algos)
                        .ok_or_else(|| AlgoError::Ledger {
                            message: "expired_online_stake: overflow totaling expired stake"
                                .to_string(),
                        })?;
            }
        }
        Ok(expired_stake)
    }

    /// Test fixture: write a minimal block header carrying `rewards_level` at
    /// `round` (what a real block commit would have stored), for ledgers that
    /// are built without real blocks. Not part of any consensus path.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn put_block_header_fixture(
        &self,
        round: u64,
        rewards_level: u64,
    ) -> Result<(), AlgoError> {
        self.put_block_header_fixture_with_seed(round, rewards_level, [0u8; 32], "")
    }

    /// [`Self::put_block_header_fixture`] with the header's `seed` and
    /// `current_protocol` set (what a payout challenge reads, issue #1895).
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn put_block_header_fixture_with_seed(
        &self,
        round: u64,
        rewards_level: u64,
        seed: [u8; 32],
        protocol: &str,
    ) -> Result<(), AlgoError> {
        let hdr = algo_types::BlockHeader {
            round: Round(round),
            rewards_level,
            seed,
            current_protocol: protocol.to_string(),
            ..algo_types::BlockHeader::default()
        };
        let hdrdata = rmp_serde::to_vec_named(&hdr).map_err(|e| AlgoError::Ledger {
            message: format!("encode fixture header: {e}"),
        })?;
        self.conn
            .execute_cached(
                "INSERT INTO blockdb.blocks (rnd, proto, hdrdata, blkdata) VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(rnd) DO UPDATE SET hdrdata=excluded.hdrdata",
                params![round as i64, self.protocol, hdrdata, &[] as &[u8]],
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("insert fixture header error: {e}"),
            })?;
        Ok(())
    }

    /// The rewards level at `round`'s block header -- the one place both the
    /// per-account stake ([`Self::lookup_agreement_account`]) and the derived
    /// total ([`Self::derive_online_supply_from_history`]) take it from, so
    /// they share one time basis.
    ///
    /// Consensus-critical, NO fallback: a header that cannot be read or decoded
    /// is an error, and so is a header that is missing -- reading the current
    /// level instead would silently mix time bases (the validator rejects the
    /// block; the proposer skips the stake-based listing). There is no
    /// test-only fallback: test builds exercise this same path, so fixtures
    /// write the headers they need ([`Self::put_block_header_fixture`]).
    ///
    /// Only COMMITTED headers are cached: a header at or above the in-flight
    /// block's round may belong to a scratch apply that is rolled back.
    fn rewards_level_at(&self, round: u64) -> Result<u64, AlgoError> {
        if let Some(level) = self.rewards_cache.get(round) {
            return Ok(level);
        }
        match self.get_block_header_data(round)? {
            Some(hdr) => {
                let level = BlockHeader::decode_from_bytes(&hdr)
                    .map_err(|e| AlgoError::Ledger {
                        message: format!("decode block header {round} for its rewards level: {e}"),
                    })?
                    .rewards_level;
                let committed = round < self.current_round.0
                    || (!self.in_block && round == self.current_round.0);
                if committed {
                    self.rewards_cache.put(round, level);
                }
                Ok(level)
            }
            None => Err(AlgoError::Ledger {
                message: format!("no block header at round {round} to read its rewards level from"),
            }),
        }
    }

    /// go's `LookupAgreement(round, addr)`: the account's `onlineaccounts` row
    /// at or before `round`, `None` when there is no such row or the account
    /// was not online then (go's empty `OnlineAccountData`), with the rewards
    /// pending at `round`'s level ([`Self::rewards_level_at`]) folded into
    /// `micro_algos` (`MicroAlgosWithRewards`, issue #1654).
    ///
    /// Consensus-critical, NO fallback to the account's current state: a late
    /// joiner has no stake until the lookback passes it, exactly as in go (a
    /// node whose history predates this table is backfilled when the database
    /// is opened, see `backfill_legacy_online_history`). Shared by
    /// [`LedgerStore::voter_agreement_data_at_round`] and
    /// `AgreementLedgerBridge::lookup_agreement` (issue #1809).
    pub(crate) fn lookup_agreement_account(
        &self,
        addr: &Address,
        round: u64,
    ) -> Result<Option<AccountData>, AlgoError> {
        let Some(mut acct) = self.get_online_account_at_round(addr, round)? else {
            return Ok(None);
        };
        if acct.status != AccountStatus::Online {
            return Ok(None);
        }
        let rewards_level = self.rewards_level_at(round)?;
        if rewards_level >= acct.rewards_base {
            let pending = crate::rewards::compute_pending_rewards(&acct, rewards_level)?;
            acct.micro_algos = acct.micro_algos.saturating_add(pending);
            acct.rewards_base = rewards_level;
        }
        Ok(Some(acct))
    }

    /// Look up an account's online data at a specific round from the
    /// `onlineaccounts` table.
    ///
    /// Returns the most recent entry for this address where `updround <= round`.
    /// The `data` column contains msgpack-encoded online account data.
    ///
    /// Returns `Ok(None)` if no entry exists for this address at or before
    /// the given round.
    pub fn get_online_account_at_round(
        &self,
        addr: &Address,
        round: u64,
    ) -> Result<Option<AccountData>, AlgoError> {
        let data: Option<Vec<u8>> = self
            .conn
            .query_row_cached(
                ONLINE_ACCOUNT_AT_ROUND_SQL,
                params![addr.0.as_slice(), round as i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| AlgoError::Ledger {
                message: format!("query onlineaccounts error: {e}"),
            })?;

        match data {
            Some(d) => decode_online_account_data(&d)
                .map(Some)
                .map_err(|e| AlgoError::Ledger {
                    message: format!("decode onlineaccounts data error: {e}"),
                }),
            None => Ok(None),
        }
    }

    /// Persist the committed tracker round to `acctrounds.acctbase`
    /// (Go's `accountsRound`) and ensure a recoverable header exists
    /// at that round in `blockdb.blocks`.
    ///
    /// G6 part 3 retired the `algod_rust_meta` chain-meta cache;
    /// rewards state, genesis fields, protocol, fee_sink,
    /// rewards_pool, and txn_counter are recovered on next open by
    /// `derive_chain_meta_from_latest_block` from this round's
    /// header. Normal apply flows have already written that header
    /// via `put_block` before `commit_block` runs, so the synthesized
    /// fallback below is a no-op (INSERT OR IGNORE skips the existing
    /// row).
    ///
    /// The synthesized fallback matters for two paths that commit
    /// without calling `put_block`:
    ///   - Genesis seeding (relay / participate first-boot): writes
    ///     accountbase + accounttotals at round 0 via begin_block
    ///     → populate_store → commit_block, never puts a real block.
    ///     Without this synthesized row, the chain meta would be
    ///     lost on next restart.
    ///   - Defensive recovery: if a previous run's `put_block` was
    ///     lost as a warning but `commit_block` succeeded, this
    ///     restores the gap with the in-memory state we are about
    ///     to lose.
    ///
    /// Issue #2210: this synthesized row is written together with the
    /// tracker (tracker-first), unlike a real block's archive row (archive
    /// first, #2209), and that is deliberate: a kill while seeding round 0
    /// leaves a tracker at round 0 with no block rows, which
    /// `reconcile_cross_file` reads as `Empty` (not the #1633 gap), and the
    /// defensive path never runs in a production commit. The startup replay
    /// ([`crate::archive_replay`]) only applies real archived blocks.
    fn flush_chain_state(&mut self) -> Result<(), AlgoError> {
        self.conn
            .execute_cached(
                "INSERT OR REPLACE INTO acctrounds (id, rnd) VALUES ('acctbase', ?1)",
                params![self.current_round.0 as i64],
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("acctrounds flush error: {e}"),
            })?;

        // Synthesize a minimal header carrying the cached chain meta
        // and INSERT OR IGNORE — real blocks written via `put_block`
        // already occupy the row, so this is a no-op for them.
        let hdr = algo_types::BlockHeader {
            round: self.current_round,
            genesis_id: self.genesis_id.clone(),
            genesis_hash: self.genesis_hash,
            current_protocol: self.protocol.clone(),
            fee_sink: self.fee_sink,
            rewards_pool: self.rewards_pool,
            rewards_level: self.rewards_level,
            rewards_rate: self.rewards_rate,
            rewards_residue: self.rewards_residue,
            rewards_recalculation_round: Round(self.rewards_recalculation_round),
            txn_counter: self.txn_counter,
            ..algo_types::BlockHeader::default()
        };
        let hdrdata = rmp_serde::to_vec_named(&hdr).map_err(|e| AlgoError::Ledger {
            message: format!("encode synthesized flush header: {e}"),
        })?;
        let protocol = self.protocol.clone();
        self.insert_header_if_absent(self.current_round.0, &protocol, hdrdata)
    }

    /// `INSERT OR IGNORE` of a header-only block row (empty body). Inside a
    /// block span it joins the buffered archive write like every other block
    /// row (DIV-009).
    fn insert_header_if_absent(
        &mut self,
        round: u64,
        proto: &str,
        hdrdata: Vec<u8>,
    ) -> Result<(), AlgoError> {
        let rnd = round as i64;
        if self.in_block {
            if matches!(self.buffered_row_state(rnd), Some(true)) {
                return Ok(());
            }
            self.pending_archive.ops.push(ArchiveOp::Block {
                round: rnd,
                proto: proto.to_string(),
                hdr: hdrdata,
                blk: Vec::new(),
                insert_ignore: true,
            });
            return Ok(());
        }
        // DIVERGENCE DIV-011: staged writes go first, in order.
        self.drain_staged_archive()?;
        self.conn
            .execute_cached(
                "INSERT OR IGNORE INTO blockdb.blocks (rnd, proto, hdrdata, blkdata) \
                 VALUES (?1, ?2, ?3, ?4)",
                params![rnd, proto, hdrdata, &[] as &[u8]],
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("synthesized header flush error: {e}"),
            })?;
        Ok(())
    }

    // ---- Internal helpers ----

    /// Keys of `acct` in the knock-offline candidate index, `None` when it is
    /// not in the online set the knock-offline stream walks
    /// (`normalizedonlinebalance > 0` and `Online`) or can never be listed.
    fn knock_keys(acct: &AccountData) -> Option<(Option<u64>, Option<u64>)> {
        crate::knock_index::keys_of(acct, account_nob_i64(acct) > 0)
    }

    /// Build the candidate index from the account table. Entries are decoded
    /// from whatever the connection sees; uncommitted writes may be visible
    /// (`pending`), and a rollback can undo what was read, so those addresses
    /// are marked unsettled (re-read at the next commit, never answered from
    /// the index).
    fn build_knock_index(
        &self,
        pending: impl Iterator<Item = Address>,
    ) -> crate::knock_index::KnockIndex {
        let mut index = crate::knock_index::KnockIndex::default();
        self.for_each_online_account_ordered(&mut |addr, acct| {
            index.set(&addr, Self::knock_keys(&acct));
            true
        });
        index.unsettled.extend(pending);
        index
    }

    /// Fold a successful commit's written addresses (and any unsettled ones)
    /// into the candidate index, if one has been built.
    fn apply_knock_index_commit(&mut self, changed: &[Address]) {
        let mut taken = self.knock_index.get_mut().take();
        if let Some(index) = taken.as_mut() {
            let mut addrs: Vec<Address> = changed.to_vec();
            addrs.extend(index.unsettled.drain());
            for addr in addrs {
                let keys = self.get_account(&addr).as_ref().and_then(Self::knock_keys);
                index.set(&addr, keys);
            }
        }
        *self.knock_index.get_mut() = taken;
        self.knock_dirty.clear();
    }

    /// The addresses of the online accounts strictly after `after`, ascending.
    ///
    /// Read from the covering partial index `onlineaccountbals`
    /// (`normalizedonlinebalance, address, data WHERE normalizedonlinebalance>0`)
    /// and sorted in memory: a query that asks the planner for
    /// `ORDER BY address LIMIT n` instead walks the whole `accountbase` in
    /// address order and filters, which on a mainnet-sized table (22M accounts,
    /// ~0.1% online) held the ledger mutex for minutes (nightly soak
    /// 38364863591, issue #1909 follow-up). The online set is small, so the
    /// index scan plus sort is a few milliseconds.
    fn online_addresses_after(&self, after: Option<&Address>) -> Vec<[u8; 32]> {
        let mut out: Vec<[u8; 32]> = Vec::new();
        let sql = if after.is_some() {
            "SELECT address FROM accountbase WHERE normalizedonlinebalance > 0 AND address > ?1"
        } else {
            "SELECT address FROM accountbase WHERE normalizedonlinebalance > 0"
        };
        let mut stmt = match self.conn.prepare_cached(sql) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("online_addresses_after: prepare error: {e}");
                return out;
            }
        };
        fn read_addr(r: &rusqlite::Row<'_>) -> rusqlite::Result<Vec<u8>> {
            r.get::<_, Vec<u8>>(0)
        }
        let mut push = |row: rusqlite::Result<Vec<u8>>| match row
            .map(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        {
            Ok(Some(a)) => out.push(a),
            Ok(None) => tracing::error!("online_addresses_after: bad address length"),
            Err(e) => tracing::error!("online_addresses_after: row read error: {e}"),
        };
        match after {
            Some(a) => match stmt.query_map(params![a.0.to_vec()], read_addr) {
                Ok(rows) => rows.for_each(&mut push),
                Err(e) => tracing::error!("online_addresses_after: query error: {e}"),
            },
            None => match stmt.query_map([], read_addr) {
                Ok(rows) => rows.for_each(&mut push),
                Err(e) => tracing::error!("online_addresses_after: query error: {e}"),
            },
        }
        out.sort_unstable();
        out
    }

    /// The `Online` account stored at `addr` (a point lookup on the unique
    /// address index), `None` when absent, not online or undecodable.
    fn online_account_at(&self, addr: &[u8; 32]) -> Option<AccountData> {
        let data: Option<Vec<u8>> = self
            .conn
            .prepare_cached("SELECT data FROM accountbase WHERE address = ?1")
            .and_then(|mut st| {
                st.query_row(params![addr.as_slice()], |r| r.get::<_, Option<Vec<u8>>>(0))
                    .optional()
            })
            .map_err(|e| tracing::error!("online_account_at: lookup error: {e}"))
            .ok()
            .flatten()
            .flatten();
        match decode_account_data(&data?) {
            Ok(account) if account.status == AccountStatus::Online => Some(account),
            Ok(_) => None,
            Err(e) => {
                tracing::error!("online_account_at: decode error: {e}");
                None
            }
        }
    }

    /// Keyset page of the ordered online stream (issue #1895): the online
    /// accounts with an address strictly after `after`, scanning at most
    /// `max_rows` rows. `Some(last address scanned)` when more rows remain,
    /// `None` when the stream ended or `visit` stopped it.
    fn online_account_page(
        &self,
        after: Option<&Address>,
        max_rows: usize,
        visit: &mut dyn FnMut(Address, AccountData) -> bool,
    ) -> Option<Address> {
        let addrs = self.online_addresses_after(after);
        let mut last: Option<Address> = None;
        for (scanned, addr) in addrs.iter().enumerate() {
            if scanned >= max_rows {
                return last; // more remain
            }
            last = Some(Address(*addr));
            if let Some(account) = self.online_account_at(addr) {
                if !visit(Address(*addr), account) {
                    return None;
                }
            }
        }
        None
    }

    fn knock_pending_addresses(&self) -> std::collections::HashSet<Address> {
        self.pending_online_touched
            .iter()
            .chain(self.knock_dirty.iter())
            .copied()
            .collect()
    }

    fn ensure_knock_index(&self) {
        if self.knock_index.borrow().is_some() {
            return;
        }
        let built = self.build_knock_index(self.knock_pending_addresses().into_iter());
        *self.knock_index.borrow_mut() = Some(built);
    }

    /// Test/diagnostic: the candidate index (built if needed) equals one
    /// rebuilt from the account table, ignoring addresses with uncommitted
    /// writes. Returns the number of compared entries.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn knock_index_check(&self) -> Result<usize, String> {
        self.ensure_knock_index();
        let pending = self.knock_pending_addresses();
        let fresh = self.build_knock_index(std::iter::empty());
        let guard = self.knock_index.borrow();
        let index = guard.as_ref().expect("built");
        let skip =
            |a: &[u8; 32]| pending.contains(&Address(*a)) || index.unsettled.contains(&Address(*a));
        let have: Vec<_> = index
            .snapshot()
            .into_iter()
            .filter(|(a, _, _)| !skip(a))
            .collect();
        let want: Vec<_> = fresh
            .snapshot()
            .into_iter()
            .filter(|(a, _, _)| !skip(a))
            .collect();
        if have == want {
            Ok(have.len())
        } else {
            Err(format!(
                "knock index drift: index={have:?} rebuilt={want:?}"
            ))
        }
    }

    /// Build the knock-offline candidate index now instead of lazily at the
    /// first proposal (issue #1895): the cold build is a full online-set scan
    /// (~0.13-0.2 s at 100k online accounts) that would otherwise run inside
    /// the first proposal's ledger-mutex hold. Idempotent; the index is then
    /// kept up to date incrementally by every commit. Returns the number of
    /// indexed accounts.
    pub fn warm_knock_index(&self) -> usize {
        self.ensure_knock_index();
        self.knock_index.borrow().as_ref().map_or(0, |i| i.len())
    }

    /// Test/diagnostic: tune (0 = never) the candidate-fraction threshold
    /// beyond which the full ordered stream replaces per-candidate lookups.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn knock_index_set_fallback_divisor(&mut self, divisor: usize) {
        self.knock_fallback_divisor = divisor;
    }

    /// Test/diagnostic: drop the candidate index (forces a lazy rebuild).
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn knock_index_drop(&mut self) {
        *self.knock_index.get_mut() = None;
    }

    /// Get the rowid for an address in accountbase, or None.
    fn get_rowid(&self, addr: &Address) -> Option<i64> {
        self.conn
            .query_row_cached(
                "SELECT rowid FROM accountbase WHERE address = ?1",
                params![addr.0.as_slice()],
                |row| row.get(0),
            )
            .optional()
            .unwrap_or_else(|e| {
                tracing::warn!("SQLite error querying rowid: {}", e);
                None
            })
    }

    /// Get or insert an account row and return its rowid.
    fn get_or_insert_rowid(&self, addr: &Address) -> Result<i64, AlgoError> {
        if let Some(rowid) = self.get_rowid(addr) {
            return Ok(rowid);
        }
        // Insert a default account (Offline, zero balance → NOB is 0).
        let default_account = AccountData::default();
        let nob = account_nob_i64(&default_account);
        let default_data = encode_account_data(&default_account);
        self.conn
            .execute_cached(
                "INSERT INTO accountbase (address, normalizedonlinebalance, data) VALUES (?1, ?2, ?3)",
                params![addr.0.as_slice(), nob, default_data],
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("insert account error: {e}"),
            })?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Read the raw resource blob for an app resource (ctype=CTYPE_APP) at the given rowid/aidx.
    /// Returns None if no row exists.
    fn get_app_resource_blob(&self, rowid: i64, app_id: u64) -> Option<Vec<u8>> {
        self.conn
            .query_row_cached(
                "SELECT data FROM resources WHERE addrid = ?1 AND aidx = ?2 AND ctype = ?3",
                params![rowid, app_id as i64, CTYPE_APP],
                |row| row.get(0),
            )
            .optional()
            .unwrap_or_else(|e| {
                tracing::warn!("SQLite error reading app resource blob: {}", e);
                None
            })
    }

    /// Read the raw resource blob for an asset resource (ctype=CTYPE_ASSET) at the given rowid/aidx.
    /// Returns None if no row exists.
    fn get_asset_resource_blob(&self, rowid: i64, asset_id: u64) -> Option<Vec<u8>> {
        self.conn
            .query_row_cached(
                "SELECT data FROM resources WHERE addrid = ?1 AND aidx = ?2 AND ctype = ?3",
                params![rowid, asset_id as i64, CTYPE_ASSET],
                |row| row.get(0),
            )
            .optional()
            .unwrap_or_else(|e| {
                tracing::warn!("SQLite error reading asset resource blob: {}", e);
                None
            })
    }

    /// Query the creator address from assetcreators for a given asset/app id.
    fn get_creator_from_assetcreators(&self, id: u64) -> Option<Address> {
        let result: Option<Vec<u8>> = self
            .conn
            .query_row_cached(
                "SELECT creator FROM assetcreators WHERE asset = ?1",
                params![id as i64],
                |row| row.get(0),
            )
            .optional()
            .unwrap_or_else(|e| {
                tracing::warn!("SQLite error querying assetcreators: {}", e);
                None
            });

        result.and_then(|bytes| {
            if bytes.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                Some(Address(arr))
            } else {
                None
            }
        })
    }

    // ---- Catchpoint staging table helpers ----

    /// Accessor for the underlying SQLite connection.
    #[allow(dead_code)] // Used by catchpoint importer (Wave 2+).
    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Create all catchpoint staging tables in a single transaction.
    ///
    /// These tables mirror the Go `catchpoint*` staging tables used during
    /// catchpoint import. Data is staged here before the cutover to live tables.
    pub fn create_catchpoint_staging_tables(&self) -> Result<(), AlgoError> {
        self.conn
            .execute_batch(CATCHPOINT_STAGING_TABLES_SQL)
            .map_err(|e| AlgoError::Ledger {
                message: format!("create catchpoint staging tables error: {e}"),
            })
    }

    /// Drop all catchpoint staging tables.
    pub fn drop_catchpoint_staging_tables(&self) -> Result<(), AlgoError> {
        self.conn
            .execute_batch(
                "
                DROP TABLE IF EXISTS catchpointassetcreators;
                DROP TABLE IF EXISTS catchpointbalances;
                DROP TABLE IF EXISTS catchpointpendinghashes;
                DROP TABLE IF EXISTS catchpointaccounthashes;
                DROP TABLE IF EXISTS catchpointresources;
                DROP TABLE IF EXISTS catchpointkvstore;
                DROP TABLE IF EXISTS catchpointonlineaccounts;
                DROP TABLE IF EXISTS catchpointonlineroundparamstail;
                DROP TABLE IF EXISTS catchpointstateproofverification;
                ",
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("drop catchpoint staging tables error: {e}"),
            })
    }
}

/// Initialize the `algod_rust_meta` table after a catchpoint import.
///
/// This populates the chain-level metadata that `SqliteLedger::init` reads
/// on startup. Should be called after `atomic_cutover` completes, within the
/// same database connection.
///
/// # Arguments
///
/// * `conn` — open SQLite connection (same one used for catchpoint import)
/// * `round` — the balances round from the catchpoint header
/// * `genesis_id` — the genesis ID for the network (e.g. "mainnet-v1.0")
/// * `genesis_hash` — the 32-byte genesis hash
/// * `protocol` — the consensus protocol version string
/// * `txn_counter` — transaction counter from the catchpoint round; used to
///   seed asset/app ID generation in the first post-import block. Typically
///   derived from `MAX(asset) FROM assetcreators` when the catchpoint file
///   header does not carry this field directly.
/// * `rewards_level` — cumulative rewards level from the catchpoint header's
///   `AccountTotals.rewards_level`
pub fn initialize_meta_from_catchpoint(
    conn: &Connection,
    round: u64,
    genesis_id: &str,
    genesis_hash: &[u8; 32],
    protocol: &str,
    txn_counter: u64,
    rewards_level: u64,
) -> Result<(), AlgoError> {
    // G6 part 3: the legacy `algod_rust_meta` table is gone. Instead,
    // seed the canonical sources that `SqliteLedger::init` reads on
    // next open:
    //   - `acctrounds.acctbase = round` (already written by the
    //     catchpoint importer's `atomic_cutover`, but we set it again
    //     defensively for callers that invoke this function outside
    //     of the importer).
    //   - A synthesized minimal `BlockHeader` at `round` in
    //     `blockdb.blocks`. The header carries the genesis fields,
    //     protocol, `txn_counter`, and `rewards_level` from the
    //     catchpoint header so derivation produces the same values
    //     the old meta cache used to expose. The rewards-state fields
    //     not present in the catchpoint header (rate, residue,
    //     recalculation round, fee sink, rewards pool) default to
    //     zero — they are corrected by the first applied post-import
    //     block, the same behaviour the legacy meta path had.
    //
    // If lookback download later writes the real round-N header into
    // `blockdb.blocks`, this synthesized row is overwritten via
    // `put_block`'s `ON CONFLICT DO UPDATE`.
    let hdr = algo_types::BlockHeader {
        round: Round(round),
        genesis_id: genesis_id.to_string(),
        genesis_hash: *genesis_hash,
        current_protocol: protocol.to_string(),
        txn_counter,
        rewards_level,
        ..algo_types::BlockHeader::default()
    };

    let hdrdata = rmp_serde::to_vec_named(&hdr).map_err(|e| AlgoError::Ledger {
        message: format!("encode synthesized catchpoint header: {e}"),
    })?;
    // The catchpoint flow opens a bare connection via
    // `open_ledger_connection`, which deliberately does NOT run
    // `SCHEMA_BLOCK_SQL` — lookback download is what conventionally
    // creates `blockdb.blocks`. Create it defensively here so the
    // seed write doesn't fail with "no such table" when
    // `initialize_meta_from_catchpoint` runs before any block has
    // been written.
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS blockdb.blocks (
             rnd INTEGER PRIMARY KEY,
             proto TEXT,
             hdrdata BLOB,
             blkdata BLOB,
             certdata BLOB
         );",
    )
    .map_err(|e| AlgoError::Ledger {
        message: format!("ensure blockdb.blocks exists: {e}"),
    })?;
    // Use a zero-length blkdata placeholder; the real block payload
    // arrives via lookback download. Downstream readers that hit the
    // payload before lookback completes already need to tolerate
    // missing transactions for the catchpoint round.
    conn.execute_cached(
        "INSERT INTO blockdb.blocks (rnd, proto, hdrdata, blkdata) \
         VALUES (?1, ?2, ?3, ?4) \
         ON CONFLICT(rnd) DO UPDATE SET proto=excluded.proto, hdrdata=excluded.hdrdata",
        params![round as i64, protocol, hdrdata, &[] as &[u8]],
    )
    .map_err(|e| AlgoError::Ledger {
        message: format!("seed catchpoint block header: {e}"),
    })?;

    conn.execute_cached(
        "INSERT OR REPLACE INTO acctrounds (id, rnd) VALUES ('acctbase', ?1)",
        params![round as i64],
    )
    .map_err(|e| AlgoError::Ledger {
        message: format!("seed acctrounds: {e}"),
    })?;

    tracing::info!(
        "initialized chain meta from catchpoint: round={}, genesis_id={}, protocol={}, \
         txn_counter={}, rewards_level={}",
        round,
        genesis_id,
        protocol,
        txn_counter,
        rewards_level,
    );

    Ok(())
}

/// The two secondary indexes of `catchpointbalances`, identical to the ones
/// declared inside [`CATCHPOINT_STAGING_TABLES_SQL`].
///
/// The catchpoint importer drops them right after creating the staging
/// tables and builds them once with this SQL after the last chunk is
/// inserted: chunks arrive in `accountbase` rowid order, so the addresses are
/// effectively random and maintaining a UNIQUE address B-tree while
/// inserting rewrites nearly every index leaf page on every commit (a 30 GB
/// WAL for the mainnet catchpoint). A single sorted `CREATE INDEX` over the
/// finished table yields the byte-identical final index.
pub(crate) const CATCHPOINT_BALANCES_INDEXES_SQL: &str = "
CREATE UNIQUE INDEX IF NOT EXISTS catchpointbalances_address_idx
    ON catchpointbalances (address);

CREATE INDEX IF NOT EXISTS catchpointbalances_nob_idx
    ON catchpointbalances ( normalizedonlinebalance, address, data ) WHERE normalizedonlinebalance>0;
";

/// DDL for catchpoint staging tables (matches go-algorand exactly).
///
/// This is the single source of truth for staging table schemas. The
/// catchpoint importer references this constant via
/// `crate::sqlite::catchpoint_staging_ddl()`.
pub(crate) const CATCHPOINT_STAGING_TABLES_SQL: &str = "
CREATE TABLE IF NOT EXISTS catchpointassetcreators (
    asset INTEGER PRIMARY KEY,
    creator BLOB,
    ctype INTEGER
);

CREATE TABLE IF NOT EXISTS catchpointbalances (
    addrid INTEGER PRIMARY KEY NOT NULL,
    address BLOB NOT NULL,
    data BLOB,
    normalizedonlinebalance INTEGER
);

CREATE UNIQUE INDEX IF NOT EXISTS catchpointbalances_address_idx
    ON catchpointbalances (address);

CREATE INDEX IF NOT EXISTS catchpointbalances_nob_idx
    ON catchpointbalances ( normalizedonlinebalance, address, data ) WHERE normalizedonlinebalance>0;

CREATE TABLE IF NOT EXISTS catchpointpendinghashes (
    data BLOB
);

CREATE TABLE IF NOT EXISTS catchpointaccounthashes (
    id INTEGER PRIMARY KEY,
    data BLOB
);

-- G5: `ctype` matches the live `resources` shape — the catchpoint
-- importer renames this staging table over `resources` at cutover, so
-- it must declare the same `NOT NULL DEFAULT -1` shape or cutover would
-- bypass the invariant.
CREATE TABLE IF NOT EXISTS catchpointresources (
    addrid INTEGER NOT NULL,
    aidx INTEGER NOT NULL,
    data BLOB NOT NULL,
    ctype INTEGER NOT NULL DEFAULT -1,
    PRIMARY KEY (addrid, aidx)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS catchpointkvstore (
    key BLOB PRIMARY KEY,
    value BLOB
);

CREATE TABLE IF NOT EXISTS catchpointonlineaccounts (
    address BLOB NOT NULL,
    updround INTEGER NOT NULL,
    normalizedonlinebalance INTEGER NOT NULL,
    votelastvalid INTEGER NOT NULL,
    data BLOB NOT NULL,
    PRIMARY KEY (address, updround)
);

CREATE INDEX IF NOT EXISTS catchpointonlineaccounts_norm_idx
    ON catchpointonlineaccounts ( normalizedonlinebalance, address );

CREATE INDEX IF NOT EXISTS catchpointonlineaccounts_vlv_idx
    ON catchpointonlineaccounts ( votelastvalid );

CREATE TABLE IF NOT EXISTS catchpointonlineroundparamstail (
    rnd INTEGER NOT NULL PRIMARY KEY,
    data BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS catchpointstateproofverification (
    lastattestedround INTEGER PRIMARY KEY NOT NULL,
    verificationContext BLOB NOT NULL
);
";

// ---------------------------------------------------------------------------
// LedgerStore implementation
// ---------------------------------------------------------------------------

/// Snapshot handle returned by `SqliteLedger::snapshot`/`snapshot_with_ids`.
///
/// Bundles the SQLite SAVEPOINT name (which reverts `accountbase`/
/// `assetcreators`/etc. on `restore_snapshot`) with a copy of the in-memory
/// `pending_totals_delta`/`pending_online_touched` state at snapshot time.
///
/// Issue #1521: `set_account`/`remove_account` fold their contribution into
/// `pending_totals_delta` (and record the touched address in
/// `pending_online_touched`) eagerly, on every call -- not once per block
/// from a final merged delta the way go-algorand's `roundCowState.
/// CalculateTotals` does (`ledger/eval/cow.go`). A `ROLLBACK TO SAVEPOINT`
/// alone reverts the SQL-backed account rows but leaves those two in-memory
/// fields holding the rolled-back write's speculative contribution, so a
/// transaction that touches an account and then fails a later check
/// permanently double-counts into `accounttotals`. Restoring these two
/// fields alongside the SAVEPOINT rollback closes that gap generically for
/// every `restore_snapshot` call site (mirrors the manual save/restore the
/// `group_delta_tracer` scratch-apply path already did locally around line
/// 3358 for `pending_totals_delta` alone; that manual workaround becomes
/// redundant once this snapshot/restore path covers it and is removed).
pub struct SqliteSnapshot {
    scope: SnapshotScope,
    totals_delta: AccountTotalsDelta,
    online_touched: std::collections::HashSet<Address>,
}

/// What a [`SqliteSnapshot`] undoes with (issue #2162).
enum SnapshotScope {
    /// Taken inside an open transaction (the block-apply path): a SAVEPOINT,
    /// rolled back to and released, leaving the enclosing transaction open.
    Savepoint(String),
    /// Taken in autocommit mode (a simulate request): the snapshot opened the
    /// transaction itself and `restore_snapshot` ROLLS IT BACK. Releasing an
    /// outermost SAVEPOINT instead would COMMIT the rolled-back pages to the
    /// WAL and sync it, on every read-only request.
    Transaction,
}

/// DIVERGENCE DIV-009: one block archive write buffered in a block span, in
/// the order the caller issued it (a `forget_before` between two puts must
/// keep its position).
enum ArchiveOp {
    /// `put_block`, or (`insert_ignore`) a synthesized header that must not
    /// replace an existing row.
    Block {
        round: i64,
        proto: String,
        hdr: Vec<u8>,
        blk: Vec<u8>,
        insert_ignore: bool,
    },
    /// `put_block_cert`.
    Cert { round: i64, cert: Vec<u8> },
    /// The block part of `forget_before`: delete rows below `below`.
    Prune { below: i64 },
}

/// Result of looking a round up in the buffer.
enum Buffered<T> {
    Hit(T),
    /// A later `forget_before` in the span removed it.
    Gone,
    Miss,
}

/// DIVERGENCE DIV-009: block archive writes of the open block span.
#[derive(Default)]
struct PendingArchive {
    ops: Vec<ArchiveOp>,
}

/// The block-table statements, built once per table name.
struct ArchiveSql {
    upsert: &'static str,
    insert_ignore: &'static str,
    cert: &'static str,
    prune: &'static str,
    delete_row: &'static str,
    exists: &'static str,
}

macro_rules! archive_sql {
    ($table:literal) => {
        ArchiveSql {
            upsert: concat!(
                "INSERT INTO ",
                $table,
                " (rnd, proto, hdrdata, blkdata) VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(rnd) DO UPDATE SET proto=excluded.proto, \
                 hdrdata=excluded.hdrdata, blkdata=excluded.blkdata"
            ),
            insert_ignore: concat!(
                "INSERT OR IGNORE INTO ",
                $table,
                " (rnd, proto, hdrdata, blkdata) VALUES (?1, ?2, ?3, ?4)"
            ),
            cert: concat!("UPDATE ", $table, " SET certdata = ?2 WHERE rnd = ?1"),
            prune: concat!("DELETE FROM ", $table, " WHERE rnd < ?1"),
            delete_row: concat!("DELETE FROM ", $table, " WHERE rnd = ?1"),
            exists: concat!("SELECT EXISTS(SELECT 1 FROM ", $table, " WHERE rnd = ?1)"),
        }
    };
}

/// On the main connection (`blockdb` attached).
const ARCHIVE_SQL_MAIN: ArchiveSql = archive_sql!("blockdb.blocks");
/// On the archive writer (the block file is its `main`).
const ARCHIVE_SQL_WRITER: ArchiveSql = archive_sql!("blocks");

/// DIVERGENCE DIV-011: the block archive writes of committed blocks that a bulk
/// apply has not moved to the block file yet, in the tracker file (so they
/// commit atomically with the tracker rows of the same block), in issue order
/// (`seq`). `kind`: 0 block row, 1 certificate, 2 prune below `rnd`.
const STAGED_ARCHIVE_DDL: &str = "CREATE TABLE IF NOT EXISTS algod_rust_staged_archive (
    seq INTEGER PRIMARY KEY,
    kind INTEGER NOT NULL,
    rnd INTEGER NOT NULL,
    proto TEXT,
    hdr BLOB,
    blk BLOB,
    cert BLOB,
    insert_ignore INTEGER NOT NULL DEFAULT 0
)";

/// DIVERGENCE DIV-011: staged blocks are moved to the block file (one
/// transaction, one `fsync`) once this many have accumulated, and whenever the
/// bulk apply ends.
pub(crate) const STAGE_MAX_BLOCKS: usize = 64;

/// DIVERGENCE DIV-011: at open, move rows a bulk apply left staged in the
/// tracker into the block file: first commit them to the archive (only the
/// block file is written), then delete them from the tracker, in two
/// transactions in that order, so a crash in between only repeats the move
/// (the writes are idempotent). Returns how many staged writes were moved.
fn recover_staged_archive(conn: &Connection) -> rusqlite::Result<usize> {
    let (staged, max_seq) = PendingArchive::load_staged(conn)?;
    if staged.is_empty() {
        return Ok(0);
    }
    let n = staged.ops.len();
    conn.execute_batch("BEGIN IMMEDIATE")?;
    if let Err(e) = staged.write_to(conn, &ARCHIVE_SQL_MAIN) {
        let _ = conn.execute_batch("ROLLBACK");
        return Err(e);
    }
    if let Err(e) = conn.execute_batch("COMMIT") {
        let _ = conn.execute_batch("ROLLBACK");
        return Err(e);
    }
    // Only the rows moved above (another ledger on the same files could have
    // staged more meanwhile).
    conn.execute(
        "DELETE FROM algod_rust_staged_archive WHERE seq <= ?1",
        params![max_seq],
    )?;
    tracing::info!(
        writes = n,
        "moved staged block archive rows to the block file"
    );
    Ok(n)
}

impl PendingArchive {
    fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    /// DIVERGENCE DIV-011: append the buffered writes to the staging table (in
    /// the caller's open tracker transaction).
    fn stage_to(&self, conn: &Connection) -> rusqlite::Result<()> {
        const SQL: &str = "INSERT INTO algod_rust_staged_archive \
             (kind, rnd, proto, hdr, blk, cert, insert_ignore) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)";
        let mut st = conn.prepare_cached(SQL)?;
        for op in &self.ops {
            match op {
                ArchiveOp::Block {
                    round,
                    proto,
                    hdr,
                    blk,
                    insert_ignore,
                } => st.execute(params![
                    0i64,
                    round,
                    proto,
                    hdr,
                    blk,
                    Option::<Vec<u8>>::None,
                    *insert_ignore as i64
                ])?,
                ArchiveOp::Cert { round, cert } => st.execute(params![
                    1i64,
                    round,
                    Option::<String>::None,
                    Option::<Vec<u8>>::None,
                    Option::<Vec<u8>>::None,
                    cert,
                    0i64
                ])?,
                ArchiveOp::Prune { below } => st.execute(params![
                    2i64,
                    below,
                    Option::<String>::None,
                    Option::<Vec<u8>>::None,
                    Option::<Vec<u8>>::None,
                    Option::<Vec<u8>>::None,
                    0i64
                ])?,
            };
        }
        Ok(())
    }

    /// DIVERGENCE DIV-011: the staging table's writes, in issue order, and the
    /// highest `seq` among them.
    fn load_staged(conn: &Connection) -> rusqlite::Result<(Self, i64)> {
        let mut st = conn.prepare(
            "SELECT kind, rnd, proto, hdr, blk, cert, insert_ignore, seq \
             FROM algod_rust_staged_archive ORDER BY seq",
        )?;
        let mut max_seq = 0i64;
        let rows = st.query_map([], |r| {
            let kind: i64 = r.get(0)?;
            let rnd: i64 = r.get(1)?;
            let seq: i64 = r.get(7)?;
            Ok((
                seq,
                match kind {
                    0 => ArchiveOp::Block {
                        round: rnd,
                        proto: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                        hdr: r.get::<_, Option<Vec<u8>>>(3)?.unwrap_or_default(),
                        blk: r.get::<_, Option<Vec<u8>>>(4)?.unwrap_or_default(),
                        insert_ignore: r.get::<_, i64>(6)? != 0,
                    },
                    1 => ArchiveOp::Cert {
                        round: rnd,
                        cert: r.get::<_, Option<Vec<u8>>>(5)?.unwrap_or_default(),
                    },
                    _ => ArchiveOp::Prune { below: rnd },
                },
            ))
        })?;
        let mut ops = Vec::new();
        for row in rows {
            let (seq, op) = row?;
            max_seq = max_seq.max(seq);
            ops.push(op);
        }
        Ok((Self { ops }, max_seq))
    }

    /// DIVERGENCE DIV-011: the newest header-only row (`insert_ignore`) for
    /// `round`, when no later write replaced or pruned it. Such a row is only
    /// written when the file has none, so a reader that finds no row in the
    /// file uses it.
    fn latest_header_only(&self, round: i64) -> Option<(&str, &[u8], &[u8])> {
        for op in self.ops.iter().rev() {
            match op {
                ArchiveOp::Block {
                    round: r,
                    proto,
                    hdr,
                    blk,
                    insert_ignore: true,
                } if *r == round => return Some((proto, hdr, blk)),
                ArchiveOp::Block { round: r, .. } if *r == round => return None,
                ArchiveOp::Prune { below } if round < *below => return None,
                _ => {}
            }
        }
        None
    }

    fn clear(&mut self) {
        self.ops.clear();
    }

    /// The newest buffered `put_block` for `round` as `(proto, header, body)`.
    fn latest_block(&self, round: i64) -> Buffered<(&str, &[u8], &[u8])> {
        for op in self.ops.iter().rev() {
            match op {
                ArchiveOp::Block {
                    round: r,
                    proto,
                    hdr,
                    blk,
                    insert_ignore: false,
                } if *r == round => return Buffered::Hit((proto, hdr, blk)),
                ArchiveOp::Prune { below } if round < *below => return Buffered::Gone,
                _ => {}
            }
        }
        Buffered::Miss
    }

    /// The newest buffered certificate for `round`.
    fn latest_cert(&self, round: i64) -> Buffered<&[u8]> {
        for op in self.ops.iter().rev() {
            match op {
                ArchiveOp::Cert { round: r, cert } if *r == round => return Buffered::Hit(cert),
                ArchiveOp::Prune { below } if round < *below => return Buffered::Gone,
                _ => {}
            }
        }
        Buffered::Miss
    }

    /// Whether the buffered ops alone decide that a row for `round` exists
    /// (`Some(true)`), was removed (`Some(false)`) or say nothing (`None`).
    fn row_state(&self, round: i64) -> Option<bool> {
        let mut state = None;
        for op in &self.ops {
            match op {
                ArchiveOp::Block { round: r, .. } if *r == round => state = Some(true),
                ArchiveOp::Prune { below } if round < *below => state = Some(false),
                _ => {}
            }
        }
        state
    }

    /// Rounds of the buffered block rows.
    fn block_rounds(&self) -> Vec<i64> {
        let mut rounds: Vec<i64> = self
            .ops
            .iter()
            .filter_map(|op| match op {
                ArchiveOp::Block { round, .. } => Some(*round),
                _ => None,
            })
            .collect();
        rounds.sort_unstable();
        rounds.dedup();
        rounds
    }

    /// Apply the buffered writes, in the order they were issued, with the
    /// statements `put_block`, `put_block_cert` and `forget_before` run
    /// outside a span.
    fn write_to(&self, conn: &Connection, sql: &ArchiveSql) -> rusqlite::Result<()> {
        for op in &self.ops {
            match op {
                ArchiveOp::Block {
                    round,
                    proto,
                    hdr,
                    blk,
                    insert_ignore,
                } => {
                    let text = if *insert_ignore {
                        sql.insert_ignore
                    } else {
                        sql.upsert
                    };
                    conn.prepare_cached(text)?
                        .execute(params![round, proto, hdr, blk])?;
                }
                ArchiveOp::Cert { round, cert } => {
                    conn.prepare_cached(sql.cert)?
                        .execute(params![round, cert])?;
                }
                ArchiveOp::Prune { below } => {
                    conn.prepare_cached(sql.prune)?.execute(params![below])?;
                }
            }
        }
        Ok(())
    }
}

/// The file SQLite really has open as schema `schema` of `conn`.
fn attached_file(conn: &Connection, schema: &str) -> Result<std::path::PathBuf, AlgoError> {
    let file: String = conn
        .query_row(
            "SELECT file FROM pragma_database_list WHERE name = ?1",
            params![schema],
            |r| r.get(0),
        )
        .map_err(|e| AlgoError::Ledger {
            message: format!("database_list for schema {schema}: {e}"),
        })?;
    Ok(std::path::PathBuf::from(file))
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => a == b,
    }
}

/// Test hook (see [`SqliteLedger::set_failpoint`]).
#[cfg(any(test, feature = "test-hooks"))]
struct Failpoint {
    name: String,
    after: u64,
    hits: u64,
}

impl SqliteLedger {
    /// Start (or continue) the undo capture of the round being applied
    /// (`current_round + 1`), issue #2148. A capture of an earlier round is
    /// retired into the journal first.
    fn undo_capture_for_next_round(&mut self) -> &mut crate::undo_journal::RoundUndo {
        let round = Round(self.current_round.0 + 1);
        if self.undo_capture.as_ref().is_some_and(|c| c.round != round) {
            if let Some(done) = self.undo_capture.take() {
                self.undo.push(done);
            }
        }
        if self.undo_capture.is_none() {
            let totals_before = self.account_totals();
            self.undo_capture = Some(crate::undo_journal::RoundUndo {
                round,
                totals_before,
                ..Default::default()
            });
        }
        self.undo_capture.as_mut().expect("capture just created")
    }

    /// A block that touched nothing still is a round of the journal: make
    /// sure round `round` has its (possibly empty) capture before
    /// `current_round` reaches it.
    fn undo_note_round(&mut self, round: Round) {
        if round.0 != self.current_round.0 + 1 {
            return;
        }
        self.undo_capture_for_next_round();
    }

    /// Retire the capture of the latest round into the journal: it is complete
    /// once `current_round` has reached it.
    fn undo_flush_complete_round(&mut self) {
        if self
            .undo_capture
            .as_ref()
            .is_some_and(|c| c.round == self.current_round)
        {
            if let Some(done) = self.undo_capture.take() {
                self.undo.push(done);
            }
        }
    }

    fn undo_note_account(&mut self, addr: &Address) {
        if self.undo.window() == 0 || !self.in_block {
            return;
        }
        if self
            .undo_capture_for_next_round()
            .accounts
            .contains_key(addr)
        {
            return;
        }
        let pre = LedgerStore::get_account(self, addr);
        self.undo_capture_for_next_round()
            .accounts
            .insert(*addr, pre);
    }

    fn undo_note_holding(&mut self, addr: &Address, asset_id: u64) {
        if self.undo.window() == 0 || !self.in_block {
            return;
        }
        if self
            .undo_capture_for_next_round()
            .asset_holdings
            .contains_key(&(*addr, asset_id))
        {
            return;
        }
        let pre = LedgerStore::get_asset_holding(self, addr, asset_id);
        self.undo_capture_for_next_round()
            .asset_holdings
            .insert((*addr, asset_id), pre);
    }

    fn undo_note_asset_params(&mut self, asset_id: u64) {
        if self.undo.window() == 0 || !self.in_block {
            return;
        }
        if self
            .undo_capture_for_next_round()
            .asset_params
            .contains_key(&asset_id)
        {
            return;
        }
        let pre = LedgerStore::get_asset_params(self, asset_id);
        self.undo_capture_for_next_round()
            .asset_params
            .insert(asset_id, pre);
    }

    fn undo_note_app_params(&mut self, app_id: u64) {
        if self.undo.window() == 0 || !self.in_block {
            return;
        }
        if self
            .undo_capture_for_next_round()
            .app_params
            .contains_key(&app_id)
        {
            return;
        }
        let pre = LedgerStore::get_app_params(self, app_id);
        self.undo_capture_for_next_round()
            .app_params
            .insert(app_id, pre);
    }

    fn undo_note_local_state(&mut self, addr: &Address, app_id: u64) {
        if self.undo.window() == 0 || !self.in_block {
            return;
        }
        if self
            .undo_capture_for_next_round()
            .app_local_states
            .contains_key(&(*addr, app_id))
        {
            return;
        }
        let pre = LedgerStore::get_app_local_state(self, addr, app_id);
        self.undo_capture_for_next_round()
            .app_local_states
            .insert((*addr, app_id), pre);
    }

    fn undo_note_box(&mut self, app_id: u64, key: &[u8]) {
        if self.undo.window() == 0 || !self.in_block {
            return;
        }
        if self
            .undo_capture_for_next_round()
            .boxes
            .contains_key(&(app_id, key.to_vec()))
        {
            return;
        }
        let pre = LedgerStore::get_box(self, app_id, key);
        self.undo_capture_for_next_round()
            .boxes
            .insert((app_id, key.to_vec()), pre);
    }

    /// Test hook: abort the process (no cleanup, like a SIGKILL) the
    /// `after`-th (0 = first) time this ledger's commit path reaches the
    /// failpoint `name`: `before_archive_commit`, `after_archive_commit`
    /// (archive durable, tracker not yet) or `after_tracker_commit`. Scoped to
    /// this instance; compiled out of builds without `test-hooks`.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn set_failpoint(&mut self, name: &str, after: u64) {
        self.failpoint_cfg = Some(Failpoint {
            name: name.to_string(),
            after,
            hits: 0,
        });
    }

    #[cfg(any(test, feature = "test-hooks"))]
    fn failpoint(&mut self, name: &str) {
        if let Some(f) = self.failpoint_cfg.as_mut() {
            if f.name == name {
                if f.hits >= f.after {
                    std::process::abort();
                }
                f.hits += 1;
            }
        }
    }

    #[cfg(not(any(test, feature = "test-hooks")))]
    #[inline(always)]
    fn failpoint(&mut self, _name: &str) {}

    /// The buffered `put_block` of `round` inside a block span.
    fn buffered_block(&self, round: u64) -> Buffered<(&str, &[u8], &[u8])> {
        if self.in_block {
            match self.pending_archive.latest_block(round as i64) {
                Buffered::Miss => {}
                found => return found,
            }
        }
        // DIVERGENCE DIV-011: committed blocks staged during a bulk apply.
        self.staged_archive.latest_block(round as i64)
    }

    /// DIVERGENCE DIV-011: a staged header-only row for `round`, for a reader
    /// that found no row in the block file.
    fn staged_header_only(&self, round: u64) -> Option<(&str, &[u8], &[u8])> {
        self.staged_archive.latest_header_only(round as i64)
    }

    /// Whether the buffered writes (the open span's, then the staged ones)
    /// decide that a block row for `round` exists.
    fn buffered_row_state(&self, round: i64) -> Option<bool> {
        let span = if self.in_block {
            self.pending_archive.row_state(round)
        } else {
            None
        };
        span.or_else(|| self.staged_archive.row_state(round))
    }

    /// Open (once) the second connection to the file attached as `blockdb`,
    /// and verify it really is that file.
    fn ensure_archive_writer(&mut self) -> Result<(), AlgoError> {
        let mode = self
            .synchronous_mode
            .load(std::sync::atomic::Ordering::SeqCst);
        if self.archive_writer.is_none() {
            let path = self.block_path.clone().ok_or_else(|| AlgoError::Ledger {
                message: "archive writer: ledger has no block file".into(),
            })?;
            let conn = Connection::open(&path).map_err(|e| AlgoError::Ledger {
                message: format!("archive writer open {}: {e}", path.display()),
            })?;
            let writer_file = attached_file(&conn, "main")?;
            let attached = attached_file(&self.conn, "blockdb")?;
            if !same_file(&writer_file, &attached) {
                return Err(AlgoError::Ledger {
                    message: format!(
                        "archive writer opened {} but the ledger attached {} as blockdb",
                        writer_file.display(),
                        attached.display()
                    ),
                });
            }
            conn.execute_batch(&format!("PRAGMA synchronous={mode};"))
                .map_err(|e| AlgoError::Ledger {
                    message: format!("archive writer configure: {e}"),
                })?;
            apply_block_wal_size_limit(&conn, "main", self.block_wal_limit)?;
            self.archive_writer_sync = mode;
            self.archive_writer = Some(conn);
        }
        if self.archive_writer_sync != mode {
            if let Some(w) = self.archive_writer.as_ref() {
                w.execute_batch(&format!("PRAGMA synchronous={mode};"))
                    .map_err(|e| AlgoError::Ledger {
                        message: format!("archive writer configure: {e}"),
                    })?;
            }
            self.archive_writer_sync = mode;
        }
        Ok(())
    }

    /// Publish the rounds the read pool must hide (orphans and the rows the
    /// last archive commit created that the tracker has not committed), or
    /// clear the marker when there are none.
    fn refresh_inflight_marker(&self) {
        // DIVERGENCE DIV-011: staged rounds are committed but not in the block
        // file yet: the read pool must fall back to this ledger for them.
        let staged = self.staged_archive.block_rounds();
        let mut rounds = self
            .orphan_rounds
            .iter()
            .chain(self.archive_created.iter())
            .chain(staged.iter());
        let first = rounds.next().copied();
        match first {
            None => self.archive_inflight.clear(),
            Some(f) => {
                let (lo, hi) = rounds.fold((f, f), |(lo, hi), r| (lo.min(*r), hi.max(*r)));
                self.archive_inflight.set(lo as u64, hi as u64);
            }
        }
    }

    /// DIVERGENCE DIV-009: remove the archive rows created for a block whose
    /// tracker transaction did not commit (they would otherwise show an
    /// unapplied block). A failed delete keeps the rounds in `orphan_rounds`
    /// and in the in-flight marker (hidden from the read pool); it is retried
    /// at the next `begin_block` and archive commit.
    fn reconcile_orphans(&mut self) {
        let mut rounds = std::mem::take(&mut self.orphan_rounds);
        rounds.extend(std::mem::take(&mut self.archive_created));
        if rounds.is_empty() {
            self.refresh_inflight_marker();
            return;
        }
        if let Err(e) = self.delete_archive_rows(&rounds) {
            tracing::warn!(error = %e, ?rounds, "could not remove archive rows of an uncommitted block; they stay hidden and are retried");
            self.orphan_rounds = rounds;
        }
        self.refresh_inflight_marker();
    }

    fn delete_archive_rows(&mut self, rounds: &[i64]) -> Result<(), AlgoError> {
        #[cfg(any(test, feature = "test-hooks"))]
        if self.fail_orphan_delete > 0 {
            self.fail_orphan_delete -= 1;
            return Err(AlgoError::Ledger {
                message: "injected archive delete failure".into(),
            });
        }
        let fail = |e: rusqlite::Error| AlgoError::Ledger {
            message: format!("delete orphaned archive rows: {e}"),
        };
        if self.block_path.is_none() {
            for r in rounds {
                self.conn
                    .execute(ARCHIVE_SQL_MAIN.delete_row, params![r])
                    .map_err(fail)?;
            }
            return Ok(());
        }
        self.ensure_archive_writer()?;
        let writer = self.archive_writer.as_ref().expect("opened above");
        writer.execute_batch("BEGIN IMMEDIATE").map_err(fail)?;
        for r in rounds {
            if let Err(e) = writer.execute(ARCHIVE_SQL_WRITER.delete_row, params![r]) {
                let _ = writer.execute_batch("ROLLBACK");
                return Err(fail(e));
            }
        }
        writer.execute_batch("COMMIT").map_err(|e| {
            let _ = writer.execute_batch("ROLLBACK");
            fail(e)
        })
    }

    /// DIVERGENCE DIV-011: during a bulk apply, write the span's buffered block
    /// archive writes to the tracker's staging table, inside the block's open
    /// tracker transaction, instead of committing them to the block file
    /// (`flush_pending_archive`). Returns whether it did; the caller moves the
    /// buffer to `staged_archive` once the tracker commit succeeded.
    ///
    /// The block's archive rows then commit atomically with its tracker rows
    /// (one file, one WAL commit), so whatever survives a crash or a power loss
    /// has its blocks either in the block file or in the staging table, from
    /// which `recover_staged_archive` moves them at the next open: the tracker
    /// can never be ahead of its blocks, the DIV-009 guarantee, without one
    /// block-file `fsync` per block.
    fn stage_pending_archive(&mut self) -> Result<bool, AlgoError> {
        // Staging also continues while older blocks are still staged (the bulk
        // apply ended inside a span, or a move failed): a block must never
        // reach the file before the staged blocks ahead of it.
        let bulk = self.bulk_apply.load(std::sync::atomic::Ordering::SeqCst);
        if (!bulk && self.staged_archive.is_empty()) || self.block_path.is_none() {
            return Ok(false);
        }
        // Moves keep failing (the block file is unwritable): stop the apply
        // loudly, as the per-block archive commit did, instead of piling up
        // blocks in memory and in the tracker.
        let staged_blocks = self.staged_archive.block_rounds().len();
        if staged_blocks >= 4 * STAGE_MAX_BLOCKS {
            return Err(AlgoError::Ledger {
                message: format!(
                    "commit block error: {staged_blocks} staged blocks could not be moved to the block file"
                ),
            });
        }
        // A span whose own connection already wrote the block file (test
        // fixtures) keeps the DIV-009 path, as `flush_pending_archive` does.
        if matches!(
            self.conn.transaction_state(Some("blockdb")),
            Ok(rusqlite::TransactionState::Write)
        ) {
            return Ok(false);
        }
        if self.pending_archive.is_empty() {
            return Ok(true);
        }
        self.pending_archive
            .stage_to(&self.conn)
            .map_err(|e| AlgoError::Ledger {
                message: format!("stage block archive rows: {e}"),
            })?;
        self.span_staged_seq = Some(self.conn.last_insert_rowid());
        // Hidden from the read pool from the moment the tracker commit makes
        // the block visible to other connections.
        let mut rounds = self.pending_archive.block_rounds();
        rounds.extend(self.staged_archive.block_rounds());
        rounds.extend(self.orphan_rounds.iter().copied());
        if let (Some(lo), Some(hi)) = (rounds.iter().min(), rounds.iter().max()) {
            self.archive_inflight.set(*lo as u64, *hi as u64);
        }
        Ok(true)
    }

    /// DIVERGENCE DIV-011: move the staged block archive writes to the block
    /// file in ONE transaction (one `fsync`), then drop them from the staging
    /// table. Outside a block span only (inside one it does nothing; the next
    /// commit retries). If the delete fails the rows stay staged and are moved
    /// again later: the writes are idempotent.
    pub fn drain_staged_archive(&mut self) -> Result<(), AlgoError> {
        if self.staged_archive.is_empty() || self.in_block {
            return Ok(());
        }
        #[cfg(any(test, feature = "test-hooks"))]
        if self.fail_staged_drain > 0 {
            self.fail_staged_drain -= 1;
            return Err(AlgoError::Ledger {
                message: "injected staged archive move failure".into(),
            });
        }
        let fail = |what: &str, e: rusqlite::Error| AlgoError::Ledger {
            message: format!("move staged block archive rows ({what}): {e}"),
        };
        self.ensure_archive_writer()?;
        let writer = self.archive_writer.as_ref().expect("opened above");
        exec_cached(writer, "BEGIN IMMEDIATE").map_err(|e| fail("begin", e))?;
        if let Err(e) = self.staged_archive.write_to(writer, &ARCHIVE_SQL_WRITER) {
            let _ = writer.execute_batch("ROLLBACK");
            return Err(fail("write", e));
        }
        if let Err(e) = exec_cached(writer, "COMMIT") {
            let _ = writer.execute_batch("ROLLBACK");
            return Err(fail("commit", e));
        }
        self.failpoint("after_staged_archive_commit");
        match self.conn.execute_cached(
            "DELETE FROM algod_rust_staged_archive WHERE seq <= ?1",
            params![self.staged_max_seq],
        ) {
            // The table may be empty now and `seq` restart at 1: keep the
            // bound exact.
            Ok(_) => self.staged_max_seq = 0,
            Err(e) => {
                tracing::warn!(error = %e, "staged block archive rows moved but not deleted; they are moved again later")
            }
        }
        self.staged_archive.clear();
        self.refresh_inflight_marker();
        Ok(())
    }

    /// DIVERGENCE DIV-009: make the span's buffered block archive writes
    /// durable in ONE transaction on the block file, before the caller
    /// commits the tracker transaction.
    ///
    /// SQLite commits the databases of one transaction file by file in attach
    /// order (tracker `main` first) and, in WAL mode, not atomically, so rows
    /// written inside the tracker's transaction became durable after the
    /// tracker commit that depends on them; a kill in between left the tracker
    /// a round ahead of the archive and `open` refused the ledger (#2209). go
    /// commits the block to blockdb first and the trackers lag behind it
    /// (`ledger.go` AddValidatedBlock: `blockQ.putBlock`, then
    /// `trackers.newBlock`). The block span's transaction takes the tracker
    /// lock only, so a second connection can commit to the block file while it
    /// is open; a crash then leaves the archive at most one block AHEAD of the
    /// tracker, and the follower commits that block again (upsert).
    ///
    /// In-memory ledgers (no files, nothing to crash) and a span whose own
    /// connection already wrote the block file (test fixtures) write through
    /// the main connection, inside the tracker transaction.
    fn flush_pending_archive(&mut self) -> Result<(), AlgoError> {
        if self.pending_archive.is_empty() {
            return Ok(());
        }
        let fail = |what: &str, e: rusqlite::Error| AlgoError::Ledger {
            message: format!("commit block archive {what} error: {e}"),
        };
        let main_wrote_blocks = self.block_path.is_none()
            || matches!(
                self.conn.transaction_state(Some("blockdb")),
                Ok(rusqlite::TransactionState::Write)
            );
        if main_wrote_blocks {
            self.pending_archive
                .write_to(&self.conn, &ARCHIVE_SQL_MAIN)
                .map_err(|e| fail("write", e))?;
            self.pending_archive.clear();
            return Ok(());
        }
        self.reconcile_orphans();
        self.failpoint("before_archive_commit");
        self.ensure_archive_writer()?;
        let writer = self.archive_writer.as_ref().expect("opened above");
        exec_cached(writer, "BEGIN IMMEDIATE").map_err(|e| fail("begin", e))?;
        // Rounds this commit creates (no row yet): removed again if the
        // tracker commit fails.
        let mut created = Vec::new();
        let rounds = self.pending_archive.block_rounds();
        for r in &rounds {
            match writer
                .prepare_cached(ARCHIVE_SQL_WRITER.exists)
                .and_then(|mut s| s.query_row(params![r], |row| row.get::<_, bool>(0)))
            {
                Ok(false) => created.push(*r),
                Ok(true) => {}
                Err(e) => {
                    let _ = writer.execute_batch("ROLLBACK");
                    return Err(fail("probe", e));
                }
            }
        }
        if let Err(e) = self.pending_archive.write_to(writer, &ARCHIVE_SQL_WRITER) {
            let _ = writer.execute_batch("ROLLBACK");
            return Err(fail("write", e));
        }
        // Published BEFORE the commit makes the rows visible to other
        // connections (the read pool hides these blocks until the tracker
        // commits too; see `LedgerReadPool::in_flight`).
        self.archive_created = created;
        if let (Some(lo), Some(hi)) = (rounds.first(), rounds.last()) {
            let (olo, ohi) = self
                .orphan_rounds
                .iter()
                .fold((*lo, *hi), |(l, h), r| (l.min(*r), h.max(*r)));
            self.archive_inflight.set(olo as u64, ohi as u64);
        }
        let writer = self.archive_writer.as_ref().expect("opened above");
        if let Err(e) = exec_cached(writer, "COMMIT") {
            let _ = writer.execute_batch("ROLLBACK");
            self.archive_created.clear();
            self.refresh_inflight_marker();
            return Err(fail("commit", e));
        }
        self.pending_archive.clear();
        self.failpoint("after_archive_commit");
        Ok(())
    }

    /// Test hook: fail the next `n` tracker COMMITs of `commit_block` (after
    /// the archive commit), as a full disk or `SQLITE_BUSY` would.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn inject_tracker_commit_failures(&mut self, n: usize) {
        self.fail_tracker_commit = n;
    }

    /// Test hook: fail the next `n` moves of staged block archive rows to the
    /// block file (DIV-011).
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn inject_staged_drain_failures(&mut self, n: usize) {
        self.fail_staged_drain = n;
    }

    /// Test hook: fail the next `n` deletes of archive rows an uncommitted
    /// block created.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn inject_orphan_delete_failures(&mut self, n: usize) {
        self.fail_orphan_delete = n;
    }

    /// The block-scoped read memo (issue #1757) is used only inside a block.
    fn cache_active(&self) -> bool {
        self.in_block && !self.pending_abort
    }

    /// `(hits, misses)` of the block-scoped read memo; a miss is a store read
    /// that went to SQL (issue #1757).
    pub fn read_cache_stats(&self) -> (u64, u64) {
        self.read_cache.stats()
    }

    /// Enables or disables the block-scoped read memo (default: enabled).
    /// Exists for the differential tests and benchmarks.
    pub fn set_read_cache_enabled(&mut self, enabled: bool) {
        self.read_cache.set_enabled(enabled);
    }

    /// The `accountbase` row for `addr`: `Ok(None)` only when it is absent; a
    /// SQL or decode failure is an error.
    fn load_account_checked(&self, addr: &Address) -> Result<Option<AccountData>, AlgoError> {
        let data: Option<Vec<u8>> = self
            .conn
            .query_row_cached(
                "SELECT data FROM accountbase WHERE address = ?1",
                params![addr.0.as_slice()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| AlgoError::Ledger {
                message: format!("query accountbase error: {e}"),
            })?;
        data.map(|d| decode_account_data(&d)).transpose()
    }

    fn set_account_sql(&mut self, addr: &Address, account: AccountData) {
        let old = self.get_account(addr);
        // Issue #960: record this address as touched this block so
        // `record_online_account_history` (called from `commit_block`)
        // considers it for a new `onlineaccounts` history row.
        self.pending_online_touched.insert(*addr);
        if account.is_empty() {
            self.pending_emptied.insert(*addr);
        }
        if !self.in_block {
            self.knock_dirty.insert(*addr);
        }
        // Issue #523: fold this write's status/balance change into the
        // block-level `accounttotals` delta accumulator (flushed once at
        // `commit_block`) — see `AccountTotalsDelta::fold`.
        let level = self.rewards_level;
        if let Some(old) = &old {
            self.pending_totals_delta.fold(old, level, -1);
        }
        self.pending_totals_delta.fold(&account, level, 1);
        if self.trie.is_some() {
            self.pre_mutations.push(SqlitePreMutation::Account {
                addr: *addr,
                old_data: old.map(Box::new),
            });
        }
        let data = encode_account_data(&account);
        // Compute normalizedonlinebalance using Go's formula (rewards-adjusted
        // balance estimate at round 0). See NormalizedOnlineAccountBalance in
        // go-algorand data/basics/userBalance.go.
        let nob = account_nob_i64(&account);
        // Use ON CONFLICT ... DO UPDATE instead of INSERT OR REPLACE to preserve
        // the rowid. INSERT OR REPLACE deletes and re-inserts, which changes the
        // rowid and orphans resources table entries that reference addrid.
        self.conn
            .execute_cached(
                "INSERT INTO accountbase (address, normalizedonlinebalance, data) VALUES (?1, ?2, ?3) \
                 ON CONFLICT(address) DO UPDATE SET normalizedonlinebalance = excluded.normalizedonlinebalance, data = excluded.data",
                params![addr.0.as_slice(), nob, data],
            )
            .expect("set_account");
    }

    fn remove_account_sql(&mut self, addr: &Address) {
        let old = self.get_account(addr);
        // Issue #960: same reasoning as `set_account` — a closed account
        // that was previously online must still get an offline marker row.
        self.pending_online_touched.insert(*addr);
        if !self.in_block {
            self.knock_dirty.insert(*addr);
        }
        // Issue #523: fold the removal (no replacement state) into the
        // block-level `accounttotals` delta accumulator — see `set_account`.
        if let Some(old) = &old {
            self.pending_totals_delta.fold(old, self.rewards_level, -1);
        }
        if self.trie.is_some() {
            self.pre_mutations.push(SqlitePreMutation::Account {
                addr: *addr,
                old_data: old.map(Box::new),
            });
        }
        // Also remove all resources for this account.
        if let Some(rowid) = self.get_rowid(addr) {
            let _ = self
                .conn
                .execute_cached("DELETE FROM resources WHERE addrid = ?1", params![rowid]);
        }
        let _ = self.conn.execute_cached(
            "DELETE FROM accountbase WHERE address = ?1",
            params![addr.0.as_slice()],
        );
    }

    fn get_asset_holding_sql(&self, addr: &Address, asset_id: u64) -> Option<AssetHolding> {
        let rowid = self.get_rowid(addr)?;
        let data: Vec<u8> = self
            .conn
            .query_row_cached(
                "SELECT data FROM resources WHERE addrid = ?1 AND aidx = ?2 AND ctype = ?3",
                params![rowid, asset_id as i64, CTYPE_ASSET],
                |row| row.get(0),
            )
            .optional()
            .unwrap_or_else(|e| {
                tracing::warn!("SQLite error querying asset holding: {}", e);
                None
            })?;

        // Check that the blob has the holding flag set (could be params-only).
        let meta = inspect_resource_blob(&data);
        if !meta.has_holding {
            return None;
        }

        decode_asset_holding(&data).ok()
    }

    fn set_asset_holding_sql(&mut self, addr: &Address, asset_id: u64, holding: AssetHolding) {
        self.record_resource_pre_mutation(addr, asset_id, CTYPE_ASSET);
        let rowid = self.get_or_insert_rowid(addr).expect("get_or_insert_rowid");
        let update_round = self.current_round.0;

        // Check if an existing blob has ownership (params) flag set; if so, merge.
        let data = if let Some(existing) = self.get_asset_resource_blob(rowid, asset_id) {
            let meta = inspect_resource_blob(&existing);
            if meta.has_ownership {
                // Existing blob has asset params — merge holding into it.
                merge_asset_holding_into_params(&existing, &holding)
            } else {
                encode_asset_holding(&holding)
            }
        } else {
            encode_asset_holding(&holding)
        };
        // Stamp the resource blob with the current round's UpdateRound.
        let data = set_blob_update_round(&data, update_round);

        self.conn
            .execute_cached(
                "INSERT OR REPLACE INTO resources (addrid, aidx, data, ctype) VALUES (?1, ?2, ?3, ?4)",
                params![rowid, asset_id as i64, data, CTYPE_ASSET],
            )
            .expect("set_asset_holding");
    }

    fn remove_asset_holding_sql(&mut self, addr: &Address, asset_id: u64) {
        self.record_resource_pre_mutation(addr, asset_id, CTYPE_ASSET);
        let update_round = self.current_round.0;
        if let Some(rowid) = self.get_rowid(addr) {
            // Check if the blob also has ownership (asset params) data.
            if let Some(existing) = self.get_asset_resource_blob(rowid, asset_id) {
                let meta = inspect_resource_blob(&existing);
                if meta.has_ownership {
                    // Both flags set — strip holding, keep asset params.
                    if let Some(stripped) = strip_asset_holding_from_blob(&existing) {
                        let stripped = set_blob_update_round(&stripped, update_round);
                        let _ = self.conn.execute_cached(
                            "UPDATE resources SET data = ?1 WHERE addrid = ?2 AND aidx = ?3 AND ctype = ?4",
                            params![stripped, rowid, asset_id as i64, CTYPE_ASSET],
                        );
                    }
                } else {
                    // Only holding — delete the whole row.
                    let _ = self.conn.execute_cached(
                        "DELETE FROM resources WHERE addrid = ?1 AND aidx = ?2 AND ctype = ?3",
                        params![rowid, asset_id as i64, CTYPE_ASSET],
                    );
                }
            }
        }
    }

    fn remove_all_asset_holdings_for_asset_sql(&mut self, asset_id: u64) {
        // Find all (addrid, data, address) rows for this asset_id with a holding flag.
        let rows: Vec<(i64, Vec<u8>, Vec<u8>)> = {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT r.addrid, r.data, a.address FROM resources r \
                     JOIN accountbase a ON a.rowid = r.addrid \
                     WHERE r.aidx = ?1 AND r.ctype = ?2",
                )
                .expect("prepare remove_all_asset_holdings_for_asset");
            stmt.query_map(params![asset_id as i64, CTYPE_ASSET], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            })
            .expect("query remove_all_asset_holdings_for_asset")
            .filter_map(|r| r.ok())
            .collect()
        };

        // Track which addresses had holdings removed for counter updates.
        let mut affected_addrs: Vec<Address> = Vec::new();

        let update_round = self.current_round.0;
        for (rowid, data, addr_bytes) in &rows {
            let meta = inspect_resource_blob(data);
            if !meta.has_holding {
                continue; // no holding in this blob
            }
            // Record this address for counter update.
            if addr_bytes.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(addr_bytes);
                affected_addrs.push(Address(arr));
            }
            if meta.has_ownership {
                // Both flags set — strip holding, keep asset params.
                if let Some(stripped) = strip_asset_holding_from_blob(data) {
                    let stripped = set_blob_update_round(&stripped, update_round);
                    let _ = self.conn.execute_cached(
                        "UPDATE resources SET data = ?1 WHERE addrid = ?2 AND aidx = ?3 AND ctype = ?4",
                        params![stripped, rowid, asset_id as i64, CTYPE_ASSET],
                    );
                }
            } else {
                // Only holding — delete the whole row.
                let _ = self.conn.execute_cached(
                    "DELETE FROM resources WHERE addrid = ?1 AND aidx = ?2 AND ctype = ?3",
                    params![rowid, asset_id as i64, CTYPE_ASSET],
                );
            }
        }

        // Decrement total_assets_opted_in for each affected account.
        for addr in affected_addrs {
            let mut acct = self.get_or_default_account(&addr);
            acct.total_assets_opted_in = acct.total_assets_opted_in.saturating_sub(1);
            self.set_account(&addr, acct);
        }
    }

    fn get_asset_params_sql(&self, asset_id: u64) -> Option<AssetParamsRecord> {
        // Get creator from assetcreators table.
        let creator = self.get_creator_from_assetcreators(asset_id)?;

        // Get params from resources table using creator's rowid.
        let rowid = self.get_rowid(&creator)?;
        let data: Vec<u8> = self
            .conn
            .query_row_cached(
                "SELECT data FROM resources WHERE addrid = ?1 AND aidx = ?2 AND ctype = ?3",
                params![rowid, asset_id as i64, CTYPE_ASSET],
                |row| row.get(0),
            )
            .optional()
            .unwrap_or_else(|e| {
                tracing::warn!("SQLite error querying asset params: {}", e);
                None
            })?;

        // Check that the blob has the ownership flag set.
        let meta = inspect_resource_blob(&data);
        if !meta.has_ownership {
            return None;
        }

        let params = decode_asset_params(&data).ok()?;
        Some(AssetParamsRecord { params, creator })
    }

    fn set_asset_params_sql(&mut self, asset_id: u64, record: AssetParamsRecord) {
        self.record_resource_pre_mutation(&record.creator, asset_id, CTYPE_ASSET);
        let rowid = self
            .get_or_insert_rowid(&record.creator)
            .expect("get_or_insert_rowid");
        let update_round = self.current_round.0;

        // Check if an existing blob has holding flag set; if so, merge.
        let data = if let Some(existing) = self.get_asset_resource_blob(rowid, asset_id) {
            let meta = inspect_resource_blob(&existing);
            if meta.has_holding {
                // Existing blob has asset holding — merge params into it.
                merge_asset_params_into_holding(&existing, &record.params, &record.creator)
            } else {
                encode_asset_params(&record.params, &record.creator)
            }
        } else {
            encode_asset_params(&record.params, &record.creator)
        };
        // Stamp the resource blob with the current round's UpdateRound.
        let data = set_blob_update_round(&data, update_round);

        // Upsert into resources.
        self.conn
            .execute_cached(
                "INSERT OR REPLACE INTO resources (addrid, aidx, data, ctype) VALUES (?1, ?2, ?3, ?4)",
                params![rowid, asset_id as i64, data, CTYPE_ASSET],
            )
            .expect("set_asset_params resource");

        // Upsert into assetcreators.
        self.conn
            .execute_cached(
                "INSERT OR REPLACE INTO assetcreators (asset, creator, ctype) VALUES (?1, ?2, ?3)",
                params![asset_id as i64, record.creator.0.as_slice(), CTYPE_ASSET],
            )
            .expect("set_asset_params assetcreators");
    }

    fn remove_asset_params_sql(&mut self, asset_id: u64) {
        // Record pre-mutation for trie tracking.
        if self.trie.is_some() {
            if let Some(creator) = self.get_creator_from_assetcreators(asset_id) {
                self.record_resource_pre_mutation(&creator, asset_id, CTYPE_ASSET);
            }
        }
        let update_round = self.current_round.0;
        // Get creator to find the rowid.
        if let Some(creator) = self.get_creator_from_assetcreators(asset_id) {
            if let Some(rowid) = self.get_rowid(&creator) {
                // Check if the blob also has holding data.
                if let Some(existing) = self.get_asset_resource_blob(rowid, asset_id) {
                    let meta = inspect_resource_blob(&existing);
                    if meta.has_holding {
                        // Both flags set — strip params, keep holding.
                        if let Some(stripped) = strip_asset_params_from_blob(&existing) {
                            let stripped = set_blob_update_round(&stripped, update_round);
                            let _ = self.conn.execute_cached(
                                "UPDATE resources SET data = ?1 WHERE addrid = ?2 AND aidx = ?3 AND ctype = ?4",
                                params![stripped, rowid, asset_id as i64, CTYPE_ASSET],
                            );
                        }
                    } else {
                        // Only ownership — delete the whole row.
                        let _ = self.conn.execute_cached(
                            "DELETE FROM resources WHERE addrid = ?1 AND aidx = ?2 AND ctype = ?3",
                            params![rowid, asset_id as i64, CTYPE_ASSET],
                        );
                    }
                }
            }
        }
        // Always remove from assetcreators.
        let _ = self.conn.execute_cached(
            "DELETE FROM assetcreators WHERE asset = ?1",
            params![asset_id as i64],
        );
    }

    fn get_app_params_sql(&self, app_id: u64) -> Option<AppParams> {
        let creator = self.get_creator_from_assetcreators(app_id)?;
        let rowid = self.get_rowid(&creator)?;
        let data: Vec<u8> = self
            .conn
            .query_row_cached(
                "SELECT data FROM resources WHERE addrid = ?1 AND aidx = ?2 AND ctype = ?3",
                params![rowid, app_id as i64, CTYPE_APP],
                |row| row.get(0),
            )
            .optional()
            .unwrap_or_else(|e| {
                tracing::warn!("SQLite error querying app params: {}", e);
                None
            })?;

        // Check that the blob has the ownership flag set.
        let meta = inspect_resource_blob(&data);
        if !meta.has_ownership {
            return None;
        }

        decode_app_params(&data, creator).ok()
    }

    fn set_app_params_sql(&mut self, app_id: u64, params: AppParams) {
        let creator = params.creator;
        self.record_resource_pre_mutation(&creator, app_id, CTYPE_APP);
        let rowid = self
            .get_or_insert_rowid(&creator)
            .expect("get_or_insert_rowid");
        let update_round = self.current_round.0;

        // Check if a local-state blob already exists at this key; if so, merge.
        let data = if let Some(existing) = self.get_app_resource_blob(rowid, app_id) {
            let meta = inspect_resource_blob(&existing);
            if meta.has_holding {
                // Existing blob has local state — merge app params into it.
                merge_app_params_into_local_state(&existing, &params)
            } else {
                encode_app_params(&params)
            }
        } else {
            encode_app_params(&params)
        };
        // Stamp the resource blob with the current round's UpdateRound.
        let data = set_blob_update_round(&data, update_round);

        self.conn
            .execute_cached(
                "INSERT OR REPLACE INTO resources (addrid, aidx, data, ctype) VALUES (?1, ?2, ?3, ?4)",
                params![rowid, app_id as i64, data, CTYPE_APP],
            )
            .expect("set_app_params resource");

        self.conn
            .execute_cached(
                "INSERT OR REPLACE INTO assetcreators (asset, creator, ctype) VALUES (?1, ?2, ?3)",
                params![app_id as i64, creator.0.as_slice(), CTYPE_APP],
            )
            .expect("set_app_params assetcreators");
    }

    fn remove_app_params_sql(&mut self, app_id: u64) {
        // Record pre-mutation for trie tracking.
        if self.trie.is_some() {
            if let Some(creator) = self.get_creator_from_assetcreators(app_id) {
                self.record_resource_pre_mutation(&creator, app_id, CTYPE_APP);
            }
        }
        let update_round = self.current_round.0;
        if let Some(creator) = self.get_creator_from_assetcreators(app_id) {
            if let Some(rowid) = self.get_rowid(&creator) {
                // Check if the blob also has holding (local state) data.
                if let Some(existing) = self.get_app_resource_blob(rowid, app_id) {
                    let meta = inspect_resource_blob(&existing);
                    if meta.has_holding {
                        // Both flags set — strip ownership, keep local state.
                        if let Some(stripped) = strip_ownership_from_blob(&existing) {
                            let stripped = set_blob_update_round(&stripped, update_round);
                            let _ = self.conn.execute_cached(
                                "UPDATE resources SET data = ?1 WHERE addrid = ?2 AND aidx = ?3 AND ctype = ?4",
                                params![stripped, rowid, app_id as i64, CTYPE_APP],
                            );
                        }
                    } else {
                        // Only ownership — delete the whole row.
                        let _ = self.conn.execute_cached(
                            "DELETE FROM resources WHERE addrid = ?1 AND aidx = ?2 AND ctype = ?3",
                            params![rowid, app_id as i64, CTYPE_APP],
                        );
                    }
                }
            }
        }
        let _ = self.conn.execute_cached(
            "DELETE FROM assetcreators WHERE asset = ?1 AND ctype = ?2",
            params![app_id as i64, CTYPE_APP],
        );
    }

    fn get_app_local_state_sql(&self, addr: &Address, app_id: u64) -> Option<AppLocalState> {
        let rowid = self.get_rowid(addr)?;
        // Go stores both app params and app local state in the same resources
        // table — params under creator's addrid, local state under the user's addrid,
        // both with the same aidx (app_id) and ctype=CTYPE_APP.
        // The resource blob's "y" flags distinguish them.
        let data: Vec<u8> = self
            .conn
            .query_row_cached(
                "SELECT data FROM resources WHERE addrid = ?1 AND aidx = ?2 AND ctype = ?3",
                params![rowid, app_id as i64, CTYPE_APP],
                |row| row.get(0),
            )
            .optional()
            .unwrap_or_else(|e| {
                tracing::warn!("SQLite error querying app local state: {}", e);
                None
            })?;

        // Check that the blob has the holding flag set.
        let meta = inspect_resource_blob(&data);
        if !meta.has_holding {
            // No holding flag — this is app params only, not local state.
            return None;
        }

        decode_app_local_state(&data).ok()
    }

    fn set_app_local_state_sql(&mut self, addr: &Address, app_id: u64, local_state: AppLocalState) {
        self.record_resource_pre_mutation(addr, app_id, CTYPE_APP);
        let rowid = self.get_or_insert_rowid(addr).expect("get_or_insert_rowid");
        let update_round = self.current_round.0;

        // Check if an app-params blob already exists at this key; if so, merge.
        let data = if let Some(existing) = self.get_app_resource_blob(rowid, app_id) {
            let meta = inspect_resource_blob(&existing);
            if meta.has_ownership {
                // Existing blob has app params — merge local state into it.
                merge_app_local_state_into_params(&existing, &local_state)
            } else {
                encode_app_local_state(&local_state)
            }
        } else {
            encode_app_local_state(&local_state)
        };
        // Stamp the resource blob with the current round's UpdateRound.
        let data = set_blob_update_round(&data, update_round);

        self.conn
            .execute_cached(
                "INSERT OR REPLACE INTO resources (addrid, aidx, data, ctype) VALUES (?1, ?2, ?3, ?4)",
                params![rowid, app_id as i64, data, CTYPE_APP],
            )
            .expect("set_app_local_state");
    }

    fn remove_app_local_state_sql(&mut self, addr: &Address, app_id: u64) {
        self.record_resource_pre_mutation(addr, app_id, CTYPE_APP);
        let update_round = self.current_round.0;
        if let Some(rowid) = self.get_rowid(addr) {
            // Check if the blob also has ownership (app params) data.
            if let Some(existing) = self.get_app_resource_blob(rowid, app_id) {
                let meta = inspect_resource_blob(&existing);
                if meta.has_ownership {
                    // Both flags set — strip holding, keep app params.
                    if let Some(stripped) = strip_holding_from_blob(&existing) {
                        let stripped = set_blob_update_round(&stripped, update_round);
                        let _ = self.conn.execute_cached(
                            "UPDATE resources SET data = ?1 WHERE addrid = ?2 AND aidx = ?3 AND ctype = ?4",
                            params![stripped, rowid, app_id as i64, CTYPE_APP],
                        );
                    }
                } else {
                    // Only holding — delete the whole row.
                    let _ = self.conn.execute_cached(
                        "DELETE FROM resources WHERE addrid = ?1 AND aidx = ?2 AND ctype = ?3",
                        params![rowid, app_id as i64, CTYPE_APP],
                    );
                }
            }
        }
    }

    fn remove_all_app_local_states_for_app_sql(&mut self, app_id: u64) {
        // Find all (addrid, data, address) rows for this app_id with a holding flag (local state).
        let rows: Vec<(i64, Vec<u8>, Vec<u8>)> = {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT r.addrid, r.data, a.address FROM resources r \
                     JOIN accountbase a ON a.rowid = r.addrid \
                     WHERE r.aidx = ?1 AND r.ctype = ?2",
                )
                .expect("prepare remove_all_app_local_states_for_app");
            stmt.query_map(params![app_id as i64, CTYPE_APP], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            })
            .expect("query remove_all_app_local_states_for_app")
            .filter_map(|r| r.ok())
            .collect()
        };

        // Track affected addresses and their local schemas for counter updates.
        let mut affected: Vec<(Address, StateSchema)> = Vec::new();

        let update_round = self.current_round.0;
        for (rowid, data, addr_bytes) in &rows {
            let meta = inspect_resource_blob(data);
            if !meta.has_holding {
                continue; // no local state in this blob
            }
            // Decode the local state schema before removing.
            if addr_bytes.len() == 32 {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(addr_bytes);
                let local_schema = decode_app_local_state(data)
                    .map(|ls| ls.schema)
                    .unwrap_or_default();
                affected.push((Address(arr), local_schema));
            }
            if meta.has_ownership {
                // Both flags set — strip local state, keep app params.
                if let Some(stripped) = strip_holding_from_blob(data) {
                    let stripped = set_blob_update_round(&stripped, update_round);
                    let _ = self.conn.execute_cached(
                        "UPDATE resources SET data = ?1 WHERE addrid = ?2 AND aidx = ?3 AND ctype = ?4",
                        params![stripped, rowid, app_id as i64, CTYPE_APP],
                    );
                }
            } else {
                // Only local state — delete the whole row.
                let _ = self.conn.execute_cached(
                    "DELETE FROM resources WHERE addrid = ?1 AND aidx = ?2 AND ctype = ?3",
                    params![rowid, app_id as i64, CTYPE_APP],
                );
            }
        }

        // Decrement total_apps_opted_in and subtract local schema for each affected account.
        for (addr, local_schema) in affected {
            let mut acct = self.get_or_default_account(&addr);
            acct.total_apps_opted_in = acct.total_apps_opted_in.saturating_sub(1);
            acct.total_app_schema = acct.total_app_schema.sub_schema(&local_schema);
            self.set_account(&addr, acct);
        }
    }

    fn get_box_sql(&self, app_id: u64, key: &[u8]) -> Option<Vec<u8>> {
        let full_key = make_box_key(app_id, key);
        self.conn
            .query_row_cached(
                "SELECT value FROM kvstore WHERE key = ?1",
                params![full_key],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()
            .unwrap_or(None)
    }

    fn set_box_sql(&mut self, app_id: u64, key: &[u8], value: Vec<u8>) {
        let full_key = make_box_key(app_id, key);

        // Record pre-mutation for trie tracking.
        if self.trie.is_some() {
            let old_value = self
                .conn
                .query_row_cached(
                    "SELECT value FROM kvstore WHERE key = ?1",
                    params![full_key],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .optional()
                .unwrap_or(None);
            self.pre_mutations.push(SqlitePreMutation::Kv {
                full_key: full_key.clone(),
                old_value,
            });
        }

        self.conn
            .execute_cached(
                "INSERT INTO kvstore (key, value) VALUES (?1, ?2) \
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![full_key, value],
            )
            .expect("set_box upsert");
    }

    fn delete_box_sql(&mut self, app_id: u64, key: &[u8]) -> bool {
        let full_key = make_box_key(app_id, key);

        // Record pre-mutation for trie tracking.
        if self.trie.is_some() {
            let old_value = self
                .conn
                .query_row_cached(
                    "SELECT value FROM kvstore WHERE key = ?1",
                    params![full_key],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .optional()
                .unwrap_or(None);
            if old_value.is_some() {
                self.pre_mutations.push(SqlitePreMutation::Kv {
                    full_key: full_key.clone(),
                    old_value,
                });
            }
        }

        let rows = self
            .conn
            .execute_cached("DELETE FROM kvstore WHERE key = ?1", params![full_key])
            .expect("delete_box");
        rows > 0
    }
}

impl LedgerStore for SqliteLedger {
    type Snapshot = SqliteSnapshot; // SAVEPOINT name + in-memory totals-delta state

    // ---- Accounts ----

    /// Read-through the block-scoped memo like every other state read (it is
    /// only active inside a block); an `Err` is never memoised, and `Ok(None)`
    /// is a genuinely absent row.
    fn try_get_account(&self, addr: &Address) -> Result<Option<AccountData>, AlgoError> {
        let _st = crate::follow_timing::StateTimer::read();
        self.read_cache.get_or_try_load(
            self.cache_active(),
            |m| &mut m.accounts,
            *addr,
            || self.load_account_checked(addr),
        )
    }

    fn get_account(&self, addr: &Address) -> Option<AccountData> {
        match LedgerStore::try_get_account(self, addr) {
            Ok(v) => v,
            Err(e) => {
                tracing::error!("get_account: {e}");
                None
            }
        }
    }

    /// The committed tip's rewards level, from the SAME source as the lock-free
    /// read pool: the persisted header at `acctrounds.acctbase`. The in-memory
    /// current level (which may belong to an in-flight scratch round) is used
    /// ONLY by a ledger that has no block store at all (an in-memory test
    /// ledger) or has committed nothing yet (round 0); a file-backed ledger
    /// with no readable tip header is an error, never a guess.
    fn tip_rewards_level(&self) -> Result<u64, AlgoError> {
        let round = self.last_committed_round()?.unwrap_or(0);
        if let Some(level) = self.rewards_cache.get(round) {
            return Ok(level);
        }
        match self.get_block_header_data(round)? {
            Some(_) => self.rewards_level_at(round),
            None if self.read_pool.is_none() || round == 0 => Ok(self.rewards_level()),
            None => Err(AlgoError::Ledger {
                message: format!(
                    "no block header at committed round {round} to read its rewards level from"
                ),
            }),
        }
    }

    fn set_account(&mut self, addr: &Address, mut account: AccountData) {
        // go `makeCompactAccountDeltas`: every account of the round's delta
        // gets `UpdateRound = round` (issue #2748). An empty record is
        // deleted at the commit, as in go, so it carries none.
        account.stamp_update_round(self.update_round_stamp);
        self.undo_note_account(addr);
        let _st = crate::follow_timing::StateTimer::write();
        // Write-through with exactly what a read of the stored blob returns.
        let stored = self
            .cache_active()
            .then(|| decode_account_data(&encode_account_data(&account)).ok());
        self.set_account_sql(addr, account);
        match stored {
            Some(v) => self.read_cache.put_account(addr, v),
            None => self.read_cache.inv_account(addr),
        }
    }

    fn remove_account(&mut self, addr: &Address) {
        self.undo_note_account(addr);
        let _st = crate::follow_timing::StateTimer::write();
        self.remove_account_sql(addr);
        self.read_cache.clear();
    }

    // ---- Asset Holdings ----

    fn get_asset_holding(&self, addr: &Address, asset_id: u64) -> Option<AssetHolding> {
        let _st = crate::follow_timing::StateTimer::read();
        self.read_cache.get_or_load(
            self.cache_active(),
            |m| &mut m.holdings,
            (*addr, asset_id),
            || self.get_asset_holding_sql(addr, asset_id),
        )
    }

    fn set_asset_holding(&mut self, addr: &Address, asset_id: u64, holding: AssetHolding) {
        self.undo_note_holding(addr, asset_id);
        let _st = crate::follow_timing::StateTimer::write();
        self.set_asset_holding_sql(addr, asset_id, holding);
        self.read_cache.inv_resource(addr, asset_id);
    }

    fn remove_asset_holding(&mut self, addr: &Address, asset_id: u64) {
        self.undo_note_holding(addr, asset_id);
        let _st = crate::follow_timing::StateTimer::write();
        self.remove_asset_holding_sql(addr, asset_id);
        self.read_cache.inv_resource(addr, asset_id);
    }

    fn has_asset_holding(&self, addr: &Address, asset_id: u64) -> bool {
        let _st = crate::follow_timing::StateTimer::read();
        self.get_asset_holding(addr, asset_id).is_some()
    }

    fn remove_all_asset_holdings_for_asset(&mut self, asset_id: u64) {
        let _st = crate::follow_timing::StateTimer::write();
        self.remove_all_asset_holdings_for_asset_sql(asset_id);
        self.read_cache.clear();
    }

    // ---- Asset Params ----

    fn get_asset_params(&self, asset_id: u64) -> Option<AssetParamsRecord> {
        let _st = crate::follow_timing::StateTimer::read();
        self.read_cache.get_or_load(
            self.cache_active(),
            |m| &mut m.asset_params,
            asset_id,
            || self.get_asset_params_sql(asset_id),
        )
    }

    fn set_asset_params(&mut self, asset_id: u64, record: AssetParamsRecord) {
        self.undo_note_asset_params(asset_id);
        let _st = crate::follow_timing::StateTimer::write();
        let owner = record.creator;
        self.set_asset_params_sql(asset_id, record);
        self.read_cache.inv_resource(&owner, asset_id);
    }

    fn remove_asset_params(&mut self, asset_id: u64) {
        self.undo_note_asset_params(asset_id);
        let _st = crate::follow_timing::StateTimer::write();
        self.remove_asset_params_sql(asset_id);
        self.read_cache.clear();
    }

    fn has_asset_params(&self, asset_id: u64) -> bool {
        let _st = crate::follow_timing::StateTimer::read();
        let count: i64 = self
            .conn
            .query_row_cached(
                "SELECT COUNT(*) FROM assetcreators WHERE asset = ?1 AND ctype = ?2",
                params![asset_id as i64, CTYPE_ASSET],
                |row| row.get(0),
            )
            .unwrap_or(0);
        count > 0
    }

    // ---- App Params ----

    fn get_app_params(&self, app_id: u64) -> Option<AppParams> {
        let _st = crate::follow_timing::StateTimer::read();
        self.read_cache.get_or_load(
            self.cache_active(),
            |m| &mut m.app_params,
            app_id,
            || self.get_app_params_sql(app_id),
        )
    }

    fn set_app_params(&mut self, app_id: u64, params: AppParams) {
        self.undo_note_app_params(app_id);
        let _st = crate::follow_timing::StateTimer::write();
        let owner = params.creator;
        self.set_app_params_sql(app_id, params);
        self.read_cache.inv_resource(&owner, app_id);
    }

    fn remove_app_params(&mut self, app_id: u64) {
        self.undo_note_app_params(app_id);
        let _st = crate::follow_timing::StateTimer::write();
        self.remove_app_params_sql(app_id);
        self.read_cache.clear();
    }

    fn has_app_params(&self, app_id: u64) -> bool {
        let _st = crate::follow_timing::StateTimer::read();
        let count: i64 = self
            .conn
            .query_row_cached(
                "SELECT COUNT(*) FROM assetcreators WHERE asset = ?1 AND ctype = ?2",
                params![app_id as i64, CTYPE_APP],
                |row| row.get(0),
            )
            .unwrap_or(0);
        count > 0
    }

    fn app_params_created_by(&self, creator: &Address) -> Vec<AppParams> {
        let _st = crate::follow_timing::StateTimer::read();
        let rowid = match self.get_rowid(creator) {
            Some(r) => r,
            None => return Vec::new(),
        };

        let mut stmt = self
            .conn
            .prepare("SELECT aidx, data FROM resources WHERE addrid = ?1 AND ctype = ?2")
            .expect("prepare app_params_created_by");

        let results: Vec<AppParams> = stmt
            .query_map(params![rowid, CTYPE_APP], |row| {
                let data: Vec<u8> = row.get(1)?;
                Ok(data)
            })
            .expect("query app_params_created_by")
            .filter_map(|r| r.ok())
            .filter_map(|data| {
                // Only include blobs with ownership flag.
                let meta = inspect_resource_blob(&data);
                if !meta.has_ownership {
                    return None;
                }
                decode_app_params(&data, *creator).ok()
            })
            .collect();

        results
    }

    // ---- App Local States ----

    fn get_app_local_state(&self, addr: &Address, app_id: u64) -> Option<AppLocalState> {
        let _st = crate::follow_timing::StateTimer::read();
        self.read_cache.get_or_load(
            self.cache_active(),
            |m| &mut m.local_states,
            (*addr, app_id),
            || self.get_app_local_state_sql(addr, app_id),
        )
    }

    fn set_app_local_state(&mut self, addr: &Address, app_id: u64, local_state: AppLocalState) {
        self.undo_note_local_state(addr, app_id);
        let _st = crate::follow_timing::StateTimer::write();
        self.set_app_local_state_sql(addr, app_id, local_state);
        self.read_cache.inv_resource(addr, app_id);
    }

    fn remove_app_local_state(&mut self, addr: &Address, app_id: u64) {
        self.undo_note_local_state(addr, app_id);
        let _st = crate::follow_timing::StateTimer::write();
        self.remove_app_local_state_sql(addr, app_id);
        self.read_cache.inv_resource(addr, app_id);
    }

    fn has_app_local_state(&self, addr: &Address, app_id: u64) -> bool {
        let _st = crate::follow_timing::StateTimer::read();
        self.get_app_local_state(addr, app_id).is_some()
    }

    fn remove_all_app_local_states_for_app(&mut self, app_id: u64) {
        let _st = crate::follow_timing::StateTimer::write();
        self.remove_all_app_local_states_for_app_sql(app_id);
        self.read_cache.clear();
    }

    fn app_local_states_for_addr(&self, addr: &Address) -> Vec<(u64, AppLocalState)> {
        let _st = crate::follow_timing::StateTimer::read();
        let rowid = match self.get_rowid(addr) {
            Some(r) => r,
            None => return Vec::new(),
        };

        let mut stmt = self
            .conn
            .prepare("SELECT aidx, data FROM resources WHERE addrid = ?1 AND ctype = ?2")
            .expect("prepare app_local_states_for_addr");

        let results: Vec<(u64, AppLocalState)> = stmt
            .query_map(params![rowid, CTYPE_APP], |row| {
                let aidx: i64 = row.get(0)?;
                let data: Vec<u8> = row.get(1)?;
                Ok((aidx, data))
            })
            .expect("query app_local_states_for_addr")
            .filter_map(|r| r.ok())
            .filter_map(|(aidx, data)| {
                // Check that the holding flag is set (local state present).
                let meta = inspect_resource_blob(&data);
                if !meta.has_holding {
                    return None; // no local state in this blob
                }
                let local = decode_app_local_state(&data).ok()?;
                Some((aidx as u64, local))
            })
            .collect();

        results
    }

    fn asset_holdings_for_addr(&self, addr: &Address) -> Vec<(u64, AssetHolding)> {
        let _st = crate::follow_timing::StateTimer::read();
        let rowid = match self.get_rowid(addr) {
            Some(r) => r,
            None => return Vec::new(),
        };

        let mut stmt = self
            .conn
            .prepare("SELECT aidx, data FROM resources WHERE addrid = ?1 AND ctype = ?2")
            .expect("prepare asset_holdings_for_addr");

        let results: Vec<(u64, AssetHolding)> = stmt
            .query_map(params![rowid, CTYPE_ASSET], |row| {
                let aidx: i64 = row.get(0)?;
                let data: Vec<u8> = row.get(1)?;
                Ok((aidx, data))
            })
            .expect("query asset_holdings_for_addr")
            .filter_map(|r| r.ok())
            .filter_map(|(aidx, data)| {
                // Check that the holding flag is set.
                let meta = inspect_resource_blob(&data);
                if !meta.has_holding {
                    return None;
                }
                let holding = decode_asset_holding(&data).ok()?;
                Some((aidx as u64, holding))
            })
            .collect();

        results
    }

    fn created_assets_for_addr(&self, addr: &Address) -> Vec<(u64, AssetParamsRecord)> {
        let _st = crate::follow_timing::StateTimer::read();
        let rowid = match self.get_rowid(addr) {
            Some(r) => r,
            None => return Vec::new(),
        };

        let mut stmt = self
            .conn
            .prepare("SELECT aidx, data FROM resources WHERE addrid = ?1 AND ctype = ?2")
            .expect("prepare created_assets_for_addr");

        let results: Vec<(u64, AssetParamsRecord)> = stmt
            .query_map(params![rowid, CTYPE_ASSET], |row| {
                let aidx: i64 = row.get(0)?;
                let data: Vec<u8> = row.get(1)?;
                Ok((aidx, data))
            })
            .expect("query created_assets_for_addr")
            .filter_map(|r| r.ok())
            .filter_map(|(aidx, data)| {
                // Only include blobs with ownership flag (creator/params data).
                let meta = inspect_resource_blob(&data);
                if !meta.has_ownership {
                    return None;
                }
                let params = decode_asset_params(&data).ok()?;
                Some((
                    aidx as u64,
                    AssetParamsRecord {
                        params,
                        creator: *addr,
                    },
                ))
            })
            .collect();

        results
    }

    fn created_apps_for_addr(&self, addr: &Address) -> Vec<(u64, AppParams)> {
        let _st = crate::follow_timing::StateTimer::read();
        let rowid = match self.get_rowid(addr) {
            Some(r) => r,
            None => return Vec::new(),
        };

        let mut stmt = self
            .conn
            .prepare("SELECT aidx, data FROM resources WHERE addrid = ?1 AND ctype = ?2")
            .expect("prepare created_apps_for_addr");

        let results: Vec<(u64, AppParams)> = stmt
            .query_map(params![rowid, CTYPE_APP], |row| {
                let aidx: i64 = row.get(0)?;
                let data: Vec<u8> = row.get(1)?;
                Ok((aidx, data))
            })
            .expect("query created_apps_for_addr")
            .filter_map(|r| r.ok())
            .filter_map(|(aidx, data)| {
                // Only include blobs with ownership flag.
                let meta = inspect_resource_blob(&data);
                if !meta.has_ownership {
                    return None;
                }
                decode_app_params(&data, *addr)
                    .ok()
                    .map(|p| (aidx as u64, p))
            })
            .collect();

        results
    }

    // ---- Box Storage ----

    fn get_box(&self, app_id: u64, key: &[u8]) -> Option<Vec<u8>> {
        let _st = crate::follow_timing::StateTimer::read();
        self.read_cache.get_or_load(
            self.cache_active(),
            |m| &mut m.boxes,
            (app_id, key.to_vec()),
            || self.get_box_sql(app_id, key),
        )
    }

    fn set_box(&mut self, app_id: u64, key: &[u8], value: Vec<u8>) {
        self.undo_note_box(app_id, key);
        let _st = crate::follow_timing::StateTimer::write();
        let stored = self.cache_active().then(|| value.clone());
        self.set_box_sql(app_id, key, value);
        match stored {
            Some(v) => self.read_cache.put_box(app_id, key, Some(v)),
            None => self.read_cache.inv_box(app_id, key),
        }
    }

    fn delete_box(&mut self, app_id: u64, key: &[u8]) -> bool {
        self.undo_note_box(app_id, key);
        let _st = crate::follow_timing::StateTimer::write();
        let result = self.delete_box_sql(app_id, key);
        if self.cache_active() {
            self.read_cache.put_box(app_id, key, None);
        }
        result
    }

    fn box_keys_for_app(&self, app_id: u64) -> Vec<Vec<u8>> {
        let _st = crate::follow_timing::StateTimer::read();
        // Build the prefix: "bx:" + big-endian app_id
        let prefix = make_box_key(app_id, b"");
        let prefix_len = prefix.len();

        // Use a range query: keys that start with the prefix.
        // SQLite BLOB comparison works lexicographically, so we query for
        // keys >= prefix AND < prefix with the last byte incremented (or use
        // LIKE with the X'...' hex literal). A simpler approach: fetch all
        // matching keys and strip the prefix in Rust.
        let mut stmt = self
            .conn
            .prepare("SELECT key FROM kvstore WHERE key >= ?1 AND key < ?2")
            .expect("prepare box_keys_for_app");

        // Upper bound: increment the last byte of the app_id portion.
        // Since the prefix is "bx:" + 8-byte BE app_id, the upper bound is
        // "bx:" + BE(app_id + 1). For app_id == u64::MAX this would overflow,
        // so handle that edge case by using "by:" as the upper bound (next
        // prefix after "bx:"), which constrains results to keys that start
        // with "bx:" and avoids matching unrelated kvstore keys.
        let results: Vec<Vec<u8>> = if app_id == u64::MAX {
            let upper = b"by:".to_vec();
            stmt.query_map(params![prefix, upper], |row| row.get::<_, Vec<u8>>(0))
                .expect("query box_keys_for_app")
                .map(|r| r.expect("read box key row"))
                .map(|full_key| full_key[prefix_len..].to_vec())
                .collect()
        } else {
            let upper = make_box_key(app_id + 1, b"");
            stmt.query_map(params![prefix, upper], |row| row.get::<_, Vec<u8>>(0))
                .expect("query box_keys_for_app")
                .map(|r| r.expect("read box key row"))
                .map(|full_key| full_key[prefix_len..].to_vec())
                .collect()
        };

        results
    }

    // ---- Leases ----

    fn check_lease(
        &self,
        sender: &Address,
        lease: &[u8; 32],
        current_round: u64,
    ) -> Result<(), AlgoError> {
        let _st = crate::follow_timing::StateTimer::read();
        self.lease_table.check(sender, lease, current_round)
    }

    fn record_lease(&mut self, sender: &Address, lease: &[u8; 32], last_valid: u64) {
        let _st = crate::follow_timing::StateTimer::write();
        self.lease_table.record(sender, lease, last_valid);
    }

    fn purge_expired_leases(&mut self, current_round: u64) {
        let _st = crate::follow_timing::StateTimer::write();
        self.lease_table.purge_expired(current_round);
    }

    // ---- Chain-level state (getters) ----

    fn current_round(&self) -> Round {
        self.current_round
    }

    fn earliest_round(&self) -> Round {
        self.earliest_round
    }

    fn rewards_level(&self) -> u64 {
        self.rewards_level
    }

    fn rewards_rate(&self) -> u64 {
        self.rewards_rate
    }

    fn rewards_residue(&self) -> u64 {
        self.rewards_residue
    }

    fn rewards_recalculation_round(&self) -> u64 {
        self.rewards_recalculation_round
    }

    fn fee_sink(&self) -> Address {
        self.fee_sink
    }

    fn rewards_pool(&self) -> Address {
        self.rewards_pool
    }

    fn genesis_id(&self) -> &str {
        &self.genesis_id
    }

    fn genesis_hash(&self) -> &[u8; 32] {
        &self.genesis_hash
    }

    fn protocol(&self) -> &str {
        &self.protocol
    }

    fn txn_counter(&self) -> u64 {
        self.txn_counter
    }

    fn account_totals(&self) -> crate::state_delta::AccountTotals {
        SqliteLedger::account_totals(self)
    }

    fn total_reward_units(&self) -> Result<u64, AlgoError> {
        SqliteLedger::total_reward_units(self)
    }

    // ---- Chain-level state (setters) ----

    fn set_current_round(&mut self, round: Round) {
        if self.undo.window() != 0 && self.in_block {
            self.undo_note_round(round);
        }
        self.current_round = round;
    }

    fn undo_window(&self) -> u64 {
        self.undo.window()
    }

    fn undo_retained(&self) -> (usize, usize) {
        self.undo.retained()
    }

    fn set_undo_budget_bytes(&mut self, budget: usize) {
        self.undo.set_budget_bytes(budget);
    }

    fn set_undo_window(&mut self, window: u64) {
        self.undo.set_window(window);
        if window == 0 {
            self.undo_capture = None;
        }
    }

    fn earliest_simulate_round(&mut self) -> Round {
        self.undo_flush_complete_round();
        self.undo.earliest_start(self.current_round)
    }

    fn rewind_to(&mut self, start: Round) -> Option<crate::undo_journal::Rewind> {
        self.undo_flush_complete_round();
        self.undo.rewind_to(start, self.current_round)
    }

    fn begin_scratch_writes(&mut self) {
        // Autocommit only: a block span is already one transaction.
        if self.conn.is_autocommit() {
            let _ = self.conn.execute_batch("BEGIN DEFERRED");
        }
    }

    fn end_scratch_writes(&mut self) {
        if !self.conn.is_autocommit() && !self.in_block {
            let _ = self.conn.execute_batch("COMMIT");
        }
    }

    fn set_earliest_round(&mut self, round: Round) {
        self.earliest_round = round;
    }

    fn set_rewards_level(&mut self, level: u64) {
        self.rewards_level = level;
    }

    fn set_update_round_stamp(&mut self, round: u64) {
        self.update_round_stamp = round;
    }

    fn set_rewards_rate(&mut self, rate: u64) {
        self.rewards_rate = rate;
    }

    fn set_rewards_residue(&mut self, residue: u64) {
        self.rewards_residue = residue;
    }

    fn set_rewards_recalculation_round(&mut self, round: u64) {
        self.rewards_recalculation_round = round;
    }

    fn set_fee_sink(&mut self, addr: Address) {
        self.fee_sink = addr;
    }

    fn set_rewards_pool(&mut self, addr: Address) {
        self.rewards_pool = addr;
    }

    fn set_genesis_id(&mut self, id: String) {
        self.genesis_id = id;
    }

    fn set_genesis_hash(&mut self, hash: [u8; 32]) {
        self.genesis_hash = hash;
    }

    // The chain snapshot stores the protocol copy-on-write: it is captured
    // here, by the first change inside a block. That is sound only because
    // this method and `apply_chain_snapshot` (the restore) are the sole
    // writers of `self.protocol` (pinned by
    // `protocol_change_inside_a_block_is_rolled_back`; issue #1768).
    fn set_protocol(&mut self, protocol: String) {
        if protocol != self.protocol {
            if let Some(snap) = self.chain_snapshot.as_mut() {
                if snap.protocol.is_none() {
                    snap.protocol = Some(self.protocol.clone());
                }
            }
        }
        self.protocol = protocol;
    }

    fn set_txn_counter(&mut self, counter: u64) {
        self.txn_counter = counter;
    }

    // ---- Snapshot / Restore (SAVEPOINTs) ----
    //
    // NOTE: `snapshot` and `restore_snapshot` only revert database-stored state
    // (accounts, resources, assetcreators, meta). They do NOT revert cached
    // chain-level fields (current_round, rewards_level, fee_sink, etc.) on the
    // SqliteLedger struct. Those cached fields are only modified inside
    // `apply_block`, which has its own save/restore logic for chain-level state
    // before calling into transaction processing. SAVEPOINTs are used for
    // per-transaction rollback within a block, where chain-level state does not
    // change.

    fn snapshot(&self, _addrs: &[Address]) -> SqliteSnapshot {
        let _st = crate::follow_timing::StateTimer::write();
        // Issue #2162: outside any transaction (simulate) a plain BEGIN, whose
        // ROLLBACK writes nothing; inside one, a nested SAVEPOINT.
        let scope = if self.conn.is_autocommit() {
            self.conn.execute_batch("BEGIN").expect("begin snapshot");
            SnapshotScope::Transaction
        } else {
            let n = self.savepoint_counter.fetch_add(1, Ordering::Relaxed);
            let name = format!("sp_{n}");
            self.conn
                .execute_batch(&format!("SAVEPOINT {name}"))
                .expect("savepoint");
            SnapshotScope::Savepoint(name)
        };
        // Issue #1521: capture the in-memory totals-delta state alongside the
        // SQL SAVEPOINT so `restore_snapshot` can revert it too -- see
        // `SqliteSnapshot`'s doc comment for why this is necessary.
        SqliteSnapshot {
            scope,
            totals_delta: self.pending_totals_delta,
            online_touched: self.pending_online_touched.clone(),
        }
    }

    fn snapshot_with_ids(
        &self,
        _addrs: &[Address],
        _asset_ids: &[u64],
        _app_ids: &[u64],
    ) -> SqliteSnapshot {
        let _st = crate::follow_timing::StateTimer::write();
        // SQLite SAVEPOINTs capture all changes, no need to filter by addr/id.
        self.snapshot(_addrs)
    }

    fn restore_snapshot(&mut self, snapshot: SqliteSnapshot) {
        let _st = crate::follow_timing::StateTimer::write();
        // `ROLLBACK TO SAVEPOINT` reverts the changes made since the savepoint
        // but does NOT remove the savepoint from the transaction stack — the
        // savepoint (and, when it is the outermost one with no enclosing
        // BEGIN, the implicit transaction SQLite opened for it) stays active.
        // We must also `RELEASE` it. For the outermost savepoint the RELEASE
        // commits the now-empty (already rolled-back) implicit transaction and
        // closes it; for a savepoint nested inside an explicit BEGIN (the
        // block-apply path) the RELEASE merely pops it off the stack, leaving
        // the enclosing transaction open and the rolled-back state intact.
        //
        // Without the RELEASE the simulate path (which calls `snapshot`
        // directly, with no surrounding BEGIN) leaves a lingering open
        // transaction, so the next write fails with "cannot start a
        // transaction within a transaction" (BT-298). go-algorand's simulator
        // (ledger/simulation/simulator.go) evaluates against an eval snapshot
        // and never mutates the real ledger; this keeps the SQLite ledger
        // exactly as simulate found it, with no open transaction left behind.
        match &snapshot.scope {
            SnapshotScope::Savepoint(sp) => self
                .conn
                .execute_batch(&format!(
                    "ROLLBACK TO SAVEPOINT {sp}; RELEASE SAVEPOINT {sp};"
                ))
                .expect("rollback to and release savepoint"),
            // The snapshot opened the transaction: discard it whole (issue
            // #2162), nothing reaches the WAL.
            SnapshotScope::Transaction => self
                .conn
                .execute_batch("ROLLBACK")
                .expect("rollback snapshot transaction"),
        }
        // Issue #1521: also revert the in-memory totals-delta state to what
        // it was at the matching `snapshot()` call, undoing any speculative
        // `set_account`/`remove_account` folds the rolled-back writes made.
        // See `SqliteSnapshot`'s doc comment for the full rationale.
        self.pending_totals_delta = snapshot.totals_delta;
        self.pending_online_touched = snapshot.online_touched;
        // Issue #1757: `ROLLBACK TO SAVEPOINT` reverted rows behind the memo.
        self.read_cache.clear();
    }

    fn save_scratch_state(&mut self) -> Option<Box<dyn std::any::Any>> {
        // The lease table is NOT cloned (issue #1720): an undo journal is
        // opened instead and records only the leases the scratch apply adds,
        // overwrites or purges, so the per-block cost is proportional to the
        // block, not to the whole table. `lease_snapshot` is not reused: it is
        // taken at `begin_block` (before any earlier mutation in the same open
        // block) and is consumed by `rollback_block`, so it is not the state at
        // scratch-apply time and must stay untouched.
        // The SAVEPOINT covers the SQL tables and `snapshot` the totals
        // delta; the lease table and the append-only trie pre-mutation log
        // are in-memory only (same pair `apply_block_caching_delta`'s
        // group-delta scratch apply restores by hand).
        if !self.lease_table.try_begin_undo() {
            // A journal is already open (an earlier scratch apply never
            // restored). Opening a second would corrupt both: report the
            // store as unable to roll back so the caller skips shadowing.
            tracing::error!(
                "save_scratch_state: lease undo journal already open; scratch apply skipped"
            );
            return None;
        }
        Some(Box::new(self.pre_mutations.len()))
    }

    fn restore_scratch_state(&mut self, saved: Box<dyn std::any::Any>) {
        self.read_cache.clear();
        match saved.downcast::<usize>() {
            Ok(pre_mutations_len) => {
                self.lease_table.rollback_undo();
                self.pre_mutations.truncate(*pre_mutations_len);
            }
            Err(_) => {
                // The state was produced by a different store type. Still
                // close the journal `save_scratch_state` opened (reverting the
                // scratch leases) so it can never leak or grow; the trie
                // pre-mutation log cannot be truncated without the saved length.
                self.lease_table.rollback_undo();
                tracing::error!(
                    "restore_scratch_state: saved scratch state has an unexpected type; lease undo journal was rolled back but the trie pre-mutation log was not truncated"
                );
                debug_assert!(false, "restore_scratch_state: unexpected saved state type");
            }
        }
    }

    fn tracker_rows_fingerprint(&self) -> Option<u64> {
        use std::hash::{Hash, Hasher};
        // Content digest of the newest rows of each per-round tracker table
        // plus the table's min/max key. A scratch pass can only touch the
        // block being applied (the newest rows), so replacements (INSERT OR
        // REPLACE / UPDATE of an existing row) and retention pruning (min key)
        // are both visible, at O(rows read) -- no table scans. The large
        // trie-node table (`accounthashes`) is deliberately not covered.
        // Any failed query returns `None` (logged once) so an unreadable table
        // is skipped instead of hashing to the same value on both sides.
        const NEWEST_ROWS: i64 = 8;
        // (table, key column, payload columns)
        const TABLES: [(&str, &str, &str); 5] = [
            ("blockdb.blocks", "rnd", "proto, hdrdata"),
            ("txtail", "rnd", "data"),
            ("onlineroundparamstail", "rnd", "data"),
            (
                "votersnapshot",
                "round",
                "voterscommitment, onlinetotalweight",
            ),
            ("votersparticipants", "round", "participants"),
        ];
        fn unreadable(table: &str, e: &dyn std::fmt::Display) -> Option<u64> {
            static WARNED: std::sync::atomic::AtomicBool =
                std::sync::atomic::AtomicBool::new(false);
            if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                tracing::error!(
                    "tracker_rows_fingerprint: cannot read {table}: {e}; scratch invariant checks that need it are skipped"
                );
            }
            None
        }
        let mut h = std::collections::hash_map::DefaultHasher::new();
        // The block archive writes of an open span are buffered (DIV-009), so
        // the file rows above do not see them: fold their count in, a scratch
        // pass must not add any.
        self.pending_archive.ops.len().hash(&mut h);
        self.staged_archive.ops.len().hash(&mut h);
        for (table, key, payload) in TABLES {
            let bounds: Result<(Option<i64>, Option<i64>), _> = self.conn.query_row(
                &format!("SELECT MIN({key}), MAX({key}) FROM {table}"),
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            );
            let bounds = match bounds {
                Ok(b) => b,
                Err(e) => return unreadable(table, &e),
            };
            (table, bounds).hash(&mut h);
            let sql = format!(
                "SELECT {key}, {payload} FROM {table} ORDER BY {key} DESC LIMIT {NEWEST_ROWS}"
            );
            let mut stmt = match self.conn.prepare_cached(&sql) {
                Ok(s) => s,
                Err(e) => return unreadable(table, &e),
            };
            let ncols = stmt.column_count();
            let rows = stmt.query_map([], |r| {
                let mut cells: Vec<rusqlite::types::Value> = Vec::with_capacity(ncols);
                for c in 0..ncols {
                    cells.push(r.get::<_, rusqlite::types::Value>(c)?);
                }
                Ok(cells)
            });
            let rows = match rows {
                Ok(rows) => rows,
                Err(e) => return unreadable(table, &e),
            };
            for row in rows {
                match row {
                    Ok(cells) => format!("{cells:?}").hash(&mut h),
                    Err(e) => return unreadable(table, &e),
                }
            }
        }
        Some(h.finish())
    }

    fn scratch_invariant_fingerprint(&self) -> Option<u64> {
        use std::hash::{Hash, Hasher};
        let mut online: Vec<_> = self.pending_online_touched.iter().collect();
        online.sort();
        let mut h = std::collections::hash_map::DefaultHasher::new();
        (
            self.lease_table.fingerprint(),
            self.pre_mutations.len(),
            format!("{:?}", self.pending_totals_delta),
            online,
        )
            .hash(&mut h);
        Some(h.finish())
    }

    // ---- Min balance ----

    fn min_balance_with_state(&self, _addr: &Address, account: &AccountData) -> u64 {
        // Matches go-algorand's `AccountData.MinBalance`: the schema cost
        // is derived once from the account's own aggregate
        // `total_app_schema` field via `crate::params::min_balance`. Do
        // NOT also rescan `app_local_states_for_addr`/`app_params_created_by`
        // and re-add their schema cost -- that double-counts it (issue #989).
        crate::params::min_balance(account)
    }

    // ---- Trie integration ----

    fn enable_trie(&mut self) {
        // Try to load persisted trie from DB; fall back to empty on error.
        if self.load_trie().is_err() {
            self.trie = Some(crate::merkle_trie::MerkleTrie::new(
                crate::trie_hash::ELEMENT_SIZE,
            ));
        }
        self.apply_trie_cache_target();
        self.pre_mutations.clear();
    }

    fn trie_enabled(&self) -> bool {
        self.trie.is_some()
    }

    fn finalize_trie_updates(&mut self) -> Option<[u8; 32]> {
        use crate::trie_hash::{
            account_hash_v6, extract_raw_affinity, kv_hash_v6, resource_hash_v6_with_kind, HashKind,
        };

        // Take the trie out of self to avoid borrow conflicts.
        let mut trie = self.trie.take()?;
        let mutations = std::mem::take(&mut self.pre_mutations);

        for mutation in mutations {
            match mutation {
                SqlitePreMutation::Account { addr, old_data } => {
                    // Delete old element.
                    if let Some(old) = old_data.as_ref().filter(|a| !a.is_empty()) {
                        let old_elem = account_hash_v6(&addr, old);
                        if let Err(e) = trie.delete(&old_elem) {
                            tracing::warn!("trie delete account failed: {}", e);
                        }
                    }
                    // Add new element if account still exists.
                    if let Some(new_data) = self.get_account(&addr).filter(|a| !a.is_empty()) {
                        let new_elem = account_hash_v6(&addr, &new_data);
                        if let Err(e) = trie.add(&new_elem) {
                            tracing::warn!("trie add account failed: {}", e);
                        }
                    }
                }
                SqlitePreMutation::Resource {
                    addr,
                    index,
                    old_blob,
                    ctype,
                    old_affinity,
                } => {
                    let kind = if ctype == CTYPE_APP {
                        HashKind::App
                    } else {
                        HashKind::Asset
                    };

                    // Delete old element using captured old_affinity (from old blob).
                    if let Some(ref old) = old_blob {
                        let old_elem =
                            resource_hash_v6_with_kind(&addr, index, old, old_affinity, kind);
                        if let Err(e) = trie.delete(&old_elem) {
                            tracing::warn!("trie delete resource failed: {}", e);
                        }
                    }

                    // Read current blob from DB and derive affinity from it,
                    // matching Go's ResourcesHashBuilderV6 which uses resData.UpdateRound.
                    let new_blob = self.get_rowid(&addr).and_then(|rowid| {
                        self.conn
                            .query_row_cached(
                                "SELECT data FROM resources WHERE addrid = ?1 AND aidx = ?2 AND ctype = ?3",
                                params![rowid, index as i64, ctype],
                                |row| row.get::<_, Vec<u8>>(0),
                            )
                            .optional()
                            .unwrap_or(None)
                    });
                    if let Some(ref new) = new_blob {
                        let new_affinity = extract_raw_affinity(new);
                        let new_elem =
                            resource_hash_v6_with_kind(&addr, index, new, new_affinity, kind);
                        if let Err(e) = trie.add(&new_elem) {
                            tracing::warn!("trie add resource failed: {}", e);
                        }
                    }
                }
                SqlitePreMutation::Kv {
                    full_key,
                    old_value,
                } => {
                    // Delete old trie element if the key previously existed.
                    if let Some(ref old_val) = old_value {
                        let old_elem = kv_hash_v6(&full_key, old_val);
                        if let Err(e) = trie.delete(&old_elem) {
                            tracing::warn!("trie delete kv failed: {}", e);
                        }
                    }

                    // Add new trie element if the key still exists in the kvstore.
                    let new_value: Option<Vec<u8>> = self
                        .conn
                        .query_row_cached(
                            "SELECT value FROM kvstore WHERE key = ?1",
                            params![full_key],
                            |row| row.get::<_, Vec<u8>>(0),
                        )
                        .optional()
                        .unwrap_or(None);
                    if let Some(ref new_val) = new_value {
                        let new_elem = kv_hash_v6(&full_key, new_val);
                        if let Err(e) = trie.add(&new_elem) {
                            tracing::warn!("trie add kv failed: {}", e);
                        }
                    }
                }
            }
        }

        // Note: No H2 cascade needed. Resource trie elements use the resource's
        // own UpdateRound for affinity (extracted from the blob via extract_raw_affinity),
        // not the account's. This matches Go's ResourcesHashBuilderV6 which passes
        // resData.UpdateRound. Account affinity changes do not affect resource elements.

        let root = match trie.root_hash() {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("merkle_trie: root_hash failed during apply: {e}");
                // Restore the trie so the caller can recover / retry.
                self.trie = Some(trie);
                return None;
            }
        };
        self.trie = Some(trie);
        Some(root)
    }

    // ---- Block / Certificate Storage ----

    fn put_block(
        &mut self,
        round: u64,
        proto: &str,
        hdrdata: &[u8],
        blkdata: &[u8],
    ) -> Result<(), AlgoError> {
        let _st = crate::follow_timing::StateTimer::write();
        if self.in_block {
            // DIVERGENCE DIV-009: buffered; `commit_block` writes it.
            self.pending_archive.ops.push(ArchiveOp::Block {
                round: round as i64,
                proto: proto.to_string(),
                hdr: hdrdata.to_vec(),
                blk: blkdata.to_vec(),
                insert_ignore: false,
            });
            return Ok(());
        }
        // DIVERGENCE DIV-011: staged writes go first, in order.
        self.drain_staged_archive()?;
        self.conn
            .execute_cached(
                "INSERT INTO blockdb.blocks (rnd, proto, hdrdata, blkdata) VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(rnd) DO UPDATE SET proto=excluded.proto, hdrdata=excluded.hdrdata, blkdata=excluded.blkdata",
                params![round as i64, proto, hdrdata, blkdata],
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("put_block error: {e}"),
            })?;
        Ok(())
    }

    fn get_block_data(&self, round: u64) -> Result<Option<Vec<u8>>, AlgoError> {
        match self.buffered_block(round) {
            Buffered::Hit((_, _, blk)) => return Ok(Some(blk.to_vec())),
            Buffered::Gone => return Ok(None),
            Buffered::Miss => {}
        }
        let _st = crate::follow_timing::StateTimer::read();
        let found = self
            .conn
            .query_row_cached(
                "SELECT blkdata FROM blockdb.blocks WHERE rnd = ?1",
                params![round as i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| AlgoError::Ledger {
                message: format!("get_block_data error: {e}"),
            })?;
        if found.is_none() {
            if let Some((_, _, blk)) = self.staged_header_only(round) {
                return Ok(Some(blk.to_vec()));
            }
        }
        Ok(found)
    }

    fn get_block_header_data(&self, round: u64) -> Result<Option<Vec<u8>>, AlgoError> {
        match self.buffered_block(round) {
            Buffered::Hit((_, hdr, _)) => return Ok(Some(hdr.to_vec())),
            Buffered::Gone => return Ok(None),
            Buffered::Miss => {}
        }
        let _st = crate::follow_timing::StateTimer::read();
        let found = self
            .conn
            .query_row_cached(
                "SELECT hdrdata FROM blockdb.blocks WHERE rnd = ?1",
                params![round as i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| AlgoError::Ledger {
                message: format!("get_block_header_data error: {e}"),
            })?;
        if found.is_none() {
            if let Some((_, hdr, _)) = self.staged_header_only(round) {
                return Ok(Some(hdr.to_vec()));
            }
        }
        Ok(found)
    }

    fn get_block_cert(&self, round: u64) -> Result<Option<Vec<u8>>, AlgoError> {
        if self.in_block {
            match self.pending_archive.latest_cert(round as i64) {
                Buffered::Hit(cert) => return Ok(Some(cert.to_vec())),
                Buffered::Gone => return Ok(None),
                Buffered::Miss => {}
            }
        }
        match self.staged_archive.latest_cert(round as i64) {
            Buffered::Hit(cert) => return Ok(Some(cert.to_vec())),
            Buffered::Gone => return Ok(None),
            Buffered::Miss => {}
        }
        let _st = crate::follow_timing::StateTimer::read();
        self.conn
            .query_row_cached(
                "SELECT certdata FROM blockdb.blocks WHERE rnd = ?1",
                params![round as i64],
                |row| row.get::<_, Option<Vec<u8>>>(0),
            )
            .optional()
            .map(|opt| opt.flatten())
            .map_err(|e| AlgoError::Ledger {
                message: format!("get_block_cert error: {e}"),
            })
    }

    fn get_block_proto(&self, round: u64) -> Result<Option<String>, AlgoError> {
        match self.buffered_block(round) {
            Buffered::Hit((proto, _, _)) => return Ok(Some(proto.to_string())),
            Buffered::Gone => return Ok(None),
            Buffered::Miss => {}
        }
        let _st = crate::follow_timing::StateTimer::read();
        let found = self
            .conn
            .query_row_cached(
                "SELECT proto FROM blockdb.blocks WHERE rnd = ?1",
                params![round as i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| AlgoError::Ledger {
                message: format!("get_block_proto error: {e}"),
            })?;
        if found.is_none() {
            if let Some((proto, _, _)) = self.staged_header_only(round) {
                return Ok(Some(proto.to_string()));
            }
        }
        Ok(found)
    }

    fn put_block_cert(&mut self, round: u64, certdata: &[u8]) -> Result<(), AlgoError> {
        let _st = crate::follow_timing::StateTimer::write();
        if self.in_block {
            // DIVERGENCE DIV-009: buffered; `commit_block` writes it. The
            // row must exist, buffered or already archived.
            let exists = match self.buffered_row_state(round as i64) {
                Some(state) => state,
                None => self
                    .conn
                    .query_row_cached(ARCHIVE_SQL_MAIN.exists, params![round as i64], |r| {
                        r.get::<_, bool>(0)
                    })
                    .map_err(|e| AlgoError::Ledger {
                        message: format!("put_block_cert error: {e}"),
                    })?,
            };
            if !exists {
                return Err(AlgoError::Ledger {
                    message: format!("put_block_cert: no block row for round {round}"),
                });
            }
            self.pending_archive.ops.push(ArchiveOp::Cert {
                round: round as i64,
                cert: certdata.to_vec(),
            });
            return Ok(());
        }
        // DIVERGENCE DIV-011: staged writes go first, in order.
        self.drain_staged_archive()?;
        let rows_affected = self
            .conn
            .execute_cached(
                "UPDATE blockdb.blocks SET certdata = ?2 WHERE rnd = ?1",
                params![round as i64, certdata],
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("put_block_cert error: {e}"),
            })?;
        if rows_affected == 0 {
            return Err(AlgoError::Ledger {
                message: format!("put_block_cert: no block row for round {round}"),
            });
        }
        Ok(())
    }

    // ---- TxTail Storage ----

    fn put_txtail(&mut self, round: u64, data: &[u8]) -> Result<(), AlgoError> {
        let _st = crate::follow_timing::StateTimer::write();
        self.invalidate_span_txids_for(round);
        self.conn
            .execute_cached(
                "INSERT OR REPLACE INTO txtail (rnd, data) VALUES (?1, ?2)",
                params![round as i64, data],
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("put_txtail error: {e}"),
            })?;
        Ok(())
    }

    fn get_txtail(&self, round: u64) -> Result<Option<Vec<u8>>, AlgoError> {
        let _st = crate::follow_timing::StateTimer::read();
        self.conn
            .query_row_cached(
                "SELECT data FROM txtail WHERE rnd = ?1",
                params![round as i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| AlgoError::Ledger {
                message: format!("get_txtail error: {e}"),
            })
    }

    fn txtail_confirmed_txids(
        &self,
        txids: &[algo_types::Digest],
        max_txn_life: u64,
    ) -> std::collections::HashSet<algo_types::Digest> {
        #[cfg(any(test, feature = "test-hooks"))]
        self.confirmed_txid_loads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.txtail_found(txids, max_txn_life)
    }

    fn txtail_contains_txid(&self, txid: &algo_types::Digest, max_txn_life: u64) -> bool {
        if self.in_block {
            return self
                .txtail_found(std::slice::from_ref(txid), max_txn_life)
                .contains(txid);
        }
        // The pool's per-submission check: no allocation.
        let (cache, _) = self.synced_txtail_cache(max_txn_life);
        cache.contains_within(txid, max_txn_life)
    }

    // ---- Pruning ----

    fn forget_before(&mut self, round: u64) -> Result<(), AlgoError> {
        let _st = crate::follow_timing::StateTimer::write();
        if self.in_block {
            // DIVERGENCE DIV-009: part of the buffered archive write.
            self.pending_archive.ops.push(ArchiveOp::Prune {
                below: round as i64,
            });
        } else {
            // DIVERGENCE DIV-011: staged writes go first, in order.
            self.drain_staged_archive()?;
            self.conn
                .execute_cached(
                    "DELETE FROM blockdb.blocks WHERE rnd < ?1",
                    params![round as i64],
                )
                .map_err(|e| AlgoError::Ledger {
                    message: format!("forget_before blocks error: {e}"),
                })?;
        }
        self.conn
            .execute_cached("DELETE FROM txtail WHERE rnd < ?1", params![round as i64])
            .map_err(|e| AlgoError::Ledger {
                message: format!("forget_before txtail error: {e}"),
            })?;
        Ok(())
    }

    fn retention_config(&self) -> crate::store_trait::RetentionConfig {
        self.retention
    }

    // ---- State-proof verification-context tracker ----

    fn put_state_proof_verification_context(
        &mut self,
        last_attested_round: u64,
        data: &[u8],
    ) -> Result<(), AlgoError> {
        self.conn
            .execute_cached(
                "INSERT OR REPLACE INTO stateproofverification (lastattestedround, verificationcontext) VALUES (?1, ?2)",
                params![last_attested_round as i64, data],
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("put_state_proof_verification_context error: {e}"),
            })?;
        Ok(())
    }

    fn get_state_proof_verification_context(
        &self,
        last_attested_round: u64,
    ) -> Result<Option<Vec<u8>>, AlgoError> {
        self.conn
            .query_row_cached(
                "SELECT verificationcontext FROM stateproofverification WHERE lastattestedround = ?1",
                params![last_attested_round as i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| AlgoError::Ledger {
                message: format!("get_state_proof_verification_context error: {e}"),
            })
    }

    fn delete_state_proof_verification_contexts_before(
        &mut self,
        before_round: u64,
    ) -> Result<(), AlgoError> {
        self.conn
            .execute_cached(
                "DELETE FROM stateproofverification WHERE lastattestedround < ?1",
                params![before_round as i64],
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("delete_state_proof_verification_contexts_before error: {e}"),
            })?;
        Ok(())
    }

    // ---- Voters snapshot cache (issue #780) ----

    fn online_accounts(&self) -> Vec<(Address, AccountData)> {
        let mut stmt = match self
            .conn
            .prepare("SELECT address, data FROM accountbase WHERE normalizedonlinebalance > 0")
        {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("online_accounts: prepare error: {e}");
                return Vec::new();
            }
        };
        let rows = match stmt.query_map([], |row| {
            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
        }) {
            Ok(r) => r,
            Err(e) => {
                tracing::error!("online_accounts: query error: {e}");
                return Vec::new();
            }
        };

        let mut out = Vec::new();
        for row in rows {
            let (addr_bytes, data) = match row {
                Ok(v) => v,
                Err(e) => {
                    tracing::error!("online_accounts: row read error: {e}");
                    continue;
                }
            };
            let addr_len = addr_bytes.len();
            let addr_arr: [u8; 32] = match addr_bytes.try_into() {
                Ok(a) => a,
                Err(_) => {
                    tracing::error!("online_accounts: bad address length {addr_len} (expected 32)");
                    continue;
                }
            };
            match decode_account_data(&data) {
                Ok(account) => {
                    if account.status == AccountStatus::Online {
                        out.push((Address(addr_arr), account));
                    }
                }
                Err(e) => tracing::error!("online_accounts: decode error: {e}"),
            }
        }
        out
    }

    fn for_each_online_account_ordered(&self, visit: &mut dyn FnMut(Address, AccountData) -> bool) {
        // Ascending address order with early exit (issue #1817): the online
        // addresses come from the covering partial index and are sorted in
        // memory, the account rows are point-looked-up lazily (see
        // `online_addresses_after` for why not `ORDER BY address`).
        for addr in self.online_addresses_after(None) {
            if let Some(account) = self.online_account_at(&addr) {
                if !visit(Address(addr), account) {
                    return;
                }
            }
        }
    }

    fn pending_modified_addresses(&self) -> Option<Vec<Address>> {
        Some(self.knock_pending_addresses().into_iter().collect())
    }

    fn for_each_knock_offline_candidate_page(
        &self,
        round: u64,
        challenge_round: u64,
        after: Option<&Address>,
        max_rows: usize,
        visit: &mut dyn FnMut(Address, AccountData) -> bool,
    ) -> Option<Address> {
        // Issue #1895: keyset-paginated twin of
        // `for_each_knock_offline_candidate_ordered` (same selection, same
        // order, resumable strictly after `after`), so the proposer can drop
        // the ledger mutex between bounded chunks.
        let max_rows = max_rows.max(1);
        self.ensure_knock_index();
        let mut overlay = self.knock_pending_addresses();
        let candidates = {
            let guard = self.knock_index.borrow();
            let index = guard.as_ref().expect("built above");
            overlay.extend(index.unsettled.iter().copied());
            let limit = match self.knock_fallback_divisor {
                0 => usize::MAX,
                d => index.len() / d,
            };
            index.candidates(round, challenge_round, &overlay, limit)
        };
        let Some(mut order) = candidates else {
            return self.online_account_page(after, max_rows, visit);
        };
        order.extend(overlay.iter().map(|a| a.0));
        use std::ops::Bound;
        let lower = after.map_or(Bound::Unbounded, |a| Bound::Excluded(a.0));
        let mut last: Option<Address> = None;
        for (scanned, &a) in order.range((lower, Bound::Unbounded)).enumerate() {
            if scanned >= max_rows {
                return last;
            }
            let addr = Address(a);
            last = Some(addr);
            let Some(acct) = self.get_account(&addr) else {
                continue;
            };
            // Same membership as the full ordered stream.
            if account_nob_i64(&acct) <= 0 || acct.status != AccountStatus::Online {
                continue;
            }
            if !visit(addr, acct) {
                return None;
            }
        }
        None
    }

    fn for_each_knock_offline_candidate_ordered(
        &self,
        round: u64,
        challenge_round: u64,
        visit: &mut dyn FnMut(Address, AccountData) -> bool,
    ) {
        // Issue #1885: answer from the candidate index; only candidates are
        // read and decoded. Addresses with uncommitted writes (this block /
        // scratch pass) or unsettled entries are never answered from the
        // index: they are re-read from the connection, which sees (and
        // correctly rolls back) the in-flight writes.
        self.ensure_knock_index();
        let mut overlay = self.knock_pending_addresses();
        let candidates = {
            let guard = self.knock_index.borrow();
            let index = guard.as_ref().expect("built above");
            overlay.extend(index.unsettled.iter().copied());
            let limit = match self.knock_fallback_divisor {
                0 => usize::MAX,
                d => index.len() / d,
            };
            index.candidates(round, challenge_round, &overlay, limit)
        };
        // Beyond the threshold most of the online set is a candidate: streaming
        // it is cheaper than a point lookup per candidate.
        let Some(mut order) = candidates else {
            self.for_each_online_account_ordered(visit);
            return;
        };
        order.extend(overlay.iter().map(|a| a.0));
        for a in order {
            let addr = Address(a);
            let Some(acct) = self.get_account(&addr) else {
                continue;
            };
            // Same membership as the full ordered stream.
            if account_nob_i64(&acct) <= 0 || acct.status != AccountStatus::Online {
                continue;
            }
            if !visit(addr, acct) {
                return;
            }
        }
    }

    fn put_voters_snapshot(
        &mut self,
        round: u64,
        voters_commitment: Vec<u8>,
        online_total_weight: u64,
    ) -> Result<(), AlgoError> {
        self.conn
            .execute_cached(
                "INSERT OR REPLACE INTO votersnapshot (round, voterscommitment, onlinetotalweight) VALUES (?1, ?2, ?3)",
                params![round as i64, voters_commitment, online_total_weight as i64],
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("put_voters_snapshot error: {e}"),
            })?;
        Ok(())
    }

    fn get_voters_snapshot(&self, round: u64) -> Result<Option<(Vec<u8>, u64)>, AlgoError> {
        self.conn
            .query_row_cached(
                "SELECT voterscommitment, onlinetotalweight FROM votersnapshot WHERE round = ?1",
                params![round as i64],
                |row| {
                    let commitment: Vec<u8> = row.get(0)?;
                    let weight: i64 = row.get(1)?;
                    Ok((commitment, weight as u64))
                },
            )
            .optional()
            .map_err(|e| AlgoError::Ledger {
                message: format!("get_voters_snapshot error: {e}"),
            })
    }

    fn voters_snapshot_rounds(&self) -> Result<Vec<u64>, AlgoError> {
        let mut stmt = self
            .conn
            .prepare("SELECT round FROM votersnapshot")
            .map_err(|e| AlgoError::Ledger {
                message: format!("prepare voters_snapshot_rounds error: {e}"),
            })?;
        let rows = stmt
            .query_map([], |row| row.get::<_, i64>(0))
            .map_err(|e| AlgoError::Ledger {
                message: format!("query voters_snapshot_rounds error: {e}"),
            })?;
        let mut out = Vec::new();
        for row in rows {
            let r = row.map_err(|e| AlgoError::Ledger {
                message: format!("read voters_snapshot_rounds row error: {e}"),
            })?;
            out.push(r as u64);
        }
        Ok(out)
    }

    fn delete_voters_snapshot(&mut self, round: u64) -> Result<(), AlgoError> {
        self.conn
            .execute_cached(
                "DELETE FROM votersnapshot WHERE round = ?1",
                params![round as i64],
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("delete_voters_snapshot error: {e}"),
            })?;
        Ok(())
    }

    // ---- Voters snapshot: full participant array (issue #912) ----

    fn put_voters_participants(
        &mut self,
        round: u64,
        participants: &[(
            algo_types::Address,
            algo_consensus_crypto::stateproof::Participant,
        )],
    ) -> Result<(), AlgoError> {
        let encoded = crate::voters::encode_participants(participants);
        self.conn
            .execute_cached(
                "INSERT OR REPLACE INTO votersparticipants (round, participants) VALUES (?1, ?2)",
                params![round as i64, encoded],
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("put_voters_participants error: {e}"),
            })?;
        Ok(())
    }

    fn get_voters_participants(
        &self,
        round: u64,
    ) -> Result<
        Option<
            Vec<(
                algo_types::Address,
                algo_consensus_crypto::stateproof::Participant,
            )>,
        >,
        AlgoError,
    > {
        let blob: Option<Vec<u8>> = self
            .conn
            .query_row_cached(
                "SELECT participants FROM votersparticipants WHERE round = ?1",
                params![round as i64],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| AlgoError::Ledger {
                message: format!("get_voters_participants error: {e}"),
            })?;
        match blob {
            Some(bytes) => {
                let participants =
                    crate::voters::decode_participants(&bytes).map_err(|e| AlgoError::Ledger {
                        message: format!("get_voters_participants: decode error: {e}"),
                    })?;
                Ok(Some(participants))
            }
            None => Ok(None),
        }
    }

    fn delete_voters_participants(&mut self, round: u64) -> Result<(), AlgoError> {
        self.conn
            .execute_cached(
                "DELETE FROM votersparticipants WHERE round = ?1",
                params![round as i64],
            )
            .map_err(|e| AlgoError::Ledger {
                message: format!("delete_voters_participants error: {e}"),
            })?;
        Ok(())
    }

    // ---- Balance-round-lookback online-participation queries (issue #1215) ----

    /// go's `LookupAgreement(round, addr)`: the account's `onlineaccounts` row
    /// at or before `round`; no row (an account that was never online by
    /// then, e.g. went online after the balance round) is an empty
    /// `OnlineAccountData`. There is deliberately NO fallback to the account's
    /// current state (shared with `AgreementLedgerBridge::lookup_agreement`,
    /// issue #1809): the
    /// absence checks (`generateKnockOfflineAccountsList`,
    /// `validateAbsentOnlineAccounts`) and `voter_params_get` must agree with
    /// go, where a late joiner has stake 0 until the lookback passes it.
    /// Gated on `AccountStatus::Online` (a zero marker row means offline).
    fn voter_agreement_data_at_round(
        &self,
        round: u64,
        addr: &Address,
    ) -> Result<VoterAgreementData, AlgoError> {
        Ok(match self.lookup_agreement_account(addr, round)? {
            Some(acct) => VoterAgreementData {
                micro_algos: acct.micro_algos,
                incentive_eligible: acct.incentive_eligible,
            },
            None => VoterAgreementData::default(),
        })
    }

    fn online_stake_at_round(&self, round: u64, vote_rnd: u64) -> Result<u64, AlgoError> {
        self.online_circulation_at_round(round, vote_rnd)
    }

    /// True while `balance_round` is below the tip at which a legacy database's
    /// synthetic history rows were made (see `backfill_legacy_online_history`).
    ///
    /// Applies to legacy-upgraded nodes only (for ~one lookback window, 320
    /// rounds, after the upgrade): a fresh, catchpoint-imported or already
    /// backfilled-and-aged database has marker 0 and is never uncertain. A
    /// database error is an error, not "certain": the caller must not run the
    /// strict test against rows that may be synthetic.
    fn absence_history_uncertain(&self, balance_round: u64) -> Result<bool, AlgoError> {
        let since: Option<i64> = self
            .conn
            .query_row_cached(
                "SELECT rnd FROM acctrounds WHERE id = 'onlinebackfill'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| AlgoError::Ledger {
                message: format!("read onlinebackfill marker error: {e}"),
            })?;
        Ok(since.is_some_and(|since| since > 0 && balance_round < since as u64))
    }

    /// go's `OnlineCirculation(balanceRound, round)` on the history basis: the
    /// per-round supply snapshot when present, else the supply derived from
    /// the `onlineaccounts` rows (the same data the per-account stake comes
    /// from), less the expired stake. `Err` when neither exists -- never
    /// today's aggregate, which would mix time bases.
    fn balance_round_total_online_stake(
        &self,
        balance_round: u64,
        vote_rnd: u64,
    ) -> Result<u64, AlgoError> {
        let total = match self.online_supply_at_round(balance_round)? {
            Some(supply) => supply,
            None => self
                .derive_online_supply_from_history(balance_round)?
                .ok_or_else(|| AlgoError::Ledger {
                    message: format!(
                        "cannot determine the online stake at balance round {balance_round}: \
                         no supply snapshot and no onlineaccounts history"
                    ),
                })?,
        };
        self.exclude_expired_from_total(total, balance_round, vote_rnd)
    }
}

/// Shutdown wait for an in-flight automatic catchpoint export that does NOT
/// hold the ledger mutex while it waits (issue #2138).
///
/// [`SqliteLedger::wait_for_pending_catchpoint_export_timeout`] needs
/// `&mut self`, so a caller behind the node's `Mutex<SqliteLedger>` would hold
/// that lock for the whole wait (up to the shutdown budget), and an abandoned
/// wait would leave the lock held while the rest of the teardown runs. This
/// takes the worker handle out under a short lock, polls `is_finished`
/// without it, then re-locks only to record the label. Returns `true` when
/// nothing was pending or the export finished within `timeout`. On a
/// timeout the handle is put back (unless a newer export took the slot), so
/// a later call can still observe it.
pub fn wait_for_pending_catchpoint_export_off_lock(
    ledger: &std::sync::Mutex<SqliteLedger>,
    timeout: std::time::Duration,
) -> bool {
    const POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(25);
    let handle = match ledger.lock() {
        Ok(mut guard) => guard.catchpoint_worker.take(),
        Err(poisoned) => poisoned.into_inner().catchpoint_worker.take(),
    };
    let Some(handle) = handle else {
        return true;
    };
    let deadline = std::time::Instant::now() + timeout;
    while !handle.is_finished() {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            tracing::warn!(
                ?timeout,
                "automatic catchpoint export still running at shutdown timeout; \
                 exiting without waiting further (the in-progress file, if any, is \
                 written atomically so it can never be observed half-written)"
            );
            let mut guard = match ledger.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if guard.catchpoint_worker.is_none() {
                guard.catchpoint_worker = Some(handle);
            }
            return false;
        }
        std::thread::sleep(POLL_INTERVAL.min(left));
    }
    match handle.join() {
        Ok(label) => {
            let guard = match ledger.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.record_joined_catchpoint_label(label);
        }
        Err(e) => tracing::warn!("automatic catchpoint export thread panicked: {e:?}"),
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---------------------------------------------------------------------
    // Periodic AccountUpdates telemetry event (issue #1187)
    // ---------------------------------------------------------------------

    /// Minimal `tracing_subscriber::Layer` that records every event's
    /// target and field values, so tests can assert on the periodic
    /// AccountUpdates stats event without go-algorand's own dedicated
    /// telemetry-event stream to hook into — algod-rust's equivalent is a
    /// plain `tracing::info!` (`crate::acctupdates_stats::log_event`), so
    /// this is the test-side analogue of go's `logging/telemetryspec`
    /// tests intercepting `Logger.Metrics`.
    struct CapturingLayer {
        events: std::sync::Arc<std::sync::Mutex<Vec<CapturedEvent>>>,
    }

    #[derive(Debug, Clone)]
    struct CapturedEvent {
        target: String,
        fields: std::collections::BTreeMap<String, String>,
    }

    impl<S> tracing_subscriber::Layer<S> for CapturingLayer
    where
        S: tracing::Subscriber,
    {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            struct Visitor(std::collections::BTreeMap<String, String>);
            impl tracing::field::Visit for Visitor {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    self.0
                        .insert(field.name().to_string(), format!("{value:?}"));
                }
                fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
                    self.0.insert(field.name().to_string(), value.to_string());
                }
            }
            let mut visitor = Visitor(Default::default());
            event.record(&mut visitor);
            self.events.lock().unwrap().push(CapturedEvent {
                target: event.metadata().target().to_string(),
                fields: visitor.0,
            });
        }
    }

    fn acctupdates_stats_events(run: impl FnOnce()) -> Vec<CapturedEvent> {
        use tracing_subscriber::layer::SubscriberExt;

        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let layer = CapturingLayer {
            events: events.clone(),
        };
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, run);

        let captured = events.lock().unwrap().clone();
        captured
            .into_iter()
            .filter(|e| e.target == "algo_ledger::acctupdates_stats")
            .collect()
    }

    #[test]
    fn acctupdates_stats_disabled_emits_no_event() {
        let acct_events = acctupdates_stats_events(|| {
            let mut ledger = SqliteLedger::open_in_memory().unwrap();
            // Not configured at all -- must behave exactly like go's
            // `EnableAccountUpdatesStats == false`.
            ledger.begin_block().unwrap();
            ledger.set_current_round(Round(1));
            ledger.commit_block().unwrap();
        });
        assert!(
            acct_events.is_empty(),
            "no AccountUpdates stats event should fire when disabled: {acct_events:?}"
        );
    }

    #[test]
    fn acctupdates_stats_enabled_emits_one_event_per_commit_when_interval_is_zero() {
        let acct_events = acctupdates_stats_events(|| {
            let mut ledger = SqliteLedger::open_in_memory().unwrap();
            ledger.configure_account_updates_stats(Some(
                crate::acctupdates_stats::AccountUpdatesStatsConfig {
                    interval: std::time::Duration::ZERO,
                },
            ));

            ledger.begin_block().unwrap();
            ledger.set_current_round(Round(1));
            ledger.commit_block().unwrap();

            ledger.begin_block().unwrap();
            ledger.set_current_round(Round(2));
            ledger.commit_block().unwrap();
        });

        // A zero interval is always "due" (mirrors go's
        // `now.Sub(lastMetricsLogTime) >= 0` always holding), so both
        // commits should log.
        assert_eq!(
            acct_events.len(),
            2,
            "expected one event per commit with a zero interval: {acct_events:?}"
        );
        assert_eq!(acct_events[0].fields.get("start_round").unwrap(), "1");
        assert_eq!(acct_events[0].fields.get("rounds_count").unwrap(), "1");
        assert_eq!(acct_events[1].fields.get("start_round").unwrap(), "2");
    }

    #[test]
    fn acctupdates_stats_enabled_skips_events_within_the_configured_interval() {
        let acct_events = acctupdates_stats_events(|| {
            let mut ledger = SqliteLedger::open_in_memory().unwrap();
            ledger.configure_account_updates_stats(Some(
                crate::acctupdates_stats::AccountUpdatesStatsConfig {
                    // Long enough that a same-test run of three back-to-back
                    // commits can never cross it by accident.
                    interval: std::time::Duration::from_secs(3600),
                },
            ));

            for round in 1..=3u64 {
                ledger.begin_block().unwrap();
                ledger.set_current_round(Round(round));
                ledger.commit_block().unwrap();
            }
        });

        // The first commit is always due (go's `lastMetricsLogTime` starts
        // at the zero value); the next two must be suppressed since the
        // 1-hour interval hasn't elapsed.
        assert_eq!(
            acct_events.len(),
            1,
            "only the first commit should log within the interval: {acct_events:?}"
        );
        assert_eq!(acct_events[0].fields.get("start_round").unwrap(), "1");
    }

    // ---------------------------------------------------------------------
    // Storage config wiring (issue #749): synchronous mode, vacuum,
    // open_ledger_connection_with_sync_mode
    // ---------------------------------------------------------------------

    fn query_synchronous(conn: &Connection, schema: &str) -> i64 {
        let sql = if schema.is_empty() {
            "PRAGMA synchronous".to_string()
        } else {
            format!("PRAGMA {schema}.synchronous")
        };
        conn.query_row(&sql, [], |row| row.get(0)).unwrap()
    }

    // ---------------------------------------------------------------------
    // Graceful-shutdown wait for a pending catchpoint export (issue #794)
    // ---------------------------------------------------------------------

    #[test]
    fn wait_for_pending_catchpoint_export_timeout_true_when_nothing_pending() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        assert!(ledger.catchpoint_worker.is_none());
        assert!(
            ledger.wait_for_pending_catchpoint_export_timeout(std::time::Duration::from_millis(10))
        );
    }

    #[test]
    fn wait_for_pending_catchpoint_export_timeout_waits_for_a_short_export_to_finish() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.catchpoint_worker = Some(std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(150));
            None
        }));

        let start = std::time::Instant::now();
        let finished =
            ledger.wait_for_pending_catchpoint_export_timeout(std::time::Duration::from_secs(5));
        assert!(finished, "a short export must be waited out, not abandoned");
        assert!(
            start.elapsed() >= std::time::Duration::from_millis(150),
            "must have actually waited for the thread rather than returning immediately"
        );
        assert!(
            ledger.catchpoint_worker.is_none(),
            "a finished export's handle must be joined/cleared"
        );
    }

    #[test]
    fn wait_for_pending_catchpoint_export_timeout_gives_up_at_the_deadline() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.catchpoint_worker = Some(std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_secs(5));
            None
        }));

        let start = std::time::Instant::now();
        let finished = ledger
            .wait_for_pending_catchpoint_export_timeout(std::time::Duration::from_millis(100));
        assert!(
            !finished,
            "a bounded wait must report the timeout instead of blocking until the export exits"
        );
        assert!(
            start.elapsed() < std::time::Duration::from_secs(1),
            "must not have blocked past the bounded timeout"
        );
    }

    // Issue #2138: the shutdown wait must not hold the ledger mutex.
    #[test]
    fn off_lock_wait_lets_other_threads_take_the_ledger_lock_while_pending() {
        let ledger = std::sync::Arc::new(std::sync::Mutex::new(
            SqliteLedger::open_in_memory().unwrap(),
        ));
        ledger.lock().unwrap().catchpoint_worker = Some(std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(600));
            Some("7#OFFLOCK".to_string())
        }));
        let waiter = {
            let ledger = std::sync::Arc::clone(&ledger);
            std::thread::spawn(move || {
                wait_for_pending_catchpoint_export_off_lock(
                    &ledger,
                    std::time::Duration::from_secs(5),
                )
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(100));
        let t = std::time::Instant::now();
        drop(ledger.lock().unwrap());
        assert!(
            t.elapsed() < std::time::Duration::from_millis(200),
            "another step must take the ledger lock while the export wait is pending"
        );
        assert!(
            waiter.join().unwrap(),
            "the export finished within the wait"
        );
        assert_eq!(
            ledger.lock().unwrap().last_catchpoint_label().unwrap(),
            "7#OFFLOCK",
            "the joined export's label is recorded"
        );
    }

    #[test]
    fn off_lock_wait_times_out_deterministically_and_keeps_the_handle() {
        let ledger = std::sync::Mutex::new(SqliteLedger::open_in_memory().unwrap());
        ledger.lock().unwrap().catchpoint_worker = Some(std::thread::spawn(|| {
            std::thread::sleep(std::time::Duration::from_secs(3));
            None
        }));
        let t = std::time::Instant::now();
        assert!(!wait_for_pending_catchpoint_export_off_lock(
            &ledger,
            std::time::Duration::from_millis(150)
        ));
        assert!(t.elapsed() < std::time::Duration::from_secs(1));
        assert!(
            ledger.lock().unwrap().catchpoint_worker.is_some(),
            "an abandoned wait leaves the export observable for a later call"
        );
        assert!(wait_for_pending_catchpoint_export_off_lock(
            &SqliteLedger::open_in_memory()
                .map(std::sync::Mutex::new)
                .unwrap(),
            std::time::Duration::from_millis(1)
        ));
    }

    // ---------------------------------------------------------------------
    // Last-catchpoint-label persistence (issue #824 theme 6 — go's
    // `TestGetLastCatchpointLabel` / `Ledger.GetLastCatchpointLabel`)
    // ---------------------------------------------------------------------

    #[test]
    fn last_catchpoint_label_defaults_to_empty_string() {
        // Matches go: `catchpointTracker.lastCatchpointLabel`'s zero value
        // before any successful export, read back by
        // `Ledger.GetLastCatchpointLabel`.
        let ledger = SqliteLedger::open_in_memory().unwrap();
        assert_eq!(ledger.last_catchpoint_label().unwrap(), "");
    }

    #[test]
    fn set_last_catchpoint_label_round_trips_and_survives_overwrite() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.set_last_catchpoint_label("47000000#ABCD").unwrap();
        assert_eq!(ledger.last_catchpoint_label().unwrap(), "47000000#ABCD");

        // A later export's label replaces the earlier one (INSERT OR
        // REPLACE keyed on the single `lastCatchpoint` row).
        ledger.set_last_catchpoint_label("48000000#WXYZ").unwrap();
        assert_eq!(ledger.last_catchpoint_label().unwrap(), "48000000#WXYZ");
    }

    #[test]
    fn wait_for_pending_catchpoint_export_persists_the_joined_labelled_export() {
        // A finished export thread's `Some(label)` return value must be
        // written to `catchpointstate` when its handle is joined — the
        // background thread itself only holds a read-only snapshot
        // connection and cannot persist it directly (see
        // `catchpoint_worker`'s doc comment).
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        assert_eq!(ledger.last_catchpoint_label().unwrap(), "");

        ledger.catchpoint_worker = Some(std::thread::spawn(|| Some("100#REALLABEL".to_string())));
        ledger.wait_for_pending_catchpoint_export();

        assert_eq!(
            ledger.last_catchpoint_label().unwrap(),
            "100#REALLABEL",
            "a successfully joined export's label must be persisted"
        );
    }

    #[test]
    fn wait_for_pending_catchpoint_export_leaves_label_unchanged_on_failed_export() {
        // A failed export (`None`) must not clobber whatever label the
        // previous successful export recorded — matches go's
        // `lastCatchpointLabel` only ever being overwritten by
        // `finishFirstStage` on success.
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.set_last_catchpoint_label("50#PRIOR").unwrap();

        ledger.catchpoint_worker = Some(std::thread::spawn(|| None));
        ledger.wait_for_pending_catchpoint_export();

        assert_eq!(ledger.last_catchpoint_label().unwrap(), "50#PRIOR");
    }

    #[test]
    fn init_sets_default_ledger_synchronous_mode_explicitly() {
        // Regression for issue #749: `init` previously left `synchronous`
        // at SQLite's own implicit default; it must now explicitly match
        // go's `LedgerSynchronousMode` default (FULL = 2).
        let ledger = SqliteLedger::open_in_memory().unwrap();
        assert_eq!(
            query_synchronous(&ledger.conn, ""),
            DEFAULT_LEDGER_SYNCHRONOUS_MODE
        );
        assert_eq!(
            query_synchronous(&ledger.conn, "blockdb"),
            DEFAULT_LEDGER_SYNCHRONOUS_MODE
        );
    }

    #[test]
    fn set_synchronous_mode_overrides_both_schemas() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.set_synchronous_mode(0).unwrap();
        assert_eq!(query_synchronous(&ledger.conn, ""), 0);
        assert_eq!(query_synchronous(&ledger.conn, "blockdb"), 0);
    }

    #[test]
    fn set_synchronous_mode_clamps_out_of_range_values() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.set_synchronous_mode(99).unwrap();
        assert_eq!(
            query_synchronous(&ledger.conn, ""),
            3,
            "an out-of-range config.json value must clamp to EXTRA(3), not error or misbehave"
        );
        ledger.set_synchronous_mode(-5).unwrap();
        assert_eq!(query_synchronous(&ledger.conn, ""), 0);
    }

    #[test]
    fn open_ledger_connection_with_sync_mode_applies_requested_mode() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-test-sync-mode-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let prefix = dir.join("ledger");
        // Default (unspecified) uses the rebuild-mode default (NORMAL = 1).
        {
            let conn = open_ledger_connection(&prefix).unwrap();
            assert_eq!(
                query_synchronous(&conn, ""),
                DEFAULT_ACCOUNTS_REBUILD_SYNCHRONOUS_MODE
            );
        }
        // Explicit override applies the requested mode.
        {
            let conn = open_ledger_connection_with_sync_mode(&prefix, 3).unwrap();
            assert_eq!(query_synchronous(&conn, ""), 3);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn vacuum_accounts_database_succeeds_on_a_fresh_ledger() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.vacuum_accounts_database().unwrap();
    }

    #[test]
    fn vacuum_connection_succeeds_on_a_raw_connection() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-test-vacuum-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let prefix = dir.join("ledger");
        let conn = open_ledger_connection(&prefix).unwrap();
        vacuum_connection(&conn).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn set_lru_cache_disabled_propagates_to_the_loaded_trie() {
        // go's `DisableLedgerLRUCache` (issue #749), wired through
        // `SqliteLedger` -> `MerkleTrie` -> `MerkleTrieCache`.
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.enable_trie();
        assert!(!ledger.trie.as_ref().unwrap().lru_disabled());

        ledger.set_lru_cache_disabled(true);
        assert!(ledger.trie.as_ref().unwrap().lru_disabled());

        // Must also apply to a trie reloaded after this point (mirrors
        // `trie_cache_target`'s "sticks across reloads" contract).
        ledger.load_trie().unwrap();
        assert!(ledger.trie.as_ref().unwrap().lru_disabled());

        ledger.set_lru_cache_disabled(false);
        assert!(!ledger.trie.as_ref().unwrap().lru_disabled());
    }

    /// Issue #755: `set_delta_cache_window` applies go's `MaxAcctLookback`
    /// as a floor, never below `DEFAULT_WINDOW_SIZE` (320) -- go's own
    /// literal default (4) would be an unsafe ceiling for algod-rust's
    /// hard-window `DeltaCache` (see `DEFAULT_WINDOW_SIZE`'s doc comment;
    /// CI's live dual-node parity suite caught the regression from
    /// treating it as a ceiling in an earlier version of this change).
    #[test]
    fn set_delta_cache_window_is_a_floor_not_a_ceiling() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        assert_eq!(
            ledger.delta_cache.window_size(),
            crate::delta_cache::DEFAULT_WINDOW_SIZE
        );

        // go's own default (4) must not shrink the window below the safe
        // compiled-in default.
        ledger.set_delta_cache_window(4);
        assert_eq!(
            ledger.delta_cache.window_size(),
            crate::delta_cache::DEFAULT_WINDOW_SIZE
        );

        // An operator explicitly asking for a *larger* window is honored.
        ledger.set_delta_cache_window(1000);
        assert_eq!(ledger.delta_cache.window_size(), 1000);
    }

    #[test]
    fn clamp_synchronous_mode_clamps_both_directions() {
        assert_eq!(clamp_synchronous_mode(-1), 0);
        assert_eq!(clamp_synchronous_mode(0), 0);
        assert_eq!(clamp_synchronous_mode(3), 3);
        assert_eq!(clamp_synchronous_mode(4), 3);
    }

    // ---------------------------------------------------------------------
    // total_reward_units (TASK-275)
    // ---------------------------------------------------------------------

    #[test]
    fn total_reward_units_missing_row_is_zero() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        assert_eq!(ledger.total_reward_units().unwrap(), 0);
    }

    #[test]
    fn total_reward_units_sums_online_and_offline() {
        // go's AccountTotals.RewardUnits() = Online.RewardUnits + Offline.RewardUnits
        // (NotParticipating excluded). Seed the row directly with distinct
        // per-status reward-unit counts to isolate the SUM query.
        let ledger = SqliteLedger::open_in_memory().unwrap();
        ledger
            .conn
            .execute_cached(
                "INSERT OR REPLACE INTO accounttotals(id, online, onlinerewardunits, \
                 offline, offlinerewardunits, notparticipating, \
                 notparticipatingrewardunits, rewardslevel) \
                 VALUES('', 0, 30, 0, 12, 0, 99, 0)",
                [],
            )
            .unwrap();
        // 30 + 12 = 42; the NotParticipating 99 must be excluded.
        assert_eq!(ledger.total_reward_units().unwrap(), 42);
    }

    // ---------------------------------------------------------------------
    // ResourceMeta / inspect_resource_blob (TASK-190)
    // ---------------------------------------------------------------------

    fn rmpv_map(pairs: &[(&str, rmpv::Value)]) -> Vec<u8> {
        let val = rmpv::Value::Map(
            pairs
                .iter()
                .map(|(k, v)| (rmpv::Value::String((*k).into()), v.clone()))
                .collect(),
        );
        let mut buf = Vec::new();
        rmpv::encode::write_value(&mut buf, &val).expect("rmpv encode");
        buf
    }

    #[test]
    fn inspect_canonical_asset_holding_row() {
        // Canonical Go asset holding: y omitted (defaults to 0=HOLDING), l/m fields.
        let bytes = rmpv_map(&[
            ("l", rmpv::Value::from(1000u64)),
            ("m", rmpv::Value::Boolean(false)),
        ]);
        let meta = inspect_resource_blob(&bytes);
        assert!(meta.has_holding);
        assert!(!meta.has_ownership);
        assert_eq!(meta.raw_flags, 0);
    }

    #[test]
    fn inspect_canonical_asset_params_row() {
        // Canonical Go asset params (creator's own row): y=2 (OWNERSHIP),
        // a..k fields. Under Go semantics y=2 has NOT_HOLDING clear, so
        // the row holds implicitly (creator carries amount/frozen even
        // if both are zero and omitempty-dropped).
        let bytes = rmpv_map(&[
            ("a", rmpv::Value::from(1_000_000u64)),
            ("y", rmpv::Value::from(2u64)),
        ]);
        let meta = inspect_resource_blob(&bytes);
        assert!(
            meta.has_holding,
            "y=2 has NOT_HOLDING clear → implicit holding"
        );
        assert!(meta.has_ownership);
        assert_eq!(meta.raw_flags, 2);
    }

    #[test]
    fn inspect_canonical_app_local_state_row() {
        // Canonical app local state: y omitted/0, n/o flat u64 schema, p as kv map.
        let bytes = rmpv_map(&[
            ("n", rmpv::Value::from(3u64)),
            ("o", rmpv::Value::from(0u64)),
            (
                "p",
                rmpv::Value::Map(vec![(
                    rmpv::Value::Binary(b"k".to_vec()),
                    rmpv::Value::Map(vec![]),
                )]),
            ),
        ]);
        let meta = inspect_resource_blob(&bytes);
        assert!(meta.has_holding);
        assert!(!meta.has_ownership);
    }

    #[test]
    fn inspect_canonical_app_params_row() {
        // Canonical app params: y=2, q/r programs, t/u/v/w/x flat schema, s as global_state.
        let bytes = rmpv_map(&[
            ("q", rmpv::Value::Binary(vec![0x80])),
            ("r", rmpv::Value::Binary(vec![0x80])),
            (
                "s",
                rmpv::Value::Map(vec![(
                    rmpv::Value::Binary(b"k".to_vec()),
                    rmpv::Value::Map(vec![]),
                )]),
            ),
            ("t", rmpv::Value::from(0u64)),
            ("u", rmpv::Value::from(0u64)),
            ("v", rmpv::Value::from(0u64)),
            ("w", rmpv::Value::from(0u64)),
            ("x", rmpv::Value::from(0u64)),
            ("y", rmpv::Value::from(2u64)),
        ]);
        let meta = inspect_resource_blob(&bytes);
        // y=2 implies holding under Go semantics — the creator's own
        // local-state defaults to existing. Combined rows are valid.
        assert!(meta.has_holding);
        assert!(meta.has_ownership, "q/r/w/x must signal app params row");
    }

    #[test]
    fn inspect_empty_blob_is_default() {
        let meta = inspect_resource_blob(&[]);
        assert!(!meta.has_holding);
        assert!(!meta.has_ownership);
        assert_eq!(meta.raw_flags, 0);
    }

    #[test]
    fn inspect_canonical_default_holding_blob() {
        // Canonical asset holding with all-default fields encodes to
        // `{}` (empty map) because Go's omitempty drops y=0 along with
        // amount=0/frozen=false. The inspector must still classify it
        // as has_holding so callers don't drop the row.
        let bytes = rmpv_map(&[]);
        let meta = inspect_resource_blob(&bytes);
        assert!(
            meta.has_holding,
            "empty canonical map must classify as has_holding"
        );
        assert!(!meta.has_ownership);
    }

    #[test]
    fn inspect_canonical_default_holding_with_only_metadata() {
        // Canonical holding row carrying only the optional `z`
        // (update_round) metadata key — still has no data signals and
        // y is omitted because resource_flags=HOLDING=0.
        let bytes = rmpv_map(&[("z", rmpv::Value::from(1234u64))]);
        let meta = inspect_resource_blob(&bytes);
        assert!(meta.has_holding);
        assert!(!meta.has_ownership);
    }

    #[test]
    fn inspect_canonical_y2_implies_holding_plus_ownership() {
        // y=2 (OWNERSHIP) under Go bitwise semantics: NOT_HOLDING clear,
        // so the row holds AND carries params. Even with no field-presence
        // signals (a default-valued creator row), both predicates must
        // be true.
        let bytes = rmpv_map(&[("y", rmpv::Value::from(2u64))]);
        let meta = inspect_resource_blob(&bytes);
        assert!(meta.has_ownership);
        assert!(meta.has_holding);
    }

    #[test]
    fn inspect_canonical_y3_is_ownership_only() {
        // y=3 (NOT_HOLDING | OWNERSHIP) — params row that does NOT hold.
        // No field-presence required; raw_flags signal alone is enough.
        let bytes = rmpv_map(&[("y", rmpv::Value::from(3u64))]);
        let meta = inspect_resource_blob(&bytes);
        assert!(meta.has_ownership);
        assert!(!meta.has_holding);
    }

    #[test]
    fn inspect_canonical_not_holding_ownership_clears_holding() {
        // y=3 = NOT_HOLDING | OWNERSHIP. Even if a row somehow carried
        // legacy holding fields, the canonical NOT_HOLDING bit must
        // suppress has_holding.
        let bytes = rmpv_map(&[
            // Field-presence would otherwise set has_holding=true.
            ("l", rmpv::Value::from(0u64)),
            ("y", rmpv::Value::from(3u64)),
        ]);
        let meta = inspect_resource_blob(&bytes);
        assert!(meta.has_ownership);
        assert!(!meta.has_holding, "NOT_HOLDING bit must clear has_holding");
    }

    #[test]
    fn inspect_malformed_blob_is_default() {
        let meta = inspect_resource_blob(b"\xff\xff\xff\xff");
        assert!(!meta.has_holding);
        assert!(!meta.has_ownership);
    }

    // ---------------------------------------------------------------------
    // Asset encoder canonical delegation (TASK-191)
    // ---------------------------------------------------------------------

    #[test]
    fn encode_asset_holding_matches_canonical_encoder() {
        let h = AssetHolding {
            amount: 1_000_000,
            frozen: false,
        };
        let actual = encode_asset_holding_with_round(&h, 42);

        // Reference: build the equivalent ResourcesData and call
        // the canonical encoder directly.
        let rd = algo_codec::ResourcesData {
            amount: 1_000_000,
            frozen: false,
            resource_flags: algo_codec::resource_flags::HOLDING,
            update_round: 42,
            ..Default::default()
        };
        let expected = algo_codec::canonical_encode_resources_data(&rd);

        assert_eq!(actual, expected);
    }

    #[test]
    fn encode_asset_holding_default_is_empty_map() {
        // Canonical zero-balance opt-in: amount=0, frozen=false,
        // update_round=0 → every field omitempty-dropped → `{}` (0x80).
        let h = AssetHolding {
            amount: 0,
            frozen: false,
        };
        let bytes = encode_asset_holding_with_round(&h, 0);
        assert_eq!(
            bytes,
            vec![0x80],
            "canonical default holding must be empty map"
        );
        // And the inspector must still classify it as has_holding so
        // get_asset_holding doesn't silently drop it.
        let meta = inspect_resource_blob(&bytes);
        assert!(meta.has_holding);
    }

    #[test]
    fn encode_asset_holding_round_trip_via_decoder() {
        let cases = [
            AssetHolding {
                amount: 0,
                frozen: false,
            },
            AssetHolding {
                amount: 1,
                frozen: false,
            },
            AssetHolding {
                amount: 0,
                frozen: true,
            },
            AssetHolding {
                amount: u64::MAX,
                frozen: true,
            },
        ];
        for h in cases {
            let bytes = encode_asset_holding_with_round(&h, 0);
            let decoded = decode_asset_holding(&bytes).expect("decode");
            assert_eq!(decoded.amount, h.amount);
            assert_eq!(decoded.frozen, h.frozen);
        }
    }

    #[test]
    fn encode_asset_params_matches_canonical_encoder() {
        let creator = Address([7u8; 32]);
        let p = algo_types::AssetParams {
            total: 1_000_000,
            decimals: 6,
            default_frozen: false,
            unit_name: b"TST".to_vec(),
            asset_name: b"TestAsset".to_vec(),
            url: b"https://example".to_vec(),
            metadata_hash: Some([9u8; 32]),
            manager: Some(Address([1u8; 32])),
            reserve: Some(Address([2u8; 32])),
            freeze: None,
            clawback: None,
        };
        let actual = encode_asset_params_with_round(&p, &creator, 100);

        let rd = algo_codec::ResourcesData {
            total: 1_000_000,
            decimals: 6,
            default_frozen: false,
            unit_name: b"TST".to_vec(),
            asset_name: b"TestAsset".to_vec(),
            url: b"https://example".to_vec(),
            metadata_hash: [9u8; 32],
            manager: [1u8; 32],
            reserve: [2u8; 32],
            freeze: [0u8; 32],
            clawback: [0u8; 32],
            resource_flags: algo_codec::resource_flags::OWNERSHIP,
            update_round: 100,
            ..Default::default()
        };
        let expected = algo_codec::canonical_encode_resources_data(&rd);

        assert_eq!(actual, expected);
    }

    #[test]
    fn encode_asset_params_round_trip_via_decoder() {
        let creator = Address([7u8; 32]);
        let p = algo_types::AssetParams {
            total: 5_000,
            decimals: 2,
            default_frozen: true,
            unit_name: b"U".to_vec(),
            asset_name: b"A".to_vec(),
            url: Vec::new(),
            metadata_hash: None,
            manager: Some(Address([3u8; 32])),
            reserve: None,
            freeze: None,
            clawback: Some(Address([4u8; 32])),
        };
        let bytes = encode_asset_params_with_round(&p, &creator, 0);
        let decoded = decode_asset_params(&bytes).expect("decode");
        assert_eq!(decoded.total, p.total);
        assert_eq!(decoded.decimals, p.decimals);
        assert_eq!(decoded.default_frozen, p.default_frozen);
        assert_eq!(decoded.unit_name, p.unit_name);
        assert_eq!(decoded.asset_name, p.asset_name);
        assert_eq!(decoded.manager, p.manager);
        assert_eq!(decoded.reserve, p.reserve);
        assert_eq!(decoded.clawback, p.clawback);
    }

    #[test]
    fn encode_asset_params_canonical_y_value() {
        // Canonical OWNERSHIP = 2, NOT legacy 4. The on-disk y byte
        // must reflect Go's enum value.
        let creator = Address([7u8; 32]);
        let p = algo_types::AssetParams {
            total: 1,
            ..Default::default()
        };
        let bytes = encode_asset_params_with_round(&p, &creator, 0);
        let val: rmpv::Value = rmpv::decode::read_value(&mut &bytes[..]).expect("decode");
        let rmpv::Value::Map(pairs) = val else {
            panic!("not a map")
        };
        let y = pairs.iter().find(|(k, _)| k.as_str() == Some("y"));
        let y_val = y.expect("y present").1.as_u64().expect("y u64");
        assert_eq!(y_val, 2, "canonical OWNERSHIP = 2");
    }

    // ---------------------------------------------------------------------
    // App params canonical delegation (TASK-192)
    // ---------------------------------------------------------------------

    #[test]
    fn encode_app_params_matches_canonical_encoder() {
        let mut global = BTreeMap::new();
        global.insert(b"k1".to_vec(), TealValue::Uint(42));
        let p = AppParams {
            creator: Address([0u8; 32]),
            approval_program: vec![0x06, 0x81, 0x01],
            clear_state_program: vec![0x06],
            global_state: global.clone(),
            local_state_schema: StateSchema {
                num_uint: 5,
                num_byte_slice: 7,
            },
            global_state_schema: StateSchema {
                num_uint: 11,
                num_byte_slice: 13,
            },
            extra_program_pages: 2,
            ..Default::default()
        };
        let actual = encode_app_params_with_round(&p, 99);

        let rd = algo_codec::ResourcesData {
            approval_program: vec![0x06, 0x81, 0x01],
            clear_state_program: vec![0x06],
            global_state: algo_codec::canonical_encode_teal_key_value(&global),
            local_state_schema_num_uint: 5,
            local_state_schema_num_byte_slice: 7,
            global_state_schema_num_uint: 11,
            global_state_schema_num_byte_slice: 13,
            extra_program_pages: 2,
            resource_flags: algo_codec::resource_flags::NOT_HOLDING
                | algo_codec::resource_flags::OWNERSHIP,
            update_round: 99,
            ..Default::default()
        };
        let expected = algo_codec::canonical_encode_resources_data(&rd);

        assert_eq!(actual, expected);
    }

    #[test]
    fn encode_app_params_canonical_y_value() {
        // Standalone app params row: NOT_HOLDING | OWNERSHIP = 3.
        let p = AppParams {
            creator: Address([0u8; 32]),
            approval_program: vec![0x06],
            clear_state_program: vec![0x06],
            global_state: BTreeMap::new(),
            local_state_schema: StateSchema::default(),
            global_state_schema: StateSchema::default(),
            extra_program_pages: 0,
            ..Default::default()
        };
        let bytes = encode_app_params_with_round(&p, 0);
        let val: rmpv::Value = rmpv::decode::read_value(&mut &bytes[..]).expect("decode");
        let rmpv::Value::Map(pairs) = val else {
            panic!("not a map")
        };
        let y = pairs.iter().find(|(k, _)| k.as_str() == Some("y"));
        let y_val = y.expect("y present").1.as_u64().expect("y u64");
        assert_eq!(
            y_val, 3,
            "canonical app params standalone = NOT_HOLDING|OWNERSHIP = 3"
        );
    }

    #[test]
    fn encode_app_params_round_trip_via_decoder() {
        let mut global = BTreeMap::new();
        global.insert(b"k".to_vec(), TealValue::Bytes(b"v".to_vec()));
        let p = AppParams {
            creator: Address([7u8; 32]),
            approval_program: vec![0xff; 8],
            clear_state_program: vec![0xee; 4],
            global_state: global,
            local_state_schema: StateSchema {
                num_uint: 1,
                num_byte_slice: 2,
            },
            global_state_schema: StateSchema {
                num_uint: 3,
                num_byte_slice: 4,
            },
            extra_program_pages: 1,
            version: 5,
            size_sponsor: Address([3u8; 32]),
            foreign_box_reads: true,
            family_box_access: true,
        };
        let bytes = encode_app_params_with_round(&p, 0);
        let decoded = decode_app_params(&bytes, p.creator).expect("decode");
        assert_eq!(decoded.approval_program, p.approval_program);
        assert_eq!(decoded.clear_state_program, p.clear_state_program);
        assert_eq!(
            decoded.local_state_schema.num_uint,
            p.local_state_schema.num_uint
        );
        assert_eq!(
            decoded.local_state_schema.num_byte_slice,
            p.local_state_schema.num_byte_slice
        );
        assert_eq!(
            decoded.global_state_schema.num_uint,
            p.global_state_schema.num_uint
        );
        assert_eq!(
            decoded.global_state_schema.num_byte_slice,
            p.global_state_schema.num_byte_slice
        );
        assert_eq!(decoded.extra_program_pages, p.extra_program_pages);
        // Issue #602: version/size_sponsor (trackerdb codec "A"/"B") must
        // survive the encode/decode round trip.
        assert_eq!(decoded.version, p.version);
        assert_eq!(decoded.size_sponsor, p.size_sponsor);
        // Issue #659: foreign_box_reads/family_box_access (trackerdb codec
        // "C"/"D") must survive the same round trip.
        assert_eq!(decoded.foreign_box_reads, p.foreign_box_reads);
        assert_eq!(decoded.family_box_access, p.family_box_access);
    }

    /// `false` (the default/omitted) values for `foreign_box_reads`/
    /// `family_box_access` must also round-trip correctly -- i.e. the new
    /// fields don't accidentally default to `true` on decode when absent
    /// from the encoded bytes (bool `omitempty` semantics).
    #[test]
    fn encode_app_params_round_trip_foreign_box_fields_default_false() {
        let p = AppParams {
            creator: Address([1u8; 32]),
            approval_program: vec![0x01],
            ..Default::default()
        };
        assert!(!p.foreign_box_reads);
        assert!(!p.family_box_access);
        let bytes = encode_app_params_with_round(&p, 0);
        let decoded = decode_app_params(&bytes, p.creator).expect("decode");
        assert!(!decoded.foreign_box_reads);
        assert!(!decoded.family_box_access);
    }

    /// Issue #1664: mainnet app 971323141's global state has 8-byte binary
    /// keys (e.g. 00 00 00 00 29 64 33 81, go writes them as msgpack `str`
    /// regardless of UTF-8 validity). Storing app params at a non-zero
    /// round stamps the blob's `z` update round through
    /// `set_blob_update_round`; that rewrite must keep every global key
    /// byte-exact (the `rmpv` re-encoder turns invalid-UTF-8 `str` keys into
    /// `bin`, which the reader then drops, so only valid-UTF-8 keys survived
    /// and the app's next execution read a missing key).
    #[test]
    fn app_params_stored_at_nonzero_round_preserve_non_utf8_global_keys() {
        let creator = Address([7u8; 32]);
        let mut gs = BTreeMap::new();
        let keys: [&[u8]; 4] = [
            &[0, 0, 0, 0, 0x29, 0x64, 0x33, 0x81],
            &[0, 0, 0, 0, 0x2f, 0x46, 0x1f, 0x17],
            &[0, 0, 0, 0, 0x01, 0xe1, 0xab, 0x70],
            &[0, 0, 0, 0, 0x35, 0x3e, 0xd2, 0xad],
        ];
        for (i, k) in keys.iter().enumerate() {
            gs.insert(k.to_vec(), TealValue::Bytes(vec![i as u8; 24]));
        }
        let p = AppParams {
            creator,
            approval_program: vec![0x08, 0x81, 0x01],
            clear_state_program: vec![0x08, 0x81, 0x01],
            global_state: gs.clone(),
            ..Default::default()
        };
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.set_current_round(Round(65_599_681));
        ledger.set_account(
            &creator,
            AccountData {
                micro_algos: 10_000_000,
                total_created_apps: 1,
                ..Default::default()
            },
        );
        ledger.set_app_params(971323141, p);
        let got = ledger.get_app_params(971323141).unwrap();
        assert_eq!(got.global_state, gs, "every global key must survive");
    }

    #[test]
    fn decode_teal_key_value_preserves_non_utf8_string_keys() {
        // Go's canonical TealKeyValue encodes raw byte keys as msgpack
        // STRINGS (Go's `string` is a byte sequence, not necessarily
        // UTF-8). Round-trip a key with invalid UTF-8 bytes through the
        // canonical encoder + the (legacy) decoder.
        let key = vec![0xff, 0xfe, 0xfd];
        let mut kv = BTreeMap::new();
        kv.insert(key.clone(), TealValue::Uint(7));
        let encoded = algo_codec::canonical_encode_teal_key_value(&kv);
        // Wrap it as a Value via rmpv decode and run our decoder.
        let val = rmpv::decode::read_value(&mut &encoded[..]).expect("decode rmpv");
        let decoded = decode_teal_key_value(&val);
        let got = decoded.get(&key);
        assert!(got.is_some(), "non-UTF-8 key must survive decode");
        assert!(matches!(got.unwrap(), TealValue::Uint(7)));
    }

    /// Build a canonical app local-state blob using only the local-state
    /// subset of `build_app_resource_data`. Test helper. PLAN-189.
    fn build_canonical_app_local_state_blob(als: &AppLocalState) -> Vec<u8> {
        let rd = build_app_resource_data(Some(als), None, 0);
        algo_codec::canonical_encode_resources_data(&rd)
    }

    #[test]
    fn decode_app_local_state_kv_with_schema_named_keys_round_trips() {
        // Canonical app local state with zero schemas (n/o omitted) and
        // a kv map containing entries keyed "nui"/"nbs" round-trips
        // correctly — there's no ambiguous-`p` interpretation anymore.
        let mut kv = BTreeMap::new();
        kv.insert(b"nui".to_vec(), TealValue::Uint(123));
        let als = AppLocalState {
            schema: StateSchema::default(),
            key_value: kv,
        };
        let bytes = build_canonical_app_local_state_blob(&als);
        let decoded = decode_app_local_state(&bytes).expect("decode");
        let got = decoded.key_value.get(b"nui".as_slice());
        assert!(matches!(got, Some(TealValue::Uint(123))));
        assert_eq!(decoded.schema.num_uint, 0);
        assert_eq!(decoded.schema.num_byte_slice, 0);
    }

    #[test]
    fn decode_app_local_state_ignores_global_state_in_combined_row() {
        // Canonical combined app row: creator's local state AT `p`,
        // app params global_state AT `s`. The local-state decoder must
        // return ONLY the `p` kv, never overwrite from `s`. PLAN-189 /
        // TASK-192 (Codex round 2).
        let mut local_kv = BTreeMap::new();
        local_kv.insert(b"local_key".to_vec(), TealValue::Uint(100));
        let local = AppLocalState {
            schema: StateSchema::default(),
            key_value: local_kv,
        };
        let mut global = BTreeMap::new();
        global.insert(b"global_key".to_vec(), TealValue::Uint(999));
        let params = AppParams {
            creator: Address([0u8; 32]),
            approval_program: vec![0x06],
            clear_state_program: vec![0x06],
            global_state: global,
            local_state_schema: StateSchema::default(),
            global_state_schema: StateSchema::default(),
            extra_program_pages: 0,
            ..Default::default()
        };
        let rd = build_app_resource_data(Some(&local), Some(&params), 0);
        let bytes = algo_codec::canonical_encode_resources_data(&rd);
        let decoded = decode_app_local_state(&bytes).expect("decode");
        assert_eq!(
            decoded.key_value.len(),
            1,
            "local-state decoder must NOT pull in `s` (global_state) entries"
        );
        let local_val = decoded.key_value.get(b"local_key".as_slice());
        assert!(local_val.is_some(), "local kv preserved");
        assert!(matches!(local_val.unwrap(), TealValue::Uint(100)));
        assert!(
            !decoded.key_value.contains_key(b"global_key".as_slice()),
            "global state must not leak into local-state decode"
        );
    }

    // ---------------------------------------------------------------------
    // App local-state canonical delegation (TASK-193)
    // ---------------------------------------------------------------------

    #[test]
    fn encode_app_local_state_matches_canonical_encoder() {
        let mut kv = BTreeMap::new();
        kv.insert(b"key1".to_vec(), TealValue::Uint(42));
        kv.insert(b"key2".to_vec(), TealValue::Bytes(b"value".to_vec()));
        let s = AppLocalState {
            schema: StateSchema {
                num_uint: 3,
                num_byte_slice: 5,
            },
            key_value: kv.clone(),
        };
        let actual = encode_app_local_state_with_round(&s, 77);

        let rd = algo_codec::ResourcesData {
            schema_num_uint: 3,
            schema_num_byte_slice: 5,
            key_value: algo_codec::canonical_encode_teal_key_value(&kv),
            resource_flags: algo_codec::resource_flags::HOLDING,
            update_round: 77,
            ..Default::default()
        };
        let expected = algo_codec::canonical_encode_resources_data(&rd);

        assert_eq!(actual, expected);
    }

    #[test]
    fn encode_app_local_state_default_is_empty_map() {
        // Empty opted-in row with zero schema and no kv: every field
        // is omitempty-dropped (n=0, o=0, p empty, y=HOLDING=0 → all gone).
        // Resulting blob is just `{}` (0x80).
        let s = AppLocalState {
            schema: StateSchema::default(),
            key_value: BTreeMap::new(),
        };
        let bytes = encode_app_local_state_with_round(&s, 0);
        assert_eq!(bytes, vec![0x80]);
        // And the inspector still sees has_holding=true.
        let meta = inspect_resource_blob(&bytes);
        assert!(meta.has_holding);
    }

    /// TestIsEmptyAppFields (`ledger/store/trackerdb/data_test.go`): go
    /// sweeps `NearZeros(AppParams{})` -- one variant per field, each with
    /// exactly that field minimally non-default -- and asserts
    /// `IsEmptyAppFields()` is false for every single one, i.e. every field
    /// genuinely participates in (non-)emptiness detection, so a newly
    /// added struct field can never be silently invisible to it. algod-rust
    /// has no single `IsEmptyAppFields`-equivalent boolean (per-field
    /// `skip_serializing_if` in the canonical encoder plays that role
    /// instead), so the equivalent regression this guards against is: a
    /// near-zero mutation of any one field must actually round-trip through
    /// `encode_app_params_with_round`/`decode_app_params` rather than being
    /// silently dropped by the encoder (which `IsEmptyAppFields` returning
    /// true for a non-empty struct would also symptomize in go).
    #[test]
    fn near_zero_app_params_fields_all_round_trip() {
        let base = AppParams::default();
        let creator = Address([9u8; 32]);

        let variants: Vec<AppParams> = vec![
            AppParams {
                approval_program: vec![1],
                ..base.clone()
            },
            AppParams {
                clear_state_program: vec![1],
                ..base.clone()
            },
            AppParams {
                global_state: BTreeMap::from([(b"k".to_vec(), TealValue::Uint(1))]),
                ..base.clone()
            },
            AppParams {
                local_state_schema: StateSchema {
                    num_uint: 1,
                    num_byte_slice: 0,
                },
                ..base.clone()
            },
            AppParams {
                local_state_schema: StateSchema {
                    num_uint: 0,
                    num_byte_slice: 1,
                },
                ..base.clone()
            },
            AppParams {
                global_state_schema: StateSchema {
                    num_uint: 1,
                    num_byte_slice: 0,
                },
                ..base.clone()
            },
            AppParams {
                global_state_schema: StateSchema {
                    num_uint: 0,
                    num_byte_slice: 1,
                },
                ..base.clone()
            },
            AppParams {
                extra_program_pages: 1,
                ..base.clone()
            },
            AppParams {
                version: 1,
                ..base.clone()
            },
            AppParams {
                size_sponsor: Address([2u8; 32]),
                ..base.clone()
            },
            AppParams {
                foreign_box_reads: true,
                ..base.clone()
            },
            AppParams {
                family_box_access: true,
                ..base.clone()
            },
        ];

        for (i, variant) in variants.iter().enumerate() {
            let bytes = encode_app_params_with_round(variant, 0);
            assert_ne!(
                bytes,
                encode_app_params_with_round(&base, 0),
                "variant {i} must encode differently from the all-default baseline"
            );
            let decoded = decode_app_params(&bytes, creator).expect("decode near-zero variant");
            let mut expected = variant.clone();
            expected.creator = creator; // creator isn't part of the params blob itself
            assert_eq!(
                decoded, expected,
                "variant {i} must round-trip through encode/decode intact"
            );
        }
    }

    /// Companion to the AppParams sweep above, for `AppLocalState`
    /// (go's sibling `NearZeros(AppLocalState{})` coverage in the same
    /// area of `data_test.go`).
    #[test]
    fn near_zero_app_local_state_fields_all_round_trip() {
        let base = AppLocalState {
            schema: StateSchema::default(),
            key_value: BTreeMap::new(),
        };

        let variants: Vec<AppLocalState> = vec![
            AppLocalState {
                schema: StateSchema {
                    num_uint: 1,
                    num_byte_slice: 0,
                },
                key_value: BTreeMap::new(),
            },
            AppLocalState {
                schema: StateSchema {
                    num_uint: 0,
                    num_byte_slice: 1,
                },
                key_value: BTreeMap::new(),
            },
            AppLocalState {
                schema: StateSchema::default(),
                key_value: BTreeMap::from([(b"k".to_vec(), TealValue::Bytes(vec![9]))]),
            },
        ];

        for (i, variant) in variants.iter().enumerate() {
            let bytes = encode_app_local_state_with_round(variant, 0);
            assert_ne!(
                bytes,
                encode_app_local_state_with_round(&base, 0),
                "variant {i} must encode differently from the all-default baseline"
            );
            let decoded = decode_app_local_state(&bytes).expect("decode near-zero variant");
            assert_eq!(
                &decoded, variant,
                "variant {i} must round-trip through encode/decode intact"
            );
        }
    }

    #[test]
    fn encode_app_local_state_round_trip_via_decoder() {
        let mut kv = BTreeMap::new();
        kv.insert(b"hello".to_vec(), TealValue::Bytes(b"world".to_vec()));
        let s = AppLocalState {
            schema: StateSchema {
                num_uint: 2,
                num_byte_slice: 1,
            },
            key_value: kv,
        };
        let bytes = encode_app_local_state_with_round(&s, 0);
        let decoded = decode_app_local_state(&bytes).expect("decode");
        assert_eq!(decoded.schema.num_uint, 2);
        assert_eq!(decoded.schema.num_byte_slice, 1);
        let entry = decoded.key_value.get(b"hello".as_slice()).expect("kv key");
        assert!(matches!(entry, TealValue::Bytes(b) if b == b"world"));
    }

    // ---------------------------------------------------------------------

    #[test]
    fn test_open_in_memory() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        assert_eq!(ledger.current_round(), Round(0));
        assert!(ledger.last_committed_round().unwrap().is_none());
    }

    #[test]
    fn test_account_round_trip() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([1u8; 32]);

        assert!(ledger.get_account(&addr).is_none());

        let acct = AccountData {
            micro_algos: 5_000_000,
            status: AccountStatus::Online,
            rewards_base: 100,
            total_assets_opted_in: 3,
            vote_first_valid: 1000,
            vote_last_valid: 2000,
            vote_key_dilution: 10,
            ..Default::default()
        };

        ledger.set_account(&addr, acct.clone());

        let loaded = ledger.get_account(&addr).unwrap();
        assert_eq!(loaded.micro_algos, 5_000_000);
        assert_eq!(loaded.status, AccountStatus::Online);
        assert_eq!(loaded.rewards_base, 100);
        assert_eq!(loaded.total_assets_opted_in, 3);
        assert_eq!(loaded.vote_first_valid, 1000);
        assert_eq!(loaded.vote_last_valid, 2000);
        assert_eq!(loaded.vote_key_dilution, 10);
    }

    /// go's `TestAccountStorageWithStateProofID` (`ledger/acctdeltas_test.go`):
    /// an online account's state-proof (MSS/Falcon) public key must round-trip
    /// through storage byte-exact, distinct from the generic field round-trip
    /// `test_account_round_trip` above (which never sets `state_proof_id`).
    #[test]
    fn account_round_trip_preserves_state_proof_id() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([0x77; 32]);
        let state_proof_id = [0x5A; 64];

        let acct = AccountData {
            micro_algos: 5_000_000,
            status: AccountStatus::Online,
            vote_id: Some([1u8; 32]),
            selection_id: Some([2u8; 32]),
            state_proof_id: Some(state_proof_id),
            vote_first_valid: 1000,
            vote_last_valid: 2000,
            vote_key_dilution: 10,
            ..Default::default()
        };
        ledger.set_account(&addr, acct);

        let loaded = ledger.get_account(&addr).unwrap();
        assert_eq!(
            loaded.state_proof_id,
            Some(state_proof_id),
            "an online account's state-proof key must round-trip through storage byte-exact"
        );
    }

    #[test]
    fn test_account_remove() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([2u8; 32]);

        ledger.set_account(&addr, AccountData::default());
        assert!(ledger.get_account(&addr).is_some());

        ledger.remove_account(&addr);
        assert!(ledger.get_account(&addr).is_none());
    }

    #[test]
    fn test_asset_holding_round_trip() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([3u8; 32]);

        ledger.set_account(&addr, AccountData::default());
        ledger.set_asset_holding(
            &addr,
            42,
            AssetHolding {
                amount: 1000,
                frozen: true,
            },
        );

        let h = ledger.get_asset_holding(&addr, 42).unwrap();
        assert_eq!(h.amount, 1000);
        assert!(h.frozen);
        assert!(ledger.has_asset_holding(&addr, 42));
        assert!(!ledger.has_asset_holding(&addr, 99));

        ledger.remove_asset_holding(&addr, 42);
        assert!(!ledger.has_asset_holding(&addr, 42));
    }

    #[test]
    fn test_asset_params_round_trip() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let creator = Address([4u8; 32]);
        ledger.set_account(&creator, AccountData::default());

        let params = AssetParams {
            total: 1_000_000,
            decimals: 6,
            unit_name: b"ALGO".to_vec(),
            asset_name: b"Algorand".to_vec(),
            ..Default::default()
        };

        ledger.set_asset_params(
            10,
            AssetParamsRecord {
                params: params.clone(),
                creator,
            },
        );

        assert!(ledger.has_asset_params(10));
        let loaded = ledger.get_asset_params(10).unwrap();
        assert_eq!(loaded.params.total, 1_000_000);
        assert_eq!(loaded.params.decimals, 6);
        assert_eq!(loaded.params.unit_name, b"ALGO");
        assert_eq!(loaded.creator, creator);

        ledger.remove_asset_params(10);
        assert!(!ledger.has_asset_params(10));
    }

    #[test]
    fn test_app_params_round_trip() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let creator = Address([5u8; 32]);
        ledger.set_account(&creator, AccountData::default());

        let params = AppParams {
            creator,
            approval_program: vec![0x06, 0x81, 0x01],
            clear_state_program: vec![0x06, 0x81, 0x01],
            global_state: BTreeMap::new(),
            local_state_schema: StateSchema {
                num_uint: 2,
                num_byte_slice: 1,
            },
            global_state_schema: StateSchema {
                num_uint: 4,
                num_byte_slice: 2,
            },
            extra_program_pages: 1,
            ..Default::default()
        };

        ledger.set_app_params(20, params.clone());
        assert!(ledger.has_app_params(20));

        let loaded = ledger.get_app_params(20).unwrap();
        assert_eq!(loaded.creator, creator);
        assert_eq!(loaded.approval_program, vec![0x06, 0x81, 0x01]);
        assert_eq!(loaded.local_state_schema.num_uint, 2);
        assert_eq!(loaded.global_state_schema.num_uint, 4);
        assert_eq!(loaded.extra_program_pages, 1);

        // Test app_params_created_by
        let created = ledger.app_params_created_by(&creator);
        assert_eq!(created.len(), 1);

        ledger.remove_app_params(20);
        assert!(!ledger.has_app_params(20));
    }

    #[test]
    fn test_app_local_state_round_trip() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([6u8; 32]);
        ledger.set_account(&addr, AccountData::default());

        let local = AppLocalState {
            schema: StateSchema {
                num_uint: 2,
                num_byte_slice: 1,
            },
            key_value: BTreeMap::new(),
        };

        ledger.set_app_local_state(&addr, 30, local.clone());
        assert!(ledger.has_app_local_state(&addr, 30));

        let loaded = ledger.get_app_local_state(&addr, 30).unwrap();
        assert_eq!(loaded.schema.num_uint, 2);

        let all = ledger.app_local_states_for_addr(&addr);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].0, 30);

        ledger.remove_app_local_state(&addr, 30);
        assert!(!ledger.has_app_local_state(&addr, 30));
    }

    /// Analogous to go's `TestAccountDBInit` (`ledger/acctdeltas_test.go`):
    /// that test writes a batch of `RandomAccounts(20, true)` -- each
    /// carrying a mix of algo balance, asset holdings/params, and app
    /// params/local state -- via `AccountsInitTest`, verifies every field
    /// round-trips (`checkAccounts`), then re-runs init a *second* time
    /// (`AccountsInitLightTest`) and asserts it reports "not a fresh DB"
    /// (`newDB == false`) while every account's data is still intact and
    /// unduplicated.
    ///
    /// algod-rust has no single `AccountsInit*`-style bulk-schema-creation
    /// entrypoint (there is no separate "genesis import" step distinct from
    /// ordinary `set_*` calls -- `SqliteLedger`'s tables are created once at
    /// `open`/`open_in_memory` and every account/resource write goes through
    /// the same `set_account`/`set_asset_*`/`set_app_*` path whether it's
    /// the first write ever or the hundredth). The two externally
    /// observable properties go's test actually cares about --  (1) a batch
    /// of several accounts, each carrying every resource kind at once,
    /// round-trips every field correctly, and (2) re-applying the exact
    /// same data a second time ("re-init") does not duplicate or corrupt
    /// anything -- are both real, testable properties here too. This
    /// closes the gap the previous single-account single-field tests
    /// (`test_account_round_trip`/`test_asset_holding_round_trip`/
    /// `test_app_params_round_trip`) left open: several accounts at once,
    /// each with every resource kind simultaneously, plus the
    /// re-application-is-idempotent property.
    #[test]
    fn bulk_multi_account_multi_resource_round_trip_survives_reapplication() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();

        struct Fixture {
            addr: Address,
            micro_algos: u64,
            asset_id: u64,
            holding: AssetHolding,
            asset_params: AssetParamsRecord,
            app_id: u64,
            app_params: AppParams,
            local: AppLocalState,
        }

        let fixtures: Vec<Fixture> = (0u8..5)
            .map(|i| {
                let addr = Address([i + 1; 32]);
                Fixture {
                    addr,
                    micro_algos: 1_000_000 * (i as u64 + 1),
                    asset_id: 100 + i as u64,
                    holding: AssetHolding {
                        amount: 10 * (i as u64 + 1),
                        frozen: i % 2 == 0,
                    },
                    asset_params: AssetParamsRecord {
                        params: AssetParams {
                            total: 1_000 * (i as u64 + 1),
                            decimals: i as u32,
                            unit_name: format!("U{i}").into_bytes(),
                            asset_name: format!("Asset{i}").into_bytes(),
                            ..Default::default()
                        },
                        creator: addr,
                    },
                    app_id: 200 + i as u64,
                    app_params: AppParams {
                        creator: addr,
                        approval_program: vec![0x06, 0x81, i],
                        clear_state_program: vec![0x06, 0x81, 0x01],
                        global_state_schema: StateSchema {
                            num_uint: i as u64,
                            num_byte_slice: 1,
                        },
                        ..Default::default()
                    },
                    local: AppLocalState {
                        schema: StateSchema {
                            num_uint: 1,
                            num_byte_slice: i as u64,
                        },
                        key_value: BTreeMap::new(),
                    },
                }
            })
            .collect();

        // Write every account and every resource kind for it, in one batch
        // -- mirroring go's single `AccountsInitTest(t, accts, ...)` call
        // over the whole `RandomAccounts(20, true)` set.
        let write_all = |ledger: &mut SqliteLedger, fixtures: &[Fixture]| {
            for f in fixtures {
                ledger.set_account(
                    &f.addr,
                    AccountData {
                        micro_algos: f.micro_algos,
                        ..Default::default()
                    },
                );
                ledger.set_asset_holding(&f.addr, f.asset_id, f.holding.clone());
                ledger.set_asset_params(f.asset_id, f.asset_params.clone());
                ledger.set_app_params(f.app_id, f.app_params.clone());
                ledger.set_app_local_state(&f.addr, f.app_id, f.local.clone());
            }
        };

        let check_all = |ledger: &SqliteLedger, fixtures: &[Fixture]| {
            for f in fixtures {
                let acct = ledger.get_account(&f.addr).expect("account must exist");
                assert_eq!(acct.micro_algos, f.micro_algos, "addr {:?}", f.addr);

                let holding = ledger
                    .get_asset_holding(&f.addr, f.asset_id)
                    .expect("holding must exist");
                assert_eq!(holding.amount, f.holding.amount);
                assert_eq!(holding.frozen, f.holding.frozen);

                let params = ledger
                    .get_asset_params(f.asset_id)
                    .expect("asset params must exist");
                assert_eq!(params.params.total, f.asset_params.params.total);
                assert_eq!(params.params.decimals, f.asset_params.params.decimals);
                assert_eq!(params.creator, f.asset_params.creator);

                let app = ledger
                    .get_app_params(f.app_id)
                    .expect("app params must exist");
                assert_eq!(app.creator, f.app_params.creator);
                assert_eq!(app.approval_program, f.app_params.approval_program);
                assert_eq!(
                    app.global_state_schema.num_uint,
                    f.app_params.global_state_schema.num_uint
                );

                let local = ledger
                    .get_app_local_state(&f.addr, f.app_id)
                    .expect("app local state must exist");
                assert_eq!(local.schema.num_byte_slice, f.local.schema.num_byte_slice);
            }
        };

        write_all(&mut ledger, &fixtures);
        check_all(&ledger, &fixtures);

        // "Re-init": apply the exact same batch a second time (go's
        // `AccountsInitLightTest` returning `newDB == false`) -- every
        // account/resource must still round-trip identically, with no
        // duplication (e.g. `app_local_states_for_addr` must not grow).
        write_all(&mut ledger, &fixtures);
        check_all(&ledger, &fixtures);

        for f in &fixtures {
            let locals = ledger.app_local_states_for_addr(&f.addr);
            assert_eq!(
                locals.len(),
                1,
                "re-applying the same local state must not duplicate rows for {:?}",
                f.addr
            );
        }
    }

    #[test]
    fn test_chain_state_round_trip() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();

        ledger.set_current_round(Round(42));
        ledger.set_rewards_level(1000);
        ledger.set_rewards_rate(50);
        ledger.set_fee_sink(Address([0xAA; 32]));
        ledger.set_genesis_id("testnet-v1.0".into());
        ledger.set_protocol("v42".into());

        assert_eq!(ledger.current_round(), Round(42));
        assert_eq!(ledger.rewards_level(), 1000);
        assert_eq!(ledger.rewards_rate(), 50);
        assert_eq!(ledger.fee_sink(), Address([0xAA; 32]));
        assert_eq!(ledger.genesis_id(), "testnet-v1.0");
        assert_eq!(ledger.protocol(), "v42");

        // G6 part 3: flush_chain_state now writes acctrounds.acctbase
        // (the legacy algod_rust_meta cache is gone).
        ledger.flush_chain_state().unwrap();
        let acctbase: i64 = ledger
            .conn
            .query_row_cached(
                "SELECT rnd FROM acctrounds WHERE id = 'acctbase'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(acctbase, 42);
    }

    /// `online_circulation_at_round` (shared by `AgreementLedgerBridge::circulation`
    /// -- sortition's lookback query -- and `GetSupply`'s `online-stake` field,
    /// go-algorand v4.6.0-stable issue #508) must prefer a recorded per-round
    /// snapshot over the current aggregate, so a caller asking for an OLD
    /// round's circulation gets that round's value, not today's.
    #[test]
    fn online_circulation_at_round_prefers_per_round_snapshot_over_current_aggregate() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        // Current aggregate: 9,000,000 online microAlgos.
        ledger
            .put_account_totals_seed(9_000_000, 0, 0, 0, 0, 0)
            .unwrap();
        // A different value recorded for round 100 (as catchpoint import would
        // populate `onlineroundparamstail`).
        ledger.put_online_supply_at_round(100, 1_234_000).unwrap();

        assert_eq!(
            ledger.online_circulation_at_round(100, 100).unwrap(),
            1_234_000,
            "a recorded per-round snapshot must win over the current aggregate",
        );
    }

    /// Issue #2701: without a per-round snapshot (a round outside the retained
    /// online round params history) go's `onlineCirculation` returns
    /// `roundParamsOffset`'s `RoundOffsetError` (`ledger/acctonline.go`); it
    /// never substitutes the current aggregate.
    #[test]
    fn online_circulation_at_round_errors_outside_the_history_like_go() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger
            .put_account_totals_seed(5_500_000, 0, 0, 0, 0, 0)
            .unwrap();
        ledger.put_online_supply_at_round(201, 4_000_000).unwrap();

        assert!(
            ledger.online_circulation_at_round(200, 200).is_err(),
            "no snapshot recorded for round 200 -> an error, as in go, not the current aggregate",
        );
        assert_eq!(
            ledger.online_circulation_at_round(201, 201).unwrap(),
            4_000_000
        );
    }

    /// Issue #1592: `commit_block` stamps a wall-clock commit instant that a
    /// caller polling far apart from the commit can still see as "elapsed
    /// since the commit", not "elapsed since I happened to poll". Mirrors
    /// go's `OnNewBlock` setting `lastRoundTimestamp = time.Now()` at write
    /// time, independent of any later status read.
    #[test]
    fn commit_block_stamps_wall_time_independent_of_later_polling() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        assert_eq!(
            ledger.last_commit_wall_time(),
            None,
            "no commit yet -- matches go's zero-valued lastRoundTimestamp"
        );

        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(1));
        ledger.commit_block().unwrap();
        let stamped_at = ledger
            .last_commit_wall_time()
            .expect("commit_block must stamp on success");

        // The stamp must not move just because something "polls" it later --
        // a poll-based tracker (the pre-#1592 behavior) would instead reset
        // the timestamp to the moment of this read.
        std::thread::sleep(std::time::Duration::from_millis(30));
        assert_eq!(
            ledger.last_commit_wall_time(),
            Some(stamped_at),
            "reading the stamp must not itself update it"
        );
        assert!(
            stamped_at.elapsed() >= std::time::Duration::from_millis(30),
            "elapsed time since the real commit must already include the sleep"
        );
    }

    /// A failed commit (e.g. the caller never called `begin_block`) must not
    /// stamp `last_commit_wall_time` -- only a round that actually advanced.
    #[test]
    fn commit_block_does_not_stamp_on_failure() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        assert!(
            ledger.commit_block().is_err(),
            "commit without begin_block must fail"
        );
        assert_eq!(ledger.last_commit_wall_time(), None);
    }

    /// Issue #1592 (found live by `bin/algod-rust/tests/live_go_parity.rs`'s
    /// `status_at_genesis_is_byte_identical`): committing the genesis block
    /// (round 0) must NOT stamp `last_commit_wall_time` -- go-algorand's
    /// `OnNewBlock` `BlockListener` is never invoked for genesis, so
    /// `/v2/status` at round 0 reports `time-since-last-round: 0` on both
    /// sides no matter how long the node has been running. Only the first
    /// real round-1+ commit may set the stamp.
    #[test]
    fn commit_block_does_not_stamp_for_genesis_round_zero() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        assert_eq!(ledger.current_round(), Round(0));

        ledger.begin_block().unwrap();
        ledger.commit_block().unwrap();
        assert_eq!(
            ledger.last_commit_wall_time(),
            None,
            "committing genesis (round 0) must not stamp -- go never calls              OnNewBlock for it"
        );

        // The very next commit (round 1, a real block) must stamp.
        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(1));
        ledger.commit_block().unwrap();
        assert!(
            ledger.last_commit_wall_time().is_some(),
            "round 1 is a real block and must stamp"
        );
    }

    #[test]
    fn commit_block_stores_go_online_round_params_data() {
        // Issue #2748: go's `onlineAccounts.newBlock` stores
        // `OnlineRoundParamsData{OnlineSupply, RewardsLevel, CurrentProtocol}`
        // per round, and the rows are hashed into the catchpoint label. The
        // expected bytes follow go's `MarshalMsg` (ledger/ledgercore/msgp_gen.go):
        // fixmap(3), "online" uint, "proto" str, "rwdlvl" uint.
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(5));
        ledger.set_protocol("future".to_string());
        ledger.set_rewards_level(8);
        ledger
            .put_account_totals_seed(1_000_000, 0, 0, 0, 0, 0)
            .unwrap();
        ledger.commit_block().unwrap();

        let data: Vec<u8> = ledger
            .conn
            .query_row(
                "SELECT data FROM onlineroundparamstail WHERE rnd = 5",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let mut want = vec![0x83, 0xa6];
        want.extend_from_slice(b"online");
        want.extend_from_slice(&[0xce, 0x00, 0x0f, 0x42, 0x40, 0xa5]);
        want.extend_from_slice(b"proto");
        want.push(0xa6);
        want.extend_from_slice(b"future");
        want.push(0xa6);
        want.extend_from_slice(b"rwdlvl");
        want.push(0x08);
        assert_eq!(data, want);
        assert_eq!(ledger.online_supply_at_round(5).unwrap(), Some(1_000_000));
    }

    /// Issue #519: normal block application (not just catchpoint import) must
    /// append a per-round online-supply snapshot to `onlineroundparamstail` on
    /// every `commit_block`, mirroring go-algorand's `onlineAccounts.newBlockImpl`
    /// appending `OnlineRoundParamsData` every block (`ledger/acctonline.go`).
    /// Without a live writer, `online_supply_at_round` returns `None` (and
    /// `online_circulation_at_round` silently falls back to today's aggregate)
    /// for any round the last catchpoint import didn't cover.
    #[test]
    fn commit_block_appends_online_supply_snapshot_for_each_round() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();

        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(1));
        ledger
            .put_account_totals_seed(1_000_000, 0, 0, 0, 0, 0)
            .unwrap();
        ledger.commit_block().unwrap();

        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(2));
        ledger
            .put_account_totals_seed(2_500_000, 0, 0, 0, 0, 0)
            .unwrap();
        ledger.commit_block().unwrap();

        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(3));
        ledger
            .put_account_totals_seed(3_000_000, 0, 0, 0, 0, 0)
            .unwrap();
        ledger.commit_block().unwrap();

        // Each committed round's snapshot must be independently retrievable --
        // not just the latest/current aggregate -- with no catchpoint import
        // involved anywhere in this test.
        assert_eq!(
            ledger.online_supply_at_round(1).unwrap(),
            Some(1_000_000),
            "round 1's historical online supply must be recorded by normal block apply"
        );
        assert_eq!(
            ledger.online_supply_at_round(2).unwrap(),
            Some(2_500_000),
            "round 2's historical online supply must be recorded by normal block apply"
        );
        assert_eq!(
            ledger.online_supply_at_round(3).unwrap(),
            Some(3_000_000),
            "round 3's historical online supply must be recorded by normal block apply"
        );

        // The lookback-round accessor used by sortition and GetSupply must see
        // the true historical value at an old round, not the current aggregate.
        assert_eq!(ledger.online_circulation_at_round(1, 1).unwrap(), 1_000_000);
    }

    /// TDD regression for issue #586: `StateDelta::totals` must reflect the
    /// real post-apply `AccountTotals` *immediately*, before `commit_block`
    /// has run `flush_pending_account_totals_delta` to persist it into the
    /// `accounttotals` row. `apply::apply_block_with_delta` calls
    /// `SqliteLedger::account_totals()` mid-block (between `begin_block` and
    /// `commit_block`), so it must peek `pending_totals_delta` + the current
    /// `rewards_level` bump rather than reading the (still stale) row
    /// directly -- exercising exactly the gap `online_stake()`/
    /// `participating_money()` don't cover, since those are only ever
    /// asserted post-`commit_block` elsewhere in this file (e.g.
    /// `apply_block_proposer_payout_updates_accounttotals_and_supply` below).
    #[test]
    fn issue_586_account_totals_reflects_pending_delta_before_commit() {
        use algo_types::{Block, SignedTransaction};

        let sender = Address([1u8; 32]);
        let receiver = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let mut ledger = crate::apply::pool_fixtures::funded_sqlite_ledger();
        ledger.begin_block().unwrap();
        ledger.set_account(
            &sender,
            AccountData {
                micro_algos: 5_000_000,
                status: AccountStatus::Online,
                ..Default::default()
            },
        );
        ledger.set_account(
            &receiver,
            AccountData {
                micro_algos: 0,
                status: AccountStatus::Online,
                ..Default::default()
            },
        );
        ledger.set_account(&fee_sink, AccountData::default());
        ledger
            .put_account_totals_seed(5_000_000, 5, 0, 0, 0, 0)
            .unwrap();
        ledger.discard_pending_account_totals_delta();
        ledger.commit_block().unwrap();

        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "pay".into();
        stx.txn.sender = sender;
        stx.txn.receiver = receiver;
        stx.txn.amount = 1_000_000;
        stx.txn.fee = 1_000;

        let block = crate::block_header::with_valid_payout_header(Block {
            round: Round(1),
            fee_sink,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![stx],
            ..Block::default()
        });

        ledger.begin_block().unwrap();
        let delta = crate::apply::apply_block_with_delta(&mut ledger, &block).unwrap();

        // Mid-block (before commit_block flushes the row): sender
        // 5_000_000 -> 3_999_000, receiver 0 -> 1_000_000, both Online, fee
        // absorbed by the (untracked-status) fee sink and excluded from
        // "online". `account_totals()` must already reflect this via the
        // pending delta, not the still-unflushed 5_000_000/0 seed row.
        assert_eq!(delta.totals.online.money, 3_999_000 + 1_000_000);
        assert_eq!(delta.totals.online.reward_units, 3 + 1);

        ledger.commit_block().unwrap();
        assert_eq!(
            ledger.online_stake().unwrap(),
            3_999_000 + 1_000_000,
            "post-commit row must agree with the pre-commit peek"
        );
    }

    /// Issue #523: a live mixed-cluster run (3 go-algorand relays + 1
    /// algod-rust participant, `ops/mixed-cluster/`) showed `GET
    /// /v2/ledger/supply`'s `online-money`/`total-money` diverging from
    /// go-algorand by the cumulative sum of every block's proposer payout
    /// (30,000,000,000,000 microAlgos over 150 rounds). Root cause:
    /// `apply_block` never credited the proposer's payout (no counterpart
    /// to go's `BlockEvaluator.performPayout`, `ledger/eval/eval.go`) *and*
    /// `accounttotals` was never incrementally maintained after genesis
    /// seeding (no counterpart to `roundCowState.CalculateTotals`,
    /// `ledger/eval/cow.go`) — so neither the account balance nor the
    /// aggregate ever moved.
    ///
    /// This pins the whole path end-to-end: seed a genesis-style
    /// `accounttotals` row, apply one block crediting a proposer payout to
    /// an *online* proposer, and assert `participating_money()` /
    /// `online_stake()` (the exact values `GetSupply` reports as
    /// `total-money` / `online-money`) increase by the payout.
    /// Issue #2748: go stamps `UpdateRound = round` on every account of a
    /// round's delta (`makeCompactAccountDeltas`, when
    /// `EnableLedgerDataUpdateRound`), and the balances-trie hash of an
    /// account starts with it (`AccountHashBuilderV6`), so a catchpoint label
    /// depends on it. A proposer whose only change is `LastProposed` is in
    /// the delta too.
    #[test]
    fn apply_block_stamps_update_round_on_every_written_account() {
        use algo_types::Block;

        let fee_sink = Address([3u8; 32]);
        let proposer = Address([9u8; 32]);
        let untouched = Address([7u8; 32]);

        let mut ledger = crate::apply::pool_fixtures::funded_sqlite_ledger();
        ledger.begin_block().unwrap();
        for (addr, algos, status) in [
            (fee_sink, 5_000_000, AccountStatus::NotParticipating),
            (proposer, 1_000_000, AccountStatus::Online),
            (untouched, 2_000_000, AccountStatus::Offline),
        ] {
            ledger.set_account(
                &addr,
                AccountData {
                    micro_algos: algos,
                    status,
                    ..Default::default()
                },
            );
        }
        ledger
            .put_account_totals_seed(1_000_000, 0, 2_000_000, 0, 5_000_000, 0)
            .unwrap();
        ledger.discard_pending_account_totals_delta();
        ledger.commit_block().unwrap();
        // Written outside of a block apply: no stamp (go's genesis accounts).
        assert_eq!(ledger.get_account(&proposer).unwrap().update_round, 0);

        let block = Block {
            round: Round(1),
            fee_sink,
            proposer,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            ..Block::default()
        };
        ledger.begin_block().unwrap();
        crate::apply::apply_block(&mut ledger, &block).unwrap();
        ledger.commit_block().unwrap();

        let acct = ledger.get_account(&proposer).unwrap();
        assert_eq!(acct.last_proposed, 1);
        assert_eq!(acct.update_round, 1, "the proposer is in round 1's delta");
        assert_eq!(ledger.get_account(&untouched).unwrap().update_round, 0);
        // go `StartEvaluator` `Put`s the rewards pool on every block, even
        // when no rewards are withdrawn, so it is in every round's delta.
        let pool = ledger.rewards_pool();
        assert_eq!(
            ledger.get_account(&pool).unwrap().update_round,
            1,
            "the rewards pool is in round 1's delta"
        );

        // After the commit nothing is stamped any more.
        ledger.begin_block().unwrap();
        ledger.set_account(
            &untouched,
            AccountData {
                micro_algos: 2_000_001,
                status: AccountStatus::Offline,
                ..Default::default()
            },
        );
        ledger.commit_block().unwrap();
        assert_eq!(ledger.get_account(&untouched).unwrap().update_round, 0);
    }

    #[test]
    fn apply_block_proposer_payout_updates_accounttotals_and_supply() {
        use algo_types::Block;

        let fee_sink = Address([3u8; 32]);
        let proposer = Address([9u8; 32]);

        let mut ledger = crate::apply::pool_fixtures::funded_sqlite_ledger();
        ledger.begin_block().unwrap();
        ledger.set_account(
            &fee_sink,
            AccountData {
                micro_algos: 5_000_000,
                status: AccountStatus::NotParticipating,
                ..Default::default()
            },
        );
        ledger.set_account(
            &proposer,
            AccountData {
                micro_algos: 1_000_000,
                status: AccountStatus::Online,
                ..Default::default()
            },
        );
        // Seed the aggregate row to match the accounts just written (mirrors
        // `seed_account_totals_from_genesis`): fee sink is NotParticipating
        // (excluded from `Participating()`), proposer is Online.
        ledger
            .put_account_totals_seed(1_000_000, 0, 0, 0, 5_000_000, 0)
            .unwrap();
        ledger.discard_pending_account_totals_delta();
        ledger.commit_block().unwrap();

        assert_eq!(ledger.online_stake().unwrap(), 1_000_000);
        assert_eq!(ledger.participating_money().unwrap(), 1_000_000);

        let block = Block {
            round: Round(1),
            fee_sink,
            proposer,
            proposer_payout: 200_000,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            ..Block::default()
        };
        ledger.begin_block().unwrap();
        crate::apply::apply_block(&mut ledger, &block).unwrap();
        ledger.commit_block().unwrap();

        assert_eq!(
            ledger.get_account(&proposer).unwrap().micro_algos,
            1_200_000,
            "proposer's on-disk balance must reflect the payout"
        );
        assert_eq!(
            ledger.online_stake().unwrap(),
            1_200_000,
            "accounttotals.online (GetSupply's online-money) must grow by the payout"
        );
        assert_eq!(
            ledger.participating_money().unwrap(),
            1_200_000,
            "accounttotals online+offline (GetSupply's total-money) must grow by the payout"
        );
    }

    /// Issue #523 (live-cluster follow-up): a block that advances
    /// `RewardsLevel` but touches no accounts at all (the common case in a
    /// low-activity network — no transactions, just heartbeats) must still
    /// grow `accounttotals.online`/`offline` by the aggregate rewards bump,
    /// mirroring go's `AccountTotals.ApplyRewards`
    /// (`ledger/ledgercore/totals.go`): `(newLevel - oldLevel) *
    /// RewardUnits`, applied to the *pre-round* reward-unit counts, added
    /// for `Online` and `Offline` (never `NotParticipating`, which doesn't
    /// earn rewards).
    ///
    /// A live 4-node mixed-cluster run caught this: `RewardsRate` is
    /// nonzero from genesis (seeded from the rewards pool balance), so
    /// `RewardsLevel` climbs every few rounds even with zero real
    /// transaction traffic — but `set_account`/`remove_account` are only
    /// called for accounts a block's payset (or end-of-block processing)
    /// actually touches, so the online stakeholders (who never move funds)
    /// would otherwise never have their accrued rewards folded into
    /// `GetSupply`'s `online-money`/`total-money`, and the two nodes'
    /// reported supply would diverge more with every reward-bearing round.
    #[test]
    fn apply_block_rewards_level_advance_grows_totals_for_untouched_accounts() {
        use algo_types::Block;

        let fee_sink = Address([3u8; 32]);
        let online_addr = Address([11u8; 32]);
        let offline_addr = Address([12u8; 32]);

        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.begin_block().unwrap();
        ledger.set_account(
            &fee_sink,
            AccountData {
                micro_algos: 100_000,
                status: AccountStatus::NotParticipating,
                ..Default::default()
            },
        );
        // Issue #2116: the (zero-address) pool pays the 8 * 4 accrued
        // µAlgos at the block start and keeps MinBalance.
        ledger.set_account(
            &Address::ZERO,
            AccountData {
                micro_algos: 1_000_000,
                status: AccountStatus::NotParticipating,
                ..Default::default()
            },
        );
        // 5 online reward units (5,000,000 microAlgos / 1,000,000 per unit)
        // and 3 offline reward units — chosen distinct so a bug that
        // conflates the two buckets would be caught.
        ledger.set_account(
            &online_addr,
            AccountData {
                micro_algos: 5_000_000,
                status: AccountStatus::Online,
                ..Default::default()
            },
        );
        ledger.set_account(
            &offline_addr,
            AccountData {
                micro_algos: 3_000_000,
                status: AccountStatus::Offline,
                ..Default::default()
            },
        );
        ledger
            .put_account_totals_seed(5_000_000, 5, 3_000_000, 3, 1_100_000, 0)
            .unwrap();
        ledger.discard_pending_account_totals_delta();
        ledger.commit_block().unwrap();

        // Advance RewardsLevel by 4, with an empty payset — no account is
        // ever touched by this block.
        let block = Block {
            round: Round(1),
            fee_sink,
            rewards_level: 4,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            ..Block::default()
        };
        ledger.begin_block().unwrap();
        crate::apply::apply_block(&mut ledger, &block).unwrap();
        ledger.commit_block().unwrap();

        // online: 5,000,000 + 5 reward units * 4 levels = 5,000,020
        // offline: 3,000,000 + 3 reward units * 4 levels = 3,000,012
        assert_eq!(
            ledger.online_stake().unwrap(),
            5_000_020,
            "untouched online reward units must accrue the rewards-level bump"
        );
        assert_eq!(
            ledger.participating_money().unwrap(),
            5_000_020 + 3_000_012,
            "GetSupply's total-money (online+offline) must include the offline bump too"
        );
    }

    /// Issue #518: `online_circulation_at_round` must exclude stake behind
    /// expired-but-still-online participation keys when the current
    /// protocol's `exclude_expired_circulation` is set (v38+), mirroring
    /// go-algorand's `onlineAccounts.onlineCirculation` subtracting
    /// `expiredOnlineCirculation` (`ledger/acctonline.go`). An online
    /// account whose `VoteLastValid` is strictly less than the queried
    /// `vote_rnd` must be excluded; an online account whose participation
    /// key is still valid at `vote_rnd` must remain included.
    #[test]
    fn online_circulation_at_round_excludes_expired_participation_key_stake() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.set_protocol(algo_types::consensus::CONSENSUS_V41.to_string());

        // Total online stake: 1,000,000 (expired) + 4,000,000 (still valid).
        ledger
            .put_account_totals_seed(5_000_000, 0, 0, 0, 0, 0)
            .unwrap();
        ledger.put_online_supply_at_round(50, 5_000_000).unwrap();

        // Issue #1654: the exclusion is historical (as of `round`), so the
        // accounts' online history rows must exist, not just accountbase.
        let expired_addr = Address([21u8; 32]);
        let expired_acct = AccountData {
            micro_algos: 1_000_000,
            status: AccountStatus::Online,
            vote_last_valid: 100,
            ..Default::default()
        };
        ledger.set_account(&expired_addr, expired_acct.clone());
        ledger
            .insert_online_account_row(&expired_addr, 10, &expired_acct)
            .unwrap();

        let valid_addr = Address([22u8; 32]);
        let valid_acct = AccountData {
            micro_algos: 4_000_000,
            status: AccountStatus::Online,
            vote_last_valid: 1_000,
            ..Default::default()
        };
        ledger.set_account(&valid_addr, valid_acct.clone());
        ledger
            .insert_online_account_row(&valid_addr, 10, &valid_acct)
            .unwrap();

        // vote_rnd = 200: expired_addr's VoteLastValid (100) < 200, so its
        // 1,000,000 stake must be excluded. valid_addr's VoteLastValid
        // (1,000) >= 200, so its 4,000,000 stake remains included.
        assert_eq!(
            ledger.online_circulation_at_round(50, 200).unwrap(),
            4_000_000,
            "expired participation-key stake must be excluded from circulation"
        );
    }

    /// Issue #1654: the exclusion is evaluated as of `round`: an account that
    /// was online and expired at `round` counts, one that only went online
    /// (or only had its key expire) *after* `round` does not.
    #[test]
    fn online_circulation_at_round_uses_online_state_as_of_the_round() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.set_protocol(algo_types::consensus::CONSENSUS_V41.to_string());
        ledger
            .put_account_totals_seed(5_000_000, 0, 0, 0, 0, 0)
            .unwrap();
        ledger.put_online_supply_at_round(50, 5_000_000).unwrap();
        ledger.put_online_supply_at_round(70, 5_000_000).unwrap();
        let acct = AccountData {
            micro_algos: 1_000_000,
            status: AccountStatus::Online,
            vote_last_valid: 100,
            ..Default::default()
        };
        let addr = Address([25u8; 32]);
        // Registered at round 60 only: not online yet as of round 50.
        ledger.insert_online_account_row(&addr, 60, &acct).unwrap();
        assert_eq!(
            ledger.online_circulation_at_round(50, 200).unwrap(),
            5_000_000
        );
        // As of round 70 it is online with an expired key: excluded.
        assert_eq!(
            ledger.online_circulation_at_round(70, 200).unwrap(),
            4_000_000
        );
    }

    /// Issue #518: without the exclusion (pre-v38 protocol, or `round == 0`
    /// per go's genesis-balance carve-out), `online_circulation_at_round`
    /// must return the raw total with no subtraction.
    #[test]
    fn online_circulation_at_round_skips_exclusion_pre_v38_and_at_round_zero() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.set_protocol(algo_types::consensus::CONSENSUS_V41.to_string());
        ledger
            .put_account_totals_seed(5_000_000, 0, 0, 0, 0, 0)
            .unwrap();
        ledger.put_online_supply_at_round(0, 5_000_000).unwrap();
        ledger.put_online_supply_at_round(50, 5_000_000).unwrap();
        let expired_addr = Address([23u8; 32]);
        ledger.set_account(
            &expired_addr,
            AccountData {
                micro_algos: 1_000_000,
                status: AccountStatus::Online,
                vote_last_valid: 100,
                ..Default::default()
            },
        );

        // round == 0: go carves this out explicitly (still using genesis
        // balances for the first MaxBalLookback rounds).
        assert_eq!(
            ledger.online_circulation_at_round(0, 200).unwrap(),
            5_000_000,
            "round == 0 must skip the expired-stake exclusion"
        );

        // Pre-v38 protocol: ExcludeExpiredCirculation defaults to false.
        ledger.set_protocol(algo_types::consensus::CONSENSUS_V7.to_string());
        assert_eq!(
            ledger.online_circulation_at_round(50, 200).unwrap(),
            5_000_000,
            "pre-v38 protocol must skip the expired-stake exclusion"
        );
    }

    /// Issue #518 (live-verified follow-up finding): `total`
    /// (`accounttotals.online`, an incrementally-maintained aggregate) and
    /// `expired` (a fresh per-account scan of `accountbase`, which folds
    /// rewards eagerly) are computed via two independent bookkeeping paths
    /// that can disagree by a small amount when reward accrual has been
    /// applied to one but not yet folded into the other -- observed live
    /// against a real dual-node dev-mode harness while adding this
    /// exclusion (`bin/algod-rust/tests/live_online_circulation_expiry.rs`).
    /// A public REST endpoint (`GET /v2/ledger/supply`'s `online-stake`)
    /// must never 500 over that skew: `online_circulation_at_round` must
    /// saturate at 0 rather than erroring when the scanned `expired` figure
    /// exceeds the aggregate `total`.
    #[test]
    fn online_circulation_at_round_saturates_when_expired_exceeds_aggregate_total() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.set_protocol(algo_types::consensus::CONSENSUS_V41.to_string());
        // Aggregate total (accounttotals.online) deliberately seeded LOWER
        // than the expired account's own stored balance, reproducing the
        // live-observed bookkeeping skew.
        ledger
            .put_account_totals_seed(1_000_000, 0, 0, 0, 0, 0)
            .unwrap();
        ledger.put_online_supply_at_round(50, 1_000_000).unwrap();
        let expired_addr = Address([24u8; 32]);
        let expired_acct = AccountData {
            micro_algos: 4_000_000, // > the 1,000,000 aggregate total above
            status: AccountStatus::Online,
            vote_last_valid: 100,
            ..Default::default()
        };
        ledger.set_account(&expired_addr, expired_acct.clone());
        ledger
            .insert_online_account_row(&expired_addr, 10, &expired_acct)
            .unwrap();

        let result = ledger.online_circulation_at_round(50, 200);
        assert_eq!(
            result.unwrap(),
            0,
            "expired stake exceeding the aggregate total must saturate to 0, not error"
        );
    }

    /// Issue #519: the live per-round writer must bound table growth by pruning
    /// rows older than the `MaxBalLookback` retention window, mirroring
    /// go-algorand's `onlineAccounts.commitRound` calling
    /// `AccountsPruneOnlineRoundParams(onlineAccountsForgetBefore)` where
    /// `onlineAccountsForgetBefore = (newBase + 1).SubSaturate(MaxBalLookback)`
    /// (`ledger/acctonline.go`).
    #[test]
    fn commit_block_prunes_online_supply_snapshots_beyond_lookback_window() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.set_protocol(algo_types::consensus::CONSENSUS_V41.to_string());

        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(1));
        ledger
            .put_account_totals_seed(1_000_000, 0, 0, 0, 0, 0)
            .unwrap();
        ledger.commit_block().unwrap();

        assert_eq!(ledger.online_supply_at_round(1).unwrap(), Some(1_000_000));

        // Jump far enough ahead that round 1 falls outside the 320-round
        // MaxBalLookback retention window: forget_before = (500+1)-320 = 181.
        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(500));
        ledger
            .put_account_totals_seed(5_000_000, 0, 0, 0, 0, 0)
            .unwrap();
        ledger.commit_block().unwrap();

        assert_eq!(
            ledger.online_supply_at_round(1).unwrap(),
            None,
            "snapshot older than the MaxBalLookback retention window must be pruned"
        );
        assert_eq!(
            ledger.online_supply_at_round(500).unwrap(),
            Some(5_000_000),
            "the just-committed round's snapshot must remain"
        );
    }

    /// go's `TestAccountOnlineRoundParams` (`ledger/acctdeltas_test.go`):
    /// write a batch of per-round online-supply snapshots directly (go's
    /// `AccountsPutOnlineRoundParams`), verify every one reads back
    /// correctly (go's `AccountsOnlineRoundParams`/`MakeOnlineRoundParamsIter`),
    /// then prune everything before a cutoff round (go's
    /// `AccountsPruneOnlineRoundParams`) and verify exactly the rounds
    /// before the cutoff are gone while the rest survive untouched. Uses
    /// the low-level `put_online_supply_at_round`/`prune_online_supply_before`
    /// primitives directly (mirroring go's direct writer-API calls) rather
    /// than `commit_block_appends_online_supply_snapshot_for_each_round`'s
    /// live-apply-driven 3-round scenario above.
    #[test]
    fn online_supply_bulk_write_read_prune_matches_go() {
        let ledger = SqliteLedger::open_in_memory().unwrap();

        const MAX_ROUND: u64 = 40;
        for round in 1..=MAX_ROUND {
            ledger.put_online_supply_at_round(round, round).unwrap();
        }

        // Every written round must read back exactly what was written.
        for round in 1..=MAX_ROUND {
            assert_eq!(
                ledger.online_supply_at_round(round).unwrap(),
                Some(round),
                "round {round} must read back its own written online supply"
            );
        }

        // Prune everything strictly before round 10.
        ledger.prune_online_supply_before(10).unwrap();

        for round in 1..10 {
            assert_eq!(
                ledger.online_supply_at_round(round).unwrap(),
                None,
                "round {round} must be pruned (< cutoff 10)"
            );
        }
        for round in 10..=MAX_ROUND {
            assert_eq!(
                ledger.online_supply_at_round(round).unwrap(),
                Some(round),
                "round {round} must survive the prune (>= cutoff 10)"
            );
        }
    }

    /// Issue #529: the snapshot for the *exact* lookback round
    /// (`round - MaxBalLookback`, the round `agreement::balance_round`
    /// computes and that `get_supply`/sortition actually query) must
    /// survive the very `commit_block` call at `round` that would prune
    /// it. The previous retention formula, `(round + 1).saturating_sub(
    /// max_bal_lookback)`, kept rounds `>= round - 319` -- one round
    /// short of `round - 320` -- so the exact lookback round was pruned
    /// in the same commit that would have served it, silently
    /// collapsing `online_circulation_at_round` to the current-round
    /// aggregate forever (go-algorand's `onlineAccounts.commitRound`,
    /// `ledger/acctonline.go`, has an equivalent-looking formula but its
    /// DB commit round trails the live agreement round by at least one
    /// round of deferral, which the immediate-commit-per-round rust
    /// writer does not have, so it must keep one extra round).
    #[test]
    fn commit_block_retains_snapshot_at_exact_lookback_boundary() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.set_protocol(algo_types::consensus::CONSENSUS_V41.to_string());

        let max_bal_lookback = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap()
        .max_bal_lookback;
        assert_eq!(max_bal_lookback, 320, "test assumes v41's MaxBalLookback");

        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(1));
        ledger
            .put_account_totals_seed(1_000_000, 0, 0, 0, 0, 0)
            .unwrap();
        ledger.commit_block().unwrap();

        // Commit every round up to round 1 + MaxBalLookback = 321, the
        // round at which `balance_round(321) == 1` is the exact lookback
        // round that must still be retrievable.
        let target_round = 1 + max_bal_lookback;
        for r in 2..=target_round {
            ledger.begin_block().unwrap();
            ledger.set_current_round(Round(r));
            ledger
                .put_account_totals_seed(1_000_000, 0, 0, 0, 0, 0)
                .unwrap();
            ledger.commit_block().unwrap();
        }

        assert_eq!(
            ledger.online_supply_at_round(1).unwrap(),
            Some(1_000_000),
            "the exact lookback round's snapshot (round {} - MaxBalLookback {} = round 1) \
             must survive the commit at round {target_round}",
            target_round,
            max_bal_lookback,
        );
    }

    /// Issue #2697 (mainnet soaks 46451245840 / 46762338055 / 47030904557):
    /// go's online history is pruned from its lagging tracker base
    /// `committedRound - MaxAcctLookback` (`produceCommittingTask`,
    /// `onlineAccountsForgetBefore = (newBase + 1) - MaxBalLookback`), so with
    /// the tip at `C` go still answers `LookupAgreement(bal)` for every
    /// `bal >= C + 1 - MaxAcctLookback - MaxBalLookback` -- the balance round
    /// of a period-0 proposal vote 3 rounds old, which go's agreement still
    /// verifies (`proposalUsefulForCredentialHistory`). The mainnet shape: the
    /// voter has a row at or before `bal` and a newer one in
    /// `(bal, C - MaxBalLookback)` (it proposed right after `bal` and got a
    /// payout). Pruning from `C` itself kept only the newer row, so the
    /// lookup at `bal` read "not online" and the vote failed OTS.
    #[test]
    fn commit_block_keeps_online_history_for_go_max_acct_lookback_window() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.set_protocol(algo_types::consensus::CONSENSUS_V41.to_string());
        let max_bal_lookback = 320u64;
        let addr = Address([0x2a; 32]);
        let online = |micro_algos: u64| AccountData {
            micro_algos,
            status: AccountStatus::Online,
            vote_id: Some([1u8; 32]),
            selection_id: Some([2u8; 32]),
            vote_first_valid: 1,
            vote_last_valid: 100_000,
            vote_key_dilution: 1767,
            ..Default::default()
        };

        // Vote round R = C - 3; its balance round bal = R - 320 = 12.
        let tip = 12 + max_bal_lookback + DEFAULT_MAX_ACCT_LOOKBACK - 1;
        let bal = tip + 1 - DEFAULT_MAX_ACCT_LOOKBACK - max_bal_lookback;
        assert_eq!(bal, 12);
        for r in 1..=tip {
            ledger.begin_block().unwrap();
            ledger.set_current_round(Round(r));
            ledger
                .put_account_totals_seed(1_000_000, 0, 0, 0, 0, 0)
                .unwrap();
            if r == 10 {
                ledger.set_account(&addr, online(10_000_000));
            }
            if r == 13 {
                // The proposer payout right after the balance round.
                ledger.set_account(&addr, online(10_000_010));
            }
            ledger.commit_block().unwrap();
        }

        let rec = ledger
            .get_online_account_at_round(&addr, bal)
            .unwrap()
            .expect("go still serves the record at the balance round of a vote 3 rounds old");
        assert_eq!(rec.micro_algos, 10_000_000);
        assert_eq!(rec.vote_id, Some([1u8; 32]));
        assert_eq!(rec.vote_key_dilution, 1767);
        assert!(
            ledger.online_supply_at_round(bal).unwrap().is_some(),
            "the online-supply tail (circulation) shares the horizon"
        );
        // Below go's window the tail is gone, as in go
        // (`AccountsPruneOnlineRoundParams(onlineAccountsForgetBefore)`).
        assert_eq!(ledger.online_supply_at_round(bal - 1).unwrap(), None);
    }

    /// Issue #960: a normal (non-catchpoint) block commit must append a
    /// per-account online-status snapshot row to `onlineaccounts`, mirroring
    /// go-algorand's `onlineAccounts.newBlockImpl` +
    /// `onlineAccountsNewRoundImpl` (`ledger/acctonline.go`,
    /// `ledger/acctdeltas.go`). Before this fix, `onlineaccounts` was
    /// populated only by catchpoint import
    /// (`crates/core/algo-ledger/src/catchpoint/importer.rs`), so
    /// `get_online_account_at_round` returned `None` for any round a live
    /// node reached through ordinary block application.
    #[test]
    fn commit_block_appends_online_account_snapshot_for_changed_accounts() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([9u8; 32]);

        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(1));
        ledger.set_account(
            &addr,
            AccountData {
                micro_algos: 10_000_000,
                status: AccountStatus::Online,
                vote_id: Some([1u8; 32]),
                selection_id: Some([2u8; 32]),
                vote_first_valid: 1,
                vote_last_valid: 100_000,
                vote_key_dilution: 10_000,
                ..Default::default()
            },
        );
        ledger.commit_block().unwrap();

        let recorded = ledger
            .get_online_account_at_round(&addr, 1)
            .unwrap()
            .expect("normal block commit must append an onlineaccounts history row");
        assert_eq!(recorded.micro_algos, 10_000_000);
        assert_eq!(recorded.status, AccountStatus::Online);
        assert_eq!(recorded.vote_last_valid, 100_000);

        // A later round with no further writes for this address must still
        // resolve to the last known snapshot (`updround <= round`).
        assert_eq!(
            ledger
                .get_online_account_at_round(&addr, 5)
                .unwrap()
                .map(|a| a.micro_algos),
            Some(10_000_000),
        );
    }

    /// Issue #960: touching an account without changing its online-relevant
    /// data must not append a redundant history row, matching go's
    /// `onlineAccountsNewRoundImpl` "was already online ... create an update
    /// only if something changed" branch.
    #[test]
    fn commit_block_skips_unchanged_online_account_snapshot() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([9u8; 32]);
        let online = AccountData {
            micro_algos: 10_000_000,
            status: AccountStatus::Online,
            vote_id: Some([1u8; 32]),
            selection_id: Some([2u8; 32]),
            vote_first_valid: 1,
            vote_last_valid: 100_000,
            vote_key_dilution: 10_000,
            ..Default::default()
        };

        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(1));
        ledger.set_account(&addr, online.clone());
        ledger.commit_block().unwrap();

        // Round 2: rewrite the exact same account data (as e.g. an
        // unrelated resource write might do via a full read-modify-write).
        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(2));
        ledger.set_account(&addr, online);
        ledger.commit_block().unwrap();

        let rows: i64 = ledger
            .conn
            .query_row_cached(
                "SELECT COUNT(*) FROM onlineaccounts WHERE address = ?1",
                params![addr.0.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            rows, 1,
            "no history row change -> no new onlineaccounts row for round 2"
        );
    }

    /// Live mixed-cluster verification (issue #955) caught a real
    /// wire-format bug: `onlineaccounts.data` was encoded with
    /// go's `trackerdb.BaseAccountData` codec (`accountbase`'s tags,
    /// `a`..`q`/`A`..`F`) instead of `trackerdb.BaseOnlineAccountData`
    /// (only `A`..`F`/`V`..`Z`) -- harmless for algod-rust's own
    /// self-consistent round-trip, but a real go-algorand node's strict
    /// msgpack decoder rejected it with `"Unknown field: a"` once these
    /// bytes reached it verbatim through an exported catchpoint file's
    /// online-accounts chunk (`catchpoint::writer::read_online_accounts`
    /// splices `onlineaccounts.data` through unmodified). Pin the exact
    /// byte shape go expects: only uppercase `A`-`F`/`V`-`Z` keys, never
    /// any of `BaseAccountData`'s lowercase `a`-`q` keys.
    #[test]
    fn onlineaccounts_row_uses_base_online_account_data_wire_shape_not_base_account_data() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([9u8; 32]);

        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(1));
        ledger.set_account(
            &addr,
            AccountData {
                micro_algos: 10_000_000,
                status: AccountStatus::Online,
                vote_id: Some([1u8; 32]),
                selection_id: Some([2u8; 32]),
                vote_first_valid: 1,
                vote_last_valid: 100_000,
                vote_key_dilution: 10_000,
                total_created_assets: 3, // a BaseAccountData-only field
                ..Default::default()
            },
        );
        ledger.commit_block().unwrap();

        let blob: Vec<u8> = ledger
            .conn
            .query_row_cached(
                "SELECT data FROM onlineaccounts WHERE address = ?1",
                params![addr.0.as_slice()],
                |row| row.get(0),
            )
            .unwrap();

        let val: rmpv::Value = rmpv::decode::read_value(&mut &blob[..]).unwrap();
        let rmpv::Value::Map(pairs) = val else {
            panic!("expected a msgpack map");
        };
        let keys: Vec<&str> = pairs.iter().map(|(k, _)| k.as_str().unwrap()).collect();

        // Every key must be one of BaseOnlineAccountData's own tags.
        for key in &keys {
            assert!(
                matches!(
                    *key,
                    "A" | "B" | "C" | "D" | "E" | "F" | "V" | "W" | "X" | "Y" | "Z"
                ),
                "onlineaccounts.data key {key:?} is not a BaseOnlineAccountData codec tag \
                 (found bytes from the wrong Go struct -- BaseAccountData's 'a'..'q'/'z' tags \
                 must never appear here)"
            );
        }
        // A real go-algorand strict decoder rejects exactly this: a
        // lowercase `a` tag (BaseAccountData's `Status`) is `Unknown
        // field: a` against BaseOnlineAccountData's schema.
        assert!(
            !keys.contains(&"a"),
            "must not carry BaseAccountData's lowercase tags"
        );

        // And the fix must still round-trip correctly through algod-rust's
        // own read path.
        let recorded = ledger
            .get_online_account_at_round(&addr, 1)
            .unwrap()
            .expect("row must exist");
        assert_eq!(recorded.micro_algos, 10_000_000);
        assert_eq!(recorded.vote_last_valid, 100_000);
        assert_eq!(recorded.status, AccountStatus::Online);
    }

    /// Companion to `commit_block_skips_unchanged_online_account_snapshot`:
    /// a change to a field `BaseOnlineAccountData` doesn't carry at all
    /// (e.g. `total_created_assets`, an asset-opt-in-style field) must
    /// still skip writing a new `onlineaccounts` row, matching go's
    /// "create an update only if the online-relevant data changed" branch.
    /// Comparing whole `AccountData` structs (rather than just the
    /// `BaseOnlineAccountData`-equivalent subset) would wrongly treat this
    /// as a change and write a redundant row every round.
    #[test]
    fn commit_block_skips_online_snapshot_when_only_unrelated_field_changes() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([9u8; 32]);
        let online = AccountData {
            micro_algos: 10_000_000,
            status: AccountStatus::Online,
            vote_id: Some([1u8; 32]),
            selection_id: Some([2u8; 32]),
            vote_first_valid: 1,
            vote_last_valid: 100_000,
            vote_key_dilution: 10_000,
            ..Default::default()
        };

        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(1));
        ledger.set_account(&addr, online.clone());
        ledger.commit_block().unwrap();

        // Round 2: same online-relevant data, but a resource-only field
        // (not part of BaseOnlineAccountData at all) changed.
        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(2));
        ledger.set_account(
            &addr,
            AccountData {
                total_created_assets: 1,
                ..online
            },
        );
        ledger.commit_block().unwrap();

        let rows: i64 = ledger
            .conn
            .query_row_cached(
                "SELECT COUNT(*) FROM onlineaccounts WHERE address = ?1",
                params![addr.0.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            rows, 1,
            "an unrelated (non-BaseOnlineAccountData) field change must not append a new \
             onlineaccounts row"
        );
    }

    /// Issue #960: when a previously-online account goes offline, the
    /// history must record the transition (a zero marker row) rather than
    /// silently leaving the last online snapshot as the queryable answer
    /// for later rounds -- matching go's "delete by inserting a zero
    /// entry" (`onlineAccountsNewRoundImpl`).
    #[test]
    fn commit_block_records_online_to_offline_transition() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([9u8; 32]);

        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(1));
        ledger.set_account(
            &addr,
            AccountData {
                micro_algos: 10_000_000,
                status: AccountStatus::Online,
                vote_id: Some([1u8; 32]),
                selection_id: Some([2u8; 32]),
                vote_first_valid: 1,
                vote_last_valid: 100_000,
                vote_key_dilution: 10_000,
                ..Default::default()
            },
        );
        ledger.commit_block().unwrap();

        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(2));
        ledger.set_account(
            &addr,
            AccountData {
                micro_algos: 10_000_000,
                status: AccountStatus::Offline,
                ..Default::default()
            },
        );
        ledger.commit_block().unwrap();

        let at_round_1 = ledger
            .get_online_account_at_round(&addr, 1)
            .unwrap()
            .expect("round 1's online snapshot must still be recorded");
        assert_eq!(at_round_1.status, AccountStatus::Online);

        let at_round_2 = ledger
            .get_online_account_at_round(&addr, 2)
            .unwrap()
            .expect("the offline transition itself must be a recorded history row");
        assert_eq!(
            at_round_2.status,
            AccountStatus::Offline,
            "round 2 must resolve to the offline marker, not the stale round-1 online snapshot"
        );
    }

    /// Issue #960: `onlineaccounts` history rows older than the
    /// `MaxBalLookback` retention window are pruned by normal block commit
    /// down to at most one surviving row per address, mirroring
    /// go-algorand's `onlineAccountsDelete`
    /// (`ledger/store/trackerdb/sqlitedriver/accountsV2.go`) -- this is the
    /// per-account analog of issue #519's aggregate
    /// `onlineroundparamstail` pruning, and the scenario
    /// `TestOnlineAccountsExceedOfflineRows` pins upstream. Unlike the
    /// aggregate table, go's per-account pruning deliberately *keeps* the
    /// single most recent pre-window row when it is an online snapshot
    /// (rather than deleting it outright): a lookback query for a round
    /// between that kept row and the next in-window row must still resolve
    /// to "was online", not silently miss.
    #[test]
    fn commit_block_prunes_online_account_history_beyond_lookback_window() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.set_protocol(algo_types::consensus::CONSENSUS_V41.to_string());
        let addr = Address([9u8; 32]);
        let addr2 = Address([10u8; 32]);

        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(1));
        ledger.set_account(
            &addr,
            AccountData {
                micro_algos: 10_000_000,
                status: AccountStatus::Online,
                vote_id: Some([1u8; 32]),
                selection_id: Some([2u8; 32]),
                vote_first_valid: 1,
                vote_last_valid: 100_000,
                vote_key_dilution: 10_000,
                ..Default::default()
            },
        );
        // A second address that goes offline at round 1 -- its offline
        // marker must be dropped entirely once it ages out (no online
        // state worth remembering), unlike `addr`'s online snapshot.
        ledger.set_account(
            &addr2,
            AccountData {
                micro_algos: 5_000_000,
                status: AccountStatus::Online,
                vote_id: Some([3u8; 32]),
                selection_id: Some([4u8; 32]),
                vote_first_valid: 1,
                vote_last_valid: 100_000,
                vote_key_dilution: 10_000,
                ..Default::default()
            },
        );
        ledger.commit_block().unwrap();

        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(2));
        ledger.set_account(
            &addr2,
            AccountData {
                micro_algos: 5_000_000,
                status: AccountStatus::Offline,
                ..Default::default()
            },
        );
        ledger.commit_block().unwrap();
        assert!(ledger
            .get_online_account_at_round(&addr, 1)
            .unwrap()
            .is_some());

        // Jump far enough ahead that rounds 1/2 fall outside the 320-round
        // MaxBalLookback retention window -- touch `addr` again so there is
        // an in-window row too, and to drive `commit_block`'s prune step.
        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(500));
        ledger.set_account(
            &addr,
            AccountData {
                micro_algos: 20_000_000,
                status: AccountStatus::Online,
                vote_id: Some([1u8; 32]),
                selection_id: Some([2u8; 32]),
                vote_first_valid: 1,
                vote_last_valid: 100_000,
                vote_key_dilution: 10_000,
                ..Default::default()
            },
        );
        ledger.commit_block().unwrap();

        let rows_addr: i64 = ledger
            .conn
            .query_row_cached(
                "SELECT COUNT(*) FROM onlineaccounts WHERE address = ?1",
                params![addr.0.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            rows_addr, 2,
            "round 1's online snapshot must be kept (not pruned) as the last-known state \
             before the retention window, alongside the in-window round-500 row"
        );
        assert_eq!(
            ledger
                .get_online_account_at_round(&addr, 1)
                .unwrap()
                .map(|a| a.micro_algos),
            Some(10_000_000),
            "round 1's kept snapshot must still answer a query for round 1 itself"
        );
        assert_eq!(
            ledger
                .get_online_account_at_round(&addr, 499)
                .unwrap()
                .map(|a| a.micro_algos),
            Some(10_000_000),
            "a lookback query between the kept old row and the new in-window row must \
             still resolve to the last known online state, not miss"
        );
        assert_eq!(
            ledger
                .get_online_account_at_round(&addr, 500)
                .unwrap()
                .map(|a| a.micro_algos),
            Some(20_000_000),
            "the just-committed round's snapshot must remain"
        );

        let rows_addr2: i64 = ledger
            .conn
            .query_row_cached(
                "SELECT COUNT(*) FROM onlineaccounts WHERE address = ?1",
                params![addr2.0.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            rows_addr2, 0,
            "an offline marker aging out of the retention window carries no information \
             a lookback query still needs, so it must be dropped entirely"
        );
    }

    /// go's `TestOnlineAccountsSuspended` (`ledger/acctdeltas_test.go`): once
    /// an account has transitioned online -> offline (recorded as a
    /// zero-voting-data marker row), a *further* offline-to-offline update
    /// must not write a new `onlineaccounts` row -- even when the incoming
    /// `AccountData` carries stale non-zero `vote_first_valid`/
    /// `vote_last_valid` fields left over from before it went offline (go's
    /// test constructs exactly this "suspended" shape: `Status: Offline` but
    /// `VotingData` still populated) and the balance changed. Only the
    /// account's *previous stored row* voting-emptiness should gate the
    /// skip, matching go's `IsVotingEmpty()`-on-the-cached-entry check, not
    /// whatever the new delta's own voting fields happen to say.
    #[test]
    fn record_online_account_history_skips_redundant_offline_to_offline_update() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([0x55; 32]);

        // Round 1: goes online with real voting data.
        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(1));
        ledger.set_account(
            &addr,
            AccountData {
                micro_algos: 100_000_000,
                status: AccountStatus::Online,
                vote_id: Some([1u8; 32]),
                selection_id: Some([2u8; 32]),
                vote_first_valid: 1,
                vote_last_valid: 5,
                vote_key_dilution: 10_000,
                ..Default::default()
            },
        );
        ledger.commit_block().unwrap();

        // Round 2: goes offline -- must record the transition (zero marker).
        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(2));
        ledger.set_account(
            &addr,
            AccountData {
                micro_algos: 100_000_000,
                status: AccountStatus::Offline,
                ..Default::default()
            },
        );
        ledger.commit_block().unwrap();

        let rows_after_round2: i64 = ledger
            .conn
            .query_row_cached(
                "SELECT COUNT(*) FROM onlineaccounts WHERE address = ?1",
                params![addr.0.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            rows_after_round2, 2,
            "the online row (round 1) plus the offline transition marker (round 2)"
        );

        // Round 3: "transfer to suspended account" -- still offline, balance
        // changed, but (mirroring go's exact fixture) the incoming AccountData
        // still carries the old non-zero VoteFirstValid/VoteLastValid. Since
        // the account was ALREADY recorded offline, this must be a no-op.
        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(3));
        ledger.set_account(
            &addr,
            AccountData {
                micro_algos: 100_000_000 - 1,
                status: AccountStatus::Offline,
                vote_first_valid: 1,
                vote_last_valid: 5,
                ..Default::default()
            },
        );
        ledger.commit_block().unwrap();

        let rows_after_round3: i64 = ledger
            .conn
            .query_row_cached(
                "SELECT COUNT(*) FROM onlineaccounts WHERE address = ?1",
                params![addr.0.as_slice()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            rows_after_round3, 2,
            "a repeated offline update must not write a new onlineaccounts row, \
             even with stale non-zero voting fields on the incoming delta"
        );
    }

    /// go's `TestOnlineAccountsDeletion` ("delete" subtest,
    /// `ledger/acctdeltas_test.go`): drives `prune_online_account_history_before`
    /// directly (go's `OnlineAccountsDelete`) round-by-round over the exact
    /// same fixture -- addrA with rows at updround 1 (online), 3 (offline,
    /// empty voting data), 6 (online); addrB with rows at updround 3, 7
    /// (both online) -- and pins go's exact per-stage total-row-count and
    /// per-address history-length assertions at every `forget_before` value
    /// from 1 through 9. This is materially stronger than the existing
    /// `commit_block_prunes_online_account_history_beyond_lookback_window`
    /// test above: that one only checks two snapshots (before/after a single
    /// big jump past the lookback window), while go's test -- and this one --
    /// verifies the deletion is correct at *every* intermediate round,
    /// including the exact history lengths go asserts (3/2 rows, then 1/2,
    /// then 1/1) rather than just "some pruning happened".
    #[test]
    fn online_accounts_delete_matches_go_per_round_history_length_progression() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let addr_a = Address([0xAA; 32]);
        let addr_b = Address([0xBB; 32]);

        let online = |vote_byte: u8| AccountData {
            micro_algos: 100_000_000,
            status: AccountStatus::Online,
            vote_id: Some([vote_byte; 32]),
            selection_id: Some([vote_byte; 32]),
            vote_first_valid: 1,
            vote_last_valid: 100_000,
            vote_key_dilution: 10_000,
            ..Default::default()
        };
        let offline = AccountData {
            micro_algos: 100_000_000,
            status: AccountStatus::Offline,
            ..Default::default()
        };

        // addrA: online @1, offline (empty voting) @3, online @6.
        ledger
            .insert_online_account_row(&addr_a, 1, &online(1))
            .unwrap();
        ledger
            .insert_online_account_row(&addr_a, 3, &offline)
            .unwrap();
        ledger
            .insert_online_account_row(&addr_a, 6, &online(2))
            .unwrap();
        // addrB: online @3, online @7.
        ledger
            .insert_online_account_row(&addr_b, 3, &online(3))
            .unwrap();
        ledger
            .insert_online_account_row(&addr_b, 7, &online(4))
            .unwrap();

        let total_count = |ledger: &SqliteLedger| -> i64 {
            ledger
                .conn
                .query_row_cached("SELECT COUNT(*) FROM onlineaccounts", [], |row| row.get(0))
                .unwrap()
        };
        let history_len = |ledger: &SqliteLedger, addr: &Address| -> i64 {
            ledger
                .conn
                .query_row_cached(
                    "SELECT COUNT(*) FROM onlineaccounts WHERE address = ?1",
                    params![addr.0.as_slice()],
                    |row| row.get(0),
                )
                .unwrap()
        };

        for forget_before in [1u64, 2, 3] {
            ledger
                .prune_online_account_history_before(forget_before)
                .unwrap();
            assert_eq!(total_count(&ledger), 5, "forget_before={forget_before}");
            assert_eq!(
                history_len(&ledger, &addr_a),
                3,
                "forget_before={forget_before}"
            );
            assert_eq!(
                history_len(&ledger, &addr_b),
                2,
                "forget_before={forget_before}"
            );
        }

        for forget_before in [4u64, 5, 6, 7] {
            ledger
                .prune_online_account_history_before(forget_before)
                .unwrap();
            assert_eq!(total_count(&ledger), 3, "forget_before={forget_before}");
            assert_eq!(
                history_len(&ledger, &addr_a),
                1,
                "forget_before={forget_before}"
            );
            assert_eq!(
                history_len(&ledger, &addr_b),
                2,
                "forget_before={forget_before}"
            );
        }

        for forget_before in [8u64, 9] {
            ledger
                .prune_online_account_history_before(forget_before)
                .unwrap();
            assert_eq!(total_count(&ledger), 2, "forget_before={forget_before}");
            assert_eq!(
                history_len(&ledger, &addr_a),
                1,
                "forget_before={forget_before}"
            );
            assert_eq!(
                history_len(&ledger, &addr_b),
                1,
                "forget_before={forget_before}"
            );
        }
    }

    #[test]
    fn test_begin_commit_block() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();

        ledger.set_current_round(Round(1));
        ledger.begin_block().unwrap();

        let addr = Address([7u8; 32]);
        ledger.set_account(
            &addr,
            AccountData {
                micro_algos: 100,
                ..Default::default()
            },
        );

        ledger.commit_block().unwrap();

        // Chain state should be flushed.
        let round = ledger.last_committed_round().unwrap();
        assert_eq!(round, Some(1));
    }

    #[test]
    fn commit_block_propagates_a_write_failure_instead_of_swallowing_it() {
        // Analogous to go's `TestTrackers_CommitRoundIOError`: a failure
        // while writing out a round's commit must surface as a real
        // `Err` to the caller, not be silently swallowed (which would
        // let the caller believe the round committed when nothing was
        // actually persisted, wedging the ledger's round-tracking out of
        // sync with the on-disk DB). This crate commits synchronously
        // (`commit_block` returns `Result`, unlike go's background
        // `commitSyncer` goroutine that must instead `Fatal`-log), so
        // the equivalent, in-scope assertion is that the error
        // propagates rather than commit_block reporting success.
        //
        // `PRAGMA query_only` stands in for a genuine disk I/O fault
        // (this crate has no fault-injection VFS, and the task's own
        // guidance allows a reasonable substitute here) -- it makes
        // every subsequent write on the connection fail exactly the way
        // an unwritable/corrupt database file would.
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.set_current_round(Round(1));
        ledger.begin_block().unwrap();
        ledger.set_account(
            &Address([9u8; 32]),
            AccountData {
                micro_algos: 100,
                ..Default::default()
            },
        );

        ledger
            .conn
            .execute_batch("PRAGMA query_only = ON;")
            .unwrap();

        let err = ledger.commit_block().unwrap_err();
        assert!(
            format!("{err}").contains("acctrounds flush error"),
            "expected the write failure to propagate from flush_chain_state, got: {err}"
        );

        // The round must not have been recorded as committed -- the
        // caller-visible state must match the real (failed) outcome.
        ledger
            .conn
            .execute_batch("PRAGMA query_only = OFF;")
            .unwrap();
        assert_eq!(
            ledger.last_committed_round().unwrap(),
            None,
            "a failed commit must not silently advance the committed round"
        );
    }

    #[test]
    fn commit_block_failure_does_not_wedge_the_next_begin_block() {
        // Regression test for issue #1081: go-algorand's catchpoint tracker
        // retries DB writes on SQLite-busy/lock contention rather than
        // failing outright, and #6190 fixed a real bug in that retry path --
        // a failed commitRound attempt left the in-memory balancesTrie cache
        // out of sync with the (rolled-back) DB, corrupting the trie on the
        // very next retry (`clearCommitRoundRetry`/`handleCommitError` reset
        // it). algod-rust has the same class of bug, just surfacing
        // differently because commits are synchronous here: before this fix,
        // `commit_block()` left the SQL transaction dangling open (and
        // `self.trie` stale) whenever it failed partway through, since
        // nothing issued a ROLLBACK. The next `begin_block()` call -- exactly
        // what a caller retrying after a transient DB-busy failure would do
        // under sustained fast-round production -- then failed with "cannot
        // start a transaction within a transaction", permanently wedging the
        // ledger (some callers, e.g. `AgreementLedgerBridge::try_commit_block`,
        // even silently fell back to writing outside any transaction at all
        // rather than surfacing the wedge).
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.set_current_round(Round(1));
        ledger.begin_block().unwrap();
        ledger.set_account(
            &Address([9u8; 32]),
            AccountData {
                micro_algos: 100,
                ..Default::default()
            },
        );

        // `PRAGMA query_only` stands in for a transient DB-busy/lock failure
        // partway through commit (this crate has no fault-injection VFS; see
        // `commit_block_propagates_a_write_failure_instead_of_swallowing_it`
        // above for the same substitute).
        ledger
            .conn
            .execute_batch("PRAGMA query_only = ON;")
            .unwrap();
        ledger
            .commit_block()
            .expect_err("the forced failure must surface as an error");
        ledger
            .conn
            .execute_batch("PRAGMA query_only = OFF;")
            .unwrap();

        // The failed commit must not leave a dangling open transaction: a
        // retry (or the next round entirely) must be able to start cleanly.
        ledger.begin_block().expect(
            "begin_block after a failed commit_block must not be wedged by a dangling \
             open transaction left over from the failed attempt",
        );
        ledger.set_account(
            &Address([9u8; 32]),
            AccountData {
                micro_algos: 200,
                ..Default::default()
            },
        );
        ledger
            .commit_block()
            .expect("the retried commit must succeed once the transient failure clears");
        assert_eq!(
            ledger.last_committed_round().unwrap(),
            Some(1),
            "the retried commit must be durably recorded"
        );
        assert_eq!(
            ledger
                .get_account(&Address([9u8; 32]))
                .expect("account must exist after the retried commit")
                .micro_algos,
            200,
            "the retried round's state must be the one actually persisted"
        );
    }

    #[test]
    fn empty_block_db_reports_no_blocks_without_erroring() {
        // Analogous to go's `TestBlockDBEmpty`: a freshly initialized,
        // never-written block DB must behave predictably empty -- every
        // lookup returns `Ok(None)`/`Ok(0)`, never an `Err` (there is
        // nothing pathological about "no blocks yet") and never a panic.
        let ledger = SqliteLedger::open_in_memory().unwrap();

        assert_eq!(ledger.get_block_header(0).unwrap(), None);
        assert_eq!(ledger.get_block_header(100).unwrap(), None);
        assert_eq!(ledger.get_block_cert(0).unwrap(), None);
        assert_eq!(ledger.max_block_round_in_blockdb().unwrap(), None);
    }

    #[test]
    fn test_savepoint_rollback() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.begin_block().unwrap();

        let addr = Address([8u8; 32]);
        ledger.set_account(
            &addr,
            AccountData {
                micro_algos: 1000,
                ..Default::default()
            },
        );

        let sp = ledger.snapshot(&[addr]);

        // Mutate
        ledger.set_account(
            &addr,
            AccountData {
                micro_algos: 500,
                ..Default::default()
            },
        );
        assert_eq!(ledger.get_account(&addr).unwrap().micro_algos, 500);

        // Rollback
        ledger.restore_snapshot(sp);
        assert_eq!(ledger.get_account(&addr).unwrap().micro_algos, 1000);

        ledger.commit_block().unwrap();
    }

    #[test]
    fn restore_snapshot_reverts_pending_totals_delta_and_online_touched() {
        // Issue #1521: `set_account`/`remove_account` fold their contribution
        // into `pending_totals_delta` (and record the address in
        // `pending_online_touched`) eagerly on every call, not once per block
        // from a final merged delta the way go-algorand's
        // `roundCowState.CalculateTotals` (`ledger/eval/cow.go`) does. A
        // per-transaction rollback via `snapshot`/`restore_snapshot` (the
        // SQLite SAVEPOINT mechanism used when a transaction partially
        // applies -- e.g. touches an account -- then fails a later check)
        // must also revert those two in-memory fields, or the rolled-back
        // write's speculative contribution permanently double-counts into
        // the `accounttotals` table even though `accountbase` was correctly
        // reverted by the SQL rollback.
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.begin_block().unwrap();

        let online_addr = Address([42u8; 32]);
        ledger.set_account(
            &online_addr,
            AccountData {
                micro_algos: 10_000_000,
                status: AccountStatus::Online,
                ..Default::default()
            },
        );

        let totals_before = ledger.pending_totals_delta;
        let touched_before = ledger.pending_online_touched.clone();
        assert!(
            !totals_before.is_zero(),
            "sanity: setting an online account must have folded into pending_totals_delta"
        );
        assert!(
            touched_before.contains(&online_addr),
            "sanity: setting the account must have recorded it as touched"
        );

        // Snapshot, then simulate a transaction that partially applies (bumps
        // the online account's balance further) and then fails a later check
        // -- rolled back via restore_snapshot, exactly like
        // `apply_transaction_inner`'s real failure path.
        let sp = ledger.snapshot(&[online_addr]);
        ledger.set_account(
            &online_addr,
            AccountData {
                micro_algos: 999_000_000,
                status: AccountStatus::Online,
                ..Default::default()
            },
        );
        assert_ne!(
            ledger.pending_totals_delta, totals_before,
            "sanity: the speculative write must have changed pending_totals_delta"
        );
        ledger.restore_snapshot(sp);

        assert_eq!(
            ledger.get_account(&online_addr).unwrap().micro_algos,
            10_000_000,
            "restore_snapshot must revert the SQL-backed account row"
        );
        assert_eq!(
            ledger.pending_totals_delta, totals_before,
            "restore_snapshot must also revert pending_totals_delta to its \
             pre-snapshot value -- otherwise the rolled-back write's \
             speculative balance change permanently double-counts into \
             accounttotals"
        );
        assert_eq!(
            ledger.pending_online_touched, touched_before,
            "restore_snapshot must also revert pending_online_touched"
        );

        ledger.commit_block().unwrap();
    }

    #[test]
    fn simulate_snapshot_does_not_leak_open_txn() {
        // BT-298 regression: the simulate path takes a `snapshot` directly on
        // the ledger (with NO enclosing `begin_block`), evaluates, then
        // `restore_snapshot`s. A top-level SAVEPOINT opens an implicit SQLite
        // transaction; `ROLLBACK TO SAVEPOINT` alone leaves it open, so the
        // NEXT write (`begin_block` → `BEGIN IMMEDIATE`) failed with "cannot
        // start a transaction within a transaction". `restore_snapshot` must
        // also RELEASE the savepoint so the implicit transaction closes.
        let mut ledger = SqliteLedger::open_in_memory().unwrap();

        let addr = Address([3u8; 32]);
        ledger.set_account(
            &addr,
            AccountData {
                micro_algos: 2000,
                ..Default::default()
            },
        );

        // Simulate-style snapshot/restore with no surrounding block txn.
        let sp = ledger.snapshot(&[addr]);
        ledger.set_account(
            &addr,
            AccountData {
                micro_algos: 1,
                ..Default::default()
            },
        );
        ledger.restore_snapshot(sp);

        // State was rolled back...
        assert_eq!(ledger.get_account(&addr).unwrap().micro_algos, 2000);

        // ...and no open transaction lingers, so a subsequent write (the
        // "submit") succeeds rather than erroring with a nested-transaction.
        ledger
            .begin_block()
            .expect("begin_block after simulate must succeed (no lingering txn)");
        ledger.commit_block().unwrap();
    }

    #[test]
    fn test_lease_in_memory() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let sender = Address([9u8; 32]);
        let lease = [0xAA; 32];

        assert!(ledger.check_lease(&sender, &lease, 100).is_ok());
        ledger.record_lease(&sender, &lease, 200);
        assert!(ledger.check_lease(&sender, &lease, 100).is_err());
        ledger.purge_expired_leases(201);
        assert!(ledger.check_lease(&sender, &lease, 100).is_ok());
    }

    #[test]
    fn rollback_block_restores_lease_table() {
        // A lease recorded during a block that is then rolled back must not
        // persist — the SQLite ROLLBACK does not cover the in-memory lease
        // table, so begin_block snapshots it and rollback_block restores it.
        // Otherwise a partially-applied-then-failed block would wedge future
        // transactions that reuse the lease (Codex PR #410).
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let sender = Address([7u8; 32]);
        let lease = [0xAB; 32];

        ledger.begin_block().unwrap();
        ledger.record_lease(&sender, &lease, 1000);
        // Within the block the lease is active (a reuse would be rejected).
        assert!(ledger.check_lease(&sender, &lease, 100).is_err());
        ledger.rollback_block().unwrap();

        // After rollback the lease is gone — reusable.
        assert!(
            ledger.check_lease(&sender, &lease, 100).is_ok(),
            "rolled-back lease must not persist",
        );
    }

    #[test]
    fn scratch_state_round_trip_restores_leases_and_pre_mutations() {
        use crate::store_trait::LedgerStore;
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let s = Address([5u8; 32]);
        ledger.record_lease(&s, &[1; 32], 100); // purged by the scratch pass
        ledger.record_lease(&s, &[2; 32], 300); // overwritten by the scratch pass
        let before = ledger.lease_table().clone();

        let saved = ledger.save_scratch_state().expect("supported");
        ledger.record_lease(&s, &[3; 32], 500);
        ledger.record_lease(&s, &[2; 32], 900);
        ledger.purge_expired_leases(150);
        ledger.restore_scratch_state(saved);

        assert_eq!(*ledger.lease_table(), before);
        assert!(
            ledger.lease_table().undo_len().is_none(),
            "journal must be closed after restore"
        );
    }

    #[test]
    fn unclosed_scratch_journal_is_bounded_by_commit_block() {
        // A panic between save and restore leaves the journal open; the next
        // block boundary must close it so it cannot grow forever.
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let s = Address([6u8; 32]);
        ledger.begin_block().unwrap();
        let _leaked = ledger.save_scratch_state().expect("supported");
        ledger.record_lease(&s, &[1; 32], 100);
        assert_eq!(ledger.lease_table().undo_len(), Some(1));
        ledger.commit_block().unwrap();
        assert!(ledger.lease_table().undo_len().is_none());
        assert!(ledger.check_lease(&s, &[1; 32], 1).is_err(), "lease kept");
    }

    #[test]
    fn begin_block_discards_a_stale_journal() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let _leaked = ledger.save_scratch_state().expect("supported");
        ledger.begin_block().unwrap();
        assert!(ledger.lease_table().undo_len().is_none());
        ledger.rollback_block().unwrap();
    }

    #[test]
    fn save_scratch_state_refuses_while_a_journal_is_open() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let _first = ledger.save_scratch_state().expect("supported");
        ledger.record_lease(&Address([1u8; 32]), &[1; 32], 100);
        // Nested save must neither drop the outer journal nor succeed.
        assert!(ledger.save_scratch_state().is_none());
        assert_eq!(ledger.lease_table().undo_len(), Some(1));
    }

    #[test]
    fn tracker_fingerprint_sees_same_size_row_replacement() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.put_txtail(5, b"aaaa").unwrap();
        let before = ledger.tracker_rows_fingerprint();
        assert!(before.is_some());
        ledger.put_txtail(5, b"bbbb").unwrap();
        assert_ne!(before, ledger.tracker_rows_fingerprint());
    }

    #[test]
    fn tracker_fingerprint_is_none_when_a_table_cannot_be_read() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.conn.execute_batch("DROP TABLE txtail").unwrap();
        assert!(ledger.tracker_rows_fingerprint().is_none());
        assert!(ledger.scratch_invariant_fingerprint().is_some());
    }

    #[test]
    fn restore_scratch_state_with_wrong_type_still_closes_the_journal() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let s = Address([4u8; 32]);
        let _ours = ledger.save_scratch_state().expect("supported");
        ledger.record_lease(&s, &[9; 32], 100);
        // Debug builds also debug_assert on the foreign state; either way the
        // journal must be closed and the scratch lease reverted.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            ledger.restore_scratch_state(Box::new("not a usize"));
        }));
        assert!(ledger.lease_table().undo_len().is_none());
        assert!(ledger.check_lease(&s, &[9; 32], 1).is_ok());
    }

    #[test]
    fn rollback_block_with_a_leaked_scratch_journal_restores_the_snapshot() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let s = Address([3u8; 32]);
        ledger.record_lease(&s, &[1; 32], 100);
        ledger.begin_block().unwrap();
        let before = ledger.lease_table().clone();
        let _leaked = ledger.save_scratch_state().expect("supported");
        ledger.record_lease(&s, &[2; 32], 200);
        ledger.rollback_block().unwrap();
        assert_eq!(*ledger.lease_table(), before);
        assert!(ledger.lease_table().undo_len().is_none());
    }

    #[test]
    fn commit_block_keeps_lease_table() {
        // Committed lease changes stand (the snapshot is discarded, not restored).
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let sender = Address([8u8; 32]);
        let lease = [0xCD; 32];

        ledger.begin_block().unwrap();
        ledger.record_lease(&sender, &lease, 1000);
        ledger.commit_block().unwrap();

        assert!(
            ledger.check_lease(&sender, &lease, 100).is_err(),
            "committed lease must persist",
        );
    }

    #[test]
    fn test_msgpack_account_omitempty() {
        // Default account should produce a small msgpack map (empty or near-empty).
        let acct = AccountData::default();
        let encoded = encode_account_data(&acct);
        let decoded = decode_account_data(&encoded).unwrap();
        assert_eq!(decoded, acct);
    }

    #[test]
    fn test_msgpack_account_full() {
        let acct = AccountData {
            micro_algos: 10_000_000,
            rewards_base: 500,
            rewarded_micro_algos: 1000,
            status: AccountStatus::Online,
            vote_id: Some([0xAA; 32]),
            selection_id: Some([0xBB; 32]),
            state_proof_id: Some([0xCC; 64]),
            vote_first_valid: 100,
            vote_last_valid: 200,
            vote_key_dilution: 10,
            auth_addr: Some(Address([0xDD; 32])),
            total_assets_opted_in: 5,
            total_created_assets: 2,
            total_apps_opted_in: 3,
            total_created_apps: 1,
            total_extra_app_pages: 2,
            total_app_schema: StateSchema {
                num_uint: 4,
                num_byte_slice: 2,
            },
            incentive_eligible: true,
            last_proposed: 10,
            last_heartbeat: 15,
            total_box_bytes: 100,
            total_boxes: 5,
            update_round: 42,
            asset_params: BTreeMap::new(),
            assets: BTreeMap::new(),
            app_local_states: BTreeMap::new(),
            app_params: BTreeMap::new(),
        };
        let encoded = encode_account_data(&acct);
        let decoded = decode_account_data(&encoded).unwrap();
        assert_eq!(decoded, acct);
    }

    #[test]
    fn test_min_balance_with_state_sqlite() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([10u8; 32]);

        let local_schema = StateSchema {
            num_uint: 2,
            num_byte_slice: 1,
        };

        // `total_app_schema` is the single source of truth for schema cost
        // (go-algorand's `AccountData.TotalAppSchema` / issue #989) -- it
        // must reflect the opted-in app's local schema exactly as the real
        // opt-in path maintains it.
        let account = AccountData {
            total_apps_opted_in: 1,
            total_app_schema: local_schema.clone(),
            ..Default::default()
        };
        ledger.set_account(&addr, account.clone());

        ledger.set_app_local_state(
            &addr,
            100,
            AppLocalState {
                schema: local_schema,
                key_value: BTreeMap::new(),
            },
        );

        let mb = ledger.min_balance_with_state(&addr, &account);
        // Flat: 100_000 (base) + 100_000 (1 opted-in app) = 200_000
        // Schema: 3 * 25_000 + 2 * 3_500 + 1 * 25_000 = 107_000
        assert_eq!(mb, 200_000 + 107_000);
    }

    #[test]
    fn test_app_params_and_local_state_same_address_merge() {
        // Scenario: address is both the creator of app 50 AND opts into app 50.
        // Both write to resources(addrid=same_rowid, aidx=50, ctype=2).
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([11u8; 32]);
        ledger.set_account(&addr, AccountData::default());

        let params = AppParams {
            creator: addr,
            approval_program: vec![0x06, 0x81, 0x01],
            clear_state_program: vec![0x06, 0x81, 0x01],
            global_state: BTreeMap::new(),
            local_state_schema: StateSchema {
                num_uint: 2,
                num_byte_slice: 0,
            },
            global_state_schema: StateSchema {
                num_uint: 4,
                num_byte_slice: 0,
            },
            extra_program_pages: 0,
            ..Default::default()
        };

        let local = AppLocalState {
            schema: StateSchema {
                num_uint: 2,
                num_byte_slice: 0,
            },
            key_value: BTreeMap::new(),
        };

        // Set app params first, then local state.
        ledger.set_app_params(50, params.clone());
        ledger.set_app_local_state(&addr, 50, local.clone());

        // Both should be retrievable.
        let loaded_params = ledger.get_app_params(50).unwrap();
        assert_eq!(loaded_params.approval_program, vec![0x06, 0x81, 0x01]);
        assert_eq!(loaded_params.global_state_schema.num_uint, 4);

        let loaded_local = ledger.get_app_local_state(&addr, 50).unwrap();
        assert_eq!(loaded_local.schema.num_uint, 2);

        // Verify has_* methods work.
        assert!(ledger.has_app_params(50));
        assert!(ledger.has_app_local_state(&addr, 50));

        // Remove local state — app params should survive.
        ledger.remove_app_local_state(&addr, 50);
        assert!(ledger.has_app_params(50));
        assert!(!ledger.has_app_local_state(&addr, 50));

        let loaded_params2 = ledger.get_app_params(50).unwrap();
        assert_eq!(loaded_params2.approval_program, vec![0x06, 0x81, 0x01]);
    }

    #[test]
    fn test_app_params_and_local_state_reverse_order() {
        // Same as above but set local state first, then app params.
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([12u8; 32]);
        ledger.set_account(&addr, AccountData::default());

        let local = AppLocalState {
            schema: StateSchema {
                num_uint: 3,
                num_byte_slice: 1,
            },
            key_value: BTreeMap::new(),
        };

        let params = AppParams {
            creator: addr,
            approval_program: vec![0x06, 0x20, 0x01],
            clear_state_program: vec![0x06],
            global_state: BTreeMap::new(),
            local_state_schema: StateSchema::default(),
            global_state_schema: StateSchema::default(),
            extra_program_pages: 0,
            ..Default::default()
        };

        // Local state first, then params.
        ledger.set_app_local_state(&addr, 60, local.clone());
        ledger.set_app_params(60, params.clone());

        assert!(ledger.has_app_params(60));
        assert!(ledger.has_app_local_state(&addr, 60));

        let loaded_params = ledger.get_app_params(60).unwrap();
        assert_eq!(loaded_params.approval_program, vec![0x06, 0x20, 0x01]);

        let loaded_local = ledger.get_app_local_state(&addr, 60).unwrap();
        assert_eq!(loaded_local.schema.num_uint, 3);

        // Remove app params — local state should survive.
        ledger.remove_app_params(60);
        assert!(!ledger.has_app_params(60));
        assert!(ledger.has_app_local_state(&addr, 60));

        let loaded_local2 = ledger.get_app_local_state(&addr, 60).unwrap();
        assert_eq!(loaded_local2.schema.num_uint, 3);
    }

    #[test]
    fn test_asset_params_and_holding_same_address_merge() {
        // Scenario: address is both the creator of asset 70 AND holds asset 70.
        // Both write to resources(addrid=same_rowid, aidx=70, ctype=1).
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([14u8; 32]);
        ledger.set_account(&addr, AccountData::default());

        let params = AssetParams {
            total: 1_000_000,
            decimals: 6,
            unit_name: b"TEST".to_vec(),
            asset_name: b"TestAsset".to_vec(),
            manager: Some(addr),
            ..Default::default()
        };

        let holding = AssetHolding {
            amount: 500_000,
            frozen: false,
        };

        // Set params first, then holding.
        ledger.set_asset_params(
            70,
            AssetParamsRecord {
                params: params.clone(),
                creator: addr,
            },
        );
        ledger.set_asset_holding(&addr, 70, holding.clone());

        // Both should be retrievable.
        let loaded_params = ledger.get_asset_params(70).unwrap();
        assert_eq!(loaded_params.params.total, 1_000_000);
        assert_eq!(loaded_params.params.decimals, 6);
        assert_eq!(loaded_params.params.unit_name, b"TEST");
        assert_eq!(loaded_params.params.asset_name, b"TestAsset");
        assert_eq!(loaded_params.params.manager, Some(addr));
        assert_eq!(loaded_params.creator, addr);

        let loaded_holding = ledger.get_asset_holding(&addr, 70).unwrap();
        assert_eq!(loaded_holding.amount, 500_000);
        assert!(!loaded_holding.frozen);

        // Verify has_* methods work.
        assert!(ledger.has_asset_params(70));
        assert!(ledger.has_asset_holding(&addr, 70));

        // Remove holding — asset params should survive.
        ledger.remove_asset_holding(&addr, 70);
        assert!(ledger.has_asset_params(70));
        assert!(!ledger.has_asset_holding(&addr, 70));

        let loaded_params2 = ledger.get_asset_params(70).unwrap();
        assert_eq!(loaded_params2.params.total, 1_000_000);
        assert_eq!(loaded_params2.params.unit_name, b"TEST");
    }

    #[test]
    fn test_asset_params_and_holding_reverse_order() {
        // Same as above but set holding first, then params.
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([15u8; 32]);
        ledger.set_account(&addr, AccountData::default());

        let holding = AssetHolding {
            amount: 999,
            frozen: true,
        };

        let params = AssetParams {
            total: 10_000,
            decimals: 2,
            unit_name: b"REV".to_vec(),
            asset_name: b"Reverse".to_vec(),
            ..Default::default()
        };

        // Holding first, then params.
        ledger.set_asset_holding(&addr, 80, holding.clone());
        ledger.set_asset_params(
            80,
            AssetParamsRecord {
                params: params.clone(),
                creator: addr,
            },
        );

        assert!(ledger.has_asset_params(80));
        assert!(ledger.has_asset_holding(&addr, 80));

        let loaded_params = ledger.get_asset_params(80).unwrap();
        assert_eq!(loaded_params.params.total, 10_000);
        assert_eq!(loaded_params.params.decimals, 2);
        assert_eq!(loaded_params.params.unit_name, b"REV");

        let loaded_holding = ledger.get_asset_holding(&addr, 80).unwrap();
        assert_eq!(loaded_holding.amount, 999);
        assert!(loaded_holding.frozen);

        // Remove params — holding should survive.
        ledger.remove_asset_params(80);
        assert!(!ledger.has_asset_params(80));
        assert!(ledger.has_asset_holding(&addr, 80));

        let loaded_holding2 = ledger.get_asset_holding(&addr, 80).unwrap();
        assert_eq!(loaded_holding2.amount, 999);
        assert!(loaded_holding2.frozen);
    }

    /// TestResourcesDataSetData (`ledger/store/trackerdb/data_test.go`): go's
    /// `ResourcesData.SetData`/`SetAssetData` matrix covers a `del`/`emp`/
    /// `act` deltaCode independently for both the params side and the
    /// holding/local-state side. `test_asset_params_and_holding_*` /
    /// `test_app_params_and_local_state_*` above already pin `act` (real
    /// values) merged both orders, and `del` (removed, the other side
    /// survives) both directions -- the one combination those tests don't
    /// separately isolate is `emp`: an explicitly-set, all-default-valued
    /// params/holding (still *present*, distinct from never having been set
    /// at all or having been removed). Matches go's `IsOwning()`/
    /// `IsHolding()` staying true for a present-but-zero-valued side.
    #[test]
    fn test_asset_params_empty_but_present_distinct_from_absent() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([16u8; 32]);
        ledger.set_account(&addr, AccountData::default());

        assert!(
            !ledger.has_asset_params(90),
            "never-set params must report absent"
        );

        // "emp": an explicitly-set, all-default AssetParams -- present, not absent.
        ledger.set_asset_params(
            90,
            AssetParamsRecord {
                params: AssetParams::default(),
                creator: addr,
            },
        );
        assert!(
            ledger.has_asset_params(90),
            "an explicitly-set zero-valued AssetParams must still report present"
        );
        assert_eq!(
            ledger.get_asset_params(90).unwrap().params,
            AssetParams::default()
        );

        // "del": removing it afterward must report absent again.
        ledger.remove_asset_params(90);
        assert!(
            !ledger.has_asset_params(90),
            "removed params must report absent, distinct from present-but-empty"
        );
    }

    #[test]
    fn test_asset_holding_empty_but_present_distinct_from_absent() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([17u8; 32]);
        ledger.set_account(&addr, AccountData::default());

        assert!(!ledger.has_asset_holding(&addr, 91));

        // "emp": an explicitly-set, all-default AssetHolding.
        ledger.set_asset_holding(&addr, 91, AssetHolding::default());
        assert!(
            ledger.has_asset_holding(&addr, 91),
            "an explicitly-set zero-valued AssetHolding must still report present"
        );
        assert_eq!(
            ledger.get_asset_holding(&addr, 91).unwrap(),
            AssetHolding::default()
        );

        ledger.remove_asset_holding(&addr, 91);
        assert!(!ledger.has_asset_holding(&addr, 91));
    }

    #[test]
    fn test_app_params_empty_but_present_distinct_from_absent() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([18u8; 32]);
        ledger.set_account(&addr, AccountData::default());

        assert!(!ledger.has_app_params(92));

        ledger.set_app_params(92, AppParams::default());
        assert!(
            ledger.has_app_params(92),
            "an explicitly-set zero-valued AppParams must still report present"
        );

        ledger.remove_app_params(92);
        assert!(!ledger.has_app_params(92));
    }

    #[test]
    fn test_app_local_state_empty_but_present_distinct_from_absent() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([19u8; 32]);
        ledger.set_account(&addr, AccountData::default());

        assert!(!ledger.has_app_local_state(&addr, 93));

        let empty_local = AppLocalState {
            schema: StateSchema::default(),
            key_value: BTreeMap::new(),
        };
        ledger.set_app_local_state(&addr, 93, empty_local);
        assert!(
            ledger.has_app_local_state(&addr, 93),
            "an explicitly-set zero-valued AppLocalState must still report present"
        );

        ledger.remove_app_local_state(&addr, 93);
        assert!(!ledger.has_app_local_state(&addr, 93));
    }

    #[test]
    fn test_rollback_block() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([13u8; 32]);

        ledger.begin_block().unwrap();
        ledger.set_account(
            &addr,
            AccountData {
                micro_algos: 999,
                ..Default::default()
            },
        );
        ledger.rollback_block().unwrap();

        // Account should not exist after rollback.
        assert!(ledger.get_account(&addr).is_none());
        assert!(!ledger.in_block);
    }

    #[test]
    fn test_trie_persist_and_load() {
        use crate::store_trait::LedgerStore;

        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.enable_trie();
        assert!(ledger.trie_enabled());

        // Add some accounts.
        let addr1 = Address([20u8; 32]);
        let addr2 = Address([21u8; 32]);
        ledger.set_account(
            &addr1,
            AccountData {
                micro_algos: 1_000_000,
                update_round: 1,
                ..Default::default()
            },
        );
        ledger.set_account(
            &addr2,
            AccountData {
                micro_algos: 2_000_000,
                update_round: 1,
                ..Default::default()
            },
        );

        // Finalize trie and get root hash.
        let root1 = ledger.finalize_trie_updates().unwrap();
        assert_ne!(root1, [0u8; 32]);

        // Persist trie via commit_block.
        ledger.begin_block().unwrap();
        ledger.commit_block().unwrap();

        // Load trie from DB.
        ledger.load_trie().unwrap();
        let trie = ledger.trie.as_mut().unwrap();
        let root2 = trie.root_hash().unwrap();
        assert_eq!(root1, root2);
    }

    #[test]
    fn test_trie_rebuild_from_db() {
        use crate::store_trait::LedgerStore;

        let mut ledger = SqliteLedger::open_in_memory().unwrap();

        // Add accounts without trie enabled first.
        let addr1 = Address([30u8; 32]);
        let addr2 = Address([31u8; 32]);
        ledger.set_account(
            &addr1,
            AccountData {
                micro_algos: 500_000,
                update_round: 5,
                ..Default::default()
            },
        );
        ledger.set_account(
            &addr2,
            AccountData {
                micro_algos: 750_000,
                update_round: 5,
                ..Default::default()
            },
        );

        // Now enable trie — should rebuild from DB since no persisted trie exists.
        ledger.enable_trie();
        assert!(ledger.trie_enabled());

        let trie = ledger.trie.as_mut().unwrap();
        let root = trie.root_hash().unwrap();
        // With 2 accounts in DB, trie should be non-empty.
        assert_ne!(root, [0u8; 32]);
        assert_eq!(trie.len(), 2);
    }

    /// Regression (TASK-257): enabling the per-group delta tracer must not
    /// change the committed trie. The scratch capture appends trie
    /// pre-mutations that the savepoint does not roll back; if they leaked they
    /// would be consumed by the authoritative commit's `finalize_trie_updates`
    /// and corrupt the root.
    #[test]
    fn group_tracer_does_not_leak_trie_pre_mutations() {
        use crate::store_trait::LedgerStore;
        use algo_types::{Block, SignedTransaction};

        let a = Address([1u8; 32]);
        let b = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);

        let make_block = || {
            let mut stx = SignedTransaction::default();
            stx.txn.txn_type = "pay".into();
            stx.txn.sender = a;
            stx.txn.receiver = b;
            stx.txn.amount = 100_000;
            stx.txn.fee = 1000;
            stx.txn.last_valid = Round(1000);
            crate::block_header::with_valid_payout_header(Block {
                round: Round(1),
                fee_sink,
                current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
                payset: vec![stx],
                ..Block::default()
            })
        };

        let committed_root = |tracer_on: bool| -> [u8; 32] {
            let mut l = crate::apply::pool_fixtures::funded_sqlite_ledger();
            l.set_account(
                &a,
                AccountData {
                    micro_algos: 5_000_000,
                    ..Default::default()
                },
            );
            l.set_account(&b, AccountData::default());
            l.set_account(&fee_sink, AccountData::default());
            // Build the trie from the seeded accounts, then apply the block.
            l.enable_trie();
            if tracer_on {
                l.enable_group_delta_tracer(8);
            }
            l.begin_block().unwrap();
            l.apply_block_caching_delta(&make_block()).unwrap();
            l.finalize_trie_updates();
            l.commit_block().unwrap();
            l.trie.as_mut().unwrap().root_hash().unwrap()
        };

        assert_eq!(
            committed_root(false),
            committed_root(true),
            "enabling the group tracer must not change the committed trie root"
        );
    }

    /// Build a v8 program that `box_put`s a fixed-size value into `name` and
    /// approves, for issue #570's historical-box-reconstruction tests.
    fn box_put_program(name: &str, value: &str) -> Vec<u8> {
        let source = format!(
            "#pragma version 8\nbyte \"{name}\"\nbyte \"{value}\"\nbox_put\nint 1\nreturn\n"
        );
        algo_avm::assembler::assemble_string(&source)
            .expect("box_put program must assemble")
            .program
    }

    /// Build a v8 program that `box_del`s `name` and approves.
    fn box_del_program(name: &str) -> Vec<u8> {
        let source = format!("#pragma version 8\nbyte \"{name}\"\nbox_del\npop\nint 1\nreturn\n");
        algo_avm::assembler::assemble_string(&source)
            .expect("box_del program must assemble")
            .program
    }

    /// Apply `stx` as round `round`'s sole payset entry in Execute mode
    /// (so any box opcodes really run), caching the resulting `StateDelta`
    /// into the ledger's `DeltaCache` the same way a real Execute-mode
    /// apply driver would (issue #570 -- `apply_block_caching_delta`
    /// itself stays Replay-mode-only; see `apply_block_with_delta_mode`'s
    /// doc comment for why).
    fn apply_execute_round(
        ledger: &mut SqliteLedger,
        round: u64,
        fee_sink: Address,
        stx: algo_types::SignedTransaction,
    ) {
        use algo_types::Block;
        let block = Block {
            round: Round(round),
            fee_sink,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![stx],
            ..Block::default()
        };
        ledger.begin_block().unwrap();
        let delta = crate::apply::apply_block_with_delta_mode(
            ledger,
            &block,
            crate::apply::ApplyMode::Execute,
        )
        .unwrap();
        ledger.cache_state_delta(round, delta);
        ledger.commit_block().unwrap();
    }

    /// TDD regression for issue #574: the *real* default sync path
    /// (`apply_block_caching_delta`, called unconditionally by
    /// `bin/algod-rust/src/commands/sync.rs`'s non-`--avm-execute` branch,
    /// which is the default) must still replicate box mutations from `appl`
    /// transactions.
    ///
    /// Before the fix, `apply_block_caching_delta` routed any block whose
    /// payset failed `block_state_delta_is_complete` (which excludes `Appl`
    /// among other types) to the bare `apply_block` helper -- always
    /// `ApplyMode::Replay`. Replay mode never runs the AVM, so it never
    /// reaches the box-mutation call sites in `avm_context.rs`; a normally
    /// synced node would silently never see this `box_put`, even though the
    /// app call was itself successful (go-algorand's own `EvalDelta` /
    /// `ApplyData` has no box-content field, so nothing in the block itself
    /// could have replayed the box write either -- see issue #574).
    #[test]
    fn apply_block_caching_delta_replicates_box_put_for_real_sync_path() {
        use algo_types::{AppParams, Block, BoxRef, SignedTransaction, StateSchema, Transaction};
        use serde_bytes::ByteBuf;

        let creator = Address([1u8; 32]);
        let sender = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let app_id = 950u64;

        let mut ledger = crate::apply::pool_fixtures::funded_sqlite_ledger();
        ledger.set_account(
            &creator,
            AccountData {
                micro_algos: 50_000_000,
                total_created_apps: 1,
                ..Default::default()
            },
        );
        ledger.set_account(
            &sender,
            AccountData {
                micro_algos: 50_000_000,
                ..Default::default()
            },
        );
        ledger.set_account(&fee_sink, AccountData::default());
        ledger.set_app_params(
            app_id,
            AppParams {
                creator,
                approval_program: box_put_program("mybox", "hello"),
                clear_state_program: vec![0x08, 0x81, 0x01], // v8, pushint 1
                global_state: BTreeMap::new(),
                local_state_schema: StateSchema {
                    num_uint: 0,
                    num_byte_slice: 0,
                },
                global_state_schema: StateSchema {
                    num_uint: 0,
                    num_byte_slice: 0,
                },
                extra_program_pages: 0,
                ..Default::default()
            },
        );

        let stx = SignedTransaction {
            txn: Transaction {
                txn_type: "appl".into(),
                sender,
                fee: 1_000,
                first_valid: Round(1),
                last_valid: Round(1000),
                application_id: app_id,
                on_completion: 0,
                boxes: Some(vec![BoxRef {
                    index: 0,
                    name: Some(ByteBuf::from(b"mybox".to_vec())),
                }]),
                ..Default::default()
            },
            ..Default::default()
        };

        let block = crate::block_header::with_valid_payout_header(Block {
            round: Round(1),
            fee_sink,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![stx],
            ..Block::default()
        });

        // This is exactly what `commands/sync.rs`'s default (non-
        // `--avm-execute`) branch calls per received block.
        ledger.begin_block().unwrap();
        ledger.apply_block_caching_delta(&block).unwrap();
        ledger.commit_block().unwrap();

        assert_eq!(
            ledger.get_box(app_id, b"mybox"),
            Some(b"hello".to_vec()),
            "box_put via an appl transaction must be reflected in box \
             storage even when the block arrives through the default \
             (Replay-mode-gated) sync path, not just the --avm-execute / \
             dev-mode Execute path"
        );
    }

    /// TDD regression for issue #609: the *real* default sync path
    /// (`apply_block_caching_delta`) must now cache a full `StateDelta` --
    /// not just kv_mods, but `AccountDeltas.asset_resources` and
    /// `StateDelta.creatables` too -- for a normally-synced `Appl` block
    /// whose approval program issues an inner `acfg` (asset create) via
    /// `itxn_submit`.
    ///
    /// Before this fix, `block_state_delta_is_complete` excluded any block
    /// containing an `Appl` transaction (issue #604's still-open inner-txn
    /// resource-collection gap), so this round would never be cached at
    /// all -- `get_cached_state_delta` would return `None` and
    /// `GET /v2/deltas/{round}` would report `NotFound`, even though #604
    /// had already fixed `apply_block_with_delta_mode_and_apply_data`
    /// itself to correctly attribute the inner-created asset. Confirms both
    /// halves of #609's fix: the gate now admits `Appl`, and the
    /// "complete" branch runs `ApplyMode::Execute` (not the hard-coded
    /// `Replay` it used before) so the inner `itxn_submit` actually runs.
    #[test]
    fn apply_block_caching_delta_caches_full_delta_for_appl_with_inner_acfg() {
        use algo_types::{AppParams, Block, SignedTransaction, StateSchema, Transaction};

        let creator = Address([1u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let app_id = 970u64;

        let mut ledger = crate::apply::pool_fixtures::funded_sqlite_ledger();
        ledger.set_account(
            &creator,
            AccountData {
                micro_algos: 50_000_000,
                total_created_apps: 1,
                ..Default::default()
            },
        );
        ledger.set_account(&fee_sink, AccountData::default());

        // Approval program: on create (ApplicationID == 0) just approve; on
        // any later call, itxn_submit an inner acfg (asset create) and
        // approve. Same shape as `apply.rs`'s
        // `issue_604_inner_acfg_create_populates_asset_resources_and_creatables`.
        let approval_src = "#pragma version 6\n\
            txn ApplicationID\n\
            bz approve\n\
            itxn_begin\n\
            int acfg\n\
            itxn_field TypeEnum\n\
            int 1000000\n\
            itxn_field ConfigAssetTotal\n\
            int 0\n\
            itxn_field ConfigAssetDecimals\n\
            byte \"UNIT\"\n\
            itxn_field ConfigAssetUnitName\n\
            byte \"Asset\"\n\
            itxn_field ConfigAssetName\n\
            itxn_submit\n\
            approve:\n\
            int 1\n\
            return\n";
        let approval = algo_avm::assembler::assemble_string(approval_src)
            .expect("approval program must assemble")
            .program;
        ledger.set_app_params(
            app_id,
            AppParams {
                creator,
                approval_program: approval,
                clear_state_program: vec![0x08, 0x81, 0x01], // v8, pushint 1
                global_state: BTreeMap::new(),
                local_state_schema: StateSchema {
                    num_uint: 0,
                    num_byte_slice: 0,
                },
                global_state_schema: StateSchema {
                    num_uint: 0,
                    num_byte_slice: 0,
                },
                extra_program_pages: 0,
                ..Default::default()
            },
        );

        // Fund the app account so its inner acfg can cover the asset's MBR.
        let app_addr = Address(crate::avm_context::app_address(app_id));
        ledger.set_account(
            &app_addr,
            AccountData {
                micro_algos: 3_000_000,
                ..Default::default()
            },
        );

        let stx = SignedTransaction {
            txn: Transaction {
                txn_type: "appl".into(),
                sender: creator,
                fee: 3_000,
                first_valid: Round(1),
                last_valid: Round(1000),
                application_id: app_id,
                ..Default::default()
            },
            ..Default::default()
        };
        let block = crate::block_header::with_valid_payout_header(Block {
            round: Round(1),
            fee_sink,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![stx],
            ..Block::default()
        });

        // Precondition: the widened gate must admit this payset.
        assert!(
            block_state_delta_is_complete(&block),
            "Appl block must pass the widened #609 gate"
        );

        // This is exactly what `commands/sync.rs`'s default (non-
        // `--avm-execute`) branch calls per received block.
        ledger.begin_block().unwrap();
        ledger.apply_block_caching_delta(&block).unwrap();
        ledger.commit_block().unwrap();

        let delta = ledger.get_cached_state_delta(1).unwrap_or_else(|| {
            panic!(
                "round 1 must now be cached (Appl is admitted by the widened gate); \
                 GET /v2/deltas/1 would incorrectly report NotFound otherwise"
            )
        });

        // Confirm the mutation itself really happened.
        let created_asset_id = *ledger
            .created_assets_for_addr(&app_addr)
            .first()
            .map(|(id, _)| id)
            .expect("inner acfg must have created an asset owned by the app account");

        assert_eq!(
            delta.creatables.len(),
            1,
            "expected exactly one ModifiedCreatable for the inner-created asset: {:?}",
            delta.creatables
        );
        let creatable = delta
            .creatables
            .get(&created_asset_id)
            .expect("creatable entry for the inner-created asset id");
        assert!(creatable.created);
        assert_eq!(creatable.creator, app_addr);

        assert_eq!(
            delta.accts.asset_resources.len(),
            1,
            "expected exactly one AssetResourceRecord for the inner-created asset: {:?}",
            delta.accts.asset_resources
        );
        let rec = &delta.accts.asset_resources[0];
        assert_eq!(rec.aidx, created_asset_id);
        assert_eq!(
            rec.addr, app_addr,
            "the app account (not the outer call's sender) is the inner acfg's creator"
        );

        // Account-level diff must also include the app account (issue
        // #190/#604's account-gap, closed the same way for this "complete"
        // branch's `apply_block_with_delta_mode` call).
        assert!(
            delta.accts.accts.iter().any(|r| r.addr == app_addr),
            "expected the app account (inner-txn-only touched) in the accts diff: {:?}",
            delta.accts.accts
        );
    }

    /// TDD regression for issue #609's other gap: the per-group delta
    /// tracer (`TxnGroupDeltaTracer`, opt-in via `enable_group_delta_tracer`)
    /// is gated on the same `block_state_delta_is_complete` predicate as
    /// `apply_block_caching_delta`, but its own account-address collection
    /// (`apply::collect_txn_addresses`) never recursed into inner
    /// transactions. An account only ever touched by an `appl` call's
    /// `itxn_submit` (never named in the outer transaction's own fields)
    /// must still appear in the group's recorded `accts` diff, not be
    /// silently dropped.
    #[test]
    fn group_delta_tracer_captures_inner_txn_only_touched_account_for_appl() {
        use algo_types::{AppParams, Block, SignedTransaction, StateSchema, Transaction};

        let creator = Address([1u8; 32]);
        let sender = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        // Only ever touched by the approval program's inner payment --
        // never the outer txn's sender/receiver/accounts-array. It is the
        // address of an app in the outer txn's ForeignApps, which makes it
        // available to the program (go's `assignAccount`, v7+, #2669)
        // without naming it in the accounts array.
        let foreign_app_id = 972u64;
        let inner_receiver = Address(crate::avm_context::app_address(foreign_app_id));
        let app_id = 971u64;

        let mut ledger = crate::apply::pool_fixtures::funded_sqlite_ledger();
        ledger.set_account(
            &creator,
            AccountData {
                micro_algos: 50_000_000,
                total_created_apps: 1,
                ..Default::default()
            },
        );
        ledger.set_account(
            &sender,
            AccountData {
                micro_algos: 50_000_000,
                ..Default::default()
            },
        );
        ledger.set_account(&fee_sink, AccountData::default());

        let receiver_hex: String = inner_receiver
            .0
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let approval_src = format!(
            "#pragma version 8\n\
             itxn_begin\n\
             int pay\n\
             itxn_field TypeEnum\n\
             byte 0x{receiver_hex}\n\
             itxn_field Receiver\n\
             int 100000\n\
             itxn_field Amount\n\
             itxn_submit\n\
             int 1\n\
             return\n"
        );
        let approval = algo_avm::assembler::assemble_string(&approval_src)
            .expect("approval program must assemble")
            .program;
        ledger.set_app_params(
            app_id,
            AppParams {
                creator,
                approval_program: approval,
                clear_state_program: vec![0x08, 0x81, 0x01],
                global_state: BTreeMap::new(),
                local_state_schema: StateSchema {
                    num_uint: 0,
                    num_byte_slice: 0,
                },
                global_state_schema: StateSchema {
                    num_uint: 0,
                    num_byte_slice: 0,
                },
                extra_program_pages: 0,
                ..Default::default()
            },
        );

        // Fund the app account so the inner payment has funds to send.
        let app_addr = Address(crate::avm_context::app_address(app_id));
        ledger.set_account(
            &app_addr,
            AccountData {
                micro_algos: 5_000_000,
                ..Default::default()
            },
        );

        ledger.enable_group_delta_tracer(8);

        let stx = SignedTransaction {
            txn: Transaction {
                txn_type: "appl".into(),
                sender,
                fee: 2_000,
                first_valid: Round(1),
                last_valid: Round(1000),
                application_id: app_id,
                foreign_apps: Some(vec![foreign_app_id]),
                ..Default::default()
            },
            ..Default::default()
        };
        let tid = algo_codec::compute_txn_id(&stx.txn);
        let block = crate::block_header::with_valid_payout_header(Block {
            round: Round(1),
            fee_sink,
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            payset: vec![stx],
            ..Block::default()
        });

        ledger.begin_block().unwrap();
        ledger.apply_block_caching_delta(&block).unwrap();
        ledger.commit_block().unwrap();

        // Confirm the inner payment really happened.
        assert_eq!(
            ledger
                .get_account(&inner_receiver)
                .map(|a| a.micro_algos)
                .unwrap_or(0),
            100_000,
            "inner itxn_submit payment must have landed"
        );

        let group_delta = ledger.txn_group_delta_for_id(&tid).unwrap_or_else(|| {
            panic!(
                "group delta must be retained for this Appl round now that the \
                 widened gate admits it"
            )
        });
        assert!(
            group_delta
                .accts
                .accts
                .iter()
                .any(|r| r.addr == inner_receiver),
            "group delta must include the inner-txn-only touched receiver account: {:?}",
            group_delta.accts.accts
        );
    }

    /// TDD regression for issue #570's box-list `round` reconstruction:
    /// across a box created, mutated, and deleted at three different
    /// rounds, `reconstruct_box_state_at_round` must recover the exact
    /// value the box held at the end of each historical round.
    #[test]
    fn reconstruct_box_state_at_round_across_create_mutate_delete() {
        use algo_types::{AppParams, BoxRef, SignedTransaction, StateSchema, Transaction};
        use serde_bytes::ByteBuf;

        let creator = Address([1u8; 32]);
        let sender = Address([2u8; 32]);
        let fee_sink = Address([3u8; 32]);
        let app_id = 900u64;

        let mut ledger = crate::apply::pool_fixtures::funded_sqlite_ledger();
        ledger.set_account(
            &creator,
            AccountData {
                micro_algos: 50_000_000,
                total_created_apps: 1,
                ..Default::default()
            },
        );
        ledger.set_account(
            &sender,
            AccountData {
                micro_algos: 50_000_000,
                ..Default::default()
            },
        );
        ledger.set_account(&fee_sink, AccountData::default());
        ledger.set_app_params(
            app_id,
            AppParams {
                creator,
                approval_program: box_put_program("mybox", "aaaaa"),
                clear_state_program: vec![0x08, 0x81, 0x01], // v8, pushint 1
                global_state: BTreeMap::new(),
                local_state_schema: StateSchema {
                    num_uint: 0,
                    num_byte_slice: 0,
                },
                global_state_schema: StateSchema {
                    num_uint: 0,
                    num_byte_slice: 0,
                },
                extra_program_pages: 0,
                ..Default::default()
            },
        );

        let appl_txn = |fee: u64| SignedTransaction {
            txn: Transaction {
                txn_type: "appl".into(),
                sender,
                fee,
                first_valid: Round(1),
                last_valid: Round(1000),
                application_id: app_id,
                on_completion: 0,
                boxes: Some(vec![BoxRef {
                    index: 0,
                    name: Some(ByteBuf::from(b"mybox".to_vec())),
                }]),
                ..Default::default()
            },
            ..Default::default()
        };

        // Round 1: create the box with "aaaaa".
        apply_execute_round(&mut ledger, 1, fee_sink, appl_txn(1_000));

        // Round 2: mutate to "bbbbb" (same size, box_put requires it).
        ledger.set_app_params(
            app_id,
            AppParams {
                creator,
                approval_program: box_put_program("mybox", "bbbbb"),
                clear_state_program: vec![0x08, 0x81, 0x01],
                global_state: BTreeMap::new(),
                local_state_schema: StateSchema {
                    num_uint: 0,
                    num_byte_slice: 0,
                },
                global_state_schema: StateSchema {
                    num_uint: 0,
                    num_byte_slice: 0,
                },
                extra_program_pages: 0,
                ..Default::default()
            },
        );
        apply_execute_round(&mut ledger, 2, fee_sink, appl_txn(1_001));

        // Round 3: delete the box.
        ledger.set_app_params(
            app_id,
            AppParams {
                creator,
                approval_program: box_del_program("mybox"),
                clear_state_program: vec![0x08, 0x81, 0x01],
                global_state: BTreeMap::new(),
                local_state_schema: StateSchema {
                    num_uint: 0,
                    num_byte_slice: 0,
                },
                global_state_schema: StateSchema {
                    num_uint: 0,
                    num_byte_slice: 0,
                },
                extra_program_pages: 0,
                ..Default::default()
            },
        );
        apply_execute_round(&mut ledger, 3, fee_sink, appl_txn(1_002));

        // Current (round 3) state: box deleted.
        assert_eq!(ledger.get_box(app_id, b"mybox"), None);

        // Historical reconstruction.
        let at_round_2 = ledger
            .reconstruct_box_state_at_round(app_id, 2)
            .expect("round 2 is within the delta cache window");
        assert_eq!(
            at_round_2.get(b"mybox".as_slice()),
            Some(&b"bbbbb".to_vec())
        );

        let at_round_1 = ledger
            .reconstruct_box_state_at_round(app_id, 1)
            .expect("round 1 is within the delta cache window");
        assert_eq!(
            at_round_1.get(b"mybox".as_slice()),
            Some(&b"aaaaa".to_vec())
        );

        let at_round_0 = ledger
            .reconstruct_box_state_at_round(app_id, 0)
            .expect("round 0 is within the delta cache window");
        assert!(
            !at_round_0.contains_key(b"mybox".as_slice()),
            "box did not exist before round 1"
        );

        // "Latest" (round 3) and beyond are not historical queries.
        assert!(ledger.reconstruct_box_state_at_round(app_id, 3).is_none());
        assert!(ledger.reconstruct_box_state_at_round(app_id, 4).is_none());

        // Paginated wrapper matches the raw reconstruction for the same round.
        let (page, more) = ledger
            .lookup_kv_pairs_by_prefix_at_round(app_id, 1, b"", None, None, true)
            .expect("round 1 is within the delta cache window");
        assert!(!more);
        assert_eq!(page, vec![(b"mybox".to_vec(), Some(b"aaaaa".to_vec()))]);
    }

    /// A round older than the `DeltaCache`'s retained window must fail to
    /// reconstruct (issue #570's acceptance criterion: still 400s, but for
    /// the documented window-boundary reason rather than a blanket
    /// "not supported").
    #[test]
    fn reconstruct_box_state_at_round_outside_window_returns_none() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        // Directly advance the delta cache's window past round 1 without
        // going through 320 real rounds, mirroring how `DeltaCache::advance`
        // is exercised in `delta_cache.rs`'s own unit tests.
        ledger
            .delta_cache
            .advance(1 + crate::delta_cache::DEFAULT_WINDOW_SIZE as u64);
        ledger.set_current_round(Round(1 + crate::delta_cache::DEFAULT_WINDOW_SIZE as u64));

        assert!(ledger.reconstruct_box_state_at_round(1, 0).is_none());
    }

    #[test]
    fn test_trie_rollback_reloads() {
        use crate::store_trait::LedgerStore;

        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.enable_trie();

        // Add an account and commit.
        let addr = Address([40u8; 32]);
        ledger.begin_block().unwrap();
        ledger.set_account(
            &addr,
            AccountData {
                micro_algos: 100,
                update_round: 1,
                ..Default::default()
            },
        );
        let _ = ledger.finalize_trie_updates();
        ledger.commit_block().unwrap();

        let root_after_commit = ledger.trie.as_mut().unwrap().root_hash().unwrap();

        // Start a new block, mutate, then rollback.
        ledger.begin_block().unwrap();
        ledger.set_account(
            &addr,
            AccountData {
                micro_algos: 999,
                update_round: 2,
                ..Default::default()
            },
        );
        let _ = ledger.finalize_trie_updates();

        // Trie hash should differ after mutation.
        let root_during_block = ledger.trie.as_mut().unwrap().root_hash().unwrap();
        assert_ne!(root_after_commit, root_during_block);

        // Rollback should reload trie to committed state.
        ledger.rollback_block().unwrap();
        let root_after_rollback = ledger.trie.as_mut().unwrap().root_hash().unwrap();
        assert_eq!(root_after_commit, root_after_rollback);
    }

    /// PLAN-36 TASK-128 / issue #603 / issue #609: the payset-completeness
    /// gate that controls whether `apply_block_caching_delta` caches a
    /// delta. Pay / Keyreg / Acfg / Axfer / Afrz / Appl blocks (including
    /// the empty-payset case) pass; `Stpf` / `Hb`, or an `Unknown(_)`
    /// fallback — fails the gate so the REST endpoint stays at
    /// `NotFound` rather than serving a known-incomplete delta. `Appl` was
    /// excluded until issue #609 because its resource-key collection didn't
    /// recurse into inner transactions (issue #604); now that #604's
    /// `RecordingStore`-based fix covers both `apply_block_with_delta_mode`
    /// callers, `Appl` is admitted too. `Hb` is excluded because the
    /// heartbeat target address isn't included in the diff's address set
    /// (see `block_state_delta_is_complete`).
    #[test]
    fn test_block_state_delta_is_complete_gate() {
        use algo_types::{Block, SignedTransaction, Transaction, TxnType};

        fn block_with_types(types: &[TxnType]) -> Block {
            Block {
                payset: types
                    .iter()
                    .map(|t| SignedTransaction {
                        txn: Transaction {
                            txn_type: t.clone(),
                            ..Default::default()
                        },
                        ..Default::default()
                    })
                    .collect(),
                ..Block::default()
            }
        }

        // Empty payset is trivially "delta-complete".
        assert!(block_state_delta_is_complete(&block_with_types(&[])));
        // Pure Pay / Keyreg / Acfg / Axfer / Afrz payloads pass (issue
        // #603 widened the gate to admit the latter three now that #586
        // makes their top-level resource-key collection complete).
        assert!(block_state_delta_is_complete(&block_with_types(&[
            TxnType::Pay
        ])));
        assert!(block_state_delta_is_complete(&block_with_types(&[
            TxnType::Pay,
            TxnType::Keyreg,
        ])));
        assert!(block_state_delta_is_complete(&block_with_types(&[
            TxnType::Acfg,
            TxnType::Axfer,
            TxnType::Afrz,
        ])));
        assert!(block_state_delta_is_complete(&block_with_types(&[
            TxnType::Pay,
            TxnType::Keyreg,
            TxnType::Acfg,
            TxnType::Axfer,
            TxnType::Afrz,
        ])));
        // Issue #609: `Appl` is now admitted -- #604 fixed the resource-key
        // collection gap (inner transactions recursed into via
        // `RecordingStore`'s `touches`), and `apply_block_caching_delta`'s
        // "complete" branch now selects `ApplyMode::Execute` for a block
        // containing an `appl` call, so kv_mods/app_resources/
        // asset_resources/creatables are all correctly populated for a
        // normally-synced Appl block too.
        assert!(block_state_delta_is_complete(&block_with_types(&[
            TxnType::Appl
        ])));
        assert!(block_state_delta_is_complete(&block_with_types(&[
            TxnType::Pay,
            TxnType::Appl,
            TxnType::Acfg,
        ])));

        // Any other transaction type still fails the gate. `Hb` is excluded
        // because `apply::collect_txn_addresses` does not include the
        // heartbeat target — the resulting `accts` diff would be incomplete
        // for off-payset targets.
        for unsupported in [
            TxnType::Stpf,
            TxnType::Hb,
            TxnType::Unknown(String::new()),
            TxnType::Unknown("future-type".into()),
        ] {
            assert!(
                !block_state_delta_is_complete(&block_with_types(std::slice::from_ref(
                    &unsupported
                ))),
                "expected gate to reject {unsupported:?}"
            );
            // Single bad txn taints an otherwise-pure block.
            assert!(
                !block_state_delta_is_complete(&block_with_types(&[TxnType::Pay, unsupported,])),
                "mixed payset should fail the gate"
            );
        }
    }

    /// PLAN-36 TASK-128: `cache_state_delta` / `get_cached_state_delta`
    /// implement the rolling-window contract the REST adapter relies on.
    /// Exercises the trio of API methods directly (no apply needed) so
    /// the test is independent of unrelated apply-path regressions.
    #[test]
    fn test_delta_cache_round_trip_and_eviction() {
        use crate::state_delta::StateDelta;

        let mut ledger = SqliteLedger::open_in_memory().unwrap();

        // Empty cache: any round is None.
        assert!(ledger.get_cached_state_delta(0).is_none());
        assert_eq!(ledger.delta_cache_len(), 0);

        // Inside the window: round survives.
        ledger.cache_state_delta(10, StateDelta::default());
        assert!(ledger.get_cached_state_delta(10).is_some());
        assert_eq!(ledger.delta_cache_len(), 1);

        // Eviction: insert a round far enough ahead to push round 10 out
        // of the default 320-round window. After insert, min_round should
        // be 11 (latest - window_size + 1).
        let latest = 10 + crate::delta_cache::DEFAULT_WINDOW_SIZE as u64;
        ledger.cache_state_delta(latest, StateDelta::default());
        assert!(ledger.get_cached_state_delta(10).is_none());
        assert!(ledger.get_cached_state_delta(latest).is_some());
        assert_eq!(ledger.delta_cache_min_round(), 11);
    }

    #[test]
    fn test_legacy_merkle_trie_table_absent() {
        // PLAN-36 G4 (TASK-118) dropped the Rust-only single-blob
        // `merkle_trie` table from the schema. A freshly-opened
        // tracker DB must not contain it; the paged `accounthashes`
        // table is the sole on-disk trie representation.
        let ledger = SqliteLedger::open_in_memory().unwrap();
        let legacy_count: i64 = ledger
            .conn
            .query_row_cached(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='merkle_trie'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(legacy_count, 0, "merkle_trie table should not be created");

        let paged_count: i64 = ledger
            .conn
            .query_row_cached(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='accounthashes'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(paged_count, 1, "accounthashes table must exist");
    }

    #[test]
    fn test_put_get_block() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let hdrdata = b"header-bytes";
        let blkdata = b"block-bytes";
        ledger.put_block(10, "v41", hdrdata, blkdata).unwrap();

        let got_blk = ledger.get_block_data(10).unwrap().unwrap();
        assert_eq!(got_blk, blkdata);

        let got_hdr = ledger.get_block_header_data(10).unwrap().unwrap();
        assert_eq!(got_hdr, hdrdata);
    }

    #[test]
    fn get_block_header_for_round_beyond_stored_history_returns_no_entry() {
        // Analogous to go's `ledger/tracker_test.go`'s
        // `TestTrackers_AccountUpdatesLedgerEvaluatorNoBlockHdr`: a minimal
        // evaluator-ledger wrapper (`accountUpdatesLedgerEvaluator`) whose
        // only committed state is a `prevHeader` returns go's
        // `ledgercore.ErrNoEntry{}` -- not stale/wrong data, not a panic --
        // when asked for a header at a round it never saw.
        //
        // algod-rust doesn't have a distinct "evaluator ledger" wrapper type
        // (go's `accountUpdatesLedgerEvaluator` is folded into the single
        // `LedgerStore`/`SqliteLedger` abstraction here), so this exercises
        // the same "no entry" contract directly against `SqliteLedger`: a
        // store that has only ever recorded round 10 must resolve any other
        // round -- including one *below* what's stored, matching go's round
        // 99 lookup on an evaluator whose only round is its zero-value
        // `prevHeader` -- to "no entry" (`Ok(None)`), never an error or
        // fabricated data.
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger
            .put_block(10, "v41", b"header-bytes", b"block-bytes")
            .unwrap();

        assert_eq!(ledger.get_block_header_data(99).unwrap(), None);
        assert_eq!(ledger.get_block_header(99).unwrap(), None);
        // The one round that *is* stored still resolves correctly -- the
        // "no entry" result above is round-specific, not a wholesale outage.
        assert!(ledger.get_block_header_data(10).unwrap().is_some());
    }

    type SeededIds = Vec<(Vec<u8>, Vec<u8>)>;

    /// Seeds a file ledger with, for each round, a stored block and an
    /// old-style (stripped-id) txtail row; clears the repair marker.
    /// Returns `(prefix, per-round (full_id, stripped_id))`.
    fn seed_old_txtail(dir: &std::path::Path, rounds: &[u64]) -> (std::path::PathBuf, SeededIds) {
        use algo_types::consensus::CONSENSUS_V41;
        let prefix = dir.join("ledger");
        let mut ids = Vec::new();
        let mut l = SqliteLedger::open_with_prefix(&prefix).unwrap();
        for &r in rounds {
            let mut stx = algo_types::SignedTransaction::default();
            stx.txn.txn_type = "pay".into();
            stx.txn.sender = algo_types::Address([1u8; 32]);
            stx.txn.fee = 1000 + r;
            stx.txn.last_valid = Round(5000);
            stx.has_genesis_id = true;
            let block = algo_types::Block {
                round: Round(r),
                genesis_id: "gid".into(),
                genesis_hash: [5u8; 32],
                current_protocol: CONSENSUS_V41.into(),
                payset: vec![stx.clone()],
                ..Default::default()
            };
            let mut full = stx.txn.clone();
            full.genesis_id = "gid".into();
            full.genesis_hash = [5u8; 32];
            let full_id = algo_codec::compute_txn_id(&full).0.to_vec();
            let stripped_id = algo_codec::compute_txn_id(&stx.txn).0.to_vec();
            let mut old = algo_codec::build_txtail_from_block(&block);
            old.txn_ids[0] = serde_bytes::ByteBuf::from(stripped_id.clone());
            l.put_block(
                r,
                CONSENSUS_V41,
                &algo_codec::canonical_encode_block_header_from_block(&block),
                &algo_codec::canonical_encode_block(&block),
            )
            .unwrap();
            l.put_txtail(r, &algo_codec::canonical_encode_txtail_round(&old))
                .unwrap();
            ids.push((full_id, stripped_id));
        }
        drop(l);
        rusqlite::Connection::open(tracker_path_for_prefix(&prefix))
            .unwrap()
            .execute_cached(
                "DELETE FROM catchpointstate WHERE id = ?1",
                [TXTAIL_RESTORED_TXID_MARKER],
            )
            .unwrap();
        (prefix, ids)
    }

    fn txtail_first_id(l: &SqliteLedger, r: u64) -> Vec<u8> {
        let row = l.get_txtail(r).unwrap().unwrap();
        let t: algo_types::TxTailRound = rmp_serde::from_slice(&row).unwrap();
        t.txn_ids[0].to_vec()
    }

    fn txtail_marker_set(prefix: &std::path::Path) -> bool {
        rusqlite::Connection::open(tracker_path_for_prefix(prefix))
            .unwrap()
            .query_row_cached(
                "SELECT intval FROM catchpointstate WHERE id = ?1",
                [TXTAIL_RESTORED_TXID_MARKER],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .unwrap()
            == Some(1)
    }

    /// The repair covers exactly the dup cache's inclusive window
    /// `max - LOOKBACK_ROUNDS ..= max`: the boundary round is repaired and
    /// the round just below it is left alone.
    #[test]
    fn txtail_repair_window_is_inclusive_like_the_dup_cache() {
        let max = 1002u64;
        let lo = max - crate::txtail_cache::LOOKBACK_ROUNDS;
        let dir = tempfile::tempdir().unwrap();
        let (prefix, ids) = seed_old_txtail(dir.path(), &[lo - 1, lo, max]);
        let l = SqliteLedger::open_with_prefix(&prefix).unwrap();
        assert_eq!(txtail_first_id(&l, lo - 1), ids[0].1, "below window");
        assert_eq!(txtail_first_id(&l, lo), ids[1].0, "boundary round");
        assert_eq!(txtail_first_id(&l, max), ids[2].0, "newest round");
        assert!(txtail_marker_set(&prefix));
    }

    /// An undecodable stored block is not silently skipped under a committed
    /// marker: the other rows are repaired, the marker stays unset, and the
    /// next open retries.
    #[test]
    fn txtail_repair_with_corrupt_block_leaves_marker_unset_and_retries() {
        let dir = tempfile::tempdir().unwrap();
        let (prefix, ids) = seed_old_txtail(dir.path(), &[7, 8]);
        let tracker = tracker_path_for_prefix(&prefix);
        let block_conn = rusqlite::Connection::open(block_path_for_prefix(&prefix)).unwrap();
        let good: Vec<u8> = block_conn
            .query_row_cached("SELECT blkdata FROM blocks WHERE rnd = 7", [], |r| r.get(0))
            .unwrap();
        block_conn
            .execute_cached("UPDATE blocks SET blkdata = x'c1' WHERE rnd = 7", [])
            .unwrap();
        let _ = tracker;

        let l = SqliteLedger::open_with_prefix(&prefix).unwrap();
        assert_eq!(txtail_first_id(&l, 7), ids[0].1, "corrupt block row kept");
        assert_eq!(txtail_first_id(&l, 8), ids[1].0, "good row repaired");
        assert!(!txtail_marker_set(&prefix), "marker must not be written");
        drop(l);

        block_conn
            .execute_cached("UPDATE blocks SET blkdata = ?1 WHERE rnd = 7", [good])
            .unwrap();
        let l = SqliteLedger::open_with_prefix(&prefix).unwrap();
        assert_eq!(txtail_first_id(&l, 7), ids[0].0, "retried and repaired");
        assert!(txtail_marker_set(&prefix));
    }

    /// Issue #1707: a ledger holding txtail rows written with stripped-form
    /// txids (older builds) is repaired once on open from the stored blocks.
    #[test]
    fn open_repairs_stripped_form_txtail_rows_once() {
        use algo_types::consensus::CONSENSUS_V41;
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");

        let mut stx = algo_types::SignedTransaction::default();
        stx.txn.txn_type = "pay".into();
        stx.txn.sender = algo_types::Address([1u8; 32]);
        stx.txn.fee = 1000;
        stx.txn.last_valid = Round(50);
        stx.has_genesis_id = true;
        let block = algo_types::Block {
            round: Round(7),
            genesis_id: "gid".into(),
            genesis_hash: [5u8; 32],
            current_protocol: CONSENSUS_V41.into(),
            payset: vec![stx.clone()],
            ..Default::default()
        };
        let mut full = stx.txn.clone();
        full.genesis_id = "gid".into();
        full.genesis_hash = [5u8; 32];
        let full_id = algo_codec::compute_txn_id(&full);
        let stripped_id = algo_codec::compute_txn_id(&stx.txn);

        let mut old_tail = algo_codec::build_txtail_from_block(&block);
        old_tail.txn_ids[0] = serde_bytes::ByteBuf::from(stripped_id.0.to_vec());
        let old_row = algo_codec::canonical_encode_txtail_round(&old_tail);
        let ids_of = |l: &SqliteLedger| -> Vec<u8> {
            let row = l.get_txtail(7).unwrap().unwrap();
            let t: algo_types::TxTailRound = rmp_serde::from_slice(&row).unwrap();
            t.txn_ids[0].to_vec()
        };

        {
            let mut l = SqliteLedger::open_with_prefix(&prefix).unwrap();
            l.put_block(
                7,
                CONSENSUS_V41,
                &algo_codec::canonical_encode_block_header_from_block(&block),
                &algo_codec::canonical_encode_block(&block),
            )
            .unwrap();
            l.put_txtail(7, &old_row).unwrap();
        }
        // The marker from the (empty-ledger) first open must not hide the
        // old rows: clear it to model a ledger created by an older build.
        rusqlite::Connection::open(tracker_path_for_prefix(&prefix))
            .unwrap()
            .execute_cached(
                "DELETE FROM catchpointstate WHERE id = ?1",
                [TXTAIL_RESTORED_TXID_MARKER],
            )
            .unwrap();

        let l = SqliteLedger::open_with_prefix(&prefix).unwrap();
        assert_eq!(ids_of(&l), full_id.0.to_vec(), "row repaired on open");
        drop(l);

        // Marker set: a later open does not touch rows again.
        {
            let mut l = SqliteLedger::open_with_prefix(&prefix).unwrap();
            l.put_txtail(7, &old_row).unwrap();
        }
        let l = SqliteLedger::open_with_prefix(&prefix).unwrap();
        assert_eq!(ids_of(&l), stripped_id.0.to_vec(), "repair runs once");
    }

    #[test]
    fn test_put_get_txtail() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let data = b"txtail-payload";
        ledger.put_txtail(5, data).unwrap();

        let got = ledger.get_txtail(5).unwrap().unwrap();
        assert_eq!(got, data);
    }

    #[test]
    fn test_forget_before() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        for rnd in 1..=10u64 {
            ledger
                .put_block(rnd, "v41", &[rnd as u8], &[rnd as u8])
                .unwrap();
            ledger.put_txtail(rnd, &[rnd as u8]).unwrap();
        }

        ledger.forget_before(6).unwrap();

        // Rounds 1-5 should be gone.
        for rnd in 1..=5u64 {
            assert!(ledger.get_block_data(rnd).unwrap().is_none());
            assert!(ledger.get_txtail(rnd).unwrap().is_none());
        }
        // Rounds 6-10 should remain.
        for rnd in 6..=10u64 {
            assert!(ledger.get_block_data(rnd).unwrap().is_some());
            assert!(ledger.get_txtail(rnd).unwrap().is_some());
        }
    }

    #[test]
    fn test_block_not_found() {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        assert!(ledger.get_block_data(999).unwrap().is_none());
        assert!(ledger.get_block_header_data(999).unwrap().is_none());
        assert!(ledger.get_txtail(999).unwrap().is_none());
    }

    #[test]
    fn test_put_block_cert() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.put_block(7, "v41", b"hdr", b"blk").unwrap();
        ledger.put_block_cert(7, b"cert-data").unwrap();

        // Verify cert via raw SQL since there's no get_block_cert method.
        let certdata: Option<Vec<u8>> = ledger
            .conn
            .query_row_cached(
                "SELECT certdata FROM blockdb.blocks WHERE rnd = ?1",
                params![7i64],
                |row| row.get(0),
            )
            .optional()
            .unwrap();
        assert_eq!(certdata.unwrap(), b"cert-data");
    }

    /// go's `TestBlockDBAppend`/`TestBlockDBInit` (`ledger/store/blockdb/blockdb_test.go`):
    /// their shared `checkBlockDB` helper re-verifies *every* previously-appended
    /// round's block/header/cert data is still byte-identical after each new
    /// append, not just the just-inserted round. `test_put_block_cert` above only
    /// ever checks a single isolated round; this test appends 10 rounds one at a
    /// time (like go's `for i := 0; i < 10; i++ { BlockPut(...); checkBlockDB(...) }`
    /// loop) and re-checks the full history after each append.
    #[test]
    fn put_block_sequential_append_keeps_full_history_readable() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let mut expected: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = Vec::new(); // (hdr, blk, cert)

        for round in 0u64..10 {
            let hdr = format!("hdr-{round}").into_bytes();
            let blk = format!("blk-{round}").into_bytes();
            let cert = format!("cert-{round}").into_bytes();
            ledger.put_block(round, "v41", &hdr, &blk).unwrap();
            ledger.put_block_cert(round, &cert).unwrap();
            expected.push((hdr, blk, cert));

            for (r, (exp_hdr, exp_blk, exp_cert)) in expected.iter().enumerate() {
                let r = r as u64;
                assert_eq!(
                    ledger.get_block_header_data(r).unwrap().as_ref(),
                    Some(exp_hdr),
                    "round {r}'s header must survive appending through round {round}"
                );
                assert_eq!(
                    ledger.get_block_data(r).unwrap().as_ref(),
                    Some(exp_blk),
                    "round {r}'s block must survive appending through round {round}"
                );
                assert_eq!(
                    ledger.get_block_cert(r).unwrap().as_ref(),
                    Some(exp_cert),
                    "round {r}'s cert must survive appending through round {round}"
                );
            }

            // Mirrors go's `BlockGet(tx, basics.Round(len(blocks)))` must-error
            // check: a round beyond the ones written so far is still absent.
            assert!(
                ledger.get_block_data(round + 1).unwrap().is_none(),
                "a round beyond the appended history must not be readable"
            );
        }
    }

    /// go's `TestBlockDBInit` (`ledger/store/blockdb/blockdb_test.go`): a
    /// bulk-loaded chain of 10 blocks (rather than one-at-a-time append, see
    /// `put_block_sequential_append_keeps_full_history_readable` above) must
    /// be fully and correctly readable, AND re-running the same load again
    /// (go's second `BlockInit(tx, blockChainBlocks(blocks))` call) must be
    /// idempotent -- the data must come back byte-identical, not duplicated
    /// or corrupted. algod-rust's `put_block` is an unconditional upsert
    /// (`ON CONFLICT DO UPDATE`) rather than go's "only load if empty"
    /// `BlockInit`, so the idempotency property here is proven by re-running
    /// the same upserts rather than by a skipped no-op branch — the
    /// externally observable guarantee (re-init doesn't corrupt the chain)
    /// is the same.
    #[test]
    fn put_block_bulk_init_then_reinit_is_idempotent() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let blocks: Vec<(u64, Vec<u8>, Vec<u8>)> = (0u64..10)
            .map(|round| {
                (
                    round,
                    format!("hdr-{round}").into_bytes(),
                    format!("blk-{round}").into_bytes(),
                )
            })
            .collect();

        // Bulk load, like go's `BlockInit(tx, blockChainBlocks(blocks))`.
        for (round, hdr, blk) in &blocks {
            ledger.put_block(*round, "v41", hdr, blk).unwrap();
        }
        for (round, hdr, blk) in &blocks {
            assert_eq!(
                ledger.get_block_header_data(*round).unwrap().as_ref(),
                Some(hdr)
            );
            assert_eq!(ledger.get_block_data(*round).unwrap().as_ref(), Some(blk));
        }
        assert!(
            ledger.get_block_data(10).unwrap().is_none(),
            "a round beyond the loaded chain must not be readable"
        );

        // Re-run the exact same load again -- must be idempotent.
        for (round, hdr, blk) in &blocks {
            ledger.put_block(*round, "v41", hdr, blk).unwrap();
        }
        for (round, hdr, blk) in &blocks {
            assert_eq!(
                ledger.get_block_header_data(*round).unwrap().as_ref(),
                Some(hdr),
                "round {round} header must survive a re-init unchanged"
            );
            assert_eq!(
                ledger.get_block_data(*round).unwrap().as_ref(),
                Some(blk),
                "round {round} block must survive a re-init unchanged"
            );
        }
        let total: i64 = ledger
            .conn
            .query_row_cached("SELECT COUNT(*) FROM blockdb.blocks", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            total, 10,
            "re-init must not duplicate rows for already-loaded rounds"
        );
    }

    #[test]
    fn test_put_block_overwrites_preserves_cert() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.put_block(3, "v40", b"hdr1", b"blk1").unwrap();
        ledger.put_block_cert(3, b"cert-data").unwrap();

        // Re-insert block data — certificate should be preserved.
        ledger.put_block(3, "v41", b"hdr2", b"blk2").unwrap();

        let got_blk = ledger.get_block_data(3).unwrap().unwrap();
        assert_eq!(got_blk, b"blk2");

        let got_hdr = ledger.get_block_header_data(3).unwrap().unwrap();
        assert_eq!(got_hdr, b"hdr2");

        // Verify cert was NOT erased by the re-insert.
        let got_cert = ledger.get_block_cert(3).unwrap();
        assert_eq!(got_cert, Some(b"cert-data".to_vec()));
    }

    // ------------------------------------------------------------------
    // Two-file (tracker + block) layout tests — mirrors go-algorand's
    // `<prefix>.tracker.sqlite` + `<prefix>.block.sqlite` pair
    // (`../go-algorand/ledger/ledger.go:327,336`).
    // ------------------------------------------------------------------

    #[test]
    fn derive_ledger_prefix_strips_known_suffixes() {
        use std::path::PathBuf;
        assert_eq!(
            derive_ledger_prefix(&PathBuf::from("/var/lib/algod/ledger")),
            PathBuf::from("/var/lib/algod/ledger")
        );
        assert_eq!(
            derive_ledger_prefix(&PathBuf::from("/var/lib/algod/ledger.sqlite")),
            PathBuf::from("/var/lib/algod/ledger")
        );
        assert_eq!(
            derive_ledger_prefix(&PathBuf::from("/var/lib/algod/ledger.tracker.sqlite")),
            PathBuf::from("/var/lib/algod/ledger")
        );
        assert_eq!(
            derive_ledger_prefix(&PathBuf::from("/var/lib/algod/ledger.block.sqlite")),
            PathBuf::from("/var/lib/algod/ledger")
        );
    }

    #[test]
    fn open_with_prefix_creates_two_files_with_split_schemas() {
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");

        // Open once to create the pair.
        let ledger = SqliteLedger::open_with_prefix(&prefix).expect("open prefix");
        drop(ledger);

        // Both files exist on disk after open.
        let tracker_path = tracker_path_for_prefix(&prefix);
        let block_path = block_path_for_prefix(&prefix);
        assert!(
            tracker_path.exists(),
            "tracker file should be created at {}",
            tracker_path.display()
        );
        assert!(
            block_path.exists(),
            "block file should be created at {}",
            block_path.display()
        );

        // The blocks table lives in the block DB only — verify the two
        // files have the schemas we expect by opening each independently.
        let tracker_conn = Connection::open(&tracker_path).unwrap();
        let tracker_has_blocks: bool = tracker_conn
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='blocks')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            !tracker_has_blocks,
            "tracker DB must not contain the `blocks` table (it lives in the block DB)"
        );
        let tracker_has_accountbase: bool = tracker_conn
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='accountbase')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            tracker_has_accountbase,
            "tracker DB must contain accountbase"
        );

        let block_conn = Connection::open(&block_path).unwrap();
        let block_has_blocks: bool = block_conn
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='blocks')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(block_has_blocks, "block DB must contain the `blocks` table");
        let block_has_accountbase: bool = block_conn
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='accountbase')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            !block_has_accountbase,
            "block DB must not contain accountbase (it lives in the tracker DB)"
        );
    }

    /// Issue #828 (Phase 17 `util/db` audit) — go-algorand's `db.Accessor`
    /// wraps a WAL-mode sqlite connection so that readers observe a
    /// point-in-time snapshot rather than blocking on (or seeing partial
    /// results from) a concurrent, uncommitted writer
    /// (`util/db/dbutil_test.go`'s `TestReadingWhileWriting` and
    /// `TestLockingTableWhileWritingWAL`). algod-rust has no generic
    /// `Accessor` wrapper — it talks to `rusqlite` directly — but it relies
    /// on exactly this WAL concurrent-read guarantee in production via
    /// [`SqliteLedger::open_read_snapshot`] (see that method's doc comment:
    /// "SQLite WAL allows concurrent readers"). This test exercises the raw
    /// WAL semantics algod-rust actually depends on, using two independent
    /// connections against the same on-disk tracker file `open_with_prefix`
    /// produces (which is always opened in WAL mode — see `open_split`).
    #[test]
    fn wal_mode_allows_concurrent_read_during_uncommitted_write() {
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");

        // Create the schema (in WAL mode) and release the ledger's own
        // connection so the two connections below are the only handles.
        let ledger = SqliteLedger::open_with_prefix(&prefix).expect("open prefix");
        drop(ledger);

        let tracker_path = tracker_path_for_prefix(&prefix);
        let writer = Connection::open(&tracker_path).unwrap();
        let reader = Connection::open(&tracker_path).unwrap();

        // Writer starts a transaction and inserts a row, but does not
        // commit yet.
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        writer
            .execute_cached(
                "INSERT INTO accountbase (address, normalizedonlinebalance, data) VALUES (?1, ?2, ?3)",
                params![vec![7u8; 32], 0i64, Vec::<u8>::new()],
            )
            .unwrap();

        // A concurrent reader must be able to open its own read transaction
        // and query the table without blocking or erroring (WAL readers
        // never contend with a single writer), and must see the
        // pre-transaction state (0 rows) — the uncommitted insert is
        // isolated from it.
        reader.execute_batch("BEGIN DEFERRED").unwrap();
        let count_before_commit: i64 = reader
            .query_row_cached("SELECT COUNT(*) FROM accountbase", [], |row| row.get(0))
            .expect("concurrent read must not block or error under WAL");
        assert_eq!(
            count_before_commit, 0,
            "reader snapshot must not observe the writer's uncommitted insert"
        );
        reader.execute_batch("COMMIT").unwrap();

        // Now the writer commits...
        writer.execute_batch("COMMIT").unwrap();

        // ...and a fresh read (fresh transaction, same connection) observes
        // the committed row.
        reader.execute_batch("BEGIN DEFERRED").unwrap();
        let count_after_commit: i64 = reader
            .query_row_cached("SELECT COUNT(*) FROM accountbase", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            count_after_commit, 1,
            "a new read transaction must observe the writer's committed insert"
        );
        reader.execute_batch("COMMIT").unwrap();
    }

    /// Size of the tracker WAL file on disk (0 when absent).
    fn tracker_wal_len(prefix: &Path) -> u64 {
        let mut p = tracker_path_for_prefix(prefix).into_os_string();
        p.push("-wal");
        std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
    }

    /// Commit `batches` transactions of `rows` 4 KiB rows each into
    /// `accountbase` on the ledger's own connection (an import-shaped load).
    fn write_wal_load(l: &SqliteLedger, first: u64, batches: u64, rows: u64) {
        let blob = vec![0xABu8; 4096];
        for b in 0..batches {
            l.conn.execute_batch("BEGIN IMMEDIATE").unwrap();
            for i in 0..rows {
                let mut addr = [0u8; 32];
                addr[..8].copy_from_slice(&(first + b * rows + i + 1).to_le_bytes());
                addr[31] = 0xEE;
                l.conn
                    .execute_cached(
                        "INSERT INTO accountbase (address, normalizedonlinebalance, data) \
                         VALUES (?1, 0, ?2)",
                        params![addr.to_vec(), blob],
                    )
                    .unwrap();
            }
            l.conn.execute_batch("COMMIT").unwrap();
        }
    }

    /// Issue #2206: an automatic catchpoint export holds a read transaction
    /// on the tracker for the whole export, which pins the WAL, so the WAL
    /// grows by every block committed meanwhile -- inherent to a consistent
    /// snapshot, and gone once the export ends. What must not happen is the
    /// peak staying on disk: SQLite reuses a WAL file from its start after a
    /// restart but keeps its size unless `journal_size_limit` is set. After
    /// the pinning reader is dropped and the WAL is restarted, the file must
    /// be cut back to the configured limit.
    #[test]
    fn the_tracker_wal_file_returns_to_its_limit_after_a_pinning_export_snapshot_ends() {
        const LIMIT: u64 = 256 * 1024;
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");
        let l = SqliteLedger::open_with_prefix(&prefix).expect("open ledger");
        l.set_tracker_wal_size_limit(LIMIT as i64).unwrap();

        // The limit must be many frames, or "within the limit" proves nothing.
        let page_size: i64 = l
            .conn
            .query_row_cached("PRAGMA main.page_size", [], |r| r.get(0))
            .unwrap();
        let page_size = page_size as u64;
        assert!(
            LIMIT >= 32 * (page_size + 24),
            "page size {page_size} leaves too few frames in the limit"
        );

        // The export snapshot: a real read pins the WAL.
        let snap = l.open_read_snapshot().expect("file-backed snapshot");
        let _ = snap.get_account(&algo_types::Address([1u8; 32]));
        write_wal_load(&l, 0, 60, 20);
        let pinned = tracker_wal_len(&prefix);
        assert!(
            pinned > 8 * LIMIT,
            "the pinned WAL must grow far past the limit ({pinned} B)"
        );
        // While pinned the WAL cannot be restarted.
        let (busy, _, _): (i64, i64, i64) = l
            .conn
            .query_row_cached("PRAGMA main.wal_checkpoint(RESTART)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!(busy, 1, "a pinning reader blocks the WAL restart");
        assert_eq!(tracker_wal_len(&prefix), pinned);

        // The export ends: the checkpoint can now backfill everything and
        // the next write restarts the WAL (explicit, not left to the
        // autocheckpoint threshold), which is when the limit applies.
        drop(snap);
        let (busy, _, _): (i64, i64, i64) = l
            .conn
            .query_row_cached("PRAGMA main.wal_checkpoint(RESTART)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!(busy, 0, "the WAL can be restarted once the reader is gone");
        write_wal_load(&l, 10_000, 1, 1);
        let after = tracker_wal_len(&prefix);
        assert!(
            after <= LIMIT,
            "after the export snapshot ended the WAL file must be cut back to the \
             journal_size_limit ({LIMIT} B), but it is {after} B (it was {pinned} B pinned)"
        );
    }

    /// The ledger applies [`DEFAULT_TRACKER_WAL_SIZE_LIMIT`] on open, so the
    /// bound is not opt-in, and so does the raw rebuild connection that
    /// catchpoint import/verify bulk-writes through.
    #[test]
    fn opening_a_file_backed_ledger_sets_the_default_tracker_wal_size_limit() {
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");
        let l = SqliteLedger::open_with_prefix(&prefix).unwrap();
        let limit: i64 = l
            .conn
            .query_row_cached("PRAGMA main.journal_size_limit", [], |r| r.get(0))
            .unwrap();
        assert_eq!(limit, DEFAULT_TRACKER_WAL_SIZE_LIMIT);
        drop(l);

        let raw = open_ledger_connection(&prefix).unwrap();
        let limit: i64 = raw
            .query_row("PRAGMA main.journal_size_limit", [], |r| r.get(0))
            .unwrap();
        assert_eq!(limit, DEFAULT_TRACKER_WAL_SIZE_LIMIT);
    }

    /// A negative limit means "no limit" to SQLite; the setter must not
    /// accept it, and a rejected call changes nothing.
    #[test]
    fn a_negative_tracker_wal_size_limit_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let l = SqliteLedger::open_with_prefix(&dir.path().join("ledger")).unwrap();
        assert!(l.set_tracker_wal_size_limit(-1).is_err());
        let limit: i64 = l
            .conn
            .query_row_cached("PRAGMA main.journal_size_limit", [], |r| r.get(0))
            .unwrap();
        assert_eq!(limit, DEFAULT_TRACKER_WAL_SIZE_LIMIT);
    }

    #[test]
    fn tracker_schema_declares_go_catchpoint_tables() {
        // G3 — verify the three tracker tables that go-algorand's
        // `accountsSchema` / first-stage / unfinished-catchpoints DDL
        // declares are all present after a fresh open. They are empty in
        // the reader path, but their existence is a prerequisite for Go
        // re-opening a Rust-initialized DB and for Rust reading a
        // Go-initialized DB without hitting a "no such table" on
        // catchpoint-related queries.
        //
        // Go reference:
        //   ../go-algorand/ledger/store/trackerdb/sqlitedriver/schema.go:60-65
        //     (storedcatchpoints)
        //   ../go-algorand/ledger/store/trackerdb/sqlitedriver/schema.go:143-146
        //     (catchpointfirststageinfo)
        //   ../go-algorand/ledger/store/trackerdb/sqlitedriver/schema.go:148-151
        //     (unfinishedcatchpoints)
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");
        let _ = SqliteLedger::open_with_prefix(&prefix).expect("open ledger");

        let tracker_conn = Connection::open(tracker_path_for_prefix(&prefix)).unwrap();
        for table in [
            "storedcatchpoints",
            "catchpointfirststageinfo",
            "unfinishedcatchpoints",
        ] {
            let exists: bool = tracker_conn
                .query_row_cached(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?)",
                    [table],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(exists, "tracker DB must contain table `{table}` (G3)");
        }

        // Smoke check: writing a row to each table with Go's column
        // shapes succeeds. This guards against type/NOT-NULL drift.
        tracker_conn
            .execute_cached(
                "INSERT INTO storedcatchpoints (round, filename, catchpoint, filesize, pinned) \
                 VALUES (1, 'cp.tar', 'abc', 100, 0)",
                [],
            )
            .expect("insert storedcatchpoints");
        tracker_conn
            .execute_cached(
                "INSERT INTO catchpointfirststageinfo (round, info) VALUES (1, x'00')",
                [],
            )
            .expect("insert catchpointfirststageinfo");
        tracker_conn
            .execute_cached(
                "INSERT INTO unfinishedcatchpoints (round, blockhash) VALUES (1, x'00')",
                [],
            )
            .expect("insert unfinishedcatchpoints");
    }

    #[test]
    fn resources_ctype_rejects_null_on_fresh_db() {
        // G5 — fresh DBs declare `resources.ctype` as `NOT NULL DEFAULT -1`
        // (matches Go's post-migration shape:
        // `../go-algorand/ledger/store/trackerdb/sqlitedriver/schema.go:970`).
        // Inserting an explicit NULL must fail with a constraint error.
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");
        let _ = SqliteLedger::open_with_prefix(&prefix).expect("open ledger");

        let conn = Connection::open(tracker_path_for_prefix(&prefix)).unwrap();

        // Confirm pragma reports NOT NULL.
        let notnull: i64 = conn
            .query_row_cached(
                "SELECT \"notnull\" FROM pragma_table_info('resources') WHERE name='ctype'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(notnull, 1, "resources.ctype must be NOT NULL (G5)");

        // Confirm default is -1.
        let dflt: String = conn
            .query_row_cached(
                "SELECT dflt_value FROM pragma_table_info('resources') WHERE name='ctype'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(dflt, "-1", "resources.ctype default must be -1 (G5)");

        // Explicit NULL insert is rejected.
        let err = conn
            .execute_cached(
                "INSERT INTO resources (addrid, aidx, data, ctype) VALUES (1, 2, x'00', NULL)",
                [],
            )
            .expect_err("NULL ctype insert must fail");
        let msg = err.to_string();
        assert!(
            msg.to_lowercase().contains("not null") || msg.to_lowercase().contains("constraint"),
            "expected a NOT NULL constraint error, got: {msg}"
        );

        // Inserting without specifying ctype uses the default (-1).
        conn.execute_cached(
            "INSERT INTO resources (addrid, aidx, data) VALUES (1, 2, x'00')",
            [],
        )
        .unwrap();
        let ctype: i64 = conn
            .query_row_cached(
                "SELECT ctype FROM resources WHERE addrid=1 AND aidx=2",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(ctype, -1);
    }

    #[test]
    fn resources_ctype_migration_upgrades_old_shape_db() {
        // G5 — a tracker DB created with the old Rust shape
        // (`ctype INTEGER` nullable) is rebuilt on next open to
        // `ctype INTEGER NOT NULL DEFAULT -1`, and any pre-existing
        // NULL ctype values are backfilled to -1.
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");
        let tracker_path = tracker_path_for_prefix(&prefix);
        let block_path = block_path_for_prefix(&prefix);

        // Seed a tracker DB with the old shape and a row with NULL ctype.
        {
            let conn = Connection::open(&tracker_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE resources (
                    addrid  INTEGER NOT NULL,
                    aidx    INTEGER NOT NULL,
                    data    BLOB    NOT NULL,
                    ctype   INTEGER,
                    PRIMARY KEY (addrid, aidx)
                ) WITHOUT ROWID;",
            )
            .unwrap();
            conn.execute_cached(
                "INSERT INTO resources (addrid, aidx, data, ctype) VALUES (1, 2, x'aa', NULL)",
                [],
            )
            .unwrap();
            conn.execute_cached(
                "INSERT INTO resources (addrid, aidx, data, ctype) VALUES (3, 4, x'bb', 0)",
                [],
            )
            .unwrap();
        }
        // Create the block file the open path expects.
        Connection::open(&block_path).unwrap();

        // Open via the production path — migration runs as part of init.
        let _ = SqliteLedger::open_with_prefix(&prefix).expect("open with migration");

        let conn = Connection::open(&tracker_path).unwrap();

        // Schema now reports NOT NULL.
        let notnull: i64 = conn
            .query_row_cached(
                "SELECT \"notnull\" FROM pragma_table_info('resources') WHERE name='ctype'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(notnull, 1, "ctype must be NOT NULL after migration");

        // The previously-NULL row is now -1; the other row is untouched.
        let row1: i64 = conn
            .query_row_cached(
                "SELECT ctype FROM resources WHERE addrid=1 AND aidx=2",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(row1, -1, "NULL ctype must be backfilled to -1");
        let row2: i64 = conn
            .query_row_cached(
                "SELECT ctype FROM resources WHERE addrid=3 AND aidx=4",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(row2, 0, "non-NULL ctype must be preserved");

        // Idempotent: re-opening doesn't rebuild again or break anything.
        drop(conn);
        let _ = SqliteLedger::open_with_prefix(&prefix).expect("reopen is idempotent");
        let conn = Connection::open(&tracker_path).unwrap();
        let count: i64 = conn
            .query_row_cached("SELECT COUNT(*) FROM resources", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 2);
    }

    #[test]
    fn resources_ctype_migration_refuses_pre_ctype_go_db() {
        // G5 — a tracker DB whose `resources` table predates Go's own
        // ctype migration has no `ctype` column at all. Opening such a
        // DB must refuse with a clear error rather than silently adding
        // the column without backfill: Go's `accountsAddCreatableTypeColumn`
        // populates ctype per row from `assetcreators` + decoded resource
        // blobs, and skipping that step would make existing asset/app
        // rows (which downstream queries filter on `ctype IN (0,1)`)
        // invisible at runtime. The deeper port lives in TASK-109 / G12,
        // which is explicitly out of scope for TASK-104.
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");
        let tracker_path = tracker_path_for_prefix(&prefix);
        let block_path = block_path_for_prefix(&prefix);

        {
            let conn = Connection::open(&tracker_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE resources (
                    addrid  INTEGER NOT NULL,
                    aidx    INTEGER NOT NULL,
                    data    BLOB    NOT NULL,
                    PRIMARY KEY (addrid, aidx)
                ) WITHOUT ROWID;",
            )
            .unwrap();
            conn.execute_cached(
                "INSERT INTO resources (addrid, aidx, data) VALUES (1, 2, x'cc')",
                [],
            )
            .unwrap();
        }
        Connection::open(&block_path).unwrap();

        let err = match SqliteLedger::open_with_prefix(&prefix) {
            Ok(_) => panic!("opening a pre-ctype DB must fail"),
            Err(e) => e,
        };
        let msg = format!("{err}");
        assert!(
            msg.contains("missing the `ctype` column"),
            "error should mention missing ctype column; got: {msg}"
        );
        assert!(
            msg.contains("TASK-109") || msg.contains("G12"),
            "error should point to the G12 follow-up; got: {msg}"
        );
    }

    #[test]
    fn kvstore_null_values_are_normalized_to_empty_blob_on_open() {
        // G13 — Go runs `UPDATE kvstore SET value = '' WHERE value IS NULL`
        // on init (`../go-algorand/ledger/store/trackerdb/sqlitedriver/schema.go:358-362`).
        // A Go-written DB can therefore contain box rows whose `value` is
        // an intentional empty BLOB, but pre-G13 it stored those as NULL.
        // Verify the migration runs at `open` time and is idempotent.
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");
        let tracker_path = tracker_path_for_prefix(&prefix);
        let block_path = block_path_for_prefix(&prefix);

        // Seed a Go-style kvstore with a NULL row and a non-NULL row.
        {
            let conn = Connection::open(&tracker_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE kvstore (key BLOB PRIMARY KEY, value BLOB);
                 INSERT INTO kvstore (key, value) VALUES (x'01', NULL);
                 INSERT INTO kvstore (key, value) VALUES (x'02', x'aabb');",
            )
            .unwrap();
        }
        Connection::open(&block_path).unwrap();

        let _ = SqliteLedger::open_with_prefix(&prefix).expect("open runs migration");

        let conn = Connection::open(&tracker_path).unwrap();
        // NULL row is now empty.
        let v1: Vec<u8> = conn
            .query_row_cached("SELECT value FROM kvstore WHERE key = x'01'", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(v1, Vec::<u8>::new(), "NULL kvstore value must become empty");
        // Non-NULL row is untouched.
        let v2: Vec<u8> = conn
            .query_row_cached("SELECT value FROM kvstore WHERE key = x'02'", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(v2, vec![0xaa, 0xbb], "non-NULL value must be preserved");
        // Marker is persisted so subsequent opens skip the table scan.
        let marker: i64 = conn
            .query_row_cached(
                "SELECT intval FROM catchpointstate WHERE id = 'algod_rust_kvstore_null_norm_v1'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(marker, 1);

        // After the marker is set, a NULL written post-migration is NOT
        // auto-rewritten on reopen — confirming the marker actually
        // gates the UPDATE rather than the UPDATE running unconditionally.
        conn.execute_cached("INSERT INTO kvstore (key, value) VALUES (x'03', NULL)", [])
            .unwrap();
        drop(conn);
        let _ = SqliteLedger::open_with_prefix(&prefix).expect("reopen is idempotent");
        let conn = Connection::open(&tracker_path).unwrap();
        let v3: Option<Vec<u8>> = conn
            .query_row_cached("SELECT value FROM kvstore WHERE key = x'03'", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(
            v3, None,
            "marker must prevent re-scan; post-migration NULLs stay NULL"
        );
    }

    #[test]
    fn chain_metadata_derives_from_latest_block_header_when_no_algod_rust_meta() {
        // G6 part 1 — a Go-generated DB has no `algod_rust_meta` table
        // populated. Verify the runtime falls back to deriving chain
        // metadata from the latest block header instead. We exercise
        // the helper directly (so the test doesn't depend on the
        // genesis-init machinery) plus the production `open` path with
        // an empty meta table.
        use algo_types::BlockHeader;

        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");

        // Synthesize a real msgpack-encoded BlockHeader and write it
        // through the production put_block path. This is the same
        // shape Go's `daemon/algod/api/server/v2` returns when callers
        // ask for `/v2/blocks/{r}`'s header.
        let mut hdr = BlockHeader {
            round: Round(7),
            ..Default::default()
        };
        hdr.genesis_id = "test-net-v1".to_string();
        hdr.genesis_hash = [0xab; 32];
        hdr.current_protocol = "vTest".to_string();
        hdr.fee_sink = Address([0x11; 32]);
        hdr.rewards_pool = Address([0x22; 32]);
        hdr.rewards_level = 100;
        hdr.rewards_rate = 200;
        hdr.rewards_residue = 300;
        hdr.rewards_recalculation_round = Round(400);
        hdr.txn_counter = 12345;
        let hdrdata = rmp_serde::to_vec_named(&hdr).unwrap();

        {
            let mut ledger = SqliteLedger::open_with_prefix(&prefix).expect("open");
            ledger.put_block(7, "vTest", &hdrdata, b"blk").unwrap();
            // Tell the tracker its committed round is 7 (matches Go's
            // `accountsRound`). Derivation deliberately reads from
            // here rather than `MAX(rnd) FROM blockdb.blocks` so
            // archive-ahead-of-tracker DBs don't advance state past
            // the committed round.
            ledger
                .conn
                .execute_cached(
                    "INSERT OR REPLACE INTO acctrounds (id, rnd) VALUES ('acctbase', 7)",
                    [],
                )
                .unwrap();
            // No algod_rust_meta to wipe — G6 part 3 dropped it.
        }

        // Re-open: the runtime must derive from the header now.
        let ledger = SqliteLedger::open_with_prefix(&prefix).expect("reopen");
        assert_eq!(ledger.current_round, Round(7));
        assert_eq!(ledger.genesis_id, "test-net-v1");
        assert_eq!(ledger.genesis_hash, [0xab; 32]);
        assert_eq!(ledger.protocol, "vTest");
        assert_eq!(ledger.fee_sink, Address([0x11; 32]));
        assert_eq!(ledger.rewards_pool, Address([0x22; 32]));
        assert_eq!(ledger.rewards_level, 100);
        assert_eq!(ledger.rewards_rate, 200);
        assert_eq!(ledger.rewards_residue, 300);
        assert_eq!(ledger.rewards_recalculation_round, 400);
        assert_eq!(ledger.txn_counter, 12345);

        // Direct helper coverage: invoke the derivation against the
        // same connection and confirm the shape matches.
        let derived = derive_chain_meta_from_latest_block(&ledger.conn)
            .unwrap()
            .expect("derivation must succeed with a real header");
        assert_eq!(derived.current_round, Round(7));
        assert_eq!(derived.genesis_id, "test-net-v1");
    }

    /// TDD regression for issue #1633: a `SqliteLedger` reopen must never
    /// silently reset an already-committed, non-zero tracker round back to
    /// `Round(0)` just because the matching block header can't be found in
    /// `blockdb.blocks`. Before this fix, `open`/`open_split` treated that
    /// exact condition identically to a genuinely fresh/uninitialized DB
    /// (no `acctrounds` row at all) and zero-defaulted `current_round` --
    /// which is precisely the shape a live catchpoint-catchup reopen (or
    /// any other "acctrounds says N, blockdb.blocks has no row for N"
    /// inconsistency) hit live: the participate ledger's own
    /// `current_round` cache silently landed back at 1 while every other
    /// reader of the same on-disk state (the REST-reported round, in
    /// particular) still correctly reported the real committed round, and
    /// the catchup service then spun forever re-fetching low rounds no
    /// peer could ever supply instead of failing loudly.
    #[test]
    fn open_refuses_to_silently_zero_default_a_committed_nonzero_round_with_missing_header() {
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");

        {
            let ledger = SqliteLedger::open_with_prefix(&prefix).expect("open");
            // Tell the tracker it has already committed round 65_409_680
            // (mirrors a catchpoint import's `initialize_meta_from_catchpoint`
            // seeding `acctrounds.acctbase`), but deliberately never write
            // the matching header into `blockdb.blocks` -- reproducing the
            // exact "tracker round committed, blockdb has no row for it"
            // inconsistency.
            ledger
                .conn
                .execute_cached(
                    "INSERT OR REPLACE INTO acctrounds (id, rnd) VALUES ('acctbase', 65409680)",
                    [],
                )
                .unwrap();
        }

        // Before the fix: this reopen would succeed with
        // `ledger.current_round == Round(0)`, silently losing the
        // already-committed round. After the fix: it must fail loudly
        // instead of guessing.
        let result = SqliteLedger::open_with_prefix(&prefix);
        let err = result.err().expect(
            "reopening a ledger whose tracker round has no matching blockdb header must \
             error instead of silently zero-defaulting current_round",
        );
        let msg = err.to_string();
        assert!(
            msg.contains("65409680") && msg.contains("inconsistency"),
            "expected an error naming the stranded committed round, got: {msg}"
        );
    }

    #[test]
    fn chain_metadata_derivation_uses_tracker_round_not_blockdb_max() {
        // G6 part 1 regression — the block archive is allowed to be
        // ahead of the tracker (sync writes blocks before applying).
        // Derivation must NOT pick up the future header from
        // `MAX(rnd) FROM blockdb.blocks`; that would silently advance
        // `current_round`, rewards state, and `txn_counter` past the
        // committed accountbase round and cause `next_round()` to skip
        // the next real block.
        use algo_types::BlockHeader;

        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");

        // Round 3: the committed tracker round.
        let mut committed = BlockHeader {
            round: Round(3),
            ..Default::default()
        };
        committed.current_protocol = "vCommitted".to_string();
        committed.txn_counter = 33;
        let committed_bytes = rmp_serde::to_vec_named(&committed).unwrap();

        // Round 5: a future block already in the archive but not yet
        // applied by the tracker.
        let mut future = BlockHeader {
            round: Round(5),
            ..Default::default()
        };
        future.current_protocol = "vFuture".to_string();
        future.txn_counter = 999;
        let future_bytes = rmp_serde::to_vec_named(&future).unwrap();

        {
            let mut ledger = SqliteLedger::open_with_prefix(&prefix).expect("open");
            ledger
                .put_block(3, "vCommitted", &committed_bytes, b"b3")
                .unwrap();
            ledger
                .put_block(5, "vFuture", &future_bytes, b"b5")
                .unwrap();
            ledger
                .conn
                .execute_cached(
                    "INSERT OR REPLACE INTO acctrounds (id, rnd) VALUES ('acctbase', 3)",
                    [],
                )
                .unwrap();
            // algod_rust_meta no longer exists (G6 part 3).
        }

        let ledger = SqliteLedger::open_with_prefix(&prefix).expect("reopen");
        assert_eq!(ledger.current_round, Round(3), "must use tracker round");
        assert_eq!(ledger.protocol, "vCommitted");
        assert_eq!(ledger.txn_counter, 33);
    }

    /// Issue #1654: go encodes a zero-balance, unfrozen asset holding (and an
    /// app opt-in with empty local state) as a resource blob with only the
    /// `y` flags (4 = EmptyAsset, 8 = EmptyApp) -- it must still read back as
    /// a holding, otherwise the first transfer into a freshly opted-in
    /// account is rejected ("receiver has no holding ... not opted in").
    #[test]
    fn inspect_resource_blob_treats_empty_asset_and_app_flags_as_holdings() {
        // {"y": 4}
        let empty_asset = [0x81, 0xa1, b'y', 0x04];
        let meta = inspect_resource_blob(&empty_asset);
        assert!(meta.has_holding && !meta.has_ownership);
        assert_eq!(decode_asset_holding(&empty_asset).unwrap().amount, 0);
        // {"y": 8}
        assert!(inspect_resource_blob(&[0x81, 0xa1, b'y', 0x08]).has_holding);
        // {"y": 6}: owns an (all-zero-params) asset and holds it.
        let m = inspect_resource_blob(&[0x81, 0xa1, b'y', 0x06]);
        assert!(m.has_holding && m.has_ownership);
        // {"y": 5}: EmptyAsset marker but NotHolding -> no holding.
        assert!(!inspect_resource_blob(&[0x81, 0xa1, b'y', 0x05]).has_holding);
    }

    #[test]
    fn last_committed_round_reads_acctrounds_when_meta_is_empty() {
        // G6 part 1 regression — `last_committed_round` previously
        // read only `algod_rust_meta.current_round`. On a Go-generated
        // DB (empty meta, populated `acctrounds`) it returned None and
        // `reconcile_cross_file` would mis-classify the DB as Empty.
        // Verify the new max(acctrounds, meta) path returns the
        // tracker round.
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");
        {
            let mut ledger = SqliteLedger::open_with_prefix(&prefix).expect("open");
            ledger.put_block(42, "v41", b"hdr", b"blk").unwrap();
            ledger
                .conn
                .execute_cached(
                    "INSERT OR REPLACE INTO acctrounds (id, rnd) VALUES ('acctbase', 42)",
                    [],
                )
                .unwrap();
            // algod_rust_meta no longer exists (G6 part 3).
        }
        let ledger = SqliteLedger::open_with_prefix(&prefix).expect("reopen");
        assert_eq!(ledger.last_committed_round().unwrap(), Some(42));
    }

    #[test]
    fn chain_metadata_does_not_regress_when_rust_apply_advances_past_acctrounds() {
        // G6 part 1 regression — Rust's `commit_block` writes
        // `current_round` to `algod_rust_meta` but does NOT update
        // `acctrounds.acctbase` (that's a writer-side change deferred
        // to a later G6 task). After a catchpoint import (which seeds
        // `acctrounds` at the catchpoint round) followed by applying
        // additional blocks, reopen would regress `current_round`
        // back to the catchpoint round if derivation trusted
        // `acctrounds` alone. We instead take the max of acctrounds
        // and the meta cache.
        use algo_types::BlockHeader;

        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");

        // Catchpoint round 100; Rust then applies blocks up to 103.
        let mut hdr100 = BlockHeader {
            round: Round(100),
            ..Default::default()
        };
        hdr100.current_protocol = "vCatchpoint".to_string();
        hdr100.txn_counter = 100;
        let hdr100_bytes = rmp_serde::to_vec_named(&hdr100).unwrap();
        let mut hdr103 = BlockHeader {
            round: Round(103),
            ..Default::default()
        };
        hdr103.current_protocol = "vApplied".to_string();
        hdr103.txn_counter = 103;
        let hdr103_bytes = rmp_serde::to_vec_named(&hdr103).unwrap();

        {
            let mut ledger = SqliteLedger::open_with_prefix(&prefix).expect("open");
            ledger
                .put_block(100, "vCatchpoint", &hdr100_bytes, b"b100")
                .unwrap();
            ledger
                .put_block(103, "vApplied", &hdr103_bytes, b"b103")
                .unwrap();
            // Post-G6-part-3 invariant: apply mirrors current_round
            // into acctrounds.acctbase on every commit_block, so by
            // the time we reopen the row already points at 103.
            ledger
                .conn
                .execute_cached(
                    "INSERT OR REPLACE INTO acctrounds (id, rnd) VALUES ('acctbase', 103)",
                    [],
                )
                .unwrap();
        }

        let ledger = SqliteLedger::open_with_prefix(&prefix).expect("reopen");
        assert_eq!(ledger.current_round, Round(103));
        assert_eq!(ledger.protocol, "vApplied");
        assert_eq!(ledger.txn_counter, 103);
    }

    #[test]
    fn algod_rust_meta_retire_migrates_round_into_acctrounds_and_drops_table() {
        // G6 part 3 — a DB initialized by a pre-G6-part-3 binary has
        // `algod_rust_meta.current_round` populated but no
        // `acctrounds.acctbase` (Rust's apply path never mirrored the
        // round across). Reopen must:
        //   1. Copy `current_round` from the legacy table into
        //      `acctrounds.acctbase` so derivation has a tracker round.
        //   2. Drop the legacy table so subsequent reopens never see it.
        // Idempotent: re-opening after the migration is a no-op.
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");
        let tracker_path = tracker_path_for_prefix(&prefix);
        let block_path = block_path_for_prefix(&prefix);

        // Synthesize a real header at round 57 so derivation succeeds
        // once the migration has populated acctrounds.
        let mut hdr = algo_types::BlockHeader {
            round: Round(57),
            ..Default::default()
        };
        hdr.current_protocol = "vLegacy".to_string();
        hdr.txn_counter = 57_000;
        let hdrdata = rmp_serde::to_vec_named(&hdr).unwrap();

        {
            let mut ledger = SqliteLedger::open_with_prefix(&prefix).expect("open");
            ledger.put_block(57, "vLegacy", &hdrdata, b"blk").unwrap();
            // Seed the legacy table as a pre-G6-part-3 binary would.
            ledger
                .conn
                .execute_batch(
                    "CREATE TABLE algod_rust_meta (
                         key   TEXT PRIMARY KEY,
                         value BLOB
                     );",
                )
                .unwrap();
            ledger
                .conn
                .execute_cached(
                    "INSERT INTO algod_rust_meta (key, value) VALUES ('current_round', ?1)",
                    params![57u64.to_le_bytes().to_vec()],
                )
                .unwrap();
            // Explicitly clear acctrounds — the migration must repopulate it.
            ledger
                .conn
                .execute_cached("DELETE FROM acctrounds WHERE id = 'acctbase'", [])
                .unwrap();
        }

        let ledger = SqliteLedger::open_with_prefix(&prefix).expect("reopen runs migration");
        assert_eq!(ledger.current_round, Round(57));
        assert_eq!(ledger.protocol, "vLegacy");
        assert_eq!(ledger.txn_counter, 57_000);

        let conn = Connection::open(&tracker_path).unwrap();
        // Legacy table is gone.
        let table_exists: bool = conn
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='algod_rust_meta')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!table_exists, "algod_rust_meta must be dropped");
        // Tracker round was migrated.
        let acctbase: i64 = conn
            .query_row_cached(
                "SELECT rnd FROM acctrounds WHERE id = 'acctbase'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(acctbase, 57);

        // Idempotent: reopen again still works.
        drop(conn);
        let _ = SqliteLedger::open_with_prefix(&prefix).expect("idempotent reopen");
        let _ = block_path;
    }

    #[test]
    fn pre_v3_tracker_db_is_refused_with_structured_error() {
        // G12 (TASK-109) — a tracker DB with the pre-v3 shape
        // (`accountbase` table present in its legacy
        // `address PRIMARY KEY, data BLOB` shape, no `resources`)
        // must be refused at open time. The Rust port of
        // `performResourceTableMigration` is a future task; until
        // then, silently coexisting an empty `resources` table with
        // the legacy single-blob `accountbase` would strand the
        // embedded asset/app data and corrupt downstream lookups.
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");
        let tracker_path = tracker_path_for_prefix(&prefix);
        let block_path = block_path_for_prefix(&prefix);

        // Seed the pre-v3 tracker shape directly — only the
        // table-name signals the refusal check uses, not the row
        // bytes. Note the legacy two-column shape (no `addrid`, no
        // `normalizedonlinebalance`) — what Go's
        // `performResourceTableMigration` migrates AWAY from.
        {
            let conn = Connection::open(&tracker_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE accountbase (
                     address BLOB PRIMARY KEY,
                     data    BLOB
                 );",
            )
            .unwrap();
        }
        // The block file must exist or the ATTACH step fails for a
        // reason unrelated to G12.
        Connection::open(&block_path).unwrap();

        let err = match SqliteLedger::open_with_prefix(&prefix) {
            Ok(_) => panic!("opening a pre-v3 tracker DB must fail"),
            Err(e) => e,
        };
        let msg = format!("{err}");
        assert!(
            msg.contains("pre-v3 tracker DB detected"),
            "error must name the detection signal; got: {msg}"
        );
        assert!(
            msg.contains("TASK-109") || msg.contains("G12"),
            "error must point at the follow-up task; got: {msg}"
        );

        // The legacy table is left in place so operators can
        // downgrade or feed the DB through a pre-port Go binary.
        let conn = Connection::open(&tracker_path).unwrap();
        let still_exists: bool = conn
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='accountbase')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            still_exists,
            "legacy accountbase must be preserved when open is refused"
        );
        // And `resources` must NOT have been silently created by
        // `SCHEMA_TRACKER_SQL` after the refusal — refusal MUST
        // happen before schema creation.
        let resources_created: bool = conn
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='resources')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            !resources_created,
            "schema creation must not run after refusal; an empty `resources` \
             coexisting with the legacy accountbase is the corruption we're \
             preventing"
        );
    }

    #[test]
    fn pre_v3_check_does_not_block_fresh_or_v3_dbs() {
        // G12 sanity — a fresh DB has neither `accountbase` nor
        // `resources` yet; the check must be a no-op so schema
        // creation runs and both tables come into existence. A
        // post-migration v3+ DB has both tables; the check must also
        // accept that.
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");

        // Fresh open creates both tables.
        {
            let ledger = SqliteLedger::open_with_prefix(&prefix).expect("fresh open");
            for t in ["accountbase", "resources"] {
                let present: bool = ledger
                    .conn
                    .query_row_cached(
                        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
                        [t],
                        |row| row.get(0),
                    )
                    .unwrap();
                assert!(present, "{t} must exist after fresh open");
            }
        }

        // Reopen the same DB — both tables exist now, refusal must
        // not trigger.
        let _ = SqliteLedger::open_with_prefix(&prefix).expect("v3+ reopen");
    }

    #[test]
    fn flush_chain_state_synthesizes_header_for_genesis_round_zero() {
        // G6 part 3 regression — genesis seeding (relay first-boot)
        // calls `begin_block` → populate_store → `commit_block` at
        // round 0 without ever calling `put_block`. Without a
        // recoverable header, the chain meta (genesis_id, protocol,
        // fee_sink, rewards_pool) would be lost on next restart.
        // `flush_chain_state` must synthesize a round-0 header from
        // the in-memory state.
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");
        {
            let mut ledger = SqliteLedger::open_with_prefix(&prefix).expect("open");
            ledger.set_genesis_id("test-genesis".to_string());
            ledger.set_genesis_hash([0x77; 32]);
            ledger.set_protocol("vGenesis".to_string());
            ledger.set_fee_sink(Address([0x11; 32]));
            ledger.set_rewards_pool(Address([0x22; 32]));
            ledger.set_current_round(Round(0));
            // Mirror the genesis-seed flow: begin/commit without put_block.
            ledger.begin_block().unwrap();
            ledger.commit_block().unwrap();
        }

        let ledger = SqliteLedger::open_with_prefix(&prefix).expect("reopen");
        assert_eq!(ledger.current_round, Round(0));
        assert_eq!(ledger.genesis_id, "test-genesis");
        assert_eq!(ledger.genesis_hash, [0x77; 32]);
        assert_eq!(ledger.protocol, "vGenesis");
        assert_eq!(ledger.fee_sink, Address([0x11; 32]));
        assert_eq!(ledger.rewards_pool, Address([0x22; 32]));
    }

    #[test]
    fn algod_rust_meta_retire_allows_drop_when_legacy_round_is_zero_genesis() {
        // G6 part 3 regression — a genesis-initialized pre-G6-part-3
        // DB writes `current_round = 0` to the legacy cache before
        // any block lands in `blockdb.blocks`. The retirement check
        // must NOT treat that as a "committed round to protect"
        // (there is no committed state) and must allow the drop.
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");

        {
            let ledger = SqliteLedger::open_with_prefix(&prefix).expect("open");
            ledger
                .conn
                .execute_batch(
                    "CREATE TABLE algod_rust_meta (
                         key   TEXT PRIMARY KEY,
                         value BLOB
                     );",
                )
                .unwrap();
            // Genesis init wrote current_round = 0 (LE bytes); other
            // genesis fields would normally also be present but the
            // round check is what gates the refusal.
            ledger
                .conn
                .execute_cached(
                    "INSERT INTO algod_rust_meta (key, value) VALUES ('current_round', ?1)",
                    params![0u64.to_le_bytes().to_vec()],
                )
                .unwrap();
        }

        // Reopen must succeed (not refuse) and the legacy table must
        // be dropped — there's nothing committed to recover.
        let _ = SqliteLedger::open_with_prefix(&prefix).expect("reopen succeeds on genesis-only");
        let conn = Connection::open(tracker_path_for_prefix(&prefix)).unwrap();
        let still_exists: bool = conn
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='algod_rust_meta')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!still_exists, "genesis-only legacy meta must be dropped");
    }

    #[test]
    fn reconcile_cross_file_treats_synthesized_catchpoint_row_as_catchpoint_only() {
        // G6 part 3 regression — `initialize_meta_from_catchpoint`
        // seeds `blockdb.blocks` with a header-only row (empty
        // `blkdata`) so `derive_chain_meta_from_latest_block` can
        // recover chain meta before lookback download completes. The
        // safety gate `reconcile_cross_file` must NOT count that
        // synthesized row as a real block — otherwise relay / follow
        // / participate paths would skip lookback coverage checks on
        // a ledger that has no archived history.
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");
        let ledger = SqliteLedger::open_with_prefix(&prefix).unwrap();

        // Simulate the post-cutover state: acctrounds + synthesized
        // header at round 1000, no payload.
        let mut hdr = algo_types::BlockHeader {
            round: Round(1000),
            ..Default::default()
        };
        hdr.current_protocol = "vSynth".to_string();
        let hdrdata = rmp_serde::to_vec_named(&hdr).unwrap();
        ledger
            .conn
            .execute_cached(
                "INSERT INTO blockdb.blocks (rnd, proto, hdrdata, blkdata) \
                 VALUES (?1, ?2, ?3, ?4)",
                params![1000i64, "vSynth", hdrdata, &[] as &[u8]],
            )
            .unwrap();
        ledger
            .conn
            .execute_cached(
                "INSERT OR REPLACE INTO acctrounds (id, rnd) VALUES ('acctbase', 1000)",
                [],
            )
            .unwrap();

        assert_eq!(
            ledger.reconcile_cross_file().unwrap(),
            CrossFileState::CatchpointOnly {
                tracker_round: 1000
            },
            "synthesized header (empty blkdata) must not count as a real block"
        );
        assert_eq!(
            ledger.max_block_round_in_blockdb().unwrap(),
            None,
            "max_block_round must ignore synthesized rows"
        );

        // Once lookback writes a real payload, the state flips.
        ledger
            .conn
            .execute_cached(
                "UPDATE blockdb.blocks SET blkdata = ?1 WHERE rnd = 1000",
                params![b"realblock".as_ref()],
            )
            .unwrap();
        assert_eq!(
            ledger.reconcile_cross_file().unwrap(),
            CrossFileState::Consistent { round: 1000 }
        );
        assert_eq!(ledger.max_block_round_in_blockdb().unwrap(), Some(1000));
    }

    #[test]
    fn algod_rust_meta_retire_refuses_when_block_header_is_missing() {
        // G6 part 3 regression — if the legacy `algod_rust_meta` had a
        // committed round but `blockdb.blocks` doesn't have the
        // corresponding header (e.g. a previous put_block was lost as
        // a warning rather than committed), dropping the legacy
        // cache would regress startup to zero-defaults. The migration
        // must refuse instead.
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");

        {
            let ledger = SqliteLedger::open_with_prefix(&prefix).expect("open");
            ledger
                .conn
                .execute_batch(
                    "CREATE TABLE algod_rust_meta (
                         key   TEXT PRIMARY KEY,
                         value BLOB
                     );",
                )
                .unwrap();
            // current_round=99 in the legacy cache, but no block at 99.
            ledger
                .conn
                .execute_cached(
                    "INSERT INTO algod_rust_meta (key, value) VALUES ('current_round', ?1)",
                    params![99u64.to_le_bytes().to_vec()],
                )
                .unwrap();
        }

        let err = match SqliteLedger::open_with_prefix(&prefix) {
            Ok(_) => panic!("reopen must refuse to drop the cache without a header"),
            Err(e) => e,
        };
        let msg = format!("{err}");
        assert!(
            msg.contains("algod_rust_meta retirement aborted"),
            "expected refusal message; got: {msg}"
        );

        // Legacy table is still present so the operator can
        // downgrade or fix the gap.
        let conn = Connection::open(tracker_path_for_prefix(&prefix)).unwrap();
        let still_exists: bool = conn
            .query_row_cached(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='algod_rust_meta')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            still_exists,
            "algod_rust_meta must be preserved when migration refuses"
        );
    }

    #[test]
    fn kvstore_normalization_coerces_go_text_empty_to_blob() {
        // G13 regression — a DB previously migrated by Go has
        // `kvstore.value = ''` for old NULLs, which SQLite stores as
        // TEXT (not BLOB). Rust's `row.get::<_, Vec<u8>>` rejects TEXT,
        // so the Rust open must coerce those values to BLOB empty
        // before stamping the migration marker (otherwise the marker
        // would permanently skip the repair).
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");
        let tracker_path = tracker_path_for_prefix(&prefix);
        let block_path = block_path_for_prefix(&prefix);

        {
            let conn = Connection::open(&tracker_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE kvstore (key BLOB PRIMARY KEY, value BLOB);
                 INSERT INTO kvstore (key, value) VALUES (x'01', NULL);
                 INSERT INTO kvstore (key, value) VALUES (x'02', x'aabb');
                 -- Replay Go's `performKVStoreNullBlobConversion`
                 -- exactly, leaving an empty-TEXT value behind.
                 UPDATE kvstore SET value = '' WHERE value IS NULL;",
            )
            .unwrap();
            // Sanity check: the seeded value really is TEXT.
            let stored_type: String = conn
                .query_row_cached(
                    "SELECT typeof(value) FROM kvstore WHERE key = x'01'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(stored_type, "text");
        }
        Connection::open(&block_path).unwrap();

        let _ = SqliteLedger::open_with_prefix(&prefix).expect("open runs migration");

        let conn = Connection::open(&tracker_path).unwrap();
        // Empty TEXT was coerced to empty BLOB.
        let stored_type: String = conn
            .query_row_cached(
                "SELECT typeof(value) FROM kvstore WHERE key = x'01'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stored_type, "blob");
        let v1: Vec<u8> = conn
            .query_row_cached("SELECT value FROM kvstore WHERE key = x'01'", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(v1, Vec::<u8>::new());
        // Non-empty values are still untouched.
        let v2: Vec<u8> = conn
            .query_row_cached("SELECT value FROM kvstore WHERE key = x'02'", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(v2, vec![0xaa, 0xbb]);
    }

    #[test]
    fn catchpointresources_ctype_matches_live_resources_shape() {
        // G5 — `catchpointresources` is renamed over `resources` by the
        // catchpoint cutover, so its `ctype` declaration must match the
        // live shape. Verified by initializing a connection with the
        // catchpoint-staging DDL (which lives in a separate constant)
        // and checking pragma reports NOT NULL.
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(CATCHPOINT_STAGING_TABLES_SQL).unwrap();
        let notnull: i64 = conn
            .query_row_cached(
                "SELECT \"notnull\" FROM pragma_table_info('catchpointresources') WHERE name='ctype'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            notnull, 1,
            "catchpointresources.ctype must be NOT NULL (matches live resources)"
        );
    }

    #[test]
    fn open_path_accepts_legacy_sqlite_suffix_and_persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        // Pass a legacy `.sqlite` path; `open` derives the prefix.
        let legacy = dir.path().join("ledger.sqlite");

        {
            let mut ledger = SqliteLedger::open(&legacy).expect("open legacy");
            ledger.put_block(42, "v41", b"hdr", b"blk").unwrap();
            ledger.put_block_cert(42, b"cert").unwrap();
        }

        // Reopen via the bare prefix — block data round-trips.
        let prefix = dir.path().join("ledger");
        let ledger = SqliteLedger::open_with_prefix(&prefix).expect("reopen prefix");

        assert_eq!(
            ledger.get_block_data(42).unwrap().as_deref(),
            Some(b"blk".as_ref())
        );
        assert_eq!(
            ledger.get_block_header_data(42).unwrap().as_deref(),
            Some(b"hdr".as_ref())
        );
        assert_eq!(
            ledger.get_block_cert(42).unwrap().as_deref(),
            Some(b"cert".as_ref())
        );
    }

    /// TestArchivalCreatables (`ledger/archival_test.go`): go's version
    /// restarts a live tracker DB in-process and re-verifies the
    /// asset/app creatable index survives. algod-rust has no equivalent of
    /// go's in-memory tracker-restart harness, but `SqliteLedger` genuinely
    /// persists to disk, so closing and reopening a real file-backed
    /// `SqliteLedger` (not a catchpoint export/import round trip, which
    /// `export_then_import_round_trips_state_and_label`/
    /// `test_creator_table_population` already cover) is the closer
    /// equivalent of "restart" available here: it exercises the on-disk
    /// `assetcreators`/`resources` tables directly, without going through
    /// the catchpoint fixture machinery at all.
    #[test]
    fn creatable_index_survives_file_backed_close_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");
        let creator = Address([21u8; 32]);

        {
            let mut ledger = SqliteLedger::open_with_prefix(&prefix).expect("open");
            ledger.set_account(&creator, AccountData::default());
            ledger.set_asset_params(
                150,
                AssetParamsRecord {
                    params: AssetParams {
                        total: 42,
                        unit_name: b"ARC".to_vec(),
                        ..Default::default()
                    },
                    creator,
                },
            );
            ledger.set_app_params(
                250,
                AppParams {
                    creator,
                    approval_program: vec![0x06],
                    clear_state_program: vec![0x06],
                    ..Default::default()
                },
            );
            // Falls out of scope here -- an in-process "restart".
        }

        let ledger = SqliteLedger::open_with_prefix(&prefix).expect("reopen");

        let asset = ledger
            .get_asset_params(150)
            .expect("asset creatable index must survive close/reopen");
        assert_eq!(asset.creator, creator);
        assert_eq!(asset.params.total, 42);
        assert_eq!(asset.params.unit_name, b"ARC");

        let apps_by_creator = ledger.app_params_created_by(&creator);
        assert_eq!(
            apps_by_creator.len(),
            1,
            "app creatable index must survive close/reopen"
        );
        assert_eq!(apps_by_creator[0].approval_program, vec![0x06]);
    }

    #[test]
    fn reconcile_cross_file_distinguishes_empty_consistent_catchpoint_and_block_behind() {
        // Empty DB: both tracker and blockdb are bare. Should report Empty.
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");
        let mut ledger = SqliteLedger::open_with_prefix(&prefix).unwrap();
        assert_eq!(
            ledger.reconcile_cross_file().unwrap(),
            CrossFileState::Empty
        );

        // Consistent: tracker advanced to round 5 and blockdb has a row
        // for round 5.
        ledger.put_block(5, "v41", b"hdr", b"blk").unwrap();
        ledger
            .conn
            .execute_cached(
                "INSERT OR REPLACE INTO acctrounds (id, rnd) VALUES ('acctbase', 5)",
                [],
            )
            .unwrap();
        assert_eq!(
            ledger.reconcile_cross_file().unwrap(),
            CrossFileState::Consistent { round: 5 }
        );

        // Split-commit gap: bump tracker to round 7 without adding the
        // matching blockdb row, but leave the round-5 row in place. This
        // is the post-crash shape we must catch.
        ledger
            .conn
            .execute_cached(
                "INSERT OR REPLACE INTO acctrounds (id, rnd) VALUES ('acctbase', 7)",
                [],
            )
            .unwrap();
        assert_eq!(
            ledger.reconcile_cross_file().unwrap(),
            CrossFileState::BlockBehind {
                tracker_round: 7,
                block_max_round: 5,
            }
        );

        // Catchpoint-only: blockdb fully empty but tracker has a round.
        // Legitimate shape right after `catchpoint import`; reported
        // distinctly so callers can opt in (sync proceeds, relay
        // refuses).
        ledger
            .conn
            .execute_cached("DELETE FROM blockdb.blocks", [])
            .unwrap();
        assert_eq!(
            ledger.reconcile_cross_file().unwrap(),
            CrossFileState::CatchpointOnly { tracker_round: 7 }
        );

        // Tracker behind blockdb (block stored before tracker apply
        // commits — transient sync state): still Consistent.
        ledger.put_block(10, "v41", b"hdr", b"blk").unwrap();
        ledger
            .conn
            .execute_cached(
                "INSERT OR REPLACE INTO acctrounds (id, rnd) VALUES ('acctbase', 8)",
                [],
            )
            .unwrap();
        assert_eq!(
            ledger.reconcile_cross_file().unwrap(),
            CrossFileState::Consistent { round: 8 }
        );

        // Tracker-round row present even though it isn't the max
        // (pruning case): Consistent — the hazard is about the exact
        // tracker-round row, not the max.
        ledger.put_block(8, "v41", b"hdr", b"blk").unwrap();
        assert_eq!(
            ledger.reconcile_cross_file().unwrap(),
            CrossFileState::Consistent { round: 8 }
        );
    }

    #[test]
    fn open_split_with_go_style_paths_reads_back_blocks_and_accounts() {
        // Simulates the manual smoke test in the TASK-100 acceptance criteria:
        // a Go-style tracker.sqlite + block.sqlite pair is present in a tmp
        // dir; we point algod-rust at it and verify both schemas are
        // accessible. (A real Go-generated DB carries production data; here
        // we just verify the layout/wiring.)
        let dir = tempfile::tempdir().unwrap();
        let tracker = dir.path().join("ledger.tracker.sqlite");
        let block = dir.path().join("ledger.block.sqlite");

        let mut ledger =
            SqliteLedger::open_split(&tracker, &block, Some(dir.path().join("ledger")))
                .expect("open split");
        ledger.put_block(1, "v41", b"hdr1", b"blk1").unwrap();
        ledger.put_block(2, "v41", b"hdr2", b"blk2").unwrap();

        // latest_round / get_block_data / get_block_header_data all work.
        assert_eq!(
            ledger.get_block_data(1).unwrap().as_deref(),
            Some(b"blk1".as_ref())
        );
        assert_eq!(
            ledger.get_block_header_data(2).unwrap().as_deref(),
            Some(b"hdr2".as_ref())
        );

        // Confirm the two files actually exist where we expect.
        assert!(tracker.exists());
        assert!(block.exists());
    }

    // ---------------------------------------------------------------------
    // knock_offline_lists (issues #526, #845, #1795): proposal-side expired /
    // absent computation, mirroring go-algorand's
    // generateKnockOfflineAccountsList.
    // ---------------------------------------------------------------------

    fn consensus_v41() -> algo_types::ConsensusParams {
        algo_types::consensus::consensus_params_for_version(algo_types::CONSENSUS_V41)
            .expect("v41 consensus params")
    }

    fn lists(
        ledger: &SqliteLedger,
        round: u64,
        consensus: &algo_types::ConsensusParams,
        exclude: &std::collections::HashSet<Address>,
        touched: &[Address],
    ) -> crate::apply::KnockOfflineLists {
        crate::apply::knock_offline_lists(ledger, round, consensus, exclude, touched)
    }

    fn absent_acct(last_heartbeat: u64) -> AccountData {
        AccountData {
            micro_algos: 5_000_000,
            status: AccountStatus::Online,
            incentive_eligible: true,
            last_heartbeat,
            vote_id: Some([7u8; 32]),
            vote_last_valid: 1_000_000,
            ..AccountData::default()
        }
    }

    /// Set `acct` and seed the `onlineaccounts` row go would hold for it at
    /// the balance round (0 for the round-101 queries below).
    fn set_online(ledger: &mut SqliteLedger, addr: &Address, acct: AccountData) {
        ledger.set_account(addr, acct.clone());
        ledger.put_online_account_at_round(addr, 0, &acct).unwrap();
        // The balance-round header the lookups read the rewards level from.
        ledger.put_block_header_fixture(0, 0).unwrap();
    }

    fn keyed_acct(status: AccountStatus, vote_last_valid: u64) -> AccountData {
        AccountData {
            micro_algos: 5_000_000,
            status,
            vote_id: Some([7u8; 32]),
            vote_last_valid,
            ..AccountData::default()
        }
    }

    #[test]
    fn absent_candidates_includes_genuinely_absent_online_account() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([9u8; 32]);
        set_online(&mut ledger, &addr, absent_acct(1));
        ledger.put_online_supply_at_round(0, 5_000_000).unwrap();

        // Single online account: the lookback total equals its own stake, so
        // is_absent's allowable_lag is exactly ABSENT_FACTOR (20).
        // last_seen(1) + 20 = 21 < 101.
        let l = lists(&ledger, 101, &consensus_v41(), &Default::default(), &[]);
        assert_eq!(l.absent, vec![addr]);
    }

    /// go's `LookupAgreement(balanceRound, addr)` has no row for an account
    /// that went online after the balance round: stake 0, never absent.
    #[test]
    fn absent_candidates_ignore_an_account_that_went_online_after_the_balance_round() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([9u8; 32]);
        let acct = absent_acct(1);
        ledger.set_account(&addr, acct.clone());
        // Its only history row is at round 50; round 101's balance round is 0.
        ledger
            .put_online_account_at_round(&addr, 50, &acct)
            .unwrap();
        ledger.put_online_supply_at_round(0, 5_000_000).unwrap();

        let l = lists(&ledger, 101, &consensus_v41(), &Default::default(), &[]);
        assert!(l.absent.is_empty());
        assert_eq!(
            ledger.voter_agreement_data_at_round(0, &addr).unwrap(),
            crate::store_trait::VoterAgreementData::default(),
            "no row at or before the round: empty OnlineAccountData"
        );
    }

    /// go's `VotingStake()` is `MicroAlgosWithRewards`: the historical row's
    /// balance with the rewards pending at the lookup round folded in.
    #[test]
    fn lookback_voting_stake_includes_pending_rewards() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([9u8; 32]);
        let mut acct = absent_acct(1);
        acct.micro_algos = 10_000_000_000; // 10_000 reward units
        acct.rewards_base = 100;
        ledger.set_account(&addr, acct.clone());
        ledger.put_online_account_at_round(&addr, 0, &acct).unwrap();
        ledger.put_block_header_fixture(0, 125).unwrap(); // 25 levels * 10_000 units
        assert_eq!(
            ledger
                .voter_agreement_data_at_round(0, &addr)
                .unwrap()
                .micro_algos,
            10_000_250_000
        );
        // No change at the account's own level, and no wrap-around for an
        // older lookup level.
        ledger.put_block_header_fixture(0, 100).unwrap();
        ledger.rewards_cache.put(u64::MAX, 0); // drop any cached level for round 0
        assert_eq!(
            ledger
                .voter_agreement_data_at_round(0, &addr)
                .unwrap()
                .micro_algos,
            10_000_000_000
        );
        ledger.put_block_header_fixture(0, 50).unwrap();
        ledger.rewards_cache.put(u64::MAX, 0);
        assert_eq!(
            ledger
                .voter_agreement_data_at_round(0, &addr)
                .unwrap()
                .micro_algos,
            10_000_000_000
        );
    }

    /// Without a per-round supply snapshot at the balance round the total is
    /// derived from the `onlineaccounts` history -- the same rows the
    /// per-account stake comes from -- never from today's aggregate, so the
    /// lag test stays decidable and on one time basis.
    #[test]
    fn absent_candidates_derive_the_total_from_history_without_a_snapshot() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let absent = Address([9u8; 32]);
        let expired = Address([8u8; 32]);
        set_online(&mut ledger, &absent, absent_acct(1));
        set_online(&mut ledger, &expired, keyed_acct(AccountStatus::Online, 50));
        // Today's aggregate says 500M: lag 2000 would hide the account.
        ledger
            .put_account_totals_seed(500_000_000, 0, 0, 0, 0, 0)
            .unwrap();
        // Derived total = 5M + 5M: lag 20 * 10M / 5M = 40 < 100 quiet rounds.
        let l = lists(&ledger, 101, &consensus_v41(), &Default::default(), &[]);
        assert_eq!(l.absent, vec![absent]);
        assert_eq!(l.expired, vec![expired]);
    }

    /// With no snapshot and no history the total cannot be determined on the
    /// historical basis: the lag test is skipped (nobody absent) while expiry,
    /// which needs no stake, still works.
    #[test]
    fn absent_candidates_skip_the_lag_test_when_the_total_is_not_derivable() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let absent = Address([9u8; 32]);
        let expired = Address([8u8; 32]);
        ledger.set_account(&absent, absent_acct(1));
        ledger.set_account(&expired, keyed_acct(AccountStatus::Online, 50));
        ledger
            .put_account_totals_seed(10_000_000, 0, 0, 0, 0, 0)
            .unwrap();
        assert!(ledger.balance_round_total_online_stake(0, 101).is_err());
        let l = lists(&ledger, 101, &consensus_v41(), &Default::default(), &[]);
        assert!(l.absent.is_empty());
        assert_eq!(l.expired, vec![expired]);
    }

    /// Evidence for the strict no-fallback lookback: an account that is online
    /// in the genesis allocation and never changes afterwards has an
    /// `onlineaccounts` row (written by `commit_block`'s
    /// `record_online_account_history` for every account touched since
    /// `begin_block`, which includes the genesis `set_account`s), so it has
    /// its real stake at any later balance round, exactly like go's genesis
    /// rows. Mirrors `seed_ledger_from_genesis`: begin_block, populate,
    /// put_block(0), commit_block.
    #[test]
    fn genesis_online_account_that_never_changes_has_its_stake_at_the_balance_round() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let header_bytes = |round: u64| {
            let b = algo_types::Block {
                round: Round(round),
                ..algo_types::Block::default()
            };
            algo_codec::canonical_encode_block_header_from_block(&b)
        };
        let addr = Address([9u8; 32]);
        ledger.begin_block().unwrap();
        ledger.set_account(&addr, absent_acct(0));
        ledger
            .put_block(0, "proto", &header_bytes(0), b"blk0")
            .unwrap();
        ledger.commit_block().unwrap();
        // Later rounds that never touch the account.
        for r in 1..=5u64 {
            ledger.begin_block().unwrap();
            ledger
                .put_block(r, "proto", &header_bytes(r), b"blk")
                .unwrap();
            ledger.set_current_round(Round(r));
            ledger.commit_block().unwrap();
        }
        for round in [0u64, 3, 5] {
            assert_eq!(
                ledger
                    .voter_agreement_data_at_round(round, &addr)
                    .unwrap()
                    .micro_algos,
                5_000_000,
                "round {round}"
            );
        }
    }

    /// The balance-round total is forwarded by every `LedgerStore` wrapper, so
    /// a wrapper cannot silently change or disable absence listing.
    #[test]
    fn balance_round_total_is_forwarded_by_the_store_wrappers() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        set_online(&mut ledger, &Address([9u8; 32]), absent_acct(1));
        // Derived from history (no snapshot): 5M.
        assert_eq!(
            ledger.balance_round_total_online_stake(0, 101).unwrap(),
            5_000_000
        );
        {
            let mut overlay = crate::pending_overlay::PendingOverlay::new(&ledger);
            let store = crate::pending_overlay::OverlayStore::new(&ledger, &mut overlay);
            assert_eq!(
                store.balance_round_total_online_stake(0, 101).unwrap(),
                5_000_000
            );
        }
        let rec = crate::recording_store::RecordingStore::new(&mut ledger);
        assert_eq!(
            rec.balance_round_total_online_stake(0, 101).unwrap(),
            5_000_000
        );
    }

    #[test]
    fn absent_candidates_excludes_recently_seen_account() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        set_online(&mut ledger, &Address([9u8; 32]), absent_acct(100));
        // Lookback total = the account's own stake, so the lag is 20.
        ledger.put_online_supply_at_round(0, 5_000_000).unwrap();

        // last_seen(100) + 20 = 120, not < 101.
        let l = lists(&ledger, 101, &consensus_v41(), &Default::default(), &[]);
        assert!(l.absent.is_empty());
    }

    #[test]
    fn absent_candidates_excludes_addresses_in_exclude_set() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([9u8; 32]);
        set_online(&mut ledger, &addr, absent_acct(1));

        let exclude: std::collections::HashSet<Address> = [addr].into_iter().collect();
        let l = lists(&ledger, 101, &consensus_v41(), &exclude, &[]);
        assert!(
            l.absent.is_empty(),
            "an own participation address must never appear"
        );
    }

    #[test]
    fn absent_candidates_respects_max_mark_absent_cap() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let mut consensus = consensus_v41();
        consensus.payouts_max_mark_absent = 1;
        for i in 0..3u8 {
            set_online(&mut ledger, &Address([i + 1; 32]), absent_acct(1));
        }
        ledger.put_online_supply_at_round(0, 15_000_000).unwrap();

        let l = lists(&ledger, 101, &consensus, &Default::default(), &[]);
        assert_eq!(l.absent.len(), 1, "capped at payouts_max_mark_absent");
        assert_eq!(l.absent, vec![Address([1u8; 32])], "lowest address first");
    }

    #[test]
    fn absent_candidates_empty_when_cap_is_zero() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let mut consensus = consensus_v41();
        consensus.payouts_max_mark_absent = 0;
        set_online(&mut ledger, &Address([9u8; 32]), absent_acct(1));

        let l = lists(&ledger, 101, &consensus, &Default::default(), &[]);
        assert!(l.absent.is_empty());
    }

    #[test]
    fn expired_candidates_respect_max_proposed_expired_cap() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let mut consensus = consensus_v41();
        consensus.max_proposed_expired_online_accounts = 2;
        for i in 0..4u8 {
            ledger.set_account(&Address([i + 1; 32]), keyed_acct(AccountStatus::Online, 50));
        }

        let l = lists(&ledger, 101, &consensus, &Default::default(), &[]);
        assert_eq!(
            l.expired,
            vec![Address([1u8; 32]), Address([2u8; 32])],
            "capped at max_proposed_expired_online_accounts, lowest addresses first"
        );

        consensus.max_proposed_expired_online_accounts = 0;
        let l = lists(&ledger, 101, &consensus, &Default::default(), &[]);
        assert!(l.expired.is_empty(), "feature disabled at cap 0");
    }

    /// go's expiry check is `!VoteID.IsEmpty() && VoteLastValid < current` --
    /// no `VoteLastValid != 0` exemption.
    #[test]
    fn expired_candidates_include_a_zero_vote_last_valid() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([9u8; 32]);
        ledger.set_account(&addr, keyed_acct(AccountStatus::Online, 0));

        let l = lists(&ledger, 101, &consensus_v41(), &Default::default(), &[]);
        assert_eq!(l.expired, vec![addr]);
    }

    /// go expires any modified account holding voting data, whatever its
    /// status: an offline (suspended) account that keeps its keys is listed
    /// when the block touches it, but an untouched one is not a candidate.
    #[test]
    fn expired_candidates_include_a_touched_offline_account_with_keys() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([9u8; 32]);
        ledger.set_account(&addr, keyed_acct(AccountStatus::Offline, 50));

        let l = lists(&ledger, 101, &consensus_v41(), &Default::default(), &[]);
        assert!(l.expired.is_empty(), "untouched offline account");
        let l = lists(&ledger, 101, &consensus_v41(), &Default::default(), &[addr]);
        assert_eq!(l.expired, vec![addr], "touched offline account with keys");
    }

    /// go reads the online set (`GetKnockOfflineCandidates`) only while
    /// suspensions are enabled; with `MaxMarkAbsent == 0` just the modified
    /// accounts are candidates, so an untouched expired account is not listed.
    #[test]
    fn online_scan_is_skipped_when_suspensions_are_disabled() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let mut consensus = consensus_v41();
        consensus.payouts_max_mark_absent = 0;
        let untouched = Address([1u8; 32]);
        let touched = Address([2u8; 32]);
        ledger.set_account(&untouched, keyed_acct(AccountStatus::Online, 50));
        ledger.set_account(&touched, keyed_acct(AccountStatus::Online, 50));

        let l = lists(&ledger, 101, &consensus, &Default::default(), &[touched]);
        assert_eq!(l.expired, vec![touched]);
    }

    #[test]
    fn candidates_skip_zero_balance_accounts() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([9u8; 32]);
        let mut acct = keyed_acct(AccountStatus::Offline, 50);
        acct.micro_algos = 0;
        ledger.set_account(&addr, acct);

        let l = lists(&ledger, 101, &consensus_v41(), &Default::default(), &[addr]);
        assert!(l.expired.is_empty(), "an account being closed is skipped");
    }

    /// go's absence test reads the total online stake and the account's
    /// stake at the balance round, not from the state after the payset: a
    /// lookback total far above today's online sum keeps a quiet account from
    /// being listed.
    #[test]
    fn absent_candidates_use_the_balance_round_lookback_total() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([9u8; 32]);
        set_online(&mut ledger, &addr, absent_acct(1));
        // Round 101's balance round is 0 (saturating): seed that snapshot.
        ledger.put_online_supply_at_round(0, 5_000_000).unwrap();
        let l = lists(&ledger, 101, &consensus_v41(), &Default::default(), &[]);
        assert_eq!(l.absent, vec![addr], "lag 20 -> absent");

        // The same account against a lookback total 100x larger: lag 2000.
        ledger.put_online_supply_at_round(0, 500_000_000).unwrap();
        let l = lists(&ledger, 101, &consensus_v41(), &Default::default(), &[]);
        assert!(l.absent.is_empty(), "lag 2000 -> not absent");
    }

    /// Liveness of the fail-closed validator (issue #1795): at every tip of a
    /// long-running node the next block's balance round still has both the
    /// per-round supply snapshot and the `onlineaccounts` rows the total and
    /// the per-account stake are read from. Writers: `commit_block` ->
    /// `record_online_supply_snapshot` / `record_online_account_history`;
    /// pruning keeps snapshots with `rnd >= round - MaxBalLookback` and, per
    /// address, the latest row older than that window (online ones only), and
    /// the balance round of the next block is `tip + 1 - 320`, inside both.
    #[test]
    fn pruning_never_removes_what_the_next_balance_round_needs() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.set_protocol(algo_types::CONSENSUS_V41.to_string());
        let consensus = consensus_v41();
        let stable = Address([1u8; 32]);
        let flaps = Address([2u8; 32]);
        let acct = |micro: u64| AccountData {
            micro_algos: micro,
            status: AccountStatus::Online,
            vote_id: Some([7u8; 32]),
            vote_last_valid: 1_000_000,
            incentive_eligible: true,
            ..AccountData::default()
        };
        for round in 0..=700u64 {
            ledger.begin_block().unwrap();
            ledger.set_current_round(Round(round));
            if round == 1 {
                ledger.set_account(&stable, acct(5_000_000));
                ledger.set_account(&flaps, acct(3_000_000));
                ledger
                    .put_account_totals_seed(8_000_000, 0, 0, 0, 0, 0)
                    .unwrap();
            }
            if round == 200 {
                ledger.set_account(&flaps, AccountData::default());
            }
            if round == 600 {
                ledger.set_account(&flaps, acct(3_000_000));
            }
            ledger.commit_block().unwrap();

            if round >= 330 {
                let next = round + 1;
                let brnd = algo_agreement::balance_round(Round(next), &consensus).0;
                assert_eq!(brnd, next - 320);
                // The snapshot written by the commit loop is there ...
                assert!(
                    ledger.online_supply_at_round(brnd).unwrap().is_some(),
                    "supply snapshot at {brnd} (tip {round})"
                );
                ledger
                    .balance_round_total_online_stake(brnd, next)
                    .unwrap_or_else(|e| panic!("tip {round}: {e}"));
                // ... and so is the history, in case a legacy store lacks the tail.
                assert!(
                    ledger
                        .derive_online_supply_from_history(brnd)
                        .unwrap()
                        .is_some(),
                    "history at {brnd} (tip {round})"
                );
                assert_eq!(
                    ledger
                        .voter_agreement_data_at_round(brnd, &stable)
                        .unwrap()
                        .micro_algos,
                    5_000_000,
                    "stable account's stake at {brnd}"
                );
            }
        }
        // A legacy store without the supply tail derives the same total.
        let brnd = 701 - 320;
        ledger.balance_round_total_online_stake(brnd, 701).unwrap();
        ledger
            .conn
            .execute_cached("DELETE FROM onlineroundparamstail", [])
            .unwrap();
        assert!(ledger.online_supply_at_round(brnd).unwrap().is_none());
        let derived = ledger.balance_round_total_online_stake(brnd, 701).unwrap();
        // `flaps` went offline at round 200 and is not back until 600.
        assert_eq!(
            derived, 5_000_000,
            "only the stable account at round {brnd}"
        );
    }

    /// A catchpoint-imported store carries go's `onlineaccounts` rows and
    /// `onlineroundparamstail` window verbatim (importer.rs:495-496 renames
    /// them into place), so right after import the next block's balance round
    /// has the snapshot, and the per-account stake and derived total come from
    /// the imported rows too.
    #[test]
    fn catchpoint_imported_store_has_the_balance_round_data() {
        use crate::catchpoint::importer::CatchpointImporter;
        use crate::catchpoint::types::{AccountTotals, AlgoCount};
        use crate::catchpoint::{
            CatchpointFileHeader, CatchpointSnapshotChunkV6, OnlineAccountRecordV6,
            OnlineRoundParamsRecordV6,
        };
        use serde_bytes::ByteBuf;

        let ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([3u8; 32]);
        let acct = AccountData {
            micro_algos: 5_000_000,
            status: AccountStatus::Online,
            vote_id: Some([7u8; 32]),
            vote_last_valid: 1_000_000,
            incentive_eligible: true,
            ..AccountData::default()
        };
        let tip = 5_000u64;
        let online_account = OnlineAccountRecordV6 {
            address: ByteBuf::from(addr.0.to_vec()),
            updated_round: 100,
            normalized_online_balance: account_nob_i64(&acct) as u64,
            vote_last_valid: acct.vote_last_valid,
            data: ByteBuf::from(encode_online_account_data(&acct)),
        };
        // go's catchpoint carries the supply tail for the lookback window.
        let params: Vec<OnlineRoundParamsRecordV6> = (tip - 320..=tip)
            .map(|rnd| OnlineRoundParamsRecordV6 {
                round: rnd,
                data: ByteBuf::from(encode_mixed_map(&[(
                    "online",
                    encode_msgpack_uint(5_000_000),
                )])),
            })
            .collect();
        let chunk = CatchpointSnapshotChunkV6 {
            balances: vec![],
            kvs: vec![],
            online_accounts: vec![online_account],
            online_round_params: params,
        };
        // A marker left by an earlier legacy backfill (synthetic history).
        ledger
            .conn
            .execute_cached(
                "INSERT OR REPLACE INTO acctrounds (id, rnd) VALUES ('onlinebackfill', 9000)",
                [],
            )
            .unwrap();
        assert!(ledger.absence_history_uncertain(tip + 1 - 320).unwrap());
        let mut importer =
            CatchpointImporter::new(&ledger.conn, "5000#TEST".to_string(), REWARD_UNITS);
        importer.prepare_staging().unwrap();
        importer
            .import_chunks(vec![Ok((1, chunk))].into_iter(), 1)
            .unwrap();
        let header = CatchpointFileHeader {
            version: 131,
            balances_round: tip,
            totals: AccountTotals {
                online: AlgoCount {
                    money: 5_000_000,
                    reward_units: 5,
                },
                ..Default::default()
            },
            catchpoint: "5000#TEST".to_string(),
            ..Default::default()
        };
        importer.atomic_cutover(&header).unwrap();

        let brnd = tip + 1 - 320;
        // The imported history is real go data: the marker no longer applies.
        assert!(!ledger.absence_history_uncertain(brnd).unwrap());
        // A catchpoint-synced node also holds the lookback window's headers.
        ledger.put_block_header_fixture(brnd, 0).unwrap();
        assert!(ledger.online_supply_at_round(brnd).unwrap().is_some());
        assert_eq!(
            ledger
                .balance_round_total_online_stake(brnd, tip + 1)
                .unwrap(),
            5_000_000
        );
        assert_eq!(
            ledger
                .voter_agreement_data_at_round(brnd, &addr)
                .unwrap()
                .micro_algos,
            5_000_000
        );
        // Without the tail the imported rows still derive the total.
        ledger
            .conn
            .execute_cached("DELETE FROM onlineroundparamstail", [])
            .unwrap();
        assert_eq!(
            ledger
                .balance_round_total_online_stake(brnd, tip + 1)
                .unwrap(),
            5_000_000
        );
    }

    /// The rewards-level cache returns a level only for the round it was stored
    /// for, and a later `put` replaces the pair as a unit.
    #[test]
    fn rewards_level_cache_keeps_the_round_level_pair_together() {
        let cache = RewardsLevelCache::default();
        assert_eq!(cache.get(1), None);
        cache.put(1, 10);
        assert_eq!(cache.get(1), Some(10));
        assert_eq!(cache.get(2), None);
        cache.put(2, 20);
        assert_eq!(cache.get(1), None, "the old round's entry is gone");
        assert_eq!(cache.get(2), Some(20));
    }

    fn header_with_level(round: u64, level: u64) -> Vec<u8> {
        let b = algo_types::Block {
            round: Round(round),
            rewards_level: level,
            ..algo_types::Block::default()
        };
        algo_codec::canonical_encode_block_header_from_block(&b)
    }

    /// A header written by an in-flight block that is then rolled back is never
    /// cached: after the rollback and a different header for the same round
    /// the lookup returns the committed value.
    #[test]
    fn rolled_back_in_flight_header_is_not_cached() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(1));
        ledger
            .put_block(1, "proto", &header_with_level(1, 111), b"b")
            .unwrap();
        ledger.commit_block().unwrap();
        assert_eq!(ledger.rewards_level_at(1).unwrap(), 111);

        // In-flight block 2 (current round advanced, like a scratch apply).
        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(2));
        ledger
            .put_block(2, "proto", &header_with_level(2, 222), b"b")
            .unwrap();
        assert_eq!(ledger.rewards_level_at(2).unwrap(), 222);
        assert!(
            ledger.rewards_cache.get(2).is_none(),
            "in-flight header must not be cached"
        );
        ledger.rollback_block().unwrap();
        ledger.set_current_round(Round(1));

        ledger.begin_block().unwrap();
        ledger.set_current_round(Round(2));
        ledger
            .put_block(2, "proto", &header_with_level(2, 333), b"b")
            .unwrap();
        ledger.commit_block().unwrap();
        assert_eq!(ledger.rewards_level_at(2).unwrap(), 333);
    }

    /// With a missing balance-round header the stake and the derived total
    /// cannot be placed on the historical basis: the lookups error (the
    /// validator rejects) and the proposer lists nobody absent.
    #[test]
    fn missing_balance_round_header_fails_closed() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let addr = Address([9u8; 32]);
        // History rows but NO block header at the balance round (round 0).
        ledger.set_account(&addr, absent_acct(1));
        ledger
            .put_online_account_at_round(&addr, 0, &absent_acct(1))
            .unwrap();
        let stake = ledger.voter_agreement_data_at_round(0, &addr);
        let total = ledger.balance_round_total_online_stake(0, 101);
        let l = lists(&ledger, 101, &consensus_v41(), &Default::default(), &[]);
        assert!(stake.is_err(), "no header at round 0");
        assert!(total.is_err());
        assert!(l.absent.is_empty());
    }

    fn legacy_ledger_with_quiet_new_account(prefix: &std::path::Path) -> (Address, Address) {
        let x = Address([9u8; 32]); // online since round 350, quiet (last seen 1)
        let z = Address([10u8; 32]); // online since round 1
        let mut ledger = SqliteLedger::open_with_prefix(prefix).unwrap();
        for r in 1..=400u64 {
            ledger.begin_block().unwrap();
            ledger.set_current_round(Round(r));
            if r == 1 {
                ledger.set_account(&z, absent_acct(1));
            }
            if r == 350 {
                ledger.set_account(&x, absent_acct(1));
            }
            ledger.commit_block().unwrap();
        }
        drop(ledger);
        // Make it legacy-shaped: the history, the supply tail and the marker
        // never existed.
        let conn = Connection::open(tracker_path_for_prefix(prefix)).unwrap();
        conn.execute_cached("DELETE FROM onlineaccounts", [])
            .unwrap();
        conn.execute_cached("DELETE FROM onlineroundparamstail", [])
            .unwrap();
        conn.execute_cached("DELETE FROM acctrounds WHERE id = 'onlinebackfill'", [])
            .unwrap();
        (x, z)
    }

    /// Issue #1819: opening a legacy database never writes, so a tool or
    /// orchestrator reopening it while another process holds the write lock
    /// does not fail with `database is locked`; the node upgrades it
    /// explicitly (and `begin_block` does as a safety net).
    #[test]
    fn opening_a_legacy_database_does_not_write_or_block_on_the_write_lock() {
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");
        let _ = legacy_ledger_with_quiet_new_account(&prefix);

        let holder = Connection::open(tracker_path_for_prefix(&prefix)).unwrap();
        holder.execute_batch("BEGIN EXCLUSIVE").unwrap();
        let started = std::time::Instant::now();
        let ledger =
            SqliteLedger::open_with_prefix(&prefix).expect("open must not need the write lock");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "open waited on the write lock"
        );
        holder.execute_batch("ROLLBACK").unwrap();
        drop(holder);
        assert_eq!(history_rows(&ledger), 0, "open itself synthesized nothing");

        // The explicit upgrade step does the backfill ...
        ledger.upgrade_legacy_online_history().unwrap();
        assert_eq!(history_rows(&ledger), 2);
    }

    /// ... and the first block a legacy database applies runs it if nobody
    /// did, so no applying path can proceed on a database missing its history.
    #[test]
    fn begin_block_upgrades_a_legacy_database_that_was_not_upgraded_explicitly() {
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");
        let _ = legacy_ledger_with_quiet_new_account(&prefix);
        let mut ledger = SqliteLedger::open_with_prefix(&prefix).unwrap();
        assert_eq!(history_rows(&ledger), 0);
        ledger.begin_block().unwrap();
        ledger.rollback_block().unwrap();
        assert_eq!(history_rows(&ledger), 2);
    }

    fn history_rows(ledger: &SqliteLedger) -> i64 {
        ledger
            .conn
            .query_row_cached("SELECT COUNT(*) FROM onlineaccounts", [], |r| r.get(0))
            .unwrap()
    }

    /// Upgrade path: a database from before the history was maintained gets
    /// one synthetic row per online account when it is opened (in one
    /// transaction, once), so `voter_params_get` sees the best available stake.
    /// The rows are marked synthetic: until the lookback window has passed on
    /// real rows the stake-based absence test is undecidable -- the proposer
    /// lists nobody by lag (a quiet account that really joined 50 rounds ago
    /// would otherwise be listed absent while go sees stake 0) and the
    /// validator skips rather than rejects -- and afterwards it behaves
    /// normally. The marker keeps a second open from backfilling again.
    #[test]
    fn legacy_database_is_backfilled_once_and_absence_is_undecidable_until_the_window_passes() {
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("ledger");
        let (x, z) = legacy_ledger_with_quiet_new_account(&prefix);

        let ledger = SqliteLedger::open_with_prefix(&prefix).unwrap();
        ledger.upgrade_legacy_online_history().unwrap();
        assert_eq!(ledger.current_round().0, 400);
        assert_eq!(
            history_rows(&ledger),
            2,
            "one synthetic row per online account"
        );
        let brnd = 401 - 320;
        assert!(ledger.absence_history_uncertain(brnd).unwrap());
        assert!(!ledger.absence_history_uncertain(400).unwrap());
        ledger.put_block_header_fixture(brnd, 0).unwrap();
        assert_eq!(
            ledger
                .voter_agreement_data_at_round(brnd, &x)
                .unwrap()
                .micro_algos,
            5_000_000,
            "voter_params_get: the best available stake"
        );

        // Undecidable: nobody is listed by lag, though under the synthetic
        // history x (last seen at round 1) would look absent ...
        let l = lists(&ledger, 401, &consensus_v41(), &Default::default(), &[]);
        assert!(l.absent.is_empty(), "{:?}", l.absent);
        // ... and a peer block listing x is not rejected.
        let block = algo_types::Block {
            round: Round(401),
            current_protocol: algo_types::CONSENSUS_V41.to_string(),
            absent_participation_accounts: Some(vec![x]),
            ..algo_types::Block::default()
        };
        crate::apply::validate_absent_online_accounts(&ledger, &block, &consensus_v41(), true)
            .expect("skipped, not rejected, while the history is synthetic");

        // The marker prevents a second run.
        drop(ledger);
        {
            let conn = Connection::open(tracker_path_for_prefix(&prefix)).unwrap();
            conn.execute_cached(
                "DELETE FROM onlineaccounts WHERE address = ?1",
                params![x.0.as_slice()],
            )
            .unwrap();
        }
        let mut ledger = SqliteLedger::open_with_prefix(&prefix).unwrap();
        ledger.upgrade_legacy_online_history().unwrap();
        assert_eq!(history_rows(&ledger), 1, "not backfilled again");
        // Put x's row back to continue (as the first open made it).
        ledger
            .put_online_account_at_round(&x, 81, &absent_acct(1))
            .unwrap();

        // Once the window has passed (block 721's balance round 401 >= 400) the
        // history is real and the checks decide normally.
        ledger
            .put_account_totals_seed(10_000_000, 0, 0, 0, 0, 0)
            .unwrap();
        for r in 401..=720u64 {
            ledger.begin_block().unwrap();
            ledger.set_current_round(Round(r));
            ledger.commit_block().unwrap();
        }
        assert!(!ledger.absence_history_uncertain(401).unwrap());
        let l = lists(&ledger, 721, &consensus_v41(), &Default::default(), &[]);
        assert_eq!(
            l.absent,
            vec![x, z],
            "decidable again: both are long silent"
        );
    }

    /// A fresh database has nothing to synthesize: the marker is 0 and no
    /// balance round is ever uncertain.
    #[test]
    fn fresh_database_has_no_uncertain_history() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = SqliteLedger::open_with_prefix(&dir.path().join("ledger")).unwrap();
        ledger.upgrade_legacy_online_history().unwrap();
        let marker: i64 = ledger
            .conn
            .query_row_cached(
                "SELECT rnd FROM acctrounds WHERE id = 'onlinebackfill'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(marker, 0);
        assert!(!ledger.absence_history_uncertain(0).unwrap());
        assert!(!ledger.absence_history_uncertain(1_000_000).unwrap());
    }

    /// A database error reading the marker is an error, never "certain": the
    /// validating path fails closed and the proposer lists nobody by lag.
    #[test]
    fn marker_read_error_is_not_treated_as_certain() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        set_online(&mut ledger, &Address([9u8; 32]), absent_acct(1));
        ledger.put_online_supply_at_round(0, 5_000_000).unwrap();
        assert_eq!(
            lists(&ledger, 101, &consensus_v41(), &Default::default(), &[]).absent,
            vec![Address([9u8; 32])],
            "sanity: listed while the marker is readable"
        );
        ledger
            .conn
            .execute_cached("DROP TABLE acctrounds", [])
            .unwrap();
        assert!(ledger.absence_history_uncertain(0).is_err());
        let l = lists(&ledger, 101, &consensus_v41(), &Default::default(), &[]);
        assert!(l.absent.is_empty(), "proposer: undecidable, nobody listed");
        let block = algo_types::Block {
            round: Round(101),
            current_protocol: algo_types::CONSENSUS_V41.to_string(),
            absent_participation_accounts: Some(vec![Address([9u8; 32])]),
            ..algo_types::Block::default()
        };
        assert!(
            crate::apply::validate_absent_online_accounts(&ledger, &block, &consensus_v41(), true)
                .is_err(),
            "validator: fails closed"
        );
    }

    /// Protocols v31-v39 have `payouts_max_mark_absent == 0`: like go
    /// (`GetKnockOfflineCandidates` is only consulted when suspensions are
    /// enabled) the online set is not a candidate source, so an untouched
    /// expired account is not listed, while one the block touches still is.
    #[test]
    fn untouched_expired_accounts_are_not_listed_when_suspensions_are_disabled() {
        let mut ledger = SqliteLedger::open_in_memory().unwrap();
        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V39,
        )
        .expect("v39 params");
        assert_eq!(consensus.payouts_max_mark_absent, 0);
        assert!(consensus.max_proposed_expired_online_accounts > 0);
        let untouched = Address([1u8; 32]);
        let touched = Address([2u8; 32]);
        ledger.set_account(&untouched, keyed_acct(AccountStatus::Online, 50));
        ledger.set_account(&touched, keyed_acct(AccountStatus::Online, 50));
        let l = lists(&ledger, 101, &consensus, &Default::default(), &[touched]);
        assert_eq!(l.expired, vec![touched]);
    }

    // -- Issue #1758: rollback / failed commit restore the in-memory chain state --

    /// Every chain-level field `apply` advances, as one comparable tuple.
    type ChainFields = (Round, u64, u64, u64, u64, Address, Address, String, u64);

    fn chain_fields(l: &SqliteLedger) -> ChainFields {
        (
            l.current_round(),
            l.rewards_level(),
            l.rewards_rate(),
            l.rewards_residue(),
            l.rewards_recalculation_round(),
            l.fee_sink(),
            l.rewards_pool(),
            l.protocol().to_string(),
            l.txn_counter(),
        )
    }

    /// Advance every chain field the way a block apply does.
    fn advance_chain_fields(l: &mut SqliteLedger) {
        l.set_current_round(Round(l.current_round().0 + 1));
        l.set_rewards_level(l.rewards_level() + 1);
        l.set_rewards_rate(l.rewards_rate() + 1);
        l.set_rewards_residue(l.rewards_residue() + 1);
        l.set_rewards_recalculation_round(l.rewards_recalculation_round() + 1);
        l.set_fee_sink(Address([0xF1; 32]));
        l.set_rewards_pool(Address([0xF2; 32]));
        l.set_protocol("advanced-proto".into());
        l.set_txn_counter(l.txn_counter() + 10);
    }

    fn ledger_with_distinct_chain_fields() -> SqliteLedger {
        let mut l = SqliteLedger::open_in_memory().unwrap();
        l.set_current_round(Round(5));
        l.set_rewards_level(11);
        l.set_rewards_rate(12);
        l.set_rewards_residue(13);
        l.set_rewards_recalculation_round(14);
        l.set_fee_sink(Address([1; 32]));
        l.set_rewards_pool(Address([2; 32]));
        l.set_genesis_id("gen".into());
        l.set_genesis_hash([3; 32]);
        l.set_protocol("proto".into());
        l.set_txn_counter(15);
        l
    }

    #[test]
    fn rollback_block_restores_every_in_memory_chain_field() {
        let mut l = ledger_with_distinct_chain_fields();
        let before = chain_fields(&l);
        l.begin_block().unwrap();
        advance_chain_fields(&mut l);
        assert_ne!(chain_fields(&l), before);
        l.rollback_block().unwrap();
        assert_eq!(chain_fields(&l), before);
    }

    #[test]
    fn failed_commit_restores_every_in_memory_chain_field() {
        let mut l = ledger_with_distinct_chain_fields();
        let before = chain_fields(&l);
        l.begin_block().unwrap();
        advance_chain_fields(&mut l);
        l.conn.execute_batch("PRAGMA query_only = ON;").unwrap();
        assert!(l.commit_block().is_err());
        l.conn.execute_batch("PRAGMA query_only = OFF;").unwrap();
        assert_eq!(chain_fields(&l), before);
        assert!(!l.in_block, "a failed commit leaves no open block");
        // Not wedged: the next block begins and commits.
        l.begin_block().unwrap();
        advance_chain_fields(&mut l);
        let advanced = chain_fields(&l);
        l.commit_block().unwrap();
        assert_eq!(chain_fields(&l), advanced);
    }

    #[test]
    fn rollback_with_a_sql_rollback_error_still_restores_and_keeps_in_block_consistent() {
        let mut l = ledger_with_distinct_chain_fields();
        let before = chain_fields(&l);
        l.begin_block().unwrap();
        advance_chain_fields(&mut l);
        // The transaction disappears underneath us, so the SQL ROLLBACK in
        // rollback_block fails with "no transaction is active".
        l.conn.execute_batch("ROLLBACK").unwrap();
        assert!(l.rollback_block().is_err());
        assert_eq!(chain_fields(&l), before);
        assert!(!l.in_block, "no SQL transaction is open any more");
        // The ledger is usable for the next block.
        l.begin_block().unwrap();
        l.rollback_block().unwrap();
    }

    #[test]
    fn rollback_error_with_the_transaction_still_open_keeps_state_for_a_retry() {
        let mut l = ledger_with_distinct_chain_fields();
        let before = chain_fields(&l);
        l.begin_block().unwrap();
        advance_chain_fields(&mut l);
        let advanced = chain_fields(&l);
        l.fail_rollback_count = 1;
        assert!(l.rollback_block().is_err());
        // The DB still holds the partially applied block, so memory must keep
        // matching it: nothing restored, snapshot retained, block still open.
        assert!(l.in_block);
        assert!(l.chain_snapshot.is_some());
        assert_eq!(chain_fields(&l), advanced);
        // A retried rollback completes and restores.
        l.rollback_block().unwrap();
        assert!(!l.in_block);
        assert!(l.chain_snapshot.is_none());
        assert_eq!(chain_fields(&l), before);
    }

    #[test]
    fn begin_block_heals_a_rollback_that_failed_with_the_transaction_open() {
        let mut l = ledger_with_distinct_chain_fields();
        let before = chain_fields(&l);
        l.begin_block().unwrap();
        advance_chain_fields(&mut l);
        l.fail_rollback_count = 1;
        // Callers typically ignore this error.
        let _ = l.rollback_block();
        assert!(l.pending_abort);
        // The next block heals first, then starts clean from committed state.
        l.begin_block().unwrap();
        assert!(!l.pending_abort);
        assert_eq!(chain_fields(&l), before);
        l.rollback_block().unwrap();
        assert_eq!(chain_fields(&l), before);
    }

    #[test]
    fn begin_block_reports_a_rollback_that_keeps_failing_and_applies_nothing() {
        let mut l = ledger_with_distinct_chain_fields();
        let before = chain_fields(&l);
        l.begin_block().unwrap();
        advance_chain_fields(&mut l);
        let advanced = chain_fields(&l);
        l.fail_rollback_count = 2;
        let _ = l.rollback_block();
        let err = l.begin_block().unwrap_err();
        assert!(
            format!("{err}").contains("previous block could not be rolled back"),
            "{err}"
        );
        assert!(l.pending_abort && l.in_block);
        assert_eq!(
            chain_fields(&l),
            advanced,
            "state still matches the open tx"
        );
        // commit_block must not persist the half-applied block either.
        l.fail_rollback_count = 1;
        let err = l.commit_block().unwrap_err();
        assert!(
            format!("{err}").contains("previous block could not be rolled back"),
            "{err}"
        );
        // Once ROLLBACK works again the ledger heals.
        l.begin_block().unwrap();
        assert_eq!(chain_fields(&l), before);
    }

    /// Issue #1910: the online-set stream must be answered from the covering
    /// partial index, not by walking `accountbase` in address order (which
    /// scanned a whole mainnet-sized table while holding the ledger mutex).
    #[test]
    fn online_address_queries_use_the_covering_partial_index() {
        let l = SqliteLedger::open_in_memory().unwrap();
        for sql in [
            "SELECT address FROM accountbase WHERE normalizedonlinebalance > 0",
            "SELECT address FROM accountbase WHERE normalizedonlinebalance > 0 AND address > x'00'",
        ] {
            let plan: Vec<String> = l
                .conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map([], |r| r.get::<_, String>(3))
                .unwrap()
                .map(|r| r.unwrap())
                .collect();
            let plan = plan.join(" | ");
            assert!(
                plan.contains("onlineaccountbals"),
                "plan for `{sql}` must use the partial index, got: {plan}"
            );
        }
    }

    /// Issue #1910: mainnet-like density (many offline accounts, few online):
    /// the ordered stream and the keyset pages return exactly the online
    /// accounts in ascending address order, and stay fast.
    #[test]
    fn ordered_online_stream_on_a_sparse_online_table_is_complete_sorted_and_fast() {
        let mut l = SqliteLedger::open_in_memory().unwrap();
        let mut online: Vec<Address> = Vec::new();
        l.begin_block().unwrap();
        for n in 0..20_000u32 {
            let mut a = [0u8; 32];
            a[..4].copy_from_slice(&n.wrapping_mul(2_654_435_761).to_be_bytes());
            a[4..8].copy_from_slice(&n.to_be_bytes());
            let addr = Address(a);
            let acct = if n % 200 == 0 {
                online.push(addr);
                AccountData {
                    micro_algos: 5_000_000,
                    status: AccountStatus::Online,
                    vote_id: Some([7u8; 32]),
                    selection_id: Some([8u8; 32]),
                    vote_last_valid: 1_000_000,
                    ..Default::default()
                }
            } else {
                AccountData {
                    micro_algos: 1_000_000,
                    ..Default::default()
                }
            };
            l.set_account(&addr, acct);
        }
        l.commit_block().unwrap();
        online.sort();

        let started = std::time::Instant::now();
        let mut streamed = Vec::new();
        l.for_each_online_account_ordered(&mut |a, _| {
            streamed.push(a);
            true
        });
        assert_eq!(streamed, online);

        // Keyset pages of 7 rows reproduce the same sequence.
        let mut paged = Vec::new();
        let mut cursor: Option<Address> = None;
        loop {
            let next = l.online_account_page(cursor.as_ref(), 7, &mut |a, _| {
                paged.push(a);
                true
            });
            match next {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
        assert_eq!(paged, online);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(30),
            "online stream too slow: {:?}",
            started.elapsed()
        );
    }

    fn trivial_block(round: u64, fee_sink: u8) -> algo_types::Block {
        crate::block_header::with_valid_payout_header(algo_types::Block {
            round: Round(round),
            fee_sink: Address([fee_sink; 32]),
            current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
            ..algo_types::Block::default()
        })
    }

    /// Issue #1803: a sync-applied block is held to go's `validateForPayouts`
    /// (a V41 block without a proposer is rejected) -- except on a devmode
    /// chain, whose proposer-less blocks go itself never validates.
    #[test]
    fn apply_block_caching_delta_checks_payouts_except_on_devmode_chain() {
        let mut l = crate::apply::pool_fixtures::funded_sqlite_ledger();
        l.begin_block().unwrap();
        let mut no_proposer = trivial_block(1, 3);
        no_proposer.proposer = Address::ZERO;
        let err = l.apply_block_caching_delta(&no_proposer).unwrap_err();
        assert!(matches!(err, AlgoError::PayoutViolation { .. }), "{err}");

        let mut l = crate::apply::pool_fixtures::funded_sqlite_ledger();
        l.set_devmode_chain(true);
        l.begin_block().unwrap();
        l.apply_block_caching_delta(&no_proposer).unwrap();
    }

    /// Issue #1768: the copy-on-write protocol snapshot restores the protocol
    /// a block changed, and a second change inside the same block still rolls
    /// back to the pre-block value.
    #[test]
    fn protocol_change_inside_a_block_is_rolled_back() {
        let mut l = SqliteLedger::open_in_memory().unwrap();
        l.set_protocol("v1".to_string());
        l.begin_block().unwrap();
        l.set_protocol("v2".to_string());
        l.set_protocol("v3".to_string());
        l.rollback_block().unwrap();
        assert_eq!(l.protocol(), "v1");
    }

    /// Issue #1768: `discard_uncommitted_deltas` keeps every cached round at
    /// or below the committed round (including when the ledger's round is
    /// below some cached ones) and drops every round above it, in both the
    /// delta cache and the group tracer.
    #[test]
    fn discard_uncommitted_deltas_keeps_committed_rounds_and_drops_later_ones() {
        let mut l = SqliteLedger::open_in_memory().unwrap();
        for r in 1..=5u64 {
            l.cache_state_delta(r, crate::state_delta::StateDelta::default());
        }
        l.discard_uncommitted_deltas(3);
        for r in 1..=3u64 {
            assert!(l.delta_cache.get(r).is_some(), "round {r} is committed");
        }
        for r in 4..=5u64 {
            assert!(l.delta_cache.get(r).is_none(), "round {r} never committed");
        }
        // Nothing above the committed round: a no-op.
        l.discard_uncommitted_deltas(10);
        assert_eq!(l.delta_cache.len(), 3);
    }

    #[test]
    fn failed_commit_discards_the_cached_state_delta_for_the_uncommitted_round() {
        let mut l = crate::apply::pool_fixtures::funded_sqlite_ledger();
        l.begin_block().unwrap();
        l.apply_block_caching_delta(&trivial_block(1, 3)).unwrap();
        assert!(l.delta_cache.get(1).is_some(), "delta cached during apply");
        l.conn.execute_batch("PRAGMA query_only = ON;").unwrap();
        assert!(l.commit_block().is_err());
        l.conn.execute_batch("PRAGMA query_only = OFF;").unwrap();
        assert!(
            l.delta_cache.get(1).is_none(),
            "no state delta may be served for a round that never committed"
        );
        // A different block at the same round is served with its own delta.
        l.begin_block().unwrap();
        l.apply_block_caching_delta(&trivial_block(1, 4)).unwrap();
        l.commit_block().unwrap();
        assert!(l.delta_cache.get(1).is_some());
    }

    #[test]
    fn rollback_discards_group_deltas_of_the_uncommitted_round() {
        let mut l = crate::apply::pool_fixtures::funded_sqlite_ledger();
        l.enable_group_delta_tracer(8);
        l.begin_block().unwrap();
        l.apply_block_caching_delta(&trivial_block(1, 3)).unwrap();
        assert!(l.delta_cache.get(1).is_some());
        l.rollback_block().unwrap();
        assert!(l.delta_cache.get(1).is_none());
        assert!(!l.group_delta_tracer.as_ref().unwrap().has_round(1));
    }

    #[test]
    fn scratch_group_delta_capture_leaves_the_protocol_and_chain_fields_unchanged() {
        let mut l = SqliteLedger::open_in_memory().unwrap();
        l.begin_block().unwrap();
        let before = chain_fields(&l);
        assert_eq!(before.7, "", "fresh ledger has no live protocol yet");
        // The block's apply sets the live protocol to the block's protocol;
        // the scratch capture must undo that along with the other fields.
        let b = trivial_block(1, 9);
        let mut tracer = crate::txn_group_delta_tracer::TxnGroupDeltaTracer::new(8);
        l.scratch_capture_group_deltas(&b, &mut tracer);
        assert_eq!(chain_fields(&l), before);
        l.rollback_block().unwrap();
    }

    #[test]
    fn committed_block_keeps_its_chain_fields_and_a_later_rollback_does_not_regress_them() {
        let mut l = ledger_with_distinct_chain_fields();
        l.begin_block().unwrap();
        advance_chain_fields(&mut l);
        let advanced = chain_fields(&l);
        l.commit_block().unwrap();
        assert_eq!(chain_fields(&l), advanced);
        l.begin_block().unwrap();
        l.rollback_block().unwrap();
        assert_eq!(chain_fields(&l), advanced);
    }

    /// Compile-time audit: adding a field to `SqliteLedger` breaks this
    /// exhaustive destructuring until the field is classified as either part
    /// of the per-block chain snapshot (`ChainSnapshot`) or deliberately not
    /// block-scoped. Deliberately excluded: `earliest_round` (process-lifetime
    /// SetSyncRound state, never advanced by a block apply).
    #[allow(dead_code)]
    fn chain_state_field_audit(l: &SqliteLedger) {
        let SqliteLedger {
            conn: _,
            db_prefix: _,
            read_pool: _,   // separate read-only connections, no chain state
            lease_table: _, // restored via lease_snapshot
            txtail_dups: _, // derived from committed txtail rows
            span_txids: _,  // derived from the span's txtail rows
            span_rows_decoded: _,
            span_row_reads: _,
            confirmed_txid_loads: _,
            lease_snapshot: _,
            chain_snapshot: _,
            pending_abort: _,
            pending_archive: _,             // dropped by abort_block_state
            archive_writer: _,              // connection, no chain state
            archive_writer_sync: _,         // connection setting
            block_wal_limit: _,             // connection setting
            synchronous_mode: _,            // connection setting
            bulk_apply: _,                  // connection setting
            wal_autocheckpoint: _,          // connection setting
            staged_archive: _,              // committed, drained by drain_staged_archive
            staged_max_seq: _,              // bookkeeping of staged_archive
            span_staged_seq: _,             // reset by abort_block_state
            tracker_sync_applied: _,        // connection setting
            archive_inflight: _,            // read-pool visibility flag
            block_path: _,                  // attached file
            archive_created: _,             // reconciled by abort_block_state
            orphan_rounds: _,               // reconciled by abort_block_state
            fail_tracker_commit: _,         // test hook
            fail_orphan_delete: _,          // test hook
            fail_staged_drain: _,           // test hook
            failpoint_cfg: _,               // test hook
            fail_rollback_count: _,         // test-only injection flag
            current_round: _,               // ChainSnapshot
            earliest_round: _,              // not block-scoped (see above)
            undo: _,            // memory-only journal, validated lazily against current_round
            undo_capture: _,    // idem
            rewards_level: _,   // ChainSnapshot
            rewards_rate: _,    // ChainSnapshot
            rewards_residue: _, // ChainSnapshot
            rewards_recalculation_round: _, // ChainSnapshot
            fee_sink: _,        // ChainSnapshot
            rewards_pool: _,    // ChainSnapshot
            genesis_id: _,      // only set by genesis population, never inside a block
            genesis_hash: _,    // only set by genesis population, never inside a block
            protocol: _,        // ChainSnapshot
            txn_counter: _,     // ChainSnapshot
            savepoint_counter: _,
            in_block: _,
            read_cache: _,    // dropped at every block boundary and rollback
            trie: _,          // reloaded by rollback
            pre_mutations: _, // cleared by rollback
            trie_cache_target: _,
            lru_cache_disabled: _,
            max_acct_lookback: _, // node config, not block-scoped
            delta_cache: _,
            group_delta_tracer: _,
            devmode_chain: _,          // node-lifetime config, set once at open
            online_history_checked: _, // upgrade-once flag, not chain state
            pending_totals_delta: _,   // reset by rollback
            pending_online_touched: _, // cleared by rollback
            knock_index: _,            // committed-state index; overlay covers in-flight writes
            knock_dirty: _,            // out-of-block writes, persisted immediately
            knock_fallback_divisor: _, // tuning knob
            rewards_cache: _,          // committed-header cache, immutable data
            catchpoint_auto: _,
            catchpoint_worker: _,
            update_round_stamp: _, // reset at commit and rollback
            reenable_catchpoints_round: _,
            acctupdates_stats: _,
            acctupdates_stats_gate: _,
            retention: _,
            pending_emptied: _, // cleared by rollback
            last_commit_wall_time: _,
        } = l;
    }
}

#[cfg(test)]
mod archive_buffer_tests {
    //! DIV-009: readers of the block archive inside a block span see the
    //! span's buffered writes.
    use super::*;

    fn header_bytes(round: u64) -> Vec<u8> {
        let hdr = algo_types::BlockHeader {
            round: Round(round),
            current_protocol: "test".to_string(),
            ..algo_types::BlockHeader::default()
        };
        rmp_serde::to_vec_named(&hdr).unwrap()
    }

    #[test]
    fn header_digest_of_a_block_stored_in_the_open_span() {
        let dir = tempfile::tempdir().unwrap();
        let mut ledger = SqliteLedger::open_with_prefix(&dir.path().join("ledger")).unwrap();
        ledger.begin_block().unwrap();
        ledger
            .put_block(1, "test", &header_bytes(1), b"body")
            .unwrap();
        // The file has no row yet; the span's own header is still readable.
        let digest = ledger.block_header_digest_at_round(1).unwrap();
        ledger.set_current_round(Round(1));
        ledger.commit_block().unwrap();
        assert_eq!(ledger.block_header_digest_at_round(1).unwrap(), digest);
    }

    #[test]
    fn scratch_fingerprint_sees_a_block_row_a_scratch_pass_buffers() {
        let dir = tempfile::tempdir().unwrap();
        let mut ledger = SqliteLedger::open_with_prefix(&dir.path().join("ledger")).unwrap();
        ledger.begin_block().unwrap();
        let before = ledger.tracker_rows_fingerprint();
        ledger
            .put_block(1, "test", &header_bytes(1), b"body")
            .unwrap();
        assert_ne!(before, ledger.tracker_rows_fingerprint());
        ledger.rollback_block().unwrap();
    }
}

/// Issue #2333: a cached statement must not be re-prepared on every use.
///
/// `rusqlite`'s statement cache calls `sqlite3_clear_bindings` when it takes a
/// statement back, and SQLite marks a statement EXPIRED by that call when its
/// plan consumed a bound variable (`expmask != 0`). SQLite built with
/// `SQLITE_ENABLE_STAT4` (the bundled one is) consumes the variable of an
/// equality on the first column of a composite index when the second column is
/// range-scanned or ordered, so `WHERE address = ?1 ... ORDER BY updround DESC
/// LIMIT 1` was parsed and planned again on EVERY execution: 23,246 times, 8.8%
/// of the replay's apply thread, ~4.1 us per query instead of ~1.2 us.
#[cfg(test)]
mod reprepare_tests {
    use super::*;

    fn seeded() -> SqliteLedger {
        let ledger = SqliteLedger::open_in_memory().unwrap();
        for a in 0..40u8 {
            for round in [10i64, 20, 30, 40] {
                ledger
                    .conn
                    .execute(
                        "INSERT INTO onlineaccounts \
                         (address, updround, normalizedonlinebalance, votelastvalid, data) \
                         VALUES (?1, ?2, 1, 1, ?3)",
                        params![vec![a; 32], round, vec![a, round as u8]],
                    )
                    .unwrap();
            }
        }
        ledger
    }

    fn run_once(
        st: &mut rusqlite::Statement<'_>,
        addr: Vec<u8>,
        round: Option<i64>,
    ) -> Option<Vec<u8>> {
        match round {
            Some(r) => st.query_row(params![addr, r], |row| row.get(0)),
            None => st.query_row(params![addr], |row| row.get(0)),
        }
        .optional()
        .unwrap()
    }

    /// Runs `sql` through the connection's statement cache like the node does
    /// and returns the statement's re-prepare count after `uses` executions.
    fn reprepares_after(ledger: &SqliteLedger, sql: &str, round: Option<i64>, uses: usize) -> i32 {
        let mut count = 0;
        for i in 0..uses {
            let addr = vec![(i % 60) as u8; 32]; // some present, some absent
            let mut st = ledger.conn.prepare_cached(sql).unwrap();
            let _ = run_once(&mut st, addr, round);
            count = st.get_status(rusqlite::StatementStatus::RePrepare);
        }
        count
    }

    #[test]
    fn the_latest_row_statement_is_prepared_once() {
        let ledger = seeded();
        let n = reprepares_after(&ledger, ONLINE_ACCOUNT_LATEST_SQL, None, 200);
        assert_eq!(n, 0, "re-prepared {n} times in 200 uses");
    }

    #[test]
    fn the_row_at_round_statement_is_prepared_once() {
        let ledger = seeded();
        let n = reprepares_after(&ledger, ONLINE_ACCOUNT_AT_ROUND_SQL, Some(35), 200);
        assert_eq!(n, 0, "re-prepared {n} times in 200 uses");
    }

    /// The rewrite must keep the index search and the index order: no sort.
    #[test]
    fn both_statements_still_search_the_primary_key_without_a_sort() {
        let ledger = seeded();
        for (sql, round) in [
            (ONLINE_ACCOUNT_LATEST_SQL, None),
            (ONLINE_ACCOUNT_AT_ROUND_SQL, Some(35i64)),
        ] {
            let mut st = ledger
                .conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap();
            let addr = vec![1u8; 32];
            let rows: Vec<String> = match round {
                Some(r) => st
                    .query_map(params![addr, r], |row| row.get::<_, String>(3))
                    .unwrap()
                    .map(|x| x.unwrap())
                    .collect(),
                None => st
                    .query_map(params![addr], |row| row.get::<_, String>(3))
                    .unwrap()
                    .map(|x| x.unwrap())
                    .collect(),
            };
            let plan = rows.join(" | ");
            assert!(
                plan.contains(
                    "SEARCH onlineaccounts USING INDEX sqlite_autoindex_onlineaccounts_1"
                ),
                "{sql}: {plan}"
            );
            assert!(!plan.contains("TEMP B-TREE"), "{sql}: sorts: {plan}");
        }
    }

    /// The old text and the new one return the same row for every address and
    /// round, including addresses without history and rounds before the first
    /// row.
    #[test]
    fn the_statements_return_what_the_original_text_returned() {
        const OLD_LATEST: &str =
            "SELECT data FROM onlineaccounts WHERE address = ?1 ORDER BY updround DESC LIMIT 1";
        const OLD_AT_ROUND: &str = "SELECT data FROM onlineaccounts WHERE address = ?1 \
             AND updround <= ?2 ORDER BY updround DESC LIMIT 1";
        let ledger = seeded();
        for a in 0..60u8 {
            let addr = vec![a; 32];
            let mut new_latest = ledger.conn.prepare(ONLINE_ACCOUNT_LATEST_SQL).unwrap();
            let mut old_latest = ledger.conn.prepare(OLD_LATEST).unwrap();
            assert_eq!(
                run_once(&mut new_latest, addr.clone(), None),
                run_once(&mut old_latest, addr.clone(), None),
                "latest, address {a}"
            );
            for round in [0i64, 9, 10, 11, 25, 30, 39, 40, 41, 1_000_000] {
                let mut new_at = ledger.conn.prepare(ONLINE_ACCOUNT_AT_ROUND_SQL).unwrap();
                let mut old_at = ledger.conn.prepare(OLD_AT_ROUND).unwrap();
                assert_eq!(
                    run_once(&mut new_at, addr.clone(), Some(round)),
                    run_once(&mut old_at, addr.clone(), Some(round)),
                    "address {a}, round {round}"
                );
            }
        }
    }
}
