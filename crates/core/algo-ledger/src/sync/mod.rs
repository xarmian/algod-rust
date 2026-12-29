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

// Sync module — catchpoint sync orchestrator and state machine.
//
// This module coordinates all phases of a catchpoint sync operation:
// download ledger -> import -> verify -> download lookback -> replay blocks.
//
// The state machine (state_machine.rs) models the phase transitions.
// The orchestrator (SyncOrchestrator) drives the state machine through
// each phase, delegating to the catchpoint subsystems from Epics 25b-27.
//
// Network operations (downloading files, fetching blocks, querying node
// status) are abstracted behind the `SyncBackend` trait so that algo-ledger
// remains independent of algo-rest-client.

pub(crate) mod lookback_prefetch;
pub mod state_machine;

#[cfg(test)]
mod catchpoint_file_cleanup_tests;
#[cfg(test)]
mod cutover_marker_tests;

pub use state_machine::{SyncProgress, SyncState};

use std::path::PathBuf;
use std::time::{Duration, Instant};

use algo_error::AlgoError;
use algo_types::{Block, BlockHeader};
use rusqlite::Connection;
use tokio_util::sync::CancellationToken;

use crate::catchpoint::{
    parse_catchpoint_label, validate_post_import, verify_catchpoint, CatchpointError,
    CatchpointFileHeader, ImportProgressUpdate,
};
use crate::EvalDeltaStats;

/// Callback type for progress reporting.
///
/// The orchestrator invokes this on every state transition and periodically
/// within long-running phases (e.g. block replay). The callback receives an
/// immutable reference to the current [`SyncProgress`].
pub type ProgressCallback = Box<dyn Fn(&SyncProgress) + Send>;

/// Free-function twin of [`SyncOrchestrator::notify_progress`] that takes
/// `progress`/`on_progress` as separate arguments rather than `&mut self`.
///
/// Needed for the callbacks passed into
/// [`crate::catchpoint::import_catchpoint_file_with_progress`] and
/// [`crate::catchpoint::download_lookback_blocks`]: those closures also
/// capture other `SyncOrchestrator` fields (e.g. `self.backend`) via
/// disjoint field capture, so they cannot call an `&mut self` method
/// (which would require a whole-`self` borrow) without conflicting.
fn notify_progress_fields(progress: &mut SyncProgress, on_progress: &Option<ProgressCallback>) {
    progress.update_elapsed();
    progress.estimate_eta();
    if let Some(cb) = on_progress {
        cb(progress);
    }
}

// ---------------------------------------------------------------------------
// SyncBackend — trait abstracting network operations
// ---------------------------------------------------------------------------

/// Trait abstracting all network operations needed by the sync orchestrator.
///
/// This keeps the `algo-ledger` crate independent of `algo-rest-client`.
/// The CLI layer implements this trait using `AlgodClient`, `CatchpointDownloader`,
/// and `ParallelBlockFetcher`.
///
/// # Cancellation (issue #2121)
///
/// The blocking methods carry no token of their own. A backend whose calls
/// drive async requests on a runtime takes the orchestrator's token (the one
/// passed to [`SyncOrchestrator::set_cancel`]) at construction and ends every
/// call with [`cancelled_error`] as soon as it fires, so a node shutdown is
/// neither held up by an in-flight request nor races the runtime's teardown.
/// The orchestrator checks the token around each call as well.
pub trait SyncBackend: Send + Sync {
    /// Returns `true` if this is a no-op (stub) backend.
    ///
    /// When `true`, the orchestrator skips all phases and returns a
    /// zero-valued result. This is the default for backward compatibility
    /// when constructed via `SyncOrchestrator::new()`.
    fn is_noop(&self) -> bool {
        false
    }

    /// Download the catchpoint file for the given genesis ID and round, saving
    /// it to `dest_path`. This is a blocking operation.
    fn download_catchpoint(
        &self,
        genesis_id: &str,
        round: u64,
        dest_path: &std::path::Path,
    ) -> Result<(), AlgoError>;

    /// Retroactively penalize whichever peer served the most recent
    /// successful [`Self::download_catchpoint`] call, so a caller that
    /// retries after this backend's own downloaded data later fails a
    /// validation step outside this trait's view (catchpoint verification —
    /// issue #1636) can steer the retry toward a different candidate.
    ///
    /// Default no-op: only backends with real peer-ranking machinery (e.g.
    /// `AlgodSyncBackend`, whose `RankedCatchpointSource` already ranks
    /// peers by download outcome — issue #901/#1618) have anything useful
    /// to do here; `NoopBackend` and test fakes have no peers to rank.
    fn rank_last_catchpoint_peer_down(&self) {}

    /// Fetch a single block by round. Returns `(proto, header_data, block_data)`.
    ///
    /// Used for lookback block downloads.
    fn fetch_block_raw(&self, round: u64) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError>;

    /// Fetch and decode a block by round. Used during block replay.
    fn fetch_block(&self, round: u64) -> Result<Block, AlgoError>;

    /// Get the current network round (last committed round on the node).
    fn get_current_round(&self) -> Result<u64, AlgoError>;

    /// Discover the latest catchpoint label from the node.
    /// Returns `None` if the node does not advertise a catchpoint.
    fn discover_catchpoint(&self) -> Result<Option<String>, AlgoError>;

    /// Fetch the blocks of the range `[start, end]` (inclusive): THE primary
    /// block-range method (issues #1725, #1724); implementors override this
    /// one and [`SyncBackendExt::fetch_blocks_batch`] is derived from it, so
    /// wrappers forward only this method and cannot recurse into each other.
    ///
    /// The `concurrency` parameter hints at how many blocks to fetch in
    /// parallel. The default implementation fetches blocks sequentially;
    /// backends backed by an async runtime override this to use
    /// [`ParallelBlockFetcher`] for higher throughput.
    ///
    /// - `cancel` is the orchestrator's token: a backend running background
    ///   fetch tasks should derive a `child_token()` from it so a shutdown
    ///   during a long parallel fetch aborts promptly instead of waiting for
    ///   the batch (and its per-round retries) to finish.
    /// - The result is a [`BatchFetch`] (contract of issue #1719): the
    ///   in-order PREFIX that was served (`start..start+n`, possibly all of
    ///   it) plus, if the fetch did not complete, the error that stopped it
    ///   with its class preserved. The caller applies the prefix first, so a
    ///   retry does not re-fetch it. A short prefix with no error means the
    ///   peer genuinely does not have the next round (a 404 after a
    ///   non-empty prefix); an empty prefix with [`AlgoError::NotFound`] is
    ///   the same verdict for the first round. Transient, auth and decode
    ///   failures are always an `error`, never a silent short result.
    fn fetch_block_range(
        &self,
        start: u64,
        end: u64,
        _concurrency: usize,
        cancel: &CancellationToken,
    ) -> BatchFetch {
        let mut blocks = Vec::new();
        for round in start..=end {
            if cancel.is_cancelled() {
                return BatchFetch::cancelled(blocks, start, end);
            }
            match self.fetch_block(round) {
                Ok(block) => blocks.push((round, block)),
                // A 404 after a served prefix: the peer lacks the next round.
                Err(AlgoError::NotFound(_)) if !blocks.is_empty() => {
                    return BatchFetch::complete(blocks)
                }
                Err(e) => return BatchFetch::failed(blocks, e),
            }
        }
        BatchFetch::complete(blocks)
    }
}

/// The error a sync operation returns when its cancellation token fired
/// (node shutdown or an aborted catchup).
pub fn cancelled_error() -> AlgoError {
    AlgoError::Ledger {
        message: CANCELLED_MESSAGE.to_string(),
    }
}

/// The text of [`cancelled_error`].
const CANCELLED_MESSAGE: &str = "sync cancelled by user";

/// A catchpoint import's failure as the orchestrator reports it: a cancellation
/// (the token fired between chunks, issue #2142) is the ordinary
/// [`cancelled_error`], so the abort/shutdown handling applies to it; anything
/// else is a real failure and keeps its text.
fn import_failure(e: crate::catchpoint::CatchpointError) -> AlgoError {
    match e {
        crate::catchpoint::CatchpointError::Cancelled => cancelled_error(),
        e => AlgoError::Ledger {
            message: format!("catchpoint import failed: {e}"),
        },
    }
}

#[cfg(test)]
mod import_failure_tests {
    use super::*;
    use crate::catchpoint::CatchpointError;

    /// Issue #2142: an import cancelled between chunks is the ordinary
    /// cancellation (abort/shutdown handling applies); any other failure keeps
    /// its text.
    #[test]
    fn a_cancelled_import_is_the_ordinary_cancellation() {
        assert!(is_cancelled_error(&import_failure(
            CatchpointError::Cancelled
        )));
        let other = import_failure(CatchpointError::IntegrityError("truncated".to_string()));
        assert!(!is_cancelled_error(&other));
        assert!(
            other.to_string().contains("catchpoint import failed"),
            "{other}"
        );
    }
}

/// Whether `e` is [`cancelled_error`], i.e. the operation really ended
/// because its token fired. Cancellation handling (an abort's discard, a
/// shutdown's checkpoint) applies only to this error: any other error is real
/// and must reach the caller unchanged, even when a token fired too (issue
/// #2121).
pub fn is_cancelled_error(e: &AlgoError) -> bool {
    matches!(e, AlgoError::Ledger { message } if message == CANCELLED_MESSAGE)
}

/// Derived views over [`SyncBackend`]. A separate trait with a blanket impl,
/// so an implementor cannot define (and silently bypass) them: a manual impl
/// conflicts with the blanket one (issue #1755).
pub trait SyncBackendExt: SyncBackend {
    /// All-or-error view of [`SyncBackend::fetch_block_range`]: the whole
    /// range, an `Err`, or -- only when the
    /// peer does not have the next round -- the served prefix. A prefix
    /// served before a non-404 failure is discarded here; use
    /// [`SyncBackend::fetch_block_range`] to keep it.
    ///
    /// `cancel` is the caller's token (issue #2121: a caller that has one
    /// must pass it, not a fresh never-cancelled one).
    fn fetch_blocks_batch(
        &self,
        start: u64,
        end: u64,
        concurrency: usize,
        cancel: &CancellationToken,
    ) -> Result<Vec<(u64, Block)>, AlgoError> {
        let fetch = self.fetch_block_range(start, end, concurrency, cancel);
        match fetch.error {
            None => Ok(fetch.blocks),
            Some(e) => Err(e),
        }
    }
}

impl<T: SyncBackend + ?Sized> SyncBackendExt for T {}

/// Outcome of [`SyncBackend::fetch_block_range`].
#[derive(Debug)]
pub struct BatchFetch {
    /// The in-order prefix of the requested range that was served
    /// (`start..start + blocks.len()`). Possibly empty; possibly all of it.
    pub blocks: Vec<(u64, Block)>,
    /// Why the fetch stopped before the end of the range, if it did and the
    /// cause is known. `None` with a short `blocks` means the peer does not
    /// have the next round (a 404 after a non-empty prefix), exactly like a
    /// short `Ok` from [`SyncBackend::fetch_blocks_batch`].
    pub error: Option<AlgoError>,
}

impl BatchFetch {
    /// A fetch that produced `blocks` and no error.
    pub fn complete(blocks: Vec<(u64, Block)>) -> Self {
        Self {
            blocks,
            error: None,
        }
    }

    /// A fetch that served `blocks` and then stopped with `error`.
    pub fn failed(blocks: Vec<(u64, Block)>, error: AlgoError) -> Self {
        Self {
            blocks,
            error: Some(error),
        }
    }

    /// A fetch of `start..=end` that was cancelled after serving `blocks`
    /// (the one place the cancelled-error text is built, issue #1755).
    pub fn cancelled(blocks: Vec<(u64, Block)>, start: u64, end: u64) -> Self {
        Self::failed(
            blocks,
            AlgoError::Ledger {
                message: format!("block fetch for rounds {start}..={end} cancelled"),
            },
        )
    }
}

// ---------------------------------------------------------------------------
// SyncConfig
// ---------------------------------------------------------------------------

/// Configuration for a catchpoint sync operation.
#[derive(Debug, Clone)]
pub struct SyncConfig {
    /// Catchpoint label to sync to, or `None` for auto-discovery.
    pub catchpoint_label: Option<String>,
    /// URL of the algod REST API to fetch data from.
    pub algod_url: String,
    /// Authentication token for the algod REST API.
    pub algod_token: String,
    /// Genesis ID for the target network (e.g. "mainnet-v1.0").
    pub genesis_id: String,
    /// Genesis hash (32-byte SHA-256 digest).
    pub genesis_hash: [u8; 32],
    /// Ledger prefix for the on-disk database pair (e.g. `/var/lib/algod/ledger`).
    /// The tracker and block databases are derived as
    /// `<prefix>.tracker.sqlite` and `<prefix>.block.sqlite`, matching
    /// go-algorand's layout (`../go-algorand/ledger/ledger.go:327,336`).
    /// Legacy `*.sqlite` paths are accepted — the suffix is stripped to
    /// recover the prefix.
    pub db_path: PathBuf,
    /// Number of concurrent download tasks.
    pub concurrency: usize,
    /// Whether to enter follow mode after sync completes.
    pub follow_after_sync: bool,
    /// Whether to compare EvalDeltas during block replay.
    pub compare_mode: bool,
    /// Optional path for the on-disk Merkle trie.
    pub trie_path: Option<PathBuf>,
    /// Whether to execute AVM programs during block replay.
    pub avm_execute: bool,
    /// Whether to stop on first error during block replay.
    pub fail_fast: bool,
    /// Optional end round — stop replay at this round instead of the network tip.
    pub end_round: Option<u64>,
    /// SQLite `synchronous` pragma value applied to the bulk-import
    /// connection opened by [`SyncEngine::open_db`] — go's
    /// `AccountsRebuildSynchronousMode` (`config.Local`, issue #749).
    /// `1` (NORMAL) matches go's default and this field's previously
    /// hardcoded, unconditional value.
    pub accounts_rebuild_synchronous_mode: i64,
    /// Bounded-retry-then-abort budget for the lookback-block download
    /// phase (`run_download_lookback` -> `download_lookback_blocks_with_lookback`)
    /// — go's `Config.CatchupBlockDownloadRetryAttempts`
    /// (`catchup/catchpointService.go`'s `processStageBlocksDownload`,
    /// issue #1287). `1000` matches go's default
    /// (`config/local_defaults.go`, `version[9]:"1000"`) and this field's
    /// previously-nonexistent (unbounded) retry behavior.
    pub catchup_block_download_retry_attempts: u64,
    /// Minimum lag behind the replay target for a "peer lacks the block"
    /// answer to hand off to normal catchup instead of failing with a
    /// retryable error (issue #1725). See [`DEFAULT_HANDOFF_MIN_LAG_ROUNDS`];
    /// binaries resolve it once at startup from
    /// [`HANDOFF_MIN_LAG_ROUNDS_ENV`] via [`parse_handoff_min_lag_rounds`].
    pub handoff_min_lag_rounds: u64,
    /// Whether the chain is a go `devmode` one, whose blocks name no proposer
    /// (see [`crate::SqliteLedger::set_devmode_chain`]).
    pub devmode_chain: bool,
}

// ---------------------------------------------------------------------------
// SyncResult
// ---------------------------------------------------------------------------

/// Result of a completed sync operation.
#[derive(Debug, Clone)]
pub struct SyncResult {
    /// The round that the sync completed at.
    pub final_round: u64,
    /// Total number of accounts imported from the catchpoint snapshot.
    pub accounts_imported: u64,
    /// Number of blocks replayed after the catchpoint round.
    pub blocks_replayed: u64,
    /// Total wall-clock duration of the sync.
    pub duration: Duration,
    /// `Some` when block replay ended before the network tip because the
    /// peer could not serve the remaining blocks (issue #1719). The ledger
    /// is consistent at [`ReplayStoppedEarly::stopped_at_round`]; the
    /// caller's normal catchup/follow service must continue from there.
    pub stopped_early: Option<ReplayStoppedEarly>,
}

/// Replay ended short of its target because the peer served no more blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayStoppedEarly {
    /// Last round applied to the ledger.
    pub stopped_at_round: u64,
    /// Round replay was trying to reach.
    pub target_round: u64,
}

impl std::fmt::Display for ReplayStoppedEarly {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "stopped at round {}: peer cannot serve blocks beyond (target {})",
            self.stopped_at_round, self.target_round
        )
    }
}

// ---------------------------------------------------------------------------
// State persistence helpers
// ---------------------------------------------------------------------------

// G6 part 3 (TASK-107): sync-state persistence migrated off the
// retired `algod_rust_meta` table onto namespaced rows in
// `catchpointstate` — Go's own k-v table, which ignores unknown ids
// (precedent: TASK-110's `algod_rust_kvstore_null_norm_v1` marker).
// The id prefix `algod_rust_sync_` keeps these rows visibly
// Rust-private; `migrate_off_algod_rust_meta` (sqlite.rs) copies
// pre-existing rows across on first open.
/// A replay fetch failure with "the peer does not have that round" semantics
/// only hands off to normal catchup when the missing round is at least this
/// many rounds behind `target_round` (issue #1719). Closer than that, the
/// target came from the status endpoint and the block peer is merely lagging
/// it, which is a retryable error. A fixed round count, not a function of the
/// batch size/concurrency: it states how far behind the tip a peer must be
/// before "cannot serve old rounds" is the credible reading.
///
/// This is a heuristic with no go-algorand counterpart (go's catchpoint
/// service has no hand-off). 64 rounds is roughly three minutes of mainnet
/// blocks: far beyond ordinary status-vs-block-peer skew, far below any
/// archival-retention boundary. Override per orchestrator with
/// [`SyncConfig::handoff_min_lag_rounds`], which binaries fill from the
/// [`HANDOFF_MIN_LAG_ROUNDS_ENV`] environment variable once at startup
/// (issue #1725); `0` hands off on any "peer lacks the block" answer.
pub const DEFAULT_HANDOFF_MIN_LAG_ROUNDS: u64 = 64;

/// Attempts the post-catchpoint replay makes for one round before it gives
/// up (issue #2660). go fetches the rounds after the catchpoint round in its
/// normal catchup service, whose `fetchAndWrite` retries every failed fetch
/// of a round up to `catchupRetryLimit` = 500 times, ranking the failing peer
/// down each time (go-algorand v5.1.1 `catchup/service.go` L47, L303-385).
pub const REPLAY_FETCH_RETRY_LIMIT: u32 = 500;

/// Environment variable overriding [`DEFAULT_HANDOFF_MIN_LAG_ROUNDS`]: a
/// non-negative integer round count. Unset, empty or unparseable values use
/// the default.
pub const HANDOFF_MIN_LAG_ROUNDS_ENV: &str = "ALGOD_RUST_HANDOFF_MIN_LAG_ROUNDS";

/// Interpret the raw value of [`HANDOFF_MIN_LAG_ROUNDS_ENV`].
pub fn parse_handoff_min_lag_rounds(raw: Option<&str>) -> u64 {
    match raw.map(str::trim) {
        None | Some("") => DEFAULT_HANDOFF_MIN_LAG_ROUNDS,
        Some(v) => v.parse().unwrap_or_else(|_| {
            tracing::warn!(
                value = v,
                default = DEFAULT_HANDOFF_MIN_LAG_ROUNDS,
                "ignoring unparseable {HANDOFF_MIN_LAG_ROUNDS_ENV}"
            );
            DEFAULT_HANDOFF_MIN_LAG_ROUNDS
        }),
    }
}

const SYNC_STATE_KEY: &str = "algod_rust_sync_state";
const SYNC_CATCHPOINT_LABEL_KEY: &str = "algod_rust_sync_catchpoint_label";
const SYNC_CATCHPOINT_ROUND_KEY: &str = "algod_rust_sync_catchpoint_round";
const SYNC_CATCHPOINT_FILE_KEY: &str = "algod_rust_sync_catchpoint_file";
/// 1 while the live tables hold the imported, not yet finished snapshot (the
/// import's cutover replaced them), 0 while they do not. Written by the
/// cutover's own transaction (issue #2141), so it cannot disagree with them.
const SYNC_CUT_OVER_KEY: &str = "algod_rust_sync_cut_over";
/// `"<balances_round>,<catchpoint_round>"` (either part may be empty): the
/// header rows in `blockdb.blocks` that a committed cutover rollback still has
/// to delete. Written inside the rollback's transaction, removed once the
/// rows are gone, so a crash in between is finished by the next run
/// ([`cleanup_pending_header_rows`], issue #2141).
const SYNC_HEADER_CLEANUP_KEY: &str = "algod_rust_sync_header_cleanup";

/// Delete the catchup's synthesized header rows a committed rollback recorded
/// in [`SYNC_HEADER_CLEANUP_KEY`], then clear the record. Idempotent: every
/// step can be repeated after a crash or a failed delete (the record stays
/// until the deletes succeed).
fn cleanup_pending_header_rows(conn: &Connection) -> Result<(), AlgoError> {
    let table_exists: bool = conn
        .query_row(
            "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type='table' AND name='catchpointstate'",
            [],
            |row| row.get(0),
        )
        .map_err(|e| AlgoError::Ledger {
            message: format!("check catchpointstate existence: {e}"),
        })?;
    if !table_exists {
        return Ok(());
    }
    let Some(spec) = get_sync_str(conn, SYNC_HEADER_CLEANUP_KEY)? else {
        return Ok(());
    };
    let mut parts = spec.split(',').map(|p| p.trim().parse::<i64>().ok());
    let balances_round = parts.next().flatten();
    let catchpoint_round = parts.next().flatten();
    let delete_err = |e: rusqlite::Error| AlgoError::Ledger {
        message: format!("remove catchup header rows: {e}"),
    };
    // The header row `initialize_meta_from_catchpoint` synthesized (an empty
    // `blkdata`), never a real archived block.
    if let Some(round) = balances_round {
        conn.execute(
            "DELETE FROM blockdb.blocks WHERE rnd = ?1 AND blkdata IS NOT NULL \
             AND length(blkdata) = 0",
            rusqlite::params![round],
        )
        .map_err(delete_err)?;
    }
    // The real catchpoint-round header stored for the early fast-forward
    // (issue #1650): only while it is above the restored `acctbase`, where
    // nothing the ledger really committed can be.
    if let Some(round) = catchpoint_round {
        conn.execute(
            "DELETE FROM blockdb.blocks WHERE rnd = ?1 AND rnd > COALESCE( \
             (SELECT rnd FROM acctrounds WHERE id = 'acctbase'), -1)",
            rusqlite::params![round],
        )
        .map_err(delete_err)?;
    }
    delete_sync_row(conn, SYNC_HEADER_CLEANUP_KEY)
}

/// Persist the current sync state to `catchpointstate` with namespaced
/// `algod_rust_sync_*` ids.
///
/// Stores the state string, catchpoint label, catchpoint round, and
/// catchpoint file path so that a crashed sync can be resumed.
pub fn persist_sync_state(
    conn: &Connection,
    state: &SyncState,
    catchpoint_label: Option<&str>,
    catchpoint_round: Option<u64>,
    catchpoint_file: Option<&str>,
) -> Result<(), AlgoError> {
    persist_sync_state_with_cut_over(
        conn,
        state,
        catchpoint_label,
        catchpoint_round,
        catchpoint_file,
        None,
    )
}

/// [`persist_sync_state`] that also records whether the live tables are the
/// imported snapshot (`cut_over`, issue #2141). `None` records nothing: a
/// reader then falls back to the state ordinal, as markers written before the
/// flag existed require.
///
/// The marker rows are written under one savepoint, so they commit together
/// with each other and, when `conn` is inside a transaction (the cutover's),
/// with that transaction.
pub fn persist_sync_state_with_cut_over(
    conn: &Connection,
    state: &SyncState,
    catchpoint_label: Option<&str>,
    catchpoint_round: Option<u64>,
    catchpoint_file: Option<&str>,
    cut_over: Option<bool>,
) -> Result<(), AlgoError> {
    savepoint_sql(conn, "SAVEPOINT sync_marker")?;
    let written = write_sync_rows(
        conn,
        state,
        catchpoint_label,
        catchpoint_round,
        catchpoint_file,
        cut_over,
    );
    end_marker_savepoint(conn, written, "ROLLBACK TO sync_marker")
}

fn savepoint_sql(conn: &Connection, sql: &str) -> Result<(), AlgoError> {
    conn.execute_batch(sql).map_err(|e| AlgoError::Ledger {
        message: format!("sync marker savepoint ({sql}): {e}"),
    })
}

fn end_marker_savepoint(
    conn: &Connection,
    written: Result<(), AlgoError>,
    rollback_sql: &str,
) -> Result<(), AlgoError> {
    if written.is_err() {
        if let Err(e) = savepoint_sql(conn, rollback_sql) {
            // Keep the write's own error; the release below still runs, or the
            // open savepoint would hold the write lock on an autocommit
            // connection.
            tracing::warn!(error = %e, "could not roll back the failed sync marker write");
        }
    }
    let released = savepoint_sql(conn, "RELEASE sync_marker");
    written?;
    released
}

fn write_sync_rows(
    conn: &Connection,
    state: &SyncState,
    catchpoint_label: Option<&str>,
    catchpoint_round: Option<u64>,
    catchpoint_file: Option<&str>,
    cut_over: Option<bool>,
) -> Result<(), AlgoError> {
    // `catchpointstate` is created by `SCHEMA_TRACKER_SQL`; ensure it
    // exists defensively in case a caller invokes this against a
    // partially-initialized connection.
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS catchpointstate (
             id     TEXT PRIMARY KEY,
             intval INTEGER,
             strval TEXT
         );",
    )
    .map_err(|e| AlgoError::Ledger {
        message: format!("create catchpointstate error: {e}"),
    })?;

    set_sync_str(conn, SYNC_STATE_KEY, &state.to_db_string())?;

    if let Some(label) = catchpoint_label {
        set_sync_str(conn, SYNC_CATCHPOINT_LABEL_KEY, label)?;
    } else {
        delete_sync_row(conn, SYNC_CATCHPOINT_LABEL_KEY)?;
    }
    if let Some(round) = catchpoint_round {
        set_sync_int(conn, SYNC_CATCHPOINT_ROUND_KEY, round as i64)?;
    } else {
        delete_sync_row(conn, SYNC_CATCHPOINT_ROUND_KEY)?;
    }
    if let Some(file) = catchpoint_file {
        set_sync_str(conn, SYNC_CATCHPOINT_FILE_KEY, file)?;
    } else {
        delete_sync_row(conn, SYNC_CATCHPOINT_FILE_KEY)?;
    }
    if let Some(cut_over) = cut_over {
        set_sync_int(conn, SYNC_CUT_OVER_KEY, i64::from(cut_over))?;
    } else {
        delete_sync_row(conn, SYNC_CUT_OVER_KEY)?;
    }

    Ok(())
}

/// Restore the sync state from `catchpointstate`.
///
/// Returns `None` if no persisted state exists.
pub fn restore_sync_state(conn: &Connection) -> Result<Option<PersistedSyncState>, AlgoError> {
    let table_exists: bool = conn
        .query_row(
            "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type='table' AND name='catchpointstate'",
            [],
            |row| row.get(0),
        )
        .map_err(|e| AlgoError::Ledger {
            message: format!("check catchpointstate existence: {e}"),
        })?;
    if !table_exists {
        return Ok(None);
    }

    let state_str = get_sync_str(conn, SYNC_STATE_KEY)?;
    let state_str = match state_str {
        Some(s) => s,
        None => return Ok(None),
    };

    let state = match SyncState::from_db_string(&state_str) {
        Some(s) => s,
        None => return Ok(None),
    };

    let catchpoint_label = get_sync_str(conn, SYNC_CATCHPOINT_LABEL_KEY)?;
    let catchpoint_round = get_sync_int(conn, SYNC_CATCHPOINT_ROUND_KEY)?.map(|v| v as u64);
    let catchpoint_file = get_sync_str(conn, SYNC_CATCHPOINT_FILE_KEY)?;
    let cut_over = get_sync_int(conn, SYNC_CUT_OVER_KEY)?.map(|v| v != 0);

    Ok(Some(PersistedSyncState {
        state,
        catchpoint_label,
        catchpoint_round,
        catchpoint_file,
        cut_over,
    }))
}

/// Clear persisted sync state from the database.
pub fn clear_sync_state(conn: &Connection) -> Result<(), AlgoError> {
    let table_exists: bool = conn
        .query_row(
            "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type='table' AND name='catchpointstate'",
            [],
            |row| row.get(0),
        )
        .map_err(|e| AlgoError::Ledger {
            message: format!("check catchpointstate existence: {e}"),
        })?;
    if !table_exists {
        return Ok(());
    }

    for key in &[
        SYNC_STATE_KEY,
        SYNC_CATCHPOINT_LABEL_KEY,
        SYNC_CATCHPOINT_ROUND_KEY,
        SYNC_CATCHPOINT_FILE_KEY,
        SYNC_CUT_OVER_KEY,
    ] {
        delete_sync_row(conn, key)?;
    }

    Ok(())
}

/// Persisted sync state read from the database.
#[derive(Debug, Clone)]
pub struct PersistedSyncState {
    /// The sync phase that was in progress or last completed.
    pub state: SyncState,
    /// The catchpoint label being synced to.
    pub catchpoint_label: Option<String>,
    /// The catchpoint round.
    pub catchpoint_round: Option<u64>,
    /// Path to the downloaded catchpoint file.
    pub catchpoint_file: Option<String>,
    /// Whether the live tables are the imported snapshot, as recorded by the
    /// cutover's own transaction (issue #2141). `None` for a marker written
    /// before the flag existed: those were written only after a cutover for
    /// states from `ImportingLedger` on, so [`Self::is_cut_over`] falls back
    /// to the state ordinal. Evidence: before #2136 the only
    /// `ImportingLedger` write was `run_import_ledger`'s, after its cutover;
    /// since #2136 `handle_cancellation` runs only from the download,
    /// lookback and replay phases (never inside the import), and
    /// `marker_state_for` only raises a state to `ImportingLedger` for a
    /// ledger that is cut over. So an absent flag at `ImportingLedger` or
    /// later always meant cut over.
    pub cut_over: Option<bool>,
}

impl PersistedSyncState {
    /// Whether the live ledger holds the marker's (unverified or later)
    /// snapshot.
    pub fn is_cut_over(&self) -> bool {
        self.cut_over
            .unwrap_or_else(|| phase_ordinal(&self.state) >= 2)
    }
}

fn delete_sync_row(conn: &Connection, key: &str) -> Result<(), AlgoError> {
    conn.execute(
        "DELETE FROM catchpointstate WHERE id = ?1",
        rusqlite::params![key],
    )
    .map_err(|e| AlgoError::Ledger {
        message: format!("delete sync '{key}': {e}"),
    })?;
    Ok(())
}

fn set_sync_str(conn: &Connection, key: &str, value: &str) -> Result<(), AlgoError> {
    conn.execute(
        "INSERT INTO catchpointstate (id, strval) VALUES (?1, ?2) \
         ON CONFLICT(id) DO UPDATE SET strval = excluded.strval, intval = NULL",
        rusqlite::params![key, value],
    )
    .map_err(|e| AlgoError::Ledger {
        message: format!("set sync '{key}': {e}"),
    })?;
    Ok(())
}

fn set_sync_int(conn: &Connection, key: &str, value: i64) -> Result<(), AlgoError> {
    conn.execute(
        "INSERT INTO catchpointstate (id, intval) VALUES (?1, ?2) \
         ON CONFLICT(id) DO UPDATE SET intval = excluded.intval, strval = NULL",
        rusqlite::params![key, value],
    )
    .map_err(|e| AlgoError::Ledger {
        message: format!("set sync '{key}': {e}"),
    })?;
    Ok(())
}

fn get_sync_str(conn: &Connection, key: &str) -> Result<Option<String>, AlgoError> {
    use rusqlite::OptionalExtension;
    let val: Option<String> = conn
        .query_row(
            "SELECT strval FROM catchpointstate WHERE id = ?1",
            rusqlite::params![key],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| AlgoError::Ledger {
            message: format!("get sync '{key}': {e}"),
        })?;
    Ok(val)
}

fn get_sync_int(conn: &Connection, key: &str) -> Result<Option<i64>, AlgoError> {
    use rusqlite::OptionalExtension;
    let val: Option<i64> = conn
        .query_row(
            "SELECT intval FROM catchpointstate WHERE id = ?1",
            rusqlite::params![key],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| AlgoError::Ledger {
            message: format!("get sync '{key}': {e}"),
        })?;
    Ok(val)
}

// ---------------------------------------------------------------------------
// SyncOrchestrator
// ---------------------------------------------------------------------------

/// Where [`SyncOrchestrator::set_import_failpoint`] makes the import phase
/// fail or die (issue #2141). Test hook only, scoped to one orchestrator
/// instance: nothing in a production path reads the environment or a global.
#[cfg(any(test, feature = "test-hooks"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportFailpoint {
    /// Error inside the cutover transaction, just before its commit: the
    /// cutover (and any marker write riding with it) must roll back.
    BeforeCutoverCommit,
    /// Error right after the cutover transaction committed.
    AfterCutoverCommit,
    /// Hard-abort the process right after the cutover transaction committed
    /// (no unwinding, no destructors: like `kill -9`).
    AbortAfterCutoverCommit,
    /// `initialize_meta_from_catchpoint` fails.
    InitializeMetaFails,
    /// The marker write inside the cutover ROLLBACK's transaction fails, so
    /// the rollback cannot commit.
    RollbackMarkerWriteFails,
    /// The process "dies" right after the cutover rollback committed, before
    /// the synthesized header rows are deleted (the rollback returns at once).
    CrashAfterRollbackCommit,
}

/// Orchestrator that coordinates all phases of a catchpoint sync.
///
/// Modeled after Go's `CatchpointCatchupService` in
/// `go-algorand/catchup/catchpointService.go`, adapted for our Rust pipeline.
///
/// Network operations are delegated to a [`SyncBackend`] implementation,
/// keeping this crate independent of the REST client.
pub struct SyncOrchestrator {
    config: SyncConfig,
    state: SyncState,
    progress: SyncProgress,
    backend: Box<dyn SyncBackend>,
    /// Path where the downloaded catchpoint file is stored.
    catchpoint_file_path: Option<PathBuf>,
    /// Where the download phase writes the catchpoint file, set BEFORE the
    /// download starts (issue #2121): an abort mid-download removes the
    /// partial file (and its `.tmp`), which `catchpoint_file_path`, set only
    /// on success, cannot name.
    catchpoint_download_path: Option<PathBuf>,
    /// The import's atomic cutover replaced the live tables (in this run, or
    /// in the earlier run this one resumed past the import). From then on an
    /// abort can only undo it through `cutover_backup` (issue #2121). Mirrors
    /// the marker's `cut_over` flag, which the cutover's own transaction (and
    /// its rollback's) writes, so the two cannot disagree (issue #2141).
    ledger_cut_over: bool,
    /// `cutover_backup` holds the PRE-catchup ledger: the import cut over a
    /// ledger that had not been cut over before. False in a run resumed with
    /// the ledger already cut over (issue #2121): its re-import's backup
    /// snapshots the earlier process's unverified cutover, so restoring it
    /// does not make the ledger pre-catchup again.
    cutover_backup_pre_catchup: bool,
    /// The lookback retry backoff, `lookback_retry_backoff_ms` by default
    /// (250 ms doubling, capped at 5 s). It is the test seam for the retry
    /// loop: a test that drives `run_download_lookback` against a failing
    /// backend MUST set it (to `|_| 0` for speed, or a long delay to test
    /// cancellation during the backoff), or it waits out real backoffs
    /// (issue #2121).
    lookback_retry_backoff: fn(u32) -> u64,
    /// Delay before retrying a failed post-catchpoint replay fetch (issue
    /// #2660), `lookback_retry_backoff_ms` by default. Test seam like
    /// `lookback_retry_backoff`: a test driving `run_replay_blocks` against a
    /// failing backend sets it to `|_| 0`.
    replay_retry_backoff: fn(u32) -> u64,
    /// Parsed catchpoint label round (== `blocks_round`, the round of the
    /// block whose header digest anchors the label — used for block/lookback
    /// downloads, which need the actual block round, not the account
    /// snapshot round). See [`Self::balances_round`] for the round that
    /// `acctrounds('acctbase')` is stamped with after import; the two are
    /// legitimately different (`blocks_round == balances_round +
    /// CatchpointLookback`, go-algorand's shorter-deltas-lookback design).
    catchpoint_round: Option<u64>,
    /// The account-snapshot round (`CatchpointFileHeader.balances_round`),
    /// set once the import phase reads the catchpoint file header.
    /// `CatchpointImporter::atomic_cutover` stamps `acctrounds('acctbase')`
    /// from this value, so post-import validation must check against it —
    /// not against [`Self::catchpoint_round`] (issue #1056).
    balances_round: Option<u64>,
    /// `Some(round)` when the catchpoint file carries algod-rust's
    /// [`crate::catchpoint::parser::STATE_ROUND_MARKER_FILENAME`] marker,
    /// i.e. it was produced by algod-rust's own exporter and its account
    /// data already reflects `round` (== `catchpoint_round`) even though the
    /// header says `balances_round` (issue #1463 / #1654). `None` for every
    /// go-produced catchpoint, whose account data is the state at
    /// `balances_round`: the ledger is then only at `balances_round`, and
    /// `run_replay_blocks` must apply the stored lookback blocks
    /// `(balances_round, catchpoint_round]` to reach `catchpoint_round`,
    /// exactly as go's trackers do when they load such a ledger.
    embedded_state_round: Option<u64>,
    /// The catchpoint label string in use.
    resolved_label: Option<String>,
    /// Block header digest extracted from the catchpoint file header.
    block_header_digest: Option<[u8; 32]>,
    /// Accounts imported during the import phase.
    accounts_imported: u64,
    /// Everything the import phase's `atomic_cutover` preserved of the
    /// pre-catchup live tables/`acctrounds`/`accounttotals`/`catchpointstate`
    /// values, so a subsequent verification failure can roll the cutover
    /// back rather than leaving the on-disk ledger observably at the new,
    /// unverified round (issue #1633). Set by [`Self::run_import_ledger`];
    /// consumed by [`Self::run_verify_ledger`] on either its success path
    /// (`finalize_cutover`) or its failure path (`rollback_cutover`).
    cutover_backup: Option<crate::catchpoint::CutoverBackup>,
    /// The catchpoint round's own raw block (`(proto, hdrdata, blkdata)`),
    /// eagerly fetched and cached by [`Self::run_download_ledger`] while the
    /// round is still fresh — well before the (potentially 30-45 minute)
    /// import+verify phases run. [`Self::run_download_lookback`] consumes
    /// this instead of re-fetching `catchpoint_round` from the network at
    /// that late stage, where a non-archival single-peer relay's retention
    /// window may have already aged the round out (issue #1649). `None`
    /// when the early fetch failed or was never attempted (e.g. resuming
    /// from persisted state in a new process) — `run_download_lookback`
    /// falls back to its own (pre-existing) network fetch in that case, so
    /// this field can only improve behavior, never regress it.
    cached_catchpoint_block: Option<(String, Vec<u8>, Vec<u8>)>,
    /// Blocks replayed during the replay phase.
    blocks_replayed: u64,
    /// The final round reached after replay.
    final_round: u64,
    /// Set when replay handed off before reaching its target (issue #1719).
    replay_stopped_early: Option<ReplayStoppedEarly>,
    /// Cancellation token — checked between phases and during long operations.
    cancel: CancellationToken,
    /// Fired together with `cancel` when the user ABORTS the catchup (`DELETE
    /// /v2/catchup`) rather than the node shutting down (issue #2121): see
    /// [`Self::set_abort`].
    abort: CancellationToken,
    /// Optional progress callback — invoked on state transitions and periodic updates.
    on_progress: Option<ProgressCallback>,
    /// Accumulated EvalDelta comparison stats (when compare_mode or avm_execute is enabled).
    eval_delta_stats: EvalDeltaStats,
    /// Test hook (see [`ImportFailpoint`]).
    #[cfg(any(test, feature = "test-hooks"))]
    import_failpoint: Option<ImportFailpoint>,
}

impl SyncOrchestrator {
    /// Create a new orchestrator in the Idle state with the default
    /// (no-op) backend.
    ///
    /// To use a real network backend, call [`with_backend`](Self::with_backend)
    /// instead.
    pub fn new(config: SyncConfig) -> Self {
        Self::with_backend(config, NoopBackend)
    }

    /// Create a new orchestrator with a specific backend implementation.
    pub fn with_backend(config: SyncConfig, backend: impl SyncBackend + 'static) -> Self {
        SyncOrchestrator {
            config,
            state: SyncState::Idle,
            progress: SyncProgress::default(),
            backend: Box::new(backend),
            catchpoint_file_path: None,
            catchpoint_download_path: None,
            ledger_cut_over: false,
            cutover_backup_pre_catchup: false,
            lookback_retry_backoff: lookback_retry_backoff_ms,
            replay_retry_backoff: lookback_retry_backoff_ms,
            catchpoint_round: None,
            cached_catchpoint_block: None,
            balances_round: None,
            embedded_state_round: None,
            resolved_label: None,
            block_header_digest: None,
            accounts_imported: 0,
            cutover_backup: None,
            blocks_replayed: 0,
            final_round: 0,
            replay_stopped_early: None,
            cancel: CancellationToken::new(),
            abort: CancellationToken::new(),
            on_progress: None,
            eval_delta_stats: EvalDeltaStats::default(),
            #[cfg(any(test, feature = "test-hooks"))]
            import_failpoint: None,
        }
    }

    /// Make the import phase fail or die at `failpoint` (test hook, issue
    /// #2141).
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn set_import_failpoint(&mut self, failpoint: Option<ImportFailpoint>) {
        self.import_failpoint = failpoint;
    }

    /// Whether the import failpoint `which` is armed.
    #[cfg(any(test, feature = "test-hooks"))]
    fn failpoint_is(&self, which: ImportFailpoint) -> bool {
        self.import_failpoint == Some(which)
    }

    /// Set a cancellation token for graceful shutdown.
    ///
    /// When the token is cancelled, the orchestrator will finish the current
    /// atomic operation, persist checkpoint state, and return an error.
    pub fn set_cancel(&mut self, cancel: CancellationToken) {
        self.cancel = cancel;
    }

    /// Set the token that marks a cancellation as an ABORT (issue #2121),
    /// mirroring go's `CatchpointCatchupService`: `Abort()` fires its abort
    /// context and then the main one, `Stop()` only the main one, and a stage
    /// that sees the main context cancelled calls `stopOrAbort`, which
    /// `abort`s (`ResetStagingBalances`: the catchup state is discarded) only
    /// when the abort context fired, and otherwise leaves the state on disk
    /// for the next start to resume.
    ///
    /// Fire it BEFORE the [`Self::set_cancel`] token. A cancelled run with
    /// `abort` fired discards its resume marker, the staging tables and the
    /// downloaded catchpoint file, so a later catchup (for this label or any
    /// other) starts fresh; without it, a cancellation (node shutdown)
    /// persists the marker and the next run resumes from it.
    pub fn set_abort(&mut self, abort: CancellationToken) {
        self.abort = abort;
    }

    /// Set a progress callback that is invoked on state transitions and
    /// periodic within-phase progress updates.
    pub fn set_progress_callback(&mut self, cb: ProgressCallback) {
        self.on_progress = Some(cb);
    }

    /// Whether the catchpoint was cut over into the live ledger and not rolled
    /// back (this run's import, or an earlier process's). Read after `run`
    /// returns, Ok or Err (issue #2121).
    pub fn ledger_cut_over(&self) -> bool {
        self.ledger_cut_over
    }

    /// Returns a reference to the current sync state.
    pub fn state(&self) -> &SyncState {
        &self.state
    }

    /// Returns a reference to the current progress.
    pub fn progress(&self) -> &SyncProgress {
        &self.progress
    }

    /// Returns a reference to the config.
    pub fn config(&self) -> &SyncConfig {
        &self.config
    }

    /// Invoke the progress callback, if set.
    fn notify_progress(&mut self) {
        self.progress.update_elapsed();
        self.progress.estimate_eta();
        if let Some(ref cb) = self.on_progress {
            cb(&self.progress);
        }
    }

    /// Check if cancellation has been requested. If so, persist state and
    /// return an error.
    fn check_cancelled(&self) -> Result<(), AlgoError> {
        if self.cancel.is_cancelled() {
            Err(cancelled_error())
        } else {
            Ok(())
        }
    }

    /// Persist checkpoint and return a cancellation error.
    ///
    /// Persisted for an abort too: `run` then discards it, unless the
    /// catchpoint is already applied (see [`Self::stop_aborted_catchup`]).
    fn handle_cancellation(&self) -> AlgoError {
        tracing::info!(state = %self.state, "persisting checkpoint before shutdown");
        if let Ok(conn) = self.open_db() {
            self.persist_marker(&conn, &self.state.clone());
        }
        cancelled_error()
    }

    /// The marker state to persist for `state` (issue #2121): never below the
    /// ledger's actual state. A ledger that is cut over (`ledger_cut_over`)
    /// keeps a marker at least `ImportingLedger`, whatever earlier phase this
    /// run happens to be re-running (a re-download after a rejected snapshot,
    /// say), so a later run still knows the ledger holds an unverified
    /// snapshot and an abort cannot discard it.
    fn marker_state_for(&self, state: &SyncState) -> SyncState {
        if self.ledger_cut_over && phase_ordinal(state) < phase_ordinal(&SyncState::ImportingLedger)
        {
            SyncState::ImportingLedger
        } else {
            state.clone()
        }
    }

    /// The directory the catchpoint files live in: next to the ledger DB.
    fn catchpoint_dir(&self) -> PathBuf {
        match self.config.db_path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        }
    }

    /// Persist the resume marker `state` with this run's label, round and
    /// catchpoint file (issue #2121: the one place that writes it). Best
    /// effort: a failure is logged.
    fn persist_marker(&self, conn: &Connection, state: &SyncState) {
        // Every marker write goes through here, so the invariant (the marker
        // never regresses below the ledger's actual state) holds for all of
        // them. A rollback that really restored the pre-catchup ledger has
        // already cleared `ledger_cut_over`.
        let state = &self.marker_state_for(state);
        if let Err(e) = persist_sync_state_with_cut_over(
            conn,
            state,
            self.resolved_label.as_deref(),
            self.catchpoint_round,
            self.catchpoint_file_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .as_deref(),
            Some(self.ledger_cut_over),
        ) {
            tracing::warn!(state = %state, error = %e, "failed to persist the sync state");
        }
    }

    /// Wind up a run the user aborted (issue #2121), mirroring go's
    /// `CatchpointCatchupService`: an abort is effective only until its
    /// `Switch` stage applies the catchpoint to the live ledger (`abort` ->
    /// `ResetStagingBalances` discards the staging data; nothing can undo a
    /// completed switch). Here the import's atomic cutover applies it early,
    /// so:
    /// - before the cutover: discard the resume marker, the staging tables
    ///   and the downloaded (or partially downloaded) catchpoint file, so a
    ///   later catchup, for this label or another, starts fresh;
    /// - after the cutover, while its backup still exists (verification not
    ///   finished): roll the cutover back, restoring the pre-catchup ledger,
    ///   then discard as above;
    /// - once the cutover is final (verified, or applied by an earlier
    ///   process): the ledger already holds the catchpoint, so discarding
    ///   would strand it unverified and without its lookback blocks. Keep
    ///   the marker instead, exactly like a node shutdown, so the next
    ///   catchup resumes and finishes it.
    ///
    /// Known limitation (kept from #2121, see #2181): the cutover backup is
    /// held in memory only. After a process restart a resumed run has no
    /// backup (`cutover_backup_pre_catchup` is false), so an abort or a failed
    /// verification can only keep the unverified snapshot; the pre-catchup
    /// ledger is not recoverable. Persisting the backup would make a safe
    /// abort possible.
    ///
    /// Returns the error `run` reports.
    fn stop_aborted_catchup(&mut self) -> AlgoError {
        // Undoable only through a backup of the PRE-catchup ledger.
        let undoable = self.cutover_backup.is_some() && self.cutover_backup_pre_catchup;
        if self.ledger_cut_over && !undoable {
            tracing::warn!(
                state = %self.state,
                "catchpoint catchup aborted after the catchpoint was applied to the ledger: \
                 keeping its state so the next catchup resumes it (go only aborts before its \
                 switch stage)"
            );
            return cancelled_error();
        }
        let conn = match self.open_db() {
            Ok(conn) => conn,
            Err(e) => {
                // Nothing on disk can be checked or discarded: keep it all.
                tracing::warn!(
                    error = %e,
                    "aborted catchup: could not open the database; keeping its state"
                );
                return cancelled_error();
            }
        };
        if self.cutover_backup.is_some()
            && !self.rollback_cutover_on_failure(&conn, "catchpoint catchup aborted")
        {
            // The ledger still holds the catchpoint and cannot be restored:
            // as after a final cutover, keep the state for a resume.
            tracing::warn!(
                state = %self.state,
                "catchpoint catchup aborted, but its cutover could not be rolled back: \
                 keeping its state so the next catchup resumes it"
            );
            return cancelled_error();
        }
        // The files this catchup may have left: those this run knows, and
        // those its marker names, which a resumed run aborted before its
        // download phase never loaded into memory (issue #2144). Read before
        // the marker is cleared.
        let mut files: Vec<PathBuf> = [
            self.catchpoint_file_path.take(),
            self.catchpoint_download_path.take(),
        ]
        .into_iter()
        .flatten()
        .collect();
        let mut rounds: Vec<u64> = self.catchpoint_round.into_iter().collect();
        let dir = self.catchpoint_dir();
        if let Ok(Some(marker)) = restore_sync_state(&conn) {
            files.extend(
                marker
                    .catchpoint_file
                    .and_then(|f| resolve_marker_catchpoint_path(std::path::Path::new(&f), &dir)),
            );
            rounds.extend(marker.catchpoint_round);
        }
        rounds.extend(
            self.config
                .catchpoint_label
                .as_deref()
                .and_then(|l| parse_catchpoint_label(l.trim()).ok())
                .map(|p| p.round),
        );
        files.extend(
            rounds
                .into_iter()
                .map(|round| dir.join(format!("catchpoint-{round}.tar.gz"))),
        );
        tracing::info!(
            state = %self.state,
            "catchpoint catchup aborted: discarding its resume marker and staging data"
        );
        if let Err(e) = clear_sync_state(&conn) {
            tracing::warn!(error = %e, "aborted catchup: could not clear the resume marker");
        }
        if let Err(e) = crate::catchpoint::importer::drop_staging_tables(&conn) {
            tracing::warn!(error = %e, "aborted catchup: could not drop the staging tables");
        }
        drop(conn);
        // The download future is gone and its writer threads have exited (the
        // backend waits for them before returning the cancellation), so no
        // file operation of it can land after these removals (issue #2139).
        // The sweep also takes the partial downloads of earlier runs.
        for path in &files {
            remove_catchpoint_file_and_tmp(path, &dir, "aborted catchup");
        }
        sweep_orphan_catchpoint_files(
            &dir,
            &SweepPolicy::partial_downloads_only(),
            "aborted catchup",
        );
        AlgoError::Ledger {
            message: "catchpoint catchup aborted by user".to_string(),
        }
    }

    /// What `run` does with a persisted, non-terminal marker for the label
    /// this run was asked for (issue #2137).
    ///
    /// go's `StartCatchup` -> `MakeNewCatchpointCatchupService` always starts
    /// a NEW catchup at `CatchpointCatchupStateInactive` with the requested
    /// label (its ledger-download stage runs `ResetStagingBalances`); only
    /// `MakeResumedCatchpointCatchupService` (node start) resumes the
    /// persisted label and stage, and while that service exists a request for
    /// another label is refused (`MakeCatchpointUnableToStartError`). go's
    /// live ledger is untouched until its final Switch stage, so it has no
    /// equivalent of a marker past `ImportingLedger`, where the import's
    /// early cutover put a snapshot of the marker's catchpoint into the live
    /// ledger (issue #2121). The table:
    ///
    /// | marker state                                  | same label | no label | other label |
    /// |-----------------------------------------------|------------|----------|-------------|
    /// | `Idle`, `DownloadingLedger` (not cut over)    | resume     | resume   | start over: clear marker, drop staging and file |
    /// | `ImportingLedger` (cut over, UNVERIFIED)      | resume     | resume   | start over, still cut over: marker rewritten for the new label with no file, so B is downloaded and imported over it and verified |
    /// | `VerifyingLedger`, `DownloadingLookback`, `ReplayingBlocks` | resume | resume | reject with go's unable-to-start error; marker, staging and file untouched |
    ///
    /// A marker with no label (or an unparseable one) is compared by its
    /// recorded round (or the `catchpoint-<round>` file name): the same round
    /// is "unknown but compatible" and resumes, another round is another
    /// catchpoint, and a marker recording nothing resumable is stale.
    /// The requested label's syntax is validated first, so a malformed
    /// request fails before anything is touched.
    fn classify_marker(&self, persisted: &PersistedSyncState) -> Result<MarkerAction, AlgoError> {
        let Some(requested) = self.config.catchpoint_label.as_deref() else {
            return Ok(MarkerAction::Resume);
        };
        let requested =
            parse_catchpoint_label(requested.trim()).map_err(|e| AlgoError::Ledger {
                message: format!("invalid catchpoint label '{requested}': {e}"),
            })?;
        let other = match persisted
            .catchpoint_label
            .as_deref()
            .map(|l| parse_catchpoint_label(l.trim()))
        {
            Some(Ok(marker)) => marker.round != requested.round || marker.hash != requested.hash,
            parsed => {
                if let Some(Err(e)) = &parsed {
                    tracing::error!(
                        label = ?persisted.catchpoint_label,
                        error = %e,
                        "the sync marker's catchpoint label is unparseable (corrupted marker)"
                    );
                }
                persisted_marker_round(persisted).is_none_or(|round| round != requested.round)
            }
        };
        if !other {
            return Ok(MarkerAction::Resume);
        }
        Ok(match phase_ordinal(&persisted.state) {
            0 | 1 => MarkerAction::StartOver { cut_over: false },
            // At the import state the recorded flag decides: a shutdown
            // inside the import persists this state before any cutover.
            2 => MarkerAction::StartOver {
                cut_over: persisted.is_cut_over(),
            },
            _ => MarkerAction::Reject,
        })
    }

    /// Refuse a catchup for another label than the verified-or-later marker's
    /// (see [`Self::classify_marker`]) with go's
    /// `MakeCatchpointUnableToStartError` text. Nothing on disk is touched.
    ///
    /// go's text is kept as the prefix; the hint after it is algod-rust's own
    /// (go has no cut-over state): this ledger already holds a snapshot of the
    /// other catchpoint, and the only way out is to discard the ledger (issue
    /// #2181, `docs/DEV_WORKFLOW.md`, "Abandoning a stuck cut-over catchup").
    fn reject_other_label(&mut self, persisted: &PersistedSyncState) -> AlgoError {
        // Past the import the ledger is cut over: report it as such.
        self.ledger_cut_over = true;
        let running = persisted
            .catchpoint_label
            .clone()
            .or_else(|| persisted_marker_round(persisted).map(|r| format!("round {r}")))
            .unwrap_or_default();
        AlgoError::Ledger {
            message: format!(
                "unable to start catchpoint catchup for '{}' - already catching up '{running}' \
                 (this ledger already holds a cut-over snapshot of that catchpoint; to abandon \
                 it, stop the node, delete the ledger and catchpoint files and restart: see \
                 \"Abandoning a stuck cut-over catchup\" in docs/DEV_WORKFLOW.md)",
                self.config.catchpoint_label.as_deref().unwrap_or_default()
            ),
        }
    }

    /// Start a new catchup for the requested label over a stale marker (see
    /// [`Self::classify_marker`] for when). Order matters: the marker is
    /// cleared (or rewritten for the new label) FIRST, and only if that
    /// succeeded are the staging tables and the stale file deleted, so a
    /// failure can never leave a stale marker next to deleted data. A marker
    /// failure is returned and nothing else is touched.
    ///
    /// For `cut_over` (marker at `ImportingLedger`) the marker is rewritten
    /// as "cut over, no file" for the requested label, which `run_phases`
    /// already treats as "download this label's file, then import it over the
    /// cut-over ledger"; an abort in the meantime keeps the marker rather
    /// than stranding the unverified snapshot.
    ///
    /// Returns the phase to resume from.
    fn start_over_for_requested_label(
        &mut self,
        conn: &Connection,
        persisted: &PersistedSyncState,
        cut_over: bool,
    ) -> Result<SyncState, AlgoError> {
        tracing::warn!(
            persisted_state = %persisted.state,
            persisted_label = ?persisted.catchpoint_label,
            requested = ?self.config.catchpoint_label,
            cut_over,
            "found a sync marker for a different catchpoint; starting a new catchup for \
             the requested one instead of resuming it"
        );
        self.ledger_cut_over = cut_over;
        let next = if cut_over {
            let requested = self.config.catchpoint_label.clone();
            let round = requested
                .as_deref()
                .and_then(|l| parse_catchpoint_label(l.trim()).ok())
                .map(|p| p.round);
            persist_sync_state_with_cut_over(
                conn,
                &SyncState::ImportingLedger,
                requested.as_deref(),
                round,
                None,
                Some(true),
            )?;
            SyncState::ImportingLedger
        } else {
            clear_sync_state(conn)?;
            SyncState::Idle
        };
        if let Err(e) = crate::catchpoint::importer::drop_staging_tables(conn) {
            tracing::warn!(error = %e, "stale catchup: could not drop the staging tables");
        }
        // The stale catchpoint's file and the downloader's partial `.tmp`.
        // The marker is data read from the database: every removal goes
        // through `remove_catchpoint_file_and_tmp`'s check (issue #2143).
        let dir = self.catchpoint_dir();
        let mut stale: Vec<PathBuf> = Vec::new();
        if let Some(round) = persisted.catchpoint_round {
            stale.push(dir.join(format!("catchpoint-{round}.tar.gz")));
        }
        if let Some(file) = persisted.catchpoint_file.as_deref() {
            stale.extend(resolve_marker_catchpoint_path(
                std::path::Path::new(file),
                &dir,
            ));
        }
        for path in stale {
            remove_catchpoint_file_and_tmp(&path, &dir, "stale catchup");
        }
        Ok(next)
    }

    /// Validate and execute a state transition. Logs at INFO level and
    /// notifies the progress callback.
    fn transition(&mut self, next: SyncState) -> Result<(), AlgoError> {
        if !self.state.can_transition_to(&next) {
            return Err(AlgoError::Ledger {
                message: format!("invalid sync state transition: {} -> {}", self.state, next),
            });
        }
        tracing::info!(
            from = %self.state,
            to = %next,
            "sync state transition"
        );
        self.state = next.clone();
        self.progress.state = next;
        self.progress.phase_progress = 0.0;
        self.progress.phase_detail.clear();
        self.progress.eta = None;
        self.notify_progress();
        Ok(())
    }

    /// Open a SQLite connection to the configured database pair with
    /// appropriate pragmas for bulk import.
    ///
    /// `config.db_path` is treated as a ledger prefix (matching go-algorand's
    /// `<prefix>.tracker.sqlite` + `<prefix>.block.sqlite` layout). The
    /// tracker file is opened as the `main` schema and the block file is
    /// attached as `blockdb`, so SQL referring to `blockdb.blocks` works
    /// over both schemas through the same connection.
    fn open_db(&self) -> Result<Connection, AlgoError> {
        let prefix = crate::derive_ledger_prefix(&self.config.db_path);
        let tracker_path = crate::tracker_path_for_prefix(&prefix);
        let block_path = crate::block_path_for_prefix(&prefix);
        let conn = Connection::open(&tracker_path).map_err(|e| AlgoError::Ledger {
            message: format!("open sync tracker database {}: {e}", tracker_path.display()),
        })?;
        conn.execute(
            "ATTACH DATABASE ?1 AS blockdb",
            rusqlite::params![block_path.to_string_lossy().as_ref()],
        )
        .map_err(|e| AlgoError::Ledger {
            message: format!("attach sync block database {}: {e}", block_path.display()),
        })?;
        // `synchronous` pragma value is go's `AccountsRebuildSynchronousMode`
        // (`config.Local`, issue #749) — this bulk-import path is exactly
        // the "rebuild" scenario that field governs. `sync_mode` is a
        // small validated int (0-3), not free-form user input, so direct
        // interpolation into the pragma statement (which SQLite does not
        // allow as a bound parameter) is safe.
        let sync_mode =
            crate::sqlite::clamp_synchronous_mode(self.config.accounts_rebuild_synchronous_mode);
        conn.execute_batch(&format!(
            "PRAGMA journal_mode=WAL;
             PRAGMA blockdb.journal_mode=WAL;
             PRAGMA synchronous={sync_mode};
             PRAGMA blockdb.synchronous={sync_mode};"
        ))
        .map_err(|e| AlgoError::Ledger {
            message: format!("set sync database pragmas: {e}"),
        })?;
        Ok(conn)
    }

    /// Resolve the catchpoint label: use the explicit label from config,
    /// or discover it from the node.
    fn resolve_catchpoint_label(&mut self) -> Result<String, AlgoError> {
        if let Some(ref label) = self.config.catchpoint_label {
            return Ok(label.clone());
        }

        // Auto-discover from the node.
        tracing::info!("auto-discovering catchpoint label from node");
        let label = self
            .backend
            .discover_catchpoint()?
            .ok_or_else(|| AlgoError::Ledger {
                message: "node does not advertise a catchpoint label; \
                          specify one with --catchpoint"
                    .to_string(),
            })?;

        tracing::info!(label = %label, "discovered catchpoint label");
        Ok(label)
    }

    /// Read algod-rust's state-round marker (issue #1654) from a catchpoint
    /// file, if present. See [`Self::embedded_state_round`].
    fn read_state_round_marker(file_path: &std::path::Path) -> Result<Option<u64>, AlgoError> {
        crate::catchpoint::parser::open(file_path)
            .and_then(|reader| reader.state_round_marker())
            .map_err(|e| AlgoError::Ledger {
                message: format!("read catchpoint state-round marker: {e}"),
            })
    }

    /// Extract the catchpoint file header from a downloaded file.
    fn extract_header(
        &self,
        file_path: &std::path::Path,
    ) -> Result<CatchpointFileHeader, AlgoError> {
        let reader = crate::catchpoint::parser::open(file_path).map_err(|e| AlgoError::Ledger {
            message: format!("open catchpoint file for header extraction: {e}"),
        })?;

        let mut header: Option<CatchpointFileHeader> = None;
        let result = reader.for_each(|entry| {
            if let crate::catchpoint::CatchpointEntry::Header(h) = entry {
                header = Some(h);
                // Early exit after finding header.
                return Err(CatchpointError::IntegrityError(
                    "header_found_sentinel".to_string(),
                ));
            }
            Ok(())
        });

        // Ignore the sentinel error.
        if header.is_none() {
            result.map_err(|e| AlgoError::Ledger {
                message: format!("read catchpoint header: {e}"),
            })?;
            return Err(AlgoError::Ledger {
                message: "catchpoint file has no header".to_string(),
            });
        }

        Ok(header.unwrap())
    }

    // -------------------------------------------------------------------
    // Phase implementations
    // -------------------------------------------------------------------

    /// Phase 1: Download the catchpoint ledger snapshot from a peer.
    ///
    /// Resolves the catchpoint label (explicit or auto-discovered), parses it
    /// to extract the round, then downloads the catchpoint file to a temp
    /// location next to the database.
    fn run_download_ledger(&mut self) -> Result<(), AlgoError> {
        self.check_cancelled()?;
        self.transition(SyncState::DownloadingLedger)?;

        // Resolve the label.
        let label = self.resolve_catchpoint_label()?;
        let parsed = parse_catchpoint_label(&label).map_err(|e| AlgoError::Ledger {
            message: format!("invalid catchpoint label '{}': {e}", label),
        })?;
        let round = parsed.round;

        self.resolved_label = Some(label.clone());
        self.catchpoint_round = Some(round);

        // Issue #1649: eagerly fetch and cache the catchpoint round's own
        // block here, at the very start of the pipeline while the round is
        // still fresh, rather than letting `run_download_lookback` re-fetch
        // it after the (potentially 30-45 minute) import+verify phases run
        // — by then a non-archival single-peer relay's retention window may
        // have aged the round out (confirmed live in two `mainnet-node-soak`
        // dispatches, both failing at ~45 minutes elapsed, right after
        // verify completed). This mirrors go-algorand's architecture:
        // `processStageLatestBlockDownload` (`catchup/catchpointService.go`)
        // fetches and persists this same block via `StoreFirstBlock` well
        // before the equivalent-cost account/trie verification pass, and
        // `processStageBlocksDownload`'s `EnsureFirstBlock` later reads it
        // back from the local `catchpointblocks` table rather than
        // re-fetching over the network. Best-effort and non-fatal: on
        // failure, `run_download_lookback` falls back to its own
        // pre-existing network fetch for `round`, so this can only improve
        // behavior, never regress it.
        match self.backend.fetch_block_raw(round) {
            Ok(raw) => {
                self.cached_catchpoint_block = Some(raw);
            }
            Err(e) => {
                tracing::warn!(
                    round,
                    error = %e,
                    "issue #1649: early cache fetch of the catchpoint round's own block \
                     failed; run_download_lookback will fall back to its own network fetch \
                     for this round"
                );
            }
        }

        tracing::info!(
            label = %label,
            round,
            "downloading catchpoint file"
        );
        self.progress.phase_detail = format!("downloading catchpoint round {round}");
        self.notify_progress();

        // Determine the download destination — always next to the ledger database.
        let file_path = self
            .config
            .db_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join(format!("catchpoint-{round}.tar.gz"));

        // Resolve genesis_id: must be set by the caller (CLI layer resolves
        // it from the network preset before constructing the config).
        if self.config.genesis_id.is_empty() {
            return Err(AlgoError::Ledger {
                message: "genesis_id is required for catchpoint download — \
                          set --network or provide genesis_id in config"
                    .to_string(),
            });
        }
        let genesis_id = &self.config.genesis_id;

        self.catchpoint_download_path = Some(file_path.clone());
        // A complete download of this very catchpoint already in the ledger
        // directory (its marker write failed or the node crashed after the
        // rename; a file an operator staged) is reused instead of fetching
        // gigabytes again. The downloader renames a finished file into place
        // atomically, so a file at the final name is complete; its content is
        // verified by the verify phase like any download (issue #2144).
        let reusable = file_path.is_file()
            && self.extract_header(&file_path).is_ok_and(|header| {
                self.check_label_matches_requested(&header.catchpoint, "file label")
                    .is_ok()
            });
        if reusable {
            tracing::info!(
                path = %file_path.display(),
                "reusing the complete catchpoint file already in the ledger directory"
            );
        } else {
            let downloaded = self
                .backend
                .download_catchpoint(genesis_id, round, &file_path);
            // A download that ended because its token fired is a cancellation
            // (issue #2121); any other error is real and passes through.
            if matches!(&downloaded, Err(e) if is_cancelled_error(e)) {
                return Err(self.handle_cancellation());
            }
            downloaded?;
        }

        // Issue #2084: fail fast on a file whose own header label differs
        // from the requested one (see `check_label_matches_requested`,
        // #2082) instead of paying the import-phase setup first. The
        // rejected file is deleted so a rerun re-downloads. An unreadable
        // header is left for the import phase to report as before.
        if let Ok(header) = self.extract_header(&file_path) {
            if let Err(e) = self.check_label_matches_requested(&header.catchpoint, "file label") {
                remove_catchpoint_file_and_tmp(
                    &file_path,
                    &self.catchpoint_dir(),
                    "label mismatch",
                );
                return Err(e);
            }
        }

        self.catchpoint_file_path = Some(file_path.clone());
        self.progress.phase_progress = 1.0;
        self.notify_progress();

        tracing::info!(
            path = %file_path.display(),
            "catchpoint file downloaded"
        );

        // Persist state so we can resume after crash. A re-download on a
        // ledger that is already cut over (issue #2121: a rejected snapshot
        // whose cutover could not be rolled back) keeps a cut-over marker,
        // naming the new file for the re-import.
        if let Ok(conn) = self.open_db() {
            self.persist_marker(&conn, &SyncState::DownloadingLedger);
        }

        Ok(())
    }

    /// The label this sync was asked for: an explicit config label wins over
    /// a persisted/discovered one so a resume can never silently adopt a
    /// different label than the operator requested. Fails closed when no
    /// requested label is known (issue #2082).
    fn requested_label(&self) -> Result<&str, AlgoError> {
        self.config
            .catchpoint_label
            .as_deref()
            .or(self.resolved_label.as_deref())
            .ok_or_else(|| AlgoError::Ledger {
                message: "no requested catchpoint label is known; refusing to accept a \
                          catchpoint file without one"
                    .to_string(),
            })
    }

    /// Fail with go-algorand's `catchpoint hash mismatch` error when `actual`
    /// (the label declared by, or recomputed from, the downloaded file;
    /// `what` names which) differs from the requested label (issue #2082).
    /// Labels are compared as parsed `(round, hash)`, not as strings.
    fn check_label_matches_requested(&self, actual: &str, what: &str) -> Result<(), AlgoError> {
        let requested = self.requested_label()?;
        let same = match (
            parse_catchpoint_label(requested.trim()),
            parse_catchpoint_label(actual.trim()),
        ) {
            (Ok(r), Ok(a)) => r.round == a.round && r.hash == a.hash,
            _ => false,
        };
        if same {
            Ok(())
        } else {
            Err(AlgoError::Ledger {
                message: format!("catchpoint hash mismatch; expected {requested}, {what} {actual}"),
            })
        }
    }

    /// Phase 2: Import the downloaded ledger into the local SQLite database.
    ///
    /// Uses `import_catchpoint_file` from Epic 26b which handles staging
    /// tables, chunk-by-chunk import with checkpoint/resume support, and
    /// atomic cutover.
    fn run_import_ledger(&mut self) -> Result<(), AlgoError> {
        self.check_cancelled()?;
        self.transition(SyncState::ImportingLedger)?;

        let file_path = self
            .catchpoint_file_path
            .clone()
            .ok_or_else(|| AlgoError::Ledger {
                message: "no catchpoint file path — download phase did not complete".to_string(),
            })?;

        tracing::info!(
            path = %file_path.display(),
            "importing catchpoint file"
        );
        self.progress.phase_detail = "importing catchpoint into database".to_string();
        self.notify_progress();

        let conn = self.open_db()?;

        // Extract header to get block_header_digest and rewards_level.
        let header = self.extract_header(&file_path)?;

        // go-algorand's `SetLabel` stores the REQUESTED label and
        // `VerifyCatchpoint` fails with `catchpoint hash mismatch` unless
        // the file hashes to exactly that label. The file's own header label
        // is attacker-controlled, so it must equal the requested one
        // (issue #2082). Reject before touching the ledger database.
        self.check_label_matches_requested(&header.catchpoint, "file label")?;

        // Store the account-snapshot round for post-import validation
        // (issue #1056) — this is what acctrounds('acctbase') gets stamped
        // with, not self.catchpoint_round (the label's blocks_round).
        self.balances_round = Some(header.balances_round);
        self.embedded_state_round = Self::read_state_round_marker(&file_path)?;

        // Store block header digest for the verify phase.
        if header.block_header_digest.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&header.block_header_digest);
            self.block_header_digest = Some(arr);
        } else {
            return Err(AlgoError::Ledger {
                message: format!(
                    "block_header_digest has unexpected length: {} (expected 32)",
                    header.block_header_digest.len()
                ),
            });
        }

        // Import the catchpoint file, threading a progress callback that
        // updates `catchpoint_total_accounts`/`catchpoint_processed_accounts`/
        // `catchpoint_total_kvs`/`catchpoint_processed_kvs` on every chunk —
        // mirrors go's `updateLedgerFetcherProgress` (issue #941).
        let reward_unit = crate::rewards::REWARD_UNITS;
        // The resume marker is written INSIDE the cutover's transaction
        // (issue #2141): "the live tables are replaced" and "the marker says
        // so" commit together or not at all, so no crash or later failure can
        // leave a cut-over ledger under a pre-cutover marker. It names the
        // same label, round and file `persist_marker` would.
        let marker_label = self.resolved_label.clone();
        let marker_round = self.catchpoint_round;
        let marker_file = file_path.to_string_lossy().into_owned();
        #[cfg(any(test, feature = "test-hooks"))]
        let fail_before_commit = self.failpoint_is(ImportFailpoint::BeforeCutoverCommit);
        let in_cutover = |tx: &Connection| -> Result<(), crate::catchpoint::CatchpointError> {
            persist_sync_state_with_cut_over(
                tx,
                &SyncState::ImportingLedger,
                marker_label.as_deref(),
                marker_round,
                Some(&marker_file),
                Some(true),
            )
            .map_err(|e| crate::catchpoint::CatchpointError::CutoverError(e.to_string()))?;
            #[cfg(any(test, feature = "test-hooks"))]
            if fail_before_commit {
                return Err(crate::catchpoint::CatchpointError::CutoverError(
                    "failpoint: before the cutover commit".to_string(),
                ));
            }
            Ok(())
        };
        let import_result = {
            let progress = &mut self.progress;
            let on_progress = &self.on_progress;
            crate::catchpoint::import_catchpoint_file_with_cutover_hook(
                &conn,
                &file_path,
                reward_unit,
                Some(&mut |update: &ImportProgressUpdate| {
                    progress.catchpoint_total_accounts = update.total_accounts;
                    progress.catchpoint_processed_accounts = update.processed_accounts;
                    progress.catchpoint_total_kvs = update.total_kvs;
                    progress.catchpoint_processed_kvs = update.processed_kvs;
                    notify_progress_fields(progress, on_progress);
                }),
                Some(&in_cutover),
                Some(&self.cancel),
            )
            .map_err(import_failure)?
        };

        self.accounts_imported = import_result.stats.accounts;
        let round = import_result.round;
        // Stash the pre-cutover backup so `run_verify_ledger` can finalize
        // (verify succeeded) or roll it back (verify failed) — see
        // `Self::cutover_backup`'s docs and issue #1633.
        self.cutover_backup = Some(import_result.cutover_backup);
        self.cutover_backup_pre_catchup = !self.ledger_cut_over;
        self.ledger_cut_over = true;

        #[cfg(any(test, feature = "test-hooks"))]
        {
            if self.failpoint_is(ImportFailpoint::AbortAfterCutoverCommit) {
                std::process::abort();
            }
            if self.failpoint_is(ImportFailpoint::AfterCutoverCommit) {
                return Err(AlgoError::Ledger {
                    message: "failpoint: after the cutover commit".to_string(),
                });
            }
        }

        tracing::info!(
            round,
            accounts = import_result.stats.accounts,
            kvs = import_result.stats.kvs,
            duration = ?import_result.duration,
            "catchpoint import complete"
        );

        // Initialize chain metadata from catchpoint, following the same
        // pattern as the standalone catchpoint import command.
        // The tail row of a pre-V8 file has no protocol yet (its header is not
        // in the DB until the lookback download); the block fetched early for
        // the catchpoint round carries it.
        let mut protocol = extract_protocol_from_db(&conn);
        if protocol.is_empty() {
            if let Some(cached) = self.cached_catchpoint_block.as_ref() {
                protocol = cached.0.clone();
            }
        }
        let txn_counter = derive_txn_counter(&conn);

        #[cfg(any(test, feature = "test-hooks"))]
        if self.failpoint_is(ImportFailpoint::InitializeMetaFails) {
            return Err(AlgoError::Ledger {
                message: "failpoint: initialize_meta_from_catchpoint".to_string(),
            });
        }
        crate::sqlite::initialize_meta_from_catchpoint(
            &conn,
            round,
            &self.config.genesis_id,
            &self.config.genesis_hash,
            &protocol,
            txn_counter,
            header.totals.rewards_level,
        )?;

        tracing::info!(
            round,
            protocol = %protocol,
            txn_counter,
            rewards_level = header.totals.rewards_level,
            "chain meta initialized from catchpoint"
        );

        // Note: the acctrounds/header fast-forward to `catchpoint_round`
        // (issue #1650) happens in `run_verify_ledger`, *after* verification
        // succeeds — not here. `verify_catchpoint` requires
        // `acctrounds('acctbase') == balances_round` (the value just
        // stamped above) to still hold at verify time; fast-forwarding it
        // here would make every catchpoint whose `blocks_round` differs
        // from `balances_round` (i.e. every real-world catchpoint above the
        // `CatchpointLookback` floor) fail verification outright with
        // "acctrounds mismatch". See `run_verify_ledger`'s own comment for
        // the full rationale.

        // The `ImportingLedger` marker was committed with the cutover above.

        self.progress.phase_progress = 1.0;
        self.notify_progress();
        Ok(())
    }

    /// Reverse a catchpoint import's cutover after its verification failed.
    ///
    /// Restores `acctrounds`/`accounttotals`/`catchpointstate` and any
    /// preserved pre-existing live tables to their pre-catchup values (see
    /// [`crate::catchpoint::CatchpointImporter::rollback_cutover`]), and
    /// removes the synthesized block-header row
    /// [`crate::sqlite::initialize_meta_from_catchpoint`] wrote at the new
    /// round, so `SqliteLedger::last_committed_round()` (what `GET
    /// /v2/status` reads) and the block database agree again on the old,
    /// still-consistent round instead of the new, as-it-turns-out-unverified
    /// one.
    ///
    /// A no-op (with a warning) if there is no in-memory backup to work
    /// with — the only way that happens is resuming a sync from a prior,
    /// separate process's `VerifyingLedger` checkpoint, where the backup
    /// (kept only in memory) did not survive the process restart. That is
    /// an existing, narrow gap this fix does not attempt to close: the
    /// live-catchup path this issue is about (`LiveCatchupManager::drive`)
    /// always runs import and verify within the same orchestrator
    /// instance, so the backup is present.
    ///
    /// Addresses issue #1633's split-brain symptom.
    ///
    /// Returns whether the cutover was rolled back.
    fn rollback_cutover_on_failure(&mut self, conn: &Connection, reason: &str) -> bool {
        let Some(backup) = self.cutover_backup.take() else {
            tracing::warn!(
                reason,
                "no in-memory cutover backup is available to roll back ({reason}; likely \
                 resumed from a prior process's checkpoint) — the ledger may still be \
                 observably at the new, unverified round"
            );
            return false;
        };

        let importer = crate::catchpoint::CatchpointImporter::new(
            conn,
            String::new(),
            crate::rewards::REWARD_UNITS,
        );
        // The marker is restored INSIDE the rollback's transaction (issue
        // #2141), exactly as the cutover wrote it inside its own. Pre-catchup
        // again: back to "downloaded", so a resume (a verify-failure retry, or
        // the next start) re-downloads and re-imports, and an abort before
        // that re-import discards cleanly. Restored to an earlier unverified
        // cutover: still cut over (issue #2121).
        let pre_catchup = self.cutover_backup_pre_catchup;
        let marker_state = if pre_catchup {
            SyncState::DownloadingLedger
        } else {
            SyncState::ImportingLedger
        };
        let marker_file = self
            .catchpoint_file_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned());
        // The header rows to delete after the commit, recorded in it (see
        // `SYNC_HEADER_CLEANUP_KEY`).
        let cleanup_spec =
            (self.balances_round.is_some() || self.catchpoint_round.is_some()).then(|| {
                let catchpoint_round = self
                    .catchpoint_round
                    .filter(|r| Some(*r) != self.balances_round);
                format!(
                    "{},{}",
                    self.balances_round
                        .map(|r| r.to_string())
                        .unwrap_or_default(),
                    catchpoint_round.map(|r| r.to_string()).unwrap_or_default(),
                )
            });
        #[cfg(any(test, feature = "test-hooks"))]
        let fail_marker = self.failpoint_is(ImportFailpoint::RollbackMarkerWriteFails);
        let restore_marker = |tx: &Connection| -> Result<(), crate::catchpoint::CatchpointError> {
            #[cfg(any(test, feature = "test-hooks"))]
            if fail_marker {
                return Err(crate::catchpoint::CatchpointError::CutoverError(
                    "failpoint: the rollback's marker write".to_string(),
                ));
            }
            let wrote = |r: Result<(), AlgoError>| {
                r.map_err(|e| crate::catchpoint::CatchpointError::CutoverError(e.to_string()))
            };
            wrote(persist_sync_state_with_cut_over(
                tx,
                &marker_state,
                self.resolved_label.as_deref(),
                self.catchpoint_round,
                marker_file.as_deref(),
                Some(!pre_catchup),
            ))?;
            if let Some(spec) = &cleanup_spec {
                wrote(set_sync_str(tx, SYNC_HEADER_CLEANUP_KEY, spec))?;
            }
            Ok(())
        };
        if let Err(e) = importer.rollback_cutover_with_hook(&backup, Some(&restore_marker)) {
            tracing::error!(
                error = %e,
                reason,
                "failed to roll back the catchpoint cutover ({reason}) — \
                 ledger may be left in an inconsistent state"
            );
            // The rollback transaction did not commit: the snapshot is still
            // live and the marker still says so. Keep the backup so a later
            // attempt can retry it.
            self.cutover_backup = Some(backup);
            return false;
        }
        // Restoring a backup of an earlier unverified cutover leaves the
        // ledger cut over (issue #2121).
        self.ledger_cut_over = !pre_catchup;

        #[cfg(any(test, feature = "test-hooks"))]
        if self.failpoint_is(ImportFailpoint::CrashAfterRollbackCommit) {
            return true;
        }

        // The synthesized header row `initialize_meta_from_catchpoint` wrote
        // is specific to this import attempt, and so is the real
        // catchpoint-round header the early fast-forward stored (issue #1650):
        // remove them so `max_block_round_in_blockdb()` agrees with the
        // just-restored `acctrounds`. They live in the other database file, so
        // the deletes cannot ride in the rollback's transaction; the rollback
        // recorded them in `SYNC_HEADER_CLEANUP_KEY` instead, and a failure or
        // crash here is finished by the next run.
        if let Err(e) = cleanup_pending_header_rows(conn) {
            tracing::warn!(
                error = %e,
                "failed to remove the catchup header rows after the cutover rollback; \
                 the next run retries"
            );
        }

        tracing::warn!(
            reason,
            restored = if pre_catchup {
                "the pre-catchup ledger"
            } else {
                "an earlier unverified cutover"
            },
            "catchpoint cutover rolled back ({reason})"
        );

        true
    }

    /// [`Self::rollback_cutover_on_failure`] for a failed verification
    /// (issue #2121). With no backup there is nothing to roll back and the
    /// marker is left alone. When a backup exists but cannot be restored, the
    /// ledger is left cut over to the unverified catchpoint with no backup:
    /// say so, and make the resume marker say so too (`ImportingLedger`,
    /// written after a cutover), so the next catchup re-imports and verifies
    /// it rather than treating the ledger as untouched.
    ///
    /// `rejected_file`: the verification rejected the catchpoint file's
    /// content itself (a label or hash mismatch), so a resume must never
    /// re-import it.
    fn rollback_after_verify_failure(
        &mut self,
        conn: &Connection,
        reason: &str,
        rejected_file: bool,
    ) {
        if rejected_file {
            // The verification rejected the file's own content: it must never
            // be imported again, so delete it and stop naming it, before ANY
            // marker is written below. (A failure that did not reject the
            // file, a transient IO or SQLite error, keeps naming it, so a
            // resume re-imports it instead of re-downloading gigabytes.)
            if let Some(path) = self.catchpoint_file_path.take() {
                remove_catchpoint_file_and_tmp(&path, &self.catchpoint_dir(), "rejected snapshot");
            }
        }
        if self.cutover_backup.is_none() {
            // Nothing to roll back (a run resumed past the import). The ledger
            // is still cut over, so the marker must keep saying so; if the
            // file itself was rejected it was dropped above.
            // Otherwise the marker already describes the ledger (e.g.
            // `VerifyingLedger`, so a resume re-verifies rather than
            // re-imports): leave it as it is.
            tracing::warn!(
                reason,
                rejected_file,
                "catchpoint verification failed with no cutover backup to roll back"
            );
            if !rejected_file {
                return;
            }
        } else if self.rollback_cutover_on_failure(conn, reason) {
            return;
        } else {
            tracing::error!(
                reason,
                rejected_file,
                "catchpoint verification failed and the cutover could not be rolled back: \
                 the ledger is left cut over to the unverified catchpoint without a backup; \
                 keeping a resume marker that says so"
            );
        }
        // The ledger holds the (possibly untrusted) snapshot and could not be
        // restored: record the cutover. For a rejected file the marker names no
        // file (dropped above), so a resume at `ImportingLedger` re-downloads
        // first (see `run_phases`), and the ledger stays recorded as cut over,
        // so an abort meanwhile keeps the marker rather than discarding a
        // state it cannot undo.
        self.persist_marker(conn, &SyncState::ImportingLedger);
    }

    /// Phase 3: Verify the imported ledger (Merkle trie, account totals).
    ///
    /// Rebuilds the Merkle trie from the database, computes component hashes,
    /// and compares the reconstructed catchpoint label against the stored one.
    /// Also runs post-import validation for non-critical checks.
    fn run_verify_ledger(&mut self) -> Result<(), AlgoError> {
        self.check_cancelled()?;
        self.transition(SyncState::VerifyingLedger)?;

        let block_header_digest = self.block_header_digest.ok_or_else(|| AlgoError::Ledger {
            message: "block_header_digest not available — import phase did not complete"
                .to_string(),
        })?;

        tracing::info!("verifying catchpoint database integrity");
        self.progress.phase_detail = "rebuilding Merkle trie and verifying label".to_string();
        self.notify_progress();

        let conn = self.open_db()?;

        // Step 1: Full label verification.
        let verify_result = match verify_catchpoint(&conn, &block_header_digest) {
            Ok(r) => r,
            Err(e) => {
                self.rollback_after_verify_failure(
                    &conn,
                    "verify_catchpoint returned an error",
                    false,
                );
                return Err(AlgoError::Ledger {
                    message: format!("catchpoint verification failed: {e}"),
                });
            }
        };

        if !verify_result.success {
            tracing::error!(
                "issue #1636 diagnostic: see build_and_persist_trie_chunked's second-rerun \
                 result above for whether this mismatch is deterministic or not"
            );
            self.rollback_after_verify_failure(&conn, "catchpoint label mismatch", true);
            return Err(AlgoError::Ledger {
                message: format!(
                    "catchpoint label mismatch: expected '{}', computed '{}'",
                    verify_result.expected_label, verify_result.computed_label
                ),
            });
        }

        // The recomputed label must also equal the REQUESTED label, not just
        // the file's self-declared one (issue #2082; covers the resume path
        // where import ran in a previous process).
        if let Err(e) =
            self.check_label_matches_requested(&verify_result.computed_label, "calculated")
        {
            // Without a backup (resumed from a prior process) the imported data
            // is still live: the marker keeps recording the cutover but stops
            // naming the rejected file, so a rerun re-downloads instead of
            // re-verifying (and being resumed past) the rejected snapshot.
            self.rollback_after_verify_failure(&conn, "catchpoint hash mismatch", true);
            return Err(e);
        }

        // go-algorand's post-restore DB migration also tidies StateProofIDs
        // left on accounts without a SelectionID (#2088). Like go it follows
        // (never precedes) the label check, and it runs BEFORE the pre-cutover
        // backup is dropped below so a failure rolls the whole cutover back
        // (the step itself is one transaction and re-runnable on resume).
        if let Err(e) = crate::catchpoint::importer::finish_pre_v8_catchpoint_migration(&conn) {
            self.rollback_after_verify_failure(&conn, "post-verification migration failed", false);
            return Err(AlgoError::Ledger {
                message: format!("post-verification catchpoint migration failed: {e}"),
            });
        }

        // Verification passed: the cutover the import phase performed is
        // now committed. Finalize it (drop the preserved pre-cutover backup
        // tables) rather than leaving them around indefinitely — issue
        // #1633.
        if let Some(backup) = self.cutover_backup.take() {
            let importer = crate::catchpoint::CatchpointImporter::new(
                &conn,
                String::new(),
                crate::rewards::REWARD_UNITS,
            );
            if let Err(e) = importer.finalize_cutover(&backup) {
                // Non-fatal: the verified data is live and correct either
                // way, this only fails to reclaim the backup tables' disk
                // space.
                tracing::warn!(error = %e, "failed to finalize catchpoint cutover backup cleanup");
            }
        }

        tracing::info!(
            label = %verify_result.computed_label,
            accounts = verify_result.accounts_count,
            "catchpoint label verification passed"
        );

        // Mirrors go's `updateVerifiedCounts` — once the Merkle trie
        // rebuild + label comparison succeeds, every account/kv in the
        // database has been cryptographically verified (issue #941). Our
        // verify pass is single-shot rather than incremental, so this
        // jumps straight to the final count rather than growing gradually
        // like go's estimate does mid-trie-build.
        self.progress.catchpoint_verified_accounts = verify_result.accounts_count;
        self.progress.catchpoint_verified_kvs = verify_result.kvs_count;
        // The import phase already set these from the file header, but set
        // them again here too in case verify is ever reached without a
        // preceding import phase (e.g. a future resume-from-checkpoint path).
        self.progress.catchpoint_total_accounts = self
            .progress
            .catchpoint_total_accounts
            .max(verify_result.accounts_count);
        self.progress.catchpoint_total_kvs = self
            .progress
            .catchpoint_total_kvs
            .max(verify_result.kvs_count);

        // Step 2: Post-import validation (non-critical warnings).
        //
        // Uses balances_round (the account snapshot round that
        // `acctrounds('acctbase')` is stamped with by
        // `CatchpointImporter::atomic_cutover`), not catchpoint_round (the
        // label's blocks_round) — the two are legitimately different by
        // go-algorand design (issue #1056).
        let balances_round = self.balances_round.unwrap_or(0);
        let warnings =
            validate_post_import(&conn, balances_round).map_err(|e| AlgoError::Ledger {
                message: format!("post-import validation error: {e}"),
            })?;

        if warnings.is_empty() {
            tracing::info!("post-import validation: all checks passed");
        } else {
            for w in &warnings {
                tracing::warn!(
                    category = %w.category,
                    message = %w.message,
                    "post-import validation warning"
                );
            }
        }

        // Issue #1654: only an algod-rust-exported catchpoint (marker
        // present, `embedded_state_round`) actually holds state at
        // `catchpoint_round`. A go-produced catchpoint holds state at
        // `balances_round`; relabeling `acctrounds` to `catchpoint_round`
        // for it (what this step did before #1654) claims a round the
        // account data has not reached -- ~320 blocks of balance changes
        // missing, so the first post-window block spending from an account
        // funded inside that window failed with "insufficient balance 0".
        // For go-shaped catchpoints the ledger therefore stays honestly at
        // `balances_round` here and `run_replay_blocks` applies the stored
        // window `(balances_round, catchpoint_round]` to reach
        // `catchpoint_round`; if the lookback phase fails, the ledger is
        // simply still (correctly) at `balances_round`.
        //
        // Issue #1650: for an algod-rust-exported catchpoint, fast-forward
        // `acctrounds` (and store a matching
        // header row) to `catchpoint_round` right here, now that
        // verification has succeeded — instead of waiting for
        // `run_replay_blocks` (phase 5) to do it once `run_download_lookback`
        // (phase 4) has *also* succeeded. `verify_catchpoint` above required
        // `acctrounds('acctbase') == balances_round`, so this must run
        // *after* it, not in `run_import_ledger` (see that function's own
        // comment on this — moving it earlier broke that check for every
        // real-world catchpoint above the `CatchpointLookback` floor).
        //
        // Phase 4 exists purely to backfill ~320 additional blocks for
        // lease reconstruction over the network — exactly the kind of
        // fragile, retriable, retention-window-bound operation that can
        // fail on a non-archival single-peer relay (confirmed live twice:
        // issue #1650's original report, and again live-verifying this fix
        // — "failed to fetch lookback block at round <catchpoint_round>
        // after 1000 retries: ... 404" — *after* cutover had already
        // completed and finalized). Previously, a failure there left
        // `acctrounds` pinned at `balances_round` forever —
        // `derive_chain_meta_from_latest_block` (and therefore every reopen
        // of this ledger, including `reload_ledger` in the live participate
        // node) then reported the ledger as being back at `balances_round`
        // (observed as `latest_round=0`) even though the account state was
        // already fully, correctly verified at `catchpoint_round`. Doing
        // the fast-forward here makes verification leave the ledger
        // self-consistent (round-tracker and its own header row land
        // together) independent of whether the lease-reconstruction phase
        // that follows ever completes. This is purely additive:
        // `run_replay_blocks`'s own fast-forward is now normally a no-op
        // (its `current < catchpoint_round` guard already makes it safe
        // either way).
        //
        // Prefer the real block `run_download_ledger` (phase 1) cached
        // (issue #1649) when available — it carries the genuine header. But
        // that cache is a *best-effort* early network fetch, and the
        // live-verify dispatch for this fix found it can legitimately be
        // `None` from the very start of the pipeline (not just after aging
        // out during this long verify phase): the catchpoint label's round
        // can already sit outside a non-archival relay's recent-blocks REST
        // retention window the moment sync begins, if that window is
        // narrower than the label-round/current-tip gap. Falling back to a
        // *synthesized* minimal header — reusing the protocol/txn_counter/
        // rewards_level already written into the `balances_round` header
        // row by `initialize_meta_from_catchpoint`, exactly the same
        // technique that function uses, rather than any live network fetch
        // — means this fast-forward never depends on a peer serving that
        // specific round at all. A real header written later by a
        // successful `run_download_lookback`/`run_replay_blocks` overwrites
        // this synthesized row via `put_block`'s `ON CONFLICT DO UPDATE`,
        // same as the existing `balances_round` row already does.
        if let Some(catchpoint_round) = self.catchpoint_round {
            if catchpoint_round > balances_round
                && self.embedded_state_round == Some(catchpoint_round)
            {
                let wrote_real_header = match self.cached_catchpoint_block.clone() {
                    Some((cp_proto, cp_hdrdata, cp_blkdata)) => conn
                        .execute(
                            "INSERT OR REPLACE INTO blockdb.blocks \
                             (rnd, proto, hdrdata, blkdata) VALUES (?1, ?2, ?3, ?4)",
                            rusqlite::params![
                                catchpoint_round as i64,
                                cp_proto,
                                cp_hdrdata,
                                cp_blkdata
                            ],
                        )
                        .map(|_| true)
                        .map_err(|e| AlgoError::Ledger {
                            message: format!("store catchpoint round header after verify: {e}"),
                        })?,
                    None => false,
                };
                if !wrote_real_header {
                    // Reuse the protocol/txn_counter/rewards_level already
                    // persisted into the `balances_round` header row by
                    // `initialize_meta_from_catchpoint`, rather than
                    // depending on a live peer fetch for this round.
                    use rusqlite::OptionalExtension;
                    let synth_hdrdata: Option<Vec<u8>> = conn
                        .query_row(
                            "SELECT hdrdata FROM blockdb.blocks WHERE rnd = ?1",
                            rusqlite::params![balances_round as i64],
                            |row| row.get(0),
                        )
                        .optional()
                        .map_err(|e| AlgoError::Ledger {
                            message: format!(
                                "read balances_round header for catchpoint_round synthesis: {e}"
                            ),
                        })?;
                    let (proto_for_synth, txn_counter_for_synth, rewards_level_for_synth) =
                        match synth_hdrdata
                            .as_deref()
                            .and_then(|b| BlockHeader::decode_from_bytes(b).ok())
                        {
                            Some(hdr) => (hdr.current_protocol, hdr.txn_counter, hdr.rewards_level),
                            None => (String::new(), 0, 0),
                        };
                    tracing::warn!(
                        catchpoint_round,
                        balances_round,
                        "issue #1650: no cached catchpoint-round block available to fast-forward \
                         acctrounds with a real header; synthesizing a minimal one from the \
                         balances_round header's own metadata instead, exactly as \
                         initialize_meta_from_catchpoint already does for balances_round"
                    );
                    crate::sqlite::initialize_meta_from_catchpoint(
                        &conn,
                        catchpoint_round,
                        &self.config.genesis_id,
                        &self.config.genesis_hash,
                        &proto_for_synth,
                        txn_counter_for_synth,
                        rewards_level_for_synth,
                    )?;
                }
                conn.execute(
                    "UPDATE acctrounds SET rnd = ?1 WHERE id IN ('acctbase', 'hashbase')",
                    rusqlite::params![catchpoint_round as i64],
                )
                .map_err(|e| AlgoError::Ledger {
                    message: format!(
                        "fast-forward acctrounds to catchpoint_round after verify: {e}"
                    ),
                })?;
                tracing::info!(
                    from = balances_round,
                    to = catchpoint_round,
                    real_header = wrote_real_header,
                    "fast-forwarded acctrounds to catchpoint_round immediately after verify \
                     (issue #1650), independent of the lookback/replay phases that follow"
                );
            }
        }

        self.progress.phase_progress = 1.0;
        self.notify_progress();
        Ok(())
    }

    /// Phase 4: Download lookback blocks needed for lease/txn-life validation.
    ///
    /// Downloads blocks from `catchpoint_round` backward for `MAX_TXN_LIFE`
    /// rounds, stores them in the database, and reconstructs the lease table.
    fn run_download_lookback(&mut self) -> Result<(), AlgoError> {
        self.check_cancelled()?;
        self.transition(SyncState::DownloadingLookback)?;

        let round = self.catchpoint_round.ok_or_else(|| AlgoError::Ledger {
            message: "catchpoint round not known — earlier phases did not complete".to_string(),
        })?;
        let conn = self.open_db()?;
        self.download_lookback(&conn, round)
    }

    /// Downloads the lookback blocks of a ledger that a catchpoint file was
    /// imported into without them, and which is at `round`: all of them or
    /// none.
    pub fn download_lookback_after_import(&mut self, round: u64) -> Result<(), AlgoError> {
        let conn = self.open_db()?;
        let tx = conn
            .unchecked_transaction()
            .map_err(|e| AlgoError::Ledger {
                message: format!("begin the lookback download: {e}"),
            })?;
        self.download_lookback(&tx, round)?;
        tx.commit().map_err(|e| AlgoError::Ledger {
            message: format!("commit the lookback blocks: {e}"),
        })
    }

    fn download_lookback(&mut self, conn: &Connection, round: u64) -> Result<(), AlgoError> {
        tracing::info!(
            catchpoint_round = round,
            "downloading lookback blocks for lease reconstruction"
        );

        // Mirrors go's `processStageBlocksDownload` picking the greater of
        // the plain transaction-lifetime lookback and
        // `lookbackForStateproofsSupport(topBlock)` (issue #976): a pending
        // state proof needs the voters snapshot for its oldest still-
        // expected round to survive the lookback window, which can reach
        // further back than `MAX_TXN_LIFE` alone. Read the catchpoint
        // round's own header to read its protocol and `StateProofNextRound`
        // — falling back to the plain `MAX_TXN_LIFE` window (rather than
        // failing the whole phase) if the header can't be read or decoded,
        // since `download_lookback_blocks` below will surface any real
        // fetch failure for `round` itself anyway.
        //
        // Issue #1649: prefer the block `run_download_ledger` already
        // cached (see [`Self::cached_catchpoint_block`]) over a fresh
        // network fetch — this probe runs after the same long import+verify
        // phases that can age `round` out of a non-archival relay's
        // retention window. `.as_ref()` only peeks: the fetch_block
        // callback below still needs to consume the cached tuple once for
        // the real download loop.
        let sp_lookback =
            self.cached_catchpoint_block
                .as_ref()
                .map(|(proto, hdrdata, blkdata)| (proto.clone(), hdrdata.clone(), blkdata.clone()))
                .or_else(|| self.backend.fetch_block_raw(round).ok())
                .and_then(|(_, _, blkdata)| algo_codec::decode_block(&blkdata).ok())
                .and_then(|block| {
                    algo_types::consensus::consensus_params_for_version(&block.current_protocol)
                        .map(|params| {
                            crate::voters_tracker::lookback_for_stateproofs_support(
                                round,
                                crate::block_header::state_proof_next_round(
                                    &block.state_proof_tracking,
                                ),
                                params.state_proof_interval,
                                params.state_proof_voters_lookback,
                                params.state_proof_max_recovery_intervals,
                            )
                        })
                })
                .unwrap_or(0);
        // The probe swallows its error; a shutdown that ended it is still a
        // cancellation, before any database work (issue #2121).
        if self.cancel.is_cancelled() {
            return Err(self.handle_cancellation());
        }
        let lookback = std::cmp::max(crate::catchpoint::MAX_TXN_LIFE, sp_lookback);
        if sp_lookback > crate::catchpoint::MAX_TXN_LIFE {
            tracing::info!(
                sp_lookback,
                "extending lookback window to keep a pending state proof verifiable"
            );
        }

        let lookback_start_round = round.saturating_sub(lookback);
        self.progress.phase_detail =
            format!("downloading lookback blocks from round {lookback_start_round}");
        // Mirrors go's `processStageBlocksDownload` setting
        // `stats.TotalBlocks = lookback; stats.AcquiredBlocks = 0` before
        // the backfill loop begins (issue #941). `download_lookback_blocks`
        // walks `[lookback_start_round, round]` inclusive on both ends.
        self.progress.catchpoint_total_blocks = round - lookback_start_round + 1;
        self.progress.catchpoint_acquired_blocks = 0;
        self.notify_progress();

        // Ensure the blocks and txtail tables exist. On a fresh database created
        // by the catchpoint importer, only the catchpoint staging/account tables
        // exist — the normal SCHEMA_TRACKER_SQL / SCHEMA_BLOCK_SQL (run by
        // SqliteLedger::open()) have not been executed yet. Using IF NOT EXISTS
        // makes this idempotent. The `blocks` table lives on the attached
        // `blockdb` schema; `txtail` is on the tracker.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS blockdb.blocks (
                rnd INTEGER PRIMARY KEY,
                proto TEXT,
                hdrdata BLOB,
                blkdata BLOB,
                certdata BLOB
            );
            CREATE TABLE IF NOT EXISTS txtail (
                rnd INTEGER PRIMARY KEY NOT NULL,
                data BLOB NOT NULL
            );",
        )
        .map_err(|e| AlgoError::Ledger {
            message: format!("create blocks/txtail tables for lookback: {e}"),
        })?;

        // Issue #1654 (live soak 36802941564): the retry loop in
        // `download_lookback_blocks_with_lookback` retries a failed fetch
        // immediately, so 1000 attempts against a rate-limiting relay
        // (HTTP 429) burned the whole budget in ~18 seconds and aborted the
        // catchup. Back off between *failed* fetches (reset on success) so
        // the budget spans minutes, not seconds.
        let mut consecutive_fetch_failures: u32 = 0;
        // Best-effort concurrent prefetch of the window ahead of the
        // sequential download loop (see `lookback_prefetch`): the loop below
        // keeps its exact store / retry / backoff behaviour and just finds
        // most blocks already fetched.
        let prefetch_first = round.saturating_sub(1);
        let prefetch =
            lookback_prefetch::LookbackPrefetch::new(prefetch_first, lookback_start_round);
        let backend = &self.backend;
        let retry_backoff_ms = self.lookback_retry_backoff;
        // Issue #2121: every fetch, the prefetch workers' included, and every
        // retry backoff observes the orchestrator's token, so a node shutdown
        // ends this phase promptly instead of retrying on (and registering
        // timers with) a runtime that is being dropped.
        let cancel = &self.cancel;
        // Use download_lookback_blocks_with_lookback with callbacks that
        // bridge to the backend, passing the (possibly state-proof-extended)
        // `lookback` computed above.
        // One fetch for the prefetch workers and the consumer: never starts
        // a request once the token has fired.
        let fetch_unless_cancelled = |rnd: u64| {
            if cancel.is_cancelled() {
                return Err(cancelled_error());
            }
            backend.fetch_block_raw(rnd)
        };
        let download_result = std::thread::scope(|scope| {
            for _ in 0..lookback_prefetch::PREFETCH_WORKERS {
                scope.spawn(|| {
                    prefetch.run_worker(&|rnd: u64| {
                        let result = fetch_unless_cancelled(rnd);
                        if let Err(e) = &result {
                            if !is_cancelled_error(e) {
                                // Issue #2599: a failing prefetch worker
                                // disables prefetching; say why.
                                tracing::warn!(
                                    round = rnd,
                                    error = %e,
                                    "lookback prefetch fetch failed; prefetching stops, the sequential download fetches the rest"
                                );
                            }
                        }
                        result
                    })
                });
            }
            let result = crate::catchpoint::download_lookback_blocks_with_lookback(
                round,
                lookback,
                self.config.catchup_block_download_retry_attempts,
                // fetch_block callback
                //
                // Issue #1649: for the catchpoint round itself — the highest,
                // most-contended round in the window, and the one both live
                // soak failures hit — consume the cache `run_download_ledger`
                // populated early instead of re-fetching over the network at
                // this late stage. Every other round in the window still goes
                // through the ordinary network fetch below (the local cache
                // only ever holds `round` itself).
                |rnd| {
                    if rnd == round {
                        if let Some(cached) = self.cached_catchpoint_block.take() {
                            return Ok(cached);
                        }
                    }
                    if let Some(prefetched) = prefetch.take(rnd) {
                        consecutive_fetch_failures = 0;
                        return Ok(prefetched);
                    }
                    match fetch_unless_cancelled(rnd) {
                        Ok(block) => {
                            consecutive_fetch_failures = 0;
                            Ok(block)
                        }
                        Err(e) if is_cancelled_error(&e) => Err(CatchpointError::Cancelled),
                        Err(e) => {
                            // Issue #2599: a lookback fetch that fails (and
                            // is retried after a backoff) used to leave no
                            // trace, so a catchup stalled for minutes on one
                            // round (nightly aramidmain soak, 2026-11-27: 98
                            // of 1001 blocks, then silence) could not be
                            // diagnosed. Say which round fails and why.
                            tracing::warn!(
                                round = rnd,
                                consecutive_failures = consecutive_fetch_failures.saturating_add(1),
                                error = %e,
                                "lookback block fetch failed"
                            );
                            let delay_ms = retry_backoff_ms(consecutive_fetch_failures);
                            consecutive_fetch_failures =
                                consecutive_fetch_failures.saturating_add(1);
                            if delay_ms > 0
                                && sleep_unless_cancelled(
                                    std::time::Duration::from_millis(delay_ms),
                                    cancel,
                                )
                            {
                                return Err(CatchpointError::Cancelled);
                            }
                            Err(CatchpointError::VerificationError(format!(
                                "fetch lookback block {rnd}: {e}"
                            )))
                        }
                    }
                },
                // store_block callback
                |rnd, proto, hdrdata, blkdata| {
                    // Store block in the blocks table.
                    conn.execute(
                        "INSERT OR REPLACE INTO blockdb.blocks (rnd, proto, hdrdata, blkdata) \
                     VALUES (?1, ?2, ?3, ?4)",
                        rusqlite::params![rnd as i64, proto, hdrdata, blkdata],
                    )
                    .map_err(|e| {
                        CatchpointError::VerificationError(format!(
                            "store lookback block {rnd}: {e}"
                        ))
                    })?;

                    // Decode the block to extract txtail data for lease reconstruction.
                    // blkdata is canonical block encoding (not a response wrapper).
                    if let Ok(block) = algo_codec::decode_block(blkdata) {
                        let block = &block;
                        // Build and store txtail entry.
                        if let Ok(txtail_data) = build_txtail_entry(block) {
                            conn.execute(
                                "INSERT OR REPLACE INTO txtail (rnd, data) VALUES (?1, ?2)",
                                rusqlite::params![rnd as i64, txtail_data],
                            )
                            .map_err(|e| {
                                CatchpointError::VerificationError(format!(
                                    "store txtail for round {rnd}: {e}"
                                ))
                            })?;
                        }
                    }

                    // Mirrors go's `updateBlockRetrievalStatistics(1, 0)` /
                    // `(0, 1)` net effect on `stats.AcquiredBlocks` for each
                    // successfully-stored lookback block (issue #941).
                    self.progress.catchpoint_acquired_blocks += 1;
                    notify_progress_fields(&mut self.progress, &self.on_progress);

                    Ok(())
                },
            );
            // Stop (and let the scope join) the workers on every exit path.
            prefetch.shutdown();
            result
        });
        // A download that ended because its token fired is a cancellation,
        // not a download failure; a real failure passes through even if the
        // token fired too (issue #2121).
        if matches!(download_result, Err(CatchpointError::Cancelled)) {
            return Err(self.handle_cancellation());
        }
        let blocks_downloaded = download_result.map_err(|e| AlgoError::Ledger {
            message: format!("lookback block download failed: {e}"),
        })?;

        tracing::info!(blocks_downloaded, "lookback blocks downloaded");
        // Complete the pre-V8 `onlineroundparamstail` row's protocol now that
        // the balances round's header is stored.
        crate::catchpoint::importer::fill_pre_v8_tail_protocol(conn).map_err(|e| {
            AlgoError::Ledger {
                message: format!("fill online round params protocol: {e}"),
            }
        })?;
        // Should already equal `blocks_downloaded` from the incremental
        // counting above; re-assert it as the authoritative final value.
        self.progress.catchpoint_acquired_blocks = blocks_downloaded;

        // Reconstruct lease table from the downloaded txtail entries.
        let lease_table = crate::catchpoint::reconstruct_lease_table(conn, round).map_err(|e| {
            AlgoError::Ledger {
                message: format!("lease table reconstruction failed: {e}"),
            }
        })?;

        // Lease table reconstructed — the table itself is ephemeral here
        // since the SqliteLedger will rebuild it from the txtail table on
        // startup. We just log success.
        let _ = lease_table;
        tracing::info!("lease table reconstructed from lookback blocks");

        self.progress.phase_progress = 1.0;
        self.notify_progress();
        Ok(())
    }

    /// Fold the (potentially tens of GB) write-ahead logs left behind by the
    /// bulk import/verify/replay phases back into the database files, here,
    /// in the already-blocking catchup thread, instead of letting the live
    /// node pay for it.
    ///
    /// Issue #1654: a thread dump of a wedged node (soak 36943905593,
    /// `wedge-stacks.txt`) showed the catchup service's first `commit_block`
    /// after the catchup sitting in `sqlite3WalDefaultHook` ->
    /// `walCheckpoint` -> `pread` at a ~22 GB WAL offset, holding the ledger
    /// lock for 2.5-3.5 minutes (REST, agreement and every other thread
    /// blocked behind it). An earlier attempt at this (soak 36870450959)
    /// ignored the pragma's `busy` result and so could not tell it had
    /// checkpointed nothing; this one logs `(busy, log, checkpointed)`,
    /// runs a PASSIVE checkpoint first (copies every frame no reader still
    /// needs) and then retries TRUNCATE until the WAL is actually reset.
    /// Best-effort: failure only costs that latency.
    fn checkpoint_wal_after_sync(&self) {
        let conn = match self.open_db() {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "post-sync WAL checkpoint: could not open database");
                return;
            }
        };
        let run = |pragma: &str| -> Option<(i64, i64, i64)> {
            match conn.query_row(pragma, [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            }) {
                Ok(r) => Some(r),
                Err(e) => {
                    tracing::warn!(error = %e, pragma, "post-sync WAL checkpoint failed");
                    None
                }
            }
        };
        for (schema, label) in [("main", "tracker"), ("blockdb", "block")] {
            let started = Instant::now();
            let passive = run(&format!("PRAGMA {schema}.wal_checkpoint(PASSIVE)"));
            tracing::info!(
                db = label,
                elapsed_secs = started.elapsed().as_secs_f64(),
                result = ?passive,
                "post-sync WAL checkpoint (PASSIVE): (busy, wal frames, checkpointed frames)"
            );
            for attempt in 1..=2u32 {
                let started = Instant::now();
                let truncated = run(&format!("PRAGMA {schema}.wal_checkpoint(TRUNCATE)"));
                tracing::info!(
                    db = label,
                    attempt,
                    elapsed_secs = started.elapsed().as_secs_f64(),
                    result = ?truncated,
                    "post-sync WAL checkpoint (TRUNCATE)"
                );
                if matches!(truncated, Some((0, _, _)) | None) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_secs(3));
            }
        }
    }

    /// Issue #1654 diagnostics: why can't the WAL be checkpointed? Log how
    /// many file descriptors this process still has open on the database
    /// (each SQLite connection holds one) and the WAL index's checkpoint
    /// state (`nBackfill` and the five `aReadMark` slots -- a reader pins
    /// the WAL at its slot's frame number). Linux only; silent elsewhere.
    fn log_wal_pin_diagnostics(path: &std::path::Path, label: &str) {
        Self::log_wal_pin_diagnostics_inner(path, label)
    }

    /// [`Self::log_wal_pin_diagnostics`] for this orchestrator's own tracker
    /// database, tagged with the pipeline `stage` (to see *when* a WAL pin
    /// first appears).
    fn log_tracker_wal_diag(&self, stage: &str) {
        let tracker = crate::sqlite::tracker_path_for_prefix(&crate::sqlite::derive_ledger_prefix(
            &self.config.db_path,
        ));
        Self::log_wal_pin_diagnostics_inner(&tracker, stage);
    }

    fn log_wal_pin_diagnostics_inner(path: &std::path::Path, label: &str) {
        let open_fds = std::fs::read_dir("/proc/self/fd")
            .map(|dir| {
                dir.filter_map(|e| e.ok())
                    .filter_map(|e| std::fs::read_link(e.path()).ok())
                    .filter(|target| target.as_path() == path)
                    .count()
            })
            .ok();
        let mut shm_path = path.as_os_str().to_owned();
        shm_path.push("-shm");
        let shm = std::fs::read(&shm_path).ok().and_then(|bytes| {
            if bytes.len() < 136 {
                return None;
            }
            let word = |off: usize| u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
            Some((
                word(96),
                [word(100), word(104), word(108), word(112), word(116)],
            ))
        });
        tracing::info!(
            db = label,
            open_fds_on_db = ?open_fds,
            wal_index_nbackfill_and_readmarks = ?shm,
            "WAL pin diagnostics"
        );
    }

    /// Best-effort full checkpoint of one SQLite database file's WAL over a
    /// fresh, private connection (no ledger lock involved): `PASSIVE` first,
    /// then one `TRUNCATE`. Logs the `(busy, log, checkpointed)` results.
    ///
    /// Issue #1654: the live node calls this for its tracker and block
    /// databases right after it has swapped in the reopened ledger -- i.e.
    /// after the pre-catchup ledger handle, whose old read snapshot pinned the
    /// ~9.5M-frame WAL (only 74 frames were checkpointable while it lived), is
    /// gone -- so the multi-GB checkpoint happens off the ledger lock instead
    /// of inside the first block commit.
    pub fn checkpoint_wal_file(path: &std::path::Path, label: &str) {
        let conn = match Connection::open(path) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, db = label, "WAL checkpoint: could not open database");
                return;
            }
        };
        Self::log_wal_pin_diagnostics(path, label);
        for pragma in [
            "PRAGMA wal_checkpoint(PASSIVE)",
            "PRAGMA wal_checkpoint(TRUNCATE)",
        ] {
            let started = Instant::now();
            let result = conn.query_row(pragma, [], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            });
            tracing::info!(
                db = label,
                pragma,
                elapsed_secs = started.elapsed().as_secs_f64(),
                result = ?result.as_ref().ok(),
                "WAL checkpoint: (busy, wal frames, checkpointed frames)"
            );
        }
    }

    /// Apply the lookback-window blocks `(tracker_round, catchpoint_round]`
    /// stored by [`Self::run_download_lookback`] when the tracker
    /// (`acctrounds('acctbase')`) is still behind `catchpoint_round` -- the
    /// go-produced catchpoint shape (issue #1654, see the comment in
    /// [`Self::run_replay_blocks`]). Returns the number of blocks applied
    /// (0 when the tracker is already at or past `catchpoint_round`).
    fn replay_lookback_window(&mut self, catchpoint_round: u64) -> Result<u64, AlgoError> {
        use rusqlite::OptionalExtension;

        let conn = self.open_db()?;
        let tracker_round: u64 = conn
            .query_row(
                "SELECT rnd FROM acctrounds WHERE id = 'acctbase'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map_err(|e| AlgoError::Ledger {
                message: format!("read acctrounds before lookback-window replay: {e}"),
            })?
            .map(|r| r.max(0) as u64)
            .unwrap_or(0);
        if tracker_round >= catchpoint_round {
            return Ok(0);
        }

        // `run_download_lookback` also wrote txtail rows for the window
        // (lease reconstruction). Re-applying those blocks through the
        // normal path re-creates them, and leaving the originals would make
        // every window transaction look like a duplicate of itself, so drop
        // everything beyond the tracker round before the ledger is opened.
        conn.execute(
            "DELETE FROM txtail WHERE rnd > ?1",
            rusqlite::params![tracker_round as i64],
        )
        .map_err(|e| AlgoError::Ledger {
            message: format!("clear window txtail before lookback-window replay: {e}"),
        })?;
        drop(conn);

        let first = tracker_round + 1;
        let count = catchpoint_round - tracker_round;
        tracing::info!(
            tracker_round,
            catchpoint_round,
            count,
            "go-shaped catchpoint: replaying stored lookback blocks to reach the catchpoint round"
        );
        self.progress.phase_detail =
            format!("replaying lookback window {first} to {catchpoint_round}");
        self.notify_progress();

        let mut store =
            crate::SqliteLedger::open(&self.config.db_path).map_err(|e| AlgoError::Ledger {
                message: format!("open ledger for lookback-window replay: {e}"),
            })?;
        if self.config.trie_path.is_some() {
            store.enable_trie();
        }

        let mut applied = 0u64;
        for round in first..=catchpoint_round {
            self.check_cancelled()?;

            let blkdata: Option<Vec<u8>> = {
                let conn = self.open_db()?;
                conn.query_row(
                    "SELECT blkdata FROM blockdb.blocks WHERE rnd = ?1",
                    rusqlite::params![round as i64],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| AlgoError::Ledger {
                    message: format!("read stored lookback block {round}: {e}"),
                })?
            };
            let Some(blkdata) = blkdata.filter(|b| !b.is_empty()) else {
                return Err(AlgoError::Ledger {
                    message: format!(
                        "lookback window incomplete: block {round} is not stored, cannot advance the ledger from round {tracker_round} to the catchpoint round {catchpoint_round}"
                    ),
                });
            };
            let block = algo_codec::decode_block(&blkdata).map_err(|e| AlgoError::Ledger {
                message: format!("decode stored lookback block {round}: {e}"),
            })?;

            store.begin_block()?;
            let apply_result = if self.config.avm_execute || self.config.compare_mode {
                let (result, block_stats) = crate::apply_block_with_comparison(&mut store, &block);
                self.eval_delta_stats += block_stats;
                result
            } else {
                crate::apply::apply_block_executing_app_calls_for(
                    &mut store,
                    &block,
                    !self.config.devmode_chain,
                )
            };
            match apply_result {
                Ok(()) => {
                    if self.config.trie_path.is_some() {
                        store.finalize_trie_updates();
                    }
                    store.commit_block()?;
                    applied += 1;
                    self.final_round = round;
                }
                Err(e) => {
                    tracing::warn!(round, error = %e, "apply_block failed during lookback-window replay");
                    let _ = store.rollback_block();
                    return Err(AlgoError::Ledger {
                        message: format!("lookback-window replay failed at round {round}: {e}"),
                    });
                }
            }
        }
        Ok(applied)
    }

    /// Phase 5: Replay blocks from the catchpoint round to the current round.
    ///
    /// Fetches blocks one at a time from catchpoint_round+1 to the current
    /// network round and applies them to the ledger using `apply_block`.
    fn run_replay_blocks(&mut self) -> Result<(), AlgoError> {
        self.check_cancelled()?;
        self.transition(SyncState::ReplayingBlocks)?;

        let catchpoint_round = self.catchpoint_round.ok_or_else(|| AlgoError::Ledger {
            message: "catchpoint round not known — earlier phases did not complete".to_string(),
        })?;

        // Issue #1654: bring the ledger from wherever the tracker is to
        // `catchpoint_round` *by applying blocks*, never by relabeling.
        //
        // A go-produced catchpoint holds account state at `balances_round`;
        // go's ledger reaches `blocks_round` by replaying the stored blocks
        // `(balances_round, blocks_round]` through its trackers on load
        // (`catchpointtracker`/`accountUpdates.initializeFromDisk` -- the
        // catchup accessor's `StoreBalancesRound` records `balances_round`
        // and `FinishBlocks` keeps the downloaded blocks in the block DB).
        // `run_download_lookback` already stored that window, so replay it
        // here through the normal apply path.
        //
        // algod-rust's own exporter (issue #1463) embeds the *live* state,
        // and `run_verify_ledger` has already fast-forwarded `acctrounds`
        // to `catchpoint_round` for those (marker-identified, see
        // `embedded_state_round`), so the tracker is at `catchpoint_round`
        // and this is a no-op -- re-applying the window would double-count
        // state already baked into the import. A resumed run already past
        // `catchpoint_round` is likewise untouched.
        let window_applied = self.replay_lookback_window(catchpoint_round)?;

        // Determine target: current network round, capped by end_round if set.
        //
        // Issue #1654 (live soak 36812812222): the live-catchup peer is
        // commonly a relay's gossip port, which has no `/v2/*` routes, so
        // `/v2/status` answers 404 even though the catchpoint file and block
        // service work. That used to fail the whole catchup *after* the
        // lookback window had already been replayed. A 404 here only means
        // "this peer cannot tell us the tip": stop at the catchpoint round
        // and let the node's normal catchup service continue from there.
        let network_round = match self.backend.get_current_round() {
            Ok(r) => r,
            Err(AlgoError::NotFound(msg)) => {
                tracing::warn!(
                    error = %msg,
                    catchpoint_round,
                    "peer cannot report the network round (no /v2/status); ending catchpoint \
                     replay at the catchpoint round"
                );
                catchpoint_round
            }
            Err(e) => return Err(e),
        };
        let target_round = match self.config.end_round {
            Some(end) => std::cmp::min(network_round, end),
            None => network_round,
        };

        // When resuming after an interruption, some blocks may already have
        // been committed. Query the database for the last committed round and
        // skip ahead to avoid re-applying blocks (which would fail with a
        // round mismatch in apply_block's strict monotonicity check).
        //
        // Before trusting the tracker round, run the cross-file
        // reconciliation check (see `SqliteLedger::open_split`): a crash
        // mid-commit can leave the tracker ahead of `blockdb.blocks`, in
        // which case resuming from `tracker + 1` would silently skip the
        // missing tail. We bail out and ask the operator to recover.
        let start_round = {
            let resume_store =
                crate::SqliteLedger::open(&self.config.db_path).map_err(|e| AlgoError::Ledger {
                    message: format!("open ledger for resume check: {e}"),
                })?;
            match resume_store.reconcile_cross_file()? {
                crate::CrossFileState::Empty | crate::CrossFileState::Consistent { .. } => {}
                // By the time replay runs, the orchestrator has already
                // executed phase 3 (`download_lookback_blocks`), so
                // blockdb should contain `[catchpoint - MaxTxnLife,
                // catchpoint]`. Seeing CatchpointOnly here means the
                // lookback phase was skipped or rolled back — replaying
                // forward without it would leave a permanent hole that
                // breaks lease validation and certificate verification.
                // Treat it as a programmer/operator error rather than
                // silently continuing.
                crate::CrossFileState::CatchpointOnly { tracker_round } => {
                    return Err(AlgoError::Ledger {
                        message: format!(
                            "internal: catchpoint replay reached the resume step with \
                             tracker_round={tracker_round} and an empty blockdb (lookback \
                             never ran). Recover from a catchpoint or delete the DB and \
                             restart sync from genesis."
                        ),
                    });
                }
                crate::CrossFileState::BlockBehind {
                    tracker_round,
                    block_max_round,
                } => {
                    return Err(AlgoError::Ledger {
                        message: format!(
                            "ledger inconsistency: tracker at round {tracker_round} but \
                             blockdb.blocks max is {block_max_round}. Recover from a \
                             catchpoint or delete the DB."
                        ),
                    });
                }
            }
            match resume_store.last_committed_round() {
                Ok(Some(last)) if last > catchpoint_round => {
                    tracing::info!(
                        last_committed = last,
                        catchpoint_round,
                        "resuming replay from last committed round"
                    );
                    last + 1
                }
                _ => catchpoint_round + 1,
            }
        };

        if start_round > target_round {
            tracing::info!(
                catchpoint_round,
                target_round,
                "already at or past target round, no blocks to replay"
            );
            // Last APPLIED round: on a resumed run that is past the
            // catchpoint round (`start_round - 1`), not the catchpoint itself.
            self.final_round = start_round - 1;
            self.blocks_replayed = window_applied;
            self.progress.phase_progress = 1.0;
            self.notify_progress();
            return Ok(());
        }

        tracing::info!(
            start = start_round,
            target = target_round,
            count = target_round - start_round + 1,
            "replaying blocks"
        );
        self.progress.phase_detail =
            format!("replaying blocks {} to {}", start_round, target_round);
        self.notify_progress();

        // Open SqliteLedger for block application (needs the full LedgerStore).
        let mut store =
            crate::SqliteLedger::open(&self.config.db_path).map_err(|e| AlgoError::Ledger {
                message: format!("open ledger for replay: {e}"),
            })?;

        // Enable Merkle trie tracking if a trie path is configured.
        if self.config.trie_path.is_some() {
            store.enable_trie();
            tracing::info!("Merkle trie tracking enabled for replay");
        }

        let timer = Instant::now();
        let mut blocks_applied: u64 = 0;
        // Last applied round; advanced per block below. Starting from
        // `start_round - 1` keeps it right on resumed runs and when the very
        // first batch cannot be served.
        self.final_round = start_round - 1;
        let mut stopped_early: Option<ReplayStoppedEarly> = None;
        let progress_interval: u64 = 1000;

        // Fetch blocks in batches to overlap network I/O with block application.
        // The batch size is derived from the concurrency setting (default: 1 means
        // sequential). Blocks within each batch are fetched in parallel by the
        // backend, then applied sequentially to maintain round monotonicity.
        let batch_size = (self.config.concurrency * 2).max(1) as u64;
        let mut batch_start = start_round;
        // Failed attempts at the current first missing round (issue #2660);
        // reset whenever a batch makes progress.
        let mut round_failures: u32 = 0;

        while batch_start <= target_round {
            // Check cancellation between batches.
            if self.cancel.is_cancelled() {
                tracing::info!(
                    round = batch_start,
                    blocks_applied,
                    "cancellation requested during block replay"
                );
                self.blocks_replayed = blocks_applied;
                return Err(self.handle_cancellation());
            }

            let batch_end = std::cmp::min(batch_start + batch_size - 1, target_round);

            // Fetch the batch (parallel if the backend supports it). The
            // backend gets the orchestrator's token (issue #1724) and returns
            // the served prefix even when the fetch then failed (issue
            // #1725), so the prefix is applied before the failure is handled.
            let BatchFetch {
                blocks: batch,
                error: fetch_error,
            } = self.backend.fetch_block_range(
                batch_start,
                batch_end,
                self.config.concurrency,
                &self.cancel,
            );
            // Shutdown arrived while the fetch was in flight: a cancellation,
            // never a hand-off or the backend's own (abort-induced) error.
            if fetch_error.is_some() && self.cancel.is_cancelled() {
                self.blocks_replayed = blocks_applied;
                return Err(self.handle_cancellation());
            }

            // Apply each block in the batch sequentially.
            for (round, block) in &batch {
                let round = *round;

                // Check cancellation between blocks within a batch.
                if self.cancel.is_cancelled() {
                    tracing::info!(
                        round,
                        blocks_applied,
                        "cancellation requested during block replay"
                    );
                    self.blocks_replayed = blocks_applied;
                    return Err(self.handle_cancellation());
                }

                store.begin_block()?;

                let apply_result = if self.config.avm_execute || self.config.compare_mode {
                    let (result, block_stats) =
                        crate::apply_block_with_comparison(&mut store, block);
                    self.eval_delta_stats += block_stats;
                    result
                } else {
                    crate::apply::apply_block_executing_app_calls_for(
                        &mut store,
                        block,
                        !self.config.devmode_chain,
                    )
                };

                match apply_result {
                    Ok(()) => {
                        if self.config.trie_path.is_some() {
                            store.finalize_trie_updates();
                        }
                        store.commit_block()?;
                        blocks_applied += 1;
                    }
                    Err(e) => {
                        tracing::warn!(round, error = %e, "apply_block failed during replay");
                        let _ = store.rollback_block();

                        // Block apply failures are always fatal to the replay.
                        // After a failed apply the ledger state is at round N-1,
                        // so round N+1 would also fail with a round mismatch.
                        // Break out and report the error regardless of fail_fast.
                        return Err(AlgoError::Ledger {
                            message: format!("block replay failed at round {round}: {e}"),
                        });
                    }
                }

                // Track the actual last round processed.
                self.final_round = round;

                // Progress logging.
                if blocks_applied.is_multiple_of(progress_interval) || round == target_round {
                    let elapsed = timer.elapsed().as_secs_f64();
                    let rate = if elapsed > 0.0 {
                        blocks_applied as f64 / elapsed
                    } else {
                        0.0
                    };
                    tracing::info!(
                        round,
                        target = target_round,
                        elapsed_secs = format!("{elapsed:.1}"),
                        rate = format!("{rate:.1}"),
                        "replay progress"
                    );

                    let total_range = (target_round - start_round + 1) as f64;
                    self.progress.phase_progress = blocks_applied as f64 / total_range;
                    self.progress.phase_detail = format!(
                        "replayed {blocks_applied}/{} blocks ({rate:.1} blocks/sec)",
                        target_round - start_round + 1
                    );
                    self.notify_progress();
                }
            }

            let served = batch.len() as u64;
            let next_missing = batch_start + served;
            let shortfall = served < batch_end - batch_start + 1;
            // A shutdown that landed while the batch was being applied must
            // not be recorded as a hand-off (`stopped_early`, exit status 3)
            // or turn into a fetch error. But a fully served batch that was
            // applied completely is just progress -- possibly the final one,
            // where the replay is already done -- so only a shortfall or a
            // fetch error is reinterpreted as a cancellation.
            if (shortfall || fetch_error.is_some()) && self.cancel.is_cancelled() {
                self.blocks_replayed = blocks_applied;
                return Err(self.handle_cancellation());
            }

            // The prefix is applied above. Now decide what the shortfall
            // means: a SHORT batch with no error, or with a `NotFound`, is
            // the in-order prefix of a peer that does not have the next round
            // (see `fetch_block_range`'s contract). A `NotFound` that comes
            // with a fully served batch is not a shortfall and is no verdict.
            let peer_lacks_block =
                shortfall && matches!(&fetch_error, None | Some(AlgoError::NotFound(_)));
            if served > 0 {
                round_failures = 0;
            }
            // Issue #2660 (nightly mainnet soak 2026-11-29): a SHORT batch
            // that is not the "peer cannot serve old rounds" hand-off below
            // (any non-404 failure, or a 404 near the tip / under an explicit
            // `end_round`) used to fail the whole catchpoint catchup on the
            // first attempt -- live, a load-balanced REST peer answered one
            // round with a transient 404 and a 429 from the `/v1` fallback,
            // and the round it would have served a moment later killed an
            // already applied catchpoint. go retries every failed block fetch
            // (`catchup/service.go` `fetchAndWrite`: up to
            // `catchupRetryLimit` attempts per round, peer ranked down each
            // time), so retry the first missing round, after a backoff, from
            // where the applied prefix ended. Once the budget is spent the
            // last error surfaces with its class exactly as before (#1725).
            let handoff = peer_lacks_block
                && self.config.end_round.is_none()
                && next_missing.saturating_add(self.config.handoff_min_lag_rounds) <= target_round;
            if shortfall && !handoff {
                round_failures = round_failures.saturating_add(1);
                if round_failures < REPLAY_FETCH_RETRY_LIMIT {
                    tracing::warn!(
                        round = next_missing,
                        attempt = round_failures,
                        limit = REPLAY_FETCH_RETRY_LIMIT,
                        error = ?fetch_error,
                        "replay block fetch failed; retrying"
                    );
                    let delay_ms = (self.replay_retry_backoff)(round_failures - 1);
                    if delay_ms > 0
                        && sleep_unless_cancelled(Duration::from_millis(delay_ms), &self.cancel)
                    {
                        self.blocks_replayed = blocks_applied;
                        return Err(self.handle_cancellation());
                    }
                    batch_start = next_missing;
                    continue;
                }
            }
            if !peer_lacks_block {
                if let Some(e) = fetch_error {
                    // Issue #1725: every other failure fails loudly with its
                    // original class (transient network, auth, decode, ...),
                    // after the fetched prefix was applied.
                    self.blocks_replayed = blocks_applied;
                    return Err(e);
                }
                batch_start = batch_end + 1;
                continue;
            }
            // Issue #1719 (soak 37455478923): the ledger is verified and
            // consistent at `next_missing - 1` (>= the catchpoint round), but
            // the live-catchup peer is commonly a non-archival relay that no
            // longer serves rounds this far behind the tip -- the backends
            // report that as `NotFound`/a short batch (like the `/v2/status`
            // 404 above). go-algorand's `CatchpointCatchupService` ends at
            // the catchpoint round and its normal catchup service closes the
            // gap with archival peer selection and retries. Do the same: end
            // replay here and report it in the result. An explicit
            // `end_round` is a promise to reach that round, so it fails.
            //
            // A "peer lacks the block" answer fewer than the lag threshold
            // behind `target_round` is NOT a hand-off: `target_round` came
            // from the status endpoint, and the block peer commonly lags it
            // by a few rounds, so that is retried above (issue #2660) and
            // reaches here only once the retry budget is spent. Only a
            // missing round farther than that from the target means the peer
            // genuinely cannot serve old rounds.
            if handoff {
                tracing::warn!(
                    next_missing,
                    target_round,
                    served,
                    error = ?fetch_error,
                    "peer cannot serve post-cutover blocks; ending catchpoint replay and \
                     handing off to normal catchup"
                );
                stopped_early = Some(ReplayStoppedEarly {
                    stopped_at_round: next_missing - 1,
                    target_round,
                });
                break;
            }
            self.blocks_replayed = blocks_applied;
            return Err(match fetch_error {
                Some(e) => e,
                None => AlgoError::NotFound(format!(
                    "peer served only {served} of the {} blocks requested from round \
                     {batch_start} (target {target_round})",
                    batch_end - batch_start + 1
                )),
            });
        }

        self.blocks_replayed = window_applied + blocks_applied;

        if let Some(stop) = stopped_early {
            tracing::warn!(
                stopped_at_round = stop.stopped_at_round,
                target_round = stop.target_round,
                blocks_applied,
                "replay ended early at round {} (target {})",
                stop.stopped_at_round,
                stop.target_round
            );
            self.progress.phase_detail = format!(
                "replay ended early at round {} (target {})",
                stop.stopped_at_round, stop.target_round
            );
            self.replay_stopped_early = Some(stop);
            // Honest progress: the fraction actually replayed, never 1.0, and
            // no "block replay complete" log.
            self.progress.phase_progress =
                blocks_applied as f64 / (target_round - start_round + 1) as f64;
            self.notify_progress();
            return Ok(());
        }

        tracing::info!(
            blocks_applied,
            window_applied,
            final_round = self.final_round,
            elapsed = ?timer.elapsed(),
            "block replay complete"
        );

        // Print AVM/EvalDelta stats if compare or AVM execution was enabled.
        if self.config.avm_execute || self.config.compare_mode {
            self.eval_delta_stats.print_summary();
        }

        self.progress.phase_progress = 1.0;
        self.notify_progress();
        Ok(())
    }

    /// Drive the state machine through all phases to completion.
    ///
    /// On error in any phase, the state transitions to `Failed` and the error
    /// is returned. If the cancellation token is triggered, the orchestrator
    /// persists checkpoint state and returns an error.
    ///
    /// If `config.follow_after_sync` is true, the orchestrator enters follow
    /// mode after block replay completes. Follow mode continuously polls for
    /// new blocks and applies them until the cancellation token fires.
    pub async fn run(&mut self) -> Result<SyncResult, AlgoError> {
        let start = Instant::now();
        self.progress.started_at = Some(start);

        tracing::info!(
            catchpoint = ?self.config.catchpoint_label,
            db = %self.config.db_path.display(),
            "starting catchpoint sync"
        );

        // Whether the ledger is cut over comes from the marker found below
        // (false when there is none, it is terminal, or it is unreadable),
        // never from an earlier run on this orchestrator.
        self.ledger_cut_over = false;
        self.cutover_backup_pre_catchup = false;

        // Check for resumable state.
        let mut resume_state = SyncState::Idle;
        if let Ok(conn) = self.open_db() {
            // What the marker says about the catchups of other rounds, for
            // the sweep below.
            let mut marker_round: Option<u64> = None;
            let mut completed_round: Option<u64> = None;
            // Finish a cutover rollback that crashed before its header rows
            // were deleted (issue #2141).
            if let Err(e) = cleanup_pending_header_rows(&conn) {
                tracing::warn!(error = %e, "could not remove leftover catchup header rows");
            }
            if let Ok(Some(persisted)) = restore_sync_state(&conn) {
                if persisted.state.is_terminal() {
                    completed_round = persisted.catchpoint_round;
                } else {
                    marker_round = persisted.catchpoint_round;
                }
                let action = if persisted.state.is_terminal() {
                    MarkerAction::Resume
                } else {
                    self.classify_marker(&persisted)?
                };
                if matches!(action, MarkerAction::Reject) {
                    return Err(self.reject_other_label(&persisted));
                } else if let MarkerAction::StartOver { cut_over } = action {
                    resume_state =
                        self.start_over_for_requested_label(&conn, &persisted, cut_over)?;
                } else if !persisted.state.is_terminal() {
                    tracing::info!(
                        persisted_state = %persisted.state,
                        "found persisted sync state — will resume"
                    );
                    // The cutover recorded this itself; a marker from before
                    // the flag existed falls back to its state (issue #2141).
                    self.ledger_cut_over = persisted.is_cut_over();
                    resume_state = persisted.state;
                    // Restore relevant fields.
                    if let Some(label) = persisted.catchpoint_label {
                        self.resolved_label = Some(label);
                    }
                    if let Some(round) = persisted.catchpoint_round {
                        self.catchpoint_round = Some(round);
                    }
                    if let Some(file) = persisted.catchpoint_file {
                        // The marker is data from the database. Its path is
                        // resolved by file NAME in the ledger directory (so a
                        // relative path, or one from before the data directory
                        // moved, still finds the intact file), and the result
                        // must be a regular catchpoint file there (issue
                        // #2143); otherwise nothing is loaded and the resume
                        // downloads afresh.
                        let dir = self.catchpoint_dir();
                        if let Some(candidate) =
                            resolve_marker_catchpoint_path(std::path::Path::new(&file), &dir)
                        {
                            match checked_catchpoint_path(&candidate, &dir) {
                                Ok(_) if candidate.is_file() => {
                                    self.catchpoint_file_path = Some(candidate)
                                }
                                Ok(_) => tracing::warn!(
                                    path = %candidate.display(),
                                    "the resume marker's catchpoint file is gone from the \
                                     ledger directory; downloading it again"
                                ),
                                Err(why) => tracing::error!(
                                    path = %candidate.display(),
                                    why,
                                    "the resume marker names an unusable catchpoint file; \
                                     ignoring it"
                                ),
                            }
                        }
                    }
                }
            }
            // Leftovers of an earlier run (a partial download, a file an
            // abort could not remove) that the marker does not reference
            // (issue #2139).
            let requested_round = self
                .config
                .catchpoint_label
                .as_deref()
                .and_then(|l| parse_catchpoint_label(l.trim()).ok())
                .map(|p| p.round)
                .or(marker_round);
            sweep_orphan_catchpoint_files(
                &self.catchpoint_dir(),
                &SweepPolicy {
                    keep: self.catchpoint_file_path.clone(),
                    requested_round,
                    completed_round,
                    min_age: ORPHAN_MIN_AGE,
                },
                "run start",
            );
        }

        // Issue #1625: `run_phases` (download -> import -> verify ->
        // lookback -> replay) is a plain synchronous fn with no `.await`
        // points of its own — the catchpoint-verify phase in particular
        // rebuilds the whole Merkle trie and hashes every account/kv
        // in-line (`run_verify_ledger` -> `verify_catchpoint`), which took
        // 30-50+ minutes against a real ~22.47M-account mainnet catchpoint
        // in live soak runs. Calling it directly here would run that
        // entire CPU/IO-bound pass on whichever tokio worker thread polled
        // this task, and — because tokio's scheduler is cooperative, not
        // preemptive — a task that never yields monopolizes that worker
        // thread for its whole duration. On the constrained vCPU counts
        // GitHub Actions runners provide, this starved the REST server's
        // own request-handling tasks badly enough that `/v2/status`
        // stopped answering at all (not just frozen progress counters) for
        // the entire verify duration, confirmed live in issue #1625.
        //
        // `block_in_place` hands this worker thread's *other* queued tasks
        // (including the REST server's) off to another worker thread (or a
        // freshly spun-up one) for the duration of the blocking closure, so
        // they keep making progress regardless of how long `run_phases`
        // takes or how few workers the runtime has. It requires the
        // multi-threaded runtime `#[tokio::main]` always builds in
        // production; skip it for the `NoopBackend` stub path so the many
        // `#[tokio::test]` (default current-thread flavor) unit tests that
        // exercise the trivial stub transitions keep working unchanged —
        // `block_in_place` panics outside a multi-threaded runtime, and the
        // stub path does no blocking work worth protecting against anyway.
        let mut result = if self.backend.is_noop() {
            self.run_phases(resume_state)
        } else {
            tokio::task::block_in_place(|| self.run_phases(resume_state))
        };

        // Issue #2121: a user abort ends the catchup for good (go `abort`);
        // a shutdown leaves its marker for the next start to resume.
        // Only when the run really ended as a cancellation: a genuine error
        // that raced the abort stays that error (and keeps its state).
        if self.abort.is_cancelled() && matches!(&result, Err(e) if is_cancelled_error(e)) {
            result = Err(self.stop_aborted_catchup());
        }

        match &result {
            Ok(_) => {
                // Issue #1719: replay stopped early because the peer cannot
                // serve blocks. Follow mode would poll that same peer forever
                // ("failed to fetch block, retrying" every 500 ms), and a
                // caller that asked to follow expects to be caught up, so
                // fail loudly with where we stopped instead of reporting
                // success. Without `follow_after_sync` (the live-catchup
                // path) this is an Ok hand-off carrying `stopped_early`; the
                // node's normal catchup service owns the rest of the gap.
                let stopped_early = result.as_ref().ok().and_then(|r| r.stopped_early.clone());
                if let (Some(stop), true) = (&stopped_early, self.config.follow_after_sync) {
                    let msg = stop.to_string();
                    // Like every other post-import `Err` return, this leaves
                    // the persisted resume marker untouched (it is only
                    // cleared on success): a rerun resumes from that marker.
                    tracing::error!(%stop, "follow requested but replay stopped early; not following");
                    let _ = self.transition(SyncState::Failed(msg.clone()));
                    return Err(AlgoError::Ledger { message: msg });
                }

                // If follow mode is enabled, enter it before transitioning to Complete.
                // Follow mode runs until cancellation; a cancellation exit is not an error.
                if self.config.follow_after_sync && !self.backend.is_noop() {
                    if let Err(e) = self.run_follow_mode().await {
                        if self.cancel.is_cancelled() {
                            tracing::info!("follow mode stopped: sync cancelled");
                        } else {
                            // Non-cancellation error in follow mode is a real failure —
                            // propagate it so the CLI exits with a non-zero status.
                            return Err(e);
                        }
                    }

                    // Update the SyncResult with values accumulated during follow mode.
                    // Follow mode updates self.final_round and self.blocks_replayed
                    // as it applies blocks, so reflect those in the returned result.
                    if let Ok(ref mut r) = result {
                        r.final_round = self.final_round;
                        r.blocks_replayed = self.blocks_replayed;
                        r.duration = start.elapsed();
                    }
                }

                // Run ledger invariant validation before marking complete.
                if !self.backend.is_noop() {
                    if let Ok(conn) = self.open_db() {
                        let invariant_warnings = validate_invariants(&conn);
                        if invariant_warnings.is_empty() {
                            tracing::info!("ledger invariant validation: all checks passed");
                        } else {
                            for w in &invariant_warnings {
                                match w.severity {
                                    WarningSeverity::Info => tracing::info!(
                                        name = %w.name,
                                        detail = %w.detail,
                                        "invariant check: info"
                                    ),
                                    WarningSeverity::Warning => tracing::warn!(
                                        name = %w.name,
                                        detail = %w.detail,
                                        "invariant check: warning"
                                    ),
                                    WarningSeverity::Error => tracing::error!(
                                        name = %w.name,
                                        detail = %w.detail,
                                        "invariant check: error"
                                    ),
                                }
                            }
                        }
                    }
                }

                // `Complete` means only "catchpoint cutover done": the ledger
                // is verified and consistent at `final_round`. It does NOT
                // mean caught up to the tip -- `SyncResult::stopped_early`
                // says whether replay ended short of its target.
                self.transition(SyncState::Complete)?;
                if let Some(stop) = &stopped_early {
                    tracing::warn!(
                        elapsed = ?start.elapsed(),
                        %stop,
                        "catchpoint sync stopped early (handing off to normal catchup)"
                    );
                } else {
                    tracing::info!(
                        elapsed = ?start.elapsed(),
                        "catchpoint sync completed"
                    );
                }
                // Clear persisted state on success.
                if let Ok(conn) = self.open_db() {
                    let _ = clear_sync_state(&conn);
                }
            }
            Err(e) => {
                let msg = e.to_string();
                // Transition to Failed — this should always succeed since any
                // state can transition to Failed.
                let _ = self.transition(SyncState::Failed(msg));
            }
        }

        result
    }

    /// Follow mode: continuously poll for new blocks and apply them.
    ///
    /// Runs after block replay completes. Polls `backend.get_current_round()`
    /// to detect new rounds, fetches each new block, and applies it to the
    /// ledger. Continues until the cancellation token fires.
    ///
    /// This mirrors the pattern in `bin/algod-rust/src/commands/follow.rs`
    /// adapted for the sync orchestrator's backend abstraction.
    async fn run_follow_mode(&mut self) -> Result<(), AlgoError> {
        const POLL_INTERVAL: Duration = Duration::from_millis(500);

        // Open SqliteLedger for block application.
        let mut store =
            crate::SqliteLedger::open(&self.config.db_path).map_err(|e| AlgoError::Ledger {
                message: format!("open ledger for follow mode: {e}"),
            })?;

        // Reject anything but a fully populated block archive before
        // entering the polling loop. Follow mode applies new blocks
        // forward from the on-disk state; both the split-commit gap and
        // the catchpoint-only shape (blockdb empty) leave it unable to
        // serve catchup peers that ask for a missing tail round.
        match store.reconcile_cross_file()? {
            crate::CrossFileState::Empty | crate::CrossFileState::Consistent { .. } => {}
            crate::CrossFileState::CatchpointOnly { tracker_round } => {
                return Err(AlgoError::Ledger {
                    message: format!(
                        "follow mode requires blocks on disk; the ledger is catchpoint-only at \
                         round {tracker_round}. Run a regular sync first to populate the block \
                         archive."
                    ),
                });
            }
            crate::CrossFileState::BlockBehind {
                tracker_round,
                block_max_round,
            } => {
                return Err(AlgoError::Ledger {
                    message: format!(
                        "ledger inconsistency entering follow mode: tracker at round \
                         {tracker_round} but blockdb.blocks max is {block_max_round}. \
                         Recover from a catchpoint or delete the DB."
                    ),
                });
            }
        }

        // Enable Merkle trie tracking if a trie path is configured.
        if self.config.trie_path.is_some() {
            store.enable_trie();
            tracing::info!("Merkle trie tracking enabled for follow mode");
        }

        // Determine starting round from the last committed round in the ledger.
        let mut current_round = store
            .last_committed_round()?
            .ok_or_else(|| AlgoError::Ledger {
                message: "follow mode: no committed round in ledger".to_string(),
            })?;

        tracing::info!(
            round = current_round,
            "entering follow mode — polling for new blocks"
        );
        self.progress.phase_detail = format!("follow mode from round {current_round}");

        let mut blocks_followed: u64 = 0;

        loop {
            // Check for cancellation.
            if self.cancel.is_cancelled() {
                tracing::info!(
                    blocks_followed,
                    last_round = current_round,
                    "follow mode: cancellation requested"
                );
                if self.config.avm_execute || self.config.compare_mode {
                    self.eval_delta_stats.print_summary();
                }
                return Ok(());
            }

            // Poll the node for the latest round.
            let network_round = match self.backend.get_current_round() {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(error = %e, "follow mode: failed to get current round, retrying");
                    tokio::time::sleep(POLL_INTERVAL).await;
                    continue;
                }
            };

            // If we're caught up, wait and poll again.
            if current_round >= network_round {
                tokio::time::sleep(POLL_INTERVAL).await;
                continue;
            }

            // Apply all rounds from current+1 up to network_round.
            while current_round < network_round {
                // Check cancellation between blocks.
                if self.cancel.is_cancelled() {
                    tracing::info!(
                        blocks_followed,
                        last_round = current_round,
                        "follow mode: cancellation requested"
                    );
                    if self.config.avm_execute || self.config.compare_mode {
                        self.eval_delta_stats.print_summary();
                    }
                    return Ok(());
                }

                let next_round = current_round + 1;

                let block = match self.backend.fetch_block(next_round) {
                    Ok(b) => b,
                    Err(e) => {
                        tracing::warn!(
                            round = next_round,
                            error = %e,
                            "follow mode: failed to fetch block, retrying"
                        );
                        // Back off briefly before retrying.
                        tokio::time::sleep(POLL_INTERVAL).await;
                        break;
                    }
                };

                let txn_count = block.payset.len();

                store.begin_block()?;

                let apply_result = if self.config.avm_execute || self.config.compare_mode {
                    let (result, block_stats) =
                        crate::apply_block_with_comparison(&mut store, &block);
                    self.eval_delta_stats += block_stats;
                    result
                } else {
                    crate::apply::apply_block_executing_app_calls_for(
                        &mut store,
                        &block,
                        !self.config.devmode_chain,
                    )
                };

                match apply_result {
                    Ok(()) => {
                        if self.config.trie_path.is_some() {
                            store.finalize_trie_updates();
                        }
                        store.commit_block()?;
                        blocks_followed += 1;
                        current_round = next_round;
                        self.final_round = current_round;
                        self.blocks_replayed += 1;

                        tracing::info!(
                            round = current_round,
                            txns = txn_count,
                            blocks_followed,
                            "follow mode: applied block"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            round = next_round,
                            error = %e,
                            "follow mode: apply_block failed"
                        );
                        let _ = store.rollback_block();

                        // Block apply failures are always fatal in follow mode.
                        // After a failed apply the ledger state is at round N-1,
                        // so advancing current_round would permanently desynchronize
                        // the follower (every subsequent block would fail with a
                        // round mismatch).
                        // Print accumulated stats before returning the error.
                        if self.config.avm_execute || self.config.compare_mode {
                            self.eval_delta_stats.print_summary();
                        }
                        return Err(AlgoError::Ledger {
                            message: format!(
                                "follow mode: block apply failed at round {next_round}: {e}"
                            ),
                        });
                    }
                }
            }
        }
    }

    /// Internal helper: runs each phase in sequence, optionally resuming
    /// from `resume_state`.
    ///
    /// When `resume_state` is not `Idle`, phases that precede the resume
    /// state are skipped. For example, if `resume_state` is
    /// `VerifyingLedger`, the download and import phases are skipped and
    /// execution starts from verification.
    ///
    /// When the orchestrator is constructed with the default `NoopBackend`
    /// (via `new()`), all phases are skipped and a zero-valued result is
    /// returned. This preserves backward compatibility for callers that
    /// haven't yet switched to `with_backend()`.
    fn run_phases(&mut self, resume_state: SyncState) -> Result<SyncResult, AlgoError> {
        let start = Instant::now();

        // Stub mode: skip all phases when using the default NoopBackend.
        if self.backend.is_noop() {
            tracing::info!("running in stub mode (NoopBackend) — skipping all phases");
            // Walk through transitions to maintain state machine consistency.
            self.transition(SyncState::DownloadingLedger)?;
            self.transition(SyncState::ImportingLedger)?;
            self.transition(SyncState::VerifyingLedger)?;
            self.transition(SyncState::DownloadingLookback)?;
            self.transition(SyncState::ReplayingBlocks)?;

            return Ok(SyncResult {
                final_round: 0,
                accounts_imported: 0,
                blocks_replayed: 0,
                duration: start.elapsed(),
                stopped_early: None,
            });
        }

        // Determine which phase to start from based on resume state.
        // Each phase handles its own state transition internally (Idle -> X),
        // so we skip phases whose transitions have already been completed.
        let resume_ord = phase_ordinal(&resume_state);

        // `ledger_cut_over` is NOT derived from the resume state: `run` took
        // it from the marker's cut-over flag, which the import's cutover
        // transaction writes together with the live-table replacement
        // (issue #2141), so it is true exactly when the live tables are the
        // snapshot, whatever phase the marker names.
        // A `DownloadingLedger` marker that names a file that is still there
        // means the download COMPLETED (the file only appears at its final
        // path atomically, after the download): resume at the import instead
        // of downloading it again. A verify failure that did not reject the
        // file leaves exactly this marker (issue #2121).
        let reuse_file = resume_ord == 1
            && self
                .catchpoint_file_path
                .as_ref()
                .is_some_and(|path| path.exists());
        if resume_ord > 0 {
            tracing::info!(
                resume_state = %resume_state,
                "resuming sync — skipping completed phases"
            );
            // Set internal state to the predecessor of the resume state so that
            // the resumed phase's `transition()` call validates correctly.
            self.state = match &resume_state {
                SyncState::DownloadingLedger if reuse_file => SyncState::DownloadingLedger,
                SyncState::DownloadingLedger => SyncState::Idle,
                // A cut-over ledger whose file was rejected (issue #2121):
                // re-download before the re-import.
                SyncState::ImportingLedger if self.catchpoint_file_path.is_none() => {
                    SyncState::Idle
                }
                SyncState::ImportingLedger => SyncState::DownloadingLedger,
                SyncState::VerifyingLedger => SyncState::ImportingLedger,
                SyncState::DownloadingLookback => SyncState::VerifyingLedger,
                SyncState::ReplayingBlocks => SyncState::DownloadingLookback,
                _ => SyncState::Idle,
            };
            self.progress.state = self.state.clone();
        }

        // Phase 1: DownloadingLedger (ordinal 1). Also when resuming the import
        // of a cut-over ledger whose file was rejected (no file to re-import).
        let redownload = resume_ord == 2 && self.catchpoint_file_path.is_none();
        if (resume_ord <= 1 && !reuse_file) || redownload {
            self.run_download_ledger()?;
        }

        // Phase 2: ImportingLedger (ordinal 2)
        if resume_ord <= 2 {
            self.run_import_ledger()?;
            self.log_tracker_wal_diag("after_import");
        } else {
            // When resuming past import, we still need the block_header_digest
            // and balances_round for verification. Extract them from the
            // catchpoint file if available.
            if self.block_header_digest.is_none() || self.balances_round.is_none() {
                if let Some(ref file_path) = self.catchpoint_file_path {
                    if file_path.exists() {
                        if let Ok(header) = self.extract_header(file_path) {
                            if header.block_header_digest.len() == 32 {
                                let mut arr = [0u8; 32];
                                arr.copy_from_slice(&header.block_header_digest);
                                self.block_header_digest = Some(arr);
                            }
                            self.balances_round = Some(header.balances_round);
                        }
                        if let Ok(marker) = Self::read_state_round_marker(file_path) {
                            self.embedded_state_round = marker;
                        }
                    }
                }
            }
        }

        // Phase 3: VerifyingLedger (ordinal 3)
        if resume_ord <= 3 {
            self.run_verify_ledger()?;
            self.log_tracker_wal_diag("after_verify");
        }

        // Phase 4: DownloadingLookback (ordinal 4)
        if resume_ord <= 4 {
            self.run_download_lookback()?;
            self.log_tracker_wal_diag("after_lookback");
        }

        // Phase 5: ReplayingBlocks (ordinal 5)
        self.run_replay_blocks()?;
        self.log_tracker_wal_diag("after_replay");
        self.checkpoint_wal_after_sync();

        Ok(SyncResult {
            final_round: self.final_round,
            accounts_imported: self.accounts_imported,
            blocks_replayed: self.blocks_replayed,
            duration: start.elapsed(),
            stopped_early: self.replay_stopped_early.clone(),
        })
    }
}

/// Delay before retrying a failed lookback block fetch: 250 ms doubling per
/// consecutive failure, capped at 5 s. Tests that need speed set
/// `SyncOrchestrator::lookback_retry_backoff` instead.
fn lookback_retry_backoff_ms(consecutive_failures: u32) -> u64 {
    (250u64 << consecutive_failures.min(5)).min(5_000)
}

/// Sleep for `delay` on the calling (blocking) thread, waking as soon as
/// `cancel` fires. Returns `true` if it was cancelled (issue #2121).
///
/// Waits on the token itself (its `cancelled()` future, polled with a waker
/// that unparks this thread) rather than polling it, and needs no runtime:
/// the lookback loop runs on a plain blocking thread.
fn sleep_unless_cancelled(delay: std::time::Duration, cancel: &CancellationToken) -> bool {
    struct Unpark(std::thread::Thread);
    impl std::task::Wake for Unpark {
        fn wake(self: std::sync::Arc<Self>) {
            self.0.unpark();
        }
    }
    let deadline = Instant::now() + delay;
    let waker = std::task::Waker::from(std::sync::Arc::new(Unpark(std::thread::current())));
    let mut cx = std::task::Context::from_waker(&waker);
    let cancelled = cancel.cancelled();
    let mut cancelled = std::pin::pin!(cancelled);
    loop {
        if std::future::Future::poll(cancelled.as_mut(), &mut cx).is_ready() {
            return true;
        }
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        // Spurious wake-ups just loop.
        std::thread::park_timeout(deadline - now);
    }
}

/// Map a `SyncState` to a numeric ordinal for resume ordering.
///
/// Higher ordinals mean the phase was reached later in the pipeline.
/// `Idle` = 0, `DownloadingLedger` = 1, ..., `ReplayingBlocks` = 5.
/// What to do with a persisted marker for the requested label (issue #2137,
/// see `SyncOrchestrator::classify_marker`).
enum MarkerAction {
    Resume,
    StartOver { cut_over: bool },
    Reject,
}

/// The catchpoint round a marker records: its round, else the round encoded
/// in its `catchpoint-<round>.*` file name.
fn persisted_marker_round(persisted: &PersistedSyncState) -> Option<u64> {
    persisted.catchpoint_round.or_else(|| {
        let file = std::path::Path::new(persisted.catchpoint_file.as_deref()?);
        let name = file.file_name()?.to_str()?;
        name.strip_prefix("catchpoint-")?
            .split('.')
            .next()?
            .parse()
            .ok()
    })
}

/// How old a complete `catchpoint-*.tar.gz` that nothing references must be
/// before the run-start sweep deletes it (issue #2144). A complete download
/// can be a node's gigabytes of work whose marker write failed, so the
/// sweep is conservative.
const ORPHAN_MIN_AGE: Duration = Duration::from_secs(24 * 3600);

/// What the sweep may delete (issue #2139, #2144).
///
/// A partial `catchpoint-*.tmp` is incomplete by construction and always
/// goes. A complete `catchpoint-*.tar.gz` goes only when it is provably an
/// orphan: it is not the file the marker names, it is not the requested
/// round's (the run reuses that one), and it is either older than `min_age`
/// or, with a catchpoint requested, a catchup of another round has completed
/// since. Anything else is left alone, including every name that is not
/// `catchpoint-*.tar.gz` / `catchpoint-*.tmp`.
struct SweepPolicy {
    /// The file the marker names.
    keep: Option<PathBuf>,
    /// The round being requested now (the config's label, else the marker's).
    requested_round: Option<u64>,
    /// The round of a completed catchup (a terminal marker).
    completed_round: Option<u64>,
    min_age: Duration,
}

impl SweepPolicy {
    /// Only partial downloads and old complete files: for a sweep that knows
    /// nothing about what is wanted next.
    fn partial_downloads_only() -> Self {
        Self {
            keep: None,
            requested_round: None,
            completed_round: None,
            min_age: ORPHAN_MIN_AGE,
        }
    }
}

/// Whether `name` is one the sync itself gives a catchpoint file
/// (`catchpoint-<round>...`, issue #2143).
fn is_catchpoint_file_name(name: &str) -> bool {
    name.starts_with("catchpoint-")
}

/// Whether `name` is a download (`catchpoint-<round>.tar.gz`) or the
/// downloader's partial `catchpoint-*.tmp`: the only files the startup sweep
/// removes (issue #2139).
fn is_sweepable_catchpoint_file_name(name: &str) -> bool {
    is_catchpoint_file_name(name) && (name.ends_with(".tar.gz") || name.ends_with(".tmp"))
}

/// The round in a `catchpoint-<round>.tar.gz` name.
fn round_of_catchpoint_file_name(name: &str) -> Option<u64> {
    name.strip_prefix("catchpoint-")?
        .strip_suffix(".tar.gz")?
        .parse()
        .ok()
}

/// Where the catchpoint file a resume marker names lives now: the file of
/// that NAME in `dir`. The marker is data read from the database, and its
/// directory part can be stale (a relative path after a restart with another
/// working directory, a moved data directory) or hostile (`..`, another
/// directory), so only the name is used, and only if it is a `catchpoint-*`
/// name; anything else is refused with an error and `None` (issue #2143).
/// A different directory is logged. Every use of a marker's file path
/// (loading it for the import, deleting it) starts here.
fn resolve_marker_catchpoint_path(
    marker_path: &std::path::Path,
    dir: &std::path::Path,
) -> Option<PathBuf> {
    let Some(name) = marker_path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| is_catchpoint_file_name(n))
    else {
        tracing::error!(
            path = %marker_path.display(),
            "the resume marker names a file that is not a catchpoint-* file; ignoring it"
        );
        return None;
    };
    let parent = match marker_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => Some(p),
        _ => None,
    };
    let same_dir = parent
        .is_none_or(|p| matches!((p.canonicalize(), dir.canonicalize()), (Ok(a), Ok(b)) if a == b));
    if !same_dir {
        tracing::warn!(
            path = %marker_path.display(),
            dir = %dir.display(),
            "the resume marker's catchpoint file is not in the ledger directory as written; \
             using the file of that name in the ledger directory"
        );
    }
    Some(dir.join(name))
}

/// Check a catchpoint file path before it is used: named like a catchpoint
/// file the sync creates, directly in `dir` once both are canonicalized (`..`
/// components and symlinked directories are resolved), and not itself a
/// symlink or a non-regular file. A file that does not exist is fine; its
/// directory still has to resolve. Returns the canonical path, or why it was
/// refused (issue #2143).
fn checked_catchpoint_path(
    path: &std::path::Path,
    dir: &std::path::Path,
) -> Result<PathBuf, &'static str> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| is_catchpoint_file_name(n))
        .ok_or("not a catchpoint-* file name")?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => std::path::Path::new("."),
    };
    let canonical_dir = dir
        .canonicalize()
        .map_err(|_| "the catchpoint directory cannot be resolved")?;
    let canonical_parent = parent
        .canonicalize()
        .map_err(|_| "the file's directory cannot be resolved")?;
    if canonical_parent != canonical_dir {
        return Err("outside the catchpoint directory");
    }
    let canonical = canonical_dir.join(name);
    match std::fs::symlink_metadata(&canonical) {
        Ok(meta) if !meta.file_type().is_file() => Err("not a regular file"),
        _ => Ok(canonical),
    }
}

/// The one place a catchpoint file is unlinked; every deletion goes through
/// [`remove_catchpoint_file_and_tmp`] / the sweep, which check the path first
/// (a source-scan test keeps it that way, issue #2143).
fn unlink_catchpoint_file(path: &std::path::Path) -> std::io::Result<()> {
    std::fs::remove_file(path)
}

/// Remove one catchpoint file entry: `p` must be named `catchpoint-*` and lie
/// directly in `dir`, else it is refused (error log, nothing removed). A
/// symlink at the name (dangling or not) is removed as a link, never
/// followed, and so never touches its target; a non-regular file is refused.
/// True when something was removed.
fn remove_catchpoint_entry(p: &std::path::Path, dir: &std::path::Path, context: &str) -> bool {
    let meta = match std::fs::symlink_metadata(p) {
        Ok(meta) => meta,
        // Nothing there: nothing to check or remove.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        Err(e) => {
            tracing::warn!(error = %e, path = %p.display(), context, "could not inspect a catchpoint file");
            return false;
        }
    };
    let name_ok = p
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(is_catchpoint_file_name);
    let parent = match p.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => std::path::Path::new("."),
    };
    let in_dir = matches!(
        (parent.canonicalize(), dir.canonicalize()),
        (Ok(a), Ok(b)) if a == b
    );
    if !name_ok || !in_dir {
        tracing::error!(
            path = %p.display(),
            dir = %dir.display(),
            context,
            "refusing to remove a path that is not a catchpoint file of the ledger directory"
        );
        return false;
    }
    let is_link = meta.file_type().is_symlink();
    if !is_link && !meta.file_type().is_file() {
        tracing::error!(path = %p.display(), context, "refusing to remove a catchpoint path that is not a regular file");
        return false;
    }
    if is_link {
        tracing::warn!(
            path = %p.display(),
            context,
            "a symlink has a catchpoint file's name; removing the link itself, not its target"
        );
    }
    match unlink_catchpoint_file(p) {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(error = %e, path = %p.display(), context, "could not remove a catchpoint file");
            false
        }
    }
}

/// Remove a catchpoint file and the downloader's partial `.tmp` next to it
/// (see [`remove_catchpoint_entry`] for what is refused). `context` names the
/// caller in the log.
fn remove_catchpoint_file_and_tmp(path: &std::path::Path, dir: &std::path::Path, context: &str) {
    for p in [path.with_extension("tmp"), path.to_path_buf()] {
        remove_catchpoint_entry(&p, dir, context);
    }
}

/// Remove the leftovers of earlier runs in `dir` that `policy` allows (issue
/// #2139, #2144): see [`SweepPolicy`] for what stays. Logs what it removed.
fn sweep_orphan_catchpoint_files(dir: &std::path::Path, policy: &SweepPolicy, context: &str) {
    let keep_name = policy
        .keep
        .as_deref()
        .and_then(|k| k.file_name())
        .map(|n| n.to_os_string());
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if !is_sweepable_catchpoint_file_name(name) {
            continue;
        }
        // Plain files and symlinks only; never a directory.
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !(file_type.is_file() || file_type.is_symlink()) {
            continue;
        }
        let path = entry.path();
        if !name.ends_with(".tmp") && !complete_file_is_orphan(&path, name, &keep_name, policy) {
            continue;
        }
        if remove_catchpoint_entry(&path, dir, context) {
            removed += 1;
            tracing::info!(path = %path.display(), context, "removed an orphaned catchpoint file");
        }
    }
    if removed > 0 {
        tracing::info!(removed, context, "swept orphaned catchpoint files");
    }
}

/// Whether the complete `catchpoint-*.tar.gz` at `path` is provably an orphan
/// under `policy`.
fn complete_file_is_orphan(
    path: &std::path::Path,
    name: &str,
    keep_name: &Option<std::ffi::OsString>,
    policy: &SweepPolicy,
) -> bool {
    if keep_name.as_deref().is_some_and(|k| k == name) {
        return false;
    }
    let round = round_of_catchpoint_file_name(name);
    if round.is_some() && round == policy.requested_round {
        return false;
    }
    let old = std::fs::symlink_metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|m| m.elapsed().ok())
        .is_some_and(|age| age >= policy.min_age);
    // Another catchup completed since: only meaningful when a catchpoint is
    // requested now, which the run reuses or replaces.
    let superseded = policy.requested_round.is_some()
        && policy
            .completed_round
            .is_some_and(|done| round != Some(done));
    old || superseded
}

fn phase_ordinal(state: &SyncState) -> u8 {
    match state {
        SyncState::Idle => 0,
        SyncState::DownloadingLedger => 1,
        SyncState::ImportingLedger => 2,
        SyncState::VerifyingLedger => 3,
        SyncState::DownloadingLookback => 4,
        SyncState::ReplayingBlocks => 5,
        SyncState::Complete => 6,
        SyncState::Failed(_) => 0, // Failed should restart from beginning
    }
}

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

/// Extract the protocol version from the most recent onlineroundparamstail entry.
fn extract_protocol_from_db(conn: &Connection) -> String {
    conn.query_row(
        "SELECT data FROM onlineroundparamstail ORDER BY rnd DESC LIMIT 1",
        [],
        |row| {
            let data: Vec<u8> = row.get(0)?;
            Ok(data)
        },
    )
    .ok()
    .and_then(|data| {
        let val = rmpv::decode::read_value(&mut &data[..]).ok()?;
        if let rmpv::Value::Map(map) = val {
            for (k, v) in &map {
                if let rmpv::Value::String(s) = k {
                    if s.as_str() == Some("proto") {
                        if let rmpv::Value::String(proto) = v {
                            return proto.as_str().map(|s| s.to_string());
                        }
                    }
                }
            }
        }
        None
    })
    .unwrap_or_default()
}

/// Derive txn_counter from the maximum creatable ID in assetcreators.
fn derive_txn_counter(conn: &Connection) -> u64 {
    conn.query_row(
        "SELECT COALESCE(MAX(asset), 0) FROM assetcreators",
        [],
        |row| row.get::<_, i64>(0),
    )
    .map(|v| v as u64)
    .unwrap_or(0)
}

/// Build a serialized TxTailRound entry from a block for txtail storage.
///
/// Delegates to `algo_codec::build_txtail_from_block` (which mirrors
/// go-algorand's `TxTailRoundFromBlock`: populates `txn_ids`, `last_valid`,
/// `leases`, and the inlined `hdr`) and then byte-canonical-encodes via
/// `canonical_encode_txtail_round`. The resulting bytes are
/// byte-identical to what Go writes into `txtail.data` for the same
/// block.
///
/// PLAN-36 G8 (TASK-124): the pre-PR version of this function (a) used
/// `rmp_serde::to_vec_named` (serde-default named encoding, no
/// lex-sorted keys, no Go-omitempty) and (b) constructed the
/// `TxTailRound` locally with `txn_ids: Vec::new()`, leaving the `i`
/// field empty for any lookback block with transactions. Both bugs
/// produced bytes divergent from Go's `TxTailRoundFromBlock` output;
/// delegating to the canonical builder + encoder eliminates the
/// divergence in one shot.
fn build_txtail_entry(block: &Block) -> Result<Vec<u8>, AlgoError> {
    let txtail = algo_codec::build_txtail_from_block(block);
    Ok(algo_codec::canonical_encode_txtail_round(&txtail))
}

// ---------------------------------------------------------------------------
// Ledger invariant validation
// ---------------------------------------------------------------------------

/// Severity level for ledger invariant warnings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WarningSeverity {
    /// Informational — expected or benign observation.
    Info,
    /// Warning — potential issue that may indicate a problem.
    Warning,
    /// Error — definite inconsistency that should be investigated.
    Error,
}

impl std::fmt::Display for WarningSeverity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WarningSeverity::Info => write!(f, "info"),
            WarningSeverity::Warning => write!(f, "warning"),
            WarningSeverity::Error => write!(f, "error"),
        }
    }
}

/// A ledger invariant warning found during post-sync validation.
#[derive(Debug, Clone)]
pub struct InvariantWarning {
    /// Short name of the invariant that was checked.
    pub name: String,
    /// Human-readable description of the finding.
    pub detail: String,
    /// How serious the finding is.
    pub severity: WarningSeverity,
}

/// Sum `accountbase` money per status `(online, offline,
/// notparticipating)` as go's `AccountTotals.AddAccount` counts it
/// (`ledger/ledgercore/totals.go`): each account's `Money` at
/// `rewards_level`, i.e. its micro-algos plus the pending rewards
/// `(rewards_level - RewardsBase) * (micro-algos / RewardUnit)` for every
/// status but NotParticipating (`basics.WithUpdatedRewards`, issue #2759).
///
/// Decoding 22.5M account blobs serially took ~96 s on the mainnet soak, so
/// a file-backed database is scanned by up to 4 threads, each over a disjoint
/// `rowid` range through its own read-only connection. The three sums are
/// plain integer additions, so the result does not depend on the split.
fn sum_account_balances_by_status(
    conn: &Connection,
    rewards_level: u64,
) -> rusqlite::Result<(i64, i64, i64)> {
    use rusqlite::OpenFlags;

    /// go `config.ConsensusParams.RewardUnit`, 1e6 in every protocol.
    const REWARD_UNIT: u64 = 1_000_000;

    fn sum_range(
        conn: &Connection,
        lo: i64,
        hi: i64,
        inclusive_hi: bool,
        rewards_level: u64,
    ) -> rusqlite::Result<(i64, i64, i64)> {
        let cmp = if inclusive_hi { "<=" } else { "<" };
        let mut stmt = conn.prepare(&format!(
            "SELECT data FROM accountbase WHERE data IS NOT NULL AND rowid >= ?1 AND rowid {cmp} ?2"
        ))?;
        let mut rows = stmt.query(rusqlite::params![lo, hi])?;
        let (mut online_sum, mut offline_sum, mut nopart_sum) = (0i64, 0i64, 0i64);
        while let Some(row) = rows.next()? {
            let rusqlite::types::ValueRef::Blob(data) = row.get_ref(0)? else {
                continue;
            };
            // Decode minimal fields from the msgpack blob:
            // "a" = status (u8), "b" = micro_algos (u64), "c" = rewards base
            if let Ok(rmpv::Value::Map(map)) = rmpv::decode::read_value(&mut &data[..]) {
                let mut status: u8 = 0;
                let mut micro_algos: u64 = 0;
                let mut rewards_base: u64 = 0;
                for (k, v) in &map {
                    match k.as_str().unwrap_or("") {
                        "a" => status = v.as_u64().unwrap_or(0) as u8,
                        "b" => micro_algos = v.as_u64().unwrap_or(0),
                        "c" => rewards_base = v.as_u64().unwrap_or(0),
                        _ => {}
                    }
                }
                // go `AccountData.Money` -> `WithUpdatedRewards`
                if status != 2 {
                    let pending = (micro_algos / REWARD_UNIT)
                        .saturating_mul(rewards_level.saturating_sub(rewards_base));
                    micro_algos = micro_algos.saturating_add(pending);
                }
                match status {
                    0 => offline_sum = offline_sum.saturating_add(micro_algos as i64),
                    1 => online_sum = online_sum.saturating_add(micro_algos as i64),
                    2 => nopart_sum = nopart_sum.saturating_add(micro_algos as i64),
                    _ => {}
                }
            }
        }
        Ok((online_sum, offline_sum, nopart_sum))
    }

    let path = if conn.is_autocommit() {
        conn.path().filter(|p| !p.is_empty()).map(str::to_owned)
    } else {
        None
    };
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 4) as i128;
    let bounds = conn.query_row("SELECT MIN(rowid), MAX(rowid) FROM accountbase", [], |r| {
        Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, Option<i64>>(1)?))
    })?;
    let (Some(path), (Some(min), Some(max)), true) = (path, bounds, workers > 1) else {
        return sum_range(conn, i64::MIN, i64::MAX, true, rewards_level);
    };

    let span = max as i128 - min as i128 + 1;
    let results: Vec<rusqlite::Result<(i64, i64, i64)>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|w| {
                let start = if w == 0 {
                    i64::MIN
                } else {
                    (min as i128 + span * w / workers) as i64
                };
                let (end, inclusive) = if w == workers - 1 {
                    (i64::MAX, true)
                } else {
                    ((min as i128 + span * (w + 1) / workers) as i64, false)
                };
                let path = &path;
                scope.spawn(move || {
                    let c = Connection::open_with_flags(
                        path,
                        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                    )?;
                    sum_range(&c, start, end, inclusive, rewards_level)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or(Err(rusqlite::Error::InvalidQuery)))
            .collect()
    });
    let (mut on, mut off, mut np) = (0i64, 0i64, 0i64);
    for r in results {
        let (a, b, c) = r?;
        on = on.saturating_add(a);
        off = off.saturating_add(b);
        np = np.saturating_add(c);
    }
    Ok((on, off, np))
}

/// Validate ledger invariants on the given database connection.
///
/// This is intended to be called after sync completes (after block replay)
/// to verify that the database is internally consistent. Returns a list of
/// warnings (not errors) — the caller decides whether to treat them as fatal.
///
/// Checks performed:
/// 1. **acctrounds consistency** — the `acctbase` round exists and is non-negative.
/// 2. **accounttotals** — stored totals match actual sums from `accountbase` data.
/// 3. **normalizedonlinebalance** — online accounts have a positive NOB value.
/// 4. **catchpointstate** — metadata entries are present and consistent.
pub fn validate_invariants(conn: &Connection) -> Vec<InvariantWarning> {
    let mut warnings = Vec::new();

    // ------------------------------------------------------------------
    // 1. acctrounds consistency
    // ------------------------------------------------------------------
    match conn.query_row(
        "SELECT rnd FROM acctrounds WHERE id = 'acctbase'",
        [],
        |row| row.get::<_, i64>(0),
    ) {
        Ok(rnd) => {
            if rnd < 0 {
                warnings.push(InvariantWarning {
                    name: "acctrounds_negative".to_string(),
                    detail: format!("acctrounds 'acctbase' round is negative: {rnd}"),
                    severity: WarningSeverity::Error,
                });
            }
        }
        Err(_) => {
            warnings.push(InvariantWarning {
                name: "acctrounds_missing".to_string(),
                detail: "acctrounds 'acctbase' entry is missing".to_string(),
                severity: WarningSeverity::Error,
            });
        }
    }

    // ------------------------------------------------------------------
    // 2. accounttotals vs actual sums
    // ------------------------------------------------------------------
    let stored_totals = conn.query_row(
        "SELECT online, offline, notparticipating, rewardslevel FROM accounttotals WHERE id = ''",
        [],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Option<i64>>(3)?.unwrap_or(0),
            ))
        },
    );

    match stored_totals {
        Ok((stored_online, stored_offline, stored_nopart, rewards_level)) => {
            // Sum the accounts' money (pending rewards included, as go's
            // totals are) grouped by status.
            // Status: 0 = Offline, 1 = Online, 2 = NotParticipating
            let actual_sums = sum_account_balances_by_status(conn, rewards_level as u64);

            match actual_sums {
                Ok((actual_online, actual_offline, actual_nopart)) => {
                    if stored_online != actual_online {
                        warnings.push(InvariantWarning {
                            name: "accounttotals_online".to_string(),
                            detail: format!(
                                "online totals mismatch: stored={stored_online}, actual={actual_online}"
                            ),
                            severity: WarningSeverity::Warning,
                        });
                    }
                    if stored_offline != actual_offline {
                        warnings.push(InvariantWarning {
                            name: "accounttotals_offline".to_string(),
                            detail: format!(
                                "offline totals mismatch: stored={stored_offline}, actual={actual_offline}"
                            ),
                            severity: WarningSeverity::Warning,
                        });
                    }
                    if stored_nopart != actual_nopart {
                        warnings.push(InvariantWarning {
                            name: "accounttotals_notparticipating".to_string(),
                            detail: format!(
                                "notparticipating totals mismatch: stored={stored_nopart}, actual={actual_nopart}"
                            ),
                            severity: WarningSeverity::Warning,
                        });
                    }
                }
                Err(e) => {
                    warnings.push(InvariantWarning {
                        name: "accounttotals_scan".to_string(),
                        detail: format!("failed to scan accountbase for totals: {e}"),
                        severity: WarningSeverity::Warning,
                    });
                }
            }
        }
        Err(_) => {
            warnings.push(InvariantWarning {
                name: "accounttotals_missing".to_string(),
                detail: "accounttotals row (id='') is missing".to_string(),
                severity: WarningSeverity::Error,
            });
        }
    }

    // ------------------------------------------------------------------
    // 3. normalizedonlinebalance consistency
    // ------------------------------------------------------------------
    // Check that online accounts (status=1 in the blob) have a positive NOB,
    // and offline accounts do not.
    let nob_check = conn.query_row(
        "SELECT COUNT(*) FROM accountbase \
         WHERE normalizedonlinebalance > 0 AND data IS NOT NULL",
        [],
        |row| row.get::<_, i64>(0),
    );
    match nob_check {
        Ok(count) => {
            if count < 0 {
                warnings.push(InvariantWarning {
                    name: "normalizedonlinebalance_negative_count".to_string(),
                    detail: "negative count from NOB query (should not happen)".to_string(),
                    severity: WarningSeverity::Error,
                });
            }
            // Informational: report how many accounts have a positive NOB.
            tracing::debug!(nob_positive_count = count, "online balance index entries");
        }
        Err(e) => {
            warnings.push(InvariantWarning {
                name: "normalizedonlinebalance_query".to_string(),
                detail: format!("failed to query normalizedonlinebalance: {e}"),
                severity: WarningSeverity::Warning,
            });
        }
    }

    // ------------------------------------------------------------------
    // 4. catchpointstate metadata
    // ------------------------------------------------------------------
    let cpstate_exists: bool = conn
        .query_row(
            "SELECT COUNT(*) > 0 FROM sqlite_master \
             WHERE type='table' AND name='catchpointstate'",
            [],
            |row| row.get(0),
        )
        .unwrap_or(false);

    if cpstate_exists {
        // Check that at least one entry exists (catchpoint round, writable DB flag, etc.)
        let entry_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM catchpointstate", [], |row| row.get(0))
            .unwrap_or(0);

        if entry_count == 0 {
            warnings.push(InvariantWarning {
                name: "catchpointstate_empty".to_string(),
                detail: "catchpointstate table exists but has no entries".to_string(),
                severity: WarningSeverity::Info,
            });
        }
    }

    warnings
}

// ---------------------------------------------------------------------------
// NoopBackend — a no-op backend for testing / stub usage
// ---------------------------------------------------------------------------

/// A no-op backend used as the default when no real network backend is
/// provided. When this backend is active, the orchestrator runs in stub
/// mode and skips all phases, returning a zero-valued `SyncResult`.
///
/// Use [`SyncOrchestrator::with_backend`] to supply a real backend.
pub struct NoopBackend;

impl SyncBackend for NoopBackend {
    fn is_noop(&self) -> bool {
        true
    }

    fn download_catchpoint(
        &self,
        _genesis_id: &str,
        _round: u64,
        _dest_path: &std::path::Path,
    ) -> Result<(), AlgoError> {
        Err(AlgoError::Ledger {
            message: "NoopBackend: download_catchpoint not implemented — \
                      use SyncOrchestrator::with_backend() to supply a real backend"
                .to_string(),
        })
    }

    fn fetch_block_raw(&self, _round: u64) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError> {
        Err(AlgoError::Ledger {
            message: "NoopBackend: fetch_block_raw not implemented".to_string(),
        })
    }

    fn fetch_block(&self, _round: u64) -> Result<Block, AlgoError> {
        Err(AlgoError::Ledger {
            message: "NoopBackend: fetch_block not implemented".to_string(),
        })
    }

    fn get_current_round(&self) -> Result<u64, AlgoError> {
        Err(AlgoError::Ledger {
            message: "NoopBackend: get_current_round not implemented".to_string(),
        })
    }

    fn discover_catchpoint(&self) -> Result<Option<String>, AlgoError> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LedgerStore;

    /// Issue #1707: the catchpoint lookback path decodes `blkdata` as stored
    /// (`decode_block`) before building the entry; the decoded `hgi`/`hgh`
    /// flags must drive the restore, giving the full txid.
    #[test]
    fn lookback_blkdata_roundtrip_records_full_txid() {
        for (proto, hgh) in [
            (algo_types::consensus::CONSENSUS_V41, false),
            (algo_types::consensus::CONSENSUS_V15, true),
            (algo_types::consensus::CONSENSUS_V15, false),
        ] {
            let mut stx = algo_types::SignedTransaction::default();
            stx.txn.txn_type = "pay".into();
            stx.txn.sender = algo_types::Address([1u8; 32]);
            stx.txn.fee = 1000;
            stx.txn.last_valid = algo_types::Round(9);
            stx.has_genesis_id = true;
            stx.has_genesis_hash = hgh;
            let block = Block {
                round: algo_types::Round(3),
                genesis_id: "gid".into(),
                genesis_hash: [5u8; 32],
                current_protocol: proto.into(),
                payset: vec![stx.clone()],
                ..Block::default()
            };
            let blkdata = algo_codec::canonical_encode_block(&block);
            let decoded = algo_codec::decode_block(&blkdata).unwrap();
            let mut full = stx.txn.clone();
            full.genesis_id = "gid".into();
            if hgh || proto == algo_types::consensus::CONSENSUS_V41 {
                full.genesis_hash = [5u8; 32];
            }
            let tail: algo_types::TxTailRound =
                rmp_serde::from_slice(&build_txtail_entry(&decoded).unwrap()).unwrap();
            assert_eq!(
                tail.txn_ids[0].as_ref(),
                algo_codec::compute_txn_id(&full).0.as_slice(),
                "{proto} hgh={hgh}"
            );
        }
    }

    /// Issue #1707: the sync (catchpoint lookback) txtail entry must carry
    /// the txid of the FULL (genesis-restored) transaction, like go's
    /// `TxTailRoundFromBlock`, not the stripped stored form.
    #[test]
    fn build_txtail_entry_records_restored_txid() {
        let mut stx = algo_types::SignedTransaction::default();
        stx.txn.txn_type = "pay".into();
        stx.txn.fee = 1000;
        stx.txn.last_valid = algo_types::Round(9);
        stx.has_genesis_id = true;
        let block = Block {
            round: algo_types::Round(3),
            genesis_id: "gid".into(),
            genesis_hash: [5u8; 32],
            current_protocol: algo_types::consensus::CONSENSUS_V41.into(),
            payset: vec![stx.clone()],
            ..Block::default()
        };
        let mut full = stx.txn.clone();
        full.genesis_id = "gid".into();
        full.genesis_hash = [5u8; 32];
        let bytes = build_txtail_entry(&block).unwrap();
        let tail: algo_types::TxTailRound = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(tail.txn_ids.len(), 1);
        assert_eq!(
            tail.txn_ids[0].as_ref(),
            algo_codec::compute_txn_id(&full).0.as_slice()
        );
        assert_ne!(
            tail.txn_ids[0].as_ref(),
            algo_codec::compute_txn_id(&stx.txn).0.as_slice()
        );
    }

    /// Build a minimal [`SyncConfig`] pointed at a fresh temp-dir ledger
    /// prefix, for exercising [`SyncOrchestrator::open_db`] directly.
    fn test_config(db_path: PathBuf, accounts_rebuild_synchronous_mode: i64) -> SyncConfig {
        SyncConfig {
            catchpoint_label: None,
            algod_url: String::new(),
            algod_token: String::new(),
            genesis_id: "test".to_string(),
            genesis_hash: [0u8; 32],
            db_path,
            concurrency: 1,
            follow_after_sync: false,
            compare_mode: false,
            trie_path: None,
            avm_execute: false,
            fail_fast: false,
            end_round: None,
            accounts_rebuild_synchronous_mode,
            catchup_block_download_retry_attempts:
                crate::catchpoint::DEFAULT_CATCHUP_BLOCK_DOWNLOAD_RETRY_ATTEMPTS,
            handoff_min_lag_rounds: DEFAULT_HANDOFF_MIN_LAG_ROUNDS,
            devmode_chain: false,
        }
    }

    #[tokio::test]
    async fn follow_mode_refuses_a_ledger_without_blocks_to_follow_from() {
        let dir = tempfile::tempdir().unwrap();
        let follow = |path: PathBuf| async move {
            SyncOrchestrator::new(test_config(path, 1))
                .run_follow_mode()
                .await
                .unwrap_err()
                .to_string()
        };

        let err = follow(dir.path().join("fresh")).await;
        assert!(
            err.contains("follow mode: no committed round in ledger"),
            "{err}"
        );

        // the shape a catchpoint import leaves: a tracker round whose block
        // row is only the header
        let path = dir.path().join("imported");
        drop(crate::SqliteLedger::open(&path).unwrap());
        let conn = SyncOrchestrator::new(test_config(path.clone(), 1))
            .open_db()
            .unwrap();
        let header = algo_types::BlockHeader {
            round: algo_types::Round(1000),
            current_protocol: "vSynth".to_string(),
            ..Default::default()
        };
        conn.execute(
            "INSERT INTO blockdb.blocks (rnd, proto, hdrdata, blkdata) VALUES (1000, 'vSynth', ?1, x'')",
            [rmp_serde::to_vec_named(&header).unwrap()],
        )
        .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO acctrounds (id, rnd) VALUES ('acctbase', 1000)",
            [],
        )
        .unwrap();
        drop(conn);
        let err = follow(path).await;
        assert!(
            err.contains(
                "follow mode requires blocks on disk; the ledger is catchpoint-only at round 1000"
            ),
            "{err}"
        );

        // a tracker round past the last stored block
        let path = dir.path().join("behind");
        drop(crate::SqliteLedger::open(&path).unwrap());
        let conn = SyncOrchestrator::new(test_config(path.clone(), 1))
            .open_db()
            .unwrap();
        let header = algo_types::BlockHeader {
            round: algo_types::Round(5),
            current_protocol: "vSynth".to_string(),
            ..Default::default()
        };
        conn.execute(
            "INSERT INTO blockdb.blocks (rnd, proto, hdrdata, blkdata) VALUES (5, 'vSynth', ?1, x'80')",
            [rmp_serde::to_vec_named(&header).unwrap()],
        )
        .unwrap();
        // the tracker's own round has a header and no block
        conn.execute(
            "INSERT INTO blockdb.blocks (rnd, proto, hdrdata, blkdata) VALUES (7, 'vSynth', ?1, x'')",
            [rmp_serde::to_vec_named(&algo_types::BlockHeader {
                round: algo_types::Round(7),
                ..header.clone()
            })
            .unwrap()],
        )
        .unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO acctrounds (id, rnd) VALUES ('acctbase', 7)",
            [],
        )
        .unwrap();
        drop(conn);
        let err = follow(path).await;
        assert!(
            err.contains("tracker at round 7 but blockdb.blocks max is 5"),
            "{err}"
        );
    }

    fn query_synchronous(conn: &Connection) -> i64 {
        conn.query_row("PRAGMA synchronous", [], |row| row.get(0))
            .unwrap()
    }

    /// Regression for issue #749: `open_db`'s `synchronous` pragma
    /// previously hardcoded `NORMAL` unconditionally; it must now honor
    /// `SyncConfig::accounts_rebuild_synchronous_mode`.
    #[test]
    fn open_db_applies_configured_accounts_rebuild_synchronous_mode() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-open-db-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("ledger");

        // Default go-matching value (NORMAL = 1) — preserves the
        // previously-hardcoded behavior when config is unset/default.
        let orchestrator = SyncOrchestrator::new(test_config(db_path.clone(), 1));
        let conn = orchestrator.open_db().unwrap();
        assert_eq!(query_synchronous(&conn), 1);
        drop(conn);

        // Explicit override (EXTRA = 3) applies to the same connection path.
        let orchestrator = SyncOrchestrator::new(test_config(db_path, 3));
        let conn = orchestrator.open_db().unwrap();
        assert_eq!(query_synchronous(&conn), 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A [`SyncBackend`] fake that serves canned lookback blocks from an
    /// in-memory map, so `run_download_lookback` can be driven without a
    /// network. `blkdata` is deliberately not a valid canonical block
    /// encoding — `run_download_lookback` already treats
    /// `algo_codec::decode_block` failure as non-fatal (txtail/lease
    /// reconstruction is skipped for that block, matching how a
    /// non-decodable block is handled today), so an empty payload is
    /// enough to exercise the block-storage/counter-increment path.
    struct FakeLookbackBackend;

    impl SyncBackend for FakeLookbackBackend {
        fn download_catchpoint(
            &self,
            _genesis_id: &str,
            _round: u64,
            _dest_path: &std::path::Path,
        ) -> Result<(), AlgoError> {
            unimplemented!("not exercised by the lookback-only test")
        }

        fn fetch_block_raw(&self, round: u64) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError> {
            Ok((
                "test-proto".to_string(),
                Vec::new(),
                format!("blk{round}").into_bytes(),
            ))
        }

        fn fetch_block(&self, _round: u64) -> Result<Block, AlgoError> {
            unimplemented!("not exercised by the lookback-only test")
        }

        fn get_current_round(&self) -> Result<u64, AlgoError> {
            unimplemented!("not exercised by the lookback-only test")
        }

        fn discover_catchpoint(&self) -> Result<Option<String>, AlgoError> {
            Ok(None)
        }
    }

    /// TDD for issue #941: `run_download_lookback` must populate
    /// `SyncProgress`'s `catchpoint_total_blocks`/`catchpoint_acquired_blocks`
    /// — mirroring go's `processStageBlocksDownload` setting
    /// `stats.TotalBlocks = lookback` up front and incrementing
    /// `stats.AcquiredBlocks` via `updateBlockRetrievalStatistics` for each
    /// block successfully fetched and stored.
    #[test]
    fn download_lookback_reports_total_and_acquired_block_counters() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-lookback-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("ledger");

        let mut orchestrator =
            SyncOrchestrator::with_backend(test_config(db_path, 1), FakeLookbackBackend);

        // Fast-forward past the phases that would normally set these up —
        // this test targets `run_download_lookback` in isolation, not the
        // full pipeline (private-field access is available since `tests`
        // is a submodule of `sync::mod`).
        let catchpoint_round = 5u64;
        orchestrator.state = SyncState::VerifyingLedger;
        orchestrator.catchpoint_round = Some(catchpoint_round);

        // Snapshot every progress notification so we can assert the total
        // is announced before acquisition begins, and acquired count rises
        // monotonically to the final total.
        let snapshots: std::sync::Arc<std::sync::Mutex<Vec<(u64, u64)>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let snapshots_cb = snapshots.clone();
        orchestrator.set_progress_callback(Box::new(move |p| {
            snapshots_cb
                .lock()
                .unwrap()
                .push((p.catchpoint_total_blocks, p.catchpoint_acquired_blocks));
        }));

        orchestrator.run_download_lookback().unwrap();

        // MAX_TXN_LIFE (1000) saturates at 0 for catchpoint_round=5, so the
        // lookback window is [0, 5] inclusive — 6 blocks.
        assert_eq!(orchestrator.progress().catchpoint_total_blocks, 6);
        assert_eq!(orchestrator.progress().catchpoint_acquired_blocks, 6);

        let snaps = snapshots.lock().unwrap();
        assert!(snaps.len() >= 6, "expected a snapshot per block: {snaps:?}");
        // The very first notification comes from `transition()` entering
        // `DownloadingLookback`, before the phase has computed the lookback
        // window size — so `total` starts at 0 (still the `SyncProgress`
        // default) and is set once, to 6, before the acquisition loop's
        // notifications begin. From that point on it must stay fixed.
        let after_total_set: Vec<(u64, u64)> = snaps
            .iter()
            .copied()
            .skip_while(|(total, _)| *total == 0)
            .collect();
        assert!(
            !after_total_set.is_empty(),
            "total_blocks was never set: {snaps:?}"
        );
        assert!(
            after_total_set.iter().all(|(total, _)| *total == 6),
            "total_blocks changed mid-phase: {snaps:?}"
        );
        // Acquired count never decreases and reaches the total.
        for pair in after_total_set.windows(2) {
            assert!(pair[1].1 >= pair[0].1, "acquired regressed: {snaps:?}");
        }
        assert_eq!(after_total_set.last().unwrap().1, 6);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A [`SyncBackend`] fake whose `fetch_block_raw` always fails, so
    /// `run_download_lookback` can be driven against a permanently
    /// unreachable peer source without a network. `fetch_attempts` is an
    /// `Arc` so the test can keep observing the counter after the backend
    /// is moved into the (trait-object-erasing) `SyncOrchestrator`.
    ///
    /// Only fetches of `counted_round` are counted: that is the catchpoint
    /// round, which only the sequential bounded-retry loop ever requests
    /// (the concurrent prefetch covers rounds strictly below it, and how
    /// many of those it fetches before its first failure disables it is
    /// timing-dependent, so they must not enter the assertion).
    struct AlwaysFailingLookbackBackend {
        counted_round: u64,
        fetch_attempts: std::sync::Arc<std::sync::atomic::AtomicU64>,
    }

    impl SyncBackend for AlwaysFailingLookbackBackend {
        fn download_catchpoint(
            &self,
            _genesis_id: &str,
            _round: u64,
            _dest_path: &std::path::Path,
        ) -> Result<(), AlgoError> {
            unimplemented!("not exercised by the lookback-only test")
        }

        fn fetch_block_raw(&self, round: u64) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError> {
            if round == self.counted_round {
                self.fetch_attempts
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            Err(AlgoError::Network {
                message: format!("simulated unreachable peer for round {round}"),
            })
        }

        fn fetch_block(&self, _round: u64) -> Result<Block, AlgoError> {
            unimplemented!("not exercised by the lookback-only test")
        }

        fn get_current_round(&self) -> Result<u64, AlgoError> {
            unimplemented!("not exercised by the lookback-only test")
        }

        fn discover_catchpoint(&self) -> Result<Option<String>, AlgoError> {
            Ok(None)
        }
    }

    /// TDD regression for issue #1287 (acceptance criterion #1): a catchup
    /// lookback-block download that exhausts its configured
    /// `catchup_block_download_retry_attempts` must abort with an error
    /// rather than retrying unboundedly — driven through the real
    /// `SyncOrchestrator::run_download_lookback` entry point (not just the
    /// underlying `download_lookback_blocks_with_lookback` helper, which
    /// has its own dedicated unit tests in `catchpoint::verify`), against a
    /// fake, permanently-failing peer source.
    #[test]
    fn run_download_lookback_aborts_after_exhausting_configured_retry_attempts() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-lookback-retry-abort-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("ledger");

        let mut config = test_config(db_path, 1);
        const MAX_RETRIES: u64 = 3;
        config.catchup_block_download_retry_attempts = MAX_RETRIES;

        let fetch_attempts = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let backend = AlwaysFailingLookbackBackend {
            counted_round: 5,
            fetch_attempts: fetch_attempts.clone(),
        };
        let mut orchestrator = SyncOrchestrator::with_backend(config, backend);
        orchestrator.lookback_retry_backoff = |_| 0;
        orchestrator.state = SyncState::VerifyingLedger;
        orchestrator.catchpoint_round = Some(5u64);

        let result = orchestrator.run_download_lookback();

        assert!(
            result.is_err(),
            "an always-failing block source must abort, not hang or succeed"
        );
        // `run_download_lookback` makes one extra speculative
        // `fetch_block_raw(round)` call up front (to probe whether a
        // pending state proof needs a deeper lookback window than
        // `MAX_TXN_LIFE`, see the `sp_lookback` computation above this
        // function's retry loop) before the bounded-retry loop itself
        // starts, so the total is `1 + (MAX_RETRIES + 1)`: that speculative
        // probe, plus `MAX_RETRIES + 1` real attempts against the first
        // (highest) round before aborting — the retry loop never advances
        // past the first failing round, proving it is bounded rather than
        // unbounded.
        assert_eq!(
            fetch_attempts.load(std::sync::atomic::Ordering::SeqCst),
            MAX_RETRIES + 2,
            "expected exactly 1 speculative probe + (max_retries + 1) fetch attempts before \
             aborting"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A [`SyncBackend`] fake shaped like the production `AlgodSyncBackend`:
    /// each `fetch_block_raw` is a request driven on a tokio runtime
    /// (`Handle::block_on`, from the sync thread and the prefetch workers),
    /// which waits on the runtime's timer and then fails, so the lookback
    /// retry loop keeps retrying (issue #2121).
    struct RuntimeTimerFailingBackend {
        rt: tokio::runtime::Handle,
        delay: std::time::Duration,
    }

    impl SyncBackend for RuntimeTimerFailingBackend {
        fn download_catchpoint(
            &self,
            _genesis_id: &str,
            _round: u64,
            _dest_path: &std::path::Path,
        ) -> Result<(), AlgoError> {
            unimplemented!("not exercised by the lookback-only test")
        }

        fn fetch_block_raw(&self, round: u64) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError> {
            self.rt.block_on(async {
                tokio::time::sleep(self.delay).await;
                Err(AlgoError::Network {
                    message: format!("simulated unreachable peer for round {round}"),
                })
            })
        }

        fn fetch_block(&self, _round: u64) -> Result<Block, AlgoError> {
            unimplemented!("not exercised by the lookback-only test")
        }

        fn get_current_round(&self) -> Result<u64, AlgoError> {
            unimplemented!("not exercised by the lookback-only test")
        }

        fn discover_catchpoint(&self) -> Result<Option<String>, AlgoError> {
            Ok(None)
        }
    }

    /// A lookback source that is shut down while it serves the state-proof
    /// probe: the fetch cancels the token (the node's SIGTERM) and fails.
    struct CancelledDuringProbeBackend {
        cancel: CancellationToken,
        fetches: std::sync::Arc<std::sync::atomic::AtomicU64>,
    }

    impl SyncBackend for CancelledDuringProbeBackend {
        fn download_catchpoint(
            &self,
            _genesis_id: &str,
            _round: u64,
            _dest_path: &std::path::Path,
        ) -> Result<(), AlgoError> {
            unimplemented!("not exercised by the lookback-only test")
        }

        fn fetch_block_raw(&self, _round: u64) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError> {
            self.fetches
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.cancel.cancel();
            Err(cancelled_error())
        }

        fn fetch_block(&self, _round: u64) -> Result<Block, AlgoError> {
            unimplemented!("not exercised by the lookback-only test")
        }

        fn get_current_round(&self) -> Result<u64, AlgoError> {
            unimplemented!("not exercised by the lookback-only test")
        }

        fn discover_catchpoint(&self) -> Result<Option<String>, AlgoError> {
            Ok(None)
        }
    }

    /// Issue #2121: a cancellation that ends the state-proof lookback probe
    /// (whose error is otherwise swallowed) is returned at once: no lookback
    /// download starts and no further block is requested.
    #[test]
    fn lookback_probe_cancellation_is_returned_before_the_download_starts() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-lookback-probe-cancel-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cancel = CancellationToken::new();
        let fetches = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let backend = CancelledDuringProbeBackend {
            cancel: cancel.clone(),
            fetches: fetches.clone(),
        };
        let mut orchestrator =
            SyncOrchestrator::with_backend(test_config(dir.join("ledger"), 1), backend);
        orchestrator.state = SyncState::VerifyingLedger;
        orchestrator.catchpoint_round = Some(5_000);
        orchestrator.set_cancel(cancel);

        let err = orchestrator
            .run_download_lookback()
            .expect_err("a cancelled probe must stop the phase");
        assert!(err.to_string().contains("cancelled"), "{err}");
        assert_eq!(
            fetches.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "only the probe ran"
        );
        assert_eq!(orchestrator.progress().catchpoint_total_blocks, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A lookback source that is stopped while serving its first fetch:
    /// fires `abort` (when given) and then `cancel`, the order
    /// `LiveCatchupManager::abort_catchup` uses, and fails.
    struct StoppedDuringLookbackBackend {
        abort: Option<CancellationToken>,
        cancel: CancellationToken,
    }

    impl SyncBackend for StoppedDuringLookbackBackend {
        fn download_catchpoint(
            &self,
            _genesis_id: &str,
            _round: u64,
            _dest_path: &std::path::Path,
        ) -> Result<(), AlgoError> {
            unimplemented!("the run resumes past the download")
        }

        fn fetch_block_raw(&self, _round: u64) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError> {
            if let Some(abort) = &self.abort {
                abort.cancel();
            }
            self.cancel.cancel();
            Err(cancelled_error())
        }

        fn fetch_block(&self, _round: u64) -> Result<Block, AlgoError> {
            unimplemented!("not exercised: the run stops in the lookback phase")
        }

        fn get_current_round(&self) -> Result<u64, AlgoError> {
            unimplemented!("not exercised: the run stops in the lookback phase")
        }

        fn discover_catchpoint(&self) -> Result<Option<String>, AlgoError> {
            Ok(None)
        }
    }

    /// Resume a catchup for label L1 persisted at `DownloadingLookback`, and
    /// stop it during the lookback download, as an abort (`abort: true`) or a
    /// node shutdown. Returns the run's error, the marker left on disk,
    /// whether the staging table and the catchpoint file still exist.
    async fn stop_a_resumed_catchup(
        abort: bool,
        tag: u32,
    ) -> (String, Option<PersistedSyncState>, bool, bool) {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-stop-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("catchpoint-5000.tar");
        std::fs::write(&file, b"not a real catchpoint").unwrap();
        let cancel = CancellationToken::new();
        let abort_token = CancellationToken::new();
        let mut orchestrator = SyncOrchestrator::with_backend(
            test_config(dir.join("ledger"), 1),
            StoppedDuringLookbackBackend {
                abort: abort.then(|| abort_token.clone()),
                cancel: cancel.clone(),
            },
        );
        orchestrator.set_cancel(cancel);
        orchestrator.set_abort(abort_token);
        {
            let conn = orchestrator.open_db().unwrap();
            persist_sync_state(
                &conn,
                &SyncState::DownloadingLookback,
                Some("5000#L1"),
                Some(5_000),
                Some(&file.to_string_lossy()),
            )
            .unwrap();
            conn.execute_batch("CREATE TABLE catchpointbalances (address BLOB);")
                .unwrap();
        }

        let err = orchestrator
            .run()
            .await
            .expect_err("a stopped catchup must not succeed")
            .to_string();
        let conn = orchestrator.open_db().unwrap();
        let marker = restore_sync_state(&conn).unwrap();
        let staging: bool = conn
            .query_row(
                "SELECT COUNT(*) > 0 FROM sqlite_master WHERE name = 'catchpointbalances'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let file_exists = file.exists();
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
        (err, marker, staging, file_exists)
    }

    /// Issue #2121, go `Stop()`: a node shutdown mid-catchup keeps the
    /// resume marker (and the staging data and file it needs), so the next
    /// start resumes this catchpoint.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_during_a_catchup_keeps_its_resume_marker() {
        let (err, marker, staging, file_exists) = stop_a_resumed_catchup(false, line!()).await;
        assert!(err.contains("cancelled"), "{err}");
        let marker = marker.expect("a shutdown must keep the resume marker");
        assert_eq!(marker.state, SyncState::DownloadingLookback);
        assert_eq!(marker.catchpoint_label.as_deref(), Some("5000#L1"));
        assert!(staging, "a shutdown must keep the staging data");
        assert!(file_exists, "a shutdown must keep the catchpoint file");
    }

    /// Issue #2121: an abort that lands after the import's cutover was
    /// finalized (here: a run resumed at the lookback phase, so an earlier
    /// process cut over and verified) cannot be undone, as go's abort cannot
    /// undo its Switch stage. Discarding would strand the applied catchpoint
    /// unverified and without its lookback blocks, so it is kept, like a
    /// shutdown, for the next catchup to resume.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn aborting_after_the_cutover_keeps_the_resume_marker() {
        let (err, marker, staging, file_exists) = stop_a_resumed_catchup(true, line!()).await;
        assert!(err.contains("cancelled"), "{err}");
        let marker = marker.expect("an abort after the cutover must keep the resume marker");
        assert_eq!(marker.state, SyncState::DownloadingLookback);
        assert_eq!(marker.catchpoint_label.as_deref(), Some("5000#L1"));
        assert!(staging);
        assert!(file_exists);
    }

    /// A catchpoint source aborted mid-download: it has written part of the
    /// file to the downloader's `.tmp` path when the user aborts.
    struct AbortedDuringDownloadBackend {
        abort: CancellationToken,
        cancel: CancellationToken,
    }

    impl SyncBackend for AbortedDuringDownloadBackend {
        fn download_catchpoint(
            &self,
            _genesis_id: &str,
            _round: u64,
            dest_path: &std::path::Path,
        ) -> Result<(), AlgoError> {
            std::fs::write(dest_path.with_extension("tmp"), b"partial").unwrap();
            self.abort.cancel();
            self.cancel.cancel();
            Err(cancelled_error())
        }

        fn fetch_block_raw(&self, _round: u64) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError> {
            Err(AlgoError::Network {
                message: "not served".into(),
            })
        }

        fn fetch_block(&self, _round: u64) -> Result<Block, AlgoError> {
            unimplemented!("the run stops in the download phase")
        }

        fn get_current_round(&self) -> Result<u64, AlgoError> {
            unimplemented!("the run stops in the download phase")
        }

        fn discover_catchpoint(&self) -> Result<Option<String>, AlgoError> {
            Ok(None)
        }
    }

    /// A catchpoint source that records which rounds the run asked it to
    /// download and fails every download with a plain error.
    struct RecordingDownloadBackend {
        downloads: std::sync::Arc<std::sync::Mutex<Vec<u64>>>,
    }

    impl SyncBackend for RecordingDownloadBackend {
        fn download_catchpoint(
            &self,
            _genesis_id: &str,
            round: u64,
            _dest_path: &std::path::Path,
        ) -> Result<(), AlgoError> {
            self.downloads.lock().unwrap().push(round);
            Err(AlgoError::Network {
                message: "download stopped by the test".into(),
            })
        }

        fn fetch_block_raw(&self, _round: u64) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError> {
            Err(AlgoError::Network {
                message: "not served".into(),
            })
        }

        fn fetch_block(&self, _round: u64) -> Result<Block, AlgoError> {
            unimplemented!("the run stops in the download phase")
        }

        fn get_current_round(&self) -> Result<u64, AlgoError> {
            unimplemented!("the run stops in the download phase")
        }

        fn discover_catchpoint(&self) -> Result<Option<String>, AlgoError> {
            Ok(None)
        }
    }

    const STALE_LABEL_A: &str = "5000#AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const STALE_LABEL_B: &str = "6000#BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA";
    /// Same round as A, different hash.
    const STALE_LABEL_A2: &str = "5000#CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA";

    /// What a run found and left after a persisted marker for
    /// `STALE_LABEL_A` (with its downloaded file and a staging table) was
    /// run against `requested` (issue #2137).
    struct StaleMarkerRun {
        downloads: Vec<u64>,
        err: Option<String>,
        marker: Option<PersistedSyncState>,
        staging: bool,
        file_exists: bool,
        cut_over: bool,
    }

    /// The marker a [`StaleMarkerRun`] starts from.
    struct MarkerSetup<'a> {
        state: SyncState,
        label: Option<&'a str>,
        round: Option<u64>,
        /// Whether the marker names its catchpoint file.
        names_file: bool,
        requested: Option<&'a str>,
        /// Make every write to the marker table fail.
        sabotage_marker_writes: bool,
        /// Run with a db_path relative to the working directory, the marker
        /// naming its file by absolute path.
        relative_db_path: bool,
    }

    impl<'a> MarkerSetup<'a> {
        fn new(state: SyncState, requested: Option<&'a str>) -> Self {
            Self {
                state,
                label: Some(STALE_LABEL_A),
                round: Some(5_000),
                names_file: true,
                requested,
                sabotage_marker_writes: false,
                relative_db_path: false,
            }
        }
    }

    async fn run_over_marker(setup: MarkerSetup<'_>, tag: u32) -> StaleMarkerRun {
        let name = format!(
            "algo-ledger-sync-test-stale-marker-{}-{tag}",
            std::process::id()
        );
        let dir = if setup.relative_db_path {
            std::path::PathBuf::from(&name)
        } else {
            std::env::temp_dir().join(&name)
        };
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // The marker always names the file by absolute path.
        let abs_dir = dir.canonicalize().unwrap();
        let file = abs_dir.join("catchpoint-5000.tar.gz");
        std::fs::write(&file, b"not a real catchpoint").unwrap();
        let downloads = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut config = test_config(dir.join("ledger"), 1);
        config.catchpoint_label = setup.requested.map(str::to_string);
        let mut orchestrator = SyncOrchestrator::with_backend(
            config,
            RecordingDownloadBackend {
                downloads: downloads.clone(),
            },
        );
        {
            let conn = orchestrator.open_db().unwrap();
            persist_sync_state(
                &conn,
                &setup.state,
                setup.label,
                setup.round,
                setup.names_file.then(|| file.to_string_lossy()).as_deref(),
            )
            .unwrap();
            conn.execute_batch("CREATE TABLE catchpointbalances (address BLOB);")
                .unwrap();
            if setup.sabotage_marker_writes {
                conn.execute_batch(
                    "CREATE TRIGGER no_ins BEFORE INSERT ON catchpointstate
                       BEGIN SELECT RAISE(ABORT, 'marker write refused'); END;
                     CREATE TRIGGER no_upd BEFORE UPDATE ON catchpointstate
                       BEGIN SELECT RAISE(ABORT, 'marker write refused'); END;
                     CREATE TRIGGER no_del BEFORE DELETE ON catchpointstate
                       BEGIN SELECT RAISE(ABORT, 'marker write refused'); END;",
                )
                .unwrap();
            }
        }
        let err = orchestrator.run().await.err().map(|e| e.to_string());
        let conn = orchestrator.open_db().unwrap();
        let marker = restore_sync_state(&conn).unwrap();
        let staging: bool = conn
            .query_row(
                "SELECT COUNT(*) > 0 FROM sqlite_master WHERE name = 'catchpointbalances'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        drop(conn);
        let result = StaleMarkerRun {
            downloads: downloads.lock().unwrap().clone(),
            err,
            marker,
            staging,
            file_exists: file.exists(),
            cut_over: orchestrator.ledger_cut_over(),
        };
        let _ = std::fs::remove_dir_all(&dir);
        result
    }

    async fn run_over_marker_for_a(
        marker_state: SyncState,
        requested: Option<&str>,
        tag: u32,
    ) -> StaleMarkerRun {
        run_over_marker(MarkerSetup::new(marker_state, requested), tag).await
    }

    /// Assert the marker, staging table and file of `STALE_LABEL_A` survived
    /// a run untouched.
    fn assert_marker_a_untouched(r: &StaleMarkerRun, state: &SyncState) {
        let marker = r.marker.as_ref().expect("the marker must be kept");
        assert_eq!(&marker.state, state);
        assert_eq!(marker.catchpoint_label.as_deref(), Some(STALE_LABEL_A));
        assert_eq!(marker.catchpoint_round, Some(5_000));
        assert!(marker.catchpoint_file.is_some());
        assert!(r.staging, "the staging tables must be kept");
        assert!(r.file_exists, "the catchpoint file must be kept");
        assert!(r.downloads.is_empty(), "nothing is downloaded");
    }

    /// Issue #2137: a catchup requested for label B must not resume a stale
    /// marker for label A (go: a new catchup starts at `Inactive` with the
    /// requested label and resets the staging state). It downloads B's round
    /// from scratch, and A's marker, staging table and file are gone.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_request_for_another_label_does_not_resume_a_stale_marker() {
        let r =
            run_over_marker_for_a(SyncState::DownloadingLedger, Some(STALE_LABEL_B), line!()).await;
        assert!(r.err.as_deref().unwrap().contains("download stopped"));
        assert_eq!(r.downloads, vec![6_000], "B's round is downloaded, not A's");
        assert!(!r.staging, "the stale staging tables are dropped");
        assert!(!r.file_exists, "the stale catchpoint file is not reused");
        assert!(!r.cut_over);
        assert!(
            r.marker
                .as_ref()
                .is_none_or(|m| m.catchpoint_label.as_deref() != Some(STALE_LABEL_A)
                    && m.catchpoint_round != Some(5_000)),
            "no A label or round survives: {:?}",
            r.marker
        );
    }

    /// Issue #2137: the same round with a different hash is another catchpoint.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_request_for_the_same_round_with_another_hash_starts_fresh() {
        let r = run_over_marker_for_a(SyncState::DownloadingLedger, Some(STALE_LABEL_A2), line!())
            .await;
        assert_eq!(r.downloads, vec![5_000]);
        assert!(!r.file_exists, "A's file must not be reused for A2");
        assert!(!r.staging);
    }

    /// Issue #2137: a request for the SAME label still resumes: the
    /// downloaded file is reused (no download), the marker kept.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_request_for_the_same_label_still_resumes() {
        let r =
            run_over_marker_for_a(SyncState::DownloadingLedger, Some(STALE_LABEL_A), line!()).await;
        assert!(r.downloads.is_empty(), "the downloaded file is reused");
        assert!(
            r.marker
                .is_some_and(|m| m.catchpoint_label.as_deref() == Some(STALE_LABEL_A)),
            "the marker is kept"
        );
    }

    /// Issue #2137, go `MakeResumedCatchpointCatchupService`: a run with no
    /// explicit label (a resume, e.g. `catchpoint-sync` rerun after a crash)
    /// continues whatever the marker names.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_run_without_a_label_still_resumes_the_marker() {
        let r = run_over_marker_for_a(SyncState::DownloadingLedger, None, line!()).await;
        assert!(r.downloads.is_empty(), "the downloaded file is reused");
        assert!(r
            .marker
            .is_some_and(|m| m.catchpoint_label.as_deref() == Some(STALE_LABEL_A)));
    }

    /// Issue #2137, the cut-over case. A marker at `ImportingLedger` means
    /// the live ledger already holds an unverified snapshot of A (#2121). go
    /// has no such state (its ledger is untouched until Switch), so we keep
    /// the safe part: the new catchup for B downloads B's file but the
    /// ledger stays recorded as cut over, with B's label and no file, so an
    /// abort cannot discard it and a restart re-downloads B.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_request_for_another_label_over_a_cut_over_marker_stays_cut_over() {
        let r =
            run_over_marker_for_a(SyncState::ImportingLedger, Some(STALE_LABEL_B), line!()).await;
        assert_eq!(r.downloads, vec![6_000]);
        assert!(!r.file_exists, "A's file is discarded");
        assert!(!r.staging);
        assert!(r.cut_over, "the ledger still holds the unverified snapshot");
        let marker = r.marker.expect("the cut-over marker must be kept");
        assert_eq!(marker.state, SyncState::ImportingLedger);
        assert_eq!(marker.catchpoint_label.as_deref(), Some(STALE_LABEL_B));
        assert_eq!(marker.catchpoint_round, Some(6_000));
        assert_eq!(marker.catchpoint_file, None);
    }

    /// Issue #2137: a marker past the import (verification, lookback or
    /// replay) holds a verified or partly replayed snapshot of A: a request
    /// for B is refused with go's `MakeCatchpointUnableToStartError` text and
    /// nothing is touched (no destructive cleanup before the rejection).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_request_for_another_label_over_a_verified_marker_is_rejected_untouched() {
        for (i, state) in [
            SyncState::VerifyingLedger,
            SyncState::DownloadingLookback,
            SyncState::ReplayingBlocks,
        ]
        .into_iter()
        .enumerate()
        {
            let r =
                run_over_marker_for_a(state.clone(), Some(STALE_LABEL_B), line!() + i as u32).await;
            let err = r.err.as_deref().expect("the request is refused");
            // go's text first, then algod-rust's recovery hint (issue #2181).
            assert!(
                err.starts_with(&format!(
                    "ledger error: unable to start catchpoint catchup for \
                     '{STALE_LABEL_B}' - already catching up '{STALE_LABEL_A}' ("
                )),
                "{state}: {err}"
            );
            assert!(
                err.contains("stop the node, delete the ledger and catchpoint files")
                    && err.contains("Abandoning a stuck cut-over catchup"),
                "{state}: {err}"
            );
            assert!(r.cut_over, "{state}");
            assert_marker_a_untouched(&r, &state);
        }
    }

    /// Issue #2137: a marker without a label but with the same catchpoint
    /// round (recorded, or encoded in its file name) is compatible and
    /// resumes: a resumable download is not destroyed for lacking a label.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_marker_without_a_label_resumes_when_the_round_matches() {
        let mut s = MarkerSetup::new(SyncState::DownloadingLedger, Some(STALE_LABEL_A));
        s.label = None;
        let r = run_over_marker(s, line!()).await;
        assert!(r.downloads.is_empty(), "the downloaded file is reused");
        assert!(r.marker.is_some(), "the marker is kept");

        // The round only in the file name.
        let mut s = MarkerSetup::new(SyncState::DownloadingLedger, Some(STALE_LABEL_A));
        s.label = None;
        s.round = None;
        let r = run_over_marker(s, line!()).await;
        assert!(r.downloads.is_empty(), "the downloaded file is reused");
        assert!(r.marker.is_some(), "the marker is kept");

        // A corrupted label with a recorded round is treated the same way.
        let mut s = MarkerSetup::new(SyncState::DownloadingLedger, Some(STALE_LABEL_A));
        s.label = Some("not a label");
        let r = run_over_marker(s, line!()).await;
        assert!(r.downloads.is_empty(), "the downloaded file is reused");
    }

    /// Issue #2137: a label-less marker for another round is another
    /// catchpoint, and a marker recording nothing resumable is stale.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_marker_without_a_label_for_another_round_or_nothing_is_stale() {
        let mut s = MarkerSetup::new(SyncState::DownloadingLedger, Some(STALE_LABEL_B));
        s.label = None;
        let r = run_over_marker(s, line!()).await;
        assert_eq!(r.downloads, vec![6_000]);
        assert!(!r.file_exists);

        let mut s = MarkerSetup::new(SyncState::DownloadingLedger, Some(STALE_LABEL_A));
        s.label = Some("not a label");
        s.round = None;
        s.names_file = false;
        let r = run_over_marker(s, line!()).await;
        assert_eq!(r.downloads, vec![5_000], "nothing resumable: start over");
    }

    /// Issue #2137: an unparseable REQUESTED label fails fast with the
    /// download phase's error, before anything is touched.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_invalid_requested_label_fails_before_touching_the_marker() {
        let r = run_over_marker_for_a(
            SyncState::DownloadingLedger,
            Some("not-a-catchpoint-label"),
            line!(),
        )
        .await;
        assert!(
            r.err
                .as_deref()
                .unwrap()
                .contains("invalid catchpoint label 'not-a-catchpoint-label'"),
            "{:?}",
            r.err
        );
        assert_marker_a_untouched(&r, &SyncState::DownloadingLedger);
    }

    /// Issue #2137: if the marker cannot be cleared the run fails and the
    /// staging tables and file are left alone, so a stale marker is never
    /// stranded next to deleted data.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_marker_clear_leaves_the_data_alone() {
        let mut s = MarkerSetup::new(SyncState::DownloadingLedger, Some(STALE_LABEL_B));
        s.sabotage_marker_writes = true;
        let r = run_over_marker(s, line!()).await;
        assert!(
            r.err.as_deref().unwrap().contains("marker write refused"),
            "{:?}",
            r.err
        );
        assert_marker_a_untouched(&r, &SyncState::DownloadingLedger);
    }

    /// Issue #2137: the same for the cut-over branch (marker rewrite fails).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_marker_rewrite_leaves_the_data_alone() {
        let mut s = MarkerSetup::new(SyncState::ImportingLedger, Some(STALE_LABEL_B));
        s.sabotage_marker_writes = true;
        let r = run_over_marker(s, line!()).await;
        assert!(
            r.err.as_deref().unwrap().contains("marker write refused"),
            "{:?}",
            r.err
        );
        assert_marker_a_untouched(&r, &SyncState::ImportingLedger);
    }

    /// Issue #2137: a relative `db_path` with a marker naming its file by an
    /// absolute path still removes that file (both sides are canonicalized).
    /// The marker records no round, so only the persisted path can find it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_relative_db_path_still_removes_the_stale_file() {
        let mut s = MarkerSetup::new(SyncState::DownloadingLedger, Some(STALE_LABEL_B));
        s.round = None;
        s.relative_db_path = true;
        let r = run_over_marker(s, line!()).await;
        assert_eq!(r.downloads, vec![6_000]);
        assert!(!r.file_exists, "the stale file is removed");
    }

    /// Issue #2121, go `Abort()` -> `abort` -> `ResetStagingBalances`: a
    /// user abort before the cutover discards everything: the resume marker
    /// (so a later catchup, for any label, starts fresh instead of resuming
    /// this one), the staging tables and the partially downloaded file.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn aborting_during_the_download_discards_the_marker_staging_and_partial_file() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-abort-download-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cancel = CancellationToken::new();
        let abort = CancellationToken::new();
        let mut config = test_config(dir.join("ledger"), 1);
        config.catchpoint_label =
            Some("22507000#XJUJGKAUVK2LVO5OWR46UHSDXIZ52VO5BTLJQQHRFCWAXUAIKMOQ".to_string());
        let mut orchestrator = SyncOrchestrator::with_backend(
            config,
            AbortedDuringDownloadBackend {
                abort: abort.clone(),
                cancel: cancel.clone(),
            },
        );
        orchestrator.set_cancel(cancel);
        orchestrator.set_abort(abort);
        {
            let conn = orchestrator.open_db().unwrap();
            conn.execute_batch("CREATE TABLE catchpointbalances (address BLOB);")
                .unwrap();
        }
        let partial = dir.join("catchpoint-22507000.tar.tmp");

        let err = orchestrator
            .run()
            .await
            .expect_err("an aborted catchup must not succeed")
            .to_string();
        assert!(err.contains("aborted"), "{err}");
        assert!(!partial.exists(), "the partial download must be removed");
        let conn = orchestrator.open_db().unwrap();
        assert!(restore_sync_state(&conn).unwrap().is_none());
        let staging: bool = conn
            .query_row(
                "SELECT COUNT(*) > 0 FROM sqlite_master WHERE name = 'catchpointbalances'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!staging, "an abort must drop the staging tables");
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #2121: a run resumed from an `ImportingLedger` marker resumes a
    /// catchup an earlier process already cut over (that marker is only
    /// persisted after the cutover). An abort during the re-import therefore
    /// must not discard it: the live tables already hold the catchpoint.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn aborting_a_run_resumed_at_the_import_keeps_the_resume_marker() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-abort-resumed-import-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("catchpoint-5000.tar.gz");
        std::fs::write(&file, b"not a real catchpoint").unwrap();
        let cancel = CancellationToken::new();
        let abort = CancellationToken::new();
        let mut orchestrator =
            SyncOrchestrator::with_backend(test_config(dir.join("ledger"), 1), FakeLookbackBackend);
        orchestrator.set_cancel(cancel.clone());
        orchestrator.set_abort(abort.clone());
        {
            let conn = orchestrator.open_db().unwrap();
            persist_sync_state(
                &conn,
                &SyncState::ImportingLedger,
                Some("5000#L1"),
                Some(5_000),
                Some(&file.to_string_lossy()),
            )
            .unwrap();
        }
        // The user aborts as the resumed run re-enters the import.
        abort.cancel();
        cancel.cancel();

        let err = orchestrator
            .run()
            .await
            .expect_err("an aborted catchup must not succeed")
            .to_string();
        assert!(err.contains("cancelled"), "{err}");
        let conn = orchestrator.open_db().unwrap();
        let marker = restore_sync_state(&conn)
            .unwrap()
            .expect("an abort of a cut-over catchup must keep its resume marker");
        assert_eq!(marker.state, SyncState::ImportingLedger);
        assert_eq!(marker.catchpoint_label.as_deref(), Some("5000#L1"));
        assert!(
            file.exists(),
            "the catchpoint file must be kept for the resume"
        );
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #2121: an abort whose cutover rollback fails keeps the state
    /// (the ledger still holds the catchpoint, so discarding the marker
    /// would strand it). The rollback is made to fail by a backup whose
    /// `acctrounds` table, which `rollback_cutover` restores into, is gone.
    #[test]
    fn aborting_with_a_failed_cutover_rollback_keeps_the_resume_marker() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-abort-rollback-fails-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("catchpoint-5000.tar.gz");
        std::fs::write(&file, b"not a real catchpoint").unwrap();
        let mut orchestrator =
            SyncOrchestrator::with_backend(test_config(dir.join("ledger"), 1), FakeLookbackBackend);
        let abort = CancellationToken::new();
        abort.cancel();
        orchestrator.set_abort(abort);
        orchestrator.state = SyncState::VerifyingLedger;
        orchestrator.catchpoint_round = Some(5_000);
        orchestrator.catchpoint_file_path = Some(file.clone());
        orchestrator.ledger_cut_over = true;
        orchestrator.cutover_backup = Some(crate::catchpoint::CutoverBackup::default());
        orchestrator.cutover_backup_pre_catchup = true;
        {
            let conn = orchestrator.open_db().unwrap();
            persist_sync_state(
                &conn,
                &SyncState::VerifyingLedger,
                Some("5000#L1"),
                Some(5_000),
                Some(&file.to_string_lossy()),
            )
            .unwrap();
            conn.execute_batch("DROP TABLE IF EXISTS acctrounds;")
                .unwrap();
        }

        let err = orchestrator.stop_aborted_catchup().to_string();
        assert!(err.contains("cancelled"), "{err}");
        let conn = orchestrator.open_db().unwrap();
        assert!(
            restore_sync_state(&conn).unwrap().is_some(),
            "a failed rollback must keep the resume marker"
        );
        assert!(
            file.exists(),
            "a failed rollback must keep the catchpoint file"
        );
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #2121: a cancellation that lands while the lookback retry loop
    /// sleeps out its backoff wakes it at once. The backoff here is 60 s per
    /// failure, so a plain `std::thread::sleep` would hold the phase for a
    /// minute.
    #[test]
    fn cancel_during_the_lookback_backoff_returns_promptly() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-lookback-backoff-cancel-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let backend = AlwaysFailingLookbackBackend {
            counted_round: 5,
            fetch_attempts: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        };
        let mut orchestrator =
            SyncOrchestrator::with_backend(test_config(dir.join("ledger"), 1), backend);
        orchestrator.state = SyncState::VerifyingLedger;
        orchestrator.catchpoint_round = Some(5);
        orchestrator.lookback_retry_backoff = |_| 60_000;
        let cancel = CancellationToken::new();
        orchestrator.set_cancel(cancel.clone());

        let (tx, rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let _ = tx.send(
                orchestrator
                    .run_download_lookback()
                    .map_err(|e| e.to_string()),
            );
        });
        // Let the first fetch fail and its 60 s backoff begin.
        std::thread::sleep(std::time::Duration::from_millis(300));
        let cancelled_at = std::time::Instant::now();
        cancel.cancel();
        let result = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the backoff sleep ignored the cancellation");
        assert!(cancelled_at.elapsed() < std::time::Duration::from_secs(5));
        let err = result.expect_err("a cancelled lookback must not succeed");
        assert!(err.contains("cancelled"), "{err}");
        worker.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Minimal tables `CatchpointImporter::rollback_cutover` restores into.
    fn create_rollback_tables(conn: &Connection) {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS acctrounds (id TEXT PRIMARY KEY, rnd INTEGER);
             CREATE TABLE IF NOT EXISTS accounttotals (id TEXT PRIMARY KEY, online INTEGER,
                 onlinerewardunits INTEGER, offline INTEGER, offlinerewardunits INTEGER,
                 notparticipating INTEGER, notparticipatingrewardunits INTEGER,
                 rewardslevel INTEGER);",
        )
        .unwrap();
    }

    /// Issue #2121: a verification failure whose cutover rollback succeeds
    /// leaves a pre-catchup ledger, so its marker must stop claiming a
    /// cutover. Then a resumed run that is aborted before the re-import
    /// discards the marker, the staging tables and the file, instead of
    /// keeping a stale "cut over" state.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_rolled_back_verify_failure_lets_a_later_abort_discard_everything() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-rollback-then-abort-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("catchpoint-5000.tar.gz");
        std::fs::write(&file, b"not a real catchpoint").unwrap();

        // Process 1: cut over, verification fails, the rollback succeeds.
        let mut first =
            SyncOrchestrator::with_backend(test_config(dir.join("ledger"), 1), FakeLookbackBackend);
        first.resolved_label = Some("5000#L1".to_string());
        first.catchpoint_round = Some(5_000);
        first.catchpoint_file_path = Some(file.clone());
        first.ledger_cut_over = true;
        first.cutover_backup = Some(crate::catchpoint::CutoverBackup::default());
        first.cutover_backup_pre_catchup = true;
        {
            let conn = first.open_db().unwrap();
            create_rollback_tables(&conn);
            persist_sync_state(
                &conn,
                &SyncState::ImportingLedger,
                Some("5000#L1"),
                Some(5_000),
                Some(&file.to_string_lossy()),
            )
            .unwrap();
            first.rollback_after_verify_failure(&conn, "test verification failure", false);
            let marker = restore_sync_state(&conn).unwrap().unwrap();
            assert_eq!(
                marker.state,
                SyncState::DownloadingLedger,
                "a rolled-back cutover must not leave a marker that claims one"
            );
            conn.execute_batch("CREATE TABLE catchpointbalances (address BLOB);")
                .unwrap();
        }

        // Process 2: resumes, and the user aborts before the re-import.
        let cancel = CancellationToken::new();
        let abort = CancellationToken::new();
        let mut second =
            SyncOrchestrator::with_backend(test_config(dir.join("ledger"), 1), FakeLookbackBackend);
        second.set_cancel(cancel.clone());
        second.set_abort(abort.clone());
        abort.cancel();
        cancel.cancel();
        let err = second
            .run()
            .await
            .expect_err("an aborted catchup must not succeed")
            .to_string();
        assert!(err.contains("aborted"), "{err}");
        let conn = second.open_db().unwrap();
        assert!(restore_sync_state(&conn).unwrap().is_none());
        let staging: bool = conn
            .query_row(
                "SELECT COUNT(*) > 0 FROM sqlite_master WHERE name = 'catchpointbalances'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(!staging, "the abort must drop the staging tables");
        assert!(!file.exists(), "the abort must remove the catchpoint file");
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #2121: a verification failure whose rollback fails leaves the
    /// ledger cut over without a backup, and the marker says so
    /// (`ImportingLedger`), whatever it said before.
    #[test]
    fn a_verify_failure_with_a_failed_rollback_keeps_a_cut_over_marker() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-verify-rollback-fails-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut orchestrator =
            SyncOrchestrator::with_backend(test_config(dir.join("ledger"), 1), FakeLookbackBackend);
        orchestrator.resolved_label = Some("5000#L1".to_string());
        orchestrator.catchpoint_round = Some(5_000);
        orchestrator.ledger_cut_over = true;
        orchestrator.cutover_backup = Some(crate::catchpoint::CutoverBackup::default());
        orchestrator.cutover_backup_pre_catchup = true;
        let conn = orchestrator.open_db().unwrap();
        persist_sync_state(
            &conn,
            &SyncState::DownloadingLedger,
            Some("5000#L1"),
            Some(5_000),
            None,
        )
        .unwrap();
        // No `acctrounds` table: the rollback fails.
        conn.execute_batch("DROP TABLE IF EXISTS acctrounds;")
            .unwrap();

        orchestrator.rollback_after_verify_failure(&conn, "test verification failure", false);
        let marker = restore_sync_state(&conn).unwrap().unwrap();
        assert_eq!(marker.state, SyncState::ImportingLedger);
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An orchestrator in a run resumed with the ledger already cut over
    /// (an earlier process cut over and was killed before verifying), whose
    /// re-import took a backup of that UNVERIFIED cutover; the rollback
    /// tables exist, so restoring the backup would succeed.
    fn resumed_reimport(tag: u32) -> (std::path::PathBuf, std::path::PathBuf, SyncOrchestrator) {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-resumed-reimport-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("catchpoint-5000.tar.gz");
        std::fs::write(&file, b"not a real catchpoint").unwrap();
        let mut orchestrator =
            SyncOrchestrator::with_backend(test_config(dir.join("ledger"), 1), FakeLookbackBackend);
        orchestrator.resolved_label = Some("5000#L1".to_string());
        orchestrator.catchpoint_round = Some(5_000);
        orchestrator.catchpoint_file_path = Some(file.clone());
        orchestrator.ledger_cut_over = true;
        orchestrator.cutover_backup = Some(crate::catchpoint::CutoverBackup::default());
        orchestrator.cutover_backup_pre_catchup = false;
        let conn = orchestrator.open_db().unwrap();
        create_rollback_tables(&conn);
        persist_sync_state(
            &conn,
            &SyncState::ImportingLedger,
            Some("5000#L1"),
            Some(5_000),
            Some(&file.to_string_lossy()),
        )
        .unwrap();
        drop(conn);
        (dir, file, orchestrator)
    }

    /// Issue #2121: in a run resumed with the ledger already cut over, the
    /// re-import's backup is of the earlier unverified cutover, not of the
    /// pre-catchup ledger, so an abort cannot undo the catchpoint: it keeps
    /// the marker and the file (as go keeps a switched catchpoint).
    #[test]
    fn an_abort_never_rolls_back_to_an_earlier_unverified_cutover() {
        let (dir, file, mut orchestrator) = resumed_reimport(line!());
        let abort = CancellationToken::new();
        abort.cancel();
        orchestrator.set_abort(abort);

        let err = orchestrator.stop_aborted_catchup().to_string();
        assert!(err.contains("cancelled"), "{err}");
        assert!(
            orchestrator.cutover_backup.is_some(),
            "nothing may be rolled back to an unverified cutover"
        );
        let conn = orchestrator.open_db().unwrap();
        let marker = restore_sync_state(&conn).unwrap().unwrap();
        assert_eq!(marker.state, SyncState::ImportingLedger);
        assert!(file.exists());
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #2121: a verify failure in such a resumed run restores the
    /// earlier unverified cutover, which is still a cutover: the marker stays
    /// a cut-over one (`ImportingLedger`), never `DownloadingLedger`.
    #[test]
    fn a_verify_failure_restoring_an_earlier_cutover_keeps_a_cut_over_marker() {
        let (dir, _file, mut orchestrator) = resumed_reimport(line!());
        let conn = orchestrator.open_db().unwrap();
        orchestrator.rollback_after_verify_failure(&conn, "test verification failure", false);
        assert!(
            orchestrator.cutover_backup.is_none(),
            "the backup was restored"
        );
        assert!(orchestrator.ledger_cut_over);
        let marker = restore_sync_state(&conn).unwrap().unwrap();
        assert_eq!(marker.state, SyncState::ImportingLedger);
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #2121: a verify failure with no backup to roll back (a run
    /// resumed at `VerifyingLedger`) leaves the marker as it is, so a
    /// transient verify error re-verifies on resume instead of forcing a
    /// full re-import.
    #[test]
    fn a_verify_failure_without_a_backup_keeps_the_marker_as_it_is() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-verify-no-backup-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut orchestrator =
            SyncOrchestrator::with_backend(test_config(dir.join("ledger"), 1), FakeLookbackBackend);
        orchestrator.resolved_label = Some("5000#L1".to_string());
        orchestrator.catchpoint_round = Some(5_000);
        orchestrator.ledger_cut_over = true;
        let conn = orchestrator.open_db().unwrap();
        persist_sync_state(
            &conn,
            &SyncState::VerifyingLedger,
            Some("5000#L1"),
            Some(5_000),
            None,
        )
        .unwrap();
        orchestrator.rollback_after_verify_failure(&conn, "transient verify error", false);
        let marker = restore_sync_state(&conn).unwrap().unwrap();
        assert_eq!(marker.state, SyncState::VerifyingLedger);
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #2121: a hash (or label) mismatch whose rollback fails leaves
    /// the ledger cut over to an untrusted snapshot. The marker still records
    /// the cutover (`ImportingLedger`) but no longer names the rejected file,
    /// which is deleted, so no resume can re-import it.
    #[test]
    fn a_rejected_snapshot_whose_rollback_fails_is_never_named_for_a_reimport() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-rejected-snapshot-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("catchpoint-5000.tar.gz");
        std::fs::write(&file, b"the rejected snapshot").unwrap();
        let mut orchestrator =
            SyncOrchestrator::with_backend(test_config(dir.join("ledger"), 1), FakeLookbackBackend);
        orchestrator.resolved_label = Some("5000#L1".to_string());
        orchestrator.catchpoint_round = Some(5_000);
        orchestrator.catchpoint_file_path = Some(file.clone());
        orchestrator.ledger_cut_over = true;
        orchestrator.cutover_backup = Some(crate::catchpoint::CutoverBackup::default());
        orchestrator.cutover_backup_pre_catchup = true;
        let conn = orchestrator.open_db().unwrap();
        // No `acctrounds` table: the rollback fails.
        conn.execute_batch("DROP TABLE IF EXISTS acctrounds;")
            .unwrap();

        orchestrator.rollback_after_verify_failure(&conn, "catchpoint hash mismatch", true);
        let marker = restore_sync_state(&conn).unwrap().unwrap();
        assert_eq!(
            marker.state,
            SyncState::ImportingLedger,
            "still recorded as cut over"
        );
        assert_eq!(
            marker.catchpoint_file, None,
            "the rejected file must not be named"
        );
        assert!(!file.exists(), "the rejected file must be deleted");
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A catchpoint source whose download fails, counting the attempts.
    struct CountingFailedDownloadBackend {
        downloads: std::sync::Arc<std::sync::atomic::AtomicU64>,
    }

    impl SyncBackend for CountingFailedDownloadBackend {
        fn download_catchpoint(
            &self,
            _genesis_id: &str,
            _round: u64,
            _dest_path: &std::path::Path,
        ) -> Result<(), AlgoError> {
            self.downloads
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(AlgoError::Network {
                message: "simulated unreachable peer".into(),
            })
        }

        fn fetch_block_raw(&self, _round: u64) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError> {
            Err(AlgoError::Network {
                message: "not served".into(),
            })
        }

        fn fetch_block(&self, _round: u64) -> Result<Block, AlgoError> {
            unimplemented!("the run stops in the download phase")
        }

        fn get_current_round(&self) -> Result<u64, AlgoError> {
            unimplemented!("the run stops in the download phase")
        }

        fn discover_catchpoint(&self) -> Result<Option<String>, AlgoError> {
            Ok(None)
        }
    }

    /// Issue #2121: resuming such a marker (`ImportingLedger`, no file)
    /// re-downloads the catchpoint before any re-import, and the marker keeps
    /// recording the cutover meanwhile.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resuming_a_cut_over_marker_without_a_file_redownloads_first() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-resume-no-file-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let downloads = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut config = test_config(dir.join("ledger"), 1);
        config.catchpoint_label =
            Some("22507000#XJUJGKAUVK2LVO5OWR46UHSDXIZ52VO5BTLJQQHRFCWAXUAIKMOQ".to_string());
        let mut orchestrator = SyncOrchestrator::with_backend(
            config,
            CountingFailedDownloadBackend {
                downloads: downloads.clone(),
            },
        );
        {
            let conn = orchestrator.open_db().unwrap();
            persist_sync_state(
                &conn,
                &SyncState::ImportingLedger,
                Some("22507000#XJUJGKAUVK2LVO5OWR46UHSDXIZ52VO5BTLJQQHRFCWAXUAIKMOQ"),
                Some(22_507_000),
                None,
            )
            .unwrap();
        }
        let err = orchestrator
            .run()
            .await
            .expect_err("the download fails")
            .to_string();
        assert_eq!(
            downloads.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the resume must re-download, not re-import (error: {err})"
        );
        let conn = orchestrator.open_db().unwrap();
        let marker = restore_sync_state(&conn).unwrap().unwrap();
        assert_eq!(
            marker.state,
            SyncState::ImportingLedger,
            "still recorded as cut over"
        );
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A catchpoint source whose download fires only the cancel token (a
    /// node shutdown), not the abort token, and ends as a cancellation.
    struct CancelledDuringDownloadBackend {
        cancel: CancellationToken,
    }

    impl SyncBackend for CancelledDuringDownloadBackend {
        fn download_catchpoint(
            &self,
            _genesis_id: &str,
            _round: u64,
            _dest_path: &std::path::Path,
        ) -> Result<(), AlgoError> {
            self.cancel.cancel();
            Err(cancelled_error())
        }

        fn fetch_block_raw(&self, _round: u64) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError> {
            Err(AlgoError::Network {
                message: "not served".into(),
            })
        }

        fn fetch_block(&self, _round: u64) -> Result<Block, AlgoError> {
            unimplemented!("the run stops in the download phase")
        }

        fn get_current_round(&self) -> Result<u64, AlgoError> {
            unimplemented!("the run stops in the download phase")
        }

        fn discover_catchpoint(&self) -> Result<Option<String>, AlgoError> {
            Ok(None)
        }
    }

    const R9_LABEL: &str = "22507000#XJUJGKAUVK2LVO5OWR46UHSDXIZ52VO5BTLJQQHRFCWAXUAIKMOQ";

    /// Issue #2121: the resume marker never regresses below the ledger's
    /// actual state. A run resumed at `ImportingLedger` with no file (a cut-over
    /// ledger whose rejected snapshot is being re-downloaded) that is cancelled
    /// mid-download keeps a marker at least `ImportingLedger`, and a later
    /// run resumed from it and aborted keeps everything (the ledger holds an
    /// unverified snapshot an abort cannot undo).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancel_mid_redownload_keeps_the_cut_over_marker_and_a_later_abort_keeps_it() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-marker-no-regress-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = test_config(dir.join("ledger"), 1);
        config.catchpoint_label = Some(R9_LABEL.to_string());

        // Process 1: resumed at ImportingLedger with no file, cancelled mid-download.
        let cancel = CancellationToken::new();
        let mut first = SyncOrchestrator::with_backend(
            config.clone(),
            CancelledDuringDownloadBackend {
                cancel: cancel.clone(),
            },
        );
        first.set_cancel(cancel);
        {
            let conn = first.open_db().unwrap();
            persist_sync_state(
                &conn,
                &SyncState::ImportingLedger,
                Some(R9_LABEL),
                Some(22_507_000),
                None,
            )
            .unwrap();
            conn.execute_batch("CREATE TABLE catchpointbalances (address BLOB);")
                .unwrap();
        }
        let err = first.run().await.expect_err("cancelled").to_string();
        assert!(err.contains("cancelled"), "{err}");
        {
            let conn = first.open_db().unwrap();
            let marker = restore_sync_state(&conn).unwrap().unwrap();
            assert!(
                phase_ordinal(&marker.state) >= phase_ordinal(&SyncState::ImportingLedger),
                "the marker regressed below the ledger's state: {}",
                marker.state
            );
        }

        // Process 2: resumed from that marker, aborted at once.
        let cancel = CancellationToken::new();
        let abort = CancellationToken::new();
        let mut second = SyncOrchestrator::with_backend(
            config,
            CancelledDuringDownloadBackend {
                cancel: cancel.clone(),
            },
        );
        second.set_cancel(cancel.clone());
        second.set_abort(abort.clone());
        abort.cancel();
        cancel.cancel();
        let err = second.run().await.expect_err("aborted").to_string();
        assert!(err.contains("cancelled"), "{err}");
        let conn = second.open_db().unwrap();
        let marker = restore_sync_state(&conn)
            .unwrap()
            .expect("an abort of a cut-over ledger must keep its marker");
        assert!(phase_ordinal(&marker.state) >= phase_ordinal(&SyncState::ImportingLedger));
        let staging: bool = conn
            .query_row(
                "SELECT COUNT(*) > 0 FROM sqlite_master WHERE name = 'catchpointbalances'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(staging, "the abort must not drop the staging tables");
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A catchpoint source whose download fires both tokens (an abort racing
    /// the download) but then fails with a REAL error.
    struct RealErrorDuringDownloadBackend {
        abort: CancellationToken,
        cancel: CancellationToken,
    }

    impl SyncBackend for RealErrorDuringDownloadBackend {
        fn download_catchpoint(
            &self,
            _genesis_id: &str,
            _round: u64,
            _dest_path: &std::path::Path,
        ) -> Result<(), AlgoError> {
            self.abort.cancel();
            self.cancel.cancel();
            Err(AlgoError::Network {
                message: "real download failure".into(),
            })
        }

        fn fetch_block_raw(&self, _round: u64) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError> {
            Err(AlgoError::Network {
                message: "not served".into(),
            })
        }

        fn fetch_block(&self, _round: u64) -> Result<Block, AlgoError> {
            unimplemented!("the run stops in the download phase")
        }

        fn get_current_round(&self) -> Result<u64, AlgoError> {
            unimplemented!("the run stops in the download phase")
        }

        fn discover_catchpoint(&self) -> Result<Option<String>, AlgoError> {
            Ok(None)
        }
    }

    /// Issue #2121: a genuine download error that races an already-fired
    /// cancel/abort token surfaces unchanged (so the caller's error handling
    /// and logs see it), and is not rewritten to a cancellation or an abort.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_real_download_error_racing_the_tokens_is_not_masked() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-unmasked-download-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut config = test_config(dir.join("ledger"), 1);
        config.catchpoint_label = Some(R9_LABEL.to_string());
        let cancel = CancellationToken::new();
        let abort = CancellationToken::new();
        let mut orchestrator = SyncOrchestrator::with_backend(
            config,
            RealErrorDuringDownloadBackend {
                abort: abort.clone(),
                cancel: cancel.clone(),
            },
        );
        orchestrator.set_cancel(cancel);
        orchestrator.set_abort(abort);
        let err = orchestrator.run().await.expect_err("fails").to_string();
        assert!(
            err.contains("real download failure"),
            "the real error must surface unchanged, got: {err}"
        );
        assert!(
            !err.contains("aborted") && !err.contains("cancelled"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A lookback source whose consumer's fetch of the catchpoint round
    /// (the second request for it: the first is the state-proof probe) fires
    /// the token and fails with a REAL error.
    struct RealErrorDuringLookbackBackend {
        round: u64,
        cancel: CancellationToken,
        calls: std::sync::atomic::AtomicU64,
    }

    impl SyncBackend for RealErrorDuringLookbackBackend {
        fn download_catchpoint(
            &self,
            _genesis_id: &str,
            _round: u64,
            _dest_path: &std::path::Path,
        ) -> Result<(), AlgoError> {
            unimplemented!("not exercised by the lookback-only test")
        }

        fn fetch_block_raw(&self, round: u64) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError> {
            if round == self.round
                && self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 1
            {
                self.cancel.cancel();
            }
            Err(AlgoError::Network {
                message: "real lookback failure".into(),
            })
        }

        fn fetch_block(&self, _round: u64) -> Result<Block, AlgoError> {
            unimplemented!("not exercised by the lookback-only test")
        }

        fn get_current_round(&self) -> Result<u64, AlgoError> {
            unimplemented!("not exercised by the lookback-only test")
        }

        fn discover_catchpoint(&self) -> Result<Option<String>, AlgoError> {
            Ok(None)
        }
    }

    /// Issue #2121: in the lookback phase too, a real fetch failure that
    /// races the token (here with no retries left) surfaces as that failure,
    /// not as a cancellation.
    #[test]
    fn a_real_lookback_error_racing_the_token_is_not_masked() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-unmasked-lookback-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cancel = CancellationToken::new();
        let mut config = test_config(dir.join("ledger"), 1);
        config.catchup_block_download_retry_attempts = 0;
        let mut orchestrator = SyncOrchestrator::with_backend(
            config,
            RealErrorDuringLookbackBackend {
                round: 5,
                cancel: cancel.clone(),
                calls: std::sync::atomic::AtomicU64::new(0),
            },
        );
        orchestrator.state = SyncState::VerifyingLedger;
        orchestrator.catchpoint_round = Some(5);
        orchestrator.lookback_retry_backoff = |_| 0;
        orchestrator.set_cancel(cancel);
        let err = orchestrator
            .run_download_lookback()
            .expect_err("fails")
            .to_string();
        assert!(
            err.contains("real lookback failure"),
            "the real error must surface, got: {err}"
        );
        assert!(!err.contains("cancelled by user"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A resumed run for [`R9_LABEL`] over a ledger in `dir`, whose download
    /// attempts are counted.
    fn resumed_run_counting_downloads(
        dir: &std::path::Path,
    ) -> (
        SyncOrchestrator,
        std::sync::Arc<std::sync::atomic::AtomicU64>,
    ) {
        let downloads = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut config = test_config(dir.join("ledger"), 1);
        config.catchpoint_label = Some(R9_LABEL.to_string());
        let orchestrator = SyncOrchestrator::with_backend(
            config,
            CountingFailedDownloadBackend {
                downloads: downloads.clone(),
            },
        );
        (orchestrator, downloads)
    }

    /// Issue #2121: a verify failure that did NOT reject the file (a transient
    /// IO or SQLite error) whose cutover rolls back cleanly leaves a marker
    /// that names the good file at the pre-import state, so the resume goes to
    /// the import and does not download the gigabytes again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_transient_verify_error_with_a_clean_rollback_resumes_without_redownloading() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-transient-verify-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("catchpoint-22507000.tar.gz");
        std::fs::write(&file, b"a complete download").unwrap();

        let (mut first, _) = resumed_run_counting_downloads(&dir);
        first.resolved_label = Some(R9_LABEL.to_string());
        first.catchpoint_round = Some(22_507_000);
        first.catchpoint_file_path = Some(file.clone());
        first.ledger_cut_over = true;
        first.cutover_backup = Some(crate::catchpoint::CutoverBackup::default());
        first.cutover_backup_pre_catchup = true;
        {
            let conn = first.open_db().unwrap();
            create_rollback_tables(&conn);
            // The marker the import left (also creates `catchpointstate`,
            // which the rollback restores into).
            first.persist_marker(&conn, &SyncState::ImportingLedger);
            first.rollback_after_verify_failure(&conn, "transient sqlite busy", false);
            let marker = restore_sync_state(&conn).unwrap().unwrap();
            assert_eq!(marker.state, SyncState::DownloadingLedger);
            assert_eq!(
                marker.catchpoint_file.as_deref(),
                Some(file.to_string_lossy().as_ref()),
                "the good file must stay named"
            );
        }
        assert!(file.exists());

        // The resume: no new download (the import then fails on the fake file).
        let (mut second, downloads) = resumed_run_counting_downloads(&dir);
        let _ = second.run().await;
        assert_eq!(
            downloads.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "a transient verify error must not force a re-download"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The same clean rollback after a REJECTED file deletes it and names no
    /// file, so the resume does download again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_rejected_file_with_a_clean_rollback_is_deleted_and_redownloaded() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-rejected-clean-rollback-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("catchpoint-22507000.tar.gz");
        std::fs::write(&file, b"a rejected download").unwrap();

        let (mut first, _) = resumed_run_counting_downloads(&dir);
        first.resolved_label = Some(R9_LABEL.to_string());
        first.catchpoint_round = Some(22_507_000);
        first.catchpoint_file_path = Some(file.clone());
        first.ledger_cut_over = true;
        first.cutover_backup = Some(crate::catchpoint::CutoverBackup::default());
        first.cutover_backup_pre_catchup = true;
        {
            let conn = first.open_db().unwrap();
            create_rollback_tables(&conn);
            first.persist_marker(&conn, &SyncState::ImportingLedger);
            first.rollback_after_verify_failure(&conn, "catchpoint hash mismatch", true);
            let marker = restore_sync_state(&conn).unwrap().unwrap();
            assert_eq!(marker.state, SyncState::DownloadingLedger);
            assert_eq!(
                marker.catchpoint_file, None,
                "the rejected file must not be named"
            );
        }
        assert!(!file.exists(), "the rejected file must be deleted");

        let (mut second, downloads) = resumed_run_counting_downloads(&dir);
        let _ = second.run().await;
        assert_eq!(downloads.load(std::sync::atomic::Ordering::SeqCst), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #2121: the lookback retry backoff waits on the token, so a
    /// cancellation from another thread wakes it at once, and an uncancelled
    /// wait runs its full delay.
    #[test]
    fn sleep_unless_cancelled_wakes_on_cancel_and_otherwise_waits_out_the_delay() {
        let cancel = CancellationToken::new();
        let started = Instant::now();
        assert!(!sleep_unless_cancelled(Duration::from_millis(30), &cancel));
        assert!(started.elapsed() >= Duration::from_millis(30));

        let canceller = {
            let cancel = cancel.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                cancel.cancel();
            })
        };
        let started = Instant::now();
        assert!(sleep_unless_cancelled(Duration::from_secs(60), &cancel));
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the cancellation did not wake the sleep: {:?}",
            started.elapsed()
        );
        canceller.join().unwrap();
        // Already cancelled: returns at once.
        assert!(sleep_unless_cancelled(Duration::from_secs(60), &cancel));
    }

    /// TDD regression for issue #2121 (the aramidmain image smoke): a node
    /// stopped while its live catchup sits in the lookback retry loop must
    /// see that loop observe the cancellation and return, so the runtime
    /// can then shut down with nothing left registering timers on it.
    /// Before the fix the loop ignored the token: it kept retrying (the
    /// node outlived `docker stop -t 30`), and once the runtime was dropped
    /// the next `block_on` panicked with "A Tokio 1.x context was found,
    /// but it is being shutdown".
    #[test]
    fn lookback_retry_loop_returns_on_cancel_before_the_runtime_shuts_down() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-lookback-shutdown-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("ledger");

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let mut config = test_config(db_path, 1);
        // Effectively unbounded: only the cancellation can end the loop.
        config.catchup_block_download_retry_attempts = 1_000_000;
        let backend = RuntimeTimerFailingBackend {
            rt: rt.handle().clone(),
            delay: std::time::Duration::from_millis(20),
        };
        let cancel = CancellationToken::new();
        let mut orchestrator = SyncOrchestrator::with_backend(config, backend);
        orchestrator.lookback_retry_backoff = |_| 0;
        orchestrator.state = SyncState::VerifyingLedger;
        orchestrator.catchpoint_round = Some(5_000);
        orchestrator.set_cancel(cancel.clone());

        let (tx, rx) = std::sync::mpsc::channel();
        let sync_thread = std::thread::spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                orchestrator
                    .run_download_lookback()
                    .map_err(|e| e.to_string())
            }));
            let _ = tx.send(outcome);
        });

        // Let the loop get going (probe, prefetch failure, retries).
        std::thread::sleep(std::time::Duration::from_millis(300));
        cancel.cancel();
        // Ordered shutdown: the sync work must return before the runtime is
        // dropped.
        let returned = rx.recv_timeout(std::time::Duration::from_secs(5));
        rt.shutdown_timeout(std::time::Duration::from_secs(5));
        let outcome = match returned {
            Ok(outcome) => outcome,
            Err(_) => {
                // What the node did: the runtime is gone while the loop
                // still runs. Collect how that ended for the message.
                let late = rx.recv_timeout(std::time::Duration::from_secs(10));
                panic!(
                    "the lookback retry loop ignored the cancellation for 5 s; after the \
                     runtime shut down it ended with: {}",
                    match late {
                        Ok(Ok(r)) => format!("{r:?}"),
                        Ok(Err(_)) => "a panic (timer registered on a dying runtime)".into(),
                        Err(_) => "nothing (still running)".into(),
                    }
                );
            }
        };
        let _ = sync_thread.join();
        let result = outcome.expect("the lookback download panicked");
        let err = result.expect_err("a cancelled lookback download must not succeed");
        assert!(
            err.contains("cancelled"),
            "a cancelled lookback download must report the cancellation, got: {err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A [`SyncBackend`] fake that fails `fetch_block_raw` for one specific
    /// round (simulating a non-archival relay that has aged that round out
    /// of its retention window by the time the lookback phase re-fetches
    /// it) but succeeds for every other round with a minimal, decodable
    /// block.
    struct FailsOneRoundBackend {
        fail_round: u64,
        fetch_attempts: std::sync::Arc<std::sync::atomic::AtomicU64>,
    }

    impl SyncBackend for FailsOneRoundBackend {
        fn download_catchpoint(
            &self,
            _genesis_id: &str,
            _round: u64,
            _dest_path: &std::path::Path,
        ) -> Result<(), AlgoError> {
            unimplemented!("not exercised by the lookback-only test")
        }

        fn fetch_block_raw(&self, round: u64) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError> {
            self.fetch_attempts
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if round == self.fail_round {
                return Err(AlgoError::Network {
                    message: format!(
                        "simulated 404: round {round} aged out of relay retention window"
                    ),
                });
            }
            // `genesis_id` is set to a non-empty, non-default value so the
            // canonical block-header encoding is never a fully-empty map
            // even for round 0 (the bottom of the lookback window) — an
            // all-zero/all-default header omits its own "h" field entirely
            // (canonical omitempty), which `reconstruct_lease_table`'s
            // txtail decode then rejects as missing.
            let block = algo_types::Block {
                round: round.into(),
                genesis_id: "test-genesis".to_string(),
                ..Default::default()
            };
            let blkdata = algo_codec::encode_block(&block).expect("encode minimal test block");
            Ok(("future".to_string(), Vec::new(), blkdata))
        }

        fn fetch_block(&self, _round: u64) -> Result<Block, AlgoError> {
            unimplemented!("not exercised by the lookback-only test")
        }

        fn get_current_round(&self) -> Result<u64, AlgoError> {
            unimplemented!("not exercised by the lookback-only test")
        }

        fn discover_catchpoint(&self) -> Result<Option<String>, AlgoError> {
            Ok(None)
        }
    }

    /// TDD regression for issue #1649: once the (potentially 30-45 minute)
    /// import+verify phases finish, `run_download_lookback` must not need a
    /// fresh network fetch for the catchpoint round itself — a
    /// non-archival single-peer relay may have already aged that specific
    /// round out of its retention window by then (confirmed live in two
    /// `mainnet-node-soak` dispatches). `run_download_ledger` caches that
    /// round's block eagerly, early in the pipeline while it's still fresh;
    /// `run_download_lookback` must consume that cache instead of
    /// re-fetching `catchpoint_round` over the network.
    ///
    /// Drives `run_download_lookback` directly (as the retry-abort test
    /// above does) against a backend that always fails `fetch_block_raw`
    /// for the catchpoint round specifically (simulating the aged-out
    /// relay) but succeeds for every other round in the lookback window.
    /// Without the cache, this must fail (nothing can ever produce the
    /// catchpoint round's block). With `cached_catchpoint_block`
    /// pre-populated — standing in for what `run_download_ledger` would
    /// have captured earlier in a real run — it must succeed, and the
    /// backend must never be asked to fetch the catchpoint round at all.
    #[test]
    fn run_download_lookback_uses_cached_catchpoint_block_instead_of_refetching() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-lookback-cache-reuse-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("ledger");

        const CATCHPOINT_ROUND: u64 = 5;

        // --- Control: without the cache, the aged-out round can never be
        // produced, so the whole phase must fail. This proves the fake
        // backend genuinely simulates the reported 404 and that the test
        // isn't trivially green. ---
        {
            let config = test_config(db_path.clone(), 1);
            let fetch_attempts = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
            let backend = FailsOneRoundBackend {
                fail_round: CATCHPOINT_ROUND,
                fetch_attempts,
            };
            let mut orchestrator = SyncOrchestrator::with_backend(config, backend);
            orchestrator.lookback_retry_backoff = |_| 0;
            orchestrator.state = SyncState::VerifyingLedger;
            orchestrator.catchpoint_round = Some(CATCHPOINT_ROUND);
            // No cached_catchpoint_block set — mirrors the pre-fix
            // behavior / a resumed process that never ran the early-fetch
            // step.
            let result = orchestrator.run_download_lookback();
            assert!(
                result.is_err(),
                "without a local cache, an aged-out catchpoint round must still fail — this \
                 pins that the fake backend genuinely reproduces issue #1649's 404"
            );
            let _ = std::fs::remove_dir_all(&db_path);
        }

        // --- Fix under test: with the cache populated, the phase must
        // succeed without ever asking the backend for the catchpoint round.
        // ---
        std::fs::create_dir_all(&dir).unwrap();
        let config = test_config(db_path.clone(), 1);
        let fetch_attempts = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let backend = FailsOneRoundBackend {
            fail_round: CATCHPOINT_ROUND,
            fetch_attempts: fetch_attempts.clone(),
        };
        let mut orchestrator = SyncOrchestrator::with_backend(config, backend);
        orchestrator.lookback_retry_backoff = |_| 0;
        orchestrator.state = SyncState::VerifyingLedger;
        orchestrator.catchpoint_round = Some(CATCHPOINT_ROUND);

        let cached_block = algo_types::Block {
            round: CATCHPOINT_ROUND.into(),
            genesis_id: "test-genesis".to_string(),
            ..Default::default()
        };
        let cached_blkdata =
            algo_codec::encode_block(&cached_block).expect("encode cached test block");
        orchestrator.cached_catchpoint_block =
            Some(("future".to_string(), Vec::new(), cached_blkdata));

        let result = orchestrator.run_download_lookback();

        assert!(
            result.is_ok(),
            "a cached copy of the catchpoint round's block must let the lookback phase \
             succeed without a fresh network fetch for that round: {:?}",
            result.err()
        );
        assert!(
            orchestrator.cached_catchpoint_block.is_none(),
            "the cache must be consumed (taken), not left stale, once used"
        );

        // Every fetch_block_raw call the backend actually received must be
        // for a round other than the catchpoint round — proving the cache,
        // not a lucky retry, is what avoided the simulated 404.
        //
        // (FailsOneRoundBackend increments its counter and returns Err for
        // fail_round on *any* call — if the fix regressed and the cache
        // were bypassed, `result.is_ok()` above would already have failed,
        // since fail_round always errors. This assertion additionally
        // pins that the backend was never even asked.)
        let total_attempts = fetch_attempts.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            total_attempts > 0,
            "the other (non-catchpoint-round) lookback rounds must still be fetched normally"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A backend like [`FakeFileCopyBackend`] (below), except
    /// `fetch_block_raw` actually succeeds for the catchpoint round —
    /// standing in for a real peer that still serves the catchpoint
    /// round's own block at the very start of the pipeline (issue #1649's
    /// early cache-population window), before it later ages out.
    struct FakeFileCopyBackendWithBlock {
        source_file: std::path::PathBuf,
        catchpoint_round: u64,
    }

    impl SyncBackend for FakeFileCopyBackendWithBlock {
        fn download_catchpoint(
            &self,
            _genesis_id: &str,
            _round: u64,
            dest_path: &std::path::Path,
        ) -> Result<(), AlgoError> {
            std::fs::copy(&self.source_file, dest_path).map_err(|e| AlgoError::Ledger {
                message: format!("fake copy failed: {e}"),
            })?;
            Ok(())
        }

        fn fetch_block_raw(&self, round: u64) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError> {
            if round != self.catchpoint_round {
                return Err(AlgoError::Network {
                    message: format!(
                        "FakeFileCopyBackendWithBlock only serves round {}",
                        self.catchpoint_round
                    ),
                });
            }
            let block = algo_types::Block {
                round: round.into(),
                genesis_id: "test-genesis".to_string(),
                current_protocol: "future".to_string(),
                ..Default::default()
            };
            // Mirrors the real production backend
            // (`bin/algod-rust/src/commands/catchpoint_sync.rs`'s
            // `fetch_block_raw`): `hdrdata` is the *canonical block header*
            // encoding, not an empty placeholder — `derive_chain_meta_from_
            // latest_block` decodes exactly this column on a fresh
            // `SqliteLedger::open`, so a test double that leaves it empty
            // would pass for the wrong reason (never actually exercising
            // that decode path this fix depends on).
            let hdrdata = algo_codec::canonical_encode_block_header_from_block(&block);
            let blkdata = algo_codec::encode_block(&block).expect("encode cached test block");
            Ok(("future".to_string(), hdrdata, blkdata))
        }

        fn fetch_block(&self, _round: u64) -> Result<Block, AlgoError> {
            unimplemented!("not exercised by this test")
        }

        fn get_current_round(&self) -> Result<u64, AlgoError> {
            unimplemented!("not exercised by this test")
        }

        fn discover_catchpoint(&self) -> Result<Option<String>, AlgoError> {
            Ok(None)
        }
    }

    /// TDD regression for issue #1650: a live catchpoint catchup that fails
    /// during `run_download_lookback` (phase 4 — a fragile, purely
    /// lease-reconstruction network backfill) *after* verification has
    /// already succeeded (`run_verify_ledger`, phase 3) must not leave the
    /// on-disk ledger's round-tracker (`acctrounds('acctbase')`) pinned at
    /// `balances_round`. Before the fix, that split-brain state was only
    /// resolved by `run_replay_blocks` (phase 5) — which never runs when
    /// phase 4 fails — so `reload_ledger`/`derive_chain_meta_from_latest_block`
    /// picked the ledger back up at `balances_round` (observed live as
    /// `latest_round=0`) even though the account state was already fully,
    /// correctly verified at `catchpoint_round`.
    ///
    /// This drives `run_download_ledger` + `run_import_ledger` +
    /// `run_verify_ledger` — deliberately never `run_download_lookback` or
    /// `run_replay_blocks` — against a backend that serves the catchpoint
    /// round's own block (so the issue #1649 cache populates) but nothing
    /// else, and asserts that `acctrounds('acctbase')` and the matching
    /// header row in `blockdb.blocks` both already reflect
    /// `catchpoint_round` right after verify, with no later phase required.
    /// (The fast-forward deliberately cannot run any earlier than this:
    /// `verify_catchpoint` requires `acctrounds == balances_round` to still
    /// hold at verify time, pinned by
    /// `full_sync_round_trip_verifies_when_blocks_round_differs_from_balances_round`
    /// above.)
    #[test]
    fn import_fast_forwards_acctrounds_to_catchpoint_round_before_lookback_runs() {
        use crate::catchpoint::writer::{export_catchpoint_file, ExportOptions};

        const BALANCES_ROUND: u64 = 1000;
        const CATCHPOINT_LOOKBACK: u64 = 320;
        const CATCHPOINT_ROUND: u64 = BALANCES_ROUND + CATCHPOINT_LOOKBACK;
        const BLOCK_DIGEST: [u8; 32] = [11u8; 32];

        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-early-fast-forward-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let src = Connection::open_in_memory().unwrap();
        src.execute_batch(
            "CREATE TABLE accountbase (
                addrid INTEGER PRIMARY KEY NOT NULL,
                address BLOB NOT NULL,
                data BLOB,
                normalizedonlinebalance INTEGER
            );
            CREATE TABLE resources (
                addrid INTEGER NOT NULL, aidx INTEGER NOT NULL,
                data BLOB NOT NULL, ctype INTEGER NOT NULL DEFAULT -1,
                PRIMARY KEY (addrid, aidx)
            ) WITHOUT ROWID;
            CREATE TABLE kvstore (key BLOB PRIMARY KEY, value BLOB);
            CREATE TABLE onlineaccounts (
                address BLOB NOT NULL, updround INTEGER NOT NULL,
                normalizedonlinebalance INTEGER NOT NULL, votelastvalid INTEGER NOT NULL,
                data BLOB NOT NULL, PRIMARY KEY (address, updround)
            );
            CREATE TABLE onlineroundparamstail (rnd INTEGER PRIMARY KEY NOT NULL, data BLOB NOT NULL);
            CREATE TABLE stateproofverification (
                lastattestedround INTEGER PRIMARY KEY NOT NULL,
                verificationcontext BLOB NOT NULL
            );
            CREATE TABLE accounttotals (
                id TEXT PRIMARY KEY, online INTEGER, onlinerewardunits INTEGER,
                offline INTEGER, offlinerewardunits INTEGER,
                notparticipating INTEGER, notparticipatingrewardunits INTEGER,
                rewardslevel INTEGER
            );",
        )
        .unwrap();
        src.execute(
            "INSERT INTO accounttotals VALUES('', 0, 0, 0, 0, 0, 0, 0)",
            [],
        )
        .unwrap();

        let catchpoint_path = dir.join("source-catchpoint.tar.gz");
        // Issue #1654: only an algod-rust-exported catchpoint (state-round
        // marker, like `maybe_spawn_automatic_catchpoint` writes) holds
        // state at `catchpoint_round` and may be fast-forwarded; a
        // go-produced one (no marker) must not be -- see
        // `go_shaped_catchpoint_is_not_relabeled_when_lookback_never_runs`.
        let export_options = ExportOptions {
            balances_round: BALANCES_ROUND,
            blocks_round: CATCHPOINT_ROUND,
            block_header_digest: BLOCK_DIGEST,
            state_round: Some(CATCHPOINT_ROUND),
            ..Default::default()
        };
        let export_result =
            export_catchpoint_file(&src, &catchpoint_path, &export_options).unwrap();

        let db_path = dir.join("ledger");
        let mut config = test_config(db_path, 1);
        config.catchpoint_label = Some(export_result.label.clone());

        let mut orchestrator = SyncOrchestrator::with_backend(
            config,
            FakeFileCopyBackendWithBlock {
                source_file: catchpoint_path,
                catchpoint_round: CATCHPOINT_ROUND,
            },
        );

        orchestrator.run_download_ledger().unwrap();
        assert_eq!(orchestrator.catchpoint_round, Some(CATCHPOINT_ROUND));
        assert!(
            orchestrator.cached_catchpoint_block.is_some(),
            "the early issue #1649 cache fetch must have succeeded against this backend"
        );

        orchestrator.run_import_ledger().unwrap();
        assert_eq!(orchestrator.balances_round, Some(BALANCES_ROUND));

        orchestrator.run_verify_ledger().unwrap();

        // The fix under test: even though `run_download_lookback` (phase 4)
        // and `run_replay_blocks` (phase 5) never ran, `acctrounds` must
        // already report `catchpoint_round`, not `balances_round` — and the
        // catchpoint round's own header row must already exist in
        // `blockdb.blocks`, so a fresh `SqliteLedger::open` of this exact
        // database (what `reload_ledger` does in the live participate node)
        // derives its cached `current_round` from that row instead of
        // zero-defaulting.
        let conn = orchestrator.open_db().unwrap();
        let acctbase: i64 = conn
            .query_row(
                "SELECT rnd FROM acctrounds WHERE id = 'acctbase'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            acctbase, CATCHPOINT_ROUND as i64,
            "acctrounds('acctbase') must already be fast-forwarded to catchpoint_round \
             immediately after cutover, before the lookback/replay phases ever run"
        );

        let header_exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM blockdb.blocks WHERE rnd = ?1)",
                rusqlite::params![CATCHPOINT_ROUND as i64],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            header_exists,
            "the catchpoint round's own header row must already be stored in blockdb.blocks \
             immediately after cutover"
        );
        drop(conn);

        // And the crate's own reader path (what `reload_ledger` actually
        // uses) must agree: a fresh `SqliteLedger::open` on this exact
        // database reports `current_round() == catchpoint_round`, not 0
        // (issue #1650's observed live symptom).
        let reopened = crate::sqlite::SqliteLedger::open_with_prefix(&orchestrator.config.db_path)
            .expect("reopen the ledger exactly as reload_ledger does");
        assert_eq!(
            reopened.current_round().0,
            CATCHPOINT_ROUND,
            "a fresh SqliteLedger::open must derive current_round from the fast-forwarded \
             acctrounds row, not zero-default (issue #1650)"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A backend whose `download_catchpoint` copies a pre-built local
    /// catchpoint file to the requested destination, so tests can drive
    /// `run_download_ledger`/`run_import_ledger`/`run_verify_ledger` against
    /// a real exported file without a network round trip.
    struct FakeFileCopyBackend {
        source_file: std::path::PathBuf,
    }

    impl SyncBackend for FakeFileCopyBackend {
        fn download_catchpoint(
            &self,
            _genesis_id: &str,
            _round: u64,
            dest_path: &std::path::Path,
        ) -> Result<(), AlgoError> {
            std::fs::copy(&self.source_file, dest_path).map_err(|e| AlgoError::Ledger {
                message: format!("fake copy failed: {e}"),
            })?;
            Ok(())
        }

        // Issue #1649: `run_download_ledger` now makes a best-effort,
        // non-fatal `fetch_block_raw(round)` call to eagerly cache the
        // catchpoint round's block (see `cached_catchpoint_block`). This
        // fake has no real block data to serve, so it returns a plain
        // error — `run_download_ledger` treats that as "early-cache
        // unavailable" and proceeds exactly as it did before this field
        // existed; this test never reaches `run_download_lookback`, so the
        // fallback path is never actually exercised here either.
        fn fetch_block_raw(&self, _round: u64) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError> {
            Err(AlgoError::Network {
                message: "FakeFileCopyBackend does not serve blocks".to_string(),
            })
        }

        fn fetch_block(&self, _round: u64) -> Result<Block, AlgoError> {
            unimplemented!("not exercised by this test")
        }

        fn get_current_round(&self) -> Result<u64, AlgoError> {
            unimplemented!("not exercised by this test")
        }

        fn discover_catchpoint(&self) -> Result<Option<String>, AlgoError> {
            Ok(None)
        }
    }

    /// TDD for issue #1056: a full download -> import -> verify round trip
    /// through the sync orchestrator must succeed for a catchpoint whose
    /// label round (`blocks_round`) differs from the account snapshot round
    /// (`balances_round`) — the real-world case once `blocks_round ==
    /// balances_round + CatchpointLookback` (go-algorand's shorter-deltas-
    /// lookback design). Before the fix, `run_verify_ledger` threaded the
    /// label's `blocks_round` (`self.catchpoint_round`) into
    /// `validate_post_import`'s `expected_round`, which is compared against
    /// `acctrounds('acctbase')` (stamped from `balances_round`) and always
    /// mismatched for any catchpoint above the lookback window.
    #[test]
    fn full_sync_round_trip_verifies_when_blocks_round_differs_from_balances_round() {
        use crate::catchpoint::writer::{export_catchpoint_file, ExportOptions};

        const BALANCES_ROUND: u64 = 1000;
        const CATCHPOINT_LOOKBACK: u64 = 320;
        const BLOCKS_ROUND: u64 = BALANCES_ROUND + CATCHPOINT_LOOKBACK;
        const BLOCK_DIGEST: [u8; 32] = [9u8; 32];

        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-fullroundtrip-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // Build a minimal (empty) source ledger and export it with
        // balances_round != blocks_round, matching go-algorand's real
        // catchpoint-label shape.
        let src = Connection::open_in_memory().unwrap();
        src.execute_batch(
            "CREATE TABLE accountbase (
                addrid INTEGER PRIMARY KEY NOT NULL,
                address BLOB NOT NULL,
                data BLOB,
                normalizedonlinebalance INTEGER
            );
            CREATE TABLE resources (
                addrid INTEGER NOT NULL, aidx INTEGER NOT NULL,
                data BLOB NOT NULL, ctype INTEGER NOT NULL DEFAULT -1,
                PRIMARY KEY (addrid, aidx)
            ) WITHOUT ROWID;
            CREATE TABLE kvstore (key BLOB PRIMARY KEY, value BLOB);
            CREATE TABLE onlineaccounts (
                address BLOB NOT NULL, updround INTEGER NOT NULL,
                normalizedonlinebalance INTEGER NOT NULL, votelastvalid INTEGER NOT NULL,
                data BLOB NOT NULL, PRIMARY KEY (address, updround)
            );
            CREATE TABLE onlineroundparamstail (rnd INTEGER PRIMARY KEY NOT NULL, data BLOB NOT NULL);
            CREATE TABLE stateproofverification (
                lastattestedround INTEGER PRIMARY KEY NOT NULL,
                verificationcontext BLOB NOT NULL
            );
            CREATE TABLE accounttotals (
                id TEXT PRIMARY KEY, online INTEGER, onlinerewardunits INTEGER,
                offline INTEGER, offlinerewardunits INTEGER,
                notparticipating INTEGER, notparticipatingrewardunits INTEGER,
                rewardslevel INTEGER
            );",
        )
        .unwrap();
        src.execute(
            "INSERT INTO accounttotals VALUES('', 0, 0, 0, 0, 0, 0, 0)",
            [],
        )
        .unwrap();

        let catchpoint_path = dir.join("source-catchpoint.tar.gz");
        let export_options = ExportOptions {
            balances_round: BALANCES_ROUND,
            blocks_round: BLOCKS_ROUND,
            block_header_digest: BLOCK_DIGEST,
            ..Default::default()
        };
        let export_result =
            export_catchpoint_file(&src, &catchpoint_path, &export_options).unwrap();
        assert!(export_result.label.starts_with(&format!("{BLOCKS_ROUND}#")));

        let db_path = dir.join("ledger");
        let mut config = test_config(db_path, 1);
        config.catchpoint_label = Some(export_result.label.clone());

        let mut orchestrator = SyncOrchestrator::with_backend(
            config,
            FakeFileCopyBackend {
                source_file: catchpoint_path,
            },
        );

        orchestrator.run_download_ledger().unwrap();
        assert_eq!(orchestrator.catchpoint_round, Some(BLOCKS_ROUND));

        orchestrator.run_import_ledger().unwrap();
        assert_eq!(orchestrator.balances_round, Some(BALANCES_ROUND));

        // Before the fix, this failed with an "acctrounds mismatch" error
        // (blocks_round threaded into validate_post_import's expected_round
        // instead of balances_round).
        orchestrator.run_verify_ledger().unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ----- Issue #1654: go-produced catchpoints hold state at `balances_round` -----

    /// Source tracker DB for [`WindowBackend`] tests: one funded payer
    /// account (`{"b": micro_algos}` baseAccountData) and empty totals.
    fn window_source_db(payer: [u8; 32], payer_balance: u64) -> Connection {
        let src = Connection::open_in_memory().unwrap();
        src.execute_batch(
            "CREATE TABLE accountbase (
                addrid INTEGER PRIMARY KEY NOT NULL,
                address BLOB NOT NULL,
                data BLOB,
                normalizedonlinebalance INTEGER
            );
            CREATE TABLE resources (
                addrid INTEGER NOT NULL, aidx INTEGER NOT NULL,
                data BLOB NOT NULL, ctype INTEGER NOT NULL DEFAULT -1,
                PRIMARY KEY (addrid, aidx)
            ) WITHOUT ROWID;
            CREATE TABLE kvstore (key BLOB PRIMARY KEY, value BLOB);
            CREATE TABLE onlineaccounts (
                address BLOB NOT NULL, updround INTEGER NOT NULL,
                normalizedonlinebalance INTEGER NOT NULL, votelastvalid INTEGER NOT NULL,
                data BLOB NOT NULL, PRIMARY KEY (address, updround)
            );
            CREATE TABLE onlineroundparamstail (rnd INTEGER PRIMARY KEY NOT NULL, data BLOB NOT NULL);
            CREATE TABLE stateproofverification (
                lastattestedround INTEGER PRIMARY KEY NOT NULL,
                verificationcontext BLOB NOT NULL
            );
            CREATE TABLE accounttotals (
                id TEXT PRIMARY KEY, online INTEGER, onlinerewardunits INTEGER,
                offline INTEGER, offlinerewardunits INTEGER,
                notparticipating INTEGER, notparticipatingrewardunits INTEGER,
                rewardslevel INTEGER
            );",
        )
        .unwrap();
        // Issue #2116: the blocks' (zero-address) rewards pool holds
        // MinBalance, which go's block-start withdrawal requires.
        const POOL_BALANCE: u64 = 100_000;
        src.execute(
            "INSERT INTO accounttotals VALUES('', 0, 0, ?1, 0, 0, 0, 0)",
            rusqlite::params![(payer_balance + POOL_BALANCE) as i64],
        )
        .unwrap();
        // baseAccountData `{"b": payer_balance}` with the canonical (minimal
        // width) msgpack uint encoding, so the exporter's and importer's
        // account hashes agree.
        let mut blob = vec![0x81, 0xa1, b'b'];
        match payer_balance {
            0..=0x7f => blob.push(payer_balance as u8),
            0x80..=0xff => blob.extend_from_slice(&[0xcc, payer_balance as u8]),
            0x100..=0xffff => {
                blob.push(0xcd);
                blob.extend_from_slice(&(payer_balance as u16).to_be_bytes());
            }
            0x1_0000..=0xffff_ffff => {
                blob.push(0xce);
                blob.extend_from_slice(&(payer_balance as u32).to_be_bytes());
            }
            _ => {
                blob.push(0xcf);
                blob.extend_from_slice(&payer_balance.to_be_bytes());
            }
        }
        src.execute(
            "INSERT INTO accountbase(addrid, address, data, normalizedonlinebalance) \
             VALUES(1, ?1, ?2, 0)",
            rusqlite::params![payer.to_vec(), blob],
        )
        .unwrap();
        // `{"b": 100000}` (uint32 width).
        let mut pool_blob = vec![0x81, 0xa1, b'b', 0xce];
        pool_blob.extend_from_slice(&(POOL_BALANCE as u32).to_be_bytes());
        src.execute(
            "INSERT INTO accountbase(addrid, address, data, normalizedonlinebalance)              VALUES(2, ?1, ?2, 0)",
            rusqlite::params![vec![0u8; 32], pool_blob],
        )
        .unwrap();
        src
    }

    thread_local! {
        /// Set when a `WindowBackend::fetch_block_range` on this thread saw
        /// its `cancel` argument already cancelled (the orchestrator's token
        /// reached the backend). Replay is synchronous, so the test thread
        /// is the backend's thread.
        static RANGE_SAW_CANCEL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// `WindowBackend::fetch_block_range` calls made on this thread
        /// (reset by [`window_fixture`]).
        static RANGE_CALLS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    }

    #[derive(Clone, Copy)]
    enum BatchMode {
        Serve,
        /// Every batch comes back empty, with no error.
        Empty,
        /// Every batch fails with the error this builds (arg: blocks asked).
        Fail(fn(u64) -> AlgoError),
        /// Batches starting at or below this round are served, later ones
        /// come back empty.
        ServeUpTo(u64),
        /// Like `ServeUpTo`, but a batch that straddles the limit returns its
        /// served in-order prefix (a short `Ok`) instead of failing.
        ServePrefix(u64),
        /// `fetch_block_range` serves rounds up to this one, then fails with
        /// the error this builds (arg: blocks asked): a failure AFTER a
        /// served prefix, which `fetch_blocks_batch` cannot express.
        PrefixThenFail(u64, fn(u64) -> AlgoError),
        /// `fetch_block_range` serves EVERY block and still reports an error
        /// (a backend bug / odd peer): not a shortfall, so no hand-off.
        CompleteWithError(fn(u64) -> AlgoError),
        /// Like `PrefixThenFail`, but only the first `failing_calls` range
        /// fetches fail; later ones serve everything (issue #2660: a
        /// load-balanced peer answering one round with a transient 404 + a
        /// rate-limited 429 fallback, then serving it on the next attempt).
        FlakyPrefix {
            last: u64,
            make: fn(u64) -> AlgoError,
            failing_calls: u32,
        },
    }

    /// What the parallel fetcher reports when the peer serves nothing.
    fn not_served(expected: u64) -> AlgoError {
        AlgoError::NotFound(format!(
            "peer served none of the {expected} requested blocks"
        ))
    }

    /// Serves synthetic blocks for the go-shaped-window tests: every round
    /// is an empty block except `window_round` (payer funds `receiver`) and
    /// `spend_round` (`receiver` spends part of it back) -- the second is
    /// only applicable if the first was replayed on top of the catchpoint's
    /// `balances_round` state.
    struct WindowBackend {
        source_file: std::path::PathBuf,
        payer: [u8; 32],
        receiver: [u8; 32],
        window_round: u64,
        spend_round: u64,
        /// Emulate a relay gossip port: `/v2/status` answers 404.
        status_not_found: bool,
        /// How `fetch_blocks_batch` behaves for post-cutover rounds.
        batch_mode: BatchMode,
        /// `get_current_round` reports `spend_round + tip_extra`.
        tip_extra: u64,
        /// Cancel this token from inside `fetch_blocks_batch` (shutdown
        /// arriving mid-fetch).
        cancel_on_fetch: Option<CancellationToken>,
    }

    impl WindowBackend {
        fn block(&self, round: u64) -> Block {
            let mut block = Block {
                round: round.into(),
                genesis_id: "test".to_string(),
                current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
                ..Default::default()
            };
            let pay = |from: [u8; 32], to: [u8; 32], amount: u64| {
                let mut stx = algo_types::SignedTransaction::default();
                stx.txn.txn_type = "pay".into();
                stx.txn.sender = algo_types::Address(from);
                stx.txn.receiver = algo_types::Address(to);
                stx.txn.amount = amount;
                stx.txn.fee = 1_000;
                stx.txn.first_valid = round.into();
                stx.txn.last_valid = (round + 1_000).into();
                stx
            };
            if round == self.window_round {
                block.payset.push(pay(self.payer, self.receiver, 5_000_000));
            } else if round == self.spend_round {
                block.payset.push(pay(self.receiver, self.payer, 1_000));
            }
            crate::block_header::with_valid_payout_header(block)
        }
    }

    impl SyncBackend for WindowBackend {
        fn download_catchpoint(
            &self,
            _genesis_id: &str,
            _round: u64,
            dest_path: &std::path::Path,
        ) -> Result<(), AlgoError> {
            std::fs::copy(&self.source_file, dest_path).map_err(|e| AlgoError::Ledger {
                message: format!("fake copy failed: {e}"),
            })?;
            Ok(())
        }

        fn fetch_block_raw(&self, round: u64) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError> {
            let block = self.block(round);
            Ok((
                algo_types::consensus::CONSENSUS_V41.to_string(),
                algo_codec::canonical_encode_block_header_from_block(&block),
                algo_codec::encode_block(&block).expect("encode test block"),
            ))
        }

        fn fetch_block(&self, round: u64) -> Result<Block, AlgoError> {
            Ok(self.block(round))
        }

        fn fetch_block_range(
            &self,
            start: u64,
            end: u64,
            _concurrency: usize,
            cancel: &CancellationToken,
        ) -> BatchFetch {
            if let Some(token) = &self.cancel_on_fetch {
                token.cancel();
            }
            if cancel.is_cancelled() {
                RANGE_SAW_CANCEL.with(|c| c.set(true));
            }
            let call = RANGE_CALLS.with(|c| {
                let n = c.get();
                c.set(n + 1);
                n
            });
            let asked = end - start + 1;
            let all = || {
                (start..=end)
                    .map(|r| (r, self.block(r)))
                    .collect::<Vec<_>>()
            };
            match self.batch_mode {
                BatchMode::Empty => BatchFetch::complete(Vec::new()),
                BatchMode::Fail(make) => BatchFetch::failed(Vec::new(), make(asked)),
                BatchMode::ServeUpTo(last) | BatchMode::ServePrefix(last) if start > last => {
                    BatchFetch::failed(Vec::new(), not_served(asked))
                }
                BatchMode::ServePrefix(last) if end > last => {
                    BatchFetch::complete((start..=last).map(|r| (r, self.block(r))).collect())
                }
                BatchMode::PrefixThenFail(last, make) if end > last => BatchFetch::failed(
                    (start..=last.min(end))
                        .map(|r| (r, self.block(r)))
                        .collect(),
                    make(asked),
                ),
                BatchMode::CompleteWithError(make) => BatchFetch::failed(all(), make(asked)),
                BatchMode::FlakyPrefix {
                    last,
                    make,
                    failing_calls,
                } if end > last && call < failing_calls => BatchFetch::failed(
                    (start..=last.min(end))
                        .map(|r| (r, self.block(r)))
                        .collect(),
                    make(asked),
                ),
                _ => BatchFetch::complete(all()),
            }
        }

        fn get_current_round(&self) -> Result<u64, AlgoError> {
            if self.status_not_found {
                return Err(AlgoError::NotFound(
                    "GET /v2/status: 404 page not found".to_string(),
                ));
            }
            Ok(self.spend_round + self.tip_extra)
        }

        fn discover_catchpoint(&self) -> Result<Option<String>, AlgoError> {
            Ok(None)
        }
    }

    /// TDD for issue #1654: a go-produced catchpoint's account data is the
    /// state at `balances_round`; go's ledger reaches `blocks_round` by
    /// replaying the stored blocks `(balances_round, blocks_round]` through
    /// its trackers on load. The orchestrator used to relabel `acctrounds`
    /// to `blocks_round` without applying those blocks, so an account funded
    /// inside the window had balance 0 and the first post-window block that
    /// spent from it failed with `insufficient balance 0 for fee 1000`
    /// (observed live on mainnet at block 65530002).
    ///
    /// Here the payer is funded in the snapshot, the window block at
    /// `balances_round + 1` pays a receiver that does not exist in the
    /// snapshot, and the block at `blocks_round + 1` spends from that
    /// receiver.
    /// The cancelled fetch is built in one place: the served prefix plus the
    /// range-naming error (issue #1755).
    #[test]
    fn batch_fetch_cancelled_names_the_range_and_keeps_the_prefix() {
        let f = BatchFetch::cancelled(vec![(5, Block::default())], 5, 9);
        assert_eq!(f.blocks.len(), 1);
        assert!(f
            .error
            .unwrap()
            .to_string()
            .contains("block fetch for rounds 5..=9 cancelled"));
    }

    #[test]
    fn go_shaped_catchpoint_replays_lookback_window_before_following() {
        use crate::catchpoint::writer::{export_catchpoint_file, ExportOptions};

        const BALANCES_ROUND: u64 = 1000;
        const BLOCKS_ROUND: u64 = BALANCES_ROUND + 320;
        const PAYER: [u8; 32] = [1u8; 32];
        const RECEIVER: [u8; 32] = [2u8; 32];

        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-go-window-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let src = window_source_db(PAYER, 10_000_000);
        let catchpoint_path = dir.join("source-catchpoint.tar.gz");
        let export_result = export_catchpoint_file(
            &src,
            &catchpoint_path,
            &ExportOptions {
                balances_round: BALANCES_ROUND,
                blocks_round: BLOCKS_ROUND,
                block_header_digest: [7u8; 32],
                ..Default::default()
            },
        )
        .unwrap();

        let mut config = test_config(dir.join("ledger"), 1);
        config.catchpoint_label = Some(export_result.label.clone());
        let mut orchestrator = SyncOrchestrator::with_backend(
            config,
            WindowBackend {
                source_file: catchpoint_path,
                payer: PAYER,
                receiver: RECEIVER,
                window_round: BALANCES_ROUND + 1,
                spend_round: BLOCKS_ROUND + 1,
                status_not_found: false,
                batch_mode: BatchMode::Serve,
                tip_extra: 0,
                cancel_on_fetch: None,
            },
        );

        orchestrator.run_download_ledger().unwrap();
        orchestrator.run_import_ledger().unwrap();
        orchestrator.run_verify_ledger().unwrap();
        orchestrator.run_download_lookback().unwrap();
        orchestrator
            .run_replay_blocks()
            .expect("the block after the window must apply once the window is replayed");

        assert_eq!(orchestrator.final_round, BLOCKS_ROUND + 1);
        let ledger = crate::sqlite::SqliteLedger::open_with_prefix(&orchestrator.config.db_path)
            .expect("reopen ledger");
        assert_eq!(ledger.current_round().0, BLOCKS_ROUND + 1);
        let receiver = ledger
            .get_account(&algo_types::Address(RECEIVER))
            .expect("receiver funded inside the window must exist");
        assert_eq!(receiver.micro_algos, 5_000_000 - 1_000 - 1_000);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #1654 (live soak 36812812222): a relay-gossip catchup peer has
    /// no `/v2/status`; after the window replay the missing network round
    /// must end the replay at the catchpoint round, not fail the catchup.
    #[test]
    fn replay_ends_at_catchpoint_round_when_peer_has_no_v2_status() {
        use crate::catchpoint::writer::{export_catchpoint_file, ExportOptions};

        const BALANCES_ROUND: u64 = 1000;
        const BLOCKS_ROUND: u64 = BALANCES_ROUND + 320;
        const PAYER: [u8; 32] = [1u8; 32];

        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-no-v2-status-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let src = window_source_db(PAYER, 10_000_000);
        let path = dir.join("go-shaped.tar.gz");
        let export_result = export_catchpoint_file(
            &src,
            &path,
            &ExportOptions {
                balances_round: BALANCES_ROUND,
                blocks_round: BLOCKS_ROUND,
                block_header_digest: [7u8; 32],
                ..Default::default()
            },
        )
        .unwrap();
        let mut config = test_config(dir.join("ledger"), 1);
        config.catchpoint_label = Some(export_result.label.clone());
        let mut orchestrator = SyncOrchestrator::with_backend(
            config,
            WindowBackend {
                source_file: path,
                payer: PAYER,
                receiver: [2u8; 32],
                window_round: BALANCES_ROUND + 1,
                spend_round: BLOCKS_ROUND + 1,
                status_not_found: true,
                batch_mode: BatchMode::Serve,
                tip_extra: 0,
                cancel_on_fetch: None,
            },
        );
        orchestrator.run_download_ledger().unwrap();
        orchestrator.run_import_ledger().unwrap();
        orchestrator.run_verify_ledger().unwrap();
        orchestrator.run_download_lookback().unwrap();
        orchestrator
            .run_replay_blocks()
            .expect("a peer without /v2/status must not fail the replay");
        assert_eq!(orchestrator.final_round, BLOCKS_ROUND);
        let ledger =
            crate::sqlite::SqliteLedger::open_with_prefix(&orchestrator.config.db_path).unwrap();
        assert_eq!(ledger.current_round().0, BLOCKS_ROUND);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #1719 (nightly soak 37455478923): after a verified cutover and
    /// lookback-window replay the ledger sits consistently at the catchpoint
    /// round, but the tip is thousands of rounds away and the non-archival
    /// live-catchup peer no longer serves those old blocks, so the first
    /// replay batch came back `expected 16 blocks, got 0` and the whole
    /// catchup was reported Failed. go-algorand's catchpoint service ends at
    /// the catchpoint round and lets the normal catchup service (with archival
    /// peer selection and retries) close the gap -- so must we.
    #[test]
    fn replay_hands_off_to_normal_catchup_when_peer_cannot_serve_post_cutover_blocks() {
        use crate::catchpoint::writer::{export_catchpoint_file, ExportOptions};

        const BALANCES_ROUND: u64 = 1000;
        const BLOCKS_ROUND: u64 = BALANCES_ROUND + 320;
        const PAYER: [u8; 32] = [1u8; 32];

        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-replay-fetch-handoff-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let src = window_source_db(PAYER, 10_000_000);
        let path = dir.join("go-shaped.tar.gz");
        let export_result = export_catchpoint_file(
            &src,
            &path,
            &ExportOptions {
                balances_round: BALANCES_ROUND,
                blocks_round: BLOCKS_ROUND,
                block_header_digest: [7u8; 32],
                ..Default::default()
            },
        )
        .unwrap();
        let mut config = test_config(dir.join("ledger"), 1);
        config.catchpoint_label = Some(export_result.label.clone());
        let mut orchestrator = SyncOrchestrator::with_backend(
            config,
            WindowBackend {
                source_file: path,
                payer: PAYER,
                receiver: [2u8; 32],
                window_round: BALANCES_ROUND + 1,
                spend_round: BLOCKS_ROUND + 1,
                status_not_found: false,
                batch_mode: BatchMode::Fail(not_served),
                tip_extra: 100,
                cancel_on_fetch: None,
            },
        );
        orchestrator.run_download_ledger().unwrap();
        orchestrator.run_import_ledger().unwrap();
        orchestrator.run_verify_ledger().unwrap();
        orchestrator.run_download_lookback().unwrap();
        orchestrator
            .run_replay_blocks()
            .expect("an unservable post-cutover range must hand off, not fail the catchup");
        assert_eq!(orchestrator.final_round, BLOCKS_ROUND);
        assert_eq!(
            orchestrator.replay_stopped_early,
            Some(ReplayStoppedEarly {
                stopped_at_round: BLOCKS_ROUND,
                target_round: BLOCKS_ROUND + 101,
            })
        );
        let ledger =
            crate::sqlite::SqliteLedger::open_with_prefix(&orchestrator.config.db_path).unwrap();
        assert_eq!(ledger.current_round().0, BLOCKS_ROUND);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Builds a go-shaped window catchpoint and an unstarted orchestrator over
    /// a [`WindowBackend`] with the given batch behaviour. `tip_extra` rounds
    /// are reported beyond the post-window block.
    fn window_fixture(
        tag: &str,
        batch_mode: BatchMode,
        tip_extra: u64,
        cancel_on_fetch: Option<CancellationToken>,
        configure: impl FnOnce(&mut SyncConfig),
    ) -> (SyncOrchestrator, std::path::PathBuf) {
        use crate::catchpoint::writer::{export_catchpoint_file, ExportOptions};

        const BALANCES_ROUND: u64 = 1000;
        const BLOCKS_ROUND: u64 = BALANCES_ROUND + 320;
        const PAYER: [u8; 32] = [1u8; 32];

        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-{tag}-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let src = window_source_db(PAYER, 10_000_000);
        let path = dir.join("go-shaped.tar.gz");
        let export_result = export_catchpoint_file(
            &src,
            &path,
            &ExportOptions {
                balances_round: BALANCES_ROUND,
                blocks_round: BLOCKS_ROUND,
                block_header_digest: [7u8; 32],
                ..Default::default()
            },
        )
        .unwrap();
        let mut config = test_config(dir.join("ledger"), 1);
        config.catchpoint_label = Some(export_result.label.clone());
        configure(&mut config);
        RANGE_CALLS.with(|c| c.set(0));
        let mut orchestrator = SyncOrchestrator::with_backend(
            config,
            WindowBackend {
                source_file: path,
                payer: PAYER,
                receiver: [2u8; 32],
                window_round: BALANCES_ROUND + 1,
                spend_round: BLOCKS_ROUND + 1,
                status_not_found: false,
                batch_mode,
                tip_extra,
                cancel_on_fetch,
            },
        );
        // Failing replays retry (issue #2660); do not wait out real backoffs.
        orchestrator.replay_retry_backoff = |_| 0;
        (orchestrator, dir)
    }

    /// [`window_fixture`] plus every phase up to (not including) replay, ready
    /// for `run_replay_blocks`.
    fn window_orchestrator(
        tag: &str,
        batch_mode: BatchMode,
        tip_extra: u64,
        cancel_on_fetch: Option<CancellationToken>,
        configure: impl FnOnce(&mut SyncConfig),
    ) -> (SyncOrchestrator, std::path::PathBuf) {
        let (mut orchestrator, dir) =
            window_fixture(tag, batch_mode, tip_extra, cancel_on_fetch, configure);
        orchestrator.run_download_ledger().unwrap();
        orchestrator.run_import_ledger().unwrap();
        orchestrator.run_verify_ledger().unwrap();
        orchestrator.run_download_lookback().unwrap();
        (orchestrator, dir)
    }

    const WINDOW_BLOCKS_ROUND: u64 = 1320;

    /// Review of #1722: only "the peer cannot serve the range" may hand
    /// off. Transient network, auth and decode failures must still fail the
    /// replay loudly exactly as before.
    #[test]
    fn replay_handoff_does_not_swallow_transient_auth_or_decode_errors() {
        fn transient(_: u64) -> AlgoError {
            AlgoError::RestClient {
                source: "connection reset by peer".into(),
                context: "GET /v2/blocks".into(),
            }
        }
        fn auth(_: u64) -> AlgoError {
            AlgoError::RestClient {
                source: "401 Unauthorized".into(),
                context: "GET /v2/blocks".into(),
            }
        }
        fn decode(_: u64) -> AlgoError {
            AlgoError::Codec {
                source: "bad msgpack".into(),
                context: "decode block".into(),
            }
        }
        fn partial(expected: u64) -> AlgoError {
            AlgoError::Ledger {
                message: format!("parallel fetch incomplete: expected {expected} blocks, got 1"),
            }
        }
        for (name, make) in [
            ("transient", transient as fn(u64) -> AlgoError),
            ("auth", auth),
            ("decode", decode),
            ("partial", partial),
        ] {
            let (mut o, dir) = window_orchestrator(
                &format!("no-swallow-{name}"),
                BatchMode::Fail(make),
                10,
                None,
                |_| {},
            );
            let err = o
                .run_replay_blocks()
                .expect_err(&format!("{name} fetch error must fail the replay"));
            assert!(
                !matches!(err, AlgoError::NotFound(_)),
                "{name}: unexpected {err:?}"
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// An explicit `end_round` is a promise to reach it: an unservable range
    /// still fails.
    #[test]
    fn replay_with_explicit_end_round_still_fails_when_peer_cannot_serve() {
        let (mut o, dir) = window_orchestrator(
            "end-round-fails",
            BatchMode::Fail(not_served),
            100,
            None,
            |c| c.end_round = Some(WINDOW_BLOCKS_ROUND + 5),
        );
        let err = o
            .run_replay_blocks()
            .expect_err("end_round must still fail");
        assert!(matches!(err, AlgoError::NotFound(_)), "{err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Shutdown during a fetch that comes back empty, with no error: replay
    /// ends as cancelled, not as a peer that could not serve.
    #[test]
    fn replay_cancelled_during_an_empty_fetch_is_a_cancellation() {
        let token = CancellationToken::new();
        let (mut o, dir) = window_orchestrator(
            "cancel-empty",
            BatchMode::Empty,
            10,
            Some(token.clone()),
            |_| {},
        );
        o.set_cancel(token);
        let err = o.run_replay_blocks().expect_err("cancelled");
        assert!(is_cancelled_error(&err), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A peer that answers with nothing, and no error, near the target is
    /// not a hand-off: replay fails and says how much was served.
    #[test]
    fn replay_fails_when_a_near_target_peer_serves_nothing() {
        let (mut o, dir) = window_orchestrator("empty-answer", BatchMode::Empty, 10, None, |_| {});
        let err = o.run_replay_blocks().expect_err("nothing was served");
        assert!(
            err.to_string().contains("peer served only 0 of the"),
            "{err}"
        );
        assert!(o.replay_stopped_early.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A shutdown arriving while the failing fetch is in flight is reported
    /// as a cancellation, not as a hand-off.
    #[test]
    fn replay_reports_cancellation_when_cancelled_during_failing_fetch() {
        let token = CancellationToken::new();
        let (mut o, dir) = window_orchestrator(
            "cancel-during-fetch",
            BatchMode::Fail(not_served),
            100,
            Some(token.clone()),
            |_| {},
        );
        o.set_cancel(token);
        let err = o
            .run_replay_blocks()
            .expect_err("cancellation must surface");
        assert!(err.to_string().contains("cancelled"), "{err:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Review of #1722: a hand-off after some batches were applied must leave
    /// `final_round` at the last APPLIED round, report the shortfall (no
    /// 100% progress), and a resumed run past the catchpoint must also report
    /// its own last applied round rather than the catchpoint round.
    #[test]
    fn replay_stopped_early_reports_last_applied_round_and_shortfall() {
        // concurrency 1 => batches of 2: [1321,1322] served, [1323,..] not.
        let (mut o, dir) = window_orchestrator(
            "stopped-early-partial",
            BatchMode::ServeUpTo(WINDOW_BLOCKS_ROUND + 1),
            100,
            None,
            |_| {},
        );
        o.run_replay_blocks().expect("hand-off, not failure");
        assert_eq!(o.final_round, WINDOW_BLOCKS_ROUND + 2);
        assert_eq!(
            o.replay_stopped_early,
            Some(ReplayStoppedEarly {
                stopped_at_round: WINDOW_BLOCKS_ROUND + 2,
                target_round: WINDOW_BLOCKS_ROUND + 101,
            })
        );
        assert!(
            o.progress.phase_progress < 1.0,
            "a shortfall must not report a finished replay"
        );
        assert!(
            o.progress.phase_detail.contains("ended early"),
            "{}",
            o.progress.phase_detail
        );
        let ledger = crate::sqlite::SqliteLedger::open_with_prefix(&o.config.db_path).unwrap();
        assert_eq!(ledger.current_round().0, WINDOW_BLOCKS_ROUND + 2);
        drop(ledger);

        // Resume: the tracker is already past the catchpoint and the target
        // (explicit end_round) is behind it -> the early-return path, whose
        // final_round must be the tracker round, not the catchpoint round.
        o.state = SyncState::DownloadingLookback;
        o.config.end_round = Some(WINDOW_BLOCKS_ROUND + 2);
        o.run_replay_blocks().expect("nothing left to replay");
        assert_eq!(o.final_round, WINDOW_BLOCKS_ROUND + 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Review of #1722: when the peer serves an in-order PREFIX of a batch
    /// before a 404 far from the target, the prefix is applied and replay
    /// hands off at the last applied round (not discarded). 5 of 16 served.
    #[test]
    fn replay_applies_a_served_prefix_then_hands_off() {
        let (mut o, dir) = window_orchestrator(
            "prefix-handoff",
            BatchMode::ServePrefix(WINDOW_BLOCKS_ROUND + 5),
            100,
            None,
            |c| c.concurrency = 8,
        );
        o.run_replay_blocks().expect("prefix then hand-off");
        assert_eq!(o.final_round, WINDOW_BLOCKS_ROUND + 5);
        assert_eq!(
            o.replay_stopped_early,
            Some(ReplayStoppedEarly {
                stopped_at_round: WINDOW_BLOCKS_ROUND + 5,
                target_round: WINDOW_BLOCKS_ROUND + 101,
            })
        );
        assert!(o.progress.phase_progress > 0.0 && o.progress.phase_progress < 1.0);
        let ledger = crate::sqlite::SqliteLedger::open_with_prefix(&o.config.db_path).unwrap();
        assert_eq!(ledger.current_round().0, WINDOW_BLOCKS_ROUND + 5);
        drop(ledger);
        let _ = std::fs::remove_dir_all(&dir);

        // Same prefix but the missing round is near the target (a lagging
        // peer): the prefix is still applied, but it is a retryable error.
        let (mut o, dir) = window_orchestrator(
            "prefix-near-target",
            BatchMode::ServePrefix(WINDOW_BLOCKS_ROUND + 5),
            10,
            None,
            |c| c.concurrency = 8,
        );
        let e = o
            .run_replay_blocks()
            .expect_err("near the target: not a hand-off");
        assert!(matches!(e, AlgoError::NotFound(_)), "{e:?}");
        assert!(o.replay_stopped_early.is_none());
        let ledger = crate::sqlite::SqliteLedger::open_with_prefix(&o.config.db_path).unwrap();
        assert_eq!(ledger.current_round().0, WINDOW_BLOCKS_ROUND + 5);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Review of #1722: standalone `sync` with follow requested must not enter
    /// follow mode against the peer that just failed to serve blocks (it
    /// would retry every 500 ms forever) and must not exit success either:
    /// scripts would mistake it for caught up.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn run_with_follow_fails_loudly_when_peer_cannot_serve_blocks() {
        let (mut o, dir) = window_fixture(
            "follow-fails",
            BatchMode::Fail(not_served),
            100,
            None,
            |c| c.follow_after_sync = true,
        );
        let err = tokio::time::timeout(Duration::from_secs(120), o.run())
            .await
            .expect("follow mode must be skipped, not loop forever")
            .expect_err("a follow request that stopped early must be an error");
        let msg = err.to_string();
        assert!(
            msg.contains("stopped at round 1320: peer cannot serve blocks beyond"),
            "{msg}"
        );
        assert!(matches!(o.state, SyncState::Failed(_)), "{:?}", o.state);
        // Like every other post-import Err, the persisted resume marker is
        // left as is (not cleared, not terminal).
        let conn = o.open_db().unwrap();
        let persisted = restore_sync_state(&conn)
            .unwrap()
            .expect("resume marker must remain, as for other Err returns");
        assert!(!persisted.state.is_terminal(), "{:?}", persisted.state);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A node whose chain grows once the replay has reached its tip. Its first
    /// status after that and the first fetch of a new block fail, and the
    /// second new block has a payment of `amount`.
    struct GrowingBackend {
        window: Box<dyn SyncBackend>,
        amount: u64,
        cancel: CancellationToken,
        cancel_at: u64,
        polls: std::sync::atomic::AtomicU32,
        fetches: std::sync::atomic::AtomicU32,
    }

    const FOLLOWED_PAYEE: [u8; 32] = [3; 32];

    impl SyncBackend for GrowingBackend {
        fn download_catchpoint(
            &self,
            genesis_id: &str,
            round: u64,
            dest_path: &std::path::Path,
        ) -> Result<(), AlgoError> {
            self.window
                .download_catchpoint(genesis_id, round, dest_path)
        }
        fn fetch_block_raw(&self, round: u64) -> Result<(String, Vec<u8>, Vec<u8>), AlgoError> {
            self.window.fetch_block_raw(round)
        }
        fn fetch_block(&self, round: u64) -> Result<Block, AlgoError> {
            if self
                .fetches
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                == 0
            {
                return Err(not_served(1));
            }
            if round == self.cancel_at {
                self.cancel.cancel();
            }
            let mut block = self.window.fetch_block(round)?;
            if round == WINDOW_BLOCKS_ROUND + 3 {
                let mut stx = algo_types::SignedTransaction::default();
                stx.txn.txn_type = "pay".into();
                stx.txn.sender = algo_types::Address([1; 32]);
                stx.txn.receiver = algo_types::Address(FOLLOWED_PAYEE);
                stx.txn.amount = self.amount;
                stx.txn.fee = 1_000;
                stx.txn.first_valid = round.into();
                stx.txn.last_valid = round.into();
                block.payset.push(stx);
                block = crate::block_header::with_valid_payout_header(block);
            }
            Ok(block)
        }
        fn fetch_block_range(
            &self,
            start: u64,
            end: u64,
            concurrency: usize,
            cancel: &CancellationToken,
        ) -> BatchFetch {
            self.window
                .fetch_block_range(start, end, concurrency, cancel)
        }
        fn get_current_round(&self) -> Result<u64, AlgoError> {
            match self.polls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) {
                0 | 2 => Ok(WINDOW_BLOCKS_ROUND + 1),
                1 => Err(not_served(1)),
                _ => Ok(WINDOW_BLOCKS_ROUND + 4),
            }
        }
        fn discover_catchpoint(&self) -> Result<Option<String>, AlgoError> {
            self.window.discover_catchpoint()
        }
    }

    /// `sync --catchpoint <label> --follow` until `cancel_at` is applied, with
    /// `--compare` and `--trie` or without. Returns the outcome, the round of
    /// the ledger and what [`FOLLOWED_PAYEE`] has.
    async fn follow(
        tag: &str,
        amount: u64,
        cancel_at: u64,
        compare_and_trie: bool,
    ) -> (Result<SyncResult, AlgoError>, u64, u64) {
        let (mut o, dir) = window_fixture(tag, BatchMode::Serve, 0, None, |c| {
            c.follow_after_sync = true;
            c.compare_mode = compare_and_trie;
            c.trie_path = compare_and_trie.then(|| "trie".into());
        });
        let cancel = CancellationToken::new();
        o.set_cancel(cancel.clone());
        o.backend = Box::new(GrowingBackend {
            window: std::mem::replace(&mut o.backend, Box::new(NoopBackend)),
            amount,
            cancel,
            cancel_at,
            polls: Default::default(),
            fetches: Default::default(),
        });
        let result = tokio::time::timeout(Duration::from_secs(120), o.run())
            .await
            .expect("follow mode ends when it is cancelled");
        assert_eq!(
            matches!(o.state, SyncState::Complete),
            result.is_ok(),
            "{:?}",
            o.state
        );
        let mut ledger = crate::sqlite::SqliteLedger::open_with_prefix(&o.config.db_path).unwrap();
        if compare_and_trie {
            ledger.load_trie().unwrap();
            let kept = ledger.trie_root().unwrap();
            let conn = o.open_db().unwrap();
            assert!(conn.execute("DELETE FROM accounthashes", []).unwrap() > 0);
            ledger.load_trie().unwrap();
            let rebuilt = ledger.trie_root().unwrap();
            assert_eq!(kept, rebuilt, "the trie is that of the accounts");
        }
        let payee = ledger.get_account(&algo_types::Address(FOLLOWED_PAYEE));
        let out = (
            result,
            ledger.current_round().0,
            payee.map_or(0, |a| a.micro_algos),
        );
        let _ = std::fs::remove_dir_all(&dir);
        out
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn follow_mode_applies_new_blocks_until_it_is_cancelled() {
        let mut runs = tokio::task::JoinSet::new();
        for compare_and_trie in [false, true] {
            // Cancelled at the tip, and with a block still to come.
            for last in [WINDOW_BLOCKS_ROUND + 4, WINDOW_BLOCKS_ROUND + 3] {
                runs.spawn(async move {
                    let tag = format!("follow-{compare_and_trie}-{last}");
                    let (result, round, paid) = follow(&tag, 250_000, last, compare_and_trie).await;
                    let result = result.expect("a cancelled follow is a success");
                    assert_eq!((result.final_round, round), (last, last));
                    // With the 320 blocks up to the catchpoint.
                    assert_eq!(result.blocks_replayed, last - 1000);
                    assert_eq!(paid, 250_000);
                });
            }
        }
        while let Some(run) = runs.join_next().await {
            run.unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn follow_mode_ends_at_a_block_that_does_not_apply() {
        let bad = |compare_and_trie| async move {
            let tag = format!("follow-bad-{compare_and_trie}");
            let (result, round, paid) =
                follow(&tag, u64::MAX / 2, u64::MAX, compare_and_trie).await;
            let error = result.unwrap_err().to_string();
            assert!(
                error.contains("follow mode: block apply failed at round 1323"),
                "{error}"
            );
            assert_eq!((round, paid), (WINDOW_BLOCKS_ROUND + 2, 0));
        };
        let (plain, compared) = tokio::join!(tokio::spawn(bad(false)), tokio::spawn(bad(true)));
        plain.and(compared).unwrap();
    }

    /// What the replay says of a stored block that is gone, damaged or does
    /// not apply, and of a block file that is behind the ledger. The ledger
    /// stays at the last round that is good.
    #[test]
    fn replay_stops_at_a_damaged_block_store() {
        let unfunded = |o: &SyncOrchestrator| {
            let mut block = o.backend.fetch_block(1100).unwrap();
            let mut stx = algo_types::SignedTransaction::default();
            stx.txn.txn_type = "pay".into();
            stx.txn.sender = algo_types::Address([9; 32]);
            stx.txn.fee = 1_000;
            stx.txn.first_valid = 1100.into();
            stx.txn.last_valid = 1100.into();
            block.payset.push(stx);
            algo_codec::encode_block(&crate::block_header::with_valid_payout_header(block)).unwrap()
        };
        type Damage<'a> = &'a dyn Fn(&SyncOrchestrator) -> Option<Vec<u8>>;
        let cases: [(&str, u64, Damage, &str, u64); 4] = [
            (
                "gone",
                1100,
                &|_| None,
                "lookback window incomplete: block 1100 is not stored, cannot advance the \
                 ledger from round 1000 to the catchpoint round 1320",
                1099,
            ),
            (
                "damaged",
                1100,
                &|_| Some(vec![0x81]),
                "decode stored lookback block 1100: ",
                1099,
            ),
            (
                "unfunded",
                1100,
                &|o| Some(unfunded(o)),
                "lookback-window replay failed at round 1100: ",
                1099,
            ),
            // Without the payment of round 1001 the one of 1321 fails.
            (
                "unpaid",
                1001,
                &|o| {
                    let mut block = o.backend.fetch_block(1001).unwrap();
                    block.payset.clear();
                    let block = crate::block_header::with_valid_payout_header(block);
                    Some(algo_codec::encode_block(&block).unwrap())
                },
                "block replay failed at round 1321: ",
                1320,
            ),
        ];
        for (name, at, damage, want, last) in cases {
            let tag = format!("damage-{name}");
            let (mut o, dir) = window_orchestrator(&tag, BatchMode::Serve, 0, None, |_| {});
            let conn = o.open_db().unwrap();
            let changed = match damage(&o) {
                None => conn.execute("DELETE FROM blockdb.blocks WHERE rnd = ?1", [at as i64]),
                Some(data) => conn.execute(
                    "UPDATE blockdb.blocks SET blkdata = ?2 WHERE rnd = ?1",
                    rusqlite::params![at as i64, data],
                ),
            };
            assert_eq!(changed.unwrap(), 1);
            drop(conn);
            let error = o.run_replay_blocks().unwrap_err().to_string();
            assert!(error.contains(want), "{name}: {error}");
            let ledger = crate::sqlite::SqliteLedger::open_with_prefix(&o.config.db_path).unwrap();
            assert_eq!(ledger.current_round().0, last, "{name}");
            let _ = std::fs::remove_dir_all(&dir);
        }

        // The ledger was at 1321 when it was stopped, and there are only
        // headers from some round on, as after an import.
        for (from, want) in [
            (1321, "tracker at round 1321 but blockdb.blocks max is 1320"),
            (0, "tracker_round=1321 and an empty blockdb"),
        ] {
            let tag = format!("behind-{from}");
            let (mut o, dir) = window_orchestrator(&tag, BatchMode::Serve, 0, None, |_| {});
            o.run_replay_blocks().unwrap();
            let conn = o.open_db().unwrap();
            conn.execute(
                "UPDATE blockdb.blocks SET blkdata = x'' WHERE rnd >= ?1",
                [from],
            )
            .unwrap();
            drop(conn);
            o.state = SyncState::DownloadingLookback;
            let error = o.run_replay_blocks().unwrap_err().to_string();
            assert!(error.contains(want), "{error}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The live-catchup path (`follow_after_sync == false`) keeps the Ok
    /// hand-off and carries the stop in the result.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn run_without_follow_hands_off_ok_and_reports_stop() {
        let (mut o, dir) = window_fixture(
            "no-follow-handoff",
            BatchMode::Fail(not_served),
            100,
            None,
            |_| {},
        );
        let result = o.run().await.expect("hand-off is not a failure");
        assert_eq!(result.final_round, WINDOW_BLOCKS_ROUND);
        let stop = result.stopped_early.expect("result must report the stop");
        assert_eq!(stop.stopped_at_round, WINDOW_BLOCKS_ROUND);
        assert_eq!(stop.target_round, WINDOW_BLOCKS_ROUND + 101);
        assert!(stop.to_string().contains("peer cannot serve blocks beyond"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #1725: a non-404 failure after a served prefix must (1) apply the
    /// prefix, so a retry does not re-fetch it, and (2) surface with its
    /// original error class, not be flattened into `AlgoError::Ledger`.
    #[test]
    fn replay_applies_the_prefix_before_a_non_404_failure_and_keeps_its_class() {
        fn reset(_: u64) -> AlgoError {
            AlgoError::Network {
                message: "connection reset".into(),
            }
        }
        let (mut o, dir) = window_orchestrator(
            "prefix-then-network",
            BatchMode::PrefixThenFail(WINDOW_BLOCKS_ROUND + 5, reset),
            100,
            None,
            |c| c.concurrency = 8,
        );
        let e = o
            .run_replay_blocks()
            .expect_err("a transient failure is not a hand-off");
        assert!(matches!(e, AlgoError::Network { .. }), "{e:?}");
        assert!(o.replay_stopped_early.is_none());
        // Issue #2660: it surfaces only after go's `catchupRetryLimit`
        // attempts at round 1326 (the first range call already counts).
        assert_eq!(RANGE_CALLS.with(|c| c.get()), REPLAY_FETCH_RETRY_LIMIT);
        assert_eq!(o.final_round, WINDOW_BLOCKS_ROUND + 5);
        assert_eq!(o.blocks_replayed, 5);
        let ledger = crate::sqlite::SqliteLedger::open_with_prefix(&o.config.db_path).unwrap();
        assert_eq!(ledger.current_round().0, WINDOW_BLOCKS_ROUND + 5);
        drop(ledger);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The error the mainnet soak's REST catchup peer produced for one round
    /// (issue #2660, run 46267453051): a transient `404 page not found` from
    /// `/v2/blocks` plus an HTTP 429 from the `/v1` block-service fallback,
    /// which `RotatingBlockSource` classes as `Network`.
    fn rate_limited(_: u64) -> AlgoError {
        AlgoError::Network {
            message: "block 1326: REST /v2/blocks failed (not found: GET \
                      /v2/blocks/1326?format=msgpack: 404 page not found); /v1 \
                      block-service fallback failed (unexpected HTTP status 429)"
                .into(),
        }
    }

    /// Issue #2660 (nightly mainnet soak 2026-11-29): after a verified
    /// cutover the replay applied a served prefix, then ONE transient fetch
    /// failure of the next round failed the whole live catchpoint catchup,
    /// although the very next request would have served it. go never fails a
    /// catchup on one failed block fetch: every block go downloads is
    /// retried with the failing peer ranked down (`catchup/service.go`
    /// `fetchAndWrite`, up to `catchupRetryLimit` = 500 attempts per round,
    /// for the rounds after the catchpoint; `catchpointService.go`
    /// `fetchBlock` for the rounds it downloads). The replay must retry the
    /// failed round from where the served prefix ended and finish.
    #[test]
    fn replay_retries_a_transient_fetch_failure_instead_of_failing_the_catchup() {
        let (mut o, dir) = window_orchestrator(
            "flaky-prefix-retried",
            BatchMode::FlakyPrefix {
                last: WINDOW_BLOCKS_ROUND + 5,
                make: rate_limited,
                failing_calls: 3,
            },
            100,
            None,
            |c| c.concurrency = 8,
        );
        o.run_replay_blocks()
            .expect("a transient fetch failure must be retried, not fail the catchup");
        assert!(o.replay_stopped_early.is_none());
        // The tip is `spend_round + tip_extra` = 1321 + 100.
        let target = WINDOW_BLOCKS_ROUND + 1 + 100;
        assert_eq!(o.final_round, target);
        // 1 first attempt + 2 failed retries + the batches after them.
        assert!(RANGE_CALLS.with(|c| c.get()) > 3);
        let ledger = crate::sqlite::SqliteLedger::open_with_prefix(&o.config.db_path).unwrap();
        assert_eq!(ledger.current_round().0, target);
        drop(ledger);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Ctrl+C landing during the FINAL apply (the last batch is fully served
    /// and applied, `batch_end == target_round`) must not turn an already
    /// complete replay into a cancellation error. The progress callback fires
    /// right after the target round is applied, which is where the shutdown
    /// is injected.
    #[test]
    fn cancel_during_the_final_apply_does_not_fail_a_complete_replay() {
        let token = CancellationToken::new();
        let (mut o, dir) =
            window_orchestrator("cancel-final-apply", BatchMode::Serve, 3, None, |_| {});
        o.set_cancel(token.clone());
        o.set_progress_callback(Box::new(move |p| {
            if p.phase_detail.starts_with("replayed") && p.phase_progress >= 1.0 {
                token.cancel();
            }
        }));
        o.run_replay_blocks()
            .expect("a completed replay stays completed");
        assert_eq!(o.final_round, WINDOW_BLOCKS_ROUND + 4);
        assert!(o.replay_stopped_early.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A fully served batch that also carries a `NotFound` error is not a
    /// shortfall: it must not be recorded as a hand-off.
    #[test]
    fn a_not_found_with_a_fully_served_batch_is_not_a_handoff() {
        let (mut o, dir) = window_orchestrator(
            "complete-with-not-found",
            BatchMode::CompleteWithError(not_served),
            100,
            None,
            |_| {},
        );
        let e = o.run_replay_blocks().expect_err("loud, not a hand-off");
        assert!(matches!(e, AlgoError::NotFound(_)), "{e:?}");
        assert!(o.replay_stopped_early.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #1724: the orchestrator's token reaches the backend's range
    /// fetch, and a cancellation observed there is reported as a
    /// cancellation, never as a hand-off or the backend's own error.
    #[test]
    fn replay_passes_its_cancel_token_to_the_range_fetch() {
        RANGE_SAW_CANCEL.with(|c| c.set(false));
        let token = CancellationToken::new();
        let (mut o, dir) = window_orchestrator(
            "range-sees-cancel",
            BatchMode::Fail(not_served),
            100,
            Some(token.clone()),
            |_| {},
        );
        o.set_cancel(token);
        let err = o.run_replay_blocks().expect_err("cancelled");
        assert!(
            RANGE_SAW_CANCEL.with(|c| c.get()),
            "backend never saw the orchestrator's cancellation"
        );
        assert!(err.to_string().contains("cancelled"), "{err:?}");
        assert!(o.replay_stopped_early.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #1725: the hand-off lag threshold is configurable.
    #[test]
    fn handoff_min_lag_rounds_is_configurable() {
        // 10 rounds behind: an error at the default (64), a hand-off at 8.
        let (mut o, dir) = window_orchestrator(
            "lag-configured",
            BatchMode::Fail(not_served),
            10,
            None,
            |c| c.handoff_min_lag_rounds = 8,
        );
        o.run_replay_blocks().expect("10 >= 8 hands off");
        assert!(o.replay_stopped_early.is_some());
        let _ = std::fs::remove_dir_all(&dir);

        let (mut o, dir) = window_orchestrator(
            "lag-configured-strict",
            BatchMode::Fail(not_served),
            200,
            None,
            |c| c.handoff_min_lag_rounds = 500,
        );
        let e = o.run_replay_blocks().expect_err("200 < 500 stays an error");
        assert!(matches!(e, AlgoError::NotFound(_)), "{e:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A shutdown that lands while a SHORT prefix comes back (no fetch error)
    /// is a cancellation, not a hand-off: it must not be recorded as
    /// `stopped_early` (which would surface as exit 3 / StoppedShort).
    #[test]
    fn cancel_during_a_short_prefix_batch_is_a_cancellation_not_a_handoff() {
        let token = CancellationToken::new();
        let (mut o, dir) = window_orchestrator(
            "cancel-during-prefix",
            BatchMode::ServePrefix(WINDOW_BLOCKS_ROUND + 5),
            100,
            Some(token.clone()),
            |c| c.concurrency = 8,
        );
        o.set_cancel(token);
        let err = o.run_replay_blocks().expect_err("cancelled");
        assert!(err.to_string().contains("cancelled"), "{err:?}");
        assert!(
            o.replay_stopped_early.is_none(),
            "a cancellation must not be reported as a hand-off"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_handoff_min_lag_rounds_uses_the_default_unless_overridden() {
        assert_eq!(parse_handoff_min_lag_rounds(None), 64);
        assert_eq!(parse_handoff_min_lag_rounds(Some("")), 64);
        assert_eq!(parse_handoff_min_lag_rounds(Some("not a number")), 64);
        assert_eq!(parse_handoff_min_lag_rounds(Some("-3")), 64);
        assert_eq!(parse_handoff_min_lag_rounds(Some(" 128 ")), 128);
        assert_eq!(parse_handoff_min_lag_rounds(Some("0")), 0);
    }

    /// Review of #1722: `target_round` comes from the status endpoint and the
    /// block peer can lag it by a few rounds. A `NotFound` fewer than
    /// `HANDOFF_MIN_LAG_ROUNDS` behind the target stays a (retryable) error; farther away it is a
    /// genuine "cannot serve old rounds" hand-off, by a fixed round count.
    #[test]
    fn replay_not_found_near_the_target_is_an_error_but_far_from_it_hands_off() {
        // batch_start = 1321, target = 1321 + tip_extra: hand off iff
        // tip_extra >= HANDOFF_MIN_LAG_ROUNDS (64), independent of concurrency.
        for (tip_extra, hands_off) in [(2u64, false), (63, false), (64, true), (200, true)] {
            let (mut o, dir) = window_orchestrator(
                &format!("lag-{tip_extra}"),
                BatchMode::Fail(not_served),
                tip_extra,
                None,
                |_| {},
            );
            let r = o.run_replay_blocks();
            if hands_off {
                r.unwrap_or_else(|e| panic!("tip_extra {tip_extra} must hand off: {e:?}"));
                assert!(o.replay_stopped_early.is_some());
            } else {
                let e = r.expect_err(&format!("tip_extra {tip_extra} must stay an error"));
                assert!(matches!(e, AlgoError::NotFound(_)), "{e:?}");
                assert!(o.replay_stopped_early.is_none());
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Issue #1654: the post-sync WAL checkpoint must run cleanly against a
    /// real tracker + block database pair (both pragmas return three
    /// columns) and leave the WALs reset.
    #[test]
    fn post_sync_wal_checkpoint_runs_and_truncates_the_wal() {
        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-wal-checkpoint-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let orchestrator = SyncOrchestrator::new(test_config(dir.join("ledger"), 1));
        {
            let conn = orchestrator.open_db().unwrap();
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS t (x INTEGER); INSERT INTO t VALUES (1);
                 CREATE TABLE IF NOT EXISTS blockdb.u (x INTEGER); INSERT INTO blockdb.u VALUES (1);",
            )
            .unwrap();
        }
        orchestrator.checkpoint_wal_after_sync();
        let conn = orchestrator.open_db().unwrap();
        let (busy, log, _): (i64, i64, i64) = conn
            .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap();
        assert_eq!((busy, log), (0, 0), "WAL must already be reset");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #1654 (the failure-path half): if the lookback phase never
    /// runs or fails after verify, a go-shaped catchpoint's ledger must not
    /// claim `catchpoint_round` -- its account state is at `balances_round`.
    /// Also pins the state-round marker: present only for algod-rust-exported
    /// files that ask for it.
    #[test]
    fn go_shaped_catchpoint_is_not_relabeled_when_lookback_never_runs() {
        use crate::catchpoint::writer::{export_catchpoint_file, ExportOptions};

        const BALANCES_ROUND: u64 = 1000;
        const BLOCKS_ROUND: u64 = BALANCES_ROUND + 320;
        const PAYER: [u8; 32] = [1u8; 32];

        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-go-no-relabel-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let src = window_source_db(PAYER, 10_000_000);
        let go_path = dir.join("go-shaped.tar.gz");
        let export_result = export_catchpoint_file(
            &src,
            &go_path,
            &ExportOptions {
                balances_round: BALANCES_ROUND,
                blocks_round: BLOCKS_ROUND,
                block_header_digest: [7u8; 32],
                ..Default::default()
            },
        )
        .unwrap();
        let rust_path = dir.join("rust-exported.tar.gz");
        export_catchpoint_file(
            &src,
            &rust_path,
            &ExportOptions {
                balances_round: BALANCES_ROUND,
                blocks_round: BLOCKS_ROUND,
                block_header_digest: [7u8; 32],
                state_round: Some(BLOCKS_ROUND),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            crate::catchpoint::parser::open(&go_path)
                .unwrap()
                .state_round_marker()
                .unwrap(),
            None,
            "a file written with go's exact entry set has no marker"
        );
        assert_eq!(
            crate::catchpoint::parser::open(&rust_path)
                .unwrap()
                .state_round_marker()
                .unwrap(),
            Some(BLOCKS_ROUND)
        );

        let mut config = test_config(dir.join("ledger"), 1);
        config.catchpoint_label = Some(export_result.label.clone());
        let mut orchestrator = SyncOrchestrator::with_backend(
            config,
            WindowBackend {
                source_file: go_path,
                payer: PAYER,
                receiver: [2u8; 32],
                window_round: BALANCES_ROUND + 1,
                spend_round: BLOCKS_ROUND + 1,
                status_not_found: false,
                batch_mode: BatchMode::Serve,
                tip_extra: 0,
                cancel_on_fetch: None,
            },
        );
        orchestrator.run_download_ledger().unwrap();
        orchestrator.run_import_ledger().unwrap();
        assert_eq!(orchestrator.embedded_state_round, None);
        orchestrator.run_verify_ledger().unwrap();

        let reopened = crate::sqlite::SqliteLedger::open_with_prefix(&orchestrator.config.db_path)
            .expect("reopen the ledger exactly as reload_ledger does");
        assert_eq!(
            reopened.current_round().0,
            BALANCES_ROUND,
            "without the lookback window replayed the ledger must still report              balances_round, not claim catchpoint_round"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// TDD for issue #1633: a catchpoint import's cutover must not leave the
    /// on-disk ledger observably at the new round when the subsequent
    /// verification of that same data fails.
    ///
    /// Before the fix, `run_import_ledger`'s `atomic_cutover` unconditionally
    /// dropped whatever live tables existed and stamped `acctrounds` with
    /// the new round; if `run_verify_ledger` then failed (as it did against
    /// real mainnet data — issue #1636), that stamp was never reverted, so
    /// `SqliteLedger::last_committed_round()` (what `GET /v2/status` reads)
    /// permanently reported the new, as-it-turns-out-unverified round even
    /// though the live-catchup caller's cached `current_round` correctly
    /// never adopted it — the exact split-brain #1633 describes.
    ///
    /// This test deliberately corrupts `block_header_digest` between import
    /// and verify (the simplest deterministic way to make an otherwise-valid
    /// import fail label verification without needing genuinely corrupted
    /// catchpoint bytes) and asserts that after the failed verify:
    /// 1. `run_verify_ledger` returns `Err`.
    /// 2. `acctrounds('acctbase')` is back at the pre-catchup round, not the
    ///    new one.
    /// 3. The pre-catchup `accountbase` row is restored verbatim.
    #[test]
    fn failed_verify_rolls_back_cutover_to_pre_catchup_round() {
        use crate::catchpoint::writer::{export_catchpoint_file, ExportOptions};

        const OLD_ROUND: i64 = 42;
        const NEW_BALANCES_ROUND: u64 = 500;
        const BLOCK_DIGEST: [u8; 32] = [7u8; 32];

        let dir = std::env::temp_dir().join(format!(
            "algo-ledger-sync-test-verify-rollback-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // Build a minimal source ledger to export as the "new" catchpoint.
        let src = Connection::open_in_memory().unwrap();
        src.execute_batch(
            "CREATE TABLE accountbase (
                addrid INTEGER PRIMARY KEY NOT NULL,
                address BLOB NOT NULL,
                data BLOB,
                normalizedonlinebalance INTEGER
            );
            CREATE TABLE resources (
                addrid INTEGER NOT NULL, aidx INTEGER NOT NULL,
                data BLOB NOT NULL, ctype INTEGER NOT NULL DEFAULT -1,
                PRIMARY KEY (addrid, aidx)
            ) WITHOUT ROWID;
            CREATE TABLE kvstore (key BLOB PRIMARY KEY, value BLOB);
            CREATE TABLE onlineaccounts (
                address BLOB NOT NULL, updround INTEGER NOT NULL,
                normalizedonlinebalance INTEGER NOT NULL, votelastvalid INTEGER NOT NULL,
                data BLOB NOT NULL, PRIMARY KEY (address, updround)
            );
            CREATE TABLE onlineroundparamstail (rnd INTEGER PRIMARY KEY NOT NULL, data BLOB NOT NULL);
            CREATE TABLE stateproofverification (
                lastattestedround INTEGER PRIMARY KEY NOT NULL,
                verificationcontext BLOB NOT NULL
            );
            CREATE TABLE accounttotals (
                id TEXT PRIMARY KEY, online INTEGER, onlinerewardunits INTEGER,
                offline INTEGER, offlinerewardunits INTEGER,
                notparticipating INTEGER, notparticipatingrewardunits INTEGER,
                rewardslevel INTEGER
            );",
        )
        .unwrap();
        src.execute(
            "INSERT INTO accounttotals VALUES('', 0, 0, 0, 0, 0, 0, 0)",
            [],
        )
        .unwrap();

        let catchpoint_path = dir.join("source-catchpoint.tar.gz");
        let export_options = ExportOptions {
            balances_round: NEW_BALANCES_ROUND,
            blocks_round: NEW_BALANCES_ROUND,
            block_header_digest: BLOCK_DIGEST,
            ..Default::default()
        };
        let export_result =
            export_catchpoint_file(&src, &catchpoint_path, &export_options).unwrap();

        let db_path = dir.join("ledger");
        let mut config = test_config(db_path, 1);
        config.catchpoint_label = Some(export_result.label.clone());

        let mut orchestrator = SyncOrchestrator::with_backend(
            config,
            FakeFileCopyBackend {
                source_file: catchpoint_path,
            },
        );

        // Seed the destination ledger with pre-existing, already-committed
        // state at OLD_ROUND — simulating a live participate node that has
        // real state before a catchpoint catchup attempt is ever made.
        {
            let conn = orchestrator.open_db().unwrap();
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS acctrounds (id TEXT PRIMARY KEY, rnd INTEGER);
                 CREATE TABLE IF NOT EXISTS accountbase (
                     addrid INTEGER PRIMARY KEY NOT NULL,
                     address BLOB NOT NULL,
                     data BLOB,
                     normalizedonlinebalance INTEGER
                 );",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO acctrounds(id, rnd) VALUES('acctbase', ?1)",
                rusqlite::params![OLD_ROUND],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO accountbase(addrid, address, data, normalizedonlinebalance) \
                 VALUES(1, X'AA', X'BB', 0)",
                [],
            )
            .unwrap();
        }

        orchestrator.run_download_ledger().unwrap();
        orchestrator.run_import_ledger().unwrap();
        assert_eq!(orchestrator.balances_round, Some(NEW_BALANCES_ROUND));

        // Deliberately corrupt the digest verify will reconstruct the label
        // against, so the otherwise-valid imported data fails verification —
        // the simplest deterministic stand-in for issue #1636's real
        // corrupted-download/wrong-hash failure mode.
        orchestrator.block_header_digest = Some([0xffu8; 32]);

        let verify_err = orchestrator.run_verify_ledger();
        assert!(
            verify_err.is_err(),
            "verify must fail after the digest was corrupted"
        );

        // The externally-observable round must be back at OLD_ROUND, not
        // NEW_BALANCES_ROUND — this is the split-brain #1633 describes.
        let conn = orchestrator.open_db().unwrap();
        let rnd: i64 = conn
            .query_row(
                "SELECT rnd FROM acctrounds WHERE id = 'acctbase'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(
            rnd, OLD_ROUND,
            "acctrounds must be rolled back to the pre-catchup round after a failed verify"
        );

        // The pre-catchup accountbase row must be restored verbatim.
        let (addr, data): (Vec<u8>, Vec<u8>) = conn
            .query_row(
                "SELECT address, data FROM accountbase WHERE addrid = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(addr, vec![0xAA]);
        assert_eq!(data, vec![0xBB]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Issue #2082: a served file whose header label is internally
    /// consistent but differs from the REQUESTED label must be rejected
    /// (go: `catchpoint hash mismatch`) before any ledger state is touched.
    #[test]
    fn import_rejects_file_whose_label_differs_from_requested_label() {
        use crate::catchpoint::writer::{export_catchpoint_file, ExportOptions};

        let dir = tempfile::tempdir().unwrap();
        let src = Connection::open_in_memory().unwrap();
        src.execute_batch(
            "CREATE TABLE accountbase (addrid INTEGER PRIMARY KEY NOT NULL, address BLOB NOT NULL, data BLOB, normalizedonlinebalance INTEGER);
            CREATE TABLE resources (addrid INTEGER NOT NULL, aidx INTEGER NOT NULL, data BLOB NOT NULL, ctype INTEGER NOT NULL DEFAULT -1, PRIMARY KEY (addrid, aidx)) WITHOUT ROWID;
            CREATE TABLE kvstore (key BLOB PRIMARY KEY, value BLOB);
            CREATE TABLE onlineaccounts (address BLOB NOT NULL, updround INTEGER NOT NULL, normalizedonlinebalance INTEGER NOT NULL, votelastvalid INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY (address, updround));
            CREATE TABLE onlineroundparamstail (rnd INTEGER PRIMARY KEY NOT NULL, data BLOB NOT NULL);
            CREATE TABLE stateproofverification (lastattestedround INTEGER PRIMARY KEY NOT NULL, verificationcontext BLOB NOT NULL);
            CREATE TABLE accounttotals (id TEXT PRIMARY KEY, online INTEGER, onlinerewardunits INTEGER, offline INTEGER, offlinerewardunits INTEGER, notparticipating INTEGER, notparticipatingrewardunits INTEGER, rewardslevel INTEGER);
            INSERT INTO accounttotals VALUES('', 0, 0, 0, 0, 0, 0, 0);",
        )
        .unwrap();
        let catchpoint_path = dir.path().join("source-catchpoint.tar.gz");
        let export_result = export_catchpoint_file(
            &src,
            &catchpoint_path,
            &ExportOptions {
                balances_round: 500,
                blocks_round: 500,
                block_header_digest: [7u8; 32],
                ..Default::default()
            },
        )
        .unwrap();

        // Same round, different (still well-formed) hash part.
        let (round, hash) = export_result.label.split_once('#').unwrap();
        let first = if hash.starts_with('A') { 'B' } else { 'A' };
        let requested = format!("{round}#{first}{}", &hash[1..]);
        assert_ne!(requested, export_result.label);

        let mut config = test_config(dir.path().join("ledger"), 1);
        config.catchpoint_label = Some(requested.clone());
        let mut orchestrator = SyncOrchestrator::with_backend(
            config,
            FakeFileCopyBackend {
                source_file: catchpoint_path,
            },
        );
        // Issue #2084: rejected already in the download phase, before import,
        // and the rejected file is removed.
        let err = orchestrator.run_download_ledger().unwrap_err().to_string();
        assert!(err.contains("catchpoint hash mismatch"), "{err}");
        assert!(
            err.contains(&requested) && err.contains(&export_result.label),
            "{err}"
        );
        assert!(orchestrator.catchpoint_file_path.is_none());
        assert!(!dir
            .path()
            .join(format!("catchpoint-{round}.tar.gz"))
            .exists());
        // The import-phase check remains as defence in depth.
        let err = orchestrator.run_import_ledger().unwrap_err().to_string();
        assert!(err.contains("no catchpoint file path"), "{err}");
        assert!(orchestrator.cutover_backup.is_none());
        // Rejected before touching the ledger: no imported state at all.
        let conn = orchestrator.open_db().unwrap();
        let n = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap_or(0) };
        assert_eq!(n("SELECT count(*) FROM accountbase"), 0);
        assert_eq!(
            n("SELECT count(*) FROM catchpointstate WHERE id = 'catchpointCatchupLabel'"),
            0
        );
    }

    /// Issue #2082: with no requested label known the check fails closed,
    /// and with one known it compares parsed values (whitespace-tolerant).
    #[test]
    fn label_check_fails_closed_and_compares_parsed_values() {
        let dir = tempfile::tempdir().unwrap();
        let mut o = SyncOrchestrator::with_backend(
            test_config(dir.path().join("ledger"), 1),
            FakeFileCopyBackend {
                source_file: dir.path().join("none"),
            },
        );
        let label = format!("500#{}", "A".repeat(52));
        let err = o.check_label_matches_requested(&label, "file label");
        assert!(err.unwrap_err().to_string().contains("no requested"));
        o.resolved_label = Some(format!(" {label} "));
        o.check_label_matches_requested(&label, "file label")
            .unwrap();
        let other = format!("500#B{}", "A".repeat(51));
        let e = o.check_label_matches_requested(&other, "file label");
        assert!(e
            .unwrap_err()
            .to_string()
            .contains("catchpoint hash mismatch"));
    }

    /// Issue #2082: a cross-process resume at the verify phase (no in-memory
    /// cutover backup) whose requested label differs from the verified file
    /// must fail and stop the resume marker from naming the rejected file, so
    /// a rerun re-downloads. The marker still records the cutover (the
    /// imported data is live): it is not dropped (issue #2121).
    #[test]
    fn resumed_verify_rejects_requested_label_mismatch_and_drops_the_file_from_the_marker() {
        use crate::catchpoint::writer::{export_catchpoint_file, ExportOptions};

        let dir = tempfile::tempdir().unwrap();
        let src = Connection::open_in_memory().unwrap();
        src.execute_batch(
            "CREATE TABLE accountbase (addrid INTEGER PRIMARY KEY NOT NULL, address BLOB NOT NULL, data BLOB, normalizedonlinebalance INTEGER);
            CREATE TABLE resources (addrid INTEGER NOT NULL, aidx INTEGER NOT NULL, data BLOB NOT NULL, ctype INTEGER NOT NULL DEFAULT -1, PRIMARY KEY (addrid, aidx)) WITHOUT ROWID;
            CREATE TABLE kvstore (key BLOB PRIMARY KEY, value BLOB);
            CREATE TABLE onlineaccounts (address BLOB NOT NULL, updround INTEGER NOT NULL, normalizedonlinebalance INTEGER NOT NULL, votelastvalid INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY (address, updround));
            CREATE TABLE onlineroundparamstail (rnd INTEGER PRIMARY KEY NOT NULL, data BLOB NOT NULL);
            CREATE TABLE stateproofverification (lastattestedround INTEGER PRIMARY KEY NOT NULL, verificationcontext BLOB NOT NULL);
            CREATE TABLE accounttotals (id TEXT PRIMARY KEY, online INTEGER, onlinerewardunits INTEGER, offline INTEGER, offlinerewardunits INTEGER, notparticipating INTEGER, notparticipatingrewardunits INTEGER, rewardslevel INTEGER);
            INSERT INTO accounttotals VALUES('', 0, 0, 0, 0, 0, 0, 0);",
        )
        .unwrap();
        let path = dir.path().join("source-catchpoint.tar.gz");
        let exported = export_catchpoint_file(
            &src,
            &path,
            &ExportOptions {
                balances_round: 500,
                blocks_round: 500,
                block_header_digest: [7u8; 32],
                ..Default::default()
            },
        )
        .unwrap();
        let mut config = test_config(dir.path().join("ledger"), 1);
        config.catchpoint_label = Some(exported.label.clone());
        let mut o =
            SyncOrchestrator::with_backend(config, FakeFileCopyBackend { source_file: path });
        o.run_download_ledger().unwrap();
        o.run_import_ledger().unwrap();
        // Simulate a new process: no in-memory backup, a different requested label.
        o.cutover_backup = None;
        let (round, hash) = exported.label.split_once('#').unwrap();
        let first = if hash.starts_with('A') { 'B' } else { 'A' };
        o.config.catchpoint_label = Some(format!("{round}#{first}{}", &hash[1..]));
        let conn = o.open_db().unwrap();
        persist_sync_state(
            &conn,
            &SyncState::ImportingLedger,
            Some(&exported.label),
            Some(500),
            None,
        )
        .unwrap();
        let err = o.run_verify_ledger().unwrap_err().to_string();
        assert!(
            err.contains("catchpoint hash mismatch") && err.contains("calculated"),
            "{err}"
        );
        let marker = restore_sync_state(&conn)
            .unwrap()
            .expect("the live cutover must stay recorded");
        assert_eq!(marker.state, SyncState::ImportingLedger);
        assert_eq!(
            marker.catchpoint_file, None,
            "the rejected file must not be named"
        );
    }

    #[test]
    fn account_balance_sums_by_status_match_a_serial_scan_on_file_db() {
        let dir = tempfile::tempdir().unwrap();
        let conn = Connection::open(dir.path().join("t.sqlite")).unwrap();
        conn.execute_batch(
            "CREATE TABLE accountbase (addrid INTEGER PRIMARY KEY, address BLOB, data BLOB);",
        )
        .unwrap();
        let (mut on, mut off, mut np) = (0i64, 0i64, 0i64);
        for i in 0..2000i64 {
            let status = (i % 3) as u64;
            let micro = (i as u64) * 1_000 + 7;
            match status {
                0 => off += micro as i64,
                1 => on += micro as i64,
                _ => np += micro as i64,
            }
            let v = rmpv::Value::Map(vec![
                (rmpv::Value::from("a"), rmpv::Value::from(status)),
                (rmpv::Value::from("b"), rmpv::Value::from(micro)),
            ]);
            let mut buf = Vec::new();
            rmpv::encode::write_value(&mut buf, &v).unwrap();
            // Sparse rowids exercise the range split.
            conn.execute(
                "INSERT INTO accountbase(addrid, address, data) VALUES (?1, x'00', ?2)",
                rusqlite::params![i * 7 + 3, buf],
            )
            .unwrap();
        }
        // One NULL-data row and one non-map blob must be ignored.
        conn.execute(
            "INSERT INTO accountbase(addrid, address, data) VALUES (-5, x'00', NULL)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO accountbase(addrid, address, data) VALUES (99999, x'00', x'c0')",
            [],
        )
        .unwrap();
        assert_eq!(
            sum_account_balances_by_status(&conn, 0).unwrap(),
            (on, off, np)
        );
    }
}
