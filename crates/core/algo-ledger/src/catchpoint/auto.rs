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

//! Automatic (interval-driven) catchpoint generation support (issue #770).
//!
//! This module holds the pieces of the automatic-catchpoint feature that
//! don't need a live SQLite connection: the configuration record consulted
//! by `SqliteLedger::commit_block`, the filename convention for
//! auto-generated files, and the retention/pruning policy that mirrors
//! go-algorand's `catchpointTracker.recordCatchpointFile`
//! (`../go-algorand/ledger/catchpointtracker.go:1419-1453`).
//!
//! # Retention policy (go parity notes)
//!
//! Go tracks catchpoint files as rows in a database table and deletes at
//! most 2 oldest rows per commit (a deliberate incremental-catchup
//! throttle: `recordCatchpointFile`'s doc comment). algod-rust has no such
//! per-file index table -- catchpoint files are just named
//! `<round>.catchpoint.tar[.gz]` on disk -- so [`prune_catchpoint_files`]
//! recovers the round ordering by parsing the filename and deletes
//! everything beyond the retained count in one pass rather than 2 files at
//! a time. The *end state* after any given round is identical (only the
//! newest `file_history_length` files survive); only the incremental
//! pacing differs, which is an internal throttling detail with no
//! observable effect on which files exist after the pass completes.
//!
//! `file_history_length == 0` means "don't keep any" (go writes then
//! immediately deletes; this deletes everything including the file just
//! written) and `-1` means "unlimited" (matches
//! `config.Local.CatchpointFileHistoryLength`'s doc comment).
//!
//! # Two stages (issue #2748)
//!
//! Like go, a catchpoint is made in two stages `CatchpointLookback` rounds
//! apart (`ledger/catchpointtracker.go`): the first stage runs at the
//! accounts round `B` ([`calculate_first_stage_rounds`], go
//! `finishFirstStage` + `generateCatchpointData`) and stores the label
//! components and the data file of the state at `B`; the second stage runs
//! at the catchpoint round `R = B + CatchpointLookback`
//! ([`calculate_catchpoint_rounds`], go `finishCatchpoint`) and makes the
//! label with block `R`'s digest and the published file. The first stage
//! is kept in a directory of the ledger ([`write_first_stage`], go:
//! `catchpoints/<round>.data` plus a `catchpointfirststageinfo` row) and
//! pruned once its catchpoint is made ([`prune_first_stages`], go
//! `pruneFirstStageRecordsData`).
//!
//! A crash or `kill -9` during [`super::writer::export_catchpoint_file`]'s own
//! internal stage-1 scratch-file write left a `*.stage1.tmp` file on disk
//! forever (issue #1080); [`prune_catchpoint_files`] sweeps it (see
//! [`is_stale_write_temp_file`]), the same way the final-archive `.tmp`
//! file is (issue #794).

use std::path::{Path, PathBuf};

/// Configuration for automatic, interval-driven catchpoint generation,
/// resolved once at node startup from `config.json`
/// (`algo_config::Local::stores_catchpoints`) and handed to
/// `SqliteLedger::configure_automatic_catchpoints`.
#[derive(Debug, Clone)]
pub struct AutoCatchpointConfig {
    /// Generate a catchpoint every `interval` rounds (`round % interval ==
    /// 0`). Must be non-zero -- callers should not construct this with
    /// `interval == 0`; `SqliteLedger` treats it as "disabled" defensively
    /// but the resolved config should never reach that state.
    pub interval: u64,
    /// Retention policy: `-1` unlimited, `0` keep none, `N > 0` keep the
    /// newest `N` files. Matches `config.Local.CatchpointFileHistoryLength`.
    pub file_history_length: i64,
    /// Directory generated catchpoint files are written to and pruned
    /// from. Matches `config.Local.CatchpointDir`.
    pub dir: PathBuf,
}

/// Filename convention for an automatically-generated catchpoint file at
/// `round`, matching the manual `algod-rust catchpoint export` CLI's own
/// `"{round}.catchpoint.tar.gz"` convention (`bin/algod-rust/src/commands/catchpoint.rs`)
/// so both paths' output lands in a single, uniformly-prunable naming
/// scheme.
pub fn catchpoint_filename(round: u64) -> String {
    format!("{round}.catchpoint.tar.gz")
}

/// Parse the round number out of a catchpoint filename produced by
/// [`catchpoint_filename`] (or the CLI's `--no-gzip` `.tar` variant).
/// Returns `None` for anything that doesn't match `<digits>.catchpoint.tar[.gz]`.
fn parse_round_from_filename(name: &str) -> Option<u64> {
    let rest = name
        .strip_suffix(".catchpoint.tar.gz")
        .or_else(|| name.strip_suffix(".catchpoint.tar"))?;
    rest.parse::<u64>().ok()
}

/// Returns `true` for a leftover write-temp scratch file from an
/// interrupted export (issue #794): [`super::writer::export_catchpoint_file`]
/// writes the final archive to `<final-name>.tmp` and only `rename`s it
/// onto the real name on success, so any `*.catchpoint.tar[.gz].tmp` file
/// found on disk is necessarily stale (either an in-progress export was
/// killed mid-write, or the process crashed before the rename) -- a
/// still-running export's temp file never reaches this scan because
/// `maybe_spawn_automatic_catchpoint` never overlaps two exports and prune
/// only runs after one has already finished.
///
/// This also recognizes the *stage-1* scratch file
/// (`*.catchpoint.tar[.gz].stage1.tmp`, [`super::writer::export_catchpoint_file`]'s
/// `stage1_path_for`) as stale for exactly the same reason (issue #1080): a
/// crash between that file's creation and its normal end-of-export removal
/// (either the `Ok`/`Err` cleanup in `export_catchpoint_file` itself, or the
/// final `repack` step folding it into the published archive) leaves it on
/// disk permanently, since nothing else ever revisits a past round's scratch
/// file of the manual export. (A crash during an automatic first stage
/// leaves its data file in the ledger's first-stage directory, which
/// [`prune_first_stages`] sweeps.)
fn is_stale_write_temp_file(name: &str) -> bool {
    if let Some(rest) = name.strip_suffix(".stage1.tmp") {
        return rest.ends_with(".catchpoint.tar.gz") || rest.ends_with(".catchpoint.tar");
    }
    name.strip_suffix(".tmp")
        .map(|rest| rest.ends_with(".catchpoint.tar.gz") || rest.ends_with(".catchpoint.tar"))
        .unwrap_or(false)
}

/// Apply the retention policy to `dir`: keep only the newest `keep`
/// catchpoint files (by round, parsed from the filename), deleting the
/// rest. `keep == -1` is a no-op (unlimited retention); `keep == 0`
/// deletes every catchpoint file in `dir`, including one just written.
///
/// Also removes any stale write-temp scratch file left behind by an
/// export that was interrupted before its atomic rename completed (issue
/// #794) -- unconditionally, regardless of `keep`, since such a file is
/// never a valid catchpoint and `parse_round_from_filename` already
/// refuses to treat it as one.
///
/// Other non-catchpoint files in `dir` are left untouched. Returns the
/// paths actually removed (for testing / logging); a per-file removal
/// error is logged by the caller and does not abort the rest of the pass
/// -- one locked/in-use file on a given platform should not prevent
/// pruning the others.
pub fn prune_catchpoint_files(dir: &Path, keep: i64) -> std::io::Result<Vec<PathBuf>> {
    let mut entries: Vec<(u64, PathBuf)> = Vec::new();
    let mut stale_temp_files: Vec<PathBuf> = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if is_stale_write_temp_file(name) {
            stale_temp_files.push(entry.path());
            continue;
        }
        if let Some(round) = parse_round_from_filename(name) {
            entries.push((round, entry.path()));
        }
    }

    if keep < 0 {
        // Unlimited retention of real catchpoint files -- but a
        // crash-leftover temp file is still garbage regardless of
        // retention policy.
        let mut removed = Vec::with_capacity(stale_temp_files.len());
        for path in stale_temp_files {
            match std::fs::remove_file(&path) {
                Ok(()) => removed.push(path),
                Err(e) => tracing::warn!(
                    path = %path.display(),
                    error = %e,
                    "automatic catchpoint: failed to remove stale write-temp file"
                ),
            }
        }
        return Ok(removed);
    }

    entries.sort_by_key(|(round, _)| *round);

    let keep = keep as usize;
    let to_remove_count = entries.len().saturating_sub(keep);
    let mut removed = Vec::with_capacity(to_remove_count + stale_temp_files.len());
    for path in stale_temp_files {
        match std::fs::remove_file(&path) {
            Ok(()) => removed.push(path),
            Err(e) => tracing::warn!(
                path = %path.display(),
                error = %e,
                "automatic catchpoint: failed to remove stale write-temp file"
            ),
        }
    }
    for (_, path) in entries.into_iter().take(to_remove_count) {
        // Best-effort: a single file that can't be removed (e.g. held open
        // by another process) shouldn't abort pruning the rest.
        match std::fs::remove_file(&path) {
            Ok(()) => removed.push(path),
            Err(e) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %e,
                    "automatic catchpoint: failed to prune old catchpoint file"
                );
            }
        }
    }
    Ok(removed)
}

/// go `calculateFirstStageRounds` (`ledger/catchpointtracker.go`): whether
/// the commit range `(old_base, old_base + offset]` holds a first-stage
/// round `r` (`(r + catchpoint_lookback) % catchpoint_interval == 0`, not
/// before `reenable_catchpoints_round - catchpoint_lookback`), whether it
/// holds more than one, and the commit offset that ends on the last one.
/// No first stage is made while `reenable_catchpoints_round` is 0, i.e.
/// before `EnableCatchpointsWithSPContexts` is on. `catchpoint_interval`
/// must be non-zero.
pub fn calculate_first_stage_rounds(
    old_base: u64,
    offset: u64,
    reenable_catchpoints_round: u64,
    catchpoint_interval: u64,
    catchpoint_lookback: u64,
) -> (bool, bool, u64) {
    let mut new_offset = offset;
    if reenable_catchpoints_round == 0 {
        return (false, false, new_offset);
    }
    let mut min_first_stage_round = old_base.wrapping_add(1);
    if reenable_catchpoints_round > catchpoint_lookback
        && reenable_catchpoints_round - catchpoint_lookback > min_first_stage_round
    {
        min_first_stage_round = reenable_catchpoints_round - catchpoint_lookback;
    }
    // go computes both bounds in int64.
    let interval = catchpoint_interval as i64;
    let lookback = catchpoint_lookback as i64;
    // The smallest r >= min_first_stage_round with (r + lookback) % interval == 0.
    let first = (min_first_stage_round as i64)
        .wrapping_add(lookback)
        .wrapping_add(interval)
        .wrapping_sub(1)
        / interval
        * interval
        - lookback;
    // The largest r <= old_base + offset with (r + lookback) % interval == 0.
    let last = (old_base as i64)
        .wrapping_add(offset as i64)
        .wrapping_add(lookback)
        / interval
        * interval
        - lookback;
    let mut has_first_stage = false;
    let mut has_multiple = false;
    if first <= last {
        has_first_stage = true;
        // go skips earlier first stages when there is more than one.
        new_offset = (last as u64).wrapping_sub(old_base);
        if first < last {
            has_multiple = true;
        }
    }
    (has_first_stage, has_multiple, new_offset)
}

/// go `calculateCatchpointRounds` (`ledger/catchpointtracker.go`): the
/// catchpoint rounds (multiples of `catchpoint_interval`) in `[min, max]`.
/// `catchpoint_interval` must be non-zero.
pub fn calculate_catchpoint_rounds(min: u64, max: u64, catchpoint_interval: u64) -> Vec<u64> {
    let l = min.wrapping_add(catchpoint_interval).wrapping_sub(1) / catchpoint_interval;
    let r = max / catchpoint_interval;
    if l > r {
        return Vec::new();
    }
    (l..=r).map(|i| i * catchpoint_interval).collect()
}

/// Data file of the first stage made at `balances_round` (go:
/// `catchpoints/<round>.data`, `makeCatchpointDataFilePath`).
pub fn first_stage_data_path(dir: &Path, balances_round: u64) -> PathBuf {
    dir.join(format!("{balances_round}.data"))
}

/// Record of the first stage made at `balances_round` (go: the
/// `catchpointfirststageinfo` row).
pub fn first_stage_info_path(dir: &Path, balances_round: u64) -> PathBuf {
    dir.join(format!("{balances_round}.info"))
}

/// Store the record of a first stage whose data file is already complete
/// (go `finishFirstStage` inserts the row after `generateCatchpointData`).
/// Written to a temp file and renamed, so a record on disk is always whole.
pub fn write_first_stage(
    dir: &Path,
    first: &super::writer::CatchpointFirstStage,
) -> Result<(), super::types::CatchpointError> {
    let bytes = algo_codec::to_vec_named_str_preserving(first)
        .map_err(|e| super::types::CatchpointError::DecodeError(e.to_string()))?;
    let path = first_stage_info_path(dir, first.balances_round);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, &path)?;
    Ok(())
}

/// The first stage made at `balances_round`, if there is one (go
/// `SelectCatchpointFirstStageInfo`).
pub fn read_first_stage(
    dir: &Path,
    balances_round: u64,
) -> Result<Option<super::writer::CatchpointFirstStage>, super::types::CatchpointError> {
    let bytes = match std::fs::read(first_stage_info_path(dir, balances_round)) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let first: super::writer::CatchpointFirstStage = rmp_serde::from_slice(&bytes)
        .map_err(|e| super::types::CatchpointError::DecodeError(e.to_string()))?;
    if first.balances_round != balances_round {
        return Err(super::types::CatchpointError::IntegrityError(format!(
            "first stage record for round {balances_round} is for round {}",
            first.balances_round
        )));
    }
    Ok(Some(first))
}

/// Remove the first stages made at or before `max_round` (go
/// `pruneFirstStageRecordsData`), and any file of `dir` named after such a
/// round (a temp file left by a crash). A missing `dir` is not an error.
pub fn prune_first_stages(dir: &Path, max_round: u64) -> std::io::Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut removed = Vec::new();
    for entry in entries {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some((digits, _)) = name.split_once('.') else {
            continue;
        };
        let Ok(round) = digits.parse::<u64>() else {
            continue;
        };
        if round > max_round {
            continue;
        }
        let path = entry.path();
        match std::fs::remove_file(&path) {
            Ok(()) => removed.push(path),
            Err(e) => tracing::warn!(
                path = %path.display(),
                error = %e,
                "automatic catchpoint: failed to prune a first stage"
            ),
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_round_from_gzip_filename() {
        assert_eq!(
            parse_round_from_filename("20000.catchpoint.tar.gz"),
            Some(20000)
        );
    }

    #[test]
    fn parses_round_from_plain_tar_filename() {
        assert_eq!(
            parse_round_from_filename("20000.catchpoint.tar"),
            Some(20000)
        );
    }

    #[test]
    fn rejects_unrelated_filenames() {
        assert_eq!(parse_round_from_filename("not-a-catchpoint.txt"), None);
        assert_eq!(parse_round_from_filename("abc.catchpoint.tar.gz"), None);
    }

    fn touch(dir: &Path, name: &str) {
        std::fs::write(dir.join(name), b"x").unwrap();
    }

    #[test]
    fn prune_keeps_newest_n_files() {
        let dir = std::env::temp_dir().join(format!(
            "algod-rust-catchpoint-prune-test-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        for round in [10_000u64, 20_000, 30_000, 40_000] {
            touch(&dir, &catchpoint_filename(round));
        }
        // An unrelated file must survive pruning untouched.
        touch(&dir, "README.txt");

        let removed = prune_catchpoint_files(&dir, 2).unwrap();
        assert_eq!(removed.len(), 2);

        let remaining: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(remaining.contains(&"30000.catchpoint.tar.gz".to_string()));
        assert!(remaining.contains(&"40000.catchpoint.tar.gz".to_string()));
        assert!(!remaining.contains(&"10000.catchpoint.tar.gz".to_string()));
        assert!(!remaining.contains(&"20000.catchpoint.tar.gz".to_string()));
        assert!(remaining.contains(&"README.txt".to_string()));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_zero_removes_everything() {
        let dir = std::env::temp_dir().join(format!(
            "algod-rust-catchpoint-prune-zero-test-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        touch(&dir, &catchpoint_filename(1_000));
        touch(&dir, &catchpoint_filename(2_000));

        let removed = prune_catchpoint_files(&dir, 0).unwrap();
        assert_eq!(removed.len(), 2);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_negative_one_is_unlimited_noop() {
        let dir = std::env::temp_dir().join(format!(
            "algod-rust-catchpoint-prune-unlimited-test-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        touch(&dir, &catchpoint_filename(1_000));
        touch(&dir, &catchpoint_filename(2_000));

        let removed = prune_catchpoint_files(&dir, -1).unwrap();
        assert_eq!(removed.len(), 0);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_fewer_files_than_keep_is_noop() {
        let dir = std::env::temp_dir().join(format!(
            "algod-rust-catchpoint-prune-fewer-test-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        touch(&dir, &catchpoint_filename(1_000));

        let removed = prune_catchpoint_files(&dir, 5).unwrap();
        assert_eq!(removed.len(), 0);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    // -----------------------------------------------------------------------
    // Stale write-temp cleanup (issue #794)
    // -----------------------------------------------------------------------

    #[test]
    fn recognizes_write_temp_scratch_filenames() {
        assert!(is_stale_write_temp_file("20000.catchpoint.tar.gz.tmp"));
        assert!(is_stale_write_temp_file("20000.catchpoint.tar.tmp"));
        // A real catchpoint file, or an unrelated file, is not a temp file.
        assert!(!is_stale_write_temp_file("20000.catchpoint.tar.gz"));
        assert!(!is_stale_write_temp_file("20000.catchpoint.tar"));
        assert!(!is_stale_write_temp_file("README.txt"));
        // The *other* scratch convention (`export_catchpoint_file`'s stage-1
        // archive) is normally cleaned up by the exporter itself on both the
        // success and the in-process-error paths, but a hard crash or a
        // killed process skips that cleanup entirely -- so it must also be
        // recognized as stale here (issue #1080), the same way the
        // final-archive `.tmp` file already is.
        assert!(is_stale_write_temp_file(
            "20000.catchpoint.tar.gz.stage1.tmp"
        ));
        assert!(is_stale_write_temp_file("20000.catchpoint.tar.stage1.tmp"));
    }

    #[test]
    fn prune_removes_stale_write_temp_file_regardless_of_retention() {
        let dir = std::env::temp_dir().join(format!(
            "algod-rust-catchpoint-prune-stale-temp-test-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        touch(&dir, &catchpoint_filename(10_000));
        touch(&dir, &catchpoint_filename(20_000));
        // A crash-leftover from an interrupted export at round 30000 --
        // `20000` and `10000` above are real, finished, renamed files;
        // this one never made it past the atomic rename.
        touch(&dir, "30000.catchpoint.tar.gz.tmp");

        // Even with unlimited retention (-1), the stale temp file is
        // garbage and must go.
        let removed = prune_catchpoint_files(&dir, -1).unwrap();
        assert_eq!(removed, vec![dir.join("30000.catchpoint.tar.gz.tmp")]);

        let remaining: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(remaining.contains(&"10000.catchpoint.tar.gz".to_string()));
        assert!(remaining.contains(&"20000.catchpoint.tar.gz".to_string()));
        assert!(!remaining.iter().any(|n| n.ends_with(".tmp")));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_removes_stale_write_temp_file_alongside_normal_retention() {
        let dir = std::env::temp_dir().join(format!(
            "algod-rust-catchpoint-prune-stale-temp-retention-test-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        touch(&dir, &catchpoint_filename(10_000));
        touch(&dir, &catchpoint_filename(20_000));
        touch(&dir, "30000.catchpoint.tar.gz.tmp");

        let removed = prune_catchpoint_files(&dir, 1).unwrap();
        assert_eq!(removed.len(), 2, "removed: {removed:?}");

        let remaining: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(remaining, vec!["20000.catchpoint.tar.gz".to_string()]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    // -----------------------------------------------------------------------
    // Stage-1 crash-mid-generation cleanup (issue #1080)
    //
    // `export_catchpoint_file` writes its chunked scratch archive to
    // `<final-name>.stage1.tmp` before it has a completed header to prepend,
    // and only removes that scratch file itself once stage 2 (`repack`) has
    // either succeeded or the pipeline has returned a normal `Err`. A process
    // crash or `kill -9` during stage 1 skips that removal entirely, so
    // without this the file survives every future run untouched: it doesn't
    // parse as a real catchpoint round (so it's never served or counted
    // against retention), but nothing ever revisits or deletes it either --
    // a permanent, unbounded disk-space leak, one file per interrupted
    // attempt. This is the "real crash-mid-generation gap" investigation
    // question from issue #1080.
    // -----------------------------------------------------------------------

    #[test]
    fn prune_removes_stale_stage1_scratch_file_left_by_a_crash_mid_first_stage() {
        let dir = std::env::temp_dir().join(format!(
            "algod-rust-catchpoint-prune-stale-stage1-test-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        touch(&dir, &catchpoint_filename(10_000));
        // Simulates `export_catchpoint_file`'s `stage1_path_for` scratch file
        // for a round-20000 export that was killed before stage 1 finished
        // (so it never reached the `Ok`/`Err` cleanup, nor `repack`, which
        // would otherwise have removed it).
        touch(&dir, "20000.catchpoint.tar.gz.stage1.tmp");

        let removed = prune_catchpoint_files(&dir, -1).unwrap();
        assert_eq!(
            removed,
            vec![dir.join("20000.catchpoint.tar.gz.stage1.tmp")]
        );

        let remaining: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(remaining.contains(&"10000.catchpoint.tar.gz".to_string()));
        assert!(
            !remaining.iter().any(|n| n.contains("stage1.tmp")),
            "a crash-leftover stage-1 scratch file must not survive a prune pass: {remaining:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// go `TestCalculateFirstStageRounds` (`ledger/catchpointtracker_test.go`),
    /// row for row.
    #[test]
    fn calculate_first_stage_rounds_matches_go_table() {
        // (old_base, offset, reenable round, interval, lookback) ->
        // (has first stage, has several, offset)
        type Case = (u64, u64, u64, u64, u64, bool, bool, u64);
        let cases: [Case; 20] = [
            (0, 6, 1, 10, 3, false, false, 6),
            (0, 7, 1, 10, 3, true, false, 7),
            (0, 16, 1, 10, 3, true, false, 7),
            (0, 17, 1, 10, 3, true, true, 17),
            (7, 9, 1, 10, 3, false, false, 9),
            (7, 10, 1, 10, 3, true, false, 10),
            (7, 19, 1, 10, 3, true, false, 10),
            (7, 20, 1, 10, 3, true, true, 20),
            (1, 1, 1, 10, 169, false, false, 1),
            (1, 9, 1, 10, 169, false, false, 9),
            (1, 10, 1, 10, 169, true, false, 10),
            (1, 22, 1, 10, 169, true, true, 20),
            (1, 95, 100, 1, 3, false, false, 95),
            (1, 96, 100, 1, 3, true, false, 96),
            (1, 97, 100, 1, 3, true, true, 97),
            (1, 97, 99, 10, 3, true, false, 96),
            (29680, 1, 1, 10000, 320, false, false, 1),
            (29679, 1, 1, 10000, 320, true, false, 1),
            (29678, 10003, 1, 10000, 320, true, true, 10002),
            (79680, 7320, 1, 10000, 320, false, false, 7320),
        ];
        for (i, (old_base, offset, reenable, interval, lookback, has, multi, ret)) in
            cases.into_iter().enumerate()
        {
            assert_eq!(
                calculate_first_stage_rounds(old_base, offset, reenable, interval, lookback),
                (has, multi, ret),
                "test_case_{i}"
            );
        }
        // No first stage before the reenable latch is set.
        assert_eq!(
            calculate_first_stage_rounds(0, 17, 0, 10, 3),
            (false, false, 17)
        );
    }

    /// go `TestCalculateCatchpointRounds` (`ledger/catchpointtracker_test.go`),
    /// row for row.
    #[test]
    fn calculate_catchpoint_rounds_matches_go_table() {
        let cases: [(u64, u64, u64, &[u64]); 8] = [
            (1, 0, 10, &[]),
            (0, 0, 10, &[0]),
            (11, 19, 10, &[]),
            (11, 20, 10, &[20]),
            (11, 29, 10, &[20]),
            (11, 30, 10, &[20, 30]),
            (10, 20, 10, &[10, 20]),
            (79_680 + 1, 87_000, 10_000, &[80_000]),
        ];
        for (i, (min, max, interval, want)) in cases.into_iter().enumerate() {
            assert_eq!(
                calculate_catchpoint_rounds(min, max, interval),
                want.to_vec(),
                "test_case_{i}"
            );
        }
    }

    fn sample_first_stage(balances_round: u64) -> crate::catchpoint::CatchpointFirstStage {
        crate::catchpoint::CatchpointFirstStage {
            file_version: crate::catchpoint::CATCHPOINT_FILE_VERSION_V8,
            balances_round,
            balances_root: [7u8; 32],
            totals: crate::catchpoint::AccountTotals {
                online: crate::catchpoint::AlgoCount {
                    money: 1_000_123,
                    reward_units: 5,
                },
                rewards_level: 8,
                ..Default::default()
            },
            sp_hash: Some([9u8; 32]),
            online_accounts_hash: [1u8; 32],
            online_round_params_hash: [2u8; 32],
            total_accounts: 3,
            total_chunks: 1,
            total_kvs: 0,
            total_online_accounts: 2,
            total_online_round_params: 321,
            biggest_chunk_len: 4096,
        }
    }

    #[test]
    fn first_stage_record_round_trips_and_is_pruned_after_its_catchpoint() {
        let dir =
            std::env::temp_dir().join(format!("algod-rust-first-stage-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(read_first_stage(&dir, 10).unwrap(), None);

        for round in [10, 20] {
            std::fs::write(first_stage_data_path(&dir, round), b"tar").unwrap();
            write_first_stage(&dir, &sample_first_stage(round)).unwrap();
        }
        assert_eq!(
            read_first_stage(&dir, 10).unwrap(),
            Some(sample_first_stage(10))
        );
        // A record stored under the wrong round is refused.
        std::fs::copy(
            first_stage_info_path(&dir, 20),
            first_stage_info_path(&dir, 30),
        )
        .unwrap();
        assert!(read_first_stage(&dir, 30).is_err());
        std::fs::remove_file(first_stage_info_path(&dir, 30)).unwrap();

        prune_first_stages(&dir, 10).unwrap();
        assert!(!first_stage_data_path(&dir, 10).exists());
        assert_eq!(read_first_stage(&dir, 10).unwrap(), None);
        assert!(first_stage_data_path(&dir, 20).exists());
        assert_eq!(
            read_first_stage(&dir, 20).unwrap(),
            Some(sample_first_stage(20))
        );
        // A missing directory prunes nothing.
        assert!(prune_first_stages(&dir.join("missing"), 99)
            .unwrap()
            .is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
