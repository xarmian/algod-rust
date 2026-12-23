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

//! TDD regression for issue #770: automatic, interval-driven catchpoint
//! generation wired into the live block-apply loop
//! (`SqliteLedger::commit_block`), not just the one-shot
//! `algod-rust catchpoint export` CLI.
//!
//! Applies a small run of rounds against an on-disk `SqliteLedger` with
//! `AutoCatchpointConfig { interval: 2, file_history_length: 2, .. }`
//! configured, waits for any in-flight background export to finish, and
//! asserts:
//!
//! 1. A catchpoint file is written at every round that is a multiple of
//!    `interval` (and *only* at those rounds) once the ledger is past
//!    `CatchpointLookback`.
//! 2. Retention: only the newest `file_history_length` files survive.
//!
//! Also covers the issue #1054 regression: automatic export must stamp
//! `blocks_round == balances_round + CatchpointLookback` (320, the
//! fallback `DEFAULT_MAX_BAL_LOOKBACK` used when the ledger's protocol is
//! unset, as in these tests) rather than `balances_round == blocks_round`,
//! and must skip exporting entirely below that threshold rather than
//! underflowing — mirroring the real go-algorand catchup client's
//! `StoreBalancesRound` (`ledger/catchupaccessor.go`), which computes
//! `balancesRound := blk.Round() - CatchpointLookback` and fails that
//! subtraction for any label round at or below the lookback.
//!
//! Issue #2748: like go, a catchpoint is made in two stages, and its
//! totals, accounts and label components are those of the state at
//! `balances_round`, not at the catchpoint round. The ledgers here run
//! consensus v38 (`EnableCatchpointsWithSPContexts`), since go makes no
//! first stage, hence no catchpoint, before that latch is set.

use algo_ledger::catchpoint::AutoCatchpointConfig;
use algo_ledger::sqlite::SqliteLedger;
use algo_ledger::LedgerStore;

/// `CatchpointLookback`'s fallback value for an unset/unrecognized
/// consensus version (`crate::catchpoint::DEFAULT_MAX_BAL_LOOKBACK`,
/// go: `MaxBalLookback`) -- these tests never configure a genesis/protocol,
/// so the ledger's `self.protocol` is always `""` and the automatic-export
/// path falls back to this value.
const CATCHPOINT_LOOKBACK: u64 = 320;

/// Directory of the ledger's first stages (`<prefix>.catchpoints`, go: the
/// tracker's `catchpoints/` data directory).
fn first_stage_dir(ledger_path: &std::path::Path) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("{}.catchpoints", ledger_path.display()))
}

/// Remove a test ledger's files.
fn remove_ledger(ledger_path: &std::path::Path) {
    let _ = std::fs::remove_file(algo_ledger::sqlite::tracker_path_for_prefix(ledger_path));
    let _ = std::fs::remove_file(algo_ledger::sqlite::block_path_for_prefix(ledger_path));
    let _ = std::fs::remove_dir_all(first_stage_dir(ledger_path));
}

/// Read a catchpoint file's `content.msgpack` header back out of the
/// gzipped tar archive, mirroring `catchpoint_export_test.rs`'s own helper.
fn read_catchpoint_header(path: &std::path::Path) -> algo_ledger::catchpoint::CatchpointFileHeader {
    use std::io::Read as _;
    let bytes = std::fs::read(path).unwrap();
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&bytes[..]));
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        if entry.path().unwrap().to_string_lossy() == "content.msgpack" {
            let mut data = Vec::new();
            entry.read_to_end(&mut data).unwrap();
            return rmp_serde::from_slice(&data).unwrap();
        }
    }
    panic!("content.msgpack entry not found in {}", path.display());
}

/// Whether the gzipped tar `path` has an entry named `name`.
fn catchpoint_file_has_entry(path: &std::path::Path, name: &str) -> bool {
    let bytes = std::fs::read(path).unwrap();
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&bytes[..]));
    for entry in archive.entries().unwrap() {
        if entry.unwrap().path().unwrap().to_string_lossy() == name {
            return true;
        }
    }
    false
}

fn temp_ledger_path(test_name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "algod-rust-catchpoint-auto-test-{test_name}-{}",
        std::process::id()
    ))
}

fn temp_catchpoint_dir(test_name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "algod-rust-catchpoint-auto-dir-{test_name}-{}",
        std::process::id()
    ))
}

/// Apply `rounds` trivial rounds (an `accounttotals` seed write each time,
/// mirroring `sqlite.rs`'s own `commit_block_appends_online_supply_snapshot_for_each_round`
/// unit test) and commit each one.
///
/// Waits for any automatic catchpoint export the just-committed round
/// triggered before moving to the next round. In production, a node's
/// round cadence (seconds) is vastly longer than an export's real-world
/// duration, so the next catchpoint round never arrives before the
/// previous export finishes; blocking here reproduces that same
/// non-overlapping ordering deterministically instead of relying on
/// this test process's incidental round-commit speed racing a
/// background thread's OS-scheduled start.
fn apply_rounds(ledger: &mut SqliteLedger, rounds: u64) {
    ledger.set_protocol(algo_types::consensus::CONSENSUS_V38.to_string());
    for round in 1..=rounds {
        ledger.begin_block().unwrap();
        ledger.set_current_round(algo_types::Round(round));
        ledger
            .put_account_totals_seed(1_000_000 + round, 0, 0, 0, 0, 0)
            .unwrap();
        ledger.commit_block().unwrap();
        ledger.wait_for_pending_catchpoint_export();
    }
}

#[test]
fn automatic_catchpoint_generation_fires_at_interval_rounds_and_prunes_old_files() {
    let ledger_path = temp_ledger_path("interval-and-prune");
    let catchpoint_dir = temp_catchpoint_dir("interval-and-prune");
    std::fs::create_dir_all(&catchpoint_dir).unwrap();

    {
        let mut ledger = SqliteLedger::open(&ledger_path).unwrap();
        ledger.configure_automatic_catchpoints(Some(AutoCatchpointConfig {
            interval: 100,
            file_history_length: 2,
            dir: catchpoint_dir.clone(),
        }));

        // interval=100 up to round 700 -> candidate rounds 100..700. Only
        // rounds strictly above CatchpointLookback (320) actually export
        // (issue #1054): 400, 500, 600, 700.
        apply_rounds(&mut ledger, 700);

        // The background export thread is fire-and-forget in production;
        // for a deterministic test, block until the last one finishes.
        ledger.wait_for_pending_catchpoint_export();
    }

    let mut names: Vec<String> = std::fs::read_dir(&catchpoint_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();

    // file_history_length=2 -> only the newest 2 of {400,500,600,700} survive: 600, 700.
    assert_eq!(
        names,
        vec![
            "600.catchpoint.tar.gz".to_string(),
            "700.catchpoint.tar.gz".to_string(),
        ],
        "expected catchpoints only at interval rounds 600 and 700 (100/200/300 skipped as \
         within CatchpointLookback of genesis, 400/500 pruned by file_history_length=2), \
         got {names:?}"
    );

    // go `pruneFirstStageRecordsData`: the first stages of the catchpoints
    // already made are gone; those of 800, 900 and 1000 (made at 480, 580
    // and 680) wait for their catchpoint round.
    let mut stages: Vec<String> = std::fs::read_dir(first_stage_dir(&ledger_path))
        .map(|d| {
            d.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    stages.sort();
    assert_eq!(
        stages,
        ["480.data", "480.info", "580.data", "580.info", "680.data", "680.info"],
        "first stages left in the ledger's first-stage directory"
    );

    let _ = std::fs::remove_dir_all(&catchpoint_dir);
    remove_ledger(&ledger_path);
}

#[test]
fn automatic_catchpoint_export_skips_rounds_at_or_below_catchpoint_lookback() {
    // Issue #1054: a real go-algorand catchup client's `StoreBalancesRound`
    // underflows its `uint64` subtraction (`blk.Round() - CatchpointLookback`)
    // for any label round at or below the lookback. algod-rust must never
    // produce such a catchpoint in the first place.
    let ledger_path = temp_ledger_path("skip-below-lookback");
    let catchpoint_dir = temp_catchpoint_dir("skip-below-lookback");
    std::fs::create_dir_all(&catchpoint_dir).unwrap();

    {
        let mut ledger = SqliteLedger::open(&ledger_path).unwrap();
        ledger.configure_automatic_catchpoints(Some(AutoCatchpointConfig {
            interval: 80,
            file_history_length: -1,
            dir: catchpoint_dir.clone(),
        }));

        // Candidate rounds 80, 160, 240, 320 are all <= CATCHPOINT_LOOKBACK
        // (320) and must be skipped entirely.
        apply_rounds(&mut ledger, CATCHPOINT_LOOKBACK);
        ledger.wait_for_pending_catchpoint_export();
    }

    let count = std::fs::read_dir(&catchpoint_dir).unwrap().count();
    assert_eq!(
        count, 0,
        "no catchpoint should be exported at or below CatchpointLookback ({CATCHPOINT_LOOKBACK})"
    );

    let _ = std::fs::remove_dir_all(&catchpoint_dir);
    remove_ledger(&ledger_path);
}

#[test]
fn automatic_catchpoint_export_stamps_balances_round_below_blocks_round_by_lookback() {
    // Issue #1054's core invariant: once exporting does happen, the file's
    // `blocksRound` (the label round, and the round a catchup client
    // downloads/verifies a real block for) and `balancesRound` (the round
    // whose account state the balance chunks reflect) must differ by
    // exactly `CatchpointLookback`, matching go-algorand's
    // `finishCatchpoint`/`StoreBalancesRound` relationship -- not the old
    // `balances_round == blocks_round == round` behavior this issue fixes.
    let ledger_path = temp_ledger_path("balances-round-offset");
    let catchpoint_dir = temp_catchpoint_dir("balances-round-offset");
    std::fs::create_dir_all(&catchpoint_dir).unwrap();

    let round: u64 = CATCHPOINT_LOOKBACK + 10;
    {
        let mut ledger = SqliteLedger::open(&ledger_path).unwrap();
        ledger.configure_automatic_catchpoints(Some(AutoCatchpointConfig {
            interval: round,
            file_history_length: -1,
            dir: catchpoint_dir.clone(),
        }));
        apply_rounds(&mut ledger, round);
        ledger.wait_for_pending_catchpoint_export();
    }

    let path = catchpoint_dir.join(format!("{round}.catchpoint.tar.gz"));
    assert!(
        path.exists(),
        "expected a catchpoint at round {round} (> CatchpointLookback), found: {:?}",
        std::fs::read_dir(&catchpoint_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect::<Vec<_>>()
    );

    let header = read_catchpoint_header(&path);
    assert_eq!(
        header.blocks_round, round,
        "blocks_round must be the just-committed round"
    );
    assert_eq!(
        header.balances_round,
        round - CATCHPOINT_LOOKBACK,
        "balances_round must trail blocks_round by exactly CatchpointLookback"
    );
    assert_eq!(
        header.blocks_round - header.balances_round,
        CATCHPOINT_LOOKBACK,
        "blocks_round and balances_round must differ by exactly CatchpointLookback \
         (go: ledger/catchupaccessor.go's StoreBalancesRound)"
    );
    // Issue #2748: the file holds the state at balances_round, as go's
    // does (`finishFirstStage` reads the totals at the accounts round), so
    // a consumer replays (balances_round, blocks_round] over it. The test
    // seeds the online money as 1_000_000 + round.
    assert_eq!(
        header.totals.online.money,
        1_000_000 + round - CATCHPOINT_LOOKBACK,
        "the totals must be those of balances_round, not of the catchpoint round"
    );
    assert!(
        !catchpoint_file_has_entry(&path, "algod-rust.state-round"),
        "a catchpoint of the balances_round state carries no state-round marker"
    );

    let _ = std::fs::remove_dir_all(&catchpoint_dir);
    remove_ledger(&ledger_path);
}

#[test]
fn automatic_catchpoint_generation_disabled_when_not_configured() {
    let ledger_path = temp_ledger_path("disabled-by-default");
    let catchpoint_dir = temp_catchpoint_dir("disabled-by-default");
    std::fs::create_dir_all(&catchpoint_dir).unwrap();

    {
        // No `configure_automatic_catchpoints` call at all -- must be a
        // complete no-op, matching `CatchpointInterval == 0`/unset.
        let mut ledger = SqliteLedger::open(&ledger_path).unwrap();
        apply_rounds(&mut ledger, 10);
        ledger.wait_for_pending_catchpoint_export();
    }

    let count = std::fs::read_dir(&catchpoint_dir).unwrap().count();
    assert_eq!(
        count, 0,
        "no catchpoint files should be written when automatic generation is not configured"
    );

    let _ = std::fs::remove_dir_all(&catchpoint_dir);
    remove_ledger(&ledger_path);
}

#[test]
fn automatic_catchpoint_export_suppressed_for_lookback_rounds_after_mid_chain_sp_contexts_upgrade()
{
    // Issue #1285: go's `catchpointTracker.newBlock` (ledger/catchpointtracker.go)
    // latches `reenableCatchpointsRound = upgradeRound + CatchpointLookback`
    // the first time a committed block's consensus params have
    // `EnableCatchpointsWithSPContexts == true`, and
    // `calculateFirstStageRounds`/`produceCommittingTask` then suppress
    // catchpoint generation until the chain passes that round -- a window
    // relative to *when the feature activated on this chain*, not to
    // genesis. A chain that ran a long time on a pre-v38 protocol (already
    // well past CatchpointLookback rounds) and then upgrades mid-history to
    // a v38+ protocol must still suppress catchpoint export for
    // CatchpointLookback rounds immediately following the upgrade round --
    // the existing genesis-relative `round <= CatchpointLookback` guard
    // (issue #1054) does NOT cover this, since `round` is already far past
    // `CatchpointLookback` by the time the upgrade happens.
    let ledger_path = temp_ledger_path("reenable-round-mid-chain-upgrade");
    let catchpoint_dir = temp_catchpoint_dir("reenable-round-mid-chain-upgrade");
    std::fs::create_dir_all(&catchpoint_dir).unwrap();

    let interval: u64 = 50;
    {
        let mut ledger = SqliteLedger::open(&ledger_path).unwrap();
        ledger.configure_automatic_catchpoints(Some(AutoCatchpointConfig {
            interval,
            file_history_length: -1,
            dir: catchpoint_dir.clone(),
        }));

        // Run well past CatchpointLookback (320) on a pre-v38 protocol
        // (V37: `enable_catchpoints_with_sp_contexts == false`), so the
        // genesis-relative guard is long since satisfied; the latch is
        // still unset, so go makes no catchpoint here (issue #2748).
        ledger.set_protocol(algo_types::consensus::CONSENSUS_V37.to_string());
        for round in 1..=500u64 {
            ledger.begin_block().unwrap();
            ledger.set_current_round(algo_types::Round(round));
            ledger
                .put_account_totals_seed(1_000_000 + round, 0, 0, 0, 0, 0)
                .unwrap();
            ledger.commit_block().unwrap();
            ledger.wait_for_pending_catchpoint_export();
        }

        // Upgrade to V38 (`enable_catchpoints_with_sp_contexts == true`) at
        // round 501. This latches `reenable_catchpoints_round = 501 + 320
        // = 821`. Continue to round 900: interval-aligned rounds in
        // (501, 821) -- 550, 600, ..., 800 -- must be suppressed; 850 (the
        // first interval round >= 821) must export.
        ledger.set_protocol(algo_types::consensus::CONSENSUS_V38.to_string());
        for round in 501..=900u64 {
            ledger.begin_block().unwrap();
            ledger.set_current_round(algo_types::Round(round));
            ledger
                .put_account_totals_seed(1_000_000 + round, 0, 0, 0, 0, 0)
                .unwrap();
            ledger.commit_block().unwrap();
            ledger.wait_for_pending_catchpoint_export();
        }
    }

    let mut names: Vec<String> = std::fs::read_dir(&catchpoint_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();

    // Pre-upgrade (V37) the latch is unset, and go's
    // `calculateFirstStageRounds` makes no first stage, hence no
    // catchpoint, at all (issue #2748). Post-upgrade, suppressed until
    // round 821: 550..800 must be absent. First round >= 821 that's
    // interval-aligned: 850 (first stage at 530).
    let expected = vec![
        "850.catchpoint.tar.gz".to_string(),
        "900.catchpoint.tar.gz".to_string(),
    ];
    assert_eq!(
        names, expected,
        "rounds 550..800 (inside the post-upgrade CatchpointLookback window ending at 821) \
         must be suppressed, matching go's reenableCatchpointsRound latch; got {names:?}"
    );

    let _ = std::fs::remove_dir_all(&catchpoint_dir);
    remove_ledger(&ledger_path);
}

#[test]
fn automatic_catchpoint_generation_zero_interval_is_a_noop() {
    let ledger_path = temp_ledger_path("zero-interval");
    let catchpoint_dir = temp_catchpoint_dir("zero-interval");
    std::fs::create_dir_all(&catchpoint_dir).unwrap();

    {
        let mut ledger = SqliteLedger::open(&ledger_path).unwrap();
        // interval == 0 must behave identically to `None` (defensive —
        // `Local::stores_catchpoints()` already implies interval > 0, but
        // the ledger-side guard must not divide/modulo by zero either).
        ledger.configure_automatic_catchpoints(Some(AutoCatchpointConfig {
            interval: 0,
            file_history_length: -1,
            dir: catchpoint_dir.clone(),
        }));
        apply_rounds(&mut ledger, 6);
        ledger.wait_for_pending_catchpoint_export();
    }

    let count = std::fs::read_dir(&catchpoint_dir).unwrap().count();
    assert_eq!(count, 0);

    let _ = std::fs::remove_dir_all(&catchpoint_dir);
    remove_ledger(&ledger_path);
}

/// go `TestCatchpointReproducibleLabels`: a node that takes up an earlier
/// state and gets the same rounds makes the same labels, whatever files it
/// keeps.
#[test]
fn the_same_rounds_make_the_same_catchpoint_labels() {
    fn open(prefix: &std::path::Path, history: i64, files: &std::path::Path) -> SqliteLedger {
        let mut ledger = SqliteLedger::open(prefix).unwrap();
        ledger.set_protocol(algo_types::consensus::CONSENSUS_V38.to_string());
        ledger.configure_automatic_catchpoints(Some(AutoCatchpointConfig {
            interval: 50,
            file_history_length: history,
            dir: files.to_path_buf(),
        }));
        ledger
    }
    /// Applies a round and says the last label after it.
    fn apply(ledger: &mut SqliteLedger, round: u64) -> String {
        ledger.begin_block().unwrap();
        ledger.set_current_round(algo_types::Round(round));
        ledger
            .put_account_totals_seed(1_000_000 + round, 0, 0, 0, 0, 0)
            .unwrap();
        // accounts that come, change and go
        for (seed, balance) in [(round % 23, round), (round % 7, 0), (100, round * 3)] {
            let account = algo_types::AccountData {
                micro_algos: balance,
                ..Default::default()
            };
            let address = algo_types::Address([seed as u8 + 1; 32]);
            ledger.set_account(&address, account);
        }
        ledger.commit_block().unwrap();
        ledger.wait_for_pending_catchpoint_export();
        ledger.last_catchpoint_label().unwrap()
    }
    fn copy(from: &std::path::Path, to: &std::path::Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let to = to.join(entry.file_name());
            if entry.path().is_dir() {
                copy(&entry.path(), &to);
            } else {
                std::fs::copy(entry.path(), to).unwrap();
            }
        }
    }

    const LAST: u64 = 550;
    let dir = tempfile::tempdir().unwrap();
    let files = dir.path().join("files");
    std::fs::create_dir_all(&files).unwrap();
    let node = |name: &str| dir.path().join(name);
    let mut labels = std::collections::BTreeMap::new();
    let mut ledger = open(&node_prefix(&node("first")), -1, &files);
    for round in 1..=LAST {
        let label = apply(&mut ledger, round);
        if round % 50 == 0 && round > CATCHPOINT_LOOKBACK {
            assert!(label.starts_with(&format!("{round}#")), "{round}: {label}");
            labels.insert(round, label);
            drop(ledger);
            copy(&node("first"), &node(&round.to_string()));
            ledger = open(&node_prefix(&node("first")), -1, &files);
        }
    }
    let distinct: std::collections::BTreeSet<_> = labels
        .values()
        .map(|l| l.split_once('#').unwrap().1)
        .collect();
    assert_eq!((labels.len(), distinct.len()), (5, 5));

    for (from, history) in [(500, -1), (450, 1), (400, 2), (350, -1)] {
        let mut ledger = open(&node_prefix(&node(&from.to_string())), history, &files);
        for round in from + 1..=LAST {
            let label = apply(&mut ledger, round);
            if let Some(first) = labels.get(&round) {
                assert_eq!(&label, first, "from round {from}");
            }
        }
    }
}

/// The ledger of a node in `dir`.
fn node_prefix(dir: &std::path::Path) -> std::path::PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    dir.join("ledger")
}
