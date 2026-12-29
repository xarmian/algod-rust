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

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use algo_ledger::sync::state_machine::{SyncProgress, SyncState};
use algo_ledger::sync::{
    clear_sync_state, persist_sync_state, restore_sync_state, validate_invariants, SyncConfig,
    SyncOrchestrator, WarningSeverity,
};
use rusqlite::Connection;

// ---------------------------------------------------------------------------
// Helper: build a default SyncConfig for tests
// ---------------------------------------------------------------------------

fn test_config() -> SyncConfig {
    SyncConfig {
        catchpoint_label: Some("44000000#ABCDEFG".to_string()),
        algod_url: "http://localhost:4001".to_string(),
        algod_token: "a".repeat(64),
        genesis_id: "testnet-v1.0".to_string(),
        genesis_hash: [0u8; 32],
        db_path: PathBuf::from("/tmp/test-sync.db"),
        concurrency: 4,
        follow_after_sync: false,
        compare_mode: false,
        trie_path: None,
        avm_execute: false,
        fail_fast: true,
        end_round: None,
        accounts_rebuild_synchronous_mode: 1,
        catchup_block_download_retry_attempts:
            algo_ledger::catchpoint::DEFAULT_CATCHUP_BLOCK_DOWNLOAD_RETRY_ATTEMPTS,
        handoff_min_lag_rounds: algo_ledger::sync::DEFAULT_HANDOFF_MIN_LAG_ROUNDS,
        devmode_chain: false,
    }
}

// ===========================================================================
// SyncState tests
// ===========================================================================

#[test]
fn test_state_happy_path_transitions() {
    // Walk the full happy path: Idle -> ... -> Complete
    let states = [
        SyncState::Idle,
        SyncState::DownloadingLedger,
        SyncState::ImportingLedger,
        SyncState::VerifyingLedger,
        SyncState::DownloadingLookback,
        SyncState::ReplayingBlocks,
        SyncState::Complete,
    ];

    for window in states.windows(2) {
        let current = &window[0];
        let next = &window[1];
        assert!(
            current.can_transition_to(next),
            "expected {} -> {} to be valid",
            current,
            next
        );
    }
}

#[test]
fn test_state_next_returns_correct_successor() {
    assert_eq!(SyncState::Idle.next(), Some(SyncState::DownloadingLedger));
    assert_eq!(
        SyncState::DownloadingLedger.next(),
        Some(SyncState::ImportingLedger)
    );
    assert_eq!(
        SyncState::ImportingLedger.next(),
        Some(SyncState::VerifyingLedger)
    );
    assert_eq!(
        SyncState::VerifyingLedger.next(),
        Some(SyncState::DownloadingLookback)
    );
    assert_eq!(
        SyncState::DownloadingLookback.next(),
        Some(SyncState::ReplayingBlocks)
    );
    assert_eq!(SyncState::ReplayingBlocks.next(), Some(SyncState::Complete));
    assert_eq!(SyncState::Complete.next(), None);
    assert_eq!(SyncState::Failed("oops".into()).next(), None);
}

#[test]
fn test_state_invalid_transitions_rejected() {
    // Cannot skip phases.
    assert!(
        !SyncState::Idle.can_transition_to(&SyncState::ImportingLedger),
        "should not skip DownloadingLedger"
    );
    assert!(
        !SyncState::DownloadingLedger.can_transition_to(&SyncState::VerifyingLedger),
        "should not skip ImportingLedger"
    );

    // Cannot go backwards.
    assert!(
        !SyncState::ImportingLedger.can_transition_to(&SyncState::DownloadingLedger),
        "should not go backwards"
    );

    // Terminal states cannot transition to non-Failed states.
    assert!(
        !SyncState::Complete.can_transition_to(&SyncState::Idle),
        "Complete should not transition to Idle"
    );
    assert!(
        !SyncState::Complete.can_transition_to(&SyncState::DownloadingLedger),
        "Complete should not restart"
    );
    assert!(
        !SyncState::Failed("err".into()).can_transition_to(&SyncState::Idle),
        "Failed should not transition to Idle"
    );
}

#[test]
fn test_state_invalid_transitions_exhaustive() {
    // Comprehensive: each non-terminal state should reject transitions to
    // all states except its immediate successor and Failed.
    let all_states = [
        SyncState::Idle,
        SyncState::DownloadingLedger,
        SyncState::ImportingLedger,
        SyncState::VerifyingLedger,
        SyncState::DownloadingLookback,
        SyncState::ReplayingBlocks,
        SyncState::Complete,
    ];

    for state in &all_states {
        if state.is_terminal() {
            continue;
        }
        let expected_next = state.next().unwrap();
        for target in &all_states {
            if *target == expected_next {
                continue; // valid transition
            }
            if matches!(target, SyncState::Failed(_)) {
                continue; // always valid
            }
            assert!(
                !state.can_transition_to(target),
                "{} should NOT transition to {}",
                state,
                target
            );
        }
    }
}

#[test]
fn test_any_state_can_transition_to_failed() {
    let states = [
        SyncState::Idle,
        SyncState::DownloadingLedger,
        SyncState::ImportingLedger,
        SyncState::VerifyingLedger,
        SyncState::DownloadingLookback,
        SyncState::ReplayingBlocks,
        SyncState::Complete,
        SyncState::Failed("previous error".into()),
    ];

    for state in &states {
        assert!(
            state.can_transition_to(&SyncState::Failed("new error".into())),
            "{} should be able to transition to Failed",
            state
        );
    }
}

#[test]
fn test_is_terminal() {
    assert!(!SyncState::Idle.is_terminal());
    assert!(!SyncState::DownloadingLedger.is_terminal());
    assert!(!SyncState::ImportingLedger.is_terminal());
    assert!(!SyncState::VerifyingLedger.is_terminal());
    assert!(!SyncState::DownloadingLookback.is_terminal());
    assert!(!SyncState::ReplayingBlocks.is_terminal());
    assert!(SyncState::Complete.is_terminal());
    assert!(SyncState::Failed("err".into()).is_terminal());
}

#[test]
fn test_is_terminal_with_various_failed_messages() {
    assert!(SyncState::Failed(String::new()).is_terminal());
    assert!(SyncState::Failed("short".into()).is_terminal());
    assert!(SyncState::Failed("a very long error message with many details".into()).is_terminal());
    assert!(SyncState::Failed("error: with: colons".into()).is_terminal());
}

#[test]
fn test_display_formatting() {
    assert_eq!(format!("{}", SyncState::Idle), "Idle");
    assert_eq!(
        format!("{}", SyncState::DownloadingLedger),
        "Downloading ledger snapshot"
    );
    assert_eq!(
        format!("{}", SyncState::ImportingLedger),
        "Importing ledger into database"
    );
    assert_eq!(
        format!("{}", SyncState::VerifyingLedger),
        "Verifying ledger integrity"
    );
    assert_eq!(
        format!("{}", SyncState::DownloadingLookback),
        "Downloading lookback blocks"
    );
    assert_eq!(
        format!("{}", SyncState::ReplayingBlocks),
        "Replaying blocks"
    );
    assert_eq!(format!("{}", SyncState::Complete), "Sync complete");
    assert_eq!(
        format!("{}", SyncState::Failed("disk full".into())),
        "Failed: disk full"
    );
}

#[test]
fn test_display_every_state_is_nonempty() {
    let states = [
        SyncState::Idle,
        SyncState::DownloadingLedger,
        SyncState::ImportingLedger,
        SyncState::VerifyingLedger,
        SyncState::DownloadingLookback,
        SyncState::ReplayingBlocks,
        SyncState::Complete,
        SyncState::Failed("err".into()),
    ];
    for state in &states {
        let display = format!("{state}");
        assert!(
            !display.is_empty(),
            "Display for {state:?} should not be empty"
        );
    }
}

// ===========================================================================
// String serialization round-trip (SQLite persistence)
// ===========================================================================

#[test]
fn test_db_string_round_trip() {
    let states = vec![
        SyncState::Idle,
        SyncState::DownloadingLedger,
        SyncState::ImportingLedger,
        SyncState::VerifyingLedger,
        SyncState::DownloadingLookback,
        SyncState::ReplayingBlocks,
        SyncState::Complete,
        SyncState::Failed("something went wrong".into()),
    ];

    for state in states {
        let serialized = state.to_db_string();
        let deserialized =
            SyncState::from_db_string(&serialized).expect("round-trip should succeed");
        assert_eq!(state, deserialized, "round-trip failed for: {}", serialized);
    }
}

#[test]
fn test_db_string_known_values() {
    assert_eq!(SyncState::Idle.to_db_string(), "idle");
    assert_eq!(
        SyncState::DownloadingLedger.to_db_string(),
        "downloading_ledger"
    );
    assert_eq!(
        SyncState::ImportingLedger.to_db_string(),
        "importing_ledger"
    );
    assert_eq!(
        SyncState::VerifyingLedger.to_db_string(),
        "verifying_ledger"
    );
    assert_eq!(
        SyncState::DownloadingLookback.to_db_string(),
        "downloading_lookback"
    );
    assert_eq!(
        SyncState::ReplayingBlocks.to_db_string(),
        "replaying_blocks"
    );
    assert_eq!(SyncState::Complete.to_db_string(), "complete");
    assert_eq!(
        SyncState::Failed("timeout".into()).to_db_string(),
        "failed:timeout"
    );
}

#[test]
fn test_db_string_unrecognized_returns_none() {
    assert_eq!(SyncState::from_db_string("garbage"), None);
    assert_eq!(SyncState::from_db_string(""), None);
    assert_eq!(SyncState::from_db_string("IDLE"), None); // case sensitive
}

#[test]
fn test_db_string_failed_with_empty_message() {
    let state = SyncState::Failed(String::new());
    let serialized = state.to_db_string();
    assert_eq!(serialized, "failed:");
    let deserialized = SyncState::from_db_string(&serialized).unwrap();
    assert_eq!(deserialized, SyncState::Failed(String::new()));
}

#[test]
fn test_db_string_failed_with_colons_in_message() {
    let state = SyncState::Failed("error: something: details".into());
    let serialized = state.to_db_string();
    assert_eq!(serialized, "failed:error: something: details");
    let deserialized = SyncState::from_db_string(&serialized).unwrap();
    assert_eq!(
        deserialized,
        SyncState::Failed("error: something: details".into())
    );
}

#[test]
fn test_db_string_failed_with_special_chars() {
    let messages = vec![
        "error\nwith\nnewlines",
        "error\twith\ttabs",
        "error with 'single quotes'",
        "error with \"double quotes\"",
        "error with unicode: \u{1f600}",
        "error with null-like: \\0",
        "error:with:many:colons:in:message",
    ];

    for msg in messages {
        let state = SyncState::Failed(msg.to_string());
        let serialized = state.to_db_string();
        let deserialized = SyncState::from_db_string(&serialized).unwrap();
        assert_eq!(
            deserialized,
            SyncState::Failed(msg.to_string()),
            "round-trip failed for message: {msg:?}"
        );
    }
}

// ===========================================================================
// SyncProgress tests
// ===========================================================================

#[test]
fn test_sync_progress_default() {
    let progress = SyncProgress::default();
    assert_eq!(progress.state, SyncState::Idle);
    assert_eq!(progress.phase_progress, 0.0);
    assert!(progress.phase_detail.is_empty());
    assert!(progress.started_at.is_none());
}

#[test]
fn test_sync_progress_eta_at_zero_progress() {
    let mut progress = SyncProgress {
        elapsed: Duration::from_secs(10),
        ..SyncProgress::default()
    };
    progress.estimate_eta();
    assert!(
        progress.eta.is_none(),
        "ETA should be None when progress is 0.0"
    );
}

#[test]
fn test_sync_progress_eta_at_complete() {
    let mut progress = SyncProgress {
        elapsed: Duration::from_secs(10),
        phase_progress: 1.0,
        ..SyncProgress::default()
    };
    progress.estimate_eta();
    assert!(
        progress.eta.is_none(),
        "ETA should be None when progress is 1.0 (complete)"
    );
}

#[test]
fn test_sync_progress_eta_at_half() {
    let mut progress = SyncProgress {
        elapsed: Duration::from_secs(10),
        phase_progress: 0.5,
        ..SyncProgress::default()
    };
    progress.estimate_eta();
    let eta = progress
        .eta
        .expect("ETA should be Some when progress is 0.5");
    // At 50% done after 10s, ETA should be approximately 10s remaining.
    let eta_secs = eta.as_secs_f64();
    assert!(
        (eta_secs - 10.0).abs() < 0.1,
        "ETA should be ~10s, got {eta_secs}"
    );
}

#[test]
fn test_sync_progress_eta_at_quarter() {
    let mut progress = SyncProgress {
        elapsed: Duration::from_secs(30),
        phase_progress: 0.25,
        ..SyncProgress::default()
    };
    progress.estimate_eta();
    let eta = progress
        .eta
        .expect("ETA should be Some when progress is 0.25");
    // At 25% done after 30s, ETA should be approximately 90s remaining.
    let eta_secs = eta.as_secs_f64();
    assert!(
        (eta_secs - 90.0).abs() < 0.1,
        "ETA should be ~90s, got {eta_secs}"
    );
}

#[test]
fn test_sync_progress_update_elapsed() {
    let mut progress = SyncProgress {
        started_at: Some(Instant::now()),
        ..SyncProgress::default()
    };
    // Small sleep not needed — just verify update_elapsed does not panic
    // and sets a non-zero elapsed when started_at is set.
    progress.update_elapsed();
    // Elapsed should be very small but >= 0.
    // Elapsed is set (may be zero if the instant is very close).
    // Just verify update_elapsed() does not panic.
}

#[test]
fn test_sync_progress_update_elapsed_without_start() {
    let mut progress = SyncProgress::default();
    assert!(progress.started_at.is_none());
    progress.update_elapsed();
    // Should remain zero when started_at is not set.
    assert_eq!(progress.elapsed, Duration::ZERO);
}

// ===========================================================================
// SyncOrchestrator tests
// ===========================================================================

#[test]
fn test_orchestrator_initial_state() {
    let orch = SyncOrchestrator::new(test_config());
    assert_eq!(*orch.state(), SyncState::Idle);
    assert_eq!(orch.progress().state, SyncState::Idle);
    assert_eq!(orch.progress().phase_progress, 0.0);
}

#[test]
fn test_orchestrator_config_accessible() {
    let orch = SyncOrchestrator::new(test_config());
    assert_eq!(orch.config().genesis_id, "testnet-v1.0");
    assert_eq!(orch.config().concurrency, 4);
    assert_eq!(
        orch.config().catchpoint_label,
        Some("44000000#ABCDEFG".to_string())
    );
}

#[tokio::test]
async fn test_orchestrator_run_stubs_complete() {
    let mut orch = SyncOrchestrator::new(test_config());
    let result = orch.run().await;
    assert!(
        result.is_ok(),
        "stub run should succeed: {:?}",
        result.err()
    );
    assert_eq!(*orch.state(), SyncState::Complete);
}

#[tokio::test]
async fn test_orchestrator_run_result_fields() {
    let mut orch = SyncOrchestrator::new(test_config());
    let result = orch.run().await.expect("stub run should succeed");
    // Stubs report zero for placeholder values.
    assert_eq!(result.final_round, 0);
    assert_eq!(result.accounts_imported, 0);
    assert_eq!(result.blocks_replayed, 0);
    assert!(result.duration.as_nanos() > 0, "duration should be nonzero");
}

#[tokio::test]
async fn test_orchestrator_progress_callback_invoked() {
    let call_count = Arc::new(AtomicUsize::new(0));
    let counter = call_count.clone();

    let mut orch = SyncOrchestrator::new(test_config());
    orch.set_progress_callback(Box::new(move |_progress| {
        counter.fetch_add(1, Ordering::SeqCst);
    }));

    let result = orch.run().await;
    assert!(result.is_ok(), "stub run should succeed");

    // NoopBackend walks through all state transitions (Idle -> DL -> Import ->
    // Verify -> Lookback -> Replay), each transition notifies once, plus the
    // final Complete transition. Should be at least 6 calls.
    let count = call_count.load(Ordering::SeqCst);
    assert!(
        count >= 6,
        "progress callback should be invoked at least 6 times (once per transition), got {count}"
    );
}

#[tokio::test]
async fn test_orchestrator_cancellation_before_run() {
    let cancel = tokio_util::sync::CancellationToken::new();
    cancel.cancel(); // Cancel immediately before run()

    let mut orch = SyncOrchestrator::new(test_config());
    orch.set_cancel(cancel);

    // With NoopBackend, phases are skipped via transition(), so cancellation
    // is only checked within actual phase implementations (which are never
    // called for NoopBackend). The stub path should still complete.
    let result = orch.run().await;
    // NoopBackend doesn't check cancellation in its fast path,
    // so it should still succeed.
    assert!(
        result.is_ok(),
        "noop run should still succeed even with pre-cancelled token"
    );
    assert_eq!(*orch.state(), SyncState::Complete);
}

// ===========================================================================
// SyncConfig tests
// ===========================================================================

#[test]
fn test_sync_config_defaults() {
    let config = test_config();
    assert!(!config.follow_after_sync);
    assert!(!config.compare_mode);
    assert!(!config.avm_execute);
    assert!(config.fail_fast);
    assert!(config.trie_path.is_none());
}

#[test]
fn test_sync_config_various_constructions() {
    let config = SyncConfig {
        catchpoint_label: None,
        algod_url: "http://example.com:8080".to_string(),
        algod_token: "b".repeat(64),
        genesis_id: "mainnet-v1.0".to_string(),
        genesis_hash: [0xABu8; 32],
        db_path: PathBuf::from("/var/data/ledger.db"),
        concurrency: 16,
        follow_after_sync: true,
        compare_mode: true,
        trie_path: Some(PathBuf::from("/var/data/trie")),
        avm_execute: true,
        fail_fast: false,
        end_round: None,
        accounts_rebuild_synchronous_mode: 1,
        catchup_block_download_retry_attempts: 500,
        handoff_min_lag_rounds: algo_ledger::sync::DEFAULT_HANDOFF_MIN_LAG_ROUNDS,
        devmode_chain: false,
    };

    assert!(config.catchpoint_label.is_none());
    assert_eq!(config.concurrency, 16);
    assert!(config.follow_after_sync);
    assert!(config.compare_mode);
    assert!(config.avm_execute);
    assert!(!config.fail_fast);
    assert_eq!(config.trie_path, Some(PathBuf::from("/var/data/trie")));
}

#[tokio::test]
async fn test_follow_after_sync_skipped_for_noop() {
    // Even with follow_after_sync=true, NoopBackend should skip follow mode
    // because is_noop() returns true.
    let mut config = test_config();
    config.follow_after_sync = true;

    let mut orch = SyncOrchestrator::new(config);
    let result = orch.run().await;
    assert!(
        result.is_ok(),
        "noop run with follow_after_sync=true should succeed: {:?}",
        result.err()
    );
    assert_eq!(*orch.state(), SyncState::Complete);
}

// ===========================================================================
// State persistence tests (using in-memory SQLite)
// ===========================================================================

fn create_test_db() -> Connection {
    // G6 part 3: sync-state persistence moved off `algod_rust_meta`
    // onto namespaced rows in `catchpointstate`.
    let conn = Connection::open_in_memory().expect("failed to open in-memory db");
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS catchpointstate (
             id     TEXT PRIMARY KEY,
             intval INTEGER,
             strval TEXT
         );",
    )
    .expect("failed to create catchpointstate table");
    conn
}

#[test]
fn test_persist_and_restore_sync_state() {
    let conn = create_test_db();

    let state = SyncState::ImportingLedger;
    persist_sync_state(
        &conn,
        &state,
        Some("44000000#ABCDEFG"),
        Some(44_000_000),
        Some("/tmp/catchpoint.tar.gz"),
    )
    .expect("persist should succeed");

    let restored = restore_sync_state(&conn)
        .expect("restore should not error")
        .expect("restored state should be Some");

    assert_eq!(restored.state, SyncState::ImportingLedger);
    assert_eq!(
        restored.catchpoint_label,
        Some("44000000#ABCDEFG".to_string())
    );
    assert_eq!(restored.catchpoint_round, Some(44_000_000));
    assert_eq!(
        restored.catchpoint_file,
        Some("/tmp/catchpoint.tar.gz".to_string())
    );
}

#[test]
fn test_persist_failed_state_with_special_chars() {
    let conn = create_test_db();

    let state = SyncState::Failed("error: something: with: colons\nand newlines".into());
    persist_sync_state(&conn, &state, None, None, None).expect("persist should succeed");

    let restored = restore_sync_state(&conn)
        .expect("restore should not error")
        .expect("restored state should be Some");

    assert_eq!(restored.state, state);
}

#[test]
fn test_clear_sync_state_removes_data() {
    let conn = create_test_db();

    persist_sync_state(
        &conn,
        &SyncState::DownloadingLedger,
        Some("12345#HASH"),
        Some(12345),
        Some("/path/to/file"),
    )
    .expect("persist should succeed");

    // Verify state is present.
    assert!(restore_sync_state(&conn).unwrap().is_some());

    // Clear it.
    clear_sync_state(&conn).expect("clear should succeed");

    // Verify state is gone.
    let restored = restore_sync_state(&conn).expect("restore should not error");
    assert!(
        restored.is_none(),
        "state should be None after clear, got {:?}",
        restored
    );
}

#[test]
fn test_restore_from_empty_db_returns_none() {
    let conn = Connection::open_in_memory().expect("failed to open in-memory db");
    // No tables at all — restore should return None.
    let restored = restore_sync_state(&conn).expect("restore should not error on empty db");
    assert!(
        restored.is_none(),
        "should return None on empty db, got {:?}",
        restored
    );
}

#[test]
fn test_restore_from_empty_meta_table_returns_none() {
    let conn = create_test_db();
    // Meta table exists but has no rows.
    let restored = restore_sync_state(&conn).expect("restore should not error");
    assert!(
        restored.is_none(),
        "should return None when meta table is empty, got {:?}",
        restored
    );
}

#[test]
fn test_persist_overwrite() {
    let conn = create_test_db();

    // Persist initial state.
    persist_sync_state(&conn, &SyncState::Idle, None, None, None)
        .expect("first persist should succeed");

    // Overwrite with a new state.
    persist_sync_state(
        &conn,
        &SyncState::ReplayingBlocks,
        Some("99999#XYZ"),
        Some(99999),
        None,
    )
    .expect("overwrite should succeed");

    let restored = restore_sync_state(&conn)
        .expect("restore should not error")
        .expect("restored state should be Some");

    assert_eq!(restored.state, SyncState::ReplayingBlocks);
    assert_eq!(restored.catchpoint_label, Some("99999#XYZ".to_string()));
    assert_eq!(restored.catchpoint_round, Some(99999));
}

#[test]
fn test_clear_on_empty_db_does_not_error() {
    let conn = Connection::open_in_memory().expect("failed to open in-memory db");
    // No meta table — clear should be a no-op.
    let result = clear_sync_state(&conn);
    assert!(result.is_ok(), "clear on empty db should not error");
}

#[test]
fn test_persist_all_states_round_trip_via_db() {
    let conn = create_test_db();

    let states = vec![
        SyncState::Idle,
        SyncState::DownloadingLedger,
        SyncState::ImportingLedger,
        SyncState::VerifyingLedger,
        SyncState::DownloadingLookback,
        SyncState::ReplayingBlocks,
        SyncState::Complete,
        SyncState::Failed("database error: disk full".into()),
    ];

    for state in states {
        persist_sync_state(&conn, &state, None, None, None).expect("persist should succeed");
        let restored = restore_sync_state(&conn)
            .expect("restore should not error")
            .expect("restored state should be Some");
        assert_eq!(
            restored.state, state,
            "DB round-trip failed for state: {:?}",
            state
        );
    }
}

// ===========================================================================
// WarningSeverity tests
// ===========================================================================

#[test]
fn test_warning_severity_display() {
    assert_eq!(format!("{}", WarningSeverity::Info), "info");
    assert_eq!(format!("{}", WarningSeverity::Warning), "warning");
    assert_eq!(format!("{}", WarningSeverity::Error), "error");
}

#[test]
fn test_warning_severity_equality() {
    assert_eq!(WarningSeverity::Info, WarningSeverity::Info);
    assert_eq!(WarningSeverity::Warning, WarningSeverity::Warning);
    assert_eq!(WarningSeverity::Error, WarningSeverity::Error);
    assert_ne!(WarningSeverity::Info, WarningSeverity::Warning);
    assert_ne!(WarningSeverity::Warning, WarningSeverity::Error);
}

// ===========================================================================
// Ledger invariant validation tests
// ===========================================================================

/// Create an in-memory DB with the minimal schema needed for invariant checks.
fn create_invariant_test_db() -> Connection {
    let conn = Connection::open_in_memory().expect("open in-memory db");
    conn.execute_batch(
        "
        CREATE TABLE acctrounds (
            id    TEXT PRIMARY KEY,
            rnd   INTEGER
        );

        CREATE TABLE accounttotals (
            id                           TEXT PRIMARY KEY,
            online                       INTEGER,
            onlinerewardunits            INTEGER,
            offline                      INTEGER,
            offlinerewardunits           INTEGER,
            notparticipating             INTEGER,
            notparticipatingrewardunits  INTEGER,
            rewardslevel                 INTEGER
        );

        CREATE TABLE accountbase (
            addrid                  INTEGER PRIMARY KEY NOT NULL,
            address                 BLOB NOT NULL,
            data                    BLOB,
            normalizedonlinebalance INTEGER
        );

        CREATE TABLE catchpointstate (
            id TEXT PRIMARY KEY,
            intval INTEGER,
            strval TEXT
        );
        ",
    )
    .expect("create schema");
    conn
}

/// Encode a minimal account data blob with status and micro_algos.
fn encode_minimal_account(status: u8, micro_algos: u64) -> Vec<u8> {
    let mut pairs: Vec<(rmpv::Value, rmpv::Value)> = Vec::new();
    if status != 0 {
        pairs.push((
            rmpv::Value::String("a".into()),
            rmpv::Value::from(status as u64),
        ));
    }
    if micro_algos != 0 {
        pairs.push((
            rmpv::Value::String("b".into()),
            rmpv::Value::from(micro_algos),
        ));
    }
    let val = rmpv::Value::Map(pairs);
    let mut buf = Vec::new();
    rmpv::encode::write_value(&mut buf, &val).expect("msgpack encode");
    buf
}

#[test]
fn test_validate_invariants_all_pass() {
    let conn = create_invariant_test_db();

    // Set up consistent data: round=100, two accounts (one online, one offline).
    conn.execute(
        "INSERT INTO acctrounds (id, rnd) VALUES ('acctbase', 100)",
        [],
    )
    .unwrap();

    // Online account: 1000 micro-algos
    let online_data = encode_minimal_account(1, 1000);
    conn.execute(
        "INSERT INTO accountbase (addrid, address, data, normalizedonlinebalance) \
         VALUES (1, X'0101010101010101010101010101010101010101010101010101010101010101', ?1, 100)",
        rusqlite::params![online_data],
    )
    .unwrap();

    // Offline account: 2000 micro-algos
    let offline_data = encode_minimal_account(0, 2000);
    conn.execute(
        "INSERT INTO accountbase (addrid, address, data, normalizedonlinebalance) \
         VALUES (2, X'0202020202020202020202020202020202020202020202020202020202020202', ?1, 0)",
        rusqlite::params![offline_data],
    )
    .unwrap();

    // Matching totals.
    conn.execute(
        "INSERT INTO accounttotals (id, online, onlinerewardunits, offline, offlinerewardunits, \
         notparticipating, notparticipatingrewardunits, rewardslevel) \
         VALUES ('', 1000, 0, 2000, 0, 0, 0, 0)",
        [],
    )
    .unwrap();

    // Catchpointstate with an entry.
    conn.execute(
        "INSERT INTO catchpointstate (id, intval) VALUES ('dbRound', 100)",
        [],
    )
    .unwrap();

    let warnings = validate_invariants(&conn);
    assert!(
        warnings.is_empty(),
        "expected no warnings, got: {:?}",
        warnings
            .iter()
            .map(|w| format!("[{}] {}", w.name, w.detail))
            .collect::<Vec<_>>()
    );
}

/// Encode an account data blob with status, micro_algos and rewards base
/// (`c`, go `RewardsBase`).
fn encode_account_with_rewards_base(status: u8, micro_algos: u64, rewards_base: u64) -> Vec<u8> {
    let val = rmpv::Value::Map(vec![
        (
            rmpv::Value::String("a".into()),
            rmpv::Value::from(status as u64),
        ),
        (
            rmpv::Value::String("b".into()),
            rmpv::Value::from(micro_algos),
        ),
        (
            rmpv::Value::String("c".into()),
            rmpv::Value::from(rewards_base),
        ),
    ]);
    let mut buf = Vec::new();
    rmpv::encode::write_value(&mut buf, &val).expect("msgpack encode");
    buf
}

/// go's `AccountTotals` count every account's `Money` at the totals'
/// rewards level, pending rewards included (`AddAccount` ->
/// `WithUpdatedRewards`; NotParticipating earns none). The invariant check
/// must sum the same way, or every ledger whose rewards level moved past its
/// accounts' bases reports a false mismatch: the catchpoint harness client
/// logged `stored=10000080000000000, actual=10000000000000000` (issue #2759).
#[test]
fn test_validate_invariants_totals_include_pending_rewards_like_go() {
    let conn = create_invariant_test_db();
    conn.execute(
        "INSERT INTO acctrounds (id, rnd) VALUES ('acctbase', 336)",
        [],
    )
    .unwrap();
    // online: 1e16 micro-algos at base 0, level 8 -> +1e10 units * 8
    // offline: 5_000_000 at base 6 -> +5 units * 2
    // not participating: 3_000_000 at base 0 -> no rewards
    let rows: [(u8, u64, u64, i64); 3] = [
        (1, 10_000_000_000_000_000, 0, 10_000_000_000),
        (0, 5_000_000, 6, 0),
        (2, 3_000_000, 0, 0),
    ];
    for (i, (status, micro, base, nob)) in rows.iter().enumerate() {
        let mut address = vec![0u8; 32];
        address[0] = i as u8 + 1;
        conn.execute(
            "INSERT INTO accountbase (addrid, address, data, normalizedonlinebalance)              VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                i as i64 + 1,
                address,
                encode_account_with_rewards_base(*status, *micro, *base),
                nob
            ],
        )
        .unwrap();
    }
    conn.execute(
        "INSERT INTO accounttotals (id, online, onlinerewardunits, offline, offlinerewardunits,          notparticipating, notparticipatingrewardunits, rewardslevel)          VALUES ('', 10000080000000000, 10000000000, 5000010, 5, 3000000, 3, 8)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO catchpointstate (id, intval) VALUES ('dbRound', 336)",
        [],
    )
    .unwrap();

    let warnings = validate_invariants(&conn);
    let totals: Vec<String> = warnings
        .iter()
        .filter(|w| w.name.starts_with("accounttotals_"))
        .map(|w| format!("[{}] {}", w.name, w.detail))
        .collect();
    assert!(totals.is_empty(), "go's totals flagged: {totals:?}");

    // a real mismatch still warns
    conn.execute(
        "UPDATE accounttotals SET online = 10000000000000000 WHERE id = ''",
        [],
    )
    .unwrap();
    let warnings = validate_invariants(&conn);
    let online = warnings
        .iter()
        .find(|w| w.name == "accounttotals_online")
        .expect("a stored total without the pending rewards is a mismatch");
    assert!(
        online.detail.contains("actual=10000080000000000"),
        "{}",
        online.detail
    );
}

#[test]
fn test_validate_invariants_missing_acctrounds() {
    let conn = create_invariant_test_db();
    // No acctrounds row inserted.

    // Add empty accounttotals to avoid that warning dominating.
    conn.execute(
        "INSERT INTO accounttotals (id, online, onlinerewardunits, offline, offlinerewardunits, \
         notparticipating, notparticipatingrewardunits, rewardslevel) \
         VALUES ('', 0, 0, 0, 0, 0, 0, 0)",
        [],
    )
    .unwrap();

    let warnings = validate_invariants(&conn);
    let acctrounds_warning = warnings.iter().find(|w| w.name == "acctrounds_missing");
    assert!(
        acctrounds_warning.is_some(),
        "expected acctrounds_missing warning, got: {:?}",
        warnings.iter().map(|w| &w.name).collect::<Vec<_>>()
    );
    assert_eq!(acctrounds_warning.unwrap().severity, WarningSeverity::Error);
}

#[test]
fn test_validate_invariants_totals_mismatch() {
    let conn = create_invariant_test_db();

    conn.execute(
        "INSERT INTO acctrounds (id, rnd) VALUES ('acctbase', 50)",
        [],
    )
    .unwrap();

    // One online account with 5000 micro-algos.
    let online_data = encode_minimal_account(1, 5000);
    conn.execute(
        "INSERT INTO accountbase (addrid, address, data, normalizedonlinebalance) \
         VALUES (1, X'0101010101010101010101010101010101010101010101010101010101010101', ?1, 50)",
        rusqlite::params![online_data],
    )
    .unwrap();

    // Stored totals say online=9999 (mismatch with actual 5000).
    conn.execute(
        "INSERT INTO accounttotals (id, online, onlinerewardunits, offline, offlinerewardunits, \
         notparticipating, notparticipatingrewardunits, rewardslevel) \
         VALUES ('', 9999, 0, 0, 0, 0, 0, 0)",
        [],
    )
    .unwrap();

    let warnings = validate_invariants(&conn);
    let totals_warning = warnings.iter().find(|w| w.name == "accounttotals_online");
    assert!(
        totals_warning.is_some(),
        "expected accounttotals_online warning"
    );
    assert_eq!(totals_warning.unwrap().severity, WarningSeverity::Warning);
    assert!(totals_warning.unwrap().detail.contains("9999"));
    assert!(totals_warning.unwrap().detail.contains("5000"));
}

#[test]
fn test_validate_invariants_missing_accounttotals() {
    let conn = create_invariant_test_db();

    conn.execute(
        "INSERT INTO acctrounds (id, rnd) VALUES ('acctbase', 10)",
        [],
    )
    .unwrap();

    // No accounttotals row.
    let warnings = validate_invariants(&conn);
    let missing = warnings.iter().find(|w| w.name == "accounttotals_missing");
    assert!(missing.is_some(), "expected accounttotals_missing warning");
    assert_eq!(missing.unwrap().severity, WarningSeverity::Error);
}

#[test]
fn test_validate_invariants_empty_catchpointstate() {
    let conn = create_invariant_test_db();

    conn.execute(
        "INSERT INTO acctrounds (id, rnd) VALUES ('acctbase', 10)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO accounttotals (id, online, onlinerewardunits, offline, offlinerewardunits, \
         notparticipating, notparticipatingrewardunits, rewardslevel) \
         VALUES ('', 0, 0, 0, 0, 0, 0, 0)",
        [],
    )
    .unwrap();
    // catchpointstate table exists but is empty.

    let warnings = validate_invariants(&conn);
    let cp_warning = warnings.iter().find(|w| w.name == "catchpointstate_empty");
    assert!(
        cp_warning.is_some(),
        "expected catchpointstate_empty warning"
    );
    assert_eq!(cp_warning.unwrap().severity, WarningSeverity::Info);
}

#[test]
fn test_validate_invariants_no_catchpointstate_table() {
    // Database without the catchpointstate table at all.
    let conn = Connection::open_in_memory().expect("open in-memory db");
    conn.execute_batch(
        "
        CREATE TABLE acctrounds (id TEXT PRIMARY KEY, rnd INTEGER);
        CREATE TABLE accounttotals (
            id TEXT PRIMARY KEY, online INTEGER, onlinerewardunits INTEGER,
            offline INTEGER, offlinerewardunits INTEGER,
            notparticipating INTEGER, notparticipatingrewardunits INTEGER,
            rewardslevel INTEGER
        );
        CREATE TABLE accountbase (
            addrid INTEGER PRIMARY KEY NOT NULL, address BLOB NOT NULL,
            data BLOB, normalizedonlinebalance INTEGER
        );
        INSERT INTO acctrounds (id, rnd) VALUES ('acctbase', 5);
        INSERT INTO accounttotals VALUES ('', 0, 0, 0, 0, 0, 0, 0);
        ",
    )
    .unwrap();

    let warnings = validate_invariants(&conn);
    // No catchpointstate_empty warning since the table doesn't exist.
    let cp_warning = warnings
        .iter()
        .find(|w| w.name.starts_with("catchpointstate"));
    assert!(
        cp_warning.is_none(),
        "should not warn about catchpointstate when table doesn't exist"
    );
}

#[test]
fn test_validate_invariants_multiple_account_statuses() {
    let conn = create_invariant_test_db();

    conn.execute(
        "INSERT INTO acctrounds (id, rnd) VALUES ('acctbase', 200)",
        [],
    )
    .unwrap();

    // Online: 1000
    let d1 = encode_minimal_account(1, 1000);
    conn.execute(
        "INSERT INTO accountbase (addrid, address, data, normalizedonlinebalance) \
         VALUES (1, X'0101010101010101010101010101010101010101010101010101010101010101', ?1, 10)",
        rusqlite::params![d1],
    )
    .unwrap();

    // Offline: 2000
    let d2 = encode_minimal_account(0, 2000);
    conn.execute(
        "INSERT INTO accountbase (addrid, address, data, normalizedonlinebalance) \
         VALUES (2, X'0202020202020202020202020202020202020202020202020202020202020202', ?1, 0)",
        rusqlite::params![d2],
    )
    .unwrap();

    // NotParticipating: 3000
    let d3 = encode_minimal_account(2, 3000);
    conn.execute(
        "INSERT INTO accountbase (addrid, address, data, normalizedonlinebalance) \
         VALUES (3, X'0303030303030303030303030303030303030303030303030303030303030303', ?1, 0)",
        rusqlite::params![d3],
    )
    .unwrap();

    // Matching totals.
    conn.execute(
        "INSERT INTO accounttotals (id, online, onlinerewardunits, offline, offlinerewardunits, \
         notparticipating, notparticipatingrewardunits, rewardslevel) \
         VALUES ('', 1000, 0, 2000, 0, 3000, 0, 0)",
        [],
    )
    .unwrap();

    conn.execute(
        "INSERT INTO catchpointstate (id, intval) VALUES ('dbRound', 200)",
        [],
    )
    .unwrap();

    let warnings = validate_invariants(&conn);
    assert!(
        warnings.is_empty(),
        "expected no warnings with 3 matching status categories, got: {:?}",
        warnings
            .iter()
            .map(|w| format!("[{}] {}", w.name, w.detail))
            .collect::<Vec<_>>()
    );
}

// ===========================================================================
// Issue #1625: `SyncOrchestrator::run` must not starve other tokio tasks
// ===========================================================================

/// A [`SyncBackend`] whose `download_catchpoint` blocks the calling thread
/// synchronously (`std::thread::sleep`, no `.await` point) before failing —
/// standing in, at test scale, for the real CPU-bound Merkle-trie rebuild
/// `run_verify_ledger` performs in-line against a real catchpoint (30-50+
/// minutes against ~22.47M mainnet accounts, per issue #1625's live
/// evidence). Failing right after the blocking sleep keeps the test fast
/// while still exercising the exact "long synchronous span inside
/// `SyncOrchestrator::run`" shape that starved the REST server.
struct SlowBlockingBackend {
    blocking_span: Duration,
}

impl algo_ledger::sync::SyncBackend for SlowBlockingBackend {
    fn download_catchpoint(
        &self,
        _genesis_id: &str,
        _round: u64,
        _dest_path: &std::path::Path,
    ) -> Result<(), algo_error::AlgoError> {
        std::thread::sleep(self.blocking_span);
        Err(algo_error::AlgoError::Ledger {
            message: "SlowBlockingBackend: stopping after the simulated blocking phase".to_string(),
        })
    }

    fn fetch_block_raw(
        &self,
        _round: u64,
    ) -> Result<(String, Vec<u8>, Vec<u8>), algo_error::AlgoError> {
        // `run_download_ledger` makes a best-effort early fetch of the
        // catchpoint round's block (issue #1649) before downloading; an
        // error there is non-fatal ("early cache unavailable"), whereas
        // `unimplemented!()` panicked the run task.
        Err(algo_error::AlgoError::Network {
            message: "SlowBlockingBackend does not serve blocks".to_string(),
        })
    }

    fn fetch_block(&self, _round: u64) -> Result<algo_types::Block, algo_error::AlgoError> {
        unimplemented!("not exercised by this test")
    }

    fn get_current_round(&self) -> Result<u64, algo_error::AlgoError> {
        unimplemented!("not exercised by this test")
    }

    fn discover_catchpoint(&self) -> Result<Option<String>, algo_error::AlgoError> {
        Ok(None)
    }
}

/// TDD for issue #1625: before the fix, `SyncOrchestrator::run` called the
/// fully-synchronous `run_phases` directly on whatever tokio worker thread
/// polled it. On a runtime with exactly one worker thread — standing in
/// for the low vCPU counts real GitHub Actions runners provide — a long
/// blocking span inside `run_phases` had nowhere else to run: it
/// monopolized the sole worker thread, and a concurrent task (standing in
/// for the REST server's `/v2/status` handler) could make zero progress
/// until the blocking span finished. `tokio::task::block_in_place` fixes
/// this by handing the worker thread's other queued tasks off to a
/// spun-up thread for the blocking span's duration.
///
/// Both `orch.run()` and the "REST-like" ticker are `tokio::spawn`ed as
/// pool tasks on a manually-built `worker_threads(1)` runtime (rather than
/// using `#[tokio::test]`'s implicit `block_on`, whose calling thread can
/// itself assist as an extra de facto worker and mask starvation) so they
/// are forced to genuinely compete for the one available pool thread.
///
/// This test fails against the pre-fix code: the ticker task cannot run
/// at all while `run_phases` blocks the sole worker thread, so its
/// increment count stays at (or near) zero instead of racing ahead during
/// the 600ms blocking span.
#[test]
fn run_does_not_starve_concurrent_tasks_during_blocking_phase_issue_1625() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("failed to build single-worker tokio runtime");

    rt.block_on(async {
        let dir = std::env::temp_dir().join(format!(
            "algod-rust-sync-starve-test-{}-{}",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        let _ = std::fs::create_dir_all(&dir);

        let mut config = test_config();
        config.db_path = dir.join("ledger");
        config.catchpoint_label =
            Some("100#KURJLS6EWBEVXTMLC7NP3NABTUMQP32QUJOBBW2TT23376L6RWJA".to_string());
        config.genesis_id = "mainnet-v1.0".to_string();

        let blocking_span = Duration::from_millis(600);
        let mut orch =
            SyncOrchestrator::with_backend(config, SlowBlockingBackend { blocking_span });

        // Stand-in for the REST server's own request-handling tasks: a
        // task that does the minimum possible unit of work (an atomic
        // increment) between cooperative yield points, as fast as the
        // scheduler will let it run. Unlike a timer-based ticker (whose
        // wakeups can be driven by reactor machinery independent of
        // whether *this* worker thread is free), this task can only make
        // progress when the scheduler actually dispatches it on the one
        // available pool thread — which is exactly what's at stake here:
        // with that thread wholly occupied running the synchronous,
        // non-yielding `run_phases` call, this task has nowhere to run at
        // all until `run_phases` returns control to the executor.
        let ticks = Arc::new(AtomicUsize::new(0));
        let ticks_task = ticks.clone();
        let ticker = tokio::spawn(async move {
            loop {
                ticks_task.fetch_add(1, Ordering::SeqCst);
                tokio::task::yield_now().await;
            }
        });

        // Spawn `orch.run()` as a pool task too (rather than `.await`ing
        // it inline on the `block_on` caller thread), so it and the
        // ticker both depend solely on the runtime's one pool worker
        // thread for scheduling.
        let run_started = Instant::now();
        let run_task = tokio::spawn(async move { orch.run().await });
        let result = run_task.await.expect("run task should not panic");
        let run_elapsed = run_started.elapsed();
        assert!(
            result.is_err(),
            "SlowBlockingBackend deliberately fails after its blocking span, got: {result:?}"
        );

        // Sample immediately — before giving the ticker any further
        // chance to run past this point — so this reflects concurrent
        // progress made *during* `orch.run()`'s blocking span, not
        // progress made afterward.
        let count = ticks.load(Ordering::SeqCst);
        ticker.abort();

        // `run_elapsed` is at least `blocking_span` either way; the
        // signal is whether the ticker made progress *concurrently* with
        // it. Starved (pre-fix): the sole worker thread is wholly
        // occupied inside the synchronous, never-yielding `run_phases`
        // call for the entire blocking span, so this task has no thread
        // to run on and cannot record a single increment until `run()`
        // returns control to the executor. Fixed: `block_in_place` hands
        // this worker thread's other ready tasks off to a freshly
        // spun-up thread for the blocking span's duration, so the ticker
        // races ahead there, racking up a large count (a tight
        // increment+yield loop with no other work) well before `run()`
        // returns.
        assert!(
            count >= 1_000,
            "a concurrent tokio task (standing in for the REST server) should keep making \
             progress throughout the {blocking_span:?} blocking phase inside \
             SyncOrchestrator::run (issue #1625) — only {count} increments had completed by \
             the time run() returned (after {run_elapsed:?}), indicating the sole worker \
             thread was starved rather than handed off to run other ready tasks"
        );

        let _ = std::fs::remove_dir_all(&dir);
    });
}

/// Each kind of inconsistency is reported under its own name.
#[test]
fn test_validate_invariants_names_each_inconsistency() {
    let conn = create_invariant_test_db();
    conn.execute(
        "INSERT INTO acctrounds (id, rnd) VALUES ('acctbase', -1)",
        [],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO accounttotals (id, online, onlinerewardunits, offline, offlinerewardunits, \
         notparticipating, notparticipatingrewardunits, rewardslevel) \
         VALUES ('', 0, 0, 7, 0, 9, 0, 0)",
        [],
    )
    .unwrap();

    let names: Vec<String> = validate_invariants(&conn)
        .into_iter()
        .map(|w| w.name)
        .collect();
    for name in [
        "acctrounds_negative",
        "accounttotals_offline",
        "accounttotals_notparticipating",
    ] {
        assert!(names.iter().any(|n| n == name), "{name}: {names:?}");
    }

    // A ledger without the account table: neither sum can be read.
    conn.execute("DROP TABLE accountbase", []).unwrap();
    let names: Vec<String> = validate_invariants(&conn)
        .into_iter()
        .map(|w| w.name)
        .collect();
    for name in ["accounttotals_scan", "normalizedonlinebalance_query"] {
        assert!(names.iter().any(|n| n == name), "{name}: {names:?}");
    }
}
