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

//! Round-trip tests for the catchpoint file writer (export).
//!
//! Builds a small go-algorand-shaped tracker database in memory, exports a
//! catchpoint file with [`export_catchpoint_file`], re-imports it with the
//! existing [`import_catchpoint_file`] pipeline, and asserts the resulting
//! state (and the catchpoint label) match.
//!
//! Format reference: `../go-algorand/ledger/catchpointfilewriter.go` and
//! `../go-algorand/ledger/catchpointtracker.go`.

use rusqlite::{params, Connection};

use algo_ledger::catchpoint::parser;
use algo_ledger::catchpoint::types::RESOURCE_FLAGS_OWNERSHIP;
use algo_ledger::catchpoint::verify::{
    calculate_online_accounts_hash, calculate_online_round_params_hash,
    calculate_sp_verification_hash, rebuild_trie_from_db,
};
use algo_ledger::catchpoint::{
    export_catchpoint_file, import_catchpoint_file, import_catchpoint_file_with_cancel,
    import_catchpoint_file_with_progress, validate_post_import, verify_catchpoint, CatchpointEntry,
    ExportOptions, ImportProgressUpdate, CATCHPOINT_FILE_VERSION_V8,
};
use algo_ledger::rewards::REWARD_UNITS;

const CTYPE_ASSET: i64 = 0;
const CTYPE_APP: i64 = 1;

const BALANCES_ROUND: u64 = 1000;
const BLOCK_DIGEST: [u8; 32] = [7u8; 32];

// ---------------------------------------------------------------------------
// Source-database fixtures
// ---------------------------------------------------------------------------

/// DDL for the live tracker tables the exporter reads. Column shapes mirror
/// `crates/core/algo-ledger/src/sqlite.rs` (which in turn mirrors
/// `../go-algorand/ledger/store/trackerdb/sqlitedriver/schema.go`).
const SOURCE_SCHEMA: &str = "
CREATE TABLE accountbase (
    addrid INTEGER PRIMARY KEY NOT NULL,
    address BLOB NOT NULL,
    data BLOB,
    normalizedonlinebalance INTEGER
);
CREATE UNIQUE INDEX accountbase_address_idx ON accountbase (address);
CREATE TABLE resources (
    addrid INTEGER NOT NULL,
    aidx INTEGER NOT NULL,
    data BLOB NOT NULL,
    ctype INTEGER NOT NULL DEFAULT -1,
    PRIMARY KEY (addrid, aidx)
) WITHOUT ROWID;
CREATE TABLE kvstore (key BLOB PRIMARY KEY, value BLOB);
CREATE TABLE onlineaccounts (
    address BLOB NOT NULL,
    updround INTEGER NOT NULL,
    normalizedonlinebalance INTEGER NOT NULL,
    votelastvalid INTEGER NOT NULL,
    data BLOB NOT NULL,
    PRIMARY KEY (address, updround)
);
CREATE TABLE onlineroundparamstail (rnd INTEGER PRIMARY KEY NOT NULL, data BLOB NOT NULL);
CREATE TABLE stateproofverification (
    lastattestedround INTEGER PRIMARY KEY NOT NULL,
    verificationcontext BLOB NOT NULL
);
CREATE TABLE accounttotals (
    id TEXT PRIMARY KEY,
    online INTEGER,
    onlinerewardunits INTEGER,
    offline INTEGER,
    offlinerewardunits INTEGER,
    notparticipating INTEGER,
    notparticipatingrewardunits INTEGER,
    rewardslevel INTEGER
);
";

fn addr(n: u8) -> [u8; 32] {
    [n; 32]
}

/// Shortest-form msgpack unsigned integer, as go-codec and
/// `algo_codec::canonical_*` emit.
fn uint(v: u64) -> Vec<u8> {
    if v <= 0x7f {
        vec![v as u8]
    } else if v <= 0xFF {
        vec![0xcc, v as u8]
    } else if v <= 0xFFFF {
        let mut b = vec![0xcd];
        b.extend_from_slice(&(v as u16).to_be_bytes());
        b
    } else if v <= 0xFFFF_FFFF {
        let mut b = vec![0xce];
        b.extend_from_slice(&(v as u32).to_be_bytes());
        b
    } else {
        let mut b = vec![0xcf];
        b.extend_from_slice(&v.to_be_bytes());
        b
    }
}

/// Minimal `baseAccountData`: `{"b": micro_algos}` (codec tag `b` = MicroAlgos).
fn account_blob(micro_algos: u64) -> Vec<u8> {
    let mut blob = vec![0x81, 0xa1, b'b'];
    blob.extend_from_slice(&uint(micro_algos));
    blob
}

/// `baseAccountData` with `MicroAlgos` plus declared resource totals:
/// `{"b": micro_algos, "i": total_asset_params, "j": total_assets,
///   "k": total_app_params, "l": total_app_local_states}`.
///
/// The importer's `processStagingBalances` cross-checks these totals
/// against the resources actually attached to the account (mirroring
/// go-algorand's `catchupaccessor.go` resource-count check — see
/// `TestCatchupAccessorResourceCountMismatch`), so any account with
/// resources in this fixture must declare matching totals here.
fn account_blob_with_resource_totals(
    micro_algos: u64,
    total_asset_params: u8,
    total_assets: u8,
    total_app_params: u8,
    total_app_local_states: u8,
) -> Vec<u8> {
    let mut fields: Vec<(u8, Vec<u8>)> = vec![(b'b', uint(micro_algos))];
    if total_asset_params != 0 {
        fields.push((b'i', uint(total_asset_params as u64)));
    }
    if total_assets != 0 {
        fields.push((b'j', uint(total_assets as u64)));
    }
    if total_app_params != 0 {
        fields.push((b'k', uint(total_app_params as u64)));
    }
    if total_app_local_states != 0 {
        fields.push((b'l', uint(total_app_local_states as u64)));
    }
    let mut blob = vec![0x80 | fields.len() as u8];
    for (key, value) in fields {
        blob.push(0xa1); // fixstr(1)
        blob.push(key);
        blob.extend_from_slice(&value);
    }
    blob
}

/// Owned asset `resourcesData`: `{"a": total, "y": OWNERSHIP}`.
fn asset_blob(total: u8) -> Vec<u8> {
    vec![
        0x82,
        0xa1,
        b'a',
        total,
        0xa1,
        b'y',
        RESOURCE_FLAGS_OWNERSHIP,
    ]
}

/// Owned app `resourcesData`: `{"q": program, "y": OWNERSHIP}`.
fn app_blob() -> Vec<u8> {
    vec![
        0x82,
        0xa1,
        b'q',
        0xc4,
        0x02,
        0x06,
        0x81,
        0xa1,
        b'y',
        RESOURCE_FLAGS_OWNERSHIP,
    ]
}

/// Minimal `BaseOnlineAccountData`: `{"Y": micro_algos}`.
fn online_blob(micro_algos: u8) -> Vec<u8> {
    vec![0x81, 0xa1, b'Y', micro_algos]
}

/// Minimal `OnlineRoundParamsData`: `{"online": supply}`.
fn online_round_params_blob(supply: u8) -> Vec<u8> {
    vec![0x81, 0xa6, b'o', b'n', b'l', b'i', b'n', b'e', supply]
}

/// `StateProofVerificationContext` blob: `{"pw": weight, "spround": round}`.
fn sp_context_blob(round: u8, weight: u8) -> Vec<u8> {
    vec![
        0x82, 0xa2, b'p', b'w', weight, 0xa7, b's', b'p', b'r', b'o', b'u', b'n', b'd', round,
    ]
}

/// Build the source tracker database with a handful of accounts, resources,
/// boxes, online accounts, round params and SP contexts.
fn build_source_db() -> Connection {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(SOURCE_SCHEMA).unwrap();

    // 5 accounts; #2 owns two assets (both owned+held), #4 owns an app
    // (owned+held). Their declared resource totals below must match, or the
    // importer's resource-count cross-check (TestCatchupAccessorResourceCountMismatch
    // parity) rejects the catchpoint.
    for i in 1u8..=5 {
        let data = match i {
            2 => account_blob_with_resource_totals(1_000 * i as u64, 2, 2, 0, 0),
            4 => account_blob_with_resource_totals(1_000 * i as u64, 0, 0, 1, 1),
            _ => account_blob(1_000 * i as u64),
        };
        conn.execute(
            "INSERT INTO accountbase(addrid, address, data, normalizedonlinebalance) \
             VALUES(?1, ?2, ?3, 0)",
            params![i as i64, addr(i).to_vec(), data],
        )
        .unwrap();
    }
    conn.execute(
        "INSERT INTO resources(addrid, aidx, data, ctype) VALUES(2, 101, ?1, ?2)",
        params![asset_blob(50), CTYPE_ASSET],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO resources(addrid, aidx, data, ctype) VALUES(2, 102, ?1, ?2)",
        params![asset_blob(60), CTYPE_ASSET],
    )
    .unwrap();
    conn.execute(
        "INSERT INTO resources(addrid, aidx, data, ctype) VALUES(4, 200, ?1, ?2)",
        params![app_blob(), CTYPE_APP],
    )
    .unwrap();

    for i in 1..=4u8 {
        conn.execute(
            "INSERT INTO kvstore(key, value) VALUES(?1, ?2)",
            params![
                format!("bx:box{i}").into_bytes(),
                format!("value{i}").into_bytes()
            ],
        )
        .unwrap();
    }

    // Online accounts, all inside the 320-round history horizon
    // (horizon = BALANCES_ROUND + 1 - 320 = 681).
    for (a, updround, vlv) in [(1u8, 900u64, 2000u64), (1, 950, 2000), (3, 990, 3000)] {
        conn.execute(
            "INSERT INTO onlineaccounts(address, updround, normalizedonlinebalance, votelastvalid, data) \
             VALUES(?1, ?2, ?3, ?4, ?5)",
            params![addr(a).to_vec(), updround as i64, 12345i64, vlv as i64, online_blob(a)],
        )
        .unwrap();
    }

    for rnd in [998u64, 999, 1000] {
        conn.execute(
            "INSERT INTO onlineroundparamstail(rnd, data) VALUES(?1, ?2)",
            params![rnd as i64, online_round_params_blob(rnd as u8 % 100)],
        )
        .unwrap();
    }

    for (round, weight) in [(10u8, 5u8), (20, 9)] {
        conn.execute(
            "INSERT INTO stateproofverification(lastattestedround, verificationcontext) \
             VALUES(?1, ?2)",
            params![round as i64, sp_context_blob(round, weight)],
        )
        .unwrap();
    }

    conn.execute(
        "INSERT INTO accounttotals VALUES('', 1000000, 10, 2000000, 20, 500000, 5, 42)",
        [],
    )
    .unwrap();

    conn
}

fn export_options() -> ExportOptions {
    ExportOptions {
        balances_round: BALANCES_ROUND,
        // Most tests in this file don't care about the lookback offset, so
        // they keep blocks_round == balances_round for simplicity.
        // `export_then_import_verifies_when_blocks_round_differs_from_balances_round`
        // below specifically covers the real-world case where the two
        // differ (issue #1056).
        blocks_round: BALANCES_ROUND,
        block_header_digest: BLOCK_DIGEST,
        ..Default::default()
    }
}

/// Run a single-text-column query and collect the rows, so two databases can
/// be compared without depending on rowid assignment.
fn rows_text(conn: &Connection, sql: &str) -> Vec<String> {
    let mut stmt = conn.prepare(sql).unwrap();
    let rows = stmt.query_map([], |row| row.get::<_, String>(0)).unwrap();
    rows.map(|r| r.unwrap()).collect()
}

const ACCOUNTS_SQL: &str =
    "SELECT hex(address) || ':' || hex(data) FROM accountbase ORDER BY rowid";
const RESOURCES_SQL: &str = "SELECT hex(a.address) || ':' || r.aidx || ':' || hex(r.data) \
     || ':' || r.ctype FROM resources r JOIN accountbase a ON a.rowid = r.addrid \
     ORDER BY a.address, r.aidx";
const KVSTORE_SQL: &str = "SELECT hex(key) || ':' || hex(value) FROM kvstore ORDER BY key";
const ONLINE_ACCOUNTS_SQL: &str = "SELECT hex(address) || ':' || updround || ':' \
     || normalizedonlinebalance || ':' || votelastvalid || ':' || hex(data) \
     FROM onlineaccounts ORDER BY address, updround";
const ONLINE_ROUND_PARAMS_SQL: &str =
    "SELECT rnd || ':' || hex(data) FROM onlineroundparamstail ORDER BY rnd";

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn export_then_import_round_trips_state_and_label() {
    let src = build_source_db();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("catchpoint.tar.gz");

    let result = export_catchpoint_file(&src, &path, &export_options()).unwrap();

    assert_eq!(result.total_accounts, 5);
    assert_eq!(result.total_kvs, 4);
    assert_eq!(result.total_online_accounts, 3);
    assert_eq!(result.total_online_round_params, 3);
    assert!(result.total_chunks >= 3, "{:?}", result);
    assert!(result.file_size > 0);
    assert!(result.label.starts_with(&format!("{BALANCES_ROUND}#")));

    // Re-import into a fresh database.
    let dst = Connection::open_in_memory().unwrap();
    let import = import_catchpoint_file(&dst, &path, REWARD_UNITS).unwrap();
    assert_eq!(import.round, BALANCES_ROUND);
    assert_eq!(import.stats.accounts, 5);
    assert_eq!(import.stats.kvs, 4);
    assert_eq!(import.stats.online_accounts, 3);
    assert_eq!(import.stats.online_round_params, 3);

    // Accounts (address + raw blob) must survive verbatim and in order.
    assert_eq!(rows_text(&src, ACCOUNTS_SQL), rows_text(&dst, ACCOUNTS_SQL));
    // Resources: compared by (address, aidx) since rowids are reassigned.
    assert_eq!(
        rows_text(&src, RESOURCES_SQL),
        rows_text(&dst, RESOURCES_SQL)
    );
    assert_eq!(rows_text(&src, KVSTORE_SQL), rows_text(&dst, KVSTORE_SQL));
    assert_eq!(
        rows_text(&src, ONLINE_ACCOUNTS_SQL),
        rows_text(&dst, ONLINE_ACCOUNTS_SQL)
    );
    assert_eq!(
        rows_text(&src, ONLINE_ROUND_PARAMS_SQL),
        rows_text(&dst, ONLINE_ROUND_PARAMS_SQL)
    );

    // Every label component must recompute identically on the imported DB.
    assert_eq!(
        rebuild_trie_from_db(&src).unwrap(),
        rebuild_trie_from_db(&dst).unwrap(),
        "balances merkle root changed across the round trip"
    );
    assert_eq!(
        calculate_sp_verification_hash(&src).unwrap(),
        calculate_sp_verification_hash(&dst).unwrap()
    );
    assert_eq!(
        calculate_online_accounts_hash(&src).unwrap(),
        calculate_online_accounts_hash(&dst).unwrap()
    );
    assert_eq!(
        calculate_online_round_params_hash(&src).unwrap(),
        calculate_online_round_params_hash(&dst).unwrap()
    );

    // And the importer-side verifier must accept the label we produced.
    let verified = verify_catchpoint(&dst, &BLOCK_DIGEST).unwrap();
    assert!(
        verified.success,
        "expected {} computed {}",
        verified.expected_label, verified.computed_label
    );
    assert_eq!(verified.computed_label, result.label);
    assert_eq!(verified.accounts_count, 5);
    // go's `CatchpointCatchupStats.VerifiedKVs` (issue #941) is backed by
    // this same post-import count once the Merkle trie verification
    // succeeds — see `crate::sync::SyncOrchestrator::run_verify_ledger`.
    assert_eq!(verified.kvs_count, 4);
}

/// Issue #1681: the same export -> import -> verify round trip, but into a
/// FILE-backed database so `verify_catchpoint` takes the production path
/// (parallel hashing workers, sorted-run spill, k-way merge, chunked trie
/// commit) instead of the in-memory fallback. The label go would compute is
/// the exporter's, so a successful verify proves the sorted-merge trie root
/// is the same as the reference root.
#[test]
fn file_backed_import_verifies_with_parallel_sorted_trie_rebuild() {
    let src = build_source_db();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("catchpoint.tar.gz");
    let result = export_catchpoint_file(&src, &path, &export_options()).unwrap();

    let dst = Connection::open(dir.path().join("dst.sqlite")).unwrap();
    dst.execute_batch("PRAGMA journal_mode=WAL").unwrap();
    import_catchpoint_file(&dst, &path, REWARD_UNITS).unwrap();

    let verified = verify_catchpoint(&dst, &BLOCK_DIGEST).unwrap();
    assert!(
        verified.success,
        "expected {} computed {}",
        verified.expected_label, verified.computed_label
    );
    assert_eq!(verified.computed_label, result.label);
    assert_eq!(verified.accounts_count, 5);
    assert_eq!(verified.kvs_count, 4);
    assert_eq!(
        verified.trie_root,
        rebuild_trie_from_db(&src).unwrap(),
        "persisted-trie root must equal the reference in-memory root"
    );
    let persisted: i64 = dst
        .query_row("SELECT COUNT(*) FROM accounthashes", [], |r| r.get(0))
        .unwrap();
    assert!(persisted > 0);
    // No spill directory left next to the database.
    let leftovers = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".catchpoint-verify-sort-")
        })
        .count();
    assert_eq!(leftovers, 0);
}

/// TDD for issue #1626: `verify_catchpoint`'s Merkle-trie rebuild must
/// persist the trie it builds to `accounthashes` instead of discarding it.
///
/// Before this fix, catchpoint import left `accounthashes` completely
/// empty after a successful verify (only the *staging* table gets renamed
/// by `CatchpointImporter::atomic_cutover`; nothing ever wrote trie pages
/// into it), so the very next normal ledger open
/// (`SqliteLedger::load_trie`) found no persisted trie and repeated the
/// entire from-scratch, fully-in-memory rebuild over every account/
/// resource/kv a SECOND time — on a real ~22M-account mainnet catchpoint,
/// this doubled both the wall-clock time and the number of multi-gigabyte
/// trie-construction episodes the process had to survive back to back,
/// a real contributor to `mainnet-node-soak.yml` dying under sustained
/// CPU/memory pressure during verify (issue #1626).
#[test]
fn verify_catchpoint_persists_the_rebuilt_trie_to_accounthashes() {
    let src = build_source_db();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("catchpoint.tar.gz");
    export_catchpoint_file(&src, &path, &export_options()).unwrap();

    let dst = Connection::open_in_memory().unwrap();
    import_catchpoint_file(&dst, &path, REWARD_UNITS).unwrap();

    // Before verify: import alone must not have populated accounthashes
    // (it only renames the empty staging table) — otherwise this test
    // would pass trivially without exercising the fix.
    let before: i64 = dst
        .query_row("SELECT COUNT(*) FROM accounthashes", [], |r| r.get(0))
        .unwrap();
    assert_eq!(
        before, 0,
        "accounthashes should still be empty immediately after import, before verify"
    );

    let verified = verify_catchpoint(&dst, &BLOCK_DIGEST).unwrap();
    assert!(verified.success);

    // After verify: the rebuilt trie must now be persisted as real paged
    // rows in accounthashes (at minimum the page-0 metadata row, plus at
    // least one node page for 5 accounts + 4 kvs).
    let after: i64 = dst
        .query_row("SELECT COUNT(*) FROM accounthashes", [], |r| r.get(0))
        .unwrap();
    assert!(
        after > 0,
        "verify_catchpoint must persist the rebuilt trie to accounthashes, found {after} rows"
    );
}

/// TDD for issue #1056: `verify_catchpoint` must accept a real-world
/// catchpoint whose `blocks_round` (the label's round, used to anchor the
/// block header digest) differs from `balances_round` (the account
/// snapshot round, which `acctrounds('acctbase')` is stamped with by
/// `CatchpointImporter::atomic_cutover`).
///
/// go-algorand's `blocks_round == balances_round + CatchpointLookback`
/// (320 by default) for every catchpoint above the lookback window — see
/// `ledger/catchpointtracker.go`'s `finishCatchpoint` and
/// `ledger/catchupaccessor.go`'s `StoreBalancesRound`/`VerifyCatchpoint`.
/// Before the fix, `verify_catchpoint` incorrectly compared
/// `acctrounds('acctbase')` (== `balances_round`) against the label's
/// `round` (== `blocks_round`) and rejected every such catchpoint.
#[test]
fn export_then_import_verifies_when_blocks_round_differs_from_balances_round() {
    const CATCHPOINT_LOOKBACK: u64 = 320;
    let blocks_round = BALANCES_ROUND + CATCHPOINT_LOOKBACK;

    let src = build_source_db();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("catchpoint.tar.gz");

    let options = ExportOptions {
        blocks_round,
        ..export_options()
    };
    let result = export_catchpoint_file(&src, &path, &options).unwrap();

    // The label round is blocks_round, not balances_round.
    assert!(result.label.starts_with(&format!("{blocks_round}#")));

    let dst = Connection::open_in_memory().unwrap();
    let import = import_catchpoint_file(&dst, &path, REWARD_UNITS).unwrap();
    // The importer stamps acctrounds('acctbase') from balances_round.
    assert_eq!(import.round, BALANCES_ROUND);

    // verify_catchpoint must succeed even though acctrounds('acctbase')
    // (balances_round) and the label's round (blocks_round) legitimately
    // differ by design.
    let verified = verify_catchpoint(&dst, &BLOCK_DIGEST).unwrap();
    assert!(
        verified.success,
        "expected {} computed {}",
        verified.expected_label, verified.computed_label
    );
    assert_eq!(verified.expected_label, result.label);
}

/// TDD for issue #941: `import_catchpoint_file_with_progress` must report a
/// live, monotonically-increasing `ImportProgressUpdate` on every imported
/// chunk — the hook `SyncOrchestrator` uses to populate `SyncProgress`'s
/// `catchpoint_total_accounts`/`catchpoint_processed_accounts`/
/// `catchpoint_total_kvs`/`catchpoint_processed_kvs` fields, which
/// ultimately back `GET /v2/status`'s `catchpoint-total-accounts`/etc.
/// (go: `CatchpointCatchupStats.TotalAccounts`/`ProcessedAccounts`/
/// `TotalKVs`/`ProcessedKVs`, updated by `updateLedgerFetcherProgress`).
#[test]
fn import_with_progress_reports_monotonic_counters_reaching_final_totals() {
    let src = build_source_db();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("catchpoint.tar.gz");

    // This fixture always splits into >= 3 chunks (see
    // `export_splits_accounts_across_chunks`), so the progress callback is
    // guaranteed to fire more than once — proving genuinely incremental
    // reporting, not just a single before/after snapshot.
    let result = export_catchpoint_file(&src, &path, &export_options()).unwrap();
    assert!(result.total_chunks >= 3, "{:?}", result);

    let dst = Connection::open_in_memory().unwrap();
    let mut updates: Vec<ImportProgressUpdate> = Vec::new();
    let import = import_catchpoint_file_with_progress(
        &dst,
        &path,
        REWARD_UNITS,
        Some(&mut |update: &ImportProgressUpdate| {
            updates.push(*update);
        }),
    )
    .unwrap();

    assert!(
        updates.len() >= 3,
        "expected at least one progress update per chunk, got {}: {:?}",
        updates.len(),
        updates
    );

    // Totals are known from the file header before any chunk is streamed,
    // so they must be constant and correct from the very first update.
    for u in &updates {
        assert_eq!(u.total_accounts, 5);
        assert_eq!(u.total_kvs, 4);
    }

    // Processed counts must never go backwards...
    for pair in updates.windows(2) {
        assert!(
            pair[1].processed_accounts >= pair[0].processed_accounts,
            "processed_accounts regressed: {:?} -> {:?}",
            pair[0],
            pair[1]
        );
        assert!(
            pair[1].processed_kvs >= pair[0].processed_kvs,
            "processed_kvs regressed: {:?} -> {:?}",
            pair[0],
            pair[1]
        );
    }
    // ...at least one update must show forward progress (not every chunk
    // touches both accounts and kvs, but the run as a whole must).
    assert!(updates.iter().any(|u| u.processed_accounts > 0));
    assert!(updates.iter().any(|u| u.processed_kvs > 0));

    // ...and the final update must land exactly on the completed import's
    // totals.
    let last = updates.last().unwrap();
    assert_eq!(last.processed_accounts, import.stats.accounts);
    assert_eq!(last.processed_kvs, import.stats.kvs);
    assert_eq!(import.stats.accounts, 5);
    assert_eq!(import.stats.kvs, 4);
}

/// Issue #2142: the streaming import stops between chunks once its token
/// fires, rolls back, and cuts nothing over (so a shutdown does not abandon it
/// mid-way); the uncancelled import of the same file still succeeds.
#[test]
fn import_stops_between_chunks_when_cancelled_and_cuts_nothing_over() {
    use algo_ledger::catchpoint::CatchpointError;
    use tokio_util::sync::CancellationToken;

    let src = build_source_db();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("catchpoint.tar.gz");
    let result = export_catchpoint_file(&src, &path, &export_options()).unwrap();
    assert!(result.total_chunks >= 3, "{:?}", result);

    let dst = Connection::open_in_memory().unwrap();
    let token = CancellationToken::new();
    let mut chunks_seen = 0u64;
    let err = import_catchpoint_file_with_cancel(
        &dst,
        &path,
        REWARD_UNITS,
        Some(&mut |_u: &ImportProgressUpdate| {
            chunks_seen += 1;
            if chunks_seen == 1 {
                token.cancel(); // fires after the first chunk
            }
        }),
        Some(&token),
    )
    .expect_err("a cancelled import is an error");
    assert!(matches!(err, CatchpointError::Cancelled), "{err:?}");
    assert_eq!(chunks_seen, 1, "no chunk is imported after the token fired");
    let live: i64 = dst
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE name IN ('accountbase', 'acctrounds')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(live, 0, "nothing was cut over");
    assert!(dst.is_autocommit(), "the open transaction was rolled back");

    // The same file imports fine without a fired token.
    let dst = Connection::open_in_memory().unwrap();
    let ok = import_catchpoint_file_with_cancel(
        &dst,
        &path,
        REWARD_UNITS,
        None,
        Some(&CancellationToken::new()),
    )
    .unwrap();
    assert_eq!(ok.stats.accounts, 5);
}

/// `import_catchpoint_file` (the callback-free entry point every existing
/// caller uses) must behave identically whether or not progress reporting
/// is wired in — `import_catchpoint_file_with_progress(..., None)` is a
/// pure superset, not a behavior change.
#[test]
fn import_without_progress_callback_matches_import_with_progress_none() {
    let src = build_source_db();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("catchpoint.tar.gz");
    export_catchpoint_file(&src, &path, &export_options()).unwrap();

    let dst_a = Connection::open_in_memory().unwrap();
    let a = import_catchpoint_file(&dst_a, &path, REWARD_UNITS).unwrap();

    let dst_b = Connection::open_in_memory().unwrap();
    let b = import_catchpoint_file_with_progress(&dst_b, &path, REWARD_UNITS, None).unwrap();

    assert_eq!(a.round, b.round);
    assert_eq!(a.stats, b.stats);
}

#[test]
fn exported_archive_has_go_layout() {
    let src = build_source_db();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("catchpoint.tar.gz");
    let result = export_catchpoint_file(&src, &path, &export_options()).unwrap();

    let reader = algo_ledger::catchpoint::parser::open(&path).unwrap();
    let entries = reader.collect_entries().unwrap();

    // content.msgpack first, then the SP context, then the balances chunks.
    match &entries[0] {
        CatchpointEntry::Header(h) => {
            assert_eq!(h.version, CATCHPOINT_FILE_VERSION_V8);
            assert_eq!(h.balances_round, BALANCES_ROUND);
            assert_eq!(h.blocks_round, BALANCES_ROUND);
            assert_eq!(h.total_accounts, 5);
            assert_eq!(h.total_kvs, 4);
            assert_eq!(h.total_online_accounts, 3);
            assert_eq!(h.total_online_round_params, 3);
            assert_eq!(h.total_chunks, result.total_chunks);
            assert_eq!(h.catchpoint, result.label);
            assert_eq!(h.block_header_digest.as_ref(), &BLOCK_DIGEST[..]);
            assert_eq!(h.totals.rewards_level, 42);
            assert_eq!(h.totals.online.money, 1_000_000);
        }
        other => panic!("first entry is not the header: {other:?}"),
    }
    assert!(matches!(
        entries[1],
        CatchpointEntry::StateProofVerification(_)
    ));
    assert_eq!(entries.len() as u64, 2 + result.total_chunks);

    // gzip magic — go publishes the final catchpoint file gzip-compressed.
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(&bytes[0..2], &[0x1f, 0x8b]);
}

#[test]
fn export_splits_accounts_across_chunks() {
    let src = build_source_db();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("chunked.tar");

    let opts = ExportOptions {
        accounts_per_chunk: 2,
        gzip: false,
        ..export_options()
    };
    let result = export_catchpoint_file(&src, &path, &opts).unwrap();

    // 5 accounts -> 3 account chunks, 4 kvs -> 2 chunks,
    // 3 online accounts -> 2 chunks, 3 round params -> 2 chunks.
    assert_eq!(result.total_chunks, 9);

    // Uncompressed tar is still readable and still round-trips.
    let bytes = std::fs::read(&path).unwrap();
    assert_ne!(&bytes[0..2], &[0x1f, 0x8b]);

    let dst = Connection::open_in_memory().unwrap();
    import_catchpoint_file(&dst, &path, REWARD_UNITS).unwrap();
    assert!(verify_catchpoint(&dst, &BLOCK_DIGEST).unwrap().success);
}

/// go-algorand's `TestExactAccountChunk` (catchpointfilewriter_test.go) pins
/// the boundary case where the row count is an *exact* multiple of the
/// chunk size: the writer must stop after the last full chunk rather than
/// emitting a spurious trailing empty chunk (an off-by-one in the
/// `count % chunk_size == 0` case). `export_splits_accounts_across_chunks`
/// above only exercises the general non-exact case (5 accounts / chunk 2 ->
/// remainder 1); this pins the exact-multiple boundary specifically.
#[test]
fn export_exact_multiple_of_chunk_size_produces_no_trailing_empty_chunk() {
    let src = build_source_db();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("exact_chunk.tar");

    // 5 accounts with accounts_per_chunk == 5 is an exact multiple: must
    // produce exactly 1 account chunk, never 2 (a spurious empty tail).
    let opts = ExportOptions {
        accounts_per_chunk: 5,
        gzip: false,
        ..export_options()
    };
    let result = export_catchpoint_file(&src, &path, &opts).unwrap();

    // 5 accounts -> 1 chunk, 4 kvs -> 1 chunk, 3 online accounts -> 1 chunk,
    // 3 round params -> 1 chunk. None of these leave a nonzero remainder
    // against a chunk size of 5, so every category must collapse to
    // exactly one chunk with no trailing empty one.
    assert_eq!(
        result.total_chunks, 4,
        "an exact multiple of the chunk size must not emit a trailing empty chunk"
    );

    let dst = Connection::open_in_memory().unwrap();
    import_catchpoint_file(&dst, &path, REWARD_UNITS).unwrap();
    assert!(verify_catchpoint(&dst, &BLOCK_DIGEST).unwrap().success);
}

#[test]
fn export_splits_oversized_account_resources() {
    let src = build_source_db();
    // Give account #5 more resources than fit in one chunk.
    for aidx in 300..306u64 {
        src.execute(
            "INSERT INTO resources(addrid, aidx, data, ctype) VALUES(5, ?1, ?2, ?3)",
            params![aidx as i64, asset_blob(1), CTYPE_ASSET],
        )
        .unwrap();
    }
    // Declare matching resource totals on account #5 (6 owned+held asset
    // resources) — the importer's resource-count cross-check requires it.
    src.execute(
        "UPDATE accountbase SET data = ?1 WHERE addrid = 5",
        params![account_blob_with_resource_totals(5_000, 6, 6, 0, 0)],
    )
    .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("oversized.tar.gz");
    let opts = ExportOptions {
        max_resources_per_chunk: 2,
        ..export_options()
    };
    export_catchpoint_file(&src, &path, &opts).unwrap();

    let dst = Connection::open_in_memory().unwrap();
    import_catchpoint_file(&dst, &path, REWARD_UNITS).unwrap();

    // All six resources land on the single account row for address #5.
    let count: i64 = dst
        .query_row(
            "SELECT COUNT(*) FROM resources r JOIN accountbase a ON a.rowid = r.addrid \
             WHERE a.address = ?1",
            params![addr(5).to_vec()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 6);
    assert_eq!(
        rebuild_trie_from_db(&src).unwrap(),
        rebuild_trie_from_db(&dst).unwrap()
    );
}

/// go-algorand's `TestCatchpointReadDatabaseOverflowAccounts`
/// (`catchpointfilewriter_test.go`) strengthens the single-oversized-account
/// case above (go's `TestCatchpointReadDatabaseOverflowSingleAccount`) to
/// *multiple* accounts that each individually overflow the per-chunk
/// resource budget, interleaved with normal (non-overflowing) accounts —
/// pinning that the writer's pending-chunk flush/reset around an oversized
/// account (`writer.rs`'s `pending`/`pending_resources` bookkeeping) doesn't
/// leak resources or record boundaries across account boundaries when it
/// happens more than once in the same export.
#[test]
fn export_splits_multiple_oversized_accounts_resources() {
    let src = build_source_db();
    // Account #1 (otherwise resource-free) overflows with 5 resources;
    // account #5 (otherwise resource-free) overflows with 4 resources.
    // Accounts #2/#3/#4 keep their original (non-overflowing) resource
    // counts from build_source_db(), so both oversized accounts have
    // ordinary accounts on either side of them in address order.
    for aidx in 400..405u64 {
        src.execute(
            "INSERT INTO resources(addrid, aidx, data, ctype) VALUES(1, ?1, ?2, ?3)",
            params![aidx as i64, asset_blob(1), CTYPE_ASSET],
        )
        .unwrap();
    }
    src.execute(
        "UPDATE accountbase SET data = ?1 WHERE addrid = 1",
        params![account_blob_with_resource_totals(1_000, 5, 5, 0, 0)],
    )
    .unwrap();

    for aidx in 500..504u64 {
        src.execute(
            "INSERT INTO resources(addrid, aidx, data, ctype) VALUES(5, ?1, ?2, ?3)",
            params![aidx as i64, asset_blob(2), CTYPE_ASSET],
        )
        .unwrap();
    }
    src.execute(
        "UPDATE accountbase SET data = ?1 WHERE addrid = 5",
        params![account_blob_with_resource_totals(5_000, 4, 4, 0, 0)],
    )
    .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("multi_oversized.tar.gz");
    let opts = ExportOptions {
        max_resources_per_chunk: 2,
        ..export_options()
    };
    export_catchpoint_file(&src, &path, &opts).unwrap();

    let dst = Connection::open_in_memory().unwrap();
    import_catchpoint_file(&dst, &path, REWARD_UNITS).unwrap();

    let resource_count_for = |conn: &Connection, address: u8| -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM resources r JOIN accountbase a ON a.rowid = r.addrid \
             WHERE a.address = ?1",
            params![addr(address).to_vec()],
            |row| row.get(0),
        )
        .unwrap()
    };

    // Every account's resources land back on its own address -- none
    // leaked into a neighboring account's row -- and the original
    // non-overflowing accounts (#2 has 2, #4 has 1) are untouched.
    assert_eq!(resource_count_for(&dst, 1), 5, "account #1's 5 resources");
    assert_eq!(
        resource_count_for(&dst, 2),
        2,
        "account #2's original 2 resources"
    );
    assert_eq!(
        resource_count_for(&dst, 4),
        1,
        "account #4's original 1 resource"
    );
    assert_eq!(resource_count_for(&dst, 5), 4, "account #5's 4 resources");

    // Full-state equivalence: the imported DB's merkle trie matches the
    // source's, proving no resource was dropped, duplicated, or
    // misattributed while flushing/resetting the pending-chunk state
    // around two separate oversized accounts in one export.
    assert_eq!(
        rebuild_trie_from_db(&src).unwrap(),
        rebuild_trie_from_db(&dst).unwrap()
    );
}

#[test]
fn export_zeroes_pre_horizon_online_update_round() {
    let src = build_source_db();
    // Rows older than the horizon (1000 + 1 - 320 = 681) for a new address:
    // go's tracker keeps only the newest (issue #2748: `onlineAccountsDelete`),
    // which has voting data (`{"D": 5000, "Y": 9}`, VoteLastValid set).
    let voting_blob = vec![0x82, 0xa1, b'D', 0xcd, 0x13, 0x88, 0xa1, b'Y', 9];
    for updround in [50i64, 100] {
        src.execute(
            "INSERT INTO onlineaccounts(address, updround, normalizedonlinebalance, votelastvalid, data) \
             VALUES(?1, ?2, 7, 5000, ?3)",
            params![addr(9).to_vec(), updround, voting_blob],
        )
        .unwrap();
    }
    // An address whose only pre-horizon row has no voting data: go deletes it.
    src.execute(
        "INSERT INTO onlineaccounts(address, updround, normalizedonlinebalance, votelastvalid, data) \
         VALUES(?1, 100, 7, 5000, ?2)",
        params![addr(10).to_vec(), online_blob(10)],
    )
    .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("horizon.tar.gz");
    export_catchpoint_file(&src, &path, &export_options()).unwrap();

    let dst = Connection::open_in_memory().unwrap();
    import_catchpoint_file(&dst, &path, REWARD_UNITS).unwrap();

    let updround: i64 = dst
        .query_row(
            "SELECT updround FROM onlineaccounts WHERE address = ?1",
            params![addr(9).to_vec()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        updround, 0,
        "pre-horizon updateRound must be normalized to 0 (go: \
         catchpointOnlineAccountsIterWrapper.GetItem)"
    );
    let dropped: i64 = dst
        .query_row(
            "SELECT COUNT(*) FROM onlineaccounts WHERE address = ?1",
            params![addr(10).to_vec()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        dropped, 0,
        "a pre-horizon row without voting data is not in go's tracker (onlineAccountsDelete)"
    );

    // The label still verifies: the exporter hashes the normalized stream.
    assert!(verify_catchpoint(&dst, &BLOCK_DIGEST).unwrap().success);
}

#[test]
fn export_without_online_data_omits_online_chunks() {
    let src = build_source_db();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("no-online.tar.gz");

    let opts = ExportOptions {
        include_online_data: false,
        ..export_options()
    };
    let result = export_catchpoint_file(&src, &path, &opts).unwrap();
    assert_eq!(result.total_online_accounts, 0);
    assert_eq!(result.total_online_round_params, 0);

    let dst = Connection::open_in_memory().unwrap();
    import_catchpoint_file(&dst, &path, REWARD_UNITS).unwrap();
    let count: i64 = dst
        .query_row("SELECT COUNT(*) FROM onlineaccounts", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 0);
}

// ---------------------------------------------------------------------------
// Catchpoint file-format version selection (issue #752)
// ---------------------------------------------------------------------------
//
// Mirrors go-algorand's `catchpointTracker.createCatchpoint`
// (`ledger/catchpointtracker.go:810-827`): the file-format version is
// selected from `EnableCatchpointsWithSPContexts` (v38+) and
// `EnableCatchpointsWithOnlineAccounts` (v40+), not hardcoded.

#[test]
fn select_catchpoint_file_version_matches_go() {
    use algo_ledger::catchpoint::select_catchpoint_file_version;
    use algo_ledger::catchpoint::{
        CATCHPOINT_FILE_VERSION_V6, CATCHPOINT_FILE_VERSION_V7, CATCHPOINT_FILE_VERSION_V8,
    };

    // Neither flag (pre-v38): V6.
    assert_eq!(
        select_catchpoint_file_version(false, false).unwrap(),
        CATCHPOINT_FILE_VERSION_V6
    );
    // SP contexts only (v38-v39): V7.
    assert_eq!(
        select_catchpoint_file_version(true, false).unwrap(),
        CATCHPOINT_FILE_VERSION_V7
    );
    // Both (v40+, current): V8.
    assert_eq!(
        select_catchpoint_file_version(true, true).unwrap(),
        CATCHPOINT_FILE_VERSION_V8
    );
    // Online accounts without SP contexts is invalid (go:
    // `createCatchpoint`'s own error for this combination) -- structurally
    // unreachable via the real per-version consensus table (online accounts
    // only ever activates at v40, after SP contexts at v38), but the
    // override/consensus.json path (issue #762) could still construct it.
    let err = select_catchpoint_file_version(false, true).unwrap_err();
    assert!(err.to_string().contains("SP contexts not enabled"));
}

/// List the tar entry names of a (possibly gzipped) catchpoint file, for
/// asserting shape (e.g. that a V6 export has no SP-verification entry).
fn tar_entry_names(path: &std::path::Path) -> Vec<String> {
    let bytes = std::fs::read(path).unwrap();
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&bytes[..]));
    archive
        .entries()
        .unwrap()
        .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
        .collect()
}

#[test]
fn export_v6_selection_omits_sp_verification_entry_and_verifies() {
    // Issue #766: `enable_sp_contexts: false` selects V6 (the format used by
    // every consensus version before v38's `EnableCatchpointsWithSPContexts`).
    // A real V6 catchpoint file has no `stateProofVerificationContext.msgpack`
    // entry at all (go: `catchpointTracker.createCatchpoint` only calls
    // `getSPVerificationData` when `EnableCatchpointsWithSPContexts` is set),
    // and its label omits the SP-verification hash component entirely (go:
    // `MakeCatchpointLabelMakerV6`, `ledger/ledgercore/catchpointlabel.go`).
    let src = build_source_db();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v6.tar.gz");

    let opts = ExportOptions {
        enable_sp_contexts: false,
        include_online_data: false,
        ..export_options()
    };
    export_catchpoint_file(&src, &path, &opts).unwrap();

    let entries = tar_entry_names(&path);
    assert!(
        entries.contains(&"content.msgpack".to_string()),
        "entries: {entries:?}"
    );
    assert!(
        !entries
            .iter()
            .any(|n| n == "stateProofVerificationContext.msgpack"),
        "V6 export must not carry an SP-verification tar entry, got: {entries:?}"
    );

    let bytes = std::fs::read(&path).unwrap();
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&bytes[..]));
    let mut found_version = None;
    for entry in archive.entries().unwrap() {
        use std::io::Read as _;
        let mut entry = entry.unwrap();
        if entry.path().unwrap().to_string_lossy() == "content.msgpack" {
            let mut data = Vec::new();
            entry.read_to_end(&mut data).unwrap();
            let header: algo_ledger::catchpoint::CatchpointFileHeader =
                rmp_serde::from_slice(&data).unwrap();
            found_version = Some(header.version);
        }
    }
    assert_eq!(
        found_version,
        Some(algo_ledger::catchpoint::CATCHPOINT_FILE_VERSION_V6)
    );

    // Importable, and the label round-trips: verify_catchpoint reconstructs
    // the label with `make_catchpoint_label_v6` for a V6-versioned DB and
    // must match what the exporter wrote into the header.
    let dst = Connection::open_in_memory().unwrap();
    import_catchpoint_file(&dst, &path, REWARD_UNITS).unwrap();
    let verified = verify_catchpoint(&dst, &BLOCK_DIGEST).unwrap();
    assert!(
        verified.success,
        "V6 label mismatch: expected {}, computed {}",
        verified.expected_label, verified.computed_label
    );
}

#[test]
fn export_with_sp_contexts_and_no_online_data_selects_v7() {
    // The combination this writer already fully supports content-wise:
    // SP-verification blob present, online-accounts tables omitted.
    let src = build_source_db();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v7.tar.gz");

    let opts = ExportOptions {
        enable_sp_contexts: true,
        include_online_data: false,
        ..export_options()
    };
    export_catchpoint_file(&src, &path, &opts).unwrap();

    use std::io::Read as _;
    let bytes = std::fs::read(&path).unwrap();
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&bytes[..]));
    let mut found_version = None;
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        if entry.path().unwrap().to_string_lossy() == "content.msgpack" {
            let mut data = Vec::new();
            entry.read_to_end(&mut data).unwrap();
            let header: algo_ledger::catchpoint::CatchpointFileHeader =
                rmp_serde::from_slice(&data).unwrap();
            found_version = Some(header.version);
        }
    }
    assert_eq!(
        found_version,
        Some(algo_ledger::catchpoint::CATCHPOINT_FILE_VERSION_V7)
    );

    // And it must still be importable (this writer's V7 content is real,
    // not just a relabeled V8 file).
    let dst = Connection::open_in_memory().unwrap();
    import_catchpoint_file(&dst, &path, REWARD_UNITS).unwrap();

    // Regression guard (found while implementing issue #766): a V7 file's
    // label must be built with `make_catchpoint_label_v7` (block_hash ||
    // balances_root || totals || sp_hash), NOT the V8 maker, which appends
    // two extra hash components (online-accounts / online-round-params)
    // that don't exist in a V7 label at all -- even when those components
    // happen to be "hash of an empty stream" rather than omitted, they still
    // change the final SHA512/256 input and thus the label. Before the
    // fix, `verify_catchpoint`'s version-dispatched label reconstruction
    // (V7 => `make_catchpoint_label_v7`) silently disagreed with what the
    // exporter had written into the header.
    let verified = verify_catchpoint(&dst, &BLOCK_DIGEST).unwrap();
    assert!(
        verified.success,
        "V7 label mismatch: expected {}, computed {}",
        verified.expected_label, verified.computed_label
    );
}

// ---------------------------------------------------------------------------
// Atomic file write (issue #794)
// ---------------------------------------------------------------------------
//
// `export_catchpoint_file` must never leave a truncated/partial file visible
// at `out_path`: it writes the final archive to a temp file in the same
// directory and only `rename`s it into place after the write (and an fsync)
// has succeeded. A reader (the catchpoint download HTTP handler, an
// operator's `cp`, or a later restart) must only ever observe either the
// previous file or the fully-written new one, never a half-written one.

#[test]
fn export_leaves_no_temp_file_behind_after_success() {
    let src = build_source_db();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("catchpoint.tar.gz");

    export_catchpoint_file(&src, &path, &export_options()).unwrap();

    assert!(path.exists(), "final catchpoint file must exist");
    let leftovers: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n != "catchpoint.tar.gz")
        .collect();
    assert!(
        leftovers.is_empty(),
        "no scratch/temp files should survive a successful export, found: {leftovers:?}"
    );
}

#[test]
fn export_failure_never_corrupts_or_replaces_the_destination() {
    // Force the final `rename` step to fail deterministically and
    // cross-platform by making the destination an existing, non-empty
    // directory (renaming a file onto an existing directory always fails,
    // on both Unix and Windows) -- this stands in for "the process was
    // killed/crashed after the temp file was written but before the atomic
    // rename completed", which is exactly the class of failure the
    // temp-file-then-rename scheme exists to make safe.
    let src = build_source_db();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("catchpoint.tar.gz");

    std::fs::create_dir(&path).unwrap();
    let sentinel = path.join("sentinel.txt");
    std::fs::write(&sentinel, b"old contents must survive").unwrap();

    let result = export_catchpoint_file(&src, &path, &export_options());
    assert!(
        result.is_err(),
        "export must report the rename failure, not silently succeed"
    );

    // The "old" thing at the destination path must be completely untouched.
    assert!(path.is_dir(), "destination directory must survive intact");
    assert_eq!(
        std::fs::read(&sentinel).unwrap(),
        b"old contents must survive"
    );

    // And no leftover scratch/temp file should be left behind in the parent
    // directory after the failed attempt.
    let leftovers: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n != "catchpoint.tar.gz")
        .collect();
    assert!(
        leftovers.is_empty(),
        "a failed export must not leave temp files behind, found: {leftovers:?}"
    );
}

#[test]
fn export_of_empty_ledger_produces_importable_file() {
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch(SOURCE_SCHEMA).unwrap();
    conn.execute(
        "INSERT INTO accounttotals VALUES('', 0, 0, 0, 0, 0, 0, 0)",
        [],
    )
    .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("empty.tar.gz");
    let result = export_catchpoint_file(&conn, &path, &export_options()).unwrap();
    assert_eq!(result.total_accounts, 0);
    assert_eq!(result.total_chunks, 0);

    let dst = Connection::open_in_memory().unwrap();
    let import = import_catchpoint_file(&dst, &path, REWARD_UNITS).unwrap();
    assert_eq!(import.stats.accounts, 0);
    assert!(verify_catchpoint(&dst, &BLOCK_DIGEST).unwrap().success);
}

/// What is wrong in an imported database stops the verification (the errors go
/// returns from `BuildMerkleTrie` / `GetVerifyData` / `VerifyCatchpoint`), or
/// fails the comparison of the label.
#[test]
fn damaged_import_does_not_verify() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("catchpoint.tar.gz");
    export_catchpoint_file(&build_source_db(), &path, &export_options()).unwrap();
    let import = || {
        let conn = Connection::open_in_memory().unwrap();
        import_catchpoint_file(&conn, &path, REWARD_UNITS).unwrap();
        conn
    };

    let version = format!(
        "UPDATE catchpointstate SET intval = 1 WHERE id = '{}'",
        algo_ledger::catchpoint::state_keys::CATCHUP_VERSION
    );
    for (damage, expected) in [
        ("SELECT 1", "verified"),
        ("UPDATE kvstore SET value = x'00'", "another label"),
        ("UPDATE resources SET ctype = 0", "another label"),
        ("UPDATE acctrounds SET rnd = 999", "acctrounds mismatch"),
        (&version, "unsupported catchpoint version 1"),
        (
            "UPDATE accountbase SET address = x'0102' WHERE addrid = 1",
            "bad address length: 2",
        ),
        (
            "UPDATE accountbase SET data = x'c1' WHERE addrid = 1",
            "decode",
        ),
        ("UPDATE resources SET data = x''", "too few bytes"),
        ("UPDATE kvstore SET value = 'text'", "Invalid type"),
        (
            "UPDATE stateproofverification SET verificationcontext = x'c1'",
            "decode state proof",
        ),
        ("DROP TABLE onlineaccounts", "no such table: onlineaccounts"),
        (
            "DROP TABLE onlineroundparamstail",
            "no such table: onlineroundparamstail",
        ),
        ("DROP TABLE accounthashes", "no such table: accounthashes"),
        ("DELETE FROM accounttotals", "Query returned no rows"),
        (
            "DELETE FROM catchpointstate",
            "failed to read catchpointstate",
        ),
        ("DELETE FROM acctrounds", "failed to read acctrounds"),
    ] {
        let conn = import();
        conn.execute_batch(damage).unwrap();
        let got = match verify_catchpoint(&conn, &BLOCK_DIGEST) {
            Ok(v) if v.success => "verified".to_string(),
            Ok(_) => "another label".to_string(),
            Err(e) => e.to_string(),
        };
        assert!(got.contains(expected), "{damage}: {got}");
    }

    for (damage, round, expected) in [
        ("SELECT 1", BALANCES_ROUND, "[]"),
        ("SELECT 1", 1, "'acctbase' is 1000, expected 1"),
        (
            "UPDATE accounttotals SET online = -1, offline = 1",
            BALANCES_ROUND,
            "overflow",
        ),
        (
            "UPDATE accounttotals SET online = 0, offline = 0, notparticipating = 0",
            BALANCES_ROUND,
            "is zero",
        ),
        (
            "INSERT INTO assetcreators(asset, creator, ctype) VALUES(9, x'09', 0)",
            BALANCES_ROUND,
            "1 assetcreators entries",
        ),
        (
            "UPDATE acctrounds SET rnd = 7 WHERE id = 'hashbase'",
            BALANCES_ROUND,
            "hashbase round (7)",
        ),
        (
            "DELETE FROM acctrounds WHERE id = 'hashbase'",
            BALANCES_ROUND,
            "hashbase entry missing",
        ),
    ] {
        let conn = import();
        conn.execute_batch(damage).unwrap();
        let got = match validate_post_import(&conn, round) {
            Ok(warnings) => format!("{warnings:?}"),
            Err(e) => e.to_string(),
        };
        assert!(got.contains(expected), "{damage}: {got}");
    }
}

/// Accounts and resources spread over the chunks of a file as go's
/// `encodedAccountsBatchIter` spreads them
/// (`tools/catchpoint-chunks-oracle/main.go`, which documents the row format).
#[test]
fn accounts_are_split_into_chunks_as_in_go() {
    let dir = tempfile::tempdir().unwrap();
    for (i, row) in include_str!("fixtures/catchpoint_chunks_go.txt")
        .lines()
        .enumerate()
    {
        let [accounts_per_chunk, resources_per_chunk, held, go] =
            row.split(' ').collect::<Vec<_>>()[..]
        else {
            panic!("bad row {row}");
        };
        let src = build_source_db();
        src.execute_batch("DELETE FROM accountbase; DELETE FROM resources; BEGIN")
            .unwrap();
        for (a, n) in held
            .split(',')
            .map(|n| n.parse::<u8>().unwrap())
            .enumerate()
        {
            let id = a as u8 + 1;
            src.execute(
                "INSERT INTO accountbase(addrid, address, data) VALUES(?1, ?2, ?3)",
                params![
                    id,
                    addr(id),
                    account_blob_with_resource_totals(1, 0, n, 0, 0)
                ],
            )
            .unwrap();
            for r in 0..i64::from(n) {
                // `{"l": 1}`: a holding of 1
                src.execute(
                    "INSERT INTO resources(addrid, aidx, data, ctype) VALUES(?1, ?2, x'81a16c01', 0)",
                    params![id, 100 * a as i64 + r + 1],
                )
                .unwrap();
            }
        }
        src.execute_batch("COMMIT").unwrap();

        let path = dir.path().join(format!("{i}.tar"));
        let opts = ExportOptions {
            accounts_per_chunk: accounts_per_chunk.parse().unwrap(),
            max_resources_per_chunk: resources_per_chunk.parse().unwrap(),
            gzip: false,
            ..export_options()
        };
        export_catchpoint_file(&src, &path, &opts).unwrap();
        let mut chunks = Vec::new();
        for entry in parser::open(&path).unwrap().collect_entries().unwrap() {
            let CatchpointEntry::Chunk(chunk) = entry else {
                continue;
            };
            let records = chunk.balances.iter().map(|b| {
                let more = if b.expecting_more_entries { "+" } else { "" };
                format!("{}:{}{more}", b.address[0], b.resources.len())
            });
            chunks.push(records.collect::<Vec<_>>().join(","));
        }
        chunks.retain(|c| !c.is_empty());
        assert_eq!(chunks.join("|"), go, "{row}");
    }
}

/// What the exporter cannot represent is an error, not a wrong file.
#[test]
fn damaged_ledger_is_not_exported() {
    let dir = tempfile::tempdir().unwrap();
    for (damage, expected) in [
        (
            "UPDATE accountbase SET address = x'01' WHERE addrid = 1",
            "bad address length",
        ),
        (
            "UPDATE onlineaccounts SET address = x'01' WHERE updround = 900",
            "in onlineaccounts",
        ),
        (
            "UPDATE onlineaccounts SET updround = 5, data = x'c1' WHERE updround = 900",
            "decode",
        ),
        ("DROP TABLE kvstore", "no such table: kvstore"),
    ] {
        let src = build_source_db();
        src.execute_batch(damage).unwrap();
        let path = dir.path().join("nested/damaged.tar");
        let err = export_catchpoint_file(&src, &path, &export_options()).unwrap_err();
        assert!(err.to_string().contains(expected), "{damage}: {err}");
        let left: Vec<_> = std::fs::read_dir(dir.path().join("nested"))
            .unwrap()
            .collect();
        assert!(left.is_empty(), "{damage}: {left:?}");
    }
    for opts in [
        ExportOptions {
            accounts_per_chunk: 0,
            ..export_options()
        },
        ExportOptions {
            max_resources_per_chunk: 0,
            ..export_options()
        },
    ] {
        let path = dir.path().join("zero.tar");
        let err = export_catchpoint_file(&build_source_db(), &path, &opts).unwrap_err();
        assert!(err.to_string().contains("must be non-zero"), "{err}");
    }
}
