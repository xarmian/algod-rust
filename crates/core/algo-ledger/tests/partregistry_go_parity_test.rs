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

//! Issue #2909: `partregistry.sqlite` is go's. The fixtures are written by
//! go-algorand v5.1.2 (`tools/partregistry-oracle`), and the JSON next to each
//! is what go reads from it.

use std::path::{Path, PathBuf};

use algo_consensus_crypto::merklesig;
use algo_consensus_crypto::{OneTimeSignatureSecrets, VrfKeypair};
use algo_ledger::participation::{
    delete_old_key_material, Participation, ParticipationAction, ParticipationStore,
};
use algo_types::{Address, Round};
use base64::Engine as _;
use rusqlite::{params, Connection};
use serde_json::Value;

/// `PARTREGISTRY_FIXTURES` points CI at registries go has just written.
fn fixture(name: &str) -> PathBuf {
    std::env::var_os("PARTREGISTRY_FIXTURES")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/partregistry")
        })
        .join(name)
}

fn expected(name: &str) -> Value {
    serde_json::from_slice(&std::fs::read(fixture(name)).unwrap()).unwrap()
}

/// A copy of a fixture to open: opening writes to the file.
fn copy(dir: &tempfile::TempDir, name: &str) -> PathBuf {
    let to = dir.path().join("partregistry.sqlite");
    std::fs::copy(fixture(name), &to).unwrap();
    to
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn schema(path: &Path) -> (i64, Vec<String>) {
    let conn = Connection::open(path).unwrap();
    let version = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND name != 'walErase'
             ORDER BY name",
        )
        .unwrap();
    let sql = stmt
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    (version, sql)
}

fn expected_schema(want: &Value) -> (i64, Vec<String>) {
    (
        want["userVersion"].as_i64().unwrap(),
        want["schema"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect(),
    )
}

/// Every record of the store against what go reads.
fn assert_records(store: &ParticipationStore, want: &Value) {
    let records = store.get_all().unwrap();
    let want = want["records"].as_array().unwrap();
    assert_eq!(records.len(), want.len());
    for go in want {
        let id = go["id"].as_str().unwrap();
        let r = records
            .iter()
            .find(|r| r.participation_id.to_string() == id)
            .unwrap_or_else(|| panic!("no record {id}"));
        let n = |key: &str| go[key].as_u64().unwrap();
        assert_eq!(r.account.to_string(), go["account"].as_str().unwrap());
        assert_eq!(
            [
                r.first_valid.0,
                r.last_valid.0,
                r.key_dilution,
                r.last_vote.0,
                r.last_block_proposal.0,
                r.last_state_proof.0,
                r.effective_first.0,
                r.effective_last.0,
            ],
            [
                n("first"),
                n("last"),
                n("dilution"),
                n("lastVote"),
                n("lastBlockProposal"),
                n("lastStateProof"),
                n("effectiveFirst"),
                n("effectiveLast"),
            ],
            "{id}"
        );

        // Stored without VRF and voting secrets: go lists zero keys.
        if go["voting"] == "gA==" {
            assert_eq!(r.vote_id, Some([0; 32]), "{id}");
            assert_eq!(r.vrf_public_key.unwrap().0, [0; 32], "{id}");
            let part = store.get_for_round(&r.participation_id, r.first_valid);
            assert!(part.unwrap().is_none(), "{id}: nothing to sign with");
            continue;
        }

        let part = store
            .get_for_round(&r.participation_id, r.first_valid)
            .unwrap()
            .unwrap_or_else(|| panic!("no secrets for {id}"));
        assert_eq!(b64(&part.voting.to_msgpack()), go["voting"], "{id} voting");
        assert_eq!(r.vote_id, Some(part.voting.verifier()), "{id} vote id");
        let vrf = [
            &[0x82, 0xa2, b'P', b'K', 0xc4, 32][..],
            &part.vrf.pk.0,
            &[0xa2, b'S', b'K', 0xc4, 64],
            part.vrf.sk.as_bytes(),
        ]
        .concat();
        assert_eq!(b64(&vrf), go["vrf"], "{id} vrf");
        assert_eq!(r.vrf_public_key, Some(part.vrf.pk), "{id} vrf pk");

        let verifier = r
            .state_proof_verifier
            .as_ref()
            .map(|v| b64(&v.to_msgpack()))
            .unwrap_or_default();
        assert_eq!(verifier, go["stateProof"], "{id} state proof");
        for key in go["stateProofKeys"].as_array().unwrap() {
            let round = key["round"].as_u64().unwrap();
            let signer = part
                .state_proof_secrets
                .as_ref()
                .and_then(|s| s.get_key(round))
                .unwrap_or_else(|| panic!("{id}: no state proof key for {round}"));
            assert_eq!(b64(&signer.to_msgpack()), key["key"], "{id} key {round}");
        }
    }
}

#[test]
fn a_registry_written_by_go_opens_with_the_same_keys() {
    let dir = tempfile::tempdir().unwrap();
    let path = copy(&dir, "go_current.sqlite");
    let store = ParticipationStore::open(&path).unwrap();
    let want = expected("go_current.json");
    assert_records(&store, &want);
    assert_eq!(schema(&path), expected_schema(&want));
}

#[test]
fn a_version_1_registry_is_upgraded_as_go_upgrades_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = copy(&dir, "go_v1.sqlite");
    let store = ParticipationStore::open(&path).unwrap();
    let want = expected("go_v1.json");
    assert_records(&store, &want);
    assert_eq!(schema(&path), expected_schema(&want));
}

#[test]
fn a_new_registry_has_gos_schema() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("partregistry.sqlite");
    drop(ParticipationStore::open(&path).unwrap());
    assert_eq!(schema(&path), expected_schema(&expected("go_current.json")));
}

fn participation(seed: u8) -> Participation {
    let mut voting = OneTimeSignatureSecrets::generate(0, 5);
    voting.delete_before(13, 10);
    Participation {
        parent: Address([seed; 32]),
        vrf: VrfKeypair::from_seed([seed; 32]),
        voting,
        first_valid: Round(0),
        last_valid: Round(49),
        key_dilution: 10,
        state_proof_secrets: None,
    }
}

/// The layout algod-rust wrote before issue #2909.
fn write_unversioned(path: &Path, parts: &[Participation]) {
    let conn = Connection::open(path).unwrap();
    conn.execute_batch(
        "CREATE TABLE Keysets (pk INTEGER PRIMARY KEY NOT NULL,
             participationID BLOB NOT NULL UNIQUE, account BLOB NOT NULL,
             firstValidRound INTEGER NOT NULL, lastValidRound INTEGER NOT NULL,
             keyDilution INTEGER NOT NULL, vrf BLOB, stateProof BLOB);
         CREATE TABLE Rolling (pk INTEGER PRIMARY KEY NOT NULL, lastVoteRound INTEGER,
             lastBlockProposalRound INTEGER, lastStateProofRound INTEGER,
             effectiveFirstRound INTEGER, effectiveLastRound INTEGER, voting BLOB);
         CREATE TABLE StateProofKeys (pk INTEGER NOT NULL, round INTEGER NOT NULL,
             key BLOB NOT NULL, PRIMARY KEY (pk, round));",
    )
    .unwrap();
    for (pk, part) in (1i64..).zip(parts) {
        conn.execute(
            "INSERT INTO Keysets VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
            params![
                pk,
                part.id().0.as_slice(),
                part.parent.0.as_slice(),
                part.first_valid.0 as i64,
                part.last_valid.0 as i64,
                part.key_dilution as i64,
                part.vrf.sk.seed().as_slice(),
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO Rolling VALUES (?1, 7, NULL, NULL, 1, 40, ?2)",
            params![pk, part.voting.to_msgpack()],
        )
        .unwrap();
    }
}

#[test]
fn the_unversioned_layout_is_converted_without_losing_a_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("partregistry.sqlite");
    let parts = [participation(1), participation(2)];
    write_unversioned(&path, &parts);

    for _ in 0..2 {
        let store = ParticipationStore::open(&path).unwrap();
        for part in &parts {
            let got = store.get_for_round(&part.id(), Round(20)).unwrap().unwrap();
            assert_eq!(got.voting.to_msgpack(), part.voting.to_msgpack());
            assert_eq!(got.vrf.sk.as_bytes(), part.vrf.sk.as_bytes());
            let record = store.get(&part.id()).unwrap().unwrap();
            assert_eq!(
                (
                    record.last_vote.0,
                    record.effective_first.0,
                    record.effective_last.0
                ),
                (7, 1, 40)
            );
        }
    }
    assert_eq!(schema(&path), expected_schema(&expected("go_current.json")));
}

#[test]
fn a_conversion_that_fails_part_way_leaves_the_file_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("partregistry.sqlite");
    let parts = [participation(1), participation(2)];
    write_unversioned(&path, &parts);
    let before = schema(&path);
    let set_blob = |blob: &[u8]| {
        Connection::open(&path)
            .unwrap()
            .execute("UPDATE Rolling SET voting=?1 WHERE pk=2", params![blob])
            .unwrap();
    };

    // The first record converts, the second cannot.
    set_blob(&[0xc1]);
    let err = ParticipationStore::open(&path).err().unwrap().to_string();
    assert!(err.contains("registry record pk 2"), "{err}");
    assert_eq!(schema(&path), before);

    set_blob(&parts[1].voting.to_msgpack());
    let store = ParticipationStore::open(&path).unwrap();
    assert_eq!(store.get_all().unwrap().len(), 2);
}

#[test]
fn a_newer_schema_is_refused_with_gos_text() {
    let dir = tempfile::tempdir().unwrap();
    let path = copy(&dir, "go_current.sqlite");
    Connection::open(&path)
        .unwrap()
        .execute_batch("PRAGMA user_version = 3")
        .unwrap();
    let err = ParticipationStore::open(&path).err().unwrap().to_string();
    assert_eq!(
        err,
        "unable to initialize participation registry database: database schema version is 3, but algod only supports up to 2"
    );
}

#[test]
fn a_registry_with_a_missing_subkey_row_does_not_open() {
    let dir = tempfile::tempdir().unwrap();
    let path = copy(&dir, "go_current.sqlite");
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "DELETE FROM VotingBatches WHERE (pk, batch) IN
                 (SELECT pk, MAX(batch) FROM VotingBatches GROUP BY pk)",
        )
        .unwrap();
    let err = ParticipationStore::open(&path).err().unwrap().to_string();
    assert!(err.contains("missing or extra rows"), "{err}");
}

fn row_counts(path: &Path) -> (i64, i64) {
    let conn = Connection::open(path).unwrap();
    let count = |table: &str| {
        conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
            row.get(0)
        })
        .unwrap()
    };
    (count("VotingBatches"), count("VotingOffsets"))
}

#[test]
fn deleting_a_rounds_voting_key_deletes_rows_as_go_does() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("partregistry.sqlite");
    let store = ParticipationStore::open(&path).unwrap();
    let mut part = participation(3);
    let id = store.insert(&part).unwrap();
    // Round 13 of 5 batches of 10: batch 1 expanded from offset 3.
    assert_eq!(row_counts(&path), (3, 7));
    let old = OneTimeSignatureSecrets::from_msgpack(&part.voting.to_msgpack()).unwrap();

    part.voting.delete_before(15, 10);
    store.update_voting_secrets(&id, &part.voting).unwrap();
    assert_eq!(row_counts(&path), (3, 5));

    part.voting.delete_before(27, 10);
    store.update_voting_secrets(&id, &part.voting).unwrap();
    assert_eq!(row_counts(&path), (2, 3));

    // Several batches at once, and a stray row below the cursor.
    Connection::open(&path)
        .unwrap()
        .execute_batch("INSERT INTO VotingOffsets (pk, off, data) VALUES (1, 0, x'00')")
        .unwrap();
    part.voting.delete_before(28, 10);
    store.update_voting_secrets(&id, &part.voting).unwrap();
    assert_eq!(row_counts(&path), (2, 2));

    // Secrets behind the stored ones would bring deleted keys back.
    let err = store.update_voting_secrets(&id, &old).unwrap_err();
    assert!(err.to_string().contains("refusing to resurrect"), "{err}");
    assert_eq!(row_counts(&path), (2, 2));

    // So would a rewrite over a header that cannot be read.
    let header = |sql_value: Vec<u8>| {
        Connection::open(&path)
            .unwrap()
            .execute("UPDATE Rolling SET votingHeader=?1", params![sql_value])
            .unwrap();
    };
    header(vec![0xff, 0x00]);
    let err = store.update_voting_secrets(&id, &part.voting).unwrap_err();
    assert!(err.to_string().contains("undecodable"), "{err}");
    assert_eq!(row_counts(&path), (2, 2));
    header(part.voting.header().to_msgpack());

    // Rows that drifted from the header are written anew from memory.
    Connection::open(&path)
        .unwrap()
        .execute_batch("DELETE FROM VotingOffsets WHERE off = 8")
        .unwrap();
    part.voting.delete_before(29, 10);
    store.update_voting_secrets(&id, &part.voting).unwrap();
    assert_eq!(row_counts(&path), (2, 1));
    let got = store.get_for_round(&id, Round(29)).unwrap().unwrap();
    assert_eq!(got.voting.to_msgpack(), part.voting.to_msgpack());

    // Exhausted, then deleted.
    part.voting.delete_before(1000, 10);
    store.update_voting_secrets(&id, &part.voting).unwrap();
    assert_eq!(row_counts(&path), (0, 0));
    // An exhausted store is terminal: a live copy of the key is refused.
    let err = store.update_voting_secrets(&id, &old).unwrap_err();
    assert!(err.to_string().contains("refusing to resurrect"), "{err}");
    assert!(store.delete(&id).unwrap());
    // Secrets of a deleted record do not bring it back.
    assert!(store.update_voting_secrets(&id, &old).is_err());
    assert_eq!(row_counts(&path), (0, 0));
}

/// The 32-byte seed of every ephemeral subkey of `voting` (go's
/// `subkeySeedMarker`).
fn subkey_seeds(voting: &OneTimeSignatureSecrets) -> std::collections::HashSet<Vec<u8>> {
    const MARKER: [u8; 5] = [0xa2, b'S', b'K', 0xc4, 0x40];
    voting
        .to_msgpack()
        .windows(MARKER.len() + 32)
        .filter(|w| w.starts_with(&MARKER))
        .map(|w| w[MARKER.len()..].to_vec())
        .collect()
}

/// How many of `seeds` are in the registry file or a file next to it.
fn seeds_on_disk(db: &Path, seeds: &std::collections::HashSet<Vec<u8>>) -> usize {
    let data: Vec<Vec<u8>> = ["", "-wal", "-shm", "-journal"]
        .iter()
        .filter_map(|suffix| {
            let mut name = db.as_os_str().to_owned();
            name.push(suffix);
            std::fs::read(PathBuf::from(name)).ok()
        })
        .collect();
    seeds
        .iter()
        .filter(|seed| {
            data.iter()
                .any(|d| d.windows(seed.len()).any(|w| w == seed.as_slice()))
        })
        .count()
}

/// Delete the voting keys before `round` of every record, and check that none
/// of the retired subkeys is left anywhere.
fn retire_and_check(path: &Path, round: u64) {
    let store = ParticipationStore::open(path).unwrap();
    let mut retired_any = false;
    for record in store.get_all().unwrap() {
        let id = record.participation_id;
        let Some(mut part) = store.get_for_round(&id, record.first_valid).unwrap() else {
            continue;
        };
        let before = subkey_seeds(&part.voting);
        assert_eq!(seeds_on_disk(path, &before), before.len(), "no detector");
        part.voting.delete_before(round, record.key_dilution);
        store.update_voting_secrets(&id, &part.voting).unwrap();
        let now = subkey_seeds(&part.voting);
        let retired: std::collections::HashSet<_> = before.difference(&now).cloned().collect();
        retired_any |= !retired.is_empty();
        assert_eq!(seeds_on_disk(path, &retired), 0, "{id}");
    }
    assert!(retired_any);
}

#[test]
fn retired_subkeys_are_gone_from_a_registry_go_wrote() {
    let dir = tempfile::tempdir().unwrap();
    retire_and_check(&copy(&dir, "go_current.sqlite"), 45);
}

#[test]
fn retired_subkeys_are_gone_after_go_version_1_is_upgraded() {
    let dir = tempfile::tempdir().unwrap();
    let path = copy(&dir, "go_v1.sqlite");
    // go `TestRegistryMigrationErasesWAL`: no subkey stays in the log.
    let store = ParticipationStore::open(&path).unwrap();
    let mut wal = path.clone().into_os_string();
    wal.push("-wal");
    let log = std::fs::read(PathBuf::from(wal)).expect("the registry is in WAL mode");
    let main = std::fs::read(&path).unwrap();
    for record in store.get_all().unwrap() {
        let part = store
            .get_for_round(&record.participation_id, record.first_valid)
            .unwrap()
            .unwrap();
        for seed in subkey_seeds(&part.voting) {
            assert!(!log.windows(seed.len()).any(|w| w == seed));
            assert!(main.windows(seed.len()).any(|w| w == seed));
        }
    }
    drop(store);
    retire_and_check(&path, 25);
}

#[test]
fn retired_subkeys_are_gone_after_the_unversioned_layout_is_converted() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("partregistry.sqlite");
    write_unversioned(&path, &[participation(1), participation(2)]);
    retire_and_check(&path, 25);
}

/// What go reads from the registry at `path`, against what this node reads.
fn assert_go_reads(oracle: &Path, path: &Path) {
    let store = ParticipationStore::open(path).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let copy = dir.path().join("partregistry.sqlite");
    // Closing and copying the main file needs an empty log.
    rusqlite::Connection::open(path)
        .unwrap()
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    std::fs::copy(path, &copy).unwrap();
    let out = std::process::Command::new(oracle)
        .arg("dump")
        .arg(&copy)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let go: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_records(&store, &go);
}

/// Needs `PARTREGISTRY_ORACLE`, the built `tools/partregistry-oracle`
/// (`.github/workflows/partregistry-parity.yml`).
#[test]
fn go_reads_the_registries_written_here() {
    let Some(oracle) = std::env::var_os("PARTREGISTRY_ORACLE").map(PathBuf::from) else {
        eprintln!("PARTREGISTRY_ORACLE is not set: go is not asked");
        return;
    };
    let dir = tempfile::tempdir().unwrap();

    let path = dir.path().join("written.sqlite");
    {
        let store = ParticipationStore::open(&path).unwrap();
        let mut part = participation(3);
        let id = store.insert(&part).unwrap();
        store.register(&id, Round(13)).unwrap();
        store
            .record_for_account(&part.parent, Round(14), ParticipationAction::Vote)
            .unwrap();
        part.voting.delete_before(27, 10);
        store.update_voting_secrets(&id, &part.voting).unwrap();

        let mut exhausted = participation(4);
        let id = store.insert(&exhausted).unwrap();
        exhausted.voting.delete_before(1000, 10);
        store.update_voting_secrets(&id, &exhausted.voting).unwrap();

        let mut with_state_proofs = participation(5);
        with_state_proofs.last_valid = Round(1024);
        with_state_proofs.state_proof_secrets =
            Some(merklesig::Secrets::new(0, 1024, merklesig::KEY_LIFETIME_DEFAULT).unwrap());
        store.insert(&with_state_proofs).unwrap();
    }
    assert_go_reads(&oracle, &path);

    let path = dir.path().join("converted.sqlite");
    write_unversioned(&path, &[participation(1), participation(2)]);
    assert_go_reads(&oracle, &path);

    let upgraded = tempfile::tempdir().unwrap();
    assert_go_reads(&oracle, &copy(&upgraded, "go_v1.sqlite"));
}

fn header_blob(path: &Path, pk: i64) -> Option<Vec<u8>> {
    Connection::open(path)
        .unwrap()
        .query_row(
            "SELECT votingHeader FROM Rolling WHERE pk=?1",
            params![pk],
            |row| row.get(0),
        )
        .unwrap()
}

/// go `TestRegistryKeyLifecycle`: a key from a mid-life insert to the end of
/// its validity, deleted from as `node.go` does after every round.
#[test]
fn a_keys_rows_follow_it_to_the_end_of_its_life() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("partregistry.sqlite");
    let store = ParticipationStore::open(&path).unwrap();
    let mut part = participation(6);
    part.first_valid = Round(1);
    part.last_valid = Round(309);
    part.voting = OneTimeSignatureSecrets::generate(0, 31);
    part.voting.delete_before(37, 10);
    let id = store.insert(&part).unwrap();
    store.register(&id, Round(1)).unwrap();
    // A mid-life insert stores the offsets too.
    assert_eq!(row_counts(&path), (27, 3));

    // Recording a vote leaves header and rows alone.
    let before = header_blob(&path, 1);
    store
        .record_for_account(&part.parent, Round(38), ParticipationAction::Vote)
        .unwrap();
    assert_eq!(header_blob(&path, 1), before);
    assert_eq!(row_counts(&path), (27, 3));

    for round in [40u64, 47, 61, 100, 200, 300, 309] {
        delete_old_key_material(&store, Round(round), 10_000).unwrap();
        let got = store.get_for_round(&id, Round(round)).unwrap().unwrap();
        let header = got.voting.header();
        assert_eq!(
            row_counts(&path),
            (header.batch_count as i64, header.offset_count as i64),
            "round {round}"
        );
        // The key of the latest round is gone: the first one left is round+1.
        let next = round + 1;
        if next <= 309 {
            let first_left = if header.offset_count > 0 {
                (header.first_batch - 1) * 10 + header.first_offset
            } else {
                header.first_batch * 10
            };
            assert_eq!(first_left, next, "round {round}");
        }
    }
    assert_eq!(row_counts(&path), (0, 0));
    let record = store.get(&id).unwrap().unwrap();
    assert_eq!(
        (record.effective_first.0, record.last_vote.0),
        (1, 38),
        "deletion keeps registration and the last vote"
    );
}

/// go `TestRegisterStaleSnapshotDoesNotTouchVoting`: registering and recording
/// write their own columns only.
#[test]
fn registering_and_recording_do_not_touch_the_voting_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("partregistry.sqlite");
    let store = ParticipationStore::open(&path).unwrap();
    let mut part = participation(7);
    let id = store.insert(&part).unwrap();
    part.voting.delete_before(27, 10);
    store.update_voting_secrets(&id, &part.voting).unwrap();
    let (header, counts) = (header_blob(&path, 1), row_counts(&path));

    store.register(&id, Round(30)).unwrap();
    store
        .record_for_account(&part.parent, Round(31), ParticipationAction::Vote)
        .unwrap();
    assert_eq!(header_blob(&path, 1), header);
    assert_eq!(row_counts(&path), counts);
}

/// go `TestRegistryMigrationV1ToV2` and `TestFlushWithoutVotingSecrets`: a
/// version 1 record without voting secrets stays without, and one that cannot
/// be converted fails the upgrade.
#[test]
fn version_1_records_without_secrets_or_unconvertible_ones() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("partregistry.sqlite");
    let mut parts = [participation(1), participation(2)];
    // The first is used up: a header and no rows.
    parts[0].voting.delete_before(999, 10);
    write_unversioned(&path, &parts);
    // Make it go's version 1: msgpack VRF secrets and `user_version`.
    let v1 = |second_blob: Option<Vec<u8>>| {
        let conn = Connection::open(&path).unwrap();
        for (pk, seed) in [(1, 1u8), (2, 2)] {
            let keys = VrfKeypair::from_seed([seed; 32]);
            let vrf = [
                &[0x82, 0xa2, b'P', b'K', 0xc4, 32][..],
                &keys.pk.0,
                &[0xa2, b'S', b'K', 0xc4, 64],
                keys.sk.as_bytes(),
            ]
            .concat();
            conn.execute("UPDATE Keysets SET vrf=?1 WHERE pk=?2", params![vrf, pk])
                .unwrap();
        }
        conn.execute(
            "UPDATE Rolling SET voting=?1 WHERE pk=2",
            params![second_blob],
        )
        .unwrap();
        conn.execute_batch("PRAGMA user_version = 1").unwrap();
    };

    // Offset subkeys although no batch was expanded.
    let mut broken = participation(2).voting;
    let mut header = broken.header();
    header.first_batch = 0;
    broken = OneTimeSignatureSecrets::from_msgpack(&broken.to_msgpack()).unwrap();
    let mut blob = broken.to_msgpack();
    let first = [0xa5, b'F', b'i', b'r', b's', b't'];
    let at = blob.windows(first.len()).position(|w| w == first).unwrap();
    blob[at + first.len()] = header.first_batch as u8;
    v1(Some(blob));
    let err = ParticipationStore::open(&path).err().unwrap().to_string();
    // go's text; the cause is only logged.
    assert!(
        err.ends_with("failed to upgrade database from schema 1 to 1"),
        "{err}"
    );

    Connection::open(&path)
        .unwrap()
        .execute_batch("UPDATE Rolling SET voting=NULL WHERE pk=2")
        .unwrap();
    let store = ParticipationStore::open(&path).unwrap();
    assert_eq!(header_blob(&path, 2), None);
    assert_eq!(
        header_blob(&path, 1),
        Some(parts[0].voting.header().to_msgpack())
    );
    assert_eq!(row_counts(&path), (0, 0));
    let part = &parts[1];
    store.register(&part.id(), Round(20)).unwrap();
    for round in [20u64, 30, 40] {
        delete_old_key_material(&store, Round(round), 10_000).unwrap();
        store
            .record_for_account(&part.parent, Round(round), ParticipationAction::Vote)
            .unwrap();
    }
    let record = store
        .get_all()
        .unwrap()
        .into_iter()
        .find(|r| r.account == part.parent)
        .unwrap();
    assert_eq!(record.last_vote, Round(40));
    assert_eq!(header_blob(&path, 2), None, "no voting state is invented");
    assert_eq!(row_counts(&path), (0, 0));
}
