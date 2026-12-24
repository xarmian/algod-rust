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

//! The voters for state proofs of a ledger that is restored from a catchpoint
//! file, against go's (`votersTracker.loadFromDisk`, issue #2930):
//! `fixtures/voters_restore_go.catchpoint` is a file of round 504 made by go,
//! and `voters_restore_go.json` has go's voters and blocks
//! (`tools/voters-restore-oracle`). The voters of round 496 are committed to by
//! block 512, and online stake changes between 496 and 504.

use std::path::{Path, PathBuf};

use algo_ledger::catchpoint::{
    export_catchpoint_file, import_catchpoint_file, CatchpointImporter, ExportOptions,
};
use algo_ledger::rewards::REWARD_UNITS;
use algo_ledger::sqlite::initialize_meta_from_catchpoint;
use algo_ledger::voters_tracker::voters_participants_and_tree;
use algo_ledger::{
    apply_block_validating, open_ledger_connection, tracker_path_for_prefix, LedgerStore,
    SqliteLedger,
};
use algo_types::Block;
use base64::Engine as _;
use serde::Deserialize;

const FILE_ROUND: u64 = 504;
const VOTERS_ROUNDS: [u64; 2] = [240, 496];

#[derive(Deserialize)]
struct Recorded {
    genesis_hash: String,
    /// The blocks from [`FILE_ROUND`] to 512.
    blocks: Vec<String>,
    voters: Vec<Voters>,
}

#[derive(Deserialize, Debug, PartialEq)]
struct Voters {
    round: u64,
    root: String,
    total_weight: u64,
    participants: Vec<Participant>,
}

#[derive(Deserialize, Debug, PartialEq)]
struct Participant {
    address: String,
    commitment: String,
    weight: u64,
}

fn fixture(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    dir.join(name)
}

fn recorded() -> (Recorded, Vec<Block>) {
    let text = std::fs::read_to_string(fixture("voters_restore_go.json")).unwrap();
    let recorded: Recorded = serde_json::from_str(&text).unwrap();
    let block = |b: &String| {
        let data = base64::engine::general_purpose::STANDARD.decode(b).unwrap();
        algo_codec::decode_block(&data).unwrap()
    };
    let blocks: Vec<Block> = recorded.blocks.iter().map(block).collect();
    assert_eq!(blocks[0].round.0, FILE_ROUND);
    assert_eq!(blocks.last().unwrap().round.0, 512);
    assert_eq!(recorded.genesis_hash, hex::encode(blocks[0].genesis_hash));
    (recorded, blocks)
}

fn voters_of(ledger: &SqliteLedger, round: u64) -> Option<Voters> {
    let (root, total_weight) = ledger.get_voters_snapshot(round).unwrap()?;
    let participants = ledger.get_voters_participants(round).unwrap()?;
    let (_, tree) = voters_participants_and_tree(ledger, round).unwrap()?;
    assert_eq!(tree.root(), root, "the tree that proofs are made with");
    let participants = participants.into_iter().map(|(address, p)| Participant {
        address: address.to_string(),
        commitment: hex::encode(p.pk.commitment),
        weight: p.weight,
    });
    Some(Voters {
        round,
        root: hex::encode(root),
        total_weight,
        participants: participants.collect(),
    })
}

/// A ledger at the round of `block`, whose state is that of `file`.
fn restore(prefix: &Path, file: &Path, block: &Block) -> SqliteLedger {
    let conn = open_ledger_connection(prefix).unwrap();
    let import = import_catchpoint_file(&conn, file, REWARD_UNITS).unwrap();
    CatchpointImporter::new(&conn, String::new(), REWARD_UNITS)
        .finalize_cutover(&import.cutover_backup)
        .unwrap();
    initialize_meta_from_catchpoint(
        &conn,
        block.round.0,
        &block.genesis_id,
        &block.genesis_hash,
        &block.current_protocol,
        block.txn_counter,
        block.rewards_level,
    )
    .unwrap();
    conn.execute(
        "INSERT OR REPLACE INTO blockdb.blocks (rnd, proto, hdrdata, blkdata) VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![
            block.round.0 as i64,
            block.current_protocol,
            algo_codec::canonical_encode_block_header_from_block(block),
            algo_codec::encode_block(block).unwrap(),
        ],
    )
    .unwrap();
    drop(conn);
    SqliteLedger::open_with_prefix(prefix).unwrap()
}

fn apply(ledger: &mut SqliteLedger, blocks: &[Block]) {
    for block in blocks {
        ledger.begin_block().unwrap();
        apply_block_validating(ledger, block)
            .unwrap_or_else(|e| panic!("block {}: {e}", block.round.0));
        ledger.commit_block().unwrap();
    }
}

#[test]
fn a_restored_ledger_has_the_voters_that_go_has() {
    let (go, blocks) = recorded();
    let dir = tempfile::tempdir().unwrap();
    let go_file = fixture("voters_restore_go.catchpoint");

    let mut first = restore(&dir.path().join("first"), &go_file, &blocks[0]);
    assert_eq!(first.current_round().0, FILE_ROUND);
    first.upgrade_legacy_online_history().unwrap();
    let have = |ledger: &SqliteLedger| {
        let voters = VOTERS_ROUNDS.map(|round| voters_of(ledger, round));
        voters.into_iter().flatten().collect::<Vec<_>>()
    };
    assert_eq!(have(&first), go.voters);

    // The ledger goes on, and a file that it makes itself restores the same.
    apply(&mut first, &blocks[1..5]);
    let own_file = dir.path().join("own.catchpoint");
    let conn =
        rusqlite::Connection::open(tracker_path_for_prefix(&dir.path().join("first"))).unwrap();
    let options = ExportOptions {
        balances_round: 508,
        blocks_round: 508,
        ..ExportOptions::default()
    };
    export_catchpoint_file(&conn, &own_file, &options).unwrap();
    let mut second = restore(&dir.path().join("second"), &own_file, &blocks[4]);
    assert_eq!(second.current_round().0, 508);

    // Block 512 has the commitment to the voters of round 496, and is judged by
    // it. `second` was only opened: the first block restores its voters.
    for ledger in [&mut first, &mut second] {
        apply(ledger, &blocks[5..]);
        assert_eq!(ledger.current_round().0, 512);
        assert_eq!(have(ledger), go.voters);
    }
}

/// go `TestVotersReloadFromDiskAfterOneStateProofCommitted`: the voters of 240
/// make the proof of round 512. When the chain has it they are not restored.
#[test]
fn voters_of_a_confirmed_state_proof_are_not_restored() {
    let (_, blocks) = recorded();
    for (next, want) in [(512, vec![240, 496]), (768, vec![496]), (1024, vec![])] {
        let mut block = blocks[0].clone();
        let tracking = rmpv::Value::Map(vec![("n".into(), next.into())]);
        block.state_proof_tracking = Some(rmpv::Value::Map(vec![(0.into(), tracking)]));
        let dir = tempfile::tempdir().unwrap();
        let file = fixture("voters_restore_go.catchpoint");
        let mut ledger = restore(&dir.path().join("ledger"), &file, &block);
        ledger.upgrade_legacy_online_history().unwrap();
        let mut rounds = ledger.voters_snapshot_rounds().unwrap();
        rounds.sort_unstable();
        assert_eq!(rounds, want, "next state proof {next}");
    }
}
