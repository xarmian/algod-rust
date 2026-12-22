// Copyright (C) 2019-2026 Algorand Foundation Ltd.
// Modifications Copyright (C) 2026 Algod DAO
// This file is part of algod-rust, a modified work based on go-algorand
// (https://github.com/algorand/go-algorand).
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Which recorded and computed ApplyData go calls equal
//! (`tools/apply-data-equal-oracle/main.go`, which documents the row format).

use std::io::Read;

use algo_codec::decode_block;
use algo_ledger::apply::ApplyData;
use algo_ledger::eval_delta::parse_eval_delta;
use algo_ledger::shadow_execute::compare_recorded_apply_data;
use algo_types::{Block, SignedTransaction};
use flate2::read::GzDecoder;

fn rows() -> String {
    let mut rows = String::new();
    GzDecoder::new(&include_bytes!("fixtures/apply_data_equal_go.txt.gz")[..])
        .read_to_string(&mut rows)
        .unwrap();
    rows
}

/// The ApplyData recorded in `block`, as an evaluation would return it.
fn apply_data(block: &Block) -> Vec<ApplyData> {
    let recorded = |stx: &SignedTransaction| ApplyData {
        closing_amount: stx.closing_amount,
        asset_closing_amount: stx.asset_closing_amount,
        sender_rewards: stx.sender_rewards,
        receiver_rewards: stx.receiver_rewards,
        close_rewards: stx.close_rewards,
        config_asset: stx.apply_data_config_asset,
        application_id: stx.apply_data_application_id,
        derived_application_id: 0,
        eval_delta: stx.eval_delta.clone(),
    };
    block.payset.iter().map(recorded).collect()
}

#[test]
fn apply_data_is_equal_when_go_finds_it_equal() {
    let all = rows();
    let rows: Vec<(&str, bool, Block)> = all
        .lines()
        .filter(|row| !row.starts_with("dt "))
        .map(|row| {
            let mut row = row.split(' ');
            let mut next = || row.next().unwrap();
            let (name, equal) = (next(), next() == "true");
            let block = decode_block(&hex::decode(next()).unwrap());
            (name, equal, block.unwrap())
        })
        .collect();

    let original = &rows[0].2;
    let mut wrong = Vec::new();
    for (name, equal, altered) in &rows {
        for (recorded, computed) in [(original, altered), (altered, original)] {
            let diffs = compare_recorded_apply_data(recorded, &apply_data(computed));
            if diffs.is_empty() != *equal {
                wrong.push(format!("{name}: go equal {equal}, rust {diffs:?}"));
            }
        }
        // A value no evaluation can give (an unknown action, a type that is no
        // UTF-8) does not parse, and so differs from every computed one.
        let mut own = compare_recorded_apply_data(altered, &apply_data(altered));
        own.retain(|diff| !diff.field.ends_with(".parse"));
        if !own.is_empty() {
            wrong.push(format!("{name}: not equal to itself: {own:?}"));
        }
    }
    assert!(rows.len() > 600);
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
}

/// Many EvalDeltas with one part of the wrong type, as the `dt` of a block's
/// transaction. go keeps an unknown action, which no evaluation gives and
/// nothing applies.
#[test]
fn eval_deltas_are_read_when_go_decodes_them() {
    let all = rows();
    let (mut n, mut wrong) = (0, Vec::new());
    for row in all.lines().filter_map(|row| row.strip_prefix("dt ")) {
        let (go, dt) = row.split_once(' ').unwrap();
        let txn = "a374786e82a3736e64c4200101010101010101010101010101010101010101010101010101010101010101a474797065a3706179";
        let stx = hex::decode(format!("82a26474{dt}{txn}")).unwrap();
        let read = SignedTransaction::decode_from_reader(&mut &stx[..])
            .and_then(|stx| stx.eval_delta.as_ref().map(parse_eval_delta).transpose());
        let unknown_action = |e: &_| format!("{e}").contains("invalid DeltaAction");
        let reads = read.as_ref().map_or_else(unknown_action, |_| true);
        if reads != (go == "true") {
            wrong.push(format!("{dt}: go {go}, rust {read:?}"));
        }
        n += 1;
    }
    assert!(n > 100);
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), wrong.join("\n"));
}
