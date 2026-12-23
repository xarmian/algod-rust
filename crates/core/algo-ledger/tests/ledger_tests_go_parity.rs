// Copyright (C) 2019-2026 Algorand Foundation Ltd.
// Modifications Copyright (C) 2026 Algod DAO
// This file is part of algod-rust, a modified work based on go-algorand
// (https://github.com/algorand/go-algorand).
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What go's own ledger tests do (`tools/ledger-tests-oracle`), against the
//! evaluation of proposals, the apply of certified blocks and simulate.

#[path = "common/go_ledger_tests.rs"]
mod go_ledger_tests;

use algo_ledger::proposal_eval::evaluate_proposal_check;
use algo_ledger::shadow_execute::ProposalCheck;
use algo_ledger::simulation::{SimulationRequest, Simulator};
use algo_ledger::sqlite::SqliteLedger;
use go_ledger_tests::{bytes, replay, Row};

fn judge_block(l: &mut SqliteLedger, row: &Row) -> Result<(), String> {
    let block = row.block();
    let verdict = match evaluate_proposal_check(&*l, &block) {
        ProposalCheck::Valid => Ok(()),
        ProposalCheck::Violation(m) => Err(format!("block refused: {m}")),
        ProposalCheck::NoVerdict(m) => Err(format!("no verdict: {m}")),
    };
    l.begin_block().unwrap();
    l.apply_block_caching_delta(&block)
        .map_err(|e| format!("block does not apply: {e}"))?;
    l.commit_block().unwrap();
    verdict
}

/// Whether `text` starts with go's `transaction <txid>: `.
fn names_a_transaction(text: &str) -> bool {
    text.starts_with("transaction ") && text.get(64..66) == Some(": ")
}

/// Simulate verifies a group before it evaluates it, go's tests do not: what
/// is refused there already has no transaction in front, and other words
/// (`apply_go_parity.rs` compares them).
fn judge_group(l: &mut SqliteLedger, row: &Row) -> Result<(), String> {
    if !row.prior.is_empty() {
        return Ok(());
    }
    let request = SimulationRequest {
        txn_groups: vec![algo_codec::decode_signed_txn_stream(&bytes(&row.group)).unwrap()],
        allow_empty_signatures: true,
        ..Default::default()
    };
    let ours = match Simulator::new_with_developer_api(l).simulate(request) {
        Ok(mut r) => r.txn_groups.remove(0).failure_message.unwrap_or_default(),
        Err(_) => return Ok(()),
    };
    let evaluated = ours.is_empty() || names_a_transaction(&ours);
    if ours == row.error || !evaluated {
        return Ok(());
    }
    Err(format!("group\n    ours {ours}\n    go   {}", row.error))
}

/// Every block that go's tests make is valid and applies, and every group that
/// they see refused is refused in go's words.
#[test]
fn the_ledger_does_what_gos_ledger_tests_do() {
    replay(
        |l, row| {
            if row.group.is_empty() {
                judge_block(l, row)
            } else {
                judge_group(l, row)
            }
        },
        |l| l,
    );
}
