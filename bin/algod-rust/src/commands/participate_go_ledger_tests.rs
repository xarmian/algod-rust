// Copyright (C) 2019-2026 Algorand Foundation Ltd.
// Modifications Copyright (C) 2026 Algod DAO
// This file is part of algod-rust, a modified work based on go-algorand
// (https://github.com/algorand/go-algorand).
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The groups that go's own ledger tests see refused
//! (`tools/ledger-tests-oracle`), against the evaluator of the pool.

#[path = "../../../../crates/core/algo-ledger/tests/common/go_ledger_tests.rs"]
pub(super) mod recorded;

use super::*;
use algo_pool::traits::{BlockEvaluator, PoolLedger};
use recorded::{bytes, replay, Row};

fn group(encoded: &str) -> Vec<algo_types::SignedTransaction> {
    algo_codec::decode_signed_txn_stream(&bytes(encoded)).unwrap()
}

/// go's tests ask for the opcodes before a failure, the pool does not.
fn without_opcodes(error: &str) -> String {
    let mut out = String::new();
    let mut rest = error;
    while let Some((before, after)) = rest.split_once(", opcodes=") {
        out += before;
        // The opcodes end where the caller's own `. Details: ` starts.
        rest = after.find(". Details: ").map_or("", |i| &after[i..]);
    }
    out + rest
}

fn judge(l: &mut (Arc<Mutex<SqliteLedger>>, PoolLedgerAdapter), row: &Row) -> Result<(), String> {
    let (ledger, adapter) = l;
    if row.group.is_empty() {
        let mut l = ledger.lock().unwrap();
        l.begin_block().unwrap();
        l.apply_block_caching_delta(&row.block())
            .map_err(|e| e.to_string())?;
        l.commit_block().unwrap();
        return Ok(());
    }
    let latest = adapter.latest();
    let mut evaluator = adapter
        .start_simple_evaluator(adapter.block_hdr(latest).unwrap(), 0, 0)
        .unwrap();
    for prior in &row.prior {
        evaluator
            .transaction_group_verified(&group(prior))
            .map_err(|e| format!("refused before: {e}"))?;
    }
    let refused = group(&row.group);
    let ours = evaluator
        .test_transaction_group(&refused)
        .and_then(|()| evaluator.transaction_group_verified(&refused))
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    let go = without_opcodes(&row.error);
    if ours == go {
        return Ok(());
    }
    Err(format!("group\n    ours {ours}\n    go   {go}"))
}

#[test]
fn the_pool_refuses_what_gos_ledger_tests_see_refused() {
    replay(judge, |l| {
        let ledger = Arc::new(Mutex::new(l));
        (ledger.clone(), PoolLedgerAdapter::new(ledger))
    });
}
