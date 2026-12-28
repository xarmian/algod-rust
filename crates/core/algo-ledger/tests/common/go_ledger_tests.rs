// Copyright (C) 2019-2026 Algorand Foundation Ltd.
// Modifications Copyright (C) 2026 Algod DAO
// This file is part of algod-rust, a modified work based on go-algorand
// (https://github.com/algorand/go-algorand).
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What go's own ledger tests do, as `tools/ledger-tests-oracle` records it.

use std::io::{BufRead, BufReader, Read};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use algo_ledger::genesis::{parse_genesis_json, populate_store, seed_account_totals_from_genesis};
use algo_ledger::sqlite::SqliteLedger;
use algo_ledger::LedgerStore;
use algo_types::Address;
use base64::prelude::*;
use serde::Deserialize;

#[derive(Default, Deserialize)]
#[serde(default)]
pub struct Row {
    pub test: String,
    genesis: String,
    eligible: Vec<String>,
    block: String,
    /// The groups that are in the block already.
    pub prior: Vec<String>,
    pub group: String,
    pub error: String,
}

pub fn bytes(base64: &str) -> Vec<u8> {
    BASE64_STANDARD.decode(base64).unwrap()
}

impl Row {
    pub fn block(&self) -> algo_types::Block {
        algo_codec::decode_block(&bytes(&self.block)).unwrap()
    }

    /// The ledger at its genesis.
    pub fn start(&self) -> SqliteLedger {
        self.genesis_into(SqliteLedger::open_in_memory().unwrap())
    }

    /// The same ledger in files, for a node that is started again.
    #[allow(dead_code)]
    pub fn start_at(&self, path: &std::path::Path) -> SqliteLedger {
        self.genesis_into(SqliteLedger::open(path).unwrap())
    }

    fn genesis_into(&self, mut l: SqliteLedger) -> SqliteLedger {
        let genesis = parse_genesis_json(&self.genesis).unwrap();
        let block = self.block();
        l.begin_block().unwrap();
        populate_store(&mut l, &genesis).unwrap();
        for addr in &self.eligible {
            let addr = Address::from_algorand_string(addr).unwrap();
            let mut account = l.get_account(&addr).unwrap();
            account.incentive_eligible = true;
            l.set_account(&addr, account);
        }
        seed_account_totals_from_genesis(&mut l, &genesis).unwrap();
        l.discard_pending_account_totals_delta();
        l.set_genesis_id(block.genesis_id.clone());
        l.set_genesis_hash(block.genesis_hash);
        let header = algo_codec::canonical_encode_block_header_from_block(&block);
        l.put_block(0, &block.current_protocol, &header, &bytes(&self.block))
            .unwrap();
        l.set_txn_counter(block.txn_counter);
        l.commit_block().unwrap();
        l
    }
}

/// Runs every test go recorded: a ledger from its genesis, then `judge` for
/// each block and each refused group, in order.
pub fn replay<L>(
    judge: impl Fn(&mut L, &Row) -> Result<(), String> + Sync,
    ledger: impl Fn(SqliteLedger) -> L + Sync,
) {
    let mut tests: Vec<Vec<Row>> = Vec::new();
    for file in files() {
        for line in BufReader::new(file).lines() {
            let row: Row = serde_json::from_str(&line.unwrap()).unwrap();
            if !row.genesis.is_empty() {
                tests.push(Vec::new());
            }
            tests.last_mut().unwrap().push(row);
        }
    }
    let next = AtomicUsize::new(0);
    let wrong = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                while let Some(rows) = tests.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let mut l = ledger(rows[0].start());
                    for (i, row) in rows.iter().enumerate().skip(1) {
                        if let Err(e) = judge(&mut l, row) {
                            wrong
                                .lock()
                                .unwrap()
                                .push(format!("{} row {i} {e}", rows[0].test));
                            if row.group.is_empty() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    let wrong = wrong.into_inner().unwrap();
    assert!(wrong.is_empty(), "{}\n{}", wrong.len(), wrong.join("\n"));
}

/// The committed recordings, or all of a directory (see `run.sh`).
fn files() -> Vec<Box<dyn Read>> {
    let Ok(dir) = std::env::var("LEDGER_TESTS_DIR") else {
        let fixture = &include_bytes!("../fixtures/ledger_tests_go.jsonl.gz")[..];
        return vec![Box::new(flate2::read::GzDecoder::new(fixture))];
    };
    let files = std::fs::read_dir(dir).unwrap();
    files
        .map(|f| Box::new(std::fs::File::open(f.unwrap().path()).unwrap()) as Box<dyn Read>)
        .collect()
}
