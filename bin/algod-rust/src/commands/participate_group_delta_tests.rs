// Copyright (C) 2019-2026 Algorand Foundation Ltd.
// Modifications Copyright (C) 2026 Algod DAO
// This file is part of algod-rust, a modified work based on go-algorand
// (https://github.com/algorand/go-algorand).
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Which transaction group deltas a node with `EnableTxnEvalTracer` keeps,
//! against a go ledger and pool (`tools/group-delta-oracle`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::BufRead;

use algo_agreement::{BlockValidator, LedgerWriter};
use algo_ledger::proposal_validator::agreement_block_validator_with_cache;
use algo_ledger::CatchupLedger;
use algo_types::Block;
use base64::prelude::*;
use rmpv::Value;
use serde::Deserialize;

use super::go_ledger_tests::recorded::Row;
use super::*;

/// One thing done to the node, and what its tracer holds afterwards.
#[derive(Deserialize)]
struct Step {
    op: String,
    #[serde(default)]
    genesis: String,
    #[serde(default)]
    developer: bool,
    #[serde(default)]
    lookback: u64,
    #[serde(default)]
    group: Vec<String>,
    #[serde(default)]
    block: String,
    #[serde(default)]
    error: String,
    /// The number of the group of each id.
    groups: BTreeMap<String, u32>,
    rounds: BTreeMap<u64, Vec<u32>>,
    ids: BTreeMap<String, String>,
    /// That of the latest round.
    #[serde(default)]
    delta: String,
    /// The rounds that have a state delta.
    deltas: Vec<u64>,
    /// The first round whose accounts go answers for.
    past: u64,
}

fn bytes(base64: &str) -> Vec<u8> {
    BASE64_STANDARD.decode(base64).unwrap()
}

struct Validated(Block);

impl algo_agreement::ValidatedBlock for Validated {
    fn block(&self) -> &Block {
        &self.0
    }
}

struct Node {
    /// The data directory of a node that is started again.
    disk: std::path::PathBuf,
    cfg: algo_config::Local,
    ledger: Arc<Mutex<SqliteLedger>>,
    pool: TransactionPool,
    bridge: AgreementLedgerBridge,
}

impl Node {
    fn open(step: &Step, disk: &std::path::Path) -> Self {
        let cfg = algo_config::Local {
            enable_txn_eval_tracer: true,
            enable_developer_api: step.developer,
            max_acct_lookback: step.lookback,
            ..Default::default()
        };
        let row = serde_json::json!({"genesis": step.genesis, "block": step.block});
        let disk = disk.join("ledger");
        serde_json::from_value::<Row>(row).unwrap().start_at(&disk);
        Self::start(disk, cfg)
    }

    /// Open the ledger on disk, as a node that starts does.
    fn start(disk: std::path::PathBuf, cfg: algo_config::Local) -> Self {
        let mut ledger = SqliteLedger::open(&disk).unwrap();
        // The first block is one that go's dev mode makes, without a proposer.
        ledger.set_devmode_chain(true);
        trace_group_deltas(&mut ledger, &cfg);
        ledger.open_history(cfg.max_acct_lookback).unwrap();
        // go's rows are of runs that were done before its next write was due.
        ledger.set_history_flush_interval(std::time::Duration::from_secs(3600));
        let ledger = Arc::new(Mutex::new(ledger));
        let adapter = PoolLedgerAdapter::for_node(ledger.clone(), &cfg);
        let pool = TransactionPool::new(pool_config_from_local(&cfg), Arc::new(adapter));
        pool.ensure_evaluator_primed();
        let bridge = AgreementLedgerBridge::new(ledger.clone());
        Self {
            disk,
            cfg,
            ledger,
            pool,
            bridge,
        }
    }

    /// Whether the node takes it, where go says so.
    fn does(&mut self, step: &Step) -> Option<bool> {
        let block = || algo_codec::decode_block(&bytes(&step.block)).unwrap();
        let round = || self.ledger.lock().unwrap().current_round();
        let cert = || algo_agreement::Certificate {
            round: block().round,
            ..Default::default()
        };
        match &step.op[..] {
            "remember" => {
                let group: Vec<u8> = step.group.iter().flat_map(|tx| bytes(tx)).collect();
                let group = algo_codec::decode_signed_txn_stream(&group).unwrap();
                return Some(self.pool.remember(group).is_ok());
            }
            "assemble" => drop(self.pool.assemble_dev_mode_block().unwrap()),
            "on_new_block" => {
                let block = block();
                let txids = crate::dev_producer::block_txn_ids(&block);
                self.pool.on_new_block(&block, &txids);
            }
            "validate" => {
                // It would wait for the block before.
                assert_eq!(round().0 + 1, block().round.0);
                return Some(self.validator().validate(&block()).is_ok());
            }
            "add" => {
                CatchupLedger::add_block(&self.bridge, &block(), &cert());
                return Some(round() == block().round);
            }
            "add_validated" => {
                self.bridge
                    .ensure_validated_block(&Validated(block()), &cert());
                return Some(round() == block().round);
            }
            other => panic!("{other}"),
        }
        None
    }

    fn validator(&self) -> impl BlockValidator {
        let (id, hash) = {
            let ledger = self.ledger.lock().unwrap();
            (ledger.genesis_id().to_string(), *ledger.genesis_hash())
        };
        let cache = Arc::new(algo_validate::VerifiedTransactionCache::new(100));
        agreement_block_validator_with_cache(id, hash, None, self.ledger.clone(), cache)
    }

    fn wrong(&self, step: &Step) -> Vec<String> {
        // A replayed delta has the header of the block, not of the pool.
        let reopened = step.op == "reopen";
        let ledger = self.ledger.lock().unwrap();
        let mut out = Vec::new();
        let last = ledger.current_round().0 + 5;
        let rounds: BTreeMap<u64, Vec<u32>> = (0..last)
            .filter_map(|r| {
                let deltas = ledger.txn_group_deltas_for_round(r)?;
                let mut groups: Vec<u32> = deltas
                    .iter()
                    .map(|d| step.groups[&d.ids[0].to_string()])
                    .collect();
                groups.sort_unstable();
                Some((r, groups))
            })
            .collect();
        if rounds != step.rounds {
            out.push(format!("rounds: rust {rounds:?} go {:?}", step.rounds));
        }
        for (id, group) in &step.groups {
            let digest = id.parse().unwrap();
            let rust = ledger.txn_group_delta_for_id(&digest);
            match (rust, step.ids.get(id)) {
                (None, None) => {}
                (Some(rust), Some(go)) => {
                    same_bytes(&format!("group {group}"), &rust, go, &mut out);
                }
                (rust, go) => out.push(format!(
                    "group {group}: rust {} go {}",
                    rust.is_some(),
                    go.is_some()
                )),
            }
        }
        let deltas: Vec<u64> = (0..last)
            .filter(|r| ledger.get_cached_state_delta(*r).is_some())
            .collect();
        if deltas != step.deltas {
            out.push(format!("deltas: rust {deltas:?} go {:?}", step.deltas));
        }
        let past = {
            use algo_ledger::store_trait::LedgerStore;
            drop(ledger);
            self.ledger.lock().unwrap().earliest_simulate_round().0
        };
        if past != step.past {
            out.push(format!("past: rust {past} go {}", step.past));
        }
        let ledger = self.ledger.lock().unwrap();
        if !step.delta.is_empty() {
            let round = ledger.current_round().0;
            match ledger.get_cached_state_delta(round) {
                Some(mut rust) => {
                    // Here go's pool made the block, in dev mode.
                    if round == 1 && !reopened {
                        let block = ledger.get_block_data(round).unwrap().unwrap();
                        let block = algo_codec::decode_block(&block).unwrap();
                        rust.hdr = Some(crate::dev_producer::delta_header(&block, block.timestamp));
                    }
                    same_bytes("round", &rust, &step.delta, &mut out);
                }
                None => out.push("no delta of the latest round".into()),
            }
        }
        out
    }
}

/// As the endpoints encode it.
fn same_bytes(at: &str, rust: &impl serde::Serialize, go: &str, out: &mut Vec<String>) {
    let rust = algo_codec::to_vec_named_str_preserving(rust).unwrap();
    let rust = algo_rest_api::block_json::sorted_msgpack(&rust).unwrap();
    let go = bytes(go);
    let tree = |b: &[u8]| rmpv::decode::read_value(&mut &b[..]).unwrap();
    let known = out.len();
    differences(at, &tree(&rust), &tree(&go), out);
    if out.len() == known && rust != go {
        out.push(format!("{at}: the same in another order"));
    }
}

fn differences(at: &str, rust: &Value, go: &Value, out: &mut Vec<String>) {
    match (rust, go) {
        (Value::Map(rust), Value::Map(go)) => {
            let find = |of: &[(Value, Value)], key: &Value| {
                let found = of.iter().find(|(k, _)| k == key);
                found.map_or(Value::Nil, |(_, v)| v.clone())
            };
            let keys = rust.iter().chain(go.iter()).map(|(k, _)| k);
            let keys: BTreeMap<String, &Value> = keys.map(|k| (k.to_string(), k)).collect();
            for (name, key) in keys {
                let at = format!("{at}/{name}");
                differences(&at, &find(rust, key), &find(go, key), out);
            }
        }
        (Value::Array(rust), Value::Array(go)) if rust.len() == go.len() => {
            for (i, (rust, go)) in rust.iter().zip(go).enumerate() {
                differences(&format!("{at}/{i}"), rust, go, out);
            }
        }
        _ if rust != go => out.push(format!("{at}: rust {rust} go {go}")),
        _ => {}
    }
}

#[test]
fn a_node_keeps_the_group_deltas_that_go_keeps() {
    let fixture = &include_bytes!("../../tests/fixtures/group_deltas_go.jsonl.gz")[..];
    let rows = std::io::BufReader::new(flate2::read::GzDecoder::new(fixture)).lines();
    let mut node: Option<Node> = None;
    let mut wrong = BTreeSet::new();
    let (mut steps, mut deltas) = (0, 0);
    let mut about = String::new();
    let mut dirs: Vec<tempfile::TempDir> = Vec::new();
    for (i, row) in rows.enumerate() {
        let step: Step = serde_json::from_str(&row.unwrap()).unwrap();
        steps += 1;
        deltas += usize::from(!step.delta.is_empty());
        let did = if step.op == "open" {
            about = format!("developer {} lookback {}", step.developer, step.lookback);
            drop(node.take());
            dirs.push(tempfile::tempdir().unwrap());
            node = Some(Node::open(&step, dirs.last().unwrap().path()));
            None
        } else if step.op == "reopen" {
            // go evaluates the last blocks again when it starts (issue #2959).
            let Node { disk, cfg, .. } = node.take().unwrap();
            node = Some(Node::start(disk, cfg));
            None
        } else {
            node.as_mut().unwrap().does(&step)
        };
        let at = format!("{about} step {i} {}", step.op);
        if did.is_some_and(|did| did != step.error.is_empty()) {
            wrong.insert(format!("{at}: taken {did:?} go {:?}", step.error));
        }
        for e in node.as_ref().unwrap().wrong(&step) {
            wrong.insert(format!("{at}: {e}"));
        }
    }
    assert_eq!(steps, 241);
    assert!(deltas > 100, "{deltas}");
    let first: Vec<_> = wrong.iter().take(60).cloned().collect();
    assert!(wrong.is_empty(), "{}:\n{}", wrong.len(), first.join("\n"));
}
