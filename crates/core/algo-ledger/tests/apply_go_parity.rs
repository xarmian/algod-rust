// Copyright (C) 2019-2026 Algorand Foundation Ltd.
// Modifications Copyright (C) 2026 Algod DAO
// This file is part of algod-rust, a modified work based on go-algorand
// (https://github.com/algorand/go-algorand).
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What go's ledger makes of some thousand transaction groups under several
//! protocol versions: the failure text, or the ApplyData and the resources a
//! permissive simulation adds (`tools/apply-oracle`, which documents the rows).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader};

use algo_ledger::apply::{apply_block, apply_block_capturing_apply_data, ApplyData, ApplyMode};
use algo_ledger::rewards::REWARD_UNITS;
use algo_ledger::shadow_execute::shadow_check_replay_block;
use algo_ledger::simulation::trace::{ResourcesInitialStates, UnnamedResourcesAccessed};
use algo_ledger::simulation::{
    AvmValueTrace, ExecTraceConfig, ProgramTrace, SimulationRequest, Simulator, StateChangeKind,
    StateChangeOp, TransactionTrace,
};
use algo_ledger::sqlite::SqliteLedger;
use algo_ledger::LedgerStore;
use algo_types::genesis_restore::GenesisRestoreRule;
use algo_types::{AccountData, AccountStatus, Address, Block, Digest, Round, SignedTransaction};
use algo_validate::overspend::format_account_data;
use flate2::read::GzDecoder;
use serde::Deserialize;

#[derive(Deserialize)]
struct GoLedger {
    ledger: String,
    /// Whether every account has pending rewards.
    #[serde(default)]
    rewards: bool,
    genesis_id: String,
    genesis_hash: String,
    accounts: Vec<GoAccount>,
    #[serde(default)]
    blocks: Vec<String>,
}

#[derive(Deserialize)]
struct GoAccount {
    addr: String,
    status: String,
    micro_algos: u64,
    vote_id: String,
    selection_id: String,
    vote_last_valid: u64,
    vote_key_dilution: u64,
    #[serde(default)]
    incentive_eligible: bool,
}

/// A block and go's `%+v` of the accounts that differ after it.
#[derive(Deserialize)]
struct GoBlock {
    block: String,
    state: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct GoGroup {
    group: String,
    /// The round whose state it is simulated on, if not the latest.
    #[serde(default)]
    round: Option<u64>,
    txns: String,
    #[serde(default)]
    unnamed: bool,
    #[serde(default)]
    failure: String,
    #[serde(default)]
    failed_at: Vec<usize>,
    apply_data: Option<Vec<String>>,
    #[serde(default)]
    added: Vec<String>,
    /// The limits of what may be added, in the order of `added`.
    #[serde(default)]
    max: Vec<[usize; 6]>,
    /// Whether the initial states were asked for.
    #[serde(default)]
    state: bool,
    #[serde(default)]
    initial: Vec<String>,
    #[serde(default)]
    trace: Vec<String>,
}

fn bytes32(hex: &str) -> [u8; 32] {
    hex::decode(hex).unwrap().try_into().unwrap()
}

/// The genesis of `go` in the empty `store`.
fn genesis(go: &GoLedger, mut store: SqliteLedger) -> SqliteLedger {
    store.set_protocol(go.ledger.clone());
    store.set_genesis_id(go.genesis_id.clone());
    store.set_genesis_hash(bytes32(&go.genesis_hash));
    // Money and reward units, as `seed_account_totals_from_genesis` sums them.
    let mut totals = [[0; 2]; 3];
    store.begin_block().unwrap();
    for a in &go.accounts {
        let online = a.status == "Online" || a.incentive_eligible;
        let account = AccountData {
            status: match a.status.as_str() {
                "Offline" => AccountStatus::Offline,
                "Online" => AccountStatus::Online,
                _ => AccountStatus::NotParticipating,
            },
            micro_algos: a.micro_algos,
            vote_id: online.then(|| bytes32(&a.vote_id)),
            selection_id: online.then(|| bytes32(&a.selection_id)),
            vote_last_valid: a.vote_last_valid,
            vote_key_dilution: a.vote_key_dilution,
            incentive_eligible: a.incentive_eligible,
            ..Default::default()
        };
        let sum = &mut totals[match account.status {
            AccountStatus::Online => 0,
            AccountStatus::Offline => 1,
            _ => 2,
        }];
        sum[0] += a.micro_algos;
        sum[1] += a.micro_algos / REWARD_UNITS;
        store.set_account(&Address(bytes32(&a.addr)), account);
    }
    let [on, off, not] = totals;
    store
        .put_account_totals_seed(on[0], on[1], off[0], off[1], not[0], not[1])
        .unwrap();
    store.discard_pending_account_totals_delta();
    // Round 0 is committed, as the node does: it is in the online history.
    store.commit_block().unwrap();
    store
}

/// The genesis of `go`, then go's blocks through the real apply path.
fn seed(go: &GoLedger) -> (SqliteLedger, Block) {
    seed_in(go, SqliteLedger::open_in_memory().unwrap())
}

fn seed_in(go: &GoLedger, empty: SqliteLedger) -> (SqliteLedger, Block) {
    let mut last = Block::default();
    let mut store = genesis(go, empty);
    for block in &go.blocks {
        let block = algo_codec::decode_block(&hex::decode(block).unwrap()).unwrap();
        store.set_fee_sink(block.fee_sink);
        store.set_rewards_pool(block.rewards_pool);
        store.begin_block().unwrap();
        apply_block_capturing_apply_data(&mut store, &block, ApplyMode::Execute).unwrap();
        store.commit_block().unwrap();
        last = block;
    }
    (store, last)
}

/// `ad` as go encodes a `SignedTxnWithAD` of no transaction.
fn encoded(ad: Option<&ApplyData>) -> String {
    let mut stx = SignedTransaction::default();
    if let Some(ad) = ad {
        stx.closing_amount = ad.closing_amount;
        stx.asset_closing_amount = ad.asset_closing_amount;
        stx.sender_rewards = ad.sender_rewards;
        stx.receiver_rewards = ad.receiver_rewards;
        stx.close_rewards = ad.close_rewards;
        stx.apply_data_config_asset = ad.config_asset;
        stx.apply_data_application_id = ad.application_id;
        stx.eval_delta = ad.eval_delta.clone();
    }
    hex::encode(algo_codec::canonical_encode_signed_txn_with_ad(&stx))
}

fn added(r: Option<&UnnamedResourcesAccessed>) -> String {
    let Some(r) = r else {
        return String::new();
    };
    let mut out: Vec<String> = Vec::new();
    out.extend(r.accounts.iter().map(|a| format!("account {a}")));
    out.extend(r.assets.iter().map(|id| format!("asset {id}")));
    out.extend(r.apps.iter().map(|id| format!("app {id}")));
    let boxes = r.boxes.iter();
    out.extend(boxes.map(|(app, name)| format!("box {app} {}", hex::encode(name))));
    let holdings = r.asset_holdings.iter();
    out.extend(holdings.map(|(a, id)| format!("holding {a} {id}")));
    let locals = r.app_locals.iter();
    out.extend(locals.map(|(a, id)| format!("local {a} {id}")));
    out.sort();
    out.push(format!("empty boxes {}", r.num_empty_box_refs));
    out.join(", ")
}

fn limits(r: Option<&UnnamedResourcesAccessed>) -> [usize; 6] {
    r.map_or([0; 6], |r| {
        [
            r.max_accounts,
            r.max_assets,
            r.max_apps,
            r.max_boxes,
            r.max_total_refs,
            r.max_cross_product_references,
        ]
    })
}

fn value(value: Option<&AvmValueTrace>) -> String {
    match value {
        None | Some(AvmValueTrace::Empty) => "0  0".to_string(),
        Some(AvmValueTrace::Bytes(b)) => format!("1 {} 0", hex::encode(b)),
        Some(AvmValueTrace::Uint64(n)) => format!("2  {n}"),
    }
}

/// What every opcode did, as `tools/apply-oracle` prints it.
fn trace(out: &mut Vec<String>, path: &str, of: Option<&TransactionTrace>) {
    let Some(of) = of else { return };
    let mut program = |name: &str, program: Option<&ProgramTrace>| {
        for u in program.iter().flat_map(|p| &p.opcodes) {
            let mut line = format!("{path} {name} {}:", u.pc);
            if u.stack_pop_count > 0 {
                line += &format!(" pops {}", u.stack_pop_count);
            }
            for v in &u.stack_additions {
                line += &format!(" adds {}", value(Some(v)));
            }
            for (slot, v) in &u.scratch_changes {
                line += &format!(" stores {slot} = {}", value(Some(v)));
            }
            for i in &u.spawned_inners {
                line += &format!(" calls {i}");
            }
            for c in &u.state_changes {
                let op = match c.op {
                    StateChangeOp::Write => "writes",
                    StateChangeOp::Delete => "deletes",
                };
                let kind = match c.kind {
                    StateChangeKind::GlobalState => "global".to_string(),
                    StateChangeKind::LocalState => format!("local {}", c.account.unwrap()),
                    StateChangeKind::BoxState => "box".to_string(),
                };
                let (key, new) = (hex::encode(&c.key), value(c.new_value.as_ref()));
                line += &format!(" {op} app {} {kind} {key} = {new}", c.app_id);
            }
            out.push(line);
        }
    };
    program("approval", of.approval_program_trace.as_ref());
    program("clear", of.clear_state_program_trace.as_ref());
    for (i, inner) in of.inner_traces.iter().enumerate() {
        trace(out, &format!("{path}.{i}"), Some(inner));
    }
}

/// The initial states as `tools/apply-oracle` prints them.
fn initial(states: Option<ResourcesInitialStates>) -> Vec<String> {
    let mut out = Vec::new();
    for (id, app) in states.into_iter().flat_map(|s| s.app_initial_states) {
        out.push(format!("app {id}"));
        let mut values = |of: String, kvs: Vec<(Vec<u8>, AvmValueTrace)>| {
            for (key, v) in kvs {
                let (key, v) = (hex::encode(key), value(Some(&v)));
                out.push(format!("app {id} {of} {key} = {v}"));
            }
        };
        values("global".into(), app.global_state);
        values("box".into(), app.boxes);
        let accounts: Vec<_> = app.local_states.iter().map(|(at, _)| *at).collect();
        for (at, kvs) in app.local_states {
            values(format!("local {at}"), kvs);
        }
        out.extend(accounts.iter().map(|at| format!("app {id} local {at}")));
    }
    out.sort();
    out
}

fn differences(store: &mut SqliteLedger, go: &GoGroup) -> Vec<String> {
    let group = match algo_codec::decode_signed_txn_stream(&hex::decode(&go.txns).unwrap()) {
        Ok(group) => group,
        Err(e) => {
            let algo_error::AlgoError::Codec { context, .. } = e else {
                panic!("{e}")
            };
            let rust = format!("decode: {context}");
            return (rust != go.failure)
                .then(|| format!("rust {rust}\n    go   {}", go.failure))
                .into_iter()
                .collect();
        }
    };
    let request = SimulationRequest {
        txn_groups: vec![group],
        allow_empty_signatures: true,
        allow_unnamed_resources: go.unnamed,
        trace_config: ExecTraceConfig {
            enable: go.state,
            stack: go.state,
            scratch: go.state,
            state: go.state,
        },
        round: go.round.map(Round),
        ..Default::default()
    };
    let (g, states) = match Simulator::new_with_developer_api(store).simulate(request) {
        Ok(mut result) => (result.txn_groups.remove(0), result.initial_states),
        Err(e) => {
            let e = e.to_string();
            let e = e.trim_start_matches("invalid simulation request: ");
            let rust = format!("request: {e}");
            return (rust != go.failure)
                .then(|| format!("rust {rust}\n    go   {}", go.failure))
                .into_iter()
                .collect();
        }
    };
    let mut out = Vec::new();
    let mut differ = |what: &str, rust: String, go: String| {
        if rust != go {
            out.push(format!("{what}:\n    rust {rust}\n    go   {go}"));
        }
    };
    differ(
        "failure",
        g.failure_message.unwrap_or_default(),
        go.failure.clone(),
    );
    differ(
        "failed at",
        format!("{:?}", g.failed_at.unwrap_or_default()),
        format!("{:?}", go.failed_at),
    );
    for (i, go_ad) in go.apply_data.iter().flatten().enumerate() {
        let rust = encoded(g.txn_results.get(i).and_then(|t| t.apply_data.as_ref()));
        differ(&format!("apply data {i}"), rust, go_ad.clone());
    }
    if go.unnamed {
        let rust = added(g.unnamed_resources_accessed.as_ref());
        differ("added to the group", rust, go.added[0].clone());
        for (i, go) in go.added[1..].iter().enumerate() {
            let txn = g.txn_results.get(i);
            let rust = added(txn.and_then(|t| t.unnamed_resources_accessed.as_ref()));
            differ(&format!("added to transaction {i}"), rust, go.clone());
        }
        for (i, go) in go.max.iter().enumerate() {
            let rust = limits(match i {
                0 => g.unnamed_resources_accessed.as_ref(),
                _ => g.txn_results[i - 1].unnamed_resources_accessed.as_ref(),
            });
            differ("limits", format!("{i} {rust:?}"), format!("{i} {go:?}"));
        }
    }
    let mut lines = Vec::new();
    for (i, txn) in g.txn_results.iter().enumerate() {
        trace(&mut lines, &i.to_string(), txn.trace.as_ref());
    }
    let opcodes = lines.len().max(go.trace.len());
    let line = |of: &[String], i| of.get(i).cloned().unwrap_or_default();
    if let Some(i) = (0..opcodes).find(|i| lines.get(*i) != go.trace.get(*i)) {
        differ("trace", line(&lines, i), line(&go.trace, i));
    }
    differ(
        "initial states",
        initial(states).join(", "),
        go.initial.join(", "),
    );
    out
}

/// Replays a block of the group with the ApplyData go recorded, and compares
/// the state with the one the evaluation leaves: the same but for boxes, which
/// an ApplyData does not have.
fn replay_differences(store: &mut SqliteLedger, last: &Block, go: &GoGroup) -> Vec<String> {
    let mut block = Block {
        round: Round(last.round.0 + 1),
        timestamp: last.timestamp + 5,
        payset: algo_codec::decode_signed_txn_stream(&hex::decode(&go.txns).unwrap()).unwrap(),
        ..last.clone()
    };
    // The simulation shows created ids that a block does not record before v30
    // (go `applyTransaction`).
    let records_ids = algo_types::consensus::consensus_params_for_version(&block.current_protocol)
        .unwrap()
        .max_inner_transactions
        > 0;
    for (stx, ad) in block.payset.iter_mut().zip(go.apply_data.iter().flatten()) {
        // Both are small maps, the transaction's has one key, and "txn" is the
        // last of all.
        let mut both = hex::decode(ad).unwrap();
        both[0] += 1;
        both.extend_from_slice(&algo_codec::canonical_encode_signed_txn_with_ad(stx)[1..]);
        *stx = SignedTransaction::decode_from_reader(&mut &both[..]).unwrap();
        if !records_ids {
            stx.apply_data_config_asset = 0;
            stx.apply_data_application_id = 0;
        }
        stx.txn.genesis_hash = [0; 32];
    }
    store.begin_block().unwrap();
    let report = shadow_check_replay_block(store, &block);
    store.rollback_block().unwrap();
    match report {
        Ok(report) => report
            .diffs
            .iter()
            .filter(|d| d.kind != "box" && !d.field.starts_with("total_box"))
            .map(|d| format!("replay: {d}"))
            .collect(),
        Err(e) => vec![format!("replay: {e}")],
    }
}

/// Evaluates every `of`th group, from the `shard`th on, of the protocol whose
/// name ends in `proto`, on its ledger with or without `rewards`.
fn check(proto: &str, rewards: bool, shard: usize, of: usize) {
    let rows: Box<dyn BufRead> = match std::env::var_os("APPLY_GO") {
        Some(path) => Box::new(BufReader::new(std::fs::File::open(path).unwrap())),
        None => Box::new(BufReader::new(GzDecoder::new(
            &include_bytes!("fixtures/apply_go.jsonl.gz")[..],
        ))),
    };
    let is_ledger = |row: &String| row.starts_with(r#"{"ledger""#);
    let mut rows = rows.lines().map(Result::unwrap);
    let (mut store, last) = rows
        .by_ref()
        .filter(is_ledger)
        .map(|row| serde_json::from_str::<GoLedger>(&row).unwrap())
        .find(|go| go.ledger.ends_with(proto) && go.rewards == rewards)
        .map(|go| seed(&go))
        .unwrap();
    let (mut n, mut wrong) = (0, 0);
    let rows = rows.take_while(|row| !is_ledger(row));
    for row in rows.skip(shard).step_by(of) {
        let go: GoGroup = serde_json::from_str(&row).unwrap();
        n += 1;
        let mut diffs = differences(&mut store, &go);
        if go.failure.is_empty() && !go.unnamed {
            diffs.extend(replay_differences(&mut store, &last, &go));
        }
        if !diffs.is_empty() {
            wrong += 1;
            println!("@@ {proto} {} unnamed={}", go.group, go.unnamed);
            diffs.iter().for_each(|d| println!("  {d}"));
        }
    }
    assert_eq!(wrong, 0, "of {n}");
    assert!(n > 20, "{n}");
}

macro_rules! groups_as_in_go {
    ($($name:ident: $proto:literal, $rewards:literal, $shard:literal of $of:literal;)*) => {$(
        #[test]
        fn $name() {
            check($proto, $rewards, $shard, $of);
        }
    )*};
}

groups_as_in_go! {
    v24_0: "2a6782", false, 0 of 2;
    v24_1: "2a6782", false, 1 of 2;
    v28_0: "faad0a", false, 0 of 2;
    v28_1: "faad0a", false, 1 of 2;
    v30_0: "15645c", false, 0 of 3;
    v30_1: "15645c", false, 1 of 3;
    v30_2: "15645c", false, 2 of 3;
    current_0: "373d10", false, 0 of 20;
    current_1: "373d10", false, 1 of 20;
    current_2: "373d10", false, 2 of 20;
    current_3: "373d10", false, 3 of 20;
    current_4: "373d10", false, 4 of 20;
    current_5: "373d10", false, 5 of 20;
    current_6: "373d10", false, 6 of 20;
    current_7: "373d10", false, 7 of 20;
    current_8: "373d10", false, 8 of 20;
    current_9: "373d10", false, 9 of 20;
    current_10: "373d10", false, 10 of 20;
    current_11: "373d10", false, 11 of 20;
    current_12: "373d10", false, 12 of 20;
    current_13: "373d10", false, 13 of 20;
    current_14: "373d10", false, 14 of 20;
    current_15: "373d10", false, 15 of 20;
    current_16: "373d10", false, 16 of 20;
    current_17: "373d10", false, 17 of 20;
    current_18: "373d10", false, 18 of 20;
    current_19: "373d10", false, 19 of 20;
    future_0: "future", false, 0 of 20;
    future_1: "future", false, 1 of 20;
    future_2: "future", false, 2 of 20;
    future_3: "future", false, 3 of 20;
    future_4: "future", false, 4 of 20;
    future_5: "future", false, 5 of 20;
    future_6: "future", false, 6 of 20;
    future_7: "future", false, 7 of 20;
    future_8: "future", false, 8 of 20;
    future_9: "future", false, 9 of 20;
    future_10: "future", false, 10 of 20;
    future_11: "future", false, 11 of 20;
    future_12: "future", false, 12 of 20;
    future_13: "future", false, 13 of 20;
    future_14: "future", false, 14 of 20;
    future_15: "future", false, 15 of 20;
    future_16: "future", false, 16 of 20;
    future_17: "future", false, 17 of 20;
    future_18: "future", false, 18 of 20;
    future_19: "future", false, 19 of 20;
    rewards_v24: "2a6782", true, 0 of 1;
    rewards_current_0: "373d10", true, 0 of 3;
    rewards_current_1: "373d10", true, 1 of 3;
    rewards_current_2: "373d10", true, 2 of 3;
}

/// What the simulator says besides, of calls of applications of versions 5 to
/// 11: the resources only one transaction of a group may use and those of the
/// group, the limits of both, and what state the calls found.
#[test]
fn simulations_are_as_in_go() {
    let rows = GzDecoder::new(&include_bytes!("fixtures/simulate_go.jsonl.gz")[..]);
    let mut store = None;
    let (mut n, mut wrong, mut own, mut empty) = (0, 0, 0, 0);
    for row in BufReader::new(rows).lines().map(Result::unwrap) {
        if row.starts_with(r#"{"ledger""#) {
            store = Some(seed(&serde_json::from_str(&row).unwrap()).0);
            continue;
        }
        let go: GoGroup = serde_json::from_str(&row).unwrap();
        n += 1;
        own += usize::from(go.added.iter().skip(1).any(|r| !r.is_empty()));
        empty += usize::from(go.initial.iter().any(|v| v.ends_with("= 0  0")));
        let diffs = differences(store.as_mut().unwrap(), &go);
        if !diffs.is_empty() {
            wrong += 1;
            println!("@@ {} unnamed={}", go.group, go.unnamed);
            diffs.iter().for_each(|d| println!("  {d}"));
        }
    }
    assert_eq!(wrong, 0, "of {n}");
    assert!(own > 200 && empty > 200, "{n} {own} {empty}");
}

/// What programs find that read accounts, holdings, assets, applications, their
/// states and boxes, and what transactions do, on the state after each of the
/// rounds of a ledger that made, changed, removed and made again all of these.
#[test]
fn past_rounds_are_simulated_as_in_go() {
    let rows = GzDecoder::new(&include_bytes!("fixtures/past_go.jsonl.gz")[..]);
    let mut ledgers: Vec<(SqliteLedger, Vec<GoGroup>)> = Vec::new();
    let mut files = Vec::new();
    for row in BufReader::new(rows).lines().map(Result::unwrap) {
        if row.starts_with(r#"{"ledger""#) {
            files.push(tempfile::tempdir().unwrap());
            let path = files.last().unwrap().path().join("ledger");
            let mut empty = SqliteLedger::open(&path).unwrap();
            empty.open_history(32).unwrap();
            empty.set_history_flush_interval(std::time::Duration::ZERO);
            let go = serde_json::from_str(&row).unwrap();
            drop(seed_in(&go, empty));
            // As after a restart of the node (issue #2959).
            let mut again = SqliteLedger::open(&path).unwrap();
            again.open_history(32).unwrap();
            ledgers.push((again, Vec::new()));
        } else {
            let of = &mut ledgers.last_mut().unwrap().1;
            of.push(serde_json::from_str(&row).unwrap());
        }
    }
    let (mut n, mut wrong) = (0, 0);
    for (store, groups) in &mut ledgers {
        // Backwards as well: each simulation leaves the ledger as it was.
        for go in groups.iter().chain(groups.iter().rev()) {
            n += 1;
            let diffs = differences(store, go);
            if !diffs.is_empty() {
                wrong += 1;
                println!("@@ {} at {:?}", go.group, go.round);
                diffs.iter().for_each(|d| println!("  {d}"));
            }
        }
    }
    assert_eq!(wrong, 0, "of {n}");
    assert_eq!(n, 2 * 2 * 11 * 17);
}

/// Blocks of payments, closes, inner payments and payouts, under six protocols
/// and three rates of rewards: every account is after each block what it is in
/// go, whether the block's ApplyData is applied or its programs run.
#[test]
fn balances_move_as_in_go() {
    let rows = GzDecoder::new(&include_bytes!("fixtures/moves_go.jsonl.gz")[..]);
    let mut ledgers: Vec<(GoLedger, Vec<GoBlock>)> = Vec::new();
    for row in BufReader::new(rows).lines().map(Result::unwrap) {
        if row.starts_with(r#"{"ledger""#) {
            ledgers.push((serde_json::from_str(&row).unwrap(), Vec::new()));
        } else {
            let blocks = &mut ledgers.last_mut().unwrap().1;
            blocks.push(serde_json::from_str(&row).unwrap());
        }
    }
    assert_eq!(ledgers.len(), 18);
    let mut wrong = Vec::new();
    for (go, blocks) in &ledgers {
        for mode in [ApplyMode::Replay, ApplyMode::Execute] {
            let mut store = genesis(go, SqliteLedger::open_in_memory().unwrap());
            let mut state: BTreeMap<Address, String> = BTreeMap::new();
            let before = wrong.len();
            for go_block in blocks {
                let block = algo_codec::decode_block(&hex::decode(&go_block.block).unwrap());
                let block = block.unwrap();
                store.set_fee_sink(block.fee_sink);
                store.set_rewards_pool(block.rewards_pool);
                store.begin_block().unwrap();
                let applied = apply_block_capturing_apply_data(&mut store, &block, mode).unwrap();
                store.commit_block().unwrap();
                let at = format!("{} {mode:?} round {}", go.ledger, block.round.0);
                for (i, (ad, stx)) in applied.iter().zip(&block.payset).enumerate() {
                    let go_ad = SignedTransaction {
                        closing_amount: stx.closing_amount,
                        asset_closing_amount: stx.asset_closing_amount,
                        sender_rewards: stx.sender_rewards,
                        receiver_rewards: stx.receiver_rewards,
                        close_rewards: stx.close_rewards,
                        apply_data_config_asset: stx.apply_data_config_asset,
                        apply_data_application_id: stx.apply_data_application_id,
                        eval_delta: stx.eval_delta.clone(),
                        ..Default::default()
                    };
                    let go_ad =
                        hex::encode(algo_codec::canonical_encode_signed_txn_with_ad(&go_ad));
                    if encoded(Some(ad)) != go_ad {
                        wrong.push(format!(
                            "{at} apply data {i}: {} {go_ad}",
                            encoded(Some(ad))
                        ));
                    }
                }
                for (addr, account) in &go_block.state {
                    state.insert(Address(bytes32(addr)), account.clone());
                }
                for (addr, account) in &state {
                    let ours = store.get_account(addr).unwrap_or_default();
                    let ours = format_account_data(&ours);
                    if ours != *account {
                        wrong.push(format!("{at} {addr}\n  rust {ours}\n  go   {account}"));
                    }
                }
                if wrong.len() > before {
                    break; // What follows is wrong for the same reason.
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// A block, and what go says that it and each of its groups changes.
#[derive(Deserialize)]
struct GoDelta {
    #[serde(default)]
    name: String,
    block: String,
    /// Whether the next block is evaluated on top of it.
    #[serde(default)]
    added: bool,
    /// Whether go puts the application resources in another order each time.
    #[serde(default)]
    any_order: bool,
    delta: String,
    groups: Vec<String>,
}

/// Where two encoded deltas differ. The records of a list are compared by what
/// each is about, and then their order.
fn delta_differences(at: &str, rust: &rmpv::Value, go: &rmpv::Value, out: &mut Vec<String>) {
    use rmpv::Value;
    fn text(v: &Value) -> String {
        match v {
            Value::Binary(b) => hex::encode(b),
            Value::Map(entries) => {
                let fields: BTreeMap<_, _> =
                    entries.iter().map(|(k, v)| (text(k), text(v))).collect();
                format!("{fields:?}")
            }
            other => format!("{other}"),
        }
    }
    let fields = |v: &Value| -> Option<Vec<(String, Value)>> {
        match v {
            Value::Map(entries) => {
                Some(entries.iter().map(|(k, v)| (text(k), v.clone())).collect())
            }
            Value::Array(records) => records
                .iter()
                .map(|r| {
                    let r = r.as_map()?;
                    let of = |key| r.iter().find(|(k, _)| k.as_str() == Some(key));
                    let (addr, aidx) = (&of("Addr")?.1, of("Aidx").map(|(_, id)| text(id)));
                    let key = format!("{} {}", &text(addr)[..8], aidx.unwrap_or_default());
                    Some((key, Value::Map(r.clone())))
                })
                .collect(),
            _ => None,
        }
    };
    if let (Some(rust_fields), Some(go_fields)) = (fields(rust), fields(go)) {
        let order = |fields: &[(String, Value)]| -> Vec<String> {
            fields.iter().map(|(key, _)| key.clone()).collect()
        };
        let (rust_order, go_order) = (order(&rust_fields), order(&go_fields));
        let rust_fields: BTreeMap<_, _> = rust_fields.into_iter().collect();
        let go_fields: BTreeMap<_, _> = go_fields.into_iter().collect();
        let keys: BTreeSet<&String> = rust_fields.keys().chain(go_fields.keys()).collect();
        for key in keys {
            let at = format!("{at}/{key}");
            match (rust_fields.get(key), go_fields.get(key)) {
                (Some(rust), Some(go)) => delta_differences(&at, rust, go, out),
                (Some(rust), None) => out.push(format!("{at}: only rust {}", text(rust))),
                (_, go) => out.push(format!("{at}: only go {}", go.map(text).unwrap())),
            }
        }
        if rust.is_array() && rust_order != go_order {
            out.push(format!("{at}: order: rust {rust_order:?} go {go_order:?}"));
        }
    } else if rust != go {
        out.push(format!("{at}: rust {} go {}", text(rust), text(go)));
    }
}

/// The delta of each block, and of each of its groups, from a node that keeps
/// those of groups and from one that does not.
#[test]
fn state_deltas_are_as_in_go() {
    let rows: Box<dyn BufRead> = match std::env::var_os("DELTAS_GO") {
        Some(path) => Box::new(BufReader::new(std::fs::File::open(path).unwrap())),
        None => Box::new(BufReader::new(GzDecoder::new(
            &include_bytes!("fixtures/deltas_go.jsonl.gz")[..],
        ))),
    };
    let tree = |bytes: &[u8]| rmpv::decode::read_value(&mut &bytes[..]).unwrap();
    let from_go = |hex: &str| tree(&hex::decode(hex).unwrap());
    let mut ledger = None;
    let (mut n, mut random, mut wrong) = (0, 0, 0);
    for row in rows.lines().map(Result::unwrap) {
        if row.starts_with(r#"{"ledger""#) {
            let go = serde_json::from_str::<GoLedger>(&row).unwrap();
            let (plain, _) = seed(&go);
            let (mut tracing, _) = seed(&go);
            tracing.enable_group_delta_tracer(8);
            ledger = Some((go.ledger, [plain, tracing]));
            continue;
        }
        let (proto, stores) = ledger.as_mut().unwrap();
        let go: GoDelta = serde_json::from_str(&row).unwrap();
        let block = algo_codec::decode_block(&hex::decode(&go.block).unwrap()).unwrap();
        let params = algo_types::consensus_params_for_version(&block.current_protocol).unwrap();
        let rule = GenesisRestoreRule::for_params(&params, &block);
        // The ids of each group: those of its transactions, and its own.
        let mut groups: Vec<([u8; 32], Vec<Digest>)> = Vec::new();
        for (stx, id) in block
            .payset
            .iter()
            .zip(algo_codec::block_txids_with_rule(&block, &rule))
        {
            let group = stx.txn.group;
            match groups.last_mut() {
                Some((last, ids)) if group != [0; 32] && *last == group => ids.push(id),
                _ => groups.push((group, vec![id])),
            }
        }
        assert_eq!(groups.len(), go.groups.len());
        let mut out = Vec::new();
        for store in stores {
            let traced = store.group_delta_tracer_enabled();
            store.set_fee_sink(block.fee_sink);
            store.set_rewards_pool(block.rewards_pool);
            store.begin_block().unwrap();
            store.apply_block_caching_delta(&block).unwrap();
            match store.get_cached_state_delta(block.round.0) {
                Some(delta) => {
                    let rust = algo_codec::to_vec_named_str_preserving(&delta).unwrap();
                    let at = if traced { "" } else { "untraced" };
                    delta_differences(at, &tree(&rust), &from_go(&go.delta), &mut out);
                }
                None => out.push("no delta".to_string()),
            }
            for (i, (of_go, (group, ids))) in go.groups.iter().zip(&groups).enumerate() {
                let own = (*group != [0; 32]).then_some(Digest(*group));
                for (j, id) in ids.iter().chain(&own).enumerate() {
                    let at = format!("group {i} by id {j}: ");
                    match store.txn_group_delta_for_id(id) {
                        Some(delta) if traced => {
                            let rust = algo_codec::to_vec_named_str_preserving(&delta).unwrap();
                            delta_differences(&at, &tree(&rust), &from_go(of_go), &mut out);
                        }
                        None if !traced => {}
                        delta => out.push(format!("{at}{}", delta.is_some())),
                    }
                }
            }
            match go.added {
                true => store.commit_block().unwrap(),
                false => store.rollback_block().unwrap(),
            }
        }
        n += 1;
        if go.any_order {
            random += 1;
            out.retain(|d| !d.contains(r#""AppResources": order: "#));
        }
        if !out.is_empty() {
            wrong += 1;
            println!("@@ {proto} {} {}", go.name, block.round.0);
            out.iter().for_each(|d| println!("  {d}"));
        }
    }
    assert_eq!(wrong, 0, "of {n}");
    assert!(n > 500 && random < 30, "{random} of {n}");
}

/// A row with go's `failed` is refused: there is none.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GoCirculation {
    round: u64,
    vote: u64,
    /// Left out by go when every key has expired.
    #[serde(default)]
    algos: u64,
}

/// The online stake of each of 24 rounds for the rounds after it, over a switch
/// from v37 to v38, which excludes that of keys expired by then. It is the
/// protocol of the round asked for that decides, not that of the ledger.
#[test]
fn online_circulation_is_as_in_go() {
    let rows = GzDecoder::new(&include_bytes!("fixtures/circulation_go.jsonl.gz")[..]);
    let mut rows = BufReader::new(rows).lines().map(Result::unwrap);
    let (store, _) = seed(&serde_json::from_str(&rows.next().unwrap()).unwrap());
    let rows: Vec<GoCirculation> = rows.map(|r| serde_json::from_str(&r).unwrap()).collect();
    assert_eq!(rows.len(), 575);
    let compare = || {
        for go in &rows {
            let rust = store.online_circulation_at_round(go.round, go.vote);
            assert_eq!(rust.unwrap(), go.algos, "{} for {}", go.round, go.vote);
        }
    };
    compare();
    // A history written before it had the protocol and the rewards level: they
    // come from the header.
    for round in 1..=24 {
        let supply = store.online_supply_at_round(round).unwrap().unwrap();
        store.put_online_supply_at_round(round, supply).unwrap();
    }
    compare();
    assert!(store.online_circulation_at_round(25, 25).is_err());
}

/// A transaction that needs a row which was overwritten.
#[derive(Deserialize)]
struct GoDamaged {
    table: String,
    addr: String,
    #[serde(default)]
    id: i64,
    row: String,
    txn: String,
    #[serde(default)]
    err: String,
}

/// Overwrites the row and returns what it was.
fn overwrite(db: &rusqlite::Connection, at: &GoDamaged, row: &[u8]) -> Vec<u8> {
    let addr = hex::decode(&at.addr).unwrap();
    let rowid: i64 = db
        .query_row(
            "SELECT rowid FROM accountbase WHERE address = ?1",
            [&addr],
            |r| r.get(0),
        )
        .unwrap();
    let (what, params) = match at.table.as_str() {
        "accountbase" => ("accountbase WHERE rowid = ?1 AND 0 = ?2", (rowid, 0)),
        _ => ("resources WHERE addrid = ?1 AND aidx = ?2", (rowid, at.id)),
    };
    let was = db
        .query_row(&format!("SELECT data FROM {what}"), params, |r| r.get(0))
        .unwrap();
    let what = what.replace(" WHERE", " SET data = ?3 WHERE");
    let n = db.execute(&format!("UPDATE {what}"), (params.0, params.1, row));
    assert_eq!(n.unwrap(), 1);
    was
}

/// Every row of the tracker tables a block writes.
fn tables(db: &rusqlite::Connection) -> Vec<String> {
    let mut out = Vec::new();
    for table in ["acctrounds", "accountbase", "resources", "accounttotals"] {
        let mut stmt = db.prepare(&format!("SELECT * FROM {table}")).unwrap();
        let columns = stmt.column_count();
        let mut rows = stmt.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            let values = (0..columns).map(|i| row.get_ref(i).unwrap());
            out.push(format!("{table} {:?}", values.collect::<Vec<_>>()));
        }
    }
    out
}

/// A row that cannot be read stops the evaluation with go's error, and the
/// block that needs it is not applied; one that go reads is read alike.
#[test]
fn damaged_rows_as_in_go() {
    let fixture = GzDecoder::new(&include_bytes!("fixtures/damaged_go.jsonl.gz")[..]);
    let mut rows = BufReader::new(fixture).lines().map(Result::unwrap);
    let go: GoLedger = serde_json::from_str(&rows.next().unwrap()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.tracker.sqlite");
    let (store, last) = seed_in(&go, SqliteLedger::open(&path).unwrap());
    drop(store);
    let db = rusqlite::Connection::open(&path).unwrap();

    let (mut wrong, mut refused, mut n) = (0, 0, 0);
    for row in rows {
        let go: GoDamaged = serde_json::from_str(&row).unwrap();
        let was = overwrite(&db, &go, &hex::decode(&go.row).unwrap());
        let before = tables(&db);
        let mut store = SqliteLedger::open(&path).unwrap();
        store.set_fee_sink(last.fee_sink);
        store.set_rewards_pool(last.rewards_pool);
        let payset = algo_codec::decode_signed_txn_stream(&hex::decode(&go.txn).unwrap()).unwrap();
        let request = SimulationRequest {
            txn_groups: vec![payset.clone()],
            allow_empty_signatures: true,
            ..Default::default()
        };
        let simulated = match Simulator::new(&mut store).simulate(request) {
            Ok(mut result) => result
                .txn_groups
                .remove(0)
                .failure_message
                .unwrap_or_default(),
            Err(e) => format!("request: {e}"),
        };

        // go's words for a row that is no msgpack are not ours.
        let unreadable = go.err.contains("msgp:") || go.err.contains("Unknown field");
        // The account has no data, the created app no parameters.
        let words = [
            "exists but has no data in the database",
            "app 1004 not found in account",
        ];
        let missing = words.into_iter().find(|words| go.err.contains(words));
        let as_in_go = if unreadable {
            simulated.contains(&format!("decode {} data error", go.table))
        } else if let Some(words) = missing {
            simulated.contains(words)
        } else {
            // Only a simulation names the opcodes.
            simulated.split(", opcodes=").next().unwrap() == go.err
        };

        let mut block = Block {
            round: Round(last.round.0 + 1),
            timestamp: last.timestamp + 5,
            payset,
            ..last.clone()
        };
        block.payset[0].txn.genesis_hash = [0; 32];
        store.begin_block().unwrap();
        let applied = apply_block(&mut store, &block).map(|_| ());
        let stopped = if unreadable || missing.is_some() {
            // Even whoever overlooks the error cannot commit the block.
            applied.as_ref().is_err_and(|e| {
                let e = e.to_string();
                e.contains("data error") || e.contains(missing.unwrap_or("data error"))
            }) && store.commit_block().is_err()
        } else {
            store.rollback_block().unwrap();
            true
        };
        drop(store);
        let unchanged = tables(&db) == before;
        n += 1;
        refused += usize::from(unreadable || missing.is_some());
        if !(as_in_go && stopped && unchanged) {
            wrong += 1;
            println!(
                "@@ {} {} {} row {}\n  rust {simulated}\n  go   {}\n  block {applied:?} stopped {stopped} unchanged {unchanged}",
                go.table, &go.addr[..2], go.id, go.row, go.err
            );
        }
        overwrite(&db, &go, &was);
    }
    assert_eq!(wrong, 0, "of {n}");
    assert!(refused > 20, "{refused}");
}
