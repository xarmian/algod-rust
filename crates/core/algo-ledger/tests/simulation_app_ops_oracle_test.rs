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

//! The application opcodes against go-algorand (issue #2875).
//!
//! Each row of `tests/fixtures/simulate_app_ops/oracle.jsonl` is one generated
//! program run by go's `Simulator` (`tools/simulate-rewards-oracle/appops.go`)
//! as the approval program of the last call of a template group. The error with
//! its details, the logs and the opcode cost must be go's.

use algo_ledger::eval_delta::parse_eval_delta;
use algo_ledger::simulation::{SimulationRequest, Simulator};
use algo_ledger::{LedgerState, LedgerStore};
use algo_types::{AccountData, AccountStatus, Address, SignedTransaction};
use base64::Engine as _;
use serde::Deserialize;

const FIXTURE: &str = include_str!("fixtures/simulate_app_ops/oracle.jsonl");

#[derive(Deserialize)]
struct Account {
    addr: String,
    status: String,
    micro_algos: u64,
}

#[derive(Deserialize)]
struct Setup {
    protocol: String,
    genesis_id: String,
    genesis_hash: String,
    fee_sink: String,
    rewards_pool: String,
    genesis_accounts: Vec<Account>,
    block1: String,
    templates: Vec<Vec<String>>,
    prefixes: Vec<String>,
}

#[derive(Deserialize)]
struct Row {
    #[serde(default)]
    t: usize,
    v: u8,
    /// 1-based.
    #[serde(default)]
    x: usize,
    p: String,
    #[serde(default)]
    e: String,
    #[serde(default)]
    f: Vec<usize>,
    #[serde(default)]
    l: Vec<String>,
    #[serde(default)]
    c: u64,
}

fn b64(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(s)
        .expect("fixture base64")
}

fn ledger(setup: &Setup) -> LedgerState {
    let addr = |s: &str| Address(b64(s).try_into().expect("32-byte address"));
    let mut store = LedgerState::new();
    store.set_protocol(setup.protocol.clone());
    store.set_genesis_id(setup.genesis_id.clone());
    store.set_genesis_hash(b64(&setup.genesis_hash).try_into().expect("genesis hash"));
    store.set_fee_sink(addr(&setup.fee_sink));
    store.set_rewards_pool(addr(&setup.rewards_pool));
    for a in &setup.genesis_accounts {
        let status = match a.status.as_str() {
            "Offline" => AccountStatus::Offline,
            _ => AccountStatus::NotParticipating,
        };
        let data = AccountData {
            status,
            micro_algos: a.micro_algos,
            ..Default::default()
        };
        store.set_account(&addr(&a.addr), data);
    }
    let block = algo_codec::decode_block(&b64(&setup.block1)).expect("go's block decodes");
    algo_ledger::apply::apply_block(&mut store, &block).expect("go's block applies");
    store
}

/// The template group with the program of `row`, and the transaction ids.
fn group_of(setup: &Setup, row: &Row) -> (Vec<SignedTransaction>, Vec<String>) {
    let mut group: Vec<SignedTransaction> = setup.templates[row.t]
        .iter()
        .flat_map(|t| algo_codec::decode_signed_txn_stream(&b64(t)).expect("go's encoding"))
        .collect();
    let mut program = vec![row.v];
    if row.x > 0 {
        program.extend(hex::decode(&setup.prefixes[row.x - 1]).expect("hex"));
    }
    program.extend(hex::decode(&row.p).expect("hex"));
    let last = &mut group.last_mut().expect("a template has transactions").txn;
    last.approval_program = Some(program.into());
    last.clear_state_program = Some(vec![row.v, 0x20, 1, 1, 0x22].into());
    let txns: Vec<_> = group.iter().map(|s| s.txn.clone()).collect();
    let id = algo_codec::compute_group_id(&txns);
    for stxn in &mut group {
        stxn.txn.group = id.0;
    }
    let ids = group
        .iter()
        .map(|s| algo_codec::compute_txn_id(&s.txn).to_string())
        .collect();
    (group, ids)
}

fn difference(setup: &Setup, store: &mut LedgerState, line: &str) -> Option<String> {
    let row: Row = serde_json::from_str(line).expect("row");
    let (group, ids) = group_of(setup, &row);
    let result = Simulator::new(store)
        .simulate(SimulationRequest {
            txn_groups: vec![group],
            allow_empty_signatures: true,
            ..Default::default()
        })
        .unwrap_or_else(|e| panic!("{line}: simulate: {e}"));
    let g = &result.txn_groups[0];
    let mut error = g.failure_message.clone().unwrap_or_default();
    for (i, id) in ids.iter().enumerate() {
        error = error.replace(id, &format!("TXID{i}"));
    }
    let last = g.txn_results.last().expect("a result per transaction");
    let delta = last.apply_data.as_ref().and_then(|a| a.eval_delta.as_ref());
    let logs: Vec<String> = match delta {
        Some(delta) if error.is_empty() => parse_eval_delta(delta)
            .expect("our own delta parses")
            .logs
            .iter()
            .flatten()
            .map(hex::encode)
            .collect(),
        _ => Vec::new(),
    };
    let rust = (
        error,
        g.failed_at.clone().unwrap_or_default(),
        logs,
        last.app_budget_consumed,
    );
    let go = (row.e, row.f, row.l, row.c);
    (rust != go).then(|| {
        format!(
            "t{} v{} x{} {}\n    go:   {go:?}\n    rust: {rust:?}",
            row.t, row.v, row.x, row.p
        )
    })
}

#[test]
fn application_opcodes_match_go() {
    let (head, rows) = FIXTURE.split_once('\n').expect("a setup line");
    let setup: Setup = serde_json::from_str(head).expect("setup");
    let rows: Vec<&str> = rows.lines().collect();
    assert!(rows.len() > 2000, "{} rows", rows.len());
    let failures: Vec<String> = std::thread::scope(|scope| {
        let workers: Vec<_> = rows
            .chunks(rows.len().div_ceil(4))
            .map(|chunk| {
                let setup = &setup;
                scope.spawn(move || {
                    let clean = ledger(setup);
                    let mut store = ledger(setup);
                    let differing = |line: &&str| {
                        let difference = difference(setup, &mut store, line);
                        // The simulator takes the changes back, but of the
                        // accounts the group names only.
                        store.accounts.clone_from(&clean.accounts);
                        store.asset_holdings.clone_from(&clean.asset_holdings);
                        store.app_local_states.clone_from(&clean.app_local_states);
                        store.asset_params.clone_from(&clean.asset_params);
                        store.app_params.clone_from(&clean.app_params);
                        store.boxes.clone_from(&clean.boxes);
                        difference
                    };
                    chunk.iter().filter_map(differing).collect::<Vec<_>>()
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().expect("no panic"))
            .collect()
    });
    assert!(
        failures.is_empty(),
        "{} of {} programs differ from go:\n{}",
        failures.len(),
        rows.len(),
        failures.join("\n")
    );
}
