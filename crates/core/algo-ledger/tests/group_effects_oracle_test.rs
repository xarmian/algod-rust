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

//! What a later member of a group reads of the earlier ones (issue #2834):
//! their created ids and logs, when the node executes the group itself.
//!
//! `tests/fixtures/group_effects/oracle.json` is real go output of
//! `tools/simulate-rewards-oracle` (`groupeffects.go`): a genesis, one empty
//! block, and for each scenario the block go generates from one group. The Rust
//! evaluation and simulation of that group must give every member the ApplyData
//! go put in the block.

use std::path::PathBuf;

use algo_ledger::proposal_eval::evaluate_payset;
use algo_ledger::simulation::{SimulationRequest, Simulator};
use algo_ledger::sqlite::SqliteLedger;
use algo_ledger::{ApplyData, LedgerStore};
use algo_types::{AccountData, AccountStatus, Address, Block, SignedTransaction};
use base64::Engine as _;
use serde_json::Value;

fn b64(v: &Value) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(v.as_str().expect("string"))
        .expect("fixture base64")
}

fn addr(v: &Value) -> Address {
    Address(b64(v).try_into().expect("32-byte address"))
}

fn text(v: &Value) -> String {
    v.as_str().expect("string").to_string()
}

fn oracle() -> Value {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/group_effects/oracle.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("read oracle fixture"))
        .expect("parse oracle fixture")
}

/// The go genesis plus go's empty block 1.
fn ledger(o: &Value) -> SqliteLedger {
    let mut l = SqliteLedger::open_in_memory().expect("in-memory ledger");
    l.set_protocol(text(&o["protocol"]));
    l.set_genesis_id(text(&o["genesis_id"]));
    l.set_genesis_hash(b64(&o["genesis_hash"]).try_into().expect("genesis hash"));
    l.set_fee_sink(addr(&o["fee_sink"]));
    l.set_rewards_pool(addr(&o["rewards_pool"]));
    for a in o["genesis_accounts"].as_array().expect("accounts") {
        let status = match a["status"].as_str().unwrap() {
            "Offline" => AccountStatus::Offline,
            "Not Participating" => AccountStatus::NotParticipating,
            other => panic!("unknown status {other}"),
        };
        l.set_account(
            &addr(&a["addr"]),
            AccountData {
                status,
                micro_algos: a["micro_algos"].as_u64().unwrap(),
                ..Default::default()
            },
        );
    }
    let block1 = algo_codec::decode_block(&b64(&o["block1"])).expect("decode go block 1");
    l.begin_block().expect("begin block");
    algo_ledger::apply::apply_block(&mut l, &block1).expect("apply go block 1");
    l.commit_block().expect("commit block");
    l
}

/// (name, go's block) of every scenario.
fn scenarios(o: &Value) -> Vec<(String, Block)> {
    let out: Vec<_> = o["scenarios"]
        .as_array()
        .expect("scenarios")
        .iter()
        .map(|s| {
            let block = algo_codec::decode_block(&b64(&s["block"])).expect("decode go block");
            (text(&s["name"]), block)
        })
        .collect();
    assert!(out.len() >= 11, "the fixture has its scenarios");
    out
}

/// `stx` with `ad` as its ApplyData.
fn with_apply_data(stx: &SignedTransaction, ad: &ApplyData) -> SignedTransaction {
    SignedTransaction {
        closing_amount: ad.closing_amount,
        asset_closing_amount: ad.asset_closing_amount,
        sender_rewards: ad.sender_rewards,
        receiver_rewards: ad.receiver_rewards,
        close_rewards: ad.close_rewards,
        apply_data_config_asset: ad.config_asset,
        apply_data_application_id: ad.application_id,
        eval_delta: ad.eval_delta.clone(),
        ..stx.clone()
    }
}

fn encoded(payset: &[SignedTransaction]) -> Vec<String> {
    payset
        .iter()
        .map(|stx| hex::encode(algo_codec::canonical_encode_signed_txn_in_block(stx)))
        .collect()
}

/// Evaluates go's payset with `prepare` applied to every submitted
/// transaction; returns the scenarios whose ApplyData is not go's.
fn evaluate_all(prepare: impl Fn(usize, &SignedTransaction) -> SignedTransaction) -> Vec<String> {
    let o = oracle();
    let ledger = ledger(&o);
    let mut bad = Vec::new();
    for (name, go) in scenarios(&o) {
        let submitted = Block {
            payset: (go.payset.iter().enumerate())
                .map(|(i, stx)| prepare(i, stx))
                .collect(),
            ..go.clone()
        };
        match evaluate_payset(&ledger, &submitted, None) {
            Ok(out) => {
                let ours: Vec<_> = (go.payset.iter().zip(&out.apply_data))
                    .map(|(stx, ad)| with_apply_data(stx, ad))
                    .collect();
                if encoded(&ours) != encoded(&go.payset) {
                    bad.push(format!("{name}: ApplyData differs"));
                }
            }
            Err(e) => bad.push(format!("{name}: refused: {e:?}")),
        }
    }
    bad
}

#[test]
fn evaluation_gives_later_members_the_effects_of_earlier_ones() {
    let bad = evaluate_all(|_, stx| with_apply_data(stx, &ApplyData::default()));
    assert!(bad.is_empty(), "differs from go:\n{}", bad.join("\n"));
}

/// The effects are the ones this node computed, not those a block claims.
#[test]
fn claimed_effects_of_earlier_members_are_not_read() {
    let bad = evaluate_all(|i, stx| {
        with_apply_data(
            stx,
            &ApplyData {
                config_asset: if stx.txn.txn_type == "acfg" { 5_000 } else { 0 },
                application_id: 0,
                // the logs of another member
                eval_delta: (i == 0 && stx.txn.txn_type == "appl").then(|| {
                    rmpv::Value::Map(vec![(
                        "lg".into(),
                        rmpv::Value::Array(vec![rmpv::Value::Binary(b"forged".to_vec())]),
                    )])
                }),
                ..Default::default()
            },
        )
    });
    assert!(bad.is_empty(), "differs from go:\n{}", bad.join("\n"));
}

#[test]
fn simulation_gives_later_members_the_effects_of_earlier_ones() {
    let o = oracle();
    let mut ledger = ledger(&o);
    let mut bad = Vec::new();
    for (name, go) in scenarios(&o) {
        // A block leaves the genesis fields of its transactions out.
        let group: Vec<_> = (go.payset.iter())
            .map(|stx| {
                let mut stx = with_apply_data(stx, &ApplyData::default());
                stx.txn.genesis_id = go.genesis_id.clone();
                stx.txn.genesis_hash = go.genesis_hash;
                stx.has_genesis_id = false;
                stx.has_genesis_hash = false;
                stx
            })
            .collect();
        let result = Simulator::new(&mut ledger)
            .simulate(SimulationRequest {
                txn_groups: vec![group],
                allow_empty_signatures: true,
                ..Default::default()
            })
            .unwrap_or_else(|e| panic!("{name}: simulate: {e}"));
        let g = &result.txn_groups[0];
        if let Some(message) = &g.failure_message {
            bad.push(format!("{name}: {message}"));
            continue;
        }
        let ours: Vec<_> = (go.payset.iter().zip(&g.txn_results))
            .map(|(stx, r)| with_apply_data(stx, r.apply_data.as_ref().expect("apply data")))
            .collect();
        if encoded(&ours) != encoded(&go.payset) {
            bad.push(format!("{name}: ApplyData differs"));
        }
    }
    assert!(bad.is_empty(), "differs from go:\n{}", bad.join("\n"));
}
