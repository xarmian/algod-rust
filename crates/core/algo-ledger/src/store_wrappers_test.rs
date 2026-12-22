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

//! The three stores that wrap a [`SqliteLedger`] ([`RecordingStore`],
//! [`OverlayStore`] over the ledger, [`OverlayStore`] over a [`LockedBase`])
//! must answer every [`LedgerStore`] read as a ledger without the wrapper
//! does after the same writes. A trait method that has a default body and is
//! not forwarded compiles and answers with the default, so every method is
//! listed here.

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::sync::Mutex;

use algo_consensus_crypto::merklesig::Verifier;
use algo_consensus_crypto::stateproof::Participant;
use algo_types::{
    AccountData, AccountStatus, Address, AppLocalState, AppParams, AssetHolding, AssetParams,
    AssetParamsRecord, Block, Digest, Round, SignedTransaction, StateSchema, TealValue,
    CONSENSUS_V41,
};

use crate::locked_base::LockedBase;
use crate::pending_overlay::{OverlayStore, PendingOverlay};
use crate::recording_store::RecordingStore;
use crate::sqlite::SqliteLedger;
use crate::state::LedgerState;
use crate::store_trait::LedgerStore;

/// Creatables below this id are in the ledger, those from it on are created
/// through the store under test.
const FIRST_NEW: u64 = 100;
const IDS: [u64; 6] = [10, 11, 20, 21, FIRST_NEW, FIRST_NEW + 1];
const LEASE: [u8; 32] = [9; 32];

fn addr(b: u8) -> Address {
    Address([b; 32])
}

fn account(micro_algos: u64) -> AccountData {
    AccountData {
        micro_algos,
        ..Default::default()
    }
}

fn asset(creator: u8, total: u64) -> AssetParamsRecord {
    AssetParamsRecord {
        params: AssetParams {
            total,
            ..Default::default()
        },
        creator: addr(creator),
    }
}

fn app(creator: u8, program: u8) -> AppParams {
    AppParams {
        creator: addr(creator),
        approval_program: vec![program],
        clear_state_program: vec![program],
        ..Default::default()
    }
}

fn local(value: u64) -> AppLocalState {
    AppLocalState {
        schema: StateSchema {
            num_uint: 1,
            num_byte_slice: 0,
        },
        key_value: BTreeMap::from([(b"k".to_vec(), TealValue::Uint(value))]),
    }
}

fn block(round: u64) -> Block {
    let mut pay = SignedTransaction::default();
    pay.txn.txn_type = "pay".into();
    pay.txn.sender = addr(1);
    pay.txn.fee = 1000 + round;
    pay.txn.last_valid = Round(900);
    Block {
        round: Round(round),
        genesis_hash: [5; 32],
        current_protocol: CONSENSUS_V41.into(),
        payset: vec![pay],
        ..Default::default()
    }
}

fn txid(round: u64) -> Digest {
    let tail = algo_codec::build_txtail_from_block(&block(round));
    Digest(tail.txn_ids[0].as_slice().try_into().unwrap())
}

fn participants(weight: u64) -> Vec<(Address, Participant)> {
    vec![(
        addr(3),
        Participant {
            pk: Verifier::default(),
            weight,
        },
    )]
}

fn store_history<L: LedgerStore>(l: &mut L, round: u64) {
    let b = block(round);
    l.put_block(
        round,
        CONSENSUS_V41,
        &algo_codec::canonical_encode_block_header_from_block(&b),
        &algo_codec::canonical_encode_block(&b),
    )
    .unwrap();
    l.put_block_cert(round, &[round as u8]).unwrap();
    let tail = algo_codec::build_txtail_from_block(&b);
    l.put_txtail(round, &algo_codec::canonical_encode_txtail_round(&tail))
        .unwrap();
    l.put_state_proof_verification_context(round, &[round as u8; 3])
        .unwrap();
    l.put_voters_snapshot(round, vec![round as u8; 4], round * 10)
        .unwrap();
    l.put_voters_participants(round, &participants(round))
        .unwrap();
}

fn ledger() -> SqliteLedger {
    filled(SqliteLedger::open_in_memory().unwrap())
}

/// `l` at round 3 with every kind of record.
fn filled<L: LedgerStore>(mut l: L) -> L {
    l.set_fee_sink(addr(0xF1));
    l.set_rewards_pool(addr(0xF2));
    l.set_protocol(CONSENSUS_V41.into());
    l.set_genesis_id("before".into());
    l.set_genesis_hash([5; 32]);
    l.set_rewards_level(7);
    l.set_rewards_rate(8);
    l.set_rewards_residue(9);
    l.set_rewards_recalculation_round(1000);
    l.set_txn_counter(FIRST_NEW - 1);
    for i in 1..=4 {
        l.set_account(&addr(i), account(1_000_000 * u64::from(i)));
    }
    l.set_account(
        &addr(3),
        AccountData {
            status: AccountStatus::Online,
            vote_id: Some([7; 32]),
            selection_id: Some([8; 32]),
            vote_last_valid: 1_000_000,
            vote_key_dilution: 100,
            ..account(42_000_000)
        },
    );
    for id in [10, 11] {
        l.set_asset_params(id, asset(1, id));
        l.set_asset_holding(&addr(1), id, AssetHolding::default());
        l.set_asset_holding(
            &addr(2),
            id,
            AssetHolding {
                amount: id,
                frozen: true,
            },
        );
    }
    for id in [20, 21] {
        l.set_app_params(id, app(1, id as u8));
        l.set_app_local_state(&addr(2), id, local(id));
        l.set_box(id, b"kept", vec![1]);
        l.set_box(id, b"gone", vec![2]);
    }
    l.record_lease(&addr(1), &LEASE, 50);
    for round in 1..=3 {
        store_history(&mut l, round);
    }
    l.set_current_round(Round(3));
    l
}

fn sorted<T: Debug>(items: Vec<T>) -> Vec<String> {
    let mut out: Vec<String> = items.iter().map(|i| format!("{i:?}")).collect();
    out.sort();
    out
}

/// Every read of the state a transaction can change.
fn state<L: LedgerStore>(l: &L) -> Vec<String> {
    let mut out = vec![
        format!("round {:?}", l.current_round()),
        format!("level {}", l.rewards_level()),
        format!("rate {}", l.rewards_rate()),
        format!("residue {}", l.rewards_residue()),
        format!("recalculation {}", l.rewards_recalculation_round()),
        format!("sink {:?}", l.fee_sink()),
        format!("pool {:?}", l.rewards_pool()),
        format!("genesis {} {:?}", l.genesis_id(), l.genesis_hash()),
        format!("protocol {}", l.protocol()),
        format!("counter {}", l.txn_counter()),
    ];
    for a in (1..=5).map(addr) {
        let acct = l.get_or_default_account(&a);
        out.push(format!("{a:?}: {:?} {acct:?}", l.get_account(&a)));
        out.push(format!("min {}", l.min_balance_with_state(&a, &acct)));
        out.push(format!(
            "holdings {:?}",
            sorted(l.asset_holdings_for_addr(&a))
        ));
        out.push(format!(
            "locals {:?}",
            sorted(l.app_local_states_for_addr(&a))
        ));
        out.push(format!(
            "assets {:?}",
            sorted(l.created_assets_for_addr(&a))
        ));
        out.push(format!("apps {:?}", sorted(l.created_apps_for_addr(&a))));
        for id in IDS {
            out.push(format!(
                "{id}: {:?} {} {:?} {}",
                l.get_asset_holding(&a, id),
                l.has_asset_holding(&a, id),
                l.get_app_local_state(&a, id),
                l.has_app_local_state(&a, id),
            ));
        }
        for (lease, round) in [(LEASE, 10), (LEASE, 60), ([8; 32], 10)] {
            out.push(format!("lease {:?}", l.check_lease(&a, &lease, round)));
        }
    }
    for id in IDS {
        out.push(format!(
            "{id}: {:?} {:?} {} {:?} {:?}",
            l.get_asset_params(id),
            l.get_app_params(id),
            l.has_app_params(id),
            sorted(l.box_keys_for_app(id)),
            l.box_keys_by_prefix_paginated(id, b"", None, Some(1), true),
        ));
        for key in [b"kept", b"gone", b"new_"] {
            out.push(format!("box {:?}", l.get_box(id, key)));
        }
    }
    out
}

/// Every read of what only a block commit changes.
fn history<L: LedgerStore>(l: &L) -> Vec<String> {
    let mut out = vec![
        format!("totals {:?}", l.account_totals()),
        format!("units {:?}", l.total_reward_units()),
        format!("online {:?}", sorted(l.online_accounts())),
        format!("txids {:?}", {
            let ids: Vec<Digest> = (1..=5).map(txid).collect();
            sorted(l.txtail_confirmed_txids(&ids, 1000).into_iter().collect())
        }),
    ];
    for round in 0..=5 {
        out.push(format!("block {:?}", l.get_block_data(round)));
        out.push(format!("header {:?}", l.get_block_header_data(round)));
        out.push(format!("decoded {:?}", l.get_block_header(round)));
        out.push(format!("proto {:?}", l.get_block_proto(round)));
        out.push(format!("tail {:?}", l.get_txtail(round)));
        out.push(format!(
            "known {}",
            l.txtail_contains_txid(&txid(round), 1000)
        ));
        out.push(format!(
            "context {:?}",
            l.get_state_proof_verification_context(round)
        ));
        out.push(format!("voters {:?}", l.get_voters_snapshot(round)));
        out.push(format!(
            "voter {:?}",
            l.voter_agreement_data_at_round(round, &addr(3))
        ));
        out.push(format!("stake {:?}", l.online_stake_at_round(round, 5)));
        out.push(format!(
            "total {:?}",
            l.balance_round_total_online_stake(round, 5)
        ));
        out.push(format!("absent {:?}", l.absence_history_uncertain(round)));
    }
    let mut candidates = Vec::new();
    let next = l.for_each_knock_offline_candidate_page(5, 0, None, 10, &mut |a, d| {
        candidates.push((a, d));
        true
    });
    out.push(format!("candidates {candidates:?} {next:?}"));
    out
}

/// The reads only a ledger that commits blocks answers; an overlay never
/// does and has the trait's defaults.
fn committed<L: LedgerStore>(l: &L) -> Vec<String> {
    let mut out = vec![
        format!("earliest {:?}", l.earliest_round()),
        format!("retention {:?}", l.retention_config()),
        format!("snapshots {:?}", l.voters_snapshot_rounds()),
        format!("tracker {:?}", l.tracker_rows_fingerprint()),
        format!("invariant {:?}", l.scratch_invariant_fingerprint()),
        format!("pending {}", l.pending_block_lease(&addr(1), &LEASE, 10)),
    ];
    for round in 0..=5 {
        out.push(format!("cert {:?}", l.get_block_cert(round)));
        out.push(format!("voters {:?}", l.get_voters_participants(round)));
    }
    out
}

fn everything<L: LedgerStore>(l: &L) -> Vec<String> {
    [state(l), history(l), committed(l)].concat()
}

/// Every write a transaction can cause.
fn write_state<L: LedgerStore>(l: &mut L) {
    l.set_update_round_stamp(4);
    l.set_account(&addr(1), account(77));
    l.set_account(&addr(5), account(78));
    l.remove_account(&addr(2));
    l.set_asset_params(10, asset(1, 2));
    l.remove_asset_params(11);
    let held = AssetHolding {
        amount: 3,
        frozen: false,
    };
    l.set_asset_holding(&addr(3), 10, held.clone());
    l.set_asset_holding(&addr(4), FIRST_NEW, held);
    l.set_asset_params(FIRST_NEW, asset(4, 1));
    l.remove_asset_holding(&addr(1), 11);
    l.set_app_params(20, app(1, 9));
    l.remove_app_params(21);
    let created = l.get_or_insert_app_params(FIRST_NEW + 1, || app(3, 1));
    assert_eq!(created, app(3, 1));
    l.set_app_local_state(&addr(4), FIRST_NEW + 1, local(5));
    l.set_app_local_state(&addr(3), 20, local(6));
    l.get_or_insert_app_local_state(&addr(3), 20, || local(0));
    l.get_or_insert_app_local_state(&addr(1), 20, || local(8));
    l.remove_app_local_state(&addr(1), 20);
    l.set_box(20, b"new_", vec![3]);
    l.set_box(20, b"kept", vec![4]);
    assert!(l.delete_box(20, b"gone"));
    assert!(!l.delete_box(20, b"none"));
    l.record_lease(&addr(3), &LEASE, 40);
}

/// The writes that start a block.
fn write_chain<L: LedgerStore>(l: &mut L) {
    l.set_current_round(Round(4));
    l.set_rewards_level(17);
    l.set_rewards_rate(18);
    l.set_rewards_residue(19);
    l.set_rewards_recalculation_round(1019);
    l.set_fee_sink(addr(0xE1));
    l.set_rewards_pool(addr(0xE2));
    l.set_genesis_id("after".into());
    l.set_genesis_hash([6; 32]);
    l.set_protocol("future".into());
    l.set_txn_counter(FIRST_NEW + 1);
}

/// The writes that end a block.
fn write_history<L: LedgerStore>(l: &mut L) {
    store_history(l, 4);
    l.set_earliest_round(Round(2));
    l.forget_before(2).unwrap();
    l.delete_state_proof_verification_contexts_before(2)
        .unwrap();
    l.delete_voters_snapshot(1).unwrap();
    l.delete_voters_participants(1).unwrap();
}

#[track_caller]
fn assert_same(wrapped: &[String], plain: &[String]) {
    for (w, p) in wrapped.iter().zip(plain) {
        assert_eq!(w, p);
    }
    assert_eq!(wrapped.len(), plain.len());
}

#[test]
fn recording_store_is_the_ledger_it_wraps() {
    let (mut plain, mut inner) = (ledger(), ledger());
    let mut store = RecordingStore::new(&mut inner);
    assert_same(&everything(&store), &everything(&plain));

    // As the shadow pass does around its scratch apply.
    let before = everything(&store);
    let snapshot = store.snapshot(&[]);
    let saved = store.save_scratch_state().expect("supported");
    write_state(&mut store);
    assert_ne!(everything(&store), before);
    store.restore_scratch_state(saved);
    store.restore_snapshot(snapshot);
    assert_same(&everything(&store), &before);

    // As `apply` does around a group that fails.
    let snapshot = store.snapshot(&[addr(1)]);
    store.set_account(&addr(1), account(1));
    store.restore_snapshot(snapshot);
    let snapshot = store.snapshot_with_ids(&[addr(4)], &[FIRST_NEW], &[FIRST_NEW + 1]);
    store.set_asset_holding(&addr(4), FIRST_NEW, AssetHolding::default());
    store.set_app_local_state(&addr(4), FIRST_NEW + 1, local(1));
    store.remove_all_asset_holdings_for_asset(FIRST_NEW);
    store.remove_all_app_local_states_for_app(FIRST_NEW + 1);
    store.restore_snapshot(snapshot);
    assert_same(&state(&store), &state(&plain));

    fn commit<L: LedgerStore>(l: &mut L) {
        write_state(l);
        write_chain(l);
        write_history(l);
        l.purge_expired_leases(45);
    }
    commit(&mut store);
    commit(&mut plain);
    assert_same(&everything(&store), &everything(&plain));

    // The value before the first write is what `touches` keeps.
    let initial = ledger();
    let touches = store.into_touches();
    let touched = |a: u8| touches.accounts[&addr(a)].clone();
    for a in [1, 2, 5] {
        assert_eq!(touched(a), initial.get_account(&addr(a)));
    }
    for (id, pre) in &touches.asset_params {
        assert_eq!(*pre, initial.get_asset_params(*id));
    }
    for (id, pre) in &touches.app_params {
        assert_eq!(*pre, initial.get_app_params(*id));
    }
    for ((a, id), pre) in &touches.asset_holdings {
        assert_eq!(*pre, initial.get_asset_holding(a, *id), "{a:?} {id}");
    }
    for ((a, id), pre) in &touches.app_local_states {
        assert_eq!(*pre, initial.get_app_local_state(a, *id), "{a:?} {id}");
    }
    assert_eq!(touches.asset_params.len(), 3);
    assert_eq!(touches.app_params.len(), 3);
}

fn assert_overlay_is_the_ledger<B: crate::pending_overlay::OverlayBase>(base: &B) {
    let mut plain = ledger();
    let mut overlay = PendingOverlay::new(base);
    assert!(overlay.is_empty());
    overlay.begin_group();
    let mut store = OverlayStore::new(base, &mut overlay);
    let before = state(&store);
    assert_same(&before, &state(&plain));
    assert_same(&history(&store), &history(&plain));

    // A failed inner group is undone to its mark, what it created included.
    let mark = store.snapshot(&[]);
    write_state(&mut store);
    store.remove_all_asset_holdings_for_asset(FIRST_NEW);
    store.remove_all_app_local_states_for_app(FIRST_NEW + 1);
    assert!(!store.has_asset_holding(&addr(4), FIRST_NEW));
    assert!(!store.has_app_local_state(&addr(4), FIRST_NEW + 1));
    store.restore_snapshot(mark);
    assert_eq!(store.snapshot_with_ids(&[], &[], &[]), mark);
    store.purge_expired_leases(1000);
    assert_same(&state(&store), &before);

    write_state(&mut store);
    write_chain(&mut store);
    assert!(store.pending_block_lease(&addr(3), &LEASE, 10));
    let mut modified = store.pending_modified_addresses().unwrap();
    modified.sort_by_key(|a| a.0);
    assert_eq!(modified, [1, 2, 5].map(addr));
    write_state(&mut plain);
    write_chain(&mut plain);
    assert_same(&state(&store), &state(&plain));

    overlay.rollback_group();
    assert!(overlay.is_empty());
    assert_same(&state(&OverlayStore::new(base, &mut overlay)), &before);
}

#[test]
fn overlay_on_the_ledger_is_the_ledger() {
    assert_overlay_is_the_ledger(&ledger());
}

#[test]
fn overlay_on_the_locked_ledger_is_the_ledger() {
    let shared = Mutex::new(ledger());
    let base = LockedBase::new(&shared, Round(3));
    assert_overlay_is_the_ledger(&base);
    assert!(!base.is_stale() && !base.is_poisoned());
    assert!(base.stats().acquisitions > 0);
}

/// The in-memory store other tests run on. It answers the questions about the
/// stake of a round from the current accounts and keeps no update rounds.
#[test]
fn the_state_of_tests_is_the_ledger() {
    let blocks = |mut reads: Vec<String>| {
        let stake = ["totals ", "units ", "voter ", "stake ", "total ", "absent "];
        reads.retain(|r| !stake.iter().any(|s| r.starts_with(s)));
        reads
    };
    let (mut memory, mut plain) = (filled(LedgerState::new()), ledger());
    assert_same(&state(&memory), &state(&plain));
    assert_same(&blocks(history(&memory)), &blocks(history(&plain)));
    for round in 0..=4 {
        let cert = memory.get_block_cert(round).unwrap();
        assert_eq!(cert, plain.get_block_cert(round).unwrap());
    }
    write_state(&mut memory);
    write_chain(&mut memory);
    write_state(&mut plain);
    write_chain(&mut plain);
    let unstamped = |reads: Vec<String>| -> Vec<String> {
        let unstamp = |r: &String| r.replace("update_round: 4", "update_round: 0");
        reads.iter().map(unstamp).collect()
    };
    assert_same(&state(&memory), &unstamped(state(&plain)));
}

/// A panic while the mutex was held leaves the ledger readable but the
/// result of the evaluation unusable.
#[test]
fn poisoned_ledger_mutex_makes_the_base_stale() {
    let shared = Mutex::new(ledger());
    let base = LockedBase::new(&shared, Round(3));
    std::thread::scope(|s| {
        let held = s.spawn(|| {
            let _guard = shared.lock().unwrap();
            panic!("poison");
        });
        assert!(held.join().is_err());
    });
    PendingOverlay::new(&base);
    assert!(base.is_stale() && base.is_poisoned());
}
