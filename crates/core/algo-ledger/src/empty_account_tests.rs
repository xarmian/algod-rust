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

//! Issue #2860: go never lets `UpdateRound` decide whether an account is empty
//! (`ledgercore.AccountData.IsZero` in `checkMinBalance`,
//! `trackerdb.BaseAccountData.IsEmpty` in `accountsNewRoundImpl` and
//! `accountsUpdateBalances`), and an empty account has neither a row nor a
//! trie element.

use crate::apply::{apply_block_with_delta_mode, pool_fixtures, ApplyMode};
use crate::sqlite::SqliteLedger;
use crate::store_trait::LedgerStore;
use algo_types::{AccountData, Address, Block, Round, SignedTransaction};

const RICH: Address = Address([1u8; 32]);
const SINK: Address = Address([3u8; 32]);

fn program(source: &str) -> Option<serde_bytes::ByteBuf> {
    let program = algo_avm::assembler::assemble_string(source)
        .expect("program must assemble")
        .program;
    Some(serde_bytes::ByteBuf::from(program))
}

fn block(ledger: &SqliteLedger, round: u64, stx: SignedTransaction) -> Block {
    Block {
        round: Round(round),
        fee_sink: SINK,
        rewards_pool: ledger.rewards_pool(),
        rewards_level: 218_288,
        current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
        payset: vec![stx],
        ..Block::default()
    }
}

/// One committed block, the way a following node commits it.
fn commit(ledger: &mut SqliteLedger, block: &Block, mode: ApplyMode) -> Result<(), String> {
    ledger.begin_block().unwrap();
    if let Err(e) = apply_block_with_delta_mode(ledger, block, mode) {
        ledger.rollback_block().unwrap();
        return Err(e.to_string());
    }
    ledger.finalize_trie_updates();
    ledger.commit_block().unwrap();
    Ok(())
}

fn ledger_with_trie() -> SqliteLedger {
    let mut ledger = pool_fixtures::funded_sqlite_ledger();
    for (addr, micro_algos) in [(RICH, 50_000_000), (SINK, 1_000_000)] {
        ledger.set_account(
            &addr,
            AccountData {
                micro_algos,
                rewards_base: 218_288,
                ..Default::default()
            },
        );
    }
    ledger.enable_trie();
    ledger
}

/// The trie go would have: one element per listed account, nothing else.
fn root_of_accounts(ledger: &SqliteLedger, addrs: &[Address]) -> [u8; 32] {
    let mut trie = crate::merkle_trie::MerkleTrie::new(crate::trie_hash::ELEMENT_SIZE);
    for addr in addrs {
        let account = ledger.get_account(addr).expect("account exists");
        assert!(trie
            .add(&crate::trie_hash::account_hash_v6(addr, &account))
            .unwrap());
    }
    trie.root_hash().unwrap()
}

/// An app whose call makes its own account create and delete an app in one
/// inner transaction with fee 0 (`ApplicationID` 0, `OnCompletion`
/// DeleteApplication). Returns the app call and the app's account.
fn create_and_delete_caller(ledger: &mut SqliteLedger) -> (SignedTransaction, Address) {
    let mut create = SignedTransaction::default();
    create.txn.txn_type = "appl".into();
    create.txn.sender = RICH;
    create.txn.fee = 1_000;
    create.txn.approval_program = program(
        "#pragma version 8
        txn ApplicationID
        bz done
        itxn_begin
        int appl
        itxn_field TypeEnum
        int DeleteApplication
        itxn_field OnCompletion
        byte 0x068101
        itxn_field ApprovalProgram
        byte 0x068101
        itxn_field ClearStateProgram
        int 0
        itxn_field Fee
        itxn_submit
        done:
        int 1
        return
",
    );
    create.txn.clear_state_program = program("#pragma version 8\nint 1\nreturn\n");
    let block = block(ledger, 1, create);
    ledger.begin_block().unwrap();
    let delta = apply_block_with_delta_mode(ledger, &block, ApplyMode::Execute).unwrap();
    ledger.finalize_trie_updates();
    ledger.commit_block().unwrap();
    let (&app_id, _) = delta.creatables.iter().next().unwrap();

    let mut call = SignedTransaction::default();
    call.txn.txn_type = "appl".into();
    call.txn.sender = RICH;
    call.txn.fee = 2_000;
    call.txn.application_id = app_id;
    (call, Address(crate::avm_context::app_address(app_id)))
}

/// The shape of mainnet block 67932096, transaction
/// `K75NV3ZMF7ZNPFGUDA73IVWZYNFCGX3OJJEDCDSYQHHW3B5NQ7VQ`.
#[test]
fn an_unfunded_account_may_create_and_delete_an_app_in_one_transaction() {
    let mut ledger = ledger_with_trie();
    let (call, app_account) = create_and_delete_caller(&mut ledger);
    let before = ledger.trie_root();
    assert!(before.is_some());

    let block = block(&ledger, 2, call);

    // The pool and the proposal assembly run it on the overlay first.
    let mut overlay = crate::pending_overlay::PendingOverlay::new(&ledger);
    let mut store = crate::pending_overlay::OverlayStore::new(&ledger, &mut overlay);
    apply_block_with_delta_mode(&mut store, &block, ApplyMode::Execute)
        .expect("go accepts it into the pool");

    commit(&mut ledger, &block, ApplyMode::Execute).expect("go accepts this block");

    assert!(
        ledger.get_account(&app_account).is_none(),
        "go has no row for an account that is empty after the round"
    );
}

/// The same block applied from its recorded inner transactions, as the replay
/// of the rounds after a catchpoint does (issue #2771).
#[test]
fn replay_accepts_the_same_block() {
    let mut executed = ledger_with_trie();
    let (call, app_account) = create_and_delete_caller(&mut executed);
    let mut recorded = block(&executed, 2, call);
    let mut apply_data = Vec::new();
    executed.begin_block().unwrap();
    crate::apply::apply_block_impl_probe(
        &mut executed,
        &recorded,
        ApplyMode::Execute,
        false,
        None,
        None,
        Some(&mut apply_data),
        None,
        true,
        None,
    )
    .expect("go accepts this block");
    executed.finalize_trie_updates();
    executed.commit_block().unwrap();
    recorded.payset[0].eval_delta = apply_data[0].eval_delta.clone();
    assert!(recorded.payset[0].eval_delta.is_some());

    let mut replayed = ledger_with_trie();
    create_and_delete_caller(&mut replayed);
    commit(&mut replayed, &recorded, ApplyMode::Replay).expect("replay accepts it too");
    assert!(replayed.get_account(&app_account).is_none());
    assert_eq!(replayed.trie_root(), executed.trie_root());
}

/// go deletes the row and the trie element of a closed account
/// (`accountsNewRoundImpl`, `accountsUpdateBalances`): they are part of what a
/// catchpoint label is computed from.
#[test]
fn a_closed_account_leaves_no_row_and_no_trie_element() {
    let mut ledger = ledger_with_trie();
    let closed = Address([7u8; 32]);
    let pool = ledger.rewards_pool();

    let mut fund = SignedTransaction::default();
    fund.txn.txn_type = "pay".into();
    fund.txn.sender = RICH;
    fund.txn.receiver = closed;
    fund.txn.amount = 500_000;
    fund.txn.fee = 1_000;
    let funding = block(&ledger, 1, fund);
    commit(&mut ledger, &funding, ApplyMode::Execute).unwrap();
    let with_closed = root_of_accounts(&ledger, &[RICH, SINK, pool, closed]);
    assert_eq!(ledger.trie_root(), Some(with_closed));

    let mut close = SignedTransaction::default();
    close.txn.txn_type = "pay".into();
    close.txn.sender = closed;
    close.txn.receiver = RICH;
    close.txn.close_remainder_to = RICH;
    close.txn.fee = 1_000;
    let closing = block(&ledger, 2, close);
    commit(&mut ledger, &closing, ApplyMode::Execute).unwrap();

    assert!(ledger.get_account(&closed).is_none(), "the row is deleted");
    let without_closed = root_of_accounts(&ledger, &[RICH, SINK, pool]);
    assert_eq!(ledger.trie_root(), Some(without_closed));

    // The account can come back.
    let mut again = SignedTransaction::default();
    again.txn.txn_type = "pay".into();
    again.txn.sender = RICH;
    again.txn.receiver = closed;
    again.txn.amount = 300_000;
    again.txn.fee = 1_000;
    let funding = block(&ledger, 3, again);
    commit(&mut ledger, &funding, ApplyMode::Execute).unwrap();
    assert_eq!(ledger.get_account(&closed).unwrap().micro_algos, 300_000);
    let with_closed = root_of_accounts(&ledger, &[RICH, SINK, pool, closed]);
    assert_eq!(ledger.trie_root(), Some(with_closed));
}

/// Both stores drop an earlier stamp from a record that became empty.
#[test]
fn an_emptied_record_keeps_no_update_round() {
    let addr = Address([8u8; 32]);
    let mut ledger = pool_fixtures::funded_sqlite_ledger();
    let one_app = AccountData {
        total_created_apps: 1,
        ..Default::default()
    };

    fn check(store: &mut impl LedgerStore, addr: &Address, one_app: &AccountData) {
        store.set_update_round_stamp(5);
        store.set_account(addr, one_app.clone());
        let mut account = store.get_account(addr).unwrap();
        assert_eq!(account.update_round, 5);
        account.total_created_apps = 0;
        store.set_account(addr, account);
        assert_eq!(store.get_account(addr), Some(AccountData::default()));
        store.set_update_round_stamp(0);
    }
    let mut overlay = crate::pending_overlay::PendingOverlay::new(&ledger);
    let mut store = crate::pending_overlay::OverlayStore::new(&ledger, &mut overlay);
    check(&mut store, &addr, &one_app);
    check(&mut ledger, &addr, &one_app);
}

/// A database written before issue #2860 has rows of empty accounts. They are
/// deleted when the node is about to make its own catchpoints, once.
#[test]
fn rows_of_empty_accounts_are_deleted_before_automatic_catchpoints() {
    let dir = tempfile::tempdir().unwrap();
    let mut ledger = pool_fixtures::funded_sqlite_ledger();
    let empty = Address([8u8; 32]);
    ledger.set_account(&empty, AccountData::default());
    let auto = || crate::catchpoint::AutoCatchpointConfig {
        interval: 10,
        file_history_length: 1,
        dir: dir.path().to_path_buf(),
    };
    assert!(ledger.get_account(&empty).is_some());

    ledger.configure_automatic_catchpoints(None);
    assert!(ledger.get_account(&empty).is_some(), "not needed: not done");

    ledger.configure_automatic_catchpoints(Some(auto()));
    assert!(ledger.get_account(&empty).is_none());
    assert!(ledger.get_account(&ledger.rewards_pool()).is_some());
}
