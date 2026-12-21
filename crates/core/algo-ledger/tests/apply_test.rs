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

//! Integration tests for apply.rs — covers edge cases NOT in the inline unit tests.

use algo_ledger::{
    apply_block, apply_transaction, apply_transaction_with_budget, ApplyContext, ApplyMode,
    BoxBudgetState, GroupInfo, LedgerState, LedgerStore,
};
use algo_types::consensus::{consensus_params_for_version, CONSENSUS_V42, CONSENSUS_V43};
use algo_types::{
    AccountStatus, Address, AssetParams, Block, Round, SignedTransaction, StateSchema, TealValue,
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn make_state(balances: &[(Address, u64)], fee_sink: Address) -> LedgerState {
    let mut state = algo_ledger::apply::pool_fixtures::funded_ledger_state();
    state.fee_sink = fee_sink;
    for (addr, bal) in balances {
        let acct = state.get_or_default_account_mut(addr);
        acct.micro_algos = *bal;
    }
    state
}

fn pay_txn(sender: Address, receiver: Address, amount: u64, fee: u64) -> SignedTransaction {
    let mut stx = SignedTransaction::default();
    stx.txn.txn_type = "pay".into();
    stx.txn.sender = sender;
    stx.txn.receiver = receiver;
    stx.txn.amount = amount;
    stx.txn.fee = fee;
    stx
}

fn minimal_block(fee_sink: Address, round: u64, payset: Vec<SignedTransaction>) -> Block {
    Block {
        round: Round(round),
        branch: [0u8; 32],
        seed: [0u8; 32],
        txn_commitment: [0u8; 32],
        timestamp: 0,
        genesis_id: String::new(),
        // V41 requires a genesis hash: the stripped payset takes this one
        // back, so go's `Alive` passes in validating applies (#2127).
        genesis_hash: [0x6E; 32],
        proposer: Address::ZERO,
        fee_sink,
        rewards_pool: Address::ZERO,
        rewards_level: 0,
        rewards_rate: 0,
        rewards_residue: 0,
        rewards_recalculation_round: Round(0),
        current_protocol: algo_types::consensus::CONSENSUS_V41.to_string(),
        next_protocol: String::new(),
        next_protocol_approvals: 0,
        next_protocol_switch_on: Round(0),
        next_protocol_vote_before: Round(0),
        txn_counter: 0,
        fees_collected: 0,
        bonus: 0,
        proposer_payout: 0,
        prev512: [0u8; 64],
        txn256: [0u8; 32],
        txn512: [0u8; 64],
        state_proof_tracking: None,
        upgrade_propose: String::new(),
        upgrade_delay: 0,
        upgrade_approve: false,
        expired_participation_accounts: None,
        absent_participation_accounts: None,
        load: 0,
        congestion_tax: 0,
        payset,
    }
}

// ---------------------------------------------------------------------------
// 1. Reward deduplication: sender == receiver applies rewards only once
// ---------------------------------------------------------------------------

#[test]
fn test_reward_dedup_sender_eq_receiver() {
    let addr = Address([1u8; 32]);
    let fee_sink = Address([3u8; 32]);
    let rewards_pool = Address([4u8; 32]);

    let mut state = make_state(
        &[(addr, 5_000_000), (fee_sink, 0), (rewards_pool, 10_000_000)],
        fee_sink,
    );
    state.rewards_pool = rewards_pool;
    // Set rewards_base so there are pending rewards.
    state.get_or_default_account_mut(&addr).rewards_base = 0;
    state.get_or_default_account_mut(&addr).status = AccountStatus::Online;

    let ctx = ApplyContext::new_replay(10, fee_sink, 1);

    // sender == receiver: rewards should be applied once, not twice.
    let stx = pay_txn(addr, addr, 0, 1_000);
    apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

    let acct = state.get_account(&addr).unwrap();
    // Pending rewards = (10 - 0) * (5_000_000 / 1_000_000) = 50
    // Balance after rewards: 5_000_050, then fee deducted: 5_000_050 - 1_000 = 4_999_050
    // Amount is 0 so no debit/credit for that.
    assert_eq!(acct.micro_algos, 4_999_050);
    assert_eq!(acct.rewarded_micro_algos, 50);
    assert_eq!(acct.rewards_base, 10);
}

// ---------------------------------------------------------------------------
// 2. apply_block with multiple transactions
// ---------------------------------------------------------------------------

#[test]
fn test_apply_block_multiple_txns() {
    let a = Address([1u8; 32]);
    let b = Address([2u8; 32]);
    let c = Address([4u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(
        &[(a, 1_000_000), (b, 500_000), (c, 0), (fee_sink, 0)],
        fee_sink,
    );

    let txn1 = pay_txn(a, b, 200_000, 1_000); // a -> b: 200k
    let txn2 = pay_txn(b, c, 100_000, 1_000); // b -> c: 100k
    let txn3 = pay_txn(a, c, 50_000, 1_000); // a -> c: 50k

    let block = minimal_block(fee_sink, 1, vec![txn1, txn2, txn3]);
    apply_block(&mut state, &block).unwrap();

    // a: 1_000_000 - 200_000 - 1_000 - 50_000 - 1_000 = 748_000
    assert_eq!(state.get_account(&a).unwrap().micro_algos, 748_000);
    // b: 500_000 + 200_000 - 100_000 - 1_000 = 599_000
    assert_eq!(state.get_account(&b).unwrap().micro_algos, 599_000);
    // c: 0 + 100_000 + 50_000 = 150_000
    assert_eq!(state.get_account(&c).unwrap().micro_algos, 150_000);
    // fee_sink: 1_000 * 3 = 3_000
    assert_eq!(state.get_account(&fee_sink).unwrap().micro_algos, 3_000);
}

// ---------------------------------------------------------------------------
// 2b. Round continuity: applying an out-of-order or duplicate block is
// rejected (TestPutBlockTooOld, `ledger/blockqueue_test.go`). go's
// `blockQ.putBlock` rejects both (a) a block far behind the ledger's
// current round, and (b) a duplicate re-put of an already-applied round,
// both with a `ledgercore.BlockInLedgerError`. algod-rust applies blocks
// synchronously rather than through an async queue, so the equivalent
// enforcement point is `apply_block`'s round-monotonicity check
// (`apply.rs`'s `"expected round {}, got {}"`), which rejects a block
// whose round isn't exactly `current_round + 1` -- covering both cases
// under the same guard.
// ---------------------------------------------------------------------------

#[test]
fn test_apply_block_rejects_round_far_behind_current() {
    // Mirrors go's first `putBlock` case: attempting to add a block whose
    // round is well before the ledger's current round.
    let fee_sink = Address([3u8; 32]);
    let mut state = make_state(&[(fee_sink, 0)], fee_sink);
    state.current_round = Round(10);

    let stale_block = minimal_block(fee_sink, 0, vec![]);
    let err = apply_block(&mut state, &stale_block).unwrap_err();
    assert!(
        err.to_string().contains("expected round"),
        "expected a round-continuity rejection, got: {err}"
    );
    // The ledger's round must not have moved as a result of the rejection.
    assert_eq!(state.current_round, Round(10));
}

#[test]
fn test_apply_block_rejects_duplicate_round() {
    // Mirrors go's second `putBlock` case: adding a block for round 1
    // succeeds, but re-adding a block for that same round afterward fails.
    let fee_sink = Address([3u8; 32]);
    let mut state = make_state(&[(fee_sink, 0)], fee_sink);

    let block1 = minimal_block(fee_sink, 1, vec![]);
    apply_block(&mut state, &block1).unwrap();
    assert_eq!(state.current_round, Round(1));

    // Re-applying the same round again (the ledger has already moved past
    // it) must be rejected, not silently re-accepted or double-applied.
    let duplicate = minimal_block(fee_sink, 1, vec![]);
    let err = apply_block(&mut state, &duplicate).unwrap_err();
    assert!(
        err.to_string().contains("expected round"),
        "expected a round-continuity rejection for the duplicate, got: {err}"
    );
    assert_eq!(
        state.current_round,
        Round(1),
        "the rejected duplicate must not move the round forward again"
    );
}

// ---------------------------------------------------------------------------
// 3. apply_block updates rewards state and current_round
// ---------------------------------------------------------------------------

#[test]
fn test_apply_block_updates_rewards_state() {
    let fee_sink = Address([3u8; 32]);
    let mut state = make_state(&[(fee_sink, 0)], fee_sink);
    state.current_round = Round(41);

    let mut block = minimal_block(fee_sink, 42, vec![]);
    block.rewards_level = 1234;
    block.rewards_rate = 5678;
    block.rewards_residue = 91011;
    block.rewards_recalculation_round = Round(500_000);

    apply_block(&mut state, &block).unwrap();

    assert_eq!(state.rewards_level, 1234);
    assert_eq!(state.rewards_rate, 5678);
    assert_eq!(state.rewards_residue, 91011);
    assert_eq!(state.rewards_recalculation_round, 500_000);
    assert_eq!(state.current_round, Round(42));
}

// ---------------------------------------------------------------------------
// 3b. apply_block populates the state-proof verification-context tracker on
// a "voters round" block (issue #632)
// ---------------------------------------------------------------------------

#[test]
fn test_apply_block_records_state_proof_verification_context_on_voters_round() {
    let fee_sink = Address([3u8; 32]);
    let mut state = make_state(&[(fee_sink, 0)], fee_sink);
    // v41's StateProofInterval is 256; round 256 is a "voters round"
    // (round % interval == 0). Jump straight there rather than replaying
    // 256 blocks -- apply_block only requires round == current_round + 1.
    state.current_round = Round(255);

    let voters_commitment = vec![9u8; 64];
    let tracking = Some(rmpv::Value::Map(vec![(
        rmpv::Value::from(0u64),
        rmpv::Value::Map(vec![
            (
                rmpv::Value::from("v"),
                rmpv::Value::Binary(voters_commitment.clone()),
            ),
            (rmpv::Value::from("t"), rmpv::Value::from(555u64)),
        ]),
    )]));

    let mut block = minimal_block(fee_sink, 256, vec![]);
    block.state_proof_tracking = tracking;

    apply_block(&mut state, &block).unwrap();

    // The tracker must now hold an entry keyed by 256 + 256 = 512 (the
    // interval this voters-round block seeds), independent of the block
    // header still being retained.
    let stored = algo_ledger::LedgerStore::get_state_proof_verification_context(&state, 512)
        .unwrap()
        .expect("voters-round block must record a tracker entry");
    // Sanity: the raw blob at least contains the voters commitment bytes
    // (exact decoding is covered by apply_stateproof.rs's own unit tests).
    assert!(
        stored
            .windows(voters_commitment.len())
            .any(|w| w == voters_commitment.as_slice()),
        "tracker blob must contain the voters commitment"
    );

    // A non-voters-round block (257) must not record an entry.
    let block2 = minimal_block(fee_sink, 257, vec![]);
    apply_block(&mut state, &block2).unwrap();
    assert!(
        algo_ledger::LedgerStore::get_state_proof_verification_context(&state, 257 + 256)
            .unwrap()
            .is_none()
    );
}

// ---------------------------------------------------------------------------
// 3b. Close-remainder full three-account balance split (mirrors
// go-algorand's TestAccountsCanClose,
// test/e2e-go/features/transactions/close_account_test.go)
// ---------------------------------------------------------------------------

/// Mirrors go-algorand's `TestAccountsCanClose`: a single payment from
/// `acct0` to `acct1` (amount 1_000_000) with `close_remainder_to = acct2`
/// must zero out `acct0`, credit `acct1` with exactly the payment amount,
/// and sweep `acct0`'s entire remaining balance (after the amount and fee
/// are deducted) into `acct2` -- applied through the full block-apply path
/// (not just `apply_transaction` in isolation) so the round-level bookkeeping
/// matches what a live node would produce.
#[test]
fn test_close_account_full_balance_split() {
    let acct0 = Address([51u8; 32]);
    let acct1 = Address([52u8; 32]);
    let acct2 = Address([53u8; 32]);
    let fee_sink = Address([54u8; 32]);

    let mut state = make_state(
        &[(acct0, 10_000_000), (acct1, 0), (acct2, 0), (fee_sink, 0)],
        fee_sink,
    );

    let mut stx = pay_txn(acct0, acct1, 1_000_000, 1_000);
    stx.txn.close_remainder_to = acct2;
    let block = minimal_block(fee_sink, 1, vec![stx]);
    apply_block(&mut state, &block).unwrap();

    // acct0 is fully closed out.
    assert_eq!(
        state
            .get_account(&acct0)
            .map(|a| a.micro_algos)
            .unwrap_or(0),
        0,
        "closed-out sender must have zero balance"
    );
    // acct1 receives exactly the payment amount.
    assert_eq!(state.get_account(&acct1).unwrap().micro_algos, 1_000_000);
    // acct2 receives the entire remainder: 10_000_000 - 1_000_000 (amount) - 1_000 (fee).
    assert_eq!(
        state.get_account(&acct2).unwrap().micro_algos,
        10_000_000 - 1_000_000 - 1_000
    );
}

// ---------------------------------------------------------------------------
// 4. Close-remainder with sender == close_to
// ---------------------------------------------------------------------------

#[test]
fn test_close_remainder_sender_eq_close_to() {
    let sender = Address([1u8; 32]);
    let receiver = Address([2u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(
        &[(sender, 1_000_000), (receiver, 0), (fee_sink, 0)],
        fee_sink,
    );
    let ctx = ApplyContext::new_replay(0, fee_sink, 1);

    // close_remainder_to == sender: after paying amount+fee, remainder goes
    // back to sender. The close logic zeroes sender first, then credits close_to.
    let mut stx = pay_txn(sender, receiver, 100_000, 1_000);
    stx.txn.close_remainder_to = sender;

    apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

    // sender balance after debit: 1_000_000 - 100_000 - 1_000 = 899_000
    // close logic: remainder = 899_000, set to 0, then credit close_to (== sender) += 899_000
    // So sender ends with 899_000.
    assert_eq!(state.get_account(&sender).unwrap().micro_algos, 899_000);
    assert_eq!(state.get_account(&receiver).unwrap().micro_algos, 100_000);
    assert_eq!(state.get_account(&fee_sink).unwrap().micro_algos, 1_000);
}

// ---------------------------------------------------------------------------
// 5. Payment to self — fee is still deducted
// ---------------------------------------------------------------------------

#[test]
fn test_payment_to_self_fee_deducted() {
    let addr = Address([1u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(&[(addr, 1_000_000), (fee_sink, 0)], fee_sink);
    let ctx = ApplyContext::new_replay(0, fee_sink, 1);

    // Pay 200_000 to self with 1_000 fee.
    let stx = pay_txn(addr, addr, 200_000, 1_000);
    apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

    // Debit (amount + fee) then credit amount back to same account.
    // Net effect: only fee is lost.
    // 1_000_000 - 200_000 - 1_000 + 200_000 = 999_000
    assert_eq!(state.get_account(&addr).unwrap().micro_algos, 999_000);
    assert_eq!(state.get_account(&fee_sink).unwrap().micro_algos, 1_000);
}

// ---------------------------------------------------------------------------
// 6. stpf — no fee/reward side effects, regardless of accept/reject (#626)
// ---------------------------------------------------------------------------
//
// Issue #626: `stpf` used to be an unconditional no-op that accepted *any*
// state proof with zero cryptographic verification. It now runs through
// `apply_stateproof::apply_state_proof` (round-matching + crypto
// verification — see that module's own tests for full accept/reject
// coverage) and correctly *rejects* a bare `stpf` txn with no ledger
// context (no tracked `StateProofNext`, i.e. no previous block header at
// all). What both these tests still confirm, since state-proof txns always
// carry no fee: the sender/fee-sink balances are untouched either way — a
// rejected `stpf` rolls back like any other rejected transaction, and its
// `fee` field (0 or nonzero) has no bearing on that outcome.

#[test]
fn test_stpf_zero_fee_no_balance_side_effects() {
    let sender = Address([1u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(&[(sender, 500_000), (fee_sink, 0)], fee_sink);
    let ctx = ApplyContext::new_replay(0, fee_sink, 1);

    let mut stx = SignedTransaction::default();
    stx.txn.txn_type = "stpf".into();
    stx.txn.sender = sender;
    stx.txn.fee = 0;

    let result = apply_transaction(&mut state, &stx, &ctx, 0);
    assert!(
        result.is_err(),
        "a state proof txn with no ledger context must not be silently accepted"
    );

    assert_eq!(state.get_account(&sender).unwrap().micro_algos, 500_000);
    assert_eq!(state.get_account(&fee_sink).unwrap().micro_algos, 0);
}

#[test]
fn test_stpf_nonzero_fee_no_balance_side_effects() {
    // Even if fee is set, the (rejected) stpf branch never debits it —
    // state-proof transactions carry no fee regardless of accept/reject.
    let sender = Address([1u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(&[(sender, 500_000), (fee_sink, 0)], fee_sink);
    let ctx = ApplyContext::new_replay(0, fee_sink, 1);

    let mut stx = SignedTransaction::default();
    stx.txn.txn_type = "stpf".into();
    stx.txn.sender = sender;
    stx.txn.fee = 5_000;

    let result = apply_transaction(&mut state, &stx, &ctx, 0);
    assert!(
        result.is_err(),
        "a state proof txn with no ledger context must not be silently accepted"
    );

    assert_eq!(state.get_account(&sender).unwrap().micro_algos, 500_000);
    assert_eq!(state.get_account(&fee_sink).unwrap().micro_algos, 0);
}

// ---------------------------------------------------------------------------
// 7. Rekey on non-pay txn (unknown-type path)
// ---------------------------------------------------------------------------

#[test]
fn test_rekey_on_acfg_txn() {
    let sender = Address([1u8; 32]);
    let auth = Address([5u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);
    let ctx = ApplyContext::new_replay(0, fee_sink, 1);

    // Use acfg create to test rekey on non-pay.
    // Set txn_counter so txn_counter + 1 == 42.
    ctx.txn_counter.set(41);
    let mut stx = SignedTransaction::default();
    stx.txn.txn_type = "acfg".into();
    stx.txn.sender = sender;
    stx.txn.fee = 1_000;
    stx.txn.rekey_to = Some(auth);

    apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

    // Fee should be deducted + min balance increases for created asset + opt-in.
    assert_eq!(state.get_account(&sender).unwrap().micro_algos, 999_000);
    // auth_addr should be set.
    assert_eq!(state.get_account(&sender).unwrap().auth_addr, Some(auth));
}

#[test]
fn test_rekey_clear_on_non_pay() {
    let sender = Address([1u8; 32]);
    let auth = Address([5u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);
    state.get_or_default_account_mut(&sender).auth_addr = Some(auth);

    let ctx = ApplyContext::new_replay(0, fee_sink, 1);

    // Rekey back to self on a keyreg txn.
    let mut stx = SignedTransaction::default();
    stx.txn.txn_type = "keyreg".into();
    stx.txn.sender = sender;
    stx.txn.fee = 1_000;
    stx.txn.rekey_to = Some(sender);

    apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

    assert_eq!(state.get_account(&sender).unwrap().auth_addr, None);
}

// ---------------------------------------------------------------------------
// 8. Close with opted-in apps fails
// ---------------------------------------------------------------------------

#[test]
fn test_close_with_opted_in_apps_fails() {
    let sender = Address([1u8; 32]);
    let receiver = Address([2u8; 32]);
    let close_to = Address([4u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);
    state
        .get_or_default_account_mut(&sender)
        .total_apps_opted_in = 2;

    // Pre-v43 protocols keep go's legacy per-counter close checks
    // (`legacyCloseChecks`) so historical blocks replay unchanged.
    let mut ctx = ApplyContext::new_replay(0, fee_sink, 1);
    ctx.consensus = consensus_params_for_version(CONSENSUS_V42).unwrap();
    let mut stx = pay_txn(sender, receiver, 0, 1_000);
    stx.txn.close_remainder_to = close_to;

    let result = apply_transaction(&mut state, &stx, &ctx, 0);
    assert!(result.is_err());
    let err_msg = result.unwrap_err().to_string();
    assert!(
        err_msg
            == "cannot close: 2 outstanding applications opted in. Please opt out or clear them",
        "go's apply.Payment text expected, got: {}",
        err_msg,
    );
}

// ---------------------------------------------------------------------------
// 8b. v43 `CloseRequiresBaseMinBalance` (go-algorand v5.0.4-stable,
//     `ledger/apply/payment.go`; parity with `TestSponsorCannotClose`)
// ---------------------------------------------------------------------------

/// Closes `sender` (seeded by `seed`) under `version`; returns the error text.
fn close_result(
    version: &str,
    seed: impl FnOnce(&mut algo_types::AccountData),
) -> Result<(), String> {
    let sender = Address([1u8; 32]);
    let receiver = Address([2u8; 32]);
    let close_to = Address([4u8; 32]);
    let fee_sink = Address([3u8; 32]);
    let mut state = make_state(&[(sender, 1_000_000), (fee_sink, 0)], fee_sink);
    seed(state.get_or_default_account_mut(&sender));

    let mut ctx = ApplyContext::new_replay(0, fee_sink, 1);
    ctx.consensus = consensus_params_for_version(version).unwrap();
    let mut stx = pay_txn(sender, receiver, 0, 1_000);
    stx.txn.close_remainder_to = close_to;
    apply_transaction(&mut state, &stx, &ctx, 0)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// An AppSizeUpdates size sponsor: holds MBR for global state without having
/// created or opted into any app, so none of the legacy counters see it.
fn make_sponsor(acct: &mut algo_types::AccountData) {
    acct.total_app_schema = StateSchema {
        num_uint: 1,
        num_byte_slice: 2,
    };
}

#[test]
fn test_v43_sponsor_cannot_close() {
    let err = close_result(CONSENSUS_V43, make_sponsor).unwrap_err();
    // MBR = 100000 + 25000*3 entries + 3500*1 uint + 25000*2 bytes (go's three-tier schema cost).
    assert_eq!(
        err,
        concat!(
            "cannot close: min balance 228500 exceeds base 100000: ",
            "0 outstanding assets, 0 created apps, 0 opted-in apps, ",
            "0 boxes, 0 extra pages, 1/2 globals/locals (uint/bytes)"
        )
    );
}

#[test]
fn test_pre_v43_sponsor_close_is_accepted() {
    // The legacy checks miss the sponsor's MBR; replay of old blocks must
    // keep accepting it.
    close_result(CONSENSUS_V42, make_sponsor).expect("legacy rules accept a sponsor close");
}

#[test]
fn test_v43_close_reports_every_counter() {
    let err = close_result(CONSENSUS_V43, |a| {
        a.total_assets_opted_in = 1;
        a.total_created_apps = 2;
        a.total_apps_opted_in = 3;
        a.total_boxes = 4;
        a.total_box_bytes = 100;
        a.total_extra_app_pages = 5;
    })
    .unwrap_err();
    assert!(
        err.starts_with("cannot close: min balance ") && err.contains(" exceeds base 100000: "),
        "{err}"
    );
    assert!(
        err.ends_with(concat!(
            "1 outstanding assets, 2 created apps, 3 opted-in apps, ",
            "4 boxes, 5 extra pages, 0/0 globals/locals (uint/bytes)"
        )),
        "{err}"
    );
}

#[test]
fn test_v43_opted_in_app_and_extra_pages_cannot_close() {
    let err = close_result(CONSENSUS_V43, |a| a.total_apps_opted_in = 1).unwrap_err();
    assert!(err.contains("1 opted-in apps"), "{err}");
    let err = close_result(CONSENSUS_V43, |a| a.total_extra_app_pages = 1).unwrap_err();
    assert!(err.contains("1 extra pages"), "{err}");
}

#[test]
fn test_v43_base_min_balance_account_closes() {
    close_result(CONSENSUS_V43, |_| {}).expect("an account owing only the base MBR can close");
}

// ---------------------------------------------------------------------------
// Helpers for asset/app integration tests
// ---------------------------------------------------------------------------

fn acfg_create_txn(sender: Address, fee: u64, params: AssetParams) -> SignedTransaction {
    let mut stx = SignedTransaction::default();
    stx.txn.txn_type = "acfg".into();
    stx.txn.sender = sender;
    stx.txn.fee = fee;
    stx.txn.config_asset = 0;
    stx.txn.asset_params = Some(params);
    stx
}

fn axfer_optin_txn(sender: Address, fee: u64, asset_id: u64) -> SignedTransaction {
    let mut stx = SignedTransaction::default();
    stx.txn.txn_type = "axfer".into();
    stx.txn.sender = sender;
    stx.txn.fee = fee;
    stx.txn.xaid = asset_id;
    stx.txn.asset_amount = 0;
    stx.txn.asset_receiver = Some(sender);
    stx
}

fn axfer_transfer_txn(
    sender: Address,
    receiver: Address,
    amount: u64,
    fee: u64,
    asset_id: u64,
) -> SignedTransaction {
    let mut stx = SignedTransaction::default();
    stx.txn.txn_type = "axfer".into();
    stx.txn.sender = sender;
    stx.txn.fee = fee;
    stx.txn.xaid = asset_id;
    stx.txn.asset_amount = amount;
    stx.txn.asset_receiver = Some(receiver);
    stx
}

fn afrz_txn(
    sender: Address,
    target: Address,
    asset_id: u64,
    freeze: bool,
    fee: u64,
) -> SignedTransaction {
    let mut stx = SignedTransaction::default();
    stx.txn.txn_type = "afrz".into();
    stx.txn.sender = sender;
    stx.txn.fee = fee;
    stx.txn.freeze_asset = asset_id;
    stx.txn.freeze_account = Some(target);
    stx.txn.asset_frozen = freeze;
    stx
}

fn axfer_close_txn(
    sender: Address,
    receiver: Address,
    close_to: Address,
    amount: u64,
    fee: u64,
    asset_id: u64,
) -> SignedTransaction {
    let mut stx = SignedTransaction::default();
    stx.txn.txn_type = "axfer".into();
    stx.txn.sender = sender;
    stx.txn.fee = fee;
    stx.txn.xaid = asset_id;
    stx.txn.asset_amount = amount;
    stx.txn.asset_receiver = Some(receiver);
    stx.txn.asset_close_to = Some(close_to);
    stx
}

fn appl_create_txn(
    sender: Address,
    fee: u64,
    app_id: u64,
    on_completion: u64,
) -> SignedTransaction {
    let mut stx = SignedTransaction::default();
    stx.txn.txn_type = "appl".into();
    stx.txn.sender = sender;
    stx.txn.fee = fee;
    stx.txn.application_id = 0;
    stx.txn.on_completion = on_completion;
    stx.txn.approval_program = Some(serde_bytes::ByteBuf::from(vec![0x06, 0x81, 0x01]));
    stx.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(vec![0x06, 0x81, 0x01]));
    stx.apply_data_application_id = app_id;
    stx
}

fn appl_optin_txn(sender: Address, fee: u64, app_id: u64) -> SignedTransaction {
    let mut stx = SignedTransaction::default();
    stx.txn.txn_type = "appl".into();
    stx.txn.sender = sender;
    stx.txn.fee = fee;
    stx.txn.application_id = app_id;
    stx.txn.on_completion = 1; // ON_COMPLETION_OPT_IN
    stx
}

fn appl_update_txn(sender: Address, fee: u64, app_id: u64) -> SignedTransaction {
    let mut stx = SignedTransaction::default();
    stx.txn.txn_type = "appl".into();
    stx.txn.sender = sender;
    stx.txn.fee = fee;
    stx.txn.application_id = app_id;
    stx.txn.on_completion = 4; // ON_COMPLETION_UPDATE
    stx.txn.approval_program = Some(serde_bytes::ByteBuf::from(vec![0x06, 0x81, 0x02]));
    stx.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(vec![0x06, 0x81, 0x02]));
    stx
}

// ---------------------------------------------------------------------------
// 9. Asset full lifecycle (multi-block)
// ---------------------------------------------------------------------------

#[test]
fn test_asset_full_lifecycle() {
    let creator = Address([1u8; 32]);
    let user = Address([2u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(
        &[(creator, 50_000_000), (user, 50_000_000), (fee_sink, 0)],
        fee_sink,
    );

    let asset_id = 100u64;

    // Set txn_counter so apply_acfg computes txn_counter + 1 == asset_id.
    state.txn_counter = asset_id - 1;

    // Block 1: Create asset.
    let create_params = AssetParams {
        total: 10_000,
        manager: Some(creator),
        freeze: Some(creator),
        clawback: Some(creator),
        ..Default::default()
    };
    let mut block1 = minimal_block(
        fee_sink,
        1,
        vec![acfg_create_txn(creator, 1_000, create_params)],
    );
    block1.txn_counter = asset_id; // persist counter after this block
    apply_block(&mut state, &block1).unwrap();

    assert!(state.get_asset_params(asset_id).is_some());
    assert_eq!(
        state.get_asset_holding(&creator, asset_id).unwrap().amount,
        10_000
    );

    // Block 2: User opts in.
    let block2 = minimal_block(fee_sink, 2, vec![axfer_optin_txn(user, 1_000, asset_id)]);
    apply_block(&mut state, &block2).unwrap();

    assert_eq!(state.get_asset_holding(&user, asset_id).unwrap().amount, 0);

    // Block 3: Transfer 500 from creator to user.
    let block3 = minimal_block(
        fee_sink,
        3,
        vec![axfer_transfer_txn(creator, user, 500, 1_000, asset_id)],
    );
    apply_block(&mut state, &block3).unwrap();

    assert_eq!(
        state.get_asset_holding(&creator, asset_id).unwrap().amount,
        9_500
    );
    assert_eq!(
        state.get_asset_holding(&user, asset_id).unwrap().amount,
        500
    );

    // Block 4: Freeze user's holding.
    let block4 = minimal_block(
        fee_sink,
        4,
        vec![afrz_txn(creator, user, asset_id, true, 1_000)],
    );
    apply_block(&mut state, &block4).unwrap();

    assert!(state.get_asset_holding(&user, asset_id).unwrap().frozen);

    // Block 5: Unfreeze and close-out user (transfer remaining to creator).
    let unfreeze = afrz_txn(creator, user, asset_id, false, 1_000);
    let close_out = axfer_close_txn(user, creator, creator, 0, 1_000, asset_id);
    let block5 = minimal_block(fee_sink, 5, vec![unfreeze, close_out]);
    apply_block(&mut state, &block5).unwrap();

    assert!(state.get_asset_holding(&user, asset_id).is_none());
    assert_eq!(
        state.get_asset_holding(&creator, asset_id).unwrap().amount,
        10_000
    );

    // Block 6: Destroy asset.
    let mut destroy_stx = SignedTransaction::default();
    destroy_stx.txn.txn_type = "acfg".into();
    destroy_stx.txn.sender = creator;
    destroy_stx.txn.fee = 1_000;
    destroy_stx.txn.config_asset = asset_id;
    let block6 = minimal_block(fee_sink, 6, vec![destroy_stx]);
    apply_block(&mut state, &block6).unwrap();

    assert!(state.get_asset_params(asset_id).is_none());
    assert!(state.get_asset_holding(&creator, asset_id).is_none());
    assert_eq!(state.get_account(&creator).unwrap().total_created_assets, 0);
}

// ---------------------------------------------------------------------------
// 10. Min balance tracks assets
// ---------------------------------------------------------------------------

#[test]
fn test_min_balance_tracks_assets() {
    let creator = Address([1u8; 32]);
    let user = Address([2u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(
        &[(creator, 50_000_000), (user, 50_000_000), (fee_sink, 0)],
        fee_sink,
    );
    let ctx = ApplyContext::new_replay(0, fee_sink, 1);

    // Base min balance for user (no assets/apps): 100_000
    let base_min = algo_ledger::min_balance(state.get_account(&user).unwrap());
    assert_eq!(base_min, 100_000);

    // Create asset.
    // Set txn_counter so txn_counter + 1 == 42.
    ctx.txn_counter.set(41);
    let params = AssetParams {
        total: 1_000,
        manager: Some(creator),
        ..Default::default()
    };
    let stx = acfg_create_txn(creator, 1_000, params);
    apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

    // Creator: min_balance increases for opted-in holding (which includes creator holding).
    // total_assets_opted_in already counts creator holdings, so no separate created-asset cost.
    let creator_min = algo_ledger::min_balance(state.get_account(&creator).unwrap());
    // base + 1 opted-in * 100k = 200_000
    assert_eq!(creator_min, 200_000);

    // User opts in.
    let optin = axfer_optin_txn(user, 1_000, 42);
    apply_transaction(&mut state, &optin, &ctx, 0).unwrap();

    let user_min = algo_ledger::min_balance(state.get_account(&user).unwrap());
    // base + 1 opted-in * 100k = 200_000
    assert_eq!(user_min, 200_000);

    // User closes out.
    let close = axfer_close_txn(user, creator, creator, 0, 1_000, 42);
    apply_transaction(&mut state, &close, &ctx, 0).unwrap();

    let user_min_after = algo_ledger::min_balance(state.get_account(&user).unwrap());
    assert_eq!(user_min_after, 100_000);

    // Destroy asset.
    let mut destroy = SignedTransaction::default();
    destroy.txn.txn_type = "acfg".into();
    destroy.txn.sender = creator;
    destroy.txn.fee = 1_000;
    destroy.txn.config_asset = 42;
    apply_transaction(&mut state, &destroy, &ctx, 0).unwrap();

    let creator_min_after = algo_ledger::min_balance(state.get_account(&creator).unwrap());
    assert_eq!(creator_min_after, 100_000);
}

// ---------------------------------------------------------------------------
// 11. App create and opt-in
// ---------------------------------------------------------------------------

#[test]
fn test_appl_create_and_optin() {
    let creator = Address([1u8; 32]);
    let user = Address([2u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(
        &[(creator, 50_000_000), (user, 50_000_000), (fee_sink, 0)],
        fee_sink,
    );
    let ctx = ApplyContext::new_replay(0, fee_sink, 1);

    let app_id = 200u64;

    // Create app (on_completion=0 NoOp for create is fine; opt-in=1 on create
    // also creates local state for creator).
    let mut stx = appl_create_txn(creator, 1_000, app_id, 0);
    stx.txn.local_state_schema = Some(algo_types::StateSchema {
        num_uint: 2,
        num_byte_slice: 1,
    });
    stx.txn.global_state_schema = Some(algo_types::StateSchema {
        num_uint: 1,
        num_byte_slice: 0,
    });
    apply_transaction(&mut state, &stx, &ctx, 0).unwrap();

    // AppParams should exist.
    let app = state.get_app_params(app_id).unwrap();
    assert_eq!(app.local_state_schema.num_uint, 2);
    assert_eq!(app.global_state_schema.num_uint, 1);
    assert_eq!(state.get_account(&creator).unwrap().total_created_apps, 1);

    // User opts in.
    let optin = appl_optin_txn(user, 1_000, app_id);
    apply_transaction(&mut state, &optin, &ctx, 0).unwrap();

    // Local state should exist.
    let local = state.get_app_local_state(&user, app_id).unwrap();
    assert_eq!(local.schema.num_uint, 2);
    assert_eq!(local.schema.num_byte_slice, 1);
    assert_eq!(state.get_account(&user).unwrap().total_apps_opted_in, 1);
}

// ---------------------------------------------------------------------------
// 11a2. app opt-in rejects once the account is at go-algorand's per-version
// `MaxAppsOptedIn` cap (issue #1260: consensus field was ported and set
// correctly per protocol version but never consulted by the real opt-in
// apply path in either the outer or inner-transaction code path).
//
// go-algorand: `ledger/apply/application.go`'s `optInApplication` --
// "cannot opt in app %d for %s: max opted-in apps per acct is %d" when
// `MaxAppsOptedIn > 0 && TotalAppLocalStates >= MaxAppsOptedIn`. The cap is
// 0 (unlimited) for every protocol version from v32 on, so this only bites
// on a historical pre-v32 block -- exactly the scenario `TestAppInsMinBalance`
// / `TestAppCallOptIn` exercise via `ConsensusV30`.
// ---------------------------------------------------------------------------
#[test]
fn test_appl_optin_rejected_at_max_apps_opted_in_cap_pre_v32() {
    let user = Address([2u8; 32]);
    let fee_sink = Address([3u8; 32]);
    let app_id = 200u64;

    let mut state = make_state(&[(user, 50_000_000), (fee_sink, 0)], fee_sink);
    // App must exist for opt-in to reach the cap check.
    state.set_app_params(
        app_id,
        algo_types::AppParams {
            creator: Address([1u8; 32]),
            approval_program: vec![0x06, 0x81, 0x01],
            clear_state_program: vec![0x06, 0x81, 0x01],
            ..Default::default()
        },
    );

    let mut ctx = ApplyContext::new_replay(0, fee_sink, 1);
    ctx.consensus =
        algo_types::consensus::consensus_params_for_version(algo_types::consensus::CONSENSUS_V30)
            .expect("V30 must be a known protocol version");
    let max_apps_opted_in = ctx.consensus.max_apps_opted_in;
    assert_eq!(max_apps_opted_in, 50, "V30's documented cap");

    // Put the user already at the cap.
    {
        let acct = state.get_or_default_account_mut(&user);
        acct.total_apps_opted_in = max_apps_opted_in as u64;
    }

    let optin = appl_optin_txn(user, 1_000, app_id);
    let result = apply_transaction(&mut state, &optin, &ctx, 0);
    assert!(
        result.is_err(),
        "opt-in at the MaxAppsOptedIn cap must be rejected under a pre-v32 protocol version"
    );
    let msg = result.unwrap_err().to_string();
    assert!(
        msg.contains("max opted-in apps per acct"),
        "expected go-algorand's cap-rejection message, got: {}",
        msg
    );

    // Confirm the cap is inert once v32+ params (unlimited) are in effect.
    let ctx_v41 = ApplyContext::new_replay(0, fee_sink, 1);
    assert_eq!(ctx_v41.consensus.max_apps_opted_in, 0);
    let optin2 = appl_optin_txn(user, 1_000, app_id);
    apply_transaction(&mut state, &optin2, &ctx_v41, 0)
        .expect("unlimited opt-ins under the current (v32+) protocol");
}

// ---------------------------------------------------------------------------
// 11b. sync/replay applies an out-of-range box index without erroring
// (issue #628)
//
// go-algorand's `Eval(ctx, l, blk, validate, ...)` only re-runs the
// group-level `CheckTxnGroup` screen (which would reject an out-of-range box
// index) when `validate=true` — the `Validate()` call path used for
// agreement/relay block validation. `AddBlock` and the tracker/catchup-replay
// path (`validate=false`, matching this repo's `apply_block` +
// `ApplyContext::new_replay`) never re-verify it, per the doc comment at
// go-algorand's `ledger/eval/eval.go:2096-2100`; Go's own
// `resources.go:376-377` (`fillApplicationCallForeign`) silently skips an
// out-of-range box index reached this way. This test pins that
// already-correct algod-rust behavior: `apply_block` on a replay-mode
// context must NOT error on a box ref that `WellFormed` rejects (go v5.1 no
// longer screens it in `CheckTxnGroup`), since sync/replay never runs it (see the comment at
// `avm_context.rs`'s `ensure_boxes_initialized`).
// ---------------------------------------------------------------------------

#[test]
fn test_sync_replay_apply_block_skips_out_of_range_box_index_without_error() {
    let creator = Address([1u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(&[(creator, 50_000_000), (fee_sink, 0)], fee_sink);
    let app_id = 400u64;

    // v8 program that calls box_len on an empty-name box ref, then approves.
    // Exercises the box-ref resolution path (`ensure_boxes_initialized`)
    // that walks every box ref in the group, including the bogus one below.
    let box_touching_program = vec![0x08, 0x80, 0x00, 0xbd, 0x48, 0x48, 0x81, 0x01, 0x43];

    let mut create = appl_create_txn(creator, 1_000, app_id, 0);
    create.txn.approval_program = Some(serde_bytes::ByteBuf::from(box_touching_program));
    create.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(vec![0x06, 0x81, 0x01]));

    let create_block = minimal_block(fee_sink, 1, vec![create]);
    apply_block(&mut state, &create_block).expect("app creation must apply cleanly");

    // Call the app with a box ref whose index (1) exceeds `foreign_apps`
    // (empty) — a box ref `WellFormed` rejects (go v5.1 dropped the
    // `CheckTxnGroup` box-index screen). This block is applied
    // directly via `apply_block`, bypassing `validate_block`, matching how sync/replay/catchpoint-restore invoke
    // it on an already-trusted chain.
    let mut call = appl_optin_txn(creator, 1_000, app_id);
    call.txn.on_completion = 0; // NoOp, not opt-in — no local state needed
    call.txn.boxes = Some(vec![algo_types::BoxRef {
        index: 1,
        name: None,
    }]);

    let call_block = minimal_block(fee_sink, 2, vec![call]);
    apply_block(&mut state, &call_block)
        .expect("sync/replay must silently skip an out-of-range box index, matching go-algorand's own trust model, not error");
}

// ---------------------------------------------------------------------------
// 12. App update increments AppParams::version (issue #602)
//
// go-algorand starts `AppParams.Version` at 0 on create and increments it
// on every `UpdateApplication` completion, gated on the `EnableAppVersioning`
// consensus param (`ledger/apply/application.go`'s `createApplication`/
// `updateApplication`). `EnableAppVersioning` has been true since V41, which
// is `ApplyContext::new_replay`'s default consensus version here.
// ---------------------------------------------------------------------------

#[test]
fn test_appl_update_increments_version() {
    let creator = Address([1u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(&[(creator, 50_000_000), (fee_sink, 0)], fee_sink);
    let ctx = ApplyContext::new_replay(0, fee_sink, 1);

    let app_id = 300u64;

    // Create the app — version starts at 0.
    let stx = appl_create_txn(creator, 1_000, app_id, 0);
    apply_transaction(&mut state, &stx, &ctx, 0).unwrap();
    assert_eq!(state.get_app_params(app_id).unwrap().version, 0);

    // First update — version increments to 1.
    let update1 = appl_update_txn(creator, 1_000, app_id);
    apply_transaction(&mut state, &update1, &ctx, 0).unwrap();
    assert_eq!(state.get_app_params(app_id).unwrap().version, 1);

    // Second update — version increments to 2.
    let update2 = appl_update_txn(creator, 1_000, app_id);
    apply_transaction(&mut state, &update2, &ctx, 0).unwrap();
    assert_eq!(state.get_app_params(app_id).unwrap().version, 2);
}

// ---------------------------------------------------------------------------
// 12. EvalDelta global state
// ---------------------------------------------------------------------------

#[test]
fn test_eval_delta_global_state() {
    let creator = Address([1u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(&[(creator, 50_000_000), (fee_sink, 0)], fee_sink);
    let ctx = ApplyContext::new_replay(0, fee_sink, 1);

    let app_id = 300u64;

    // Create app.
    let create = appl_create_txn(creator, 1_000, app_id, 0);
    apply_transaction(&mut state, &create, &ctx, 0).unwrap();

    // App call (NoOp) with global delta setting a uint key.
    let mut call = SignedTransaction::default();
    call.txn.txn_type = "appl".into();
    call.txn.sender = creator;
    call.txn.fee = 1_000;
    call.txn.application_id = app_id;
    call.txn.on_completion = 0; // NoOp

    // Build eval_delta as rmpv::Value.
    call.eval_delta = Some(rmpv::Value::Map(vec![(
        rmpv::Value::String("gd".into()),
        rmpv::Value::Map(vec![(
            rmpv::Value::String("counter".into()),
            rmpv::Value::Map(vec![
                (
                    rmpv::Value::String("at".into()),
                    rmpv::Value::Integer(2.into()),
                ),
                (
                    rmpv::Value::String("ui".into()),
                    rmpv::Value::Integer(42.into()),
                ),
            ]),
        )]),
    )]));

    apply_transaction(&mut state, &call, &ctx, 0).unwrap();

    // Verify global state was updated.
    let app = state.get_app_params(app_id).unwrap();
    let val = app.global_state.get(b"counter".as_slice()).unwrap();
    assert_eq!(*val, TealValue::Uint(42));
}

// ---------------------------------------------------------------------------
// 13. EvalDelta inner transactions
// ---------------------------------------------------------------------------

#[test]
fn test_eval_delta_inner_txns() {
    let creator = Address([1u8; 32]);
    let receiver = Address([2u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(
        &[(creator, 50_000_000), (receiver, 0), (fee_sink, 0)],
        fee_sink,
    );
    let ctx = ApplyContext::new_replay(0, fee_sink, 1);

    let app_id = 400u64;

    // Create app.
    let create = appl_create_txn(creator, 1_000, app_id, 0);
    apply_transaction(&mut state, &create, &ctx, 0).unwrap();

    // Build an inner payment txn as rmpv::Value (msgpack-encoded SignedTransaction).
    let mut inner_pay = SignedTransaction::default();
    inner_pay.txn.txn_type = "pay".into();
    inner_pay.txn.sender = creator;
    inner_pay.txn.receiver = receiver;
    inner_pay.txn.amount = 100_000;
    inner_pay.txn.fee = 1_000;

    let inner_bytes = rmp_serde::to_vec_named(&inner_pay).unwrap();
    let inner_val: rmpv::Value = rmpv::decode::read_value(&mut &inner_bytes[..]).unwrap();

    // App call with inner txn in eval_delta.
    let mut call = SignedTransaction::default();
    call.txn.txn_type = "appl".into();
    call.txn.sender = creator;
    call.txn.fee = 1_000;
    call.txn.application_id = app_id;
    call.txn.on_completion = 0;
    call.eval_delta = Some(rmpv::Value::Map(vec![(
        rmpv::Value::String("itx".into()),
        rmpv::Value::Array(vec![inner_val]),
    )]));

    let creator_before = state.get_account(&creator).unwrap().micro_algos;
    apply_transaction(&mut state, &call, &ctx, 0).unwrap();

    // Receiver should have gotten the inner payment.
    assert_eq!(state.get_account(&receiver).unwrap().micro_algos, 100_000);

    // Creator should have been debited: outer fee + inner (amount + fee).
    let creator_after = state.get_account(&creator).unwrap().micro_algos;
    assert_eq!(creator_before - creator_after, 1_000 + 100_000 + 1_000);
}

// ---------------------------------------------------------------------------
// 13b. App global/local state survives round gaps
// (go's `TestLedgerAppCrossRoundWrites`, `ledger/ledger_test.go`)
//
// go's version creates an app with a global-state write in one block, adds
// TWO empty blocks in between (advancing the round with no app txns at
// all), then has a second account opt in with both a global-state update
// and a local-state write in the same call, and checks the final global
// value reflects both writes. The prior `test_eval_delta_global_state`
// only ever applied deltas within a single shared `ApplyContext`/round —
// it never proved a value written in one *block* is still correctly read
// and built upon after the ledger has advanced through intervening rounds
// that never touch the app at all. This test closes that specific gap by
// driving `apply_block` across four real rounds with two empty blocks in
// the middle. (go's separate `LookupApplication(rnd, ...)` calls at an
// *older*, already-passed round have no equivalent here: algod-rust's
// `LedgerState` holds only the current-round-committed state, not a
// lookback window of recent-round snapshots — see the row comment in
// `docs/phase17/parity_ledger_core.md`.)
// ---------------------------------------------------------------------------

#[test]
fn test_app_global_and_local_state_persist_across_round_gaps() {
    let creator = Address([1u8; 32]);
    let user = Address([2u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(
        &[(creator, 50_000_000), (user, 50_000_000), (fee_sink, 0)],
        fee_sink,
    );

    let app_id = 500u64;

    // Round 1: creator creates the app, writing global "counter" = 1.
    let mut create = appl_create_txn(creator, 1_000, app_id, 0);
    create.eval_delta = Some(rmpv::Value::Map(vec![(
        rmpv::Value::String("gd".into()),
        rmpv::Value::Map(vec![(
            rmpv::Value::String("counter".into()),
            rmpv::Value::Map(vec![
                (
                    rmpv::Value::String("at".into()),
                    rmpv::Value::Integer(2.into()),
                ),
                (
                    rmpv::Value::String("ui".into()),
                    rmpv::Value::Integer(1.into()),
                ),
            ]),
        )]),
    )]));
    let block1 = minimal_block(fee_sink, 1, vec![create]);
    apply_block(&mut state, &block1).expect("app create must apply");
    assert_eq!(
        *state
            .get_app_params(app_id)
            .unwrap()
            .global_state
            .get(b"counter".as_slice())
            .unwrap(),
        TealValue::Uint(1)
    );

    // Rounds 2 and 3: empty blocks — no app txns at all. The written global
    // state must survive untouched across these round boundaries.
    let block2 = minimal_block(fee_sink, 2, vec![]);
    apply_block(&mut state, &block2).expect("empty round 2 must apply");
    let block3 = minimal_block(fee_sink, 3, vec![]);
    apply_block(&mut state, &block3).expect("empty round 3 must apply");
    assert_eq!(
        *state
            .get_app_params(app_id)
            .unwrap()
            .global_state
            .get(b"counter".as_slice())
            .unwrap(),
        TealValue::Uint(1),
        "global state must be unchanged after two rounds with no app txns"
    );

    // Round 4: a different account (`user`) opts in, writing both a new
    // global value and its own local-state entry in the same call.
    let mut optin = appl_optin_txn(user, 1_000, app_id);
    optin.eval_delta = Some(rmpv::Value::Map(vec![
        (
            rmpv::Value::String("gd".into()),
            rmpv::Value::Map(vec![(
                rmpv::Value::String("counter".into()),
                rmpv::Value::Map(vec![
                    (
                        rmpv::Value::String("at".into()),
                        rmpv::Value::Integer(2.into()),
                    ),
                    (
                        rmpv::Value::String("ui".into()),
                        rmpv::Value::Integer(2.into()),
                    ),
                ]),
            )]),
        ),
        (
            rmpv::Value::String("ld".into()),
            rmpv::Value::Map(vec![(
                rmpv::Value::Integer(0.into()),
                rmpv::Value::Map(vec![(
                    rmpv::Value::String("counter".into()),
                    rmpv::Value::Map(vec![
                        (
                            rmpv::Value::String("at".into()),
                            rmpv::Value::Integer(2.into()),
                        ),
                        (
                            rmpv::Value::String("ui".into()),
                            rmpv::Value::Integer(1.into()),
                        ),
                    ]),
                )]),
            )]),
        ),
    ]));
    let block4 = minimal_block(fee_sink, 4, vec![optin]);
    apply_block(&mut state, &block4).expect("opt-in with global+local delta must apply");

    // Global state now reflects the round-4 write, having correctly carried
    // forward the round-1 value across the two intervening empty rounds.
    assert_eq!(
        *state
            .get_app_params(app_id)
            .unwrap()
            .global_state
            .get(b"counter".as_slice())
            .unwrap(),
        TealValue::Uint(2)
    );
    // The opted-in user's own local state was written in the same call.
    let local = state.get_app_local_state(&user, app_id).unwrap();
    assert_eq!(
        *local.key_value.get(b"counter".as_slice()).unwrap(),
        TealValue::Uint(1)
    );
    // The creator never opted in and has no local state for this app.
    assert!(state.get_app_local_state(&creator, app_id).is_none());
}

// ---------------------------------------------------------------------------
// 13c. Two app calls from different senders in the same block apply their
// global-state deltas sequentially in payset order (go's
// `TestLedgerAppMultiTxnWrites`, `ledger/ledger_test.go`). go's version runs
// this both grouped and ungrouped to show grouping is irrelevant to delta
// application order; algod-rust's `apply_block` has no group-aware special
// case in the eval-delta-application path (grouping only affects upstream
// AVM evaluation/validation, not this replay-mode apply step), so a single
// ungrouped run exercises the same in-scope property: each transaction's
// pre-computed `eval_delta` is applied strictly in payset order, so the
// second transaction's delta (computed by go's AVM run against the
// first transaction's already-applied value) matches what algod-rust
// actually produces once applied in sequence.
// ---------------------------------------------------------------------------

#[test]
fn test_app_global_state_two_senders_same_block_sequential_deltas() {
    let creator = Address([1u8; 32]);
    let user = Address([2u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(
        &[(creator, 50_000_000), (user, 50_000_000), (fee_sink, 0)],
        fee_sink,
    );

    let app_id = 600u64;
    let base: u64 = 10;

    fn global_delta_txn(sender: Address, fee: u64, app_id: u64, value: u64) -> SignedTransaction {
        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "appl".into();
        stx.txn.sender = sender;
        stx.txn.fee = fee;
        stx.txn.application_id = app_id;
        stx.txn.on_completion = 0; // NoOp
        stx.eval_delta = Some(rmpv::Value::Map(vec![(
            rmpv::Value::String("gd".into()),
            rmpv::Value::Map(vec![(
                rmpv::Value::String("key".into()),
                rmpv::Value::Map(vec![
                    (
                        rmpv::Value::String("at".into()),
                        rmpv::Value::Integer(2.into()),
                    ),
                    (
                        rmpv::Value::String("ui".into()),
                        rmpv::Value::Integer(value.into()),
                    ),
                ]),
            )]),
        )]));
        stx
    }

    // Create the app with the initial value (mirrors go's ApplicationArgs
    // create call, but with the eval_delta injected directly since this
    // integration layer sits below AVM evaluation).
    let mut create = appl_create_txn(creator, 1_000, app_id, 0);
    create.eval_delta = Some(rmpv::Value::Map(vec![(
        rmpv::Value::String("gd".into()),
        rmpv::Value::Map(vec![(
            rmpv::Value::String("key".into()),
            rmpv::Value::Map(vec![
                (
                    rmpv::Value::String("at".into()),
                    rmpv::Value::Integer(2.into()),
                ),
                (
                    rmpv::Value::String("ui".into()),
                    rmpv::Value::Integer(base.into()),
                ),
            ]),
        )]),
    )]));
    let create_block = minimal_block(fee_sink, 1, vec![create]);
    apply_block(&mut state, &create_block).expect("app create must apply");

    // Two app calls from different senders in the SAME block. Each
    // transaction's eval_delta encodes the value go's AVM would have
    // produced by reading the *previous* transaction's already-applied
    // global state (base=10, +11 from creator, then +17 from user).
    let val1 = 11u64;
    let val2 = 17u64;
    let call1 = global_delta_txn(creator, 1_000, app_id, base + val1);
    let call2 = global_delta_txn(user, 1_000, app_id, base + val1 + val2);

    let call_block = minimal_block(fee_sink, 2, vec![call1, call2]);
    apply_block(&mut state, &call_block).expect("both same-block app calls must apply");

    assert_eq!(
        *state
            .get_app_params(app_id)
            .unwrap()
            .global_state
            .get(b"key".as_slice())
            .unwrap(),
        TealValue::Uint(base + val1 + val2),
        "both same-block deltas from different senders must apply in payset order"
    );
}

// ---------------------------------------------------------------------------
// 14. Keyreg in block — integration
// ---------------------------------------------------------------------------

fn keyreg_online_txn(sender: Address, fee: u64) -> SignedTransaction {
    let mut stx = SignedTransaction::default();
    stx.txn.txn_type = "keyreg".into();
    stx.txn.sender = sender;
    stx.txn.fee = fee;
    stx.txn.vote_pk = Some([0xAA; 32]);
    stx.txn.selection_pk = Some([0xBB; 32]);
    stx.txn.state_proof_pk = Some([0xCC; 64]);
    // vote_first <= round+1 and vote_last > round to pass keyreg coherency checks.
    stx.txn.vote_first = 1;
    stx.txn.vote_last = 300;
    stx.txn.vote_key_dilution = 10;
    stx
}

#[test]
fn test_keyreg_in_block() {
    let sender = Address([1u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(&[(sender, 10_000_000), (fee_sink, 0)], fee_sink);

    let stx = keyreg_online_txn(sender, 1_000);
    let block = minimal_block(fee_sink, 1, vec![stx]);
    apply_block(&mut state, &block).unwrap();

    let acct = state.get_account(&sender).unwrap();
    assert_eq!(acct.status, AccountStatus::Online);
    assert_eq!(acct.vote_id, Some([0xAA; 32]));
    assert_eq!(acct.selection_id, Some([0xBB; 32]));
    assert_eq!(acct.state_proof_id, Some([0xCC; 64]));
    assert_eq!(acct.vote_first_valid, 1);
    assert_eq!(acct.vote_last_valid, 300);
    assert_eq!(acct.vote_key_dilution, 10);
    assert_eq!(acct.micro_algos, 9_999_000);
    assert_eq!(state.current_round, Round(1));
}

// ---------------------------------------------------------------------------
// 15. Lease across blocks — duplicate rejected
// ---------------------------------------------------------------------------

#[test]
fn test_lease_across_blocks() {
    let sender = Address([1u8; 32]);
    let receiver = Address([2u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(
        &[(sender, 10_000_000), (receiver, 100_000), (fee_sink, 0)],
        fee_sink,
    );

    let lease_val: [u8; 32] = [0xDD; 32];

    // Block 1 at round 1: txn with lease, last_valid = round + 5 = 6.
    let mut stx1 = pay_txn(sender, receiver, 1_000, 1_000);
    stx1.txn.lease = lease_val;
    stx1.txn.last_valid = Round(6);
    let block1 = minimal_block(fee_sink, 1, vec![stx1]);
    apply_block(&mut state, &block1).unwrap();

    // Block 2 at round 2: same sender, same lease — validation (go
    // `Ledger.Validate`, `checkDup`) rejects it.
    let mut stx2 = pay_txn(sender, receiver, 1_000, 1_000);
    stx2.txn.lease = lease_val;
    stx2.txn.last_valid = Round(7);
    let block2 = minimal_block(fee_sink, 2, vec![stx2]);
    let result = algo_ledger::apply_block_validating(&mut state, &block2);
    assert!(result.is_err());
    let err_msg = result.unwrap_err().to_string();
    assert!(
        err_msg.contains("overlapping lease"),
        "expected the lease conflict, got: {}",
        err_msg,
    );

    // Mirrors go-algorand's `TestLeaseTransactionsSameSender`: block2's
    // rejection must not partially apply -- receiver's balance reflects
    // only the first (successful) payment.
    assert_eq!(
        state.get_account(&receiver).unwrap().micro_algos,
        100_000 + 1_000,
        "rejected duplicate-lease block must not move any funds"
    );

    // Replaying the same block as a certified one (go `Ledger.AddBlock`,
    // no `checkDup`) accepts it (issue #2127).
    apply_block(&mut state, &block2).expect("replay does not check leases");
    assert_eq!(
        state.get_account(&receiver).unwrap().micro_algos,
        100_000 + 2_000
    );
}

/// A replayed certified block that reuses a live lease with an EARLIER
/// `LastValid` must not shorten the lease: go's `txTail.checkDup` scans the
/// leases of every retained round, so the pair stays in force until the
/// latest expiry recorded (issue #2127). Replay never checks leases, so
/// block 2 below is accepted; at round 30 a proposal reusing the lease is
/// still rejected by validation.
#[test]
fn replayed_shorter_lease_does_not_shorten_a_live_lease() {
    let sender = Address([51u8; 32]);
    let receiver = Address([52u8; 32]);
    let fee_sink = Address([53u8; 32]);
    let mut state = make_state(
        &[(sender, 10_000_000), (receiver, 100_000), (fee_sink, 0)],
        fee_sink,
    );
    let lease_val: [u8; 32] = [0x77; 32];
    let leased = |amount: u64, last_valid: u64| {
        let mut stx = pay_txn(sender, receiver, amount, 1_000);
        stx.txn.lease = lease_val;
        stx.txn.first_valid = Round(1);
        stx.txn.last_valid = Round(last_valid);
        stx
    };

    // Round 1: the lease, in force until round 1000.
    apply_block(
        &mut state,
        &minimal_block(fee_sink, 1, vec![leased(1_000, 1000)]),
    )
    .unwrap();
    // Round 2: a certified block reusing it with LastValid 20 (replay
    // accepts it, as go's AddBlock does).
    apply_block(
        &mut state,
        &minimal_block(fee_sink, 2, vec![leased(2_000, 20)]),
    )
    .expect("replay does not check leases");
    for r in 3..30 {
        apply_block(&mut state, &minimal_block(fee_sink, r, vec![])).unwrap();
    }

    // Round 30: past the replayed LastValid, inside the first lease.
    let err = algo_ledger::apply_block_validating(
        &mut state,
        &minimal_block(fee_sink, 30, vec![leased(3_000, 100)]),
    )
    .expect_err("the round-1 lease is still in force");
    assert!(err.to_string().contains("overlapping lease"), "{err}");
}

/// In validate mode the lease conflict is go's `checkDup` error,
/// `ledgercore.LeaseInLedgerError`, with its exact text (issues #2125,
/// #2127).
#[test]
fn test_lease_across_blocks_validating_reports_go_lease_error() {
    let sender = Address([1u8; 32]);
    let receiver = Address([2u8; 32]);
    let fee_sink = Address([3u8; 32]);
    let mut state = make_state(
        &[(sender, 10_000_000), (receiver, 100_000), (fee_sink, 0)],
        fee_sink,
    );
    let lease_val: [u8; 32] = [0xDD; 32];

    let mut stx1 = pay_txn(sender, receiver, 1_000, 1_000);
    stx1.txn.lease = lease_val;
    stx1.txn.first_valid = Round(1);
    stx1.txn.last_valid = Round(6);
    apply_block(&mut state, &minimal_block(fee_sink, 1, vec![stx1])).unwrap();

    let mut stx2 = pay_txn(sender, receiver, 1_000, 1_000);
    stx2.txn.lease = lease_val;
    stx2.txn.first_valid = Round(1);
    stx2.txn.last_valid = Round(7);
    let block2 = minimal_block(fee_sink, 2, vec![stx2]);
    // go hashes the payset transaction with its genesis fields restored.
    let txid = algo_codec::block_txids_with_rule(
        &block2,
        &algo_types::genesis_restore::GenesisRestoreRule::for_block(&block2),
    )[0];
    let err = algo_ledger::apply_block_validating(&mut state, &block2).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!(
            "transaction {txid} using an overlapping lease (sender, lease):({sender}, {})",
            Address(lease_val)
        )
    );
}

// ---------------------------------------------------------------------------
// 15b. Lease across blocks — same sender, different lease — both succeed
// (mirrors go-algorand's TestLeaseTransactionsSameSenderDifferentLease)
// ---------------------------------------------------------------------------

#[test]
fn test_lease_same_sender_different_lease_both_succeed() {
    let sender = Address([31u8; 32]);
    let receiver1 = Address([32u8; 32]);
    let receiver2 = Address([33u8; 32]);
    let fee_sink = Address([34u8; 32]);

    let mut state = make_state(
        &[
            (sender, 10_000_000),
            (receiver1, 100_000),
            (receiver2, 100_000),
            (fee_sink, 0),
        ],
        fee_sink,
    );

    let lease1: [u8; 32] = [0x11; 32];
    let lease2: [u8; 32] = [0x22; 32];

    // Two payments from the same sender in the same block, with different
    // lease values -- both must succeed since leases only conflict when
    // they match exactly for the same sender.
    let mut stx1 = pay_txn(sender, receiver1, 1_000_000, 1_000);
    stx1.txn.lease = lease1;
    stx1.txn.last_valid = Round(10);

    let mut stx2 = pay_txn(sender, receiver2, 2_000_000, 1_000);
    stx2.txn.lease = lease2;
    stx2.txn.last_valid = Round(10);

    let block1 = minimal_block(fee_sink, 1, vec![stx1, stx2]);
    apply_block(&mut state, &block1).expect(
        "different lease values for the same sender must not conflict, even in the same block",
    );

    assert_eq!(
        state.get_account(&receiver1).unwrap().micro_algos,
        100_000 + 1_000_000
    );
    assert_eq!(
        state.get_account(&receiver2).unwrap().micro_algos,
        100_000 + 2_000_000
    );
    assert_eq!(
        state.get_account(&sender).unwrap().micro_algos,
        10_000_000 - 1_000_000 - 2_000_000 - 2_000
    );
}

// ---------------------------------------------------------------------------
// 15c. Overlapping leases: second txn (same sender+lease, longer window)
// stays rejected until the first txn's *own* (shorter) lease window expires
// (mirrors go-algorand's TestOverlappingLeases)
// ---------------------------------------------------------------------------

#[test]
fn test_overlapping_leases_second_blocked_until_first_expires() {
    let sender = Address([41u8; 32]);
    let receiver1 = Address([42u8; 32]);
    let receiver2 = Address([43u8; 32]);
    let fee_sink = Address([44u8; 32]);

    let mut state = make_state(
        &[
            (sender, 10_000_000),
            (receiver1, 100_000),
            (receiver2, 100_000),
            (fee_sink, 0),
        ],
        fee_sink,
    );

    let lease_val: [u8; 32] = [0x55; 32];

    const FIRST_TX_LEASE_LIFE: u64 = 20;

    // tx1 at round 1: lease active through round 1 + FIRST_TX_LEASE_LIFE.
    let mut stx1 = pay_txn(sender, receiver1, 1_000_000, 1_000);
    stx1.txn.lease = lease_val;
    stx1.txn.last_valid = Round(1 + FIRST_TX_LEASE_LIFE);
    let block1 = minimal_block(fee_sink, 1, vec![stx1]);
    apply_block(&mut state, &block1).unwrap();

    // tx2: same sender+lease, but with a much longer requested window
    // (mirrors go's secondTxLeaseLife = 100). Must be rejected while tx1's
    // shorter lease is still active -- go's test checks this immediately
    // after tx1 confirms, at the halfway point, and right up to expiry.
    let build_tx2 = || {
        let mut stx2 = pay_txn(sender, receiver2, 2_000_000, 1_000);
        stx2.txn.lease = lease_val;
        stx2.txn.last_valid = Round(1 + 100);
        stx2
    };

    // Round 2 (right after tx1 confirmed): still rejected. Validation
    // (go `checkDup`; replay never checks leases, issue #2127) fails the
    // lease check during transaction processing, strictly before
    // `set_current_round` runs (see apply.rs), so a rejected attempt never
    // advances `current_round` or leaks any balance change -- proven
    // separately by `test_lease_across_blocks`'s balance assertion above --
    // and the next block can still legitimately target the same round.
    let result = algo_ledger::apply_block_validating(
        &mut state,
        &minimal_block(fee_sink, 2, vec![build_tx2()]),
    );
    assert!(
        result.is_err(),
        "lease still active right after tx1 confirms"
    );
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("overlapping lease"));

    // Advance (with empty blocks) to the halfway point of tx1's lease
    // window: still rejected.
    let halfway_round = 1 + FIRST_TX_LEASE_LIFE / 2;
    for r in 2..halfway_round {
        apply_block(&mut state, &minimal_block(fee_sink, r, vec![])).unwrap();
    }
    let result = algo_ledger::apply_block_validating(
        &mut state,
        &minimal_block(fee_sink, halfway_round, vec![build_tx2()]),
    );
    assert!(result.is_err(), "lease still active at the halfway point");
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("overlapping lease"));
    apply_block(&mut state, &minimal_block(fee_sink, halfway_round, vec![])).unwrap();

    // Advance past tx1's lease expiry (last_valid = 1 + FIRST_TX_LEASE_LIFE):
    // the lease check requires round > last_valid, so tx2 must succeed once
    // applied at last_valid + 1.
    let expiry_round = 1 + FIRST_TX_LEASE_LIFE;
    for r in (halfway_round + 1)..=expiry_round {
        apply_block(&mut state, &minimal_block(fee_sink, r, vec![])).unwrap();
    }
    apply_block(
        &mut state,
        &minimal_block(fee_sink, expiry_round + 1, vec![build_tx2()]),
    )
    .expect("tx2 must succeed once tx1's lease has expired");

    assert_eq!(
        state.get_account(&receiver1).unwrap().micro_algos,
        100_000 + 1_000_000
    );
    assert_eq!(
        state.get_account(&receiver2).unwrap().micro_algos,
        100_000 + 2_000_000
    );
}

// ---------------------------------------------------------------------------
// 16. Lease expired — second txn succeeds
// ---------------------------------------------------------------------------

#[test]
fn test_lease_expired_across_blocks() {
    let sender = Address([1u8; 32]);
    let receiver = Address([2u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(
        &[(sender, 10_000_000), (receiver, 100_000), (fee_sink, 0)],
        fee_sink,
    );

    let lease_val: [u8; 32] = [0xEE; 32];

    // Block 1 at round 1: txn with lease, last_valid = 1 (expires at round 1).
    let mut stx1 = pay_txn(sender, receiver, 1_000, 1_000);
    stx1.txn.lease = lease_val;
    stx1.txn.last_valid = Round(1);
    let block1 = minimal_block(fee_sink, 1, vec![stx1]);
    apply_block(&mut state, &block1).unwrap();

    // Advance through rounds 2-4 with empty blocks to let the lease expire.
    // purge_expired is called at end of apply_block with current_round.
    // The lease has last_valid=1, so it's purged when current_round > 1.
    for r in 2..=4 {
        let empty_block = minimal_block(fee_sink, r, vec![]);
        apply_block(&mut state, &empty_block).unwrap();
    }

    // Block 5 at round 5: same sender, same lease — should succeed (lease expired).
    let mut stx2 = pay_txn(sender, receiver, 1_000, 1_000);
    stx2.txn.lease = lease_val;
    stx2.txn.last_valid = Round(10);
    let block5 = minimal_block(fee_sink, 5, vec![stx2]);
    apply_block(&mut state, &block5).unwrap();

    // Both txns succeeded: 2 * (1_000 + 1_000) = 4_000 deducted total.
    assert_eq!(
        state.get_account(&sender).unwrap().micro_algos,
        10_000_000 - 4_000
    );
    assert_eq!(
        state.get_account(&receiver).unwrap().micro_algos,
        100_000 + 2_000
    );
}

// ---------------------------------------------------------------------------
// 17. Different senders, same lease — both succeed
// ---------------------------------------------------------------------------

#[test]
fn test_lease_different_senders_ok() {
    let sender_a = Address([1u8; 32]);
    let sender_b = Address([2u8; 32]);
    let receiver = Address([5u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(
        &[
            (sender_a, 10_000_000),
            (sender_b, 10_000_000),
            (receiver, 100_000),
            (fee_sink, 0),
        ],
        fee_sink,
    );

    let lease_val: [u8; 32] = [0xFF; 32];

    // Block 1: sender_a uses the lease.
    let mut stx1 = pay_txn(sender_a, receiver, 1_000, 1_000);
    stx1.txn.lease = lease_val;
    stx1.txn.last_valid = Round(10);
    let block1 = minimal_block(fee_sink, 1, vec![stx1]);
    apply_block(&mut state, &block1).unwrap();

    // Block 2: sender_b uses the same lease value — should succeed (different sender).
    let mut stx2 = pay_txn(sender_b, receiver, 2_000, 1_000);
    stx2.txn.lease = lease_val;
    stx2.txn.last_valid = Round(10);
    let block2 = minimal_block(fee_sink, 2, vec![stx2]);
    apply_block(&mut state, &block2).unwrap();

    // Both succeeded.
    assert_eq!(
        state.get_account(&sender_a).unwrap().micro_algos,
        10_000_000 - 2_000
    );
    assert_eq!(
        state.get_account(&sender_b).unwrap().micro_algos,
        10_000_000 - 3_000
    );
    assert_eq!(
        state.get_account(&receiver).unwrap().micro_algos,
        100_000 + 3_000
    );
}

// ---------------------------------------------------------------------------
// 17b. Lease-conflict regression: FirstValid must never gate the check
// (go-algorand commit 2f3880f7, test/e2e-go/features/transactions/lease_test.go)
// ---------------------------------------------------------------------------
//
// The historical bug this pair of go-algorand e2e tests guards against was
// a lease-conflict check keyed off (or otherwise sensitive to) a
// transaction's *FirstValid* field rather than purely the round the
// transaction is being applied in. algod-rust's `check_lease` (apply.rs)
// takes `ctx.round` -- the block round -- and never reads `txn.first_valid`
// at all; these two tests pin that FirstValid is irrelevant to the
// lease-conflict outcome in both directions, mirroring the "Old"/"New"
// pair's opposite expected results.

/// Mirrors `TestLeaseRegressionFaultyFirstValidCheckOld_2f3880f7`: tx1
/// (same sender+lease) is confirmed and *expires* before tx2 is applied.
/// tx2 carries an explicit, non-default FirstValid (deliberately set past
/// tx1's confirmation round, as the historical Go test does) -- this must
/// have no bearing on the outcome, which is governed solely by whether
/// tx1's lease has expired by the applying round. Expected: success.
#[test]
fn test_lease_regression_faulty_first_valid_check_old_2f3880f7() {
    let sender = Address([11u8; 32]);
    let receiver = Address([12u8; 32]);
    let fee_sink = Address([13u8; 32]);

    let mut state = make_state(
        &[(sender, 10_000_000), (receiver, 100_000), (fee_sink, 0)],
        fee_sink,
    );

    let lease_val: [u8; 32] = [0x2F; 32];

    // tx1 at round 1, lease expires at round 1 (last_valid = 1).
    let mut stx1 = pay_txn(sender, receiver, 1_000_000, 1_000);
    stx1.txn.lease = lease_val;
    stx1.txn.last_valid = Round(1);
    let block1 = minimal_block(fee_sink, 1, vec![stx1]);
    apply_block(&mut state, &block1).unwrap();

    // Advance past the lease's expiry.
    for r in 2..=4 {
        apply_block(&mut state, &minimal_block(fee_sink, r, vec![])).unwrap();
    }

    // tx2 at round 5: same sender+lease, but with an explicit FirstValid
    // set to the round right after tx1 confirmed (round 2) -- a value the
    // faulty historical check keyed off of. Must succeed regardless.
    let mut stx2 = pay_txn(sender, receiver, 2_000_000, 1_000);
    stx2.txn.lease = lease_val;
    stx2.txn.first_valid = Round(2);
    stx2.txn.last_valid = Round(10);
    let block5 = minimal_block(fee_sink, 5, vec![stx2]);
    apply_block(&mut state, &block5).expect(
        "lease from an expired transaction must not block a new one, \
         regardless of the new transaction's FirstValid",
    );
}

/// Mirrors `TestLeaseRegressionFaultyFirstValidCheckNew_2f3880f7`: tx1
/// (same sender+lease) is confirmed and its lease is still *active* when
/// tx2 is applied. tx2 carries the same default FirstValid as tx1 (the
/// "New" variant's shape, as opposed to Old's explicit later FirstValid)
/// -- this must still be rejected, proving the still-active branch isn't
/// bypassed by whatever FirstValid happens to be set.
#[test]
fn test_lease_regression_faulty_first_valid_check_new_2f3880f7() {
    let sender = Address([21u8; 32]);
    let receiver = Address([22u8; 32]);
    let fee_sink = Address([23u8; 32]);

    let mut state = make_state(
        &[(sender, 10_000_000), (receiver, 100_000), (fee_sink, 0)],
        fee_sink,
    );

    let lease_val: [u8; 32] = [0x38; 32];

    // tx1 at round 1, with a generous validity window so its lease is
    // still active for many subsequent rounds.
    let mut stx1 = pay_txn(sender, receiver, 1_000_000, 1_000);
    stx1.txn.lease = lease_val;
    stx1.txn.last_valid = Round(1000);
    let block1 = minimal_block(fee_sink, 1, vec![stx1]);
    apply_block(&mut state, &block1).unwrap();

    // tx2 at round 2: same sender+lease, default (zero) FirstValid --
    // must be rejected because tx1's lease is still active.
    let mut stx2 = pay_txn(sender, receiver, 2_000_000, 1_000);
    stx2.txn.lease = lease_val;
    stx2.txn.last_valid = Round(1000);
    let block2 = minimal_block(fee_sink, 2, vec![stx2]);
    let result = algo_ledger::apply_block_validating(&mut state, &block2);
    assert!(
        result.is_err(),
        "a still-active lease must reject the duplicate regardless of FirstValid"
    );
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("overlapping lease"));
}

// ---------------------------------------------------------------------------
// 18. Rewards recalculation round — rate drops to 0
// ---------------------------------------------------------------------------

#[test]
fn test_rewards_recalculation_rate_drops_to_zero() {
    let sender = Address([1u8; 32]);
    let receiver = Address([2u8; 32]);
    let fee_sink = Address([3u8; 32]);
    let rewards_pool = Address([4u8; 32]);

    let mut state = make_state(
        &[
            (sender, 10_000_000),
            (receiver, 5_000_000),
            (fee_sink, 0),
            (rewards_pool, 100_000_000),
        ],
        fee_sink,
    );
    state.rewards_pool = rewards_pool;

    // Set initial rewards state: rate=100, level=10, base=10 for both accounts.
    state.rewards_level = 10;
    state.rewards_rate = 100;
    state.get_or_default_account_mut(&sender).rewards_base = 10;
    state.get_or_default_account_mut(&receiver).rewards_base = 10;

    // Block 1: rewards_level rises to 20 (rate still 100).
    let mut block1 = minimal_block(fee_sink, 1, vec![]);
    block1.rewards_level = 20;
    block1.rewards_rate = 100;
    block1.rewards_pool = rewards_pool;
    apply_block(&mut state, &block1).unwrap();

    // Block 2: recalculation round reached, rate drops to 0, level stays 20.
    let stx = pay_txn(sender, receiver, 1_000, 1_000);
    let mut block2 = minimal_block(fee_sink, 2, vec![stx]);
    block2.rewards_level = 20;
    block2.rewards_rate = 0;
    block2.rewards_recalculation_round = Round(2);
    block2.rewards_pool = rewards_pool;
    apply_block(&mut state, &block2).unwrap();

    // Sender pending rewards: (20 - 10) * (10_000_000 / 1_000_000) = 100
    // Sender after rewards: 10_000_100, then -1_000 (amount) -1_000 (fee) = 9_998_100
    assert_eq!(state.get_account(&sender).unwrap().micro_algos, 9_998_100);
    // Receiver pending rewards: (20 - 10) * (5_000_000 / 1_000_000) = 50
    // Receiver after rewards: 5_000_050, then +1_000 = 5_001_050
    assert_eq!(state.get_account(&receiver).unwrap().micro_algos, 5_001_050,);
    // Both accounts' rewards_base updated to 20.
    assert_eq!(state.get_account(&sender).unwrap().rewards_base, 20);
    assert_eq!(state.get_account(&receiver).unwrap().rewards_base, 20);

    // Now rate is 0, so block 3 with level still 20: no new rewards.
    let stx2 = pay_txn(sender, receiver, 500, 1_000);
    let mut block3 = minimal_block(fee_sink, 3, vec![stx2]);
    block3.rewards_level = 20;
    block3.rewards_rate = 0;
    block3.rewards_pool = rewards_pool;
    apply_block(&mut state, &block3).unwrap();

    // No new rewards: (20 - 20) * ... = 0
    // Sender: 9_998_100 - 500 - 1_000 = 9_996_600
    assert_eq!(state.get_account(&sender).unwrap().micro_algos, 9_996_600);
    // Receiver: 5_001_050 + 500 = 5_001_550
    assert_eq!(state.get_account(&receiver).unwrap().micro_algos, 5_001_550,);
    assert_eq!(state.rewards_rate, 0);
}

// ---------------------------------------------------------------------------
// 19. Zero-balance / min-balance enforcement with opted-in assets
// ---------------------------------------------------------------------------

#[test]
fn test_min_balance_enforcement_with_assets() {
    let sender = Address([1u8; 32]);
    let creator = Address([5u8; 32]);
    let receiver = Address([2u8; 32]);
    let fee_sink = Address([3u8; 32]);

    // Sender starts with 300_000 — just enough for base min (100k) + 1 asset opt-in (100k).
    let mut state = make_state(
        &[
            (sender, 300_000),
            (creator, 50_000_000),
            (receiver, 100_000),
            (fee_sink, 0),
        ],
        fee_sink,
    );
    let ctx = ApplyContext::new_replay(0, fee_sink, 1);

    // Create asset from creator.
    // Set txn_counter so txn_counter + 1 == 42.
    ctx.txn_counter.set(41);
    let params = AssetParams {
        total: 1_000,
        manager: Some(creator),
        ..Default::default()
    };
    let create = acfg_create_txn(creator, 1_000, params);
    apply_transaction(&mut state, &create, &ctx, 0).unwrap();

    // Sender opts in to asset.
    let optin = axfer_optin_txn(sender, 1_000, 42);
    apply_transaction(&mut state, &optin, &ctx, 0).unwrap();

    // Sender balance: 300_000 - 1_000 (fee) = 299_000
    // Min balance: 100_000 (base) + 100_000 (1 asset opt-in) = 200_000
    assert_eq!(state.get_account(&sender).unwrap().micro_algos, 299_000);
    assert_eq!(
        algo_ledger::min_balance(state.get_account(&sender).unwrap()),
        200_000
    );

    // Try to pay 100_000 which would leave sender at 299_000 - 100_000 - 1_000 = 198_000 < 200_000.
    let stx = pay_txn(sender, receiver, 100_000, 1_000);
    let result = apply_transaction(&mut state, &stx, &ctx, 0);
    assert!(result.is_err());
    let err_msg = result.unwrap_err().to_string();
    assert_eq!(
        err_msg,
        format!("account {sender} balance 198000 below min 200000 (1 assets)")
    );

    // A smaller payment that keeps sender above min balance should succeed.
    let stx2 = pay_txn(sender, receiver, 97_000, 1_000);
    apply_transaction(&mut state, &stx2, &ctx, 0).unwrap();
    // 299_000 - 97_000 - 1_000 = 201_000 >= 200_000
    assert_eq!(state.get_account(&sender).unwrap().micro_algos, 201_000);
}

// ---------------------------------------------------------------------------
// 20. Account close + re-create in the same block
// ---------------------------------------------------------------------------

#[test]
fn test_close_and_recreate_same_block() {
    let addr = Address([1u8; 32]);
    let receiver = Address([2u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(
        &[(addr, 1_000_000), (receiver, 500_000), (fee_sink, 0)],
        fee_sink,
    );

    // Txn 1: Close addr, sending remainder to receiver.
    let mut close_txn = pay_txn(addr, receiver, 0, 1_000);
    close_txn.txn.close_remainder_to = receiver;

    // Txn 2: Send 200_000 from receiver back to addr (re-creating the account).
    let fund_txn = pay_txn(receiver, addr, 200_000, 1_000);

    let block = minimal_block(fee_sink, 1, vec![close_txn, fund_txn]);
    apply_block(&mut state, &block).unwrap();

    // addr was closed (remainder = 1_000_000 - 1_000 = 999_000 to receiver),
    // then re-created with 200_000.
    assert_eq!(state.get_account(&addr).unwrap().micro_algos, 200_000);
    // receiver: 500_000 + 999_000 - 200_000 - 1_000 = 1_298_000
    assert_eq!(state.get_account(&receiver).unwrap().micro_algos, 1_298_000,);
    // fee_sink: 1_000 + 1_000 = 2_000
    assert_eq!(state.get_account(&fee_sink).unwrap().micro_algos, 2_000);
}

// ---------------------------------------------------------------------------
// 21. Fee pooling + stateful (fee=0 txn applied via apply_block)
// ---------------------------------------------------------------------------

#[test]
fn test_fee_pooling_stateful_apply_block() {
    let a = Address([1u8; 32]);
    let b = Address([2u8; 32]);
    let receiver = Address([5u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(
        &[(a, 5_000_000), (b, 5_000_000), (receiver, 0), (fee_sink, 0)],
        fee_sink,
    );

    // Txn from A: fee=0, amount=100_000
    let mut txn_a = pay_txn(a, receiver, 100_000, 0);
    // Give them the same group ID to represent an atomic group.
    txn_a.txn.group = [0xAA; 32];

    // Txn from B: fee=2000, amount=50_000
    let mut txn_b = pay_txn(b, receiver, 50_000, 2_000);
    txn_b.txn.group = [0xAA; 32];

    let block = minimal_block(fee_sink, 1, vec![txn_a, txn_b]);
    apply_block(&mut state, &block).unwrap();

    // A: 5_000_000 - 100_000 - 0 (fee) = 4_900_000
    assert_eq!(state.get_account(&a).unwrap().micro_algos, 4_900_000);
    // B: 5_000_000 - 50_000 - 2_000 = 4_948_000
    assert_eq!(state.get_account(&b).unwrap().micro_algos, 4_948_000);
    // receiver: 100_000 + 50_000 = 150_000
    assert_eq!(state.get_account(&receiver).unwrap().micro_algos, 150_000,);
    // fee_sink: 0 + 2_000 = 2_000
    assert_eq!(state.get_account(&fee_sink).unwrap().micro_algos, 2_000);
}

// ---------------------------------------------------------------------------
// 22. Rekey chain: A→B then A→C
// ---------------------------------------------------------------------------

#[test]
fn test_rekey_chain() {
    let a = Address([1u8; 32]);
    let b = Address([2u8; 32]);
    let c = Address([4u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let mut state = make_state(&[(a, 5_000_000), (b, 0), (c, 0), (fee_sink, 0)], fee_sink);
    let ctx = ApplyContext::new_replay(0, fee_sink, 1);

    // Step 1: A rekeys to B.
    let mut stx1 = pay_txn(a, a, 0, 1_000);
    stx1.txn.rekey_to = Some(b);
    apply_transaction(&mut state, &stx1, &ctx, 0).unwrap();

    assert_eq!(state.get_account(&a).unwrap().auth_addr, Some(b));

    // Step 2: A rekeys to C (overwriting B).
    let mut stx2 = pay_txn(a, a, 0, 1_000);
    stx2.txn.rekey_to = Some(c);
    apply_transaction(&mut state, &stx2, &ctx, 0).unwrap();

    assert_eq!(state.get_account(&a).unwrap().auth_addr, Some(c));

    // Step 3: A rekeys back to self (clearing auth_addr).
    let mut stx3 = pay_txn(a, a, 0, 1_000);
    stx3.txn.rekey_to = Some(a);
    apply_transaction(&mut state, &stx3, &ctx, 0).unwrap();

    assert_eq!(state.get_account(&a).unwrap().auth_addr, None);

    // Total fees: 3 * 1_000 = 3_000
    assert_eq!(state.get_account(&a).unwrap().micro_algos, 4_997_000);
}

// ---------------------------------------------------------------------------
// 23. Asset close-out with pending rewards
// ---------------------------------------------------------------------------

#[test]
fn test_asset_close_out_with_rewards() {
    let holder = Address([1u8; 32]);
    let creator = Address([5u8; 32]);
    let close_to = Address([2u8; 32]);
    let fee_sink = Address([3u8; 32]);
    let rewards_pool = Address([4u8; 32]);

    let mut state = make_state(
        &[
            (holder, 10_000_000),
            (creator, 50_000_000),
            (close_to, 50_000_000),
            (fee_sink, 0),
            (rewards_pool, 100_000_000),
        ],
        fee_sink,
    );
    state.rewards_pool = rewards_pool;

    // Set up holder with pending rewards: base=0, current level will be 10.
    state.get_or_default_account_mut(&holder).rewards_base = 0;
    state.get_or_default_account_mut(&holder).status = AccountStatus::Online;

    let ctx_no_rewards = ApplyContext::new_replay(0, fee_sink, 1);

    // Create asset from creator.
    // Set txn_counter so txn_counter + 1 == 42.
    ctx_no_rewards.txn_counter.set(41);
    let params = AssetParams {
        total: 1_000,
        manager: Some(creator),
        ..Default::default()
    };
    let create = acfg_create_txn(creator, 1_000, params);
    apply_transaction(&mut state, &create, &ctx_no_rewards, 0).unwrap();

    // Holder opts in (no rewards context yet).
    let optin = axfer_optin_txn(holder, 1_000, 42);
    apply_transaction(&mut state, &optin, &ctx_no_rewards, 0).unwrap();
    // holder: 10_000_000 - 1_000 = 9_999_000

    // Transfer 500 units to holder.
    let xfer = axfer_transfer_txn(creator, holder, 500, 1_000, 42);
    apply_transaction(&mut state, &xfer, &ctx_no_rewards, 0).unwrap();

    assert_eq!(state.get_asset_holding(&holder, 42).unwrap().amount, 500,);

    // Reset holder rewards_base to 0 so there are pending rewards at level 10.
    state.get_or_default_account_mut(&holder).rewards_base = 0;
    let holder_balance_before = state.get_account(&holder).unwrap().micro_algos;
    // holder_balance_before = 9_999_000

    // Close-to also opts in to the asset so they can receive the close-out.
    let optin2 = axfer_optin_txn(close_to, 1_000, 42);
    apply_transaction(&mut state, &optin2, &ctx_no_rewards, 0).unwrap();

    // Now close out holder's asset holding with rewards_level=10.
    let ctx_rewards = ApplyContext::new_replay(10, fee_sink, 2);

    let close = axfer_close_txn(holder, close_to, close_to, 0, 1_000, 42);
    apply_transaction(&mut state, &close, &ctx_rewards, 0).unwrap();

    // Pending rewards: (10 - 0) * (9_999_000 / 1_000_000) = 10 * 9 = 90
    // Holder Algo balance: 9_999_000 + 90 (rewards) - 1_000 (fee) = 9_998_090
    let holder_acct = state.get_account(&holder).unwrap();
    assert_eq!(holder_acct.micro_algos, holder_balance_before + 90 - 1_000);
    assert_eq!(holder_acct.rewards_base, 10);

    // Asset holding should be removed from holder.
    assert!(state.get_asset_holding(&holder, 42).is_none());

    // close_to should have received the 500 asset units.
    assert_eq!(state.get_asset_holding(&close_to, 42).unwrap().amount, 500,);
}

// ---------------------------------------------------------------------------
// 12. gload must error on a sibling appl txn with nil pastScratch (issue #670)
//
// Mirrors go-algorand's `TestGloadNoProgram` (`data/transactions/logic/
// eval_test.go`) and the `a9e47033d` fix to `opGloadImpl`
// (`data/transactions/logic/eval.go`): a sibling group transaction whose
// `Type` is `appl` but which never actually executed a program -- e.g. a
// ClearState call against an already-deleted app -- must make `gload`/
// `gloads`/`gloadss` error, not silently return a default/garbage value.
// ---------------------------------------------------------------------------

#[test]
fn test_gload_errors_on_sibling_clear_state_txn_that_never_ran_a_program() {
    use algo_avm::group::GroupBudget;
    use std::cell::RefCell;

    const ON_COMPLETION_CLEAR_STATE: u64 = 3;
    const ON_COMPLETION_DELETE: u64 = 5;

    let creator = Address([1u8; 32]);
    let user = Address([2u8; 32]);
    let fee_sink = Address([3u8; 32]);
    let app_id = 900u64;

    let mut state = make_state(
        &[(creator, 50_000_000), (user, 50_000_000), (fee_sink, 0)],
        fee_sink,
    );
    let mut ctx = ApplyContext::new_replay(0, fee_sink, 1);
    ctx.mode = ApplyMode::Execute;

    // 1. Create app `app_id` with a trivial always-approve program.
    let create = appl_create_txn(creator, 1_000, app_id, 0);
    apply_transaction_with_budget(&mut state, &create, &ctx, 0, None, None, None, None).unwrap();

    // 2. User opts in.
    let optin = appl_optin_txn(user, 1_000, app_id);
    apply_transaction_with_budget(&mut state, &optin, &ctx, 0, None, None, None, None).unwrap();

    // 3. Creator deletes the app. Local state for `user` survives deletion
    // (only ClearState removes it), matching go-algorand.
    let mut delete = SignedTransaction::default();
    delete.txn.txn_type = "appl".into();
    delete.txn.sender = creator;
    delete.txn.fee = 1_000;
    delete.txn.application_id = app_id;
    delete.txn.on_completion = ON_COMPLETION_DELETE;
    apply_transaction_with_budget(&mut state, &delete, &ctx, 0, None, None, None, None).unwrap();
    assert!(state.get_app_params(app_id).is_none());
    assert!(state.get_app_local_state(&user, app_id).is_some());

    // 4. Build a 2-txn group:
    //    [0] user's ClearState against the now-deleted app -- `Type` is
    //        `appl`, but since the app has no clear-state program left to
    //        run, `apply_appl` never invokes the AVM for this index.
    //    [1] a second app call whose approval program does `gload 0 0`,
    //        reading txn 0's (never-populated) scratch space.
    let mut clear_state = SignedTransaction::default();
    clear_state.txn.txn_type = "appl".into();
    clear_state.txn.sender = user;
    clear_state.txn.fee = 1_000;
    clear_state.txn.application_id = app_id;
    clear_state.txn.on_completion = ON_COMPLETION_CLEAR_STATE;

    // Create the reader app with a trivial always-approve program first
    // (app creation also runs the approval program, and a single-txn group
    // can never legally `gload` -- every reference is either self or
    // future), then update it in-place to the real `gload 0 0` (0x3a 0x00
    // 0x00) program: reading a nil past-scratch slot must error before any
    // further opcode runs.
    let reader_app_id = 901u64;
    let reader_create = appl_create_txn(creator, 1_000, reader_app_id, 0);
    apply_transaction_with_budget(&mut state, &reader_create, &ctx, 0, None, None, None, None)
        .unwrap();

    let mut reader_update = appl_update_txn(creator, 1_000, reader_app_id);
    reader_update.txn.approval_program = Some(serde_bytes::ByteBuf::from(vec![
        0x06, // version 6
        0x3a, 0x00, 0x00, // gload 0 0
    ]));
    apply_transaction_with_budget(&mut state, &reader_update, &ctx, 0, None, None, None, None)
        .unwrap();

    let mut reader_call = SignedTransaction::default();
    reader_call.txn.txn_type = "appl".into();
    reader_call.txn.sender = creator;
    reader_call.txn.fee = 1_000;
    reader_call.txn.application_id = reader_app_id;
    reader_call.txn.on_completion = 0; // NoOp

    let group_refs: Vec<&SignedTransaction> = vec![&clear_state, &reader_call];
    let ran_program = RefCell::new(vec![false; group_refs.len()]);
    let scratch = RefCell::new(vec![None; group_refs.len()]);
    let group_txid_cache = algo_ledger::GroupTxidCache::default();
    let group_created = algo_ledger::GroupCreatedResources::default();
    let group_effects = algo_ledger::GroupEffects::new(group_refs.len());
    let mut budget = GroupBudget::new(1);

    // Index 0: ClearState against the deleted app succeeds (clearing local
    // state is always allowed), and does NOT mark index 0 as having run a
    // program.
    let gi0 = GroupInfo {
        txns: &group_refs,
        index: 0,
        ran_program: &ran_program,
        scratch: &scratch,
        txid_cache: &group_txid_cache,
        created: &group_created,
        effects: &group_effects,
    };
    apply_transaction_with_budget(
        &mut state,
        &clear_state,
        &ctx,
        0,
        Some(&mut budget),
        None,
        Some(&gi0),
        None,
    )
    .unwrap();
    assert!(state.get_app_local_state(&user, app_id).is_none());
    assert!(!ran_program.borrow()[0]);

    // Index 1: the reader app's `gload 0 0` must error rather than
    // nil-dereference, panic, or return a default zero value.
    let gi1 = GroupInfo {
        txns: &group_refs,
        index: 1,
        ran_program: &ran_program,
        scratch: &scratch,
        txid_cache: &group_txid_cache,
        created: &group_created,
        effects: &group_effects,
    };
    let result = apply_transaction_with_budget(
        &mut state,
        &reader_call,
        &ctx,
        0,
        Some(&mut budget),
        None,
        Some(&gi1),
        None,
    );
    let err = result.unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("gload lookup of txn 0 that did not run a program"),
        "unexpected error message: {msg}"
    );
}

// ---------------------------------------------------------------------------
// 13. gload must return a sibling's REAL scratch value, not a zero
//     placeholder (issue #686)
//
// Mirrors go-algorand's `cx.pastScratch[cx.groupIndex] = &cx.Scratch`
// (`data/transactions/logic/eval.go`): a live pointer into the sibling's
// actual scratch space. A 2-txn group where txn 0's approval program
// writes a nonzero value to a scratch slot via `store`, and txn 1 reads it
// via `gload 0 <slot>`, must see the real written value through the real
// ledger-apply (consensus) path -- not the zero-filled placeholder
// `seed_avm_scratch_from_group` used to substitute (issue #670 only fixed
// the "never ran" case, not this one).
// ---------------------------------------------------------------------------

#[test]
fn test_gload_returns_sibling_real_scratch_value_not_zero_placeholder() {
    use algo_avm::group::GroupBudget;
    use std::cell::RefCell;

    let creator = Address([1u8; 32]);
    let fee_sink = Address([3u8; 32]);
    let writer_app_id = 902u64;
    let reader_app_id = 903u64;

    let mut state = make_state(&[(creator, 50_000_000), (fee_sink, 0)], fee_sink);
    let mut ctx = ApplyContext::new_replay(0, fee_sink, 1);
    ctx.mode = ApplyMode::Execute;

    // 1. Create the writer app: `pushint 42; store 5; pushint 1` -- writes
    // 42 into scratch slot 5, then approves.
    let mut writer_create = SignedTransaction::default();
    writer_create.txn.txn_type = "appl".into();
    writer_create.txn.sender = creator;
    writer_create.txn.fee = 1_000;
    writer_create.txn.application_id = 0;
    writer_create.txn.on_completion = 0; // NoOp
    writer_create.txn.approval_program = Some(serde_bytes::ByteBuf::from(vec![
        0x06, // version 6
        0x81, 0x2a, // pushint 42
        0x35, 0x05, // store 5
        0x81, 0x01, // pushint 1 (approve)
    ]));
    writer_create.txn.clear_state_program =
        Some(serde_bytes::ByteBuf::from(vec![0x06, 0x81, 0x01]));
    writer_create.apply_data_application_id = writer_app_id;
    apply_transaction_with_budget(&mut state, &writer_create, &ctx, 0, None, None, None, None)
        .unwrap();

    // 2. Create the reader app with a trivial always-approve program first
    // (app creation also runs the approval program, and a single-txn group
    // can never legally `gload` -- every reference is either self or
    // future -- so the real `gload 0 5` program can't be the creation
    // program itself), then update it in-place to the real program:
    // `gload 0 5; pushint 42; ==` -- approves iff sibling index 0's
    // scratch slot 5 really equals 42.
    let reader_create = appl_create_txn(creator, 1_000, reader_app_id, 0);
    apply_transaction_with_budget(&mut state, &reader_create, &ctx, 0, None, None, None, None)
        .unwrap();

    let mut reader_update = appl_update_txn(creator, 1_000, reader_app_id);
    reader_update.txn.approval_program = Some(serde_bytes::ByteBuf::from(vec![
        0x06, // version 6
        0x3a, 0x00, 0x05, // gload 0 5
        0x81, 0x2a, // pushint 42
        0x12, // ==
    ]));
    apply_transaction_with_budget(&mut state, &reader_update, &ctx, 0, None, None, None, None)
        .unwrap();

    // 3. Build the 2-txn atomic group: [0] call writer app, [1] call reader app.
    let mut writer_call = SignedTransaction::default();
    writer_call.txn.txn_type = "appl".into();
    writer_call.txn.sender = creator;
    writer_call.txn.fee = 1_000;
    writer_call.txn.application_id = writer_app_id;
    writer_call.txn.on_completion = 0; // NoOp

    let mut reader_call = SignedTransaction::default();
    reader_call.txn.txn_type = "appl".into();
    reader_call.txn.sender = creator;
    reader_call.txn.fee = 1_000;
    reader_call.txn.application_id = reader_app_id;
    reader_call.txn.on_completion = 0; // NoOp

    let group_refs: Vec<&SignedTransaction> = vec![&writer_call, &reader_call];
    let ran_program = RefCell::new(vec![false; group_refs.len()]);
    let scratch = RefCell::new(vec![None; group_refs.len()]);
    let group_txid_cache = algo_ledger::GroupTxidCache::default();
    let group_created = algo_ledger::GroupCreatedResources::default();
    let group_effects = algo_ledger::GroupEffects::new(group_refs.len());
    let mut budget = GroupBudget::new(2);

    // Index 0: writer app call -- stores 42 in scratch slot 5, approves.
    let gi0 = GroupInfo {
        txns: &group_refs,
        index: 0,
        ran_program: &ran_program,
        scratch: &scratch,
        txid_cache: &group_txid_cache,
        created: &group_created,
        effects: &group_effects,
    };
    apply_transaction_with_budget(
        &mut state,
        &writer_call,
        &ctx,
        0,
        Some(&mut budget),
        None,
        Some(&gi0),
        None,
    )
    .unwrap();

    // Index 1: reader app call -- `gload 0 5` must see the REAL value (42)
    // the writer wrote, not a zero placeholder. Before the fix, this
    // returned 0, `0 == 42` was false, and the reader program rejected the
    // transaction (an `Err` here, silently wrong rather than a stub
    // error).
    let gi1 = GroupInfo {
        txns: &group_refs,
        index: 1,
        ran_program: &ran_program,
        scratch: &scratch,
        txid_cache: &group_txid_cache,
        created: &group_created,
        effects: &group_effects,
    };
    apply_transaction_with_budget(
        &mut state,
        &reader_call,
        &ctx,
        0,
        Some(&mut budget),
        None,
        Some(&gi1),
        None,
    )
    .expect("gload must see the sibling's real scratch value (42), not a zero placeholder");
}

// ---------------------------------------------------------------------------
// 14. Box read/write I/O budget must be shared across sibling top-level app
//     calls within one atomic group (issue #727)
//
// go-algorand shares one `EvalParams` instance -- and hence its
// `ioBudget`/`available.dirtyBytes` fields -- by pointer across every
// top-level transaction in a group (`ledger/eval/eval.go:1090`'s single
// `NewAppEvalParams` call). These tests drive the REAL `apply_appl` code
// path (via `apply_transaction_with_budget`, exactly as `apply_block`'s
// Execute-mode group loop does) with two sibling app-create calls, each
// contributing oversized-program write-budget bytes that individually fit
// the group's shared io_budget but combined must not.
// ---------------------------------------------------------------------------

/// Build an app-create transaction whose approval program is `extra_bytes`
/// long above a 3-byte fixed skeleton (`pushbytes <padding>; pop; pushint 1`)
/// -- always approves, regardless of padding content -- and whose
/// clear-state program is a trivial 3-byte always-approve program. With the
/// test's `max_app_total_program_len`/`max_extra_app_program_pages` both
/// zeroed (no free tier), the combined approval+clear length is exactly this
/// call's oversized-program-write-budget contribution.
fn oversized_create_txn(
    sender: Address,
    fee: u64,
    app_id: u64,
    padding_len: u8,
) -> SignedTransaction {
    let mut approval = vec![0x06, 0x80, padding_len]; // version 6; pushbytes <len>
    approval.extend(std::iter::repeat_n(0u8, padding_len as usize));
    approval.push(0x48); // pop
    approval.push(0x81); // pushint
    approval.push(0x01); // ...1 (approve)

    let mut stx = SignedTransaction::default();
    stx.txn.txn_type = "appl".into();
    stx.txn.sender = sender;
    stx.txn.fee = fee;
    stx.txn.application_id = 0;
    stx.txn.on_completion = 0; // NoOp
    stx.txn.approval_program = Some(serde_bytes::ByteBuf::from(approval));
    stx.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(vec![0x06, 0x81, 0x01]));
    stx.txn.boxes = Some(vec![algo_types::BoxRef {
        index: 0,
        name: Some(serde_bytes::ByteBuf::from(b"b".to_vec())),
    }]);
    stx.apply_data_application_id = app_id;
    stx
}

#[test]
fn write_budget_combined_oversized_create_calls_in_one_group_rejected() {
    use algo_avm::group::GroupBudget;
    use std::cell::RefCell;

    let creator = Address([1u8; 32]);
    let fee_sink = Address([3u8; 32]);

    // Each call's approval program is a 6-byte skeleton (`pushbytes <len>`,
    // `pop`, `pushint 1`) plus `padding_len` (50) bytes of padding = 56
    // bytes, plus a 3-byte clear-state program = 59 "extra" bytes total --
    // comfortably under a 60-byte shared io_budget alone, but 118 combined
    // comfortably exceeds it.
    let app_a = oversized_create_txn(creator, 1_000, 501, 50);
    let app_b = oversized_create_txn(creator, 1_000, 502, 50);
    let extra_bytes_per_call = (app_a.txn.approval_program.as_ref().unwrap().len()
        + app_a.txn.clear_state_program.as_ref().unwrap().len())
        as u64;

    let mut state = make_state(&[(creator, 50_000_000), (fee_sink, 0)], fee_sink);
    let mut ctx = ApplyContext::new_replay(0, fee_sink, 1);
    ctx.mode = ApplyMode::Execute;
    // Zero the free program-size tier so every byte of each call's combined
    // approval+clear length counts as "extra" (same technique
    // avm_context.rs's `zero_free_program_tier` uses for the underlying
    // `consider_budget_program_writes` unit tests).
    ctx.consensus.max_app_total_program_len = 0;
    ctx.consensus.max_extra_app_program_pages = 0;
    // Each call has exactly one box ref, so the group's box-ref-derived
    // io_budget is `2 * bytes_per_box_reference`. Choose
    // `bytes_per_box_reference` so the shared io_budget (60) comfortably
    // covers ONE call's extra bytes alone but not both combined.
    assert!(
        extra_bytes_per_call < 60 && extra_bytes_per_call * 2 > 60,
        "test fixture must have one call fit alone (<60) but two combined exceed (>60): got {extra_bytes_per_call}"
    );
    ctx.consensus.bytes_per_box_reference = 30; // 2 refs * 30 = 60 shared io_budget

    let group_refs: Vec<&SignedTransaction> = vec![&app_a, &app_b];
    let ran_program = RefCell::new(vec![false; group_refs.len()]);
    let scratch = RefCell::new(vec![None; group_refs.len()]);
    let group_txid_cache = algo_ledger::GroupTxidCache::default();
    let group_created = algo_ledger::GroupCreatedResources::default();
    let group_effects = algo_ledger::GroupEffects::new(group_refs.len());
    let mut budget = GroupBudget::new(2);
    let mut group_box_budget = BoxBudgetState::default();

    let gi0 = GroupInfo {
        txns: &group_refs,
        index: 0,
        ran_program: &ran_program,
        scratch: &scratch,
        txid_cache: &group_txid_cache,
        created: &group_created,
        effects: &group_effects,
    };
    // App A alone: its own 59 extra bytes fit comfortably under the
    // 60-byte shared io_budget.
    apply_transaction_with_budget(
        &mut state,
        &app_a,
        &ctx,
        0,
        Some(&mut budget),
        Some(&mut group_box_budget),
        Some(&gi0),
        None,
    )
    .expect("app A's own oversized-program bytes must fit the shared io_budget alone");

    let gi1 = GroupInfo {
        txns: &group_refs,
        index: 1,
        ran_program: &ran_program,
        scratch: &scratch,
        txid_cache: &group_txid_cache,
        created: &group_created,
        effects: &group_effects,
    };
    // App B, sharing `group_box_budget` with app A: the COMBINED extra bytes
    // (118) must exceed the shared 60-byte io_budget and reject, even
    // though app B's own extra bytes (59) would fit alone.
    let err = apply_transaction_with_budget(
        &mut state,
        &app_b,
        &ctx,
        0,
        Some(&mut budget),
        Some(&mut group_box_budget),
        Some(&gi1),
        None,
    )
    .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("write budget exceeded"),
        "app B must be rejected once app A's contribution is shared via group_box_budget: {msg}"
    );
}

#[test]
fn write_budget_combined_oversized_create_calls_without_group_sharing_wrongly_accepted() {
    // Oracle test: pins the OLD (buggy) per-top-level-call-reset behavior
    // that issue #727 fixes. Identical fixture to the rejection test above,
    // but each call is applied with `group_box_budget: None` -- exactly how
    // `apply_appl` behaved before this fix built a fresh, unshared
    // `LedgerAvmContext` for every top-level app call. Without sharing, app
    // B's own dirty_bytes check only ever sees its own 59 extra bytes
    // against the 60-byte io_budget and incorrectly succeeds, silently
    // admitting a group whose combined program-write footprint (118 bytes)
    // exceeds what its box refs actually grant (60 bytes) -- a real
    // consensus-acceptance divergence from go-algorand were this the
    // production code path.
    use algo_avm::group::GroupBudget;
    use std::cell::RefCell;

    let creator = Address([1u8; 32]);
    let fee_sink = Address([3u8; 32]);

    let app_a = oversized_create_txn(creator, 1_000, 501, 50);
    let app_b = oversized_create_txn(creator, 1_000, 502, 50);

    let mut state = make_state(&[(creator, 50_000_000), (fee_sink, 0)], fee_sink);
    let mut ctx = ApplyContext::new_replay(0, fee_sink, 1);
    ctx.mode = ApplyMode::Execute;
    ctx.consensus.max_app_total_program_len = 0;
    ctx.consensus.max_extra_app_program_pages = 0;
    ctx.consensus.bytes_per_box_reference = 30;

    let group_refs: Vec<&SignedTransaction> = vec![&app_a, &app_b];
    let ran_program = RefCell::new(vec![false; group_refs.len()]);
    let scratch = RefCell::new(vec![None; group_refs.len()]);
    let group_txid_cache = algo_ledger::GroupTxidCache::default();
    let group_created = algo_ledger::GroupCreatedResources::default();
    let group_effects = algo_ledger::GroupEffects::new(group_refs.len());
    let mut budget = GroupBudget::new(2);

    let gi0 = GroupInfo {
        txns: &group_refs,
        index: 0,
        ran_program: &ran_program,
        scratch: &scratch,
        txid_cache: &group_txid_cache,
        created: &group_created,
        effects: &group_effects,
    };
    apply_transaction_with_budget(
        &mut state,
        &app_a,
        &ctx,
        0,
        Some(&mut budget),
        None, // no group-scoped box budget -- the pre-#727 behavior
        Some(&gi0),
        None,
    )
    .unwrap();

    let gi1 = GroupInfo {
        txns: &group_refs,
        index: 1,
        ran_program: &ran_program,
        scratch: &scratch,
        txid_cache: &group_txid_cache,
        created: &group_created,
        effects: &group_effects,
    };
    apply_transaction_with_budget(
        &mut state,
        &app_b,
        &ctx,
        0,
        Some(&mut budget),
        None,
        Some(&gi1),
        None,
    )
    .expect(
        "without group-wide box-budget sharing, app B's isolated dirty_bytes check \
         wrongly accepts a group whose combined program-write footprint exceeds its io_budget",
    );
}
