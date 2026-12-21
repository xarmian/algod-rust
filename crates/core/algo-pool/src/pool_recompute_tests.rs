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

//! What `recompute_block_evaluator` evaluates, verifies and defers (issue
//! #2808): ports of the tests go-algorand v5.1.2 added to
//! `data/pools/transactionPool_test.go`, and tests of the deferral rules that
//! have none upstream.

use super::*;
use algo_types::{BlockHeader, ConsensusParams};

/// The ledger and what its evaluators do, shared with the test.
#[derive(Default)]
struct World {
    latest: AtomicU64,
    header: Mutex<VerificationHeader>,
    /// Groups evaluated, by the note of their first transaction, and whether
    /// each was verified.
    evaluated: Mutex<Vec<(u8, bool)>>,
    /// `(n, round)`: the ledger reaches `round` right before the evaluator runs
    /// its n-th group, without the pool being notified.
    overtake: Mutex<Option<(usize, u64)>>,
    /// Groups the evaluator refuses, with the reason.
    refused: Mutex<HashMap<u8, String>>,
    /// Groups that take long to evaluate.
    slow: Mutex<HashMap<u8, Duration>>,
    /// Bytes a group takes in a block (default 100).
    size: AtomicU64,
}

impl World {
    fn at(round: u64) -> Arc<Self> {
        let world = World::default();
        world.latest.store(round, Ordering::SeqCst);
        world.header.lock().current_protocol = algo_types::consensus::CONSENSUS_V42.to_string();
        Arc::new(world)
    }

    fn take_evaluated(&self) -> Vec<(u8, bool)> {
        std::mem::take(&mut *self.evaluated.lock())
    }

    fn evaluated_notes(&self) -> Vec<u8> {
        self.take_evaluated().into_iter().map(|(n, _)| n).collect()
    }
}

struct WorldLedger(Arc<World>);

impl PoolLedger for WorldLedger {
    fn latest(&self) -> Round {
        Round(self.0.latest.load(Ordering::SeqCst))
    }
    fn block_hdr(&self, _round: Round) -> Result<BlockHeader, AlgoError> {
        Ok(BlockHeader::default())
    }
    fn consensus_params(&self, _round: Round) -> Result<ConsensusParams, AlgoError> {
        Ok(ConsensusParams::default())
    }
    fn start_evaluator(
        &self,
        _hdr: BlockHeader,
        _hint: usize,
        _max: usize,
    ) -> Result<Box<dyn BlockEvaluator>, AlgoError> {
        Ok(Box::new(WorldEvaluator {
            round: self.latest().next(),
            world: self.0.clone(),
            payset: Vec::new(),
            bytes: 0,
        }))
    }
}

struct WorldEvaluator {
    round: Round,
    world: Arc<World>,
    payset: Vec<SignedTransaction>,
    bytes: usize,
}

impl WorldEvaluator {
    fn evaluate(&mut self, g: &[SignedTransaction], verify: bool) -> Result<(), AlgoError> {
        let id = note(g);
        let nth = {
            let mut evaluated = self.world.evaluated.lock();
            evaluated.push((id, verify));
            evaluated.len()
        };
        if let Some((_, round)) = self.world.overtake.lock().take_if(|(n, _)| *n == nth) {
            self.world.latest.store(round, Ordering::SeqCst);
        }
        if let Some(d) = self.world.slow.lock().get(&id) {
            std::thread::sleep(*d);
        }
        if let Some(message) = self.world.refused.lock().get(&id) {
            return Err(AlgoError::Rejected {
                message: message.clone(),
                class: match message.starts_with("txn dead") {
                    true => algo_error::RejectClass::Alive,
                    false => algo_error::RejectClass::Other,
                },
                source: None,
            });
        }
        self.bytes += match self.world.size.load(Ordering::SeqCst) {
            0 => 100,
            size => size as usize,
        };
        self.payset.extend_from_slice(g);
        Ok(())
    }
}

impl BlockEvaluator for WorldEvaluator {
    fn round(&self) -> Round {
        self.round
    }
    fn pay_set_size(&self) -> usize {
        self.payset.len()
    }
    fn test_transaction_group(&self, _g: &[SignedTransaction]) -> Result<(), AlgoError> {
        Ok(())
    }
    fn transaction_group(&mut self, g: &[SignedTransaction]) -> Result<(), AlgoError> {
        self.evaluate(g, true)
    }
    fn transaction_group_verified(&mut self, g: &[SignedTransaction]) -> Result<(), AlgoError> {
        self.evaluate(g, false)
    }
    fn verification_header(&self) -> VerificationHeader {
        self.world.header.lock().clone()
    }
    fn generate_block(&mut self, _voting_accounts: &[Address]) -> Result<Block, AlgoError> {
        Ok(Block {
            round: self.round,
            payset: self.payset.clone(),
            ..Block::default()
        })
    }
    fn reset_txn_bytes(&mut self) -> usize {
        std::mem::take(&mut self.bytes)
    }
    fn restore_txn_bytes(&mut self, n: usize) {
        self.bytes = n;
    }
    fn checks_duplicates(&self) -> bool {
        true
    }
}

fn pool_with(world: &Arc<World>, config: PoolConfig) -> TransactionPool {
    let pool = TransactionPool::new(config, Arc::new(WorldLedger(world.clone())));
    recompute(&pool);
    pool
}

fn pool_on(world: &Arc<World>) -> TransactionPool {
    pool_with(world, PoolConfig::default())
}

fn recompute(pool: &TransactionPool) {
    pool.recompute_block_evaluator(&mut pool.mu.lock(), &HashSet::new(), false);
}

/// A transaction with its own note, sent from the account `sender`.
fn txn(txn_type: TxnType, id: u8, sender: u8) -> SignedTransaction {
    let mut stx = SignedTransaction::default();
    stx.txn.txn_type = txn_type;
    stx.txn.sender = Address([sender; 32]);
    stx.txn.fee = 1000;
    stx.txn.last_valid = Round(1000);
    stx.txn.note = serde_bytes::ByteBuf::from(vec![id]);
    stx
}

/// A payment from an account of its own.
fn pay(id: u8) -> SignedTransaction {
    txn(TxnType::Pay, id, id)
}

fn note(g: &[SignedTransaction]) -> u8 {
    g[0].txn.note[0]
}

fn pending_notes(pool: &TransactionPool) -> Vec<u8> {
    pool.pending_tx_groups().iter().map(|g| note(g)).collect()
}

fn block_at(round: u64) -> Block {
    Block {
        round: Round(round),
        ..Block::default()
    }
}

/// The class of a duplicate of a pending group: go's
/// `TransactionInLedgerError{InBlockEvaluator: true}`.
fn assert_pending_duplicate(result: Result<(), PoolError>) {
    let err = result.expect_err("a duplicate");
    assert_eq!(classify_pool_error(&err), PoolErrorTag::TxIdEval, "{err}");
    assert!(
        err.to_string().contains("transaction already in ledger: "),
        "{err}"
    );
}

/// go `TestRecomputeReplayNeedsVerify`: a replay verifies the pending groups
/// again only when the protocol or a special address of the pending header
/// changed, and they survive it either way.
#[test]
fn a_replay_verifies_again_only_after_a_header_change() {
    let world = World::at(1);
    let pool = pool_on(&world);
    pool.remember_one(pay(1)).unwrap();
    assert_eq!(world.take_evaluated(), [(1, true)], "a new group");

    // Each case edits the previous pending header before the replay, as if the
    // last block had been assembled under a different one.
    type Edit = fn(&mut VerificationHeader);
    let cases: [(&str, Edit, bool); 4] = [
        ("unchanged", |_| (), false),
        (
            "protocol",
            |h| h.current_protocol = "test-other-protocol".into(),
            true,
        ),
        ("fee sink", |h| h.fee_sink = Address([1; 32]), true),
        ("rewards pool", |h| h.rewards_pool = Address([2; 32]), true),
    ];
    for (name, edit, needs_verify) in cases {
        edit(&mut pool.mu.lock().pending_header);
        recompute(&pool);
        assert_eq!(pool.mu.lock().replay_needs_verify, needs_verify, "{name}");
        assert_eq!(world.take_evaluated(), [(1, needs_verify)], "{name}");
        assert_eq!(pool.pending_tx_groups(), [[pay(1)]], "{name}");
    }
}

/// go `TestRecomputeDeferredVerifiedAfterHeaderChange`: a group deferred by a
/// replay that had to verify again is verified by the replay that evaluates it,
/// even if the header does not change again before that.
#[test]
fn a_group_deferred_unverified_is_verified_by_the_next_replay() {
    let world = World::at(1);
    let pool = pool_on(&world);
    pool.remember_one(pay(1)).unwrap();
    pool.remember_one(pay(2)).unwrap();
    world.take_evaluated();

    // The header changed, but a spent time budget defers both groups.
    let budget = {
        let mut inner = pool.mu.lock();
        inner.pending_header.current_protocol = "test-other-protocol".into();
        std::mem::replace(&mut inner.reeval_time_budget, -1)
    };
    recompute(&pool);
    assert!(pool.mu.lock().replay_needs_verify);
    assert!(world.take_evaluated().is_empty());
    assert_eq!(pending_notes(&pool), [1, 2]);

    // The next replay has the same header, and verifies both.
    pool.mu.lock().reeval_time_budget = budget;
    recompute(&pool);
    assert_eq!(world.take_evaluated(), [(1, true), (2, true)]);
    assert_eq!(pending_notes(&pool), [1, 2]);

    // Once they have been verified under it, a replay skips it.
    recompute(&pool);
    assert_eq!(world.take_evaluated(), [(1, false), (2, false)]);
}

/// go `TestRecomputeBlockEvaluatorOvertaken`: a recompute stops evaluating once
/// the ledger has a block for its round, keeps the groups it did not reach
/// pending and in order, and the recompute for that block evaluates them.
#[test]
fn a_recompute_stops_when_the_ledger_overtakes_it() {
    let world = World::at(0);
    let pool = pool_on(&world);
    for id in 0..10 {
        pool.remember_one(pay(id)).unwrap();
    }
    world.take_evaluated();

    // Block 1 starts a recompute for round 2. Block 2 reaches the ledger before
    // the third group is evaluated, so that group is the last one.
    world.latest.store(1, Ordering::SeqCst);
    *world.overtake.lock() = Some((3, 2));
    pool.on_new_block(&block_at(1), &HashSet::new());
    assert_eq!(world.latest.load(Ordering::SeqCst), 2);
    assert_eq!(world.evaluated_notes(), [0, 1, 2]);
    assert_eq!(pending_notes(&pool), (0..10).collect::<Vec<_>>());
    assert_eq!(pool.reeval_counter().deferred(), 7);

    // A group that was not evaluated is not in the evaluator, but submitting it
    // again is still a duplicate.
    for id in [0, 9] {
        assert_pending_duplicate(pool.test(&[pay(id)]));
        assert_pending_duplicate(pool.remember_one(pay(id)));
    }
    assert_eq!(pool.pending_count(), 10);

    // So is a group that becomes pending, unevaluated, while `remember` waits
    // for `on_new_block` without holding `mu`.
    std::thread::scope(|s| {
        let late = s.spawn(|| pool.remember_one(pay(10)));
        std::thread::sleep(pool.config.timeout_on_new_block / 10);
        {
            let _inner = pool.mu.lock();
            let mut pending = pool.pending_mu.write();
            pending.tx_groups.push(vec![pay(10)]);
            pending.txids.insert(compute_txn_id(&pay(10).txn), pay(10));
        }
        assert_pending_duplicate(late.join().unwrap());
    });
    assert_eq!(pool.pending_count(), 11);
    assert!(world.take_evaluated().is_empty());

    // The recompute for block 2 evaluates every group for round 3.
    pool.on_new_block(&block_at(2), &HashSet::new());
    assert_eq!(world.evaluated_notes(), (0..11).collect::<Vec<_>>());
    let block = pool
        .assemble_block(Round(3), Instant::now() + Duration::from_secs(1))
        .unwrap();
    assert_eq!(block.payset.len(), 11);
}

/// go `TestAppCallPoolReserve`: with all but the reserve in use, the pool
/// refuses an application call and still admits a payment.
#[test]
fn app_calls_leave_a_part_of_the_pool_to_other_groups() {
    const POOL_SIZE: u8 = 10;
    const APP_CALL_LIMIT: u8 = POOL_SIZE - POOL_SIZE / APP_CALL_RESERVED_POOL_PART as u8;
    let world = World::at(1);
    let pool = pool_with(
        &world,
        PoolConfig {
            pool_size: POOL_SIZE as usize,
            ..PoolConfig::default()
        },
    );
    for id in 0..APP_CALL_LIMIT {
        pool.remember_one(pay(id)).unwrap();
    }
    let full = |r: Result<(), PoolError>| {
        assert!(matches!(r, Err(PoolError::PendingQueueFull)), "{r:?}");
    };
    let app_call = txn(TxnType::Appl, 99, 99);
    full(pool.test(std::slice::from_ref(&app_call)));
    full(pool.remember_one(app_call.clone()));
    full(pool.remember(vec![pay(98), app_call]));

    // The last slot goes to a payment, and then the pool is full for it too.
    pool.test(&[pay(APP_CALL_LIMIT)]).unwrap();
    pool.remember_one(pay(APP_CALL_LIMIT)).unwrap();
    full(pool.remember_one(pay(APP_CALL_LIMIT + 1)));
}

/// The one state proof allowed over the limit is counted when it is added: one
/// that is only tested, or refused, leaves the place to another.
#[test]
fn only_an_added_state_proof_uses_the_place_over_the_limit() {
    let world = World::at(1);
    let pool = pool_with(
        &world,
        PoolConfig {
            pool_size: 1,
            ..PoolConfig::default()
        },
    );
    pool.remember_one(pay(1)).unwrap();
    let proof = |id| txn(TxnType::Stpf, id, 50);
    world.refused.lock().insert(2, "refused".into());
    pool.test(&[proof(3)]).unwrap();
    pool.remember_one(proof(2)).unwrap_err();
    pool.remember_one(proof(3)).unwrap();
    let err = pool.remember_one(proof(4)).unwrap_err();
    assert!(matches!(err, PoolError::PendingQueueFull), "{err}");
}

/// A spent time budget generates the proposal from what was evaluated and
/// defers the rest, except for the groups that have expired.
#[test]
fn a_spent_budget_defers_the_rest_and_drops_the_expired() {
    let world = World::at(1);
    let pool = pool_on(&world);
    let mut expiring = pay(3);
    expiring.txn.last_valid = Round(2);
    for stx in [pay(1), pay(2), expiring, pay(4)] {
        pool.remember_one(stx).unwrap();
    }
    world.take_evaluated();
    pool.mu.lock().reeval_time_budget = 10_000_000;
    world.slow.lock().insert(1, Duration::from_millis(20));

    world.latest.store(2, Ordering::SeqCst);
    pool.on_new_block(&block_at(2), &HashSet::new());
    assert_eq!(world.evaluated_notes(), [1]);
    assert_eq!(pending_notes(&pool), [1, 2, 4]);
    assert_eq!(pool.reeval_counter().deferred(), 2);
    assert_eq!(pool.reeval_counter().count(PoolErrorTag::TxnDead), 1);
    assert_eq!(pool.mu.lock().deferred_bytes, 200);
    let block = pool
        .assemble_block(Round(3), Instant::now() + Duration::from_secs(1))
        .unwrap();
    assert_eq!(block.payset, [pay(1)]);
}

/// Until the proposal is generated, application calls get two thirds of
/// `ProposalAssemblyTime`. Behind a deferred call, its sender's groups are
/// deferred too, a group that fails is kept, and the other groups are
/// evaluated.
#[test]
fn app_calls_over_their_share_are_deferred() {
    let world = World::at(1);
    let pool = pool_with(
        &world,
        PoolConfig {
            proposal_assembly_time: Duration::from_secs(3),
            ..PoolConfig::default()
        },
    );
    let app_call = |id, sender| txn(TxnType::Appl, id, sender);
    let from_five = txn(TxnType::Pay, 6, 5);
    for stx in [
        app_call(1, 1),
        app_call(5, 5),
        pay(2),
        from_five,
        pay(7),
        pay(8),
    ] {
        pool.remember_one(stx).unwrap();
    }
    world.take_evaluated();
    world.slow.lock().insert(1, Duration::from_millis(2050));
    world.refused.lock().insert(7, "it needs group 5".into());
    world.refused.lock().insert(
        8,
        "txn dead: round 2 outside of 0--1".into(), // expired
    );

    recompute(&pool);
    assert_eq!(world.evaluated_notes(), [1, 2, 7, 8]);
    assert_eq!(pending_notes(&pool), [1, 5, 2, 6, 7]);
    assert_eq!(pool.reeval_counter().deferred(), 3);
    let block = pool
        .assemble_block(Round(2), Instant::now() + Duration::from_secs(1))
        .unwrap();
    assert_eq!(block.payset, [app_call(1, 1), pay(2)]);

    // Within the share, everything is evaluated, and what fails is dropped.
    world.slow.lock().clear();
    recompute(&pool);
    assert_eq!(world.evaluated_notes(), [1, 5, 2, 6, 7]);
    assert_eq!(pending_notes(&pool), [1, 5, 2, 6]);
}

/// Blocks of groups that were not evaluated keep the fee multiplier from going
/// down, and do not make it grow.
#[test]
fn deferred_groups_hold_the_fee_multiplier() {
    let max_bytes =
        algo_types::consensus::consensus_params_for_version(algo_types::consensus::CONSENSUS_V42)
            .unwrap()
            .max_txn_bytes_per_block;
    // Three groups of which two fill a block, and of which three do not.
    for (size, held) in [(max_bytes / 2, true), (max_bytes / 4, false)] {
        let world = World::at(1);
        world.size.store(size, Ordering::SeqCst);
        let pool = pool_on(&world);
        for id in 1..=3 {
            pool.remember_one(pay(id)).unwrap();
        }
        pool.mu.lock().reeval_time_budget = -1;
        for round in 2..=4 {
            world.latest.store(round, Ordering::SeqCst);
            pool.mu.lock().fee_threshold_multiplier = 8;
            pool.on_new_block(&block_at(round), &HashSet::new());
            // For the first block the groups had been evaluated.
            let want = if round > 2 && held { 8 } else { 4 };
            let got = pool.mu.lock().fee_threshold_multiplier;
            assert_eq!(got, want, "round {round}, groups of {size} bytes");
        }
    }
}

/// `on_new_block` for a block the evaluator was already started after removes
/// the groups it committed that were pending without having been evaluated.
#[test]
fn a_late_block_notification_removes_its_deferred_groups() {
    let world = World::at(1);
    let pool = pool_on(&world);
    let group = vec![pay(2), pay(3)];
    pool.remember_one(pay(1)).unwrap();
    pool.remember(group.clone()).unwrap();
    pool.remember_one(pay(4)).unwrap();
    pool.mu.lock().reeval_time_budget = -1;
    world.latest.store(3, Ordering::SeqCst);
    recompute(&pool);
    assert_eq!(pool.mu.lock().deferred_bytes, 300);
    world.take_evaluated();

    // The evaluator is for round 4: block 3 does not start another.
    let committed = group.iter().map(|t| compute_txn_id(&t.txn)).collect();
    pool.on_new_block(&block_at(3), &committed);
    assert!(world.take_evaluated().is_empty());
    assert_eq!(pending_notes(&pool), [1, 4]);
    assert_eq!(pool.pending_tx_ids().len(), 2);
    assert_eq!(pool.mu.lock().deferred_bytes, 200);
    assert_eq!(pool.reeval_counter().committed(), 1);
}
