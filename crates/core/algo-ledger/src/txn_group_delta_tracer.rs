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

//! Per-transaction-group state-delta tracer.
//!
//! Mirrors go-algorand's `ledger/eval.TxnGroupDeltaTracer`
//! (`ledger/eval/txntracer.go`): during block apply it records the
//! [`StateDelta`] produced by each transaction group, indexed by every
//! transaction ID *and* the group ID within that group, keeping a rolling
//! `lookback`-round window. This backs the `GET /v2/deltas/txn/group/{id}` and
//! `GET /v2/deltas/{round}/txn/group` REST endpoints.
//!
//! As in go one tracer follows every evaluation of a node: of the blocks it
//! adds, of the proposals it validates and of the block its pool prepares. Each
//! is a [`TracedEval`]: `apply_block_impl` gives it what a group wrote, from
//! which [`crate::round_delta`] makes the delta.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use algo_types::{Block, BlockHeader, Digest, SignedTransaction};

use crate::recording_store::{RecordingStore, ResourceTouches};
use crate::round_delta::RoundSoFar;
use crate::state_delta::{StateDelta, StateDeltaSubset};
use crate::store_trait::LedgerStore;

/// A single group's state delta and an ID of the group. Mirrors go's
/// `TxnGroupDeltaWithIds`.
#[derive(Debug, Clone)]
pub struct TxnGroupDelta {
    /// One of the IDs that map to this delta, of the first transaction. go's
    /// `GetDeltasForRound` lists one too, any.
    pub ids: Vec<Digest>,
    /// The state delta produced by applying this group, narrowed to the
    /// group-scoped subset of fields go-algorand's `StateDeltaSubset` wire
    /// format declares (see [`StateDeltaSubset`] and issue #191).
    pub delta: StateDeltaSubset,
}

#[derive(Debug, Default)]
struct RoundDeltas {
    /// One entry per transaction group in the round, in apply order.
    groups: Vec<TxnGroupDelta>,
    /// Maps each txn/group ID to the index of its group in `groups`.
    by_id: HashMap<Digest, usize>,
}

/// Collects per-transaction-group state deltas during block apply, retaining a
/// rolling window of the most recent `lookback` rounds.
#[derive(Debug)]
pub struct TxnGroupDeltaTracer {
    /// Number of rounds retained at any time.
    lookback: u64,
    /// Most recent round started via [`Self::before_block`].
    latest_round: u64,
    /// Per-round captured deltas.
    rounds: BTreeMap<u64, RoundDeltas>,
}

impl TxnGroupDeltaTracer {
    /// Create a tracer retaining `lookback` rounds of deltas.
    pub fn new(lookback: u64) -> Self {
        TxnGroupDeltaTracer {
            lookback,
            latest_round: 0,
            rounds: BTreeMap::new(),
        }
    }

    /// Begin capturing deltas for `round`, evicting the round that has aged out
    /// of the `lookback` window. Mirrors go's `BeforeBlock`.
    pub fn before_block(&mut self, round: u64) {
        if let Some(expired) = round.checked_sub(self.lookback) {
            self.rounds.remove(&expired);
        }
        self.latest_round = round;
        self.rounds.insert(round, RoundDeltas::default());
    }

    /// Record a group's `delta`, indexed by every `id` (each transaction's ID
    /// and the group ID when set). Mirrors go's `AfterTxnGroup`.
    pub fn record_group(&mut self, ids: &[Digest], delta: StateDelta) {
        let entry = self.rounds.entry(self.latest_round).or_default();
        let idx = entry.groups.len();
        for id in ids {
            entry.by_id.insert(*id, idx);
        }
        entry.groups.push(TxnGroupDelta {
            ids: ids[..1].to_vec(),
            delta: delta.into(),
        });
    }

    /// Look up the delta for a transaction ID or group ID across all retained
    /// rounds. Mirrors go's `GetDeltaForID`.
    pub fn get_delta_for_id(&self, id: &Digest) -> Option<&StateDeltaSubset> {
        self.rounds
            .values()
            .find_map(|rd| rd.by_id.get(id).map(|&i| &rd.groups[i].delta))
    }

    /// All per-group deltas captured for `round`, or `None` if the round is not
    /// retained. Mirrors go's `GetDeltasForRound`.
    pub fn get_deltas_for_round(&self, round: u64) -> Option<&[TxnGroupDelta]> {
        self.rounds.get(&round).map(|rd| rd.groups.as_slice())
    }

    /// Whether `round` is currently retained.
    pub fn has_round(&self, round: u64) -> bool {
        self.rounds.contains_key(&round)
    }
}

/// The [`TxnGroupDeltaTracer`] of a node, shared by all that evaluates.
#[derive(Debug, Clone)]
pub struct GroupDeltaTracer(Arc<Mutex<TxnGroupDeltaTracer>>);

impl GroupDeltaTracer {
    pub fn new(lookback: u64) -> Self {
        Self(Arc::new(Mutex::new(TxnGroupDeltaTracer::new(lookback))))
    }

    pub fn lock(&self) -> MutexGuard<'_, TxnGroupDeltaTracer> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The evaluation of one block that a tracer follows: go's `BlockEvaluator`
/// with a `Tracer`.
pub struct TracedEval {
    tracer: GroupDeltaTracer,
    /// What the delta of a group shows as the header of its block.
    header: BlockHeader,
    so_far: RoundSoFar,
    started: bool,
    groups: usize,
}

impl TracedEval {
    /// Of `block`, once its header is found to be right.
    pub fn of_block(tracer: GroupDeltaTracer, block: &Block) -> Self {
        Self::new(tracer, crate::round_delta::header(block))
    }

    /// Of the block that a pool prepares.
    pub fn of_pending(tracer: GroupDeltaTracer, block: &Block) -> Self {
        let mut eval = Self::of_block(tracer, block);
        eval.start();
        eval
    }

    fn new(tracer: GroupDeltaTracer, header: BlockHeader) -> Self {
        Self {
            tracer,
            header,
            so_far: RoundSoFar::default(),
            started: false,
            groups: 0,
        }
    }

    /// go's `BeforeBlock`, once.
    pub(crate) fn start(&mut self) {
        if !std::mem::replace(&mut self.started, true) {
            self.tracer.lock().before_block(self.header.round.0);
        }
    }

    /// The pool made `block` of what it had: the groups that follow show its
    /// header, as go starts the state of the evaluator over from there.
    pub fn generated(&mut self, block: &Block) {
        self.header = crate::round_delta::header(block);
        self.so_far = RoundSoFar::default();
    }

    /// How many groups this evaluation had so far, refused ones too.
    pub fn groups(&self) -> usize {
        self.groups
    }

    /// The store for the next group.
    pub(crate) fn group_store<'a, L: LedgerStore>(
        &'a self,
        store: &'a mut L,
    ) -> RecordingStore<'a, L> {
        RecordingStore::of_group(store, &self.so_far)
    }

    /// go's `AfterTxnGroup`: `group` left `store` as it is and wrote what
    /// `touches` says. Of a group that is refused go shows what the evaluator
    /// did until then: `refused` has how many transactions were applied, and
    /// the delta with the one that failed.
    pub(crate) fn after_group<L: LedgerStore>(
        &mut self,
        store: &L,
        touches: &ResourceTouches,
        group: &[&SignedTransaction],
        txids: &[Digest],
        refused: Option<(usize, Option<StateDelta>)>,
    ) {
        use crate::round_delta::{add_transactions, of_group};
        let (applied, mut delta) = match refused {
            None => (group.len(), of_group(store, touches, &mut self.so_far)),
            Some((applied, Some(undone))) => (applied, undone),
            // It failed before it did anything.
            Some((applied, None)) => {
                let mut round = self.so_far.of(touches);
                (applied, of_group(store, touches, &mut round))
            }
        };
        let header = self.header.clone();
        let done = group.iter().copied().take(applied);
        add_transactions(&mut delta, header, done, txids);
        let mut ids = txids.to_vec();
        if group[0].txn.group != [0u8; 32] {
            ids.push(Digest(group[0].txn.group));
        }
        self.tracer.lock().record_group(&ids, delta);
        self.groups += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(b: u8) -> Digest {
        let mut d = [0u8; 32];
        d[0] = b;
        Digest(d)
    }

    #[test]
    fn records_and_looks_up_by_txn_and_group_id() {
        let mut t = TxnGroupDeltaTracer::new(8);
        t.before_block(10);
        let mut delta = StateDelta::default();
        delta.txids.insert(
            digest(0xAA),
            crate::state_delta::IncludedTransactions {
                last_valid: algo_types::Round(1000),
                intra: 0,
            },
        );
        // group of two txns sharing a group id
        t.record_group(&[digest(0xAA), digest(0xBB), digest(0x01)], delta);

        // every id resolves to the same delta
        assert!(t.get_delta_for_id(&digest(0xAA)).is_some());
        assert!(t.get_delta_for_id(&digest(0xBB)).is_some());
        assert!(t.get_delta_for_id(&digest(0x01)).is_some());
        assert!(t.get_delta_for_id(&digest(0xFF)).is_none());

        let round = t.get_deltas_for_round(10).unwrap();
        assert_eq!(round.len(), 1);
        assert_eq!(round[0].ids, [digest(0xAA)]);
    }

    #[test]
    fn drops_rounds_outside_lookback_window() {
        let mut t = TxnGroupDeltaTracer::new(2);
        t.before_block(1);
        t.before_block(2);
        t.before_block(3); // round 1 (== 3 - 2) ages out
        assert!(!t.has_round(1));
        assert!(t.has_round(2));
        assert!(t.has_round(3));
    }
}
