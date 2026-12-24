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

//! In-memory rolling window cache for recent round state deltas.
//!
//! Keeps the most recent `window_size` rounds' `StateDelta` values in memory
//! for fast lookups. Falls back to SQLite for older rounds.

use std::collections::BTreeMap;

use crate::state_delta::StateDelta;

/// Default number of rounds to keep in the in-memory cache.
///
/// Issue #755 investigated go-algorand's `config.Local.MaxAcctLookback`
/// (default 4 rounds, `config/localTemplate.go:563-565`) as a candidate
/// replacement for this constant, and initially shrank it to 4 to match.
/// **CI's live dual-node parity suite caught a real regression from that
/// change and it was reverted** -- go's `MaxAcctLookback` is documented as
/// "the *minimum* deltas size to keep in memory"
/// (`ledger/acctupdates.go:224`), not a hard ceiling: go's tracker commits
/// balances lazily/in batches (`accountUpdates.produceCommittingTask`,
/// `committedUpTo`), so in practice go retains many more than 4 rounds of
/// in-memory deltas between flushes -- confirmed empirically by this
/// project's own `live_state_delta_parity` test, which queries
/// `/v2/deltas/{round}` several rounds behind the tip against a real
/// go-algorand node with zero special configuration and gets a 200.
/// algod-rust's `DeltaCache` has no equivalent lazy-commit-lag mechanism:
/// it keeps no more rounds than this. Setting it to go's literal minimum
/// (4) therefore evicts recent, still-relevant deltas that go's own
/// reference behavior keeps -- a real functional regression on
/// `/v2/deltas` and the historical-round box/kv lookup path, not a
/// parity improvement. Kept at 320 (algod-rust's original, live-tested
/// value) for this reason; `MaxAcctLookback`/`SqliteLedger::
/// set_delta_cache_window` is wired as a *floor* on top of this default
/// (matching go's own "minimum" framing), never below it -- see
/// `set_delta_cache_window`'s doc comment.
pub const DEFAULT_WINDOW_SIZE: usize = 320;

/// The memory the deltas may take, about. An account takes some 370 bytes, and
/// a full block may change tens of thousands.
pub const MAX_BYTES: usize = 256 << 20;

/// go's default `MaxAcctLookback`.
const DEFAULT_MIN_ROUNDS: usize = 4;

/// In-memory rolling window cache for recent round deltas.
///
/// It has the deltas of the last `window_size` rounds, or of fewer when they
/// take more than `max_bytes`, but always of the last `min_rounds`: go too
/// writes its deltas to disk early when they have many accounts
/// (`pendingDeltasFlushThreshold`), and keeps those of `MaxAcctLookback` rounds.
pub struct DeltaCache {
    /// The deltas by round, with the memory each takes.
    cache: BTreeMap<u64, (StateDelta, usize)>,
    bytes: usize,
    window_size: usize,
    min_rounds: usize,
    max_bytes: usize,
    min_round: u64,
}

impl DeltaCache {
    /// Create a new cache with the given window size.
    pub fn new(window_size: usize) -> Self {
        Self {
            cache: BTreeMap::new(),
            bytes: 0,
            window_size,
            min_rounds: DEFAULT_MIN_ROUNDS,
            max_bytes: MAX_BYTES,
            min_round: 0,
        }
    }

    /// Create a new cache with the default window size (320 rounds).
    pub fn with_default_window() -> Self {
        Self::new(DEFAULT_WINDOW_SIZE)
    }

    /// Insert a delta for the given round and evict old entries.
    pub fn insert(&mut self, round: u64, delta: StateDelta) {
        let bytes = delta.memory();
        self.bytes += bytes;
        if let Some((_, replaced)) = self.cache.insert(round, (delta, bytes)) {
            self.bytes -= replaced;
        }
        self.advance(round);
    }

    /// Evict what the window of the latest round `round` no longer has. For a
    /// block without a delta; [`Self::insert`] does it too.
    pub fn advance(&mut self, round: u64) {
        self.evict_before((round + 1).saturating_sub(self.window_size as u64));
        let keep = (round + 1).saturating_sub(self.min_rounds as u64);
        while self.bytes > self.max_bytes {
            let Some(oldest) = self.cache.first_entry().filter(|e| *e.key() < keep) else {
                break;
            };
            self.min_round = self.min_round.max(oldest.key() + 1);
            self.bytes -= oldest.remove().1;
        }
    }

    /// Look up a delta by round.
    pub fn get(&self, round: u64) -> Option<&StateDelta> {
        self.cache.get(&round).map(|(delta, _)| delta)
    }

    /// Remove all entries for rounds before `min_round`.
    pub fn evict_before(&mut self, min_round: u64) {
        if min_round > self.min_round {
            self.min_round = min_round;
            self.retain(|round| round >= min_round);
        }
    }

    /// Remove all entries for rounds after `round` (a block that never
    /// committed). Does not move the window cursor.
    pub fn remove_after(&mut self, round: u64) {
        self.retain(|r| r <= round);
    }

    fn retain(&mut self, keep: impl Fn(u64) -> bool) {
        let bytes = &mut self.bytes;
        self.cache.retain(|&round, (_, size)| {
            if !keep(round) {
                *bytes -= *size;
            }
            keep(round)
        });
    }

    /// The current minimum round kept in the cache.
    pub fn min_round(&self) -> u64 {
        self.min_round
    }

    /// Number of entries currently cached.
    pub fn len(&self) -> usize {
        self.cache.len()
    }

    /// Whether the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.cache.is_empty()
    }

    /// Change how many rounds are kept: at most `window_size`, and at least
    /// `min_rounds` whatever memory they take. Takes effect at the next
    /// [`insert`](Self::insert) or [`advance`](Self::advance).
    pub fn set_window_size(&mut self, window_size: usize, min_rounds: usize) {
        self.window_size = window_size;
        self.min_rounds = min_rounds;
    }

    /// The currently configured window size.
    pub fn window_size(&self) -> usize {
        self.window_size
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_and_get() {
        let mut cache = DeltaCache::new(10);
        let delta = StateDelta::default();
        cache.insert(5, delta.clone());
        assert!(cache.get(5).is_some());
        assert!(cache.get(6).is_none());
    }

    #[test]
    fn eviction_within_window() {
        let mut cache = DeltaCache::new(3);
        for r in 0..5 {
            cache.insert(r, StateDelta::default());
        }
        // Window of 3 with latest round 4 => keep rounds 2,3,4
        assert!(cache.get(0).is_none());
        assert!(cache.get(1).is_none());
        assert!(cache.get(2).is_some());
        assert!(cache.get(3).is_some());
        assert!(cache.get(4).is_some());
        assert_eq!(cache.len(), 3);
    }

    /// PLAN-36 TASK-128: `advance` must evict stale entries even when no
    /// new delta is inserted, so callers that skip caching for unsupported
    /// blocks still bound the cache by the rolling window.
    #[test]
    fn advance_without_insert_evicts() {
        let mut cache = DeltaCache::new(3);
        cache.insert(0, StateDelta::default());
        cache.insert(1, StateDelta::default());
        cache.insert(2, StateDelta::default());
        assert_eq!(cache.len(), 3);

        // Advance past the window without inserting anything new.
        cache.advance(10);

        assert!(cache.is_empty(), "advance should evict all stale entries");
        assert_eq!(cache.min_round(), 10 - 3 + 1);
    }

    #[test]
    fn default_window_size() {
        let cache = DeltaCache::with_default_window();
        assert_eq!(cache.window_size, DEFAULT_WINDOW_SIZE);
        assert!(cache.is_empty());
    }

    /// Issue #755: `DEFAULT_WINDOW_SIZE` was investigated against
    /// go-algorand's `MaxAcctLookback` default (4 rounds) and deliberately
    /// kept at algod-rust's original 320 -- go's field is a *minimum*
    /// beneath a lazily-batched commit process algod-rust's `DeltaCache`
    /// has no equivalent of (see this constant's doc comment; CI's live
    /// dual-node parity suite caught the regression from an earlier
    /// attempt to shrink this to 4).
    #[test]
    fn default_window_size_kept_at_algod_rust_safe_value() {
        assert_eq!(DEFAULT_WINDOW_SIZE, 320);
    }

    #[test]
    fn set_window_size_changes_future_eviction_but_not_existing_entries() {
        let mut cache = DeltaCache::with_default_window();
        cache.insert(0, StateDelta::default());
        assert_eq!(cache.window_size(), DEFAULT_WINDOW_SIZE);

        // Shrinking the window doesn't retroactively evict until the next
        // insert/advance.
        cache.set_window_size(1, 1);
        assert!(cache.get(0).is_some());

        // The next advance applies the new, smaller window.
        cache.advance(1);
        assert!(cache.get(0).is_none());
    }

    fn delta_with_box(len: usize) -> StateDelta {
        let mut delta = StateDelta::default();
        let value = crate::state_delta::KvValueDelta {
            data: Some(vec![0; len]),
            old_data: None,
        };
        delta.kv_mods.insert(b"bx:".to_vec(), value);
        delta
    }

    #[test]
    fn rounds_that_take_too_much_memory_leave_before_the_window_ends() {
        let mut cache = DeltaCache::with_default_window();
        cache.set_window_size(320, 2);
        cache.max_bytes = 3 * delta_with_box(3_000).memory();
        for round in 1..=9 {
            cache.insert(round, delta_with_box(3_000));
        }
        let kept = |cache: &DeltaCache| cache.cache.keys().copied().collect::<Vec<_>>();
        assert_eq!(kept(&cache), [7, 8, 9]);
        assert_eq!(cache.min_round(), 7);

        // A round that replaces another counts once, and one that is removed
        // not at all.
        for _ in 0..5 {
            cache.insert(9, delta_with_box(3_000));
        }
        assert_eq!(cache.len(), 3);
        cache.remove_after(8);
        cache.insert(9, delta_with_box(3_000));
        assert_eq!(kept(&cache), [7, 8, 9]);
        assert_eq!(
            cache.bytes,
            cache.cache.values().map(|(d, _)| d.memory()).sum::<usize>()
        );

        // go keeps the deltas of MaxAcctLookback rounds.
        cache.insert(10, delta_with_box(50_000));
        cache.insert(11, delta_with_box(50_000));
        assert_eq!(kept(&cache), [10, 11]);
        cache.advance(12);
        assert_eq!(kept(&cache), [11]);

        // A round from before the window goes first.
        assert_eq!(cache.min_round(), 11);
        cache.insert(3, delta_with_box(50_000));
        assert_eq!(kept(&cache), [3, 11]);
        cache.insert(12, delta_with_box(10));
        assert_eq!(kept(&cache), [11, 12]);
        assert_eq!(cache.min_round(), 11);
    }
}
