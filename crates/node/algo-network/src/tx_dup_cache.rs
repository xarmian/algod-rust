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

//! The caches that drop a transaction message which has come before (go
//! `data/txDupCache.go`).
//!
//! `TxIncomingFilteringFlags` says which of them a node has, see
//! [`TxDupCaches::from_flags`]. An entry leaves its cache with age, or when the
//! group was dropped without being examined ([`TxDupCaches::delete`]).

use std::collections::HashSet;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use algo_types::Digest;
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest as _};
use rand::Rng;

/// How often a node rotates its [`SaltedCache`] (go `TxHandler.Start`).
pub const SALTED_CACHE_ROTATION: Duration = Duration::from_secs(60);

/// Two generations of digests. A full current generation becomes the previous
/// one, whose digests are forgotten.
#[derive(Debug, Default)]
struct Generations {
    cur: HashSet<Digest>,
    prev: HashSet<Digest>,
}

impl Generations {
    fn swap(&mut self) {
        self.prev = std::mem::take(&mut self.cur);
    }

    fn len(&self) -> usize {
        self.cur.len() + self.prev.len()
    }

    fn delete(&mut self, d: &Digest) {
        self.cur.remove(d);
        self.prev.remove(d);
    }
}

/// A cache of digests that keeps between `max_size` and twice as many of them
/// (go `digestCache`).
#[derive(Debug)]
pub struct DigestCache {
    max_size: usize,
    inner: RwLock<Generations>,
}

impl DigestCache {
    /// An empty cache of generations of `max_size` digests.
    #[must_use]
    pub fn new(max_size: usize) -> Self {
        Self {
            max_size,
            inner: RwLock::default(),
        }
    }

    /// Add `d`. True if the cache already had it.
    pub fn check_and_put(&self, d: Digest) -> bool {
        let mut g = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        if g.cur.contains(&d) || g.prev.contains(&d) {
            return true;
        }
        if g.cur.len() >= self.max_size {
            g.swap();
        }
        g.cur.insert(d);
        false
    }

    /// Forget `d`.
    pub fn delete(&self, d: &Digest) {
        self.inner
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .delete(d);
    }

    /// The number of digests in both generations.
    #[must_use]
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    #[cfg(test)]
    pub(crate) fn swap(&self) {
        self.inner.write().unwrap().swap();
    }
}

type Salt = [u8; 4];

#[derive(Debug, Default)]
struct SaltedInner {
    generations: Generations,
    cur_salt: Salt,
    prev_salt: Salt,
}

impl SaltedInner {
    /// Rotate, and take another salt (go `innerSwap`).
    fn swap(&mut self) {
        self.prev_salt = self.cur_salt;
        self.generations.swap();
        self.cur_salt = rand::rng().next_u32().to_le_bytes();
    }

    /// The key of `msg` in the current generation, or `None` if one of the
    /// generations has the message (go `innerCheck`).
    fn check(&self, msg: &[u8]) -> Option<Digest> {
        let key = salted_hash(msg, self.cur_salt);
        let known = self.generations.cur.contains(&key)
            || self
                .generations
                .prev
                .contains(&salted_hash(msg, self.prev_salt));
        (!known).then_some(key)
    }
}

fn salted_hash(msg: &[u8], salt: Salt) -> Digest {
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(msg);
    hasher.update(salt);
    Digest(hasher.finalize().into())
}

/// A cache of messages under a hash whose salt changes with every rotation (go
/// `txSaltedCache`), so that nobody can prepare messages with equal hashes.
#[derive(Debug)]
pub struct SaltedCache {
    max_size: usize,
    inner: RwLock<SaltedInner>,
}

impl SaltedCache {
    /// An empty cache of generations of `max_size` messages.
    #[must_use]
    pub fn new(max_size: usize) -> Self {
        let mut inner = SaltedInner::default();
        inner.swap();
        Self {
            max_size,
            inner: RwLock::new(inner),
        }
    }

    /// Rotate the cache every `interval` for as long as it is in use (go
    /// `salter`). Needs a Tokio runtime.
    pub fn rotate_every(self: &Arc<Self>, interval: Duration) {
        let cache = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                let Some(cache) = cache.upgrade() else { return };
                cache.remix();
            }
        });
    }

    /// Rotate the cache now.
    pub fn remix(&self) {
        self.inner
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .swap();
    }

    /// Add `msg` and return the key it can be deleted by, or `None` if the cache
    /// already had it.
    pub fn check_and_put(&self, msg: &[u8]) -> Option<Digest> {
        // Most messages are copies, which need no exclusive lock.
        let (mut key, salt) = {
            let g = self.inner.read().unwrap_or_else(PoisonError::into_inner);
            (g.check(msg)?, g.cur_salt)
        };
        let mut g = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        if salt != g.cur_salt {
            key = g.check(msg)?;
        } else if g.generations.cur.contains(&key) {
            return None;
        }
        if g.generations.cur.len() >= self.max_size {
            g.swap();
            key = salted_hash(msg, g.cur_salt);
        }
        g.generations.cur.insert(key);
        Some(key)
    }

    /// Forget the message that [`Self::check_and_put`] returned `key` for.
    pub fn delete(&self, key: &Digest) {
        self.inner
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .generations
            .delete(key);
    }

    /// The number of messages in both generations.
    #[must_use]
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .generations
            .len()
    }
}

/// The caches of a node's transaction handler.
#[derive(Debug, Clone, Default)]
pub struct TxDupCaches {
    /// The messages as they came (go `msgCache`).
    pub raw: Option<Arc<SaltedCache>>,
    /// The canonical encodings of the groups (go `txCanonicalCache`).
    pub canonical: Option<Arc<DigestCache>>,
}

/// What a message is known by in the [`TxDupCaches`].
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TxDupKeys {
    pub(crate) raw: Option<Digest>,
    pub(crate) canonical: Option<Digest>,
}

impl TxDupCaches {
    /// The caches that `TxFilterRawMsgEnabled` and `TxFilterCanonicalEnabled`
    /// ask for, of `TxIncomingFilterMaxSize` entries (go `MakeTxHandler`).
    #[must_use]
    pub fn from_flags(raw: bool, canonical: bool, max_size: u64) -> Self {
        let max_size = usize::try_from(max_size).unwrap_or(usize::MAX);
        Self {
            raw: raw.then(|| Arc::new(SaltedCache::new(max_size))),
            canonical: canonical.then(|| Arc::new(DigestCache::new(max_size))),
        }
    }

    /// Forget a message, so that it is not a copy when it comes again (go
    /// `deleteFromCaches`).
    pub(crate) fn delete(&self, keys: &TxDupKeys) {
        if let (Some(cache), Some(key)) = (&self.canonical, &keys.canonical) {
            cache.delete(key);
        }
        if let (Some(cache), Some(key)) = (&self.raw, &keys.raw) {
            cache.delete(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(n: usize) -> Digest {
        salted_hash(&n.to_le_bytes(), [0; 4])
    }

    /// go `TestTxHandlerDigestCache`.
    #[test]
    fn a_digest_cache_keeps_two_generations() {
        const SIZE: usize = 20;
        let cache = DigestCache::new(SIZE);
        let has = |i| {
            let g = cache.inner.read().unwrap();
            g.cur.contains(&d(i)) || g.prev.contains(&d(i))
        };
        // Two full generations.
        for i in 0..2 * SIZE {
            assert!(!cache.check_and_put(d(i)));
            assert!(cache.check_and_put(d(i)));
            assert_eq!(cache.len(), i + 1);
        }
        assert!((0..2 * SIZE).all(has));
        // One more digest, and the first generation is gone.
        assert!(!cache.check_and_put(d(2 * SIZE)));
        assert_eq!(cache.len(), SIZE + 1);
        assert!(!(0..SIZE).any(has));
        assert!((SIZE..=2 * SIZE).all(has));
        // Delete from both generations.
        cache.delete(&d(SIZE));
        cache.delete(&d(2 * SIZE));
        assert_eq!(cache.len(), SIZE - 1);
        assert!(!has(SIZE) && !has(2 * SIZE));
    }

    /// go `TestTxHandlerSaltedCacheBasic`.
    #[test]
    fn a_salted_cache_keeps_two_generations() {
        const SIZE: usize = 20;
        let cache = SaltedCache::new(SIZE);
        let msg = |i: usize| i.to_le_bytes();
        let has = |i| cache.inner.read().unwrap().check(&msg(i)).is_none();
        let mut keys = Vec::new();
        for i in 0..2 * SIZE {
            keys.push(cache.check_and_put(&msg(i)).expect("new"));
            assert_eq!(cache.check_and_put(&msg(i)), None);
            assert_eq!(cache.len(), i + 1);
        }
        assert!((0..2 * SIZE).all(has));
        keys.push(cache.check_and_put(&msg(2 * SIZE)).expect("new"));
        assert_eq!(cache.len(), SIZE + 1);
        assert!(!(0..SIZE).any(has));
        assert!((SIZE..=2 * SIZE).all(has));
        cache.delete(&keys[SIZE]);
        cache.delete(&keys[2 * SIZE]);
        assert_eq!(cache.len(), SIZE - 1);
        assert!(!has(SIZE) && !has(2 * SIZE));
    }

    /// go `TestTxHandlerSaltedCacheManual`.
    #[test]
    fn a_salted_cache_forgets_a_message_after_two_rotations() {
        let cache = SaltedCache::new(20);
        let first = cache.check_and_put(b"a").expect("new");
        cache.remix();
        assert_eq!(cache.check_and_put(b"a"), None);
        assert_eq!(cache.len(), 1);
        cache.remix();
        assert_eq!(cache.len(), 0);
        let again = cache.check_and_put(b"a").expect("forgotten");
        assert_ne!(first, again, "another salt");
    }

    /// go `TestTxHandlerSaltedCacheScheduled`.
    #[tokio::test(start_paused = true)]
    async fn a_salted_cache_rotates_by_schedule() {
        let cache = Arc::new(SaltedCache::new(20));
        cache.rotate_every(SALTED_CACHE_ROTATION);
        cache.check_and_put(b"a").expect("new");
        tokio::time::sleep(Duration::from_secs(119)).await;
        assert_eq!(cache.len(), 1);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(cache.len(), 0);
    }

    /// The writer that lost the race for a message sees that it is a copy.
    #[test]
    fn one_of_many_threads_adds_a_message() {
        let cache = SaltedCache::new(1000);
        for i in 0..200usize {
            let added: usize = std::thread::scope(|s| {
                let threads: Vec<_> = (0..4)
                    .map(|_| {
                        s.spawn(|| usize::from(cache.check_and_put(&i.to_le_bytes()).is_some()))
                    })
                    .collect();
                threads.into_iter().map(|t| t.join().unwrap()).sum()
            });
            assert_eq!(added, 1);
        }
    }
}
