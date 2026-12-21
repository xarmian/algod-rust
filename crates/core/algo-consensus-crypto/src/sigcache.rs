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

//! State-proof signatures that have already been verified, a port of
//! go-algorand's `crypto/stateproof/sigcache.go` (`v5.1.2-stable`).
//!
//! A participant's signature is usually verified once when it arrives as
//! gossip and is added to a `Prover`, and then again in every state proof that
//! reveals it: when a pool admits the proof, each time the pool evaluates it
//! again, and when a block that contains it is validated.
//!
//! Callers must pass only keys of the trusted participants: `Verifier::verify`
//! checks the reveals against the participants' commitment before it verifies
//! any signature, and a `Prover` takes the key from its participant list.
//! Otherwise anyone could add signatures made with keys of their own and evict
//! the participants' signatures.

use std::collections::HashSet;
use std::sync::{Mutex, OnceLock, PoisonError};

use sha2::{Digest, Sha512_256};

use crate::merklesig::{self, MerkleSignatureError};
use crate::stateproof::{MessageHash, VOTERS_ALLOC_BOUND};

/// go's `sigCacheKey` digest.
pub(crate) type Key = [u8; 32];

/// go's `verifiedSigs`: room for the signatures of two intervals, each from at
/// most `VOTERS_ALLOC_BOUND` participants. When more provers are kept because
/// proofs fall behind, an evicted signature is simply verified again.
pub(crate) fn verified_sigs() -> &'static SigCache {
    static VERIFIED: OnceLock<SigCache> = OnceLock::new();
    VERIFIED.get_or_init(|| SigCache::new(2 * VOTERS_ALLOC_BOUND))
}

/// A set of keys of bounded size. Once it is full, adding a key evicts the
/// oldest one. go's `sigCache`.
pub(crate) struct SigCache {
    size: usize,
    inner: Mutex<Inner>,
}

struct Inner {
    keys: HashSet<Key>,
    ring: Vec<Key>,
    next: usize,
}

impl SigCache {
    pub(crate) fn new(size: usize) -> Self {
        Self {
            size,
            inner: Mutex::new(Inner {
                keys: HashSet::with_capacity(size),
                ring: Vec::with_capacity(size),
                next: 0,
            }),
        }
    }

    pub(crate) fn contains(&self, key: &Key) -> bool {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.keys.contains(key)
    }

    pub(crate) fn add(&self, key: Key) {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let inner = &mut *guard;
        if self.size == 0 || !inner.keys.insert(key) {
            return;
        }
        if inner.ring.len() < self.size {
            inner.ring.push(key);
        } else {
            inner.keys.remove(&inner.ring[inner.next]);
            inner.ring[inner.next] = key;
            inner.next = (inner.next + 1) % self.size;
        }
    }
}

/// Everything a merkle-signature verification depends on: the participant's
/// key, the round, the message and the whole signature. The fixed-size fields
/// come first, so the encoding of the signature that follows cannot be
/// confused with any of them. go's `sigCacheKey`.
pub(crate) fn sig_cache_key(
    pk: &merklesig::Verifier,
    round: u64,
    data: &MessageHash,
    sig: &merklesig::Signature,
) -> Key {
    let mut h = Sha512_256::new();
    h.update(pk.commitment);
    h.update(pk.key_lifetime.to_le_bytes());
    h.update(round.to_le_bytes());
    h.update(data);
    h.update(sig.to_msgpack());
    h.finalize().into()
}

/// What `pk.verify_bytes(round, data, sig)` returns, but a signature is
/// verified only the first time it is seen. Verification depends on nothing
/// outside the key, so a hit cannot change the result. Failures are not
/// remembered: they would be keyed by arbitrary bytes and only evict
/// signatures that verified. go's `verifySignature`.
pub(crate) fn verify_signature(
    pk: &merklesig::Verifier,
    round: u64,
    data: &MessageHash,
    sig: &merklesig::Signature,
) -> Result<(), MerkleSignatureError> {
    let key = sig_cache_key(pk, round, data, sig);
    if verified_sigs().contains(&key) {
        return Ok(());
    }
    pk.verify_bytes(round, data, sig)?;
    verified_sigs().add(key);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// go's `TestSigCacheEvictsOldest`.
    #[test]
    fn sig_cache_evicts_oldest() {
        let c = SigCache::new(2);
        let (k1, k2, k3) = ([1; 32], [2; 32], [3; 32]);

        c.add(k1);
        c.add(k2);
        c.add(k2); // already present: neither added again nor counted towards eviction
        assert!(c.contains(&k1));
        assert!(c.contains(&k2));

        c.add(k3);
        assert!(!c.contains(&k1));
        assert!(c.contains(&k2));
        assert!(c.contains(&k3));
        assert_eq!(c.inner.lock().unwrap().keys.len(), 2);

        // The ring wraps: the next one out is k2, then k3.
        c.add(k1);
        assert!(!c.contains(&k2) && c.contains(&k3) && c.contains(&k1));
        c.add(k2);
        assert!(!c.contains(&k3) && c.contains(&k1) && c.contains(&k2));

        // go: a cache without room keeps nothing.
        let none = SigCache::new(0);
        none.add(k1);
        assert!(!none.contains(&k1));
    }

    /// go's `TestVerifySignatureRemembersOnlySuccess`: a remembered signature
    /// passes only for the exact key, round and message it was verified with,
    /// and a signature that fails is not remembered.
    #[test]
    fn verify_signature_remembers_only_success() {
        const ROUND: u64 = 256;
        let key = || merklesig::Secrets::new(0, ROUND * 4 + 1, ROUND).unwrap();
        let fails = |pk: &merklesig::Verifier, round, data: &MessageHash, sig: &_| {
            let err = verify_signature(pk, round, data, sig).unwrap_err();
            assert!(
                matches!(err, MerkleSignatureError::VerificationFailed(_)),
                "{err:?}"
            );
            assert!(!verified_sigs().contains(&sig_cache_key(pk, round, data, sig)));
        };

        let signer = key();
        let pk = signer.get_verifier();
        let data: MessageHash = *b"sigcache: remembers only success";
        let sig = signer.get_signer(ROUND).sign_bytes(&data).unwrap();

        assert!(!verified_sigs().contains(&sig_cache_key(&pk, ROUND, &data, &sig)));
        verify_signature(&pk, ROUND, &data, &sig).unwrap();
        assert!(verified_sigs().contains(&sig_cache_key(&pk, ROUND, &data, &sig)));
        verify_signature(&pk, ROUND, &data, &sig).unwrap();

        // The remembered signature does not pass for another message, round or
        // key, and none of the failures is remembered.
        fails(&pk, ROUND, &[7; 32], &sig);
        fails(&pk, 2 * ROUND, &data, &sig);
        fails(&key().get_verifier(), ROUND, &data, &sig);

        // Nor does a signature that differs from it in any byte.
        let mut altered = sig.clone();
        *altered.signature.last_mut().unwrap() ^= 1;
        fails(&pk, ROUND, &data, &altered);
    }
}
