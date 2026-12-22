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

//! `merklesig::Secrets::new` and the key lookups of what it returns, after go's
//! `crypto/merklesignature/merkleSignatureScheme_test.go`.

use algo_consensus_crypto::merklearray::{HashFactory, HashType};
use algo_consensus_crypto::merklesig::{MerkleSignatureError, Secrets};

const KEY_LIFETIME_DEFAULT: u64 = 256;

// ── Input validation ─────────────────────────────────────────────────────

#[test]
fn new_rejects_start_bigger_than_end_round() {
    let err = Secrets::new(100, 50, KEY_LIFETIME_DEFAULT).unwrap_err();
    assert!(
        matches!(err, MerkleSignatureError::StartBiggerThanEndRound),
        "expected ErrStartBiggerThanEndRound, got {err:?}"
    );
}

#[test]
fn new_rejects_zero_key_lifetime() {
    let err = Secrets::new(1, 100, 0).unwrap_err();
    assert!(
        matches!(err, MerkleSignatureError::KeyLifetimeIsZero),
        "expected ErrKeyLifetimeIsZero, got {err:?}"
    );
}

// ── numberOfKeys arithmetic ──────────────────────────────────────────────

#[test]
fn no_keys_window_produces_empty_tree() {
    // Mirrors Go's `NoKeysCommitment` init: New(257, 258, 256) → 0 keys.
    // `258/256 = 1`, `256/256 = 1`, so number_of_keys = 0.
    let secrets = Secrets::new(
        KEY_LIFETIME_DEFAULT + 1,
        KEY_LIFETIME_DEFAULT + 2,
        KEY_LIFETIME_DEFAULT,
    )
    .expect("empty MSS must succeed");
    assert!(
        secrets.get_all_keys().is_empty(),
        "no-keys window must produce zero ephemeral keys"
    );
    // The empty commitment is well-defined: the underlying Tree.root() returns
    // an empty digest, which `get_verifier` pads to the commitment size.
    let v = secrets.get_verifier();
    assert_eq!(v.key_lifetime, KEY_LIFETIME_DEFAULT);
}

#[test]
fn single_lifetime_window_produces_one_key() {
    // [256, 512] at lifetime 256 → 512/256 - 255/256 = 2 - 0 = 2 keys.
    // Use a smaller arithmetic case: [1, 256] at lifetime 256 →
    //   256/256 - 0/256 = 1 - 0 = 1 key.
    let secrets = Secrets::new(1, KEY_LIFETIME_DEFAULT, KEY_LIFETIME_DEFAULT)
        .expect("single-lifetime MSS must succeed");
    assert_eq!(secrets.get_all_keys().len(), 1, "expected exactly 1 key");
    let pair = &secrets.get_all_keys()[0];
    assert_eq!(
        pair.round, KEY_LIFETIME_DEFAULT,
        "single key should cover round = key_lifetime"
    );
}

#[test]
fn first_valid_zero_special_case_adds_round_zero_key() {
    // first_valid=0, last_valid=256, lifetime=256 → 256/256 + 1 = 2 keys.
    let secrets =
        Secrets::new(0, KEY_LIFETIME_DEFAULT, KEY_LIFETIME_DEFAULT).expect("must succeed");
    let keys = secrets.get_all_keys();
    assert_eq!(
        keys.len(),
        2,
        "expected exactly 2 keys (round 0 + round 256)"
    );
}

// ── Leaf preimage layout ─────────────────────────────────────────────────

#[test]
fn leaf_preimage_matches_documented_layout() {
    // Build a tiny secrets, then re-hash the first leaf by hand and compare
    // against the tree root after stripping the VC padding. We can't directly
    // inspect the leaf preimage from outside the crate, so instead we assert
    // that the (very small) tree's structure is what we expect for 1 leaf:
    // depth 0 (one leaf with no internal nodes), root == H(leaf_preimage).
    let secrets =
        Secrets::new(1, KEY_LIFETIME_DEFAULT, KEY_LIFETIME_DEFAULT).expect("must succeed");
    let key = &secrets.ephemeral_keys[0];
    let round = KEY_LIFETIME_DEFAULT; // round_of_first_index(1, 256)
    let pk = key.pk;

    // Reconstruct the leaf preimage exactly as committable_public_keys does.
    let mut expected_body = Vec::with_capacity(2 + 8 + pk.len());
    expected_body.extend_from_slice(&0u16.to_le_bytes());
    expected_body.extend_from_slice(&round.to_le_bytes());
    expected_body.extend_from_slice(&pk);

    let factory = HashFactory::new(HashType::Sumhash);
    let expected_leaf = factory.hash_bytes(&[b"KP", &expected_body]);

    // For a 1-element vector commitment tree the root equals the (only) leaf hash.
    let root = secrets.signer_context.tree.root();
    assert_eq!(
        root, expected_leaf,
        "tree root for a 1-key MSS must equal the documented leaf hash"
    );
}

/// Mirrors go's `TestNonEmptyDisposableKeys`
/// (`crypto/merklesignature/merkleSignatureScheme_test.go:194`): every
/// generated ephemeral key must be a real (non-zero-value) `FalconSigner`,
/// not a zeroed placeholder left over from a partially-filled key slot.
#[test]
fn generated_ephemeral_keys_are_never_zero_valued() {
    let secrets =
        Secrets::new(0, KEY_LIFETIME_DEFAULT * 4, KEY_LIFETIME_DEFAULT).expect("must succeed");
    assert!(
        !secrets.ephemeral_keys.is_empty(),
        "expected at least one ephemeral key"
    );
    for (i, key) in secrets.ephemeral_keys.iter().enumerate() {
        assert!(
            key.pk.iter().any(|&b| b != 0) && key.sk.iter().any(|&b| b != 0),
            "ephemeral key at index {i} must not be the zero-value FalconSigner \
             (empty public/private key bytes)"
        );
    }
}

// ── get_verifier / get_key / get_all_keys consistency ────────────────────

#[test]
fn get_verifier_commitment_matches_tree_root() {
    let secrets =
        Secrets::new(1, KEY_LIFETIME_DEFAULT * 2, KEY_LIFETIME_DEFAULT).expect("must succeed");
    let v = secrets.get_verifier();
    assert_eq!(v.key_lifetime, KEY_LIFETIME_DEFAULT);

    let root = secrets.signer_context.tree.root();
    assert!(
        !root.is_empty(),
        "non-empty MSS must produce a non-empty root"
    );
    assert!(
        v.commitment.iter().any(|&b| b != 0),
        "commitment must be non-zero for a non-empty MSS"
    );
    assert_eq!(
        &v.commitment[..root.len()],
        root.as_slice(),
        "verifier.commitment must equal tree.root()"
    );
}

#[test]
fn get_key_finds_each_round_and_floors_within_lifetime() {
    let secrets =
        Secrets::new(1, KEY_LIFETIME_DEFAULT * 3, KEY_LIFETIME_DEFAULT).expect("must succeed");
    let pairs = secrets.get_all_keys();
    assert_eq!(pairs.len(), 3);

    // Exact-aligned round returns the owning key.
    for pair in &pairs {
        let key = secrets
            .get_key(pair.round)
            .expect("must find key for owned round");
        assert_eq!(key.pk, pair.key.k);
    }

    // Any round inside a key's lifetime window floors to that key —
    // matches Go's `firstRoundInKeyLifetime`-then-index semantics.
    let mid_round = KEY_LIFETIME_DEFAULT + 1;
    let mid_key = secrets
        .get_key(mid_round)
        .expect("rounds inside a key lifetime must resolve to the floor key");
    assert_eq!(
        mid_key.pk, pairs[0].key.k,
        "round {mid_round} should map to the round-{} key",
        KEY_LIFETIME_DEFAULT
    );

    // Round 0 is before the first valid one.
    assert!(secrets.get_key(0).is_none());

    // Round past the end of the participation window returns None.
    assert!(
        secrets.get_key(KEY_LIFETIME_DEFAULT * 10).is_none(),
        "rounds past last_valid must return None"
    );
}
