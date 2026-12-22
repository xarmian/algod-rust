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

//! # ed25519 malleability-acceptance ruleset (issue #1136)
//!
//! go-algorand's single-signature ed25519 verify (`ed25519Verify`,
//! `crypto/curve25519.go`) does **not** call libsodium's plain
//! `crypto_sign_ed25519_verify_detached`. It deliberately calls
//! `crypto_sign_ed25519_bv_compatible_verify_detached` instead, so that
//! single-signature verification always agrees with go-algorand's batch
//! verifier on the same signature -- avoiding a class of fork risk where
//! two conforming nodes could disagree on whether a maliciously-crafted
//! signature is valid.
//!
//! `bv_compatible` differs from `ed25519_dalek::Verifier::verify()`'s
//! default (RFC 8032-ish, "cofactorless") ruleset in three ways, confirmed
//! by porting go-algorand's `TestBatchVerifierTamingEdDSAsEdgeCases` /
//! `TestBatchVerifierEd25519ConsensusTestData` / `TestBatchVerifierLibsodiumTestData`
//! / `TestBatchVerifierFilippoVectors` vectors (`crypto/gobatchverifier_test.go`)
//! through the verify path of transactions (`bv_compatible_vectors` in
//! algo-validate's `signature.rs`):
//!
//! 1. **Cofactored vs. cofactorless verification equation.** `bv_compatible`
//!    checks `[8][s]B == [8]R + [8][h]A'` (multiplying the *difference* by
//!    the curve's cofactor, 8, before comparing to the identity element).
//!    `ed25519_dalek::verify()` checks the stricter `[s]B == R + [h]A'`
//!    with no cofactor multiplication. This means some signatures with a
//!    torsion (small-order) component in `R` or `A` that go-algorand's
//!    verify (and its batch verifier) **accepts** are **rejected** by
//!    `ed25519_dalek::verify()` -- see "Taming the many EdDSAs" (Appendix
//!    C) vectors #3-#6, all `expectedFail: false` under go's criteria
//!    despite `S*B != R + h*A`.
//! 2. **Small-order public key (`A`) rejection.** `bv_compatible` explicitly
//!    rejects a small-order `A` (`ge25519_has_small_order(pk)`), which
//!    `ed25519_dalek::verify()` does not check at all (only its
//!    `verify_strict()` does, and that method keeps the *stricter*
//!    cofactorless equation from point 1, so it does not reproduce
//!    `bv_compatible` either).
//! 3. **Non-canonical point encoding.** `bv_compatible` rejects a
//!    non-canonically-encoded `A` (`ge25519_is_canonical_vartime(pk)`).
//!    `ed25519_dalek::VerifyingKey::from_bytes` explicitly follows ZIP-215
//!    decompression rules and accepts (mod-`p`-reduces) non-canonical `A`
//!    encodings -- see its doc comment.
//!
//! Neither `ed25519_dalek::verify()` nor `verify_strict()` reproduces this
//! ruleset, so [`ed25519_bv_compatible_verify`] implements it directly
//! against `curve25519-dalek` primitives (the same crate `ed25519-dalek`
//! itself builds on) and is used at every ed25519 signature-check call site
//! -- the `ed25519verify` opcodes, single-sig, multisig subsigs, LogicSig delegated sig,
//! and heartbeat proofs -- so single-signature verification in algod-rust
//! matches go-algorand's `ed25519Verify` bit-for-bit on the full ported
//! vector corpus, closing the fork-risk gap described in issue #1136.

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use sha2::{Digest, Sha512};

/// Whether the 32-byte compressed Edwards point `b`, which the caller has
/// already decompressed successfully, is its own canonical encoding, i.e.
/// `decompress(b).compress() == b`, without the two field inversions of
/// actually recompressing (issue #2345, ~2.4 us each).
///
/// Recompression reproduces `b` unless (a) the y coordinate is not reduced
/// (`y >= p = 2^255 - 19`, which decompression accepts and reduces), or (b)
/// the sign bit is set while x is zero (x = 0 has no odd root, so the sign is
/// lost). x is zero only for `y = 1` and `y = p - 1` (`x^2 = (y^2-1)/(dy^2+1)`).
/// `byte_level_canonical_point_check_equals_the_recompress_check` pins this
/// against the recompress check over both sides of the `p` boundary.
fn is_canonical_point_encoding(b: &[u8; 32]) -> bool {
    let sign_set = b[31] & 0x80 != 0;
    let mut y = *b;
    y[31] &= 0x7F;
    // y >= p: top byte 0x7F, bytes 1..=30 all 0xFF, low byte >= 0xED.
    if y[31] == 0x7F && y[1..31].iter().all(|&v| v == 0xFF) && y[0] >= 0xED {
        return false;
    }
    if sign_set {
        let y_is_one = y[0] == 1 && y[1..].iter().all(|&v| v == 0);
        let y_is_p_minus_1 = y[0] == 0xEC && y[1..31].iter().all(|&v| v == 0xFF) && y[31] == 0x7F;
        if y_is_one || y_is_p_minus_1 {
            return false;
        }
    }
    true
}

/// Verify a raw ed25519 signature against libsodium's `bv_compatible`
/// malleability-acceptance ruleset, matching go-algorand's `ed25519Verify`
/// (`crypto/curve25519.go`, which calls
/// `crypto_sign_ed25519_bv_compatible_verify_detached` rather than plain
/// verification). See this module's doc comment for the full rationale and
/// the exact rules this diverges from `ed25519_dalek::Verifier::verify()`
/// on (issue #1136). Every ed25519 signature check of a transaction, a
/// heartbeat or a program uses it, mirroring go's
/// `crypto/libsodium-fork/src/libsodium/crypto_sign/ed25519/ref10/
/// open_bv_compat.c`'s `_crypto_sign_ed25519_bv_compatible_verify_detached`
/// step for step:
///
/// 1. reject a non-canonical `S` (`s >= L`);
/// 2. reject a non-canonically-encoded `R` (or one that doesn't decode to a
///    valid curve point at all);
/// 3. reject a non-canonically-encoded `A`, and reject a canonical but
///    small-order `A` (this is the check `ed25519_dalek::verify()` doesn't
///    perform at all, and `verify_strict()` only performs alongside a
///    *different*, stricter verification equation -- see point 4);
/// 4. compute `h = SHA512(R || A || M) mod L`, then accept iff
///    `[8]([s]B - [h]A' - R)` is the identity element -- the *cofactored*
///    verification equation, not `ed25519_dalek`'s cofactorless
///    `[s]B == R + [h]A'`.
#[allow(non_snake_case)]
pub fn ed25519_bv_compatible_verify(pk_bytes: &[u8; 32], msg: &[u8], sig_bytes: &[u8; 64]) -> bool {
    let mut r_bytes = [0u8; 32];
    r_bytes.copy_from_slice(&sig_bytes[0..32]);
    let mut s_bytes = [0u8; 32];
    s_bytes.copy_from_slice(&sig_bytes[32..64]);

    // 1. Canonical S: 0 <= s < L.
    let s_scalar = match Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes)) {
        Some(s) => s,
        None => return false,
    };

    // 2. R must decode to a valid curve point AND be canonically encoded
    // (re-compressing the decoded point must reproduce the original bytes).
    let R = match CompressedEdwardsY(r_bytes).decompress() {
        Some(p) => p,
        None => return false,
    };
    if !is_canonical_point_encoding(&r_bytes) {
        return false;
    }

    // 3. A must decode to a valid curve point, be canonically encoded, and
    // NOT have small order (this small-order rejection is the bv_compatible-
    // specific check absent from ed25519_dalek's default `verify()`).
    let A = match CompressedEdwardsY(*pk_bytes).decompress() {
        Some(p) => p,
        None => return false,
    };
    if !is_canonical_point_encoding(pk_bytes) || A.is_small_order() {
        return false;
    }

    // 4. h = SHA512(R || A || M) mod L.
    let mut hasher = Sha512::new();
    Digest::update(&mut hasher, r_bytes);
    Digest::update(&mut hasher, pk_bytes);
    Digest::update(&mut hasher, msg);
    let h_wide: [u8; 64] = Digest::finalize(hasher).into();
    let h = Scalar::from_bytes_mod_order_wide(&h_wide);

    // Cofactored check: [8]([s]B - [h]A' - R) == identity.
    let r_calc = EdwardsPoint::vartime_double_scalar_mul_basepoint(&(-h), &A, &s_scalar);
    (r_calc - R).mul_by_cofactor().is_identity()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Issue #2345: the byte-level canonical-encoding test replaces the
    /// decompress-then-recompress check (two field inversions, ~2.4 us each)
    /// of `ed25519_bv_compatible_verify`. It must accept exactly the encodings
    /// the old check accepted: every y near 0 and near p (both sides of the
    /// `y >= p` boundary), both sign bits, plus random encodings.
    #[test]
    fn byte_level_canonical_point_check_equals_the_recompress_check() {
        use curve25519_dalek::edwards::CompressedEdwardsY;
        let old = |b: &[u8; 32]| -> bool {
            CompressedEdwardsY(*b)
                .decompress()
                .is_some_and(|p| p.compress().0 == *b)
        };
        let new = |b: &[u8; 32]| -> bool {
            CompressedEdwardsY(*b).decompress().is_some() && is_canonical_point_encoding(b)
        };
        // y = p + k as a 255-bit little-endian integer, k in -40..=40, and y = k.
        let p_le = {
            let mut p = [0xFFu8; 32];
            p[0] = 0xED;
            p[31] = 0x7F;
            p
        };
        let add = |base: [u8; 32], delta: i32| -> Option<[u8; 32]> {
            let mut out = base;
            let mut carry: i32 = delta;
            for byte in out.iter_mut() {
                let v = *byte as i32 + carry;
                *byte = (v & 0xFF) as u8;
                carry = v >> 8;
                if carry == 0 {
                    break;
                }
            }
            (carry == 0 && out[31] < 0x80).then_some(out)
        };
        let mut cases = Vec::new();
        for delta in -40..=40 {
            if let Some(b) = add(p_le, delta) {
                cases.push(b);
            }
            if delta >= 0 {
                let mut z = [0u8; 32];
                z[0] = delta as u8;
                cases.push(z);
            }
        }
        let mut state = 0x1234_5678_9abc_def0u64;
        for _ in 0..3000 {
            let mut b = [0u8; 32];
            for byte in b.iter_mut() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = state as u8;
            }
            cases.push(b);
        }
        let mut accepted = 0;
        for mut b in cases {
            for sign in [0u8, 0x80] {
                b[31] = (b[31] & 0x7F) | sign;
                assert_eq!(new(&b), old(&b), "encoding {}", hex::encode(b));
                accepted += old(&b) as usize;
            }
        }
        assert!(accepted > 100, "the corpus must contain accepted encodings");
    }
}
