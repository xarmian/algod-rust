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

//! ML-DSA (FIPS 204) for the `m4` / `m6` / `m8` account authorization schemes,
//! mirroring go-algorand v5.1.2's `crypto/mldsa.go` (`verifyMLDSA`) and Go's
//! `crypto/mldsa`: pure ML-DSA with an empty context over the raw to-be-signed
//! bytes (`crypto.HashRep(message)`).
//!
//! The arithmetic is the `ml-dsa` crate's, which answers only yes or no. go
//! reports *why* a signature is refused, and that text reaches clients, so the
//! one distinction go makes (a hint that does not decode against everything
//! else) is taken here, from a port of Go's `hintDecode`.

use ml_dsa::signature::Keypair;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, KeyExport, MlDsa44, MlDsa65, MlDsa87, MlDsaParams,
    Signature, SigningKey, VerifyingKey,
};

use crate::sig_scheme::SigVerifyError;

/// The seed an ML-DSA private key is stored as (Go: `mldsa.PrivateKeySize`).
pub const MLDSA_SEED_SIZE: usize = 32;

/// An ML-DSA parameter set (Go: `mldsa.Parameters`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlDsaParameterSet {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl MlDsaParameterSet {
    /// go's `Parameters.String()`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// go's `Parameters.PublicKeySize()`.
    pub const fn public_key_size(self) -> usize {
        use algo_types::go_msgp as g;
        match self {
            Self::MlDsa44 => g::MLDSA44_PUBLIC_KEY_SIZE,
            Self::MlDsa65 => g::MLDSA65_PUBLIC_KEY_SIZE,
            Self::MlDsa87 => g::MLDSA87_PUBLIC_KEY_SIZE,
        }
    }

    /// go's `Parameters.SignatureSize()`.
    pub const fn signature_size(self) -> usize {
        use algo_types::go_msgp as g;
        match self {
            Self::MlDsa44 => g::MLDSA44_SIGNATURE_SIZE,
            Self::MlDsa65 => g::MLDSA65_SIGNATURE_SIZE,
            Self::MlDsa87 => g::MLDSA87_SIGNATURE_SIZE,
        }
    }

    /// FIPS 204's ω and k: the hint is the signature's last ω + k bytes.
    const fn hint_size(self) -> (usize, usize) {
        match self {
            Self::MlDsa44 => (80, 4),
            Self::MlDsa65 => (55, 6),
            Self::MlDsa87 => (75, 8),
        }
    }
}

/// go's `verifyMLDSA`: checks a pure ML-DSA signature of the raw to-be-signed
/// `message` bytes under an empty context. The signature's length is checked
/// first, then the key's; every correctly sized key decodes.
pub fn verify_mldsa(
    params: MlDsaParameterSet,
    message: &[u8],
    public_key: &[u8],
    signature: &[u8],
) -> Result<(), SigVerifyError> {
    let scheme = params.name();
    if signature.len() != params.signature_size() {
        return Err(SigVerifyError::SignatureSize {
            scheme,
            got: signature.len(),
            want: params.signature_size(),
        });
    }
    let rejected = |reason| SigVerifyError::Rejected { scheme, reason };
    if public_key.len() != params.public_key_size() {
        return Err(rejected("mldsa: invalid public key length"));
    }
    let (omega, k) = params.hint_size();
    if !hint_decodes(&signature[signature.len() - omega - k..], omega) {
        return Err(rejected("mldsa: invalid signature encoding"));
    }
    let valid = match params {
        MlDsaParameterSet::MlDsa44 => verify_with::<MlDsa44>(message, public_key, signature),
        MlDsaParameterSet::MlDsa65 => verify_with::<MlDsa65>(message, public_key, signature),
        MlDsaParameterSet::MlDsa87 => verify_with::<MlDsa87>(message, public_key, signature),
    };
    if valid {
        Ok(())
    } else {
        Err(rejected("mldsa: invalid signature"))
    }
}

fn verify_with<P: MlDsaParams>(message: &[u8], public_key: &[u8], signature: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        EncodedVerifyingKey::<P>::try_from(public_key),
        EncodedSignature::<P>::try_from(signature),
    ) else {
        return false;
    };
    // `None`: z out of bounds (the hint has decoded), the same error in go as a
    // challenge mismatch.
    Signature::<P>::decode(&sig)
        .is_some_and(|sig| VerifyingKey::<P>::decode(&pk).verify_with_context(message, &[], &sig))
}

/// Go's `hintDecode` (`crypto/internal/fips140/mldsa`, FIPS 204 Algorithm 21),
/// keeping only the verdict: `hint` is ω indices, then k cumulative limits.
fn hint_decodes(hint: &[u8], omega: usize) -> bool {
    let (indices, limits) = hint.split_at(omega);
    let mut start = 0usize;
    for &limit in limits {
        let limit = usize::from(limit);
        if limit < start || limit > omega {
            return false;
        }
        // strictly increasing within one polynomial
        if indices[start..limit].windows(2).any(|w| w[0] >= w[1]) {
            return false;
        }
        start = limit;
    }
    indices[start..].iter().all(|&b| b == 0)
}

/// The encoded public key of the private key `seed` (Go: `mldsa.NewPrivateKey`
/// then `PublicKey().Bytes()`).
pub fn mldsa_public_key(params: MlDsaParameterSet, seed: &[u8; MLDSA_SEED_SIZE]) -> Vec<u8> {
    fn go<P: MlDsaParams>(seed: &[u8; MLDSA_SEED_SIZE]) -> Vec<u8> {
        SigningKey::<P>::from_seed(&(*seed).into())
            .verifying_key()
            .to_bytes()
            .to_vec()
    }
    match params {
        MlDsaParameterSet::MlDsa44 => go::<MlDsa44>(seed),
        MlDsaParameterSet::MlDsa65 => go::<MlDsa65>(seed),
        MlDsaParameterSet::MlDsa87 => go::<MlDsa87>(seed),
    }
}

/// A pure ML-DSA signature of `message` under an empty context. `rnd` is FIPS
/// 204's per-signature randomness: all zero gives the deterministic variant
/// (Go: `SignDeterministic`), fresh random bytes the hedged one (Go: `Sign`).
pub fn mldsa_sign(
    params: MlDsaParameterSet,
    seed: &[u8; MLDSA_SEED_SIZE],
    message: &[u8],
    rnd: &[u8; 32],
) -> Vec<u8> {
    sign_with_context(params, seed, message, &[], rnd)
}

/// `ctx` must be at most 255 bytes, as FIPS 204 requires.
fn sign_with_context(
    params: MlDsaParameterSet,
    seed: &[u8; MLDSA_SEED_SIZE],
    message: &[u8],
    ctx: &[u8],
    rnd: &[u8; 32],
) -> Vec<u8> {
    fn go<P: MlDsaParams>(seed: &[u8; 32], mp: &[&[u8]], rnd: &[u8; 32]) -> Vec<u8> {
        SigningKey::<P>::from_seed(&(*seed).into())
            .expanded_key()
            .sign_internal(mp, &(*rnd).into())
            .encode()
            .to_vec()
    }
    // FIPS 204 Algorithm 2: M' = 0 (pure) || len(ctx) || ctx || M
    let ctx_len = u8::try_from(ctx.len()).expect("an ML-DSA context is at most 255 bytes");
    let mp: [&[u8]; 3] = [&[0, ctx_len], ctx, message];
    match params {
        MlDsaParameterSet::MlDsa44 => go::<MlDsa44>(seed, &mp, rnd),
        MlDsaParameterSet::MlDsa65 => go::<MlDsa65>(seed, &mp, rnd),
        MlDsaParameterSet::MlDsa87 => go::<MlDsa87>(seed, &mp, rnd),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    const ALL: [MlDsaParameterSet; 3] = [
        MlDsaParameterSet::MlDsa44,
        MlDsaParameterSet::MlDsa65,
        MlDsaParameterSet::MlDsa87,
    ];
    const DETERMINISTIC: [u8; 32] = [0; 32];

    /// go's `mldsaTestKey` seed.
    fn seed(first: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        s[0] = first;
        s
    }

    /// go's `HashRep(TestingHashable{data})`: `protocol.TestHashable` is "TE".
    fn hash_rep(data: &[u8]) -> Vec<u8> {
        [b"TE", data].concat()
    }

    /// go's `TestMLDSAKnownAnswer`: one deterministic signature per parameter
    /// set, pinned to OpenSSL's output (hashes copied from go's test).
    #[test]
    fn mldsa_known_answer() {
        let want = [
            (
                "9f107644c1084526af3bc8098680b05499a2325a644e388fb4f970e058d19d46",
                "dba3e63cdbb8b4cfa6394678b35dd8d736245ae2f26fdb6cdf7f371df94eacff",
            ),
            (
                "d666806e11cee19a7c989f7445f90dd419cf4d2d51db8c0fdb4c0f0a542238c9",
                "d8ea13edcd9ef0106b242c735c92b0e379279d5cf39d4ef3eeec4a5155a8f1b7",
            ),
            (
                "91dc389cfaa01470b7f66eee45a4ae9026d154817c754dfe22298b3fa241ffcd",
                "06fcd3ed2f8a956fdfe50715fde2fb4b0763e2cf88bcccb811700ee8bdecb08b",
            ),
        ];
        let msg = hash_rep(b"algorand ml-dsa known answer");
        let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
        for (params, (want_pk, want_sig)) in ALL.into_iter().zip(want) {
            let pk = mldsa_public_key(params, &seed);
            let sig = mldsa_sign(params, &seed, &msg, &DETERMINISTIC);
            assert_eq!(hex::encode(Sha256::digest(&pk)), want_pk, "{params:?}");
            assert_eq!(hex::encode(Sha256::digest(&sig)), want_sig, "{params:?}");
            verify_mldsa(params, &msg, &pk, &sig).unwrap();
        }
    }

    /// go's `TestSigSchemeVerifierMLDSA`: the verifiers accept a pure signature
    /// of `HashRep(message)` with an empty context, and nothing else.
    #[test]
    fn sig_scheme_verifier_mldsa() {
        let data = b"signature scheme verifier round trip";
        let msg = hash_rep(data);
        for params in ALL {
            let mut pk = mldsa_public_key(params, &seed(1));
            let mut sig = mldsa_sign(params, &seed(1), &msg, &DETERMINISTIC);
            assert_eq!(pk.len(), params.public_key_size());
            assert_eq!(sig.len(), params.signature_size());
            verify_mldsa(params, &msg, &pk, &sig).unwrap();

            // Hedged signatures of the same message differ, and all verify.
            let hedged = mldsa_sign(params, &seed(1), &msg, &[0x5a; 32]);
            assert_ne!(sig, hedged);
            verify_mldsa(params, &msg, &pk, &hedged).unwrap();

            // Every refusal wraps go's `ErrSigInvalid` with the scheme's name.
            let invalid = |msg: &[u8], pk: &[u8], sig: &[u8], why: &str| {
                let e = verify_mldsa(params, msg, pk, sig)
                    .expect_err(why)
                    .to_string();
                let want = format!("{} invalid signature: ", params.name());
                assert!(e.starts_with(&want), "{why}: {e}");
            };

            // Wrong sizes.
            invalid(&msg, &[], &sig, "no key");
            invalid(&msg, &pk[..pk.len() - 1], &sig, "short key");
            invalid(&msg, &[&pk[..], &[0]].concat(), &sig, "long key");
            invalid(&msg, &pk, &[], "no signature");
            invalid(&msg, &pk, &sig[..sig.len() - 1], "short signature");
            invalid(&msg, &pk, &[&sig[..], &[0]].concat(), "long signature");

            // Wrong message or key.
            invalid(&hash_rep(b"wrong message"), &pk, &sig, "wrong message");
            let other = mldsa_public_key(params, &seed(2));
            invalid(&msg, &other, &sig, "wrong key");

            // Flipped bits at the start, middle and end of the key and the
            // signature.
            for i in [0, pk.len() / 2, pk.len() - 1] {
                pk[i] ^= 1;
                invalid(&msg, &pk, &sig, "flipped key bit");
                pk[i] ^= 1;
            }
            for i in [0, sig.len() / 2, sig.len() - 1] {
                sig[i] ^= 1;
                invalid(&msg, &pk, &sig, "flipped signature bit");
                sig[i] ^= 1;
            }
            verify_mldsa(params, &msg, &pk, &sig).unwrap();

            // A signature of the bare data, or under a context, does not verify.
            let bare = mldsa_sign(params, &seed(1), data, &DETERMINISTIC);
            invalid(&msg, &pk, &bare, "bare data");
            let ctx = sign_with_context(params, &seed(1), &msg, b"algorand", &DETERMINISTIC);
            invalid(&msg, &pk, &ctx, "non-empty context");
        }
    }

    /// go's `hintDecode`: a cumulative limit above ω, or below the one before.
    #[test]
    fn hint_limits() {
        let set = MlDsaParameterSet::MlDsa44;
        for limits in [[0, 0, 0, 81], [0, 1, 0, 1]] {
            let mut sig = vec![0u8; set.signature_size()];
            let at = sig.len() - 4;
            sig[at..].copy_from_slice(&limits);
            let e = verify_mldsa(set, b"m", &vec![0; set.public_key_size()], &sig).unwrap_err();
            assert_eq!(
                e.to_string(),
                "ML-DSA-44 invalid signature: mldsa: invalid signature encoding"
            );
        }
    }

    /// go checks the signature's length before the key's.
    #[test]
    fn the_signature_length_is_checked_first() {
        let e = verify_mldsa(MlDsaParameterSet::MlDsa44, b"m", &[], &[1]).unwrap_err();
        assert_eq!(
            e.to_string(),
            "ML-DSA-44 invalid signature: signature size 1, want 2420"
        );
    }
}
