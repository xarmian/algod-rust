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

//! The signature-scheme table of `algokey salted` — go v5.1.2-stable's
//! `cmd/algokey/salted_scheme.go` (`sigSchemeOps`, `sigSchemeOpsByScheme`,
//! `parseSigScheme`, `formatSigScheme`, the entropy -> seed -> key derivation).

use algo_consensus_crypto::mldsa::{
    mldsa_public_key, mldsa_sign, MlDsaParameterSet, MLDSA_SEED_SIZE,
};
use algo_types::{
    canonical_address_salt, SIG_SCHEME_ED25519, SIG_SCHEME_FALCON1024, SIG_SCHEME_FALCON512,
    SIG_SCHEME_MLDSA44, SIG_SCHEME_MLDSA65, SIG_SCHEME_MLDSA87,
};
use sha2::{Digest, Sha512_256};

use super::key::{SaltedPublicMaterial, SaltedSigningMaterial};
use super::{go_quote_bytes, ERR_SALTED_KEY_MALFORMED, ERR_SIG_SCHEME_NOT_SUPPORTED};

/// go's `sigSchemeNames`: the long names of the schemes.
const SIG_SCHEME_NAMES: [([u8; 2], &str); 6] = [
    (SIG_SCHEME_FALCON1024, "falcon-1024"),
    (SIG_SCHEME_FALCON512, "falcon-512"),
    (SIG_SCHEME_ED25519, "ed25519"),
    (SIG_SCHEME_MLDSA44, "ml-dsa-44"),
    (SIG_SCHEME_MLDSA65, "ml-dsa-65"),
    (SIG_SCHEME_MLDSA87, "ml-dsa-87"),
];

/// `protocol.PostQuantumKey` — the domain prefix of the key-seed hash.
const POST_QUANTUM_KEY: &[u8] = b"PQK";

/// Every scheme in go's `sigSchemeOpsByScheme`.
#[cfg(test)]
pub const REGISTERED_SCHEMES: [[u8; 2]; 6] = [
    SIG_SCHEME_FALCON1024,
    SIG_SCHEME_FALCON512,
    SIG_SCHEME_ED25519,
    SIG_SCHEME_MLDSA44,
    SIG_SCHEME_MLDSA65,
    SIG_SCHEME_MLDSA87,
];

/// go's `sigSchemeOps` implementations (`falcon1024Ops`, `falcon512Ops`,
/// `ed25519Ops`, `mldsaOps`). An ML-DSA private key is the 32-byte FIPS 204 key
/// generation seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigSchemeOps {
    Falcon1024,
    Falcon512,
    Ed25519,
    MlDsa(MlDsaParameterSet),
}

/// `sigSchemeOpsByScheme[scheme]`.
pub fn ops_for(scheme: [u8; 2]) -> Option<SigSchemeOps> {
    match scheme {
        SIG_SCHEME_FALCON1024 => Some(SigSchemeOps::Falcon1024),
        SIG_SCHEME_FALCON512 => Some(SigSchemeOps::Falcon512),
        SIG_SCHEME_ED25519 => Some(SigSchemeOps::Ed25519),
        SIG_SCHEME_MLDSA44 => Some(SigSchemeOps::MlDsa(MlDsaParameterSet::MlDsa44)),
        SIG_SCHEME_MLDSA65 => Some(SigSchemeOps::MlDsa(MlDsaParameterSet::MlDsa65)),
        SIG_SCHEME_MLDSA87 => Some(SigSchemeOps::MlDsa(MlDsaParameterSet::MlDsa87)),
        _ => None,
    }
}

/// `fmt.Errorf("%w: %q", transactions.ErrSigSchemeNotSupported, scheme)`.
pub fn scheme_not_supported(scheme: &[u8]) -> String {
    format!("{ERR_SIG_SCHEME_NOT_SUPPORTED}: {}", go_quote_bytes(scheme))
}

/// go's `parseSigScheme`: the trimmed value is matched against the long names
/// case-insensitively, otherwise it must be the raw two-byte tag.
pub fn parse_sig_scheme(value: &str) -> Result<[u8; 2], String> {
    // strings.TrimSpace: Unicode White_Space.
    let value = value.trim();
    // strings.EqualFold also folds U+017F to `s`; no name has a `k`, the other
    // letter with a non-ASCII case variant.
    let folded = value.replace('\u{17f}', "s");
    for (scheme, name) in SIG_SCHEME_NAMES {
        if folded.eq_ignore_ascii_case(name) {
            return Ok(scheme);
        }
    }
    let bytes = value.as_bytes();
    if bytes.len() != 2 {
        return Err(scheme_not_supported(bytes));
    }
    Ok([bytes[0], bytes[1]])
}

/// go's `formatSigScheme`: the registered name, else the raw tag.
pub fn format_sig_scheme(scheme: &[u8; 2]) -> String {
    match SIG_SCHEME_NAMES.iter().find(|(s, _)| s == scheme) {
        Some((_, name)) => name.to_string(),
        None => String::from_utf8_lossy(scheme).to_string(),
    }
}

/// go's `deriveSigSchemeKeySeed`: `Hash(PostQuantumKey || scheme || entropy)`
/// (SHA-512/256).
pub fn derive_sig_scheme_key_seed(scheme: [u8; 2], entropy: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha512_256::new();
    hasher.update(POST_QUANTUM_KEY);
    hasher.update(scheme);
    hasher.update(entropy);
    hasher.finalize().into()
}

/// go's `deriveSaltedSigningMaterialFromEntropy`.
pub fn derive_salted_signing_material_from_entropy(
    scheme: [u8; 2],
    entropy: &[u8; 32],
) -> Result<SaltedSigningMaterial, String> {
    let ops = ops_for(scheme).ok_or_else(|| scheme_not_supported(&scheme))?;
    ops.derive_signing(derive_sig_scheme_key_seed(scheme, entropy))
}

/// go's `generateSaltedSigningMaterial`, with the entropy source injected
/// (go's `crypto.RNG`): `rng` is called once to fill 32 bytes.
pub fn generate_salted_signing_material_with(
    scheme: [u8; 2],
    rng: impl FnOnce(&mut [u8]),
) -> Result<([u8; 32], SaltedSigningMaterial), String> {
    let mut entropy = [0u8; 32];
    rng(&mut entropy);
    let signing = derive_salted_signing_material_from_entropy(scheme, &entropy)?;
    Ok((entropy, signing))
}

/// go's `generateSaltedSigningMaterial(scheme, crypto.SystemRNG)`.
pub fn generate_salted_signing_material(
    scheme: [u8; 2],
) -> Result<([u8; 32], SaltedSigningMaterial), String> {
    generate_salted_signing_material_with(scheme, |buf| buf.copy_from_slice(&system_entropy()))
}

/// go's `crypto.SystemRNG`.
fn system_entropy() -> [u8; 32] {
    use rand::TryRng;
    let mut entropy = [0u8; 32];
    rand::rngs::SysRng
        .try_fill_bytes(&mut entropy)
        .expect("system entropy");
    entropy
}

fn derive_material(
    scheme: [u8; 2],
    public_key: Vec<u8>,
    private_key: Vec<u8>,
) -> Result<SaltedSigningMaterial, String> {
    let (salt, _addr) = canonical_address_salt(scheme, &public_key)
        .ok_or_else(|| "no canonical address salt exists for this public key".to_string())?;
    Ok(SaltedSigningMaterial {
        public: SaltedPublicMaterial {
            scheme,
            salt,
            public_key,
        },
        private_key,
    })
}

fn wrong_private_key_size(got: usize, want: usize) -> String {
    format!("{ERR_SALTED_KEY_MALFORMED}: got private key size {got}, want {want}")
}

impl SigSchemeOps {
    /// `deriveSigning(seed)`.
    pub fn derive_signing(self, seed: [u8; 32]) -> Result<SaltedSigningMaterial, String> {
        match self {
            SigSchemeOps::Falcon1024 => {
                let (public_key, private_key) =
                    algo_falcon::falcon_keygen(&seed).map_err(|e| e.to_string())?;
                derive_material(SIG_SCHEME_FALCON1024, public_key, private_key)
            }
            SigSchemeOps::Falcon512 => {
                let (public_key, private_key) =
                    algo_falcon::falcon512_keygen(&seed).map_err(|e| e.to_string())?;
                derive_material(SIG_SCHEME_FALCON512, public_key, private_key)
            }
            SigSchemeOps::Ed25519 => {
                // libsodium's crypto_sign_seed_keypair: sk = seed || pk.
                let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
                let public_key = signing.verifying_key().to_bytes().to_vec();
                let mut private_key = seed.to_vec();
                private_key.extend_from_slice(&public_key);
                derive_material(SIG_SCHEME_ED25519, public_key, private_key)
            }
            SigSchemeOps::MlDsa(params) => {
                let scheme = match params {
                    MlDsaParameterSet::MlDsa44 => SIG_SCHEME_MLDSA44,
                    MlDsaParameterSet::MlDsa65 => SIG_SCHEME_MLDSA65,
                    MlDsaParameterSet::MlDsa87 => SIG_SCHEME_MLDSA87,
                };
                derive_material(scheme, mldsa_public_key(params, &seed), seed.to_vec())
            }
        }
    }

    /// `publicKeySize()`.
    pub fn public_key_size(self) -> usize {
        match self {
            SigSchemeOps::Falcon1024 => algo_falcon::FALCON_DET1024_PUBKEY_SIZE,
            SigSchemeOps::Falcon512 => algo_falcon::FALCON_DET512_PUBKEY_SIZE,
            SigSchemeOps::Ed25519 => 32,
            SigSchemeOps::MlDsa(params) => params.public_key_size(),
        }
    }

    /// `privateKeySize()`.
    pub fn private_key_size(self) -> usize {
        match self {
            SigSchemeOps::Falcon1024 => algo_falcon::FALCON_DET1024_PRIVKEY_SIZE,
            SigSchemeOps::Falcon512 => algo_falcon::FALCON_DET512_PRIVKEY_SIZE,
            SigSchemeOps::Ed25519 => 64,
            SigSchemeOps::MlDsa(_) => MLDSA_SEED_SIZE,
        }
    }

    /// `sign(privateKey, message)`; `message` is the hash representation
    /// (`HashRep(message)`: domain prefix followed by the encoding).
    pub fn sign(self, private_key: &[u8], message: &[u8]) -> Result<Vec<u8>, String> {
        if private_key.len() != self.private_key_size() {
            return Err(wrong_private_key_size(
                private_key.len(),
                self.private_key_size(),
            ));
        }
        match self {
            SigSchemeOps::Falcon1024 => {
                algo_falcon::falcon_sign(private_key, message).map_err(|e| e.to_string())
            }
            SigSchemeOps::Falcon512 => {
                algo_falcon::falcon512_sign(private_key, message).map_err(|e| e.to_string())
            }
            SigSchemeOps::Ed25519 => {
                // The key pair is derived from the seed: a signature made with a
                // corrupted copy of the public key, which `private_key` also
                // holds, can leak the private key.
                use ed25519_dalek::Signer;
                let seed = private_key[..32].try_into().expect("size checked");
                let signing = ed25519_dalek::SigningKey::from_bytes(seed);
                Ok(signing.sign(message).to_bytes().to_vec())
            }
            SigSchemeOps::MlDsa(params) => {
                // Hedged, as FIPS 204 recommends: every signature is different.
                let seed = private_key.try_into().expect("size checked");
                Ok(mldsa_sign(params, seed, message, &system_entropy()))
            }
        }
    }
}
