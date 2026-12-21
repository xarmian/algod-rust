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

//! Native post-quantum (Falcon-1024) account authorization wire types and
//! address derivation.
//!
//! Mirrors go-algorand v5.0.1-stable:
//! - `data/transactions/pqsig.go` (`SaltedKeySig`)
//! - `data/basics/salted_address.go` (`AddressSalt`, `pqAddressPreimage`, `PQAddress`, `CanonicalPQAddressSalt`)
//! - `data/transactions/logic/program.go` (`SKsigDelegatedProgram`, added by commit `ef838f4e9`)
//! - `protocol/hash.go` (`PostQuantumAddress = "PQA"`, `PostQuantumDelegatedProgram = "PQProgram"`)
//!
//! Scheme-specific signature verification (Falcon-1024) is NOT implemented
//! here — this module only carries the wire types and the deterministic
//! address-derivation hash. Verification wiring (group well-formedness,
//! pre-activation rejection, fee surcharge, in-place PQ/PQ-delegated-lsig
//! verification) lives in `algo-validate`.

use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use sha2::{Digest as Sha2Digest, Sha512_256};

use crate::Address;

/// Domain separation prefix for post-quantum address derivation
/// (`protocol.PostQuantumAddress = "PQA"`).
const PQA_HASH_PREFIX: &[u8] = b"PQA";

/// Domain separation prefix for post-quantum delegated LogicSig program
/// hashing (`protocol.PostQuantumDelegatedProgram = "PQProgram"`).
const PQ_DELEGATED_PROGRAM_HASH_PREFIX: &[u8] = b"PQProgram";

/// A 2-byte ASCII identifier of a post-quantum account authorization scheme
/// (Go: `protocol.PQScheme = [2]byte`). Only Falcon-1024 (`"f1"`) is
/// currently supported/enabled; the reserved-but-unwired Falcon-512
/// (`"f2"`) tag is a known scheme constant upstream but has no registered
/// verifier and is never enabled.
pub const SIG_SCHEME_FALCON1024: [u8; 2] = *b"f1";
/// `protocol.SigSchemeFalcon512` (`f5`): Falcon-512, deterministic signing profile.
pub const SIG_SCHEME_FALCON512: [u8; 2] = *b"f5";
/// `protocol.SigSchemeEd25519` (`ed`): Ed25519 with a salted-address profile.
pub const SIG_SCHEME_ED25519: [u8; 2] = *b"ed";
/// `protocol.SigSchemeMLDSA44` (`m4`): ML-DSA-44 (FIPS 204), pure, with an empty context.
pub const SIG_SCHEME_MLDSA44: [u8; 2] = *b"m4";
/// `protocol.SigSchemeMLDSA65` (`m6`): ML-DSA-65 (FIPS 204), pure, with an empty context.
pub const SIG_SCHEME_MLDSA65: [u8; 2] = *b"m6";
/// `protocol.SigSchemeMLDSA87` (`m8`): ML-DSA-87 (FIPS 204), pure, with an empty context.
pub const SIG_SCHEME_MLDSA87: [u8; 2] = *b"m8";
/// `protocol.SigSchemeLogicSig` (`ls`): a LogicSig account; the program takes the
/// place of the public key and its evaluation is the authorization.
pub const SIG_SCHEME_LOGIC_SIG: [u8; 2] = *b"ls";

/// A 1-byte salt that selects an address for a post-quantum public key when
/// deriving a 32-byte address; it is public and included in the address
/// derivation. Mirrors go's `basics.AddressSalt uint8`
/// (`data/basics/salted_address.go`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AddressSalt(pub u8);

impl Serialize for AddressSalt {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.0)
    }
}

impl<'de> Deserialize<'de> for AddressSalt {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(AddressSalt(u8::deserialize(deserializer)?))
    }
}

/// A post-quantum transaction authorization proof (Go: `transactions.SaltedKeySig`,
/// `data/transactions/pqsig.go`). Carried as the `pqsig` field on both
/// `SignedTransaction` and `LogicSig` (`Option<SaltedKeySig>`, matching this repo's
/// convention for optional nested-struct wire fields — `None` corresponds to
/// Go's `SaltedKeySig.Blank()`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SaltedKeySig {
    /// The PQ scheme tag (Go: `protocol.PQScheme`, `codec:"sch"`).
    #[serde(rename = "sch", default, skip_serializing_if = "is_zero_scheme")]
    pub scheme: [u8; 2],

    /// The salt used in PQ address derivation (`codec:"slt"`).
    #[serde(rename = "slt", default, skip_serializing_if = "is_zero_salt")]
    pub salt: AddressSalt,

    /// The PQ public key (`codec:"pk"`).
    #[serde(rename = "pk", default, skip_serializing_if = "bytebuf_is_empty")]
    pub public_key: ByteBuf,

    /// The PQ signature (`codec:"sig"`).
    #[serde(rename = "sig", default, skip_serializing_if = "bytebuf_is_empty")]
    pub signature: ByteBuf,
}

fn is_zero_scheme(s: &[u8; 2]) -> bool {
    *s == [0u8; 2]
}

fn is_zero_salt(s: &AddressSalt) -> bool {
    s.0 == 0
}

fn bytebuf_is_empty(b: &ByteBuf) -> bool {
    b.as_slice().is_empty()
}

impl SaltedKeySig {
    /// Mirrors go's `SaltedKeySig.Blank()`: true when every field is at its zero
    /// value (no PQ authorization envelope present at all).
    pub fn blank(&self) -> bool {
        self.scheme == [0u8; 2]
            && self.salt.0 == 0
            && self.public_key.is_empty()
            && self.signature.is_empty()
    }

    /// Hand-rolled msgpack decode for the raw-reader paths (`POST
    /// /v2/transactions` decodes `SignedTransaction`/`LogicSig` this way, not
    /// through serde). Same wire shape as the serde derive: `sch` (2-byte
    /// bin), `slt` (uint8), `pk`/`sig` (bin); unknown keys are skipped.
    /// Without this arm `pqsig` fell into `skip_value` and every PQ-account
    /// transaction submitted over REST looked unsigned (issue #1960).
    pub fn decode_from_reader(rd: &mut &[u8]) -> Result<Self, algo_error::AlgoError> {
        let _session = crate::rmp_decode::decode_session();
        let mut s = Self::default();
        Self::decode_into(rd, &mut s)?;
        Ok(s)
    }

    /// Decode into an already decoded value, as go's generated `UnmarshalMsg`
    /// does (issue #2424): a repeated key decodes into the populated field.
    pub(crate) fn decode_into(rd: &mut &[u8], s: &mut Self) -> Result<(), algo_error::AlgoError> {
        let mut keys = crate::rmp_decode::struct_keys(rd, s, "transactions.SaltedKeySig")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"sch" => crate::rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut s.scheme)?,
                b"slt" => s.salt = AddressSalt(crate::rmp_decode::read_u8_val(rd)?),
                // go's `allocbound=maxSigSchemePublicKeySize()` / `maxSigSchemeSignatureSize()`.
                b"pk" => {
                    crate::rmp_decode::check_go_bytes_bound(
                        rd,
                        crate::rmp_decode::max_sig_scheme_public_key_size(),
                    )?;
                    s.public_key = crate::rmp_decode::read_bytes_as_bytebuf_go_compat(rd)?
                }
                b"sig" => {
                    crate::rmp_decode::check_go_bytes_bound(
                        rd,
                        crate::rmp_decode::max_sig_scheme_signature_size(),
                    )?;
                    s.signature = crate::rmp_decode::read_bytes_as_bytebuf_go_compat(rd)?
                }
                other => crate::rmp_decode::unknown_key(rd, other)?,
            }
        }
        Ok(())
    }

    /// Mirrors go's `SaltedKeySig.Address()`: the authorizer address derived from
    /// this SaltedKeySig's scheme, salt, and public key.
    pub fn address(&self) -> Address {
        salted_address(self.scheme, self.salt, &self.public_key)
    }
}

/// `SKsigDelegatedProgram{Addr, Program}` (Go: `data/transactions/logic/program.go`,
/// added by commit `ef838f4e9`) is what a PQ-delegated LogicSig signs: the
/// hash preimage `Addr || Program` under the `"PQProgram"` domain tag.
#[derive(Debug, Clone, PartialEq)]
pub struct SKsigDelegatedProgram {
    pub addr: Address,
    pub program: Vec<u8>,
}

impl SKsigDelegatedProgram {
    /// The raw bytes a PQ-delegated LogicSig's Falcon signature is computed
    /// over: `"PQProgram" || Addr || Program` (Go's `HashRep`, which prepends
    /// the `protocol.HashID` domain tag but does NOT hash — Falcon signs the
    /// tagged bytes directly; see `crypto.HashRep`/`FalconSigner.Sign`).
    pub fn to_be_signed(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(PQ_DELEGATED_PROGRAM_HASH_PREFIX.len() + 32 + self.program.len());
        out.extend_from_slice(PQ_DELEGATED_PROGRAM_HASH_PREFIX);
        out.extend_from_slice(&self.addr.0);
        out.extend_from_slice(&self.program);
        out
    }
}

/// Returns the address derived from a PQ signature scheme, an explicit salt,
/// and a scheme-canonical public key: `SHA512/256("PQA" || scheme || salt ||
/// pk)`. Mirrors go's `basics.PQAddress(scheme, salt, pk)`
/// (`data/basics/salted_address.go`).
pub fn salted_address(scheme: [u8; 2], salt: AddressSalt, pk: &[u8]) -> Address {
    let mut payload = Vec::with_capacity(2 + 1 + pk.len());
    payload.extend_from_slice(&scheme);
    payload.push(salt.0);
    payload.extend_from_slice(pk);

    let mut hasher = Sha512_256::new();
    hasher.update(PQA_HASH_PREFIX);
    hasher.update(&payload);
    let hash: [u8; 32] = hasher.finalize().into();
    Address(hash)
}

/// Returns the lowest salt (ascending `0..=255` scan) whose derived address
/// for a `scheme`/`publicKey` pair is `IsPQCompliant()` (not a valid
/// ed25519 curve point), and that address. Mirrors go's
/// `basics.CanonicalPQAddressSalt(scheme, publicKey)`
/// (`data/basics/salted_address.go`). Returns `None` in the (probability
/// ~2^-256) event that no compliant salt exists in range, matching
/// upstream's `errNoCanonicalPQAddressSalt`.
pub fn canonical_address_salt(
    scheme: [u8; 2],
    public_key: &[u8],
) -> Option<(AddressSalt, Address)> {
    for salt in 0..=u8::MAX {
        let addr = salted_address(scheme, AddressSalt(salt), public_key);
        if addr.is_off_ed25519_curve() {
            return Some((AddressSalt(salt), addr));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// go v5.1.2's `TestSigSchemes` (`protocol/sig_scheme_test.go`, #2543, #2800): every
    /// registered scheme's wire literal is printable ASCII and no two collide.
    #[test]
    fn sig_scheme_literals_are_printable_ascii_and_distinct() {
        let schemes = [
            SIG_SCHEME_ED25519,
            SIG_SCHEME_FALCON1024,
            SIG_SCHEME_FALCON512,
            SIG_SCHEME_MLDSA44,
            SIG_SCHEME_MLDSA65,
            SIG_SCHEME_MLDSA87,
            SIG_SCHEME_LOGIC_SIG,
        ];
        let mut seen = std::collections::HashSet::new();
        for scheme in schemes {
            for b in scheme {
                assert!(
                    (0x20..0x7f).contains(&b),
                    "{scheme:?} must be printable ASCII"
                );
            }
            assert!(seen.insert(scheme), "{scheme:?} is repeated");
        }
    }

    #[test]
    fn pqsig_blank_matches_default() {
        assert!(SaltedKeySig::default().blank());
    }

    #[test]
    fn pqsig_nonblank_when_any_field_set() {
        let sig = SaltedKeySig {
            scheme: SIG_SCHEME_FALCON1024,
            ..Default::default()
        };
        assert!(!sig.blank());
    }

    /// go: `TestPQSchemes` (`protocol/pq_scheme_test.go`) checks every
    /// registered `PQScheme` wire literal is printable ASCII and that no two
    /// schemes collide. go registers two schemes (`PQSchemeFalcon1024`,
    /// `PQSchemeFalcon512`); algod-rust models only `SIG_SCHEME_FALCON1024`
    /// (no Falcon-512 wire scheme exists here — see this module's doc
    /// comment), so the uniqueness half of the invariant is trivial over a
    /// single element, but the printable-ASCII invariant is real and worth
    /// pinning against a future second scheme literal accidentally using a
    /// non-printable byte.
    #[test]
    fn pq_scheme_falcon1024_literal_is_printable_ascii() {
        for &b in &SIG_SCHEME_FALCON1024 {
            assert!(
                (0x20..0x7f).contains(&b),
                "PQScheme byte {b:#x} must be printable ASCII"
            );
        }
    }

    #[test]
    fn canonical_pq_address_salt_is_deterministic_and_pq_compliant() {
        let pk = vec![0x42u8; 1793];
        let (salt, addr) = canonical_address_salt(SIG_SCHEME_FALCON1024, &pk)
            .expect("a compliant salt must exist within 0..=255 with overwhelming probability");
        assert!(addr.is_off_ed25519_curve());
        // Re-deriving with the same salt must reproduce the same address.
        assert_eq!(salted_address(SIG_SCHEME_FALCON1024, salt, &pk), addr);
    }

    #[test]
    fn canonical_pq_address_salt_scans_ascending_from_zero() {
        // The first salt (0..=255, ascending) whose derived address is
        // PQ-compliant must be returned — verify by checking every salt
        // strictly below the returned one was NOT compliant.
        let pk = vec![0x7fu8; 64];
        let (salt, _) = canonical_address_salt(SIG_SCHEME_FALCON1024, &pk).unwrap();
        for s in 0..salt.0 {
            let addr = salted_address(SIG_SCHEME_FALCON1024, AddressSalt(s), &pk);
            assert!(
                !addr.is_off_ed25519_curve(),
                "salt {s} was PQ-compliant but a smaller salt than the returned {} was found",
                salt.0
            );
        }
    }

    #[test]
    fn pq_address_changes_with_scheme_salt_or_pk() {
        let pk = vec![1u8; 8];
        let base = salted_address(SIG_SCHEME_FALCON1024, AddressSalt(0), &pk);
        assert_ne!(
            base,
            salted_address(SIG_SCHEME_FALCON1024, AddressSalt(1), &pk)
        );
        assert_ne!(base, salted_address(*b"f2", AddressSalt(0), &pk));
        assert_ne!(
            base,
            salted_address(SIG_SCHEME_FALCON1024, AddressSalt(0), &[2u8; 8])
        );
    }

    /// Mirrors go's `TestPQSigAuthorizerAddress` (`data/transactions/pqsig_test.go:160`):
    /// `SaltedKeySig::address()` derives the same address as calling
    /// `salted_address(scheme, salt, public_key)` directly.
    #[test]
    fn pqsig_address_matches_pq_address_derivation() {
        let sig = SaltedKeySig {
            scheme: SIG_SCHEME_FALCON1024,
            salt: AddressSalt(7),
            public_key: ByteBuf::from(vec![0x11u8; 32]),
            signature: ByteBuf::from(vec![0x22u8; 16]),
        };
        assert_eq!(
            sig.address(),
            salted_address(sig.scheme, sig.salt, &sig.public_key)
        );
    }

    #[test]
    fn pq_delegated_program_to_be_signed_uses_pqprogram_domain_tag() {
        let dp = SKsigDelegatedProgram {
            addr: Address([9u8; 32]),
            program: vec![1, 2, 3],
        };
        let bytes = dp.to_be_signed();
        assert!(bytes.starts_with(b"PQProgram"));
        assert_eq!(
            &bytes[b"PQProgram".len()..b"PQProgram".len() + 32],
            &[9u8; 32]
        );
        assert_eq!(&bytes[b"PQProgram".len() + 32..], &[1, 2, 3]);
    }

    /// go `TestSKsigDelegatedProgramToBeHashed` (`data/transactions/logic/program_test.go`):
    /// same inputs (`Addr{1,2,3}`, program `{4,5,6}`), the hash id is `"PQProgram"` and is
    /// neither `protocol.Program` (`"Program"`) nor `protocol.MultisigProgram` (`"MsigProgram"`),
    /// and the hashed bytes are `Addr || Program`.
    #[test]
    fn sksig_delegated_program_to_be_hashed() {
        let mut a = [0u8; 32];
        a[..3].copy_from_slice(&[1, 2, 3]);
        let dp = SKsigDelegatedProgram {
            addr: Address(a),
            program: vec![4, 5, 6],
        };
        assert_eq!(PQ_DELEGATED_PROGRAM_HASH_PREFIX, b"PQProgram");
        assert_ne!(PQ_DELEGATED_PROGRAM_HASH_PREFIX, b"Program");
        assert_ne!(PQ_DELEGATED_PROGRAM_HASH_PREFIX, b"MsigProgram");
        let mut want = a.to_vec();
        want.extend_from_slice(&[4, 5, 6]);
        let signed = dp.to_be_signed();
        assert_eq!(&signed[..9], b"PQProgram");
        assert_eq!(&signed[9..], &want[..]);
    }
}
