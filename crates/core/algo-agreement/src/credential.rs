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

// Credential types matching go-algorand/data/committee/credential.go.
//
// UnauthenticatedCredential holds a VRF proof that can be verified against
// a Membership to produce a Credential with a sortition weight.

use serde::{Deserialize, Serialize};

use algo_consensus_crypto::sortition;
use algo_consensus_crypto::vrf::VrfPubkey;
use algo_types::{Address, ConsensusParams, Digest};
use num_bigint::BigUint;
use sha2::{Digest as _, Sha512_256};

use crate::hashable::{hash_obj, hash_rep, Hashable};
use crate::Selector;
use crate::VRF_PROOF_SIZE;
/// Size of a VRF output in bytes.
const VRF_OUTPUT_SIZE: usize = 64;

/// An unauthenticated credential — a VRF proof that has not yet been verified.
///
/// Mirrors Go's `committee.UnauthenticatedCredential`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnauthenticatedCredential {
    /// The VRF proof bytes (80 bytes).
    #[serde(with = "serde_bytes")]
    pub proof: [u8; VRF_PROOF_SIZE],
}

impl UnauthenticatedCredential {
    /// Create a new unauthenticated credential from a VRF proof.
    pub fn new(proof: [u8; VRF_PROOF_SIZE]) -> Self {
        Self { proof }
    }

    /// Verify this credential against the given membership and consensus params.
    ///
    /// On success, returns a `Credential` with the computed sortition weight.
    /// Returns an error if VRF verification fails or the weight is zero.
    ///
    /// Mirrors Go's `UnauthenticatedCredential.Verify()`.
    pub fn verify(
        &self,
        params: &ConsensusParams,
        membership: &Membership,
    ) -> Result<Credential, CredentialError> {
        let vrf_pk = VrfPubkey::from_bytes(membership.selection_id);

        // Build the VRF message: hash_rep(selector) = "AS" || encode(selector)
        // Go passes HashRep(selector) (raw domain-separated bytes, NOT the digest)
        let vrf_message = hash_rep(&membership.selector);

        // Verify VRF proof
        let vrf_proof = algo_consensus_crypto::vrf::VrfProof(self.proof);
        let vrf_out = vrf_pk
            .verify(&vrf_proof, &vrf_message)
            .ok_or(CredentialError::VrfVerificationFailed)?;

        let hashable = HashableCredential {
            raw_out: vrf_out.0,
            member: membership.address,
            iter: 0,
        };

        // Compute the hash for sortition — with or without domain separation
        let h = if params.credential_domain_separation_enabled {
            hash_obj(&hashable)
        } else {
            // Legacy path: SHA512/256(vrf_output || address)
            let mut data = Vec::with_capacity(VRF_OUTPUT_SIZE + 32);
            data.extend_from_slice(&vrf_out.0);
            data.extend_from_slice(&membership.address.0);
            let result = Sha512_256::digest(&data);
            let mut out = [0u8; 32];
            out.copy_from_slice(&result);
            Digest(out)
        };

        // Compute sortition weight
        let committee_size = membership.selector.committee_size(params);

        // Mirrors go-algorand's `UnauthenticatedCredential.Verify` panic guard:
        //   m.TotalMoney.IsZero() || committeeSize == 0 || committeeSize > m.TotalMoney.Raw
        // (data/committee/credential.go). A committee larger than the total
        // online stake is a broken invariant — proceeding would feed
        // sortition::select/select_f128 an out-of-domain ratio (selection
        // probability > 1) and silently produce nonsensical weight.
        if membership.total_money == 0
            || committee_size == 0
            || committee_size > membership.total_money
        {
            return Err(CredentialError::InvalidParameters);
        }

        if membership.total_money < membership.balance {
            return Err(CredentialError::InvalidParameters);
        }

        // v42+ (`EnableSelectF128`): weight comes from the pure-software
        // 128-bit float binomial CDF walk instead of the hardware-double
        // Boost path. Mirrors go-algorand's `UnauthenticatedCredential.Verify`
        // (`data/committee/credential.go`):
        //
        //   if proto.EnableSelectF128 {
        //       if userMoney.Raw >= sortition.SelectF128MaxMoney {
        //           err = fmt.Errorf(...)
        //           return
        //       }
        //       weight = sortition.SelectF128(userMoney.Raw, m.TotalMoney.Raw, committeeSize, sortition.Digest(h))
        //   } else {
        //       weight = sortition.Select(userMoney.Raw, m.TotalMoney.Raw, float64(committeeSize), sortition.Digest(h))
        //   }
        //
        // The old float64 `select` path is preserved unchanged below v42.
        let weight = if membership.balance == 0 {
            0
        } else if params.enable_select_f128 {
            if membership.balance >= sortition::SELECT_F128_MAX_MONEY {
                return Err(CredentialError::MoneyAboveSelectF128Bound);
            }
            sortition::select_f128(
                membership.balance,
                membership.total_money,
                committee_size,
                h.0,
            )
        } else {
            sortition::select(
                membership.balance,
                membership.total_money,
                committee_size as f64,
                h.0,
            )
        };

        if weight == 0 {
            return Err(CredentialError::ZeroWeight);
        }

        let mut cred = Credential {
            weight,
            vrf_out: h,
            domain_separation_enabled: params.credential_domain_separation_enabled,
            hashable: HashableCredential::default(),
            proof: self.proof,
        };

        if cred.domain_separation_enabled {
            cred.hashable = hashable;
        }

        Ok(cred)
    }
}

/// A verified credential with computed sortition weight.
///
/// Mirrors Go's `committee.Credential`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Credential {
    /// The number of sub-committee seats won.
    pub weight: u64,
    /// The VRF output hash (with address mixed in), used for sortition.
    pub vrf_out: Digest,
    /// Whether domain separation was enabled when this credential was created.
    pub domain_separation_enabled: bool,
    /// The hashable credential (only populated when domain separation is enabled).
    pub hashable: HashableCredential,
    /// The original VRF proof bytes.
    #[serde(with = "serde_bytes")]
    pub proof: [u8; VRF_PROOF_SIZE],
}

impl Credential {
    /// Returns whether this credential was selected (weight > 0).
    pub fn selected(&self) -> bool {
        self.weight > 0
    }

    /// Returns true if this credential's VRF output equals another's.
    pub fn equals(&self, other: &Credential) -> bool {
        self.vrf_out == other.vrf_out
    }

    /// Returns true if this credential should be preferred over `other` for
    /// proposal tiebreaking (lower output wins).
    ///
    /// Precondition: both credentials have nonzero weight.
    pub fn less(&self, other: &Credential) -> bool {
        let i1 = self.lowest_output();
        let i2 = other.lowest_output();
        i1 < i2
    }

    /// Compute the lowest output for proposal tiebreaking.
    ///
    /// For credentials with weight w > 1, we hash the credential w times
    /// (with different counter values starting from 1) and use the lowest.
    ///
    /// Mirrors Go's `Credential.lowestOutput()`.
    pub fn lowest_output(&self) -> BigUint {
        let mut lowest: Option<BigUint> = None;

        let h1 = self.vrf_out;

        // Important: i starts at 1 (not 0) to provide domain separation
        // between lowestOutput and UnauthenticatedCredential.Verify
        for i in 1..=self.weight {
            let h = if self.domain_separation_enabled {
                let mut hc = self.hashable.clone();
                hc.iter = i;
                hash_obj(&hc)
            } else {
                // Legacy path: SHA512/256(h1 || big-endian-u64(i))
                let mut h2 = [0u8; 32];
                h2[..8].copy_from_slice(&i.to_be_bytes());
                let mut data = Vec::with_capacity(64);
                data.extend_from_slice(&h1.0);
                data.extend_from_slice(&h2);
                let result = Sha512_256::digest(&data);
                let mut out = [0u8; 32];
                out.copy_from_slice(&result);
                Digest(out)
            };

            let val = BigUint::from_bytes_be(&h.0);
            lowest = Some(match lowest {
                None => val,
                Some(prev) => {
                    if val < prev {
                        val
                    } else {
                        prev
                    }
                }
            });
        }

        lowest.unwrap_or_default()
    }

    /// Returns the lowestOutput as a Digest (for debugging/display).
    pub fn lowest_output_digest(&self) -> Digest {
        let lo = self.lowest_output();
        let lo_bytes = lo.to_bytes_be();
        let mut out = [0u8; 32];
        if lo_bytes.len() <= 32 {
            // Right-align the bytes in the digest
            out[32 - lo_bytes.len()..].copy_from_slice(&lo_bytes);
        }
        Digest(out)
    }
}

/// The hashable form of a credential, used for domain-separated hashing.
///
/// Mirrors Go's `hashableCredential` struct.
///
/// Msgpack field order (alphabetical by codec tag, omitempty):
///   "i" -> Iter (uint64)
///   "m" -> Member (Address, 32 bytes)
///   "v" -> RawOut (VrfOutput, 64 bytes)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashableCredential {
    /// Raw VRF output (64 bytes).
    #[serde(with = "serde_bytes")]
    pub raw_out: [u8; VRF_OUTPUT_SIZE],
    /// Account address.
    pub member: Address,
    /// Iteration counter (used in lowestOutput tiebreaking).
    pub iter: u64,
}

impl Default for HashableCredential {
    fn default() -> Self {
        Self {
            raw_out: [0u8; VRF_OUTPUT_SIZE],
            member: Address([0u8; 32]),
            iter: 0,
        }
    }
}

/// Canonical msgpack encoding of a `HashableCredential`, matching Go's
/// generated `hashableCredential.MarshalMsg`.
///
/// Fields in alphabetical order by codec tag (omitempty):
///   "i" -> Iter
///   "m" -> Member
///   "v" -> RawOut
fn encode_hashable_credential(hc: &HashableCredential) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128);

    // Count non-empty fields for the map header
    let mut count: u8 = 0;
    let iter_empty = hc.iter == 0;
    let member_empty = hc.member.0 == [0u8; 32];
    let raw_out_empty = hc.raw_out == [0u8; VRF_OUTPUT_SIZE];

    if !iter_empty {
        count += 1;
    }
    if !member_empty {
        count += 1;
    }
    if !raw_out_empty {
        count += 1;
    }

    // fixmap header
    buf.push(0x80 | count);

    if count == 0 {
        return buf;
    }

    // "i" -> Iter
    if !iter_empty {
        buf.extend_from_slice(&[0xa1, b'i']);
        rmp::encode::write_uint(&mut buf, hc.iter).unwrap();
    }

    // "m" -> Member (32-byte address encoded as bin)
    if !member_empty {
        buf.extend_from_slice(&[0xa1, b'm']);
        rmp::encode::write_bin(&mut buf, &hc.member.0).unwrap();
    }

    // "v" -> RawOut (64-byte VRF output encoded as bin)
    if !raw_out_empty {
        buf.extend_from_slice(&[0xa1, b'v']);
        rmp::encode::write_bin(&mut buf, &hc.raw_out).unwrap();
    }

    buf
}

impl Hashable for HashableCredential {
    /// HashID = `"CR"` (protocol.Credential).
    fn hash_id() -> &'static [u8] {
        b"CR"
    }

    fn to_be_hashed(&self) -> Vec<u8> {
        encode_hashable_credential(self)
    }
}

/// Membership encodes the parameters used to verify committee membership.
///
/// Mirrors Go's `committee.Membership`, but flattened from the Go structure
/// (which embeds `BalanceRecord` containing `OnlineAccountData` and `Addr`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Membership {
    /// The account's address.
    pub address: Address,
    /// The VRF selection public key (32 bytes, from OnlineAccountData.SelectionID).
    pub selection_id: [u8; 32],
    /// The account's voting stake (microAlgos).
    pub balance: u64,
    /// The total online stake (microAlgos).
    pub total_money: u64,
    /// The selector defining which committee we're checking membership in.
    pub selector: Selector,
}

/// Errors that can occur during credential verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialError {
    /// VRF proof verification failed.
    VrfVerificationFailed,
    /// The computed sortition weight is zero (not selected).
    ZeroWeight,
    /// Invalid parameters (e.g. total_money < balance, or zero total/expected).
    InvalidParameters,
    /// v42+ only (`EnableSelectF128`): the account's balance is at or above
    /// `sortition::SELECT_F128_MAX_MONEY` (2^56), the domain bound the f128
    /// sortition implementation is defined over. Mirrors go-algorand's
    /// `UnauthenticatedCredential.Verify` returning an error (not panicking)
    /// for `userMoney.Raw >= sortition.SelectF128MaxMoney`.
    MoneyAboveSelectF128Bound,
}

impl std::fmt::Display for CredentialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::VrfVerificationFailed => write!(f, "VRF proof verification failed"),
            Self::ZeroWeight => write!(f, "credential has weight 0"),
            Self::InvalidParameters => write!(f, "invalid membership parameters"),
            Self::MoneyAboveSelectF128Bound => {
                write!(f, "user money at or above SelectF128MaxMoney")
            }
        }
    }
}

impl std::error::Error for CredentialError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seed::Seed;
    use crate::step::{Period, Step, CERT, PROPOSE, SOFT};
    use algo_consensus_crypto::vrf::VrfKeypair;
    use algo_types::consensus::consensus_params_for_version;
    use algo_types::Round;

    fn v41_params() -> ConsensusParams {
        consensus_params_for_version(algo_types::CONSENSUS_V41).expect("v41 params")
    }

    fn v7_params() -> ConsensusParams {
        consensus_params_for_version(algo_types::consensus::CONSENSUS_V7).expect("v7 params")
    }

    fn v42_params() -> ConsensusParams {
        consensus_params_for_version(algo_types::CONSENSUS_V42).expect("v42 params")
    }

    // ---- HashableCredential encoding tests ----

    #[test]
    fn hashable_credential_hash_id_is_cr() {
        assert_eq!(HashableCredential::hash_id(), b"CR");
    }

    #[test]
    fn hashable_credential_empty_encodes_to_empty_map() {
        let hc = HashableCredential::default();
        let encoded = encode_hashable_credential(&hc);
        // Empty map: fixmap(0) = 0x80
        assert_eq!(encoded, vec![0x80]);
    }

    #[test]
    fn hashable_credential_field_order() {
        let hc = HashableCredential {
            raw_out: [0xff; VRF_OUTPUT_SIZE],
            member: Address([0xaa; 32]),
            iter: 42,
        };
        let encoded = encode_hashable_credential(&hc);

        // fixmap(3)
        assert_eq!(encoded[0], 0x83);

        // Find field positions
        let encoded_str = String::from_utf8_lossy(&encoded);
        let i_pos = encoded_str.find('i').unwrap();
        let m_pos = encoded_str.find('m').unwrap();
        let v_pos = encoded_str.find('v').unwrap();

        assert!(i_pos < m_pos, "i must come before m");
        assert!(m_pos < v_pos, "m must come before v");
    }

    #[test]
    fn hashable_credential_omitempty_iter_zero() {
        let hc = HashableCredential {
            raw_out: [0xff; VRF_OUTPUT_SIZE],
            member: Address([0xaa; 32]),
            iter: 0,
        };
        let encoded = encode_hashable_credential(&hc);
        // fixmap(2) — iter omitted
        assert_eq!(encoded[0], 0x82);
    }

    #[test]
    fn hashable_credential_omitempty_member_zero() {
        let hc = HashableCredential {
            raw_out: [0xff; VRF_OUTPUT_SIZE],
            member: Address([0x00; 32]),
            iter: 1,
        };
        let encoded = encode_hashable_credential(&hc);
        // fixmap(2) — member omitted
        assert_eq!(encoded[0], 0x82);
    }

    #[test]
    fn hashable_credential_hash_obj_deterministic() {
        let hc = HashableCredential {
            raw_out: [0x42; VRF_OUTPUT_SIZE],
            member: Address([0x01; 32]),
            iter: 5,
        };
        let d1 = hash_obj(&hc);
        let d2 = hash_obj(&hc);
        assert_eq!(d1, d2);
    }

    #[test]
    fn hashable_credential_different_iter_different_hash() {
        let hc1 = HashableCredential {
            raw_out: [0x42; VRF_OUTPUT_SIZE],
            member: Address([0x01; 32]),
            iter: 1,
        };
        let hc2 = HashableCredential {
            raw_out: [0x42; VRF_OUTPUT_SIZE],
            member: Address([0x01; 32]),
            iter: 2,
        };
        assert_ne!(hash_obj(&hc1), hash_obj(&hc2));
    }

    // ---- Membership construction tests ----

    #[test]
    fn membership_construction() {
        let kp = VrfKeypair::from_seed([1u8; 32]);
        let m = Membership {
            address: Address([0x42; 32]),
            selection_id: *kp.pk.as_bytes(),
            balance: 1_000_000,
            total_money: 10_000_000,
            selector: Selector {
                seed: Seed::default(),
                round: Round(100),
                period: Period(0),
                step: SOFT,
            },
        };
        assert_eq!(m.balance, 1_000_000);
        assert_eq!(m.total_money, 10_000_000);
        assert_eq!(m.address, Address([0x42; 32]));
    }

    // ---- VRF verification flow tests ----

    fn make_test_membership(kp: &VrfKeypair, step: Step, balance: u64, total: u64) -> Membership {
        Membership {
            address: Address([0x42; 32]),
            selection_id: *kp.pk.as_bytes(),
            balance,
            total_money: total,
            selector: Selector {
                seed: Seed([0xab; 32]),
                round: Round(100),
                period: Period(0),
                step,
            },
        }
    }

    fn make_unauthenticated_credential(
        kp: &VrfKeypair,
        selector: &Selector,
    ) -> UnauthenticatedCredential {
        let vrf_message = hash_rep(selector);
        let (proof, _) = kp.sk.prove(&vrf_message).unwrap();
        UnauthenticatedCredential::new(*proof.as_bytes())
    }

    #[test]
    fn verify_valid_credential_with_domain_separation() {
        let params = v41_params();
        assert!(params.credential_domain_separation_enabled);

        let kp = VrfKeypair::from_seed([7u8; 32]);
        // Use large balance relative to total so we're very likely selected
        let membership = make_test_membership(&kp, PROPOSE, 5_000_000, 10_000_000);
        let ucred = make_unauthenticated_credential(&kp, &membership.selector);

        // The credential may or may not be selected depending on VRF output.
        // We just check the verify flow doesn't panic and returns a well-formed result.
        let result = ucred.verify(&params, &membership);
        match result {
            Ok(cred) => {
                assert!(cred.weight > 0);
                assert!(cred.selected());
                assert!(cred.domain_separation_enabled);
            }
            Err(CredentialError::ZeroWeight) => {
                // This is valid — the VRF output just didn't select us
            }
            Err(e) => panic!("unexpected error: {e}"),
        }
    }

    #[test]
    fn verify_valid_credential_without_domain_separation() {
        let params = v7_params();
        assert!(!params.credential_domain_separation_enabled);

        let kp = VrfKeypair::from_seed([7u8; 32]);
        let membership = make_test_membership(&kp, PROPOSE, 5_000_000, 10_000_000);
        let ucred = make_unauthenticated_credential(&kp, &membership.selector);

        let result = ucred.verify(&params, &membership);
        match result {
            Ok(cred) => {
                assert!(cred.weight > 0);
                assert!(!cred.domain_separation_enabled);
            }
            Err(CredentialError::ZeroWeight) => {}
            Err(e) => panic!("unexpected error: {e}"),
        }
    }

    #[test]
    fn verify_fails_when_committee_size_exceeds_total_money() {
        // Mirrors go-algorand's `UnauthenticatedCredential.Verify` panic guard
        // `committeeSize > m.TotalMoney.Raw` (data/committee/credential.go) —
        // a broken invariant (total online stake smaller than the configured
        // committee size for this step) must be rejected before ever calling
        // into sortition::select/select_f128, not silently proceed with an
        // out-of-domain committee_size/total_money ratio.
        let params = v41_params();
        let committee_size = SOFT.committee_size(&params);
        assert!(committee_size > 0);

        let kp = VrfKeypair::from_seed([7u8; 32]);
        // total_money is far smaller than the soft committee size, but still
        // >= balance so the earlier `total_money < balance` guard doesn't
        // fire first — we want to isolate the committee_size > total_money
        // check specifically.
        let total_money = committee_size - 1;
        let membership = make_test_membership(&kp, SOFT, 1, total_money);
        let ucred = make_unauthenticated_credential(&kp, &membership.selector);

        let result = ucred.verify(&params, &membership);
        assert_eq!(result, Err(CredentialError::InvalidParameters));
    }

    #[test]
    fn verify_fails_with_wrong_key() {
        let params = v41_params();
        let kp = VrfKeypair::from_seed([7u8; 32]);
        let wrong_kp = VrfKeypair::from_seed([8u8; 32]);

        let membership = make_test_membership(&kp, SOFT, 5_000_000, 10_000_000);

        // Create credential with the wrong key
        let ucred = make_unauthenticated_credential(&wrong_kp, &membership.selector);

        let result = ucred.verify(&params, &membership);
        assert_eq!(result, Err(CredentialError::VrfVerificationFailed));
    }

    #[test]
    fn verify_fails_with_corrupted_proof() {
        let params = v41_params();
        let kp = VrfKeypair::from_seed([7u8; 32]);
        let membership = make_test_membership(&kp, SOFT, 5_000_000, 10_000_000);
        let mut ucred = make_unauthenticated_credential(&kp, &membership.selector);

        // Corrupt the proof
        ucred.proof[10] ^= 0xff;

        let result = ucred.verify(&params, &membership);
        assert_eq!(result, Err(CredentialError::VrfVerificationFailed));
    }

    #[test]
    fn verify_zero_balance_gives_zero_weight() {
        let params = v41_params();
        let kp = VrfKeypair::from_seed([7u8; 32]);
        let membership = make_test_membership(&kp, SOFT, 0, 10_000_000);
        let ucred = make_unauthenticated_credential(&kp, &membership.selector);

        let result = ucred.verify(&params, &membership);
        assert_eq!(result, Err(CredentialError::ZeroWeight));
    }

    // ---- Full VRF-authenticated committee-selection statistics ----
    //
    // Mirrors go-algorand's data/committee/credential_test.go statistical
    // tests (TestAccountSelected / TestLeadersSelected / TestCommitteeSelected /
    // TestRichAccountSelected / TestPoorAccountSelectedLeaders), which exercise
    // the FULL VRF-authenticated pipeline (many distinct real VRF keypairs,
    // `UnauthenticatedCredential::verify` against a `Membership`) across many
    // synthetic accounts and check that the aggregate committee weight lands
    // within go's own statistical tolerance bounds -- as opposed to the
    // `algo_consensus_crypto::sortition::select` unit tests, which pin the
    // raw binomial-CDF math directly and never touch VRF verification,
    // `Membership`/`Selector` construction, or per-account key material at
    // all.

    /// Build `n` distinct accounts, each with an even share of `total_money`,
    /// and return their VRF keypairs alongside the shared `total_money`.
    fn make_n_even_accounts(n: u8, total_money: u64) -> (Vec<VrfKeypair>, u64) {
        let per_account = total_money / n as u64;
        let kps: Vec<VrfKeypair> = (0..n).map(|i| VrfKeypair::from_seed([i; 32])).collect();
        (kps, per_account)
    }

    /// Sum the sortition weight across `kps`, each holding `balance` out of
    /// `total_money`, for the given step -- mirrors go's per-account
    /// `MakeCredential` + `Verify` accumulation loops.
    fn sum_weights(
        params: &ConsensusParams,
        kps: &[VrfKeypair],
        step: Step,
        balance: u64,
        total_money: u64,
    ) -> u64 {
        kps.iter()
            .map(|kp| {
                let membership = make_test_membership(kp, step, balance, total_money);
                let ucred = make_unauthenticated_credential(kp, &membership.selector);
                match ucred.verify(params, &membership) {
                    Ok(cred) => cred.weight,
                    Err(CredentialError::ZeroWeight) => 0,
                    Err(e) => panic!("unexpected credential verify error: {e}"),
                }
            })
            .sum()
    }

    #[test]
    fn full_credential_pipeline_leaders_and_committee_within_statistical_bounds() {
        // Mirrors TestAccountSelected / TestLeadersSelected / TestCommitteeSelected:
        // 100 real VRF-keyed accounts, evenly split stake, checked against real
        // (v41) `num_proposers` / `soft_committee_size` for the Propose and Soft
        // steps respectively.
        let params = v41_params();
        let total_money: u64 = 100_000_000;
        let (kps, balance) = make_n_even_accounts(100, total_money);

        let leaders = sum_weights(&params, &kps, PROPOSE, balance, total_money);
        // Go's TestAccountSelected bound: [NumProposers/2, 2*NumProposers].
        let num_proposers = params.num_proposers;
        assert!(
            leaders >= num_proposers / 2 && leaders <= 2 * num_proposers,
            "bad number of leaders {leaders}, expected near {num_proposers}"
        );

        let committee = sum_weights(&params, &kps, SOFT, balance, total_money);
        // Go's TestAccountSelected/TestCommitteeSelected bound: [0.8x, 1.2x] of
        // the configured committee size.
        let soft_size = params.soft_committee_size;
        let lo = (0.8 * soft_size as f64) as u64;
        let hi = (1.2 * soft_size as f64) as u64;
        assert!(
            committee >= lo && committee <= hi,
            "bad number of committee members {committee}, expected in [{lo}, {hi}]"
        );
    }

    #[test]
    fn full_credential_pipeline_rich_account_selected() {
        // Mirrors TestRichAccountSelected: a single account holding half of
        // total stake should reliably win at least one Propose-step leader
        // seat, and its Cert-step committee weight should land within go's
        // [0.4x, 0.6x] tolerance of the cert committee size.
        let params = v41_params();
        let total_money: u64 = 1 << 40;
        let balance = total_money / 2;

        let kp = VrfKeypair::from_seed([7u8; 32]);
        let propose_membership = make_test_membership(&kp, PROPOSE, balance, total_money);
        let ucred = make_unauthenticated_credential(&kp, &propose_membership.selector);
        let lcred = ucred
            .verify(&params, &propose_membership)
            .expect("half-of-total-stake account should win at least one leader seat");
        assert!(lcred.weight > 0);

        let cert_membership = make_test_membership(&kp, CERT, balance, total_money);
        let ucred = make_unauthenticated_credential(&kp, &cert_membership.selector);
        let ccred = ucred
            .verify(&params, &cert_membership)
            .expect("half-of-total-stake account should be selected for the cert committee");
        let cert_size = params.cert_committee_size;
        let lo = (0.4 * cert_size as f64) as u64;
        let hi = (0.6 * cert_size as f64) as u64;
        assert!(
            ccred.weight >= lo && ccred.weight <= hi,
            "bad number of committee members {}, expected in [{lo}, {hi}]",
            ccred.weight
        );
    }

    #[test]
    fn full_credential_pipeline_poor_accounts_statistical_leaders() {
        // Mirrors TestPoorAccountSelectedLeaders: many accounts, each with a
        // tiny fraction of the total stake, summed over 2 independent trials
        // (2 fresh sets of keys). Go's own test tolerates exactly this much
        // statistical noise -- it only fails when BOTH trials land outside
        // [0.5x, 2x] of `NumProposers` (`failsLeaders == 2`) -- so we mirror
        // that same fail-only-if-both-trials-miss tolerance rather than
        // requiring every trial to land inside the band.
        let params = v41_params();
        let num_proposers = params.num_proposers;
        let lo = num_proposers / 2;
        let hi = 2 * num_proposers;

        let mut fails = 0;
        let mut leader_counts = Vec::new();
        for trial in 0u8..2 {
            let total_money: u64 = 1000;
            let n = 100u8;
            let balance = total_money / n as u64; // tiny per-account stake
            let kps: Vec<VrfKeypair> = (0..n)
                .map(|i| VrfKeypair::from_seed([trial.wrapping_mul(97).wrapping_add(i); 32]))
                .collect();
            let leaders = sum_weights(&params, &kps, PROPOSE, balance, total_money);
            leader_counts.push(leaders);
            if leaders < lo || leaders > hi {
                fails += 1;
            }
        }
        assert!(
            fails < 2,
            "bad number of leaders across both trials {leader_counts:?}, expected each near [{lo}, {hi}]"
        );
    }

    // ---- v42 EnableSelectF128 wiring tests (issue #667) ----
    //
    // These pin the *branching* in `verify()` itself (v42 -> select_f128 +
    // bounds check, pre-v42 -> select unchanged) — bit-for-bit parity of
    // select_f128's own arithmetic is covered exhaustively at the
    // algo-consensus-crypto level (221 vectors captured from the real
    // upstream Go module, plus hand-ported frozen-tail/exact-boundary
    // regressions from f128_test.go).

    #[test]
    fn verify_v42_rejects_balance_at_select_f128_max_money_bound() {
        let params = v42_params();
        assert!(params.enable_select_f128);

        let kp = VrfKeypair::from_seed([9u8; 32]);
        // balance == bound must be rejected: go-algorand's check is
        // `userMoney.Raw >= sortition.SelectF128MaxMoney` (inclusive).
        let membership = make_test_membership(
            &kp,
            SOFT,
            sortition::SELECT_F128_MAX_MONEY,
            sortition::SELECT_F128_MAX_MONEY + 1,
        );
        let ucred = make_unauthenticated_credential(&kp, &membership.selector);

        let result = ucred.verify(&params, &membership);
        assert_eq!(result, Err(CredentialError::MoneyAboveSelectF128Bound));
    }

    #[test]
    fn verify_v42_accepts_balance_just_below_select_f128_max_money_bound() {
        let params = v42_params();
        let kp = VrfKeypair::from_seed([9u8; 32]);
        let membership = make_test_membership(
            &kp,
            SOFT,
            sortition::SELECT_F128_MAX_MONEY - 1,
            sortition::SELECT_F128_MAX_MONEY,
        );
        let ucred = make_unauthenticated_credential(&kp, &membership.selector);

        // Must not hit the bound-check error; may be Ok or ZeroWeight
        // depending on the VRF output, but never an error at all — a panic
        // (rather than a Result) here would itself be the bug this pins
        // against, since this exercises select_f128 on the consensus-
        // critical vote-verification path.
        match ucred.verify(&params, &membership) {
            Ok(_) | Err(CredentialError::ZeroWeight) => {}
            Err(e) => panic!("unexpected error just below the SelectF128 bound: {e}"),
        }
    }

    #[test]
    fn verify_pre_v42_does_not_enforce_select_f128_bound() {
        // Below v42, `EnableSelectF128` is false and the old float64
        // `select` path (which has no such bound) must run unchanged — a
        // balance that would be rejected under v42 must NOT be rejected
        // here.
        let params = v41_params();
        assert!(!params.enable_select_f128);

        let kp = VrfKeypair::from_seed([9u8; 32]);
        let membership = make_test_membership(
            &kp,
            SOFT,
            sortition::SELECT_F128_MAX_MONEY,
            sortition::SELECT_F128_MAX_MONEY + 1,
        );
        let ucred = make_unauthenticated_credential(&kp, &membership.selector);

        match ucred.verify(&params, &membership) {
            Ok(_) | Err(CredentialError::ZeroWeight) => {}
            Err(e) => panic!("unexpected error under pre-v42 params: {e}"),
        }
    }

    // ---- lowest_output tests ----

    #[test]
    fn lowest_output_weight_one() {
        // With weight 1, lowest_output should just be hash(iter=1)
        let cred = Credential {
            weight: 1,
            vrf_out: Digest([0xaa; 32]),
            domain_separation_enabled: true,
            hashable: HashableCredential {
                raw_out: [0x42; VRF_OUTPUT_SIZE],
                member: Address([0x01; 32]),
                iter: 0,
            },
            proof: [0; VRF_PROOF_SIZE],
        };

        let lo = cred.lowest_output();
        // Should be non-zero
        assert!(lo > BigUint::from(0u32));
    }

    #[test]
    fn lowest_output_weight_two_le_weight_one() {
        // With weight 2, the lowest output should be <= weight 1's output
        // (since we pick the minimum of two hashes)
        let hc = HashableCredential {
            raw_out: [0x42; VRF_OUTPUT_SIZE],
            member: Address([0x01; 32]),
            iter: 0,
        };

        let cred1 = Credential {
            weight: 1,
            vrf_out: Digest([0xaa; 32]),
            domain_separation_enabled: true,
            hashable: hc.clone(),
            proof: [0; VRF_PROOF_SIZE],
        };

        let cred2 = Credential {
            weight: 2,
            vrf_out: Digest([0xaa; 32]),
            domain_separation_enabled: true,
            hashable: hc,
            proof: [0; VRF_PROOF_SIZE],
        };

        assert!(cred2.lowest_output() <= cred1.lowest_output());
    }

    #[test]
    fn lowest_output_legacy_no_domain_separation() {
        let cred = Credential {
            weight: 1,
            vrf_out: Digest([0xbb; 32]),
            domain_separation_enabled: false,
            hashable: HashableCredential::default(),
            proof: [0; VRF_PROOF_SIZE],
        };

        let lo = cred.lowest_output();
        assert!(lo > BigUint::from(0u32));

        // Verify it matches the expected computation:
        // SHA512/256(vrf_out || big_endian(1))
        let mut h2 = [0u8; 32];
        h2[..8].copy_from_slice(&1u64.to_be_bytes());
        let mut data = Vec::new();
        data.extend_from_slice(&[0xbb; 32]);
        data.extend_from_slice(&h2);
        let expected = Sha512_256::digest(&data);
        let expected_int = BigUint::from_bytes_be(&expected);
        assert_eq!(lo, expected_int);
    }

    #[test]
    fn lowest_output_digest_roundtrip() {
        let cred = Credential {
            weight: 1,
            vrf_out: Digest([0xcc; 32]),
            domain_separation_enabled: true,
            hashable: HashableCredential {
                raw_out: [0x11; VRF_OUTPUT_SIZE],
                member: Address([0x22; 32]),
                iter: 0,
            },
            proof: [0; VRF_PROOF_SIZE],
        };

        let digest = cred.lowest_output_digest();
        let lo = cred.lowest_output();
        let lo_bytes = lo.to_bytes_be();

        // The digest should contain the lowestOutput bytes right-aligned
        assert_eq!(&digest.0[32 - lo_bytes.len()..], &lo_bytes);
    }

    #[test]
    fn credential_less_comparison() {
        // Create two credentials with different VRF outputs — one will be "less"
        let cred_a = Credential {
            weight: 1,
            vrf_out: Digest([0xaa; 32]),
            domain_separation_enabled: false,
            hashable: HashableCredential::default(),
            proof: [0; VRF_PROOF_SIZE],
        };

        let cred_b = Credential {
            weight: 1,
            vrf_out: Digest([0xbb; 32]),
            domain_separation_enabled: false,
            hashable: HashableCredential::default(),
            proof: [0; VRF_PROOF_SIZE],
        };

        // Exactly one of these should be true (they can't be equal since
        // different vrf_out values will produce different lowestOutput)
        let a_less_b = cred_a.less(&cred_b);
        let b_less_a = cred_b.less(&cred_a);
        assert_ne!(a_less_b, b_less_a, "one must be less than the other");
    }

    #[test]
    fn credential_equals() {
        let cred_a = Credential {
            weight: 1,
            vrf_out: Digest([0xaa; 32]),
            domain_separation_enabled: true,
            hashable: HashableCredential::default(),
            proof: [0; VRF_PROOF_SIZE],
        };

        let cred_b = Credential {
            weight: 2,
            vrf_out: Digest([0xaa; 32]),
            domain_separation_enabled: true,
            hashable: HashableCredential::default(),
            proof: [0; VRF_PROOF_SIZE],
        };

        let cred_c = Credential {
            weight: 1,
            vrf_out: Digest([0xbb; 32]),
            domain_separation_enabled: true,
            hashable: HashableCredential::default(),
            proof: [0; VRF_PROOF_SIZE],
        };

        assert!(cred_a.equals(&cred_b), "same vrf_out should be equal");
        assert!(
            !cred_a.equals(&cred_c),
            "different vrf_out should not be equal"
        );
    }

    #[test]
    fn credential_selected() {
        let cred = Credential {
            weight: 3,
            vrf_out: Digest([0; 32]),
            domain_separation_enabled: true,
            hashable: HashableCredential::default(),
            proof: [0; VRF_PROOF_SIZE],
        };
        assert!(cred.selected());
    }

    // ---- End-to-end test with real VRF ----

    #[test]
    fn end_to_end_prove_verify_credential() {
        // This test creates a VRF keypair, constructs a credential, and verifies it.
        // We use PROPOSE step with a large stake fraction to maximize selection probability.
        let params = v41_params();
        let kp = VrfKeypair::from_seed([42u8; 32]);

        // Try multiple seeds to find one where we get selected
        let mut found_selected = false;
        for seed_byte in 0..100u8 {
            let membership = Membership {
                address: Address([seed_byte; 32]),
                selection_id: *kp.pk.as_bytes(),
                balance: 9_000_000, // 90% of total
                total_money: 10_000_000,
                selector: Selector {
                    seed: Seed([seed_byte; 32]),
                    round: Round(100),
                    period: Period(0),
                    step: PROPOSE,
                },
            };

            let ucred = make_unauthenticated_credential(&kp, &membership.selector);

            if let Ok(cred) = ucred.verify(&params, &membership) {
                found_selected = true;
                assert!(cred.weight > 0);
                assert!(cred.selected());
                assert!(cred.domain_separation_enabled);
                // lowest_output should be computable without panic
                let _ = cred.lowest_output();
                let _ = cred.lowest_output_digest();
                break;
            }
        }
        assert!(
            found_selected,
            "should have found at least one selected credential in 100 tries with 90% stake"
        );
    }
}
