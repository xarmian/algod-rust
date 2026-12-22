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

// Proposal types matching go-algorand/agreement/proposal.go.
//
// - `UnauthenticatedProposal`: a Block + VRF seed proof + original period/proposer.
// - `verify_proposer`: verify the proposer's VRF seed proof against the expected seed,
//   payout eligibility, and selection ID — all sourced from the ledger.
// - `payout_eligible`: check whether a proposer is eligible for block incentive payouts.
//
// `ProposalValue` is defined in vote.rs and re-exported from lib.rs.

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use algo_codec::{canonical_encode_unauthenticated_proposal, compute_block_digest};
use algo_consensus_crypto::vrf::VrfPubkey;
use algo_types::{Address, Block, Round};

use crate::hashable::{hash_obj, hash_rep, Hashable};
use crate::ledger_reader::{LedgerError, LedgerReader, OnlineAccountData};
use crate::seed::{Seed, VrfOutput};
use crate::step::Period;
use crate::traits::{BlockValidator, ValidatedBlock};
use crate::vote::ProposalValue;
use crate::VRF_PROOF_SIZE;

// ---------------------------------------------------------------------------
// UnauthenticatedProposal
// ---------------------------------------------------------------------------

/// An unauthenticated proposal — a Block plus everything needed to validate it.
///
/// Mirrors Go's `agreement.unauthenticatedProposal`:
/// ```go
/// type unauthenticatedProposal struct {
///     bookkeeping.Block
///     SeedProof crypto.VrfProof `codec:"sdpf"`
///     OriginalPeriod   period         `codec:"oper"`
///     OriginalProposer basics.Address `codec:"oprop"`
///
///     // receivedAt indicates the time at which this proposal was
///     // delivered to the agreement package (as a messageEvent),
///     // relative to the zero of that round.
///     receivedAt time.Duration
/// }
/// ```
///
/// The `Hashable` implementation uses HashID `"PL"` (protocol.Payload).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnauthenticatedProposal {
    /// The block being proposed.
    pub block: Block,
    /// VRF proof for the seed derivation (80 bytes).
    #[serde(with = "serde_bytes")]
    pub seed_proof: [u8; VRF_PROOF_SIZE],
    /// The period in which the proposal was originally made.
    pub original_period: Period,
    /// The address of the original proposer.
    pub original_proposer: Address,
    /// Time at which this proposal was delivered to the agreement package
    /// (relative to the zero of its round), attached at the demux boundary
    /// via `MessageEvent::attach_received_at`.
    ///
    /// Mirrors Go's `unauthenticatedProposal.receivedAt`. In Go this field
    /// is unexported and carries no `codec` tag, so it is never part of the
    /// wire encoding, the canonical hash, or persisted checkpoint state —
    /// it is purely ephemeral in-memory bookkeeping. `#[serde(skip)]`
    /// mirrors that: it is excluded from `to_be_hashed` (which uses
    /// `canonical_encode_unauthenticated_proposal`, not `#[derive(Serialize)]`,
    /// for the consensus-critical encoding) and from any serde-based
    /// persistence, and defaults to `Duration::ZERO` on deserialize —
    /// matching Go, where a restarted node also loses this value.
    #[serde(skip)]
    pub received_at: Duration,

    /// If set, the encoded `transmittedPayload` this proposal was received
    /// as. The proposal is then not decoded yet: only its round,
    /// `original_period` and `original_proposer` are set (see
    /// `payload_deferral::decode_proposal`), and
    /// `Player::decode_payload_if_wanted` decodes it if agreement wants the
    /// payload.
    ///
    /// Mirrors Go's unexported `unauthenticatedProposal.deferredPayload`,
    /// which has no codec tag: it is not serialized, so a proposal restored
    /// from the crash state without it matches no proposal-value and is
    /// rejected.
    #[serde(skip)]
    pub deferred_payload: Option<Arc<[u8]>>,
}

impl Default for UnauthenticatedProposal {
    fn default() -> Self {
        Self {
            block: Block::default(),
            seed_proof: [0u8; VRF_PROOF_SIZE],
            original_period: Period(0),
            original_proposer: Address([0u8; 32]),
            received_at: Duration::ZERO,
            deferred_payload: None,
        }
    }
}

impl UnauthenticatedProposal {
    /// Returns the block digest of the proposal.
    pub fn block_digest(&self) -> algo_types::Digest {
        compute_block_digest(&self.block)
    }

    /// Compute the `ProposalValue` for this proposal.
    ///
    /// Mirrors Go's `unauthenticatedProposal.value()`:
    /// ```go
    /// func (p unauthenticatedProposal) value() proposalValue {
    ///     return proposalValue{
    ///         OriginalPeriod:   p.OriginalPeriod,
    ///         OriginalProposer: p.OriginalProposer,
    ///         BlockDigest:      p.Digest(),
    ///         EncodingDigest:   crypto.HashObj(p),
    ///     }
    /// }
    /// ```
    pub fn value(&self) -> ProposalValue {
        ProposalValue {
            original_period: self.original_period,
            original_proposer: self.original_proposer,
            block_digest: compute_block_digest(&self.block),
            encoding_digest: hash_obj(self),
        }
    }

    /// Returns the round of the proposed block.
    pub fn round(&self) -> algo_types::Round {
        self.block.round
    }

    /// Returns the seed from the proposed block header.
    pub fn seed(&self) -> Seed {
        Seed(self.block.seed)
    }

    /// Returns the proposer from the proposed block header.
    pub fn proposer(&self) -> Address {
        self.block.proposer
    }

    /// Returns the proposer payout from the proposed block header.
    pub fn proposer_payout(&self) -> u64 {
        self.block.proposer_payout
    }
}

impl Hashable for UnauthenticatedProposal {
    /// HashID = `"PL"` (protocol.Payload).
    fn hash_id() -> &'static [u8] {
        b"PL"
    }

    /// Canonical msgpack encoding of the unauthenticated proposal.
    ///
    /// This produces a flattened msgpack map matching Go's encoding:
    /// all BlockHeader fields + payset ("txns") + "sdpf" + "oper" + "oprop".
    fn to_be_hashed(&self) -> Vec<u8> {
        canonical_encode_unauthenticated_proposal(
            &self.block,
            &self.seed_proof,
            self.original_period.0,
            &self.original_proposer,
        )
    }
}

// ---------------------------------------------------------------------------
// verify_proposer + payout_eligible
// ---------------------------------------------------------------------------

/// Errors from proposal verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProposalError {
    /// The proposer in the block header doesn't match the original proposer.
    WrongProposer {
        header_proposer: Address,
        original_proposer: Address,
    },
    /// The block is not of the round being agreed on.
    WrongRound { round: Round, current: Round },
    /// The VRF seed proof is invalid.
    InvalidSeedProof {
        prev_seed: Seed,
        seed_proof: Box<[u8; crate::VRF_PROOF_SIZE]>,
    },
    /// The derived seed doesn't match the block header's seed.
    SeedMismatch { expected: Seed, actual: Seed },
    /// A ledger lookup failed during verification.
    LedgerError(String),
    /// Proposer is ineligible for payouts but block has a non-zero ProposerPayout.
    IneligibleProposerPayout { proposer: Address, payout: u64 },
}

/// The texts are those of go's `validate` and `verifyProposer`.
impl std::fmt::Display for ProposalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongProposer {
                header_proposer,
                original_proposer,
            } => write!(
                f,
                "wrong proposer ({header_proposer} != {original_proposer})"
            ),
            Self::WrongRound { round, current } => write!(
                f,
                "proposed entry from wrong round: entry.Round() != current: {round} != {current}"
            ),
            Self::InvalidSeedProof {
                prev_seed,
                seed_proof,
            } => write!(
                f,
                "seed proof malformed ({}, {})",
                hex::encode(prev_seed.0),
                hex::encode(seed_proof.as_slice())
            ),
            Self::SeedMismatch { expected, actual } => write!(
                f,
                "seed malformed ({} != {})",
                hex::encode(expected.0),
                hex::encode(actual.0)
            ),
            Self::LedgerError(msg) => write!(f, "{msg}"),
            Self::IneligibleProposerPayout { proposer, payout } => write!(
                f,
                "proposer payout ({}) for ineligible Proposer {proposer}",
                algo_validate::fee::format_micro_algos(*payout)
            ),
        }
    }
}

impl std::error::Error for ProposalError {}

impl From<LedgerError> for ProposalError {
    fn from(e: LedgerError) -> Self {
        Self::LedgerError(e.to_string())
    }
}

/// Determine whether the proposer is eligible for block incentive payouts.
///
/// Mirrors Go's `payoutEligible()` in `agreement/proposal.go`:
/// - Looks up the proposer's balance record at the balance round
/// - Checks `IncentiveEligible` flag
/// - Checks balance is within `[Payouts.MinBalance, Payouts.MaxBalance]`
///
/// Returns `(eligible, proposer_record)`.
pub(crate) fn payout_eligible(
    rnd: Round,
    proposer: &Address,
    ledger: &dyn LedgerReader,
    cparams: &algo_types::ConsensusParams,
) -> Result<(bool, OnlineAccountData), ProposalError> {
    let bal_round = crate::lookback::balance_round(rnd, cparams);
    let balance_record = ledger.lookup_agreement(bal_round, proposer)?;

    // Get the consensus params for the balance round to check min/max balance.
    // When payouts begin, nobody could possibly have IncentiveEligible set in
    // the balanceRound, so the min/max check is irrelevant at that point.
    let balance_params = ledger.consensus_params(bal_round)?;

    let eligible = balance_record.incentive_eligible
        && balance_record.micro_algos >= balance_params.payouts_min_balance
        && balance_record.micro_algos <= balance_params.payouts_max_balance;

    Ok((eligible, balance_record))
}

/// Verify the proposer fields of an unauthenticated proposal.
///
/// Mirrors Go's `verifyProposer()` in `agreement/proposal.go`, checking:
///
/// 1. If the block header has a non-zero Proposer, it must match
///    the proposal's OriginalProposer.
///
/// 2. Payout eligibility: looks up the proposer's account from the ledger
///    and checks incentive eligibility. If ineligible, ProposerPayout must be 0.
///
/// 3. The VRF seed proof must be valid:
///    - For period 0: verify the VRF proof against the selection key
///      (sourced from the ledger balance record) and the previous seed,
///      then derive the new seed.
///    - For period > 0: the seed is derived from hashing the previous seed.
///
/// 4. The derived seed must match the seed in the block header.
fn verify_proposer(
    proposal: &UnauthenticatedProposal,
    ledger: &dyn LedgerReader,
) -> Result<(), ProposalError> {
    let rnd = proposal.round();

    // Check 1: proposer consistency
    // The Proposer is *either* correct or missing. `eval` package will use
    // Payouts.Enabled to confirm which it should be.
    let header_proposer = proposal.proposer();
    if !header_proposer.is_zero() && header_proposer != proposal.original_proposer {
        return Err(ProposalError::WrongProposer {
            header_proposer,
            original_proposer: proposal.original_proposer,
        });
    }

    // The params of `rnd` itself are not known yet: it is not committed.
    let params_round = crate::lookback::params_round(rnd);
    let cparams = ledger.consensus_params(params_round).map_err(|e| {
        ProposalError::LedgerError(format!(
            "failed to obtain consensus parameters in round {params_round}: {e}"
        ))
    })?;

    // Check 2: payout eligibility
    // We pass OriginalProposer (not p.Proposer) so the call returns the proper
    // record even before Payouts.Enabled.
    let (eligible, proposer_record) =
        payout_eligible(rnd, &proposal.original_proposer, ledger, &cparams).map_err(|e| {
            ProposalError::LedgerError(format!("failed to determine incentive eligibility {e}"))
        })?;
    if !eligible && proposal.proposer_payout() > 0 {
        return Err(ProposalError::IneligibleProposerPayout {
            proposer: proposal.proposer(),
            payout: proposal.proposer_payout(),
        });
    }

    // Check 3 & 4: seed derivation and verification
    let seed_rnd = crate::lookback::seed_round(rnd, &cparams);
    let prev_seed = ledger.seed(seed_rnd).map_err(|e| {
        ProposalError::LedgerError(format!("failed to read seed of round {}: {e}", seed_rnd.0))
    })?;

    // go verifies the proof before it looks up the old digest.
    let vrf_output: Option<VrfOutput> = if proposal.original_period.0 == 0 {
        let vrf_proof = algo_consensus_crypto::vrf::VrfProof(proposal.seed_proof);
        let output = VrfPubkey::from_bytes(proposer_record.selection_id)
            .verify(&vrf_proof, &hash_rep(&prev_seed))
            .ok_or_else(|| ProposalError::InvalidSeedProof {
                prev_seed,
                seed_proof: Box::new(proposal.seed_proof),
            })?;
        Some(output.0)
    } else {
        None
    };
    let history =
        crate::seed::seed_history(rnd, &cparams, ledger).map_err(ProposalError::LedgerError)?;
    let expected_seed = match vrf_output {
        Some(output) => {
            crate::seed::derive_seed_period_zero(&proposal.original_proposer, &output, history)
        }
        None => crate::seed::derive_seed_period_nonzero(&prev_seed, history),
    };

    // Check that the derived seed matches the block header
    let actual_seed = proposal.seed();
    if actual_seed != expected_seed {
        return Err(ProposalError::SeedMismatch {
            expected: expected_seed,
            actual: actual_seed,
        });
    }

    Ok(())
}

impl UnauthenticatedProposal {
    /// go's `unauthenticatedProposal.validate`: the proposal is one for
    /// `current`, its header agrees with its proposer and with the ledger, and
    /// `validator` accepts its block.
    pub(crate) fn validate<BV: BlockValidator>(
        &self,
        current: Round,
        ledger: &dyn LedgerReader,
        validator: &BV,
        cancelled: &Arc<AtomicBool>,
    ) -> Result<Box<dyn ValidatedBlock>, String> {
        let round = self.round();
        if round != current {
            return Err(ProposalError::WrongRound { round, current }.to_string());
        }
        verify_proposer(self, ledger).map_err(|e| format!("unable to verify header: {e}"))?;
        validator
            .validate_cancellable(&self.block, cancelled)
            .map_err(|e| format!("EntryValidator rejected entry: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── UnauthenticatedProposal tests ────────────────────────────

    fn make_test_block() -> Block {
        Block {
            round: Round(100),
            seed: [0x42; 32],
            current_protocol: "future".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn unauthenticated_proposal_hash_id_is_pl() {
        assert_eq!(UnauthenticatedProposal::hash_id(), b"PL");
    }

    #[test]
    fn unauthenticated_proposal_hashing_deterministic() {
        let prop = UnauthenticatedProposal {
            block: make_test_block(),
            seed_proof: [0xaa; VRF_PROOF_SIZE],
            original_period: Period(0),
            original_proposer: Address([0x11; 32]),
            ..UnauthenticatedProposal::default()
        };
        let d1 = hash_obj(&prop);
        let d2 = hash_obj(&prop);
        assert_eq!(d1, d2);
    }

    #[test]
    fn unauthenticated_proposal_different_period_different_hash() {
        let prop1 = UnauthenticatedProposal {
            block: make_test_block(),
            seed_proof: [0xaa; VRF_PROOF_SIZE],
            original_period: Period(0),
            original_proposer: Address([0x11; 32]),
            ..UnauthenticatedProposal::default()
        };
        let prop2 = UnauthenticatedProposal {
            block: make_test_block(),
            seed_proof: [0xaa; VRF_PROOF_SIZE],
            original_period: Period(1),
            original_proposer: Address([0x11; 32]),
            ..UnauthenticatedProposal::default()
        };
        assert_ne!(hash_obj(&prop1), hash_obj(&prop2));
    }

    #[test]
    fn unauthenticated_proposal_value_computation() {
        let prop = UnauthenticatedProposal {
            block: make_test_block(),
            seed_proof: [0xaa; VRF_PROOF_SIZE],
            original_period: Period(3),
            original_proposer: Address([0x22; 32]),
            ..UnauthenticatedProposal::default()
        };

        let value = prop.value();

        // Check that value fields match
        assert_eq!(value.original_period, Period(3));
        assert_eq!(value.original_proposer, Address([0x22; 32]));

        // Block digest should match compute_block_digest
        assert_eq!(value.block_digest, compute_block_digest(&prop.block));

        // Encoding digest should match hash_obj of the proposal
        assert_eq!(value.encoding_digest, hash_obj(&prop));
    }

    #[test]
    fn unauthenticated_proposal_value_is_deterministic() {
        let prop = UnauthenticatedProposal {
            block: make_test_block(),
            seed_proof: [0xaa; VRF_PROOF_SIZE],
            original_period: Period(1),
            original_proposer: Address([0x33; 32]),
            ..UnauthenticatedProposal::default()
        };
        let v1 = prop.value();
        let v2 = prop.value();
        assert_eq!(v1, v2);
    }

    #[test]
    fn unauthenticated_proposal_round() {
        let prop = UnauthenticatedProposal {
            block: make_test_block(),
            seed_proof: [0; VRF_PROOF_SIZE],
            original_period: Period(0),
            original_proposer: Address([0; 32]),
            ..UnauthenticatedProposal::default()
        };
        assert_eq!(prop.round(), Round(100));
    }

    #[test]
    fn unauthenticated_proposal_seed() {
        let prop = UnauthenticatedProposal {
            block: make_test_block(),
            seed_proof: [0; VRF_PROOF_SIZE],
            original_period: Period(0),
            original_proposer: Address([0; 32]),
            ..UnauthenticatedProposal::default()
        };
        assert_eq!(prop.seed(), Seed([0x42; 32]));
    }

    #[test]
    fn unauthenticated_proposal_encoding_includes_seed_proof() {
        // Verify that the encoding actually includes the seed proof field
        let prop = UnauthenticatedProposal {
            block: Block::default(),
            seed_proof: [0xbb; VRF_PROOF_SIZE],
            original_period: Period(0),
            original_proposer: Address([0; 32]),
            ..UnauthenticatedProposal::default()
        };
        let encoded = prop.to_be_hashed();
        // The encoded bytes should contain "sdpf" as a field key
        let has_sdpf = encoded.windows(4).any(|w| w == b"sdpf");
        assert!(has_sdpf, "encoding must contain 'sdpf' field");
    }

    #[test]
    fn unauthenticated_proposal_encoding_includes_oper() {
        let prop = UnauthenticatedProposal {
            block: Block::default(),
            seed_proof: [0; VRF_PROOF_SIZE],
            original_period: Period(5),
            original_proposer: Address([0; 32]),
            ..UnauthenticatedProposal::default()
        };
        let encoded = prop.to_be_hashed();
        let has_oper = encoded.windows(4).any(|w| w == b"oper");
        assert!(has_oper, "encoding must contain 'oper' field");
    }

    #[test]
    fn unauthenticated_proposal_encoding_includes_oprop() {
        let prop = UnauthenticatedProposal {
            block: Block::default(),
            seed_proof: [0; VRF_PROOF_SIZE],
            original_period: Period(0),
            original_proposer: Address([0x11; 32]),
            ..UnauthenticatedProposal::default()
        };
        let encoded = prop.to_be_hashed();
        let has_oprop = encoded.windows(5).any(|w| w == b"oprop");
        assert!(has_oprop, "encoding must contain 'oprop' field");
    }
}
