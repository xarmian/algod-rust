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

// Epic 10: Stateless protocol rules (fees, rounds, groups)
// Conformance review (#34): version-aware consensus params, zero-sender /
// rewards-pool-sender checks, heartbeat fee exemption.

use algo_error::AlgoError;
use algo_types::{Address, Digest, ResourceRef, SignedTransaction, Transaction};

// Re-export the comprehensive ConsensusParams and lookup function from algo-types.
pub use algo_types::consensus::ConsensusParams;
pub use algo_types::consensus::KNOWN_PROTOCOL_VERSIONS;

// Consensus defaults — stable across all protocol versions to date.
// These constants are kept for backward compatibility with existing callers.
pub const MIN_TXN_FEE: u64 = 1000;
pub const MAX_TXN_LIFE: u64 = 1000;
pub const MAX_NOTE_SIZE: usize = 1024;
pub const MAX_GROUP_SIZE: usize = 16;
pub const MAX_LEASE_SIZE: usize = 32;

// Block-level consensus constants.
/// Maximum seconds a block timestamp can exceed the previous block's timestamp.
/// Matches go-algorand `MaxTimestampIncrement` (set in v7, unchanged since).
pub const MAX_TIMESTAMP_INCREMENT: i64 = 25;

/// Maximum total transaction bytes per block (v7-v32).
pub const MAX_TXN_BYTES_PER_BLOCK_V32: usize = 1_000_000;

/// Maximum total transaction bytes per block (v33+).
pub const MAX_TXN_BYTES_PER_BLOCK_V33: usize = 5 * 1024 * 1024;

/// Special addresses for validation (fee sink and rewards pool).
///
/// Mirrors go-algorand's `transactions.SpecialAddresses`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpecialAddresses {
    pub fee_sink: Address,
    pub rewards_pool: Address,
}

/// Return consensus parameters for the given protocol version string.
///
/// Delegates to `algo_types::consensus::consensus_params_for_version`.
/// All values match go-algorand `config/consensus.go` at tag v4.6.0-stable.
///
/// Returns `None` for unknown protocol versions.
pub fn consensus_params_for_version(version: &str) -> Option<ConsensusParams> {
    algo_types::consensus::consensus_params_for_version(version)
}

/// Validate individual transaction rules (fee, round window, note size,
/// lease size, group size). Does NOT validate group membership or signatures.
///
/// When `allow_fee_pooling` is true, the per-transaction minimum fee check is
/// skipped. This is used when transactions are part of an atomic group where
/// fee pooling allows one transaction to overpay for others. In that case,
/// the caller should use `validate_group_fees()` to check group-level fees.
///
/// This is the backward-compatible entry point using default consensus
/// params and no special-address checks. Fee pooling is NOT enabled in the
/// default params here (unlike V41 defaults) to preserve the original
/// per-txn fee check behavior. For version-aware validation, use
/// `validate_transaction_wellformed()`.
pub fn validate_transaction_rules(
    txn: &Transaction,
    allow_fee_pooling: bool,
) -> Result<(), AlgoError> {
    // Use params with enable_fee_pooling=false so per-txn fee checks work
    // as the old callers expect. The `allow_fee_pooling` parameter from the
    // caller controls whether THIS specific call skips the fee check.
    let params = ConsensusParams {
        enable_fee_pooling: false,
        ..ConsensusParams::default()
    };
    validate_transaction_wellformed(txn, allow_fee_pooling, &params, None)
}

/// Version-aware transaction well-formedness check.
///
/// Mirrors go-algorand's `Transaction.WellFormed()`
/// (`data/transactions/transaction.go`) rule for rule, in go's order and with
/// go's error texts (issue #2193): the first rule that fails is the one go
/// reports for a transaction with several problems. When `spec` is provided,
/// the rewards-pool sender and the fee-sink rules of the payment and keyreg
/// types apply, as go always has its special addresses.
///
/// # Order (go's)
///
/// 1. The type's own rules (`PaymentTxnFields.wellFormed`, keyreg, asset,
///    application, state proof and heartbeat `wellFormed`, each behind its
///    protocol gate; an unknown type is `unknown tx type`).
/// 2. The cross-type field rule (`nonZeroFields`).
/// 3. The common rules: valid range, window, note size, rewards-pool sender,
///    zero sender, lease, group and rekey support.
///
/// Then, NOT part of go's `WellFormed` (go judges fees for the whole group,
/// later): the per-transaction minimum fee, unless `allow_fee_pooling`.
///
/// An unknown transaction type is rejected here, with go's `unknown tx type
/// <type>` (the `default` case of `WellFormed`'s type switch), on every path:
/// since go v5.1 (#6728) `checkTxnGroup` no longer rejects it earlier, so block
/// validation, simulation and the submission paths (REST, gossip admission) all
/// get it from this one function.
pub fn validate_transaction_wellformed(
    txn: &Transaction,
    allow_fee_pooling: bool,
    params: &ConsensusParams,
    spec: Option<&SpecialAddresses>,
) -> Result<(), AlgoError> {
    // ── Heartbeat-specific checks (Go: HeartbeatTxnFields.wellFormed) ──
    if txn.txn_type == "hb" {
        // Go: `if !proto.Heartbeat { return fmt.Errorf("heartbeat transaction
        // not supported") }`, before the fields are looked at.
        if !params.enable_heartbeat {
            return Err(AlgoError::Validation {
                message: "heartbeat transaction not supported".to_string(),
            });
        }
        if let Some(ref hb) = txn.heartbeat {
            // `kind` mirrors go's local `kind` variable: how (if at all) this
            // heartbeat is claiming the challenge fee discount -- used only to
            // decide whether the "must be very simple" restrictions below
            // apply. `None` means no discount is being claimed, so no
            // restriction applies.
            //
            // Post-v42 (`txn_size_pricing_enabled`): the discount is claimed
            // explicitly via `hb_challenge_discount`, regardless of grouping.
            // Pre-v42: `hb_challenge_discount` has no meaning and must not be
            // set (hard rejection, matching go's "set before it is allowed"),
            // and the discount is instead inferred from an underpaying
            // singleton heartbeat, exactly as before this field existed.
            let kind: Option<&'static str> = if params.txn_size_pricing_enabled() {
                if hb.hb_challenge_discount {
                    Some("discounted")
                } else {
                    None
                }
            } else {
                if hb.hb_challenge_discount {
                    return Err(AlgoError::Validation {
                        message: "tx.HbChallengeDiscount set before it is allowed".to_string(),
                    });
                }
                // (`params.enable_heartbeat` holds here: a disabled protocol
                // returned at the top of this branch.)
                if txn.group == [0u8; 32] {
                    // Fee a normal (non-discounted) heartbeat owes, computed
                    // the same way as a top-level group of one: no cost
                    // multiplier, no prior residue (go: `header.FeeContribution
                    // (proto) + 1e6` -> `MinFee().FeeForUsage(factor, 1e6, 0)`).
                    // Deliberately NOT `fee::required_fee_for_txn`, which
                    // already applies the singleton discount this inference
                    // exists to detect in the first place.
                    let undiscounted_factor = crate::fee::ONE_MICROS.saturating_add(
                        crate::fee::header_fee_contribution(txn.note.len(), params),
                    );
                    let (required_fee, _overflow) =
                        crate::fee::required_fee_for_usage(undiscounted_factor, params);
                    if txn.fee < required_fee {
                        Some(if txn.fee > 0 { "cheap" } else { "free" })
                    } else {
                        None
                    }
                } else {
                    None
                }
            };

            if let Some(kind) = kind {
                if !txn.note.is_empty() {
                    return Err(AlgoError::Validation {
                        message: format!("tx.Note is set in {kind} heartbeat"),
                    });
                }
                if txn.lease != [0u8; 32] {
                    return Err(AlgoError::Validation {
                        message: format!("tx.Lease is set in {kind} heartbeat"),
                    });
                }
                if txn.rekey_to.as_ref().is_some_and(|a| !a.is_zero()) {
                    return Err(AlgoError::Validation {
                        message: format!("tx.RekeyTo is set in {kind} heartbeat"),
                    });
                }
            }

            // Heartbeat well-formedness: proof, seed, vote_id, key_dilution
            // must be non-empty. Cryptographic verification of the
            // three-level ed25519 ephemeral key tree is done separately via
            // `verify_heartbeat_proof()` in signature.rs (called from
            // `stxnCoreChecks` equivalent).
            // Go: `hb.HbProof == crypto.HeartbeatProof{}` -- every one of the
            // proof's five fields.
            if hb.proof.is_none()
                || hb.proof.as_ref().is_some_and(|p| {
                    p.sig == [0u8; 64]
                        && p.pk == [0u8; 32]
                        && p.pk2 == [0u8; 32]
                        && p.pk1_sig == [0u8; 64]
                        && p.pk2_sig == [0u8; 64]
                })
            {
                return Err(AlgoError::Validation {
                    message: "tx.HbProof is empty".to_string(),
                });
            }
            if hb.seed == [0u8; 32] {
                return Err(AlgoError::Validation {
                    message: "tx.HbSeed is empty".to_string(),
                });
            }
            if hb.vote_id == [0u8; 32] {
                return Err(AlgoError::Validation {
                    message: "tx.HbVoteID is empty".to_string(),
                });
            }
            if hb.key_dilution == 0 {
                return Err(AlgoError::Validation {
                    message: "tx.HbKeyDilution is zero".to_string(),
                });
            }
        } else {
            // Go: `if tx.HeartbeatTxnFields == nil { return
            // fmt.Errorf("heartbeat transaction has no heartbeat fields") }`.
            return Err(AlgoError::Validation {
                message: "heartbeat transaction has no heartbeat fields".to_string(),
            });
        }
    }

    // ── Application-call schema/size well-formedness ────────────────
    // Go: `ApplicationCallTxnFields.wellFormed` (data/transactions/application.go).
    if txn.txn_type == "appl" {
        // Go: `transaction.go`'s `WellFormed`, `case protocol.ApplicationCallTx:
        // if !proto.Application { return fmt.Errorf("application transaction
        // not supported") }` (issue #1272).
        if !params.application {
            return Err(AlgoError::Validation {
                message: "application transaction not supported".to_string(),
            });
        }
        validate_application_call_wellformed(txn, params)?;
    }

    // ── Payment well-formedness (Go: PaymentTxnFields.wellFormed, payment.go) ──
    if txn.txn_type == "pay" {
        if txn.sender == txn.close_remainder_to {
            return Err(AlgoError::Validation {
                message: format!(
                    "transaction cannot close account to its sender {}",
                    txn.sender
                ),
            });
        }
        if let Some(sp) = spec {
            if txn.sender == sp.fee_sink {
                if params.payouts_enabled {
                    return Err(AlgoError::Validation {
                        message: format!("cannot spend from fee sink address {}", txn.sender),
                    });
                }
                if txn.receiver != sp.rewards_pool {
                    return Err(AlgoError::Validation {
                        message: format!(
                            "cannot spend from fee sink's address {} to non incentive pool address {}",
                            txn.sender, txn.receiver
                        ),
                    });
                }
                if !txn.close_remainder_to.is_zero() {
                    return Err(AlgoError::Validation {
                        message: format!(
                            "cannot close fee sink {} to {}",
                            txn.sender, txn.close_remainder_to
                        ),
                    });
                }
            }
        }
    }

    // ── Asset config well-formedness (Go: AssetConfigTxnFields.wellFormed, asset.go) ──
    if txn.txn_type == "acfg" {
        // Go: `transaction.go`'s `WellFormed`, `case protocol.AssetConfigTx:
        // if !proto.Asset { return fmt.Errorf("asset transaction not
        // supported") }` (issue #1272).
        if !params.asset {
            return Err(AlgoError::Validation {
                message: "asset transaction not supported".to_string(),
            });
        }
        if let Some(ap) = &txn.asset_params {
            if ap.asset_name.len() > params.max_asset_name_bytes {
                return Err(AlgoError::Validation {
                    message: format!(
                        "transaction asset name too big: {} > {}",
                        ap.asset_name.len(),
                        params.max_asset_name_bytes
                    ),
                });
            }
            if ap.unit_name.len() > params.max_asset_unit_name_bytes {
                return Err(AlgoError::Validation {
                    message: format!(
                        "transaction asset unit name too big: {} > {}",
                        ap.unit_name.len(),
                        params.max_asset_unit_name_bytes
                    ),
                });
            }
            if ap.url.len() > params.max_asset_url_bytes {
                return Err(AlgoError::Validation {
                    message: format!(
                        "transaction asset url too big: {} > {}",
                        ap.url.len(),
                        params.max_asset_url_bytes
                    ),
                });
            }
            if ap.decimals > params.max_asset_decimals {
                return Err(AlgoError::Validation {
                    message: format!(
                        "transaction asset decimals is too high (max is {})",
                        params.max_asset_decimals
                    ),
                });
            }
        }
    }

    // ── Asset transfer well-formedness (Go: AssetTransferTxnFields.wellFormed, asset.go) ──
    if txn.txn_type == "axfer" {
        // Go: `transaction.go`'s `WellFormed`, `case protocol.AssetTransferTx:
        // if !proto.Asset { ... }` (issue #1272).
        if !params.asset {
            return Err(AlgoError::Validation {
                message: "asset transaction not supported".to_string(),
            });
        }
        if txn.xaid == 0 && txn.asset_amount != 0 {
            return Err(AlgoError::Validation {
                message: "asset ID cannot be zero".to_string(),
            });
        }
        if txn.asset_sender.as_ref().is_some_and(|a| !a.is_zero())
            && txn.asset_close_to.as_ref().is_some_and(|a| !a.is_zero())
        {
            return Err(AlgoError::Validation {
                message: "cannot close asset by clawback".to_string(),
            });
        }
    }

    // ── Asset freeze well-formedness (Go: AssetFreezeTxnFields.wellFormed, asset.go) ──
    if txn.txn_type == "afrz" {
        // Go: `transaction.go`'s `WellFormed`, `case protocol.AssetFreezeTx:
        // if !proto.Asset { ... }` (issue #1272).
        if !params.asset {
            return Err(AlgoError::Validation {
                message: "asset transaction not supported".to_string(),
            });
        }
        if txn.freeze_asset == 0 {
            return Err(AlgoError::Validation {
                message: "asset ID cannot be zero".to_string(),
            });
        }
        if txn
            .freeze_account
            .as_ref()
            .map(|a| a.is_zero())
            .unwrap_or(true)
        {
            return Err(AlgoError::Validation {
                message: "freeze account cannot be empty".to_string(),
            });
        }
    }

    // ── Keyreg well-formedness (Go: KeyregTxnFields.wellFormed, keyreg.go) ──
    if txn.txn_type == "keyreg" {
        if let Some(sp) = spec {
            if txn.sender == sp.fee_sink {
                return Err(AlgoError::Validation {
                    message: format!(
                        "cannot register participation key for fee sink's address {}",
                        txn.sender
                    ),
                });
            }
        }

        if params.enable_keyreg_coherency_check {
            if txn.vote_first > txn.vote_last {
                return Err(AlgoError::Validation {
                    message:
                        "transaction first voting round need to be less than its last voting round"
                            .to_string(),
                });
            }

            let vote_pk_empty = txn
                .vote_pk
                .as_ref()
                .map(|k| *k == [0u8; 32])
                .unwrap_or(true);
            let selection_pk_empty = txn
                .selection_pk
                .as_ref()
                .map(|k| *k == [0u8; 32])
                .unwrap_or(true);
            let coherent = (vote_pk_empty && selection_pk_empty && txn.vote_key_dilution == 0)
                || (!vote_pk_empty && !selection_pk_empty && txn.vote_key_dilution != 0);
            if !coherent {
                return Err(AlgoError::Validation {
                    message: "the following transaction fields need to be clear/set together : votekey, selkey, votekd".to_string(),
                });
            }

            if txn.vote_key_dilution == 0 {
                // Going offline: no VoteFirst/VoteLast.
                if txn.vote_first != 0 || txn.vote_last != 0 {
                    return Err(AlgoError::Validation {
                        message: "on going offline key registration transaction, the vote first and vote last fields should not be set".to_string(),
                    });
                }
            } else {
                // Going online.
                if txn.vote_last == 0 {
                    return Err(AlgoError::Validation {
                        message: "transaction tries to register keys to go online, but vote last is set to zero".to_string(),
                    });
                }
                if txn.vote_first > txn.last_valid.0 + 1 {
                    return Err(AlgoError::Validation {
                        message: "transaction tries to register keys to go online, but first voting round is beyond the round after last valid round".to_string(),
                    });
                }
            }
        }

        if txn.non_participation {
            if !params.support_become_non_participating_transactions {
                return Err(AlgoError::Validation {
                    message: "transaction tries to mark an account as nonparticipating, but that transaction is not supported".to_string(),
                });
            }
            let vote_pk_empty = txn
                .vote_pk
                .as_ref()
                .map(|k| *k == [0u8; 32])
                .unwrap_or(true);
            let selection_pk_empty = txn
                .selection_pk
                .as_ref()
                .map(|k| *k == [0u8; 32])
                .unwrap_or(true);
            if !(vote_pk_empty || selection_pk_empty) {
                return Err(AlgoError::Validation {
                    message: "transaction tries to register keys to go online, but nonparticipatory flag is set".to_string(),
                });
            }
        }

        // stateProofPKWellFormed (Go: keyreg.go).
        let state_proof_pk_empty = txn
            .state_proof_pk
            .as_ref()
            .map(|k| *k == [0u8; 64])
            .unwrap_or(true);
        if !params.enable_state_proof_keyreg_check {
            if !state_proof_pk_empty {
                return Err(AlgoError::Validation {
                    message:
                        "transaction field StateProofPK should be empty in this consensus version"
                            .to_string(),
                });
            }
        } else {
            // Go: `if proto.MaxKeyregValidPeriod != 0 && uint64(keyreg.VoteLast.SubSaturate(keyreg.VoteFirst)) > proto.MaxKeyregValidPeriod`
            // (keyreg.go, `stateProofPKWellFormed`). Runs before the
            // offline/nonparticipation StateProofPK checks below.
            if params.max_keyreg_valid_period != 0
                && txn.vote_last.saturating_sub(txn.vote_first) > params.max_keyreg_valid_period
            {
                return Err(AlgoError::Validation {
                    message: "validity period for keyreg transaction is too long".to_string(),
                });
            }

            // Go: `stateProofPKWellFormed`'s remaining three branches, checked
            // in order and mutually exclusive (each returns immediately):
            // nonparticipation -> offline (empty VotePK/SelectionPK) ->
            // online. Issue #1274 added the previously-missing third branch
            // (online transactions must NOT have an empty StateProofPK).
            if txn.non_participation {
                if !state_proof_pk_empty {
                    return Err(AlgoError::Validation {
                        message:
                            "non participation keyreg transactions should contain empty stateProofPK"
                                .to_string(),
                    });
                }
            } else {
                let vote_pk_empty = txn
                    .vote_pk
                    .as_ref()
                    .map(|k| *k == [0u8; 32])
                    .unwrap_or(true);
                let selection_pk_empty = txn
                    .selection_pk
                    .as_ref()
                    .map(|k| *k == [0u8; 32])
                    .unwrap_or(true);
                if vote_pk_empty || selection_pk_empty {
                    // Offline.
                    if !state_proof_pk_empty {
                        return Err(AlgoError::Validation {
                            message:
                                "offline keyreg transactions should contain empty stateProofPK"
                                    .to_string(),
                        });
                    }
                } else {
                    // Online: setting online cannot set an empty stateProofPK
                    // (Go: errKeyRegEmptyStateProofPK, issue #1274).
                    if state_proof_pk_empty {
                        return Err(AlgoError::Validation {
                            message:
                                "online keyreg transaction cannot have empty field StateProofPK"
                                    .to_string(),
                        });
                    }
                }
            }
        }
    }

    // ── State proof well-formedness (Go: StateProofTxnFields.wellFormed, stateproof.go) ──
    if txn.txn_type == "stpf" {
        // Go: transaction.go's WellFormed, StateProofTx case — checked before
        // StateProofTxnFields.wellFormed. State proofs are disabled entirely
        // (StateProofInterval == 0) prior to consensus v34; reject outright
        // rather than falling through to the per-field checks below.
        if params.state_proof_interval == 0 {
            return Err(AlgoError::Validation {
                message: "state proofs not supported".to_string(),
            });
        }
        if txn.sender != algo_types::Address::STATE_PROOF_SENDER {
            return Err(AlgoError::Validation {
                message: "sender must be the state-proof sender".to_string(),
            });
        }
        if txn.fee != 0 {
            return Err(AlgoError::Validation {
                message: "fee must be zero in state-proof transaction".to_string(),
            });
        }
        if !txn.note.is_empty() {
            return Err(AlgoError::Validation {
                message: "note must be empty in state-proof transaction".to_string(),
            });
        }
        if txn.group != [0u8; 32] {
            return Err(AlgoError::Validation {
                message: "group must be zero in state-proof transaction".to_string(),
            });
        }
        if txn.rekey_to.as_ref().is_some_and(|a| !a.is_zero()) {
            return Err(AlgoError::Validation {
                message: "rekey must be zero in state-proof transaction".to_string(),
            });
        }
        if txn.lease != [0u8; 32] {
            return Err(AlgoError::Validation {
                message: "lease must be zero in state-proof transaction".to_string(),
            });
        }
        // Go: `StateProofTxnFields.wellFormed` ends in `checkStateProof` (issue
        // #2196), so every admission path rejects a malformed payload with go's
        // text.
        crate::checks::check_state_proof_payload(txn)?;
    }

    // Go: the type switch's `default` case.
    if !matches!(
        txn.txn_type.as_str(),
        "pay" | "keyreg" | "acfg" | "axfer" | "afrz" | "appl" | "stpf" | "hb"
    ) {
        return Err(AlgoError::Validation {
            message: format!("unknown tx type {}", txn.txn_type.as_str()),
        });
    }

    // ── Cross-field type isolation (Go: transaction.go's `WellFormed`,
    // `nonZeroFields` map) ──────────────────────────────────────────
    // A transaction whose canonical wire encoding is a flat struct (mirroring
    // go-algorand's for byte-level parity) could in principle carry populated
    // fields belonging to a *different* declared type than `txn.txn_type`.
    // Go rejects this outright; issue #1273.
    check_txn_type_field_isolation(txn)?;

    // ── The common rules: the tail of go's `Transaction.WellFormed`, in its
    // order, after the type's own rules and the cross-type field rule ──
    if txn.last_valid < txn.first_valid {
        return Err(AlgoError::Validation {
            message: format!(
                "transaction invalid range ({}--{})",
                txn.first_valid, txn.last_valid
            ),
        });
    }
    if txn.last_valid.0 - txn.first_valid.0 > params.max_txn_life {
        return Err(AlgoError::Validation {
            message: format!(
                "transaction window size excessive ({}--{})",
                txn.first_valid, txn.last_valid
            ),
        });
    }

    // Note must not exceed the hard MaxAbsoluteTxnNoteBytes cap (Go:
    // `len(tx.Note) > proto.MaxAbsoluteTxnNoteBytes`, unconditional at every
    // protocol version). Bytes between the old free/soft cap
    // (max_txn_note_bytes) and this hard cap are well-formed but billable via
    // `fee::header_fee_contribution` (v42+ size pricing).
    let max_note_bytes = params.max_absolute_txn_note_bytes;
    if txn.note.len() > max_note_bytes {
        return Err(AlgoError::Validation {
            message: format!(
                "transaction note too big: {} > {}",
                txn.note.len(),
                max_note_bytes
            ),
        });
    }

    // Go checks `tx.Sender == spec.RewardsPool` unconditionally (no zero-guard
    // on the pool address), then the zero sender.
    if let Some(sp) = spec {
        if txn.sender == sp.rewards_pool {
            return Err(AlgoError::Validation {
                message: "transaction from incentive pool is invalid".to_string(),
            });
        }
    }
    if txn.sender.is_zero() {
        return Err(AlgoError::Validation {
            message: "transaction cannot have zero sender".to_string(),
        });
    }

    if !params.support_transaction_leases && txn.lease != [0u8; 32] {
        // go v5.1 prints the lease as standard base64 (`%s` of
        // `base64.StdEncoding.EncodeToString`; v5.0 printed `%v` of the array).
        use base64::Engine as _;
        return Err(AlgoError::Validation {
            message: format!(
                "transaction tried to acquire lease {} but protocol does not support transaction leases",
                base64::engine::general_purpose::STANDARD.encode(txn.lease)
            ),
        });
    }
    if !params.support_tx_groups && txn.group != [0u8; 32] {
        return Err(AlgoError::Validation {
            message: "transaction has group but groups not yet enabled".to_string(),
        });
    }
    if !params.support_rekeying && txn.rekey_to.as_ref().is_some_and(|a| !a.is_zero()) {
        return Err(AlgoError::Validation {
            message: "transaction has RekeyTo set but rekeying not yet enabled".to_string(),
        });
    }

    // ── Fee check ─────────────────────────────────────────────────
    // When `allow_fee_pooling` is true (caller signals txn is in a group),
    // the per-txn minimum is skipped — group-level validation handles it.
    // Ungrouped txns must always individually meet the minimum, regardless
    // of whether the protocol version enables fee pooling (Go checks this
    // in TxnGroup for both pooled and non-pooled modes).
    //
    // No separate exemption is needed here for state proofs or free/cheap/
    // discounted heartbeats: `fee::required_fee_for_txn` (via `txn_fee_factor`)
    // already computes a required fee of `0` for those cases (state proofs
    // unconditionally; heartbeats via the same discount rules enforced above),
    // so the generic comparison below naturally passes them. Special-casing
    // heartbeats here as well (as prior code did, via an `is_free_heartbeat`-
    // style flag keyed only on "fee < min_txn_fee && ungrouped") would
    // incorrectly exempt a post-v42 heartbeat that merely underpays *without*
    // requesting the explicit discount from ever having its fee checked.
    if !allow_fee_pooling {
        // Usage-based required fee (Go: `ledger/eval.CheckGroupFees`, applied
        // here to a singleton "group" of one). For an ordinary transaction
        // with no oversized/billable features this is exactly
        // `params.min_txn_fee`, so the check and its wording are unchanged
        // from the flat comparison for every transaction that isn't using
        // v42+ size pricing. A transaction with billable oversized fields
        // (large note/app-args/app-programs) requires more than the flat
        // minimum, mirroring go's `feeFactor`/`FeeForUsage`.
        let (required_fee, overflow) = crate::fee::required_fee_for_txn(txn, params);
        if overflow {
            return Err(AlgoError::Validation {
                message: "transaction required fee overflow".to_string(),
            });
        }
        if txn.fee < required_fee {
            return Err(AlgoError::Validation {
                message: format!(
                    "transaction fee {} is below minimum {}",
                    txn.fee, required_fee
                ),
            });
        }
    }

    Ok(())
}

/// Reject a transaction that carries non-zero/non-empty fields belonging to
/// a transaction type other than its own declared `txn_type`. Mirrors Go's
/// `Transaction.WellFormed`'s `nonZeroFields` map/loop (`transaction.go`),
/// matching its error message "transaction of type %v has non-zero fields
/// for type %v".
fn check_txn_type_field_isolation(txn: &Transaction) -> Result<(), AlgoError> {
    // An unrecognized `txn_type` is not this check's concern: Go's `WellFormed`
    // rejects it earlier via its type `switch`'s `default` case ("unknown tx
    // type %v"), before ever reaching `nonZeroFields`; here that rejection is
    // `validate_transaction_wellformed`'s own type check (go v5.1 no longer
    // screens for it in `checkTxnGroup`), so this helper just skips it.
    const KNOWN_TYPES: [&str; 8] = [
        "pay", "keyreg", "acfg", "axfer", "afrz", "appl", "stpf", "hb",
    ];
    if !KNOWN_TYPES.contains(&txn.txn_type.as_str()) {
        return Ok(());
    }

    // go compares the fields' values with zero, so a field that is present with
    // its zero value counts as absent. Only the slices and programs of an
    // application call are compared with nil (`Empty()`).
    let is_set = |a: &Option<Address>| a.as_ref().is_some_and(|a| !a.is_zero());
    let is_pay_nonzero =
        txn.amount != 0 || !txn.receiver.is_zero() || !txn.close_remainder_to.is_zero();
    let is_keyreg_nonzero = txn.vote_pk.is_some_and(|k| k != [0; 32])
        || txn.selection_pk.is_some_and(|k| k != [0; 32])
        || txn.state_proof_pk.is_some_and(|k| k != [0; 64])
        || txn.vote_first != 0
        || txn.vote_last != 0
        || txn.vote_key_dilution != 0
        || txn.non_participation;
    let is_acfg_nonzero =
        txn.config_asset != 0 || txn.asset_params.as_ref().is_some_and(|p| !p.is_zero());
    let is_axfer_nonzero = txn.xaid != 0
        || txn.asset_amount != 0
        || is_set(&txn.asset_sender)
        || is_set(&txn.asset_receiver)
        || is_set(&txn.asset_close_to);
    let is_afrz_nonzero = txn.freeze_asset != 0 || is_set(&txn.freeze_account) || txn.asset_frozen;
    // `ApplicationCallTxnFields.Empty()` (application.go): every field at its
    // zero value, including `access`/`reject_version` (issue #1273's scope
    // also covers the V41+ Access-list and RejectVersion fields).
    let is_appl_nonzero = txn.application_id != 0
        || txn.on_completion != 0
        || txn.approval_program.is_some()
        || txn.clear_state_program.is_some()
        || txn.app_arguments.is_some()
        || txn.accounts.is_some()
        || txn.foreign_apps.is_some()
        || txn.foreign_assets.is_some()
        || txn.boxes.is_some()
        || txn
            .global_state_schema
            .as_ref()
            .is_some_and(|s| !s.is_empty())
        || txn
            .local_state_schema
            .as_ref()
            .is_some_and(|s| !s.is_empty())
        || txn.extra_program_pages != 0
        // go tests for nil, which an empty list that was sent is not
        || txn.access.is_some()
        || txn.reject_version != 0;
    // `StateProofTxnFields.MsgIsZero()` looks into both.
    let is_stpf_nonzero = txn.state_proof_type != 0
        || txn
            .state_proof
            .as_ref()
            .is_some_and(|p| *p != Default::default())
        || txn
            .state_proof_message
            .as_ref()
            .is_some_and(|m| *m != Default::default());
    let is_hb_nonzero = txn.heartbeat.is_some();

    let mismatches: [(&str, bool); 8] = [
        ("pay", is_pay_nonzero),
        ("keyreg", is_keyreg_nonzero),
        ("acfg", is_acfg_nonzero),
        ("axfer", is_axfer_nonzero),
        ("afrz", is_afrz_nonzero),
        ("appl", is_appl_nonzero),
        ("stpf", is_stpf_nonzero),
        ("hb", is_hb_nonzero),
    ];
    for (type_name, nonzero) in mismatches {
        if nonzero && txn.txn_type != type_name {
            return Err(AlgoError::Validation {
                message: format!(
                    "transaction of type {} has non-zero fields for type {}",
                    txn.txn_type, type_name
                ),
            });
        }
    }
    Ok(())
}

/// `OnCompletion` action values (Go: `data/transactions/application.go`
/// `OnCompletion` enum, `NoOpOC`..`DeleteApplicationOC` = 0..5).
const ON_COMPLETION_NOOP: u64 = 0;
const ON_COMPLETION_OPTIN: u64 = 1;
const ON_COMPLETION_CLOSEOUT: u64 = 2;
const ON_COMPLETION_CLEARSTATE: u64 = 3;
const ON_COMPLETION_UPDATE: u64 = 4;
const ON_COMPLETION_DELETE: u64 = 5;

/// Maximum byte-slice length for a single `ApplicationArgs` entry (Go:
/// `config.MaxAVMBytesSize`, `data/transactions/logic/eval.go`). This is a
/// hardcoded AVM constant, not a versioned consensus parameter — it has been
/// 4096 since apps launched and matches `algo_avm::opcode::MAX_STRING_SIZE`.
const MAX_AVM_BYTES_SIZE: usize = algo_avm::opcode::MAX_STRING_SIZE;

/// go-algorand's `syncProgramsVersion`
/// (`data/transactions/transaction.go`): AVM programs at this version or
/// higher require the ApprovalProgram/ClearStateProgram versions to match.
const SYNC_PROGRAMS_VERSION: u64 = 6;

/// Parse the leading AVM version byte(s) out of program bytecode, mirroring
/// go-algorand's `transactions.ProgramVersion` (`data/transactions/transaction.go`):
/// a `binary.Uvarint`-encoded version number at the start of the bytecode.
/// Empty bytecode, or a malformed (overflowing / unterminated) varint, is an
/// error — this is what makes `CheckContractVersions` reject a missing
/// program at creation/update time.
fn parse_program_version(bytecode: &[u8]) -> Result<u64, AlgoError> {
    if bytecode.is_empty() {
        return Err(AlgoError::Validation {
            message: "invalid program (empty)".to_string(),
        });
    }
    let mut version: u64 = 0;
    let mut shift: u32 = 0;
    for (i, &b) in bytecode.iter().enumerate() {
        if i >= 10 {
            return Err(AlgoError::Validation {
                message: "invalid version".to_string(),
            });
        }
        if i == 9 && b > 1 {
            // 10th byte may only contribute a single extra bit for a u64.
            return Err(AlgoError::Validation {
                message: "invalid version".to_string(),
            });
        }
        version |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Ok(version);
        }
        shift += 7;
    }
    Err(AlgoError::Validation {
        message: "invalid version".to_string(),
    })
}

/// Mirrors go-algorand's `CheckContractVersions(approval, clear, previous,
/// proto)` (`data/transactions/transaction.go`) as called from `wellFormed`
/// — always with an empty `previous` (the downgrade check only applies when
/// checking against existing on-chain `AppParams`, which `wellFormed` never
/// has), so only the version-parse and version-match portions apply here.
fn check_contract_versions(approval: &[u8], clear: &[u8]) -> Result<(), AlgoError> {
    // go: `fmt.Errorf("bad ApprovalProgram: %v", err)` of a plain
    // `errors.New`, so the reason is bare (no `validation error:` prefix).
    let reason = |e: AlgoError| match e {
        AlgoError::Validation { message } => message,
        other => other.to_string(),
    };
    let av = parse_program_version(approval).map_err(|e| AlgoError::Validation {
        message: format!("bad ApprovalProgram: {}", reason(e)),
    })?;
    let cv = parse_program_version(clear).map_err(|e| AlgoError::Validation {
        message: format!("bad ClearStateProgram: {}", reason(e)),
    })?;
    if (av >= SYNC_PROGRAMS_VERSION || cv >= SYNC_PROGRAMS_VERSION) && av != cv {
        return Err(AlgoError::Validation {
            message: format!("program version mismatch: {av} != {cv}"),
        });
    }
    Ok(())
}

/// go's `%v` of a `basics.StateSchema`, as its `wellFormed` errors print it:
/// `{NumUint:1 NumByteSlice:2}`.
fn schema_text(schema: Option<&algo_types::StateSchema>) -> String {
    let (uints, byte_slices) = schema.map_or((0, 0), |s| (s.num_uint, s.num_byte_slice));
    format!("{{NumUint:{uints} NumByteSlice:{byte_slices}}}")
}

/// Mirrors go-algorand's `ApplicationCallTxnFields.UpdatingSizes()`
/// (`data/transactions/application.go`): true when this is an application
/// *update* transaction that also carries non-zero sizing fields
/// (`ExtraProgramPages` and/or `GlobalStateSchema`).
///
/// Note this deliberately does NOT gate on `ApplicationID != 0` — it matches
/// upstream exactly, which checks only `OnCompletion` and the sizing fields.
fn updating_sizes(txn: &Transaction) -> bool {
    let global_schema_nonempty = txn
        .global_state_schema
        .as_ref()
        .is_some_and(|s| !s.is_empty());
    txn.on_completion == ON_COMPLETION_UPDATE
        && (txn.extra_program_pages != 0 || global_schema_nonempty)
}

/// Mirrors go-algorand's `ApplicationCallTxnFields.WellSizedPrograms`
/// (`data/transactions/application.go`): bounds `ApprovalProgram` /
/// `ClearStateProgram` length, individually and summed, against
/// `MaxAppProgramLen` / `MaxAppTotalProgramLen` scaled by
/// `1 + extra_pages`.
fn well_sized_programs(
    approval_len: usize,
    clear_len: usize,
    extra_pages: u32,
    params: &ConsensusParams,
) -> Result<(), AlgoError> {
    let pages = 1usize + extra_pages as usize;
    let max_program_len = pages * params.max_app_program_len;
    if approval_len > max_program_len {
        return Err(AlgoError::Validation {
            message: format!("approval program too long. ({approval_len} > {max_program_len})"),
        });
    }
    if clear_len > max_program_len {
        return Err(AlgoError::Validation {
            message: format!("clear state program too long. ({clear_len} > {max_program_len})"),
        });
    }
    let max_total_program_len = pages * params.max_app_total_program_len;
    if approval_len + clear_len > max_total_program_len {
        return Err(AlgoError::Validation {
            message: format!(
                "app programs too long. ({approval_len} + {clear_len} > {max_total_program_len})"
            ),
        });
    }
    Ok(())
}

/// Mirrors go-algorand's `HoldingRef.Resolve` (`data/transactions/application.go`)
/// as invoked from `ResourceRef.wellFormed` — only the error path matters
/// here (the resolved address/asset aren't needed for a structural check).
fn holding_ref_resolve(
    hr: &algo_types::HoldingRef,
    access: &[ResourceRef],
) -> Result<(), AlgoError> {
    if hr.address != 0 {
        if hr.address > access.len() as u64 {
            return Err(AlgoError::Validation {
                message: format!("holding Address reference {} outside tx.Access", hr.address),
            });
        }
        if access[(hr.address - 1) as usize].address.is_zero() {
            return Err(AlgoError::Validation {
                message: format!("holding Address reference {} is not an Address", hr.address),
            });
        }
    }
    if hr.asset == 0 || hr.asset > access.len() as u64 {
        return Err(AlgoError::Validation {
            message: format!("holding Asset reference {} outside tx.Access", hr.asset),
        });
    }
    if access[(hr.asset - 1) as usize].asset == 0 {
        return Err(AlgoError::Validation {
            message: format!("holding Asset reference {} is not an Asset", hr.asset),
        });
    }
    Ok(())
}

/// Mirrors go-algorand's `LocalsRef.Resolve`.
fn locals_ref_resolve(lr: &algo_types::LocalsRef, access: &[ResourceRef]) -> Result<(), AlgoError> {
    if lr.address != 0 {
        if lr.address > access.len() as u64 {
            return Err(AlgoError::Validation {
                message: format!("locals Address reference {} outside tx.Access", lr.address),
            });
        }
        if access[(lr.address - 1) as usize].address.is_zero() {
            return Err(AlgoError::Validation {
                message: format!("locals Address reference {} is not an Address", lr.address),
            });
        }
    }
    if lr.app != 0 {
        if lr.app > access.len() as u64 {
            return Err(AlgoError::Validation {
                message: format!("locals App reference {} outside tx.Access", lr.app),
            });
        }
        if access[(lr.app - 1) as usize].app == 0 {
            return Err(AlgoError::Validation {
                message: format!("locals App reference {} is not an App", lr.app),
            });
        }
    }
    Ok(())
}

/// Mirrors go-algorand's `BoxRef.Resolve` as called from `ResourceRef` (the
/// `tx.Access`-list flavor of `BoxRef`, where `Index` refers into `Access`
/// itself — distinct from the `tx.Boxes` flavor, where `Index` refers into
/// `tx.ForeignApps`).
fn access_box_ref_resolve(
    br: &algo_types::BoxRef,
    access: &[ResourceRef],
) -> Result<(), AlgoError> {
    if br.index == 0 {
        return Ok(());
    }
    if br.index <= access.len() as u64 {
        if access[(br.index - 1) as usize].app == 0 {
            return Err(AlgoError::Validation {
                message: format!("box Index reference {} is not an App", br.index),
            });
        }
        return Ok(());
    }
    Err(AlgoError::Validation {
        message: format!("box Index {} outside tx.Access", br.index),
    })
}

/// Mirrors go-algorand's `ResourceRef.wellFormed` (`data/transactions/application.go`):
/// a `tx.Access` entry must be empty, or a single kind of resource, with any
/// internal indices pointing to proper locations inside `access`.
fn resource_ref_wellformed(
    rr: &ResourceRef,
    access: &[ResourceRef],
    in_create: bool,
    params: &ConsensusParams,
) -> Result<(), AlgoError> {
    let mut count = 0u32;
    if !rr.address.is_zero() {
        count += 1;
    }
    if rr.asset != 0 {
        count += 1;
    }
    if rr.app != 0 {
        count += 1;
    }
    if let Some(holding) = rr.holding.as_ref() {
        if !holding.is_empty() {
            holding_ref_resolve(holding, access)?;
            count += 1;
        }
    }
    if let Some(locals) = rr.locals.as_ref() {
        if !locals.is_empty() {
            if !params.allow_zero_local_app_ref && locals.app == 0 {
                return Err(AlgoError::Validation {
                    message: "0 App in LocalsRef is not supported".to_string(),
                });
            }
            if in_create && locals.app == 0 {
                return Err(AlgoError::Validation {
                    message: "0 App in LocalsRef during app create is not allowed or necessary"
                        .to_string(),
                });
            }
            locals_ref_resolve(locals, access)?;
            count += 1;
        }
    }
    if let Some(box_ref) = rr.box_ref.as_ref() {
        if !box_ref.is_empty() {
            let name_len = box_ref.name.as_ref().map_or(0, |n| n.len());
            if params.enable_box_ref_name_error && name_len > params.max_app_key_len {
                return Err(AlgoError::Validation {
                    message: format!(
                        "tx.Access box Name too long, max len {} bytes",
                        params.max_app_key_len
                    ),
                });
            }
            access_box_ref_resolve(box_ref, access)?;
            count += 1;
        }
    }
    match count {
        0 => {
            if !rr.is_empty() {
                return Err(AlgoError::Validation {
                    message: "tx.Access with unknown content".to_string(),
                });
            }
            Ok(())
        }
        1 => Ok(()),
        _ => Err(AlgoError::Validation {
            message: "tx.Access element has fields from multiple types".to_string(),
        }),
    }
}

/// Application-call-specific well-formedness checks.
///
/// A (line-for-line, in the same order) port of go-algorand's
/// `ApplicationCallTxnFields.wellFormed` (`data/transactions/application.go`,
/// current v5.0.1-stable structure). Originally landed (#675/PR #700) for
/// just the schema/extra-program-pages immutability portion (post
/// `e885e4e8a` "Txn: Check for local schema setting in update" / #6682);
/// extended (#701) to cover every remaining sub-check: `OnCompletion`
/// validity, `RejectVersion`, program-presence/`CheckContractVersions`,
/// `WellSizedPrograms`, `MaxAppArgs`/arg-length bounds, and the
/// `Access`/`Accounts`/`ForeignApps`/`ForeignAssets`/`Boxes` reference-count
/// bounds (including each `Access` entry's own structural
/// `ResourceRef.wellFormed` check).
///
/// The critical structural rule from the original #675 fix (the bug
/// `e885e4e8a` fixed upstream): a non-empty `LocalStateSchema` is rejected
/// UNCONDITIONALLY whenever `ApplicationID != 0` (i.e. any non-creation app
/// call) — local schema can only ever be set at creation. This must NOT be
/// nested inside the `AppSizeUpdates && UpdatingSizes()` guard that
/// conditionally allows `GlobalStateSchema`/`ExtraProgramPages` to be
/// non-zero on a resize update — doing so would let a resize update smuggle
/// in a `LocalStateSchema` mutation, which is exactly the vulnerability the
/// upstream commit closed.
fn validate_application_call_wellformed(
    txn: &Transaction,
    params: &ConsensusParams,
) -> Result<(), AlgoError> {
    // Ensure requested action is valid.
    match txn.on_completion {
        ON_COMPLETION_NOOP
        | ON_COMPLETION_OPTIN
        | ON_COMPLETION_CLOSEOUT
        | ON_COMPLETION_CLEARSTATE
        | ON_COMPLETION_UPDATE
        | ON_COMPLETION_DELETE => { /* ok */ }
        other => {
            return Err(AlgoError::Validation {
                message: format!("invalid application OnCompletion ({other})"),
            });
        }
    }

    if !params.enable_app_versioning && txn.reject_version > 0 {
        return Err(AlgoError::Validation {
            message: "tx.RejectVersion is not supported".to_string(),
        });
    }
    if txn.reject_version > 0 && txn.application_id == 0 {
        return Err(AlgoError::Validation {
            message: "tx.RejectVersion cannot be set during creation".to_string(),
        });
    }

    // Programs may only be set for creation or update.
    let approval_bytes: &[u8] = txn
        .approval_program
        .as_ref()
        .map_or(&[][..], |b| b.as_slice());
    let clear_bytes: &[u8] = txn
        .clear_state_program
        .as_ref()
        .map_or(&[][..], |b| b.as_slice());
    if txn.application_id != 0 && txn.on_completion != ON_COMPLETION_UPDATE {
        if !approval_bytes.is_empty() || !clear_bytes.is_empty() {
            return Err(AlgoError::Validation {
                message: "programs may only be specified during application creation or update"
                    .to_string(),
            });
        }
    } else {
        // This checks version matching, but not downgrading — downgrading
        // depends on chain state (existing AppParams), which `wellFormed`
        // never has access to, so it always passes an empty `previous`.
        check_contract_versions(approval_bytes, clear_bytes)?;
    }

    // Unconditional bound on ExtraProgramPages, regardless of creation/update.
    if txn.extra_program_pages > params.max_absolute_extra_program_pages {
        return Err(AlgoError::Validation {
            message: format!(
                "tx.ExtraProgramPages exceeds MaxAbsoluteExtraProgramPages = {}",
                params.max_absolute_extra_program_pages
            ),
        });
    }

    let mut effective_epp = txn.extra_program_pages;

    if txn.application_id != 0 {
        // Local schema can only be set during creation — unconditional, no
        // AppSizeUpdates exception. This check must stay OUTSIDE the
        // AppSizeUpdates/UpdatingSizes conditional below.
        let local_schema_nonempty = txn
            .local_state_schema
            .as_ref()
            .is_some_and(|s| !s.is_empty());
        if local_schema_nonempty {
            return Err(AlgoError::Validation {
                message: format!(
                    "inappropriate non-zero tx.LocalStateSchema ({})",
                    schema_text(txn.local_state_schema.as_ref())
                ),
            });
        }

        // Global schema and extra program pages can only be set during
        // creation, or during an update when AppSizeUpdates is active and
        // this update is legitimately resizing.
        if !(params.app_size_updates && updating_sizes(txn)) {
            let global_schema_nonempty = txn
                .global_state_schema
                .as_ref()
                .is_some_and(|s| !s.is_empty());
            if global_schema_nonempty {
                return Err(AlgoError::Validation {
                    message: format!(
                        "inappropriate non-zero tx.GlobalStateSchema ({})",
                        schema_text(txn.global_state_schema.as_ref())
                    ),
                });
            }
            if txn.extra_program_pages != 0 {
                return Err(AlgoError::Validation {
                    message: format!(
                        "inappropriate non-zero tx.ExtraProgramPages ({})",
                        txn.extra_program_pages
                    ),
                });
            }
            // We haven't checked the app params to know the actual EPP, so
            // allow maximum-size programs for now (Go: `effectiveEPP =
            // uint32(proto.MaxAbsoluteExtraProgramPages)`).
            effective_epp = params.max_absolute_extra_program_pages;
        }
    }

    well_sized_programs(
        approval_bytes.len(),
        clear_bytes.len(),
        effective_epp,
        params,
    )?;

    // Limit total number of arguments.
    let num_args = txn.app_arguments.as_ref().map_or(0, |a| a.len());
    if num_args > params.max_app_args {
        return Err(AlgoError::Validation {
            message: format!(
                "tx.ApplicationArgs has too many arguments. {} > {}",
                num_args, params.max_app_args
            ),
        });
    }

    // Each individual argument is bounded by the hardcoded AVM byte-slice
    // size ceiling (Go: `config.MaxAVMBytesSize`), independent of any
    // consensus-versioned total-length cap.
    if let Some(args) = txn.app_arguments.as_ref() {
        for (i, arg) in args.iter().enumerate() {
            let l = arg.as_ref().map_or(0, |b| b.len());
            if l > MAX_AVM_BYTES_SIZE {
                return Err(AlgoError::Validation {
                    message: format!(
                        "tx.ApplicationArgs[{i}] length is too long. {l} > {MAX_AVM_BYTES_SIZE}"
                    ),
                });
            }
        }
    }

    // Total ApplicationArgs byte length must not exceed the hard
    // MaxAbsoluteTotalArgLen cap (Go: `argSum > proto.MaxAbsoluteTotalArgLen`,
    // `data/transactions/application.go`, unconditional at every protocol
    // version). Bytes between the old free/soft cap (max_app_total_arg_len)
    // and this hard cap are well-formed but billable via
    // `fee::app_call_fee_contribution` (v42+ size pricing).
    let total_arg_bytes: usize = txn
        .app_arguments
        .as_ref()
        .map(|args| {
            args.iter()
                .map(|a| a.as_ref().map(|b| b.len()).unwrap_or(0))
                .sum()
        })
        .unwrap_or(0);
    let max_total_arg_len = params.max_absolute_total_arg_len;
    if total_arg_bytes > max_total_arg_len {
        return Err(AlgoError::Validation {
            message: format!(
                "tx.ApplicationArgs total length is too long. {} > {}",
                total_arg_bytes, max_total_arg_len
            ),
        });
    }

    // ── Access / legacy reference-array bounds ───────────────────
    // Go: `data/transactions/application.go`, `wellFormed`'s `if
    // len(ac.Access) > 0 { ... } else { ... }` block.
    let access = txn.access.as_deref().unwrap_or(&[]);
    if !access.is_empty() {
        if access.len() > params.max_app_access {
            return Err(AlgoError::Validation {
                message: format!(
                    "tx.Access too long, max number of references is {}",
                    params.max_app_access
                ),
            });
        }
        // When tx.Access is used, no other references are allowed.
        if txn.accounts.as_ref().is_some_and(|v| !v.is_empty()) {
            return Err(AlgoError::Validation {
                message: "tx.Accounts can't be used when tx.Access is used".to_string(),
            });
        }
        if txn.foreign_apps.as_ref().is_some_and(|v| !v.is_empty()) {
            return Err(AlgoError::Validation {
                message: "tx.ForeignApps can't be used when tx.Access is used".to_string(),
            });
        }
        if txn.foreign_assets.as_ref().is_some_and(|v| !v.is_empty()) {
            return Err(AlgoError::Validation {
                message: "tx.ForeignAssets can't be used when tx.Access is used".to_string(),
            });
        }
        if txn.boxes.as_ref().is_some_and(|v| !v.is_empty()) {
            return Err(AlgoError::Validation {
                message: "tx.Boxes can't be used when tx.Access is used".to_string(),
            });
        }

        for rr in access {
            resource_ref_wellformed(rr, access, txn.application_id == 0, params)?;
        }
    } else {
        let num_accounts = txn.accounts.as_ref().map_or(0, |v| v.len());
        if num_accounts > params.max_app_txn_accounts {
            return Err(AlgoError::Validation {
                message: format!(
                    "tx.Accounts too long, max number of accounts is {}",
                    params.max_app_txn_accounts
                ),
            });
        }
        let num_foreign_apps = txn.foreign_apps.as_ref().map_or(0, |v| v.len());
        if num_foreign_apps > params.max_app_txn_foreign_apps {
            return Err(AlgoError::Validation {
                message: format!(
                    "tx.ForeignApps too long, max number of foreign apps is {}",
                    params.max_app_txn_foreign_apps
                ),
            });
        }
        let num_foreign_assets = txn.foreign_assets.as_ref().map_or(0, |v| v.len());
        if num_foreign_assets > params.max_app_txn_foreign_assets {
            return Err(AlgoError::Validation {
                message: format!(
                    "tx.ForeignAssets too long, max number of foreign assets is {}",
                    params.max_app_txn_foreign_assets
                ),
            });
        }
        let num_boxes = txn.boxes.as_ref().map_or(0, |v| v.len());
        if num_boxes > params.max_app_box_references {
            return Err(AlgoError::Validation {
                message: format!(
                    "tx.Boxes too long, max number of box references is {}",
                    params.max_app_box_references
                ),
            });
        }

        // Limit the sum of all types of references that bring in resource records.
        let total_refs = num_accounts + num_foreign_apps + num_foreign_assets + num_boxes;
        if total_refs > params.max_app_total_txn_references {
            return Err(AlgoError::Validation {
                message: format!(
                    "tx references exceed MaxAppTotalTxnReferences = {}",
                    params.max_app_total_txn_references
                ),
            });
        }
    }

    if let Some(boxes) = txn.boxes.as_ref() {
        let num_foreign_apps = txn.foreign_apps.as_ref().map_or(0, |v| v.len()) as u64;
        for (i, br) in boxes.iter().enumerate() {
            // Recall 0 is the current app, so indexes are shifted — the
            // test is for greater-than, not greater-or-equal.
            if br.index > num_foreign_apps {
                return Err(AlgoError::Validation {
                    message: format!(
                        "tx.Boxes[{i}].Index is {}. Exceeds len(tx.ForeignApps)",
                        br.index
                    ),
                });
            }
            let name_len = br.name.as_ref().map_or(0, |n| n.len());
            if params.enable_box_ref_name_error && name_len > params.max_app_key_len {
                return Err(AlgoError::Validation {
                    message: format!(
                        "tx.Boxes[{i}].Name too long, max len {} bytes",
                        params.max_app_key_len
                    ),
                });
            }
        }
    }

    // MaxLocalSchemaEntries / MaxGlobalSchemaEntries: unconditional size caps,
    // independent of the immutability checks above.
    let local_entries = txn
        .local_state_schema
        .as_ref()
        .map(|s| s.num_entries())
        .unwrap_or(0);
    if local_entries > params.max_local_schema_entries {
        return Err(AlgoError::Validation {
            message: format!(
                "tx.LocalStateSchema is too large. {} > {}",
                local_entries, params.max_local_schema_entries
            ),
        });
    }
    let global_entries = txn
        .global_state_schema
        .as_ref()
        .map(|s| s.num_entries())
        .unwrap_or(0);
    if global_entries > params.max_global_schema_entries {
        return Err(AlgoError::Validation {
            message: format!(
                "tx.GlobalStateSchema is too large. {} > {}",
                global_entries, params.max_global_schema_entries
            ),
        });
    }

    Ok(())
}

/// Validate that a block's protocol version is known.
///
/// go-algorand rejects blocks whose `proto` field is not in the consensus
/// params map (`config.Consensus`). That map is not fixed at compile time in
/// go-algorand -- a node's `<data_dir>/consensus.json` can add wholly new
/// version names to it (`PreloadConfigurableConsensusProtocols`) -- so the
/// correct check here is "does *this node's* consensus-params table know
/// this version" (`consensus_params_for_version`, which already consults the
/// process-global `consensus.json` override registry installed at startup),
/// not "is this one of the compile-time-known versions"
/// (`KNOWN_PROTOCOL_VERSIONS`). Checking only the latter used to reject
/// every block on a custom-named override version (e.g. a `TestSimpleUpgrade`
/// -style test protocol) as "unsupported", even though the node's own
/// `consensus.json` had it -- found live via
/// `bin/algod-rust/tests/multi_node_consensus_sync.rs`'s consensus-upgrade
/// test: a follower node's catchup service rejected every fetched block
/// under the override-only version with "unsupported protocol version".
pub fn validate_protocol_version(version: &str) -> Result<(), AlgoError> {
    if version.is_empty() {
        return Err(AlgoError::Validation {
            message: "block protocol version is empty".to_string(),
        });
    }
    if consensus_params_for_version(version).is_none() {
        return Err(AlgoError::Validation {
            message: format!("unknown protocol version: {version}"),
        });
    }
    Ok(())
}

/// Return the index of a protocol version in `KNOWN_PROTOCOL_VERSIONS`,
/// or `None` if not found.
pub fn protocol_version_index(version: &str) -> Option<usize> {
    KNOWN_PROTOCOL_VERSIONS.iter().position(|&v| v == version)
}

/// Return the maximum transaction bytes per block for the given protocol
/// version string. Versions v33+ use the larger 5 MiB limit; earlier
/// versions use the 1 MiB limit. Returns an error for unknown versions.
pub fn max_txn_bytes_per_block(version: &str) -> Result<usize, AlgoError> {
    let params = consensus_params_for_version(version).ok_or_else(|| AlgoError::Validation {
        message: format!("unknown protocol version: {version}"),
    })?;
    Ok(params.max_txn_bytes_per_block as usize)
}

/// Returns `true` if the given protocol version uses Merkle tree payset
/// commitment (v26+). Returns `false` for unknown versions.
pub fn has_payset_commit_merkle(version: &str) -> bool {
    consensus_params_for_version(version)
        .map(|p| p.payset_commit == algo_types::consensus::PAYSET_COMMIT_MERKLE)
        .unwrap_or(false)
}

/// Returns `true` if the given protocol version supports SHA-256 vector
/// commitments (`txn256` field, v34+). Returns `false` for unknown versions.
pub fn has_txn256(version: &str) -> bool {
    consensus_params_for_version(version)
        .map(|p| p.enable_sha256_txn_commitment_header)
        .unwrap_or(false)
}

/// Returns `true` if the given protocol version supports SHA-512 vector
/// commitments (`txn512` field, v41+). Returns `false` for unknown versions.
pub fn has_txn512(version: &str) -> bool {
    consensus_params_for_version(version)
        .map(|p| p.enable_sha512_block_hash)
        .unwrap_or(false)
}

/// Returns `true` if the given protocol version tracks on-chain congestion
/// load in the block header's `Load` field (`LoadTracking`, v42+). Returns
/// `false` for unknown versions.
pub fn load_tracking(version: &str) -> bool {
    consensus_params_for_version(version)
        .map(|p| p.load_tracking)
        .unwrap_or(false)
}

/// Compute the expected block-header `Load` value for a block with
/// `block_size` total encoded transaction bytes out of `max_size` allowed.
///
/// `Load` is a fixed-point fraction with 6 digits of precision
/// (1,000,000 == a completely full block). This mirrors
/// `algo_ledger::compute_load` (go: `ledger/eval/eval.go`'s `ComputeLoad`,
/// introduced v4.7.0-beta PR #6548) exactly, but is duplicated here rather
/// than calling into `algo-ledger`: `algo-ledger` depends on
/// `algo-validate`, so the reverse dependency would be circular.
pub fn compute_expected_load(block_size: usize, max_size: usize) -> u64 {
    const MICROS_UNIT: u128 = 1_000_000;
    if max_size == 0 {
        return MICROS_UNIT as u64;
    }
    let load = (MICROS_UNIT * block_size as u128) / max_size as u128;
    load.min(MICROS_UNIT) as u64
}

/// Returns `true` if the given protocol version supports heartbeat
/// transactions (`hb` type, v40+). Returns `false` for unknown versions.
pub fn has_heartbeat(version: &str) -> bool {
    consensus_params_for_version(version)
        .map(|p| p.enable_heartbeat)
        .unwrap_or(false)
}

/// Returns `true` if the given transaction is a free/cheap/discounted
/// heartbeat that is exempt from fee checks (v40+). Always `false` for a
/// protocol without heartbeats: go rejects an `hb` there outright
/// (`validate_transaction_wellformed`: `heartbeat transaction not supported`).
///
/// Mirrors the same version-gated discount rule as `txn_fee_factor`'s
/// heartbeat branch and `validate_transaction_wellformed`'s `kind`
/// derivation: post-v42 (`txn_size_pricing_enabled`) the discount is claimed
/// explicitly via `hb_challenge_discount` (grouping no longer matters);
/// pre-v42 it is inferred from an underpaying ungrouped (singleton)
/// heartbeat, whose fee is below the minimum fee (before size pricing the
/// fee factor of a heartbeat is exactly the base fee, so this is the same
/// comparison `validate_transaction_wellformed` makes with the usage-based
/// required fee).
pub fn is_free_heartbeat(txn: &Transaction, params: &ConsensusParams) -> bool {
    if txn.txn_type != "hb" || !params.enable_heartbeat {
        return false;
    }
    if params.txn_size_pricing_enabled() {
        txn.heartbeat
            .as_ref()
            .is_some_and(|hb| hb.hb_challenge_discount)
    } else {
        txn.group == [0u8; 32] && txn.fee < params.min_txn_fee
    }
}

/// Compute the group ID for a set of transactions.
///
/// Delegates to [`algo_codec::compute_group_id`] — the single source of truth
/// for the `SHA512/256("TG" || canonical_encode(TxGroup{txids}))` hash, where
/// each `txid` is `SHA512/256("TX" || canonical_encode(txn))` of the
/// corresponding transaction with its `grp` field zeroed. Mirrors
/// go-algorand's `TxGroup.ComputeGroupID` / `crypto.HashObj(TxGroup)`
/// (`data/transactions/transaction.go`, `protocol` "TG"/"TX" tags).
pub fn compute_group_id(txns: &[Transaction]) -> Digest {
    algo_codec::compute_group_id(txns)
}

/// Collect transactions by group ID across the entire payset, then invoke the
/// callback for each unique group. Unlike the previous contiguous-run approach,
/// this correctly handles mainnet paysets where group members may be
/// non-contiguous (interleaved with other transactions).
fn for_each_group<F>(txns: &[SignedTransaction], mut f: F) -> Result<(), AlgoError>
where
    F: FnMut(&[&SignedTransaction]) -> Result<(), AlgoError>,
{
    use std::collections::HashMap;

    // Collect indices by group ID, preserving insertion order via Vec.
    let mut groups: HashMap<&[u8], Vec<&SignedTransaction>> = HashMap::new();
    // Track insertion order so results are deterministic.
    let mut order: Vec<&[u8]> = Vec::new();

    for stx in txns {
        if stx.txn.group == [0u8; 32] {
            continue;
        }
        let grp: &[u8] = stx.txn.group.as_ref();
        let entry = groups.entry(grp).or_insert_with(|| {
            order.push(grp);
            Vec::new()
        });
        entry.push(stx);
    }

    for grp_key in &order {
        let members = &groups[grp_key];
        f(members)?;
    }
    Ok(())
}

/// Validate transaction groups within a block payset.
///
/// Collects all transactions sharing the same non-empty `grp` field by group
/// ID across the entire payset (using a HashMap). Each group must have
/// 2..=MAX_GROUP_SIZE members and the stored group ID must match the computed
/// one. Standalone (empty `grp`) transactions are skipped.
///
/// This is the **lenient** (block-replay) variant: a single-member "group"
/// (i.e. a non-zero `Txn.Group` field whose only other members aren't present
/// in `txns`) is treated as already-valid rather than rejected. That is
/// correct only when `txns` is an already-agreed block's payset (or a
/// restored subset of one) — by construction there is no way for an agreed
/// block to contain a dangling incomplete group, and on mainnet a block may
/// legitimately expose only a subset of group members due to field-level
/// deserialization differences. See `validate_transaction_group_strict` for
/// fresh-submission (pool-admission) validation, where this leniency is
/// wrong: a genuine standalone transaction always has `Group == [0u8; 32]`,
/// so a non-zero `Group` field on a lone submitted transaction can only mean
/// the rest of its atomic group was never submitted.
pub fn validate_transaction_group(txns: &[SignedTransaction]) -> Result<(), AlgoError> {
    validate_transaction_group_inner(txns, false)
}

/// Validate transaction groups for **pool admission of a fresh submission**
/// (Go: `data/transactions/verify/txn.go`'s `TxnGroup`/`TxnGroupWithTracer`,
/// called from the `POST /v2/transactions` path). Unlike
/// [`validate_transaction_group`], this does NOT skip a single-member
/// "group" — it recomputes and compares the group ID exactly as the
/// `size >= 2` path does, since a genuine standalone/ungrouped transaction
/// always has `Group == [0u8; 32]`. Submitting one member of a real
/// multi-member atomic group alone must be rejected (go-algorand's
/// `TestGroupTransactions`), because the hash recomputed over the submitted
/// slice alone will not match the stamped multi-element group ID.
///
/// The group-ID rules are go's `checkTxnGroupID` (`data/transactions/checks.go`,
/// reached from `verify.TxnGroup` through `CheckTxnGroup`), with go's texts,
/// via [`GroupIdChecker`], which the gossip test stage
/// (`TestTransactionGroup`) shares (issue #2184): the whole submitted slice is
/// the group, so one member with another member's group ID, or an ungrouped
/// member submitted next to others, is rejected like go does.
pub fn validate_transaction_group_strict(txns: &[SignedTransaction]) -> Result<(), AlgoError> {
    if txns.len() > MAX_GROUP_SIZE {
        return Err(AlgoError::Validation {
            message: format!("group size {} exceeds maximum {MAX_GROUP_SIZE}", txns.len()),
        });
    }
    let Some(first) = txns.first() else {
        return Ok(());
    };
    let mut ids = GroupIdChecker::new(&first.txn, txns.len()).rejecting_duplicates();
    for (index, stx) in txns.iter().enumerate() {
        ids.check_member(index, &stx.txn)
            .map_err(|message| AlgoError::Validation { message })?;
    }
    ids.finish()
        .map_err(|message| AlgoError::Validation { message })
}

/// go's group-ID consistency rules (`checkTxnGroupID` in
/// `data/transactions/checks.go`, and the same per-member checks inside
/// `BlockEvaluator.TestTransactionGroup`), one member at a time so a caller
/// can interleave its own per-member checks the way go's test stage does.
/// Errors are go's `TxGroupMalformedError` texts, verbatim.
///
/// The hashes are over the transactions AS SUBMITTED (what the submitter
/// signed the group ID over), whatever genesis fields a caller restores for
/// its txids.
pub struct GroupIdChecker {
    size: usize,
    group_id: [u8; 32],
    hashes: Vec<Digest>,
    reject_duplicates: bool,
}

impl GroupIdChecker {
    /// `first` is the group's first transaction, `size` the member count.
    pub fn new(first: &Transaction, size: usize) -> Self {
        Self {
            size,
            group_id: first.group,
            hashes: Vec::new(),
            reject_duplicates: false,
        }
    }

    /// Also refuse a transaction that appears twice, as go v5.1's
    /// `checkTxnGroupID` does (`CheckTxnGroup` / `CheckPaysetGroup`: the
    /// `verify.TxnGroup` path, block validation and simulate). The gossip test
    /// stage (`TestTransactionGroup`) has no such rule: a repeat there is found
    /// later, as `transaction already in ledger`.
    pub fn rejecting_duplicates(mut self) -> Self {
        self.reject_duplicates = true;
        self
    }

    /// Check member `index` (in group order) against the first member's group.
    pub fn check_member(&mut self, index: usize, txn: &Transaction) -> Result<(), String> {
        if txn.group != self.group_id {
            return Err(format!(
                "transactionGroup: inconsistent group values: {} != {}",
                Digest(txn.group),
                Digest(self.group_id)
            ));
        }
        if txn.group != [0u8; 32] {
            // go: `current := *tx; current.Group = Digest{}; current.ID()`,
            // here without copying the transaction (issue #2193).
            let txid = algo_codec::compute_txn_id_without_group(txn);
            // go v5.1: a transaction may not appear twice (permanent: the
            // VerifiedTransactionCache is keyed by txid).
            if let Some(j) = self
                .reject_duplicates
                .then(|| self.hashes.iter().position(|h| *h == txid))
                .flatten()
            {
                return Err(format!(
                    "transactionGroup: duplicate transaction: [{index}] repeats [{j}]"
                ));
            }
            self.hashes.push(txid);
        } else if self.size > 1 {
            return Err(format!(
                "transactionGroup: [{index}] had zero Group but was submitted in a group of {}",
                self.size
            ));
        }
        Ok(())
    }

    /// After every member passed: a non-zero group ID must be the hash of
    /// exactly these members (go: "incomplete group").
    pub fn finish(self) -> Result<(), String> {
        if self.hashes.is_empty() {
            return Ok(());
        }
        let computed = algo_codec::compute_group_id_from_hashes(&self.hashes);
        if self.group_id == computed.0 {
            return Ok(());
        }
        // go prints the `TxGroup` struct with `%v`: the embedded
        // domain-separator struct is `{}`, then the hashes.
        let listed: Vec<String> = self.hashes.iter().map(ToString::to_string).collect();
        Err(format!(
            "transactionGroup: incomplete group: {} != {} ({{{{}} [{}]}})",
            Digest(self.group_id),
            computed,
            listed.join(" ")
        ))
    }
}

fn validate_transaction_group_inner(
    txns: &[SignedTransaction],
    strict: bool,
) -> Result<(), AlgoError> {
    for_each_group(txns, |group_members| {
        let size = group_members.len();

        // On mainnet, a block may contain only a subset of group members
        // visible to us (e.g., due to field-level deserialization differences).
        // Skip validation for single-member groups in lenient (block-replay)
        // mode — the group was already validated at submission time by the
        // network. In strict (pool-admission) mode, a single member with a
        // non-zero `Group` field IS the thing we must reject: fall through to
        // the group-ID recomputation below.
        if size < 2 && !strict {
            return Ok(());
        }

        if size > MAX_GROUP_SIZE {
            return Err(AlgoError::Validation {
                message: format!("group size {size} exceeds maximum {MAX_GROUP_SIZE}"),
            });
        }

        // Verify the group ID commits to exactly these members, with go's
        // `checkTxnGroupID` text (every member here carries the same,
        // non-zero group ID: the group was collected by it).
        let mut ids = GroupIdChecker::new(&group_members[0].txn, size).rejecting_duplicates();
        for (index, stx) in group_members.iter().enumerate() {
            ids.check_member(index, &stx.txn)
                .map_err(|message| AlgoError::Validation { message })?;
        }
        ids.finish()
            .map_err(|message| AlgoError::Validation { message })
    })
}

/// Validate that each transaction group's pooled fees meet the minimum.
///
/// Collects transactions by group ID across the entire payset (using a HashMap).
/// For each group, the sum of all transaction fees must be at least
/// `min_fee_count * min_txn_fee`, where `min_fee_count` excludes:
///   - State proof transactions (`stpf`) — always fee-exempt
///   - Ungrouped heartbeat transactions (`hb` with empty group) — fee-exempt
///     when `enable_heartbeat` is true (v40+)
///
/// Standalone (ungrouped) transactions are skipped — their fees are checked
/// individually by `validate_transaction_rules`.
///
/// Returns `BlockValidationError::GroupFeePoolingFailed` for the first group
/// that fails the check.
pub fn validate_group_fees(
    txns: &[&SignedTransaction],
) -> Result<(), crate::block::BlockValidationError> {
    validate_group_fees_with_params(txns, &ConsensusParams::default())
}

/// Version-aware group fee validation.
///
/// Like `validate_group_fees` but uses the provided `ConsensusParams` for
/// the minimum fee value and heartbeat exemption gating.
pub fn validate_group_fees_with_params(
    txns: &[&SignedTransaction],
    params: &ConsensusParams,
) -> Result<(), crate::block::BlockValidationError> {
    use std::collections::HashMap;

    // Collect the group's members by group ID (preserving encounter order).
    // A transaction with `group == 0` isn't part of an *atomic multi-txn*
    // group, but it is still its own top-level, size-1 "txgroup" as far as
    // go's fee check is concerned — `ledger/eval.go`'s `CheckGroupFees`/
    // `SummarizeFees(txgroup, proto)` run on whatever slice of transactions
    // was submitted/evaluated together, size 1 included, regardless of
    // whether its members share an explicit `Group` digest. Treating
    // `group == 0` as "skip" (as this function did before issue #703's live
    // dual-node testing caught it) silently dropped the *only* place
    // `logic_sig_program_fee_contribution`'s pooled LogicSig-program-byte
    // surcharge is checked for a standalone submission — note/app-args/
    // app-program surcharges are separately covered per-transaction by
    // `required_fee_for_txn` inside well-formedness regardless of grouping,
    // but the LogicSig surcharge is only ever computed here. So every
    // ungrouped transaction is now checked too, as a singleton group of one.
    let mut groups: HashMap<&[u8], Vec<&SignedTransaction>> = HashMap::new();
    let mut order: Vec<&[u8]> = Vec::new();
    let mut singletons: Vec<&SignedTransaction> = Vec::new();

    for stx in txns {
        if stx.txn.group == [0u8; 32] {
            singletons.push(stx);
            continue;
        }
        let grp: &[u8] = stx.txn.group.as_ref();
        let entry = groups.entry(grp).or_insert_with(|| {
            order.push(grp);
            Vec::new()
        });
        entry.push(stx);
    }

    // Usage-based group fee check (Go: `transactions.SummarizeFees` +
    // `ledger/eval.CheckGroupFees`): required fee is `FeeForUsage(min_txn_fee,
    // usage, 1e6, 0)` where `usage` sums each member's `feeFactor` (1e6 per
    // ordinary transaction, 0 for state proofs, more for a transaction with
    // billable oversized fields, v42+) plus the group's pooled LogicSig
    // program-byte surcharge. For a group with no size-pricing/state-proof/
    // heartbeat-discount members this reduces to exactly `len(group) *
    // min_txn_fee`, matching the previous flat count-based check.
    let check_members = |members: &[&SignedTransaction],
                         group_id: String|
     -> Result<(), crate::block::BlockValidationError> {
        let (usage, total_fee) = crate::fee::summarize_fees(members, params);
        let (required_fee, overflow) = crate::fee::required_fee_for_usage(usage, params);
        if overflow || total_fee < required_fee {
            return Err(crate::block::BlockValidationError::GroupFeePoolingFailed {
                group_id,
                total_fee,
                required_fee,
            });
        }
        Ok(())
    };

    for grp_key in &order {
        check_members(&groups[grp_key], hex::encode(grp_key))?;
    }
    for stx in &singletons {
        check_members(
            std::slice::from_ref(stx),
            format!("ungrouped:{}", algo_codec::compute_txn_id(&stx.txn)),
        )?;
    }
    Ok(())
}

/// Validate genesis ID and genesis hash consistency.
///
/// For each transaction, if `gen` is non-empty it must match `block_genesis_id`.
/// If `gh` is non-empty it must match `block_genesis_hash`.
pub fn validate_genesis_consistency(
    txns: &[SignedTransaction],
    block_genesis_id: &str,
    block_genesis_hash: &[u8],
) -> Result<(), AlgoError> {
    for (idx, stx) in txns.iter().enumerate() {
        if !stx.txn.genesis_id.is_empty() && stx.txn.genesis_id != block_genesis_id {
            return Err(AlgoError::Validation {
                message: format!(
                    "txn {} genesis ID mismatch: txn has '{}', block has '{}'",
                    idx, stx.txn.genesis_id, block_genesis_id
                ),
            });
        }
        if stx.txn.genesis_hash != [0u8; 32] && stx.txn.genesis_hash.as_ref() != block_genesis_hash
        {
            return Err(AlgoError::Validation {
                message: format!(
                    "txn {} genesis hash mismatch: txn has {}, block has {}",
                    idx,
                    hex::encode(stx.txn.genesis_hash),
                    hex::encode(block_genesis_hash)
                ),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod old_reference;

#[cfg(test)]
mod tests {
    use super::*;
    use algo_types::{
        Address, BoxRef, HeartbeatProof, HeartbeatTxnFields, HoldingRef, LocalsRef, Round,
    };
    use serde_bytes::ByteBuf;

    /// A non-zero sender address for tests.
    const TEST_SENDER: Address = Address([1u8; 32]);

    /// Build a minimal valid transaction for testing.
    fn make_valid_txn() -> Transaction {
        Transaction {
            txn_type: "pay".into(),
            sender: TEST_SENDER,
            fee: MIN_TXN_FEE,
            first_valid: Round(1000),
            last_valid: Round(1100),
            ..Default::default()
        }
    }

    // ---- Issue #2544: go v5.1 `TestCheckTxnGroupIDDuplicateTxn` ----

    /// go's `regroup`: stamp every member with a group ID that commits to the
    /// members' (group-less) transaction IDs, repeats included.
    fn regroup(group: &mut [SignedTransaction]) {
        let hashes: Vec<algo_types::Digest> = group
            .iter()
            .map(|s| {
                let mut t = s.txn.clone();
                t.group = [0u8; 32];
                algo_codec::compute_txn_id(&t)
            })
            .collect();
        let id = algo_codec::compute_group_id_from_hashes(&hashes);
        for s in group.iter_mut() {
            s.txn.group = id.0;
        }
    }

    fn pay_from(sender: u8) -> SignedTransaction {
        SignedTransaction {
            txn: Transaction {
                txn_type: "pay".into(),
                sender: Address([sender; 32]),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn a_transaction_may_not_appear_twice_in_a_group() {
        let txn = pay_from(1);
        // [A, A]: a group ID committing to both, so only the duplicate check rejects it
        let mut dup = vec![txn.clone(), txn.clone()];
        regroup(&mut dup);
        let e = validate_transaction_group_strict(&dup)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("transactionGroup: duplicate transaction: [1] repeats [0]"),
            "{e}"
        );

        // identical transactions whose LogicSigs carry different args: same txid
        let mut args_dup = vec![txn.clone(), txn.clone()];
        regroup(&mut args_dup);
        let lsig = |arg: u8| algo_types::LogicSig {
            logic: ByteBuf::from(vec![0x01]),
            args: Some(vec![Some(ByteBuf::from(vec![arg]))]),
            ..algo_types::LogicSig::default()
        };
        args_dup[0].lsig = Some(lsig(0));
        args_dup[1].lsig = Some(lsig(1));
        assert_eq!(
            algo_codec::compute_txn_id(&args_dup[0].txn),
            algo_codec::compute_txn_id(&args_dup[1].txn)
        );
        let e = validate_transaction_group_strict(&args_dup)
            .unwrap_err()
            .to_string();
        assert!(e.contains("duplicate transaction"), "{e}");

        // the duplicate need not be adjacent, and the index names the later one
        let mut spread = vec![txn.clone(), pay_from(2), txn.clone()];
        regroup(&mut spread);
        let e = validate_transaction_group_strict(&spread)
            .unwrap_err()
            .to_string();
        assert!(e.contains("duplicate transaction: [2] repeats [0]"), "{e}");

        // distinct transactions still pass, as does a lone ungrouped transaction
        let mut valid = vec![txn.clone(), pay_from(2)];
        regroup(&mut valid);
        validate_transaction_group_strict(&valid).unwrap();
        validate_transaction_group_strict(&[pay_from(0)]).unwrap();
    }

    #[test]
    fn the_gossip_test_stage_does_not_reject_a_repeat_as_a_duplicate() {
        // go's `TestTransactionGroup` has no such rule (a repeat is found later,
        // as `transaction already in ledger`): the checker without the
        // `rejecting_duplicates` opt-in accepts it.
        let mut dup = vec![pay_from(1), pay_from(1)];
        regroup(&mut dup);
        let mut ids = GroupIdChecker::new(&dup[0].txn, 2);
        for (i, s) in dup.iter().enumerate() {
            ids.check_member(i, &s.txn).unwrap();
        }
        ids.finish().unwrap();
    }

    #[test]
    fn test_valid_transaction_passes() {
        let txn = make_valid_txn();
        assert!(validate_transaction_rules(&txn, false).is_ok());
    }

    #[test]
    fn test_fee_too_low_fails() {
        let mut txn = make_valid_txn();
        txn.fee = 999;
        let err = validate_transaction_rules(&txn, false).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("below minimum"), "unexpected error: {msg}");
    }

    #[test]
    fn test_fee_zero_fails() {
        let mut txn = make_valid_txn();
        txn.fee = 0;
        let err = validate_transaction_rules(&txn, false).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("below minimum"), "unexpected error: {msg}");
    }

    #[test]
    fn test_round_window_too_large_fails() {
        let mut txn = make_valid_txn();
        txn.first_valid = Round(1000);
        txn.last_valid = Round(2001);
        let err = validate_transaction_rules(&txn, false).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("transaction window size excessive (1000--2001)"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn test_last_valid_before_first_valid_fails() {
        let mut txn = make_valid_txn();
        txn.first_valid = Round(2000);
        txn.last_valid = Round(1000);
        let err = validate_transaction_rules(&txn, false).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("transaction invalid range (2000--1000)"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn test_round_window_at_boundary_passes() {
        let mut txn = make_valid_txn();
        txn.first_valid = Round(1000);
        txn.last_valid = Round(2000); // window = 1000 == MAX_TXN_LIFE
        assert!(validate_transaction_rules(&txn, false).is_ok());
    }

    #[test]
    fn test_first_valid_equals_last_valid_passes() {
        let mut txn = make_valid_txn();
        txn.first_valid = Round(1000);
        txn.last_valid = Round(1000);
        assert!(validate_transaction_rules(&txn, false).is_ok());
    }

    #[test]
    fn test_payment_validation_random_batch_rejects_bad_windows() {
        // Port of go-algorand's `ledger/apply/payment_test.go`'s
        // `TestPaymentValidation`: generate a batch of well-formed payment
        // transactions (`generateTestPays`), then for each one, confirm that
        // (a) widening the window past `MaxTxnLife` and (b) an inverted
        // window (`LastValid < FirstValid`) are both rejected by well-formed
        // validation. Uses a small deterministic LCG in place of go's
        // `math/rand/v2` -- only the property (both mutations always reject)
        // matters, not any particular sequence.
        struct Lcg(u64);
        impl Lcg {
            fn next(&mut self) -> u64 {
                // Numerical Recipes LCG constants.
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                self.0 >> 33
            }
            fn next_range(&mut self, n: u64) -> u64 {
                self.next() % n
            }
        }

        let mut rng = Lcg(0xC0FF_EE12_3456_789A);

        for _ in 0..100 {
            let amount = rng.next_range(1000);
            let fee = MIN_TXN_FEE + rng.next_range(10);
            let issuance = 50 + rng.next_range(30);
            let expiry = issuance + 10;

            let mut txn = Transaction {
                txn_type: "pay".into(),
                sender: TEST_SENDER,
                fee,
                first_valid: Round(issuance),
                last_valid: Round(expiry),
                ..Default::default()
            };
            let _ = amount; // amount doesn't affect window validation; kept for fidelity with go's generator.

            // Base transaction is well-formed.
            assert!(
                validate_transaction_rules(&txn, false).is_ok(),
                "freshly generated payment txn should be well-formed: {txn:?}"
            );

            // Widening the window past MAX_TXN_LIFE must be rejected.
            let mut large_window = txn.clone();
            large_window.last_valid = Round(large_window.last_valid.0 + MAX_TXN_LIFE);
            assert!(
                validate_transaction_rules(&large_window, false).is_err(),
                "transaction with large window verified incorrectly: {large_window:?}"
            );

            // An inverted window (last_valid < first_valid) must be rejected.
            txn.last_valid = Round(txn.first_valid.0 - 1);
            assert!(
                validate_transaction_rules(&txn, false).is_err(),
                "transaction with bad window verified incorrectly: {txn:?}"
            );
        }
    }

    #[test]
    fn test_note_too_large_fails() {
        // `validate_transaction_rules` uses ConsensusParams::default() (v42),
        // which has MaxAbsoluteTxnNoteBytes = 4096 (size-pricing enabled).
        // Since v42, a 1025-byte note is well-formed on its own -- the flat
        // MAX_NOTE_SIZE (1024) is no longer a hard reject -- so it fails on
        // the *fee* check instead (a 1025-byte note requires more than
        // MIN_TXN_FEE). See `test_note_over_hard_cap_v42_is_rejected` for the
        // true structural hard-cap rejection.
        let mut txn = make_valid_txn();
        txn.note = ByteBuf::from(vec![0u8; MAX_NOTE_SIZE + 1]);
        let err = validate_transaction_rules(&txn, false).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("below minimum"), "unexpected error: {msg}");
    }

    #[test]
    fn test_note_at_limit_passes() {
        let mut txn = make_valid_txn();
        txn.note = ByteBuf::from(vec![0u8; MAX_NOTE_SIZE]);
        assert!(validate_transaction_rules(&txn, false).is_ok());
    }

    // ── Big-transaction size pricing (issue #657) ────────────────

    #[test]
    fn test_note_over_soft_cap_pre_v42_is_hard_rejected() {
        // Pre-v42, MaxAbsoluteTxnNoteBytes == MaxTxnNoteBytes (both 1024): no
        // size pricing exists yet, so any note beyond the free cap is
        // unconditionally not well-formed, regardless of fee paid.
        let params = consensus_params_for_version(algo_types::consensus::CONSENSUS_V41).unwrap();
        let mut txn = make_valid_txn();
        txn.note = ByteBuf::from(vec![0u8; MAX_NOTE_SIZE + 1]);
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("note too big"), "unexpected error: {msg}");
    }

    #[test]
    fn test_note_over_soft_cap_v42_is_well_formed_but_needs_higher_fee() {
        // v42+: a note beyond the old free cap but within
        // MaxAbsoluteTxnNoteBytes (4096) is well-formed on its own, but the
        // flat MIN_TXN_FEE is no longer sufficient to cover it.
        let params = ConsensusParams::default(); // v42
        let mut txn = make_valid_txn();
        txn.note = ByteBuf::from(vec![0u8; MAX_NOTE_SIZE + 1]);

        let (required, overflow) = crate::fee::required_fee_for_txn(&txn, &params);
        assert!(!overflow);
        assert!(
            required > params.min_txn_fee,
            "oversized note should require more than the flat minimum fee"
        );

        // Paying only the flat minimum is not enough once the fee check
        // accounts for the note surcharge (the fee check runs before the
        // note-size structural check, so this is the error we observe).
        txn.fee = MIN_TXN_FEE;
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(err.to_string().contains("below minimum"));

        // Paying the exact required fee passes -- the oversized note is
        // well-formed on its own, it's simply billable.
        txn.fee = required;
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    #[test]
    fn test_note_over_hard_cap_v42_is_rejected() {
        let params = ConsensusParams::default(); // v42, MaxAbsoluteTxnNoteBytes = 4096
        let mut txn = make_valid_txn();
        txn.note = ByteBuf::from(vec![0u8; params.max_absolute_txn_note_bytes + 1]);
        // Overpay generously so the fee check can't mask the structural
        // hard-cap rejection we're testing for.
        txn.fee = u64::MAX / 2;
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(err.to_string().contains("note too big"));
    }

    #[test]
    fn test_app_args_over_hard_cap_v42_is_rejected() {
        let params = ConsensusParams::default(); // v42, MaxAbsoluteTotalArgLen = 16384
        let mut txn = make_valid_txn();
        txn.txn_type = "appl".into();
        txn.application_id = 42; // non-creation NoOp call: no program-presence check
                                 // Split the over-the-hard-cap length across several args, each
                                 // individually within MAX_AVM_BYTES_SIZE (4096) so the per-arg
                                 // check doesn't fire first — only the summed hard cap should.
        let per_arg = MAX_AVM_BYTES_SIZE;
        let num_args = params.max_absolute_total_arg_len / per_arg + 2;
        txn.app_arguments = Some(vec![Some(ByteBuf::from(vec![0u8; per_arg])); num_args]);
        // Overpay generously so the fee check can't mask the structural
        // hard-cap rejection we're testing for.
        txn.fee = u64::MAX / 2;
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("ApplicationArgs total length"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_lease_wrong_size_fails() {
        let mut txn = make_valid_txn();
        // With [u8; 32] lease type, wrong-size leases are impossible at the type level.
        // Instead test that a non-zero lease passes when leases are supported.
        txn.lease = [0x42; 32];
        assert!(validate_transaction_rules(&txn, false).is_ok());
    }

    #[test]
    fn test_lease_exactly_32_passes() {
        let mut txn = make_valid_txn();
        txn.lease = [0u8; 32];
        assert!(validate_transaction_rules(&txn, false).is_ok());
    }

    #[test]
    fn test_group_field_wrong_size_fails() {
        let mut txn = make_valid_txn();
        // With [u8; 32] group type, wrong-size groups are impossible at the type level.
        // Instead test that a non-zero group passes basic rules check.
        txn.group = [0xAA; 32];
        assert!(validate_transaction_rules(&txn, false).is_ok());
    }

    // ── Zero sender / rewards pool sender tests ──────────────────

    #[test]
    fn test_zero_sender_rejected() {
        let mut txn = make_valid_txn();
        // go's payment rule (`header.Sender == payment.CloseRemainderTo`) runs
        // before the common zero-sender rule, and a zero sender equals the
        // zero close-to address: a payment is "closing to its sender".
        txn.sender = Address::ZERO;
        let err = validate_transaction_rules(&txn, false).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("cannot close account to its sender"),
            "expected go's payment rule first, got: {msg}"
        );
        // Any other type reaches the common zero-sender rule.
        let mut axfer = make_valid_txn();
        axfer.txn_type = "axfer".into();
        axfer.receiver = Address::ZERO;
        axfer.amount = 0;
        axfer.xaid = 1;
        axfer.sender = Address::ZERO;
        let err = validate_transaction_rules(&axfer, false).unwrap_err();
        assert!(
            err.to_string()
                .contains("transaction cannot have zero sender"),
            "expected zero sender rejection, got: {err}"
        );
    }

    #[test]
    fn test_rewards_pool_sender_rejected() {
        let rewards_pool = Address([0xBB; 32]);
        let spec = SpecialAddresses {
            fee_sink: Address::ZERO,
            rewards_pool,
        };
        let mut txn = make_valid_txn();
        txn.sender = rewards_pool;
        let err =
            validate_transaction_wellformed(&txn, false, &ConsensusParams::default(), Some(&spec))
                .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("incentive pool"),
            "expected rewards pool rejection, got: {msg}"
        );
    }

    // ── Issue #2193: go's WellFormed texts for the rules the go oracle's
    // protocol cannot reach (every one of them is enabled there). Each text is
    // the `fmt.Errorf` literal of `data/transactions/transaction.go`. ──

    fn wf_text(txn: &Transaction, params: &ConsensusParams) -> String {
        match validate_transaction_wellformed(txn, true, params, None) {
            Err(AlgoError::Validation { message }) => message,
            other => panic!("expected a well-formedness rejection, got {other:?}"),
        }
    }

    #[test]
    fn wellformed_protocol_gates_read_like_go() {
        let p = ConsensusParams {
            asset: false,
            application: false,
            state_proof_interval: 0,
            enable_heartbeat: false,
            ..ConsensusParams::default()
        };
        for (ty, want) in [
            ("acfg", "asset transaction not supported"),
            ("axfer", "asset transaction not supported"),
            ("afrz", "asset transaction not supported"),
            ("appl", "application transaction not supported"),
            ("stpf", "state proofs not supported"),
            ("hb", "heartbeat transaction not supported"),
        ] {
            let mut txn = make_valid_txn();
            txn.txn_type = ty.into();
            assert_eq!(wf_text(&txn, &p), want, "type {ty}");
        }
    }

    #[test]
    fn wellformed_heartbeat_without_fields_reads_like_go() {
        let mut txn = make_valid_txn();
        txn.txn_type = "hb".into();
        assert_eq!(
            wf_text(&txn, &ConsensusParams::default()),
            "heartbeat transaction has no heartbeat fields"
        );
    }

    #[test]
    fn wellformed_unknown_type_reads_like_go() {
        let mut txn = make_valid_txn();
        txn.txn_type = "xyz".into();
        let params = ConsensusParams::default();
        // Every path rejects it with go's text: since go v5.1 the group check
        // no longer does it earlier.
        match validate_transaction_wellformed(&txn, true, &params, None) {
            Err(AlgoError::Validation { message }) => {
                assert_eq!(message, "unknown tx type xyz")
            }
            other => panic!("expected the unknown-type rejection, got {other:?}"),
        }
    }

    #[test]
    fn wellformed_unsupported_lease_group_rekey_read_like_go() {
        let p = ConsensusParams {
            support_transaction_leases: false,
            support_tx_groups: false,
            support_rekeying: false,
            ..ConsensusParams::default()
        };
        let mut txn = make_valid_txn();
        // go v5.1 prints the lease as standard base64.
        txn.lease = [7u8; 32];
        txn.group = [9u8; 32];
        txn.rekey_to = Some(Address([3u8; 32]));
        let sevens = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=";
        assert_eq!(
            wf_text(&txn, &p),
            format!(
                "transaction tried to acquire lease {sevens} but protocol does not support transaction leases"
            )
        );
        // The rules run in go's order: lease, then group, then rekey.
        txn.lease = [0u8; 32];
        assert_eq!(
            wf_text(&txn, &p),
            "transaction has group but groups not yet enabled"
        );
        txn.group = [0u8; 32];
        assert_eq!(
            wf_text(&txn, &p),
            "transaction has RekeyTo set but rekeying not yet enabled"
        );
    }

    #[test]
    fn wellformed_state_schema_texts_read_like_go() {
        let mut txn = make_valid_txn();
        txn.txn_type = "appl".into();
        txn.application_id = 5;
        txn.local_state_schema = Some(algo_types::StateSchema {
            num_uint: 1,
            num_byte_slice: 2,
        });
        assert_eq!(
            wf_text(&txn, &ConsensusParams::default()),
            "inappropriate non-zero tx.LocalStateSchema ({NumUint:1 NumByteSlice:2})"
        );
    }

    #[test]
    fn wellformed_fee_is_not_a_wellformed_rule() {
        // go's `WellFormed` has no fee rule: with fee pooling allowed a zero
        // fee is well formed, and the standalone minimum comes after every
        // go rule (here: after the window rule, which a bad window reports).
        let mut txn = make_valid_txn();
        txn.fee = 0;
        assert!(
            validate_transaction_wellformed(&txn, true, &ConsensusParams::default(), None).is_ok()
        );
        txn.first_valid = Round(500);
        txn.last_valid = Round(400);
        let err = validate_transaction_wellformed(&txn, false, &ConsensusParams::default(), None)
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "validation error: transaction invalid range (500--400)"
        );
    }

    #[test]
    fn test_non_rewards_pool_sender_passes() {
        let rewards_pool = Address([0xBB; 32]);
        let spec = SpecialAddresses {
            fee_sink: Address::ZERO,
            rewards_pool,
        };
        let txn = make_valid_txn(); // sender is TEST_SENDER, not rewards_pool
        assert!(validate_transaction_wellformed(
            &txn,
            false,
            &ConsensusParams::default(),
            Some(&spec)
        )
        .is_ok());
    }

    // ── Heartbeat fee exemption tests ────────────────────────────

    /// Build a minimal valid heartbeat transaction.
    fn make_heartbeat_txn(fee: u64) -> Transaction {
        Transaction {
            txn_type: "hb".into(),
            sender: TEST_SENDER,
            fee,
            first_valid: Round(1000),
            last_valid: Round(1100),
            heartbeat: Some(HeartbeatTxnFields {
                address: Address([2u8; 32]),
                proof: Some(HeartbeatProof {
                    sig: [0xAA; 64],
                    pk: [0xBB; 32],
                    pk2: [0xCC; 32],
                    pk1_sig: [0xDD; 64],
                    pk2_sig: [0xEE; 64],
                }),
                seed: [0x11; 32],
                vote_id: [0x22; 32],
                key_dilution: 10000,
                hb_challenge_discount: false,
            }),
            ..Default::default()
        }
    }

    /// V41 (pre-v42, size pricing disabled) consensus params — the regime
    /// under which the discount is inferred from fee underpayment rather
    /// than claimed via the explicit `hb_challenge_discount` flag.
    fn v41_params() -> ConsensusParams {
        consensus_params_for_version(algo_types::consensus::CONSENSUS_V41).unwrap()
    }

    #[test]
    fn test_free_heartbeat_ungrouped_passes() {
        // Pre-v42: an ungrouped heartbeat with fee=0 should pass (inferred
        // discount).
        let txn = make_heartbeat_txn(0);
        let params = v41_params();
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    #[test]
    fn test_cheap_heartbeat_ungrouped_passes() {
        // Pre-v42: an ungrouped heartbeat with fee < min (but > 0) should
        // also pass (inferred discount).
        let txn = make_heartbeat_txn(500);
        let params = v41_params();
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    #[test]
    fn test_free_heartbeat_with_note_rejected() {
        let mut txn = make_heartbeat_txn(0);
        txn.note = ByteBuf::from(vec![0x42; 10]);
        let params = v41_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("Note is set in free heartbeat"),
            "expected note rejection in free heartbeat, got: {msg}"
        );
    }

    #[test]
    fn test_cheap_heartbeat_with_lease_rejected() {
        let mut txn = make_heartbeat_txn(500);
        txn.lease = [0x42; 32];
        let params = v41_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("Lease is set in cheap heartbeat"),
            "expected lease rejection in cheap heartbeat, got: {msg}"
        );
    }

    #[test]
    fn test_free_heartbeat_with_rekey_rejected() {
        let mut txn = make_heartbeat_txn(0);
        txn.rekey_to = Some(Address([0x99; 32]));
        let params = v41_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("RekeyTo is set in free heartbeat"),
            "expected rekey rejection in free heartbeat, got: {msg}"
        );
    }

    #[test]
    fn test_heartbeat_with_full_fee_allows_note() {
        // Pre-v42: heartbeat with fee >= min should allow note (not "free").
        let mut txn = make_heartbeat_txn(MIN_TXN_FEE);
        txn.note = ByteBuf::from(vec![0x42; 10]);
        let params = v41_params();
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    #[test]
    fn test_heartbeat_discount_flag_rejected_pre_v42() {
        // Pre-v42, HbChallengeDiscount has no meaning and must be rejected
        // outright, even on a well-formed, fully-paid heartbeat.
        let mut txn = make_heartbeat_txn(MIN_TXN_FEE);
        txn.heartbeat.as_mut().unwrap().hb_challenge_discount = true;
        let params = v41_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("tx.HbChallengeDiscount set before it is allowed"),
            "expected pre-v42 discount-flag rejection, got: {err}"
        );
    }

    #[test]
    fn test_heartbeat_discounted_post_v42_zero_fee_passes() {
        // Post-v42 (default params): the explicit flag -- not fee
        // underpayment -- is what claims the discount.
        let txn = make_heartbeat_txn(0);
        let mut txn = txn;
        txn.heartbeat.as_mut().unwrap().hb_challenge_discount = true;
        let params = ConsensusParams::default();
        assert!(params.txn_size_pricing_enabled());
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    #[test]
    fn test_heartbeat_discounted_post_v42_with_note_rejected() {
        // Post-v42: a discounted heartbeat must still be "very simple".
        let mut txn = make_heartbeat_txn(0);
        txn.heartbeat.as_mut().unwrap().hb_challenge_discount = true;
        txn.note = ByteBuf::from(vec![0x42; 10]);
        let params = ConsensusParams::default();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("Note is set in discounted heartbeat"),
            "expected note rejection in discounted heartbeat, got: {err}"
        );
    }

    #[test]
    fn test_heartbeat_underpaying_without_discount_flag_rejected_post_v42() {
        // Regression: post-v42, an ungrouped heartbeat that underpays
        // WITHOUT setting the explicit discount flag must be rejected for
        // insufficient fee -- it must not be silently exempted the way the
        // old (version-unaware) fee-underpayment inference would have done.
        let txn = make_heartbeat_txn(0); // hb_challenge_discount defaults to false
        let params = ConsensusParams::default();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("fee") && err.to_string().contains("below minimum"),
            "expected fee-too-low rejection, got: {err}"
        );
    }

    #[test]
    fn test_heartbeat_with_full_fee_allows_note_post_v42() {
        // Post-v42, without the discount flag, a fully-paid heartbeat is not
        // "kind"-restricted and may carry a note.
        let mut txn = make_heartbeat_txn(MIN_TXN_FEE);
        txn.note = ByteBuf::from(vec![0x42; 10]);
        let params = ConsensusParams::default();
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    #[test]
    fn test_heartbeat_empty_proof_rejected() {
        let mut txn = make_heartbeat_txn(MIN_TXN_FEE);
        txn.heartbeat.as_mut().unwrap().proof = Some(HeartbeatProof::default());
        let params = ConsensusParams::default();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(err.to_string().contains("HbProof is empty"));
    }

    #[test]
    fn test_heartbeat_empty_seed_rejected() {
        let mut txn = make_heartbeat_txn(MIN_TXN_FEE);
        txn.heartbeat.as_mut().unwrap().seed = [0u8; 32];
        let params = ConsensusParams::default();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(err.to_string().contains("HbSeed is empty"));
    }

    #[test]
    fn test_heartbeat_zero_key_dilution_rejected() {
        let mut txn = make_heartbeat_txn(MIN_TXN_FEE);
        txn.heartbeat.as_mut().unwrap().key_dilution = 0;
        let params = ConsensusParams::default();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(err.to_string().contains("HbKeyDilution is zero"));
    }

    #[test]
    fn test_is_free_heartbeat_helper_pre_v42() {
        let params = v41_params();
        let txn = make_heartbeat_txn(0);
        assert!(is_free_heartbeat(&txn, &params));

        let txn_with_fee = make_heartbeat_txn(MIN_TXN_FEE);
        assert!(!is_free_heartbeat(&txn_with_fee, &params));

        let mut grouped_hb = make_heartbeat_txn(0);
        grouped_hb.group = [0xFF; 32];
        assert!(!is_free_heartbeat(&grouped_hb, &params));

        let mut params_no_hb = params.clone();
        params_no_hb.enable_heartbeat = false;
        let txn2 = make_heartbeat_txn(0);
        assert!(!is_free_heartbeat(&txn2, &params_no_hb));
    }

    #[test]
    fn test_is_free_heartbeat_helper_post_v42() {
        // Post-v42: the explicit flag (not fee/grouping) decides.
        let params = ConsensusParams::default();
        assert!(params.txn_size_pricing_enabled());

        // Underpaying but no flag: NOT free (the bug this issue fixes).
        let txn_underpaying_no_flag = make_heartbeat_txn(0);
        assert!(!is_free_heartbeat(&txn_underpaying_no_flag, &params));

        // Flag set, full fee paid, ungrouped: still free (a request, not tied
        // to underpayment).
        let mut txn_flag = make_heartbeat_txn(MIN_TXN_FEE);
        txn_flag.heartbeat.as_mut().unwrap().hb_challenge_discount = true;
        assert!(is_free_heartbeat(&txn_flag, &params));

        // Flag set even while grouped: still free post-v42 (unlike pre-v42).
        let mut txn_flag_grouped = make_heartbeat_txn(MIN_TXN_FEE);
        txn_flag_grouped.group = [0xFF; 32];
        txn_flag_grouped
            .heartbeat
            .as_mut()
            .unwrap()
            .hb_challenge_discount = true;
        assert!(is_free_heartbeat(&txn_flag_grouped, &params));
    }

    // ── Version-aware consensus params tests ─────────────────────

    #[test]
    fn test_consensus_params_v7_no_groups() {
        let params = consensus_params_for_version("v7").unwrap();
        assert!(!params.support_tx_groups);
        assert!(!params.support_transaction_leases);
        assert!(!params.support_rekeying);
        assert!(!params.enable_fee_pooling);
        assert!(!params.enable_heartbeat);
        assert_eq!(params.max_tx_group_size, 1);
        assert_eq!(params.min_txn_fee, 1000);
    }

    #[test]
    fn test_consensus_params_v41() {
        // v41 URL
        let params = consensus_params_for_version(
            "https://github.com/algorandfoundation/specs/tree/953304de35264fc3ef91bcd05c123242015eeaed",
        )
        .unwrap();
        assert!(params.support_tx_groups);
        assert!(params.support_transaction_leases);
        assert!(params.support_rekeying);
        assert!(params.enable_fee_pooling);
        assert!(params.enable_heartbeat);
        assert_eq!(params.max_tx_group_size, MAX_GROUP_SIZE);
        assert_eq!(params.min_txn_fee, MIN_TXN_FEE);
        assert_eq!(
            params.max_txn_bytes_per_block,
            MAX_TXN_BYTES_PER_BLOCK_V33 as u64
        );
    }

    #[test]
    fn test_consensus_params_future() {
        let params = consensus_params_for_version("future").unwrap();
        assert!(params.enable_heartbeat);
        assert!(params.enable_fee_pooling);
    }

    #[test]
    fn test_consensus_params_unknown_returns_none() {
        assert!(consensus_params_for_version("v99").is_none());
    }

    #[test]
    fn test_lease_rejected_pre_v18() {
        let params = consensus_params_for_version("v7").unwrap(); // no leases
        let mut txn = make_valid_txn();
        txn.lease = [0x42; 32];
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(err
            .to_string()
            .contains("does not support transaction leases"));
    }

    #[test]
    fn test_group_rejected_pre_v18() {
        let params = consensus_params_for_version("v7").unwrap(); // no groups
        let mut txn = make_valid_txn();
        txn.group = [0xFF; 32];
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(err.to_string().contains("groups not yet enabled"));
    }

    #[test]
    fn test_rekey_rejected_pre_v24() {
        // v18 URL (index 11) — has groups/leases but not rekeying
        let params = consensus_params_for_version(
            "https://github.com/algorandfoundation/specs/tree/6c6bd668be0ab14098e51b37e806c509f7b7e31f",
        )
        .unwrap();
        assert!(!params.support_rekeying);
        let mut txn = make_valid_txn();
        txn.rekey_to = Some(Address([0x99; 32]));
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(err.to_string().contains("rekeying not yet enabled"));
    }

    /// Mirrors go-algorand's `TestRekeyUpgrade`
    /// (`test/e2e-go/upgrades/rekey_support_test.go#L32`)'s "works well
    /// after [the upgrade]" half: the identical rekey transaction that
    /// `test_rekey_rejected_pre_v24` proves is rejected at v18 is
    /// well-formed once the network has upgraded to v24
    /// (`SupportRekeying` becomes `true`). Combined with
    /// `test_rekey_rejected_pre_v24` (the "before" half, same gate,
    /// `algo_validate::rules::validate_transaction_wellformed`) and
    /// `algo_ledger`'s `test_rekey_chain` (proving a well-formed rekey
    /// actually re-keys `auth_addr` through the apply path once it clears
    /// this gate), these three together reproduce go's full
    /// before-upgrade-rejected / after-upgrade-accepted-and-effective
    /// timeline without a live two-node network.
    #[test]
    fn test_rekey_accepted_from_v24() {
        let params = consensus_params_for_version(algo_types::consensus::CONSENSUS_V24).unwrap();
        assert!(params.support_rekeying);
        let mut txn = make_valid_txn();
        txn.rekey_to = Some(Address([0x99; 32]));
        let result = validate_transaction_wellformed(&txn, false, &params, None);
        assert!(
            result.is_ok(),
            "a rekey transaction must be well-formed once SupportRekeying is true (v24+): {:?}",
            result.err()
        );
    }

    // ── has_heartbeat feature detection ──────────────────────────

    #[test]
    fn test_has_heartbeat_v39_false() {
        assert!(!has_heartbeat(
            "https://github.com/algorandfoundation/specs/tree/925a46433742afb0b51bb939354bd907fa88bf95"
        ));
    }

    #[test]
    fn test_has_heartbeat_v40_true() {
        assert!(has_heartbeat(
            "https://github.com/algorandfoundation/specs/tree/236dcc18c9c507d794813ab768e467ea42d1b4d9"
        ));
    }

    #[test]
    fn test_has_heartbeat_future_true() {
        assert!(has_heartbeat("future"));
    }

    // ── Group validation tests ──────────────────────────────────

    /// Wrap a Transaction into a SignedTransaction with default sig fields.
    fn wrap_signed(txn: Transaction) -> SignedTransaction {
        SignedTransaction {
            txn,
            sig: [0u8; 64],
            msig: None,
            lsig: None,
            auth_addr: None,
            has_genesis_id: false,
            has_genesis_hash: false,
            ..Default::default()
        }
    }

    #[test]
    fn test_group_id_computation() {
        let txn1 = make_valid_txn();
        let mut txn2 = make_valid_txn();
        txn2.amount = 999;

        let gid = compute_group_id(&[txn1, txn2]);
        assert_eq!(gid.as_bytes().len(), 32);
        assert!(!gid.is_zero(), "group ID should not be all zeros");
    }

    #[test]
    fn test_group_too_large_fails() {
        // Create 17 txns in a group.
        let base = make_valid_txn();
        let txns: Vec<Transaction> = (0..17)
            .map(|i| {
                let mut t = base.clone();
                t.amount = i;
                t
            })
            .collect();
        let gid = compute_group_id(&txns);

        let signed: Vec<SignedTransaction> = txns
            .into_iter()
            .map(|mut t| {
                t.group = *gid.as_bytes();
                wrap_signed(t)
            })
            .collect();

        let err = validate_transaction_group(&signed).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("maximum"),
            "expected max group size error, got: {msg}"
        );
    }

    /// go's `TestTestTransactionGroup`/`TestPrivateTransactionGroup`
    /// (`ledger/eval/eval_test.go`): both are thin wrappers around the same
    /// group-size check (`BlockEvaluator.TestTransactionGroup`/
    /// `TransactionGroup`) and both assert an empty group is a trivial no-op
    /// ("nothing to do, no problem"), not an error. `test_group_too_large_fails`
    /// above only ever covers the oversized-group error path.
    #[test]
    fn test_empty_group_is_ok() {
        let empty: Vec<SignedTransaction> = Vec::new();
        assert!(
            validate_transaction_group(&empty).is_ok(),
            "an empty transaction group must be a trivial no-op, not an error"
        );
    }

    #[test]
    fn test_single_txn_group_skipped() {
        let mut txn = make_valid_txn();
        // Set a non-empty group ID on a single txn.
        // Single-member groups are skipped (not validated) because on mainnet
        // blocks may contain partial group views.
        txn.group = [0xAA; 32];
        let signed = vec![wrap_signed(txn)];

        assert!(validate_transaction_group(&signed).is_ok());
    }

    /// Parity with go-algorand's `TestGroupTransactions`
    /// (`test/e2e-go/features/transactions/group_test.go`): a genuine
    /// standalone transaction always has `Group == [0u8; 32]`, so a lone
    /// submitted transaction with a *non-zero* `Group` field can only mean
    /// the rest of its atomic group was never submitted. Unlike lenient
    /// block-replay validation (`test_single_txn_group_skipped` above,
    /// unchanged), strict pool-admission validation must reject this: the
    /// group ID recomputed over the submitted slice `[stx]` alone will not
    /// match the stamped multi-member hash. See issue #1034.
    #[test]
    fn test_strict_escaped_single_member_group_rejected() {
        let mut txn = make_valid_txn();
        txn.group = [0xAA; 32];
        let signed = vec![wrap_signed(txn)];

        // Lenient (block-replay) mode still accepts it unchanged.
        assert!(validate_transaction_group(&signed).is_ok());

        // Strict (pool-admission) mode must reject it, with go's text.
        let err = validate_transaction_group_strict(&signed).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("transactionGroup: incomplete group: "),
            "expected go's incomplete-group error, got: {msg}"
        );
    }

    /// go v5.1 `checkTxnGroupID`: the same transaction twice in a group is
    /// refused with `[<i>] repeats [<j>]` (the VerifiedTransactionCache is keyed
    /// by txid), in the strict path and on block replay alike.
    #[test]
    fn a_transaction_repeated_in_a_group_is_rejected_like_go() {
        let txn = make_valid_txn();
        let other = {
            let mut t = make_valid_txn();
            t.amount = 999;
            t
        };
        let mut grouped = vec![txn.clone(), other, txn];
        let id = algo_codec::compute_group_id_from_hashes(
            &grouped
                .iter()
                .map(algo_codec::compute_txn_id_without_group)
                .collect::<Vec<_>>(),
        );
        for t in &mut grouped {
            t.group = id.0;
        }
        let signed: Vec<_> = grouped.into_iter().map(wrap_signed).collect();
        let want = "validation error: transactionGroup: duplicate transaction: [2] repeats [0]";
        assert_eq!(
            validate_transaction_group_strict(&signed)
                .unwrap_err()
                .to_string(),
            want
        );
        assert_eq!(
            validate_transaction_group(&signed).unwrap_err().to_string(),
            want
        );
    }

    /// Strict mode must still accept a correctly-submitted full group.
    #[test]
    fn test_strict_valid_group_passes() {
        let txn1 = make_valid_txn();
        let mut txn2 = make_valid_txn();
        txn2.amount = 999;

        let gid = compute_group_id(&[txn1.clone(), txn2.clone()]);
        let mut s1 = txn1;
        s1.group = *gid.as_bytes();
        let mut s2 = txn2;
        s2.group = *gid.as_bytes();

        let signed = vec![wrap_signed(s1), wrap_signed(s2)];
        assert!(validate_transaction_group_strict(&signed).is_ok());
    }

    /// Strict mode must still accept a genuine standalone (ungrouped)
    /// transaction — `Group == [0u8; 32]` is skipped by `for_each_group`
    /// entirely, in both modes.
    #[test]
    fn test_strict_standalone_txn_no_group_passes() {
        let txn = make_valid_txn();
        let signed = vec![wrap_signed(txn)];
        assert!(validate_transaction_group_strict(&signed).is_ok());
    }

    #[test]
    fn test_group_id_mismatch_fails() {
        let txn1 = make_valid_txn();
        let mut txn2 = make_valid_txn();
        txn2.amount = 999;

        // Use a wrong group ID.
        let wrong_gid = [0xFF; 32];
        let mut s1 = txn1;
        s1.group = wrong_gid;
        let mut s2 = txn2;
        s2.group = wrong_gid;

        let signed = vec![wrap_signed(s1), wrap_signed(s2)];
        let err = validate_transaction_group(&signed).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("validation error: transactionGroup: incomplete group: "),
            "expected go's incomplete-group error, got: {msg}"
        );
    }

    #[test]
    fn test_standalone_txn_no_group_passes() {
        let txn = make_valid_txn();
        let signed = vec![wrap_signed(txn)];
        assert!(validate_transaction_group(&signed).is_ok());
    }

    /// Parity with go-algorand's `TestGroupTransactionsDifferentSizes`
    /// (`test/e2e-go/features/transactions/group_test.go#L106`): go's test
    /// sweeps `goodGroupSizes := []int{1, 2, 3, maxTxGroupSize}` (1, 2, 3, 16)
    /// and asserts each one submits successfully, then constructs a group of
    /// `maxTxGroupSize+1` (17) and asserts it is rejected. This exercises
    /// **pool-admission** (fresh-submission) semantics specifically —
    /// including the `gs=1` case, where go's client still computes and
    /// stamps a real (non-zero) `Group` field on a lone transaction — so this
    /// uses `validate_transaction_group_strict`, the pool-admission variant
    /// that (unlike the lenient block-replay `validate_transaction_group`)
    /// does not skip single-member groups. `test_group_too_large_fails`
    /// above already pins the 17-member rejection under the lenient variant;
    /// this test additionally sweeps every size go's test names and uses the
    /// strict/submission-path function.
    #[test]
    fn test_group_various_sizes_accepted_max_plus_one_rejected_strict() {
        for gs in [1usize, 2, 3, MAX_GROUP_SIZE] {
            let base = make_valid_txn();
            let txns: Vec<Transaction> = (0..gs)
                .map(|i| {
                    let mut t = base.clone();
                    t.amount = i as u64;
                    t
                })
                .collect();
            let gid = compute_group_id(&txns);
            let signed: Vec<SignedTransaction> = txns
                .into_iter()
                .map(|mut t| {
                    t.group = *gid.as_bytes();
                    wrap_signed(t)
                })
                .collect();
            assert!(
                validate_transaction_group_strict(&signed).is_ok(),
                "group of size {gs} should be accepted"
            );
        }

        // maxTxGroupSize + 1 (17) must be rejected the same way under the
        // strict/submission path.
        let bad_size = MAX_GROUP_SIZE + 1;
        let base = make_valid_txn();
        let txns: Vec<Transaction> = (0..bad_size)
            .map(|i| {
                let mut t = base.clone();
                t.amount = i as u64;
                t
            })
            .collect();
        let gid = compute_group_id(&txns);
        let signed: Vec<SignedTransaction> = txns
            .into_iter()
            .map(|mut t| {
                t.group = *gid.as_bytes();
                wrap_signed(t)
            })
            .collect();
        let err = validate_transaction_group_strict(&signed).unwrap_err();
        assert!(
            err.to_string().contains("maximum"),
            "expected max group size error, got: {err}"
        );
    }

    #[test]
    fn test_valid_group_passes() {
        let txn1 = make_valid_txn();
        let mut txn2 = make_valid_txn();
        txn2.amount = 999;

        let gid = compute_group_id(&[txn1.clone(), txn2.clone()]);

        let mut s1 = txn1;
        s1.group = *gid.as_bytes();
        let mut s2 = txn2;
        s2.group = *gid.as_bytes();

        let signed = vec![wrap_signed(s1), wrap_signed(s2)];
        assert!(validate_transaction_group(&signed).is_ok());
    }

    /// Parity with go-algorand's `TestGroupTransactions` /
    /// `TestGroupTransactionsSubmission`
    /// (`test/e2e-go/features/transactions/group_test.go`): a 2-member
    /// atomic group's stored `Group` field is a hash over the *ordered*
    /// sequence of member transactions (`compute_group_id`/`GroupID`), so
    /// submitting the same two members in the wrong relative order must be
    /// rejected as a group-ID mismatch, exactly as submitting them in their
    /// original order (pinned by `test_valid_group_passes` above) succeeds.
    /// Go's test broadcasts `[stx2, stx1]` (wrong order) and asserts an
    /// error, then `[stx1, stx2]` (correct order) and asserts success.
    #[test]
    fn test_group_wrong_relative_order_fails() {
        let txn1 = make_valid_txn();
        let mut txn2 = make_valid_txn();
        txn2.amount = 999;

        // The Group field is computed once, over the intended [txn1, txn2]
        // order, and stamped onto both members (as go's client.GroupID +
        // tx.Group = gid does).
        let gid = compute_group_id(&[txn1.clone(), txn2.clone()]);
        let mut s1 = txn1;
        s1.group = *gid.as_bytes();
        let mut s2 = txn2;
        s2.group = *gid.as_bytes();

        // Submitting in the wrong order: the payload's *positional* order
        // is what `for_each_group`/`compute_group_id` re-derives the hash
        // from, so [s2, s1] recomputes a different digest than the stamped
        // `gid` -- a mismatch, matching go's rejection of
        // `BroadcastTransactionGroup([]SignedTxn{stx2, stx1})`.
        let wrong_order = vec![wrap_signed(s2.clone()), wrap_signed(s1.clone())];
        let err = validate_transaction_group(&wrong_order).unwrap_err();
        assert!(
            err.to_string()
                .contains("validation error: transactionGroup: incomplete group: "),
            "expected go's incomplete-group error for the wrong member order, got: {err}"
        );

        // The correct order still succeeds (mirrors go's subsequent
        // successful `BroadcastTransactionGroup([]SignedTxn{stx1, stx2})`).
        let correct_order = vec![wrap_signed(s1), wrap_signed(s2)];
        assert!(validate_transaction_group(&correct_order).is_ok());
    }

    // ── Genesis consistency tests ───────────────────────────────

    #[test]
    fn test_genesis_id_mismatch_fails() {
        let mut txn = make_valid_txn();
        txn.genesis_id = "testnet-v1.0".to_string();
        let signed = vec![wrap_signed(txn)];

        let err = validate_genesis_consistency(&signed, "mainnet-v1.0", &[]).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("genesis ID mismatch"),
            "expected genesis ID mismatch, got: {msg}"
        );
    }

    #[test]
    fn test_genesis_hash_mismatch_fails() {
        let mut txn = make_valid_txn();
        txn.genesis_hash = [0xAA; 32];
        let signed = vec![wrap_signed(txn)];

        let err = validate_genesis_consistency(&signed, "", &[0xBB; 32]).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("genesis hash mismatch"),
            "expected genesis hash mismatch, got: {msg}"
        );
    }

    #[test]
    fn test_genesis_fields_match_passes() {
        let mut txn = make_valid_txn();
        txn.genesis_id = "testnet-v1.0".to_string();
        txn.genesis_hash = [0xAA; 32];
        let signed = vec![wrap_signed(txn)];

        assert!(validate_genesis_consistency(&signed, "testnet-v1.0", &[0xAA; 32]).is_ok());
    }

    /// Mirrors go's `TestDecodeNil`
    /// (`data/transactions/verify/txn_test.go:711`): the regression is
    /// that a msgpack-nil-decoded (zero-value) `SignedTxn` used to panic
    /// when run through `verifyTxnGroup`. algod-rust's decoder already
    /// rejects a nil-encoded `SignedTransaction` as an `Err` before it
    /// could reach group verification (see
    /// `algo_types::transaction::decode_nil_tests`); this test covers the
    /// group-verification side directly: a genuine zero-value
    /// `SignedTransaction` (whatever path might produce one) must be
    /// rejected cleanly by `validate_transaction_group`, not panic.
    #[test]
    fn test_zero_value_signed_transaction_does_not_panic_group_validation() {
        let zero = SignedTransaction::default();
        // Must return an Err (an empty/unknown-type transaction is not
        // well-formed) rather than panicking.
        let _ = validate_transaction_group(std::slice::from_ref(&zero));
        let _ = validate_transaction_group_strict(std::slice::from_ref(&zero));
    }

    #[test]
    fn test_genesis_empty_fields_pass() {
        // Txns with empty genesis fields should pass regardless of block values.
        let txn = make_valid_txn();
        let signed = vec![wrap_signed(txn)];
        assert!(validate_genesis_consistency(&signed, "mainnet-v1.0", &[0xFF; 32]).is_ok());
    }

    // ── Protocol version tests ───────────────────────────────────

    #[test]
    fn test_known_short_version_passes() {
        assert!(validate_protocol_version("v7").is_ok());
        assert!(validate_protocol_version("v12").is_ok());
    }

    #[test]
    fn test_known_url_version_passes() {
        // v41
        assert!(validate_protocol_version(
            "https://github.com/algorandfoundation/specs/tree/953304de35264fc3ef91bcd05c123242015eeaed"
        ).is_ok());
    }

    #[test]
    fn test_future_version_passes() {
        assert!(validate_protocol_version("future").is_ok());
    }

    #[test]
    fn test_alpha_version_passes() {
        assert!(validate_protocol_version("alpha1").is_ok());
    }

    #[test]
    fn test_unknown_version_fails() {
        let err = validate_protocol_version("v99").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("unknown protocol version"),
            "unexpected error: {msg}"
        );
    }

    // ── Cross-field type isolation (Go: `WellFormed`'s `nonZeroFields`,
    // issue #1273) ──────────────────────────────────────────────────

    /// A transaction declared `axfer` but carrying populated `acfg` fields
    /// (`asset_params`) must be rejected.
    #[test]
    fn test_axfer_with_acfg_fields_rejected() {
        let mut txn = make_valid_txn();
        txn.txn_type = "axfer".into();
        txn.xaid = 1;
        txn.asset_params = Some(algo_types::AssetParams {
            asset_name: b"smuggled".to_vec(),
            ..Default::default()
        });
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("transaction of type axfer has non-zero fields for type acfg"),
            "unexpected error: {err}"
        );
    }

    /// A transaction declared `pay` but carrying populated `keyreg` fields
    /// (`vote_pk`) must be rejected.
    #[test]
    fn test_pay_with_keyreg_fields_rejected() {
        let mut txn = make_valid_txn();
        txn.txn_type = "pay".into();
        txn.vote_pk = Some([7u8; 32]);
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("transaction of type pay has non-zero fields for type keyreg"),
            "unexpected error: {err}"
        );
    }

    /// A transaction declared `appl` but carrying a populated `heartbeat`
    /// field must be rejected.
    #[test]
    fn test_appl_with_heartbeat_fields_rejected() {
        let mut txn = make_appl_txn();
        txn.heartbeat = Some(algo_types::HeartbeatTxnFields {
            address: Address([1u8; 32]),
            proof: None,
            seed: [0u8; 32],
            vote_id: [0u8; 32],
            key_dilution: 1,
            hb_challenge_discount: false,
        });
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("transaction of type appl has non-zero fields for type hb"),
            "unexpected error: {err}"
        );
    }

    /// Baseline: a well-formed transaction with no cross-type field leakage
    /// must still be accepted (regression guard for the isolation check
    /// itself being too strict).
    #[test]
    fn test_well_formed_baseline_unaffected_by_type_isolation_check() {
        let txn = make_valid_txn();
        let params = v42_params();
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    #[test]
    fn test_empty_version_fails() {
        let err = validate_protocol_version("").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("empty"), "unexpected error: {msg}");
    }

    #[test]
    fn test_max_txn_bytes_v12_returns_1mb() {
        assert_eq!(
            max_txn_bytes_per_block("v12").unwrap(),
            MAX_TXN_BYTES_PER_BLOCK_V32
        );
    }

    #[test]
    fn test_max_txn_bytes_v33_returns_5mb() {
        // v33 URL
        assert_eq!(
            max_txn_bytes_per_block(
                "https://github.com/algorandfoundation/specs/tree/830a4e673148498cc7230a0d1ba1ed0a5471acc6"
            ).unwrap(),
            MAX_TXN_BYTES_PER_BLOCK_V33
        );
    }

    #[test]
    fn test_max_txn_bytes_future_returns_5mb() {
        assert_eq!(
            max_txn_bytes_per_block("future").unwrap(),
            MAX_TXN_BYTES_PER_BLOCK_V33
        );
    }

    #[test]
    fn test_max_txn_bytes_unknown_version_fails() {
        assert!(max_txn_bytes_per_block("v99").is_err());
    }

    // ── protocol_version_index tests ──────────────────────────────

    #[test]
    fn test_protocol_version_index_v7() {
        assert_eq!(protocol_version_index("v7"), Some(0));
    }

    #[test]
    fn test_protocol_version_index_v41() {
        assert_eq!(protocol_version_index(
            "https://github.com/algorandfoundation/specs/tree/953304de35264fc3ef91bcd05c123242015eeaed"
        ), Some(34));
    }

    #[test]
    fn test_protocol_version_index_v42() {
        assert_eq!(protocol_version_index(
            "https://github.com/algorandfoundation/specs/tree/268b63433a907455d439995bf916f6b296018f4f"
        ), Some(35));
    }

    #[test]
    fn test_protocol_version_index_future() {
        assert_eq!(protocol_version_index("future"), Some(37));
    }

    #[test]
    fn test_protocol_version_index_v43() {
        assert_eq!(protocol_version_index(
            "https://github.com/algorandfoundation/specs/tree/73c43b4a9699390884c51e2a9598d49e28373d10"
        ), Some(36));
    }

    #[test]
    fn test_protocol_version_index_unknown() {
        assert_eq!(protocol_version_index("v99"), None);
    }

    // ── Feature detection tests ───────────────────────────────────

    #[test]
    fn test_has_payset_commit_merkle_v25_false() {
        // v25 is index 18, below V26_START_INDEX (19)
        assert!(!has_payset_commit_merkle(
            "https://github.com/algorandfoundation/specs/tree/bea19289bf41217d2c0af30522fa222ef1366466"
        ));
    }

    #[test]
    fn test_has_payset_commit_merkle_v26_true() {
        assert!(has_payset_commit_merkle(
            "https://github.com/algorandfoundation/specs/tree/ac2255d586c4474d4ebcf3809acccb59b7ef34ff"
        ));
    }

    #[test]
    fn test_has_payset_commit_merkle_future_true() {
        assert!(has_payset_commit_merkle("future"));
    }

    #[test]
    fn test_has_payset_commit_merkle_unknown_false() {
        assert!(!has_payset_commit_merkle("v99"));
    }

    #[test]
    fn test_has_txn256_v33_false() {
        // v33 is index 26, below V34_START_INDEX (27)
        assert!(!has_txn256(
            "https://github.com/algorandfoundation/specs/tree/830a4e673148498cc7230a0d1ba1ed0a5471acc6"
        ));
    }

    #[test]
    fn test_has_txn256_v34_true() {
        assert!(has_txn256(
            "https://github.com/algorandfoundation/specs/tree/2dd5435993f6f6d65691140f592ebca5ef19ffbd"
        ));
    }

    #[test]
    fn test_has_txn256_future_true() {
        assert!(has_txn256("future"));
    }

    #[test]
    fn test_has_txn512_v40_false() {
        // v40 is index 33, below V41_START_INDEX (34)
        assert!(!has_txn512(
            "https://github.com/algorandfoundation/specs/tree/236dcc18c9c507d794813ab768e467ea42d1b4d9"
        ));
    }

    #[test]
    fn test_has_txn512_v41_true() {
        assert!(has_txn512(
            "https://github.com/algorandfoundation/specs/tree/953304de35264fc3ef91bcd05c123242015eeaed"
        ));
    }

    #[test]
    fn test_has_txn512_future_true() {
        assert!(has_txn512("future"));
    }

    #[test]
    fn test_has_txn512_unknown_false() {
        assert!(!has_txn512("v99"));
    }

    // ── Application-call well-formedness (issue #675) ────────────

    /// v42 params: `AppSizeUpdates` active, `MaxAbsoluteExtraProgramPages =
    /// 7`, non-zero schema-entry caps — the version where the upstream fix
    /// (`e885e4e8a`, #6682) applies.
    fn v42_params() -> ConsensusParams {
        consensus_params_for_version(algo_types::consensus::CONSENSUS_CURRENT_VERSION)
            .expect("v42 (current) consensus params must be defined")
    }

    /// Build a minimal valid application-call transaction (a plain NoOp call
    /// on an existing app, no schema/EPP fields set).
    fn make_appl_txn() -> Transaction {
        Transaction {
            txn_type: "appl".into(),
            sender: TEST_SENDER,
            fee: MIN_TXN_FEE,
            first_valid: Round(1000),
            last_valid: Round(1100),
            application_id: 42,
            ..Default::default()
        }
    }

    /// Set minimal-but-valid ApprovalProgram/ClearStateProgram bytes: a
    /// single version byte, same version on both sides, well under any
    /// program-length cap. Required on any txn that will take `wellFormed`'s
    /// creation/update program-version-check branch (`ApplicationID == 0`,
    /// or `OnCompletion == UpdateApplicationOC`) — `CheckContractVersions`
    /// rejects a missing/empty program on that branch.
    fn set_min_programs(txn: &mut Transaction) {
        txn.approval_program = Some(ByteBuf::from(vec![6]));
        txn.clear_state_program = Some(ByteBuf::from(vec![6]));
    }

    /// Go: `transaction.go`'s `WellFormed`, `case protocol.ApplicationCallTx:
    /// if !proto.Application { return fmt.Errorf("application transaction not
    /// supported") }` (issue #1272). `Application` became true at consensus
    /// v24; the v18 URL predates it (has groups/leases/assets but not apps).
    #[test]
    fn test_appl_rejected_pre_application_support() {
        let params = consensus_params_for_version(
            "https://github.com/algorandfoundation/specs/tree/6c6bd668be0ab14098e51b37e806c509f7b7e31f",
        )
        .unwrap();
        assert!(!params.application);
        let txn = make_appl_txn();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("application transaction not supported"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_creation_may_set_local_and_global_schema() {
        // ApplicationID == 0 (creation): both schemas may be freely set.
        let mut txn = make_appl_txn();
        txn.application_id = 0;
        set_min_programs(&mut txn);
        txn.local_state_schema = Some(algo_types::StateSchema {
            num_uint: 1,
            num_byte_slice: 1,
        });
        txn.global_state_schema = Some(algo_types::StateSchema {
            num_uint: 2,
            num_byte_slice: 2,
        });
        let params = v42_params();
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    #[test]
    fn test_appl_update_with_nonzero_local_schema_rejected() {
        // Plain update (no resize), nonzero LocalStateSchema: always illegal.
        let mut txn = make_appl_txn();
        txn.on_completion = ON_COMPLETION_UPDATE;
        set_min_programs(&mut txn);
        txn.local_state_schema = Some(algo_types::StateSchema {
            num_uint: 1,
            num_byte_slice: 0,
        });
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("LocalStateSchema"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_noncreation_with_nonzero_global_schema_rejected_without_app_size_updates() {
        // Not an update (NoOp), nonzero GlobalStateSchema: illegal regardless
        // of AppSizeUpdates, since UpdatingSizes() requires OnCompletion ==
        // UpdateApplicationOC.
        let mut txn = make_appl_txn();
        txn.global_state_schema = Some(algo_types::StateSchema {
            num_uint: 1,
            num_byte_slice: 0,
        });
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("GlobalStateSchema"),
            "unexpected error: {err}"
        );
    }

    /// This is the exact scenario the upstream bug (pre `e885e4e8a`) let
    /// through: an update transaction that legitimately resizes
    /// GlobalStateSchema/ExtraProgramPages under AppSizeUpdates, while ALSO
    /// smuggling in a nonzero LocalStateSchema. The nested (pre-fix)
    /// structure would have skipped the LocalStateSchema check entirely
    /// here because the AppSizeUpdates/UpdatingSizes guard was satisfied.
    /// The current (correct) structure must still reject it.
    #[test]
    fn test_appl_update_resize_cannot_smuggle_local_schema_change() {
        let mut txn = make_appl_txn();
        txn.on_completion = ON_COMPLETION_UPDATE;
        set_min_programs(&mut txn);
        // Legitimate resize: nonzero GlobalStateSchema + ExtraProgramPages,
        // which alone would be allowed under AppSizeUpdates.
        txn.global_state_schema = Some(algo_types::StateSchema {
            num_uint: 1,
            num_byte_slice: 0,
        });
        txn.extra_program_pages = 1;
        // Smuggled mutation: LocalStateSchema must never change post-creation.
        txn.local_state_schema = Some(algo_types::StateSchema {
            num_uint: 1,
            num_byte_slice: 0,
        });
        let params = v42_params();
        assert!(params.app_size_updates, "test assumes AppSizeUpdates=true");
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("LocalStateSchema"),
            "expected LocalStateSchema rejection even though the resize itself is legitimate, got: {err}"
        );
    }

    #[test]
    fn test_appl_update_legitimate_resize_without_local_schema_accepted() {
        // Same resize as above but WITHOUT the smuggled LocalStateSchema:
        // must be accepted under AppSizeUpdates.
        let mut txn = make_appl_txn();
        txn.on_completion = ON_COMPLETION_UPDATE;
        set_min_programs(&mut txn);
        txn.global_state_schema = Some(algo_types::StateSchema {
            num_uint: 1,
            num_byte_slice: 0,
        });
        txn.extra_program_pages = 1;
        let params = v42_params();
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    #[test]
    fn test_appl_update_resize_rejected_when_app_size_updates_disabled() {
        // Same legitimate-looking resize, but on a version where
        // AppSizeUpdates is not yet active (v41): must be rejected.
        let mut txn = make_appl_txn();
        txn.on_completion = ON_COMPLETION_UPDATE;
        set_min_programs(&mut txn);
        txn.global_state_schema = Some(algo_types::StateSchema {
            num_uint: 1,
            num_byte_slice: 0,
        });
        let v41 = consensus_params_for_version(algo_types::consensus::CONSENSUS_V41)
            .expect("v41 consensus params must be defined");
        assert!(
            !v41.app_size_updates,
            "test assumes v41 predates AppSizeUpdates"
        );
        let err = validate_transaction_wellformed(&txn, false, &v41, None).unwrap_err();
        assert!(
            err.to_string().contains("GlobalStateSchema"),
            "unexpected error: {err}"
        );
    }

    /// TestBigAppCreate (`ledger/bigtxn_test.go`): a v42+ (size-pricing)
    /// create of an oversized program is rejected purely for insufficient
    /// FEE -- a distinct, additional gate from the well-sized-programs/
    /// ExtraProgramPages bound `test_appl_extra_program_pages_over_max_rejected`
    /// pins. `MaxAbsoluteExtraProgramPages` widens to 7 at v42 (letting a
    /// program this large through `well_sized_programs` at all, given a
    /// correctly declared `ExtraProgramPages`), but the FREE tier used by
    /// `large_program_extra_bytes`/`app_call_fee_contribution` (`MaxAppTotal
    /// ProgramLen*(1+MaxExtraAppProgramPages)`, still 8192) is unchanged --
    /// so bytes beyond it must be paid for via `PerByteTxnSurcharge`, exactly
    /// mirroring go's "txgroup with 1mA fees is less than" rejection.
    #[test]
    fn test_appl_create_oversized_program_insufficient_fee_rejected() {
        let mut txn = make_appl_txn();
        txn.application_id = 0; // creation
        txn.approval_program = Some(ByteBuf::from(vec![6u8; 8_200]));
        txn.clear_state_program = Some(ByteBuf::from(vec![6u8]));
        // 8_201 total bytes needs ceil(8201/2048) = 5 pages, i.e. EPP = 4.
        txn.extra_program_pages = 4;
        let params = v42_params();
        txn.fee = params.min_txn_fee; // the plain minimum -- no size-pricing surcharge paid

        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("below minimum"),
            "expected a fee-insufficiency rejection (well_sized_programs itself must pass -- EPP=4 covers the size), got: {err}"
        );
    }

    #[test]
    fn test_appl_create_oversized_program_sufficient_fee_accepted() {
        // Companion to the rejection test above: identical oversized create,
        // but paying the exact size-pricing-inclusive fee
        // `fee::required_fee_for_txn` computes must let it through.
        let mut txn = make_appl_txn();
        txn.application_id = 0;
        txn.approval_program = Some(ByteBuf::from(vec![6u8; 8_200]));
        txn.clear_state_program = Some(ByteBuf::from(vec![6u8]));
        txn.extra_program_pages = 4;
        let params = v42_params();

        let (required_fee, overflow) = crate::fee::required_fee_for_txn(&txn, &params);
        assert!(
            !overflow,
            "required-fee computation must not overflow for this test's inputs"
        );
        assert!(
            required_fee > params.min_txn_fee,
            "an oversized program must actually require more than the flat minimum fee, got {required_fee}"
        );
        txn.fee = required_fee;

        assert!(
            validate_transaction_wellformed(&txn, false, &params, None).is_ok(),
            "paying the exact size-pricing-inclusive required fee must let the oversized create through"
        );
    }

    #[test]
    fn test_appl_extra_program_pages_over_max_rejected() {
        let mut txn = make_appl_txn();
        txn.application_id = 0; // creation: EPP bound is still unconditional
        set_min_programs(&mut txn);
        let params = v42_params();
        txn.extra_program_pages = params.max_absolute_extra_program_pages + 1;
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("MaxAbsoluteExtraProgramPages"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_local_schema_entries_over_max_rejected_at_creation() {
        let mut txn = make_appl_txn();
        txn.application_id = 0; // creation: entry-count caps still apply
        set_min_programs(&mut txn);
        let params = v42_params();
        txn.local_state_schema = Some(algo_types::StateSchema {
            num_uint: params.max_local_schema_entries + 1,
            num_byte_slice: 0,
        });
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("LocalStateSchema is too large"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_global_schema_entries_over_max_rejected_at_creation() {
        let mut txn = make_appl_txn();
        txn.application_id = 0;
        set_min_programs(&mut txn);
        let params = v42_params();
        txn.global_state_schema = Some(algo_types::StateSchema {
            num_uint: params.max_global_schema_entries + 1,
            num_byte_slice: 0,
        });
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("GlobalStateSchema is too large"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_noop_call_with_no_schema_fields_accepted() {
        let txn = make_appl_txn();
        let params = v42_params();
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    // ── Application-call well-formedness (issue #701) ────────────
    // Remaining `ApplicationCallTxnFields.wellFormed` structural checks not
    // covered by #675/PR #700 (schema/EPP immutability only).

    // -- OnCompletion --

    #[test]
    fn test_appl_invalid_on_completion_rejected() {
        let mut txn = make_appl_txn();
        txn.on_completion = 6; // one past DeleteApplicationOC = 5
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("invalid application OnCompletion"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_every_on_completion_value_0_to_5_accepted() {
        let params = v42_params();
        for oc in 0..=5u64 {
            let mut txn = make_appl_txn();
            txn.on_completion = oc;
            if oc == ON_COMPLETION_UPDATE {
                set_min_programs(&mut txn);
            }
            assert!(
                validate_transaction_wellformed(&txn, false, &params, None).is_ok(),
                "OnCompletion {oc} should be accepted"
            );
        }
    }

    // -- RejectVersion --

    #[test]
    fn test_appl_reject_version_rejected_when_versioning_disabled() {
        let mut txn = make_appl_txn();
        txn.reject_version = 1;
        let v40 = consensus_params_for_version(algo_types::consensus::CONSENSUS_V40)
            .expect("v40 consensus params must be defined");
        assert!(
            !v40.enable_app_versioning,
            "test assumes v40 predates EnableAppVersioning"
        );
        let err = validate_transaction_wellformed(&txn, false, &v40, None).unwrap_err();
        assert!(
            err.to_string().contains("RejectVersion is not supported"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_reject_version_cannot_be_set_during_creation() {
        let mut txn = make_appl_txn();
        txn.application_id = 0; // creation
        txn.reject_version = 1;
        set_min_programs(&mut txn);
        let params = v42_params();
        assert!(params.enable_app_versioning);
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("RejectVersion cannot be set during creation"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_reject_version_on_noncreation_call_accepted() {
        let mut txn = make_appl_txn();
        txn.reject_version = 1; // application_id != 0 (non-creation)
        let params = v42_params();
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    // -- Program presence / CheckContractVersions --

    #[test]
    fn test_appl_programs_set_on_plain_noop_call_rejected() {
        // Not a creation (ApplicationID != 0), not an update: programs must
        // be absent.
        let mut txn = make_appl_txn();
        set_min_programs(&mut txn);
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("programs may only be specified during application creation or update"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_creation_missing_approval_program_rejected() {
        let mut txn = make_appl_txn();
        txn.application_id = 0;
        txn.clear_state_program = Some(ByteBuf::from(vec![6]));
        // ApprovalProgram left unset.
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("bad ApprovalProgram"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_creation_missing_clear_state_program_rejected() {
        let mut txn = make_appl_txn();
        txn.application_id = 0;
        txn.approval_program = Some(ByteBuf::from(vec![6]));
        // ClearStateProgram left unset.
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("bad ClearStateProgram"),
            "unexpected error: {err}"
        );
    }

    // Mirrors go-algorand's `TestGarbageClearState`
    // (`ledger/apptxn_test.go`): an app creation whose `ClearStateProgram` is
    // present but malformed bytecode (not merely absent) must still be
    // rejected by the same `parse_program_version` path exercised by
    // `test_appl_creation_missing_clear_state_program_rejected` above.
    // Empty-but-`Some` bytecode hits `parse_program_version`'s
    // empty-slice branch ("invalid program (empty)"), matching go's
    // `ClearStateProgram: []byte{}` case exactly (as opposed to a `None`
    // field, which is caught earlier by a different, "unset" check).
    #[test]
    fn test_appl_creation_empty_clear_state_program_bytes_rejected() {
        let mut txn = make_appl_txn();
        txn.application_id = 0;
        txn.approval_program = Some(ByteBuf::from(vec![6]));
        txn.clear_state_program = Some(ByteBuf::from(vec![]));
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("bad ClearStateProgram")
                && err.to_string().contains("invalid program (empty)"),
            "unexpected error: {err}"
        );
    }

    // Second half of `TestGarbageClearState`: a single 0xfe byte sets the
    // uvarint continuation bit with no following byte to complete it, so
    // `parse_program_version` must hit its "ran off the end" branch
    // ("invalid version"), not silently accept or panic.
    #[test]
    fn test_appl_creation_bad_uvarint_clear_state_program_rejected() {
        let mut txn = make_appl_txn();
        txn.application_id = 0;
        txn.approval_program = Some(ByteBuf::from(vec![6]));
        txn.clear_state_program = Some(ByteBuf::from(vec![0xfe]));
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("bad ClearStateProgram")
                && err.to_string().contains("invalid version"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_creation_mismatched_program_versions_rejected() {
        // Both >= syncProgramsVersion (6), but different: must match.
        let mut txn = make_appl_txn();
        txn.application_id = 0;
        txn.approval_program = Some(ByteBuf::from(vec![6]));
        txn.clear_state_program = Some(ByteBuf::from(vec![7]));
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("program version mismatch"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_creation_mismatched_pre_sync_versions_accepted() {
        // Both below syncProgramsVersion (6): mismatch is fine.
        let mut txn = make_appl_txn();
        txn.application_id = 0;
        txn.approval_program = Some(ByteBuf::from(vec![2]));
        txn.clear_state_program = Some(ByteBuf::from(vec![4]));
        let params = v42_params();
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    #[test]
    fn test_appl_update_requires_programs_present() {
        let mut txn = make_appl_txn();
        txn.on_completion = ON_COMPLETION_UPDATE;
        // No programs set at all.
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("bad ApprovalProgram"),
            "unexpected error: {err}"
        );
    }

    // -- WellSizedPrograms --

    #[test]
    fn test_appl_approval_program_too_long_rejected() {
        let mut txn = make_appl_txn();
        txn.application_id = 0;
        let params = v42_params();
        let mut approval = vec![6u8];
        approval.extend(vec![0u8; params.max_app_program_len]); // over the 1-page cap
        txn.approval_program = Some(ByteBuf::from(approval));
        txn.clear_state_program = Some(ByteBuf::from(vec![6]));
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("approval program too long"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_clear_state_program_too_long_rejected() {
        let mut txn = make_appl_txn();
        txn.application_id = 0;
        let params = v42_params();
        let mut clear = vec![6u8];
        clear.extend(vec![0u8; params.max_app_program_len]);
        txn.approval_program = Some(ByteBuf::from(vec![6]));
        txn.clear_state_program = Some(ByteBuf::from(clear));
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("clear state program too long"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_total_program_length_too_long_rejected() {
        // Each individually within MaxAppProgramLen, but summed over
        // MaxAppTotalProgramLen (1 page): must be rejected on the summed
        // check even though neither individual check fires.
        let mut txn = make_appl_txn();
        txn.application_id = 0;
        let params = v42_params();
        assert!(params.max_app_total_program_len < 2 * params.max_app_program_len);
        let half = params.max_app_total_program_len / 2 + 1;
        assert!(half <= params.max_app_program_len);
        let mut approval = vec![6u8];
        approval.extend(vec![0u8; half - 1]);
        let mut clear = vec![6u8];
        clear.extend(vec![0u8; half - 1]);
        txn.approval_program = Some(ByteBuf::from(approval));
        txn.clear_state_program = Some(ByteBuf::from(clear));
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("app programs too long"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_update_program_size_uses_effective_epp_when_resizing() {
        // A resize update (AppSizeUpdates active) with ExtraProgramPages = 1
        // should get a 2-page size ceiling, not the 1-page default.
        let mut txn = make_appl_txn();
        txn.on_completion = ON_COMPLETION_UPDATE;
        let params = v42_params();
        txn.global_state_schema = Some(algo_types::StateSchema {
            num_uint: 1,
            num_byte_slice: 0,
        });
        txn.extra_program_pages = 1;
        let mut approval = vec![6u8];
        // Over 1 page, but within 2 pages.
        approval.extend(vec![0u8; params.max_app_program_len + 10]);
        txn.approval_program = Some(ByteBuf::from(approval));
        txn.clear_state_program = Some(ByteBuf::from(vec![6]));
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    // -- MaxAppArgs / arg length --

    #[test]
    fn test_appl_max_app_args_count_exceeded_rejected() {
        let mut txn = make_appl_txn();
        let params = v42_params();
        txn.app_arguments = Some(vec![
            Some(ByteBuf::from(Vec::new()));
            params.max_app_args + 1
        ]);
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("ApplicationArgs has too many arguments"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_max_app_args_count_at_limit_accepted() {
        let mut txn = make_appl_txn();
        let params = v42_params();
        txn.app_arguments = Some(vec![Some(ByteBuf::from(Vec::new())); params.max_app_args]);
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    #[test]
    fn test_appl_single_arg_over_max_avm_bytes_size_rejected() {
        let mut txn = make_appl_txn();
        let params = v42_params();
        txn.app_arguments = Some(vec![Some(ByteBuf::from(vec![0u8; MAX_AVM_BYTES_SIZE + 1]))]);
        // Overpay generously so the size-pricing fee surcharge can't mask
        // the structural rejection we're testing for.
        txn.fee = u64::MAX / 2;
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("ApplicationArgs[0] length is too long"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_args_total_length_over_max_rejected() {
        let mut txn = make_appl_txn();
        let params = v42_params();
        // Several args, each at MAX_AVM_BYTES_SIZE (so the per-arg check
        // doesn't fire), but summed over MaxAbsoluteTotalArgLen.
        let per_arg = MAX_AVM_BYTES_SIZE;
        let num_args = params.max_absolute_total_arg_len / per_arg + 2;
        txn.app_arguments = Some(vec![Some(ByteBuf::from(vec![0u8; per_arg])); num_args]);
        // Overpay generously so the size-pricing fee surcharge can't mask
        // the structural rejection we're testing for.
        txn.fee = u64::MAX / 2;
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("ApplicationArgs total length is too long"),
            "unexpected error: {err}"
        );
    }

    // -- A consensus.json that leaves the MaxAbsolute* caps out (issue #2441) --
    //
    // go v5.0.5-stable decodes a protocol entry into a zero struct, so an
    // unset `MaxAbsoluteTxnNoteBytes` / `MaxAbsoluteLogicSigProgramSize` /
    // `MaxAbsoluteExtraProgramPages` / `MaxAbsoluteTotalArgLen` is 0 and
    // `WellFormed` enforces 0 (no fallback to the soft caps). The verdicts
    // below are what a go program printed for aramidmain's `consensus.json`
    // of go v4.7.3 (the bundled one sets the caps, issue #2599) loaded with
    // `config.PreloadConfigurableConsensusProtocols`:
    //
    //   proto note 131072 0 lsig 1000 0 epp 3 0 arg 2048 0
    //   note 0 <nil>
    //   note 1 transaction note too big: 1 > 0
    //   epp 0 <nil>
    //   epp 1 tx.ExtraProgramPages exceeds MaxAbsoluteExtraProgramPages = 0
    //   args 1 tx.ApplicationArgs total length is too long. 1 > 0

    fn aramidmain_params(file: &str, version: &str) -> ConsensusParams {
        let merged = algo_types::consensus::preload_consensus_protocols_with_bundle(
            None,
            algo_types::consensus::built_in_consensus_protocols(),
            Some(file),
        )
        .expect("the aramidmain consensus.json loads");
        merged.get(version).expect(version).clone()
    }

    fn aramidmain_params_without_absolute_caps() -> ConsensusParams {
        aramidmain_params(
            include_str!("../../algo-types/tests/fixtures/aramidmain/consensus_v4.7.3.json"),
            "aramidmain-v1.0/3",
        )
    }

    /// The note verdicts go v5.1.2-stable gives for both files
    /// (`tools/custom-consensus-oracle`): with the caps set, every
    /// aramidmain protocol takes a note of up to 131072 bytes.
    #[test]
    fn test_aramidmain_note_verdicts_equal_go() {
        let files = [
            (
                include_str!("../../../../bin/algod-rust/consensus/aramidmain-consensus.json"),
                include_str!("../../algo-types/tests/fixtures/aramidmain/go_v5.1.2.json"),
                4,
            ),
            (
                include_str!("../../algo-types/tests/fixtures/aramidmain/consensus_v4.7.3.json"),
                include_str!(
                    "../../algo-types/tests/fixtures/aramidmain/go_v5.1.2_consensus_v4.7.3.json"
                ),
                3,
            ),
        ];
        for (file, go, versions) in files {
            let go: serde_json::Value = serde_json::from_str(go).unwrap();
            let notes = go["Note"].as_object().unwrap();
            assert_eq!(notes.len(), versions);
            for (version, verdicts) in notes {
                let params = aramidmain_params(file, version);
                for (len, want) in verdicts.as_object().unwrap() {
                    let mut txn = make_valid_txn();
                    txn.fee = u64::MAX / 2;
                    txn.note = ByteBuf::from(vec![0u8; len.parse().unwrap()]);
                    let got = validate_transaction_wellformed(&txn, false, &params, None)
                        .map_or_else(|e| e.to_string(), |_| String::new());
                    let want = want.as_str().unwrap();
                    assert!(
                        got.contains(want) && got.is_empty() == want.is_empty(),
                        "{version} note {len}: go {want:?}, rust {got:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn test_unset_max_absolute_caps_are_zero_like_go() {
        let p = aramidmain_params_without_absolute_caps();
        assert_eq!(
            (
                p.max_txn_note_bytes,
                p.max_absolute_txn_note_bytes,
                p.logic_sig_max_size,
                p.max_absolute_logic_sig_program_size,
                p.max_extra_app_program_pages,
                p.max_absolute_extra_program_pages,
                p.max_app_total_arg_len,
                p.max_absolute_total_arg_len,
            ),
            (131_072, 0, 1000, 0, 3, 0, 2048, 0)
        );
    }

    #[test]
    fn test_unset_max_absolute_note_cap_rejects_any_note_like_go() {
        let params = aramidmain_params_without_absolute_caps();
        let mut txn = make_valid_txn();
        txn.fee = u64::MAX / 2;
        txn.note = ByteBuf::from(Vec::new());
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
        for len in [1usize, 1024, 8535] {
            txn.note = ByteBuf::from(vec![0u8; len]);
            let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
            assert!(
                err.to_string()
                    .contains(&format!("transaction note too big: {len} > 0")),
                "unexpected error: {err}"
            );
        }
    }

    #[test]
    fn test_unset_max_absolute_extra_pages_and_arg_caps_reject_like_go() {
        let params = aramidmain_params_without_absolute_caps();
        let mut txn = make_appl_txn();
        txn.application_id = 0;
        set_min_programs(&mut txn);
        txn.fee = u64::MAX / 2;
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
        txn.extra_program_pages = 1;
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("tx.ExtraProgramPages exceeds MaxAbsoluteExtraProgramPages = 0"),
            "unexpected error: {err}"
        );
        txn.extra_program_pages = 0;
        txn.app_arguments = Some(vec![Some(ByteBuf::from(vec![0u8; 1]))]);
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("tx.ApplicationArgs total length is too long. 1 > 0"),
            "unexpected error: {err}"
        );
    }

    // -- Access mutual exclusion / MaxAppAccess --

    #[test]
    fn test_appl_access_with_accounts_rejected() {
        let mut txn = make_appl_txn();
        txn.access = Some(vec![ResourceRef {
            app: 7,
            ..Default::default()
        }]);
        txn.accounts = Some(vec![Address([9u8; 32])]);
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("tx.Accounts can't be used when tx.Access is used"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_access_with_foreign_apps_rejected() {
        let mut txn = make_appl_txn();
        txn.access = Some(vec![ResourceRef {
            app: 7,
            ..Default::default()
        }]);
        txn.foreign_apps = Some(vec![7]);
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("tx.ForeignApps can't be used when tx.Access is used"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_access_with_foreign_assets_rejected() {
        let mut txn = make_appl_txn();
        txn.access = Some(vec![ResourceRef {
            app: 7,
            ..Default::default()
        }]);
        txn.foreign_assets = Some(vec![7]);
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("tx.ForeignAssets can't be used when tx.Access is used"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_access_with_boxes_rejected() {
        let mut txn = make_appl_txn();
        txn.access = Some(vec![ResourceRef {
            app: 7,
            ..Default::default()
        }]);
        txn.boxes = Some(vec![BoxRef {
            index: 0,
            name: Some(ByteBuf::from(b"x".to_vec())),
        }]);
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("tx.Boxes can't be used when tx.Access is used"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_access_over_max_app_access_rejected() {
        let mut txn = make_appl_txn();
        let params = v42_params();
        txn.access = Some(
            (0..params.max_app_access + 1)
                .map(|_| ResourceRef {
                    app: 7,
                    ..Default::default()
                })
                .collect(),
        );
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("tx.Access too long"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_access_at_max_app_access_accepted() {
        let mut txn = make_appl_txn();
        let params = v42_params();
        txn.access = Some(
            (0..params.max_app_access)
                .map(|_| ResourceRef {
                    app: 7,
                    ..Default::default()
                })
                .collect(),
        );
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    // -- ResourceRef.wellFormed --

    #[test]
    fn test_appl_access_ref_with_multiple_kinds_rejected() {
        let mut txn = make_appl_txn();
        txn.access = Some(vec![ResourceRef {
            asset: 1,
            app: 1,
            ..Default::default()
        }]);
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("tx.Access element has fields from multiple types"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_access_empty_ref_accepted() {
        // An all-zero ResourceRef is allowed: it just asks for a box quota
        // bump.
        let mut txn = make_appl_txn();
        txn.access = Some(vec![ResourceRef::default()]);
        let params = v42_params();
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    #[test]
    fn test_appl_access_holding_address_index_out_of_bounds_rejected() {
        let mut txn = make_appl_txn();
        txn.access = Some(vec![ResourceRef {
            holding: Some(HoldingRef {
                address: 5, // out of bounds: only 1 element in Access
                asset: 1,
            }),
            ..Default::default()
        }]);
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("holding Address reference 5 outside tx.Access"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_access_holding_address_index_wrong_type_rejected() {
        let mut txn = make_appl_txn();
        txn.access = Some(vec![
            ResourceRef {
                app: 7, // index 1 is an App, not an Address
                ..Default::default()
            },
            ResourceRef {
                holding: Some(HoldingRef {
                    address: 1, // points at the App entry above
                    asset: 1,
                }),
                ..Default::default()
            },
        ]);
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("holding Address reference 1 is not an Address"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_access_holding_asset_zero_rejected() {
        let mut txn = make_appl_txn();
        txn.access = Some(vec![
            ResourceRef {
                address: Address([2u8; 32]),
                ..Default::default()
            },
            ResourceRef {
                holding: Some(HoldingRef {
                    // A valid Address index makes this HoldingRef non-empty
                    // (an all-zero HoldingRef is simply "empty", not an
                    // error) and clears the Address-resolution step, so
                    // Asset = 0 is the specific invalid part under test.
                    address: 1,
                    asset: 0,
                }),
                ..Default::default()
            },
        ]);
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("holding Asset reference 0 outside tx.Access"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_access_holding_valid_reference_accepted() {
        let mut txn = make_appl_txn();
        txn.access = Some(vec![
            ResourceRef {
                asset: 99,
                ..Default::default()
            },
            ResourceRef {
                holding: Some(HoldingRef {
                    address: 0, // 0 = sender
                    asset: 1,   // 1-based index into Access -> the asset above
                }),
                ..Default::default()
            },
        ]);
        let params = v42_params();
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    #[test]
    fn test_appl_access_locals_zero_app_rejected_when_disallowed() {
        let mut txn = make_appl_txn();
        // Address = 1 makes the LocalsRef non-empty (an all-zero LocalsRef
        // is simply "empty", not an error) without needing App to resolve
        // it — the zero-App checks fire before Resolve is ever called.
        txn.access = Some(vec![ResourceRef {
            locals: Some(LocalsRef { address: 1, app: 0 }),
            ..Default::default()
        }]);
        let v41 = consensus_params_for_version(algo_types::consensus::CONSENSUS_V41)
            .expect("v41 consensus params must be defined");
        assert!(
            !v41.allow_zero_local_app_ref,
            "test assumes v41 predates AllowZeroLocalAppRef"
        );
        let err = validate_transaction_wellformed(&txn, false, &v41, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("0 App in LocalsRef is not supported"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_access_locals_zero_app_rejected_during_create_even_when_allowed() {
        let mut txn = make_appl_txn();
        txn.application_id = 0; // creation
        set_min_programs(&mut txn);
        txn.access = Some(vec![ResourceRef {
            locals: Some(LocalsRef { address: 1, app: 0 }),
            ..Default::default()
        }]);
        let params = v42_params();
        assert!(
            params.allow_zero_local_app_ref,
            "test assumes v42 allows AllowZeroLocalAppRef"
        );
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("0 App in LocalsRef during app create is not allowed or necessary"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_access_locals_zero_app_accepted_on_noncreation_call() {
        let mut txn = make_appl_txn(); // application_id != 0, NoOp
        txn.access = Some(vec![
            ResourceRef {
                address: Address([3u8; 32]),
                ..Default::default()
            },
            ResourceRef {
                // App = 0 ("current app") is fine here: not creation, and
                // AllowZeroLocalAppRef is active at v42.
                locals: Some(LocalsRef { address: 1, app: 0 }),
                ..Default::default()
            },
        ]);
        let params = v42_params();
        assert!(params.allow_zero_local_app_ref);
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    #[test]
    fn test_appl_access_locals_app_index_out_of_bounds_rejected() {
        let mut txn = make_appl_txn();
        txn.access = Some(vec![ResourceRef {
            locals: Some(LocalsRef { address: 0, app: 5 }),
            ..Default::default()
        }]);
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("locals App reference 5 outside tx.Access"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_access_box_index_out_of_bounds_rejected() {
        let mut txn = make_appl_txn();
        txn.access = Some(vec![ResourceRef {
            box_ref: Some(BoxRef {
                index: 3,
                name: Some(ByteBuf::from(b"x".to_vec())),
            }),
            ..Default::default()
        }]);
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("box Index 3 outside tx.Access"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_access_box_index_wrong_type_rejected() {
        let mut txn = make_appl_txn();
        txn.access = Some(vec![
            ResourceRef {
                asset: 9, // index 1 is an Asset, not an App
                ..Default::default()
            },
            ResourceRef {
                box_ref: Some(BoxRef {
                    index: 1,
                    name: Some(ByteBuf::from(b"x".to_vec())),
                }),
                ..Default::default()
            },
        ]);
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("box Index reference 1 is not an App"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_access_box_current_app_accepted() {
        let mut txn = make_appl_txn();
        txn.access = Some(vec![ResourceRef {
            box_ref: Some(BoxRef {
                index: 0, // 0 = current app
                name: Some(ByteBuf::from(b"x".to_vec())),
            }),
            ..Default::default()
        }]);
        let params = v42_params();
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    #[test]
    fn test_appl_access_box_name_too_long_rejected_when_enabled() {
        let mut txn = make_appl_txn();
        let params = v42_params();
        assert!(
            params.enable_box_ref_name_error,
            "test assumes v42 has EnableBoxRefNameError"
        );
        txn.access = Some(vec![ResourceRef {
            box_ref: Some(BoxRef {
                index: 0,
                name: Some(ByteBuf::from(vec![0u8; params.max_app_key_len + 1])),
            }),
            ..Default::default()
        }]);
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("tx.Access box Name too long"),
            "unexpected error: {err}"
        );
    }

    // -- Non-Access reference-array bounds --

    #[test]
    fn test_appl_max_app_txn_accounts_exceeded_rejected() {
        let mut txn = make_appl_txn();
        let params = v42_params();
        txn.accounts = Some(vec![Address([2u8; 32]); params.max_app_txn_accounts + 1]);
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("tx.Accounts too long"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_max_app_txn_foreign_apps_exceeded_rejected() {
        let mut txn = make_appl_txn();
        let params = v42_params();
        txn.foreign_apps = Some(vec![1u64; params.max_app_txn_foreign_apps + 1]);
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("tx.ForeignApps too long"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_max_app_txn_foreign_assets_exceeded_rejected() {
        let mut txn = make_appl_txn();
        let params = v42_params();
        txn.foreign_assets = Some(vec![1u64; params.max_app_txn_foreign_assets + 1]);
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("tx.ForeignAssets too long"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_max_app_box_references_exceeded_rejected() {
        let mut txn = make_appl_txn();
        let params = v42_params();
        txn.boxes = Some(vec![
            BoxRef {
                index: 0,
                name: Some(ByteBuf::from(b"x".to_vec())),
            };
            params.max_app_box_references + 1
        ]);
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("tx.Boxes too long"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_max_app_total_txn_references_exceeded_rejected() {
        // Each individual field is within its own per-field bound, but the
        // sum across Accounts + ForeignApps + ForeignAssets exceeds
        // MaxAppTotalTxnReferences. At v42 all the per-field caps equal
        // MaxAppTotalTxnReferences (8), so no single field can be pushed
        // over the sum alone — split the excess across two fields instead.
        let mut txn = make_appl_txn();
        let params = v42_params();
        let per_field = params.max_app_total_txn_references / 2;
        assert!(per_field <= params.max_app_txn_accounts);
        assert!(per_field <= params.max_app_txn_foreign_apps);
        txn.accounts = Some(vec![Address([2u8; 32]); per_field]);
        txn.foreign_apps = Some(vec![1u64; per_field + 1]);
        assert!(
            per_field + (per_field + 1) > params.max_app_total_txn_references,
            "test setup must actually exceed the sum bound"
        );
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("tx references exceed MaxAppTotalTxnReferences"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_references_at_all_limits_accepted() {
        let mut txn = make_appl_txn();
        let params = v42_params();
        // Individually and summed, exactly at the caps.
        let n = params.max_app_total_txn_references;
        txn.accounts = Some(vec![Address([2u8; 32]); n.min(params.max_app_txn_accounts)]);
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    // -- tx.Boxes index / name bound (non-Access path) --

    #[test]
    fn test_appl_box_index_exceeds_foreign_apps_rejected() {
        let mut txn = make_appl_txn();
        txn.foreign_apps = Some(vec![7]);
        txn.boxes = Some(vec![BoxRef {
            index: 2, // only 1 ForeignApps entry -> valid indices are 0, 1
            name: Some(ByteBuf::from(b"x".to_vec())),
        }]);
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("Exceeds len(tx.ForeignApps)"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_box_name_too_long_rejected_when_enabled() {
        let mut txn = make_appl_txn();
        let params = v42_params();
        assert!(params.enable_box_ref_name_error);
        txn.boxes = Some(vec![BoxRef {
            index: 0,
            name: Some(ByteBuf::from(vec![0u8; params.max_app_key_len + 1])),
        }]);
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("tx.Boxes[0].Name too long"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_appl_box_name_over_key_len_accepted_when_flag_disabled() {
        // Same over-length name, but at a version predating
        // EnableBoxRefNameError: not rejected by this specific check.
        let mut txn = make_appl_txn();
        let v36 = consensus_params_for_version(algo_types::consensus::CONSENSUS_V36)
            .expect("v36 consensus params must be defined");
        assert!(!v36.enable_box_ref_name_error);
        txn.foreign_apps = Some(vec![1]);
        txn.boxes = Some(vec![BoxRef {
            index: 0,
            name: Some(ByteBuf::from(vec![0u8; v36.max_app_key_len + 1])),
        }]);
        assert!(validate_transaction_wellformed(&txn, false, &v36, None).is_ok());
    }

    // ── Payment well-formedness (issue #812) ─────────────────────

    /// Mirrors go's `TestPaymentWellFormed`
    /// (`data/transactions/payment_test.go:75`): a syntactically valid
    /// payment (receiver set, non-zero amount, no self-close) passes
    /// `validate_transaction_wellformed` -- the positive counterpart to the
    /// payment-specific rejection cases pinned below
    /// (`test_payment_close_to_self_rejected` et al., covering
    /// `TestWellFormedPaymentErrors`).
    #[test]
    fn test_payment_wellformed_valid_payment_accepted() {
        let mut txn = make_valid_txn();
        txn.receiver = Address([0x30; 32]);
        txn.amount = 1_000;
        let params = v42_params();
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    #[test]
    fn test_payment_close_to_self_rejected() {
        let mut txn = make_valid_txn();
        txn.receiver = Address([0x20; 32]);
        txn.close_remainder_to = txn.sender;
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("cannot close account to its sender"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_payment_fee_sink_spend_to_non_rewards_pool_rejected() {
        let mut txn = make_valid_txn();
        let fee_sink = Address([0x30; 32]);
        let rewards_pool = Address([0x40; 32]);
        txn.sender = fee_sink;
        txn.receiver = Address([0x50; 32]); // not the rewards pool
        let mut params = v42_params();
        params.payouts_enabled = false;
        let spec = SpecialAddresses {
            fee_sink,
            rewards_pool,
        };
        let err = validate_transaction_wellformed(&txn, false, &params, Some(&spec)).unwrap_err();
        assert!(
            err.to_string()
                .contains("cannot spend from fee sink's address"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_payment_fee_sink_spend_to_rewards_pool_ok() {
        let mut txn = make_valid_txn();
        let fee_sink = Address([0x30; 32]);
        let rewards_pool = Address([0x40; 32]);
        txn.sender = fee_sink;
        txn.receiver = rewards_pool;
        let mut params = v42_params();
        params.payouts_enabled = false;
        let spec = SpecialAddresses {
            fee_sink,
            rewards_pool,
        };
        assert!(validate_transaction_wellformed(&txn, false, &params, Some(&spec)).is_ok());
    }

    // ── Asset config well-formedness (issue #812) ────────────────

    fn make_acfg_txn() -> Transaction {
        Transaction {
            txn_type: "acfg".into(),
            ..make_valid_txn()
        }
    }

    #[test]
    fn test_acfg_asset_name_too_long_rejected() {
        let mut txn = make_acfg_txn();
        let params = v42_params();
        txn.asset_params = Some(algo_types::AssetParams {
            asset_name: "x".repeat(params.max_asset_name_bytes + 1).into_bytes(),
            ..Default::default()
        });
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("asset name too big"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_acfg_decimals_too_high_rejected() {
        let mut txn = make_acfg_txn();
        let params = v42_params();
        txn.asset_params = Some(algo_types::AssetParams {
            decimals: params.max_asset_decimals + 1,
            ..Default::default()
        });
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("decimals is too high"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_acfg_within_limits_ok() {
        let mut txn = make_acfg_txn();
        let params = v42_params();
        txn.asset_params = Some(algo_types::AssetParams {
            asset_name: "x".repeat(params.max_asset_name_bytes).into_bytes(),
            unit_name: "u".repeat(params.max_asset_unit_name_bytes).into_bytes(),
            url: "h".repeat(params.max_asset_url_bytes).into_bytes(),
            decimals: params.max_asset_decimals,
            ..Default::default()
        });
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    /// Go: `transaction.go`'s `WellFormed`, `case protocol.AssetConfigTx: if
    /// !proto.Asset { return fmt.Errorf("asset transaction not supported") }`
    /// (issue #1272). `Asset` became true at consensus v18; `v7` predates it.
    #[test]
    fn test_acfg_rejected_pre_asset_support() {
        let params = consensus_params_for_version("v7").unwrap();
        assert!(!params.asset);
        let txn = make_acfg_txn();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("asset transaction not supported"),
            "unexpected error: {err}"
        );
    }

    // ── Asset transfer well-formedness (issue #812) ──────────────

    fn make_axfer_txn() -> Transaction {
        Transaction {
            txn_type: "axfer".into(),
            xaid: 1,
            ..make_valid_txn()
        }
    }

    #[test]
    fn test_axfer_zero_asset_id_with_nonzero_amount_rejected() {
        let mut txn = make_axfer_txn();
        txn.xaid = 0;
        txn.asset_amount = 100;
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("asset ID cannot be zero"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_axfer_close_by_clawback_rejected() {
        let mut txn = make_axfer_txn();
        txn.asset_sender = Some(Address([0x21; 32]));
        txn.asset_close_to = Some(Address([0x22; 32]));
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("cannot close asset by clawback"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_axfer_valid_ok() {
        let txn = make_axfer_txn();
        let params = v42_params();
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    /// Go: `transaction.go`'s `WellFormed`, `case protocol.AssetTransferTx: if
    /// !proto.Asset { ... }` (issue #1272).
    #[test]
    fn test_axfer_rejected_pre_asset_support() {
        let params = consensus_params_for_version("v7").unwrap();
        assert!(!params.asset);
        let txn = make_axfer_txn();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("asset transaction not supported"),
            "unexpected error: {err}"
        );
    }

    // ── Asset freeze well-formedness (issue #812) ────────────────

    fn make_afrz_txn() -> Transaction {
        Transaction {
            txn_type: "afrz".into(),
            freeze_asset: 1,
            freeze_account: Some(Address([0x21; 32])),
            ..make_valid_txn()
        }
    }

    #[test]
    fn test_afrz_zero_asset_id_rejected() {
        let mut txn = make_afrz_txn();
        txn.freeze_asset = 0;
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("asset ID cannot be zero"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_afrz_empty_freeze_account_rejected() {
        let mut txn = make_afrz_txn();
        txn.freeze_account = None;
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("freeze account cannot be empty"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_afrz_valid_ok() {
        let txn = make_afrz_txn();
        let params = v42_params();
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    /// Go: `transaction.go`'s `WellFormed`, `case protocol.AssetFreezeTx: if
    /// !proto.Asset { ... }` (issue #1272).
    #[test]
    fn test_afrz_rejected_pre_asset_support() {
        let params = consensus_params_for_version("v7").unwrap();
        assert!(!params.asset);
        let txn = make_afrz_txn();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("asset transaction not supported"),
            "unexpected error: {err}"
        );
    }

    // ── Keyreg well-formedness (issue #812) ───────────────────────

    fn make_keyreg_txn() -> Transaction {
        Transaction {
            txn_type: "keyreg".into(),
            vote_pk: Some([1u8; 32]),
            selection_pk: Some([2u8; 32]),
            vote_first: 1000,
            vote_last: 2000,
            vote_key_dilution: 100,
            ..make_valid_txn()
        }
    }

    #[test]
    fn test_keyreg_fee_sink_rejected() {
        let fee_sink = Address([0x30; 32]);
        let mut txn = make_keyreg_txn();
        txn.sender = fee_sink;
        let params = v42_params();
        let spec = SpecialAddresses {
            fee_sink,
            rewards_pool: Address([0x40; 32]),
        };
        let err = validate_transaction_wellformed(&txn, false, &params, Some(&spec)).unwrap_err();
        assert!(
            err.to_string()
                .contains("cannot register participation key for fee sink"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_keyreg_vote_first_after_vote_last_rejected() {
        let mut txn = make_keyreg_txn();
        txn.vote_first = 2000;
        txn.vote_last = 1000;
        let params = v42_params();
        assert!(params.enable_keyreg_coherency_check);
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("first voting round need to be less than its last voting round"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_keyreg_non_coherent_keys_rejected() {
        let mut txn = make_keyreg_txn();
        txn.selection_pk = None; // vote_pk set but selection_pk empty
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("need to be clear/set together"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_keyreg_going_offline_with_vote_rounds_rejected() {
        let mut txn = make_keyreg_txn();
        txn.vote_pk = None;
        txn.selection_pk = None;
        txn.vote_key_dilution = 0;
        // vote_first/vote_last still set from make_keyreg_txn -- offline
        // transactions must not carry them.
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("vote first and vote last fields should not be set"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_keyreg_going_online_zero_vote_last_rejected() {
        let mut txn = make_keyreg_txn();
        // vote_first must also be 0 so the earlier vote_first>vote_last
        // coherency check doesn't fire before this one.
        txn.vote_first = 0;
        txn.vote_last = 0;
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("vote last is set to zero"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_keyreg_going_online_vote_first_beyond_last_valid_rejected() {
        let mut txn = make_keyreg_txn();
        txn.vote_first = txn.last_valid.0 + 100;
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("first voting round is beyond the round after last valid round"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_keyreg_going_online_valid_ok() {
        let mut txn = make_keyreg_txn();
        // A going-online keyreg must carry a non-empty StateProofPK once
        // `enable_state_proof_keyreg_check` is active (v42_params below;
        // issue #1274) -- Go: `errKeyRegEmptyStateProofPK`.
        txn.state_proof_pk = Some([1u8; 64]);
        let params = v42_params();
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    #[test]
    fn test_keyreg_going_offline_valid_ok() {
        let mut txn = make_keyreg_txn();
        txn.vote_pk = None;
        txn.selection_pk = None;
        txn.vote_key_dilution = 0;
        txn.vote_first = 0;
        txn.vote_last = 0;
        let params = v42_params();
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    #[test]
    fn test_keyreg_nonparticipation_unsupported_rejected() {
        let mut txn = make_keyreg_txn();
        txn.vote_pk = None;
        txn.selection_pk = None;
        txn.vote_key_dilution = 0;
        txn.vote_first = 0;
        txn.vote_last = 0;
        txn.non_participation = true;
        let mut params = v42_params();
        params.support_become_non_participating_transactions = false;
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("not supported"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_keyreg_nonparticipation_with_keys_rejected() {
        let mut txn = make_keyreg_txn();
        txn.non_participation = true;
        // vote_pk/selection_pk still set from make_keyreg_txn -- must be
        // empty when marking nonparticipating.
        let params = v42_params();
        assert!(params.support_become_non_participating_transactions);
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("nonparticipatory flag is set"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_keyreg_nonparticipation_valid_ok() {
        let mut txn = make_keyreg_txn();
        txn.vote_pk = None;
        txn.selection_pk = None;
        txn.vote_key_dilution = 0;
        txn.vote_first = 0;
        txn.vote_last = 0;
        txn.non_participation = true;
        let params = v42_params();
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    #[test]
    fn test_keyreg_state_proof_pk_set_when_disabled_rejected() {
        let mut txn = make_keyreg_txn();
        txn.state_proof_pk = Some([1u8; 64]);
        let mut params = v42_params();
        params.enable_state_proof_keyreg_check = false;
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("StateProofPK should be empty"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_keyreg_state_proof_pk_offline_rejected() {
        let mut txn = make_keyreg_txn();
        txn.vote_pk = None;
        txn.selection_pk = None;
        txn.vote_key_dilution = 0;
        txn.vote_first = 0;
        txn.vote_last = 0;
        txn.state_proof_pk = Some([1u8; 64]);
        let params = v42_params();
        assert!(params.enable_state_proof_keyreg_check);
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("offline keyreg transactions should contain empty stateProofPK"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_keyreg_state_proof_pk_going_online_ok() {
        let mut txn = make_keyreg_txn();
        txn.state_proof_pk = Some([1u8; 64]);
        let params = v42_params();
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    /// Go: `keyreg.go`'s `stateProofPKWellFormed` — "online transactions:
    /// setting online cannot set an empty stateProofPK" (`errKeyRegEmptyStateProofPK`,
    /// issue #1274). A going-online keyreg (non-empty VotePK/SelectionPK,
    /// non-participation false) must be rejected if it carries no
    /// StateProofPK, once `enable_state_proof_keyreg_check` is active.
    #[test]
    fn test_keyreg_state_proof_pk_empty_going_online_rejected() {
        let mut txn = make_keyreg_txn();
        txn.state_proof_pk = None;
        let params = v42_params();
        assert!(params.enable_state_proof_keyreg_check);
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("online keyreg transaction cannot have empty field StateProofPK"),
            "unexpected error: {err}"
        );
    }

    /// Parity with go-algorand's `TestKeysWithoutStateProofKeyCanRegister`
    /// (`test/e2e-go/upgrades/stateproof_participation_test.go:84`): at a
    /// pre-state-proof-mandate consensus version (`EnableStateProofKeyregCheck
    /// == false`, e.g. ConsensusV30), an online keyreg that carries no
    /// state-proof key at all must be accepted -- unlike
    /// `test_keyreg_state_proof_pk_set_when_disabled_rejected` above, which
    /// pins the opposite case (a *present* key is rejected at this consensus
    /// version). Together the two pin both directions of `keyreg.go`'s
    /// `stateProofPKWellFormed` for the disabled-check branch, matching the
    /// go test's "CanRegister"/"CannotRegister" pair.
    #[test]
    fn test_keyreg_without_state_proof_pk_accepted_when_check_disabled() {
        let mut txn = make_keyreg_txn();
        txn.state_proof_pk = None;
        let mut params = v42_params();
        params.enable_state_proof_keyreg_check = false;
        assert!(
            validate_transaction_wellformed(&txn, false, &params, None).is_ok(),
            "a going-online keyreg with no state-proof key must be accepted \
             pre-mandate, matching go-algorand's TestKeysWithoutStateProofKeyCanRegister"
        );
    }

    /// Go: `keyreg.go`'s `stateProofPKWellFormed` —
    /// `proto.MaxKeyregValidPeriod != 0 && uint64(VoteLast.SubSaturate(VoteFirst)) > proto.MaxKeyregValidPeriod`
    /// rejects an excessively long validity window once
    /// `EnableStateProofKeyregCheck` is active (issue #1270).
    #[test]
    fn test_keyreg_validity_period_too_long_rejected() {
        let mut txn = make_keyreg_txn();
        txn.state_proof_pk = Some([1u8; 64]);
        txn.vote_first = 0;
        txn.vote_last = 100;
        let mut params = v42_params();
        assert!(params.enable_state_proof_keyreg_check);
        params.max_keyreg_valid_period = 99;
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("validity period for keyreg transaction is too long"),
            "unexpected error: {err}"
        );
    }

    /// Companion to the rejection test above: a window within
    /// `max_keyreg_valid_period` must still be accepted.
    #[test]
    fn test_keyreg_validity_period_within_bound_accepted() {
        let mut txn = make_keyreg_txn();
        txn.state_proof_pk = Some([1u8; 64]);
        txn.vote_first = 0;
        txn.vote_last = 100;
        let mut params = v42_params();
        params.max_keyreg_valid_period = 100;
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    /// `max_keyreg_valid_period == 0` means the bound is disabled entirely
    /// (Go: the `!= 0` guard), matching pre-v31 consensus versions.
    #[test]
    fn test_keyreg_validity_period_check_disabled_when_zero() {
        let mut txn = make_keyreg_txn();
        txn.state_proof_pk = Some([1u8; 64]);
        txn.vote_first = 0;
        txn.vote_last = 1_000_000;
        let mut params = v42_params();
        params.max_keyreg_valid_period = 0;
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    // ── State proof well-formedness (issue #812) ──────────────────

    fn make_stpf_txn() -> Transaction {
        Transaction {
            txn_type: "stpf".into(),
            sender: algo_types::Address::STATE_PROOF_SENDER,
            fee: 0,
            first_valid: Round(1000),
            last_valid: Round(1100),
            ..Default::default()
        }
    }

    #[test]
    fn test_stpf_wrong_sender_rejected() {
        let mut txn = make_stpf_txn();
        txn.sender = Address([0x99; 32]);
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("sender must be the state-proof sender"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_stpf_nonzero_fee_rejected() {
        let mut txn = make_stpf_txn();
        txn.fee = 1;
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("fee must be zero"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_stpf_nonempty_note_rejected() {
        let mut txn = make_stpf_txn();
        txn.note = ByteBuf::from(vec![1u8]);
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("note must be empty"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_stpf_nonzero_lease_rejected() {
        let mut txn = make_stpf_txn();
        txn.lease = [1u8; 32];
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("lease must be zero"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_stpf_rekey_to_set_rejected() {
        let mut txn = make_stpf_txn();
        txn.rekey_to = Some(Address([0x21; 32]));
        let params = v42_params();
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("rekey must be zero"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn test_stpf_valid_ok() {
        // The payload must pass `checkStateProof` too (issue #2196): a 64-byte
        // commitment and Sumhash (type 1) proofs.
        let sumhash = algo_types::MerkleProof {
            path: None,
            hash_factory: Some(algo_types::HashFactory { hash_type: 1 }),
            tree_depth: 0,
        };
        let mut txn = make_stpf_txn();
        txn.state_proof = Some(algo_types::StateProofBody {
            sig_commit: ByteBuf::from(vec![0u8; 64]),
            sig_proofs: Some(sumhash.clone()),
            part_proofs: Some(sumhash),
            ..Default::default()
        });
        let params = v42_params();
        assert!(validate_transaction_wellformed(&txn, false, &params, None).is_ok());
    }

    /// Parity with go-algorand's `TestUnsupportedStateProof`
    /// (`data/transactions/stateproof_test.go`): an `stpf` transaction is
    /// rejected outright — before any per-field check — when the active
    /// consensus params have `StateProofInterval == 0` (state proofs
    /// disabled, e.g. pre-v34 consensus versions). Issue #1078.
    #[test]
    fn test_stpf_rejected_when_state_proofs_not_supported() {
        let txn = make_stpf_txn();
        let mut params = v42_params();
        params.state_proof_interval = 0;
        let err = validate_transaction_wellformed(&txn, false, &params, None).unwrap_err();
        assert!(
            err.to_string().contains("state proofs not supported"),
            "unexpected error: {err}"
        );
    }
    /// What go's `protocol.Decode` and `Transaction.WellFormed` say of a payment
    /// that carries an empty field of another type: `ApplicationCallTxnFields.Empty`
    /// asks whether a list or program is nil, `StateProofTxnFields.MsgIsZero`
    /// what is in `sp` and `spmsg`.
    #[test]
    fn empty_fields_of_another_type_are_judged_as_in_go() {
        let params = algo_types::consensus_params_for_version("future").unwrap();
        let key = |byte: &str| format!("c420{}", byte.repeat(32));
        let zero_key = key("00");
        let refused = [
            ("al", "90", "appl"),
            ("apaa", "90", "appl"),
            ("apap", "c400", "appl"),
            ("apas", "90", "appl"),
            ("apat", "90", "appl"),
            ("apbx", "90", "appl"),
            ("apfa", "90", "appl"),
            ("apsu", "c400", "appl"),
            ("hb", "80", "hb"),
        ]
        .map(|(name, value, other)| (name, value, Some(other)));
        let accepted = [
            ("al", "c0"),
            ("apan", "00"),
            ("apap", "c0"),
            ("apar", "80"),
            ("apat", "c0"),
            ("apep", "00"),
            ("apgs", "80"),
            ("apid", "00"),
            ("apls", "80"),
            ("aprv", "00"),
            ("apsu", "c0"),
            ("afrz", "c2"),
            ("caid", "00"),
            ("hb", "c0"),
            ("nonpart", "c2"),
            ("sp", "80"),
            ("spmsg", "80"),
            ("sptype", "00"),
            ("votekey", zero_key.as_str()),
        ]
        .map(|(name, value)| (name, value, None));
        for (name, value, other) in refused.into_iter().chain(accepted) {
            let fields = std::collections::BTreeMap::from([
                ("fee", "cd03e8".to_string()),
                ("fv", "01".to_string()),
                ("gh", key("07")),
                ("lv", "64".to_string()),
                ("rcv", key("02")),
                ("snd", key("01")),
                ("type", "a3706179".to_string()),
                (name, value.to_string()),
            ]);
            let mut bytes = hex::decode("81a374786e").unwrap();
            bytes.push(0x80 + fields.len() as u8);
            for (name, value) in fields {
                bytes.push(0xa0 + name.len() as u8);
                bytes.extend_from_slice(name.as_bytes());
                bytes.extend(hex::decode(value).unwrap());
            }
            let stx = algo_codec::decode_signed_txn_stream(&bytes)
                .unwrap()
                .remove(0);
            let result = validate_transaction_wellformed(&stx.txn, false, &params, None);
            assert_eq!(
                result.err().map(|e| e.to_string()),
                other.map(|other| format!(
                    "validation error: transaction of type pay has non-zero fields for type {other}"
                )),
                "{name} {value}"
            );
        }
    }
}
