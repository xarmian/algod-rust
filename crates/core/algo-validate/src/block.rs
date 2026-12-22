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

// Epic 11: Block-level validation orchestrator.
//
// Validates a complete block by checking:
//   1. Protocol version (known version list)
//   2. Timestamp bounds (monotonic, max increment)
//   3. Per-transaction rules (fees, rounds, note size, etc.)
//   4. Signature verification (ed25519, multisig, logicsig)
//   5. Transaction group validity
//   6. Genesis field consistency
//   7. Payset Merkle commitment (txn field in block header)
//   8. Aggregate block size (total encoded txn bytes)
//
// Collects ALL errors rather than failing fast, returning a complete
// validation report.

use std::fmt;
use std::sync::Arc;

use algo_avm::group::GroupBudget;
use algo_codec::canonical_encode_signed_txn_in_block;
use algo_types::{Block, SignedTransaction};

#[cfg(test)]
use crate::merkle::compute_payset_merkle_root;
use crate::merkle::{
    compute_payset_commitments, compute_payset_flat_commitment, compute_payset_flat_commitment_raw,
};
use crate::rules::{
    consensus_params_for_version, has_payset_commit_merkle, has_txn256, has_txn512,
    max_txn_bytes_per_block, validate_genesis_consistency, validate_group_fees_with_params,
    validate_transaction_group, validate_transaction_wellformed, SpecialAddresses,
    MAX_TIMESTAMP_INCREMENT,
};
use crate::signature::{
    logic_sig_group_size_check, verify_auth_addr_sender_diff, verify_member_heartbeat_proof,
    verify_rekeying_supported, verify_transaction_signature,
};
use crate::verified_txn_cache::{GroupContext, VerificationContext, VerifiedTransactionCache};

/// Result of validating a complete block.
#[derive(Debug, Clone)]
pub struct BlockValidationResult {
    /// The round number of the validated block.
    pub round: u64,
    /// Whether the block passed all validation checks.
    pub is_valid: bool,
    /// All validation errors found (empty if is_valid is true).
    pub errors: Vec<BlockValidationError>,
    /// Number of transactions in the block's payset.
    pub txn_count: usize,
    /// Total encoded size of all transactions (canonical SignedTxnInBlock bytes).
    ///
    /// `0` when validation returned before accounting any payset bytes: a
    /// payset whose entries violate go's `DecodeSignedTxn` genesis-field
    /// rules fails at decode (`PaysetGenesisFields`), so there is no decoded
    /// payset to size. `round` and `txn_count` are always filled and errors
    /// collected before the early return (protocol, timestamp) are kept.
    pub total_txn_bytes: usize,
}

/// An error found during block validation.
#[derive(Debug, Clone)]
pub enum BlockValidationError {
    /// The block's protocol version is not in the known version list.
    UnknownProtocolVersion { version: String },
    /// The block's protocol version is empty.
    EmptyProtocolVersion,
    /// Block timestamp is earlier than the previous block's timestamp.
    TimestampTooOld { current: i64, previous: i64 },
    /// Block timestamp exceeds the previous block's timestamp by more than the
    /// maximum allowed increment.
    TimestampTooNew {
        current: i64,
        previous: i64,
        max_increment: i64,
    },
    /// The block header's `txn` commitment does not match the computed Merkle root.
    PaysetCommitmentMismatch { expected: String, computed: String },
    /// A transaction failed per-txn rules validation.
    TransactionValidationFailed { txn_index: usize, error: String },
    /// A transaction's signature verification failed.
    SignatureVerificationFailed { txn_index: usize, error: String },
    /// Transaction group validation failed.
    GroupValidationFailed { error: String },
    /// Genesis ID/hash consistency check failed.
    GenesisConsistencyFailed { error: String },
    /// A transaction group's pooled fees are insufficient.
    GroupFeePoolingFailed {
        group_id: String,
        total_fee: u64,
        required_fee: u64,
    },
    /// A vector commitment field (txn256 or txn512) does not match the computed value.
    VectorCommitmentMismatch {
        field: String,
        expected: String,
        computed: String,
    },
    /// Total encoded transaction bytes exceed the per-block limit.
    AggregateBlockSizeExceeded {
        total_bytes: usize,
        max_bytes: usize,
    },
    /// The block header's `Load` congestion-measurement field does not match
    /// the value recomputed from the block's actual payset size (go: "bad
    /// load", `ledger/eval/eval.go`). Only checked when the block's protocol
    /// has `LoadTracking` enabled (v42+).
    BadLoad { expected: u64, actual: u64 },
    /// A payset entry violates go's `BlockHeader.DecodeSignedTxn` rules for
    /// stripped genesis fields (non-empty `gen`/`gh`, or `hgh` on a
    /// `RequireGenesisHash` protocol).
    PaysetGenesisFields {
        index: usize,
        error: algo_types::genesis_restore::GenesisFieldError,
    },
}

impl fmt::Display for BlockValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownProtocolVersion { version } => {
                write!(f, "unknown protocol version: {version}")
            }
            Self::EmptyProtocolVersion => write!(f, "block protocol version is empty"),
            Self::TimestampTooOld { current, previous } => {
                write!(
                    f,
                    "block timestamp {current} is before previous block timestamp {previous}"
                )
            }
            Self::TimestampTooNew {
                current,
                previous,
                max_increment,
            } => {
                write!(
                    f,
                    "block timestamp {current} exceeds previous {previous} by more than {max_increment}s"
                )
            }
            Self::PaysetCommitmentMismatch { expected, computed } => {
                write!(
                    f,
                    "payset commitment mismatch: header={expected}, computed={computed}"
                )
            }
            Self::TransactionValidationFailed { txn_index, error } => {
                write!(f, "txn {txn_index} rules failed: {error}")
            }
            Self::SignatureVerificationFailed { txn_index, error } => {
                write!(f, "txn {txn_index} signature failed: {error}")
            }
            Self::GroupValidationFailed { error } => {
                write!(f, "group validation failed: {error}")
            }
            Self::GenesisConsistencyFailed { error } => {
                write!(f, "genesis consistency failed: {error}")
            }
            Self::GroupFeePoolingFailed {
                group_id,
                total_fee,
                required_fee,
            } => {
                write!(
                    f,
                    "group {group_id} pooled fee {total_fee} is below required {required_fee}"
                )
            }
            Self::VectorCommitmentMismatch {
                field,
                expected,
                computed,
            } => {
                write!(
                    f,
                    "vector commitment mismatch for {field}: header={expected}, computed={computed}"
                )
            }
            Self::AggregateBlockSizeExceeded {
                total_bytes,
                max_bytes,
            } => {
                write!(
                    f,
                    "aggregate block size {total_bytes} exceeds limit {max_bytes}"
                )
            }
            Self::BadLoad { expected, actual } => {
                write!(f, "bad load: {actual} != {expected}")
            }
            Self::PaysetGenesisFields { index, error } => {
                write!(f, "payset txn {index}: {error}")
            }
        }
    }
}

/// Return a copy of `block.payset` with each transaction's genesis ID and
/// genesis hash restored from the block header (go: `BlockHeader.DecodeSignedTxn`).
///
/// A block's payset strips these fields for space, but signatures and group
/// IDs commit to the full transaction, so any hash recomputation over a
/// payset (including the early proposal group-ID screen) must restore them
/// first (issue #1686).
///
/// An unknown `current_protocol` is go's `consensus protocol %s not found`.
pub fn restore_payset_genesis_fields(
    block: &Block,
) -> Result<Vec<SignedTransaction>, algo_types::genesis_restore::UnknownProtocolError> {
    algo_types::genesis_restore::restore_payset_genesis_fields(block)
}

/// Validate a complete block.
///
/// # Arguments
///
/// * `block` - The block to validate.
/// * `prev_timestamp` - The previous block's timestamp, or `None` for genesis /
///   round-0 (skips timestamp validation). When `Some(t)` where `t <= 0`,
///   timestamp bounds are also skipped, matching Go's `prev.TimeStamp > 0` guard.
/// * `genesis_id` - The expected genesis ID string (from the block header or network config).
/// * `genesis_hash` - The expected 32-byte genesis hash.
///
/// # Validation steps
///
/// 1. Protocol version check
/// 2. Timestamp bounds (skipped when prev_timestamp is None)
/// 3. Per-transaction: restore genesis fields, then validate rules + signatures
/// 4. Transaction group validation
/// 5. Genesis consistency
/// 6. Payset Merkle commitment
/// 7. Aggregate block size
///
/// There is deliberately NO stateless lease or duplicate-transaction check,
/// not even for two members of one group: go-algorand detects a repeated
/// (sender, lease) or txid only in `checkDup` (`ledger/eval/cow.go`), run by
/// the validating evaluator (`Ledger.Validate`, `BlockEvaluator.transaction`
/// with `Validate: true`), never by `AddBlock` (catchup/replay). Rejecting it
/// here would refuse blocks go accepts (the offline `replay`/`bench`
/// commands). `algo_ledger::check_dup` ports it; the node's agreement wiring
/// (`algo_ledger::agreement_block_validator_with_cache`, `PayoutCheckingValidator`
/// around `BlockValidatorBridge`; issues #2127/#2129, PR #2128) runs it before
/// a vote. Calling this function alone does not judge lease or txid conflicts.
///
/// All errors are collected (no fail-fast) and returned in the result.
pub fn validate_block(
    block: &Block,
    prev_timestamp: Option<i64>,
    genesis_id: &str,
    genesis_hash: &[u8; 32],
    raw_payset_blobs: Option<&[Vec<u8>]>,
) -> BlockValidationResult {
    validate_block_with_cache(
        block,
        prev_timestamp,
        genesis_id,
        genesis_hash,
        raw_payset_blobs,
        None,
    )
}

/// Like [`validate_block`], but consults and updates `cache` (issue #1017)
/// so a transaction group already verified once (e.g. seen over gossip, or
/// in an earlier block that included the same group) is not re-verified
/// here. Mirrors go's real usage: `ledger/eval/eval.go`'s block evaluator
/// calls `verify.TxnGroup` per group with the node's shared
/// `VerifiedTransactionCache`, not a bare signature check.
///
/// A cache hit skips real signature verification for every member of the
/// covered group; a cache miss verifies for real and, only on success,
/// records the group so a later sighting (e.g. this same block re-validated,
/// or the group appearing again in a future block before eviction) can skip
/// it too. A group with ANY per-member signature failure is never cached,
/// so resubmission with a corrected signature is still verified for real.
pub fn validate_block_with_cache(
    block: &Block,
    prev_timestamp: Option<i64>,
    genesis_id: &str,
    genesis_hash: &[u8; 32],
    raw_payset_blobs: Option<&[Vec<u8>]>,
    cache: Option<&VerifiedTransactionCache>,
) -> BlockValidationResult {
    let mut errors = Vec::new();
    let round = block.round.0;
    let txn_count = block.payset.len();

    // 1. Protocol version.
    if block.current_protocol.is_empty() {
        errors.push(BlockValidationError::EmptyProtocolVersion);
    } else if crate::rules::validate_protocol_version(&block.current_protocol).is_err() {
        errors.push(BlockValidationError::UnknownProtocolVersion {
            version: block.current_protocol.clone(),
        });
    }

    // 2. Timestamp bounds.
    // Go (block.go PreCheck): only checks timestamp when prev.TimeStamp > 0.
    // A zero or negative previous timestamp means we're in the prefix of the
    // chain where timestamps haven't been established yet — skip the check.
    // We also skip when prev_timestamp is None (genesis / round-0).
    if let Some(prev_ts) = prev_timestamp {
        if prev_ts > 0 {
            if block.timestamp < prev_ts {
                errors.push(BlockValidationError::TimestampTooOld {
                    current: block.timestamp,
                    previous: prev_ts,
                });
            }
            if block.timestamp > prev_ts + MAX_TIMESTAMP_INCREMENT {
                errors.push(BlockValidationError::TimestampTooNew {
                    current: block.timestamp,
                    previous: prev_ts,
                    max_increment: MAX_TIMESTAMP_INCREMENT,
                });
            }
        }
    }

    // 3. Per-transaction validation.
    // Clone the payset so we can restore genesis fields for signature verification.
    // The block strips genesis_id (when hgi=true) and genesis_hash (always) from
    // transactions for space efficiency. We must restore them before verifying
    // signatures since the signed message includes these fields.
    //
    // IMPORTANT: Restore from the block header's own genesis fields, NOT from the
    // caller-supplied expected values. This ensures signatures are verified against
    // what the block actually claims, and the separate genesis consistency check
    // (step 5) can detect if the block's genesis fields differ from expected.
    // Resolve version-aware consensus params for this block's protocol.
    // An unknown protocol was already reported as `UnknownProtocolVersion` in
    // step 1 (go: "consensus protocol not found"), so the block is rejected
    // regardless; the default params only keep the remaining checks running.
    // ONE protocol lookup per block: the same resolved params feed the
    // genesis-field rule, the restore pass and the per-txn rules below.
    let params = consensus_params_for_version(&block.current_protocol).unwrap_or_default();
    let genesis_rule = algo_types::genesis_restore::GenesisRestoreRule::for_params(&params, block);
    let spec = SpecialAddresses {
        fee_sink: block.fee_sink,
        rewards_pool: block.rewards_pool,
    };

    // go `DecodeSignedTxn` rejects a stripped txn carrying gen/gh, or hgh on
    // a RequireGenesisHash protocol (issue #1727). Checked on the raw payset,
    // before restoration masks the fields. go fails the block at decode, so
    // return at once: no signature/logic work on a block that cannot decode.
    if let Err((index, error)) = genesis_rule.check_payset(&block.payset) {
        errors.push(BlockValidationError::PaysetGenesisFields { index, error });
        return BlockValidationResult {
            round,
            is_valid: false,
            errors,
            txn_count,
            total_txn_bytes: 0,
        };
    }

    let restored_payset = genesis_rule.restore_payset(&block.payset);

    let mut total_txn_bytes: usize = 0;

    // Detect transaction groups for per-group LogicSig budget pooling.
    // go-algorand isolates LogicSig budget per transaction group — each group
    // gets its own pool of `group_size * LOGICSIG_BUDGET` opcodes.
    //
    // An oversized group (go: `Block.PaysetGroups`) fails the whole payset
    // the way go drops the entire proposal on this screen — record it and
    // skip further per-group/per-txn validation rather than processing a
    // payset whose group structure is already known to be malformed.
    let groups = match detect_validation_groups(&restored_payset) {
        Ok(groups) => groups,
        Err(e) => {
            errors.push(BlockValidationError::GroupValidationFailed { error: e });
            Vec::new()
        }
    };

    // Verification context a cache hit must match exactly (Go:
    // `GroupContext.Equal`) — the fee sink/rewards pool and the protocol
    // version this block claims.
    let verification_context = VerificationContext {
        spec_addrs: spec,
        consensus_version: block.current_protocol.clone(),
    };

    // Build the group slice of SignedTransactions for LogicSig context.
    // LogicSig programs use `gtxn`, `global GroupSize`, and `txn GroupIndex`
    // which must see only the atomic group, not the entire block payset.
    let all_group_txns: Vec<Vec<SignedTransaction>> = groups
        .iter()
        .map(|group| group.iter().map(|&(_, stx)| stx.clone()).collect())
        .collect();

    // Issue #1017: skip real signature verification when this exact group
    // is already fully covered by `cache` under the identical context.
    let all_already_verified: Vec<bool> = all_group_txns
        .iter()
        .map(|group_txns| {
            cache.is_some_and(|c| {
                c.get_unverified_transaction_groups(
                    std::slice::from_ref(group_txns),
                    &verification_context,
                )
                .is_empty()
            })
        })
        .collect();

    // Issue #2344: verify the signatures of every group the cache does not
    // cover in parallel (go: `verify.PaysetGroups`, worksets over the whole
    // payset), then let the sequential per-group loop below read the
    // verdicts, so the error list and its order are exactly what one-by-one
    // verification produced.
    let all_verdicts =
        verify_group_signatures(&groups, &all_group_txns, &all_already_verified, &params);

    for (gi, group) in groups.iter().enumerate() {
        let group_txns = &all_group_txns[gi];
        let already_verified = all_already_verified[gi];
        let verdicts = &all_verdicts[gi];

        // Group-level structural screen (Go: `verify/txn.go`'s
        // `txnGroupBatchPrep` calling `CheckTxnGroup` before any per-txn
        // signature prep). Runs ahead of the per-member loop below, exactly
        // like Go's real ordering.
        if let Err(e) = crate::checks::check_txn_group(group_txns, params.allow_grouped_heartbeats)
        {
            errors.push(BlockValidationError::GroupValidationFailed {
                error: e.to_string(),
            });
        }

        // `group_sig_ok` tracks whether every member's signature check has
        // succeeded so far, so the group is only added to the cache (below)
        // when nothing failed.
        let mut group_sig_ok = true;

        for (intra_group_idx, &(idx, stx)) in group.iter().enumerate() {
            // State proof transactions (`stpf`) are special protocol-level
            // transactions injected by consensus. They legitimately have fee=0
            // and carry no standard ed25519/multisig/logicsig signature. Skip
            // per-txn rules and signature verification for these; their validity
            // is ensured by the state proof verification layer (out of scope for
            // stateless validation).
            if stx.txn.txn_type == "stpf" && stx.txn.state_proof.is_some() {
                // Still accumulate encoded size for aggregate block size check.
                let encoded = canonical_encode_signed_txn_in_block(&block.payset[idx]);
                total_txn_bytes += encoded.len();
                continue;
            }

            // Per-txn rules (fees, rounds, note size, etc.)
            // If the transaction is part of a group, allow fee pooling so the
            // per-txn minimum fee check is skipped. Group-level fee validation
            // happens after the group ID check (step 4b).
            // Free heartbeats (ungrouped, fee < min, v40+) are also fee-exempt.
            let allow_fee_pooling = stx.txn.group != [0u8; 32];
            if let Err(e) =
                validate_transaction_wellformed(&stx.txn, allow_fee_pooling, &params, Some(&spec))
            {
                errors.push(BlockValidationError::TransactionValidationFailed {
                    txn_index: idx,
                    error: e.to_string(),
                });
            }

            // Round liveness (Go: `BlockHeader.Alive`, `data/bookkeeping/block.go`,
            // called from the standalone group-validator path at
            // `ledger/eval/eval.go:2141`). `validate_transaction_wellformed`
            // above only checks the txn's own [FirstValid, LastValid] window
            // is internally consistent -- it has no `round` parameter and
            // can't tell whether *this* block's round actually falls inside
            // that window.
            if round < stx.txn.first_valid.0 || round > stx.txn.last_valid.0 {
                errors.push(BlockValidationError::TransactionValidationFailed {
                    txn_index: idx,
                    error: format!(
                        "txn {} dead: round {} outside [{}, {}]",
                        idx, round, stx.txn.first_valid.0, stx.txn.last_valid.0
                    ),
                });
            }

            // Signature verification (includes LogicSig TEAL evaluation).
            // Pass the atomic group slice and intra-group index so that
            // LogicSig programs see correct `gtxn`, `global GroupSize`,
            // and `txn GroupIndex` values.
            //
            // Skipped entirely when `already_verified` — this exact group
            // was already checked (and cached) under this exact
            // `VerificationContext` (issue #1017).
            //
            // No `SigBlockSource` is threaded through here (issue #1116):
            // `validate_block`/`validate_block_with_cache` are deliberately
            // stateless -- no `LedgerStore` reference reaches this function
            // at all, all the way up through `BlockValidatorBridge`
            // (`algo-agreement::block_validator_bridge`), which itself holds
            // no ledger. Giving real block validation a ledger reference
            // would mean restructuring that bridge (and everything that
            // constructs it) to carry one, which is a larger architectural
            // change than this issue's minimal-surface fix scope. A
            // LogicSig using `txn FirstValidTime`/`block BlkTimestamp`
            // therefore still errors with "no block header access" during
            // real block validation, matching pool admission's disposition
            // above (`verified_txn_cache.rs`) -- both are documented gaps,
            // not silent ones.
            if let Some(Some(Err(error))) = verdicts.get(intra_group_idx) {
                group_sig_ok = false;
                errors.push(BlockValidationError::SignatureVerificationFailed {
                    txn_index: idx,
                    error: error.clone(),
                });
            }

            // Heartbeat proof verification (Go: `txnBatchPrep` ->
            // `HeartbeatProof.BatchPrep`, verify/txn.go): the shared member rule,
            // which selects heartbeats by type and counts a missing payload or
            // proof as a failed proof. A bad proof keeps the group out of the
            // verified-group cache, like a bad signature.
            if let Err(e) = verify_member_heartbeat_proof(stx) {
                group_sig_ok = false;
                errors.push(BlockValidationError::SignatureVerificationFailed {
                    txn_index: idx,
                    error: format!("heartbeat proof verification failed: {e}"),
                });
            }

            // AuthAddr != Sender check (Go: EnforceAuthAddrSenderDiff, future only).
            if let Err(e) = verify_auth_addr_sender_diff(stx, params.enforce_auth_addr_sender_diff)
            {
                errors.push(BlockValidationError::TransactionValidationFailed {
                    txn_index: idx,
                    error: e.to_string(),
                });
            }

            // Nonempty AuthAddr rejected when rekeying is not supported
            // (Go: verify.txnBatchPrep, `errRekeyingNotSupported`).
            if let Err(e) = verify_rekeying_supported(stx, params.support_rekeying) {
                errors.push(BlockValidationError::TransactionValidationFailed {
                    txn_index: idx,
                    error: e.to_string(),
                });
            }

            // Accumulate encoded size for aggregate check.
            // Use the original (stripped) encoding for size, matching go-algorand
            // which counts the in-block encoded size.
            let encoded = canonical_encode_signed_txn_in_block(&block.payset[idx]);
            total_txn_bytes += encoded.len();
        }

        // Group-level LogicSig size check (Go: `verify.logicSigGroupSizeCheck`,
        // `data/transactions/verify/txn.go`, v5.0.0-stable). Called
        // unconditionally, matching upstream: pre-v18 (LogicSigMaxSize == 0)
        // and pre-v40 (no pooling) protocols simply have an available pool of
        // `0` or `len(group) * LogicSigMaxSize` respectively, which the
        // function's own arithmetic already accounts for.
        if let Err(e) = logic_sig_group_size_check(group_txns, &params) {
            errors.push(BlockValidationError::GroupValidationFailed {
                error: e.to_string(),
            });
        }

        // Issue #1017: remember this group as verified only when it wasn't
        // already a cache hit and every member's signature checked out —
        // mirrors go's `TxnGroup`, which calls `cache.Add` only on the
        // success path so a group with any failed signature is never
        // trusted on a later sighting.
        if let Some(c) = cache {
            if !already_verified && group_sig_ok {
                c.add(Arc::new(GroupContext::new(
                    verification_context.clone(),
                    group_txns.clone(),
                )));
            }
        }
    }

    // 4a. Transaction group validation (uses restored payset for group ID computation).
    if let Err(e) = validate_transaction_group(&restored_payset) {
        errors.push(BlockValidationError::GroupValidationFailed {
            error: e.to_string(),
        });
    }

    // 4b. Group fee pooling — verify each group's total fees meet the minimum.
    // Uses version-aware params for heartbeat exemption and min fee.
    {
        let txn_refs: Vec<&SignedTransaction> = restored_payset.iter().collect();
        if let Err(e) = validate_group_fees_with_params(&txn_refs, &params) {
            errors.push(e);
        }
    }

    // 5. Genesis consistency — two levels:
    // 5a. Block header's genesis fields must match the expected (caller-supplied) values.
    //     This detects cross-network blocks or header corruption.
    if !block.genesis_id.is_empty() && block.genesis_id != genesis_id {
        errors.push(BlockValidationError::GenesisConsistencyFailed {
            error: format!(
                "block header genesis ID '{}' does not match expected '{}'",
                block.genesis_id, genesis_id
            ),
        });
    }
    if block.genesis_hash != [0u8; 32] && block.genesis_hash.as_ref() != genesis_hash {
        errors.push(BlockValidationError::GenesisConsistencyFailed {
            error: format!(
                "block header genesis hash {} does not match expected {}",
                hex::encode(block.genesis_hash),
                hex::encode(genesis_hash)
            ),
        });
    }
    // 5b. Per-txn genesis fields (restored from block header) must be self-consistent.
    if let Err(e) = validate_genesis_consistency(
        &restored_payset,
        &block.genesis_id,
        block.genesis_hash.as_ref(),
    ) {
        errors.push(BlockValidationError::GenesisConsistencyFailed {
            error: e.to_string(),
        });
    }

    // 6. Payset commitment (6, 6b, 6c).
    // Delegate to the shared helper that checks txn_commitment, txn256, txn512.
    let raw_payset_blobs = raw_payset_blobs.filter(|blobs| blobs.len() == block.payset.len());
    let has_raw = raw_payset_blobs.is_some();
    let commitment_errors = verify_payset_commitments(block, raw_payset_blobs);
    for ce in commitment_errors {
        if has_raw {
            errors.push(ce);
        } else {
            // Warn-only when no raw blobs (unit tests, backward compat).
            eprintln!("WARNING: round {}: {}", round, ce);
        }
    }

    // 7. Aggregate block size.
    if !block.current_protocol.is_empty() {
        if let Ok(max_bytes) = max_txn_bytes_per_block(&block.current_protocol) {
            if total_txn_bytes > max_bytes {
                errors.push(BlockValidationError::AggregateBlockSizeExceeded {
                    total_bytes: total_txn_bytes,
                    max_bytes,
                });
            }

            // 7b. Load field for on-chain congestion measurement (go: "bad
            // load", `ledger/eval/eval.go`, v4.7.0-beta+). Only checked when
            // the block's protocol has `LoadTracking` enabled (v42+) —
            // pre-v42, go never validates the field either.
            if crate::rules::load_tracking(&block.current_protocol) {
                let expected_load = crate::rules::compute_expected_load(total_txn_bytes, max_bytes);
                if block.load != expected_load {
                    errors.push(BlockValidationError::BadLoad {
                        expected: expected_load,
                        actual: block.load,
                    });
                }
            }
        }
    }

    let is_valid = errors.is_empty();
    BlockValidationResult {
        round,
        is_valid,
        errors,
        txn_count,
        total_txn_bytes,
    }
}

/// Shared helper: verify all payset commitment fields (txn_commitment, txn256, txn512).
///
/// Returns a list of `BlockValidationError`s for any mismatches. An empty vec means
/// all commitments match. When `raw_payset_blobs` is `Some`, raw bytes are used for
/// STIB hashing; otherwise typed re-encoding is used.
///
/// This is the core logic behind both `validate_block` (step 6) and
/// `contents_match_header`.
fn verify_payset_commitments(
    block: &Block,
    raw_payset_blobs: Option<&[Vec<u8>]>,
) -> Vec<BlockValidationError> {
    let mut errors = Vec::new();
    let version = &block.current_protocol;

    // Issue #2327: the Merkle `txn` root and the two vector commitments come
    // from ONE pass over the payset (each transaction encoded once), computed
    // up front for exactly the commitments this protocol version checks.
    let check_txn = (block.txn_commitment != [0u8; 32] || !block.payset.is_empty())
        && has_payset_commit_merkle(version);
    let check_256 = has_txn256(version);
    let check_512 = has_txn512(version);
    let combined =
        compute_payset_commitments(block, check_txn, check_256, check_512, raw_payset_blobs);

    // 6. Primary payset commitment (txn field).
    if block.txn_commitment != [0u8; 32] || !block.payset.is_empty() {
        if has_payset_commit_merkle(version) {
            let computed_root = combined.txn.expect("requested above");
            if block.txn_commitment.as_ref() != computed_root.as_slice() {
                errors.push(BlockValidationError::PaysetCommitmentMismatch {
                    expected: hex::encode(block.txn_commitment),
                    computed: hex::encode(computed_root),
                });
            }
        } else {
            let computed_flat = if let Some(raw_blobs) = raw_payset_blobs {
                compute_payset_flat_commitment_raw(raw_blobs)
            } else {
                compute_payset_flat_commitment(&block.payset)
            };
            if block.txn_commitment.as_ref() != computed_flat.as_slice() {
                errors.push(BlockValidationError::PaysetCommitmentMismatch {
                    expected: hex::encode(block.txn_commitment),
                    computed: hex::encode(computed_flat),
                });
            }
        }
    }

    // 6b. Vector commitment: txn256 (SHA-256, v34+).
    if check_256 {
        let computed = combined.txn256.expect("requested above");
        if block.txn256.as_ref() != computed.as_slice() {
            errors.push(BlockValidationError::VectorCommitmentMismatch {
                field: "txn256".into(),
                expected: hex::encode(block.txn256),
                computed: hex::encode(&computed),
            });
        }
    }

    // 6c. Vector commitment: txn512 (SHA-512, v41+).
    if check_512 {
        let computed = combined.txn512.expect("requested above");
        if block.txn512.as_ref() != computed.as_slice() {
            errors.push(BlockValidationError::VectorCommitmentMismatch {
                field: "txn512".into(),
                expected: hex::encode(block.txn512),
                computed: hex::encode(&computed),
            });
        }
    }

    // 7d. Disabled commitment fields must be zero.
    // Go's ContentsMatchHeader does full struct equality on TxnCommitments,
    // so if a field is not enabled for this protocol version but is non-zero,
    // it's a mismatch.
    if !has_txn256(version) && block.txn256.iter().any(|&b| b != 0) {
        errors.push(BlockValidationError::VectorCommitmentMismatch {
            field: "txn256".into(),
            expected: hex::encode(block.txn256),
            computed: hex::encode([0u8; 32]),
        });
    }
    if !has_txn512(version) && block.txn512.iter().any(|&b| b != 0) {
        errors.push(BlockValidationError::VectorCommitmentMismatch {
            field: "txn512".into(),
            expected: hex::encode(block.txn512),
            computed: hex::encode([0u8; 64]),
        });
    }

    errors
}

/// Check that a block's body (payset) matches its header commitments.
///
/// Mirrors Go's `block.ContentsMatchHeader()` from `data/bookkeeping/block.go`.
/// This is used by the catchup service to validate that an untrusted block's
/// transactions are consistent with the block header (which is what the block
/// hash authenticates).
///
/// Returns:
/// - `Err(reason)` if the protocol version is empty or unknown (cannot compute commitments).
/// - `Ok(false)` if any commitment field mismatches.
/// - `Ok(true)` if all commitment fields match.
pub fn contents_match_header(
    block: &Block,
    raw_payset_blobs: Option<&[Vec<u8>]>,
) -> Result<bool, String> {
    // Validate protocol version — we need it to determine which commitments apply.
    if block.current_protocol.is_empty() {
        return Err("block protocol version is empty".to_string());
    }
    if crate::rules::validate_protocol_version(&block.current_protocol).is_err() {
        return Err(format!(
            "unsupported protocol version: {}",
            block.current_protocol
        ));
    }

    // Guard: if the number of raw blobs doesn't match the decoded payset
    // length, fall back to typed re-encoding (same check as validate_block).
    let raw_payset_blobs = raw_payset_blobs.filter(|blobs| blobs.len() == block.payset.len());

    let errors = verify_payset_commitments(block, raw_payset_blobs);
    Ok(errors.is_empty())
}

/// The signature verdict of one group member: `None` when this pass does not
/// verify it (a state proof transaction, or a group the cache already covers),
/// otherwise the verification result as the error text
/// `SignatureVerificationFailed` reports.
type SignatureVerdict = Option<Result<(), String>>;

/// Below this many groups to verify, the fork/join cost of a parallel pass
/// outweighs the ~30 us a signature costs, so they are verified in place.
const PARALLEL_SIGNATURE_MIN_GROUPS: usize = 8;

/// Verify the member signatures of every group in `groups` that is not
/// `already_verified`, in parallel over the groups (go:
/// `verify.PaysetGroups` fans the payset's groups out over the backlog
/// execution pool, issue #2344). Returns one verdict vector per group, in
/// group order and member order, so the caller can report errors in exactly
/// the order one-by-one verification did; a verdict only depends on its own
/// group, never on another one's result or on scheduling.
fn verify_group_signatures(
    groups: &[Vec<(usize, &SignedTransaction)>],
    all_group_txns: &[Vec<SignedTransaction>],
    already_verified: &[bool],
    params: &algo_types::ConsensusParams,
) -> Vec<Vec<SignatureVerdict>> {
    use rayon::prelude::*;

    let one = |gi: usize| -> Vec<SignatureVerdict> {
        let group = &groups[gi];
        if already_verified[gi] {
            return vec![None; group.len()];
        }
        let group_txns = &all_group_txns[gi];
        // LogicSig opcode budget is pooled across the whole atomic group
        // only when `EnableLogicSigCostPooling` is set for this block's
        // protocol version (go: v39+, `config/consensus.go`). Before that,
        // go-algorand gives each LogicSig its own independent
        // `LogicSigMaxCost` budget (`data/transactions/logic/eval.go`'s
        // `remainingBudget()`, taken when `PooledLogicSigBudget == nil`) --
        // see issue #1253. The budget is reset per transaction below when
        // pooling is disabled so no cost carries over between members.
        let mut lsig_budget = GroupBudget::for_logicsig(if params.enable_logicsig_cost_pooling {
            group.len()
        } else {
            1
        });
        group
            .iter()
            .enumerate()
            .map(|(intra_group_idx, &(_, stx))| {
                // State proof transactions (`stpf`) are protocol-injected
                // and carry no signature (see the per-member loop).
                if stx.txn.txn_type == "stpf" && stx.txn.state_proof.is_some() {
                    return None;
                }
                if !params.enable_logicsig_cost_pooling {
                    lsig_budget = GroupBudget::for_logicsig(1);
                }
                Some(
                    verify_transaction_signature(
                        stx,
                        group_txns,
                        intra_group_idx,
                        &mut lsig_budget,
                        params,
                    )
                    .map_err(|e| e.to_string()),
                )
            })
            .collect()
    };

    let to_verify = already_verified.iter().filter(|v| !**v).count();
    if to_verify < PARALLEL_SIGNATURE_MIN_GROUPS {
        (0..groups.len()).map(one).collect()
    } else {
        (0..groups.len()).into_par_iter().map(one).collect()
    }
}

/// Detect transaction groups within a payset for per-group LogicSig budget pooling.
///
/// Returns groups of `(original_index, &SignedTransaction)` tuples. Consecutive
/// transactions sharing the same non-empty `group` hash form an atomic group.
/// Transactions with an empty group hash are standalone (single-txn group).
///
/// Safety: two distinct atomic groups cannot share the same group hash in a
/// valid block. The group ID is `SHA512/256("TG" || encode(TxGroup))` where
/// `TxGroup` contains the individual transaction hashes (each unique), so a
/// collision would require breaking SHA-512/256. Merging adjacent runs with
/// the same hash is therefore correct.
///
/// Rejects a run of more than [`crate::rules::MAX_GROUP_SIZE`] consecutive
/// same-group transactions, matching go-algorand's `Block.PaysetGroups`
/// (`data/bookkeeping/block.go`), which errors once a group's accumulated
/// length reaches `bounds.MaxTxGroupSize` rather than silently accepting an
/// oversized group.
pub(crate) fn detect_validation_groups(
    payset: &[SignedTransaction],
) -> Result<Vec<Vec<(usize, &SignedTransaction)>>, String> {
    let mut groups: Vec<Vec<(usize, &SignedTransaction)>> = Vec::new();
    let mut i = 0;
    while i < payset.len() {
        let stx = &payset[i];
        if stx.txn.group == [0u8; 32] {
            groups.push(vec![(i, stx)]);
            i += 1;
        } else {
            let group_hash = &stx.txn.group;
            let mut group = vec![(i, stx)];
            i += 1;
            while i < payset.len() && payset[i].txn.group == *group_hash {
                if group.len() >= crate::rules::MAX_GROUP_SIZE {
                    return Err(format!(
                        "group size {} exceeds maximum {}",
                        group.len() + 1,
                        crate::rules::MAX_GROUP_SIZE
                    ));
                }
                group.push((i, &payset[i]));
                i += 1;
            }
            groups.push(group);
        }
    }
    Ok(groups)
}

#[cfg(test)]
mod tests {
    use super::*;
    use algo_types::{Address, Round, SignedTransaction, Transaction};
    use ed25519_dalek::{Signer, SigningKey};

    fn test_genesis_hash() -> [u8; 32] {
        [0xAA; 32]
    }

    fn test_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[42u8; 32])
    }

    /// Build a minimal valid block with zero transactions.
    fn empty_block() -> Block {
        Block {
            round: Round(1),
            branch: [0u8; 32],
            seed: [0u8; 32],
            txn_commitment: [0u8; 32],
            timestamp: 100,
            genesis_id: "test-v1".into(),
            genesis_hash: test_genesis_hash(),
            proposer: Address::default(),
            fee_sink: Address::default(),
            rewards_pool: Address::default(),
            rewards_level: 0,
            rewards_rate: 0,
            rewards_residue: 0,
            rewards_recalculation_round: Round(0),
            current_protocol: "future".into(),
            next_protocol: String::new(),
            next_protocol_approvals: 0,
            next_protocol_switch_on: Round(0),
            next_protocol_vote_before: Round(0),
            txn_counter: 0,
            fees_collected: 0,
            bonus: 0,
            proposer_payout: 0,
            prev512: [0u8; 64],
            txn256: [0u8; 32],
            txn512: [0u8; 64],
            state_proof_tracking: None,
            upgrade_propose: String::new(),
            upgrade_delay: 0,
            upgrade_approve: false,
            expired_participation_accounts: None,
            absent_participation_accounts: None,
            load: 0,
            congestion_tax: 0,
            payset: vec![],
        }
    }

    /// Set `block.load` to the value `validate_block` will actually expect,
    /// for tests whose protocol has `LoadTracking` enabled (issue #1305).
    /// Mirrors the same `canonical_encode_signed_txn_in_block` summation
    /// `validate_block` itself uses to build `total_txn_bytes`.
    fn set_expected_load(block: &mut Block) {
        let total_bytes: usize = block
            .payset
            .iter()
            .map(|stx| canonical_encode_signed_txn_in_block(stx).len())
            .sum();
        if let Ok(max_bytes) = crate::rules::max_txn_bytes_per_block(&block.current_protocol) {
            block.load = crate::rules::compute_expected_load(total_bytes, max_bytes);
        }
    }

    /// Create a properly signed transaction for testing.
    fn make_signed_txn(key: &SigningKey, amount: u64) -> SignedTransaction {
        let pk = key.verifying_key();
        let sender = Address(pk.to_bytes());
        let txn = Transaction {
            txn_type: "pay".into(),
            sender,
            fee: 1000,
            first_valid: Round(1),
            last_valid: Round(1000),
            amount,
            receiver: Address([2u8; 32]),
            genesis_id: "test-v1".into(),
            genesis_hash: test_genesis_hash(),
            ..Default::default()
        };

        // Sign the transaction: "TX" || canonical_encode(txn)
        let canonical = algo_codec::canonical_encode_transaction(&txn);
        let mut msg = Vec::with_capacity(2 + canonical.len());
        msg.extend_from_slice(b"TX");
        msg.extend_from_slice(&canonical);
        let sig = key.sign(&msg);
        // In the block, genesis fields are stripped; has_genesis_id flags that gen was
        // present (hgh stays unset on RequireGenesisHash protocols: go DecodeSignedTxn).
        let mut stripped_txn = txn;
        stripped_txn.genesis_id = String::new();
        stripped_txn.genesis_hash = [0u8; 32];

        SignedTransaction {
            txn: stripped_txn,
            sig: sig.to_bytes(),
            msig: None,
            lsig: None,
            pqsig: None,
            auth_addr: None,
            has_genesis_id: true,
            has_genesis_hash: false,
            closing_amount: 0,
            asset_closing_amount: 0,
            sender_rewards: 0,
            receiver_rewards: 0,
            close_rewards: 0,
            eval_delta: None,
            apply_data_config_asset: 0,
            apply_data_application_id: 0,
        }
    }

    #[test]
    fn empty_block_valid() {
        let block = empty_block();
        let result = validate_block(&block, Some(90), "test-v1", &test_genesis_hash(), None);
        assert!(
            result.is_valid,
            "empty block should be valid, errors: {:?}",
            result.errors
        );
        assert_eq!(result.txn_count, 0);
        assert_eq!(result.total_txn_bytes, 0);
    }

    /// Issue #1305: `LoadTracking` (v42+) protocols must reject a block
    /// whose header `Load` field doesn't match the value recomputed from
    /// the block's actual payset size — go's "bad load" check
    /// (`ledger/eval/eval.go`).
    #[test]
    fn bad_load_rejected_when_load_tracking_enabled() {
        let mut block = empty_block();
        // "future" carries LoadTracking=true (v42+). An empty payset means
        // total_txn_bytes == 0, so the correct Load is 0 — set it wrong.
        block.load = 12345;
        let result = validate_block(&block, Some(90), "test-v1", &test_genesis_hash(), None);
        assert!(!result.is_valid, "block with wrong Load should be rejected");
        assert!(
            result.errors.iter().any(|e| matches!(
                e,
                BlockValidationError::BadLoad {
                    expected: 0,
                    actual: 12345
                }
            )),
            "expected BadLoad error, got: {:?}",
            result.errors
        );
    }

    /// The positive control for the same gate: a correctly computed Load
    /// value must be accepted.
    #[test]
    fn correct_load_accepted_when_load_tracking_enabled() {
        let mut block = empty_block();
        block.load = 0; // matches compute_expected_load(0, max) for an empty payset
        let result = validate_block(&block, Some(90), "test-v1", &test_genesis_hash(), None);
        assert!(
            result.is_valid,
            "block with correct Load should be valid, errors: {:?}",
            result.errors
        );
    }

    /// Pre-v42 protocols don't have `LoadTracking`, so go never validates
    /// the field — algod-rust must not reject a nonzero `Load` either.
    #[test]
    fn load_not_checked_pre_load_tracking() {
        let mut block = empty_block();
        block.current_protocol = "v41".into();
        block.load = 999_999; // would be "bad load" under LoadTracking, but v41 predates it
        let result = validate_block(&block, Some(90), "test-v1", &test_genesis_hash(), None);
        assert!(
            !result
                .errors
                .iter()
                .any(|e| matches!(e, BlockValidationError::BadLoad { .. })),
            "pre-v42 block must not be rejected for its Load field, errors: {:?}",
            result.errors
        );
    }

    #[test]
    fn unknown_protocol_version_error() {
        let mut block = empty_block();
        block.current_protocol = "v99-nonexistent".into();
        let result = validate_block(&block, Some(90), "test-v1", &test_genesis_hash(), None);
        assert!(!result.is_valid);
        assert!(result
            .errors
            .iter()
            .any(|e| matches!(e, BlockValidationError::UnknownProtocolVersion { .. })));
    }

    #[test]
    fn empty_protocol_version_error() {
        let mut block = empty_block();
        block.current_protocol = String::new();
        let result = validate_block(&block, Some(90), "test-v1", &test_genesis_hash(), None);
        assert!(!result.is_valid);
        assert!(result
            .errors
            .iter()
            .any(|e| matches!(e, BlockValidationError::EmptyProtocolVersion)));
    }

    #[test]
    fn timestamp_too_old_error() {
        let mut block = empty_block();
        block.timestamp = 50;
        let result = validate_block(&block, Some(100), "test-v1", &test_genesis_hash(), None);
        assert!(!result.is_valid);
        assert!(result
            .errors
            .iter()
            .any(|e| matches!(e, BlockValidationError::TimestampTooOld { .. })));
    }

    #[test]
    fn timestamp_too_new_error() {
        let mut block = empty_block();
        block.timestamp = 200;
        let result = validate_block(&block, Some(100), "test-v1", &test_genesis_hash(), None);
        assert!(!result.is_valid);
        assert!(result
            .errors
            .iter()
            .any(|e| matches!(e, BlockValidationError::TimestampTooNew { .. })));
    }

    #[test]
    fn timestamp_skip_when_prev_is_zero() {
        // Go: prev.TimeStamp > 0 guard means a zero previous timestamp skips
        // the bounds check entirely. Even an "unreasonable" current timestamp
        // should not produce timestamp errors.
        let mut block = empty_block();
        block.timestamp = 999_999_999; // would be "too new" vs a positive prev
        let result = validate_block(&block, Some(0), "test-v1", &test_genesis_hash(), None);
        assert!(
            !result.errors.iter().any(|e| matches!(
                e,
                BlockValidationError::TimestampTooOld { .. }
                    | BlockValidationError::TimestampTooNew { .. }
            )),
            "timestamp bounds should be skipped when prev_timestamp=0, errors: {:?}",
            result.errors
        );
    }

    #[test]
    fn timestamp_skip_when_prev_is_negative() {
        // Negative previous timestamps also skip the check (Go uses > 0).
        let mut block = empty_block();
        block.timestamp = 1;
        let result = validate_block(&block, Some(-5), "test-v1", &test_genesis_hash(), None);
        assert!(
            !result.errors.iter().any(|e| matches!(
                e,
                BlockValidationError::TimestampTooOld { .. }
                    | BlockValidationError::TimestampTooNew { .. }
            )),
            "timestamp bounds should be skipped when prev_timestamp is negative, errors: {:?}",
            result.errors
        );
    }

    #[test]
    fn timestamp_enforced_when_prev_positive() {
        // When prev_timestamp > 0, bounds ARE enforced.
        let mut block = empty_block();
        block.timestamp = 50; // before prev=100
        let result = validate_block(&block, Some(100), "test-v1", &test_genesis_hash(), None);
        assert!(
            result
                .errors
                .iter()
                .any(|e| matches!(e, BlockValidationError::TimestampTooOld { .. })),
            "timestamp too old should be caught when prev_timestamp > 0"
        );

        let mut block2 = empty_block();
        block2.timestamp = 200; // beyond prev + MAX_TIMESTAMP_INCREMENT (25)
        let result2 = validate_block(&block2, Some(100), "test-v1", &test_genesis_hash(), None);
        assert!(
            result2
                .errors
                .iter()
                .any(|e| matches!(e, BlockValidationError::TimestampTooNew { .. })),
            "timestamp too new should be caught when prev_timestamp > 0"
        );
    }

    #[test]
    fn timestamp_skip_for_genesis() {
        let mut block = empty_block();
        block.timestamp = -1; // would fail vs any positive prev, but genesis skips check
        let result = validate_block(&block, None, "test-v1", &test_genesis_hash(), None);
        // Should not have timestamp errors (genesis skip).
        assert!(!result.errors.iter().any(|e| matches!(
            e,
            BlockValidationError::TimestampTooOld { .. }
                | BlockValidationError::TimestampTooNew { .. }
        )));
    }

    #[test]
    fn block_with_valid_txn() {
        let key = test_signing_key();
        let stx = make_signed_txn(&key, 5000);

        let mut block = empty_block();
        block.payset = vec![stx];
        // Compute the correct commitment (needs full block for genesis restoration).
        let root = compute_payset_merkle_root(&block);
        block.txn_commitment = root;
        set_expected_load(&mut block);

        let result = validate_block(&block, Some(90), "test-v1", &test_genesis_hash(), None);
        assert!(
            result.is_valid,
            "block with valid txn should pass, errors: {:?}",
            result.errors
        );
        assert_eq!(result.txn_count, 1);
        assert!(result.total_txn_bytes > 0);
    }

    // ── Strict stripped-genesis-field rules (issue #1727; go
    // `BlockHeader.DecodeSignedTxn`, data/bookkeeping/block.go:983-1020) ──

    /// Put the payset in its stored in-block form (go `EncodeSignedTxn`): the
    /// header supplies gen/gh, `validate_block` rejects txns still carrying them.
    fn strip_payset_genesis(block: &mut Block) {
        let mut payset = std::mem::take(&mut block.payset);
        algo_types::genesis_restore::GenesisRestoreRule::for_block(block).strip_payset(&mut payset);
        block.payset = payset;
    }

    fn has_genesis_field_error(result: &BlockValidationResult) -> bool {
        result
            .errors
            .iter()
            .any(|e| matches!(e, BlockValidationError::PaysetGenesisFields { .. }))
    }

    fn genesis_strict_block(proto: &str) -> Block {
        let key = test_signing_key();
        let mut stx = make_signed_txn(&key, 5000);
        stx.txn.genesis_id = String::new();
        stx.txn.genesis_hash = [0u8; 32];
        let mut block = empty_block();
        block.current_protocol = proto.into();
        block.payset = vec![stx];
        block.txn_commitment = compute_payset_merkle_root(&block);
        set_expected_load(&mut block);
        block
    }

    fn run_strict(block: &Block) -> BlockValidationResult {
        validate_block(block, Some(90), "test-v1", &test_genesis_hash(), None)
    }

    /// Issue #2041: `genesis_strict_block` with an extra programless
    /// ("orphan") LogicSig carrying `args` attached to the (valid) `sig`.
    fn orphan_lsig_block(proto: &str) -> Block {
        let mut b = genesis_strict_block(proto);
        b.payset[0].lsig = Some(algo_types::LogicSig {
            args: Some(vec![Some(serde_bytes::ByteBuf::from(vec![7u8]))]),
            ..Default::default()
        });
        b.txn_commitment = compute_payset_merkle_root(&b);
        set_expected_load(&mut b);
        b
    }

    fn orphan_errors(r: &BlockValidationResult) -> Vec<String> {
        r.errors
            .iter()
            .filter(|e| format!("{e:?}").contains("LogicSig fields without LogicSig program"))
            .map(|e| format!("{e:?}"))
            .collect()
    }

    /// Pre-v42 (`PerByteTxnSurcharge == 0`): go's `checkTxnSigTypeCounts`
    /// counts only `Lsig.HasProgram()`, so `sig` + a programless LogicSig is
    /// one signature category, and `logicSigGroupSizeCheck` only rejects
    /// orphan content under size pricing. go therefore accepts the block;
    /// the block must validate exactly like its no-lsig baseline.
    #[test]
    fn block_pre_v42_sig_plus_orphan_lsig_matches_go() {
        let proto = algo_types::consensus::CONSENSUS_V41;
        let baseline = run_strict(&genesis_strict_block(proto));
        let with_orphan = run_strict(&orphan_lsig_block(proto));
        assert!(
            orphan_errors(&with_orphan).is_empty(),
            "{:?}",
            with_orphan.errors
        );
        let no_sig_err = with_orphan
            .errors
            .iter()
            .any(|e| format!("{e:?}").contains("signature"));
        assert!(!no_sig_err, "{:?}", with_orphan.errors);
        assert_eq!(
            baseline.is_valid, with_orphan.is_valid,
            "{:?}",
            with_orphan.errors
        );
    }

    /// v42+ (size pricing): the same block is rejected by
    /// `logicSigGroupSizeCheck` with go's message.
    #[test]
    fn block_v42_sig_plus_orphan_lsig_rejected() {
        let r = run_strict(&orphan_lsig_block("future"));
        assert!(!r.is_valid);
        assert!(!orphan_errors(&r).is_empty(), "{:?}", r.errors);
        // No-lsig baseline has no such error.
        assert!(orphan_errors(&run_strict(&genesis_strict_block("future"))).is_empty());
    }

    #[test]
    fn strict_genesis_valid_stripped_forms_not_flagged() {
        for (proto, hgi, hgh) in [
            (algo_types::consensus::CONSENSUS_V41, false, false),
            (algo_types::consensus::CONSENSUS_V41, true, false),
            (algo_types::consensus::CONSENSUS_V15, false, false),
            (algo_types::consensus::CONSENSUS_V15, true, true),
        ] {
            let mut b = genesis_strict_block(proto);
            b.payset[0].has_genesis_id = hgi;
            b.payset[0].has_genesis_hash = hgh;
            assert!(!has_genesis_field_error(&run_strict(&b)), "{proto}");
        }
    }

    #[test]
    fn strict_genesis_rejects_non_empty_gen() {
        for hgi in [false, true] {
            let mut b = genesis_strict_block(algo_types::consensus::CONSENSUS_V41);
            b.payset[0].txn.genesis_id = "test-v1".into();
            b.payset[0].has_genesis_id = hgi;
            let r = run_strict(&b);
            assert!(!r.is_valid && has_genesis_field_error(&r), "{:?}", r.errors);
        }
    }

    #[test]
    fn strict_genesis_rejects_non_zero_gh() {
        for proto in [
            algo_types::consensus::CONSENSUS_V41,
            algo_types::consensus::CONSENSUS_V15,
        ] {
            let mut b = genesis_strict_block(proto);
            b.payset[0].txn.genesis_hash = test_genesis_hash();
            let r = run_strict(&b);
            assert!(!r.is_valid && has_genesis_field_error(&r), "{proto}");
        }
    }

    #[test]
    fn strict_genesis_violation_returns_early_without_per_txn_work() {
        let mut b = genesis_strict_block(algo_types::consensus::CONSENSUS_V41);
        // Also breaks the signature, which would add a per-txn error if the
        // per-txn work still ran.
        b.payset[0].txn.genesis_hash = test_genesis_hash();
        let r = run_strict(&b);
        assert!(!r.is_valid);
        assert_eq!(r.errors.len(), 1, "{:?}", r.errors);
        assert!(has_genesis_field_error(&r));
        assert_eq!(r.total_txn_bytes, 0);
    }

    /// Issue #1745: the early return on a payset that cannot decode keeps the
    /// result shape consistent -- every earlier-collected error is still
    /// reported, `round`/`txn_count` describe the block, and
    /// `total_txn_bytes` is 0 because no payset bytes were ever accounted
    /// (documented on [`BlockValidationResult::total_txn_bytes`]).
    #[test]
    fn strict_genesis_early_return_keeps_earlier_errors_and_result_shape() {
        let mut b = genesis_strict_block(algo_types::consensus::CONSENSUS_V41);
        b.current_protocol = "no-such-protocol".into();
        b.timestamp = 1_000_000;
        b.payset[0].txn.genesis_hash = test_genesis_hash();
        let r = validate_block(&b, Some(100), "test-v1", &test_genesis_hash(), None);
        assert!(!r.is_valid);
        assert!(r
            .errors
            .iter()
            .any(|e| matches!(e, BlockValidationError::UnknownProtocolVersion { .. })));
        assert!(r
            .errors
            .iter()
            .any(|e| matches!(e, BlockValidationError::TimestampTooNew { .. })));
        assert!(has_genesis_field_error(&r));
        assert_eq!(r.round, b.round.0);
        assert_eq!(r.txn_count, b.payset.len());
        assert_eq!(r.total_txn_bytes, 0);
    }

    #[test]
    fn strict_genesis_rejects_hgh_on_require_genesis_hash_protocol() {
        let mut b = genesis_strict_block(algo_types::consensus::CONSENSUS_V41);
        b.payset[0].has_genesis_hash = true;
        let r = run_strict(&b);
        assert!(!r.is_valid && has_genesis_field_error(&r), "{:?}", r.errors);
    }

    // ── FirstValid/LastValid round liveness (issue #1152, ported from
    // go-algorand's `TestAlive`, `data/bookkeeping/block_test.go:1279`) ──
    //
    // This is the standalone group-validator path (go's `evalTxValidator`,
    // `ledger/eval/eval.go:2141`) -- `validate_transaction_wellformed`
    // alone only checks a txn's own [FirstValid, LastValid] window is
    // internally consistent; it takes no `round` parameter and can't tell
    // whether *this* block's round actually falls inside that window.

    /// Like `make_signed_txn`, but with an overridable `[FirstValid,
    /// LastValid]` window -- the window must be set BEFORE signing, since
    /// the ed25519 signature covers the txn's canonical encoding (mutating
    /// `first_valid`/`last_valid` post-signature, as a naive helper might,
    /// would invalidate the signature and mask what's actually under test
    /// behind a `SignatureVerificationFailed` instead of the liveness
    /// check this is pinning).
    fn make_signed_txn_with_window(
        key: &SigningKey,
        amount: u64,
        first_valid: u64,
        last_valid: u64,
    ) -> SignedTransaction {
        let pk = key.verifying_key();
        let sender = Address(pk.to_bytes());
        let txn = Transaction {
            txn_type: "pay".into(),
            sender,
            fee: 1000,
            first_valid: Round(first_valid),
            last_valid: Round(last_valid),
            amount,
            receiver: Address([2u8; 32]),
            genesis_id: "test-v1".into(),
            genesis_hash: test_genesis_hash(),
            ..Default::default()
        };

        let canonical = algo_codec::canonical_encode_transaction(&txn);
        let mut msg = Vec::with_capacity(2 + canonical.len());
        msg.extend_from_slice(b"TX");
        msg.extend_from_slice(&canonical);
        let sig = key.sign(&msg);

        let mut stripped_txn = txn;
        stripped_txn.genesis_id = String::new();
        stripped_txn.genesis_hash = [0u8; 32];

        SignedTransaction {
            txn: stripped_txn,
            sig: sig.to_bytes(),
            msig: None,
            lsig: None,
            pqsig: None,
            auth_addr: None,
            has_genesis_id: true,
            has_genesis_hash: false,
            closing_amount: 0,
            asset_closing_amount: 0,
            sender_rewards: 0,
            receiver_rewards: 0,
            close_rewards: 0,
            eval_delta: None,
            apply_data_config_asset: 0,
            apply_data_application_id: 0,
        }
    }

    /// Builds a block at `round` containing one otherwise-valid signed
    /// `pay` txn whose `[FirstValid, LastValid]` window is
    /// `[first_valid, last_valid]`, with a correctly recomputed payset
    /// commitment (which depends on the txn's exact encoded bytes).
    fn block_with_txn_window(round: u64, first_valid: u64, last_valid: u64) -> Block {
        let key = test_signing_key();
        let stx = make_signed_txn_with_window(&key, 5000, first_valid, last_valid);

        let mut block = empty_block();
        block.round = Round(round);
        block.payset = vec![stx];
        let root = compute_payset_merkle_root(&block);
        block.txn_commitment = root;
        set_expected_load(&mut block);
        block
    }

    #[test]
    fn alive_during_lifetime_is_accepted() {
        // bh.Round = header.FirstValid + 1 in go's TestAlive.
        let block = block_with_txn_window(101, 100, 150);
        let result = validate_block(&block, Some(90), "test-v1", &test_genesis_hash(), None);
        assert!(
            result.is_valid,
            "transaction should be alive during its lifetime, errors: {:?}",
            result.errors
        );
    }

    #[test]
    fn alive_at_issuance_is_accepted() {
        // bh.Round = header.FirstValid in go's TestAlive.
        let block = block_with_txn_window(100, 100, 150);
        let result = validate_block(&block, Some(90), "test-v1", &test_genesis_hash(), None);
        assert!(
            result.is_valid,
            "transaction should be alive at issuance (round == FirstValid), errors: {:?}",
            result.errors
        );
    }

    #[test]
    fn alive_at_expiry_is_accepted() {
        // bh.Round = header.LastValid in go's TestAlive.
        let block = block_with_txn_window(150, 100, 150);
        let result = validate_block(&block, Some(90), "test-v1", &test_genesis_hash(), None);
        assert!(
            result.is_valid,
            "transaction should be alive at expiry (round == LastValid), errors: {:?}",
            result.errors
        );
    }

    #[test]
    fn premature_transaction_one_round_before_first_valid_is_rejected() {
        // bh.Round = header.FirstValid - 1 in go's TestAlive: go rejects
        // this as premature. Before this fix, `validate_block` had no
        // check anywhere comparing the block's round against a txn's
        // FirstValid, and would have accepted this block.
        let block = block_with_txn_window(99, 100, 150);
        let result = validate_block(&block, Some(90), "test-v1", &test_genesis_hash(), None);
        assert!(!result.is_valid, "premature transaction must be rejected");
        assert!(
            result.errors.iter().any(|e| matches!(
                e,
                BlockValidationError::TransactionValidationFailed { error, .. }
                    if error.contains("dead")
            )),
            "expected a liveness TransactionValidationFailed error, got: {:?}",
            result.errors
        );
    }

    #[test]
    fn expired_transaction_one_round_after_last_valid_is_rejected() {
        // bh.Round = header.LastValid + 1 in go's TestAlive.
        let block = block_with_txn_window(151, 100, 150);
        let result = validate_block(&block, Some(90), "test-v1", &test_genesis_hash(), None);
        assert!(!result.is_valid, "expired transaction must be rejected");
        assert!(
            result.errors.iter().any(|e| matches!(
                e,
                BlockValidationError::TransactionValidationFailed { error, .. }
                    if error.contains("dead")
            )),
            "expected a liveness TransactionValidationFailed error, got: {:?}",
            result.errors
        );
    }

    /// Issue #1017: a group already present in the `VerifiedTransactionCache`
    /// under the identical `VerificationContext` is treated as a cache hit —
    /// `VerifiedTransactionCache::get_unverified_transaction_groups` (the
    /// exact call `validate_block_with_cache` makes before doing any real
    /// signature work) reports it as fully covered, and a second
    /// `validate_block_with_cache` pass over the identical bytes keeps
    /// passing via that skip path rather than falling through to a fresh
    /// (redundant) verification.
    #[test]
    fn validate_block_with_cache_skips_reverification_on_cache_hit() {
        let key = test_signing_key();
        let stx = make_signed_txn(&key, 5000);

        let mut block = empty_block();
        block.payset = vec![stx.clone()];
        let root = compute_payset_merkle_root(&block);
        block.txn_commitment = root;
        set_expected_load(&mut block);

        let cache = VerifiedTransactionCache::new(100);

        // First pass: real signature verification runs and populates the cache.
        let first = validate_block_with_cache(
            &block,
            Some(90),
            "test-v1",
            &test_genesis_hash(),
            None,
            Some(&cache),
        );
        assert!(
            first.is_valid,
            "first pass should verify for real and pass: {:?}",
            first.errors
        );

        // The group is now a cache hit under the block's own verification
        // context (fee sink/rewards pool + protocol version) -- this is
        // precisely the lookup `validate_block_with_cache` performs to
        // decide whether to skip real signature verification for the group.
        //
        // The cache indexes by txid, which is computed over the RESTORED
        // transaction (genesis_id/genesis_hash filled back in from the block
        // header) -- the same bytes `validate_block_with_cache` caches under
        // -- not the stripped in-block encoding, so restore them here too.
        let mut restored_stx = stx;
        restored_stx.txn.genesis_id = block.genesis_id.clone();
        restored_stx.txn.genesis_hash = block.genesis_hash;
        let context = VerificationContext {
            spec_addrs: crate::rules::SpecialAddresses {
                fee_sink: block.fee_sink,
                rewards_pool: block.rewards_pool,
            },
            consensus_version: block.current_protocol.clone(),
        };
        let unverified = cache
            .get_unverified_transaction_groups(std::slice::from_ref(&vec![restored_stx]), &context);
        assert!(
            unverified.is_empty(),
            "group should be a full cache hit after the first successful pass"
        );

        // A second pass over the identical bytes takes the skip path and
        // still passes.
        let second = validate_block_with_cache(
            &block,
            Some(90),
            "test-v1",
            &test_genesis_hash(),
            None,
            Some(&cache),
        );
        assert!(
            second.is_valid,
            "second pass should hit the cache and pass: {:?}",
            second.errors
        );

        // A genuinely different signature is a DIFFERENT "sighting", not a
        // repeat of the cached one -- the cache correctly falls through to
        // real verification (and rejects it), proving the skip above is
        // gated on an exact match rather than an unconditional bypass once
        // any entry for the group exists.
        block.payset[0].sig[0] ^= 0xFF;
        let mutated = validate_block_with_cache(
            &block,
            Some(90),
            "test-v1",
            &test_genesis_hash(),
            None,
            Some(&cache),
        );
        assert!(
            !mutated.is_valid,
            "a genuinely different signature must still be verified for real and rejected"
        );
        assert!(mutated
            .errors
            .iter()
            .any(|e| matches!(e, BlockValidationError::SignatureVerificationFailed { .. })));
    }

    /// Issue #2327: a block that carries all three payset commitments
    /// (`txn`, `txn256`, `txn512`) is encoded ONCE, not once per commitment.
    #[test]
    fn the_three_payset_commitments_share_one_leaf_pass() {
        let key = test_signing_key();
        let mut block = empty_block();
        block.payset = (0..5u64).map(|i| make_signed_txn(&key, 5000 + i)).collect();
        assert!(has_txn256(&block.current_protocol) && has_txn512(&block.current_protocol));
        crate::merkle::encode_count::take();
        let _ = verify_payset_commitments(&block, None);
        assert_eq!(
            crate::merkle::encode_count::take(),
            block.payset.len(),
            "every transaction must be encoded once for all three commitments"
        );
    }

    /// Issue #2344: signatures are verified in parallel over the groups, but
    /// the verdict, the error list and its ORDER are those of one-by-one
    /// verification: a block of 200 payments with bad signatures at known
    /// positions reports exactly those transactions, in payset order, and a
    /// pass with the whole block cached reports none (cache hits skip the
    /// verification, a bad signature included).
    #[test]
    fn parallel_signature_verification_reports_the_same_errors_in_payset_order() {
        let key = test_signing_key();
        let mut block = empty_block();
        block.payset = (0..200u64)
            .map(|i| make_signed_txn(&key, 5000 + i))
            .collect();
        let bad = [3usize, 64, 65, 199];
        for &i in &bad {
            block.payset[i].sig[0] ^= 0xFF;
        }
        set_expected_load(&mut block);
        let result = validate_block(&block, Some(90), "test-v1", &test_genesis_hash(), None);
        let failed: Vec<usize> = result
            .errors
            .iter()
            .filter_map(|e| match e {
                BlockValidationError::SignatureVerificationFailed { txn_index, .. } => {
                    Some(*txn_index)
                }
                _ => None,
            })
            .collect();
        assert_eq!(failed, bad.to_vec(), "errors: {:?}", result.errors);
    }

    /// Issue #2354 (moved from #2344): the parallel pass over many groups
    /// gives, group by group and member by member, exactly the verdicts of
    /// verifying each group on its own (the sequential path), on randomized
    /// payments, multi-member groups, escrow LogicSigs (accepting and
    /// rejecting programs) and malformed multisigs, with some groups marked
    /// as already verified.
    #[test]
    fn parallel_group_verification_equals_one_group_at_a_time() {
        let key = test_signing_key();
        let params = consensus_params_for_version("future").unwrap_or_default();
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..6u64 {
            let mut payset: Vec<SignedTransaction> = Vec::new();
            let mut gid = 1u8;
            for i in 0..(24 + round * 7) {
                let r = next();
                let mut member = make_signed_txn(&key, 7000 + i);
                match r % 6 {
                    0 => member.sig[(r >> 8) as usize % 64] ^= 0x55,
                    1 | 2 => {
                        let prog = if r % 6 == 1 {
                            vec![0x06, 0x81, 0x01]
                        } else {
                            vec![0x06, 0x81, 0x00]
                        };
                        member.txn.sender = crate::signature::hash_program(&prog);
                        member.sig = [0u8; 64];
                        member.lsig = Some(algo_types::LogicSig {
                            logic: serde_bytes::ByteBuf::from(prog),
                            ..Default::default()
                        });
                    }
                    3 => {
                        member.sig = [0u8; 64];
                        member.msig = Some(algo_types::MultisigSig {
                            version: 1,
                            threshold: 2,
                            subsigs: vec![algo_types::MultisigSubsig {
                                public_key: [(r >> 16) as u8; 32],
                                signature: [(r >> 24) as u8; 64],
                            }],
                        });
                    }
                    _ => {}
                }
                // Every third transaction joins the previous one's group.
                if r % 3 == 0 && !payset.is_empty() {
                    let g = payset
                        .last()
                        .map(|t: &SignedTransaction| t.txn.group)
                        .unwrap();
                    if g == [0u8; 32] {
                        gid = gid.wrapping_add(1);
                        let last = payset.len() - 1;
                        payset[last].txn.group = [gid; 32];
                    }
                    member.txn.group = [gid; 32];
                }
                payset.push(member);
            }
            let groups = detect_validation_groups(&payset).expect("groups");
            assert!(groups.len() >= PARALLEL_SIGNATURE_MIN_GROUPS);
            let all_txns: Vec<Vec<SignedTransaction>> = groups
                .iter()
                .map(|g| g.iter().map(|&(_, t)| t.clone()).collect())
                .collect();
            let cached: Vec<bool> = (0..groups.len())
                .map(|gi| (gi as u64 + round).is_multiple_of(5))
                .collect();

            let all = verify_group_signatures(&groups, &all_txns, &cached, &params);
            for gi in 0..groups.len() {
                let one = verify_group_signatures(
                    &groups[gi..gi + 1],
                    &all_txns[gi..gi + 1],
                    &cached[gi..gi + 1],
                    &params,
                );
                assert_eq!(all[gi], one[0], "round {round} group {gi}");
            }
            let failures = all
                .iter()
                .flatten()
                .filter(|v| matches!(v, Some(Err(_))))
                .count();
            assert!(failures > 0, "round {round}: the mix must include failures");
        }
    }

    /// Issue #1017: a group that fails signature verification must NOT be
    /// added to the cache, so a later (corrected) resubmission is still
    /// verified for real rather than trusted from a bad cache entry.
    #[test]
    fn validate_block_with_cache_does_not_cache_failed_group() {
        let key = test_signing_key();
        let mut stx = make_signed_txn(&key, 5000);
        stx.sig[0] ^= 0xFF; // corrupt before ever verifying

        let mut block = empty_block();
        block.payset = vec![stx];
        let root = compute_payset_merkle_root(&block);
        block.txn_commitment = root;
        set_expected_load(&mut block);

        let cache = VerifiedTransactionCache::new(100);

        let first = validate_block_with_cache(
            &block,
            Some(90),
            "test-v1",
            &test_genesis_hash(),
            None,
            Some(&cache),
        );
        assert!(!first.is_valid, "corrupted signature should fail");

        // Restore the correct signature: since the failed group was never
        // cached, this must be verified for real and succeed -- not
        // erroneously treated as already-verified.
        let key2 = test_signing_key();
        block.payset[0] = make_signed_txn(&key2, 5000);
        let root2 = compute_payset_merkle_root(&block);
        block.txn_commitment = root2;
        set_expected_load(&mut block);

        let second = validate_block_with_cache(
            &block,
            Some(90),
            "test-v1",
            &test_genesis_hash(),
            None,
            Some(&cache),
        );
        assert!(
            second.is_valid,
            "corrected group should verify for real and pass: {:?}",
            second.errors
        );
    }

    #[test]
    fn payset_commitment_mismatch_warns_not_errors() {
        let key = test_signing_key();
        let stx = make_signed_txn(&key, 5000);

        let mut block = empty_block();
        block.payset = vec![stx];
        // Wrong commitment — should warn (eprintln) but not produce a validation error.
        // Commitment verification is warn-only until Epic 12a implements raw-passthrough
        // encoding for STIB hashing.
        block.txn_commitment = [0xFF; 32];
        set_expected_load(&mut block);

        let result = validate_block(&block, Some(90), "test-v1", &test_genesis_hash(), None);
        assert!(
            result.is_valid,
            "commitment mismatch should be warn-only, but got errors: {:?}",
            result.errors
        );
        assert!(!result
            .errors
            .iter()
            .any(|e| matches!(e, BlockValidationError::PaysetCommitmentMismatch { .. })));
    }

    #[test]
    fn collects_multiple_errors() {
        let mut block = empty_block();
        block.current_protocol = "v99-bad".into();
        block.timestamp = 50; // too old vs prev=100
        let result = validate_block(&block, Some(100), "test-v1", &test_genesis_hash(), None);
        assert!(!result.is_valid);
        // Should have at least 2 errors.
        assert!(
            result.errors.len() >= 2,
            "expected multiple errors, got: {:?}",
            result.errors
        );
    }

    #[test]
    fn group_larger_than_max_group_size_is_rejected() {
        // TestProposalCarriesOversizedTxnGroup (go: agreement/message_test.go),
        // via go's Block.PaysetGroups: a block whose payset contains a run of
        // MAX_GROUP_SIZE+1 consecutive same-group transactions must be
        // rejected as a whole, not silently processed with an oversized
        // group's LogicSig budget/signature checks.
        let group_hash = [0x42u8; 32];
        let mut block = empty_block();
        block.payset = (0..=crate::rules::MAX_GROUP_SIZE)
            .map(|i| SignedTransaction {
                txn: Transaction {
                    txn_type: "pay".into(),
                    sender: Address([i as u8 + 1; 32]),
                    group: group_hash,
                    ..Default::default()
                },
                ..Default::default()
            })
            .collect();

        let result = validate_block(&block, None, "test-v1", &test_genesis_hash(), None);
        assert!(!result.is_valid);
        assert!(
            result.errors.iter().any(|e| matches!(
                e,
                BlockValidationError::GroupValidationFailed { error }
                    if error.contains("exceeds maximum")
            )),
            "expected a GroupValidationFailed(\"exceeds maximum\") error, got: {:?}",
            result.errors
        );
    }

    #[test]
    fn detect_validation_groups_reports_exact_sizes_and_boundary() {
        // Mirrors go's `TestPaysetGroups` (`data/bookkeeping/block_test.go`):
        // consecutive same-group-hash transactions merge into one group,
        // standalone (zero-group) transactions each form a singleton group,
        // and a run of exactly `MAX_GROUP_SIZE` is accepted -- proving the
        // boundary is inclusive, not off-by-one -- while an immediately
        // adjacent transaction with a *different* group hash correctly
        // starts a brand-new group rather than being folded in or rejected.
        let group_a = [0xAAu8; 32];
        let mk = |sender: u8, group: [u8; 32]| SignedTransaction {
            txn: Transaction {
                txn_type: "pay".into(),
                sender: Address([sender; 32]),
                group,
                ..Default::default()
            },
            ..Default::default()
        };

        // go's exact scenario: group(2), standalone, standalone, group(1) --
        // sizes [2, 1, 1, 1].
        let payset = vec![
            mk(1, group_a),
            mk(2, group_a),
            mk(3, [0u8; 32]),
            mk(4, [0u8; 32]),
            mk(5, group_a),
        ];
        let groups = detect_validation_groups(&payset).expect("well-formed payset");
        let sizes: Vec<usize> = groups.iter().map(|g| g.len()).collect();
        assert_eq!(sizes, vec![2, 1, 1, 1]);

        // Boundary: exactly MAX_GROUP_SIZE consecutive same-group txns is
        // accepted (not rejected as oversized), and a following txn with a
        // distinct group hash starts a fresh, separate group.
        let group_b = [0xBBu8; 32];
        let group_c = [0xCCu8; 32];
        let mut boundary_payset: Vec<SignedTransaction> = (0..crate::rules::MAX_GROUP_SIZE)
            .map(|i| mk(i as u8 + 1, group_b))
            .collect();
        boundary_payset.push(mk(200, group_c));
        let groups = detect_validation_groups(&boundary_payset)
            .expect("a group of exactly MAX_GROUP_SIZE must be accepted");
        let sizes: Vec<usize> = groups.iter().map(|g| g.len()).collect();
        assert_eq!(sizes, vec![crate::rules::MAX_GROUP_SIZE, 1]);
    }

    // ── Tests for issue #62 fix #1: heartbeat proof verification in block validation ──

    #[test]
    fn heartbeat_txn_missing_proof_reports_error() {
        use algo_types::HeartbeatTxnFields;

        let key = test_signing_key();
        let pk = key.verifying_key();
        let sender = Address(pk.to_bytes());

        let mut block = empty_block();
        block.current_protocol = algo_types::consensus::CONSENSUS_V41.to_string();

        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "hb".into();
        stx.txn.sender = sender;
        stx.txn.first_valid = Round(1);
        stx.txn.last_valid = Round(1001);
        stx.txn.fee = 1000;
        stx.txn.genesis_hash = test_genesis_hash();
        stx.txn.heartbeat = Some(HeartbeatTxnFields {
            address: Address([5u8; 32]),
            proof: None, // Missing proof!
            seed: [0u8; 32],
            vote_id: [0u8; 32],
            key_dilution: 100,
            hb_challenge_discount: false,
        });

        // Sign the transaction to pass signature checks.
        let txn_bytes = algo_codec::canonical_encode_transaction(&stx.txn);
        let msg = [b"TX".as_slice(), &txn_bytes].concat();
        let sig = key.sign(&msg);
        stx.sig = sig.to_bytes();

        block.payset = vec![stx];
        strip_payset_genesis(&mut block);

        let result = validate_block(&block, Some(99), "test-v1", &test_genesis_hash(), None);
        let hb_errors: Vec<_> = result
            .errors
            .iter()
            .filter(|e| {
                let s = e.to_string();
                s.contains("heartbeat transaction missing proof")
            })
            .collect();
        assert!(
            !hb_errors.is_empty(),
            "expected heartbeat missing proof error, got errors: {:?}",
            result.errors
        );
    }

    #[test]
    fn heartbeat_txn_invalid_proof_reports_error() {
        use algo_types::{HeartbeatProof, HeartbeatTxnFields};

        let key = test_signing_key();
        let pk = key.verifying_key();
        let sender = Address(pk.to_bytes());

        let mut block = empty_block();
        block.current_protocol = algo_types::consensus::CONSENSUS_V41.to_string();

        let mut stx = SignedTransaction::default();
        stx.txn.txn_type = "hb".into();
        stx.txn.sender = sender;
        stx.txn.first_valid = Round(1);
        stx.txn.last_valid = Round(1001);
        stx.txn.fee = 1000;
        stx.txn.genesis_hash = test_genesis_hash();
        stx.txn.heartbeat = Some(HeartbeatTxnFields {
            address: Address([5u8; 32]),
            proof: Some(HeartbeatProof {
                sig: [0u8; 64],
                pk: [0u8; 32],
                pk2: [0u8; 32],
                pk1_sig: [0u8; 64],
                pk2_sig: [0u8; 64],
            }),
            seed: [0u8; 32],
            vote_id: [1u8; 32], // Non-zero vote ID
            key_dilution: 100,
            hb_challenge_discount: false,
        });

        // Sign the transaction.
        let txn_bytes = algo_codec::canonical_encode_transaction(&stx.txn);
        let msg = [b"TX".as_slice(), &txn_bytes].concat();
        let sig = key.sign(&msg);
        stx.sig = sig.to_bytes();

        block.payset = vec![stx];
        strip_payset_genesis(&mut block);

        let result = validate_block(&block, Some(99), "test-v1", &test_genesis_hash(), None);
        let hb_errors: Vec<_> = result
            .errors
            .iter()
            .filter(|e| {
                let s = e.to_string();
                s.contains("heartbeat proof verification failed")
            })
            .collect();
        assert!(
            !hb_errors.is_empty(),
            "expected heartbeat proof verification error, got errors: {:?}",
            result.errors
        );
    }

    // ── Tests for contents_match_header ──

    /// Build a block with valid commitments for the "future" protocol.
    fn valid_empty_future_block() -> Block {
        use crate::merkle::{compute_vector_commitment, HashAlgo};

        let mut block = empty_block();
        // txn_commitment for empty Merkle payset is [0u8; 32] (already default).
        // Compute the correct vector commitments for empty payset.
        let vc256 = compute_vector_commitment(&block, HashAlgo::Sha256);
        let vc512 = compute_vector_commitment(&block, HashAlgo::Sha512);
        block.txn256.copy_from_slice(&vc256);
        block.txn512.copy_from_slice(&vc512);
        block
    }

    #[test]
    fn contents_match_header_valid_empty_payset() {
        let block = valid_empty_future_block();
        let result = contents_match_header(&block, None);
        assert_eq!(result, Ok(true), "valid empty block should match header");
    }

    #[test]
    fn contents_match_header_tampered_txn_commitment() {
        let mut block = valid_empty_future_block();
        block.payset = vec![]; // still empty
        block.txn_commitment = [0xFF; 32]; // tampered
        let result = contents_match_header(&block, None);
        assert_eq!(
            result,
            Ok(false),
            "tampered txn_commitment should not match"
        );
    }

    #[test]
    fn contents_match_header_tampered_txn256() {
        let mut block = valid_empty_future_block();
        block.txn256 = [0xFF; 32]; // tampered
        let result = contents_match_header(&block, None);
        assert_eq!(result, Ok(false), "tampered txn256 should not match");
    }

    #[test]
    fn contents_match_header_tampered_txn512() {
        let mut block = valid_empty_future_block();
        block.txn512 = [0xFF; 64]; // tampered
        let result = contents_match_header(&block, None);
        assert_eq!(result, Ok(false), "tampered txn512 should not match");
    }

    #[test]
    fn contents_match_header_valid_nonempty_payset() {
        use crate::merkle::{compute_vector_commitment, HashAlgo};

        let key = test_signing_key();
        let stx = make_signed_txn(&key, 5000);

        let mut block = empty_block();
        block.payset = vec![stx];

        // Compute all commitments for the non-empty payset.
        let root = compute_payset_merkle_root(&block);
        block.txn_commitment = root;
        let vc256 = compute_vector_commitment(&block, HashAlgo::Sha256);
        let vc512 = compute_vector_commitment(&block, HashAlgo::Sha512);
        block.txn256.copy_from_slice(&vc256);
        block.txn512.copy_from_slice(&vc512);

        let result = contents_match_header(&block, None);
        assert_eq!(
            result,
            Ok(true),
            "valid block with non-empty payset should match header"
        );
    }

    #[test]
    fn contents_match_header_nonempty_payset_tampered() {
        use crate::merkle::{compute_vector_commitment, HashAlgo};

        let key = test_signing_key();
        let stx = make_signed_txn(&key, 5000);

        let mut block = empty_block();
        block.payset = vec![stx];

        // Compute correct commitments, then tamper txn_commitment.
        let root = compute_payset_merkle_root(&block);
        block.txn_commitment = root;
        let vc256 = compute_vector_commitment(&block, HashAlgo::Sha256);
        let vc512 = compute_vector_commitment(&block, HashAlgo::Sha512);
        block.txn256.copy_from_slice(&vc256);
        block.txn512.copy_from_slice(&vc512);

        // Tamper the primary commitment.
        block.txn_commitment = [0xFF; 32];
        let result = contents_match_header(&block, None);
        assert_eq!(
            result,
            Ok(false),
            "tampered txn_commitment on non-empty payset should not match"
        );
    }

    #[test]
    fn contents_match_header_disabled_field_nonzero() {
        // Use a protocol version that does NOT enable txn256/txn512,
        // but set those fields to non-zero. Should return Ok(false).
        let mut block = empty_block();
        // V31 does not enable txn256 (pre-v34) or txn512 (pre-v41).
        block.current_protocol = algo_types::consensus::CONSENSUS_V31.to_string();
        // txn_commitment for empty Merkle payset is [0u8; 32] (matches default).
        // Set disabled fields to non-zero.
        block.txn256 = [0x01; 32];
        block.txn512 = [0x02; 64];
        let result = contents_match_header(&block, None);
        assert_eq!(
            result,
            Ok(false),
            "non-zero disabled commitment fields should cause mismatch"
        );
    }

    #[test]
    fn contents_match_header_empty_protocol_returns_err() {
        let mut block = valid_empty_future_block();
        block.current_protocol = String::new();
        let result = contents_match_header(&block, None);
        assert!(result.is_err(), "empty protocol should return Err");
        assert!(result.unwrap_err().contains("empty"));
    }

    #[test]
    fn contents_match_header_unknown_protocol_returns_err() {
        let mut block = valid_empty_future_block();
        block.current_protocol = "v99-nonexistent".into();
        let result = contents_match_header(&block, None);
        assert!(result.is_err(), "unknown protocol should return Err");
        assert!(result.unwrap_err().contains("unsupported"));
    }

    // ── Issue #1253: EnableLogicSigCostPooling must gate the per-group
    // LogicSig budget block validation constructs ──
    //
    // Same underlying gap as `verified_txn_cache.rs`'s
    // `logicsig_cost_pooling_*` tests, exercised here through the actual
    // `validate_block` entry point rather than the pool-admission one, since
    // `block.rs` builds its own, separate `GroupBudget` (both were
    // unconditionally pooling before the fix).

    /// A backward-branch loop whose total opcode cost (`1 + 5000*4 + 1 + 1
    /// = 20003`) lands just over `LOGICSIG_BUDGET` (20,000) on its own --
    /// see the identical helper/derivation in `verified_txn_cache.rs`'s
    /// tests.
    fn block_expensive_lsig_program() -> Vec<u8> {
        let src = "#pragma version 4\nint 5000\nloop:\nint 1\n-\ndup\nbnz loop\npop\nint 1\n";
        algo_avm::assemble_string(src)
            .expect("expensive lsig program must assemble")
            .program
    }

    fn block_cheap_lsig_program() -> Vec<u8> {
        algo_avm::assemble_string("#pragma version 4\nint 1\n")
            .expect("cheap lsig program must assemble")
            .program
    }

    /// Build a 2-member atomic group of contract-account LogicSig
    /// transactions (escrow dispatch: authorizer == HashProgram(program),
    /// no delegated signature needed), one cheap and one expensive.
    fn lsig_group_block(current_protocol: &str) -> Block {
        let group_hash = [0x77u8; 32];
        let mk = |program: &[u8], receiver_tag: u8| SignedTransaction {
            txn: Transaction {
                txn_type: "pay".into(),
                sender: crate::signature::hash_program(program),
                fee: 1000,
                first_valid: Round(1),
                last_valid: Round(1000),
                receiver: Address([receiver_tag; 32]),
                amount: 0,
                group: group_hash,
                genesis_id: "test-v1".into(),
                genesis_hash: test_genesis_hash(),
                ..Default::default()
            },
            lsig: Some(algo_types::LogicSig {
                logic: serde_bytes::ByteBuf::from(program.to_vec()),
                ..Default::default()
            }),
            ..Default::default()
        };

        let mut block = empty_block();
        block.current_protocol = current_protocol.to_string();
        block.payset = vec![
            mk(&block_cheap_lsig_program(), 0x42),
            mk(&block_expensive_lsig_program(), 0x43),
        ];
        strip_payset_genesis(&mut block);
        block.txn_commitment = compute_payset_merkle_root(&block);
        block
    }

    fn block_has_budget_sig_error(result: &BlockValidationResult) -> bool {
        result.errors.iter().any(|e| {
            matches!(e, BlockValidationError::SignatureVerificationFailed { error, .. }
                if error.contains("budget"))
        })
    }

    #[test]
    fn block_logicsig_cost_pooling_disabled_rejects_expensive_sibling() {
        // Pre-v39 protocol: pooling disabled, so the expensive LogicSig
        // can't borrow the cheap sibling's unused budget and fails its own
        // independent 20,000-opcode budget.
        let block = lsig_group_block(algo_types::consensus::CONSENSUS_V38);
        let result = validate_block(&block, None, "test-v1", &test_genesis_hash(), None);
        assert!(
            block_has_budget_sig_error(&result),
            "expected a budget-exhaustion SignatureVerificationFailed, got: {:?}",
            result.errors
        );
    }

    #[test]
    fn block_logicsig_cost_pooling_enabled_lets_expensive_sibling_borrow() {
        // v39+ protocol: pooling enabled, so the group's combined
        // 40,000-opcode pool easily covers the expensive sibling.
        let block = lsig_group_block(algo_types::consensus::CONSENSUS_V39);
        let result = validate_block(&block, None, "test-v1", &test_genesis_hash(), None);
        assert!(
            !block_has_budget_sig_error(&result),
            "pooled group budget should cover the expensive LogicSig, got: {:?}",
            result.errors
        );
    }

    // ── State-proof payload (issue #2196) ──

    /// A block whose payset carries an `stpf` transaction with `payload`.
    fn stpf_block(payload: algo_types::StateProofBody) -> Block {
        let stx = SignedTransaction {
            txn: Transaction {
                txn_type: "stpf".into(),
                sender: Address::STATE_PROOF_SENDER,
                fee: 0,
                first_valid: Round(1),
                last_valid: Round(1000),
                state_proof: Some(payload),
                ..Default::default()
            },
            has_genesis_id: true,
            ..Default::default()
        };
        let mut block = empty_block();
        block.payset = vec![stx];
        block.txn_commitment = compute_payset_merkle_root(&block);
        set_expected_load(&mut block);
        block
    }

    fn block_has_payload_error(result: &BlockValidationResult) -> bool {
        result
            .errors
            .iter()
            .any(|e| e.to_string().contains("signature commitment size"))
    }

    /// An `stpf` that carries a payload skips the per-transaction rules
    /// (including well-formedness) in `validate_block`, so the payload is
    /// checked by the group-level screen (`checks::check_txn_group` ->
    /// `check_state_proof_payload`, go's `checkTxnGroup`): a malformed one
    /// invalidates the block, a well-formed one does not trip that check.
    #[test]
    fn block_rejects_a_malformed_state_proof_payload() {
        let sumhash = algo_types::MerkleProof {
            path: None,
            hash_factory: Some(algo_types::HashFactory { hash_type: 1 }),
            tree_depth: 0,
        };
        let good = algo_types::StateProofBody {
            sig_commit: serde_bytes::ByteBuf::from(vec![7u8; 64]),
            sig_proofs: Some(sumhash.clone()),
            part_proofs: Some(sumhash),
            ..Default::default()
        };
        let mut bad = good.clone();
        bad.sig_commit = serde_bytes::ByteBuf::from(vec![7u8; 63]);

        let result = validate_block(
            &stpf_block(bad),
            Some(90),
            "test-v1",
            &test_genesis_hash(),
            None,
        );
        assert!(!result.is_valid);
        assert!(
            block_has_payload_error(&result),
            "expected the payload error, got: {:?}",
            result.errors
        );
        let result = validate_block(
            &stpf_block(good),
            Some(90),
            "test-v1",
            &test_genesis_hash(),
            None,
        );
        assert!(
            !block_has_payload_error(&result),
            "a well-formed payload must not be refused: {:?}",
            result.errors
        );
    }

    /// go v5.1 (#6728): `checkTxnGroup` no longer rejects an unknown
    /// transaction type, so a block carrying one is refused by `WellFormed`
    /// (`unknown tx type`), which block validation runs for every member.
    #[test]
    fn block_rejects_an_unknown_transaction_type_through_wellformed() {
        let key = test_signing_key();
        let mut stx = make_signed_txn(&key, 5000);
        stx.txn.txn_type = "bogus".into();
        let mut block = empty_block();
        block.payset = vec![stx];
        let root = compute_payset_merkle_root(&block);
        block.txn_commitment = root;
        set_expected_load(&mut block);

        let result = validate_block(&block, Some(90), "test-v1", &test_genesis_hash(), None);
        assert!(!result.is_valid);
        assert!(
            format!("{:?}", result.errors).contains("unknown tx type bogus"),
            "got: {:?}",
            result.errors
        );
    }
}
