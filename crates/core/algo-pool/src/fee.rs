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

//! Fee escalation logic for the transaction pool.
//!
//! Mirrors go-algorand's `checkSufficientFee` from
//! `data/pools/transactionPool.go`.
//!
//! The fee per byte comes from `TransactionPool` (go's `computeFeePerByte`).
//!
//! A special exception is made for state proof transactions issued by the
//! canonical `STATE_PROOF_SENDER` address with zero fee.

use algo_codec::canonical_encode_signed_transaction;
use algo_types::{Address, ConsensusParams, SignedTransaction, TxnType};

use crate::error::PoolError;

/// Re-export for convenience: the canonical state-proof sender address.
///
/// See [`Address::STATE_PROOF_SENDER`] for the full doc comment.
pub const STATE_PROOF_SENDER: Address = Address::STATE_PROOF_SENDER;

/// Verify that a signed transaction pays a sufficient fee to enter the pool.
///
/// Mirrors go-algorand's `TransactionPool.checkSufficientFee()`.
///
/// # Special cases
///
/// - **State proof exception**: a state-proof transaction (`"stpf"`) sent from
///   [`STATE_PROOF_SENDER`] with zero fee is always accepted, bypassing fee
///   checks entirely. This matches the Go code that exempts singleton groups
///   with `t.Type == protocol.StateProofTx && t.Sender == transactions.StateProofSender && t.Fee.IsZero()`.
///
/// # Fee threshold
///
/// `fee_threshold = fee_per_byte * encoded_len` where `encoded_len` is the
/// canonical msgpack size of the `SignedTransaction`. If the transaction's fee
/// is below this threshold, `PoolError::FeeBelowThreshold` is returned.
///
/// Note: the flat `MinTxnFee` from consensus is enforced elsewhere (in the
/// block evaluator). This function only checks the pool's dynamic fee-per-byte
/// threshold.
pub fn check_sufficient_fee(
    txn: &SignedTransaction,
    fee_per_byte: u64,
    _consensus: &ConsensusParams,
    group_size: usize,
) -> Result<(), PoolError> {
    // Special case: state proof transactions from the designated sender
    // with zero fee are always accepted, but only in singleton groups.
    // Mirrors Go: `len(txgroup) == 1 && t.Type == protocol.StateProofTx && ...`
    if group_size == 1
        && txn.txn.txn_type == TxnType::Stpf
        && txn.txn.sender == STATE_PROOF_SENDER
        && txn.txn.fee == 0
    {
        return Ok(());
    }

    // When fee_per_byte is 0, the dynamic threshold is 0 and all
    // transactions pass (the flat MinTxnFee is checked elsewhere).
    if fee_per_byte == 0 {
        return Ok(());
    }

    let encoded = canonical_encode_signed_transaction(txn);
    let encoded_len = encoded.len() as u64;
    let fee_threshold = fee_per_byte.saturating_mul(encoded_len);

    if txn.txn.fee < fee_threshold {
        return Err(PoolError::FeeBelowThreshold {
            fee: txn.txn.fee,
            fee_threshold,
            fee_per_byte,
            encoded_len,
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── check_sufficient_fee tests ──────────────────────────────

    fn make_test_txn(fee: u64, txn_type: TxnType, sender: Address) -> SignedTransaction {
        let mut txn = SignedTransaction::default();
        txn.txn.fee = fee;
        txn.txn.txn_type = txn_type;
        txn.txn.sender = sender;
        txn
    }

    fn default_consensus() -> ConsensusParams {
        ConsensusParams::default()
    }

    #[test]
    fn sufficient_fee_zero_fee_per_byte_passes() {
        let txn = make_test_txn(0, TxnType::Pay, Address::ZERO);
        let result = check_sufficient_fee(&txn, 0, &default_consensus(), 1);
        assert!(result.is_ok());
    }

    #[test]
    fn sufficient_fee_high_fee_passes() {
        let txn = make_test_txn(1_000_000, TxnType::Pay, Address::ZERO);
        let result = check_sufficient_fee(&txn, 1, &default_consensus(), 1);
        assert!(result.is_ok());
    }

    #[test]
    fn sufficient_fee_low_fee_fails() {
        // A minimal pay txn with fee=1 and fee_per_byte=1000 will fail
        // because the encoded size will be larger than 1 byte.
        let txn = make_test_txn(1, TxnType::Pay, Address::ZERO);
        let result = check_sufficient_fee(&txn, 1000, &default_consensus(), 1);
        assert!(result.is_err());
        match result.unwrap_err() {
            PoolError::FeeBelowThreshold {
                fee,
                fee_threshold,
                fee_per_byte,
                encoded_len,
            } => {
                assert_eq!(fee, 1);
                assert_eq!(fee_per_byte, 1000);
                assert!(fee_threshold > 0);
                assert!(encoded_len > 0);
            }
            other => panic!("expected FeeBelowThreshold, got: {:?}", other),
        }
    }

    #[test]
    fn state_proof_sender_zero_fee_passes() {
        let txn = make_test_txn(0, TxnType::Stpf, STATE_PROOF_SENDER);
        let result = check_sufficient_fee(&txn, 1000, &default_consensus(), 1);
        assert!(
            result.is_ok(),
            "state proof sender with zero fee should be exempt"
        );
    }

    #[test]
    fn state_proof_sender_nonzero_fee_checked_normally() {
        // A state proof txn with a non-zero fee does NOT get the exemption
        // (in Go, the exemption only fires when `t.Fee.IsZero()`).
        let txn = make_test_txn(1, TxnType::Stpf, STATE_PROOF_SENDER);
        let result = check_sufficient_fee(&txn, 1000, &default_consensus(), 1);
        // This should fail because fee=1 < fee_per_byte * encoded_len
        assert!(result.is_err());
    }

    #[test]
    fn state_proof_type_wrong_sender_checked_normally() {
        // State proof txn type from a random sender: no exemption.
        let txn = make_test_txn(0, TxnType::Stpf, Address::ZERO);
        let result = check_sufficient_fee(&txn, 1000, &default_consensus(), 1);
        assert!(result.is_err());
    }

    #[test]
    fn state_proof_sender_wrong_type_checked_normally() {
        // Correct sender but wrong txn type: no exemption.
        let txn = make_test_txn(0, TxnType::Pay, STATE_PROOF_SENDER);
        let result = check_sufficient_fee(&txn, 1000, &default_consensus(), 1);
        assert!(result.is_err());
    }

    #[test]
    fn state_proof_non_singleton_group_checked_normally() {
        // State proof exemption only applies to singleton groups (group_size == 1).
        // In a multi-txn group, the exemption does not apply.
        let txn = make_test_txn(0, TxnType::Stpf, STATE_PROOF_SENDER);
        let result = check_sufficient_fee(&txn, 1000, &default_consensus(), 2);
        assert!(
            result.is_err(),
            "state proof in non-singleton group should not be exempt"
        );
    }

    // ── STATE_PROOF_SENDER constant test ────────────────────────

    #[test]
    fn state_proof_sender_address_not_zero() {
        assert!(!STATE_PROOF_SENDER.is_zero());
    }

    #[test]
    fn state_proof_sender_matches_go_hash() {
        // Verify against the known hex value computed from Go:
        // SHA512/256("SpecialAddr" || "StateProofSender")
        let expected_hex = "bb3c5262a9d5c74d2027e3a7eae4d6ff70cf6c4ce4c5e057c11ed39b95344205";
        let actual_hex = hex::encode(STATE_PROOF_SENDER.0);
        assert_eq!(actual_hex, expected_hex);
    }
}
