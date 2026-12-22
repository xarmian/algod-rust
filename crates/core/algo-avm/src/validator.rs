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

//! Program validator -- checks bytecode constraints before execution.
//!
//! Validates branch targets, mode restrictions, program size limits,
//! and performs basic stack depth analysis.

use algo_error::AlgoError;

/// Reject a program whose declared version byte exceeds the active
/// consensus parameters' `LogicSigVersion` ceiling.
///
/// This matches go-algorand's pre-eval check in
/// `data/transactions/logic/eval.go` where `program[0] > proto.LogicSigVersion`
/// is rejected. Even when the Rust AVM is built with `MAX_AVM_VERSION` higher
/// than the network's current consensus ceiling, programs declaring a version
/// above the ceiling must be rejected to match Go's accept/reject behavior.
///
/// # Parameters
/// - `declared_version`: the first byte of the program (the AVM version).
/// - `max_logic_sig_version`: `ConsensusParams::logic_sig_version` for the
///   active consensus protocol.
///
/// # Returns
/// - `Ok(())` if the declared version is within the ceiling.
/// - `Err(AlgoError::Avm { .. })` if the declared version exceeds the ceiling.
///
/// # References
/// - go-algorand `config/consensus.go:233` — `LogicSigVersion uint64` on
///   `ConsensusParams`.
/// - go-algorand `config/consensus.go:1440` — `v41.LogicSigVersion = 12`.
/// - go-algorand `data/transactions/logic/eval.go` — program-header parse and
///   `proto.LogicSigVersion` ceiling check.
pub fn check_program_version_allowed(
    declared_version: u8,
    max_logic_sig_version: u64,
) -> Result<(), AlgoError> {
    if declared_version as u64 > max_logic_sig_version {
        return Err(AlgoError::Avm {
            message: format!(
                "program version {declared_version} greater than protocol supported version {max_logic_sig_version}"
            ),
        });
    }
    Ok(())
}

/// Reject a program whose declared version byte is below the minimum AVM
/// version required by its transaction group.
///
/// This matches go-algorand's `cx.version < cx.EvalParams.minAvmVersion`
/// check in `(*EvalContext).begin` (`data/transactions/logic/eval.go`), fed
/// by `computeMinAvmVersion`: a group containing a `RekeyTo` (rekeying)
/// transaction or an `ApplicationCall` transaction raises the minimum
/// required AVM version for every LogicSig signature in that group, because
/// those transaction fields/types postdate AVM v1 and older-version programs
/// must not be exposed to groups using them.
///
/// # Parameters
/// - `declared_version`: the first byte of the program (the AVM version).
/// - `min_avm_version`: the group's minimum required AVM version, from
///   [`crate::context::AvmContext::min_avm_version`].
///
/// # Returns
/// - `Ok(())` if the declared version meets the floor.
/// - `Err(AlgoError::Avm { .. })` if the declared version is below the floor,
///   with a message matching go-algorand's error text exactly:
///   `"program version must be >= {min} for this transaction group, but have
///   version {declared}"`.
pub fn check_min_avm_version(declared_version: u8, min_avm_version: u64) -> Result<(), AlgoError> {
    let declared_version = declared_version as u64;
    if declared_version < min_avm_version {
        return Err(AlgoError::Avm {
            message: format!(
                "program version must be >= {min_avm_version} for this transaction group, but have version {declared_version}"
            ),
        });
    }
    Ok(())
}

/// AVM version at which apps can access resources shared by other
/// transactions in the group, and below which a transaction's unified
/// `Access` array must not be used (go-algorand's `sharedResourcesVersion`,
/// `data/transactions/logic/opcodes.go:73`). Duplicated per-module in this
/// crate -- see `crate::ops::state`'s copy of this constant for why
/// (algo-avm cannot depend on algo-ledger, and this crate doesn't have a
/// single shared "constants" module for values like this).
const SHARED_RESOURCES_VERSION: u8 = 9;

/// Reject a pre-`sharedResourcesVersion` Application program (approval or
/// clear-state) whose transaction carries a non-empty unified `Access`
/// array.
///
/// This matches go-algorand's `(*EvalContext).begin` check in
/// `data/transactions/logic/eval.go`:
/// ```go
/// if version < sharedResourcesVersion && cx.runMode == ModeApp && len(cx.txn.Txn.Access) > 0 {
///     return fmt.Errorf("pre-sharedResources program cannot be invoked with tx.Access")
/// }
/// ```
/// A program written before the `Access`-based resource-sharing model
/// existed must not be handed implicit access to resources it was never
/// designed to expect -- worse, a pre-sharing program could otherwise see an
/// account and an ASA available without the corresponding holding, a new
/// situation this gate exists specifically to prevent. LogicSig programs are
/// exempt (go only applies this check in `ModeApp`) since they can't access
/// ledger state anyway -- callers must only invoke this for approval/
/// clear-state program evaluation, not `run_logicsig_program`.
///
/// # Parameters
/// - `declared_version`: the first byte of the program (the AVM version).
/// - `has_access`: whether the transaction's `Access` array is non-empty.
///
/// # Returns
/// - `Ok(())` if the program is at/above `sharedResourcesVersion`, or the
///   `Access` array is empty.
/// - `Err(AlgoError::Avm { .. })` otherwise, with go's exact error text:
///   `"pre-sharedResources program cannot be invoked with tx.Access"`.
pub fn check_pre_shared_resources_access(
    declared_version: u8,
    has_access: bool,
) -> Result<(), AlgoError> {
    if declared_version < SHARED_RESOURCES_VERSION && has_access {
        return Err(AlgoError::Avm {
            message: "pre-sharedResources program cannot be invoked with tx.Access".to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_min_avm_version_accepts_program_at_floor() {
        assert!(check_min_avm_version(2, 2).is_ok());
    }

    #[test]
    fn test_min_avm_version_accepts_program_above_floor() {
        assert!(check_min_avm_version(5, 2).is_ok());
    }

    #[test]
    fn test_min_avm_version_rejects_program_below_floor() {
        let result = check_min_avm_version(1, 2);
        assert!(result.is_err());
        let msg = format!("{}", result.unwrap_err());
        assert!(
            msg.contains(
                "program version must be >= 2 for this transaction group, but have version 1"
            ),
            "unexpected message: {msg}"
        );
    }

    #[test]
    fn test_min_avm_version_zero_floor_accepts_v1() {
        // A group with no RekeyTo/ApplicationCall has no floor at all.
        assert!(check_min_avm_version(1, 0).is_ok());
    }

    // ---- Program-version ceiling gating (go-algorand eval.go) ----

    #[test]
    fn test_program_v11_under_v40_consensus_accepted() {
        // V40 consensus: LogicSigVersion = 11. Program v11 is at the ceiling.
        assert!(check_program_version_allowed(11, 11).is_ok());
    }

    #[test]
    fn test_program_v12_under_v40_consensus_rejected() {
        // V40 consensus: LogicSigVersion = 11. A v12 program exceeds it.
        let err = check_program_version_allowed(12, 11).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("greater than protocol supported version"),
            "{msg}"
        );
    }

    #[test]
    fn test_program_v12_under_v41_consensus_accepted() {
        // V41 consensus: LogicSigVersion = 12. Program v12 is at the ceiling.
        assert!(check_program_version_allowed(12, 12).is_ok());
    }

    #[test]
    fn test_program_v13_under_v41_consensus_rejected() {
        // V41 consensus: LogicSigVersion = 12. A v13 program exceeds it.
        let err = check_program_version_allowed(13, 12).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("program version 13"), "{msg}");
        assert!(msg.contains("supported version 12"), "{msg}");
    }

    #[test]
    fn test_program_v0_ceiling_0_accepted() {
        // Defensive: a network with LogicSigVersion=0 (pre-logicsig) and a
        // program header reading 0 should pass the ceiling check. (The
        // bytecode parser separately rejects v0 via MAX_AVM_VERSION.)
        assert!(check_program_version_allowed(0, 0).is_ok());
    }

    #[test]
    fn test_program_v1_ceiling_0_rejected() {
        // Pre-logicsig consensus (LogicSigVersion=0) rejects any logicsig.
        assert!(check_program_version_allowed(1, 0).is_err());
    }

    #[test]
    fn test_wrong_proto_version_rejects_every_declared_version() {
        // TestWrongProtoVersion (eval_test.go): a consensus params set with
        // `LogicSigVersion = 0` ("LogicSig not supported") rejects *every*
        // program version from 1 through the current max, not just v1.
        // algod-rust's equivalent gate is `check_program_version_allowed`,
        // consulted from `run_approval_program`/`run_logicsig_program` via
        // `AvmContext::consensus_logic_sig_version()`.
        for v in 1..=crate::opcode::MAX_AVM_VERSION {
            let err = check_program_version_allowed(v, 0)
                .expect_err(&format!("v{v} must be rejected when LogicSigVersion=0"));
            let msg = format!("{err}");
            assert!(msg.contains("supported version 0"), "v{v}: {msg}");
        }
    }

    // ---- Pre-sharedResources tx.Access gating (go-algorand eval.go begin()) ----

    #[test]
    fn test_pre_shared_resources_access_rejects_below_version_with_access() {
        let err = check_pre_shared_resources_access(8, true).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("pre-sharedResources program cannot be invoked with tx.Access"),
            "{msg}"
        );
    }

    #[test]
    fn test_pre_shared_resources_access_accepts_below_version_without_access() {
        assert!(check_pre_shared_resources_access(8, false).is_ok());
    }

    #[test]
    fn test_pre_shared_resources_access_accepts_at_version_with_access() {
        assert!(check_pre_shared_resources_access(9, true).is_ok());
    }

    #[test]
    fn test_pre_shared_resources_access_accepts_above_version_with_access() {
        assert!(check_pre_shared_resources_access(12, true).is_ok());
    }
}
