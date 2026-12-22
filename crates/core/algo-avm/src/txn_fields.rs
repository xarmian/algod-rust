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

//! Shared transaction field reading logic.
//!
//! Provides `read_txn_field` and `type_enum` which map AVM field indices
//! to values from a `SignedTransaction`.  Used by both `LedgerAvmContext`
//! (in algo-ledger) and `LogicSigAvmContext` (in algo-avm).

use algo_error::AlgoError;
use algo_types::{Address, AssetParams, BlockHeader, SignedTransaction, TealValue};

use crate::fields::{BlockField, TxnField};
use crate::machine::AvmValue;
use crate::ops::helpers::avm_err;

/// Maximum byte string length in the AVM (matches go-algorand `maxStringSize`).
/// Used for program page chunking.
const MAX_STRING_SIZE: usize = 4096;

/// Convert an Algorand transaction type string to its `TypeEnum` integer,
/// matching go-algorand numbering.
pub fn type_enum(txn_type: &str) -> u64 {
    match txn_type {
        "pay" => 1,
        "keyreg" => 2,
        "acfg" => 3,
        "axfer" => 4,
        "afrz" => 5,
        "appl" => 6,
        "stpf" => 7,
        "hb" => 8,
        _ => 0,
    }
}

/// The value of `field` in go's `txnFieldToStack`, for the fields that are in
/// the transaction itself. The caller answers what needs more: `FirstValidTime`
/// (a block header), `Logs`, `NumLogs` and `LastLog` (the evaluation result),
/// and a `TxID` that is not the plain one. Array fields take `array_index`.
pub fn read_txn_field(
    stxn: &SignedTransaction,
    field: u8,
    array_index: Option<usize>,
    group_index: usize,
) -> Result<TealValue, AlgoError> {
    fn address(a: &Option<Address>) -> TealValue {
        TealValue::Bytes(a.unwrap_or_default().0.to_vec())
    }
    fn bytes(b: Option<&[u8]>) -> TealValue {
        TealValue::Bytes(b.unwrap_or_default().to_vec())
    }
    fn count<T>(list: &Option<Vec<T>>) -> TealValue {
        TealValue::Uint(list.as_ref().map_or(0, Vec::len) as u64)
    }
    let field =
        TxnField::from_u8(field).ok_or_else(|| avm_err(format!("invalid txn field {field}")))?;
    let index = array_index.unwrap_or(0);
    let invalid_index = || avm_err(format!("invalid {field} index {index}"));

    let txn = &stxn.txn;
    let no_params = AssetParams::default();
    let params = txn.asset_params.as_ref().unwrap_or(&no_params);
    let global = txn.global_state_schema.clone().unwrap_or_default();
    let local = txn.local_state_schema.clone().unwrap_or_default();
    let approval = txn.approval_program.as_ref().map(|b| b.as_slice());
    let clear = txn.clear_state_program.as_ref().map(|b| b.as_slice());
    let pages = |program: Option<&[u8]>| {
        TealValue::Uint(program.map_or(0, |p| p.len().div_ceil(MAX_STRING_SIZE)) as u64)
    };
    let page = |program: Option<&[u8]>| {
        let page = program.and_then(|p| p.chunks(MAX_STRING_SIZE).nth(index));
        Ok::<_, AlgoError>(bytes(Some(page.ok_or_else(invalid_index)?)))
    };

    Ok(match field {
        TxnField::Sender => TealValue::Bytes(txn.sender.0.to_vec()),
        TxnField::Fee => TealValue::Uint(txn.fee),
        TxnField::FirstValid => TealValue::Uint(txn.first_valid.0),
        TxnField::LastValid => TealValue::Uint(txn.last_valid.0),
        TxnField::Note => TealValue::Bytes(txn.note.to_vec()),
        TxnField::Lease => TealValue::Bytes(txn.lease.to_vec()),
        TxnField::Receiver => TealValue::Bytes(txn.receiver.0.to_vec()),
        TxnField::Amount => TealValue::Uint(txn.amount),
        TxnField::CloseRemainderTo => TealValue::Bytes(txn.close_remainder_to.0.to_vec()),
        TxnField::VotePK => bytes(Some(&txn.vote_pk.unwrap_or([0; 32]))),
        TxnField::SelectionPK => bytes(Some(&txn.selection_pk.unwrap_or([0; 32]))),
        TxnField::StateProofPK => bytes(Some(&txn.state_proof_pk.unwrap_or([0; 64]))),
        TxnField::VoteFirst => TealValue::Uint(txn.vote_first),
        TxnField::VoteLast => TealValue::Uint(txn.vote_last),
        TxnField::VoteKeyDilution => TealValue::Uint(txn.vote_key_dilution),
        TxnField::Nonparticipation => TealValue::Uint(txn.non_participation.into()),
        TxnField::Type => bytes(Some(txn.txn_type.as_str().as_bytes())),
        TxnField::TypeEnum => TealValue::Uint(type_enum(txn.txn_type.as_str())),
        TxnField::XferAsset => TealValue::Uint(txn.xaid),
        TxnField::AssetAmount => TealValue::Uint(txn.asset_amount),
        TxnField::AssetSender => address(&txn.asset_sender),
        TxnField::AssetReceiver => address(&txn.asset_receiver),
        TxnField::AssetCloseTo => address(&txn.asset_close_to),
        TxnField::GroupIndex => TealValue::Uint(group_index as u64),
        TxnField::TxID => TealValue::Bytes(algo_codec::compute_txn_id(txn).0.to_vec()),
        TxnField::ApplicationID => TealValue::Uint(txn.application_id),
        TxnField::OnCompletion => TealValue::Uint(txn.on_completion),
        TxnField::RejectVersion => TealValue::Uint(txn.reject_version),
        TxnField::ApplicationArgs => {
            let arg = txn.app_arguments.as_ref().and_then(|args| args.get(index));
            bytes(
                arg.ok_or_else(invalid_index)?
                    .as_ref()
                    .map(|b| b.as_slice()),
            )
        }
        TxnField::NumAppArgs => count(&txn.app_arguments),
        TxnField::Accounts if index == 0 => TealValue::Bytes(txn.sender.0.to_vec()),
        TxnField::Accounts => {
            let account = txn.accounts.as_ref().and_then(|a| a.get(index - 1));
            TealValue::Bytes(account.ok_or_else(invalid_index)?.0.to_vec())
        }
        TxnField::NumAccounts => count(&txn.accounts),
        TxnField::Assets => {
            let asset = txn.foreign_assets.as_ref().and_then(|a| a.get(index));
            TealValue::Uint(*asset.ok_or_else(invalid_index)?)
        }
        TxnField::NumAssets => count(&txn.foreign_assets),
        TxnField::Applications if index == 0 => TealValue::Uint(txn.application_id),
        TxnField::Applications => {
            let app = txn.foreign_apps.as_ref().and_then(|a| a.get(index - 1));
            TealValue::Uint(*app.ok_or_else(invalid_index)?)
        }
        TxnField::NumApplications => count(&txn.foreign_apps),
        TxnField::GlobalNumUint => TealValue::Uint(global.num_uint),
        TxnField::GlobalNumByteSlice => TealValue::Uint(global.num_byte_slice),
        TxnField::LocalNumUint => TealValue::Uint(local.num_uint),
        TxnField::LocalNumByteSlice => TealValue::Uint(local.num_byte_slice),
        TxnField::ApprovalProgram => bytes(approval),
        TxnField::ClearStateProgram => bytes(clear),
        TxnField::ApprovalProgramPages => page(approval)?,
        TxnField::NumApprovalProgramPages => pages(approval),
        TxnField::ClearStateProgramPages => page(clear)?,
        TxnField::NumClearStateProgramPages => pages(clear),
        TxnField::ExtraProgramPages => TealValue::Uint(txn.extra_program_pages.into()),
        TxnField::RekeyTo => address(&txn.rekey_to),
        TxnField::ConfigAsset => TealValue::Uint(txn.config_asset),
        TxnField::ConfigAssetTotal => TealValue::Uint(params.total),
        TxnField::ConfigAssetDecimals => TealValue::Uint(params.decimals.into()),
        TxnField::ConfigAssetDefaultFrozen => TealValue::Uint(params.default_frozen.into()),
        TxnField::ConfigAssetUnitName => TealValue::Bytes(params.unit_name.clone()),
        TxnField::ConfigAssetName => TealValue::Bytes(params.asset_name.clone()),
        TxnField::ConfigAssetURL => TealValue::Bytes(params.url.clone()),
        TxnField::ConfigAssetMetadataHash => bytes(Some(&params.metadata_hash.unwrap_or([0; 32]))),
        TxnField::ConfigAssetManager => address(&params.manager),
        TxnField::ConfigAssetReserve => address(&params.reserve),
        TxnField::ConfigAssetFreeze => address(&params.freeze),
        TxnField::ConfigAssetClawback => address(&params.clawback),
        TxnField::FreezeAsset => TealValue::Uint(txn.freeze_asset),
        TxnField::FreezeAssetAccount => address(&txn.freeze_account),
        TxnField::FreezeAssetFrozen => TealValue::Uint(txn.asset_frozen.into()),
        TxnField::CreatedAssetID => TealValue::Uint(stxn.apply_data_config_asset),
        TxnField::CreatedApplicationID => TealValue::Uint(stxn.apply_data_application_id),
        TxnField::FirstValidTime | TxnField::Logs | TxnField::NumLogs | TxnField::LastLog => {
            return Err(avm_err(format!("{field} is not in the transaction")))
        }
    })
}

/// The value `block <field>` pushes from the header of `round` (go's `opBlock`,
/// `data/transactions/logic/eval.go`), in both run modes.
pub fn read_block_field(
    hdr: &BlockHeader,
    round: u64,
    field: BlockField,
) -> Result<AvmValue, AlgoError> {
    Ok(match field {
        BlockField::BlkSeed => AvmValue::Bytes(hdr.seed.to_vec()),
        BlockField::BlkTimestamp => {
            AvmValue::Uint64(u64::try_from(hdr.timestamp).map_err(|_| AlgoError::Avm {
                message: format!("block({round}) timestamp {} < 0", hdr.timestamp),
            })?)
        }
        BlockField::BlkProposer => AvmValue::Bytes(hdr.proposer.0.to_vec()),
        BlockField::BlkFeesCollected => AvmValue::Uint64(hdr.fees_collected),
        BlockField::BlkBonus => AvmValue::Uint64(hdr.bonus),
        BlockField::BlkBranch => AvmValue::Bytes(hdr.branch.to_vec()),
        BlockField::BlkFeeSink => AvmValue::Bytes(hdr.fee_sink.0.to_vec()),
        BlockField::BlkProtocol => AvmValue::Bytes(hdr.current_protocol.as_bytes().to_vec()),
        BlockField::BlkTxnCounter => AvmValue::Uint64(hdr.txn_counter),
        BlockField::BlkProposerPayout => AvmValue::Uint64(hdr.proposer_payout),
        BlockField::BlkBranch512 => AvmValue::Bytes(hdr.prev512.to_vec()),
        BlockField::BlkSha512_256TxnCommitment => AvmValue::Bytes(hdr.txn_commitment.to_vec()),
        BlockField::BlkSha256TxnCommitment => AvmValue::Bytes(hdr.txn256.to_vec()),
        BlockField::BlkSha512TxnCommitment => AvmValue::Bytes(hdr.txn512.to_vec()),
    })
}

/// Check that `round` falls within the window of block history the
/// currently-executing transaction is allowed to access, matching
/// go-algorand's `(*EvalContext).availableRound`
/// (`data/transactions/logic/eval.go`).
///
/// The window is `[firstAvail, lastAvail]` where `firstAvail` is bounded by
/// `LastValid - MaxTxnLife - 1` (clamped to `1` early in the chain's life)
/// and `lastAvail` is `FirstValid - 1` (clamped to `0`, meaning nothing is
/// available, if `FirstValid == 0`).
///
/// Shared by both `LedgerAvmContext` (algo-ledger, App mode) and
/// `LogicSigAvmContext` (algo-avm, Sig mode) so the two block-history
/// consumers (`block` opcode, `txn FirstValidTime`) apply exactly the same
/// availability rule regardless of eval mode -- go-algorand's `block`
/// opcode and `FirstValidTime` pseudo-field are both `modeAny`, backed by
/// the same narrow `LedgerForSignature`/`SigLedger` interface in either
/// mode.
pub fn check_available_round(
    round: u64,
    first_valid: u64,
    last_valid: u64,
    max_txn_life: u64,
) -> Result<u64, AlgoError> {
    let first_avail = last_valid
        .saturating_sub(max_txn_life)
        .saturating_sub(1)
        .max(1);
    let last_avail = first_valid.saturating_sub(1);
    if first_avail > round || round > last_avail {
        return Err(AlgoError::Avm {
            message: format!(
                "round {round} is not available. It's outside [{first_avail}-{last_avail}]"
            ),
        });
    }
    Ok(round)
}
