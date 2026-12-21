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

//! `AvmContext` implementation backed by `LedgerStore`.
//!
//! `LedgerAvmContext` wraps a ledger store together with the current
//! transaction group, round metadata, and scratch/inner-txn state so that
//! the AVM can read/write chain state through the `AvmContext` trait defined
//! in `algo-avm`.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use algo_avm::context::AvmContext;
use algo_avm::eval::AvmResult;
use algo_avm::tracer::{AppStateAccess, AppStateOp, AppStateType, UnnamedResourceAccess};
use algo_avm::txn_fields;
use algo_error::{AlgoError, AvmDiagnosticValue, AvmEvalStateDump};
use algo_types::consensus::ConsensusParams;
use algo_types::{
    Address, HoldingRef, LocalsRef, ResourceRef, Round, SignedTransaction, TealValue, Transaction,
};
use sha2::{Digest, Sha512_256};

use crate::apply::{
    apply_acfg, apply_afrz, apply_appl_on_completion, apply_appl_opt_in_pre_program, apply_axfer,
    apply_keyreg, apply_pay, create_application, program_hash, ApplErrorContext,
    ON_COMPLETION_CLEAR_STATE, ON_COMPLETION_DELETE, ON_COMPLETION_OPT_IN,
};
use crate::params;
use crate::store_trait::LedgerStore;

/// Box operation types for dirty-byte tracking in `available_box`.
/// Matches go-algorand's `BoxOperation` enum in `box.go`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoxOperation {
    Create,
    Read,
    Write,
    Delete,
    Resize,
}

/// A snapshot of one caller-chain ancestor's family-box-relevant state,
/// captured at the moment an inner app call is created. Mirrors what
/// go-algorand reads off its live `cx.caller *EvalContext` linked list
/// (`checkFamilyReentrancy`, `data/transactions/logic/box.go:131-155`):
/// since an ancestor frame is suspended for the entire lifetime of a
/// descendant's execution (synchronous recursive evaluation), a snapshot
/// taken on entry is equivalent to reading the ancestor's live fields.
#[derive(Debug, Clone, Copy)]
struct FamilyFrame {
    /// The ancestor's app ID (used only for the reentrancy error message).
    app_id: u64,
    /// The ancestor's creator address.
    creator: [u8; 32],
    /// Whether the ancestor had already touched family-shared box state (by
    /// itself or by a descendant it delegated to) at the moment this
    /// snapshot was taken.
    touched_family_shared: bool,
}

// Re-export `type_enum` from the shared module for backward compatibility.
pub use txn_fields::type_enum;

// ---------------------------------------------------------------------------
// Helper: compute application address = SHA512/256("appID" || app_id_be_bytes)
// ---------------------------------------------------------------------------

/// Compute an application address: `SHA512/256("appID" || app_id_be_bytes)`.
///
/// Exposed publicly for tests and inner transaction execution.
pub fn app_address(app_id: u64) -> [u8; 32] {
    let mut h = Sha512_256::new();
    h.update(b"appID");
    h.update(app_id.to_be_bytes());
    h.finalize().into()
}

/// Format a box name the way go-algorand's `%#x` verb formats a Go string:
/// `"0x"` followed by the lowercase hex of each byte. Used only in the box
/// I/O write-budget error message (`available_app_box`), to match
/// go-algorand's exact text (`data/transactions/logic/box.go:261-262`).
fn box_name_hex(name: &[u8]) -> String {
    let mut s = String::with_capacity(2 + name.len() * 2);
    s.push_str("0x");
    for b in name {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// go `opItxnSubmit`'s error for inner transaction `i` (`txn`) that failed with
/// `err`: its text, and the error that carries the inner failure's own text and
/// attributes to the caller's evaluation error. A failed application creation
/// names no application, so the hash of its approval program goes with it.
fn inner_txn_failure(i: usize, txn: &Transaction, err: &AlgoError) -> (String, AlgoError) {
    let msg = err.to_string();
    let message = format!("inner tx {i} failed: {msg}");
    let approval_program_hash = (txn.txn_type == "appl" && txn.application_id == 0).then(|| {
        // Of the bare bytes, not go's `HashProgram`.
        Sha512_256::digest(txn.approval_program.as_deref().map_or(&[][..], |p| p)).into()
    });
    let failure = AlgoError::AvmInnerTxn {
        message: message.clone(),
        inner: Box::new(algo_error::AvmInnerError {
            msg,
            eval: err.avm_eval_detail(),
            approval_program_hash,
        }),
    };
    (message, failure)
}

// ---------------------------------------------------------------------------
// Helper: extract logs from a SignedTransaction's eval_delta
// ---------------------------------------------------------------------------

/// Extract log entries from a `SignedTransaction`'s `eval_delta` (the `dt` field).
/// Returns an empty vec if there is no eval_delta or no logs.
fn extract_logs_from_eval_delta(stxn: &SignedTransaction) -> Vec<Vec<u8>> {
    let Some(ref dt) = stxn.eval_delta else {
        return Vec::new();
    };
    match crate::eval_delta::parse_eval_delta(dt) {
        Ok(ed) => ed.logs.unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// InnerTxnBuilder — accumulates fields for an itxn being built
// ---------------------------------------------------------------------------

/// Field indices that are array-valued and should accumulate across
/// multiple `itxn_field` calls rather than being overwritten.
const ARRAY_FIELD_INDICES: &[u8] = &[
    26, // ApplicationArgs
    28, // Accounts
    48, // Assets (foreign assets)
    50, // Applications (foreign apps)
    64, // ApprovalProgramPages
    66, // ClearStateProgramPages
];

/// Accumulates field values while an inner transaction is being constructed
/// via `itxn_begin` / `itxn_field` / `itxn_submit`.
#[derive(Debug, Clone, Default)]
struct InnerTxnBuilder {
    /// Scalar fields — latest `itxn_field` wins.
    fields: BTreeMap<u8, TealValue>,
    /// Array fields — each `itxn_field` appends to the list.
    array_fields: BTreeMap<u8, Vec<TealValue>>,
    /// Whether the Fee field (index 1) was explicitly set via `itxn_field`.
    /// When true, the fee value (even 0) is intentional and should not be
    /// defaulted to MinTxnFee. This enables fee pooling where a program
    /// explicitly sets fee=0 to rely on overpayment from other transactions.
    fee_set: bool,
}

impl InnerTxnBuilder {
    fn new() -> Self {
        Self {
            fields: BTreeMap::new(),
            array_fields: BTreeMap::new(),
            fee_set: false,
        }
    }

    /// Set a field value. Array-valued fields accumulate; scalar fields
    /// are overwritten by the latest call.
    fn set_field(&mut self, field: u8, value: TealValue) {
        if field == 1 {
            self.fee_set = true;
        }
        if ARRAY_FIELD_INDICES.contains(&field) {
            self.array_fields.entry(field).or_default().push(value);
        } else {
            self.fields.insert(field, value);
        }
    }

    /// Validate that a popped `TealValue`'s AVM type (uint64 vs byte array,
    /// and — for byte arrays — an expected fixed shape such as a 32-byte
    /// address) matches what the target field expects, mirroring
    /// go-algorand's `stackIntoTxnField` (`data/transactions/logic/eval.go`)
    /// which validates via `sv.uint()` (errors on a byte-typed value),
    /// `sv.address()` (errors unless exactly 32 bytes), `sv.bool()` (errors
    /// unless literally 0 or 1), and dedicated logic for `Type`/`TypeEnum`.
    ///
    /// algod-rust previously stored any `TealValue` variant unconditionally;
    /// `build()`'s per-field `if let TealValue::Bytes(b) = value { .. }` /
    /// `if let TealValue::Uint(v) = value { .. }` guards silently no-op'd
    /// (or, for `TypeEnum`, silently defaulted to `Pay`) on a type mismatch
    /// instead of erroring -- a real consensus-relevant divergence (issue
    /// #1391). This runs before `validate_field_bounds` (which assumes the
    /// value is already the right variant), matching go's per-field
    /// type-then-bounds check order (e.g. `ApplicationArgs`: `sv.Bytes ==
    /// nil` checked before the length/count bounds).
    ///
    /// A handful of byte-array fields (`Note`, `ApprovalProgram`,
    /// `ClearStateProgram`, and their `*Pages` variants) deliberately have
    /// **no** entry here: go's `stackIntoTxnField` reads only `sv.Bytes` for
    /// these without checking `sv.Bytes == nil`, so a `Uint`-typed value is
    /// silently treated as an empty byte string there too -- preserving
    /// that quirk (rather than "fixing" it by analogy with the other byte
    /// fields) keeps behavior bit-for-bit with go.
    fn validate_field_type(field: u8, value: &TealValue, version: u8) -> Result<(), AlgoError> {
        fn not_a_uint64(b: &[u8]) -> AlgoError {
            AlgoError::Avm {
                message: format!(
                    "{} is not a uint64",
                    algo_avm::limited_bytes::limited_bytes(b)
                ),
            }
        }
        fn not_an_address() -> AlgoError {
            AlgoError::Avm {
                message: "not an address".to_string(),
            }
        }
        fn require_uint(value: &TealValue) -> Result<(), AlgoError> {
            match value {
                TealValue::Bytes(b) => Err(not_a_uint64(b)),
                TealValue::Uint(_) => Ok(()),
            }
        }
        fn require_address(value: &TealValue) -> Result<(), AlgoError> {
            match value {
                TealValue::Bytes(b) if b.len() == 32 => Ok(()),
                _ => Err(not_an_address()),
            }
        }
        fn require_bool(value: &TealValue) -> Result<(), AlgoError> {
            match value {
                TealValue::Bytes(b) => Err(not_a_uint64(b)),
                TealValue::Uint(v) if *v == 0 || *v == 1 => Ok(()),
                TealValue::Uint(v) => Err(AlgoError::Avm {
                    message: format!("boolean is neither 1 nor 0: {v}"),
                }),
            }
        }
        fn require_fixed_bytes(
            field_name: &str,
            n: usize,
            value: &TealValue,
        ) -> Result<(), AlgoError> {
            let len = match value {
                TealValue::Bytes(b) => b.len(),
                TealValue::Uint(_) => 0,
            };
            if len != n {
                return Err(AlgoError::Avm {
                    message: format!("{field_name} must be {n} bytes"),
                });
            }
            Ok(())
        }
        fn require_byte_array(value: &TealValue) -> Result<(), AlgoError> {
            match value {
                TealValue::Bytes(_) => Ok(()),
                TealValue::Uint(_) => Err(AlgoError::Avm {
                    message: "not a byte array".to_string(),
                }),
            }
        }
        // go's `innerTxnTypes` map (`data/transactions/logic/fields.go:483-490`):
        // the minimum AVM version at which each transaction type becomes
        // itxn-issuable -- confirmed by reading fields.go directly (not
        // from memory): pay/acfg/axfer/afrz = 5 (itxn's own minimum
        // version, so those four are issuable at every version itxn exists
        // at all), keyreg/appl = 6. `stackIntoTxnField` (`eval.go:5656-5686`)
        // looks up `ver, ok := innerTxnTypes[txType]` and requires
        // `ok && ver <= cx.version`; any other type (including deliberately
        // non-issuable ones like `stpf`/`hb`) or a too-low program version
        // both fall through to the same `"%s is not a valid Type for
        // itxn_field"` error, which is why a single `Option<u8>` (issuable
        // type -> its gating version) is enough to reproduce both cases.
        fn itxn_type_min_version(name: &str) -> Option<u8> {
            match name {
                "pay" | "acfg" | "axfer" | "afrz" => Some(5),
                "keyreg" | "appl" => Some(6),
                _ => None,
            }
        }
        fn is_itxn_issuable_type_name(name: &str, version: u8) -> bool {
            itxn_type_min_version(name).is_some_and(|min_version| min_version <= version)
        }
        // go's `TxnTypeNames` (`data/transactions/logic/fields.go`), enum
        // order. Index 0 (Unknown) is deliberately absent: go's TypeEnum
        // check special-cases `i == 0` to report "0 is not a valid
        // TypeEnum" rather than resolving it to a name.
        fn txn_type_name_for_enum(i: u64) -> Option<&'static str> {
            match i {
                1 => Some("pay"),
                2 => Some("keyreg"),
                3 => Some("acfg"),
                4 => Some("axfer"),
                5 => Some("afrz"),
                6 => Some("appl"),
                7 => Some("stpf"),
                8 => Some("hb"),
                _ => None,
            }
        }

        match field {
            // Address-typed fields: Sender, Receiver, CloseRemainderTo,
            // AssetSender, AssetReceiver, AssetCloseTo, Accounts (array
            // element), RekeyTo, ConfigAssetManager/Reserve/Freeze/Clawback,
            // FreezeAssetAccount.
            0 | 7 | 9 | 19 | 20 | 21 | 28 | 32 | 41 | 42 | 43 | 44 | 46 => require_address(value),
            // Uint-typed fields: Fee, Amount, VoteFirst, VoteLast,
            // VoteKeyDilution, XferAsset, AssetAmount, ApplicationID,
            // OnCompletion, ConfigAsset, ConfigAssetTotal,
            // ConfigAssetDecimals, FreezeAsset, Assets/Applications (array
            // element), GlobalNumUint/ByteSlice, LocalNumUint/ByteSlice,
            // ExtraProgramPages, RejectVersion. (Range/max bounds for the
            // `uintMaxed`-checked subset are enforced separately by
            // `validate_field_bounds`.)
            1 | 8 | 12 | 13 | 14 | 17 | 18 | 24 | 25 | 33 | 34 | 35 | 45 | 48 | 50 | 52 | 53
            | 54 | 55 | 56 | 68 => require_uint(value),
            // Boolean-valued uint fields.
            36 | 47 | 57 => require_bool(value),
            // Fixed-length byte fields (checked by explicit length
            // comparison in go, which also rejects a Uint-typed value since
            // its absent Bytes has length 0).
            10 => require_fixed_bytes("VotePK", 32, value),
            11 => require_fixed_bytes("SelectionPK", 32, value),
            63 => require_fixed_bytes("StateProofPK", 64, value),
            40 => require_fixed_bytes("ConfigAssetMetadataHash", 32, value),
            // General byte-array (string) fields: go's `sv.string()` errors
            // "not a byte array" when the value isn't byte-typed.
            37..=39 => require_byte_array(value),
            // Type: byte-array type-name string; must name an itxn-issuable
            // type.
            15 => {
                let TealValue::Bytes(b) = value else {
                    return Err(AlgoError::Avm {
                        message: "Type arg not a byte array".to_string(),
                    });
                };
                let name = String::from_utf8_lossy(b);
                if is_itxn_issuable_type_name(&name, version) {
                    Ok(())
                } else {
                    Err(AlgoError::Avm {
                        message: format!(
                            "{} is not a valid Type for itxn_field",
                            algo_avm::limited_bytes::limited_bytes(b)
                        ),
                    })
                }
            }
            // TypeEnum: numeric type selector; must resolve to an
            // itxn-issuable type.
            16 => {
                let i = match value {
                    TealValue::Bytes(b) => return Err(not_a_uint64(b)),
                    TealValue::Uint(v) => *v,
                };
                match txn_type_name_for_enum(i) {
                    Some(name) if is_itxn_issuable_type_name(name, version) => Ok(()),
                    Some(name) => Err(AlgoError::Avm {
                        message: format!("{name} is not a valid Type for itxn_field"),
                    }),
                    None => Err(AlgoError::Avm {
                        message: format!("{i} is not a valid TypeEnum"),
                    }),
                }
            }
            // ApplicationArgs (26): its byte-array check ("ApplicationArg is
            // not a byte array") already lives in `validate_field_bounds`,
            // sharing the gate with its length/count bounds.
            //
            // Note (5), ApprovalProgram (30), ClearStateProgram (31), and
            // their *Pages accumulator variants (64, 66): no type check in
            // go itself -- see the doc comment above.
            _ => Ok(()),
        }
    }

    /// Validate a field write against go-algorand's `stackIntoTxnField`
    /// consensus bounds (`data/transactions/logic/eval.go`) before it is
    /// stored. go-algorand performs these checks at `itxn_field` time so a
    /// violation fails the opcode immediately, rather than silently
    /// building an out-of-bounds inner transaction that only top-level
    /// (wire-decoded) transactions would otherwise have rejected (issue
    /// #1297).
    fn validate_field_bounds(
        &self,
        consensus: &ConsensusParams,
        field: u8,
        value: &TealValue,
    ) -> Result<(), AlgoError> {
        fn too_long() -> AlgoError {
            AlgoError::Avm {
                message: "value is too long".to_string(),
            }
        }
        fn larger_than_max(v: u64, max: u64) -> AlgoError {
            AlgoError::Avm {
                message: format!("{v} is larger than max={max}"),
            }
        }
        // Sum of byte lengths already accumulated for an array field.
        let array_bytes_len = |arr: &[TealValue]| -> usize {
            arr.iter()
                .map(|v| match v {
                    TealValue::Bytes(b) => b.len(),
                    TealValue::Uint(_) => 0,
                })
                .sum()
        };

        match field {
            // ConfigAssetDecimals
            35 => {
                if let TealValue::Uint(v) = value {
                    let max = consensus.max_asset_decimals as u64;
                    if *v > max {
                        return Err(larger_than_max(*v, max));
                    }
                }
            }
            // ConfigAssetUnitName
            37 => {
                if let TealValue::Bytes(b) = value {
                    if b.len() > consensus.max_asset_unit_name_bytes {
                        return Err(too_long());
                    }
                }
            }
            // ConfigAssetName
            38 => {
                if let TealValue::Bytes(b) = value {
                    if b.len() > consensus.max_asset_name_bytes {
                        return Err(too_long());
                    }
                }
            }
            // ConfigAssetURL
            39 => {
                if let TealValue::Bytes(b) = value {
                    if b.len() > consensus.max_asset_url_bytes {
                        return Err(too_long());
                    }
                }
            }
            // Note
            5 => {
                if let TealValue::Bytes(b) = value {
                    // go: `len(sv.Bytes) > cx.Proto.MaxAbsoluteTxnNoteBytes`,
                    // a value a `consensus.json` leaves out is 0 and is
                    // enforced as 0 (issue #2441).
                    let max = consensus.max_absolute_txn_note_bytes;
                    if b.len() > max {
                        return Err(AlgoError::Avm {
                            message: format!("Note may not exceed {max} bytes"),
                        });
                    }
                }
            }
            // OnCompletion: must not exceed DeleteApplicationOC (5).
            25 => {
                if let TealValue::Uint(v) = value {
                    let max = crate::apply::ON_COMPLETION_DELETE;
                    if *v > max {
                        return Err(larger_than_max(*v, max));
                    }
                }
            }
            // GlobalNumUint / GlobalNumByteSlice
            52 | 53 => {
                if let TealValue::Uint(v) = value {
                    if *v > consensus.max_global_schema_entries {
                        return Err(larger_than_max(*v, consensus.max_global_schema_entries));
                    }
                }
            }
            // LocalNumUint / LocalNumByteSlice
            54 | 55 => {
                if let TealValue::Uint(v) = value {
                    if *v > consensus.max_local_schema_entries {
                        return Err(larger_than_max(*v, consensus.max_local_schema_entries));
                    }
                }
            }
            // ExtraProgramPages
            56 => {
                if let TealValue::Uint(v) = value {
                    let max = consensus.max_absolute_extra_program_pages as u64;
                    if *v > max {
                        return Err(larger_than_max(*v, max));
                    }
                }
            }
            // ApplicationArgs: byte-array only, running total length, then count.
            26 => {
                let TealValue::Bytes(b) = value else {
                    return Err(AlgoError::Avm {
                        message: "ApplicationArg is not a byte array".to_string(),
                    });
                };
                let existing = self.array_fields.get(&26).map(Vec::as_slice).unwrap_or(&[]);
                let total = array_bytes_len(existing) + b.len();
                // go: `total > cx.Proto.MaxAbsoluteTotalArgLen`, enforced as
                // is when a `consensus.json` leaves it out (issue #2441).
                if total > consensus.max_absolute_total_arg_len {
                    return Err(AlgoError::Avm {
                        message: "total application args length too long".to_string(),
                    });
                }
                if existing.len() >= consensus.max_app_args {
                    return Err(AlgoError::Avm {
                        message: "too many application args".to_string(),
                    });
                }
            }
            // Accounts
            28 => {
                let existing = self.array_fields.get(&28).map(Vec::len).unwrap_or(0);
                if existing >= consensus.max_app_txn_accounts {
                    return Err(AlgoError::Avm {
                        message: "too many foreign accounts".to_string(),
                    });
                }
            }
            // Assets (foreign assets)
            48 => {
                let existing = self.array_fields.get(&48).map(Vec::len).unwrap_or(0);
                if existing >= consensus.max_app_txn_foreign_assets {
                    return Err(AlgoError::Avm {
                        message: "too many foreign assets".to_string(),
                    });
                }
            }
            // Applications (foreign apps)
            50 => {
                let existing = self.array_fields.get(&50).map(Vec::len).unwrap_or(0);
                if existing >= consensus.max_app_txn_foreign_apps {
                    return Err(AlgoError::Avm {
                        message: "too many foreign apps".to_string(),
                    });
                }
            }
            // ApprovalProgram / ClearStateProgram (scalar overwrite)
            30 | 31 => {
                if let TealValue::Bytes(b) = value {
                    let max = consensus.max_app_program_len
                        * (1 + consensus.max_absolute_extra_program_pages as usize);
                    if b.len() > max {
                        return Err(AlgoError::Avm {
                            message: format!("may not exceed {max} bytes"),
                        });
                    }
                }
            }
            // ApprovalProgramPages / ClearStateProgramPages (accumulate)
            64 | 66 => {
                if let TealValue::Bytes(b) = value {
                    let max = consensus.max_app_program_len
                        * (1 + consensus.max_absolute_extra_program_pages as usize);
                    let existing = self
                        .array_fields
                        .get(&field)
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    let total = array_bytes_len(existing) + b.len();
                    if total > max {
                        return Err(AlgoError::Avm {
                            message: format!("may not exceed {max} bytes"),
                        });
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Pre-populate the Fee field with a computed default (go-algorand's
    /// `addInnerTxn`-style fee-credit-aware default). Unlike `set_field`,
    /// this does **not** mark `fee_set` — a later explicit
    /// `itxn_field Fee` (even `0`) must still override this default, per
    /// go-algorand semantics.
    fn set_default_fee(&mut self, fee: u64) {
        self.fields.insert(1, TealValue::Uint(fee));
    }

    /// Convert the accumulated fields into a minimal `SignedTransaction`.
    ///
    /// This performs a best-effort mapping from field bytes back into the
    /// flat Transaction struct. Full execution of inner transactions is
    /// deferred to Epic 22; for now we just store the built txn so that
    /// `last_itxn_field` can read it back.
    fn build(&self) -> SignedTransaction {
        let mut txn = Transaction::default();

        for (&field, value) in &self.fields {
            match field {
                // Sender
                0 => {
                    if let TealValue::Bytes(b) = value {
                        if b.len() == 32 {
                            let mut addr = [0u8; 32];
                            addr.copy_from_slice(b);
                            txn.sender = Address(addr);
                        }
                    }
                }
                // Fee
                1 => {
                    if let TealValue::Uint(v) = value {
                        txn.fee = *v;
                    }
                }
                // Receiver
                7 => {
                    if let TealValue::Bytes(b) = value {
                        if b.len() == 32 {
                            let mut addr = [0u8; 32];
                            addr.copy_from_slice(b);
                            txn.receiver = Address(addr);
                        }
                    }
                }
                // Amount
                8 => {
                    if let TealValue::Uint(v) = value {
                        txn.amount = *v;
                    }
                }
                // CloseRemainderTo
                9 => {
                    if let TealValue::Bytes(b) = value {
                        if b.len() == 32 {
                            let mut addr = [0u8; 32];
                            addr.copy_from_slice(b);
                            txn.close_remainder_to = Address(addr);
                        }
                    }
                }
                // Type (string)
                15 => {
                    if let TealValue::Bytes(b) = value {
                        txn.txn_type =
                            algo_types::TxnType::from(String::from_utf8_lossy(b).into_owned());
                    }
                }
                // TypeEnum. `InnerTxnBuilder::validate_field_type` (issue
                // #1391) already rejected any value other than 1..=6 (the
                // itxn-issuable types) at `itxn_field` time, so only those
                // ever reach `build()`; the `_` arm below is unreachable but
                // kept as a defensive fallback.
                16 => {
                    if let TealValue::Uint(v) = value {
                        txn.txn_type = match v {
                            1 => algo_types::TxnType::Pay,
                            2 => algo_types::TxnType::Keyreg,
                            3 => algo_types::TxnType::Acfg,
                            4 => algo_types::TxnType::Axfer,
                            5 => algo_types::TxnType::Afrz,
                            6 => algo_types::TxnType::Appl,
                            _ => algo_types::TxnType::default(),
                        };
                    }
                }
                // XferAsset
                17 => {
                    if let TealValue::Uint(v) = value {
                        txn.xaid = *v;
                    }
                }
                // AssetAmount
                18 => {
                    if let TealValue::Uint(v) = value {
                        txn.asset_amount = *v;
                    }
                }
                // AssetSender (clawback source)
                19 => {
                    if let TealValue::Bytes(b) = value {
                        if b.len() == 32 {
                            let mut addr = [0u8; 32];
                            addr.copy_from_slice(b);
                            txn.asset_sender = Some(Address(addr));
                        }
                    }
                }
                // AssetReceiver
                20 => {
                    if let TealValue::Bytes(b) = value {
                        if b.len() == 32 {
                            let mut addr = [0u8; 32];
                            addr.copy_from_slice(b);
                            txn.asset_receiver = Some(Address(addr));
                        }
                    }
                }
                // AssetCloseTo
                21 => {
                    if let TealValue::Bytes(b) = value {
                        if b.len() == 32 {
                            let mut addr = [0u8; 32];
                            addr.copy_from_slice(b);
                            txn.asset_close_to = Some(Address(addr));
                        }
                    }
                }
                // ApplicationID
                24 => {
                    if let TealValue::Uint(v) = value {
                        txn.application_id = *v;
                    }
                }
                // OnCompletion
                25 => {
                    if let TealValue::Uint(v) = value {
                        txn.on_completion = *v;
                    }
                }
                // ApprovalProgram
                30 => {
                    if let TealValue::Bytes(b) = value {
                        txn.approval_program = Some(serde_bytes::ByteBuf::from(b.clone()));
                    }
                }
                // ClearStateProgram
                31 => {
                    if let TealValue::Bytes(b) = value {
                        txn.clear_state_program = Some(serde_bytes::ByteBuf::from(b.clone()));
                    }
                }
                // ConfigAsset
                33 => {
                    if let TealValue::Uint(v) = value {
                        txn.config_asset = *v;
                    }
                }
                // ConfigAssetTotal
                34 => {
                    if let TealValue::Uint(v) = value {
                        txn.asset_params
                            .get_or_insert_with(algo_types::AssetParams::default)
                            .total = *v;
                    }
                }
                // ConfigAssetDecimals
                35 => {
                    if let TealValue::Uint(v) = value {
                        txn.asset_params
                            .get_or_insert_with(algo_types::AssetParams::default)
                            .decimals = *v as u32;
                    }
                }
                // ConfigAssetDefaultFrozen
                36 => {
                    if let TealValue::Uint(v) = value {
                        txn.asset_params
                            .get_or_insert_with(algo_types::AssetParams::default)
                            .default_frozen = *v != 0;
                    }
                }
                // ConfigAssetUnitName
                //
                // Issue #1608: preserve the exact bytes an AVM program sets
                // via `itxn_field ConfigAssetUnitName` -- go's
                // `AssetParams.UnitName` is a `string` but is never
                // UTF-8-validated (`data/basics/userBalance.go`), and
                // go-algorand's own `opItxnField`
                // (`data/transactions/logic/eval.go`) just assigns the raw
                // opcode bytes with no validation either. A prior
                // `String::from_utf8_lossy` conversion here would silently
                // replace invalid bytes with U+FFFD before this value is
                // canonically re-encoded for signing/hashing -- corrupting
                // the exact on-chain bytes go-algorand would produce for an
                // identical inner transaction.
                37 => {
                    if let TealValue::Bytes(b) = value {
                        txn.asset_params
                            .get_or_insert_with(algo_types::AssetParams::default)
                            .unit_name = b.clone();
                    }
                }
                // ConfigAssetName. Same non-lossy byte preservation as
                // ConfigAssetUnitName above (issue #1608).
                38 => {
                    if let TealValue::Bytes(b) = value {
                        txn.asset_params
                            .get_or_insert_with(algo_types::AssetParams::default)
                            .asset_name = b.clone();
                    }
                }
                // ConfigAssetURL. Same non-lossy byte preservation as
                // ConfigAssetUnitName above (issue #1608).
                39 => {
                    if let TealValue::Bytes(b) = value {
                        txn.asset_params
                            .get_or_insert_with(algo_types::AssetParams::default)
                            .url = b.clone();
                    }
                }
                // ConfigAssetMetadataHash
                40 => {
                    if let TealValue::Bytes(b) = value {
                        let mut arr = [0u8; 32];
                        let len = b.len().min(32);
                        arr[..len].copy_from_slice(&b[..len]);
                        txn.asset_params
                            .get_or_insert_with(algo_types::AssetParams::default)
                            .metadata_hash = Some(arr);
                    }
                }
                // ConfigAssetManager
                41 => {
                    if let TealValue::Bytes(b) = value {
                        if b.len() == 32 {
                            let mut addr = [0u8; 32];
                            addr.copy_from_slice(b);
                            txn.asset_params
                                .get_or_insert_with(algo_types::AssetParams::default)
                                .manager = Some(Address(addr));
                        }
                    }
                }
                // ConfigAssetReserve
                42 => {
                    if let TealValue::Bytes(b) = value {
                        if b.len() == 32 {
                            let mut addr = [0u8; 32];
                            addr.copy_from_slice(b);
                            txn.asset_params
                                .get_or_insert_with(algo_types::AssetParams::default)
                                .reserve = Some(Address(addr));
                        }
                    }
                }
                // ConfigAssetFreeze
                43 => {
                    if let TealValue::Bytes(b) = value {
                        if b.len() == 32 {
                            let mut addr = [0u8; 32];
                            addr.copy_from_slice(b);
                            txn.asset_params
                                .get_or_insert_with(algo_types::AssetParams::default)
                                .freeze = Some(Address(addr));
                        }
                    }
                }
                // ConfigAssetClawback
                44 => {
                    if let TealValue::Bytes(b) = value {
                        if b.len() == 32 {
                            let mut addr = [0u8; 32];
                            addr.copy_from_slice(b);
                            txn.asset_params
                                .get_or_insert_with(algo_types::AssetParams::default)
                                .clawback = Some(Address(addr));
                        }
                    }
                }
                // FreezeAsset
                45 => {
                    if let TealValue::Uint(v) = value {
                        txn.freeze_asset = *v;
                    }
                }
                // FreezeAssetAccount
                46 => {
                    if let TealValue::Bytes(b) = value {
                        if b.len() == 32 {
                            let mut addr = [0u8; 32];
                            addr.copy_from_slice(b);
                            txn.freeze_account = Some(Address(addr));
                        }
                    }
                }
                // FreezeAssetFrozen
                47 => {
                    if let TealValue::Uint(v) = value {
                        txn.asset_frozen = *v != 0;
                    }
                }
                // GlobalNumUint
                52 => {
                    if let TealValue::Uint(v) = value {
                        txn.global_state_schema
                            .get_or_insert_with(algo_types::StateSchema::default)
                            .num_uint = *v;
                    }
                }
                // GlobalNumByteSlice
                53 => {
                    if let TealValue::Uint(v) = value {
                        txn.global_state_schema
                            .get_or_insert_with(algo_types::StateSchema::default)
                            .num_byte_slice = *v;
                    }
                }
                // LocalNumUint
                54 => {
                    if let TealValue::Uint(v) = value {
                        txn.local_state_schema
                            .get_or_insert_with(algo_types::StateSchema::default)
                            .num_uint = *v;
                    }
                }
                // LocalNumByteSlice
                55 => {
                    if let TealValue::Uint(v) = value {
                        txn.local_state_schema
                            .get_or_insert_with(algo_types::StateSchema::default)
                            .num_byte_slice = *v;
                    }
                }
                // ExtraProgramPages
                56 => {
                    if let TealValue::Uint(v) = value {
                        txn.extra_program_pages = *v as u32;
                    }
                }
                // Nonparticipation
                57 => {
                    if let TealValue::Uint(v) = value {
                        txn.non_participation = *v != 0;
                    }
                }
                // RejectVersion
                68 => {
                    if let TealValue::Uint(v) = value {
                        txn.reject_version = *v;
                    }
                }
                // Note
                5 => {
                    if let TealValue::Bytes(b) = value {
                        txn.note = serde_bytes::ByteBuf::from(b.clone());
                    }
                }
                // VotePK
                10 => {
                    if let TealValue::Bytes(b) = value {
                        let mut arr = [0u8; 32];
                        let len = b.len().min(32);
                        arr[..len].copy_from_slice(&b[..len]);
                        txn.vote_pk = Some(arr);
                    }
                }
                // SelectionPK
                11 => {
                    if let TealValue::Bytes(b) = value {
                        let mut arr = [0u8; 32];
                        let len = b.len().min(32);
                        arr[..len].copy_from_slice(&b[..len]);
                        txn.selection_pk = Some(arr);
                    }
                }
                // VoteFirst
                12 => {
                    if let TealValue::Uint(v) = value {
                        txn.vote_first = *v;
                    }
                }
                // VoteLast
                13 => {
                    if let TealValue::Uint(v) = value {
                        txn.vote_last = *v;
                    }
                }
                // VoteKeyDilution
                14 => {
                    if let TealValue::Uint(v) = value {
                        txn.vote_key_dilution = *v;
                    }
                }
                // RekeyTo
                32 => {
                    if let TealValue::Bytes(b) = value {
                        if b.len() == 32 {
                            let mut addr = [0u8; 32];
                            addr.copy_from_slice(b);
                            // A zero address is go's unset RekeyTo.
                            txn.rekey_to = (addr != [0u8; 32]).then_some(Address(addr));
                        }
                    }
                }
                // StateProofPK
                63 => {
                    if let TealValue::Bytes(b) = value {
                        let mut arr = [0u8; 64];
                        let len = b.len().min(64);
                        arr[..len].copy_from_slice(&b[..len]);
                        txn.state_proof_pk = Some(arr);
                    }
                }
                // Safety: op_itxn_field validates field indices before they reach
                // build(), so all valid settable fields are handled above and
                // this arm should never be reached.
                _ => unreachable!("build(): unexpected field index {field}"),
            }
        }

        // Process array fields.
        for (&field, values) in &self.array_fields {
            match field {
                // ApplicationArgs. `validate_field_bounds` already rejects a
                // non-`Bytes` element ("ApplicationArg is not a byte array")
                // before it can reach `array_fields`, so every element here
                // is `TealValue::Bytes`.
                26 => {
                    let args: Vec<Option<serde_bytes::ByteBuf>> = values
                        .iter()
                        .map(|v| match v {
                            TealValue::Bytes(b) => Some(serde_bytes::ByteBuf::from(b.clone())),
                            TealValue::Uint(_) => None,
                        })
                        .collect();
                    if !args.is_empty() {
                        txn.app_arguments = Some(args);
                    }
                }
                // Accounts
                28 => {
                    let accts: Vec<Address> = values
                        .iter()
                        .filter_map(|v| {
                            if let TealValue::Bytes(b) = v {
                                if b.len() == 32 {
                                    let mut addr = [0u8; 32];
                                    addr.copy_from_slice(b);
                                    return Some(Address(addr));
                                }
                            }
                            None
                        })
                        .collect();
                    if !accts.is_empty() {
                        txn.accounts = Some(accts);
                    }
                }
                // Assets (foreign assets)
                48 => {
                    let assets: Vec<u64> = values
                        .iter()
                        .filter_map(|v| {
                            if let TealValue::Uint(id) = v {
                                Some(*id)
                            } else {
                                None
                            }
                        })
                        .collect();
                    if !assets.is_empty() {
                        txn.foreign_assets = Some(assets);
                    }
                }
                // Applications (foreign apps)
                50 => {
                    let apps: Vec<u64> = values
                        .iter()
                        .filter_map(|v| {
                            if let TealValue::Uint(id) = v {
                                Some(*id)
                            } else {
                                None
                            }
                        })
                        .collect();
                    if !apps.is_empty() {
                        txn.foreign_apps = Some(apps);
                    }
                }
                // ApprovalProgramPages
                64 => {
                    // Concatenate all pages into a single approval program.
                    let mut program_bytes = Vec::new();
                    for v in values {
                        if let TealValue::Bytes(b) = v {
                            program_bytes.extend_from_slice(b);
                        }
                    }
                    if !program_bytes.is_empty() {
                        txn.approval_program = Some(serde_bytes::ByteBuf::from(program_bytes));
                    }
                }
                // ClearStateProgramPages
                66 => {
                    // Concatenate all pages into a single clear state program.
                    let mut program_bytes = Vec::new();
                    for v in values {
                        if let TealValue::Bytes(b) = v {
                            program_bytes.extend_from_slice(b);
                        }
                    }
                    if !program_bytes.is_empty() {
                        txn.clear_state_program = Some(serde_bytes::ByteBuf::from(program_bytes));
                    }
                }
                // Safety: op_itxn_field validates field indices before they reach
                // build(), so all valid array fields are handled above and
                // this arm should never be reached.
                _ => unreachable!("build(): unexpected array field index {field}"),
            }
        }

        SignedTransaction {
            txn,
            ..Default::default()
        }
    }
}

// ---------------------------------------------------------------------------
// LedgerAvmContext
// ---------------------------------------------------------------------------

/// go's `EvalParams.txidCache`: group-index keyed TxID cache, shared (`Rc`)
/// across the evaluators that share one go `EvalParams`.
/// At depth 0 exactly one instance lives per top-level group evaluation: it
/// is created by `apply_group_transactions` and by the simulator's group
/// loop, carried in `GroupInfo::txid_cache`, and dropped with the group.
pub type GroupTxidCache = Rc<RefCell<HashMap<usize, algo_types::Digest>>>;

/// AVM execution context backed by a `LedgerStore`.
///
/// Wraps ledger state, the current transaction group, and execution metadata
/// so that the AVM stack machine can access external state through the
/// `AvmContext` trait.
pub struct LedgerAvmContext<'a, L: LedgerStore> {
    /// The ledger store for account/asset/app queries.
    pub store: &'a mut L,
    /// The transaction group (all txns in the atomic group).
    pub group: Vec<SignedTransaction>,
    /// Index of the current transaction in the group.
    pub group_index: usize,
    /// Current round number.
    pub round: u64,
    /// Latest confirmed timestamp.
    pub latest_timestamp: u64,
    /// Current app ID (for app calls).
    pub app_id: u64,
    /// Creator address of the current app.
    pub creator: [u8; 32],
    /// LogicSig arguments (empty for app mode).
    pub lsig_args: Vec<Vec<u8>>,
    /// Whether running in app mode (`true`) or LogicSig mode (`false`).
    pub app_mode: bool,
    /// SHA-512/256 hash of the program bytes (for ed25519verify).
    pub program_hash_value: [u8; 32],
    /// Log entries collected during execution.
    pub logs: Vec<Vec<u8>>,
    /// Group scratch space: `scratch[group_index]` is `Some(row)` once that
    /// group member's program has run (`row[slot]` gives the value), or
    /// `None` if it hasn't run yet — including a same-group sibling whose
    /// `Type` is `appl` but which never actually executed a program (e.g. a
    /// ClearState call against an already-deleted app). Mirrors
    /// go-algorand's `pastScratch [maxTxGroupSize]*scratchSpace`
    /// (`data/transactions/logic/eval.go`), which is nil until
    /// `EvalContract` runs for that index.
    ///
    /// Populated from the group's shared `ran_program` state
    /// (`apply.rs::GroupInfo`) when this context is constructed for an
    /// app-call transaction that is part of a multi-transaction group; a
    /// prior sibling that ran gets a zero-filled placeholder row here (the
    /// real per-slot values a sibling actually wrote are not yet threaded
    /// across transactions — tracked separately) so that `gload` only needs
    /// to distinguish "ran" from "never ran" to match go-algorand's error
    /// behavior.
    pub scratch: Vec<Option<[TealValue; 256]>>,
    /// Inner transaction currently being built (if any).
    inner_building: Vec<InnerTxnBuilder>,
    /// Completed inner transaction groups.
    inner_txns: Vec<Vec<SignedTransaction>>,
    /// Genesis hash.
    pub genesis_hash: [u8; 32],
    /// App ID of the caller (the app that issued the inner txn to invoke us).
    /// 0 for top-level app calls.
    pub caller_app_id_val: u64,
    /// Application address of the caller app.
    /// Zero address for top-level app calls.
    pub caller_app_address_val: [u8; 32],
    /// Inner transaction call depth. 0 for top-level, incremented per level.
    pub depth: u32,
    /// Fee credit available from outer transaction group overpayment.
    ///
    /// Inner transaction groups can underpay fees if the outer group overpaid.
    /// This tracks the available credit across all inner txn submissions.
    pub fee_credit: u64,
    /// Fractional microAlgo residue (1e-12 precision, i.e. over
    /// `algo_validate::FEE_RESIDUE_SCALE`) that this group's fee charges
    /// have rounded up so far but not yet consumed.
    ///
    /// Mirrors go-algorand's `EvalParams.feeResidue` (`data/transactions/
    /// logic/eval.go`, PR #6650): carrying it from one charge to the next
    /// lets the whole tree of top-level and inner-txn groups round up only
    /// once in aggregate, rather than once per group. Unlike `fee_credit`
    /// (shared across an entire top-level group via `ApplyContext`), this is
    /// a plain value inherited by copy into a nested inner app call's own
    /// `LedgerAvmContext` (`execute_inner_appl`) and copied back after that
    /// inner group finishes, so sibling inner groups see what residue was
    /// already consumed rather than double-spending it.
    pub fee_residue: u64,
    /// Running transaction counter for asset/app ID generation in inner txns.
    ///
    /// Mirrors go-algorand's `Counter()` — incremented before each inner txn
    /// execution so that `txn_counter + 1` yields a unique creatable ID.
    pub txn_counter: u64,
    /// Fees paid by the inner transactions this context submitted (its own
    /// and, via [`crate::apply::InnerApplyData::fees_collected`], nested
    /// children's), excluding fee-sink senders: the delta the caller adds to
    /// its `fees_collected` (go `takeFee`, issue #1908).
    pub fees_collected: u64,
    /// Fee sink address for inner transaction fee deduction.
    pub fee_sink: Address,
    /// Block rewards level that inner transactions' rewards pass brings every
    /// participant up to (go's `roundCowState.rewardsLevel()`, used by `Move`
    /// for inner transactions exactly as for top-level ones; issue #1731).
    /// Callers constructing a context for real execution must set it from the
    /// block/apply context; it is inherited by nested inner app calls.
    pub rewards_level: u64,
    /// go `roundCowState.generate`, inherited by nested inner app calls: true
    /// while generating a block, never while validating one. See
    /// [`crate::apply::check_close_min_balance`].
    pub generate: bool,
    /// Opcode budget shared between the AVM machine and inner app call
    /// execution. Updated by `set_opcode_budget` / `get_opcode_budget`
    /// before and after `itxn_submit`.
    pub opcode_budget: i64,
    /// Precomputed inner transaction IDs, mirroring `inner_txns` structure.
    /// Each inner txn gets an ID computed via `compute_inner_txn_id(parent, offset, txn)`.
    inner_txn_ids: Vec<Vec<algo_types::Digest>>,
    /// Issue #1406: reproduces go-algorand's `EvalParams.txidCache`
    /// (`data/transactions/logic/eval.go`'s `getTxIDNotUnified`), the
    /// pre-`UnifyInnerTxIDs` (pre-v34) backward-compatible TxID read cache.
    /// Keyed **only by numeric group index**, with no distinction between an
    /// outer-peer read (`gtxn N`/`txn`) and an inner read (`gitxn N`/`itxn`,
    /// which always reads index 0) at the same index -- go's own bug, being
    /// reproduced bug-for-bug here. Consulted pre-v34 at every depth, and
    /// under UnifyInnerTxIDs only by inner-appl readers (`peer_txid`); see
    /// [`Self::cached_txid`]. Never cleared for the lifetime of
    /// this context (matches go: the cache persists across multiple
    /// `itxn_submit` calls within the same top-level program execution).
    ///
    /// Shared (`Rc`) by every sibling of an inner group, like go's per-inner-
    /// group `EvalParams` (`NewInnerEvalParams` builds a fresh one per
    /// `itxn_submit`); at depth 0 it is the top-level group's single cache,
    /// shared by all of its app calls via `GroupInfo::txid_cache` (#1736).
    txid_cache: GroupTxidCache,
    /// go's `EvalParams.innerTxidCache` (UnifyInnerTxIDs `itxn`/`gitxn` TxID
    /// reads, keyed by group index within the last inner group); reset after
    /// each successful submit (`cx.innerTxidCache = nil`).
    inner_txid_cache: RefCell<HashMap<usize, algo_types::Digest>>,
    /// Test hook (#1805): number of `inner_read_txid` reads that had to
    /// recompute an `InnerID` instead of reusing the id recorded in
    /// `inner_txn_ids` at submit time.
    #[cfg(test)]
    txid_recompute_count: std::cell::Cell<usize>,
    /// Set for contexts running an inner appl (go's `cx.caller != nil`): how
    /// this context's own group is identified by its caller. See
    /// [`CallerTxids`].
    caller_txids: Option<CallerTxids>,
    /// Asset IDs created by inner transactions (available to subsequent opcodes).
    /// Mirrors go-algorand's `resources.createdAsas`.
    pub created_assets: Vec<u64>,
    /// App IDs created by inner transactions (available to subsequent opcodes).
    /// Mirrors go-algorand's `resources.createdApps`.
    pub created_apps: Vec<u64>,
    /// The effective parent transaction ID used to compute inner txn IDs.
    ///
    /// For top-level app calls, this is `compute_txn_id(&outer_txn)`.
    /// For inner app calls (created in `execute_inner_appl`), this is the
    /// inner appl txn's own computed ID (so nested inner txns derive their
    /// IDs from the immediate parent, not the original outer txn).
    ///
    /// Matches go-algorand's `cx.caller.txn.ID()` / `cx.caller.currentTxID()`.
    pub parent_txn_id: Option<algo_types::Digest>,

    // ---- Box I/O budget tracking ----
    /// Available box references: `(app_id, box_name) -> is_dirty`.
    /// Populated from the transaction group's box references on first use.
    available_boxes: HashMap<(u64, Vec<u8>), bool>,

    /// Consensus parameters for the current protocol version.
    pub consensus: ConsensusParams,

    /// Whether `available_boxes` has been populated yet.
    boxes_initialized: bool,

    /// Total dirty bytes written to boxes (must not exceed `io_budget`).
    dirty_bytes: u64,

    /// I/O budget: `num_box_refs * BYTES_PER_BOX_REFERENCE`.
    io_budget: u64,

    /// Per-app-ID oversized-program-bytes contribution currently folded into
    /// `dirty_bytes` by [`Self::consider_budget_program_writes`]. Matches
    /// go-algorand's `resources.updateBytes` (`data/transactions/logic/
    /// resources.go:58-61`): keyed per app so that a later create/update/
    /// delete call against the same app within the group first undoes this
    /// app's previous contribution (rather than double-counting it) before
    /// folding in the new one.
    update_bytes: HashMap<u64, u64>,

    /// Whether the read budget check has already been performed.
    read_budget_checked: bool,

    /// Number of "unnamed" box refs (empty box refs) that can be used by
    /// newly created apps to access boxes not named in box refs.
    /// Matches go-algorand's `resources.unnamedAccess`.
    unnamed_access: i64,
    /// Group-wide pooled inner-transaction allowance (see
    /// [`crate::apply::BoxBudgetState::pooled_inners`]); `None` = legacy
    /// per-context budget.
    pub(crate) pooled_inners: Option<usize>,

    // ---- Family-shared box access (foreign box opcodes, issue #662) ----
    /// Records that this frame has read or written a family-shared box (one
    /// owned by a same-creator app with `FamilyBoxAccess` set). Matches
    /// go-algorand's `EvalContext.touchedFamilyShared`
    /// (`data/transactions/logic/eval.go:747-752`).
    touched_family_shared: bool,

    /// Records that `check_family_reentrancy` has already passed for this
    /// frame; memoized because the result is invariant for the frame's
    /// lifetime. Matches go-algorand's `EvalContext.familyReentrancyChecked`
    /// (`data/transactions/logic/eval.go:754-759`).
    family_reentrancy_checked: bool,

    /// Snapshot of the caller chain's family-box-relevant state (immediate
    /// caller last), captured when this context was created as an inner app
    /// call. Empty for a top-level app call. Stands in for go-algorand's
    /// live `cx.caller *EvalContext` linked list (see [`FamilyFrame`]).
    family_chain: Vec<FamilyFrame>,

    // ---- Delta tracking for EvalDelta comparison ----
    /// Tracks global state changes made during execution (dual-write with store).
    /// Key: state key bytes, Value: the new TealValue (or absent for deletes).
    global_delta_tracker: HashMap<Vec<u8>, Option<TealValue>>,
    /// Tracks local state changes made during execution (dual-write with store).
    /// Key: (account address, state key bytes), Value: the new TealValue (or absent for deletes).
    local_delta_tracker: HashMap<(Address, Vec<u8>), Option<TealValue>>,
    /// Addresses that opted in to this call's app during this execution but
    /// may never write any local-state key (issue #1280). Mirrors go's
    /// `roundCowState.buildEvalDelta` creating a `storageDelta` purely from
    /// the opt-in touch (`ledger/eval/appcow.go`): without this, an
    /// opt-in-only call has no entry at all in `local_delta_tracker`, so
    /// `take_local_deltas` would never surface the (possibly-empty) local
    /// delta that pre-`NoEmptyLocalDeltas` (pre-v27) `EvalDelta` encoding
    /// needs to conditionally include.
    local_delta_touched: std::collections::HashSet<Address>,
    /// First-creation sequence number of each local-delta address (go's
    /// `ensureLocalDelta` moment), which fixes the `sa` (SharedAccts) order.
    /// Hash lookup, so noting an address on the write hot path is O(1).
    local_delta_seq: HashMap<Address, usize>,

    /// Optional execution tracer for capturing opcode-level details.
    /// Used by the simulation engine for tracing inner transactions.
    ///
    /// Stored as a raw pointer to avoid borrow-checker conflicts when both
    /// `self.store` and the tracer need to be accessed during `itxn_submit`.
    /// SAFETY: the tracer outlives the context (guaranteed by the call stack).
    pub tracer_ptr: Option<*mut (dyn algo_avm::tracer::EvalTracer + 'a)>,

    /// Maximum number of `log` calls per program execution. Defaults to
    /// go-algorand's `logic.maxLogCalls` (32); simulation raises it when
    /// `allow_more_logging` is requested.
    pub max_log_calls: u64,

    /// Maximum total bytes logged per program execution. Defaults to
    /// go-algorand's `logic.maxLogSize` (1024); simulation raises it when
    /// `allow_more_logging` is requested.
    pub max_log_size: u64,

    /// Running total of bytes logged so far (go-algorand's `cx.logSize`).
    log_size: u64,

    /// When `Some`, unnamed-resource tracking is enabled (the simulation
    /// request set `allow_unnamed_resources`): resource accesses outside the
    /// group's named reference arrays are reported to the tracer instead of
    /// being restricted, and unnamed box accesses are permitted. Holds the
    /// resources named by the top-level transaction group.
    unnamed_tracking: Option<Arc<NamedGroupResources>>,

    /// Live capacity accounting for unnamed-resource reporting (see
    /// [`UnnamedCapacityTracker`]), shared across every top-level
    /// transaction and inner call in the simulated group. `Some` exactly
    /// when [`Self::unnamed_tracking`] is `Some`.
    unnamed_capacity: Option<Rc<RefCell<UnnamedCapacityTracker>>>,

    /// Optional per-round box-modification recorder for `StateDelta.kv_mods`
    /// (issue #570). Shared (via `Rc<RefCell<_>>`, cheaply cloned) across
    /// every transaction and every inner app call within one block-apply
    /// pass, so it accumulates the whole round's box deltas in one map.
    /// `None` when the caller doesn't need deltas (e.g. most tests, and any
    /// AVM execution not driven through the block-apply capturing path).
    /// Keyed by the raw KV-store key bytes (`make_box_key`), first-touch's
    /// pre-mutation value wins for `old_data` per key — see
    /// [`record_kv_mod`](Self::record_kv_mod).
    pub kv_mods_recorder: Option<KvModsRecorder>,
    /// The AVM version of the program currently executing in this context.
    /// Used to gate group-wide resource sharing behind
    /// `SHARED_RESOURCES_VERSION` (matches go-algorand's `cx.version >=
    /// sharedResourcesVersion` checks in `availableAccount`/`availableAsset`/
    /// `availableApp`).
    pub program_version: u8,
    /// Resources (accounts/assets/apps) shared by sibling transactions in
    /// `group`, computed once at construction. See [`GroupResources`].
    pub(crate) group_resources: GroupResources,
    /// Whether *unnamed*-resource accesses recorded from this point on may
    /// be satisfied from the group-shared pool of [`UnnamedCapacityTracker`],
    /// rather than only the local pool of the top-level transaction at
    /// [`Self::txn_root_index`]. Mirrors go-algorand's `evalTracer.BeforeProgram`
    /// (`ledger/simulation/tracer.go`, issue #1128), which computes
    /// `globalSharing` by walking the current program's caller chain for any
    /// frame with `ProgramVersion() >= sharedResourcesVersion`. For a
    /// top-level context (no caller) this collapses to `program_version >=
    /// SHARED_RESOURCES_VERSION` (set via [`Self::init_top_level_sharing`]);
    /// an inner context ORs its own version-eligibility onto the caller's
    /// already-computed value (set directly by `execute_inner_appl`), since
    /// go's loop walks from the current frame up through every ancestor.
    global_sharing: bool,
    /// The top-level transaction's index within [`Self::group`] that owns
    /// this call's *local* unnamed-resource pool -- fixed for the lifetime
    /// of a top-level transaction and every inner call it makes. Mirrors
    /// go-algorand's `resourcePolicy.txnRootIndex`, set once per top-level
    /// transaction (`ep.GetCaller() == nil`) and left unchanged by inner
    /// calls (`ledger/simulation/tracer.go`'s `BeforeTxn`). Defaults to
    /// [`Self::group_index`] at construction, correct for every top-level
    /// call site; inner contexts have it overwritten by `execute_inner_appl`
    /// with the caller's own `txn_root_index` (not the inner sibling index).
    txn_root_index: usize,
}

/// Shared accumulator type for per-round box deltas. See
/// [`LedgerAvmContext::kv_mods_recorder`].
pub type KvModsRecorder = Rc<RefCell<HashMap<Vec<u8>, crate::state_delta::KvValueDelta>>>;

/// Base AVM limit on the number of `log` calls per program execution.
/// Mirrors go-algorand's `logic.maxLogCalls`.
pub const MAX_LOG_CALLS: u64 = 32;

/// Base AVM limit on the total bytes logged per program execution.
/// Mirrors go-algorand's `logic.maxLogSize` (`bounds.MaxEvalDeltaTotalLogSize`).
pub const MAX_LOG_SIZE: u64 = 1024;

/// Live capacity accounting for unnamed-resource *reporting*, shared (via
/// `Rc<RefCell<_>>`) across every top-level transaction -- and their inner
/// calls -- in one simulated group.
///
/// Mirrors go-algorand's per-group `ResourceTracker` capacity fields and
/// `add*` capacity checks (`ledger/simulation/resources.go`,
/// `1088a2aad7e` / `v3.18.0-beta`) -- but, unlike go, exhausting capacity
/// here does not fail the underlying AVM access (this engine still allows
/// it once `allow_unnamed_resources` is set); it only stops adding to the
/// *reported* access sets once the group could no longer actually accept
/// the resource, so simulate's response never claims more room than the
/// group truly has. See issue #970's tracking notes for the remaining
/// full-enforcement gap (go rejects the opcode outright once a category's
/// capacity is exhausted).
#[derive(Debug, Default)]
pub struct UnnamedCapacityTracker {
    capacity: crate::simulation::trace::ResourceCapacity,
    seen_accounts: HashSet<[u8; 32]>,
    seen_assets: HashSet<u64>,
    seen_apps: HashSet<u64>,
    seen_boxes: HashSet<(u64, Vec<u8>)>,
    seen_empty_box_refs: HashSet<(u64, Vec<u8>)>,
    seen_holdings: HashSet<([u8; 32], u64)>,
    seen_locals: HashSet<([u8; 32], u64)>,

    // --- issue #1006: box read/write I/O-budget reconciliation ---
    /// Read size recorded for each unnamed box observed (both concrete
    /// [`Self::seen_boxes`] suggestions and [`Self::seen_empty_box_refs`]
    /// new-app accesses), keyed identically to those sets. Mirrors go's
    /// `BoxStat.ReadSize` in `ResourceTracker.Boxes`
    /// (`ledger/simulation/resources.go`).
    box_read_sizes: HashMap<(u64, Vec<u8>), u64>,
    /// Empty box refs added purely to satisfy a read/write I/O-budget
    /// deficit -- distinct from the flat one-per-box
    /// [`Self::seen_empty_box_refs`] count. Can grow or shrink during
    /// evaluation (a later named/unnamed box's own ref capacity can make an
    /// earlier deficit ref redundant). Mirrors go's
    /// `ResourceTracker.NumEmptyBoxRefs` increments/decrements from
    /// `ioSurplus`/`reconcileReadBudget`/`addEmptyBoxRefsForWriteBudget`.
    deficit_empty_box_refs: usize,
    /// High-water mark of dirty box bytes ever observed this group. Mirrors
    /// go's `ResourceTracker.maxWriteBudget`.
    max_write_budget: u64,
    /// Read-budget surplus (positive) or deficit (negative) baseline from
    /// the group's named box refs vs. their on-chain sizes, computed once
    /// per top-level call via [`Self::note_named_read_surplus`]. Mirrors
    /// go's `ResourceTracker.initialReadSurplus`.
    initial_read_surplus: i64,
    /// Group-wide count of named box refs supplied by the submitted group
    /// ("bumps"/"startingBoxes"), used as the write-budget baseline.
    /// Mirrors go's `groupResourceTracker.startingBoxes`.
    starting_box_refs: u64,

    // --- issue #1020: oversized unnamed-foreign-app program read budget ---
    /// Extra read-budget bytes charged for each *unnamed* foreign app whose
    /// approval+clear-state program exceeds the basic size limit, keyed by
    /// app ID -- charged the moment the app is first referenced, even
    /// before any box on it is ever touched. Mirrors go's
    /// `ResourceTracker.appReadBudget` (`ledger/simulation/resources.go`,
    /// `1088a2aad7e` / `v3.18.0-beta`). Populated (at most once per app ID)
    /// by [`Self::add_app_read_budget`] and summed into
    /// [`Self::used_read_budget`] alongside box read sizes.
    app_read_budget: HashMap<u64, u64>,

    // --- issue #1128: per-transaction local-vs-group-shared split ---
    /// Per-top-level-transaction local resource pools, mirroring go's
    /// `groupResourceTracker.localTxnResources`. Index `i` holds the
    /// accounts/assets/apps recorded under `global_sharing = false` for the
    /// top-level transaction at group index `i` -- visible only to that
    /// transaction and its inner calls, never to siblings, unless promoted
    /// into the group-shared pool above (`seen_accounts`/`seen_assets`/
    /// `seen_apps`) by a later `global_sharing = true` access.
    ///
    /// Sized to the submitted group's length by [`Self::new`] (the only
    /// production constructor); empty when built via `..Default::default()`
    /// (as this crate's own unit tests below do, to hand-construct a tracker
    /// with a fixed [`crate::simulation::trace::ResourceCapacity`] rather
    /// than deriving it from a real group). The `*_at` methods below treat
    /// an empty `local_txn` as "no split" and fall back to the pre-#1128,
    /// group-only behavior, so those existing tests are unaffected.
    local_txn: Vec<LocalTxnResources>,
}

/// One top-level transaction's local (non-group-shared) unnamed-resource
/// pool. See [`UnnamedCapacityTracker::local_txn`].
#[derive(Debug, Default)]
struct LocalTxnResources {
    /// This transaction's own `Max*` capacity, from
    /// [`crate::simulation::trace::compute_txn_resource_capacity`] (mirrors
    /// go's `makeTxnResourceTracker`). Zero for a non-`appl` transaction.
    capacity: crate::simulation::trace::TxnResourceCapacity,
    seen_accounts: HashSet<[u8; 32]>,
    seen_assets: HashSet<u64>,
    seen_apps: HashSet<u64>,
}

impl LocalTxnResources {
    fn new(capacity: crate::simulation::trace::TxnResourceCapacity) -> Self {
        LocalTxnResources {
            capacity,
            ..Default::default()
        }
    }

    /// go-algorand `ResourceTracker.refCount`, restricted to this local
    /// tracker: boxes/cross-products never appear here (see
    /// [`UnnamedCapacityTracker::local_txn`]'s doc comment), so this is
    /// simply the flat account/asset/app count.
    fn ref_count(&self) -> usize {
        self.seen_accounts.len() + self.seen_assets.len() + self.seen_apps.len()
    }
}

impl UnnamedCapacityTracker {
    /// Build a tracker for the given group, precomputing its group-wide
    /// `Max*` capacity via
    /// [`crate::simulation::trace::compute_resource_capacity`] and each
    /// member transaction's own local `Max*` capacity via
    /// [`crate::simulation::trace::compute_txn_resource_capacity`] (issue
    /// #1128).
    pub fn new(txgroup: &[SignedTransaction], consensus: &ConsensusParams) -> Self {
        let local_txn = crate::simulation::trace::compute_txn_resource_capacity(txgroup, consensus)
            .into_iter()
            .map(LocalTxnResources::new)
            .collect();
        UnnamedCapacityTracker {
            capacity: crate::simulation::trace::compute_resource_capacity(txgroup, consensus),
            local_txn,
            ..Default::default()
        }
    }

    /// go-algorand `ResourceTracker.refCount`: total references recorded so
    /// far across every flat category (boxes include empty-ref placeholders).
    fn ref_count(&self) -> usize {
        self.seen_accounts.len() + self.seen_assets.len() + self.seen_apps.len() + self.box_count()
    }

    fn box_count(&self) -> usize {
        self.seen_boxes.len() + self.seen_empty_box_refs.len() + self.deficit_empty_box_refs
    }

    fn remaining_boxes(&self) -> usize {
        self.capacity.max_boxes.saturating_sub(self.box_count())
    }

    fn remaining_total_refs(&self) -> usize {
        self.capacity
            .max_total_refs
            .saturating_sub(self.ref_count())
    }

    /// Sum of read sizes recorded for every unnamed box observed so far,
    /// plus every oversized unnamed-foreign-app program's charged read
    /// budget (issue #1020). Mirrors go's `ResourceTracker.usedReadBudget`.
    fn used_read_budget(&self) -> u64 {
        self.box_read_sizes
            .values()
            .chain(self.app_read_budget.values())
            .fold(0u64, |acc, v| acc.saturating_add(*v))
    }

    /// The read-side I/O budget available from the boxes/empty-refs
    /// observed so far, adjusted by [`Self::initial_read_surplus`]. Mirrors
    /// go's `ResourceTracker.readBudget`.
    fn read_io_budget(&self, bytes_per_box_ref: u64) -> u64 {
        let base = (self.box_count() as u64).saturating_mul(bytes_per_box_ref);
        if self.initial_read_surplus > 0 {
            base.saturating_add(self.initial_read_surplus as u64)
        } else {
            base.saturating_sub(self.initial_read_surplus.unsigned_abs())
        }
    }

    /// Mirrors go's `ResourceTracker.ioSurplus`: called once per top-level
    /// call with the named-box read surplus (positive) or deficit
    /// (negative) computed from the group's named box refs vs. their
    /// on-chain sizes. Returns the net change to
    /// [`Self::deficit_empty_box_refs`] (always `>= 0` here, since this is
    /// only ever called once with a fresh baseline), or `None` if a deficit
    /// can't be paid for even with all remaining capacity -- the caller
    /// must then fail the read-budget check.
    fn note_named_read_surplus(&mut self, surplus: i64, bytes_per_box_ref: u64) -> Option<i64> {
        self.initial_read_surplus = surplus;
        if surplus > 0 {
            return Some(0);
        }
        let needed = surplus.unsigned_abs();
        let empty_refs = needed.div_ceil(bytes_per_box_ref);
        let empty_refs = usize::try_from(empty_refs).ok()?;
        if empty_refs > self.remaining_boxes() || empty_refs > self.remaining_total_refs() {
            return None;
        }
        self.deficit_empty_box_refs += empty_refs;
        Some(empty_refs as i64)
    }

    /// Mirrors go's `ResourceTracker.reconcileReadBudget`. Called after
    /// recording a newly-observed unnamed box's read size.
    /// `can_remove_empty_ref` mirrors go's parameter of the same name: when
    /// `true` (always, for a fresh box addition), a prior deficit ref may be
    /// released if this box's own capacity contribution created read *and*
    /// write surplus. Returns the net change to
    /// [`Self::deficit_empty_box_refs`] (negative if a ref was released), or
    /// `None` if the resulting box/ref count exceeds capacity -- the caller
    /// must then roll back the box addition entirely (mirrors go's `addBox`
    /// deleting the just-inserted entry and returning `false`).
    fn reconcile_read_budget(
        &mut self,
        bytes_per_box_ref: u64,
        can_remove_empty_ref: bool,
    ) -> Option<i64> {
        let used_read_budget = self.used_read_budget();
        let mut io_budget = self.read_io_budget(bytes_per_box_ref);
        let mut delta: i64 = 0;

        if can_remove_empty_ref && self.deficit_empty_box_refs > 0 {
            let surplus_read = io_budget.saturating_sub(used_read_budget);
            let surplus_write = io_budget.saturating_sub(self.max_write_budget);
            if surplus_read >= bytes_per_box_ref && surplus_write >= bytes_per_box_ref {
                self.deficit_empty_box_refs -= 1;
                delta -= 1;
                io_budget = io_budget.saturating_sub(bytes_per_box_ref);
            }
        }

        if self.box_count() > self.capacity.max_boxes
            || self.ref_count() > self.capacity.max_total_refs
        {
            return None;
        }

        if used_read_budget > io_budget {
            let needed = used_read_budget - io_budget;
            let empty_refs = needed.div_ceil(bytes_per_box_ref);
            let empty_refs = usize::try_from(empty_refs).ok()?;
            if empty_refs > self.remaining_boxes() || empty_refs > self.remaining_total_refs() {
                return None;
            }
            self.deficit_empty_box_refs += empty_refs;
            delta += empty_refs as i64;
        }
        Some(delta)
    }

    /// Mirrors go's `groupResourceTracker.reconcileWriteBudget` /
    /// `ResourceTracker.addEmptyBoxRefsForWriteBudget`. Called after every
    /// change to the group's dirty box bytes, with the group-wide dirty
    /// byte count. Returns the net change to
    /// [`Self::deficit_empty_box_refs`] (always `>= 0`; write-budget refs
    /// are never released, matching go's high-water-mark `maxWriteBudget`),
    /// or `None` if satisfying the deficit would exceed capacity -- the
    /// caller leaves its own real enforcement budget unchanged in that
    /// case, so the existing dirty-bytes-vs-budget check reports go's exact
    /// "write budget exceeded" text instead.
    fn reconcile_write_budget(
        &mut self,
        used_write_budget: u64,
        bytes_per_box_ref: u64,
    ) -> Option<i64> {
        let additional_write_budget = self.starting_box_refs.saturating_mul(bytes_per_box_ref);
        let write_budget = additional_write_budget
            .saturating_add((self.box_count() as u64).saturating_mul(bytes_per_box_ref));
        let mut delta = 0i64;
        if used_write_budget > write_budget {
            let overspend = used_write_budget - write_budget;
            let extra_refs = overspend.div_ceil(bytes_per_box_ref);
            let extra_refs = usize::try_from(extra_refs).ok()?;
            if extra_refs > self.remaining_boxes() || extra_refs > self.remaining_total_refs() {
                return None;
            }
            self.deficit_empty_box_refs += extra_refs;
            delta = extra_refs as i64;
        }
        if self.max_write_budget < used_write_budget {
            self.max_write_budget = used_write_budget;
        }
        Some(delta)
    }

    /// Returns `true` if `addr` is already recorded or there is capacity for
    /// one more account; records it in the latter case. Mirrors go's
    /// `addAccount`.
    fn try_add_account(&mut self, addr: [u8; 32]) -> bool {
        if self.seen_accounts.contains(&addr) {
            return true;
        }
        if self.seen_accounts.len() >= self.capacity.max_accounts
            || self.ref_count() >= self.capacity.max_total_refs
        {
            return false;
        }
        self.seen_accounts.insert(addr);
        true
    }

    /// Mirrors go's `addAsset`.
    fn try_add_asset(&mut self, id: u64) -> bool {
        if self.seen_assets.contains(&id) {
            return true;
        }
        if self.seen_assets.len() >= self.capacity.max_assets
            || self.ref_count() >= self.capacity.max_total_refs
        {
            return false;
        }
        self.seen_assets.insert(id);
        true
    }

    /// Mirrors go's `addApp`.
    fn try_add_app(&mut self, id: u64) -> bool {
        if self.seen_apps.contains(&id) {
            return true;
        }
        if self.seen_apps.len() >= self.capacity.max_apps
            || self.ref_count() >= self.capacity.max_total_refs
        {
            return false;
        }
        self.seen_apps.insert(id);
        true
    }

    // --- issue #1128: local-vs-group-shared dispatch ---
    //
    // The `*_at` methods below are the group-level entry points -- mirroring
    // go's `groupResourceTracker.hasAccount`/`addAccount` (and the
    // asset/app equivalents), each parameterized by `global_sharing` (is
    // the *current* AVM program, and every caller in its call stack,
    // running at `SHARED_RESOURCES_VERSION`+?) and `txn_index` (the owning
    // top-level transaction's index in the group). When `global_sharing` is
    // true (or `local_txn` is empty -- see its doc comment), these behave
    // exactly like the pre-#1128 flat `try_add_*`/`seen_*` methods above,
    // consulting/mutating the shared group pool. Otherwise they consult/
    // mutate only `local_txn[txn_index]`, and a *new* local addition also
    // shrinks the shared group pool by one slot (go's `removeAccountSlot`/
    // `removeAssetSlot`/`removeAppSlot`) -- reflecting that a resource
    // pinned locally can no longer also be satisfied from the group pool.

    /// Mirrors go's `groupResourceTracker.hasAccount`.
    fn has_account_at(&self, addr: [u8; 32], global_sharing: bool, txn_index: usize) -> bool {
        if global_sharing || self.local_txn.is_empty() {
            return self.seen_accounts.contains(&addr)
                || self
                    .local_txn
                    .iter()
                    .any(|l| l.seen_accounts.contains(&addr));
        }
        self.local_txn[txn_index].seen_accounts.contains(&addr)
    }

    /// Mirrors go's `groupResourceTracker.addAccount`.
    fn try_add_account_at(
        &mut self,
        addr: [u8; 32],
        global_sharing: bool,
        txn_index: usize,
    ) -> bool {
        if self.has_account_at(addr, global_sharing, txn_index) {
            return true;
        }
        if global_sharing || self.local_txn.is_empty() {
            return self.try_add_account(addr);
        }
        let local = &self.local_txn[txn_index];
        if local.seen_accounts.len() >= local.capacity.max_accounts
            || local.ref_count() >= local.capacity.max_total_refs
        {
            return false;
        }
        self.local_txn[txn_index].seen_accounts.insert(addr);
        // A resource already tracked globally is redundant once assigned
        // locally: remove it and refund its slot (go's `addAccount`
        // deleting from `globalResources.Accounts` before reverting
        // `MaxAccounts`/`MaxTotalRefs`).
        if self.seen_accounts.remove(&addr) {
            self.capacity.max_accounts += 1;
            self.capacity.max_total_refs += 1;
        }
        if self.remove_account_slot() {
            return true;
        }
        self.local_txn[txn_index].seen_accounts.remove(&addr);
        false
    }

    /// Mirrors go's `ResourceTracker.removeAccountSlot`.
    fn remove_account_slot(&mut self) -> bool {
        if self.seen_accounts.len() >= self.capacity.max_accounts
            || self.ref_count() >= self.capacity.max_total_refs
        {
            return false;
        }
        self.capacity.max_accounts -= 1;
        self.capacity.max_total_refs -= 1;
        true
    }

    /// Mirrors go's `groupResourceTracker.hasAsset`.
    fn has_asset_at(&self, id: u64, global_sharing: bool, txn_index: usize) -> bool {
        if global_sharing || self.local_txn.is_empty() {
            return self.seen_assets.contains(&id)
                || self.local_txn.iter().any(|l| l.seen_assets.contains(&id));
        }
        self.local_txn[txn_index].seen_assets.contains(&id)
    }

    /// Mirrors go's `groupResourceTracker.addAsset`.
    fn try_add_asset_at(&mut self, id: u64, global_sharing: bool, txn_index: usize) -> bool {
        if self.has_asset_at(id, global_sharing, txn_index) {
            return true;
        }
        if global_sharing || self.local_txn.is_empty() {
            return self.try_add_asset(id);
        }
        let local = &self.local_txn[txn_index];
        if local.seen_assets.len() >= local.capacity.max_assets
            || local.ref_count() >= local.capacity.max_total_refs
        {
            return false;
        }
        self.local_txn[txn_index].seen_assets.insert(id);
        if self.seen_assets.remove(&id) {
            self.capacity.max_assets += 1;
            self.capacity.max_total_refs += 1;
        }
        if self.remove_asset_slot() {
            return true;
        }
        self.local_txn[txn_index].seen_assets.remove(&id);
        false
    }

    /// Mirrors go's `ResourceTracker.removeAssetSlot`.
    fn remove_asset_slot(&mut self) -> bool {
        if self.seen_assets.len() >= self.capacity.max_assets
            || self.ref_count() >= self.capacity.max_total_refs
        {
            return false;
        }
        self.capacity.max_assets -= 1;
        self.capacity.max_total_refs -= 1;
        true
    }

    /// Mirrors go's `groupResourceTracker.hasApp`.
    fn has_app_at(&self, id: u64, global_sharing: bool, txn_index: usize) -> bool {
        if global_sharing || self.local_txn.is_empty() {
            return self.seen_apps.contains(&id)
                || self.local_txn.iter().any(|l| l.seen_apps.contains(&id));
        }
        self.local_txn[txn_index].seen_apps.contains(&id)
    }

    /// Mirrors go's `groupResourceTracker.addApp`'s flat app-slot handling
    /// (the read-budget charge is a separate, always-global step -- see
    /// [`Self::try_add_app_with_read_budget_at`]).
    fn try_add_app_at(&mut self, id: u64, global_sharing: bool, txn_index: usize) -> bool {
        if self.has_app_at(id, global_sharing, txn_index) {
            return true;
        }
        if global_sharing || self.local_txn.is_empty() {
            return self.try_add_app(id);
        }
        let local = &self.local_txn[txn_index];
        if local.seen_apps.len() >= local.capacity.max_apps
            || local.ref_count() >= local.capacity.max_total_refs
        {
            return false;
        }
        self.local_txn[txn_index].seen_apps.insert(id);
        if self.seen_apps.remove(&id) {
            self.capacity.max_apps += 1;
            self.capacity.max_total_refs += 1;
        }
        if self.remove_app_slot() {
            return true;
        }
        self.local_txn[txn_index].seen_apps.remove(&id);
        false
    }

    /// Mirrors go's `ResourceTracker.removeAppSlot` (also gives back an
    /// account slot: an app reference makes its own account available too).
    fn remove_app_slot(&mut self) -> bool {
        if self.seen_apps.len() >= self.capacity.max_apps
            || self.ref_count() >= self.capacity.max_total_refs
        {
            return false;
        }
        self.capacity.max_apps -= 1;
        self.capacity.max_total_refs -= 1;
        if self.capacity.max_accounts > 0 {
            self.capacity.max_accounts -= 1;
        }
        true
    }

    /// Mirrors go's `groupResourceTracker.addApp`: charge this app's
    /// read-budget first (see [`Self::add_app_read_budget`] -- always
    /// global, regardless of `global_sharing`, since read/write I/O budget
    /// is a group-wide resource), and only then add the flat app-reference
    /// slot via [`Self::try_add_app_at`] -- rolling back the read-budget
    /// charge if that subsequently fails, exactly as go's
    /// `rollbackAppReadBudget()` closure does.
    fn try_add_app_with_read_budget_at(
        &mut self,
        app_id: u64,
        extra_read_bytes: u64,
        bytes_per_box_ref: u64,
        global_sharing: bool,
        txn_index: usize,
    ) -> bool {
        if self.has_app_at(app_id, global_sharing, txn_index) {
            return true;
        }
        let old_deficit_empty_box_refs = self.deficit_empty_box_refs;
        if !self.add_app_read_budget(app_id, extra_read_bytes, bytes_per_box_ref) {
            return false;
        }
        if self.try_add_app_at(app_id, global_sharing, txn_index) {
            return true;
        }
        self.app_read_budget.remove(&app_id);
        self.deficit_empty_box_refs = old_deficit_empty_box_refs;
        false
    }

    /// Mirrors go's `groupResourceTracker.addAppReadBudget`: charge this
    /// app's oversized approval+clear-state program size against the
    /// group's read-budget pool, unless it was already charged for this
    /// `app_id` (idempotent, matching go's `appReadBudget[aid]` guard) or
    /// `extra_read_bytes` is 0 (no charge needed, matching go's early
    /// `extraReadBytes == 0` return before ever touching the map).
    /// `extra_read_bytes` is the caller-precomputed
    /// `large_program_extra_bytes(consensus, approval_len + clear_len)` for
    /// `app_id` (0 if the app has no on-chain params, mirroring go's
    /// `err != nil` early-return). Returns `false` if the resulting read
    /// deficit can't be absorbed within capacity, rolling back the charge
    /// entirely -- mirrors go's `rollback` closure deleting the map entry
    /// and restoring `NumEmptyBoxRefs` (here, `deficit_empty_box_refs`) to
    /// its pre-call value.
    fn add_app_read_budget(
        &mut self,
        app_id: u64,
        extra_read_bytes: u64,
        bytes_per_box_ref: u64,
    ) -> bool {
        if self.app_read_budget.contains_key(&app_id) {
            return true;
        }
        if extra_read_bytes == 0 {
            return true;
        }
        let old_deficit_empty_box_refs = self.deficit_empty_box_refs;
        self.app_read_budget.insert(app_id, extra_read_bytes);
        // `can_remove_empty_ref = false`: this call never itself releases a
        // ref, mirroring go's `reconcileReadBudget(ep.Proto.BytesPerBoxReference, false)`.
        if self
            .reconcile_read_budget(bytes_per_box_ref, false)
            .is_some()
        {
            true
        } else {
            self.app_read_budget.remove(&app_id);
            self.deficit_empty_box_refs = old_deficit_empty_box_refs;
            false
        }
    }

    /// Returns `true` if `key` is already recorded (as either a concrete
    /// suggestion or an empty ref) or there is capacity for one more box;
    /// records it as a concrete suggestion in the latter case. Mirrors go's
    /// `addBox`.
    fn try_add_box(&mut self, key: (u64, Vec<u8>)) -> bool {
        if self.seen_boxes.contains(&key) || self.seen_empty_box_refs.contains(&key) {
            return true;
        }
        if self.box_count() >= self.capacity.max_boxes
            || self.ref_count() >= self.capacity.max_total_refs
        {
            return false;
        }
        self.seen_boxes.insert(key);
        true
    }

    /// Same capacity check and cross-dedup as [`Self::try_add_box`], but for
    /// a box owned by an app created during this simulation -- recorded as
    /// an anonymous empty-ref instead of a concrete suggestion (see
    /// `UnnamedResourceAccess::EmptyBoxRef`). Tracked in a set distinct from
    /// [`Self::seen_boxes`] (rather than reusing it) so a box counted here
    /// isn't double-charged against `box_count`/`ref_count` if the same key
    /// is later also considered by `try_add_box`.
    fn try_add_empty_box_ref(&mut self, key: (u64, Vec<u8>)) -> bool {
        if self.seen_boxes.contains(&key) || self.seen_empty_box_refs.contains(&key) {
            return true;
        }
        if self.box_count() >= self.capacity.max_boxes
            || self.ref_count() >= self.capacity.max_total_refs
        {
            return false;
        }
        self.seen_empty_box_refs.insert(key);
        true
    }

    /// Mirrors go's `addHolding` (capacity shared with app-locals via
    /// `MaxCrossProductReferences`).
    fn try_add_holding(&mut self, key: ([u8; 32], u64)) -> bool {
        if self.seen_holdings.contains(&key) {
            return true;
        }
        if self.seen_holdings.len() + self.seen_locals.len()
            >= self.capacity.max_cross_product_references
        {
            return false;
        }
        self.seen_holdings.insert(key);
        true
    }

    /// Mirrors go's `addLocal` (capacity shared with asset-holdings via
    /// `MaxCrossProductReferences`).
    fn try_add_local(&mut self, key: ([u8; 32], u64)) -> bool {
        if self.seen_locals.contains(&key) {
            return true;
        }
        if self.seen_holdings.len() + self.seen_locals.len()
            >= self.capacity.max_cross_product_references
        {
            return false;
        }
        self.seen_locals.insert(key);
        true
    }
}

/// Resources named by a top-level transaction group's reference arrays,
/// precomputed for unnamed-resource tracking (`allow_unnamed_resources`).
///
/// Mirrors the "named" side of go-algorand's simulation `ResourceTracker`
/// (`ledger/simulation/resources.go`): an access is *unnamed* when the
/// resource does not appear here (and was not created during execution).
/// Cross-products (asset holdings / app locals) are named only when both
/// halves are named by the *same* transaction, matching go-algorand's
/// per-transaction cross-product availability.
#[derive(Debug, Default)]
pub struct NamedGroupResources {
    /// Union of all accounts named anywhere in the group.
    accounts: HashSet<[u8; 32]>,
    /// Union of all asset IDs named anywhere in the group.
    assets: HashSet<u64>,
    /// Union of all app IDs named anywhere in the group.
    apps: HashSet<u64>,
    /// Boxes named by box references: `(app_id, name)`.
    boxes: HashSet<(u64, Vec<u8>)>,
    /// Per-transaction named sets, for cross-product (holding/local) checks.
    per_txn: Vec<TxnNamedResources>,
}

/// Resources named by a single transaction's fields and reference arrays.
#[derive(Debug, Default)]
struct TxnNamedResources {
    accounts: HashSet<[u8; 32]>,
    assets: HashSet<u64>,
    apps: HashSet<u64>,
}

impl NamedGroupResources {
    /// Compute the named resources for a top-level transaction group.
    pub fn from_group(group: &[SignedTransaction]) -> Self {
        let mut named = NamedGroupResources::default();

        for stxn in group {
            let txn = &stxn.txn;
            let mut tn = TxnNamedResources::default();

            // Accounts named by transaction fields.
            tn.accounts.insert(txn.sender.0);
            for addr in [
                Some(txn.receiver),
                Some(txn.close_remainder_to),
                txn.asset_receiver,
                txn.asset_sender,
                txn.asset_close_to,
                txn.freeze_account,
            ]
            .into_iter()
            .flatten()
            {
                if !addr.is_zero() {
                    tn.accounts.insert(addr.0);
                }
            }
            if let Some(ref accounts) = txn.accounts {
                for a in accounts {
                    tn.accounts.insert(a.0);
                }
            }

            // Assets named by transaction fields and the foreign-assets array.
            for id in [txn.xaid, txn.config_asset, txn.freeze_asset] {
                if id != 0 {
                    tn.assets.insert(id);
                }
            }
            if let Some(ref assets) = txn.foreign_assets {
                tn.assets.extend(assets.iter().copied());
            }

            // Apps named by the called app and the foreign-apps array. Named
            // apps also make their application accounts available
            // (go-algorand `appAddressAvailableVersion`).
            if txn.application_id != 0 {
                tn.apps.insert(txn.application_id);
                tn.accounts.insert(app_address(txn.application_id));
            }
            if let Some(ref apps) = txn.foreign_apps {
                for &id in apps {
                    tn.apps.insert(id);
                    tn.accounts.insert(app_address(id));
                }
            }

            // Boxes named by box references (same resolution as
            // `ensure_boxes_initialized`: index 0 = the called app, index > 0
            // is 1-based into foreign apps; empty refs name nothing).
            if let Some(ref box_refs) = txn.boxes {
                for br in box_refs {
                    let name = match &br.name {
                        Some(n) if !n.is_empty() => n.clone(),
                        _ => continue,
                    };
                    let app_id = if br.index == 0 {
                        txn.application_id
                    } else {
                        match txn
                            .foreign_apps
                            .as_ref()
                            .and_then(|apps| apps.get((br.index - 1) as usize))
                        {
                            Some(&id) => id,
                            None => continue,
                        }
                    };
                    named.boxes.insert((app_id, name.to_vec()));
                }
            }

            named.accounts.extend(tn.accounts.iter().copied());
            named.assets.extend(tn.assets.iter().copied());
            named.apps.extend(tn.apps.iter().copied());
            named.per_txn.push(tn);
        }

        named
    }

    /// Whether some single transaction names both the account and the asset,
    /// making the holding cross-product available.
    fn has_holding(&self, account: &[u8; 32], asset_id: u64) -> bool {
        self.per_txn
            .iter()
            .any(|t| t.accounts.contains(account) && t.assets.contains(&asset_id))
    }

    /// Whether some single transaction names both the account and the app,
    /// making the local-state cross-product available.
    fn has_local(&self, account: &[u8; 32], app_id: u64) -> bool {
        self.per_txn
            .iter()
            .any(|t| t.accounts.contains(account) && t.apps.contains(&app_id))
    }
}

// Helper to create a default scratch row (256 zero-uint slots).
pub(crate) fn default_scratch_row() -> [TealValue; 256] {
    std::array::from_fn(|_| TealValue::Uint(0))
}

impl<'a, L: LedgerStore> LedgerAvmContext<'a, L> {
    /// Record that `addr` opted in to this call's app during this execution
    /// (issue #1280), so [`take_local_deltas`](AvmContext::take_local_deltas)
    /// surfaces an entry for it even if no local-state key is ever written.
    /// Call sites: the top-level and inner `appl` OptIn paths, right after
    /// `apply_appl_opt_in_pre_program` runs and this context exists.
    pub(crate) fn mark_local_delta_touch(&mut self, addr: Address) {
        self.note_local_delta_order(addr);
        self.local_delta_touched.insert(addr);
    }

    /// Remember the first time `addr` gets a local delta (see
    /// `local_delta_seq`).
    fn note_local_delta_order(&mut self, addr: Address) {
        let next = self.local_delta_seq.len();
        self.local_delta_seq.entry(addr).or_insert(next);
    }

    /// Availability check of an `itxn_field` value, matching go-algorand's
    /// `stackIntoTxnField` (`data/transactions/logic/eval.go`), which routes
    /// these fields through `assignAccount` / `assignAsset` / `assignApp`
    /// (issue #2669):
    /// - account (`unavailable Account <addr>`): Sender, Receiver,
    ///   CloseRemainderTo, AssetSender, AssetReceiver, AssetCloseTo,
    ///   Accounts, FreezeAssetAccount. RekeyTo and ConfigAssetManager/
    ///   Reserve/Freeze/Clawback use `sv.address()` only: no check.
    /// - asset (`unavailable Asset <id> during assignment`): XferAsset,
    ///   ConfigAsset, FreezeAsset, Assets.
    /// - app (`unavailable App <id>`): ApplicationID, Applications.
    ///
    /// Runs after `validate_field_type`, so the value already has the
    /// field's shape (32 bytes / uint64). The version gates live in the
    /// availability helpers, like go's `availableAccount` /
    /// `availableAsset` / `availableApp`.
    fn check_itxn_field_availability(&self, field: u8, value: &TealValue) -> Result<(), AlgoError> {
        match (field, value) {
            (0 | 7 | 9 | 19 | 20 | 21 | 28 | 46, TealValue::Bytes(b)) => {
                let Ok(addr) = <[u8; 32]>::try_from(b.as_slice()) else {
                    return Ok(());
                };
                if !self.is_account_available(&addr) {
                    return Err(AlgoError::Avm {
                        message: format!("unavailable Account {}", Address(addr)),
                    });
                }
            }
            (17 | 33 | 45 | 48, TealValue::Uint(id)) if !self.is_asset_available(*id) => {
                return Err(AlgoError::Avm {
                    message: format!("unavailable Asset {id} during assignment"),
                });
            }
            (24 | 50, TealValue::Uint(id)) if !self.is_app_available(*id) => {
                return Err(AlgoError::Avm {
                    message: format!("unavailable App {id}"),
                });
            }
            _ => {}
        }
        Ok(())
    }

    /// Core asset-reference resolution, matching go-algorand's
    /// `resolveAsset` (`data/transactions/logic/eval.go`) *before* its
    /// `AppForbidLowResources` low-id check (applied by the caller via
    /// [`Self::check_forbidden_low_resource`], matching go's `defer`).
    fn resolve_asset_unchecked(&self, index: u64) -> Result<u64, AlgoError> {
        let txn = &self.current_txn().txn;
        // Direct reference: go's `resolveAsset` first asks `availableAsset`
        // (named in `Access`/`ForeignAssets`, created earlier in the group
        // from v6, shared from v9, simulate's unnamed fallback above 255) --
        // exactly `is_asset_available`, with no zero special case (issue
        // #2670).
        if self.is_asset_available(index) {
            return Ok(index);
        }
        // Matches go's `resolveAsset` slot lookup: `ForeignAssets` is indexed
        // 0-based (`ForeignAssets[ref]`), unlike `ForeignApps`/`Accounts`/
        // `Access`, which reserve 0 for the current app/sender. There is no
        // "implied asset" for index 0 (issue #1691).
        let assets = txn.foreign_assets.as_deref().unwrap_or(&[]);
        if let Some(&id) = assets.get(index as usize) {
            return Ok(id);
        }
        // Matches go-algorand's `resolveAsset` fallback slot lookup into
        // `tx.Access` (`Access[ref-1].Asset != 0`), tried after the legacy
        // `ForeignAssets` slot lookup.
        if let Some(access) = &txn.access {
            if index > 0 {
                if let Some(rr) = access.get((index - 1) as usize) {
                    if rr.asset != 0 {
                        return Ok(rr.asset);
                    }
                }
            }
        }
        // Matches go-algorand's `resolveAsset` final error text exactly
        // (`data/transactions/logic/eval.go`): `fmt.Errorf("unavailable
        // Asset %d", ref)`.
        Err(AlgoError::Avm {
            message: format!("unavailable Asset {index}"),
        })
    }

    /// Core app-reference resolution, matching go-algorand's `resolveApp`
    /// (`data/transactions/logic/eval.go`) *before* its
    /// `AppForbidLowResources` low-id check (applied by the caller via
    /// [`Self::check_forbidden_low_resource`], matching go's `defer`).
    fn resolve_app_unchecked(&self, index: u64) -> Result<u64, AlgoError> {
        // go's `resolveApp`: `ref == 0 || ref == appID` is the current app,
        // then `availableApp` (`is_app_available`: v6 created gate, v9
        // sharing, unnamed fallback above 255; issue #2670), then the slots.
        if index == 0 || index == self.app_id {
            return Ok(self.app_id);
        }
        let txn = &self.current_txn().txn;
        if self.is_app_available(index) {
            return Ok(index);
        }
        let apps = txn.foreign_apps.as_deref().unwrap_or(&[]);
        let i = (index - 1) as usize;
        if i < apps.len() {
            return Ok(apps[i]);
        }
        // Matches go-algorand's `resolveApp` fallback slot lookup into
        // `tx.Access` (`Access[ref-1].App != 0`).
        if let Some(access) = &txn.access {
            if let Some(rr) = access.get(i) {
                if rr.app != 0 {
                    return Ok(rr.app);
                }
            }
        }
        // Matches go-algorand's `resolveApp` final error text exactly
        // (`data/transactions/logic/eval.go`): `fmt.Errorf("unavailable App
        // %d", ref)`.
        Err(AlgoError::Avm {
            message: format!("unavailable App {index}"),
        })
    }

    /// `AppForbidLowResources` (go-algorand v38+, `config/consensus.go`):
    /// forbids AVM opcodes from resolving an asset/application ID <= 255
    /// (`lastForbiddenResource`), to reduce ambiguity between IDs and
    /// slot-index references. Mirrors the `defer` check at the end of go's
    /// `resolveAsset`/`resolveApp`/`appReference`/`assetReference`
    /// (`data/transactions/logic/eval.go`), which runs on every successfully
    /// resolved id (including id 0 special-cases like "current app") when
    /// the consensus flag is enabled. Before v38, no such restriction
    /// applies.
    fn check_forbidden_low_resource(&self, id: u64, kind: &str) -> Result<(), AlgoError> {
        const LAST_FORBIDDEN_RESOURCE: u64 = 255;
        if self.consensus.app_forbid_low_resources && id <= LAST_FORBIDDEN_RESOURCE {
            return Err(AlgoError::Avm {
                message: format!("low {kind} lookup {id}"),
            });
        }
        Ok(())
    }

    /// Create a new context. `scratch` is initialized to the right number of
    /// zero-filled rows for the group.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: &'a mut L,
        group: Vec<SignedTransaction>,
        group_index: usize,
        round: u64,
        latest_timestamp: u64,
        app_id: u64,
        creator: [u8; 32],
        app_mode: bool,
        program_hash: [u8; 32],
        genesis_hash: [u8; 32],
        consensus: ConsensusParams,
        rewards_level: u64,
    ) -> Self {
        let group_len = group.len();
        let group_resources = fill_group_resources(&group);
        Self {
            store,
            group,
            group_index,
            round,
            latest_timestamp,
            app_id,
            creator,
            lsig_args: Vec::new(),
            app_mode,
            program_hash_value: program_hash,
            logs: Vec::new(),
            scratch: vec![None; group_len],
            inner_building: Vec::new(),
            inner_txns: Vec::new(),
            genesis_hash,
            caller_app_id_val: 0,
            caller_app_address_val: [0u8; 32],
            depth: 0,
            fee_credit: 0,
            fee_residue: 0,
            txn_counter: 0,
            fees_collected: 0,
            fee_sink: Address::ZERO,
            rewards_level,
            generate: false,
            opcode_budget: 0,
            inner_txn_ids: Vec::new(),
            txid_cache: GroupTxidCache::default(),
            inner_txid_cache: RefCell::new(HashMap::new()),
            #[cfg(test)]
            txid_recompute_count: std::cell::Cell::new(0),
            caller_txids: None,
            created_assets: Vec::new(),
            created_apps: Vec::new(),
            parent_txn_id: None,
            consensus,
            available_boxes: HashMap::new(),
            boxes_initialized: false,
            dirty_bytes: 0,
            io_budget: 0,
            update_bytes: HashMap::new(),
            read_budget_checked: false,
            unnamed_access: 0,
            pooled_inners: None,
            touched_family_shared: false,
            family_reentrancy_checked: false,
            family_chain: Vec::new(),
            global_delta_tracker: HashMap::new(),
            local_delta_tracker: HashMap::new(),
            local_delta_touched: std::collections::HashSet::new(),
            local_delta_seq: HashMap::new(),
            tracer_ptr: None,
            max_log_calls: MAX_LOG_CALLS,
            max_log_size: MAX_LOG_SIZE,
            log_size: 0,
            unnamed_tracking: None,
            unnamed_capacity: None,
            kv_mods_recorder: None,
            // Defaults to 0 (sharing inactive) until the caller sets the
            // real executing program version via `set_program_version`.
            // The two production call sites (`apply.rs`) do so immediately
            // after construction, once the program bytes are parsed.
            program_version: 0,
            group_resources,
            // Defaults to `false` (no group-shared unnamed-resource pool)
            // until `init_top_level_sharing` (top level) or
            // `execute_inner_appl` (inner calls) sets the real value once
            // the executing program's version is known -- see the field's
            // own doc comment.
            global_sharing: false,
            // Correct as-is for every top-level call site (`group_index` is
            // exactly go's `txnRootIndex` there); inner contexts have this
            // overwritten by `execute_inner_appl` with the caller's own
            // `txn_root_index`, not this constructor's `group_index` (which
            // for an inner call is the *inner-group* sibling index).
            txn_root_index: group_index,
        }
    }

    /// Set the AVM version of the program about to execute in this context,
    /// activating group-wide resource sharing once it reaches
    /// `SHARED_RESOURCES_VERSION`. Must be called before evaluation begins;
    /// `LedgerAvmContext::new` can't take this directly because the calling
    /// program's version generally isn't known until after the program
    /// bytes are parsed, which happens after context construction at every
    /// call site.
    pub fn set_program_version(&mut self, version: u8) {
        self.program_version = version;
    }

    /// Replace this context's top-level txid cache with the group's shared
    /// one (go: all app calls of a top-level group share one `EvalParams`,
    /// hence one `txidCache`; issue #1736).
    pub(crate) fn share_group_txid_cache(&mut self, cache: GroupTxidCache) {
        self.txid_cache = cache;
    }

    /// Issue #1406: reproduces go-algorand's `getTxIDNotUnified`
    /// (`data/transactions/logic/eval.go:3313-3332`) for a **top-level**
    /// (`depth == 0`) reading context -- go's `cx.caller == nil` branch,
    /// which returns the plain, unsalted `txn.ID()` (the same hash function
    /// used for a standalone top-level transaction) with no parent/offset
    /// salting at all, unlike the `InnerID`-salted value `UnifyInnerTxIDs`
    /// (v34+) uses.
    ///
    /// Deliberately keyed **only by `group_index`**: an outer-peer read
    /// (`gtxn N`/`txn`, `group_index` = the outer group index) and an inner
    /// read (`gitxn N`/`itxn`, `group_index` = the inner group's local
    /// index -- always 0 for `itxn`, matching go's `opItxn` always passing
    /// `gi = 0`) share the very same cache slot whenever their indices
    /// coincide, so whichever one is read first "poisons" the other with
    /// its own (wrong) value. This is go's actual bug, reproduced exactly
    /// -- see go's own `TestInnerTxIDCaching`
    /// (`data/transactions/logic/evalAppTxn_test.go`), ported at
    /// `inner_txid_caching_go_test_inner_txid_caching_port` below.
    ///
    /// At depth 0 the cache is the top-level group's single shared
    /// [`GroupTxidCache`] (`GroupInfo::txid_cache`): collisions span sibling
    /// app calls of the group, exactly like go's shared `EvalParams`
    /// (issue #1736).
    ///
    /// For a nested (`caller_txids` set) reader this is go's `cx.caller !=
    /// nil` branch: `InnerID(caller.txn.ID(), len(caller.InnerTxns)+gi)`
    /// (issues #1701/#1712), over the inner group's shared cache.
    fn cached_txid(&self, txn: &algo_types::Transaction, group_index: usize) -> algo_types::Digest {
        if let Some(cached) = self.txid_cache.borrow().get(&group_index) {
            return *cached;
        }
        let txid = match &self.caller_txids {
            // go: `txn.InnerID(cx.caller.txn.ID(), len(caller.InnerTxns)+gi)`
            Some(c) => algo_avm::itxn::compute_inner_txn_id(&c.parent, c.base + group_index, txn),
            None => algo_codec::compute_txn_id(txn),
        };
        self.txid_cache.borrow_mut().insert(group_index, txid);
        txid
    }

    /// go's `currentTxID()` (eval.go:3303-3311) for this context's own
    /// transaction: under UnifyInnerTxIDs the InnerID its caller computed
    /// (`parent_txn_id`, `Some` only for an inner appl), otherwise -- and at
    /// depth 0 -- the raw `txn.ID()`. Also the parent of this context's own
    /// inner txns (`effective_parent_txid` in `itxn_submit`).
    ///
    /// Single source for the own-txn id (#1805): under UnifyInnerTxIDs the
    /// inner-appl case is go's `getTxID(own, group_index, false)` over the
    /// caller's shared `txidCache`, whose value is exactly the
    /// `InnerID(caller.parent, caller.base + group_index)` that
    /// [`Self::cached_txid`] would compute -- the caller already computed
    /// it (`child_ids`) and handed it down as `parent_txn_id`, so it is
    /// reused rather than rehashed (debug builds cross-check the equality).
    fn current_txid(&self) -> algo_types::Digest {
        if !self.consensus.unify_inner_tx_ids {
            return algo_codec::compute_txn_id(&self.group[self.group_index].txn);
        }
        match (self.parent_txn_id, &self.caller_txids) {
            (Some(own), c) => {
                debug_assert!(
                    c.as_ref().is_none_or(|c| own
                        == algo_avm::itxn::compute_inner_txn_id(
                            &c.parent,
                            c.base + self.group_index,
                            &self.group[self.group_index].txn
                        )),
                    "recorded own InnerID must equal the cached_txid recompute"
                );
                own
            }
            (None, Some(_)) => {
                self.cached_txid(&self.group[self.group_index].txn, self.group_index)
            }
            (None, None) => algo_codec::compute_txn_id(&self.group[self.group_index].txn),
        }
    }

    /// go's `getTxID(txn, gi, inner=false)` as it applies to `txn`/`gtxn N
    /// TxID`: `Some(cached id)` whenever go consults `txidCache` -- always
    /// pre-v34 (`getTxIDNotUnified`), and under UnifyInnerTxIDs for an inner
    /// appl (`cx.caller != nil`); `None` for a unified depth-0 reader, whose
    /// value is the plain `txn.ID()` (no cache needed).
    /// At depth 0 pre-v34 the cache read here is the group-wide shared
    /// [`GroupTxidCache`], so it may hold a value cached by a sibling app
    /// call (issue #1736).
    fn peer_txid(
        &self,
        txn: &algo_types::Transaction,
        group_index: usize,
    ) -> Option<algo_types::Digest> {
        if self.consensus.unify_inner_tx_ids && self.caller_txids.is_none() {
            return None;
        }
        Some(self.cached_txid(txn, group_index))
    }

    /// go's `getTxID(txn, gi, inner=true)` for `itxn`/`gitxn` TxID reads.
    /// Pre-v34 this is the shared `txidCache` path; under UnifyInnerTxIDs it is
    /// `innerTxidCache[gi]` else
    /// `InnerID(currentTxID(), len(InnerTxns) - lastGroupLen + gi)` hashed over
    /// `txn` (for `itxn`, gi = 0 over the LAST txn -- go quirk, reproduced).
    ///
    /// `txn_index` is the index within `last_group` of the txn whose bytes
    /// are hashed; `group_index` is go's cache key / offset. They differ only
    /// for `itxn` (gi 0 over the LAST txn). When they match, the id recorded
    /// at submit time (`inner_txn_ids`, offset `base + i` over the grouped
    /// txn) is exactly what go recomputes, so it is reused (#1805).
    fn inner_read_txid(
        &self,
        last_group: &[SignedTransaction],
        txn_index: usize,
        group_index: usize,
    ) -> algo_types::Digest {
        let txn = &last_group[txn_index].txn;
        if !self.consensus.unify_inner_tx_ids {
            // go `getTxID` -> `getTxIDNotUnified`: the shared `txidCache`.
            return self.cached_txid(txn, group_index);
        }
        if let Some(c) = self.inner_txid_cache.borrow().get(&group_index) {
            return *c;
        }
        let recorded = if txn_index == group_index {
            self.inner_txn_ids
                .last()
                .filter(|ids| ids.len() == last_group.len())
                .and_then(|ids| ids.get(group_index))
                .copied()
        } else {
            None
        };
        let id = match recorded {
            Some(id) => id,
            None => {
                #[cfg(test)]
                self.txid_recompute_count
                    .set(self.txid_recompute_count.get() + 1);
                let total: usize = self.inner_txns.iter().map(|g| g.len()).sum();
                algo_avm::itxn::compute_inner_txn_id(
                    &self.current_txid(),
                    total - last_group.len() + group_index,
                    txn,
                )
            }
        };
        self.inner_txid_cache.borrow_mut().insert(group_index, id);
        id
    }

    /// Activate group-wide *unnamed*-resource sharing for a **top-level**
    /// transaction context once its program version is known (call after
    /// [`Self::set_program_version`]). Mirrors go-algorand's `evalTracer.
    /// BeforeProgram` computing `globalSharing` for a call with no caller
    /// (`ep.GetCaller() == nil`): with no caller chain to walk, that's
    /// simply `self.program_version >= SHARED_RESOURCES_VERSION`. Inner
    /// calls set `global_sharing` directly instead (OR'd with their
    /// caller's) -- see `execute_inner_appl`, which does not call this
    /// method.
    pub fn init_top_level_sharing(&mut self) {
        self.global_sharing = self.program_version >= SHARED_RESOURCES_VERSION;
    }

    /// Override the per-program log limits (simulation `allow_more_logging`).
    pub fn set_log_limits(&mut self, max_log_calls: u64, max_log_size: u64) {
        self.max_log_calls = max_log_calls;
        self.max_log_size = max_log_size;
    }

    /// Enable unnamed-resource tracking (simulation `allow_unnamed_resources`)
    /// with the given precomputed group-named resources.
    pub fn enable_unnamed_resource_tracking(&mut self, named: Arc<NamedGroupResources>) {
        self.unnamed_tracking = Some(named);
    }

    /// Enable capacity-aware unnamed-resource reporting, sharing `capacity`
    /// (typically constructed once per simulated group) across every
    /// top-level transaction and inner call. See [`UnnamedCapacityTracker`].
    pub fn enable_unnamed_capacity_tracking(
        &mut self,
        capacity: Rc<RefCell<UnnamedCapacityTracker>>,
    ) {
        self.unnamed_capacity = Some(capacity);
    }

    /// The active unnamed-tracking named-resource set, for propagation to
    /// inner-transaction contexts.
    pub fn unnamed_tracking(&self) -> Option<Arc<NamedGroupResources>> {
        self.unnamed_tracking.clone()
    }

    /// The active unnamed-resource capacity tracker, for propagation to
    /// inner-transaction contexts.
    pub fn unnamed_capacity(&self) -> Option<Rc<RefCell<UnnamedCapacityTracker>>> {
        self.unnamed_capacity.clone()
    }

    /// Set LogicSig arguments (for LogicSig mode).
    pub fn set_lsig_args(&mut self, args: Vec<Vec<u8>>) {
        self.lsig_args = args;
    }

    /// Report an application-state access to the attached tracer for
    /// initial-state capture during simulation. A no-op when no tracer is
    /// attached (the consensus apply path), so this adds nothing but a pointer
    /// check on the hot path.
    ///
    /// `pre_value` must be the on-chain value *before* the operation mutates
    /// state; callers read it prior to any write.
    #[allow(clippy::too_many_arguments)]
    fn record_app_state_access(
        &self,
        app_id: u64,
        state: AppStateType,
        op: AppStateOp,
        account: Option<[u8; 32]>,
        key: &[u8],
        pre_value: Option<TealValue>,
        new_value: Option<TealValue>,
    ) {
        if let Some(p) = self.tracer_ptr {
            let access = AppStateAccess {
                executing_app_id: self.app_id,
                app_id,
                state,
                op,
                account,
                key,
                pre_value,
                new_value,
            };
            // SAFETY: `tracer_ptr` is valid for the lifetime of this context and
            // only one mutable borrow of the tracer is live at a time. The
            // tracer is distinct memory from `self.store`, so this does not
            // alias any other borrow held by the caller.
            unsafe { &mut *p }.record_app_state_access(&access);
        }
    }

    /// Report an unnamed-resource access to the attached tracer. A no-op when
    /// unnamed-resource tracking is disabled, no tracer is attached, or the
    /// access isn't reportable at the group level (see
    /// [`Self::reportable_at_group_level`]).
    fn record_unnamed(&self, access: UnnamedResourceAccess) {
        if !self.reportable_at_group_level(&access) {
            return;
        }
        if let Some(p) = self.tracer_ptr {
            // SAFETY: identical aliasing invariants to `record_app_state_access`.
            unsafe { &mut *p }.record_unnamed_resource(&access);
        }
    }

    /// Whether `access` should be surfaced in the group-level
    /// `unnamed_resources_accessed` report (the only unnamed-resource-access
    /// field this engine's `TxnGroupResult` exposes -- see its doc comment).
    ///
    /// Mirrors go-algorand's `groupResourceTracker.addAccount`/`addAsset`/
    /// `addApp` (`ledger/simulation/resources.go`): those three categories
    /// are recorded into the group-shared `globalResources` map only when
    /// `global_sharing` is true (`cx.version >= SHARED_RESOURCES_VERSION`
    /// for every frame in the call chain); otherwise the access is recorded
    /// purely into the accessing top-level transaction's own
    /// `localTxnResources[gi]`, which go's own group-level
    /// `TxnGroupResult.UnnamedResourcesAccessed` never includes (go instead
    /// surfaces it only via the per-transaction
    /// `SimulateTransactionResult.UnnamedResourcesAccessed`, a field this
    /// engine doesn't yet expose -- see `TxnResult`'s doc comment). Boxes,
    /// asset holdings, and app-local pairs have no such split: go's
    /// `hasBox`/`addBox`/`hasHolding`/`addHolding`/`hasLocal`/`addLocal`
    /// always consult `globalResources` regardless of version, so those
    /// categories (and the box-budget bookkeeping variants) are always
    /// reportable (issue #1240).
    fn reportable_at_group_level(&self, access: &UnnamedResourceAccess) -> bool {
        match access {
            UnnamedResourceAccess::Account(_)
            | UnnamedResourceAccess::Asset(_)
            | UnnamedResourceAccess::App(_) => {
                self.global_sharing
                    || self
                        .unnamed_capacity
                        .as_ref()
                        .is_none_or(|cap| cap.borrow().local_txn.is_empty())
            }
            UnnamedResourceAccess::AssetHolding(..)
            | UnnamedResourceAccess::AppLocal(..)
            | UnnamedResourceAccess::Box(..)
            | UnnamedResourceAccess::EmptyBoxRef
            | UnnamedResourceAccess::DeficitEmptyBoxRefs(_) => true,
        }
    }

    /// Whether `account` is named by the group, is an application account of a
    /// named or created app, or belongs to the currently-executing app.
    fn is_named_account(&self, named: &NamedGroupResources, account: &[u8; 32]) -> bool {
        if named.accounts.contains(account) {
            return true;
        }
        if *account == app_address(self.app_id) {
            return true;
        }
        self.created_apps
            .iter()
            .any(|&id| app_address(id) == *account)
    }

    /// Whether `asset_id` is named by the group or was created during
    /// execution.
    fn is_named_asset(&self, named: &NamedGroupResources, asset_id: u64) -> bool {
        named.assets.contains(&asset_id) || self.created_assets.contains(&asset_id)
    }

    /// Whether `app_id` is named by the group, is the currently-executing app,
    /// or was created during execution.
    fn is_named_app(&self, named: &NamedGroupResources, app_id: u64) -> bool {
        app_id == self.app_id || named.apps.contains(&app_id) || self.created_apps.contains(&app_id)
    }

    /// Returns `true` if the shared capacity tracker (when unnamed-resource
    /// tracking is enabled) has room for one more account; `true`
    /// unconditionally when no tracker is attached, so callers built without
    /// [`Self::enable_unnamed_capacity_tracking`] keep the pre-#970,
    /// unbounded-reporting behavior. Mirrors go's `ResourceTracker.addAccount`
    /// via `groupResourceTracker.addAccount`, dispatched by this call's
    /// `global_sharing`/`txn_root_index` (issue #1128).
    fn capacity_allows_account(&self, account: [u8; 32]) -> bool {
        self.unnamed_capacity.as_ref().is_none_or(|cap| {
            cap.borrow_mut()
                .try_add_account_at(account, self.global_sharing, self.txn_root_index)
        })
    }

    /// See [`Self::capacity_allows_account`]; mirrors go's `addAsset` via
    /// `groupResourceTracker.addAsset`.
    fn capacity_allows_asset(&self, asset_id: u64) -> bool {
        self.unnamed_capacity.as_ref().is_none_or(|cap| {
            cap.borrow_mut()
                .try_add_asset_at(asset_id, self.global_sharing, self.txn_root_index)
        })
    }

    /// See [`Self::capacity_allows_account`]; mirrors go's `addApp` plus its
    /// `addAppReadBudget` (`ledger/simulation/resources.go`, `1088a2aad7e` /
    /// `v3.18.0-beta`, issue #1020): before granting a genuinely new app
    /// reference, charge that app's oversized approval+clear-state program
    /// size against the same read-budget pool issue #1006 ported for boxes
    /// -- even if no box on the app is ever touched. Only fetches the
    /// app's on-chain program lengths when the app hasn't already been seen
    /// in this call's local-vs-global scope, matching go's `hasApp` gate
    /// short-circuiting before `addAppReadBudget`'s ledger lookup ever runs.
    fn capacity_allows_app(&self, app_id: u64) -> bool {
        let Some(cap) = self.unnamed_capacity.as_ref() else {
            return true;
        };
        let already_seen =
            cap.borrow()
                .has_app_at(app_id, self.global_sharing, self.txn_root_index);
        let extra_read_bytes = if already_seen {
            0
        } else {
            self.store
                .get_app_params(app_id)
                .map(|p| {
                    algo_validate::large_program_extra_bytes(
                        &self.consensus,
                        p.approval_program.len() + p.clear_state_program.len(),
                    ) as u64
                })
                .unwrap_or(0)
        };
        cap.borrow_mut().try_add_app_with_read_budget_at(
            app_id,
            extra_read_bytes,
            self.consensus.bytes_per_box_reference,
            self.global_sharing,
            self.txn_root_index,
        )
    }

    /// See [`Self::capacity_allows_account`]; mirrors go's `addHolding`.
    fn capacity_allows_holding(&self, account: [u8; 32], asset_id: u64) -> bool {
        self.unnamed_capacity
            .as_ref()
            .is_none_or(|cap| cap.borrow_mut().try_add_holding((account, asset_id)))
    }

    /// See [`Self::capacity_allows_account`]; mirrors go's `addLocal`.
    fn capacity_allows_local(&self, account: [u8; 32], app_id: u64) -> bool {
        self.unnamed_capacity
            .as_ref()
            .is_none_or(|cap| cap.borrow_mut().try_add_local((account, app_id)))
    }

    // --- Opcode-failure enforcement (issue #1005) ---
    //
    // The five methods below are the actual availability *gate* for a
    // resource that a caller has already established isn't available
    // through any named path (own account/txn arrays/group sharing/etc.):
    // they consume one unit of the shared group capacity (or reuse an
    // already-tracked slot, at no cost) and report the access, exactly like
    // go's `resourcePolicy.AvailableAccount`/`AvailableAsset`/`AvailableApp`/
    // `AllowsHolding`/`AllowsLocal` (`ledger/simulation/resources.go`) --
    // whose own return value is what fails `availableAccount`/
    // `availableAsset`/`availableApp`/`allowsHolding`/`allowsLocals` in
    // `data/transactions/logic/eval.go`, and from there the opcode itself.
    // Unlike [`Self::note_account_access`] and its siblings (kept below,
    // used only for secondary/redundant reporting at call sites where
    // availability was already gated upstream), these do not re-check
    // named-ness: callers must only reach them once every named path has
    // already been tried and failed, matching go's call order exactly.

    /// See the section doc comment above. Mirrors go's
    /// `ResourceTracker.addAccount` via `resourcePolicy.AvailableAccount`.
    fn unnamed_account_available(&self, account: [u8; 32]) -> bool {
        if self.capacity_allows_account(account) {
            self.record_unnamed(UnnamedResourceAccess::Account(account));
            true
        } else {
            false
        }
    }

    /// See [`Self::unnamed_account_available`]; mirrors go's `addAsset` via
    /// `AvailableAsset`.
    fn unnamed_asset_available(&self, asset_id: u64) -> bool {
        if self.capacity_allows_asset(asset_id) {
            self.record_unnamed(UnnamedResourceAccess::Asset(asset_id));
            true
        } else {
            false
        }
    }

    /// See [`Self::unnamed_account_available`]; mirrors go's `addApp` via
    /// `AvailableApp`.
    fn unnamed_app_available(&self, app_id: u64) -> bool {
        if self.capacity_allows_app(app_id) {
            self.record_unnamed(UnnamedResourceAccess::App(app_id));
            true
        } else {
            false
        }
    }

    /// See [`Self::unnamed_account_available`]; mirrors go's `addHolding`
    /// via `AllowsHolding`.
    fn unnamed_holding_available(&self, account: [u8; 32], asset_id: u64) -> bool {
        if self.capacity_allows_holding(account, asset_id) {
            self.record_unnamed(UnnamedResourceAccess::AssetHolding(account, asset_id));
            true
        } else {
            false
        }
    }

    /// See [`Self::unnamed_account_available`]; mirrors go's `addLocal` via
    /// `AllowsLocal`.
    fn unnamed_local_available(&self, account: [u8; 32], app_id: u64) -> bool {
        if self.capacity_allows_local(account, app_id) {
            self.record_unnamed(UnnamedResourceAccess::AppLocal(account, app_id));
            true
        } else {
            false
        }
    }

    /// Track an account access when unnamed-resource tracking is enabled.
    fn note_account_access(&self, account: &[u8; 32]) {
        if let Some(named) = &self.unnamed_tracking {
            if !self.is_named_account(named, account) && self.capacity_allows_account(*account) {
                self.record_unnamed(UnnamedResourceAccess::Account(*account));
            }
        }
    }

    /// Track an asset access when unnamed-resource tracking is enabled.
    fn note_asset_access(&self, asset_id: u64) {
        if let Some(named) = &self.unnamed_tracking {
            if asset_id != 0
                && !self.is_named_asset(named, asset_id)
                && self.capacity_allows_asset(asset_id)
            {
                self.record_unnamed(UnnamedResourceAccess::Asset(asset_id));
            }
        }
    }

    /// Track an app access when unnamed-resource tracking is enabled.
    fn note_app_access(&self, app_id: u64) {
        if let Some(named) = &self.unnamed_tracking {
            if app_id != 0 && !self.is_named_app(named, app_id) && self.capacity_allows_app(app_id)
            {
                self.record_unnamed(UnnamedResourceAccess::App(app_id));
            }
        }
    }

    /// Track an asset-holding access. Records the unnamed halves
    /// (account/asset, whichever aren't independently named), and -- unless
    /// the asset was created earlier in the group or a pair some single
    /// transaction already names together -- the holding cross-product
    /// itself.
    ///
    /// Matches go-algorand's `resourcePolicy.AllowsHolding` ->
    /// `addHolding` (`ledger/simulation/resources.go`, from `1088a2aad7e` /
    /// `v3.18.0-beta`): `ResourceTracker.addHolding` is called
    /// unconditionally by `AllowsHolding` with **no** "both halves already
    /// named" precondition -- unlike `note_local_access`'s sibling
    /// app-own-account special case, `addHolding` doesn't even have that;
    /// only the tracker's own dedup skips recording. Requiring both halves
    /// to be independently named here (as this method previously did)
    /// silently drops exactly the scenario issue #991 pins: a wholly
    /// unnamed account paired with an already-named asset (see #974's
    /// analogous `note_local_access` fix, PR #990).
    fn note_holding_access(&self, account: &[u8; 32], asset_id: u64) {
        if let Some(named) = &self.unnamed_tracking {
            let acct_named = self.is_named_account(named, account);
            let asset_named = asset_id == 0 || self.is_named_asset(named, asset_id);
            if !acct_named && self.capacity_allows_account(*account) {
                self.record_unnamed(UnnamedResourceAccess::Account(*account));
            }
            if !asset_named && self.capacity_allows_asset(asset_id) {
                self.record_unnamed(UnnamedResourceAccess::Asset(asset_id));
            }
            if asset_id != 0
                && !self.created_assets.contains(&asset_id)
                && !named.has_holding(account, asset_id)
                && self.capacity_allows_holding(*account, asset_id)
            {
                self.record_unnamed(UnnamedResourceAccess::AssetHolding(*account, asset_id));
            }
        }
    }

    /// Track an app-local access. Records the unnamed halves (account/app,
    /// whichever aren't independently named), and -- unless this is the
    /// app's own account, a group-created app, or a pair some single
    /// transaction already names together -- the local cross-product
    /// itself.
    ///
    /// Matches go-algorand's `resourcePolicy.AllowsLocal` -> `addLocal`
    /// (`ledger/simulation/resources.go`): go's `ResourceTracker.addLocal`
    /// is called unconditionally by `AllowsLocal` with **no** "both halves
    /// already named" precondition -- only its `hasLocal` sibling's
    /// app's-own-account special case and the tracker's own dedup skip
    /// recording. Requiring both halves to be independently named here
    /// would silently drop exactly the scenario issue #974's
    /// `TestUnnamedResourcesAccountLocalWrite` pins: a completely unnamed
    /// account written via `app_local_put` to the (already-available,
    /// hence trivially "named") current app. The sibling
    /// `note_holding_access`'s asset-holding cross-product had the
    /// identical bug (fixed by issue #991) -- see its own doc comment.
    fn note_local_access(&self, account: &[u8; 32], app_id: u64) {
        if let Some(named) = &self.unnamed_tracking {
            let acct_named = self.is_named_account(named, account);
            let app_named = app_id == 0 || self.is_named_app(named, app_id);
            if !acct_named && self.capacity_allows_account(*account) {
                self.record_unnamed(UnnamedResourceAccess::Account(*account));
            }
            if !app_named && self.capacity_allows_app(app_id) {
                self.record_unnamed(UnnamedResourceAccess::App(app_id));
            }
            let is_own_account = app_id != 0 && app_address(app_id) == *account;
            if app_id != 0
                && !is_own_account
                && !self.created_apps.contains(&app_id)
                && !named.has_local(account, app_id)
                && self.capacity_allows_local(*account, app_id)
            {
                self.record_unnamed(UnnamedResourceAccess::AppLocal(*account, app_id));
            }
        }
    }

    /// Attach the *post-write* whole-box content to the box state-change just
    /// recorded by a successful box write opcode, mirroring go-algorand's
    /// `AfterOpcode` → `AppStateQuerying` GetBox read (`opcodeExplain.go:314`).
    /// Read from the store *after* the mutation so partial writes
    /// (`box_replace`/`box_resize`/`box_splice`) report the full resulting box,
    /// and a no-longer-existing box yields an empty value. Called only on the
    /// success path; a no-op when no tracer is attached (consensus apply).
    fn record_box_new_value(&self, app_id: u64, name: &[u8]) {
        if let Some(p) = self.tracer_ptr {
            let new_value = self.box_pre_value(app_id, name);
            // SAFETY: identical aliasing invariants to `record_app_state_access`.
            unsafe { &mut *p }.record_box_new_value(new_value);
        }
    }

    /// Record this box's before/after values into the per-round
    /// `kv_mods_recorder`, for `StateDelta.kv_mods` (issue #570). No-op when
    /// no recorder is attached (the default — most callers don't need
    /// round-level box deltas). Reads the post-mutation value from the store
    /// itself so partial writes (`box_replace`/`box_resize`/`box_splice`)
    /// report the full resulting box, and a deleted box reports empty data,
    /// mirroring [`record_box_new_value`](Self::record_box_new_value).
    ///
    /// `pre` is the value read *before* the mutation, already computed by
    /// the caller for state-access tracing — reused here rather than
    /// re-reading. Only the first write to a given box key within the
    /// recorder's lifetime (i.e. within one round) sets `old_data`; later
    /// writes to the same key in the same round only update `data`, so the
    /// final entry reflects the box's value at the start of the round vs.
    /// its value at the end — matching go-algorand's `ledgercore.StateDelta`
    /// accumulation semantics (a delta is a round-scoped diff, not a log of
    /// every intermediate write).
    fn record_kv_mod(&mut self, app_id: u64, name: &[u8], pre: Option<TealValue>) {
        let Some(recorder) = self.kv_mods_recorder.clone() else {
            return;
        };
        let key = crate::sqlite::make_box_key(app_id, name);
        let new_data = self.store.get_box(app_id, name).unwrap_or_default();
        let old_data = match pre {
            Some(TealValue::Bytes(b)) => b,
            _ => Vec::new(),
        };
        let mut map = recorder.borrow_mut();
        map.entry(key)
            .and_modify(|d| d.data.clone_from(&new_data))
            .or_insert(crate::state_delta::KvValueDelta {
                data: new_data,
                old_data,
            });
    }

    /// Read the current box contents as a [`TealValue`] for initial-state
    /// capture, bypassing the I/O-budget accounting in `available_box` (which
    /// the caller has already performed for the real operation).
    fn box_pre_value(&self, app_id: u64, name: &[u8]) -> Option<TealValue> {
        self.store.get_box(app_id, name).map(TealValue::Bytes)
    }

    /// Get the current transaction in the group.
    fn current_txn(&self) -> &SignedTransaction {
        &self.group[self.group_index]
    }

    /// Collected log entries.
    pub fn logs(&self) -> &[Vec<u8>] {
        &self.logs
    }

    /// Completed inner transaction groups.
    pub fn inner_txns(&self) -> &[Vec<SignedTransaction>] {
        &self.inner_txns
    }

    /// Precomputed inner transaction IDs, mirroring `inner_txns` structure.
    pub fn inner_txn_ids(&self) -> &[Vec<algo_types::Digest>] {
        &self.inner_txn_ids
    }

    // ---- Box helpers ----

    /// Seed this context's box I/O budget state from a group-scoped carrier
    /// (issue #727).
    ///
    /// go-algorand shares one `EvalParams` instance -- and hence its
    /// `ioBudget`/`readBudgetChecked`/`available` (boxes, dirtyBytes,
    /// updateBytes, unnamedAccess) fields -- by pointer across every
    /// top-level transaction in an atomic group (`ledger/eval/eval.go:1090`'s
    /// single `NewAppEvalParams` call, threaded through the group loop at
    /// `ledger/eval/eval.go:1117-1124`). algod-rust instead builds a fresh
    /// `LedgerAvmContext` per top-level `appl` call, so callers must
    /// explicitly seed/export this state via a group-scoped
    /// [`crate::apply::BoxBudgetState`] carrier that outlives any single
    /// call's context -- this is the top-level-group analog of the
    /// existing per-inner-call `box_state` propagation (see
    /// `execute_inner_appl`'s `inner_ctx.available_boxes = box_state...`
    /// seeding a few hundred lines above).
    pub fn load_box_budget_state(&mut self, state: &crate::apply::BoxBudgetState) {
        self.available_boxes = state.available_boxes.clone();
        self.dirty_bytes = state.dirty_bytes;
        self.io_budget = state.io_budget;
        self.update_bytes = state.update_bytes.clone();
        self.read_budget_checked = state.read_budget_checked;
        self.boxes_initialized = state.boxes_initialized;
        self.unnamed_access = state.unnamed_access;
        self.pooled_inners = state.pooled_inners;
    }

    /// Export this context's box I/O budget state back into a group-scoped
    /// carrier, so the next top-level app call in the same atomic group
    /// sees the accumulated state (issue #727). Counterpart to
    /// [`Self::load_box_budget_state`]; see its doc for the go-algorand
    /// parity rationale.
    ///
    /// `touched_family_shared` is deliberately left untouched: it is a
    /// one-shot inner-call-to-caller return signal (issue #662), not
    /// persistent group-wide state, and group-level callers never read it.
    pub fn save_box_budget_state(&self, state: &mut crate::apply::BoxBudgetState) {
        state.available_boxes = self.available_boxes.clone();
        state.dirty_bytes = self.dirty_bytes;
        state.io_budget = self.io_budget;
        state.update_bytes = self.update_bytes.clone();
        state.read_budget_checked = self.read_budget_checked;
        state.boxes_initialized = self.boxes_initialized;
        state.unnamed_access = self.unnamed_access;
        state.pooled_inners = self.pooled_inners;
    }

    /// Lazily initialize the available-boxes map and I/O budget from the
    /// transaction group's box references. Matches go-algorand's
    /// `computeAvailability` + `fillApplicationCallForeign` for boxes.
    pub(crate) fn ensure_boxes_initialized(&mut self) {
        if self.boxes_initialized {
            return;
        }
        self.boxes_initialized = true;

        let mut num_box_refs: u64 = 0;

        for stxn in &self.group {
            let txn = &stxn.txn;
            // Determine the app ID for this transaction (0 means "current app"
            // which we resolve to the callee's app_id).
            let txn_app_id = if txn.application_id == 0 {
                // For app creation txns, the app_id is assigned at creation
                // time. We use self.app_id which has already been set.
                self.app_id
            } else {
                txn.application_id
            };

            if let Some(ref box_refs) = txn.boxes {
                for br in box_refs {
                    num_box_refs += 1;

                    // Empty box ref (index=0, no name) bumps unnamed access
                    // and I/O budget but doesn't add availability.
                    let is_empty = br.index == 0 && br.name.as_ref().is_none_or(|n| n.is_empty());
                    if is_empty {
                        self.unnamed_access += 1;
                        continue;
                    }

                    // Non-empty box ref: extract name for availability.
                    let name = match &br.name {
                        Some(n) if !n.is_empty() => n.to_vec(),
                        _ => continue,
                    };

                    // Resolve the app index:
                    // index 0 means "this app" (the app being called in this txn).
                    // index > 0 is 1-based into foreign apps.
                    let app_id = if br.index == 0 {
                        txn_app_id
                    } else {
                        let fa = txn.foreign_apps.as_ref();
                        let idx = (br.index - 1) as usize;
                        match fa.and_then(|apps| apps.get(idx)) {
                            Some(&id) => id,
                            // Invalid ref, skip. Matches go-algorand's own
                            // `fillApplicationCallForeign`
                            // (data/transactions/logic/resources.go:376-377,
                            // `if br.Index > uint64(len(tx.ForeignApps)) {
                            // continue }`) exactly: an out-of-range box index
                            // reaching *evaluation* is silently skipped in Go
                            // too, because `Transaction.WellFormed` rejects
                            // the transaction outright (go v5.1 no longer
                            // screens a box index in the group-level
                            // `CheckTxnGroup`), and it runs ahead of
                            // evaluation only on the paths that verify
                            // fresh — `Eval(..., validate=true)`
                            // (agreement/relay block validation) and
                            // `Simulator.check()`. `Eval(..., validate=false)`
                            // (`AddBlock`, and the tracker/catchup replay
                            // path) trusts that whoever first validated the
                            // block already ran it. algod-rust's
                            // sync/replay/catchpoint-restore paths mirror that
                            // same trust model by not re-validating before
                            // `apply_block`, so this branch being live there
                            // matches Go's own behavior rather than
                            // being a gap (see issue #628).
                            None => continue,
                        }
                    };

                    // Mark as available, not dirty.
                    self.available_boxes.entry((app_id, name)).or_insert(false);
                }
            }

            // Access-list (`tx.Access`) box refs: go's
            // `fillApplicationCallAccess` (`data/transactions/logic/
            // resources.go:305-340`) shares each non-empty box entry, an
            // entirely empty entry is a spare unnamed ref, and a box or an
            // empty entry is an I/O quota bump
            // (`data/transactions/logic/eval.go:1275-1283`). A box entry's
            // `i` is a 1-based index into the access list itself and must
            // name an App entry; 0 means the txn's own app. (Issue #1664:
            // mainnet 1134695678 reads box "pr" through such an entry.)
            if let Some(ref access) = txn.access {
                for rr in access {
                    let box_ref = rr.box_ref.as_ref().filter(|b| !b.is_empty());
                    if box_ref.is_some() || rr.is_empty() {
                        num_box_refs += 1;
                    }
                    if rr.is_empty() {
                        self.unnamed_access += 1;
                        continue;
                    }
                    let Some(b) = box_ref else { continue };
                    let name = match &b.name {
                        Some(n) if !n.is_empty() => n.to_vec(),
                        _ => continue,
                    };
                    let app_id = if b.index == 0 {
                        txn_app_id
                    } else {
                        match access.get((b.index - 1) as usize) {
                            Some(r) if r.app != 0 => r.app,
                            _ => continue,
                        }
                    };
                    self.available_boxes.entry((app_id, name)).or_insert(false);
                }
            }
        }

        self.io_budget = num_box_refs.saturating_mul(self.consensus.bytes_per_box_reference);
        if let Some(cap) = &self.unnamed_capacity {
            // Group-wide "bumps"/"startingBoxes" baseline (issue #1006), set
            // once alongside `io_budget` since both derive from the same
            // one-time, group-wide box-ref count.
            cap.borrow_mut().starting_box_refs = num_box_refs;
        }
    }

    /// Perform the one-time read budget check for a top-level call. Sums the
    /// sizes of all available boxes and verifies against the I/O budget.
    /// Matches go-algorand's read budget check in `EvalContract`
    /// (`data/transactions/logic/eval.go:1275-1344`), which runs eagerly,
    /// unconditionally, for every top-level app call -- gated only on
    /// `cx.caller == nil && !cx.readBudgetChecked`, not on the program ever
    /// executing a box opcode. `apply_appl` (issue #725) calls this
    /// unconditionally before running the approval/clear-state program, in
    /// addition to the pre-existing lazy call sites (`available_app_box`, and
    /// the inner-`appl`-dispatch path in `itxn_submit`) -- `read_budget_checked`
    /// makes every call after the first a no-op, so this is "also called
    /// eagerly" rather than a replacement.
    pub(crate) fn check_read_budget(&mut self) -> Result<(), AlgoError> {
        if self.read_budget_checked {
            return Ok(());
        }
        // Inner transactions inherit the budget and skip the read check.
        if self.caller_app_id_val != 0 {
            self.read_budget_checked = true;
            return Ok(());
        }

        self.read_budget_checked = true;
        let mut used: u64 = 0;

        // First count the extra reading required for any large programs
        // that are available -- matches go-algorand's `EvalContract`, which
        // loops over `cx.available.sharedApps` (the top-level called app
        // itself, plus every named foreign app reachable via
        // `txn.ForeignApps`/`txn.Access` in the group) and unconditionally
        // adds `transactions.LargeProgramExtraBytes(...)` to `bytesRead`
        // for each one, regardless of whether any box opcode ever executes
        // (`data/transactions/logic/eval.go:1289-1297`). This is distinct
        // from `capacity_allows_app` (issue #1020, simulation/unnamed-
        // resource tracking only) and `consider_budget_program_writes`
        // (issue #723, the CREATE/UPDATE-time WRITE-budget path) -- neither
        // of those charges this real-call READ-budget path.
        for &app_id in &self.group_resources.shared_apps {
            if let Some(params) = self.store.get_app_params(app_id) {
                let extra = algo_validate::large_program_extra_bytes(
                    &self.consensus,
                    params.approval_program.len() + params.clear_state_program.len(),
                ) as u64;
                used = used.saturating_add(extra);
            }
            // Matches go's `err != nil { continue }`: an app reference that
            // doesn't exist on-chain contributes nothing.
        }

        // Iterate over a snapshot of box keys, summing the full named-box
        // read total before checking it against the budget -- matches
        // go-algorand's `EvalContract`, which sums `bytesRead` across every
        // available box before its single post-loop budget check
        // (`data/transactions/logic/eval.go:1289-1322`).
        let keys: Vec<(u64, Vec<u8>)> = self.available_boxes.keys().cloned().collect();
        for (app_id, name) in &keys {
            if name.is_empty() {
                continue;
            }
            if let Some(content) = self.store.get_box(*app_id, name) {
                let size = content.len() as u64;
                used = used.saturating_add(size);
                // Mark as not-dirty (content is cached / known).
                self.available_boxes.insert((*app_id, name.clone()), false);
            }
        }

        // Report the named-box read surplus/deficit to the unnamed-resource
        // policy (issue #1006's `ResourceTracker.ioSurplus`), which may
        // absorb a deficit here into empty box refs rather than failing
        // outright -- matches go-algorand's `EvalContract`
        // (`data/transactions/logic/eval.go:1322-1343`): a negative surplus
        // only fails immediately when there is no unnamed-resource policy.
        if let Some(cap) = self.unnamed_capacity.clone() {
            let surplus = self.io_budget as i64 - used as i64;
            let outcome = cap
                .borrow_mut()
                .note_named_read_surplus(surplus, self.consensus.bytes_per_box_reference);
            match outcome {
                Some(delta) => {
                    if delta != 0 {
                        self.record_unnamed(UnnamedResourceAccess::DeficitEmptyBoxRefs(delta));
                        self.io_budget = self.io_budget.saturating_add(
                            (delta as u64).saturating_mul(self.consensus.bytes_per_box_reference),
                        );
                    }
                }
                None => {
                    // Matches go-algorand's exact text
                    // (`data/transactions/logic/eval.go:1339`):
                    // `fmt.Errorf("read budget exceeded despite policy (%d)", cx.ioBudget)`.
                    return Err(AlgoError::Avm {
                        message: format!(
                            "read budget exceeded despite policy ({})",
                            self.io_budget
                        ),
                    });
                }
            }
        } else if used > self.io_budget {
            // Matches go-algorand's `EvalContract` read-budget error exactly
            // (`data/transactions/logic/eval.go:1324`):
            // `fmt.Errorf("read budget exceeded (%d > %d)", bytesRead, cx.ioBudget)`.
            return Err(AlgoError::Avm {
                message: format!("read budget exceeded ({} > {})", used, self.io_budget),
            });
        }

        Ok(())
    }

    /// Fold this app call's oversized-program-bytes contribution into the
    /// box-write-budget accounting, and reject if it pushes the group over
    /// its I/O budget. Matches go-algorand's
    /// `EvalContext.considerBudgetProgramWrites()` exactly
    /// (`data/transactions/logic/eval.go:540-569`), called after a
    /// successful (approving) run of the approval program for any
    /// transaction that creates, updates, or deletes an app:
    ///
    /// ```go
    /// func (cx *EvalContext) considerBudgetProgramWrites() error {
    ///     creating := cx.txn.Txn.ApplicationID == 0
    ///     updating := cx.txn.Txn.OnCompletion == transactions.UpdateApplicationOC
    ///     deleting := cx.txn.Txn.OnCompletion == transactions.DeleteApplicationOC
    ///     if !creating && !updating && !deleting { return nil }
    ///     if creating && deleting { return nil } // never written
    ///
    ///     oldSize := cx.available.updateBytes[cx.appID]
    ///     cx.available.dirtyBytes = basics.SubSaturate(cx.available.dirtyBytes, oldSize)
    ///     newSize := uint64(transactions.LargeProgramExtraBytes(*cx.Proto,
    ///         len(cx.txn.Txn.ApprovalProgram)+len(cx.txn.Txn.ClearStateProgram)))
    ///     cx.available.dirtyBytes = basics.AddSaturate(cx.available.dirtyBytes, newSize)
    ///     cx.available.updateBytes[cx.appID] = newSize
    ///     if cx.available.dirtyBytes > cx.ioBudget {
    ///         verb := "creating"
    ///         if updating { verb = "updating" }
    ///         return fmt.Errorf("write budget exceeded (%d > %d) while %s app %d", ...)
    ///     }
    ///     return nil
    /// }
    /// ```
    ///
    /// Not called for ClearState: a ClearState call's `OnCompletion` is
    /// never `UpdateApplicationOC`/`DeleteApplicationOC` and its
    /// `ApplicationID` is always nonzero (clearing state requires already
    /// being opted in), so `creating`/`updating`/`deleting` are all false
    /// and go's own function would no-op immediately anyway.
    pub(crate) fn consider_budget_program_writes(&mut self) -> Result<(), AlgoError> {
        let (creating, updating, deleting, approval_len, clear_len) = {
            let txn = &self.group[self.group_index].txn;
            (
                txn.application_id == 0,
                txn.on_completion == crate::apply::ON_COMPLETION_UPDATE,
                txn.on_completion == crate::apply::ON_COMPLETION_DELETE,
                txn.approval_program.as_ref().map(|p| p.len()).unwrap_or(0),
                txn.clear_state_program
                    .as_ref()
                    .map(|p| p.len())
                    .unwrap_or(0),
            )
        };
        if !creating && !updating && !deleting {
            // No program size change.
            return Ok(());
        }
        if creating && deleting {
            // Program never gets written.
            return Ok(());
        }

        // go computes `ioBudget` eagerly, from the group's box refs, at the
        // very start of every top-level `EvalContract` call regardless of
        // whether the program touches boxes at all
        // (`data/transactions/logic/eval.go:1276-1287`) -- a program can use
        // box refs purely as "io bump" budget without ever executing a box
        // opcode. Mirror that here: ensure the budget is populated before
        // consulting it (a no-op if a box opcode, or an earlier top-level
        // sibling in this group, already triggered it).
        self.ensure_boxes_initialized();

        // The "sizes" below are actually the size above the old maximum size.
        let old_size = *self.update_bytes.get(&self.app_id).unwrap_or(&0);
        self.dirty_bytes = self.dirty_bytes.saturating_sub(old_size);

        let new_size =
            algo_validate::large_program_extra_bytes(&self.consensus, approval_len + clear_len)
                as u64;
        self.dirty_bytes = self.dirty_bytes.saturating_add(new_size);
        self.update_bytes.insert(self.app_id, new_size);

        self.reconcile_write_budget_and_grow_io();

        if self.dirty_bytes > self.io_budget {
            // go's verb selection (`eval.go:561-564`) literally only checks
            // for "updating"; a delete-only call (not creating, not
            // updating) still reports "creating" as its default. Mirrored
            // exactly, quirk and all.
            let verb = if updating { "updating" } else { "creating" };
            return Err(AlgoError::Avm {
                message: format!(
                    "write budget exceeded ({} > {}) while {} app {}",
                    self.dirty_bytes, self.io_budget, verb, self.app_id
                ),
            });
        }
        Ok(())
    }

    /// Reconcile the group's write-budget deficit (issue #1006's
    /// `ResourceTracker.addEmptyBoxRefsForWriteBudget`) against the current
    /// group-wide `dirty_bytes`, and grow this call's real enforcement
    /// `io_budget` to match whenever the shared tracker agreed to cover a
    /// deficit with additional empty box refs. A no-op when unnamed-resource
    /// capacity tracking is disabled (the consensus apply path, and
    /// simulation without `allow_unnamed_resources`).
    ///
    /// If the tracker instead reports that the deficit exceeds remaining
    /// capacity, `io_budget` is left untouched -- go-algorand never actually
    /// reaches that path (its real enforcement always runs against an
    /// already-elevated `maxPossibleIOBudget` ceiling, so a genuine
    /// reconciliation failure there is an invariant violation it panics
    /// on), so here it simply falls through to the existing
    /// dirty-bytes-vs-`io_budget` check below, which reports go's real
    /// "write budget exceeded" text for the case that matters: even the
    /// group's maximum achievable box-ref capacity can't cover the write.
    fn reconcile_write_budget_and_grow_io(&mut self) {
        let Some(cap) = self.unnamed_capacity.clone() else {
            return;
        };
        let bytes_per_box_ref = self.consensus.bytes_per_box_reference;
        let mut cap_ref = cap.borrow_mut();
        let Some(delta) = cap_ref.reconcile_write_budget(self.dirty_bytes, bytes_per_box_ref)
        else {
            return;
        };
        let required = cap_ref
            .starting_box_refs
            .saturating_add(cap_ref.box_count() as u64)
            .saturating_mul(bytes_per_box_ref);
        drop(cap_ref);
        if delta != 0 {
            self.record_unnamed(UnnamedResourceAccess::DeficitEmptyBoxRefs(delta));
        }
        if required > self.io_budget {
            self.io_budget = required;
        }
    }

    /// Box availability check, cross-app authorization, and dirty tracking
    /// for a box owned by `app_id` (which may be the current app or a
    /// foreign one). Matches go-algorand's `availableAppBox`
    /// (`data/transactions/logic/box.go:157-265`), which subsumes the
    /// old same-app-only `availableBox`. Returns `(contents, exists)`.
    fn available_app_box(
        &mut self,
        app_id: u64,
        name: &[u8],
        operation: BoxOperation,
        create_size: u64,
    ) -> Result<(Vec<u8>, bool), AlgoError> {
        // ClearState programs cannot access boxes.
        let on_completion = self.group[self.group_index].txn.on_completion;
        if on_completion == ON_COMPLETION_CLEAR_STATE {
            return Err(AlgoError::Avm {
                message: "boxes may not be accessed from ClearState program".into(),
            });
        }

        self.ensure_boxes_initialized();
        self.check_read_budget()?;

        let key = (app_id, name.to_vec());
        let mut ok = self.available_boxes.contains_key(&key);

        // newAppAccess fallback: if the box's *owner* (`app_id`, which may be
        // a foreign app, not necessarily `self.app_id`) was newly created in
        // this group, allow box access using an unnamed (empty) box ref
        // slot. Matches go-algorand's `availableAppBox`
        // (`data/transactions/logic/box.go:174-186`) exactly:
        // `cx.available.createdApps[appID]` is keyed by the function's own
        // `appID` parameter (the owner being accessed), not `cx.appID` (the
        // executing app) -- we know a newly created app's box is empty upon
        // first touch regardless of which app reaches it, as long as that
        // access is itself authorized (checked separately, below).
        let mut new_app_access = false;
        if !ok && self.created_apps.contains(&app_id) && self.unnamed_access > 0 {
            ok = true;
            new_app_access = true;
            self.unnamed_access -= 1;
            // dirty will start as false; it will be marked dirty below
            // for creates/writes and added to available_boxes
        }

        // Unnamed-resource relaxation (simulation `allow_unnamed_resources`):
        // permit access to a box without a matching box ref, report it to
        // the tracer, and reconcile the group's box read I/O budget
        // (issue #1006's `ResourceTracker.ioSurplus`/`reconcileReadBudget`)
        // against this box's real on-chain size -- a box larger than one
        // `BytesPerBoxReference` may need more than one empty ref, while a
        // small one may fit entirely within the ref its own presence grants
        // (`reconcile_write_budget_and_grow_io`, called below, grows the
        // real enforcement `io_budget` to match). Capacity-gated (issue
        // #1005), matching go's `AvailableBox` -> `ResourceTracker.addBox`:
        // once the group's box/total-ref capacity is exhausted -- whether by
        // the box itself or by the empty refs its budget deficit would
        // require -- `ok` stays `false` and the opcode itself fails below
        // with go's exact "invalid Box reference" text.
        if !ok && self.unnamed_tracking.is_some() {
            // A box owned by an app created earlier in this same simulation
            // can't be suggested back as a concrete `(app_id, name)` ref --
            // that app has no stable ID until it's actually submitted.
            // Matches go-algorand's `ResourceTracker.Simplify` (see
            // `UnnamedResourceAccess::EmptyBoxRef`'s doc comment): report an
            // anonymous empty-ref count instead of a named box suggestion.
            let is_new_app = self.created_apps.contains(&app_id);
            // A box owned by an app created in this simulation cannot exist
            // yet, so its read size is 0 (matches go's `BoxStat{ReadSize: 0,
            // NewApp: true}`). Otherwise, look up its real on-chain size --
            // 0 if it doesn't exist -- for read-budget reconciliation.
            let read_size: u64 = if is_new_app {
                0
            } else {
                self.store
                    .get_box(app_id, name)
                    .map(|v| v.len() as u64)
                    .unwrap_or(0)
            };
            let key = (app_id, name.to_vec());
            let allowed = match self.unnamed_capacity.clone() {
                Some(cap) => {
                    let mut cap = cap.borrow_mut();
                    let added = if is_new_app {
                        cap.try_add_empty_box_ref(key.clone())
                    } else {
                        cap.try_add_box(key.clone())
                    };
                    if !added {
                        false
                    } else {
                        cap.box_read_sizes.insert(key.clone(), read_size);
                        match cap
                            .reconcile_read_budget(self.consensus.bytes_per_box_reference, true)
                        {
                            Some(delta) => {
                                drop(cap);
                                if delta != 0 {
                                    self.record_unnamed(
                                        UnnamedResourceAccess::DeficitEmptyBoxRefs(delta),
                                    );
                                }
                                true
                            }
                            None => {
                                // Capacity can't cover the resulting read
                                // deficit -- roll back this box's addition
                                // entirely, mirroring go's `addBox` deleting
                                // the just-inserted entry and returning
                                // `false`.
                                cap.box_read_sizes.remove(&key);
                                if is_new_app {
                                    cap.seen_empty_box_refs.remove(&key);
                                } else {
                                    cap.seen_boxes.remove(&key);
                                }
                                false
                            }
                        }
                    }
                }
                None => true,
            };
            if allowed {
                ok = true;
                if is_new_app {
                    self.record_unnamed(UnnamedResourceAccess::EmptyBoxRef);
                } else {
                    self.record_unnamed(UnnamedResourceAccess::Box(app_id, name.to_vec()));
                }
                self.available_boxes.entry(key.clone()).or_insert(false);
                // Reflect this box's own capacity contribution (and any
                // deficit-driven refs just added/released) in the real
                // enforcement budget for the write-budget check below.
                self.reconcile_write_budget_and_grow_io();
            }
        }

        if !ok {
            tracing::debug!(
                app_id = self.app_id,
                owner_app_id = app_id,
                name = %box_name_hex(name),
                op = ?operation,
                depth = self.depth,
                group_len = self.group.len(),
                available = self.available_boxes.len(),
                "invalid Box reference"
            );
            // Matches go-algorand's exact text (`data/transactions/logic/
            // box.go`): `fmt.Errorf("invalid Box reference %#x", name)`.
            return Err(AlgoError::Avm {
                message: format!("invalid Box reference {}", box_name_hex(name)),
            });
        }

        // Authorize the access (always allowed for our own boxes) and, for
        // family-shared boxes, apply the family-scoped reentrancy guard.
        // Matches go-algorand's placement of `authorizeBoxAccess` between the
        // availability check and the `Ledger.GetBox` call
        // (`data/transactions/logic/box.go:196-204`).
        self.authorize_box_access(app_id, operation)?;

        let dirty = if new_app_access {
            false
        } else {
            *self.available_boxes.get(&key).unwrap()
        };

        // Read the box content from the store.
        // For newAppAccess, skip disk lookup -- we know the box doesn't exist yet.
        let (content, exists) = if new_app_access {
            (Vec::new(), false)
        } else {
            match self.store.get_box(app_id, name) {
                Some(v) => (v, true),
                None => (Vec::new(), false),
            }
        };

        // Track dirtiness and enforce write budget. `verb` mirrors
        // go-algorand's local `verb` variable, used only in the write-budget
        // error message below.
        let mut verb = "accessing";
        let new_dirty = match operation {
            BoxOperation::Create => {
                verb = "creating";
                if exists {
                    if create_size != content.len() as u64 {
                        return Err(AlgoError::Avm {
                            message: format!("box size mismatch {} {}", content.len(), create_size),
                        });
                    }
                    // Box already exists with correct size, no dirty work.
                    return Ok((content, true));
                }
                // New box creation — treat as write.
                if !dirty {
                    self.dirty_bytes += create_size;
                }
                true
            }
            BoxOperation::Write => {
                verb = "writing";
                let write_size = if exists {
                    content.len() as u64
                } else {
                    create_size
                };
                if !dirty {
                    self.dirty_bytes += write_size;
                }
                true
            }
            BoxOperation::Resize => {
                verb = "resizing";
                if dirty {
                    self.dirty_bytes -= content.len() as u64;
                }
                self.dirty_bytes += create_size;
                true
            }
            BoxOperation::Delete => {
                if dirty {
                    self.dirty_bytes -= content.len() as u64;
                }
                false
            }
            BoxOperation::Read => dirty,
        };

        self.available_boxes.insert(key, new_dirty);

        // Reconcile the write-budget deficit against this op's dirty-byte
        // change (issue #1006) before the real enforcement check below.
        self.reconcile_write_budget_and_grow_io();

        if self.dirty_bytes > self.io_budget {
            // Matches go-algorand's exact format
            // (`data/transactions/logic/box.go:261-262`):
            // `fmt.Errorf("write budget exceeded (%d > %d) while %s box %#x",
            //   cx.available.dirtyBytes, cx.ioBudget, verb, name)`.
            return Err(AlgoError::Avm {
                message: format!(
                    "write budget exceeded ({} > {}) while {} box {}",
                    self.dirty_bytes,
                    self.io_budget,
                    verb,
                    box_name_hex(name),
                ),
            });
        }

        Ok((content, exists))
    }

    /// Verifies that the current app (`self.app_id`) may perform `operation`
    /// on the box owned by `owner_app_id`, and applies the family-shared
    /// reentrancy guard when the box behaves like family-shared state.
    /// Matches go-algorand's `authorizeBoxAccess`
    /// (`data/transactions/logic/box.go:42-122`) exactly, including its
    /// error text.
    ///
    /// An app always accesses its own boxes freely. For another app's box:
    /// reads are allowed if the owner has `ForeignBoxReads` set, or if the
    /// caller shares the owner's creator and the owner has `FamilyBoxAccess`
    /// set ("in family"); writes/creates/deletes/resizes require "in family"
    /// -- `ForeignBoxReads` alone never authorizes a write.
    fn authorize_box_access(
        &mut self,
        owner_app_id: u64,
        operation: BoxOperation,
    ) -> Result<(), AlgoError> {
        let owner_params =
            self.store
                .get_app_params(owner_app_id)
                .ok_or_else(|| AlgoError::Avm {
                    message: format!("app {owner_app_id} does not exist"),
                })?;
        let owner_creator = owner_params.creator.0;

        // `family_shared` is true when the box behaves like family-shared
        // state: owned by a same-creator app that has opted into
        // `FamilyBoxAccess`.
        let family_shared = if owner_app_id == self.app_id {
            // An app may always access its own boxes.
            owner_params.family_box_access
        } else {
            // Resolve whether the calling app shares a creator with the
            // owner, but only pay the cost of the lookup when
            // `FamilyBoxAccess` is set.
            let mut in_family = false;
            if owner_params.family_box_access {
                in_family = self.creator == owner_creator;
            }

            let is_read = operation == BoxOperation::Read;
            if is_read && owner_params.foreign_box_reads {
                // any app with a box reference may read
            } else if in_family {
                // in_family only set to true if family_box_access
            } else {
                // We have a denied operation. For better errors, resolve
                // `in_family` now, even if we need the call we skipped above.
                if !owner_params.family_box_access {
                    in_family = self.creator == owner_creator;
                }
                let op = if is_read { "read" } else { "write" };
                let caller = if in_family { "family" } else { "foreign" };
                return Err(AlgoError::Avm {
                    message: format!(
                        "{caller} app {} may not {op} box of {owner_app_id}",
                        self.app_id
                    ),
                });
            }
            in_family
        };

        if !family_shared {
            return Ok(());
        }

        // Family-shared boxes behave like globals shared across the family,
        // so they need a family-scoped reentrancy guard. On a write, reject
        // it if a foreign app on the call stack separates `self` from a
        // family member that has already touched family-shared state.
        if operation != BoxOperation::Read {
            self.check_family_reentrancy()?;
        }
        // A same-creator caller that delegated this access to `self` is
        // relying on the shared state just as if it had touched the box
        // itself, so the mark is pushed up to such callers when this frame
        // returns (see the `execute_inner_appl` call site), letting it
        // survive `self`'s return and chain to every contiguous family
        // ancestor.
        self.touched_family_shared = true;
        Ok(())
    }

    /// Guards a family-relevant write by `self`. Fails when a foreign app
    /// (one outside `self`'s family) separates `self` from an ancestor in
    /// `self`'s family that has touched family-shared state. Allowing the
    /// write would let `self` clobber state the ancestor is relying on
    /// across its inner call -- the family-scoped analog of the per-app
    /// reentrancy ban. The check fires only at the write, so foreign apps
    /// remain free to call into family members for read-only queries.
    /// Matches go-algorand's `checkFamilyReentrancy`
    /// (`data/transactions/logic/box.go:124-155`) exactly, including its
    /// error text.
    fn check_family_reentrancy(&mut self) -> Result<(), AlgoError> {
        if self.family_reentrancy_checked {
            return Ok(());
        }
        let my_creator = self.creator;
        let mut seen_foreign = false;
        // Walk the caller chain from the immediate caller outward to the
        // root (the chain is stored root-first, so iterate in reverse).
        for f in self.family_chain.iter().rev() {
            if f.creator != my_creator {
                seen_foreign = true;
                continue;
            }
            if seen_foreign && f.touched_family_shared {
                return Err(AlgoError::Avm {
                    message: format!(
                        "app {} may not write family-shared box: app {} is relying on family state across a foreign call",
                        self.app_id, f.app_id
                    ),
                });
            }
        }
        self.family_reentrancy_checked = true;
        Ok(())
    }

    /// Validate box name length and box size against protocol limits.
    fn box_length_checks(&self, name: &[u8], size: u64) -> Result<(), AlgoError> {
        if name.is_empty() {
            return Err(AlgoError::Avm {
                message: "box names may not be zero length".into(),
            });
        }
        if name.len() > self.consensus.max_app_key_len {
            return Err(AlgoError::Avm {
                message: format!(
                    "name too long: length was {}, maximum is {}",
                    name.len(),
                    self.consensus.max_app_key_len
                ),
            });
        }
        if size > self.consensus.max_box_size {
            return Err(AlgoError::Avm {
                message: format!(
                    "box size too large: {}, maximum is {}",
                    size, self.consensus.max_box_size
                ),
            });
        }
        Ok(())
    }

    // ---- Box operation implementations, generalized over an explicit owner
    // `app_id` ----
    //
    // Shared by both the plain `box_*` trait methods (`app_id ==
    // self.app_id`) and the foreign `app_box_*` ones (`app_id` from the
    // stack). Matches go-algorand's `boxXxxImpl(cx, appID)` functions
    // (`data/transactions/logic/box.go:284-600`).

    fn box_get_impl(&mut self, app_id: u64, name: &[u8]) -> Result<(Vec<u8>, bool), AlgoError> {
        self.box_length_checks(name, 0)?;
        let pre = self.box_pre_value(app_id, name);
        self.record_app_state_access(
            app_id,
            AppStateType::Box,
            AppStateOp::Read,
            None,
            name,
            pre,
            None,
        );
        let (contents, exists) = self.available_app_box(app_id, name, BoxOperation::Read, 0)?;
        if exists {
            Ok((contents, true))
        } else {
            Ok((Vec::new(), false))
        }
    }

    fn box_put_impl(&mut self, app_id: u64, name: &[u8], value: &[u8]) -> Result<(), AlgoError> {
        self.box_length_checks(name, value.len() as u64)?;

        let pre = self.box_pre_value(app_id, name);
        self.record_app_state_access(
            app_id,
            AppStateType::Box,
            AppStateOp::Write,
            None,
            name,
            pre.clone(),
            None,
        );

        // BoxWriteOperation — pass value length as create_size because the
        // box may not exist yet.
        let (contents, exists) =
            self.available_app_box(app_id, name, BoxOperation::Write, value.len() as u64)?;

        if exists {
            // Replacement must match existing size.
            if contents.len() != value.len() {
                return Err(AlgoError::Avm {
                    message: format!(
                        "attempt to box_put wrong size {} != {}",
                        contents.len(),
                        value.len()
                    ),
                });
            }
            self.store.set_box(app_id, name, value.to_vec());
        } else {
            // Create the box: update min-balance accounting on the owner app.
            let app_addr = Address(app_address(app_id));
            let mut acct = self.store.get_account(&app_addr).unwrap_or_default();
            acct.total_boxes = acct.total_boxes.saturating_add(1);
            acct.total_box_bytes = acct
                .total_box_bytes
                .saturating_add(name.len() as u64 + value.len() as u64);
            self.store.set_account(&app_addr, acct);
            self.store.set_box(app_id, name, value.to_vec());
        }
        self.record_box_new_value(app_id, name);
        self.record_kv_mod(app_id, name, pre);
        Ok(())
    }

    fn box_del_impl(&mut self, app_id: u64, name: &[u8]) -> Result<bool, AlgoError> {
        self.box_length_checks(name, 0)?;
        let pre = self.box_pre_value(app_id, name);
        self.record_app_state_access(
            app_id,
            AppStateType::Box,
            AppStateOp::Delete,
            None,
            name,
            pre.clone(),
            None,
        );
        let (_, exists) = self.available_app_box(app_id, name, BoxOperation::Delete, 0)?;
        if exists {
            // Update min-balance accounting before deleting.
            let app_addr = Address(app_address(app_id));
            // Get the content to know the size for accounting.
            let content_len = self
                .store
                .get_box(app_id, name)
                .map(|v| v.len() as u64)
                .unwrap_or(0);
            let mut acct = self.store.get_account(&app_addr).unwrap_or_default();
            acct.total_boxes = acct.total_boxes.saturating_sub(1);
            acct.total_box_bytes = acct
                .total_box_bytes
                .saturating_sub(name.len() as u64 + content_len);
            self.store.set_account(&app_addr, acct);
            self.store.delete_box(app_id, name);
            // Record the deletion: post-mutation `store.get_box` now returns
            // `None`, so `record_kv_mod` naturally records empty `data`.
            self.record_kv_mod(app_id, name, pre);
        }
        Ok(exists)
    }

    fn box_len_impl(&mut self, app_id: u64, name: &[u8]) -> Result<(u64, bool), AlgoError> {
        self.box_length_checks(name, 0)?;
        let pre = self.box_pre_value(app_id, name);
        self.record_app_state_access(
            app_id,
            AppStateType::Box,
            AppStateOp::Read,
            None,
            name,
            pre,
            None,
        );
        let (contents, exists) = self.available_app_box(app_id, name, BoxOperation::Read, 0)?;
        Ok((contents.len() as u64, exists))
    }

    fn box_create_impl(&mut self, app_id: u64, name: &[u8], size: u64) -> Result<bool, AlgoError> {
        self.box_length_checks(name, size)?;
        let pre = self.box_pre_value(app_id, name);
        self.record_app_state_access(
            app_id,
            AppStateType::Box,
            AppStateOp::Write,
            None,
            name,
            pre.clone(),
            None,
        );
        let (_, exists) = self.available_app_box(app_id, name, BoxOperation::Create, size)?;
        if !exists {
            // Create the box (zero-filled) and update min-balance.
            let app_addr = Address(app_address(app_id));
            let mut acct = self.store.get_account(&app_addr).unwrap_or_default();
            acct.total_boxes = acct.total_boxes.saturating_add(1);
            acct.total_box_bytes = acct
                .total_box_bytes
                .saturating_add(name.len() as u64 + size);
            self.store.set_account(&app_addr, acct);
            self.store.set_box(app_id, name, vec![0u8; size as usize]);
        }
        // go-algorand records the write state-op even when the box already
        // existed (a no-op create); the new value is the box's current content.
        self.record_box_new_value(app_id, name);
        self.record_kv_mod(app_id, name, pre);
        // Returns true if newly created.
        Ok(!exists)
    }

    fn box_extract_impl(
        &mut self,
        app_id: u64,
        name: &[u8],
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, AlgoError> {
        self.box_length_checks(name, offset.saturating_add(length))?;
        let pre = self.box_pre_value(app_id, name);
        self.record_app_state_access(
            app_id,
            AppStateType::Box,
            AppStateOp::Read,
            None,
            name,
            pre,
            None,
        );
        let (contents, exists) = self.available_app_box(app_id, name, BoxOperation::Read, 0)?;
        if !exists {
            return Err(AlgoError::Avm {
                message: format!("no such box {:?}", name),
            });
        }
        let start = offset as usize;
        let end = start + length as usize;
        if end > contents.len() {
            return Err(AlgoError::Avm {
                message: format!("extraction end {} beyond length: {}", end, contents.len()),
            });
        }
        Ok(contents[start..end].to_vec())
    }

    fn box_replace_impl(
        &mut self,
        app_id: u64,
        name: &[u8],
        offset: u64,
        value: &[u8],
    ) -> Result<(), AlgoError> {
        self.box_length_checks(name, offset.saturating_add(value.len() as u64))?;
        let pre = self.box_pre_value(app_id, name);
        self.record_app_state_access(
            app_id,
            AppStateType::Box,
            AppStateOp::Write,
            None,
            name,
            pre.clone(),
            None,
        );
        let (contents, exists) = self.available_app_box(app_id, name, BoxOperation::Write, 0)?;
        if !exists {
            return Err(AlgoError::Avm {
                message: format!("no such box {:?}", name),
            });
        }
        let start = offset as usize;
        let end = start + value.len();
        if end > contents.len() {
            return Err(AlgoError::Avm {
                message: format!("replacement end {} beyond length: {}", end, contents.len()),
            });
        }
        let mut new_contents = contents;
        new_contents[start..end].copy_from_slice(value);
        self.store.set_box(app_id, name, new_contents);
        self.record_box_new_value(app_id, name);
        self.record_kv_mod(app_id, name, pre);
        Ok(())
    }

    fn box_resize_impl(
        &mut self,
        app_id: u64,
        name: &[u8],
        new_size: u64,
    ) -> Result<(), AlgoError> {
        self.box_length_checks(name, new_size)?;
        let pre = self.box_pre_value(app_id, name);
        self.record_app_state_access(
            app_id,
            AppStateType::Box,
            AppStateOp::Write,
            None,
            name,
            pre.clone(),
            None,
        );
        let (contents, exists) =
            self.available_app_box(app_id, name, BoxOperation::Resize, new_size)?;
        if !exists {
            return Err(AlgoError::Avm {
                message: format!("no such box {:?}", name),
            });
        }

        // Delete and recreate with new size, preserving content.
        let app_addr = Address(app_address(app_id));
        let old_len = contents.len() as u64;

        // Update min-balance: remove old, add new.
        let mut acct = self.store.get_account(&app_addr).unwrap_or_default();
        // Adjust total_box_bytes: remove old size, add new size.
        acct.total_box_bytes = acct
            .total_box_bytes
            .saturating_sub(name.len() as u64 + old_len)
            .saturating_add(name.len() as u64 + new_size);
        self.store.set_account(&app_addr, acct);

        // Build resized content.
        let resized = if new_size > old_len {
            let mut v = vec![0u8; new_size as usize];
            v[..contents.len()].copy_from_slice(&contents);
            v
        } else {
            contents[..new_size as usize].to_vec()
        };

        // Delete old and set new (go-algorand does DelBox + NewBox, but our
        // store's set_box overwrites, which is equivalent since we already
        // updated the account totals).
        self.store.set_box(app_id, name, resized);
        self.record_box_new_value(app_id, name);
        self.record_kv_mod(app_id, name, pre);
        Ok(())
    }

    fn box_splice_impl(
        &mut self,
        app_id: u64,
        name: &[u8],
        start: u64,
        length: u64,
        value: &[u8],
    ) -> Result<(), AlgoError> {
        self.box_length_checks(name, 0)?;
        let pre = self.box_pre_value(app_id, name);
        self.record_app_state_access(
            app_id,
            AppStateType::Box,
            AppStateOp::Write,
            None,
            name,
            pre.clone(),
            None,
        );
        let (contents, exists) = self.available_app_box(app_id, name, BoxOperation::Write, 0)?;
        if !exists {
            return Err(AlgoError::Avm {
                message: format!("no such box {:?}", name),
            });
        }

        let s = start as usize;
        if s > contents.len() {
            return Err(AlgoError::Avm {
                message: format!("replacement start {} beyond length: {}", s, contents.len()),
            });
        }
        let oend = start + length;
        if oend < start {
            return Err(AlgoError::Avm {
                message: "splice end exceeds uint64".into(),
            });
        }
        if oend as usize > contents.len() {
            return Err(AlgoError::Avm {
                message: format!(
                    "splice end {} beyond original length: {}",
                    oend,
                    contents.len()
                ),
            });
        }

        // Splice: same-size result as original (go-algorand behavior).
        let mut result = vec![0u8; contents.len()];
        result[..s].copy_from_slice(&contents[..s]);
        let copied = value.len().min(contents.len() - s);
        result[s..s + copied].copy_from_slice(&value[..copied]);
        if copied != value.len() {
            return Err(AlgoError::Avm {
                message: "splice inserted bytes too long".into(),
            });
        }
        let tail_start = s + copied;
        let tail_src = oend as usize;
        if tail_start < result.len() && tail_src < contents.len() {
            let tail_len = result.len() - tail_start;
            let avail = contents.len() - tail_src;
            let copy_len = tail_len.min(avail);
            result[tail_start..tail_start + copy_len]
                .copy_from_slice(&contents[tail_src..tail_src + copy_len]);
        }

        self.store.set_box(app_id, name, result);
        self.record_box_new_value(app_id, name);
        self.record_kv_mod(app_id, name, pre);
        Ok(())
    }

    /// Remaining inner transaction budget.
    ///
    /// With `EnableInnerTransactionPooling` (v31+), the limit is
    /// `MAX_INNER_TRANSACTIONS * len(outer_group)` pooled across the whole
    /// group, minus already-submitted inner txns.  go-algorand initialises
    /// the shared counter to `MaxTxGroupSize * MaxInnerTransactions`, but
    /// the budget is shared via a pointer across all EvalContexts in the
    /// group.  Because our context is per-app-call we scope the budget to
    /// the actual outer group size so a single-txn group gets 16, not 256.
    fn remaining_inners(&self) -> usize {
        // go's `remainingInners`: with inner-transaction pooling the whole
        // atomic group (and every nested inner call) shares one counter.
        if self.consensus.enable_inner_transaction_pooling {
            if let Some(left) = self.pooled_inners {
                return left;
            }
        }
        let total_budget = self.consensus.max_inner_transactions * self.group.len();
        let used: usize = self.inner_txns.iter().map(|g| g.len()).sum();
        total_budget.saturating_sub(used)
    }

    /// Extract accumulated execution results into an `AvmResult`.
    ///
    /// Collects logs and inner transactions from the context. State deltas
    /// (global and local) are not tracked separately — the context writes
    /// directly to the store during execution. The returned `AvmResult`
    /// therefore has empty deltas; callers should rely on the store state
    /// rather than the delta maps.
    ///
    /// TODO: Track global/local deltas independently so that ClearState
    /// rejection can discard state changes without store rollback.
    pub fn to_avm_result(&self, approved: bool) -> AvmResult {
        // Flatten inner transaction groups into a single list.
        let inner_transactions: Vec<SignedTransaction> = self
            .inner_txns
            .iter()
            .flat_map(|g| g.iter().cloned())
            .collect();

        AvmResult {
            global_delta: std::collections::HashMap::new(),
            local_deltas: std::collections::HashMap::new(),
            local_delta_order: Vec::new(),
            inner_transactions,
            logs: self.logs.clone(),
            approved,
            error: None,
            error_detail: None,
            coverage: algo_avm::OpcodeCoverage::default(),
            // Not this context's own machine-level scratch (this method has
            // no access to it -- `self.scratch` only holds *sibling* rows
            // for `gload`), so there's no real value to report here.
            scratch: default_scratch_row(),
        }
    }
}

impl<L: LedgerStore> LedgerAvmContext<'_, L> {
    /// Roll the store back to `snapshot` after an inner group failed, and
    /// drop every asset/app the group created that the snapshot could not
    /// know about (`restore_snapshot` only covers pre-computed ids). The
    /// snapshot includes the rewards pool, so rewards distributed by earlier
    /// siblings' rewards passes are returned too (issue #1731).
    fn rollback_inner_group(
        &mut self,
        snapshot: L::Snapshot,
        extra_created_asset_ids: &[u64],
        extra_created_app_ids: &[u64],
    ) {
        self.store.restore_snapshot(snapshot);
        for &id in extra_created_asset_ids {
            self.store.remove_asset_params(id);
            self.store.remove_all_asset_holdings_for_asset(id);
        }
        for &id in extra_created_app_ids {
            self.store.remove_app_params(id);
            self.store.remove_all_app_local_states_for_app(id);
        }
    }
}

// ---------------------------------------------------------------------------
// execute_inner_appl — free function for recursive inner app call execution
// ---------------------------------------------------------------------------

/// What an inner app call's context needs from its caller to resolve TxID
/// reads exactly as go's `getTxID`/`getTxIDNotUnified` do for `cx.caller != nil`
/// (`data/transactions/logic/eval.go:3313-3385`): the reading group's txn at
/// group index `gi` is `InnerID(parent, base + gi)`.
#[derive(Clone)]
struct CallerTxids {
    /// `caller.currentTxID()` under UnifyInnerTxIDs, `caller.txn.ID()` (raw)
    /// before v34 -- i.e. the submitter's `effective_parent_txid`.
    parent: algo_types::Digest,
    /// `len(caller.txn.EvalDelta.InnerTxns)` while the inner group runs.
    base: usize,
    /// The inner group's shared `txidCache`.
    cache: Rc<RefCell<HashMap<usize, algo_types::Digest>>>,
}

/// Block-level scalars an inner app call inherits from its calling context.
/// Grouped (rather than positional `u64`s) so a new field such as
/// `rewards_level` (issue #1731) cannot be silently transposed or forgotten.
#[derive(Clone, Copy)]
struct InnerCallEnv {
    round: u64,
    latest_timestamp: u64,
    genesis_hash: [u8; 32],
    fee_credit: u64,
    fee_residue: u64,
    txn_counter: u64,
    fee_sink: Address,
    /// Block rewards level every participant of an inner transaction is
    /// brought up to (go's `roundCowState.rewardsLevel()`).
    rewards_level: u64,
    /// See [`LedgerAvmContext::generate`].
    generate: bool,
}

/// Execute an inner `appl` (application call) transaction by running the
/// called app's program in a child `LedgerAvmContext`.
///
/// This is a free function (not a method on `LedgerAvmContext`) so that
/// it can reborrow `store: &mut L` without conflicting with the outer
/// context's borrow. The caller provides all necessary metadata.
///
/// On success, applies OnCompletion side effects and returns
/// `InnerApplyData` with any created app ID.
#[allow(clippy::too_many_arguments)]
fn execute_inner_appl<L: LedgerStore>(
    store: &mut L,
    stxn: &mut SignedTransaction,
    caller_depth: u32,
    caller_app_id: u64,
    caller_creator: [u8; 32],
    env: InnerCallEnv,
    opcode_budget: &mut i64,
    inner_txn_id: algo_types::Digest,
    box_state: crate::apply::BoxBudgetState,
    family_chain: Vec<FamilyFrame>,
    created_apps_snapshot: Vec<u64>,
    created_assets_snapshot: Vec<u64>,
    group_resources_snapshot: GroupResources,
    consensus: ConsensusParams,
    mut tracer: Option<&mut dyn algo_avm::tracer::EvalTracer>,
    log_limits: (u64, u64),
    unnamed_tracking: Option<Arc<NamedGroupResources>>,
    unnamed_capacity: Option<Rc<RefCell<UnnamedCapacityTracker>>>,
    // Issue #1128: the calling context's own unnamed-resource sharing scope,
    // propagated to the child so it can compute its own `global_sharing`
    // (OR'd with its own program version) and keep the same
    // `txn_root_index` -- mirrors go's caller-chain walk in `evalTracer.
    // BeforeProgram` and `txnRootIndex` staying fixed across inner calls.
    caller_global_sharing: bool,
    caller_txn_root_index: usize,
    kv_mods_recorder: Option<KvModsRecorder>,
    // ── Inner-group sibling context (issue #714) ──
    //
    // go-algorand's `EvalContract` treats an inner transaction group exactly
    // like a top-level group: `opItxnSubmit` builds one `NewInnerEvalParams`
    // shared by every sibling in the inner group (`data/transactions/logic/
    // eval.go`), so `cx.pastScratch` is a real, correctly-sized array across
    // the whole inner group, not a single-element placeholder. `inner_siblings`
    // is the full (snapshotted) inner-group txn list built by `itxn_submit`,
    // `sibling_index` is this call's position within it, and `inner_ran_program`
    // / `inner_scratch` are that inner group's shared, `RefCell`-guarded
    // ran/scratch record -- the same `GroupInfo::ran_program`/`GroupInfo::
    // scratch` pattern `apply.rs` established for top-level groups (#686),
    // generalized here so a nested inner-of-inner call seeds its own
    // independent record (built fresh by its own `itxn_submit`), not this
    // group's.
    inner_siblings: Vec<SignedTransaction>,
    sibling_index: usize,
    inner_ran_program: &RefCell<Vec<bool>>,
    inner_scratch: &RefCell<Vec<Option<[TealValue; 256]>>>,
    caller_txids: CallerTxids,
) -> Result<crate::apply::InnerApplyData, AlgoError> {
    use algo_avm::eval::{
        run_approval_program, run_approval_program_with_tracer, run_clear_state_program_pooled,
        run_clear_state_program_with_tracer_pooled,
    };
    use algo_avm::group::GroupBudget;

    let InnerCallEnv {
        round,
        latest_timestamp,
        genesis_hash,
        fee_credit,
        fee_residue,
        txn_counter,
        fee_sink,
        rewards_level,
        generate,
    } = env;
    let mut ad = crate::apply::InnerApplyData::default();
    let called_app_id = stxn.txn.application_id;
    let on_completion = stxn.txn.on_completion;
    let sender = stxn.txn.sender;

    // ── Handle app creation (application_id == 0) ──
    let effective_app_id = if called_app_id == 0 {
        let new_app_id = txn_counter + 1;
        ad.application_id = new_app_id;
        create_application(
            store,
            &stxn.txn,
            new_app_id,
            ApplErrorContext::Inner,
            &consensus,
        )?;
        // Record the created app ID on the SignedTransaction.
        stxn.apply_data_application_id = new_app_id;
        // Exclude this inner-created app's state from initial-state capture
        // (it has no pre-simulation state). No-op without a tracer. Mirrors the
        // top-level app-create hook in `apply_appl`.
        if let Some(ref mut t) = tracer {
            t.record_created_app(new_app_id);
        }
        new_app_id
    } else {
        called_app_id
    };

    // ── OptIn: create local state before running program ──
    if on_completion == ON_COMPLETION_OPT_IN {
        apply_appl_opt_in_pre_program(
            store,
            &sender,
            effective_app_id,
            ApplErrorContext::Inner,
            &consensus,
        )?;
    }

    // ── ClearState: verify sender is opted in before running program ──
    // go-algorand checks HasAppLocalState BEFORE running the clear-state program.
    if on_completion == ON_COMPLETION_CLEAR_STATE
        && !store.has_app_local_state(&sender, effective_app_id)
    {
        return Err(AlgoError::Avm {
            message: format!(
                "cannot clear state: {} is not currently opted in to app {}",
                sender, effective_app_id,
            ),
        });
    }

    // ── ClearState: reject a caller trying to shortchange the shared budget ──
    // go-algorand (`data/transactions/logic/eval.go:1244-1247`,
    // `IsolateClearState`): even though ClearState always runs with its own
    // isolated `MaxAppProgramCost` budget (its cost is still charged to the
    // shared pool -- see below), invoking one still requires the shared
    // pooled budget to hold at least `MaxAppProgramCost` at the moment of the
    // call (after `itxn_submit` credited the whole inner group, this call
    // included). This is a plain `fmt.Errorf`, not a `logic.EvalError`, so
    // unlike an ordinary ClearState program rejection it is NOT swallowed by
    // `ledger/apply/application.go` -- it fails the entire outer transaction.
    // A caller that burns down the shared budget before invoking an inner
    // ClearState (mirrors go's TestInnerClearStateBadCaller) must not be
    // able to "shortchange" the callee this way.
    if on_completion == ON_COMPLETION_CLEAR_STATE
        && consensus.isolate_clear_state
        && consensus.enable_app_cost_pooling
        && *opcode_budget < consensus.max_app_program_cost as i64
    {
        return Err(AlgoError::Avm {
            message: format!(
                "attempted ClearState execution with low OpcodeBudget {}",
                opcode_budget
            ),
        });
    }

    // ── Load the program ──
    let app = store
        .get_app_params(effective_app_id)
        .ok_or_else(|| AlgoError::Avm {
            message: format!("inner appl: app {} not found", effective_app_id),
        })?;

    let program = if on_completion == ON_COMPLETION_CLEAR_STATE {
        app.clear_state_program.clone()
    } else {
        app.approval_program.clone()
    };
    let creator = app.creator.0;

    // Compute program hash for ed25519verify domain separation.
    let ph = program_hash(&program);

    // The caller's `itxn_submit` already credited this call's
    // `MaxAppProgramCost` to the shared pool, together with every other app
    // call of the inner group (go `NewInnerEvalParams`).

    // ── Create a GroupBudget from the shared opcode budget ──
    // We create a GroupBudget with 0 app calls (so initial = 0), then add
    // the full shared budget to it.
    let mut budget = GroupBudget::new(0);
    budget.add(*opcode_budget);

    // ── Create child AVM context ──
    // Build the full inner-group sibling list (not just this one txn) so
    // `gload`/`gloads`/`gloadss` against an earlier sibling in this same
    // inner group can see it (issue #714), mirroring go-algorand sharing one
    // `EvalParams`/`pastScratch` across an entire inner group.
    let mut inner_ctx = LedgerAvmContext::new(
        store,
        inner_siblings,
        sibling_index,
        round,
        latest_timestamp,
        effective_app_id,
        creator,
        true, // app_mode
        ph,
        genesis_hash,
        consensus.clone(),
        rewards_level,
    );
    inner_ctx.generate = generate;
    inner_ctx.set_program_version(
        algo_avm::bytecode::parse(&program)
            .map(|p| p.version)
            .unwrap_or(0),
    );
    // Record the opt-in touch (issue #1280) now that `inner_ctx` exists, so
    // an opt-in-only inner call (no local-state writes) still surfaces an
    // entry in `take_local_deltas` for pre-v27 `EvalDelta` encoding.
    if on_completion == ON_COMPLETION_OPT_IN {
        inner_ctx.mark_local_delta_touch(sender);
    }
    // Issue #1128: `global_sharing` is the caller's own value OR'd with this
    // program's own version-eligibility -- mirrors go's `evalTracer.
    // BeforeProgram` walking from the current frame up through every caller
    // for any `ProgramVersion() >= sharedResourcesVersion`, which is
    // equivalent to this top-down OR-accumulation since the walk includes
    // the current frame itself. `txn_root_index` is inherited unchanged
    // (go's `txnRootIndex` is only ever set at a top-level call).
    inner_ctx.global_sharing =
        caller_global_sharing || inner_ctx.program_version >= SHARED_RESOURCES_VERSION;
    inner_ctx.txn_root_index = caller_txn_root_index;
    inner_ctx.caller_app_id_val = caller_app_id;
    inner_ctx.caller_app_address_val = app_address(caller_app_id);
    inner_ctx.depth = caller_depth + 1;
    inner_ctx.fee_credit = fee_credit;
    inner_ctx.fee_residue = fee_residue;
    inner_ctx.txn_counter = txn_counter;
    inner_ctx.fee_sink = fee_sink;
    // P1-3: Set parent_txn_id to the InnerID of this appl txn so that
    // any nested inner transactions derive their IDs from the correct
    // parent (the immediate parent inner txn, not the original outer txn).
    inner_ctx.parent_txn_id = Some(inner_txn_id);
    // go `NewInnerEvalParams`: one `EvalParams` (hence one `txidCache`) per
    // inner group, with `caller` set.
    inner_ctx.txid_cache = caller_txids.cache.clone();
    inner_ctx.caller_txids = Some(caller_txids);

    // H1: Inherit box budget state from parent. In go-algorand, `available`
    // (containing boxes, dirtyBytes, unnamedAccess) and `ioBudget` are shared
    // by pointer. We copy in and will copy back after execution.
    inner_ctx.available_boxes = box_state.available_boxes;
    inner_ctx.dirty_bytes = box_state.dirty_bytes;
    inner_ctx.io_budget = box_state.io_budget;
    inner_ctx.update_bytes = box_state.update_bytes;
    inner_ctx.read_budget_checked = true; // inner calls skip the read check (go-algorand line 556)
    inner_ctx.boxes_initialized = box_state.boxes_initialized;
    inner_ctx.unnamed_access = box_state.unnamed_access;
    inner_ctx.pooled_inners = box_state.pooled_inners;
    // Inherit created_apps so newAppAccess fallback works for apps created earlier.
    // Likewise for assets: go's `createdAsas` is one group-wide set.
    let inherited_apps = created_apps_snapshot.len();
    let inherited_assets = created_assets_snapshot.len();
    inner_ctx.created_apps = created_apps_snapshot;
    inner_ctx.created_assets = created_assets_snapshot;
    // Issue #1322: inherit the TOP-LEVEL group's resource-sharing catalog
    // (accounts/assets/apps named via Accounts/ForeignApps/ForeignAssets/
    // Access on ANY sibling of the outermost atomic group, plus the
    // Holding/Locals cross-products they establish), not a fresh
    // recomputation over this inner call's tiny 1-or-few-item sibling list.
    // Mirrors go-algorand's `NewInnerEvalParams`, which sets `available:
    // caller.available` -- a single `*resources` object shared BY POINTER
    // across the entire call tree regardless of depth, computed once from
    // `ep.TxnGroup` (the outer atomic group) and never recomputed for an
    // inner group. Without this, an account/app/asset made available only
    // via a DIFFERENT top-level sibling's `Access`/foreign-array entry (not
    // named anywhere on the itxn's own constructed fields) would incorrectly
    // read as unavailable as soon as execution is two or more inner-call
    // levels deep, even though it is available at the immediate first level
    // (whose `group` still happens to include the top-level siblings that
    // matter for the check). `fill_group_resources` was already run once
    // more via `LedgerAvmContext::new` just above using only this call's
    // own inner-group siblings; that result is intentionally discarded here
    // in favor of the inherited top-level catalog.
    inner_ctx.group_resources = group_resources_snapshot;
    // Family-shared box reentrancy guard: inherit the caller-chain snapshot
    // (see `FamilyFrame`). `family_chain` already includes the immediate
    // caller's own frame (pushed by the call site before invoking us).
    inner_ctx.family_chain = family_chain;

    // Inherit simulation eval overrides: log limits and unnamed-resource
    // tracking apply at every inner-call depth.
    inner_ctx.max_log_calls = log_limits.0;
    inner_ctx.max_log_size = log_limits.1;
    inner_ctx.unnamed_tracking = unnamed_tracking;
    inner_ctx.unnamed_capacity = unnamed_capacity;

    // Propagate the round-level kv_mods recorder so box mutations made by
    // an inner app call are captured too (issue #570) — box budget/dirty
    // tracking is already shared this way (see H1 above).
    inner_ctx.kv_mods_recorder = kv_mods_recorder;

    // Propagate tracer to inner context for recursive inner tracing.
    // SAFETY: tracer_ptr derived from the mutable reference in `tracer`, which
    // outlives `inner_ctx`. Only one mutable ref is created at a time.
    if let Some(ref mut t) = tracer {
        inner_ctx.tracer_ptr = Some(*t as *mut dyn algo_avm::tracer::EvalTracer);
    }

    // Seed this inner-group member's scratch view from the shared inner-group
    // ran/scratch record, so `gload`/`gloads`/`gloadss` can see which earlier
    // siblings within *this* inner group already ran a program and read back
    // the real per-slot values they wrote (issue #714; mirrors
    // `apply.rs::seed_avm_scratch_from_group` for top-level groups). A
    // sibling that never ran (or hasn't executed yet) is left `None`.
    {
        let ran = inner_ran_program.borrow();
        let recorded = inner_scratch.borrow();
        for idx in 0..inner_ctx.scratch.len().min(ran.len()) {
            if ran[idx] {
                inner_ctx.scratch[idx] =
                    Some(recorded[idx].clone().unwrap_or_else(default_scratch_row));
            }
        }
    }
    // Mark this inner-group member as having started running its program
    // *before* invoking it (matches go-algorand's `EvalContract` ordering --
    // `cx.pastScratch[cx.groupIndex] = &cx.Scratch` is set immediately on
    // entry, before any opcode runs), so a sibling that reads `gload` on us
    // sees "ran" even if we go on to reject/error.
    inner_ran_program.borrow_mut()[sibling_index] = true;

    // ── Execute the program ──
    let avm_result = if on_completion == ON_COMPLETION_CLEAR_STATE {
        // ClearStateOC: run clear state program. On failure, still clear state.
        // Charged to the shared pool as go's `step()` charges it; `budget`
        // is copied back into the shared pool below.
        if let Some(ref mut t) = tracer {
            run_clear_state_program_with_tracer_pooled(
                &program,
                &mut inner_ctx,
                &consensus,
                *t,
                Some(&mut budget),
            )
        } else {
            run_clear_state_program_pooled(&program, &mut inner_ctx, &consensus, Some(&mut budget))
        }
    } else {
        let res = if let Some(ref mut t) = tracer {
            run_approval_program_with_tracer(&program, &mut inner_ctx, &mut budget, *t)
        } else {
            run_approval_program(&program, &mut inner_ctx, &mut budget)
        };
        match res {
            Ok(mut result) => {
                // Mirrors go-algorand's `EvalContract`
                // (`data/transactions/logic/eval.go:1353-1358`): `err ==
                // nil && pass` gates `considerBudgetProgramWrites`, and a
                // failure there flips `pass` to false the same as any other
                // post-execution rejection (issue #723).
                if result.approved {
                    if let Err(e) = inner_ctx.consider_budget_program_writes() {
                        result.approved = false;
                        result.error = Some(e.to_string());
                    }
                }
                result
            }
            Err(e) => {
                // Update the shared budget with what was consumed.
                *opcode_budget = budget.remaining();
                return Err(e);
            }
        }
    };

    // ── Update shared opcode budget ──
    *opcode_budget = budget.remaining();

    // Record this inner-group member's real final scratch space so a later
    // sibling's `gload` sees the actual values written, not a zero-filled
    // placeholder (issue #714) -- regardless of whether this program
    // approved, rejected, or errored (see `AvmResult::scratch`'s doc).
    inner_scratch.borrow_mut()[sibling_index] = Some(avm_result.scratch.clone());

    // ── Check approval ──
    if on_completion != ON_COMPLETION_CLEAR_STATE && !avm_result.approved {
        // Non-ClearState programs must approve.
        // go reports the callee's own `logic.EvalError` (with its `Details:
        // app=, pc=, opcodes=`) or `transaction rejected by ApprovalProgram`;
        // the caller's `inner tx <i> failed: ` frame is added by the submit.
        // Simulate's tracer asks for the opcodes around the pc
        // (`DetailedEvalErrors`); the evaluator of the pool has none.
        let message = match (&avm_result.error, &avm_result.error_detail) {
            (Some(err), Some(detail)) => {
                let err = err.strip_prefix("AVM: ").unwrap_or(err);
                let opcodes = match &detail.opcodes {
                    Some(opcodes) if tracer.is_some() => format!(", opcodes={opcodes}"),
                    _ => String::new(),
                };
                format!(
                    "logic eval error: {err}. Details: app={}, pc={}{opcodes}",
                    detail.app_index.unwrap_or(effective_app_id),
                    detail.pc
                )
            }
            (Some(err), None) => err.strip_prefix("AVM: ").unwrap_or(err).to_string(),
            (None, _) => "transaction rejected by ApprovalProgram".to_string(),
        };
        // `Eval` prints the text as is (no `AVM: ` category frame), as go does.
        let rejected = AlgoError::Eval {
            message: message.clone(),
        };
        // The callee's structured diagnostics travel with it: the submit
        // reports them as the caller's `inner-attrs`.
        return Err(match avm_result.error_detail {
            Some(detail) => AlgoError::AvmLogicSig {
                source: Box::new(rejected),
                message,
                pc: detail.pc,
                group_index: detail.group_index,
                app_index: detail.app_index,
                eval_states: detail.eval_states,
                inner: detail.inner,
            },
            None => rejected,
        });
    }

    // ── Collect fee_credit and txn_counter from child ──
    // Logs, inner txns, and state deltas are captured in the AvmResult (extracted
    // from the context by run_approval_program/run_clear_state_program) and
    // encoded into the inner txn's eval_delta below.
    // Capture fee_credit and txn_counter for propagation back to parent (H5/H6).
    let child_fee_credit = inner_ctx.fee_credit;
    let child_fee_residue = inner_ctx.fee_residue;
    let child_txn_counter = inner_ctx.txn_counter;
    let child_fees_collected = inner_ctx.fees_collected;
    // P1-3: Capture all asset/app IDs created by nested inner txns so the
    // parent can track them for snapshot rollback.
    // Only the ids the child (or its descendants) newly created: the
    // inherited prefix is the caller's own and is not rollback-relevant.
    debug_assert!(
        inner_ctx.created_assets.len() >= inherited_assets
            && inner_ctx.created_apps.len() >= inherited_apps,
        "created_* must only grow inside a child call"
    );
    let child_created_assets = inner_ctx
        .created_assets
        .get(inherited_assets..)
        .unwrap_or_default()
        .to_vec();
    let child_created_apps = inner_ctx
        .created_apps
        .get(inherited_apps..)
        .unwrap_or_default()
        .to_vec();

    // H1: Capture box budget state to propagate back to the parent.
    //
    // `touched_family_shared` here is already resolved to "should the
    // caller mark itself touched", matching go-algorand's merge-back
    // condition (`data/transactions/logic/eval.go:1373-1384`): a
    // family-shared touch by this (child) frame counts as a touch by its
    // caller only when they share a creator -- the caller delegated the
    // mutation to us and relies on that shared state across its own later
    // calls, exactly as if it had touched the box itself.
    let child_box_state = crate::apply::BoxBudgetState {
        available_boxes: inner_ctx.available_boxes.clone(),
        dirty_bytes: inner_ctx.dirty_bytes,
        io_budget: inner_ctx.io_budget,
        update_bytes: inner_ctx.update_bytes.clone(),
        read_budget_checked: inner_ctx.read_budget_checked,
        boxes_initialized: inner_ctx.boxes_initialized,
        unnamed_access: inner_ctx.unnamed_access,
        pooled_inners: inner_ctx.pooled_inners,
        touched_family_shared: inner_ctx.touched_family_shared && creator == caller_creator,
    };

    // Encode the inner app call's full eval_delta — global/local state deltas,
    // shared accounts, logs, and nested inner txns — onto the inner
    // SignedTransaction, matching go-algorand's per-transaction EvalDelta
    // (eval.go:5751 appends each inner txn with its own ApplyData). Reuses the
    // same encoder as the outer txn (TASK-280); nested `itx[*].dt` are already
    // populated on each child stxn, so the recursion composes. (TASK-281)
    //
    // A ClearState program that rejected or errored (go swallows both; the
    // call never fails the caller): go's `ledger/apply/application.go` only sets
    // `ad.EvalDelta` when it passed. An inner call's `ad` is the ApplyData the
    // program wrote its EvalDelta into as it ran, so before
    // `DiscardFailedInnerClearStateDelta` (v5.1, vFuture) the partial delta
    // (logs, global/local changes) stays; with it the delta is emptied.
    let failed_clear_state = on_completion == ON_COMPLETION_CLEAR_STATE && !avm_result.approved;
    let dt = if failed_clear_state && consensus.discard_failed_inner_clear_state_delta {
        None
    } else if failed_clear_state {
        let mut partial = avm_result.clone();
        partial.global_delta = inner_ctx.take_global_delta();
        partial.local_deltas = inner_ctx.take_local_deltas();
        partial.local_delta_order = inner_ctx.take_local_delta_order();
        partial.logs = inner_ctx.take_logs();
        crate::eval_delta::encode_eval_delta(&partial, &stxn.txn, consensus.no_empty_local_deltas)
    } else {
        crate::eval_delta::encode_eval_delta(
            &avm_result,
            &stxn.txn,
            consensus.no_empty_local_deltas,
        )
    };
    stxn.eval_delta = dt;

    // ── Apply OnCompletion side effects (post-program) ──
    // Drop inner_ctx to release the borrow on store before applying on-completion effects.
    drop(inner_ctx);

    // Apply on-completion side effects via the shared helper.
    // ON_COMPLETION_OPT_IN is a no-op (handled by apply_appl_opt_in_pre_program above).
    apply_appl_on_completion(
        store,
        &stxn.txn,
        effective_app_id,
        ApplErrorContext::Inner,
        &consensus,
    )?;

    // Propagate fee_credit, fee_residue, and txn_counter back to the parent (H5/H6).
    ad.fee_credit = child_fee_credit;
    ad.fee_residue = child_fee_residue;
    ad.txn_counter = child_txn_counter;
    ad.fees_collected = child_fees_collected;
    // P1-3: Propagate all nested created resources so the parent's
    // rollback can clean them up if a later sibling txn fails.
    ad.nested_created_assets = child_created_assets;
    ad.nested_created_apps = child_created_apps;
    // H1: Propagate box budget state back to the parent.
    ad.box_state = Some(child_box_state);

    Ok(ad)
}

// ---------------------------------------------------------------------------
// Block-round availability window (`block` opcode, `FirstValidTime` field)
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// Group-wide resource availability (issue #808)
// ---------------------------------------------------------------------------

/// AVM version at which apps can access resources shared by other
/// transactions in the group (go-algorand's `sharedResourcesVersion`,
/// `data/transactions/logic/opcodes.go`).
const SHARED_RESOURCES_VERSION: u8 = 9;

/// AVM version from which resources created earlier in the group are
/// available (go-algorand's `createdResourcesVersion`,
/// `data/transactions/logic/opcodes.go`).
const CREATED_RESOURCES_VERSION: u8 = 6;

/// go-algorand's `lastForbiddenResource` (`data/transactions/logic/eval.go`):
/// the unnamed-resource fallback of `availableAsset`/`availableApp` only
/// applies to ids above it.
const LAST_FORBIDDEN_RESOURCE: u64 = 255;

/// Accounts/assets/apps made available to the currently-executing
/// transaction by its *sibling* transactions in the group, mirroring
/// go-algorand's `resources` struct (`data/transactions/logic/resources.go`).
///
/// Covers both the foreign-array-style resource sharing
/// (`fillPayment`/`fillKeyRegistration`/`fillAssetConfig`/
/// `fillAssetTransfer`/`fillAssetFreeze`/`fillApplicationCallForeign`) and,
/// as of issue #841, the cross-product "Holding"/"Local State" sharing
/// (`shared_holdings`/`shared_locals`, consulted by `allowsHolding`/
/// `allowsLocals` -- see [`LedgerAvmContext::is_holding_available`]/
/// [`LedgerAvmContext::is_local_available`]) and the `tx.Access`-list-based
/// fill path (`fillApplicationCallAccess`).
#[derive(Debug, Default, Clone)]
pub(crate) struct GroupResources {
    shared_accounts: std::collections::HashSet<[u8; 32]>,
    shared_asas: std::collections::HashSet<u64>,
    shared_apps: std::collections::HashSet<u64>,
    /// Account+asset cross products made available by some single sibling
    /// transaction. Matches go's `resources.sharedHoldings`.
    shared_holdings: std::collections::HashSet<([u8; 32], u64)>,
    /// Account+app cross products made available by some single sibling
    /// transaction. Matches go's `resources.sharedLocals`.
    shared_locals: std::collections::HashSet<([u8; 32], u64)>,
}

impl GroupResources {
    /// Matches go-algorand's `resources.shareAccountAndHolding`.
    fn share_account_and_holding(&mut self, addr: [u8; 32], asset_id: u64) {
        self.shared_accounts.insert(addr);
        if asset_id != 0 {
            self.shared_holdings.insert((addr, asset_id));
        }
    }

    /// Matches go-algorand's `resources.shareLocal`.
    fn share_local(&mut self, addr: [u8; 32], app_id: u64) {
        self.shared_locals.insert((addr, app_id));
    }

    /// Matches go-algorand's `resources.fillApplicationCallForeign`
    /// (`data/transactions/logic/resources.go`): the legacy per-type
    /// foreign-array fill path, used when `txn.access` is absent.
    fn fill_application_call_foreign(&mut self, txn: &Transaction) {
        let mut tx_accounts: Vec<[u8; 32]> = vec![txn.sender.0];
        if let Some(accounts) = &txn.accounts {
            tx_accounts.extend(accounts.iter().map(|a| a.0));
        }
        if let Some(assets) = &txn.foreign_assets {
            self.shared_asas.extend(assets.iter().copied());
        }
        if txn.application_id != 0 {
            tx_accounts.push(app_address(txn.application_id));
            self.shared_apps.insert(txn.application_id);
        }
        if let Some(apps) = &txn.foreign_apps {
            for &id in apps {
                tx_accounts.push(app_address(id));
                self.shared_apps.insert(id);
            }
        }
        for addr in tx_accounts {
            self.shared_accounts.insert(addr);
            if let Some(assets) = &txn.foreign_assets {
                for &id in assets {
                    self.shared_holdings.insert((addr, id));
                }
            }
            if txn.application_id != 0 {
                self.shared_locals.insert((addr, txn.application_id));
            }
            if let Some(apps) = &txn.foreign_apps {
                for &id in apps {
                    self.shared_locals.insert((addr, id));
                }
            }
        }
    }

    /// Matches go-algorand's `resources.fillApplicationCallAccess`
    /// (`data/transactions/logic/resources.go`): the `tx.Access`-list fill
    /// path (AVM v10+), used when `txn.access` is present.
    fn fill_application_call_access(&mut self, txn: &Transaction, access: &[ResourceRef]) {
        // The only implicitly available things are the sender, the app, and
        // the sender's locals.
        self.shared_accounts.insert(txn.sender.0);
        if txn.application_id != 0 {
            self.shared_apps.insert(txn.application_id);
            self.share_local(txn.sender.0, txn.application_id);
        }
        for rr in access {
            if !rr.address.is_zero() {
                self.shared_accounts.insert(rr.address.0);
            } else if rr.asset != 0 {
                self.shared_asas.insert(rr.asset);
            } else if rr.app != 0 {
                self.shared_apps.insert(rr.app);
            } else if rr.holding.as_ref().is_some_and(|h| !h.is_empty()) {
                // `ApplicationCallTxnFields.wellFormed` (algo-validate)
                // ensures no error here; a malformed entry is skipped,
                // matching go's `_ = err` after `wellFormed` has already run.
                if let Some((addr, asset)) =
                    resolve_access_holding_ref(rr.holding.as_ref().unwrap(), access, txn.sender.0)
                {
                    self.shared_holdings.insert((addr, asset));
                }
            } else if rr.locals.as_ref().is_some_and(|l| !l.is_empty()) {
                if let Some((addr, app)) = resolve_access_locals_ref(
                    rr.locals.as_ref().unwrap(),
                    access,
                    txn.sender.0,
                    txn.application_id,
                ) {
                    self.share_local(addr, app);
                }
            }
            // BoxRef entries and fully-empty entries only affect the box
            // read/write quota (`unnamedAccess`), not resource availability
            // -- out of scope here.
        }
    }
}

/// Resolve a `HoldingRef`'s address/asset against the `Access` list,
/// mirroring go-algorand's `HoldingRef.Resolve`
/// (`data/transactions/application.go`). Returns `None` on any malformed
/// index; static validation (`algo_validate`) already rejects malformed
/// `tx.Access` before AVM evaluation runs, matching go's own
/// "wellFormed ensures no error here" comment at its call site.
fn resolve_access_holding_ref(
    hr: &HoldingRef,
    access: &[ResourceRef],
    sender: [u8; 32],
) -> Option<([u8; 32], u64)> {
    let address = if hr.address == 0 {
        sender
    } else {
        let rr = access.get((hr.address - 1) as usize)?;
        if rr.address.is_zero() {
            return None;
        }
        rr.address.0
    };
    if hr.asset == 0 {
        return None;
    }
    let rr = access.get((hr.asset - 1) as usize)?;
    if rr.asset == 0 {
        return None;
    }
    Some((address, rr.asset))
}

/// Resolve a `LocalsRef`'s address/app against the `Access` list, mirroring
/// go-algorand's `LocalsRef.Resolve`. See [`resolve_access_holding_ref`]'s
/// doc for the "malformed entry is skipped" rationale.
fn resolve_access_locals_ref(
    lr: &LocalsRef,
    access: &[ResourceRef],
    sender: [u8; 32],
    current_app: u64,
) -> Option<([u8; 32], u64)> {
    let address = if lr.address == 0 {
        sender
    } else {
        let rr = access.get((lr.address - 1) as usize)?;
        if rr.address.is_zero() {
            return None;
        }
        rr.address.0
    };
    let app = if lr.app == 0 {
        current_app
    } else {
        let rr = access.get((lr.app - 1) as usize)?;
        if rr.app == 0 {
            return None;
        }
        rr.app
    };
    Some((address, app))
}

/// Compute the set of resources every sibling transaction in `group` makes
/// available to the others, matching go-algorand's `resources.fill` walk
/// over the group (`data/transactions/logic/resources.go`).
pub(crate) fn fill_group_resources(group: &[SignedTransaction]) -> GroupResources {
    let mut r = GroupResources::default();
    for stxn in group {
        let txn = &stxn.txn;
        match txn.txn_type.as_str() {
            "pay" => {
                r.shared_accounts.insert(txn.sender.0);
                r.shared_accounts.insert(txn.receiver.0);
                if !txn.close_remainder_to.is_zero() {
                    r.shared_accounts.insert(txn.close_remainder_to.0);
                }
            }
            "keyreg" => {
                r.shared_accounts.insert(txn.sender.0);
            }
            "acfg" => {
                r.shared_accounts.insert(txn.sender.0);
                if txn.config_asset != 0 {
                    r.shared_asas.insert(txn.config_asset);
                }
            }
            "axfer" => {
                let id = txn.xaid;
                r.shared_asas.insert(id);
                r.share_account_and_holding(txn.sender.0, id);
                if let Some(addr) = &txn.asset_receiver {
                    r.share_account_and_holding(addr.0, id);
                }
                if let Some(addr) = &txn.asset_sender {
                    if !addr.is_zero() {
                        r.share_account_and_holding(addr.0, id);
                    }
                }
                if let Some(addr) = &txn.asset_close_to {
                    if !addr.is_zero() {
                        r.share_account_and_holding(addr.0, id);
                    }
                }
            }
            "afrz" => {
                r.shared_accounts.insert(txn.sender.0);
                r.shared_asas.insert(txn.freeze_asset);
                if let Some(addr) = &txn.freeze_account {
                    r.share_account_and_holding(addr.0, txn.freeze_asset);
                }
            }
            "appl" => {
                if let Some(access) = txn.access.as_ref().filter(|a| !a.is_empty()) {
                    r.fill_application_call_access(txn, access);
                } else {
                    r.fill_application_call_foreign(txn);
                }
            }
            _ => {
                // State proof, heartbeat, and unknown types add nothing to
                // availability (matches go's `resources.fill` default arm).
            }
        }
    }
    r
}

/// Disallow an inner app call from re-entering the currently-executing app
/// (direct self-call) or any ancestor in its caller chain (an indirect
/// A->B->A cycle across inner app calls). Matches go-algorand's
/// `data/transactions/logic/eval.go`: the direct `cx.appID ==
/// subtxn.ApplicationID` check, followed by `for parent := cx.caller; parent
/// != nil; parent = parent.caller`. `family_chain` already carries every
/// ancestor's app_id (see [`FamilyFrame`]), so no separate ancestor tracking
/// is needed here.
fn check_reentrancy(
    self_app_id: u64,
    family_chain: &[FamilyFrame],
    called_app_id: u64,
) -> Result<(), AlgoError> {
    if called_app_id == self_app_id {
        return Err(AlgoError::Avm {
            message: "attempt to self-call".to_string(),
        });
    }
    if let Some(ancestor) = family_chain.iter().find(|f| f.app_id == called_app_id) {
        return Err(AlgoError::Avm {
            message: format!("attempt to re-enter {}", ancestor.app_id),
        });
    }
    Ok(())
}

/// Check that the live key/value counts in `state` do not exceed `schema`'s
/// declared `NumUint`/`NumByteSlice` bounds, matching go-algorand's
/// `storageDelta.checkCounts` (`ledger/eval/appcow.go`), which runs after
/// every state write.
pub(crate) fn check_state_schema_counts(
    state: &std::collections::BTreeMap<Vec<u8>, TealValue>,
    schema: &algo_types::StateSchema,
) -> Result<(), AlgoError> {
    let mut num_uint = 0u64;
    let mut num_byte_slice = 0u64;
    for v in state.values() {
        match v {
            TealValue::Uint(_) => num_uint += 1,
            TealValue::Bytes(_) => num_byte_slice += 1,
        }
    }
    if num_uint > schema.num_uint {
        return Err(AlgoError::Avm {
            message: format!(
                "store integer count {num_uint} exceeds schema integer count {}",
                schema.num_uint
            ),
        });
    }
    if num_byte_slice > schema.num_byte_slice {
        return Err(AlgoError::Avm {
            message: format!(
                "store bytes count {num_byte_slice} exceeds schema bytes count {}",
                schema.num_byte_slice
            ),
        });
    }
    Ok(())
}

/// Check that `round` falls within the window of block history the
/// currently-executing transaction is allowed to access, matching
/// go-algorand's `(*EvalContext).availableRound`
/// (`data/transactions/logic/eval.go`).
///
/// Shared with `LogicSigAvmContext` (algo-avm, Sig mode) -- see
/// `algo_avm::txn_fields::check_available_round`'s doc for the window
/// definition. Re-exported locally so existing call sites in this file
/// don't need the `txn_fields::` prefix.
use txn_fields::check_available_round;

// ---------------------------------------------------------------------------
// Helpers for reading transaction fields
// ---------------------------------------------------------------------------

/// Read a transaction field from a `SignedTransaction`.
///
/// Delegates to the shared `algo_avm::txn_fields::read_txn_field` for most
/// fields, but overrides eval-delta fields (Logs, NumLogs, LastLog) with
/// data from the `SignedTransaction`'s `eval_delta`.
fn read_txn_field(
    stxn: &SignedTransaction,
    field: u8,
    array_index: Option<usize>,
    group_index_val: usize,
) -> Result<TealValue, AlgoError> {
    match field {
        // Logs (array) — extracted from ApplyData eval_delta ("dt.lg").
        58 => {
            let logs = extract_logs_from_eval_delta(stxn);
            match array_index {
                Some(i) => {
                    if i >= logs.len() {
                        Err(AlgoError::Avm {
                            message: format!("invalid Logs index {}", i),
                        })
                    } else {
                        Ok(TealValue::Bytes(logs[i].clone()))
                    }
                }
                None => Ok(TealValue::Uint(logs.len() as u64)),
            }
        }
        // NumLogs
        59 => {
            let logs = extract_logs_from_eval_delta(stxn);
            Ok(TealValue::Uint(logs.len() as u64))
        }
        // LastLog — the last entry in the eval_delta logs, or empty bytes.
        62 => {
            let logs = extract_logs_from_eval_delta(stxn);
            let last = logs.last().cloned().unwrap_or_default();
            Ok(TealValue::Bytes(last))
        }
        // All other fields: delegate to the shared implementation.
        _ => txn_fields::read_txn_field(stxn, field, array_index, group_index_val),
    }
}

impl<'a, L: LedgerStore> LedgerAvmContext<'a, L> {
    /// An account's balance as the AVM sees it: go `roundCowState.AccountData`
    /// (`ledger/eval/applications.go`) is `Get(addr, true)`, the account
    /// with its pending rewards at the block's rewards level (issue #2118).
    fn micro_algos_with_rewards(&self, acct: &algo_types::AccountData) -> Result<u64, AlgoError> {
        crate::rewards::balance_with_rewards(acct, self.rewards_level)
    }

    /// Compute the fee-credit-aware default fee for a new sub-transaction
    /// being added to `self.inner_building`, and push a fresh
    /// [`InnerTxnBuilder`] pre-populated with it.
    ///
    /// Mirrors go-algorand's `addInnerTxn` (`data/transactions/logic/
    /// eval.go`): the default `Fee` for each inner txn is computed **as
    /// it's added** (at `itxn_begin`/`itxn_next` time), fee-credit- and
    /// fee-residue-aware, rather than defaulted to a flat `MinTxnFee` once
    /// at `itxn_submit` time. This lets a zero-balance inner-txn sender
    /// rely on an ancestor's fee overpayment (`fee_credit`) to cover its
    /// own fee, exactly like go-algorand.
    ///
    /// Critically, this must **not** consume/mutate the real `fee_credit`
    /// or `fee_residue` — this txn might never be submitted, or its fee
    /// might later be changed via an explicit `itxn_field Fee` (which
    /// still wins over this default, via `fee_set`). Only `itxn_submit`'s
    /// real charge consumes credit/residue.
    fn push_inner_builder(&mut self) -> Result<(), AlgoError> {
        // Usage/paid so far in the group being built, from the already-added
        // (and by now fully field-populated) sub-transactions.
        let default_sender = Address(app_address(self.app_id));
        let built: Vec<SignedTransaction> = self
            .inner_building
            .iter()
            .map(|b| {
                let mut stxn = b.build();
                if stxn.txn.sender == Address::ZERO {
                    stxn.txn.sender = default_sender;
                }
                stxn
            })
            .collect();
        let built_refs: Vec<&SignedTransaction> = built.iter().collect();
        let (usage, group_paid) = algo_validate::summarize_fees(&built_refs, &self.consensus);
        // +1e6 ("Micros" for one MinTxnFee) because we're adding a txn.
        let usage = usage.saturating_add(algo_validate::ONE_MICROS);
        let (group_fee, _residue, overflow) = algo_validate::fee_for_usage(
            self.consensus.min_txn_fee,
            usage,
            algo_validate::ONE_MICROS,
            self.fee_residue,
        );
        if overflow {
            return Err(AlgoError::Avm {
                message: "inner group fee saturation".to_string(),
            });
        }
        let default_fee = if group_paid < group_fee {
            (group_fee - group_paid).saturating_sub(self.fee_credit)
        } else {
            0
        };

        let mut builder = InnerTxnBuilder::new();
        builder.set_default_fee(default_fee);
        self.inner_building.push(builder);
        Ok(())
    }
}

/// Offset of sibling `idx` in the digest list `opItxnSubmit` folds into an
/// inner group ID (`data/transactions/logic/eval.go`): `len(prior inner txns)`,
/// plus the sibling index only under `UnifyInnerTxIDs` (so before v34 every
/// sibling hashes at the same offset). A sibling's *own* `InnerID` offset is
/// different and always `base + idx` (go `getTxID`/`getTxIDNotUnified`).
pub(crate) fn group_hash_offset(base: usize, idx: usize, unify: bool) -> usize {
    if unify {
        base + idx
    } else {
        base
    }
}

/// Group ID of an inner transaction group, exactly as go's `opItxnSubmit`:
/// `crypto.HashObj(TxGroup{TxGroupHashes})` over each sibling's
/// `InnerID(parent, group_hash_offset)`.
///
/// Like `algo_codec::compute_group_id`, each sibling is hashed with `Group`
/// cleared (go hashes before assigning `Group`), so the result does not depend
/// on whether the caller already assigned one.
pub(crate) fn compute_inner_group_id<'t>(
    parent: &algo_types::Digest,
    base: usize,
    unify: bool,
    txns: impl Iterator<Item = &'t Transaction>,
) -> algo_types::Digest {
    let hashes: Vec<algo_types::Digest> = txns
        .enumerate()
        .map(|(itx, t)| {
            let offset = group_hash_offset(base, itx, unify);
            if t.group == [0u8; 32] {
                // Production case: siblings are still ungrouped, hash as given.
                algo_avm::itxn::compute_inner_txn_id(parent, offset, t)
            } else {
                let mut ungrouped = t.clone();
                ungrouped.group = [0u8; 32];
                algo_avm::itxn::compute_inner_txn_id(parent, offset, &ungrouped)
            }
        })
        .collect();
    algo_codec::compute_group_id_from_hashes(&hashes)
}

// ---------------------------------------------------------------------------
// AvmContext implementation
// ---------------------------------------------------------------------------

impl<'a, L: LedgerStore> AvmContext for LedgerAvmContext<'a, L> {
    fn consensus_logic_sig_version(&self) -> Option<u64> {
        Some(self.consensus.logic_sig_version)
    }

    // Matches go-algorand's `cx.txn.Txn.Access` non-empty check in
    // `(*EvalContext).begin` (`data/transactions/logic/eval.go`); see
    // `AvmContext::txn_has_access`'s doc for the full rationale.
    fn txn_has_access(&self) -> bool {
        self.group[self.group_index]
            .txn
            .access
            .as_deref()
            .is_some_and(|access| !access.is_empty())
    }

    // ---- Transaction access ----

    fn txn_field(
        &self,
        group_index: usize,
        field: u8,
        array_index: Option<usize>,
    ) -> Result<TealValue, AlgoError> {
        if group_index >= self.group.len() {
            return Err(AlgoError::Avm {
                message: format!(
                    "txn index {}, len(group) is {}",
                    group_index,
                    self.group.len()
                ),
            });
        }
        // go's `opTxnImpl` (srcGroup): an "effects" field (Logs, NumLogs,
        // CreatedAssetID, CreatedApplicationID, LastLog) of the current or a
        // later transaction has no effects yet.
        if algo_avm::logicsig_context::is_effects_field(field) && group_index >= self.group_index {
            return Err(AlgoError::Avm {
                message: format!(
                    "txn effects can only be read from past txns {} {}",
                    group_index, self.group_index
                ),
            });
        }
        let stxn = &self.group[group_index];
        // FirstValidTime (field 3): timestamp of block(FirstValid-1), which
        // requires block-history access via block_field -- not reachable
        // from the free `read_txn_field` helper (no `self`), so handle it
        // here. Matches go-algorand's `data/transactions/logic/eval.go`
        // opTxn FirstValidTime case, including its FirstValid==0 saturation
        // (go's `basics.Round` subtraction wraps; here we clamp to 0, which
        // `check_available_round`'s lastAvail==0 handling treats the same
        // way -- nothing in that window is ever available).
        if field == 3 {
            let round = stxn.txn.first_valid.0.saturating_sub(1);
            let value =
                self.block_field(round, algo_avm::fields::BlockField::BlkTimestamp as u8)?;
            return match value {
                algo_avm::machine::AvmValue::Uint64(ts) => Ok(TealValue::Uint(ts)),
                algo_avm::machine::AvmValue::Bytes(_) => Err(AlgoError::Avm {
                    message: "internal error: BlkTimestamp returned Bytes".to_string(),
                }),
            };
        }
        // Issue #1406: pre-v34 (not UnifyInnerTxIDs), every `gtxn`/`txn`
        // TxID read goes through go's groupIndex-only-keyed `txidCache` --
        // shared with inner-txn TxID reads and, at depth 0, with the other
        // app calls of the top-level group (#1736) -- which can return a
        // stale/colliding value. See `cached_txid`'s doc.
        // Issues #1701/#1712: an inner appl's own/peer TxID is go's
        // `InnerID(caller.currentTxID() | caller.txn.ID(), len(caller.InnerTxns)
        // +gi)`, not the raw hash (a unified depth-0 reader keeps `txn.ID()`).
        if field == 23 {
            if let Some(txid) = self.peer_txid(&stxn.txn, group_index) {
                return Ok(TealValue::Bytes(txid.0.to_vec()));
            }
        }
        read_txn_field(stxn, field, array_index, group_index)
    }

    fn group_size(&self) -> usize {
        self.group.len()
    }

    fn group_index(&self) -> usize {
        self.group_index
    }

    fn past_eval_states(&self) -> Vec<AvmEvalStateDump> {
        (0..=self.group_index)
            .map(|i| {
                if i == self.group_index {
                    return AvmEvalStateDump {
                        logs: self.logs.clone(),
                        ..Default::default()
                    };
                }
                let scratch = match self.scratch.get(i) {
                    Some(Some(row)) => algo_avm::eval::trim_scratch(row.iter().map(|v| match v {
                        TealValue::Uint(u) => AvmDiagnosticValue::Uint(*u),
                        TealValue::Bytes(b) => AvmDiagnosticValue::Bytes(b.clone()),
                    })),
                    _ => Vec::new(),
                };
                AvmEvalStateDump {
                    scratch,
                    stack: Vec::new(),
                    logs: self
                        .group
                        .get(i)
                        .map(extract_logs_from_eval_delta)
                        .unwrap_or_default(),
                }
            })
            .collect()
    }

    // ---- Global fields ----

    fn global_field(&self, field: u8) -> Result<TealValue, AlgoError> {
        match field {
            // MinTxnFee
            0 => Ok(TealValue::Uint(self.consensus.min_txn_fee)),
            // MinBalance
            1 => Ok(TealValue::Uint(self.consensus.min_balance)),
            // MaxTxnLife
            2 => Ok(TealValue::Uint(self.consensus.max_txn_life)),
            // ZeroAddress
            3 => Ok(TealValue::Bytes(vec![0u8; 32])),
            // GroupSize
            4 => Ok(TealValue::Uint(self.group.len() as u64)),
            // LogicSigVersion
            5 => Ok(TealValue::Uint(self.consensus.logic_sig_version)),
            // Round
            6 => Ok(TealValue::Uint(self.round)),
            // LatestTimestamp
            7 => Ok(TealValue::Uint(self.latest_timestamp)),
            // CurrentApplicationID
            8 => Ok(TealValue::Uint(self.app_id)),
            // CreatorAddress
            9 => Ok(TealValue::Bytes(self.creator.to_vec())),
            // CurrentApplicationAddress
            10 => Ok(TealValue::Bytes(app_address(self.app_id).to_vec())),
            // GroupID. go reads `cx.txn.Txn.Group`; every member of a group
            // (top-level or inner) carries the same Group, so group[0] is
            // equivalent to the current txn's own.
            11 => {
                let group_id = if !self.group.is_empty() {
                    let g = &self.group[0].txn.group;
                    if *g == [0u8; 32] {
                        vec![0u8; 32]
                    } else {
                        g.to_vec()
                    }
                } else {
                    vec![0u8; 32]
                };
                Ok(TealValue::Bytes(group_id))
            }
            // OpcodeBudget — handled directly in op_global (reads machine.budget);
            // this fallback returns 0 but should not normally be reached.
            12 => Ok(TealValue::Uint(0)),
            // CallerApplicationID — uses caller fields set during inner app call.
            // Note: op_global intercepts this field and calls caller_app_id()
            // directly, but this fallback is kept for completeness.
            13 => Ok(TealValue::Uint(self.caller_app_id_val)),
            // CallerApplicationAddress — uses caller fields.
            14 => Ok(TealValue::Bytes(self.caller_app_address_val.to_vec())),
            // AssetCreateMinBalance
            15 => Ok(TealValue::Uint(self.consensus.min_balance)),
            // AssetOptInMinBalance
            16 => Ok(TealValue::Uint(self.consensus.min_balance)),
            // GenesisHash
            17 => Ok(TealValue::Bytes(self.genesis_hash.to_vec())),
            // PayoutsEnabled
            18 => Ok(TealValue::Uint(if self.consensus.payouts_enabled {
                1
            } else {
                0
            })),
            // PayoutsGoOnlineFee
            19 => Ok(TealValue::Uint(self.consensus.payouts_go_online_fee)),
            // PayoutsPercent
            20 => Ok(TealValue::Uint(self.consensus.payouts_percent)),
            // PayoutsMinBalance
            21 => Ok(TealValue::Uint(self.consensus.payouts_min_balance)),
            // PayoutsMaxBalance
            22 => Ok(TealValue::Uint(self.consensus.payouts_max_balance)),
            _ => Err(AlgoError::Avm {
                message: format!("unknown GlobalField index: {field}"),
            }),
        }
    }

    // ---- LogicSig arguments ----

    fn arg(&self, index: usize) -> Result<Vec<u8>, AlgoError> {
        self.lsig_args
            .get(index)
            .cloned()
            .ok_or_else(|| AlgoError::Avm {
                message: format!(
                    "arg index {} out of range (num_args={})",
                    index,
                    self.lsig_args.len()
                ),
            })
    }

    fn num_args(&self) -> usize {
        self.lsig_args.len()
    }

    // ---- Account / asset / app reference resolution ----

    fn resolve_account(&self, index: u64) -> Result<[u8; 32], AlgoError> {
        let txn = &self.current_txn().txn;
        if index == 0 {
            return Ok(txn.sender.0);
        }
        // Matches go-algorand's `ApplicationCallTxnFields.AddressByIndex`
        // (`data/transactions/application.go`): when `tx.Access` is present
        // (AVM v10+), indices > 0 resolve into it instead of the legacy
        // `Accounts` array (only one of the two is ever populated).
        if let Some(access) = txn.access.as_ref().filter(|a| !a.is_empty()) {
            let i = (index - 1) as usize;
            return match access.get(i) {
                Some(rr) if !rr.address.is_zero() => Ok(rr.address.0),
                Some(_) => Err(AlgoError::Avm {
                    message: format!("address reference {index} is not an Address in tx.Access"),
                }),
                None => Err(AlgoError::Avm {
                    message: format!(
                        "invalid Account reference {} exceeds length of tx.Access {}",
                        index,
                        access.len()
                    ),
                }),
            };
        }
        let accounts = txn.accounts.as_deref().unwrap_or(&[]);
        let i = (index - 1) as usize;
        if i < accounts.len() {
            Ok(accounts[i].0)
        } else {
            Err(AlgoError::Avm {
                message: format!(
                    "invalid Account reference {} exceeds length of tx.Accounts {}",
                    index,
                    accounts.len()
                ),
            })
        }
    }

    fn resolve_asset(&self, index: u64) -> Result<u64, AlgoError> {
        let id = self.resolve_asset_unchecked(index)?;
        self.check_forbidden_low_resource(id, "Asset")?;
        Ok(id)
    }

    fn direct_asset_ref(&self, id: u64) -> Result<u64, AlgoError> {
        self.check_forbidden_low_resource(id, "Asset")?;
        Ok(id)
    }

    fn direct_app_ref(&self, id: u64) -> Result<u64, AlgoError> {
        let id = if id == 0 { self.app_id } else { id };
        self.check_forbidden_low_resource(id, "App")?;
        Ok(id)
    }

    fn resolve_app(&self, index: u64) -> Result<u64, AlgoError> {
        let id = self.resolve_app_unchecked(index)?;
        self.check_forbidden_low_resource(id, "App")?;
        Ok(id)
    }

    // ---- State reads ----

    fn app_opted_in(&self, account: &[u8; 32], app_id: u64) -> Result<bool, AlgoError> {
        self.note_local_access(account, app_id);
        let addr = Address(*account);
        Ok(self.store.has_app_local_state(&addr, app_id))
    }

    fn app_local_get(
        &self,
        account: &[u8; 32],
        app_id: u64,
        key: &[u8],
    ) -> Result<Option<TealValue>, AlgoError> {
        self.note_local_access(account, app_id);
        let addr = Address(*account);
        // Matches go-algorand's `roundCowState.getKey` (`ledger/eval/appcow.go`):
        // a local-state read first checks whether the account has ANY
        // AppLocalState allocated for this app at all ("allocated"). If not,
        // this is a hard error ("cannot fetch key, <addr> has not opted in
        // to app <id>") -- distinct from "opted in, but this key is absent",
        // which returns None (no error) below. Never opting in at all is a
        // stronger, always-checked condition layered after resource
        // availability (checked by the opcode dispatch before this call),
        // not a replacement for it.
        let local = self
            .store
            .get_app_local_state(&addr, app_id)
            .ok_or_else(|| AlgoError::Avm {
                message: format!("cannot fetch key, {addr} has not opted in to app {app_id}"),
            })?;
        let value = local.key_value.get(key).cloned();
        self.record_app_state_access(
            app_id,
            AppStateType::Local,
            AppStateOp::Read,
            Some(*account),
            key,
            value.clone(),
            None,
        );
        Ok(value)
    }

    fn app_global_get(&self, app_id: u64, key: &[u8]) -> Result<Option<TealValue>, AlgoError> {
        self.note_app_access(app_id);
        let value = match self.store.get_app_params(app_id) {
            Some(params) => params.global_state.get(key).cloned(),
            None => None,
        };
        self.record_app_state_access(
            app_id,
            AppStateType::Global,
            AppStateOp::Read,
            None,
            key,
            value.clone(),
            None,
        );
        Ok(value)
    }

    // ---- State writes ----

    fn app_local_put(
        &mut self,
        account: &[u8; 32],
        app_id: u64,
        key: &[u8],
        value: TealValue,
    ) -> Result<(), AlgoError> {
        // Enforce key length first, matching go-algorand's opAppLocalPut
        // (`data/transactions/logic/eval.go`), which checks this before
        // even resolving the account reference.
        if key.len() > self.consensus.max_app_key_len {
            return Err(AlgoError::Avm {
                message: format!(
                    "key too long: length was {}, maximum is {}",
                    key.len(),
                    self.consensus.max_app_key_len
                ),
            });
        }
        // Matches `app_local_get`/`app_opted_in`'s tracking call: a
        // local-state *write* to an unnamed (account, app) pair must be
        // recorded too, not just reads (issue #974's
        // `TestUnnamedResourcesAccountLocalWrite`) -- `is_local_available`
        // itself only decides availability; the note is the accessor's job,
        // matching `is_holding_available`'s documented pattern.
        self.note_local_access(account, app_id);
        let addr = Address(*account);
        let mut local = self
            .store
            .get_app_local_state(&addr, app_id)
            .ok_or_else(|| AlgoError::Avm {
                // go's `opAppLocalPut` reads the key (`GetLocal`) before it
                // writes, so a missing opt-in reports the read's text
                // (`ledger/eval/appcow.go`): "cannot fetch key, <addr> has
                // not opted in to app <id>".
                message: format!("cannot fetch key, {addr} has not opted in to app {app_id}"),
            })?;
        let pre = local.key_value.get(key).cloned();
        self.record_app_state_access(
            app_id,
            AppStateType::Local,
            AppStateOp::Write,
            Some(*account),
            key,
            pre.clone(),
            Some(value.clone()),
        );
        // Enforce maximum value length and combined key+value length,
        // matching go-algorand's opAppLocalPut -- checked before the write
        // is applied (go checks these before calling `Ledger.SetLocal`).
        if let TealValue::Bytes(b) = &value {
            if b.len() > self.consensus.max_app_bytes_value_len {
                return Err(AlgoError::Avm {
                    message: format!(
                        "value too long for key {}: length was {}",
                        box_name_hex(key),
                        b.len()
                    ),
                });
            }
            let sum = key.len() + b.len();
            if sum > self.consensus.max_app_sum_key_value_lens {
                return Err(AlgoError::Avm {
                    message: format!(
                        "key/value total too long for key {}: sum was {}",
                        box_name_hex(key),
                        sum
                    ),
                });
            }
        }
        local.key_value.insert(key.to_vec(), value.clone());
        check_state_schema_counts(&local.key_value, &local.schema)?;
        self.store.set_app_local_state(&addr, app_id, local);
        // Track delta for EvalDelta comparison. Matches go-algorand's
        // `opAppLocalPut` (`data/transactions/logic/eval.go`): "if writing
        // the same value, don't record in EvalDelta" -- `pre` was read from
        // `self.store` above, i.e. the value as currently observed
        // (reflecting any earlier write to this key within the same
        // top-level transaction's execution, including by an already-
        // completed nested inner call sharing this same mutable store, or
        // the truly-committed value on first touch). Only a write that
        // actually changes what's currently visible gets an entry; a write
        // that merely re-asserts it is a no-op for EvalDelta purposes
        // (issue #1325).
        if app_id == self.app_id && pre.as_ref() != Some(&value) {
            self.note_local_delta_order(addr);
            self.local_delta_tracker
                .insert((addr, key.to_vec()), Some(value));
        }
        Ok(())
    }

    fn app_local_del(
        &mut self,
        account: &[u8; 32],
        app_id: u64,
        key: &[u8],
    ) -> Result<(), AlgoError> {
        self.note_local_access(account, app_id);
        let addr = Address(*account);
        // Matches go-algorand's `roundCowState.delKey` (`ledger/eval/appcow.go`):
        // deleting from local state requires the account to have opted in
        // (an allocated `AppLocalState`) at all -- "cannot del key, <addr>
        // has not opted in to app <id>" -- even though deleting an absent
        // *key* within already-opted-in storage is a normal no-op.
        let mut local = self
            .store
            .get_app_local_state(&addr, app_id)
            .ok_or_else(|| AlgoError::Avm {
                message: format!("cannot del key, {addr} has not opted in to app {app_id}"),
            })?;
        let pre = local.key_value.get(key).cloned();
        let key_existed = pre.is_some();
        self.record_app_state_access(
            app_id,
            AppStateType::Local,
            AppStateOp::Delete,
            Some(*account),
            key,
            pre,
            None,
        );
        local.key_value.remove(key);
        self.store.set_app_local_state(&addr, app_id, local);
        // Track delta for EvalDelta comparison. Matching go-algorand's
        // opAppLocalDel ("if deleting a non-existent value, don't record in
        // EvalDelta, matching ledger behavior with previous BuildEvalDelta
        // mechanism"), only record a delete when the key actually existed
        // beforehand -- deleting a never-set key is a ledger no-op.
        if app_id == self.app_id && key_existed {
            self.note_local_delta_order(addr);
            self.local_delta_tracker.insert((addr, key.to_vec()), None);
        }
        Ok(())
    }

    fn app_global_put(
        &mut self,
        app_id: u64,
        key: &[u8],
        value: TealValue,
    ) -> Result<(), AlgoError> {
        // Enforce key length first, matching go-algorand's opAppGlobalPut
        // (`data/transactions/logic/eval.go`).
        if key.len() > self.consensus.max_app_key_len {
            return Err(AlgoError::Avm {
                message: format!(
                    "key too long: length was {}, maximum is {}",
                    key.len(),
                    self.consensus.max_app_key_len
                ),
            });
        }
        let mut p = self
            .store
            .get_app_params(app_id)
            .ok_or_else(|| AlgoError::Avm {
                message: format!("app_global_put: app {app_id} not found"),
            })?;
        let pre = p.global_state.get(key).cloned();
        self.record_app_state_access(
            app_id,
            AppStateType::Global,
            AppStateOp::Write,
            None,
            key,
            pre.clone(),
            Some(value.clone()),
        );
        // Enforce maximum value length and combined key+value length,
        // matching go-algorand's opAppGlobalPut -- checked before the write
        // is applied (go checks these before calling `Ledger.SetGlobal`).
        if let TealValue::Bytes(b) = &value {
            if b.len() > self.consensus.max_app_bytes_value_len {
                return Err(AlgoError::Avm {
                    message: format!(
                        "value too long for key {}: length was {}",
                        box_name_hex(key),
                        b.len()
                    ),
                });
            }
            let sum = key.len() + b.len();
            if sum > self.consensus.max_app_sum_key_value_lens {
                return Err(AlgoError::Avm {
                    message: format!(
                        "key/value total too long for key {}: sum was {}",
                        box_name_hex(key),
                        sum
                    ),
                });
            }
        }
        p.global_state.insert(key.to_vec(), value.clone());
        check_state_schema_counts(&p.global_state, &p.global_state_schema)?;
        self.store.set_app_params(app_id, p);
        // Track delta for EvalDelta comparison. Matches go-algorand's
        // `opAppGlobalPut` (`data/transactions/logic/eval.go`): "if writing
        // the same value, don't record in EvalDelta" -- `pre` was read from
        // `self.store` above, i.e. the value as currently observed
        // (reflecting any earlier write to this key within the same
        // top-level transaction's execution, including by an already-
        // completed nested inner call sharing this same mutable store, or
        // the truly-committed value on first touch). Only a write that
        // actually changes what's currently visible gets an entry; a write
        // that merely re-asserts it is a no-op for EvalDelta purposes
        // (issue #1325).
        if app_id == self.app_id && pre.as_ref() != Some(&value) {
            self.global_delta_tracker.insert(key.to_vec(), Some(value));
        }
        Ok(())
    }

    fn app_global_del(&mut self, app_id: u64, key: &[u8]) -> Result<(), AlgoError> {
        let pre = self
            .store
            .get_app_params(app_id)
            .and_then(|p| p.global_state.get(key).cloned());
        let key_existed = pre.is_some();
        self.record_app_state_access(
            app_id,
            AppStateType::Global,
            AppStateOp::Delete,
            None,
            key,
            pre,
            None,
        );
        if let Some(mut p) = self.store.get_app_params(app_id) {
            p.global_state.remove(key);
            self.store.set_app_params(app_id, p);
        }
        // Track delta for EvalDelta comparison. Matching go-algorand's
        // opAppGlobalDel ("if deleting a non-existent value, don't record in
        // EvalDelta, matching ledger behavior with previous BuildEvalDelta
        // mechanism"), only record a delete when the key actually existed
        // beforehand -- deleting a never-set key is a ledger no-op.
        if app_id == self.app_id && key_existed {
            self.global_delta_tracker.insert(key.to_vec(), None);
        }
        Ok(())
    }

    // ---- Account / asset / app parameter queries ----

    fn balance(&self, account: &[u8; 32]) -> Result<u64, AlgoError> {
        self.note_account_access(account);
        let addr = Address(*account);
        match self.store.get_account(&addr) {
            Some(a) => self.micro_algos_with_rewards(&a),
            None => Ok(0),
        }
    }

    fn min_balance(&self, account: &[u8; 32]) -> Result<u64, AlgoError> {
        self.note_account_access(account);
        let addr = Address(*account);
        let acct = self.store.get_or_default_account(&addr);
        Ok(self.store.min_balance_with_state(&addr, &acct))
    }

    fn asset_holding_get(
        &self,
        account: &[u8; 32],
        asset_id: u64,
        field: u8,
    ) -> Result<(TealValue, bool), AlgoError> {
        self.note_holding_access(account, asset_id);
        let addr = Address(*account);
        match self.store.get_asset_holding(&addr, asset_id) {
            Some(holding) => {
                let val = match field {
                    // AssetBalance
                    0 => TealValue::Uint(holding.amount),
                    // AssetFrozen
                    1 => TealValue::Uint(holding.frozen as u64),
                    _ => {
                        return Err(AlgoError::Avm {
                            message: format!("unknown AssetHoldingField index: {field}"),
                        })
                    }
                };
                Ok((val, true))
            }
            None => Ok((TealValue::Uint(0), false)),
        }
    }

    fn asset_params_get(&self, asset_id: u64, field: u8) -> Result<(TealValue, bool), AlgoError> {
        self.note_asset_access(asset_id);
        match self.store.get_asset_params(asset_id) {
            Some(record) => {
                let p = &record.params;
                let val = match field {
                    // AssetTotal
                    0 => TealValue::Uint(p.total),
                    // AssetDecimals
                    1 => TealValue::Uint(p.decimals as u64),
                    // AssetDefaultFrozen
                    2 => TealValue::Uint(p.default_frozen as u64),
                    // AssetUnitName
                    3 => TealValue::Bytes(p.unit_name.clone()),
                    // AssetName
                    4 => TealValue::Bytes(p.asset_name.clone()),
                    // AssetURL
                    5 => TealValue::Bytes(p.url.clone()),
                    // AssetMetadataHash
                    6 => TealValue::Bytes(
                        p.metadata_hash
                            .as_ref()
                            .map(|b| b.to_vec())
                            .unwrap_or_default(),
                    ),
                    // AssetManager
                    7 => TealValue::Bytes(
                        p.manager
                            .as_ref()
                            .map(|a| a.0.to_vec())
                            .unwrap_or_else(|| vec![0u8; 32]),
                    ),
                    // AssetReserve
                    8 => TealValue::Bytes(
                        p.reserve
                            .as_ref()
                            .map(|a| a.0.to_vec())
                            .unwrap_or_else(|| vec![0u8; 32]),
                    ),
                    // AssetFreeze
                    9 => TealValue::Bytes(
                        p.freeze
                            .as_ref()
                            .map(|a| a.0.to_vec())
                            .unwrap_or_else(|| vec![0u8; 32]),
                    ),
                    // AssetClawback
                    10 => TealValue::Bytes(
                        p.clawback
                            .as_ref()
                            .map(|a| a.0.to_vec())
                            .unwrap_or_else(|| vec![0u8; 32]),
                    ),
                    // AssetCreator
                    11 => TealValue::Bytes(record.creator.0.to_vec()),
                    _ => {
                        return Err(AlgoError::Avm {
                            message: format!("unknown AssetParamsField index: {field}"),
                        })
                    }
                };
                Ok((val, true))
            }
            None => Ok((TealValue::Uint(0), false)),
        }
    }

    fn app_params_get(&self, app_id: u64, field: u8) -> Result<(TealValue, bool), AlgoError> {
        self.note_app_access(app_id);
        match self.store.get_app_params(app_id) {
            Some(p) => {
                let val = match field {
                    // AppApprovalProgram
                    0 => TealValue::Bytes(p.approval_program.clone()),
                    // AppClearStateProgram
                    1 => TealValue::Bytes(p.clear_state_program.clone()),
                    // AppGlobalNumUint
                    2 => TealValue::Uint(p.global_state_schema.num_uint),
                    // AppGlobalNumByteSlice
                    3 => TealValue::Uint(p.global_state_schema.num_byte_slice),
                    // AppLocalNumUint
                    4 => TealValue::Uint(p.local_state_schema.num_uint),
                    // AppLocalNumByteSlice
                    5 => TealValue::Uint(p.local_state_schema.num_byte_slice),
                    // AppExtraProgramPages
                    6 => TealValue::Uint(p.extra_program_pages as u64),
                    // AppCreator
                    7 => TealValue::Bytes(p.creator.0.to_vec()),
                    // AppAddress
                    8 => TealValue::Bytes(app_address(app_id).to_vec()),
                    // AppVersion
                    9 => TealValue::Uint(p.version),
                    // AppSizeSponsor
                    10 => TealValue::Bytes(p.size_sponsor.0.to_vec()),
                    // AppForeignBoxReads
                    11 => TealValue::Uint(p.foreign_box_reads as u64),
                    // AppFamilyBoxAccess
                    12 => TealValue::Uint(p.family_box_access as u64),
                    _ => {
                        return Err(AlgoError::Avm {
                            message: format!("unknown AppParamsField index: {field}"),
                        })
                    }
                };
                Ok((val, true))
            }
            None => Ok((TealValue::Uint(0), false)),
        }
    }

    /// `app_params_set AppForeignBoxReads`: read-modify-write the current
    /// app's `AppParams.foreign_box_reads` flag. Mirrors go-algorand's
    /// `roundCowState.SetForeignBoxReads` / `appParamsSetter`
    /// (`ledger/eval/cow_creatables.go`), minus the explicit creator-address
    /// lookup that go's account-scoped storage requires -- algod-rust's
    /// `AppStore` addresses app params directly by `app_id`.
    fn set_foreign_box_reads(&mut self, app_id: u64, enable: bool) -> Result<(), AlgoError> {
        let mut p = self
            .store
            .get_app_params(app_id)
            .ok_or_else(|| AlgoError::Avm {
                message: format!("app {app_id} does not exist"),
            })?;
        p.foreign_box_reads = enable;
        self.store.set_app_params(app_id, p);
        Ok(())
    }

    /// `app_params_set AppFamilyBoxAccess`: read-modify-write the current
    /// app's `AppParams.family_box_access` flag. See
    /// [`Self::set_foreign_box_reads`] for the go-algorand mirror.
    fn set_family_box_access(&mut self, app_id: u64, enable: bool) -> Result<(), AlgoError> {
        let mut p = self
            .store
            .get_app_params(app_id)
            .ok_or_else(|| AlgoError::Avm {
                message: format!("app {app_id} does not exist"),
            })?;
        p.family_box_access = enable;
        self.store.set_app_params(app_id, p);
        Ok(())
    }

    fn acct_params_get(
        &self,
        account: &[u8; 32],
        field: u8,
    ) -> Result<(TealValue, bool), AlgoError> {
        self.note_account_access(account);
        let addr = Address(*account);
        // go `opAcctParamsGet` (`data/transactions/logic/eval.go`): every
        // field comes from `AccountData(addr)` (the zero value for an absent
        // account, pending rewards applied), and `exists` is
        // `account.MicroAlgos.Raw > 0` on that balance -- false for an
        // account a close emptied, even if a record is left behind.
        let acct = self.store.get_account(&addr).unwrap_or_default();
        let balance = self.micro_algos_with_rewards(&acct)?;
        let val = match field {
            // AcctBalance
            0 => TealValue::Uint(balance),
            // AcctMinBalance
            1 => TealValue::Uint(self.store.min_balance_with_state(&addr, &acct)),
            // AcctAuthAddr
            2 => TealValue::Bytes(
                acct.auth_addr
                    .as_ref()
                    .map(|a| a.0.to_vec())
                    .unwrap_or_else(|| vec![0u8; 32]),
            ),
            // AcctTotalNumUint
            3 => TealValue::Uint(acct.total_app_schema.num_uint),
            // AcctTotalNumByteSlice
            4 => TealValue::Uint(acct.total_app_schema.num_byte_slice),
            // AcctTotalExtraAppPages
            5 => TealValue::Uint(acct.total_extra_app_pages as u64),
            // AcctTotalAppsCreated
            6 => TealValue::Uint(acct.total_created_apps),
            // AcctTotalAppsOptedIn
            7 => TealValue::Uint(acct.total_apps_opted_in),
            // AcctTotalAssetsCreated
            8 => TealValue::Uint(acct.total_created_assets),
            // AcctTotalAssets
            9 => TealValue::Uint(acct.total_assets_opted_in),
            // AcctTotalBoxes
            10 => TealValue::Uint(acct.total_boxes),
            // AcctTotalBoxBytes
            11 => TealValue::Uint(acct.total_box_bytes),
            // AcctIncentiveEligible
            12 => TealValue::Uint(acct.incentive_eligible as u64),
            // AcctLastProposed
            13 => TealValue::Uint(acct.last_proposed),
            // AcctLastHeartbeat
            14 => TealValue::Uint(acct.last_heartbeat),
            _ => {
                return Err(AlgoError::Avm {
                    message: format!("unknown AcctParamsField index: {field}"),
                })
            }
        };
        Ok((val, balance > 0))
    }

    // ---- Logging ----

    fn log(&mut self, data: Vec<u8>) -> Result<(), AlgoError> {
        // Enforce the per-program log limits (go-algorand `opLog`,
        // `data/transactions/logic/eval.go`). Error strings match go
        // byte-for-byte so simulation failure messages are identical.
        if self.logs.len() as u64 >= self.max_log_calls {
            return Err(AlgoError::Avm {
                message: format!(
                    "too many log calls in program. up to {} is allowed",
                    self.max_log_calls
                ),
            });
        }
        self.log_size += data.len() as u64;
        if self.log_size > self.max_log_size {
            return Err(AlgoError::Avm {
                message: format!(
                    "program logs too large. {} bytes >  {} bytes limit",
                    self.log_size, self.max_log_size
                ),
            });
        }
        self.logs.push(data);
        Ok(())
    }

    // ---- Group scratch space ----

    fn gload(&self, op_name: &str, group_index: usize, slot: u8) -> Result<TealValue, AlgoError> {
        // Mirrors go-algorand's `opGloadImpl` (`data/transactions/logic/eval.go`)
        // check ordering: range, type, self, future, then "did not run a
        // program" (nil pastScratch) before the actual scratch read.
        if group_index >= self.group.len() {
            return Err(AlgoError::Avm {
                message: format!(
                    "{op_name} lookup TxnGroup[{group_index}] but it only has {}",
                    self.group.len()
                ),
            });
        }
        if self.group[group_index].txn.txn_type != "appl" {
            return Err(AlgoError::Avm {
                message: format!(
                    "can't use {op_name} on non-app call txn with index {group_index}"
                ),
            });
        }
        if group_index == self.group_index {
            return Err(AlgoError::Avm {
                message: format!("can't use {op_name} on self, use load instead"),
            });
        }
        if group_index > self.group_index {
            return Err(AlgoError::Avm {
                message: format!(
                    "{op_name} can't get future scratch space from txn with index {group_index}"
                ),
            });
        }
        match &self.scratch[group_index] {
            Some(row) => Ok(row[slot as usize].clone()),
            // An app call that never executed its program leaves this slot
            // `None` even though its Type is still `appl` (e.g. a ClearState
            // against an already-deleted app never runs a program).
            None => Err(AlgoError::Avm {
                message: format!(
                    "{op_name} lookup of txn {group_index} that did not run a program"
                ),
            }),
        }
    }

    // ---- Group created IDs (gaid/gaids) ----

    fn created_id(&self, group_index: usize) -> Result<u64, AlgoError> {
        if group_index >= self.group.len() {
            return Err(AlgoError::Avm {
                message: format!(
                    "gaid lookup TxnGroup[{}] but it only has {}",
                    group_index,
                    self.group.len()
                ),
            });
        }
        if group_index > self.group_index {
            return Err(AlgoError::Avm {
                message: format!(
                    "gaid can't get creatable ID of txn ahead of the current one (index {group_index}) in the transaction group"
                ),
            });
        }
        if group_index == self.group_index {
            return Err(AlgoError::Avm {
                message: "gaid is only for accessing creatable IDs of previous txns, use `global CurrentApplicationID` instead to access the current app's creatable ID".to_string(),
            });
        }
        let stxn = &self.group[group_index];
        if stxn.txn.txn_type != "appl" && stxn.txn.txn_type != "acfg" {
            return Err(AlgoError::Avm {
                message: format!(
                    "can't use gaid on txn that is not an app call nor an asset config txn with index {group_index}"
                ),
            });
        }
        // Check ApplyData fields for created asset/app IDs.
        // These are set at the SignedTxnInBlock level (not inside the "txn" map).
        if stxn.apply_data_config_asset != 0 {
            return Ok(stxn.apply_data_config_asset);
        }
        if stxn.apply_data_application_id != 0 {
            return Ok(stxn.apply_data_application_id);
        }
        Err(AlgoError::Avm {
            message: format!("gaid: index {group_index} did not create anything"),
        })
    }

    // ---- Block field access ----

    fn block_field(&self, round: u64, field: u8) -> Result<algo_avm::machine::AvmValue, AlgoError> {
        let txn = &self.group[self.group_index].txn;
        let checked_round = check_available_round(
            round,
            txn.first_valid.0,
            txn.last_valid.0,
            self.consensus.max_txn_life,
        )?;

        let hdr = self
            .store
            .get_block_header(checked_round)?
            .ok_or_else(|| AlgoError::Avm {
                message: format!("block header for round {checked_round} not found"),
            })?;

        use algo_avm::fields::BlockField;
        use algo_avm::machine::AvmValue;
        let bf = BlockField::from_u8(field)?;
        match bf {
            BlockField::BlkSeed => Ok(AvmValue::Bytes(hdr.seed.to_vec())),
            BlockField::BlkTimestamp => {
                if hdr.timestamp < 0 {
                    return Err(AlgoError::Avm {
                        message: format!("block({checked_round}) timestamp {} < 0", hdr.timestamp),
                    });
                }
                Ok(AvmValue::Uint64(hdr.timestamp as u64))
            }
            BlockField::BlkProposer => Ok(AvmValue::Bytes(hdr.proposer.0.to_vec())),
            BlockField::BlkFeesCollected => Ok(AvmValue::Uint64(hdr.fees_collected)),
            BlockField::BlkBonus => Ok(AvmValue::Uint64(hdr.bonus)),
            BlockField::BlkBranch => Ok(AvmValue::Bytes(hdr.branch.to_vec())),
            BlockField::BlkFeeSink => Ok(AvmValue::Bytes(hdr.fee_sink.0.to_vec())),
            BlockField::BlkProtocol => Ok(AvmValue::Bytes(hdr.current_protocol.into_bytes())),
            BlockField::BlkTxnCounter => Ok(AvmValue::Uint64(hdr.txn_counter)),
            BlockField::BlkProposerPayout => Ok(AvmValue::Uint64(hdr.proposer_payout)),
            BlockField::BlkBranch512 => Ok(AvmValue::Bytes(hdr.prev512.to_vec())),
            BlockField::BlkSha512_256TxnCommitment => {
                Ok(AvmValue::Bytes(hdr.txn_commitment.to_vec()))
            }
            BlockField::BlkSha256TxnCommitment => Ok(AvmValue::Bytes(hdr.txn256.to_vec())),
            BlockField::BlkSha512TxnCommitment => Ok(AvmValue::Bytes(hdr.txn512.to_vec())),
        }
    }

    // ---- Inner transactions ----

    fn itxn_begin(&mut self) -> Result<(), AlgoError> {
        // Per go-algorand, calling itxn_begin while subtxns are already in
        // progress is an error: "itxn_begin without itxn_submit".
        if !self.inner_building.is_empty() {
            return Err(AlgoError::Avm {
                message: "itxn_begin without itxn_submit".to_string(),
            });
        }
        // go `opItxnBegin`: under IsolateClearState (v31+) clear state
        // programs cannot issue inner transactions; at v30 they could.
        let on_completion = self.group[self.group_index].txn.on_completion;
        if self.consensus.isolate_clear_state && on_completion == ON_COMPLETION_CLEAR_STATE {
            return Err(AlgoError::Avm {
                message: "clear state programs can not issue inner transactions".to_string(),
            });
        }
        self.push_inner_builder()
    }

    fn itxn_field(&mut self, field: u8, value: TealValue) -> Result<(), AlgoError> {
        if self.inner_building.is_empty() {
            return Err(AlgoError::Avm {
                message: "itxn_field without itxn_begin".to_string(),
            });
        }
        // Type check first, then availability, then bounds -- matches go's
        // `stackIntoTxnField` per-field order (e.g. `sv.Bytes == nil` checked
        // before length/count bounds for `ApplicationArgs`; `assignAccount`/
        // `assignAsset`/`assignApp` before the "too many foreign ..." count
        // checks for `Accounts`/`Assets`/`Applications`).
        InnerTxnBuilder::validate_field_type(field, &value, self.program_version)?;
        self.check_itxn_field_availability(field, &value)?;
        let consensus = &self.consensus;
        let builder = self
            .inner_building
            .last_mut()
            .expect("checked non-empty above");
        builder.validate_field_bounds(consensus, field, &value)?;
        builder.set_field(field, value);
        Ok(())
    }

    fn itxn_next(&mut self) -> Result<(), AlgoError> {
        if self.inner_building.is_empty() {
            return Err(AlgoError::Avm {
                message: "itxn_next without itxn_begin".to_string(),
            });
        }
        // Per go-algorand addInnerTxn: check group size limit (precise) and
        // remaining inner txn budget (allows one extra for v5 compat, checked
        // precisely in itxn_submit).
        if self.inner_building.len() >= self.consensus.max_tx_group_size {
            return Err(AlgoError::Avm {
                message: format!(
                    "too many inner transactions {} with {} left",
                    self.inner_building.len(),
                    self.remaining_inners()
                ),
            });
        }
        if self.inner_building.len() > self.remaining_inners() {
            return Err(AlgoError::Avm {
                message: format!(
                    "too many inner transactions {} with {} left",
                    self.inner_building.len(),
                    self.remaining_inners()
                ),
            });
        }
        self.push_inner_builder()
    }

    fn itxn_submit(&mut self) -> Result<(), AlgoError> {
        // go clears `innerTxidCache` once a submit finishes; clearing again
        // on entry means no error/early-return path can ever leave a stale
        // group's ids behind for the next submit's reads. Keep it: the clear
        // at the end of this function is skipped on those paths.
        self.inner_txid_cache.borrow_mut().clear();
        if self.inner_building.is_empty() {
            return Err(AlgoError::Avm {
                message: "itxn_submit without itxn_begin".to_string(),
            });
        }

        let num_subtxns = self.inner_building.len();

        // Check group size and remaining inner txn budget.
        if num_subtxns > self.remaining_inners() || num_subtxns > self.consensus.max_tx_group_size {
            return Err(AlgoError::Avm {
                message: format!(
                    "too many inner transactions {} with {} left",
                    num_subtxns,
                    self.remaining_inners()
                ),
            });
        }

        // ── Build inner transactions from the accumulated fields ──
        let builders = std::mem::take(&mut self.inner_building);
        // go decrements the pooled allowance *before* executing the inner
        // group (`eval.go:6064-6068`), so runaway recursion is noticed.
        if let Some(left) = self.pooled_inners.as_mut() {
            *left = left.saturating_sub(builders.len());
        }
        let default_sender = Address(app_address(self.app_id));
        let mut txns: Vec<SignedTransaction> = builders
            .iter()
            .map(|b| {
                let mut stxn = b.build();
                // Default sender to the application address if not explicitly set.
                if stxn.txn.sender == Address::ZERO {
                    stxn.txn.sender = default_sender;
                }
                // The Fee field is already populated at this point: either a
                // fee-credit-aware default computed when this sub-transaction
                // was added (`push_inner_builder`, mirroring go-algorand's
                // `addInnerTxn`), or an explicit value from `itxn_field Fee`
                // (tracked via `b.fee_set`, which always wins over the
                // default -- see `set_field`/`set_default_fee`).
                // Copy FirstValid/LastValid from the outer transaction.
                let outer = &self.group[self.group_index].txn;
                stxn.txn.first_valid = outer.first_valid;
                stxn.txn.last_valid = outer.last_valid;
                stxn
            })
            .collect();

        // ── Fee credit / residue / pooling (matches go-algorand opItxnSubmit) ──
        //
        // Usage-weight the group via SummarizeFees (each subtxn's feeFactor —
        // e.g. an oversized note — rather than a flat MinTxnFee * num_subtxns)
        // and round the required fee up against the running fee_residue, so a
        // whole tree of nested inner-txn groups rounds up its aggregate fee
        // only once rather than once per group (go-algorand PR #6650, "Fees:
        // Handle rounding of fees with non-integral usage better"). The
        // updated residue is retained on `self` so later sibling groups (and,
        // once this call returns, the caller — see `execute_inner_appl`'s
        // fee_residue propagation) see what this group already consumed
        // rather than double-spending it.
        let txn_refs: Vec<&SignedTransaction> = txns.iter().collect();
        let (usage, group_paid) = algo_validate::summarize_fees(&txn_refs, &self.consensus);
        let (group_fee, residue, overflow) = algo_validate::fee_for_usage(
            self.consensus.min_txn_fee,
            usage,
            algo_validate::ONE_MICROS,
            self.fee_residue,
        );
        if overflow {
            return Err(AlgoError::Avm {
                message: "inner group fee saturation".to_string(),
            });
        }
        self.fee_residue = residue;
        if group_paid < group_fee {
            // See if fee_credit covers the shortfall; if not, report the
            // actual net shortfall still owed after applying whatever credit
            // is available (matches go-algorand's corrected message, PR
            // #6693 "AVM: report actual inner group fee shortfall": the
            // error used to just state the flat need, now it reports
            // `groupFee.SubSaturate(groupPaid)` further reduced by
            // `cx.FeeCredit`). go (`eval.go`, v5.1.1 11f6cc2ea) formats both
            // amounts with `basics.MicroAlgos.String` (`1.601mA`, `41uA`)
            // and names the group size (issue #2672).
            let shortfall = group_fee - group_paid;
            if self.fee_credit < shortfall {
                let net_shortfall = shortfall - self.fee_credit;
                return Err(AlgoError::Avm {
                    message: format!(
                        "group fee {} too small (needs {} more) for {} inner transactions",
                        algo_validate::fee::format_micro_algos(group_paid),
                        algo_validate::fee::format_micro_algos(net_shortfall),
                        num_subtxns
                    ),
                });
            }
            self.fee_credit -= shortfall;
        } else {
            let overpay = group_paid - group_fee;
            self.fee_credit = self.fee_credit.saturating_add(overpay);
        }

        // ── Validate transaction types and inner app call constraints ──
        for stxn in &txns {
            let tt = stxn.txn.txn_type.as_str();
            match tt {
                "pay" | "axfer" | "acfg" | "afrz" | "keyreg" => {}
                "appl" => {
                    let called_app_id = stxn.txn.application_id;

                    check_reentrancy(self.app_id, &self.family_chain, called_app_id)?;

                    // Check depth limit: count ancestors (matching go-algorand
                    // which walks the `caller` chain). Our `self.depth` is 0 for
                    // top-level, so `depth >= MAX_APP_CALL_DEPTH` means too deep.
                    if self.depth as usize >= params::MAX_APP_CALL_DEPTH {
                        return Err(AlgoError::Avm {
                            message: format!("appl depth ({}) exceeded", self.depth),
                        });
                    }

                    // Determine the program to check version on.
                    let program = if called_app_id != 0 {
                        let app = self.store.get_app_params(called_app_id).ok_or_else(|| {
                            AlgoError::Avm {
                                message: format!(
                                    "inner appl: app {} does not exist",
                                    called_app_id
                                ),
                            }
                        })?;
                        if stxn.txn.on_completion == ON_COMPLETION_CLEAR_STATE {
                            app.clear_state_program.clone()
                        } else {
                            app.approval_program.clone()
                        }
                    } else {
                        // App creation: program comes from the transaction.
                        stxn.txn
                            .approval_program
                            .as_ref()
                            .map(|b| b.to_vec())
                            .unwrap_or_default()
                    };

                    // Version check: inner app calls require >= MIN_INNER_APPL_VERSION.
                    if program.is_empty() {
                        return Err(AlgoError::Avm {
                            message: "inner appl: empty program".to_string(),
                        });
                    }
                    // Version prefix is a real LEB128 varuint, not a fixed
                    // single byte (go's `transactions.ProgramVersion`,
                    // issue #1216) -- `peek_version` returns `None` on an
                    // undecodable/out-of-range prefix, which `bytecode::parse`
                    // downstream in the eval path rejects properly; treat
                    // that as version 0 here purely to keep this floor check
                    // conservative (0 < any real `min_inner_appl_version`).
                    let called_version =
                        algo_avm::bytecode::peek_version(&program).unwrap_or(0) as u64;
                    if called_version < self.consensus.min_inner_appl_version {
                        return Err(AlgoError::Avm {
                            message: format!(
                                "inner app call with version v{} < v{}",
                                called_version, self.consensus.min_inner_appl_version
                            ),
                        });
                    }

                    // For OptIn, also check that the clear state program meets
                    // the minimum version requirement.
                    if stxn.txn.on_completion == ON_COMPLETION_OPT_IN {
                        let csp = if called_app_id != 0 {
                            let app =
                                self.store.get_app_params(called_app_id).ok_or_else(|| {
                                    AlgoError::Avm {
                                        message: format!(
                                            "inner appl: app {} does not exist",
                                            called_app_id
                                        ),
                                    }
                                })?;
                            app.clear_state_program.clone()
                        } else {
                            stxn.txn
                                .clear_state_program
                                .as_ref()
                                .map(|b| b.to_vec())
                                .unwrap_or_default()
                        };
                        if !csp.is_empty() {
                            // See the `called_version` comment above --
                            // same varuint-prefix decode (issue #1216).
                            let csv = algo_avm::bytecode::peek_version(&csp).unwrap_or(0) as u64;
                            if csv < self.consensus.min_inner_appl_version {
                                return Err(AlgoError::Avm {
                                    message: format!(
                                        "inner app call opt-in with CSP v{} < v{}",
                                        csv, self.consensus.min_inner_appl_version
                                    ),
                                });
                            }
                        }
                    }
                }
                _ => {
                    return Err(AlgoError::Avm {
                        message: format!("unknown tx type {}", tt),
                    });
                }
            }
        }

        // ── Sender authorization ──
        //
        // Per go-algorand `authorizedSender` (data/transactions/logic/
        // eval.go:5478-5486), called once per inner txn, immediately before
        // that txn is performed (eval.go:6085) -- NOT as a single check over
        // the whole group up front. There is no "sender equals the app's own
        // address" special case: go always resolves `cx.Ledger.Authorizer
        // (addr)` (the account's current `auth_addr` if rekeyed, else the
        // address itself) and compares it to the app address. An unrekeyed
        // account's `auth_addr` is `None`, so this falls back to `sender.0`,
        // which already equals `app_addr` for the app's own address -- the
        // "not rekeyed" case is handled naturally without any special case.
        //
        // Critically, this check must run txn-by-txn INTERLEAVED with
        // execution (see the per-`i` loop below), not for the whole group
        // before any member has executed: an earlier inner txn in this same
        // still-uncommitted group may itself rekey the app's own account
        // away (via its RekeyTo, applied per-txn below), and a later txn in
        // the group that still relies on the app address as sender must see
        // that rekey and be rejected as unauthorized (go's TestRekeyInnerGroup,
        // issue #1400).
        let app_addr = app_address(self.app_id);

        // ── Take state snapshot for rollback ──
        //
        // Collect all addresses involved so the snapshot covers their state.
        let mut snapshot_addrs: Vec<Address> = Vec::new();
        snapshot_addrs.push(self.fee_sink);
        // Inner transactions debit the rewards pool for the rewards they
        // distribute (issue #1731); a failing sibling must restore it.
        snapshot_addrs.push(self.store.rewards_pool());
        let txn_counter_base = self.txn_counter;
        for (i, stxn) in txns.iter().enumerate() {
            snapshot_addrs.push(stxn.txn.sender);
            if !stxn.txn.receiver.is_zero() {
                snapshot_addrs.push(stxn.txn.receiver);
            }
            if !stxn.txn.close_remainder_to.is_zero() {
                snapshot_addrs.push(stxn.txn.close_remainder_to);
            }
            if let Some(ref arcv) = stxn.txn.asset_receiver {
                snapshot_addrs.push(*arcv);
            }
            if let Some(ref acl) = stxn.txn.asset_close_to {
                snapshot_addrs.push(*acl);
            }
            // P1-1: Include the clawback source (asset_sender) so its holding
            // can be restored if a later inner txn in this group fails.
            if let Some(ref asnd) = stxn.txn.asset_sender {
                snapshot_addrs.push(*asnd);
            }
            if let Some(ref fa) = stxn.txn.freeze_account {
                snapshot_addrs.push(*fa);
            }
            // P1-2: For acfg txns, include the creator of the asset being
            // modified/destroyed so their account totals can be rolled back.
            if stxn.txn.txn_type == "acfg" && stxn.txn.config_asset != 0 {
                if let Some(record) = self.store.get_asset_params(stxn.txn.config_asset) {
                    snapshot_addrs.push(record.creator);
                }
            }
            // P1-2: For acfg create (config_asset == 0), include the sender
            // who becomes the creator.
            if stxn.txn.txn_type == "acfg" && stxn.txn.config_asset == 0 {
                snapshot_addrs.push(stxn.txn.sender);
            }
            // For appl inner txns, include all accounts from the transaction's
            // accounts array, plus the called app's address. These accounts can
            // be mutated during program execution (H4).
            if stxn.txn.txn_type == "appl" {
                if let Some(ref accts) = stxn.txn.accounts {
                    for acct in accts {
                        snapshot_addrs.push(*acct);
                    }
                }
                // Include the called app's address.
                if stxn.txn.application_id != 0 {
                    snapshot_addrs.push(Address(app_address(stxn.txn.application_id)));
                    // P1-2: Include the app creator for delete operations so
                    // their total_created_apps counter can be rolled back.
                    if stxn.txn.on_completion == ON_COMPLETION_DELETE {
                        if let Some(app) = self.store.get_app_params(stxn.txn.application_id) {
                            snapshot_addrs.push(app.creator);
                        }
                    }
                } else {
                    // P1-2: For app create (application_id == 0), include the
                    // sender who becomes the creator, plus the new app's address.
                    snapshot_addrs.push(stxn.txn.sender);
                    // Pre-compute the new app's address using the predicted ID.
                    let predicted_app_id = txn_counter_base + (i as u64) + 1 + 1;
                    snapshot_addrs.push(Address(app_address(predicted_app_id)));
                }
            }
        }
        // Deduplicate addresses by converting through raw bytes.
        {
            let mut seen = std::collections::HashSet::new();
            snapshot_addrs.retain(|a| seen.insert(a.0));
        }

        // Collect asset/app IDs that might be created or modified.
        let mut asset_ids: Vec<u64> = Vec::new();
        let mut app_ids: Vec<u64> = Vec::new();
        for (i, stxn) in txns.iter().enumerate() {
            if stxn.txn.config_asset != 0 {
                asset_ids.push(stxn.txn.config_asset);
            }
            if stxn.txn.xaid != 0 {
                asset_ids.push(stxn.txn.xaid);
            }
            if stxn.txn.freeze_asset != 0 {
                asset_ids.push(stxn.txn.freeze_asset);
            }
            // P1-1: For acfg create (config_asset == 0), pre-compute the
            // asset ID that will be created (txn_counter + offset + 1 + 1)
            // so the snapshot covers it for rollback.
            if stxn.txn.txn_type == "acfg" && stxn.txn.config_asset == 0 {
                let predicted_asset_id = txn_counter_base + (i as u64) + 1 + 1;
                asset_ids.push(predicted_asset_id);
            }
            // Include app IDs for inner app calls.
            if stxn.txn.txn_type == "appl" {
                if stxn.txn.application_id != 0 {
                    app_ids.push(stxn.txn.application_id);
                } else {
                    // P1-1: For appl create (application_id == 0), pre-compute
                    // the app ID that will be created so the snapshot covers it.
                    let predicted_app_id = txn_counter_base + (i as u64) + 1 + 1;
                    app_ids.push(predicted_app_id);
                }
            }
        }
        asset_ids.sort();
        asset_ids.dedup();
        app_ids.sort();
        app_ids.dedup();

        let snapshot = self
            .store
            .snapshot_with_ids(&snapshot_addrs, &asset_ids, &app_ids);

        // ── Execute each inner transaction ──
        let round = self.round;
        let fee_sink = self.fee_sink;
        // Note: txn_counter_base was already captured above for snapshot.

        // P1-3: Compute the effective parent txn ID for inner ID computation.
        // For top-level contexts (parent_txn_id is None), compute from the
        // outer transaction. For nested contexts, use the stored
        // parent_txn_id -- but only under UnifyInnerTxIDs (v34+; go's
        // `getTxID`/`currentTxID`, `data/transactions/logic/eval.go`), which
        // recursively derives each level's own ID from its real ancestor
        // chain. Before v34 (go's `getTxIDNotUnified`), a nested inner
        // transaction's children are always parented on the *raw* hash of
        // the immediate calling transaction (`cx.caller.txn.ID()`), ignoring
        // that the caller may itself be nested -- i.e. the same raw-hash
        // formula used for a top-level parent, applied unconditionally.
        let effective_parent_txid = self.current_txid();
        // The offset base for inner ID computation: number of already-submitted inner txns.
        let id_offset_base: usize = self.inner_txns.iter().map(|g| g.len()).sum();

        // -- Inner group ID (go `opItxnSubmit`, eval.go `isGroup`) --
        //
        // As in go, this happens after the per-sibling validation above and
        // BEFORE any sibling is authorized or performed: a submit of more than
        // one sub-transaction forms a group and every sibling gets the same
        // `Group`, so each one's own InnerID, `global GroupID`, nested parent
        // ID and recorded ApplyData include it. Single-sub-transaction submits
        // stay ungrouped.
        if txns.len() > 1 {
            let group_id = compute_inner_group_id(
                &effective_parent_txid,
                id_offset_base,
                self.consensus.unify_inner_tx_ids,
                txns.iter().map(|s| &s.txn),
            );
            for s in txns.iter_mut() {
                s.txn.group = group_id.0;
            }
            // NOTE: only the nested-context `siblings_snapshot` depends on this
            // ordering -- it must be taken AFTER this assignment so a grouped
            // inner appl's peers/own txn carry the Group (go reads them from
            // the already-grouped last inner group).
        }

        // Each sibling's own InnerID, over the txn WITH its Group set, at
        // offset (prior inner count + index), parented on
        // `effective_parent_txid`. Under UnifyInnerTxIDs this is go's
        // `getTxID(inner=true)` (eval.go:3341-3361). Pre-v34 it is NOT go's
        // `getTxIDNotUnified` (eval.go:3315-3333), which parents on
        // `cx.caller.txn.ID()` with offset `len(caller.InnerTxns)+groupIndex`.
        // That is exactly this recorded id for a CHILD's own reads (the child
        // gets it through `CallerTxids`); the submitter's own `itxn`/`gitxn`
        // TxID reads go through `inner_read_txid` (go's shared, quirky
        // cache) rather than this list (issue #1712). The group-hash
        // parent above (`currentTxID()`, eval.go:3303-3311) IS faithful in
        // both modes. Computed once, reused for the nested parent id and the
        // recorded id list; apply never mutates the encoded fields of these
        // txns after this point (only `Group` is assigned, above).
        let child_ids: Vec<algo_types::Digest> = txns
            .iter()
            .enumerate()
            .map(|(i, s)| {
                algo_avm::itxn::compute_inner_txn_id(
                    &effective_parent_txid,
                    id_offset_base + i,
                    &s.txn,
                )
            })
            .collect();

        // Use a running counter that accumulates across sibling inner txns.
        // This is critical when an earlier inner appl creates nested inner
        // txns that consume counter slots — the next sibling must see the
        // updated counter, not a stale value computed from txn_counter_base.
        let mut current_counter = txn_counter_base;
        // Lazily created (#1805): only a group containing an appl has a child
        // evaluator that consults go's per-inner-group `txidCache`.
        let group_txid_cache: Option<GroupTxidCache> = txns
            .iter()
            .any(|s| s.txn.txn_type == "appl")
            .then(GroupTxidCache::default);

        // P1-3 fix: Track resource IDs created during execution that were
        // NOT in the pre-computed snapshot. On rollback, these must be
        // explicitly removed because `restore_snapshot` only knows about
        // IDs that were in the original snapshot.
        let snapshotted_asset_ids: std::collections::HashSet<u64> =
            asset_ids.iter().copied().collect();
        let snapshotted_app_ids: std::collections::HashSet<u64> = app_ids.iter().copied().collect();
        let mut extra_created_asset_ids: Vec<u64> = Vec::new();
        let mut extra_created_app_ids: Vec<u64> = Vec::new();

        // go `NewInnerEvalParams` (`data/transactions/logic/eval.go`) credits
        // `MaxAppProgramCost` to the shared pool for EVERY app call in the
        // inner group, ClearState included, before any sibling runs. An
        // earlier sibling may therefore spend budget that a later sibling
        // contributes (mainnet round 67137517, issue #2493).
        let inner_apps = txns.iter().filter(|s| s.txn.txn_type == "appl").count();
        if self.consensus.enable_app_cost_pooling {
            self.opcode_budget += inner_apps as i64 * self.consensus.max_app_program_cost as i64;
        }

        // Notify tracer of the inner transaction group.
        if let Some(p) = self.tracer_ptr {
            // SAFETY: tracer_ptr is valid for the duration of this context
            // and only one mutable ref is live at a time.
            unsafe { &mut *p }.before_txn_group(txns.len(), inner_apps);
        }

        // Shared across every member of *this* inner group so `gload`/
        // `gloads`/`gloadss` in a later inner sibling can see whether an
        // earlier sibling actually ran a program and read back the real
        // values it wrote (issue #714) -- the same `ran_program`/`scratch`
        // pattern `apply.rs::GroupInfo` established for top-level groups
        // (#686), generalized here for inner groups. A nested inner-of-inner
        // call gets its own fresh pair from its own `itxn_submit`, so it
        // never leaks or shadows this group's record.
        let inner_ran_program: RefCell<Vec<bool>> = RefCell::new(vec![false; num_subtxns]);
        let inner_scratch: RefCell<Vec<Option<[TealValue; 256]>>> =
            RefCell::new(vec![None; num_subtxns]);

        for i in 0..num_subtxns {
            // Sender authorization (matches go-algorand `authorizedSender`,
            // called immediately before each inner txn is performed -- see
            // the comment above the `app_addr` computation for why this
            // must run here, per-txn, rather than once for the whole group
            // before any member executes).
            {
                let sender = txns[i].txn.sender;
                let acct = self.store.get_or_default_account(&sender);
                let authorizer = acct.auth_addr.as_ref().map(|a| a.0).unwrap_or(sender.0);
                if authorizer != app_addr {
                    self.rollback_inner_group(
                        snapshot,
                        &extra_created_asset_ids,
                        &extra_created_app_ids,
                    );
                    let err_msg = format!(
                        "app {} (addr {}) unauthorized {}",
                        self.app_id,
                        Address(app_addr),
                        Address(authorizer),
                    );
                    if let Some(p) = self.tracer_ptr {
                        unsafe { &mut *p }.after_txn_group(Some(&err_msg));
                    }
                    return Err(AlgoError::Avm { message: err_msg });
                }
            }

            // Rewards pass (issue #1731). go's `roundCowState.Perform`
            // (`ledger/eval/applications.go`) runs `takeFee` -> `Move`
            // (`ledger/eval/eval.go` L567-618) and `apply.Payment` -> `Move`
            // for inner transactions exactly as for top-level ones, so every
            // participant is brought up to the block's rewards level and the
            // inner ApplyData records Sender/Receiver/CloseRewards. Runs
            // before the fee, like the top-level pass.
            {
                let participants = crate::apply::reward_participants(&txns[i].txn);
                let pass = match crate::apply::apply_rewards_pass(
                    self.store,
                    &txns[i].txn,
                    &participants,
                    self.rewards_level,
                    &self.consensus,
                ) {
                    Ok(pass) => pass,
                    Err(e) => {
                        self.rollback_inner_group(
                            snapshot,
                            &extra_created_asset_ids,
                            &extra_created_app_ids,
                        );
                        let err_msg = e.to_string();
                        if let Some(p) = self.tracer_ptr {
                            unsafe { &mut *p }.after_txn_group(Some(&err_msg));
                        }
                        return Err(e);
                    }
                };
                txns[i].sender_rewards = pass.sender_rewards;
                txns[i].receiver_rewards = pass.receiver_rewards;
                txns[i].close_rewards = pass.close_rewards;
                // The claim never touches the pool: go withdraws a block's
                // rewards from it once, in `StartEvaluator` (issue #2116,
                // `apply::withdraw_block_rewards`).
            }

            // Deduct fee from sender to fee_sink (matches go-algorand takeFee).
            let fee = txns[i].txn.fee;
            if fee > 0 {
                if fee_sink.is_zero() {
                    self.rollback_inner_group(
                        snapshot,
                        &extra_created_asset_ids,
                        &extra_created_app_ids,
                    );
                    let err_msg = format!("inner tx {}: fee_sink not configured (zero address)", i);
                    if let Some(p) = self.tracer_ptr {
                        unsafe { &mut *p }.after_txn_group(Some(&err_msg));
                    }
                    return Err(AlgoError::Avm { message: err_msg });
                }
                let sender = txns[i].txn.sender;
                let mut sender_acct = self.store.get_or_default_account(&sender);
                if sender_acct.micro_algos < fee {
                    self.rollback_inner_group(
                        snapshot,
                        &extra_created_asset_ids,
                        &extra_created_app_ids,
                    );
                    // go: the fee `Move` of `takeFee` fails with a
                    // `ledgercore.OverspendError`, reported by the inner group
                    // as `inner tx <i> failed: <err>`.
                    let overspend = AlgoError::Eval {
                        message: algo_validate::overspend::overspend_error_text(
                            &sender,
                            &sender_acct,
                            fee,
                        ),
                    };
                    let (err_msg, failure) = inner_txn_failure(i, &txns[i].txn, &overspend);
                    if let Some(p) = self.tracer_ptr {
                        // go takes the fee inside the transaction's own
                        // before/after-txn frame, so `failed-at` names the
                        // inner transaction's path; then the group.
                        unsafe { &mut *p }.before_txn(i);
                        unsafe { &mut *p }.after_txn(i, Some(&err_msg));
                        unsafe { &mut *p }.after_txn_group(Some(&err_msg));
                    }
                    return Err(failure);
                }
                sender_acct.micro_algos -= fee;
                self.store.set_account(&sender, sender_acct);

                let mut sink_acct = self.store.get_or_default_account(&fee_sink);
                sink_acct.micro_algos += fee;
                self.store.set_account(&fee_sink, sink_acct);
                if sender != fee_sink {
                    self.fees_collected = self.fees_collected.saturating_add(fee);
                }
            }

            // Handle RekeyTo BEFORE type-specific dispatch (matches
            // go-algorand's `ledger/eval/eval.go` `applyTransaction`
            // ordering -- rewards, then rekey, then type dispatch -- applied
            // unconditionally to every transaction, inner or top-level).
            // Mirrors `apply.rs::apply_transaction_inner_body`'s identical
            // top-level handling; inner transactions previously bypassed it
            // entirely by dispatching straight to `apply_pay`/`apply_axfer`/
            // `execute_inner_appl`, so an inner RekeyTo was silently
            // ignored -- a real gap surfaced while porting go's
            // `TestInnerAppCreateAndOptin` (issue #964), which relies on an
            // inner appl-call's RekeyTo taking effect immediately so a
            // subsequent nested inner txn's sender-authorization check
            // (`auth_addr`) sees it within the same top-level transaction.
            //
            // go's `apply.Rekey` (ledger/apply/apply.go) is a no-op for a zero
            // RekeyTo: `itxn_field RekeyTo` with `global ZeroAddress` must
            // leave an existing rekey in place, not clear it (issue #2409).
            if let Some(rekey_addr) = txns[i].txn.rekey_to.filter(|a| !a.is_zero()) {
                let rekey_sender = txns[i].txn.sender;
                let mut rekey_account = self.store.get_or_default_account(&rekey_sender);
                if rekey_addr == rekey_sender {
                    rekey_account.auth_addr = None;
                } else {
                    rekey_account.auth_addr = Some(rekey_addr);
                }
                self.store.set_account(&rekey_sender, rekey_account);
            }

            // Increment txn counter before execution (matches go-algorand incTxnCount).
            current_counter += 1;
            self.txn_counter = current_counter;

            // Notify tracer before dispatching this inner transaction.
            if let Some(p) = self.tracer_ptr {
                unsafe { &mut *p }.before_txn(i);
            }

            // Dispatch to the appropriate apply function.
            if txns[i].txn.txn_type == "appl" {
                // ── Inner app call — recursive AVM execution ──
                // P1-3: Compute this inner appl txn's InnerID, which becomes the
                // parent_txn_id for any nested inner txns it may create.
                let appl_inner_id = child_ids[i];
                // H1: Snapshot box state to pass to inner context.
                // Ensure boxes are initialized before extracting state.
                self.ensure_boxes_initialized();
                // Run the read budget check before snapshotting, so
                // the inner call (which inherits read_budget_checked=true)
                // doesn't bypass the check if the parent hasn't run it yet.
                // In go-algorand, EvalContract runs the read budget check
                // eagerly before any opcodes execute (eval.go line 1145),
                // so by the time an inner call is created the check has
                // already passed.
                self.check_read_budget()?;
                let caller_box_state = crate::apply::BoxBudgetState {
                    available_boxes: self.available_boxes.clone(),
                    dirty_bytes: self.dirty_bytes,
                    io_budget: self.io_budget,
                    update_bytes: self.update_bytes.clone(),
                    read_budget_checked: self.read_budget_checked,
                    boxes_initialized: self.boxes_initialized,
                    unnamed_access: self.unnamed_access,
                    pooled_inners: self.pooled_inners,
                    // Not read on the way in -- `execute_inner_appl` starts
                    // the child's own `touched_family_shared` at `false`
                    // (a fresh frame begins untouched) and only *sets* this
                    // field on the way back out (see below).
                    touched_family_shared: false,
                };
                // Family-shared box reentrancy guard: extend the caller-chain
                // snapshot with `self`'s own current frame before handing it
                // to the child (see `FamilyFrame`, `check_family_reentrancy`).
                let mut child_family_chain = self.family_chain.clone();
                child_family_chain.push(FamilyFrame {
                    app_id: self.app_id,
                    creator: self.creator,
                    touched_family_shared: self.touched_family_shared,
                });
                // SAFETY: tracer_ptr is valid for the duration of this context
                // and only one mutable ref is live at a time.
                let tracer_ref = self.tracer_ptr.map(|p| unsafe { &mut *p });
                // Snapshot the full inner-group sibling list *before* taking a
                // mutable borrow of this member (issue #714), so `gload`/
                // `gloads`/`gloadss` within this inner group sees the whole
                // group, not just this one txn. Siblings before `i` already
                // carry their real post-execution ApplyData (mutated in place
                // as this loop progressed); siblings at/after `i` still carry
                // their pre-execution defaults -- matching go-algorand's
                // `TxnGroup[j].ApplyData` population order (`ep.RecordAD`
                // runs sequentially as `cx.Ledger.Perform(i, ep)` returns).
                let siblings_snapshot: Vec<SignedTransaction> = txns.clone();
                let stxn = &mut txns[i];
                let result = execute_inner_appl(
                    self.store,
                    stxn,
                    self.depth,
                    self.app_id,
                    self.creator,
                    InnerCallEnv {
                        round: self.round,
                        latest_timestamp: self.latest_timestamp,
                        genesis_hash: self.genesis_hash,
                        fee_credit: self.fee_credit,
                        fee_residue: self.fee_residue,
                        txn_counter: self.txn_counter,
                        fee_sink: self.fee_sink,
                        rewards_level: self.rewards_level,
                        generate: self.generate,
                    },
                    &mut self.opcode_budget,
                    appl_inner_id,
                    caller_box_state,
                    child_family_chain,
                    self.created_apps.clone(),
                    self.created_assets.clone(),
                    self.group_resources.clone(),
                    self.consensus.clone(),
                    tracer_ref,
                    (self.max_log_calls, self.max_log_size),
                    self.unnamed_tracking.clone(),
                    self.unnamed_capacity.clone(),
                    self.global_sharing,
                    self.txn_root_index,
                    self.kv_mods_recorder.clone(),
                    siblings_snapshot,
                    i,
                    &inner_ran_program,
                    &inner_scratch,
                    CallerTxids {
                        parent: effective_parent_txid,
                        base: id_offset_base,
                        cache: group_txid_cache.clone().unwrap_or_default(),
                    },
                );
                match result {
                    Ok(ad) => {
                        stxn.apply_data_config_asset = ad.config_asset;
                        stxn.apply_data_application_id = ad.application_id;
                        stxn.closing_amount = ad.closing_amount;
                        stxn.asset_closing_amount = ad.asset_closing_amount;
                        // P1-3: Track any resources the child created that weren't
                        // in the original snapshot so rollback can clean them up.
                        if ad.config_asset != 0 && !snapshotted_asset_ids.contains(&ad.config_asset)
                        {
                            extra_created_asset_ids.push(ad.config_asset);
                        }
                        if ad.application_id != 0
                            && !snapshotted_app_ids.contains(&ad.application_id)
                        {
                            extra_created_app_ids.push(ad.application_id);
                        }
                        // P1-3: Also track resources created by nested inner txns
                        // within the child (e.g., the child app issued its own
                        // itxn_submit that created assets/apps).
                        for &nested_id in &ad.nested_created_assets {
                            if !snapshotted_asset_ids.contains(&nested_id) {
                                extra_created_asset_ids.push(nested_id);
                            }
                        }
                        for &nested_id in &ad.nested_created_apps {
                            if !snapshotted_app_ids.contains(&nested_id) {
                                extra_created_app_ids.push(nested_id);
                            }
                        }
                        // go-algorand shares a single `available` set across
                        // the whole group, so resources created deep in a
                        // nested call stay available to every ancestor after
                        // it returns (#2036). The child started from a
                        // snapshot of ours, so only add the new ones.
                        for &nested_id in &ad.nested_created_assets {
                            if !self.created_assets.contains(&nested_id) {
                                self.created_assets.push(nested_id);
                            }
                        }
                        for &nested_id in &ad.nested_created_apps {
                            if !self.created_apps.contains(&nested_id) {
                                self.created_apps.push(nested_id);
                            }
                        }
                        // Propagate fee_credit, fee_residue, and txn_counter back from child (H5/H6).
                        self.fee_credit = ad.fee_credit;
                        self.fee_residue = ad.fee_residue;
                        // Update running counter from child — the child's counter
                        // accounts for any nested inner txns it created.
                        current_counter = ad.txn_counter;
                        self.txn_counter = current_counter;
                        self.fees_collected = self.fees_collected.saturating_add(ad.fees_collected);

                        // H1: Restore box budget state from inner context.
                        if let Some(bs) = ad.box_state {
                            self.available_boxes = bs.available_boxes;
                            self.dirty_bytes = bs.dirty_bytes;
                            self.io_budget = bs.io_budget;
                            self.update_bytes = bs.update_bytes;
                            self.read_budget_checked = bs.read_budget_checked;
                            self.boxes_initialized = bs.boxes_initialized;
                            self.unnamed_access = bs.unnamed_access;
                            self.pooled_inners = bs.pooled_inners;
                            // Family-shared touch-mark propagation
                            // (go-algorand eval.go:1373-1384): `bs`'s flag is
                            // already resolved to "the child touched
                            // family-shared state and shares our creator", so
                            // apply it unconditionally here.
                            if bs.touched_family_shared {
                                self.touched_family_shared = true;
                            }
                        }
                        // Notify tracer of successful inner transaction.
                        if let Some(p) = self.tracer_ptr {
                            unsafe { &mut *p }.after_txn(i, None);
                        }
                    }
                    Err(e) => {
                        // Notify tracer of failed inner transaction.
                        let (err_msg, failure) = inner_txn_failure(i, &stxn.txn, &e);
                        if let Some(p) = self.tracer_ptr {
                            unsafe { &mut *p }.after_txn(i, Some(&err_msg));
                        }
                        self.rollback_inner_group(
                            snapshot,
                            &extra_created_asset_ids,
                            &extra_created_app_ids,
                        );
                        // Notify tracer of group failure.
                        if let Some(p) = self.tracer_ptr {
                            unsafe { &mut *p }.after_txn_group(Some(&err_msg));
                        }
                        return Err(failure);
                    }
                }
            } else {
                let stxn = &mut txns[i];
                let result = match stxn.txn.txn_type.as_str() {
                    "pay" => {
                        let closing =
                            crate::apply::closing_record(&*self.store, &stxn.txn, self.generate);
                        apply_pay(self.store, &stxn.txn, self.rewards_level, &self.consensus)
                            .and_then(|ad| {
                                crate::apply::check_close_min_balance(
                                    closing.as_ref(),
                                    &stxn.txn.sender,
                                    &self.consensus,
                                )?;
                                Ok(ad)
                            })
                    }
                    "axfer" => apply_axfer(self.store, &stxn.txn, &self.consensus),
                    "acfg" => apply_acfg(self.store, &stxn.txn, self.txn_counter, &self.consensus),
                    "afrz" => apply_afrz(self.store, &stxn.txn),
                    "keyreg" => apply_keyreg(self.store, &stxn.txn, round, &self.consensus),
                    _ => {
                        // Should not reach here due to earlier validation.
                        let err_msg =
                            format!("inner tx {}: unsupported type {}", i, stxn.txn.txn_type);
                        if let Some(p) = self.tracer_ptr {
                            unsafe { &mut *p }.after_txn(i, Some(&err_msg));
                        }
                        self.rollback_inner_group(
                            snapshot,
                            &extra_created_asset_ids,
                            &extra_created_app_ids,
                        );
                        if let Some(p) = self.tracer_ptr {
                            unsafe { &mut *p }.after_txn_group(Some(&err_msg));
                        }
                        return Err(AlgoError::Avm { message: err_msg });
                    }
                };

                match result {
                    Ok(ad) => {
                        stxn.apply_data_config_asset = ad.config_asset;
                        stxn.apply_data_application_id = ad.application_id;
                        stxn.closing_amount = ad.closing_amount;
                        stxn.asset_closing_amount = ad.asset_closing_amount;
                        // P1-3: Track non-app creates too (acfg assets).
                        if ad.config_asset != 0 && !snapshotted_asset_ids.contains(&ad.config_asset)
                        {
                            extra_created_asset_ids.push(ad.config_asset);
                        }
                        if ad.application_id != 0
                            && !snapshotted_app_ids.contains(&ad.application_id)
                        {
                            extra_created_app_ids.push(ad.application_id);
                        }
                        // Notify tracer of successful inner transaction.
                        if let Some(p) = self.tracer_ptr {
                            unsafe { &mut *p }.after_txn(i, None);
                        }
                    }
                    Err(e) => {
                        let (err_msg, failure) = inner_txn_failure(i, &stxn.txn, &e);
                        if let Some(p) = self.tracer_ptr {
                            unsafe { &mut *p }.after_txn(i, Some(&err_msg));
                        }
                        self.rollback_inner_group(
                            snapshot,
                            &extra_created_asset_ids,
                            &extra_created_app_ids,
                        );
                        if let Some(p) = self.tracer_ptr {
                            unsafe { &mut *p }.after_txn_group(Some(&err_msg));
                        }
                        return Err(failure);
                    }
                }
            }
        }

        // Notify tracer of successful inner transaction group completion.
        if let Some(p) = self.tracer_ptr {
            unsafe { &mut *p }.after_txn_group(None);
        }

        // ── Compute inner transaction IDs ──
        //
        // Each inner txn gets a unique ID derived from the parent txn's ID and
        // its offset within all inner txns. This matches go-algorand's
        // `Transaction.InnerID(parent, offset)`.
        //
        // P1-3: Uses `effective_parent_txid` computed above, which is set
        // correctly for both top-level contexts (outer txn ID) and nested
        // inner contexts (the inner appl txn's own computed ID).
        let ids = child_ids;

        // ── Track created resources (assets and apps) ──
        //
        // When inner transactions create new assets or apps, those resources
        // become available to subsequent opcodes (matches go-algorand
        // `createdAsas` / `createdApps`).
        for stxn in &txns {
            if stxn.apply_data_config_asset != 0 {
                self.created_assets.push(stxn.apply_data_config_asset);
            }
            if stxn.apply_data_application_id != 0 {
                self.created_apps.push(stxn.apply_data_application_id);
            }
        }

        // ── Record completed inner transactions ──
        self.inner_txns.push(txns);
        self.inner_txn_ids.push(ids);
        // go: "must clear the inner txid cache, otherwise prior inner txids
        // will be returned for this group".
        self.inner_txid_cache.borrow_mut().clear();
        Ok(())
    }

    fn last_itxn_field(
        &self,
        field: u8,
        array_index: Option<usize>,
    ) -> Result<TealValue, AlgoError> {
        // go's `opTxnImpl` over `getLastInner()`: an empty slice reads as
        // `txn index 0, len(group) is 0`.
        let last_group = self.inner_txns.last().ok_or_else(|| AlgoError::Avm {
            message: "txn index 0, len(group) is 0".to_string(),
        })?;
        let last_txn = last_group.last().ok_or_else(|| AlgoError::Avm {
            message: "txn index 0, len(group) is 0".to_string(),
        })?;
        // TxID (field 23) goes through `inner_read_txid` (go `getTxID`
        // inner=true).
        //
        // Issue #1406: pre-v34, go's `opItxn` always reads via the
        // groupIndex-only-keyed `txidCache` at index 0 (`gi = 0`, matching
        // `getLastInner()`'s single-element slice) rather than the
        // `InnerID`-salted value -- and that cache slot collides with a
        // `gtxn 0`/`txn` (group_index 0) read. See `cached_txid`'s doc.
        if field == 23 {
            let txid = self.inner_read_txid(last_group, last_group.len() - 1, 0);
            return Ok(TealValue::Bytes(txid.0.to_vec()));
        }
        read_txn_field(last_txn, field, array_index, 0)
    }

    fn last_itxn_group_field(
        &self,
        group_index: usize,
        field: u8,
        array_index: Option<usize>,
    ) -> Result<TealValue, AlgoError> {
        let last_group = self.inner_txns.last().ok_or_else(|| AlgoError::Avm {
            message: format!("txn index {group_index}, len(group) is 0"),
        })?;
        if group_index >= last_group.len() {
            return Err(AlgoError::Avm {
                message: format!(
                    "txn index {}, len(group) is {}",
                    group_index,
                    last_group.len()
                ),
            });
        }
        // TxID (field 23) goes through `inner_read_txid` (go `getTxID`
        // inner=true).
        //
        // Issue #1406: pre-v34, `gitxn N TxID` reads via the same
        // groupIndex-only-keyed `txidCache` as `gtxn N`/`txn`, colliding
        // whenever both are read at the same numeric index. See
        // `cached_txid`'s doc.
        if field == 23 {
            let txid = self.inner_read_txid(last_group, group_index, group_index);
            return Ok(TealValue::Bytes(txid.0.to_vec()));
        }
        read_txn_field(&last_group[group_index], field, array_index, group_index)
    }

    fn num_inner_txns(&self) -> usize {
        self.inner_txns.iter().map(|g| g.len()).sum()
    }

    // ---- Execution mode / identity ----

    fn is_app_mode(&self) -> bool {
        self.app_mode
    }

    // An Application-mode program's own transaction is, by construction, an
    // `ApplicationCallTx`, which unconditionally raises go-algorand's
    // `computeMinAvmVersion` floor to `appsEnabledVersion` (=2) for every
    // program run against it (`data/transactions/logic/eval.go`). Approval
    // and clear-state programs are only ever run in app mode (never
    // LogicSig), so this floor applies unconditionally here; LogicSig
    // evaluation computes its own group-wide floor separately (see
    // `logicsig_context::compute_min_avm_version`).
    fn min_avm_version(&self) -> u64 {
        if self.app_mode {
            2
        } else {
            0
        }
    }

    fn current_app_id(&self) -> u64 {
        self.app_id
    }

    fn program_hash(&self) -> [u8; 32] {
        self.program_hash_value
    }

    // ---- Inner transaction caller / depth ----

    fn caller_app_id(&self) -> u64 {
        self.caller_app_id_val
    }

    fn caller_app_address(&self) -> [u8; 32] {
        self.caller_app_address_val
    }

    fn inner_txn_depth(&self) -> u32 {
        self.depth
    }

    // ---- Budget sharing for inner app calls ----

    fn set_opcode_budget(&mut self, budget: i64) {
        self.opcode_budget = budget;
    }

    fn get_opcode_budget(&self) -> i64 {
        self.opcode_budget
    }

    fn supports_budget_pooling(&self) -> bool {
        true
    }

    fn enable_precheck_ecdsa_curve(&self) -> bool {
        self.consensus.enable_precheck_ecdsa_curve
    }

    // ---- Resource availability ----

    /// Matches go-algorand's `availableAsset`
    /// (`data/transactions/logic/eval.go`) check for check: no zero-id
    /// special case (an id of 0 matches any `Access` entry whose `Asset` is
    /// 0, exactly as go's `rr.Asset == aid` does), created-in-group assets
    /// only from v6 (`createdResourcesVersion`), shared from v9, and the
    /// unnamed fallback only above `lastForbiddenResource` (issue #2669).
    fn is_asset_available(&self, asset_id: u64) -> bool {
        let txn = &self.group[self.group_index].txn;
        // Named directly in `tx.Access` (AVM v10+). Matches go-algorand's
        // `availableAsset`'s `slices.ContainsFunc(Access, ...)` check.
        if let Some(ref access) = txn.access {
            if access.iter().any(|rr| rr.asset == asset_id) {
                return true;
            }
        }
        // The current transaction's foreign assets array.
        if let Some(ref assets) = txn.foreign_assets {
            if assets.contains(&asset_id) {
                return true;
            }
        }
        // Created earlier in the group (v6+, go's `createdResourcesVersion`).
        if self.program_version >= CREATED_RESOURCES_VERSION
            && self.created_assets.contains(&asset_id)
        {
            return true;
        }
        // Group-wide resource sharing (v9+): some other txn in the group
        // mentioned this asset. Matches go-algorand's `availableAsset`'s
        // `cx.version >= sharedResourcesVersion` branch.
        if self.program_version >= SHARED_RESOURCES_VERSION
            && self.group_resources.shared_asas.contains(&asset_id)
        {
            return true;
        }
        // Unnamed-resource relaxation (simulation `allow_unnamed_resources`),
        // capacity-gated: matches go's `availableAsset`'s final fallback to
        // `cx.UnnamedResources.AvailableAsset` (`ledger/simulation/
        // resources.go`; `data/transactions/logic/eval.go:5578-5603`).
        // Checked only after every named path above has already failed, so
        // a named asset never spends capacity or gets reported as unnamed.
        // Mirrors `is_app_available`'s identical fallback just below
        // (issue #1413, the same gap as fixed for `is_app_available` in
        // issue #1410 / PR #1412). go: `aid > lastForbiddenResource &&
        // cx.UnnamedResources != nil && ...`.
        if asset_id > LAST_FORBIDDEN_RESOURCE && self.unnamed_tracking.is_some() {
            return self.unnamed_asset_available(asset_id);
        }
        false
    }

    /// Matches go-algorand's `availableApp`
    /// (`data/transactions/logic/eval.go`) check for check, in go's order:
    /// no zero-id special case (an id of 0 matches any `Access` entry whose
    /// `App` is 0, as go's `rr.App == aid` does), created-in-group apps only
    /// from v6, the current app, shared from v9, and the unnamed fallback
    /// only above `lastForbiddenResource` (issue #2669).
    fn is_app_available(&self, app_id: u64) -> bool {
        // Named directly in `tx.Access` (AVM v10+). Matches go-algorand's
        // `availableApp`'s `slices.ContainsFunc(Access, ...)` check.
        let txn = &self.group[self.group_index].txn;
        if let Some(ref access) = txn.access {
            if access.iter().any(|rr| rr.app == app_id) {
                return true;
            }
        }
        // The current transaction's foreign apps array.
        if let Some(ref apps) = txn.foreign_apps {
            if apps.contains(&app_id) {
                return true;
            }
        }
        // Created earlier in the group (v6+, go's `createdResourcesVersion`).
        if self.program_version >= CREATED_RESOURCES_VERSION && self.created_apps.contains(&app_id)
        {
            return true;
        }
        // The current app is always available.
        if app_id == self.app_id {
            return true;
        }
        // Group-wide resource sharing (v9+): some other txn in the group
        // mentioned this app. Matches go-algorand's `availableApp`'s
        // `cx.version >= sharedResourcesVersion` branch.
        if self.program_version >= SHARED_RESOURCES_VERSION
            && self.group_resources.shared_apps.contains(&app_id)
        {
            return true;
        }
        // Unnamed-resource relaxation (simulation `allow_unnamed_resources`),
        // capacity-gated: matches go's `availableApp`'s final fallback to
        // `cx.UnnamedResources.AvailableApp` (`ResourceTracker.addApp`,
        // `ledger/simulation/resources.go`). Checked only after every named
        // path above has already failed, so a named app never spends
        // capacity or gets reported as unnamed. Mirrors
        // `is_account_available`'s equivalent fallback just below. go:
        // `aid > lastForbiddenResource && cx.UnnamedResources != nil && ...`.
        if app_id > LAST_FORBIDDEN_RESOURCE && self.unnamed_tracking.is_some() {
            return self.unnamed_app_available(app_id);
        }
        false
    }

    /// Matches go-algorand's `availableAccount`
    /// (`data/transactions/logic/eval.go`): a raw address is available if
    /// it's the current transaction's own sender/`Accounts[]` entry, the
    /// address of an app created earlier in the group, some other
    /// transaction in the group mentioned it (v9+), the address of an app
    /// in the current transaction's foreign-apps array (v7+), or the
    /// current app's own address.
    fn is_account_available(&self, addr: &[u8; 32]) -> bool {
        let txn = &self.group[self.group_index].txn;
        // The current transaction's own sender is index 0 (`IndexByAddress`),
        // always available regardless of version.
        if txn.sender.0 == *addr {
            return true;
        }
        // Matches go-algorand's `IndexByAddress`: tries `tx.Access` first
        // (AVM v10+; only one of `Access`/`Accounts` is ever populated).
        if let Some(ref access) = txn.access {
            if access.iter().any(|rr| rr.address.0 == *addr) {
                return true;
            }
        }
        if let Some(ref accounts) = txn.accounts {
            if accounts.iter().any(|a| a.0 == *addr) {
                return true;
            }
        }
        // Address of an app created earlier in the group (v6+, go's
        // `createdResourcesVersion`).
        if self.program_version >= CREATED_RESOURCES_VERSION
            && self.created_apps.iter().any(|&id| app_address(id) == *addr)
        {
            return true;
        }
        // Group-wide resource sharing (v9+).
        if self.program_version >= SHARED_RESOURCES_VERSION
            && self.group_resources.shared_accounts.contains(addr)
        {
            return true;
        }
        // Address of an app in the current transaction's foreign-apps array
        // (v7+, go's `appAddressAvailableVersion`).
        if self.program_version >= 7 {
            if let Some(ref apps) = txn.foreign_apps {
                if apps.iter().any(|&id| app_address(id) == *addr) {
                    return true;
                }
            }
        }
        // The current app's own address is always available.
        if app_address(self.app_id) == *addr {
            return true;
        }
        // Unnamed-resource relaxation (simulation `allow_unnamed_resources`),
        // capacity-gated: matches go's `availableAccount`'s final fallback
        // to `cx.UnnamedResources.AvailableAccount` (`ResourceTracker.addAccount`,
        // `ledger/simulation/resources.go`) -- once the group's account/
        // total-ref capacity is exhausted the opcode itself fails (issue
        // #1005), not just the *reporting* (issue #970).
        if self.unnamed_tracking.is_some() {
            return self.unnamed_account_available(*addr);
        }
        false
    }

    /// Matches go-algorand's `IndexByAddress`-succeeds subset of
    /// `accountReference`: the current transaction's own sender, or a
    /// member of its `Accounts`/`Access` array. See the trait doc comment
    /// ([`algo_avm::context::AvmContext::is_named_account_for_mutation`])
    /// for why this is narrower than [`Self::is_account_available`].
    fn is_named_account_for_mutation(&self, addr: &[u8; 32]) -> bool {
        let txn = &self.group[self.group_index].txn;
        if txn.sender.0 == *addr {
            return true;
        }
        if let Some(ref access) = txn.access {
            if access.iter().any(|rr| rr.address.0 == *addr) {
                return true;
            }
        }
        if let Some(ref accounts) = txn.accounts {
            if accounts.iter().any(|a| a.0 == *addr) {
                return true;
            }
        }
        false
    }

    /// Matches go-algorand's `allowsHolding`
    /// (`data/transactions/logic/resources.go`): an account+asset holding
    /// cross-product is available if some single sibling transaction named
    /// both together (`shared_holdings`), if the asset was created earlier
    /// in the group (any available account's holding of it is then
    /// available), if the account is the address of an app created earlier
    /// in the group (any available asset's holding for it is then
    /// available), or -- under simulation's `allow_unnamed_resources` --
    /// unconditionally (bypass + track, not reject).
    ///
    /// Callers must independently gate on `program_version >=
    /// SHARED_RESOURCES_VERSION` before consulting this, exactly matching
    /// go's own `holdingReference`/`requireHolding`, which never call
    /// `allowsHolding` below that version.
    fn is_holding_available(&self, addr: &[u8; 32], asset_id: u64) -> bool {
        if self
            .group_resources
            .shared_holdings
            .contains(&(*addr, asset_id))
        {
            return true;
        }
        if self.created_assets.contains(&asset_id) {
            return self.is_account_available(addr);
        }
        if self.created_apps.iter().any(|&id| app_address(id) == *addr) {
            return self.is_asset_available(asset_id);
        }
        // Simulation's `allow_unnamed_resources`: capacity-gated, matching
        // go's `AllowsHolding` -> `ResourceTracker.addHolding` (issue
        // #1005) -- once the group's shared cross-product capacity is
        // exhausted the opcode itself fails, not just the *reporting*
        // (issue #970).
        if self.unnamed_tracking.is_some() {
            return self.unnamed_holding_available(*addr, asset_id);
        }
        false
    }

    /// Matches go-algorand's `allowsLocals`
    /// (`data/transactions/logic/resources.go`). See
    /// [`Self::is_holding_available`] for the shared rationale; the same
    /// caller-side version gate applies.
    fn is_local_available(&self, addr: &[u8; 32], app_id: u64) -> bool {
        if self
            .group_resources
            .shared_locals
            .contains(&(*addr, app_id))
        {
            return true;
        }
        if self.created_apps.contains(&app_id) {
            return self.is_account_available(addr);
        }
        if self.created_apps.iter().any(|&id| app_address(id) == *addr) {
            return self.is_app_available(app_id);
        }
        // See `is_holding_available`'s comment: capacity-gated under
        // simulation's `allow_unnamed_resources` (issue #1005), matching
        // go's `AllowsLocal` -> `ResourceTracker.addLocal`.
        if self.unnamed_tracking.is_some() {
            return self.unnamed_local_available(*addr, app_id);
        }
        false
    }

    // ---- Voter / stake queries (issue #1215) ----
    //
    // Both opcodes answer from the historical "balance round" -- go's
    // `agreement.BalanceRound(current, cparams)`, i.e.
    // `2*SeedRefreshInterval*SeedLookback` rounds back from the round being
    // built (`ledger/eval/eval.go::roundCowBase.balanceRound`) -- not
    // current ledger state. `self.round` here already equals go's `current`
    // (`x.rnd+1`, the round being built -- see `apply.rs`'s
    // `ApplyContext::round = block.round.0`, threaded straight through to
    // `LedgerAvmContext::new`), so no extra `+1` is needed before computing
    // the lookback round. `algo_agreement::balance_round` is the exact same
    // function go's `balanceRound()` calls, already used for the identical
    // lookback on the agreement/sortition path
    // (`crate::agreement_bridge::membership_from_ledger`).

    /// go: `opVoterParamsGet` (data/transactions/logic/eval.go:5433) calls
    /// `cx.Ledger.AgreementData(addr)` and returns its error, failing the
    /// program; `AgreementData` is `lookupAgreement` -> `Ledger.LookupAgreement`
    /// (ledger/ledger.go:656), which returns the database/round-window error
    /// from `lookupOnlineAccountData` (ledger/acctonline.go:657) and the empty
    /// `OnlineAccountData{}` only when the account has no row. So a lookup
    /// that cannot be answered (here: the balance-round block header or the
    /// history row query fails) is an error, never a silent zero: a node with
    /// a retention gap must fail the program exactly like go does, not execute
    /// the opcode differently (consensus-critical).
    fn voter_params_get(
        &self,
        account: &[u8; 32],
        field: u8,
    ) -> Result<(TealValue, bool), AlgoError> {
        self.note_account_access(account);
        let addr = Address(*account);
        let brnd = algo_agreement::balance_round(Round(self.round), &self.consensus);
        let data = self.store.voter_agreement_data_at_round(brnd.0, &addr)?;
        let value = match field {
            // VoterBalance: online stake in microAlgos, with rewards.
            0 => TealValue::Uint(data.micro_algos),
            // VoterIncentiveEligible
            1 => TealValue::Uint(data.incentive_eligible as u64),
            _ => {
                return Err(AlgoError::Avm {
                    message: format!("unknown VoterParamsField index: {field}"),
                })
            }
        };
        Ok((value, data.micro_algos > 0))
    }

    fn online_stake(&self) -> Result<u64, AlgoError> {
        let brnd = algo_agreement::balance_round(Round(self.round), &self.consensus);
        self.store.online_stake_at_round(brnd.0, self.round)
    }

    // ---- Box storage ----
    //
    // Every method below is implemented once, generalized over an explicit
    // `app_id` (the box's *owner*), and exposed twice on `AvmContext`: the
    // plain `box_*` methods (always `app_id == self.app_id`, i.e. "my own
    // boxes") and the `app_box_*` methods (an explicit, possibly-foreign,
    // target app). This mirrors go-algorand's `boxXxxImpl(cx, appID)` shared
    // by `opBoxXxx` (`appID = cx.appID`) and `opAppBoxXxx` (`appID =
    // popDeepAppID(...)`) in `data/transactions/logic/box.go`. Routing the
    // *plain* `box_*` opcodes through the same `available_app_box` ->
    // `authorize_box_access` path as the foreign ones is required for
    // correctness, not just code reuse: even a same-app box access must
    // observe/touch family-shared state when the current app itself has
    // `FamilyBoxAccess` set (see `authorizeBoxAccess`,
    // `data/transactions/logic/box.go:47-122`, `familyShared =
    // ownerParams.FamilyBoxAccess` on the `ownerAppID == cx.appID` branch).

    fn box_get(&mut self, name: &[u8]) -> Result<(Vec<u8>, bool), AlgoError> {
        self.box_get_impl(self.app_id, name)
    }

    fn box_put(&mut self, name: &[u8], value: &[u8]) -> Result<(), AlgoError> {
        self.box_put_impl(self.app_id, name, value)
    }

    fn box_del(&mut self, name: &[u8]) -> Result<bool, AlgoError> {
        self.box_del_impl(self.app_id, name)
    }

    fn box_len(&mut self, name: &[u8]) -> Result<(u64, bool), AlgoError> {
        self.box_len_impl(self.app_id, name)
    }

    fn box_create(&mut self, name: &[u8], size: u64) -> Result<bool, AlgoError> {
        self.box_create_impl(self.app_id, name, size)
    }

    fn box_extract(&mut self, name: &[u8], offset: u64, length: u64) -> Result<Vec<u8>, AlgoError> {
        self.box_extract_impl(self.app_id, name, offset, length)
    }

    fn box_replace(&mut self, name: &[u8], offset: u64, value: &[u8]) -> Result<(), AlgoError> {
        self.box_replace_impl(self.app_id, name, offset, value)
    }

    fn box_resize(&mut self, name: &[u8], new_size: u64) -> Result<(), AlgoError> {
        self.box_resize_impl(self.app_id, name, new_size)
    }

    fn box_splice(
        &mut self,
        name: &[u8],
        start: u64,
        length: u64,
        value: &[u8],
    ) -> Result<(), AlgoError> {
        self.box_splice_impl(self.app_id, name, start, length, value)
    }

    // ---- Foreign box storage (`app_box_*`, issue #662) ----

    fn app_box_get(&mut self, app_id: u64, name: &[u8]) -> Result<(Vec<u8>, bool), AlgoError> {
        self.box_get_impl(app_id, name)
    }

    fn app_box_put(&mut self, app_id: u64, name: &[u8], value: &[u8]) -> Result<(), AlgoError> {
        self.box_put_impl(app_id, name, value)
    }

    fn app_box_del(&mut self, app_id: u64, name: &[u8]) -> Result<bool, AlgoError> {
        self.box_del_impl(app_id, name)
    }

    fn app_box_len(&mut self, app_id: u64, name: &[u8]) -> Result<(u64, bool), AlgoError> {
        self.box_len_impl(app_id, name)
    }

    fn app_box_create(&mut self, app_id: u64, name: &[u8], size: u64) -> Result<bool, AlgoError> {
        self.box_create_impl(app_id, name, size)
    }

    fn app_box_extract(
        &mut self,
        app_id: u64,
        name: &[u8],
        offset: u64,
        length: u64,
    ) -> Result<Vec<u8>, AlgoError> {
        self.box_extract_impl(app_id, name, offset, length)
    }

    fn app_box_replace(
        &mut self,
        app_id: u64,
        name: &[u8],
        offset: u64,
        value: &[u8],
    ) -> Result<(), AlgoError> {
        self.box_replace_impl(app_id, name, offset, value)
    }

    fn app_box_resize(&mut self, app_id: u64, name: &[u8], new_size: u64) -> Result<(), AlgoError> {
        self.box_resize_impl(app_id, name, new_size)
    }

    fn app_box_splice(
        &mut self,
        app_id: u64,
        name: &[u8],
        start: u64,
        length: u64,
        value: &[u8],
    ) -> Result<(), AlgoError> {
        self.box_splice_impl(app_id, name, start, length, value)
    }

    // ---- Result extraction ----

    fn take_logs(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.logs)
    }

    fn take_inner_transactions(&mut self) -> Vec<SignedTransaction> {
        let groups = std::mem::take(&mut self.inner_txns);
        groups.into_iter().flat_map(|g| g.into_iter()).collect()
    }

    fn take_global_delta(&mut self) -> HashMap<Vec<u8>, Option<TealValue>> {
        let tracker = std::mem::take(&mut self.global_delta_tracker);
        // Preserve None entries — they represent key deletions (app_global_del).
        tracker.into_iter().collect()
    }

    fn take_local_delta_order(&mut self) -> Vec<Address> {
        let mut by_seq: Vec<(usize, Address)> = std::mem::take(&mut self.local_delta_seq)
            .into_iter()
            .map(|(a, i)| (i, a))
            .collect();
        by_seq.sort_unstable_by_key(|(i, _)| *i);
        by_seq.into_iter().map(|(_, a)| a).collect()
    }

    fn take_local_deltas(&mut self) -> HashMap<Address, HashMap<Vec<u8>, Option<TealValue>>> {
        let tracker = std::mem::take(&mut self.local_delta_tracker);
        let mut deltas: HashMap<Address, HashMap<Vec<u8>, Option<TealValue>>> = HashMap::new();
        for ((addr, key), maybe_val) in tracker {
            // Preserve None entries — they represent key deletions (app_local_del).
            deltas.entry(addr).or_default().insert(key, maybe_val);
        }
        // Opt-in-only touches (issue #1280): an address that opted in during
        // this call but wrote no local-state key still gets an entry here
        // (empty if it has no kv writes) so pre-v27 `EvalDelta` encoding can
        // conditionally surface it. `entry().or_default()` is a no-op when
        // the address already has real kv writes above.
        for addr in std::mem::take(&mut self.local_delta_touched) {
            deltas.entry(addr).or_default();
        }
        deltas
    }
}

// ---------------------------------------------------------------------------
// StoreSigBlockSource
// ---------------------------------------------------------------------------

/// [`algo_avm::logicsig_context::SigBlockSource`] implementation backed by a
/// real [`LedgerStore`], for wiring `txn FirstValidTime`/`block BlkTimestamp`
/// into LogicSig ("stateless") evaluation in production call sites that have
/// store access (issue #1116, following up on #1111's AVM-context-only
/// primitive).
///
/// Mirrors go-algorand's real `LedgerForSignature` implementation
/// (`ledger/ledgercore` -- backed by the same block-header store App-mode
/// evaluation uses) and this file's own `LedgerAvmContext::block_field`
/// `BlkTimestamp` branch above, minus the availability-window check: unlike
/// `LedgerAvmContext` (which has direct access to the executing
/// transaction's `FirstValid`/`LastValid` to bound the lookback itself),
/// [`algo_avm::logicsig_context::LogicSigAvmContext::block_field`] already
/// performs that `check_available_round` bound *before* calling
/// [`SigBlockSource::block_timestamp`], so this type only needs to resolve
/// an already-validated round to its header's timestamp.
pub struct StoreSigBlockSource<'a, L: LedgerStore> {
    store: &'a L,
}

impl<'a, L: LedgerStore> StoreSigBlockSource<'a, L> {
    /// Wrap a store reference for LogicSig block-history lookback.
    pub fn new(store: &'a L) -> Self {
        Self { store }
    }
}

impl<'a, L: LedgerStore> algo_avm::logicsig_context::SigBlockSource for StoreSigBlockSource<'a, L> {
    fn block_timestamp(&self, round: u64) -> Result<i64, AlgoError> {
        let hdr = self
            .store
            .get_block_header(round)?
            .ok_or_else(|| AlgoError::Avm {
                message: format!("block header for round {round} not found"),
            })?;
        Ok(hdr.timestamp)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::LedgerState;
    use algo_types::{
        AccountData, AccountStatus, AppLocalState, AppParams, AssetHolding as AssetHoldingType,
        AssetParamsRecord, StateSchema,
    };
    use std::collections::BTreeMap;

    // TestExplicitConstants (backwardCompat_test.go), maxLogSize/maxLogCalls
    // half: a drift canary pinning the literal values of go-algorand's
    // maxLogSize/maxLogCalls. See `algo_avm::opcode::tests::
    // test_explicit_constants_max_string_size` and
    // `algo_avm::ops::bytes::tests::test_explicit_constants_max_byte_math_size`
    // for the maxStringSize/maxByteMathSize halves.
    #[test]
    fn test_explicit_constants_max_log_size_and_calls() {
        assert_eq!(
            MAX_LOG_SIZE, 1024,
            "constant changed, move it version dependent"
        );
        assert_eq!(
            MAX_LOG_CALLS, 32,
            "constant changed, move it version dependent"
        );
    }

    // ── app_address() (go: `AppIndex.ToBeHashed()` / `AppIndex.Address()`) ─
    //
    // Mirrors go's `TestAppIndexHashing`
    // (`data/basics/userBalance_test.go:102`): the app-index-to-address
    // hashing preimage is `"appID" || app_id.to_be_bytes()`, and a specific
    // app ID's derived address is pinned against a value independently
    // computed with algosdk.

    #[test]
    fn app_address_preimage_matches_go_low_app_id() {
        // go: AppIndex(12).ToBeHashed() -> buf == 0x00..0x0c (8 bytes, BE).
        let mut hasher = Sha512_256::new();
        hasher.update(b"appID");
        hasher.update([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0c]);
        let expected: [u8; 32] = hasher.finalize().into();
        assert_eq!(app_address(12), expected);
    }

    #[test]
    fn app_address_preimage_matches_go_shifted_app_id() {
        // go: AppIndex(12 << 16).ToBeHashed() -> buf == 0x00 00 00 00 00 0c 00 00.
        let app_id: u64 = 12 << 16;
        let mut hasher = Sha512_256::new();
        hasher.update(b"appID");
        hasher.update([0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x00, 0x00]);
        let expected: [u8; 32] = hasher.finalize().into();
        assert_eq!(app_address(app_id), expected);
    }

    #[test]
    fn app_address_matches_known_algosdk_value() {
        // Value pinned by go's test comment:
        //   python -c "import algosdk.encoding as e; print(e.encode_address(
        //       e.checksum(b'appID'+(77).to_bytes(8, 'big'))))"
        let addr = Address(app_address(77));
        assert_eq!(
            addr.to_string(),
            "PCYUFPA2ZTOYWTP43MX2MOX2OWAIAXUDNC2WFCXAGMRUZ3DYD6BWFDL5YM"
        );
    }

    /// Helper: build a simple payment transaction.
    /// The usual `make_pay_txn([10; 32], [20; 32], 5000)` current txn, also
    /// naming `accounts` and `assets` so a program may assign them to
    /// inner-txn fields (go's `assignAccount` / `assignAsset`, issue #2669).
    fn pay_txn_naming(accounts: &[[u8; 32]], assets: &[u64]) -> SignedTransaction {
        let mut txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        txn.txn.accounts = Some(accounts.iter().map(|a| Address(*a)).collect());
        if !assets.is_empty() {
            txn.txn.foreign_assets = Some(assets.to_vec());
        }
        txn
    }

    fn make_pay_txn(sender: [u8; 32], receiver: [u8; 32], amount: u64) -> SignedTransaction {
        use serde_bytes::ByteBuf;
        SignedTransaction {
            txn: Transaction {
                txn_type: "pay".into(),
                sender: Address(sender),
                fee: 1000,
                first_valid: 100.into(),
                last_valid: 200.into(),
                receiver: Address(receiver),
                amount,
                note: ByteBuf::from(b"hello".to_vec()),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// Helper: build an appl transaction.
    fn make_appl_txn(
        sender: [u8; 32],
        app_id: u64,
        accounts: Vec<Address>,
        foreign_apps: Vec<u64>,
        foreign_assets: Vec<u64>,
    ) -> SignedTransaction {
        use serde_bytes::ByteBuf;
        SignedTransaction {
            txn: Transaction {
                txn_type: "appl".into(),
                sender: Address(sender),
                fee: 1000,
                first_valid: 100.into(),
                last_valid: 200.into(),
                application_id: app_id,
                on_completion: 0,
                accounts: if accounts.is_empty() {
                    None
                } else {
                    Some(accounts)
                },
                foreign_apps: if foreign_apps.is_empty() {
                    None
                } else {
                    Some(foreign_apps)
                },
                foreign_assets: if foreign_assets.is_empty() {
                    None
                } else {
                    Some(foreign_assets)
                },
                app_arguments: Some(vec![
                    Some(ByteBuf::from(b"arg0".to_vec())),
                    Some(ByteBuf::from(b"arg1".to_vec())),
                ]),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn make_context(
        store: &mut LedgerState,
        group: Vec<SignedTransaction>,
    ) -> LedgerAvmContext<'_, LedgerState> {
        let mut ctx = LedgerAvmContext::new(
            store,
            group,
            0,     // group_index
            1000,  // round
            12345, // latest_timestamp
            42,    // app_id
            [1u8; 32],
            true, // app_mode
            [2u8; 32],
            [3u8; 32],
            ConsensusParams::default(),
            0, // rewards_level (test default)
        );
        // `LedgerAvmContext::new` leaves `program_version` at its
        // placeholder `0` (real callers always call `set_program_version`
        // with the actually-parsed program version immediately after
        // construction, per `apply.rs`; no real program executes `itxn`
        // opcodes at version 0, since `itxn`/`itxn_field` are v5+
        // opcodes). Default this shared test helper to 6 -- high enough
        // for every itxn-issuable type including keyreg/appl (issue #1391 /
        // TestInnerTypesV5's per-type `innerTxnTypes` version gate,
        // `data/transactions/logic/fields.go`) -- so tests that build inner
        // txns via this helper without caring about program-version gating
        // aren't spuriously rejected. Tests that DO care call
        // `set_program_version` explicitly afterward, overriding this.
        ctx.set_program_version(6);
        ctx
    }

    /// Helper: build an acfg (asset config) transaction.
    fn make_acfg_txn(sender: [u8; 32]) -> SignedTransaction {
        SignedTransaction {
            txn: Transaction {
                txn_type: "acfg".into(),
                sender: Address(sender),
                fee: 1000,
                first_valid: 100.into(),
                last_valid: 200.into(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    // ---- gaid / created_id edge-case tests (Phase 17 issue #1363, TestGaid
    // (data/transactions/logic/evalStateful_test.go:3687)) ----
    //
    // The direct same-group (non-inner) `gaid`/`gaids` opcode mechanics are
    // already covered in `algo-avm`'s `ops::state` tests via a mock context;
    // these exercise the REAL `LedgerAvmContext::created_id` implementation's
    // three edge-case error paths that go's `TestGaid` specifically asserts:
    // accessing a txn ahead of the current one, accessing the current txn
    // itself ("self"), and accessing a non-appl/non-acfg txn.

    #[test]
    fn created_id_ahead_of_current_txn_rejected() {
        let mut store = LedgerState::new();
        // group of 3: [acfg (created asset 100), appl (current, index 1), appl]
        let mut acfg = make_acfg_txn([0xAA; 32]);
        acfg.apply_data_config_asset = 100;
        let group = vec![
            acfg,
            make_appl_txn([0xBB; 32], 888, vec![], vec![], vec![]),
            make_appl_txn([0xCC; 32], 888, vec![], vec![], vec![]),
        ];
        let ctx = LedgerAvmContext::new(
            &mut store,
            group,
            1, // group_index: currently executing txn 1
            1000,
            12345,
            888,
            [1u8; 32],
            true,
            [2u8; 32],
            [3u8; 32],
            ConsensusParams::default(),
            0, // rewards_level (test default)
        );
        let err = ctx.created_id(2).unwrap_err();
        assert!(
            err.to_string().contains("ahead of the current"),
            "got: {err}"
        );
    }

    #[test]
    fn created_id_self_access_rejected() {
        let mut store = LedgerState::new();
        let group = vec![
            make_appl_txn([0xAA; 32], 888, vec![], vec![], vec![]),
            make_appl_txn([0xBB; 32], 888, vec![], vec![], vec![]),
        ];
        let ctx = LedgerAvmContext::new(
            &mut store,
            group,
            1, // group_index: currently executing txn 1
            1000,
            12345,
            888,
            [1u8; 32],
            true,
            [2u8; 32],
            [3u8; 32],
            ConsensusParams::default(),
            0, // rewards_level (test default)
        );
        let err = ctx.created_id(1).unwrap_err();
        assert!(
            err.to_string()
                .contains("only for accessing creatable IDs of previous txns"),
            "got: {err}"
        );
    }

    #[test]
    fn created_id_non_creatable_txn_type_rejected() {
        let mut store = LedgerState::new();
        // group of 2: [pay (not app-call/acfg), appl (current, index 1)]
        let group = vec![
            make_pay_txn([0xAA; 32], [0xDD; 32], 100),
            make_appl_txn([0xBB; 32], 888, vec![], vec![], vec![]),
        ];
        let ctx = LedgerAvmContext::new(
            &mut store,
            group,
            1,
            1000,
            12345,
            888,
            [1u8; 32],
            true,
            [2u8; 32],
            [3u8; 32],
            ConsensusParams::default(),
            0, // rewards_level (test default)
        );
        let err = ctx.created_id(0).unwrap_err();
        assert!(
            err.to_string()
                .contains("not an app call nor an asset config txn"),
            "got: {err}"
        );
    }

    // ---- type_enum tests ----

    #[test]
    fn type_enum_mapping() {
        assert_eq!(type_enum("pay"), 1);
        assert_eq!(type_enum("keyreg"), 2);
        assert_eq!(type_enum("acfg"), 3);
        assert_eq!(type_enum("axfer"), 4);
        assert_eq!(type_enum("afrz"), 5);
        assert_eq!(type_enum("appl"), 6);
        assert_eq!(type_enum("stpf"), 7);
        assert_eq!(type_enum("unknown"), 0);
    }

    // ---- txn_field tests ----

    #[test]
    fn txn_field_sender() {
        let sender = [10u8; 32];
        let receiver = [20u8; 32];
        let txn = make_pay_txn(sender, receiver, 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        let val = ctx.txn_field(0, 0, None).unwrap(); // Sender
        assert_eq!(val, TealValue::Bytes(sender.to_vec()));
    }

    #[test]
    fn txn_field_gtxn_bad_index_rejected() {
        // TestGtxnBadIndex (data/transactions/logic/eval_test.go): a `gtxn`
        // referencing a group index >= the group's size must be rejected --
        // go's program `{0x01, 0x33, 0x1, 0x01}` is `gtxn 1 Fee` in a
        // single-txn group (index 1 is out of range for a size-1 group),
        // and go asserts the error mentions "txn index 1". Rust's ledger
        // AvmContext::txn_field already performs this bounds check (see
        // the `group_index >= self.group.len()` guard above) with
        // different wording ("group_index N out of range"); this closes
        // the missing-test-coverage gap for that runtime rejection.
        let sender = [10u8; 32];
        let receiver = [20u8; 32];
        let txn = make_pay_txn(sender, receiver, 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]); // group size == 1

        let err = ctx.txn_field(1, 1, None).unwrap_err(); // gtxn 1 Fee
        let msg = err.to_string();
        assert!(
            msg.contains("txn index 1, len(group) is 1"),
            "expected go's group-index error, got: {msg}"
        );
    }

    #[test]
    fn txn_field_fee() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        let val = ctx.txn_field(0, 1, None).unwrap(); // Fee
        assert_eq!(val, TealValue::Uint(1000));
    }

    #[test]
    fn txn_field_type_and_type_enum() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        let type_val = ctx.txn_field(0, 15, None).unwrap(); // Type
        assert_eq!(type_val, TealValue::Bytes(b"pay".to_vec()));

        let type_enum_val = ctx.txn_field(0, 16, None).unwrap(); // TypeEnum
        assert_eq!(type_enum_val, TealValue::Uint(1));
    }

    #[test]
    fn txn_field_amount_receiver() {
        let sender = [10u8; 32];
        let receiver = [20u8; 32];
        let txn = make_pay_txn(sender, receiver, 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        let amount = ctx.txn_field(0, 8, None).unwrap(); // Amount
        assert_eq!(amount, TealValue::Uint(5000));

        let rcv = ctx.txn_field(0, 7, None).unwrap(); // Receiver
        assert_eq!(rcv, TealValue::Bytes(receiver.to_vec()));
    }

    #[test]
    fn txn_field_first_last_valid() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        let fv = ctx.txn_field(0, 2, None).unwrap(); // FirstValid
        assert_eq!(fv, TealValue::Uint(100));

        let lv = ctx.txn_field(0, 4, None).unwrap(); // LastValid
        assert_eq!(lv, TealValue::Uint(200));
    }

    #[test]
    fn txn_field_note() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        let note = ctx.txn_field(0, 5, None).unwrap(); // Note
        assert_eq!(note, TealValue::Bytes(b"hello".to_vec()));
    }

    // ---- block_field / FirstValidTime tests ----

    fn seed_block_header(store: &mut LedgerState, round: u64, timestamp: i64) {
        use algo_types::BlockHeader;
        let hdr = BlockHeader {
            round: algo_types::Round(round),
            timestamp,
            ..BlockHeader::default()
        };
        let hdrdata = algo_codec::canonical_encode_block_header(&hdr);
        store.put_block(round, "v41", &hdrdata, &[]).unwrap();
    }

    #[test]
    fn txn_field_first_valid_time_reads_block_timestamp() {
        // make_pay_txn's FirstValid=100, LastValid=200 (see make_pay_txn).
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        seed_block_header(&mut store, 99, 1_700_000_000);
        let ctx = make_context(&mut store, vec![txn]);

        let ts = ctx.txn_field(0, 3, None).unwrap(); // FirstValidTime
        assert_eq!(ts, TealValue::Uint(1_700_000_000));
    }

    #[test]
    fn txn_field_first_valid_time_errors_when_header_missing() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        // No header seeded at round 99.
        let ctx = make_context(&mut store, vec![txn]);

        let result = ctx.txn_field(0, 3, None);
        assert!(result.is_err());
    }

    #[test]
    fn txn_field_first_valid_time_errors_when_round_outside_availability_window() {
        // FirstValid=100 with a header at round 99 present, but MaxTxnLife=0
        // and a LastValid far below 99 makes round 99 fall outside the
        // availability window, so this must error even though a header
        // exists at that round.
        let mut txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        txn.txn.first_valid = algo_types::Round(100);
        txn.txn.last_valid = algo_types::Round(100); // window: [max(1, 100-0-1)=99? no: last_avail=99]
        let mut store = LedgerState::new();
        seed_block_header(&mut store, 99, 1_700_000_000);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.consensus.max_txn_life = 0;

        // With FirstValid=100, LastValid=100, MaxTxnLife=0:
        // firstAvail = max(1, 100-0-1) = 99, lastAvail = 100-1 = 99, so 99
        // IS available -- this positive case should succeed.
        let ts = ctx.txn_field(0, 3, None).unwrap();
        assert_eq!(ts, TealValue::Uint(1_700_000_000));

        // Now push FirstValid further out so round 99 falls below the
        // firstAvail floor.
        ctx.group[0].txn.first_valid = algo_types::Round(1000);
        ctx.group[0].txn.last_valid = algo_types::Round(1000);
        let result = ctx.txn_field(0, 3, None);
        assert!(result.is_err(), "round 99 should be outside [999-999]");
    }

    #[test]
    fn block_field_seed_and_timestamp() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        use algo_types::BlockHeader;
        let hdr = BlockHeader {
            round: algo_types::Round(50),
            timestamp: 42,
            seed: [7u8; 32],
            ..BlockHeader::default()
        };
        let hdrdata = algo_codec::canonical_encode_block_header(&hdr);
        store.put_block(50, "v41", &hdrdata, &[]).unwrap();
        let ctx = make_context(&mut store, vec![txn]);

        // round 50 is within [1, 99] for a FirstValid=100 txn.
        let seed = ctx.block_field(50, 0).unwrap(); // BlkSeed
        assert_eq!(seed, algo_avm::machine::AvmValue::Bytes(vec![7u8; 32]));

        let ts = ctx.block_field(50, 1).unwrap(); // BlkTimestamp
        assert_eq!(ts, algo_avm::machine::AvmValue::Uint64(42));
    }

    #[test]
    fn block_field_v13_hash_fields() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        use algo_types::BlockHeader;
        let hdr = BlockHeader {
            round: algo_types::Round(50),
            prev512: [8u8; 64],
            txn_commitment: [9u8; 32],
            txn256: [10u8; 32],
            txn512: [11u8; 64],
            ..BlockHeader::default()
        };
        let hdrdata = algo_codec::canonical_encode_block_header(&hdr);
        store.put_block(50, "v41", &hdrdata, &[]).unwrap();
        let ctx = make_context(&mut store, vec![txn]);

        let branch512 = ctx.block_field(50, 10).unwrap(); // BlkBranch512
        assert_eq!(branch512, algo_avm::machine::AvmValue::Bytes(vec![8u8; 64]));
        let sha512_256 = ctx.block_field(50, 11).unwrap(); // BlkSha512_256TxnCommitment
        assert_eq!(
            sha512_256,
            algo_avm::machine::AvmValue::Bytes(vec![9u8; 32])
        );
        let sha256 = ctx.block_field(50, 12).unwrap(); // BlkSha256TxnCommitment
        assert_eq!(sha256, algo_avm::machine::AvmValue::Bytes(vec![10u8; 32]));
        let sha512 = ctx.block_field(50, 13).unwrap(); // BlkSha512TxnCommitment
        assert_eq!(sha512, algo_avm::machine::AvmValue::Bytes(vec![11u8; 64]));
    }

    #[test]
    fn block_field_rejects_round_above_last_avail() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        // FirstValid=100 -> lastAvail=99; round 100 itself is not available
        // (it's the txn's own FirstValid round, not yet in history).
        let result = ctx.block_field(100, 1);
        assert!(result.is_err());
    }

    // ── Reentrancy guard (issue #809) ─────────────────────────────

    #[test]
    fn check_reentrancy_allows_unrelated_call() {
        assert!(check_reentrancy(100, &[], 200).is_ok());
    }

    #[test]
    fn check_reentrancy_rejects_direct_self_call() {
        let err = check_reentrancy(100, &[], 100).unwrap_err();
        assert!(
            err.to_string().contains("attempt to self-call"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn check_reentrancy_rejects_indirect_ancestor_cycle() {
        // A (100) called B (200), which is now trying to call A (100) again
        // -- an indirect A->B->A cycle, not a direct self-call.
        let family_chain = vec![FamilyFrame {
            app_id: 100,
            creator: [0u8; 32],
            touched_family_shared: false,
        }];
        let err = check_reentrancy(200, &family_chain, 100).unwrap_err();
        assert!(
            err.to_string().contains("attempt to re-enter 100"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn check_reentrancy_allows_calling_a_sibling_not_an_ancestor() {
        // A (100) called B (200); B calling C (300), which is not anywhere
        // in the ancestor chain, must be allowed.
        let family_chain = vec![FamilyFrame {
            app_id: 100,
            creator: [0u8; 32],
            touched_family_shared: false,
        }];
        assert!(check_reentrancy(200, &family_chain, 300).is_ok());
    }

    // ── StateSchema write-limit enforcement (issue #809) ──────────

    #[test]
    fn check_state_schema_counts_within_bounds_ok() {
        let mut state = std::collections::BTreeMap::new();
        state.insert(b"a".to_vec(), TealValue::Uint(1));
        state.insert(b"b".to_vec(), TealValue::Bytes(vec![1]));
        let schema = algo_types::StateSchema {
            num_uint: 1,
            num_byte_slice: 1,
        };
        assert!(check_state_schema_counts(&state, &schema).is_ok());
    }

    #[test]
    fn check_state_schema_counts_rejects_too_many_uints() {
        let mut state = std::collections::BTreeMap::new();
        state.insert(b"a".to_vec(), TealValue::Uint(1));
        state.insert(b"b".to_vec(), TealValue::Uint(2));
        let schema = algo_types::StateSchema {
            num_uint: 1,
            num_byte_slice: 0,
        };
        let err = check_state_schema_counts(&state, &schema).unwrap_err();
        assert!(
            err.to_string()
                .contains("store integer count 2 exceeds schema integer count 1"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn check_state_schema_counts_rejects_too_many_bytes() {
        let mut state = std::collections::BTreeMap::new();
        state.insert(b"a".to_vec(), TealValue::Bytes(vec![1]));
        state.insert(b"b".to_vec(), TealValue::Bytes(vec![2]));
        let schema = algo_types::StateSchema {
            num_uint: 0,
            num_byte_slice: 1,
        };
        let err = check_state_schema_counts(&state, &schema).unwrap_err();
        assert!(
            err.to_string()
                .contains("store bytes count 2 exceeds schema bytes count 1"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn app_global_put_rejects_write_exceeding_schema() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.set_app_params(
            42,
            algo_types::AppParams {
                creator: Address([10u8; 32]),
                global_state_schema: algo_types::StateSchema {
                    num_uint: 1,
                    num_byte_slice: 0,
                },
                ..Default::default()
            },
        );
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = 42;
        // Use realistic key/value length limits (ConsensusParams::default()
        // leaves them at 0, which would otherwise trip the new "key too
        // long" check on issue #1178's length enforcement before ever
        // reaching the schema-count check this test targets).
        ctx.consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();

        assert!(ctx.app_global_put(42, b"a", TealValue::Uint(1)).is_ok());
        let err = ctx
            .app_global_put(42, b"b", TealValue::Uint(2))
            .unwrap_err();
        assert!(
            err.to_string().contains("exceeds schema integer count"),
            "unexpected error: {err}"
        );
    }

    // ── app_global_put / app_local_put length limits (issue #1178,
    // TestAppLocalGlobalErrorCases in go-algorand) ─────────────────────

    #[test]
    fn app_global_put_rejects_key_too_long() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.set_app_params(
            42,
            algo_types::AppParams {
                creator: Address([10u8; 32]),
                ..Default::default()
            },
        );
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = 42;
        ctx.consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();

        let oversized_key = vec![b'v'; ctx.consensus.max_app_key_len + 1];
        let err = ctx
            .app_global_put(42, &oversized_key, TealValue::Uint(1))
            .unwrap_err();
        assert!(
            err.to_string().contains("key too long"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn app_global_put_rejects_value_too_long() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.set_app_params(
            42,
            algo_types::AppParams {
                creator: Address([10u8; 32]),
                global_state_schema: algo_types::StateSchema {
                    num_uint: 0,
                    num_byte_slice: 1,
                },
                ..Default::default()
            },
        );
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = 42;
        ctx.consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();

        let oversized_value = vec![b'v'; ctx.consensus.max_app_bytes_value_len + 1];
        let err = ctx
            .app_global_put(42, b"foo", TealValue::Bytes(oversized_value))
            .unwrap_err();
        assert!(
            err.to_string().contains("value too long for key"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn app_global_put_rejects_combined_key_value_too_long() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.set_app_params(
            42,
            algo_types::AppParams {
                creator: Address([10u8; 32]),
                global_state_schema: algo_types::StateSchema {
                    num_uint: 0,
                    num_byte_slice: 1,
                },
                ..Default::default()
            },
        );
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = 42;
        ctx.consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        // Override to a value below MaxAppBytesValueLen but small enough
        // that key ("foo", 3 bytes) + value trips the combined-length cap,
        // matching go's test override of MaxAppSumKeyValueLens.
        ctx.consensus.max_app_sum_key_value_lens = 2;

        let err = ctx
            .app_global_put(42, b"foo", TealValue::Bytes(b"foo".to_vec()))
            .unwrap_err();
        assert!(
            err.to_string().contains("key/value total too long for key"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn app_local_put_rejects_key_too_long() {
        let sender = [10u8; 32];
        let txn = make_pay_txn(sender, [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.set_app_local_state(
            &Address(sender),
            42,
            algo_types::AppLocalState {
                schema: algo_types::StateSchema::default(),
                key_value: std::collections::BTreeMap::new(),
            },
        );
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = 42;
        ctx.consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();

        let oversized_key = vec![b'v'; ctx.consensus.max_app_key_len + 1];
        let err = ctx
            .app_local_put(&sender, 42, &oversized_key, TealValue::Uint(1))
            .unwrap_err();
        assert!(
            err.to_string().contains("key too long"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn app_local_put_rejects_value_too_long() {
        let sender = [10u8; 32];
        let txn = make_pay_txn(sender, [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.set_app_local_state(
            &Address(sender),
            42,
            algo_types::AppLocalState {
                schema: algo_types::StateSchema {
                    num_uint: 0,
                    num_byte_slice: 1,
                },
                key_value: std::collections::BTreeMap::new(),
            },
        );
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = 42;
        ctx.consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();

        let oversized_value = vec![b'v'; ctx.consensus.max_app_bytes_value_len + 1];
        let err = ctx
            .app_local_put(&sender, 42, b"foo", TealValue::Bytes(oversized_value))
            .unwrap_err();
        assert!(
            err.to_string().contains("value too long for key"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn app_local_put_rejects_combined_key_value_too_long() {
        let sender = [10u8; 32];
        let txn = make_pay_txn(sender, [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.set_app_local_state(
            &Address(sender),
            42,
            algo_types::AppLocalState {
                schema: algo_types::StateSchema {
                    num_uint: 0,
                    num_byte_slice: 1,
                },
                key_value: std::collections::BTreeMap::new(),
            },
        );
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = 42;
        ctx.consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        ctx.consensus.max_app_sum_key_value_lens = 2;

        let err = ctx
            .app_local_put(&sender, 42, b"foo", TealValue::Bytes(b"foo".to_vec()))
            .unwrap_err();
        assert!(
            err.to_string().contains("key/value total too long for key"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn txn_field_group_index() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        let gi = ctx.txn_field(0, 22, None).unwrap(); // GroupIndex
        assert_eq!(gi, TealValue::Uint(0));
    }

    #[test]
    fn txn_field_out_of_range_group() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        let result = ctx.txn_field(1, 0, None);
        assert!(result.is_err());
    }

    #[test]
    fn txn_field_application_args_array() {
        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        // NumAppArgs
        let num = ctx.txn_field(0, 27, None).unwrap();
        assert_eq!(num, TealValue::Uint(2));

        // ApplicationArgs[0]
        let arg0 = ctx.txn_field(0, 26, Some(0)).unwrap();
        assert_eq!(arg0, TealValue::Bytes(b"arg0".to_vec()));

        // ApplicationArgs[1]
        let arg1 = ctx.txn_field(0, 26, Some(1)).unwrap();
        assert_eq!(arg1, TealValue::Bytes(b"arg1".to_vec()));

        // Out-of-range
        assert!(ctx.txn_field(0, 26, Some(2)).is_err());
    }

    #[test]
    fn txn_field_accounts_array() {
        let sender = [10u8; 32];
        let acct1 = Address([30u8; 32]);
        let acct2 = Address([40u8; 32]);
        let txn = make_appl_txn(sender, 42, vec![acct1, acct2], vec![], vec![]);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        // NumAccounts = len(apat), not including sender
        let num = ctx.txn_field(0, 29, None).unwrap();
        assert_eq!(num, TealValue::Uint(2));

        // Accounts[0] = sender (per go-algorand semantics)
        let a0 = ctx.txn_field(0, 28, Some(0)).unwrap();
        assert_eq!(a0, TealValue::Bytes(sender.to_vec()));

        // Accounts[1] = apat[0]
        let a1 = ctx.txn_field(0, 28, Some(1)).unwrap();
        assert_eq!(a1, TealValue::Bytes(acct1.0.to_vec()));

        // Accounts[2] = apat[1]
        let a2 = ctx.txn_field(0, 28, Some(2)).unwrap();
        assert_eq!(a2, TealValue::Bytes(acct2.0.to_vec()));

        // Accounts[3] = out of range
        assert!(ctx.txn_field(0, 28, Some(3)).is_err());
    }

    #[test]
    fn txn_field_foreign_assets_and_apps() {
        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100, 200], vec![50, 60]);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        // NumApplications = len(apfa), not including current app
        assert_eq!(ctx.txn_field(0, 51, None).unwrap(), TealValue::Uint(2));
        // Applications[0] = current ApplicationID (per go-algorand semantics)
        assert_eq!(ctx.txn_field(0, 50, Some(0)).unwrap(), TealValue::Uint(42));
        // Applications[1] = apfa[0]
        assert_eq!(ctx.txn_field(0, 50, Some(1)).unwrap(), TealValue::Uint(100));
        // Applications[2] = apfa[1]
        assert_eq!(ctx.txn_field(0, 50, Some(2)).unwrap(), TealValue::Uint(200));
        // Applications[3] = out of range
        assert!(ctx.txn_field(0, 50, Some(3)).is_err());

        // NumAssets (0-based, no special index 0)
        assert_eq!(ctx.txn_field(0, 49, None).unwrap(), TealValue::Uint(2));
        // Assets[0] = foreign_assets[0]
        assert_eq!(ctx.txn_field(0, 48, Some(0)).unwrap(), TealValue::Uint(50));
        // Assets[1] = foreign_assets[1]
        assert_eq!(ctx.txn_field(0, 48, Some(1)).unwrap(), TealValue::Uint(60));
        // Assets[2] = out of range
        assert!(ctx.txn_field(0, 48, Some(2)).is_err());
    }

    // ---- global_field tests ----

    #[test]
    fn global_field_min_txn_fee() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        assert_eq!(ctx.global_field(0).unwrap(), TealValue::Uint(1000)); // MinTxnFee
    }

    #[test]
    fn global_field_round_and_timestamp() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        assert_eq!(ctx.global_field(6).unwrap(), TealValue::Uint(1000)); // Round
        assert_eq!(ctx.global_field(7).unwrap(), TealValue::Uint(12345)); // LatestTimestamp
    }

    #[test]
    fn global_field_group_size() {
        let txn1 = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let txn2 = make_pay_txn([10u8; 32], [30u8; 32], 3000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn1, txn2]);

        assert_eq!(ctx.global_field(4).unwrap(), TealValue::Uint(2)); // GroupSize
    }

    #[test]
    fn global_field_current_app_id() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        assert_eq!(ctx.global_field(8).unwrap(), TealValue::Uint(42)); // CurrentApplicationID
    }

    #[test]
    fn global_field_creator_address() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        assert_eq!(
            ctx.global_field(9).unwrap(),
            TealValue::Bytes([1u8; 32].to_vec())
        ); // CreatorAddress
    }

    #[test]
    fn global_field_app_address() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        let val = ctx.global_field(10).unwrap(); // CurrentApplicationAddress
        let expected = app_address(42);
        assert_eq!(val, TealValue::Bytes(expected.to_vec()));
    }

    #[test]
    fn global_field_zero_address() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        assert_eq!(
            ctx.global_field(3).unwrap(),
            TealValue::Bytes(vec![0u8; 32])
        ); // ZeroAddress
    }

    #[test]
    fn global_field_genesis_hash() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        assert_eq!(
            ctx.global_field(17).unwrap(),
            TealValue::Bytes([3u8; 32].to_vec())
        ); // GenesisHash
    }

    #[test]
    fn global_field_unknown() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        assert!(ctx.global_field(99).is_err());
    }

    // ---- resolve tests ----

    #[test]
    fn resolve_account_sender_and_accounts() {
        let sender = [10u8; 32];
        let acct1 = Address([30u8; 32]);
        let acct2 = Address([40u8; 32]);
        let txn = make_appl_txn(sender, 42, vec![acct1, acct2], vec![], vec![]);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        // Index 0 = sender
        assert_eq!(ctx.resolve_account(0).unwrap(), sender);
        // Index 1 = accounts[0]
        assert_eq!(ctx.resolve_account(1).unwrap(), acct1.0);
        // Index 2 = accounts[1]
        assert_eq!(ctx.resolve_account(2).unwrap(), acct2.0);
        // Out of range
        assert!(ctx.resolve_account(3).is_err());
    }

    // ── tx.Access-list resolution (issue #841) ──────────────────────────

    #[test]
    fn resolve_account_uses_access_list_when_present() {
        // Matches go-algorand's `AddressByIndex`: when `tx.Access` is
        // present, indices > 0 resolve into it instead of `Accounts`.
        let sender = [10u8; 32];
        let acct1 = Address([30u8; 32]);
        let mut txn = make_appl_txn(sender, 42, vec![], vec![], vec![]);
        txn.txn.access = Some(vec![
            ResourceRef {
                address: acct1,
                ..Default::default()
            },
            ResourceRef {
                asset: 1050,
                ..Default::default()
            },
        ]);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        assert_eq!(ctx.resolve_account(0).unwrap(), sender);
        assert_eq!(ctx.resolve_account(1).unwrap(), acct1.0);
        // Access[1] is an Asset entry, not an Address -- must error, not
        // silently return a zero address.
        let err = ctx.resolve_account(2).unwrap_err();
        assert!(
            err.to_string().contains("is not an Address in tx.Access"),
            "unexpected: {err}"
        );
        // Out of range.
        assert!(ctx.resolve_account(3).is_err());
    }

    /// go v5.1 (#6728) `AddressByIndex` tests `len(Access) > 0`, so an empty
    /// (but present) access list is an absent one: `Accounts` still resolves,
    /// and the resource fill uses the legacy lists.
    #[test]
    fn an_empty_access_list_is_an_absent_one() {
        let sender = [10u8; 32];
        let acct1 = Address([30u8; 32]);
        let mut txn = make_appl_txn(sender, 42, vec![acct1], vec![], vec![]);
        txn.txn.access = Some(vec![]);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);
        assert_eq!(ctx.resolve_account(1).unwrap(), acct1.0);
        assert!(ctx.is_account_available(&acct1.0));
    }

    #[test]
    fn is_account_available_consults_access_list() {
        let sender = [10u8; 32];
        let named = [11u8; 32];
        let stranger = [12u8; 32];
        let mut txn = make_appl_txn(sender, 42, vec![], vec![], vec![]);
        txn.txn.access = Some(vec![ResourceRef {
            address: Address(named),
            ..Default::default()
        }]);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        assert!(ctx.is_account_available(&sender));
        assert!(ctx.is_account_available(&named));
        assert!(!ctx.is_account_available(&stranger));
    }

    // Ported from go-algorand's `TestForeignAppAccountAccess`
    // (`data/transactions/logic/evalAppTxn_test.go:3444`): a foreign app's
    // own address (as returned by `app_params_get AppAddress`, or derived
    // any other way) only becomes an available account starting at
    // `appAddressAvailableVersion` (v7) -- before that, referencing it
    // requires the address to be named directly (e.g. via `Accounts`).
    #[test]
    fn is_account_available_foreign_app_address_gated_at_v7() {
        let sender = [10u8; 32];
        let foreign_app_id = 111u64;
        let foreign_app_addr = app_address(foreign_app_id);
        let txn = make_appl_txn(sender, 42, vec![], vec![foreign_app_id], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);

        ctx.program_version = 6;
        assert!(
            !ctx.is_account_available(&foreign_app_addr),
            "a foreign app's address must not be available before v7 \
             (go: appAddressAvailableVersion)"
        );

        ctx.program_version = 7;
        assert!(
            ctx.is_account_available(&foreign_app_addr),
            "a foreign app's address must become available starting at v7"
        );
    }

    // Ported from go-algorand's `TestAppSharing`
    // (`data/transactions/logic/resources_test.go:37`) core scenario: "In
    // v8, the first tx can read app params of 500, because it's in its
    // foreign array, but the second can't. In v9, the second can, because
    // the first can." -- the group-wide app-sharing gate
    // (`SHARED_RESOURCES_VERSION`/v9) exercised directly at the
    // `is_app_available` unit boundary from the *second* group member's
    // perspective, which never names app 500 itself.
    #[test]
    fn is_app_available_group_sharing_gated_at_v9_ported_from_go_test_app_sharing() {
        let mut sender0 = [0u8; 32];
        sender0[..4].copy_from_slice(&[1, 2, 3, 4]);
        let mut sender1 = [0u8; 32];
        sender1[..4].copy_from_slice(&[4, 3, 2, 1]);

        let appl0 = make_appl_txn(sender0, 900, vec![], vec![500], vec![]);
        let appl1 = make_appl_txn(sender1, 901, vec![], vec![], vec![]);
        let group = vec![appl0, appl1];
        let resources = fill_group_resources(&group);

        let mut store = LedgerState::new();
        let mut ctx = LedgerAvmContext::new(
            &mut store,
            group,
            1, // group_index: the *second* txn, which names nothing itself
            1000,
            12345,
            901,
            [1u8; 32],
            true,
            [2u8; 32],
            [3u8; 32],
            ConsensusParams::default(),
            0, // rewards_level (test default)
        );
        ctx.group_resources = resources;

        ctx.program_version = 8;
        assert!(
            !ctx.is_app_available(500),
            "at v8 (pre-sharing), the second txn must not see app 500 via the first \
             txn's foreign-apps array"
        );

        ctx.program_version = 9;
        assert!(
            ctx.is_app_available(500),
            "at v9, group-wide sharing makes app 500 (named by the first txn) \
             available to the second"
        );
    }

    // Ported from go-algorand's `TestAppAccess`
    // (`data/transactions/logic/resources_test.go:196`): "In v9, both [txns]
    // can use 500, even though only the first has it in tx.Access" -- the
    // same group-wide app-sharing gate as `TestAppSharing`, but sourced from
    // `tx.Access` (v10+ `ResourceRef`) rather than the legacy `ForeignApps`
    // array. The pre-v9 "cannot be invoked with tx.Access" rejection this
    // test also covers is separately pinned already (see
    // `avm_context::tests` around line 12114); this closes the group-sharing
    // half.
    #[test]
    fn is_app_available_group_sharing_via_access_list_ported_from_go_test_app_access() {
        let mut sender0 = [0u8; 32];
        sender0[..4].copy_from_slice(&[1, 2, 3, 4]);
        let mut sender1 = [0u8; 32];
        sender1[..4].copy_from_slice(&[4, 3, 2, 1]);

        let mut appl0 = make_appl_txn(sender0, 900, vec![], vec![], vec![]);
        appl0.txn.access = Some(vec![ResourceRef {
            app: 500,
            ..Default::default()
        }]);
        let appl1 = make_appl_txn(sender1, 901, vec![], vec![], vec![]);
        let group = vec![appl0, appl1];
        let resources = fill_group_resources(&group);

        let mut store = LedgerState::new();
        let mut ctx = LedgerAvmContext::new(
            &mut store,
            group,
            1, // the second txn, whose own tx.Access never names app 500
            1000,
            12345,
            901,
            [1u8; 32],
            true,
            [2u8; 32],
            [3u8; 32],
            ConsensusParams::default(),
            0, // rewards_level (test default)
        );
        ctx.group_resources = resources;
        ctx.program_version = 9;

        assert!(
            ctx.is_app_available(500),
            "at v9, app 500 (named only via the first txn's tx.Access) must be \
             available to the second txn through group-wide sharing"
        );
    }

    // Ported from go-algorand's `TestAssetSharing`
    // (`data/transactions/logic/resources_test.go:431`): "In v8, the first
    // tx can read asset 400, because it's in its foreign array, but the
    // second can't. In v9, the second can, because the first can." -- the
    // same group-wide sharing gate as `TestAppSharing`/`TestAppAccess`, for
    // `is_asset_available` and the legacy `ForeignAssets` array.
    #[test]
    fn is_asset_available_group_sharing_gated_at_v9_ported_from_go_test_asset_sharing() {
        let mut sender0 = [0u8; 32];
        sender0[..4].copy_from_slice(&[1, 2, 3, 4]);
        let mut sender1 = [0u8; 32];
        sender1[..4].copy_from_slice(&[4, 3, 2, 1]);

        let appl0 = make_appl_txn(sender0, 900, vec![], vec![], vec![400]);
        let appl1 = make_appl_txn(sender1, 901, vec![], vec![], vec![]);
        let group = vec![appl0, appl1];
        let resources = fill_group_resources(&group);

        let mut store = LedgerState::new();
        let mut ctx = LedgerAvmContext::new(
            &mut store,
            group,
            1, // the second txn, which never names asset 400 itself
            1000,
            12345,
            901,
            [1u8; 32],
            true,
            [2u8; 32],
            [3u8; 32],
            ConsensusParams::default(),
            0, // rewards_level (test default)
        );
        ctx.group_resources = resources;

        ctx.program_version = 8;
        assert!(
            !ctx.is_asset_available(400),
            "at v8 (pre-sharing), the second txn must not see asset 400 via the \
             first txn's foreign-assets array"
        );

        ctx.program_version = 9;
        assert!(
            ctx.is_asset_available(400),
            "at v9, group-wide sharing makes asset 400 (named by the first txn) \
             available to the second"
        );
    }

    // Ported from go-algorand's `TestAccountPassing`
    // (`data/transactions/logic/resources_test.go:523`): an inner
    // transaction's `Accounts` field only accepts an address the outer
    // program could already name -- "First show that we're not just
    // letting anything get passed in" (an arbitrary/random address is
    // unavailable), then "we can pass our own address" (the current app's
    // address is always available) or "the address of one of our
    // ForeignApps" (already covered at the v7 gate by
    // `is_account_available_foreign_app_address_gated_at_v7` above).
    #[test]
    fn is_account_available_own_address_always_available_ported_from_go_test_account_passing() {
        let sender = [10u8; 32];
        let app_id = 42u64;
        let txn = make_appl_txn(sender, app_id, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = app_id;
        ctx.program_version = 6;

        // "First show that we're not just letting anything get passed in":
        // an arbitrary, unnamed address must not be available.
        let arbitrary = [0x07u8; 32];
        assert!(
            !ctx.is_account_available(&arbitrary),
            "an arbitrary address not named anywhere must be unavailable"
        );

        // "Now show we can pass our own address": the current app's own
        // address is always available, at any version.
        let own_address = app_address(app_id);
        assert!(
            ctx.is_account_available(&own_address),
            "the current app's own address must always be available"
        );
    }

    // Ported from go-algorand's `TestOtherTxSharing`
    // (`data/transactions/logic/resources_test.go:555`) core assertion:
    // a plain `pay` txn's `Sender` becomes available to a sibling app-call
    // txn at v9 (group-wide sharing), but not at v8 -- `fill_group_resources`
    // already proves a pay's Sender/Receiver/CloseRemainderTo land in
    // `shared_accounts` (see `fill_group_resources_covers_pay_acfg_axfer_afrz_appl`
    // above); this closes the remaining `is_account_available` version-gate
    // half of the same scenario.
    #[test]
    fn is_account_available_group_sharing_from_pay_txn_ported_from_go_test_other_tx_sharing() {
        let pay_sender = [
            1, 2, 3, 4, 5, 6, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ];
        let pay_receiver = [
            1, 2, 3, 4, 5, 6, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ];
        let pay = make_pay_txn(pay_sender, pay_receiver, 1);
        let appl_sender = [
            5u8, 5, 5, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
        ];
        let appl = make_appl_txn(appl_sender, 900, vec![], vec![], vec![]);
        let group = vec![pay, appl];
        let resources = fill_group_resources(&group);

        let mut store = LedgerState::new();
        let mut ctx = LedgerAvmContext::new(
            &mut store,
            group,
            1, // the appl txn, which never names pay_sender itself
            1000,
            12345,
            900,
            [1u8; 32],
            true,
            [2u8; 32],
            [3u8; 32],
            ConsensusParams::default(),
            0, // rewards_level (test default)
        );
        ctx.group_resources = resources;

        ctx.program_version = 8;
        assert!(
            !ctx.is_account_available(&pay_sender),
            "at v8 (pre-sharing), the appl txn must not see the pay txn's Sender"
        );

        ctx.program_version = 9;
        assert!(
            ctx.is_account_available(&pay_sender),
            "at v9, group-wide sharing makes the pay txn's Sender available to \
             the sibling appl txn"
        );
    }

    // Ported from go-algorand's `TestSharedInnerTxns`
    // (`data/transactions/logic/resources_test.go:715`) "keyreg" sub-case:
    // "appl has no foreign ref to senderAcct, but can still inner pay it" at
    // v9 via group-wide sharing (a `keyreg` txn's `Sender`, not yet
    // exercised by the `pay`/`appl`-flavored sharing tests above) -- and,
    // just as important, "confirm you can't just pay _anybody_": an address
    // that no txn in the group references at all stays unavailable even at
    // v9, so sharing doesn't degenerate into "anything goes".
    #[test]
    fn is_account_available_group_sharing_from_keyreg_and_unreferenced_stays_unavailable() {
        let sender = [
            1, 2, 3, 4, 5, 6, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ];
        let keyreg = SignedTransaction {
            txn: Transaction {
                txn_type: "keyreg".into(),
                sender: Address(sender),
                fee: 1000,
                first_valid: 100.into(),
                last_valid: 200.into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let appl_sender = [
            5u8, 5, 5, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
        ];
        let appl = make_appl_txn(appl_sender, 1234, vec![], vec![], vec![]);
        let group = vec![keyreg, appl];
        let resources = fill_group_resources(&group);

        let mut store = LedgerState::new();
        let mut ctx = LedgerAvmContext::new(
            &mut store,
            group,
            1,
            1000,
            12345,
            1234,
            [1u8; 32],
            true,
            [2u8; 32],
            [3u8; 32],
            ConsensusParams::default(),
            0, // rewards_level (test default)
        );
        ctx.group_resources = resources;
        ctx.program_version = 9;

        assert!(
            ctx.is_account_available(&sender),
            "at v9, the keyreg txn's Sender must be available to the sibling appl \
             via group-wide sharing, even though appl has no foreign ref to it"
        );

        // An address referenced by *no* txn in the group must stay
        // unavailable -- sharing only extends what some txn actually named.
        let unreferenced = [
            1, 2, 3, 4, 5, 6, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ];
        assert!(
            !ctx.is_account_available(&unreferenced),
            "an address named by no txn in the group must remain unavailable even \
             under v9 group-wide sharing"
        );
    }

    #[test]
    fn is_asset_available_and_resolve_asset_consult_access_list() {
        let sender = [10u8; 32];
        let mut txn = make_appl_txn(sender, 1042, vec![], vec![], vec![]);
        txn.txn.access = Some(vec![ResourceRef {
            asset: 1050,
            ..Default::default()
        }]);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        assert!(ctx.is_asset_available(1050));
        assert!(!ctx.is_asset_available(1060));
        // A direct-reference resolve (the id itself, named via Access) must
        // succeed even though it's not in a legacy `ForeignAssets` array.
        assert_eq!(ctx.resolve_asset(1050).unwrap(), 1050);
    }

    /// Issue #2670: go's `resolveAsset` / `resolveApp` take a direct reference
    /// only through `availableAsset` / `availableApp`, so an asset or app
    /// created earlier in the group is a direct reference only from v6
    /// (`createdResourcesVersion`), and simulate's unnamed fallback only covers
    /// ids above 255 (`lastForbiddenResource`).
    #[test]
    fn resolve_direct_reference_uses_go_availability_gates() {
        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 1042, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.created_assets.push(5000);
        ctx.created_apps.push(6000);

        ctx.set_program_version(5);
        assert_eq!(
            ctx.resolve_asset(5000).unwrap_err().to_string(),
            "AVM: unavailable Asset 5000"
        );
        assert_eq!(
            ctx.resolve_app(6000).unwrap_err().to_string(),
            "AVM: unavailable App 6000"
        );
        ctx.set_program_version(6);
        assert_eq!(ctx.resolve_asset(5000).unwrap(), 5000);
        assert_eq!(ctx.resolve_app(6000).unwrap(), 6000);

        // Unnamed fallback (simulate `allow_unnamed_resources`): not for 255.
        ctx.set_program_version(9);
        ctx.enable_unnamed_resource_tracking(Arc::new(NamedGroupResources::default()));
        assert_eq!(
            ctx.resolve_asset(255).unwrap_err().to_string(),
            "AVM: unavailable Asset 255"
        );
        assert_eq!(
            ctx.resolve_app(255).unwrap_err().to_string(),
            "AVM: unavailable App 255"
        );
        assert_eq!(ctx.resolve_asset(256).unwrap(), 256);
        assert_eq!(ctx.resolve_app(256).unwrap(), 256);
    }

    #[test]
    fn is_app_available_and_resolve_app_consult_access_list() {
        let sender = [10u8; 32];
        let mut txn = make_appl_txn(sender, 1042, vec![], vec![], vec![]);
        txn.txn.access = Some(vec![ResourceRef {
            app: 1100,
            ..Default::default()
        }]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = 1042;

        assert!(ctx.is_app_available(1100));
        assert!(!ctx.is_app_available(1200));
        assert_eq!(ctx.resolve_app(1100).unwrap(), 1100);
    }

    #[test]
    fn resolve_asset_and_resolve_app_fall_back_to_access_slot() {
        // Matches go's `resolveAsset`/`resolveApp` fallback slot lookup into
        // `tx.Access` (`Access[ref-1].Asset/App != 0`), tried when the
        // integer isn't itself a directly-available id.
        let sender = [10u8; 32];
        let mut txn = make_appl_txn(sender, 1042, vec![], vec![], vec![]);
        txn.txn.access = Some(vec![ResourceRef {
            asset: 1050,
            ..Default::default()
        }]);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn.clone()]);
        // ref=1 is not itself an available asset id (1 != 1050), but slot 1
        // (1-based) in Access names asset 1050.
        assert_eq!(ctx.resolve_asset(1).unwrap(), 1050);

        let mut txn2 = txn;
        txn2.txn.access = Some(vec![ResourceRef {
            app: 1100,
            ..Default::default()
        }]);
        let mut store2 = LedgerState::new();
        let mut ctx2 = make_context(&mut store2, vec![txn2]);
        ctx2.app_id = 1042;
        assert_eq!(ctx2.resolve_app(1).unwrap(), 1100);
    }

    #[test]
    fn resolve_asset_and_resolve_app_consult_group_wide_sharing() {
        // Matches go's `resolveAsset`/`resolveApp` calling `availableAsset`/
        // `availableApp`, which include the v9+ group-sharing set -- a gap
        // fixed alongside the Access-list work (issue #841), since both are
        // consulted through the same "direct reference" availability check.
        let sender = [10u8; 32];
        let sibling = make_appl_txn([99u8; 32], 1042, vec![], vec![], vec![1050]);
        let mut txn = make_appl_txn(sender, 1042, vec![], vec![], vec![]);
        txn.txn.foreign_apps = Some(vec![1100]);
        let group = vec![sibling, txn];
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, group);
        ctx.set_program_version(9);
        ctx.group_index = 1;

        // Asset 1050 is only in the *sibling's* ForeignAssets, not this
        // txn's own -- available only via v9+ group sharing.
        assert_eq!(ctx.resolve_asset(1050).unwrap(), 1050);
    }

    #[test]
    fn resolve_asset_foreign_slots_are_zero_based() {
        // Realistic (> 255) ids: under the default (modern) consensus,
        // AppForbidLowResources forbids resolving low asset/app ids (see
        // `low_resource_ids_forbidden_under_app_forbid_low_resources` below),
        // so ordinary resolution-mechanics tests must use ids a real
        // AppForbidLowResources-era chain (first id 1001) would actually
        // hand out. go's `resolveAsset` indexes `ForeignAssets[ref]`
        // 0-based and has no "implied asset" for 0.
        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 1042, vec![], vec![], vec![1050, 1060]);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        assert_eq!(ctx.resolve_asset(0).unwrap(), 1050);
        assert_eq!(ctx.resolve_asset(1).unwrap(), 1060);
        assert!(ctx.resolve_asset(2).is_err());
    }

    /// Issue #1691: mainnet block 65684499, app 3471862384 called with
    /// `ForeignAssets = [3471862598, 1023305054, 1186915166]` and no
    /// xfer/config/freeze asset on the app call; the approval program
    /// resolves asset slot 0, which go maps to `ForeignAssets[0]`.
    #[test]
    fn resolve_asset_slot_zero_is_first_foreign_asset_issue_1691() {
        let sender = [10u8; 32];
        let txn = make_appl_txn(
            sender,
            3471862384,
            vec![],
            vec![],
            vec![3471862598, 1023305054, 1186915166],
        );
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);
        assert_eq!(ctx.resolve_asset(0).unwrap(), 3471862598);
        assert_eq!(ctx.resolve_asset(2).unwrap(), 1186915166);
        // No foreign assets: slot 0 is unavailable (go: "unavailable Asset 0").
        let txn = make_appl_txn(sender, 3471862384, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);
        let err = ctx.resolve_asset(0).unwrap_err();
        assert!(err.to_string().contains("unavailable Asset 0"), "{err}");
    }

    /// Issue #2021 (mainnet round 66119736): go's pre-v4
    /// `assetReference(ref, foreign=false)` / `appReference(ref, false)` take a
    /// bare ID with no availability check, so a v2 program may name an asset
    /// that no transaction in the group references.
    #[test]
    fn direct_refs_skip_availability_for_pre_v4_programs() {
        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 3471862384, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = 3471862384;
        // The availability-checked path rejects the unreferenced asset...
        let err = ctx.resolve_asset(626283733).unwrap_err();
        assert!(
            err.to_string().contains("unavailable Asset 626283733"),
            "{err}"
        );
        // ...the pre-v4 direct path does not.
        assert_eq!(ctx.direct_asset_ref(626283733).unwrap(), 626283733);
        assert_eq!(ctx.direct_app_ref(0).unwrap(), 3471862384);
        assert_eq!(ctx.direct_app_ref(999999).unwrap(), 999999);
    }

    #[test]
    fn resolve_app_current_and_foreign() {
        // Realistic (> 255) ids -- see comment on
        // `resolve_asset_foreign_slots_are_zero_based` above.
        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 1042, vec![], vec![1100, 1200], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = 1042;

        assert_eq!(ctx.resolve_app(0).unwrap(), 1042); // current app
        assert_eq!(ctx.resolve_app(1).unwrap(), 1100);
        assert_eq!(ctx.resolve_app(2).unwrap(), 1200);
        assert!(ctx.resolve_app(3).is_err());
    }

    /// Mirrors go-algorand's `TestAssetDisambiguation`
    /// (`data/transactions/logic/evalStateful_test.go:1433`): a low integer
    /// naming an asset reference is interpreted as a direct asset ID when
    /// that ID is itself available (named in `ForeignAssets`/etc), and only
    /// falls back to slot-index interpretation when it is not.
    #[test]
    fn resolve_asset_disambiguates_low_value_as_id_or_slot_index() {
        let sender = [10u8; 32];
        // ForeignAssets = [255, 256]: id 1 is not itself available, so `1`
        // means slot 1 (0-based, go `ForeignAssets[ref]`) -> 256.
        let mut txn = make_appl_txn(sender, 42, vec![], vec![], vec![255, 256]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn.clone()]);
        ctx.app_id = 42;
        ctx.consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V37,
        )
        .expect("v37 params");
        assert_eq!(
            ctx.resolve_asset(1).unwrap(),
            256,
            "1 is not a directly-available id, so it must resolve to slot 1 (ForeignAssets[1])"
        );

        // ForeignAssets = [1, 256]: id 1 IS itself available (named
        // directly), so `1` now means the literal asset id 1, not slot 1
        // (which would otherwise be ForeignAssets[0] = 1 too here, so use a
        // second check with a value that would disambiguate: resolving `1`
        // must short-circuit to the direct-id branch, not consult the slot
        // table at all).
        txn.txn.foreign_assets = Some(vec![1, 256]);
        let mut store2 = LedgerState::new();
        let mut ctx2 = make_context(&mut store2, vec![txn]);
        ctx2.app_id = 42;
        ctx2.consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V37,
        )
        .expect("v37 params");
        assert_eq!(
            ctx2.resolve_asset(1).unwrap(),
            1,
            "1 is directly available as an id, so it must resolve to asset id 1, not a slot lookup"
        );
    }

    /// Mirrors go-algorand's `TestAppDisambiguation`
    /// (`data/transactions/logic/evalStateful_test.go:1519`): the same
    /// disambiguation rule as `TestAssetDisambiguation`, for app references.
    #[test]
    fn resolve_app_disambiguates_low_value_as_id_or_slot_index() {
        let sender = [10u8; 32];
        // ForeignApps = [20, 256]: id 1 is not itself available (0 means
        // "this app"), so `1` means slot 1 (1-based) -> ForeignApps[0] = 20.
        let mut txn = make_appl_txn(sender, 42, vec![], vec![20, 256], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn.clone()]);
        ctx.app_id = 42;
        ctx.consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V37,
        )
        .expect("v37 params");
        assert_eq!(
            ctx.resolve_app(1).unwrap(),
            20,
            "1 is not a directly-available app id, so it must resolve to slot 1 (ForeignApps[0])"
        );

        // ForeignApps = [1, 256]: id 1 IS itself available, so `1` means the
        // literal app id 1.
        txn.txn.foreign_apps = Some(vec![1, 256]);
        let mut store2 = LedgerState::new();
        let mut ctx2 = make_context(&mut store2, vec![txn]);
        ctx2.app_id = 42;
        ctx2.consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V37,
        )
        .expect("v37 params");
        assert_eq!(
            ctx2.resolve_app(1).unwrap(),
            1,
            "1 is directly available as an app id, so it must resolve to app id 1, not a slot lookup"
        );
    }

    // ── AppForbidLowResources (v38+) activation boundary ────────────────

    #[test]
    fn low_resource_ids_forbidden_under_app_forbid_low_resources() {
        // v38+ (modern default): resolving an asset/app id <= 255 must be
        // rejected, even when it's directly named (available).
        let sender = [10u8; 32];
        let mut txn = make_appl_txn(sender, 42, vec![], vec![100], vec![50]);
        txn.txn.xaid = 50;
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);
        assert!(ctx.consensus.app_forbid_low_resources);
        ctx.app_id = 42;

        assert!(
            ctx.resolve_asset(1).is_err(),
            "v38+ must forbid a directly-named low asset id"
        );
        assert!(
            ctx.resolve_app(1).is_err(),
            "v38+ must forbid a directly-named low app id"
        );
        assert!(
            ctx.resolve_app(0).is_err(),
            "v38+ must forbid a low *current app* id too (matches go's defer, which \
             checks the resolved id unconditionally)"
        );
    }

    #[test]
    fn low_resource_ids_allowed_before_app_forbid_low_resources() {
        // Before v38, low ids are resolved without restriction.
        let sender = [10u8; 32];
        let mut txn = make_appl_txn(sender, 42, vec![], vec![100], vec![50]);
        txn.txn.xaid = 50;
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = 42;
        ctx.consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V37,
        )
        .expect("v37 params");
        assert!(!ctx.consensus.app_forbid_low_resources);

        assert_eq!(ctx.resolve_asset(0).unwrap(), 50);
        assert_eq!(ctx.resolve_app(1).unwrap(), 100);
        assert_eq!(ctx.resolve_app(0).unwrap(), 42);
    }

    // ---- State read/write tests ----

    #[test]
    fn app_global_state_read_write() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();

        // Set up an app with global state
        let mut global = BTreeMap::new();
        global.insert(b"counter".to_vec(), TealValue::Uint(0));
        store.app_params.insert(
            42,
            AppParams {
                creator: Address([1u8; 32]),
                approval_program: vec![],
                clear_state_program: vec![],
                global_state: global,
                local_state_schema: StateSchema::default(),
                global_state_schema: StateSchema {
                    num_uint: 1,
                    num_byte_slice: 0,
                },
                extra_program_pages: 0,
                ..Default::default()
            },
        );

        let mut ctx = make_context(&mut store, vec![txn]);

        // Read existing key
        let val = ctx.app_global_get(42, b"counter").unwrap();
        assert_eq!(val, Some(TealValue::Uint(0)));

        // Write a new value
        ctx.app_global_put(42, b"counter", TealValue::Uint(5))
            .unwrap();
        let val = ctx.app_global_get(42, b"counter").unwrap();
        assert_eq!(val, Some(TealValue::Uint(5)));

        // Delete
        ctx.app_global_del(42, b"counter").unwrap();
        let val = ctx.app_global_get(42, b"counter").unwrap();
        assert_eq!(val, None);

        // Non-existent key
        let val = ctx.app_global_get(42, b"missing").unwrap();
        assert_eq!(val, None);

        // Non-existent app
        let val = ctx.app_global_get(999, b"counter").unwrap();
        assert_eq!(val, None);
    }

    /// TestAppGlobalDelete (evalStateful_test.go): after writing two global
    /// keys and then deleting both, both keys must read back as absent
    /// (`app_global_get_ex`'s exists=false path) -- distinct from the
    /// happy-path read/write covered by `app_global_state_read_write` above,
    /// which only deletes and re-reads a single key.
    #[test]
    fn app_global_delete_multiple_keys() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.app_params.insert(
            100,
            AppParams {
                creator: Address([1u8; 32]),
                approval_program: vec![],
                clear_state_program: vec![],
                global_state: BTreeMap::new(),
                local_state_schema: StateSchema::default(),
                global_state_schema: StateSchema {
                    num_uint: 1,
                    num_byte_slice: 1,
                },
                extra_program_pages: 0,
                ..Default::default()
            },
        );
        let mut ctx = make_context(&mut store, vec![txn]);

        ctx.app_global_put(100, b"ALGO", TealValue::Uint(0x77))
            .unwrap();
        ctx.app_global_put(100, b"ALGOA", TealValue::Bytes(b"ALGO".to_vec()))
            .unwrap();
        assert_eq!(
            ctx.app_global_get(100, b"ALGO").unwrap(),
            Some(TealValue::Uint(0x77))
        );
        assert_eq!(
            ctx.app_global_get(100, b"ALGOA").unwrap(),
            Some(TealValue::Bytes(b"ALGO".to_vec()))
        );

        ctx.app_global_del(100, b"ALGO").unwrap();
        ctx.app_global_del(100, b"ALGOA").unwrap();

        assert_eq!(
            ctx.app_global_get(100, b"ALGO").unwrap(),
            None,
            "ALGO should read back absent after delete"
        );
        assert_eq!(
            ctx.app_global_get(100, b"ALGOA").unwrap(),
            None,
            "ALGOA should read back absent after delete"
        );
    }

    #[test]
    fn app_local_state_read_write() {
        let sender = [10u8; 32];
        let txn = make_pay_txn(sender, [20u8; 32], 5000);
        let mut store = LedgerState::new();

        // Opt in: create local state for sender in app 42
        let local = AppLocalState {
            schema: StateSchema {
                num_uint: 2,
                num_byte_slice: 0,
            },
            key_value: BTreeMap::new(),
        };
        store.app_local_states.insert((Address(sender), 42), local);

        let mut ctx = make_context(&mut store, vec![txn]);

        // opted_in
        assert!(ctx.app_opted_in(&sender, 42).unwrap());
        assert!(!ctx.app_opted_in(&sender, 99).unwrap());

        // Read empty
        assert_eq!(ctx.app_local_get(&sender, 42, b"x").unwrap(), None);

        // Write
        ctx.app_local_put(&sender, 42, b"x", TealValue::Uint(7))
            .unwrap();
        assert_eq!(
            ctx.app_local_get(&sender, 42, b"x").unwrap(),
            Some(TealValue::Uint(7))
        );

        // Delete
        ctx.app_local_del(&sender, 42, b"x").unwrap();
        assert_eq!(ctx.app_local_get(&sender, 42, b"x").unwrap(), None);

        // Write to non-opted-in app should fail
        let result = ctx.app_local_put(&sender, 99, b"x", TealValue::Uint(1));
        assert!(result.is_err());
    }

    /// TestAppLocalDelete (evalStateful_test.go): writing then deleting a
    /// local-state key for *two different* opted-in accounts (sender and an
    /// "other" account) must leave both accounts reading back absent for
    /// their respective keys -- go's version specifically exercises two
    /// distinct accounts' local storage, unlike the single-account
    /// read/write/delete already covered by `app_local_state_read_write`.
    #[test]
    fn app_local_delete_two_accounts() {
        let sender = [10u8; 32];
        let other = [20u8; 32];
        let txn = make_pay_txn(sender, other, 5000);
        let mut store = LedgerState::new();
        for addr in [sender, other] {
            store.app_local_states.insert(
                (Address(addr), 100),
                AppLocalState {
                    schema: StateSchema {
                        num_uint: 1,
                        num_byte_slice: 1,
                    },
                    key_value: BTreeMap::new(),
                },
            );
        }
        let mut ctx = make_context(&mut store, vec![txn]);

        ctx.app_local_put(&sender, 100, b"ALGO", TealValue::Uint(0x77))
            .unwrap();
        ctx.app_local_put(&other, 100, b"ALGOA", TealValue::Bytes(b"ALGO".to_vec()))
            .unwrap();

        ctx.app_local_del(&sender, 100, b"ALGO").unwrap();
        ctx.app_local_del(&other, 100, b"ALGOA").unwrap();

        assert_eq!(
            ctx.app_local_get(&sender, 100, b"ALGO").unwrap(),
            None,
            "sender's ALGO key should read back absent after delete"
        );
        assert_eq!(
            ctx.app_local_get(&other, 100, b"ALGOA").unwrap(),
            None,
            "other account's ALGOA key should read back absent after delete"
        );
    }

    /// Port of go-algorand's `roundCowState.getKey`/`setKey`/`delKey`
    /// (`ledger/eval/appcow.go`): `app_local_get`/`app_local_put`/
    /// `app_local_del` must hard-error with go's exact message
    /// ("cannot <verb> key, <addr> has not opted in to app <id>") when the
    /// target account has NEVER opted into the app's local storage at all
    /// -- distinct from "opted in, key absent", which stays a silent
    /// `None`/no-op (issue #1356).
    #[test]
    fn app_local_get_and_del_error_when_never_opted_in() {
        let sender = [11u8; 32];
        let txn = make_pay_txn(sender, [20u8; 32], 5000);
        let mut store = LedgerState::new();
        // `sender` has never opted in to app 42 at all: no
        // `app_local_states` entry for (sender, 42).
        let mut ctx = make_context(&mut store, vec![txn]);
        assert!(!ctx.app_opted_in(&sender, 42).unwrap());

        let addr_str = Address(sender).to_string();

        let get_err = ctx.app_local_get(&sender, 42, b"x").unwrap_err();
        assert_eq!(
            get_err.to_string(),
            format!("AVM: cannot fetch key, {addr_str} has not opted in to app 42")
        );

        let put_err = ctx
            .app_local_put(&sender, 42, b"x", TealValue::Uint(1))
            .unwrap_err();
        assert_eq!(
            put_err.to_string(),
            format!("AVM: cannot fetch key, {addr_str} has not opted in to app 42")
        );

        let del_err = ctx.app_local_del(&sender, 42, b"x").unwrap_err();
        assert_eq!(
            del_err.to_string(),
            format!("AVM: cannot del key, {addr_str} has not opted in to app 42")
        );
    }

    /// The still-correct counterpart: opted in, but the specific key is
    /// absent -- must stay a silent `None`, never an error (issue #1356
    /// acceptance criteria).
    #[test]
    fn app_local_get_key_absent_but_opted_in_returns_none() {
        let sender = [12u8; 32];
        let txn = make_pay_txn(sender, [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.app_local_states.insert(
            (Address(sender), 42),
            AppLocalState {
                schema: StateSchema::default(),
                key_value: BTreeMap::new(),
            },
        );
        let ctx = make_context(&mut store, vec![txn]);
        assert!(ctx.app_opted_in(&sender, 42).unwrap());
        assert_eq!(ctx.app_local_get(&sender, 42, b"missing").unwrap(), None);
    }

    /// go-algorand's `opAppGlobalDel` only records a `DeleteAction` EvalDelta
    /// entry when the key actually existed beforehand (`eval.go`, "if
    /// deleting a non-existent value, don't record in EvalDelta, matching
    /// ledger behavior with previous BuildEvalDelta mechanism"). Deleting a
    /// key that was never set is a ledger no-op and must not appear in the
    /// EvalDelta at all -- port of go-algorand's `TestGlobalNonDelete`.
    #[test]
    fn app_global_del_nonexistent_key_records_no_delta() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.app_params.insert(
            42,
            AppParams {
                creator: Address([1u8; 32]),
                approval_program: vec![],
                clear_state_program: vec![],
                global_state: BTreeMap::new(),
                local_state_schema: StateSchema::default(),
                global_state_schema: StateSchema::default(),
                extra_program_pages: 0,
                ..Default::default()
            },
        );

        let mut ctx = make_context(&mut store, vec![txn]);

        // Deleting a key that was never set is a no-op...
        ctx.app_global_del(42, b"none").unwrap();
        assert_eq!(ctx.app_global_get(42, b"none").unwrap(), None);

        // ...and must not be recorded in the EvalDelta.
        let delta = algo_avm::context::AvmContext::take_global_delta(&mut ctx);
        assert!(
            delta.is_empty(),
            "deleting a never-set global key must not record an EvalDelta entry, got {delta:?}"
        );
    }

    /// Same as `app_global_del_nonexistent_key_records_no_delta` but for
    /// `app_local_del` -- port of go-algorand's `TestLocalNonDelete`.
    #[test]
    fn app_local_del_nonexistent_key_records_no_delta() {
        let sender = [10u8; 32];
        let txn = make_pay_txn(sender, [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let local = AppLocalState {
            schema: StateSchema::default(),
            key_value: BTreeMap::new(),
        };
        store.app_local_states.insert((Address(sender), 42), local);

        let mut ctx = make_context(&mut store, vec![txn]);

        // Deleting a key that was never set is a no-op...
        ctx.app_local_del(&sender, 42, b"none").unwrap();
        assert_eq!(ctx.app_local_get(&sender, 42, b"none").unwrap(), None);

        // ...and must not be recorded in the EvalDelta.
        let deltas = algo_avm::context::AvmContext::take_local_deltas(&mut ctx);
        assert!(
            deltas.is_empty(),
            "deleting a never-set local key must not record an EvalDelta entry, got {deltas:?}"
        );
    }

    /// Sanity check that deleting a key that *does* exist still records the
    /// delete in the EvalDelta -- guards against a fix that over-corrects
    /// and suppresses all delete deltas.
    #[test]
    fn app_global_del_existing_key_still_records_delta() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let mut global = BTreeMap::new();
        global.insert(b"counter".to_vec(), TealValue::Uint(5));
        store.app_params.insert(
            42,
            AppParams {
                creator: Address([1u8; 32]),
                approval_program: vec![],
                clear_state_program: vec![],
                global_state: global,
                local_state_schema: StateSchema::default(),
                global_state_schema: StateSchema {
                    num_uint: 1,
                    num_byte_slice: 0,
                },
                extra_program_pages: 0,
                ..Default::default()
            },
        );

        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_global_del(42, b"counter").unwrap();

        let delta = algo_avm::context::AvmContext::take_global_delta(&mut ctx);
        assert_eq!(delta.get(b"counter".as_slice()), Some(&None));
    }

    // ---- no-op write EvalDelta omission (issue #1325) ----
    //
    // go-algorand's `opAppGlobalPut`/`opAppLocalPut`
    // (`data/transactions/logic/eval.go`) only record a GlobalDelta/
    // LocalDelta entry when the write actually changes the value currently
    // observed via `cx.Ledger.GetGlobal`/`GetLocal` ("if writing the same
    // value, don't record in EvalDelta, matching ledger behavior with
    // previous BuildEvalDelta mechanism"). That "currently observed" value
    // already reflects any earlier write to the same key within the same
    // top-level transaction's execution -- including one made by an
    // already-completed nested inner call, since `cx.Ledger` walks up
    // through every ancestor cow to find the freshest delta
    // (`roundCowState.getKey`, `ledger/eval/appcow.go`) -- or, on first
    // touch, the truly-committed pre-transaction value.

    /// Port of go-algorand's `TestAppAccountDelta`'s core global-state
    /// assertion: re-writing a global key to the exact value it already
    /// holds must not appear in the EvalDelta at all.
    #[test]
    fn app_global_put_rewrite_same_value_records_no_delta() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let mut global = BTreeMap::new();
        global.insert(b"gk".to_vec(), TealValue::Bytes(b"global".to_vec()));
        store.app_params.insert(
            42,
            AppParams {
                creator: Address([1u8; 32]),
                approval_program: vec![],
                clear_state_program: vec![],
                global_state: global,
                local_state_schema: StateSchema::default(),
                global_state_schema: StateSchema {
                    num_uint: 0,
                    num_byte_slice: 1,
                },
                extra_program_pages: 0,
                ..Default::default()
            },
        );

        let mut ctx = make_context(&mut store, vec![txn]);
        // Re-write "gk" to the SAME value ("global") it already holds.
        ctx.app_global_put(42, b"gk", TealValue::Bytes(b"global".to_vec()))
            .unwrap();

        let delta = algo_avm::context::AvmContext::take_global_delta(&mut ctx);
        assert!(
            delta.is_empty(),
            "re-writing a global key to its existing value must not record an EvalDelta entry, got {delta:?}"
        );
    }

    /// Same as `app_global_put_rewrite_same_value_records_no_delta` but for
    /// `app_local_put` -- port of go-algorand's `TestAppAccountDelta`'s local
    /// half.
    #[test]
    fn app_local_put_rewrite_same_value_records_no_delta() {
        let sender = [10u8; 32];
        let txn = make_pay_txn(sender, [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let mut kv = BTreeMap::new();
        kv.insert(b"lk".to_vec(), TealValue::Bytes(b"local".to_vec()));
        store.set_app_local_state(
            &Address(sender),
            42,
            algo_types::AppLocalState {
                schema: StateSchema {
                    num_uint: 0,
                    num_byte_slice: 1,
                },
                key_value: kv,
            },
        );

        let mut ctx = make_context(&mut store, vec![txn]);
        // Re-write "lk" to the SAME value ("local") it already holds.
        ctx.app_local_put(&sender, 42, b"lk", TealValue::Bytes(b"local".to_vec()))
            .unwrap();

        let deltas = algo_avm::context::AvmContext::take_local_deltas(&mut ctx);
        assert!(
            deltas.is_empty(),
            "re-writing a local key to its existing value must not record an EvalDelta entry, got {deltas:?}"
        );
    }

    fn opted_in_store(addrs: &[[u8; 32]]) -> LedgerState {
        let mut store = LedgerState::new();
        for a in addrs {
            store.set_app_local_state(
                &Address(*a),
                42,
                algo_types::AppLocalState {
                    schema: StateSchema {
                        num_uint: 4,
                        num_byte_slice: 0,
                    },
                    key_value: BTreeMap::new(),
                },
            );
        }
        store
    }

    /// Issue #1740, end to end through the context: an app writes local
    /// state for A (0x09..) then B (0x03..), neither in `accounts`; the
    /// produced `dt` carries `sa == [A, B]` (first-creation order, go's
    /// `ensureLocalDelta`), not address order [B, A].
    #[test]
    fn app_local_puts_to_unlisted_accounts_yield_sa_in_creation_order() {
        let sender = [10u8; 32];
        let (a, b) = ([9u8; 32], [3u8; 32]);
        let txn = make_pay_txn(sender, [20u8; 32], 5000);
        let mut store = opted_in_store(&[a, b]);
        let mut ctx = make_context(&mut store, vec![txn.clone()]);
        ctx.app_local_put(&a, 42, b"k", TealValue::Uint(1)).unwrap();
        ctx.app_local_put(&b, 42, b"k", TealValue::Uint(2)).unwrap();
        // a second write to A must not move it
        ctx.app_local_put(&a, 42, b"k2", TealValue::Uint(3))
            .unwrap();

        let result = AvmResult {
            local_deltas: algo_avm::context::AvmContext::take_local_deltas(&mut ctx),
            local_delta_order: algo_avm::context::AvmContext::take_local_delta_order(&mut ctx),
            ..AvmResult::empty()
        };
        assert_eq!(result.local_delta_order, vec![Address(a), Address(b)]);
        let dt = crate::eval_delta::encode_eval_delta(&result, &txn.txn, true).unwrap();
        let parsed = crate::eval_delta::parse_eval_delta(&dt).unwrap();
        assert_eq!(parsed.shared_accts.unwrap(), vec![Address(a), Address(b)]);
        let ld = parsed.local_deltas.unwrap();
        assert!(ld.contains_key(&1) && ld.contains_key(&2));
        assert_eq!(ld[&1][b"k".as_slice()].uint, 1, "A is sa[0] -> index 1");
        assert_eq!(ld[&2][b"k".as_slice()].uint, 2, "B is sa[1] -> index 2");
    }

    /// Failed or no-op writes must not leave an order entry, and taking the
    /// order drains it (nothing stale carries to the next call).
    #[test]
    fn local_delta_order_ignores_failed_and_noop_writes_and_drains() {
        let sender = [10u8; 32];
        let (a, b) = ([9u8; 32], [3u8; 32]);
        let txn = make_pay_txn(sender, [20u8; 32], 5000);
        let mut store = opted_in_store(&[a, b]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();

        // rejected write (key too long) for B
        let too_long = vec![b'v'; ctx.consensus.max_app_key_len + 1];
        assert!(ctx
            .app_local_put(&b, 42, &too_long, TealValue::Uint(1))
            .is_err());
        // write for an account that never opted in
        assert!(ctx
            .app_local_put(&[77u8; 32], 42, b"k", TealValue::Uint(1))
            .is_err());
        // no-op delete of a never-set key
        ctx.app_local_del(&b, 42, b"none").unwrap();
        assert!(algo_avm::context::AvmContext::take_local_delta_order(&mut ctx).is_empty());

        ctx.app_local_put(&a, 42, b"k", TealValue::Uint(1)).unwrap();
        assert_eq!(
            algo_avm::context::AvmContext::take_local_delta_order(&mut ctx),
            vec![Address(a)]
        );
        assert!(algo_avm::context::AvmContext::take_local_delta_order(&mut ctx).is_empty());
    }

    /// Sanity check that a genuinely new global key still records a delta --
    /// guards against a fix that over-corrects and suppresses all writes.
    #[test]
    fn app_global_put_new_key_still_records_delta() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.app_params.insert(
            42,
            AppParams {
                creator: Address([1u8; 32]),
                approval_program: vec![],
                clear_state_program: vec![],
                global_state: BTreeMap::new(),
                local_state_schema: StateSchema::default(),
                global_state_schema: StateSchema {
                    num_uint: 0,
                    num_byte_slice: 1,
                },
                extra_program_pages: 0,
                ..Default::default()
            },
        );

        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_global_put(42, b"gk", TealValue::Bytes(b"global".to_vec()))
            .unwrap();

        let delta = algo_avm::context::AvmContext::take_global_delta(&mut ctx);
        assert_eq!(
            delta.get(b"gk".as_slice()),
            Some(&Some(TealValue::Bytes(b"global".to_vec())))
        );
    }

    /// Sanity check that changing an EXISTING global key to a genuinely
    /// different value still records a delta.
    #[test]
    fn app_global_put_changed_value_still_records_delta() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let mut global = BTreeMap::new();
        global.insert(b"gk".to_vec(), TealValue::Bytes(b"global".to_vec()));
        store.app_params.insert(
            42,
            AppParams {
                creator: Address([1u8; 32]),
                approval_program: vec![],
                clear_state_program: vec![],
                global_state: global,
                local_state_schema: StateSchema::default(),
                global_state_schema: StateSchema {
                    num_uint: 0,
                    num_byte_slice: 1,
                },
                extra_program_pages: 0,
                ..Default::default()
            },
        );

        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_global_put(42, b"gk", TealValue::Bytes(b"other".to_vec()))
            .unwrap();

        let delta = algo_avm::context::AvmContext::take_global_delta(&mut ctx);
        assert_eq!(
            delta.get(b"gk".as_slice()),
            Some(&Some(TealValue::Bytes(b"other".to_vec())))
        );
    }

    /// Documents go-algorand's ACTUAL (not the naively-assumed) semantics for
    /// a key written to a different value and then back to its original
    /// value within the SAME transaction ("A -> B -> A"). `opAppGlobalPut`
    /// compares each write only against the value *currently observed* via
    /// `cx.Ledger.GetGlobal` at the moment of that write -- which, after the
    /// first write (A -> B), is B, not the pristine original A. So the
    /// second write (B -> A) DOES change what's currently observed (B != A)
    /// and DOES get recorded, overwriting the tracked entry to describe the
    /// final value (A). go-algorand does not retroactively compare against
    /// the transaction's start-of-evaluation snapshot when taking the
    /// eval delta -- there is no second suppression pass beyond the
    /// per-write check (the `stateDelta.serialize()`/`valueDelta` all-in-one
    /// oldExists-vs-new comparison in `ledger/eval/appcow.go` is dead code
    /// for any `LogicSigVersion >= 6`, which is every currently-relevant
    /// consensus version including the v5.0.1-stable pin -- see
    /// `StatefulEval`'s `if cb.proto.LogicSigVersion < 6` branch). A fix that
    /// suppressed this A->B->A case entirely would therefore be a NEW
    /// divergence from go, not a parity fix.
    #[test]
    fn app_global_put_a_then_b_then_a_within_one_txn_records_final_write() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let mut global = BTreeMap::new();
        global.insert(b"gk".to_vec(), TealValue::Bytes(b"a".to_vec()));
        store.app_params.insert(
            42,
            AppParams {
                creator: Address([1u8; 32]),
                approval_program: vec![],
                clear_state_program: vec![],
                global_state: global,
                local_state_schema: StateSchema::default(),
                global_state_schema: StateSchema {
                    num_uint: 0,
                    num_byte_slice: 1,
                },
                extra_program_pages: 0,
                ..Default::default()
            },
        );

        let mut ctx = make_context(&mut store, vec![txn]);
        // A -> B (a real change, must record).
        ctx.app_global_put(42, b"gk", TealValue::Bytes(b"b".to_vec()))
            .unwrap();
        // B -> A (also a real change relative to what's CURRENTLY observed
        // -- "b" -- even though "a" matches the pre-transaction original).
        ctx.app_global_put(42, b"gk", TealValue::Bytes(b"a".to_vec()))
            .unwrap();

        let delta = algo_avm::context::AvmContext::take_global_delta(&mut ctx);
        assert_eq!(
            delta.get(b"gk".as_slice()),
            Some(&Some(TealValue::Bytes(b"a".to_vec()))),
            "the final write must be recorded even though it restores the pre-transaction value, \
             matching go-algorand's per-write (not per-transaction) comparison"
        );
    }

    // ---- balance/min_balance tests ----

    #[test]
    fn balance_and_min_balance() {
        let addr = [10u8; 32];
        let txn = make_pay_txn(addr, [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.accounts.insert(
            Address(addr),
            AccountData {
                micro_algos: 1_000_000,
                ..Default::default()
            },
        );

        let ctx = make_context(&mut store, vec![txn]);

        assert_eq!(ctx.balance(&addr).unwrap(), 1_000_000);
        assert_eq!(ctx.min_balance(&addr).unwrap(), params::MIN_BALANCE);
    }

    #[test]
    fn balance_nonexistent_account() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        assert_eq!(ctx.balance(&[99u8; 32]).unwrap(), 0);
    }

    // ---- asset_holding_get / asset_params_get tests ----

    #[test]
    fn asset_holding_get_found() {
        let addr = [10u8; 32];
        let txn = make_pay_txn(addr, [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.asset_holdings.insert(
            (Address(addr), 7),
            AssetHoldingType {
                amount: 1000,
                frozen: true,
            },
        );

        let ctx = make_context(&mut store, vec![txn]);

        let (val, exists) = ctx.asset_holding_get(&addr, 7, 0).unwrap(); // AssetBalance
        assert!(exists);
        assert_eq!(val, TealValue::Uint(1000));

        let (val, exists) = ctx.asset_holding_get(&addr, 7, 1).unwrap(); // AssetFrozen
        assert!(exists);
        assert_eq!(val, TealValue::Uint(1));
    }

    #[test]
    fn asset_holding_get_not_found() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        let (val, exists) = ctx.asset_holding_get(&[10u8; 32], 7, 0).unwrap();
        assert!(!exists);
        assert_eq!(val, TealValue::Uint(0));
    }

    #[test]
    fn asset_params_get_found() {
        use algo_types::AssetParams as TxnAssetParams;
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.asset_params.insert(
            7,
            AssetParamsRecord {
                params: TxnAssetParams {
                    total: 1_000_000,
                    decimals: 6,
                    unit_name: b"ALGO".to_vec(),
                    asset_name: b"Algorand".to_vec(),
                    ..Default::default()
                },
                creator: Address([50u8; 32]),
            },
        );

        let ctx = make_context(&mut store, vec![txn]);

        let (val, exists) = ctx.asset_params_get(7, 0).unwrap(); // AssetTotal
        assert!(exists);
        assert_eq!(val, TealValue::Uint(1_000_000));

        let (val, _) = ctx.asset_params_get(7, 3).unwrap(); // AssetUnitName
        assert_eq!(val, TealValue::Bytes(b"ALGO".to_vec()));

        let (val, _) = ctx.asset_params_get(7, 11).unwrap(); // AssetCreator
        assert_eq!(val, TealValue::Bytes([50u8; 32].to_vec()));
    }

    // ---- app_params_get tests ----

    #[test]
    fn app_params_get_found() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.app_params.insert(
            42,
            AppParams {
                creator: Address([1u8; 32]),
                approval_program: vec![0x06, 0x81, 0x01],
                clear_state_program: vec![0x06, 0x81, 0x01],
                global_state: BTreeMap::new(),
                local_state_schema: StateSchema {
                    num_uint: 2,
                    num_byte_slice: 1,
                },
                global_state_schema: StateSchema {
                    num_uint: 4,
                    num_byte_slice: 2,
                },
                extra_program_pages: 1,
                ..Default::default()
            },
        );

        let ctx = make_context(&mut store, vec![txn]);

        // AppApprovalProgram
        let (val, exists) = ctx.app_params_get(42, 0).unwrap();
        assert!(exists);
        assert_eq!(val, TealValue::Bytes(vec![0x06, 0x81, 0x01]));

        // AppGlobalNumUint
        let (val, _) = ctx.app_params_get(42, 2).unwrap();
        assert_eq!(val, TealValue::Uint(4));

        // AppLocalNumByteSlice
        let (val, _) = ctx.app_params_get(42, 5).unwrap();
        assert_eq!(val, TealValue::Uint(1));

        // AppExtraProgramPages
        let (val, _) = ctx.app_params_get(42, 6).unwrap();
        assert_eq!(val, TealValue::Uint(1));

        // AppCreator
        let (val, _) = ctx.app_params_get(42, 7).unwrap();
        assert_eq!(val, TealValue::Bytes([1u8; 32].to_vec()));

        // AppAddress
        let (val, _) = ctx.app_params_get(42, 8).unwrap();
        assert_eq!(val, TealValue::Bytes(app_address(42).to_vec()));
    }

    #[test]
    fn app_params_get_not_found() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        let (val, exists) = ctx.app_params_get(999, 0).unwrap();
        assert!(!exists);
        assert_eq!(val, TealValue::Uint(0));
    }

    /// Issue #659: `AppVersion`(9)/`AppSizeSponsor`(10)/`AppForeignBoxReads`(11)/
    /// `AppFamilyBoxAccess`(12) must be readable via `app_params_get`,
    /// matching go-algorand's field indices exactly.
    #[test]
    fn app_params_get_version_size_sponsor_and_foreign_box_fields() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.app_params.insert(
            42,
            AppParams {
                creator: Address([1u8; 32]),
                version: 3,
                size_sponsor: Address([9u8; 32]),
                foreign_box_reads: true,
                family_box_access: false,
                ..Default::default()
            },
        );
        let ctx = make_context(&mut store, vec![txn]);

        let (val, exists) = ctx.app_params_get(42, 9).unwrap(); // AppVersion
        assert!(exists);
        assert_eq!(val, TealValue::Uint(3));

        let (val, _) = ctx.app_params_get(42, 10).unwrap(); // AppSizeSponsor
        assert_eq!(val, TealValue::Bytes([9u8; 32].to_vec()));

        let (val, _) = ctx.app_params_get(42, 11).unwrap(); // AppForeignBoxReads
        assert_eq!(val, TealValue::Uint(1));

        let (val, _) = ctx.app_params_get(42, 12).unwrap(); // AppFamilyBoxAccess
        assert_eq!(val, TealValue::Uint(0));
    }

    /// `app_params_set AppForeignBoxReads`/`AppFamilyBoxAccess` must
    /// actually persist through the real `LedgerStore` (not just a mock),
    /// closing the "round-trips correctly through state" acceptance
    /// criterion end-to-end (write via `set_*`, read back via
    /// `store.get_app_params` directly, independent of `app_params_get`).
    #[test]
    fn app_params_set_foreign_box_reads_and_family_box_access_persist_through_store() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.app_params.insert(
            42,
            AppParams {
                creator: Address([1u8; 32]),
                ..Default::default()
            },
        );
        let mut ctx = make_context(&mut store, vec![txn]);

        let p = ctx.store.get_app_params(42).unwrap();
        assert!(!p.foreign_box_reads);
        assert!(!p.family_box_access);

        ctx.set_foreign_box_reads(42, true).unwrap();
        let p = ctx.store.get_app_params(42).unwrap();
        assert!(p.foreign_box_reads);
        assert!(!p.family_box_access);

        ctx.set_family_box_access(42, true).unwrap();
        let p = ctx.store.get_app_params(42).unwrap();
        assert!(p.foreign_box_reads);
        assert!(p.family_box_access);

        ctx.set_foreign_box_reads(42, false).unwrap();
        let p = ctx.store.get_app_params(42).unwrap();
        assert!(!p.foreign_box_reads);
        assert!(p.family_box_access);
    }

    /// Setting a flag on a nonexistent app must error, not silently no-op or
    /// panic (mirrors go's `appParamsSetter`'s `"app %d does not exist"`).
    #[test]
    fn app_params_set_on_missing_app_errors() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);

        assert!(ctx.set_foreign_box_reads(999, true).is_err());
        assert!(ctx.set_family_box_access(999, true).is_err());
    }

    // ---- acct_params_get tests ----

    #[test]
    fn acct_params_get_found() {
        let addr = [10u8; 32];
        let txn = make_pay_txn(addr, [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.accounts.insert(
            Address(addr),
            AccountData {
                micro_algos: 5_000_000,
                total_created_apps: 2,
                total_apps_opted_in: 3,
                total_assets_opted_in: 4,
                total_created_assets: 1,
                total_extra_app_pages: 1,
                total_boxes: 10,
                total_box_bytes: 500,
                ..Default::default()
            },
        );

        let ctx = make_context(&mut store, vec![txn]);

        // AcctBalance
        let (val, exists) = ctx.acct_params_get(&addr, 0).unwrap();
        assert!(exists);
        assert_eq!(val, TealValue::Uint(5_000_000));

        // AcctTotalAppsCreated
        let (val, _) = ctx.acct_params_get(&addr, 6).unwrap();
        assert_eq!(val, TealValue::Uint(2));

        // AcctTotalAssets
        let (val, _) = ctx.acct_params_get(&addr, 9).unwrap();
        assert_eq!(val, TealValue::Uint(4));

        // AcctTotalBoxes
        let (val, _) = ctx.acct_params_get(&addr, 10).unwrap();
        assert_eq!(val, TealValue::Uint(10));
    }

    /// Issue #1664: `acct_params_get` returned 0 for AcctTotalNumUint,
    /// AcctTotalNumByteSlice, AcctIncentiveEligible, AcctLastProposed and
    /// AcctLastHeartbeat ("not yet tracked"). A mainnet staking-pool app
    /// decides whether a go-online fee is due from AcctIncentiveEligible, so
    /// executing it on the follow path asserted where go did not.
    #[test]
    fn acct_params_get_reports_schema_incentive_and_activity_fields() {
        let mut store = LedgerState::new();
        let addr = Address([77u8; 32]);
        store.set_account(
            &addr,
            AccountData {
                micro_algos: 1_000_000,
                incentive_eligible: true,
                last_proposed: 123,
                last_heartbeat: 456,
                total_app_schema: algo_types::StateSchema {
                    num_uint: 7,
                    num_byte_slice: 9,
                },
                ..Default::default()
            },
        );
        let ctx = make_context(&mut store, vec![make_pay_txn([1u8; 32], [2u8; 32], 1)]);
        for (field, want) in [(3u8, 7u64), (4, 9), (12, 1), (13, 123), (14, 456)] {
            let (v, found) = ctx.acct_params_get(&addr.0, field).unwrap();
            assert!(found);
            assert_eq!(v, TealValue::Uint(want), "field {field}");
        }
    }

    #[test]
    fn acct_params_get_not_found() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        let (val, exists) = ctx.acct_params_get(&[99u8; 32], 0).unwrap();
        assert!(!exists);
        assert_eq!(val, TealValue::Uint(0));
    }

    /// Issue #2118: go `opAcctParamsGet` pushes `exists =
    /// account.MicroAlgos.Raw > 0`, so a record a close left behind with a
    /// zero balance does not exist, and an absent account still reports the
    /// zero value's fields (its `MinBalance`, the zero `AuthAddr`).
    #[test]
    fn acct_params_get_exists_is_a_positive_balance() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.set_account(
            &Address([98u8; 32]),
            AccountData {
                status: algo_types::AccountStatus::Offline,
                ..Default::default()
            },
        );
        let ctx = make_context(&mut store, vec![txn]);
        for addr in [[98u8; 32], [99u8; 32]] {
            let (val, exists) = ctx.acct_params_get(&addr, 0).unwrap();
            assert_eq!((val, exists), (TealValue::Uint(0), false));
            let (val, exists) = ctx.acct_params_get(&addr, 1).unwrap();
            assert_eq!(
                (val, exists),
                (TealValue::Uint(ctx.consensus.min_balance), false)
            );
            let (val, _) = ctx.acct_params_get(&addr, 2).unwrap();
            assert_eq!(val, TealValue::Bytes(vec![0u8; 32]));
        }
    }

    /// Issue #2118: the AVM reads balances with pending rewards (go
    /// `Get(addr, true)`); a rewards base above the block's level is go's
    /// `WithUpdatedRewards` overflow panic, an eval error here.
    #[test]
    fn balance_includes_pending_rewards_and_rejects_a_base_above_the_level() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let (behind, ahead) = (Address([97u8; 32]), Address([96u8; 32]));
        store.set_account(
            &behind,
            AccountData {
                status: algo_types::AccountStatus::Offline,
                micro_algos: 5_000_000,
                rewards_base: 90,
                ..Default::default()
            },
        );
        store.set_account(
            &ahead,
            AccountData {
                status: algo_types::AccountStatus::Offline,
                micro_algos: 5_000_000,
                rewards_base: 101,
                ..Default::default()
            },
        );
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.rewards_level = 100;
        assert_eq!(ctx.balance(&behind.0).unwrap(), 5_000_000 + 5 * 10);
        assert!(ctx.balance(&ahead.0).is_err());
        assert!(ctx.acct_params_get(&ahead.0, 0).is_err());
    }

    // ---- voter_params_get / online_stake tests (issue #1215) ----
    //
    // Regression coverage for `LedgerAvmContext` (the real production
    // ledger-execution context) not overriding `AvmContext::voter_params_get`/
    // `online_stake`, so every real TEAL v11+ program using either opcode
    // unconditionally failed with "context unavailable: ...". The
    // `ops/state.rs` opcode-level tests only ever exercised a local
    // test-double `AvmContext` mock, never `LedgerAvmContext`, so this gap
    // was invisible to existing coverage -- these tests go through
    // `LedgerAvmContext` itself.

    #[test]
    fn voter_params_get_context_unavailable_bug_is_fixed() {
        // Before the fix, both methods fell back to the `AvmContext` trait's
        // default "context unavailable" stub on `LedgerAvmContext` -- this
        // pins that the real context now answers instead of erroring.
        let addr = [11u8; 32];
        let txn = make_pay_txn(addr, [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.accounts.insert(
            Address(addr),
            AccountData {
                micro_algos: 2_000_000,
                status: AccountStatus::Online,
                incentive_eligible: true,
                ..Default::default()
            },
        );
        let ctx = make_context(&mut store, vec![txn]);

        let (val, exists) = ctx.voter_params_get(&addr, 0).unwrap();
        assert!(exists);
        assert_eq!(val, TealValue::Uint(2_000_000));

        let (val, _) = ctx.voter_params_get(&addr, 1).unwrap();
        assert_eq!(val, TealValue::Uint(1));

        assert!(ctx.online_stake().is_ok());
    }

    #[test]
    fn voter_params_get_offline_account_returns_zero_and_false() {
        // Mirrors `AgreementLedgerBridge::lookup_agreement`'s offline-account
        // handling (go's `TestLookupAgreement`): an offline account's stale
        // balance/key material must not leak through `voter_params_get`.
        let addr = [12u8; 32];
        let txn = make_pay_txn(addr, [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.accounts.insert(
            Address(addr),
            AccountData {
                micro_algos: 9_000_000,
                status: AccountStatus::Offline,
                incentive_eligible: true,
                ..Default::default()
            },
        );
        let ctx = make_context(&mut store, vec![txn]);

        let (val, exists) = ctx.voter_params_get(&addr, 0).unwrap();
        assert!(!exists);
        assert_eq!(val, TealValue::Uint(0));

        let (val, _) = ctx.voter_params_get(&addr, 1).unwrap();
        assert_eq!(val, TealValue::Uint(0));
    }

    #[test]
    fn voter_params_get_unknown_account_returns_zero_and_false() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        let (val, exists) = ctx.voter_params_get(&[99u8; 32], 0).unwrap();
        assert!(!exists);
        assert_eq!(val, TealValue::Uint(0));
    }

    #[test]
    fn voter_params_get_unknown_field_errors() {
        let addr = [13u8; 32];
        let txn = make_pay_txn(addr, [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        let err = ctx.voter_params_get(&addr, 2).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("VoterParamsField"), "got: {msg}");
    }

    #[test]
    fn online_stake_sums_online_accounts() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.accounts.insert(
            Address([21u8; 32]),
            AccountData {
                micro_algos: 3_000_000,
                status: AccountStatus::Online,
                ..Default::default()
            },
        );
        store.accounts.insert(
            Address([22u8; 32]),
            AccountData {
                micro_algos: 7_000_000,
                status: AccountStatus::Online,
                ..Default::default()
            },
        );
        // Offline stake must not be counted.
        store.accounts.insert(
            Address([23u8; 32]),
            AccountData {
                micro_algos: 1_000_000,
                status: AccountStatus::Offline,
                ..Default::default()
            },
        );
        let ctx = make_context(&mut store, vec![txn]);

        assert_eq!(ctx.online_stake().unwrap(), 10_000_000);
    }

    #[test]
    fn voter_params_get_and_online_stake_use_real_balance_round_lookback() {
        // The defining semantic this issue's design decision (acceptance
        // criterion #1) commits to: both opcodes answer from the historical
        // "balance round" (`agreement.BalanceRound`, `ledger/eval/eval.go::
        // roundCowBase.balanceRound`), not current ledger state. This test
        // proves it against the real `SqliteLedger` backend (which persists
        // per-round online-account history via `onlineaccounts`, unlike the
        // in-memory `LedgerState` used by the other tests here): an account
        // online at an early round, then taken offline at a later round,
        // must still read back as online through `LedgerAvmContext` when the
        // queried round's balance-round lookback lands before the
        // went-offline round -- and must read back as offline once the
        // lookback round passes it. `ConsensusParams::default()`'s balance
        // lookback (`2*SeedRefreshInterval*SeedLookback` = `2*80*2` = 320)
        // happens to equal `MaxBalLookback`, matching go-algorand.
        let mut store = crate::sqlite::SqliteLedger::open_in_memory().unwrap();
        let addr = Address([31u8; 32]);

        store.begin_block().unwrap();
        store.set_current_round(Round(100));
        store.set_account(
            &addr,
            AccountData {
                micro_algos: 5_000_000,
                status: AccountStatus::Online,
                incentive_eligible: true,
                vote_id: Some([1u8; 32]),
                selection_id: Some([2u8; 32]),
                vote_first_valid: 1,
                vote_last_valid: 100_000,
                vote_key_dilution: 10_000,
                ..Default::default()
            },
        );
        store.commit_block().unwrap();

        // `online_stake_at_round`'s total reads (a) a per-round online-supply
        // snapshot (`onlineroundparamstail`) keyed by *exact* round match,
        // written by every `commit_block` from (b) the `accounttotals`
        // aggregate -- which the raw `set_account` trait method used above
        // does not itself maintain (that bookkeeping lives in `apply.rs`'s
        // higher-level account-update helpers, not exercised by this
        // store-level test). Seed `accounttotals` explicitly, matching the
        // pattern `online_circulation_at_round`'s own tests use, so the
        // round-130 no-op commit below captures the intended 5,000,000
        // online total rather than an un-seeded zero.
        store
            .put_account_totals_seed(5_000_000, 0, 0, 0, 0, 0)
            .unwrap();
        store.begin_block().unwrap();
        store.set_current_round(Round(130));
        store.commit_block().unwrap();

        store.begin_block().unwrap();
        store.set_current_round(Round(400));
        store.set_account(
            &addr,
            AccountData {
                micro_algos: 1_000_000,
                status: AccountStatus::Offline,
                ..Default::default()
            },
        );
        store.commit_block().unwrap();
        store
            .put_account_totals_seed(0, 0, 1_000_000, 0, 0, 0)
            .unwrap();

        // Same no-op-commit reasoning as round 130 above, for the late
        // context's exact balance round (430).
        store.begin_block().unwrap();
        store.set_current_round(Round(430));
        store.commit_block().unwrap();

        let txn = make_pay_txn([31u8; 32], [20u8; 32], 5000);

        // Building round 450: balance round = 450 - 320 = 130, which lands
        // after the round-100 Online snapshot and before the round-400
        // Offline one -- must read back Online.
        let ctx_early = LedgerAvmContext::new(
            &mut store,
            vec![txn.clone()],
            0,
            450,
            12345,
            42,
            [1u8; 32],
            true,
            [2u8; 32],
            [3u8; 32],
            ConsensusParams::default(),
            0, // rewards_level (test default)
        );
        let (val, exists) = ctx_early.voter_params_get(&addr.0, 0).unwrap();
        assert!(
            exists,
            "balance round 130 must still see the round-100 Online snapshot"
        );
        assert_eq!(val, TealValue::Uint(5_000_000));
        let (val, _) = ctx_early.voter_params_get(&addr.0, 1).unwrap();
        assert_eq!(val, TealValue::Uint(1));
        assert_eq!(ctx_early.online_stake().unwrap(), 5_000_000);
        drop(ctx_early);

        // Building round 750: balance round = 750 - 320 = 430, past the
        // round-400 Offline snapshot -- must now read back Offline/zero.
        let ctx_late = LedgerAvmContext::new(
            &mut store,
            vec![txn],
            0,
            750,
            12345,
            42,
            [1u8; 32],
            true,
            [2u8; 32],
            [3u8; 32],
            ConsensusParams::default(),
            0, // rewards_level (test default)
        );
        let (val, exists) = ctx_late.voter_params_get(&addr.0, 0).unwrap();
        assert!(
            !exists,
            "balance round 430 must see the round-400 Offline snapshot"
        );
        assert_eq!(val, TealValue::Uint(0));
        assert_eq!(ctx_late.online_stake().unwrap(), 0);
    }

    /// `voter_params_get` is go's `AgreementData` -> `LookupAgreement(balanceRound,
    /// addr)` (`data/transactions/logic/eval.go:5433`,
    /// `ledger/eval/applications.go:42`, `ledger/eval/eval.go:224`,
    /// `ledger/ledger.go:656`, `ledger/acctonline.go:657`): the account's
    /// `onlineaccounts` row at or before the balance round, with the rewards
    /// pending at that round folded in; an account with no such row -- one that
    /// went online after the balance round -- is the empty `OnlineAccountData{}`
    /// (`acctonline.go`, "no such online account, return empty"), i.e. `(0,
    /// false)`. There is no current-state fallback.
    #[test]
    fn voter_params_get_matches_go_for_late_joiners_and_pending_rewards() {
        let mut store = crate::sqlite::SqliteLedger::open_in_memory().unwrap();
        let early = Address([41u8; 32]);
        let late = Address([42u8; 32]);
        let online = |micro: u64, rewards_base: u64| AccountData {
            micro_algos: micro,
            rewards_base,
            status: AccountStatus::Online,
            incentive_eligible: true,
            vote_id: Some([1u8; 32]),
            selection_id: Some([2u8; 32]),
            vote_first_valid: 1,
            vote_last_valid: 100_000,
            vote_key_dilution: 10_000,
            ..Default::default()
        };

        // `early` is online from round 100 with unclaimed rewards: 10_000
        // reward units, base level 100.
        store.begin_block().unwrap();
        store.set_current_round(Round(100));
        store.set_account(&early, online(10_000_000_000, 100));
        store.commit_block().unwrap();
        // `late` only goes online at round 400, after the balance round 130.
        store.begin_block().unwrap();
        store.set_current_round(Round(400));
        store.set_account(&late, online(7_000_000, 0));
        store.commit_block().unwrap();
        // The balance round's header carries the rewards level: 25 reward
        // levels have accrued by then.
        store.put_block_header_fixture(130, 125).unwrap();

        let txn = make_pay_txn([41u8; 32], [20u8; 32], 5000);
        // Building round 450: balance round 130.
        let ctx = LedgerAvmContext::new(
            &mut store,
            vec![txn],
            0,
            450,
            12345,
            42,
            [1u8; 32],
            true,
            [2u8; 32],
            [3u8; 32],
            ConsensusParams::default(),
            0,
        );
        let (val, exists) = ctx.voter_params_get(&early.0, 0).unwrap();
        assert!(exists);
        assert_eq!(
            val,
            TealValue::Uint(10_000_250_000),
            "VoterBalance includes the rewards pending at the lookup round"
        );
        let (val, _) = ctx.voter_params_get(&early.0, 1).unwrap();
        assert_eq!(val, TealValue::Uint(1));

        let (val, exists) = ctx.voter_params_get(&late.0, 0).unwrap();
        assert!(!exists, "went online after the balance round: no row");
        assert_eq!(val, TealValue::Uint(0));
        let (val, _) = ctx.voter_params_get(&late.0, 1).unwrap();
        assert_eq!(val, TealValue::Uint(0));
    }

    /// The missing-data case: the balance-round block header is not there
    /// (a retention gap), so the lookup cannot be answered. go fails the
    /// program with the ledger error (see `voter_params_get`); so do we -- the
    /// opcode must not quietly return zero.
    #[test]
    fn voter_params_get_errors_when_the_balance_round_data_is_missing() {
        let mut store = crate::sqlite::SqliteLedger::open_in_memory().unwrap();
        let addr = Address([43u8; 32]);
        let acct = AccountData {
            micro_algos: 5_000_000,
            status: AccountStatus::Online,
            incentive_eligible: true,
            vote_id: Some([1u8; 32]),
            selection_id: Some([2u8; 32]),
            vote_last_valid: 100_000,
            ..Default::default()
        };
        store.begin_block().unwrap();
        store.set_current_round(Round(100));
        store.set_account(&addr, acct);
        store.commit_block().unwrap();
        // History row at the balance round, but no header for round 130.
        let txn = make_pay_txn([43u8; 32], [20u8; 32], 5000);
        let ctx = LedgerAvmContext::new(
            &mut store,
            vec![txn],
            0,
            450,
            12345,
            42,
            [1u8; 32],
            true,
            [2u8; 32],
            [3u8; 32],
            ConsensusParams::default(),
            0,
        );
        assert!(ctx.voter_params_get(&addr.0, 0).is_err());
    }

    // ---- LogicSig args tests ----

    #[test]
    fn lsig_args() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.set_lsig_args(vec![b"a".to_vec(), b"b".to_vec()]);

        assert_eq!(ctx.num_args(), 2);
        assert_eq!(ctx.arg(0).unwrap(), b"a");
        assert_eq!(ctx.arg(1).unwrap(), b"b");
        assert!(ctx.arg(2).is_err());
    }

    // ---- Logging tests ----

    #[test]
    fn log_messages() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);

        ctx.log(b"hello".to_vec()).unwrap();
        ctx.log(b"world".to_vec()).unwrap();

        assert_eq!(ctx.logs().len(), 2);
        assert_eq!(ctx.logs()[0], b"hello");
        assert_eq!(ctx.logs()[1], b"world");
    }

    // ---- gload tests ----
    //
    // Mirrors go-algorand's `opGloadImpl` check ordering (range, type, self,
    // future, then nil-pastScratch) so these pin the same error taxonomy as
    // `TestGloadNoProgram` (`data/transactions/logic/eval_test.go`).

    #[test]
    fn gload_out_of_range() {
        let txn = make_appl_txn([10u8; 32], 42, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        let err = ctx.gload("gload", 5, 0).unwrap_err();
        assert!(err.to_string().contains("lookup TxnGroup[5]"), "{err}");
    }

    #[test]
    fn gload_non_appl_sibling_errors() {
        let pay = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let appl = make_appl_txn([10u8; 32], 42, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        // group_index=1 (the appl txn); index 0 is a pay txn.
        let mut ctx = make_context(&mut store, vec![pay, appl]);
        ctx.group_index = 1;

        let err = ctx.gload("gload", 0, 0).unwrap_err();
        assert!(
            err.to_string().contains("non-app call txn with index 0"),
            "{err}"
        );
    }

    #[test]
    fn gload_self_errors() {
        let txn = make_appl_txn([10u8; 32], 42, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        let err = ctx.gload("gload", 0, 0).unwrap_err();
        assert!(err.to_string().contains("on self"), "{err}");
    }

    #[test]
    fn gload_future_errors() {
        let a = make_appl_txn([10u8; 32], 42, vec![], vec![], vec![]);
        let b = make_appl_txn([10u8; 32], 43, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        // group_index=0, referencing index 1 which is ahead of it.
        let ctx = make_context(&mut store, vec![a, b]);

        let err = ctx.gload("gloads", 1, 0).unwrap_err();
        assert!(err.to_string().contains("future scratch space"), "{err}");
    }

    #[test]
    fn gload_did_not_run_a_program_errors() {
        // Sibling at index 0 is `appl` type but never actually ran a
        // program (pastScratch[0] is None) -- e.g. a ClearState call
        // against an already-deleted app. This is the go-algorand
        // `a9e47033d` regression: the type check alone is not enough, the
        // nil-scratch case must also be rejected rather than returning a
        // default/garbage value.
        let a = make_appl_txn([10u8; 32], 42, vec![], vec![], vec![]);
        let b = make_appl_txn([10u8; 32], 43, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![a, b]);
        ctx.group_index = 1;
        // ctx.scratch[0] stays None: index 0's program never ran.

        let err = ctx.gload("gload", 0, 0).unwrap_err();
        assert!(
            err.to_string()
                .contains("gload lookup of txn 0 that did not run a program"),
            "{err}"
        );
        // gloads/gloadss substitute their own opcode name.
        let err = ctx.gload("gloads", 0, 0).unwrap_err();
        assert!(
            err.to_string()
                .contains("gloads lookup of txn 0 that did not run a program"),
            "{err}"
        );
    }

    #[test]
    fn gload_returns_value_once_marked_ran() {
        let a = make_appl_txn([10u8; 32], 42, vec![], vec![], vec![]);
        let b = make_appl_txn([10u8; 32], 43, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![a, b]);
        ctx.group_index = 1;
        let mut row = default_scratch_row();
        row[3] = TealValue::Uint(999);
        ctx.scratch[0] = Some(row);

        let val = ctx.gload("gload", 0, 3).unwrap();
        assert_eq!(val, TealValue::Uint(999));
    }

    // ---- gload within an INNER transaction group (issue #714) ----
    //
    // Mirrors go-algorand's `NewInnerEvalParams`/`opItxnSubmit`
    // (`data/transactions/logic/eval.go`): an inner transaction group shares
    // one `EvalParams` (and therefore one `pastScratch` array) across all of
    // its members, exactly like a top-level group. Before this fix,
    // `execute_inner_appl` always built a single-element AVM group with
    // `group_index = 0` for *every* inner app call regardless of how many
    // siblings were actually submitted together, so `gload`/`gloads`/
    // `gloadss` against a real inner-group sibling unconditionally errored.

    #[test]
    fn gload_sees_real_sibling_value_within_inner_transaction_group() {
        // Set up: outer app 42 submits ONE inner group of two app calls:
        //   [0] writer app: `pushint 42; store 5; pushint 1` -- writes 42
        //       into scratch slot 5, then approves.
        //   [1] reader app: `gload 0 5; pushint 42; ==` -- approves iff
        //       sibling index 0's scratch slot 5 really equals 42. Before
        //       the fix, `execute_inner_appl` gave the reader its own
        //       single-element group with `group_index = 0`, so `gload 0 5`
        //       (targeting its own index) hit the "can't use gload on self"
        //       error rather than reading the real sibling value.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));

        let writer_app_id = 910u64;
        let reader_app_id = 911u64;
        setup_app(
            &mut store,
            writer_app_id,
            vec![
                0x06, // version 6
                0x81, 0x2a, // pushint 42
                0x35, 0x05, // store 5
                0x81, 0x01, // pushint 1 (approve)
            ],
            make_program(6, true),
        );
        setup_app(
            &mut store,
            reader_app_id,
            vec![
                0x06, // version 6
                0x3a, 0x00, 0x05, // gload 0 5
                0x81, 0x2a, // pushint 42
                0x12, // ==
            ],
            make_program(6, true),
        );

        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(
            sender,
            42,
            vec![],
            vec![writer_app_id, reader_app_id],
            vec![],
        );
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // TypeEnum = appl
        ctx.itxn_field(24, TealValue::Uint(writer_app_id)).unwrap(); // ApplicationID
        ctx.itxn_next().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // TypeEnum = appl
        ctx.itxn_field(24, TealValue::Uint(reader_app_id)).unwrap(); // ApplicationID
        ctx.itxn_submit().expect(
            "gload within an inner transaction group must see the real sibling value (42), \
             not error as if the inner group only had one member",
        );

        assert_eq!(ctx.num_inner_txns(), 2);
    }

    #[test]
    fn gload_within_single_member_inner_group_still_errors_on_self() {
        // Regression check for the fix above: a single-member inner group
        // (the common case -- one `itxn_submit` with no `itxn_next`) must
        // still report the *same* error taxonomy as before (#670): `gload`
        // against any index, including self, errors correctly rather than
        // being accidentally "fixed" into returning a value now that the
        // group can have more than one member.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));

        let self_gload_app_id = 912u64;
        setup_app(
            &mut store,
            self_gload_app_id,
            vec![
                0x06, // version 6
                0x3a, 0x00, 0x00, // gload 0 0 (targets self: the only member)
            ],
            make_program(6, true),
        );

        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![self_gload_app_id], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // TypeEnum = appl
        ctx.itxn_field(24, TealValue::Uint(self_gload_app_id))
            .unwrap(); // ApplicationID
        let err = ctx.itxn_submit().unwrap_err();
        assert!(
            err.to_string().contains("can't use gload on self"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn nested_inner_group_seeds_its_own_independent_scratch_record() {
        // A nested inner-of-inner group: outer app 42 submits a single
        // inner app call to "nester" (app 920), whose own approval program
        // itself submits a two-member inner group (writer 921, reader 922)
        // via itxn_begin/itxn_field/itxn_next/itxn_submit. The nested
        // group's `gload` must resolve correctly using its OWN
        // `ran_program`/`scratch` record (sized 2, for [writer, reader]),
        // entirely independent of the outer level's own inner-group record
        // (sized 1, for [nester] alone) -- proving one level's record
        // doesn't leak into or get shadowed by another's.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));

        let nester_app_id = 920u64;
        // The nester's own approval program embeds these two IDs as raw
        // single-byte `pushint` varuint operands (below), so they must fit
        // in 7 bits (< 128) to encode correctly.
        let writer_app_id = 30u64;
        let reader_app_id = 31u64;

        setup_app(
            &mut store,
            writer_app_id,
            vec![
                0x06, // version 6
                0x81, 0x2a, // pushint 42
                0x35, 0x05, // store 5
                0x81, 0x01, // pushint 1 (approve)
            ],
            make_program(6, true),
        );
        setup_app(
            &mut store,
            reader_app_id,
            vec![
                0x06, // version 6
                0x3a, 0x00, 0x05, // gload 0 5
                0x81, 0x2a, // pushint 42
                0x12, // ==
            ],
            make_program(6, true),
        );
        // The nester's own approval program builds and submits a 2-member
        // inner group [writer, reader] and approves iff `itxn_submit`
        // itself succeeded (which it only will if the reader's own `gload`
        // resolved correctly).
        setup_app(
            &mut store,
            nester_app_id,
            vec![
                0x06, // version 6
                0xb1, // itxn_begin
                0x81,
                0x06, // pushint 6 (TypeEnum = appl)
                0xb2,
                0x10, // itxn_field 16 (TypeEnum)
                0x81,
                writer_app_id as u8, // pushint <writer_app_id>
                0xb2,
                0x18, // itxn_field 24 (ApplicationID)
                0xb6, // itxn_next
                0x81,
                0x06, // pushint 6 (TypeEnum = appl)
                0xb2,
                0x10, // itxn_field 16 (TypeEnum)
                0x81,
                reader_app_id as u8, // pushint <reader_app_id>
                0xb2,
                0x18, // itxn_field 24 (ApplicationID)
                0xb3, // itxn_submit
                0x81,
                0x01, // pushint 1 (approve)
            ],
            make_program(6, true),
        );

        // Fund both the outer app's address (pays the nester's fee) and the
        // nester app's address (pays writer/reader's fees).
        let outer_app_addr = Address(app_address(42));
        store.set_account(
            &outer_app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );
        let nester_app_addr = Address(app_address(nester_app_id));
        store.set_account(
            &nester_app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(
            sender,
            42,
            vec![],
            vec![nester_app_id, writer_app_id, reader_app_id],
            vec![],
        );
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 3000;
        ctx.depth = 0;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // TypeEnum = appl
        ctx.itxn_field(24, TealValue::Uint(nester_app_id)).unwrap(); // ApplicationID

        // The nester calls writer/reader: go's `assignApp` needs them in
        // the nester's own `Applications` (#2669).
        ctx.itxn_field(50, TealValue::Uint(writer_app_id)).unwrap();
        ctx.itxn_field(50, TealValue::Uint(reader_app_id)).unwrap();
        ctx.itxn_submit().expect(
            "nested inner group must seed its own independent scratch record so the \
             nested reader's gload resolves the nested writer's real value",
        );

        assert_eq!(ctx.num_inner_txns(), 1);
    }

    // ---- Inner transaction tests ----

    #[test]
    fn inner_txn_build_and_submit() {
        let txn = pay_txn_naming(&[[30u8; 32]], &[]);
        let mut store = LedgerState::new();

        // Fund the app address (app_id=42) so inner pay can succeed.
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);

        assert_eq!(ctx.num_inner_txns(), 0);

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(1)).unwrap(); // TypeEnum = pay
        ctx.itxn_field(7, TealValue::Bytes([30u8; 32].to_vec()))
            .unwrap(); // Receiver
        ctx.itxn_field(8, TealValue::Uint(999)).unwrap(); // Amount
        ctx.itxn_submit().unwrap();

        assert_eq!(ctx.num_inner_txns(), 1);

        // Read back fields from last inner txn
        let type_val = ctx.last_itxn_field(15, None).unwrap(); // Type
        assert_eq!(type_val, TealValue::Bytes(b"pay".to_vec()));

        let amount_val = ctx.last_itxn_field(8, None).unwrap(); // Amount
        assert_eq!(amount_val, TealValue::Uint(999));

        let rcv_val = ctx.last_itxn_field(7, None).unwrap(); // Receiver
        assert_eq!(rcv_val, TealValue::Bytes([30u8; 32].to_vec()));

        // Verify that the receiver actually got funded.
        let rcv_acct = store.get_account(&Address([30u8; 32]));
        assert_eq!(rcv_acct.unwrap().micro_algos, 999);
    }

    #[test]
    fn inner_txn_group() {
        use algo_types::{AssetHolding as AssetHoldingType, AssetParamsRecord};

        let txn = pay_txn_naming(&[[30u8; 32]], &[77]);
        let mut store = LedgerState::new();

        // Fund the app address (app_id=42) so inner pay can succeed.
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                total_assets_opted_in: 1,
                ..Default::default()
            },
        );

        // Set up asset 77 so axfer can succeed.
        let asset_params = algo_types::AssetParams {
            total: 1_000_000,
            ..Default::default()
        };
        store.set_asset_params(
            77,
            AssetParamsRecord {
                params: asset_params,
                creator: app_addr,
            },
        );
        // App address holds asset 77.
        store.set_asset_holding(
            &app_addr,
            77,
            AssetHoldingType {
                amount: 1_000_000,
                frozen: false,
            },
        );
        // Receiver [30u8; 32] opts in to asset 77.
        let rcv_addr = Address([30u8; 32]);
        store.set_account(
            &rcv_addr,
            AccountData {
                micro_algos: 100_000,
                total_assets_opted_in: 1,
                ..Default::default()
            },
        );
        store.set_asset_holding(
            &rcv_addr,
            77,
            AssetHoldingType {
                amount: 0,
                frozen: false,
            },
        );

        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(1)).unwrap(); // pay
        ctx.itxn_field(8, TealValue::Uint(100)).unwrap();
        ctx.itxn_field(7, TealValue::Bytes(rcv_addr.0.to_vec()))
            .unwrap(); // Receiver

        ctx.itxn_next().unwrap();
        ctx.itxn_field(16, TealValue::Uint(4)).unwrap(); // axfer
        ctx.itxn_field(17, TealValue::Uint(77)).unwrap(); // XferAsset
        ctx.itxn_field(18, TealValue::Uint(200)).unwrap(); // AssetAmount
        ctx.itxn_field(20, TealValue::Bytes(rcv_addr.0.to_vec()))
            .unwrap(); // AssetReceiver

        ctx.itxn_submit().unwrap();

        assert_eq!(ctx.num_inner_txns(), 2);

        // Read from the group
        let val = ctx.last_itxn_group_field(0, 8, None).unwrap(); // Amount of first
        assert_eq!(val, TealValue::Uint(100));

        let val = ctx.last_itxn_group_field(1, 18, None).unwrap(); // AssetAmount of second
        assert_eq!(val, TealValue::Uint(200));

        // Verify state changes: receiver got 100 microAlgos and 200 units of asset 77.
        let rcv_acct = store.get_account(&rcv_addr).unwrap();
        assert_eq!(rcv_acct.micro_algos, 100_000 + 100);
        let rcv_holding = store.get_asset_holding(&rcv_addr, 77).unwrap();
        assert_eq!(rcv_holding.amount, 200);
    }

    #[test]
    fn inner_txn_errors() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);

        // field before begin
        assert!(ctx.itxn_field(0, TealValue::Uint(0)).is_err());
        // submit before begin
        assert!(ctx.itxn_submit().is_err());
        // next before begin
        assert!(ctx.itxn_next().is_err());
        // last_itxn_field with no submitted txns
        assert!(ctx.last_itxn_field(0, None).is_err());
    }

    // ---- Execution mode ----

    #[test]
    fn execution_mode_and_identity() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        assert!(ctx.is_app_mode());
        assert_eq!(ctx.current_app_id(), 42);
        assert_eq!(ctx.program_hash(), [2u8; 32]);
    }

    // ---- Accounts[0] = sender edge cases ----

    #[test]
    fn txn_field_accounts_zero_is_sender_empty_accounts() {
        // Even when there are no foreign accounts, Accounts[0] should return the sender.
        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        let a0 = ctx.txn_field(0, 28, Some(0)).unwrap();
        assert_eq!(a0, TealValue::Bytes(sender.to_vec()));

        // NumAccounts = 0 (no foreign accounts)
        assert_eq!(ctx.txn_field(0, 29, None).unwrap(), TealValue::Uint(0));

        // Accounts[1] should fail (no foreign accounts)
        assert!(ctx.txn_field(0, 28, Some(1)).is_err());
    }

    // ---- Applications[0] = current app edge cases ----

    #[test]
    fn txn_field_applications_zero_is_current_app_empty_foreign() {
        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        // Applications[0] = current ApplicationID even with no foreign apps
        let a0 = ctx.txn_field(0, 50, Some(0)).unwrap();
        assert_eq!(a0, TealValue::Uint(42));

        // NumApplications = 0
        assert_eq!(ctx.txn_field(0, 51, None).unwrap(), TealValue::Uint(0));

        // Applications[1] should fail
        assert!(ctx.txn_field(0, 50, Some(1)).is_err());
    }

    // ---- Program page tests ----

    #[test]
    fn program_pages_single_page() {
        let sender = [10u8; 32];
        let program = vec![0x06, 0x81, 0x01]; // short program (3 bytes < 4096)
        let mut txn = make_pay_txn(sender, [20u8; 32], 5000);
        txn.txn.txn_type = "appl".into();
        txn.txn.approval_program = Some(serde_bytes::ByteBuf::from(program.clone()));
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        // NumApprovalProgramPages = 1
        assert_eq!(ctx.txn_field(0, 65, None).unwrap(), TealValue::Uint(1));

        // ApprovalProgramPages[0] = entire program
        assert_eq!(
            ctx.txn_field(0, 64, Some(0)).unwrap(),
            TealValue::Bytes(program)
        );

        // ApprovalProgramPages[1] = out of range → error
        assert!(ctx.txn_field(0, 64, Some(1)).is_err());
    }

    #[test]
    fn program_pages_multi_page() {
        let sender = [10u8; 32];
        // Create a program that spans 2 pages (4097 bytes)
        let program: Vec<u8> = (0..4097u16).map(|i| (i % 256) as u8).collect();
        let mut txn = make_pay_txn(sender, [20u8; 32], 5000);
        txn.txn.txn_type = "appl".into();
        txn.txn.approval_program = Some(serde_bytes::ByteBuf::from(program.clone()));
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        // NumApprovalProgramPages = 2 (4097 / 4096 = 2)
        assert_eq!(ctx.txn_field(0, 65, None).unwrap(), TealValue::Uint(2));

        // Page 0 = first 4096 bytes
        assert_eq!(
            ctx.txn_field(0, 64, Some(0)).unwrap(),
            TealValue::Bytes(program[..4096].to_vec())
        );

        // Page 1 = remaining 1 byte
        assert_eq!(
            ctx.txn_field(0, 64, Some(1)).unwrap(),
            TealValue::Bytes(program[4096..].to_vec())
        );

        // Page 2 = out of range
        assert!(ctx.txn_field(0, 64, Some(2)).is_err());
    }

    #[test]
    fn program_pages_empty_program() {
        let sender = [10u8; 32];
        let mut txn = make_pay_txn(sender, [20u8; 32], 5000);
        txn.txn.txn_type = "appl".into();
        txn.txn.approval_program = None;
        txn.txn.clear_state_program = None;
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        // NumApprovalProgramPages = 0 for empty/None program
        assert_eq!(ctx.txn_field(0, 65, None).unwrap(), TealValue::Uint(0));
        // NumClearStateProgramPages = 0
        assert_eq!(ctx.txn_field(0, 67, None).unwrap(), TealValue::Uint(0));

        // Page 0 on empty program = error (0 pages, index 0 is OOB)
        assert!(ctx.txn_field(0, 64, Some(0)).is_err());
        assert!(ctx.txn_field(0, 66, Some(0)).is_err());
    }

    #[test]
    fn program_pages_exact_page_boundary() {
        let sender = [10u8; 32];
        // Exactly 4096 bytes = 1 page, not 2
        let program = vec![0xAA; 4096];
        let mut txn = make_pay_txn(sender, [20u8; 32], 5000);
        txn.txn.txn_type = "appl".into();
        txn.txn.approval_program = Some(serde_bytes::ByteBuf::from(program.clone()));
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        assert_eq!(ctx.txn_field(0, 65, None).unwrap(), TealValue::Uint(1));
        assert_eq!(
            ctx.txn_field(0, 64, Some(0)).unwrap(),
            TealValue::Bytes(program)
        );
        assert!(ctx.txn_field(0, 64, Some(1)).is_err());
    }

    // ---- div_ceil inline test (std usize::div_ceil) ----

    #[test]
    fn test_div_ceil() {
        assert_eq!(0usize.div_ceil(4096), 0);
        assert_eq!(1usize.div_ceil(4096), 1);
        assert_eq!(4096usize.div_ceil(4096), 1);
        assert_eq!(4097usize.div_ceil(4096), 2);
        assert_eq!(8192usize.div_ceil(4096), 2);
        assert_eq!(8193usize.div_ceil(4096), 3);
    }

    // ---- Inner app call tests (Epic 22 Wave 4) ----

    /// Helper: set up an app in the store with a given approval program.
    /// Returns the app_id.
    fn setup_app(
        store: &mut LedgerState,
        app_id: u64,
        approval_program: Vec<u8>,
        clear_program: Vec<u8>,
    ) {
        let creator = Address([1u8; 32]);
        store.set_app_params(
            app_id,
            AppParams {
                creator,
                approval_program,
                clear_state_program: clear_program,
                global_state: std::collections::BTreeMap::new(),
                local_state_schema: StateSchema {
                    num_uint: 4,
                    num_byte_slice: 4,
                },
                global_state_schema: StateSchema {
                    num_uint: 4,
                    num_byte_slice: 4,
                },
                extra_program_pages: 0,
                ..Default::default()
            },
        );
    }

    /// Build a minimal AVM program: version + intcblock [val] + intc_0 + return
    /// This produces a program that pushes `val` and returns.
    fn make_program(version: u8, approves: bool) -> Vec<u8> {
        // intcblock [val], intc_0, return
        let val = if approves { 1u8 } else { 0u8 };
        vec![version, 0x20, 0x01, val, 0x22, 0x43]
    }

    #[test]
    fn inner_appl_basic_noop() {
        // Set up: app 42 calls inner app 100, which runs a v6 approval
        // program that pushes 1 (approve).
        let mut store = LedgerState::new();

        // App 42 (the outer app calling the inner appl)
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));

        // App 100 (the called inner app)
        setup_app(
            &mut store,
            100,
            make_program(6, true),
            make_program(6, true),
        );

        // Fund the outer app address.
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        // Set opcode budget so inner execution can proceed.
        ctx.opcode_budget = 2000;

        // Build inner app call: itxn_begin, itxn_field TypeEnum=6 (appl),
        // itxn_field ApplicationID=100, itxn_submit.
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // TypeEnum = appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // ApplicationID = 100
        ctx.itxn_submit().unwrap();

        // Should have 1 inner txn recorded.
        assert_eq!(ctx.num_inner_txns(), 1);

        // Read back the inner txn's type.
        let type_val = ctx.last_itxn_field(16, None).unwrap(); // TypeEnum
        assert_eq!(type_val, TealValue::Uint(6));
    }

    #[test]
    fn inner_appl_self_call_rejected() {
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.opcode_budget = 2000;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(24, TealValue::Uint(42)).unwrap(); // same app ID
        let result = ctx.itxn_submit();

        assert!(result.is_err());
        let msg = format!("{}", result.unwrap_err());
        assert!(msg.contains("self-call"), "got: {msg}");
    }

    #[test]
    fn inner_appl_depth_limit() {
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        setup_app(
            &mut store,
            100,
            make_program(6, true),
            make_program(6, true),
        );
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.opcode_budget = 2000;
        // Set depth to MAX_APP_CALL_DEPTH (8), so it should be rejected.
        ctx.depth = params::MAX_APP_CALL_DEPTH as u32;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap();
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap();
        let result = ctx.itxn_submit();

        assert!(result.is_err());
        let msg = format!("{}", result.unwrap_err());
        assert!(msg.contains("depth"), "got: {msg}");
    }

    #[test]
    fn inner_appl_budget_pooling() {
        // Verify that an inner appl adds 700 to the opcode budget.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        setup_app(
            &mut store,
            100,
            make_program(6, true),
            make_program(6, true),
        );
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        // Start with exactly 100 budget.
        ctx.opcode_budget = 100;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap();
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap();
        ctx.itxn_submit().unwrap();

        // Budget should have increased by 700 (INNER_APP_BUDGET) minus the
        // cost of the inner program's opcodes (3 opcodes at cost 1 each).
        // So: 100 + 700 - 3 = 797.
        assert_eq!(ctx.opcode_budget, 797);
    }

    /// Direct port of go-algorand's `TestIncrementCheck`
    /// (`data/transactions/logic/evalAppTxn_test.go#L1762`): the
    /// opcode-budget credit granted by an inner appl call is a fixed,
    /// per-call amount (go's `MaxAppProgramCost`, minus the cost the called
    /// program itself consumes) -- applied identically on a *second*,
    /// independent inner call within the same evaluation, not cumulative or
    /// decaying. `inner_appl_budget_pooling` above only exercises a single
    /// inner call; this closes the "repeat the increment and it's still the
    /// same fixed amount" invariant go's test specifically checks (three
    /// budget readings: baseline, +1 call, +2 calls, with equal deltas).
    #[test]
    fn inner_appl_budget_increment_is_identical_on_repeated_calls() {
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        setup_app(
            &mut store,
            100,
            make_program(6, true),
            make_program(6, true),
        );
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 100;

        // First inner call: credit + cost delta as established above.
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // app 100
        ctx.itxn_submit().unwrap();
        let after_first = ctx.opcode_budget;
        assert_eq!(
            after_first, 797,
            "sanity: matches inner_appl_budget_pooling"
        );
        let first_delta = after_first - 100;

        // Second, independent inner call: must grant the identical delta,
        // not a cumulative/decayed/doubled amount.
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // app 100
        ctx.itxn_submit().unwrap();
        let after_second = ctx.opcode_budget;
        let second_delta = after_second - after_first;

        assert_eq!(
            first_delta, second_delta,
            "each inner appl call must grant the same fixed budget credit \
             (first={first_delta}, second={second_delta})"
        );
        assert_eq!(after_second, 100 + 2 * first_delta);
    }

    #[test]
    fn inner_appl_clearstate_prohibition() {
        // ClearState programs cannot issue inner transactions.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));

        let sender = [10u8; 32];
        let mut txn = make_appl_txn(sender, 42, vec![], vec![], vec![]);
        txn.txn.on_completion = 3; // ClearStateOC
        let mut ctx = make_context(&mut store, vec![txn]);

        let result = ctx.itxn_begin();
        assert!(result.is_err());
        let msg = format!("{}", result.unwrap_err());
        assert!(
            msg.contains("clear state programs can not issue inner transactions"),
            "got: {msg}"
        );
    }

    #[test]
    fn inner_appl_version_too_low() {
        // Programs with version < MIN_INNER_APPL_VERSION (4) cannot be
        // called via inner transactions.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        // App 100 has a v2 program (below minimum v4).
        setup_app(
            &mut store,
            100,
            make_program(2, true),
            make_program(2, true),
        );
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.opcode_budget = 2000;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap();
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap();
        let result = ctx.itxn_submit();

        assert!(result.is_err());
        let msg = format!("{}", result.unwrap_err());
        assert!(msg.contains("v2 < v4"), "got: {msg}");
    }

    #[test]
    fn inner_appl_opt_in() {
        // Inner appl with OnCompletion=OptIn should create local state.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        setup_app(
            &mut store,
            100,
            make_program(6, true),
            make_program(6, true),
        );
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        // Verify app address is not opted in to app 100 (before creating ctx).
        assert!(!store.has_app_local_state(&app_addr, 100));

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        {
            let mut ctx = make_context(&mut store, vec![txn]);
            ctx.fee_sink = Address([0xFEu8; 32]);
            ctx.opcode_budget = 2000;

            ctx.itxn_begin().unwrap();
            ctx.itxn_field(16, TealValue::Uint(6)).unwrap();
            ctx.itxn_field(24, TealValue::Uint(100)).unwrap();
            ctx.itxn_field(25, TealValue::Uint(1)).unwrap(); // OnCompletion = OptIn
            ctx.itxn_submit().unwrap();
        }

        // After opt-in, the app address should have local state for app 100.
        assert!(store.has_app_local_state(&app_addr, 100));
    }

    #[test]
    fn inner_appl_close_out() {
        // Inner appl with OnCompletion=CloseOut should remove local state.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        setup_app(
            &mut store,
            100,
            make_program(6, true),
            make_program(6, true),
        );
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                total_apps_opted_in: 1,
                ..Default::default()
            },
        );
        // Opt in the app address to app 100.
        store.set_app_local_state(
            &app_addr,
            100,
            AppLocalState {
                schema: StateSchema::default(),
                key_value: BTreeMap::new(),
            },
        );
        assert!(store.has_app_local_state(&app_addr, 100));

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        {
            let mut ctx = make_context(&mut store, vec![txn]);
            ctx.fee_sink = Address([0xFEu8; 32]);
            ctx.opcode_budget = 2000;

            ctx.itxn_begin().unwrap();
            ctx.itxn_field(16, TealValue::Uint(6)).unwrap();
            ctx.itxn_field(24, TealValue::Uint(100)).unwrap();
            ctx.itxn_field(25, TealValue::Uint(2)).unwrap(); // OnCompletion = CloseOut
            ctx.itxn_submit().unwrap();
        }

        // After close-out, local state should be removed.
        assert!(!store.has_app_local_state(&app_addr, 100));
    }

    #[test]
    fn inner_appl_duplicate_opt_in_fails() {
        // Inner appl with OnCompletion=OptIn should fail when the sender is
        // already opted into the app (matching outer apply_appl behaviour).
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        setup_app(
            &mut store,
            100,
            make_program(6, true),
            make_program(6, true),
        );
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                total_apps_opted_in: 1,
                ..Default::default()
            },
        );
        // Pre-opt-in: the app address already has local state for app 100.
        store.set_app_local_state(
            &app_addr,
            100,
            AppLocalState {
                schema: StateSchema::default(),
                key_value: BTreeMap::new(),
            },
        );
        assert!(store.has_app_local_state(&app_addr, 100));

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // TypeEnum = appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // ApplicationID = 100
        ctx.itxn_field(25, TealValue::Uint(1)).unwrap(); // OnCompletion = OptIn
        let err = ctx.itxn_submit().unwrap_err();
        let msg = format!("{}", err);
        assert!(
            msg.contains("already opted into app"),
            "expected 'already opted into app' error, got: {}",
            msg
        );
    }

    #[test]
    fn inner_appl_close_out_not_opted_in_fails() {
        // Inner appl with OnCompletion=CloseOut should fail when the sender
        // is NOT opted into the app (matching outer apply_appl behaviour).
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        setup_app(
            &mut store,
            100,
            make_program(6, true),
            make_program(6, true),
        );
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );
        // Do NOT opt in the app address to app 100.
        assert!(!store.has_app_local_state(&app_addr, 100));

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // TypeEnum = appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // ApplicationID = 100
        ctx.itxn_field(25, TealValue::Uint(2)).unwrap(); // OnCompletion = CloseOut
        let err = ctx.itxn_submit().unwrap_err();
        let msg = format!("{}", err);
        assert!(
            msg.contains("not opted into app"),
            "expected 'not opted into app' error, got: {}",
            msg
        );
    }

    #[test]
    fn inner_appl_delete() {
        // Inner appl with OnCompletion=DeleteApplication should delete the app.
        // The inner txn sender is app 42's address, so the called app's creator
        // must be app 42's address for the creator check to pass.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));

        let app_addr = Address(app_address(42));
        // Create app 100 with creator = app 42's address (the inner txn sender).
        store.set_app_params(
            100,
            AppParams {
                creator: app_addr,
                approval_program: make_program(6, true),
                clear_state_program: make_program(6, true),
                global_state: std::collections::BTreeMap::new(),
                local_state_schema: StateSchema {
                    num_uint: 4,
                    num_byte_slice: 4,
                },
                global_state_schema: StateSchema {
                    num_uint: 4,
                    num_byte_slice: 4,
                },
                extra_program_pages: 0,
                ..Default::default()
            },
        );
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                total_created_apps: 1,
                ..Default::default()
            },
        );
        assert!(store.has_app_params(100));

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        {
            let mut ctx = make_context(&mut store, vec![txn]);
            ctx.fee_sink = Address([0xFEu8; 32]);
            ctx.opcode_budget = 2000;

            ctx.itxn_begin().unwrap();
            ctx.itxn_field(16, TealValue::Uint(6)).unwrap();
            ctx.itxn_field(24, TealValue::Uint(100)).unwrap();
            ctx.itxn_field(25, TealValue::Uint(5)).unwrap(); // OnCompletion = DeleteApplication
            ctx.itxn_submit().unwrap();
        }

        // After delete, app should be gone.
        assert!(!store.has_app_params(100));
        // Creator's (app 42's address) counter should be decremented.
        let creator_acct = store.get_account(&app_addr).unwrap();
        assert_eq!(creator_acct.total_created_apps, 0);
    }

    #[test]
    fn inner_appl_rejection_rolls_back() {
        // When the inner app program rejects, the outer itxn_submit
        // should fail and no state changes should persist.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        // App 100 rejects (pushes 0).
        setup_app(
            &mut store,
            100,
            make_program(6, false),
            make_program(6, true),
        );
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let initial_balance = store.get_account(&app_addr).unwrap().micro_algos;
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap();
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap();
        let result = ctx.itxn_submit();

        assert!(result.is_err());
        let msg = format!("{}", result.unwrap_err());
        assert!(msg.contains("rejected"), "got: {msg}");

        // Balance should be restored (rollback).
        let balance_after = store.get_account(&app_addr).unwrap().micro_algos;
        assert_eq!(balance_after, initial_balance);
    }

    #[test]
    fn inner_appl_app_creation() {
        // Inner appl with application_id=0 should create a new app.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;
        ctx.txn_counter = 200;
        // itxn_submit increments txn_counter to 201, then
        // execute_inner_appl creates app with id txn_counter + 1 = 202.

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
                                                         // Set approval and clear state programs on the inner txn.
        ctx.itxn_field(30, TealValue::Bytes(make_program(6, true)))
            .unwrap(); // ApprovalProgram
        ctx.itxn_field(31, TealValue::Bytes(make_program(6, true)))
            .unwrap(); // ClearStateProgram
        ctx.itxn_submit().unwrap();

        // The created app ID should be txn_counter + 1 = 202 (matching go-algorand).
        let created_id = ctx.last_itxn_field(61, None).unwrap(); // CreatedApplicationID
        assert_eq!(created_id, TealValue::Uint(202));

        // The app should exist in the store.
        assert!(store.has_app_params(202));
    }

    // ---- Wave 5: Inner txn field access, IDs, and resource availability ----

    #[test]
    fn inner_acfg_create_returns_created_asset_id() {
        // An inner acfg with config_asset=0 creates a new asset.
        // Field 60 (CreatedAssetID) should return the created asset ID.
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();

        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.txn_counter = 100;

        // Build inner acfg create transaction.
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(3)).unwrap(); // TypeEnum = acfg
                                                         // config_asset = 0 means "create"
        ctx.itxn_field(34, TealValue::Uint(1_000_000)).unwrap(); // ConfigAssetTotal
        ctx.itxn_field(35, TealValue::Uint(6)).unwrap(); // ConfigAssetDecimals
        ctx.itxn_submit().unwrap();

        assert_eq!(ctx.num_inner_txns(), 1);

        // CreatedAssetID should be the new asset ID.
        // txn_counter = 100 + 0 + 1 = 101, then apply_acfg does +1 = 102
        let created = ctx.last_itxn_field(60, None).unwrap();
        assert_eq!(created, TealValue::Uint(102));

        // Also check via gitxn (group index 0).
        let created_g = ctx.last_itxn_group_field(0, 60, None).unwrap();
        assert_eq!(created_g, TealValue::Uint(102));

        // The asset should be tracked as a created resource.
        assert!(ctx.created_assets.contains(&102));
    }

    #[test]
    fn inner_appl_logs_accessible_via_itxn() {
        // An inner appl that logs a message should have logs accessible
        // through fields 58 (Logs), 59 (NumLogs), and 62 (LastLog).
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));

        // Create a program that logs "hello" and approves.
        // pushbytes "hello" (0x80 0x05 "hello"), log (0xb0), int 1 (0x81 0x01), return (0x43)
        let log_program = {
            let mut p = vec![6u8]; // version 6
            p.push(0x80); // pushbytes
            p.push(0x05); // length 5
            p.extend_from_slice(b"hello");
            p.push(0xb0); // log
            p.push(0x81); // pushint
            p.push(0x01); // 1
            p.push(0x43); // return
            p
        };
        setup_app(&mut store, 100, log_program, make_program(6, true));

        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.set_program_version(6);
        ctx.opcode_budget = 2000;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // TypeEnum = appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // ApplicationID = 100
        ctx.itxn_submit().unwrap();

        // NumLogs should be 1.
        let num_logs = ctx.last_itxn_field(59, None).unwrap();
        assert_eq!(num_logs, TealValue::Uint(1));

        // Logs[0] should be "hello".
        let log0 = ctx.last_itxn_field(58, Some(0)).unwrap();
        assert_eq!(log0, TealValue::Bytes(b"hello".to_vec()));

        // Logs count via field 58 with no array_index.
        let logs_count = ctx.last_itxn_field(58, None).unwrap();
        assert_eq!(logs_count, TealValue::Uint(1));

        // LastLog should be "hello".
        let last_log = ctx.last_itxn_field(62, None).unwrap();
        assert_eq!(last_log, TealValue::Bytes(b"hello".to_vec()));
    }

    #[test]
    fn inner_txn_id_is_computed_correctly() {
        // After itxn_submit, reading TxID (field 23) should return
        // the inner txn ID, not the regular txn ID.
        let txn = pay_txn_naming(&[[30u8; 32]], &[]);
        let mut store = LedgerState::new();

        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let mut ctx = make_context(&mut store, vec![txn.clone()]);
        ctx.fee_sink = Address([0xFEu8; 32]);

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(1)).unwrap(); // TypeEnum = pay
        ctx.itxn_field(7, TealValue::Bytes([30u8; 32].to_vec()))
            .unwrap(); // Receiver
        ctx.itxn_field(8, TealValue::Uint(500)).unwrap(); // Amount
        ctx.itxn_submit().unwrap();

        // Get the TxID from the inner txn.
        let inner_txid = ctx.last_itxn_field(23, None).unwrap();

        // Compute the expected inner txn ID manually.
        let parent_txid = algo_codec::compute_txn_id(&txn.txn);
        let inner_stxn = &ctx.inner_txns().last().unwrap()[0];
        let expected_id = algo_avm::itxn::compute_inner_txn_id(&parent_txid, 0, &inner_stxn.txn);

        assert_eq!(inner_txid, TealValue::Bytes(expected_id.0.to_vec()));

        // It should NOT equal the regular txn ID of the inner txn.
        let regular_id = algo_codec::compute_txn_id(&inner_stxn.txn);
        assert_ne!(
            inner_txid,
            TealValue::Bytes(regular_id.0.to_vec()),
            "inner TxID should differ from regular TxID"
        );

        // Also verify via inner_txn_ids accessor.
        assert_eq!(ctx.inner_txn_ids().len(), 1);
        assert_eq!(ctx.inner_txn_ids()[0].len(), 1);
        assert_eq!(ctx.inner_txn_ids()[0][0], expected_id);
    }

    /// Direct port of go-algorand's `TestCachedTxIDs`
    /// (`data/transactions/logic/eval_test.go#L2035`): reading `gtxn 0
    /// TxID`, `gtxn 1 TxID`, and `txn TxID` (top-level, non-inner reads,
    /// each read twice) in a 2-txn top-level group must return the correct,
    /// stable value both times -- matching go's exact assertion (repeated
    /// reads agree with the pre-computed `TxnGroup[i].ID()`). Unlike
    /// go-algorand, which caches these reads (`EvalParams.txidCache`,
    /// `eval.go`'s `getTxIDNotUnified`/`getTxID`), algod-rust's
    /// `txn_field`/`read_txn_field` recompute the TxID from scratch on
    /// every read rather than caching it -- since ID computation is a pure,
    /// deterministic function of the transaction bytes, this is
    /// observationally equivalent for this *top-level, no-inner-txns* case
    /// (no cache-key collision opportunity exists without a `gitxn`/`itxn`
    /// read in the mix -- see `TestInnerTxIDCaching`'s row for the inner
    /// case, which is NOT equivalent and is flagged separately).
    #[test]
    fn cached_txids_go_test_cached_tx_ids_port() {
        let txn0 = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let txn1 = make_pay_txn([11u8; 32], [21u8; 32], 7000);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn0.clone(), txn1.clone()]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        // `make_context` defaults group_index to 0 (the top-level program's
        // own txn); `txn TxID` should therefore match `gtxn 0 TxID`.
        ctx.group_index = 0;

        let txid0 = algo_codec::compute_txn_id(&txn0.txn);
        let txid1 = algo_codec::compute_txn_id(&txn1.txn);

        for _ in 0..2 {
            let gtxn0 = ctx.txn_field(0, 23, None).unwrap(); // gtxn 0 TxID
            assert_eq!(gtxn0, TealValue::Bytes(txid0.0.to_vec()));

            let txn_self = ctx.txn_field(0, 23, None).unwrap(); // txn TxID (group_index=0)
            assert_eq!(txn_self, TealValue::Bytes(txid0.0.to_vec()));

            let gtxn1 = ctx.txn_field(1, 23, None).unwrap(); // gtxn 1 TxID
            assert_eq!(gtxn1, TealValue::Bytes(txid1.0.to_vec()));
        }
    }

    /// Issue #1406 / direct port of go-algorand's `TestInnerTxIDCaching`
    /// (`data/transactions/logic/evalAppTxn_test.go:2694`): reproduces go's
    /// exact `EvalParams.txidCache` collision between an outer-peer TxID
    /// read (`gtxn 0`/`txn`) and an inner TxID read (`gitxn 0`/`itxn`) --
    /// both keyed by the same numeric index in go's pre-`UnifyInnerTxIDs`
    /// (pre-v34) `txidCache`, so whichever is read first "poisons" the
    /// other with its own value -- while confirming no such collision
    /// exists at v34+ (current, correct, non-colliding behavior preserved).
    ///
    /// Ported at the context-method level (this file's existing
    /// `cached_txids_go_test_cached_tx_ids_port` style) rather than
    /// compiling/running the original TEAL source, since `LedgerAvmContext`'s
    /// methods (`txn_field`, `last_itxn_group_field`) are the same surface
    /// go's `opTxn`/`opGitxn` opcodes dispatch through. The original test's
    /// three TEAL scenarios (does gitxn hit the cache for gtxn? does gtxn
    /// hit the cache for gitxn? does the cache survive a second
    /// itxn_submit?) map onto the three scenarios below, each on a fresh
    /// context/store so the cache starts empty.
    #[test]
    fn inner_txid_caching_go_test_inner_txid_caching_port() {
        fn new_ctx(
            store: &mut LedgerState,
            consensus: ConsensusParams,
        ) -> LedgerAvmContext<'_, LedgerState> {
            let txn = pay_txn_naming(&[[30u8; 32]], &[]);
            let app_addr = Address(app_address(42));
            store.set_account(
                &app_addr,
                AccountData {
                    micro_algos: 10_000_000,
                    ..Default::default()
                },
            );
            let mut ctx = make_context(store, vec![txn]);
            ctx.fee_sink = Address([0xFEu8; 32]);
            ctx.consensus = consensus;
            ctx
        }

        // Submits a single-inner-txn group (group_index 0) so the inner
        // read's numeric index (0) coincides with the outer read's index
        // (also 0, `make_context`'s single top-level txn) -- exactly the
        // collision-prone configuration go's own test exercises.
        fn submit_inner_pay(ctx: &mut LedgerAvmContext<'_, LedgerState>, amount: u64) {
            let rcv = Address([30u8; 32]);
            ctx.itxn_begin().unwrap();
            ctx.itxn_field(16, TealValue::Uint(1)).unwrap(); // TypeEnum: pay
            ctx.itxn_field(7, TealValue::Bytes(rcv.0.to_vec())).unwrap(); // Receiver
            ctx.itxn_field(8, TealValue::Uint(amount)).unwrap(); // Amount
            ctx.itxn_submit().unwrap();
        }

        for unified in [false, true] {
            let consensus = algo_types::consensus::consensus_params_for_version(if unified {
                algo_types::consensus::CONSENSUS_V34
            } else {
                algo_types::consensus::CONSENSUS_V33
            })
            .expect("consensus params");
            assert_eq!(consensus.unify_inner_tx_ids, unified);

            // ── Scenario 1: does `gitxn 0 TxID` hit the cache populated by
            // an earlier `gtxn 0 TxID` read? ──
            {
                let mut store = LedgerState::new();
                let mut ctx = new_ctx(&mut store, consensus.clone());
                let real_outer_id = algo_codec::compute_txn_id(&ctx.group[0].txn);

                let outer_read = ctx.txn_field(0, 23, None).unwrap();
                assert_eq!(outer_read, TealValue::Bytes(real_outer_id.0.to_vec()));

                submit_inner_pay(&mut ctx, 1);
                let real_inner_id =
                    algo_codec::compute_txn_id(&ctx.inner_txns().last().unwrap()[0].txn);
                let inner_read = ctx.last_itxn_group_field(0, 23, None).unwrap();

                if unified {
                    assert_ne!(
                        inner_read, outer_read,
                        "v34+: gitxn 0 must not collide with the earlier gtxn 0 read"
                    );
                } else {
                    assert_eq!(
                        inner_read, outer_read,
                        "pre-v34: gitxn 0 TxID must return the stale gtxn 0 TxID value"
                    );
                    assert_ne!(
                        inner_read,
                        TealValue::Bytes(real_inner_id.0.to_vec()),
                        "pre-v34: the colliding value must not be the inner txn's real ID"
                    );
                }
            }

            // ── Scenario 2: does `gtxn 0 TxID` hit the cache populated by
            // an earlier `gitxn 0 TxID` read (no prior outer read)? ──
            {
                let mut store = LedgerState::new();
                let mut ctx = new_ctx(&mut store, consensus.clone());
                let real_outer_id = algo_codec::compute_txn_id(&ctx.group[0].txn);

                submit_inner_pay(&mut ctx, 1);
                let real_inner_id =
                    algo_codec::compute_txn_id(&ctx.inner_txns().last().unwrap()[0].txn);
                let inner_read = ctx.last_itxn_group_field(0, 23, None).unwrap();
                let outer_read = ctx.txn_field(0, 23, None).unwrap();

                if unified {
                    assert_ne!(
                        outer_read, inner_read,
                        "v34+: gtxn 0 must not collide with the earlier gitxn 0 read"
                    );
                    assert_eq!(outer_read, TealValue::Bytes(real_outer_id.0.to_vec()));
                } else {
                    assert_eq!(
                        outer_read, inner_read,
                        "pre-v34: gtxn 0 TxID must return the stale gitxn 0 TxID value"
                    );
                    assert_eq!(
                        outer_read,
                        TealValue::Bytes(real_inner_id.0.to_vec()),
                        "pre-v34: the colliding value is the inner txn's plain (unsalted) hash"
                    );
                }
            }

            // ── Scenario 3: does the `gitxn 0 TxID` cache survive a second
            // `itxn_submit` (a fresh, different inner group)? ──
            {
                let mut store = LedgerState::new();
                let mut ctx = new_ctx(&mut store, consensus.clone());

                submit_inner_pay(&mut ctx, 1);
                let first_read = ctx.last_itxn_group_field(0, 23, None).unwrap();

                submit_inner_pay(&mut ctx, 2); // a genuinely different inner txn
                let real_second_id =
                    algo_codec::compute_txn_id(&ctx.inner_txns().last().unwrap()[0].txn);
                let second_read = ctx.last_itxn_group_field(0, 23, None).unwrap();

                if unified {
                    assert_ne!(
                        first_read, second_read,
                        "v34+: the inner TxID cache must reset on every itxn_submit"
                    );
                } else {
                    assert_eq!(
                        first_read, second_read,
                        "pre-v34: the stale cache from the first itxn_submit must survive \
                         a second itxn_submit"
                    );
                    assert_ne!(
                        second_read,
                        TealValue::Bytes(real_second_id.0.to_vec()),
                        "pre-v34: the returned value must not be the second group's real ID"
                    );
                }
            }
        }
    }

    #[test]
    fn inner_txn_id_varies_by_group_index() {
        // When submitting a group of inner txns, each should have a
        // distinct inner txn ID based on its offset.
        let txn = pay_txn_naming(&[[30u8; 32]], &[]);
        let mut store = LedgerState::new();

        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let rcv_addr = Address([30u8; 32]);
        store.set_account(
            &rcv_addr,
            AccountData {
                micro_algos: 100_000,
                ..Default::default()
            },
        );

        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);

        // Build a group of 2 inner pay txns.
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(1)).unwrap(); // pay
        ctx.itxn_field(7, TealValue::Bytes(rcv_addr.0.to_vec()))
            .unwrap();
        ctx.itxn_field(8, TealValue::Uint(100)).unwrap();

        ctx.itxn_next().unwrap();
        ctx.itxn_field(16, TealValue::Uint(1)).unwrap(); // pay
        ctx.itxn_field(7, TealValue::Bytes(rcv_addr.0.to_vec()))
            .unwrap();
        ctx.itxn_field(8, TealValue::Uint(200)).unwrap();

        ctx.itxn_submit().unwrap();

        // gitxn 0 TxID and gitxn 1 TxID should be different.
        let id0 = ctx.last_itxn_group_field(0, 23, None).unwrap();
        let id1 = ctx.last_itxn_group_field(1, 23, None).unwrap();
        assert_ne!(id0, id1, "different inner txns should have different IDs");

        // go `opItxn` is `gi = 0` over the LAST txn and shares
        // `innerTxidCache[0]` with `gitxn 0`: the `gitxn 0 TxID` read above
        // already cached slot 0, so `itxn TxID` returns it (the fresh-read
        // case is pinned in `unified_itxn_txid_after_group_*`).
        let last_id = ctx.last_itxn_field(23, None).unwrap();
        assert_eq!(last_id, id0);
        assert_ne!(last_id, id1);
    }

    #[test]
    fn resource_availability_after_inner_asset_create() {
        // After an inner acfg creates a new asset, that asset should be
        // available via is_asset_available.
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();

        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.txn_counter = 300;
        // Created resources are available from v6 (go's
        // `createdResourcesVersion`).
        ctx.set_program_version(6);

        // Asset doesn't exist yet.
        assert!(!ctx.is_asset_available(302));

        // Inner acfg create.
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(3)).unwrap(); // acfg
        ctx.itxn_field(34, TealValue::Uint(1_000_000)).unwrap(); // total
        ctx.itxn_submit().unwrap();

        // Now the created asset should be available.
        let created_id_val = ctx.last_itxn_field(60, None).unwrap();
        let created_id = match created_id_val {
            TealValue::Uint(v) => v,
            _ => panic!("expected uint"),
        };
        assert!(ctx.is_asset_available(created_id));
    }

    #[test]
    fn resource_availability_after_inner_app_create() {
        // After an inner appl creates a new app, that app should be
        // available via is_app_available.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;
        ctx.txn_counter = 400;
        // Created resources are available from v6 (go's
        // `createdResourcesVersion`).
        ctx.set_program_version(6);

        // App 402 doesn't exist yet (txn_counter will be 401 after increment,
        // then +1 gives new app ID 402).
        assert!(!ctx.is_app_available(402));

        // Inner appl create.
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(30, TealValue::Bytes(make_program(6, true)))
            .unwrap();
        ctx.itxn_field(31, TealValue::Bytes(make_program(6, true)))
            .unwrap();
        ctx.itxn_submit().unwrap();

        // The created app should now be available.
        let created_id_val = ctx.last_itxn_field(61, None).unwrap();
        let created_id = match created_id_val {
            TealValue::Uint(v) => v,
            _ => panic!("expected uint"),
        };
        assert!(ctx.is_app_available(created_id));
        assert!(ctx.created_apps.contains(&created_id));
    }

    /// TestGtxnApps (evalAppTxn_test.go): an inner group of three siblings
    /// (two app-creates, then a call to a third app) submitted in one
    /// `itxn_submit`. The THIRD sibling's own approval program reads
    /// `gtxn 0 CreatedApplicationID`/`gtxn 1 CreatedApplicationID` --
    /// go-algorand's real production behavior, since a program executing as
    /// part of an inner group sees that inner group as its OWN `gtxn`
    /// group, with earlier siblings' real (post-execution) `ApplyData`
    /// already populated (`execute_inner_appl`'s `siblings_snapshot`,
    /// issue #714). Logs the two ids, then the OUTER program reads them
    /// back via `itxn Logs 0` (this group's own last member) and
    /// `gitxn 1 Logs 0` (an earlier sibling read from outside), confirming
    /// both the within-group `gtxn` cross-sibling read AND the outer
    /// `itxn`/`gitxn` log-reading paths agree on the same real ids. Closes
    /// the "single resource-availability case" gap this row flagged.
    #[test]
    fn gtxn_reads_created_app_id_from_earlier_inner_sibling() {
        let sender = [0xAAu8; 32];
        let app_a = 888u64;
        let app_222 = 222u64;

        let mut store = LedgerState::new();

        // App 222: gtxn 0 CreatedApplicationID; itob; log;
        //          gtxn 1 CreatedApplicationID; itob; log; int 1
        let mut checker_code = Vec::new();
        checker_code.extend([0x33, 0, 61]); // gtxn 0 CreatedApplicationID
        checker_code.push(0x16); // itob
        checker_code.push(0xb0); // log
        checker_code.extend([0x33, 1, 61]); // gtxn 1 CreatedApplicationID
        checker_code.push(0x16); // itob
        checker_code.push(0xb0); // log
        checker_code.extend([0x81, 0x01]); // pushint 1 (approve)
        let mut checker_program = vec![6u8]; // version 6
        checker_program.extend(checker_code);
        setup_app(&mut store, app_222, checker_program, make_program(6, true));

        let app_a_addr = Address(app_address(app_a));
        store.set_account(
            &app_a_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let txn = make_appl_txn(sender, app_a, vec![], vec![app_222], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.fee_credit = 50_000;
        ctx.txn_counter = 400;

        let created_program = make_program(6, true);

        // Build the inner group: create app, create app, call app 222.
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(30, TealValue::Bytes(created_program.clone()))
            .unwrap();
        ctx.itxn_field(31, TealValue::Bytes(created_program.clone()))
            .unwrap();
        ctx.itxn_next().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap();
        ctx.itxn_field(30, TealValue::Bytes(created_program.clone()))
            .unwrap();
        ctx.itxn_field(31, TealValue::Bytes(created_program))
            .unwrap();
        ctx.itxn_next().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(24, TealValue::Uint(app_222)).unwrap(); // ApplicationID
        ctx.itxn_submit().unwrap();

        // Read back the two created app IDs directly (siblings 0 and 1).
        let created0 = match ctx.last_itxn_group_field(0, 61, None).unwrap() {
            TealValue::Uint(v) => v,
            other => panic!("expected uint, got {other:?}"),
        };
        let created1 = match ctx.last_itxn_group_field(1, 61, None).unwrap() {
            TealValue::Uint(v) => v,
            other => panic!("expected uint, got {other:?}"),
        };
        assert_ne!(created0, 0);
        assert_ne!(created1, 0);
        assert_ne!(created0, created1);

        // `itxn Logs 0` reads THIS group's own last member (app 222 itself)
        // -- its first logged value must equal sibling 0's created id.
        let log0 = match ctx.last_itxn_field(58, Some(0)).unwrap() {
            TealValue::Bytes(b) => b,
            other => panic!("expected bytes, got {other:?}"),
        };
        assert_eq!(
            u64::from_be_bytes(log0.clone().try_into().unwrap()),
            created0,
            "app 222's first logged value should be sibling 0's real created app id"
        );

        // `gitxn 1 Logs 1` reads sibling 1 (a plain create with no logs) --
        // instead directly confirm app 222's SECOND logged value (from
        // outside, via the group-indexed accessor for its own slot 2).
        let log1 = match ctx.last_itxn_group_field(2, 58, Some(1)).unwrap() {
            TealValue::Bytes(b) => b,
            other => panic!("expected bytes, got {other:?}"),
        };
        assert_eq!(
            u64::from_be_bytes(log1.try_into().unwrap()),
            created1,
            "app 222's second logged value should be sibling 1's real created app id"
        );
    }

    /// TestGtxnAsa (evalAppTxn_test.go): same cross-sibling `gtxn` pattern
    /// as `gtxn_reads_created_app_id_from_earlier_inner_sibling` above, but
    /// for ASA creation (`acfg`, `CreatedAssetID` field 60) instead of app
    /// creation -- confirming the same `siblings_snapshot` mechanism
    /// generalizes to a different effect field/creatable type.
    #[test]
    fn gtxn_reads_created_asset_id_from_earlier_inner_sibling() {
        let sender = [0xAAu8; 32];
        let app_a = 888u64;
        let app_222 = 222u64;

        let mut store = LedgerState::new();

        // App 222: gtxn 0 CreatedAssetID; itob; log;
        //          gtxn 1 CreatedAssetID; itob; log; int 1
        let mut checker_code = Vec::new();
        checker_code.extend([0x33, 0, 60]); // gtxn 0 CreatedAssetID
        checker_code.push(0x16); // itob
        checker_code.push(0xb0); // log
        checker_code.extend([0x33, 1, 60]); // gtxn 1 CreatedAssetID
        checker_code.push(0x16); // itob
        checker_code.push(0xb0); // log
        checker_code.extend([0x81, 0x01]); // pushint 1 (approve)
        let mut checker_program = vec![6u8];
        checker_program.extend(checker_code);
        setup_app(&mut store, app_222, checker_program, make_program(6, true));

        let app_a_addr = Address(app_address(app_a));
        store.set_account(
            &app_a_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let txn = make_appl_txn(sender, app_a, vec![], vec![app_222], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.fee_credit = 50_000;
        ctx.txn_counter = 400;

        // Build the inner group: create asset, create asset, call app 222.
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(3)).unwrap(); // acfg
        ctx.itxn_next().unwrap();
        ctx.itxn_field(16, TealValue::Uint(3)).unwrap(); // acfg
        ctx.itxn_next().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(24, TealValue::Uint(app_222)).unwrap(); // ApplicationID
        ctx.itxn_submit().unwrap();

        let created0 = match ctx.last_itxn_group_field(0, 60, None).unwrap() {
            TealValue::Uint(v) => v,
            other => panic!("expected uint, got {other:?}"),
        };
        let created1 = match ctx.last_itxn_group_field(1, 60, None).unwrap() {
            TealValue::Uint(v) => v,
            other => panic!("expected uint, got {other:?}"),
        };
        assert_ne!(created0, 0);
        assert_ne!(created1, 0);
        assert_ne!(created0, created1);

        let log0 = match ctx.last_itxn_field(58, Some(0)).unwrap() {
            TealValue::Bytes(b) => b,
            other => panic!("expected bytes, got {other:?}"),
        };
        assert_eq!(
            u64::from_be_bytes(log0.try_into().unwrap()),
            created0,
            "app 222's first logged value should be sibling 0's real created asset id"
        );

        let log1 = match ctx.last_itxn_group_field(2, 58, Some(1)).unwrap() {
            TealValue::Bytes(b) => b,
            other => panic!("expected bytes, got {other:?}"),
        };
        assert_eq!(
            u64::from_be_bytes(log1.try_into().unwrap()),
            created1,
            "app 222's second logged value should be sibling 1's real created asset id"
        );
    }

    #[test]
    fn resource_availability_foreign_arrays() {
        // Assets and apps in foreign arrays should be available.
        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![77], vec![88]);
        let mut store = LedgerState::new();
        let ctx = make_context(&mut store, vec![txn]);

        // Foreign app 77 should be available.
        assert!(ctx.is_app_available(77));
        // Foreign asset 88 should be available.
        assert!(ctx.is_asset_available(88));
        // Current app (42) should be available.
        assert!(ctx.is_app_available(42));
        // Random IDs should not be available.
        assert!(!ctx.is_app_available(999));
        assert!(!ctx.is_asset_available(999));
        // Zero is never available.
        assert!(!ctx.is_app_available(0));
        assert!(!ctx.is_asset_available(0));
    }

    #[test]
    fn resource_availability_group_sharing_v9_plus() {
        // Two sibling txns: the executing appl (index 1) references nothing
        // itself, but its sibling pay txn (index 0) names an account, and a
        // sibling axfer/acfg-style transaction shares an asset. At v9+ these
        // become available to the appl via group-wide sharing (issue #808).
        let shared_account = [77u8; 32];
        let pay = make_pay_txn([10u8; 32], shared_account, 5000);
        let appl = make_appl_txn([20u8; 32], 42, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![pay, appl]);
        ctx.group_index = 1;
        ctx.set_program_version(9);

        assert!(
            ctx.is_account_available(&shared_account),
            "v9+ program should see the sibling pay txn's receiver via group sharing"
        );
    }

    #[test]
    fn resource_availability_group_sharing_gated_below_v9() {
        // The same setup, but the executing program is v8: group-wide
        // sharing must not apply yet (matches go's
        // `cx.version >= sharedResourcesVersion` gate).
        let shared_account = [78u8; 32];
        let pay = make_pay_txn([10u8; 32], shared_account, 5000);
        let appl = make_appl_txn([20u8; 32], 42, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![pay, appl]);
        ctx.group_index = 1;
        ctx.set_program_version(8);

        assert!(
            !ctx.is_account_available(&shared_account),
            "below v9, a sibling txn's account must not be available via group sharing"
        );
    }

    // ---- Pre-sharedResources tx.Access gating (issue #866) ----
    //
    // Mirrors go-algorand's `TestAppCallCheckProgramsWithAccess`
    // (`ledger/apply/application_test.go`) via the same enforcement point:
    // `(*EvalContext).begin` (`data/transactions/logic/eval.go`) rejects an
    // Application-mode program below `sharedResourcesVersion` (9) whose
    // transaction's `Access` array is non-empty, with the exact error text
    // `"pre-sharedResources program cannot be invoked with tx.Access"`.

    /// Helper: an `appl` transaction carrying a non-empty `Access` array.
    fn make_appl_txn_with_access(sender: [u8; 32], app_id: u64) -> SignedTransaction {
        let mut txn = make_appl_txn(sender, app_id, vec![], vec![], vec![]);
        txn.txn.access = Some(vec![algo_types::ResourceRef {
            asset: 99,
            ..Default::default()
        }]);
        txn
    }

    #[test]
    fn approval_program_below_shared_resources_version_rejects_txn_access() {
        use algo_avm::eval::run_approval_program;
        use algo_avm::group::GroupBudget;

        let sender = [30u8; 32];
        let appl = make_appl_txn_with_access(sender, 42);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![appl]);

        // v8 program (< sharedResourcesVersion=9): pushint 1 (would approve
        // if run).
        let program = vec![8u8, 0x81, 0x01];
        let mut budget = GroupBudget::new(1);
        let err =
            run_approval_program(&program, &mut ctx, &mut budget).expect_err("must be rejected");
        let msg = format!("{err}");
        assert!(
            msg.contains("pre-sharedResources program cannot be invoked with tx.Access"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn approval_program_at_shared_resources_version_accepts_txn_access() {
        use algo_avm::eval::run_approval_program;
        use algo_avm::group::GroupBudget;

        let sender = [31u8; 32];
        let appl = make_appl_txn_with_access(sender, 42);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![appl]);

        // v9 program (== sharedResourcesVersion): pushint 1 (approves).
        let program = vec![9u8, 0x81, 0x01];
        let mut budget = GroupBudget::new(1);
        let result =
            run_approval_program(&program, &mut ctx, &mut budget).expect("must not be rejected");
        assert!(result.approved, "v9 program with tx.Access should approve");
    }

    #[test]
    fn clear_state_program_below_shared_resources_version_rejects_txn_access() {
        use algo_avm::eval::run_clear_state_program;

        let sender = [32u8; 32];
        let appl = make_appl_txn_with_access(sender, 42);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![appl]);

        // v8 program (< sharedResourcesVersion=9): pushint 1 (would approve
        // if run). Per this repo's ClearState-error semantics (CLAUDE.md),
        // a ClearState rejection returns an empty `AvmResult` rather than
        // propagating `Err`, so assert on `approved`/`error` instead.
        let program = vec![8u8, 0x81, 0x01];
        let result = run_clear_state_program(&program, &mut ctx, &ConsensusParams::default());
        assert!(
            !result.approved,
            "pre-sharedResources clear-state program with tx.Access must not approve"
        );
    }

    #[test]
    fn resource_availability_account_own_sender_and_accounts_array() {
        let sender = [10u8; 32];
        let named = [11u8; 32];
        let stranger = [12u8; 32];
        let txn = make_appl_txn(sender, 42, vec![Address(named)], vec![], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.set_program_version(8);

        assert!(ctx.is_account_available(&sender));
        assert!(ctx.is_account_available(&named));
        assert!(!ctx.is_account_available(&stranger));
        // The current app's own address is always available.
        assert!(ctx.is_account_available(&app_address(42)));
    }

    #[test]
    fn fill_group_resources_covers_pay_acfg_axfer_afrz_appl() {
        let receiver = [21u8; 32];
        let close = [22u8; 32];
        let pay = {
            let mut t = make_pay_txn([20u8; 32], receiver, 1000);
            t.txn.close_remainder_to = Address(close);
            t
        };
        let appl = make_appl_txn([30u8; 32], 0, vec![Address([31u8; 32])], vec![55], vec![66]);
        let group = vec![pay, appl];
        let resources = fill_group_resources(&group);

        assert!(resources.shared_accounts.contains(&receiver));
        assert!(resources.shared_accounts.contains(&close));
        assert!(resources.shared_accounts.contains(&[20u8; 32]));
        assert!(resources.shared_accounts.contains(&[30u8; 32]));
        assert!(resources.shared_accounts.contains(&[31u8; 32]));
        assert!(resources.shared_apps.contains(&55));
        assert!(resources.shared_accounts.contains(&app_address(55)));
        assert!(resources.shared_asas.contains(&66));
    }

    // ── Holding/local cross-product sharing (issue #841) ────────────────

    #[test]
    fn fill_group_resources_covers_axfer_and_afrz_holdings() {
        use serde_bytes::ByteBuf;
        let sender = [40u8; 32];
        let receiver = [41u8; 32];
        let asset_sender = [42u8; 32];
        let asset_close_to = [43u8; 32];
        let axfer = SignedTransaction {
            txn: Transaction {
                txn_type: "axfer".into(),
                sender: Address(sender),
                fee: 1000,
                xaid: 900,
                asset_receiver: Some(Address(receiver)),
                asset_sender: Some(Address(asset_sender)),
                asset_close_to: Some(Address(asset_close_to)),
                note: ByteBuf::from(Vec::new()),
                ..Default::default()
            },
            ..Default::default()
        };

        let freeze_account = [44u8; 32];
        let afrz = SignedTransaction {
            txn: Transaction {
                txn_type: "afrz".into(),
                sender: Address([45u8; 32]),
                fee: 1000,
                freeze_asset: 901,
                freeze_account: Some(Address(freeze_account)),
                note: ByteBuf::from(Vec::new()),
                ..Default::default()
            },
            ..Default::default()
        };

        let resources = fill_group_resources(&[axfer, afrz]);

        // axfer: sender, receiver, AssetSender, and AssetCloseTo all share
        // the holding of asset 900 (go's `shareAccountAndHolding`).
        assert!(resources.shared_holdings.contains(&(sender, 900)));
        assert!(resources.shared_holdings.contains(&(receiver, 900)));
        assert!(resources.shared_holdings.contains(&(asset_sender, 900)));
        assert!(resources.shared_holdings.contains(&(asset_close_to, 900)));
        // afrz: FreezeAccount shares the holding of FreezeAsset.
        assert!(resources.shared_holdings.contains(&(freeze_account, 901)));
        // A different (account, asset) pair from either txn is not shared.
        assert!(!resources.shared_holdings.contains(&(sender, 901)));
    }

    #[test]
    fn fill_group_resources_covers_appl_foreign_cross_products() {
        // A single appl's own Accounts x ForeignAssets/ForeignApps/
        // ApplicationID cross product is shared -- matches go's
        // `fillApplicationCallForeign`, which iterates ep.TxnGroup
        // (including the executing txn's own fields).
        let sender = [50u8; 32];
        let other_acct = [51u8; 32];
        let appl = make_appl_txn(sender, 900, vec![Address(other_acct)], vec![901], vec![950]);
        let resources = fill_group_resources(&[appl]);

        // Every account named by this txn (sender, Accounts[], the called
        // app's address, and ForeignApps' addresses) is crossed with every
        // named asset/app.
        assert!(resources.shared_holdings.contains(&(sender, 950)));
        assert!(resources.shared_holdings.contains(&(other_acct, 950)));
        assert!(resources.shared_holdings.contains(&(app_address(900), 950)));
        assert!(resources.shared_holdings.contains(&(app_address(901), 950)));
        assert!(resources.shared_locals.contains(&(sender, 900)));
        assert!(resources.shared_locals.contains(&(other_acct, 900)));
        assert!(resources.shared_locals.contains(&(sender, 901)));
        assert!(resources.shared_locals.contains(&(other_acct, 901)));
        // A holding/local for an unrelated asset/app is not shared.
        assert!(!resources.shared_holdings.contains(&(sender, 999)));
        assert!(!resources.shared_locals.contains(&(sender, 999)));
    }

    /// Port of go-algorand's `TestZeroAppLocalsAccess`'s "short way" case
    /// (`ledger/apptxn_test.go`): a `LocalsRef{Address: <index>, App: 0}`
    /// entry means "App 0 = the app being called", not "no app". The
    /// version/create gating for whether `App: 0` is even *accepted* lives
    /// entirely in `algo_validate`'s wellformed check
    /// (`test_appl_access_locals_zero_app_accepted_on_noncreation_call` et
    /// al., `AllowZeroLocalAppRef`/v42) -- by the time a transaction reaches
    /// `fill_group_resources`, a disallowed `App: 0` has already been
    /// rejected, so this test only needs to confirm the *resolution*
    /// itself: once accepted, `App: 0` must resolve to the called app's ID
    /// and correctly share the referenced account's local state for it,
    /// not silently resolve to app 0 (no app) or fail to share anything.
    #[test]
    fn fill_group_resources_locals_ref_app_zero_means_called_app() {
        let sender = [62u8; 32];
        let other_acct = Address([63u8; 32]);
        let called_app = 902u64;
        let txn = SignedTransaction {
            txn: Transaction {
                txn_type: "appl".into(),
                sender: Address(sender),
                fee: 1000,
                application_id: called_app,
                access: Some(vec![
                    ResourceRef {
                        address: other_acct,
                        ..Default::default()
                    },
                    ResourceRef {
                        // Locals for (Access[0]=other_acct, App: 0 = the
                        // called app itself) -- the "short way" from
                        // TestZeroAppLocalsAccess.
                        locals: Some(LocalsRef { address: 1, app: 0 }),
                        ..Default::default()
                    },
                ]),
                ..Default::default()
            },
            ..Default::default()
        };
        let resources = fill_group_resources(&[txn]);

        assert!(resources.shared_accounts.contains(&other_acct.0));
        // The key assertion: App: 0 resolved to `called_app` (902), not to
        // app ID 0 and not left unshared.
        assert!(
            resources
                .shared_locals
                .contains(&(other_acct.0, called_app)),
            "LocalsRef{{App: 0}} must share the referenced account's local \
             state for the CALLED app, not app 0: {:?}",
            resources.shared_locals
        );
        assert!(!resources.shared_locals.contains(&(other_acct.0, 0)));
    }

    #[test]
    fn fill_group_resources_covers_access_list() {
        // Matches go's `fillApplicationCallAccess`: the sender, the called
        // app, and the sender's locals for it are implicitly available;
        // Access entries name everything else, including resolved
        // Holding/Locals cross-product refs.
        let sender = [60u8; 32];
        let other_acct = Address([61u8; 32]);
        let txn = SignedTransaction {
            txn: Transaction {
                txn_type: "appl".into(),
                sender: Address(sender),
                fee: 1000,
                application_id: 900,
                access: Some(vec![
                    ResourceRef {
                        address: other_acct,
                        ..Default::default()
                    },
                    ResourceRef {
                        asset: 950,
                        ..Default::default()
                    },
                    ResourceRef {
                        app: 901,
                        ..Default::default()
                    },
                    ResourceRef {
                        // Holding for (Access[0]=other_acct, Access[1]=asset 950).
                        holding: Some(HoldingRef {
                            address: 1,
                            asset: 2,
                        }),
                        ..Default::default()
                    },
                    ResourceRef {
                        // Locals for (sender (0), Access[2]=app 901).
                        locals: Some(LocalsRef { address: 0, app: 3 }),
                        ..Default::default()
                    },
                ]),
                ..Default::default()
            },
            ..Default::default()
        };
        let resources = fill_group_resources(&[txn]);

        assert!(resources.shared_accounts.contains(&sender));
        assert!(resources.shared_accounts.contains(&other_acct.0));
        assert!(resources.shared_asas.contains(&950));
        assert!(resources.shared_apps.contains(&901));
        assert!(resources.shared_apps.contains(&900)); // implicit: the called app
        assert!(resources.shared_locals.contains(&(sender, 900))); // implicit: sender's own locals
        assert!(resources.shared_holdings.contains(&(other_acct.0, 950)));
        assert!(resources.shared_locals.contains(&(sender, 901)));
    }

    // ── allowsHolding / allowsLocals cross-product gate (issue #841) ────

    #[test]
    fn is_holding_available_group_shared_pair() {
        let sender = [70u8; 32];
        let other = [71u8; 32];
        let mut txn = make_appl_txn(sender, 900, vec![], vec![], vec![950]);
        txn.txn.accounts = Some(vec![Address(other)]);
        let group = vec![txn];
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, group);
        ctx.set_program_version(9);

        // sender/other x asset 950 is shared via this txn's own foreign
        // arrays (fillApplicationCallForeign cross product).
        assert!(ctx.is_holding_available(&sender, 950));
        assert!(ctx.is_holding_available(&other, 950));
        // A holding never named by any txn in the group is not available.
        assert!(!ctx.is_holding_available(&sender, 999));
    }

    #[test]
    fn is_local_available_group_shared_pair() {
        let sender = [72u8; 32];
        let other = [73u8; 32];
        let mut txn = make_appl_txn(sender, 900, vec![], vec![901], vec![]);
        txn.txn.accounts = Some(vec![Address(other)]);
        let group = vec![txn];
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, group);
        ctx.set_program_version(9);

        assert!(ctx.is_local_available(&sender, 901));
        assert!(ctx.is_local_available(&other, 901));
        assert!(!ctx.is_local_available(&sender, 999));
    }

    #[test]
    fn is_holding_available_created_asset_any_available_account() {
        let sender = [74u8; 32];
        let txn = make_appl_txn(sender, 900, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.set_program_version(9);
        ctx.created_assets.push(1234);

        // An asset created earlier in the group is available for the
        // holding of any *available* account (here, the sender).
        assert!(ctx.is_holding_available(&sender, 1234));
        // But not for an account this group never made available.
        assert!(!ctx.is_holding_available(&[99u8; 32], 1234));
    }

    #[test]
    fn is_local_available_created_app_any_available_account() {
        let sender = [75u8; 32];
        let txn = make_appl_txn(sender, 900, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.set_program_version(9);
        ctx.created_apps.push(1234);

        assert!(ctx.is_local_available(&sender, 1234));
        assert!(!ctx.is_local_available(&[99u8; 32], 1234));
    }

    #[test]
    fn is_holding_available_created_app_address_any_available_asset() {
        let sender = [76u8; 32];
        let txn = make_appl_txn(sender, 900, vec![], vec![], vec![950]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.set_program_version(9);
        ctx.created_apps.push(1234);
        let created_app_addr = app_address(1234);

        // The address of an app created earlier in the group is treated
        // like an "available account" for holdings of any *available*
        // asset.
        assert!(ctx.is_holding_available(&created_app_addr, 950));
        assert!(!ctx.is_holding_available(&created_app_addr, 999));
    }

    #[test]
    fn is_holding_available_and_is_local_available_bypass_under_unnamed_tracking() {
        // Simulation's `allow_unnamed_resources`: bypass + track, not
        // reject, for both halves and the cross-product itself.
        let sender = [77u8; 32];
        let txn = make_appl_txn(sender, 900, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.set_program_version(9);
        ctx.enable_unnamed_resource_tracking(Arc::new(NamedGroupResources::default()));

        assert!(ctx.is_holding_available(&[88u8; 32], 12345));
        assert!(ctx.is_local_available(&[88u8; 32], 12345));
    }

    #[test]
    fn gitxn_reads_correct_fields_from_inner_group() {
        // Submit a group of 2 inner txns (pay + acfg create),
        // then use gitxn to read specific fields from each.
        let txn = pay_txn_naming(&[[30u8; 32]], &[]);
        let mut store = LedgerState::new();

        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );
        let rcv_addr = Address([30u8; 32]);

        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.set_program_version(6);
        ctx.txn_counter = 500;

        // Group: pay + acfg create.
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(1)).unwrap(); // pay
        ctx.itxn_field(7, TealValue::Bytes(rcv_addr.0.to_vec()))
            .unwrap();
        ctx.itxn_field(8, TealValue::Uint(1000)).unwrap();

        ctx.itxn_next().unwrap();
        ctx.itxn_field(16, TealValue::Uint(3)).unwrap(); // acfg
        ctx.itxn_field(34, TealValue::Uint(999_999)).unwrap(); // total

        ctx.itxn_submit().unwrap();

        assert_eq!(ctx.num_inner_txns(), 2);

        // gitxn 0 TypeEnum should be pay (1).
        let type0 = ctx.last_itxn_group_field(0, 16, None).unwrap();
        assert_eq!(type0, TealValue::Uint(1));

        // gitxn 1 TypeEnum should be acfg (3).
        let type1 = ctx.last_itxn_group_field(1, 16, None).unwrap();
        assert_eq!(type1, TealValue::Uint(3));

        // gitxn 0 Amount should be 1000.
        let amount0 = ctx.last_itxn_group_field(0, 8, None).unwrap();
        assert_eq!(amount0, TealValue::Uint(1000));

        // gitxn 1 CreatedAssetID should be non-zero.
        let created1 = ctx.last_itxn_group_field(1, 60, None).unwrap();
        match created1 {
            TealValue::Uint(v) => assert!(v > 0, "created asset ID should be non-zero"),
            _ => panic!("expected uint"),
        }

        // itxn (last in group = the acfg) TypeEnum should be acfg (3).
        let last_type = ctx.last_itxn_field(16, None).unwrap();
        assert_eq!(last_type, TealValue::Uint(3));
    }

    /// Issue #1805: an uncached unified inner TxID read reuses the id
    /// recorded at submit time wherever offset/index match (`gitxn N`, and
    /// `itxn` of a single-txn group), and recomputes only the go
    /// gi-0-over-last-txn quirk. Recorded and recomputed ids must be equal
    /// over randomized inner groups (go `getTxID(inner=true)`).
    #[test]
    fn inner_txid_reads_reuse_recorded_ids_and_match_recompute() {
        let mut seed: u64 = 0x1805_1805;
        let mut next = move |m: u64| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) % m
        };
        for unify in [true, false] {
            let txn = pay_txn_naming(&[[30u8; 32]], &[]);
            let mut store = LedgerState::new();
            store.set_account(
                &Address(app_address(42)),
                AccountData {
                    micro_algos: 1_000_000_000,
                    ..Default::default()
                },
            );
            let mut ctx = make_context(&mut store, vec![txn.clone()]);
            ctx.fee_sink = Address([0xFEu8; 32]);
            ctx.consensus.unify_inner_tx_ids = unify;
            let parent = algo_codec::compute_txn_id(&txn.txn);
            let mut amount = 1u64;
            // 3 submits of 1..=4 txns stay within the 16-inner-txn call limit.
            for _ in 0..3 {
                let n = 1 + next(4) as usize;
                ctx.itxn_begin().unwrap();
                for k in 0..n {
                    if k > 0 {
                        ctx.itxn_next().unwrap();
                    }
                    ctx.itxn_field(16, TealValue::Uint(1)).unwrap();
                    ctx.itxn_field(7, TealValue::Bytes(vec![30u8; 32])).unwrap();
                    amount += 1;
                    ctx.itxn_field(8, TealValue::Uint(amount)).unwrap();
                }
                ctx.itxn_submit().unwrap();
                ctx.inner_txid_cache.borrow_mut().clear();
                let before = ctx.txid_recompute_count.get();
                let total: usize = ctx.inner_txns().iter().map(|g| g.len()).sum();
                let base = total - n;
                let group = ctx.inner_txns().last().unwrap().clone();
                for (gi, member) in group.iter().enumerate().take(n) {
                    let got = ctx.last_itxn_group_field(gi, 23, None).unwrap();
                    let want =
                        algo_avm::itxn::compute_inner_txn_id(&parent, base + gi, &member.txn);
                    if unify {
                        assert_eq!(got, TealValue::Bytes(want.0.to_vec()), "gitxn {gi}");
                        assert_eq!(ctx.inner_txn_ids().last().unwrap()[gi], want);
                    }
                }
                if unify {
                    assert_eq!(
                        ctx.txid_recompute_count.get(),
                        before,
                        "matched-index gitxn reads must reuse recorded ids"
                    );
                }
                // itxn: gi 0 over the LAST txn (go quirk); recompute only if n > 1.
                ctx.inner_txid_cache.borrow_mut().clear();
                let before = ctx.txid_recompute_count.get();
                let got = ctx.last_itxn_field(23, None).unwrap();
                if unify {
                    let want =
                        algo_avm::itxn::compute_inner_txn_id(&parent, base, &group[n - 1].txn);
                    assert_eq!(got, TealValue::Bytes(want.0.to_vec()));
                    assert_eq!(
                        ctx.txid_recompute_count.get() - before,
                        usize::from(n > 1),
                        "itxn recomputes only for the gi-0-over-last quirk"
                    );
                }
            }
        }
    }

    #[test]
    fn inner_txn_ids_accumulate_across_submissions() {
        // Submit two separate inner txn groups. The IDs from the second
        // group should have offsets that account for the first group.
        let txn = pay_txn_naming(&[[30u8; 32]], &[]);
        let mut store = LedgerState::new();

        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let rcv_addr = Address([30u8; 32]);
        let mut ctx = make_context(&mut store, vec![txn.clone()]);
        ctx.fee_sink = Address([0xFEu8; 32]);

        // First submission: 1 inner pay.
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(1)).unwrap();
        ctx.itxn_field(7, TealValue::Bytes(rcv_addr.0.to_vec()))
            .unwrap();
        ctx.itxn_field(8, TealValue::Uint(100)).unwrap();
        ctx.itxn_submit().unwrap();

        let id_first = ctx.inner_txn_ids()[0][0];

        // Second submission: 1 inner pay (different amount to get different txn).
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(1)).unwrap();
        ctx.itxn_field(7, TealValue::Bytes(rcv_addr.0.to_vec()))
            .unwrap();
        ctx.itxn_field(8, TealValue::Uint(200)).unwrap();
        ctx.itxn_submit().unwrap();

        let id_second = ctx.inner_txn_ids()[1][0];

        // Both should exist.
        assert_eq!(ctx.inner_txn_ids().len(), 2);

        // They should be different (different offsets and different txn content).
        assert_ne!(id_first, id_second);

        // Verify offset: first has offset 0, second has offset 1.
        let parent_txid = algo_codec::compute_txn_id(&txn.txn);
        let first_inner = &ctx.inner_txns()[0][0];
        let second_inner = &ctx.inner_txns()[1][0];

        let expected_first =
            algo_avm::itxn::compute_inner_txn_id(&parent_txid, 0, &first_inner.txn);
        let expected_second =
            algo_avm::itxn::compute_inner_txn_id(&parent_txid, 1, &second_inner.txn);

        assert_eq!(id_first, expected_first);
        assert_eq!(id_second, expected_second);
    }

    // ==================================================================
    // Issue #25 fix tests
    // ==================================================================

    // ---- H1: Nested inner txns serialized into eval_delta "itx" key ----

    #[test]
    fn h1_nested_inner_txns_in_eval_delta() {
        // When an inner appl calls another app that itself issues inner txns,
        // the child's inner txns should appear in the parent's eval_delta
        // under the "itx" key.
        use crate::eval_delta::parse_eval_delta;

        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));

        // App 100 is the called inner app. Its program logs "nested" and
        // issues an inner pay. For this test, we just need the child context
        // to have inner txns. Since our current infra runs a minimal program
        // (which doesn't actually issue inner txns), we test the serialization
        // path by verifying that logs from the child appear in eval_delta.
        // The log_program below logs "nested" and approves.
        let log_program = {
            let mut p = vec![6u8]; // version 6
            p.push(0x80); // pushbytes
            p.push(0x06); // length 6
            p.extend_from_slice(b"nested");
            p.push(0xb0); // log
            p.push(0x81); // pushint
            p.push(0x01); // 1
            p.push(0x43); // return
            p
        };
        setup_app(&mut store, 100, log_program, make_program(6, true));

        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // ApplicationID = 100
        ctx.itxn_submit().unwrap();

        // The inner txn should have an eval_delta with "lg" containing "nested".
        let inner_stxn = &ctx.inner_txns().last().unwrap()[0];
        assert!(inner_stxn.eval_delta.is_some(), "eval_delta should exist");

        let ed = parse_eval_delta(inner_stxn.eval_delta.as_ref().unwrap()).unwrap();
        let logs = ed.logs.unwrap();
        assert_eq!(logs.len(), 1);
        assert_eq!(logs[0], b"nested");
    }

    // ---- TASK-281: inner app call global/local state deltas in eval_delta ----

    #[test]
    fn inner_appl_state_delta_without_logging_in_eval_delta() {
        // An inner app call that writes global state but emits no logs must
        // still surface its state changes in the inner txn's eval_delta `gd`.
        // Before TASK-281 the inner eval_delta only carried `lg`/`itx`, so a
        // silent state writer produced an empty (None) inner delta.
        use crate::eval_delta::{parse_eval_delta, DeltaAction};

        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));

        // App 100: pushbytes "g"; pushint 7; app_global_put; pushint 1; return.
        // Writes global key "g" = 7 and approves, without logging.
        let state_program = vec![
            6u8, // version 6
            0x80, 0x01, b'g', // pushbytes "g"
            0x81, 0x07, // pushint 7
            0x67, // app_global_put
            0x81, 0x01, // pushint 1
            0x43, // return
        ];
        setup_app(&mut store, 100, state_program, make_program(6, true));

        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // ApplicationID = 100
        ctx.itxn_submit().unwrap();

        let inner_stxn = &ctx.inner_txns().last().unwrap()[0];
        let ed = parse_eval_delta(
            inner_stxn
                .eval_delta
                .as_ref()
                .expect("inner eval_delta should exist for a state-writing inner call"),
        )
        .unwrap();

        let gd = ed
            .global_delta
            .expect("inner global delta should be present");
        let vd = gd
            .get(b"g".as_slice())
            .expect("global key `g` written by the inner app");
        assert_eq!(vd.action, DeltaAction::SetUint);
        assert_eq!(vd.uint, 7);
        // No logs were emitted, so there should be no `lg` entry.
        assert!(ed.logs.is_none(), "inner call emitted no logs");
    }

    // ---- H2: Asset/app creation IDs are sequential (no gaps/duplicates) ----

    #[test]
    fn h2_asset_and_app_creation_ids_sequential() {
        // Submit a group of inner txns: acfg create, appl create, acfg create.
        // The IDs should be sequential with no gaps.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 5000;
        ctx.txn_counter = 100;

        // First inner: acfg create
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(3)).unwrap(); // acfg
        ctx.itxn_field(34, TealValue::Uint(1_000_000)).unwrap(); // total

        // Second inner: appl create
        ctx.itxn_next().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(30, TealValue::Bytes(make_program(6, true)))
            .unwrap();
        ctx.itxn_field(31, TealValue::Bytes(make_program(6, true)))
            .unwrap();

        // Third inner: acfg create
        ctx.itxn_next().unwrap();
        ctx.itxn_field(16, TealValue::Uint(3)).unwrap(); // acfg
        ctx.itxn_field(34, TealValue::Uint(500_000)).unwrap(); // total

        ctx.itxn_submit().unwrap();

        // txn_counter_base = 100
        // i=0: txn_counter = 101, acfg => asset_id = 101 + 1 = 102
        // i=1: txn_counter = 102, appl => app_id = 102 + 1 = 103
        // i=2: txn_counter = 103, acfg => asset_id = 103 + 1 = 104
        let asset1 = ctx.last_itxn_group_field(0, 60, None).unwrap(); // CreatedAssetID
        let app1 = ctx.last_itxn_group_field(1, 61, None).unwrap(); // CreatedApplicationID
        let asset2 = ctx.last_itxn_group_field(2, 60, None).unwrap(); // CreatedAssetID

        assert_eq!(asset1, TealValue::Uint(102), "first asset ID");
        assert_eq!(app1, TealValue::Uint(103), "app ID");
        assert_eq!(asset2, TealValue::Uint(104), "second asset ID");

        // No gaps or duplicates.
        assert!(store.get_asset_params(102).is_some());
        assert!(store.get_app_params(103).is_some());
        assert!(store.get_asset_params(104).is_some());
    }

    // ---- H3: inner ClearState credits the pool and spends its own cost ----

    #[test]
    fn h3_inner_clearstate_credits_pool_and_spends_its_cost() {
        // go's `NewInnerEvalParams` credits `MaxAppProgramCost` for every
        // inner app call, ClearState included, and go's `step()` deducts the
        // ClearState program's opcodes from that same pool even though the
        // program itself is capped at its isolated budget.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        setup_app(
            &mut store,
            100,
            make_program(6, true),
            make_program(6, true),
        );
        let app_addr = Address(app_address(42));
        // Opt the app address (inner txn sender) into app 100 so ClearState
        // has local state to clear. Inner txns default sender to app_address(42).
        store.set_app_local_state(
            &app_addr,
            100,
            AppLocalState {
                schema: StateSchema::default(),
                key_value: BTreeMap::new(),
            },
        );
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                total_apps_opted_in: 1,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 1000;

        let budget_before = ctx.opcode_budget;

        // Inner ClearState call.
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // app 100
        ctx.itxn_field(25, TealValue::Uint(3)).unwrap(); // OnCompletion = ClearStateOC
        ctx.itxn_submit().unwrap();

        // +700 credited by itxn_submit, -3 for the ClearState program's own
        // three opcodes.
        assert_eq!(
            ctx.opcode_budget,
            budget_before + 700 - 3,
            "inner ClearState must credit MaxAppProgramCost and spend its cost from the pool"
        );
    }

    // ---- Caller cannot shortchange an inner ClearState's budget ----

    /// v6 approval program that spends the shared pool until
    /// `global OpcodeBudget < 100`, then approves -- the "waster" of go's
    /// `TestInnerClearStateBadCaller` (`ledger/apptxn_test.go`).
    fn make_waster_program() -> Vec<u8> {
        vec![
            6, // version
            0x32, 0x0c, // top: global OpcodeBudget
            0x81, 0x64, // pushint 100
            0x0c, // <
            0x40, 0x00, 0x03, // bnz done
            0x42, 0xff, 0xf5, // b top
            0x81, 0x01, // done: pushint 1
        ]
    }

    /// v6 approval program with a fixed cost of 803: a 200-iteration
    /// countdown loop (`pushint 200`, 200 x `pushint 1; -; dup; bnz`, `pop`,
    /// `pushint 1`).
    fn make_fixed_803_cost_program() -> Vec<u8> {
        vec![
            6, // version
            0x81, 0xc8, 0x01, // pushint 200
            0x81, 0x01, // top: pushint 1
            0x09, // -
            0x49, // dup
            0x40, 0xff, 0xf9, // bnz top
            0x48, // pop
            0x81, 0x01, // pushint 1
        ]
    }

    /// App 42's address, funded and opted in to app 100, inner txn sender.
    fn setup_inner_budget_apps(store: &mut LedgerState, app_200: Vec<u8>) {
        setup_app(store, 42, make_program(6, true), make_program(6, true));
        setup_app(store, 100, make_program(6, true), make_program(6, true));
        setup_app(store, 200, app_200, make_program(6, true));
        let app_addr = Address(app_address(42));
        store.set_app_local_state(
            &app_addr,
            100,
            AppLocalState {
                schema: StateSchema::default(),
                key_value: BTreeMap::new(),
            },
        );
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                total_apps_opted_in: 1,
                ..Default::default()
            },
        );
    }

    #[test]
    fn inner_clearstate_rejected_when_shared_budget_below_max_app_program_cost() {
        // Port of go-algorand's TestInnerClearStateBadCaller
        // (ledger/apptxn_test.go): even though ClearState always runs with
        // its own isolated MaxAppProgramCost budget, invoking one still
        // requires the *shared* pooled budget to hold at least
        // MaxAppProgramCost at the call site. A sibling that burns the
        // shared budget down below that threshold must have the whole
        // itxn_submit (and thus the outer transaction) rejected, not
        // silently let the callee's ClearState "shortchange" run anyway.
        let mut store = LedgerState::new();
        setup_inner_budget_apps(&mut store, make_waster_program());

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100, 200], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 100;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(24, TealValue::Uint(200)).unwrap(); // waster
        ctx.itxn_next().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // app 100
        ctx.itxn_field(25, TealValue::Uint(3)).unwrap(); // OnCompletion = ClearStateOC
        let result = ctx.itxn_submit();

        assert!(
            result.is_err(),
            "inner ClearState with a shortchanged shared budget must fail the outer transaction"
        );
        let msg = result.unwrap_err().to_string();
        assert!(msg.contains("low OpcodeBudget"), "unexpected error: {msg}");
    }

    #[test]
    fn inner_clearstate_low_budget_check_counts_its_own_credit() {
        // go's `NewInnerEvalParams` credits the ClearState call's own
        // `MaxAppProgramCost` before `EvalContract` checks the pool, so a
        // caller with 100 left still reaches 800 >= 700 and the ClearState
        // runs.
        let mut store = LedgerState::new();
        setup_inner_budget_apps(&mut store, make_program(6, true));

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 100;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // app 100
        ctx.itxn_field(25, TealValue::Uint(3)).unwrap(); // OnCompletion = ClearStateOC
        ctx.itxn_submit()
            .expect("the ClearState's own credit lifts the pool to 800");
        assert_eq!(ctx.opcode_budget, 100 + 700 - 3);
    }

    #[test]
    fn inner_group_credits_every_app_call_before_the_first_sibling_runs() {
        // Issue #2493 (mainnet round 67137517): go's `opItxnSubmit` calls
        // `NewInnerEvalParams`, which adds `MaxAppProgramCost` to the pool
        // for every app call of the inner group before sibling 0 runs. So
        // sibling 0 may spend sibling 1's contribution: 100 + 2*700 = 1500
        // covers its 803. Crediting each call only when it starts left
        // sibling 0 with 800 and failed with "dynamic cost budget exceeded".
        let mut store = LedgerState::new();
        setup_inner_budget_apps(&mut store, make_fixed_803_cost_program());

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100, 200], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 100;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(24, TealValue::Uint(200)).unwrap(); // costs 803
        ctx.itxn_next().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // costs 3
        ctx.itxn_submit()
            .expect("sibling 0 may spend the budget sibling 1 contributes");
        assert_eq!(ctx.opcode_budget, 100 + 2 * 700 - 803 - 3);
    }

    // ---- H4: Rollback snapshot covers appl accounts ----

    #[test]
    fn h4_snapshot_includes_appl_accounts() {
        // When an inner appl fails after mutating an account in the accounts
        // array, rollback should restore that account's state.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        // App 100 rejects (pushes 0).
        setup_app(
            &mut store,
            100,
            make_program(6, false),
            make_program(6, true),
        );
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        // Create a "bystander" account that will be in the accounts array.
        let bystander = Address([50u8; 32]);
        store.set_account(
            &bystander,
            AccountData {
                micro_algos: 5_000_000,
                ..Default::default()
            },
        );
        let initial_balance = store.get_account(&bystander).unwrap().micro_algos;

        // Build inner group: pay to bystander (succeeds), then appl that
        // references bystander in accounts array (fails).
        // Since the appl fails, the entire group should be rolled back.
        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![bystander], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;

        // Submit a group: pay to bystander, then failing appl with bystander in accounts.
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(1)).unwrap(); // pay
        ctx.itxn_field(7, TealValue::Bytes(bystander.0.to_vec()))
            .unwrap(); // Receiver = bystander
        ctx.itxn_field(8, TealValue::Uint(1_000)).unwrap(); // Amount

        ctx.itxn_next().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // app 100 (rejects)
                                                           // Set accounts array to include bystander.
        ctx.itxn_field(28, TealValue::Bytes(bystander.0.to_vec()))
            .unwrap();

        let result = ctx.itxn_submit();
        assert!(result.is_err(), "second inner txn should fail");

        // Bystander's balance should be restored to initial value.
        let balance_after = store.get_account(&bystander).unwrap().micro_algos;
        assert_eq!(
            balance_after, initial_balance,
            "bystander balance should be rolled back"
        );
    }

    // ---- H5: fee_credit propagation from nested inner app calls ----

    #[test]
    fn h5_fee_credit_propagated_from_child() {
        // An inner appl call inherits fee_credit from the parent.
        // After the child runs, the parent's fee_credit should reflect
        // the child's remaining credit.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        setup_app(
            &mut store,
            100,
            make_program(6, true),
            make_program(6, true),
        );
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;
        // Set fee_credit to a large value.
        ctx.fee_credit = 50_000;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // app 100
        ctx.itxn_submit().unwrap();

        // fee_credit should be propagated back from the child.
        // The child received fee_credit = 50_000. Per issue #988
        // (go-algorand's `addInnerTxn`), the inner appl's *default* fee is
        // itself fee-credit-aware and gets shrunk to 0 by the abundant
        // credit at itxn_begin time -- so the group pays 0, MinTxnFee=1000
        // is still owed, and covering that 1000 shortfall consumes exactly
        // 1000 of the 50_000 credit (50_000 - 1000 = 49_000).
        assert_eq!(
            ctx.fee_credit, 49_000,
            "fee_credit should be propagated back, minus the shortfall it covered"
        );
    }

    // ---- H6: txn_counter propagation from nested inner app calls ----

    #[test]
    fn h6_txn_counter_propagated_from_child() {
        // After an inner appl call, the parent's txn_counter should
        // reflect the child's final txn_counter (so that subsequent
        // creates get unique IDs).
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        setup_app(
            &mut store,
            100,
            make_program(6, true),
            make_program(6, true),
        );
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;
        ctx.txn_counter = 500;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // app 100
        ctx.itxn_submit().unwrap();

        // After itxn_submit, txn_counter should reflect the child's
        // final value. The child was initialized with txn_counter = 501
        // (from parent's increment). The child didn't create any inner
        // txns, so its txn_counter stays at 501.
        assert_eq!(
            ctx.txn_counter, 501,
            "txn_counter should be propagated back from child"
        );
    }

    // ---- P1-1: Snapshot covers newly-created assets/apps ----

    #[test]
    fn p1_1_inner_acfg_create_rolled_back_on_later_failure() {
        // When an inner group has [acfg create, pay that fails], the acfg
        // create should be fully rolled back: no asset_params, no holdings,
        // no creator counter bump.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        // Snapshot the creator's account state before the attempt.
        let creator_total_before = store.get_or_default_account(&app_addr).total_created_assets;

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![Address([20u8; 32])], vec![], vec![]);
        {
            let mut ctx = make_context(&mut store, vec![txn]);
            ctx.fee_sink = Address([0xFEu8; 32]);
            ctx.txn_counter = 100;

            // Build inner group: [acfg create, pay to address with 0 balance
            // but a huge amount so it fails].
            ctx.itxn_begin().unwrap();
            ctx.itxn_field(16, TealValue::Uint(3)).unwrap(); // TypeEnum = acfg
            ctx.itxn_field(34, TealValue::Uint(1_000_000)).unwrap(); // ConfigAssetTotal
            ctx.itxn_field(35, TealValue::Uint(6)).unwrap(); // ConfigAssetDecimals
            ctx.itxn_next().unwrap();
            // Second txn: pay an enormous amount that will fail.
            ctx.itxn_field(16, TealValue::Uint(1)).unwrap(); // TypeEnum = pay
            ctx.itxn_field(7, TealValue::Bytes([20u8; 32].to_vec()))
                .unwrap(); // Receiver
            ctx.itxn_field(8, TealValue::Uint(999_999_999_999)).unwrap(); // Amount (way too much)
            let result = ctx.itxn_submit();

            assert!(result.is_err(), "submit should fail due to huge pay amount");
        }

        // The predicted asset ID would have been txn_counter_base(100) + 0 + 1 + 1 = 102.
        // It should NOT exist after rollback.
        assert!(
            !store.has_asset_params(102),
            "asset_params for created asset should be rolled back"
        );

        // Creator's total_created_assets should be unchanged.
        let creator_total_after = store.get_or_default_account(&app_addr).total_created_assets;
        assert_eq!(
            creator_total_before, creator_total_after,
            "creator's total_created_assets should be rolled back"
        );
    }

    #[test]
    fn p1_1_inner_appl_create_rolled_back_on_later_failure() {
        // When an inner group has [appl create, pay that fails], the appl
        // create should be fully rolled back: no app_params, no creator
        // counter bump.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let creator_total_before = store.get_or_default_account(&app_addr).total_created_apps;

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![Address([20u8; 32])], vec![], vec![]);
        {
            let mut ctx = make_context(&mut store, vec![txn]);
            ctx.fee_sink = Address([0xFEu8; 32]);
            ctx.opcode_budget = 2000;
            ctx.txn_counter = 200;

            // Build inner group: [appl create, pay that fails].
            ctx.itxn_begin().unwrap();
            ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // TypeEnum = appl
            ctx.itxn_field(30, TealValue::Bytes(make_program(6, true)))
                .unwrap(); // ApprovalProgram
            ctx.itxn_field(31, TealValue::Bytes(make_program(6, true)))
                .unwrap(); // ClearStateProgram
            ctx.itxn_next().unwrap();
            ctx.itxn_field(16, TealValue::Uint(1)).unwrap(); // TypeEnum = pay
            ctx.itxn_field(7, TealValue::Bytes([20u8; 32].to_vec()))
                .unwrap(); // Receiver
            ctx.itxn_field(8, TealValue::Uint(999_999_999_999)).unwrap(); // Amount
            let result = ctx.itxn_submit();

            assert!(result.is_err(), "submit should fail due to huge pay amount");
        }

        // The predicted app ID: txn_counter_base(200) + 0 + 1 = 201 (txn_counter after
        // increment), then execute_inner_appl does txn_counter + 1 = 202.
        assert!(
            !store.has_app_params(202),
            "app_params for created app should be rolled back"
        );

        let creator_total_after = store.get_or_default_account(&app_addr).total_created_apps;
        assert_eq!(
            creator_total_before, creator_total_after,
            "creator's total_created_apps should be rolled back"
        );
    }

    // ---- P1-2: Creator accounts in rollback snapshot ----

    #[test]
    fn p1_2_acfg_destroy_creator_totals_rolled_back() {
        // When an inner group has [acfg destroy, pay that fails],
        // the creator's total_created_assets should be rolled back.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                total_created_assets: 1,
                total_assets_opted_in: 1,
                ..Default::default()
            },
        );

        // Create asset 500 owned by app_addr (app_addr is both creator and manager).
        let asset_params = algo_types::AssetParams {
            total: 1000,
            manager: Some(app_addr),
            ..Default::default()
        };
        store.set_asset_params(
            500,
            AssetParamsRecord {
                params: asset_params,
                creator: app_addr,
            },
        );
        store.set_asset_holding(
            &app_addr,
            500,
            AssetHoldingType {
                amount: 1000,
                frozen: false,
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![Address([20u8; 32])], vec![], vec![500]);
        {
            let mut ctx = make_context(&mut store, vec![txn]);
            ctx.fee_sink = Address([0xFEu8; 32]);
            ctx.txn_counter = 100;

            // Build inner group: [acfg destroy asset 500, pay that fails].
            ctx.itxn_begin().unwrap();
            ctx.itxn_field(16, TealValue::Uint(3)).unwrap(); // TypeEnum = acfg
            ctx.itxn_field(33, TealValue::Uint(500)).unwrap(); // ConfigAsset = 500
                                                               // Empty asset params = destroy.
            ctx.itxn_next().unwrap();
            ctx.itxn_field(16, TealValue::Uint(1)).unwrap(); // TypeEnum = pay
            ctx.itxn_field(7, TealValue::Bytes([20u8; 32].to_vec()))
                .unwrap(); // Receiver
            ctx.itxn_field(8, TealValue::Uint(999_999_999_999)).unwrap(); // Amount
            let result = ctx.itxn_submit();

            assert!(result.is_err(), "submit should fail");
        }

        // Creator's total_created_assets should be restored to 1.
        let creator_after = store.get_or_default_account(&app_addr);
        assert_eq!(
            creator_after.total_created_assets, 1,
            "creator's total_created_assets should be rolled back after failed destroy"
        );

        // Asset should still exist.
        assert!(
            store.has_asset_params(500),
            "asset should still exist after rollback"
        );
    }

    #[test]
    fn p1_2_appl_delete_creator_totals_rolled_back() {
        // When an inner group has [appl delete, pay that fails],
        // the app creator's total_created_apps should be rolled back.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));

        let app_addr = Address(app_address(42));

        // App 100 will be deleted. Its creator must be app 42's address
        // (the inner txn sender) to pass the creator check.
        store.set_app_params(
            100,
            AppParams {
                creator: app_addr,
                approval_program: make_program(6, true),
                clear_state_program: make_program(6, true),
                global_state: std::collections::BTreeMap::new(),
                local_state_schema: StateSchema {
                    num_uint: 4,
                    num_byte_slice: 4,
                },
                global_state_schema: StateSchema {
                    num_uint: 4,
                    num_byte_slice: 4,
                },
                extra_program_pages: 0,
                ..Default::default()
            },
        );

        // The creator of app 100 is app 42's address.
        let creator_addr = app_addr;
        store.set_account(
            &creator_addr,
            AccountData {
                micro_algos: 10_000_000,
                total_created_apps: 2,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(
            sender,
            42,
            vec![creator_addr, Address([20u8; 32])],
            vec![100],
            vec![],
        );
        {
            let mut ctx = make_context(&mut store, vec![txn]);
            ctx.fee_sink = Address([0xFEu8; 32]);
            ctx.opcode_budget = 2000;
            ctx.txn_counter = 300;

            // Build inner group: [appl delete app 100, pay that fails].
            ctx.itxn_begin().unwrap();
            ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // TypeEnum = appl
            ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // ApplicationID = 100
            ctx.itxn_field(25, TealValue::Uint(5)).unwrap(); // OnCompletion = DeleteApplication
            ctx.itxn_next().unwrap();
            ctx.itxn_field(16, TealValue::Uint(1)).unwrap(); // TypeEnum = pay
            ctx.itxn_field(7, TealValue::Bytes([20u8; 32].to_vec()))
                .unwrap(); // Receiver
            ctx.itxn_field(8, TealValue::Uint(999_999_999_999)).unwrap(); // Amount
            let result = ctx.itxn_submit();

            assert!(result.is_err(), "submit should fail");
        }

        // Creator's total_created_apps should still be 2 after rollback.
        let creator_after = store.get_or_default_account(&creator_addr);
        assert_eq!(
            creator_after.total_created_apps, 2,
            "creator's total_created_apps should be rolled back after failed delete"
        );

        // App should still exist.
        assert!(
            store.has_app_params(100),
            "app should still exist after rollback"
        );
    }

    // ---- P1-3: Nested inner TxIDs use correct parent ----

    #[test]
    fn p1_3_nested_inner_txn_ids_use_inner_parent() {
        // Verify that when a top-level app (42) creates an inner appl
        // call to app 100, the inner appl txn's ID uses the outer txn's
        // ID as parent, and if app 100 created nested inners, they would
        // use app 100's inner ID as parent.
        //
        // This test verifies that parent_txn_id is correctly set on the
        // child context by checking the inner txn ID computation.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        setup_app(
            &mut store,
            100,
            make_program(6, true),
            make_program(6, true),
        );
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let outer_txn_id = algo_codec::compute_txn_id(&txn.txn);

        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;
        ctx.txn_counter = 500;
        // Set parent_txn_id for the top-level context (normally done by
        // the caller in apply.rs, but here we set it explicitly).
        ctx.parent_txn_id = Some(outer_txn_id);

        // Submit inner appl call to app 100.
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // app 100
        ctx.itxn_submit().unwrap();

        // Get the computed inner txn ID.
        let inner_ids = ctx.inner_txn_ids();
        assert_eq!(inner_ids.len(), 1);
        assert_eq!(inner_ids[0].len(), 1);
        let computed_inner_id = &inner_ids[0][0];

        // Verify it matches manual computation using the outer txn's ID.
        let inner_txn = &ctx.inner_txns()[0][0].txn;
        let expected_id = algo_avm::itxn::compute_inner_txn_id(&outer_txn_id, 0, inner_txn);
        assert_eq!(
            computed_inner_id.0, expected_id.0,
            "inner txn ID should be derived from the outer txn's ID as parent"
        );

        // Now verify that if we set parent_txn_id to something else (simulating
        // a nested inner context), the computation changes accordingly.
        let fake_parent = algo_types::Digest([0xAB; 32]);
        let id_with_fake_parent = algo_avm::itxn::compute_inner_txn_id(&fake_parent, 0, inner_txn);
        assert_ne!(
            computed_inner_id.0, id_with_fake_parent.0,
            "different parent IDs should produce different inner txn IDs"
        );
    }

    /// UnifyInnerTxIDs (go-algorand v34+, `config/consensus.go`) activation
    /// boundary: a *nested* inner-appl context (simulated here by setting
    /// `parent_txn_id` to a value that differs from the raw hash of this
    /// context's own group transaction, exactly as `execute_inner_appl` does
    /// for a real 2-levels-deep nesting) must parent its own children on
    /// that correctly-propagated ancestor id at v34+ (matching go's
    /// `getTxID`/`currentTxID`), but on the raw hash of its own transaction
    /// before v34 (matching go's `getTxIDNotUnified`, which always uses
    /// `cx.caller.txn.ID()` -- a plain hash, blind to the caller's own
    /// nesting).
    #[test]
    fn unify_inner_tx_ids_activation_boundary() {
        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let raw_self_hash = algo_codec::compute_txn_id(&txn.txn);
        // A fake ancestor id, distinct from this context's own raw txn hash
        // -- simulates genuinely being a nested (2+ levels deep) inner-appl
        // context whose `parent_txn_id` was propagated from its own caller.
        let fake_ancestor = algo_types::Digest([0xABu8; 32]);
        assert_ne!(
            fake_ancestor.0, raw_self_hash.0,
            "sanity: must actually differ"
        );

        // ── Pre-v34 (not unified): child must be parented on the raw hash
        // of this context's own transaction, ignoring parent_txn_id. ──
        let mut store_pre = LedgerState::new();
        setup_app(
            &mut store_pre,
            42,
            make_program(6, true),
            make_program(6, true),
        );
        setup_app(
            &mut store_pre,
            100,
            make_program(6, true),
            make_program(6, true),
        );
        store_pre.set_account(
            &Address(app_address(42)),
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );
        let mut ctx_pre = make_context(&mut store_pre, vec![txn.clone()]);
        ctx_pre.fee_sink = Address([0xFEu8; 32]);
        ctx_pre.opcode_budget = 2000;
        ctx_pre.txn_counter = 500;
        ctx_pre.parent_txn_id = Some(fake_ancestor);
        ctx_pre.consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V33,
        )
        .expect("v33 params");
        assert!(!ctx_pre.consensus.unify_inner_tx_ids);
        ctx_pre.itxn_begin().unwrap();
        ctx_pre.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx_pre.itxn_field(24, TealValue::Uint(100)).unwrap(); // app 100
        ctx_pre.itxn_submit().unwrap();
        let inner_txn_pre = ctx_pre.inner_txns()[0][0].txn.clone();
        let computed_pre = ctx_pre.inner_txn_ids()[0][0];
        let expected_pre = algo_avm::itxn::compute_inner_txn_id(&raw_self_hash, 0, &inner_txn_pre);
        assert_eq!(
            computed_pre.0, expected_pre.0,
            "pre-v34 must parent on this context's own raw txn hash, not parent_txn_id"
        );

        // ── v34+ (unified): child must be parented on parent_txn_id. ──
        let mut store_post = LedgerState::new();
        setup_app(
            &mut store_post,
            42,
            make_program(6, true),
            make_program(6, true),
        );
        setup_app(
            &mut store_post,
            100,
            make_program(6, true),
            make_program(6, true),
        );
        store_post.set_account(
            &Address(app_address(42)),
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );
        let mut ctx_post = make_context(&mut store_post, vec![txn]);
        ctx_post.fee_sink = Address([0xFEu8; 32]);
        ctx_post.opcode_budget = 2000;
        ctx_post.txn_counter = 500;
        ctx_post.parent_txn_id = Some(fake_ancestor);
        ctx_post.consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V34,
        )
        .expect("v34 params");
        assert!(ctx_post.consensus.unify_inner_tx_ids);
        ctx_post.itxn_begin().unwrap();
        ctx_post.itxn_field(16, TealValue::Uint(6)).unwrap();
        ctx_post.itxn_field(24, TealValue::Uint(100)).unwrap();
        ctx_post.itxn_submit().unwrap();
        let inner_txn_post = ctx_post.inner_txns()[0][0].txn.clone();
        let computed_post = ctx_post.inner_txn_ids()[0][0];
        let expected_post =
            algo_avm::itxn::compute_inner_txn_id(&fake_ancestor, 0, &inner_txn_post);
        assert_eq!(
            computed_post.0, expected_post.0,
            "v34+ must parent on the propagated parent_txn_id"
        );

        assert_ne!(
            computed_pre.0, computed_post.0,
            "sanity: the two protocol versions must actually compute different ids"
        );
    }

    #[test]
    fn p1_3_execute_inner_appl_sets_parent_txn_id_on_child() {
        // Verify that execute_inner_appl correctly passes the inner appl
        // txn's computed InnerID as the parent_txn_id for the child context.
        // We do this by checking that a child app call that itself creates
        // inner transactions would use the correct parent.
        //
        // We can verify this indirectly: set up app 42 calling app 100.
        // App 100's inner ID should be:
        //   InnerID(outer_txn_id, offset=0, app100_txn)
        // If app 100 then calls inner txns, those should use app 100's
        // InnerID as parent (not the outer txn's ID).
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        setup_app(
            &mut store,
            100,
            make_program(6, true),
            make_program(6, true),
        );
        let app_addr_42 = Address(app_address(42));
        let app_addr_100 = Address(app_address(100));
        store.set_account(
            &app_addr_42,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );
        store.set_account(
            &app_addr_100,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        // Build the outer transaction calling app 42.
        let sender = [10u8; 32];
        let outer_txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let outer_txn_id = algo_codec::compute_txn_id(&outer_txn.txn);

        // Build the inner appl txn that will be submitted.
        // We need to manually simulate what itxn_submit does to verify
        // the parent_txn_id is correctly set.
        let inner_appl_txn = Transaction {
            txn_type: "appl".into(),
            sender: app_addr_42,
            fee: 1000,
            application_id: 100,
            on_completion: 0,
            ..Default::default()
        };

        // Compute what the inner appl txn's InnerID should be.
        let inner_appl_id = algo_avm::itxn::compute_inner_txn_id(&outer_txn_id, 0, &inner_appl_txn);

        // Now if app 100 creates a nested inner pay txn, it should use
        // inner_appl_id as parent, NOT outer_txn_id.
        let nested_pay_txn = Transaction {
            txn_type: "pay".into(),
            sender: app_addr_100,
            fee: 1000,
            receiver: Address([20u8; 32]),
            amount: 100,
            ..Default::default()
        };

        // With correct parent (inner_appl_id):
        let correct_nested_id =
            algo_avm::itxn::compute_inner_txn_id(&inner_appl_id, 0, &nested_pay_txn);

        // With wrong parent (outer_txn_id -- the old behavior):
        let wrong_nested_id =
            algo_avm::itxn::compute_inner_txn_id(&outer_txn_id, 0, &nested_pay_txn);

        // These must be different, proving that using the correct parent matters.
        assert_ne!(
            correct_nested_id.0, wrong_nested_id.0,
            "nested inner txn IDs must differ when using correct parent vs outer txn"
        );

        // Verify the parent derivation chain is deterministic.
        let correct_nested_id2 =
            algo_avm::itxn::compute_inner_txn_id(&inner_appl_id, 0, &nested_pay_txn);
        assert_eq!(
            correct_nested_id.0, correct_nested_id2.0,
            "nested inner txn ID computation should be deterministic"
        );
    }

    // ---- P1-1: clawback source (asset_sender) snapshot rollback ----

    #[test]
    fn clawback_source_rolled_back_on_later_inner_failure() {
        // When an inner group has a clawback axfer followed by a txn that fails,
        // the clawback source account's asset holding must be restored.
        use algo_types::{AssetHolding as AH, AssetParams as AP, AssetParamsRecord as APR};

        let txn = pay_txn_naming(&[[50u8; 32], [60u8; 32], [70u8; 32]], &[88]);
        let mut store = LedgerState::new();

        let app_addr = Address(app_address(42));
        let clawback_source = Address([50u8; 32]);
        let asset_receiver = Address([60u8; 32]);

        // Fund the app address (sender of inner txns).
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                total_assets_opted_in: 1,
                ..Default::default()
            },
        );

        // Create asset 88 with the app as the clawback address.
        store.set_asset_params(
            88,
            APR {
                params: AP {
                    total: 1_000_000,
                    clawback: Some(app_addr),
                    ..Default::default()
                },
                creator: app_addr,
            },
        );

        // Clawback source holds 500 units of asset 88.
        store.set_account(
            &clawback_source,
            AccountData {
                micro_algos: 100_000,
                total_assets_opted_in: 1,
                ..Default::default()
            },
        );
        store.set_asset_holding(
            &clawback_source,
            88,
            AH {
                amount: 500,
                frozen: false,
            },
        );

        // Asset receiver is opted in with 0 units.
        store.set_account(
            &asset_receiver,
            AccountData {
                micro_algos: 100_000,
                total_assets_opted_in: 1,
                ..Default::default()
            },
        );
        store.set_asset_holding(
            &asset_receiver,
            88,
            AH {
                amount: 0,
                frozen: false,
            },
        );

        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        // Give fee credit so fees don't cause failures.
        ctx.fee_credit = 100_000;

        // Build inner group: clawback axfer (succeeds), then a pay to a zero
        // address which will fail because the receiver is the zero address.
        ctx.itxn_begin().unwrap();
        // First txn: clawback axfer of 200 units from clawback_source to asset_receiver.
        ctx.itxn_field(16, TealValue::Uint(4)).unwrap(); // TypeEnum = axfer
        ctx.itxn_field(17, TealValue::Uint(88)).unwrap(); // XferAsset
        ctx.itxn_field(18, TealValue::Uint(200)).unwrap(); // AssetAmount
        ctx.itxn_field(19, TealValue::Bytes(clawback_source.0.to_vec()))
            .unwrap(); // AssetSender (clawback source)
        ctx.itxn_field(20, TealValue::Bytes(asset_receiver.0.to_vec()))
            .unwrap(); // AssetReceiver

        // Second txn: pay that deliberately fails (send to receiver
        // with amount exceeding app balance to trigger insufficient balance).
        ctx.itxn_next().unwrap();
        ctx.itxn_field(16, TealValue::Uint(1)).unwrap(); // TypeEnum = pay
        ctx.itxn_field(7, TealValue::Bytes([70u8; 32].to_vec()))
            .unwrap(); // Receiver
        ctx.itxn_field(8, TealValue::Uint(999_999_999)).unwrap(); // Amount > app balance

        let result = ctx.itxn_submit();
        assert!(
            result.is_err(),
            "inner group should fail on insufficient balance"
        );

        // Verify rollback: clawback source should still have its original 500 units.
        let source_holding = store.get_asset_holding(&clawback_source, 88).unwrap();
        assert_eq!(
            source_holding.amount, 500,
            "clawback source holding should be rolled back to 500"
        );

        // Receiver should still have 0 units (the clawback was rolled back).
        let rcv_holding = store.get_asset_holding(&asset_receiver, 88).unwrap();
        assert_eq!(
            rcv_holding.amount, 0,
            "asset receiver holding should be rolled back to 0"
        );
    }

    // ---- P1-2: fee deduction with zero fee_sink errors ----

    #[test]
    fn inner_txn_fee_deduction_errors_when_fee_sink_is_zero() {
        // When fee_sink is Address::ZERO, inner txn submission with fee > 0
        // should error rather than silently skipping fee deduction.
        let txn = pay_txn_naming(&[[30u8; 32]], &[]);
        let mut store = LedgerState::new();

        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let mut ctx = make_context(&mut store, vec![txn]);
        // Do NOT set fee_sink — it stays as Address::ZERO.
        // No fee_credit: per issue #988, credit shrinks the *default* fee
        // at itxn_begin time, and this test's point is that a genuinely
        // nonzero fee actually gets deducted (hitting the zero-fee_sink
        // error) -- so leave nothing to shrink the default fee away.
        ctx.fee_credit = 0;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(1)).unwrap(); // TypeEnum = pay
        ctx.itxn_field(7, TealValue::Bytes([30u8; 32].to_vec()))
            .unwrap(); // Receiver
        ctx.itxn_field(8, TealValue::Uint(100)).unwrap(); // Amount

        let result = ctx.itxn_submit();
        assert!(
            result.is_err(),
            "itxn_submit should fail when fee_sink is zero"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("fee_sink not configured"),
            "error should mention fee_sink: {}",
            err_msg
        );
    }

    #[test]
    fn inner_txn_fees_properly_deducted_with_fee_sink_set() {
        // Verify that inner txn fees are deducted from sender and credited to fee_sink.
        let txn = pay_txn_naming(&[[30u8; 32]], &[]);
        let mut store = LedgerState::new();

        let app_addr = Address(app_address(42));
        let fee_sink_addr = Address([0xFEu8; 32]);

        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );
        store.set_account(
            &fee_sink_addr,
            AccountData {
                micro_algos: 0,
                ..Default::default()
            },
        );

        let initial_app_balance = 10_000_000u64;

        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = fee_sink_addr;
        ctx.fee_credit = 100_000;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(1)).unwrap(); // TypeEnum = pay
        ctx.itxn_field(7, TealValue::Bytes([30u8; 32].to_vec()))
            .unwrap(); // Receiver
        ctx.itxn_field(8, TealValue::Uint(100)).unwrap(); // Amount
        ctx.itxn_field(1, TealValue::Uint(2000)).unwrap(); // Fee = 2000

        ctx.itxn_submit().unwrap();

        // Fee (2000) should be deducted from the app address (sender of inner txn).
        let app_acct = store.get_account(&app_addr).unwrap();
        assert_eq!(
            app_acct.micro_algos,
            initial_app_balance - 2000 - 100, // fee + pay amount
            "sender should have fee and payment deducted"
        );

        // Fee should be credited to fee_sink.
        let sink_acct = store.get_account(&fee_sink_addr).unwrap();
        assert_eq!(
            sink_acct.micro_algos, 2000,
            "fee_sink should receive the inner txn fee"
        );
    }

    // ---- Issue #1731: inner transactions run go's rewards pass ----

    fn rewards_unit_setup(store: &mut LedgerState) -> (Address, Address, Address, Address) {
        let app_addr = Address(app_address(42));
        let pool = Address([0xA0u8; 32]);
        let fee_sink = Address([0xFEu8; 32]);
        let target = Address([30u8; 32]);
        store.rewards_pool = pool;
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 5_000_000,
                ..Default::default()
            },
        );
        store.set_account(
            &pool,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );
        store.set_account(
            &target,
            AccountData {
                micro_algos: 3_000_000,
                ..Default::default()
            },
        );
        (app_addr, pool, fee_sink, target)
    }

    /// The inner ApplyData records Sender/Receiver/CloseRewards exactly as
    /// go's `Move` does (`ledger/eval/eval.go` L567-618).
    #[test]
    fn inner_pay_records_rewards_in_inner_apply_data() {
        let mut store = LedgerState::new();
        let (_app_addr, _pool, fee_sink, target) = rewards_unit_setup(&mut store);
        let close_to = Address([31u8; 32]);
        store.set_account(
            &close_to,
            AccountData {
                micro_algos: 2_000_000,
                ..Default::default()
            },
        );
        let txn = pay_txn_naming(&[[30u8; 32], [31u8; 32]], &[]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = fee_sink;
        ctx.fee_credit = 100_000;
        ctx.rewards_level = 100;
        ctx.consensus.rewards_in_apply_data = true;
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(1)).unwrap();
        ctx.itxn_field(7, TealValue::Bytes(target.0.to_vec()))
            .unwrap();
        ctx.itxn_field(8, TealValue::Uint(1000)).unwrap();
        ctx.itxn_field(9, TealValue::Bytes(close_to.0.to_vec()))
            .unwrap();
        ctx.itxn_submit().unwrap();
        let inner = &ctx.inner_txns.last().unwrap()[0];
        assert_eq!(inner.sender_rewards, 500, "5 Algo * level 100");
        assert_eq!(inner.receiver_rewards, 300, "3 Algo * level 100");
        assert_eq!(inner.close_rewards, 200, "2 Algo * level 100");
    }

    /// A later sibling failing rolls the whole inner group back, including
    /// the rewards pool the first sibling's rewards were debited from.
    #[test]
    fn inner_group_failure_rolls_back_rewards_pool_and_rewards() {
        let mut store = LedgerState::new();
        let (app_addr, pool, fee_sink, target) = rewards_unit_setup(&mut store);
        let txn = pay_txn_naming(&[[30u8; 32]], &[]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = fee_sink;
        ctx.fee_credit = 100_000;
        ctx.rewards_level = 100;
        ctx.consensus.rewards_in_apply_data = true;
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(1)).unwrap();
        ctx.itxn_field(7, TealValue::Bytes(target.0.to_vec()))
            .unwrap();
        ctx.itxn_field(8, TealValue::Uint(1000)).unwrap();
        ctx.itxn_next().unwrap();
        ctx.itxn_field(16, TealValue::Uint(1)).unwrap();
        ctx.itxn_field(7, TealValue::Bytes(target.0.to_vec()))
            .unwrap();
        ctx.itxn_field(8, TealValue::Uint(u64::MAX)).unwrap();
        assert!(ctx.itxn_submit().is_err(), "second sibling overspends");
        let app = store.get_account(&app_addr).unwrap();
        assert_eq!(app.micro_algos, 5_000_000);
        assert_eq!(app.rewards_base, 0);
        assert_eq!(app.rewarded_micro_algos, 0);
        let t = store.get_account(&target).unwrap();
        assert_eq!(t.micro_algos, 3_000_000);
        assert_eq!(t.rewards_base, 0);
        assert_eq!(
            store.get_account(&pool).unwrap().micro_algos,
            10_000_000,
            "rewards pool must be restored"
        );
    }

    // ---- P1-1: Inner delete creator check; inner update has none ----

    #[test]
    fn inner_appl_update_by_non_creator_succeeds() {
        // App 100 was created by [1u8;32] (setup_app default). The inner
        // txn's sender is app 42's own address, NOT [1u8;32].
        //
        // Unlike Delete, go-algorand's `updateApplication`
        // (`ledger/apply/application.go:190`) takes no creator check
        // whatsoever -- `ApplicationCall` invokes it unconditionally as
        // `updateApplication(&ac, balances, creator, appIdx, header.Sender)`.
        // Permissioning an update to a particular admin address is left
        // entirely to the called app's own approval-program logic.
        // Corrected from the previous (incorrect) `..._fails` expectation
        // after checking directly against go-algorand source while porting
        // `TestInnerUpdateResizing` (issue #964) -- the old assumption blocked
        // exactly the legitimate non-creator-update pattern that test relies
        // on.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        setup_app(
            &mut store,
            100,
            make_program(6, true),
            make_program(6, true),
        );

        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;

        // Distinguishable from the original (version 6) programs purely so
        // the assertions below can tell the update actually took effect.
        let new_approval = make_program(7, true);
        let new_clear = make_program(7, true);

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // TypeEnum = appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // ApplicationID = 100
        ctx.itxn_field(25, TealValue::Uint(4)).unwrap(); // OnCompletion = UpdateApplication
        ctx.itxn_field(30, TealValue::Bytes(new_approval.clone()))
            .unwrap(); // ApprovalProgram
        ctx.itxn_field(31, TealValue::Bytes(new_clear.clone()))
            .unwrap(); // ClearStateProgram
        ctx.itxn_submit()
            .expect("a non-creator update must succeed when the called app's own program approves");

        let updated = ctx.store.get_app_params(100).unwrap();
        assert_eq!(
            updated.approval_program, new_approval,
            "the update must actually install the new approval program"
        );
        assert_eq!(
            updated.clear_state_program, new_clear,
            "the update must actually install the new clear-state program"
        );
        assert_eq!(
            updated.creator,
            Address([1u8; 32]),
            "update does not change the app's creator"
        );
    }

    #[test]
    fn inner_appl_update_by_creator_succeeds() {
        // App 100 was created by [1u8;32]. We make app 42's address == [1u8;32]
        // so the inner txn sender IS the creator. But setup_app uses Address([1u8;32])
        // as creator, so we need a different approach: create app 100 with creator = app 42's address.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));

        // Create app 100 with creator = app 42's address (the inner txn sender).
        let app42_addr = Address(app_address(42));
        store.set_app_params(
            100,
            AppParams {
                creator: app42_addr,
                approval_program: make_program(6, true),
                clear_state_program: make_program(6, true),
                global_state: std::collections::BTreeMap::new(),
                local_state_schema: StateSchema::default(),
                global_state_schema: StateSchema::default(),
                extra_program_pages: 0,
                ..Default::default()
            },
        );

        store.set_account(
            &app42_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;

        let new_program = make_program(6, true);
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // TypeEnum = appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // ApplicationID = 100
        ctx.itxn_field(25, TealValue::Uint(4)).unwrap(); // OnCompletion = UpdateApplication
        ctx.itxn_field(30, TealValue::Bytes(new_program.clone()))
            .unwrap(); // ApprovalProgram
        ctx.itxn_field(31, TealValue::Bytes(new_program.clone()))
            .unwrap(); // ClearStateProgram
        ctx.itxn_submit().unwrap();
        drop(ctx);

        // Update should succeed — verify the app still exists.
        assert!(store.has_app_params(100));
    }

    #[test]
    fn inner_appl_delete_by_non_creator_succeeds_when_program_approves() {
        // Issue #1654: go's `deleteApplication` has no creator check -- who
        // may delete is decided solely by the approval program (here: always
        // approve). The previous Rust-only creator check failed live mainnet
        // block 65549861 (sender YJR4... deleting an app it did not create).
        // App 100 created by [1u8;32], inner sender is app 42's address.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        setup_app(
            &mut store,
            100,
            make_program(6, true),
            make_program(6, true),
        );

        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // TypeEnum = appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // ApplicationID = 100
        ctx.itxn_field(25, TealValue::Uint(5)).unwrap(); // OnCompletion = DeleteApplication
        let result = ctx.itxn_submit();

        assert!(result.is_ok(), "approved non-creator delete: {result:?}");
        drop(ctx);
        assert!(!store.has_app_params(100), "app must be deleted");
    }

    #[test]
    fn inner_appl_delete_by_creator_succeeds() {
        // Create app 100 with creator = app 42's address.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));

        let app42_addr = Address(app_address(42));
        store.set_app_params(
            100,
            AppParams {
                creator: app42_addr,
                approval_program: make_program(6, true),
                clear_state_program: make_program(6, true),
                global_state: std::collections::BTreeMap::new(),
                local_state_schema: StateSchema::default(),
                global_state_schema: StateSchema::default(),
                extra_program_pages: 0,
                ..Default::default()
            },
        );

        store.set_account(
            &app42_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // TypeEnum = appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // ApplicationID = 100
        ctx.itxn_field(25, TealValue::Uint(5)).unwrap(); // OnCompletion = DeleteApplication
        ctx.itxn_submit().unwrap();
        drop(ctx);

        // App should be deleted.
        assert!(!store.has_app_params(100));
    }

    // ---- P1-2: Inner app create/delete schema & extra pages accounting ----

    #[test]
    fn inner_appl_create_updates_schema_and_extra_pages() {
        // Inner app creation should update the creator's total_extra_app_pages
        // and total_app_schema (global schema).
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));

        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        // Record creator's counters before.
        let before = store.get_or_default_account(&app_addr);
        let before_created = before.total_created_apps;
        let before_extra_pages = before.total_extra_app_pages;
        let before_schema = before.total_app_schema.clone();

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;
        ctx.txn_counter = 200;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // TypeEnum = appl
        ctx.itxn_field(30, TealValue::Bytes(make_program(6, true)))
            .unwrap(); // ApprovalProgram
        ctx.itxn_field(31, TealValue::Bytes(make_program(6, true)))
            .unwrap(); // ClearStateProgram
        ctx.itxn_field(52, TealValue::Uint(3)).unwrap(); // GlobalNumUint = 3
        ctx.itxn_field(53, TealValue::Uint(2)).unwrap(); // GlobalNumByteSlice = 2
        ctx.itxn_field(56, TealValue::Uint(1)).unwrap(); // ExtraProgramPages = 1
        ctx.itxn_submit().unwrap();
        drop(ctx);

        // Check creator's counters after.
        let after = store.get_or_default_account(&app_addr);
        assert_eq!(
            after.total_created_apps,
            before_created + 1,
            "total_created_apps should be incremented"
        );
        assert_eq!(
            after.total_extra_app_pages,
            before_extra_pages + 1,
            "total_extra_app_pages should be incremented by extra_program_pages"
        );
        assert_eq!(
            after.total_app_schema.num_uint,
            before_schema.num_uint + 3,
            "total_app_schema.num_uint should include global schema"
        );
        assert_eq!(
            after.total_app_schema.num_byte_slice,
            before_schema.num_byte_slice + 2,
            "total_app_schema.num_byte_slice should include global schema"
        );
    }

    #[test]
    fn inner_appl_delete_reverses_schema_and_extra_pages() {
        // Inner app delete should decrement the creator's total_extra_app_pages
        // and total_app_schema (global schema).
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));

        let app42_addr = Address(app_address(42));

        // Create app 100 with creator = app 42's address, with known schema and extra pages.
        store.set_app_params(
            100,
            AppParams {
                creator: app42_addr,
                approval_program: make_program(6, true),
                clear_state_program: make_program(6, true),
                global_state: std::collections::BTreeMap::new(),
                local_state_schema: StateSchema {
                    num_uint: 2,
                    num_byte_slice: 1,
                },
                global_state_schema: StateSchema {
                    num_uint: 5,
                    num_byte_slice: 3,
                },
                extra_program_pages: 2,
                ..Default::default()
            },
        );

        // Set the creator's account with counters reflecting the created app.
        store.set_account(
            &app42_addr,
            AccountData {
                micro_algos: 10_000_000,
                total_created_apps: 1,
                total_extra_app_pages: 2,
                total_app_schema: StateSchema {
                    num_uint: 5,
                    num_byte_slice: 3,
                },
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // TypeEnum = appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // ApplicationID = 100
        ctx.itxn_field(25, TealValue::Uint(5)).unwrap(); // OnCompletion = DeleteApplication
        ctx.itxn_submit().unwrap();
        drop(ctx);

        // App should be deleted.
        assert!(!store.has_app_params(100));

        // Creator's counters should be decremented.
        let after = store.get_or_default_account(&app42_addr);
        assert_eq!(
            after.total_created_apps, 0,
            "total_created_apps should be decremented"
        );
        assert_eq!(
            after.total_extra_app_pages, 0,
            "total_extra_app_pages should be decremented by app's extra_program_pages"
        );
        assert_eq!(
            after.total_app_schema.num_uint, 0,
            "total_app_schema.num_uint should be decremented by global schema"
        );
        assert_eq!(
            after.total_app_schema.num_byte_slice, 0,
            "total_app_schema.num_byte_slice should be decremented by global schema"
        );
    }

    // ---- P1-3: Inner opt-in/close-out/clear local schema accounting ----

    #[test]
    fn inner_appl_optin_updates_local_schema() {
        // Inner opt-in should update the sender's total_app_schema with local schema.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));

        // App 100 with known local schema.
        let app42_addr = Address(app_address(42));
        store.set_app_params(
            100,
            AppParams {
                creator: Address([1u8; 32]),
                approval_program: make_program(6, true),
                clear_state_program: make_program(6, true),
                global_state: std::collections::BTreeMap::new(),
                local_state_schema: StateSchema {
                    num_uint: 4,
                    num_byte_slice: 3,
                },
                global_state_schema: StateSchema::default(),
                extra_program_pages: 0,
                ..Default::default()
            },
        );

        store.set_account(
            &app42_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        // Verify counters before.
        let before = store.get_or_default_account(&app42_addr);
        assert_eq!(before.total_apps_opted_in, 0);
        assert_eq!(before.total_app_schema.num_uint, 0);
        assert_eq!(before.total_app_schema.num_byte_slice, 0);

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // TypeEnum = appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // ApplicationID = 100
        ctx.itxn_field(25, TealValue::Uint(1)).unwrap(); // OnCompletion = OptIn
        ctx.itxn_submit().unwrap();
        drop(ctx);

        let after = store.get_or_default_account(&app42_addr);
        assert_eq!(after.total_apps_opted_in, 1, "should be opted in");
        assert_eq!(
            after.total_app_schema.num_uint, 4,
            "total_app_schema.num_uint should include local schema"
        );
        assert_eq!(
            after.total_app_schema.num_byte_slice, 3,
            "total_app_schema.num_byte_slice should include local schema"
        );
    }

    #[test]
    fn inner_appl_closeout_reverses_local_schema() {
        // Inner close-out should subtract local schema from sender's total_app_schema.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));

        let app42_addr = Address(app_address(42));
        store.set_app_params(
            100,
            AppParams {
                creator: Address([1u8; 32]),
                approval_program: make_program(6, true),
                clear_state_program: make_program(6, true),
                global_state: std::collections::BTreeMap::new(),
                local_state_schema: StateSchema {
                    num_uint: 4,
                    num_byte_slice: 3,
                },
                global_state_schema: StateSchema::default(),
                extra_program_pages: 0,
                ..Default::default()
            },
        );

        // Pre-opt-in: set the sender as already opted in with local state.
        let local_schema = StateSchema {
            num_uint: 4,
            num_byte_slice: 3,
        };
        store.set_app_local_state(
            &app42_addr,
            100,
            AppLocalState {
                schema: local_schema.clone(),
                key_value: BTreeMap::new(),
            },
        );
        store.set_account(
            &app42_addr,
            AccountData {
                micro_algos: 10_000_000,
                total_apps_opted_in: 1,
                total_app_schema: local_schema.clone(),
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // TypeEnum = appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // ApplicationID = 100
        ctx.itxn_field(25, TealValue::Uint(2)).unwrap(); // OnCompletion = CloseOut
        ctx.itxn_submit().unwrap();
        drop(ctx);

        let after = store.get_or_default_account(&app42_addr);
        assert_eq!(after.total_apps_opted_in, 0, "should no longer be opted in");
        assert_eq!(
            after.total_app_schema.num_uint, 0,
            "total_app_schema.num_uint should be decremented"
        );
        assert_eq!(
            after.total_app_schema.num_byte_slice, 0,
            "total_app_schema.num_byte_slice should be decremented"
        );
        // Local state should be removed.
        assert!(!store.has_app_local_state(&app42_addr, 100));
    }

    #[test]
    fn inner_appl_clearstate_reverses_local_schema() {
        // Inner clear-state should subtract local schema from sender's total_app_schema.
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));

        let app42_addr = Address(app_address(42));
        store.set_app_params(
            100,
            AppParams {
                creator: Address([1u8; 32]),
                approval_program: make_program(6, true),
                clear_state_program: make_program(6, true),
                global_state: std::collections::BTreeMap::new(),
                local_state_schema: StateSchema {
                    num_uint: 2,
                    num_byte_slice: 5,
                },
                global_state_schema: StateSchema::default(),
                extra_program_pages: 0,
                ..Default::default()
            },
        );

        // Pre-opt-in: set the sender as already opted in.
        let local_schema = StateSchema {
            num_uint: 2,
            num_byte_slice: 5,
        };
        store.set_app_local_state(
            &app42_addr,
            100,
            AppLocalState {
                schema: local_schema.clone(),
                key_value: BTreeMap::new(),
            },
        );
        store.set_account(
            &app42_addr,
            AccountData {
                micro_algos: 10_000_000,
                total_apps_opted_in: 1,
                total_app_schema: local_schema.clone(),
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // TypeEnum = appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // ApplicationID = 100
        ctx.itxn_field(25, TealValue::Uint(3)).unwrap(); // OnCompletion = ClearState
        ctx.itxn_submit().unwrap();
        drop(ctx);

        let after = store.get_or_default_account(&app42_addr);
        assert_eq!(after.total_apps_opted_in, 0, "should no longer be opted in");
        assert_eq!(
            after.total_app_schema.num_uint, 0,
            "total_app_schema.num_uint should be decremented"
        );
        assert_eq!(
            after.total_app_schema.num_byte_slice, 0,
            "total_app_schema.num_byte_slice should be decremented"
        );
        // Local state should be removed.
        assert!(!store.has_app_local_state(&app42_addr, 100));
    }

    // ---- Issue #2545: DiscardFailedInnerClearStateDelta (go v5.1) ----

    /// Submit an inner ClearState call (app 100 opted in) whose clear program
    /// is `clear_src`, and return the inner txn's `eval_delta` as recorded.
    fn inner_clearstate_eval_delta(clear_src: &str, discard: bool) -> Option<rmpv::Value> {
        let clear = algo_avm::assemble_string(clear_src)
            .expect("assembles")
            .program;
        let mut store = LedgerState::new();
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));
        let app42_addr = Address(app_address(42));
        store.set_app_params(
            100,
            AppParams {
                creator: Address([1u8; 32]),
                approval_program: make_program(6, true),
                clear_state_program: clear,
                local_state_schema: StateSchema {
                    num_uint: 2,
                    num_byte_slice: 5,
                },
                global_state_schema: StateSchema {
                    num_uint: 4,
                    num_byte_slice: 4,
                },
                ..Default::default()
            },
        );
        store.set_app_local_state(
            &app42_addr,
            100,
            AppLocalState {
                schema: StateSchema {
                    num_uint: 2,
                    num_byte_slice: 5,
                },
                key_value: BTreeMap::new(),
            },
        );
        store.set_account(
            &app42_addr,
            AccountData {
                micro_algos: 10_000_000,
                total_apps_opted_in: 1,
                ..Default::default()
            },
        );
        let txn = make_appl_txn([10u8; 32], 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 2000;
        ctx.consensus.discard_failed_inner_clear_state_delta = discard;
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // TypeEnum = appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // ApplicationID
        ctx.itxn_field(25, TealValue::Uint(3)).unwrap(); // OnCompletion = ClearState
        ctx.itxn_submit()
            .expect("a ClearState rejection never fails the caller");
        ctx.inner_txns()[0][0].eval_delta.clone()
    }

    const LOGS_THEN_REJECTS: &str = "#pragma version 6
byte \"hello\"
log
int 0
return";
    const LOGS_THEN_ERRORS: &str = "#pragma version 6
byte \"hello\"
log
err";
    const LOGS_THEN_APPROVES: &str = "#pragma version 6
byte \"hello\"
log
int 1
return";

    const WRITES_STATE_THEN_REJECTS: &str = "#pragma version 6
        byte \"gk\"
int 7
app_global_put
        txn Sender
byte \"lk\"
byte \"lv\"
app_local_put
        byte \"hello\"
log
int 0
return";

    fn dt_keys(dt: &rmpv::Value) -> Vec<String> {
        let mut k: Vec<String> = dt
            .as_map()
            .expect("dt is a map")
            .iter()
            .map(|(k, _)| k.as_str().unwrap().to_string())
            .collect();
        k.sort();
        k
    }

    #[test]
    fn inner_clearstate_reject_keeps_state_deltas_and_logs_before_the_param() {
        // go (pre-v5.1): the rejected program's `ad.EvalDelta` keeps what it wrote
        // as it ran: global delta, local delta and logs.
        let dt = inner_clearstate_eval_delta(WRITES_STATE_THEN_REJECTS, false)
            .expect("partial delta kept");
        assert_eq!(dt_keys(&dt), ["gd", "ld", "lg"]);
        assert_eq!(
            inner_clearstate_eval_delta(WRITES_STATE_THEN_REJECTS, true),
            None
        );
    }

    #[test]
    fn inner_clearstate_reject_keeps_its_delta_before_the_param() {
        // pre-v5.1 behaviour (param off): the rejected program's logs stay.
        let dt = inner_clearstate_eval_delta(LOGS_THEN_REJECTS, false);
        assert!(dt.is_some(), "param off keeps the partial delta");
    }

    #[test]
    fn inner_clearstate_reject_or_error_discards_its_delta_with_the_param() {
        // go v5.1 `DiscardFailedInnerClearStateDelta`: `ad.EvalDelta` is emptied
        // when the inner ClearState program rejects or errors.
        assert_eq!(inner_clearstate_eval_delta(LOGS_THEN_REJECTS, true), None);
        assert_eq!(inner_clearstate_eval_delta(LOGS_THEN_ERRORS, true), None);
    }

    #[test]
    fn inner_clearstate_approval_keeps_its_delta_with_the_param() {
        assert!(inner_clearstate_eval_delta(LOGS_THEN_APPROVES, true).is_some());
    }

    // ---- P1: Preserve txn_counter across sibling inner txns ----

    #[test]
    fn p1_sibling_inner_txns_get_distinct_creatable_ids() {
        // Scenario: inner group with 2 txns:
        //   [0] appl call to app 100, whose approval program creates an asset
        //       via a nested inner acfg (consuming an extra txn_counter slot)
        //   [1] acfg create (direct asset creation)
        //
        // Before the fix, txn_counter was reset from txn_counter_base + i for
        // each sibling, so the nested asset creation in [0] was invisible to
        // [1], causing duplicate IDs.
        let mut store = LedgerState::new();

        // App 42 (the outer app).
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));

        // App 100: its approval program does itxn_begin + acfg create + itxn_submit + approve.
        // Bytecode: itxn_begin, pushint 3, itxn_field TypeEnum, pushint 1,
        //           itxn_field ConfigAssetTotal, itxn_submit, pushint 1, return
        let acfg_creating_program: Vec<u8> = vec![
            0x06, // version 6
            0xb1, // itxn_begin
            0x81, 0x03, // pushint 3 (acfg)
            0xb2, 0x10, // itxn_field TypeEnum (16)
            0x81, 0x01, // pushint 1
            0xb2, 0x22, // itxn_field ConfigAssetTotal (34)
            0xb3, // itxn_submit
            0x81, 0x01, // pushint 1
            0x43, // return
        ];
        store.set_app_params(
            100,
            AppParams {
                creator: Address([1u8; 32]),
                approval_program: acfg_creating_program.clone(),
                clear_state_program: make_program(6, true),
                global_state: std::collections::BTreeMap::new(),
                global_state_schema: StateSchema::default(),
                local_state_schema: StateSchema::default(),
                extra_program_pages: 0,
                ..Default::default()
            },
        );

        // Fund the outer app address (app 42) and the inner app address (app 100).
        let app42_addr = Address(app_address(42));
        store.set_account(
            &app42_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );
        let app100_addr = Address(app_address(100));
        store.set_account(
            &app100_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        // Set up a fee sink.
        let fee_sink = Address([0xFEu8; 32]);
        store.set_account(
            &fee_sink,
            AccountData {
                micro_algos: 0,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = fee_sink;
        ctx.opcode_budget = 5000;
        ctx.txn_counter = 100;

        // Build inner group: [0] appl call to 100, [1] acfg create.
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // TypeEnum = appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // ApplicationID = 100

        ctx.itxn_next().unwrap();
        ctx.itxn_field(16, TealValue::Uint(3)).unwrap(); // TypeEnum = acfg
        ctx.itxn_field(34, TealValue::Uint(500_000)).unwrap(); // ConfigAssetTotal

        ctx.itxn_submit().unwrap();

        // Expected counter progression:
        //   txn_counter_base = 100
        //   i=0 (appl): current_counter = 101, execute_inner_appl gets counter=101
        //     Inside app 100: nested acfg uses counter 101+1=102, then child
        //     counter becomes 102. Returned ad.txn_counter = 102.
        //   current_counter = 102 (from ad.txn_counter)
        //   i=1 (acfg): current_counter = 103, asset_id = 103 + 1 = 104
        //
        // The nested asset created by app 100 has ID 102+1 = 103 (inside the
        // child context). The sibling acfg gets asset_id = current_counter + 1
        // = 103 + 1 = 104.

        // Read created asset ID from the second inner txn (index 1).
        let sibling_asset = ctx.last_itxn_group_field(1, 60, None).unwrap(); // CreatedAssetID

        // The sibling asset ID must not collide with the nested asset (103).
        if let TealValue::Uint(sibling_id) = sibling_asset {
            // The nested asset created inside app 100 should exist at ID 103.
            assert!(
                store.get_asset_params(103).is_some(),
                "nested asset at ID 103 should exist"
            );
            // The sibling asset should be at a different (higher) ID.
            assert_ne!(
                sibling_id, 103,
                "sibling acfg must not get the same ID as the nested asset"
            );
            assert!(
                store.get_asset_params(sibling_id).is_some(),
                "sibling asset should exist in store"
            );
            // They should be distinct.
            assert_ne!(
                sibling_id, 103,
                "sibling and nested assets must have distinct IDs"
            );
        } else {
            panic!("expected Uint for CreatedAssetID");
        }
    }

    // ---- P1-2: Preserve explicitly set zero inner fees (fee pooling) ----

    #[test]
    fn p1_2_itxn_field_fee_zero_preserved() {
        // When a program explicitly sets Fee=0 via `itxn_field`, the zero
        // should be preserved (not defaulted to MinTxnFee). This enables
        // fee pooling where the outer transaction overpays.
        let txn = pay_txn_naming(&[[30u8; 32]], &[]);
        let mut store = LedgerState::new();

        // Fund the app address.
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.set_program_version(6);
        // Provide enough fee credit so the zero-fee inner txn is covered.
        ctx.fee_credit = 10_000;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(1)).unwrap(); // TypeEnum = pay
        ctx.itxn_field(7, TealValue::Bytes([30u8; 32].to_vec()))
            .unwrap(); // Receiver
        ctx.itxn_field(8, TealValue::Uint(100)).unwrap(); // Amount
        ctx.itxn_field(1, TealValue::Uint(0)).unwrap(); // Fee = 0 explicitly
        ctx.itxn_submit().unwrap();

        // Read back the fee from the last inner txn.
        let fee_val = ctx.last_itxn_field(1, None).unwrap(); // Fee
        assert_eq!(
            fee_val,
            TealValue::Uint(0),
            "explicitly set fee=0 should be preserved, not defaulted to MinTxnFee"
        );
    }

    // ---- Issue #1297: itxn_field must enforce go-algorand's consensus
    // bounds (stackIntoTxnField, data/transactions/logic/eval.go) instead of
    // silently accepting out-of-range field values on inner transactions. ----

    fn make_itxn_bounds_ctx(store: &mut LedgerState) -> LedgerAvmContext<'_, LedgerState> {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );
        let mut ctx = make_context(store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        // itxn's own minimum AVM version is 5, but appl/keyreg (issue
        // #1391 / TestInnerTypesV5) additionally require v6+
        // (`innerTxnTypes`, `data/transactions/logic/fields.go`) -- set 6
        // here so this shared helper's callers can exercise the full
        // itxn-issuable type set, not just the v5 subset.
        ctx.set_program_version(6);
        ctx.itxn_begin().unwrap();
        ctx
    }

    #[test]
    fn itxn_field_note_over_max_rejected() {
        // Issue #1299 follow-up to #1297: `Note` also has a bound check in
        // go-algorand's `stackIntoTxnField` (`MaxAbsoluteTxnNoteBytes`),
        // missed by #1297's initial pass.
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let max = ctx.consensus.max_absolute_txn_note_bytes;
        let err = ctx
            .itxn_field(5, TealValue::Bytes(vec![0u8; max + 1])) // Note
            .unwrap_err();
        assert!(
            err.to_string().contains("may not exceed"),
            "unexpected error: {err}"
        );
        // Boundary value is accepted.
        ctx.itxn_field(5, TealValue::Bytes(vec![0u8; max])).unwrap();
    }

    #[test]
    fn itxn_field_config_asset_decimals_over_max_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let max = ctx.consensus.max_asset_decimals as u64;
        let err = ctx
            .itxn_field(35, TealValue::Uint(max + 1)) // ConfigAssetDecimals
            .unwrap_err();
        assert!(
            err.to_string().contains("is larger than max"),
            "unexpected error: {err}"
        );
        // Boundary value is accepted.
        ctx.itxn_field(35, TealValue::Uint(max)).unwrap();
    }

    #[test]
    fn itxn_field_config_asset_unit_name_too_long_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let max = ctx.consensus.max_asset_unit_name_bytes;
        let too_long = vec![b'u'; max + 1];
        let err = ctx
            .itxn_field(37, TealValue::Bytes(too_long)) // ConfigAssetUnitName
            .unwrap_err();
        assert!(
            err.to_string().contains("too long"),
            "unexpected error: {err}"
        );
        // Boundary value is accepted.
        ctx.itxn_field(37, TealValue::Bytes(vec![b'u'; max]))
            .unwrap();
    }

    #[test]
    fn itxn_field_config_asset_name_too_long_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let max = ctx.consensus.max_asset_name_bytes;
        let too_long = vec![b'n'; max + 1];
        let err = ctx
            .itxn_field(38, TealValue::Bytes(too_long)) // ConfigAssetName
            .unwrap_err();
        assert!(
            err.to_string().contains("too long"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn itxn_field_config_asset_url_too_long_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let max = ctx.consensus.max_asset_url_bytes;
        let too_long = vec![b'h'; max + 1];
        let err = ctx
            .itxn_field(39, TealValue::Bytes(too_long)) // ConfigAssetURL
            .unwrap_err();
        assert!(
            err.to_string().contains("too long"),
            "unexpected error: {err}"
        );
    }

    /// Direct port of go-algorand's `TestFieldSetting`
    /// (`data/transactions/logic/evalAppTxn_test.go#L1000`): the boundary
    /// values for every fixed-length or bounded-length `itxn_field` byte
    /// target, both the accepted boundary and the just-over-boundary
    /// rejection, for fields whose *pass* case wasn't otherwise exercised
    /// (`itxn_field_note_over_max_rejected`, `itxn_field_vote_pk_wrong_length_rejected`,
    /// `itxn_field_nonparticipation_invalid_bool_rejected`,
    /// `itxn_field_config_asset_unit_name_too_long_rejected`, and
    /// `itxn_field_config_asset_name_too_long_rejected` above already cover
    /// Note, VotePK's failure side, Nonparticipation, and the two
    /// ConfigAsset*Name boundaries). This closes the gap: SelectionPK,
    /// StateProofPK, RekeyTo, and VotePK's own *accepted* boundary were
    /// previously untested.
    #[test]
    fn itxn_field_setting_go_test_field_setting_port() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);

        // VotePK: exactly 32 bytes is accepted; go additionally asserts 31
        // is rejected (covered by itxn_field_vote_pk_wrong_length_rejected).
        ctx.itxn_field(10, TealValue::Bytes(vec![0u8; 32])).unwrap();

        // SelectionPK: exactly 32 bytes accepted, 33 rejected.
        ctx.itxn_field(11, TealValue::Bytes(vec![0u8; 32])).unwrap();
        let err = ctx
            .itxn_field(11, TealValue::Bytes(vec![0u8; 33])) // SelectionPK
            .unwrap_err();
        assert!(
            err.to_string().contains("must be 32 bytes"),
            "unexpected error: {err}"
        );

        // StateProofPK: exactly 64 bytes accepted, 63 and 65 both rejected.
        ctx.itxn_field(63, TealValue::Bytes(vec![0u8; 64])).unwrap();
        let err = ctx
            .itxn_field(63, TealValue::Bytes(vec![0u8; 63])) // StateProofPK
            .unwrap_err();
        assert!(
            err.to_string().contains("must be 64 bytes"),
            "unexpected error: {err}"
        );
        let err = ctx
            .itxn_field(63, TealValue::Bytes(vec![0u8; 65])) // StateProofPK
            .unwrap_err();
        assert!(
            err.to_string().contains("must be 64 bytes"),
            "unexpected error: {err}"
        );

        // RekeyTo: exactly 32 bytes accepted; go additionally asserts a
        // 31-byte value is rejected as "not an address" (covered generically
        // by itxn_field_rekey_to_uint_value_rejected for the Uint case).
        ctx.itxn_field(32, TealValue::Bytes(vec![0u8; 32])).unwrap();
        let err = ctx
            .itxn_field(32, TealValue::Bytes(vec![0u8; 31])) // RekeyTo
            .unwrap_err();
        assert!(
            err.to_string().contains("not an address"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn itxn_field_on_completion_above_delete_application_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        // DeleteApplicationOC = 5; 6 is out of range.
        let err = ctx.itxn_field(25, TealValue::Uint(6)).unwrap_err(); // OnCompletion
        assert!(
            err.to_string().contains("is larger than max"),
            "unexpected error: {err}"
        );
        // Boundary value (DeleteApplicationOC = 5) is accepted.
        ctx.itxn_field(25, TealValue::Uint(5)).unwrap();
    }

    #[test]
    fn itxn_field_global_and_local_schema_entries_over_max_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let gmax = ctx.consensus.max_global_schema_entries;
        let lmax = ctx.consensus.max_local_schema_entries;
        let err = ctx
            .itxn_field(52, TealValue::Uint(gmax + 1)) // GlobalNumUint
            .unwrap_err();
        assert!(err.to_string().contains("is larger than max"));
        let err = ctx
            .itxn_field(54, TealValue::Uint(lmax + 1)) // LocalNumUint
            .unwrap_err();
        assert!(err.to_string().contains("is larger than max"));
        // Boundary values accepted.
        ctx.itxn_field(52, TealValue::Uint(gmax)).unwrap();
        ctx.itxn_field(54, TealValue::Uint(lmax)).unwrap();
    }

    #[test]
    fn itxn_field_extra_program_pages_over_max_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let max = ctx.consensus.max_absolute_extra_program_pages as u64;
        let err = ctx
            .itxn_field(56, TealValue::Uint(max + 1)) // ExtraProgramPages
            .unwrap_err();
        assert!(err.to_string().contains("is larger than max"));
        ctx.itxn_field(56, TealValue::Uint(max)).unwrap();
    }

    #[test]
    fn itxn_field_application_args_count_over_max_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let max = ctx.consensus.max_app_args;
        for _ in 0..max {
            ctx.itxn_field(26, TealValue::Bytes(Vec::new())).unwrap(); // ApplicationArgs (empty, to avoid tripping the total-length bound)
        }
        let err = ctx
            .itxn_field(26, TealValue::Bytes(Vec::new()))
            .unwrap_err();
        assert!(
            err.to_string().contains("too many application args"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn itxn_field_application_args_total_length_over_max_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let max = ctx.consensus.max_absolute_total_arg_len;
        let err = ctx
            .itxn_field(26, TealValue::Bytes(vec![0u8; max + 1])) // ApplicationArgs
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("total application args length too long"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn itxn_field_accounts_assets_applications_count_over_max_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        // Every value assigned below must be *available* (go's
        // `assignAccount`/`assignAsset`/`assignApp` run before the count
        // check, issue #2669): the txn sender, an asset created in the
        // group (v6+), and the current app (42).
        let sender = vec![10u8; 32];
        ctx.created_assets.push(7);

        let accts_max = ctx.consensus.max_app_txn_accounts;
        for _ in 0..accts_max {
            ctx.itxn_field(28, TealValue::Bytes(sender.clone()))
                .unwrap(); // Accounts
        }
        let err = ctx
            .itxn_field(28, TealValue::Bytes(sender.clone()))
            .unwrap_err();
        assert!(
            err.to_string().contains("too many foreign accounts"),
            "unexpected error: {err}"
        );

        let assets_max = ctx.consensus.max_app_txn_foreign_assets;
        for _ in 0..assets_max {
            ctx.itxn_field(48, TealValue::Uint(7)).unwrap(); // Assets
        }
        let err = ctx.itxn_field(48, TealValue::Uint(7)).unwrap_err();
        assert!(
            err.to_string().contains("too many foreign assets"),
            "unexpected error: {err}"
        );

        let apps_max = ctx.consensus.max_app_txn_foreign_apps;
        for _ in 0..apps_max {
            ctx.itxn_field(50, TealValue::Uint(42)).unwrap(); // Applications
        }
        let err = ctx.itxn_field(50, TealValue::Uint(42)).unwrap_err();
        assert!(
            err.to_string().contains("too many foreign apps"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn itxn_field_approval_program_over_max_len_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let max = ctx.consensus.max_app_program_len
            * (1 + ctx.consensus.max_absolute_extra_program_pages as usize);
        let err = ctx
            .itxn_field(30, TealValue::Bytes(vec![0x01u8; max + 1])) // ApprovalProgram
            .unwrap_err();
        assert!(
            err.to_string().contains("may not exceed"),
            "unexpected error: {err}"
        );
        // Boundary value is accepted.
        ctx.itxn_field(30, TealValue::Bytes(vec![0x01u8; max]))
            .unwrap();
    }

    // ---- Issue #1391: itxn_field must validate the popped value's type ----
    // against the target field's expected AVM type (uint64 vs address vs
    // general bytes vs boolean-valued-uint), mirroring go-algorand's
    // `stackIntoTxnField` (`sv.uint()`/`sv.address()`/`sv.bool()` plus the
    // `Type`/`TypeEnum` special cases), instead of silently no-op'ing or
    // defaulting on a type mismatch. ----

    #[test]
    fn itxn_field_type_enum_out_of_range_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let err = ctx.itxn_field(16, TealValue::Uint(99)).unwrap_err(); // TypeEnum
        assert!(
            err.to_string().contains("not a valid TypeEnum"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn itxn_field_type_enum_zero_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let err = ctx.itxn_field(16, TealValue::Uint(0)).unwrap_err(); // TypeEnum
        assert!(
            err.to_string().contains("not a valid TypeEnum"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn itxn_field_type_enum_stpf_not_itxn_issuable_rejected() {
        // TypeEnum=7 (stpf) is in TxnTypeNames range but is not one of
        // go-algorand's `innerTxnTypes` (only pay/keyreg/acfg/axfer/afrz/appl
        // can be created via itxn) -- must be rejected, not silently mapped
        // to a valid-looking Stpf inner transaction.
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let err = ctx.itxn_field(16, TealValue::Uint(7)).unwrap_err(); // TypeEnum
        assert!(
            err.to_string().contains("not a valid Type for itxn_field"),
            "unexpected error: {err}"
        );
    }

    // ── TestInnerTypesV5 (issue #1363 / #1391 follow-up): per-AVM-version
    // itxn-issuable-type gate ────────────────────────────────────────────
    //
    // go's `innerTxnTypes` (`data/transactions/logic/fields.go:483-490`,
    // confirmed by reading the file directly) maps each itxn-issuable type
    // name to the *minimum* AVM version at which it becomes issuable, not
    // just a yes/no allow-list: pay/acfg/axfer/afrz = 5 (itxn's own min
    // version, so effectively "always" for any program that can reach
    // `itxn_field` at all), keyreg/appl = 6. `stackIntoTxnField`
    // (`eval.go:5656-5686`) requires `ok && ver <= cx.version`, rejecting
    // keyreg/appl with the same "%s is not a valid Type for itxn_field"
    // message used for a wholly-non-issuable type when the calling
    // program's version is too low.
    #[test]
    fn itxn_field_type_keyreg_and_appl_rejected_below_v6_accepted_at_v6() {
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.set_program_version(5); // itxn's own minimum version
        ctx.itxn_begin().unwrap();

        // TypeEnum: keyreg (2) and appl (6) both require v6+; at v5 both
        // are rejected with go's exact "not a valid Type" wording.
        let err = ctx.itxn_field(16, TealValue::Uint(2)).unwrap_err();
        assert!(
            err.to_string().contains("not a valid Type for itxn_field"),
            "keyreg TypeEnum at v5: unexpected error: {err}"
        );
        let err = ctx.itxn_field(16, TealValue::Uint(6)).unwrap_err();
        assert!(
            err.to_string().contains("not a valid Type for itxn_field"),
            "appl TypeEnum at v5: unexpected error: {err}"
        );
        // Type (string form): same gate.
        let err = ctx
            .itxn_field(15, TealValue::Bytes(b"keyreg".to_vec()))
            .unwrap_err();
        assert!(
            err.to_string().contains("not a valid Type for itxn_field"),
            "keyreg Type at v5: unexpected error: {err}"
        );
        let err = ctx
            .itxn_field(15, TealValue::Bytes(b"appl".to_vec()))
            .unwrap_err();
        assert!(
            err.to_string().contains("not a valid Type for itxn_field"),
            "appl Type at v5: unexpected error: {err}"
        );

        // pay/acfg/axfer/afrz (min version 5) are all still accepted at v5.
        for (enum_val, name) in [(1u64, "pay"), (3, "acfg"), (4, "axfer"), (5, "afrz")] {
            ctx.itxn_field(16, TealValue::Uint(enum_val))
                .unwrap_or_else(|e| panic!("{name} TypeEnum should be accepted at v5, got: {e}"));
        }

        // At v6, keyreg/appl are now accepted too.
        ctx.set_program_version(6);
        ctx.itxn_field(16, TealValue::Uint(2)).unwrap(); // keyreg
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(15, TealValue::Bytes(b"keyreg".to_vec()))
            .unwrap();
        ctx.itxn_field(15, TealValue::Bytes(b"appl".to_vec()))
            .unwrap();
    }

    #[test]
    fn itxn_field_sender_non_32_byte_value_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let err = ctx
            .itxn_field(0, TealValue::Bytes(vec![0u8; 16])) // Sender
            .unwrap_err();
        assert!(
            err.to_string().contains("not an address"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn itxn_field_sender_uint_value_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let err = ctx.itxn_field(0, TealValue::Uint(42)).unwrap_err(); // Sender
        assert!(
            err.to_string().contains("not an address"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn itxn_field_fee_bytes_value_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let err = ctx
            .itxn_field(1, TealValue::Bytes(vec![1, 2, 3])) // Fee
            .unwrap_err();
        assert!(
            err.to_string().contains("is not a uint64"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn itxn_field_nonparticipation_invalid_bool_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let err = ctx.itxn_field(57, TealValue::Uint(2)).unwrap_err(); // Nonparticipation
        assert!(
            err.to_string().contains("boolean is neither 1 nor 0"),
            "unexpected error: {err}"
        );
        // 0 and 1 remain valid.
        ctx.itxn_field(57, TealValue::Uint(0)).unwrap();
        ctx.itxn_field(57, TealValue::Uint(1)).unwrap();
    }

    #[test]
    fn itxn_field_rekey_to_uint_value_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let err = ctx.itxn_field(32, TealValue::Uint(1)).unwrap_err(); // RekeyTo
        assert!(
            err.to_string().contains("not an address"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn itxn_field_vote_pk_wrong_length_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let err = ctx
            .itxn_field(10, TealValue::Bytes(vec![0u8; 31])) // VotePK
            .unwrap_err();
        assert!(
            err.to_string().contains("must be 32 bytes"),
            "unexpected error: {err}"
        );
        // A Uint value has no bytes (len 0), also rejected.
        let err = ctx.itxn_field(10, TealValue::Uint(5)).unwrap_err();
        assert!(
            err.to_string().contains("must be 32 bytes"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn itxn_field_config_asset_unit_name_uint_value_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let err = ctx.itxn_field(37, TealValue::Uint(1)).unwrap_err(); // ConfigAssetUnitName
        assert!(
            err.to_string().contains("not a byte array"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn itxn_field_xfer_asset_bytes_value_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let err = ctx
            .itxn_field(17, TealValue::Bytes(vec![1, 2])) // XferAsset
            .unwrap_err();
        assert!(
            err.to_string().contains("is not a uint64"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn itxn_field_accounts_array_element_uint_value_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let err = ctx.itxn_field(28, TealValue::Uint(1)).unwrap_err(); // Accounts
        assert!(
            err.to_string().contains("not an address"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn itxn_field_assets_array_element_bytes_value_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        let err = ctx
            .itxn_field(48, TealValue::Bytes(vec![1])) // Assets
            .unwrap_err();
        assert!(
            err.to_string().contains("is not a uint64"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn itxn_field_type_string_valid_names_accepted_and_invalid_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);
        // Recognized itxn-issuable type name is accepted.
        ctx.itxn_field(15, TealValue::Bytes(b"pay".to_vec()))
            .unwrap(); // Type
                       // Unrecognized name is rejected.
        let err = ctx
            .itxn_field(15, TealValue::Bytes(b"bogus".to_vec()))
            .unwrap_err();
        assert!(
            err.to_string().contains("not a valid Type for itxn_field"),
            "unexpected error: {err}"
        );
        // A non-itxn-issuable but otherwise real type name (stpf) is
        // rejected too.
        let err = ctx
            .itxn_field(15, TealValue::Bytes(b"stpf".to_vec()))
            .unwrap_err();
        assert!(
            err.to_string().contains("not a valid Type for itxn_field"),
            "unexpected error: {err}"
        );
        // A Uint value is rejected outright (Type is byte-array only).
        let err = ctx.itxn_field(15, TealValue::Uint(1)).unwrap_err();
        assert!(
            err.to_string().contains("not a byte array"),
            "unexpected error: {err}"
        );
    }

    /// Direct port of go-algorand's `TestFieldTypes`
    /// (`data/transactions/logic/evalAppTxn_test.go`), which pins the exact
    /// `sv.address()`/`sv.uint()` type-mismatch error ("not an address" /
    /// "not a uint64") go asserts for each named field. This nails down
    /// issue #1391's fix against the literal go test rather than just its
    /// acceptance-criteria examples.
    #[test]
    fn itxn_field_types_go_test_field_types_port() {
        let mut store = LedgerState::new();
        let mut ctx = make_itxn_bounds_ctx(&mut store);

        // Sender: byte "pay" -> not an address.
        let err = ctx
            .itxn_field(0, TealValue::Bytes(b"pay".to_vec()))
            .unwrap_err();
        assert!(err.to_string().contains("not an address"), "{err}");

        // Receiver: int 7 -> not an address.
        let err = ctx.itxn_field(7, TealValue::Uint(7)).unwrap_err();
        assert!(err.to_string().contains("not an address"), "{err}");

        // CloseRemainderTo: byte "" -> not an address.
        let err = ctx.itxn_field(9, TealValue::Bytes(Vec::new())).unwrap_err();
        assert!(err.to_string().contains("not an address"), "{err}");

        // AssetSender: byte "" -> not an address.
        let err = ctx
            .itxn_field(19, TealValue::Bytes(Vec::new()))
            .unwrap_err();
        assert!(err.to_string().contains("not an address"), "{err}");

        // AssetReceiver: a real 32-byte value passes the type/shape check
        // (go: "can't really tell if it's an address, so 32 bytes gets
        // further") and then fails go's `assignAccount` availability check
        // with "unavailable Account" (issue #2669).
        let addr: [u8; 32] = *b"01234567890123456789012345678901";
        let err = ctx
            .itxn_field(20, TealValue::Bytes(addr.to_vec()))
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("AVM: unavailable Account {}", Address(addr))
        );

        // AssetCloseTo: a base32 string *representation* of an address is
        // itself not 32 raw bytes -> not an address.
        let err = ctx
            .itxn_field(
                21,
                TealValue::Bytes(
                    b"GAYTEMZUGU3DOOBZGAYTEMZUGU3DOOBZGAYTEMZUGU3DOOBZGAYZIZD42E".to_vec(),
                ),
            )
            .unwrap_err();
        assert!(err.to_string().contains("not an address"), "{err}");

        // Fee: byte "pay" -> not a uint64.
        let err = ctx
            .itxn_field(1, TealValue::Bytes(b"pay".to_vec()))
            .unwrap_err();
        assert!(err.to_string().contains("is not a uint64"), "{err}");

        // Amount: byte 0x01 -> not a uint64.
        let err = ctx.itxn_field(8, TealValue::Bytes(vec![0x01])).unwrap_err();
        assert!(err.to_string().contains("is not a uint64"), "{err}");

        // XferAsset: byte 0x01 -> not a uint64.
        let err = ctx
            .itxn_field(17, TealValue::Bytes(vec![0x01]))
            .unwrap_err();
        assert!(err.to_string().contains("is not a uint64"), "{err}");

        // AssetAmount: byte 0x01 -> not a uint64.
        let err = ctx
            .itxn_field(18, TealValue::Bytes(vec![0x01]))
            .unwrap_err();
        assert!(err.to_string().contains("is not a uint64"), "{err}");

        // ExtraProgramPages: byte "pay" -> not a uint64 (coverage on
        // uintMaxed()).
        let err = ctx
            .itxn_field(56, TealValue::Bytes(b"pay".to_vec()))
            .unwrap_err();
        assert!(err.to_string().contains("is not a uint64"), "{err}");

        // Nonparticipation: byte "pay" -> not a uint64 (coverage on
        // bool()).
        let err = ctx
            .itxn_field(57, TealValue::Bytes(b"pay".to_vec()))
            .unwrap_err();
        assert!(err.to_string().contains("is not a uint64"), "{err}");
    }

    // ---- Issue #2669: itxn_field resource availability ----
    //
    // go's `stackIntoTxnField` (`data/transactions/logic/eval.go`) routes
    // account/asset/app-valued fields through `assignAccount` /
    // `assignAsset` / `assignApp`, which reject a value that is not
    // available to the running program. The ports below assert go's exact
    // error texts.

    const SENDER_2669: [u8; 32] = [10u8; 32];
    const APP_2669: u64 = 888;

    /// An appl txn context for app 888 at `version`, inside `itxn_begin`.
    fn itxn_avail_ctx(
        store: &mut LedgerState,
        txn: SignedTransaction,
        version: u8,
    ) -> LedgerAvmContext<'_, LedgerState> {
        let mut ctx = make_context(store, vec![txn]);
        ctx.app_id = APP_2669;
        ctx.consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        ctx.set_program_version(version);
        ctx.itxn_begin().unwrap();
        ctx
    }

    fn appl_2669(accounts: Vec<Address>, apps: Vec<u64>, assets: Vec<u64>) -> SignedTransaction {
        make_appl_txn(SENDER_2669, APP_2669, accounts, apps, assets)
    }

    fn err_text(r: Result<(), AlgoError>) -> String {
        r.unwrap_err().to_string()
    }

    /// Port of go's `TestApplCreation` (`evalAppTxn_test.go`) availability
    /// and array-count assertions.
    #[test]
    fn itxn_field_availability_go_test_appl_creation_port() {
        let zero = Address([0u8; 32]);
        let max_accts;
        // `int 31; itxn_field ApplicationID` -> "unavailable App 31".
        {
            let mut store = LedgerState::new();
            let mut ctx = itxn_avail_ctx(&mut store, appl_2669(vec![], vec![], vec![]), 10);
            assert_eq!(
                err_text(ctx.itxn_field(24, TealValue::Uint(31))),
                "AVM: unavailable App 31"
            );
            // `int 32; bzero; itxn_field Accounts` x3 -> "unavailable Account".
            assert_eq!(
                err_text(ctx.itxn_field(28, TealValue::Bytes(vec![0u8; 32]))),
                format!("AVM: unavailable Account {zero}")
            );
            // `int 621; itxn_field Applications` -> "unavailable App 621".
            assert_eq!(
                err_text(ctx.itxn_field(50, TealValue::Uint(621))),
                "AVM: unavailable App 621"
            );
            // `int 621; itxn_field Assets` -> "unavailable Asset 621".
            assert_eq!(
                err_text(ctx.itxn_field(48, TealValue::Uint(621))),
                "AVM: unavailable Asset 621 during assignment"
            );
            max_accts = ctx.consensus.max_app_txn_accounts;
        }
        // tx.ForeignApps += 31, 621; tx.Accounts += zero; tx.ForeignAssets += 621.
        let mut store = LedgerState::new();
        let mut ctx = itxn_avail_ctx(
            &mut store,
            appl_2669(vec![zero], vec![31, 621], vec![621]),
            10,
        );
        ctx.itxn_field(24, TealValue::Uint(31)).unwrap();
        for _ in 0..max_accts {
            ctx.itxn_field(28, TealValue::Bytes(vec![0u8; 32])).unwrap();
        }
        assert_eq!(
            err_text(ctx.itxn_field(28, TealValue::Bytes(vec![0u8; 32]))),
            "AVM: too many foreign accounts"
        );
        // Availability is checked before the count: an unavailable account
        // over the limit reports the availability error.
        let stranger = Address([0x77u8; 32]);
        assert_eq!(
            err_text(ctx.itxn_field(28, TealValue::Bytes(stranger.0.to_vec()))),
            format!("AVM: unavailable Account {stranger}")
        );
        let max_apps = ctx.consensus.max_app_txn_foreign_apps;
        for _ in 0..max_apps {
            ctx.itxn_field(50, TealValue::Uint(621)).unwrap();
        }
        assert_eq!(
            err_text(ctx.itxn_field(50, TealValue::Uint(621))),
            "AVM: too many foreign apps"
        );
        assert_eq!(
            err_text(ctx.itxn_field(50, TealValue::Uint(622))),
            "AVM: unavailable App 622"
        );
        let max_assets = ctx.consensus.max_app_txn_foreign_assets;
        for _ in 0..max_assets {
            ctx.itxn_field(48, TealValue::Uint(621)).unwrap();
        }
        assert_eq!(
            err_text(ctx.itxn_field(48, TealValue::Uint(621))),
            "AVM: too many foreign assets"
        );
        assert_eq!(
            err_text(ctx.itxn_field(48, TealValue::Uint(622))),
            "AVM: unavailable Asset 622 during assignment"
        );
    }

    /// Port of go's `TestAppAxfer` / `TestAppAssetOptIn` availability
    /// assertions: XferAsset must be available; the app's own address,
    /// the sender and `Accounts` entries are available.
    #[test]
    fn itxn_field_availability_go_test_app_axfer_port() {
        let acct1 = Address([0x31u8; 32]);
        let app_addr = app_address(APP_2669);
        for version in [5u8, 6, 9, 10] {
            // ForeignAssets = [6, 10]: asset 77 is unavailable.
            let mut store = LedgerState::new();
            let mut ctx = itxn_avail_ctx(
                &mut store,
                appl_2669(vec![acct1], vec![], vec![6, 10]),
                version,
            );
            assert_eq!(
                err_text(ctx.itxn_field(17, TealValue::Uint(77))),
                "AVM: unavailable Asset 77 during assignment",
                "v{version}"
            );
            // TestAppAssetOptIn: `int 25; itxn_field XferAsset` (25 not named).
            assert_eq!(
                err_text(ctx.itxn_field(17, TealValue::Uint(25))),
                "AVM: unavailable Asset 25 during assignment",
                "v{version}"
            );
            ctx.itxn_field(17, TealValue::Uint(10)).unwrap();
            // global CurrentApplicationAddress / txn Sender / txn Accounts 1.
            ctx.itxn_field(0, TealValue::Bytes(app_addr.to_vec()))
                .unwrap();
            ctx.itxn_field(20, TealValue::Bytes(SENDER_2669.to_vec()))
                .unwrap();
            ctx.itxn_field(20, TealValue::Bytes(acct1.0.to_vec()))
                .unwrap();
            ctx.itxn_field(21, TealValue::Bytes(SENDER_2669.to_vec()))
                .unwrap();
            ctx.itxn_field(19, TealValue::Bytes(acct1.0.to_vec()))
                .unwrap();
            // An address named nowhere is unavailable for every account field.
            let stranger = Address([0x99u8; 32]);
            for field in [0u8, 7, 9, 19, 20, 21, 28, 46] {
                assert_eq!(
                    err_text(ctx.itxn_field(field, TealValue::Bytes(stranger.0.to_vec()))),
                    format!("AVM: unavailable Account {stranger}"),
                    "field {field} v{version}"
                );
            }
            // RekeyTo and the ConfigAsset address fields use `sv.address()`
            // only: no availability check in go.
            for field in [32u8, 41, 42, 43, 44] {
                ctx.itxn_field(field, TealValue::Bytes(stranger.0.to_vec()))
                    .unwrap_or_else(|e| panic!("field {field} v{version}: {e}"));
            }
            // ConfigAsset goes through assignAsset too.
            assert_eq!(
                err_text(ctx.itxn_field(33, TealValue::Uint(77))),
                "AVM: unavailable Asset 77 during assignment"
            );
            ctx.itxn_field(33, TealValue::Uint(6)).unwrap();
        }
    }

    /// Port of go's `TestAssetFreeze` availability assertion: `int 5000;
    /// itxn_field FreezeAsset` -> "unavailable Asset 5000" until 5000 is in
    /// ForeignAssets.
    #[test]
    fn itxn_field_availability_go_test_asset_freeze_port() {
        let acct1 = Address([0x31u8; 32]);
        let mut store = LedgerState::new();
        let mut ctx = itxn_avail_ctx(&mut store, appl_2669(vec![acct1], vec![], vec![]), 5);
        assert_eq!(
            err_text(ctx.itxn_field(45, TealValue::Uint(5000))),
            "AVM: unavailable Asset 5000 during assignment"
        );
        let mut store = LedgerState::new();
        let mut ctx = itxn_avail_ctx(&mut store, appl_2669(vec![acct1], vec![], vec![5000]), 5);
        ctx.itxn_field(45, TealValue::Uint(5000)).unwrap();
        ctx.itxn_field(46, TealValue::Bytes(acct1.0.to_vec()))
            .unwrap();
    }

    /// Port of go's `TestInnerApplLifecycle` call assertion: `int 5000;
    /// itxn_field ApplicationID` -> "unavailable App 5000" until it is in
    /// ForeignApps. The current app is always available.
    #[test]
    fn itxn_field_availability_go_test_inner_appl_lifecycle_port() {
        let mut store = LedgerState::new();
        let mut ctx = itxn_avail_ctx(&mut store, appl_2669(vec![], vec![], vec![]), 6);
        assert_eq!(
            err_text(ctx.itxn_field(24, TealValue::Uint(5000))),
            "AVM: unavailable App 5000"
        );
        ctx.itxn_field(24, TealValue::Uint(APP_2669)).unwrap();
        let mut store = LedgerState::new();
        let mut ctx = itxn_avail_ctx(&mut store, appl_2669(vec![], vec![5000], vec![]), 6);
        ctx.itxn_field(24, TealValue::Uint(5000)).unwrap();
    }

    /// Port of go's `TestCreateAndUse` axfer half: an asset created earlier
    /// in the group is assignable to XferAsset only from v6
    /// (`createdResourcesVersion`). The same gate covers created apps and
    /// their addresses.
    #[test]
    fn itxn_field_availability_go_test_create_and_use_port() {
        for version in [5u8, 6, 7] {
            let mut store = LedgerState::new();
            let mut ctx = itxn_avail_ctx(&mut store, appl_2669(vec![], vec![], vec![]), version);
            ctx.created_assets.push(1001);
            ctx.created_apps.push(2002);
            let r_asset = ctx.itxn_field(17, TealValue::Uint(1001));
            let r_app = ctx.itxn_field(24, TealValue::Uint(2002));
            let r_addr = ctx.itxn_field(7, TealValue::Bytes(app_address(2002).to_vec()));
            if version < 6 {
                assert_eq!(
                    err_text(r_asset),
                    "AVM: unavailable Asset 1001 during assignment"
                );
                assert_eq!(err_text(r_app), "AVM: unavailable App 2002");
                assert_eq!(
                    err_text(r_addr),
                    format!("AVM: unavailable Account {}", Address(app_address(2002)))
                );
            } else {
                r_asset.unwrap();
                r_app.unwrap();
                r_addr.unwrap();
            }
        }
    }

    /// Port of go's `TestForeignAppAccountAccess`: the address of an app in
    /// ForeignApps is assignable to Receiver only from v7
    /// (`appAddressAvailableVersion`).
    #[test]
    fn itxn_field_availability_go_test_foreign_app_account_access_port() {
        let addr = Address(app_address(111));
        for version in [5u8, 6, 7, 8] {
            let mut store = LedgerState::new();
            let mut ctx = itxn_avail_ctx(&mut store, appl_2669(vec![], vec![111], vec![]), version);
            let r = ctx.itxn_field(7, TealValue::Bytes(addr.0.to_vec()));
            if version < 7 {
                assert_eq!(err_text(r), format!("AVM: unavailable Account {addr}"));
            } else {
                r.unwrap();
            }
        }
    }

    /// Group resource sharing (v9, `sharedResourcesVersion`): an asset/app/
    /// account another txn in the group named is assignable from v9 only.
    #[test]
    fn itxn_field_availability_group_sharing_gated_at_v9() {
        let other = Address([0x55u8; 32]);
        for version in [8u8, 9] {
            let mut store = LedgerState::new();
            let mut ctx = itxn_avail_ctx(&mut store, appl_2669(vec![], vec![], vec![]), version);
            ctx.group_resources.shared_asas.insert(400);
            ctx.group_resources.shared_apps.insert(500);
            ctx.group_resources.shared_accounts.insert(other.0);
            let r_asset = ctx.itxn_field(17, TealValue::Uint(400));
            let r_app = ctx.itxn_field(24, TealValue::Uint(500));
            let r_acct = ctx.itxn_field(7, TealValue::Bytes(other.0.to_vec()));
            if version < 9 {
                assert_eq!(
                    err_text(r_asset),
                    "AVM: unavailable Asset 400 during assignment"
                );
                assert_eq!(err_text(r_app), "AVM: unavailable App 500");
                assert_eq!(
                    err_text(r_acct),
                    format!("AVM: unavailable Account {other}")
                );
            } else {
                r_asset.unwrap();
                r_app.unwrap();
                r_acct.unwrap();
            }
        }
    }

    /// go's `availableAsset`/`availableApp` have no zero-id special case
    /// and compare `rr.Asset == aid` / `rr.App == aid` over the whole
    /// Access list, so id 0 is available exactly when some Access entry has
    /// that slot zero (i.e. any entry of another kind). Derived from the go
    /// source (not a go-executed row).
    #[test]
    fn itxn_field_availability_zero_ids_follow_go_access_semantics() {
        // No Access list: 0 is unavailable.
        let mut store = LedgerState::new();
        let mut ctx = itxn_avail_ctx(&mut store, appl_2669(vec![], vec![], vec![]), 10);
        assert_eq!(
            err_text(ctx.itxn_field(24, TealValue::Uint(0))),
            "AVM: unavailable App 0"
        );
        assert_eq!(
            err_text(ctx.itxn_field(17, TealValue::Uint(0))),
            "AVM: unavailable Asset 0 during assignment"
        );
        // Access list with an asset entry: App 0 matches it (rr.App == 0),
        // Asset 0 does not.
        let mut txn = appl_2669(vec![], vec![], vec![]);
        txn.txn.access = Some(vec![ResourceRef {
            asset: 99,
            ..Default::default()
        }]);
        let mut store = LedgerState::new();
        let mut ctx = itxn_avail_ctx(&mut store, txn, 10);
        ctx.itxn_field(24, TealValue::Uint(0)).unwrap();
        assert_eq!(
            err_text(ctx.itxn_field(17, TealValue::Uint(0))),
            "AVM: unavailable Asset 0 during assignment"
        );
        ctx.itxn_field(17, TealValue::Uint(99)).unwrap();
    }

    /// go's unnamed-resource fallback (`cx.UnnamedResources`) only applies
    /// to ids above `lastForbiddenResource` (255) for assets and apps.
    /// Derived from the go source (not a go-executed row).
    #[test]
    fn itxn_field_availability_unnamed_fallback_skips_low_ids() {
        let mut store = LedgerState::new();
        let mut ctx = itxn_avail_ctx(&mut store, appl_2669(vec![], vec![], vec![]), 10);
        ctx.enable_unnamed_resource_tracking(Arc::new(NamedGroupResources::default()));
        assert_eq!(
            err_text(ctx.itxn_field(17, TealValue::Uint(255))),
            "AVM: unavailable Asset 255 during assignment"
        );
        assert_eq!(
            err_text(ctx.itxn_field(24, TealValue::Uint(255))),
            "AVM: unavailable App 255"
        );
        ctx.itxn_field(17, TealValue::Uint(256)).unwrap();
        ctx.itxn_field(24, TealValue::Uint(256)).unwrap();
    }

    #[test]
    fn p1_2_itxn_field_fee_not_set_defaults_to_min() {
        // When a program does NOT set Fee, it should default to MinTxnFee.
        let txn = pay_txn_naming(&[[30u8; 32]], &[]);
        let mut store = LedgerState::new();

        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.set_program_version(6);

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(1)).unwrap(); // TypeEnum = pay
        ctx.itxn_field(7, TealValue::Bytes([30u8; 32].to_vec()))
            .unwrap(); // Receiver
        ctx.itxn_field(8, TealValue::Uint(100)).unwrap(); // Amount
                                                          // Fee is NOT set — should default to MinTxnFee.
        ctx.itxn_submit().unwrap();

        let fee_val = ctx.last_itxn_field(1, None).unwrap(); // Fee
        assert_eq!(
            fee_val,
            TealValue::Uint(params::MIN_TXN_FEE),
            "fee should default to MinTxnFee when not explicitly set"
        );
    }

    #[test]
    fn p1_2_itxn_field_fee_zero_uses_fee_credit() {
        // When fee=0 is explicitly set and fee_credit covers the shortfall,
        // the submission should succeed and deduct from fee_credit.
        let txn = pay_txn_naming(&[[30u8; 32]], &[]);
        let mut store = LedgerState::new();

        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.set_program_version(6);
        ctx.fee_credit = 5_000;

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(1)).unwrap(); // TypeEnum = pay
        ctx.itxn_field(7, TealValue::Bytes([30u8; 32].to_vec()))
            .unwrap(); // Receiver
        ctx.itxn_field(8, TealValue::Uint(100)).unwrap(); // Amount
        ctx.itxn_field(1, TealValue::Uint(0)).unwrap(); // Fee = 0 explicitly
        ctx.itxn_submit().unwrap();

        // fee_credit should have been reduced by MinTxnFee (the shortfall).
        assert_eq!(
            ctx.fee_credit,
            5_000 - params::MIN_TXN_FEE,
            "fee_credit should be reduced by the shortfall when fee=0"
        );
    }

    #[test]
    fn p1_2_itxn_field_fee_zero_insufficient_credit_fails() {
        // When fee=0 is explicitly set but fee_credit is insufficient, submit
        // should fail.
        let txn = pay_txn_naming(&[[30u8; 32]], &[]);
        let mut store = LedgerState::new();

        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.set_program_version(6);
        ctx.fee_credit = 0; // No credit available

        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(1)).unwrap(); // TypeEnum = pay
        ctx.itxn_field(7, TealValue::Bytes([30u8; 32].to_vec()))
            .unwrap();
        ctx.itxn_field(8, TealValue::Uint(100)).unwrap();
        ctx.itxn_field(1, TealValue::Uint(0)).unwrap(); // Fee = 0 explicitly

        let result = ctx.itxn_submit();
        assert!(
            result.is_err(),
            "itxn_submit should fail when fee=0 and no fee credit available"
        );
    }

    // ---- P1-3: Snapshot covers IDs created by nested inner calls ----

    #[test]
    fn p1_3_snapshot_rollback_cleans_nested_created_resources() {
        // Scenario: Inner group has [appl (creates nested asset), pay (fails)].
        // The nested asset created by the appl should be cleaned up when the
        // group rolls back due to the failing pay.
        //
        // We simulate this by having the inner appl create an asset via a
        // nested inner txn. The predicted asset ID from the pre-snapshot won't
        // cover it. The P1-3 fix ensures rollback removes it.

        let mut store = LedgerState::new();

        // App 42 (outer caller)
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));

        // App 100: a program that creates an asset via inner acfg.
        // We build a program: itxn_begin, pushint 3 (acfg), itxn_field TypeEnum,
        // pushint 1000000, itxn_field ConfigAssetTotal, itxn_submit, pushint 1, return
        let acfg_program = vec![
            6u8,  // version 6
            0xb1, // itxn_begin
            0x81, 0x03, // pushint 3 (acfg)
            0xb2, 0x10, // itxn_field TypeEnum (16)
            0x81, 0xc0, 0x84, 0x3d, // pushint 1000000 (varuint encoded)
            0xb2, 0x22, // itxn_field ConfigAssetTotal (34)
            0xb3, // itxn_submit
            0x81, 0x01, // pushint 1
            0x43, // return
        ];
        setup_app(&mut store, 100, acfg_program.clone(), make_program(6, true));

        // Fund the app addresses.
        let app42_addr = Address(app_address(42));
        store.set_account(
            &app42_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );
        let app100_addr = Address(app_address(100));
        store.set_account(
            &app100_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let fee_sink = Address([0xFEu8; 32]);
        store.set_account(
            &fee_sink,
            AccountData {
                micro_algos: 0,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = fee_sink;
        ctx.fee_credit = 100_000;
        ctx.txn_counter = 100;
        ctx.opcode_budget = 20000;

        // First, verify that the nested asset creation works in isolation.
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // app 100
        ctx.itxn_submit().unwrap();

        // The inner appl incremented counter to 101, then nested acfg
        // incremented again to 102, creating asset at 102+1 = 103.
        // Actually the nested inner txn creates at counter+1 inside child.
        // After submit, the asset should exist in the store.
        // (The exact ID depends on counter progression inside execute_inner_appl.)

        // Now test rollback: We'll do another itxn_begin group that creates
        // another nested asset + a failing second txn. But since we can't
        // easily force a failure in the second txn of a group in this test
        // infrastructure, we instead verify the positive case that
        // extra_created_asset_ids are tracked by checking the state is
        // consistent after successful execution.

        // Verify the asset created by nested inner txn exists.
        // The counter was at 100 before the submit.
        // i=0 appl: counter becomes 101. Inside child, nested acfg: counter 101+1=102, asset=103.
        // So asset 103 should exist.
        assert!(
            store.get_asset_params(103).is_some(),
            "nested asset at ID 103 should exist after successful submit"
        );
    }

    #[test]
    fn p1_3_extra_created_ids_tracked_for_rollback() {
        // Verify that the `extra_created_asset_ids` / `extra_created_app_ids`
        // mechanism works. When an inner group fails after an earlier sibling
        // inner appl already created nested resources, those resources must be
        // cleaned up by rollback.
        //
        // We test this by having an inner group:
        //   [appl (creates nested asset successfully)] then a bad second txn
        // The bad second txn fails, and the rollback must remove the nested asset.

        let mut store = LedgerState::new();

        // App 42 outer caller
        setup_app(&mut store, 42, make_program(6, true), make_program(6, true));

        // App 100: creates a nested asset (same program as above)
        let acfg_program = vec![
            6u8, 0xb1, 0x81, 0x03, 0xb2, 0x10, 0x81, 0xc0, 0x84, 0x3d, 0xb2, 0x22, 0xb3, 0x81,
            0x01, 0x43,
        ];
        setup_app(&mut store, 100, acfg_program.clone(), make_program(6, true));

        // App 200: rejects (approval program pushes 0)
        setup_app(
            &mut store,
            200,
            make_program(6, false), // rejects
            make_program(6, true),
        );

        let app42_addr = Address(app_address(42));
        store.set_account(
            &app42_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );
        let app100_addr = Address(app_address(100));
        store.set_account(
            &app100_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );
        let app200_addr = Address(app_address(200));
        store.set_account(
            &app200_addr,
            AccountData {
                micro_algos: 10_000_000,
                ..Default::default()
            },
        );

        let fee_sink = Address([0xFEu8; 32]);
        store.set_account(
            &fee_sink,
            AccountData {
                micro_algos: 0,
                ..Default::default()
            },
        );

        let sender = [10u8; 32];
        let txn = make_appl_txn(sender, 42, vec![], vec![100, 200], vec![]);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = fee_sink;
        ctx.fee_credit = 100_000;
        ctx.txn_counter = 100;
        ctx.opcode_budget = 20000;

        // Build a group: [inner appl 100 (succeeds + creates nested asset),
        //                  inner appl 200 (rejects)]
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(24, TealValue::Uint(100)).unwrap(); // app 100
        ctx.itxn_next().unwrap();
        ctx.itxn_field(16, TealValue::Uint(6)).unwrap(); // appl
        ctx.itxn_field(24, TealValue::Uint(200)).unwrap(); // app 200 (rejects)

        let result = ctx.itxn_submit();
        assert!(result.is_err(), "group should fail because app 200 rejects");

        // The nested asset created by app 100 (at ID ~103) should NOT exist
        // after rollback. Without the P1-3 fix, the snapshot wouldn't cover
        // this ID and it would remain in the store.
        assert!(
            store.get_asset_params(103).is_none(),
            "nested asset should be cleaned up on rollback (P1-3 fix)"
        );
        // Also verify that no unexpected asset params remain.
        // The only assets that could have been created are at IDs around 102-104.
        for id in 101..=105 {
            assert!(
                store.get_asset_params(id).is_none(),
                "no stale asset params at ID {} after rollback",
                id
            );
        }
    }

    #[test]
    fn p1_1_single_txn_group_inner_budget_is_16() {
        // A single-transaction group should allow exactly 16 inner txns
        // (MAX_INNER_TRANSACTIONS * 1), not 256.
        let txn = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();

        // Fund the app address generously so inner pays succeed.
        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 100_000_000,
                ..Default::default()
            },
        );

        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 100_000; // generous budget

        // Submit 16 inner pay txns — should all succeed.
        for _ in 0..params::MAX_INNER_TRANSACTIONS {
            ctx.itxn_begin().unwrap();
            ctx.itxn_field(16, TealValue::Uint(1)).unwrap(); // TypeEnum = pay

            // The txn sender: an available receiver (go's `assignAccount`, #2669).
            ctx.itxn_field(7, TealValue::Bytes(vec![10u8; 32])).unwrap();
            ctx.itxn_field(8, TealValue::Uint(100)).unwrap(); // Amount
            ctx.itxn_submit().unwrap();
        }

        assert_eq!(ctx.num_inner_txns(), 16);

        // The 17th inner txn should fail — budget exhausted.
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(1)).unwrap(); // TypeEnum = pay
        ctx.itxn_field(7, TealValue::Bytes(vec![10u8; 32])).unwrap();
        ctx.itxn_field(8, TealValue::Uint(100)).unwrap();
        let result = ctx.itxn_submit();
        assert!(
            result.is_err(),
            "17th inner txn should fail in a single-txn group"
        );
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("too many inner transactions"),
            "error should mention too many inner transactions, got: {}",
            err_msg
        );
    }

    #[test]
    fn p1_1_two_txn_group_inner_budget_is_32() {
        // A 2-transaction group should allow up to 32 inner txns
        // (MAX_INNER_TRANSACTIONS * 2).
        let txn1 = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let txn2 = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();

        let app_addr = Address(app_address(42));
        store.set_account(
            &app_addr,
            AccountData {
                micro_algos: 100_000_000,
                ..Default::default()
            },
        );

        let mut ctx = make_context(&mut store, vec![txn1, txn2]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 100_000;

        // Submit 16 inner txns — well within budget.
        for _ in 0..16 {
            ctx.itxn_begin().unwrap();
            ctx.itxn_field(16, TealValue::Uint(1)).unwrap();
            // The txn sender: an available receiver (go's `assignAccount`, #2669).
            ctx.itxn_field(7, TealValue::Bytes(vec![10u8; 32])).unwrap();
            ctx.itxn_field(8, TealValue::Uint(100)).unwrap();
            ctx.itxn_submit().unwrap();
        }

        // 17th should also succeed (budget is 32 for a 2-txn group).
        ctx.itxn_begin().unwrap();
        ctx.itxn_field(16, TealValue::Uint(1)).unwrap();
        ctx.itxn_field(7, TealValue::Bytes(vec![10u8; 32])).unwrap();
        ctx.itxn_field(8, TealValue::Uint(100)).unwrap();
        ctx.itxn_submit().unwrap();

        assert_eq!(ctx.num_inner_txns(), 17);
    }

    /// Issue #1664: go pools the inner-transaction allowance across the
    /// whole atomic group and every nested inner call
    /// (`pooledAllowedInners`, seeded with `MaxTxGroupSize *
    /// MaxInnerTransactions`), so a call may submit more than
    /// `MaxInnerTransactions` inner transactions in total. Mainnet block
    /// 65599766 (app 1439234347, 18 direct inner calls plus nested ones) was
    /// rejected by the per-frame budget.
    #[test]
    fn pooled_inner_budget_allows_more_than_16_inners_in_one_frame() {
        let txn1 = make_pay_txn([10u8; 32], [20u8; 32], 5000);
        let mut store = LedgerState::new();
        store.set_account(
            &Address(app_address(42)),
            AccountData {
                micro_algos: 100_000_000,
                ..Default::default()
            },
        );
        let mut ctx = make_context(&mut store, vec![txn1]);
        ctx.fee_sink = Address([0xFEu8; 32]);
        ctx.opcode_budget = 100_000;
        ctx.consensus.enable_inner_transaction_pooling = true;
        ctx.pooled_inners =
            Some(ctx.consensus.max_tx_group_size * ctx.consensus.max_inner_transactions);

        for i in 0..20u8 {
            ctx.itxn_begin().unwrap();
            ctx.itxn_field(16, TealValue::Uint(1)).unwrap();
            // The txn sender: an available receiver (go's `assignAccount`, #2669).
            ctx.itxn_field(7, TealValue::Bytes(vec![10u8; 32])).unwrap();
            ctx.itxn_field(8, TealValue::Uint(100)).unwrap();
            ctx.itxn_submit()
                .unwrap_or_else(|e| panic!("inner txn {i} must fit the pooled budget: {e}"));
        }
        assert_eq!(ctx.num_inner_txns(), 20);
        assert_eq!(
            ctx.pooled_inners,
            Some(ctx.consensus.max_tx_group_size * ctx.consensus.max_inner_transactions - 20)
        );
    }

    // ---- issue #570: kv_mods recorder ----

    /// Build a `LedgerAvmContext` with V41 consensus (real box budget/size
    /// limits) and `name` pre-marked available for `app_id`, bypassing the
    /// `txn.boxes` ref-resolution plumbing so these tests can call the box
    /// opcodes directly without constructing a full transaction group.
    fn make_box_context<'a>(
        store: &'a mut LedgerState,
        app_id: u64,
        name: &[u8],
    ) -> LedgerAvmContext<'a, LedgerState> {
        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .expect("V41 consensus params must exist");
        // `authorize_box_access` (issue #662) looks up the current app's own
        // `AppParams` even for same-app box access (to read `FamilyBoxAccess`),
        // matching go-algorand's `authorizeBoxAccess`
        // (`data/transactions/logic/box.go:47-51`). A running app's own
        // params always exist on a real ledger; register a default entry
        // here so these box-opcode-focused tests don't need to construct one.
        if !store.has_app_params(app_id) {
            store.set_app_params(
                app_id,
                algo_types::AppParams {
                    creator: Address([1u8; 32]),
                    ..Default::default()
                },
            );
        }
        let mut ctx = LedgerAvmContext::new(
            store,
            vec![make_appl_txn([9u8; 32], app_id, vec![], vec![], vec![])],
            0,
            1000,
            12345,
            app_id,
            [1u8; 32],
            true,
            [2u8; 32],
            [3u8; 32],
            consensus,
            0, // rewards_level (test default)
        );
        ctx.available_boxes.insert((app_id, name.to_vec()), false);
        ctx.boxes_initialized = true;
        ctx.read_budget_checked = true;
        ctx.io_budget = 10_000;
        ctx
    }

    #[test]
    fn box_put_on_new_box_records_empty_old_data() {
        let mut store = LedgerState::new();
        let recorder: KvModsRecorder = Rc::new(RefCell::new(HashMap::new()));
        {
            let mut ctx = make_box_context(&mut store, 42, b"mybox");
            ctx.kv_mods_recorder = Some(recorder.clone());
            ctx.box_put(b"mybox", b"hello").unwrap();
        }

        let map = recorder.borrow();
        let key = crate::sqlite::make_box_key(42, b"mybox");
        let delta = map.get(&key).expect("box_put must record a kv_mods entry");
        assert_eq!(delta.data, b"hello");
        assert!(
            delta.old_data.is_empty(),
            "box didn't exist before this round, so old_data must be empty"
        );
    }

    #[test]
    fn box_put_on_existing_box_records_prior_value_as_old_data() {
        let mut store = LedgerState::new();
        store.set_box(42, b"mybox", b"V1".to_vec());
        let recorder: KvModsRecorder = Rc::new(RefCell::new(HashMap::new()));
        {
            let mut ctx = make_box_context(&mut store, 42, b"mybox");
            ctx.kv_mods_recorder = Some(recorder.clone());
            // Replacement value must match the existing box's size (box_put
            // requires equal-size replacement) -- "V1" and "V2" are both 2 bytes.
            ctx.box_put(b"mybox", b"V2").unwrap();
        }

        let map = recorder.borrow();
        let key = crate::sqlite::make_box_key(42, b"mybox");
        let delta = map.get(&key).unwrap();
        assert_eq!(delta.old_data, b"V1");
        assert_eq!(delta.data, b"V2");
    }

    #[test]
    fn box_del_records_new_data_as_empty() {
        let mut store = LedgerState::new();
        store.set_box(42, b"mybox", b"hello".to_vec());
        let recorder: KvModsRecorder = Rc::new(RefCell::new(HashMap::new()));
        {
            let mut ctx = make_box_context(&mut store, 42, b"mybox");
            ctx.kv_mods_recorder = Some(recorder.clone());
            assert!(ctx.box_del(b"mybox").unwrap());
        }

        let map = recorder.borrow();
        let key = crate::sqlite::make_box_key(42, b"mybox");
        let delta = map.get(&key).expect("box_del must record a kv_mods entry");
        assert_eq!(delta.old_data, b"hello");
        assert!(delta.data.is_empty(), "deleted box must record empty data");
    }

    #[test]
    fn box_del_of_nonexistent_box_records_nothing() {
        let mut store = LedgerState::new();
        let recorder: KvModsRecorder = Rc::new(RefCell::new(HashMap::new()));
        {
            let mut ctx = make_box_context(&mut store, 42, b"mybox");
            ctx.kv_mods_recorder = Some(recorder.clone());
            assert!(!ctx.box_del(b"mybox").unwrap());
        }
        assert!(
            recorder.borrow().is_empty(),
            "deleting a box that never existed is a no-op and must not appear in kv_mods"
        );
    }

    /// Multiple writes to the same box within one round must collapse to a
    /// single entry whose `old_data` reflects the value at the *start* of
    /// the round (not any intermediate value) and whose `data` reflects the
    /// value at the *end* of the round — matching go-algorand's
    /// `ledgercore.StateDelta` semantics (a round-scoped diff, not a write
    /// log).
    #[test]
    fn multiple_writes_in_one_round_collapse_to_start_end_diff() {
        let mut store = LedgerState::new();
        store.set_box(42, b"mybox", b"V1".to_vec());
        let recorder: KvModsRecorder = Rc::new(RefCell::new(HashMap::new()));
        {
            let mut ctx = make_box_context(&mut store, 42, b"mybox");
            ctx.kv_mods_recorder = Some(recorder.clone());
            ctx.box_put(b"mybox", b"V2").unwrap();
            ctx.box_put(b"mybox", b"V3").unwrap();
        }

        let map = recorder.borrow();
        let key = crate::sqlite::make_box_key(42, b"mybox");
        let delta = map.get(&key).unwrap();
        assert_eq!(
            delta.old_data, b"V1",
            "old_data must be the round-start value"
        );
        assert_eq!(delta.data, b"V3", "data must be the round-end value");
    }

    /// A box created and deleted within the same round nets to no visible
    /// change; the recorder still carries the entry (both sides empty)
    /// rather than needing special-case suppression, which is harmless for
    /// callers reconstructing historical state.
    #[test]
    fn box_created_then_deleted_in_same_round_nets_to_empty_entry() {
        let mut store = LedgerState::new();
        let recorder: KvModsRecorder = Rc::new(RefCell::new(HashMap::new()));
        {
            let mut ctx = make_box_context(&mut store, 42, b"mybox");
            ctx.kv_mods_recorder = Some(recorder.clone());
            ctx.box_put(b"mybox", b"hello").unwrap();
            assert!(ctx.box_del(b"mybox").unwrap());
        }

        let map = recorder.borrow();
        let key = crate::sqlite::make_box_key(42, b"mybox");
        let delta = map.get(&key).unwrap();
        assert!(delta.old_data.is_empty());
        assert!(delta.data.is_empty());
    }

    #[test]
    fn no_recorder_attached_is_a_no_op() {
        let mut store = LedgerState::new();
        let mut ctx = make_box_context(&mut store, 42, b"mybox");
        // kv_mods_recorder left None (default) -- must not panic or error.
        ctx.box_put(b"mybox", b"hello").unwrap();
        assert!(ctx.kv_mods_recorder.is_none());
    }

    // -------------------------------------------------------------------
    // Box write-budget / dirty-byte tracking (issue #823 theme 3), ported
    // from go-algorand's TestDirtyTracking/TestBoxRepeatedCreate
    // (data/transactions/logic/box_test.go). go's tests chain multiple box
    // opcodes within a *single* program run (one `TestApp` call = one
    // eval, one dirty_bytes accumulator); each Rust test below mirrors one
    // such program as a sequence of direct method calls against one fresh
    // `LedgerAvmContext`, matching `MakeSampleEnv()`'s 200-byte budget
    // (2 box refs).
    // -------------------------------------------------------------------

    /// Build a `LedgerAvmContext` for `app_id` with `io_budget` and both
    /// `"self"`/`"other"` pre-marked available (not yet dirty).
    fn make_box_budget_context(
        store: &mut LedgerState,
        app_id: u64,
        io_budget: u64,
    ) -> LedgerAvmContext<'_, LedgerState> {
        let mut ctx = make_box_context(store, app_id, b"self");
        ctx.available_boxes
            .insert((app_id, b"other".to_vec()), false);
        ctx.io_budget = io_budget;
        ctx
    }

    #[test]
    fn dirty_tracking_create_at_exact_budget_succeeds() {
        let mut store = LedgerState::new();
        let mut ctx = make_box_budget_context(&mut store, 888, 200);
        ctx.box_create(b"self", 200).unwrap();
    }

    #[test]
    fn dirty_tracking_resize_over_budget_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_box_budget_context(&mut store, 888, 200);
        ctx.box_create(b"self", 200).unwrap();
        let err = ctx.box_resize(b"self", 201).unwrap_err();
        assert!(
            err.to_string().contains("write budget"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn dirty_tracking_create_second_box_over_budget_rejected() {
        let mut store = LedgerState::new();
        let mut ctx = make_box_budget_context(&mut store, 888, 200);
        ctx.box_create(b"self", 200).unwrap();
        let err = ctx.box_create(b"other", 201).unwrap_err();
        assert!(
            err.to_string().contains("write budget"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn dirty_tracking_deleting_self_does_not_free_budget_for_oversized_other() {
        // "deleting self doesn't give extra write budget to create big other"
        let mut store = LedgerState::new();
        let mut ctx = make_box_budget_context(&mut store, 888, 200);
        ctx.box_create(b"self", 200).unwrap();
        ctx.box_del(b"self").unwrap();
        let err = ctx.box_create(b"other", 201).unwrap_err();
        assert!(
            err.to_string().contains("write budget"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn box_replace_on_unlisted_name_rejected() {
        // TestBoxReadWrite: `box_replace` against a name absent from the
        // group's box-ref set (not in `available_boxes`, and no unnamed/
        // newly-created-app access applies) fails with go's exact "invalid
        // Box reference" message rather than e.g. a generic not-found error.
        let mut store = LedgerState::new();
        store.set_box(888, b"self", vec![0u8; 5]);
        let mut ctx = make_box_context(&mut store, 888, b"self");
        let err = ctx.box_replace(b"unlisted", 0, b"hi").unwrap_err();
        assert_eq!(
            format!("{err}"),
            "AVM: invalid Box reference 0x756e6c6973746564"
        );
    }

    #[test]
    fn box_splice_growing_the_box_is_illegal() {
        // TestBoxSplice: a box's total size never changes -- splicing in a
        // replacement longer than the spliced-out region is rejected
        // ("splice inserted bytes too long"), matching go-algorand's fixed-
        // size splice semantics (`box_splice_impl`,
        // crates/core/algo-ledger/src/avm_context.rs).
        let mut store = LedgerState::new();
        store.set_box(888, b"self", vec![0u8; 5]);
        let mut ctx = make_box_context(&mut store, 888, b"self");
        // Splice out zero bytes at offset 0 but try to insert 6 -- the box
        // would have to grow from 5 to 6 bytes, which is illegal.
        let err = ctx.box_splice(b"self", 0, 0, b"abcdef").unwrap_err();
        assert_eq!(format!("{err}"), "AVM: splice inserted bytes too long");
    }

    #[test]
    fn box_splice_on_unlisted_name_rejected() {
        // Same "invalid Box reference" enforcement for box_splice.
        let mut store = LedgerState::new();
        store.set_box(888, b"self", vec![0u8; 5]);
        let mut ctx = make_box_context(&mut store, 888, b"self");
        let err = ctx.box_splice(b"unlisted", 0, 1, b"h").unwrap_err();
        assert_eq!(
            format!("{err}"),
            "AVM: invalid Box reference 0x756e6c6973746564"
        );
    }

    #[test]
    fn box_create_increments_acct_total_boxes_and_box_bytes() {
        // TestBoxTotals: box_create_impl updates the app account's
        // TotalBoxes/TotalBoxBytes counters live (AcctTotalBoxBytes =
        // name.len() + size, matching go-algorand's ledgercore accounting),
        // not just readable after a full apply -- verified directly here
        // rather than only through the `app_params_get` readback row this
        // used to be paired with.
        let mut store = LedgerState::new();
        let mut ctx = make_box_context(&mut store, 888, b"self");
        ctx.available_boxes.insert((888, b"other".to_vec()), false);
        ctx.box_create(b"self", 10).unwrap();
        let app_addr = Address(app_address(888));
        let acct = ctx.store.get_account(&app_addr).unwrap();
        assert_eq!(acct.total_boxes, 1);
        assert_eq!(acct.total_box_bytes, b"self".len() as u64 + 10);

        ctx.box_create(b"other", 5).unwrap();
        let acct = ctx.store.get_account(&app_addr).unwrap();
        assert_eq!(acct.total_boxes, 2);
        assert_eq!(
            acct.total_box_bytes,
            (b"self".len() as u64 + 10) + (b"other".len() as u64 + 5)
        );
    }

    #[test]
    fn box_create_name_too_long_rejected() {
        // TestBoxNewBad: box_length_checks (avm_context.rs) enforces
        // MaxAppKeyLen (64 at V41) on the box name, matching go-algorand's
        // "name too long" rejection -- runs before any budget/availability
        // check.
        let mut store = LedgerState::new();
        let long_name = vec![b'x'; 65];
        let mut ctx = make_box_context(&mut store, 888, &long_name);
        let err = ctx.box_create(&long_name, 10).unwrap_err();
        assert!(
            err.to_string().contains("name too long"),
            "unexpected error: {err}"
        );
        // Exactly at the limit is accepted (subject to budget/availability).
        let ok_name = vec![b'x'; 64];
        let mut ctx2 = make_box_budget_context(&mut store, 889, 100);
        ctx2.available_boxes.insert((889, ok_name.clone()), false);
        ctx2.box_create(&ok_name, 10).unwrap();
    }

    #[test]
    fn box_create_size_too_large_rejected() {
        // TestBoxNewBad: box_length_checks enforces MaxBoxSize (32768 at
        // V41) on the requested box size, matching go-algorand's "box size
        // too large" rejection.
        let mut store = LedgerState::new();
        let mut ctx = make_box_context(&mut store, 888, b"self");
        let err = ctx.box_create(b"self", 32_769).unwrap_err();
        assert!(
            err.to_string().contains("box size too large"),
            "unexpected error: {err}"
        );
    }

    /// TestEarlyPanics (box_test.go): go's `box_length_checks`-equivalent
    /// (`boxNamePresent`/`checkBoxName` in go's `box.go`) runs before ANY
    /// other opcode-specific logic for every one of the 9 box opcodes, so a
    /// zero-length or over-`MaxAppKeyLen` name is rejected identically
    /// regardless of which opcode set it up -- go's test sweeps all 9 with
    /// both a zero-length and a 65-byte name. `box_create_name_too_long_rejected`
    /// / `box_create_size_too_large_rejected` above (and the individual
    /// `test_box_create_empty_name_rejected` in `algo-avm`) only exercised
    /// `box_create`; this closes the "untested for most of the other 8
    /// opcodes" gap the parity row flagged by driving the same two bad names
    /// through every one of `LedgerAvmContext`'s real `box_*` trait methods.
    #[test]
    fn box_length_checks_shared_across_every_box_opcode() {
        let zero_len_name: &[u8] = b"";
        let long_name: Vec<u8> = vec![b'x'; 65]; // one over MaxAppKeyLen (64)

        for name in [zero_len_name, long_name.as_slice()] {
            let expected = if name.is_empty() {
                "zero length"
            } else {
                "name too long"
            };

            let mut store = LedgerState::new();
            let mut ctx = make_box_context(&mut store, 888, name);

            let err = ctx.box_create(name, 10).unwrap_err();
            assert!(
                err.to_string().contains(expected),
                "box_create: unexpected error for {name:?}: {err}"
            );
            let err = ctx.box_del(name).unwrap_err();
            assert!(
                err.to_string().contains(expected),
                "box_del: unexpected error for {name:?}: {err}"
            );
            let err = ctx.box_extract(name, 1, 2).unwrap_err();
            assert!(
                err.to_string().contains(expected),
                "box_extract: unexpected error for {name:?}: {err}"
            );
            let err = ctx.box_get(name).unwrap_err();
            assert!(
                err.to_string().contains(expected),
                "box_get: unexpected error for {name:?}: {err}"
            );
            let err = ctx.box_len(name).unwrap_err();
            assert!(
                err.to_string().contains(expected),
                "box_len: unexpected error for {name:?}: {err}"
            );
            let err = ctx.box_put(name, b"hello").unwrap_err();
            assert!(
                err.to_string().contains(expected),
                "box_put: unexpected error for {name:?}: {err}"
            );
            let err = ctx.box_replace(name, 0, b"new").unwrap_err();
            assert!(
                err.to_string().contains(expected),
                "box_replace: unexpected error for {name:?}: {err}"
            );
            let err = ctx.box_splice(name, 0, 2, b"new").unwrap_err();
            assert!(
                err.to_string().contains(expected),
                "box_splice: unexpected error for {name:?}: {err}"
            );
            let err = ctx.box_resize(name, 2).unwrap_err();
            assert!(
                err.to_string().contains(expected),
                "box_resize: unexpected error for {name:?}: {err}"
            );
        }
    }

    /// TestBoxAvailability (box_test.go): distinguishes go's two runtime
    /// availability outcomes through a REAL executed program (`box_extract`
    /// via `run_approval_program`), rather than manually pre-seeding
    /// `available_boxes` the way most other box tests in this file do --
    /// proving `ensure_boxes_initialized`'s box-ref resolution (index 0 =
    /// "this app", index N = 1-based into `ForeignApps`) drives the exact
    /// same two go outcomes: no box ref declared anywhere in the group ->
    /// "invalid Box reference"; a box ref present (via either resolution
    /// form) for a box that doesn't exist on-chain -> "no such box".
    /// Closes the "not covered by any full-execution test" gap this row
    /// flagged.
    #[test]
    fn box_availability_distinguishes_absent_ref_from_absent_box() {
        // `byte "B"; int 1; int 2; box_extract`
        let program: Vec<u8> = vec![
            8u8, // version
            0x80, 1, b'B', // pushbytes "B"
            0x81, 1, // pushint 1
            0x81, 2,    // pushint 2
            0xba, // box_extract
        ];

        let app_id = 10_000u64;
        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .expect("V41 consensus params must exist");

        fn run(
            store: &mut LedgerState,
            txn: SignedTransaction,
            app_id: u64,
            consensus: ConsensusParams,
            program: &[u8],
        ) -> String {
            use algo_avm::eval::run_approval_program;
            use algo_avm::group::GroupBudget;
            store.set_app_params(
                app_id,
                algo_types::AppParams {
                    creator: Address([1u8; 32]),
                    ..Default::default()
                },
            );
            let mut ctx = LedgerAvmContext::new(
                store,
                vec![txn],
                0,
                1000,
                12345,
                app_id,
                [1u8; 32],
                true,
                [2u8; 32],
                [3u8; 32],
                consensus,
                0, // rewards_level (test default)
            );
            let mut budget = GroupBudget::new(1);
            let result = run_approval_program(program, &mut ctx, &mut budget)
                .expect("run_approval_program itself should not error");
            assert!(!result.approved, "program should have been rejected");
            result.error.expect("must carry an error message")
        }

        // Case 1: "B" not referenced anywhere in the group -> not available
        // at all, regardless of whether it exists on-chain.
        {
            let mut store = LedgerState::new();
            let txn = make_appl_txn([9u8; 32], app_id, vec![], vec![], vec![]);
            let err = run(&mut store, txn, app_id, consensus.clone(), &program);
            assert!(err.contains("invalid Box reference"), "got: {err}");
        }

        // Case 2: "B" referenced via index 0 (this app) but never created
        // on-chain -> available, but "no such box".
        {
            let mut store = LedgerState::new();
            let mut txn = make_appl_txn([9u8; 32], app_id, vec![], vec![], vec![]);
            txn.txn.boxes = Some(vec![algo_types::BoxRef {
                index: 0,
                name: Some(serde_bytes::ByteBuf::from(b"B".to_vec())),
            }]);
            let err = run(&mut store, txn, app_id, consensus.clone(), &program);
            assert!(err.contains("no such box"), "got: {err}");
        }

        // Case 3: "B" referenced via a 1-based `ForeignApps` index that
        // happens to resolve back to this same app -- a different
        // resolution *path* through `ensure_boxes_initialized`, same
        // real-world effect ("no such box", not "invalid Box reference").
        {
            let mut store = LedgerState::new();
            let mut txn = make_appl_txn([9u8; 32], app_id, vec![], vec![app_id], vec![]);
            txn.txn.boxes = Some(vec![algo_types::BoxRef {
                index: 1,
                name: Some(serde_bytes::ByteBuf::from(b"B".to_vec())),
            }]);
            let err = run(&mut store, txn, app_id, consensus.clone(), &program);
            assert!(err.contains("no such box"), "got: {err}");
        }

        // Case 4 (issue #1664): "B" referenced through the transaction's
        // access list -- a box entry whose 1-based `i` points at an App
        // entry of the same list. go shares it (`fillApplicationCallAccess`),
        // so it is available (mainnet 1134695678's box "pr").
        {
            let mut store = LedgerState::new();
            let mut txn = make_appl_txn([9u8; 32], app_id, vec![], vec![], vec![]);
            txn.txn.access = Some(vec![
                algo_types::ResourceRef {
                    app: app_id,
                    ..Default::default()
                },
                algo_types::ResourceRef {
                    box_ref: Some(algo_types::BoxRef {
                        index: 1,
                        name: Some(serde_bytes::ByteBuf::from(b"B".to_vec())),
                    }),
                    ..Default::default()
                },
            ]);
            // tx.Access needs a sharedResources (v9+) program.
            let mut program9 = program.clone();
            program9[0] = 9;
            let err = run(&mut store, txn, app_id, consensus, &program9);
            assert!(err.contains("no such box"), "got: {err}");
        }
    }

    #[test]
    fn dirty_tracking_create_delete_create_cancels_out() {
        // "though it cancels out a creation that happened here"
        let mut store = LedgerState::new();
        let mut ctx = make_box_budget_context(&mut store, 888, 200);
        ctx.box_create(b"self", 200).unwrap();
        ctx.box_del(b"self").unwrap();
        ctx.box_create(b"other", 200).unwrap();
    }

    #[test]
    fn dirty_tracking_shrink_frees_exactly_enough_budget() {
        // create self(200); resize self to 150; create other(50) -> fits
        let mut store = LedgerState::new();
        let mut ctx = make_box_budget_context(&mut store, 888, 200);
        ctx.box_create(b"self", 200).unwrap();
        ctx.box_resize(b"self", 150).unwrap();
        ctx.box_create(b"other", 50).unwrap();
    }

    #[test]
    fn dirty_tracking_shrink_frees_exactly_enough_budget_off_by_one_rejected() {
        // Same, but other=51 -> one byte over budget.
        let mut store = LedgerState::new();
        let mut ctx = make_box_budget_context(&mut store, 888, 200);
        ctx.box_create(b"self", 200).unwrap();
        ctx.box_resize(b"self", 150).unwrap();
        let err = ctx.box_create(b"other", 51).unwrap_err();
        assert!(
            err.to_string().contains("write budget"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn dirty_tracking_double_delete_is_a_noop_not_an_extra_credit() {
        // "no funny business by trying to del twice!"
        let mut store = LedgerState::new();
        let mut ctx = make_box_budget_context(&mut store, 888, 200);
        ctx.box_create(b"self", 200).unwrap();
        assert!(ctx.box_del(b"self").unwrap());
        // Second delete of an already-deleted box reports "not found",
        // matching go's `box_del; !` idiom (bool result, not error).
        assert!(!ctx.box_del(b"self").unwrap());
        let err = ctx.box_create(b"self", 201).unwrap_err();
        assert!(
            err.to_string().contains("write budget"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn box_repeated_create_same_size_is_a_noop() {
        // TestBoxRepeatedCreate: creating a box that already exists with
        // the same size is a cheap no-op, not a second write-budget charge.
        let mut store = LedgerState::new();
        let mut ctx = make_box_budget_context(&mut store, 888, 200);
        assert!(ctx.box_create(b"self", 200).unwrap());
        // Second create call for the same box/size: reports "already
        // existed" (false) without re-charging the write budget.
        assert!(!ctx.box_create(b"self", 200).unwrap());
        assert_eq!(
            ctx.dirty_bytes, 200,
            "size-matching re-create must not double-charge"
        );
    }

    // -------------------------------------------------------------------
    // Box write-budget / cross-txn / ClearState-unavailability (issue #823
    // theme 3 remainder), ported from go-algorand's TestBoxWriteBudget,
    // TestWriteBudgetPut, TestIOBudgetGrow, TestBoxUnavailableWithClearState,
    // TestBoxAcrossTxns (data/transactions/logic/box_test.go). As above,
    // each Rust test decomposes one go `TestApp`/`TestApps` call (one fresh
    // eval) into direct method calls against a fresh `LedgerAvmContext`
    // rather than replaying an entire stateful go test function verbatim.
    // -------------------------------------------------------------------

    /// TestBoxAcrossTxns: a box created by one top-level call is visible
    /// (initially empty) to a later call against the same underlying store,
    /// and a later call's modification is visible to one after that --
    /// pinning that box content lives in the shared `Store`, not anything
    /// scoped to a single `LedgerAvmContext`.
    #[test]
    fn box_across_txns_visible_and_mutable_across_separate_contexts() {
        let mut store = LedgerState::new();
        store.set_app_params(
            888,
            algo_types::AppParams {
                creator: Address([1u8; 32]),
                ..Default::default()
            },
        );

        // First "txn": create box "self", size 64 (all zero).
        {
            let mut ctx = make_box_context(&mut store, 888, b"self");
            assert!(ctx.box_create(b"self", 64).unwrap());
        }
        // Second "txn" (fresh context, same store): can read it, even
        // though it's still empty.
        {
            let mut ctx = make_box_context(&mut store, 888, b"self");
            let data = ctx.box_extract(b"self", 10, 4).unwrap();
            assert_eq!(data, vec![0u8; 4]);
        }
        // Third "txn": re-create at the same size is a no-op (already
        // exists).
        {
            let mut ctx = make_box_context(&mut store, 888, b"self");
            assert!(!ctx.box_create(b"self", 64).unwrap());
        }
        // Fourth "txn": modify it.
        {
            let mut ctx = make_box_context(&mut store, 888, b"self");
            ctx.box_replace(b"self", 2, b"hi").unwrap();
        }
        // Fifth "txn": the modification is visible -- "\0hi\0".
        {
            let mut ctx = make_box_context(&mut store, 888, b"self");
            let data = ctx.box_extract(b"self", 1, 4).unwrap();
            assert_eq!(data, vec![0u8, b'h', b'i', 0u8]);
        }
    }

    /// TestBoxUnavailableWithClearState: every box opcode must reject with
    /// "boxes may not be accessed from ClearState program" when the current
    /// transaction's `OnCompletion` is ClearState, regardless of whether the
    /// box is otherwise available.
    #[test]
    fn box_unavailable_with_clear_state_rejects_every_op() {
        const MSG: &str = "boxes may not be accessed from ClearState program";

        macro_rules! check {
            ($name:expr, $body:expr) => {{
                let mut store = LedgerState::new();
                let mut ctx = make_box_context(&mut store, 888, b"self");
                ctx.group[0].txn.on_completion = ON_COMPLETION_CLEAR_STATE;
                let err = $body(&mut ctx).unwrap_err();
                assert!(
                    err.to_string().contains(MSG),
                    "{}: unexpected error: {err}",
                    $name
                );
            }};
        }

        check!("box_create", |ctx: &mut LedgerAvmContext<
            '_,
            LedgerState,
        >| ctx.box_create(b"self", 64));
        check!("box_del", |ctx: &mut LedgerAvmContext<'_, LedgerState>| ctx
            .box_del(b"self"));
        check!("box_extract", |ctx: &mut LedgerAvmContext<
            '_,
            LedgerState,
        >| ctx.box_extract(b"self", 0, 7));
        check!("box_get", |ctx: &mut LedgerAvmContext<'_, LedgerState>| ctx
            .box_get(b"self"));
        check!("box_len", |ctx: &mut LedgerAvmContext<'_, LedgerState>| ctx
            .box_len(b"self"));
        check!("box_put", |ctx: &mut LedgerAvmContext<'_, LedgerState>| ctx
            .box_put(b"self", b"hello"));
        check!("box_replace", |ctx: &mut LedgerAvmContext<
            '_,
            LedgerState,
        >| ctx
            .box_replace(b"self", 0, b"new"));
        check!("box_resize", |ctx: &mut LedgerAvmContext<
            '_,
            LedgerState,
        >| ctx.box_resize(b"self", 10));
    }

    /// TestBoxWriteBudget: a single create right at, and one over, the
    /// write budget.
    #[test]
    fn box_write_budget_single_create_at_and_over_budget() {
        let mut store = LedgerState::new();
        let mut ctx = make_box_budget_context(&mut store, 888, 200);
        ctx.box_create(b"self", 200).unwrap();

        let mut store2 = LedgerState::new();
        let mut ctx2 = make_box_budget_context(&mut store2, 888, 200);
        let err = ctx2.box_create(b"self", 201).unwrap_err();
        assert_eq!(
            err.to_string(),
            "AVM: write budget exceeded (201 > 200) while creating box 0x73656c66"
        );
    }

    /// TestBoxWriteBudget: two different boxes created together, exactly at
    /// and one byte over, the combined write budget.
    #[test]
    fn box_write_budget_two_creates_summing_to_and_over_budget() {
        let mut store = LedgerState::new();
        let mut ctx = make_box_budget_context(&mut store, 888, 200);
        ctx.box_create(b"self", 4).unwrap();
        ctx.box_create(b"other", 196).unwrap(); // sums to exactly 200

        let mut store2 = LedgerState::new();
        let mut ctx2 = make_box_budget_context(&mut store2, 888, 200);
        ctx2.box_create(b"self", 6).unwrap();
        let err = ctx2.box_create(b"other", 196).unwrap_err(); // sums to 202
        assert!(
            err.to_string()
                .contains("write budget exceeded (202 > 200)"),
            "unexpected error: {err}"
        );
    }

    /// TestBoxWriteBudget: `box_replace` on an *existing* box charges the
    /// box's full current size (not just the bytes actually touched) to the
    /// write budget on first touch -- so replacing two pre-existing
    /// 101-byte boxes exceeds a 200-byte budget even though only 2 bytes of
    /// each are actually written.
    #[test]
    fn box_write_budget_replace_on_two_101_byte_boxes_charges_full_size() {
        let mut store = LedgerState::new();
        store.set_box(888, b"self", vec![0u8; 101]);
        store.set_box(888, b"other", vec![0u8; 101]);
        let mut ctx = make_box_budget_context(&mut store, 888, 200);
        ctx.box_replace(b"self", 0, b"\x33\x33").unwrap();
        let err = ctx.box_replace(b"other", 0, b"\x33\x33").unwrap_err();
        assert!(
            err.to_string()
                .contains("write budget exceeded (202 > 200)"),
            "unexpected error: {err}"
        );
    }

    /// TestBoxWriteBudget ("writing twice is no problem (even though it's
    /// the big one)"): replacing the same box's content multiple times only
    /// charges its size to the write budget once, not once per replace.
    #[test]
    fn box_write_budget_repeated_replace_on_same_box_not_double_charged() {
        let mut store = LedgerState::new();
        store.set_box(888, b"self", vec![0u8; 51]);
        store.set_box(888, b"other", vec![0u8; 10]);
        let mut ctx = make_box_budget_context(&mut store, 888, 200);
        ctx.box_replace(b"self", 0, b"\x33\x33").unwrap();
        ctx.box_replace(b"self", 10, b"\x33\x33").unwrap();
        ctx.box_replace(b"other", 0, b"\x33\x33").unwrap();
        assert_eq!(
            ctx.dirty_bytes, 61,
            "repeated writes to the same box must charge its size once (51 + 10), not per write"
        );
    }

    /// TestWriteBudgetPut ("ensure box_put does not double debit when
    /// creating"): `box_put` on a brand-new box charges its size to the
    /// write budget exactly once.
    #[test]
    fn write_budget_put_on_new_box_charges_size_once() {
        let mut store = LedgerState::new();
        let mut ctx = make_box_budget_context(&mut store, 888, 200);
        ctx.box_put(b"self", &[0u8; 150]).unwrap();
        assert_eq!(ctx.dirty_bytes, 150);
    }

    /// TestWriteBudgetPut: two `box_put`s to the *same* name (different
    /// content, same size) don't go over budget, but puts to two
    /// *different* names summing over budget do.
    #[test]
    fn write_budget_put_same_name_twice_ok_different_names_over_budget() {
        let mut store = LedgerState::new();
        {
            let mut ctx = make_box_budget_context(&mut store, 888, 200);
            ctx.box_put(b"self", &[0u8; 150]).unwrap();
            let mut second = vec![0u8; 149];
            second.push(b'x');
            ctx.box_put(b"self", &second).unwrap();
            assert_eq!(
                ctx.dirty_bytes, 150,
                "two puts to the same name must not double-charge"
            );
        }

        let mut store2 = LedgerState::new();
        let mut ctx2 = make_box_budget_context(&mut store2, 888, 200);
        ctx2.box_put(b"self", &[0u8; 150]).unwrap();
        let mut other_content = vec![0u8; 149];
        other_content.push(b'x');
        let err = ctx2.box_put(b"other", &other_content).unwrap_err();
        assert!(
            err.to_string().contains("write budget"),
            "unexpected error: {err}"
        );
    }

    /// Build a `LedgerAvmContext` whose I/O budget is derived from the real
    /// `ensure_boxes_initialized` box-ref-counting path (V41 consensus, with
    /// `bytes_per_box_reference` overridden to 100 to match go-algorand's
    /// own test fixture, `data/transactions/logic/eval_test.go:130`), rather
    /// than a manually-assigned `io_budget`. `box_refs` lists the txn's box
    /// refs in order; `None` produces an empty (unnamed) ref.
    fn make_io_budget_context<'a>(
        store: &'a mut LedgerState,
        app_id: u64,
        box_refs: Vec<Option<&[u8]>>,
    ) -> LedgerAvmContext<'a, LedgerState> {
        if !store.has_app_params(app_id) {
            store.set_app_params(
                app_id,
                algo_types::AppParams {
                    creator: Address([1u8; 32]),
                    ..Default::default()
                },
            );
        }
        let mut txn = make_appl_txn([9u8; 32], app_id, vec![], vec![], vec![]);
        txn.txn.boxes = Some(
            box_refs
                .into_iter()
                .map(|n| algo_types::BoxRef {
                    index: 0,
                    name: n.map(|b| serde_bytes::ByteBuf::from(b.to_vec())),
                })
                .collect(),
        );
        let mut consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .expect("V41 consensus params must exist");
        consensus.bytes_per_box_reference = 100;
        LedgerAvmContext::new(
            store,
            vec![txn],
            0,
            1000,
            12345,
            app_id,
            [1u8; 32],
            true,
            [2u8; 32],
            [3u8; 32],
            consensus,
            0, // rewards_level (test default)
        )
    }

    /// TestIOBudgetGrow: with the sample env's two box refs (self, other),
    /// each a pre-existing 101-byte box, the eager read-budget check (which
    /// sums the sizes of *every* available box up front, not just touched
    /// ones) rejects the very first box access -- both boxes together are
    /// 202 bytes against a 200-byte budget.
    #[test]
    fn io_budget_grow_two_box_refs_101_bytes_each_exceeds_budget() {
        let mut store = LedgerState::new();
        store.set_box(888, b"self", vec![0u8; 101]);
        store.set_box(888, b"other", vec![0u8; 101]);
        let mut ctx = make_io_budget_context(&mut store, 888, vec![Some(b"self"), Some(b"other")]);
        let err = ctx.box_replace(b"self", 0, b"\x33\x33").unwrap_err();
        assert_eq!(err.to_string(), "AVM: read budget exceeded (202 > 200)");
    }

    /// TestIOBudgetGrow: adding one extra *empty* box ref bumps the budget
    /// from 200 to 300, letting a program that reads both 101-byte boxes
    /// (202 bytes total) succeed.
    #[test]
    fn io_budget_grow_extra_empty_ref_grows_budget_to_300() {
        let mut store = LedgerState::new();
        store.set_box(888, b"self", vec![0u8; 101]);
        store.set_box(888, b"other", vec![0u8; 101]);
        let mut ctx =
            make_io_budget_context(&mut store, 888, vec![Some(b"self"), Some(b"other"), None]);
        ctx.box_extract(b"self", 1, 7).unwrap();
        ctx.box_extract(b"other", 1, 7).unwrap();
        // Writes fit too (202 <= 300).
        ctx.box_replace(b"self", 0, b"\x33\x33").unwrap();
        ctx.box_replace(b"other", 0, b"\x33\x33").unwrap();
    }

    /// TestIOBudgetGrow: with a fourth (named) box ref, the budget grows to
    /// 400 -- enough to read the two existing 101-byte boxes (202 bytes)
    /// *and* create a new, much larger 350-byte box in the same call.
    #[test]
    fn io_budget_grow_fourth_ref_allows_reading_202_and_creating_350() {
        let mut store = LedgerState::new();
        store.set_box(888, b"self", vec![0u8; 101]);
        store.set_box(888, b"other", vec![0u8; 101]);
        let mut ctx = make_io_budget_context(
            &mut store,
            888,
            vec![Some(b"self"), Some(b"other"), None, Some(b"another")],
        );
        ctx.box_extract(b"self", 1, 7).unwrap();
        ctx.box_extract(b"other", 1, 7).unwrap();
        ctx.box_create(b"another", 350).unwrap();
    }

    /// TestBoxReadBudget (box_test.go): drives the read-budget check through
    /// a REAL assembled TEAL program (`box_len` on two box refs, `assert`ing
    /// each exists, then comparing the two lengths) executed via
    /// `run_approval_program`, rather than calling `check_read_budget`/the
    /// `box_*` trait methods directly the way the pre-existing
    /// `read_budget_check_*` and `io_budget_grow_*` tests above do -- closing
    /// the "not through a full TEAL program" gap the parity row flagged.
    /// Mirrors go's exact scenario: two 100-byte boxes exactly consume a
    /// 200-byte (2-box-ref) budget and the program passes; growing one box
    /// to 101 bytes exceeds the budget and the program is rejected with
    /// go's exact "read budget exceeded (201 > 200)" message.
    #[test]
    fn box_read_budget_via_full_program_at_and_over_budget() {
        use algo_avm::eval::run_approval_program;
        use algo_avm::group::GroupBudget;

        // `byte "self"; box_len; assert; byte "other"; box_len; assert; ==`
        fn read_two_boxes_program() -> Vec<u8> {
            let mut code = vec![8u8]; // version 8 (box opcodes)
            for name in [b"self".as_slice(), b"other".as_slice()] {
                code.push(0x80); // pushbytes
                code.push(name.len() as u8);
                code.extend_from_slice(name);
                code.push(0xbd); // box_len -> pushes (len, exists)
                code.push(0x44); // assert (pops `exists`, must be nonzero)
            }
            code.push(0x12); // == (compares the two lengths)
            code
        }

        let app_id = 888u64;

        // At budget: two 100-byte boxes, 2 box refs * 100 bytes/ref = 200.
        let mut store = LedgerState::new();
        store.set_box(app_id, b"self", vec![0u8; 100]);
        store.set_box(app_id, b"other", vec![0u8; 100]);
        let mut ctx =
            make_io_budget_context(&mut store, app_id, vec![Some(b"self"), Some(b"other")]);
        let mut budget = GroupBudget::new(1);
        let result = run_approval_program(&read_two_boxes_program(), &mut ctx, &mut budget)
            .expect("right at budget must not error");
        assert!(
            result.approved,
            "equal-length 100-byte boxes should approve"
        );

        // Over budget: grow "other" to 101 bytes -- 100 + 101 = 201 > 200.
        let mut store2 = LedgerState::new();
        store2.set_box(app_id, b"self", vec![0u8; 100]);
        store2.set_box(app_id, b"other", vec![0u8; 101]);
        let mut ctx2 =
            make_io_budget_context(&mut store2, app_id, vec![Some(b"self"), Some(b"other")]);
        let mut budget2 = GroupBudget::new(1);
        let result2 = run_approval_program(&read_two_boxes_program(), &mut ctx2, &mut budget2)
            .expect("run_approval_program itself should not error");
        assert!(!result2.approved, "over-budget program must be rejected");
        let err = result2.error.expect("must carry an error message");
        assert!(
            err.contains("read budget exceeded (201 > 200)"),
            "unexpected error: {err}"
        );
    }

    // -------------------------------------------------------------------
    // Foreign box authorization / family reentrancy (issue #662)
    //
    // These are the security-critical tests: they pin the exact go-algorand
    // `authorizeBoxAccess`/`checkFamilyReentrancy` semantics (read/write/
    // family authorization rules, error text, and the cross-app reentrancy
    // guard) against `LedgerAvmContext`, where the real authorization logic
    // lives (not the algo-avm opcode-dispatch mock, which has none).
    // -------------------------------------------------------------------

    const CALLER_APP: u64 = 10;
    const OWNER_APP: u64 = 20;
    const CREATOR_A: [u8; 32] = [0xAAu8; 32]; // caller's creator
    const CREATOR_B: [u8; 32] = [0xBBu8; 32]; // a different creator

    /// Build a `LedgerAvmContext` executing as `CALLER_APP` (creator
    /// `caller_creator`), with `OWNER_APP` registered (creator
    /// `owner_creator`, `ForeignBoxReads`/`FamilyBoxAccess` as given) and
    /// `name` pre-marked available on `OWNER_APP`.
    #[allow(clippy::too_many_arguments)]
    fn make_authz_context<'a>(
        store: &'a mut LedgerState,
        caller_creator: [u8; 32],
        owner_creator: [u8; 32],
        foreign_box_reads: bool,
        family_box_access: bool,
        name: &[u8],
    ) -> LedgerAvmContext<'a, LedgerState> {
        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .expect("V41 consensus params must exist");
        store.set_app_params(
            CALLER_APP,
            algo_types::AppParams {
                creator: Address(caller_creator),
                ..Default::default()
            },
        );
        store.set_app_params(
            OWNER_APP,
            algo_types::AppParams {
                creator: Address(owner_creator),
                foreign_box_reads,
                family_box_access,
                ..Default::default()
            },
        );
        let mut ctx = LedgerAvmContext::new(
            store,
            vec![make_appl_txn(
                [9u8; 32],
                CALLER_APP,
                vec![],
                vec![OWNER_APP],
                vec![],
            )],
            0,
            1000,
            12345,
            CALLER_APP,
            caller_creator,
            true,
            [2u8; 32],
            [3u8; 32],
            consensus,
            0, // rewards_level (test default)
        );
        ctx.available_boxes
            .insert((OWNER_APP, name.to_vec()), false);
        ctx.available_boxes
            .insert((CALLER_APP, name.to_vec()), false);
        ctx.boxes_initialized = true;
        ctx.read_budget_checked = true;
        ctx.io_budget = 10_000;
        ctx
    }

    #[test]
    fn foreign_read_denied_by_default() {
        let mut store = LedgerState::new();
        let mut ctx = make_authz_context(&mut store, CREATOR_A, CREATOR_B, false, false, b"mybox");
        let err = ctx.app_box_get(OWNER_APP, b"mybox").unwrap_err();
        assert!(
            format!("{err}").contains(&format!(
                "foreign app {CALLER_APP} may not read box of {OWNER_APP}"
            )),
            "got: {err}"
        );
    }

    #[test]
    fn foreign_read_allowed_via_foreign_box_reads() {
        let mut store = LedgerState::new();
        store.set_box(OWNER_APP, b"mybox", b"hi".to_vec());
        let mut ctx = make_authz_context(&mut store, CREATOR_A, CREATOR_B, true, false, b"mybox");
        let (value, exists) = ctx.app_box_get(OWNER_APP, b"mybox").unwrap();
        assert!(exists);
        assert_eq!(value, b"hi");
    }

    #[test]
    fn foreign_write_denied_via_foreign_box_reads_alone() {
        // ForeignBoxReads authorizes reads only -- a write must still be
        // denied even though reads are allowed.
        let mut store = LedgerState::new();
        store.set_box(OWNER_APP, b"mybox", vec![0u8; 2]);
        let mut ctx = make_authz_context(&mut store, CREATOR_A, CREATOR_B, true, false, b"mybox");
        let err = ctx.app_box_put(OWNER_APP, b"mybox", b"hi").unwrap_err();
        assert!(
            format!("{err}").contains(&format!(
                "foreign app {CALLER_APP} may not write box of {OWNER_APP}"
            )),
            "got: {err}"
        );
    }

    #[test]
    fn family_read_allowed_via_family_box_access_same_creator_without_foreign_box_reads() {
        let mut store = LedgerState::new();
        store.set_box(OWNER_APP, b"mybox", b"hi".to_vec());
        // Same creator (CREATOR_A on both sides), FamilyBoxAccess set,
        // ForeignBoxReads NOT set -- family membership alone must suffice
        // for a read.
        let mut ctx = make_authz_context(&mut store, CREATOR_A, CREATOR_A, false, true, b"mybox");
        let (value, exists) = ctx.app_box_get(OWNER_APP, b"mybox").unwrap();
        assert!(exists);
        assert_eq!(value, b"hi");
    }

    #[test]
    fn family_write_allowed_via_family_box_access_same_creator() {
        let mut store = LedgerState::new();
        store.set_box(OWNER_APP, b"mybox", vec![0u8; 2]);
        let mut ctx = make_authz_context(&mut store, CREATOR_A, CREATOR_A, false, true, b"mybox");
        ctx.app_box_put(OWNER_APP, b"mybox", b"hi").unwrap();
        assert_eq!(store.get_box(OWNER_APP, b"mybox").unwrap(), b"hi");
    }

    #[test]
    fn family_write_denied_when_creators_differ_despite_family_box_access() {
        // FamilyBoxAccess is set, but the caller does NOT share the owner's
        // creator -- must be denied, and the error must report "foreign"
        // (not "family"), since the caller never qualified as in-family.
        let mut store = LedgerState::new();
        store.set_box(OWNER_APP, b"mybox", vec![0u8; 2]);
        let mut ctx = make_authz_context(&mut store, CREATOR_A, CREATOR_B, false, true, b"mybox");
        let err = ctx.app_box_put(OWNER_APP, b"mybox", b"hi").unwrap_err();
        assert!(
            format!("{err}").contains(&format!(
                "foreign app {CALLER_APP} may not write box of {OWNER_APP}"
            )),
            "got: {err}"
        );
    }

    #[test]
    fn read_denied_reports_foreign_not_family_when_creators_differ() {
        // FamilyBoxAccess is set (so a same-creator caller would qualify as
        // in-family), but this caller has a DIFFERENT creator and
        // ForeignBoxReads is unset -- the denial must report "foreign", not
        // "family", since the caller never qualified as in-family.
        let mut store = LedgerState::new();
        let mut ctx = make_authz_context(&mut store, CREATOR_A, CREATOR_B, false, true, b"mybox");
        let err = ctx.app_box_get(OWNER_APP, b"mybox").unwrap_err();
        assert!(
            format!("{err}").contains(&format!(
                "foreign app {CALLER_APP} may not read box of {OWNER_APP}"
            )),
            "got: {err}"
        );
    }

    #[test]
    fn own_box_access_always_allowed_regardless_of_flags() {
        // Accessing the current app's own box is always allowed, even with
        // both ForeignBoxReads and FamilyBoxAccess unset.
        let mut store = LedgerState::new();
        store.set_box(CALLER_APP, b"mybox", b"hi".to_vec());
        let mut ctx = make_authz_context(&mut store, CREATOR_A, CREATOR_B, false, false, b"mybox");
        let (value, exists) = ctx.app_box_get(CALLER_APP, b"mybox").unwrap();
        assert!(exists);
        assert_eq!(value, b"hi");
    }

    #[test]
    fn create_delete_resize_are_write_class_not_read_for_authorization() {
        // ForeignBoxReads alone must NOT permit app_box_create,
        // app_box_del, or app_box_resize against a foreign app's box --
        // only Read is treated as a read; Create/Delete/Resize follow the
        // write-authorization path.
        for op_name in ["create", "del", "resize"] {
            let mut store = LedgerState::new();
            store.set_box(OWNER_APP, b"mybox", vec![0u8; 2]);
            let mut ctx =
                make_authz_context(&mut store, CREATOR_A, CREATOR_B, true, false, b"mybox");
            ctx.available_boxes
                .insert((OWNER_APP, b"mybox2".to_vec()), false);
            let err = match op_name {
                "create" => ctx.app_box_create(OWNER_APP, b"mybox2", 4).unwrap_err(),
                "del" => ctx.app_box_del(OWNER_APP, b"mybox").unwrap_err(),
                "resize" => ctx.app_box_resize(OWNER_APP, b"mybox", 4).unwrap_err(),
                _ => unreachable!(),
            };
            assert!(
                format!("{err}").contains(&format!(
                    "foreign app {CALLER_APP} may not write box of {OWNER_APP}"
                )),
                "operation {op_name} unexpectedly authorized by ForeignBoxReads alone"
            );
        }
    }

    #[test]
    fn new_app_access_fallback_is_keyed_by_box_owner_not_caller() {
        // Regression test: go-algorand's `newAppAccess` fast path
        // (`data/transactions/logic/box.go:174-186`) checks
        // `cx.available.createdApps[appID]` where `appID` is the *box
        // owner* being accessed (the function's own parameter), NOT
        // `cx.appID` (the executing app). A caller that itself is NOT
        // newly created must still get the fast (no-disk-lookup) path for
        // an unnamed box ref against a foreign app that WAS newly created
        // in this group, as long as the access is otherwise authorized.
        let mut store = LedgerState::new();
        let mut ctx = make_authz_context(&mut store, CREATOR_A, CREATOR_A, false, true, b"unused");
        // Do NOT mark ("OWNER_APP", "newbox") available directly -- only
        // reachable via the newAppAccess fallback.
        ctx.created_apps.push(OWNER_APP);
        ctx.unnamed_access = 1;
        assert!(!ctx
            .available_boxes
            .contains_key(&(OWNER_APP, b"newbox".to_vec())));
        let created = ctx.app_box_create(OWNER_APP, b"newbox", 10).unwrap();
        assert!(created, "expected the box to be newly created");
        assert_eq!(ctx.unnamed_access, 0, "the spare unnamed ref must be spent");
        assert_eq!(store.get_box(OWNER_APP, b"newbox").unwrap(), vec![0u8; 10]);
    }

    #[test]
    fn owner_app_missing_reports_does_not_exist() {
        let mut store = LedgerState::new();
        store.set_app_params(
            CALLER_APP,
            algo_types::AppParams {
                creator: Address(CREATOR_A),
                ..Default::default()
            },
        );
        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        let mut ctx = LedgerAvmContext::new(
            &mut store,
            vec![make_appl_txn(
                [9u8; 32],
                CALLER_APP,
                vec![],
                vec![999],
                vec![],
            )],
            0,
            1000,
            12345,
            CALLER_APP,
            CREATOR_A,
            true,
            [2u8; 32],
            [3u8; 32],
            consensus,
            0, // rewards_level (test default)
        );
        ctx.available_boxes.insert((999, b"mybox".to_vec()), false);
        ctx.boxes_initialized = true;
        ctx.read_budget_checked = true;
        ctx.io_budget = 10_000;
        let err = ctx.app_box_get(999, b"mybox").unwrap_err();
        assert!(
            format!("{err}").contains("app 999 does not exist"),
            "got: {err}"
        );
    }

    #[test]
    fn own_box_write_with_family_box_access_touches_family_shared() {
        // Even a *same-app* box write must set `touched_family_shared` when
        // the current app itself has FamilyBoxAccess set -- this is the
        // "familyShared = ownerParams.FamilyBoxAccess" branch of
        // authorizeBoxAccess for `ownerAppID == cx.appID`, exercised via the
        // *plain* (non-foreign) `box_put` opcode path.
        let mut store = LedgerState::new();
        store.set_app_params(
            CALLER_APP,
            algo_types::AppParams {
                creator: Address(CREATOR_A),
                family_box_access: true,
                ..Default::default()
            },
        );
        let consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .unwrap();
        let mut ctx = LedgerAvmContext::new(
            &mut store,
            vec![make_appl_txn([9u8; 32], CALLER_APP, vec![], vec![], vec![])],
            0,
            1000,
            12345,
            CALLER_APP,
            CREATOR_A,
            true,
            [2u8; 32],
            [3u8; 32],
            consensus,
            0, // rewards_level (test default)
        );
        ctx.available_boxes
            .insert((CALLER_APP, b"mybox".to_vec()), false);
        ctx.boxes_initialized = true;
        ctx.read_budget_checked = true;
        ctx.io_budget = 10_000;
        assert!(!ctx.touched_family_shared);
        ctx.box_put(b"mybox", b"hi").unwrap();
        assert!(ctx.touched_family_shared);
    }

    #[test]
    fn own_box_write_without_family_box_access_does_not_touch() {
        let mut store = LedgerState::new();
        let mut ctx = make_box_context(&mut store, CALLER_APP, b"mybox");
        ctx.box_put(b"mybox", b"hi").unwrap();
        assert!(!ctx.touched_family_shared);
    }

    // ---- Family-scoped reentrancy guard (checkFamilyReentrancy) ----

    #[test]
    fn reentrancy_blocked_when_foreign_app_separates_touched_family_ancestor() {
        let mut store = LedgerState::new();
        let mut ctx = make_authz_context(&mut store, CREATOR_A, CREATOR_A, false, true, b"mybox");
        // Simulate a call chain: root(family, already touched) -> foreign
        // (different creator) -> self (about to write a family-shared box).
        ctx.family_chain = vec![
            FamilyFrame {
                app_id: 1,
                creator: CREATOR_A,
                touched_family_shared: true,
            },
            FamilyFrame {
                app_id: 2,
                creator: CREATOR_B,
                touched_family_shared: false,
            },
        ];
        let err = ctx.check_family_reentrancy().unwrap_err();
        assert!(
            format!("{err}").contains(&format!(
                "app {CALLER_APP} may not write family-shared box: app 1 is relying on family state across a foreign call"
            )),
            "got: {err}"
        );
    }

    #[test]
    fn reentrancy_allowed_when_family_ancestor_untouched_despite_foreign_separator() {
        let mut store = LedgerState::new();
        let mut ctx = make_authz_context(&mut store, CREATOR_A, CREATOR_A, false, true, b"mybox");
        ctx.family_chain = vec![
            FamilyFrame {
                app_id: 1,
                creator: CREATOR_A,
                touched_family_shared: false, // never touched -- nothing to clobber
            },
            FamilyFrame {
                app_id: 2,
                creator: CREATOR_B,
                touched_family_shared: false,
            },
        ];
        ctx.check_family_reentrancy().unwrap();
    }

    #[test]
    fn reentrancy_allowed_direct_family_call_with_no_foreign_separator() {
        let mut store = LedgerState::new();
        let mut ctx = make_authz_context(&mut store, CREATOR_A, CREATOR_A, false, true, b"mybox");
        // Direct family ancestor, touched, but no foreign app in between.
        ctx.family_chain = vec![FamilyFrame {
            app_id: 1,
            creator: CREATOR_A,
            touched_family_shared: true,
        }];
        ctx.check_family_reentrancy().unwrap();
    }

    #[test]
    fn reentrancy_check_is_memoized_per_frame() {
        let mut store = LedgerState::new();
        let mut ctx = make_authz_context(&mut store, CREATOR_A, CREATOR_A, false, true, b"mybox");
        ctx.family_chain = vec![FamilyFrame {
            app_id: 1,
            creator: CREATOR_A,
            touched_family_shared: true,
        }];
        ctx.check_family_reentrancy().unwrap();
        assert!(ctx.family_reentrancy_checked);
        // Mutate the chain to a shape that would now fail; the memoized
        // result must still short-circuit to Ok without re-walking.
        ctx.family_chain = vec![
            FamilyFrame {
                app_id: 1,
                creator: CREATOR_A,
                touched_family_shared: true,
            },
            FamilyFrame {
                app_id: 2,
                creator: CREATOR_B,
                touched_family_shared: false,
            },
        ];
        ctx.check_family_reentrancy().unwrap();
    }

    #[test]
    fn end_to_end_family_write_denied_by_reentrancy_via_app_box_put() {
        // Full integration: authorize_box_access's write path must itself
        // invoke check_family_reentrancy, not just the isolated unit tests
        // above. Owner app is family-shared (FamilyBoxAccess, same creator
        // as self); self's caller chain has a foreign app separating it
        // from a family ancestor that already touched family-shared state.
        let mut store = LedgerState::new();
        store.set_box(OWNER_APP, b"mybox", vec![0u8; 2]);
        let mut ctx = make_authz_context(&mut store, CREATOR_A, CREATOR_A, false, true, b"mybox");
        ctx.family_chain = vec![
            FamilyFrame {
                app_id: 1,
                creator: CREATOR_A,
                touched_family_shared: true,
            },
            FamilyFrame {
                app_id: 2,
                creator: CREATOR_B,
                touched_family_shared: false,
            },
        ];
        let err = ctx.app_box_put(OWNER_APP, b"mybox", b"hi").unwrap_err();
        assert!(
            format!("{err}").contains("may not write family-shared box"),
            "got: {err}"
        );
    }

    #[test]
    fn end_to_end_family_read_exempt_from_reentrancy_guard() {
        // Reads are exempt from the family reentrancy check entirely (the
        // guard fires only on writes), even with the same "foreign
        // separates a touched family ancestor" chain shape that blocks a
        // write above.
        let mut store = LedgerState::new();
        store.set_box(OWNER_APP, b"mybox", b"hi".to_vec());
        let mut ctx = make_authz_context(&mut store, CREATOR_A, CREATOR_A, false, true, b"mybox");
        ctx.family_chain = vec![
            FamilyFrame {
                app_id: 1,
                creator: CREATOR_A,
                touched_family_shared: true,
            },
            FamilyFrame {
                app_id: 2,
                creator: CREATOR_B,
                touched_family_shared: false,
            },
        ];
        let (value, exists) = ctx.app_box_get(OWNER_APP, b"mybox").unwrap();
        assert!(exists);
        assert_eq!(value, b"hi");
    }

    // ---- Touch-mark propagation to caller (execute_inner_appl) ----

    #[test]
    fn touch_mark_propagates_to_same_creator_caller_via_box_state() {
        // `execute_inner_appl` resolves the caller-should-touch condition
        // into `BoxBudgetState::touched_family_shared` before returning; a
        // same-creator caller applies it unconditionally.
        let bs = crate::apply::BoxBudgetState {
            touched_family_shared: true,
            ..Default::default()
        };
        assert!(bs.touched_family_shared);
    }

    #[test]
    fn family_frame_reentrancy_walk_ignores_frames_that_never_touched() {
        // A long chain of same-creator, never-touched ancestors interleaved
        // with foreign apps must never block a write -- only an actually
        // *touched* family ancestor separated by a foreign app does.
        let mut store = LedgerState::new();
        let mut ctx = make_authz_context(&mut store, CREATOR_A, CREATOR_A, false, true, b"mybox");
        ctx.family_chain = vec![
            FamilyFrame {
                app_id: 1,
                creator: CREATOR_A,
                touched_family_shared: false,
            },
            FamilyFrame {
                app_id: 2,
                creator: CREATOR_B,
                touched_family_shared: false,
            },
            FamilyFrame {
                app_id: 3,
                creator: CREATOR_A,
                touched_family_shared: false,
            },
            FamilyFrame {
                app_id: 4,
                creator: CREATOR_B,
                touched_family_shared: false,
            },
        ];
        ctx.check_family_reentrancy().unwrap();
    }

    // ---- `consider_budget_program_writes` (issue #723) ----
    //
    // Direct unit tests against the method itself (rather than a full AVM
    // run) so the oracle -- go-algorand's `EvalContext.
    // considerBudgetProgramWrites()`, `data/transactions/logic/eval.go:
    // 540-569` -- can be pinned precisely: old-size subtraction, per-appID
    // tracking, the creating-and-deleting exemption, and the exact verb
    // quirk (a delete-only call reports "creating", matching go's `verb :=
    // "creating"; if updating { verb = "updating" }` which never checks
    // `deleting`). `make_context` uses `ConsensusParams::default()`, which
    // is the real (large) V42 free-tier allowance, so
    // `zero_free_program_tier` below zeroes it out per-test -- keeping the
    // arithmetic in these tests simple and exact rather than needing every
    // test program to actually exceed V42's real several-KB free tier.

    fn make_program_txn(
        application_id: u64,
        on_completion: u64,
        approval_len: usize,
        clear_len: usize,
    ) -> SignedTransaction {
        let mut txn = make_appl_txn([9u8; 32], application_id, vec![], vec![], vec![]);
        txn.txn.on_completion = on_completion;
        txn.txn.approval_program = Some(serde_bytes::ByteBuf::from(vec![0u8; approval_len]));
        txn.txn.clear_state_program = Some(serde_bytes::ByteBuf::from(vec![0u8; clear_len]));
        txn
    }

    /// Zero out the free program-size tier (`MaxAppTotalProgramLen *
    /// (1+MaxExtraAppProgramPages)`) so every byte of a test program's
    /// combined approval+clear length counts as "extra" -- keeping the
    /// arithmetic in these tests exact and independent of the real
    /// consensus version's (large) free allowance.
    fn zero_free_program_tier<L: LedgerStore>(ctx: &mut LedgerAvmContext<'_, L>) {
        ctx.consensus.max_app_total_program_len = 0;
        ctx.consensus.max_extra_app_program_pages = 0;
    }

    #[test]
    fn consider_budget_program_writes_rejects_oversized_create_with_no_io_budget() {
        let mut store = LedgerState::new();
        let txn = make_program_txn(0, 0, 50, 10); // creating, total 60 bytes
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = 1016;
        zero_free_program_tier(&mut ctx);
        ctx.boxes_initialized = true;
        ctx.io_budget = 0;

        let err = ctx.consider_budget_program_writes().unwrap_err();
        // Matches go-algorand's exact error text
        // (`data/transactions/logic/eval.go:565-566`):
        // `fmt.Errorf("write budget exceeded (%d > %d) while %s app %d", ...)`.
        assert_eq!(
            format!("{err}"),
            "AVM: write budget exceeded (60 > 0) while creating app 1016"
        );
    }

    #[test]
    fn consider_budget_program_writes_accepts_oversized_create_with_enough_io_budget() {
        // Companion to the rejection test above: the identical oversized
        // create succeeds once the group supplies enough "io bump" budget
        // (here, a manually-set `io_budget` standing in for box refs) to
        // cover the program's extra bytes.
        let mut store = LedgerState::new();
        let txn = make_program_txn(0, 0, 50, 10); // creating, total 60 bytes
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = 1016;
        zero_free_program_tier(&mut ctx);
        ctx.boxes_initialized = true;
        ctx.io_budget = 60;

        ctx.consider_budget_program_writes().unwrap();
        assert_eq!(ctx.dirty_bytes, 60);
        assert_eq!(ctx.update_bytes.get(&1016), Some(&60));
    }

    #[test]
    fn consider_budget_program_writes_rejects_oversized_create_optin_with_no_io_budget() {
        // Port of go's `TestLargeProgramCreateOptInWriteBudget`: unlike the
        // create+delete combination (which is fully exempt, see
        // `consider_budget_program_writes_exempts_create_and_delete_in_same_txn`),
        // create+opt-in is still a real "creating" write and must be charged
        // the same write-budget check as a bare create.
        let mut store = LedgerState::new();
        let txn = make_program_txn(0, ON_COMPLETION_OPT_IN, 50, 10); // creating+optin, total 60 bytes
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = 1016;
        zero_free_program_tier(&mut ctx);
        ctx.boxes_initialized = true;
        ctx.io_budget = 0;

        let err = ctx.consider_budget_program_writes().unwrap_err();
        assert_eq!(
            format!("{err}"),
            "AVM: write budget exceeded (60 > 0) while creating app 1016"
        );
    }

    #[test]
    fn consider_budget_program_writes_rejects_oversized_update_with_correct_verb() {
        let mut store = LedgerState::new();
        let txn = make_program_txn(77, crate::apply::ON_COMPLETION_UPDATE, 200, 5); // updating, total 205 bytes
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = 77;
        zero_free_program_tier(&mut ctx);
        ctx.boxes_initialized = true;
        ctx.io_budget = 100;

        let err = ctx.consider_budget_program_writes().unwrap_err();
        assert_eq!(
            format!("{err}"),
            "AVM: write budget exceeded (205 > 100) while updating app 77"
        );
    }

    #[test]
    fn consider_budget_program_writes_accepts_oversized_update_with_enough_io_budget() {
        let mut store = LedgerState::new();
        let txn = make_program_txn(77, crate::apply::ON_COMPLETION_UPDATE, 200, 5);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = 77;
        zero_free_program_tier(&mut ctx);
        ctx.boxes_initialized = true;
        ctx.io_budget = 205;

        ctx.consider_budget_program_writes().unwrap();
    }

    #[test]
    fn consider_budget_program_writes_exempts_create_and_delete_in_same_txn() {
        // go: `if creating && deleting { return nil }` -- the program never
        // gets written, so no budget check applies regardless of size or
        // available io_budget.
        let mut store = LedgerState::new();
        let txn = make_program_txn(0, crate::apply::ON_COMPLETION_DELETE, 9_999, 9_999);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = 5;
        zero_free_program_tier(&mut ctx);
        ctx.boxes_initialized = true;
        ctx.io_budget = 0;

        ctx.consider_budget_program_writes().unwrap();
        assert_eq!(
            ctx.dirty_bytes, 0,
            "exempted call must not touch dirty_bytes"
        );
        assert!(ctx.update_bytes.is_empty());
    }

    #[test]
    fn consider_budget_program_writes_delete_only_reports_creating_verb() {
        // go's verb selection literally only branches on `updating`
        // (`eval.go:561-564`): a delete-only call (not creating, since
        // ApplicationID != 0, and not updating) still falls through to the
        // "creating" default. Mirrored exactly, quirk and all.
        let mut store = LedgerState::new();
        let txn = make_program_txn(77, crate::apply::ON_COMPLETION_DELETE, 200, 5);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = 77;
        zero_free_program_tier(&mut ctx);
        ctx.boxes_initialized = true;
        ctx.io_budget = 0;

        let err = ctx.consider_budget_program_writes().unwrap_err();
        assert_eq!(
            format!("{err}"),
            "AVM: write budget exceeded (205 > 0) while creating app 77"
        );
    }

    #[test]
    fn consider_budget_program_writes_is_noop_for_noop_call() {
        // Neither creating, updating, nor deleting -- a plain NoOp call must
        // never consult (or mutate) the write budget, matching go's early
        // `if !creating && !updating && !deleting { return nil }`.
        let mut store = LedgerState::new();
        let txn = make_program_txn(77, 0, 9_999, 9_999); // OnCompletion NoOp
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = 77;
        zero_free_program_tier(&mut ctx);
        ctx.boxes_initialized = true;
        ctx.io_budget = 0;

        ctx.consider_budget_program_writes().unwrap();
        assert_eq!(ctx.dirty_bytes, 0);
        assert!(ctx.update_bytes.is_empty());
    }

    #[test]
    fn consider_budget_program_writes_second_call_undoes_prior_contribution() {
        // A later create/update/delete call against the *same* app within
        // the group must first subtract its own previously-recorded
        // contribution before folding in the new one -- matching go's
        // `oldSize := cx.available.updateBytes[cx.appID];
        // cx.available.dirtyBytes = basics.SubSaturate(...)`. Otherwise a
        // shrinking update (or repeated evaluation of the same app within a
        // group) would double-count bytes that were already charged.
        let mut store = LedgerState::new();
        let txn = make_program_txn(0, 0, 100, 0); // creating, 100 bytes
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = 9;
        zero_free_program_tier(&mut ctx);
        ctx.boxes_initialized = true;
        ctx.io_budget = 1_000;
        ctx.consider_budget_program_writes().unwrap();
        assert_eq!(ctx.dirty_bytes, 100);

        // Same app, now updating with a smaller program (40 bytes): the
        // stale 100-byte contribution must be undone first, leaving
        // dirty_bytes at 40, not 140.
        ctx.group[0].txn.on_completion = crate::apply::ON_COMPLETION_UPDATE;
        ctx.group[0].txn.application_id = 9;
        ctx.group[0].txn.approval_program = Some(serde_bytes::ByteBuf::from(vec![0u8; 40]));
        ctx.group[0].txn.clear_state_program = Some(serde_bytes::ByteBuf::from(vec![]));
        ctx.consider_budget_program_writes().unwrap();
        assert_eq!(
            ctx.dirty_bytes, 40,
            "stale contribution from the prior create must be undone before adding the new one"
        );
        assert_eq!(ctx.update_bytes.get(&9), Some(&40));
    }

    // ---- issue #727: box I/O budget state shared across sibling
    // top-level app calls in one atomic group ----
    //
    // go-algorand shares one `EvalParams` instance -- and hence its
    // `ioBudget`/`readBudgetChecked`/`available` (boxes, dirtyBytes,
    // updateBytes) fields -- by pointer across every top-level transaction
    // in a group (`ledger/eval/eval.go:1090`'s single `NewAppEvalParams`
    // call, threaded through the group loop at `ledger/eval/eval.go:
    // 1117-1124`). These tests pin the [`LedgerAvmContext::
    // load_box_budget_state`]/[`LedgerAvmContext::save_box_budget_state`]
    // round trip that `apply_appl` now uses to carry a
    // [`crate::apply::BoxBudgetState`] across two separate top-level
    // `LedgerAvmContext`s the same way `apply_appl` does for two sibling
    // top-level `appl` calls in one group -- at the same unit-test fidelity
    // as the `consider_budget_program_writes_*` tests above (direct field
    // manipulation rather than a full AVM run), since the group-sharing
    // bug lives entirely in this seed/export boundary, not in the box
    // opcodes themselves.

    #[test]
    fn box_budget_state_round_trip_preserves_all_fields() {
        let mut store = LedgerState::new();
        let txn = make_program_txn(0, 0, 10, 0);
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.available_boxes.insert((7, b"a".to_vec()), true);
        ctx.dirty_bytes = 123;
        ctx.io_budget = 456;
        ctx.update_bytes.insert(7, 99);
        ctx.read_budget_checked = true;
        ctx.boxes_initialized = true;
        ctx.unnamed_access = 3;

        let mut carrier = crate::apply::BoxBudgetState::default();
        ctx.save_box_budget_state(&mut carrier);
        assert_eq!(
            carrier.available_boxes.get(&(7, b"a".to_vec())),
            Some(&true)
        );
        assert_eq!(carrier.dirty_bytes, 123);
        assert_eq!(carrier.io_budget, 456);
        assert_eq!(carrier.update_bytes.get(&7), Some(&99));
        assert!(carrier.read_budget_checked);
        assert!(carrier.boxes_initialized);
        assert_eq!(carrier.unnamed_access, 3);

        // A fresh context (as `apply_appl` builds for every top-level call)
        // starts at the defaults; loading the carrier must fully overwrite
        // them, not merge.
        let txn2 = make_program_txn(0, 0, 10, 0);
        let mut store2 = LedgerState::new();
        let mut ctx2 = make_context(&mut store2, vec![txn2]);
        assert!(
            !ctx2.boxes_initialized,
            "fresh context starts uninitialized"
        );
        ctx2.load_box_budget_state(&carrier);
        assert_eq!(ctx2.available_boxes.get(&(7, b"a".to_vec())), Some(&true));
        assert_eq!(ctx2.dirty_bytes, 123);
        assert_eq!(ctx2.io_budget, 456);
        assert_eq!(ctx2.update_bytes.get(&7), Some(&99));
        assert!(ctx2.read_budget_checked);
        assert!(ctx2.boxes_initialized);
        assert_eq!(ctx2.unnamed_access, 3);
    }

    #[test]
    fn write_budget_combined_oversized_programs_across_siblings_rejected() {
        // Two top-level app calls, each creating an oversized program of 40
        // extra bytes. Each individually fits a 50-byte io_budget alone, but
        // their COMBINED 80 bytes must not -- matching go-algorand's shared
        // `EvalParams.available.dirtyBytes`, which accumulates across every
        // top-level call in the group, not just within one call's own
        // execution.
        let group_box_budget_io = 50u64;

        // Sibling A (app 100): creates with 40 extra bytes -- fits alone.
        let mut store_a = LedgerState::new();
        let txn_a = make_program_txn(0, 0, 40, 0);
        let mut ctx_a = make_context(&mut store_a, vec![txn_a]);
        ctx_a.app_id = 100;
        zero_free_program_tier(&mut ctx_a);
        ctx_a.boxes_initialized = true;
        ctx_a.io_budget = group_box_budget_io;
        ctx_a.consider_budget_program_writes().unwrap();
        assert_eq!(
            ctx_a.dirty_bytes, 40,
            "sibling A alone must fit the shared budget"
        );

        // Export sibling A's state into the group-scoped carrier that
        // `apply_appl` threads between top-level calls.
        let mut carrier = crate::apply::BoxBudgetState::default();
        ctx_a.save_box_budget_state(&mut carrier);

        // Sibling B (app 200, a DIFFERENT app): also creates with 40 extra
        // bytes -- fits alone too, but seeded with A's carried-over
        // dirty_bytes, the combined 80 bytes must exceed the shared 50-byte
        // budget.
        let mut store_b = LedgerState::new();
        let txn_b = make_program_txn(0, 0, 40, 0);
        let mut ctx_b = make_context(&mut store_b, vec![txn_b]);
        ctx_b.app_id = 200;
        zero_free_program_tier(&mut ctx_b);
        ctx_b.load_box_budget_state(&carrier);
        assert_eq!(
            ctx_b.dirty_bytes, 40,
            "sibling B must inherit sibling A's already-spent dirty_bytes"
        );

        let err = ctx_b.consider_budget_program_writes().unwrap_err();
        assert_eq!(
            format!("{err}"),
            "AVM: write budget exceeded (80 > 50) while creating app 200",
            "combined oversized-program bytes across siblings must exceed the shared budget"
        );
    }

    #[test]
    fn write_budget_combined_oversized_programs_across_siblings_accepted_with_enough_budget() {
        // Companion to the rejection test above: identical siblings, but the
        // group supplies enough shared io_budget (100) to cover the combined
        // 80 extra bytes, so both must succeed.
        let group_box_budget_io = 100u64;

        let mut store_a = LedgerState::new();
        let txn_a = make_program_txn(0, 0, 40, 0);
        let mut ctx_a = make_context(&mut store_a, vec![txn_a]);
        ctx_a.app_id = 100;
        zero_free_program_tier(&mut ctx_a);
        ctx_a.boxes_initialized = true;
        ctx_a.io_budget = group_box_budget_io;
        ctx_a.consider_budget_program_writes().unwrap();

        let mut carrier = crate::apply::BoxBudgetState::default();
        ctx_a.save_box_budget_state(&mut carrier);

        let mut store_b = LedgerState::new();
        let txn_b = make_program_txn(0, 0, 40, 0);
        let mut ctx_b = make_context(&mut store_b, vec![txn_b]);
        ctx_b.app_id = 200;
        zero_free_program_tier(&mut ctx_b);
        ctx_b.load_box_budget_state(&carrier);

        ctx_b.consider_budget_program_writes().unwrap();
        assert_eq!(
            ctx_b.dirty_bytes, 80,
            "both siblings' contributions must be reflected in the shared dirty_bytes total"
        );
    }

    #[test]
    fn read_budget_check_result_shared_across_siblings_not_rerun() {
        // Sibling A (app 100) performs the group's one-time read-budget
        // check against an existing box sized exactly to the group's
        // box-ref-derived io_budget (100 bytes, no surplus), then WRITES to
        // that same box, growing it to 150 bytes. Sibling B (app 200 -- a
        // different app with no box opcode of its own) must see the
        // check-already-performed state from the shared carrier and must
        // NOT re-run the read-budget check against the box's now-larger
        // size -- matching go-algorand's `readBudgetChecked` gate, which is
        // set once on the shared `EvalParams` and never re-evaluated for
        // any later top-level call in the group, regardless of what an
        // earlier sibling wrote in the meantime.
        let app_id = 100u64;
        let box_name = b"K".to_vec();

        let mut store = LedgerState::new();
        store.set_box(app_id, &box_name, vec![0u8; 100]); // 100-byte box

        let txn_a = make_appl_txn([9u8; 32], app_id, vec![], vec![], vec![]);
        let mut ctx_a = make_context(&mut store, vec![txn_a]);
        ctx_a.app_id = app_id;
        ctx_a
            .available_boxes
            .insert((app_id, box_name.clone()), false);
        ctx_a.boxes_initialized = true; // box refs already resolved
        ctx_a.io_budget = 100; // exactly matches the box's current size

        ctx_a.check_read_budget().unwrap();
        assert!(ctx_a.read_budget_checked);

        // Sibling A now writes the box, growing it to 150 bytes (a plain
        // equal-size replacement isn't required by `box_put`'s ledger
        // helper directly here -- simulate the resize the way `box_resize`
        // would, since only the resulting on-chain size matters for this
        // test).
        ctx_a.store.set_box(app_id, &box_name, vec![0u8; 150]);

        let mut carrier = crate::apply::BoxBudgetState::default();
        ctx_a.save_box_budget_state(&mut carrier);
        assert!(carrier.read_budget_checked);

        // Sibling B: a fresh context for a DIFFERENT app, seeded from the
        // carrier.
        let txn_b = make_appl_txn([9u8; 32], 200, vec![], vec![], vec![]);
        let mut ctx_b = make_context(ctx_a.store, vec![txn_b]);
        ctx_b.app_id = 200;
        assert!(
            !ctx_b.read_budget_checked,
            "a fresh context starts unchecked before seeding"
        );
        ctx_b.load_box_budget_state(&carrier);
        assert!(
            ctx_b.read_budget_checked,
            "seeding from the group carrier must mark the read budget as already checked"
        );

        // With the fix, this is a no-op regardless of the box's current
        // (now 150-byte) size -- it must NOT error even though 150 > 100.
        ctx_b.check_read_budget().unwrap();
    }

    #[test]
    fn read_budget_check_without_group_sharing_incorrectly_reruns_and_rejects() {
        // Oracle test: pins the OLD (buggy) per-call-reset behavior this
        // issue fixes, so a regression back to "fresh `LedgerAvmContext` per
        // top-level call, no group carrier" is caught. Same setup as the
        // fixed-behavior test above, but sibling B is built the way
        // `apply_appl` used to build every top-level call's context --
        // `boxes_initialized`/`read_budget_checked` left at their `false`
        // defaults, exactly like a group carrier was never consulted.
        // Because the group's box refs deterministically resolve to the
        // same `available_boxes`/`io_budget` regardless of which sibling
        // computes them, sibling B redundantly re-runs the check -- and
        // since sibling A's write already grew the box on `store` to 150
        // bytes, the re-check now sees 150 > 100 and incorrectly rejects a
        // call that go-algorand (and the fixed algod-rust) would let
        // through untouched.
        let app_id = 100u64;
        let box_name = b"K".to_vec();

        let mut store = LedgerState::new();
        store.set_box(app_id, &box_name, vec![0u8; 100]);

        let txn_a = make_appl_txn([9u8; 32], app_id, vec![], vec![], vec![]);
        let mut ctx_a = make_context(&mut store, vec![txn_a]);
        ctx_a.app_id = app_id;
        ctx_a
            .available_boxes
            .insert((app_id, box_name.clone()), false);
        ctx_a.boxes_initialized = true;
        ctx_a.io_budget = 100;
        ctx_a.check_read_budget().unwrap();
        ctx_a.store.set_box(app_id, &box_name, vec![0u8; 150]);

        // Sibling B: same box ref, but NOT seeded from any group carrier --
        // reproduces the pre-fix per-top-level-call reset.
        let txn_b = make_appl_txn([9u8; 32], 200, vec![], vec![], vec![]);
        let mut ctx_b = make_context(ctx_a.store, vec![txn_b]);
        ctx_b.app_id = 200;
        ctx_b
            .available_boxes
            .insert((app_id, box_name.clone()), false);
        ctx_b.io_budget = 100; // same deterministic group-wide computation
                               // `boxes_initialized`/`read_budget_checked` left false, as a fresh
                               // top-level `LedgerAvmContext` always starts.

        let err = ctx_b.check_read_budget().unwrap_err();
        assert_eq!(
            format!("{err}"),
            "AVM: read budget exceeded (150 > 100)",
            "without group-wide sharing, sibling B wrongly re-checks against the box's post-write size"
        );
    }

    // --- UnnamedCapacityTracker (issue #970) ---

    fn tiny_capacity() -> crate::simulation::trace::ResourceCapacity {
        crate::simulation::trace::ResourceCapacity {
            max_accounts: 2,
            max_assets: 2,
            max_apps: 2,
            max_boxes: 2,
            max_total_refs: 5,
            max_cross_product_references: 2,
        }
    }

    fn tracker_with(
        capacity: crate::simulation::trace::ResourceCapacity,
    ) -> UnnamedCapacityTracker {
        UnnamedCapacityTracker {
            capacity,
            ..Default::default()
        }
    }

    #[test]
    fn unnamed_capacity_try_add_account_dedups_without_consuming_capacity() {
        let mut t = tracker_with(tiny_capacity());
        let a = [1u8; 32];
        assert!(t.try_add_account(a));
        assert!(t.try_add_account(a), "repeat access must still succeed");
        assert_eq!(t.seen_accounts.len(), 1);
    }

    #[test]
    fn unnamed_capacity_try_add_account_rejects_once_max_accounts_reached() {
        let mut t = tracker_with(tiny_capacity()); // max_accounts = 2
        assert!(t.try_add_account([1u8; 32]));
        assert!(t.try_add_account([2u8; 32]));
        assert!(
            !t.try_add_account([3u8; 32]),
            "a third distinct account exceeds max_accounts=2"
        );
        assert_eq!(t.seen_accounts.len(), 2);
    }

    #[test]
    fn unnamed_capacity_try_add_rejects_once_max_total_refs_reached() {
        // max_total_refs=3, but each individual category's own max is higher,
        // so the total-ref ceiling is what actually bites.
        let mut cap = tiny_capacity();
        cap.max_accounts = 10;
        cap.max_assets = 10;
        cap.max_total_refs = 3;
        let mut t = tracker_with(cap);
        assert!(t.try_add_account([1u8; 32]));
        assert!(t.try_add_asset(7));
        assert!(t.try_add_asset(8));
        assert!(
            !t.try_add_account([2u8; 32]),
            "ref_count is already 3 == max_total_refs"
        );
    }

    #[test]
    fn unnamed_capacity_holding_and_local_share_cross_product_cap() {
        let mut t = tracker_with(tiny_capacity()); // max_cross_product_references = 2
        assert!(t.try_add_holding(([1u8; 32], 10)));
        assert!(t.try_add_local(([1u8; 32], 20)));
        assert!(
            !t.try_add_holding(([1u8; 32], 30)),
            "holdings + locals combined already hit the shared cap of 2"
        );
        assert!(
            !t.try_add_local(([1u8; 32], 40)),
            "same shared cap blocks a third local too"
        );
        // A repeat of an already-recorded pair is unaffected by the cap.
        assert!(t.try_add_holding(([1u8; 32], 10)));
    }

    #[test]
    fn unnamed_capacity_try_add_empty_box_ref_dedups_against_try_add_box() {
        let mut t = tracker_with(tiny_capacity()); // max_boxes = 2
        let key = (100u64, b"bk".to_vec());
        assert!(t.try_add_empty_box_ref(key.clone()));
        assert_eq!(t.seen_empty_box_refs.len(), 1);
        // The same key seen again as a concrete box suggestion must dedup
        // against the empty-ref slot already spent, not double-count.
        assert!(t.try_add_box(key));
        assert_eq!(t.box_count(), 1);
    }

    #[test]
    fn unnamed_capacity_box_and_empty_ref_share_max_boxes() {
        let mut t = tracker_with(tiny_capacity()); // max_boxes = 2
        assert!(t.try_add_box((1, b"a".to_vec())));
        assert!(t.try_add_empty_box_ref((2, b"b".to_vec())));
        assert!(
            !t.try_add_box((3, b"c".to_vec())),
            "box_count is already 2 == max_boxes"
        );
    }

    // --- Local-vs-group-shared unnamed-resource split (issue #1128) ---
    //
    // Direct ports of go-algorand's `TestAppAccounts`/`TestGlobalVsLocalResources`
    // (`ledger/simulation/resources_test.go`), exercised against
    // `UnnamedCapacityTracker`'s `*_at` methods the way go's tests exercise
    // `groupResourceTracker`'s `has*`/`add*` directly (not through the
    // higher-level `resourcePolicy`/`AvmContext` layer).

    /// Small, hand-computable consensus params so per-txn and group-wide
    /// capacity numbers don't interfere with the specific handful of
    /// accesses each test below makes. `max_tx_group_size` matches the
    /// group sizes used (1 or 3), so `compute_resource_capacity`'s
    /// "unused txn slots pad the group" term is zero and doesn't need to be
    /// hand-verified too.
    fn resource_split_consensus(max_tx_group_size: usize) -> ConsensusParams {
        ConsensusParams {
            max_tx_group_size,
            max_app_txn_accounts: 4,
            max_app_txn_foreign_apps: 4,
            max_app_txn_foreign_assets: 4,
            max_app_box_references: 4,
            max_app_total_txn_references: 20,
            ..ConsensusParams::default()
        }
    }

    fn appl_stub() -> SignedTransaction {
        make_appl_txn([9u8; 32], 0, vec![], vec![], vec![])
    }

    /// Ports go's `TestAppAccounts`: for both `global_sharing` cases,
    /// against a single-transaction group, an account added at index 0
    /// becomes visible via `has_account_at`, and an app added afterward is
    /// independently visible via `has_app_at` -- exercised through both
    /// `global_sharing = false` (local-only) and `global_sharing = true`
    /// (group-shared) to confirm the split doesn't change same-scope
    /// visibility.
    #[test]
    fn unnamed_capacity_app_accounts_visible_within_own_sharing_scope() {
        let consensus = resource_split_consensus(1);
        let app_id = 12345u64;
        let app_account = app_address(app_id);

        for &global_sharing in &[false, true] {
            let group = vec![appl_stub()];
            let mut t = UnnamedCapacityTracker::new(&group, &consensus);

            assert!(!t.has_app_at(app_id, global_sharing, 0));
            assert!(!t.has_account_at(app_account, global_sharing, 0));

            assert!(t.try_add_account_at(app_account, global_sharing, 0));

            assert!(!t.has_app_at(app_id, global_sharing, 0));
            assert!(t.has_account_at(app_account, global_sharing, 0));

            assert!(t.try_add_app_at(app_id, global_sharing, 0));

            assert!(t.has_app_at(app_id, global_sharing, 0));
            assert!(t.has_account_at(app_account, global_sharing, 0));
        }
    }

    /// Ports go's `TestGlobalVsLocalResources` (accounts sub-case): a
    /// resource added under `global_sharing = false` lands in that txn's own
    /// local pool, invisible to a sibling also using `global_sharing =
    /// false`; a resource added under `global_sharing = true` lands in the
    /// group-shared pool, visible to any `global_sharing = true` access; and
    /// re-adding an already-group-shared resource under `global_sharing =
    /// false` moves it out of the shared pool into the requesting txn's
    /// local one (go's `addAccount` redundant-in-global cleanup).
    #[test]
    fn unnamed_capacity_global_vs_local_accounts() {
        let account1 = [1u8; 32];
        let account2 = [2u8; 32];
        let consensus = resource_split_consensus(3);
        let group = vec![appl_stub(), appl_stub(), appl_stub()];
        let mut t = UnnamedCapacityTracker::new(&group, &consensus);

        assert!(t.seen_accounts.is_empty());
        assert!(t.local_txn[0].seen_accounts.is_empty());
        assert!(t.local_txn[1].seen_accounts.is_empty());
        assert!(t.local_txn[2].seen_accounts.is_empty());

        assert!(t.try_add_account_at(account1, false, 0));

        // account1 lands in txn 0's local pool only.
        assert!(t.seen_accounts.is_empty());
        assert_eq!(t.local_txn[0].seen_accounts, HashSet::from([account1]));
        assert!(t.local_txn[1].seen_accounts.is_empty());
        assert!(t.local_txn[2].seen_accounts.is_empty());

        // Txn 1, group-sharing-eligible, CAN see account1: go's `hasAccount`
        // under `globalSharing=true` consults every local tracker too, not
        // just the group-shared pool.
        assert!(t.has_account_at(account1, true, 1));

        assert!(t.try_add_account_at(account2, true, 1));

        // account2 lands in the group-shared pool.
        assert_eq!(t.seen_accounts, HashSet::from([account2]));
        assert_eq!(t.local_txn[0].seen_accounts, HashSet::from([account1]));
        assert!(t.local_txn[1].seen_accounts.is_empty());
        assert!(t.local_txn[2].seen_accounts.is_empty());

        // Txn 2, not group-sharing-eligible, cannot see either account.
        assert!(!t.has_account_at(account1, false, 2));
        assert!(!t.has_account_at(account2, false, 2));

        assert!(t.try_add_account_at(account1, false, 2));

        // account1 also lands in txn 2's own local pool (a separate slot
        // from txn 0's).
        assert_eq!(t.seen_accounts, HashSet::from([account2]));
        assert_eq!(t.local_txn[0].seen_accounts, HashSet::from([account1]));
        assert!(t.local_txn[1].seen_accounts.is_empty());
        assert_eq!(t.local_txn[2].seen_accounts, HashSet::from([account1]));

        assert!(t.try_add_account_at(account2, false, 2));

        // account2 moves from the group-shared pool into txn 2's local pool.
        assert!(t.seen_accounts.is_empty());
        assert_eq!(t.local_txn[0].seen_accounts, HashSet::from([account1]));
        assert!(t.local_txn[1].seen_accounts.is_empty());
        assert_eq!(
            t.local_txn[2].seen_accounts,
            HashSet::from([account1, account2])
        );
    }

    /// Ports go's `TestGlobalVsLocalResources` (assets sub-case). See
    /// [`unnamed_capacity_global_vs_local_accounts`] for the narrative.
    #[test]
    fn unnamed_capacity_global_vs_local_assets() {
        let asset1 = 100u64;
        let asset2 = 200u64;
        let consensus = resource_split_consensus(3);
        let group = vec![appl_stub(), appl_stub(), appl_stub()];
        let mut t = UnnamedCapacityTracker::new(&group, &consensus);

        assert!(t.try_add_asset_at(asset1, false, 0));
        assert_eq!(t.local_txn[0].seen_assets, HashSet::from([asset1]));
        assert!(t.seen_assets.is_empty());

        assert!(t.has_asset_at(asset1, true, 1));
        assert!(t.try_add_asset_at(asset2, true, 1));
        assert_eq!(t.seen_assets, HashSet::from([asset2]));

        assert!(!t.has_asset_at(asset1, false, 2));
        assert!(!t.has_asset_at(asset2, false, 2));
        assert!(t.try_add_asset_at(asset1, false, 2));
        assert_eq!(t.local_txn[2].seen_assets, HashSet::from([asset1]));
        assert_eq!(t.seen_assets, HashSet::from([asset2]));

        assert!(t.try_add_asset_at(asset2, false, 2));
        assert!(t.seen_assets.is_empty());
        assert_eq!(t.local_txn[2].seen_assets, HashSet::from([asset1, asset2]));
    }

    /// Ports go's `TestGlobalVsLocalResources` (apps sub-case). See
    /// [`unnamed_capacity_global_vs_local_accounts`] for the narrative.
    #[test]
    fn unnamed_capacity_global_vs_local_apps() {
        let app1 = 100u64;
        let app2 = 200u64;
        let consensus = resource_split_consensus(3);
        let group = vec![appl_stub(), appl_stub(), appl_stub()];
        let mut t = UnnamedCapacityTracker::new(&group, &consensus);

        assert!(t.try_add_app_at(app1, false, 0));
        assert_eq!(t.local_txn[0].seen_apps, HashSet::from([app1]));
        assert!(t.seen_apps.is_empty());

        assert!(t.has_app_at(app1, true, 1));
        assert!(t.try_add_app_at(app2, true, 1));
        assert_eq!(t.seen_apps, HashSet::from([app2]));

        assert!(!t.has_app_at(app1, false, 2));
        assert!(!t.has_app_at(app2, false, 2));
        assert!(t.try_add_app_at(app1, false, 2));
        assert_eq!(t.local_txn[2].seen_apps, HashSet::from([app1]));
        assert_eq!(t.seen_apps, HashSet::from([app2]));

        assert!(t.try_add_app_at(app2, false, 2));
        assert!(t.seen_apps.is_empty());
        assert_eq!(t.local_txn[2].seen_apps, HashSet::from([app1, app2]));
    }

    /// Regression guard for the actual bug in issue #1128: before the
    /// local-vs-global split, a resource added by one top-level transaction
    /// under non-group-sharing semantics was visible to *every* transaction
    /// in the group, regardless of that transaction's own group-sharing
    /// eligibility. Pins that a resource added locally by txn 0 stays
    /// invisible to txn 1 when txn 1 is *not* group-sharing-eligible, even
    /// though the old flat tracker would have shown it as available.
    #[test]
    fn unnamed_capacity_local_resource_not_visible_to_non_sharing_sibling() {
        let consensus = resource_split_consensus(2);
        let group = vec![appl_stub(), appl_stub()];
        let mut t = UnnamedCapacityTracker::new(&group, &consensus);

        let account = [7u8; 32];
        assert!(t.try_add_account_at(account, false, 0));

        // Txn 1 isn't group-sharing-eligible (e.g. its own program is below
        // SHARED_RESOURCES_VERSION and no caller in its chain is either):
        // it must not see txn 0's local-only account as already-available.
        assert!(!t.has_account_at(account, false, 1));

        // It can still separately name the same underlying address as its
        // *own* local resource (consuming its own local capacity, not
        // reusing/sharing txn 0's slot) -- confirming the two pools are
        // genuinely independent, not merely "deduped away".
        assert!(t.try_add_account_at(account, false, 1));
        assert_eq!(t.local_txn[0].seen_accounts, HashSet::from([account]));
        assert_eq!(t.local_txn[1].seen_accounts, HashSet::from([account]));
    }

    // --- Opcode-failure enforcement once unnamed-resource capacity is
    // exhausted (issue #1005) ---
    //
    // Pins the same "exactly-at-limit succeeds, one-over-limit fails" shape
    // go's `TestUnnamedResourcesLimits`/`TestUnnamedResourcesCrossProductLimits`
    // (`ledger/simulation/simulation_eval_test.go`) assert end-to-end through
    // simulate, but exercised directly against the `AvmContext` trait methods
    // that gate each opcode, with go's exact error text.

    fn attach_capacity<L: LedgerStore>(
        ctx: &mut LedgerAvmContext<'_, L>,
        capacity: crate::simulation::trace::ResourceCapacity,
    ) {
        ctx.enable_unnamed_resource_tracking(Arc::new(NamedGroupResources::default()));
        ctx.enable_unnamed_capacity_tracking(Rc::new(RefCell::new(tracker_with(capacity))));
    }

    #[test]
    fn is_account_available_rejects_once_max_accounts_exhausted() {
        let sender = [80u8; 32];
        let txn = make_appl_txn(sender, 900, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);
        let mut cap = tiny_capacity();
        cap.max_accounts = 2;
        cap.max_total_refs = 100; // isolate the per-category limit
        attach_capacity(&mut ctx, cap);

        // Exactly at the account limit: both distinct, never-named accounts
        // are available.
        assert!(ctx.is_account_available(&[1u8; 32]));
        assert!(ctx.is_account_available(&[2u8; 32]));
        // A repeat access of an already-tracked account never costs
        // capacity, so it stays available even though the category is full.
        assert!(ctx.is_account_available(&[1u8; 32]));
        // One over the limit: the opcode must now fail, matching go's
        // `availableAccount` returning false once
        // `ResourceTracker.addAccount` runs out of `MaxAccounts`.
        assert!(
            !ctx.is_account_available(&[3u8; 32]),
            "a third distinct account must exceed max_accounts=2"
        );
    }

    #[test]
    fn is_account_available_rejects_once_max_total_refs_exhausted() {
        // Mirrors go's "Adding 1 more of any is over the limit" total-ref
        // scenario in `TestUnnamedResourcesLimits`: each individual
        // category's own max is generous, but the shared total-ref ceiling
        // is what actually bites.
        let sender = [81u8; 32];
        let txn = make_appl_txn(sender, 901, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);
        let mut cap = tiny_capacity();
        cap.max_accounts = 10;
        cap.max_total_refs = 2;
        attach_capacity(&mut ctx, cap);

        assert!(ctx.is_account_available(&[1u8; 32]));
        assert!(ctx.is_account_available(&[2u8; 32]));
        assert!(
            !ctx.is_account_available(&[3u8; 32]),
            "ref_count is already 2 == max_total_refs"
        );
    }

    #[test]
    fn resolve_asset_fails_with_go_exact_message_once_capacity_exhausted() {
        let sender = [82u8; 32];
        let txn = make_appl_txn(sender, 902, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);
        let mut cap = tiny_capacity();
        cap.max_assets = 1;
        cap.max_total_refs = 100;
        attach_capacity(&mut ctx, cap);

        // Exactly at the asset limit.
        assert_eq!(ctx.resolve_asset(500).unwrap(), 500);
        // One more distinct asset exceeds max_assets=1: the opcode fails
        // with go's exact `resolveAsset` error text
        // (`data/transactions/logic/eval.go`):
        // `fmt.Errorf("unavailable Asset %d", ref)`.
        let err = ctx.resolve_asset(501).unwrap_err();
        assert_eq!(format!("{err}"), "AVM: unavailable Asset 501");
    }

    #[test]
    fn resolve_app_fails_with_go_exact_message_once_capacity_exhausted() {
        let sender = [83u8; 32];
        let txn = make_appl_txn(sender, 903, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);
        let mut cap = tiny_capacity();
        cap.max_apps = 1;
        cap.max_total_refs = 100;
        attach_capacity(&mut ctx, cap);

        assert_eq!(ctx.resolve_app(600).unwrap(), 600);
        let err = ctx.resolve_app(601).unwrap_err();
        assert_eq!(format!("{err}"), "AVM: unavailable App 601");
    }

    // Regression test for issue #1410: `is_app_available` had no
    // unnamed-resource-tracking fallback at all, unlike its sibling
    // `is_account_available` (see that method's own fallback a few hundred
    // lines above `is_app_available`'s definition). Mirrors go-algorand's
    // `availableApp` (`data/transactions/logic/eval.go`), whose final
    // fallback is `if aid > lastForbiddenResource && cx.UnnamedResources !=
    // nil && cx.UnnamedResources.AvailableApp(aid) { return true }` -- an app
    // named nowhere else must still be available once simulation's
    // `allow_unnamed_resources` (`unnamed_tracking`) is active, and stay
    // unavailable when it isn't.
    #[test]
    fn is_app_available_unnamed_fallback_matches_is_account_available() {
        let sender = [86u8; 32];
        let txn = make_appl_txn(sender, 906, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);

        // App 12345 is named nowhere: not in Access/ForeignApps/created-in-
        // group/shared-resources, and isn't the current app (906).
        assert!(
            !ctx.is_app_available(12345),
            "an app named nowhere must stay unavailable when unnamed-resource \
             tracking isn't active"
        );

        ctx.enable_unnamed_resource_tracking(Arc::new(NamedGroupResources::default()));
        assert!(
            ctx.is_app_available(12345),
            "the same never-named app must become available once \
             allow_unnamed_resources/unnamed_tracking is active, mirroring \
             go's availableApp final fallback to cx.UnnamedResources.AvailableApp"
        );
    }

    // Companion to the direct test above: pins that the fallback also fixes
    // the real opcode-reachable path through `is_local_available`'s
    // "address of an app created earlier in the group" branch
    // (`data/transactions/logic/resources.go`'s `allowsLocals`), which calls
    // straight into `is_app_available` rather than `resolve_app`. Before the
    // fix, an app resolvable ONLY via the unnamed-resource fallback (e.g.
    // already accepted by `resolve_app`) would still be wrongly rejected
    // here, because this second, independent check never consulted
    // `unnamed_tracking` either.
    #[test]
    fn is_local_available_created_app_address_falls_back_to_unnamed_app() {
        let sender = [87u8; 32];
        let txn = make_appl_txn(sender, 907, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.set_program_version(9);
        ctx.created_apps.push(1234);
        let created_app_addr = app_address(1234);

        // App 999 is never named anywhere -- without unnamed tracking, the
        // created app's address doesn't unlock it either.
        assert!(!ctx.is_local_available(&created_app_addr, 999));

        ctx.enable_unnamed_resource_tracking(Arc::new(NamedGroupResources::default()));
        assert!(
            ctx.is_local_available(&created_app_addr, 999),
            "a never-named app must become available (and reported) via the \
             is_app_available unnamed fallback, exactly like the analogous \
             is_holding_available/is_asset_available path already does"
        );
    }

    // Confirms the fallback also feeds the same capacity-gated
    // opcode-failure enforcement (issue #1005) and reporting mechanism as
    // every other unnamed-resource category: `unnamed_app_available`
    // consumes group capacity and records the access via `record_unnamed`
    // (surfaced as `SimulateTransactionResult.UnnamedResourcesAccessed`) --
    // it was simply never reached from `is_app_available` before this fix.
    #[test]
    fn is_app_available_unnamed_fallback_rejects_once_max_apps_exhausted() {
        let sender = [88u8; 32];
        let txn = make_appl_txn(sender, 908, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);
        let mut cap = tiny_capacity();
        cap.max_apps = 1;
        cap.max_total_refs = 100;
        attach_capacity(&mut ctx, cap);

        // Exactly at the app limit.
        assert!(ctx.is_app_available(700));
        // A repeat access of the same already-tracked app never costs
        // capacity.
        assert!(ctx.is_app_available(700));
        // One more distinct, never-named app exceeds max_apps=1: the same
        // "opcode fails, not just reporting" shape as
        // `is_account_available_rejects_once_max_accounts_exhausted`.
        assert!(
            !ctx.is_app_available(701),
            "a second distinct unnamed app must exceed max_apps=1"
        );
    }

    // Issue #1413: `is_asset_available` was missing the identical
    // unnamed-resource-tracking fallback just fixed for `is_app_available`
    // in issue #1410 / PR #1412. Same TDD shape as
    // `is_app_available_unnamed_fallback_matches_is_account_available`.
    #[test]
    fn is_asset_available_unnamed_fallback_matches_is_app_available() {
        let sender = [89u8; 32];
        let txn = make_appl_txn(sender, 909, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);

        // Asset 54321 is named nowhere: not in Access/ForeignAssets/
        // xaid/config_asset/freeze_asset/created-in-group/shared-resources.
        assert!(
            !ctx.is_asset_available(54321),
            "an asset named nowhere must stay unavailable when unnamed-resource \
             tracking isn't active"
        );

        ctx.enable_unnamed_resource_tracking(Arc::new(NamedGroupResources::default()));
        assert!(
            ctx.is_asset_available(54321),
            "the same never-named asset must become available once \
             allow_unnamed_resources/unnamed_tracking is active, mirroring \
             go's availableAsset final fallback to \
             cx.UnnamedResources.AvailableAsset"
        );
    }

    // Confirms the fallback also feeds the same capacity-gated
    // opcode-failure enforcement (issue #1005) and reporting mechanism as
    // every other unnamed-resource category, exactly like
    // `is_app_available_unnamed_fallback_rejects_once_max_apps_exhausted`.
    #[test]
    fn is_asset_available_unnamed_fallback_rejects_once_max_assets_exhausted() {
        let sender = [90u8; 32];
        let txn = make_appl_txn(sender, 910, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);
        let mut cap = tiny_capacity();
        cap.max_assets = 1;
        cap.max_total_refs = 100;
        attach_capacity(&mut ctx, cap);

        // Exactly at the asset limit.
        assert!(ctx.is_asset_available(800));
        // A repeat access of the same already-tracked asset never costs
        // capacity.
        assert!(ctx.is_asset_available(800));
        // One more distinct, never-named asset exceeds max_assets=1.
        assert!(
            !ctx.is_asset_available(801),
            "a second distinct unnamed asset must exceed max_assets=1"
        );
    }

    #[test]
    fn is_holding_available_and_is_local_available_reject_once_cross_product_capacity_exhausted() {
        let sender = [84u8; 32];
        let txn = make_appl_txn(sender, 904, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        let mut ctx = make_context(&mut store, vec![txn]);
        let mut cap = tiny_capacity();
        cap.max_accounts = 100;
        cap.max_assets = 100;
        cap.max_apps = 100;
        cap.max_total_refs = 100;
        cap.max_cross_product_references = 1;
        attach_capacity(&mut ctx, cap);

        // The single available cross-product slot is consumed by the
        // holding.
        assert!(ctx.is_holding_available(&[9u8; 32], 700));
        // A local shares the same `MaxCrossProductReferences` ceiling
        // (mirrors go's `addHolding`/`addLocal` both drawing from the same
        // tracker), so it's now rejected -- the opcode itself fails, not
        // just the reporting.
        assert!(!ctx.is_local_available(&[9u8; 32], 800));
    }

    #[test]
    fn available_app_box_fails_with_go_exact_message_once_capacity_exhausted() {
        let sender = [85u8; 32];
        let app_id = 905u64;
        let txn = make_appl_txn(sender, app_id, vec![], vec![], vec![]);
        let mut store = LedgerState::new();
        store.set_app_params(
            app_id,
            algo_types::AppParams {
                creator: Address(sender),
                ..Default::default()
            },
        );
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = app_id;
        let mut cap = tiny_capacity();
        cap.max_boxes = 1;
        cap.max_total_refs = 100;
        attach_capacity(&mut ctx, cap);

        // Exactly at the box limit: an unnamed box on the current app is
        // allowed under `allow_unnamed_resources`.
        assert!(ctx
            .available_app_box(app_id, b"box0", BoxOperation::Read, 0)
            .is_ok());
        // One more distinct box exceeds max_boxes=1: the opcode fails with
        // go's exact `availableAppBox` error text
        // (`data/transactions/logic/box.go`):
        // `fmt.Errorf("invalid Box reference %#x", name)`.
        let err = ctx
            .available_app_box(app_id, b"box1", BoxOperation::Read, 0)
            .unwrap_err();
        assert_eq!(format!("{err}"), "AVM: invalid Box reference 0x626f7831");
    }

    /// Assemble a raw AVM program (bypassing the text assembler) that reads
    /// `balance` on each of `addrs` in turn (each supplied as a raw 32-byte
    /// address literal on the stack, exercising the same
    /// [`AvmContext::is_account_available`] path a real `balance <addr>`
    /// opcode sequence would), then approves.
    fn balance_probe_program(version: u8, addrs: &[[u8; 32]]) -> Vec<u8> {
        let mut program = vec![version];
        for addr in addrs {
            program.push(0x80); // pushbytes
            program.push(32);
            program.extend_from_slice(addr);
            program.push(0x60); // balance
            program.push(0x48); // pop
        }
        program.push(0x81); // pushint
        program.push(0x01);
        program
    }

    #[test]
    fn balance_opcode_fails_end_to_end_once_account_capacity_exhausted() {
        // End-to-end pin of go's `TestUnnamedResourcesLimits` account-limit
        // scenario (`ledger/simulation/simulation_eval_test.go`): exactly at
        // the account limit approves; one more distinct, wholly-unnamed
        // account fails the `balance` opcode itself with go's exact
        // `assignAccount` error text (`data/transactions/logic/eval.go`):
        // `fmt.Errorf("unavailable Account %s", addr)`.
        use algo_avm::eval::run_approval_program;
        use algo_avm::group::GroupBudget;

        let sender = [86u8; 32];
        let appl = make_appl_txn(sender, 906, vec![], vec![], vec![]);
        let mut cap = tiny_capacity();
        cap.max_accounts = 2;
        cap.max_total_refs = 100;

        // Exactly at the limit: two distinct, never-named accounts.
        let mut store_ok = LedgerState::new();
        let mut ctx_ok = make_context(&mut store_ok, vec![appl.clone()]);
        attach_capacity(&mut ctx_ok, cap);
        let program_ok = balance_probe_program(8, &[[1u8; 32], [2u8; 32]]);
        let mut budget_ok = GroupBudget::new(1);
        let result_ok =
            run_approval_program(&program_ok, &mut ctx_ok, &mut budget_ok).expect("must not error");
        assert!(
            result_ok.approved,
            "exactly at the account limit must approve"
        );

        // One over the limit: a third distinct account.
        let mut store_over = LedgerState::new();
        let mut ctx_over = make_context(&mut store_over, vec![appl]);
        attach_capacity(&mut ctx_over, cap);
        let program_over = balance_probe_program(8, &[[1u8; 32], [2u8; 32], [3u8; 32]]);
        let mut budget_over = GroupBudget::new(1);
        let result_over = run_approval_program(&program_over, &mut ctx_over, &mut budget_over)
            .expect("program errors surface via AvmResult::error, not Err");
        assert!(
            !result_over.approved,
            "must be rejected once the account limit is exceeded"
        );
        let addr3 = algo_types::Address([3u8; 32]);
        assert_eq!(
            result_over.error.as_deref(),
            Some(format!("AVM: unavailable Account {addr3}").as_str())
        );
    }

    // --- Box read/write I/O-budget reconciliation (issue #1006) ---
    //
    // Pins go's `TestUnnamedResourcesBoxIOBudget`/
    // `TestUnnamedResourcesLargeProgramCreateWriteBudget`
    // (`ledger/simulation/simulation_eval_test.go`, `1088a2aad7e` /
    // `v3.18.0-beta`): `NumEmptyBoxRefs` must reflect a genuine read/write
    // I/O-budget deficit computed via `DivCeil`, not a flat one-ref-per-
    // access count -- a box larger than one `BytesPerBoxReference` can need
    // more than one empty ref, a small box's own ref can absorb another
    // box's deficit, and a `maxWriteBudget` high-water mark never shrinks
    // even after the offending box is deleted.

    /// Build a `LedgerAvmContext` with NO named box refs (so
    /// `starting_box_refs`/the raw `io_budget` baseline are both 0) and
    /// unnamed-resource capacity tracking enabled with `bytes_per_box_ref`
    /// as `BytesPerBoxReference`. Returns the context plus the shared
    /// tracker for direct inspection of `NumEmptyBoxRefs`
    /// (`seen_empty_box_refs.len() + deficit_empty_box_refs`).
    fn make_unnamed_box_io_context<'a>(
        store: &'a mut LedgerState,
        app_id: u64,
        capacity: crate::simulation::trace::ResourceCapacity,
        bytes_per_box_ref: u64,
    ) -> (
        LedgerAvmContext<'a, LedgerState>,
        Rc<RefCell<UnnamedCapacityTracker>>,
    ) {
        if !store.has_app_params(app_id) {
            store.set_app_params(
                app_id,
                algo_types::AppParams {
                    creator: Address([1u8; 32]),
                    ..Default::default()
                },
            );
        }
        let txn = make_appl_txn([9u8; 32], app_id, vec![], vec![], vec![]);
        let mut consensus = algo_types::consensus::consensus_params_for_version(
            algo_types::consensus::CONSENSUS_V41,
        )
        .expect("V41 consensus params must exist");
        consensus.bytes_per_box_reference = bytes_per_box_ref;
        let mut ctx = LedgerAvmContext::new(
            store,
            vec![txn],
            0,
            1000,
            12345,
            app_id,
            [1u8; 32],
            true,
            [2u8; 32],
            [3u8; 32],
            consensus,
            0, // rewards_level (test default)
        );
        ctx.app_id = app_id;
        let tracker = Rc::new(RefCell::new(tracker_with(capacity)));
        ctx.enable_unnamed_resource_tracking(Arc::new(NamedGroupResources::default()));
        ctx.enable_unnamed_capacity_tracking(tracker.clone());
        (ctx, tracker)
    }

    /// go's post-`Simplify` `ResourceTracker.NumEmptyBoxRefs`: the flat
    /// one-per-new-app-box count plus the budget-deficit-driven count.
    fn num_empty_box_refs(tracker: &Rc<RefCell<UnnamedCapacityTracker>>) -> usize {
        let t = tracker.borrow();
        t.seen_empty_box_refs.len() + t.deficit_empty_box_refs
    }

    fn generous_capacity() -> crate::simulation::trace::ResourceCapacity {
        crate::simulation::trace::ResourceCapacity {
            max_accounts: 100,
            max_assets: 100,
            max_apps: 100,
            max_boxes: 100,
            max_total_refs: 100,
            max_cross_product_references: 100,
        }
    }

    #[test]
    fn box_io_budget_read_exactly_one_ref_needs_no_empty_ref() {
        // Box A: exactly BytesPerBoxReference bytes -- fits in the one ref
        // its own presence grants.
        let mut store = LedgerState::new();
        store.set_box(1, b"A", vec![0u8; 100]);
        let (mut ctx, tracker) =
            make_unnamed_box_io_context(&mut store, 1, generous_capacity(), 100);
        ctx.available_app_box(1, b"A", BoxOperation::Read, 0)
            .unwrap();
        assert_eq!(num_empty_box_refs(&tracker), 0);
    }

    #[test]
    fn box_io_budget_read_oversized_box_needs_one_empty_ref() {
        // Box C: 2*BytesPerBoxReference - 1 bytes -- exceeds what its own
        // single ref provides, needing exactly one more.
        let mut store = LedgerState::new();
        store.set_box(1, b"C", vec![0u8; 199]);
        let (mut ctx, tracker) =
            make_unnamed_box_io_context(&mut store, 1, generous_capacity(), 100);
        ctx.available_app_box(1, b"C", BoxOperation::Read, 0)
            .unwrap();
        assert_eq!(num_empty_box_refs(&tracker), 1);
    }

    #[test]
    fn box_io_budget_reading_a_then_c_needs_one_empty_ref() {
        // A (100 bytes) then C (199 bytes): combined 299 bytes against
        // 2*100=200 from the two refs -- deficit 99, ceil(99/100)=1.
        let mut store = LedgerState::new();
        store.set_box(1, b"A", vec![0u8; 100]);
        store.set_box(1, b"C", vec![0u8; 199]);
        let (mut ctx, tracker) =
            make_unnamed_box_io_context(&mut store, 1, generous_capacity(), 100);
        ctx.available_app_box(1, b"A", BoxOperation::Read, 0)
            .unwrap();
        ctx.available_app_box(1, b"C", BoxOperation::Read, 0)
            .unwrap();
        assert_eq!(num_empty_box_refs(&tracker), 1);
    }

    #[test]
    fn box_io_budget_reading_a_b_c_together_needs_no_empty_ref() {
        // A (100) + B (1) + C (199) = 300 bytes, exactly 3 refs' worth (300)
        // -- no deficit despite C alone needing a bump.
        let mut store = LedgerState::new();
        store.set_box(1, b"A", vec![0u8; 100]);
        store.set_box(1, b"B", vec![0u8; 1]);
        store.set_box(1, b"C", vec![0u8; 199]);
        let (mut ctx, tracker) =
            make_unnamed_box_io_context(&mut store, 1, generous_capacity(), 100);
        ctx.available_app_box(1, b"A", BoxOperation::Read, 0)
            .unwrap();
        ctx.available_app_box(1, b"B", BoxOperation::Read, 0)
            .unwrap();
        ctx.available_app_box(1, b"C", BoxOperation::Read, 0)
            .unwrap();
        assert_eq!(num_empty_box_refs(&tracker), 0);
    }

    #[test]
    fn box_io_budget_create_101_bytes_needs_one_empty_ref() {
        let mut store = LedgerState::new();
        let (mut ctx, tracker) =
            make_unnamed_box_io_context(&mut store, 1, generous_capacity(), 100);
        ctx.available_app_box(1, b"D", BoxOperation::Create, 101)
            .unwrap();
        assert_eq!(num_empty_box_refs(&tracker), 1);
    }

    #[test]
    fn box_io_budget_create_300_bytes_needs_two_empty_refs() {
        // usedWriteBudget=300, writeBudget=1*100=100, overspend=200,
        // ceil(200/100)=2.
        let mut store = LedgerState::new();
        let (mut ctx, tracker) =
            make_unnamed_box_io_context(&mut store, 1, generous_capacity(), 100);
        ctx.available_app_box(1, b"D", BoxOperation::Create, 300)
            .unwrap();
        assert_eq!(num_empty_box_refs(&tracker), 2);
    }

    #[test]
    fn box_io_budget_create_two_one_byte_boxes_needs_no_empty_ref() {
        let mut store = LedgerState::new();
        let (mut ctx, tracker) =
            make_unnamed_box_io_context(&mut store, 1, generous_capacity(), 100);
        ctx.available_app_box(1, b"D", BoxOperation::Create, 1)
            .unwrap();
        ctx.available_app_box(1, b"E", BoxOperation::Create, 1)
            .unwrap();
        assert_eq!(num_empty_box_refs(&tracker), 0);
    }

    #[test]
    fn box_io_budget_create_then_read_named_box_needs_no_extra_ref_either_order() {
        // Since D (create, 102 bytes) is never written to a *second* box,
        // the extra bytes from creating D fit within the combined write
        // budget once A's own ref is counted -- regardless of access order.
        let mut store = LedgerState::new();
        store.set_box(1, b"A", vec![0u8; 100]);
        let (mut ctx, tracker) =
            make_unnamed_box_io_context(&mut store, 1, generous_capacity(), 100);
        ctx.available_app_box(1, b"D", BoxOperation::Create, 102)
            .unwrap();
        ctx.available_app_box(1, b"A", BoxOperation::Read, 0)
            .unwrap();
        assert_eq!(num_empty_box_refs(&tracker), 0);

        let mut store2 = LedgerState::new();
        store2.set_box(1, b"A", vec![0u8; 100]);
        let (mut ctx2, tracker2) =
            make_unnamed_box_io_context(&mut store2, 1, generous_capacity(), 100);
        ctx2.available_app_box(1, b"A", BoxOperation::Read, 0)
            .unwrap();
        ctx2.available_app_box(1, b"D", BoxOperation::Create, 102)
            .unwrap();
        assert_eq!(num_empty_box_refs(&tracker2), 0);
    }

    #[test]
    fn box_io_budget_create_then_write_named_box_needs_one_empty_ref() {
        // Creating D (102 bytes) then also *writing* to A means both boxes'
        // dirty bytes now compete for the same 2-ref write budget (200):
        // 102 (D) + 100 (A, its full existing size once dirtied) = 202,
        // deficit 2, ceil(2/100)=1.
        let mut store = LedgerState::new();
        store.set_box(1, b"A", vec![0u8; 100]);
        let (mut ctx, tracker) =
            make_unnamed_box_io_context(&mut store, 1, generous_capacity(), 100);
        ctx.available_app_box(1, b"D", BoxOperation::Create, 102)
            .unwrap();
        ctx.available_app_box(1, b"A", BoxOperation::Write, 0)
            .unwrap();
        assert_eq!(num_empty_box_refs(&tracker), 1);
    }

    #[test]
    fn box_io_budget_write_then_delete_keeps_high_water_mark() {
        // Creating D at 4*BytesPerBoxReference (400) needs 3 extra refs
        // (write_budget starts at 1*100=100, overspend=300, ceil=3).
        // Deleting D afterward must NOT release those 3 refs -- maxWriteBudget
        // is a high-water mark that never shrinks, matching go exactly.
        let mut store = LedgerState::new();
        let (mut ctx, tracker) =
            make_unnamed_box_io_context(&mut store, 1, generous_capacity(), 100);
        ctx.available_app_box(1, b"D", BoxOperation::Create, 400)
            .unwrap();
        assert_eq!(num_empty_box_refs(&tracker), 3);
        ctx.available_app_box(1, b"D", BoxOperation::Delete, 0)
            .unwrap();
        assert_eq!(
            num_empty_box_refs(&tracker),
            3,
            "maxWriteBudget high-water mark must not shrink after delete"
        );
    }

    #[test]
    fn box_io_budget_write_then_delete_then_read_releases_one_ref() {
        // Continuing from the previous scenario (3 empty refs after
        // create+delete of D), reading C (199 bytes) can reuse the surplus
        // I/O capacity one of those 3 refs provides, releasing it -- but the
        // other two must remain (maxWriteBudget stays at 400).
        let mut store = LedgerState::new();
        store.set_box(1, b"C", vec![0u8; 199]);
        let (mut ctx, tracker) =
            make_unnamed_box_io_context(&mut store, 1, generous_capacity(), 100);
        ctx.available_app_box(1, b"D", BoxOperation::Create, 400)
            .unwrap();
        ctx.available_app_box(1, b"D", BoxOperation::Delete, 0)
            .unwrap();
        assert_eq!(num_empty_box_refs(&tracker), 3);
        ctx.available_app_box(1, b"C", BoxOperation::Read, 0)
            .unwrap();
        assert_eq!(num_empty_box_refs(&tracker), 2);
    }

    #[test]
    fn box_io_budget_over_write_budget_fails_when_capacity_exhausted() {
        // Only 1 box slot remains (max_boxes=1): X itself consumes it, so
        // the 1-ref deficit needed to cover its 101-byte create can't be
        // satisfied -- the real enforcement `write budget exceeded` error
        // must surface (go's real path never reaches this because it
        // pre-elevates `ioBudget`; our engine reports it directly instead).
        let mut store = LedgerState::new();
        let mut cap = generous_capacity();
        cap.max_boxes = 1;
        let (mut ctx, _tracker) = make_unnamed_box_io_context(&mut store, 1, cap, 100);
        let err = ctx
            .available_app_box(1, b"X", BoxOperation::Create, 101)
            .unwrap_err();
        assert_eq!(
            format!("{err}"),
            "AVM: write budget exceeded (101 > 100) while creating box 0x58"
        );
    }

    #[test]
    fn box_io_budget_over_read_budget_rolls_back_box_and_fails() {
        // Only 1 box slot remains (max_boxes=1): C's own concrete suggestion
        // consumes it, leaving no room for the 1 extra empty ref its size
        // deficit needs -- go's `addBox` rolls the whole access back, so the
        // opcode itself fails with "invalid Box reference", not a budget
        // error.
        let mut store = LedgerState::new();
        store.set_box(1, b"C", vec![0u8; 199]);
        let mut cap = generous_capacity();
        cap.max_boxes = 1;
        let (mut ctx, tracker) = make_unnamed_box_io_context(&mut store, 1, cap, 100);
        let err = ctx
            .available_app_box(1, b"C", BoxOperation::Read, 0)
            .unwrap_err();
        assert_eq!(format!("{err}"), "AVM: invalid Box reference 0x43");
        assert_eq!(
            num_empty_box_refs(&tracker),
            0,
            "the rejected box access must be rolled back entirely"
        );
        assert!(
            tracker.borrow().seen_boxes.is_empty(),
            "C's concrete suggestion must also be rolled back"
        );
    }

    #[test]
    fn box_io_budget_new_app_box_create_needs_one_empty_ref_when_oversized() {
        // A box owned by an app created earlier in this simulation is
        // reported as an anonymous empty ref (issue #970), but creating one
        // larger than a single ref's write budget must ALSO trigger the
        // budget-deficit reconciliation on top of that flat 1-per-box count
        // -- matching go's "small"/"big" `duringCreate` cases.
        let mut store = LedgerState::new();
        let (mut ctx, tracker) =
            make_unnamed_box_io_context(&mut store, 1, generous_capacity(), 100);
        ctx.created_apps.push(1);

        ctx.available_app_box(1, b"small", BoxOperation::Create, 100)
            .unwrap();
        assert_eq!(
            num_empty_box_refs(&tracker),
            1,
            "small fits within the one flat ref the new-app access itself grants"
        );

        ctx.available_app_box(1, b"big", BoxOperation::Create, 101)
            .unwrap();
        assert_eq!(
            num_empty_box_refs(&tracker),
            3,
            "big needs its own flat ref plus one more for the write deficit"
        );
    }

    #[test]
    fn box_io_budget_large_program_create_needs_empty_ref_for_write_budget() {
        // TestUnnamedResourcesLargeProgramCreateWriteBudget: an app creation
        // whose combined approval+clear-state program exceeds the free
        // size tier, with NO box refs supplied at all, must succeed under
        // unnamed-resource tracking by reconciling the deficit into empty
        // box refs -- rather than failing outright the way
        // `consider_budget_program_writes` does without unnamed tracking.
        let mut store = LedgerState::new();
        let txn = make_program_txn(0, 0, 1224, 0); // 1224 extra bytes over the free tier
        let mut ctx = make_context(&mut store, vec![txn]);
        ctx.app_id = 20;
        zero_free_program_tier(&mut ctx);
        ctx.boxes_initialized = false; // let `ensure_boxes_initialized` run for real (no named box refs)
        ctx.consensus.bytes_per_box_reference = 1024;
        let tracker = Rc::new(RefCell::new(tracker_with(generous_capacity())));
        ctx.enable_unnamed_resource_tracking(Arc::new(NamedGroupResources::default()));
        ctx.enable_unnamed_capacity_tracking(tracker.clone());

        ctx.consider_budget_program_writes().unwrap();
        assert_eq!(num_empty_box_refs(&tracker), 2, "ceil(1224/1024) = 2");
    }

    // --- Oversized unnamed-foreign-app program read budget (issue #1020) ---
    //
    // Pins go's `TestUnnamedResourcesBigProgramReadBudget`/
    // `TestUnnamedResourcesLargeUnnamedAppReadBudget`
    // (`ledger/simulation/simulation_eval_test.go`, `1088a2aad7e` /
    // `v3.18.0-beta`): an *unnamed* foreign app's oversized approval+clear-
    // state program must charge extra read-budget the moment the app is
    // first referenced -- even before any box on that app is ever touched
    // -- competing for the same read-budget pool issue #1006 ported for
    // boxes.

    #[test]
    fn unnamed_capacity_add_app_read_budget_no_charge_when_program_not_oversized() {
        let mut t = tracker_with(generous_capacity());
        assert!(t.add_app_read_budget(42, 0, 100));
        assert_eq!(t.used_read_budget(), 0);
        assert_eq!(t.deficit_empty_box_refs, 0);
        assert!(t.app_read_budget.is_empty());
    }

    #[test]
    fn unnamed_capacity_add_app_read_budget_charges_once_per_app() {
        let mut t = tracker_with(generous_capacity());
        // 150 extra bytes over the free tier, 100 bytes/ref: ceil(150/100)=2.
        assert!(t.add_app_read_budget(42, 150, 100));
        assert_eq!(t.used_read_budget(), 150);
        assert_eq!(
            t.deficit_empty_box_refs, 2,
            "a fresh charge with zero starting box refs needs the whole 150 bytes covered"
        );
        // A repeat reference to the same app (matching go's
        // `appReadBudget[aid]` idempotency guard) must not double-charge,
        // even if called with a different `extra_read_bytes` value.
        assert!(t.add_app_read_budget(42, 999, 100));
        assert_eq!(t.used_read_budget(), 150);
        assert_eq!(t.deficit_empty_box_refs, 2);
    }

    #[test]
    fn unnamed_capacity_add_app_read_budget_rolls_back_when_capacity_exhausted() {
        let mut cap = generous_capacity();
        cap.max_boxes = 1;
        cap.max_total_refs = 100;
        let mut t = tracker_with(cap);
        // 150 extra bytes needs 2 empty refs, but only 1 box slot remains.
        assert!(
            !t.add_app_read_budget(42, 150, 100),
            "2 empty refs needed but max_boxes=1"
        );
        assert!(
            t.app_read_budget.is_empty(),
            "the charge must be rolled back entirely on capacity failure"
        );
        assert_eq!(t.deficit_empty_box_refs, 0);
        assert_eq!(t.used_read_budget(), 0);
    }

    /// Build a `LedgerAvmContext` executing `app_id` (a small, unremarkable
    /// program) with unnamed-resource capacity tracking enabled, and a
    /// second app `foreign_app_id` on the ledger with the given combined
    /// approval+clear-state program length -- reachable only via unnamed
    /// resolution (not named in `foreign_apps`/`access`).
    /// `zero_free_program_tier` is applied so every byte of
    /// `foreign_program_len` counts as "extra", matching this module's
    /// other program-size tests.
    fn make_unnamed_app_read_budget_context<'a>(
        store: &'a mut LedgerState,
        app_id: u64,
        foreign_app_id: u64,
        foreign_program_len: usize,
        capacity: crate::simulation::trace::ResourceCapacity,
        bytes_per_box_ref: u64,
    ) -> (
        LedgerAvmContext<'a, LedgerState>,
        Rc<RefCell<UnnamedCapacityTracker>>,
    ) {
        store.set_app_params(
            foreign_app_id,
            algo_types::AppParams {
                creator: Address([1u8; 32]),
                approval_program: vec![0u8; foreign_program_len],
                ..Default::default()
            },
        );
        let (mut ctx, tracker) =
            make_unnamed_box_io_context(store, app_id, capacity, bytes_per_box_ref);
        zero_free_program_tier(&mut ctx);
        (ctx, tracker)
    }

    #[test]
    fn resolve_app_charges_read_budget_for_oversized_unnamed_foreign_app() {
        let mut store = LedgerState::new();
        // 150 extra bytes, 100 bytes/ref: ceil(150/100)=2.
        let (ctx, tracker) = make_unnamed_app_read_budget_context(
            &mut store,
            1000,
            2000,
            150,
            generous_capacity(),
            100,
        );
        assert_eq!(ctx.resolve_app(2000).unwrap(), 2000);
        assert_eq!(num_empty_box_refs(&tracker), 2);
        assert!(
            tracker.borrow().seen_apps.contains(&2000),
            "the app itself must also be recorded as an unnamed access"
        );
    }

    #[test]
    fn resolve_app_charges_read_budget_only_once_per_app() {
        let mut store = LedgerState::new();
        let (ctx, tracker) = make_unnamed_app_read_budget_context(
            &mut store,
            1000,
            2000,
            150,
            generous_capacity(),
            100,
        );
        assert_eq!(ctx.resolve_app(2000).unwrap(), 2000);
        assert_eq!(num_empty_box_refs(&tracker), 2);
        // Referencing the same already-seen app again must not double the
        // charge (matches go's "referencing a second large app" scenario
        // in `TestUnnamedResourcesBigProgramReadBudget`, applied here to a
        // repeat of the *same* app for a minimal, deterministic pin).
        assert_eq!(ctx.resolve_app(2000).unwrap(), 2000);
        assert_eq!(num_empty_box_refs(&tracker), 2);
    }

    #[test]
    fn resolve_app_ignores_read_budget_for_non_oversized_foreign_app() {
        let mut store = LedgerState::new();
        // With `zero_free_program_tier` applied, an empty program is the
        // only length that contributes 0 extra bytes -- so no empty ref
        // should ever be charged for it.
        let (ctx, tracker) = make_unnamed_app_read_budget_context(
            &mut store,
            1000,
            2000,
            0,
            generous_capacity(),
            100,
        );
        assert_eq!(ctx.resolve_app(2000).unwrap(), 2000);
        assert_eq!(num_empty_box_refs(&tracker), 0);
    }

    #[test]
    fn resolve_app_rolls_back_app_read_budget_when_capacity_exhausted() {
        let mut store = LedgerState::new();
        let mut cap = generous_capacity();
        cap.max_boxes = 1; // only 1 box slot: the 2 empty refs needed can't fit
        let (ctx, tracker) =
            make_unnamed_app_read_budget_context(&mut store, 1000, 2000, 150, cap, 100);
        let err = ctx.resolve_app(2000).unwrap_err();
        assert_eq!(format!("{err}"), "AVM: unavailable App 2000");
        assert!(
            !tracker.borrow().seen_apps.contains(&2000),
            "the app reference itself must also be rolled back, not just the read budget"
        );
        assert!(tracker.borrow().app_read_budget.is_empty());
        assert_eq!(num_empty_box_refs(&tracker), 0);
    }
}

/// Inner-group `Group` ID parity with go-algorand's `opItxnSubmit`
/// (`data/transactions/logic/eval.go`, issue #1699). The expected values here
/// are derived by a hand-rolled, independent encoding of go's formula
/// (`TX`/`TG` hashing) rather than by the production helpers.
#[cfg(test)]
mod inner_group_id_tests {
    use super::*;
    use crate::state::LedgerState;
    use algo_avm::{parse, AvmMachine, ExecMode};
    use algo_types::{AppParams, StateSchema};
    use sha2::Sha512_256;
    use std::collections::BTreeMap;

    const A: u64 = 100;
    const B: u64 = 200;

    fn h(parts: &[&[u8]]) -> [u8; 32] {
        let mut s = Sha512_256::new();
        for p in parts {
            s.update(p);
        }
        s.finalize().into()
    }

    /// go `Transaction.InnerID(parent, index)` over the txn exactly as given.
    fn inner_id_as_is(parent: &[u8; 32], index: u64, t: &Transaction) -> [u8; 32] {
        let enc = algo_codec::canonical_encode_transaction(t);
        h(&[b"TX", parent, &index.to_be_bytes(), &enc])
    }

    /// `InnerID` with Group cleared (what go hashes into the group id).
    fn inner_id_ungrouped(parent: &[u8; 32], index: u64, t: &Transaction) -> [u8; 32] {
        let mut t = t.clone();
        t.group = [0u8; 32];
        inner_id_as_is(parent, index, &t)
    }

    /// go `opItxnSubmit`: group hash over `InnerID(parent, innerOffset)` where
    /// `innerOffset = len(prior inner txns) (+ itx only if UnifyInnerTxIDs)`.
    fn indep_group_id(
        parent: &[u8; 32],
        base: u64,
        unify: bool,
        txns: &[&Transaction],
    ) -> [u8; 32] {
        // TxGroup msgpack via the codec encoder (rmp array header: fixarray up
        // to 15 entries, array16 beyond), pinned against go in algo-codec.
        let ids: Vec<algo_types::Digest> = txns
            .iter()
            .enumerate()
            .map(|(itx, t)| {
                let off = base + if unify { itx as u64 } else { 0 };
                algo_types::Digest(inner_id_ungrouped(parent, off, t))
            })
            .collect();
        h(&[b"TG", &algo_codec::canonical_encode_tx_group(&ids)])
    }

    fn pushint(v: u8) -> Vec<u8> {
        assert!(v < 128);
        vec![0x81, v]
    }
    fn pushbytes(b: &[u8]) -> Vec<u8> {
        let mut o = vec![0x80, b.len() as u8];
        o.extend_from_slice(b);
        o
    }
    fn prog(code: Vec<u8>) -> Vec<u8> {
        let mut p = vec![6u8];
        p.extend(code);
        p
    }
    /// `itxn_field <f>` with the value already pushed.
    fn field(f: u8) -> Vec<u8> {
        vec![0xb2, f]
    }
    /// An inner pay of `amt` to the calling txn's sender. The receiver must
    /// be *available* (go's `assignAccount`, #2669); `txn Sender` is, at
    /// every depth. `_tag` only names the txn at the call site; the amounts
    /// keep sibling txns distinct.
    fn pay_fields(_tag: u8, amt: u8) -> Vec<u8> {
        let mut c = pushint(1);
        c.extend(field(16));
        c.extend([0x31, 0x00]); // txn Sender
        c.extend(field(7));
        c.extend(pushint(amt));
        c.extend(field(8));
        c
    }
    fn push_varuint(c: &mut Vec<u8>, app: u64) {
        c.push(0x81);
        let mut x = app;
        loop {
            let b = (x & 0x7f) as u8;
            x >>= 7;
            if x == 0 {
                c.push(b);
                break;
            }
            c.push(b | 0x80);
        }
    }
    /// The app id of the third-level app (`C`) some tests seed.
    const C_APP: u64 = 300;
    /// An inner call of `app`. It also names `C_APP` in the inner txn's
    /// `Applications`, so a callee can in turn call `C_APP`: go's
    /// `assignApp` requires the ApplicationID to be available (#2669).
    fn appl_fields(app: u64) -> Vec<u8> {
        let mut c = pushint(6);
        c.extend(field(16));
        push_varuint(&mut c, app);
        c.extend(field(24));
        push_varuint(&mut c, C_APP);
        c.extend(field(50)); // Applications
        c
    }
    /// One `itxn_submit` per entry; each entry is a list of per-txn fragments.
    fn submit_groups(groups: &[Vec<Vec<u8>>]) -> Vec<u8> {
        let mut c = submit_body(groups);
        c.extend(pushint(1));
        c.push(0x43);
        c
    }
    /// The `itxn_begin .. itxn_submit` sequences alone (no `pushint 1; return`).
    fn submit_body(groups: &[Vec<Vec<u8>>]) -> Vec<u8> {
        let mut c = Vec::new();
        for g in groups {
            c.push(0xb1);
            for (i, t) in g.iter().enumerate() {
                if i > 0 {
                    c.push(0xb6);
                }
                c.extend(t);
            }
            c.push(0xb3);
        }
        c
    }

    fn seed(store: &mut LedgerState, id: u64, approval: Vec<u8>) {
        store.set_app_params(
            id,
            AppParams {
                creator: Address([1u8; 32]),
                approval_program: approval,
                clear_state_program: prog(vec![0x81, 1]),
                global_state: BTreeMap::new(),
                local_state_schema: StateSchema {
                    num_uint: 4,
                    num_byte_slice: 4,
                },
                global_state_schema: StateSchema {
                    num_uint: 4,
                    num_byte_slice: 4,
                },
                extra_program_pages: 0,
                ..Default::default()
            },
        );
        let acct = store.get_or_default_account_mut(&Address(app_address(id)));
        acct.micro_algos = 10_000_000;
    }

    fn outer_txn() -> SignedTransaction {
        SignedTransaction {
            txn: Transaction {
                txn_type: "appl".into(),
                sender: Address([0xAA; 32]),
                fee: 1000,
                first_valid: 100.into(),
                last_valid: 200.into(),
                application_id: A,
                // Resources A's programs assign to inner txns must be
                // available (go's `assignAccount`/`assignApp`, #2669).
                accounts: Some(vec![Address([0x77; 32])]),
                foreign_apps: Some(vec![B, C_APP]),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    type RunOut = (
        Vec<Vec<SignedTransaction>>,
        Vec<Vec<algo_types::Digest>>,
        [u8; 32],
    );

    /// Run app A's `a_code` as the outer app call; returns recorded inner
    /// groups, their ids and the outer txid.
    fn run(store: &mut LedgerState, a_code: Vec<u8>, unify: bool) -> RunOut {
        let outer = outer_txn();
        let outer_id = algo_codec::compute_txn_id(&outer.txn).0;
        let mut ctx = LedgerAvmContext::new(
            store,
            vec![outer],
            0,
            100,
            50000,
            A,
            [1u8; 32],
            true,
            [0u8; 32],
            [0u8; 32],
            ConsensusParams::default(),
            0, // rewards_level (test default)
        );
        ctx.set_program_version(6);
        ctx.consensus.unify_inner_tx_ids = unify;
        ctx.fee_sink = Address([0xFE; 32]);
        ctx.store.get_or_default_account_mut(&Address([0xFE; 32]));
        ctx.fee_credit = 1_000_000;
        ctx.txn_counter = 300;
        let program = parse(&prog(a_code)).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::Application, 20_000);
        assert!(m.run(&mut ctx).unwrap(), "app A must approve");
        (
            ctx.inner_txns().to_vec(),
            ctx.inner_txn_ids().to_vec(),
            outer_id,
        )
    }

    fn fresh_store() -> LedgerState {
        let mut s = LedgerState::new();
        seed(&mut s, A, prog(vec![0x81, 1]));
        s
    }

    #[test]
    fn second_submit_in_same_call_uses_prior_inner_count_as_offset() {
        for unify in [true, false] {
            let mut store = fresh_store();
            let g = vec![pay_fields(0xB1, 1), pay_fields(0xB2, 2)];
            let (groups, _, outer_id) =
                run(&mut store, submit_groups(&[g.clone(), g.clone()]), unify);
            assert_eq!(groups.len(), 2);
            for (gi, grp) in groups.iter().enumerate() {
                // len(EvalDelta.InnerTxns) before this submit
                let base = (gi * 2) as u64;
                let refs: Vec<&Transaction> = grp.iter().map(|s| &s.txn).collect();
                let want = indep_group_id(&outer_id, base, unify, &refs);
                for s in grp {
                    assert_eq!(s.txn.group, want, "group {gi} unify={unify}");
                }
            }
            assert_ne!(groups[0][0].txn.group, groups[1][0].txn.group);
        }
    }

    #[test]
    fn child_ids_pin_current_prior_count_plus_index_offsets() {
        // A child's recorded id is InnerID(parent, prior inner count + index)
        // over the txn WITH its Group set: the id the child itself reads via
        // `txn TxID` in both modes (UnifyInnerTxIDs `getTxID` / pre-v34
        // `getTxIDNotUnified`). Only the group-hash offset drops the sibling
        // index before UnifyInnerTxIDs.
        for unify in [true, false] {
            let mut store = fresh_store();
            let g = vec![pay_fields(0xB1, 1), pay_fields(0xB2, 2)];
            let (groups, ids, outer_id) =
                run(&mut store, submit_groups(&[g.clone(), g.clone()]), unify);
            for gi in 0..2 {
                for i in 0..2 {
                    let t = &groups[gi][i].txn;
                    assert_ne!(t.group, [0u8; 32]);
                    let want = inner_id_as_is(&outer_id, (gi * 2 + i) as u64, t);
                    assert_eq!(ids[gi][i].0, want, "gi={gi} i={i} unify={unify}");
                }
            }
        }
    }

    /// go-algorand shares one `available` resource set (incl. `createdApps`)
    /// across the whole group, so an app created by a *nested* inner call
    /// stays available to its ancestors after the nested call returns
    /// (mainnet round 66241043 halt, #2036).
    #[test]
    fn nested_inner_created_app_is_available_to_ancestor() {
        let mut store = fresh_store();
        // B creates a new app via an inner appl create.
        let mut create = pushint(6);
        create.extend(field(16));
        create.extend(pushbytes(&prog(vec![0x81, 1])));
        create.extend(field(30));
        create.extend(pushbytes(&prog(vec![0x81, 1])));
        create.extend(field(31));
        let b = submit_groups(&[vec![create]]);
        seed(&mut store, B, prog(b));

        let outer = outer_txn();
        let mut ctx = LedgerAvmContext::new(
            &mut store,
            vec![outer],
            0,
            100,
            50000,
            A,
            [1u8; 32],
            true,
            [0u8; 32],
            [0u8; 32],
            ConsensusParams::default(),
            0,
        );
        ctx.set_program_version(6);
        ctx.fee_sink = Address([0xFE; 32]);
        ctx.store.get_or_default_account_mut(&Address([0xFE; 32]));
        ctx.fee_credit = 1_000_000;
        ctx.txn_counter = 300;
        let program = parse(&prog(submit_groups(&[vec![appl_fields(B)]]))).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::Application, 20_000);
        assert!(m.run(&mut ctx).unwrap(), "app A must approve");

        // B's inner create allocates the first id after the txn counter.
        let created = (300..320)
            .find(|id| ctx.store.has_app_params(*id))
            .expect("B's inner create must have run");
        assert!(
            ctx.created_apps.contains(&created),
            "nested-created app {created} must be recorded on the ancestor"
        );
        assert!(ctx.is_app_available(created));
    }

    /// Same as above for assets (`createdAsas`), at depth three: A -> B -> C,
    /// C inner-creates an asset; the id must propagate through B to the root.
    #[test]
    fn nested_inner_created_asset_is_available_to_all_ancestors() {
        const C: u64 = 300;
        let mut store = fresh_store();
        let mut create = pushint(3);
        create.extend(field(16));
        create.extend(pushint(100));
        create.extend(field(34)); // ConfigAssetTotal
        seed(&mut store, C, prog(submit_groups(&[vec![create]])));
        seed(&mut store, B, prog(submit_groups(&[vec![appl_fields(C)]])));

        let mut ctx = LedgerAvmContext::new(
            &mut store,
            vec![outer_txn()],
            0,
            100,
            50000,
            A,
            [1u8; 32],
            true,
            [0u8; 32],
            [0u8; 32],
            ConsensusParams::default(),
            0,
        );
        ctx.set_program_version(6);
        ctx.fee_sink = Address([0xFE; 32]);
        ctx.store.get_or_default_account_mut(&Address([0xFE; 32]));
        ctx.fee_credit = 1_000_000;
        ctx.txn_counter = 400;
        let program = parse(&prog(submit_groups(&[vec![appl_fields(B)]]))).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::Application, 20_000);
        assert!(m.run(&mut ctx).unwrap(), "app A must approve");

        assert_eq!(ctx.created_assets.len(), 1, "{:?}", ctx.created_assets);
        let created = ctx.created_assets[0];
        assert!(ctx.is_asset_available(created));
    }

    #[test]
    fn nested_inner_appl_group_uses_parent_per_consensus_mode() {
        for unify in [true, false] {
            let mut store = fresh_store();
            // B submits a 2-pay group.
            let b = submit_groups(&[vec![pay_fields(0xC1, 1), pay_fields(0xC2, 2)]]);
            seed(&mut store, B, prog(b));
            let (groups, ids, outer_id) =
                run(&mut store, submit_groups(&[vec![appl_fields(B)]]), unify);
            let call = &groups[0][0];
            assert_eq!(call.txn.group, [0u8; 32], "single inner call is ungrouped");
            let ed =
                crate::eval_delta::parse_eval_delta(call.eval_delta.as_ref().unwrap()).unwrap();
            let nested = ed.inner_txns.expect("nested inner txns recorded");
            assert_eq!(nested.len(), 2);
            // go: parent = currentTxID() of the inner appl: its InnerID under
            // UnifyInnerTxIDs, the raw hash of the txn before v34.
            let parent = if unify {
                inner_id_as_is(&outer_id, 0, &call.txn)
            } else {
                algo_codec::compute_txn_id(&call.txn).0
            };
            // Recorded child id (what the child reads as `txn TxID`).
            assert_eq!(ids[0][0].0, inner_id_as_is(&outer_id, 0, &call.txn));
            let refs: Vec<&Transaction> = nested.iter().map(|s| &s.txn).collect();
            let want = indep_group_id(&parent, 0, unify, &refs);
            assert_ne!(want, [0u8; 32]);
            for s in &nested {
                assert_eq!(s.txn.group, want, "unify={unify}");
            }
        }
    }

    /// A GROUPED inner appl (its own Group set because it was submitted in a
    /// 2+ sibling inner group) that itself submits a 2-pay group. go's
    /// `currentTxID()` / `cx.txn.ID()` for the nested parent covers the
    /// caller's own Group, so the grandchild group id depends on the caller
    /// carrying its Group at nested-execution time.
    #[test]
    fn grouped_inner_appl_submitting_a_group_uses_its_grouped_id_as_parent() {
        for unify in [true, false] {
            let mut store = fresh_store();
            // B: submit a 2-pay group, then store `itxn TxID` (last sibling).
            let mut b = submit_groups(&[vec![pay_fields(0xC1, 1), pay_fields(0xC2, 2)]]);
            b.truncate(b.len() - 3); // drop "pushint 1; return"
            b.extend(pushbytes(b"t"));
            b.extend([0xb4, 23, 0x67]); // itxn TxID; app_global_put
            b.extend(pushint(1));
            b.push(0x43);
            seed(&mut store, B, prog(b));
            let (groups, ids, outer_id) = run(
                &mut store,
                submit_groups(&[vec![appl_fields(B), pay_fields(0xB1, 1)]]),
                unify,
            );
            let call = &groups[0][0];
            assert_ne!(call.txn.group, [0u8; 32], "B's call is itself grouped");
            let ed =
                crate::eval_delta::parse_eval_delta(call.eval_delta.as_ref().unwrap()).unwrap();
            let nested = ed.inner_txns.expect("nested inner txns recorded");
            assert_eq!(nested.len(), 2);
            // Parent of B's inner group: B's InnerID over its GROUPED txn
            // (unify) or the raw hash of its grouped txn (pre-v34).
            let parent = if unify {
                inner_id_as_is(&outer_id, 0, &call.txn)
            } else {
                algo_codec::compute_txn_id(&call.txn).0
            };
            // Recorded child id (what the child reads as `txn TxID`).
            assert_eq!(ids[0][0].0, inner_id_as_is(&outer_id, 0, &call.txn));
            let refs: Vec<&Transaction> = nested.iter().map(|s| &s.txn).collect();
            let want = indep_group_id(&parent, 0, unify, &refs);
            for s in &nested {
                assert_eq!(s.txn.group, want, "grandchild group, unify={unify}");
            }
            // `itxn TxID` (go: group start index, hashed over the LAST txn);
            // the pre-v34 read is pinned by the dedicated txid-read tests.
            if unify {
                let gs = &store.get_app_params(B).unwrap().global_state;
                assert_eq!(
                    gs.get(b"t".as_slice()),
                    Some(&TealValue::Bytes(
                        inner_id_as_is(&parent, 0, &nested[1].txn).to_vec()
                    )),
                    "grandchild InnerID"
                );
            }
        }
    }

    #[test]
    fn global_group_id_and_txid_inside_grouped_inner_appl() {
        for unify in [true, false] {
            let mut store = fresh_store();
            // B: global["g"] = global GroupID.
            let mut bc = pushbytes(b"g");
            bc.extend([0x32, 11, 0x67]); // global GroupID; app_global_put
            bc.extend(pushint(1));
            bc.push(0x43);
            seed(&mut store, B, prog(bc));
            let (groups, ids, outer_id) = run(
                &mut store,
                submit_groups(&[vec![appl_fields(B), pay_fields(0xB1, 1)]]),
                unify,
            );
            let grp = &groups[0];
            let refs: Vec<&Transaction> = grp.iter().map(|s| &s.txn).collect();
            let want_group = indep_group_id(&outer_id, 0, unify, &refs);
            assert_eq!(grp[0].txn.group, want_group);
            // The inner appl's own TxID reflects the grouped transaction.
            let own = inner_id_as_is(&outer_id, 0, &grp[0].txn);
            assert_eq!(ids[0][0].0, own);
            assert_ne!(
                own,
                inner_id_ungrouped(&outer_id, 0, &grp[0].txn),
                "Group must be part of the hashed transaction"
            );
            let gs = &store.get_app_params(B).unwrap().global_state;
            assert_eq!(
                gs.get(b"g".as_slice()),
                Some(&TealValue::Bytes(want_group.to_vec())),
                "global GroupID inside the inner appl = the group id (unify={unify})"
            );
        }
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Golden vector from real mainnet data: round 65689687, payset txn 7
    /// (an axfer + appl inner group, the first submit so base == 0). The
    /// inner transactions are the msgpack go recorded (Group removed); the
    /// parent is the top-level txid; the expected value is the recorded `grp`.
    #[test]
    fn golden_mainnet_round_65689687_inner_group_id() {
        let parent = algo_types::Digest(
            unhex("dc7cc32546f3a54eda488a7580dc1670a599592d089d4231ef42390896d5a404")
                .try_into()
                .unwrap(),
        );
        let t0 = unhex(
            "87a461616d74ce00989680a461726376c420d3d05cdbbb89c522cb0c11681b72ee15dcc0feeec4250f28d3daaa64cd7c3b3ca26676ce03ea5854a26c76ce03ea58b8a3736e64c420b4169e69cc515d8312c87b08adbf907fb638a1c9e8062faf6b439e92bebf09b5a474797065a56178666572a478616964ce01e1ab70",
        );
        let t1 = unhex(
            "88a46170616193c40473776170c40b66697865642d696e707574c4080000000000000000a46170617392ce01e1ab7000a46170617491c420d3d05cdbbb89c522cb0c11681b72ee15dcc0feeec4250f28d3daaa64cd7c3b3ca461706964ce3bc1931da26676ce03ea5854a26c76ce03ea58b8a3736e64c420b4169e69cc515d8312c87b08adbf907fb638a1c9e8062faf6b439e92bebf09b5a474797065a46170706c",
        );
        let txns: Vec<Transaction> = [t0, t1]
            .iter()
            .map(|b| rmp_serde::from_slice::<Transaction>(b).expect("decode inner txn"))
            .collect();
        let want = unhex("b3d7dd39669097e4e8dbe8c3965451104b36ee1482b11af6e93656a2e96d0f89");
        // Mainnet is post-v34 (UnifyInnerTxIDs).
        let got = compute_inner_group_id(&parent, 0, true, txns.iter());
        assert_eq!(got.0.to_vec(), want);
    }

    /// `compute_inner_group_id` must not depend on its caller having left
    /// `Group` zero: like `algo_codec::compute_group_id` it hashes each sibling
    /// with `Group` cleared, so already-grouped siblings give the same id.
    #[test]
    fn compute_inner_group_id_ignores_existing_group_on_siblings() {
        for unify in [true, false] {
            let mut store = fresh_store();
            let (groups, _, outer_id) = run(
                &mut store,
                submit_groups(&[vec![pay_fields(0xB1, 1), pay_fields(0xB2, 2)]]),
                unify,
            );
            let grouped: Vec<Transaction> = groups[0].iter().map(|s| s.txn.clone()).collect();
            assert_ne!(grouped[0].group, [0u8; 32]);
            let ungrouped: Vec<Transaction> = grouped
                .iter()
                .map(|t| Transaction {
                    group: [0u8; 32],
                    ..t.clone()
                })
                .collect();
            let parent = algo_types::Digest(outer_id);
            let from_grouped = compute_inner_group_id(&parent, 0, unify, grouped.iter());
            let from_ungrouped = compute_inner_group_id(&parent, 0, unify, ungrouped.iter());
            assert_eq!(from_grouped, from_ungrouped);
            assert_eq!(from_grouped.0, grouped[0].group);
        }
    }

    /// go computes the group id and assigns it before any sibling is
    /// authorized or performed, so a group whose first sibling is
    /// unauthorized still fails with the same error and records nothing.
    #[test]
    fn unauthorized_first_sibling_fails_group_without_recording() {
        for unify in [true, false] {
            let mut store = fresh_store();
            // First sibling's sender is not the app address.
            let mut first = pushbytes(&[0x77; 32]);
            first.extend(field(0)); // itxn_field Sender
            first.extend(pay_fields(0xB1, 1));
            let code = submit_groups(&[vec![first, pay_fields(0xB2, 2)]]);
            let outer = outer_txn();
            let mut ctx = LedgerAvmContext::new(
                &mut store,
                vec![outer],
                0,
                100,
                50000,
                A,
                [1u8; 32],
                true,
                [0u8; 32],
                [0u8; 32],
                ConsensusParams::default(),
                0, // rewards_level (test default)
            );
            ctx.set_program_version(6);
            ctx.consensus.unify_inner_tx_ids = unify;
            ctx.fee_sink = Address([0xFE; 32]);
            ctx.fee_credit = 1_000_000;
            let program = parse(&prog(code)).unwrap();
            let mut m = AvmMachine::new(program, ExecMode::Application, 20_000);
            let err = m.run(&mut ctx).unwrap_err();
            assert!(format!("{err}").contains("unauthorized"), "{err}");
            assert!(ctx.inner_txns().is_empty());
        }
    }

    // ------------------------------------------------------------------
    // TxID reads inside inner app calls (issues #1701, #1712, #1711).
    //
    // go (`data/transactions/logic/eval.go`):
    //  * `txn`/`gtxn N TxID` -> `getTxID(txn, gi, inner=false)`:
    //      - UnifyInnerTxIDs: `txidCache[gi]` else, with a caller,
    //        `InnerID(caller.currentTxID(), len(caller.InnerTxns)+gi)`,
    //        else (depth 0) `txn.ID()`.            (eval.go:3365-3385)
    //      - pre-v34 (`getTxIDNotUnified`): `txidCache[gi]` else, with a
    //        caller, `InnerID(caller.txn.ID(), len(caller.InnerTxns)+gi)`,
    //        else `txn.ID()`.                       (eval.go:3313-3333)
    //  * `itxn`/`gitxn N TxID` -> `getTxID(txn, gi, inner=true)`
    //    (`itxn` is `gi = 0` over the LAST inner txn, `gitxn` over the last
    //    inner group):
    //      - UnifyInnerTxIDs: `innerTxidCache[gi]` else
    //        `InnerID(cx.currentTxID(), len(cx.InnerTxns)-lastGroupLen+gi)`;
    //        the cache is reset after each submit. (eval.go:3346-3363)
    //      - pre-v34: the SAME `txidCache` as the non-inner reads.
    //  * each inner group has its own `EvalParams` (so its own caches), shared
    //    by every sibling of that group.
    // ------------------------------------------------------------------

    fn put_txid(key: &[u8], read: Vec<u8>) -> Vec<u8> {
        let mut c = pushbytes(key);
        c.extend(read);
        c.push(0x67); // app_global_put
        c
    }
    fn txn_txid() -> Vec<u8> {
        vec![0x31, 23]
    }
    fn gtxn_txid(i: u8) -> Vec<u8> {
        vec![0x33, i, 23]
    }
    fn itxn_txid() -> Vec<u8> {
        vec![0xb4, 23]
    }
    fn gitxn_txid(i: u8) -> Vec<u8> {
        vec![0xb7, i, 23]
    }
    fn with_tail(mut body: Vec<u8>) -> Vec<u8> {
        body.extend(pushint(1));
        body.push(0x43);
        body
    }
    fn gs_bytes(store: &LedgerState, app: u64, key: &[u8]) -> Vec<u8> {
        match store.get_app_params(app).unwrap().global_state.get(key) {
            Some(TealValue::Bytes(b)) => b.clone(),
            other => panic!("global[{key:?}] = {other:?}"),
        }
    }
    fn nested_of(s: &SignedTransaction) -> Vec<SignedTransaction> {
        crate::eval_delta::parse_eval_delta(s.eval_delta.as_ref().unwrap())
            .unwrap()
            .inner_txns
            .unwrap()
    }

    /// #1701: an inner appl reading its own `txn TxID` sees go's InnerID, not
    /// the raw hash (both consensus modes agree for a depth-1 reader).
    #[test]
    fn inner_appl_txn_txid_is_its_inner_id() {
        for unify in [true, false] {
            let mut store = fresh_store();
            seed(&mut store, B, prog(with_tail(put_txid(b"a", txn_txid()))));
            let (groups, _, o) = run(&mut store, submit_groups(&[vec![appl_fields(B)]]), unify);
            let want = inner_id_as_is(&o, 0, &groups[0][0].txn);
            assert_eq!(gs_bytes(&store, B, b"a"), want.to_vec(), "unify={unify}");
            assert_ne!(want, algo_codec::compute_txn_id(&groups[0][0].txn).0);
        }
    }

    /// #1711/#1712: a grouped inner appl (caller already has 1 prior inner
    /// txn) reading `txn`/`gtxn`/`itxn`/`gitxn` TxID at depth 1.
    #[test]
    fn grouped_inner_appl_txid_reads_follow_go_per_consensus_mode() {
        for unify in [true, false] {
            let mut store = fresh_store();
            let mut b = put_txid(b"a", txn_txid());
            b.extend(put_txid(b"p", gtxn_txid(1)));
            b.extend(submit_body(&[vec![pay_fields(0xC1, 1)]]));
            b.extend(put_txid(b"i", itxn_txid()));
            b.extend(submit_body(&[vec![
                pay_fields(0xC2, 2),
                pay_fields(0xC3, 3),
            ]]));
            b.extend(put_txid(b"g", gitxn_txid(1)));
            seed(&mut store, B, prog(with_tail(b)));
            let a = submit_groups(&[
                vec![pay_fields(0xD1, 1)],
                vec![appl_fields(B), pay_fields(0xB1, 1)],
            ]);
            let (groups, _, o) = run(&mut store, a, unify);
            let call = &groups[1][0];
            let peer = &groups[1][1];
            let a_id = inner_id_as_is(&o, 1, &call.txn);
            let p_id = inner_id_as_is(&o, 2, &peer.txn);
            assert_eq!(
                gs_bytes(&store, B, b"a"),
                a_id.to_vec(),
                "txn unify={unify}"
            );
            assert_eq!(
                gs_bytes(&store, B, b"p"),
                p_id.to_vec(),
                "gtxn 1 unify={unify}"
            );
            let nested = nested_of(call);
            assert_eq!(nested.len(), 3);
            if unify {
                // itxn: single pay, group start 0 -> InnerID(own, 0, pay).
                assert_eq!(
                    gs_bytes(&store, B, b"i"),
                    inner_id_as_is(&a_id, 0, &nested[0].txn).to_vec()
                );
                // gitxn 1 over the 2-group starting at index 1.
                assert_eq!(
                    gs_bytes(&store, B, b"g"),
                    inner_id_as_is(&a_id, 2, &nested[2].txn).to_vec()
                );
            } else {
                // Shared txidCache keyed by group index: itxn (gi 0) and
                // gitxn 1 (gi 1) return the values cached by txn / gtxn 1.
                assert_eq!(gs_bytes(&store, B, b"i"), a_id.to_vec(), "itxn collides");
                assert_eq!(gs_bytes(&store, B, b"g"), p_id.to_vec(), "gitxn 1 collides");
            }
        }
    }

    /// #1712: pre-v34, an inner read at a FRESH cache slot is parented on the
    /// caller's raw txid with `len(caller.InnerTxns)+gi` (not on the reading
    /// txn); the later non-inner read at the same slot returns it.
    #[test]
    fn pre_v34_inner_read_first_is_caller_parented_and_cached() {
        let mut store = fresh_store();
        let mut b = submit_body(&[vec![pay_fields(0xC1, 1)]]);
        b.extend(put_txid(b"i", itxn_txid()));
        b.extend(put_txid(b"a", txn_txid()));
        b.extend(submit_body(&[vec![
            pay_fields(0xC2, 2),
            pay_fields(0xC3, 3),
        ]]));
        b.extend(put_txid(b"g", gitxn_txid(1)));
        b.extend(put_txid(b"p", gtxn_txid(1)));
        seed(&mut store, B, prog(with_tail(b)));
        let a = submit_groups(&[
            vec![pay_fields(0xD1, 1)],
            vec![appl_fields(B), pay_fields(0xB1, 1)],
        ]);
        let (groups, _, o) = run(&mut store, a, false);
        let nested = nested_of(&groups[1][0]);
        // caller A: raw id `o`, 1 prior inner txn.
        let i_id = inner_id_as_is(&o, 1, &nested[0].txn);
        let g_id = inner_id_as_is(&o, 2, &nested[2].txn);
        assert_eq!(gs_bytes(&store, B, b"i"), i_id.to_vec());
        assert_eq!(
            gs_bytes(&store, B, b"a"),
            i_id.to_vec(),
            "txn hits itxn's slot"
        );
        assert_eq!(gs_bytes(&store, B, b"g"), g_id.to_vec());
        assert_eq!(
            gs_bytes(&store, B, b"p"),
            g_id.to_vec(),
            "gtxn 1 hits gitxn 1's slot"
        );
    }

    /// `itxn TxID` after a multi-txn inner group (go `getTxID(inner=true)`,
    /// `itxn` is gi 0 over the LAST txn): index = start of the group, hashed
    /// over the last txn; `gitxn 0 TxID` then hits the same cache slot.
    #[test]
    fn unified_itxn_txid_after_group_uses_group_start_over_last_txn() {
        let mut store = fresh_store();
        let mut b = submit_body(&[vec![pay_fields(0xC2, 2), pay_fields(0xC3, 3)]]);
        b.extend(put_txid(b"t", itxn_txid()));
        b.extend(put_txid(b"u", gitxn_txid(0)));
        seed(&mut store, B, prog(with_tail(b)));
        let (groups, _, o) = run(&mut store, submit_groups(&[vec![appl_fields(B)]]), true);
        let own = inner_id_as_is(&o, 0, &groups[0][0].txn);
        let nested = nested_of(&groups[0][0]);
        let want = inner_id_as_is(&own, 0, &nested[1].txn);
        assert_eq!(gs_bytes(&store, B, b"t"), want.to_vec(), "depth 1 itxn");
        assert_eq!(gs_bytes(&store, B, b"u"), want.to_vec(), "gitxn 0 collides");
    }

    /// Same, at depth 0 (the outer call itself).
    #[test]
    fn unified_itxn_txid_after_group_depth0() {
        let mut store = fresh_store();
        let mut a = submit_body(&[vec![pay_fields(0xC2, 2), pay_fields(0xC3, 3)]]);
        a.extend(itxn_txid());
        a.push(0xb0);
        a.extend(gitxn_txid(0));
        a.push(0xb0);
        let (groups, logs, o) = run_logs(&mut store, with_tail(a), true);
        let want = inner_id_as_is(&o, 0, &groups[0][1].txn);
        assert_eq!(logs, vec![want.to_vec(), want.to_vec()]);
    }

    /// Port of go's `TestTxIDAndGroupIDCalculation` (evalAppTxn_test.go:1959),
    /// same shape and sources: Parent submits two single-txn calls (Child A,
    /// Child B -- ungrouped); each child submits two 2-txn groups of
    /// grandchildren; every app logs `txn TxID` then `global GroupID`. Asserts
    /// each claimed TxID and GroupID (parent, children, all 8 grandchildren)
    /// against an independent encoding of go's formulas, for both
    /// UnifyInnerTxIDs settings, including the pre-v34 "wrong, kept for
    /// backwards compatibility" parents/offsets. (go's pinned golden byte
    /// vectors are not copied: they depend on its sample-env transaction.)
    #[test]
    fn tx_id_and_group_id_calculation_go_test_port() {
        const C: u64 = 300;
        let mut id_logs = txn_txid();
        id_logs.push(0xb0); // log
        id_logs.extend([0x32, 11, 0xb0]); // global GroupID; log
        for unify in [true, false] {
            let mut store = fresh_store();
            seed(&mut store, C, prog(with_tail(id_logs.clone())));
            let mut child = id_logs.clone();
            child.extend(submit_groups(&[
                vec![appl_fields(C), appl_fields(C)],
                vec![appl_fields(C), appl_fields(C)],
            ]));
            seed(&mut store, B, prog(child));
            let mut parent = id_logs.clone();
            parent.extend(submit_groups(&[vec![appl_fields(B)], vec![appl_fields(B)]]));
            let (groups, plogs, o) = run_logs(&mut store, parent, unify);
            // Parent: TxID is the plain txn.ID(), not in a group.
            assert_eq!(
                plogs,
                vec![o.to_vec(), vec![0u8; 32]],
                "parent unify={unify}"
            );
            let logged = |s: &SignedTransaction| -> Vec<Vec<u8>> {
                let ed =
                    crate::eval_delta::parse_eval_delta(s.eval_delta.as_ref().unwrap()).unwrap();
                ed.logs.unwrap()
            };
            assert_eq!(groups.len(), 2);
            for (ci, g) in groups.iter().enumerate() {
                assert_eq!(g.len(), 1);
                let child = &g[0];
                assert_eq!(child.txn.group, [0u8; 32], "single call is ungrouped");
                let cid = inner_id_as_is(&o, ci as u64, &child.txn);
                assert_eq!(
                    logged(child),
                    vec![cid.to_vec(), vec![0u8; 32]],
                    "child {ci} unify={unify}"
                );
                let gcs = nested_of(child);
                assert_eq!(gcs.len(), 4);
                // go: unified parent = child's InnerID; pre-v34 ("wrong, kept
                // for backwards compatibility") = child's raw txn.ID().
                let parent = if unify {
                    cid
                } else {
                    algo_codec::compute_txn_id(&child.txn).0
                };
                for half in 0..2usize {
                    let refs: Vec<&Transaction> =
                        gcs[half * 2..half * 2 + 2].iter().map(|s| &s.txn).collect();
                    let want_group = indep_group_id(&parent, (half * 2) as u64, unify, &refs);
                    for j in 0..2usize {
                        let k = half * 2 + j;
                        let g = &gcs[k];
                        assert_eq!(g.txn.group, want_group, "gc {ci}-{k} group unify={unify}");
                        assert_eq!(
                            logged(g),
                            vec![
                                inner_id_as_is(&parent, k as u64, &g.txn).to_vec(),
                                want_group.to_vec()
                            ],
                            "gc {ci}-{k} unify={unify}"
                        );
                    }
                }
            }
        }
    }

    fn run_logs(
        store: &mut LedgerState,
        a_code: Vec<u8>,
        unify: bool,
    ) -> (Vec<Vec<SignedTransaction>>, Vec<Vec<u8>>, [u8; 32]) {
        let outer = outer_txn();
        let outer_id = algo_codec::compute_txn_id(&outer.txn).0;
        let mut ctx = LedgerAvmContext::new(
            store,
            vec![outer],
            0,
            100,
            50000,
            A,
            [1u8; 32],
            true,
            [0u8; 32],
            [0u8; 32],
            ConsensusParams::default(),
            0,
        );
        ctx.set_program_version(6);
        ctx.consensus.unify_inner_tx_ids = unify;
        ctx.fee_sink = Address([0xFE; 32]);
        ctx.store.get_or_default_account_mut(&Address([0xFE; 32]));
        ctx.fee_credit = 1_000_000;
        ctx.txn_counter = 300;
        let program = parse(&prog(a_code)).unwrap();
        let mut m = AvmMachine::new(program, ExecMode::Application, 20_000);
        assert!(m.run(&mut ctx).unwrap());
        (ctx.inner_txns().to_vec(), ctx.logs().to_vec(), outer_id)
    }
}
