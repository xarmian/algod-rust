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

use serde::{Deserialize, Serialize};
use serde_bytes::ByteBuf;
use std::fmt;

use crate::serde_bytes_array::{
    is_none_or_zero_32, is_none_or_zero_64, is_zero_32, is_zero_64, serde_bytes_32,
    serde_bytes_32_opt, serde_bytes_64, serde_bytes_64_opt, zeros_64,
};
use crate::{Address, Round};

/// Algorand transaction type as a zero-allocation enum.
///
/// Maps 1-to-1 with the short protocol strings ("pay", "axfer", etc.).
/// The `Unknown(String)` variant preserves forward compatibility for new
/// transaction types that this codebase does not yet recognise.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TxnType {
    Pay,
    Axfer,
    Acfg,
    Afrz,
    Appl,
    Keyreg,
    Stpf,
    Hb,
    Unknown(String),
}

impl TxnType {
    /// Return the canonical protocol-level short string.
    pub fn as_str(&self) -> &str {
        match self {
            TxnType::Pay => "pay",
            TxnType::Axfer => "axfer",
            TxnType::Acfg => "acfg",
            TxnType::Afrz => "afrz",
            TxnType::Appl => "appl",
            TxnType::Keyreg => "keyreg",
            TxnType::Stpf => "stpf",
            TxnType::Hb => "hb",
            TxnType::Unknown(s) => s.as_str(),
        }
    }

    /// Return `true` if this is the empty/default type.
    pub fn is_empty(&self) -> bool {
        matches!(self, TxnType::Unknown(s) if s.is_empty())
    }
}

impl Default for TxnType {
    fn default() -> Self {
        TxnType::Unknown(String::new())
    }
}

impl fmt::Display for TxnType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<&str> for TxnType {
    fn from(s: &str) -> Self {
        match s {
            "pay" => TxnType::Pay,
            "axfer" => TxnType::Axfer,
            "acfg" => TxnType::Acfg,
            "afrz" => TxnType::Afrz,
            "appl" => TxnType::Appl,
            "keyreg" => TxnType::Keyreg,
            "stpf" => TxnType::Stpf,
            "hb" => TxnType::Hb,
            other => TxnType::Unknown(other.to_string()),
        }
    }
}

impl From<String> for TxnType {
    fn from(s: String) -> Self {
        match s.as_str() {
            "pay" => TxnType::Pay,
            "axfer" => TxnType::Axfer,
            "acfg" => TxnType::Acfg,
            "afrz" => TxnType::Afrz,
            "appl" => TxnType::Appl,
            "keyreg" => TxnType::Keyreg,
            "stpf" => TxnType::Stpf,
            "hb" => TxnType::Hb,
            _ => TxnType::Unknown(s),
        }
    }
}

/// Allow `TxnType == "pay"` comparisons for ergonomics.
impl PartialEq<&str> for TxnType {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

/// Allow `"pay" == TxnType` comparisons.
impl PartialEq<TxnType> for &str {
    fn eq(&self, other: &TxnType) -> bool {
        *self == other.as_str()
    }
}

impl Serialize for TxnType {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for TxnType {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Ok(TxnType::from(s))
    }
}

/// A signed transaction as it appears in a block's payset.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedTransaction {
    /// The transaction body.
    #[serde(rename = "txn")]
    pub txn: Transaction,

    /// Ed25519 signature (ed25519Signature = [64]byte in Go).
    #[serde(
        rename = "sig",
        default = "zeros_64",
        skip_serializing_if = "is_zero_64",
        with = "serde_bytes_64"
    )]
    pub sig: [u8; 64],

    /// Multisig signature.
    #[serde(rename = "msig", default, skip_serializing_if = "Option::is_none")]
    pub msig: Option<MultisigSig>,

    /// Logic signature.
    #[serde(rename = "lsig", default, skip_serializing_if = "Option::is_none")]
    pub lsig: Option<LogicSig>,

    /// Post-quantum (Falcon-1024) transaction authorization proof (Go:
    /// `PQsig`, `data/transactions/pqsig.go`, added by commit `569ae3d4b`).
    #[serde(rename = "pqsig", default, skip_serializing_if = "Option::is_none")]
    pub pqsig: Option<crate::pq::SaltedKeySig>,

    /// Auth address for rekeyed accounts.
    #[serde(rename = "sgnr", default, skip_serializing_if = "Option::is_none")]
    pub auth_addr: Option<Address>,

    /// Has genesis ID flag.
    #[serde(rename = "hgi", default, skip_serializing_if = "is_false")]
    pub has_genesis_id: bool,

    /// Has genesis hash flag.
    #[serde(rename = "hgh", default, skip_serializing_if = "is_false")]
    pub has_genesis_hash: bool,

    // ── ApplyData fields (from SignedTxnWithAD in go-algorand) ─────
    // These are part of SignedTxnInBlock's embedded ApplyData struct.
    // They record the results of transaction execution (closing amounts,
    // rewards, created asset/app IDs). Needed for STIB hash computation.
    /// Closing amount for payment transactions (ApplyData.ca).
    #[serde(rename = "ca", default, skip_serializing_if = "is_zero_u64")]
    pub closing_amount: u64,

    /// Closing amount for asset transfer transactions (ApplyData.aca).
    #[serde(rename = "aca", default, skip_serializing_if = "is_zero_u64")]
    pub asset_closing_amount: u64,

    /// Sender rewards (ApplyData.rs).
    #[serde(rename = "rs", default, skip_serializing_if = "is_zero_u64")]
    pub sender_rewards: u64,

    /// Receiver rewards (ApplyData.rr).
    #[serde(rename = "rr", default, skip_serializing_if = "is_zero_u64")]
    pub receiver_rewards: u64,

    /// Close rewards (ApplyData.rc).
    #[serde(rename = "rc", default, skip_serializing_if = "is_zero_u64")]
    pub close_rewards: u64,

    /// Eval delta -- application state changes (ApplyData.dt).
    /// Opaque passthrough; uses rmpv::Value since EvalDelta contains
    /// recursive inner transactions and complex state deltas.
    ///
    /// The serde representation of this field is NOT wire-authoritative:
    /// non-UTF-8 `str` content is serialized as `bin` (JSON: byte array) and
    /// re-typed to go's `str` on deserialize (see `serde_eval_delta`). Block /
    /// STIB / `itx` bytes come only from
    /// `algo_codec::canonical_encode_signed_txn_in_block` /
    /// `canonical_encode_signed_txn_with_ad`.
    #[serde(
        rename = "dt",
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "serde_eval_delta::deserialize"
    )]
    pub eval_delta: Option<rmpv::Value>,

    /// Created/configured asset ID from ApplyData (ApplyData.caid).
    /// Set when an acfg create transaction is executed.
    /// Note: this is DISTINCT from Transaction.config_asset (txn.caid) --
    /// this field is at the SignedTxnInBlock level, not inside the "txn" map.
    #[serde(rename = "caid", default, skip_serializing_if = "is_zero_u64")]
    pub apply_data_config_asset: u64,

    /// Created application ID from ApplyData (ApplyData.apid).
    /// Set when an appl create transaction is executed.
    /// Note: this is DISTINCT from Transaction.application_id (txn.apid).
    #[serde(rename = "apid", default, skip_serializing_if = "is_zero_u64")]
    pub apply_data_application_id: u64,
}

impl SignedTransaction {
    /// Whether this transaction's inner transactions nest more than `levels`
    /// deep. go's `innerTxnsNestDeeperThan` (`data/transactions/checks.go`).
    pub fn inner_txns_nest_deeper_than(&self, levels: usize) -> bool {
        fn field<'a>(v: &'a rmpv::Value, name: &str) -> Option<&'a rmpv::Value> {
            let (_, value) = v.as_map()?.iter().find(|(k, _)| k.as_str() == Some(name))?;
            Some(value)
        }
        fn deeper(dt: &rmpv::Value, levels: usize) -> bool {
            let Some(inners) = field(dt, "itx").and_then(|v| v.as_array()) else {
                return false;
            };
            !inners.is_empty()
                && (levels == 0
                    || inners
                        .iter()
                        .filter_map(|inner| field(inner, "dt"))
                        .any(|dt| deeper(dt, levels - 1)))
        }
        self.eval_delta
            .as_ref()
            .is_some_and(|dt| deeper(dt, levels))
    }
}

impl Default for SignedTransaction {
    fn default() -> Self {
        Self {
            txn: Transaction::default(),
            sig: [0u8; 64],
            msig: None,
            lsig: None,
            pqsig: None,
            auth_addr: None,
            has_genesis_id: false,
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
}

/// Core transaction fields.
///
/// Phase 0 models the common fields explicitly. Type-specific fields
/// (payment amount, receiver, asset ID, app args, etc.) are modeled
/// as individual optional fields rather than using `#[serde(flatten)]`
/// due to rmp-serde compatibility issues with flatten + binary types.
///
/// # Address field conventions
///
/// Some address fields use bare `Address` (e.g. `receiver`, `close_remainder_to`)
/// while others use `Option<Address>` (e.g. `asset_receiver`, `freeze_account`).
/// The bare `Address` fields correspond to payment transaction fields that exist
/// in Go's `PaymentTxnFields` struct, where the zero address is the canonical
/// "absent" representation and `skip_serializing_if = "Address::is_zero"` omits
/// them. The `Option<Address>` fields correspond to newer transaction types
/// (axfer, afrz, appl) where `None` is semantically meaningful and distinct
/// from the zero address.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Transaction {
    /// Transaction type ("pay", "axfer", "acfg", "afrz", "appl", "keyreg", "stpf", "hb").
    #[serde(rename = "type")]
    pub txn_type: TxnType,

    /// Sender address.
    #[serde(rename = "snd")]
    pub sender: Address,

    /// Fee (in microAlgos).
    #[serde(rename = "fee", default, skip_serializing_if = "skip_zero_fee")]
    pub fee: u64,

    /// First valid round.
    #[serde(rename = "fv", default, skip_serializing_if = "skip_zero_round")]
    pub first_valid: Round,

    /// Last valid round.
    #[serde(rename = "lv", default, skip_serializing_if = "skip_zero_round")]
    pub last_valid: Round,

    /// Note field (variable length).
    #[serde(rename = "note", default, skip_serializing_if = "is_empty_bytes")]
    pub note: ByteBuf,

    /// Genesis ID.
    #[serde(rename = "gen", default, skip_serializing_if = "String::is_empty")]
    pub genesis_id: String,

    /// Genesis hash (crypto.Digest = [32]byte in Go).
    #[serde(
        rename = "gh",
        default,
        skip_serializing_if = "is_zero_32",
        with = "serde_bytes_32"
    )]
    pub genesis_hash: [u8; 32],

    /// Group ID (crypto.Digest = [32]byte in Go).
    #[serde(
        rename = "grp",
        default,
        skip_serializing_if = "is_zero_32",
        with = "serde_bytes_32"
    )]
    pub group: [u8; 32],

    /// Lease ([32]byte in Go).
    #[serde(
        rename = "lx",
        default,
        skip_serializing_if = "is_zero_32",
        with = "serde_bytes_32"
    )]
    pub lease: [u8; 32],

    /// Rekey-to address.
    #[serde(rename = "rekey", default, skip_serializing_if = "Option::is_none")]
    pub rekey_to: Option<Address>,

    // ── Payment transaction fields ─────────────────────────────
    /// Payment amount (microAlgos).
    #[serde(rename = "amt", default, skip_serializing_if = "is_zero_u64")]
    pub amount: u64,

    /// Payment receiver.
    #[serde(rename = "rcv", default, skip_serializing_if = "Address::is_zero")]
    pub receiver: Address,

    /// Close remainder to address.
    #[serde(rename = "close", default, skip_serializing_if = "Address::is_zero")]
    pub close_remainder_to: Address,

    // ── Asset Transfer (axfer) fields ─────────────────────────
    /// Asset ID.
    #[serde(rename = "xaid", default, skip_serializing_if = "is_zero_u64")]
    pub xaid: u64,

    /// Asset amount.
    #[serde(rename = "aamt", default, skip_serializing_if = "is_zero_u64")]
    pub asset_amount: u64,

    /// Asset sender (clawback).
    #[serde(rename = "asnd", default, skip_serializing_if = "Option::is_none")]
    pub asset_sender: Option<Address>,

    /// Asset receiver.
    #[serde(rename = "arcv", default, skip_serializing_if = "Option::is_none")]
    pub asset_receiver: Option<Address>,

    /// Asset close-to address.
    #[serde(rename = "aclose", default, skip_serializing_if = "Option::is_none")]
    pub asset_close_to: Option<Address>,

    // ── Asset Config (acfg) fields ────────────────────────────
    /// Config asset ID (0 for create).
    #[serde(rename = "caid", default, skip_serializing_if = "is_zero_u64")]
    pub config_asset: u64,

    /// Asset parameters.
    #[serde(rename = "apar", default, skip_serializing_if = "Option::is_none")]
    pub asset_params: Option<AssetParams>,

    // ── Asset Freeze (afrz) fields ────────────────────────────
    /// Freeze asset ID.
    #[serde(rename = "faid", default, skip_serializing_if = "is_zero_u64")]
    pub freeze_asset: u64,

    /// Freeze account address.
    #[serde(rename = "fadd", default, skip_serializing_if = "Option::is_none")]
    pub freeze_account: Option<Address>,

    /// Freeze flag.
    #[serde(rename = "afrz", default, skip_serializing_if = "is_false")]
    pub asset_frozen: bool,

    // ── Application Call (appl) fields ────────────────────────
    /// Application ID.
    #[serde(rename = "apid", default, skip_serializing_if = "is_zero_u64")]
    pub application_id: u64,

    /// On-completion action.
    #[serde(rename = "apan", default, skip_serializing_if = "is_zero_u64")]
    pub on_completion: u64,

    /// Approval program (variable length).
    #[serde(rename = "apap", default, skip_serializing_if = "Option::is_none")]
    pub approval_program: Option<ByteBuf>,

    /// Clear state program (variable length).
    #[serde(rename = "apsu", default, skip_serializing_if = "Option::is_none")]
    pub clear_state_program: Option<ByteBuf>,

    /// Application arguments (variable length).
    #[serde(rename = "apaa", default, skip_serializing_if = "Option::is_none")]
    pub app_arguments: Option<Vec<Option<ByteBuf>>>,

    /// Accounts referenced by the application call.
    #[serde(rename = "apat", default, skip_serializing_if = "Option::is_none")]
    pub accounts: Option<Vec<Address>>,

    /// Foreign apps.
    #[serde(rename = "apfa", default, skip_serializing_if = "Option::is_none")]
    pub foreign_apps: Option<Vec<u64>>,

    /// Foreign assets.
    #[serde(rename = "apas", default, skip_serializing_if = "Option::is_none")]
    pub foreign_assets: Option<Vec<u64>>,

    /// Box references.
    #[serde(rename = "apbx", default, skip_serializing_if = "Option::is_none")]
    pub boxes: Option<Vec<BoxRef>>,

    /// Global state schema.
    #[serde(rename = "apgs", default, skip_serializing_if = "Option::is_none")]
    pub global_state_schema: Option<StateSchema>,

    /// Local state schema.
    #[serde(rename = "apls", default, skip_serializing_if = "Option::is_none")]
    pub local_state_schema: Option<StateSchema>,

    /// Extra program pages (uint32 in Go).
    #[serde(rename = "apep", default, skip_serializing_if = "is_zero_u32")]
    pub extra_program_pages: u32,

    // ── Key Registration (keyreg) fields ──────────────────────
    /// Vote public key (OneTimeSignatureVerifier = [32]byte in Go).
    #[serde(
        rename = "votekey",
        default,
        skip_serializing_if = "is_none_or_zero_32",
        with = "serde_bytes_32_opt"
    )]
    pub vote_pk: Option<[u8; 32]>,

    /// Selection public key (VRFVerifier = [32]byte in Go).
    #[serde(
        rename = "selkey",
        default,
        skip_serializing_if = "is_none_or_zero_32",
        with = "serde_bytes_32_opt"
    )]
    pub selection_pk: Option<[u8; 32]>,

    /// State proof key (merklesignature.Commitment = [64]byte in Go).
    #[serde(
        rename = "sprfkey",
        default,
        skip_serializing_if = "is_none_or_zero_64",
        with = "serde_bytes_64_opt"
    )]
    pub state_proof_pk: Option<[u8; 64]>,

    /// Vote first valid round.
    #[serde(rename = "votefst", default, skip_serializing_if = "is_zero_u64")]
    pub vote_first: u64,

    /// Vote last valid round.
    #[serde(rename = "votelst", default, skip_serializing_if = "is_zero_u64")]
    pub vote_last: u64,

    /// Vote key dilution.
    #[serde(rename = "votekd", default, skip_serializing_if = "is_zero_u64")]
    pub vote_key_dilution: u64,

    /// Non-participation flag.
    #[serde(rename = "nonpart", default, skip_serializing_if = "is_false")]
    pub non_participation: bool,

    // ── State Proof (stpf) fields ─────────────────────────────
    /// State proof type.
    #[serde(rename = "sptype", default, skip_serializing_if = "is_zero_u64")]
    pub state_proof_type: u64,

    /// State proof body.
    #[serde(rename = "sp", default, skip_serializing_if = "Option::is_none")]
    pub state_proof: Option<StateProofBody>,

    /// State proof message.
    #[serde(rename = "spmsg", default, skip_serializing_if = "Option::is_none")]
    pub state_proof_message: Option<StateProofMessage>,

    // ── Heartbeat (hb) fields ───────────────────────────────────
    /// Heartbeat fields.
    #[serde(rename = "hb", default, skip_serializing_if = "Option::is_none")]
    pub heartbeat: Option<HeartbeatTxnFields>,

    // ── Application Call extended fields ────────────────────────
    /// Access list (V41+ unified resource references).
    #[serde(rename = "al", default, skip_serializing_if = "Option::is_none")]
    pub access: Option<Vec<ResourceRef>>,

    /// Reject version for application calls.
    #[serde(rename = "aprv", default, skip_serializing_if = "is_zero_u64")]
    pub reject_version: u64,
}

thread_local! {
    static OMIT_ZERO_HEADER_FIELDS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Run `f` with the serde derive of [`Transaction`] omitting a zero `fee`,
/// `fv` and `lv`, as go's msgp/codec encoders omit every zero field
/// (`omitempty` semantics). Off by default: the plain derive always writes
/// them and other callers depend on that. Only response rendering (a REST
/// `PreEncodedTxInfo.txn`, issue #2178) turns it on; canonical txn encoding
/// for txids and signing is separate (`algo-codec`'s `canonical.rs`) and is
/// not affected.
pub fn with_zero_header_fields_omitted<R>(f: impl FnOnce() -> R) -> R {
    let prev = OMIT_ZERO_HEADER_FIELDS.with(|c| c.replace(true));
    let out = f();
    OMIT_ZERO_HEADER_FIELDS.with(|c| c.set(prev));
    out
}

fn skip_zero_fee(v: &u64) -> bool {
    *v == 0 && OMIT_ZERO_HEADER_FIELDS.with(|c| c.get())
}

fn skip_zero_round(v: &Round) -> bool {
    v.0 == 0 && OMIT_ZERO_HEADER_FIELDS.with(|c| c.get())
}

fn is_empty_bytes(v: &ByteBuf) -> bool {
    v.is_empty()
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !v
}

/// Multisig subsignature.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MultisigSubsig {
    /// Public key (ed25519PublicKey = [32]byte in Go).
    #[serde(rename = "pk", with = "serde_bytes_32")]
    pub public_key: [u8; 32],

    /// Signature (ed25519Signature = [64]byte in Go; empty if this subsigner hasn't signed).
    #[serde(
        rename = "s",
        default = "zeros_64",
        skip_serializing_if = "is_zero_64",
        with = "serde_bytes_64"
    )]
    pub signature: [u8; 64],
}

impl Default for MultisigSubsig {
    fn default() -> Self {
        Self {
            public_key: [0u8; 32],
            signature: [0u8; 64],
        }
    }
}

/// Multisig signature.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MultisigSig {
    /// Version.
    #[serde(rename = "v")]
    pub version: u8,

    /// Threshold.
    #[serde(rename = "thr")]
    pub threshold: u8,

    /// Subsignatures.
    #[serde(rename = "subsig")]
    pub subsigs: Vec<MultisigSubsig>,
}

/// Logic signature.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogicSig {
    /// TEAL program bytes (variable length).
    #[serde(rename = "l", default, skip_serializing_if = "is_empty_bytes")]
    pub logic: ByteBuf,

    /// Delegated signature (ed25519Signature = [64]byte in Go).
    #[serde(
        rename = "sig",
        default = "zeros_64",
        skip_serializing_if = "is_zero_64",
        with = "serde_bytes_64"
    )]
    pub sig: [u8; 64],

    /// Delegated multisig (optional).
    #[serde(rename = "msig", default, skip_serializing_if = "Option::is_none")]
    pub msig: Option<MultisigSig>,

    /// Arguments (optional, variable length). A `None` element is go's nil
    /// `[]byte` (encoded as msgpack `nil`, not `bin` 0; issue #2430).
    #[serde(rename = "arg", default, skip_serializing_if = "Option::is_none")]
    pub args: Option<Vec<Option<ByteBuf>>>,

    /// Delegated logic multisig (optional).
    #[serde(rename = "lmsig", default, skip_serializing_if = "Option::is_none")]
    pub lmsig: Option<MultisigSig>,

    /// Post-quantum (Falcon-1024) delegated LogicSig authorization proof
    /// (Go: `LogicSig.PQsig`, `data/transactions/logicsig.go`, added by
    /// commit `ef838f4e9`). Verified in-place against
    /// `SKsigDelegatedProgram{Addr: authorizer, Program: Logic}` — see
    /// `algo-validate::signature::logicsig_sanity_check`.
    #[serde(rename = "pqsig", default, skip_serializing_if = "Option::is_none")]
    pub pqsig: Option<crate::pq::SaltedKeySig>,
}

impl Default for LogicSig {
    fn default() -> Self {
        Self {
            logic: ByteBuf::new(),
            sig: [0u8; 64],
            msig: None,
            args: None,
            lmsig: None,
            pqsig: None,
        }
    }
}

/// Asset parameters for asset config transactions.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AssetParams {
    /// Total number of units.
    #[serde(rename = "t", default, skip_serializing_if = "is_zero_u64")]
    pub total: u64,

    /// Number of decimals (uint32 in Go).
    #[serde(rename = "dc", default, skip_serializing_if = "is_zero_u32")]
    pub decimals: u32,

    /// Default frozen.
    #[serde(rename = "df", default, skip_serializing_if = "is_false")]
    pub default_frozen: bool,

    /// Unit name.
    ///
    /// Go: `UnitName string` (`data/basics/userBalance.go`) -- a Go string
    /// is an arbitrary byte sequence, only length-bounded
    /// (`MaxAssetUnitNameBytes`), never UTF-8-validated. Stored as raw
    /// bytes, not `String`, to preserve non-UTF-8 content byte-for-byte
    /// (issue #1608); see [`crate::serde_bytes_array::serde_raw_str`] for
    /// the encode/decode contract.
    #[serde(
        rename = "un",
        default,
        skip_serializing_if = "crate::serde_bytes_array::serde_raw_str::is_empty",
        with = "crate::serde_bytes_array::serde_raw_str"
    )]
    pub unit_name: Vec<u8>,

    /// Asset name. Same non-UTF-8-safe byte representation as
    /// [`AssetParams::unit_name`]; see that field's doc comment.
    #[serde(
        rename = "an",
        default,
        skip_serializing_if = "crate::serde_bytes_array::serde_raw_str::is_empty",
        with = "crate::serde_bytes_array::serde_raw_str"
    )]
    pub asset_name: Vec<u8>,

    /// URL. Same non-UTF-8-safe byte representation as
    /// [`AssetParams::unit_name`]; see that field's doc comment.
    #[serde(
        rename = "au",
        default,
        skip_serializing_if = "crate::serde_bytes_array::serde_raw_str::is_empty",
        with = "crate::serde_bytes_array::serde_raw_str"
    )]
    pub url: Vec<u8>,

    /// Metadata hash ([32]byte in Go).
    #[serde(
        rename = "am",
        default,
        skip_serializing_if = "is_none_or_zero_32",
        with = "serde_bytes_32_opt"
    )]
    pub metadata_hash: Option<[u8; 32]>,

    /// Manager address.
    #[serde(rename = "m", default, skip_serializing_if = "Option::is_none")]
    pub manager: Option<Address>,

    /// Reserve address.
    #[serde(rename = "r", default, skip_serializing_if = "Option::is_none")]
    pub reserve: Option<Address>,

    /// Freeze address.
    #[serde(rename = "f", default, skip_serializing_if = "Option::is_none")]
    pub freeze: Option<Address>,

    /// Clawback address.
    #[serde(rename = "c", default, skip_serializing_if = "Option::is_none")]
    pub clawback: Option<Address>,
}

/// State schema for application calls.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzzing", derive(arbitrary::Arbitrary))]
pub struct StateSchema {
    /// Number of uint values.
    #[serde(rename = "nui", default, skip_serializing_if = "is_zero_u64")]
    pub num_uint: u64,

    /// Number of byte slice values.
    #[serde(rename = "nbs", default, skip_serializing_if = "is_zero_u64")]
    pub num_byte_slice: u64,
}

impl StateSchema {
    /// Returns true if both fields are zero (Go: `StateSchema.Empty()`).
    pub fn is_empty(&self) -> bool {
        self.num_uint == 0 && self.num_byte_slice == 0
    }

    /// Total number of state entries this schema reserves (Go:
    /// `StateSchema.NumEntries()` = `NumUint + NumByteSlice`).
    pub fn num_entries(&self) -> u64 {
        self.num_uint.saturating_add(self.num_byte_slice)
    }

    /// Add two StateSchemas together (saturating).
    pub fn add_schema(&self, other: &StateSchema) -> StateSchema {
        StateSchema {
            num_uint: self.num_uint.saturating_add(other.num_uint),
            num_byte_slice: self.num_byte_slice.saturating_add(other.num_byte_slice),
        }
    }

    /// Subtract one StateSchema from another (saturating).
    pub fn sub_schema(&self, other: &StateSchema) -> StateSchema {
        StateSchema {
            num_uint: self.num_uint.saturating_sub(other.num_uint),
            num_byte_slice: self.num_byte_slice.saturating_sub(other.num_byte_slice),
        }
    }
}

/// Box reference for application calls.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BoxRef {
    /// Foreign app index.
    #[serde(rename = "i", default, skip_serializing_if = "is_zero_u64")]
    pub index: u64,

    /// Box name (variable length).
    ///
    /// go-algorand's `transactions.BoxRef.Name` is a plain `[]byte` (issue
    /// #948) — go-codec's JSON handle renders it as a base64 string (the
    /// same convention every other `[]byte` API field uses, see #578/#579
    /// for `Address`/`AssetParamsRecord`), while its msgpack handle writes
    /// raw bytes. A bare `#[serde(rename = "n")]` derive on `Option<ByteBuf>`
    /// reproduces the msgpack side (serde_bytes emits msgpack `bin`
    /// regardless of human-readability) but not JSON: `serde_json` has no
    /// native "bytes" type and `Serializer::serialize_bytes` falls back to a
    /// JSON array of numbers instead of a base64 string. This is a live bug,
    /// not just latent: `POST /v2/transactions/simulate`
    /// (`algo-rest-api::handlers::simulate_transaction`) decodes JSON
    /// request bodies via `serde_json::from_value::<SignedTransaction>`, so
    /// a box-referencing simulate request submitted as JSON (rather than
    /// msgpack) previously failed to decode a base64 `"n"` field.
    ///
    /// `BoxRef`'s Go struct also carries `_struct codec:",omitempty,
    /// omitemptyarray"`, so go always omits `Name` from JSON when nil *or*
    /// zero-length (`TestJsonMarshal`'s `Index: 1, Name: []byte("")` case
    /// still yields `{"i":1}`) — mirrored here by treating `Some(empty)` the
    /// same as `None` on the encode side.
    #[serde(
        rename = "n",
        default,
        skip_serializing_if = "is_none_or_empty_box_ref_name",
        serialize_with = "serialize_box_ref_name",
        deserialize_with = "deserialize_box_ref_name"
    )]
    pub name: Option<ByteBuf>,
}

fn is_none_or_empty_box_ref_name(v: &Option<ByteBuf>) -> bool {
    match v {
        None => true,
        Some(b) => b.is_empty(),
    }
}

/// Deserialize-side typing for `ApplyData.dt` (issue #1743).
///
/// go writes `EvalDelta` keys, `bs` and `lg` entries as msgpack `str` even
/// when the bytes are not valid UTF-8. The serde representation of
/// [`SignedTransaction::eval_delta`] is **not wire-authoritative**: serde
/// cannot emit a `str` holding invalid UTF-8 without `unsafe`, so
/// `rmpv::Value`'s default `Serialize` writes such a `Utf8String` as `bin`
/// (JSON: a byte array). The canonical encoders
/// (`algo_codec::canonical_encode_signed_txn_in_block` /
/// `canonical_encode_signed_txn_with_ad`) are the only source of block /
/// STIB / `itx` bytes and write `str` correctly (#1738, #1742).
///
/// Why the deserialize side retypes: agreement crash persistence
/// (`algo-agreement/src/persistence.rs`) round-trips proposal `Block`s (and
/// their payset `SignedTransaction`s with `dt`) through named `rmp_serde`
/// (RootRouter -> ProposalStore -> BlockAssembler -> UnauthenticatedProposal
/// -> Block). A restored proposal is later re-encoded canonically, so a
/// bin-typed non-UTF-8 `dt` key would change the block bytes / digest. This
/// module therefore re-applies go's schema typing after deserialize: every
/// position go types as `str` (`gd`/`ld` keys, `bs`, `lg` entries,
/// recursively `itx[*].dt`) becomes a `str` again. That restores
/// **msgpack** round trips only; a JSON round trip of non-UTF-8 keys is not
/// restored (accepted: JSON of a block / `dt` is an API model, never block
/// bytes). It also upgrades legacy bin-typed stored forms. Serialization is
/// the unmodified `rmpv::Value` one: no `unsafe`, no change for valid
/// UTF-8, JSON untouched.
///
/// Other serde users of `SignedTransaction` / `Block` (none feed wire
/// bytes): `eval_delta::parse_inner_txn` and gossip `tx_tag_handler`
/// (decode only; no `dt` on the wire), REST `format::encode_response`
/// (API models).
mod serde_eval_delta {
    use rmpv::Value;
    use serde::{Deserialize, Deserializer};

    /// How many inner-transaction levels are re-typed. go decodes a `dt`
    /// nested up to 124 inner levels deep (`msgp`'s 255 allowable depth is
    /// spent twice per level, by `EvalDelta` and `SignedTxnWithAD`) and
    /// rejects 125 (`algo_codec::decode_block`, which pre-scans for exactly
    /// that, issue #2539), so a value this deserializer can be handed nests
    /// no deeper than that, and it re-types every level of it as go does. The
    /// cap is only a stack guard for input that did not come through that
    /// pre-scan: past it the subtree is left exactly as decoded (never an
    /// error): this deserializer is shared by gossip / REST / persistence and
    /// must not reject input that decoded before.
    const MAX_DEPTH: u32 = 255;

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
        let mut v = Option::<Value>::deserialize(d)?;
        if let Some(v) = v.as_mut() {
            retype_eval_delta(v, 0).map_err(serde::de::Error::custom)?;
        }
        Ok(v)
    }

    /// Make `v` a go `str` (bytes of a `bin` kept verbatim, even non-UTF-8).
    /// `rmpv::Utf8String` has no public constructor for invalid UTF-8, so the
    /// value is built by decoding a `str` header + bytes; errors are
    /// propagated, never panicked on.
    fn to_str(v: &mut Value) -> Result<(), String> {
        if let Value::Binary(b) = v {
            let b = std::mem::take(b);
            *v = match String::from_utf8(b) {
                Ok(s) => Value::from(s),
                Err(e) => {
                    let b = e.into_bytes();
                    let len = u32::try_from(b.len()).map_err(|_| "str too long".to_string())?;
                    let mut buf = Vec::with_capacity(b.len() + 5);
                    rmp::encode::write_str_len(&mut buf, len).map_err(|e| e.to_string())?;
                    buf.extend_from_slice(&b);
                    rmpv::decode::read_value(&mut &buf[..]).map_err(|e| e.to_string())?
                }
            };
        }
        Ok(())
    }

    fn retype_state_delta(v: &mut Value) -> Result<(), String> {
        if let Value::Map(m) = v {
            for (k, vd) in m.iter_mut() {
                to_str(k)?;
                if let Value::Map(f) = vd {
                    for (fk, fv) in f.iter_mut() {
                        if fk.as_str() == Some("bs") {
                            to_str(fv)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Apply go's `EvalDelta` field typing (`gd`/`ld` keys and `bs`, `lg`
    /// entries are `str`), recursing through `itx[*].dt` up to `MAX_DEPTH` (deeper subtrees are
    /// left untouched, not rejected).
    fn retype_eval_delta(v: &mut Value, depth: u32) -> Result<(), String> {
        if depth > MAX_DEPTH {
            return Ok(());
        }
        let Value::Map(top) = v else { return Ok(()) };
        for (k, val) in top.iter_mut() {
            match k.as_str() {
                Some("gd") => retype_state_delta(val)?,
                Some("ld") => {
                    if let Value::Map(m) = val {
                        for (_, sd) in m.iter_mut() {
                            retype_state_delta(sd)?;
                        }
                    }
                }
                Some("lg") => {
                    if let Value::Array(a) = val {
                        for e in a.iter_mut() {
                            to_str(e)?;
                        }
                    }
                }
                Some("itx") => {
                    if let Value::Array(items) = val {
                        for item in items {
                            if let Value::Map(f) = item {
                                for (fk, fv) in f.iter_mut() {
                                    if fk.as_str() == Some("dt") {
                                        retype_eval_delta(fv, depth + 1)?;
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::SignedTransaction;

        /// Build a go-typed `str` Value holding arbitrary bytes.
        fn raw_str(b: &[u8]) -> Value {
            let mut v = Value::Binary(b.to_vec());
            to_str(&mut v).unwrap();
            v
        }

        fn s(k: &str) -> Value {
            Value::from(k)
        }

        fn sample_dt() -> Value {
            let vd = Value::Map(vec![
                (s("at"), Value::from(1u64)),
                (s("bs"), raw_str(&[0x80])),
            ]);
            let inner = Value::Map(vec![(
                s("gd"),
                Value::Map(vec![(raw_str(&[0xfd]), vd.clone())]),
            )]);
            Value::Map(vec![
                (s("gd"), Value::Map(vec![(raw_str(&[0xff]), vd.clone())])),
                (
                    s("itx"),
                    Value::Array(vec![Value::Map(vec![
                        (s("aca"), Value::from(1u64)),
                        (s("dt"), inner),
                    ])]),
                ),
                (
                    s("ld"),
                    Value::Map(vec![(
                        Value::from(1u64),
                        Value::Map(vec![(raw_str(&[0xfe]), vd)]),
                    )]),
                ),
                (s("lg"), Value::Array(vec![raw_str(&[0xfc])])),
            ])
        }

        fn stx_with(dt: Value) -> SignedTransaction {
            SignedTransaction {
                eval_delta: Some(dt),
                ..Default::default()
            }
        }

        fn get<'a>(v: &'a Value, k: &str) -> &'a Value {
            let Value::Map(m) = v else { panic!("map") };
            &m.iter().find(|(kk, _)| kk.as_str() == Some(k)).unwrap().1
        }

        fn map_of(v: &Value) -> &Vec<(Value, Value)> {
            let Value::Map(m) = v else { panic!("map") };
            m
        }

        /// Assert every non-UTF-8 position of `dt` is a msgpack `str`
        /// (`Value::String` with invalid UTF-8), never `Binary`.
        fn assert_str_typed(dt: &Value) {
            let is_raw_str = |v: &Value, b: u8| matches!(v, Value::String(s) if s.is_err() && s.as_bytes() == [b]);
            let gd = map_of(get(dt, "gd"));
            assert!(is_raw_str(&gd[0].0, 0xff), "gd key");
            assert!(is_raw_str(get(&gd[0].1, "bs"), 0x80), "gd bs");
            let ld = map_of(get(dt, "ld"));
            let l1 = map_of(&ld[0].1);
            assert!(is_raw_str(&l1[0].0, 0xfe), "ld key");
            let Value::Array(lg) = get(dt, "lg") else {
                panic!()
            };
            assert!(is_raw_str(&lg[0], 0xfc), "lg entry");
            let Value::Array(itx) = get(dt, "itx") else {
                panic!()
            };
            let igd = map_of(get(get(&itx[0], "dt"), "gd"));
            assert!(is_raw_str(&igd[0].0, 0xfd), "itx dt gd key");
        }

        /// A `dt` nested as deep as go accepts (124 inner levels) is re-typed
        /// at every level (issue #2539; a cap of 64 left the levels below it
        /// as `bin`, so a restored block re-encoded to other bytes than go's).
        #[test]
        fn retyping_reaches_every_level_go_decodes() {
            let mut dt = Value::Map(vec![(
                s("gd"),
                Value::Map(vec![(
                    raw_str(&[0xff]),
                    Value::Map(vec![(s("at"), Value::from(1u64))]),
                )]),
            )]);
            for _ in 0..124 {
                dt = Value::Map(vec![(
                    s("itx"),
                    Value::Array(vec![Value::Map(vec![(s("dt"), dt)])]),
                )]);
            }
            let bytes = rmp_serde::to_vec_named(&stx_with(dt.clone())).unwrap();
            let back: SignedTransaction = rmp_serde::from_slice(&bytes).unwrap();
            assert_eq!(back.eval_delta, Some(dt));
        }

        /// The serde form is lossless: str-typed non-UTF-8 content survives
        /// `to_vec_named` -> `from_slice` (the serialized form itself is bin
        /// and is documented as not wire-authoritative).
        #[test]
        fn rmp_serde_round_trip_restores_str_typing() {
            let stx = stx_with(sample_dt());
            let bytes = rmp_serde::to_vec_named(&stx).unwrap();
            let back: SignedTransaction = rmp_serde::from_slice(&bytes).unwrap();
            assert_eq!(back.eval_delta, stx.eval_delta);
            assert_str_typed(back.eval_delta.as_ref().unwrap());
        }

        #[test]
        fn legacy_bin_form_decodes_and_is_retyped() {
            // Old serde wrote the schema's str positions (keys, bs, lg) as
            // bin; structural keys stayed valid str.
            fn downgrade(v: &mut Value, schema_str: bool) {
                match v {
                    Value::String(x) if schema_str => *v = Value::Binary(x.as_bytes().to_vec()),
                    Value::Array(a) => a.iter_mut().for_each(|e| downgrade(e, schema_str)),
                    Value::Map(m) => m.iter_mut().for_each(|(k, x)| {
                        let structural = matches!(
                            k.as_str(),
                            Some("at" | "bs" | "gd" | "ld" | "lg" | "itx" | "dt" | "aca")
                        );
                        if !structural {
                            downgrade(k, true);
                        }
                        let is_bs = k.as_str() == Some("bs");
                        let is_lg = k.as_str() == Some("lg");
                        downgrade(x, schema_str || is_bs || is_lg);
                    }),
                    _ => {}
                }
            }
            let mut legacy = sample_dt();
            downgrade(&mut legacy, false);
            assert!(matches!(&map_of(get(&legacy, "gd"))[0].0, Value::Binary(_)));
            let bytes = rmp_serde::to_vec_named(&stx_with(legacy)).unwrap();
            let back: SignedTransaction = rmp_serde::from_slice(&bytes).unwrap();
            assert_eq!(back.eval_delta, Some(sample_dt()));
        }

        /// JSON is exactly the default `rmpv::Value` serialization (no lossy
        /// string collapse), and valid content round-trips unchanged. JSON
        /// object keys must be strings, so an eval delta with a non-string
        /// key (`sample_dt`'s `ld`, keyed by the integer account index as in
        /// go's msgpack) is simply not JSON-representable: serialization
        /// errors rather than coercing the key.
        #[test]
        fn json_is_unchanged_default_value_serialization() {
            let err = serde_json::to_value(stx_with(sample_dt())).unwrap_err();
            assert!(err.to_string().contains("key must be a string"), "{err}");
            assert!(serde_json::to_value(sample_dt()).is_err());

            let ok = stx_with(Value::Map(vec![
                (s("lg"), Value::Array(vec![s("hi")])),
                (s("gd"), Value::Map(vec![(s("k"), Value::from(1u64))])),
            ]));
            let json = serde_json::to_value(&ok).unwrap();
            assert_eq!(
                json["dt"],
                serde_json::to_value(ok.eval_delta.as_ref().unwrap()).unwrap()
            );
            let back: SignedTransaction =
                serde_json::from_str(&serde_json::to_string(&ok).unwrap()).unwrap();
            assert_eq!(back.eval_delta, ok.eval_delta);
        }

        /// 100-deep `itx` nesting still decodes (no error from the stack
        /// guard); the over-deep subtree is simply left as decoded.
        #[test]
        fn deep_nesting_decodes_without_error() {
            let mut dt = Value::Map(vec![(
                s("gd"),
                Value::Map(vec![(raw_str(&[0xff]), Value::Map(vec![]))]),
            )]);
            for _ in 0..100 {
                dt = Value::Map(vec![(
                    s("itx"),
                    Value::Array(vec![Value::Map(vec![(s("dt"), dt)])]),
                )]);
            }
            let mut copy = dt.clone();
            assert!(retype_eval_delta(&mut copy, 0).is_ok());
            let bytes = rmp_serde::to_vec_named(&stx_with(dt)).unwrap();
            let back: SignedTransaction = rmp_serde::from_slice(&bytes).unwrap();
            assert!(back.eval_delta.is_some());
        }
    }
}

fn serialize_box_ref_name<S: serde::Serializer>(
    v: &Option<ByteBuf>,
    s: S,
) -> Result<S::Ok, S::Error> {
    let bytes: &[u8] = v.as_ref().map(|b| b.as_slice()).unwrap_or(&[]);
    if s.is_human_readable() {
        s.serialize_str(&data_encoding::BASE64.encode(bytes))
    } else {
        s.serialize_bytes(bytes)
    }
}

fn deserialize_box_ref_name<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<ByteBuf>, D::Error> {
    if d.is_human_readable() {
        let s = String::deserialize(d)?;
        let bytes = data_encoding::BASE64
            .decode(s.as_bytes())
            .map_err(serde::de::Error::custom)?;
        Ok(if bytes.is_empty() {
            None
        } else {
            Some(ByteBuf::from(bytes))
        })
    } else {
        let buf = ByteBuf::deserialize(d)?;
        Ok(if buf.is_empty() { None } else { Some(buf) })
    }
}

impl BoxRef {
    /// Mirrors go-algorand's `BoxRef.Empty()`: `Name` is tested by length
    /// (v5.1, #6728), so an empty name is an absent one.
    pub fn is_empty(&self) -> bool {
        self.index == 0 && self.name.as_ref().is_none_or(|n| n.is_empty())
    }
}

// ── Heartbeat types ────────────────────────────────────────────

/// Heartbeat proof (crypto.HeartbeatProof in Go).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HeartbeatProof {
    /// Ed25519 signature ([64]byte).
    #[serde(
        rename = "s",
        default = "zeros_64",
        skip_serializing_if = "is_zero_64",
        with = "serde_bytes_64"
    )]
    pub sig: [u8; 64],

    /// Ephemeral public key ([32]byte).
    #[serde(
        rename = "p",
        default,
        skip_serializing_if = "is_zero_32",
        with = "serde_bytes_32"
    )]
    pub pk: [u8; 32],

    /// Second ephemeral public key ([32]byte).
    #[serde(
        rename = "p2",
        default,
        skip_serializing_if = "is_zero_32",
        with = "serde_bytes_32"
    )]
    pub pk2: [u8; 32],

    /// PK1 signature ([64]byte).
    #[serde(
        rename = "p1s",
        default = "zeros_64",
        skip_serializing_if = "is_zero_64",
        with = "serde_bytes_64"
    )]
    pub pk1_sig: [u8; 64],

    /// PK2 signature ([64]byte).
    #[serde(
        rename = "p2s",
        default = "zeros_64",
        skip_serializing_if = "is_zero_64",
        with = "serde_bytes_64"
    )]
    pub pk2_sig: [u8; 64],
}

impl Default for HeartbeatProof {
    fn default() -> Self {
        Self {
            sig: [0u8; 64],
            pk: [0u8; 32],
            pk2: [0u8; 32],
            pk1_sig: [0u8; 64],
            pk2_sig: [0u8; 64],
        }
    }
}

/// Heartbeat transaction fields.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HeartbeatTxnFields {
    /// Heartbeat address ([32]byte).
    #[serde(rename = "a", default, skip_serializing_if = "Address::is_zero")]
    pub address: Address,

    /// Heartbeat proof.
    #[serde(rename = "prf", default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<HeartbeatProof>,

    /// Seed ([32]byte).
    #[serde(
        rename = "sd",
        default,
        skip_serializing_if = "is_zero_32",
        with = "serde_bytes_32"
    )]
    pub seed: [u8; 32],

    /// Vote ID ([32]byte).
    #[serde(
        rename = "vid",
        default,
        skip_serializing_if = "is_zero_32",
        with = "serde_bytes_32"
    )]
    pub vote_id: [u8; 32],

    /// Key dilution.
    #[serde(rename = "kd", default, skip_serializing_if = "is_zero_u64")]
    pub key_dilution: u64,

    /// Requests the challenge fee discount: when set, the required fee is
    /// reduced by one min fee. It is optional even for a challenged account
    /// (an account willing to pay the normal fee can leave it off), so it is
    /// a request, not an assertion — apply verifies the account is actually
    /// under challenge before granting it. Only meaningful once transaction
    /// size pricing is enabled (`ConsensusParams::txn_size_pricing_enabled`);
    /// before then, the discount is inferred from an underpaid singleton
    /// heartbeat instead, and this field must not be set (Go:
    /// `HeartbeatTxnFields.HbChallengeDiscount`, `data/transactions/heartbeat.go`, v42+).
    #[serde(rename = "c", default, skip_serializing_if = "is_false")]
    pub hb_challenge_discount: bool,
}

// ── State Proof types ──────────────────────────────────────────

/// Hash factory (crypto.HashFactory in Go).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HashFactory {
    /// Hash type (uint16 in Go).
    #[serde(rename = "t", default, skip_serializing_if = "is_zero_u16")]
    pub hash_type: u16,
}

/// Merkle array proof (merklearray.Proof in Go).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MerkleProof {
    /// Proof path -- array of generic digests ([]byte each, variable length).
    #[serde(rename = "pth", default, skip_serializing_if = "Option::is_none")]
    pub path: Option<Vec<Option<ByteBuf>>>,

    /// Hash factory.
    #[serde(rename = "hsh", default, skip_serializing_if = "Option::is_none")]
    pub hash_factory: Option<HashFactory>,

    /// Tree depth.
    #[serde(rename = "td", default, skip_serializing_if = "is_zero_u8")]
    pub tree_depth: u8,
}

/// Falcon verifier (crypto.FalconVerifier in Go).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FalconVerifier {
    /// Falcon public key ([1793]byte in Go, kept as variable-length bytes).
    #[serde(rename = "k", default, skip_serializing_if = "is_empty_bytes")]
    pub public_key: ByteBuf,
}

/// Merkle signature (merklesignature.Signature in Go).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MerkleSignature {
    /// Falcon signature (variable length).
    #[serde(rename = "sig", default, skip_serializing_if = "is_empty_bytes")]
    pub signature: ByteBuf,

    /// Vector commitment index.
    #[serde(rename = "idx", default, skip_serializing_if = "is_zero_u64")]
    pub vector_commitment_index: u64,

    /// Single leaf proof.
    #[serde(rename = "prf", default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<MerkleProof>,

    /// Falcon verifying key.
    #[serde(rename = "vkey", default, skip_serializing_if = "Option::is_none")]
    pub verifying_key: Option<FalconVerifier>,
}

/// Signature slot commit (stateproof.sigslotCommit in Go).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SigSlotCommit {
    /// Merkle signature.
    #[serde(rename = "s", default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<MerkleSignature>,

    /// L value.
    #[serde(rename = "l", default, skip_serializing_if = "is_zero_u64")]
    pub l: u64,
}

/// Merkle signature verifier (merklesignature.Verifier in Go).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MerkleSignatureVerifier {
    /// Commitment (merklesignature.Commitment = [64]byte in Go).
    #[serde(
        rename = "cmt",
        default = "zeros_64",
        skip_serializing_if = "is_zero_64",
        with = "serde_bytes_64"
    )]
    pub commitment: [u8; 64],

    /// Key lifetime.
    #[serde(rename = "lf", default, skip_serializing_if = "is_zero_u64")]
    pub key_lifetime: u64,
}

impl Default for MerkleSignatureVerifier {
    fn default() -> Self {
        Self {
            commitment: [0u8; 64],
            key_lifetime: 0,
        }
    }
}

/// State proof participant (basics.Participant in Go).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Participant {
    /// Verifier.
    #[serde(rename = "p", default, skip_serializing_if = "Option::is_none")]
    pub pk: Option<MerkleSignatureVerifier>,

    /// Weight.
    #[serde(rename = "w", default, skip_serializing_if = "is_zero_u64")]
    pub weight: u64,
}

/// State proof reveal (stateproof.Reveal in Go).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Reveal {
    /// Signature slot.
    #[serde(rename = "s", default, skip_serializing_if = "Option::is_none")]
    pub sig_slot: Option<SigSlotCommit>,

    /// Participant.
    #[serde(rename = "p", default, skip_serializing_if = "Option::is_none")]
    pub part: Option<Participant>,
}

/// State proof body (stateproof.StateProof in Go).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StateProofBody {
    /// Signature commitment (GenericDigest = []byte, variable length).
    #[serde(rename = "c", default, skip_serializing_if = "is_empty_bytes")]
    pub sig_commit: ByteBuf,

    /// Signed weight.
    #[serde(rename = "w", default, skip_serializing_if = "is_zero_u64")]
    pub signed_weight: u64,

    /// Signature proofs.
    #[serde(rename = "S", default, skip_serializing_if = "Option::is_none")]
    pub sig_proofs: Option<MerkleProof>,

    /// Participant proofs.
    #[serde(rename = "P", default, skip_serializing_if = "Option::is_none")]
    pub part_proofs: Option<MerkleProof>,

    /// Merkle signature salt version.
    #[serde(rename = "v", default, skip_serializing_if = "is_zero_u8")]
    pub merkle_signature_salt_version: u8,

    /// Reveals (map from uint64 position to Reveal).
    #[serde(rename = "r", default, skip_serializing_if = "Option::is_none")]
    pub reveals: Option<std::collections::BTreeMap<u64, Reveal>>,

    /// Positions to reveal.
    #[serde(rename = "pr", default, skip_serializing_if = "Option::is_none")]
    pub positions_to_reveal: Option<Vec<u64>>,
}

/// State proof message (stateproofmsg.Message in Go).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StateProofMessage {
    /// Block headers commitment (GenericDigest = []byte, variable length).
    #[serde(rename = "b", default, skip_serializing_if = "is_empty_bytes")]
    pub block_headers_commitment: ByteBuf,

    /// Voters commitment (GenericDigest = []byte, variable length).
    #[serde(rename = "v", default, skip_serializing_if = "is_empty_bytes")]
    pub voters_commitment: ByteBuf,

    /// Ln proven weight.
    #[serde(rename = "P", default, skip_serializing_if = "is_zero_u64")]
    pub ln_proven_weight: u64,

    /// First attested round.
    #[serde(rename = "f", default, skip_serializing_if = "is_zero_u64")]
    pub first_attested_round: u64,

    /// Last attested round.
    #[serde(rename = "l", default, skip_serializing_if = "is_zero_u64")]
    pub last_attested_round: u64,
}

// ── Access / Resource Reference types (V41+) ───────────────────

/// Holding reference (index-based, within Access list).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct HoldingRef {
    /// Address index (0=Sender, n-1=1-based index into Access list).
    #[serde(rename = "d", default, skip_serializing_if = "is_zero_u64")]
    pub address: u64,

    /// Asset index (n-1=1-based index into Access list).
    #[serde(rename = "s", default, skip_serializing_if = "is_zero_u64")]
    pub asset: u64,
}

impl HoldingRef {
    /// Mirrors go-algorand's `HoldingRef.Empty()`.
    pub fn is_empty(&self) -> bool {
        self.address == 0 && self.asset == 0
    }
}

/// Locals reference (index-based, within Access list).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LocalsRef {
    /// Address index (0=Sender, n-1=1-based index into Access list).
    #[serde(rename = "d", default, skip_serializing_if = "is_zero_u64")]
    pub address: u64,

    /// App index (0=ApplicationID, n-1=1-based index into Access list).
    #[serde(rename = "p", default, skip_serializing_if = "is_zero_u64")]
    pub app: u64,
}

impl LocalsRef {
    /// Mirrors go-algorand's `LocalsRef.Empty()`.
    pub fn is_empty(&self) -> bool {
        self.address == 0 && self.app == 0
    }
}

/// Unified resource reference (V41+ Access list entry).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ResourceRef {
    /// Direct address reference.
    #[serde(rename = "d", default, skip_serializing_if = "Address::is_zero")]
    pub address: Address,

    /// Direct asset reference.
    #[serde(rename = "s", default, skip_serializing_if = "is_zero_u64")]
    pub asset: u64,

    /// Direct app reference.
    #[serde(rename = "p", default, skip_serializing_if = "is_zero_u64")]
    pub app: u64,

    /// Holding reference.
    #[serde(rename = "h", default, skip_serializing_if = "Option::is_none")]
    pub holding: Option<HoldingRef>,

    /// Locals reference.
    #[serde(rename = "l", default, skip_serializing_if = "Option::is_none")]
    pub locals: Option<LocalsRef>,

    /// Box reference.
    #[serde(rename = "b", default, skip_serializing_if = "Option::is_none")]
    pub box_ref: Option<BoxRef>,
}

impl ResourceRef {
    /// Mirrors go-algorand's `ResourceRef.Empty()`. An empty `ResourceRef` is
    /// allowed in `tx.Access` — it asks for a box-quota bump without naming
    /// any specific resource.
    pub fn is_empty(&self) -> bool {
        self.address.is_zero()
            && self.asset == 0
            && self.app == 0
            && self.holding.as_ref().is_none_or(|h| h.is_empty())
            && self.locals.as_ref().is_none_or(|l| l.is_empty())
            && self.box_ref.as_ref().is_none_or(|b| b.is_empty())
    }
}

// ════════════════════════════════════════════════════════════════
// Standalone msgpack decoders (rmp-based, no serde overhead)
// ════════════════════════════════════════════════════════════════

use crate::rmp_decode;

/// Type alias for decoder methods to avoid shadowing serde's Result usage.
type DecodeResult<T> = algo_error::Result<T>;

/// The public `decode_from_reader` of a type with a `decode_into`: one
/// [`rmp_decode::DecodeSession`] around a decode into the zero value.
macro_rules! decode_via_into {
    () => {
        /// Decode from a msgpack map using raw rmp.
        pub fn decode_from_reader(rd: &mut &[u8]) -> DecodeResult<Self> {
            let _session = rmp_decode::decode_session();
            let mut s = Self::default();
            Self::decode_into(rd, &mut s)?;
            Ok(s)
        }

        /// Decode from msgpack bytes.
        pub fn decode_from_bytes(data: &[u8]) -> DecodeResult<Self> {
            let mut rd = data;
            Self::decode_from_reader(&mut rd)
        }
    };
}

impl StateSchema {
    decode_via_into!();

    /// Decode into an already decoded value, as go's generated `UnmarshalMsg`
    /// does (issue #2424, see [`rmp_decode::struct_keys`]).
    pub(crate) fn decode_into(rd: &mut &[u8], s: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, s, "basics.StateSchema")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"nui" => s.num_uint = rmp_decode::read_u64(rd)?,
                b"nbs" => s.num_byte_slice = rmp_decode::read_u64(rd)?,
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        Ok(())
    }
}

impl BoxRef {
    decode_via_into!();

    pub(crate) fn decode_into(rd: &mut &[u8], s: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, s, "transactions.BoxRef")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"i" => s.index = rmp_decode::read_u64(rd)?,
                b"n" => {
                    rmp_decode::check_go_bytes_bound(
                        rd,
                        rmp_decode::bounds::MAX_BYTES_KEY_VALUE_LEN.get(),
                    )?;
                    s.name =
                        rmp_decode::read_optional(rd, rmp_decode::read_bytes_as_bytebuf_go_compat)?
                }
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        Ok(())
    }
}

impl AssetParams {
    decode_via_into!();

    pub(crate) fn decode_into(rd: &mut &[u8], s: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, s, "basics.AssetParams")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"t" => s.total = rmp_decode::read_u64(rd)?,
                b"dc" => s.decimals = rmp_decode::read_u32(rd)?,
                b"df" => s.default_frozen = rmp_decode::read_bool(rd)?,
                // Issue #1608: raw bytes, not `read_string` -- go's
                // `string`-typed unit_name/asset_name/url are not
                // UTF-8-validated on the wire.
                b"un" => {
                    s.unit_name = rmp_decode::read_bounded_str_bytes(
                        rd,
                        rmp_decode::bounds::MAX_ASSET_UNIT_NAME_BYTES.get(),
                    )?
                }
                b"an" => {
                    s.asset_name = rmp_decode::read_bounded_str_bytes(
                        rd,
                        rmp_decode::bounds::MAX_ASSET_NAME_BYTES.get(),
                    )?
                }
                b"au" => {
                    s.url = rmp_decode::read_bounded_str_bytes(
                        rd,
                        rmp_decode::bounds::MAX_ASSET_URL_BYTES.get(),
                    )?
                }
                b"am" => rmp_decode::read_fixed_into_opt(rd, &mut s.metadata_hash)?,
                b"m" => rmp_decode::read_address_into_opt(rd, &mut s.manager)?,
                b"r" => rmp_decode::read_address_into_opt(rd, &mut s.reserve)?,
                b"f" => rmp_decode::read_address_into_opt(rd, &mut s.freeze)?,
                b"c" => rmp_decode::read_address_into_opt(rd, &mut s.clawback)?,
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        Ok(())
    }
}

impl MultisigSubsig {
    decode_via_into!();

    pub(crate) fn decode_into(rd: &mut &[u8], s: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, s, "transactions.MultisigSubsig")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"pk" => rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut s.public_key)?,
                b"s" => rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut s.signature)?,
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        Ok(())
    }
}

impl MultisigSig {
    /// Go: `MultisigSig.Blank()` -- version 0, threshold 0, no subsigs.
    pub fn blank(&self) -> bool {
        self.version == 0 && self.threshold == 0 && self.subsigs.is_empty()
    }

    decode_via_into!();

    pub(crate) fn decode_into(rd: &mut &[u8], s: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, s, "transactions.MultisigSig")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"v" => s.version = rmp_decode::read_u8_val(rd)?,
                b"thr" => s.threshold = rmp_decode::read_u8_val(rd)?,
                // go bounds `subsig` by `maxMultisig` (255) before reading it.
                b"subsig" => {
                    rmp_decode::read_slice_into(
                        rd,
                        &mut s.subsigs,
                        rmp_decode::MAX_MULTISIG,
                        MultisigSubsig::default,
                        MultisigSubsig::decode_into,
                    )?;
                }
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        // go-algorand v4.7.2-stable marks Version/Threshold/Subsigs `codec:",required"`:
        // the generated decoder rejects the field's zero value regardless of key presence
        // on the wire, so check the decoded value rather than an on-key-seen flag.
        if rmp_decode::required_fields_checked() && s.version == 0 {
            return Err(algo_error::AlgoError::Codec {
                source: "missing required field 'v'".into(),
                context: "rmp_decode".into(),
            });
        }
        if rmp_decode::required_fields_checked() && s.threshold == 0 {
            return Err(algo_error::AlgoError::Codec {
                source: "missing required field 'thr'".into(),
                context: "rmp_decode".into(),
            });
        }
        if rmp_decode::required_fields_checked() && s.subsigs.is_empty() {
            return Err(algo_error::AlgoError::Codec {
                source: "missing required field 'subsig'".into(),
                context: "rmp_decode".into(),
            });
        }
        Ok(())
    }
}

/// One `LogicSig.Args` element: go bounds it by `MaxLogicSigArgSize` before
/// reading it, and keeps a `nil` element nil like [`read_bytes_elem_into`].
fn read_lsig_arg(rd: &mut &[u8], e: &mut Option<ByteBuf>) -> DecodeResult<()> {
    rmp_decode::check_go_bytes_bound(rd, rmp_decode::MAX_LOGIC_SIG_ARG_SIZE)?;
    read_bytes_elem_into(rd, e)
}

impl LogicSig {
    /// Go: `LogicSig.Blank()` (`data/transactions/logicsig.go`) --
    /// `len(Logic) == 0 && len(Args) == 0 && Sig.Blank() && Msig.Blank() &&
    /// LMsig.Blank() && PQsig.Blank()`.
    pub fn is_blank(&self) -> bool {
        self.logic.is_empty()
            && self.args.as_ref().is_none_or(|a| a.is_empty())
            && is_zero_64(&self.sig)
            && self.msig.as_ref().is_none_or(|m| m.blank())
            && self.lmsig.as_ref().is_none_or(|m| m.blank())
            && self.pqsig.as_ref().is_none_or(|p| p.blank())
    }

    /// Go: `LogicSig.HasProgram()` -- `len(Logic) != 0`.
    pub fn has_program(&self) -> bool {
        !self.logic.is_empty()
    }

    /// The arguments as go's program and size checks see them: a nil element
    /// (`None`) is a zero-length `[]byte`.
    pub fn arg_bytes(&self) -> impl Iterator<Item = &[u8]> {
        self.args
            .iter()
            .flatten()
            .map(|a| a.as_ref().map_or(&[][..], |a| a.as_slice()))
    }

    decode_via_into!();

    /// Decode a LogicSig. Like go's `LogicSig.UnmarshalMsgWithState`, `l` is
    /// NOT a required field: an orphan LogicSig (no program) decodes cleanly
    /// and is rejected later by `logicSigGroupSizeCheck` /
    /// `LogicSig.Logic empty` (issue #2041).
    pub(crate) fn decode_into(rd: &mut &[u8], s: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, s, "transactions.LogicSig")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                // The allocation bounds are go's (`allocbound` tags of
                // `transactions.LogicSig`): a record over one never decodes (#2390).
                b"l" => {
                    rmp_decode::check_go_bytes_bound(
                        rd,
                        rmp_decode::bounds::MAX_LOGIC_SIG_MAX_SIZE.get(),
                    )?;
                    s.logic = rmp_decode::read_bytes_as_bytebuf_go_compat(rd)?;
                }
                b"sig" => rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut s.sig)?,
                // go's `Msig` is a `MultisigSig` value whose `v`/`thr`/`subsig` are
                // required: `nil` is its zero value and fails, it is not "absent" (#2390).
                b"msig" => {
                    rmp_decode::read_struct_into_opt(rd, &mut s.msig, MultisigSig::decode_into)?
                }
                b"arg" => rmp_decode::read_slice_into_opt(
                    rd,
                    &mut s.args,
                    rmp_decode::EVAL_MAX_ARGS,
                    || None,
                    read_lsig_arg,
                )?,
                // As `msig`: a `nil` `lmsig` fails the required checks (#2390).
                b"lmsig" => {
                    rmp_decode::read_struct_into_opt(rd, &mut s.lmsig, MultisigSig::decode_into)?
                }
                b"pqsig" => rmp_decode::read_struct_into_opt(
                    rd,
                    &mut s.pqsig,
                    crate::pq::SaltedKeySig::decode_into,
                )?,
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        Ok(())
    }
}

impl HeartbeatProof {
    decode_via_into!();

    pub(crate) fn decode_into(rd: &mut &[u8], s: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, s, "crypto.HeartbeatProof")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"s" => rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut s.sig)?,
                b"p" => rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut s.pk)?,
                b"p2" => rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut s.pk2)?,
                b"p1s" => rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut s.pk1_sig)?,
                b"p2s" => rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut s.pk2_sig)?,
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        Ok(())
    }
}

impl HeartbeatTxnFields {
    decode_via_into!();

    pub(crate) fn decode_into(rd: &mut &[u8], s: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, s, "transactions.HeartbeatTxnFields")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"a" => rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut s.address.0)?,
                b"prf" => {
                    rmp_decode::read_struct_into_opt(rd, &mut s.proof, HeartbeatProof::decode_into)?
                }
                b"sd" => rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut s.seed)?,
                b"vid" => rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut s.vote_id)?,
                b"kd" => s.key_dilution = rmp_decode::read_u64(rd)?,
                b"c" => s.hb_challenge_discount = rmp_decode::read_bool(rd)?,
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        Ok(())
    }
}

impl HashFactory {
    decode_via_into!();

    pub(crate) fn decode_into(rd: &mut &[u8], s: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, s, "crypto.HashFactory")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"t" => s.hash_type = rmp_decode::read_u16(rd)?,
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        // go: `HashFactory.Validate`, run by the generated decoder
        // (`msgp:postunmarshalcheck`), `protocol.ErrInvalidObject`.
        const MAX_HASH_TYPE: u16 = 4;
        if rmp_decode::required_fields_checked() && s.hash_type >= MAX_HASH_TYPE {
            return Err(algo_error::AlgoError::Codec {
                source: "unmarshalled object is invalid".into(),
                context: "rmp_decode".into(),
            });
        }
        Ok(())
    }
}

/// Element reader for go `[][]byte` / `[]GenericDigest` lists.
///
/// go's `msgp.ReadBytesBytes` keeps a `nil` element a nil slice (`None`),
/// which `msgp.AppendBytes` re-encodes as `nil`; a `bin` / `str` of length 0
/// is a non-nil empty slice, re-encoded as `bin` 0. The two encode
/// differently, so mapping one to the other changes TxIDs / group IDs /
/// payset commitments (issue #2430).
fn read_bytes_elem_into(rd: &mut &[u8], e: &mut Option<ByteBuf>) -> DecodeResult<()> {
    *e = if rmp_decode::try_read_nil(rd) {
        None
    } else {
        Some(rmp_decode::read_bytes_as_bytebuf_go_compat(rd)?)
    };
    Ok(())
}

/// [`read_bytes_elem_into`] for a `crypto.GenericDigest` element (a proof's
/// `pth`), bounded by `MaxHashDigestSize`.
fn read_digest_elem_into(rd: &mut &[u8], e: &mut Option<ByteBuf>) -> DecodeResult<()> {
    *e = if rmp_decode::try_read_nil(rd) {
        None
    } else {
        Some(rmp_decode::read_bounded_bytebuf(
            rd,
            rmp_decode::MAX_HASH_DIGEST_SIZE,
        )?)
    };
    Ok(())
}

/// go `crypto.FalconPublicKey` is `[FalconPublicKeySize]byte`
/// (`crypto/falconWrapper.go`), read with `ReadExactBytes`: any encoded
/// length is padded/truncated to this size, and an all-zero key is the zero
/// value (omitted on encode, i.e. an empty `ByteBuf` here). A repeated key
/// keeps the bytes past a shorter value, like every `[N]byte`.
const FALCON_PUBLIC_KEY_SIZE: usize = 1793;

fn read_falcon_public_key_into(rd: &mut &[u8], key: &mut ByteBuf) -> DecodeResult<()> {
    let mut k = [0u8; FALCON_PUBLIC_KEY_SIZE];
    if key.len() == FALCON_PUBLIC_KEY_SIZE {
        k.copy_from_slice(key);
    }
    rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut k)?;
    *key = if k.iter().all(|&b| b == 0) {
        ByteBuf::new()
    } else {
        ByteBuf::from(k.to_vec())
    };
    Ok(())
}

impl MerkleProof {
    decode_via_into!();

    pub(crate) fn decode_into(rd: &mut &[u8], s: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, s, "merklearray.Proof")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"pth" => rmp_decode::read_slice_into_opt(
                    rd,
                    &mut s.path,
                    rmp_decode::MAX_PROOF_PATH_LEN,
                    || None,
                    read_digest_elem_into,
                )?,
                b"hsh" => rmp_decode::read_struct_into_opt(
                    rd,
                    &mut s.hash_factory,
                    HashFactory::decode_into,
                )?,
                b"td" => s.tree_depth = rmp_decode::read_u8_val(rd)?,
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        Ok(())
    }
}

impl FalconVerifier {
    decode_via_into!();

    pub(crate) fn decode_into(rd: &mut &[u8], s: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, s, "crypto.Falcon1024Verifier")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"k" => read_falcon_public_key_into(rd, &mut s.public_key)?,
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        Ok(())
    }
}

/// The error of a zero `codec:",required"` field, where the readers enforce
/// those ([`rmp_decode::required_fields_checked`]).
fn missing_required(key: &str) -> DecodeResult<()> {
    if !rmp_decode::required_fields_checked() {
        return Ok(());
    }
    Err(algo_error::AlgoError::Codec {
        source: format!("missing required field '{key}'").into(),
        context: "rmp_decode".into(),
    })
}

impl MerkleSignature {
    decode_via_into!();

    pub(crate) fn decode_into(rd: &mut &[u8], s: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, s, "merklesignature.Signature")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"sig" => {
                    s.signature =
                        rmp_decode::read_bounded_bytebuf(rd, rmp_decode::FALCON_MAX_SIGNATURE_SIZE)?
                }
                b"idx" => s.vector_commitment_index = rmp_decode::read_u64(rd)?,
                b"prf" => {
                    rmp_decode::read_struct_into_opt(rd, &mut s.proof, MerkleProof::decode_into)?
                }
                b"vkey" => rmp_decode::read_struct_into_opt(
                    rd,
                    &mut s.verifying_key,
                    FalconVerifier::decode_into,
                )?,
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        // go v5.1.2 `codec:"vkey,required"` (#2801): the decoded value must not
        // be zero, whether or not the key was on the wire.
        if s.verifying_key
            .as_ref()
            .is_none_or(|k| k.public_key.iter().all(|&b| b == 0))
        {
            missing_required("vkey")?;
        }
        Ok(())
    }
}

impl SigSlotCommit {
    decode_via_into!();

    pub(crate) fn decode_into(rd: &mut &[u8], s: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, s, "stateproof.sigslotCommit")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"s" => {
                    rmp_decode::read_struct_into_opt(rd, &mut s.sig, MerkleSignature::decode_into)?
                }
                b"l" => s.l = rmp_decode::read_u64(rd)?,
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        // go v5.1.2 `codec:"s,required"` (#2801). A decoded signature has a
        // verifying key, so it is zero only when absent (or nil).
        if s.sig.is_none() {
            missing_required("s")?;
        }
        Ok(())
    }
}

impl MerkleSignatureVerifier {
    decode_via_into!();

    /// Decode into an already populated verifier: go's generated decoder
    /// keeps the fields a repeated key's map does not mention (issue #2397,
    /// a duplicated `p` carrying `{}`), a map-header nil zeroes it.
    pub(crate) fn decode_into(rd: &mut &[u8], s: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, s, "merklesignature.Verifier")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"cmt" => rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut s.commitment)?,
                b"lf" => s.key_lifetime = rmp_decode::read_u64(rd)?,
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        Ok(())
    }
}

impl Participant {
    decode_via_into!();

    /// Decode into an already populated participant (see
    /// [`MerkleSignatureVerifier::decode_into`]); the `required` check runs on
    /// the merged result, like go's.
    pub(crate) fn decode_into(rd: &mut &[u8], s: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, s, "basics.Participant")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"p" => rmp_decode::read_struct_into_opt(
                    rd,
                    &mut s.pk,
                    MerkleSignatureVerifier::decode_into,
                )?,
                b"w" => s.weight = rmp_decode::read_u64(rd)?,
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        // go-algorand v4.7.2-stable marks `basics.Participant.PK` `codec:",required"`: the
        // generated decoder rejects `PK.MsgIsZero()` regardless of key presence on the wire,
        // so also reject an explicit-but-all-zero verifier, not just an absent "p" key.
        if rmp_decode::required_fields_checked()
            && s.pk
                .as_ref()
                .is_none_or(|pk| *pk == MerkleSignatureVerifier::default())
        {
            return Err(algo_error::AlgoError::Codec {
                source: "missing required field 'p'".into(),
                context: "rmp_decode".into(),
            });
        }
        Ok(())
    }
}

impl Reveal {
    decode_via_into!();

    pub(crate) fn decode_into(rd: &mut &[u8], s: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, s, "stateproof.Reveal")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"s" => rmp_decode::read_struct_into_opt(
                    rd,
                    &mut s.sig_slot,
                    SigSlotCommit::decode_into,
                )?,
                // a repeated `p` merges into the populated participant like
                // go's decoder (issue #2397)
                b"p" => {
                    rmp_decode::read_struct_into_opt(rd, &mut s.part, Participant::decode_into)?
                }
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        // go v5.1.2 `codec:"s,required"` (#2801), checked before `p`. A decoded
        // slot has a signature (see `SigSlotCommit`).
        if s.sig_slot.is_none() {
            missing_required("s")?;
        }
        // go-algorand v4.7.2-stable marks `stateproof.Reveal.Part` `codec:",required"`. The
        // "PK present but zero" sub-case is already caught above by Participant's own
        // required-PK check.
        if rmp_decode::required_fields_checked() && s.part.is_none() {
            return Err(algo_error::AlgoError::Codec {
                source: "missing required field 'p'".into(),
                context: "rmp_decode".into(),
            });
        }
        Ok(())
    }
}

impl StateProofBody {
    decode_via_into!();

    pub(crate) fn decode_into(rd: &mut &[u8], s: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, s, "stateproof.StateProof")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"c" => {
                    s.sig_commit =
                        rmp_decode::read_bounded_bytebuf(rd, rmp_decode::MAX_HASH_DIGEST_SIZE)?
                }
                b"w" => s.signed_weight = rmp_decode::read_u64(rd)?,
                b"S" => rmp_decode::read_struct_into_opt(
                    rd,
                    &mut s.sig_proofs,
                    MerkleProof::decode_into,
                )?,
                b"P" => rmp_decode::read_struct_into_opt(
                    rd,
                    &mut s.part_proofs,
                    MerkleProof::decode_into,
                )?,
                b"v" => s.merkle_signature_salt_version = rmp_decode::read_u8_val(rd)?,
                // msgp: a map is reused, a repeated `r` adds entries, each
                // value fresh; go-codec decodes a repeated entry into the
                // existing one (see `Reveal::decode_into_map_entry`)
                b"r" if rmp_decode::reflect_mode() => read_reveals_reflect(rd, &mut s.reveals)?,
                b"r" => rmp_decode::read_u64_map_into(
                    rd,
                    &mut s.reveals,
                    rmp_decode::MAX_REVEALS,
                    |rd| {
                        let mut r = Reveal::default();
                        Reveal::decode_into(rd, &mut r)?;
                        Ok(r)
                    },
                )?,
                b"pr" => rmp_decode::read_slice_into_opt(
                    rd,
                    &mut s.positions_to_reveal,
                    rmp_decode::MAX_REVEALS,
                    || 0,
                    |rd, e| {
                        *e = rmp_decode::read_u64(rd)?;
                        Ok(())
                    },
                )?,
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        Ok(())
    }
}

// ── go-codec (`protocol.DecodeReflect`) map entries (issue #2424) ──────
//
// go-codec decodes a repeated key of a `map[uint64]Reveal` INTO the entry
// already there, which reflection sees as an unaddressable value: it can
// still write integers (and copy into an existing `[]byte`), but any `nil`,
// any `[N]byte` and any slice it would have to grow fail the whole decode.
// Read from go's go-codec decoder with the strict-decode oracle; only a body
// go reads with `protocol.DecodeReflect` (`go_codec_reflect`: the simulate
// request, #2555) decodes this way. go v5.1.1's tx-sync response is generated
// msgp (`protocol.Decode`, rpcs/httpTxSync.go) and has no such path (#2609).

/// go-codec's error for a value it cannot set.
fn unaddressable() -> algo_error::AlgoError {
    algo_error::AlgoError::Codec {
        source: "reflect: reflect.Value.Set using unaddressable value".into(),
        context: "rmp_decode".into(),
    }
}

/// The keys of a struct inside an unaddressable map entry (a map, or go-codec's
/// positional array form, issue #2426): `nil` cannot be set.
fn unaddr_struct_keys(
    rd: &mut &[u8],
    go_type: &'static str,
) -> DecodeResult<rmp_decode::StructKeys> {
    if rmp_decode::is_nil(rd) {
        return Err(unaddressable());
    }
    rmp_decode::struct_keys(rd, &mut (), go_type)
}

/// An integer inside an unaddressable map entry (`nil` cannot be set).
fn unaddr_u64(rd: &mut &[u8]) -> DecodeResult<u64> {
    if rmp_decode::is_nil(rd) {
        return Err(unaddressable());
    }
    rmp_decode::read_u64(rd)
}

/// A `[]byte` inside an unaddressable map entry: the decoded bytes are
/// copied over the existing slice's prefix, its length unchanged.
fn unaddr_bytes(rd: &mut &[u8], dst: &mut ByteBuf) -> DecodeResult<()> {
    if rmp_decode::is_nil(rd) {
        return Err(unaddressable());
    }
    let b = rmp_decode::read_bytes_go_compat(rd)?;
    let n = b.len().min(dst.len());
    dst[..n].copy_from_slice(&b[..n]);
    Ok(())
}

/// A `[N]byte` inside an unaddressable map entry: go-codec cannot slice it.
fn unaddr_array(rd: &mut &[u8]) -> algo_error::AlgoError {
    if rmp_decode::is_nil(rd) {
        unaddressable()
    } else {
        algo_error::AlgoError::Codec {
            source: "reflect.Value.Slice: slice of unaddressable array".into(),
            context: "rmp_decode".into(),
        }
    }
}

/// The `map[uint64]Reveal` of a state proof, decoded the way go-codec does.
fn read_reveals_reflect(
    rd: &mut &[u8],
    slot: &mut Option<std::collections::BTreeMap<u64, Reveal>>,
) -> DecodeResult<()> {
    if rmp_decode::try_read_nil(rd) {
        *slot = None;
        return Ok(());
    }
    let n = rmp_decode::read_map_len(rd)?;
    let map = slot.get_or_insert_with(std::collections::BTreeMap::new);
    for _ in 0..n {
        let key = rmp_decode::read_u64(rd)?;
        match map.get_mut(&key) {
            // a nil entry is stored as the zero value
            Some(r) if rmp_decode::try_read_nil(rd) => *r = Reveal::default(),
            Some(r) => Reveal::decode_into_map_entry(rd, r)?,
            None => {
                let mut r = Reveal::default();
                Reveal::decode_into(rd, &mut r)?;
                map.insert(key, r);
            }
        }
    }
    Ok(())
}

impl Reveal {
    /// go-codec's decode of a repeated `Reveals` entry into the existing
    /// (unaddressable) one; see the section comment.
    fn decode_into_map_entry(rd: &mut &[u8], r: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, &mut (), "stateproof.Reveal")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"s" => {
                    let slot = r.sig_slot.get_or_insert_with(SigSlotCommit::default);
                    let mut keys = unaddr_struct_keys(rd, "stateproof.sigslotCommit")?;
                    while let Some(key) = keys.next(rd)? {
                        match key {
                            b"s" => {
                                let sig = slot.sig.get_or_insert_with(MerkleSignature::default);
                                merkle_signature_into_map_entry(rd, sig)?;
                            }
                            b"l" => slot.l = unaddr_u64(rd)?,
                            other => rmp_decode::unknown_key(rd, other)?,
                        }
                    }
                }
                b"p" => {
                    let part = r.part.get_or_insert_with(Participant::default);
                    let mut keys = unaddr_struct_keys(rd, "basics.Participant")?;
                    while let Some(key) = keys.next(rd)? {
                        match key {
                            b"p" => {
                                let pk =
                                    part.pk.get_or_insert_with(MerkleSignatureVerifier::default);
                                let mut keys = unaddr_struct_keys(rd, "merklesignature.Verifier")?;
                                while let Some(key) = keys.next(rd)? {
                                    match key {
                                        b"cmt" => return Err(unaddr_array(rd)),
                                        b"lf" => pk.key_lifetime = unaddr_u64(rd)?,
                                        other => rmp_decode::unknown_key(rd, other)?,
                                    }
                                }
                            }
                            b"w" => part.weight = unaddr_u64(rd)?,
                            other => rmp_decode::unknown_key(rd, other)?,
                        }
                    }
                }
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        Ok(())
    }
}

/// [`Reveal::decode_into_map_entry`] for the entry's `MerkleSignature`.
fn merkle_signature_into_map_entry(rd: &mut &[u8], sig: &mut MerkleSignature) -> DecodeResult<()> {
    let mut keys = unaddr_struct_keys(rd, "merklesignature.Signature")?;
    while let Some(key) = keys.next(rd)? {
        match key {
            b"sig" => unaddr_bytes(rd, &mut sig.signature)?,
            b"idx" => sig.vector_commitment_index = unaddr_u64(rd)?,
            b"prf" => {
                let prf = sig.proof.get_or_insert_with(MerkleProof::default);
                let mut keys = unaddr_struct_keys(rd, "merklearray.SingleLeafProof")?;
                while let Some(key) = keys.next(rd)? {
                    match key {
                        // a slice it cannot grow: at most its length, each
                        // element (addressable) decoded as usual
                        b"pth" => {
                            if rmp_decode::is_nil(rd) {
                                return Err(unaddressable());
                            }
                            let (n, _) = rmp_decode::read_go_array_header(rd)?;
                            let path = prf.path.get_or_insert_with(Vec::new);
                            if n > path.len() {
                                return Err(algo_error::AlgoError::Codec {
                                    source: "cannot decode into non-settable slice".into(),
                                    context: "rmp_decode".into(),
                                });
                            }
                            for e in &mut path[..n] {
                                read_bytes_elem_into(rd, e)?;
                            }
                        }
                        b"hsh" => {
                            let hf = prf.hash_factory.get_or_insert_with(HashFactory::default);
                            let mut keys = unaddr_struct_keys(rd, "crypto.HashFactory")?;
                            while let Some(key) = keys.next(rd)? {
                                match key {
                                    b"t" => {
                                        let v = unaddr_u64(rd)?;
                                        hf.hash_type = u16::try_from(v).map_err(|_| {
                                            algo_error::AlgoError::Codec {
                                                source: format!("value {v} overflows u16").into(),
                                                context: "rmp_decode".into(),
                                            }
                                        })?;
                                    }
                                    other => rmp_decode::unknown_key(rd, other)?,
                                }
                            }
                        }
                        b"td" => {
                            let v = unaddr_u64(rd)?;
                            prf.tree_depth =
                                u8::try_from(v).map_err(|_| algo_error::AlgoError::Codec {
                                    source: format!("value {v} overflows u8").into(),
                                    context: "rmp_decode".into(),
                                })?;
                        }
                        other => rmp_decode::unknown_key(rd, other)?,
                    }
                }
            }
            b"vkey" => {
                let mut keys = unaddr_struct_keys(rd, "crypto.Falcon1024Verifier")?;
                while let Some(key) = keys.next(rd)? {
                    match key {
                        b"k" => return Err(unaddr_array(rd)),
                        other => rmp_decode::unknown_key(rd, other)?,
                    }
                }
            }
            other => rmp_decode::unknown_key(rd, other)?,
        }
    }
    Ok(())
}

impl StateProofMessage {
    decode_via_into!();

    pub(crate) fn decode_into(rd: &mut &[u8], s: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, s, "stateproofmsg.Message")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"b" => {
                    s.block_headers_commitment =
                        rmp_decode::read_bounded_bytebuf(rd, rmp_decode::SHA256_SIZE)?
                }
                b"v" => {
                    s.voters_commitment =
                        rmp_decode::read_bounded_bytebuf(rd, rmp_decode::SUMHASH_DIGEST_SIZE)?
                }
                b"P" => s.ln_proven_weight = rmp_decode::read_u64(rd)?,
                b"f" => s.first_attested_round = rmp_decode::read_u64(rd)?,
                b"l" => s.last_attested_round = rmp_decode::read_u64(rd)?,
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        Ok(())
    }
}

impl HoldingRef {
    decode_via_into!();

    pub(crate) fn decode_into(rd: &mut &[u8], s: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, s, "transactions.HoldingRef")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"d" => s.address = rmp_decode::read_u64(rd)?,
                b"s" => s.asset = rmp_decode::read_u64(rd)?,
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        Ok(())
    }
}

impl LocalsRef {
    decode_via_into!();

    pub(crate) fn decode_into(rd: &mut &[u8], s: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, s, "transactions.LocalsRef")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"d" => s.address = rmp_decode::read_u64(rd)?,
                b"p" => s.app = rmp_decode::read_u64(rd)?,
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        Ok(())
    }
}

impl ResourceRef {
    decode_via_into!();

    pub(crate) fn decode_into(rd: &mut &[u8], s: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, s, "transactions.ResourceRef")?;
        while let Some(key) = keys.next(rd)? {
            match key {
                b"d" => rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut s.address.0)?,
                b"s" => s.asset = rmp_decode::read_u64(rd)?,
                b"p" => s.app = rmp_decode::read_u64(rd)?,
                b"h" => {
                    rmp_decode::read_struct_into_opt(rd, &mut s.holding, HoldingRef::decode_into)?
                }
                b"l" => {
                    rmp_decode::read_struct_into_opt(rd, &mut s.locals, LocalsRef::decode_into)?
                }
                b"b" => rmp_decode::read_struct_into_opt(rd, &mut s.box_ref, BoxRef::decode_into)?,
                other => rmp_decode::unknown_key(rd, other)?,
            }
        }
        Ok(())
    }
}

// ── Transaction address matching ────────────────────────────────

impl Transaction {
    /// Return `true` when `addr` is involved in this transaction.
    ///
    /// Mirrors go-algorand's `Transaction.MatchAddress` — checks sender
    /// and, depending on the transaction type, receiver / close-to /
    /// asset-receiver / asset-close-to / asset-sender / heartbeat address.
    ///
    /// NOTE: go-algorand does *not* check `freeze_account` and neither
    /// do we.
    pub fn match_address(&self, addr: &Address) -> bool {
        // Sender always matches.
        if *addr == self.sender {
            return true;
        }

        match self.txn_type {
            TxnType::Pay => {
                if *addr == self.receiver {
                    return true;
                }
                if !self.close_remainder_to.is_zero() && *addr == self.close_remainder_to {
                    return true;
                }
            }
            TxnType::Axfer => {
                if let Some(ref a) = self.asset_receiver {
                    if a == addr {
                        return true;
                    }
                }
                if let Some(ref a) = self.asset_close_to {
                    if !a.is_zero() && a == addr {
                        return true;
                    }
                }
                if let Some(ref a) = self.asset_sender {
                    if !a.is_zero() && a == addr {
                        return true;
                    }
                }
            }
            TxnType::Hb => {
                if let Some(ref hb) = self.heartbeat {
                    if *addr == hb.address {
                        return true;
                    }
                }
            }
            _ => {}
        }

        false
    }
}

// ── Transaction decoder ────────────────────────────────────────

/// A `uint64` slice element (`basics.AssetIndex` / `AppIndex`), overwritten.
fn read_u64_elem_into(rd: &mut &[u8], e: &mut u64) -> DecodeResult<()> {
    *e = rmp_decode::read_u64(rd)?;
    Ok(())
}

/// A `basics.Address` slice element, read with `ReadExactBytes` into the
/// element already there.
fn read_address_elem_into(rd: &mut &[u8], e: &mut Address) -> DecodeResult<()> {
    rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut e.0)
}

impl Transaction {
    decode_via_into!();

    /// Decode a Transaction from a msgpack map into an already decoded value
    /// (issue #2424: a repeated key decodes into the populated field).
    ///
    /// Uses two-level key dispatch: (key_len, first_byte) for O(1) routing
    /// instead of linear byte-slice comparison across all 49 fields.
    pub(crate) fn decode_into(rd: &mut &[u8], t: &mut Self) -> DecodeResult<()> {
        let mut keys = rmp_decode::struct_keys(rd, t, "transactions.Transaction")?;
        while let Some(key) = keys.next(rd)? {
            match (key.len(), key.first().copied().unwrap_or(0)) {
                // ── 2-byte keys ──────────────────────────────────
                (2, b'a') if key == b"al" => rmp_decode::read_slice_into_opt(
                    rd,
                    &mut t.access,
                    rmp_decode::bounds::MAX_APP_ACCESS.get(),
                    ResourceRef::default,
                    ResourceRef::decode_into,
                )?,
                (2, b'f') if key == b"fv" => t.first_valid = Round(rmp_decode::read_u64(rd)?),
                (2, b'g') if key == b"gh" => {
                    rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut t.genesis_hash)?
                }
                // go's `*HeartbeatTxnFields` is a pointer
                (2, b'h') if key == b"hb" => rmp_decode::read_pointer_into(
                    rd,
                    &mut t.heartbeat,
                    HeartbeatTxnFields::decode_into,
                )?,
                (2, b'l') if key == b"lv" => t.last_valid = Round(rmp_decode::read_u64(rd)?),
                (2, b'l') if key == b"lx" => {
                    rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut t.lease)?
                }
                (2, b's') if key == b"sp" => rmp_decode::read_struct_into_opt(
                    rd,
                    &mut t.state_proof,
                    StateProofBody::decode_into,
                )?,
                // ── 3-byte keys ──────────────────────────────────
                (3, b'a') if key == b"amt" => t.amount = rmp_decode::read_u64(rd)?,
                (3, b'f') if key == b"fee" => t.fee = rmp_decode::read_u64(rd)?,
                (3, b'g') if key == b"gen" => {
                    t.genesis_id =
                        rmp_decode::read_bounded_string(rd, rmp_decode::MAX_GENESIS_ID_LEN)?
                }
                (3, b'g') if key == b"grp" => {
                    rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut t.group)?
                }
                (3, b'r') if key == b"rcv" => {
                    rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut t.receiver.0)?
                }
                (3, b's') if key == b"snd" => {
                    rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut t.sender.0)?
                }
                // ── 4-byte keys ──────────────────────────────────
                (4, b'a') => match key {
                    b"aamt" => t.asset_amount = rmp_decode::read_u64(rd)?,
                    b"afrz" => t.asset_frozen = rmp_decode::read_bool(rd)?,
                    b"apaa" => rmp_decode::read_slice_into_opt(
                        rd,
                        &mut t.app_arguments,
                        rmp_decode::ENCODED_MAX_APPLICATION_ARGS,
                        || None,
                        read_bytes_elem_into,
                    )?,
                    b"apan" => t.on_completion = rmp_decode::read_u64(rd)?,
                    b"apap" => {
                        rmp_decode::check_go_bytes_bound(
                            rd,
                            rmp_decode::bounds::MAX_AVAILABLE_APP_PROGRAM_LEN.get(),
                        )?;
                        t.approval_program = rmp_decode::read_optional(
                            rd,
                            rmp_decode::read_bytes_as_bytebuf_go_compat,
                        )?
                    }
                    b"apar" => rmp_decode::read_struct_into_opt(
                        rd,
                        &mut t.asset_params,
                        AssetParams::decode_into,
                    )?,
                    b"apas" => rmp_decode::read_slice_into_opt(
                        rd,
                        &mut t.foreign_assets,
                        rmp_decode::ENCODED_MAX_FOREIGN_ASSETS,
                        || 0,
                        read_u64_elem_into,
                    )?,
                    b"apat" => rmp_decode::read_slice_into_opt(
                        rd,
                        &mut t.accounts,
                        rmp_decode::ENCODED_MAX_ACCOUNTS,
                        Address::default,
                        read_address_elem_into,
                    )?,
                    b"apbx" => rmp_decode::read_slice_into_opt(
                        rd,
                        &mut t.boxes,
                        rmp_decode::ENCODED_MAX_BOXES,
                        BoxRef::default,
                        BoxRef::decode_into,
                    )?,
                    b"apep" => t.extra_program_pages = rmp_decode::read_u32(rd)?,
                    b"apfa" => rmp_decode::read_slice_into_opt(
                        rd,
                        &mut t.foreign_apps,
                        rmp_decode::ENCODED_MAX_FOREIGN_APPS,
                        || 0,
                        read_u64_elem_into,
                    )?,
                    b"apgs" => rmp_decode::read_struct_into_opt(
                        rd,
                        &mut t.global_state_schema,
                        StateSchema::decode_into,
                    )?,
                    b"apid" => t.application_id = rmp_decode::read_u64(rd)?,
                    b"apls" => rmp_decode::read_struct_into_opt(
                        rd,
                        &mut t.local_state_schema,
                        StateSchema::decode_into,
                    )?,
                    b"aprv" => t.reject_version = rmp_decode::read_u64(rd)?,
                    b"apsu" => {
                        rmp_decode::check_go_bytes_bound(
                            rd,
                            rmp_decode::bounds::MAX_AVAILABLE_APP_PROGRAM_LEN.get(),
                        )?;
                        t.clear_state_program = rmp_decode::read_optional(
                            rd,
                            rmp_decode::read_bytes_as_bytebuf_go_compat,
                        )?
                    }
                    b"arcv" => rmp_decode::read_address_into_opt(rd, &mut t.asset_receiver)?,
                    b"asnd" => rmp_decode::read_address_into_opt(rd, &mut t.asset_sender)?,
                    _ => rmp_decode::unknown_key(rd, key)?,
                },
                (4, b'c') if key == b"caid" => t.config_asset = rmp_decode::read_u64(rd)?,
                (4, b'f') if key == b"fadd" => {
                    rmp_decode::read_address_into_opt(rd, &mut t.freeze_account)?
                }
                (4, b'f') if key == b"faid" => t.freeze_asset = rmp_decode::read_u64(rd)?,
                (4, b'n') if key == b"note" => {
                    t.note = rmp_decode::read_bounded_bytebuf(
                        rd,
                        rmp_decode::bounds::MAX_TXN_NOTE_BYTES.get(),
                    )?
                }
                (4, b't') if key == b"type" => {
                    t.txn_type = TxnType::from(rmp_decode::read_bounded_string(
                        rd,
                        rmp_decode::TX_TYPE_MAX_LEN,
                    )?)
                }
                (4, b'x') if key == b"xaid" => t.xaid = rmp_decode::read_u64(rd)?,
                // ── 5-byte keys ──────────────────────────────────
                (5, b'c') if key == b"close" => {
                    rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut t.close_remainder_to.0)?
                }
                (5, b'r') if key == b"rekey" => {
                    rmp_decode::read_address_into_opt(rd, &mut t.rekey_to)?
                }
                (5, b's') if key == b"spmsg" => rmp_decode::read_struct_into_opt(
                    rd,
                    &mut t.state_proof_message,
                    StateProofMessage::decode_into,
                )?,
                // ── 6-byte keys ──────────────────────────────────
                (6, b'a') if key == b"aclose" => {
                    rmp_decode::read_address_into_opt(rd, &mut t.asset_close_to)?
                }
                (6, b's') if key == b"selkey" => {
                    rmp_decode::read_fixed_into_opt(rd, &mut t.selection_pk)?
                }
                (6, b's') if key == b"sptype" => t.state_proof_type = rmp_decode::read_u64(rd)?,
                (6, b'v') if key == b"votekd" => t.vote_key_dilution = rmp_decode::read_u64(rd)?,
                // ── 7-byte keys ──────────────────────────────────
                (7, b'n') if key == b"nonpart" => t.non_participation = rmp_decode::read_bool(rd)?,
                (7, b's') if key == b"sprfkey" => {
                    rmp_decode::read_fixed_into_opt(rd, &mut t.state_proof_pk)?
                }
                (7, b'v') => match key {
                    b"votefst" => t.vote_first = rmp_decode::read_u64(rd)?,
                    b"votekey" => rmp_decode::read_fixed_into_opt(rd, &mut t.vote_pk)?,
                    b"votelst" => t.vote_last = rmp_decode::read_u64(rd)?,
                    _ => rmp_decode::unknown_key(rd, key)?,
                },
                // go's msgp decoder: msgp.ErrNoField (issue #2394)
                _ => rmp_decode::unknown_key(rd, key)?,
            }
        }
        // go-algorand v4.7.2-stable marks `type`/`snd` `codec:",required"`: the generated
        // decoder rejects the field's zero value regardless of whether the key was present
        // on the wire (`Type.MsgIsZero()` / `Sender.MsgIsZero()`), not merely its absence.
        // A value check (rather than an on-key-seen presence flag) catches an explicit
        // zero-valued "type"/"snd" too, not just an omitted key.
        if rmp_decode::required_fields_checked() && t.txn_type.is_empty() {
            return Err(algo_error::AlgoError::Codec {
                source: "missing required field 'type'".into(),
                context: "rmp_decode".into(),
            });
        }
        if rmp_decode::required_fields_checked() && t.sender.is_zero() {
            return Err(algo_error::AlgoError::Codec {
                source: "missing required field 'snd'".into(),
                context: "rmp_decode".into(),
            });
        }
        Ok(())
    }
}

// ── SignedTransaction decoder ──────────────────────────────────

impl SignedTransaction {
    /// Go: `SignedTxn.HasSignature()` (`data/transactions/signedtxn.go`) --
    /// `!Sig.Blank() || !Msig.Blank() || !Lsig.Blank() || !PQsig.Blank()`.
    /// A merely *present* but blank Msig/Lsig/PQsig is not a signature.
    pub fn has_signature(&self) -> bool {
        self.has_non_pq_signature() || self.pqsig.as_ref().is_some_and(|p| !p.blank())
    }

    /// The `Sig`/`Msig`/`Lsig` half of go's `HasSignature()` (every category
    /// except the top-level `PQsig`), used by go's `isPlaceholderPQSig`.
    pub fn has_non_pq_signature(&self) -> bool {
        self.sig != [0u8; 64]
            || self.msig.as_ref().is_some_and(|m| !m.blank())
            || self.lsig.as_ref().is_some_and(|l| !l.is_blank())
    }

    /// Decode a SignedTransaction (SignedTxnInBlock) from a msgpack map using raw rmp.
    ///
    /// Uses two-level key dispatch: (key_len, first_byte) for fast routing.
    pub fn decode_from_reader(rd: &mut &[u8]) -> DecodeResult<Self> {
        let _session = rmp_decode::decode_session();
        let mut s = Self::default();
        Self::decode_into(rd, &mut s, true)?;
        Ok(s)
    }

    /// Decode a SignedTransaction from msgpack bytes.
    pub fn decode_from_bytes(data: &[u8]) -> DecodeResult<Self> {
        let mut rd = data;
        Self::decode_from_reader(&mut rd)
    }

    /// Decode into an already decoded value (issue #2424). `genesis_flags`:
    /// a `SignedTxnInBlock` (`hgi`/`hgh`); without them go's `SignedTxnWithAD`,
    /// an inner transaction of an eval delta.
    pub(crate) fn decode_into(
        rd: &mut &[u8],
        s: &mut Self,
        genesis_flags: bool,
    ) -> DecodeResult<()> {
        // go's type: the REST submit and gossip decode a `SignedTxn` (strict
        // mode), a block a `SignedTxnInBlock`, an inner transaction of an eval
        // delta a `SignedTxnWithAD`; they differ in which fields exist and so
        // in the positional order of the array form.
        let go_type = if rmp_decode::is_strict() {
            "transactions.SignedTxn"
        } else if genesis_flags {
            "transactions.SignedTxnInBlock"
        } else {
            "transactions.SignedTxnWithAD"
        };
        let mut keys = rmp_decode::struct_keys(rd, s, go_type)?;
        while let Some(key) = keys.next(rd)? {
            // Block-only keys (ApplyData and the genesis flags): go's SignedTxn
            // has no such field, so a REST submit carrying one is an unknown
            // key (strict mode only; blocks keep reading them). Keep this list
            // equal to the block-only arms below;
            // `every_block_only_key_is_unknown_in_strict_mode` covers all ten.
            if matches!(
                key,
                b"ca"
                    | b"dt"
                    | b"rs"
                    | b"rr"
                    | b"rc"
                    | b"aca"
                    | b"hgi"
                    | b"hgh"
                    | b"apid"
                    | b"caid"
            ) {
                rmp_decode::reject_when_strict(rd, key)?;
            }
            match (key.len(), key.first().copied().unwrap_or(0)) {
                (2, b'c') if key == b"ca" => s.closing_amount = rmp_decode::read_u64(rd)?,
                (2, b'd') if key == b"dt" => {
                    crate::go_eval_delta::read_eval_delta_into(rd, &mut s.eval_delta)?
                }
                (2, b'r') => match key {
                    b"rs" => s.sender_rewards = rmp_decode::read_u64(rd)?,
                    b"rr" => s.receiver_rewards = rmp_decode::read_u64(rd)?,
                    b"rc" => s.close_rewards = rmp_decode::read_u64(rd)?,
                    _ => rmp_decode::unknown_key(rd, key)?,
                },
                (3, b'a') if key == b"aca" => s.asset_closing_amount = rmp_decode::read_u64(rd)?,
                (3, b'h') => match key {
                    b"hgi" if genesis_flags => s.has_genesis_id = rmp_decode::read_bool(rd)?,
                    b"hgh" if genesis_flags => s.has_genesis_hash = rmp_decode::read_bool(rd)?,
                    _ => rmp_decode::unknown_key(rd, key)?,
                },
                (3, b's') if key == b"sig" => {
                    rmp_decode::read_fixed_bytes_into_go_compat(rd, &mut s.sig)?
                }
                (3, b't') if key == b"txn" => Transaction::decode_into(rd, &mut s.txn)?,
                (4, b'a') if key == b"apid" => {
                    s.apply_data_application_id = rmp_decode::read_u64(rd)?
                }
                (4, b'c') if key == b"caid" => {
                    s.apply_data_config_asset = rmp_decode::read_u64(rd)?
                }
                (4, b'l') if key == b"lsig" => {
                    rmp_decode::read_struct_into_opt(rd, &mut s.lsig, LogicSig::decode_into)?
                }
                // As in `LogicSig`: a `nil` `msig` fails the required checks (#2390).
                (4, b'm') if key == b"msig" => {
                    rmp_decode::read_struct_into_opt(rd, &mut s.msig, MultisigSig::decode_into)?
                }
                (5, b'p') if key == b"pqsig" => rmp_decode::read_struct_into_opt(
                    rd,
                    &mut s.pqsig,
                    crate::pq::SaltedKeySig::decode_into,
                )?,
                (4, b's') if key == b"sgnr" => {
                    rmp_decode::read_address_into_opt(rd, &mut s.auth_addr)?
                }
                _ => rmp_decode::unknown_key(rd, key)?,
            }
        }
        // go's `SignedTxn.Txn` is `required` (`Txn.MsgIsZero()`): a zero
        // transaction never decodes (its own required `type`/`snd` already
        // fail when it is present), so a missing `txn` is the remaining case.
        if rmp_decode::required_fields_checked() && s.txn.txn_type.is_empty() {
            return Err(algo_error::AlgoError::Codec {
                source: "SignedTransaction: missing required 'txn' field".into(),
                context: "rmp_decode".into(),
            });
        }
        Ok(())
    }
}

// ── go-algorand v4.7.2-stable required-field decode-rejection tests ────
//
// go-algorand's `codec:",required"` struct tags reject a decode when the
// field's *decoded value* is zero, regardless of whether the msgpack key
// was present on the wire (the generated code checks `Field.MsgIsZero()`
// unconditionally after the decode loop). These tests build minimal
// hand-rolled msgpack maps — both with the required key omitted and with
// it explicitly present-but-zero-valued — covering both of the two ways
// go-algorand's real decoder rejects a malformed encoding.
#[cfg(test)]
mod required_field_decode_tests {
    use super::*;

    fn write_map_len(buf: &mut Vec<u8>, len: u32) {
        rmp::encode::write_map_len(buf, len).unwrap();
    }

    fn write_str_kv(buf: &mut Vec<u8>, key: &str, val: &str) {
        rmp::encode::write_str(buf, key).unwrap();
        rmp::encode::write_str(buf, val).unwrap();
    }

    fn write_bin_kv(buf: &mut Vec<u8>, key: &str, val: &[u8]) {
        rmp::encode::write_str(buf, key).unwrap();
        rmp::encode::write_bin(buf, val).unwrap();
    }

    fn write_uint_kv(buf: &mut Vec<u8>, key: &str, val: u64) {
        rmp::encode::write_str(buf, key).unwrap();
        rmp::encode::write_uint(buf, val).unwrap();
    }

    /// `AlgoError::Codec`'s `Display` only renders `context` ("rmp_decode");
    /// the descriptive "missing required field '...'" text lives in `source`.
    fn err_message(err: &algo_error::AlgoError) -> String {
        std::error::Error::source(err)
            .map(|s| s.to_string())
            .unwrap_or_default()
    }

    // ── Transaction.Type / Header.Sender (Transaction::decode_from_reader) ──

    #[test]
    fn transaction_type_omitted_is_rejected() {
        let mut buf = Vec::new();
        write_map_len(&mut buf, 1);
        write_bin_kv(&mut buf, "snd", &[7u8; 32]);
        let mut rd: &[u8] = &buf;
        let err = Transaction::decode_from_reader(&mut rd).unwrap_err();
        assert!(err_message(&err).contains("type"), "got: {err}");
    }

    #[test]
    fn transaction_type_explicit_empty_string_is_rejected() {
        let mut buf = Vec::new();
        write_map_len(&mut buf, 2);
        write_str_kv(&mut buf, "type", "");
        write_bin_kv(&mut buf, "snd", &[7u8; 32]);
        let mut rd: &[u8] = &buf;
        let err = Transaction::decode_from_reader(&mut rd).unwrap_err();
        assert!(err_message(&err).contains("type"), "got: {err}");
    }

    #[test]
    fn transaction_sender_omitted_is_rejected() {
        let mut buf = Vec::new();
        write_map_len(&mut buf, 1);
        write_str_kv(&mut buf, "type", "pay");
        let mut rd: &[u8] = &buf;
        let err = Transaction::decode_from_reader(&mut rd).unwrap_err();
        assert!(err_message(&err).contains("snd"), "got: {err}");
    }

    #[test]
    fn transaction_sender_explicit_zero_is_rejected() {
        let mut buf = Vec::new();
        write_map_len(&mut buf, 2);
        write_str_kv(&mut buf, "type", "pay");
        write_bin_kv(&mut buf, "snd", &[0u8; 32]);
        let mut rd: &[u8] = &buf;
        let err = Transaction::decode_from_reader(&mut rd).unwrap_err();
        assert!(err_message(&err).contains("snd"), "got: {err}");
    }

    #[test]
    fn transaction_with_type_and_sender_present_decodes_successfully() {
        let mut buf = Vec::new();
        write_map_len(&mut buf, 2);
        write_str_kv(&mut buf, "type", "pay");
        write_bin_kv(&mut buf, "snd", &[7u8; 32]);
        let mut rd: &[u8] = &buf;
        let t = Transaction::decode_from_reader(&mut rd).unwrap();
        assert_eq!(t.txn_type, TxnType::Pay);
        assert_eq!(t.sender, Address([7u8; 32]));
    }

    // ── MultisigSig.{Version,Threshold,Subsigs} (MultisigSig::decode_from_reader) ──

    fn encode_multisig(version: Option<u8>, threshold: Option<u8>, with_subsig: bool) -> Vec<u8> {
        let mut buf = Vec::new();
        let n = version.is_some() as u32 + threshold.is_some() as u32 + with_subsig as u32;
        write_map_len(&mut buf, n);
        if let Some(v) = version {
            write_uint_kv(&mut buf, "v", v as u64);
        }
        if let Some(t) = threshold {
            write_uint_kv(&mut buf, "thr", t as u64);
        }
        if with_subsig {
            rmp::encode::write_str(&mut buf, "subsig").unwrap();
            rmp::encode::write_array_len(&mut buf, 1).unwrap();
            // One MultisigSubsig: {"pk": <32 bytes>}.
            write_map_len(&mut buf, 1);
            write_bin_kv(&mut buf, "pk", &[9u8; 32]);
        }
        buf
    }

    #[test]
    fn multisig_version_omitted_is_rejected() {
        let buf = encode_multisig(None, Some(1), true);
        let mut rd: &[u8] = &buf;
        let err = MultisigSig::decode_from_reader(&mut rd).unwrap_err();
        assert!(err_message(&err).contains("'v'"), "got: {err}");
    }

    #[test]
    fn multisig_version_explicit_zero_is_rejected() {
        let buf = encode_multisig(Some(0), Some(1), true);
        let mut rd: &[u8] = &buf;
        let err = MultisigSig::decode_from_reader(&mut rd).unwrap_err();
        assert!(err_message(&err).contains("'v'"), "got: {err}");
    }

    #[test]
    fn multisig_threshold_omitted_is_rejected() {
        let buf = encode_multisig(Some(1), None, true);
        let mut rd: &[u8] = &buf;
        let err = MultisigSig::decode_from_reader(&mut rd).unwrap_err();
        assert!(err_message(&err).contains("'thr'"), "got: {err}");
    }

    #[test]
    fn multisig_subsig_omitted_is_rejected() {
        let buf = encode_multisig(Some(1), Some(1), false);
        let mut rd: &[u8] = &buf;
        let err = MultisigSig::decode_from_reader(&mut rd).unwrap_err();
        assert!(err_message(&err).contains("'subsig'"), "got: {err}");
    }

    #[test]
    fn multisig_with_all_required_fields_decodes_successfully() {
        let buf = encode_multisig(Some(1), Some(1), true);
        let mut rd: &[u8] = &buf;
        let s = MultisigSig::decode_from_reader(&mut rd).unwrap();
        assert_eq!(s.version, 1);
        assert_eq!(s.threshold, 1);
        assert_eq!(s.subsigs.len(), 1);
    }

    // ── stateproof.Reveal.Part / basics.Participant.PK ──

    fn encode_verifier() -> Vec<u8> {
        let mut buf = Vec::new();
        write_map_len(&mut buf, 1);
        write_bin_kv(&mut buf, "cmt", &[3u8; 64]);
        buf
    }

    #[test]
    fn participant_pk_omitted_is_rejected() {
        let mut buf = Vec::new();
        write_map_len(&mut buf, 1);
        write_uint_kv(&mut buf, "w", 5);
        let mut rd: &[u8] = &buf;
        let err = Participant::decode_from_reader(&mut rd).unwrap_err();
        assert!(err_message(&err).contains("'p'"), "got: {err}");
    }

    #[test]
    fn participant_pk_explicit_zero_verifier_is_rejected() {
        let mut buf = Vec::new();
        write_map_len(&mut buf, 1);
        rmp::encode::write_str(&mut buf, "p").unwrap();
        write_map_len(&mut buf, 0); // empty verifier map -> all-zero Verifier
        let mut rd: &[u8] = &buf;
        let err = Participant::decode_from_reader(&mut rd).unwrap_err();
        assert!(err_message(&err).contains("'p'"), "got: {err}");
    }

    #[test]
    fn participant_with_pk_decodes_successfully() {
        let mut buf = Vec::new();
        write_map_len(&mut buf, 1);
        rmp::encode::write_str(&mut buf, "p").unwrap();
        buf.extend(encode_verifier());
        let mut rd: &[u8] = &buf;
        let p = Participant::decode_from_reader(&mut rd).unwrap();
        assert!(p.pk.is_some());
    }

    /// `{"s": {"s": {"vkey": {"k": <1 byte>}}}}` without the outer map: a
    /// `Reveal`'s `s` key and the smallest slot go accepts.
    fn write_sig_slot(buf: &mut Vec<u8>) {
        rmp::encode::write_str(buf, "s").unwrap();
        write_map_len(buf, 1);
        rmp::encode::write_str(buf, "s").unwrap();
        write_map_len(buf, 1);
        rmp::encode::write_str(buf, "vkey").unwrap();
        write_map_len(buf, 1);
        write_bin_kv(buf, "k", &[1]);
    }

    // go v5.1.2 (#2801): `Reveal.SigSlot`, `sigslotCommit.Sig` and
    // `Signature.VerifyingKey` are required too, `s` checked before `p`.

    #[test]
    fn reveal_sig_slot_omitted_is_rejected() {
        let mut buf = Vec::new();
        write_map_len(&mut buf, 1);
        rmp::encode::write_str(&mut buf, "p").unwrap();
        write_map_len(&mut buf, 1);
        rmp::encode::write_str(&mut buf, "p").unwrap();
        buf.extend(encode_verifier());
        let err = Reveal::decode_from_bytes(&buf).unwrap_err();
        assert!(err_message(&err).contains("'s'"), "got: {err}");
        // neither field: `s` is named
        let err = Reveal::decode_from_bytes(&[0x80]).unwrap_err();
        assert!(err_message(&err).contains("'s'"), "got: {err}");
    }

    /// Also go's `TestMarshalUnmarshalsigslotCommit`: the zero value encodes to
    /// the empty map and does not decode.
    #[test]
    fn sig_slot_without_a_signature_is_rejected() {
        let mut only_l = Vec::new();
        write_map_len(&mut only_l, 1);
        write_uint_kv(&mut only_l, "l", 5);
        for buf in [&[0x80][..], &[0xc0], &only_l] {
            let err = SigSlotCommit::decode_from_bytes(buf).unwrap_err();
            assert!(err_message(&err).contains("'s'"), "got: {err}");
        }
    }

    #[test]
    fn merkle_signature_without_a_verifying_key_is_rejected() {
        let mut only_idx = Vec::new();
        write_map_len(&mut only_idx, 1);
        write_uint_kv(&mut only_idx, "idx", 5);
        for buf in [&[0x80][..], &only_idx] {
            let err = MerkleSignature::decode_from_bytes(buf).unwrap_err();
            assert!(err_message(&err).contains("'vkey'"), "got: {err}");
        }
    }

    #[test]
    fn reveal_part_omitted_is_rejected() {
        let mut buf = Vec::new();
        write_map_len(&mut buf, 1);
        write_sig_slot(&mut buf);
        let mut rd: &[u8] = &buf;
        let err = Reveal::decode_from_reader(&mut rd).unwrap_err();
        assert!(err_message(&err).contains("'p'"), "got: {err}");
    }

    #[test]
    fn reveal_part_with_zero_pk_is_rejected() {
        let mut buf = Vec::new();
        write_map_len(&mut buf, 1);
        rmp::encode::write_str(&mut buf, "p").unwrap();
        // Participant map with pk omitted -> Participant::decode_from_reader itself errors.
        write_map_len(&mut buf, 1);
        write_uint_kv(&mut buf, "w", 1);
        let mut rd: &[u8] = &buf;
        let err = Reveal::decode_from_reader(&mut rd).unwrap_err();
        assert!(err_message(&err).contains("'p'"), "got: {err}");
    }

    #[test]
    fn reveal_with_part_decodes_successfully() {
        let mut buf = Vec::new();
        write_map_len(&mut buf, 2);
        write_sig_slot(&mut buf);
        rmp::encode::write_str(&mut buf, "p").unwrap();
        write_map_len(&mut buf, 1);
        rmp::encode::write_str(&mut buf, "p").unwrap();
        buf.extend(encode_verifier());
        let mut rd: &[u8] = &buf;
        let r = Reveal::decode_from_reader(&mut rd).unwrap();
        assert!(r.part.is_some());
    }
}

/// Issue #948: `BoxRef.name`'s JSON encoding must match go-algorand's
/// `transactions.BoxRef` (base64 string via go-codec's JSON handle, raw
/// bytes via msgpack), pinned against go's own
/// `data/transactions/json_test.go` (`TestJsonMarshal`, `TestJsonUnmarshal`,
/// `TestTxnJson`) fixtures. These tests exercise `serde_json` specifically
/// (not `algo-codec`'s canonical msgpack encoder), since that's the encoding
/// that was broken: a bare `#[serde(rename = "n")]` derive on
/// `Option<ByteBuf>` serialized to a JSON array of byte values instead of a
/// base64 string.
#[cfg(test)]
mod box_ref_json_tests {
    use super::*;

    /// Mirrors go's `TestJsonMarshal`.
    #[test]
    fn box_ref_json_marshal_matches_go() {
        let br = BoxRef {
            index: 4,
            name: Some(ByteBuf::from(b"joe".to_vec())),
        };
        assert_eq!(serde_json::to_string(&br).unwrap(), r#"{"i":4,"n":"am9l"}"#);

        let br = BoxRef {
            index: 0,
            name: Some(ByteBuf::from(b"joe".to_vec())),
        };
        assert_eq!(serde_json::to_string(&br).unwrap(), r#"{"n":"am9l"}"#);

        let br = BoxRef {
            index: 1,
            name: Some(ByteBuf::from(Vec::new())),
        };
        assert_eq!(serde_json::to_string(&br).unwrap(), r#"{"i":1}"#);

        let br = BoxRef {
            index: 0,
            name: Some(ByteBuf::from(Vec::new())),
        };
        assert_eq!(serde_json::to_string(&br).unwrap(), r#"{}"#);
    }

    /// Mirrors go's `TestJsonUnmarshal`.
    #[test]
    fn box_ref_json_unmarshal_matches_go() {
        let br: BoxRef = serde_json::from_str(r#"{"i":4,"n":"am9l"}"#).unwrap();
        assert_eq!(
            br,
            BoxRef {
                index: 4,
                name: Some(ByteBuf::from(b"joe".to_vec())),
            }
        );

        let br: BoxRef = serde_json::from_str(r#"{"n":"am9l"}"#).unwrap();
        assert_eq!(
            br,
            BoxRef {
                index: 0,
                name: Some(ByteBuf::from(b"joe".to_vec())),
            }
        );

        let br: BoxRef = serde_json::from_str(r#"{"i":4}"#).unwrap();
        assert_eq!(
            br,
            BoxRef {
                index: 4,
                name: None,
            }
        );

        let br: BoxRef = serde_json::from_str(r#"{}"#).unwrap();
        assert_eq!(
            br,
            BoxRef {
                index: 0,
                name: None,
            }
        );
    }

    /// Mirrors go's `TestTxnJson`'s `apbx` case: a `Transaction` carrying a
    /// `BoxRef` must render `n` as base64 in its JSON encoding too, not just
    /// bare `BoxRef` in isolation.
    #[test]
    fn transaction_json_encodes_boxref_name_as_base64() {
        let txn = Transaction {
            txn_type: TxnType::Appl,
            boxes: Some(vec![BoxRef {
                index: 3,
                name: Some(ByteBuf::from(b"john".to_vec())),
            }]),
            ..Default::default()
        };
        let json = serde_json::to_string(&txn).unwrap();
        assert!(
            json.contains(r#""apbx":[{"i":3,"n":"am9obg=="}]"#),
            "got: {json}"
        );
    }

    /// The live REST bug this issue found: `POST /v2/transactions/simulate`
    /// decodes JSON request bodies via
    /// `serde_json::from_value::<SignedTransaction>` (see
    /// `algo-rest-api::handlers::simulate_transaction`), so a box-referencing
    /// txn submitted as JSON must decode `"n"` as base64, not a byte array.
    #[test]
    fn transaction_json_round_trips_boxref_name() {
        let original = Transaction {
            txn_type: TxnType::Appl,
            boxes: Some(vec![BoxRef {
                index: 3,
                name: Some(ByteBuf::from(b"john".to_vec())),
            }]),
            ..Default::default()
        };
        let json = serde_json::to_string(&original).unwrap();
        assert!(
            json.contains(r#""n":"am9obg=="#),
            "expected base64-encoded box name in JSON: {json}"
        );
        let decoded: Transaction = serde_json::from_str(&json).unwrap();
        let boxes = decoded.boxes.expect("boxes must decode");
        assert_eq!(boxes.len(), 1);
        assert_eq!(boxes[0].index, 3);
        assert_eq!(
            boxes[0].name.as_ref().map(|b| b.as_slice()),
            Some(b"john".as_slice())
        );
    }

    /// `algo-codec`'s canonical msgpack path (via `serde_bytes`) must stay
    /// unaffected: `BoxRef.name` still round-trips as raw msgpack bytes, not
    /// base64, when the wire format isn't human-readable.
    #[test]
    fn box_ref_msgpack_round_trip_uses_raw_bytes_not_base64() {
        let br = BoxRef {
            index: 3,
            name: Some(ByteBuf::from(b"john".to_vec())),
        };
        let bytes = rmp_serde::to_vec_named(&br).unwrap();
        let decoded: BoxRef = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(decoded, br);
    }
}

#[cfg(test)]
mod logicsig_blank_tests {
    use super::*;

    // ── LogicSig.Blank() / LogicSig.HasProgram() ────────────────────────────
    //
    // algod-rust has no dedicated `LogicSig::blank()`/`has_program()` port —
    // the predicate is inlined ad hoc wherever it's needed (e.g.
    // `algo-validate::signature::logicsig_sanity_check`'s
    // `lsig.logic.is_empty()` checks). This pins the same field-by-field
    // predicate go's `TestLogicSigBlankAndHasProgram`
    // (data/transactions/logicsig_test.go:30) exercises, so a change to any
    // contributing field's "empty" semantics (sig/msig/lmsig/pqsig/args) is
    // caught here too.

    /// Mirrors go's `LogicSig.Blank()`:
    /// `len(Logic) == 0 && len(Args) == 0 && Sig.Blank() && Msig.Blank() &&
    /// LMsig.Blank() && PQsig.Blank()`.
    ///
    /// Deliberately restated field-by-field (independent of the production
    /// `LogicSig::is_blank`) so the tests below pin go's definition, and a
    /// final test asserts the production method agrees on every case.
    fn logicsig_blank(lsig: &LogicSig) -> bool {
        let multisig_blank =
            |m: &MultisigSig| m.version == 0 && m.threshold == 0 && m.subsigs.is_empty();
        lsig.logic.is_empty()
            && lsig.args.as_ref().is_none_or(|a| a.is_empty())
            && lsig.sig.iter().all(|b| *b == 0)
            && lsig.msig.as_ref().is_none_or(multisig_blank)
            && lsig.lmsig.as_ref().is_none_or(multisig_blank)
            && lsig.pqsig.as_ref().is_none_or(|p| {
                p.scheme == [0u8; 2]
                    && p.salt.0 == 0
                    && p.public_key.is_empty()
                    && p.signature.is_empty()
            })
    }

    /// Mirrors go's `LogicSig.HasProgram()`: `len(Logic) != 0`.
    fn logicsig_has_program(lsig: &LogicSig) -> bool {
        !lsig.logic.is_empty()
    }

    #[test]
    fn production_is_blank_agrees_with_independent_oracle() {
        let mut sig = [0u8; 64];
        sig[63] = 1;
        let nb_ms = MultisigSig {
            version: 1,
            threshold: 0,
            subsigs: Vec::new(),
        };
        let cases = vec![
            LogicSig::default(),
            LogicSig {
                logic: ByteBuf::from(vec![1u8]),
                ..Default::default()
            },
            LogicSig {
                args: Some(Vec::new()),
                ..Default::default()
            },
            LogicSig {
                args: Some(vec![Some(ByteBuf::new())]),
                ..Default::default()
            },
            LogicSig {
                sig,
                ..Default::default()
            },
            LogicSig {
                msig: Some(nb_ms.clone()),
                ..Default::default()
            },
            LogicSig {
                lmsig: Some(nb_ms),
                ..Default::default()
            },
            LogicSig {
                msig: Some(MultisigSig::default()),
                ..Default::default()
            },
            LogicSig {
                pqsig: Some(crate::pq::SaltedKeySig::default()),
                ..Default::default()
            },
            LogicSig {
                pqsig: Some(crate::pq::SaltedKeySig {
                    scheme: crate::pq::SIG_SCHEME_FALCON1024,
                    ..Default::default()
                }),
                ..Default::default()
            },
        ];
        for c in &cases {
            assert_eq!(c.is_blank(), logicsig_blank(c), "{c:?}");
            assert_eq!(c.has_program(), logicsig_has_program(c), "{c:?}");
        }
    }

    /// Issue #2041: go's `Blank()` uses `len(Args) == 0`, so an explicit
    /// empty arg list is still blank.
    #[test]
    fn logicsig_blank_empty_args_list_is_blank() {
        let lsig = LogicSig {
            args: Some(Vec::new()),
            ..Default::default()
        };
        assert!(lsig.is_blank());
    }

    /// Issue #2041: a non-blank PQ envelope makes the LogicSig non-blank; a
    /// present-but-blank one does not.
    #[test]
    fn logicsig_blank_pqsig_non_blank_is_not_blank_blank_pqsig_is() {
        let non_blank = LogicSig {
            pqsig: Some(crate::pq::SaltedKeySig {
                scheme: crate::pq::SIG_SCHEME_FALCON1024,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(!non_blank.is_blank());
        let blank = LogicSig {
            pqsig: Some(crate::pq::SaltedKeySig::default()),
            ..Default::default()
        };
        assert!(blank.is_blank());
    }

    /// Issue #2041: go's `LogicSig.UnmarshalMsgWithState` does not require
    /// `l`; an orphan LogicSig (no program) decodes and is rejected later by
    /// `logicSigGroupSizeCheck`.
    #[test]
    fn logicsig_decode_without_l_succeeds() {
        // {"arg": [bin(1)]}
        let wire: Vec<u8> = vec![0x81, 0xa3, b'a', b'r', b'g', 0x91, 0xc4, 0x01, 0x07];
        let lsig = LogicSig::decode_from_bytes(&wire).expect("missing l must decode");
        assert!(!lsig.has_program());
        assert!(!lsig.is_blank());
        assert_eq!(lsig.args.as_ref().map(|a| a.len()), Some(1));
        // The serde path agrees.
        let lsig2: LogicSig = rmp_serde::from_slice(&wire).expect("serde: missing l must decode");
        assert_eq!(lsig2, lsig);
    }

    #[test]
    fn logicsig_blank_and_has_program_zero_value_is_blank() {
        let lsig = LogicSig::default();
        assert!(logicsig_blank(&lsig));
        assert!(!logicsig_has_program(&lsig));
    }

    #[test]
    fn logicsig_blank_and_has_program_program_is_not_blank_has_program() {
        let lsig = LogicSig {
            logic: ByteBuf::from(vec![1u8]),
            ..Default::default()
        };
        assert!(!logicsig_blank(&lsig));
        assert!(logicsig_has_program(&lsig));
    }

    #[test]
    fn logicsig_blank_and_has_program_args_alone_is_not_blank_no_program() {
        let lsig = LogicSig {
            args: Some(vec![Some(ByteBuf::new())]),
            ..Default::default()
        };
        assert!(!logicsig_blank(&lsig));
        assert!(!logicsig_has_program(&lsig));
    }

    #[test]
    fn logicsig_blank_and_has_program_sig_alone_is_not_blank_no_program() {
        let mut sig = [0u8; 64];
        sig[0] = 1;
        let lsig = LogicSig {
            sig,
            ..Default::default()
        };
        assert!(!logicsig_blank(&lsig));
        assert!(!logicsig_has_program(&lsig));
    }

    #[test]
    fn logicsig_blank_and_has_program_msig_alone_is_not_blank_no_program() {
        let lsig = LogicSig {
            msig: Some(MultisigSig {
                version: 1,
                threshold: 0,
                subsigs: Vec::new(),
            }),
            ..Default::default()
        };
        assert!(!logicsig_blank(&lsig));
        assert!(!logicsig_has_program(&lsig));
    }

    #[test]
    fn logicsig_blank_and_has_program_lmsig_alone_is_not_blank_no_program() {
        let lsig = LogicSig {
            lmsig: Some(MultisigSig {
                version: 1,
                threshold: 0,
                subsigs: Vec::new(),
            }),
            ..Default::default()
        };
        assert!(!logicsig_blank(&lsig));
        assert!(!logicsig_has_program(&lsig));
    }

    #[test]
    fn logicsig_blank_and_has_program_pqsig_alone_is_not_blank_no_program() {
        let lsig = LogicSig {
            pqsig: Some(crate::pq::SaltedKeySig {
                scheme: crate::pq::SIG_SCHEME_FALCON1024,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(!logicsig_blank(&lsig));
        assert!(!logicsig_has_program(&lsig));
    }
}

#[cfg(test)]
mod signed_txn_has_signature_tests {
    use super::*;

    // ── SignedTxn.HasSignature() ─────────────────────────────────────────
    //
    // Mirrors go's `TestSignedTxnHasSignature`
    // (`data/transactions/signedtxn_test.go:94`): pins that every signature
    // category counts as "has a signature", including a PQ envelope nested
    // only inside the LogicSig (relying on LogicSig's own blank check
    // covering its `pqsig` field) — go: `!Sig.Blank() || !Msig.Blank() ||
    // !Lsig.Blank() || !PQsig.Blank()`. algod-rust has no dedicated
    // `SignedTransaction::has_signature()` method; the equivalent
    // sig-type-count dispatch is inlined in
    // `algo_validate::signature::verify_transaction_signature_with_tracer`
    // (`has_sig`/`has_msig`/`has_lsig`/`has_pqsig`). This test replicates
    // the same per-category predicate directly on the wire types.

    fn multisig_blank(m: &MultisigSig) -> bool {
        m.version == 0 && m.threshold == 0 && m.subsigs.is_empty()
    }

    fn logicsig_blank(lsig: &LogicSig) -> bool {
        lsig.logic.is_empty()
            && lsig.args.as_ref().is_none_or(|a| a.is_empty())
            && crate::serde_bytes_array::is_zero_64(&lsig.sig)
            && lsig.msig.as_ref().is_none_or(multisig_blank)
            && lsig.lmsig.as_ref().is_none_or(multisig_blank)
            && lsig.pqsig.as_ref().is_none_or(|p| p.blank())
    }

    /// Mirrors go's `SignedTxn.HasSignature()`.
    fn has_signature(stx: &SignedTransaction) -> bool {
        !crate::serde_bytes_array::is_zero_64(&stx.sig)
            || stx.msig.as_ref().is_some_and(|m| !multisig_blank(m))
            || stx.lsig.as_ref().is_some_and(|l| !logicsig_blank(l))
            || stx.pqsig.as_ref().is_some_and(|p| !p.blank())
    }

    #[test]
    fn has_signature_unsigned_is_false() {
        assert!(!has_signature(&SignedTransaction::default()));
    }

    #[test]
    fn has_signature_sig_is_true() {
        let mut stx = SignedTransaction::default();
        stx.sig[0] = 1;
        assert!(has_signature(&stx));
    }

    #[test]
    fn has_signature_msig_is_true() {
        let stx = SignedTransaction {
            msig: Some(MultisigSig {
                version: 1,
                threshold: 0,
                subsigs: Vec::new(),
            }),
            ..Default::default()
        };
        assert!(has_signature(&stx));
    }

    #[test]
    fn has_signature_pqsig_is_true() {
        let stx = SignedTransaction {
            pqsig: Some(crate::pq::SaltedKeySig {
                scheme: crate::pq::SIG_SCHEME_FALCON1024,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(has_signature(&stx));
    }

    #[test]
    fn has_signature_lsig_program_is_true() {
        let stx = SignedTransaction {
            lsig: Some(LogicSig {
                logic: ByteBuf::from(vec![1u8]),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(has_signature(&stx));
    }

    #[test]
    fn has_signature_lsig_nested_pqsig_only_is_true() {
        let stx = SignedTransaction {
            lsig: Some(LogicSig {
                pqsig: Some(crate::pq::SaltedKeySig {
                    scheme: crate::pq::SIG_SCHEME_FALCON1024,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(has_signature(&stx));
    }
}

#[cfg(test)]
mod decode_nil_tests {
    use super::*;

    /// Mirrors go's `TestDecodeNil`
    /// (`data/transactions/signedtxn_test.go:67`): a regression test for
    /// improper decoding of a nil `SignedTxn`. Go's `protocol.Decode` of a
    /// bare msgpack nil (`0xc0`) skips `CodecDecodeSelf()` entirely and
    /// used to leave a zero-value `SignedTxn` whose `.ID()` then panicked.
    ///
    /// algod-rust's `decode_from_reader` reads the map-length header first
    /// (`rmp_decode::read_map_len`), which itself rejects a nil marker as a
    /// type mismatch — so decoding nil into a `SignedTransaction` always
    /// surfaces as an `Err`, never a silently-defaulted value. This pins
    /// that behavior directly, closing the same "subtle because it skips
    /// the normal decode path" gap go's test calls out.
    #[test]
    fn decode_nil_signed_transaction_errors_instead_of_defaulting() {
        let nil_encoding: [u8; 1] = [0xc0];
        let mut rd: &[u8] = &nil_encoding;
        let result = SignedTransaction::decode_from_reader(&mut rd);
        assert!(
            result.is_err(),
            "decoding a bare msgpack nil into SignedTransaction must error, not silently default"
        );
    }

    /// Defense in depth for the same regression: even if a future decoder
    /// change ever produced a zero-value `SignedTransaction` from
    /// malformed input, downstream ID computation on that zero value must
    /// not panic (go's actual historical bug was in `.ID()`, not decode
    /// itself). `algo_codec::compute_txn_id` (the real ID-computation
    /// entry point) lives in a downstream crate that depends on
    /// `algo-types`, not the reverse, so this exercises the same
    /// canonical-encode step it's built on directly.
    #[test]
    fn zero_value_signed_transaction_encodes_without_panicking() {
        let st = SignedTransaction::default();
        let encoded = rmp_serde::to_vec_named(&st.txn).expect("zero-value Transaction must encode");
        assert!(!encoded.is_empty());
    }
}
