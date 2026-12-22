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

//! Field enums for AVM opcodes that use an immediate byte to select a field.
//!
//! Each enum maps the immediate byte index to a named field, matching
//! go-algorand's field numbering exactly.

/// The names of a field immediate, in byte order (go's `FieldGroup`).
pub struct FieldGroup {
    /// go's type name of the immediate, which its stringer prints.
    kind: &'static str,
    names: &'static [&'static str],
}

impl FieldGroup {
    /// The name of field `value`.
    pub fn name(&self, value: u8) -> Option<&'static str> {
        self.names.get(usize::from(value)).copied()
    }

    /// The byte of the field called `name`.
    pub fn index(&self, name: &str) -> Option<u8> {
        self.names.iter().position(|n| *n == name).map(|i| i as u8)
    }

    /// `value` as go's stringer prints it: its name, `invalid<Kind>` for the
    /// constant go puts behind the last field, `<Kind>(N)` above that.
    pub fn display(&self, value: u8) -> String {
        match self.name(value) {
            Some(name) => name.to_string(),
            None if usize::from(value) == self.names.len() => format!("invalid{}", self.kind),
            None => format!("{}({value})", self.kind),
        }
    }
}

macro_rules! field_enum {
    (
        $(#[$meta:meta])*
        $vis:vis enum $Name:ident {
            $( $(#[$vmeta:meta])* $Variant:ident = $val:expr ),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        $vis enum $Name {
            $( $(#[$vmeta])* $Variant = $val ),+
        }

        impl $Name {
            /// The fields' names.
            pub const GROUP: &'static FieldGroup = &FieldGroup {
                kind: stringify!($Name),
                names: &[$( stringify!($Variant) ),+],
            };

            /// The field an immediate byte selects.
            pub fn from_u8(v: u8) -> Option<Self> {
                match v {
                    $( $val => Some(Self::$Variant), )+
                    _ => None,
                }
            }
        }

        impl std::fmt::Display for $Name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(Self::GROUP.names[*self as usize])
            }
        }
    };
}

// ---------------------------------------------------------------------------
// GlobalField — `global` opcode (0x32)
// ---------------------------------------------------------------------------

field_enum! {
    /// Fields available via the `global` opcode.
    pub enum GlobalField {
        MinTxnFee = 0,
        MinBalance = 1,
        MaxTxnLife = 2,
        ZeroAddress = 3,
        GroupSize = 4,
        LogicSigVersion = 5,
        Round = 6,
        LatestTimestamp = 7,
        CurrentApplicationID = 8,
        CreatorAddress = 9,
        CurrentApplicationAddress = 10,
        GroupID = 11,
        OpcodeBudget = 12,
        CallerApplicationID = 13,
        CallerApplicationAddress = 14,
        AssetCreateMinBalance = 15,
        AssetOptInMinBalance = 16,
        GenesisHash = 17,
        PayoutsEnabled = 18,
        PayoutsGoOnlineFee = 19,
        PayoutsPercent = 20,
        PayoutsMinBalance = 21,
        PayoutsMaxBalance = 22,
    }
}

impl GlobalField {
    /// Returns the AVM version in which this field became readable via
    /// `global`. Values match go-algorand's `globalFieldSpecs[].version`
    /// (`data/transactions/logic/fields.go`), enforced by go's `opGlobal`
    /// (`fs.version > cx.version`).
    pub fn version(&self) -> u8 {
        match self {
            Self::MinTxnFee
            | Self::MinBalance
            | Self::MaxTxnLife
            | Self::ZeroAddress
            | Self::GroupSize => 0,
            Self::LogicSigVersion | Self::Round | Self::LatestTimestamp => 2,
            Self::CurrentApplicationID => 2,
            Self::CreatorAddress => 3,
            Self::CurrentApplicationAddress | Self::GroupID => 5,
            Self::OpcodeBudget | Self::CallerApplicationID | Self::CallerApplicationAddress => 6,
            Self::AssetCreateMinBalance | Self::AssetOptInMinBalance | Self::GenesisHash => 10,
            // incentiveVersion (data/transactions/logic/opcodes.go).
            Self::PayoutsEnabled
            | Self::PayoutsGoOnlineFee
            | Self::PayoutsPercent
            | Self::PayoutsMinBalance
            | Self::PayoutsMaxBalance => 11,
        }
    }
}

// ---------------------------------------------------------------------------
// TxnField — `txn`/`gtxn`/`txna`/`gtxna`/`gtxns`/`gtxnsa`/`itxn`/`itxn_field`
//             opcodes (0x31, 0x33, 0x36, 0x37, 0x38, 0x39, 0xb2, 0xb4, etc.)
// ---------------------------------------------------------------------------

field_enum! {
    /// Fields available via transaction access opcodes (`txn`, `gtxn`, `itxn`, etc.).
    ///
    /// Inner transaction fields (`itxn`, `itxn_field`, `gitxn`) reuse the same
    /// indices, so there is no separate `ItxnField` enum.
    pub enum TxnField {
        Sender = 0,
        Fee = 1,
        FirstValid = 2,
        /// Timestamp of block(FirstValid-1). AVM v7+.
        FirstValidTime = 3,
        LastValid = 4,
        Note = 5,
        Lease = 6,
        Receiver = 7,
        Amount = 8,
        CloseRemainderTo = 9,
        VotePK = 10,
        SelectionPK = 11,
        VoteFirst = 12,
        VoteLast = 13,
        VoteKeyDilution = 14,
        Type = 15,
        TypeEnum = 16,
        XferAsset = 17,
        AssetAmount = 18,
        AssetSender = 19,
        AssetReceiver = 20,
        AssetCloseTo = 21,
        GroupIndex = 22,
        TxID = 23,
        ApplicationID = 24,
        OnCompletion = 25,
        ApplicationArgs = 26,
        NumAppArgs = 27,
        Accounts = 28,
        NumAccounts = 29,
        ApprovalProgram = 30,
        ClearStateProgram = 31,
        RekeyTo = 32,
        ConfigAsset = 33,
        ConfigAssetTotal = 34,
        ConfigAssetDecimals = 35,
        ConfigAssetDefaultFrozen = 36,
        ConfigAssetUnitName = 37,
        ConfigAssetName = 38,
        ConfigAssetURL = 39,
        ConfigAssetMetadataHash = 40,
        ConfigAssetManager = 41,
        ConfigAssetReserve = 42,
        ConfigAssetFreeze = 43,
        ConfigAssetClawback = 44,
        FreezeAsset = 45,
        FreezeAssetAccount = 46,
        FreezeAssetFrozen = 47,
        Assets = 48,
        NumAssets = 49,
        Applications = 50,
        NumApplications = 51,
        GlobalNumUint = 52,
        GlobalNumByteSlice = 53,
        LocalNumUint = 54,
        LocalNumByteSlice = 55,
        ExtraProgramPages = 56,
        Nonparticipation = 57,
        Logs = 58,
        NumLogs = 59,
        CreatedAssetID = 60,
        CreatedApplicationID = 61,
        LastLog = 62,
        StateProofPK = 63,
        ApprovalProgramPages = 64,
        NumApprovalProgramPages = 65,
        ClearStateProgramPages = 66,
        NumClearStateProgramPages = 67,
        /// Application version for which the txn must reject. AVM v12+.
        RejectVersion = 68,
    }
}

// ---------------------------------------------------------------------------
// AssetHoldingField — `asset_holding_get` opcode (0x70)
// ---------------------------------------------------------------------------

field_enum! {
    /// Fields available via the `asset_holding_get` opcode.
    pub enum AssetHoldingField {
        AssetBalance = 0,
        AssetFrozen = 1,
    }
}

// ---------------------------------------------------------------------------
// AssetParamsField — `asset_params_get` opcode (0x71)
// ---------------------------------------------------------------------------

field_enum! {
    /// Fields available via the `asset_params_get` opcode.
    pub enum AssetParamsField {
        AssetTotal = 0,
        AssetDecimals = 1,
        AssetDefaultFrozen = 2,
        AssetUnitName = 3,
        AssetName = 4,
        AssetURL = 5,
        AssetMetadataHash = 6,
        AssetManager = 7,
        AssetReserve = 8,
        AssetFreeze = 9,
        AssetClawback = 10,
        AssetCreator = 11,
    }
}

impl AssetParamsField {
    /// Returns the AVM version in which this field became readable via
    /// `asset_params_get`. Values match go-algorand's
    /// `assetParamsFieldSpecs[].version` (`data/transactions/logic/fields.go`),
    /// enforced by go's `opAssetParamsGet` (`fs.version > cx.version`).
    pub fn version(&self) -> u8 {
        match self {
            Self::AssetCreator => 5,
            _ => 2,
        }
    }
}

// ---------------------------------------------------------------------------
// AppParamsField — `app_params_get` opcode (0x72)
// ---------------------------------------------------------------------------

field_enum! {
    /// Fields available via the `app_params_get` opcode. A subset
    /// (currently `AppForeignBoxReads`/`AppFamilyBoxAccess`) is also
    /// settable via the `app_params_set` opcode -- see
    /// [`AppParamsField::set_version`].
    pub enum AppParamsField {
        AppApprovalProgram = 0,
        AppClearStateProgram = 1,
        AppGlobalNumUint = 2,
        AppGlobalNumByteSlice = 3,
        AppLocalNumUint = 4,
        AppLocalNumByteSlice = 5,
        AppExtraProgramPages = 6,
        AppCreator = 7,
        AppAddress = 8,
        /// AppParams.Version. AVM v12+.
        AppVersion = 9,
        /// AppParams.SizeSponsor. AVM v13+.
        AppSizeSponsor = 10,
        /// AppParams.ForeignBoxReads. AVM v13+ (`foreignBoxVersion`).
        /// Settable via `app_params_set`.
        AppForeignBoxReads = 11,
        /// AppParams.FamilyBoxAccess. AVM v13+ (`foreignBoxVersion`).
        /// Settable via `app_params_set`.
        AppFamilyBoxAccess = 12,
    }
}

impl AppParamsField {
    /// The AVM version in which this field became readable via
    /// `app_params_get`. Matches go-algorand's `appParamsFieldSpecs[].version`
    /// (`data/transactions/logic/fields.go`).
    pub fn version(&self) -> u8 {
        match self {
            Self::AppApprovalProgram
            | Self::AppClearStateProgram
            | Self::AppGlobalNumUint
            | Self::AppGlobalNumByteSlice
            | Self::AppLocalNumUint
            | Self::AppLocalNumByteSlice
            | Self::AppExtraProgramPages
            | Self::AppCreator
            | Self::AppAddress => 5,
            Self::AppVersion => 12,
            Self::AppSizeSponsor => 13,
            Self::AppForeignBoxReads | Self::AppFamilyBoxAccess => {
                crate::opcode::FOREIGN_BOX_VERSION
            }
        }
    }

    /// The AVM version in which this field became settable via
    /// `app_params_set`. `0` means the field can never be set this way.
    /// Matches go-algorand's `appParamsFieldSpecs[].setVersion`.
    pub fn set_version(&self) -> u8 {
        match self {
            Self::AppForeignBoxReads | Self::AppFamilyBoxAccess => {
                crate::opcode::FOREIGN_BOX_VERSION
            }
            _ => 0,
        }
    }
}

// ---------------------------------------------------------------------------
// AcctParamsField — `acct_params_get` opcode (0x73)
// ---------------------------------------------------------------------------

field_enum! {
    /// Fields available via the `acct_params_get` opcode.
    pub enum AcctParamsField {
        AcctBalance = 0,
        AcctMinBalance = 1,
        AcctAuthAddr = 2,
        AcctTotalNumUint = 3,
        AcctTotalNumByteSlice = 4,
        AcctTotalExtraAppPages = 5,
        AcctTotalAppsCreated = 6,
        AcctTotalAppsOptedIn = 7,
        AcctTotalAssetsCreated = 8,
        AcctTotalAssets = 9,
        AcctTotalBoxes = 10,
        AcctTotalBoxBytes = 11,
        AcctIncentiveEligible = 12,
        AcctLastProposed = 13,
        AcctLastHeartbeat = 14,
    }
}

impl AcctParamsField {
    /// Returns the AVM version in which this field became readable via
    /// `acct_params_get`. Values match go-algorand's
    /// `acctParamsFieldSpecs[].version` (`data/transactions/logic/fields.go`),
    /// enforced by go's `opAcctParamsGet` (`fs.version > cx.version`).
    pub fn version(&self) -> u8 {
        match self {
            Self::AcctBalance | Self::AcctMinBalance | Self::AcctAuthAddr => 6,
            Self::AcctTotalNumUint
            | Self::AcctTotalNumByteSlice
            | Self::AcctTotalExtraAppPages
            | Self::AcctTotalAppsCreated
            | Self::AcctTotalAppsOptedIn
            | Self::AcctTotalAssetsCreated
            | Self::AcctTotalAssets => 8,
            // go's `boxVersion` (data/transactions/logic/opcodes.go) --
            // distinct from `FOREIGN_BOX_VERSION`/`foreignBoxVersion` (13).
            Self::AcctTotalBoxes | Self::AcctTotalBoxBytes => 8,
            // incentiveVersion (data/transactions/logic/opcodes.go).
            Self::AcctIncentiveEligible | Self::AcctLastProposed | Self::AcctLastHeartbeat => 11,
        }
    }
}

// ---------------------------------------------------------------------------
// TxnField — versions and array-ness
// ---------------------------------------------------------------------------

impl TxnField {
    /// Returns the AVM version in which this field became readable via
    /// `txn`/`gtxn`/`txna`/`gtxna`/etc. Values match go-algorand's
    /// `txnFieldSpecs[].version` (`data/transactions/logic/fields.go`),
    /// enforced by go's shared `fetchField` (`fs.version > cx.version`).
    pub fn version(&self) -> u8 {
        match self {
            Self::Sender
            | Self::Fee
            | Self::FirstValid
            | Self::LastValid
            | Self::Note
            | Self::Lease
            | Self::Receiver
            | Self::Amount
            | Self::CloseRemainderTo
            | Self::VotePK
            | Self::SelectionPK
            | Self::VoteFirst
            | Self::VoteLast
            | Self::VoteKeyDilution
            | Self::Type
            | Self::TypeEnum
            | Self::XferAsset
            | Self::AssetAmount
            | Self::AssetSender
            | Self::AssetReceiver
            | Self::AssetCloseTo
            | Self::GroupIndex
            | Self::TxID => 0,
            // FirstValidTime: go's randomnessVersion (data/transactions/logic/opcodes.go).
            Self::FirstValidTime => 7,
            Self::ApplicationID
            | Self::OnCompletion
            | Self::ApplicationArgs
            | Self::NumAppArgs
            | Self::Accounts
            | Self::NumAccounts
            | Self::ApprovalProgram
            | Self::ClearStateProgram
            | Self::RekeyTo
            | Self::ConfigAsset
            | Self::ConfigAssetTotal
            | Self::ConfigAssetDecimals
            | Self::ConfigAssetDefaultFrozen
            | Self::ConfigAssetUnitName
            | Self::ConfigAssetName
            | Self::ConfigAssetURL
            | Self::ConfigAssetMetadataHash
            | Self::ConfigAssetManager
            | Self::ConfigAssetReserve
            | Self::ConfigAssetFreeze
            | Self::ConfigAssetClawback
            | Self::FreezeAsset
            | Self::FreezeAssetAccount
            | Self::FreezeAssetFrozen => 2,
            Self::Assets
            | Self::NumAssets
            | Self::Applications
            | Self::NumApplications
            | Self::GlobalNumUint
            | Self::GlobalNumByteSlice
            | Self::LocalNumUint
            | Self::LocalNumByteSlice => 3,
            Self::ExtraProgramPages => 4,
            Self::Nonparticipation
            | Self::Logs
            | Self::NumLogs
            | Self::CreatedAssetID
            | Self::CreatedApplicationID => 5,
            Self::LastLog | Self::StateProofPK => 6,
            Self::ApprovalProgramPages
            | Self::NumApprovalProgramPages
            | Self::ClearStateProgramPages
            | Self::NumClearStateProgramPages => 7,
            Self::RejectVersion => 12,
        }
    }

    /// Returns the AVM version in which this field became settable via
    /// `itxn_field`. Returns 0 if the field can never be set in an inner
    /// transaction. Values match go-algorand's `txnFieldSpecs[].itxVersion`.
    pub fn itx_version(&self) -> u8 {
        match self {
            // itxVersion from go-algorand txnFieldSpecs (fields.go)
            Self::Sender => 5,
            Self::Fee => 5,
            Self::FirstValid => 0,     // not settable
            Self::FirstValidTime => 0, // not settable
            Self::LastValid => 0,      // not settable
            Self::Note => 6,
            Self::Lease => 0, // not settable
            Self::Receiver => 5,
            Self::Amount => 5,
            Self::CloseRemainderTo => 5,
            Self::VotePK => 6,
            Self::SelectionPK => 6,
            Self::VoteFirst => 6,
            Self::VoteLast => 6,
            Self::VoteKeyDilution => 6,
            Self::Type => 5,
            Self::TypeEnum => 5,
            Self::XferAsset => 5,
            Self::AssetAmount => 5,
            Self::AssetSender => 5,
            Self::AssetReceiver => 5,
            Self::AssetCloseTo => 5,
            Self::GroupIndex => 0, // not settable
            Self::TxID => 0,       // not settable
            Self::ApplicationID => 6,
            Self::OnCompletion => 6,
            Self::ApplicationArgs => 6,
            Self::NumAppArgs => 0, // not settable (read-only)
            Self::Accounts => 6,
            Self::NumAccounts => 0, // not settable (read-only)
            Self::ApprovalProgram => 6,
            Self::ClearStateProgram => 6,
            Self::RekeyTo => 6,
            Self::ConfigAsset => 5,
            Self::ConfigAssetTotal => 5,
            Self::ConfigAssetDecimals => 5,
            Self::ConfigAssetDefaultFrozen => 5,
            Self::ConfigAssetUnitName => 5,
            Self::ConfigAssetName => 5,
            Self::ConfigAssetURL => 5,
            Self::ConfigAssetMetadataHash => 5,
            Self::ConfigAssetManager => 5,
            Self::ConfigAssetReserve => 5,
            Self::ConfigAssetFreeze => 5,
            Self::ConfigAssetClawback => 5,
            Self::FreezeAsset => 5,
            Self::FreezeAssetAccount => 5,
            Self::FreezeAssetFrozen => 5,
            Self::Assets => 6,
            Self::NumAssets => 0, // not settable (read-only)
            Self::Applications => 6,
            Self::NumApplications => 0, // not settable (read-only)
            Self::GlobalNumUint => 6,
            Self::GlobalNumByteSlice => 6,
            Self::LocalNumUint => 6,
            Self::LocalNumByteSlice => 6,
            Self::ExtraProgramPages => 6,
            Self::Nonparticipation => 6,
            // Effects — not settable
            Self::Logs => 0,
            Self::NumLogs => 0,
            Self::CreatedAssetID => 0,
            Self::CreatedApplicationID => 0,
            Self::LastLog => 0,
            // Non-effect, but settable
            Self::StateProofPK => 6,
            // Pages — settable from v7
            Self::ApprovalProgramPages => 7,
            Self::NumApprovalProgramPages => 0, // read-only
            Self::ClearStateProgramPages => 7,
            Self::NumClearStateProgramPages => 0, // read-only
            Self::RejectVersion => 12,
        }
    }

    /// Returns whether this field is an "array" field -- one that must be
    /// accessed via the array-indexed opcode forms (`txna`/`gtxna`/`gtxnsa`/
    /// `txnas`/`gtxnas`/`gtxnsas`) rather than the scalar forms (`txn`/
    /// `gtxn`/`gtxns`). Matches go-algorand's `txnFieldSpecs[].array`
    /// (`data/transactions/logic/fields.go`), enforced by go's shared
    /// `fetchField` (`expectArray != fs.array`).
    pub fn is_array(&self) -> bool {
        matches!(
            self,
            Self::ApplicationArgs
                | Self::Accounts
                | Self::Assets
                | Self::Applications
                | Self::Logs
                | Self::ApprovalProgramPages
                | Self::ClearStateProgramPages
        )
    }
}

/// Inner transaction fields use the same field indices as regular transaction
/// fields. Use [`TxnField`] for `itxn`, `itxn_field`, `gitxn`, etc.
pub type ItxnField = TxnField;

// ---------------------------------------------------------------------------
// EcdsaCurve — `ecdsa_verify`, `ecdsa_pk_decompress`, `ecdsa_pk_recover`
// ---------------------------------------------------------------------------

field_enum! {
    /// Curves available for the `ecdsa_*` opcodes.
    pub enum EcdsaCurve {
        /// secp256k1 curve, used in Bitcoin.
        Secp256k1 = 0,
        /// secp256r1 curve, NIST standard (FIDO).
        Secp256r1 = 1,
    }
}

impl EcdsaCurve {
    /// Returns the AVM version in which this curve became usable via the
    /// `ecdsa_*` opcodes. Values match go-algorand's `ecdsaCurveSpecs[].version`
    /// (`data/transactions/logic/fields.go`): `Secp256k1` shipped with the
    /// opcodes themselves at v5, `Secp256r1` was added at `fidoVersion` (7).
    pub fn version(&self) -> u8 {
        match self {
            Self::Secp256k1 => 5,
            Self::Secp256r1 => 7,
        }
    }
}

// ---------------------------------------------------------------------------
// EcGroup — `ec_add`, `ec_scalar_mul`, `ec_pairing_check`, etc.
// ---------------------------------------------------------------------------

field_enum! {
    /// Elliptic curve groups for the `ec_*` opcodes.
    pub enum EcGroup {
        /// G1 of the BN254 curve.
        BN254g1 = 0,
        /// G2 of the BN254 curve.
        BN254g2 = 1,
        /// G1 of the BLS 12-381 curve.
        BLS12_381g1 = 2,
        /// G2 of the BLS 12-381 curve.
        BLS12_381g2 = 3,
    }
}

// ---------------------------------------------------------------------------
// MimcConfig — `mimc` opcode (0xe6)
// ---------------------------------------------------------------------------

field_enum! {
    /// MiMC hash configuration for the `mimc` opcode.
    pub enum MimcConfig {
        /// MiMC configuration for BN254, Miyaguchi-Preneel mode, 110 rounds.
        BN254Mp110 = 0,
        /// MiMC configuration for BLS12-381, Miyaguchi-Preneel mode, 111 rounds.
        BLS12_381Mp111 = 1,
    }
}

// ---------------------------------------------------------------------------
// Poseidon2Config — `poseidon2` opcode (0xe7)
// ---------------------------------------------------------------------------

field_enum! {
    /// Poseidon2 hash configuration for the `poseidon2` opcode.
    pub enum Poseidon2Config {
        /// Poseidon2 Merkle-Damgard configuration for BN254 with width = 2,
        /// full rounds = 6, partial rounds = 50.
        BN254t2 = 0,
        /// Poseidon2 Merkle-Damgard configuration for BLS12-381 with width = 2,
        /// full rounds = 6, partial rounds = 50.
        BLS12_381t2 = 1,
    }
}

// ---------------------------------------------------------------------------
// Base64Encoding — `base64_decode` opcode (0x5e)
// ---------------------------------------------------------------------------

field_enum! {
    /// Encoding variants for the `base64_decode` opcode.
    pub enum Base64Encoding {
        /// base64url encoding (RFC 4648).
        URLEncoding = 0,
        /// Standard base64 encoding (RFC 4648).
        StdEncoding = 1,
    }
}

impl BlockField {
    /// Returns the AVM version in which this field became readable via
    /// `block`. Values match go-algorand's `blockFieldSpecs[].version`
    /// (`data/transactions/logic/fields.go`), enforced by go's `opBlock`
    /// (`fs.version > cx.version`).
    pub fn version(&self) -> u8 {
        match self {
            // randomnessVersion (data/transactions/logic/opcodes.go).
            Self::BlkSeed | Self::BlkTimestamp => 7,
            // incentiveVersion (data/transactions/logic/opcodes.go).
            Self::BlkProposer
            | Self::BlkFeesCollected
            | Self::BlkBonus
            | Self::BlkBranch
            | Self::BlkFeeSink
            | Self::BlkProtocol
            | Self::BlkTxnCounter
            | Self::BlkProposerPayout => 11,
            // v13 (data/transactions/logic/fields.go: `{BlkBranch512, ..., 13}` etc.
            // -- not `foreignBoxVersion`/`poseidon2Version`; those are unrelated
            // features that happen to share the same numeric version).
            Self::BlkBranch512
            | Self::BlkSha512_256TxnCommitment
            | Self::BlkSha256TxnCommitment
            | Self::BlkSha512TxnCommitment => 13,
        }
    }
}

// ---------------------------------------------------------------------------
// JSONRefType — `json_ref` opcode (0x5f)
// ---------------------------------------------------------------------------

field_enum! {
    /// JSON reference types for the `json_ref` opcode.
    pub enum JSONRefType {
        /// JSON string value.
        JSONString = 0,
        /// JSON uint64 value.
        JSONUint64 = 1,
        /// JSON object value.
        JSONObject = 2,
    }
}

// ---------------------------------------------------------------------------
// VrfStandard — `vrf_verify` opcode (0xd0)
// ---------------------------------------------------------------------------

field_enum! {
    /// VRF standards for the `vrf_verify` opcode.
    pub enum VrfStandard {
        /// Algorand's built-in VRF standard.
        VrfAlgorand = 0,
    }
}

// ---------------------------------------------------------------------------
// BlockField — `block` opcode (0xd1)
// ---------------------------------------------------------------------------

field_enum! {
    /// Fields available via the `block` opcode.
    pub enum BlockField {
        /// The block's VRF seed.
        BlkSeed = 0,
        /// The block's timestamp (seconds from epoch).
        BlkTimestamp = 1,
        /// The block's proposer address (or ZeroAddress pre-Payouts).
        BlkProposer = 2,
        /// Sum of fees for the block (or 0 pre-Payouts).
        BlkFeesCollected = 3,
        /// Extra amount to be paid for the given block.
        BlkBonus = 4,
        /// Hash of the previous block.
        BlkBranch = 5,
        /// Fee sink address for the given round.
        BlkFeeSink = 6,
        /// ConsensusVersion of the block.
        BlkProtocol = 7,
        /// Number of the next transaction after the block.
        BlkTxnCounter = 8,
        /// Actual amount moved from fee sink to proposer.
        BlkProposerPayout = 9,
        /// SHA-512 hash of the previous block header (wider than `BlkBranch`).
        BlkBranch512 = 10,
        /// "Algorand Native" (SHA-512/256) txn merkle root.
        BlkSha512_256TxnCommitment = 11,
        /// SHA-256 txn merkle root.
        BlkSha256TxnCommitment = 12,
        /// SHA-512 txn merkle root.
        BlkSha512TxnCommitment = 13,
    }
}

// ---------------------------------------------------------------------------
// VoterParamsField — `voter_params_get` opcode (0x74)
// ---------------------------------------------------------------------------

field_enum! {
    /// Fields available via the `voter_params_get` opcode.
    pub enum VoterParamsField {
        /// Online stake in microalgos (from the balance round).
        VoterBalance = 0,
        /// Whether the account opted into block payouts via keyreg.
        VoterIncentiveEligible = 1,
    }
}

// ---------------------------------------------------------------------------
// FalconConfig — `falcon_verify` opcode (0x85) from v14 on
// ---------------------------------------------------------------------------

field_enum! {
    /// Falcon parameter sets for the `falcon_verify` opcode.
    pub enum FalconConfig {
        FalconDet1024 = 0,
        FalconDet512 = 1,
    }
}

// ---------------------------------------------------------------------------
// MLDSAConfig — `mldsa_verify` opcode (0xe8)
// ---------------------------------------------------------------------------

field_enum! {
    /// ML-DSA parameter sets for the `mldsa_verify` opcode.
    pub enum MLDSAConfig {
        MLDSA44 = 0,
        MLDSA65 = 1,
    }
}

/// The names of the `imm_index`-th immediate of `mnemonic`, `None` for a plain
/// number. The transaction opcodes share one group here; the assembler and the
/// disassembler tell their scalar and array fields apart.
pub fn field_group(mnemonic: &str, imm_index: usize) -> Option<&'static FieldGroup> {
    let (at, group) = match mnemonic {
        "txn" | "txna" | "txnas" | "itxn" | "itxna" | "itxnas" | "itxn_field" | "gtxns"
        | "gtxnsa" | "gtxnsas" => (0, TxnField::GROUP),
        "gtxn" | "gtxna" | "gtxnas" | "gitxn" | "gitxna" | "gitxnas" => (1, TxnField::GROUP),
        "global" => (0, GlobalField::GROUP),
        "asset_holding_get" => (0, AssetHoldingField::GROUP),
        "asset_params_get" => (0, AssetParamsField::GROUP),
        "app_params_get" | "app_params_set" => (0, AppParamsField::GROUP),
        "acct_params_get" => (0, AcctParamsField::GROUP),
        "voter_params_get" => (0, VoterParamsField::GROUP),
        "ecdsa_verify" | "ecdsa_pk_decompress" | "ecdsa_pk_recover" => (0, EcdsaCurve::GROUP),
        "ec_add"
        | "ec_scalar_mul"
        | "ec_pairing_check"
        | "ec_multi_scalar_mul"
        | "ec_subgroup_check"
        | "ec_map_to" => (0, EcGroup::GROUP),
        "base64_decode" => (0, Base64Encoding::GROUP),
        "json_ref" => (0, JSONRefType::GROUP),
        "vrf_verify" => (0, VrfStandard::GROUP),
        "block" => (0, BlockField::GROUP),
        "mimc" => (0, MimcConfig::GROUP),
        "poseidon2" => (0, Poseidon2Config::GROUP),
        "falcon_verify" => (0, FalconConfig::GROUP),
        "mldsa_verify" => (0, MLDSAConfig::GROUP),
        _ => return None,
    };
    (at == imm_index).then_some(group)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_field_round_trip() {
        assert_eq!(GlobalField::from_u8(0).unwrap(), GlobalField::MinTxnFee);
        assert_eq!(
            GlobalField::from_u8(8).unwrap(),
            GlobalField::CurrentApplicationID,
        );
        assert_eq!(
            GlobalField::from_u8(22).unwrap(),
            GlobalField::PayoutsMaxBalance,
        );
        assert!(GlobalField::from_u8(23).is_none());
        assert!(GlobalField::from_u8(255).is_none());
    }

    #[test]
    fn txn_field_round_trip() {
        assert_eq!(TxnField::from_u8(0).unwrap(), TxnField::Sender);
        assert_eq!(TxnField::from_u8(3).unwrap(), TxnField::FirstValidTime);
        assert_eq!(TxnField::from_u8(16).unwrap(), TxnField::TypeEnum);
        assert_eq!(TxnField::from_u8(23).unwrap(), TxnField::TxID);
        assert_eq!(TxnField::from_u8(48).unwrap(), TxnField::Assets);
        assert_eq!(
            TxnField::from_u8(67).unwrap(),
            TxnField::NumClearStateProgramPages,
        );
        assert_eq!(TxnField::from_u8(68).unwrap(), TxnField::RejectVersion);
        assert!(TxnField::from_u8(69).is_none());
    }

    #[test]
    fn asset_holding_field_round_trip() {
        assert_eq!(
            AssetHoldingField::from_u8(0).unwrap(),
            AssetHoldingField::AssetBalance,
        );
        assert_eq!(
            AssetHoldingField::from_u8(1).unwrap(),
            AssetHoldingField::AssetFrozen,
        );
        assert!(AssetHoldingField::from_u8(2).is_none());
    }

    #[test]
    fn asset_params_field_round_trip() {
        assert_eq!(
            AssetParamsField::from_u8(0).unwrap(),
            AssetParamsField::AssetTotal,
        );
        assert_eq!(
            AssetParamsField::from_u8(11).unwrap(),
            AssetParamsField::AssetCreator,
        );
        assert!(AssetParamsField::from_u8(12).is_none());
    }

    #[test]
    fn app_params_field_round_trip() {
        assert_eq!(
            AppParamsField::from_u8(0).unwrap(),
            AppParamsField::AppApprovalProgram,
        );
        assert_eq!(
            AppParamsField::from_u8(8).unwrap(),
            AppParamsField::AppAddress,
        );
        // Issue #659: AppVersion(9)/AppSizeSponsor(10) were previously
        // missing entirely (a pre-existing gap uncovered while adding the
        // new fields below at their go-algorand-correct indices 11/12),
        // and AppForeignBoxReads(11)/AppFamilyBoxAccess(12) are new in
        // v5.0.0-stable. All four must now round-trip.
        assert_eq!(
            AppParamsField::from_u8(9).unwrap(),
            AppParamsField::AppVersion,
        );
        assert_eq!(
            AppParamsField::from_u8(10).unwrap(),
            AppParamsField::AppSizeSponsor,
        );
        assert_eq!(
            AppParamsField::from_u8(11).unwrap(),
            AppParamsField::AppForeignBoxReads,
        );
        assert_eq!(
            AppParamsField::from_u8(12).unwrap(),
            AppParamsField::AppFamilyBoxAccess,
        );
        assert!(AppParamsField::from_u8(13).is_none());
    }

    #[test]
    fn app_params_field_get_version_matches_go_algorand() {
        // go-algorand data/transactions/logic/fields.go appParamsFieldSpecs.
        assert_eq!(AppParamsField::AppApprovalProgram.version(), 5);
        assert_eq!(AppParamsField::AppAddress.version(), 5);
        assert_eq!(AppParamsField::AppVersion.version(), 12);
        assert_eq!(AppParamsField::AppSizeSponsor.version(), 13);
        assert_eq!(AppParamsField::AppForeignBoxReads.version(), 13);
        assert_eq!(AppParamsField::AppFamilyBoxAccess.version(), 13);
    }

    #[test]
    fn app_params_field_set_version_only_new_fields_settable() {
        // Only AppForeignBoxReads/AppFamilyBoxAccess are settable via
        // app_params_set; every other field's setVersion is 0 ("never
        // settable this way"), matching go-algorand's appParamsFieldSpecs.
        for f in [
            AppParamsField::AppApprovalProgram,
            AppParamsField::AppClearStateProgram,
            AppParamsField::AppGlobalNumUint,
            AppParamsField::AppGlobalNumByteSlice,
            AppParamsField::AppLocalNumUint,
            AppParamsField::AppLocalNumByteSlice,
            AppParamsField::AppExtraProgramPages,
            AppParamsField::AppCreator,
            AppParamsField::AppAddress,
            AppParamsField::AppVersion,
            AppParamsField::AppSizeSponsor,
        ] {
            assert_eq!(f.set_version(), 0, "{f} should not be settable");
        }
        assert_eq!(AppParamsField::AppForeignBoxReads.set_version(), 13);
        assert_eq!(AppParamsField::AppFamilyBoxAccess.set_version(), 13);
    }

    #[test]
    fn app_params_field_name_and_by_name_round_trip_new_fields() {
        for (idx, name) in [
            (9u8, "AppVersion"),
            (10, "AppSizeSponsor"),
            (11, "AppForeignBoxReads"),
            (12, "AppFamilyBoxAccess"),
        ] {
            assert_eq!(AppParamsField::GROUP.name(idx), Some(name));
            assert_eq!(AppParamsField::GROUP.index(name), Some(idx));
        }
    }

    #[test]
    fn acct_params_field_round_trip() {
        assert_eq!(
            AcctParamsField::from_u8(0).unwrap(),
            AcctParamsField::AcctBalance,
        );
        assert_eq!(
            AcctParamsField::from_u8(14).unwrap(),
            AcctParamsField::AcctLastHeartbeat,
        );
        assert!(AcctParamsField::from_u8(15).is_none());
    }

    #[test]
    fn itxn_field_is_txn_field() {
        // ItxnField is a type alias for TxnField.
        let f: ItxnField = TxnField::Sender;
        assert_eq!(f, TxnField::Sender);
    }

    #[test]
    fn ecdsa_curve_round_trip() {
        assert_eq!(EcdsaCurve::from_u8(0).unwrap(), EcdsaCurve::Secp256k1);
        assert_eq!(EcdsaCurve::from_u8(1).unwrap(), EcdsaCurve::Secp256r1);
        assert!(EcdsaCurve::from_u8(2).is_none());
    }

    #[test]
    fn ec_group_round_trip() {
        assert_eq!(EcGroup::from_u8(0).unwrap(), EcGroup::BN254g1);
        assert_eq!(EcGroup::from_u8(1).unwrap(), EcGroup::BN254g2);
        assert_eq!(EcGroup::from_u8(2).unwrap(), EcGroup::BLS12_381g1);
        assert_eq!(EcGroup::from_u8(3).unwrap(), EcGroup::BLS12_381g2);
        assert!(EcGroup::from_u8(4).is_none());
    }

    #[test]
    fn mimc_config_round_trip() {
        assert_eq!(MimcConfig::from_u8(0).unwrap(), MimcConfig::BN254Mp110);
        assert_eq!(MimcConfig::from_u8(1).unwrap(), MimcConfig::BLS12_381Mp111,);
        assert!(MimcConfig::from_u8(2).is_none());
    }

    #[test]
    fn poseidon2_config_round_trip() {
        assert_eq!(
            Poseidon2Config::from_u8(0).unwrap(),
            Poseidon2Config::BN254t2
        );
        assert_eq!(
            Poseidon2Config::from_u8(1).unwrap(),
            Poseidon2Config::BLS12_381t2,
        );
        assert!(Poseidon2Config::from_u8(2).is_none());
        assert_eq!(Poseidon2Config::GROUP.index("BN254t2"), Some(0));
        assert_eq!(Poseidon2Config::GROUP.index("BLS12_381t2"), Some(1));
        assert_eq!(Poseidon2Config::GROUP.index("bogus"), None);
        assert_eq!(Poseidon2Config::GROUP.name(0), Some("BN254t2"));
        assert_eq!(Poseidon2Config::GROUP.name(1), Some("BLS12_381t2"));
        assert_eq!(Poseidon2Config::GROUP.name(2), None);
    }

    #[test]
    fn base64_encoding_round_trip() {
        assert_eq!(
            Base64Encoding::from_u8(0).unwrap(),
            Base64Encoding::URLEncoding,
        );
        assert_eq!(
            Base64Encoding::from_u8(1).unwrap(),
            Base64Encoding::StdEncoding,
        );
        assert!(Base64Encoding::from_u8(2).is_none());
    }

    #[test]
    fn json_ref_type_round_trip() {
        assert_eq!(JSONRefType::from_u8(0).unwrap(), JSONRefType::JSONString,);
        assert_eq!(JSONRefType::from_u8(1).unwrap(), JSONRefType::JSONUint64,);
        assert_eq!(JSONRefType::from_u8(2).unwrap(), JSONRefType::JSONObject,);
        assert!(JSONRefType::from_u8(3).is_none());
    }

    #[test]
    fn vrf_standard_round_trip() {
        assert_eq!(VrfStandard::from_u8(0).unwrap(), VrfStandard::VrfAlgorand,);
        assert!(VrfStandard::from_u8(1).is_none());
    }

    #[test]
    fn block_field_round_trip() {
        assert_eq!(BlockField::from_u8(0).unwrap(), BlockField::BlkSeed);
        assert_eq!(BlockField::from_u8(1).unwrap(), BlockField::BlkTimestamp);
        assert_eq!(BlockField::from_u8(2).unwrap(), BlockField::BlkProposer);
        assert_eq!(
            BlockField::from_u8(9).unwrap(),
            BlockField::BlkProposerPayout,
        );
        assert_eq!(BlockField::from_u8(10).unwrap(), BlockField::BlkBranch512);
        assert_eq!(
            BlockField::from_u8(11).unwrap(),
            BlockField::BlkSha512_256TxnCommitment,
        );
        assert_eq!(
            BlockField::from_u8(12).unwrap(),
            BlockField::BlkSha256TxnCommitment,
        );
        assert_eq!(
            BlockField::from_u8(13).unwrap(),
            BlockField::BlkSha512TxnCommitment,
        );
        assert!(BlockField::from_u8(14).is_none());
    }

    #[test]
    fn block_field_v13_fields_version_gated() {
        assert_eq!(BlockField::BlkBranch512.version(), 13);
        assert_eq!(BlockField::BlkSha512_256TxnCommitment.version(), 13);
        assert_eq!(BlockField::BlkSha256TxnCommitment.version(), 13);
        assert_eq!(BlockField::BlkSha512TxnCommitment.version(), 13);
    }

    #[test]
    fn voter_params_field_round_trip() {
        assert_eq!(
            VoterParamsField::from_u8(0).unwrap(),
            VoterParamsField::VoterBalance,
        );
        assert_eq!(
            VoterParamsField::from_u8(1).unwrap(),
            VoterParamsField::VoterIncentiveEligible,
        );
        assert!(VoterParamsField::from_u8(2).is_none());
    }
}
