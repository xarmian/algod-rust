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

//! The state changes of a block, as go-algorand's `ledger/ledgercore` package
//! describes them.
//!
//! Every type is written the way go-codec writes go's type of the same name:
//! msgpack through `algo_codec::to_vec_named_str_preserving`, which the REST
//! API also turns into go's JSON (`tools/rest-fault-oracle` compares both with
//! go). A type whose go counterpart has a `codec:",omitempty,omitemptyarray"`
//! marker leaves out its zero fields. The others write every field, `null` for
//! a nil map, slice or pointer.

use std::collections::HashMap;

use algo_types::serde_bytes_array::{
    serde_bytes_32, serde_bytes_32_opt, serde_bytes_64, serde_raw_str,
};
use algo_types::{Address, BlockHeader, Digest, Round, StateSchema};
use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};

fn is_zero<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

fn map_or_null<K: Serialize, V: Serialize, S: Serializer>(
    map: &HashMap<K, V>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    if map.is_empty() {
        return serializer.serialize_none();
    }
    serializer.collect_map(map)
}

fn vec_or_null<T: Serialize, S: Serializer>(vec: &[T], serializer: S) -> Result<S::Ok, S::Error> {
    if vec.is_empty() {
        return serializer.serialize_none();
    }
    serializer.collect_seq(vec)
}

/// A map whose keys are a go `string`: bytes that need not be UTF-8.
fn string_map<V: Serialize, S: Serializer>(
    map: &HashMap<Vec<u8>, V>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    struct Key<'a>(&'a [u8]);
    impl Serialize for Key<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serde_raw_str::serialize(self.0, serializer)
        }
    }
    let mut out = serializer.serialize_map(Some(map.len()))?;
    for (key, value) in map {
        out.serialize_entry(&Key(key), value)?;
    }
    out.end()
}

fn string_map_or_null<V: Serialize, S: Serializer>(
    map: &HashMap<Vec<u8>, V>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    if map.is_empty() {
        return serializer.serialize_none();
    }
    string_map(map, serializer)
}

/// `map[transactions.Txid]IncludedTransactions`: the keys are binary.
fn txid_map<S: Serializer>(
    map: &HashMap<Digest, IncludedTransactions>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_map(
        map.iter()
            .map(|(id, included)| (serde_bytes::Bytes::new(&id.0), included)),
    )
}

/// A count of Algos, and of the units they earn rewards for.
#[derive(Debug, Clone, Default, PartialEq, Serialize, serde::Deserialize)]
#[serde(default)]
pub struct AlgoCount {
    #[serde(rename = "mon", skip_serializing_if = "is_zero")]
    pub money: u64,
    #[serde(rename = "rwd", skip_serializing_if = "is_zero")]
    pub reward_units: u64,
}

/// The totals of all accounts by status.
#[derive(Debug, Clone, Default, PartialEq, Serialize, serde::Deserialize)]
#[serde(default)]
pub struct AccountTotals {
    #[serde(rename = "online", skip_serializing_if = "is_zero")]
    pub online: AlgoCount,
    #[serde(rename = "offline", skip_serializing_if = "is_zero")]
    pub offline: AlgoCount,
    #[serde(rename = "notpart", skip_serializing_if = "is_zero")]
    pub not_participating: AlgoCount,
    #[serde(rename = "rwdlvl", skip_serializing_if = "is_zero")]
    pub rewards_level: u64,
}

impl AccountTotals {
    /// go `AccountTotals.RewardUnits` (`ledger/ledgercore/totals.go`): the
    /// online plus offline reward units, the divisor of the rewards-level
    /// advance and the multiplier of the block-start pool withdrawal.
    pub fn reward_units(&self) -> u64 {
        self.online
            .reward_units
            .saturating_add(self.offline.reward_units)
    }
}

/// A box (or other key-value entry) before and after a round. `None` is a box
/// that doesn't exist, which an empty box does.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct KvValueDelta {
    #[serde(rename = "Data", with = "serde_bytes")]
    pub data: Option<Vec<u8>>,
    #[serde(rename = "OldData", with = "serde_bytes")]
    pub old_data: Option<Vec<u8>>,
}

/// Where a transaction is in its block, and until when it is valid.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct IncludedTransactions {
    #[serde(rename = "LastValid")]
    pub last_valid: Round,
    #[serde(rename = "Intra")]
    pub intra: u64,
}

/// A created or deleted asset or application.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct ModifiedCreatable {
    /// 0 = asset, 1 = application.
    #[serde(rename = "Ctype")]
    pub ctype: u64,
    /// Whether it was created (true) or deleted (false).
    #[serde(rename = "Created")]
    pub created: bool,
    #[serde(rename = "Creator")]
    pub creator: Address,
    /// How many rounds held in memory modify it.
    #[serde(rename = "Ndeltas")]
    pub ndeltas: i64,
}

/// A lease: a transaction with the same pair can't be confirmed before it ends.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct Txlease {
    // In the order go's codec writes them.
    #[serde(rename = "Lease", with = "serde_bytes_32")]
    pub lease: [u8; 32],
    #[serde(rename = "Sender")]
    pub sender: Address,
}

/// The voting keys of an account.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VotingData {
    #[serde(rename = "VoteID", with = "serde_bytes_32")]
    pub vote_id: [u8; 32],
    #[serde(rename = "SelectionID", with = "serde_bytes_32")]
    pub selection_id: [u8; 32],
    #[serde(rename = "StateProofID", with = "serde_bytes_64")]
    pub state_proof_id: [u8; 64],
    #[serde(rename = "VoteFirstValid")]
    pub vote_first_valid: Round,
    #[serde(rename = "VoteLastValid")]
    pub vote_last_valid: Round,
    #[serde(rename = "VoteKeyDilution")]
    pub vote_key_dilution: u64,
}

impl Default for VotingData {
    fn default() -> Self {
        VotingData {
            vote_id: [0; 32],
            selection_id: [0; 32],
            state_proof_id: [0; 64],
            vote_first_valid: Round(0),
            vote_last_valid: Round(0),
            vote_key_dilution: 0,
        }
    }
}

/// An account without its keys and without its assets and applications, of
/// which it has the number.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct AccountBaseData {
    /// 0 = offline, 1 = online, 2 = not participating.
    #[serde(rename = "Status")]
    pub status: u64,
    #[serde(rename = "MicroAlgos")]
    pub micro_algos: u64,
    #[serde(rename = "RewardsBase")]
    pub rewards_base: u64,
    #[serde(rename = "RewardedMicroAlgos")]
    pub rewarded_micro_algos: u64,
    #[serde(rename = "AuthAddr")]
    pub auth_addr: Address,
    #[serde(rename = "IncentiveEligible")]
    pub incentive_eligible: bool,
    #[serde(rename = "TotalAppSchema")]
    pub total_app_schema: StateSchema,
    #[serde(rename = "TotalExtraAppPages")]
    pub total_extra_app_pages: u32,
    #[serde(rename = "TotalAppParams")]
    pub total_app_params: u64,
    #[serde(rename = "TotalAppLocalStates")]
    pub total_app_local_states: u64,
    #[serde(rename = "TotalAssetParams")]
    pub total_asset_params: u64,
    #[serde(rename = "TotalAssets")]
    pub total_assets: u64,
    #[serde(rename = "TotalBoxes")]
    pub total_boxes: u64,
    #[serde(rename = "TotalBoxBytes")]
    pub total_box_bytes: u64,
    #[serde(rename = "LastProposed")]
    pub last_proposed: Round,
    #[serde(rename = "LastHeartbeat")]
    pub last_heartbeat: Round,
}

/// go's `ledgercore.AccountData`.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct LedgercoreAccountData {
    #[serde(flatten)]
    pub base: AccountBaseData,
    #[serde(flatten)]
    pub voting: VotingData,
}

/// An account and its address.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BalanceRecord {
    #[serde(rename = "Addr")]
    pub addr: Address,
    #[serde(flatten)]
    pub account_data: LedgercoreAccountData,
}

/// A changed (`Some`) or deleted asset holding.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct AssetHoldingDelta {
    #[serde(rename = "Holding")]
    pub holding: Option<AssetHoldingRecord>,
    #[serde(rename = "Deleted")]
    pub deleted: bool,
}

/// go's `basics.AssetHolding`.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct AssetHoldingRecord {
    #[serde(rename = "a", skip_serializing_if = "is_zero")]
    pub amount: u64,
    #[serde(rename = "f", skip_serializing_if = "is_zero")]
    pub frozen: bool,
}

/// Changed (`Some`) or deleted asset parameters.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct AssetParamsDelta {
    #[serde(rename = "Params")]
    pub params: Option<AssetParamsRecord>,
    #[serde(rename = "Deleted")]
    pub deleted: bool,
}

/// go's `basics.AssetParams`. A name is a go `string`: bytes that need not be
/// UTF-8.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct AssetParamsRecord {
    #[serde(rename = "t", skip_serializing_if = "is_zero")]
    pub total: u64,
    #[serde(rename = "dc", skip_serializing_if = "is_zero")]
    pub decimals: u32,
    #[serde(rename = "df", skip_serializing_if = "is_zero")]
    pub default_frozen: bool,
    #[serde(rename = "un", skip_serializing_if = "is_zero", with = "serde_raw_str")]
    pub unit_name: Vec<u8>,
    #[serde(rename = "an", skip_serializing_if = "is_zero", with = "serde_raw_str")]
    pub asset_name: Vec<u8>,
    #[serde(rename = "au", skip_serializing_if = "is_zero", with = "serde_raw_str")]
    pub url: Vec<u8>,
    #[serde(
        rename = "am",
        skip_serializing_if = "is_zero",
        with = "serde_bytes_32_opt"
    )]
    pub metadata_hash: Option<[u8; 32]>,
    #[serde(rename = "m", skip_serializing_if = "is_zero")]
    pub manager: Address,
    #[serde(rename = "r", skip_serializing_if = "is_zero")]
    pub reserve: Address,
    #[serde(rename = "f", skip_serializing_if = "is_zero")]
    pub freeze: Address,
    #[serde(rename = "c", skip_serializing_if = "is_zero")]
    pub clawback: Address,
}

/// The changed (`Some`) or deleted local state of an application.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct AppLocalStateDelta {
    #[serde(rename = "LocalState")]
    pub local_state: Option<AppLocalStateRecord>,
    #[serde(rename = "Deleted")]
    pub deleted: bool,
}

/// go's `basics.AppLocalState`.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct AppLocalStateRecord {
    #[serde(rename = "hsch", skip_serializing_if = "is_zero")]
    pub schema: StateSchema,
    #[serde(
        rename = "tkv",
        skip_serializing_if = "is_zero",
        serialize_with = "string_map"
    )]
    pub key_value: HashMap<Vec<u8>, TealValueRecord>,
}

/// go's `basics.TealValue`.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct TealValueRecord {
    /// 1 = bytes, 2 = uint.
    #[serde(rename = "tt", skip_serializing_if = "is_zero")]
    pub value_type: u64,
    #[serde(rename = "tb", skip_serializing_if = "is_zero", with = "serde_raw_str")]
    pub bytes: Vec<u8>,
    #[serde(rename = "ui", skip_serializing_if = "is_zero")]
    pub uint: u64,
}

/// Changed (`Some`) or deleted application parameters.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct AppParamsDelta {
    #[serde(rename = "Params")]
    pub params: Option<AppParamsRecord>,
    #[serde(rename = "Deleted")]
    pub deleted: bool,
}

/// go's `basics.AppParams`.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct AppParamsRecord {
    #[serde(
        rename = "approv",
        skip_serializing_if = "is_zero",
        with = "serde_bytes"
    )]
    pub approval_program: Vec<u8>,
    #[serde(
        rename = "clearp",
        skip_serializing_if = "is_zero",
        with = "serde_bytes"
    )]
    pub clear_state_program: Vec<u8>,
    #[serde(
        rename = "gs",
        skip_serializing_if = "is_zero",
        serialize_with = "string_map"
    )]
    pub global_state: HashMap<Vec<u8>, TealValueRecord>,
    #[serde(rename = "lsch", skip_serializing_if = "is_zero")]
    pub local_state_schema: StateSchema,
    #[serde(rename = "gsch", skip_serializing_if = "is_zero")]
    pub global_state_schema: StateSchema,
    #[serde(rename = "epp", skip_serializing_if = "is_zero")]
    pub extra_program_pages: u32,
    #[serde(rename = "v", skip_serializing_if = "is_zero")]
    pub version: u64,
    #[serde(rename = "ss", skip_serializing_if = "is_zero")]
    pub size_sponsor: Address,
    #[serde(rename = "fbr", skip_serializing_if = "is_zero")]
    pub foreign_box_reads: bool,
    #[serde(rename = "fba", skip_serializing_if = "is_zero")]
    pub family_box_access: bool,
}

/// What changed for an account in an application.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct AppResourceRecord {
    #[serde(rename = "Aidx")]
    pub aidx: u64,
    #[serde(rename = "Addr")]
    pub addr: Address,
    #[serde(rename = "Params")]
    pub params: AppParamsDelta,
    #[serde(rename = "State")]
    pub state: AppLocalStateDelta,
}

/// What changed for an account in an asset.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct AssetResourceRecord {
    #[serde(rename = "Aidx")]
    pub aidx: u64,
    #[serde(rename = "Addr")]
    pub addr: Address,
    #[serde(rename = "Params")]
    pub params: AssetParamsDelta,
    #[serde(rename = "Holding")]
    pub holding: AssetHoldingDelta,
}

/// The accounts a block changed. A round's `Accts` is never nil in go, so it is
/// written as `[]` when empty; see [`StateDeltaSubset`] for a group's.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct AccountDeltas {
    /// A deleted account has empty data.
    #[serde(rename = "Accts")]
    pub accts: Vec<BalanceRecord>,
    #[serde(rename = "AppResources", serialize_with = "vec_or_null")]
    pub app_resources: Vec<AppResourceRecord>,
    #[serde(rename = "AssetResources", serialize_with = "vec_or_null")]
    pub asset_resources: Vec<AssetResourceRecord>,
}

/// Everything a block changed: go's `ledgercore.StateDelta`.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct StateDelta {
    #[serde(rename = "Accts")]
    pub accts: AccountDeltas,
    /// Boxes by their key in go's key-value store:
    /// `"bx:" + big-endian(app id) + name`.
    #[serde(rename = "KvMods", serialize_with = "string_map_or_null")]
    pub kv_mods: HashMap<Vec<u8>, KvValueDelta>,
    /// The transactions of the block. Never nil in go.
    #[serde(rename = "Txids", serialize_with = "txid_map")]
    pub txids: HashMap<Digest, IncludedTransactions>,
    /// The leases taken, with the last round of each.
    #[serde(rename = "Txleases", serialize_with = "map_or_null")]
    pub txleases: HashMap<Txlease, Round>,
    #[serde(rename = "Creatables", serialize_with = "map_or_null")]
    pub creatables: HashMap<u64, ModifiedCreatable>,
    #[serde(rename = "Hdr")]
    pub hdr: Option<BlockHeader>,
    #[serde(rename = "StateProofNext")]
    pub state_proof_next: Round,
    #[serde(rename = "PrevTimestamp")]
    pub prev_timestamp: i64,
    #[serde(rename = "Totals")]
    pub totals: AccountTotals,
}

impl StateDelta {
    /// About how many bytes it takes in memory.
    pub(crate) fn memory(&self) -> usize {
        fn table<K, V>(map: &HashMap<K, V>) -> usize {
            map.capacity() * size_of::<(K, V)>()
        }
        fn teal(map: &HashMap<Vec<u8>, TealValueRecord>) -> usize {
            let data = map.iter().map(|(key, value)| key.len() + value.bytes.len());
            table(map) + data.sum::<usize>()
        }
        let AccountDeltas {
            accts,
            app_resources,
            asset_resources,
        } = &self.accts;
        let apps = app_resources.iter().map(|app| {
            let params = app.params.params.as_ref().map_or(0, |params| {
                params.approval_program.len()
                    + params.clear_state_program.len()
                    + teal(&params.global_state)
            });
            let state = app.state.local_state.as_ref();
            params + state.map_or(0, |state| teal(&state.key_value))
        });
        let boxes = self.kv_mods.iter().map(|(key, value)| {
            let len = |data: &Option<Vec<u8>>| data.as_ref().map_or(0, Vec::len);
            key.len() + len(&value.data) + len(&value.old_data)
        });
        size_of::<Self>()
            + accts.capacity() * size_of::<BalanceRecord>()
            + app_resources.capacity() * size_of::<AppResourceRecord>()
            + asset_resources.capacity() * size_of::<AssetResourceRecord>()
            + apps.sum::<usize>()
            + table(&self.kv_mods)
            + boxes.sum::<usize>()
            + table(&self.txids)
            + table(&self.txleases)
            + table(&self.creatables)
    }
}

/// Everything a transaction group changed: go's `eval.StateDeltaSubset`
/// (`ledger/eval/txntracer.go`), which unlike [`StateDelta`] leaves out what is
/// empty.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct StateDeltaSubset {
    #[serde(
        rename = "Accts",
        skip_serializing_if = "is_zero",
        serialize_with = "group_accts"
    )]
    pub accts: AccountDeltas,
    #[serde(
        rename = "KvMods",
        skip_serializing_if = "is_zero",
        serialize_with = "string_map"
    )]
    pub kv_mods: HashMap<Vec<u8>, KvValueDelta>,
    #[serde(
        rename = "Txids",
        skip_serializing_if = "is_zero",
        serialize_with = "txid_map"
    )]
    pub txids: HashMap<Digest, IncludedTransactions>,
    #[serde(rename = "Txleases", skip_serializing_if = "is_zero")]
    pub txleases: HashMap<Txlease, Round>,
    #[serde(rename = "Creatables", skip_serializing_if = "is_zero")]
    pub creatables: HashMap<u64, ModifiedCreatable>,
    #[serde(rename = "Hdr", skip_serializing_if = "Option::is_none")]
    pub hdr: Option<BlockHeader>,
}

/// go's `convertStateDelta` leaves an empty list of a group nil.
fn group_accts<S: Serializer>(accts: &AccountDeltas, serializer: S) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct Group<'a> {
        #[serde(serialize_with = "vec_or_null")]
        accts: &'a [BalanceRecord],
        #[serde(serialize_with = "vec_or_null")]
        app_resources: &'a [AppResourceRecord],
        #[serde(serialize_with = "vec_or_null")]
        asset_resources: &'a [AssetResourceRecord],
    }
    Group {
        accts: &accts.accts,
        app_resources: &accts.app_resources,
        asset_resources: &accts.asset_resources,
    }
    .serialize(serializer)
}

impl From<StateDelta> for StateDeltaSubset {
    fn from(delta: StateDelta) -> Self {
        StateDeltaSubset {
            accts: delta.accts,
            kv_mods: delta.kv_mods,
            txids: delta.txids,
            txleases: delta.txleases,
            creatables: delta.creatables,
            hdr: delta.hdr,
        }
    }
}
