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

use algo_types::Digest;
use serde::{Deserialize, Serialize};

/// Node status as returned by `GET /v2/status`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeStatus {
    /// The last committed round.
    #[serde(rename = "last-round")]
    pub last_round: u64,

    /// Time since last round in nanoseconds.
    #[serde(rename = "time-since-last-round", default)]
    pub time_since_last_round: u64,

    /// Catchup time in nanoseconds (0 when synced).
    #[serde(rename = "catchup-time", default)]
    pub catchup_time: u64,

    /// Last consensus protocol version.
    #[serde(rename = "last-version", default)]
    pub last_version: String,

    /// Next consensus protocol version.
    #[serde(rename = "next-version", default)]
    pub next_version: String,

    /// Round at which the next version takes effect.
    #[serde(rename = "next-version-round", default)]
    pub next_version_round: u64,

    /// Whether the next version is supported by this node.
    #[serde(rename = "next-version-supported", default)]
    pub next_version_supported: bool,

    /// Whether the node has stopped at the upgrade round.
    #[serde(rename = "stopped-at-unsupported-round", default)]
    pub stopped_at_unsupported_round: bool,

    /// The last catchpoint seen by the node.
    #[serde(rename = "last-catchpoint", default)]
    pub last_catchpoint: Option<String>,

    /// Catchpoint label being downloaded; `None` (or empty) outside
    /// catchpoint catchup. Mirrors Go's `model.NodeStatusResponse.Catchpoint`.
    #[serde(rename = "catchpoint", default)]
    pub catchpoint: Option<String>,

    /// Catchpoint catchup progress (account-trie download).
    #[serde(rename = "catchpoint-total-accounts", default)]
    pub catchpoint_total_accounts: Option<u64>,
    #[serde(rename = "catchpoint-processed-accounts", default)]
    pub catchpoint_processed_accounts: Option<u64>,
    #[serde(rename = "catchpoint-verified-accounts", default)]
    pub catchpoint_verified_accounts: Option<u64>,
    #[serde(rename = "catchpoint-total-kvs", default)]
    pub catchpoint_total_kvs: Option<u64>,
    #[serde(rename = "catchpoint-processed-kvs", default)]
    pub catchpoint_processed_kvs: Option<u64>,
    #[serde(rename = "catchpoint-verified-kvs", default)]
    pub catchpoint_verified_kvs: Option<u64>,

    /// Catchpoint block-replay progress.
    #[serde(rename = "catchpoint-acquired-blocks", default)]
    pub catchpoint_acquired_blocks: Option<u64>,
    #[serde(rename = "catchpoint-total-blocks", default)]
    pub catchpoint_total_blocks: Option<u64>,

    /// Consensus-upgrade-voting fields. Optional in Go's model; we
    /// default-zero everywhere `nilToZero` would in
    /// `cmd/goal/node.go:480-494`.
    #[serde(rename = "upgrade-next-protocol-vote-before", default)]
    pub upgrade_next_protocol_vote_before: Option<u64>,
    #[serde(rename = "upgrade-votes-required", default)]
    pub upgrade_votes_required: Option<u64>,
    #[serde(rename = "upgrade-no-votes", default)]
    pub upgrade_no_votes: Option<u64>,
    #[serde(rename = "upgrade-yes-votes", default)]
    pub upgrade_yes_votes: Option<u64>,
    #[serde(rename = "upgrade-vote-rounds", default)]
    pub upgrade_vote_rounds: Option<u64>,
}

/// `GET /versions` (or `/v2/versions`) response. Mirrors Go's
/// `daemon/algod/api/spec/common/model.go:25` (`Version`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AlgodVersions {
    #[serde(rename = "versions", default)]
    pub versions: Vec<String>,
    #[serde(rename = "genesis_id", default)]
    pub genesis_id: String,
    /// Standard-base64-encoded 32-byte genesis hash. Kept as the raw
    /// string so callers print byte-exactly what Go does.
    #[serde(rename = "genesis_hash_b64", default)]
    pub genesis_hash_b64: String,
}

/// Account information as returned by `GET /v2/accounts/{addr}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountInfo {
    pub address: String,
    pub amount: u64,
    #[serde(rename = "amount-without-pending-rewards")]
    pub amount_without_pending_rewards: u64,
    #[serde(rename = "pending-rewards")]
    pub pending_rewards: u64,
    pub rewards: u64,
    pub status: String,
    #[serde(rename = "auth-addr", default)]
    pub auth_addr: Option<String>,
    #[serde(rename = "min-balance", default)]
    pub min_balance: u64,
    /// Round at which this information was current.
    pub round: u64,
    /// Total number of assets this account has opted into.
    #[serde(rename = "total-assets-opted-in", default)]
    pub total_assets_opted_in: u64,
    /// Total number of assets created by this account.
    #[serde(rename = "total-created-assets", default)]
    pub total_created_assets: u64,
    /// Total number of apps this account has opted into.
    #[serde(rename = "total-apps-opted-in", default)]
    pub total_apps_opted_in: u64,
    /// Total number of apps created by this account.
    #[serde(rename = "total-created-apps", default)]
    pub total_created_apps: u64,
    /// \[apar\] parameters of assets created by this account. Present on the
    /// plain (no `exclude`) `GET /v2/accounts/{addr}` this client issues;
    /// used by `goal asset ...`'s `--unitname`/`--creator` lookup.
    #[serde(rename = "created-assets", default)]
    pub created_assets: Option<Vec<CreatedAssetEntry>>,
}

/// Serde adapter for `Vec<u8>` ↔ base64-string-on-the-wire. Algorand's
/// REST surface base64-encodes every `[]byte` field per Go's stdlib
/// `encoding/json` default; we mirror that for the participation
/// types.
mod base64_vec {
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &Vec<u8>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(v))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        base64::engine::general_purpose::STANDARD
            .decode(s.as_bytes())
            .map_err(serde::de::Error::custom)
    }
}

mod base64_vec_opt {
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(bytes) => {
                s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
            }
            None => s.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let opt: Option<String> = Option::deserialize(d)?;
        opt.map(|s| {
            base64::engine::general_purpose::STANDARD
                .decode(s.as_bytes())
                .map_err(serde::de::Error::custom)
        })
        .transpose()
    }
}

/// `AccountParticipation` — the participation parameters Go's REST
/// surface exposes on a participation key.
/// Mirrors `../go-algorand/daemon/algod/api/server/v2/generated/model/types.go::AccountParticipation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountParticipation {
    /// `[sel]` selection public key (32 bytes).
    #[serde(rename = "selection-participation-key", with = "base64_vec")]
    pub selection_participation_key: Vec<u8>,
    /// `[stprf]` root of the state proof key (optional, ~64-byte commitment).
    #[serde(
        rename = "state-proof-key",
        default,
        skip_serializing_if = "Option::is_none",
        with = "base64_vec_opt"
    )]
    pub state_proof_key: Option<Vec<u8>>,
    /// `[voteFst]` first round for which this participation is valid.
    #[serde(rename = "vote-first-valid")]
    pub vote_first_valid: u64,
    /// `[voteKD]` number of subkeys in each batch of participation keys.
    #[serde(rename = "vote-key-dilution")]
    pub vote_key_dilution: u64,
    /// `[voteLst]` last round for which this participation is valid.
    #[serde(rename = "vote-last-valid")]
    pub vote_last_valid: u64,
    /// `[vote]` root participation public key (32 bytes).
    #[serde(rename = "vote-participation-key", with = "base64_vec")]
    pub vote_participation_key: Vec<u8>,
}

/// `ParticipationKey` — the wrapper Algod returns from
/// `GET /v2/participation` and `GET /v2/participation/{id}`. Mirrors
/// Go's `model.ParticipationKey`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParticipationKey {
    /// The key's ParticipationID (base32 string).
    pub id: String,
    /// Address the key was generated for.
    pub address: String,
    /// When registered, first round usable.
    #[serde(
        rename = "effective-first-valid",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub effective_first_valid: Option<u64>,
    /// When registered, last round usable.
    #[serde(
        rename = "effective-last-valid",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub effective_last_valid: Option<u64>,
    /// Round when this key was last used to propose a block.
    #[serde(
        rename = "last-block-proposal",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub last_block_proposal: Option<u64>,
    /// Round when this key was last used to generate a state proof.
    #[serde(
        rename = "last-state-proof",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub last_state_proof: Option<u64>,
    /// Round when this key was last used to vote.
    #[serde(rename = "last-vote", default, skip_serializing_if = "Option::is_none")]
    pub last_vote: Option<u64>,
    /// Participation parameters.
    pub key: AccountParticipation,
}

/// A transaction identifier — the base32-encoded SHA-512/256 of the canonical
/// msgpack encoding of the `Transaction` struct. Algod returns this from
/// `POST /v2/transactions` and accepts it in `GET /v2/transactions/pending/{txid}`.
///
/// Ported reference: `../go-algorand/data/transactions/transaction.go` —
/// `Transaction.ID()`; serialized form is the 52-character Algorand base32
/// (no padding).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TxId(pub String);

impl TxId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for TxId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<String> for TxId {
    fn from(s: String) -> Self {
        Self(s)
    }
}

/// Response from `POST /v2/transactions`.
///
/// Ported reference: `../go-algorand/daemon/algod/api/server/v2/handlers.go:1090`
/// (`RawTransaction` handler) and `model.PostTransactionsResponse`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostTransactionResponse {
    /// The txid of the first transaction in the submitted group.
    #[serde(rename = "txId")]
    pub tx_id: String,
}

/// Suggested parameters for constructing a new transaction.
///
/// Ported reference: `../go-algorand/daemon/algod/api/server/v2/handlers.go:1459`
/// (`TransactionParams` handler) and `model.TransactionParametersResponse`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuggestedParams {
    /// Last consensus protocol version the node has seen.
    #[serde(rename = "consensus-version")]
    pub consensus_version: String,

    /// The suggested per-byte fee (microAlgos). The effective fee for a
    /// transaction is `max(fee * txn_size_bytes, min_fee)`.
    pub fee: u64,

    /// Genesis hash for the current network.
    #[serde(rename = "genesis-hash", with = "digest_base64")]
    pub genesis_hash: Digest,

    /// Genesis ID for the current network (e.g. `"devnet-v1"`).
    #[serde(rename = "genesis-id")]
    pub genesis_id: String,

    /// The last committed round when the node generated this response.
    #[serde(rename = "last-round")]
    pub last_round: u64,

    /// The minimum per-transaction fee (microAlgos) enforced by consensus.
    #[serde(rename = "min-fee")]
    pub min_fee: u64,
}

/// Information about a transaction in the pool or in the recently committed
/// blocks, as returned by `GET /v2/transactions/pending/{txid}`.
///
/// Ported reference: `../go-algorand/daemon/algod/api/server/v2/handlers.go:1486`
/// (`PreEncodedTxInfo`). This Rust mirror decodes the fields the e2e harness
/// needs (confirmation tracking + pool-error surface) plus `logs` and
/// `application-index` (needed by `goal-rust app method`'s
/// `"method ... succeeded with output: ..."` return-value reporting, mirroring
/// go's `methodAppCmd` reading `resp.Logs`/`resp.ApplicationIndex` off the same
/// endpoint — `cmd/goal/application.go`); inner txns and state deltas are still
/// intentionally omitted.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PendingTxnInfo {
    /// Set when the transaction has been included in a block; `None` while
    /// the transaction is still in the pool.
    #[serde(rename = "confirmed-round", default)]
    pub confirmed_round: Option<u64>,

    /// Non-empty when the transaction pool rejected the transaction.
    /// Empty string (the default) means the transaction is healthy.
    #[serde(rename = "pool-error", default)]
    pub pool_error: String,

    /// Logs emitted by application execution, in order. `None`/empty when
    /// the transaction didn't call an app or the app logged nothing.
    #[serde(
        default,
        deserialize_with = "logs_base64_or_bytes",
        serialize_with = "logs_as_base64"
    )]
    pub logs: Option<Vec<Vec<u8>>>,

    /// The application ID created by an `app create` (or method call with
    /// `--create`) transaction. `None` for every other transaction.
    #[serde(rename = "application-index", default)]
    pub application_index: Option<u64>,

    /// The asset ID created by an `asset create` transaction. `None` for
    /// every other transaction.
    #[serde(rename = "asset-index", default)]
    pub asset_index: Option<u64>,
}

impl PendingTxnInfo {
    /// Returns true when the node has committed this transaction to a block.
    pub fn is_committed(&self) -> bool {
        self.confirmed_round.is_some()
    }

    /// Returns true when the pool has rejected this transaction.
    pub fn is_rejected(&self) -> bool {
        !self.pool_error.is_empty()
    }
}

/// Serde adapter for `logs`: go's JSON renders `[][]byte` as base64 strings
/// (and algod-rust now does too); the integer-array form older algod-rust
/// servers sent is still accepted.
fn logs_base64_or_bytes<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Vec<Vec<u8>>>, D::Error> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::de::Error as _;

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Log {
        Text(String),
        Bytes(Vec<u8>),
    }
    Option::<Vec<Log>>::deserialize(d)?
        .map(|logs| {
            logs.into_iter()
                .map(|l| match l {
                    Log::Text(t) => STANDARD.decode(t.as_bytes()).map_err(|e| {
                        D::Error::custom(format!("invalid base64 in field `logs`: {e}"))
                    }),
                    Log::Bytes(b) => Ok(b),
                })
                .collect()
        })
        .transpose()
}

/// Serialize `logs` the way go's JSON does: an array of standard-base64
/// strings (the inverse of [`logs_base64_or_bytes`]).
fn logs_as_base64<S: serde::Serializer>(
    logs: &Option<Vec<Vec<u8>>>,
    s: S,
) -> Result<S::Ok, S::Error> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    match logs {
        None => s.serialize_none(),
        Some(items) => s.collect_seq(items.iter().map(|l| STANDARD.encode(l))),
    }
}

/// Serde adapter for the algod-returned genesis hash, which is JSON-encoded
/// as a standard-base64 string (with padding). We decode straight to `Digest`
/// so callers don't have to handle the encoding.
mod digest_base64 {
    use algo_types::Digest;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde::{de::Error as _, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(d: &Digest, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(d.0))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Digest, D::Error> {
        let raw = String::deserialize(d)?;
        let bytes = STANDARD.decode(raw.as_bytes()).map_err(D::Error::custom)?;
        if bytes.len() != 32 {
            return Err(D::Error::custom(format!(
                "genesis-hash must be 32 bytes, got {}",
                bytes.len()
            )));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(Digest(out))
    }
}

/// [`base64_bytes`], but for an `Option<Vec<u8>>` field that may be entirely
/// absent (rather than present-and-empty).
mod optional_base64_bytes {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(b) => s.serialize_str(&STANDARD.encode(b)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        let opt: Option<String> = Option::deserialize(d)?;
        match opt {
            Some(s) => STANDARD
                .decode(&s)
                .map(Some)
                .map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}

/// Asset parameters, matching go-algorand's `model.AssetParams` JSON shape
/// (`daemon/algod/api/server/v2/generated/model/types.go`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetParamsInfo {
    /// The address that created this asset.
    pub creator: String,
    /// \[t\] the total number of units of this asset.
    pub total: u64,
    /// \[dc\] number of digits to use after the decimal point.
    #[serde(default)]
    pub decimals: u64,
    /// \[df\] whether holdings of this asset are frozen by default.
    #[serde(rename = "default-frozen", default)]
    pub default_frozen: bool,
    /// \[un\] name of a unit of this asset, as supplied by the creator.
    #[serde(rename = "unit-name", default)]
    pub unit_name: Option<String>,
    /// \[an\] name of this asset, as supplied by the creator.
    #[serde(default)]
    pub name: Option<String>,
    /// \[au\] URL where more information about the asset can be retrieved.
    #[serde(default)]
    pub url: Option<String>,
    /// \[am\] a commitment to some unspecified asset metadata.
    #[serde(rename = "metadata-hash", default, with = "optional_base64_bytes")]
    pub metadata_hash: Option<Vec<u8>>,
    /// \[m\] address of account used to manage the keys of this asset.
    #[serde(default)]
    pub manager: Option<String>,
    /// \[r\] address of account holding reserve (non-minted) units.
    #[serde(default)]
    pub reserve: Option<String>,
    /// \[f\] address of account used to freeze holdings of this asset.
    #[serde(default)]
    pub freeze: Option<String>,
    /// \[c\] address of account used to clawback holdings of this asset.
    #[serde(default)]
    pub clawback: Option<String>,
}

/// An entry in `AccountInfo.created_assets` (`GET /v2/accounts/{addr}`'s
/// `created-assets` field): asset index plus its params. Used to resolve
/// `--unitname`/`--creator` into an asset id, mirroring go's
/// `lookupAssetID` (`cmd/goal/asset.go:150-186`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatedAssetEntry {
    /// Unique asset identifier.
    pub index: u64,
    /// Omitted when `exclude=created-assets-params` was requested; always
    /// present for the plain `GET /v2/accounts/{addr}` this client issues.
    #[serde(default)]
    pub params: Option<AssetParamsInfo>,
}

#[cfg(test)]
mod pending_txn_info_logs_tests {
    use super::PendingTxnInfo;

    #[test]
    fn logs_round_trip_as_base64_strings() {
        let info = PendingTxnInfo {
            logs: Some(vec![vec![1, 2, 3], vec![0xff]]),
            ..PendingTxnInfo::default()
        };
        let json = serde_json::to_value(&info).unwrap();
        assert_eq!(json["logs"], serde_json::json!(["AQID", "/w=="]));
        let back: PendingTxnInfo = serde_json::from_value(json).unwrap();
        assert_eq!(back.logs, info.logs);
    }

    #[test]
    fn invalid_base64_logs_name_the_field() {
        let err = serde_json::from_value::<PendingTxnInfo>(serde_json::json!({"logs": ["!!"]}))
            .unwrap_err()
            .to_string();
        assert!(err.contains("`logs`") && err.contains("base64"), "{err}");
    }
}
