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

//! Every route, asked with good and with malformed input on a node whose calls
//! fail in a chosen way, answers as go's own router does. The answers are
//! written by `tools/rest-fault-oracle` (issue #2875).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;

use algo_ledger::participation::{ParticipationID, ParticipationRecord, StateProofKeys};
use algo_ledger::{StateDelta, StateDeltaSubset};
use algo_rest_api::models::{SimulateRequest, SimulateResponse};
use algo_rest_api::node::{
    AccountLookup, AppResourceLookup, AppResourceWithIDs, ApplicationLookup, AssetLookup,
    AssetResourceLookup, AssetResourceWithIDs, BuildVersion, CatchupStartResult, NodeError,
    NodeInterface, NodeStatus, PeerInfo, ProtocolSwitchInfo, SupplyInfo, TxnGroupDeltaWithIds,
    TxnWithStatus,
};
use algo_rest_api::router::{build_router, TokenConfig};
use algo_types::{
    AccountData, Address, Block, BlockHeader, ConsensusParams, Digest, Round, SignedTransaction,
};
use async_trait::async_trait;
use base64::Engine as _;
use tower::ServiceExt as _;

const LATEST: u64 = 5;
const BOOM: &str = "boom \"<&>\"";
const V41: &str = algo_types::consensus::CONSENSUS_V41;

/// The oracle's `faultNode`, with the errors that `AlgodNodeInterface` gives
/// for the same causes.
struct FaultNode {
    mode: String,
    /// What the pool of mode `full` holds: a call, its answer's apply data too,
    /// a config and a payment. Then the transaction of round 5's group.
    pool: Vec<SignedTransaction>,
    genesis_hash: Digest,
    build: BuildVersion,
}

fn boom() -> NodeError {
    NodeError::Internal(BOOM.to_string())
}

impl FaultNode {
    fn is(&self, mode: &str) -> bool {
        self.mode == mode
    }

    fn fail(&self) -> Result<(), NodeError> {
        if self.is("ledger") {
            return Err(boom());
        }
        Ok(())
    }

    fn refuse(&self) -> Result<(), NodeError> {
        if self.is("wrong") {
            return Err(boom());
        }
        self.fail()
    }

    /// go's `AlgorandFollowerNode`.
    fn follower(&self, what: &str) -> Result<(), NodeError> {
        if self.is("follower") {
            return Err(NodeError::Internal(format!(
                "cannot {what} in follower mode"
            )));
        }
        self.refuse()
    }

    fn entry(&self, round: u64) -> Result<(), NodeError> {
        if self.is("noentry") || (!self.is("ledger") && round > LATEST) {
            return Err(NodeError::NotFound(format!(
                "block round {round} not found"
            )));
        }
        self.fail()
    }

    fn boxes(&self, limit: Option<u64>, values: bool) -> (algo_ledger::store_trait::BoxPage, bool) {
        if !self.is("full") {
            return Default::default();
        }
        let mut page = vec![
            (b"a".to_vec(), values.then(|| b"one".to_vec())),
            (b"b\xff".to_vec(), values.then(Vec::new)),
        ];
        let more = limit.is_some_and(|l| l < 2);
        if more {
            page.truncate(1);
        }
        (page, more)
    }

    /// The rounds with a group, and the id of its transaction.
    fn groups(&self) -> impl Iterator<Item = (u64, Digest)> {
        let [_, config, payment, inner] = &self.pool[..] else {
            panic!("the pool data holds four transactions");
        };
        let id = |txn: &SignedTransaction| algo_codec::compute_txn_id(&txn.txn);
        [(3, id(payment)), (4, id(config)), (5, id(inner))].into_iter()
    }

    fn header(round: u64) -> BlockHeader {
        BlockHeader {
            round: Round(round),
            current_protocol: V41.to_string(),
            ..Default::default()
        }
    }
}

#[async_trait]
impl NodeInterface for FaultNode {
    fn genesis_id(&self) -> &str {
        "fault-v1"
    }
    fn genesis_hash(&self) -> &Digest {
        &self.genesis_hash
    }
    fn genesis_json(&self) -> &str {
        "{}"
    }
    async fn status(&self) -> Result<NodeStatus, NodeError> {
        if self.is("status") {
            return Err(boom());
        }
        Ok(NodeStatus {
            last_round: LATEST,
            time_since_last_round: 0,
            catchup_time: 0,
            last_version: V41.to_string(),
            next_version: V41.to_string(),
            next_version_round: LATEST + 1,
            next_version_supported: true,
            stopped_at_unsupported_round: false,
            catchpoint: if self.is("catchup") { "5#AAAA" } else { "" }.to_string(),
            last_catchpoint: String::new(),
            catchpoint_total_accounts: 0,
            catchpoint_processed_accounts: 0,
            catchpoint_verified_accounts: 0,
            catchpoint_total_kvs: 0,
            catchpoint_processed_kvs: 0,
            catchpoint_verified_kvs: 0,
            catchpoint_total_blocks: 0,
            catchpoint_acquired_blocks: 0,
            next_protocol_vote_before: 0,
            next_protocol_approvals: 0,
            upgrade_approve: false,
            upgrade_delay: 0,
        })
    }
    async fn suggested_fee(&self) -> u64 {
        0
    }
    async fn min_txn_fee(&self) -> u64 {
        1000
    }
    fn build_version(&self) -> &BuildVersion {
        &self.build
    }
    fn upgrade_vote_rounds(&self) -> u64 {
        10_000
    }
    fn upgrade_threshold(&self) -> u64 {
        9_000
    }
    async fn wait_for_round(&self, _round: u64) -> Result<(), NodeError> {
        Ok(())
    }
    async fn latest_block_header_protocol_info(&self) -> Result<ProtocolSwitchInfo, NodeError> {
        self.entry(LATEST)?;
        Ok(ProtocolSwitchInfo {
            next_protocol: String::new(),
            next_protocol_supported: false,
            next_protocol_switch_on: 0,
        })
    }
    async fn get_block_hash(&self, round: u64) -> Result<Option<Digest>, NodeError> {
        match self.get_block(round).await {
            Ok(block) => Ok(Some(algo_codec::compute_block_digest(&block))),
            Err(NodeError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }
    async fn lookup_account(&self, _addr: &Address) -> Result<AccountLookup, NodeError> {
        if self.is("full") {
            return Ok(full::account());
        }
        self.fail()?;
        Ok(AccountLookup {
            account_data: AccountData::default(),
            last_round: LATEST,
            amount_without_pending_rewards: 0,
            assets: BTreeMap::new(),
            created_assets: BTreeMap::new(),
            app_local_states: BTreeMap::new(),
            created_apps: BTreeMap::new(),
        })
    }
    async fn lookup_account_basic(&self, addr: &Address) -> Result<AccountLookup, NodeError> {
        self.lookup_account(addr).await
    }
    async fn lookup_asset_resource(
        &self,
        _addr: &Address,
        _asset_id: u64,
    ) -> Result<AssetResourceLookup, NodeError> {
        if self.is("full") {
            return Ok(AssetResourceLookup {
                asset_holding: Some(full::holding()),
                asset_params: Some(full::asset()),
                last_round: LATEST,
            });
        }
        self.fail()?;
        Ok(AssetResourceLookup {
            asset_holding: None,
            asset_params: None,
            last_round: LATEST,
        })
    }
    async fn lookup_app_resource(
        &self,
        _addr: &Address,
        _app_id: u64,
    ) -> Result<AppResourceLookup, NodeError> {
        if self.is("full") {
            return Ok(AppResourceLookup {
                app_local_state: Some(full::local()),
                app_params: Some(full::app()),
                last_round: LATEST,
            });
        }
        self.fail()?;
        Ok(AppResourceLookup {
            app_local_state: None,
            app_params: None,
            last_round: LATEST,
        })
    }
    async fn consensus_params(&self) -> Result<ConsensusParams, NodeError> {
        self.fail()?;
        Ok(algo_types::consensus::consensus_params_for_version(V41)
            .expect("v41")
            .clone())
    }
    async fn lookup_application(&self, _app_id: u64) -> Result<ApplicationLookup, NodeError> {
        if self.is("full") {
            return Ok(ApplicationLookup {
                app_params: Some(full::app()),
                creator: full::address(1),
                last_round: LATEST,
            });
        }
        self.fail()?;
        Ok(ApplicationLookup {
            app_params: None,
            creator: Address([0; 32]),
            last_round: LATEST,
        })
    }
    async fn lookup_asset_by_id(&self, _asset_id: u64) -> Result<AssetLookup, NodeError> {
        if self.is("full") {
            return Ok(AssetLookup {
                asset_params: Some(full::asset()),
                creator: full::address(1),
                last_round: LATEST,
            });
        }
        self.fail()?;
        Ok(AssetLookup {
            asset_params: None,
            creator: Address([0; 32]),
            last_round: LATEST,
        })
    }
    async fn lookup_kv(
        &self,
        app_id: u64,
        key: &[u8],
    ) -> Result<(Option<Vec<u8>>, u64), NodeError> {
        if self.is("full") && app_id == 3 && key.ends_with(b"a") {
            return Ok((Some(b"one".to_vec()), LATEST));
        }
        self.fail()?;
        Ok((None, LATEST))
    }
    async fn lookup_keys_by_prefix(
        &self,
        _app_id: u64,
        _prefix: &[u8],
    ) -> Result<(Vec<Vec<u8>>, u64), NodeError> {
        if self.is("full") {
            return Ok((vec![b"a".to_vec(), b"b\xff".to_vec()], LATEST));
        }
        self.fail()?;
        Ok((Vec::new(), LATEST))
    }
    async fn lookup_kv_pairs_by_prefix(
        &self,
        _app_id: u64,
        _prefix: &[u8],
        _cursor: Option<&[u8]>,
        limit: Option<u64>,
        include_values: bool,
    ) -> Result<(algo_ledger::store_trait::BoxPage, u64, bool), NodeError> {
        self.fail()?;
        let (page, more) = self.boxes(limit, include_values);
        Ok((page, LATEST, more))
    }
    async fn lookup_kv_pairs_by_prefix_at_round(
        &self,
        _app_id: u64,
        _round: u64,
        _prefix: &[u8],
        _cursor: Option<&[u8]>,
        limit: Option<u64>,
        include_values: bool,
    ) -> Result<Option<(algo_ledger::store_trait::BoxPage, bool)>, NodeError> {
        self.fail()?;
        // go: `ledger.RoundOffsetError`
        let kept = !self.is("noentry");
        Ok(kept.then(|| self.boxes(limit, include_values)))
    }
    async fn total_boxes(&self, _app_id: u64) -> Result<(u64, u64), NodeError> {
        self.fail()?;
        Ok((if self.is("full") { 2 } else { 0 }, LATEST))
    }
    async fn get_block(&self, round: u64) -> Result<Block, NodeError> {
        self.entry(round)?;
        Ok(Block {
            round: Round(round),
            current_protocol: V41.to_string(),
            ..Default::default()
        })
    }
    async fn get_block_header(&self, round: u64) -> Result<BlockHeader, NodeError> {
        self.entry(round)?;
        Ok(Self::header(round))
    }
    async fn get_supply(&self) -> Result<SupplyInfo, NodeError> {
        self.fail()?;
        Ok(SupplyInfo {
            round: LATEST,
            total_money: 0,
            online_money: 0,
            online_stake: 0,
        })
    }
    async fn get_block_raw_msgpack(&self, round: u64) -> Result<Vec<u8>, NodeError> {
        let block = self.get_block(round).await?;
        let mut raw = b"\x82\xa5block".to_vec();
        raw.extend(algo_codec::canonical_encode_block(&block));
        raw.extend(b"\xa4cert\x80");
        Ok(raw)
    }
    async fn broadcast_signed_tx_group(
        &self,
        _group: Vec<SignedTransaction>,
    ) -> Result<(), NodeError> {
        self.follower("broadcast txns")
    }
    async fn async_broadcast_signed_tx_group(
        &self,
        _group: Vec<SignedTransaction>,
    ) -> Result<(), NodeError> {
        self.follower("broadcast txns")
    }
    async fn get_pending_transaction(
        &self,
        txid: &Digest,
    ) -> Result<Option<TxnWithStatus>, NodeError> {
        if !self.is("full") {
            return Ok(None);
        }
        let (call, config) = (&self.pool[0], &self.pool[1]);
        let mut create = call.clone();
        create.txn.application_id = 0;
        let mut configured = TxnWithStatus::new(call.clone(), 4, String::new());
        configured.txn = config.clone();
        let mut bare = TxnWithStatus::new(create.clone(), 4, String::new());
        bare = TxnWithStatus::new(bare.txn, 4, String::new());
        Ok(Some(match txid.0[0] {
            0 => {
                let why = algo_types::raw_text::encode(b"out <\xff>").into_owned();
                TxnWithStatus::new(config.clone(), 0, why)
            }
            2 => configured,
            3 => TxnWithStatus::new(create, 4, String::new()),
            4 => bare,
            _ => TxnWithStatus::new(call.clone(), 4, String::new()),
        }))
    }
    async fn get_pending_txns_from_pool(&self) -> Result<Vec<SignedTransaction>, NodeError> {
        self.fail()?;
        Ok(self.pool.iter().take(3).cloned().collect())
    }
    fn enable_developer_api(&self) -> bool {
        !self.is("status")
    }
    fn enable_experimental_api(&self) -> bool {
        !self.is("status")
    }
    fn is_follower_mode(&self) -> bool {
        !self.is("empty")
    }
    async fn lookup_assets(
        &self,
        _addr: &Address,
        _gt: u64,
        _limit: u64,
    ) -> Result<(Vec<AssetResourceWithIDs>, u64), NodeError> {
        if self.is("full") {
            return Ok((full::assets(), LATEST));
        }
        self.fail()?;
        Ok((Vec::new(), LATEST))
    }
    async fn lookup_applications(
        &self,
        _addr: &Address,
        _gt: u64,
        _limit: u64,
        include_params: bool,
    ) -> Result<(Vec<AppResourceWithIDs>, u64), NodeError> {
        if self.is("full") {
            return Ok((full::apps(include_params), LATEST));
        }
        self.fail()?;
        Ok((Vec::new(), LATEST))
    }
    async fn simulate(&self, request: SimulateRequest) -> Result<SimulateResponse, NodeError> {
        if self.is("full") {
            let txns = request.txn_groups[0].txns.len();
            return Ok(full::simulation(&self.pool, txns).into());
        }
        if self.is("wrong") {
            let text = "expected 1 transaction group, got 0";
            return Err(NodeError::BadRequest(text.to_string()));
        }
        Err(boom())
    }
    async fn get_state_delta_for_round(&self, round: u64) -> Result<StateDelta, NodeError> {
        full::delta(round)
            .filter(|_| self.is("full"))
            .ok_or_else(|| NodeError::NotFound(BOOM.to_string()))
    }
    async fn get_txn_group_delta(&self, id: &Digest) -> Result<StateDeltaSubset, NodeError> {
        if !self.is("full") {
            return Err(NodeError::NotImplemented("get_txn_group_delta"));
        }
        self.groups()
            .find(|(_, txn)| txn == id)
            .and_then(|(round, _)| full::delta(round))
            .map(StateDeltaSubset::from)
            .ok_or_else(|| {
                let id = data_encoding::BASE32_NOPAD.encode(&id.0);
                NodeError::NotFound(format!("unable to find delta for id: {id}"))
            })
    }
    async fn get_txn_group_deltas_for_round(
        &self,
        round: u64,
    ) -> Result<Vec<TxnGroupDeltaWithIds>, NodeError> {
        if !self.is("full") {
            return Err(NodeError::NotImplemented("get_txn_group_deltas_for_round"));
        }
        let delta = full::delta(round).ok_or_else(|| {
            NodeError::NotFound(format!("round {round} not found in txnGroupDeltaTracer"))
        })?;
        let group = self.groups().find(|(r, _)| *r == round);
        let delta = group.map(|(_, id)| TxnGroupDeltaWithIds {
            ids: vec![data_encoding::BASE32_NOPAD.encode(&id.0)],
            delta: delta.into(),
        });
        Ok(delta.into_iter().collect())
    }
    async fn list_participation_keys(&self) -> Result<Vec<ParticipationRecord>, NodeError> {
        self.refuse()?;
        Ok(Vec::new())
    }
    async fn get_participation_key(
        &self,
        _id: &ParticipationID,
    ) -> Result<ParticipationRecord, NodeError> {
        self.follower("get participation key")?;
        Ok(ParticipationRecord {
            participation_id: ParticipationID([0; 32]),
            account: Address([0; 32]),
            first_valid: Round(0),
            last_valid: Round(0),
            key_dilution: 0,
            last_vote: Round(0),
            last_block_proposal: Round(0),
            last_state_proof: Round(0),
            effective_first: Round(0),
            effective_last: Round(0),
            vrf_public_key: algo_consensus_crypto::VrfPubkey([0; 32]),
            vote_id: [0; 32],
            state_proof_verifier: None,
        })
    }
    async fn install_participation_key(&self, _: Vec<u8>) -> Result<ParticipationID, NodeError> {
        self.follower("install participation key")?;
        let mut id = [0; 32];
        id[0] = 1;
        Ok(ParticipationID(id))
    }
    async fn remove_participation_key(&self, _id: &ParticipationID) -> Result<(), NodeError> {
        if self.is("noentry") {
            return Err(NodeError::NotFound("participation id not found".into()));
        }
        self.follower("remove participation key")
    }
    async fn append_participation_keys(
        &self,
        _id: &ParticipationID,
        _keys: StateProofKeys,
    ) -> Result<(), NodeError> {
        self.follower("append participation keys")
    }
    async fn start_catchup(
        &self,
        catchpoint: &str,
        _min_rounds: u64,
    ) -> Result<CatchupStartResult, NodeError> {
        Ok(match self.mode.as_str() {
            "wrong" => CatchupStartResult::Unable(format!(
                "unable to start catchpoint catchup for '{catchpoint}' - already catching up \
                 '6#AAAA'"
            )),
            "catchup" => CatchupStartResult::AlreadyInProgress,
            "noentry" => CatchupStartResult::StartError(format!(
                "unable to start catchpoint service for requested catchpoint {catchpoint}: {BOOM}"
            )),
            _ => self.fail().map(|()| CatchupStartResult::Created)?,
        })
    }
    async fn abort_catchup(&self, _catchpoint: &str) -> Result<(), NodeError> {
        self.refuse()
    }
    async fn get_block_timestamp_offset(&self) -> Result<Option<u64>, NodeError> {
        if self.is("follower") {
            self.follower("get block timestamp offset")?;
        }
        self.fail()?;
        Ok(self.is("wrong").then_some(17))
    }
    async fn set_block_timestamp_offset(&self, _offset: i64) -> Result<(), NodeError> {
        self.follower("set block timestamp offset")
    }
    async fn get_sync_round(&self) -> Result<u64, NodeError> {
        Ok(0)
    }
    async fn set_sync_round(&self, _round: u64) -> Result<(), NodeError> {
        if self.is("noentry") {
            return Err(NodeError::BadRequest("sync round invalid".into()));
        }
        self.refuse()
    }
    async fn unset_sync_round(&self) -> Result<(), NodeError> {
        Ok(())
    }
    fn latest_round(&self) -> u64 {
        LATEST
    }
    /// go's are of the process, not of the node.
    async fn set_debug_settings_prof(
        &self,
        mutex_rate: Option<u64>,
        block_rate: Option<u64>,
    ) -> Result<(Option<u64>, Option<u64>), NodeError> {
        static MUTEX_RATE: AtomicU64 = AtomicU64::new(0);
        static BLOCK_RATE: AtomicU64 = AtomicU64::new(0);
        Ok((
            mutex_rate.map(|r| MUTEX_RATE.swap(r, Relaxed)),
            block_rate.map(|r| BLOCK_RATE.swap(r, Relaxed)),
        ))
    }
    async fn get_peers(&self) -> Result<(Vec<PeerInfo>, Vec<PeerInfo>), NodeError> {
        self.fail()?;
        Ok((Vec::new(), Vec::new()))
    }
}

/// The data of the oracle's mode `full`.
mod full {
    use super::*;
    use algo_ledger::simulation::{
        AppInitialState, AvmValueTrace, ExecTraceConfig, OpcodeTraceUnit, ProgramTrace,
        ResourcesInitialStates, ResultEvalOverrides, SimulationResult, StateChange,
        StateChangeKind, StateChangeOp, TransactionTrace, TxnGroupResult, TxnResult,
        UnnamedResourcesAccessed,
    };
    use algo_ledger::state_delta::*;
    use algo_types::{
        AccountStatus, AppLocalState, AppParams, AssetHolding, AssetParams, StateSchema, TealValue,
    };

    pub fn address(first: u8) -> Address {
        let mut address = Address([0; 32]);
        address.0[0] = first;
        address
    }

    fn first<const N: usize>(byte: u8) -> Option<[u8; N]> {
        let mut bytes = [0; N];
        bytes[0] = byte;
        Some(bytes)
    }

    fn schema(num_uint: u64, num_byte_slice: u64) -> StateSchema {
        StateSchema {
            num_uint,
            num_byte_slice,
        }
    }

    pub fn asset() -> AssetParams {
        AssetParams {
            total: 1000,
            decimals: 2,
            default_frozen: true,
            unit_name: b"UN<".to_vec(),
            asset_name: b"name\xff".to_vec(),
            url: b"u&".to_vec(),
            metadata_hash: first(1),
            manager: Some(address(1)),
            freeze: Some(address(2)),
            ..Default::default()
        }
    }

    pub fn holding() -> AssetHolding {
        AssetHolding {
            amount: 7,
            frozen: true,
        }
    }

    pub fn app() -> AppParams {
        let value = TealValue::Bytes(b"v\xff".to_vec());
        AppParams {
            creator: address(1),
            approval_program: vec![8, 0x81, 1],
            clear_state_program: vec![8, 0x81, 1],
            global_state: BTreeMap::from([(b"k\xff".to_vec(), value)]),
            local_state_schema: schema(1, 2),
            global_state_schema: schema(3, 4),
            extra_program_pages: 1,
            version: 2,
            ..Default::default()
        }
    }

    pub fn local() -> AppLocalState {
        AppLocalState {
            schema: schema(5, 6),
            key_value: BTreeMap::from([(b"x".to_vec(), TealValue::Uint(9))]),
        }
    }

    pub fn account() -> AccountLookup {
        AccountLookup {
            account_data: AccountData {
                micro_algos: 5000,
                rewards_base: 14,
                rewarded_micro_algos: 15,
                status: AccountStatus::Online,
                vote_id: first(3),
                selection_id: first(4),
                state_proof_id: first(5),
                vote_first_valid: 11,
                vote_last_valid: 12,
                vote_key_dilution: 13,
                auth_addr: Some(address(6)),
                total_assets_opted_in: 1,
                total_created_assets: 1,
                total_apps_opted_in: 1,
                total_created_apps: 1,
                total_extra_app_pages: 1,
                total_box_bytes: 6,
                total_boxes: 2,
                total_app_schema: schema(8, 10),
                incentive_eligible: true,
                last_proposed: 16,
                last_heartbeat: 17,
                ..Default::default()
            },
            last_round: LATEST,
            amount_without_pending_rewards: 4990,
            assets: BTreeMap::from([(3, holding())]),
            created_assets: BTreeMap::from([(3, asset())]),
            app_local_states: BTreeMap::from([(3, local())]),
            created_apps: BTreeMap::from([(3, app())]),
        }
    }

    pub fn assets() -> Vec<AssetResourceWithIDs> {
        let row = |asset_id, creator, held: bool, made: bool| AssetResourceWithIDs {
            asset_id,
            asset_holding: held.then(holding),
            creator: address(creator),
            asset_params: made.then(asset),
        };
        vec![
            row(3, 1, true, true),
            row(4, 0, true, false),
            row(5, 0, false, false),
        ]
    }

    /// The oracle's `fullDelta`.
    pub fn delta(round: u64) -> Option<StateDelta> {
        let mut delta = StateDelta {
            hdr: Some(BlockHeader {
                round: Round(round),
                ..Default::default()
            }),
            ..Default::default()
        };
        let deleted = || AppResourceRecord {
            aidx: 3,
            ..Default::default()
        };
        match round {
            9 => {}
            5 => {
                delta.accts.app_resources = vec![deleted()];
                for key in [&b"b"[..], b"\xff", b"a\xff", b"a", b"ab", b""] {
                    delta.kv_mods.insert(key.to_vec(), Default::default());
                }
                for i in [10, 2, 200, 1] {
                    let included = IncludedTransactions {
                        last_valid: Round(0),
                        intra: i.into(),
                    };
                    delta.txids.insert(Digest(address(i).0), included);
                    for (sender, lease) in [(3, i), (i, 3)] {
                        let lease = Txlease {
                            sender: address(sender),
                            lease: address(lease).0,
                        };
                        delta.txleases.insert(lease, Round(i.into()));
                    }
                    let creatable = ModifiedCreatable {
                        ndeltas: -1,
                        ..Default::default()
                    };
                    delta.creatables.insert(i.into(), creatable);
                }
            }
            4 => {
                delta.accts.accts = vec![BalanceRecord {
                    addr: address(1),
                    account_data: Default::default(),
                }];
                let mut gone = deleted();
                gone.addr = address(1);
                (gone.params.deleted, gone.state.deleted) = (true, true);
                let mut empty = deleted();
                empty.aidx = 4;
                empty.params.params = Some(Default::default());
                empty.state.local_state = Some(Default::default());
                delta.accts.app_resources = vec![gone, empty];
                let mut asset = AssetResourceRecord {
                    aidx: 5,
                    ..Default::default()
                };
                asset.params.params = Some(Default::default());
                asset.holding.holding = Some(Default::default());
                delta.accts.asset_resources = vec![asset];
                let empty_box = KvValueDelta {
                    data: Some(Vec::new()),
                    old_data: Some(vec![1]),
                };
                delta.kv_mods.insert(b"bx:".to_vec(), empty_box);
                delta.creatables.insert(4, Default::default());
            }
            3 => everything(&mut delta),
            _ => return None,
        }
        Some(delta)
    }

    fn everything(delta: &mut StateDelta) {
        delta.hdr = Some(BlockHeader {
            round: Round(3),
            branch: address(1).0,
            prev512: first(2).unwrap(),
            seed: address(3).0,
            txn_commitment: address(4).0,
            txn256: address(5).0,
            txn512: first(6).unwrap(),
            timestamp: 7,
            genesis_id: "fault<".to_string(),
            genesis_hash: address(8).0,
            proposer: address(9),
            fees_collected: 10,
            bonus: 11,
            proposer_payout: 12,
            fee_sink: address(13),
            rewards_pool: address(14),
            rewards_level: 15,
            rewards_rate: 16,
            rewards_residue: 17,
            rewards_recalculation_round: Round(18),
            current_protocol: V41.to_string(),
            next_protocol: "next".to_string(),
            next_protocol_approvals: 19,
            next_protocol_vote_before: Round(20),
            next_protocol_switch_on: Round(21),
            upgrade_propose: "prop".to_string(),
            upgrade_delay: 22,
            upgrade_approve: true,
            txn_counter: 23,
            state_proof_tracking: Some(rmpv::Value::Map(vec![(
                0.into(),
                rmpv::Value::Map(vec![
                    ("n".into(), 26.into()),
                    ("t".into(), 25.into()),
                    ("v".into(), rmpv::Value::Binary(vec![24])),
                ]),
            )])),
            expired_participation_accounts: Some(vec![address(27)]),
            absent_participation_accounts: Some(vec![address(28)]),
            ..Default::default()
        });
        (delta.state_proof_next, delta.prev_timestamp) = (Round(26), 6);
        delta.accts.accts = vec![BalanceRecord {
            addr: address(1),
            account_data: LedgercoreAccountData {
                base: AccountBaseData {
                    status: 1,
                    micro_algos: 5000,
                    rewards_base: 7,
                    rewarded_micro_algos: 9,
                    auth_addr: address(6),
                    incentive_eligible: true,
                    total_app_schema: schema(8, 10),
                    total_extra_app_pages: 1,
                    total_app_params: 2,
                    total_app_local_states: 3,
                    total_asset_params: 4,
                    total_assets: 5,
                    total_boxes: 6,
                    total_box_bytes: 7,
                    last_proposed: Round(8),
                    last_heartbeat: Round(9),
                },
                voting: VotingData {
                    vote_id: address(3).0,
                    selection_id: address(4).0,
                    state_proof_id: first(5).unwrap(),
                    vote_first_valid: Round(11),
                    vote_last_valid: Round(12),
                    vote_key_dilution: 13,
                },
            },
        }];
        let teal = |value_type, bytes: &[u8], uint| TealValueRecord {
            value_type,
            bytes: bytes.to_vec(),
            uint,
        };
        delta.accts.app_resources = vec![AppResourceRecord {
            aidx: 3,
            addr: address(1),
            params: AppParamsDelta {
                params: Some(AppParamsRecord {
                    approval_program: vec![8, 0x81, 1],
                    clear_state_program: vec![8, 0x81, 1],
                    global_state: [(b"k\xff".to_vec(), teal(1, b"v\xff", 0))].into(),
                    local_state_schema: schema(1, 2),
                    global_state_schema: schema(3, 4),
                    extra_program_pages: 1,
                    version: 2,
                    size_sponsor: address(5),
                    foreign_box_reads: true,
                    family_box_access: true,
                }),
                deleted: false,
            },
            state: AppLocalStateDelta {
                local_state: Some(AppLocalStateRecord {
                    schema: schema(5, 6),
                    key_value: [(b"x".to_vec(), teal(2, b"", 9))].into(),
                }),
                deleted: false,
            },
        }];
        delta.accts.asset_resources = vec![AssetResourceRecord {
            aidx: 5,
            addr: address(1),
            params: AssetParamsDelta {
                params: Some(AssetParamsRecord {
                    total: 1000,
                    decimals: 2,
                    default_frozen: true,
                    unit_name: b"UN<".to_vec(),
                    asset_name: b"name\xff".to_vec(),
                    url: b"u&".to_vec(),
                    metadata_hash: first(1),
                    manager: address(1),
                    reserve: address(3),
                    freeze: address(2),
                    clawback: address(4),
                }),
                deleted: false,
            },
            holding: AssetHoldingDelta {
                holding: Some(AssetHoldingRecord {
                    amount: 7,
                    frozen: true,
                }),
                deleted: true,
            },
        }];
        let mut key = b"bx:".to_vec();
        key.extend(200u64.to_be_bytes());
        key.extend(b"b<\xff");
        let new_box = KvValueDelta {
            data: Some(b"v\xff".to_vec()),
            old_data: None,
        };
        delta.kv_mods.insert(key, new_box);
        let included = IncludedTransactions {
            last_valid: Round(10),
            intra: 1,
        };
        delta.txids.insert(Digest(address(2).0), included);
        let lease = Txlease {
            sender: address(17),
            lease: address(10).0,
        };
        delta.txleases.insert(lease, Round(10));
        let creatable = ModifiedCreatable {
            ctype: 1,
            created: true,
            creator: address(1),
            ndeltas: 1,
        };
        delta.creatables.insert(3, creatable);
        delta.totals = AccountTotals {
            online: AlgoCount {
                money: 1,
                reward_units: 2,
            },
            offline: AlgoCount {
                money: 3,
                reward_units: 0,
            },
            rewards_level: 4,
            ..Default::default()
        };
    }

    /// The oracle's `fullSimulation`.
    pub fn simulation(pool: &[SignedTransaction], txns: usize) -> SimulationResult {
        let mut result = SimulationResult::new(Round(LATEST));
        result.txn_groups = vec![match txns {
            0 => TxnGroupResult::default(),
            1 => group(&pool[0]),
            _ => {
                let traced = TxnResult {
                    txn: Some(pool[1].clone()),
                    trace: Some(Default::default()),
                    ..Default::default()
                };
                let why = algo_types::raw_text::encode(b"no <\xff>").into_owned();
                TxnGroupResult {
                    txn_results: vec![traced, Default::default()],
                    failure_message: Some(why),
                    failed_at: Some(vec![0, 1]),
                    unnamed_resources_accessed: Some(Default::default()),
                    ..Default::default()
                }
            }
        }];
        if txns > 1 {
            result.eval_overrides.extra_opcode_budget = 5;
            result.trace_config.enable = true;
            result.initial_states = Some(Default::default());
        } else if txns == 1 {
            result.eval_overrides = ResultEvalOverrides {
                allow_empty_signatures: true,
                allow_unnamed_resources: true,
                extra_opcode_budget: 5,
                fix_signers: true,
                max_log_calls: Some(2048),
                max_log_size: Some(65536),
            };
            result.trace_config = ExecTraceConfig {
                enable: true,
                stack: true,
                scratch: true,
                state: true,
            };
            let app = AppInitialState {
                global_state: vec![(b"g".to_vec(), AvmValueTrace::Uint64(0))],
                local_states: vec![(address(2), vec![(b"l".to_vec(), AvmValueTrace::Empty)])],
                boxes: vec![(b"b\xff".to_vec(), AvmValueTrace::Bytes(b"v\xff".to_vec()))],
            };
            result.initial_states = Some(ResourcesInitialStates {
                app_initial_states: vec![(3, app)],
            });
        }
        result
    }

    fn group(call: &SignedTransaction) -> TxnGroupResult {
        let bytes = AvmValueTrace::Bytes(b"v\xff".to_vec());
        let uint = AvmValueTrace::Uint64;
        let change = |op, kind, key: &[u8], new_value, account| StateChange {
            kind,
            op,
            app_id: 3,
            key: key.to_vec(),
            new_value,
            account,
        };
        let (write, delete) = (StateChangeOp::Write, StateChangeOp::Delete);
        let first_unit = OpcodeTraceUnit::default();
        let unit = OpcodeTraceUnit {
            pc: 1,
            spawned_inners: vec![0, 1],
            stack_additions: vec![
                bytes.clone(),
                uint(9),
                AvmValueTrace::Bytes(Vec::new()),
                uint(0),
            ],
            stack_pop_count: 2,
            scratch_changes: vec![(3, uint(9)), (0, uint(0))],
            state_changes: vec![
                change(
                    write,
                    StateChangeKind::GlobalState,
                    b"k\xff",
                    Some(bytes),
                    None,
                ),
                change(
                    write,
                    StateChangeKind::LocalState,
                    b"",
                    Some(uint(0)),
                    Some(address(2)),
                ),
                change(delete, StateChangeKind::BoxState, b"b", None, None),
            ],
        };
        let program = |opcodes| Some(ProgramTrace { opcodes });
        let inner = TransactionTrace {
            clear_state_program_trace: program(vec![first_unit.clone()]),
            clear_state_program_hash: first(2),
            clear_state_rollback: true,
            clear_state_rollback_error: Some(
                algo_types::raw_text::encode(b"err <\xff>").into_owned(),
            ),
            ..Default::default()
        };
        let trace = TransactionTrace {
            approval_program_trace: program(vec![first_unit.clone(), unit]),
            approval_program_hash: first(1),
            logicsig_trace: program(vec![first_unit]),
            logicsig_hash: first(3),
            inner_traces: vec![inner, Default::default()],
            ..Default::default()
        };
        let unnamed = UnnamedResourcesAccessed {
            accounts: [address(1)].into(),
            assets: [2].into(),
            apps: [3].into(),
            boxes: [(4, b"b\xff".to_vec())].into(),
            asset_holdings: [(address(6), 7)].into(),
            app_locals: [(address(8), 9)].into(),
            num_empty_box_refs: 5,
            ..Default::default()
        };
        TxnGroupResult {
            txn_results: vec![TxnResult {
                app_budget_consumed: 20,
                logicsig_budget_consumed: 30,
                trace: Some(trace),
                fixed_signer: Some(address(21)),
                txn: Some(call.clone()),
                apply_data: Some(algo_ledger::apply::ApplyData {
                    closing_amount: 21,
                    asset_closing_amount: 22,
                    sender_rewards: 23,
                    receiver_rewards: 24,
                    close_rewards: 25,
                    config_asset: 26,
                    application_id: 27,
                    eval_delta: call.eval_delta.clone(),
                    derived_application_id: 0,
                }),
                fees_paid: 1000,
                unnamed_resources_accessed: Some(unnamed.clone()),
            }],
            app_budget_added: 700,
            app_budget_consumed: 20,
            unnamed_resources_accessed: Some(unnamed),
            group_usage: 3,
            group_fees_paid: 1000,
            ..Default::default()
        }
    }

    pub fn apps(params: bool) -> Vec<AppResourceWithIDs> {
        let row = |app_id, creator, held: bool| AppResourceWithIDs {
            app_id,
            app_local_state: held.then(local),
            creator: address(creator),
            app_params: (params && creator != 0).then(app),
        };
        vec![row(3, 1, true), row(4, 0, true), row(5, 1, false)]
    }
}

#[derive(serde::Deserialize)]
struct Row {
    mode: String,
    method: String,
    path: String,
    #[serde(default)]
    req: String,
    /// Names and values that are sent instead of the admin token.
    headers: Option<Vec<[String; 2]>>,
    status: u16,
    #[serde(rename = "type")]
    content_type: String,
    body: Option<String>,
}

fn base64(text: &str) -> Vec<u8> {
    let engine = base64::engine::general_purpose::STANDARD;
    engine.decode(text).expect("base64")
}

#[tokio::test]
async fn every_route_answers_as_go_does_when_the_node_fails() {
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/rest_fault.jsonl.gz"
    );
    let file = flate2::read::GzDecoder::new(std::fs::File::open(file).expect("fixture"));
    let (api_token, admin_token) = ("a".repeat(64), "b".repeat(64));
    let mut routers = BTreeMap::new();
    let mut pool: Vec<SignedTransaction> = Vec::new();
    let (mut rows, mut wrong) = (0, Vec::new());
    for line in BufReader::new(file).lines() {
        let row: Row = serde_json::from_str(&line.expect("line")).expect("row");
        if row.mode == "data" {
            let body = base64(row.body.as_deref().unwrap_or(""));
            pool.push(rmp_serde::from_slice(&body).expect("transaction"));
            continue;
        }
        let router = routers.entry(row.mode.clone()).or_insert_with(|| {
            let mut genesis_hash = Digest([0; 32]);
            genesis_hash.0[0] = 7;
            let node = FaultNode {
                pool: if row.mode == "full" {
                    pool.clone()
                } else {
                    Vec::new()
                },
                mode: row.mode.clone(),
                genesis_hash,
                build: BuildVersion {
                    major: 0,
                    minor: 0,
                    build_number: 0,
                    commit_hash: String::new(),
                    branch: String::new(),
                    channel: String::new(),
                },
            };
            let tokens = TokenConfig {
                api_token: api_token.clone().into_bytes(),
                admin_token: admin_token.clone().into_bytes(),
                enable_experimental_api: node.enable_experimental_api(),
                disable_api_auth: false,
                enable_private_network_access_header: false,
            };
            build_router(Arc::new(node), tokens)
        });
        let mut request = axum::http::Request::builder()
            .method(row.method.as_str())
            .uri(&row.path);
        for [name, value] in row.headers.iter().flatten() {
            request = request.header(base64(name), base64(value));
        }
        if row.headers.is_none() {
            request = request.header("X-Algo-API-Token", &admin_token);
        }
        let request = request
            .body(axum::body::Body::from(base64(&row.req)))
            .expect("request");
        let response = router.clone().oneshot(request).await.expect("response");
        let status = response.status().as_u16();
        let content_type = response.headers().get("content-type");
        let content_type = content_type.map_or("", |t| t.to_str().expect("type"));
        let content_type = content_type.to_string();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await;
        let body = body.expect("body");
        let expected = base64(row.body.as_deref().unwrap_or(""));
        rows += 1;
        if (status, &content_type, &body[..]) != (row.status, &row.content_type, &expected[..]) {
            wrong.push(format!(
                "{} {} {} {:?} {:?}\n    go   {} {} {}\n    rust {status} {content_type} {}",
                row.mode,
                row.method,
                row.path,
                String::from_utf8_lossy(&base64(&row.req)),
                row.headers
                    .iter()
                    .flatten()
                    .flatten()
                    .map(|h| base64(h).escape_ascii().to_string())
                    .collect::<Vec<_>>(),
                row.status,
                row.content_type,
                expected.escape_ascii(),
                body.escape_ascii(),
            ));
        }
    }
    assert!(rows > 6000, "{rows} rows");
    assert!(
        wrong.is_empty(),
        "{} of {rows}:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
