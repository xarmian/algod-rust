// Copyright (c) 2026 Algod DAO
//
// Based on go-algorand. Copyright (C) 2019-2026 Algorand Foundation Ltd.
//
// This file is part of algod-rust.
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

//! The [`StateDelta`] of what a block, or one of its groups, wrote.
//!
//! go's `roundCowState` has a record of what was `Put`, whether or not that
//! changed it, so the records here come from the writes a
//! [`crate::recording_store::RecordingStore`] saw and the state they left.

use std::collections::{BTreeMap, HashMap, HashSet};

use algo_types::{
    AccountData, Address, AppLocalState, AppParams, AssetHolding, AssetParams, Block, BlockHeader,
    Digest, Round, SignedTransaction, TealValue,
};

use crate::recording_store::{Resource, ResourceHalf, ResourceTouches, Write};
use crate::state_delta::{
    AccountBaseData, AppLocalStateDelta, AppLocalStateRecord, AppParamsDelta, AppParamsRecord,
    AppResourceRecord, AssetHoldingDelta, AssetHoldingRecord, AssetParamsDelta, AssetParamsRecord,
    AssetResourceRecord, BalanceRecord, IncludedTransactions, KvValueDelta, LedgercoreAccountData,
    ModifiedCreatable, StateDelta, TealValueRecord, Txlease, VotingData,
};
use crate::store_trait::LedgerStore;

type KeyValues = BTreeMap<Vec<u8>, TealValue>;

/// What the round wrote so far.
#[derive(Default)]
pub(crate) struct RoundSoFar {
    written: HashSet<Resource>,
    /// go keeps the keys an application writes apart until the end of the
    /// round, so that the delta of a group shows the state of an application
    /// without the keys that earlier groups wrote. Here is what it shows.
    without_keys: HashMap<Resource, KeyValues>,
}

impl RoundSoFar {
    /// A copy of what matters to the delta of `touches`.
    pub(crate) fn of(&self, touches: &ResourceTouches) -> Self {
        let mut part = Self::default();
        for resource in touches.resources() {
            for half in resource.half.both() {
                let resource = Resource { half, ..resource };
                part.written.extend(self.written.get(&resource));
                if let Some(keys) = self.without_keys.get(&resource) {
                    part.without_keys
                        .entry(resource)
                        .or_insert_with(|| keys.clone());
                }
            }
        }
        part
    }

    fn add_group(&mut self, touches: &ResourceTouches) {
        self.written.extend(touches.resources());
        for write in &touches.writes {
            let (resource, fresh) = match write {
                Write::Resource { resource, fresh } => (resource, *fresh),
                Write::Key(resource, _) => (resource, false),
                _ => continue,
            };
            if fresh {
                self.without_keys.insert(*resource, KeyValues::new());
            } else if let Some(before) = key_values_before(touches, resource) {
                let stored = self.without_keys.entry(*resource);
                stored.or_insert_with(|| before.clone());
            }
        }
    }

    /// The state that a delta of `touches` shows, when it is `now`.
    fn shown(&self, touches: &ResourceTouches, resource: Resource, now: KeyValues) -> KeyValues {
        let Some(mut shown) = self.without_keys.get(&resource).cloned() else {
            return now;
        };
        let before = key_values_before(touches, &resource);
        for write in &touches.writes {
            match write {
                Write::Key(of, key) if *of == resource => match now.get(key) {
                    Some(value) => {
                        shown.insert(key.clone(), value.clone());
                    }
                    None if before.is_some_and(|before| before.contains_key(key)) => {
                        shown.remove(key);
                    }
                    None => {}
                },
                _ => {}
            }
        }
        shown
    }
}

/// The state of an application before `touches`, if it had one and they wrote
/// to it.
fn key_values_before<'a>(
    touches: &'a ResourceTouches,
    Resource { addr, id, half }: &Resource,
) -> Option<&'a KeyValues> {
    match half {
        ResourceHalf::AppParams => {
            let params = touches.app_params.get(id)?.as_ref()?;
            Some(&params.global_state)
        }
        ResourceHalf::AppLocalState => {
            let state = touches.app_local_states.get(&(*addr, *id))?.as_ref()?;
            Some(&state.key_value)
        }
        ResourceHalf::AssetParams | ResourceHalf::AssetHolding => None,
    }
}

/// The accounts, resources, creatables and boxes that a whole round changed.
pub(crate) fn of_round<L: LedgerStore>(store: &L, touches: &ResourceTouches) -> StateDelta {
    let round = RoundSoFar {
        written: touches.resources().collect(),
        without_keys: HashMap::new(),
    };
    of_writes(store, touches, &round)
}

/// The accounts, resources, creatables and boxes that the next group of `round`
/// changed.
pub(crate) fn of_group<L: LedgerStore>(
    store: &L,
    touches: &ResourceTouches,
    round: &mut RoundSoFar,
) -> StateDelta {
    round.add_group(touches);
    let mut delta = of_writes(store, touches, round);
    // go looks up what the boxes had before once the group is committed.
    for kv in delta.kv_mods.values_mut() {
        kv.old_data.clone_from(&kv.data);
    }
    delta
}

/// The accounts, resources, creatables and boxes of the delta: what `touches`
/// says was written, as `store` has it now.
///
/// go's record of either half of a resource also holds the other half, marked
/// deleted if the `round` deleted it.
fn of_writes<L: LedgerStore>(
    store: &L,
    touches: &ResourceTouches,
    round: &RoundSoFar,
) -> StateDelta {
    let mut delta = StateDelta::default();
    let mut accounts = HashSet::new();
    let mut resources = HashSet::new();
    // go adds the applications of which only keys were written at the end.
    let is_key = |write: &&Write| matches!(write, Write::Key(..));
    let writes = touches.writes.iter();
    let at_once = writes.clone().filter(|write| !is_key(write));
    for write in at_once.chain(writes.filter(is_key)) {
        match write {
            Write::Account(addr) => {
                if accounts.insert(*addr) {
                    let account = store.get_account(addr).unwrap_or_default();
                    delta.accts.accts.push(balance_record(addr, &account));
                }
            }
            Write::Resource {
                resource: Resource { addr, id, half },
                ..
            }
            | Write::Key(Resource { addr, id, half }, _) => {
                let of = |half| Resource {
                    addr: *addr,
                    id: *id,
                    half,
                };
                let deleted = |half| round.written.contains(&of(half));
                let asset = matches!(half, ResourceHalf::AssetParams | ResourceHalf::AssetHolding);
                if !resources.insert((asset, *addr, *id)) {
                    continue;
                }
                if asset {
                    let params = store
                        .get_asset_params(*id)
                        .filter(|record| record.creator == *addr)
                        .map(|record| asset_params(&record.params));
                    let holding = store.get_asset_holding(addr, *id).map(asset_holding);
                    delta.accts.asset_resources.push(AssetResourceRecord {
                        aidx: *id,
                        addr: *addr,
                        params: AssetParamsDelta {
                            deleted: params.is_none() && deleted(ResourceHalf::AssetParams),
                            params,
                        },
                        holding: AssetHoldingDelta {
                            deleted: holding.is_none() && deleted(ResourceHalf::AssetHolding),
                            holding,
                        },
                    });
                } else {
                    let params = store
                        .get_app_params(*id)
                        .filter(|params| params.creator == *addr)
                        .map(|mut p| {
                            let half = of(ResourceHalf::AppParams);
                            p.global_state = round.shown(touches, half, p.global_state);
                            app_params(p)
                        });
                    let state = store.get_app_local_state(addr, *id).map(|mut s| {
                        let half = of(ResourceHalf::AppLocalState);
                        s.key_value = round.shown(touches, half, s.key_value);
                        app_local_state(s)
                    });
                    delta.accts.app_resources.push(AppResourceRecord {
                        aidx: *id,
                        addr: *addr,
                        params: AppParamsDelta {
                            deleted: params.is_none() && deleted(ResourceHalf::AppParams),
                            params,
                        },
                        state: AppLocalStateDelta {
                            deleted: state.is_none() && deleted(ResourceHalf::AppLocalState),
                            local_state: state,
                        },
                    });
                }
            }
            Write::Creatable {
                id,
                app,
                creator,
                created,
            } => {
                let modified = ModifiedCreatable {
                    ctype: u64::from(*app),
                    created: *created,
                    creator: *creator,
                    ndeltas: 0,
                };
                delta.creatables.insert(*id, modified);
            }
            Write::Box(app_id, name) => {
                let old_data = touches.boxes.get(&(*app_id, name.clone()));
                let kv = KvValueDelta {
                    data: store.get_box(*app_id, name),
                    old_data: old_data.cloned().flatten(),
                };
                delta
                    .kv_mods
                    .insert(crate::sqlite::make_box_key(*app_id, name), kv);
            }
        }
    }
    delta
}

/// Adds the header, and the ids and leases of `txns`.
pub(crate) fn add_transactions<'a>(
    delta: &mut StateDelta,
    header: BlockHeader,
    txns: impl IntoIterator<Item = &'a SignedTransaction>,
    txids: &[Digest],
) {
    delta.hdr = Some(header);
    for (intra, (stx, txid)) in txns.into_iter().zip(txids).enumerate() {
        let included = IncludedTransactions {
            last_valid: stx.txn.last_valid,
            intra: intra as u64,
        };
        delta.txids.insert(*txid, included);
        if stx.txn.lease != [0u8; 32] {
            let lease = Txlease {
                sender: stx.txn.sender,
                lease: stx.txn.lease,
            };
            delta.txleases.insert(lease, stx.txn.last_valid);
        }
    }
}

/// The header of `block`.
pub fn header(block: &Block) -> BlockHeader {
    BlockHeader {
        round: block.round,
        branch: block.branch,
        seed: block.seed,
        txn_commitment: block.txn_commitment,
        timestamp: block.timestamp,
        genesis_id: block.genesis_id.clone(),
        genesis_hash: block.genesis_hash,
        proposer: block.proposer,
        fee_sink: block.fee_sink,
        rewards_pool: block.rewards_pool,
        fees_collected: block.fees_collected,
        bonus: block.bonus,
        proposer_payout: block.proposer_payout,
        rewards_level: block.rewards_level,
        rewards_rate: block.rewards_rate,
        rewards_residue: block.rewards_residue,
        rewards_recalculation_round: block.rewards_recalculation_round,
        current_protocol: block.current_protocol.clone(),
        next_protocol: block.next_protocol.clone(),
        next_protocol_approvals: block.next_protocol_approvals,
        next_protocol_vote_before: block.next_protocol_vote_before,
        next_protocol_switch_on: block.next_protocol_switch_on,
        txn_counter: block.txn_counter,
        state_proof_tracking: block.state_proof_tracking.clone(),
        prev512: block.prev512,
        txn256: block.txn256,
        txn512: block.txn512,
        upgrade_propose: block.upgrade_propose.clone(),
        upgrade_delay: block.upgrade_delay,
        upgrade_approve: block.upgrade_approve,
        expired_participation_accounts: block.expired_participation_accounts.clone(),
        absent_participation_accounts: block.absent_participation_accounts.clone(),
        load: block.load,
        congestion_tax: block.congestion_tax,
    }
}

fn balance_record(addr: &Address, ad: &AccountData) -> BalanceRecord {
    let voting = VotingData {
        vote_id: ad.vote_id.unwrap_or([0u8; 32]),
        selection_id: ad.selection_id.unwrap_or([0u8; 32]),
        state_proof_id: ad.state_proof_id.unwrap_or([0u8; 64]),
        vote_first_valid: Round(ad.vote_first_valid),
        vote_last_valid: Round(ad.vote_last_valid),
        vote_key_dilution: ad.vote_key_dilution,
    };
    let base = AccountBaseData {
        status: ad.status as u64,
        micro_algos: ad.micro_algos,
        rewards_base: ad.rewards_base,
        rewarded_micro_algos: ad.rewarded_micro_algos,
        auth_addr: ad.auth_addr.unwrap_or(Address::ZERO),
        incentive_eligible: ad.incentive_eligible,
        total_app_schema: ad.total_app_schema.clone(),
        total_extra_app_pages: ad.total_extra_app_pages,
        total_app_params: ad.total_created_apps,
        total_app_local_states: ad.total_apps_opted_in,
        total_asset_params: ad.total_created_assets,
        total_assets: ad.total_assets_opted_in,
        total_boxes: ad.total_boxes,
        total_box_bytes: ad.total_box_bytes,
        last_proposed: Round(ad.last_proposed),
        last_heartbeat: Round(ad.last_heartbeat),
    };
    BalanceRecord {
        addr: *addr,
        account_data: LedgercoreAccountData { base, voting },
    }
}

fn asset_params(p: &AssetParams) -> AssetParamsRecord {
    AssetParamsRecord {
        total: p.total,
        decimals: p.decimals,
        default_frozen: p.default_frozen,
        unit_name: p.unit_name.clone(),
        asset_name: p.asset_name.clone(),
        url: p.url.clone(),
        metadata_hash: p.metadata_hash,
        manager: p.manager.unwrap_or(Address::ZERO),
        reserve: p.reserve.unwrap_or(Address::ZERO),
        freeze: p.freeze.unwrap_or(Address::ZERO),
        clawback: p.clawback.unwrap_or(Address::ZERO),
    }
}

fn asset_holding(h: AssetHolding) -> AssetHoldingRecord {
    AssetHoldingRecord {
        amount: h.amount,
        frozen: h.frozen,
    }
}

fn app_params(p: AppParams) -> AppParamsRecord {
    AppParamsRecord {
        global_state: teal_values(p.global_state),
        approval_program: p.approval_program,
        clear_state_program: p.clear_state_program,
        local_state_schema: p.local_state_schema,
        global_state_schema: p.global_state_schema,
        extra_program_pages: p.extra_program_pages,
        version: p.version,
        size_sponsor: p.size_sponsor,
        foreign_box_reads: p.foreign_box_reads,
        family_box_access: p.family_box_access,
    }
}

fn app_local_state(s: AppLocalState) -> AppLocalStateRecord {
    AppLocalStateRecord {
        schema: s.schema,
        key_value: teal_values(s.key_value),
    }
}

fn teal_values(kv: KeyValues) -> HashMap<Vec<u8>, TealValueRecord> {
    let record = |value| match value {
        TealValue::Bytes(bytes) => TealValueRecord {
            value_type: 1,
            bytes,
            uint: 0,
        },
        TealValue::Uint(uint) => TealValueRecord {
            value_type: 2,
            bytes: Vec::new(),
            uint,
        },
    };
    kv.into_iter().map(|(k, v)| (k, record(v))).collect()
}
