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

//! A `LedgerStore` wrapper that records what is written during a block apply,
//! at any depth of inner transactions, for the state delta
//! ([`crate::round_delta`]) and for whoever needs the value something had
//! before.
//!
//! [`RecordingStore`] otherwise delegates every trait method unchanged --
//! it changes no ledger *semantics*, only what gets recorded alongside.

use std::collections::HashMap;

use algo_error::AlgoError;
use algo_types::{
    AccountData, Address, AppLocalState, AppParams, AssetHolding, AssetParamsRecord, BlockHeader,
    Round,
};

use crate::round_delta::{of_group, RoundSoFar};
use crate::state_delta::StateDelta;
use crate::store_trait::{BoxPage, LedgerStore};

/// First-touch (pre-mutation) values recorded during one wrapped block
/// apply. `None` means the key had no record immediately before its first
/// mutation this round (i.e. that mutation was a create). A key absent
/// from a map entirely was never mutated this round.
#[derive(Debug, Default)]
pub(crate) struct ResourceTouches {
    pub accounts: HashMap<Address, Option<AccountData>>,
    pub asset_holdings: HashMap<(Address, u64), Option<AssetHolding>>,
    pub asset_params: HashMap<u64, Option<AssetParamsRecord>>,
    pub app_params: HashMap<u64, Option<AppParams>>,
    pub app_local_states: HashMap<(Address, u64), Option<AppLocalState>>,
    pub boxes: HashMap<(u64, Vec<u8>), Option<Vec<u8>>>,
    /// Each write, in order, without those a restored snapshot undid.
    pub writes: Vec<Write>,
}

/// What was written.
#[derive(Debug)]
pub(crate) enum Write {
    Account(Address),
    Resource {
        resource: Resource,
        /// There was none before.
        fresh: bool,
    },
    /// A program set or deleted a key of its application's state.
    Key(Resource, Vec<u8>),
    /// An asset, or an application, was created or destroyed.
    Creatable {
        id: u64,
        app: bool,
        creator: Address,
        created: bool,
    },
    Box(u64, Vec<u8>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Resource {
    pub addr: Address,
    pub id: u64,
    pub half: ResourceHalf,
}

/// The creator's half of an asset or application, or that of who uses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ResourceHalf {
    AssetParams,
    AssetHolding,
    AppParams,
    AppLocalState,
}

impl ResourceHalf {
    /// The halves of what this is one of.
    pub fn both(self) -> [Self; 2] {
        match self {
            Self::AssetParams | Self::AssetHolding => [Self::AssetParams, Self::AssetHolding],
            Self::AppParams | Self::AppLocalState => [Self::AppParams, Self::AppLocalState],
        }
    }
}

impl ResourceTouches {
    /// The resources written.
    pub fn resources(&self) -> impl Iterator<Item = Resource> + '_ {
        self.writes.iter().filter_map(|write| match write {
            Write::Resource { resource, .. } | Write::Key(resource, _) => Some(*resource),
            _ => None,
        })
    }

    fn wrote(&mut self, addr: &Address, id: u64, half: ResourceHalf, fresh: bool) {
        let resource = Resource {
            addr: *addr,
            id,
            half,
        };
        self.writes.push(Write::Resource { resource, fresh });
    }
}

/// Wraps `&mut L`, delegating every [`LedgerStore`] method unchanged except
/// that the setters/removers for accounts, asset holdings, asset params,
/// app params, and app local states additionally record the pre-mutation
/// value into `touches` the first time each key is touched (subsequent
/// touches to the same key in the same wrapped apply are no-ops for
/// recording purposes: the first touch wins).
pub(crate) struct RecordingStore<'a, L: LedgerStore> {
    inner: &'a mut L,
    pub touches: ResourceTouches,
    /// Set by [`Self::with_cross_type_base`]: the simulator's generate-only
    /// cross-type check (go `roundCowBase.noteMiss`, issue #2606).
    cross: Option<CrossTypeWatch>,
    /// Set by [`Self::of_group`].
    undone: Option<Undone<'a>>,
}

/// The delta of what the last restored snapshot undid, and of all before it.
struct Undone<'a> {
    round: &'a RoundSoFar,
    /// While a program runs, the delta before it.
    before_program: Option<StateDelta>,
    /// With the number of writes that were left.
    delta: Option<(StateDelta, usize)>,
}

/// State of go's `roundCowBase.watchCrossType` / `crossTypeHit` for a store
/// whose "base" is itself: a read reaches go's base exactly when no earlier
/// write of this evaluation touched the key (`touches`), and the base value
/// is then the live value, or the recorded pre-touch value for the other
/// type's key.
struct CrossTypeWatch {
    /// The base's transaction counter (go `roundCowBase.txnCount`).
    base_txn_counter: u64,
    watching: std::cell::Cell<bool>,
    hit: std::cell::RefCell<Option<String>>,
}

impl<'a, L: LedgerStore> RecordingStore<'a, L> {
    pub fn new(inner: &'a mut L) -> Self {
        Self {
            inner,
            touches: ResourceTouches::default(),
            cross: None,
            undone: None,
        }
    }

    /// For the next group of `round`, which may be refused
    /// ([`Self::into_touches_and_undone`]).
    pub fn of_group(inner: &'a mut L, round: &'a RoundSoFar) -> Self {
        Self {
            undone: Some(Undone {
                round,
                before_program: None,
                delta: None,
            }),
            ..Self::new(inner)
        }
    }

    /// The writes recorded, and the delta of the group as it was when the
    /// transaction that failed was undone: go drops the group then as it is.
    pub fn into_touches_and_undone(self) -> (ResourceTouches, Option<StateDelta>) {
        let undone = self.undone.and_then(|undone| undone.delta);
        // An earlier transaction undid a program, and what failed is after that.
        let last = undone.filter(|(_, writes)| *writes == self.touches.writes.len());
        (self.touches, last.map(|(delta, _)| delta))
    }

    /// Wrap `inner` for one simulated transaction: `touches` carries what the
    /// earlier transactions of the group wrote (see [`Self::into_touches`]) and
    /// the store answers `watch_cross_types` itself, treating the state before
    /// the group as go's base (`base_txn_counter` is its transaction counter).
    pub fn with_cross_type_base(
        inner: &'a mut L,
        touches: ResourceTouches,
        base_txn_counter: u64,
    ) -> Self {
        Self {
            inner,
            touches,
            cross: Some(CrossTypeWatch {
                base_txn_counter,
                watching: std::cell::Cell::new(false),
                hit: std::cell::RefCell::new(None),
            }),
            undone: None,
        }
    }

    /// The writes recorded so far, to carry into the next transaction's store.
    pub fn into_touches(self) -> ResourceTouches {
        self.touches
    }

    /// The delta as it is, if a refused group is to be recorded.
    fn delta_of_group(&self) -> Option<StateDelta> {
        let mut round = self.undone.as_ref()?.round.of(&self.touches);
        Some(of_group(&*self.inner, &self.touches, &mut round))
    }

    /// go `noteMiss`: a read of `addr`'s `id` as one type found nothing and
    /// reached the base (the key was never written by this evaluation).
    fn note_miss(&self, addr: &Address, id: u64, is_app: bool) {
        let Some(cross) = &self.cross else { return };
        if !cross.watching.get() || cross.hit.borrow().is_some() {
            return;
        }
        let message = crate::pending_overlay::cross_type_miss(
            addr,
            id,
            is_app,
            cross.base_txn_counter,
            || {
                if is_app {
                    self.base_app_params(id).is_some()
                } else {
                    self.base_asset_params(id).is_some()
                }
            },
            || {
                if is_app {
                    self.base_asset_holding(addr, id).is_some()
                        || self
                            .base_asset_params(id)
                            .is_some_and(|r| r.creator == *addr)
                } else {
                    self.base_app_local_state(addr, id).is_some()
                        || self.base_app_params(id).is_some_and(|p| p.creator == *addr)
                }
            },
        );
        if message.is_some() {
            *cross.hit.borrow_mut() = message;
        }
    }

    // What was there before is only of interest at the first write, and reading
    // it again after a write goes to the database.

    fn wrote_account(&mut self, addr: &Address) {
        if !self.touches.accounts.contains_key(addr) {
            let pre = self.inner.get_account(addr);
            self.touches.accounts.insert(*addr, pre);
        }
        self.touches.writes.push(Write::Account(*addr));
    }

    fn wrote_box(&mut self, app_id: u64, name: &[u8], set: bool) {
        let key = (app_id, name.to_vec());
        let before = match self.touches.boxes.contains_key(&key) {
            // Only whether there is one matters any more.
            true if set => None,
            _ => self.inner.get_box(app_id, name),
        };
        if set || before.is_some() {
            self.touches.writes.push(Write::Box(app_id, name.to_vec()));
            self.touches.boxes.entry(key).or_insert(before);
        }
    }

    fn base_asset_holding(&self, addr: &Address, id: u64) -> Option<AssetHolding> {
        match self.touches.asset_holdings.get(&(*addr, id)) {
            Some(pre) => pre.clone(),
            None => self.inner.get_asset_holding(addr, id),
        }
    }

    fn base_asset_params(&self, id: u64) -> Option<AssetParamsRecord> {
        match self.touches.asset_params.get(&id) {
            Some(pre) => pre.clone(),
            None => self.inner.get_asset_params(id),
        }
    }

    fn base_app_params(&self, id: u64) -> Option<AppParams> {
        match self.touches.app_params.get(&id) {
            Some(pre) => pre.clone(),
            None => self.inner.get_app_params(id),
        }
    }

    fn base_app_local_state(&self, addr: &Address, id: u64) -> Option<AppLocalState> {
        match self.touches.app_local_states.get(&(*addr, id)) {
            Some(pre) => pre.clone(),
            None => self.inner.get_app_local_state(addr, id),
        }
    }
}

impl<L: LedgerStore> LedgerStore for RecordingStore<'_, L> {
    /// That of the wrapped store, and how many writes there were.
    type Snapshot = (L::Snapshot, usize);

    // ---- Accounts ----

    fn get_account(&self, addr: &Address) -> Option<AccountData> {
        self.inner.get_account(addr)
    }

    fn take_fault(&self) -> Option<AlgoError> {
        self.inner.take_fault()
    }

    fn set_account(&mut self, addr: &Address, account: AccountData) {
        self.wrote_account(addr);
        self.inner.set_account(addr, account);
    }

    fn remove_account(&mut self, addr: &Address) {
        self.wrote_account(addr);
        self.inner.remove_account(addr);
    }

    // ---- Asset Holdings ----

    fn watch_cross_types(&self) {
        match &self.cross {
            Some(cross) => {
                cross.watching.set(true);
                *cross.hit.borrow_mut() = None;
            }
            None => self.inner.watch_cross_types(),
        }
    }

    fn stop_watching_cross_types(&self) -> Option<String> {
        match &self.cross {
            Some(cross) => {
                cross.watching.set(false);
                cross.hit.borrow_mut().take()
            }
            None => self.inner.stop_watching_cross_types(),
        }
    }

    fn get_asset_holding(&self, addr: &Address, asset_id: u64) -> Option<AssetHolding> {
        let held = self.inner.get_asset_holding(addr, asset_id);
        if held.is_none() && !self.touches.asset_holdings.contains_key(&(*addr, asset_id)) {
            self.note_miss(addr, asset_id, false);
        }
        held
    }

    fn set_asset_holding(&mut self, addr: &Address, asset_id: u64, holding: AssetHolding) {
        let pre = self.inner.get_asset_holding(addr, asset_id);
        self.touches
            .wrote(addr, asset_id, ResourceHalf::AssetHolding, pre.is_none());
        self.touches
            .asset_holdings
            .entry((*addr, asset_id))
            .or_insert(pre);
        self.inner.set_asset_holding(addr, asset_id, holding);
    }

    fn remove_asset_holding(&mut self, addr: &Address, asset_id: u64) {
        let pre = self.inner.get_asset_holding(addr, asset_id);
        if pre.is_some() {
            self.touches
                .wrote(addr, asset_id, ResourceHalf::AssetHolding, false);
        }
        self.touches
            .asset_holdings
            .entry((*addr, asset_id))
            .or_insert(pre);
        self.inner.remove_asset_holding(addr, asset_id);
    }

    fn remove_all_asset_holdings_for_asset(&mut self, asset_id: u64) {
        // Rollback cleanup only (see trait doc comment) -- the holdings it
        // removes were created and unwound within the same failed attempt,
        // so there is nothing real to attribute a round-level touch to.
        self.inner.remove_all_asset_holdings_for_asset(asset_id);
    }

    // ---- Asset Params ----

    fn get_asset_params(&self, asset_id: u64) -> Option<AssetParamsRecord> {
        self.inner.get_asset_params(asset_id)
    }

    fn set_asset_params(&mut self, asset_id: u64, record: AssetParamsRecord) {
        let pre = self.inner.get_asset_params(asset_id);
        self.touches.wrote(
            &record.creator,
            asset_id,
            ResourceHalf::AssetParams,
            pre.is_none(),
        );
        if pre.is_none() {
            self.touches.writes.push(Write::Creatable {
                id: asset_id,
                app: false,
                creator: record.creator,
                created: true,
            });
        }
        self.touches.asset_params.entry(asset_id).or_insert(pre);
        self.inner.set_asset_params(asset_id, record);
    }

    fn remove_asset_params(&mut self, asset_id: u64) {
        let pre = self.inner.get_asset_params(asset_id);
        if let Some(record) = &pre {
            self.touches.writes.push(Write::Creatable {
                id: asset_id,
                app: false,
                creator: record.creator,
                created: false,
            });
            self.touches
                .wrote(&record.creator, asset_id, ResourceHalf::AssetParams, false);
        }
        self.touches.asset_params.entry(asset_id).or_insert(pre);
        self.inner.remove_asset_params(asset_id);
    }

    // ---- App Params ----

    fn get_app_params(&self, app_id: u64) -> Option<AppParams> {
        self.inner.get_app_params(app_id)
    }

    fn set_app_params(&mut self, app_id: u64, params: AppParams) {
        let fresh = match self.touches.app_params.contains_key(&app_id) {
            true => !self.inner.has_app_params(app_id),
            false => {
                let pre = self.inner.get_app_params(app_id);
                let fresh = pre.is_none();
                self.touches.app_params.insert(app_id, pre);
                fresh
            }
        };
        self.touches
            .wrote(&params.creator, app_id, ResourceHalf::AppParams, fresh);
        if fresh {
            self.touches.writes.push(Write::Creatable {
                id: app_id,
                app: true,
                creator: params.creator,
                created: true,
            });
        }
        self.inner.set_app_params(app_id, params);
    }

    fn remove_app_params(&mut self, app_id: u64) {
        let pre = self.inner.get_app_params(app_id);
        if let Some(params) = &pre {
            self.touches.writes.push(Write::Creatable {
                id: app_id,
                app: true,
                creator: params.creator,
                created: false,
            });
            self.touches
                .wrote(&params.creator, app_id, ResourceHalf::AppParams, false);
        }
        self.touches.app_params.entry(app_id).or_insert(pre);
        self.inner.remove_app_params(app_id);
    }

    // ---- App Local States ----

    fn get_app_local_state(&self, addr: &Address, app_id: u64) -> Option<AppLocalState> {
        let state = self.inner.get_app_local_state(addr, app_id);
        if state.is_none() && !self.touches.app_local_states.contains_key(&(*addr, app_id)) {
            self.note_miss(addr, app_id, true);
        }
        state
    }

    fn set_app_local_state(&mut self, addr: &Address, app_id: u64, local_state: AppLocalState) {
        let pre = self.inner.get_app_local_state(addr, app_id);
        self.touches
            .wrote(addr, app_id, ResourceHalf::AppLocalState, pre.is_none());
        self.touches
            .app_local_states
            .entry((*addr, app_id))
            .or_insert(pre);
        self.inner.set_app_local_state(addr, app_id, local_state);
    }

    fn remove_app_local_state(&mut self, addr: &Address, app_id: u64) {
        let pre = self.inner.get_app_local_state(addr, app_id);
        if pre.is_some() {
            self.touches
                .wrote(addr, app_id, ResourceHalf::AppLocalState, false);
        }
        self.touches
            .app_local_states
            .entry((*addr, app_id))
            .or_insert(pre);
        self.inner.remove_app_local_state(addr, app_id);
    }

    fn remove_all_app_local_states_for_app(&mut self, app_id: u64) {
        // Rollback cleanup only -- see `remove_all_asset_holdings_for_asset`.
        self.inner.remove_all_app_local_states_for_app(app_id);
    }

    fn wrote_app_key(&mut self, addr: &Address, app_id: u64, global: bool, key: &[u8]) {
        let half = match global {
            true => ResourceHalf::AppParams,
            false => ResourceHalf::AppLocalState,
        };
        let resource = Resource {
            addr: *addr,
            id: app_id,
            half,
        };
        // The state was written with the key: that is this write.
        let writes = &mut self.touches.writes;
        writes.pop_if(|w| matches!(w, Write::Resource { resource: r, .. } if *r == resource));
        writes.push(Write::Key(resource, key.to_vec()));
        self.inner.wrote_app_key(addr, app_id, global, key);
    }

    fn app_local_states_for_addr(&self, addr: &Address) -> Vec<(u64, AppLocalState)> {
        self.inner.app_local_states_for_addr(addr)
    }

    fn asset_holdings_for_addr(&self, addr: &Address) -> Vec<(u64, AssetHolding)> {
        self.inner.asset_holdings_for_addr(addr)
    }

    fn created_assets_for_addr(&self, addr: &Address) -> Vec<(u64, AssetParamsRecord)> {
        self.inner.created_assets_for_addr(addr)
    }

    fn created_apps_for_addr(&self, addr: &Address) -> Vec<(u64, AppParams)> {
        self.inner.created_apps_for_addr(addr)
    }

    // ---- Box Storage ----

    fn get_box(&self, app_id: u64, key: &[u8]) -> Option<Vec<u8>> {
        self.inner.get_box(app_id, key)
    }

    fn set_box(&mut self, app_id: u64, key: &[u8], value: Vec<u8>) {
        self.wrote_box(app_id, key, true);
        self.inner.set_box(app_id, key, value);
    }

    fn delete_box(&mut self, app_id: u64, key: &[u8]) -> bool {
        self.wrote_box(app_id, key, false);
        self.inner.delete_box(app_id, key)
    }

    fn box_keys_for_app(&self, app_id: u64) -> Vec<Vec<u8>> {
        self.inner.box_keys_for_app(app_id)
    }

    fn box_keys_by_prefix_paginated(
        &self,
        app_id: u64,
        prefix: &[u8],
        cursor: Option<&[u8]>,
        limit: Option<u64>,
        include_values: bool,
    ) -> (BoxPage, bool) {
        self.inner
            .box_keys_by_prefix_paginated(app_id, prefix, cursor, limit, include_values)
    }

    // ---- Leases ----

    fn check_lease(
        &self,
        sender: &Address,
        lease: &[u8; 32],
        current_round: u64,
    ) -> Result<(), AlgoError> {
        self.inner.check_lease(sender, lease, current_round)
    }

    fn record_lease(&mut self, sender: &Address, lease: &[u8; 32], last_valid: u64) {
        self.inner.record_lease(sender, lease, last_valid);
    }

    fn pending_block_lease(&self, sender: &Address, lease: &[u8; 32], round: u64) -> bool {
        self.inner.pending_block_lease(sender, lease, round)
    }

    fn purge_expired_leases(&mut self, current_round: u64) {
        self.inner.purge_expired_leases(current_round);
    }

    // ---- Chain-level state (getters) ----

    fn current_round(&self) -> Round {
        self.inner.current_round()
    }

    fn earliest_round(&self) -> Round {
        self.inner.earliest_round()
    }

    fn rewards_level(&self) -> u64 {
        self.inner.rewards_level()
    }

    fn rewards_rate(&self) -> u64 {
        self.inner.rewards_rate()
    }

    fn rewards_residue(&self) -> u64 {
        self.inner.rewards_residue()
    }

    fn rewards_recalculation_round(&self) -> u64 {
        self.inner.rewards_recalculation_round()
    }

    fn fee_sink(&self) -> Address {
        self.inner.fee_sink()
    }

    fn rewards_pool(&self) -> Address {
        self.inner.rewards_pool()
    }

    fn genesis_id(&self) -> &str {
        self.inner.genesis_id()
    }

    fn genesis_hash(&self) -> &[u8; 32] {
        self.inner.genesis_hash()
    }

    fn protocol(&self) -> &str {
        self.inner.protocol()
    }

    fn txn_counter(&self) -> u64 {
        self.inner.txn_counter()
    }

    fn account_totals(&self) -> crate::state_delta::AccountTotals {
        self.inner.account_totals()
    }

    fn total_reward_units(&self) -> Result<u64, algo_error::AlgoError> {
        self.inner.total_reward_units()
    }

    // ---- Chain-level state (setters) ----

    fn set_current_round(&mut self, round: Round) {
        self.inner.set_current_round(round);
    }

    fn set_earliest_round(&mut self, round: Round) {
        self.inner.set_earliest_round(round);
    }

    fn set_rewards_level(&mut self, level: u64) {
        self.inner.set_rewards_level(level);
    }

    fn set_update_round_stamp(&mut self, round: u64) {
        self.inner.set_update_round_stamp(round);
    }

    fn set_rewards_rate(&mut self, rate: u64) {
        self.inner.set_rewards_rate(rate);
    }

    fn set_rewards_residue(&mut self, residue: u64) {
        self.inner.set_rewards_residue(residue);
    }

    fn set_rewards_recalculation_round(&mut self, round: u64) {
        self.inner.set_rewards_recalculation_round(round);
    }

    fn set_fee_sink(&mut self, addr: Address) {
        self.inner.set_fee_sink(addr);
    }

    fn set_rewards_pool(&mut self, addr: Address) {
        self.inner.set_rewards_pool(addr);
    }

    fn set_genesis_id(&mut self, id: String) {
        self.inner.set_genesis_id(id);
    }

    fn set_genesis_hash(&mut self, hash: [u8; 32]) {
        self.inner.set_genesis_hash(hash);
    }

    fn set_protocol(&mut self, protocol: String) {
        self.inner.set_protocol(protocol);
    }

    fn set_txn_counter(&mut self, counter: u64) {
        self.inner.set_txn_counter(counter);
    }

    // ---- Snapshot / Restore ----

    fn snapshot(&self, addrs: &[Address]) -> Self::Snapshot {
        (self.inner.snapshot(addrs), self.touches.writes.len())
    }

    fn snapshot_with_ids(
        &self,
        addrs: &[Address],
        asset_ids: &[u64],
        app_ids: &[u64],
    ) -> Self::Snapshot {
        let inner = self.inner.snapshot_with_ids(addrs, asset_ids, app_ids);
        (inner, self.touches.writes.len())
    }

    fn program_starts(&mut self) {
        let now = self.delta_of_group();
        if let Some(undone) = &mut self.undone {
            undone.before_program = now;
        }
    }

    fn program_passed(&mut self) {
        if let Some(undone) = &mut self.undone {
            undone.before_program = None;
            // Of a clear state program inside it.
            undone.delta = None;
        }
    }

    fn restore_snapshot(&mut self, (snapshot, writes): Self::Snapshot) {
        let now = self.delta_of_group();
        if let Some(undone) = &mut self.undone {
            // go drops what the program did before it drops the group.
            undone.delta = undone.before_program.clone().or(now).map(|d| (d, writes));
        }
        self.inner.restore_snapshot(snapshot);
        self.touches.writes.truncate(writes);
    }

    // ---- Trait methods with default impls ----
    //
    // INVARIANT: every `LedgerStore` method that has a default body MUST be
    // forwarded here when the inner store may override it. The wrapper sits on
    // the REAL committed apply under ALGOD_SHADOW_EXECUTE, so a missing
    // forward silently swaps the inner store's behaviour for the no-op
    // default (e.g. retention pruning, voters-participant persistence).
    // `get_or_insert_app_params` / `get_or_insert_app_local_state` are left to
    // their defaults on purpose: they call `get_*`/`set_*` on `self`, which
    // records the touches.

    fn get_or_default_account(&self, addr: &Address) -> AccountData {
        self.inner.get_or_default_account(addr)
    }

    fn has_asset_holding(&self, addr: &Address, asset_id: u64) -> bool {
        // An existence probe is a lookup too: go's `OptedIn` / holding checks
        // go through `lookupAssetHolding` and so may note a miss.
        let has = self.inner.has_asset_holding(addr, asset_id);
        if !has && !self.touches.asset_holdings.contains_key(&(*addr, asset_id)) {
            self.note_miss(addr, asset_id, false);
        }
        has
    }

    fn has_app_params(&self, app_id: u64) -> bool {
        self.inner.has_app_params(app_id)
    }

    fn has_app_local_state(&self, addr: &Address, app_id: u64) -> bool {
        // See `has_asset_holding`: `app_opted_in` reaches this.
        let has = self.inner.has_app_local_state(addr, app_id);
        if !has && !self.touches.app_local_states.contains_key(&(*addr, app_id)) {
            self.note_miss(addr, app_id, true);
        }
        has
    }

    fn retention_config(&self) -> crate::store_trait::RetentionConfig {
        self.inner.retention_config()
    }

    fn put_voters_participants(
        &mut self,
        round: u64,
        participants: &[(
            algo_types::Address,
            algo_consensus_crypto::stateproof::Participant,
        )],
    ) -> Result<(), AlgoError> {
        self.inner.put_voters_participants(round, participants)
    }

    fn get_voters_participants(
        &self,
        round: u64,
    ) -> Result<
        Option<
            Vec<(
                algo_types::Address,
                algo_consensus_crypto::stateproof::Participant,
            )>,
        >,
        AlgoError,
    > {
        self.inner.get_voters_participants(round)
    }

    fn delete_voters_participants(&mut self, round: u64) -> Result<(), AlgoError> {
        self.inner.delete_voters_participants(round)
    }

    fn save_scratch_state(&mut self) -> Option<Box<dyn std::any::Any>> {
        self.inner.save_scratch_state()
    }

    fn restore_scratch_state(&mut self, saved: Box<dyn std::any::Any>) {
        self.inner.restore_scratch_state(saved);
    }

    fn tracker_rows_fingerprint(&self) -> Option<u64> {
        self.inner.tracker_rows_fingerprint()
    }

    fn scratch_invariant_fingerprint(&self) -> Option<u64> {
        self.inner.scratch_invariant_fingerprint()
    }

    // ---- Min balance ----

    fn min_balance_with_state(&self, addr: &Address, account: &AccountData) -> u64 {
        self.inner.min_balance_with_state(addr, account)
    }

    // ---- Trie integration ----

    // ---- Block / Certificate Storage ----

    fn put_block(
        &mut self,
        round: u64,
        proto: &str,
        hdrdata: &[u8],
        blkdata: &[u8],
    ) -> Result<(), AlgoError> {
        self.inner.put_block(round, proto, hdrdata, blkdata)
    }

    fn get_block_data(&self, round: u64) -> Result<Option<Vec<u8>>, AlgoError> {
        self.inner.get_block_data(round)
    }

    fn get_block_header_data(&self, round: u64) -> Result<Option<Vec<u8>>, AlgoError> {
        self.inner.get_block_header_data(round)
    }

    fn get_block_header(&self, round: u64) -> Result<Option<BlockHeader>, AlgoError> {
        self.inner.get_block_header(round)
    }

    fn get_block_cert(&self, round: u64) -> Result<Option<Vec<u8>>, AlgoError> {
        self.inner.get_block_cert(round)
    }

    fn get_block_proto(&self, round: u64) -> Result<Option<String>, AlgoError> {
        self.inner.get_block_proto(round)
    }

    fn put_block_cert(&mut self, round: u64, certdata: &[u8]) -> Result<(), AlgoError> {
        self.inner.put_block_cert(round, certdata)
    }

    // ---- TxTail Storage ----

    fn put_txtail(&mut self, round: u64, data: &[u8]) -> Result<(), AlgoError> {
        self.inner.put_txtail(round, data)
    }

    fn get_txtail(&self, round: u64) -> Result<Option<Vec<u8>>, AlgoError> {
        self.inner.get_txtail(round)
    }

    fn txtail_confirmed_txids(
        &self,
        txids: &[algo_types::Digest],
        max_txn_life: u64,
    ) -> std::collections::HashSet<algo_types::Digest> {
        self.inner.txtail_confirmed_txids(txids, max_txn_life)
    }

    fn txtail_contains_txid(&self, txid: &algo_types::Digest, max_txn_life: u64) -> bool {
        self.inner.txtail_contains_txid(txid, max_txn_life)
    }

    // ---- Pruning ----

    fn forget_before(&mut self, round: u64) -> Result<(), AlgoError> {
        self.inner.forget_before(round)
    }

    // ---- State-proof verification-context tracker ----

    fn put_state_proof_verification_context(
        &mut self,
        last_attested_round: u64,
        data: &[u8],
    ) -> Result<(), AlgoError> {
        self.inner
            .put_state_proof_verification_context(last_attested_round, data)
    }

    fn get_state_proof_verification_context(
        &self,
        last_attested_round: u64,
    ) -> Result<Option<Vec<u8>>, AlgoError> {
        self.inner
            .get_state_proof_verification_context(last_attested_round)
    }

    fn delete_state_proof_verification_contexts_before(
        &mut self,
        before_round: u64,
    ) -> Result<(), AlgoError> {
        self.inner
            .delete_state_proof_verification_contexts_before(before_round)
    }

    // ---- Voters snapshot cache (issue #780) ----

    fn online_accounts(&self) -> Vec<(Address, AccountData)> {
        self.inner.online_accounts()
    }

    fn for_each_knock_offline_candidate_page(
        &self,
        round: u64,
        challenge_round: u64,
        after: Option<&Address>,
        max_rows: usize,
        visit: &mut dyn FnMut(Address, AccountData) -> bool,
    ) -> Option<Address> {
        self.inner.for_each_knock_offline_candidate_page(
            round,
            challenge_round,
            after,
            max_rows,
            visit,
        )
    }

    fn put_voters_snapshot(
        &mut self,
        round: u64,
        voters_commitment: Vec<u8>,
        online_total_weight: u64,
    ) -> Result<(), AlgoError> {
        self.inner
            .put_voters_snapshot(round, voters_commitment, online_total_weight)
    }

    fn get_voters_snapshot(&self, round: u64) -> Result<Option<(Vec<u8>, u64)>, AlgoError> {
        self.inner.get_voters_snapshot(round)
    }

    fn voters_snapshot_rounds(&self) -> Result<Vec<u64>, AlgoError> {
        self.inner.voters_snapshot_rounds()
    }

    fn delete_voters_snapshot(&mut self, round: u64) -> Result<(), AlgoError> {
        self.inner.delete_voters_snapshot(round)
    }

    // ---- Balance-round-lookback online-participation queries (issue #1215) ----

    fn voter_agreement_data_at_round(
        &self,
        round: u64,
        addr: &Address,
    ) -> Result<crate::store_trait::VoterAgreementData, AlgoError> {
        self.inner.voter_agreement_data_at_round(round, addr)
    }

    fn online_stake_at_round(&self, round: u64, vote_rnd: u64) -> Result<u64, AlgoError> {
        self.inner.online_stake_at_round(round, vote_rnd)
    }

    fn balance_round_total_online_stake(
        &self,
        balance_round: u64,
        vote_rnd: u64,
    ) -> Result<u64, AlgoError> {
        self.inner
            .balance_round_total_online_stake(balance_round, vote_rnd)
    }

    fn absence_history_uncertain(&self, balance_round: u64) -> Result<bool, AlgoError> {
        self.inner.absence_history_uncertain(balance_round)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::SqliteLedger;
    use crate::store_trait::RetentionConfig;

    #[test]
    fn retention_config_is_forwarded_from_the_inner_store() {
        let mut inner = SqliteLedger::open_in_memory().unwrap();
        let cfg = RetentionConfig {
            max_block_history_lookback: 12_345,
            catchpoint_min_rounds_lookback: 678,
            archival: true,
        };
        inner.configure_retention(cfg);
        let rec = RecordingStore::new(&mut inner);
        assert_eq!(rec.retention_config(), cfg);
        assert_ne!(rec.retention_config(), RetentionConfig::default());
    }

    #[test]
    fn voters_participants_round_trip_through_the_wrapper() {
        let mut inner = SqliteLedger::open_in_memory().unwrap();
        let part = algo_consensus_crypto::stateproof::Participant {
            pk: algo_consensus_crypto::merklesig::Verifier {
                commitment: [7u8; 64],
                key_lifetime: 256,
            },
            weight: 99,
        };
        let rows = vec![(Address([4u8; 32]), part)];
        let mut rec = RecordingStore::new(&mut inner);
        rec.put_voters_participants(100, &rows).unwrap();
        assert_eq!(
            rec.get_voters_participants(100).unwrap(),
            Some(rows.clone())
        );
        drop(rec);
        // Persisted in the inner store, not swallowed by the wrapper.
        assert_eq!(
            inner.get_voters_participants(100).unwrap(),
            Some(rows.clone())
        );
        let mut rec = RecordingStore::new(&mut inner);
        rec.delete_voters_participants(100).unwrap();
        assert_eq!(rec.get_voters_participants(100).unwrap(), None);
    }
}
