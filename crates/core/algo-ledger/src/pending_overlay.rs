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

//! Copy-on-write overlay over the committed ledger, the Rust counterpart of
//! go's `roundCowState` as used by the transaction pool's pending block
//! evaluator (issue #1776).
//!
//! go's pool admits a group by running it through the pending block
//! evaluator (`data/pools/transactionPool.go` `ingest` ->
//! `pendingBlockEvaluator.TransactionGroup`), i.e. the real transaction
//! apply, including AVM execution, on top of the state left by every group
//! already pending. [`PendingOverlay`] is the state holder that makes the
//! same thing possible here without cloning the ledger and without holding
//! the ledger lock between calls: it records only what the pending groups
//! changed, and every read that it does not override falls through to the
//! committed [`SqliteLedger`].
//!
//! [`OverlayStore`] borrows an overlay together with a (locked) base for the
//! duration of one evaluation call and implements [`LedgerStore`], so the
//! unmodified apply code runs on it. A group that fails part-way is undone
//! with the overlay journal ([`PendingOverlay::rollback_group`]); a group
//! that succeeds is kept ([`PendingOverlay::commit_group`]).
//!
//! Cost: a group evaluation is proportional to the group (reads hit the base
//! only for keys no earlier pending group touched), never to the number of
//! groups already pending.

use std::collections::HashMap;

use algo_error::AlgoError;
use algo_types::{
    AccountData, Address, AppLocalState, AppParams, AssetHolding, AssetParamsRecord, BlockHeader,
    Round,
};

use crate::lease::LeaseTable;
use crate::sqlite::SqliteLedger;
use crate::store_trait::{LedgerStore, VoterAgreementData};

/// One reversible overlay mutation: the previous overlay-map entry
/// (`None` = the key was not in the overlay map at all).
enum Undo {
    Account(Address, Option<Option<AccountData>>),
    Holding((Address, u64), Option<Option<AssetHolding>>),
    AssetParams(u64, Option<Option<AssetParamsRecord>>),
    AppParams(u64, Option<Option<AppParams>>),
    Local((Address, u64), Option<Option<AppLocalState>>),
    Box((u64, Vec<u8>), Option<Option<Vec<u8>>>),
}

/// Chain-level scalars the apply code reads and writes through the store.
#[derive(Clone)]
struct Chain {
    round: Round,
    rewards_level: u64,
    rewards_rate: u64,
    rewards_residue: u64,
    rewards_recalculation_round: u64,
    fee_sink: Address,
    rewards_pool: Address,
    genesis_id: String,
    genesis_hash: [u8; 32],
    protocol: String,
    txn_counter: u64,
    /// `SqliteLedger`'s `UpdateRound` stamp (issue #2748).
    update_round_stamp: u64,
    /// `Totals` of a past round; `None` asks the base.
    totals: Option<crate::state_delta::AccountTotals>,
}

/// Everything the pending groups changed relative to the committed ledger.
///
/// A map value of `None` is a tombstone (the key was removed).
pub struct PendingOverlay {
    accounts: HashMap<Address, Option<AccountData>>,
    holdings: HashMap<(Address, u64), Option<AssetHolding>>,
    asset_params: HashMap<u64, Option<AssetParamsRecord>>,
    app_params: HashMap<u64, Option<AppParams>>,
    locals: HashMap<(Address, u64), Option<AppLocalState>>,
    boxes: HashMap<(u64, Vec<u8>), Option<Vec<u8>>>,
    /// Leases recorded by pending groups (the committed table is consulted
    /// through the base).
    leases: LeaseTable,
    chain: Chain,
    /// Chain scalars as captured from the base, to reset between groups.
    chain_base: Chain,
    journal: Vec<Undo>,
    /// A committed group already made the block-start rewards-pool
    /// withdrawal (go runs `StartEvaluator` once per pending block, issue
    /// #2116); later groups must not repeat it.
    pool_withdrawn: bool,
    /// The txids and leases of the committed groups: go's one block cow per
    /// pending-block evaluator, so `checkDup` of a later group sees every
    /// earlier group of the block (issue #2131). A new overlay (the
    /// evaluator's recompute) starts empty.
    block_dups: crate::check_dup::SharedBlockDups,
    /// The blocks evaluated on it were added before: their leases are in the
    /// base's table already, and go does not check them again.
    replay: bool,
}

impl PendingOverlay {
    /// An empty overlay on top of `base`'s current committed state.
    pub fn new<B: OverlayBase + ?Sized>(base: &B) -> Self {
        let chain = Chain {
            round: base.base_current_round(),
            rewards_level: base.base_rewards_level(),
            rewards_rate: base.base_rewards_rate(),
            rewards_residue: base.base_rewards_residue(),
            rewards_recalculation_round: base.base_rewards_recalculation_round(),
            fee_sink: base.base_fee_sink(),
            rewards_pool: base.base_rewards_pool(),
            genesis_id: base.base_genesis_id(),
            genesis_hash: base.base_genesis_hash(),
            protocol: base.base_protocol(),
            txn_counter: base.base_txn_counter(),
            update_round_stamp: 0,
            totals: None,
        };
        Self {
            accounts: HashMap::new(),
            holdings: HashMap::new(),
            asset_params: HashMap::new(),
            app_params: HashMap::new(),
            locals: HashMap::new(),
            boxes: HashMap::new(),
            leases: LeaseTable::new(),
            chain_base: chain.clone(),
            chain,
            journal: Vec::new(),
            pool_withdrawn: false,
            block_dups: Default::default(),
            replay: false,
        }
    }

    /// The ledger as it was at the end of round `header.round`, to evaluate the
    /// blocks after it again (go `trackerRegistry.replay`): `undo` has what
    /// was there before them.
    pub(crate) fn at_past_round<B: OverlayBase + ?Sized>(
        base: &B,
        header: &BlockHeader,
        undo: crate::undo_journal::Rewind,
    ) -> Self {
        let mut overlay = Self::new(base);
        overlay.accounts = undo.accounts;
        overlay.holdings = undo.asset_holdings;
        overlay.asset_params = undo.asset_params;
        overlay.app_params = undo.app_params;
        overlay.locals = undo.app_local_states;
        overlay.boxes = undo.boxes;
        overlay.replay = true;
        let chain = &mut overlay.chain;
        chain.round = header.round;
        chain.rewards_level = header.rewards_level;
        chain.rewards_rate = header.rewards_rate;
        chain.rewards_residue = header.rewards_residue;
        chain.rewards_recalculation_round = header.rewards_recalculation_round.0;
        chain.protocol = header.current_protocol.clone();
        chain.txn_counter = header.txn_counter;
        overlay.chain_base = overlay.chain.clone();
        overlay
    }

    /// `Totals` before the block that is replayed next.
    pub(crate) fn set_totals(&mut self, totals: crate::state_delta::AccountTotals) {
        self.chain.totals = Some(totals);
    }

    /// Whether a committed group already holds the block-start rewards-pool
    /// withdrawal (see [`crate::apply::ProbeRequest::pool_withdrawn`]).
    pub fn pool_withdrawn(&self) -> bool {
        self.pool_withdrawn
    }

    /// The committed round this overlay is layered on.
    pub fn base_round(&self) -> Round {
        self.chain_base.round
    }

    /// The transaction counter after every group committed so far.
    pub fn txn_counter(&self) -> u64 {
        self.chain_base.txn_counter
    }

    /// Start a group: the journal is empty and a lease undo journal is open.
    pub fn begin_group(&mut self) {
        self.journal.clear();
        // A leaked journal (never expected) is closed first.
        self.leases.discard_undo();
        let opened = self.leases.try_begin_undo();
        debug_assert!(opened);
    }

    /// The block's `checkDup` record, shared with the evaluations that extend
    /// it ([`crate::apply::ProbeRequest::block_dups`]).
    ///
    /// Single owner: only the evaluation holding `&mut self` may extend the
    /// record ([`crate::check_dup::SharedBlockDups`]); a clone is for that
    /// evaluation's own probe and rollback guard, not for another thread.
    pub fn block_dups(&self) -> crate::check_dup::SharedBlockDups {
        self.block_dups.clone()
    }

    /// Keep the group effects. `final_txn_counter` is the counter after the
    /// group (the apply probe value).
    pub fn commit_group(&mut self, final_txn_counter: u64) {
        self.journal.clear();
        self.leases.discard_undo();
        self.chain_base.txn_counter = final_txn_counter;
        self.chain = self.chain_base.clone();
        self.pool_withdrawn = true;
    }

    /// Undo every effect of the group in progress.
    pub fn rollback_group(&mut self) {
        self.unwind_to(0);
        self.leases.rollback_undo();
        self.chain = self.chain_base.clone();
    }

    /// The authorizer of `addr` according to the pending groups, if one of
    /// them touched the account: `Some(Some(a))` rekeyed to `a`,
    /// `Some(None)` its own authorizer (never rekeyed, rekeyed back to self by
    /// any transaction - top-level or inner - or removed), `None` no pending
    /// group touched it (consult the committed ledger). Unlike a tracker of
    /// top-level `rekey_to` fields this sees rekeys done by inner
    /// transactions of an application (issue #1919).
    pub fn pending_account_auth(&self, addr: &Address) -> Option<Option<Address>> {
        self.accounts.get(addr).map(|acct| {
            acct.as_ref()
                .and_then(|a| a.auth_addr)
                .filter(|a| !a.is_zero())
        })
    }

    /// Number of overlay entries (diagnostics and tests).
    pub fn len(&self) -> usize {
        self.accounts.len()
            + self.holdings.len()
            + self.asset_params.len()
            + self.app_params.len()
            + self.locals.len()
            + self.boxes.len()
    }

    /// Whether no pending group has changed anything yet.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn unwind_to(&mut self, mark: usize) {
        while self.journal.len() > mark {
            let Some(u) = self.journal.pop() else { break };
            match u {
                Undo::Account(k, prev) => restore(&mut self.accounts, k, prev),
                Undo::Holding(k, prev) => restore(&mut self.holdings, k, prev),
                Undo::AssetParams(k, prev) => restore(&mut self.asset_params, k, prev),
                Undo::AppParams(k, prev) => restore(&mut self.app_params, k, prev),
                Undo::Local(k, prev) => restore(&mut self.locals, k, prev),
                Undo::Box(k, prev) => restore(&mut self.boxes, k, prev),
            }
        }
    }
}

fn restore<K: std::hash::Hash + Eq, V>(map: &mut HashMap<K, V>, k: K, prev: Option<V>) {
    match prev {
        Some(v) => {
            map.insert(k, v);
        }
        None => {
            map.remove(&k);
        }
    }
}

/// The reads an [`OverlayStore`] falls through to for every key the pending
/// groups did not touch: the committed ledger, as seen by one evaluation.
///
/// [`SqliteLedger`] is the plain implementation (the caller holds whatever
/// lock protects it). [`crate::locked_base::LockedBase`] takes the ledger mutex
/// per read instead, so the evaluation does not hold it across AVM execution
/// (issue #1781); it reports a ledger that moved under it through
/// [`Self::base_is_stale`].
pub trait OverlayBase {
    /// Whether any read so far saw a ledger that is not at the round the
    /// evaluation started from. A stale evaluation's result must be dropped.
    fn base_is_stale(&self) -> bool {
        false
    }
    /// [`LedgerStore::take_fault`] of the base.
    fn base_take_fault(&self) -> Option<AlgoError>;
    fn base_current_round(&self) -> Round;
    fn base_rewards_level(&self) -> u64;
    fn base_rewards_rate(&self) -> u64;
    fn base_rewards_residue(&self) -> u64;
    fn base_rewards_recalculation_round(&self) -> u64;
    fn base_fee_sink(&self) -> Address;
    fn base_rewards_pool(&self) -> Address;
    fn base_genesis_id(&self) -> String;
    fn base_genesis_hash(&self) -> [u8; 32];
    fn base_protocol(&self) -> String;
    fn base_txn_counter(&self) -> u64;
    fn base_get_account(&self, addr: &Address) -> Option<AccountData>;
    fn base_get_asset_holding(&self, addr: &Address, asset_id: u64) -> Option<AssetHolding>;
    fn base_get_asset_params(&self, asset_id: u64) -> Option<AssetParamsRecord>;
    fn base_get_app_params(&self, app_id: u64) -> Option<AppParams>;
    fn base_get_app_local_state(&self, addr: &Address, app_id: u64) -> Option<AppLocalState>;
    fn base_get_box(&self, app_id: u64, key: &[u8]) -> Option<Vec<u8>>;
    fn base_created_apps_for_addr(&self, addr: &Address) -> Vec<(u64, AppParams)>;
    fn base_created_assets_for_addr(&self, addr: &Address) -> Vec<(u64, AssetParamsRecord)>;
    fn base_app_local_states_for_addr(&self, addr: &Address) -> Vec<(u64, AppLocalState)>;
    fn base_asset_holdings_for_addr(&self, addr: &Address) -> Vec<(u64, AssetHolding)>;
    fn base_box_keys_for_app(&self, app_id: u64) -> Vec<Vec<u8>>;
    fn base_check_lease(
        &self,
        sender: &Address,
        lease: &[u8; 32],
        current_round: u64,
    ) -> Result<(), AlgoError>;
    fn base_account_totals(&self) -> crate::state_delta::AccountTotals;
    fn base_get_block_data(&self, round: u64) -> Result<Option<Vec<u8>>, AlgoError>;
    fn base_get_block_header_data(&self, round: u64) -> Result<Option<Vec<u8>>, AlgoError>;
    fn base_get_block_header(&self, round: u64) -> Result<Option<BlockHeader>, AlgoError>;
    fn base_get_block_proto(&self, round: u64) -> Result<Option<String>, AlgoError>;
    fn base_get_txtail(&self, round: u64) -> Result<Option<Vec<u8>>, AlgoError>;
    /// The committed ledger's [`LedgerStore::txtail_confirmed_txids`]
    /// (`SqliteLedger`'s incremental cache, not a per-call rescan).
    fn base_txtail_confirmed_txids(
        &self,
        txids: &[algo_types::Digest],
        max_txn_life: u64,
    ) -> std::collections::HashSet<algo_types::Digest>;
    fn base_get_state_proof_verification_context(
        &self,
        last_attested_round: u64,
    ) -> Result<Option<Vec<u8>>, AlgoError>;
    fn base_get_voters_snapshot(&self, round: u64) -> Result<Option<(Vec<u8>, u64)>, AlgoError>;
    fn base_online_accounts(&self) -> Vec<(Address, AccountData)>;
    fn base_voter_agreement_data_at_round(
        &self,
        round: u64,
        addr: &Address,
    ) -> Result<VoterAgreementData, AlgoError>;
    fn base_online_stake_at_round(&self, round: u64, vote_rnd: u64) -> Result<u64, AlgoError>;
    fn base_balance_round_total_online_stake(
        &self,
        balance_round: u64,
        vote_rnd: u64,
    ) -> Result<u64, AlgoError>;
    fn base_absence_history_uncertain(&self, balance_round: u64) -> Result<bool, AlgoError>;
}

macro_rules! ledger_store_base {
    ($($name:ident ( $($arg:ident : $ty:ty),* ) -> $ret:ty = $m:ident;)*) => {
        $(
            fn $name(&self $(, $arg: $ty)*) -> $ret {
                LedgerStore::$m(self $(, $arg)*)
            }
        )*
    };
}

impl OverlayBase for SqliteLedger {
    ledger_store_base! {
        base_take_fault() -> Option<AlgoError> = take_fault;
        base_current_round() -> Round = current_round;
        base_rewards_level() -> u64 = rewards_level;
        base_rewards_rate() -> u64 = rewards_rate;
        base_rewards_residue() -> u64 = rewards_residue;
        base_rewards_recalculation_round() -> u64 = rewards_recalculation_round;
        base_fee_sink() -> Address = fee_sink;
        base_rewards_pool() -> Address = rewards_pool;
        base_txn_counter() -> u64 = txn_counter;
        base_get_account(addr: &Address) -> Option<AccountData> = get_account;
        base_get_asset_holding(addr: &Address, asset_id: u64) -> Option<AssetHolding> = get_asset_holding;
        base_get_asset_params(asset_id: u64) -> Option<AssetParamsRecord> = get_asset_params;
        base_get_app_params(app_id: u64) -> Option<AppParams> = get_app_params;
        base_get_app_local_state(addr: &Address, app_id: u64) -> Option<AppLocalState> = get_app_local_state;
        base_get_box(app_id: u64, key: &[u8]) -> Option<Vec<u8>> = get_box;
        base_created_apps_for_addr(addr: &Address) -> Vec<(u64, AppParams)> = created_apps_for_addr;
        base_created_assets_for_addr(addr: &Address) -> Vec<(u64, AssetParamsRecord)> = created_assets_for_addr;
        base_app_local_states_for_addr(addr: &Address) -> Vec<(u64, AppLocalState)> = app_local_states_for_addr;
        base_asset_holdings_for_addr(addr: &Address) -> Vec<(u64, AssetHolding)> = asset_holdings_for_addr;
        base_box_keys_for_app(app_id: u64) -> Vec<Vec<u8>> = box_keys_for_app;
        base_check_lease(sender: &Address, lease: &[u8; 32], current_round: u64) -> Result<(), AlgoError> = check_lease;
        base_account_totals() -> crate::state_delta::AccountTotals = account_totals;
        base_get_block_data(round: u64) -> Result<Option<Vec<u8>>, AlgoError> = get_block_data;
        base_get_block_header_data(round: u64) -> Result<Option<Vec<u8>>, AlgoError> = get_block_header_data;
        base_get_block_header(round: u64) -> Result<Option<BlockHeader>, AlgoError> = get_block_header;
        base_get_block_proto(round: u64) -> Result<Option<String>, AlgoError> = get_block_proto;
        base_get_txtail(round: u64) -> Result<Option<Vec<u8>>, AlgoError> = get_txtail;
        base_txtail_confirmed_txids(txids: &[algo_types::Digest], max_txn_life: u64) -> std::collections::HashSet<algo_types::Digest> = txtail_confirmed_txids;
        base_get_state_proof_verification_context(round: u64) -> Result<Option<Vec<u8>>, AlgoError> = get_state_proof_verification_context;
        base_get_voters_snapshot(round: u64) -> Result<Option<(Vec<u8>, u64)>, AlgoError> = get_voters_snapshot;
        base_online_accounts() -> Vec<(Address, AccountData)> = online_accounts;
        base_voter_agreement_data_at_round(round: u64, addr: &Address) -> Result<VoterAgreementData, AlgoError> = voter_agreement_data_at_round;
        base_online_stake_at_round(round: u64, vote_rnd: u64) -> Result<u64, AlgoError> = online_stake_at_round;
        base_balance_round_total_online_stake(balance_round: u64, vote_rnd: u64) -> Result<u64, AlgoError> = balance_round_total_online_stake;
        base_absence_history_uncertain(balance_round: u64) -> Result<bool, AlgoError> = absence_history_uncertain;
    }

    fn base_genesis_id(&self) -> String {
        LedgerStore::genesis_id(self).to_string()
    }
    fn base_genesis_hash(&self) -> [u8; 32] {
        *LedgerStore::genesis_hash(self)
    }
    fn base_protocol(&self) -> String {
        LedgerStore::protocol(self).to_string()
    }
}

/// A [`LedgerStore`] view of `base` + `overlay` for one evaluation call.
pub struct OverlayStore<'a, B: OverlayBase + ?Sized = SqliteLedger> {
    base: &'a B,
    st: &'a mut PendingOverlay,
    /// go `roundCowBase.watchCrossType` / `crossTypeHit` (issue #2545).
    watch_cross_type: std::cell::Cell<bool>,
    cross_type_hit: std::cell::RefCell<Option<String>>,
}

impl<'a, B: OverlayBase + ?Sized> OverlayStore<'a, B> {
    /// Layer `overlay` on `base`. `base` must be the ledger the overlay was
    /// created from, still at the same committed round.
    pub fn new(base: &'a B, overlay: &'a mut PendingOverlay) -> Self {
        Self {
            base,
            st: overlay,
            watch_cross_type: std::cell::Cell::new(false),
            cross_type_hit: std::cell::RefCell::new(None),
        }
    }

    /// go `roundCowBase.noteMiss`: a lookup of `addr`'s resource `id` as one
    /// creatable type reached the base and found nothing. While watching,
    /// record whether `addr` held `id` as the other type as of the base
    /// round. IDs above the base's transaction counter cannot be held at all
    /// (go's `absent`), and an id the base knows as the type asked for cannot
    /// be held as the other (go's `knownAs`: one counter assigns both).
    fn note_miss(&self, addr: &Address, id: u64, is_app: bool) {
        if !self.watch_cross_type.get() || self.cross_type_hit.borrow().is_some() {
            return;
        }
        let base = &self.base;
        let message = cross_type_miss(
            addr,
            id,
            is_app,
            base.base_txn_counter(),
            || {
                if is_app {
                    base.base_get_app_params(id).is_some()
                } else {
                    base.base_get_asset_params(id).is_some()
                }
            },
            || {
                // The other type's resource: params (the account created it)
                // or the holding / local state.
                if is_app {
                    base.base_get_asset_holding(addr, id).is_some()
                        || base
                            .base_get_asset_params(id)
                            .is_some_and(|r| r.creator == *addr)
                } else {
                    base.base_get_app_local_state(addr, id).is_some()
                        || base
                            .base_get_app_params(id)
                            .is_some_and(|p| p.creator == *addr)
                }
            },
        );
        if message.is_some() {
            *self.cross_type_hit.borrow_mut() = message;
        }
    }
}

/// go `roundCowBase.noteMiss`'s decision, shared by every store that has a
/// base to consult (`OverlayStore`, and the simulator's recording store): a
/// lookup of `addr`'s resource `id` as one creatable type (`is_app`) reached
/// the base and found nothing. Returns go's error text when `addr` held `id`
/// as the other type as of the base round. IDs above the base's transaction
/// counter cannot be held at all (go's `absent`), and an id the base knows as
/// the type asked for cannot be held as the other (go's `knownAs`: one
/// counter assigns both). `known` (the id exists as the type asked for) and
/// `held` (`addr` holds it as the other type) are asked lazily, in that order.
pub(crate) fn cross_type_miss(
    addr: &Address,
    id: u64,
    is_app: bool,
    base_txn_counter: u64,
    known: impl FnOnce() -> bool,
    held: impl FnOnce() -> bool,
) -> Option<String> {
    if id > base_txn_counter || known() || !held() {
        return None;
    }
    let (other, wanted) = if is_app {
        ("asset", "an app")
    } else {
        ("app", "an asset")
    };
    Some(format!("cannot look up {addr}'s {other} {id} as {wanted}"))
}

macro_rules! put {
    ($self:ident, $map:ident, $variant:ident, $key:expr, $val:expr) => {{
        let key = $key;
        let prev = $self.st.$map.insert(key.clone(), $val);
        $self.st.journal.push(Undo::$variant(key, prev));
    }};
}

impl<B: OverlayBase + ?Sized> LedgerStore for OverlayStore<'_, B> {
    /// Mark = journal length; restoring unwinds the journal to it.
    type Snapshot = usize;

    // ---- Accounts ----

    fn get_account(&self, addr: &Address) -> Option<AccountData> {
        match self.st.accounts.get(addr) {
            Some(v) => v.clone(),
            None => self.base.base_get_account(addr),
        }
    }

    fn take_fault(&self) -> Option<AlgoError> {
        self.base.base_take_fault()
    }

    fn set_account(&mut self, addr: &Address, mut account: AccountData) {
        // As `SqliteLedger::set_account` (issue #2748).
        account.stamp_update_round(self.st.chain.update_round_stamp);
        put!(self, accounts, Account, *addr, Some(account));
    }

    fn remove_account(&mut self, addr: &Address) {
        put!(self, accounts, Account, *addr, None);
        // `SqliteLedger::remove_account` also drops the account resources.
        for (id, _) in self.asset_holdings_for_addr(addr) {
            put!(self, holdings, Holding, (*addr, id), None);
        }
        for (id, _) in self.app_local_states_for_addr(addr) {
            put!(self, locals, Local, (*addr, id), None);
        }
    }

    // ---- Asset holdings ----

    fn watch_cross_types(&self) {
        self.watch_cross_type.set(true);
        *self.cross_type_hit.borrow_mut() = None;
    }

    fn stop_watching_cross_types(&self) -> Option<String> {
        self.watch_cross_type.set(false);
        self.cross_type_hit.borrow_mut().take()
    }

    fn get_asset_holding(&self, addr: &Address, asset_id: u64) -> Option<AssetHolding> {
        match self.st.holdings.get(&(*addr, asset_id)) {
            Some(v) => v.clone(),
            None => {
                let held = self.base.base_get_asset_holding(addr, asset_id);
                if held.is_none() {
                    self.note_miss(addr, asset_id, false);
                }
                held
            }
        }
    }

    fn set_asset_holding(&mut self, addr: &Address, asset_id: u64, holding: AssetHolding) {
        put!(self, holdings, Holding, (*addr, asset_id), Some(holding));
    }

    fn remove_asset_holding(&mut self, addr: &Address, asset_id: u64) {
        put!(self, holdings, Holding, (*addr, asset_id), None);
    }

    fn remove_all_asset_holdings_for_asset(&mut self, asset_id: u64) {
        // Rollback cleanup of an id created inside the evaluation: such
        // holdings only ever exist in the overlay. The committed ledger
        // cannot hold a row for an id above its transaction counter, so
        // tombstoning overlay entries is complete; calling this for any
        // other id would leave committed rows visible.
        debug_assert!(
            asset_id > self.st.chain_base.txn_counter,
            "remove_all_asset_holdings_for_asset is only valid for ids created inside the evaluation"
        );
        let keys: Vec<(Address, u64)> = self
            .st
            .holdings
            .iter()
            .filter(|((_, id), v)| *id == asset_id && v.is_some())
            .map(|(k, _)| *k)
            .collect();
        for k in keys {
            put!(self, holdings, Holding, k, None);
        }
    }

    // ---- Asset params ----

    fn get_asset_params(&self, asset_id: u64) -> Option<AssetParamsRecord> {
        match self.st.asset_params.get(&asset_id) {
            Some(v) => v.clone(),
            None => self.base.base_get_asset_params(asset_id),
        }
    }

    fn set_asset_params(&mut self, asset_id: u64, record: AssetParamsRecord) {
        put!(self, asset_params, AssetParams, asset_id, Some(record));
    }

    fn remove_asset_params(&mut self, asset_id: u64) {
        put!(self, asset_params, AssetParams, asset_id, None);
    }

    // ---- App params ----

    fn get_app_params(&self, app_id: u64) -> Option<AppParams> {
        match self.st.app_params.get(&app_id) {
            Some(v) => v.clone(),
            None => self.base.base_get_app_params(app_id),
        }
    }

    fn set_app_params(&mut self, app_id: u64, params: AppParams) {
        put!(self, app_params, AppParams, app_id, Some(params));
    }

    fn remove_app_params(&mut self, app_id: u64) {
        put!(self, app_params, AppParams, app_id, None);
    }

    // ---- App local states ----

    fn get_app_local_state(&self, addr: &Address, app_id: u64) -> Option<AppLocalState> {
        match self.st.locals.get(&(*addr, app_id)) {
            Some(v) => v.clone(),
            None => {
                let state = self.base.base_get_app_local_state(addr, app_id);
                if state.is_none() {
                    self.note_miss(addr, app_id, true);
                }
                state
            }
        }
    }

    fn set_app_local_state(&mut self, addr: &Address, app_id: u64, local_state: AppLocalState) {
        put!(self, locals, Local, (*addr, app_id), Some(local_state));
    }

    fn remove_app_local_state(&mut self, addr: &Address, app_id: u64) {
        put!(self, locals, Local, (*addr, app_id), None);
    }

    fn remove_all_app_local_states_for_app(&mut self, app_id: u64) {
        // See `remove_all_asset_holdings_for_asset`: only ids created inside
        // the evaluation (above the committed transaction counter).
        debug_assert!(
            app_id > self.st.chain_base.txn_counter,
            "remove_all_app_local_states_for_app is only valid for ids created inside the evaluation"
        );
        let keys: Vec<(Address, u64)> = self
            .st
            .locals
            .iter()
            .filter(|((_, id), v)| *id == app_id && v.is_some())
            .map(|(k, _)| *k)
            .collect();
        for k in keys {
            put!(self, locals, Local, k, None);
        }
    }

    fn app_local_states_for_addr(&self, addr: &Address) -> Vec<(u64, AppLocalState)> {
        let mut out: Vec<(u64, AppLocalState)> = self
            .base
            .base_app_local_states_for_addr(addr)
            .into_iter()
            .filter(|(id, _)| !self.st.locals.contains_key(&(*addr, *id)))
            .collect();
        for ((a, id), v) in &self.st.locals {
            if a == addr {
                if let Some(v) = v {
                    out.push((*id, v.clone()));
                }
            }
        }
        out
    }

    fn asset_holdings_for_addr(&self, addr: &Address) -> Vec<(u64, AssetHolding)> {
        let mut out: Vec<(u64, AssetHolding)> = self
            .base
            .base_asset_holdings_for_addr(addr)
            .into_iter()
            .filter(|(id, _)| !self.st.holdings.contains_key(&(*addr, *id)))
            .collect();
        for ((a, id), v) in &self.st.holdings {
            if a == addr {
                if let Some(v) = v {
                    out.push((*id, v.clone()));
                }
            }
        }
        out
    }

    fn created_assets_for_addr(&self, addr: &Address) -> Vec<(u64, AssetParamsRecord)> {
        let mut out: Vec<(u64, AssetParamsRecord)> = self
            .base
            .base_created_assets_for_addr(addr)
            .into_iter()
            .filter(|(id, _)| !self.st.asset_params.contains_key(id))
            .collect();
        for (id, v) in &self.st.asset_params {
            if let Some(v) = v {
                if v.creator == *addr {
                    out.push((*id, v.clone()));
                }
            }
        }
        out
    }

    fn created_apps_for_addr(&self, addr: &Address) -> Vec<(u64, AppParams)> {
        let mut out: Vec<(u64, AppParams)> = self
            .base
            .base_created_apps_for_addr(addr)
            .into_iter()
            .filter(|(id, _)| !self.st.app_params.contains_key(id))
            .collect();
        for (id, v) in &self.st.app_params {
            if let Some(v) = v {
                if v.creator == *addr {
                    out.push((*id, v.clone()));
                }
            }
        }
        out
    }

    // ---- Boxes ----

    fn get_box(&self, app_id: u64, key: &[u8]) -> Option<Vec<u8>> {
        match self.st.boxes.get(&(app_id, key.to_vec())) {
            Some(v) => v.clone(),
            None => self.base.base_get_box(app_id, key),
        }
    }

    fn set_box(&mut self, app_id: u64, key: &[u8], value: Vec<u8>) {
        put!(self, boxes, Box, (app_id, key.to_vec()), Some(value));
    }

    fn delete_box(&mut self, app_id: u64, key: &[u8]) -> bool {
        let existed = self.get_box(app_id, key).is_some();
        if existed {
            put!(self, boxes, Box, (app_id, key.to_vec()), None);
        }
        existed
    }

    fn box_keys_for_app(&self, app_id: u64) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = self
            .base
            .base_box_keys_for_app(app_id)
            .into_iter()
            .filter(|k| !self.st.boxes.contains_key(&(app_id, k.clone())))
            .collect();
        for ((id, k), v) in &self.st.boxes {
            if *id == app_id && v.is_some() {
                out.push(k.clone());
            }
        }
        out
    }

    // ---- Leases ----

    fn check_lease(
        &self,
        sender: &Address,
        lease: &[u8; 32],
        current_round: u64,
    ) -> Result<(), AlgoError> {
        if self.st.replay {
            return Ok(());
        }
        self.st.leases.check(sender, lease, current_round)?;
        self.base.base_check_lease(sender, lease, current_round)
    }

    fn record_lease(&mut self, sender: &Address, lease: &[u8; 32], last_valid: u64) {
        self.st.leases.record(sender, lease, last_valid);
    }

    fn pending_block_lease(&self, sender: &Address, lease: &[u8; 32], round: u64) -> bool {
        self.st.leases.check(sender, lease, round).is_err()
    }

    fn purge_expired_leases(&mut self, current_round: u64) {
        // Expiry of the committed table is the base business; the overlay
        // table only ever holds leases of the current pending block.
        self.st.leases.purge_expired(current_round);
    }

    // ---- Chain-level state ----

    fn current_round(&self) -> Round {
        self.st.chain.round
    }
    fn rewards_level(&self) -> u64 {
        self.st.chain.rewards_level
    }
    fn rewards_rate(&self) -> u64 {
        self.st.chain.rewards_rate
    }
    fn rewards_residue(&self) -> u64 {
        self.st.chain.rewards_residue
    }
    fn rewards_recalculation_round(&self) -> u64 {
        self.st.chain.rewards_recalculation_round
    }
    fn fee_sink(&self) -> Address {
        self.st.chain.fee_sink
    }
    fn rewards_pool(&self) -> Address {
        self.st.chain.rewards_pool
    }
    fn genesis_id(&self) -> &str {
        &self.st.chain.genesis_id
    }
    fn genesis_hash(&self) -> &[u8; 32] {
        &self.st.chain.genesis_hash
    }
    fn protocol(&self) -> &str {
        &self.st.chain.protocol
    }
    fn txn_counter(&self) -> u64 {
        self.st.chain.txn_counter
    }
    fn account_totals(&self) -> crate::state_delta::AccountTotals {
        match &self.st.chain.totals {
            Some(totals) => totals.clone(),
            None => self.base.base_account_totals(),
        }
    }

    fn set_current_round(&mut self, round: Round) {
        self.st.chain.round = round;
    }
    fn set_rewards_level(&mut self, level: u64) {
        self.st.chain.rewards_level = level;
    }
    fn set_update_round_stamp(&mut self, round: u64) {
        self.st.chain.update_round_stamp = round;
    }
    fn set_rewards_rate(&mut self, rate: u64) {
        self.st.chain.rewards_rate = rate;
    }
    fn set_rewards_residue(&mut self, residue: u64) {
        self.st.chain.rewards_residue = residue;
    }
    fn set_rewards_recalculation_round(&mut self, round: u64) {
        self.st.chain.rewards_recalculation_round = round;
    }
    fn set_fee_sink(&mut self, addr: Address) {
        self.st.chain.fee_sink = addr;
    }
    fn set_rewards_pool(&mut self, addr: Address) {
        self.st.chain.rewards_pool = addr;
    }
    fn set_genesis_id(&mut self, id: String) {
        self.st.chain.genesis_id = id;
    }
    fn set_genesis_hash(&mut self, hash: [u8; 32]) {
        self.st.chain.genesis_hash = hash;
    }
    fn set_protocol(&mut self, protocol: String) {
        self.st.chain.protocol = protocol;
    }
    fn set_txn_counter(&mut self, counter: u64) {
        self.st.chain.txn_counter = counter;
    }

    // ---- Snapshot / restore (journal marks) ----

    fn snapshot(&self, _addrs: &[Address]) -> usize {
        self.st.journal.len()
    }

    fn snapshot_with_ids(&self, _addrs: &[Address], _asset_ids: &[u64], _app_ids: &[u64]) -> usize {
        self.st.journal.len()
    }

    fn restore_snapshot(&mut self, snapshot: usize) {
        self.st.unwind_to(snapshot);
    }

    // ---- Min balance ----

    fn min_balance_with_state(&self, _addr: &Address, account: &AccountData) -> u64 {
        crate::params::min_balance(account)
    }

    // ---- History reads fall through to the committed ledger ----

    fn get_block_data(&self, round: u64) -> Result<Option<Vec<u8>>, AlgoError> {
        self.base.base_get_block_data(round)
    }

    fn get_block_header_data(&self, round: u64) -> Result<Option<Vec<u8>>, AlgoError> {
        self.base.base_get_block_header_data(round)
    }

    fn get_block_header(&self, round: u64) -> Result<Option<BlockHeader>, AlgoError> {
        self.base.base_get_block_header(round)
    }

    fn get_block_proto(&self, round: u64) -> Result<Option<String>, AlgoError> {
        self.base.base_get_block_proto(round)
    }

    fn get_txtail(&self, round: u64) -> Result<Option<Vec<u8>>, AlgoError> {
        self.base.base_get_txtail(round)
    }

    fn txtail_confirmed_txids(
        &self,
        txids: &[algo_types::Digest],
        max_txn_life: u64,
    ) -> std::collections::HashSet<algo_types::Digest> {
        // The overlay holds no committed rounds of its own: its txtail is
        // the base's (`get_txtail` above).
        self.base.base_txtail_confirmed_txids(txids, max_txn_life)
    }

    fn get_state_proof_verification_context(
        &self,
        last_attested_round: u64,
    ) -> Result<Option<Vec<u8>>, AlgoError> {
        self.base
            .base_get_state_proof_verification_context(last_attested_round)
    }

    fn get_voters_snapshot(&self, round: u64) -> Result<Option<(Vec<u8>, u64)>, AlgoError> {
        self.base.base_get_voters_snapshot(round)
    }

    /// Every account the pending groups wrote (a tombstone included): what a
    /// payset evaluated on this store modified, for the proposer's expired /
    /// absent lists (issue #1885).
    fn pending_modified_addresses(&self) -> Option<Vec<Address>> {
        Some(self.st.accounts.keys().copied().collect())
    }

    fn online_accounts(&self) -> Vec<(Address, AccountData)> {
        self.base.base_online_accounts()
    }

    fn voter_agreement_data_at_round(
        &self,
        round: u64,
        addr: &Address,
    ) -> Result<VoterAgreementData, AlgoError> {
        self.base.base_voter_agreement_data_at_round(round, addr)
    }

    fn online_stake_at_round(&self, round: u64, vote_rnd: u64) -> Result<u64, AlgoError> {
        self.base.base_online_stake_at_round(round, vote_rnd)
    }

    fn balance_round_total_online_stake(
        &self,
        balance_round: u64,
        vote_rnd: u64,
    ) -> Result<u64, AlgoError> {
        self.base
            .base_balance_round_total_online_stake(balance_round, vote_rnd)
    }

    fn absence_history_uncertain(&self, balance_round: u64) -> Result<bool, AlgoError> {
        self.base.base_absence_history_uncertain(balance_round)
    }
}
